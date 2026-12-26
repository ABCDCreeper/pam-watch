use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use bluer::{AdapterEvent, DiscoveryFilter, DiscoveryTransport, Session};
use clap::{Parser, Subcommand};
use futures::{pin_mut, StreamExt};
use pam_watch_proto::{
    pubkey_fingerprint, DaemonReply, DaemonRequest, CHAR_PUBKEY_UUID,
    DEFAULT_BLE_CONNECT_TIMEOUT_MS, DEFAULT_CONFIG_DIR, DEFAULT_CONFIRM_TIMEOUT_SECS,
    DEFAULT_SOCKET_PATH, SERVICE_UUID,
};
use serde::Serialize;
use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;
use tokio::time::{timeout, Instant};

#[derive(Parser)]
#[command(name = "pam-watch-ctl", about = "Pair and test Pixel Watch PAM auth")]
struct Cli {
    #[arg(long, default_value = DEFAULT_CONFIG_DIR)]
    config_dir: PathBuf,
    #[arg(long, default_value = DEFAULT_SOCKET_PATH)]
    socket: PathBuf,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan for a Pixel Watch running pam-watch, verify its 6-digit fingerprint, and save pairing config.
    Pair {
        #[arg(long)]
        user: Option<String>,
        #[arg(long, default_value_t = 20)]
        scan_secs: u64,
    },
    /// Send a live test authentication request via pam-watchd.
    Test {
        #[arg(long)]
        user: Option<String>,
        #[arg(long, default_value = "sudo")]
        service: String,
    },
    /// Ping pam-watchd and list paired users.
    Status,
}

#[derive(Serialize)]
struct SavedConfig {
    device_address: String,
    pubkey_spki_b64: String,
    fingerprint: String,
    ble_connect_timeout_ms: u64,
    confirm_timeout_secs: u64,
}

fn default_user() -> String {
    env::var("SUDO_USER")
        .or_else(|_| env::var("USER"))
        .unwrap_or_else(|_| "root".to_string())
}

fn hostname() -> String {
    fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "archlinux".to_string())
}

fn send_daemon_request(socket: &PathBuf, req: &DaemonRequest) -> Result<DaemonReply> {
    let mut stream = UnixStream::connect(socket)
        .with_context(|| format!("failed to connect to daemon socket {}", socket.display()))?;
    stream.set_read_timeout(Some(Duration::from_secs(25)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;

    let mut payload = serde_json::to_vec(req)?;
    payload.push(b'\n');
    stream.write_all(&payload)?;
    stream.flush()?;

    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line)?;
    let reply: DaemonReply = serde_json::from_str(&line).context("invalid daemon reply")?;
    Ok(reply)
}

async fn cmd_pair(config_dir: PathBuf, user: String, scan_secs: u64) -> Result<()> {
    let session = Session::new().await.context("failed to open BlueZ session")?;
    let adapter = session
        .default_adapter()
        .await
        .context("no default Bluetooth adapter found")?;
    adapter.set_powered(true).await?;

    println!("正在扫描运行 pam-watch 的手表（最长 {scan_secs} 秒）...");

    let mut found = None;

    // First check devices already cached by BlueZ.
    if let Ok(addrs) = adapter.device_addresses().await {
        for addr in addrs {
            let Ok(device) = adapter.device(addr) else {
                continue;
            };
            let uuids = device.uuids().await.ok().flatten().unwrap_or_default();
            if uuids.contains(&SERVICE_UUID) {
                let name = device
                    .name()
                    .await
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| "Unknown Watch".to_string());
                println!("发现已缓存手表: {name} ({addr})");
                found = Some((addr, device));
                break;
            }
        }
    }

    if found.is_none() {
        let filter = DiscoveryFilter {
            transport: DiscoveryTransport::Le,
            duplicate_data: true,
            ..Default::default()
        };
        let _ = adapter.set_discovery_filter(filter).await;

        let discover = adapter.discover_devices().await?;
        pin_mut!(discover);

        let deadline = Instant::now() + Duration::from_secs(scan_secs);

        while Instant::now() < deadline && found.is_none() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let evt = timeout(remaining.min(Duration::from_millis(500)), discover.next()).await;
            if let Ok(Some(AdapterEvent::DeviceAdded(addr))) = evt {
                if let Ok(device) = adapter.device(addr) {
                    let uuids = device.uuids().await.ok().flatten().unwrap_or_default();
                    if uuids.contains(&SERVICE_UUID) {
                        let name = device
                            .name()
                            .await
                            .ok()
                            .flatten()
                            .unwrap_or_else(|| "Unknown Watch".to_string());
                        println!("发现手表: {name} ({addr})");
                        found = Some((addr, device));
                        break;
                    }
                }
            }
            // Also re-check cached devices whose UUIDs arrive asynchronously.
            if let Ok(addrs) = adapter.device_addresses().await {
                for addr in addrs {
                    let Ok(device) = adapter.device(addr) else {
                        continue;
                    };
                    let uuids = device.uuids().await.ok().flatten().unwrap_or_default();
                    if uuids.contains(&SERVICE_UUID) {
                        let name = device
                            .name()
                            .await
                            .ok()
                            .flatten()
                            .unwrap_or_else(|| "Unknown Watch".to_string());
                        println!("发现手表: {name} ({addr})");
                        found = Some((addr, device));
                        break;
                    }
                }
            }
        }
    }

    let (addr, device) = found.ok_or_else(|| {
        anyhow!("未发现广播 pam-watch 服务 ({SERVICE_UUID}) 的手表，请确认手表 App 已启动 BLE 服务")
    })?;

    println!("正在连接 {addr} 并读取公钥...");
    device.connect().await.context("BLE 连接失败")?;

    let mut pubkey_bytes = None;
    for service in device.services().await? {
        if service.uuid().await.ok() != Some(SERVICE_UUID) {
            continue;
        }
        for ch in service.characteristics().await? {
            if ch.uuid().await.ok() == Some(CHAR_PUBKEY_UUID) {
                pubkey_bytes = Some(ch.read().await.context("读取 PUBKEY 特征失败")?);
                break;
            }
        }
    }
    let _ = device.disconnect().await;

    let spki_der = pubkey_bytes.ok_or_else(|| anyhow!("未找到 PUBKEY 特征值"))?;
    let fp = pubkey_fingerprint(&spki_der);

    println!();
    println!("=====================================");
    println!("  用户:       {user}");
    println!("  手表地址:   {addr}");
    println!("  6 位指纹:   {fp}");
    println!("=====================================");
    print!("请核对 Pixel Watch 屏幕上的 6 位指纹是否一致，确认绑定? [y/N]: ");
    io::stdout().flush()?;

    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        println!("已取消配对。");
        return Ok(());
    }

    fs::create_dir_all(&config_dir)
        .with_context(|| format!("failed to create {}", config_dir.display()))?;
    let _ = fs::set_permissions(&config_dir, fs::Permissions::from_mode(0o755));

    let cfg = SavedConfig {
        device_address: addr.to_string(),
        pubkey_spki_b64: BASE64.encode(&spki_der),
        fingerprint: fp,
        ble_connect_timeout_ms: DEFAULT_BLE_CONNECT_TIMEOUT_MS,
        confirm_timeout_secs: DEFAULT_CONFIRM_TIMEOUT_SECS,
    };
    let out_path = config_dir.join(format!("{user}.toml"));
    fs::write(&out_path, toml::to_string_pretty(&cfg)?)
        .with_context(|| format!("failed to write {} (try sudo)", out_path.display()))?;
    let _ = fs::set_permissions(&out_path, fs::Permissions::from_mode(0o644));

    println!("配对完成！已写入 {}", out_path.display());
    Ok(())
}

fn cmd_status(socket: &PathBuf, config_dir: &PathBuf) -> Result<()> {
    match send_daemon_request(socket, &DaemonRequest::Ping) {
        Ok(DaemonReply::Pong) => println!("pam-watchd: 运行中 ({})", socket.display()),
        Ok(other) => println!("pam-watchd: 异常响应 ({other:?})"),
        Err(err) => println!("pam-watchd: 未连接 ({err})"),
    }

    println!("已配对用户 ({}):", config_dir.display());
    match fs::read_dir(config_dir) {
        Ok(entries) => {
            let mut count = 0;
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) == Some("toml") {
                    if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                        println!("  - {stem}");
                        count += 1;
                    }
                }
            }
            if count == 0 {
                println!("  (暂无)");
            }
        }
        Err(_) => println!("  (目录不存在)"),
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Pair { user, scan_secs } => {
            cmd_pair(cli.config_dir, user.unwrap_or_else(default_user), scan_secs).await
        }
        Commands::Test { user, service } => {
            let user = user.unwrap_or_else(default_user);
            let host = hostname();
            println!("向 pam-watchd 发起测试认证: user={user} service={service} host={host}");
            let reply = send_daemon_request(
                &cli.socket,
                &DaemonRequest::Auth {
                    user,
                    service,
                    host,
                },
            )?;
            println!("结果: {reply:?}");
            Ok(())
        }
        Commands::Status => cmd_status(&cli.socket, &cli.config_dir),
    }
}
