use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use bluer::{AdapterEvent, DiscoveryFilter, DiscoveryTransport, Session};
use clap::{Parser, Subcommand};
use futures::{pin_mut, StreamExt};
use pam_watch_proto::{
    keyring_cred_name, pubkey_fingerprint, DaemonReply, DaemonRequest, CHAR_PUBKEY_UUID,
    DEFAULT_BLE_CONNECT_TIMEOUT_MS, DEFAULT_CONFIG_DIR, DEFAULT_CONFIRM_TIMEOUT_SECS,
    DEFAULT_SOCKET_PATH, SERVICE_UUID,
};
use serde::Serialize;
use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr;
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
    /// Seal the user's Linux/keyring password with TPM2 so first-boot watch login unlocks the keyring.
    SealKeyring {
        #[arg(long)]
        user: Option<String>,
    },
    /// Remove the TPM2-sealed keyring password for the user.
    RemoveKeyring {
        #[arg(long)]
        user: Option<String>,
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

fn zero_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { ptr::write_volatile(b, 0) };
    }
}

struct TermiosGuard {
    fd: libc::c_int,
    orig: libc::termios,
}

impl Drop for TermiosGuard {
    fn drop(&mut self) {
        unsafe {
            libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
        }
    }
}

fn read_password(prompt: &str) -> Result<String> {
    print!("{prompt}");
    io::stdout().flush()?;

    let fd = libc::STDIN_FILENO;
    let is_tty = unsafe { libc::isatty(fd) } == 1;
    let _guard = if is_tty {
        let mut orig = unsafe { std::mem::zeroed::<libc::termios>() };
        if unsafe { libc::tcgetattr(fd, &mut orig) } != 0 {
            return Err(anyhow!("failed to read terminal attributes"));
        }
        let mut no_echo = orig;
        no_echo.c_lflag &= !libc::ECHO;
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &no_echo) } != 0 {
            return Err(anyhow!("failed to disable terminal echo"));
        }
        Some(TermiosGuard { fd, orig })
    } else {
        None
    };

    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    if is_tty {
        println!();
    }
    let trimmed = line.trim_end_matches(&['\r', '\n'][..]).to_string();
    unsafe { zero_bytes(line.as_bytes_mut()) };
    Ok(trimmed)
}

fn validate_username(user: &str) -> Result<()> {
    if user.is_empty()
        || user.len() > 64
        || !user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        || user.contains("..")
    {
        return Err(anyhow!("invalid username: {user:?}"));
    }
    Ok(())
}

fn cmd_seal_keyring(config_dir: &Path, user: String) -> Result<()> {
    validate_username(&user)?;
    if !Path::new("/dev/tpmrm0").exists() {
        return Err(anyhow!("未检测到 TPM 2.0 设备 (/dev/tpmrm0)"));
    }
    if Command::new("systemd-creds").arg("--version").output().is_err() {
        return Err(anyhow!("未找到 systemd-creds 命令"));
    }

    let mut pw1 = read_password(&format!("请输入用户 {user} 的登录/钥匙串密码: "))?;
    if pw1.is_empty() {
        return Err(anyhow!("密码不能为空"));
    }
    let mut pw2 = read_password("请再次输入以确认: ")?;
    if pw1 != pw2 {
        unsafe {
            zero_bytes(pw1.as_bytes_mut());
            zero_bytes(pw2.as_bytes_mut());
        }
        return Err(anyhow!("两次输入的密码不一致"));
    }
    unsafe { zero_bytes(pw2.as_bytes_mut()) };

    fs::create_dir_all(config_dir)
        .with_context(|| format!("failed to create {} (try sudo)", config_dir.display()))?;
    let _ = fs::set_permissions(config_dir, fs::Permissions::from_mode(0o755));

    let cred_path = config_dir.join(format!("{user}.keyring.cred"));
    let cred_name = keyring_cred_name(&user);

    let mut child = Command::new("systemd-creds")
        .args([
            "encrypt",
            "--with-key=tpm2",
            "--tpm2-pcrs=",
            "--name",
            &cred_name,
            "-",
        ])
        .arg(&cred_path)
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed to run systemd-creds encrypt")?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(pw1.as_bytes())?;
        stdin.flush()?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        unsafe { zero_bytes(pw1.as_bytes_mut()) };
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(anyhow!("TPM2 加密封存失败: {}", stderr.trim()));
    }
    fs::set_permissions(&cred_path, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("failed to chmod 600 {}", cred_path.display()))?;

    // Immediately verify round-trip TPM2 decryption before declaring success.
    let verify = Command::new("systemd-creds")
        .args(["decrypt", "--name", &cred_name, "--newline=no"])
        .arg(&cred_path)
        .arg("-")
        .output()
        .context("failed to verify TPM2 decryption")?;
    let mut decrypted = verify.stdout;
    let ok = verify.status.success() && decrypted.as_slice() == pw1.as_bytes();
    zero_bytes(&mut decrypted);
    unsafe { zero_bytes(pw1.as_bytes_mut()) };

    if !ok {
        let _ = fs::remove_file(&cred_path);
        return Err(anyhow!("TPM2 解密校验失败，已清理密文文件"));
    }

    println!("已使用 TPM2 硬件封存并校验成功: {}", cred_path.display());
    println!("权限已设为 0600（仅 root 可读），磁盘无明文密码。");
    println!("以后开机首次登录用手表批准时，pam-watchd 将自动解封并解锁 GNOME 钥匙串。");
    Ok(())
}

fn cmd_remove_keyring(config_dir: &Path, user: String) -> Result<()> {
    validate_username(&user)?;
    let cred_path = config_dir.join(format!("{user}.keyring.cred"));
    if cred_path.exists() {
        fs::remove_file(&cred_path)
            .with_context(|| format!("failed to remove {} (try sudo)", cred_path.display()))?;
        println!("已删除 TPM2 钥匙串密文: {}", cred_path.display());
    } else {
        println!("未找到 {}，无需删除。", cred_path.display());
    }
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
                        let cred = config_dir.join(format!("{stem}.keyring.cred"));
                        let kr = if cred.exists() {
                            "TPM2 keyring: enabled"
                        } else {
                            "TPM2 keyring: not configured"
                        };
                        println!("  - {stem} ({kr})");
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
            match reply {
                DaemonReply::Approved {
                    keyring_secret: Some(_),
                } => println!("结果: Approved (keyring_secret: <redacted>)"),
                other => println!("结果: {other:?}"),
            }
            Ok(())
        }
        Commands::SealKeyring { user } => {
            cmd_seal_keyring(&cli.config_dir, user.unwrap_or_else(default_user))
        }
        Commands::RemoveKeyring { user } => {
            cmd_remove_keyring(&cli.config_dir, user.unwrap_or_else(default_user))
        }
        Commands::Status => cmd_status(&cli.socket, &cli.config_dir),
    }
}
