mod ble;
mod config;

use anyhow::{Context, Result};
use pam_watch_proto::{
    hex_encode, verify_signature, Challenge, DaemonReply, DaemonRequest, WatchStatus,
    DEFAULT_CONFIG_DIR, DEFAULT_SOCKET_PATH, PROTOCOL_VERSION,
};
use rand::RngCore;
use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tracing::{error, info, warn};
use uuid::Uuid;

struct DaemonState {
    config_dir: PathBuf,
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn parse_args() -> (PathBuf, PathBuf) {
    let mut socket = PathBuf::from(DEFAULT_SOCKET_PATH);
    let mut config_dir = PathBuf::from(DEFAULT_CONFIG_DIR);
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--socket" => {
                if let Some(v) = args.next() {
                    socket = PathBuf::from(v);
                }
            }
            "--config-dir" => {
                if let Some(v) = args.next() {
                    config_dir = PathBuf::from(v);
                }
            }
            _ => {}
        }
    }
    (socket, config_dir)
}

fn prepare_socket(socket_path: &Path) -> Result<UnixListener> {
    if let Some(parent) = socket_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create socket dir {}", parent.display()))?;
    }
    if socket_path.exists() {
        fs::remove_file(socket_path)
            .with_context(|| format!("failed to remove stale socket {}", socket_path.display()))?;
    }
    let listener = UnixListener::bind(socket_path)
        .with_context(|| format!("failed to bind {}", socket_path.display()))?;
    // Allow unprivileged PAM callers (sudo/polkit/gdm-password) to connect to the daemon.
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o666))
        .with_context(|| format!("failed to chmod {}", socket_path.display()))?;
    Ok(listener)
}

async fn handle_auth(config_dir: &Path, user: String, service: String, host: String) -> DaemonReply {
    let cfg = match config::load_user_config(config_dir, &user) {
        Ok(c) => c,
        Err(err) => {
            warn!(%user, "no watch config loaded: {err}");
            return DaemonReply::Unavailable {
                reason: format!("user {user} not paired"),
            };
        }
    };

    let spki_der = match cfg.pubkey_spki_der() {
        Ok(b) => b,
        Err(err) => {
            error!(%user, "invalid stored public key: {err}");
            return DaemonReply::Unavailable {
                reason: "invalid stored public key".to_string(),
            };
        }
    };

    let mut nonce_bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let challenge = Challenge {
        v: PROTOCOL_VERSION,
        id: Uuid::new_v4().to_string(),
        nonce: hex_encode(&nonce_bytes),
        ts: unix_now(),
        timeout_s: cfg.confirm_timeout_secs,
        service,
        user: user.clone(),
        host,
    };

    let response = match ble::request_watch_approval(
        &cfg.device_address,
        &cfg.fingerprint,
        &challenge,
        cfg.ble_connect_timeout_ms,
        cfg.confirm_timeout_secs,
    )
    .await
    {
        Ok(r) => r,
        Err(err) => {
            warn!(%user, "BLE auth unavailable: {err:#}");
            return DaemonReply::Unavailable {
                reason: err.to_string(),
            };
        }
    };

    match response.status {
        WatchStatus::Approved => {
            let Some(sig) = response.sig.as_deref() else {
                warn!(%user, "watch replied approved without signature");
                return DaemonReply::Unavailable {
                    reason: "missing signature".to_string(),
                };
            };
            match verify_signature(&spki_der, &challenge, sig, unix_now()) {
                Ok(()) => {
                    info!(%user, id = %challenge.id, service = %challenge.service, "watch auth approved");
                    DaemonReply::Approved
                }
                Err(err) => {
                    warn!(%user, id = %challenge.id, "signature verification failed: {err}");
                    DaemonReply::Unavailable {
                        reason: format!("signature verification failed: {err}"),
                    }
                }
            }
        }
        WatchStatus::Denied => {
            info!(%user, id = %challenge.id, "watch auth denied by user");
            DaemonReply::Denied
        }
        WatchStatus::Locked => {
            info!(%user, id = %challenge.id, "watch auth refused because watch is locked");
            DaemonReply::Locked
        }
        WatchStatus::Timeout => {
            info!(%user, id = %challenge.id, "watch auth timed out");
            DaemonReply::Timeout
        }
        WatchStatus::Error => {
            warn!(%user, id = %challenge.id, "watch reported internal error");
            DaemonReply::Unavailable {
                reason: "watch reported error".to_string(),
            }
        }
    }
}

async fn handle_client(stream: UnixStream, state: Arc<DaemonState>) {
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);
    let mut line = String::new();
    if reader.read_line(&mut line).await.is_err() || line.trim().is_empty() {
        return;
    }

    let reply = match serde_json::from_str::<DaemonRequest>(&line) {
        Ok(DaemonRequest::Ping) => DaemonReply::Pong,
        Ok(DaemonRequest::Auth {
            user,
            service,
            host,
        }) => handle_auth(&state.config_dir, user, service, host).await,
        Err(err) => DaemonReply::Unavailable {
            reason: format!("malformed request: {err}"),
        },
    };

    if let Ok(mut out) = serde_json::to_vec(&reply) {
        out.push(b'\n');
        let _ = writer.write_all(&out).await;
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let (socket_path, config_dir) = parse_args();
    let listener = prepare_socket(&socket_path)?;
    let state = Arc::new(DaemonState { config_dir });

    info!(socket = %socket_path.display(), "pam-watchd listening");

    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let state = Arc::clone(&state);
                tokio::spawn(handle_client(stream, state));
            }
            Err(err) => error!("accept error: {err}"),
        }
    }
}
