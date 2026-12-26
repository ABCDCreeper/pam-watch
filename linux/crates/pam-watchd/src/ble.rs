use anyhow::{anyhow, Context, Result};
use bluer::gatt::remote::{Characteristic, CharacteristicWriteRequest};
use bluer::gatt::WriteOp;
use bluer::{Adapter, AdapterEvent, Address, Device, Session};
use futures::{pin_mut, StreamExt};
use pam_watch_proto::{
    Challenge, WatchResponse, CHAR_CHALLENGE_UUID, CHAR_RESPONSE_UUID, SERVICE_UUID,
};
use std::str::FromStr;
use std::time::Duration;
use tokio::time::{timeout, Instant};
use tracing::{debug, info, warn};

pub async fn request_watch_approval(
    device_address: &str,
    challenge: &Challenge,
    connect_timeout_ms: u64,
    confirm_timeout_secs: u64,
) -> Result<WatchResponse> {
    let target_addr = Address::from_str(device_address)
        .with_context(|| format!("invalid Bluetooth address: {device_address}"))?;

    let session = Session::new().await.context("failed to open BlueZ session")?;
    let adapter = session
        .default_adapter()
        .await
        .context("no default Bluetooth adapter found")?;
    if !adapter.is_powered().await.unwrap_or(false) {
        adapter.set_powered(true).await.context("failed to power on Bluetooth adapter")?;
    }

    let connect_budget = Duration::from_millis(connect_timeout_ms);
    let device = timeout(connect_budget, find_and_connect(&adapter, target_addr, connect_budget))
        .await
        .map_err(|_| anyhow!("BLE connect timed out after {connect_timeout_ms}ms"))??;

    let result = exchange_challenge(&device, challenge, Duration::from_secs(confirm_timeout_secs)).await;

    // Best-effort disconnect so watch returns to low-power advertising immediately.
    if let Err(err) = device.disconnect().await {
        debug!("BLE disconnect warning: {err}");
    }
    result
}

async fn find_and_connect(adapter: &Adapter, target: Address, budget: Duration) -> Result<Device> {
    let deadline = Instant::now() + budget;

    // Fast path: already known in BlueZ cache.
    if let Ok(device) = adapter.device(target) {
        if device.is_connected().await.unwrap_or(false) {
            debug!("watch {target} already connected");
            return Ok(device);
        }
        if let Ok(()) = device.connect().await {
            info!("connected to cached watch {target}");
            return Ok(device);
        }
        debug!("cached connect to {target} failed; falling back to short scan");
    }

    let discover = adapter
        .discover_devices()
        .await
        .context("failed to start BLE discovery")?;
    pin_mut!(discover);

    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let next = timeout(remaining, discover.next()).await;
        let Some(evt) = next.ok().flatten() else {
            break;
        };
        if let AdapterEvent::DeviceAdded(addr) = evt {
            if addr != target {
                continue;
            }
            let device = adapter.device(addr)?;
            device.connect().await.context("BLE connect failed")?;
            info!("discovered and connected to watch {addr}");
            return Ok(device);
        }
    }

    Err(anyhow!("watch {target} not reachable within {}ms", budget.as_millis()))
}

async fn find_characteristics(device: &Device) -> Result<(Characteristic, Characteristic)> {
    let mut challenge_char = None;
    let mut response_char = None;

    for service in device.services().await.context("failed to enumerate GATT services")? {
        if service.uuid().await.ok() != Some(SERVICE_UUID) {
            continue;
        }
        for ch in service
            .characteristics()
            .await
            .context("failed to enumerate GATT characteristics")?
        {
            match ch.uuid().await.ok() {
                Some(u) if u == CHAR_CHALLENGE_UUID => challenge_char = Some(ch),
                Some(u) if u == CHAR_RESPONSE_UUID => response_char = Some(ch),
                _ => {}
            }
        }
    }

    match (challenge_char, response_char) {
        (Some(c), Some(r)) => Ok((c, r)),
        _ => Err(anyhow!("pam-watch GATT service/characteristics not found on watch")),
    }
}

async fn exchange_challenge(
    device: &Device,
    challenge: &Challenge,
    confirm_timeout: Duration,
) -> Result<WatchResponse> {
    let (challenge_char, response_char) = find_characteristics(device).await?;

    // Subscribe to notifications BEFORE writing challenge so immediate `locked` replies are not missed.
    let notify_stream = response_char
        .notify()
        .await
        .context("failed to subscribe to RESPONSE notifications")?;
    pin_mut!(notify_stream);

    let payload = serde_json::to_vec(challenge).context("failed to serialize challenge")?;
    let write_req = CharacteristicWriteRequest {
        op_type: WriteOp::Request,
        ..Default::default()
    };
    challenge_char
        .write_ext(&payload, &write_req)
        .await
        .context("failed to write CHALLENGE characteristic")?;
    info!(id = %challenge.id, service = %challenge.service, "challenge sent to watch");

    let deadline = Instant::now() + confirm_timeout;
    let mut buffer = Vec::new();
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match timeout(remaining, notify_stream.next()).await {
            Ok(Some(chunk)) => {
                // Support either single-packet JSON or chunked notifications across small MTUs.
                if let Ok(resp) = serde_json::from_slice::<WatchResponse>(&chunk) {
                    if resp.id == challenge.id {
                        return Ok(resp);
                    }
                    warn!(expected = %challenge.id, got = %resp.id, "ignoring mismatched response id");
                    continue;
                }
                buffer.extend_from_slice(&chunk);
                if let Ok(resp) = serde_json::from_slice::<WatchResponse>(&buffer) {
                    buffer.clear();
                    if resp.id == challenge.id {
                        return Ok(resp);
                    }
                } else if buffer.len() > 4096 {
                    buffer.clear();
                }
            }
            Ok(None) => return Err(anyhow!("watch disconnected before replying")),
            Err(_) => {
                return Ok(WatchResponse {
                    v: challenge.v,
                    id: challenge.id.clone(),
                    status: pam_watch_proto::WatchStatus::Timeout,
                    sig: None,
                });
            }
        }
    }

    Ok(WatchResponse {
        v: challenge.v,
        id: challenge.id.clone(),
        status: pam_watch_proto::WatchStatus::Timeout,
        sig: None,
    })
}
