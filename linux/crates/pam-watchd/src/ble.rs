use anyhow::{anyhow, Context, Result};
use bluer::gatt::remote::{Characteristic, CharacteristicWriteRequest};
use bluer::gatt::WriteOp;
use bluer::{Adapter, AdapterEvent, Address, Device, DiscoveryFilter, DiscoveryTransport, Session};
use futures::{pin_mut, StreamExt};
use pam_watch_proto::{
    Challenge, WatchResponse, WatchStatus, CHAR_CHALLENGE_UUID, CHAR_RESPONSE_UUID, SERVICE_UUID,
};
use std::str::FromStr;
use std::time::Duration;
use tokio::time::{timeout, Instant};
use tracing::{debug, info, warn};

const MANUFACTURER_ID_PAM_WATCH: u16 = 0xFFFF;

pub async fn request_watch_approval(
    device_address: &str,
    expected_fingerprint: &str,
    challenge: &Challenge,
    connect_timeout_ms: u64,
    confirm_timeout_secs: u64,
) -> Result<WatchResponse> {
    let target_addr = Address::from_str(device_address).ok();

    let session = Session::new().await.context("failed to open BlueZ session")?;
    let adapter = session
        .default_adapter()
        .await
        .context("no default Bluetooth adapter found")?;
    if !adapter.is_powered().await.unwrap_or(false) {
        adapter
            .set_powered(true)
            .await
            .context("failed to power on Bluetooth adapter")?;
    }

    let connect_budget = Duration::from_millis(connect_timeout_ms.max(3000));
    let device = timeout(
        connect_budget,
        find_and_connect(&adapter, target_addr, expected_fingerprint, connect_budget),
    )
    .await
    .map_err(|_| anyhow!("BLE connect timed out after {}ms", connect_budget.as_millis()))??;

    let result = exchange_challenge(
        &device,
        challenge,
        Duration::from_secs(confirm_timeout_secs),
    )
    .await;

    // Best-effort disconnect so watch immediately restarts advertising.
    if let Err(err) = device.disconnect().await {
        debug!("BLE disconnect warning: {err}");
    }
    result
}

async fn device_matches_service(device: &Device, expected_fp: &str) -> (bool, bool) {
    let uuids = device.uuids().await.ok().flatten().unwrap_or_default();
    if !uuids.contains(&SERVICE_UUID) {
        return (false, false);
    }
    let fp_match = device
        .manufacturer_data()
        .await
        .ok()
        .flatten()
        .and_then(|m| m.get(&MANUFACTURER_ID_PAM_WATCH).cloned())
        .map(|bytes| bytes == expected_fp.as_bytes())
        .unwrap_or(false);
    (true, fp_match)
}

async fn try_connect_device(device: &Device, addr: Address, per_try: Duration) -> bool {
    if device.is_connected().await.unwrap_or(false) {
        debug!("watch {addr} already connected");
        return true;
    }
    matches!(timeout(per_try, device.connect()).await, Ok(Ok(())))
}

async fn find_and_connect(
    adapter: &Adapter,
    target: Option<Address>,
    expected_fp: &str,
    budget: Duration,
) -> Result<Device> {
    let deadline = Instant::now() + budget;

    // Fast path 1: try the last known MAC quickly (1200ms).
    if let Some(addr) = target {
        if let Ok(device) = adapter.device(addr) {
            if try_connect_device(&device, addr, Duration::from_millis(1200)).await {
                info!("connected to cached watch {addr}");
                return Ok(device);
            }
            debug!("cached connect to {addr} failed; scanning by SERVICE_UUID (RPA rotation?)");
        }
    }

    // Fast path 2: check any already-cached device advertising SERVICE_UUID.
    if let Ok(addrs) = adapter.device_addresses().await {
        let mut fallback = None;
        for addr in addrs {
            let Ok(device) = adapter.device(addr) else {
                continue;
            };
            let (has_svc, fp_match) = device_matches_service(&device, expected_fp).await;
            if !has_svc {
                continue;
            }
            if fp_match {
                if try_connect_device(&device, addr, Duration::from_millis(1800)).await {
                    info!("connected to cached watch {addr} matched by fingerprint");
                    return Ok(device);
                }
            } else if fallback.is_none() {
                fallback = Some((addr, device));
            }
        }
        if let Some((addr, device)) = fallback {
            if try_connect_device(&device, addr, Duration::from_millis(1800)).await {
                info!("connected to cached watch {addr} matched by SERVICE_UUID");
                return Ok(device);
            }
        }
    }

    // Active LE discovery: handles Pixel Watch BLE RPA MAC rotation.
    let filter = DiscoveryFilter {
        transport: DiscoveryTransport::Le,
        duplicate_data: true,
        ..Default::default()
    };
    let _ = adapter.set_discovery_filter(filter).await;

    let discover = adapter
        .discover_devices()
        .await
        .context("failed to start BLE discovery")?;
    pin_mut!(discover);

    let mut fallback_candidate: Option<(Address, Device)> = None;

    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let next = timeout(remaining.min(Duration::from_millis(400)), discover.next()).await;
        if let Ok(Some(AdapterEvent::DeviceAdded(addr))) = next {
            let Ok(device) = adapter.device(addr) else {
                continue;
            };
            let (has_svc, fp_match) = device_matches_service(&device, expected_fp).await;
            if !has_svc && Some(addr) != target {
                continue;
            }
            if fp_match || Some(addr) == target {
                if try_connect_device(&device, addr, remaining.min(Duration::from_millis(2500))).await {
                    info!("discovered and connected to watch {addr} (fp_match={fp_match})");
                    return Ok(device);
                }
            } else if fallback_candidate.is_none() {
                fallback_candidate = Some((addr, device));
            }
        }

        // Re-check cached devices whose UUIDs/manufacturer data arrived asynchronously after DeviceAdded.
        if let Ok(addrs) = adapter.device_addresses().await {
            for addr in addrs {
                let Ok(device) = adapter.device(addr) else {
                    continue;
                };
                let (has_svc, fp_match) = device_matches_service(&device, expected_fp).await;
                if has_svc && fp_match {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if try_connect_device(&device, addr, rem.min(Duration::from_millis(2500))).await {
                        info!("connected to watch {addr} after async adv data (fp_match=true)");
                        return Ok(device);
                    }
                } else if has_svc && fallback_candidate.is_none() {
                    fallback_candidate = Some((addr, device));
                }
            }
        }
    }

    if let Some((addr, device)) = fallback_candidate {
        if try_connect_device(&device, addr, Duration::from_millis(2000)).await {
            info!("connected to fallback watch {addr} matched by SERVICE_UUID");
            return Ok(device);
        }
    }

    Err(anyhow!(
        "watch not reachable within {}ms (checked cached MAC and SERVICE_UUID scan)",
        budget.as_millis()
    ))
}

async fn find_characteristics(device: &Device) -> Result<(Characteristic, Characteristic)> {
    let mut challenge_char = None;
    let mut response_char = None;

    for service in device
        .services()
        .await
        .context("failed to enumerate GATT services")?
    {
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

fn try_parse_response(buffer: &[u8]) -> Option<WatchResponse> {
    let text = std::str::from_utf8(buffer).ok()?;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(resp) = serde_json::from_str::<WatchResponse>(trimmed) {
            return Some(resp);
        }
    }
    serde_json::from_str::<WatchResponse>(text.trim()).ok()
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
                if let Some(resp) = try_parse_response(&chunk) {
                    if resp.id == challenge.id {
                        return Ok(resp);
                    }
                    warn!(expected = %challenge.id, got = %resp.id, "ignoring mismatched response id");
                    continue;
                }
                buffer.extend_from_slice(&chunk);
                if let Some(resp) = try_parse_response(&buffer) {
                    buffer.clear();
                    if resp.id == challenge.id {
                        return Ok(resp);
                    }
                    warn!(expected = %challenge.id, got = %resp.id, "ignoring mismatched chunked response id");
                } else if buffer.len() > 4096 {
                    buffer.clear();
                }
            }
            Ok(None) => return Err(anyhow!("watch disconnected before replying")),
            Err(_) => {
                return Ok(WatchResponse {
                    v: challenge.v,
                    id: challenge.id.clone(),
                    status: WatchStatus::Timeout,
                    sig: None,
                });
            }
        }
    }

    Ok(WatchResponse {
        v: challenge.v,
        id: challenge.id.clone(),
        status: WatchStatus::Timeout,
        sig: None,
    })
}
