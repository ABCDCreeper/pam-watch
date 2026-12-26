# pam-watch Design Spec (Wear OS 7.1 + Arch Linux PAM over BLE)

## Goal
Use a Pixel Watch 3 (Wear OS 7.1, API 37.2) as a standalone, hardware-backed, touch-or-gesture-confirmed PAM authenticator for Arch Linux (`sudo`, `polkit-1`, GNOME `gdm-password`) over Bluetooth Low Energy (BLE), with zero phone dependency.

## User-Approved Requirements
- **Transport**: BLE direct (Watch = GATT Server / Peripheral, Arch Linux = BLE Central).
- **Confirmation timeout**: `15` seconds (Watch UI countdown and Linux daemon wait).
- **BLE connect fast-fail timeout**: `3` seconds (immediate fallback to password when watch is unreachable).
- **Watch UI**: Wear Compose **Material 3** (`androidx.wear.compose:compose-material3:1.7.2`), dark AMOLED theme, circular 15s countdown progress indicator, displaying service (`sudo` / `polkit-1` / `gdm-password`), host, and user.
- **Interaction**:
  - **Tap OR Double Pinch** (`OneHandedGestureAction.Primary`) → Approve and sign.
  - **Tap OR Wrist Turn** (`OneHandedGestureAction.Dismiss`) → Deny.
- **Locked watch policy**: **Strictly forbid approval when the watch is locked**:
  - Check `KeyguardManager.isDeviceLocked` on challenge receipt and again before signing.
  - If locked, immediately return `status: "locked"` and do **not** wake/launch the prompt.
  - Never call `setShowWhenLocked(true)` on `AuthPromptActivity`.
  - Generate the Android Keystore ECDSA P-256 key with `.setUnlockedDeviceRequired(true)`.
- **Arch Linux PAM targets**: `sudo`, `polkit-1`, GNOME `gdm-password`, all configured as `sufficient` before `system-auth` / `system-local-login` for safe password fallback.
- **Safety**: Do **not** modify `/etc/pam.d/*` automatically during build/install; provide deploy scripts and exact snippets with backup/root-terminal warnings.

## Shared BLE Wire Protocol
- **Service UUID**: `7a4b9c10-3e2d-4f8a-9b1c-5d6e7f8a9b01`
- **Characteristics**:
  - `PUBKEY` (`7a4b9c10-3e2d-4f8a-9b1c-5d6e7f8a9b02`, Read): Raw X.509 SPKI DER bytes of the watch's ECDSA P-256 public key.
  - `CHALLENGE` (`7a4b9c10-3e2d-4f8a-9b1c-5d6e7f8a9b03`, Write with response): UTF-8 JSON:
    `{"v":1,"id":"<uuid-v4>","nonce":"<64-hex>","ts":<unix_secs>,"timeout_s":15,"service":"<svc>","user":"<user>","host":"<host>"}`
  - `RESPONSE` (`7a4b9c10-3e2d-4f8a-9b1c-5d6e7f8a9b04`, Notify, with CCCD `00002902-0000-1000-8000-00805f9b34fb`): UTF-8 JSON:
    `{"v":1,"id":"<uuid-v4>","status":"approved"|"denied"|"locked"|"timeout"|"error","sig":"<base64-asn1-der-ecdsa-sig>"}` (`sig` omitted unless `status == "approved"`).
- **Canonical Signed Payload** (UTF-8, signed with `SHA256withECDSA`, verified with `p256::ecdsa::VerifyingKey`):
  `pam-watch-v1\n{id}\n{nonce}\n{ts}\n{service}\n{user}\n{host}`
- **6-Digit Public Key Fingerprint**:
  `SHA-256(spki_der)[0..4]` as big-endian `u32`, modulo `1_000_000`, zero-padded to 6 decimal digits (`%06d`).
- **Timestamp skew window**: `±30` seconds.

## Architecture
### `linux/` (Rust workspace)
- `crates/pam-watch-proto`: Shared constants, wire types, canonical payload, fingerprint, and ECDSA P-256 verification.
- `crates/pam-watchd`: systemd daemon exposing `/run/pam-watch/daemon.sock` (`0666`), loading `/etc/pam-watch/<user>.toml`, speaking BLE Central via BlueZ (`bluer`), and verifying responses.
- `crates/pam-watch-ctl`: CLI for `pair`, `test`, and `status`.
- `crates/pam-watch-pam`: `cdylib` producing `libpam_watch.so` implementing `pam_sm_authenticate` and `pam_sm_setcred`.
- `deploy/`: `pam-watchd.service` and `install.sh`.

### `watch-app/` (Wear OS 7.1, Kotlin, Jetpack Compose Material 3 1.7.2)
- `protocol/AuthProtocol.kt`: UUIDs, JSON payloads, canonical payload, fingerprint.
- `crypto/WatchKeyManager.kt`: `AndroidKeyStore` ECDSA P-256 key (`setUnlockedDeviceRequired(true)`).
- `ble/PamGattService.kt`: Foreground service (`connectedDevice`) running `BluetoothGattServer` + `BluetoothLeAdvertiser` (`ADVERTISE_MODE_LOW_POWER`).
- `ui/theme/PamWatchTheme.kt`: Dark AMOLED Wear Compose Material 3 theme.
- `ui/AuthPromptActivity.kt`: 15s countdown confirmation screen with `OneHandedGestureAction.Primary` (Double Pinch + Tap) and `OneHandedGestureAction.Dismiss` (Wrist Turn + Tap), haptic feedback, and no `setShowWhenLocked(true)`.
- `ui/MainActivity.kt`: Runtime permissions, BLE service toggle, 6-digit fingerprint display, and local prompt test button.

## Security Model
- Private key never leaves `AndroidKeyStore` and requires an unlocked watch (`setUnlockedDeviceRequired(true)`).
- Per-request 32-byte random nonce + timestamp (`±30s`) + bound service/user/host prevents replay and cross-service signature reuse.
- TOFU pairing verifies matching 6-digit SHA-256 fingerprint before writing `/etc/pam-watch/<user>.toml` (root-owned).
- PAM integration uses `sufficient` so lockouts are impossible if the watch is locked, disconnected, denied, or timed out.
