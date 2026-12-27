use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{DerSignature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const PROTOCOL_VERSION: u8 = 1;
pub const DEFAULT_CONFIRM_TIMEOUT_SECS: u64 = 15;
pub const DEFAULT_BLE_CONNECT_TIMEOUT_MS: u64 = 5000;
pub const MAX_TIMESTAMP_SKEW_SECS: i64 = 30;

pub const SERVICE_UUID: Uuid = uuid::uuid!("7a4b9c10-3e2d-4f8a-9b1c-5d6e7f8a9b01");
pub const CHAR_PUBKEY_UUID: Uuid = uuid::uuid!("7a4b9c10-3e2d-4f8a-9b1c-5d6e7f8a9b02");
pub const CHAR_CHALLENGE_UUID: Uuid = uuid::uuid!("7a4b9c10-3e2d-4f8a-9b1c-5d6e7f8a9b03");
pub const CHAR_RESPONSE_UUID: Uuid = uuid::uuid!("7a4b9c10-3e2d-4f8a-9b1c-5d6e7f8a9b04");

pub const DEFAULT_SOCKET_PATH: &str = "/run/pam-watch/daemon.sock";
pub const DEFAULT_CONFIG_DIR: &str = "/etc/pam-watch";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Challenge {
    pub v: u8,
    pub id: String,
    pub nonce: String,
    pub ts: i64,
    pub timeout_s: u64,
    pub service: String,
    pub user: String,
    pub host: String,
}

impl Challenge {
    pub fn canonical_payload(&self) -> Vec<u8> {
        format!(
            "pam-watch-v1\n{}\n{}\n{}\n{}\n{}\n{}",
            self.id, self.nonce, self.ts, self.service, self.user, self.host
        )
        .into_bytes()
    }

    pub fn is_timestamp_valid(&self, now_ts: i64) -> bool {
        (now_ts - self.ts).abs() <= MAX_TIMESTAMP_SKEW_SECS
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchStatus {
    Approved,
    Denied,
    Locked,
    Timeout,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchResponse {
    pub v: u8,
    pub id: String,
    pub status: WatchStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DaemonRequest {
    Auth {
        user: String,
        service: String,
        host: String,
    },
    Ping,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DaemonReply {
    Approved {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        keyring_secret: Option<String>,
    },
    Denied,
    Locked,
    Timeout,
    Unavailable { reason: String },
    Pong,
}

/// Returns the `systemd-creds` credential name used for a user's TPM2-sealed keyring password.
pub fn keyring_cred_name(user: &str) -> String {
    format!("pam-watch-keyring-{user}")
}

/// Returns true for desktop/login PAM services that should unlock the login keyring.
pub fn is_login_service(service: &str) -> bool {
    matches!(
        service,
        "gdm-password" | "sddm" | "login" | "lightdm" | "greetd" | "system-local-login"
    )
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum VerifyError {
    #[error("challenge version mismatch: got {0}, expected {PROTOCOL_VERSION}")]
    InvalidVersion(u8),
    #[error("challenge timestamp skew exceeds {MAX_TIMESTAMP_SKEW_SECS}s")]
    TimestampOutOfWindow,
    #[error("invalid SPKI DER public key: {0}")]
    InvalidPublicKey(String),
    #[error("invalid base64 signature: {0}")]
    InvalidSignatureEncoding(String),
    #[error("invalid DER ECDSA signature: {0}")]
    InvalidSignatureFormat(String),
    #[error("signature verification failed")]
    SignatureMismatch,
}

/// Computes the 6-digit pairing fingerprint from an X.509 SPKI DER public key:
/// `SHA-256(spki_der)[0..4]` as big-endian `u32`, modulo `1_000_000`, zero-padded.
pub fn pubkey_fingerprint(spki_der: &[u8]) -> String {
    let digest = Sha256::digest(spki_der);
    let prefix = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
    format!("{:06}", prefix % 1_000_000)
}

/// Verifies a watch's base64-encoded ASN.1 DER ECDSA P-256 signature over `challenge.canonical_payload()`.
pub fn verify_signature(
    spki_der: &[u8],
    challenge: &Challenge,
    sig_b64: &str,
    now_ts: i64,
) -> Result<(), VerifyError> {
    if challenge.v != PROTOCOL_VERSION {
        return Err(VerifyError::InvalidVersion(challenge.v));
    }
    if !challenge.is_timestamp_valid(now_ts) {
        return Err(VerifyError::TimestampOutOfWindow);
    }
    let verifying_key = VerifyingKey::from_public_key_der(spki_der)
        .map_err(|e| VerifyError::InvalidPublicKey(e.to_string()))?;
    let sig_bytes = BASE64
        .decode(sig_b64.trim())
        .map_err(|e| VerifyError::InvalidSignatureEncoding(e.to_string()))?;
    let signature = DerSignature::from_bytes(&sig_bytes)
        .map_err(|e| VerifyError::InvalidSignatureFormat(e.to_string()))?;
    let payload = challenge.canonical_payload();
    verifying_key
        .verify(&payload, &signature)
        .map_err(|_| VerifyError::SignatureMismatch)
}

/// Encodes raw bytes as hex (lowercase).
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::SigningKey;
    use p256::pkcs8::EncodePublicKey;
    use rand_core::OsRng;

    fn sample_challenge() -> Challenge {
        Challenge {
            v: PROTOCOL_VERSION,
            id: "11111111-2222-4333-8444-555555555555".to_string(),
            nonce: "0123456789abcdef".repeat(4),
            ts: 1_798_282_800,
            timeout_s: DEFAULT_CONFIRM_TIMEOUT_SECS,
            service: "sudo".to_string(),
            user: "creeper".to_string(),
            host: "archlinux".to_string(),
        }
    }

    #[test]
    fn canonical_payload_exact_format() {
        let c = sample_challenge();
        let expected = concat!(
            "pam-watch-v1\n",
            "11111111-2222-4333-8444-555555555555\n",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
            "1798282800\n",
            "sudo\n",
            "creeper\n",
            "archlinux"
        );
        assert_eq!(c.canonical_payload(), expected.as_bytes());
    }

    #[test]
    fn fingerprint_deterministic_vector() {
        // Known input matched byte-for-byte in AuthProtocolTest.kt
        let input = b"pam-watch-fingerprint-test-vector";
        // SHA-256 computed independently below; assert exact 6-digit string
        let digest = Sha256::digest(input);
        let expected_num = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 1_000_000;
        let fp = pubkey_fingerprint(input);
        assert_eq!(fp.len(), 6);
        assert!(fp.chars().all(|ch| ch.is_ascii_digit()));
        assert_eq!(fp, format!("{expected_num:06}"));
    }

    #[test]
    fn verify_valid_der_signature() {
        let sk = SigningKey::random(&mut OsRng);
        let vk = VerifyingKey::from(&sk);
        let spki_der = vk.to_public_key_der().unwrap();
        let c = sample_challenge();
        let sig: DerSignature = sk.sign(&c.canonical_payload());
        let sig_b64 = BASE64.encode(sig.as_bytes());

        assert_eq!(verify_signature(spki_der.as_bytes(), &c, &sig_b64, c.ts), Ok(()));
        assert_eq!(
            verify_signature(spki_der.as_bytes(), &c, &sig_b64, c.ts + MAX_TIMESTAMP_SKEW_SECS),
            Ok(())
        );
        assert_eq!(
            verify_signature(spki_der.as_bytes(), &c, &sig_b64, c.ts - MAX_TIMESTAMP_SKEW_SECS),
            Ok(())
        );
    }

    #[test]
    fn reject_tampered_service_or_nonce() {
        let sk = SigningKey::random(&mut OsRng);
        let vk = VerifyingKey::from(&sk);
        let spki_der = vk.to_public_key_der().unwrap();
        let c = sample_challenge();
        let sig: DerSignature = sk.sign(&c.canonical_payload());
        let sig_b64 = BASE64.encode(sig.as_bytes());

        let mut tampered_service = c.clone();
        tampered_service.service = "polkit-1".to_string();
        assert_eq!(
            verify_signature(spki_der.as_bytes(), &tampered_service, &sig_b64, c.ts),
            Err(VerifyError::SignatureMismatch)
        );

        let mut tampered_nonce = c.clone();
        tampered_nonce.nonce = "f".repeat(64);
        assert_eq!(
            verify_signature(spki_der.as_bytes(), &tampered_nonce, &sig_b64, c.ts),
            Err(VerifyError::SignatureMismatch)
        );
    }

    #[test]
    fn reject_expired_timestamp() {
        let sk = SigningKey::random(&mut OsRng);
        let vk = VerifyingKey::from(&sk);
        let spki_der = vk.to_public_key_der().unwrap();
        let c = sample_challenge();
        let sig: DerSignature = sk.sign(&c.canonical_payload());
        let sig_b64 = BASE64.encode(sig.as_bytes());

        assert_eq!(
            verify_signature(spki_der.as_bytes(), &c, &sig_b64, c.ts + 31),
            Err(VerifyError::TimestampOutOfWindow)
        );
        assert_eq!(
            verify_signature(spki_der.as_bytes(), &c, &sig_b64, c.ts - 31),
            Err(VerifyError::TimestampOutOfWindow)
        );
    }

    #[test]
    fn reject_malformed_key_and_signature() {
        let c = sample_challenge();
        assert!(matches!(
            verify_signature(b"not-a-key", &c, "AAAA", c.ts),
            Err(VerifyError::InvalidPublicKey(_))
        ));

        let sk = SigningKey::random(&mut OsRng);
        let spki_der = VerifyingKey::from(&sk).to_public_key_der().unwrap();
        assert!(matches!(
            verify_signature(spki_der.as_bytes(), &c, "!!!not-base64!!!", c.ts),
            Err(VerifyError::InvalidSignatureEncoding(_))
        ));
        assert!(matches!(
            verify_signature(spki_der.as_bytes(), &c, &BASE64.encode(b"bad-der"), c.ts),
            Err(VerifyError::InvalidSignatureFormat(_))
        ));
    }

    #[test]
    fn json_roundtrip_challenge_and_response() {
        let c = sample_challenge();
        let c_json = serde_json::to_string(&c).unwrap();
        let c_back: Challenge = serde_json::from_str(&c_json).unwrap();
        assert_eq!(c, c_back);

        let r_locked = WatchResponse {
            v: PROTOCOL_VERSION,
            id: c.id.clone(),
            status: WatchStatus::Locked,
            sig: None,
        };
        let r_json = serde_json::to_string(&r_locked).unwrap();
        assert!(!r_json.contains("\"sig\""));
        let r_back: WatchResponse = serde_json::from_str(&r_json).unwrap();
        assert_eq!(r_locked, r_back);

        let r_ok = WatchResponse {
            v: PROTOCOL_VERSION,
            id: c.id,
            status: WatchStatus::Approved,
            sig: Some("MEQC...".to_string()),
        };
        let r_ok_json = serde_json::to_string(&r_ok).unwrap();
        assert!(r_ok_json.contains("\"approved\""));
        let r_ok_back: WatchResponse = serde_json::from_str(&r_ok_json).unwrap();
        assert_eq!(r_ok, r_ok_back);
    }

    #[test]
    fn daemon_ipc_json_roundtrip() {
        let req = DaemonRequest::Auth {
            user: "creeper".to_string(),
            service: "gdm-password".to_string(),
            host: "archlinux".to_string(),
        };
        let back: DaemonRequest =
            serde_json::from_str(&serde_json::to_string(&req).unwrap()).unwrap();
        assert_eq!(req, back);

        let reply = DaemonReply::Unavailable {
            reason: "watch not reachable".to_string(),
        };
        let reply_back: DaemonReply =
            serde_json::from_str(&serde_json::to_string(&reply).unwrap()).unwrap();
        assert_eq!(reply, reply_back);

        let approved_plain = DaemonReply::Approved {
            keyring_secret: None,
        };
        let approved_plain_json = serde_json::to_string(&approved_plain).unwrap();
        assert!(!approved_plain_json.contains("keyring_secret"));
        let approved_plain_back: DaemonReply =
            serde_json::from_str(&approved_plain_json).unwrap();
        assert_eq!(approved_plain, approved_plain_back);

        let approved_with_secret = DaemonReply::Approved {
            keyring_secret: Some("s3cr3t".to_string()),
        };
        let approved_secret_json = serde_json::to_string(&approved_with_secret).unwrap();
        assert!(approved_secret_json.contains("keyring_secret"));
        let approved_secret_back: DaemonReply =
            serde_json::from_str(&approved_secret_json).unwrap();
        assert_eq!(approved_with_secret, approved_secret_back);

        // Ensure legacy {"status":"approved"} without keyring_secret deserializes cleanly.
        let legacy: DaemonReply = serde_json::from_str(r#"{"status":"approved"}"#).unwrap();
        assert_eq!(legacy, approved_plain);
    }

    #[test]
    fn login_service_and_cred_name_helpers() {
        assert!(is_login_service("gdm-password"));
        assert!(is_login_service("sddm"));
        assert!(is_login_service("login"));
        assert!(is_login_service("lightdm"));
        assert!(is_login_service("greetd"));
        assert!(is_login_service("system-local-login"));
        assert!(!is_login_service("sudo"));
        assert!(!is_login_service("polkit-1"));
        assert!(!is_login_service("sshd"));
        assert_eq!(keyring_cred_name("creeper"), "pam-watch-keyring-creeper");
    }
}
