use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use pam_watch_proto::{DEFAULT_BLE_CONNECT_TIMEOUT_MS, DEFAULT_CONFIRM_TIMEOUT_SECS};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

fn default_connect_timeout_ms() -> u64 {
    DEFAULT_BLE_CONNECT_TIMEOUT_MS
}

fn default_confirm_timeout_secs() -> u64 {
    DEFAULT_CONFIRM_TIMEOUT_SECS
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserWatchConfig {
    pub device_address: String,
    pub pubkey_spki_b64: String,
    pub fingerprint: String,
    #[serde(default = "default_connect_timeout_ms")]
    pub ble_connect_timeout_ms: u64,
    #[serde(default = "default_confirm_timeout_secs")]
    pub confirm_timeout_secs: u64,
}

impl UserWatchConfig {
    pub fn pubkey_spki_der(&self) -> Result<Vec<u8>> {
        BASE64
            .decode(self.pubkey_spki_b64.trim())
            .context("failed to decode pubkey_spki_b64")
    }
}

pub fn validate_username(user: &str) -> Result<()> {
    if user.is_empty()
        || user.len() > 64
        || !user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        || user.contains("..")
    {
        bail!("invalid username: {user:?}");
    }
    Ok(())
}

pub fn user_config_path(config_dir: &Path, user: &str) -> Result<PathBuf> {
    validate_username(user)?;
    Ok(config_dir.join(format!("{user}.toml")))
}

pub fn user_keyring_cred_path(config_dir: &Path, user: &str) -> Result<PathBuf> {
    validate_username(user)?;
    Ok(config_dir.join(format!("{user}.keyring.cred")))
}

pub fn load_user_config(config_dir: &Path, user: &str) -> Result<UserWatchConfig> {
    let path = user_config_path(config_dir, user)?;
    let raw = fs::read_to_string(&path)
        .with_context(|| format!("failed to read config {}", path.display()))?;
    let cfg: UserWatchConfig =
        toml::from_str(&raw).with_context(|| format!("failed to parse {}", path.display()))?;
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_minimal_config_with_default_timeouts() {
        let raw = r#"
device_address = "AA:BB:CC:DD:EE:FF"
pubkey_spki_b64 = "AAAA"
fingerprint = "123456"
"#;
        let cfg: UserWatchConfig = toml::from_str(raw).unwrap();
        assert_eq!(cfg.ble_connect_timeout_ms, 5000);
        assert_eq!(cfg.confirm_timeout_secs, 15);
        assert_eq!(cfg.device_address, "AA:BB:CC:DD:EE:FF");
    }

    #[test]
    fn reject_path_traversal_username() {
        assert!(validate_username("../etc/passwd").is_err());
        assert!(validate_username("a/b").is_err());
        assert!(validate_username("").is_err());
        assert!(validate_username("creeper").is_ok());
        assert!(validate_username("user.name-1_2").is_ok());
    }
}
