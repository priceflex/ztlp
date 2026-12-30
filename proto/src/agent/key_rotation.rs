//! Hardware Key Rotation - multi-key hardware key ring with lockout-safe revocation.

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use thiserror::Error;

/// Maximum number of hardware keys allowed per device.
pub const MAX_HARDWARE_KEYS_PER_DEVICE: usize = 4;

/// State of a hardware key entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyState {
    Active,
    Revoked,
}

/// Errors that can occur during hardware key rotation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum KeyRotationError {
    #[error("duplicate key id or public key")]
    DuplicateKey,
    #[error("maximum number of hardware keys reached")]
    MaxKeysReached,
    #[error("key not found")]
    KeyNotFound,
    #[error("cannot revoke the last active key (lockout protection)")]
    CannotRevokeLastActiveKey,
    #[error("invalid public key")]
    InvalidPublicKey,
    #[error("key is already revoked")]
    AlreadyRevoked,
}

/// A single hardware key entry in the ring.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareKeyEntry {
    pub key_id: String,
    pub label: String,
    #[serde(with = "serde_hex_bytes")]
    pub presence_pubkey: [u8; 65],
    pub serial: Option<String>,
    pub attestation_verified: bool,
    pub state: KeyState,
    pub added_at: u64,
    pub revoked_at: Option<u64>,
}

mod serde_hex_bytes {
    use hex::FromHex;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8; 65], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 65], D::Error>
    where
        D: Deserializer<'de>,
    {
        let hex_string = String::deserialize(deserializer)?;
        let bytes = <[u8; 65]>::from_hex(hex_string)
            .map_err(|_| serde::de::Error::custom("invalid hex for 65-byte public key"))?;
        Ok(bytes)
    }
}

/// A ring of hardware keys for a single device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareKeyRing {
    keys: Vec<HardwareKeyEntry>,
}

impl HardwareKeyRing {
    /// Create a new ring with a primary key.
    pub fn new(primary: HardwareKeyEntry) -> Self {
        Self {
            keys: vec![primary],
        }
    }

    /// Get all active keys.
    pub fn active_keys(&self) -> Vec<&HardwareKeyEntry> {
        self.keys
            .iter()
            .filter(|k| k.state == KeyState::Active)
            .collect()
    }

    /// Get all keys (active and revoked).
    pub fn all_keys(&self) -> &[HardwareKeyEntry] {
        &self.keys
    }

    /// Add a backup key to the ring.
    pub fn add_backup_key(&mut self, mut entry: HardwareKeyEntry) -> Result<(), KeyRotationError> {
        // Reject empty key_id
        if entry.key_id.is_empty() {
            return Err(KeyRotationError::InvalidPublicKey);
        }

        // Reject invalid pubkey: must start with 0x04 and not be all-zero
        if entry.presence_pubkey[0] != 0x04 {
            return Err(KeyRotationError::InvalidPublicKey);
        }
        if entry.presence_pubkey[1..].iter().all(|&b| b == 0) {
            return Err(KeyRotationError::InvalidPublicKey);
        }

        // Check for duplicate key_id or pubkey
        for existing in &self.keys {
            if existing.key_id == entry.key_id {
                return Err(KeyRotationError::DuplicateKey);
            }
            if existing.presence_pubkey == entry.presence_pubkey {
                return Err(KeyRotationError::DuplicateKey);
            }
        }

        // Check max keys limit
        if self.active_keys().len() >= MAX_HARDWARE_KEYS_PER_DEVICE {
            return Err(KeyRotationError::MaxKeysReached);
        }

        // Force active state and no revocation time
        entry.state = KeyState::Active;
        entry.revoked_at = None;

        self.keys.push(entry);
        Ok(())
    }

    /// Revoke a key by key_id.
    pub fn revoke_key(&mut self, key_id: &str, now_unix: u64) -> Result<(), KeyRotationError> {
        // Find the key
        let key_idx = self
            .keys
            .iter()
            .position(|k| k.key_id == key_id)
            .ok_or(KeyRotationError::KeyNotFound)?;

        // Check if already revoked
        if self.keys[key_idx].state == KeyState::Revoked {
            return Err(KeyRotationError::AlreadyRevoked);
        }

        // Lockout protection: cannot revoke the last active key
        if self.active_keys().len() <= 1 {
            return Err(KeyRotationError::CannotRevokeLastActiveKey);
        }

        // Mark as revoked
        self.keys[key_idx].state = KeyState::Revoked;
        self.keys[key_idx].revoked_at = Some(now_unix);

        Ok(())
    }

    /// Rotate a key: atomically add replacement and revoke old key.
    pub fn rotate_key(
        &mut self,
        old_key_id: &str,
        mut replacement: HardwareKeyEntry,
        now_unix: u64,
    ) -> Result<(), KeyRotationError> {
        // Validate old key exists and is active
        let old_key = self
            .keys
            .iter()
            .find(|k| k.key_id == old_key_id)
            .ok_or(KeyRotationError::KeyNotFound)?;

        if old_key.state != KeyState::Active {
            return Err(KeyRotationError::KeyNotFound);
        }

        // Validate replacement
        if replacement.key_id.is_empty() {
            return Err(KeyRotationError::InvalidPublicKey);
        }
        if replacement.presence_pubkey[0] != 0x04 {
            return Err(KeyRotationError::InvalidPublicKey);
        }
        if replacement.presence_pubkey[1..].iter().all(|&b| b == 0) {
            return Err(KeyRotationError::InvalidPublicKey);
        }

        // Check for duplicate key_id or pubkey (excluding the old key being rotated)
        for existing in &self.keys {
            if existing.key_id == replacement.key_id {
                return Err(KeyRotationError::DuplicateKey);
            }
            if existing.presence_pubkey == replacement.presence_pubkey {
                return Err(KeyRotationError::DuplicateKey);
            }
        }

        // Add replacement first (atomic add-then-revoke)
        // This is allowed even at max capacity because we revoke right after
        replacement.state = KeyState::Active;
        replacement.revoked_at = None;
        self.keys.push(replacement);

        // Revoke old key
        self.revoke_key(old_key_id, now_unix)?;

        Ok(())
    }

    /// Find an active key by public key using constant-time comparison.
    pub fn find_active_by_pubkey(&self, pubkey: &[u8; 65]) -> Option<&HardwareKeyEntry> {
        self.keys
            .iter()
            .filter(|k| k.state == KeyState::Active)
            .find(|k| {
                // Constant-time comparison
                k.presence_pubkey.ct_eq(pubkey).into()
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_key(id: &str, fill: u8) -> HardwareKeyEntry {
        let mut pubkey = [fill; 65];
        pubkey[0] = 0x04;
        HardwareKeyEntry {
            key_id: id.to_string(),
            label: format!("YubiKey {id}"),
            presence_pubkey: pubkey,
            serial: Some(format!("1000{fill}")),
            attestation_verified: true,
            state: KeyState::Active,
            added_at: 1_700_000_000,
            revoked_at: None,
        }
    }

    #[test]
    fn test_rotate_key_at_max_capacity() {
        let mut ring = HardwareKeyRing::new(sample_key("primary", 0x11));
        ring.add_backup_key(sample_key("backup-1", 0x22)).unwrap();
        ring.add_backup_key(sample_key("backup-2", 0x33)).unwrap();
        ring.add_backup_key(sample_key("backup-3", 0x44)).unwrap();

        // At max capacity, rotation should still work because active count stays constant
        let replacement = sample_key("replacement", 0x55);
        assert!(ring
            .rotate_key("primary", replacement, 1_700_001_000)
            .is_ok());
        assert_eq!(ring.active_keys().len(), MAX_HARDWARE_KEYS_PER_DEVICE);
    }

    #[test]
    fn test_json_serde_round_trip() {
        let mut ring = HardwareKeyRing::new(sample_key("primary", 0x11));
        ring.add_backup_key(sample_key("backup-1", 0x22)).unwrap();

        let json = serde_json::to_string(&ring).unwrap();
        let deserialized: HardwareKeyRing = serde_json::from_str(&json).unwrap();

        assert_eq!(ring, deserialized);
    }

    #[test]
    fn test_invalid_pubkey_rejection() {
        let mut ring = HardwareKeyRing::new(sample_key("primary", 0x11));

        // Invalid: pubkey doesn't start with 0x04
        let mut bad_key = sample_key("bad-1", 0x22);
        bad_key.presence_pubkey[0] = 0x05;
        assert!(matches!(
            ring.add_backup_key(bad_key),
            Err(KeyRotationError::InvalidPublicKey)
        ));

        // Invalid: all-zero coordinates
        let mut bad_key = sample_key("bad-2", 0x00);
        bad_key.presence_pubkey[0] = 0x04;
        assert!(matches!(
            ring.add_backup_key(bad_key),
            Err(KeyRotationError::InvalidPublicKey)
        ));
    }

    #[test]
    fn test_already_revoked() {
        let mut ring = HardwareKeyRing::new(sample_key("primary", 0x11));
        ring.add_backup_key(sample_key("backup-1", 0x22)).unwrap();

        ring.revoke_key("primary", 1_700_001_000).unwrap();

        // Trying to revoke again should fail
        assert!(matches!(
            ring.revoke_key("primary", 1_700_002_000),
            Err(KeyRotationError::AlreadyRevoked)
        ));
    }

    #[test]
    fn test_key_not_found() {
        let mut ring = HardwareKeyRing::new(sample_key("primary", 0x11));

        assert!(matches!(
            ring.revoke_key("nonexistent", 1_700_001_000),
            Err(KeyRotationError::KeyNotFound)
        ));
    }
}
