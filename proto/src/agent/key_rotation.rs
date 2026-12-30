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
    #[error("key ring invariant violated on load")]
    RingInvariantViolation,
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

/// Validate that a public key has valid shape: starts with 0x04 and is not an all-zero or all-FF sentinel.
/// Note: This is a shape-only check. For real P-256 curve validation, use `validate_p256_curve_point`.
fn validate_pubkey_shape(pubkey: &[u8; 65]) -> Result<(), KeyRotationError> {
    // Must start with SEC1 uncompressed prefix
    if pubkey[0] != 0x04 {
        return Err(KeyRotationError::InvalidPublicKey);
    }
    // Reject all-zero coordinates (point at infinity)
    if pubkey[1..].iter().all(|&b| b == 0) {
        return Err(KeyRotationError::InvalidPublicKey);
    }
    // Reject all-0xFF sentinel (common invalid pattern)
    if pubkey[1..].iter().all(|&b| b == 0xFF) {
        return Err(KeyRotationError::InvalidPublicKey);
    }
    Ok(())
}

/// Validate that a public key is a real P-256 curve point using p256 crate.
pub fn validate_p256_curve_point(pubkey: &[u8; 65]) -> Result<(), KeyRotationError> {
    // First check basic shape
    validate_pubkey_shape(pubkey)?;

    // Use p256 crate to validate the point is actually on the curve
    use p256::PublicKey;
    PublicKey::from_sec1_bytes(pubkey).map_err(|_| KeyRotationError::InvalidPublicKey)?;
    Ok(())
}

/// A ring of hardware keys for a single device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HardwareKeyRing {
    keys: Vec<HardwareKeyEntry>,
}

impl HardwareKeyRing {
    /// Create a new ring with a primary key. Normalizes the primary key to ensure it starts active.
    pub fn new(primary: HardwareKeyEntry) -> Self {
        Self {
            keys: vec![HardwareKeyEntry {
                state: KeyState::Active,
                revoked_at: None,
                ..primary
            }],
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

    /// Add a backup key to the ring (shape validation only).
    pub fn add_backup_key(&mut self, mut entry: HardwareKeyEntry) -> Result<(), KeyRotationError> {
        // Validate shape (rejects empty key_id, bad prefix, all-zero, all-FF)
        if entry.key_id.is_empty() {
            return Err(KeyRotationError::InvalidPublicKey);
        }
        validate_pubkey_shape(&entry.presence_pubkey)?;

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

    /// Rotate a key: atomically add replacement and revoke old key (shape validation only).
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

        // Validate replacement (rejects empty key_id, bad prefix, all-zero, all-FF)
        if replacement.key_id.is_empty() {
            return Err(KeyRotationError::InvalidPublicKey);
        }
        validate_pubkey_shape(&replacement.presence_pubkey)?;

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

    /// Add a backup key with full P-256 curve validation (rejects non-curve points).
    pub fn add_verified_p256_key(
        &mut self,
        entry: HardwareKeyEntry,
    ) -> Result<(), KeyRotationError> {
        // First validate the P-256 curve point
        validate_p256_curve_point(&entry.presence_pubkey)?;
        // Then add normally
        self.add_backup_key(entry)
    }

    /// Rotate a key with full P-256 curve validation on the replacement.
    pub fn rotate_verified_p256_key(
        &mut self,
        old_key_id: &str,
        replacement: HardwareKeyEntry,
        now_unix: u64,
    ) -> Result<(), KeyRotationError> {
        // First validate the P-256 curve point
        validate_p256_curve_point(&replacement.presence_pubkey)?;
        // Then rotate normally
        self.rotate_key(old_key_id, replacement, now_unix)
    }
}

impl HardwareKeyRing {
    /// Deserialize with full invariant validation: at least 1 active key, <= MAX, no duplicates, valid shapes.
    fn deserialize_with_validation<'de, D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(serde::Deserialize)]
        struct RawHardwareKeyRing {
            keys: Vec<HardwareKeyEntry>,
        }

        let raw = RawHardwareKeyRing::deserialize(deserializer)?;

        // Invariant 1: At least one active key
        let active_count = raw
            .keys
            .iter()
            .filter(|k| k.state == KeyState::Active)
            .count();
        if active_count == 0 {
            return Err(serde::de::Error::custom(
                "ring must have at least one active key",
            ));
        }

        // Invariant 2: No more than MAX_HARDWARE_KEYS_PER_DEVICE active keys
        if active_count > MAX_HARDWARE_KEYS_PER_DEVICE {
            return Err(serde::de::Error::custom(format!(
                "ring has {} active keys, max is {}",
                active_count, MAX_HARDWARE_KEYS_PER_DEVICE
            )));
        }

        // Invariant 3: No duplicate key_ids
        let mut key_ids = std::collections::HashSet::new();
        for key in &raw.keys {
            if key.key_id.is_empty() {
                return Err(serde::de::Error::custom("key_id cannot be empty"));
            }
            if !key_ids.insert(&key.key_id) {
                return Err(serde::de::Error::custom(format!(
                    "duplicate key_id: {}",
                    key.key_id
                )));
            }
        }

        // Invariant 4: No duplicate presence_pubkeys
        let mut pubkeys = std::collections::HashSet::new();
        for key in &raw.keys {
            if !pubkeys.insert(&key.presence_pubkey) {
                return Err(serde::de::Error::custom(format!(
                    "duplicate presence_pubkey for key_id: {}",
                    key.key_id
                )));
            }
            // Validate pubkey shape
            validate_pubkey_shape(&key.presence_pubkey).map_err(|_| {
                serde::de::Error::custom(format!("invalid pubkey shape for key_id: {}", key.key_id))
            })?;
        }

        Ok(Self { keys: raw.keys })
    }
}

impl<'de> Deserialize<'de> for HardwareKeyRing {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        Self::deserialize_with_validation(deserializer)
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
    fn test_new_normalizes_primary_to_active() {
        // Even if primary has wrong state, new() forces Active
        let mut primary = sample_key("test", 0x11);
        primary.state = KeyState::Revoked;
        primary.revoked_at = Some(1_234_567_890);

        let ring = HardwareKeyRing::new(primary);
        let keys = ring.all_keys();
        assert_eq!(keys[0].state, KeyState::Active);
        assert_eq!(keys[0].revoked_at, None);
        assert_eq!(ring.active_keys().len(), 1);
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

    #[test]
    fn test_deserialize_rejects_duplicate_key_ids() {
        // Valid 65-byte hex strings (130 hex chars each)
        let json = r#"{
            "keys": [
                {
                    "key_id": "dup",
                    "label": "key1",
                    "presence_pubkey": "0411111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111",
                    "serial": "s1",
                    "attestation_verified": true,
                    "state": "Active",
                    "added_at": 1700000000,
                    "revoked_at": null
                },
                {
                    "key_id": "dup",
                    "label": "key2",
                    "presence_pubkey": "0422222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222",
                    "serial": "s2",
                    "attestation_verified": true,
                    "state": "Active",
                    "added_at": 1700000000,
                    "revoked_at": null
                }
            ]
        }"#;
        let result: Result<HardwareKeyRing, _> = serde_json::from_str(json);
        eprintln!("Test: duplicate key_id result: {:?}", result);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        eprintln!("Test: error message: {}", err_msg);
        assert!(err_msg.contains("duplicate key_id"));
    }

    #[test]
    fn test_deserialize_rejects_zero_active_keys() {
        let json = r#"{
            "keys": [
                {
                    "key_id": "k1",
                    "label": "revoked key",
                    "presence_pubkey": "0411111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111",
                    "serial": "s1",
                    "attestation_verified": true,
                    "state": "Revoked",
                    "added_at": 1700000000,
                    "revoked_at": 1700000001
                }
            ]
        }"#;
        let result: Result<HardwareKeyRing, _> = serde_json::from_str(json);
        eprintln!("Test: zero active result: {:?}", result);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        eprintln!("Test: error message: {}", err_msg);
        assert!(err_msg.contains("at least one active key"));
    }

    #[test]
    fn test_deserialize_rejects_all_ff_pubkey() {
        // All-0xFF is a sentinel for invalid keys (04 followed by 64 0xFF bytes = 130 hex chars)
        let json = r#"{
            "keys": [
                {
                    "key_id": "k1",
                    "label": "invalid",
                    "presence_pubkey": "04ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                    "serial": "s1",
                    "attestation_verified": true,
                    "state": "Active",
                    "added_at": 1700000000,
                    "revoked_at": null
                }
            ]
        }"#;
        let result: Result<HardwareKeyRing, _> = serde_json::from_str(json);
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_p256_curve_point_rejects_invalid() {
        // Reject all-0xFF sentinel
        let mut invalid = [0u8; 65];
        invalid[0] = 0x04;
        invalid[1..].fill(0xFF);
        assert!(validate_p256_curve_point(&invalid).is_err());

        // Reject all-zero
        let mut zero = [0u8; 65];
        zero[0] = 0x04;
        assert!(validate_p256_curve_point(&zero).is_err());

        // Reject bad prefix
        let mut bad_prefix = [0x11u8; 65];
        bad_prefix[0] = 0x05;
        assert!(validate_p256_curve_point(&bad_prefix).is_err());
    }

    #[test]
    fn test_validate_p256_curve_point_accepts_real_key() {
        // Use a real valid P-256 public key generated from a P-256 keypair
        // This is a valid SEC1 uncompressed P-256 point (04 || x || y)
        let valid_pubkey: [u8; 65] = [
            0x04, 0xa3, 0x1c, 0xd9, 0x35, 0xcc, 0x6f, 0x84, 0xae, 0xd2, 0x00, 0x06, 0x99, 0xec,
            0x06, 0xdc, 0xc9, 0x5b, 0xb1, 0xa9, 0x0c, 0xb0, 0x3a, 0x76, 0xad, 0x3a, 0x2e, 0x83,
            0x5b, 0x36, 0xf3, 0xd9, 0x68, 0x86, 0x18, 0xee, 0x73, 0xc7, 0x2a, 0x60, 0xa7, 0xc1,
            0xad, 0xc1, 0x84, 0x11, 0x45, 0xe8, 0xbb, 0x58, 0x02, 0x30, 0xe0, 0x11, 0x4e, 0x93,
            0x77, 0xa1, 0x64, 0xd9, 0x7d, 0x6f, 0x0c, 0x29, 0x51,
        ];
        assert!(validate_p256_curve_point(&valid_pubkey).is_ok());
    }
}
