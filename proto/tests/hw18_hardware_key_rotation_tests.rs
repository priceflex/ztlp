#![cfg(feature = "tokio-runtime")]

use ztlp_proto::agent::key_rotation::{
    HardwareKeyEntry, HardwareKeyRing, KeyRotationError, KeyState, MAX_HARDWARE_KEYS_PER_DEVICE,
};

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
fn add_backup_key_and_verify_multiple_active_hardware_keys() {
    assert_eq!(MAX_HARDWARE_KEYS_PER_DEVICE, 4);

    let mut ring = HardwareKeyRing::new(sample_key("primary", 0x11));
    assert_eq!(ring.active_keys().len(), 1);

    ring.add_backup_key(sample_key("backup-1", 0x22))
        .expect("adding backup hardware key must succeed");
    assert_eq!(ring.active_keys().len(), 2);

    // Duplicate pubkey or duplicate key_id must fail closed
    assert!(matches!(
        ring.add_backup_key(sample_key("backup-1", 0x33)),
        Err(KeyRotationError::DuplicateKey)
    ));
    assert!(matches!(
        ring.add_backup_key(sample_key("backup-dup-pk", 0x22)),
        Err(KeyRotationError::DuplicateKey)
    ));

    // Look up active key by presence pubkey succeeds for both primary and backup
    assert_eq!(
        ring.find_active_by_pubkey(&sample_key("primary", 0x11).presence_pubkey)
            .map(|k| k.key_id.as_str()),
        Some("primary")
    );
    assert_eq!(
        ring.find_active_by_pubkey(&sample_key("backup-1", 0x22).presence_pubkey)
            .map(|k| k.key_id.as_str()),
        Some("backup-1")
    );
}

#[test]
fn rotate_and_revoke_prevents_lockout_of_last_active_key() {
    let mut ring = HardwareKeyRing::new(sample_key("primary", 0x11));

    // Revoking the ONLY active key must fail closed to prevent device lockout!
    assert!(matches!(
        ring.revoke_key("primary", 1_700_001_000),
        Err(KeyRotationError::CannotRevokeLastActiveKey)
    ));

    // Add backup, then revoke primary -> succeeds cleanly without full re-enroll!
    ring.add_backup_key(sample_key("backup-1", 0x22))
        .expect("add backup");
    ring.revoke_key("primary", 1_700_001_000)
        .expect("revoking primary while backup is active must succeed");

    assert!(ring
        .find_active_by_pubkey(&sample_key("primary", 0x11).presence_pubkey)
        .is_none());
    assert!(ring
        .find_active_by_pubkey(&sample_key("backup-1", 0x22).presence_pubkey)
        .is_some());
    assert_eq!(ring.active_keys().len(), 1);
}

#[test]
fn key_ring_enforces_max_hardware_keys_limit() {
    let mut ring = HardwareKeyRing::new(sample_key("k1", 0x01));
    ring.add_backup_key(sample_key("k2", 0x02)).expect("k2");
    ring.add_backup_key(sample_key("k3", 0x03)).expect("k3");
    ring.add_backup_key(sample_key("k4", 0x04)).expect("k4");
    assert!(matches!(
        ring.add_backup_key(sample_key("k5", 0x05)),
        Err(KeyRotationError::MaxKeysReached)
    ));
}
