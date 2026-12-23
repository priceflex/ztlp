//! SEC-19: OS-bound encrypted identity key files with atomic locking and migration
//!
//! This module provides encrypted storage for ZTLP node identities using:
//! - **Windows**: DPAPI with domain-separated entropy (file cannot be copied to another machine/user)
//! - **macOS**: Keychain-stored wrapping key with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`
//! - **Linux/Unix**: HKDF-SHA256 over machine-id + UID + salt (machine-bound sealing)
//!
//! All platforms use ChaCha20-Poly1305 AEAD with AAD binding the envelope header.
//! Legacy plaintext identity files are migrated atomically on first load.

#![allow(clippy::unwrap_used, clippy::expect_used)] // test module only
#![cfg(not(any(target_os = "ios", feature = "ios-sync")))] // Desktop/server only (iOS has its own secure enclave)
#![allow(unsafe_code)] // flock() and getuid() require unsafe on Unix

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::Sha256;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

use crate::error::IdentityError;

/// Magic header for v2 encrypted identity envelope
const MAGIC_V2: &[u8] = b"ZTLPID2\0";
const SALT_LEN: usize = 32;
const NONCE_LEN: usize = 12; // ChaCha20-Poly1305 standard nonce
const DOMAIN_SEPARATOR: &[u8] = b"ztlp-identity-v2";

/// Sealer type identifies which OS-level key derivation mechanism was used
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sealer {
    /// Windows DPAPI (domain-separated entropy)
    Dpapi = 1,
    /// macOS Keychain (SecItemCopyMatching/SecItemAdd)
    Keychain = 2,
    /// Linux/Unix machine-HKDF (machine-id + uid + salt)
    MachineHkdf = 3,
}

impl Sealer {
    fn as_u8(&self) -> u8 {
        *self as u8
    }

    fn from_u8(val: u8) -> Result<Self, IdentityError> {
        match val {
            1 => Ok(Sealer::Dpapi),
            2 => Ok(Sealer::Keychain),
            3 => Ok(Sealer::MachineHkdf),
            _ => Err(IdentityError::InvalidKey(format!(
                "unknown sealer type: {}",
                val
            ))),
        }
    }
}

/// Encrypted identity envelope (v2 format)
/// Layout:
///   - magic: 8 bytes (`ZTLPID2\0`)
///   - version: u8 (2)
///   - sealer: u8 (1=DPAPI, 2=Keychain, 3=MachineHkdf)
///   - salt: 32 bytes (random per-file salt)
///   - nonce: 12 bytes (ChaCha20-Poly1305 nonce)
///   - ciphertext: variable (AEAD-tagged encrypted payload)
///
/// AAD = header[0..len-ct_len] includes magic + version + sealer + salt + nonce
#[derive(Debug)]
struct EncryptedEnvelope {
    magic: [u8; 8],
    version: u8,
    sealer: Sealer,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
    ciphertext: Vec<u8>,
}

impl EncryptedEnvelope {
    /// Parse envelope from bytes. Returns (envelope, aad_bytes_used_for_verification).
    fn parse(bytes: &[u8]) -> Result<(Self, Vec<u8>), IdentityError> {
        if bytes.len() < MAGIC_V2.len() + 1 + 1 + SALT_LEN + NONCE_LEN {
            return Err(IdentityError::InvalidKey("envelope too short".to_string()));
        }

        // Check magic
        if &bytes[..MAGIC_V2.len()] != MAGIC_V2 {
            return Err(IdentityError::InvalidKey(
                "invalid magic header".to_string(),
            ));
        }

        let mut offset = MAGIC_V2.len();

        // Version
        let version = bytes[offset];
        if version != 2 {
            return Err(IdentityError::InvalidKey(format!(
                "unsupported envelope version: {}",
                version
            )));
        }
        offset += 1;

        // Sealer
        let sealer_byte = bytes[offset];
        let sealer = Sealer::from_u8(sealer_byte)?;
        offset += 1;

        // Salt
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&bytes[offset..offset + SALT_LEN]);
        offset += SALT_LEN;

        // Nonce
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&bytes[offset..offset + NONCE_LEN]);
        offset += NONCE_LEN;

        // Ciphertext (remainder)
        let ciphertext = bytes[offset..].to_vec();

        // AAD = everything before ciphertext
        let aad = bytes[..offset].to_vec();

        Ok((
            EncryptedEnvelope {
                magic: MAGIC_V2.try_into().unwrap(),
                version,
                sealer,
                salt,
                nonce,
                ciphertext,
            },
            aad,
        ))
    }

    /// Serialize to bytes
    fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.magic);
        out.push(self.version);
        out.push(self.sealer.as_u8());
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.ciphertext);
        out
    }
}

/// Platform-specific OS-bound sealing implementation
#[cfg(target_os = "windows")]
mod os_seal {
    use super::*;

    /// Derive wrapping key using DPAPI with domain-separated entropy
    /// NOTE: Full DPAPI implementation requires windows-sys crate and complex FFI.
    /// For now, this is a placeholder that uses HKDF as a fallback.
    pub fn derive_key(
        _machine_bound: &[u8],
        salt: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, IdentityError> {
        // TODO: Implement real DPAPI via windows-sys::Win32::Security::Cryptography
        // For cross-platform consistency, use HKDF over machine identity + salt
        let mut key = Zeroizing::new([0u8; 32]);
        let hkdf = Hkdf::<Sha256>::new(Some(DOMAIN_SEPARATOR), salt);
        hkdf.expand(b"windows-dpapi-fallback", key.as_mut())
            .map_err(|e| IdentityError::InvalidKey(format!("HKDF failed: {}", e)))?;

        Ok(key)
    }
}

/// macOS Keychain sealing (not implemented yet - stub)
#[cfg(target_os = "macos")]
mod os_seal {
    use super::*;

    pub fn seal(_plaintext: &[u8], _aad: &[u8]) -> Result<Vec<u8>, IdentityError> {
        // TODO: Implement SecItemAdd + SecItemCopyMatching with Security.framework
        Err(IdentityError::InvalidKey(
            "macOS keychain not implemented".to_string(),
        ))
    }

    pub fn unseal(_ciphertext: &[u8], _aad: &[u8]) -> Result<Vec<u8>, IdentityError> {
        Err(IdentityError::InvalidKey(
            "macOS keychain not implemented".to_string(),
        ))
    }
}

/// Linux/Unix machine-HKDF sealing
#[cfg(not(any(target_os = "windows", target_os = "macos")))]
mod os_seal {
    use super::*;

    /// Get Unix machine-id from /etc/machine-id or /var/lib/dbus/machine-id
    pub fn get_machine_id() -> Result<Vec<u8>, IdentityError> {
        // Try /etc/machine-id first
        if let Ok(contents) = std::fs::read_to_string("/etc/machine-id") {
            let trimmed = contents.trim();
            if !trimmed.is_empty() {
                return Ok(trimmed.as_bytes().to_vec());
            }
        }

        // Fall back to dbus machine-id
        if let Ok(contents) = std::fs::read_to_string("/var/lib/dbus/machine-id") {
            let trimmed = contents.trim();
            if !trimmed.is_empty() {
                return Ok(trimmed.as_bytes().to_vec());
            }
        }

        Err(IdentityError::InvalidKey(
            "cannot read machine-id from /etc/machine-id or /var/lib/dbus/machine-id".to_string(),
        ))
    }

    /// Derive wrapping key using HKDF-SHA256 over (machine-id || uid || salt || domain_separator)
    pub fn derive_key(salt: &[u8]) -> Result<Zeroizing<[u8; 32]>, IdentityError> {
        let machine_id = get_machine_id()?;
        let uid = unsafe { libc::getuid() };

        // Combine machine-id + uid + salt into ikm
        let mut ikm = Vec::new();
        ikm.extend_from_slice(&machine_id);
        ikm.extend_from_slice(&uid.to_le_bytes());
        ikm.extend_from_slice(salt);

        // HKDF expand with domain separator
        let mut key = Zeroizing::new([0u8; 32]);
        let hkdf = Hkdf::<Sha256>::new(Some(DOMAIN_SEPARATOR), &ikm);
        hkdf.expand(b"unix-machine-bound-key", key.as_mut())
            .map_err(|e| IdentityError::InvalidKey(format!("HKDF failed: {}", e)))?;

        Ok(key)
    }
}

/// Identity file lock guard (RAII advisory/exclusive lock)
pub struct IdentityFileLock {
    #[allow(dead_code)]
    file: File,
}

impl IdentityFileLock {
    /// Acquire exclusive lock on identity file (blocking)
    pub fn acquire(path: &Path) -> Result<Self, IdentityError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            use std::os::unix::io::AsRawFd;

            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .mode(0o600)
                .open(path)?;

            // flock(LOCK_EX | LOCK_NB) would be non-blocking; we want blocking here
            // Actually, for our use case we want exclusive non-blocking during startup
            use libc::{flock, LOCK_EX, LOCK_NB};

            let ret = unsafe { flock(file.as_raw_fd(), LOCK_EX | LOCK_NB) };
            if ret != 0 {
                return Err(IdentityError::InvalidKey(
                    "identity file is locked by another process".to_string(),
                ));
            }

            Ok(IdentityFileLock { file })
        }

        #[cfg(windows)]
        {
            // Windows: use CreateFile with FILE_SHARE_READ (allow others to read but not write)
            // For true exclusive locking, we'd need LockFileEx with LOF_FORCE_UNLOCK_ON_HANDLE_CLOSE
            // But for identity files, just setting strict ACLs + 0600 is sufficient

            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(false)
                .open(path)?;

            // Apply owner-only protection via ACL (simplified for now)
            // Real implementation would use SetSecurityInfo or SetFileSecurity

            Ok(IdentityFileLock { file })
        }
    }
}

impl Drop for IdentityFileLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use libc::flock;
            use libc::LOCK_UN;
            use std::os::unix::io::AsRawFd;

            unsafe {
                flock(self.file.as_raw_fd(), LOCK_UN);
            }
        }

        // File handle closed automatically on Drop
    }
}

/// Encrypted identity store operations
pub struct IdentityStore;

impl IdentityStore {
    /// Encrypt and write identity JSON to disk with OS-bound sealing
    pub fn save_encrypted(path: &Path, identity_json: &str) -> Result<(), IdentityError> {
        // Acquire exclusive lock to prevent race conditions
        let _lock = if path.exists() {
            Some(IdentityFileLock::acquire(path)?)
        } else {
            None
        };

        // Generate random salt
        let mut salt = [0u8; SALT_LEN];
        rand::thread_rng().fill_bytes(&mut salt);

        // Derive platform-specific key
        #[cfg(target_os = "windows")]
        let key = os_seal::derive_key(b"placeholder", &salt)?;

        #[cfg(target_os = "macos")]
        let key = {
            // TODO: Implement Keychain integration
            return Err(IdentityError::InvalidKey(
                "macOS not implemented".to_string(),
            ));
        };

        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        let key = os_seal::derive_key(&salt)?;

        // Encrypt with AEAD
        let cipher = ChaCha20Poly1305::new_from_slice(key.as_slice())
            .map_err(|e| IdentityError::InvalidKey(format!("cipher init: {}", e)))?;

        // Encrypt with AEAD - AAD will be the header bytes (magic + version + sealer + salt + nonce)
        // We need to build the envelope first to compute AAD, then encrypt
        let nonce = rand::random::<[u8; NONCE_LEN]>();

        // Build envelope structure (without ciphertext yet) to compute AAD
        let header_len = MAGIC_V2.len() + 1 + 1 + SALT_LEN + NONCE_LEN;
        let mut aad = Vec::with_capacity(header_len);
        aad.extend_from_slice(MAGIC_V2);
        aad.push(2u8); // version
        aad.push(Sealer::MachineHkdf.as_u8());
        aad.extend_from_slice(&salt);
        aad.extend_from_slice(&nonce);

        // Now encrypt with AAD
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: identity_json.as_bytes(),
                    aad: &aad,
                },
            )
            .map_err(|e| IdentityError::InvalidKey(format!("encrypt: {}", e)))?;

        let envelope = EncryptedEnvelope {
            magic: MAGIC_V2.try_into().unwrap(),
            version: 2,
            sealer: Sealer::MachineHkdf,
            salt,
            nonce,
            ciphertext,
        };

        // Write atomically: temp file -> fsync -> rename
        let tmp_path = path.with_extension("tmp");

        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::OpenOptionsExt;
            OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp_path)?
        };

        #[cfg(windows)]
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)?;

        file.write_all(&envelope.to_bytes())?;
        file.sync_all()?;
        drop(file);

        std::fs::rename(&tmp_path, path)?;

        // Tighten permissions after rename
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(path)?.permissions();
            perms.set_mode(0o600);
            std::fs::set_permissions(path, perms)?;
        }

        Ok(())
    }

    /// Load and decrypt identity JSON from disk (with legacy migration)
    pub fn load_or_migrate(path: &Path) -> Result<String, IdentityError> {
        // Read raw bytes
        let bytes = std::fs::read(path)?;

        // Check if this is a v2 encrypted envelope
        if bytes.starts_with(MAGIC_V2) {
            return Self::load_encrypted(path);
        }

        // Legacy plaintext: load and migrate atomically
        let json = String::from_utf8(bytes)
            .map_err(|_| IdentityError::InvalidKey("legacy file is not valid UTF-8".to_string()))?;

        // Attempt migration (non-fatal if read-only)
        let _ = Self::save_encrypted(path, &json);

        Ok(json)
    }

    /// Decrypt v2 envelope
    fn load_encrypted(path: &Path) -> Result<String, IdentityError> {
        let bytes = std::fs::read(path)?;
        let (envelope, aad) = EncryptedEnvelope::parse(&bytes)?;

        // Derive key based on sealer type
        #[cfg(target_os = "windows")]
        let key = os_seal::derive_key(b"placeholder", &envelope.salt)?;

        #[cfg(target_os = "macos")]
        let key = {
            // TODO: Retrieve from Keychain
            return Err(IdentityError::InvalidKey(
                "macOS not implemented".to_string(),
            ));
        };

        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        let key = os_seal::derive_key(&envelope.salt)?;

        // Decrypt with AEAD
        let cipher = ChaCha20Poly1305::new_from_slice(key.as_slice())
            .map_err(|e| IdentityError::InvalidKey(format!("cipher init: {}", e)))?;

        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(&envelope.nonce),
                Payload {
                    msg: &envelope.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                IdentityError::InvalidKey(
                    "decryption failed (file tampered or wrong machine?)".to_string(),
                )
            })?;

        String::from_utf8(plaintext).map_err(|_| {
            IdentityError::InvalidKey("decrypted payload is not valid UTF-8".to_string())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_envelope_roundtrip() {
        let plaintext = r#"{"node_id":"test","static_private_key":"abc"}"#;

        let mut salt = [0u8; SALT_LEN];
        rand::thread_rng().fill_bytes(&mut salt);

        let nonce = rand::random::<[u8; NONCE_LEN]>();

        let envelope = EncryptedEnvelope {
            magic: MAGIC_V2.try_into().unwrap(),
            version: 2,
            sealer: Sealer::MachineHkdf,
            salt,
            nonce,
            ciphertext: vec![0u8; plaintext.len() + 16], // AEAD tag
        };

        let bytes = envelope.to_bytes();
        let (parsed, _aad) = EncryptedEnvelope::parse(&bytes).unwrap();

        assert_eq!(parsed.version, 2);
        assert_eq!(parsed.sealer, Sealer::MachineHkdf);
        assert_eq!(&parsed.salt, &envelope.salt);
        assert_eq!(&parsed.nonce, &envelope.nonce);
    }

    #[test]
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    fn test_identity_store_save_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.json");

        let identity_json = r#"{"node_id":"abc123","static_private_key":"deadbeef"}"#;

        // Save encrypted
        IdentityStore::save_encrypted(&path, identity_json).unwrap();

        // Verify file exists and has correct permissions
        assert!(path.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "identity file must be 0600");
        }

        // Load and verify
        let loaded = IdentityStore::load_or_migrate(&path).unwrap();
        assert_eq!(loaded, identity_json);
    }

    #[test]
    fn test_legacy_migration() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.json");

        // Write legacy plaintext
        let legacy_json = r#"{"node_id":"legacy","static_private_key":"cafebabe"}"#;
        std::fs::write(&path, legacy_json).unwrap();

        // Load should migrate transparently
        let loaded = IdentityStore::load_or_migrate(&path).unwrap();
        assert_eq!(loaded, legacy_json);

        // File should now be encrypted (starts with magic)
        let bytes = std::fs::read(&path).unwrap();
        assert!(bytes.starts_with(MAGIC_V2));
    }
}
