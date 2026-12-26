//! SEC-19: OS-bound encrypted identity key files with atomic locking.
//!
//! Identity files (`identity.json`) hold the long-term X25519 Noise private
//! key plus the Ed25519 NS-authentication seed. SEC-19 stores them as an
//! encrypted `ZTLPID2\0` envelope instead of plaintext JSON:
//!
//! ```text
//! magic          8 bytes  "ZTLPID2\0"
//! version        1 byte   2
//! sealer         1 byte   1 = unix-machine-hkdf, 2 = windows-dpapi,
//!                          3 = macos-keychain
//! salt           32 bytes (random per file)
//! nonce          12 bytes (ChaCha20-Poly1305)
//! wrapped_key_len 4 bytes (big-endian u32)
//! wrapped_key    wrapped_key_len bytes (DPAPI blob; empty on Unix/macOS)
//! ciphertext     remainder (ChaCha20-Poly1305 of the identity JSON)
//! ```
//!
//! The AEAD key (AAD = the ENTIRE header through `wrapped_key`, so nothing in
//! the header can be tampered with undetected) is derived per platform:
//!
//! - **Unix (`sealer = 1`)**: `HKDF-SHA256(ikm = machine_id || uid,
//!   salt = salt, info = "ztlp-identity-v2")` — 32-byte key, `wrapped_key`
//!   empty. Copying the file to another machine or user fails closed.
//! - **Windows (`sealer = 2`)**: a random 32-byte key is wrapped with DPAPI
//!   `CryptProtectData` (entropy `"ztlp-identity-v2"`, `CRYPTPROTECT_UI_FORBIDDEN`)
//!   and the blob goes in `wrapped_key`. `CryptUnprotectData` binds the blob to
//!   the current user + machine.
//! - **macOS (`sealer = 3`)**: a persistent 32-byte master key lives in the
//!   login Keychain (`SecItemAdd` / `SecItemCopyMatching`, service
//!   `ztlp.identity.seal`, `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`);
//!   the per-file AEAD key is `HKDF-SHA256(master, salt, "ztlp-identity-v2")`.
//!
//! Writes are atomic (temp + fsync + rename, mode `0600`) under an exclusive
//! `IdentityFileLock` (`flock` on Unix, `LockFileEx` on Windows). Legacy
//! plaintext JSON files are transparently decrypted-and-migrated in place on
//! first load; migration failure on a read-only directory is non-fatal.
//!
//! The OS APIs are linked with raw `extern "system"` / `extern "C"`
//! declarations so both `x86_64-pc-windows-gnu` and `x86_64-pc-windows-msvc`
//! compile without new Cargo dependencies.

#![allow(clippy::unwrap_used, clippy::expect_used)] // module-level lint config; enforced on test mod
#![cfg(not(any(target_os = "ios", feature = "ios-sync")))] // Desktop/server only (iOS has its own secure enclave)
#![allow(unsafe_code)] // FFI to OS APIs (DPAPI, Security.framework, flock, LockFileEx)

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
use zeroize::Zeroizing;

use crate::error::IdentityError;

/// Magic header for v2 encrypted identity envelope.
const MAGIC_V2: &[u8] = b"ZTLPID2\0";
/// Envelope format version.
const VERSION_V2: u8 = 2;
/// Random per-file salt length (bytes).
const SALT_LEN: usize = 32;
/// ChaCha20-Poly1305 standard nonce length (bytes).
const NONCE_LEN: usize = 12;
/// AEAD key length (bytes).
const KEY_LEN: usize = 32;
/// ChaCha20-Poly1305 authentication tag length (bytes). A ciphertext shorter
/// than the tag can never authenticate, so the inspector rejects such
/// envelopes up front instead of reporting a usable sealing tier for them.
const AEAD_TAG_LEN: usize = 16;
/// HKDF info / DPAPI entropy / Keychain service domain separator.
const DOMAIN_SEPARATOR: &[u8] = b"ztlp-identity-v2";

/// Sealer type: which OS-level mechanism protects the AEAD key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Sealer {
    /// Unix machine-HKDF: HKDF-SHA256(machine_id || uid, salt).
    UnixMachineHkdf = 1,
    /// Windows DPAPI: CryptProtectData-wrapped random key.
    WindowsDpapi = 2,
    /// macOS Keychain: Keychain master key + HKDF.
    MacosKeychain = 3,
    /// Windows TPM CNG: NCrypt sealed random key (TPM 2.0 backed).
    WindowsTpmCng = 4,
    /// Linux TPM 2.0: /dev/tpmrm0 sealed random key (no PCR binding).
    LinuxTpm2 = 5,
}

impl Sealer {
    fn from_u8(val: u8) -> Result<Self, IdentityError> {
        match val {
            1 => Ok(Sealer::UnixMachineHkdf),
            2 => Ok(Sealer::WindowsDpapi),
            3 => Ok(Sealer::MacosKeychain),
            4 => Ok(Sealer::WindowsTpmCng),
            5 => Ok(Sealer::LinuxTpm2),
            _ => Err(IdentityError::InvalidKey(format!(
                "unknown identity sealer type: {val}"
            ))),
        }
    }

    /// Canonical name for CLI/display purposes.
    pub fn name(self) -> &'static str {
        match self {
            Sealer::UnixMachineHkdf => "linux-machine-hkdf",
            Sealer::WindowsDpapi => "windows-dpapi",
            Sealer::MacosKeychain => "macos-keychain",
            Sealer::WindowsTpmCng => "windows-tpm-cng",
            Sealer::LinuxTpm2 => "linux-tpm2",
        }
    }
}

/// The platform sealer this build writes/reads.
#[cfg(target_os = "windows")]
const PLATFORM_SEALER: Sealer = Sealer::WindowsDpapi;
#[cfg(target_os = "macos")]
const PLATFORM_SEALER: Sealer = Sealer::MacosKeychain;
#[cfg(not(any(target_os = "windows", target_os = "macos")))]
const PLATFORM_SEALER: Sealer = Sealer::UnixMachineHkdf;

/// Inspection result for an identity file.
#[derive(Debug, Clone)]
pub struct IdentityInspection {
    /// Envelope version (2 for encrypted, 0 for legacy plaintext).
    pub envelope_version: u8,
    /// Sealer type (None for legacy plaintext).
    pub sealer: Option<Sealer>,
    /// Human-readable sealer name.
    pub sealer_name: String,
    /// True if the file is encrypted (ZTLPID2 envelope).
    pub is_encrypted: bool,
    /// True if hardware-backed sealing is verifiable on THIS platform: the
    /// recorded sealer is a hardware tier AND `unwrap_key` can open it here.
    /// False for software tiers, for sealers this platform cannot open (the
    /// file stays describable via the metadata view), and for the reserved
    /// Linux TPM 2.0 sealer whose backend is not implemented yet.
    pub is_hardware_sealed: bool,
}

/// Inspect an identity file to determine its sealing tier and metadata.
///
/// Returns `None` if the file does not exist or cannot be read.
pub fn inspect_identity_file(path: &Path) -> Result<Option<IdentityInspection>, IdentityError> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(IdentityError::InvalidKey(format!(
                "failed to read identity file {}: {}",
                path.display(),
                e
            )));
        }
    };

    // Check for ZTLPID2 envelope magic.
    if bytes.len() >= MAGIC_V2.len() && &bytes[..MAGIC_V2.len()] == MAGIC_V2 {
        // Validate the full envelope (version, sealer, wrapped-key length)
        // exactly like the load path does, so the inspector can never report
        // a sealing tier for a file the loader would reject.
        let (env, _aad) = Envelope::parse(&bytes)?;
        // The loader rejects ciphertext shorter than the ChaCha20-Poly1305
        // authentication tag at open time (no such ciphertext can ever
        // authenticate), so the inspector must reject it up front too and
        // never report a usable tier for it (PR #208 CodeRabbit Minor).
        if env.ciphertext.len() < AEAD_TAG_LEN {
            return Err(IdentityError::InvalidKey(format!(
                "identity envelope ciphertext is shorter than the AEAD tag: {} bytes (minimum {})",
                env.ciphertext.len(),
                AEAD_TAG_LEN
            )));
        }
        let version = env.version;
        let sealer = env.sealer;

        // Only report a hardware tier when THIS platform can actually open the
        // envelope with unwrap_key (PR #208 CodeRabbit Minor): a Windows TPM
        // CNG envelope on Windows reports hardware sealing, but every other
        // sealer reports false even though the metadata view still describes
        // the file — rejecting all foreign sealers would make
        // `ztlp identity status` fail on files written by another platform
        // that this build can still describe.
        let is_hardware_sealed = match sealer {
            #[cfg(target_os = "windows")]
            Sealer::WindowsTpmCng => true,
            #[cfg(target_os = "linux")]
            Sealer::LinuxTpm2 => {
                // Reserved sealer value: the Linux TPM 2.0 backend is disabled
                // until real TPM sealing lands (unwrap_key fails closed for it),
                // so never claim a hardware tier the loader cannot honor.
                false
            }
            _ => false,
        };

        Ok(Some(IdentityInspection {
            envelope_version: version,
            sealer: Some(sealer),
            sealer_name: sealer.name().to_string(),
            is_encrypted: true,
            is_hardware_sealed,
        }))
    } else {
        // Legacy plaintext JSON.
        //
        // Validate UTF-8 exactly like the loader does (line ~1791): a corrupt
        // binary file (e.g. a single byte 0xff) would otherwise be described as
        // "legacy-plaintext" even though the loader rejects it as invalid UTF-8.
        // This ensures the inspector never reports a sealing tier for a file
        // that cannot be loaded.
        std::str::from_utf8(&bytes).map_err(|e| {
            IdentityError::InvalidKey(format!("identity file is not valid UTF-8: {}", e))
        })?;
        Ok(Some(IdentityInspection {
            envelope_version: 0,
            sealer: None,
            sealer_name: "legacy-plaintext".to_string(),
            is_encrypted: false,
            is_hardware_sealed: false,
        }))
    }
}

/// Encrypted v2 identity envelope, parsed or serialized to bytes.
#[derive(Debug)]
pub struct Envelope {
    version: u8,
    sealer: Sealer,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
    wrapped_key: Vec<u8>,
    ciphertext: Vec<u8>,
}

/// Fixed header length excluding `wrapped_key_len` and `wrapped_key`:
/// magic(8) + version(1) + sealer(1) + salt(32) + nonce(12) + wk_len(4) = 58.
const HEADER_FIXED_LEN: usize = MAGIC_V2.len() + 1 + 1 + SALT_LEN + NONCE_LEN + 4;

impl Envelope {
    /// Parse a `ZTLPID2\0` envelope from raw file bytes.
    ///
    /// Returns the envelope and the AAD bytes (everything through
    /// `wrapped_key`) that the AEAD tag was computed over.
    pub fn parse(bytes: &[u8]) -> Result<(Self, Vec<u8>), IdentityError> {
        if bytes.len() < HEADER_FIXED_LEN {
            return Err(IdentityError::InvalidKey(format!(
                "envelope too short: {} bytes (minimum {})",
                bytes.len(),
                HEADER_FIXED_LEN
            )));
        }
        if &bytes[..MAGIC_V2.len()] != MAGIC_V2 {
            return Err(IdentityError::InvalidKey(
                "invalid identity envelope magic".to_string(),
            ));
        }

        let mut off = MAGIC_V2.len();

        let version = bytes[off];
        if version != VERSION_V2 {
            return Err(IdentityError::InvalidKey(format!(
                "unsupported identity envelope version: {version}"
            )));
        }
        off += 1;

        let sealer = Sealer::from_u8(bytes[off])?;
        off += 1;

        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&bytes[off..off + SALT_LEN]);
        off += SALT_LEN;

        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&bytes[off..off + NONCE_LEN]);
        off += NONCE_LEN;

        let wrapped_key_len =
            u32::from_be_bytes(bytes[off..off + 4].try_into().expect("slice is 4 bytes")) as usize;
        off += 4;

        let total = HEADER_FIXED_LEN + wrapped_key_len;
        if bytes.len() < total {
            return Err(IdentityError::InvalidKey(format!(
                "envelope truncated: declared wrapped_key_len = {wrapped_key_len}, \
                 file has {} bytes",
                bytes.len().saturating_sub(HEADER_FIXED_LEN)
            )));
        }

        let wrapped_key = bytes[off..total].to_vec();
        off = total;

        let ciphertext = bytes[off..].to_vec();

        // AAD = ENTIRE header including wrapped_key: nothing up to and
        // including the wrapped key can be swapped or tampered with.
        let aad = bytes[..off].to_vec();

        Ok((
            Self {
                version,
                sealer,
                salt,
                nonce,
                wrapped_key,
                ciphertext,
            },
            aad,
        ))
    }

    /// Serialize to the on-disk byte layout.
    fn to_bytes(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(HEADER_FIXED_LEN + self.wrapped_key.len() + self.ciphertext.len());
        out.extend_from_slice(MAGIC_V2);
        out.push(self.version);
        out.push(self.sealer as u8);
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&(self.wrapped_key.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.wrapped_key);
        out.extend_from_slice(&self.ciphertext);
        out
    }

    /// Build + encrypt an envelope for the platform sealer, encrypting
    /// `plaintext` with the derived/unwrapped AEAD key.
    #[cfg(target_os = "windows")]
    fn seal(plaintext: &[u8]) -> Result<Vec<u8>, IdentityError> {
        let mut salt = [0u8; SALT_LEN];
        rand::thread_rng().fill_bytes(&mut salt);
        let mut nonce = [0u8; NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut nonce);

        // wrap_key tries TPM CNG first and falls back to DPAPI; record the
        // backend actually used so the envelope sealer byte always matches
        // the wrapped-key format (PR #208 Greptile P2 / CodeRabbit Major).
        let (key, wrapped_key, sealer) = os_seal::wrap_key(&salt)?;

        let cipher = ChaCha20Poly1305::new_from_slice(key.as_slice())
            .map_err(|e| IdentityError::InvalidKey(format!("cipher init: {e}")))?;

        let mut aad = Vec::with_capacity(HEADER_FIXED_LEN);
        aad.extend_from_slice(MAGIC_V2);
        aad.push(VERSION_V2);
        aad.push(sealer as u8);
        aad.extend_from_slice(&salt);
        aad.extend_from_slice(&nonce);
        aad.extend_from_slice(&(wrapped_key.len() as u32).to_be_bytes());
        aad.extend_from_slice(&wrapped_key);

        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|e| IdentityError::InvalidKey(format!("encrypt: {e}")))?;

        let env = Envelope {
            version: VERSION_V2,
            sealer,
            salt,
            nonce,
            wrapped_key,
            ciphertext,
        };
        Ok(env.to_bytes())
    }

    #[cfg(target_os = "macos")]
    fn seal(plaintext: &[u8]) -> Result<Vec<u8>, IdentityError> {
        let mut salt = [0u8; SALT_LEN];
        rand::thread_rng().fill_bytes(&mut salt);
        let mut nonce = [0u8; NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut nonce);

        let master = os_seal::keychain_master_key()?;
        let key = os_seal::derive_from_master(&master, &salt)?;
        let wrapped_key: Vec<u8> = Vec::new();

        let cipher = ChaCha20Poly1305::new_from_slice(key.as_slice())
            .map_err(|e| IdentityError::InvalidKey(format!("cipher init: {e}")))?;

        let mut aad = Vec::with_capacity(HEADER_FIXED_LEN);
        aad.extend_from_slice(MAGIC_V2);
        aad.push(VERSION_V2);
        aad.push(PLATFORM_SEALER as u8);
        aad.extend_from_slice(&salt);
        aad.extend_from_slice(&nonce);
        aad.extend_from_slice(&(wrapped_key.len() as u32).to_be_bytes());
        aad.extend_from_slice(&wrapped_key);

        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|e| IdentityError::InvalidKey(format!("encrypt: {e}")))?;

        let env = Envelope {
            version: VERSION_V2,
            sealer: PLATFORM_SEALER,
            salt,
            nonce,
            wrapped_key,
            ciphertext,
        };
        Ok(env.to_bytes())
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    fn seal(plaintext: &[u8]) -> Result<Vec<u8>, IdentityError> {
        let mut salt = [0u8; SALT_LEN];
        rand::thread_rng().fill_bytes(&mut salt);
        let mut nonce = [0u8; NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut nonce);

        // The Linux TPM 2.0 backend (sealer = 5) is disabled until real
        // sealing is implemented; always seal with machine-HKDF (sealer = 1)
        // so the envelope backend is deterministic (PR #208 Greptile P2 /
        // CodeRabbit Critical + Major).
        let key = os_seal::derive_key(&salt)?;
        let wrapped_key: Vec<u8> = Vec::new();
        let sealer = Sealer::UnixMachineHkdf;

        let cipher = ChaCha20Poly1305::new_from_slice(key.as_slice())
            .map_err(|e| IdentityError::InvalidKey(format!("cipher init: {e}")))?;

        let mut aad = Vec::with_capacity(HEADER_FIXED_LEN);
        aad.extend_from_slice(MAGIC_V2);
        aad.push(VERSION_V2);
        aad.push(sealer as u8);
        aad.extend_from_slice(&salt);
        aad.extend_from_slice(&nonce);
        aad.extend_from_slice(&(wrapped_key.len() as u32).to_be_bytes());
        aad.extend_from_slice(&wrapped_key);

        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|e| IdentityError::InvalidKey(format!("encrypt: {e}")))?;

        let env = Envelope {
            version: VERSION_V2,
            sealer,
            salt,
            nonce,
            wrapped_key,
            ciphertext,
        };
        Ok(env.to_bytes())
    }

    /// Decrypt a parsed envelope back to plaintext.
    pub fn open(&self, aad: &[u8]) -> Result<Vec<u8>, IdentityError> {
        let key = self.unwrap_key()?;
        let cipher = ChaCha20Poly1305::new_from_slice(key.as_slice())
            .map_err(|e| IdentityError::InvalidKey(format!("cipher init: {e}")))?;
        cipher
            .decrypt(
                Nonce::from_slice(&self.nonce),
                Payload {
                    msg: &self.ciphertext,
                    aad,
                },
            )
            .map_err(|_| {
                IdentityError::InvalidKey(
                    "identity envelope failed authentication (tampered, wrong machine, \
                     or wrong user)"
                        .to_string(),
                )
            })
    }

    /// Recover the 32-byte AEAD key for this envelope via the platform sealer.
    fn unwrap_key(&self) -> Result<Zeroizing<[u8; KEY_LEN]>, IdentityError> {
        #[cfg(target_os = "windows")]
        {
            match self.sealer {
                Sealer::WindowsDpapi => os_seal::dpapi_unwrap(&self.wrapped_key),
                Sealer::WindowsTpmCng => os_seal::tpm_cng_unwrap(&self.wrapped_key),
                other => Err(IdentityError::InvalidKey(format!(
                    "envelope sealer {:?} cannot be opened on Windows",
                    other
                ))),
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            match self.sealer {
                #[cfg(target_os = "macos")]
                Sealer::MacosKeychain => {
                    let master = os_seal::keychain_master_key()?;
                    os_seal::derive_from_master(&master, &self.salt)
                }
                #[cfg(not(any(target_os = "windows", target_os = "macos")))]
                Sealer::UnixMachineHkdf => os_seal::derive_key(&self.salt),
                #[cfg(target_os = "linux")]
                Sealer::LinuxTpm2 => {
                    // Reserved sealer value: the Linux TPM 2.0 backend is
                    // disabled until real TPM sealing is implemented (see
                    // os_seal::tpm2_protect), so no envelope with sealer = 5
                    // is ever written; fail closed if one appears.
                    Err(IdentityError::InvalidKey(
                        "Linux TPM 2.0 sealing is not implemented yet".to_string(),
                    ))
                }
                other => Err(IdentityError::InvalidKey(format!(
                    "envelope sealer {other:?} cannot be opened on this platform"
                ))),
            }
        }
    }
}

// ============================================================================
// Platform sealing backends
// ============================================================================

/// Unix backend: machine-id + uid HKDF sealing + per-user seal secret + flock advisory locking.
#[cfg(not(any(target_os = "windows", target_os = "macos")))]
mod os_seal {
    use super::*;
    use std::sync::Mutex;

    static SEAL_SECRET: Mutex<Option<Zeroizing<Vec<u8>>>> = Mutex::new(None);

    /// Per-user seal secret (0600, random 32 bytes) stored in the user config directory.
    /// Failures are never cached; existing files are never overwritten on read/corrupt errors;
    /// creation is serialized via a sidecar lock + atomic create_new so concurrent first-runs
    /// converge on a single secret.
    pub fn seal_secret() -> Result<Zeroizing<Vec<u8>>, IdentityError> {
        let mut cache = SEAL_SECRET.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref cached) = *cache {
            return Ok(cached.clone());
        }

        // ~/.config/ztlp/.seal_key
        let home = std::env::var_os("HOME").ok_or_else(|| {
            IdentityError::InvalidKey("HOME environment variable not set".to_string())
        })?;
        let mut path = std::path::PathBuf::from(home);
        path.push(".config");
        path.push("ztlp");
        path.push(".seal_key");

        let read_existing =
            |p: &std::path::Path| -> Result<Option<Zeroizing<Vec<u8>>>, IdentityError> {
                match std::fs::read(p) {
                Ok(contents) if contents.len() == KEY_LEN => Ok(Some(Zeroizing::new(contents))),
                Ok(contents) => Err(IdentityError::InvalidKey(format!(
                    "seal secret at {} has unexpected length {} (expected {}); refusing to overwrite",
                    p.display(),
                    contents.len(),
                    KEY_LEN
                ))),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(IdentityError::InvalidKey(format!(
                    "failed to read seal secret at {}: {} (refusing to overwrite)",
                    p.display(),
                    e
                ))),
            }
            };

        // Fast path: already exists
        if let Some(existing) = read_existing(&path)? {
            *cache = Some(existing.clone());
            return Ok(existing);
        }

        // Ensure parent dir exists before acquiring sidecar lock
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                IdentityError::InvalidKey(format!(
                    "failed to create seal secret directory {}: {}",
                    parent.display(),
                    e
                ))
            })?;
        }

        // Serialize concurrent creation across processes via stable .seal_key.lock sidecar
        let _lock = lock_file_blocking(&path)?;

        // Re-check under lock in case another process just created it
        if let Some(existing) = read_existing(&path)? {
            *cache = Some(existing.clone());
            return Ok(existing);
        }

        // Write secret to a 0600 temp file, fsync, then publish via hard_link (never overwrites)
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;

        let mut secret = Zeroizing::new(vec![0u8; KEY_LEN]);
        rand::thread_rng().fill_bytes(secret.as_mut());

        let tmp_name = format!(
            ".seal_key.tmp.{}.{}",
            std::process::id(),
            rand::random::<u64>()
        );
        let tmp_path = path.with_file_name(tmp_name);
        {
            let mut tmp = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp_path)
                .map_err(|e| {
                    IdentityError::InvalidKey(format!("failed to create temp seal secret: {}", e))
                })?;
            tmp.write_all(&secret).map_err(|e| {
                let _ = std::fs::remove_file(&tmp_path);
                IdentityError::InvalidKey(format!("failed to write temp seal secret: {}", e))
            })?;
            tmp.sync_all().map_err(|e| {
                let _ = std::fs::remove_file(&tmp_path);
                IdentityError::InvalidKey(format!("failed to sync temp seal secret: {}", e))
            })?;
        }

        let link_res = std::fs::hard_link(&tmp_path, &path);
        let _ = std::fs::remove_file(&tmp_path);

        match link_res {
            Ok(()) => {
                // Fsync parent directory so the .seal_key directory entry is durable across crashes
                if let Some(parent) = path.parent() {
                    if let Ok(dir) = std::fs::File::open(parent) {
                        let _ = dir.sync_all();
                    }
                }
                *cache = Some(secret.clone());
                Ok(secret)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let existing = read_existing(&path)?.ok_or_else(|| {
                    IdentityError::InvalidKey(
                        "seal secret disappeared immediately after AlreadyExists".to_string(),
                    )
                })?;
                *cache = Some(existing.clone());
                Ok(existing)
            }
            Err(e) => Err(IdentityError::InvalidKey(format!(
                "failed to publish seal secret at {}: {}",
                path.display(),
                e
            ))),
        }
    }

    fn lock_file_blocking(target: &std::path::Path) -> Result<std::fs::File, IdentityError> {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::AsRawFd;
        let lock_path = lock_sidecar_path(target);
        let file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(&lock_path)
            .map_err(|e| {
                IdentityError::InvalidKey(format!(
                    "failed to open seal secret lock {}: {}",
                    lock_path.display(),
                    e
                ))
            })?;
        #[allow(unsafe_code)]
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(IdentityError::InvalidKey(format!(
                "failed to lock {}: {}",
                lock_path.display(),
                std::io::Error::last_os_error()
            )));
        }
        Ok(file)
    }

    /// Read the machine-id (stable per physical/VM install).
    pub fn get_machine_id() -> Result<Vec<u8>, IdentityError> {
        for candidate in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
            if let Ok(contents) = std::fs::read_to_string(candidate) {
                let trimmed = contents.trim();
                if !trimmed.is_empty() {
                    return Ok(trimmed.as_bytes().to_vec());
                }
            }
        }
        Err(IdentityError::InvalidKey(
            "cannot read machine-id from /etc/machine-id or /var/lib/dbus/machine-id".to_string(),
        ))
    }

    /// Derive the per-file AEAD key: HKDF-SHA256(ikm = machine_id || seal_secret || uid,
    /// salt = salt, info = DOMAIN_SEPARATOR).
    pub fn derive_key(salt: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>, IdentityError> {
        let machine_id = get_machine_id()?;
        let secret = seal_secret()?;
        #[allow(unsafe_code)]
        let uid = unsafe { libc::getuid() };

        let mut ikm = Vec::with_capacity(machine_id.len() + secret.len() + 4);
        ikm.extend_from_slice(&machine_id);
        ikm.extend_from_slice(secret.as_slice());
        ikm.extend_from_slice(&uid.to_le_bytes());

        let hkdf = Hkdf::<Sha256>::new(Some(&ikm), salt);
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        hkdf.expand(DOMAIN_SEPARATOR, key.as_mut())
            .map_err(|e| IdentityError::InvalidKey(format!("HKDF failed: {e}")))?;
        Ok(key)
    }

    // --------------------------------------------------------------------
    // Linux TPM 2.0 sealing via /dev/tpmrm0 — sealer = 5 (NOT YET ENABLED)
    // --------------------------------------------------------------------
    //
    // Real TPM 2.0 sealing/unsealing (TPM2_CreatePrimary + TPM2_Create/
    // TPM2_Unseal with proper command marshaling and response parsing over
    // /dev/tpmrm0) is not implemented yet. Until it is, the Linux backend
    // always seals with machine-HKDF (sealer = 1). Storing the raw AEAD key
    // in `wrapped_key` would put the encryption key next to its own
    // ciphertext, so the placeholder protect/unprotect below MUST stay
    // disabled (PR #208 CodeRabbit Critical).
    //
    /// Check if /dev/tpmrm0 is available.
    #[allow(dead_code)] // Reserved for the future real TPM 2.0 backend.
    pub fn tpm2_available() -> bool {
        std::path::Path::new("/dev/tpmrm0").exists()
    }

    /// Seal a fresh random AEAD key under the platform sealer.
    ///
    /// The Linux TPM 2.0 backend is intentionally unavailable until real
    /// sealing is implemented (see the note above): this always seals with
    /// machine-HKDF and an empty wrapped key, and the caller records
    /// `Sealer::UnixMachineHkdf` accordingly.
    #[allow(dead_code)] // Reserved: the Linux seal() path derives the key directly.
    pub fn wrap_key(_salt: &[u8]) -> Result<(Zeroizing<[u8; KEY_LEN]>, Vec<u8>), IdentityError> {
        let key = derive_key(_salt)?;
        Ok((key, Vec::new()))
    }

    /// TPM 2.0-protect the 32-byte key using a sealed data object.
    ///
    /// Disabled until real TPM sealing is implemented: returning the key
    /// unchanged would store the plaintext AEAD key inside the "sealed"
    /// blob, defeating the seal entirely (PR #208 CodeRabbit Critical).
    #[allow(dead_code)]
    fn tpm2_protect(data: &[u8]) -> Result<Vec<u8>, IdentityError> {
        let _ = data;
        Err(IdentityError::InvalidKey(
            "Linux TPM 2.0 sealing is not implemented yet; using machine-HKDF".to_string(),
        ))
    }

    /// TPM 2.0-unprotect the wrapped key blob back to the 32-byte AEAD key.
    ///
    /// Disabled for the same reason as [`tpm2_protect`]: the placeholder
    /// copied the stored bytes verbatim, so any file copy would carry the
    /// key alongside its ciphertext.
    #[allow(dead_code)]
    pub fn tpm2_unwrap(wrapped: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>, IdentityError> {
        let _ = wrapped;
        Err(IdentityError::InvalidKey(
            "Linux TPM 2.0 unsealing is not implemented yet; using machine-HKDF".to_string(),
        ))
    }
}

/// macOS: Keychain master key + HKDF, with real Security.framework FFI.
#[cfg(target_os = "macos")]
mod os_seal {
    use super::*;

    /// Keychain service name for the master sealing key.
    const KEYCHAIN_SERVICE: &[u8] = b"ztlp.identity.seal";
    /// Account name for the master sealing key.
    const KEYCHAIN_ACCOUNT: &[u8] = b"master-key";

    // --------------------------------------------------------------------
    // CoreFoundation / Security FFI (raw externs — zero new Cargo deps)
    // --------------------------------------------------------------------

    #[allow(non_camel_case_types)]
    type CFStringRef = *const std::ffi::c_void;
    #[allow(non_camel_case_types)]
    type CFDictionaryRef = *const std::ffi::c_void;
    #[allow(non_camel_case_types)]
    type CFTypeRef = *const std::ffi::c_void;
    #[allow(non_camel_case_types)]
    type CFDataRef = *const std::ffi::c_void;
    #[allow(non_camel_case_types)]
    type CFIndex = isize;
    #[allow(non_camel_case_types)]
    type OSStatus = i32;

    // Apple framework constants are DATA symbols linked from system frameworks.
    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        static kCFAllocatorDefault: CFTypeRef;
        static kCFBooleanTrue: CFTypeRef;
        static kCFTypeDictionaryKeyCallBacks: u8;
        static kCFTypeDictionaryValueCallBacks: u8;

        fn CFStringCreateWithBytes(
            alloc: CFTypeRef,
            bytes: *const u8,
            numBytes: CFIndex,
            encoding: u32,
            isExternalRepresentation: u8,
        ) -> CFStringRef;
        fn CFDataCreate(alloc: CFTypeRef, bytes: *const u8, length: CFIndex) -> CFDataRef;
        fn CFDataGetBytePtr(data: CFDataRef) -> *const u8;
        fn CFDataGetLength(data: CFDataRef) -> CFIndex;
        fn CFRelease(cf: CFTypeRef);
        fn CFDictionaryCreate(
            alloc: CFTypeRef,
            keys: *const CFTypeRef,
            values: *const CFTypeRef,
            numValues: CFIndex,
            keyCallbacks: *const std::ffi::c_void,
            valueCallbacks: *const std::ffi::c_void,
        ) -> CFDictionaryRef;
    }

    #[link(name = "Security", kind = "framework")]
    extern "C" {
        static kSecClass: CFStringRef;
        static kSecClassGenericPassword: CFStringRef;
        static kSecAttrService: CFStringRef;
        static kSecAttrAccount: CFStringRef;
        static kSecAttrAccessible: CFStringRef;
        static kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly: CFStringRef;
        static kSecValueData: CFStringRef;
        static kSecReturnData: CFStringRef;
        static kSecMatchLimit: CFStringRef;
        static kSecMatchLimitOne: CFStringRef;

        fn SecItemAdd(query: CFDictionaryRef, result: *mut CFTypeRef) -> OSStatus;
        fn SecItemCopyMatching(query: CFDictionaryRef, result: *mut CFTypeRef) -> OSStatus;
    }

    // errSecSuccess = 0, errSecItemNotFound = -25300, errSecDuplicateItem = -25299
    const ERR_SEC_SUCCESS: OSStatus = 0;
    const ERR_SEC_ITEM_NOT_FOUND: OSStatus = -25300;
    const ERR_SEC_DUPLICATE_ITEM: OSStatus = -25299;
    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

    /// RAII guard: CFRelease on drop.
    struct CfGuard(CFTypeRef);
    impl Drop for CfGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                #[allow(unsafe_code)]
                unsafe {
                    CFRelease(self.0);
                }
            }
        }
    }

    // --------------------------------------------------------------------
    // Keychain master key management
    // --------------------------------------------------------------------

    /// Load (or create) the persistent 32-byte master sealing key from the
    /// login Keychain. The item is stored `AfterFirstUnlockThisDeviceOnly`
    /// so it never syncs and survives reboots.
    pub fn keychain_master_key() -> Result<Zeroizing<[u8; KEY_LEN]>, IdentityError> {
        #[allow(unsafe_code)]
        unsafe {
            let key_cbs = &kCFTypeDictionaryKeyCallBacks as *const u8 as *const std::ffi::c_void;
            let val_cbs = &kCFTypeDictionaryValueCallBacks as *const u8 as *const std::ffi::c_void;

            let service = CFStringCreateWithBytes(
                kCFAllocatorDefault,
                KEYCHAIN_SERVICE.as_ptr(),
                KEYCHAIN_SERVICE.len() as CFIndex,
                K_CF_STRING_ENCODING_UTF8,
                0,
            );
            if service.is_null() {
                return Err(IdentityError::InvalidKey(
                    "CFStringCreateWithBytes(service) failed".to_string(),
                ));
            }
            let _service_guard = CfGuard(service);

            let account = CFStringCreateWithBytes(
                kCFAllocatorDefault,
                KEYCHAIN_ACCOUNT.as_ptr(),
                KEYCHAIN_ACCOUNT.len() as CFIndex,
                K_CF_STRING_ENCODING_UTF8,
                0,
            );
            if account.is_null() {
                return Err(IdentityError::InvalidKey(
                    "CFStringCreateWithBytes(account) failed".to_string(),
                ));
            }
            let _account_guard = CfGuard(account);

            // Try to copy the existing item first.
            let keys: [CFTypeRef; 5] = [
                kSecClass,
                kSecAttrService,
                kSecAttrAccount,
                kSecReturnData,
                kSecMatchLimit,
            ];
            let values: [CFTypeRef; 5] = [
                kSecClassGenericPassword,
                service,
                account,
                kCFBooleanTrue,
                kSecMatchLimitOne,
            ];

            let query = CFDictionaryCreate(
                kCFAllocatorDefault,
                keys.as_ptr(),
                values.as_ptr(),
                5,
                key_cbs,
                val_cbs,
            );
            if query.is_null() {
                return Err(IdentityError::InvalidKey(
                    "CFDictionaryCreate(query) failed".to_string(),
                ));
            }
            let _query_guard = CfGuard(query);

            let mut result: CFTypeRef = std::ptr::null();
            let status = SecItemCopyMatching(query, &mut result);

            if status == ERR_SEC_SUCCESS && !result.is_null() {
                let _data_guard = CfGuard(result);
                let len = CFDataGetLength(result);
                let ptr = CFDataGetBytePtr(result);
                if len as usize != KEY_LEN || ptr.is_null() {
                    return Err(IdentityError::InvalidKey(format!(
                        "keychain master key has wrong length: {}",
                        len
                    )));
                }
                let mut key = Zeroizing::new([0u8; KEY_LEN]);
                std::ptr::copy_nonoverlapping(ptr, key.as_mut_ptr(), KEY_LEN);
                return Ok(key);
            }

            if status != ERR_SEC_ITEM_NOT_FOUND {
                return Err(IdentityError::InvalidKey(format!(
                    "SecItemCopyMatching failed: {status}"
                )));
            }

            // Not found — create a fresh random master key.
            let mut master = Zeroizing::new([0u8; KEY_LEN]);
            rand::thread_rng().fill_bytes(master.as_mut());

            let add_keys: [CFTypeRef; 5] = [
                kSecClass,
                kSecAttrService,
                kSecAttrAccount,
                kSecAttrAccessible,
                kSecValueData,
            ];
            let value_data = CFDataCreate(kCFAllocatorDefault, master.as_ptr(), KEY_LEN as CFIndex);
            if value_data.is_null() {
                return Err(IdentityError::InvalidKey(
                    "CFDataCreate(master key) failed".to_string(),
                ));
            }
            let _value_guard = CfGuard(value_data);

            let add_values: [CFTypeRef; 5] = [
                kSecClassGenericPassword,
                service,
                account,
                kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
                value_data,
            ];

            let add_query = CFDictionaryCreate(
                kCFAllocatorDefault,
                add_keys.as_ptr(),
                add_values.as_ptr(),
                5,
                key_cbs,
                val_cbs,
            );
            if add_query.is_null() {
                return Err(IdentityError::InvalidKey(
                    "CFDictionaryCreate(add query) failed".to_string(),
                ));
            }
            let _add_query_guard = CfGuard(add_query);

            let add_status = SecItemAdd(add_query, std::ptr::null_mut());
            if add_status == ERR_SEC_DUPLICATE_ITEM {
                // Another process stored a master first — reload it.
                let mut result: CFTypeRef = std::ptr::null();
                let status = SecItemCopyMatching(query, &mut result);
                if status != ERR_SEC_SUCCESS || result.is_null() {
                    return Err(IdentityError::InvalidKey(format!(
                        "SecItemAdd duplicate but SecItemCopyMatching failed: {status}"
                    )));
                }
                let _data_guard = CfGuard(result);
                let len = CFDataGetLength(result);
                let ptr = CFDataGetBytePtr(result);
                if len as usize != KEY_LEN || ptr.is_null() {
                    return Err(IdentityError::InvalidKey(format!(
                        "reloaded keychain master key has wrong length: {}",
                        len
                    )));
                }
                let mut key = Zeroizing::new([0u8; KEY_LEN]);
                std::ptr::copy_nonoverlapping(ptr, key.as_mut_ptr(), KEY_LEN);
                return Ok(key);
            }
            if add_status != ERR_SEC_SUCCESS {
                return Err(IdentityError::InvalidKey(format!(
                    "SecItemAdd(master key) failed: {add_status}"
                )));
            }

            Ok(master)
        }
    }

    /// Derive the per-file AEAD key from the Keychain master key + salt.
    pub fn derive_from_master(
        master: &Zeroizing<[u8; KEY_LEN]>,
        salt: &[u8],
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, IdentityError> {
        let hkdf = Hkdf::<Sha256>::new(Some(salt), master.as_slice());
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        hkdf.expand(DOMAIN_SEPARATOR, key.as_mut())
            .map_err(|e| IdentityError::InvalidKey(format!("HKDF failed: {e}")))?;
        Ok(key)
    }
}

/// Windows: DPAPI key wrapping + LockFileEx exclusive file locking.
#[cfg(target_os = "windows")]
mod os_seal {
    use super::*;

    // --------------------------------------------------------------------
    // Win32 FFI (raw extern "system" — works on both gnu and msvc targets)
    // --------------------------------------------------------------------

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        h_event: isize,
    }

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptProtectData(
            data_in: *const DataBlob,
            descr: *const u16,
            entropy: *const DataBlob,
            reserved: *mut std::ffi::c_void,
            reserved2: *mut std::ffi::c_void,
            flags: u32,
            data_out: *mut DataBlob,
        ) -> i32;
        fn CryptUnprotectData(
            data_in: *const DataBlob,
            descr: *mut *mut u16,
            entropy: *const DataBlob,
            reserved: *mut std::ffi::c_void,
            reserved2: *mut std::ffi::c_void,
            flags: u32,
            data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(mem: *mut std::ffi::c_void) -> *mut std::ffi::c_void;
        fn LockFileEx(
            file: isize,
            flags: u32,
            reserved: u32,
            n_low_byte: u32,
            n_high_byte: u32,
            overlapped: *mut Overlapped,
        ) -> i32;
        fn UnlockFileEx(
            file: isize,
            reserved: u32,
            n_low_byte: u32,
            n_high_byte: u32,
            overlapped: *const Overlapped,
        ) -> i32;
    }

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;
    const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x2;
    const LOCKFILE_FAIL_IMMEDIATELY: u32 = 0x1;

    /// Generate a fresh random AEAD key and wrap it with TPM CNG (preferred)
    /// or DPAPI (fallback). Returns (key, wrapped_blob, sealer_used).
    pub fn wrap_key(
        _salt: &[u8],
    ) -> Result<(Zeroizing<[u8; KEY_LEN]>, Vec<u8>, Sealer), IdentityError> {
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        rand::thread_rng().fill_bytes(key.as_mut());

        // Try TPM CNG first, fall back to DPAPI if unavailable.
        match tpm_cng_protect(key.as_slice()) {
            Ok(blob) => Ok((key, blob, Sealer::WindowsTpmCng)),
            Err(_) => {
                // Fallback to DPAPI.
                let blob = dpapi_protect(key.as_slice())?;
                Ok((key, blob, Sealer::WindowsDpapi))
            }
        }
    }

    /// DPAPI-protect the 32-byte key with domain-separated entropy.
    fn dpapi_protect(data: &[u8]) -> Result<Vec<u8>, IdentityError> {
        #[allow(unsafe_code)]
        unsafe {
            let entropy = DataBlob {
                cb_data: DOMAIN_SEPARATOR.len() as u32,
                pb_data: DOMAIN_SEPARATOR.as_ptr() as *mut u8,
            };
            let data_in = DataBlob {
                cb_data: data.len() as u32,
                pb_data: data.as_ptr() as *mut u8,
            };
            let mut data_out = DataBlob {
                cb_data: 0,
                pb_data: std::ptr::null_mut(),
            };

            let ok = CryptProtectData(
                &data_in,
                std::ptr::null(),
                &entropy,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut data_out,
            );
            if ok == 0 {
                return Err(IdentityError::InvalidKey(
                    "CryptProtectData failed".to_string(),
                ));
            }
            if data_out.pb_data.is_null() || data_out.cb_data == 0 {
                return Err(IdentityError::InvalidKey(
                    "CryptProtectData returned empty blob".to_string(),
                ));
            }

            let blob =
                std::slice::from_raw_parts(data_out.pb_data, data_out.cb_data as usize).to_vec();
            LocalFree(data_out.pb_data as *mut std::ffi::c_void);
            Ok(blob)
        }
    }

    /// DPAPI-unprotect the wrapped key blob back to the 32-byte AEAD key.
    pub fn dpapi_unwrap(wrapped: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>, IdentityError> {
        if wrapped.len() < 64 {
            // DPAPI blobs are ~100+ bytes; anything shorter is corrupt.
            return Err(IdentityError::InvalidKey(
                "DPAPI wrapped key blob too short".to_string(),
            ));
        }
        #[allow(unsafe_code)]
        unsafe {
            let entropy = DataBlob {
                cb_data: DOMAIN_SEPARATOR.len() as u32,
                pb_data: DOMAIN_SEPARATOR.as_ptr() as *mut u8,
            };
            let data_in = DataBlob {
                cb_data: wrapped.len() as u32,
                pb_data: wrapped.as_ptr() as *mut u8,
            };
            let mut data_out = DataBlob {
                cb_data: 0,
                pb_data: std::ptr::null_mut(),
            };

            let ok = CryptUnprotectData(
                &data_in,
                std::ptr::null_mut(),
                &entropy,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut data_out,
            );
            if ok == 0 {
                return Err(IdentityError::InvalidKey(
                    "CryptUnprotectData failed (wrong user or machine?)".to_string(),
                ));
            }
            if data_out.pb_data.is_null() || data_out.cb_data != KEY_LEN as u32 {
                if !data_out.pb_data.is_null() {
                    LocalFree(data_out.pb_data as *mut std::ffi::c_void);
                }
                return Err(IdentityError::InvalidKey(
                    "CryptUnprotectData returned unexpected key length".to_string(),
                ));
            }

            let mut key = Zeroizing::new([0u8; KEY_LEN]);
            std::ptr::copy_nonoverlapping(data_out.pb_data, key.as_mut_ptr(), KEY_LEN);
            // Zeroize the DPAPI output buffer before freeing.
            std::ptr::write_bytes(data_out.pb_data, 0, KEY_LEN);
            LocalFree(data_out.pb_data as *mut std::ffi::c_void);
            Ok(key)
        }
    }

    /// Acquire an exclusive LockFileEx on an already-opened file handle.
    pub fn lock_file_ex(handle: isize) -> Result<(), IdentityError> {
        #[allow(unsafe_code)]
        unsafe {
            let mut ov = Overlapped {
                internal: 0,
                internal_high: 0,
                offset: 0,
                offset_high: 0,
                h_event: 0, // synchronous (no event)
            };
            let ok = LockFileEx(
                handle,
                LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                0,
                u32::MAX,
                u32::MAX,
                &mut ov,
            );
            if ok == 0 {
                return Err(IdentityError::InvalidKey(
                    "LockFileEx failed (identity file locked by another process)".to_string(),
                ));
            }
        }
        Ok(())
    }

    /// Release the LockFileEx lock (best-effort on drop).
    pub fn unlock_file(handle: isize) {
        #[allow(unsafe_code)]
        unsafe {
            let ov = Overlapped {
                internal: 0,
                internal_high: 0,
                offset: 0,
                offset_high: 0,
                h_event: 0,
            };
            UnlockFileEx(handle, 0, u32::MAX, u32::MAX, &ov);
        }
    }

    // --------------------------------------------------------------------
    // TPM CNG sealing (NCrypt API) — sealer = 4
    // --------------------------------------------------------------------

    #[link(name = "ncrypt")]
    extern "system" {
        fn NCryptOpenStorageProvider(
            provider: *mut *mut std::ffi::c_void,
            provider_name: *const u16,
            flags: u32,
        ) -> i32;
        fn NCryptOpenKey(
            provider: *mut std::ffi::c_void,
            key: *mut *mut std::ffi::c_void,
            key_name: *const u16,
            key_spec: u32,
            flags: u32,
        ) -> i32;
        fn NCryptCreatePersistedKey(
            provider: *mut std::ffi::c_void,
            key: *mut *mut std::ffi::c_void,
            alg_id: *const u16,
            key_name: *const u16,
            legacy_key_spec: u32,
            flags: u32,
        ) -> i32;
        fn NCryptSetProperty(
            key: *mut std::ffi::c_void,
            property: *const u16,
            input: *const std::ffi::c_void,
            input_length: u32,
            flags: u32,
        ) -> i32;
        fn NCryptFinalizeKey(key: *mut std::ffi::c_void, flags: u32) -> i32;
        fn NCryptEncrypt(
            key: *mut std::ffi::c_void,
            plain: *const u8,
            plain_length: u32,
            padding_info: *const std::ffi::c_void,
            cipher: *mut u8,
            cipher_length: u32,
            result_length: *mut u32,
            flags: u32,
        ) -> i32;
        fn NCryptDecrypt(
            key: *mut std::ffi::c_void,
            cipher: *const u8,
            cipher_length: u32,
            padding_info: *const std::ffi::c_void,
            plain: *mut u8,
            plain_length: u32,
            result_length: *mut u32,
            flags: u32,
        ) -> i32;
        fn NCryptFreeObject(handle: *mut std::ffi::c_void) -> i32;
    }

    const MS_PLATFORM_CRYPTO_PROVIDER: &[u16] = &[
        0x004D, 0x0069, 0x0063, 0x0072, 0x006F, 0x0073, 0x006F, 0x0066, 0x0074, 0x0020, 0x0050,
        0x006C, 0x0061, 0x0074, 0x0066, 0x006F, 0x0072, 0x006D, 0x0020, 0x0043, 0x0072, 0x0079,
        0x0070, 0x0074, 0x006F, 0x0020, 0x0050, 0x0072, 0x006F, 0x0076, 0x0069, 0x0064, 0x0065,
        0x0072, 0x0000, // "Microsoft Platform Crypto Provider\0"
    ];
    const ZTLP_TPM_KEY_NAME: &[u16] = &[
        0x007A, 0x0074, 0x006C, 0x0070, 0x002E, 0x0069, 0x0064, 0x0065, 0x006E, 0x0074, 0x0069,
        0x0074, 0x0079, 0x002E, 0x0074, 0x0070, 0x006D, 0x002E, 0x0076, 0x0032,
        0x0000, // "ztlp.identity.tpm.v2\0"
    ];
    /// BCRYPT_RSA_ALG_ID (bcrypt.h): "RSA" algorithm identifier for
    /// NCryptCreatePersistedKey.
    const BCRYPT_RSA_ALG_ID: &[u16] = &[0x0052, 0x0073, 0x0061, 0x0000];
    /// dwLegacyKeySpec for an AT_KEYEXCHANGE RSA key (ncrypt.h): must match
    /// the key spec passed to NCryptOpenKey.
    const NCRYPT_RSA_LEGACY_KEY_SPEC: u32 = 1;
    /// NCRYPT_PAD_OAEP_FLAG (ncrypt.h). The previous value 0x28 was wrong
    /// (PR #208 CodeRabbit Major).
    const NCRYPT_PAD_OAEP_FLAG: u32 = 0x00000004;
    /// NCRYPT_MACHINE_KEY_FLAG: the sealing key is bound to the machine so
    /// any process running as the same user can unseal (ncrypt.h).
    const NCRYPT_MACHINE_KEY_FLAG: u32 = 0x00004000;
    /// NCRYPT_LENGTH_PROPERTY (ncrypt.h): sets the RSA key length in bits
    /// via NCryptSetProperty before finalization. UTF-16 "Length".
    const NCRYPT_LENGTH_PROPERTY: &[u16] =
        &[0x004C, 0x0065, 0x006E, 0x0067, 0x0074, 0x0068, 0x0000];
    /// BCRYPT_OAEP_PADDING_INFO (bcrypt.h): required padding descriptor for
    /// NCRYPT_PAD_OAEP_FLAG. SHA-1 hash + MGF1 + empty label, matching the
    /// Windows default OAEP parameters.
    #[repr(C)]
    struct BcryptOaepPaddingInfo {
        psz_alg: *const u16, // BCRYPT_SHA1_ALGORITHM
        pb_label: *const u8,
        cb_label: u32,
    }

    /// BCRYPT_SHA1_ALGORITHM (bcrypt.h): "SHA1" as UTF-16.
    const BCRYPT_SHA1_ALGORITHM: &[u16] = &[0x0053, 0x0048, 0x0041, 0x0031, 0x0000];

    /// Build the OAEP padding descriptor used by all four NCrypt calls.
    fn oaep_padding_info() -> BcryptOaepPaddingInfo {
        BcryptOaepPaddingInfo {
            psz_alg: BCRYPT_SHA1_ALGORITHM.as_ptr(),
            pb_label: std::ptr::null(),
            cb_label: 0,
        }
    }

    /// TPM CNG-protect the 32-byte key using RSA-OAEP.
    fn tpm_cng_protect(data: &[u8]) -> Result<Vec<u8>, IdentityError> {
        #[allow(unsafe_code)]
        unsafe {
            let mut provider: *mut std::ffi::c_void = std::ptr::null_mut();
            let mut key: *mut std::ffi::c_void = std::ptr::null_mut();

            // Open the Microsoft Platform Crypto Provider.
            let hr =
                NCryptOpenStorageProvider(&mut provider, MS_PLATFORM_CRYPTO_PROVIDER.as_ptr(), 0);
            if hr != 0 {
                return Err(IdentityError::InvalidKey(format!(
                    "NCryptOpenStorageProvider failed: {hr}"
                )));
            }

            // Try to open an existing TPM key (AT_KEYEXCHANGE, key spec 1).
            // Must use the same key scope as creation: machine-scoped (PR #208 Greptile P1).
            let hr = NCryptOpenKey(
                provider,
                &mut key,
                ZTLP_TPM_KEY_NAME.as_ptr(),
                NCRYPT_RSA_LEGACY_KEY_SPEC,
                NCRYPT_MACHINE_KEY_FLAG,
            );

            if hr != 0 {
                // Key doesn't exist; create it. dwLegacyKeySpec must match
                // the NCryptOpenKey key spec. The previous creation flags
                // (0x2 | 0x4) were not valid CNG creation flags and made
                // NCryptCreatePersistedKey fail, silently falling back to
                // DPAPI even when a TPM was available (PR #208 Greptile P1).
                // Creation uses the default flags; any required key policies
                // are set through NCryptSetProperty named properties instead.
                let hr = NCryptCreatePersistedKey(
                    provider,
                    &mut key,
                    BCRYPT_RSA_ALG_ID.as_ptr(),
                    ZTLP_TPM_KEY_NAME.as_ptr(),
                    NCRYPT_RSA_LEGACY_KEY_SPEC,
                    NCRYPT_MACHINE_KEY_FLAG,
                );
                if hr != 0 {
                    NCryptFreeObject(provider);
                    return Err(IdentityError::InvalidKey(format!(
                        "NCryptCreatePersistedKey failed: {hr}"
                    )));
                }

                // Set the RSA key length to 2048 bits via the named property.
                let key_length: u32 = 2048;
                let hr = NCryptSetProperty(
                    key,
                    NCRYPT_LENGTH_PROPERTY.as_ptr(),
                    &key_length as *const u32 as *const std::ffi::c_void,
                    std::mem::size_of::<u32>() as u32,
                    0,
                );
                if hr != 0 {
                    NCryptFreeObject(key);
                    NCryptFreeObject(provider);
                    return Err(IdentityError::InvalidKey(format!(
                        "NCryptSetProperty (length) failed: {hr}"
                    )));
                }

                // Finalize the key.
                let hr = NCryptFinalizeKey(key, 0);
                if hr != 0 {
                    NCryptFreeObject(key);
                    NCryptFreeObject(provider);
                    return Err(IdentityError::InvalidKey(format!(
                        "NCryptFinalizeKey failed: {hr}"
                    )));
                }
            }

            // Encrypt the key with OAEP padding (SHA-1 + MGF1, empty label).
            let pad_info = oaep_padding_info();
            let mut cipher_length: u32 = 0;
            let hr = NCryptEncrypt(
                key,
                data.as_ptr(),
                data.len() as u32,
                &pad_info as *const BcryptOaepPaddingInfo as *const std::ffi::c_void,
                std::ptr::null_mut(),
                0,
                &mut cipher_length,
                NCRYPT_PAD_OAEP_FLAG,
            );

            if hr != 0 && hr != (0x80090027u32 as i32)
            /* NCRYPT_BUFFER_LENGTH */
            {
                NCryptFreeObject(key);
                NCryptFreeObject(provider);
                return Err(IdentityError::InvalidKey(format!(
                    "NCryptEncrypt (length query) failed: {hr}"
                )));
            }

            let mut cipher = vec![0u8; cipher_length as usize];
            let hr = NCryptEncrypt(
                key,
                data.as_ptr(),
                data.len() as u32,
                &pad_info as *const BcryptOaepPaddingInfo as *const std::ffi::c_void,
                cipher.as_mut_ptr(),
                cipher_length,
                &mut cipher_length,
                NCRYPT_PAD_OAEP_FLAG,
            );

            NCryptFreeObject(key);
            NCryptFreeObject(provider);

            if hr != 0 {
                return Err(IdentityError::InvalidKey(format!(
                    "NCryptEncrypt failed: {hr}"
                )));
            }

            cipher.truncate(cipher_length as usize);
            Ok(cipher)
        }
    }

    /// TPM CNG-unprotect the wrapped key blob back to the 32-byte AEAD key.
    pub fn tpm_cng_unwrap(wrapped: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>, IdentityError> {
        if wrapped.len() < 64 {
            return Err(IdentityError::InvalidKey(
                "TPM wrapped key blob too short".to_string(),
            ));
        }

        #[allow(unsafe_code)]
        unsafe {
            let mut provider: *mut std::ffi::c_void = std::ptr::null_mut();
            let mut key: *mut std::ffi::c_void = std::ptr::null_mut();

            // Open the Microsoft Platform Crypto Provider.
            let hr =
                NCryptOpenStorageProvider(&mut provider, MS_PLATFORM_CRYPTO_PROVIDER.as_ptr(), 0);
            if hr != 0 {
                return Err(IdentityError::InvalidKey(format!(
                    "NCryptOpenStorageProvider failed: {hr}"
                )));
            }

            // Open the TPM key (same machine scope as creation; PR #208 Greptile P1).
            let hr = NCryptOpenKey(
                provider,
                &mut key,
                ZTLP_TPM_KEY_NAME.as_ptr(),
                NCRYPT_RSA_LEGACY_KEY_SPEC,
                NCRYPT_MACHINE_KEY_FLAG,
            );
            if hr != 0 {
                NCryptFreeObject(provider);
                return Err(IdentityError::InvalidKey(format!(
                    "NCryptOpenKey failed: {hr}"
                )));
            }

            // Decrypt the key (OAEP padding, SHA-1 + MGF1, empty label).
            let pad_info = oaep_padding_info();
            let mut plain_length: u32 = 0;
            let hr = NCryptDecrypt(
                key,
                wrapped.as_ptr(),
                wrapped.len() as u32,
                &pad_info as *const BcryptOaepPaddingInfo as *const std::ffi::c_void,
                std::ptr::null_mut(),
                0,
                &mut plain_length,
                NCRYPT_PAD_OAEP_FLAG,
            );

            if hr != 0 && hr != (0x80090027u32 as i32)
            /* NCRYPT_BUFFER_LENGTH */
            {
                NCryptFreeObject(key);
                NCryptFreeObject(provider);
                return Err(IdentityError::InvalidKey(format!(
                    "NCryptDecrypt (length query) failed: {hr}"
                )));
            }

            if plain_length != KEY_LEN as u32 {
                NCryptFreeObject(key);
                NCryptFreeObject(provider);
                return Err(IdentityError::InvalidKey(format!(
                    "TPM decrypt returned unexpected key length: {plain_length}"
                )));
            }

            let mut plain = Zeroizing::new(vec![0u8; plain_length as usize]);
            let hr = NCryptDecrypt(
                key,
                wrapped.as_ptr(),
                wrapped.len() as u32,
                &pad_info as *const BcryptOaepPaddingInfo as *const std::ffi::c_void,
                plain.as_mut_ptr(),
                plain_length,
                &mut plain_length,
                NCRYPT_PAD_OAEP_FLAG,
            );

            NCryptFreeObject(key);
            NCryptFreeObject(provider);

            if hr != 0 {
                return Err(IdentityError::InvalidKey(format!(
                    "NCryptDecrypt failed: {hr}"
                )));
            }

            let mut key_array = Zeroizing::new([0u8; KEY_LEN]);
            key_array.copy_from_slice(&plain);
            Ok(key_array)
        }
    }
}

// ============================================================================
// File locking (RAII)
// ============================================================================

/// RAII exclusive lock on the identity file.
///
/// - Unix: `flock(LOCK_EX | LOCK_NB)` on the file descriptor; released on
///   drop with `LOCK_UN` (the close also releases it).
/// - Windows: `LockFileEx(LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY)`;
///   released on drop with `UnlockFileEx`. A second concurrent acquire fails
///   immediately; after drop it succeeds.
#[derive(Debug)]
#[allow(dead_code)] // `file` field kept alive to hold the OS handle on Windows
pub struct IdentityFileLock {
    #[cfg(unix)]
    file: File,
    #[cfg(windows)]
    file: File,
    #[cfg(windows)]
    handle: isize,
}

impl IdentityFileLock {
    /// Open `path` and take an exclusive, non-blocking lock. Fails with
    /// `IdentityError::InvalidKey` if another process already holds it.
    pub fn acquire(path: &Path) -> Result<Self, IdentityError> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .open(path)?;

        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            #[allow(unsafe_code)]
            unsafe {
                use libc::{flock, LOCK_EX, LOCK_NB};
                let ret = flock(file.as_raw_fd(), LOCK_EX | LOCK_NB);
                if ret != 0 {
                    return Err(IdentityError::InvalidKey(
                        "identity file is locked by another process".to_string(),
                    ));
                }
            }
            Ok(IdentityFileLock { file })
        }

        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            #[allow(unsafe_code)]
            let handle = file.as_raw_handle() as isize;
            os_seal::lock_file_ex(handle)?;
            Ok(IdentityFileLock { file, handle })
        }
    }
}

impl Drop for IdentityFileLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            #[allow(unsafe_code)]
            unsafe {
                libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
            }
        }
        #[cfg(windows)]
        {
            os_seal::unlock_file(self.handle);
        }
    }
}

// ============================================================================
// Public store API
// ============================================================================

/// Compute the stable `.lock` sidecar path for an identity file.
///
/// The sidecar is a persistent file (e.g. `identity.json.lock`) that survives
/// atomic renames of the target. Locking this sidecar instead of the target
/// itself ensures that concurrent writers/readers always lock the SAME object,
/// even when a rename swaps the target's inode (MAJ[6] fix).
pub fn lock_sidecar_path(path: &Path) -> std::path::PathBuf {
    let mut lock = path.as_os_str().to_os_string();
    lock.push(".lock");
    std::path::PathBuf::from(lock)
}

/// Encrypted identity store operations.
pub struct IdentityStore;

impl IdentityStore {
    /// Encrypt `identity_json` and write it atomically to `path`
    /// (temp file + fsync + rename, mode `0600` on Unix).
    ///
    /// Takes an exclusive [`IdentityFileLock`] on the stable `.lock` sidecar
    /// (not the target file) so a concurrent writer cannot interleave even
    /// when the target inode is replaced by an atomic rename.
    pub fn save_encrypted(path: &Path, identity_json: &str) -> Result<(), IdentityError> {
        // Lock the stable sidecar (survives renames) against concurrent writers/readers.
        let lock_path = lock_sidecar_path(path);
        let _lock = IdentityFileLock::acquire(&lock_path)?;

        Self::save_encrypted_unlocked(path, identity_json)
    }

    /// Internal: write encrypted envelope without acquiring the lock.
    ///
    /// Caller MUST already hold the lock on `lock_sidecar_path(path)`.
    pub(crate) fn save_encrypted_unlocked(
        path: &Path,
        identity_json: &str,
    ) -> Result<(), IdentityError> {
        let envelope_bytes = Envelope::seal(identity_json.as_bytes())?;

        // Atomic write: temp file in the same dir -> fsync -> rename.
        //
        // PR #204 review #10: temp-file guard removes the temp file on every
        // failure path (seal is above; write/sync/rename below) so a failed
        // save never leaves encrypted key material behind under the temp
        // name. On success the guard's remove is a no-op (renamed away).
        let tmp_path = sibling_tmp_path(path);
        struct TmpGuard<'a>(&'a Path);
        impl Drop for TmpGuard<'_> {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(self.0);
            }
        }
        let _tmp_guard = TmpGuard(&tmp_path);

        let mut file = new_private_file(&tmp_path)?;
        file.write_all(&envelope_bytes)?;
        file.sync_all()?;
        drop(file);

        std::fs::rename(&tmp_path, path)?;
        set_private_perms(path)?;
        Ok(())
    }

    /// Load identity JSON from `path`.
    ///
    /// - `ZTLPID2\0` envelope: decrypt + authenticate (fails closed on
    ///   tampering, wrong machine, or wrong user).
    /// - Legacy plaintext JSON: return as-is. The caller (`NodeIdentity::load`)
    ///   validates the JSON structure first and persists the encrypted
    ///   envelope via [`Self::save_encrypted`] only once the identity parses,
    ///   so a file that fails validation is never rewritten or migrated.
    pub fn load_or_migrate(path: &Path) -> Result<String, IdentityError> {
        let bytes = std::fs::read(path)?;

        if bytes.starts_with(MAGIC_V2) {
            let (envelope, aad) = Envelope::parse(&bytes)?;
            let plaintext = envelope.open(&aad)?;
            return String::from_utf8(plaintext).map_err(|_| {
                IdentityError::InvalidKey("decrypted identity is not valid UTF-8".to_string())
            });
        }

        // Legacy plaintext JSON: validate UTF-8 here; the caller validates
        // the JSON structure before triggering migration.
        String::from_utf8(bytes)
            .map_err(|_| IdentityError::InvalidKey("identity file is not valid UTF-8".to_string()))
    }
}

/// Sibling temp path for atomic writes: `<name>.ztlp-tmp` in the same dir.
fn sibling_tmp_path(path: &Path) -> std::path::PathBuf {
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(".ztlp-tmp");
    std::path::PathBuf::from(tmp)
}

/// Open (create/truncate) a file with owner-only permissions on Unix.
fn new_private_file(path: &Path) -> Result<File, std::io::Error> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
    }
}

/// Force mode `0600` on Unix (no-op elsewhere; NTFS inherits the dir ACL).
fn set_private_perms(path: &Path) -> Result<(), std::io::Error> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(path)?.permissions();
        perms.set_mode(0o600);
        std::fs::set_permissions(path, perms)?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn envelope_parse_roundtrip() {
        let env = Envelope {
            version: VERSION_V2,
            sealer: PLATFORM_SEALER,
            salt: [7u8; SALT_LEN],
            nonce: [9u8; NONCE_LEN],
            wrapped_key: vec![1, 2, 3, 4],
            ciphertext: vec![0u8; 48],
        };
        let bytes = env.to_bytes();
        let (parsed, aad) = Envelope::parse(&bytes).unwrap();

        assert_eq!(parsed.version, VERSION_V2);
        assert_eq!(parsed.sealer, PLATFORM_SEALER);
        assert_eq!(parsed.salt, env.salt);
        assert_eq!(parsed.nonce, env.nonce);
        assert_eq!(parsed.wrapped_key, env.wrapped_key);
        assert_eq!(parsed.ciphertext, env.ciphertext);
        // AAD covers the ENTIRE header including wrapped_key.
        assert_eq!(aad.len(), HEADER_FIXED_LEN + env.wrapped_key.len());
    }

    #[test]
    fn parse_rejects_bad_magic_and_version() {
        let env = Envelope {
            version: VERSION_V2,
            sealer: PLATFORM_SEALER,
            salt: [0u8; SALT_LEN],
            nonce: [0u8; NONCE_LEN],
            wrapped_key: vec![],
            ciphertext: vec![0u8; 16],
        };
        let mut bytes = env.to_bytes();
        bytes[0] = b'X'; // break magic
        assert!(Envelope::parse(&bytes).is_err());

        let mut bytes = env.to_bytes();
        bytes[MAGIC_V2.len()] = 3; // bad version
        assert!(Envelope::parse(&bytes).is_err());

        let mut bytes = env.to_bytes();
        bytes[MAGIC_V2.len() + 1] = 9; // bad sealer
        assert!(Envelope::parse(&bytes).is_err());
    }

    #[test]
    fn seal_open_roundtrip_and_key_is_not_in_plaintext() {
        let plaintext = r#"{"node_id":"abc123","static_private_key":"deadbeef"}"#;
        let bytes = Envelope::seal(plaintext.as_bytes()).unwrap();

        // Raw file bytes must NOT contain the plaintext.
        assert!(!bytes.starts_with(b"{"));
        assert!(bytes.starts_with(MAGIC_V2));
        let as_lossy = String::from_utf8_lossy(&bytes);
        assert!(!as_lossy.contains("deadbeef"));
        assert!(!as_lossy.contains("abc123"));

        let (env, aad) = Envelope::parse(&bytes).unwrap();
        let decrypted = env.open(&aad).unwrap();
        assert_eq!(String::from_utf8(decrypted).unwrap(), plaintext);
    }

    #[test]
    fn tampered_ciphertext_fails_closed() {
        let bytes = Envelope::seal(b"secret identity json").unwrap();
        let mut flipped = bytes.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 0x01;

        let (env, aad) = Envelope::parse(&flipped).unwrap();
        assert!(
            env.open(&aad).is_err(),
            "tampered ciphertext must fail auth"
        );
    }

    #[test]
    fn flipped_header_aad_fails_closed() {
        let bytes = Envelope::seal(b"secret identity json").unwrap();
        let mut flipped = bytes.clone();
        // Flip a salt byte (inside the AAD-covered header).
        flipped[MAGIC_V2.len() + 2 + 5] ^= 0x80;

        let (env, aad) = Envelope::parse(&flipped).unwrap();
        assert!(env.open(&aad).is_err(), "tampered header must fail auth");
    }

    #[test]
    fn wrong_machine_id_fails_closed() {
        // Simulate a foreign machine by deriving with a different machine-id
        // path: on Unix, HKDF over a different ikm must not decrypt.
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            let bytes = Envelope::seal(b"foreign test").unwrap();
            let (env, aad) = Envelope::parse(&bytes).unwrap();

            // Recompute the key with a DIFFERENT machine-id and try to open.
            let fake_machine = b"another-machine-id".to_vec();
            #[allow(unsafe_code)]
            let uid = unsafe { libc::getuid() };
            let mut ikm = Vec::new();
            ikm.extend_from_slice(&fake_machine);
            // Include the real seal secret (simulating a different machine but same user)
            if let Ok(secret) = os_seal::seal_secret() {
                ikm.extend_from_slice(secret.as_slice());
            }
            ikm.extend_from_slice(&uid.to_le_bytes());
            let hkdf = Hkdf::<Sha256>::new(Some(&ikm), &env.salt);
            let mut wrong_key = [0u8; KEY_LEN];
            hkdf.expand(DOMAIN_SEPARATOR, &mut wrong_key).unwrap();

            let cipher = ChaCha20Poly1305::new_from_slice(&wrong_key).unwrap();
            let res = cipher.decrypt(
                Nonce::from_slice(&env.nonce),
                Payload {
                    msg: &env.ciphertext,
                    aad: &aad,
                },
            );
            assert!(res.is_err(), "wrong machine-id must fail decryption");
        }
    }

    #[test]
    fn different_seal_secret_fails_decryption() {
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            let bytes = Envelope::seal(b"secret test").unwrap();
            let (env, aad) = Envelope::parse(&bytes).unwrap();

            // Use a fake seal secret instead of the real one
            let fake_secret = vec![0xFFu8; KEY_LEN];
            let machine_id = os_seal::get_machine_id().unwrap();
            #[allow(unsafe_code)]
            let uid = unsafe { libc::getuid() };
            let mut ikm = Vec::new();
            ikm.extend_from_slice(&machine_id);
            ikm.extend_from_slice(&fake_secret);
            ikm.extend_from_slice(&uid.to_le_bytes());
            let hkdf = Hkdf::<Sha256>::new(Some(&ikm), &env.salt);
            let mut wrong_key = [0u8; KEY_LEN];
            hkdf.expand(DOMAIN_SEPARATOR, &mut wrong_key).unwrap();

            let cipher = ChaCha20Poly1305::new_from_slice(&wrong_key).unwrap();
            let res = cipher.decrypt(
                Nonce::from_slice(&env.nonce),
                Payload {
                    msg: &env.ciphertext,
                    aad: &aad,
                },
            );
            assert!(res.is_err(), "different seal secret must fail decryption");
        }
    }

    #[test]
    fn concurrent_lock_rejects_second_acquire_then_succeeds_after_drop() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.json");
        std::fs::write(&path, b"placeholder").unwrap();

        let lock1 = IdentityFileLock::acquire(&path).unwrap();
        // A second exclusive acquire while lock1 is held must fail.
        let err = IdentityFileLock::acquire(&path).unwrap_err();
        assert!(
            err.to_string().contains("locked"),
            "expected lock contention error, got: {err}"
        );

        drop(lock1);
        // After drop, the lock is immediately available again.
        let lock2 = IdentityFileLock::acquire(&path).unwrap();
        drop(lock2);
    }

    #[test]
    fn save_encrypted_writes_magic_and_0600_and_loads_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.json");

        let identity_json = r#"{"node_id":"abc123","static_private_key":"deadbeefcafebabe"}"#;
        IdentityStore::save_encrypted(&path, identity_json).unwrap();

        // Raw bytes: encrypted envelope, no plaintext key material.
        let bytes = std::fs::read(&path).unwrap();
        assert!(
            bytes.starts_with(MAGIC_V2),
            "file must be a ZTLPID2 envelope"
        );
        let as_lossy = String::from_utf8_lossy(&bytes);
        assert!(!as_lossy.contains("deadbeefcafebabe"));
        assert!(!as_lossy.contains("abc123"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "identity file must be 0600");
        }

        let loaded = IdentityStore::load_or_migrate(&path).unwrap();
        assert_eq!(loaded, identity_json);
    }

    #[test]
    fn legacy_plaintext_migrates_in_place_to_envelope() {
        // Migration is handled by NodeIdentity::load (which validates the
        // JSON structure first, then migrates). Here we test the store-level
        // round-trip: save_encrypted writes an envelope, load_or_migrate
        // decrypts it.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.json");

        let legacy_json = r#"{"node_id":"legacy","static_private_key":"cafebabe"}"#;

        // Save encrypted (simulating what NodeIdentity::load does after
        // parsing a legacy file).
        IdentityStore::save_encrypted(&path, legacy_json).unwrap();

        // File is now an encrypted envelope with 0600 perms.
        let bytes = std::fs::read(&path).unwrap();
        assert!(bytes.starts_with(MAGIC_V2), "file must be an envelope");
        let as_lossy = String::from_utf8_lossy(&bytes);
        assert!(!as_lossy.contains("cafebabe"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Load decrypts the envelope.
        let loaded = IdentityStore::load_or_migrate(&path).unwrap();
        assert_eq!(loaded, legacy_json);
    }

    #[test]
    fn corrupt_legacy_json_is_returned_as_is_by_store() {
        // The store-level load_or_migrate only validates UTF-8 for legacy
        // files; JSON structure validation is the caller's job (NodeIdentity::load).
        // A corrupt UTF-8 file is rejected; valid UTF-8 but invalid JSON is
        // returned as-is (the caller will reject it on parse).
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.json");

        // Invalid UTF-8: rejected.
        std::fs::write(&path, &[0xFF, 0xFE, 0xFD]).unwrap();
        assert!(IdentityStore::load_or_migrate(&path).is_err());

        // Valid UTF-8 but not JSON: returned as-is (caller rejects).
        std::fs::write(&path, b"not json at all").unwrap();
        let result = IdentityStore::load_or_migrate(&path);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), "not json at all");
    }

    #[test]
    fn read_only_dir_legacy_still_loads_without_migration() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("identity.json");
            let legacy_json = r#"{"node_id":"ro","static_private_key":"ff"}"#;
            std::fs::write(&path, legacy_json).unwrap();

            // Make the dir read-only: save_encrypted (temp+rename) would
            // fail, but load_or_migrate just reads and returns plaintext.
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
            let loaded = IdentityStore::load_or_migrate(&path).unwrap();
            assert_eq!(loaded, legacy_json);
            // Restore so tempdir cleanup works.
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }

    // ─── SEC-227: inspect_identity_file tests ────────────────────────────────

    #[test]
    fn inspect_identity_file_detects_legacy_plaintext() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.json");
        let legacy_json = r#"{"node_id":"abc123","static_private_key":"deadbeef"}"#;
        std::fs::write(&path, legacy_json).unwrap();

        let inspection = inspect_identity_file(&path).unwrap().unwrap();
        assert_eq!(inspection.envelope_version, 0);
        assert_eq!(inspection.sealer, None);
        assert_eq!(inspection.sealer_name, "legacy-plaintext");
        assert!(!inspection.is_encrypted);
        assert!(!inspection.is_hardware_sealed);
    }

    #[test]
    fn inspect_identity_file_rejects_invalid_utf8() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.json");
        // A corrupt binary file with a single invalid byte (0xff).
        std::fs::write(&path, &[0xff]).unwrap();

        // The loader rejects this as invalid UTF-8, so the inspector must too.
        let result = inspect_identity_file(&path);
        assert!(result.is_err());
        let err = result.unwrap_err();
        match err {
            IdentityError::InvalidKey(msg) => {
                assert!(msg.contains("not valid UTF-8"));
            }
            _ => panic!("Expected InvalidKey error, got: {:?}", err),
        }
    }

    #[test]
    fn inspect_identity_file_detects_encrypted_envelope() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.json");
        let identity_json = r#"{"node_id":"abc123","static_private_key":"deadbeef"}"#;

        // Save encrypted (uses the platform sealer).
        IdentityStore::save_encrypted(&path, identity_json).unwrap();

        let inspection = inspect_identity_file(&path).unwrap().unwrap();
        assert_eq!(inspection.envelope_version, VERSION_V2);
        assert!(inspection.sealer.is_some());
        assert!(inspection.is_encrypted);

        // Expectations follow the sealer actually recorded in the envelope
        // (PR #208 Greptile P2 / CodeRabbit Major): on Unix the Linux TPM 2.0
        // backend is disabled until real sealing lands, so the writer always
        // selects machine-HKDF; on Windows the CNG backend may fall back to
        // DPAPI. Compare against the envelope's own sealer byte instead of
        // hard-coding one backend.
        let bytes = std::fs::read(&path).unwrap();
        let (env, _aad) = Envelope::parse(&bytes).unwrap();
        assert_eq!(inspection.sealer, Some(env.sealer));
        assert_eq!(
            inspection.sealer_name,
            env.sealer.name(),
            "inspected sealer must match the envelope's recorded sealer"
        );
        // The hardware-sealing flag must reflect what THIS platform's
        // unwrap_key can actually open (PR #208 CodeRabbit Minor), not just
        // the sealer byte recorded in the envelope: on every platform the
        // machine-HKDF and DPAPI sealers are software tiers, and the reserved
        // Linux TPM 2.0 sealer fails closed in unwrap_key.
        //
        // On Windows with TPM CNG available, is_hardware_sealed SHOULD be true
        // (PR #208 Greptile P1). Make the expected flag follow the selected
        // sealer and platform instead of always requiring false.
        match env.sealer {
            #[cfg(target_os = "windows")]
            Sealer::WindowsTpmCng => {
                // Windows TPM CNG is a hardware tier and unwrap_key can open it.
                assert!(inspection.is_hardware_sealed);
            }
            _ => {
                // All other sealers (DPAPI, HKDF, Linux TPM reserved) are software.
                assert!(
                    !inspection.is_hardware_sealed,
                    "non-hardware sealer must not claim hardware tier"
                );
            }
        }

        // On Unix (TPM backend disabled), the machine-HKDF fallback result
        // stays valid: software-sealed, not hardware-sealed.
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            assert_eq!(env.sealer, Sealer::UnixMachineHkdf);
            assert_eq!(inspection.sealer_name, "linux-machine-hkdf");
            assert!(!inspection.is_hardware_sealed);
        }
    }

    #[test]
    fn inspect_identity_file_rejects_invalid_envelope_metadata() {
        // The inspector validates the envelope exactly like the loader
        // (PR #208 CodeRabbit Minor): unsupported version or a
        // wrapped_key_len larger than the file must be rejected instead of
        // reported as a usable sealing tier.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.json");

        let env = Envelope {
            version: VERSION_V2,
            sealer: Sealer::UnixMachineHkdf,
            salt: [7u8; SALT_LEN],
            nonce: [9u8; NONCE_LEN],
            wrapped_key: vec![1, 2, 3, 4],
            ciphertext: vec![0u8; 48],
        };
        let mut bytes = env.to_bytes();

        // Version byte 3: loader rejects, inspector must too.
        let mut bad = bytes.clone();
        bad[MAGIC_V2.len()] = 3;
        std::fs::write(&path, &bad).unwrap();
        assert!(inspect_identity_file(&path).is_err());

        // wrapped_key_len larger than the file: loader rejects, inspector too.
        let mut bad = bytes.clone();
        let wk_len_off = MAGIC_V2.len() + 2 + SALT_LEN + NONCE_LEN;
        bad[wk_len_off..wk_len_off + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        std::fs::write(&path, &bad).unwrap();
        assert!(inspect_identity_file(&path).is_err());

        // Untouched envelope still inspects cleanly.
        std::fs::write(&path, &bytes).unwrap();
        let inspection = inspect_identity_file(&path).unwrap().unwrap();
        assert_eq!(inspection.sealer, Some(Sealer::UnixMachineHkdf));
        assert!(!inspection.is_hardware_sealed);
    }

    #[test]
    fn inspect_rejects_ciphertext_shorter_than_aead_tag() {
        // PR #208 CodeRabbit Minor: a ciphertext shorter than the 16-byte
        // ChaCha20-Poly1305 tag can never authenticate, so the inspector must
        // reject it instead of reporting a usable sealing tier for a file the
        // loader would fail to open.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.json");

        let env = Envelope {
            version: VERSION_V2,
            sealer: Sealer::UnixMachineHkdf,
            salt: [7u8; SALT_LEN],
            nonce: [9u8; NONCE_LEN],
            wrapped_key: vec![1, 2, 3, 4],
            ciphertext: vec![0u8; AEAD_TAG_LEN - 1], // 15 bytes: cannot authenticate
        };
        std::fs::write(&path, env.to_bytes()).unwrap();
        assert!(inspect_identity_file(&path).is_err());

        // Exactly the tag length parses but still fails to open; the
        // inspector's metadata view stays available for such files.
        let env = Envelope {
            ciphertext: vec![0u8; AEAD_TAG_LEN],
            ..env
        };
        std::fs::write(&path, env.to_bytes()).unwrap();
        let inspection = inspect_identity_file(&path).unwrap().unwrap();
        assert_eq!(inspection.sealer, Some(Sealer::UnixMachineHkdf));
        assert!(inspection.is_encrypted);
    }

    #[test]
    fn inspect_hardware_flag_requires_local_openability() {
        // PR #208 CodeRabbit Minor: is_hardware_sealed must only be true for
        // a sealer THIS platform's unwrap_key can open. The reserved Linux
        // TPM 2.0 sealer fails closed in unwrap_key on Linux, so an envelope
        // carrying it is described by the metadata view (sealer + name) but
        // never reported as hardware-sealed.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.json");

        let env = Envelope {
            version: VERSION_V2,
            sealer: Sealer::LinuxTpm2,
            salt: [7u8; SALT_LEN],
            nonce: [9u8; NONCE_LEN],
            wrapped_key: vec![1, 2, 3, 4],
            ciphertext: vec![0u8; 48],
        };
        std::fs::write(&path, env.to_bytes()).unwrap();
        let inspection = inspect_identity_file(&path).unwrap().unwrap();
        assert_eq!(inspection.sealer, Some(Sealer::LinuxTpm2));
        assert_eq!(inspection.sealer_name, "linux-tpm2");
        assert!(inspection.is_encrypted);
        assert!(
            !inspection.is_hardware_sealed,
            "the reserved Linux TPM 2.0 sealer fails closed on Linux, so the \
             inspector must not claim a hardware tier for it"
        );
    }

    #[test]
    fn inspect_identity_file_returns_none_for_missing_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nonexistent.json");

        let inspection = inspect_identity_file(&path).unwrap();
        assert!(inspection.is_none());
    }

    #[test]
    fn sealer_name_roundtrip() {
        // Test that all sealer variants have correct names.
        assert_eq!(Sealer::UnixMachineHkdf.name(), "linux-machine-hkdf");
        assert_eq!(Sealer::WindowsDpapi.name(), "windows-dpapi");
        assert_eq!(Sealer::MacosKeychain.name(), "macos-keychain");
        assert_eq!(Sealer::WindowsTpmCng.name(), "windows-tpm-cng");
        assert_eq!(Sealer::LinuxTpm2.name(), "linux-tpm2");

        // Test from_u8 roundtrip.
        assert_eq!(Sealer::from_u8(1).unwrap(), Sealer::UnixMachineHkdf);
        assert_eq!(Sealer::from_u8(2).unwrap(), Sealer::WindowsDpapi);
        assert_eq!(Sealer::from_u8(3).unwrap(), Sealer::MacosKeychain);
        assert_eq!(Sealer::from_u8(4).unwrap(), Sealer::WindowsTpmCng);
        assert_eq!(Sealer::from_u8(5).unwrap(), Sealer::LinuxTpm2);
        assert!(Sealer::from_u8(6).is_err());
    }

    #[test]
    fn aad_covers_entire_header_for_all_sealers() {
        // Verify that AAD covers the ENTIRE header including wrapped_key
        // for all sealer types (1-5).
        let sealers = [
            Sealer::UnixMachineHkdf,
            Sealer::WindowsDpapi,
            Sealer::MacosKeychain,
            Sealer::WindowsTpmCng,
            Sealer::LinuxTpm2,
        ];

        for sealer in sealers.iter() {
            let env = Envelope {
                version: VERSION_V2,
                sealer: *sealer,
                salt: [7u8; SALT_LEN],
                nonce: [9u8; NONCE_LEN],
                wrapped_key: vec![1, 2, 3, 4, 5], // non-empty to test AAD coverage
                ciphertext: vec![0u8; 48],
            };
            let bytes = env.to_bytes();
            let (parsed, aad) = Envelope::parse(&bytes).unwrap();

            // AAD must cover the ENTIRE header including wrapped_key.
            assert_eq!(
                aad.len(),
                HEADER_FIXED_LEN + env.wrapped_key.len(),
                "AAD length mismatch for sealer {:?}",
                sealer
            );
            assert_eq!(parsed.sealer, *sealer);
        }
    }

    #[test]
    fn tampered_sealer_byte_fails_closed() {
        // Flip the sealer byte and verify decryption fails.
        let plaintext = r#"{"node_id":"test","key":"123"}"#;
        let bytes = Envelope::seal(plaintext.as_bytes()).unwrap();
        let mut tampered = bytes.clone();

        // Flip the sealer byte (at offset MAGIC_V2.len() + 1).
        // On Unix, PLATFORM_SEALER is UnixMachineHkdf (1), so flipping to 2 (WindowsDpapi)
        // should cause the envelope to fail opening on this platform.
        let sealer_offset = MAGIC_V2.len() + 1;
        tampered[sealer_offset] ^= 0x01;

        // The envelope may fail to parse if the sealer byte becomes invalid,
        // or it may parse but fail to open if the sealer is valid but wrong for this platform.
        match Envelope::parse(&tampered) {
            Ok((env, aad)) => {
                // If it parses, decryption must fail because the sealer changed.
                assert!(
                    env.open(&aad).is_err(),
                    "tampered sealer byte must fail authentication"
                );
            }
            Err(_) => {
                // If parsing fails, that's also acceptable (invalid sealer byte).
                // This is the expected behavior when the sealer byte becomes invalid.
            }
        }
    }

    #[test]
    fn tampered_wrapped_key_byte_fails_closed() {
        // On platforms that use wrapped keys, flip a wrapped_key byte and
        // verify decryption fails.
        let plaintext = r#"{"node_id":"test","key":"123"}"#;
        let bytes = Envelope::seal(plaintext.as_bytes()).unwrap();
        let mut tampered = bytes.clone();

        // Only test on platforms that use wrapped keys.
        #[cfg(any(target_os = "windows", target_os = "macos"))]
        {
            // Find the wrapped_key section (after HEADER_FIXED_LEN).
            let wrapped_key_offset = HEADER_FIXED_LEN;
            if tampered.len() > wrapped_key_offset {
                tampered[wrapped_key_offset] ^= 0x01;

                let (env, aad) = Envelope::parse(&tampered).unwrap();
                // Decryption must fail because the wrapped key changed.
                assert!(
                    env.open(&aad).is_err(),
                    "tampered wrapped_key byte must fail authentication"
                );
            }
        }
    }
}
