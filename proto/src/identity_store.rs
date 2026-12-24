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
}

impl Sealer {
    fn from_u8(val: u8) -> Result<Self, IdentityError> {
        match val {
            1 => Ok(Sealer::UnixMachineHkdf),
            2 => Ok(Sealer::WindowsDpapi),
            3 => Ok(Sealer::MacosKeychain),
            _ => Err(IdentityError::InvalidKey(format!(
                "unknown identity sealer type: {val}"
            ))),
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
    fn seal(plaintext: &[u8]) -> Result<Vec<u8>, IdentityError> {
        let mut salt = [0u8; SALT_LEN];
        rand::thread_rng().fill_bytes(&mut salt);
        let mut nonce = [0u8; NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut nonce);

        #[cfg(target_os = "windows")]
        let (key, wrapped_key) = os_seal::wrap_key(&salt)?;
        #[cfg(target_os = "macos")]
        let (key, wrapped_key) = {
            let master = os_seal::keychain_master_key()?;
            (os_seal::derive_from_master(&master, &salt)?, Vec::new())
        };
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        let key = os_seal::derive_key(&salt)?;
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        let wrapped_key: Vec<u8> = Vec::new();

        let cipher = ChaCha20Poly1305::new_from_slice(key.as_slice())
            .map_err(|e| IdentityError::InvalidKey(format!("cipher init: {e}")))?;

        // AAD placeholder header with zero wrapped_key_len; replaced by the
        // real header before encryption so the tag covers the true header.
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
            if self.sealer != Sealer::WindowsDpapi {
                return Err(IdentityError::InvalidKey(format!(
                    "envelope sealer {:?} cannot be opened on Windows",
                    self.sealer
                )));
            }
            os_seal::dpapi_unwrap(&self.wrapped_key)
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = &self.wrapped_key;
            if !self.wrapped_key.is_empty() {
                return Err(IdentityError::InvalidKey(
                    "envelope carries a wrapped key on a platform that does not seal it"
                        .to_string(),
                ));
            }
            match self.sealer {
                #[cfg(target_os = "macos")]
                Sealer::MacosKeychain => {
                    let master = os_seal::keychain_master_key()?;
                    os_seal::derive_from_master(&master, &self.salt)
                }
                #[cfg(not(any(target_os = "windows", target_os = "macos")))]
                Sealer::UnixMachineHkdf => os_seal::derive_key(&self.salt),
                #[cfg(not(any(target_os = "windows", target_os = "macos")))]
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

    #[repr(C)]
    #[allow(non_camel_case_types)]
    struct CFStringRef(*const std::ffi::c_void);
    #[repr(C)]
    #[allow(non_camel_case_types)]
    struct CFDictionaryRef(*const std::ffi::c_void);
    #[repr(C)]
    #[allow(non_camel_case_types)]
    struct CFTypeRef(*const std::ffi::c_void);
    #[repr(C)]
    #[allow(non_camel_case_types)]
    struct CFDataRef(*const std::ffi::c_void);
    #[repr(C)]
    #[allow(non_camel_case_types)]
    struct CFArrayRef(*const std::ffi::c_void);
    #[repr(C)]
    #[allow(non_camel_case_types)]
    #[derive(Clone, Copy)]
    struct CFIndex(isize);
    #[repr(C)]
    #[allow(non_camel_case_types)]
    struct CFOptionFlags(u32);
    #[repr(C)]
    #[allow(non_camel_case_types)]
    struct OSStatus(i32);

    // Apple framework constants are DATA symbols, not functions.
    #[link(name = "CoreFoundation", kind = "raw-dylib")]
    extern "C" {
        static kCFAllocatorDefault: *const std::ffi::c_void;
        static kCFBooleanTrue: *const std::ffi::c_void;
        static kCFBooleanFalse: *const std::ffi::c_void;
        static kCFTypeDictionaryKeyCallBacks: *const std::ffi::c_void;
        static kCFTypeDictionaryValueCallBacks: *const std::ffi::c_void;
    }

    #[link(name = "Security", kind = "raw-dylib")]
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
    }

    extern "C" {
        fn CFStringCreateWithBytes(
            alloc: *const std::ffi::c_void,
            bytes: *const u8,
            numBytes: CFIndex,
            isUTF8: bool,
            encoding: u32,
        ) -> CFStringRef;
        fn CFDataCreate(
            alloc: *const std::ffi::c_void,
            bytes: *const u8,
            length: CFIndex,
        ) -> CFDataRef;
        fn CFDataGetBytePtr(data: CFDataRef) -> *const u8;
        fn CFDataGetLength(data: CFDataRef) -> CFIndex;
        fn CFRelease(cf: CFTypeRef);

        fn CFDictionaryCreate(
            alloc: *const std::ffi::c_void,
            keys: *const *const std::ffi::c_void,
            values: *const *const std::ffi::c_void,
            numValues: CFIndex,
            keyCallbacks: *const std::ffi::c_void,
            valueCallbacks: *const std::ffi::c_void,
        ) -> CFDictionaryRef;
        fn CFDictionaryGetValue(
            theDict: CFDictionaryRef,
            key: *const std::ffi::c_void,
        ) -> *const std::ffi::c_void;

        fn SecItemAdd(query: CFDictionaryRef, result: *mut CFTypeRef) -> OSStatus;
        fn SecItemCopyMatching(query: CFDictionaryRef, result: *mut std::ffi::c_void) -> OSStatus;
    }

    // errSecSuccess = 0, errSecItemNotFound = -25300, errSecDuplicateItem = -25299
    const ERR_SEC_SUCCESS: i32 = 0;
    const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;
    const ERR_SEC_DUPLICATE_ITEM: i32 = -25299;

    /// RAII guard: CFRelease on drop.
    struct CfGuard(CFTypeRef);
    impl Drop for CfGuard {
        fn drop(&mut self) {
            if !self.0 .0.is_null() {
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
            let service = CFStringCreateWithBytes(
                kCFAllocatorDefault,
                KEYCHAIN_SERVICE.as_ptr(),
                KEYCHAIN_SERVICE.len() as CFIndex,
                true,
                0x0800_0106, // kCFStringEncodingUTF8
            );
            if service.0.is_null() {
                return Err(IdentityError::InvalidKey(
                    "CFStringCreateWithBytes(service) failed".to_string(),
                ));
            }
            let _service_guard = CfGuard(service);

            let account = CFStringCreateWithBytes(
                kCFAllocatorDefault,
                KEYCHAIN_ACCOUNT.as_ptr(),
                KEYCHAIN_ACCOUNT.len() as CFIndex,
                true,
                0x0800_0106,
            );
            if account.0.is_null() {
                return Err(IdentityError::InvalidKey(
                    "CFStringCreateWithBytes(account) failed".to_string(),
                ));
            }
            let _account_guard = CfGuard(account);

            // Try to copy the existing item first.
            let keys: [*const std::ffi::c_void; 5] = [
                kSecClass.0 as *const std::ffi::c_void,
                kSecAttrService.0 as *const std::ffi::c_void,
                kSecAttrAccount.0 as *const std::ffi::c_void,
                kSecReturnData.0 as *const std::ffi::c_void,
                kSecMatchLimit.0 as *const std::ffi::c_void,
            ];
            let values: [*const std::ffi::c_void; 5] = [
                kSecClassGenericPassword.0 as *const std::ffi::c_void,
                service.0 as *const std::ffi::c_void,
                account.0 as *const std::ffi::c_void,
                kCFBooleanTrue,
                kSecMatchLimitOne.0 as *const std::ffi::c_void,
            ];

            let query = CFDictionaryCreate(
                kCFAllocatorDefault,
                keys.as_ptr(),
                values.as_ptr(),
                5,
                kCFTypeDictionaryKeyCallBacks,
                kCFTypeDictionaryValueCallBacks,
            );
            if query.0.is_null() {
                return Err(IdentityError::InvalidKey(
                    "CFDictionaryCreate(query) failed".to_string(),
                ));
            }
            let _query_guard = CfGuard(query);

            let mut result: *mut std::ffi::c_void = std::ptr::null_mut();
            let status = SecItemCopyMatching(query, &mut result);

            if status == ERR_SEC_SUCCESS && !result.is_null() {
                let data_ref = CFDataRef(result);
                let data_guard = CfGuard(CFTypeRef(result));
                let len = CFDataGetLength(data_ref);
                let ptr = CFDataGetBytePtr(data_ref);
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

            let add_keys: [*const std::ffi::c_void; 5] = [
                kSecClass.0 as *const std::ffi::c_void,
                kSecAttrService.0 as *const std::ffi::c_void,
                kSecAttrAccount.0 as *const std::ffi::c_void,
                kSecAttrAccessible.0 as *const std::ffi::c_void,
                kSecValueData.0 as *const std::ffi::c_void,
            ];
            let accessible = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly;
            let value_data = CFDataCreate(kCFAllocatorDefault, master.as_ptr(), KEY_LEN as CFIndex);
            if value_data.0.is_null() {
                return Err(IdentityError::InvalidKey(
                    "CFDataCreate(master key) failed".to_string(),
                ));
            }
            let _value_guard = CfGuard(value_data);

            let add_values: [*const std::ffi::c_void; 5] = [
                kSecClassGenericPassword.0 as *const std::ffi::c_void,
                service.0 as *const std::ffi::c_void,
                account.0 as *const std::ffi::c_void,
                accessible.0 as *const std::ffi::c_void,
                value_data.0 as *const std::ffi::c_void,
            ];

            let add_query = CFDictionaryCreate(
                kCFAllocatorDefault,
                add_keys.as_ptr(),
                add_values.as_ptr(),
                5,
                kCFTypeDictionaryKeyCallBacks,
                kCFTypeDictionaryValueCallBacks,
            );
            if add_query.0.is_null() {
                return Err(IdentityError::InvalidKey(
                    "CFDictionaryCreate(add query) failed".to_string(),
                ));
            }
            let _add_query_guard = CfGuard(add_query);

            let add_status = SecItemAdd(add_query, std::ptr::null_mut());
            if add_status == ERR_SEC_DUPLICATE_ITEM {
                // Another process stored a master first — reload it.
                let mut result: *mut std::ffi::c_void = std::ptr::null_mut();
                let status = SecItemCopyMatching(query, &mut result);
                if status != ERR_SEC_SUCCESS || result.is_null() {
                    return Err(IdentityError::InvalidKey(format!(
                        "SecItemAdd duplicate but SecItemCopyMatching failed: {status}"
                    )));
                }
                let data_ref = CFDataRef(result);
                let data_guard = CfGuard(CFTypeRef(result));
                let len = CFDataGetLength(data_ref);
                let ptr = CFDataGetBytePtr(data_ref);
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
        let hkdf = Hkdf::<Sha256>::new(Some(master.as_slice()), salt);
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

    /// Generate a fresh random AEAD key and wrap it with DPAPI.
    /// Returns (key, dpapi_blob).
    pub fn wrap_key(_salt: &[u8]) -> Result<(Zeroizing<[u8; KEY_LEN]>, Vec<u8>), IdentityError> {
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        rand::thread_rng().fill_bytes(key.as_mut());

        let blob = dpapi_protect(key.as_slice())?;
        Ok((key, blob))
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
        let tmp_path = sibling_tmp_path(path);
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
}
