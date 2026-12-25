//! Node identity generation and key management.
//!
//! A ZTLP NodeID is a stable 128-bit random identifier assigned at enrollment.
//! Keys are X25519 (for Noise handshake) and optionally Ed25519 (for signing).
//!
//! # Storage (SEC-19)
//!
//! On desktop/server platforms the file is stored as an OS-bound encrypted
//! `ZTLPID2\0` envelope (see [`crate::identity_store`]): the X25519 private
//! key and Ed25519 signing seed never sit on disk in plaintext, the file is
//! mode `0600`, written atomically under an exclusive lock, and bound to this
//! machine (Unix machine-id HKDF / Windows DPAPI / macOS Keychain). Legacy
//! plaintext JSON files are migrated transparently on first load.
//!
//! On iOS (`feature = "ios-sync"` / `target_os = "ios"`) the secure enclave
//! path is used instead and the plain-JSON format is retained.

#![deny(unsafe_code)]
#![deny(clippy::unwrap_used)]

use ed25519_dalek::{Signer, SigningKey};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::Path;

use crate::error::IdentityError;

/// 128-bit Node ID — the permanent identity of a ZTLP node.
/// Serializes to/from hex strings in JSON (e.g., "76f200a5...").
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct NodeId(pub [u8; 16]);

impl serde::Serialize for NodeId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(self.0))
    }
}

impl<'de> serde::Deserialize<'de> for NodeId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        let bytes = hex::decode(&s).map_err(serde::de::Error::custom)?;
        if bytes.len() != 16 {
            return Err(serde::de::Error::custom(format!(
                "expected 16 bytes for NodeId, got {}",
                bytes.len()
            )));
        }
        let mut arr = [0u8; 16];
        arr.copy_from_slice(&bytes);
        Ok(NodeId(arr))
    }
}

impl NodeId {
    /// Generate a new random NodeID.
    pub fn generate() -> Self {
        let mut bytes = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// Create a NodeID from raw bytes.
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Zero NodeID (used in initial HELLO before identity is established).
    pub fn zero() -> Self {
        Self([0u8; 16])
    }

    /// Return the raw bytes.
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Debug for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NodeId({})", hex::encode(self.0))
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", hex::encode(self.0))
    }
}

/// Persisted node identity, stored as JSON.
///
/// Deserialization goes through [`NodeIdentityFile`] so that both on-disk
/// spellings of the Ed25519 seed are accepted (see that type).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(try_from = "NodeIdentityFile")]
pub struct NodeIdentity {
    /// Stable 128-bit node identifier.
    pub node_id: NodeId,

    /// X25519 static private key (32 bytes) for Noise_XX handshake.
    /// In a real deployment this would be hardware-bound; here it's in the file.
    #[serde(with = "hex_bytes")]
    pub static_private_key: Vec<u8>,

    /// X25519 static public key (32 bytes), derived from the private key.
    #[serde(with = "hex_bytes")]
    pub static_public_key: Vec<u8>,

    /// Optional OS-user binding (D3.T1).
    ///
    /// When set (typically by `ztlp setup --bind-user`), the daemon will refuse
    /// to start if the current process's user identity does not match this
    /// value. The format is platform-specific:
    /// - Windows: a SID string like `S-1-5-21-...`.
    /// - Unix: `uid:<numeric uid>` (e.g. `uid:1000`).
    ///
    /// `#[serde(default)]` keeps existing identity.json files (written before
    /// this field existed) loading cleanly with `bound_user_sid = None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_user_sid: Option<String>,

    /// Ed25519 signing key seed (32 bytes), used to authenticate
    /// PEER_ENDPOINTS/PUNCH_REPORT claims to the NS (irt-rwzo fix:
    /// without this, any UDP sender could claim to be any node_id
    /// and poison the NS's endpoint store for that node — a MITM/DoS
    /// vector). `#[serde(default)]` + the migrating `load()` below
    /// keep pre-existing identity.json files (written before this
    /// field existed) loading cleanly, lazily generating and
    /// persisting a signing key on first load.
    ///
    /// On load the seed is also accepted under the name `ed25519_seed`,
    /// which is what `ztlp keygen` writes (see [`NodeIdentityFile`]). It is
    /// always written back as `signing_key_seed`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "opt_hex_bytes"
    )]
    pub signing_key_seed: Option<Vec<u8>>,

    /// HW-6: the canonical assurance level of the key backing this identity,
    /// recorded at enrollment time by the zero-config auto-selection
    /// ([`select_enrollment_key`](crate::agent::hardware_key::select_enrollment_key)):
    /// Level 2 for macOS Secure Enclave / Windows TPM 2.0, Level 1 for the
    /// software fallback (encrypted at rest via SEC-19).
    ///
    /// `None` for identities written before HW-6 — they load cleanly and
    /// report as unrecorded rather than being guessed at. Persisted as the
    /// canonical wire string (`"software"` / `"tpm"` / `"secure_enclave"` /
    /// `"yubikey"` / `"fido2"`); `ztlp status` and the desktop/macOS apps
    /// read it to render e.g. `"Identity: Hardware-backed (macOS Secure
    /// Enclave, Level 2)"`.
    ///
    /// Typed as a plain `Option<String>` (not `KeyAssurance`) because the
    /// `agent` module (and therefore `KeyAssurance`) is gated behind
    /// `tokio-runtime` while `identity` must compile for the lean iOS
    /// tree too; the wire vocabulary is identical either way and the
    /// parsing/refusal logic lives in [`NodeIdentityFile`]'s loader.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_assurance: Option<String>,
    /// HW-6: the provisioned hardware key id recorded at enrollment (slot /
    /// key-id / label). Persisted so the binding survives reload — `ztlp
    /// status` and the apps can show WHICH hardware key backs the identity.
    /// `None` for software identities or pre-HW-6 identities (PR #195
    /// review fix MAJ[4]: the enrolled identity is actually bound to the
    /// provisioned hardware key, not just labelled with its assurance).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware_key_id: Option<String>,
}

/// Length of an Ed25519 seed in bytes.
const ED25519_SEED_LEN: usize = 32;

/// On-disk shape of an identity file, as read.
///
/// Two tools write this file and they name the Ed25519 seed differently:
///
/// - the daemon ([`NodeIdentity::save`]) writes `signing_key_seed`;
/// - `ztlp keygen` writes `ed25519_seed` (plus `ed25519_public_key`, which
///   is derivable from the seed and ignored here like any unknown field).
///
/// Before this type existed only `signing_key_seed` was read, so a
/// keygen-format file looked like a pre-signing-key legacy file:
/// [`NodeIdentity::load`] generated a RANDOM signing key and rewrote the
/// file, silently replacing the provisioned key (the name server then
/// rejected the node's registrations as `unauthorized`).
///
/// Both names are accepted. If both are present they must hold the same
/// seed; a file with two different seeds is refused rather than guessing
/// which key the operator meant.
#[derive(Deserialize)]
struct NodeIdentityFile {
    node_id: NodeId,
    #[serde(with = "hex_bytes")]
    static_private_key: Vec<u8>,
    #[serde(with = "hex_bytes")]
    static_public_key: Vec<u8>,
    #[serde(default)]
    bound_user_sid: Option<String>,
    #[serde(default, with = "opt_hex_bytes")]
    signing_key_seed: Option<Vec<u8>>,
    /// `ztlp keygen` spelling of `signing_key_seed`.
    #[serde(default, with = "opt_hex_bytes")]
    ed25519_seed: Option<Vec<u8>>,
    /// HW-6: the assurance level recorded at enrollment (canonical wire
    /// string: `"software"` / `"tpm"` / `"secure_enclave"` / `"yubikey"` /
    /// `"fido2"`). Absent on pre-HW-6 files — loads as `None`, never
    /// guessed. A value outside the canonical vocabulary is refused rather
    /// than silently dropped (same discipline as the seed-length check).
    #[serde(default)]
    key_assurance: Option<String>,
    /// HW-6: the provisioned hardware key id recorded at enrollment. Absent
    /// on pre-HW-6 files and on software identities — loads as `None`.
    #[serde(default)]
    hardware_key_id: Option<String>,
}

impl TryFrom<NodeIdentityFile> for NodeIdentity {
    type Error = String;

    fn try_from(file: NodeIdentityFile) -> Result<Self, Self::Error> {
        let signing_key_seed = match (file.signing_key_seed, file.ed25519_seed) {
            (Some(a), Some(b)) if a != b => {
                return Err(
                    "identity file has both `signing_key_seed` and `ed25519_seed` and they \
                     differ; remove the one that is not this node's provisioned Ed25519 seed"
                        .to_string(),
                );
            }
            (Some(seed), _) | (None, Some(seed)) => Some(seed),
            (None, None) => None,
        };

        // A seed of the wrong length cannot be used: `signing_key()` would
        // fall back to a fresh random key on every call. Refuse it here so
        // a truncated or mistyped file is reported instead of re-keying.
        if let Some(seed) = &signing_key_seed {
            if seed.len() != ED25519_SEED_LEN {
                return Err(format!(
                    "Ed25519 seed must be {} bytes ({} hex characters), got {} bytes",
                    ED25519_SEED_LEN,
                    ED25519_SEED_LEN * 2,
                    seed.len()
                ));
            }
        }

        // HW-6: parse the recorded assurance level. Absent (pre-HW-6 files)
        // is `None`; a value outside the canonical vocabulary is refused
        // rather than silently dropped, same discipline as the seed check.
        // Stored as the canonical wire string on the identity (the typed
        // `KeyAssurance` enum lives behind `tokio-runtime`, which the lean
        // iOS tree does not build; the string form is the same vocabulary).
        let key_assurance = match file.key_assurance.as_deref() {
            None => None,
            Some(s) => {
                #[cfg(feature = "tokio-runtime")]
                let valid = crate::agent::hardware_key::KeyAssurance::from_wire_str(s).is_some();
                #[cfg(not(feature = "tokio-runtime"))]
                let valid = matches!(
                    s,
                    "software" | "tpm" | "secure_enclave" | "secure-enclave" | "yubikey" | "fido2"
                );
                if !valid {
                    return Err(format!(
                        "identity file has unknown `key_assurance` value '{s}' \
                         (expected software/tpm/secure_enclave/yubikey/fido2)"
                    )
                    .into());
                }
                Some(s.to_string())
            }
        };

        Ok(Self {
            node_id: file.node_id,
            static_private_key: file.static_private_key,
            static_public_key: file.static_public_key,
            bound_user_sid: file.bound_user_sid,
            signing_key_seed,
            key_assurance,
            hardware_key_id: file.hardware_key_id,
        })
    }
}

impl NodeIdentity {
    /// Generate a fresh identity with a new NodeID, X25519 keypair, and
    /// Ed25519 signing keypair.
    pub fn generate() -> Result<Self, IdentityError> {
        let node_id = NodeId::generate();

        // Use snow's key generation for X25519 to ensure compatibility
        let builder = snow::Builder::new(
            "Noise_XX_25519_ChaChaPoly_BLAKE2s"
                .parse()
                .map_err(|e: snow::Error| IdentityError::InvalidKey(e.to_string()))?,
        );
        let keypair = builder
            .generate_keypair()
            .map_err(|e| IdentityError::InvalidKey(e.to_string()))?;

        let mut seed = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut seed);

        Ok(Self {
            node_id,
            static_private_key: keypair.private.to_vec(),
            static_public_key: keypair.public.to_vec(),
            bound_user_sid: None,
            signing_key_seed: Some(seed.to_vec()),
            // HW-6: a freshly generated identity has no hardware binding yet;
            // `ztlp setup` records the auto-selected level after probing.
            key_assurance: None,
            hardware_key_id: None,
        })
    }

    /// Load an identity from a file.
    ///
    /// On desktop/server platforms the file is an OS-bound encrypted
    /// `ZTLPID2\0` envelope (SEC-19); legacy plaintext JSON files are
    /// transparently decrypted and migrated in place on first load
    /// (see [`crate::identity_store::IdentityStore::load_or_migrate`]).
    /// On iOS the plain-JSON format is used directly.
    ///
    /// Identities persisted before the irt-rwzo fix have no
    /// `signing_key_seed`. Rather than silently leaving such nodes
    /// unable to authenticate PEER_ENDPOINTS/PUNCH_REPORT claims
    /// forever, lazily generate and persist a signing key the first
    /// time an old identity file is loaded.
    ///
    /// A file written by `ztlp keygen` carries its seed as `ed25519_seed`;
    /// that is a provisioned key, not a legacy file, so it is loaded as-is
    /// and the file is left untouched (see [`NodeIdentityFile`]).
    pub fn load(path: &Path) -> Result<Self, IdentityError> {
        // Read raw bytes first to detect envelope vs legacy plaintext.
        #[cfg(not(any(target_os = "ios", feature = "ios-sync")))]
        let raw = std::fs::read(path)?;
        #[cfg(not(any(target_os = "ios", feature = "ios-sync")))]
        let is_envelope = raw.starts_with(b"ZTLPID2\0");

        #[cfg(not(any(target_os = "ios", feature = "ios-sync")))]
        let data = if is_envelope {
            // Decrypt the envelope.
            let (envelope, aad) = crate::identity_store::Envelope::parse(&raw)
                .map_err(|e| IdentityError::InvalidKey(e.to_string()))?;
            let plaintext = envelope.open(&aad)?;
            String::from_utf8(plaintext)
                .map_err(|_| IdentityError::InvalidKey("decrypted identity is not UTF-8".into()))?
        } else {
            // Legacy plaintext: validate UTF-8, then migrate after parse.
            String::from_utf8(raw.clone())
                .map_err(|_| IdentityError::InvalidKey("identity file is not UTF-8".into()))?
        };

        #[cfg(any(target_os = "ios", feature = "ios-sync"))]
        let data = std::fs::read_to_string(path)?;

        let mut identity: Self = serde_json::from_str(&data)?;

        // Migrate legacy plaintext to encrypted envelope (best-effort).
        // MAJ[7] fix: hold the stable `.lock` sidecar around the migration
        // decision AND re-read the file under that lock, verifying it is
        // still the exact same legacy snapshot read above before overwriting
        // it. A concurrent save() that replaced the file between the initial
        // read and the migration is never clobbered. Migration failure
        // (e.g. read-only directory) is non-fatal: the plaintext identity
        // still loads.
        #[cfg(not(any(target_os = "ios", feature = "ios-sync")))]
        if !is_envelope {
            let lock_path = crate::identity_store::lock_sidecar_path(path);
            if let Ok(_lock) = crate::identity_store::IdentityFileLock::acquire(&lock_path) {
                if let Ok(current_raw) = std::fs::read(path) {
                    if current_raw == raw {
                        // Still the same legacy snapshot — safe to migrate.
                        // Use the unlocked variant since we already hold the lock.
                        let _ = crate::identity_store::IdentityStore::save_encrypted_unlocked(
                            path, &data,
                        );
                    }
                    // else: another process replaced the file; do NOT migrate.
                }
            }
        }

        if identity.signing_key_seed.is_none() {
            let mut seed = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut seed);
            identity.signing_key_seed = Some(seed.to_vec());
            identity.save(path)?;
        }

        Ok(identity)
    }

    /// Save this identity to a file.
    ///
    /// [CWE-522 ubf-gfyh] This file contains `static_private_key`, the
    /// long-term Noise authentication key -- sufficient on its own to
    /// clone this node's identity. SEC-19 stores it as an OS-bound
    /// encrypted `ZTLPID2\0` envelope on desktop/server platforms:
    /// the private key never appears in raw file bytes, the file is
    /// written atomically (temp + fsync + rename) under an exclusive
    /// lock, and on Unix the result is mode `0600` (owner read/write
    /// only) regardless of the process umask. On iOS the plain-JSON
    /// format is retained (secure-enclave path).
    pub fn save(&self, path: &Path) -> Result<(), IdentityError> {
        let json = serde_json::to_string_pretty(self)?;

        #[cfg(not(any(target_os = "ios", feature = "ios-sync")))]
        {
            crate::identity_store::IdentityStore::save_encrypted(path, &json)
        }
        #[cfg(any(target_os = "ios", feature = "ios-sync"))]
        {
            // SEC-94 fix: Create the credential file with mode 0600 AT OPEN
            // TIME (OpenOptions::mode applies at creation on Unix), so the
            // private key bytes never exist on disk with looser permissions.
            // The pre-fix pattern (fs::write then set_permissions) left a
            // window where another local account could open the new file
            // before permissions tightened — and tightening afterwards does
            // not revoke an already-open descriptor. Permission failures
            // propagate to the caller.
            //
            // PR #204 review #10: temp-file guard removes the sibling temp
            // file on every failure path (write, sync, rename) so a failed
            // save never leaves key material behind under the temp name.
            #[cfg(unix)]
            {
                use std::io::Write;
                use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

                let parent = path.parent().unwrap_or(Path::new("."));
                std::fs::create_dir_all(parent)?;

                let tmp = parent.join(format!(
                    ".{}.tmp-{}-{:?}",
                    path.file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| "ztlp-identity".to_string()),
                    std::process::id(),
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.subsec_nanos())
                        .unwrap_or(0),
                ));

                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&tmp)
                    .map_err(IdentityError::Io)?;

                // Arm the cleanup guard only after exclusive creation succeeds so a
                // collision (EEXIST from a stale temp name after PID reuse) leaves any
                // pre-existing file at this path untouched. The guard still removes the
                // temp file on every subsequent failure path (write, sync, rename).
                struct TmpGuard<'a>(&'a Path);
                impl Drop for TmpGuard<'_> {
                    fn drop(&mut self) {
                        let _ = std::fs::remove_file(self.0);
                    }
                }
                let _tmp_guard = TmpGuard(&tmp);

                // 0600 at create time — the secret is never world-readable.
                file.set_permissions(std::fs::Permissions::from_mode(0o600))
                    .map_err(IdentityError::Io)?;
                file.write_all(json.as_bytes()).map_err(IdentityError::Io)?;
                file.sync_all().map_err(IdentityError::Io)?;
                drop(file);

                // Atomic replace so the destination is never half-written.
                std::fs::rename(&tmp, path).map_err(IdentityError::Io)?;
                Ok(())
            }
            #[cfg(not(unix))]
            {
                // PR #204 review #10: same temp-file guard on the non-Unix
                // path — a failed write/rename must not leave key material
                // behind under the temp name.
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)?;
                    }
                }
                let tmp = {
                    let parent = path.parent().unwrap_or(Path::new("."));
                    parent.join(format!(
                        ".{}.tmp-{}-{:?}",
                        path.file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_else(|| "ztlp-identity".to_string()),
                        std::process::id(),
                        std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.subsec_nanos())
                            .unwrap_or(0),
                    ))
                };

                struct TmpGuard<'a>(&'a Path);
                impl Drop for TmpGuard<'_> {
                    fn drop(&mut self) {
                        let _ = std::fs::remove_file(self.0);
                    }
                }
                let _tmp_guard = TmpGuard(&tmp);

                {
                    use std::io::Write;
                    let mut file = std::fs::File::create(&tmp).map_err(IdentityError::Io)?;
                    file.write_all(json.as_bytes()).map_err(IdentityError::Io)?;
                    file.sync_all().map_err(IdentityError::Io)?;
                }

                std::fs::rename(&tmp, path).map_err(IdentityError::Io)?;
                Ok(())
            }
        }
    }

    /// Return the Ed25519 signing key, generating an ephemeral one if
    /// this identity somehow has none (defensive — `load()`/`generate()`
    /// always populate it, but callers holding a hand-built `NodeIdentity`
    /// in tests should not panic).
    pub fn signing_key(&self) -> SigningKey {
        match &self.signing_key_seed {
            Some(seed) if seed.len() == 32 => {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(seed);
                SigningKey::from_bytes(&arr)
            }
            _ => {
                let mut seed = [0u8; 32];
                rand::thread_rng().fill_bytes(&mut seed);
                SigningKey::from_bytes(&seed)
            }
        }
    }

    /// Hex-encoded Ed25519 verifying (public) key, for inclusion in
    /// registration/enrollment records so the NS can build its
    /// node_id → pubkey index.
    pub fn signing_public_key_hex(&self) -> String {
        hex::encode(self.signing_key().verifying_key().to_bytes())
    }

    /// Sign an arbitrary message with this identity's Ed25519 key.
    /// Used to authenticate PEER_ENDPOINTS/PUNCH_REPORT claims to NS.
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing_key().sign(message).to_bytes()
    }
}

/// Serde helper for Vec<u8> as hex strings.
mod hex_bytes {
    use serde::{self, Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &Vec<u8>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        hex::decode(&s).map_err(serde::de::Error::custom)
    }
}

/// Serde helper for Option<Vec<u8>> as hex strings.
mod opt_hex_bytes {
    use serde::{self, Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &Option<Vec<u8>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match bytes {
            Some(b) => serializer.serialize_str(&hex::encode(b)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<Vec<u8>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt: Option<String> = Option::deserialize(deserializer)?;
        match opt {
            Some(s) => hex::decode(&s).map(Some).map_err(serde::de::Error::custom),
            None => Ok(None),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn test_node_id_generation() {
        let id1 = NodeId::generate();
        let id2 = NodeId::generate();
        assert_ne!(id1, id2, "two random NodeIDs should differ");
    }

    #[test]
    fn test_identity_generation() {
        let ident = NodeIdentity::generate().expect("identity generation should succeed");
        assert_eq!(ident.static_private_key.len(), 32);
        assert_eq!(ident.static_public_key.len(), 32);
    }

    #[test]
    fn test_identity_roundtrip_json() {
        let ident = NodeIdentity::generate().expect("identity generation should succeed");
        let json = serde_json::to_string(&ident).expect("serialize");
        let restored: NodeIdentity = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(ident.node_id, restored.node_id);
        assert_eq!(ident.static_private_key, restored.static_private_key);
        assert_eq!(ident.static_public_key, restored.static_public_key);
    }

    // [CWE-522 ubf-gfyh] Regression tests: save() must always leave the
    // identity file at mode 0600 (owner read/write only) regardless of
    // the process umask, since the file contains the long-term Noise
    // private key.
    #[cfg(unix)]
    #[test]
    #[allow(unsafe_code)]
    fn test_save_sets_mode_0600_even_under_permissive_umask() {
        use std::os::unix::fs::PermissionsExt;

        let dir =
            std::env::temp_dir().join(format!("ztlp_identity_save_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let path = dir.join("identity.json");

        // Simulate a permissive umask (022, the common default) by
        // setting it for this process before the save -- if save()
        // relied on umask alone rather than an explicit chmod, this
        // would leave the file group/world readable.
        unsafe {
            libc::umask(0o022);
        }

        let ident = NodeIdentity::generate().expect("identity generation should succeed");
        ident.save(&path).expect("save should succeed");

        let mode = std::fs::metadata(&path)
            .expect("stat saved file")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o600,
            "identity file must be mode 0600 regardless of process umask, got {:o}",
            mode
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn test_save_overwrites_existing_permissive_file_to_0600() {
        use std::os::unix::fs::PermissionsExt;

        let dir =
            std::env::temp_dir().join(format!("ztlp_identity_save_test2_{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let path = dir.join("identity.json");

        // Pre-create the file with permissive (world-readable) perms,
        // simulating an identity file created by an older binary
        // before this fix -- re-saving must correct it, not just leave
        // it as-is because the file already existed.
        std::fs::write(&path, "{}").expect("pre-create file");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
            .expect("set permissive perms");

        let ident = NodeIdentity::generate().expect("identity generation should succeed");
        ident.save(&path).expect("save should succeed");

        let mode = std::fs::metadata(&path)
            .expect("stat saved file")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o600,
            "re-saving over a pre-existing permissive file must still end at 0600, got {:o}",
            mode
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    // ── identity.json field names: `ztlp keygen` vs the daemon ──────────
    //
    // `ztlp keygen` writes the Ed25519 seed as `ed25519_seed`; the daemon
    // writes `signing_key_seed`. Loading a keygen file used to re-key the
    // node with a random signing key.

    /// Fixed test vector: X25519 keys are arbitrary 32-byte values, the
    /// Ed25519 public key is derived from `seed` by the test itself.
    const TEST_NODE_ID: &str = "00112233445566778899aabbccddeeff";
    const TEST_X25519_PRIV: &str =
        "1111111111111111111111111111111111111111111111111111111111111111";
    const TEST_X25519_PUB: &str =
        "2222222222222222222222222222222222222222222222222222222222222222";

    fn seed_hex(byte: u8) -> String {
        hex::encode([byte; 32])
    }

    fn public_key_hex_for(seed_hex: &str) -> String {
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&hex::decode(seed_hex).unwrap());
        hex::encode(SigningKey::from_bytes(&seed).verifying_key().to_bytes())
    }

    /// The exact field set `ztlp keygen --format json` emits.
    fn keygen_json(seed_hex: &str) -> String {
        serde_json::json!({
            "node_id": TEST_NODE_ID,
            "static_private_key": TEST_X25519_PRIV,
            "static_public_key": TEST_X25519_PUB,
            "ed25519_seed": seed_hex,
            "ed25519_public_key": public_key_hex_for(seed_hex),
        })
        .to_string()
    }

    fn write_temp_identity(tag: &str, json: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "ztlp_identity_{}_{}_{}",
            tag,
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let path = dir.join("identity.json");
        std::fs::write(&path, json).expect("write identity");
        (dir, path)
    }

    #[test]
    fn keygen_format_loads_with_the_provisioned_signing_key() {
        let seed = seed_hex(0x42);
        let json = keygen_json(&seed);
        let (dir, path) = write_temp_identity("keygen", &json);

        let ident = NodeIdentity::load(&path).expect("keygen-format identity must load");

        assert_eq!(
            ident.signing_public_key_hex(),
            public_key_hex_for(&seed),
            "the loaded signing key must be the one in the file's ed25519_public_key"
        );
        assert_eq!(ident.signing_key_seed, Some(vec![0x42; 32]));
        assert_eq!(ident.node_id.to_string(), TEST_NODE_ID);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn keygen_format_is_not_rekeyed_or_rewritten_on_load() {
        let seed = seed_hex(0x42);
        let json = keygen_json(&seed);
        let (dir, path) = write_temp_identity("keygen_stable", &json);

        let first = NodeIdentity::load(&path).expect("first load");
        let second = NodeIdentity::load(&path).expect("second load");

        assert_eq!(first.signing_key_seed, second.signing_key_seed);
        assert_eq!(first.signing_key_seed, Some(vec![0x42; 32]));
        // SEC-19: the file is migrated to an encrypted envelope on first
        // load; the provisioned seed must survive the migration unchanged.
        // MAJ[9] fix: gate the envelope assertion to desktop/server builds only.
        #[cfg(not(any(target_os = "ios", feature = "ios-sync")))]
        assert!(
            std::fs::read(&path).unwrap().starts_with(b"ZTLPID2\0"),
            "loaded keygen file must be migrated to the encrypted envelope"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn daemon_format_signing_key_seed_still_loads() {
        let seed = seed_hex(0x07);
        let json = serde_json::json!({
            "node_id": TEST_NODE_ID,
            "static_private_key": TEST_X25519_PRIV,
            "static_public_key": TEST_X25519_PUB,
            "signing_key_seed": seed,
        })
        .to_string();
        let (dir, path) = write_temp_identity("daemon", &json);

        let ident = NodeIdentity::load(&path).expect("daemon-format identity must load");

        assert_eq!(ident.signing_key_seed, Some(vec![0x07; 32]));
        assert_eq!(ident.signing_public_key_hex(), public_key_hex_for(&seed));
        // SEC-19: migrated to the encrypted envelope, same key material.
        // MAJ[9] fix: gate the envelope assertion to desktop/server builds only.
        #[cfg(not(any(target_os = "ios", feature = "ios-sync")))]
        assert!(std::fs::read(&path).unwrap().starts_with(b"ZTLPID2\0"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn legacy_file_without_any_seed_gets_a_generated_key_persisted() {
        let json = serde_json::json!({
            "node_id": TEST_NODE_ID,
            "static_private_key": TEST_X25519_PRIV,
            "static_public_key": TEST_X25519_PUB,
        })
        .to_string();
        let (dir, path) = write_temp_identity("legacy", &json);

        let first = NodeIdentity::load(&path).expect("legacy identity must load");
        let seed = first.signing_key_seed.clone().expect("a key is generated");
        assert_eq!(seed.len(), 32);

        // The generated key is persisted (inside the encrypted envelope),
        // so the next load returns the same key instead of generating
        // another.
        let second = NodeIdentity::load(&path).expect("reload");
        assert_eq!(second.signing_key_seed, Some(seed));
        #[cfg(not(any(target_os = "ios", feature = "ios-sync")))]
        assert!(std::fs::read(&path).unwrap().starts_with(b"ZTLPID2\0"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn both_seed_fields_with_the_same_value_load() {
        let seed = seed_hex(0x42);
        let json = serde_json::json!({
            "node_id": TEST_NODE_ID,
            "static_private_key": TEST_X25519_PRIV,
            "static_public_key": TEST_X25519_PUB,
            "signing_key_seed": seed,
            "ed25519_seed": seed,
        })
        .to_string();

        let ident: NodeIdentity = serde_json::from_str(&json).expect("equal seeds must load");
        assert_eq!(ident.signing_key_seed, Some(vec![0x42; 32]));
    }

    #[test]
    fn both_seed_fields_with_different_values_are_rejected() {
        let json = serde_json::json!({
            "node_id": TEST_NODE_ID,
            "static_private_key": TEST_X25519_PRIV,
            "static_public_key": TEST_X25519_PUB,
            "signing_key_seed": seed_hex(0x01),
            "ed25519_seed": seed_hex(0x02),
        })
        .to_string();
        let (dir, path) = write_temp_identity("conflict", &json);

        let Err(err) = NodeIdentity::load(&path) else {
            panic!("conflicting seeds must be rejected");
        };
        let msg = err.to_string();
        assert!(
            msg.contains("signing_key_seed") && msg.contains("ed25519_seed"),
            "error must name both fields, got: {msg}"
        );
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            json,
            "a rejected file must be left untouched"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn seed_of_the_wrong_length_is_rejected() {
        let json = serde_json::json!({
            "node_id": TEST_NODE_ID,
            "static_private_key": TEST_X25519_PRIV,
            "static_public_key": TEST_X25519_PUB,
            "ed25519_seed": "abcd",
        })
        .to_string();

        let Err(err) = serde_json::from_str::<NodeIdentity>(&json) else {
            panic!("a 2-byte seed must be rejected");
        };
        assert!(err.to_string().contains("32 bytes"), "got: {err}");
    }

    #[test]
    fn saved_identity_roundtrips_through_load() {
        let ident = NodeIdentity::generate().expect("generate");
        let (dir, path) = write_temp_identity("roundtrip", "{}");
        ident.save(&path).expect("save");

        let loaded = NodeIdentity::load(&path).expect("load");
        assert_eq!(loaded.node_id, ident.node_id);
        assert_eq!(loaded.signing_key_seed, ident.signing_key_seed);
        assert_eq!(loaded.static_private_key, ident.static_private_key);
        std::fs::remove_dir_all(&dir).ok();
    }

    // ── HW-6: key_assurance persistence ────────────────────────────────

    /// HW-6: the assurance level recorded at enrollment survives a
    /// save/load round trip (Level 2 hardware or Level 1 software). The
    /// field is the canonical wire string (the typed `KeyAssurance` enum
    /// lives behind `tokio-runtime`; identity must compile for the lean
    /// iOS tree too).
    #[test]
    fn hw6_key_assurance_persists_across_save_load() {
        for wire in ["secure_enclave", "tpm", "software", "yubikey"] {
            let mut ident = NodeIdentity::generate().expect("generate");
            ident.key_assurance = Some(wire.to_string());
            let (dir, path) = write_temp_identity("hw6_assurance", "{}");
            ident.save(&path).expect("save");

            let loaded = NodeIdentity::load(&path).expect("load");
            assert_eq!(
                loaded.key_assurance,
                Some(wire.to_string()),
                "assurance '{wire}' must survive the round trip"
            );
            std::fs::remove_dir_all(&dir).ok();
        }
    }

    /// HW-6: an identity written before HW-6 (no `key_assurance` field)
    /// loads cleanly with `None` — never guessed, never an error.
    #[test]
    fn hw6_pre_hw6_identity_loads_with_no_assurance() {
        let seed = seed_hex(0x77);
        let json = serde_json::json!({
            "node_id": TEST_NODE_ID,
            "static_private_key": TEST_X25519_PRIV,
            "static_public_key": TEST_X25519_PUB,
            "ed25519_seed": seed,
        })
        .to_string();
        let (dir, path) = write_temp_identity("hw6_legacy", &json);
        let ident = NodeIdentity::load(&path).expect("legacy identity must load");
        assert_eq!(ident.key_assurance, None);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// HW-6: an identity file with a garbage `key_assurance` value is
    /// refused (same discipline as the seed-length check) — never silently
    /// dropped, never guessed.
    #[test]
    fn hw6_unknown_key_assurance_value_is_refused() {
        let json = serde_json::json!({
            "node_id": TEST_NODE_ID,
            "static_private_key": TEST_X25519_PRIV,
            "static_public_key": TEST_X25519_PUB,
            "key_assurance": "quantum_enclave",
        })
        .to_string();
        let (dir, path) = write_temp_identity("hw6_garbage", &json);
        let Err(err) = NodeIdentity::load(&path) else {
            panic!("a garbage key_assurance must be refused");
        };
        assert!(
            err.to_string().contains("key_assurance"),
            "error must name the field, got: {err}"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// HW-6: the persisted form is the canonical wire string, so older
    /// readers (and the NS/device records) see the same vocabulary as
    /// `X-ZTLP-Assurance`.
    #[test]
    fn hw6_key_assurance_serializes_as_canonical_wire_string() {
        let mut ident = NodeIdentity::generate().expect("generate");
        ident.key_assurance = Some("secure_enclave".to_string());
        let json = serde_json::to_value(&ident).expect("serialize");
        assert_eq!(json["key_assurance"], serde_json::json!("secure_enclave"));

        ident.key_assurance = Some("tpm".to_string());
        let json = serde_json::to_value(&ident).expect("serialize");
        assert_eq!(json["key_assurance"], serde_json::json!("tpm"));

        // None is omitted entirely (pre-HW-6 files stay byte-identical).
        ident.key_assurance = None;
        let json = serde_json::to_value(&ident).expect("serialize");
        assert!(json.get("key_assurance").is_none());
    }

    /// PR #195 review fix MAJ[4]: the provisioned hardware key id persists
    /// across save/load, binding the enrolled identity to the specific
    /// hardware key that was provisioned.
    #[test]
    fn hw6_hardware_key_id_persists_across_save_load() {
        let mut ident = NodeIdentity::generate().expect("generate");
        ident.key_assurance = Some("tpm".to_string());
        ident.hardware_key_id = Some("ztlp-identity-key".to_string());
        let (dir, path) = write_temp_identity("hw6_hwkeyid", "{}");
        ident.save(&path).expect("save");

        let loaded = NodeIdentity::load(&path).expect("load");
        assert_eq!(
            loaded.hardware_key_id,
            Some("ztlp-identity-key".to_string()),
            "hardware_key_id must survive the round trip"
        );
        assert_eq!(loaded.key_assurance, Some("tpm".to_string()));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// PR #195 review fix MAJ[4]: a pre-HW-6 identity (no hardware_key_id
    /// field) loads cleanly with None — never guessed.
    #[test]
    fn hw6_pre_hw6_identity_loads_with_no_hardware_key_id() {
        let seed = seed_hex(0x88);
        let json = serde_json::json!({
            "node_id": TEST_NODE_ID,
            "static_private_key": TEST_X25519_PRIV,
            "static_public_key": TEST_X25519_PUB,
            "ed25519_seed": seed,
            "key_assurance": "software",
        })
        .to_string();
        let (dir, path) = write_temp_identity("hw6_legacy_no_hwkeyid", &json);
        let ident = NodeIdentity::load(&path).expect("legacy identity must load");
        assert_eq!(ident.hardware_key_id, None);
        assert_eq!(ident.key_assurance, Some("software".to_string()));
        std::fs::remove_dir_all(&dir).ok();
    }

    // ── SEC-19: encrypted identity file tests ──────────────────────────

    /// NodeIdentity::save must write a ZTLPID2\0 encrypted envelope whose
    /// raw bytes do NOT contain the plaintext private key, and load must
    /// return the identical keypair.
    #[cfg(not(any(target_os = "ios", feature = "ios-sync")))]
    #[test]
    fn save_writes_encrypted_envelope_without_plaintext_key() {
        let ident = NodeIdentity::generate().expect("generate");
        let (dir, path) = write_temp_identity("sec19_encrypted", "{}");
        ident.save(&path).expect("save");

        let raw = std::fs::read(&path).expect("read raw bytes");
        assert!(
            raw.starts_with(b"ZTLPID2\0"),
            "saved identity must be a ZTLPID2 envelope"
        );

        // The plaintext private key hex must NOT appear in raw file bytes.
        let priv_hex = hex::encode(&ident.static_private_key);
        let as_lossy = String::from_utf8_lossy(&raw);
        assert!(
            !as_lossy.contains(&priv_hex),
            "raw file bytes must not contain the plaintext private key"
        );
        // Also check raw bytes directly for the key material.
        assert!(
            !raw.windows(32)
                .any(|w| w == ident.static_private_key.as_slice()),
            "raw file bytes must not contain the private key bytes"
        );

        // Load back and verify identical.
        let loaded = NodeIdentity::load(&path).expect("load");
        assert_eq!(loaded.node_id, ident.node_id);
        assert_eq!(loaded.static_private_key, ident.static_private_key);
        assert_eq!(loaded.signing_key_seed, ident.signing_key_seed);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Legacy plaintext JSON must auto-migrate to ZTLPID2\0 (0600) on load
    /// and return the identical keypair.
    #[cfg(not(any(target_os = "ios", feature = "ios-sync")))]
    #[test]
    fn legacy_plaintext_auto_migrates_to_encrypted_on_load() {
        let seed = seed_hex(0xAA);
        let json = serde_json::json!({
            "node_id": TEST_NODE_ID,
            "static_private_key": TEST_X25519_PRIV,
            "static_public_key": TEST_X25519_PUB,
            "signing_key_seed": seed,
        })
        .to_string();
        let (dir, path) = write_temp_identity("sec19_migration", &json);

        // File starts as plaintext JSON.
        assert!(!std::fs::read(&path).unwrap().starts_with(b"ZTLPID2\0"));

        let ident = NodeIdentity::load(&path).expect("legacy load");
        assert_eq!(ident.node_id.to_string(), TEST_NODE_ID);
        assert_eq!(ident.signing_key_seed, Some(vec![0xAA; 32]));

        // File is now migrated to encrypted envelope with 0600 perms.
        let raw = std::fs::read(&path).unwrap();
        assert!(raw.starts_with(b"ZTLPID2\0"), "must migrate to envelope");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "migrated file must be 0600");
        }

        // Second load reads the envelope directly, same keypair.
        let again = NodeIdentity::load(&path).expect("reload");
        assert_eq!(again.node_id, ident.node_id);
        assert_eq!(again.static_private_key, ident.static_private_key);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Tampered envelope must fail closed (decryption error, not panic).
    #[cfg(not(any(target_os = "ios", feature = "ios-sync")))]
    #[test]
    fn tampered_envelope_fails_closed() {
        let ident = NodeIdentity::generate().expect("generate");
        let (dir, path) = write_temp_identity("sec19_tamper", "{}");
        ident.save(&path).expect("save");

        // Flip a byte in the ciphertext region (after the 58-byte header).
        let mut raw = std::fs::read(&path).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        std::fs::write(&path, &raw).unwrap();

        let result = NodeIdentity::load(&path);
        assert!(result.is_err(), "tampered envelope must fail closed");
        std::fs::remove_dir_all(&dir).ok();
    }
}
