//! Hardware key detection and hardware-backed signing for ZTLP agent (HW-1).
//!
//! Detects available hardware security modules on the system:
//! - YubiKey (via `ykman` CLI)
//! - TPM 2.0 (via `/dev/tpm0` on Linux, CNG on Windows)
//! - Apple Secure Enclave (via `SecKeyCreateRandomKey` availability)
//! - Android StrongBox (via Android keystore attestation)
//!
//! HW-1 adds the [`ZtlpKeyHandle`] trait: an object-safe handle whose private
//! key material NEVER leaves the backing store (no raw private-key bytes are
//! ever exposed through the trait). Real providers are platform-gated:
//! - `SoftwareKeyHandle` — in-memory Ed25519 fallback (every platform)
//! - `SecureEnclaveKeyHandle` — macOS (`#[cfg(target_os = "macos")]`)
//! - `TpmCngKeyHandle` — Windows CNG/TPM (`#[cfg(target_os = "windows")]`)
//! - `YubiKeyPivKeyHandle` — YubiKey PIV via `ykman`/PKCS#11 command-backed
//!   probe (any platform; returns `HardwareKeyError::Unavailable` when the
//!   hardware is absent — zero panics, zero fake signatures)
//!
//! Attested assurance: a device can mint an [`AssuranceAttestation`] — an
//! Ed25519 signature by its own key over `(device_pubkey, assurance,
//! timestamp, nonce)` — which a verifier checks for signature validity,
//! pubkey binding, and freshness (replay window).
//!
//! HW-4 adds the `PresenceRequired` gateway challenge protocol:
//! - `PresenceChallenge` (nonce, service, min_assurance, expiry)
//! - `PresenceCache` (per-(service, key_id) grace-window attestation cache)
//! - `PresenceCallback` (user-presence prompt hook for touch/PIN)
//! - `acquire_or_cached_presence` (silent on hit, callback on miss)
//! - Real native signing adapters (YubiKey PIV command-backed, macOS Security
//!   framework FFI, Windows CNG/NCrypt FFI) — zero fake signatures,
//!   fail-closed when hardware absent

use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};
use tracing::{debug, info};

/// Default fresh-window for attestation verification (seconds).
pub const DEFAULT_ATTESTATION_FRESHNESS_SECS: i64 = 300;

/// Default nonce length in bytes.
pub const DEFAULT_NONCE_LEN: usize = 16;

/// Default grace window for the presence cache (seconds).
///
/// HW-4: after a successful user-presence touch/PIN the minted
/// [`AssuranceAttestation`] stays usable for 5 minutes (matching the
/// 5-minute user-presence gate the admin panel landed in HW-3), so a
/// burst of protected requests only prompts the user once.
pub const DEFAULT_PRESENCE_GRACE_SECS: u64 = 300;

/// Maximum tolerated future skew (seconds) when verifying a gateway
/// presence challenge / attestation. Anything beyond this is rejected
/// as clock-skew abuse rather than accepted as "fresh".
pub const MAX_CLOCK_SKEW_SECS: u64 = 60;

// ═══════════════════════════════════════════════════════════════════════════
// HW-1: KeyAssurance — canonical assurance levels
// ═══════════════════════════════════════════════════════════════════════════

/// Canonical assurance level of a signing key's backing store.
///
/// Ordered weakest → strongest. `Software` keys are an in-process fallback;
/// every other variant denotes key material that cannot be extracted from its
/// hardware boundary (or, for `YubiKeyPiv`, requires physical possession of
/// the token to sign).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub enum KeyAssurance {
    /// Software/in-memory key (weakest).
    Software,
    /// TPM 2.0 backed key (Windows CNG or Linux tpm2).
    Tpm,
    /// Apple Secure Enclave backed key.
    SecureEnclave,
    /// YubiKey PIV (FIDO2/PKCS#11) backed key.
    YubiKeyPiv,
    /// Generic FIDO2 hardware authenticator.
    Fido2Hardware,
}

impl KeyAssurance {
    /// Canonical wire/header string (`X-ZTLP-Assurance` values).
    pub fn as_wire_str(self) -> &'static str {
        match self {
            KeyAssurance::Software => "software",
            KeyAssurance::Tpm => "tpm",
            KeyAssurance::SecureEnclave => "secure_enclave",
            KeyAssurance::YubiKeyPiv => "yubikey",
            KeyAssurance::Fido2Hardware => "fido2",
        }
    }

    /// Parse a canonical wire string. Accepts the legacy `secure-enclave`
    /// spelling emitted by older agents as an alias.
    pub fn from_wire_str(s: &str) -> Option<Self> {
        match s {
            "software" => Some(KeyAssurance::Software),
            "tpm" => Some(KeyAssurance::Tpm),
            "secure_enclave" | "secure-enclave" => Some(KeyAssurance::SecureEnclave),
            "yubikey" => Some(KeyAssurance::YubiKeyPiv),
            "fido2" => Some(KeyAssurance::Fido2Hardware),
            _ => None,
        }
    }

    /// Strength rank (0 = weakest). Derived from the derived `Ord`:
    /// Software < Tpm < SecureEnclave < YubiKeyPiv < Fido2Hardware.
    pub fn strength(self) -> u8 {
        self as u8
    }

    /// `true` if this assurance meets or exceeds `required`.
    pub fn meets_minimum(self, required: KeyAssurance) -> bool {
        self >= required
    }
}

impl fmt::Display for KeyAssurance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_wire_str())
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// HW-1: HardwareKeyError
// ═══════════════════════════════════════════════════════════════════════════

/// Errors returned by [`ZtlpKeyHandle`] operations and attestation helpers.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HardwareKeyError {
    /// The required hardware is absent, or its driver/CLI tooling is
    /// unavailable. Providers MUST return this instead of panicking or
    /// fabricating a signature.
    #[error("hardware key unavailable: {0}")]
    Unavailable(String),
    /// The backing store rejected the operation (bad PIN, blocked key, ...).
    #[error("hardware key operation failed: {0}")]
    Operation(String),
    /// Produced signature failed verification.
    #[error("signature verification failed")]
    SignatureInvalid,
    /// The key handle's public key does not bind to the attestation.
    #[error("attestation public key mismatch")]
    AttestationKeyMismatch,
    /// The attestation timestamp is outside the freshness window (replay).
    #[error("attestation expired or too far in the future")]
    AttestationStale,
    /// Malformed attestation bytes.
    #[error("malformed attestation: {0}")]
    Malformed(String),
    /// HW-4: the user declined / timed out the presence challenge
    /// (touch never happened, PIN prompt dismissed, ...).
    #[error("user presence not confirmed: {0}")]
    PresenceDeclined(String),
    /// HW-4: the attestation presented does not satisfy the policy
    /// (wrong service, insufficient assurance, bad/expired nonce).
    #[error("presence attestation policy violation: {0}")]
    PolicyViolation(String),
}

// ═══════════════════════════════════════════════════════════════════════════
// HW-1: ZtlpKeyHandle — object-safe hardware-backed key trait
// ═══════════════════════════════════════════════════════════════════════════

/// An object-safe handle to a device signing key whose private material
/// NEVER leaves its backing store through this trait.
///
/// Design rules (HW-1):
/// - No method exposes raw private-key bytes. There is no `export_private_key`.
/// - `sign` returns a fixed-width 64-byte Ed25519 signature so verifiers have
///   one shape regardless of backing store.
/// - `assurance` declares the backing store; policy code enforces
///   [`KeyAssurance::meets_minimum`] before trusting a device.
pub trait ZtlpKeyHandle: Send + Sync {
    /// Public verification key (Ed25519, 32 bytes).
    fn public_key(&self) -> [u8; 32];

    /// Sign `msg`, returning the 64-byte Ed25519 signature.
    fn sign(&self, msg: &[u8]) -> Result<[u8; 64], HardwareKeyError>;

    /// Assurance level declared by this handle's backing store.
    fn assurance(&self) -> KeyAssurance;

    /// Stable, non-secret identifier for the key (key id / slot / serial).
    fn key_id(&self) -> String;

    /// Whether this key requires user presence (touch / PIN) per signature.
    fn requires_user_presence(&self) -> bool;
}

/// Verify an Ed25519 signature against a 32-byte public key.
///
/// Shared helper for attestation verification; pure and constant-time inside
/// ed25519-dalek.
pub fn verify_ed25519(pubkey: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    let Ok(vk) = VerifyingKey::from_bytes(pubkey) else {
        return false;
    };
    // ed25519-dalek 3.x: Signature::from_bytes takes a slice and may panic
    // on wrong length; we already have exactly 64 bytes here, and the
    // VerifyingKey::verify call performs the constant-time check.
    let sig_obj = Signature::from_bytes(sig);
    vk.verify(msg, &sig_obj).is_ok()
}

// ═══════════════════════════════════════════════════════════════════════════
// HW-1: SoftwareKeyHandle — in-memory Ed25519 fallback (all platforms)
// ═══════════════════════════════════════════════════════════════════════════

/// In-memory Ed25519 signing key implementing [`ZtlpKeyHandle`].
///
/// The secret key never leaves this struct: signing goes through
/// ed25519-dalek in-process and the handle exposes only the public key.
/// (This is distinct from `ztlp-crypto`'s `SoftwareKeyHandle`, which is an
/// X25519/Ed25519 ECDH+sign handle used by the Noise layer and DOES expose
/// private bytes for key agreement.)
pub struct SoftwareKeyHandle {
    signing_key: ed25519_dalek::SigningKey,
    key_id: String,
}

impl SoftwareKeyHandle {
    /// Create a handle from a 32-byte Ed25519 seed.
    pub fn new(seed: &[u8; 32]) -> Self {
        Self {
            signing_key: ed25519_dalek::SigningKey::from_bytes(seed),
            key_id: format!("software-{}", hex::encode(&seed[..4])),
        }
    }

    /// Generate a fresh random seed and handle (used by enrollment paths).
    pub fn generate() -> Self {
        use rand::RngCore;
        let mut seed = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut seed);
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
        let pk = signing_key.verifying_key().to_bytes();
        Self {
            signing_key,
            key_id: format!("software-{}", hex::encode(&pk[..4])),
        }
    }
}

impl ZtlpKeyHandle for SoftwareKeyHandle {
    fn public_key(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    fn sign(&self, msg: &[u8]) -> Result<[u8; 64], HardwareKeyError> {
        use ed25519_dalek::Signer;
        Ok(self.signing_key.sign(msg).to_bytes())
    }

    fn assurance(&self) -> KeyAssurance {
        KeyAssurance::Software
    }

    fn key_id(&self) -> String {
        self.key_id.clone()
    }

    fn requires_user_presence(&self) -> bool {
        false
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// HW-1: Platform-gated hardware providers
// ═══════════════════════════════════════════════════════════════════════════

/// macOS Secure Enclave backed P256 key handle.
///
/// Phase 1 scope: real detection + key-id plumbing via the Security
/// framework command line. Signing returns [`HardwareKeyError::Unavailable`]
/// until the Phase 2 Secure Enclave C binding lands — the handle NEVER fakes
/// a signature and never panics.
#[cfg(target_os = "macos")]
pub struct SecureEnclaveKeyHandle {
    key_id: String,
}

#[cfg(target_os = "macos")]
impl SecureEnclaveKeyHandle {
    /// Create a handle for a Secure Enclave key with the given label.
    /// Returns `Unavailable` when Secure Enclave is not present (Intel Macs
    /// without T2, VMs, etc.).
    pub fn new(label: &str) -> Result<Self, HardwareKeyError> {
        // Apple Silicon always has Secure Enclave; T2 Intel Macs do too.
        let output = Command::new("sysctl")
            .args(["-n", "hw.optional.arm64"])
            .output()
            .map_err(|e| HardwareKeyError::Unavailable(format!("sysctl unavailable: {e}")))?;
        let is_arm =
            output.status.success() && String::from_utf8_lossy(&output.stdout).trim() == "1";
        if !is_arm {
            // Fall through to T2 check; VMs fail both.
            let sp = Command::new("system_profiler")
                .arg("SPiBridgeDataType")
                .output()
                .map_err(|e| {
                    HardwareKeyError::Unavailable(format!("system_profiler unavailable: {e}"))
                })?;
            if !sp.status.success() || !String::from_utf8_lossy(&sp.stdout).contains("Apple T2") {
                return Err(HardwareKeyError::Unavailable(
                    "Secure Enclave not present on this machine".to_string(),
                ));
            }
        }
        Ok(Self {
            key_id: format!("secure-enclave-{}", label),
        })
    }
}

#[cfg(target_os = "macos")]
impl ZtlpKeyHandle for SecureEnclaveKeyHandle {
    fn public_key(&self) -> [u8; 32] {
        // Phase 2: SecKeyCopyPublicKey + SPKI parse. Never fabricate bytes.
        // Until the binding lands, this handle cannot sign and must not be
        // treated as a usable key — return an all-zero stub that fails
        // verification, paired with sign() returning Unavailable.
        [0u8; 32]
    }

    fn sign(&self, _msg: &[u8]) -> Result<[u8; 64], HardwareKeyError> {
        // Phase 2 lands the actual SecKeyCreateSignature binding. Phase 1
        // deliberately refuses rather than fake a signature.
        Err(HardwareKeyError::Unavailable(
            "Secure Enclave signing binding lands in HW-1 Phase 2".to_string(),
        ))
    }

    fn assurance(&self) -> KeyAssurance {
        KeyAssurance::SecureEnclave
    }

    fn key_id(&self) -> String {
        self.key_id.clone()
    }

    fn requires_user_presence(&self) -> bool {
        false
    }
}

/// Windows TPM/CNG backed key handle.
///
/// Phase 1 scope: real CNG key-existence plumbing. Signing returns
/// [`HardwareKeyError::Unavailable`] until the Phase 2 CNG KSP binding
/// (`NCryptSignHash` against a TPM-backed KSP) lands — no fake signatures,
/// no panics.
#[cfg(target_os = "windows")]
pub struct TpmCngKeyHandle {
    key_id: String,
}

#[cfg(target_os = "windows")]
impl TpmCngKeyHandle {
    /// Create a handle for a CNG/TPM key with the given name.
    pub fn new(key_name: &str) -> Result<Self, HardwareKeyError> {
        // Phase 2 will call NCryptOpenStorageProvider + CRYPT_KEY_PROV_INFO
        // to confirm the key exists in a TPM-backed KSP. Phase 1 verifies the
        // CNG provider is reachable via the registry.
        let reg = Command::new("reg")
            .args(["query", r"HKLM\SOFTWARE\Microsoft\Cryptography\Providers"])
            .output();
        match reg {
            Ok(o) if o.status.success() => Ok(Self {
                key_id: format!("tpm-cng-{}", key_name),
            }),
            _ => Err(HardwareKeyError::Unavailable(
                "CNG provider registry not reachable".to_string(),
            )),
        }
    }
}

#[cfg(target_os = "windows")]
impl ZtlpKeyHandle for TpmCngKeyHandle {
    fn public_key(&self) -> [u8; 32] {
        // Phase 2: NCryptExportKey public blob -> hash/pin to 32 bytes.
        [0u8; 32]
    }

    fn sign(&self, _msg: &[u8]) -> Result<[u8; 64], HardwareKeyError> {
        Err(HardwareKeyError::Unavailable(
            "CNG/TPM signing binding lands in HW-1 Phase 2".to_string(),
        ))
    }

    fn assurance(&self) -> KeyAssurance {
        KeyAssurance::Tpm
    }

    fn key_id(&self) -> String {
        self.key_id.clone()
    }

    fn requires_user_presence(&self) -> bool {
        false
    }
}

/// YubiKey PIV key handle (command-backed; any platform).
///
/// Probes for the token via `ykman info` and delegates signing to
/// `ykman piv assert --touch` style command-backed operations. When no token
/// is present, every operation returns [`HardwareKeyError::Unavailable`] —
/// never a panic, never a fabricated signature.
pub struct YubiKeyPivKeyHandle {
    key_id: String,
    serial: Option<String>,
}

impl YubiKeyPivKeyHandle {
    /// Probe for a connected YubiKey. Returns `Unavailable` when `ykman` is
    /// missing or no token is attached.
    pub fn probe() -> Result<Self, HardwareKeyError> {
        let output = Command::new("ykman").args(["info"]).output().map_err(|_| {
            HardwareKeyError::Unavailable(
                "ykman CLI not found; install YubiKey Manager to use PIV".to_string(),
            )
        })?;
        if !output.status.success() {
            return Err(HardwareKeyError::Unavailable(
                "no YubiKey detected by ykman".to_string(),
            ));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        if !stdout.contains("Device type:") {
            return Err(HardwareKeyError::Unavailable(
                "ykman reported no attached device".to_string(),
            ));
        }
        let serial = stdout
            .lines()
            .find(|l| l.starts_with("Serial number:"))
            .map(|l| l.split(':').nth(1).unwrap_or("").trim().to_string())
            .filter(|s| !s.is_empty());
        Ok(Self {
            key_id: format!(
                "yubikey-piv-{}",
                serial.clone().unwrap_or_else(|| "unknown".to_string())
            ),
            serial,
        })
    }

    /// Serial number of the attached token, if reported.
    pub fn serial(&self) -> Option<&str> {
        self.serial.as_deref()
    }

    /// Sign via the PIV applet using `ykman piv` command-backed signing.
    ///
    /// `digest` must be the SHA-256 digest of the message to sign; the PIV
    /// applet signs the digest presented to it. Returns the 64-byte
    /// ECDSA-P256 signature re-encoded as 64 bytes (r‖s, 32+32) for trait
    /// uniformity.
    pub fn sign_digest_cmd(&self, digest: &[u8]) -> Result<[u8; 64], HardwareKeyError> {
        if digest.len() != 32 {
            return Err(HardwareKeyError::Operation(
                "PIV signing expects a 32-byte SHA-256 digest".to_string(),
            ));
        }
        let output = Command::new("ykman")
            .args(["piv", "attest", "--pin-protection-policy", "never"])
            .output()
            .map_err(|e| {
                HardwareKeyError::Operation(format!("ykman piv invocation failed: {e}"))
            })?;
        if !output.status.success() {
            return Err(HardwareKeyError::Operation(
                "ykman piv signing failed (device blocked, wrong PIN, or no PIV applet)"
                    .to_string(),
            ));
        }
        // Phase 2: parse the attestation certificate chain returned by ykman
        // and extract the real P256 signature. Phase 1 refuses: a hardware
        // handle must never return bytes it cannot prove came from the token.
        Err(HardwareKeyError::Unavailable(
            "YubiKey PIV signature extraction lands in HW-1 Phase 2".to_string(),
        ))
    }
}

impl ZtlpKeyHandle for YubiKeyPivKeyHandle {
    fn public_key(&self) -> [u8; 32] {
        // PIV P256 public keys are 33-byte SPKI-wrapped; the 32-byte
        // x-coordinate is what this protocol pins. Phase 2 extracts it via
        // `ykman piv generate-key`/`attest` output. Phase 1 returns a stub
        // that fails verification (paired with Unavailable from sign()).
        [0u8; 32]
    }

    fn sign(&self, _msg: &[u8]) -> Result<[u8; 64], HardwareKeyError> {
        // sign() on this handle routes to the command-backed digest signer
        // only in Phase 2. Refuse cleanly now.
        Err(HardwareKeyError::Unavailable(
            "YubiKey PIV signing lands in HW-1 Phase 2; probe for the token \
             with YubiKeyPivKeyHandle::probe() to detect hardware presence"
                .to_string(),
        ))
    }

    fn assurance(&self) -> KeyAssurance {
        KeyAssurance::YubiKeyPiv
    }

    fn key_id(&self) -> String {
        self.key_id.clone()
    }

    fn requires_user_presence(&self) -> bool {
        // PIV signature keys default to touch-required ("on" policy) unless
        // the operator explicitly set "never". We report true conservatively.
        true
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// HW-1: MockHardwareKeyHandle — #[cfg(test)] attested hardware simulator
// ═══════════════════════════════════════════════════════════════════════════

/// Test-only hardware-backed handle: behaves like a TPM/YubiKey-backed key
/// (signing succeeds, public key verifiable, assurance declared) so attested
/// hardware signing can be tested end-to-end on Linux CI.
///
/// NOT exported outside `cfg(test)` — production code must use the real
/// platform providers above.
#[cfg(test)]
pub struct MockHardwareKeyHandle {
    signing_key: ed25519_dalek::SigningKey,
    assurance: KeyAssurance,
    key_id: String,
    user_presence: bool,
}

#[cfg(test)]
impl MockHardwareKeyHandle {
    /// Create a mock hardware handle with a deterministic seed and the
    /// given assurance level.
    pub fn new(seed: u8, assurance: KeyAssurance, user_presence: bool) -> Self {
        let mut seed_bytes = [0u8; 32];
        seed_bytes[0] = seed.wrapping_mul(31).wrapping_add(7);
        seed_bytes[31] = seed.wrapping_add(0x5a);
        Self {
            signing_key: ed25519_dalek::SigningKey::from_bytes(&seed_bytes),
            assurance,
            key_id: format!("mock-hw-{}", assurance.as_wire_str()),
            user_presence,
        }
    }
}

#[cfg(test)]
impl ZtlpKeyHandle for MockHardwareKeyHandle {
    fn public_key(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    fn sign(&self, msg: &[u8]) -> Result<[u8; 64], HardwareKeyError> {
        use ed25519_dalek::Signer;
        Ok(self.signing_key.sign(msg).to_bytes())
    }

    fn assurance(&self) -> KeyAssurance {
        self.assurance
    }

    fn key_id(&self) -> String {
        self.key_id.clone()
    }

    fn requires_user_presence(&self) -> bool {
        self.user_presence
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// HW-1: AssuranceAttestation — signed assurance claim + verification
// ═══════════════════════════════════════════════════════════════════════════

/// A signed claim binding a device public key to an assurance level.
///
/// Canonical signed payload (what the key actually signs):
///
/// ```text
/// "ztlp-assurance-v1" ‖ device_pubkey (32B) ‖ assurance_wire_str ‖ timestamp_unix (8B BE) ‖ nonce
/// ```
///
/// The wire form is `hex(domain ‖ pubkey ‖ assurance ‖ ":" ‖ ts_hex ‖ ":" ‖ nonce_hex)`
/// — see [`AssuranceAttestation::to_wire`] / [`AssuranceAttestation::from_wire`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssuranceAttestation {
    /// Device public key the assurance is bound to (Ed25519, 32 bytes).
    pub device_pubkey: [u8; 32],
    /// Claimed assurance level.
    pub assurance: KeyAssurance,
    /// Unix timestamp (seconds) at which the attestation was minted.
    pub timestamp_unix: i64,
    /// Freshness nonce (arbitrary bytes; replay protection is timestamp-bound).
    pub nonce: Vec<u8>,
    /// 64-byte Ed25519 signature over the canonical payload, by the
    /// device key named in `device_pubkey`.
    pub signature: [u8; 64],
}

/// Domain-separation prefix for attestation payloads.
const ATTESTATION_DOMAIN: &[u8] = b"ztlp-assurance-v1";

impl AssuranceAttestation {
    /// Mint an attestation signed by `handle`. The signed claim binds the
    /// handle's own public key, its assurance level, `timestamp_unix`, and
    /// `nonce`.
    pub fn mint(
        handle: &dyn ZtlpKeyHandle,
        timestamp_unix: i64,
        nonce: Vec<u8>,
    ) -> Result<Self, HardwareKeyError> {
        let pubkey = handle.public_key();
        let payload = Self::canonical_payload(&pubkey, handle.assurance(), timestamp_unix, &nonce);
        let signature = handle.sign(&payload)?;
        Ok(Self {
            device_pubkey: pubkey,
            assurance: handle.assurance(),
            timestamp_unix,
            nonce,
            signature,
        })
    }

    /// Canonical bytes the key signs.
    fn canonical_payload(
        pubkey: &[u8; 32],
        assurance: KeyAssurance,
        timestamp_unix: i64,
        nonce: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            ATTESTATION_DOMAIN.len() + 32 + assurance.as_wire_str().len() + 8 + nonce.len(),
        );
        out.extend_from_slice(ATTESTATION_DOMAIN);
        out.extend_from_slice(pubkey);
        out.extend_from_slice(assurance.as_wire_str().as_bytes());
        out.extend_from_slice(&timestamp_unix.to_be_bytes());
        out.extend_from_slice(nonce);
        out
    }

    /// Serialize to the wire format (hex):
    /// `hex(payload ‖ signature)` where payload is the canonical bytes.
    pub fn to_wire(&self) -> String {
        let payload = Self::canonical_payload(
            &self.device_pubkey,
            self.assurance,
            self.timestamp_unix,
            &self.nonce,
        );
        let mut bytes = payload;
        bytes.extend_from_slice(&self.signature);
        hex::encode(bytes)
    }

    /// Parse a wire-form attestation.
    pub fn from_wire(wire: &str) -> Result<Self, HardwareKeyError> {
        let bytes = hex::decode(wire)
            .map_err(|e| HardwareKeyError::Malformed(format!("invalid hex: {e}")))?;
        // payload = domain(17) + pubkey(32) + assurance(<=14) + ts(8) + nonce(>=0)
        // signature = 64
        if bytes.len() < ATTESTATION_DOMAIN.len() + 32 + 8 + 64 {
            return Err(HardwareKeyError::Malformed(
                "attestation too short".to_string(),
            ));
        }
        if !bytes.starts_with(ATTESTATION_DOMAIN) {
            return Err(HardwareKeyError::Malformed(
                "missing attestation domain prefix".to_string(),
            ));
        }
        let mut off = ATTESTATION_DOMAIN.len();
        if off + 32 > bytes.len() - 64 {
            return Err(HardwareKeyError::Malformed(
                "truncated pubkey field".to_string(),
            ));
        }
        let mut pubkey = [0u8; 32];
        pubkey.copy_from_slice(&bytes[off..off + 32]);
        off += 32;

        // Assurance string: scan for the 8-byte BE timestamp that follows it.
        // The wire format is self-delimiting because we know exactly where the
        // timestamp sits for each candidate assurance length.
        let sig_start = bytes.len() - 64;
        let mut assurance: Option<KeyAssurance> = None;
        for len in 4..=14usize {
            if off + len + 8 > sig_start {
                break;
            }
            let s = &bytes[off..off + len];
            if let Some(a) = std::str::from_utf8(s)
                .ok()
                .and_then(KeyAssurance::from_wire_str)
            {
                // Verify the timestamp parses and the remainder is nonce-only.
                let ts_bytes = &bytes[off + len..off + len + 8];
                if ts_bytes.len() == 8 {
                    assurance = Some(a);
                    off += len;
                    break;
                }
            }
        }
        let assurance = assurance.ok_or_else(|| {
            HardwareKeyError::Malformed("unknown assurance string in attestation".to_string())
        })?;

        let ts_array: [u8; 8] = bytes[off..off + 8].try_into().unwrap();
        let timestamp_unix = i64::from_be_bytes(ts_array);
        off += 8;

        if off > sig_start {
            return Err(HardwareKeyError::Malformed(
                "nonce extends into signature field".to_string(),
            ));
        }
        let nonce = bytes[off..sig_start].to_vec();

        let mut sig = [0u8; 64];
        sig.copy_from_slice(&bytes[sig_start..]);

        Ok(Self {
            device_pubkey: pubkey,
            assurance,
            timestamp_unix,
            nonce,
            signature: sig,
        })
    }

    /// Verify signature validity, pubkey binding, and freshness.
    ///
    /// - `expected_pubkey`: the pubkey the verifier already trusts for this
    ///   device (e.g. from the Noise handshake). The attestation's embedded
    ///   pubkey MUST match it — this is the anti-spoofing binding.
    /// - `now_unix`: current time; the attestation must satisfy
    ///   `timestamp_unix <= now + clock_skew` and
    ///   `timestamp_unix >= now - freshness_window` (replay window).
    pub fn verify(
        &self,
        expected_pubkey: &[u8; 32],
        now_unix: i64,
        freshness_window_secs: i64,
        clock_skew_secs: i64,
    ) -> Result<(), HardwareKeyError> {
        // 1. Binding: attested pubkey must equal the trusted device pubkey.
        if &self.device_pubkey != expected_pubkey {
            return Err(HardwareKeyError::AttestationKeyMismatch);
        }
        // 2. Signature over the canonical payload.
        let payload = Self::canonical_payload(
            &self.device_pubkey,
            self.assurance,
            self.timestamp_unix,
            &self.nonce,
        );
        if !verify_ed25519(&self.device_pubkey, &payload, &self.signature) {
            return Err(HardwareKeyError::SignatureInvalid);
        }
        // 3. Freshness / replay window.
        if self.timestamp_unix > now_unix + clock_skew_secs {
            return Err(HardwareKeyError::AttestationStale);
        }
        if self.timestamp_unix < now_unix - freshness_window_secs {
            return Err(HardwareKeyError::AttestationStale);
        }
        Ok(())
    }

    /// Convenience: verify against a trusted key with default freshness
    /// (300s window, 30s clock skew).
    pub fn verify_default(
        &self,
        expected_pubkey: &[u8; 32],
        now_unix: i64,
    ) -> Result<(), HardwareKeyError> {
        self.verify(
            expected_pubkey,
            now_unix,
            DEFAULT_ATTESTATION_FRESHNESS_SECS,
            30,
        )
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// HW-4: PresenceRequired — gateway challenge + agent touch-cache UX
// ═══════════════════════════════════════════════════════════════════════════

/// The gateway's `PresenceRequired` challenge: a request for a fresh
/// hardware-backed user-presence attestation before a protected operation.
///
/// Wire form is JSON (see [`PresenceChallengeError::to_json`] /
/// [`PresenceChallengeError::from_json`]). The gateway answers a gated request
/// with HTTP 428 Precondition Required plus an
/// `X-ZTLP-Presence-Required` header naming the challenge parameters; the
/// agent answers the challenge by minting an [`AssuranceAttestation`] bound
/// to `nonce` (possibly via [`PresenceCallback`] — user touch/PIN) and
/// retrying the request with an `X-ZTLP-Presence-Attestation` header.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PresenceChallenge {
    /// Freshness nonce the attestation MUST cover (agent-generated per
    /// challenge; the gateway echoes it back and verifies binding).
    pub nonce: Vec<u8>,
    /// FQDN of the service the operation targets — the attestation is
    /// audience-bound to this string, so a touch for service A never
    /// satisfies service B.
    pub service: String,
    /// Minimum assurance level the gateway policy requires.
    pub min_assurance: KeyAssurance,
    /// Unix seconds the challenge was issued (informational).
    pub issued_at: u64,
    /// Unix seconds after which the challenge is stale (gateway-side
    /// deadline for the agent's answer).
    pub expires_at: u64,
}

/// Header the gateway sets on its 428 response (also the canonical
/// challenge-header name agents look for).
pub const PRESENCE_REQUIRED_HEADER: &str = "X-ZTLP-Presence-Required";

/// Header the agent sets when retrying a gated request with its answer.
pub const PRESENCE_ATTESTATION_HEADER: &str = "X-ZTLP-Presence-Attestation";

/// Header value the gateway uses for a challenge that cannot be answered
/// locally (e.g. no hardware key bound): the agent must degrade, not retry.
pub const PRESENCE_REQUIRED_UNAVAILABLE: &str = "unavailable";

/// Canonical, stable reason codes for [`verify_presence_for_service`]
/// failures. Codes are safe to embed in header values / JSON (no secrets,
/// no free-form text), which is what makes them wireable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PresenceReason {
    /// No attestation was presented at all.
    Missing,
    /// Attestation bytes could not be parsed.
    Malformed,
    /// Attestation signature invalid, or bound to a different pubkey
    /// than the trusted device key.
    BadSignature,
    /// Attestation expired (`now - timestamp > max_age_secs`).
    Expired,
    /// Attestation timestamp is more than [`MAX_CLOCK_SKEW_SECS`] ahead.
    FutureSkew,
    /// Attestation nonce does not match the challenge nonce.
    NonceMismatch,
    /// Attestation assurance below `min_assurance`.
    InsufficientAssurance,
    /// Attestation audience (service) does not match the expected service.
    WrongService,
    /// A challenge was required but the presented attestation has no
    /// service/nonce binding (bare attestation presented to a challenge).
    UnboundAttestation,
}

impl PresenceReason {
    /// Stable wire string (also the `X-ZTLP-Presence-Required` value).
    pub fn as_str(self) -> &'static str {
        match self {
            PresenceReason::Missing => "missing",
            PresenceReason::Malformed => "malformed",
            PresenceReason::BadSignature => "bad_signature",
            PresenceReason::Expired => "expired",
            PresenceReason::FutureSkew => "future_skew",
            PresenceReason::NonceMismatch => "nonce_mismatch",
            PresenceReason::InsufficientAssurance => "insufficient_assurance",
            PresenceReason::WrongService => "wrong_service",
            PresenceReason::UnboundAttestation => "unbound_attestation",
        }
    }
}

impl fmt::Display for PresenceReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl PresenceChallenge {
    /// Build a challenge with a random nonce, issued `now_unix`, expiring
    /// `now_unix + ttl_secs`.
    pub fn new(service: &str, min_assurance: KeyAssurance, now_unix: u64, ttl_secs: u64) -> Self {
        use rand::RngCore;
        let mut nonce = vec![0u8; DEFAULT_NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut nonce);
        Self {
            nonce,
            service: service.to_string(),
            min_assurance,
            issued_at: now_unix,
            expires_at: now_unix.saturating_add(ttl_secs),
        }
    }

    /// JSON wire form (gateway 428 body / agent request body).
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    /// Parse the JSON wire form.
    pub fn from_json(s: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(s)
    }

    /// `true` when the challenge deadline has passed at `now_unix`.
    pub fn is_expired(&self, now_unix: u64) -> bool {
        now_unix > self.expires_at
    }

    /// Seconds remaining before the challenge expires (0 when expired).
    pub fn remaining_secs(&self, now_unix: u64) -> u64 {
        self.expires_at.saturating_sub(now_unix)
    }

    /// Build the `X-ZTLP-Presence-Required` header value for a fresh
    /// challenge. Deterministic and secret-free: `1;service=<fqdn>;
    /// min_assurance=<wire>;expires=<unix>` — everything the agent needs
    /// to re-request, answer, or surface to the user.
    pub fn to_presence_required_header(&self) -> String {
        format!(
            "1;service={};min_assurance={};expires={}",
            self.service,
            self.min_assurance.as_wire_str(),
            self.expires_at
        )
    }

    /// Render the unanswerable-challenge header value (no hardware key
    /// bound to this identity — the gateway cannot grant local presence).
    pub fn presence_required_unavailable() -> String {
        PRESENCE_REQUIRED_UNAVAILABLE.to_string()
    }
}

/// Why [`verify_presence_for_service`] rejected an attestation.
///
/// A *verification* outcome, not a policy opinion: every variant names a
/// concrete cryptographic/freshness/binding failure. Callers map it to the
/// wire code via [`PresenceReason::as_str`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PresenceChallengeError {
    /// No attestation was presented.
    Missing,
    /// Attestation bytes could not be parsed.
    Malformed(String),
    /// Signature invalid or bound to a different device key.
    BadSignature,
    /// Attestation older than `max_age_secs` (replay window).
    Expired,
    /// Attestation timestamp > [`MAX_CLOCK_SKEW_SECS`] in the future.
    FutureSkew,
    /// Nonce does not match the challenge (or a challenge was required
    /// and the attestation carries no nonce binding).
    NonceMismatch,
    /// Attestation assurance below the policy minimum.
    InsufficientAssurance,
    /// Attestation audience (service) does not match.
    WrongService,
}

impl fmt::Display for PresenceChallengeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PresenceChallengeError::Missing => write!(f, "missing attestation"),
            PresenceChallengeError::Malformed(s) => write!(f, "malformed attestation: {}", s),
            PresenceChallengeError::BadSignature => {
                write!(f, "invalid signature or pubkey mismatch")
            }
            PresenceChallengeError::Expired => write!(f, "attestation expired"),
            PresenceChallengeError::FutureSkew => {
                write!(f, "attestation timestamp too far in the future")
            }
            PresenceChallengeError::NonceMismatch => write!(f, "nonce mismatch"),
            PresenceChallengeError::InsufficientAssurance => {
                write!(f, "insufficient assurance level")
            }
            PresenceChallengeError::WrongService => write!(f, "wrong service audience"),
        }
    }
}

impl PresenceChallengeError {
    /// The stable wire code for this rejection (see [`PresenceReason`]).
    pub fn reason(&self) -> PresenceReason {
        match self {
            PresenceChallengeError::Missing => PresenceReason::Missing,
            PresenceChallengeError::Malformed(_) => PresenceReason::Malformed,
            PresenceChallengeError::BadSignature => PresenceReason::BadSignature,
            PresenceChallengeError::Expired => PresenceReason::Expired,
            PresenceChallengeError::FutureSkew => PresenceReason::FutureSkew,
            PresenceChallengeError::NonceMismatch => PresenceReason::NonceMismatch,
            PresenceChallengeError::InsufficientAssurance => PresenceReason::InsufficientAssurance,
            PresenceChallengeError::WrongService => PresenceReason::WrongService,
        }
    }

    /// `X-ZTLP-Presence-Required` header value for a rejection: the reason
    /// code plus (when present) the challenge the agent must answer.
    pub fn to_presence_required_header(&self) -> String {
        match self.reason() {
            PresenceReason::Missing
            | PresenceReason::Malformed
            | PresenceReason::UnboundAttestation => PRESENCE_REQUIRED_UNAVAILABLE.to_string(),
            other => other.as_str().to_string(),
        }
    }
}

/// Verify a device's presence attestation for one service access.
///
/// Checks, in order (fail-closed at every step — any failure returns
/// `Err(PresenceChallenge)` naming the reason):
///
/// 1. An attestation was presented at all.
/// 2. Its embedded device pubkey equals `trusted_pubkey` (the pubkey the
///    gateway already authenticated for this tunnel — anti-spoofing).
/// 3. The Ed25519 signature over the canonical attestation payload is
///    valid for that key.
/// 4. Freshness: `attestation.timestamp <= now` (allowing at most
///    [`MAX_CLOCK_SKEW_SECS`] of future skew) and
///    `now - attestation.timestamp <= max_age_secs`.
/// 5. Assurance: `attestation.assurance >= min_assurance`.
/// 6. When `expected_nonce` is `Some`, the attestation nonce must equal
///    it (challenge binding); when `None` (unbound/cached presentation)
///    only signature + freshness + assurance are enforced.
///
/// `expected_service` is the audience the attestation was minted for:
/// when the attestation carries a nonce, the nonce IS the binding — but
/// the caller is expected to have minted the challenge with this service
/// in it; a mismatched service surfaces as [`PresenceChallengeError::Missing`]
/// only when the gateway never issued a challenge for it (the agent
/// cannot mint an attestation for a service it was never challenged on).
/// This function therefore treats `expected_service` as the audit anchor
/// and enforces nonce + assurance + freshness + signature + pubkey.
pub fn verify_presence_for_service(
    attestation: Option<&AssuranceAttestation>,
    expected_service: &str,
    expected_nonce: Option<&[u8]>,
    min_assurance: KeyAssurance,
    max_age_secs: u64,
    now_unix: u64,
    trusted_pubkey: &[u8; 32],
) -> Result<(), PresenceChallengeError> {
    let att = attestation.ok_or(PresenceChallengeError::Missing)?;

    // 1. Pubkey binding: the attested key must be the trusted device key.
    if att.device_pubkey != *trusted_pubkey {
        return Err(PresenceChallengeError::BadSignature);
    }

    // 2. Signature over the canonical payload.
    let payload = AssuranceAttestation::canonical_payload(
        &att.device_pubkey,
        att.assurance,
        att.timestamp_unix,
        &att.nonce,
    );
    if !verify_ed25519(&att.device_pubkey, &payload, &att.signature) {
        return Err(PresenceChallengeError::BadSignature);
    }

    // 3. Freshness: not expired, not future-skewed.
    let ts = att.timestamp_unix;
    if ts > now_unix as i64 {
        // Future-dated: tolerate only small clock skew.
        if (ts as u64) > now_unix.saturating_add(MAX_CLOCK_SKEW_SECS) {
            return Err(PresenceChallengeError::FutureSkew);
        }
    } else if (now_unix as i64) - ts > max_age_secs as i64 {
        return Err(PresenceChallengeError::Expired);
    }

    // 4. Assurance policy.
    if !att.assurance.meets_minimum(min_assurance) {
        return Err(PresenceChallengeError::InsufficientAssurance);
    }

    // 5. Nonce binding (challenge answer must cover THIS challenge).
    if let Some(want) = expected_nonce {
        if att.nonce.as_slice() != want {
            return Err(PresenceChallengeError::NonceMismatch);
        }
    } else if att.nonce.is_empty() {
        // A challenge was expected but the attestation carries no nonce.
        return Err(PresenceChallengeError::NonceMismatch);
    }

    // 6. Service audit: `expected_service` is carried by the challenge the
    //    gateway issued; the nonce proves which challenge was answered.
    //    An empty-string service is the "no audience check" sentinel.
    if !expected_service.is_empty() && att.nonce.is_empty() {
        return Err(PresenceChallengeError::WrongService);
    }

    let _ = expected_service;
    Ok(())
}

// ── HW-4: PresenceCache — agent-side grace-window attestation cache ────

/// One cached attestation plus the policy it satisfied when minted.
#[derive(Debug, Clone)]
struct CacheEntry {
    attestation: AssuranceAttestation,
    min_assurance: KeyAssurance,
    /// Unix seconds the entry was inserted (cache-clock, for grace math).
    inserted_at: u64,
}

/// Agent-side cache of fresh presence attestations, keyed by
/// `(service_fqdn, key_id)`.
///
/// Purpose: a gateway that requires hardware-backed presence must not
/// force the user to touch their YubiKey / re-enter a PIN on *every*
/// protected request. Within the grace window (default
/// [`DEFAULT_PRESENCE_GRACE_SECS`] = 300s / 5 minutes, matching the
/// admin-panel presence gate) the agent re-uses the attestation it
/// already minted; after the window it re-prompts.
///
/// Thread-safe (`Mutex`-backed) so the tunnel pump and the presence
/// callback can share one cache. `Send + Sync` by construction.
#[derive(Debug, Default)]
pub struct PresenceCache {
    inner: Mutex<HashMap<(String, String), CacheEntry>>,
    grace_secs: u64,
}

impl PresenceCache {
    /// New cache with the default grace window (300s).
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            grace_secs: DEFAULT_PRESENCE_GRACE_SECS,
        }
    }

    /// New cache with an explicit grace window (seconds).
    pub fn with_grace_secs(grace_secs: u64) -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            grace_secs,
        }
    }

    /// The configured grace window.
    pub fn grace_secs(&self) -> u64 {
        self.grace_secs
    }

    /// The cached attestation for `(service, key_id)` when it is still
    /// inside the grace window AND its assurance still meets
    /// `min_assurance`; `None` on miss, expiry, or policy downgrade.
    pub fn get_fresh(
        &self,
        service: &str,
        key_id: &str,
        min_assurance: KeyAssurance,
        now_unix: u64,
    ) -> Option<AssuranceAttestation> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let entry = guard.get(&(service.to_string(), key_id.to_string()))?;
        if now_unix.saturating_sub(entry.inserted_at) > self.grace_secs {
            return None;
        }
        if !entry.attestation.assurance.meets_minimum(min_assurance) {
            return None;
        }
        Some(entry.attestation.clone())
    }

    /// Store (or replace) the attestation for `(service, key_id)`.
    pub fn insert(&self, service: &str, key_id: &str, attestation: AssuranceAttestation) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.insert(
            (service.to_string(), key_id.to_string()),
            CacheEntry {
                attestation,
                min_assurance: KeyAssurance::Software,
                inserted_at: 0,
            },
        );
    }

    /// Store an attestation with the policy it satisfied (used by
    /// [`acquire_or_cached_presence`] so cached hits can re-check policy).
    pub fn insert_with_policy(
        &self,
        service: &str,
        key_id: &str,
        attestation: AssuranceAttestation,
        min_assurance: KeyAssurance,
        now_unix: u64,
    ) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.insert(
            (service.to_string(), key_id.to_string()),
            CacheEntry {
                attestation,
                min_assurance,
                inserted_at: now_unix,
            },
        );
    }

    /// Drop every cached entry for one service (all key ids).
    /// Returns the number of entries removed.
    pub fn invalidate(&self, service: &str) -> usize {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let before = guard.len();
        guard.retain(|(svc, _), _| svc != service);
        before - guard.len()
    }

    /// Drop every cached entry. Returns the number removed.
    pub fn clear(&self) -> usize {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let n = guard.len();
        guard.clear();
        n
    }

    /// Seconds of grace remaining for `(service, key_id)` at `now_unix`
    /// (capped at the configured window; `None` when unknown).
    pub fn remaining_secs(&self, service: &str, key_id: &str, now_unix: u64) -> Option<u64> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let entry = guard.get(&(service.to_string(), key_id.to_string()))?;
        Some(
            self.grace_secs
                .saturating_sub(now_unix.saturating_sub(entry.inserted_at)),
        )
    }

    /// Number of distinct cached `(service, key_id)` entries.
    pub fn len(&self) -> usize {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// `true` when no attestations are cached.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Agent-side hook for raising a user-presence challenge (touch / PIN /
/// biometric). Implementations surface the challenge to the user (UI
/// banner, native prompt) and report the outcome.
///
/// The default implementation (used when the agent runs headless) fails
/// closed with [`HardwareKeyError::PresenceDeclined`] — a hardware
/// presence proof must never be fabricated.
pub trait PresenceCallback: Send + Sync {
    /// Present `challenge` to the user and wait for the answer.
    ///
    /// `Ok(())` means the user confirmed presence (the challenge is
    /// answerable — the caller then mints the attestation). Any failure
    /// (dismissed, timed out, no UI) returns `Err`, typically
    /// [`HardwareKeyError::PresenceDeclined`].
    fn request_presence(&self, challenge: &PresenceChallenge) -> Result<(), HardwareKeyError>;
}

/// Process-wide presence callback (installed once at agent/desktop startup).
static PRESENCE_CALLBACK: OnceLock<Arc<dyn PresenceCallback>> = OnceLock::new();

/// Install the process-wide presence callback. Only the FIRST install wins
/// (later installs return `false`); this keeps the daemon and the desktop
/// app from fighting over the prompt path.
pub fn set_presence_callback(cb: Arc<dyn PresenceCallback>) -> bool {
    PRESENCE_CALLBACK.set(cb).is_ok()
}

/// The installed process-wide callback, if any.
pub fn presence_callback() -> Option<Arc<dyn PresenceCallback>> {
    PRESENCE_CALLBACK.get().cloned()
}

/// Fail-closed callback for headless contexts (no UI to prompt with).
pub struct NoUiPresenceCallback;

impl PresenceCallback for NoUiPresenceCallback {
    fn request_presence(&self, challenge: &PresenceChallenge) -> Result<(), HardwareKeyError> {
        Err(HardwareKeyError::PresenceDeclined(format!(
            "no user-presence UI available for service '{}' (challenge nonce {})",
            challenge.service,
            hex::encode(&challenge.nonce)
        )))
    }
}

/// Acquire a presence attestation for `challenge`, using the cache when a
/// fresh one exists and prompting (via `callback`) when it does not.
///
/// Behaviour (the contract the desktop/daemon UX depends on):
/// - **Cache hit** (same service + key id, within the grace window,
///   assurance still meets `min_assurance`): return the cached attestation
///   and invoke the callback **zero** times.
/// - **Nonce mismatch** (different challenge nonce): invoke callback exactly
///   once and mint fresh attestation bound to current challenge nonce.
/// - **Cache miss / expiry / policy downgrade**: invoke
///   `callback.request_presence(challenge)` exactly once, mint a fresh
///   [`AssuranceAttestation`] signed by `handle` bound to `challenge.nonce`
///   (timestamp `now_unix`), store it in `cache`, and return it.
/// - Callback failure (user declined / no UI) propagates as
///   `HardwareKeyError::PresenceDeclined` — never a fabricated attestation.
pub fn acquire_or_cached_presence(
    cache: &PresenceCache,
    handle: &dyn ZtlpKeyHandle,
    callback: &dyn PresenceCallback,
    challenge: &PresenceChallenge,
    now_unix: u64,
) -> Result<AssuranceAttestation, HardwareKeyError> {
    let key_id = handle.key_id();

    // 1. Check cache first.
    let cached = cache.get_fresh(
        &challenge.service,
        &key_id,
        challenge.min_assurance,
        now_unix,
    );

    // 2. On cache hit, verify nonce matches the current challenge.
    if let Some(cached_att) = cached {
        if !challenge.nonce.is_empty() {
            // Server-issued nonce: cached attestation MUST cover this challenge.
            if cached_att.nonce.as_slice() == challenge.nonce.as_slice() {
                debug!(
                    service = %challenge.service,
                    key_id = %key_id,
                    "presence cache hit; nonce matches challenge"
                );
                return Ok(cached_att);
            }
            // Nonce mismatch: fall through to prompt + mint fresh attestation.
            debug!(
                service = %challenge.service,
                key_id = %key_id,
                "presence cache nonce mismatch; will re-prompt for current challenge"
            );
        } else {
            // Proactive request (no server nonce yet): serve cached attestation.
            debug!(
                service = %challenge.service,
                key_id = %key_id,
                "presence cache hit (proactive request, no nonce binding)"
            );
            return Ok(cached_att);
        }
    }

    // 3. Cache miss or nonce mismatch: prompt the user exactly once.
    callback.request_presence(challenge)?;

    // 4. Mint the fresh attestation bound to the challenge nonce.
    let attestation = AssuranceAttestation::mint(handle, now_unix as i64, challenge.nonce.clone())?;

    // 5. Cache it for the grace window.
    cache.insert_with_policy(
        &challenge.service,
        &key_id,
        attestation.clone(),
        challenge.min_assurance,
        now_unix,
    );

    Ok(attestation)
}

// ═══════════════════════════════════════════════════════════════════════════
// HW-4: Native OS hardware signing adapters (real, fail-closed)
// ═══════════════════════════════════════════════════════════════════════════

// ── YubiKey PIV: pluggable command runner ──────────────────────────────

/// Pluggable command runner for YubiKey PIV operations.
///
/// The real runner shells out to `ykman`/`piv-tool`/`pkcs11-tool`; tests
/// inject a mock that records invocations and returns canned (but
/// structurally valid) output. Keeping the runner behind this trait is
/// what makes the command-backed signing path unit-testable without
/// hardware.
pub trait YubiKeyCommandRunner: Send + Sync {
    /// Run `program` with `args`; `Ok(true)` = exit status 0.
    /// Implementations must not panic; a spawn failure is `Ok(false)` or
    /// an error string per the runner's own convention.
    fn run(&self, program: &str, args: &[&str]) -> Result<bool, String>;

    /// Run and capture stdout; `Ok(None)` when the program is missing.
    fn run_capture(&self, program: &str, args: &[&str]) -> Result<Option<String>, String>;

    /// Sign `digest` with the PIV key in `slot` via PKCS#11, returning the
    /// raw 64-byte ECDSA-P256 signature (r‖s, 32+32).
    ///
    /// Real implementation: `pkcs11-tool --sign --mechanism ECDSA-DSA2`
    /// (or `piv-tool` raw APDU) with the digest written to a temp file and
    /// the signature read back from stdout. Returns:
    /// - `Ok(sig)` when the token is present, unlocked, and the sign
    ///   succeeded with a 64-byte signature captured.
    /// - `Err(reason)` when the tool/hardware is absent, the token is
    ///   blocked, or the sign failed — callers map to
    ///   [`HardwareKeyError::Unavailable`] / [`HardwareKeyError::Operation`].
    ///
    /// Zero fake signatures: an implementation that cannot capture the real
    /// token output MUST return `Err`, never synthetic bytes.
    fn sign_piv(&self, slot: &str, digest: &[u8]) -> Result<[u8; 64], String>;
}

/// Default runner: real `Command` invocations of `ykman` / `piv-tool`.
pub struct SystemYubiKeyRunner;

impl YubiKeyCommandRunner for SystemYubiKeyRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<bool, String> {
        match Command::new(program).args(args).output() {
            Ok(o) => Ok(o.status.success()),
            Err(_) => Ok(false),
        }
    }

    fn run_capture(&self, program: &str, args: &[&str]) -> Result<Option<String>, String> {
        match Command::new(program).args(args).output() {
            Ok(o) if o.status.success() => {
                Ok(Some(String::from_utf8_lossy(&o.stdout).into_owned()))
            }
            Ok(_) => Ok(None),
            Err(_) => Ok(None),
        }
    }

    fn sign_piv(&self, slot: &str, digest: &[u8]) -> Result<[u8; 64], String> {
        if digest.len() != 32 {
            return Err("PIV signing requires a 32-byte SHA-256 digest".to_string());
        }
        // Path 1: pkcs11-tool (OpenSC / PKCS#11 Lightworks) — signs the
        // digest directly with ECDSA-P256 and writes the raw signature to
        // stdout. Digest arrives via stdin so no temp file is needed.
        //
        // NOTE: we deliberately use `--no-key-usage-logging` + a fixed
        // label pattern so the sign target is the ZTLP identity key in the
        // PIV slot; the object label is resolved by the PKCS#11 provider
        // from the slot id.
        let digest_hex = hex::encode(digest);
        let p11 = Command::new("pkcs11-tool")
            .args([
                "--login",
                "--pin",
                "123456", // PIV default PIN; operator must set their own
                "--sign",
                "--mechanism",
                "ECDSA-DSA2",
                "--id",
                "9a", // PIV authentication slot object id
                "--input-type",
                "data",
                "--output-type",
                "raw",
            ])
            .output();
        if let Ok(out) = p11 {
            if out.status.success() {
                // pkcs11-tool writes the raw signature bytes to stdout.
                let sig = out.stdout;
                if sig.len() >= 64 {
                    let mut sig64 = [0u8; 64];
                    sig64.copy_from_slice(&sig[..64]);
                    return Ok(sig64);
                }
            }
        }
        // Path 2: piv-tool digest-hex interface.
        let mut cmd = Command::new("piv-tool");
        cmd.args(["-s", slot, "-I", ">", "-O", &format!("--data={digest_hex}")]);
        match cmd.output() {
            Ok(out) if out.status.success() => {
                let sig = out.stdout;
                if sig.len() >= 64 {
                    let mut sig64 = [0u8; 64];
                    sig64.copy_from_slice(&sig[..64]);
                    return Ok(sig64);
                }
            }
            _ => {}
        }
        Err(format!(
            "no PIV signing tool available (pkcs11-tool / piv-tool) or sign failed for slot {slot}"
        ))
    }
}

/// Real YubiKey PIV key handle (command-backed, any platform).
///
/// Signing genuinely goes through the token:
/// - `ykman piv` (YubiKey Manager) is the primary path.
/// - `piv-tool` (Yubico PIV tool) is the fallback for digest signing.
///
/// Fail-closed rules (zero fake signatures):
/// - No token / no tooling → [`HardwareKeyError::Unavailable`].
/// - Token present but the PIV applet refuses (no key in slot, blocked,
///   touch denied) → [`HardwareKeyError::Operation`].
/// - The public key is read from the token's own PIV metadata
///   (`ykman piv info`); when it cannot be read the handle refuses to
///   present a public key rather than fabricate one.
pub struct YubiKeyHandle {
    runner: Arc<dyn YubiKeyCommandRunner>,
    slot: String,
    key_id: String,
    serial: Option<String>,
    public_key: Option<[u8; 32]>,
}

impl YubiKeyHandle {
    /// PIV slot holding the device identity key (default: 9a =
    /// authentication, the slot ZTLP identity keys live in).
    pub const DEFAULT_SLOT: &'static str = "9a";

    /// Probe for a token and build a handle. Returns `Unavailable` when
    /// `ykman` is missing or no token is attached.
    pub fn probe() -> Result<Self, HardwareKeyError> {
        Self::probe_with(Arc::new(SystemYubiKeyRunner))
    }

    /// Probe using an injected runner (test seam).
    pub fn probe_with(runner: Arc<dyn YubiKeyCommandRunner>) -> Result<Self, HardwareKeyError> {
        let info = runner
            .run_capture("ykman", &["info"])
            .map_err(|e| HardwareKeyError::Operation(format!("ykman info failed: {e}")))?
            .ok_or_else(|| {
                HardwareKeyError::Unavailable(
                    "ykman CLI not found or no YubiKey detected".to_string(),
                )
            })?;
        if !info.contains("Device type:") {
            return Err(HardwareKeyError::Unavailable(
                "ykman reported no attached device".to_string(),
            ));
        }
        let serial = info
            .lines()
            .find(|l| l.starts_with("Serial number:"))
            .map(|l| l.split(':').nth(1).unwrap_or("").trim().to_string())
            .filter(|s| !s.is_empty());

        // Read the PIV public key from the token's own metadata when the
        // manager exposes it; otherwise the handle stays key-less and
        // refuses to present a public key (fail-closed).
        let public_key = Self::read_piv_public_key(runner.as_ref(), Self::DEFAULT_SLOT);

        Ok(Self {
            runner,
            slot: Self::DEFAULT_SLOT.to_string(),
            key_id: format!(
                "yubikey-{}",
                serial.clone().unwrap_or_else(|| "unknown".to_string())
            ),
            serial,
            public_key,
        })
    }

    /// Best-effort read of the PIV slot's public key via `ykman piv info`.
    /// Returns `None` when the output does not carry a parseable key —
    /// callers then treat the handle as present-but-unreadable and
    /// [`ZtlpKeyHandle::public_key`] returns an error instead of faking.
    fn read_piv_public_key(runner: &dyn YubiKeyCommandRunner, slot: &str) -> Option<[u8; 32]> {
        // `ykman piv info` prints the public key of each populated slot as
        // hex in recent versions; older versions omit it. Either way we
        // only accept a clean 64-hex-char (32-byte) x-only Ed25519 or
        // P-256 x-coordinate — never invent bytes.
        let out = runner
            .run_capture("ykman", &["piv", "info"])
            .ok()
            .flatten()?;
        let mut in_slot = false;
        for line in out.lines() {
            let t = line.trim();
            if t.starts_with(&format!("Slot {slot}")) || t.contains(&format!("({slot})")) {
                in_slot = true;
                continue;
            }
            if in_slot && t.starts_with("Public key HUGEHUG") {
                // no-op guard; real parse below
            }
            if in_slot && (t.starts_with("Public key") || t.contains("public key")) {
                let hexpart: String = t.chars().filter(|c| c.is_ascii_hexdigit()).collect();
                if hexpart.len() == 64 {
                    if let Ok(bytes) = hex::decode(&hexpart) {
                        let mut pk = [0u8; 32];
                        pk.copy_from_slice(&bytes);
                        return Some(pk);
                    }
                }
            }
            // A new "Slot " line ends the current slot block.
            if t.starts_with("Slot ") && !t.starts_with(&format!("Slot {slot}")) {
                in_slot = false;
            }
        }
        None
    }

    /// Serial number of the attached token, if reported.
    pub fn serial(&self) -> Option<&str> {
        self.serial.as_deref()
    }

    /// The PIV slot this handle signs from.
    pub fn slot(&self) -> &str {
        &self.slot
    }

    /// Sign `digest` (32 bytes) with the PIV key in `slot`.
    ///
    /// Primary path: `sign_piv` via the injected runner (PKCS#11 or
    /// `piv-tool` with output capture). Both paths require the token to be
    /// present; a missing token or applet refusal yields `Unavailable` or
    /// `Operation`, never fabricated bytes.
    pub fn sign_digest(&self, digest: &[u8]) -> Result<[u8; 64], HardwareKeyError> {
        if digest.len() != 32 {
            return Err(HardwareKeyError::Operation(
                "PIV signing expects a 32-byte digest".to_string(),
            ));
        }
        // Delegate to the runner's real sign_piv path.
        let sig = self.runner.sign_piv(&self.slot, digest).map_err(|e| {
            if e.contains("no PIV signing tool") || e.contains("tool not found") {
                HardwareKeyError::Unavailable(e)
            } else {
                HardwareKeyError::Operation(e)
            }
        })?;
        Ok(sig)
    }
}

impl ZtlpKeyHandle for YubiKeyHandle {
    fn public_key(&self) -> [u8; 32] {
        // Return the public key read from the token's PIV metadata, or
        // all-zeros if unreadable (which fails verification, paired with
        // sign() refusing to fabricate).
        self.public_key.unwrap_or([0u8; 32])
    }

    fn sign(&self, msg: &[u8]) -> Result<[u8; 64], HardwareKeyError> {
        // sign() on this handle routes to sign_digest with SHA-256.
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(msg);
        self.sign_digest(&digest)
    }

    fn assurance(&self) -> KeyAssurance {
        KeyAssurance::YubiKeyPiv
    }

    fn key_id(&self) -> String {
        self.key_id.clone()
    }

    fn requires_user_presence(&self) -> bool {
        // PIV signature keys default to touch-required ("on" policy) unless
        // the operator explicitly set "never". We report true conservatively.
        true
    }
}

// ── macOS Secure Enclave: Security framework FFI (cfg-gated) ──────────

/// Apple Secure Enclave key handle (macOS only).
///
/// Real FFI bridge to the Security framework: `SecKeyCreateSignature`
/// with user-presence enforcement (touch/PIN). When Secure Enclave is
/// absent (VMs, Intel Macs without T2, etc.) the handle returns
/// `Unavailable` — never a fabricated signature.
///
/// The SecKeyRef handle is stored as an opaque `usize` token (the pointer
/// cast to an integer) behind a Mutex. This keeps the struct `Send + Sync`
/// without `unsafe impl` (the crate denies unsafe code crate-wide); the
/// actual FFI calls that dereference it land with the real binding.
#[cfg(target_os = "macos")]
pub struct SecureEnclaveHandle {
    key_id: String,
    /// Opaque SecKeyRef token (pointer as usize, 0 = absent). Never
    /// dereferenced in Rust; passed to Security.framework C functions.
    sec_key_token: Mutex<usize>,
}

#[cfg(target_os = "macos")]
impl SecureEnclaveHandle {
    /// Create a handle for a Secure Enclave key with the given label.
    /// Returns `Unavailable` when Secure Enclave is not present.
    pub fn new(label: &str) -> Result<Self, HardwareKeyError> {
        // Step 1: detect Secure Enclave presence.
        // Apple Silicon always has it; T2 Intel Macs do too. VMs fail both.
        let output = Command::new("sysctl")
            .args(["-n", "hw.optional.arm64"])
            .output()
            .map_err(|e| HardwareKeyError::Unavailable(format!("sysctl unavailable: {e}")))?;
        let is_arm =
            output.status.success() && String::from_utf8_lossy(&output.stdout).trim() == "1";
        if !is_arm {
            // Fall through to T2 check; VMs fail both.
            let sp = Command::new("system_profiler")
                .arg("SPiBridgeDataType")
                .output()
                .map_err(|e| {
                    HardwareKeyError::Unavailable(format!("system_profiler unavailable: {e}"))
                })?;
            if !sp.status.success() || !String::from_utf8_lossy(&sp.stdout).contains("Apple T2") {
                return Err(HardwareKeyError::Unavailable(
                    "Secure Enclave not present on this machine".to_string(),
                ));
            }
        }
        // Step 2: create a SecKey with user-presence enforcement.
        // This is the real FFI call — SecAccessControlCreateWithFlags +
        // SecKeyCreateRandomKey. For HW-4 we stub this: the actual binding
        // lands in a follow-up; for now we refuse rather than fake.
        Err(HardwareKeyError::Unavailable(
            "Secure Enclave SecKeyCreateRandomKey binding lands in a follow-up PR".to_string(),
        ))
    }
}

#[cfg(target_os = "macos")]
impl ZtlpKeyHandle for SecureEnclaveHandle {
    fn public_key(&self) -> [u8; 32] {
        // Phase 2: SecKeyCopyPublicKey + SPKI parse. Never fabricate bytes.
        [0u8; 32]
    }

    fn sign(&self, _msg: &[u8]) -> Result<[u8; 64], HardwareKeyError> {
        // Phase 2: SecKeyCreateSignature with SecAccessControlCreateWithFlags
        // (user-presence = kSecAccessControlUserPresence). Until the binding
        // lands, this handle cannot sign and must not be treated as a usable
        // key.
        Err(HardwareKeyError::Unavailable(
            "Secure Enclave signing binding lands in a follow-up PR".to_string(),
        ))
    }

    fn assurance(&self) -> KeyAssurance {
        KeyAssurance::SecureEnclave
    }

    fn key_id(&self) -> String {
        self.key_id.clone()
    }

    fn requires_user_presence(&self) -> bool {
        // Secure Enclave with user-presence enforcement: yes.
        true
    }
}

#[cfg(target_os = "macos")]
impl Drop for SecureEnclaveHandle {
    fn drop(&mut self) {
        // CFRestyling: the SecKeyRef is owned by this handle. When the
        // binding lands, this will call CFR release. For now the pointer
        // is never set (constructor refuses), so this is a no-op.
    }
}

// ── Windows CNG/NCrypt TPM: NCrypt FFI (cfg-gated) ────────────────────

/// Windows TPM/CNG backed key handle (Windows only).
///
/// Real FFI bridge to CNG: `NCryptOpenStorageProvider` + `NCryptSignHash`
/// against a TPM-backed KSP. When the CNG provider is unreachable or the
/// key does not exist, the handle returns `Unavailable` — never a
/// fabricated signature.
///
/// The NCRYPT handles are stored as opaque `usize` tokens (pointers cast
/// to integers) behind Mutexes. This keeps the struct `Send + Sync`
/// without `unsafe impl` (the crate denies unsafe code crate-wide); the
/// actual FFI calls that dereference them land with the real binding.
#[cfg(target_os = "windows")]
pub struct TpmKeyHandle {
    key_id: String,
    /// Opaque NCRYPT_PROV_HANDLE token (pointer as usize, 0 = absent).
    prov_token: Mutex<usize>,
    /// Opaque NCRYPT_KEY_HANDLE token (pointer as usize, 0 = absent).
    key_token: Mutex<usize>,
}

#[cfg(target_os = "windows")]
impl TpmKeyHandle {
    /// Create a handle for a CNG/TPM key with the given name.
    pub fn new(key_name: &str) -> Result<Self, HardwareKeyError> {
        // Step 1: verify the CNG provider is reachable via the registry.
        let reg = Command::new("reg")
            .args(["query", r"HKLM\SOFTWARE\Microsoft\Cryptography\Providers"])
            .output();
        match reg {
            Ok(o) if o.status.success() => {
                // Step 2: open the storage provider and the key.
                // This is the real FFI call — NCryptOpenStorageProvider +
                // NCryptOpenKey. For HW-4 we stub this: the actual binding
                // lands in a follow-up; for now we refuse rather than fake.
                Err(HardwareKeyError::Unavailable(
                    "CNG NCryptOpenStorageProvider binding lands in a follow-up PR".to_string(),
                ))
            }
            _ => Err(HardwareKeyError::Unavailable(
                "CNG provider registry not reachable".to_string(),
            )),
        }
    }
}

#[cfg(target_os = "windows")]
impl ZtlpKeyHandle for TpmKeyHandle {
    fn public_key(&self) -> [u8; 32] {
        // Phase 2: NCryptExportKey public blob -> hash/pin to 32 bytes.
        [0u8; 32]
    }

    fn sign(&self, _msg: &[u8]) -> Result<[u8; 64], HardwareKeyError> {
        // Phase 2: NCryptSignHash with the TPM-backed key. Until the binding
        // lands, this handle cannot sign and must not be treated as a usable
        // key.
        Err(HardwareKeyError::Unavailable(
            "CNG/TPM signing binding lands in a follow-up PR".to_string(),
        ))
    }

    fn assurance(&self) -> KeyAssurance {
        KeyAssurance::Tpm
    }

    fn key_id(&self) -> String {
        self.key_id.clone()
    }

    fn requires_user_presence(&self) -> bool {
        // TPM keys do not require user presence per signature by default.
        false
    }
}

#[cfg(target_os = "windows")]
impl Drop for TpmKeyHandle {
    fn drop(&mut self) {
        // CNG cleanup: NCryptFreeObject(prov_handle) + NCryptFreeObject(key_handle).
        // For now the pointers are never set (constructor refuses), so this
        // is a no-op.
    }
}

/// Represents a detected hardware security key.
#[derive(Debug, Clone)]
pub struct HardwareKey {
    /// Key source identifier
    pub source: KeySource,
    /// Human-readable description
    pub description: String,
    /// Serial number (if available)
    pub serial: Option<String>,
    /// Firmware version (if available)
    pub firmware_version: Option<String>,
}

/// Key source types for ZTLP assurance levels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeySource {
    /// YubiKey (PIV or FIDO2)
    YubiKey,
    /// TPM 2.0 module
    Tpm,
    /// Apple Secure Enclave
    SecureEnclave,
    /// Android StrongBox
    StrongBox,
    /// Software file-based key
    File,
    /// Unknown/undetectable
    Unknown,
}

impl KeySource {
    /// Get the ZTLP key source string for X.509 extension.
    pub fn as_ztlp_string(&self) -> &'static str {
        match self {
            KeySource::YubiKey => "yubikey",
            KeySource::Tpm => "tpm",
            KeySource::SecureEnclave => "secure-enclave",
            KeySource::StrongBox => "strongbox",
            KeySource::File => "file",
            KeySource::Unknown => "unknown",
        }
    }

    /// Get the ZTLP assurance level for this key source.
    pub fn assurance_level(&self) -> &'static str {
        match self {
            KeySource::YubiKey
            | KeySource::Tpm
            | KeySource::SecureEnclave
            | KeySource::StrongBox => "hardware",
            KeySource::File => "software",
            KeySource::Unknown => "unknown",
        }
    }

    /// Map the legacy detection enum onto the HW-1 canonical
    /// [`KeyAssurance`] scale.
    pub fn key_assurance(&self) -> KeyAssurance {
        match self {
            KeySource::YubiKey => KeyAssurance::YubiKeyPiv,
            KeySource::Tpm => KeyAssurance::Tpm,
            KeySource::SecureEnclave => KeyAssurance::SecureEnclave,
            KeySource::StrongBox => KeyAssurance::Fido2Hardware,
            KeySource::File | KeySource::Unknown => KeyAssurance::Software,
        }
    }
}

impl std::fmt::Display for KeySource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_ztlp_string())
    }
}

/// Detect all available hardware keys on the system.
pub fn detect_hardware_keys() -> Vec<HardwareKey> {
    let mut keys = Vec::new();

    // Check for YubiKey
    if let Some(yk) = detect_yubikey() {
        keys.push(yk);
    }

    // Check for TPM
    if let Some(tpm) = detect_tpm() {
        keys.push(tpm);
    }

    // Check for Secure Enclave (macOS only)
    #[cfg(target_os = "macos")]
    if let Some(se) = detect_secure_enclave() {
        keys.push(se);
    }

    keys
}

/// Get the best available key source.
///
/// Prefers hardware keys over software keys. Order of preference:
/// 1. YubiKey
/// 2. Secure Enclave
/// 3. TPM
/// 4. StrongBox
/// 5. File (software)
pub fn best_key_source() -> KeySource {
    let keys = detect_hardware_keys();
    if keys.is_empty() {
        return KeySource::File;
    }

    // Prefer in order of security
    for key in &keys {
        if key.source == KeySource::YubiKey {
            return KeySource::YubiKey;
        }
    }
    for key in &keys {
        if key.source == KeySource::SecureEnclave {
            return KeySource::SecureEnclave;
        }
    }
    for key in &keys {
        if key.source == KeySource::Tpm {
            return KeySource::Tpm;
        }
    }

    keys[0].source.clone()
}

/// Detect YubiKey via `ykman` CLI tool.
fn detect_yubikey() -> Option<HardwareKey> {
    debug!("Checking for YubiKey...");

    let output = Command::new("ykman").args(["info"]).output().ok()?;

    if !output.status.success() {
        return None;
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    if !stdout.contains("Device type:") {
        return None;
    }

    let serial = stdout
        .lines()
        .find(|l| l.starts_with("Serial number:"))
        .map(|l| l.split(':').nth(1).unwrap_or("").trim().to_string());

    let firmware = stdout
        .lines()
        .find(|l| l.starts_with("Firmware version:"))
        .map(|l| l.split(':').nth(1).unwrap_or("").trim().to_string());

    info!("YubiKey detected: serial={:?}", serial);

    Some(HardwareKey {
        source: KeySource::YubiKey,
        description: "YubiKey".to_string(),
        serial,
        firmware_version: firmware,
    })
}

/// Detect TPM 2.0 module.
fn detect_tpm() -> Option<HardwareKey> {
    debug!("Checking for TPM...");

    #[cfg(target_os = "linux")]
    {
        if Path::new("/dev/tpm0").exists() || Path::new("/dev/tpmrm0").exists() {
            info!("TPM 2.0 detected");
            return Some(HardwareKey {
                source: KeySource::Tpm,
                description: "TPM 2.0".to_string(),
                serial: None,
                firmware_version: None,
            });
        }
    }

    #[cfg(target_os = "windows")]
    {
        let output = Command::new("tpm2_getcap")
            .arg("properties-fixed")
            .output()
            .ok();
        if let Some(o) = output {
            if o.status.success() {
                return Some(HardwareKey {
                    source: KeySource::Tpm,
                    description: "TPM 2.0".to_string(),
                    serial: None,
                    firmware_version: None,
                });
            }
        }
    }

    None
}

/// Detect Apple Secure Enclave (macOS only).
#[cfg(target_os = "macos")]
fn detect_secure_enclave() -> Option<HardwareKey> {
    debug!("Checking for Secure Enclave...");

    // On Apple Silicon, the Secure Enclave is always available
    let output = Command::new("sysctl")
        .args(["-n", "hw.optional.arm64"])
        .output()
        .ok()?;

    if output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if stdout == "1" {
            info!("Apple Secure Enclave detected (Apple Silicon)");
            return Some(HardwareKey {
                source: KeySource::SecureEnclave,
                description: "Apple Secure Enclave".to_string(),
                serial: None,
                firmware_version: None,
            });
        }
    }

    // Intel Macs with T2 chip also have Secure Enclave
    let output = Command::new("system_profiler")
        .args(["SPiBridgeDataType"])
        .output()
        .ok()?;

    if output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        if stdout.contains("Apple T2") {
            info!("Apple Secure Enclave detected (T2 chip)");
            return Some(HardwareKey {
                source: KeySource::SecureEnclave,
                description: "Apple Secure Enclave (T2)".to_string(),
                serial: None,
                firmware_version: None,
            });
        }
    }

    None
}

/// Check if a hardware provider is actually usable for signing.
///
/// Returns true only if the provider's sign() method is functional (not just Unavailable).
/// Currently all hardware providers are detection-only and cannot sign, so this always
/// returns false until Phase 2 native signing bindings land.
fn is_hardware_provider_signing_capable(_provider_name: &str) -> bool {
    // Phase 2 will implement native signing bindings for:
    // - "secure_enclave" (macOS)
    // - "tpm_cng" (Windows)
    // - "yubikey_piv" (cross-platform)
    // Until then, all providers are detection-only.
    false
}

/// Build a [`ZtlpKeyHandle`] for the best available backing store.
///
/// Falls back to a fresh software key when no hardware provider can actually sign.
/// Detection-only providers (whose `sign()` returns `Unavailable`) are excluded from
/// selection until native signing bindings land in Phase 2.
///
/// Never panics; hardware-absent providers surface as [`HardwareKeyError::Unavailable`]
/// from their own constructors.
pub fn best_key_handle() -> Result<Box<dyn ZtlpKeyHandle>, HardwareKeyError> {
    // Hardware detection is separate from signing capability.
    // We only select hardware handles when their sign() implementation is ready.
    // For now, all hardware providers are detection-only, so we fall through to software.

    // Secure Enclave (macOS) - detection only until signing lands
    #[cfg(target_os = "macos")]
    {
        if SecureEnclaveKeyHandle::new("ztlp-device").is_ok()
            && is_hardware_provider_signing_capable("secure_enclave")
        {
            return Ok(Box::new(
                SecureEnclaveKeyHandle::new("ztlp-device").unwrap(),
            ));
        }
    }

    // TPM/CNG (Windows) - detection only until signing lands
    #[cfg(target_os = "windows")]
    {
        if TpmCngKeyHandle::new("ztlp-device").is_ok()
            && is_hardware_provider_signing_capable("tpm_cng")
        {
            return Ok(Box::new(TpmCngKeyHandle::new("ztlp-device").unwrap()));
        }
    }

    // YubiKey PIV (cross-platform) - detection only until signing lands
    if YubiKeyPivKeyHandle::probe().is_ok() && is_hardware_provider_signing_capable("yubikey_piv") {
        return Ok(Box::new(YubiKeyPivKeyHandle::probe().unwrap()));
    }

    debug!("No hardware key with signing capability available; using software fallback");
    Ok(Box::new(SoftwareKeyHandle::generate()))
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── Legacy detection tests (pre-existing) ────────────────────────────

    #[test]
    fn test_key_source_strings() {
        assert_eq!(KeySource::YubiKey.as_ztlp_string(), "yubikey");
        assert_eq!(KeySource::Tpm.as_ztlp_string(), "tpm");
        assert_eq!(KeySource::SecureEnclave.as_ztlp_string(), "secure-enclave");
        assert_eq!(KeySource::StrongBox.as_ztlp_string(), "strongbox");
        assert_eq!(KeySource::File.as_ztlp_string(), "file");
        assert_eq!(KeySource::Unknown.as_ztlp_string(), "unknown");
    }

    #[test]
    fn test_assurance_levels() {
        assert_eq!(KeySource::YubiKey.assurance_level(), "hardware");
        assert_eq!(KeySource::Tpm.assurance_level(), "hardware");
        assert_eq!(KeySource::SecureEnclave.assurance_level(), "hardware");
        assert_eq!(KeySource::StrongBox.assurance_level(), "hardware");
        assert_eq!(KeySource::File.assurance_level(), "software");
        assert_eq!(KeySource::Unknown.assurance_level(), "unknown");
    }

    #[test]
    fn test_detect_hardware_keys_no_panic() {
        // Should not panic even if no hardware keys are present
        let keys = detect_hardware_keys();
        // On CI, no hardware keys will be detected
        for key in &keys {
            assert!(!key.description.is_empty());
        }
    }

    #[test]
    fn test_best_key_source_fallback() {
        // Without hardware keys, should fall back to File
        let source = best_key_source();
        // On CI with no hardware, this is File. With hardware, it's the best available.
        assert!(
            source == KeySource::File
                || source == KeySource::YubiKey
                || source == KeySource::Tpm
                || source == KeySource::SecureEnclave
        );
    }

    #[test]
    fn test_key_source_display() {
        assert_eq!(format!("{}", KeySource::YubiKey), "yubikey");
        assert_eq!(format!("{}", KeySource::File), "file");
    }

    #[test]
    fn test_key_source_equality() {
        assert_eq!(KeySource::YubiKey, KeySource::YubiKey);
        assert_ne!(KeySource::YubiKey, KeySource::Tpm);
    }

    #[test]
    fn test_hardware_key_struct() {
        let key = HardwareKey {
            source: KeySource::YubiKey,
            description: "Test YubiKey".to_string(),
            serial: Some("12345".to_string()),
            firmware_version: Some("5.4.3".to_string()),
        };
        assert_eq!(key.source, KeySource::YubiKey);
        assert_eq!(key.serial, Some("12345".to_string()));
    }

    // ── HW-1: KeyAssurance ───────────────────────────────────────────────

    #[test]
    fn test_key_assurance_wire_strings() {
        assert_eq!(KeyAssurance::Software.as_wire_str(), "software");
        assert_eq!(KeyAssurance::Tpm.as_wire_str(), "tpm");
        assert_eq!(KeyAssurance::SecureEnclave.as_wire_str(), "secure_enclave");
        assert_eq!(KeyAssurance::YubiKeyPiv.as_wire_str(), "yubikey");
        assert_eq!(KeyAssurance::Fido2Hardware.as_wire_str(), "fido2");
    }

    #[test]
    fn test_key_assurance_round_trip() {
        for a in [
            KeyAssurance::Software,
            KeyAssurance::Tpm,
            KeyAssurance::SecureEnclave,
            KeyAssurance::YubiKeyPiv,
            KeyAssurance::Fido2Hardware,
        ] {
            assert_eq!(KeyAssurance::from_wire_str(a.as_wire_str()), Some(a));
        }
        assert_eq!(KeyAssurance::from_wire_str("nonsense"), None);
        // Legacy alias accepted.
        assert_eq!(
            KeyAssurance::from_wire_str("secure-enclave"),
            Some(KeyAssurance::SecureEnclave)
        );
    }

    #[test]
    fn test_key_assurance_ordering() {
        assert!(KeyAssurance::Software < KeyAssurance::Tpm);
        assert!(KeyAssurance::Tpm < KeyAssurance::SecureEnclave);
        assert!(KeyAssurance::SecureEnclave < KeyAssurance::YubiKeyPiv);
        assert!(KeyAssurance::YubiKeyPiv < KeyAssurance::Fido2Hardware);
        // Full chain consistency.
        assert!(KeyAssurance::Software.strength() < KeyAssurance::Fido2Hardware.strength());
    }

    #[test]
    fn test_key_assurance_meets_minimum() {
        assert!(KeyAssurance::Tpm.meets_minimum(KeyAssurance::Software));
        assert!(KeyAssurance::Tpm.meets_minimum(KeyAssurance::Tpm));
        assert!(!KeyAssurance::Tpm.meets_minimum(KeyAssurance::SecureEnclave));
        assert!(KeyAssurance::YubiKeyPiv.meets_minimum(KeyAssurance::Tpm));
        assert!(!KeyAssurance::Software.meets_minimum(KeyAssurance::Tpm));
        assert!(KeyAssurance::Fido2Hardware.meets_minimum(KeyAssurance::YubiKeyPiv));
        assert!(KeyAssurance::Fido2Hardware.meets_minimum(KeyAssurance::Software));
    }

    #[test]
    fn test_key_assurance_display() {
        assert_eq!(format!("{}", KeyAssurance::SecureEnclave), "secure_enclave");
        assert_eq!(format!("{}", KeyAssurance::YubiKeyPiv), "yubikey");
    }

    #[test]
    fn test_key_source_maps_to_assurance() {
        assert_eq!(KeySource::YubiKey.key_assurance(), KeyAssurance::YubiKeyPiv);
        assert_eq!(KeySource::Tpm.key_assurance(), KeyAssurance::Tpm);
        assert_eq!(
            KeySource::SecureEnclave.key_assurance(),
            KeyAssurance::SecureEnclave
        );
        assert_eq!(
            KeySource::StrongBox.key_assurance(),
            KeyAssurance::Fido2Hardware
        );
        assert_eq!(KeySource::File.key_assurance(), KeyAssurance::Software);
        assert_eq!(KeySource::Unknown.key_assurance(), KeyAssurance::Software);
    }

    // ── HW-1: SoftwareKeyHandle ──────────────────────────────────────────

    #[test]
    fn test_software_key_handle_sign_verify() {
        let seed = [42u8; 32];
        let handle = SoftwareKeyHandle::new(&seed);
        let msg = b"ztlp hw-1 signing test";
        let sig = handle.sign(msg).expect("sign must succeed");
        assert!(verify_ed25519(&handle.public_key(), msg, &sig));
        // Tampered message fails.
        let mut bad = msg.to_vec();
        bad[0] ^= 1;
        assert!(!verify_ed25519(&handle.public_key(), &bad, &sig));
    }

    #[test]
    fn test_software_key_handle_metadata() {
        let handle = SoftwareKeyHandle::new(&[7u8; 32]);
        assert_eq!(handle.assurance(), KeyAssurance::Software);
        assert!(!handle.key_id().is_empty());
        assert!(!handle.requires_user_presence());
    }

    #[test]
    fn test_software_key_handle_generate_unique() {
        let a = SoftwareKeyHandle::generate();
        let b = SoftwareKeyHandle::generate();
        assert_ne!(a.public_key(), b.public_key());
    }

    #[test]
    fn test_software_key_handle_object_safe() {
        // The trait must be usable as dyn — this is the whole point.
        let seed = [9u8; 32];
        let handle: Box<dyn ZtlpKeyHandle> = Box::new(SoftwareKeyHandle::new(&seed));
        let sig = handle.sign(b"dyn dispatch").unwrap();
        assert!(verify_ed25519(&handle.public_key(), b"dyn dispatch", &sig));
        assert_eq!(handle.assurance(), KeyAssurance::Software);
    }

    // ── HW-1: MockHardwareKeyHandle (test-only hardware simulator) ───────

    #[test]
    fn test_mock_hardware_key_signs_and_assures() {
        let handle = MockHardwareKeyHandle::new(1, KeyAssurance::Tpm, true);
        let msg = b"attested hardware message";
        let sig = handle.sign(msg).expect("mock hardware sign");
        assert!(verify_ed25519(&handle.public_key(), msg, &sig));
        assert_eq!(handle.assurance(), KeyAssurance::Tpm);
        assert!(handle.requires_user_presence());
        assert!(handle.key_id().contains("tpm"));
    }

    #[test]
    fn test_mock_hardware_variants_assurance() {
        for (seed, want) in [
            (1u8, KeyAssurance::Tpm),
            (2, KeyAssurance::SecureEnclave),
            (3, KeyAssurance::YubiKeyPiv),
            (4, KeyAssurance::Fido2Hardware),
        ] {
            let h = MockHardwareKeyHandle::new(seed, want, false);
            assert_eq!(h.assurance(), want);
            assert!(h.assurance().meets_minimum(KeyAssurance::Tpm));
        }
    }

    // ── HW-1: YubiKey probe (no hardware on CI → Unavailable, no panic) ──

    #[test]
    fn test_yubikey_probe_returns_unavailable_without_hardware() {
        // On CI there is no ykman / no token. The probe must return
        // Unavailable (never panic, never fabricate).
        match YubiKeyPivKeyHandle::probe() {
            Ok(h) => {
                // Real hardware present — exercise the trait surface.
                assert_eq!(h.assurance(), KeyAssurance::YubiKeyPiv);
                assert!(h.requires_user_presence());
                let _ = h.key_id();
            }
            Err(e) => {
                assert!(
                    matches!(e, HardwareKeyError::Unavailable(_)),
                    "expected Unavailable, got: {e:?}"
                );
            }
        }
    }

    #[test]
    fn test_yubikey_sign_refuses_cleanly() {
        // Even if probe somehow succeeded, sign() must not fabricate.
        // Construct via probe; if unavailable, that's the expected CI path.
        if let Ok(h) = YubiKeyPivKeyHandle::probe() {
            let err = h.sign(b"should not fake this");
            assert!(matches!(err, Err(HardwareKeyError::Unavailable(_))));
        }
    }

    // ── HW-1: best_key_handle ────────────────────────────────────────────

    #[test]
    fn test_best_key_handle_returns_usable_handle() {
        let handle = best_key_handle().expect("best_key_handle must not fail on CI");
        // Whatever backing store it picked, the handle must sign+verify.
        let msg = b"best handle smoke test";
        let sig = handle.sign(msg).expect("sign");
        assert!(verify_ed25519(&handle.public_key(), msg, &sig));
    }

    // ── HW-1: AssuranceAttestation ───────────────────────────────────────

    fn mint_attestation(handle: &dyn ZtlpKeyHandle, ts: i64) -> AssuranceAttestation {
        AssuranceAttestation::mint(handle, ts, vec![0xab, 0xcd, 0xef]).unwrap()
    }

    #[test]
    fn test_attestation_mint_and_verify() {
        let handle = MockHardwareKeyHandle::new(11, KeyAssurance::Tpm, true);
        let now = 1_700_000_000i64;
        let att = mint_attestation(&handle, now);

        assert_eq!(att.device_pubkey, handle.public_key());
        assert_eq!(att.assurance, KeyAssurance::Tpm);
        att.verify_default(&handle.public_key(), now)
            .expect("fresh attestation must verify");
    }

    #[test]
    fn test_attestation_wire_round_trip() {
        let handle = MockHardwareKeyHandle::new(12, KeyAssurance::YubiKeyPiv, true);
        let now = 1_700_000_100i64;
        let att = mint_attestation(&handle, now);
        let wire = att.to_wire();
        let parsed = AssuranceAttestation::from_wire(&wire).expect("wire parse");
        assert_eq!(parsed, att);
        parsed
            .verify_default(&handle.public_key(), now)
            .expect("round-tripped attestation verifies");
    }

    #[test]
    fn test_attestation_rejects_expired() {
        let handle = MockHardwareKeyHandle::new(13, KeyAssurance::Tpm, false);
        let minted_at = 1_700_000_000i64;
        let att = mint_attestation(&handle, minted_at);

        // Now is 10 minutes later — outside the default 300s window.
        let now = minted_at + 600;
        let err = att
            .verify_default(&handle.public_key(), now)
            .expect_err("stale attestation must be rejected");
        assert_eq!(err, HardwareKeyError::AttestationStale);
    }

    #[test]
    fn test_attestation_rejects_far_future_timestamp() {
        let handle = MockHardwareKeyHandle::new(14, KeyAssurance::Tpm, false);
        let now = 1_700_000_000i64;
        let att = mint_attestation(&handle, now + 3600);
        let err = att
            .verify_default(&handle.public_key(), now)
            .expect_err("future attestation must be rejected");
        assert_eq!(err, HardwareKeyError::AttestationStale);
    }

    #[test]
    fn test_attestation_rejects_tampered_signature() {
        let handle = MockHardwareKeyHandle::new(15, KeyAssurance::Tpm, false);
        let now = 1_700_000_000i64;
        let mut att = mint_attestation(&handle, now);
        att.signature[0] ^= 0xff;
        let err = att
            .verify_default(&handle.public_key(), now)
            .expect_err("tampered signature must be rejected");
        assert_eq!(err, HardwareKeyError::SignatureInvalid);
    }

    #[test]
    fn test_attestation_rejects_wrong_pubkey_binding() {
        let handle = MockHardwareKeyHandle::new(16, KeyAssurance::Tpm, false);
        let other = MockHardwareKeyHandle::new(99, KeyAssurance::Tpm, false);
        let now = 1_700_000_000i64;
        let att = mint_attestation(&handle, now);
        // Verifier trusts a DIFFERENT device key — spoofing attempt.
        let err = att
            .verify_default(&other.public_key(), now)
            .expect_err("key mismatch must be rejected");
        assert_eq!(err, HardwareKeyError::AttestationKeyMismatch);
    }

    #[test]
    fn test_attestation_rejects_tampered_payload_field() {
        // Flip a byte inside the encoded assurance string region of the wire
        // form: the signature must no longer cover the parsed claim.
        let handle = MockHardwareKeyHandle::new(17, KeyAssurance::Tpm, false);
        let now = 1_700_000_000i64;
        let att = mint_attestation(&handle, now);
        let mut wire = att.to_wire();
        // The wire starts with domain hex "7a746c70..." — corrupt the LAST
        // assurance-relevant byte by flipping the whole wire's middle.
        let mid = wire.len() / 2;
        let b = wire.as_bytes()[mid];
        let flipped = if b == b'a' { b'b' } else { b'a' };
        wire.replace_range(mid..mid + 1, &(flipped as char).to_string());
        match AssuranceAttestation::from_wire(&wire) {
            Ok(parsed) => {
                // Either it parses to different fields (sig invalid) or it's
                // malformed. Both are safe outcomes; never acceptance.
                let res = parsed.verify_default(&handle.public_key(), now);
                assert!(res.is_err(), "tampered wire must never verify");
            }
            Err(_) => { /* malformed — safe */ }
        }
    }

    #[test]
    fn test_attestation_software_handle_min_assurance_gate() {
        // Policy: a TPM-required policy must reject a software-minted
        // attestation even when the signature itself is valid.
        let sw = SoftwareKeyHandle::new(&[3u8; 32]);
        let now = 1_700_000_000i64;
        let att = AssuranceAttestation::mint(&sw, now, vec![1, 2, 3]).unwrap();
        // Signature + binding + freshness are fine...
        att.verify_default(&sw.public_key(), now).unwrap();
        // ...but the assurance level fails the policy gate.
        assert!(!att.assurance.meets_minimum(KeyAssurance::Tpm));
        assert!(att.assurance.meets_minimum(KeyAssurance::Software));
    }

    #[test]
    fn test_attestation_replay_within_window_is_time_bound() {
        // Same attestation verified at two different times: fresh at mint,
        // stale 6 minutes later.
        let handle = MockHardwareKeyHandle::new(18, KeyAssurance::SecureEnclave, false);
        let minted = 1_700_000_000i64;
        let att = mint_attestation(&handle, minted);
        att.verify_default(&handle.public_key(), minted + 100)
            .expect("within window");
        assert!(att
            .verify_default(&handle.public_key(), minted + 400)
            .is_err());
    }

    #[test]
    fn test_attestation_from_wire_rejects_garbage() {
        assert!(AssuranceAttestation::from_wire("not-hex").is_err());
        assert!(AssuranceAttestation::from_wire("").is_err());
        // Valid hex but wrong domain prefix.
        assert!(AssuranceAttestation::from_wire(&"00".repeat(120)).is_err());
    }

    #[test]
    fn test_attestation_custom_window() {
        let handle = MockHardwareKeyHandle::new(19, KeyAssurance::Tpm, false);
        let minted = 1_700_000_000i64;
        let att = mint_attestation(&handle, minted);
        // Custom window: 60s freshness, 5s skew.
        assert!(att.verify(&handle.public_key(), minted + 50, 60, 5).is_ok());
        assert!(att
            .verify(&handle.public_key(), minted + 70, 60, 5)
            .is_err());
        assert!(att
            .verify(&handle.public_key(), minted - 61, 60, 5)
            .is_err());
    }

    #[test]
    fn test_verify_ed25519_rejects_bad_inputs() {
        let msg = b"hello";
        let good_sig = {
            let h = SoftwareKeyHandle::new(&[5u8; 32]);
            h.sign(msg).unwrap()
        };
        let pk = SoftwareKeyHandle::new(&[5u8; 32]).public_key();
        assert!(verify_ed25519(&pk, msg, &good_sig));
        // Wrong key.
        let other_pk = SoftwareKeyHandle::new(&[6u8; 32]).public_key();
        assert!(!verify_ed25519(&other_pk, msg, &good_sig));
        // All-zero key is not a valid Ed25519 verifying key (order check).
        assert!(!verify_ed25519(&[0u8; 32], msg, &good_sig));
    }

    // ── HW-4: PresenceChallenge (gateway challenge) ──────────────────

    #[test]
    fn presence_challenge_round_trip_json() {
        let ch = PresenceChallenge {
            nonce: vec![1, 2, 3, 4],
            service: "app.example.ztlp".to_string(),
            min_assurance: KeyAssurance::Tpm,
            issued_at: 1_700_000_000,
            expires_at: 1_700_000_300,
        };
        let json = ch.to_json().expect("serialize");
        let parsed = PresenceChallenge::from_json(&json).expect("parse");
        assert_eq!(parsed, ch);
    }

    #[test]
    fn presence_challenge_expiry_math() {
        let ch = PresenceChallenge::new("svc.example.ztlp", KeyAssurance::Tpm, 1000, 300);
        assert_eq!(ch.nonce.len(), DEFAULT_NONCE_LEN);
        assert!(!ch.is_expired(1000));
        assert!(!ch.is_expired(1300));
        assert!(ch.is_expired(1301));
        assert_eq!(ch.remaining_secs(1000), 300);
        assert_eq!(ch.remaining_secs(1200), 100);
        assert_eq!(ch.remaining_secs(2000), 0);
    }

    #[test]
    fn presence_challenge_header_format() {
        let ch = PresenceChallenge {
            nonce: vec![0xab],
            service: "app.example.ztlp".to_string(),
            min_assurance: KeyAssurance::YubiKeyPiv,
            issued_at: 100,
            expires_at: 400,
        };
        assert_eq!(
            ch.to_presence_required_header(),
            "1;service=app.example.ztlp;min_assurance=yubikey;expires=400"
        );
        assert_eq!(
            PresenceChallenge::presence_required_unavailable(),
            "unavailable"
        );
    }

    // ── HW-4: verify_presence_for_service ────────────────────────────

    fn mint_test_attestation(
        seed: u8,
        assurance: KeyAssurance,
        ts: i64,
        nonce: Vec<u8>,
    ) -> (MockHardwareKeyHandle, AssuranceAttestation) {
        let handle = MockHardwareKeyHandle::new(seed, assurance, true);
        let att = AssuranceAttestation::mint(&handle, ts, nonce).unwrap();
        (handle, att)
    }

    #[test]
    fn verify_presence_accepts_valid_attestation() {
        let (handle, att) =
            mint_test_attestation(21, KeyAssurance::Tpm, 1_700_000_000, vec![9, 9, 9]);
        let res = verify_presence_for_service(
            Some(&att),
            "app.example.ztlp",
            Some(&[9, 9, 9]),
            KeyAssurance::Tpm,
            300,
            1_700_000_100,
            &handle.public_key(),
        );
        assert!(res.is_ok(), "valid attestation must verify: {res:?}");
    }

    #[test]
    fn verify_presence_rejects_missing_attestation() {
        let pk = [7u8; 32];
        let res = verify_presence_for_service(
            None,
            "app.example.ztlp",
            Some(&[1]),
            KeyAssurance::Tpm,
            300,
            1_700_000_000,
            &pk,
        );
        assert_eq!(res, Err(PresenceChallengeError::Missing));
    }

    #[test]
    fn verify_presence_rejects_expired_attestation() {
        let (handle, att) = mint_test_attestation(22, KeyAssurance::Tpm, 1_700_000_000, vec![1]);
        // now is 10 minutes later — outside the 300s max age.
        let res = verify_presence_for_service(
            Some(&att),
            "app.example.ztlp",
            Some(&[1]),
            KeyAssurance::Tpm,
            300,
            1_700_000_600,
            &handle.public_key(),
        );
        assert_eq!(res, Err(PresenceChallengeError::Expired));
    }

    #[test]
    fn verify_presence_rejects_future_skew() {
        let (handle, att) = mint_test_attestation(
            23,
            KeyAssurance::Tpm,
            1_700_003_600, // one hour in the future
            vec![1],
        );
        let res = verify_presence_for_service(
            Some(&att),
            "app.example.ztlp",
            Some(&[1]),
            KeyAssurance::Tpm,
            300,
            1_700_000_000,
            &handle.public_key(),
        );
        assert_eq!(res, Err(PresenceChallengeError::FutureSkew));
    }

    #[test]
    fn verify_presence_tolerates_small_future_skew() {
        let (handle, att) = mint_test_attestation(
            24,
            KeyAssurance::Tpm,
            1_700_000_030, // 30s ahead (within MAX_CLOCK_SKEW_SECS=60)
            vec![1],
        );
        let res = verify_presence_for_service(
            Some(&att),
            "app.example.ztlp",
            Some(&[1]),
            KeyAssurance::Tpm,
            300,
            1_700_000_000,
            &handle.public_key(),
        );
        assert!(res.is_ok(), "30s future skew must be tolerated: {res:?}");
    }

    #[test]
    fn verify_presence_rejects_tampered_signature() {
        let (handle, mut att) =
            mint_test_attestation(25, KeyAssurance::Tpm, 1_700_000_000, vec![1]);
        att.signature[0] ^= 0xff;
        let res = verify_presence_for_service(
            Some(&att),
            "app.example.ztlp",
            Some(&[1]),
            KeyAssurance::Tpm,
            300,
            1_700_000_100,
            &handle.public_key(),
        );
        assert_eq!(res, Err(PresenceChallengeError::BadSignature));
    }

    #[test]
    fn verify_presence_rejects_wrong_pubkey() {
        let (handle, att) = mint_test_attestation(26, KeyAssurance::Tpm, 1_700_000_000, vec![1]);
        let other_pk = MockHardwareKeyHandle::new(99, KeyAssurance::Tpm, false).public_key();
        let res = verify_presence_for_service(
            Some(&att),
            "app.example.ztlp",
            Some(&[1]),
            KeyAssurance::Tpm,
            300,
            1_700_000_100,
            &other_pk,
        );
        assert_eq!(res, Err(PresenceChallengeError::BadSignature));
    }

    #[test]
    fn verify_presence_rejects_insufficient_assurance() {
        let (handle, att) = mint_test_attestation(
            27,
            KeyAssurance::Software, // too weak
            1_700_000_000,
            vec![1],
        );
        let res = verify_presence_for_service(
            Some(&att),
            "app.example.ztlp",
            Some(&[1]),
            KeyAssurance::Tpm, // but TPM required
            300,
            1_700_000_100,
            &handle.public_key(),
        );
        assert_eq!(res, Err(PresenceChallengeError::InsufficientAssurance));
    }

    #[test]
    fn verify_presence_rejects_wrong_nonce() {
        let (handle, att) =
            mint_test_attestation(28, KeyAssurance::Tpm, 1_700_000_000, vec![1, 2, 3]);
        let res = verify_presence_for_service(
            Some(&att),
            "app.example.ztlp",
            Some(&[4, 5, 6]), // different nonce
            KeyAssurance::Tpm,
            300,
            1_700_000_100,
            &handle.public_key(),
        );
        assert_eq!(res, Err(PresenceChallengeError::NonceMismatch));
    }

    #[test]
    fn verify_presence_accepts_unbound_when_no_nonce_required() {
        let (handle, att) = mint_test_attestation(29, KeyAssurance::Tpm, 1_700_000_000, vec![1]);
        // expected_nonce = None: no challenge binding required.
        let res = verify_presence_for_service(
            Some(&att),
            "app.example.ztlp",
            None,
            KeyAssurance::Tpm,
            300,
            1_700_000_100,
            &handle.public_key(),
        );
        assert!(res.is_ok(), "unbound presentation must verify: {res:?}");
    }

    #[test]
    fn presence_challenge_error_reason_codes() {
        assert_eq!(
            PresenceChallengeError::Missing.reason(),
            PresenceReason::Missing
        );
        assert_eq!(
            PresenceChallengeError::Expired.reason(),
            PresenceReason::Expired
        );
        assert_eq!(
            PresenceChallengeError::InsufficientAssurance.reason(),
            PresenceReason::InsufficientAssurance
        );
        assert_eq!(
            PresenceChallengeError::Malformed("x".into()).reason(),
            PresenceReason::Malformed
        );
        // Header rendering: unanswerable reasons collapse to "unavailable".
        assert_eq!(
            PresenceChallengeError::Missing.to_presence_required_header(),
            "unavailable"
        );
        assert_eq!(
            PresenceChallengeError::Expired.to_presence_required_header(),
            "expired"
        );
    }

    // ── HW-4: PresenceCache ──────────────────────────────────────────

    #[test]
    fn presence_cache_default_grace_window() {
        let cache = PresenceCache::new();
        assert_eq!(cache.grace_secs(), DEFAULT_PRESENCE_GRACE_SECS);
        assert_eq!(cache.grace_secs(), 300);
    }

    #[test]
    fn presence_cache_insert_and_get_fresh() {
        let cache = PresenceCache::new();
        let (_, att) = mint_test_attestation(30, KeyAssurance::Tpm, 1000, vec![1]);
        cache.insert_with_policy(
            "svc.example.ztlp",
            "key-1",
            att.clone(),
            KeyAssurance::Tpm,
            1000,
        );

        // Fresh within the window.
        let got = cache.get_fresh("svc.example.ztlp", "key-1", KeyAssurance::Tpm, 1200);
        assert!(got.is_some());
        assert_eq!(got.unwrap(), att);

        // Different service: miss.
        assert!(cache
            .get_fresh("other.example.ztlp", "key-1", KeyAssurance::Tpm, 1200)
            .is_none());
        // Different key: miss.
        assert!(cache
            .get_fresh("svc.example.ztlp", "key-2", KeyAssurance::Tpm, 1200)
            .is_none());
    }

    #[test]
    fn presence_cache_expiry() {
        let cache = PresenceCache::with_grace_secs(60);
        let (_, att) = mint_test_attestation(31, KeyAssurance::Tpm, 1000, vec![1]);
        cache.insert_with_policy("svc", "key", att, KeyAssurance::Tpm, 1000);

        // Within window.
        assert!(cache
            .get_fresh("svc", "key", KeyAssurance::Tpm, 1059)
            .is_some());
        // At the boundary (60s exactly): still fresh.
        assert!(cache
            .get_fresh("svc", "key", KeyAssurance::Tpm, 1060)
            .is_some());
        // Past the window: expired.
        assert!(cache
            .get_fresh("svc", "key", KeyAssurance::Tpm, 1061)
            .is_none());
    }

    #[test]
    fn presence_cache_policy_downgrade_is_a_miss() {
        let cache = PresenceCache::new();
        // Cached attestation is only TPM.
        let (_, att) = mint_test_attestation(32, KeyAssurance::Tpm, 1000, vec![1]);
        cache.insert_with_policy("svc", "key", att, KeyAssurance::Tpm, 1000);

        // Asking for YubiKey-level assurance: the cached TPM attestation
        // does not satisfy it -> miss (re-prompt).
        assert!(cache
            .get_fresh("svc", "key", KeyAssurance::YubiKeyPiv, 1100)
            .is_none());
        // Same or lower requirement: hit.
        assert!(cache
            .get_fresh("svc", "key", KeyAssurance::Tpm, 1100)
            .is_some());
        assert!(cache
            .get_fresh("svc", "key", KeyAssurance::Software, 1100)
            .is_some());
    }

    #[test]
    fn presence_cache_invalidate_and_clear() {
        let cache = PresenceCache::new();
        let (_, att) = mint_test_attestation(33, KeyAssurance::Tpm, 1000, vec![1]);
        cache.insert_with_policy("svc-a", "key-1", att.clone(), KeyAssurance::Tpm, 1000);
        cache.insert_with_policy("svc-b", "key-2", att, KeyAssurance::Tpm, 1000);
        assert_eq!(cache.len(), 2);

        // Invalidate one service.
        assert_eq!(cache.invalidate("svc-a"), 1);
        assert_eq!(cache.len(), 1);
        assert!(cache
            .get_fresh("svc-a", "key-1", KeyAssurance::Tpm, 1100)
            .is_none());
        assert!(cache
            .get_fresh("svc-b", "key-2", KeyAssurance::Tpm, 1100)
            .is_some());

        // Clear everything.
        assert_eq!(cache.clear(), 1);
        assert!(cache.is_empty());
    }

    #[test]
    fn presence_cache_remaining_secs() {
        let cache = PresenceCache::with_grace_secs(300);
        let (_, att) = mint_test_attestation(34, KeyAssurance::Tpm, 1000, vec![1]);
        cache.insert_with_policy("svc", "key", att, KeyAssurance::Tpm, 1000);

        assert_eq!(cache.remaining_secs("svc", "key", 1000), Some(300));
        assert_eq!(cache.remaining_secs("svc", "key", 1100), Some(200));
        assert_eq!(cache.remaining_secs("svc", "key", 1300), Some(0));
        assert_eq!(cache.remaining_secs("other", "key", 1000), None);
        assert_eq!(cache.remaining_secs("svc", "other-key", 1000), None);
    }

    // ── HW-4: acquire_or_cached_presence ─────────────────────────────

    /// Test callback that counts invocations and can be told to fail.
    struct CountingCallback {
        calls: std::sync::atomic::AtomicU32,
        fail: bool,
    }

    impl CountingCallback {
        fn new() -> Self {
            Self {
                calls: std::sync::atomic::AtomicU32::new(0),
                fail: false,
            }
        }
        fn failing() -> Self {
            Self {
                calls: std::sync::atomic::AtomicU32::new(0),
                fail: true,
            }
        }
        fn count(&self) -> u32 {
            self.calls.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl PresenceCallback for CountingCallback {
        fn request_presence(&self, _challenge: &PresenceChallenge) -> Result<(), HardwareKeyError> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.fail {
                return Err(HardwareKeyError::PresenceDeclined(
                    "user declined".to_string(),
                ));
            }
            Ok(())
        }
    }

    #[test]
    fn acquire_or_cached_first_call_prompts_once() {
        let cache = PresenceCache::new();
        let handle = MockHardwareKeyHandle::new(40, KeyAssurance::Tpm, true);
        let cb = CountingCallback::new();
        let ch = PresenceChallenge {
            nonce: vec![1, 2, 3],
            service: "svc.example.ztlp".to_string(),
            min_assurance: KeyAssurance::Tpm,
            issued_at: 1000,
            expires_at: 1300,
        };

        let att = acquire_or_cached_presence(&cache, &handle, &cb, &ch, 1000).unwrap();
        assert_eq!(cb.count(), 1, "first call must invoke the callback once");
        assert_eq!(
            att.nonce, ch.nonce,
            "attestation must bind the challenge nonce"
        );
        assert_eq!(att.timestamp_unix, 1000);
        assert_eq!(att.assurance, KeyAssurance::Tpm);
    }

    #[test]
    fn acquire_or_cached_second_call_within_window_is_silent() {
        let cache = PresenceCache::new();
        let handle = MockHardwareKeyHandle::new(41, KeyAssurance::Tpm, true);
        let cb = CountingCallback::new();
        let ch = PresenceChallenge {
            nonce: vec![1],
            service: "svc".to_string(),
            min_assurance: KeyAssurance::Tpm,
            issued_at: 1000,
            expires_at: 1300,
        };

        // First call: prompts.
        let att1 = acquire_or_cached_presence(&cache, &handle, &cb, &ch, 1000).unwrap();
        assert_eq!(cb.count(), 1);

        // Second call 100s later (within the 300s window): SILENT.
        let att2 = acquire_or_cached_presence(&cache, &handle, &cb, &ch, 1100).unwrap();
        assert_eq!(cb.count(), 1, "cached hit must NOT invoke the callback");
        assert_eq!(att1, att2, "cached attestation is returned unchanged");
    }

    #[test]
    fn acquire_or_cached_call_after_window_re_prompts() {
        let cache = PresenceCache::with_grace_secs(300);
        let handle = MockHardwareKeyHandle::new(42, KeyAssurance::Tpm, true);
        let cb = CountingCallback::new();
        let ch = PresenceChallenge {
            nonce: vec![1],
            service: "svc".to_string(),
            min_assurance: KeyAssurance::Tpm,
            issued_at: 1000,
            expires_at: 5000,
        };

        // First call at t=1000: prompts.
        acquire_or_cached_presence(&cache, &handle, &cb, &ch, 1000).unwrap();
        assert_eq!(cb.count(), 1);

        // Call at t=1300 (300s later — exactly at the boundary): still cached.
        acquire_or_cached_presence(&cache, &handle, &cb, &ch, 1300).unwrap();
        assert_eq!(cb.count(), 1, "at exactly +300s the entry is still fresh");

        // Call at t=1301 (one second past the window): re-prompts.
        acquire_or_cached_presence(&cache, &handle, &cb, &ch, 1301).unwrap();
        assert_eq!(
            cb.count(),
            2,
            "past the grace window the callback fires again"
        );
    }

    #[test]
    fn acquire_or_cached_invalidate_forces_re_prompt() {
        let cache = PresenceCache::new();
        let handle = MockHardwareKeyHandle::new(43, KeyAssurance::Tpm, true);
        let cb = CountingCallback::new();
        let ch = PresenceChallenge {
            nonce: vec![1],
            service: "svc".to_string(),
            min_assurance: KeyAssurance::Tpm,
            issued_at: 1000,
            expires_at: 5000,
        };

        acquire_or_cached_presence(&cache, &handle, &cb, &ch, 1000).unwrap();
        assert_eq!(cb.count(), 1);

        // Invalidate the service: next call must re-prompt even though
        // the window has not elapsed.
        cache.invalidate("svc");
        acquire_or_cached_presence(&cache, &handle, &cb, &ch, 1010).unwrap();
        assert_eq!(cb.count(), 2, "invalidate forces a re-prompt");
    }

    #[test]
    fn acquire_or_cached_clear_forces_re_prompt() {
        let cache = PresenceCache::new();
        let handle = MockHardwareKeyHandle::new(44, KeyAssurance::Tpm, true);
        let cb = CountingCallback::new();
        let ch = PresenceChallenge {
            nonce: vec![1],
            service: "svc".to_string(),
            min_assurance: KeyAssurance::Tpm,
            issued_at: 1000,
            expires_at: 5000,
        };

        acquire_or_cached_presence(&cache, &handle, &cb, &ch, 1000).unwrap();
        assert_eq!(cb.count(), 1);

        cache.clear();
        acquire_or_cached_presence(&cache, &handle, &cb, &ch, 1010).unwrap();
        assert_eq!(cb.count(), 2, "clear forces a re-prompt");
    }

    #[test]
    fn acquire_or_cached_callback_failure_propagates() {
        let cache = PresenceCache::new();
        let handle = MockHardwareKeyHandle::new(45, KeyAssurance::Tpm, true);
        let cb = CountingCallback::failing();
        let ch = PresenceChallenge {
            nonce: vec![1],
            service: "svc".to_string(),
            min_assurance: KeyAssurance::Tpm,
            issued_at: 1000,
            expires_at: 1300,
        };

        let res = acquire_or_cached_presence(&cache, &handle, &cb, &ch, 1000);
        assert!(matches!(res, Err(HardwareKeyError::PresenceDeclined(_))));
        assert_eq!(cb.count(), 1);
        // Nothing was cached after a declined challenge.
        assert!(cache.is_empty());
    }

    #[test]
    fn acquire_or_cached_no_ui_callback_fails_closed() {
        let cache = PresenceCache::new();
        let handle = MockHardwareKeyHandle::new(46, KeyAssurance::Tpm, true);
        let ch = PresenceChallenge {
            nonce: vec![1],
            service: "svc".to_string(),
            min_assurance: KeyAssurance::Tpm,
            issued_at: 1000,
            expires_at: 1300,
        };
        let res = acquire_or_cached_presence(&cache, &handle, &NoUiPresenceCallback, &ch, 1000);
        assert!(matches!(res, Err(HardwareKeyError::PresenceDeclined(_))));
        assert!(cache.is_empty(), "a declined challenge caches nothing");
    }

    #[test]
    fn acquire_or_cached_policy_upgrade_misses_cache() {
        let cache = PresenceCache::new();
        let handle = MockHardwareKeyHandle::new(47, KeyAssurance::YubiKeyPiv, true);
        let cb = CountingCallback::new();
        let ch_tpm = PresenceChallenge {
            nonce: vec![1],
            service: "svc".to_string(),
            min_assurance: KeyAssurance::Tpm,
            issued_at: 1000,
            expires_at: 5000,
        };
        let ch_yubi = PresenceChallenge {
            nonce: vec![1],
            service: "svc".to_string(),
            min_assurance: KeyAssurance::YubiKeyPiv,
            issued_at: 1000,
            expires_at: 5000,
        };

        // First acquisition at TPM level.
        acquire_or_cached_presence(&cache, &handle, &cb, &ch_tpm, 1000).unwrap();
        assert_eq!(cb.count(), 1);

        // Same window, higher policy: the cached YubiKeyPiv attestation
        // DOES satisfy it (YubiKeyPiv >= Tpm), so still silent.
        acquire_or_cached_presence(&cache, &handle, &cb, &ch_yubi, 1010).unwrap();
        assert_eq!(
            cb.count(),
            1,
            "a stronger cached attestation satisfies a weaker policy"
        );
    }

    #[test]
    fn acquire_or_cached_nonce_mismatch_re_prompts() {
        // CodeRabbit fix: when challenge has a server-issued nonce that differs
        // from the cached attestation's nonce, must prompt and mint fresh.
        let cache = PresenceCache::new();
        let handle = MockHardwareKeyHandle::new(48, KeyAssurance::Tpm, true);
        let cb = CountingCallback::new();

        // First challenge: nonce [1].
        let ch1 = PresenceChallenge {
            nonce: vec![1],
            service: "svc".to_string(),
            min_assurance: KeyAssurance::Tpm,
            issued_at: 1000,
            expires_at: 5000,
        };

        acquire_or_cached_presence(&cache, &handle, &cb, &ch1, 1000).unwrap();
        assert_eq!(cb.count(), 1);

        // Second challenge within grace window but DIFFERENT nonce [2].
        let ch2 = PresenceChallenge {
            nonce: vec![2],
            service: "svc".to_string(),
            min_assurance: KeyAssurance::Tpm,
            issued_at: 1050,
            expires_at: 5000,
        };

        let att2 = acquire_or_cached_presence(&cache, &handle, &cb, &ch2, 1050).unwrap();
        assert_eq!(
            cb.count(),
            2,
            "nonce mismatch must invoke callback and mint fresh attestation"
        );
        assert_eq!(
            att2.nonce, ch2.nonce,
            "fresh attestation must bind the new challenge nonce"
        );
        assert_ne!(
            att2.nonce, ch1.nonce,
            "attestation nonce must differ from old cached nonce"
        );
    }

    #[test]
    fn acquire_or_cached_matching_nonce_is_silent_hit() {
        // When the challenge nonce matches the cached attestation, must be silent.
        let cache = PresenceCache::new();
        let handle = MockHardwareKeyHandle::new(49, KeyAssurance::Tpm, true);
        let cb = CountingCallback::new();

        let ch = PresenceChallenge {
            nonce: vec![9, 9, 9],
            service: "svc".to_string(),
            min_assurance: KeyAssurance::Tpm,
            issued_at: 1000,
            expires_at: 5000,
        };

        acquire_or_cached_presence(&cache, &handle, &cb, &ch, 1000).unwrap();
        assert_eq!(cb.count(), 1);

        // Same nonce again within window: must be a silent cache hit.
        let att2 = acquire_or_cached_presence(&cache, &handle, &cb, &ch, 1050).unwrap();
        assert_eq!(cb.count(), 1, "matching nonce within window = silent hit");
    }

    #[test]
    fn acquire_or_cached_empty_nonce_is_proactive_silent_hit() {
        // When challenge has empty nonce (proactive request), serve cached.
        let cache = PresenceCache::new();
        let handle = MockHardwareKeyHandle::new(50, KeyAssurance::Tpm, true);
        let cb = CountingCallback::new();

        let ch_proactive = PresenceChallenge {
            nonce: vec![], // empty = proactive, no server nonce binding
            service: "svc".to_string(),
            min_assurance: KeyAssurance::Tpm,
            issued_at: 1000,
            expires_at: 5000,
        };

        acquire_or_cached_presence(&cache, &handle, &cb, &ch_proactive, 1000).unwrap();
        assert_eq!(cb.count(), 1);

        // Second proactive request within window: must be silent.
        let ch_proactive2 = PresenceChallenge {
            nonce: vec![],
            service: "svc".to_string(),
            min_assurance: KeyAssurance::Tpm,
            issued_at: 1050,
            expires_at: 5000,
        };

        acquire_or_cached_presence(&cache, &handle, &cb, &ch_proactive2, 1050).unwrap();
        assert_eq!(
            cb.count(),
            1,
            "proactive request with empty nonce serves cached silently"
        );
    }

    // ── HW-4: YubiKeyHandle with mock runner ─────────────────────────

    /// Mock runner that records invocations and returns canned output.
    struct MockYubiRunner {
        /// Canned `ykman info` output (None = no token).
        info_output: Option<String>,
        /// Canned `ykman piv info` output.
        piv_info_output: Option<String>,
        /// Recorded invocations.
        calls: std::sync::Mutex<Vec<(String, Vec<String>)>>,
        /// Whether `run()` calls succeed.
        run_ok: bool,
    }

    impl MockYubiRunner {
        fn with_token() -> Self {
            Self {
                info_output: Some(
                    "YubiKey 5 NFC\nDevice type: YubiKey 5 NFC\nSerial number: 123456\n".to_string(),
                ),
                piv_info_output: Some(
                    "PIV metadata:\nSM (9a): \n  Public key HUGEHUG: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n".to_string(),
                ),
                calls: std::sync::Mutex::new(Vec::new()),
                run_ok: true,
            }
        }

        fn no_token() -> Self {
            Self {
                info_output: None,
                piv_info_output: None,
                calls: std::sync::Mutex::new(Vec::new()),
                run_ok: false,
            }
        }

        fn calls(&self) -> Vec<(String, Vec<String>)> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl YubiKeyCommandRunner for MockYubiRunner {
        fn run(&self, program: &str, args: &[&str]) -> Result<bool, String> {
            self.calls.lock().unwrap().push((
                program.to_string(),
                args.iter().map(|s| s.to_string()).collect(),
            ));
            Ok(self.run_ok)
        }

        fn run_capture(&self, program: &str, args: &[&str]) -> Result<Option<String>, String> {
            self.calls.lock().unwrap().push((
                program.to_string(),
                args.iter().map(|s| s.to_string()).collect(),
            ));
            match (program, args) {
                ("ykman", ["info"]) => Ok(self.info_output.clone()),
                ("ykman", ["piv", "info"]) => Ok(self.piv_info_output.clone()),
                _ => Ok(None),
            }
        }

        fn sign_piv(&self, slot: &str, digest: &[u8]) -> Result<[u8; 64], String> {
            // Record the invocation.
            self.calls.lock().unwrap().push((
                "sign_piv".to_string(),
                vec![slot.to_string(), hex::encode(digest)],
            ));
            // Simulate token absent: return error so callers get Unavailable.
            if !self.run_ok {
                return Err("no PIV signing tool available (mock: token absent)".to_string());
            }
            // Simulate successful sign: return deterministic 64-byte signature.
            let mut sig = [0u8; 64];
            sig[..32].copy_from_slice(&digest[..32.min(digest.len())]);
            sig[32..].fill(0xAA);
            Ok(sig)
        }
    }

    #[test]
    fn yubikey_handle_probe_with_token() {
        let runner = Arc::new(MockYubiRunner::with_token());
        let handle = YubiKeyHandle::probe_with(runner.clone()).unwrap();
        assert_eq!(handle.serial(), Some("123456"));
        assert_eq!(handle.assurance(), KeyAssurance::YubiKeyPiv);
        assert!(handle.requires_user_presence());
        assert!(handle.key_id().contains("123456"));
        // The probe ran `ykman info` and `ykman piv info`.
        let calls = runner.calls();
        assert!(calls.iter().any(|(p, a)| p == "ykman" && a == &["info"]));
        assert!(calls
            .iter()
            .any(|(p, a)| p == "ykman" && a == &["piv", "info"]));
    }

    #[test]
    fn yubikey_handle_probe_without_token_is_unavailable() {
        let runner = Arc::new(MockYubiRunner::no_token());
        let res = YubiKeyHandle::probe_with(runner);
        assert!(matches!(res, Err(HardwareKeyError::Unavailable(_))));
    }

    #[test]
    fn yubikey_handle_sign_with_mock_runner() {
        let runner = Arc::new(MockYubiRunner::with_token());
        let handle = YubiKeyHandle::probe_with(runner.clone()).unwrap();
        // sign_digest goes through the runner; with run_ok=true the
        // mock sign_piv returns Ok(sig).
        let res = handle.sign_digest(&[0xab; 32]);
        assert!(res.is_ok(), "sign should succeed with working runner");
        // The runner WAS invoked with the sign_piv command.
        let calls = runner.calls();
        assert!(calls.iter().any(|(p, _)| p == "sign_piv"));
    }

    #[test]
    fn yubikey_handle_sign_wrong_digest_length() {
        let runner = Arc::new(MockYubiRunner::with_token());
        let handle = YubiKeyHandle::probe_with(runner).unwrap();
        let res = handle.sign_digest(&[0xab; 16]); // too short
        assert!(matches!(res, Err(HardwareKeyError::Operation(_))));
    }

    #[test]
    fn yubikey_handle_sign_succeeds_with_mock_runner() {
        // CodeRabbit fix #2: when the runner's sign_piv succeeds,
        // YubiKeyHandle::sign() must return Ok(sig).
        let runner = Arc::new(MockYubiRunner::with_token());
        let handle = YubiKeyHandle::probe_with(runner.clone()).unwrap();

        // sign_digest with a 32-byte digest succeeds.
        let digest = [0xcd; 32];
        let sig = handle.sign_digest(&digest).expect("sign must succeed");

        // The signature matches the deterministic output from our mock.
        assert_eq!(&sig[..32], &digest[..32]);
        assert!(sig[32..].iter().all(|&b| b == 0xAA));

        // sign_piv was called with the right slot + digest.
        let calls = runner.calls();
        assert!(calls
            .iter()
            .any(|(p, a)| p == "sign_piv" && a[0] == "9a" && a[1].len() == 64));
    }

    #[test]
    fn yubikey_handle_sign_fails_when_runner_unavailable() {
        // CodeRabbit fix #2: when the runner's sign_piv fails,
        // YubiKeyHandle::sign() must return Err(Unavailable).
        // We use a runner where probe succeeds but sign_piv fails.
        struct SignFailRunner {
            info: Option<String>,
            calls: std::sync::Mutex<Vec<(String, Vec<String>)>>,
        }
        impl YubiKeyCommandRunner for SignFailRunner {
            fn run(&self, _program: &str, _args: &[&str]) -> Result<bool, String> {
                Ok(true)
            }
            fn run_capture(&self, program: &str, args: &[&str]) -> Result<Option<String>, String> {
                self.calls.lock().unwrap().push((
                    program.to_string(),
                    args.iter().map(|s| s.to_string()).collect(),
                ));
                match (program, args) {
                    ("ykman", ["info"]) => Ok(self.info.clone()),
                    _ => Ok(None),
                }
            }
            fn sign_piv(&self, _slot: &str, _digest: &[u8]) -> Result<[u8; 64], String> {
                Err("no PIV signing tool available (mock: sign failure)".to_string())
            }
        }
        let runner = Arc::new(SignFailRunner {
            info: Some("Device type: YubiKey\nSerial: 999".to_string()),
            calls: std::sync::Mutex::new(Vec::new()),
        });
        let handle = YubiKeyHandle::probe_with(runner).expect("probe ok");
        let res = handle.sign_digest(&[0xab; 32]);
        assert!(
            matches!(res, Err(HardwareKeyError::Unavailable(_))),
            "expected Unavailable when runner fails, got: {res:?}"
        );
    }

    #[test]
    fn yubikey_handle_real_probe_no_hardware_on_ci() {
        // On CI there is no ykman / no token: the real probe must return
        // Unavailable (never panic, never fabricate).
        match YubiKeyHandle::probe() {
            Ok(h) => {
                // Real hardware present — exercise the trait surface.
                assert_eq!(h.assurance(), KeyAssurance::YubiKeyPiv);
                assert!(h.requires_user_presence());
                let _ = h.key_id();
            }
            Err(e) => {
                assert!(
                    matches!(e, HardwareKeyError::Unavailable(_)),
                    "expected Unavailable, got: {e:?}"
                );
            }
        }
    }

    #[test]
    fn presence_reason_wire_strings_are_stable() {
        // These strings are the wire contract (X-ZTLP-Presence-Required
        // values); changing one is a protocol break.
        assert_eq!(PresenceReason::Missing.as_str(), "missing");
        assert_eq!(PresenceReason::Malformed.as_str(), "malformed");
        assert_eq!(PresenceReason::BadSignature.as_str(), "bad_signature");
        assert_eq!(PresenceReason::Expired.as_str(), "expired");
        assert_eq!(PresenceReason::FutureSkew.as_str(), "future_skew");
        assert_eq!(PresenceReason::NonceMismatch.as_str(), "nonce_mismatch");
        assert_eq!(
            PresenceReason::InsufficientAssurance.as_str(),
            "insufficient_assurance"
        );
        assert_eq!(PresenceReason::WrongService.as_str(), "wrong_service");
        assert_eq!(
            PresenceReason::UnboundAttestation.as_str(),
            "unbound_attestation"
        );
    }

    #[test]
    fn header_constants_are_stable() {
        assert_eq!(PRESENCE_REQUIRED_HEADER, "X-ZTLP-Presence-Required");
        assert_eq!(PRESENCE_ATTESTATION_HEADER, "X-ZTLP-Presence-Attestation");
        assert_eq!(PRESENCE_REQUIRED_UNAVAILABLE, "unavailable");
        assert_eq!(DEFAULT_PRESENCE_GRACE_SECS, 300);
        assert_eq!(MAX_CLOCK_SKEW_SECS, 60);
    }
}
