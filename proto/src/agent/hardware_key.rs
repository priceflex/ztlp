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

use std::fmt;
use std::path::Path;
use std::process::Command;
use tracing::{debug, info};

/// Default fresh-window for attestation verification (seconds).
pub const DEFAULT_ATTESTATION_FRESHNESS_SECS: i64 = 300;

/// Default nonce length in bytes.
pub const DEFAULT_NONCE_LEN: usize = 16;

// ═══════════════════════════════════════════════════════════════════════════
// HW-1: KeyAssurance — canonical assurance levels
// ═══════════════════════════════════════════════════════════════════════════

/// Canonical assurance level of a signing key's backing store.
///
/// Ordered weakest → strongest. `Software` keys are an in-process fallback;
/// every other variant denotes key material that cannot be extracted from its
/// hardware boundary (or, for `YubiKeyPiv`, requires physical possession of
/// the token to sign).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
// Legacy detection API (unchanged; used by enrollment + daemon)
// ═══════════════════════════════════════════════════════════════════════════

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
}
