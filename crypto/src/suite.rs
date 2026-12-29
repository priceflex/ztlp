use crate::error::{CryptoError, Result};
use std::collections::HashMap;
use std::sync::Arc;

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SuiteId(pub u16);

impl SuiteId {
    pub const DEFAULT_CLASSIC: SuiteId = SuiteId(0x0001);
    pub const DEFAULT_HYBRID_KEX: SuiteId = SuiteId(0x0002);
    /// Hybrid signatures: X25519 + ML-KEM-768 KEX, Ed25519 + ML-DSA-65 sigs.
    /// Spec: `docs/reference/ml-dsa-signature-spec.md` §2.
    pub const DEFAULT_HYBRID: SuiteId = SuiteId(0x0003);
    pub const FIPS_CLASSIC: SuiteId = SuiteId(0x0101);
    pub const FIPS_HYBRID_KEX: SuiteId = SuiteId(0x0102);
    /// FIPS hybrid signatures: P-256 + ML-KEM-768 KEX, ECDSA P-256 + ML-DSA-65 sigs.
    /// Spec: `docs/reference/ml-dsa-signature-spec.md` §2.
    pub const FIPS_HYBRID: SuiteId = SuiteId(0x0103);

    pub fn family(self) -> Family {
        match self.0 >> 8 {
            0x01 => Family::Fips,
            _ => Family::Default,
        }
    }

    pub fn step(self) -> u8 {
        self.0 as u8
    }

    /// PQ-8: the display-only wire name for `X-ZTLP-Crypto-Suite` — the name
    /// a peer reports for the suite the handshake ACTUALLY negotiated, not
    /// the one the responder's configuration requested.
    pub fn wire_name(self) -> &'static str {
        match self {
            Self::DEFAULT_CLASSIC | Self::FIPS_CLASSIC => "classic",
            Self::DEFAULT_HYBRID_KEX
            | Self::DEFAULT_HYBRID
            | Self::FIPS_HYBRID_KEX
            | Self::FIPS_HYBRID => "hybrid-pq",
            _ => "unknown",
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Family {
    Default,
    Fips,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum KeyType {
    X25519,
    Ed25519,
    P256,
    P384,
    EcdsaP256,
    MlDsa65,
    MlDsa87,
    SlhDsaSha2_128s,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum AeadAlg {
    ChaCha20Poly1305,
    Aes256Gcm,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum HashAlg {
    Blake2s,
    Sha256,
    Sha384,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum KemAlg {
    MlKem768,
    MlKem1024,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum MacAlg {
    HmacBlake2s,
    HmacSha256,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum SigAlg {
    Ed25519,
    EcdsaP256Sha256,
    Composite(&'static [SigAlg]),
    /// ML-DSA-65 (FIPS 204, NIST L3). Suite 0x0003 / 0x0103 pair it with
    /// Ed25519 / ECDSA P-256 in a `Composite`. Wire format and suite
    /// registry: `docs/reference/ml-dsa-signature-spec.md`.
    MlDsa65,
    /// ML-DSA-87 (FIPS 204, NIST L5, CNSA 2.0 TOP SECRET). Reserved for
    /// suite 0x0104 (FIPS-PQ).
    MlDsa87,
    SlhDsaSha2_128s,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum SuiteLifecycle {
    Experimental,
    Active,
    Preferred,
    Deprecated,
    Disabled,
    Revoked,
}

#[derive(Clone, Debug)]
pub struct Suite {
    pub id: SuiteId,
    pub name: &'static str,
    pub noise_pattern: &'static str,
    pub kem: Option<KemAlg>,
    pub static_key: KeyType,
    pub aead: AeadAlg,
    pub hash: HashAlg,
    pub record_sig: SigAlg,
    pub token_mac: MacAlg,
    pub legacy_derivation: bool,
    pub lifecycle: SuiteLifecycle,
}

pub struct SuiteRegistry {
    suites: HashMap<u16, Suite>,
    backends: HashMap<u16, Arc<dyn crate::backend::Backend>>,
}

impl SuiteRegistry {
    pub fn new() -> Self {
        Self {
            suites: HashMap::new(),
            backends: HashMap::new(),
        }
    }

    pub fn builtin(
        default: Option<Arc<dyn crate::backend::Backend>>,
        fips: Option<Arc<dyn crate::backend::Backend>>,
    ) -> Self {
        let mut registry = Self::new();

        // Always register built-in suite definitions
        registry.register(Suite {
            id: SuiteId::DEFAULT_CLASSIC,
            name: "DEFAULT-CLASSIC",
            noise_pattern: "Noise_XX_25519_ChaChaPoly_BLAKE2s",
            kem: None,
            static_key: KeyType::X25519,
            aead: AeadAlg::ChaCha20Poly1305,
            hash: HashAlg::Blake2s,
            record_sig: SigAlg::Ed25519,
            token_mac: MacAlg::HmacBlake2s,
            legacy_derivation: true,
            lifecycle: SuiteLifecycle::Active,
        });
        registry.register(Suite {
            id: SuiteId::DEFAULT_HYBRID_KEX,
            name: "DEFAULT-HYBRID-KEX",
            // Note: snow 0.10.3 only supports Kyber1024 for hfs, not ML-KEM-768 yet.
            // We use Kyber1024 as a placeholder; ML-KEM-768 support requires snow fork or update.
            noise_pattern: "Noise_XXhfs_25519+Kyber1024_ChaChaPoly_BLAKE2s",
            kem: Some(KemAlg::MlKem768),
            static_key: KeyType::X25519,
            aead: AeadAlg::ChaCha20Poly1305,
            hash: HashAlg::Blake2s,
            record_sig: SigAlg::Ed25519,
            token_mac: MacAlg::HmacBlake2s,
            legacy_derivation: false,
            lifecycle: SuiteLifecycle::Experimental, // Default-off, opt-in per S7 spec
        });
        registry.register(Suite {
            id: SuiteId::FIPS_CLASSIC,
            name: "FIPS-CLASSIC",
            noise_pattern: "Noise_XX_P256_AESGCM_SHA256",
            kem: None,
            static_key: KeyType::P256,
            aead: AeadAlg::Aes256Gcm,
            hash: HashAlg::Sha256,
            record_sig: SigAlg::EcdsaP256Sha256,
            token_mac: MacAlg::HmacSha256,
            legacy_derivation: false,
            lifecycle: SuiteLifecycle::Active,
        });
        registry.register(Suite {
            id: SuiteId::FIPS_HYBRID_KEX,
            name: "FIPS-HYBRID-KEX",
            noise_pattern: "Noise_XXhfs_P256+Kyber1024_AESGCM_SHA256",
            kem: Some(KemAlg::MlKem768),
            static_key: KeyType::P256,
            aead: AeadAlg::Aes256Gcm,
            hash: HashAlg::Sha256,
            record_sig: SigAlg::EcdsaP256Sha256,
            token_mac: MacAlg::HmacSha256,
            legacy_derivation: false,
            lifecycle: SuiteLifecycle::Experimental,
        });
        // PQ-7: hybrid signature suites (ML-DSA-65 composites).
        // Spec: docs/reference/ml-dsa-signature-spec.md §2.
        // Both are registered Experimental/Disabled until the ML-DSA signing
        // path in backend/default.rs is wired end-to-end (S12).
        registry.register(Suite {
            id: SuiteId::DEFAULT_HYBRID,
            name: "DEFAULT-HYBRID",
            noise_pattern: "Noise_XXhfs_25519+Kyber1024_ChaChaPoly_BLAKE2s",
            kem: Some(KemAlg::MlKem768),
            static_key: KeyType::X25519,
            aead: AeadAlg::ChaCha20Poly1305,
            hash: HashAlg::Blake2s,
            record_sig: SigAlg::Composite(&[SigAlg::Ed25519, SigAlg::MlDsa65]),
            token_mac: MacAlg::HmacBlake2s,
            legacy_derivation: false,
            lifecycle: SuiteLifecycle::Experimental,
        });
        registry.register(Suite {
            id: SuiteId::FIPS_HYBRID,
            name: "FIPS-HYBRID",
            noise_pattern: "Noise_XXhfs_P256+Kyber1024_AESGCM_SHA256",
            kem: Some(KemAlg::MlKem768),
            static_key: KeyType::P256,
            aead: AeadAlg::Aes256Gcm,
            hash: HashAlg::Sha256,
            record_sig: SigAlg::Composite(&[SigAlg::EcdsaP256Sha256, SigAlg::MlDsa65]),
            token_mac: MacAlg::HmacSha256,
            legacy_derivation: false,
            lifecycle: SuiteLifecycle::Experimental,
        });

        if let Some(backend) = default {
            // Only register suite if the backend supports it
            if let Some(suite_def) = registry.suites.get(&0x0001) {
                if backend.supports(suite_def) {
                    registry.backends.insert(0x0001, backend.clone());
                }
            }
            if let Some(suite_def) = registry.suites.get(&0x0002) {
                if backend.supports(suite_def) {
                    registry.backends.insert(0x0002, backend);
                }
            }
        }

        if let Some(backend) = fips {
            // Only register suite if the backend supports it
            if let Some(suite_def) = registry.suites.get(&0x0101) {
                if backend.supports(suite_def) {
                    registry.backends.insert(0x0101, backend.clone());
                }
            }
            if let Some(suite_def) = registry.suites.get(&0x0102) {
                if backend.supports(suite_def) {
                    registry.backends.insert(0x0102, backend);
                }
            }
        }

        registry
    }

    pub fn register(&mut self, suite: Suite) {
        self.suites.insert(suite.id.0, suite);
    }

    pub fn get(&self, id: SuiteId) -> Option<&Suite> {
        self.suites.get(&id.0)
    }

    pub fn supported(&self) -> Vec<SuiteId> {
        let mut supported: Vec<_> = self
            .backends
            .keys()
            .map(|&k| SuiteId(k))
            .filter(|&id| {
                if let Some(suite) = self.suites.get(&id.0) {
                    if let Some(backend) = self.backends.get(&id.0) {
                        return backend.supports(suite);
                    }
                }
                false
            })
            .collect();
        supported.sort_by_key(|s| s.0);
        supported
    }

    pub fn backend_for(&self, id: SuiteId) -> Result<&Arc<dyn crate::backend::Backend>> {
        let backend = self
            .backends
            .get(&id.0)
            .ok_or(CryptoError::UnsupportedSuite(id.0))?;

        let suite = self
            .suites
            .get(&id.0)
            .ok_or(CryptoError::UnsupportedSuite(id.0))?;

        if !backend.supports(suite) {
            return Err(CryptoError::UnsupportedSuite(id.0));
        }

        Ok(backend)
    }
}

impl Default for SuiteRegistry {
    fn default() -> Self {
        Self::new()
    }
}
