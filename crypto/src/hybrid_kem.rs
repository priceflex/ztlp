//! ML-KEM-768 implementation of the snow `hfs` KEM trait, backed by aws-lc-rs
//! (FIPS 203), plus the hybrid KEM state that carries the private key across
//! the handshake for suite `0x0002`.
//!
//! snow 0.10.3's `hfs` support only names `KemChoice::Kyber1024` (pre-standard
//! Kyber over `pqcrypto-kyber`). Per the crypto-agility design section 6, new
//! algorithms go through aws-lc-rs; this module provides a custom
//! `CryptoResolver` that maps the (sole) KEM choice to a real ML-KEM-768
//! implementation of `snow::types::Kem`, so the Noise-HFS state machine in
//! snow drives FIPS 203 ML-KEM-768 rather than pre-standard Kyber.
//!
//! Sizes (FIPS 203, ML-KEM-768):
//! - encapsulation (public) key: 1184 bytes
//! - ciphertext:                 1088 bytes
//! - shared secret:                32 bytes

use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use zeroize::Zeroizing;

use crate::error::{CryptoError, Result};

/// ML-KEM-768 public key length (FIPS 203).
pub const ML_KEM_768_PUBLIC_KEY_LEN: usize = 1184;
/// ML-KEM-768 ciphertext length (FIPS 203).
pub const ML_KEM_768_CIPHERTEXT_LEN: usize = 1088;
/// ML-KEM-768 shared secret length (FIPS 203).
pub const ML_KEM_768_SHARED_SECRET_LEN: usize = 32;

/// A snow `Kem` implementation backed by aws-lc-rs ML-KEM-768.
///
/// Used as the `e1`/`ekem1` KEM carrier in the Noise-HFS state machine. In
/// `Noise_XXhfs`, the initiator emits `e1` in message 1 (snow calls
/// `generate()` on the resolved KEM, which here also retains the matching
/// private key) and then decapsulates `ekem1` in message 2 (snow calls
/// `decapsulate()` on that *same* KEM instance). Because snow retains one
/// `Box<dyn Kem>` for the whole handshake, storing the `DecapsulationKey`
/// alongside the public key in [`generate`] makes [`decapsulate`] work
/// unmodified — the responder encapsulates against the initiator's public key
/// and never needs the private half.
///
/// [`generate`]: snow::types::Kem::generate
/// [`decapsulate`]: snow::types::Kem::decapsulate
pub struct MlKem768SnowKem {
    /// Encapsulation (public) key bytes; empty before `generate()`.
    pubkey: Zeroizing<Vec<u8>>,
    /// Matching decapsulation (private) key, retained from `generate()` so
    /// that `decapsulate()` can recover the shared secret. `None` before
    /// `generate()` and for a KEM built via [`from_pubkey`].
    ///
    /// [`from_pubkey`]: MlKem768SnowKem::from_pubkey
    decap_key: Option<DecapsulationKey>,
}

impl MlKem768SnowKem {
    /// Create an empty (no key yet) ML-KEM-768 KEM instance.
    pub fn new() -> Self {
        Self {
            pubkey: Zeroizing::new(Vec::new()),
            decap_key: None,
        }
    }

    /// Create from existing encapsulation key bytes (public only, no private
    /// key). Such an instance can `encapsulate` but cannot `decapsulate`.
    pub fn from_pubkey(pk: Zeroizing<Vec<u8>>) -> Result<Self> {
        if pk.len() != ML_KEM_768_PUBLIC_KEY_LEN {
            return Err(CryptoError::InvalidKey);
        }
        Ok(Self {
            pubkey: pk,
            decap_key: None,
        })
    }
}

impl Default for MlKem768SnowKem {
    fn default() -> Self {
        Self::new()
    }
}

impl snow::types::Kem for MlKem768SnowKem {
    fn name(&self) -> &'static str {
        "MLKEM768"
    }

    fn pub_len(&self) -> usize {
        ML_KEM_768_PUBLIC_KEY_LEN
    }

    fn ciphertext_len(&self) -> usize {
        ML_KEM_768_CIPHERTEXT_LEN
    }

    fn shared_secret_len(&self) -> usize {
        ML_KEM_768_SHARED_SECRET_LEN
    }

    fn generate(&mut self, _rng: &mut dyn snow::types::Random) {
        // aws-lc-rs uses its own CSPRNG internally; snow's Random is unused.
        let decap = DecapsulationKey::generate(&ML_KEM_768)
            .expect("ML-KEM-768 keygen failed (aws-lc-rs RNG)");
        let encap = decap
            .encapsulation_key()
            .expect("ML-KEM-768 encapsulation key derivation failed");
        let pk = encap
            .key_bytes()
            .expect("ML-KEM-768 public key serialization failed");
        self.pubkey = Zeroizing::new(pk.as_ref().to_vec());
        // Retain the matching private key so `decapsulate` works later in the
        // handshake (snow calls it on this same instance when reading ekem1).
        self.decap_key = Some(decap);
    }

    fn pubkey(&self) -> &[u8] {
        self.pubkey.as_slice()
    }

    fn encapsulate(
        &self,
        pubkey: &[u8],
        shared_secret_out: &mut [u8],
        ciphertext_out: &mut [u8],
    ) -> std::result::Result<(usize, usize), snow::Error> {
        if pubkey.len() != ML_KEM_768_PUBLIC_KEY_LEN {
            return Err(snow::Error::Kem);
        }
        if shared_secret_out.len() < ML_KEM_768_SHARED_SECRET_LEN
            || ciphertext_out.len() < ML_KEM_768_CIPHERTEXT_LEN
        {
            return Err(snow::Error::Kem);
        }

        let encap_key = EncapsulationKey::new(&ML_KEM_768, pubkey).map_err(|_| snow::Error::Kem)?;
        let (ct, ss) = encap_key.encapsulate().map_err(|_| snow::Error::Kem)?;

        ciphertext_out[..ML_KEM_768_CIPHERTEXT_LEN].copy_from_slice(ct.as_ref());
        shared_secret_out[..ML_KEM_768_SHARED_SECRET_LEN].copy_from_slice(ss.as_ref());

        Ok((ML_KEM_768_SHARED_SECRET_LEN, ML_KEM_768_CIPHERTEXT_LEN))
    }

    fn decapsulate(
        &self,
        ciphertext: &[u8],
        shared_secret_out: &mut [u8],
    ) -> std::result::Result<usize, snow::Error> {
        // The private key is retained by `generate()` on this same instance,
        // so the Noise-HFS initiator can recover the shared secret from the
        // responder's `ekem1` ciphertext. A KEM built without `generate()`
        // (e.g. via `from_pubkey`) has no private key and cannot decapsulate.
        if shared_secret_out.len() < ML_KEM_768_SHARED_SECRET_LEN {
            return Err(snow::Error::Kem);
        }
        let decap = self.decap_key.as_ref().ok_or(snow::Error::Kem)?;
        if ciphertext.len() != ML_KEM_768_CIPHERTEXT_LEN {
            return Err(snow::Error::Kem);
        }

        let ct = Ciphertext::from(ciphertext);
        let ss = decap.decapsulate(ct).map_err(|_| snow::Error::Kem)?;
        shared_secret_out[..ML_KEM_768_SHARED_SECRET_LEN].copy_from_slice(ss.as_ref());

        Ok(ML_KEM_768_SHARED_SECRET_LEN)
    }
}

/// Custom CryptoResolver that provides ML-KEM-768 for the `hfs` KEM choice,
/// delegating all other primitives to snow's `DefaultResolver`.
pub struct MlKemResolver {
    inner: snow::resolvers::DefaultResolver,
}

impl MlKemResolver {
    pub fn new() -> Self {
        Self {
            inner: snow::resolvers::DefaultResolver,
        }
    }
}

impl Default for MlKemResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl snow::resolvers::CryptoResolver for MlKemResolver {
    fn resolve_rng(&self) -> Option<Box<dyn snow::types::Random>> {
        self.inner.resolve_rng()
    }

    fn resolve_dh(&self, choice: &snow::params::DHChoice) -> Option<Box<dyn snow::types::Dh>> {
        self.inner.resolve_dh(choice)
    }

    fn resolve_hash(
        &self,
        choice: &snow::params::HashChoice,
    ) -> Option<Box<dyn snow::types::Hash>> {
        self.inner.resolve_hash(choice)
    }

    fn resolve_cipher(
        &self,
        choice: &snow::params::CipherChoice,
    ) -> Option<Box<dyn snow::types::Cipher>> {
        self.inner.resolve_cipher(choice)
    }

    fn resolve_kem(&self, choice: &snow::params::KemChoice) -> Option<Box<dyn snow::types::Kem>> {
        // snow 0.10.3 only has Kyber1024 as a KemChoice. We map it to
        // ML-KEM-768 (the suite 0x0002 choice) — the design doc section 6
        // mandates aws-lc-rs for all new algorithms.
        match choice {
            snow::params::KemChoice::Kyber1024 => Some(Box::new(MlKem768SnowKem::new())),
        }
    }
}

/// Hybrid KEM state for suite 0x0002: holds the ML-KEM-768 private key across
/// the handshake so the decapsulating side can recover the shared secret.
///
/// Wire layout (suite 0x0002, on top of Noise_XXhfs):
/// - msg1 (initiator → responder, cleartext): `e1` = ML-KEM-768 encapsulation
///   key (1184 B), hashed into the transcript by snow.
/// - msg2 (responder → initiator, encrypted): `ekem1` = ML-KEM-768 ciphertext
///   (1088 B); the initiator decapsulates it with the private key from its
///   own `e1` keypair.
///
/// The snow `hfs` state machine places `e1`/`ekem1` and mixes the KEM shared
/// secret into the chaining key via `MixKey`. What snow cannot do is
/// *decapsulate* (its `Kem` trait is `&self` and it keeps no private key), so
/// the engine pairs each handshake with one of these states.
pub struct HybridKemState {
    /// ML-KEM-768 decapsulation key (private), or `None` before generation.
    decap_key: Option<DecapsulationKey>,
}

impl HybridKemState {
    /// Generate a fresh ML-KEM-768 keypair. Returns the state (holding the
    /// private key) and the public encapsulation key.
    pub fn generate() -> Result<(Self, Vec<u8>)> {
        let decap = DecapsulationKey::generate(&ML_KEM_768)
            .map_err(|_| CryptoError::BackendError("ML-KEM-768 keygen failed".into()))?;
        let encap = decap
            .encapsulation_key()
            .map_err(|_| CryptoError::BackendError("ML-KEM-768 encap key failed".into()))?;
        let pk = encap
            .key_bytes()
            .map_err(|_| CryptoError::BackendError("ML-KEM-768 pk serialize failed".into()))?;

        Ok((
            Self {
                decap_key: Some(decap),
            },
            pk.as_ref().to_vec(),
        ))
    }

    /// Encapsulate against a peer's ML-KEM-768 public key. Returns
    /// `(ciphertext, shared_secret)`.
    pub fn encapsulate(peer_pk: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        if peer_pk.len() != ML_KEM_768_PUBLIC_KEY_LEN {
            return Err(CryptoError::InvalidKey);
        }
        let encap_key =
            EncapsulationKey::new(&ML_KEM_768, peer_pk).map_err(|_| CryptoError::InvalidKey)?;
        let (ct, ss) = encap_key
            .encapsulate()
            .map_err(|_| CryptoError::BackendError("ML-KEM-768 encapsulate failed".into()))?;
        Ok((ct.as_ref().to_vec(), Zeroizing::new(ss.as_ref().to_vec())))
    }

    /// Decapsulate a ciphertext with this state's private key.
    pub fn decapsulate(&self, ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let decap = self.decap_key.as_ref().ok_or(CryptoError::InvalidKey)?;
        let ciphertext = aws_lc_rs::kem::Ciphertext::from(ct);
        let ss = decap
            .decapsulate(ciphertext)
            .map_err(|_| CryptoError::DecryptionFailed)?;
        Ok(Zeroizing::new(ss.as_ref().to_vec()))
    }

    /// The public encapsulation key of this state's keypair.
    pub fn public_key(&self) -> Result<Vec<u8>> {
        let decap = self.decap_key.as_ref().ok_or(CryptoError::InvalidKey)?;
        let encap = decap
            .encapsulation_key()
            .map_err(|_| CryptoError::BackendError("ML-KEM-768 encap key failed".into()))?;
        let pk = encap
            .key_bytes()
            .map_err(|_| CryptoError::BackendError("ML-KEM-768 pk serialize failed".into()))?;
        Ok(pk.as_ref().to_vec())
    }
}
