use crate::error::{CryptoError, Result};
use crate::keys::KeyHandle;
use crate::suite::{AeadAlg, HashAlg, KemAlg, KeyType, MacAlg, SigAlg, Suite, SuiteId};
use zeroize::Zeroizing;

/// Default backend implementing all primitives using RustCrypto crates + aws-lc-rs for ML-KEM
pub struct DefaultBackend;

impl Backend for DefaultBackend {
    fn name(&self) -> &'static str {
        "default"
    }

    fn approved_mode(&self) -> bool {
        false // Not FIPS-approved
    }

    fn supports(&self, suite: &Suite) -> bool {
        // S2: DEFAULT_CLASSIC (0x0001) and the hybrid PQ suite
        // DEFAULT_HYBRID_KEX (0x0002, X25519 + ML-KEM-768 over Noise_XXhfs)
        // are both supported. The hybrid suite is Experimental by default
        // (opt-in via policy); FIPS suites require a FIPS backend.
        matches!(
            suite.id,
            SuiteId::DEFAULT_CLASSIC | SuiteId::DEFAULT_HYBRID_KEX
        )
    }

    fn aead(&self, alg: AeadAlg, key: &[u8]) -> Result<Box<dyn Aead>> {
        match alg {
            AeadAlg::ChaCha20Poly1305 => {
                if key.len() != 32 {
                    return Err(CryptoError::InvalidKey);
                }
                Ok(Box::new(ChaCha20Poly1305Aead::new(key)))
            }
            AeadAlg::Aes256Gcm => {
                if key.len() != 32 {
                    return Err(CryptoError::InvalidKey);
                }
                Ok(Box::new(Aes256GcmAead::new(key)))
            }
        }
    }

    fn hash(&self, alg: HashAlg) -> Result<Box<dyn Hasher>> {
        match alg {
            HashAlg::Blake2s => Ok(Box::new(Blake2sHasher::new())),
            HashAlg::Sha256 => Ok(Box::new(Sha256Hasher::new())),
            HashAlg::Sha384 => Ok(Box::new(Sha384Hasher::new())),
        }
    }

    fn mac(&self, alg: MacAlg, key: &[u8]) -> Result<Box<dyn Mac>> {
        match alg {
            MacAlg::HmacBlake2s => Ok(Box::new(HmacBlake2sMac::new(key))),
            MacAlg::HmacSha256 => Ok(Box::new(HmacSha256Mac::new(key))),
        }
    }

    fn hkdf(
        &self,
        alg: HashAlg,
        salt: &[u8],
        ikm: &[u8],
        info: &[u8],
        out: &mut [u8],
    ) -> Result<()> {
        use hkdf::{Hkdf, SimpleHkdf};

        match alg {
            HashAlg::Blake2s => {
                let hk = SimpleHkdf::<blake2::Blake2s256>::new(Some(salt), ikm);
                hk.expand(info, out)
                    .map_err(|_| CryptoError::BackendError("HKDF expand failed".to_string()))?;
                Ok(())
            }
            HashAlg::Sha256 => {
                let hk = Hkdf::<sha2::Sha256>::new(Some(salt), ikm);
                hk.expand(info, out)
                    .map_err(|_| CryptoError::BackendError("HKDF expand failed".to_string()))?;
                Ok(())
            }
            HashAlg::Sha384 => {
                let hk = Hkdf::<sha2::Sha384>::new(Some(salt), ikm);
                hk.expand(info, out)
                    .map_err(|_| CryptoError::BackendError("HKDF expand failed".to_string()))?;
                Ok(())
            }
        }
    }

    fn kem(&self, alg: KemAlg) -> Result<Box<dyn Kem>> {
        match alg {
            KemAlg::MlKem768 => Ok(Box::new(MlKem768Kem)),
            KemAlg::MlKem1024 => Ok(Box::new(MlKem1024Kem)),
        }
    }

    fn verify(&self, alg: SigAlg, public_key: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
        match alg {
            SigAlg::Ed25519 => {
                use ed25519_dalek::{Signature, Verifier, VerifyingKey};

                if public_key.len() != 32 || sig.len() != 64 {
                    return Err(CryptoError::InvalidKey);
                }

                let verifying_key = VerifyingKey::from_bytes(public_key.try_into().unwrap())
                    .map_err(|_| CryptoError::InvalidKey)?;

                let signature = Signature::from_bytes(sig.try_into().unwrap());

                verifying_key
                    .verify(msg, &signature)
                    .map_err(|_| CryptoError::SignatureInvalid)
            }
            SigAlg::EcdsaP256Sha256 => {
                // P-256 verification using aws-lc-rs would go here
                Err(CryptoError::BackendError(
                    "ECDSA P-256 not yet implemented".to_string(),
                ))
            }
            _ => Err(CryptoError::BackendError(
                "Unsupported signature algorithm".to_string(),
            )),
        }
    }

    fn generate_key(&self, kt: KeyType) -> Result<Box<dyn KeyHandle>> {
        use rand::RngCore;

        match kt {
            KeyType::X25519 => {
                let mut secret = Zeroizing::new(vec![0u8; 32]);
                rand::thread_rng().fill_bytes(secret.as_mut());
                Ok(Box::new(SoftwareKeyHandle::new_x25519(secret)?))
            }
            KeyType::Ed25519 => {
                let mut secret = Zeroizing::new(vec![0u8; 32]);
                rand::thread_rng().fill_bytes(secret.as_mut());
                Ok(Box::new(SoftwareKeyHandle::new_ed25519(secret)?))
            }
            _ => Err(CryptoError::BackendError(format!(
                "Key type {:?} not supported",
                kt
            ))),
        }
    }

    fn fill_random(&self, out: &mut [u8]) -> Result<()> {
        use rand::RngCore;
        rand::thread_rng().fill_bytes(out);
        Ok(())
    }

    fn noise_resolver(
        &self,
        _static_key: Option<&dyn KeyHandle>,
        suite: &Suite,
    ) -> Box<dyn snow::resolvers::CryptoResolver + Send + Sync> {
        // Hybrid PQ suites (e.g. 0x0002, X25519 + ML-KEM-768) route the hfs
        // KEM choice to our aws-lc-rs ML-KEM-768 implementation instead of
        // snow's pre-standard Kyber1024; all other primitives still delegate
        // to snow's DefaultResolver. Classic suites use the stock resolver.
        if suite.kem.is_some() {
            Box::new(crate::hybrid_kem::MlKemResolver::new())
        } else {
            Box::new(snow::resolvers::DefaultResolver)
        }
    }
}

// AEAD implementations
struct ChaCha20Poly1305Aead {
    key: [u8; 32],
}

impl ChaCha20Poly1305Aead {
    fn new(key: &[u8]) -> Self {
        let mut key_arr = [0u8; 32];
        key_arr.copy_from_slice(key);
        Self { key: key_arr }
    }
}

impl Aead for ChaCha20Poly1305Aead {
    fn seal(&self, nonce: &[u8; 12], aad: &[u8], pt: &[u8]) -> Vec<u8> {
        use chacha20poly1305::{
            aead::{Aead as _, KeyInit},
            ChaCha20Poly1305, Nonce,
        };

        let cipher = ChaCha20Poly1305::new(self.key.as_ref().into());
        let nonce_obj = Nonce::from_slice(nonce);
        let payload = chacha20poly1305::aead::Payload { msg: pt, aad };

        cipher
            .encrypt(nonce_obj, payload)
            .expect("Encryption failed")
    }

    fn open(&self, nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
        use chacha20poly1305::{
            aead::{Aead as _, KeyInit},
            ChaCha20Poly1305, Nonce,
        };

        let cipher = ChaCha20Poly1305::new(self.key.as_ref().into());
        let nonce_obj = Nonce::from_slice(nonce);
        let payload = chacha20poly1305::aead::Payload { msg: ct, aad };

        cipher
            .decrypt(nonce_obj, payload)
            .map_err(|_| CryptoError::DecryptionFailed)
    }
}

struct Aes256GcmAead {
    key: [u8; 32],
}

impl Aes256GcmAead {
    fn new(key: &[u8]) -> Self {
        let mut key_arr = [0u8; 32];
        key_arr.copy_from_slice(key);
        Self { key: key_arr }
    }
}

impl Aead for Aes256GcmAead {
    fn seal(&self, nonce: &[u8; 12], aad: &[u8], pt: &[u8]) -> Vec<u8> {
        use aes_gcm::{
            aead::{Aead as _, KeyInit},
            Aes256Gcm, Nonce,
        };

        let cipher = Aes256Gcm::new(self.key.as_ref().into());
        let nonce_obj = Nonce::from_slice(nonce);
        let payload = aes_gcm::aead::Payload { msg: pt, aad };

        cipher
            .encrypt(nonce_obj, payload)
            .expect("Encryption failed")
    }

    fn open(&self, nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
        use aes_gcm::{
            aead::{Aead as _, KeyInit},
            Aes256Gcm, Nonce,
        };

        let cipher = Aes256Gcm::new(self.key.as_ref().into());
        let nonce_obj = Nonce::from_slice(nonce);
        let payload = aes_gcm::aead::Payload { msg: ct, aad };

        cipher
            .decrypt(nonce_obj, payload)
            .map_err(|_| CryptoError::DecryptionFailed)
    }
}

// Hasher implementations
struct Blake2sHasher {
    hasher: blake2::Blake2s256,
}

impl Blake2sHasher {
    fn new() -> Self {
        use blake2::Digest;
        Self {
            hasher: <blake2::Blake2s256 as Digest>::new(),
        }
    }
}

impl Hasher for Blake2sHasher {
    fn update(&mut self, data: &[u8]) {
        use blake2::Digest;
        self.hasher.update(data);
    }

    fn finalize(self: Box<Self>) -> Vec<u8> {
        use blake2::Digest;
        self.hasher.finalize().to_vec()
    }
}

struct Sha256Hasher {
    hasher: sha2::Sha256,
}

impl Sha256Hasher {
    fn new() -> Self {
        use sha2::Digest;
        Self {
            hasher: <sha2::Sha256 as Digest>::new(),
        }
    }
}

impl Hasher for Sha256Hasher {
    fn update(&mut self, data: &[u8]) {
        use sha2::Digest;
        self.hasher.update(data);
    }

    fn finalize(self: Box<Self>) -> Vec<u8> {
        use sha2::Digest;
        self.hasher.finalize().to_vec()
    }
}

struct Sha384Hasher {
    hasher: sha2::Sha384,
}

impl Sha384Hasher {
    fn new() -> Self {
        use sha2::Digest;
        Self {
            hasher: <sha2::Sha384 as Digest>::new(),
        }
    }
}

impl Hasher for Sha384Hasher {
    fn update(&mut self, data: &[u8]) {
        use sha2::Digest;
        self.hasher.update(data);
    }

    fn finalize(self: Box<Self>) -> Vec<u8> {
        use sha2::Digest;
        self.hasher.finalize().to_vec()
    }
}

// MAC implementations
struct HmacBlake2sMac {
    mac: hmac::SimpleHmac<blake2::Blake2s256>,
}

impl HmacBlake2sMac {
    fn new(key: &[u8]) -> Self {
        use hmac::{Mac, SimpleHmac};
        Self {
            mac: <SimpleHmac<blake2::Blake2s256> as Mac>::new_from_slice(key)
                .expect("HMAC key init failed"),
        }
    }
}

impl Mac for HmacBlake2sMac {
    fn update(&mut self, data: &[u8]) {
        use hmac::Mac;
        self.mac.update(data);
    }

    fn finalize(self: Box<Self>) -> Vec<u8> {
        use hmac::Mac;
        let result = self.mac.finalize().into_bytes();
        result.as_slice().to_vec()
    }
}

struct HmacSha256Mac {
    mac: hmac::SimpleHmac<sha2::Sha256>,
}

impl HmacSha256Mac {
    fn new(key: &[u8]) -> Self {
        use hmac::{Mac, SimpleHmac};
        Self {
            mac: <SimpleHmac<sha2::Sha256> as Mac>::new_from_slice(key)
                .expect("HMAC key init failed"),
        }
    }
}

impl Mac for HmacSha256Mac {
    fn update(&mut self, data: &[u8]) {
        use hmac::Mac;
        self.mac.update(data);
    }

    fn finalize(self: Box<Self>) -> Vec<u8> {
        use hmac::Mac;
        self.mac.finalize().into_bytes().as_slice().to_vec()
    }
}

// ML-KEM-768 KEM implementation using aws-lc-rs
struct MlKem768Kem;

impl Kem for MlKem768Kem {
    fn keypair(&self) -> Result<(Vec<u8>, Box<dyn KemSecret>)> {
        use aws_lc_rs::kem::{DecapsulationKey, ML_KEM_768};

        let decap_key = DecapsulationKey::generate(&ML_KEM_768)
            .map_err(|_| CryptoError::BackendError("ML-KEM-768 keygen failed".to_string()))?;

        let encap_key = decap_key.encapsulation_key().map_err(|_| {
            CryptoError::BackendError("ML-KEM-768 encapsulation key failed".to_string())
        })?;

        let pk_bytes = encap_key.key_bytes().map_err(|_| {
            CryptoError::BackendError("ML-KEM-768 public key serialization failed".to_string())
        })?;

        Ok((
            pk_bytes.as_ref().to_vec(),
            Box::new(MlKem768Secret { decap_key }),
        ))
    }

    fn encapsulate(&self, pk: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        use aws_lc_rs::kem::{EncapsulationKey, ML_KEM_768};

        let encap_key = EncapsulationKey::new(&ML_KEM_768, pk)
            .map_err(|_| CryptoError::BackendError("ML-KEM-768 invalid public key".to_string()))?;

        let (ct, ss) = encap_key.encapsulate().map_err(|_| {
            CryptoError::BackendError("ML-KEM-768 encapsulation failed".to_string())
        })?;

        Ok((ct.as_ref().to_vec(), Zeroizing::new(ss.as_ref().to_vec())))
    }
}

struct MlKem768Secret {
    decap_key: aws_lc_rs::kem::DecapsulationKey,
}

impl KemSecret for MlKem768Secret {
    fn decapsulate(self: Box<Self>, ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        use aws_lc_rs::kem::Ciphertext;

        let ciphertext = Ciphertext::from(ct);
        let ss = self.decap_key.decapsulate(ciphertext).map_err(|_| {
            CryptoError::BackendError("ML-KEM-768 decapsulation failed".to_string())
        })?;

        Ok(Zeroizing::new(ss.as_ref().to_vec()))
    }
}

// ML-KEM-1024 KEM implementation using aws-lc-rs
struct MlKem1024Kem;

impl Kem for MlKem1024Kem {
    fn keypair(&self) -> Result<(Vec<u8>, Box<dyn KemSecret>)> {
        use aws_lc_rs::kem::{DecapsulationKey, ML_KEM_1024};

        let decap_key = DecapsulationKey::generate(&ML_KEM_1024)
            .map_err(|_| CryptoError::BackendError("ML-KEM-1024 keygen failed".to_string()))?;

        let encap_key = decap_key.encapsulation_key().map_err(|_| {
            CryptoError::BackendError("ML-KEM-1024 encapsulation key failed".to_string())
        })?;

        let pk_bytes = encap_key.key_bytes().map_err(|_| {
            CryptoError::BackendError("ML-KEM-1024 public key serialization failed".to_string())
        })?;

        Ok((
            pk_bytes.as_ref().to_vec(),
            Box::new(MlKem1024Secret { decap_key }),
        ))
    }

    fn encapsulate(&self, pk: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        use aws_lc_rs::kem::{EncapsulationKey, ML_KEM_1024};

        let encap_key = EncapsulationKey::new(&ML_KEM_1024, pk)
            .map_err(|_| CryptoError::BackendError("ML-KEM-1024 invalid public key".to_string()))?;

        let (ct, ss) = encap_key.encapsulate().map_err(|_| {
            CryptoError::BackendError("ML-KEM-1024 encapsulation failed".to_string())
        })?;

        Ok((ct.as_ref().to_vec(), Zeroizing::new(ss.as_ref().to_vec())))
    }
}

struct MlKem1024Secret {
    decap_key: aws_lc_rs::kem::DecapsulationKey,
}

impl KemSecret for MlKem1024Secret {
    fn decapsulate(self: Box<Self>, ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        use aws_lc_rs::kem::Ciphertext;

        let ciphertext = Ciphertext::from(ct);
        let ss = self.decap_key.decapsulate(ciphertext).map_err(|_| {
            CryptoError::BackendError("ML-KEM-1024 decapsulation failed".to_string())
        })?;

        Ok(Zeroizing::new(ss.as_ref().to_vec()))
    }
}

use super::{Aead, Backend, Hasher, Kem, KemSecret, Mac};
use crate::keys::SoftwareKeyHandle;
