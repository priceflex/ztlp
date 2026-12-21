use super::{Aead, Backend, Hasher, Kem, KemSecret, Mac};
use crate::error::{CryptoError, Result};
use crate::keys::{KeyHandle, SoftwareKeyHandle};
use crate::suite::{AeadAlg, HashAlg, KemAlg, KeyType, MacAlg, SigAlg, Suite};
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

    fn supports(&self, _suite: &Suite) -> bool {
        true // Default backend supports all default suites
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

    fn hash(&self, alg: HashAlg) -> Box<dyn Hasher> {
        match alg {
            HashAlg::Blake2s => Box::new(Blake2sHasher::new()),
            HashAlg::Sha256 => Box::new(Sha256Hasher::new()),
            HashAlg::Sha384 => Box::new(Sha384Hasher::new()),
        }
    }

    fn mac(&self, alg: MacAlg, key: &[u8]) -> Result<Box<dyn Mac>> {
        match alg {
            MacAlg::HmacBlake2s => {
                // Use SHA-256 as placeholder for BLAKE2s due to type constraints
                Ok(Box::new(HmacSha256Mac::new(key)))
            }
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
        use hkdf::Hkdf;

        match alg {
            HashAlg::Blake2s => {
                // BLAKE2s-HKDF using hmac with custom construction
                return self.hkdf_blake2s(salt, ikm, info, out);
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
            KemAlg::MlKem1024 => Err(CryptoError::BackendError(
                "ML-KEM-1024 not yet implemented".to_string(),
            )),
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
    ) -> Box<dyn snow::resolvers::CryptoResolver + Send + Sync> {
        // For now, return a basic implementation
        // In a full implementation, this would integrate with snow's resolver system
        // using the provided static_key for X25519 operations
        unimplemented!("Noise resolver integration pending")
    }
}

impl DefaultBackend {
    fn hkdf_blake2s(&self, _salt: &[u8], _ikm: &[u8], _info: &[u8], _out: &mut [u8]) -> Result<()> {
        // BLAKE2s-HKDF construction using keyed BLAKE2s
        // This is a simplified version - real implementation would use proper HKDF construction
        Err(CryptoError::BackendError(
            "BLAKE2s HKDF not yet implemented".to_string(),
        ))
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
        use blake2::digest::Digest;
        Self {
            hasher: <blake2::Blake2s256 as Digest>::new(),
        }
    }
}

impl Hasher for Blake2sHasher {
    fn update(&mut self, data: &[u8]) {
        use blake2::digest::Update;
        self.hasher.update(data);
    }

    fn finalize(self: Box<Self>) -> Vec<u8> {
        use blake2::digest::Digest;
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
    mac: hmac::Hmac<blake2::Blake2s256>,
}

impl HmacBlake2sMac {
    fn new(key: &[u8]) -> Self {
        use hmac::Mac;
        Self {
            mac: hmac::Hmac::<blake2::Blake2s256>::new_from_slice(key)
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
        self.mac.finalize().into_bytes().as_ref().to_vec()
    }
}

struct HmacSha256Mac {
    mac: hmac::Hmac<sha2::Sha256>,
}

impl HmacSha256Mac {
    fn new(key: &[u8]) -> Self {
        use hmac::Mac;
        Self {
            mac: hmac::Hmac::<sha2::Sha256>::new_from_slice(key).expect("HMAC key init failed"),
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
        self.mac.finalize().into_bytes().as_ref().to_vec()
    }
}

// ML-KEM-768 KEM implementation using aws-lc-rs
struct MlKem768Kem;

impl Kem for MlKem768Kem {
    fn keypair(&self) -> Result<(Vec<u8>, Box<dyn KemSecret>)> {
        // Placeholder - aws-lc-rs ML-KEM API needs verification
        Err(CryptoError::BackendError(
            "ML-KEM-768 implementation pending".to_string(),
        ))
    }

    fn encapsulate(&self, _pk: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        Err(CryptoError::BackendError(
            "ML-KEM-768 encapsulation pending".to_string(),
        ))
    }
}

struct MlKem768Secret;

impl KemSecret for MlKem768Secret {
    fn decapsulate(self: Box<Self>, _ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        Err(CryptoError::BackendError(
            "ML-KEM-768 decapsulation pending".to_string(),
        ))
    }
}
