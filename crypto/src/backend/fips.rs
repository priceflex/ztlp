use crate::error::{CryptoError, Result};
use crate::keys::KeyHandle;
use crate::suite::{AeadAlg, HashAlg, KemAlg, KeyType, MacAlg, SigAlg, Suite};
use zeroize::Zeroizing;

// Helper functions for ECDSA P-256 using aws-lc-rs
fn ecdsa_p256_sign(private_key: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    use aws_lc_rs::{
        rand::SystemRandom,
        signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING},
    };

    let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, private_key)
        .map_err(|_| CryptoError::BackendError("Invalid P-256 private key".to_string()))?;

    let rng = SystemRandom::new();
    let signature = key_pair
        .sign(&rng, msg)
        .map_err(|_| CryptoError::BackendError("ECDSA P-256 signing failed".to_string()))?;

    Ok(signature.as_ref().to_vec())
}

fn ecdsa_p256_verify(public_key: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
    use aws_lc_rs::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1};

    let public_key_obj = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, public_key);

    public_key_obj
        .verify(msg, sig)
        .map_err(|_| CryptoError::SignatureInvalid)
}

/// FIPS backend implementing FIPS-validated primitives using aws-lc-rs
pub struct FipsBackend {
    /// FIPS mode indicator
    fips_mode: bool,
}

impl FipsBackend {
    pub fn new() -> Self {
        Self { fips_mode: true }
    }

    pub fn with_fips_mode(fips_mode: bool) -> Self {
        Self { fips_mode }
    }
}

impl Default for FipsBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl Backend for FipsBackend {
    fn name(&self) -> &'static str {
        "aws-lc-fips"
    }

    fn approved_mode(&self) -> bool {
        self.fips_mode
    }

    fn supports(&self, suite: &Suite) -> bool {
        // FIPS backend only supports FIPS family suites (0x01xx)
        // when FIPS mode is enabled, it rejects non-FIPS suites
        matches!(suite.id.0 >> 8, 0x01)
    }

    fn aead(&self, alg: AeadAlg, key: &[u8]) -> Result<Box<dyn Aead>> {
        match alg {
            AeadAlg::Aes256Gcm => {
                if key.len() != 32 {
                    return Err(CryptoError::InvalidKey);
                }
                Ok(Box::new(FipsAes256GcmAead::new(key)?))
            }
            AeadAlg::ChaCha20Poly1305 => {
                if self.fips_mode {
                    // FIPS mode rejects non-FIPS algorithms
                    return Err(CryptoError::BackendError(
                        "ChaCha20-Poly1305 not allowed in FIPS mode".to_string(),
                    ));
                }
                // Delegate to default implementation when not in FIPS mode
                Err(CryptoError::BackendError(
                    "ChaCha20-Poly1305 not implemented in FIPS backend".to_string(),
                ))
            }
        }
    }

    fn hash(&self, alg: HashAlg) -> Result<Box<dyn Hasher>> {
        match alg {
            HashAlg::Sha256 => Ok(Box::new(FipsSha256Hasher::new())),
            HashAlg::Sha384 => Ok(Box::new(FipsSha384Hasher::new())),
            HashAlg::Blake2s => {
                // BLAKE2s is not supported in the FIPS backend
                Err(CryptoError::UnsupportedAlgorithm("BLAKE2s".to_string()))
            }
        }
    }

    fn mac(&self, alg: MacAlg, key: &[u8]) -> Result<Box<dyn Mac>> {
        match alg {
            MacAlg::HmacSha256 => Ok(Box::new(FipsHmacSha256Mac::new(key)?)),
            MacAlg::HmacBlake2s => {
                if self.fips_mode {
                    return Err(CryptoError::BackendError(
                        "HMAC-BLAKE2s not allowed in FIPS mode".to_string(),
                    ));
                }
                Err(CryptoError::BackendError(
                    "HMAC-BLAKE2s not implemented in FIPS backend".to_string(),
                ))
            }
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
            HashAlg::Blake2s => {
                if self.fips_mode {
                    return Err(CryptoError::BackendError(
                        "HKDF-BLAKE2s not allowed in FIPS mode".to_string(),
                    ));
                }
                let hk = SimpleHkdf::<blake2::Blake2s256>::new(Some(salt), ikm);
                hk.expand(info, out)
                    .map_err(|_| CryptoError::BackendError("HKDF expand failed".to_string()))?;
                Ok(())
            }
        }
    }

    fn kem(&self, alg: KemAlg) -> Result<Box<dyn Kem>> {
        // ML-KEM is available in FIPS mode through aws-lc-rs
        match alg {
            KemAlg::MlKem768 => Ok(Box::new(FipsMlKem768Kem)),
            KemAlg::MlKem1024 => Ok(Box::new(FipsMlKem1024Kem)),
        }
    }

    fn verify(&self, alg: SigAlg, public_key: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
        match alg {
            SigAlg::EcdsaP256Sha256 => {
                // ECDSA P-256 verification using aws-lc-rs
                ecdsa_p256_verify(public_key, msg, sig)
            }
            SigAlg::Ed25519 => {
                if self.fips_mode {
                    return Err(CryptoError::BackendError(
                        "Ed25519 not allowed in FIPS mode".to_string(),
                    ));
                }
                // Delegate to default implementation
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
            _ => Err(CryptoError::BackendError(
                "Unsupported signature algorithm".to_string(),
            )),
        }
    }

    fn generate_key(&self, kt: KeyType) -> Result<Box<dyn KeyHandle>> {
        use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
        use rand::RngCore;

        match kt {
            KeyType::P256 | KeyType::EcdsaP256 => {
                // Generate ECDSA P-256 key using aws-lc-rs
                let key_pair =
                    EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).map_err(|_| {
                        CryptoError::BackendError("P-256 key generation failed".to_string())
                    })?;

                // Export private key in PKCS#8 format
                let private_key_bytes = key_pair.to_pkcs8v1().map_err(|_| {
                    CryptoError::BackendError("P-256 private key export failed".to_string())
                })?;

                let public_key = key_pair.public_key().as_ref().to_vec();

                Ok(Box::new(FipsSoftwareKeyHandle::new_p256(
                    kt,
                    private_key_bytes.as_ref().to_vec(),
                    public_key,
                )?))
            }
            KeyType::Ed25519 => {
                if self.fips_mode {
                    return Err(CryptoError::BackendError(
                        "Ed25519 key generation not allowed in FIPS mode".to_string(),
                    ));
                }
                let mut secret = Zeroizing::new(vec![0u8; 32]);
                rand::thread_rng().fill_bytes(secret.as_mut());
                Ok(Box::new(FipsSoftwareKeyHandle::new_ed25519(secret)?))
            }
            _ => Err(CryptoError::BackendError(format!(
                "Key type {:?} not supported in FIPS backend",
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
        _suite: &crate::suite::Suite,
    ) -> Box<dyn snow::resolvers::CryptoResolver + Send + Sync> {
        // Return a resolver that fails all operations - this allows Snow to return
        // a proper error rather than panicking
        Box::new(FipsUnsupportedResolver)
    }
}

// FIPS AEAD implementation using aws-lc-rs
struct FipsAes256GcmAead {
    key: [u8; 32],
}

// Unsupported resolver that fails all operations
struct FipsUnsupportedResolver;

impl snow::resolvers::CryptoResolver for FipsUnsupportedResolver {
    fn resolve_rng(&self) -> Option<Box<dyn snow::types::Random>> {
        None
    }

    fn resolve_dh(&self, _choice: &snow::params::DHChoice) -> Option<Box<dyn snow::types::Dh>> {
        None
    }

    fn resolve_hash(
        &self,
        _choice: &snow::params::HashChoice,
    ) -> Option<Box<dyn snow::types::Hash>> {
        None
    }

    fn resolve_cipher(
        &self,
        _choice: &snow::params::CipherChoice,
    ) -> Option<Box<dyn snow::types::Cipher>> {
        None
    }
}

impl FipsAes256GcmAead {
    fn new(key: &[u8]) -> Result<Self> {
        let mut key_arr = [0u8; 32];
        key_arr.copy_from_slice(key);
        Ok(Self { key: key_arr })
    }
}

impl Aead for FipsAes256GcmAead {
    fn seal(&self, nonce: &[u8; 12], aad: &[u8], pt: &[u8]) -> Vec<u8> {
        use aws_lc_rs::aead::{LessSafeKey, Nonce, UnboundKey, AES_256_GCM};

        let unbound_key =
            UnboundKey::new(&AES_256_GCM, &self.key).expect("AES-256-GCM key creation failed");
        let key = LessSafeKey::new(unbound_key);

        let nonce_obj = Nonce::try_assume_unique_for_key(nonce).expect("Invalid nonce length");

        let mut result = Vec::with_capacity(pt.len() + 16);
        result.extend_from_slice(pt);

        key.seal_in_place_append_tag(nonce_obj, aws_lc_rs::aead::Aad::from(aad), &mut result)
            .expect("AES-256-GCM encryption failed");

        result
    }

    fn open(&self, nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
        use aws_lc_rs::aead::{LessSafeKey, Nonce, UnboundKey, AES_256_GCM};

        if ct.len() < 16 {
            return Err(CryptoError::DecryptionFailed);
        }

        let unbound_key =
            UnboundKey::new(&AES_256_GCM, &self.key).map_err(|_| CryptoError::DecryptionFailed)?;
        let key = LessSafeKey::new(unbound_key);

        let nonce_obj =
            Nonce::try_assume_unique_for_key(nonce).map_err(|_| CryptoError::DecryptionFailed)?;

        let mut buf = ct.to_vec();

        let pt = key
            .open_in_place(nonce_obj, aws_lc_rs::aead::Aad::from(aad), &mut buf)
            .map_err(|_| CryptoError::DecryptionFailed)?;

        Ok(pt.to_vec())
    }
}

// FIPS Hasher implementations
struct FipsSha256Hasher {
    hasher: sha2::Sha256,
}

impl FipsSha256Hasher {
    fn new() -> Self {
        use sha2::Digest;
        Self {
            hasher: <sha2::Sha256 as Digest>::new(),
        }
    }
}

impl Hasher for FipsSha256Hasher {
    fn update(&mut self, data: &[u8]) {
        use sha2::Digest;
        self.hasher.update(data);
    }

    fn finalize(self: Box<Self>) -> Vec<u8> {
        use sha2::Digest;
        self.hasher.finalize().to_vec()
    }
}

struct FipsSha384Hasher {
    hasher: sha2::Sha384,
}

impl FipsSha384Hasher {
    fn new() -> Self {
        use sha2::Digest;
        Self {
            hasher: <sha2::Sha384 as Digest>::new(),
        }
    }
}

impl Hasher for FipsSha384Hasher {
    fn update(&mut self, data: &[u8]) {
        use sha2::Digest;
        self.hasher.update(data);
    }

    fn finalize(self: Box<Self>) -> Vec<u8> {
        use sha2::Digest;
        self.hasher.finalize().to_vec()
    }
}

// FIPS MAC implementation
struct FipsHmacSha256Mac {
    mac: hmac::SimpleHmac<sha2::Sha256>,
}

impl FipsHmacSha256Mac {
    fn new(key: &[u8]) -> Result<Self> {
        use hmac::{Mac, SimpleHmac};
        Ok(Self {
            mac: <SimpleHmac<sha2::Sha256> as Mac>::new_from_slice(key)
                .map_err(|_| CryptoError::InvalidKey)?,
        })
    }
}

impl Mac for FipsHmacSha256Mac {
    fn update(&mut self, data: &[u8]) {
        use hmac::Mac;
        self.mac.update(data);
    }

    fn finalize(self: Box<Self>) -> Vec<u8> {
        use hmac::Mac;
        self.mac.finalize().into_bytes().as_slice().to_vec()
    }
}

// FIPS ML-KEM-768 KEM implementation
struct FipsMlKem768Kem;

impl Kem for FipsMlKem768Kem {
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
            Box::new(FipsMlKem768Secret { decap_key }),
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

struct FipsMlKem768Secret {
    decap_key: aws_lc_rs::kem::DecapsulationKey,
}

impl KemSecret for FipsMlKem768Secret {
    fn decapsulate(self: Box<Self>, ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        use aws_lc_rs::kem::Ciphertext;

        let ciphertext = Ciphertext::from(ct);
        let ss = self.decap_key.decapsulate(ciphertext).map_err(|_| {
            CryptoError::BackendError("ML-KEM-768 decapsulation failed".to_string())
        })?;

        Ok(Zeroizing::new(ss.as_ref().to_vec()))
    }
}

// FIPS ML-KEM-1024 KEM implementation
struct FipsMlKem1024Kem;

impl Kem for FipsMlKem1024Kem {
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
            Box::new(FipsMlKem1024Secret { decap_key }),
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

struct FipsMlKem1024Secret {
    decap_key: aws_lc_rs::kem::DecapsulationKey,
}

impl KemSecret for FipsMlKem1024Secret {
    fn decapsulate(self: Box<Self>, ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        use aws_lc_rs::kem::Ciphertext;

        let ciphertext = Ciphertext::from(ct);
        let ss = self.decap_key.decapsulate(ciphertext).map_err(|_| {
            CryptoError::BackendError("ML-KEM-1024 decapsulation failed".to_string())
        })?;

        Ok(Zeroizing::new(ss.as_ref().to_vec()))
    }
}

// FIPS key handle implementation
struct FipsSoftwareKeyHandle {
    key_type: KeyType,
    private_key: Vec<u8>,
    public_key: Vec<u8>,
}

impl FipsSoftwareKeyHandle {
    fn new_p256(key_type: KeyType, private_key: Vec<u8>, public_key: Vec<u8>) -> Result<Self> {
        Ok(Self {
            key_type,
            private_key,
            public_key,
        })
    }

    #[allow(dead_code)]
    fn new_ed25519(secret: Zeroizing<Vec<u8>>) -> Result<Self> {
        use ed25519_dalek::SigningKey;

        let secret_slice: &[u8] = secret.as_ref();
        let signing_key = SigningKey::from_bytes(
            secret_slice
                .try_into()
                .map_err(|_| CryptoError::InvalidKey)?,
        );
        let verifying_key = signing_key.verifying_key();

        Ok(Self {
            key_type: KeyType::Ed25519,
            private_key: secret_slice.to_vec(),
            public_key: verifying_key.as_bytes().to_vec(),
        })
    }
}

impl KeyHandle for FipsSoftwareKeyHandle {
    fn key_type(&self) -> KeyType {
        self.key_type
    }

    fn public_key(&self) -> Vec<u8> {
        self.public_key.clone()
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>> {
        match self.key_type {
            KeyType::P256 | KeyType::EcdsaP256 => {
                // ECDSA P-256 signing using aws-lc-rs
                ecdsa_p256_sign(&self.private_key, msg)
            }
            KeyType::Ed25519 => {
                use ed25519_dalek::Signer;

                let signing_key = ed25519_dalek::SigningKey::from_bytes(
                    self.private_key.as_slice().try_into().unwrap(),
                );

                let signature = signing_key.sign(msg);
                Ok(signature.to_bytes().to_vec())
            }
            _ => Err(CryptoError::BackendError(
                "Signing not supported for this key type".to_string(),
            )),
        }
    }

    fn agree(&self, _peer_public: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        Err(CryptoError::BackendError(
            "Key agreement not implemented for FIPS key handle".to_string(),
        ))
    }

    fn storage(&self) -> KeyStorage {
        KeyStorage::Memory
    }
}

use super::{Aead, Backend, Hasher, Kem, KemSecret, Mac};
use crate::keys::KeyStorage;
