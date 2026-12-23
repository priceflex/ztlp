use crate::error::{CryptoError, Result};
use crate::suite::{KeyType, Suite};
use zeroize::Zeroizing;

// Helper function for ECDSA P-256 signing (reused from backend)
fn ecdsa_p256_sign_key_handle(private_key: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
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

/// Algorithm-typed key reference supporting multiple algorithms without exposing raw private key material.
/// Ready to plug in HW-1 TPM/Secure Enclave backends.
pub trait CryptoKeyHandle: Send + Sync {
    /// Get the algorithm type of this key
    fn algorithm(&self) -> KeyType;

    /// Get the public key bytes (safe to expose)
    fn public_key(&self) -> Vec<u8>;

    /// Sign a message (for signature keys only)
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>>;

    /// Perform key agreement (for DH keys only)
    fn agree(&self, peer_public: &[u8]) -> Result<Zeroizing<Vec<u8>>>;

    /// Check if this key supports the given suite
    fn supports_suite(&self, suite: &Suite) -> bool {
        // Default implementation: check if key type matches suite's static key type
        self.algorithm() == suite.static_key
    }

    /// Get the storage backend identifier (File, Tpm, SecureEnclave, Memory)
    fn storage_type(&self) -> KeyStorageType;
}

/// Storage backend type for cryptographic keys
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum KeyStorageType {
    /// Key stored in memory (software)
    Memory,
    /// Key stored in file system
    File,
    /// Key stored in TPM (Trusted Platform Module)
    Tpm,
    /// Key stored in Secure Enclave (Apple)
    SecureEnclave,
    /// Key stored in HSM (Hardware Security Module)
    Hsm,
}

/// Composite key handle for hybrid signatures (e.g., Ed25519 + ML-DSA-65)
pub struct CompositeKeyHandle {
    classical: Box<dyn CryptoKeyHandle>,
    pq: Box<dyn CryptoKeyHandle>,
}

impl CompositeKeyHandle {
    pub fn new(classical: Box<dyn CryptoKeyHandle>, pq: Box<dyn CryptoKeyHandle>) -> Self {
        Self { classical, pq }
    }

    /// Get the classical key handle
    pub fn classical(&self) -> &dyn CryptoKeyHandle {
        self.classical.as_ref()
    }

    /// Get the post-quantum key handle
    pub fn pq(&self) -> &dyn CryptoKeyHandle {
        self.pq.as_ref()
    }
}

impl CryptoKeyHandle for CompositeKeyHandle {
    fn algorithm(&self) -> KeyType {
        // Return the classical algorithm as the primary type
        self.classical.algorithm()
    }

    fn public_key(&self) -> Vec<u8> {
        // Concatenate both public keys for composite representation
        let mut combined = self.classical.public_key();
        combined.extend_from_slice(&self.pq.public_key());
        combined
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>> {
        // Sign with both keys and concatenate signatures
        let classical_sig = self.classical.sign(msg)?;
        let pq_sig = self.pq.sign(msg)?;

        // Format: len16 ‖ classical_sig ‖ len16 ‖ pq_sig
        let mut result = Vec::with_capacity(2 + classical_sig.len() + 2 + pq_sig.len());
        result.extend_from_slice(&(classical_sig.len() as u16).to_be_bytes());
        result.extend_from_slice(&classical_sig);
        result.extend_from_slice(&(pq_sig.len() as u16).to_be_bytes());
        result.extend_from_slice(&pq_sig);

        Ok(result)
    }

    fn agree(&self, _peer_public: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        // Composite keys don't support key agreement directly
        Err(CryptoError::BackendError(
            "Composite key handle does not support key agreement".to_string(),
        ))
    }

    fn supports_suite(&self, suite: &Suite) -> bool {
        // Composite key supports suite if both components support it
        self.classical.supports_suite(suite) || self.pq.supports_suite(suite)
    }

    fn storage_type(&self) -> KeyStorageType {
        // Return the more secure storage type
        let classical_storage = self.classical.storage_type();
        let pq_storage = self.pq.storage_type();

        match (classical_storage, pq_storage) {
            (KeyStorageType::Tpm, _) | (_, KeyStorageType::Tpm) => KeyStorageType::Tpm,
            (KeyStorageType::SecureEnclave, _) | (_, KeyStorageType::SecureEnclave) => {
                KeyStorageType::SecureEnclave
            }
            (KeyStorageType::Hsm, _) | (_, KeyStorageType::Hsm) => KeyStorageType::Hsm,
            _ => KeyStorageType::Memory,
        }
    }
}

/// Software-backed CryptoKeyHandle implementation
pub struct SoftwareCryptoKeyHandle {
    key_type: KeyType,
    public_key: Vec<u8>,
    secret_key: Zeroizing<Vec<u8>>,
}

impl SoftwareCryptoKeyHandle {
    pub fn new(key_type: KeyType, public_key: Vec<u8>, secret_key: Zeroizing<Vec<u8>>) -> Self {
        Self {
            key_type,
            public_key,
            secret_key,
        }
    }
}

impl CryptoKeyHandle for SoftwareCryptoKeyHandle {
    fn algorithm(&self) -> KeyType {
        self.key_type
    }

    fn public_key(&self) -> Vec<u8> {
        self.public_key.clone()
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>> {
        match self.key_type {
            KeyType::Ed25519 => {
                use ed25519_dalek::{Signer, SigningKey};
                let signing_key = SigningKey::from_bytes(
                    self.secret_key
                        .as_slice()
                        .try_into()
                        .map_err(|_| CryptoError::InvalidKey)?,
                );
                let signature = signing_key.sign(msg);
                Ok(signature.to_bytes().to_vec())
            }
            KeyType::EcdsaP256 => {
                // ECDSA P-256 signing using aws-lc-rs
                ecdsa_p256_sign_key_handle(self.secret_key.as_slice(), msg)
            }
            KeyType::MlDsa65 => crate::hybrid_sig::mldsa65_sign(self.secret_key.as_slice(), msg),
            _ => Err(CryptoError::InvalidKey),
        }
    }

    fn agree(&self, _peer_public: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        match self.key_type {
            KeyType::X25519 => {
                // X25519 key agreement would go here
                Err(CryptoError::BackendError(
                    "X25519 key agreement not implemented in SoftwareCryptoKeyHandle".to_string(),
                ))
            }
            _ => Err(CryptoError::InvalidKey),
        }
    }

    fn storage_type(&self) -> KeyStorageType {
        KeyStorageType::Memory
    }
}

impl Drop for SoftwareCryptoKeyHandle {
    fn drop(&mut self) {
        // Zeroize secret key on drop
        for byte in self.secret_key.iter_mut() {
            *byte = 0;
        }
    }
}
