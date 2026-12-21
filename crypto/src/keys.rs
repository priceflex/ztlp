use crate::error::{CryptoError, Result};
use crate::suite::KeyType;
use zeroize::Zeroizing;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum KeyStorage {
    File,
    Tpm,
    SecureEnclave,
    Memory,
}

pub trait KeyHandle: Send + Sync {
    fn key_type(&self) -> KeyType;
    fn public_key(&self) -> Vec<u8>;
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>>;
    fn agree(&self, peer_public: &[u8]) -> Result<Zeroizing<Vec<u8>>>;
    fn storage(&self) -> KeyStorage;
}

/// Software-backed key handle for X25519 and Ed25519
pub struct SoftwareKeyHandle {
    key_type: KeyType,
    public_key: Vec<u8>,
    secret_key: Zeroizing<Vec<u8>>,
    storage: KeyStorage,
}

impl SoftwareKeyHandle {
    pub fn new_x25519(secret: Zeroizing<Vec<u8>>) -> Result<Self> {
        if secret.len() != 32 {
            return Err(CryptoError::InvalidKey);
        }

        // Derive public key from secret - placeholder
        // Real implementation would use x25519-dalek or curve25519-dalek
        let public_key = secret.as_slice().to_vec(); // Temporary

        Ok(Self {
            key_type: KeyType::X25519,
            public_key,
            secret_key: secret,
            storage: KeyStorage::Memory,
        })
    }

    pub fn new_ed25519(secret: Zeroizing<Vec<u8>>) -> Result<Self> {
        if secret.len() != 32 {
            return Err(CryptoError::InvalidKey);
        }

        // Derive public key from secret using ed25519-dalek
        use ed25519_dalek::SigningKey;
        let signing_key = SigningKey::from_bytes(&secret.as_slice().try_into().unwrap());
        let verifying_key = signing_key.verifying_key();

        Ok(Self {
            key_type: KeyType::Ed25519,
            public_key: verifying_key.as_bytes().to_vec(),
            secret_key: secret,
            storage: KeyStorage::Memory,
        })
    }
}

impl KeyHandle for SoftwareKeyHandle {
    fn key_type(&self) -> KeyType {
        self.key_type
    }

    fn public_key(&self) -> Vec<u8> {
        self.public_key.clone()
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>> {
        match self.key_type {
            KeyType::Ed25519 => {
                use ed25519_dalek::{Signature, Signer, SigningKey};
                let signing_key =
                    SigningKey::from_bytes(&self.secret_key.as_slice().try_into().unwrap());
                let signature: Signature = signing_key.sign(msg);
                Ok(signature.to_bytes().to_vec())
            }
            _ => Err(CryptoError::InvalidKey),
        }
    }

    fn agree(&self, _peer_public: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        match self.key_type {
            KeyType::X25519 => {
                // X25519 DH - placeholder for now
                Err(CryptoError::BackendError(
                    "X25519 agree pending".to_string(),
                ))
            }
            _ => Err(CryptoError::InvalidKey),
        }
    }

    fn storage(&self) -> KeyStorage {
        self.storage
    }
}

impl Drop for SoftwareKeyHandle {
    fn drop(&mut self) {
        // Zeroize secret key on drop
        for byte in self.secret_key.iter_mut() {
            *byte = 0;
        }
    }
}
