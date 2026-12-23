use thiserror::Error;

#[derive(Error, Debug)]
pub enum CryptoError {
    #[error("Unsupported suite: {0:#06x}")]
    UnsupportedSuite(u16),

    #[error("Unsupported algorithm: {0}")]
    UnsupportedAlgorithm(String),

    #[error("Policy violation: {0}")]
    PolicyViolation(String),

    #[error("Downgrade detected")]
    DowngradeDetected,

    #[error("Invalid key")]
    InvalidKey,

    #[error("Decryption failed")]
    DecryptionFailed,

    #[error("Signature invalid")]
    SignatureInvalid,

    #[error("Invalid signature format")]
    InvalidSignature,

    #[error("Handshake error: {0}")]
    HandshakeError(String),

    #[error("TLV error: {0}")]
    TlvError(String),

    #[error("Backend error: {0}")]
    BackendError(String),
}

pub type Result<T> = std::result::Result<T, CryptoError>;
