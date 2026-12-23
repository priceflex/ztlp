use crate::error::{CryptoError, Result};
use crate::suite::SigAlg;

// Helper function for ML-DSA-65 signing using aws-lc-rs
#[allow(dead_code)]
fn mldsa65_sign(private_key: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    use aws_lc_rs::signature::{PqdsaKeyPair, ML_DSA_65_SIGNING};

    let key_pair = PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, private_key)
        .map_err(|_| CryptoError::BackendError("Invalid ML-DSA-65 private key".to_string()))?;

    let mut signature = vec![0u8; ML_DSA_65_SIGNING.signature_len()];
    let sig_len = key_pair
        .sign(msg, &mut signature)
        .map_err(|_| CryptoError::BackendError("ML-DSA-65 signing failed".to_string()))?;

    signature.truncate(sig_len);
    Ok(signature)
}

// Helper function for ML-DSA-65 verification using aws-lc-rs
fn mldsa65_verify(public_key: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
    use aws_lc_rs::signature::{UnparsedPublicKey, ML_DSA_65};

    let public_key_obj = UnparsedPublicKey::new(&ML_DSA_65, public_key);

    public_key_obj
        .verify(msg, sig)
        .map_err(|_| CryptoError::SignatureInvalid)
}

/// Hybrid signature algorithm: requires BOTH classical and post-quantum signatures to verify
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HybridSigAlg {
    /// Ed25519 + ML-DSA-65 composite signature
    Ed25519MlDsa65,
    /// ECDSA P-256 + ML-DSA-65 composite signature (FIPS)
    EcdsaP256MlDsa65,
}

impl HybridSigAlg {
    /// Get the classical signature algorithm
    pub fn classical_alg(&self) -> SigAlg {
        match self {
            HybridSigAlg::Ed25519MlDsa65 => SigAlg::Ed25519,
            HybridSigAlg::EcdsaP256MlDsa65 => SigAlg::EcdsaP256Sha256,
        }
    }

    /// Get the post-quantum signature algorithm
    pub fn pq_alg(&self) -> SigAlg {
        SigAlg::MlDsa65
    }

    /// Encode a composite signature: len16 ‖ classical_sig ‖ len16 ‖ pq_sig
    pub fn encode_composite(classical_sig: &[u8], pq_sig: &[u8]) -> Vec<u8> {
        let mut result = Vec::with_capacity(2 + classical_sig.len() + 2 + pq_sig.len());
        result.extend_from_slice(&(classical_sig.len() as u16).to_be_bytes());
        result.extend_from_slice(classical_sig);
        result.extend_from_slice(&(pq_sig.len() as u16).to_be_bytes());
        result.extend_from_slice(pq_sig);
        result
    }

    /// Decode a composite signature into (classical_sig, pq_sig)
    pub fn decode_composite(composite: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        if composite.len() < 4 {
            return Err(CryptoError::InvalidSignature);
        }

        let classical_len = u16::from_be_bytes([composite[0], composite[1]]) as usize;
        if composite.len() < 2 + classical_len {
            return Err(CryptoError::InvalidSignature);
        }

        let classical_sig = composite[2..2 + classical_len].to_vec();

        let pq_offset = 2 + classical_len;
        if composite.len() < pq_offset + 2 {
            return Err(CryptoError::InvalidSignature);
        }

        let pq_len = u16::from_be_bytes([composite[pq_offset], composite[pq_offset + 1]]) as usize;
        if composite.len() < pq_offset + 2 + pq_len {
            return Err(CryptoError::InvalidSignature);
        }

        let pq_sig = composite[pq_offset + 2..pq_offset + 2 + pq_len].to_vec();

        Ok((classical_sig, pq_sig))
    }
}

/// Hybrid signature verifier that requires BOTH classical and PQ signatures to verify
pub struct HybridSigVerifier {
    alg: HybridSigAlg,
    classical_public_key: Vec<u8>,
    pq_public_key: Vec<u8>,
}

impl HybridSigVerifier {
    pub fn new(alg: HybridSigAlg, classical_public_key: Vec<u8>, pq_public_key: Vec<u8>) -> Self {
        Self {
            alg,
            classical_public_key,
            pq_public_key,
        }
    }

    /// Verify a composite signature. Both classical and PQ signatures must verify.
    pub fn verify(&self, msg: &[u8], composite_sig: &[u8]) -> Result<()> {
        let (classical_sig, pq_sig) = HybridSigAlg::decode_composite(composite_sig)?;

        // Verify classical signature
        self.verify_classical(msg, &classical_sig)?;

        // Verify PQ signature
        self.verify_pq(msg, &pq_sig)?;

        Ok(())
    }

    fn verify_classical(&self, msg: &[u8], sig: &[u8]) -> Result<()> {
        match self.alg.classical_alg() {
            SigAlg::Ed25519 => {
                use ed25519_dalek::{Signature, Verifier, VerifyingKey};

                if self.classical_public_key.len() != 32 || sig.len() != 64 {
                    return Err(CryptoError::InvalidKey);
                }

                let verifying_key = VerifyingKey::from_bytes(
                    self.classical_public_key
                        .as_slice()
                        .try_into()
                        .map_err(|_| CryptoError::InvalidKey)?,
                )
                .map_err(|_| CryptoError::InvalidKey)?;

                let signature = Signature::from_bytes(
                    sig.try_into().map_err(|_| CryptoError::InvalidSignature)?,
                );

                verifying_key
                    .verify(msg, &signature)
                    .map_err(|_| CryptoError::SignatureInvalid)
            }
            SigAlg::EcdsaP256Sha256 => {
                use aws_lc_rs::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1};

                let public_key_obj =
                    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &self.classical_public_key);

                public_key_obj
                    .verify(msg, sig)
                    .map_err(|_| CryptoError::SignatureInvalid)
            }
            _ => Err(CryptoError::BackendError(
                "Unsupported classical signature algorithm".to_string(),
            )),
        }
    }

    fn verify_pq(&self, msg: &[u8], sig: &[u8]) -> Result<()> {
        // ML-DSA-65 verification using aws-lc-rs
        mldsa65_verify(&self.pq_public_key, msg, sig)
    }
}

/// Lifecycle policy for suite states
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum LifecycleState {
    /// Suite is experimental, opt-in only
    Experimental = 0,
    /// Suite is active and can be used
    Active = 1,
    /// Suite is preferred over Active suites
    Preferred = 2,
    /// Suite is deprecated, warns and fallback-only
    Deprecated = 3,
    /// Suite is disabled, hard-rejected
    Disabled = 4,
    /// Suite is revoked, hard-rejected
    Revoked = 5,
}

impl LifecycleState {
    /// Check if this state allows negotiation
    pub fn can_negotiate(&self) -> bool {
        matches!(
            self,
            LifecycleState::Experimental | LifecycleState::Active | LifecycleState::Preferred
        )
    }

    /// Check if this state should trigger a warning
    pub fn should_warn(&self) -> bool {
        matches!(self, LifecycleState::Deprecated)
    }

    /// Check if this state should be hard-rejected
    pub fn should_reject(&self) -> bool {
        matches!(self, LifecycleState::Disabled | LifecycleState::Revoked)
    }

    /// Get the priority for negotiation (higher is better)
    pub fn negotiation_priority(&self) -> u8 {
        match self {
            LifecycleState::Preferred => 3,
            LifecycleState::Active => 2,
            LifecycleState::Experimental => 1,
            _ => 0,
        }
    }
}

/// Lifecycle policy enforcement for suites
pub struct LifecyclePolicy {
    states: std::collections::HashMap<u16, LifecycleState>,
}

impl LifecyclePolicy {
    pub fn new() -> Self {
        Self {
            states: std::collections::HashMap::new(),
        }
    }

    /// Set the lifecycle state for a suite
    pub fn set_state(&mut self, suite_id: u16, state: LifecycleState) {
        self.states.insert(suite_id, state);
    }

    /// Get the lifecycle state for a suite (defaults to Active if not set)
    pub fn get_state(&self, suite_id: u16) -> LifecycleState {
        self.states
            .get(&suite_id)
            .copied()
            .unwrap_or(LifecycleState::Active)
    }

    /// Check if a suite can be negotiated
    pub fn can_negotiate(&self, suite_id: u16) -> bool {
        self.get_state(suite_id).can_negotiate()
    }

    /// Check if a suite should trigger a warning
    pub fn should_warn(&self, suite_id: u16) -> bool {
        self.get_state(suite_id).should_warn()
    }

    /// Check if a suite should be hard-rejected
    pub fn should_reject(&self, suite_id: u16) -> bool {
        self.get_state(suite_id).should_reject()
    }

    /// Select the best suite from a list based on lifecycle policy
    /// Preferred wins over Active, Active wins over Experimental
    /// Deprecated and Disabled/Revoked are excluded
    pub fn select_best_suite(&self, candidate_suites: &[u16]) -> Option<u16> {
        candidate_suites
            .iter()
            .filter(|&&id| self.can_negotiate(id))
            .max_by_key(|&&id| {
                let state = self.get_state(id);
                (state.negotiation_priority(), id)
            })
            .copied()
    }

    /// Validate a proposed suite against the policy
    pub fn validate_suite(&self, suite_id: u16) -> Result<()> {
        let state = self.get_state(suite_id);

        if state.should_reject() {
            return Err(CryptoError::BackendError(format!(
                "Suite {:04x} is {:?} and cannot be used",
                suite_id, state
            )));
        }

        Ok(())
    }
}

impl Default for LifecyclePolicy {
    fn default() -> Self {
        Self::new()
    }
}
