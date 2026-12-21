use crate::backend::Aead;
use crate::error::{CryptoError, Result};
use crate::keys::KeyHandle;
use crate::policy::Policy;
use crate::suite::{Family, SuiteId, SuiteRegistry};
use zeroize::Zeroizing;

pub struct Engine {
    registry: SuiteRegistry,
    policy: Policy,
}

pub struct InitiatorConfig<'a> {
    pub static_key: &'a dyn KeyHandle,
    pub node_id: [u8; 16],
    pub attempt: SuiteId,
    pub peer_known_new: bool,
    pub channel_binding: Option<[u8; 32]>,
}

pub struct ResponderConfig<'a> {
    pub static_key: &'a dyn KeyHandle,
    pub node_id: [u8; 16],
    pub peer_known_new: bool,
    pub channel_binding: Option<[u8; 32]>,
}

pub struct Handshake {
    _engine_phase: u8, // Placeholder for future use
}

pub struct Established {
    pub suite: SuiteId,
    pub peer_static: Vec<u8>,
    pub peer_node_id: [u8; 16],
    pub send: Box<dyn Aead>,
    pub recv: Box<dyn Aead>,
    pub header_auth_send: Box<dyn Aead>,
    pub header_auth_recv: Box<dyn Aead>,
    pub rekey_chain: Zeroizing<[u8; 32]>,
    pub peer_was_legacy: bool,
}

impl Engine {
    pub fn new(registry: SuiteRegistry, policy: Policy) -> Self {
        Self { registry, policy }
    }

    pub fn initiator(&self, cfg: InitiatorConfig<'_>) -> Result<Handshake> {
        // Verify attempt suite is valid
        let _suite = self
            .registry
            .get(cfg.attempt)
            .ok_or(CryptoError::UnsupportedSuite(cfg.attempt.0))?;

        if !self.policy.is_allowed(cfg.attempt) {
            return Err(CryptoError::PolicyViolation(format!(
                "Suite {:#06x} not allowed by policy",
                cfg.attempt.0
            )));
        }

        if !self.policy.is_above_minimum(cfg.attempt) {
            return Err(CryptoError::PolicyViolation(format!(
                "Suite {:#06x} below minimum {:#06x}",
                cfg.attempt.0, self.policy.minimum.0
            )));
        }

        // Return handshake state
        // In real implementation, would initialize snow HandshakeState here
        Ok(Handshake { _engine_phase: 0 })
    }

    pub fn responder(&self, _cfg: ResponderConfig<'_>) -> Result<Handshake> {
        // In real implementation, would parse incoming msg1 and process
        Ok(Handshake { _engine_phase: 0 })
    }

    pub fn sign_record(
        &self,
        suite: SuiteId,
        key: &dyn KeyHandle,
        canonical: &[u8],
    ) -> Result<Vec<u8>> {
        let suite_obj = self
            .registry
            .get(suite)
            .ok_or(CryptoError::UnsupportedSuite(suite.0))?;

        let _backend = self.registry.backend_for(suite)?;

        // Verify key type matches suite
        if key.key_type() != suite_obj.static_key {
            return Err(CryptoError::InvalidKey);
        }

        // Sign using the backend's verify path (signature generation)
        // This is a placeholder - real implementation would call backend sign method
        key.sign(canonical)
    }

    pub fn verify_record(
        &self,
        suite: SuiteId,
        signer: &[u8],
        canonical: &[u8],
        sig: &[u8],
    ) -> Result<()> {
        let suite_obj = self
            .registry
            .get(suite)
            .ok_or(CryptoError::UnsupportedSuite(suite.0))?;

        let _backend = self.registry.backend_for(suite)?;

        // Verify signature using backend
        _backend.verify(suite_obj.record_sig, signer, canonical, sig)
    }

    pub fn token_mac(&self, family: Family, key: &[u8], data: &[u8]) -> [u8; 32] {
        // Use appropriate MAC algorithm for family
        use hmac::Mac;

        match family {
            Family::Default => {
                // HMAC-BLAKE2s
                let mut mac = <hmac::Hmac<blake2::Blake2s256> as Mac>::new_from_slice(key).unwrap();
                mac.update(data);
                let result = mac.finalize().into_bytes();
                let mut output = [0u8; 32];
                output.copy_from_slice(&result.as_ref()[..32]);
                output
            }
            Family::Fips => {
                // HMAC-SHA256
                let mut mac = <hmac::Hmac<sha2::Sha256> as Mac>::new_from_slice(key).unwrap();
                mac.update(data);
                let result = mac.finalize().into_bytes();
                let mut output = [0u8; 32];
                output.copy_from_slice(&result.as_ref()[..32]);
                output
            }
        }
    }
}

impl Handshake {
    pub fn write_message(&mut self, _app_payload: &[u8]) -> Result<Vec<u8>> {
        // Placeholder for actual Noise handshake write
        Err(CryptoError::HandshakeError(
            "Handshake write not yet implemented".to_string(),
        ))
    }

    pub fn read_message(&mut self, _msg: &[u8]) -> Result<Vec<u8>> {
        // Placeholder for actual Noise handshake read
        Err(CryptoError::HandshakeError(
            "Handshake read not yet implemented".to_string(),
        ))
    }

    pub fn finish(self) -> Result<Established> {
        // Placeholder for extracting transport keys
        Err(CryptoError::HandshakeError(
            "Handshake finish not yet implemented".to_string(),
        ))
    }
}
