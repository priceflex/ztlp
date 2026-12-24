use crate::backend::{Aead, Backend};
use crate::error::{CryptoError, Result};
use crate::hybrid_sig::LifecyclePolicy;
use crate::keys::KeyHandle;
use crate::negotiation::{Ack, Offer};
use crate::policy::Policy;
use crate::suite::{AeadAlg, Family, HashAlg, KeyType, SigAlg, SuiteId, SuiteRegistry};
use std::sync::Arc;
use zeroize::Zeroizing;

/// Engine for performing suite negotiation, record signing/verification, and token MACs.
pub struct Engine {
    registry: SuiteRegistry,
    policy: Policy,
    lifecycle_policy: LifecyclePolicy,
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
    /// The suite this responder instance will run. The caller selects it to
    /// match the suite it is willing to negotiate (e.g. `DEFAULT_CLASSIC` or
    /// the hybrid `DEFAULT_HYBRID_KEX`); the engine still enforces policy
    /// (allowed/minimum/revoked) and the registry's backend support before
    /// building the handshake.
    pub suite: SuiteId,
    pub peer_known_new: bool,
    pub channel_binding: Option<[u8; 32]>,
}

pub struct Handshake {
    backend: Arc<dyn Backend>,
    aead_alg: AeadAlg,
    suite_id: SuiteId,
    suite_legacy_derivation: bool,
    suite_hash_alg: HashAlg,
    policy_minimum: SuiteId,
    policy_allowed: Vec<SuiteId>,
    noise_hs: snow::HandshakeState,
    node_id: [u8; 16],
    peer_node_id: [u8; 16],
    peer_known_new: bool,
    send_offer: bool,
    offer: Option<Offer>,
    sent_offer_hash: Option<Vec<u8>>,
    peer_was_legacy: bool,
    phase: u8,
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
    /// Full Noise handshake transcript hash (PQ-6: PQ-6 transcript binding —
    /// the negotiated-suite Offer/Ack and the whole handshake transcript are
    /// committed to this value; both peers derive the identical bytes).
    pub handshake_hash: Vec<u8>,
    /// Directional transport keys (MAJ[8]: preserved for session state).
    /// send_key encrypts outbound, recv_key decrypts inbound.
    pub send_key: [u8; 32],
    pub recv_key: [u8; 32],
    /// Separate directional header-authentication keys derived via labelled
    /// HKDF (`ztlp-header-auth-v1`) for non-legacy suites.
    pub send_header_key: [u8; 32],
    pub recv_header_key: [u8; 32],
}

impl Engine {
    pub fn new(registry: SuiteRegistry, policy: Policy) -> Self {
        Self {
            registry,
            policy,
            lifecycle_policy: LifecyclePolicy::new(),
        }
    }

    pub fn new_with_lifecycle(
        registry: SuiteRegistry,
        policy: Policy,
        lifecycle_policy: LifecyclePolicy,
    ) -> Self {
        Self {
            registry,
            policy,
            lifecycle_policy,
        }
    }

    pub fn registry(&self) -> &SuiteRegistry {
        &self.registry
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    pub fn lifecycle_policy(&self) -> &LifecyclePolicy {
        &self.lifecycle_policy
    }

    pub fn lifecycle_policy_mut(&mut self) -> &mut LifecyclePolicy {
        &mut self.lifecycle_policy
    }

    /// Snapshot the policy-allowed suite list, excluding policy-revoked suites,
    /// lifecycle-rejected suites (Disabled/Revoked), and suites whose backend
    /// cannot construct a Noise handshake for the suite's pattern, so unusable
    /// suites are never advertised in SuiteOffer/SuiteAck.
    fn advertised_allowed(&self) -> Vec<SuiteId> {
        self.policy
            .allowed
            .iter()
            .copied()
            .filter(|s| {
                if self.policy.revoked.contains(s) || self.lifecycle_policy.should_reject(s.0) {
                    return false;
                }
                let Some(suite) = self.registry.get(*s) else {
                    return false;
                };
                let Ok(backend) = self.registry.backend_for(*s) else {
                    return false;
                };
                let Ok(params) = suite.noise_pattern.parse::<snow::params::NoiseParams>() else {
                    return false;
                };
                let resolver = backend.noise_resolver(None, suite);
                resolver.resolve_dh(&params.dh).is_some()
                    && resolver.resolve_cipher(&params.cipher).is_some()
                    && resolver.resolve_hash(&params.hash).is_some()
            })
            .collect()
    }

    pub fn initiator(&self, cfg: InitiatorConfig<'_>) -> Result<Handshake> {
        let suite = self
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

        // Enforce lifecycle policy before building handshake
        self.lifecycle_policy.validate_suite(cfg.attempt.0)?;

        let backend = Arc::clone(self.registry.backend_for(cfg.attempt)?);
        let aead_alg = suite.aead;
        let suite_legacy_derivation = suite.legacy_derivation;
        let suite_hash_alg = suite.hash;

        let params: snow::params::NoiseParams = suite
            .noise_pattern
            .parse()
            .map_err(|e| CryptoError::HandshakeError(format!("Invalid Noise pattern: {}", e)))?;

        let local_private = cfg
            .static_key
            .export_private_key()
            .ok_or(CryptoError::InvalidKey)?;

        let builder = snow::Builder::with_resolver(params, backend.noise_resolver(None, suite))
            .local_private_key(&local_private)
            .map_err(|e| CryptoError::HandshakeError(format!("Failed to set local key: {}", e)))?;

        // Enforce channel_binding with domain-separated prologue if provided
        let mut builder = builder;
        let prologue_data;
        if let Some(ref cb) = cfg.channel_binding {
            prologue_data = {
                let mut p = Vec::with_capacity(11 + 32);
                p.extend_from_slice(b"ztlp-cb-v1:");
                p.extend_from_slice(cb);
                p
            };
            builder = builder.prologue(&prologue_data).map_err(|e| {
                CryptoError::HandshakeError(format!("Failed to set prologue: {}", e))
            })?;
        }

        let noise_hs = builder.build_initiator().map_err(|e| {
            CryptoError::HandshakeError(format!("Failed to build initiator: {}", e))
        })?;

        Ok(Handshake {
            backend,
            aead_alg,
            suite_id: cfg.attempt,
            suite_legacy_derivation,
            suite_hash_alg,
            policy_minimum: self.policy.minimum,
            policy_allowed: self.advertised_allowed(),
            noise_hs,
            node_id: cfg.node_id,
            peer_node_id: [0u8; 16],
            peer_known_new: cfg.peer_known_new,
            send_offer: true,
            offer: None,
            sent_offer_hash: None,
            peer_was_legacy: false,
            phase: 0,
        })
    }

    pub fn responder(&self, cfg: ResponderConfig<'_>) -> Result<Handshake> {
        let suite_id = cfg.suite;
        let suite = self
            .registry
            .get(suite_id)
            .ok_or(CryptoError::UnsupportedSuite(suite_id.0))?;

        // Enforce policy BEFORE building the responder handshake
        if !self.policy.is_allowed(suite_id) {
            return Err(CryptoError::PolicyViolation(format!(
                "Suite {:#06x} not allowed by policy",
                suite_id.0
            )));
        }

        if !self.policy.is_above_minimum(suite_id) {
            return Err(CryptoError::PolicyViolation(format!(
                "Suite {:#06x} below minimum {:#06x}",
                suite_id.0, self.policy.minimum.0
            )));
        }

        // Enforce lifecycle policy before building handshake
        self.lifecycle_policy.validate_suite(suite_id.0)?;

        let backend = Arc::clone(self.registry.backend_for(suite_id)?);
        let aead_alg = suite.aead;
        let suite_legacy_derivation = suite.legacy_derivation;
        let suite_hash_alg = suite.hash;

        let params: snow::params::NoiseParams = suite
            .noise_pattern
            .parse()
            .map_err(|e| CryptoError::HandshakeError(format!("Invalid Noise pattern: {}", e)))?;

        let local_private = cfg
            .static_key
            .export_private_key()
            .ok_or(CryptoError::InvalidKey)?;

        let builder = snow::Builder::with_resolver(params, backend.noise_resolver(None, suite))
            .local_private_key(&local_private)
            .map_err(|e| CryptoError::HandshakeError(format!("Failed to set local key: {}", e)))?;

        // Enforce channel_binding with domain-separated prologue if provided
        let mut builder = builder;
        let prologue_data;
        if let Some(ref cb) = cfg.channel_binding {
            prologue_data = {
                let mut p = Vec::with_capacity(11 + 32);
                p.extend_from_slice(b"ztlp-cb-v1:");
                p.extend_from_slice(cb);
                p
            };
            builder = builder.prologue(&prologue_data).map_err(|e| {
                CryptoError::HandshakeError(format!("Failed to set prologue: {}", e))
            })?;
        }

        let noise_hs = builder.build_responder().map_err(|e| {
            CryptoError::HandshakeError(format!("Failed to build responder: {}", e))
        })?;

        Ok(Handshake {
            backend,
            aead_alg,
            suite_id,
            suite_legacy_derivation,
            suite_hash_alg,
            policy_minimum: self.policy.minimum,
            policy_allowed: self.advertised_allowed(),
            noise_hs,
            node_id: cfg.node_id,
            peer_node_id: [0u8; 16],
            peer_known_new: cfg.peer_known_new,
            send_offer: true,
            offer: None,
            sent_offer_hash: None,
            peer_was_legacy: false,
            phase: 0,
        })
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

        let expected_key_type = match suite_obj.record_sig {
            SigAlg::Ed25519 => KeyType::Ed25519,
            SigAlg::EcdsaP256Sha256 => KeyType::EcdsaP256,
            SigAlg::MlDsa65 => KeyType::MlDsa65,
            SigAlg::MlDsa87 => KeyType::MlDsa87,
            SigAlg::SlhDsaSha2_128s => KeyType::SlhDsaSha2_128s,
            SigAlg::Composite(_) => key.key_type(),
        };

        if key.key_type() != expected_key_type {
            return Err(CryptoError::InvalidKey);
        }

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

        let backend = self.registry.backend_for(suite)?;
        backend.verify(suite_obj.record_sig, signer, canonical, sig)
    }

    pub fn token_mac(&self, family: Family, key: &[u8], data: &[u8]) -> [u8; 32] {
        use hmac::Mac;

        match family {
            Family::Default => {
                let mut mac = <hmac::SimpleHmac<blake2::Blake2s256> as Mac>::new_from_slice(key)
                    .expect("HMAC accepts any key length");
                mac.update(data);
                let result = mac.finalize().into_bytes();
                let mut output = [0u8; 32];
                output.copy_from_slice(&result.as_slice()[..32]);
                output
            }
            Family::Fips => {
                let mut mac = <hmac::Hmac<sha2::Sha256> as Mac>::new_from_slice(key)
                    .expect("HMAC accepts any key length");
                mac.update(data);
                let result = mac.finalize().into_bytes();
                let mut output = [0u8; 32];
                output.copy_from_slice(&result.as_slice()[..32]);
                output
            }
        }
    }
}

impl Handshake {
    /// Disable sending an Offer TLV (for testing legacy-peer interoperability).
    pub fn set_legacy_mode(&mut self, legacy: bool) {
        self.send_offer = !legacy;
    }

    pub fn write_message(&mut self, app_payload: &[u8]) -> Result<Vec<u8>> {
        // Noise_XX Message 1 (Initiator -> Responder): node_id + optional Offer TLV + app_payload
        if self.phase == 0 && self.noise_hs.is_initiator() {
            let mut payload = Vec::new();
            payload.extend_from_slice(&self.node_id);

            if self.send_offer {
                let offer = Offer::new(self.policy_allowed.clone());
                // Encode first to catch oversized suite lists early
                let encoded_offer = offer.try_encode()?;
                // Compute transcript hash on the encoded bytes
                self.sent_offer_hash = {
                    use blake2::{Blake2s256, Digest};
                    let mut hasher = Blake2s256::new();
                    hasher.update(&encoded_offer);
                    Some(hasher.finalize().to_vec())
                };
                payload.extend_from_slice(&encoded_offer);
                self.offer = Some(offer);
            }
            payload.extend_from_slice(app_payload);

            let mut msg = vec![0u8; 65535];
            let len = self
                .noise_hs
                .write_message(&payload, &mut msg)
                .map_err(|e| CryptoError::HandshakeError(format!("Write msg1 failed: {}", e)))?;

            self.phase = 1;
            return Ok(msg[..len].to_vec());
        }

        // Noise_XX Message 2 (Responder -> Initiator): node_id + optional Ack TLV + app_payload
        if self.phase == 1 && !self.noise_hs.is_initiator() {
            let mut payload = Vec::new();
            payload.extend_from_slice(&self.node_id);

            if !self.peer_was_legacy {
                let ack = Ack::new(
                    self.suite_id,
                    self.policy_allowed.clone(),
                    self.policy_minimum,
                );
                payload.extend_from_slice(&ack.try_encode()?);
            }
            payload.extend_from_slice(app_payload);

            let mut msg = vec![0u8; 65535];
            let len = self
                .noise_hs
                .write_message(&payload, &mut msg)
                .map_err(|e| CryptoError::HandshakeError(format!("Write msg2 failed: {}", e)))?;

            self.phase = 2;
            return Ok(msg[..len].to_vec());
        }

        // Noise_XX Message 3 (Initiator -> Responder): app_payload
        if self.phase == 2 && self.noise_hs.is_initiator() {
            let mut msg = vec![0u8; 65535];
            let len = self
                .noise_hs
                .write_message(app_payload, &mut msg)
                .map_err(|e| CryptoError::HandshakeError(format!("Write msg3 failed: {}", e)))?;

            self.phase = 3;
            return Ok(msg[..len].to_vec());
        }

        Err(CryptoError::HandshakeError(format!(
            "Invalid handshake write state (phase={}, initiator={})",
            self.phase,
            self.noise_hs.is_initiator()
        )))
    }

    pub fn read_message(&mut self, msg: &[u8]) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; 65535];
        let len = self
            .noise_hs
            .read_message(msg, &mut buf)
            .map_err(|e| CryptoError::HandshakeError(format!("Read failed: {}", e)))?;

        let payload = &buf[..len];

        // Noise_XX Message 1 (Responder reads Initiator's node_id + optional Offer TLV)
        if self.phase == 0 && !self.noise_hs.is_initiator() {
            if payload.len() < 16 {
                return Err(CryptoError::HandshakeError(
                    "Payload too short for node_id".to_string(),
                ));
            }

            let (node_id, rest) = payload.split_at(16);
            self.peer_node_id.copy_from_slice(node_id);

            if let Ok((offer, consumed)) = Offer::decode(rest) {
                if !offer.suites.contains(&self.suite_id) {
                    return Err(CryptoError::PolicyViolation(format!(
                        "Peer Offer does not include suite {:#06x}",
                        self.suite_id.0
                    )));
                }
                self.offer = Some(offer);
                self.peer_was_legacy = false;
                self.phase = 1;
                return Ok(rest[consumed..].to_vec());
            } else {
                // No Offer TLV present — legacy peer
                self.peer_was_legacy = true;
                if self.peer_known_new || self.policy_minimum > SuiteId::DEFAULT_CLASSIC {
                    return Err(CryptoError::DowngradeDetected);
                }
                self.phase = 1;
                return Ok(rest.to_vec());
            }
        }

        // Noise_XX Message 2 (Initiator reads Responder's node_id + optional Ack TLV)
        if self.phase == 1 && self.noise_hs.is_initiator() {
            if payload.len() < 16 {
                return Err(CryptoError::HandshakeError(
                    "Payload too short for node_id".to_string(),
                ));
            }

            let (node_id, rest) = payload.split_at(16);
            self.peer_node_id.copy_from_slice(node_id);

            if let Ok((ack, consumed)) = Ack::decode(rest) {
                if ack.chosen != self.suite_id {
                    return Err(CryptoError::PolicyViolation(format!(
                        "Responder chose {} but we expected {}",
                        ack.chosen.0, self.suite_id.0
                    )));
                }
                if ack.chosen < self.policy_minimum {
                    return Err(CryptoError::DowngradeDetected);
                }
                if !self.policy_allowed.contains(&ack.chosen) {
                    return Err(CryptoError::PolicyViolation(format!(
                        "Responder chose disallowed suite {:#06x}",
                        ack.chosen.0
                    )));
                }
                // Check if both peers support a strictly higher suite than ack.chosen
                if let Some(ref sent_offer) = self.offer {
                    let higher_common = sent_offer
                        .suites
                        .iter()
                        .any(|s| *s > ack.chosen && ack.suites.contains(s));
                    if higher_common {
                        return Err(CryptoError::DowngradeDetected);
                    }
                }
                self.peer_was_legacy = false;
                self.phase = 2;
                return Ok(rest[consumed..].to_vec());
            } else {
                // No Ack TLV present — legacy responder
                self.peer_was_legacy = true;
                if self.peer_known_new || self.policy_minimum > SuiteId::DEFAULT_CLASSIC {
                    return Err(CryptoError::DowngradeDetected);
                }
                self.phase = 2;
                return Ok(rest.to_vec());
            }
        }

        // Noise_XX Message 3 (Responder reads Initiator's final message)
        if self.phase == 2 && !self.noise_hs.is_initiator() {
            self.phase = 3;
            return Ok(payload.to_vec());
        }

        Err(CryptoError::HandshakeError(format!(
            "Invalid handshake read state (phase={}, initiator={})",
            self.phase,
            self.noise_hs.is_initiator()
        )))
    }

    /// PQ-6: the negotiated suite + the full Noise handshake transcript hash
    /// of this (possibly still in-progress) handshake. Both peers derive the
    /// identical transcript bytes for an untampered handshake; comparing them
    /// after `finish()` proves the Offer/Ack negotiation was not modified in
    /// transit (transcript binding).
    pub fn negotiated(&self) -> Result<(SuiteId, Vec<u8>)> {
        Ok((self.suite_id, self.noise_hs.get_handshake_hash().to_vec()))
    }

    pub fn finish(mut self) -> Result<Established> {
        if !self.noise_hs.is_handshake_finished() {
            return Err(CryptoError::HandshakeError(
                "Handshake not complete".to_string(),
            ));
        }

        let is_initiator = self.noise_hs.is_initiator();

        let peer_static = self
            .noise_hs
            .get_remote_static()
            .map(|s| s.to_vec())
            .unwrap_or_default();

        let hs_hash = self.noise_hs.get_handshake_hash();
        let mut rekey_chain = Zeroizing::new([0u8; 32]);
        let copy_len = hs_hash.len().min(32);
        rekey_chain[..copy_len].copy_from_slice(&hs_hash[..copy_len]);
        let handshake_hash = hs_hash.to_vec();

        // Extract directional transport keys: c1 = Initiator->Responder, c2 = Responder->Initiator
        let (c1, c2) = self.noise_hs.dangerously_get_raw_split();
        let (send_key, recv_key) = if is_initiator { (c1, c2) } else { (c2, c1) };

        let send = self.backend.aead(self.aead_alg, &send_key).map_err(|e| {
            CryptoError::HandshakeError(format!("Failed to create send AEAD: {}", e))
        })?;

        let recv = self.backend.aead(self.aead_alg, &recv_key).map_err(|e| {
            CryptoError::HandshakeError(format!("Failed to create recv AEAD: {}", e))
        })?;

        // Header-auth key derivation (CWE-323 fix): the data AEADs and the
        // header-auth AEADs must never share a key. For suites with
        // `legacy_derivation` (0x0001), header-auth keeps reusing the transport
        // keys for wire compatibility. For all other suites, derive separate
        // header-auth keys with labelled HKDF from the split outputs.
        //
        // Both peers apply the same direction-invariant label to their own
        // (send_key, recv_key), so initiator's header-auth-send key equals
        // responder's header-auth-recv key and vice versa.
        let mut header_auth_send_key: Vec<u8>;
        let mut header_auth_recv_key: Vec<u8>;
        if self.suite_legacy_derivation {
            // Legacy suites: header-auth reuses the transport AEAD keys.
            header_auth_send_key = send_key.to_vec();
            header_auth_recv_key = recv_key.to_vec();
        } else {
            // Direction-invariant label: both peers apply the same label to
            // their own (send_key, recv_key), so initiator's header-auth-send
            // key equals responder's header-auth-recv key and vice versa.
            header_auth_send_key = vec![0u8; 32];
            header_auth_recv_key = vec![0u8; 32];
            self.backend
                .hkdf(
                    self.suite_hash_alg,
                    &[],
                    &send_key,
                    b"ztlp-header-auth-v1",
                    &mut header_auth_send_key[..],
                )
                .map_err(|e| {
                    CryptoError::HandshakeError(format!(
                        "Failed to derive header-auth send key: {}",
                        e
                    ))
                })?;
            self.backend
                .hkdf(
                    self.suite_hash_alg,
                    &[],
                    &recv_key,
                    b"ztlp-header-auth-v1",
                    &mut header_auth_recv_key[..],
                )
                .map_err(|e| {
                    CryptoError::HandshakeError(format!(
                        "Failed to derive header-auth recv key: {}",
                        e
                    ))
                })?;
        }

        let header_auth_send = self
            .backend
            .aead(self.aead_alg, &header_auth_send_key)
            .map_err(|e| {
                CryptoError::HandshakeError(format!("Failed to create header auth send: {}", e))
            })?;

        let header_auth_recv = self
            .backend
            .aead(self.aead_alg, &header_auth_recv_key)
            .map_err(|e| {
                CryptoError::HandshakeError(format!("Failed to create header auth recv: {}", e))
            })?;

        let mut send_header_key = [0u8; 32];
        let mut recv_header_key = [0u8; 32];
        if header_auth_send_key.len() != 32 || header_auth_recv_key.len() != 32 {
            return Err(CryptoError::HandshakeError(
                "derived header-auth key must be 32 bytes".to_string(),
            ));
        }
        send_header_key.copy_from_slice(&header_auth_send_key);
        recv_header_key.copy_from_slice(&header_auth_recv_key);

        Ok(Established {
            suite: self.suite_id,
            peer_static,
            peer_node_id: self.peer_node_id,
            send,
            recv,
            header_auth_send,
            header_auth_recv,
            rekey_chain,
            peer_was_legacy: self.peer_was_legacy,
            handshake_hash,
            send_key,
            recv_key,
            send_header_key,
            recv_header_key,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::DefaultBackend;
    use crate::hybrid_sig::{LifecyclePolicy, LifecycleState};
    use crate::keys::SoftwareKeyHandle;
    use zeroize::Zeroizing;

    #[test]
    fn advertised_allowed_excludes_lifecycle_disabled_and_revoked_suites() {
        let registry = SuiteRegistry::builtin(Some(Arc::new(DefaultBackend)), None);
        let policy = Policy::new(
            vec![SuiteId(0x0001), SuiteId(0x0002), SuiteId(0x0003)],
            SuiteId(0x0001),
        );

        // Set up lifecycle policy: 0x0002=Disabled, 0x0003=Revoked, 0x0001 remains Active
        let mut lifecycle = LifecyclePolicy::new();
        lifecycle.set_state(0x0002, LifecycleState::Disabled);
        lifecycle.set_state(0x0003, LifecycleState::Revoked);

        let engine = Engine::new_with_lifecycle(registry, policy, lifecycle);

        // advertised_allowed() should only include 0x0001
        let advertised = engine.advertised_allowed();
        assert_eq!(advertised.len(), 1);
        assert!(advertised.contains(&SuiteId(0x0001)));
        assert!(!advertised.contains(&SuiteId(0x0002)));
        assert!(!advertised.contains(&SuiteId(0x0003)));
    }

    #[test]
    fn initiator_and_responder_offer_and_ack_exclude_lifecycle_disabled() {
        let registry = SuiteRegistry::builtin(Some(Arc::new(DefaultBackend)), None);
        let policy = Policy::new(vec![SuiteId(0x0001), SuiteId(0x0002)], SuiteId(0x0001));

        let mut lifecycle = LifecyclePolicy::new();
        lifecycle.set_state(0x0002, LifecycleState::Disabled);

        let engine = Engine::new_with_lifecycle(registry, policy, lifecycle);

        let init_key = SoftwareKeyHandle::new_x25519(Zeroizing::new(vec![0x11u8; 32])).unwrap();
        let resp_key = SoftwareKeyHandle::new_x25519(Zeroizing::new(vec![0x22u8; 32])).unwrap();

        // Initiator: try suite 0x0001 (allowed), 0x0002 should be filtered from offer
        let init_hs = engine
            .initiator(InitiatorConfig {
                static_key: &init_key,
                node_id: [0xAAu8; 16],
                attempt: SuiteId(0x0001),
                peer_known_new: true,
                channel_binding: None,
            })
            .unwrap();
        assert_eq!(init_hs.policy_allowed.len(), 1);
        assert!(init_hs.policy_allowed.contains(&SuiteId(0x0001)));
        assert!(!init_hs.policy_allowed.contains(&SuiteId(0x0002)));

        // Responder: suite_id is always DEFAULT_CLASSIC (0x0001), policy_allowed excludes 0x0002
        let resp_hs = engine
            .responder(ResponderConfig {
                static_key: &resp_key,
                node_id: [0xBBu8; 16],
                peer_known_new: true,
                channel_binding: None,
                suite: SuiteId(0x0001),
            })
            .unwrap();
        assert_eq!(resp_hs.policy_allowed.len(), 1);
        assert!(resp_hs.policy_allowed.contains(&SuiteId(0x0001)));
        assert!(!resp_hs.policy_allowed.contains(&SuiteId(0x0002)));
    }
}

#[cfg(test)]
mod disabled_suite_handshake_tests {
    use super::*;
    use crate::backend::DefaultBackend;
    use crate::hybrid_sig::{LifecyclePolicy, LifecycleState};
    use crate::keys::SoftwareKeyHandle;
    use zeroize::Zeroizing;

    /// Reproduce the CodeRabbit remark scenario: allowed=[1,2], 2=Disabled,
    /// attempt=1. The disabled suite 2 must be filtered from BOTH advertised
    /// lists so the handshake on suite 1 succeeds (no false DowngradeDetected).
    #[test]
    fn handshake_succeeds_when_higher_suite_is_disabled() {
        let registry = SuiteRegistry::builtin(Some(Arc::new(DefaultBackend)), None);
        let policy = Policy::new(vec![SuiteId(0x0001), SuiteId(0x0002)], SuiteId(0x0001));
        let mut lifecycle = LifecyclePolicy::new();
        lifecycle.set_state(0x0002, LifecycleState::Disabled);

        let engine = Engine::new_with_lifecycle(registry, policy, lifecycle);

        let init_key = SoftwareKeyHandle::new_x25519(Zeroizing::new(vec![0x11u8; 32])).unwrap();
        let resp_key = SoftwareKeyHandle::new_x25519(Zeroizing::new(vec![0x22u8; 32])).unwrap();

        let mut initiator = engine
            .initiator(InitiatorConfig {
                static_key: &init_key,
                node_id: [0xAAu8; 16],
                attempt: SuiteId(0x0001),
                peer_known_new: true,
                channel_binding: None,
            })
            .unwrap();

        let mut responder = engine
            .responder(ResponderConfig {
                static_key: &resp_key,
                node_id: [0xBBu8; 16],
                peer_known_new: true,
                channel_binding: None,
                suite: SuiteId(0x0001),
            })
            .unwrap();

        let m1 = initiator.write_message(b"hello").unwrap();
        responder.read_message(&m1).unwrap();
        let m2 = responder.write_message(b"world").unwrap();
        initiator.read_message(&m2).unwrap();
        let m3 = initiator.write_message(b"done").unwrap();
        responder.read_message(&m3).unwrap();

        let est = initiator.finish().unwrap();
        assert_eq!(est.suite, SuiteId(0x0001));
    }
}
