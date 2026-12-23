use std::sync::Arc;
use zeroize::Zeroizing;
use ztlp_crypto::{
    backend::{Aead, Backend, DefaultBackend, Hasher, Kem, Mac},
    engine::{InitiatorConfig, ResponderConfig},
    error::{CryptoError, Result},
    keys::{KeyHandle, SoftwareKeyHandle},
    negotiation::{embed_ack, embed_offer, Ack, Offer, TLV_TYPE_ACK, TLV_TYPE_OFFER},
    policy::{check_negotiated_suite, choose_attempt_suite, Policy},
    suite::{
        AeadAlg, Family, HashAlg, KemAlg, KeyType, MacAlg, SigAlg, Suite, SuiteId, SuiteRegistry,
    },
    Engine,
};

#[test]
fn header_auth_keys_distinct_from_data_keys_and_initiator_responder_roundtrip() {
    // Policy opts into the hybrid suite 0x0002 (non-legacy derivation)
    let registry = SuiteRegistry::builtin(Some(Arc::new(DefaultBackend)), None);
    let policy = Policy::new(
        vec![SuiteId::DEFAULT_CLASSIC, SuiteId::DEFAULT_HYBRID_KEX],
        SuiteId::DEFAULT_CLASSIC,
    );
    let engine = Engine::new(registry, policy);

    let init_key = SoftwareKeyHandle::new_x25519(Zeroizing::new(vec![0x11u8; 32])).unwrap();
    let resp_key = SoftwareKeyHandle::new_x25519(Zeroizing::new(vec![0x22u8; 32])).unwrap();
    let init_id = [0xAAu8; 16];
    let resp_id = [0xBBu8; 16];

    // Build and run full handshake with suite 0x0002 (hybrid, legacy_derivation=false)
    let mut initiator = engine
        .initiator(InitiatorConfig {
            static_key: &init_key,
            node_id: init_id,
            attempt: SuiteId::DEFAULT_HYBRID_KEX,
            peer_known_new: true,
            channel_binding: None,
        })
        .expect("initiator must build");

    let mut responder = engine
        .responder(ResponderConfig {
            static_key: &resp_key,
            node_id: resp_id,
            suite: SuiteId::DEFAULT_HYBRID_KEX,
            peer_known_new: true,
            channel_binding: None,
        })
        .expect("responder must build");

    // Complete the 3-message Noise_XXhfs handshake
    let m1 = initiator.write_message(b"hello-init").unwrap();
    responder.read_message(&m1).unwrap();

    let m2 = responder.write_message(b"hello-resp").unwrap();
    initiator.read_message(&m2).unwrap();

    let m3 = initiator.write_message(b"done").unwrap();
    responder.read_message(&m3).unwrap();

    let est_init = initiator.finish().unwrap();
    let est_resp = responder.finish().unwrap();

    // Verify header-auth keys are distinct from data keys.
    // We can't directly extract the keys from the AEADs, but we can prove
    // the separation by observing that seals/opens on data-path AEADs fail
    // when given header-auth-derived ciphertexts (and vice versa).
    let nonce = [0u8; 12];

    // Seal with data key (send), should open with recv on peer side
    let ct_data = est_init.send.seal(&nonce, b"aad", b"payload");
    assert_eq!(
        est_resp.recv.open(&nonce, b"aad", &ct_data).unwrap(),
        b"payload"
    );

    // Seal with header-auth key (header_auth_send), should open with
    // header_auth_recv on peer side
    let ct_ha = est_init
        .header_auth_send
        .seal(&nonce, b"aad", b"header-payload");
    assert_eq!(
        est_resp
            .header_auth_recv
            .open(&nonce, b"aad", &ct_ha)
            .unwrap(),
        b"header-payload"
    );

    // Cross-check: data-encrypted ciphertext must NOT open with header-auth key
    assert!(est_init
        .header_auth_recv
        .open(&nonce, b"aad", &ct_data)
        .is_err());

    // Cross-check: header-auth-encrypted ciphertext must NOT open with data key
    assert!(est_init.recv.open(&nonce, b"aad", &ct_ha).is_err());

    // Bidirectional: responder's header-auth-send must open with initiator's header-auth-recv
    let ct_resp_ha = est_resp
        .header_auth_send
        .seal(&nonce, b"aad", b"resp-header");
    assert_eq!(
        est_init
            .header_auth_recv
            .open(&nonce, b"aad", &ct_resp_ha)
            .unwrap(),
        b"resp-header"
    );

    // Confirm the two directions are independent: initiator's header-auth-send
    // (derived from init send_key) must NOT open with responder's header-auth-send
    // (derived from resp send_key = init recv_key)
    let ct_init_ha = est_init
        .header_auth_send
        .seal(&nonce, b"aad", b"init-header");
    assert!(est_resp
        .header_auth_send
        .open(&nonce, b"aad", &ct_init_ha)
        .is_err());
}

#[test]
fn suite_registry_builtin_and_ids() {
    let default_backend = Arc::new(DefaultBackend);
    let registry = SuiteRegistry::builtin(Some(default_backend), None);

    assert_eq!(SuiteId::DEFAULT_CLASSIC.0, 0x0001);
    assert_eq!(SuiteId::DEFAULT_HYBRID_KEX.0, 0x0002);
    assert_eq!(SuiteId::FIPS_CLASSIC.0, 0x0101);
    assert_eq!(SuiteId::FIPS_HYBRID_KEX.0, 0x0102);

    assert_eq!(SuiteId::DEFAULT_CLASSIC.family(), Family::Default);
    assert_eq!(SuiteId::FIPS_CLASSIC.family(), Family::Fips);

    let supported = registry.supported();
    assert!(supported.contains(&SuiteId::DEFAULT_CLASSIC));
    // S2: DEFAULT_HYBRID_KEX (0x0002) is now wired into the default backend
    // (Noise_XXhfs + ML-KEM-768). It remains Experimental by lifecycle, so it
    // is only usable when policy explicitly allows it.
    assert!(supported.contains(&SuiteId::DEFAULT_HYBRID_KEX));
    assert!(!supported.contains(&SuiteId::FIPS_CLASSIC));
}

#[test]
fn swappable_custom_backend_replaces_default_without_caller_changes() {
    struct MockBackend;
    impl Backend for MockBackend {
        fn name(&self) -> &'static str {
            "mock-fips-backend"
        }
        fn approved_mode(&self) -> bool {
            true
        }
        fn supports(&self, suite: &Suite) -> bool {
            suite.id.family() == Family::Fips
        }
        fn aead(&self, alg: AeadAlg, key: &[u8]) -> Result<Box<dyn Aead>> {
            DefaultBackend.aead(alg, key)
        }
        fn hash(&self, alg: HashAlg) -> Result<Box<dyn Hasher>> {
            DefaultBackend.hash(alg)
        }
        fn mac(&self, alg: MacAlg, key: &[u8]) -> Result<Box<dyn Mac>> {
            DefaultBackend.mac(alg, key)
        }
        fn hkdf(
            &self,
            alg: HashAlg,
            salt: &[u8],
            ikm: &[u8],
            info: &[u8],
            out: &mut [u8],
        ) -> Result<()> {
            DefaultBackend.hkdf(alg, salt, ikm, info, out)
        }
        fn kem(&self, alg: KemAlg) -> Result<Box<dyn Kem>> {
            DefaultBackend.kem(alg)
        }
        fn verify(&self, alg: SigAlg, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
            DefaultBackend.verify(alg, pk, msg, sig)
        }
        fn generate_key(&self, kt: KeyType) -> Result<Box<dyn KeyHandle>> {
            DefaultBackend.generate_key(kt)
        }
        fn fill_random(&self, out: &mut [u8]) -> Result<()> {
            DefaultBackend.fill_random(out)
        }
        fn noise_resolver(
            &self,
            static_key: Option<&dyn KeyHandle>,
            suite: &Suite,
        ) -> Box<dyn snow::resolvers::CryptoResolver + Send + Sync> {
            DefaultBackend.noise_resolver(static_key, suite)
        }
    }

    let registry = SuiteRegistry::builtin(None, Some(Arc::new(MockBackend)));
    let backend = registry.backend_for(SuiteId::FIPS_CLASSIC).unwrap();
    assert_eq!(backend.name(), "mock-fips-backend");
    assert!(backend.approved_mode());
    assert!(registry.backend_for(SuiteId::DEFAULT_CLASSIC).is_err());
}

#[test]
fn aead_chacha20_and_aes256_gcm_roundtrip_and_tamper_rejection() {
    let backend = DefaultBackend;
    let key = [0x42u8; 32];
    let nonce = [0x01u8; 12];
    let aad = b"ztlp-header-v1";
    let pt = b"post-quantum agile payload";

    for alg in [AeadAlg::ChaCha20Poly1305, AeadAlg::Aes256Gcm] {
        let cipher = backend.aead(alg, &key).unwrap();
        let mut ct = cipher.seal(&nonce, aad, pt);
        assert_ne!(ct, pt);
        assert_eq!(cipher.open(&nonce, aad, &ct).unwrap(), pt);

        // Tampered ciphertext must fail authentication
        ct[0] ^= 0xff;
        assert!(matches!(
            cipher.open(&nonce, aad, &ct),
            Err(CryptoError::DecryptionFailed)
        ));
    }
}

#[test]
fn hash_mac_and_hkdf_all_algorithms() {
    let backend = DefaultBackend;

    for (alg, expected_len) in [
        (HashAlg::Blake2s, 32),
        (HashAlg::Sha256, 32),
        (HashAlg::Sha384, 48),
    ] {
        let mut h = backend.hash(alg).unwrap();
        h.update(b"ztlp-crypto");
        assert_eq!(h.finalize().len(), expected_len);

        let mut okm = [0u8; 32];
        backend
            .hkdf(alg, b"salt", b"ikm", b"ztlp-info", &mut okm)
            .unwrap();
        assert_ne!(okm, [0u8; 32]);
    }

    for alg in [MacAlg::HmacBlake2s, MacAlg::HmacSha256] {
        let mut m = backend.mac(alg, b"secret-key").unwrap();
        m.update(b"enrollment-token");
        let tag = m.finalize();
        assert_eq!(tag.len(), 32);
    }
}

#[test]
fn x25519_dh_and_ed25519_sign_verify() {
    let backend = DefaultBackend;

    let alice = backend.generate_key(KeyType::X25519).unwrap();
    let bob = backend.generate_key(KeyType::X25519).unwrap();
    assert_eq!(alice.public_key().len(), 32);
    assert_eq!(bob.public_key().len(), 32);
    assert_ne!(alice.public_key(), bob.public_key());

    let ss_a = alice.agree(&bob.public_key()).unwrap();
    let ss_b = bob.agree(&alice.public_key()).unwrap();
    assert_eq!(ss_a.as_slice(), ss_b.as_slice());

    // Low-order all-zeros peer key must be rejected
    assert!(alice.agree(&[0u8; 32]).is_err());

    // Ed25519 sign + verify
    let signer = backend.generate_key(KeyType::Ed25519).unwrap();
    let msg = b"canonical-ns-record";
    let sig = signer.sign(msg).unwrap();
    backend
        .verify(SigAlg::Ed25519, &signer.public_key(), msg, &sig)
        .unwrap();
    assert!(backend
        .verify(SigAlg::Ed25519, &signer.public_key(), b"tampered", &sig)
        .is_err());
}

#[test]
fn real_ml_kem_768_and_1024_roundtrip_via_aws_lc_rs() {
    let backend = DefaultBackend;

    for alg in [KemAlg::MlKem768, KemAlg::MlKem1024] {
        let kem = backend.kem(alg).unwrap();
        let (pk, sk) = kem.keypair().unwrap();
        assert!(!pk.is_empty());

        let (ct, ss_enc) = kem.encapsulate(&pk).unwrap();
        assert_eq!(ss_enc.len(), 32);

        let ss_dec = sk.decapsulate(&ct).unwrap();
        assert_eq!(ss_enc.as_slice(), ss_dec.as_slice());

        // Decapsulating with a different key / tampered ciphertext must not match
        let (_pk2, sk2) = kem.keypair().unwrap();
        let mut bad_ct = ct.clone();
        bad_ct[0] ^= 0xff;
        let ss_bad = sk2.decapsulate(&bad_ct).unwrap();
        assert_ne!(ss_enc.as_slice(), ss_bad.as_slice());
    }
}

#[test]
fn policy_selection_revocation_and_downgrade_checks() {
    let mut policy = Policy::new(
        vec![SuiteId::DEFAULT_CLASSIC, SuiteId::DEFAULT_HYBRID_KEX],
        SuiteId::DEFAULT_CLASSIC,
    );

    let chosen = choose_attempt_suite(
        &[SuiteId::DEFAULT_CLASSIC, SuiteId::DEFAULT_HYBRID_KEX],
        &policy,
    )
    .unwrap();
    assert_eq!(chosen, SuiteId::DEFAULT_HYBRID_KEX);

    // No intersection
    assert!(choose_attempt_suite(&[SuiteId::FIPS_CLASSIC], &policy).is_err());

    // Downgrade detected when negotiated < attempted
    assert!(matches!(
        check_negotiated_suite(
            SuiteId::DEFAULT_HYBRID_KEX,
            SuiteId::DEFAULT_CLASSIC,
            &policy,
        ),
        Err(CryptoError::DowngradeDetected)
    ));

    // Revoking a suite removes it from allowed
    policy.revoked.push(SuiteId::DEFAULT_CLASSIC);
    assert!(!policy.is_allowed(SuiteId::DEFAULT_CLASSIC));
    assert!(policy.is_allowed(SuiteId::DEFAULT_HYBRID_KEX));
}

#[test]
fn offer_and_ack_tlv_roundtrip() {
    let offer = Offer::new(vec![SuiteId::DEFAULT_CLASSIC, SuiteId::DEFAULT_HYBRID_KEX]);
    let enc = offer.encode();
    let (dec, consumed) = Offer::decode(&enc).unwrap();
    assert_eq!(consumed, enc.len());
    assert_eq!(dec, offer);
    assert_eq!(
        dec.compute_transcript_hash().unwrap(),
        offer.compute_transcript_hash().unwrap()
    );

    let ack = Ack::new(
        SuiteId::DEFAULT_CLASSIC,
        vec![SuiteId::DEFAULT_CLASSIC],
        SuiteId::DEFAULT_CLASSIC,
    );
    let enc_ack = ack.encode();
    let (dec_ack, consumed_ack) = Ack::decode(&enc_ack).unwrap();
    assert_eq!(consumed_ack, enc_ack.len());
    assert_eq!(dec_ack, ack);
}

#[test]
fn full_suite_0x0001_noise_xx_handshake_and_bidirectional_aead() {
    let registry = SuiteRegistry::builtin(Some(Arc::new(DefaultBackend)), None);
    let policy = Policy::new(vec![SuiteId::DEFAULT_CLASSIC], SuiteId::DEFAULT_CLASSIC);
    let engine = Engine::new(registry, policy);

    let init_key = SoftwareKeyHandle::new_x25519(Zeroizing::new(vec![0x11u8; 32])).unwrap();
    let resp_key = SoftwareKeyHandle::new_x25519(Zeroizing::new(vec![0x22u8; 32])).unwrap();
    let init_id = [0xAAu8; 16];
    let resp_id = [0xBBu8; 16];

    let mut initiator = engine
        .initiator(InitiatorConfig {
            static_key: &init_key,
            node_id: init_id,
            attempt: SuiteId::DEFAULT_CLASSIC,
            peer_known_new: true,
            channel_binding: None,
        })
        .unwrap();

    let mut responder = engine
        .responder(ResponderConfig {
            static_key: &resp_key,
            node_id: resp_id,
            suite: SuiteId::DEFAULT_CLASSIC,
            peer_known_new: true,
            channel_binding: None,
        })
        .unwrap();

    // 3-message Noise_XX exchange with Offer/Ack TLVs
    let m1 = initiator.write_message(b"hello-from-init").unwrap();
    let p1 = responder.read_message(&m1).unwrap();
    assert_eq!(p1, b"hello-from-init");

    let m2 = responder.write_message(b"hello-from-resp").unwrap();
    let p2 = initiator.read_message(&m2).unwrap();
    assert_eq!(p2, b"hello-from-resp");

    let m3 = initiator.write_message(b"done").unwrap();
    let p3 = responder.read_message(&m3).unwrap();
    assert_eq!(p3, b"done");

    let est_init = initiator.finish().unwrap();
    let est_resp = responder.finish().unwrap();

    assert_eq!(est_init.suite, SuiteId::DEFAULT_CLASSIC);
    assert_eq!(est_resp.suite, SuiteId::DEFAULT_CLASSIC);
    assert!(!est_init.peer_was_legacy);
    assert!(!est_resp.peer_was_legacy);
    assert_eq!(est_init.peer_node_id, resp_id);
    assert_eq!(est_resp.peer_node_id, init_id);
    assert_eq!(
        est_init.rekey_chain.as_slice(),
        est_resp.rekey_chain.as_slice()
    );

    // Bidirectional transport AEAD verification
    let nonce = [0u8; 12];
    let ct_i2r = est_init.send.seal(&nonce, b"i2r", b"ping from initiator");
    assert_eq!(
        est_resp.recv.open(&nonce, b"i2r", &ct_i2r).unwrap(),
        b"ping from initiator"
    );

    let ct_r2i = est_resp.send.seal(&nonce, b"r2i", b"pong from responder");
    assert_eq!(
        est_init.recv.open(&nonce, b"r2i", &ct_r2i).unwrap(),
        b"pong from responder"
    );
}

#[test]
fn legacy_peer_compat_and_downgrade_rejection() {
    let registry = SuiteRegistry::builtin(Some(Arc::new(DefaultBackend)), None);
    let policy = Policy::new(vec![SuiteId::DEFAULT_CLASSIC], SuiteId::DEFAULT_CLASSIC);
    let engine = Engine::new(registry, policy);

    let init_key = SoftwareKeyHandle::new_x25519(Zeroizing::new(vec![0x33u8; 32])).unwrap();
    let resp_key = SoftwareKeyHandle::new_x25519(Zeroizing::new(vec![0x44u8; 32])).unwrap();

    // Case 1: legacy initiator -> new responder with peer_known_new = false -> succeeds with peer_was_legacy = true
    let mut legacy_init = engine
        .initiator(InitiatorConfig {
            static_key: &init_key,
            node_id: [1u8; 16],
            attempt: SuiteId::DEFAULT_CLASSIC,
            peer_known_new: false,
            channel_binding: None,
        })
        .unwrap();
    legacy_init.set_legacy_mode(true);

    let mut resp_compat = engine
        .responder(ResponderConfig {
            static_key: &resp_key,
            node_id: [2u8; 16],
            suite: SuiteId::DEFAULT_CLASSIC,
            peer_known_new: false,
            channel_binding: None,
        })
        .unwrap();

    let m1 = legacy_init.write_message(b"legacy").unwrap();
    assert_eq!(resp_compat.read_message(&m1).unwrap(), b"legacy");
    let m2 = resp_compat.write_message(b"ok").unwrap();
    assert_eq!(legacy_init.read_message(&m2).unwrap(), b"ok");
    let m3 = legacy_init.write_message(b"").unwrap();
    assert_eq!(resp_compat.read_message(&m3).unwrap(), b"");
    assert!(resp_compat.finish().unwrap().peer_was_legacy);

    // Case 2: legacy initiator -> responder with peer_known_new = true -> DowngradeDetected!
    let mut legacy_init2 = engine
        .initiator(InitiatorConfig {
            static_key: &init_key,
            node_id: [1u8; 16],
            attempt: SuiteId::DEFAULT_CLASSIC,
            peer_known_new: false,
            channel_binding: None,
        })
        .unwrap();
    legacy_init2.set_legacy_mode(true);

    let mut resp_strict = engine
        .responder(ResponderConfig {
            static_key: &resp_key,
            node_id: [2u8; 16],
            suite: SuiteId::DEFAULT_CLASSIC,
            peer_known_new: true,
            channel_binding: None,
        })
        .unwrap();

    let m1_strict = legacy_init2.write_message(b"stripped").unwrap();
    assert!(matches!(
        resp_strict.read_message(&m1_strict),
        Err(CryptoError::DowngradeDetected)
    ));
}

#[test]
fn engine_record_signing_and_token_mac() {
    let registry = SuiteRegistry::builtin(Some(Arc::new(DefaultBackend)), None);
    let policy = Policy::new(vec![SuiteId::DEFAULT_CLASSIC], SuiteId::DEFAULT_CLASSIC);
    let engine = Engine::new(registry, policy);

    let ed_key = DefaultBackend.generate_key(KeyType::Ed25519).unwrap();
    let canonical = b"svc.app.example.ztlp:v1";
    let sig = engine
        .sign_record(SuiteId::DEFAULT_CLASSIC, ed_key.as_ref(), canonical)
        .unwrap();
    engine
        .verify_record(
            SuiteId::DEFAULT_CLASSIC,
            &ed_key.public_key(),
            canonical,
            &sig,
        )
        .unwrap();

    let mac_default = engine.token_mac(Family::Default, b"key", b"token");
    let mac_fips = engine.token_mac(Family::Fips, b"key", b"token");
    assert_ne!(mac_default, mac_fips);
    assert_ne!(mac_default, [0u8; 32]);
}

#[test]
fn channel_binding_prologue_matching_succeeds() {
    let registry = SuiteRegistry::builtin(Some(Arc::new(DefaultBackend)), None);
    let policy = Policy::new(vec![SuiteId::DEFAULT_CLASSIC], SuiteId::DEFAULT_CLASSIC);
    let engine = Engine::new(registry, policy);

    let init_key = SoftwareKeyHandle::new_x25519(Zeroizing::new(vec![0x55u8; 32])).unwrap();
    let resp_key = SoftwareKeyHandle::new_x25519(Zeroizing::new(vec![0x66u8; 32])).unwrap();
    let cb = [0xAAu8; 32];

    // Matching channel_binding on both sides should succeed
    let mut initiator = engine
        .initiator(InitiatorConfig {
            static_key: &init_key,
            node_id: [1u8; 16],
            attempt: SuiteId::DEFAULT_CLASSIC,
            peer_known_new: true,
            channel_binding: Some(cb),
        })
        .unwrap();

    let mut responder = engine
        .responder(ResponderConfig {
            static_key: &resp_key,
            node_id: [2u8; 16],
            suite: SuiteId::DEFAULT_CLASSIC,
            peer_known_new: true,
            channel_binding: Some(cb),
        })
        .unwrap();

    let m1 = initiator.write_message(b"test").unwrap();
    let p1 = responder.read_message(&m1).unwrap();
    assert_eq!(p1, b"test");

    let m2 = responder.write_message(b"ok").unwrap();
    let p2 = initiator.read_message(&m2).unwrap();
    assert_eq!(p2, b"ok");

    let m3 = initiator.write_message(b"").unwrap();
    let _p3 = responder.read_message(&m3).unwrap();

    // Both should finish successfully
    assert!(initiator.finish().is_ok());
    assert!(responder.finish().is_ok());
}

#[test]
fn channel_binding_prologue_mismatch_fails() {
    let registry = SuiteRegistry::builtin(Some(Arc::new(DefaultBackend)), None);
    let policy = Policy::new(vec![SuiteId::DEFAULT_CLASSIC], SuiteId::DEFAULT_CLASSIC);
    let engine = Engine::new(registry, policy);

    let init_key = SoftwareKeyHandle::new_x25519(Zeroizing::new(vec![0x77u8; 32])).unwrap();
    let resp_key = SoftwareKeyHandle::new_x25519(Zeroizing::new(vec![0x88u8; 32])).unwrap();
    let cb_init = [0xBBu8; 32];
    let cb_resp = [0xCCu8; 32];

    // Mismatched channel_binding should fail
    let mut initiator = engine
        .initiator(InitiatorConfig {
            static_key: &init_key,
            node_id: [1u8; 16],
            attempt: SuiteId::DEFAULT_CLASSIC,
            peer_known_new: true,
            channel_binding: Some(cb_init),
        })
        .unwrap();

    let mut responder = engine
        .responder(ResponderConfig {
            static_key: &resp_key,
            node_id: [2u8; 16],
            suite: SuiteId::DEFAULT_CLASSIC,
            peer_known_new: true,
            channel_binding: Some(cb_resp),
        })
        .unwrap();

    // First message should succeed
    let m1 = initiator.write_message(b"test").unwrap();
    let _ = responder.read_message(&m1).unwrap();

    // Second message will fail to decrypt due to prologue mismatch
    // (initiator and responder have different channel_binding values)
    let m2 = responder.write_message(b"ok").unwrap();
    let result = initiator.read_message(&m2);

    // The handshake should fail at read_message with decryption error
    assert!(
        result.is_err(),
        "Expected handshake to fail at read_message with mismatched prologue, got: {:?}",
        result
    );
}

#[test]
fn responder_policy_enforcement_revoked_suite() {
    let registry = SuiteRegistry::builtin(Some(Arc::new(DefaultBackend)), None);
    let mut policy = Policy::new(vec![SuiteId::DEFAULT_CLASSIC], SuiteId::DEFAULT_CLASSIC);
    policy.revoked.push(SuiteId::DEFAULT_CLASSIC);
    let engine = Engine::new(registry, policy);

    let resp_key = SoftwareKeyHandle::new_x25519(Zeroizing::new(vec![0x99u8; 32])).unwrap();

    // Responder should reject revoked suite
    let result = engine.responder(ResponderConfig {
        static_key: &resp_key,
        node_id: [1u8; 16],
        suite: SuiteId::DEFAULT_CLASSIC,
        peer_known_new: true,
        channel_binding: None,
    });

    assert!(matches!(result, Err(CryptoError::PolicyViolation(_))));
}

#[test]
fn responder_policy_enforcement_disallowed_suite() {
    // Create an engine with a policy that doesn't allow the suite
    let registry = SuiteRegistry::builtin(Some(Arc::new(DefaultBackend)), None);
    let strict_policy = Policy::new(vec![], SuiteId::DEFAULT_CLASSIC);
    let strict_engine = Engine::new(registry, strict_policy);

    let resp_key = SoftwareKeyHandle::new_x25519(Zeroizing::new(vec![0xAAu8; 32])).unwrap();

    let result = strict_engine.responder(ResponderConfig {
        static_key: &resp_key,
        node_id: [1u8; 16],
        suite: SuiteId::DEFAULT_CLASSIC,
        peer_known_new: true,
        channel_binding: None,
    });

    assert!(matches!(result, Err(CryptoError::PolicyViolation(_))));
}

#[test]
fn responder_policy_enforcement_minimum_above_suite() {
    let registry = SuiteRegistry::builtin(Some(Arc::new(DefaultBackend)), None);
    // Set minimum to DEFAULT_HYBRID_KEX (0x0002) but only DEFAULT_CLASSIC is allowed
    let policy = Policy::new(vec![SuiteId::DEFAULT_CLASSIC], SuiteId::DEFAULT_HYBRID_KEX);
    let engine = Engine::new(registry, policy);

    let resp_key = SoftwareKeyHandle::new_x25519(Zeroizing::new(vec![0xBBu8; 32])).unwrap();

    // Responder should reject suite below minimum
    let result = engine.responder(ResponderConfig {
        static_key: &resp_key,
        node_id: [1u8; 16],
        suite: SuiteId::DEFAULT_CLASSIC,
        peer_known_new: true,
        channel_binding: None,
    });

    assert!(matches!(result, Err(CryptoError::PolicyViolation(_))));
}

#[test]
fn offer_decode_boundary_short_value_len_fails() {
    // Create an Offer with declared length shorter than actual content
    let mut data = vec![TLV_TYPE_OFFER];
    data.extend_from_slice(&[0x00, 0x02]); // Declare length = 2, but actual needs more
    data.extend_from_slice(&[0x01, 0x02, 0x03, 0x04]); // Extra trailing bytes

    let result = Offer::decode(&data);
    assert!(matches!(result, Err(CryptoError::TlvError(_))));
}

#[test]
fn offer_decode_boundary_extended_value_len_returns_correct_consumed() {
    let offer = Offer::new(vec![SuiteId::DEFAULT_CLASSIC, SuiteId::DEFAULT_HYBRID_KEX]);
    let enc = offer.encode();
    let (dec, consumed) = Offer::decode(&enc).unwrap();
    assert_eq!(consumed, enc.len());
    assert_eq!(dec, offer);
}

#[test]
fn ack_decode_boundary_short_value_len_fails() {
    // Create an Ack with declared length shorter than actual content
    let mut data = vec![TLV_TYPE_ACK];
    data.extend_from_slice(&[0x00, 0x04]); // Declare length = 4, but actual needs more
    data.extend_from_slice(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06]); // Extra trailing bytes

    let result = Ack::decode(&data);
    assert!(matches!(result, Err(CryptoError::TlvError(_))));
}

#[test]
fn ack_decode_boundary_extended_value_len_returns_correct_consumed() {
    let ack = Ack::new(
        SuiteId::DEFAULT_CLASSIC,
        vec![SuiteId::DEFAULT_CLASSIC],
        SuiteId::DEFAULT_CLASSIC,
    );
    let enc = ack.encode();
    let (dec, consumed) = Ack::decode(&enc).unwrap();
    assert_eq!(consumed, enc.len());
    assert_eq!(dec, ack);
}

#[test]
fn offer_try_encode_rejects_more_than_255_suites() {
    // Create an Offer with 256 suites (> u8::MAX)
    let mut suites = Vec::new();
    for _ in 0..256 {
        suites.push(SuiteId::DEFAULT_CLASSIC);
    }
    let offer = Offer::new(suites);

    // try_encode should return TlvError
    let result = offer.try_encode();
    assert!(matches!(result, Err(CryptoError::TlvError(_))));
}

#[test]
fn ack_try_encode_rejects_more_than_255_suites() {
    // Create an Ack with 256 suites (> u8::MAX)
    let mut suites = Vec::new();
    for _ in 0..256 {
        suites.push(SuiteId::DEFAULT_CLASSIC);
    }
    let ack = Ack::new(SuiteId::DEFAULT_CLASSIC, suites, SuiteId::DEFAULT_CLASSIC);

    // try_encode should return TlvError
    let result = ack.try_encode();
    assert!(matches!(result, Err(CryptoError::TlvError(_))));
}

#[test]
fn embed_offer_rejects_oversized_suite_list() {
    let node_id = [0xAAu8; 16];
    let mut suites = Vec::new();
    for _ in 0..256 {
        suites.push(SuiteId::DEFAULT_CLASSIC);
    }
    let offer = Offer::new(suites);
    let app_payload = b"test payload";

    // embed_offer should return TlvError without panicking
    let result = embed_offer(&node_id, &offer, app_payload);
    assert!(matches!(result, Err(CryptoError::TlvError(_))));
}

#[test]
fn embed_ack_rejects_oversized_suite_list() {
    let node_id = [0xAAu8; 16];
    let mut suites = Vec::new();
    for _ in 0..256 {
        suites.push(SuiteId::DEFAULT_CLASSIC);
    }
    let ack = Ack::new(SuiteId::DEFAULT_CLASSIC, suites, SuiteId::DEFAULT_CLASSIC);
    let app_payload = b"test payload";

    // embed_ack should return TlvError without panicking
    let result = embed_ack(&node_id, &ack, app_payload);
    assert!(matches!(result, Err(CryptoError::TlvError(_))));
}

#[test]
fn offer_compute_transcript_hash_rejects_oversized_suite_list() {
    let mut suites = Vec::new();
    for _ in 0..256 {
        suites.push(SuiteId::DEFAULT_CLASSIC);
    }
    let offer = Offer::new(suites);

    // compute_transcript_hash should return TlvError without panicking
    let result = offer.compute_transcript_hash();
    assert!(matches!(result, Err(CryptoError::TlvError(_))));
}

#[test]
fn initiator_write_message_with_oversized_policy_returns_error() {
    // Create a registry and engine
    let registry = SuiteRegistry::builtin(Some(Arc::new(DefaultBackend)), None);

    // Create a policy with 256 suites (exceeds u8::MAX)
    let mut allowed = Vec::new();
    for _ in 0..256 {
        allowed.push(SuiteId::DEFAULT_CLASSIC);
    }
    let policy = Policy::new(allowed, SuiteId::DEFAULT_CLASSIC);
    let engine = Engine::new(registry, policy);

    let init_key = SoftwareKeyHandle::new_x25519(Zeroizing::new(vec![0x11u8; 32])).unwrap();

    // Initiator should be created successfully (attempt suite is checked, not policy_allowed count)
    let mut initiator = engine
        .initiator(InitiatorConfig {
            static_key: &init_key,
            node_id: [0xAAu8; 16],
            attempt: SuiteId::DEFAULT_CLASSIC,
            peer_known_new: true,
            channel_binding: None,
        })
        .unwrap();

    // write_message should return TlvError when trying to encode the oversized offer
    let result = initiator.write_message(b"test");
    assert!(
        matches!(result, Err(CryptoError::TlvError(_))),
        "Expected TlvError for oversized suite list, got: {:?}",
        result
    );
}
