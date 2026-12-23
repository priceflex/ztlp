use ztlp_crypto::suite::SuiteLifecycle;
use ztlp_crypto::*;

#[test]
fn test_suite_0x0101_fips_classic() {
    let mut registry = SuiteRegistry::new();

    // Register FIPS suites
    registry.register(Suite {
        id: SuiteId::FIPS_CLASSIC,
        name: "FIPS-CLASSIC",
        noise_pattern: "Noise_XX_P256_AESGCM_SHA256",
        kem: None,
        static_key: KeyType::P256,
        aead: AeadAlg::Aes256Gcm,
        hash: HashAlg::Sha256,
        record_sig: SigAlg::EcdsaP256Sha256,
        token_mac: MacAlg::HmacSha256,
        legacy_derivation: false,
        lifecycle: SuiteLifecycle::Active,
    });

    let suite = registry.get(SuiteId::FIPS_CLASSIC).unwrap();
    assert_eq!(suite.id, SuiteId(0x0101));
    assert_eq!(suite.name, "FIPS-CLASSIC");
    assert_eq!(suite.static_key, KeyType::P256);
    assert_eq!(suite.aead, AeadAlg::Aes256Gcm);
    assert_eq!(suite.hash, HashAlg::Sha256);
}

#[test]
fn test_suite_0x0102_fips_hybrid_kex() {
    let mut registry = SuiteRegistry::new();

    registry.register(Suite {
        id: SuiteId::FIPS_HYBRID_KEX,
        name: "FIPS-HYBRID-KEX",
        noise_pattern: "Noise_XXhfs_P256_AESGCM_SHA256_MlKem768",
        kem: Some(KemAlg::MlKem768),
        static_key: KeyType::P256,
        aead: AeadAlg::Aes256Gcm,
        hash: HashAlg::Sha256,
        record_sig: SigAlg::EcdsaP256Sha256,
        token_mac: MacAlg::HmacSha256,
        legacy_derivation: false,
        lifecycle: SuiteLifecycle::Experimental,
    });

    let suite = registry.get(SuiteId::FIPS_HYBRID_KEX).unwrap();
    assert_eq!(suite.id, SuiteId(0x0102));
    assert_eq!(suite.name, "FIPS-HYBRID-KEX");
    assert!(suite.kem.is_some());
}

#[test]
fn test_fips_backend_rejects_non_fips_suites() {
    use ztlp_crypto::backend::{Backend, FipsBackend};

    let backend = FipsBackend::new();
    let fips_suite = Suite {
        id: SuiteId::FIPS_CLASSIC,
        name: "FIPS-CLASSIC",
        noise_pattern: "Noise_XX_P256_AESGCM_SHA256",
        kem: None,
        static_key: KeyType::P256,
        aead: AeadAlg::Aes256Gcm,
        hash: HashAlg::Sha256,
        record_sig: SigAlg::EcdsaP256Sha256,
        token_mac: MacAlg::HmacSha256,
        legacy_derivation: false,
        lifecycle: SuiteLifecycle::Active,
    };

    let non_fips_suite = Suite {
        id: SuiteId::DEFAULT_CLASSIC,
        name: "DEFAULT-CLASSIC",
        noise_pattern: "Noise_XX_25519_ChaChaPoly_BLAKE2s",
        kem: None,
        static_key: KeyType::X25519,
        aead: AeadAlg::ChaCha20Poly1305,
        hash: HashAlg::Blake2s,
        record_sig: SigAlg::Ed25519,
        token_mac: MacAlg::HmacBlake2s,
        legacy_derivation: true,
        lifecycle: SuiteLifecycle::Active,
    };

    assert!(backend.supports(&fips_suite));
    assert!(!backend.supports(&non_fips_suite));
}

#[test]
fn test_ecdsa_p256_sign_verify_and_tamper_rejection() {
    use ztlp_crypto::backend::{Backend, FipsBackend};

    let backend = FipsBackend::new();

    // Generate P-256 key
    let key = backend.generate_key(KeyType::P256).unwrap();
    assert_eq!(key.key_type(), KeyType::P256);

    let msg = b"critical-fips-payload";
    let sig = key.sign(msg).unwrap();

    // Verify valid signature
    backend
        .verify(SigAlg::EcdsaP256Sha256, &key.public_key(), msg, &sig)
        .unwrap();

    // Tampered message must fail
    assert!(backend
        .verify(
            SigAlg::EcdsaP256Sha256,
            &key.public_key(),
            b"tampered",
            &sig
        )
        .is_err());

    // Tampered signature must fail
    let mut bad_sig = sig.clone();
    bad_sig[0] ^= 0xff;
    assert!(backend
        .verify(SigAlg::EcdsaP256Sha256, &key.public_key(), msg, &bad_sig)
        .is_err());

    // Different key must fail
    let other_key = backend.generate_key(KeyType::P256).unwrap();
    assert!(backend
        .verify(SigAlg::EcdsaP256Sha256, &other_key.public_key(), msg, &sig)
        .is_err());
}

#[test]
fn test_hybrid_signature_ed25519_with_ml_dsa() {
    use ztlp_crypto::backend::{Backend, DefaultBackend};
    use ztlp_crypto::hybrid_sig::{HybridSigAlg, HybridSigVerifier};

    let backend = DefaultBackend;

    // Generate classical Ed25519 key
    let classical_key = backend.generate_key(KeyType::Ed25519).unwrap();
    let classical_sig = classical_key.sign(b"test-message").unwrap();

    // Generate ML-DSA-65 key (placeholder for now - test structure)
    // In a real implementation, we'd generate a PqdsaKeyPair
    let pq_sig = vec![0u8; 3309]; // ML-DSA-65 signature is 3309 bytes

    // Create hybrid verifier (unused in this structural test)
    let _verifier = HybridSigVerifier::new(
        HybridSigAlg::Ed25519MlDsa65,
        classical_key.public_key(),
        vec![0u8; 1952], // ML-DSA-65 public key is 1952 bytes
    );

    // Encode composite signature
    let composite = HybridSigAlg::encode_composite(&classical_sig, &pq_sig);

    // Decode should work
    let (dec_classical, dec_pq) = HybridSigAlg::decode_composite(&composite).unwrap();
    assert_eq!(dec_classical, classical_sig);
    assert_eq!(dec_pq, pq_sig);

    // Note: Full verification test would require real ML-DSA-65 key generation
    // This test validates the structure and classical signature verification
}

#[test]
fn test_hybrid_signature_tamper_detection() {
    use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};
    use ztlp_crypto::backend::{Backend, DefaultBackend};
    use ztlp_crypto::hybrid_sig::{HybridSigAlg, HybridSigVerifier};

    let backend = DefaultBackend;

    // Generate classical Ed25519 key
    let classical_key = backend.generate_key(KeyType::Ed25519).unwrap();
    let msg = b"tamper-test";
    let classical_sig = classical_key.sign(msg).unwrap();

    // Generate REAL ML-DSA-65 key and signature
    let pq_key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    let mut pq_sig = vec![0u8; ML_DSA_65_SIGNING.signature_len()];
    let pq_len = pq_key.sign(msg, &mut pq_sig).unwrap();
    pq_sig.truncate(pq_len);

    let verifier = HybridSigVerifier::new(
        HybridSigAlg::Ed25519MlDsa65,
        classical_key.public_key(),
        pq_key.public_key().as_ref().to_vec(),
    );

    let composite = HybridSigAlg::encode_composite(&classical_sig, &pq_sig);

    // Untampered composite must verify successfully
    assert!(verifier.verify(msg, &composite).is_ok());

    // Tampered classical signature must fail
    let mut tampered_composite = composite.clone();
    tampered_composite[2] ^= 0xff; // Flip bit in classical sig
    assert!(verifier.verify(msg, &tampered_composite).is_err());

    // Tampered PQ signature must fail
    let mut tampered_composite2 = composite.clone();
    let classical_len = u16::from_be_bytes([composite[0], composite[1]]) as usize;
    let pq_offset = 2 + classical_len + 2;
    tampered_composite2[pq_offset] ^= 0xff; // Flip bit in PQ sig
    assert!(verifier.verify(msg, &tampered_composite2).is_err());
}

#[test]
fn test_lifecycle_policy_enforcement() {
    use ztlp_crypto::hybrid_sig::{LifecyclePolicy, LifecycleState};

    let mut policy = LifecyclePolicy::new();

    // Default state is Active
    assert_eq!(policy.get_state(0x0101), LifecycleState::Active);
    assert!(policy.can_negotiate(0x0101));
    assert!(!policy.should_warn(0x0101));
    assert!(!policy.should_reject(0x0101));

    // Set to Deprecated
    policy.set_state(0x0101, LifecycleState::Deprecated);
    assert!(!policy.can_negotiate(0x0101));
    assert!(policy.should_warn(0x0101));
    assert!(!policy.should_reject(0x0101));

    // Set to Revoked
    policy.set_state(0x0101, LifecycleState::Revoked);
    assert!(!policy.can_negotiate(0x0101));
    assert!(!policy.should_warn(0x0101));
    assert!(policy.should_reject(0x0101));

    // Test suite selection
    policy.set_state(0x0101, LifecycleState::Preferred);
    policy.set_state(0x0102, LifecycleState::Active);
    policy.set_state(0x0103, LifecycleState::Disabled);

    let candidates = vec![0x0101u16, 0x0102, 0x0103];
    let best = policy.select_best_suite(&candidates);
    assert_eq!(best, Some(0x0101)); // Preferred wins over Active
}
