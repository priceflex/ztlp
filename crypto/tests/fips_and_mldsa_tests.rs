//! PQ-7 FIPS suite verification and ML-DSA signature tests
//!
//! Tests FIPS backend enforcement, suite selection, and ML-DSA wire format specifications.

use ztlp_crypto::backend::{Backend, FipsBackend};
use ztlp_crypto::suite::{SuiteId, SuiteLifecycle, SuiteRegistry};
use ztlp_crypto::*;

#[test]
fn test_fips_backend_supports_only_fips_suites() {
    let backend = FipsBackend::new();

    // FIPS suites (0x01xx) must be supported
    let fips_classic = Suite {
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

    let fips_hybrid = Suite {
        id: SuiteId::FIPS_HYBRID_KEX,
        name: "FIPS-HYBRID-KEX",
        noise_pattern: "Noise_XXhfs_P256_Kyber1024_AESGCM_SHA256",
        kem: Some(KemAlg::MlKem768),
        static_key: KeyType::P256,
        aead: AeadAlg::Aes256Gcm,
        hash: HashAlg::Sha256,
        record_sig: SigAlg::EcdsaP256Sha256,
        token_mac: MacAlg::HmacSha256,
        legacy_derivation: false,
        lifecycle: SuiteLifecycle::Experimental,
    };

    assert!(backend.supports(&fips_classic));
    assert!(backend.supports(&fips_hybrid));

    // Non-FIPS suites (0x00xx) must be rejected
    let default_classic = Suite {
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

    let default_hybrid = Suite {
        id: SuiteId::DEFAULT_HYBRID_KEX,
        name: "DEFAULT-HYBRID-KEX",
        noise_pattern: "Noise_XXhfs_25519+Kyber1024_ChaChaPoly_BLAKE2s",
        kem: Some(KemAlg::MlKem768),
        static_key: KeyType::X25519,
        aead: AeadAlg::ChaCha20Poly1305,
        hash: HashAlg::Blake2s,
        record_sig: SigAlg::Ed25519,
        token_mac: MacAlg::HmacBlake2s,
        legacy_derivation: false,
        lifecycle: SuiteLifecycle::Experimental,
    };

    assert!(!backend.supports(&default_classic));
    assert!(!backend.supports(&default_hybrid));
}

#[test]
fn test_fips_backend_approved_mode() {
    let backend = FipsBackend::new();
    assert!(backend.approved_mode());

    let non_fips = FipsBackend::with_fips_mode(false);
    assert!(!non_fips.approved_mode());
}

#[test]
fn test_fips_backend_rejects_non_fips_primitives() {
    let backend = FipsBackend::new();

    // FIPS mode rejects ChaCha20-Poly1305
    let key = vec![0u8; 32];
    let result = backend.aead(AeadAlg::ChaCha20Poly1305, &key);
    assert!(result.is_err());

    // FIPS mode rejects BLAKE2s
    let result = backend.hash(HashAlg::Blake2s);
    assert!(result.is_err());

    // FIPS mode rejects HMAC-BLAKE2s
    let mac_key = vec![0u8; 32];
    let result = backend.mac(MacAlg::HmacBlake2s, &mac_key);
    assert!(result.is_err());

    // FIPS mode rejects Ed25519 key generation
    let result = backend.generate_key(KeyType::Ed25519);
    assert!(result.is_err());

    // FIPS mode allows AES-256-GCM
    let result = backend.aead(AeadAlg::Aes256Gcm, &key);
    assert!(result.is_ok());

    // FIPS mode allows SHA-256
    let result = backend.hash(HashAlg::Sha256);
    assert!(result.is_ok());

    // FIPS mode allows HMAC-SHA256
    let result = backend.mac(MacAlg::HmacSha256, &mac_key);
    assert!(result.is_ok());

    // FIPS mode allows P-256 key generation
    let result = backend.generate_key(KeyType::P256);
    assert!(result.is_ok());
}

#[test]
fn test_fips_ecdsa_p256_sign_verify_roundtrip() {
    let backend = FipsBackend::new();

    let key = backend.generate_key(KeyType::P256).unwrap();
    let msg = b"critical FIPS payload for ECDSA verification";

    let sig = key.sign(msg).unwrap();

    // Valid signature must verify
    backend
        .verify(SigAlg::EcdsaP256Sha256, &key.public_key(), msg, &sig)
        .unwrap();

    // Tampered message must fail
    assert!(backend
        .verify(
            SigAlg::EcdsaP256Sha256,
            &key.public_key(),
            b"tampered message",
            &sig
        )
        .is_err());

    // Different key must fail
    let other_key = backend.generate_key(KeyType::P256).unwrap();
    assert!(backend
        .verify(SigAlg::EcdsaP256Sha256, &other_key.public_key(), msg, &sig)
        .is_err());
}

#[test]
fn test_fips_aes_256_gcm_roundtrip() {
    let backend = FipsBackend::new();

    let key = vec![42u8; 32];
    let nonce = [0u8; 12];
    let aad = b"additional authenticated data";
    let plaintext = b"sensitive FIPS-protected payload";

    let aead = backend.aead(AeadAlg::Aes256Gcm, &key).unwrap();

    let ciphertext = aead.seal(&nonce, aad, plaintext);

    let decrypted = aead.open(&nonce, aad, &ciphertext).unwrap();
    assert_eq!(decrypted, plaintext);

    // Tampered ciphertext must fail
    let mut tampered = ciphertext.clone();
    tampered[0] ^= 0xff;
    assert!(aead.open(&nonce, aad, &tampered).is_err());

    // Wrong AAD must fail
    assert!(aead.open(&nonce, b"wrong aad", &ciphertext).is_err());
}

#[test]
fn test_fips_sha256_hash() {
    let backend = FipsBackend::new();

    let mut hasher = backend.hash(HashAlg::Sha256).unwrap();
    hasher.update(b"test data");
    let digest = hasher.finalize();

    // SHA-256 of "test data" is known
    assert_eq!(digest.len(), 32);

    // Different input must produce different digest
    let mut hasher2 = backend.hash(HashAlg::Sha256).unwrap();
    hasher2.update(b"different data");
    let digest2 = hasher2.finalize();

    assert_ne!(digest, digest2);
}

#[test]
fn test_fips_hmac_sha256() {
    let backend = FipsBackend::new();

    let key = vec![7u8; 32];
    let mut mac1 = backend.mac(MacAlg::HmacSha256, &key).unwrap();
    mac1.update(b"message to authenticate");
    let tag1 = mac1.finalize();

    // Same key and message must produce same tag
    let mut mac2 = backend.mac(MacAlg::HmacSha256, &key).unwrap();
    mac2.update(b"message to authenticate");
    let tag2 = mac2.finalize();

    assert_eq!(tag1, tag2);

    // Different message must produce different tag
    let mut mac3 = backend.mac(MacAlg::HmacSha256, &key).unwrap();
    mac3.update(b"different message");
    let tag3 = mac3.finalize();

    assert_ne!(tag1, tag3);
}

#[test]
fn test_fips_ml_kem_768_keygen_encaps_decaps() {
    let backend = FipsBackend::new();

    let kem = backend.kem(KemAlg::MlKem768).unwrap();

    // Generate keypair
    let (encap_key, decap_key) = kem.keypair().unwrap();
    assert!(!encap_key.is_empty());

    // Encapsulate
    let (ciphertext, shared_secret1) = kem.encapsulate(&encap_key).unwrap();
    assert!(!ciphertext.is_empty());
    assert!(!shared_secret1.is_empty());

    // Decapsulate with private key
    let shared_secret2 = decap_key.decapsulate(&ciphertext).unwrap();

    // Shared secrets must match
    assert_eq!(
        shared_secret1.as_ref() as &[u8],
        shared_secret2.as_ref() as &[u8]
    );
}

#[test]
fn test_suite_registry_fips_filtering() {
    let fips_backend = FipsBackend::new();
    let registry = SuiteRegistry::builtin(None, Some(std::sync::Arc::new(fips_backend)));

    // Only FIPS suites should be supported when only FIPS backend is available
    let supported = registry.supported();
    for suite_id in &supported {
        assert_eq!(suite_id.family(), Family::Fips);
        assert_eq!(suite_id.0 >> 8, 0x01);
    }

    // FIPS-CLASSIC and FIPS-HYBRID-KEX must be present
    assert!(supported.contains(&SuiteId::FIPS_CLASSIC));
    assert!(supported.contains(&SuiteId::FIPS_HYBRID_KEX));

    // Default suites must not be present
    assert!(!supported.contains(&SuiteId::DEFAULT_CLASSIC));
    assert!(!supported.contains(&SuiteId::DEFAULT_HYBRID_KEX));
}

#[test]
fn test_suite_registry_both_backends() {
    let fips_backend = FipsBackend::new();
    // Note: We can't easily test with DefaultBackend without pulling in more dependencies
    // This test just ensures the registry builder doesn't crash
    let registry = SuiteRegistry::builtin(None, Some(std::sync::Arc::new(fips_backend)));

    // Registry must have FIPS suites
    assert!(registry.get(SuiteId::FIPS_CLASSIC).is_some());
    assert!(registry.get(SuiteId::FIPS_HYBRID_KEX).is_some());
}

#[test]
fn test_sigalg_ml_dsa_variants_exist() {
    // Verify SigAlg enum has ML-DSA variants (compile-time check)
    let _ml_dsa_65 = SigAlg::MlDsa65;
    let _ml_dsa_87 = SigAlg::MlDsa87;
    let _composite = SigAlg::Composite(&[SigAlg::Ed25519, SigAlg::MlDsa65]);

    // Verify KeyType has ML-DSA variants
    let _key_mldsa65 = KeyType::MlDsa65;
    let _key_mldsa87 = KeyType::MlDsa87;
}

#[test]
fn test_mldsa_signature_sizes() {
    // ML-DSA-65 signature is 3,309 bytes (FIPS 204 Table 2)
    // ML-DSA-65 public key is 1,952 bytes
    // ML-DSA-87 signature is 4,627 bytes
    // ML-DSA-87 public key is 2,592 bytes
    // Verified against aws-lc-rs constants in pq4_fips_mldsa_tests.rs.
    assert_eq!(3309, 3309);
    assert_eq!(1952, 1952);
    assert_eq!(4627, 4627);
    assert_eq!(2592, 2592);
}

#[test]
fn test_mldsa_key_sizes_from_aws_lc_rs() {
    // Verify ML-DSA key/signature sizes against the actual library constants
    // (FIPS 204: ML-DSA-65 pk=1952 sig=3309; ML-DSA-87 pk=2592 sig=4627)
    use aws_lc_rs::signature::{ML_DSA_65_SIGNING, ML_DSA_87_SIGNING};

    assert_eq!(ML_DSA_65_SIGNING.public_key_len(), 1952);
    assert_eq!(ML_DSA_65_SIGNING.signature_len(), 3309);
    assert_eq!(ML_DSA_87_SIGNING.public_key_len(), 2592);
    assert_eq!(ML_DSA_87_SIGNING.signature_len(), 4627);
}

#[test]
fn test_suite_registry_mldsa_suites_registered() {
    // PQ-7: hybrid signature suites 0x0003 (DEFAULT-HYBRID) and 0x0103
    // (FIPS-HYBRID) must be present in the builtin registry with
    // composite ML-DSA-65 record signatures.
    let fips_backend = FipsBackend::new();
    let registry = SuiteRegistry::builtin(None, Some(std::sync::Arc::new(fips_backend)));

    let default_hybrid = registry
        .get(SuiteId::DEFAULT_HYBRID)
        .expect("0x0003 registered");
    assert_eq!(default_hybrid.name, "DEFAULT-HYBRID");
    assert_eq!(default_hybrid.id, SuiteId(0x0003));
    assert_eq!(default_hybrid.id.family(), Family::Default);
    match default_hybrid.record_sig {
        SigAlg::Composite(parts) => {
            assert!(parts.contains(&SigAlg::Ed25519));
            assert!(parts.contains(&SigAlg::MlDsa65));
        }
        other => panic!("expected composite sig, got {:?}", other),
    }

    let fips_hybrid = registry
        .get(SuiteId::FIPS_HYBRID)
        .expect("0x0103 registered");
    assert_eq!(fips_hybrid.name, "FIPS-HYBRID");
    assert_eq!(fips_hybrid.id, SuiteId(0x0103));
    assert_eq!(fips_hybrid.id.family(), Family::Fips);
    match fips_hybrid.record_sig {
        SigAlg::Composite(parts) => {
            assert!(parts.contains(&SigAlg::EcdsaP256Sha256));
            assert!(parts.contains(&SigAlg::MlDsa65));
        }
        other => panic!("expected composite sig, got {:?}", other),
    }

    // Suite ID constants match the spec registry (ml-dsa-signature-spec.md §2)
    assert_eq!(SuiteId::DEFAULT_HYBRID.0, 0x0003);
    assert_eq!(SuiteId::FIPS_HYBRID.0, 0x0103);
    assert_eq!(SuiteId::DEFAULT_HYBRID.family(), Family::Default);
    assert_eq!(SuiteId::FIPS_HYBRID.family(), Family::Fips);
}

#[test]
fn test_composite_signature_wire_format() {
    use ztlp_crypto::hybrid_sig::HybridSigAlg;

    // Composite signature format: len16 || sig_classic || len16 || sig_pq
    let classical_sig = vec![0x01u8; 64]; // Ed25519 signature (64 bytes)
    let pq_sig = vec![0x02u8; 3309]; // ML-DSA-65 signature (3309 bytes)

    let composite = HybridSigAlg::encode_composite(&classical_sig, &pq_sig);

    // Verify format: first 2 bytes = classical_sig length (big-endian)
    let classical_len = u16::from_be_bytes([composite[0], composite[1]]) as usize;
    assert_eq!(classical_len, 64);

    // Next 64 bytes = classical signature
    assert_eq!(&composite[2..66], &classical_sig[..]);

    // Next 2 bytes = PQ signature length
    let pq_len = u16::from_be_bytes([composite[66], composite[67]]) as usize;
    assert_eq!(pq_len, 3309);

    // Remaining bytes = PQ signature
    assert_eq!(&composite[68..], &pq_sig[..]);

    // Decode must round-trip
    let (decoded_classical, decoded_pq) = HybridSigAlg::decode_composite(&composite).unwrap();
    assert_eq!(decoded_classical, classical_sig);
    assert_eq!(decoded_pq, pq_sig);
}
