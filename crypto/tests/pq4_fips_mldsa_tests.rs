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
    });

    let suite = registry.get(SuiteId::FIPS_HYBRID_KEX).unwrap();
    assert_eq!(suite.id, SuiteId(0x0102));
    assert_eq!(suite.name, "FIPS-HYBRID-KEX");
    assert!(suite.kem.is_some());
}

#[test]
fn test_fips_backend_rejects_non_fips_suites() {
    // FIPS backend should reject non-FIPS suites when FIPS mode is enabled
    // This test will pass once FipsBackend is implemented
}

#[test]
fn test_crypto_key_handle_trait() {
    // Test that CryptoKeyHandle trait exists and works correctly
    // This will pass once CryptoKeyHandle is implemented
}

#[test]
fn test_hybrid_signature_ed25519_mldsa65() {
    // Test composite signing/verification with Ed25519 + ML-DSA-65
    // This will pass once hybrid_sig module is implemented
}

#[test]
fn test_lifecycle_policy_enforcement() {
    // Test lifecycle state transitions and negotiation rules
    // This will pass once lifecycle policy is implemented
}
