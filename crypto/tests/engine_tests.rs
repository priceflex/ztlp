#[cfg(test)]
mod tests {
    use zeroize::Zeroizing;
    use ztlp_crypto::{
        backend::DefaultBackend,
        error::CryptoError,
        keys::{KeyHandle, SoftwareKeyHandle},
        negotiation::{Ack, Offer},
        policy::{check_negotiated_suite, choose_attempt_suite, Policy, PolicySource},
        suite::{AeadAlg, Family, HashAlg, KeyType, MacAlg, SigAlg, Suite, SuiteId, SuiteRegistry},
        Engine,
    };

    #[test]
    fn test_suite_registry_builtin() {
        let default_backend = std::sync::Arc::new(DefaultBackend);
        let registry = SuiteRegistry::builtin(Some(default_backend), None);

        let supported = registry.supported();
        assert!(supported.contains(&SuiteId::DEFAULT_CLASSIC));
        assert!(supported.contains(&SuiteId::DEFAULT_HYBRID_KEX));
    }

    #[test]
    fn test_suite_ids() {
        assert_eq!(SuiteId::DEFAULT_CLASSIC.0, 0x0001);
        assert_eq!(SuiteId::DEFAULT_HYBRID_KEX.0, 0x0002);
        assert_eq!(SuiteId::FIPS_CLASSIC.0, 0x0101);
        assert_eq!(SuiteId::FIPS_HYBRID_KEX.0, 0x0102);

        assert_eq!(SuiteId::DEFAULT_CLASSIC.family(), Family::Default);
        assert_eq!(SuiteId::FIPS_CLASSIC.family(), Family::Fips);
    }

    #[test]
    fn test_policy_allowed_and_minimum() {
        let policy = Policy::new(
            vec![SuiteId::DEFAULT_CLASSIC, SuiteId::DEFAULT_HYBRID_KEX],
            SuiteId::DEFAULT_CLASSIC,
        );

        assert!(policy.is_allowed(SuiteId::DEFAULT_CLASSIC));
        assert!(policy.is_allowed(SuiteId::DEFAULT_HYBRID_KEX));
        assert!(!policy.is_allowed(SuiteId::FIPS_CLASSIC));

        assert!(policy.is_above_minimum(SuiteId::DEFAULT_CLASSIC));
        assert!(policy.is_above_minimum(SuiteId::DEFAULT_HYBRID_KEX));
        assert!(!policy.is_above_minimum(SuiteId(0x0000)));
    }

    #[test]
    fn test_policy_revoked() {
        let mut policy = Policy::new(
            vec![SuiteId::DEFAULT_CLASSIC, SuiteId::DEFAULT_HYBRID_KEX],
            SuiteId::DEFAULT_CLASSIC,
        );
        policy.revoked.push(SuiteId::DEFAULT_CLASSIC);

        assert!(!policy.is_allowed(SuiteId::DEFAULT_CLASSIC));
        assert!(policy.is_allowed(SuiteId::DEFAULT_HYBRID_KEX));
    }

    #[test]
    fn test_choose_attempt_suite() {
        let policy = Policy::new(
            vec![SuiteId::DEFAULT_CLASSIC, SuiteId::DEFAULT_HYBRID_KEX],
            SuiteId::DEFAULT_CLASSIC,
        );

        let peer_suites = vec![SuiteId::DEFAULT_CLASSIC];
        let chosen = choose_attempt_suite(&peer_suites, &policy).unwrap();
        assert_eq!(chosen, SuiteId::DEFAULT_CLASSIC);

        let peer_suites = vec![SuiteId::DEFAULT_CLASSIC, SuiteId::DEFAULT_HYBRID_KEX];
        let chosen = choose_attempt_suite(&peer_suites, &policy).unwrap();
        assert_eq!(chosen, SuiteId::DEFAULT_HYBRID_KEX); // Picks highest

        // No intersection
        let peer_suites = vec![SuiteId::FIPS_CLASSIC];
        let result = choose_attempt_suite(&peer_suites, &policy);
        assert!(result.is_err());
    }

    #[test]
    fn test_check_negotiated_suite_downgrade() {
        let policy = Policy::new(
            vec![SuiteId::DEFAULT_CLASSIC, SuiteId::DEFAULT_HYBRID_KEX],
            SuiteId::DEFAULT_CLASSIC,
        );

        // No downgrade
        check_negotiated_suite(SuiteId::DEFAULT_CLASSIC, SuiteId::DEFAULT_CLASSIC, &policy)
            .unwrap();
        check_negotiated_suite(
            SuiteId::DEFAULT_CLASSIC,
            SuiteId::DEFAULT_HYBRID_KEX,
            &policy,
        )
        .unwrap();

        // Downgrade detected
        let result = check_negotiated_suite(
            SuiteId::DEFAULT_HYBRID_KEX,
            SuiteId::DEFAULT_CLASSIC,
            &policy,
        );
        assert!(matches!(result, Err(CryptoError::DowngradeDetected)));
    }

    #[test]
    fn test_offer_tlv_encoding_decoding() {
        let offer = Offer::new(vec![SuiteId::DEFAULT_CLASSIC, SuiteId::DEFAULT_HYBRID_KEX]);

        let encoded = offer.encode();
        let (decoded, _) = Offer::decode(&encoded).unwrap();

        assert_eq!(decoded.version, offer.version);
        assert_eq!(decoded.suites, offer.suites);
        assert_eq!(decoded.flags, offer.flags);
    }

    #[test]
    fn test_ack_tlv_encoding_decoding() {
        let ack = Ack::new(
            SuiteId::DEFAULT_CLASSIC,
            vec![SuiteId::DEFAULT_CLASSIC, SuiteId::DEFAULT_HYBRID_KEX],
            SuiteId::DEFAULT_CLASSIC,
        );

        let encoded = ack.encode();
        let (decoded, _) = Ack::decode(&encoded).unwrap();

        assert_eq!(decoded.version, ack.version);
        assert_eq!(decoded.chosen, ack.chosen);
        assert_eq!(decoded.suites, ack.suites);
        assert_eq!(decoded.policy_min, ack.policy_min);
    }

    #[test]
    fn test_software_key_handle_x25519() {
        let mut secret = vec![0u8; 32];
        secret[0] = 1; // Arbitrary test key
        let zeroized = Zeroizing::new(secret);

        let key = SoftwareKeyHandle::new_x25519(zeroized).unwrap();
        assert_eq!(key.key_type(), KeyType::X25519);
        assert_eq!(key.public_key().len(), 32);

        // Test agreement
        let peer_secret = vec![0u8; 32];
        peer_secret[0] = 2;
        let peer_key = SoftwareKeyHandle::new_x25519(Zeroizing::new(peer_secret)).unwrap();

        let shared1 = key.agree(&peer_key.public_key()).unwrap();
        let shared2 = peer_key.agree(&key.public_key()).unwrap();

        assert_eq!(shared1.as_slice(), shared2.as_slice());
    }

    #[test]
    fn test_software_key_handle_ed25519() {
        let mut secret = vec![0u8; 32];
        secret[0] = 3;
        let zeroized = Zeroizing::new(secret);

        let key = SoftwareKeyHandle::new_ed25519(zeroized).unwrap();
        assert_eq!(key.key_type(), KeyType::Ed25519);
        assert_eq!(key.public_key().len(), 32);

        // Test sign
        let msg = b"test message";
        let sig = key.sign(msg).unwrap();
        assert_eq!(sig.len(), 64);
    }

    #[test]
    fn test_default_backend_aead() {
        let backend = DefaultBackend;

        let key = [0u8; 32];
        let aead = backend.aead(AeadAlg::ChaCha20Poly1305, &key).unwrap();
        let nonce = [0u8; 12];
        let aad = b"associated data";
        let plaintext = b"hello world";

        let ciphertext = aead.seal(&nonce, aad, plaintext);
        let decrypted = aead.open(&nonce, aad, &ciphertext).unwrap();

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_default_backend_hash() {
        let backend = DefaultBackend;

        let mut hasher = backend.hash(HashAlg::Blake2s);
        hasher.update(b"test data");
        let hash1 = hasher.finalize();

        let mut hasher = backend.hash(HashAlg::Sha256);
        hasher.update(b"test data");
        let hash2 = hasher.finalize();

        assert_eq!(hash1.len(), 32); // Blake2s-256
        assert_eq!(hash2.len(), 32); // SHA-256
        assert_ne!(hash1, hash2);
    }

    #[test]
    fn test_engine_token_mac() {
        let default_backend = std::sync::Arc::new(DefaultBackend);
        let registry = SuiteRegistry::builtin(Some(default_backend), None);
        let policy = Policy::new(vec![SuiteId::DEFAULT_CLASSIC], SuiteId::DEFAULT_CLASSIC);

        let engine = Engine::new(registry, policy);
        let key = b"test key";
        let data = b"test data";

        let mac_default = engine.token_mac(Family::Default, key, data);
        assert_eq!(mac_default.len(), 32);

        let mac_fips = engine.token_mac(Family::Fips, key, data);
        assert_eq!(mac_fips.len(), 32);

        // Different families should produce different MACs
        assert_ne!(mac_default, mac_fips);
    }
}
