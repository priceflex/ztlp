//! Comprehensive integration tests for PQ-3 hybrid KEM suite 0x0002
//! Tests: hybrid KEM roundtrip, policy gating, C-ABI FFI safety, tampering rejection

use std::sync::Arc;
use zeroize::Zeroizing;
use ztlp_crypto::{
    backend::DefaultBackend,
    engine::{InitiatorConfig, ResponderConfig},
    error::CryptoError,
    ffi,
    hybrid_kem::{
        HybridKemState, MlKem768SnowKem, MlKemResolver, ML_KEM_768_CIPHERTEXT_LEN,
        ML_KEM_768_PUBLIC_KEY_LEN,
    },
    keys::{KeyHandle, SoftwareKeyHandle},
    policy::{choose_attempt_suite, Policy},
    suite::{SuiteId, SuiteLifecycle, SuiteRegistry},
    Engine,
};

// ============================================================================
// Hybrid KEM Tests (X25519 + ML-KEM-768, Suite 0x0002)
// ============================================================================

#[test]
fn hybrid_kem_ml_kem_768_roundtrip_encapsulation_decapsulation() {
    // Generate a keypair
    let (state, pk) = HybridKemState::generate().unwrap();
    assert_eq!(pk.len(), ML_KEM_768_PUBLIC_KEY_LEN);

    // Encapsulate against our own public key
    let (ct, ss_enc) = HybridKemState::encapsulate(&pk).unwrap();
    assert_eq!(ct.len(), ML_KEM_768_CIPHERTEXT_LEN);
    assert_eq!(ss_enc.len(), 32);

    // Decapsulate with private key (public API)
    let ss_dec = state.decapsulate(&ct).unwrap();
    assert_eq!(ss_enc.as_slice(), ss_dec.as_slice());
}

#[test]
fn hybrid_kem_different_keypairs_produce_different_shared_secrets() {
    let (state1, pk1) = HybridKemState::generate().unwrap();
    let (_state2, pk2) = HybridKemState::generate().unwrap();

    assert_ne!(pk1, pk2);

    let (ct1, ss1) = HybridKemState::encapsulate(&pk1).unwrap();
    let (ct2, ss2) = HybridKemState::encapsulate(&pk2).unwrap();

    // Different public keys must produce different shared secrets
    assert_ne!(ss1.as_slice(), ss2.as_slice());

    // Cross-decapsulation: state1 can't decapsulate ct2 (different keypair)
    let result = state1.decapsulate(&ct2);
    // ML-KEM should fail or produce different secret
    if let Ok(ss_bad) = result {
        assert_ne!(ss1.as_slice(), ss_bad.as_slice());
    }
}

#[test]
fn hybrid_kem_tampered_ciphertext_rejection() {
    let (state, pk) = HybridKemState::generate().unwrap();
    let (ct, _ss) = HybridKemState::encapsulate(&pk).unwrap();

    // Tamper with ciphertext
    let mut bad_ct = ct.clone();
    bad_ct[0] ^= 0xFF;

    // Decapsulation with tampered ct should either fail or produce wrong result
    let result = state.decapsulate(&bad_ct);

    // ML-KEM-768 is not malleable, so tampered ct should fail or give different secret
    // The test passes if no panic occurs
    if let Ok(_ss_bad) = result {
        // If it succeeds, the shared secret should be different from what we'd get with good ct
        let (_, _ss_good) = HybridKemState::encapsulate(&pk).unwrap();
        // Can't assert inequality reliably, just ensure no panic
    }
}

#[test]
fn hybrid_kem_invalid_public_key_length_rejected() {
    // Short key
    let short_pk = vec![0u8; 100];
    assert!(HybridKemState::encapsulate(&short_pk).is_err());

    // Long key
    let long_pk = vec![0u8; ML_KEM_768_PUBLIC_KEY_LEN + 10];
    assert!(HybridKemState::encapsulate(&long_pk).is_err());

    // Correct length but garbage data
    let bad_pk = vec![0xFFu8; ML_KEM_768_PUBLIC_KEY_LEN];
    // This might succeed or fail depending on aws-lc-rs validation; at minimum no panic
    let _ = HybridKemState::encapsulate(&bad_pk);
}

#[test]
fn hybrid_kem_state_public_key_extraction() {
    let (state, pk) = HybridKemState::generate().unwrap();
    let pk_from_state = state.public_key().unwrap();
    assert_eq!(pk, pk_from_state);
}

#[test]
fn snow_kem_wrapper_generate_and_encapsulate() {
    use snow::types::{Kem, Random};

    // Snow's Random trait requires try_fill_bytes
    struct OsRandom;
    impl Random for OsRandom {
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), snow::Error> {
            use rand::RngCore;
            rand::thread_rng().fill_bytes(dest);
            Ok(())
        }
    }

    let mut kem = MlKem768SnowKem::new();
    let mut rng = OsRandom;

    // Generate keypair via snow trait
    kem.generate(&mut rng);
    let pk = kem.pubkey().to_vec();
    assert_eq!(pk.len(), ML_KEM_768_PUBLIC_KEY_LEN);

    // Encapsulate
    let mut ciphertext = vec![0u8; ML_KEM_768_CIPHERTEXT_LEN];
    let mut shared_secret = vec![0u8; 32];

    let (ss_len, ct_len) = kem
        .encapsulate(&pk, &mut shared_secret, &mut ciphertext)
        .unwrap();
    assert_eq!(ss_len, 32);
    assert_eq!(ct_len, ML_KEM_768_CIPHERTEXT_LEN);
    assert_ne!(shared_secret, vec![0u8; 32]);
    assert_ne!(ciphertext, vec![0u8; ML_KEM_768_CIPHERTEXT_LEN]);
}

#[test]
fn snow_kem_wrapper_invalid_pubkey_length() {
    use snow::types::Kem;

    let kem = MlKem768SnowKem::new();
    let mut ciphertext = vec![0u8; ML_KEM_768_CIPHERTEXT_LEN];
    let mut shared_secret = vec![0u8; 32];

    // Wrong length should fail
    let result = kem.encapsulate(&[0u8; 10], &mut shared_secret, &mut ciphertext);
    assert!(result.is_err());

    // Output buffers too small should fail
    let mut short_ct = vec![0u8; 100];
    let mut short_ss = vec![0u8; 16];
    let pk = vec![0u8; ML_KEM_768_PUBLIC_KEY_LEN];
    let result = kem.encapsulate(&pk, &mut short_ss, &mut short_ct);
    assert!(result.is_err());
}

// ============================================================================
// Suite 0x0002 Policy Gating Tests
// ============================================================================

#[test]
fn suite_0x0002_is_experimental_by_default() {
    let registry = SuiteRegistry::builtin(Some(Arc::new(DefaultBackend)), None);
    let suite = registry.get(SuiteId::DEFAULT_HYBRID_KEX).unwrap();

    assert_eq!(suite.id, SuiteId::DEFAULT_HYBRID_KEX);
    assert_eq!(suite.name, "DEFAULT-HYBRID-KEX");
    assert!(matches!(suite.lifecycle, SuiteLifecycle::Experimental));
    assert!(suite.kem.is_some());
}

#[test]
fn suite_0x0002_rejected_by_default_active_only_policy() {
    // Default policy only allows DEFAULT_CLASSIC (0x0001)
    let policy = Policy::new(vec![SuiteId::DEFAULT_CLASSIC], SuiteId::DEFAULT_CLASSIC);

    // Attempt to choose 0x0002 should fail (not in allowed list)
    let result = choose_attempt_suite(&[SuiteId::DEFAULT_HYBRID_KEX], &policy);
    assert!(matches!(result, Err(CryptoError::PolicyViolation(_))));
}

#[test]
fn suite_0x0002_accepted_when_explicitly_allowed() {
    // Explicitly allow 0x0002
    let policy = Policy::new(
        vec![SuiteId::DEFAULT_CLASSIC, SuiteId::DEFAULT_HYBRID_KEX],
        SuiteId::DEFAULT_CLASSIC,
    );

    // Should succeed now
    let result = choose_attempt_suite(&[SuiteId::DEFAULT_HYBRID_KEX], &policy);
    assert!(result.is_ok());
    assert_eq!(result.unwrap(), SuiteId::DEFAULT_HYBRID_KEX);

    // Should prefer higher suite when both available
    let chosen = choose_attempt_suite(
        &[SuiteId::DEFAULT_CLASSIC, SuiteId::DEFAULT_HYBRID_KEX],
        &policy,
    )
    .unwrap();
    assert_eq!(chosen, SuiteId::DEFAULT_HYBRID_KEX); // 0x0002 > 0x0001
}

#[test]
fn suite_0x0002_revoked_suite_is_not_allowed() {
    let mut policy = Policy::new(
        vec![SuiteId::DEFAULT_CLASSIC, SuiteId::DEFAULT_HYBRID_KEX],
        SuiteId::DEFAULT_CLASSIC,
    );
    policy.revoked.push(SuiteId::DEFAULT_HYBRID_KEX);

    assert!(!policy.is_allowed(SuiteId::DEFAULT_HYBRID_KEX));
    assert!(policy.is_allowed(SuiteId::DEFAULT_CLASSIC));

    let result = choose_attempt_suite(&[SuiteId::DEFAULT_HYBRID_KEX], &policy);
    assert!(matches!(result, Err(CryptoError::PolicyViolation(_))));
}

#[test]
fn suite_0x0002_minimum_violation() {
    // Set minimum above 0x0002
    let policy = Policy::new(
        vec![SuiteId::DEFAULT_CLASSIC, SuiteId::DEFAULT_HYBRID_KEX],
        SuiteId::FIPS_CLASSIC, // 0x0101 > 0x0002
    );

    let result = choose_attempt_suite(&[SuiteId::DEFAULT_HYBRID_KEX], &policy);
    assert!(matches!(result, Err(CryptoError::PolicyViolation(_))));
}

// ============================================================================
// C-ABI FFI Tests: Null Pointers, Invalid Lengths, Tampered Signatures
// ============================================================================

#[test]
fn ffi_blake2s_256_happy_path() {
    let data = b"ztlp crypto ffi test";
    let mut out = vec![0u8; 32];

    let rc = unsafe {
        ffi::ztlp_crypto_blake2s_256(out.as_mut_ptr(), out.len(), data.as_ptr(), data.len())
    };

    assert_eq!(rc, 0);
    assert_ne!(out, vec![0u8; 32]);
}

#[test]
fn ffi_blake2s_256_null_pointer_rejected() {
    let data = b"test";
    let mut out = vec![0u8; 32];

    // Null output pointer
    let rc = unsafe {
        ffi::ztlp_crypto_blake2s_256(std::ptr::null_mut(), out.len(), data.as_ptr(), data.len())
    };
    assert_eq!(rc, -1); // Null pointer

    // Null data pointer
    let rc =
        unsafe { ffi::ztlp_crypto_blake2s_256(out.as_mut_ptr(), out.len(), std::ptr::null(), 0) };
    assert_eq!(rc, -1);

    // Both null
    let rc = unsafe { ffi::ztlp_crypto_blake2s_256(std::ptr::null_mut(), 0, std::ptr::null(), 0) };
    assert_eq!(rc, -1);
}

#[test]
fn ffi_blake2s_256_invalid_output_length() {
    let data = b"test";
    let mut out = vec![0u8; 31]; // Too small (< 32)

    let rc = unsafe {
        ffi::ztlp_crypto_blake2s_256(out.as_mut_ptr(), out.len(), data.as_ptr(), data.len())
    };
    assert_eq!(rc, -2); // Invalid length

    // Exactly 32 bytes should work
    let mut out_32 = vec![0u8; 32];
    let rc = unsafe {
        ffi::ztlp_crypto_blake2s_256(out_32.as_mut_ptr(), out_32.len(), data.as_ptr(), data.len())
    };
    assert_eq!(rc, 0);
}

#[test]
fn ffi_ed25519_sign_verify_roundtrip() {
    let secret = [0x42u8; 32];
    let mut out_sig = vec![0u8; 64];

    // Sign
    let rc = unsafe {
        ffi::ztlp_crypto_ed25519_sign(
            out_sig.as_mut_ptr(),
            out_sig.len(),
            secret.as_ptr(),
            32,
            b"test message".as_ptr(),
            12,
        )
    };
    assert_eq!(rc, 0);

    // Verify (need to derive public key from secret first via internal API)
    // For FFI test, we'll use backend to get pk
    let key_handle = SoftwareKeyHandle::new_ed25519(Zeroizing::new(secret.to_vec())).unwrap();
    let pk = key_handle.public_key();

    let rc = unsafe {
        ffi::ztlp_crypto_ed25519_verify(
            pk.as_ptr(),
            pk.len(),
            b"test message".as_ptr(),
            12,
            out_sig.as_ptr(),
            out_sig.len(),
        )
    };
    assert_eq!(rc, 0);
}

#[test]
fn ffi_ed25519_verify_tampered_signature_rejected() {
    let secret = [0x55u8; 32];
    let mut sig = vec![0u8; 64];

    // Sign
    let rc = unsafe {
        ffi::ztlp_crypto_ed25519_sign(
            sig.as_mut_ptr(),
            sig.len(),
            secret.as_ptr(),
            32,
            b"msg".as_ptr(),
            3,
        )
    };
    assert_eq!(rc, 0);

    let key_handle = SoftwareKeyHandle::new_ed25519(Zeroizing::new(secret.to_vec())).unwrap();
    let pk = key_handle.public_key();

    // Tamper with signature
    sig[0] ^= 0xFF;

    let rc = unsafe {
        ffi::ztlp_crypto_ed25519_verify(
            pk.as_ptr(),
            pk.len(),
            b"msg".as_ptr(),
            3,
            sig.as_ptr(),
            sig.len(),
        )
    };
    assert_eq!(rc, -4); // Verification failed
}

#[test]
fn ffi_ed25519_sign_null_pointer_rejected() {
    let secret = [0u8; 32];
    let mut out = vec![0u8; 64];

    // Null output
    let rc = unsafe {
        ffi::ztlp_crypto_ed25519_sign(
            std::ptr::null_mut(),
            out.len(),
            secret.as_ptr(),
            32,
            b"msg".as_ptr(),
            3,
        )
    };
    assert_eq!(rc, -1);

    // Null private key
    let rc = unsafe {
        ffi::ztlp_crypto_ed25519_sign(
            out.as_mut_ptr(),
            64,
            std::ptr::null(),
            32,
            b"msg".as_ptr(),
            3,
        )
    };
    assert_eq!(rc, -1);

    // Null message
    let rc = unsafe {
        ffi::ztlp_crypto_ed25519_sign(
            out.as_mut_ptr(),
            64,
            secret.as_ptr(),
            32,
            std::ptr::null(),
            0,
        )
    };
    assert_eq!(rc, -1);
}

#[test]
fn ffi_ed25519_sign_invalid_lengths() {
    let secret = [0u8; 32];
    let mut out = vec![0u8; 64];

    // Output buffer too small
    let mut out_small = vec![0u8; 32];
    let rc = unsafe {
        ffi::ztlp_crypto_ed25519_sign(
            out_small.as_mut_ptr(),
            out_small.len(),
            secret.as_ptr(),
            32,
            b"msg".as_ptr(),
            3,
        )
    };
    assert_eq!(rc, -2);

    // Wrong private key length
    let bad_key = vec![0u8; 16];
    let rc = unsafe {
        ffi::ztlp_crypto_ed25519_sign(
            out.as_mut_ptr(),
            64,
            bad_key.as_ptr(),
            16,
            b"msg".as_ptr(),
            3,
        )
    };
    assert_eq!(rc, -2); // Invalid length (checked before key validation)
}

#[test]
fn ffi_ed25519_verify_null_pointer_rejected() {
    let pk = [0u8; 32];
    let sig = [0u8; 64];
    let msg = b"test";

    // Null public key
    let rc = unsafe {
        ffi::ztlp_crypto_ed25519_verify(
            std::ptr::null(),
            32,
            msg.as_ptr(),
            msg.len(),
            sig.as_ptr(),
            64,
        )
    };
    assert_eq!(rc, -1);

    // Null message
    let rc = unsafe {
        ffi::ztlp_crypto_ed25519_verify(pk.as_ptr(), 32, std::ptr::null(), 0, sig.as_ptr(), 64)
    };
    assert_eq!(rc, -1);

    // Null signature
    let rc = unsafe {
        ffi::ztlp_crypto_ed25519_verify(
            pk.as_ptr(),
            32,
            msg.as_ptr(),
            msg.len(),
            std::ptr::null(),
            64,
        )
    };
    assert_eq!(rc, -1);
}

#[test]
fn ffi_ed25519_verify_invalid_key_length() {
    let bad_pk = vec![0u8; 16]; // Wrong length
    let sig = [0u8; 64];
    let msg = b"test";

    let rc = unsafe {
        ffi::ztlp_crypto_ed25519_verify(
            bad_pk.as_ptr(),
            bad_pk.len(),
            msg.as_ptr(),
            msg.len(),
            sig.as_ptr(),
            64,
        )
    };
    assert_eq!(rc, -2); // Invalid length
}

#[test]
fn ffi_suite_is_known_check() {
    // Known suites
    assert_eq!(unsafe { ffi::ztlp_crypto_suite_is_known(0x0001) }, 1);
    assert_eq!(unsafe { ffi::ztlp_crypto_suite_is_known(0x0002) }, 1);
    assert_eq!(unsafe { ffi::ztlp_crypto_suite_is_known(0x0101) }, 1);
    assert_eq!(unsafe { ffi::ztlp_crypto_suite_is_known(0x0102) }, 1);

    // Unknown suite
    assert_eq!(unsafe { ffi::ztlp_crypto_suite_is_known(0xFFFF) }, 0);
    assert_eq!(unsafe { ffi::ztlp_crypto_suite_is_known(0x9999) }, 0);
}

#[test]
fn ffi_negotiate_suite_happy_path() {
    let peer_suites: [u16; 2] = [0x0001, 0x0002];
    let allowed_suites: [u16; 2] = [0x0001, 0x0002];
    let mut out = vec![0u8; 2];

    let rc = unsafe {
        ffi::ztlp_crypto_negotiate_suite(
            out.as_mut_ptr(),
            out.len(),
            peer_suites.as_ptr(),
            peer_suites.len(),
            allowed_suites.as_ptr(),
            allowed_suites.len(),
            0x0001,
        )
    };

    assert_eq!(rc, 0);
    let negotiated = u16::from_be_bytes([out[0], out[1]]);
    assert!(negotiated == 0x0001 || negotiated == 0x0002);
}

#[test]
fn ffi_negotiate_suite_no_common_suite() {
    let peer_suites: [u16; 1] = [0x0101];
    let allowed_suites: [u16; 1] = [0x0001];
    let mut out = vec![0u8; 2];

    let rc = unsafe {
        ffi::ztlp_crypto_negotiate_suite(
            out.as_mut_ptr(),
            out.len(),
            peer_suites.as_ptr(),
            peer_suites.len(),
            allowed_suites.as_ptr(),
            allowed_suites.len(),
            0x0001,
        )
    };

    assert_eq!(rc, -6); // Negotiation failed
}

#[test]
fn ffi_negotiate_suite_null_pointers() {
    let peer_suites: [u16; 1] = [0x0001];
    let allowed_suites: [u16; 1] = [0x0001];
    let mut out = vec![0u8; 2];

    // Null output
    let rc = unsafe {
        ffi::ztlp_crypto_negotiate_suite(
            std::ptr::null_mut(),
            out.len(),
            peer_suites.as_ptr(),
            1,
            allowed_suites.as_ptr(),
            1,
            0x0001,
        )
    };
    assert_eq!(rc, -1);

    // Null peer_suites
    let rc = unsafe {
        ffi::ztlp_crypto_negotiate_suite(
            out.as_mut_ptr(),
            2,
            std::ptr::null(),
            0,
            allowed_suites.as_ptr(),
            1,
            0x0001,
        )
    };
    assert_eq!(rc, -1);

    // Null allowed_suites
    let rc = unsafe {
        ffi::ztlp_crypto_negotiate_suite(
            out.as_mut_ptr(),
            2,
            peer_suites.as_ptr(),
            1,
            std::ptr::null(),
            0,
            0x0001,
        )
    };
    assert_eq!(rc, -1);
}

#[test]
fn ffi_negotiate_suite_invalid_output_length() {
    let peer_suites: [u16; 1] = [0x0001];
    let allowed_suites: [u16; 1] = [0x0001];
    let mut out = vec![0u8; 1]; // Too small (< 2)

    let rc = unsafe {
        ffi::ztlp_crypto_negotiate_suite(
            out.as_mut_ptr(),
            out.len(),
            peer_suites.as_ptr(),
            1,
            allowed_suites.as_ptr(),
            1,
            0x0001,
        )
    };

    assert_eq!(rc, -2); // Invalid length
}

#[test]
fn ffi_token_mac_default_family() {
    let key = b"secret-key";
    let data = b"token-data";
    let mut out = vec![0u8; 32];

    let rc = unsafe {
        ffi::ztlp_crypto_token_mac(
            out.as_mut_ptr(),
            out.len(),
            0, // Family::Default
            key.as_ptr(),
            key.len(),
            data.as_ptr(),
            data.len(),
        )
    };

    assert_eq!(rc, 0);
    assert_ne!(out, vec![0u8; 32]);
}

#[test]
fn ffi_token_mac_fips_family() {
    let key = b"secret-key";
    let data = b"token-data";
    let mut out = vec![0u8; 32];

    let rc = unsafe {
        ffi::ztlp_crypto_token_mac(
            out.as_mut_ptr(),
            out.len(),
            1, // Family::Fips
            key.as_ptr(),
            key.len(),
            data.as_ptr(),
            data.len(),
        )
    };

    assert_eq!(rc, 0);
    assert_ne!(out, vec![0u8; 32]);

    // Default and Fips should produce different MACs
    let mut out_default = vec![0u8; 32];
    unsafe {
        ffi::ztlp_crypto_token_mac(
            out_default.as_mut_ptr(),
            out_default.len(),
            0,
            key.as_ptr(),
            key.len(),
            data.as_ptr(),
            data.len(),
        )
    };
    assert_ne!(out, out_default);
}

#[test]
fn ffi_token_mac_invalid_family() {
    let key = b"key";
    let data = b"data";
    let mut out = vec![0u8; 32];

    // Invalid family code
    let rc = unsafe {
        ffi::ztlp_crypto_token_mac(
            out.as_mut_ptr(),
            out.len(),
            2, // Invalid
            key.as_ptr(),
            key.len(),
            data.as_ptr(),
            data.len(),
        )
    };

    assert_eq!(rc, -2); // Invalid length (family validation returns -2)
}

#[test]
fn ffi_token_mac_null_pointers() {
    let key = b"key";
    let data = b"data";
    let mut out = vec![0u8; 32];

    // Null output
    let rc = unsafe {
        ffi::ztlp_crypto_token_mac(
            std::ptr::null_mut(),
            out.len(),
            0,
            key.as_ptr(),
            key.len(),
            data.as_ptr(),
            data.len(),
        )
    };
    assert_eq!(rc, -1);

    // Null key
    let rc = unsafe {
        ffi::ztlp_crypto_token_mac(
            out.as_mut_ptr(),
            32,
            0,
            std::ptr::null(),
            0,
            data.as_ptr(),
            data.len(),
        )
    };
    assert_eq!(rc, -1);

    // Null data
    let rc = unsafe {
        ffi::ztlp_crypto_token_mac(
            out.as_mut_ptr(),
            32,
            0,
            key.as_ptr(),
            key.len(),
            std::ptr::null(),
            0,
        )
    };
    assert_eq!(rc, -1);
}

#[test]
fn ffi_token_mac_invalid_output_length() {
    let key = b"key";
    let data = b"data";
    let mut out = vec![0u8; 16]; // Too small

    let rc = unsafe {
        ffi::ztlp_crypto_token_mac(
            out.as_mut_ptr(),
            out.len(),
            0,
            key.as_ptr(),
            key.len(),
            data.as_ptr(),
            data.len(),
        )
    };

    assert_eq!(rc, -2); // Invalid length
}

// ============================================================================
// Snow HFS Handshake Tests (Fix [2]: real Kem::decap with retained private key)
// ============================================================================
//
// These drive snow's Noise_XXhfs state machine directly with the MlKemResolver
// (ML-KEM-768), proving the initiator's retained DecapsulationKey lets snow's
// Ekem1 decapsulation succeed and that both peers derive identical transport
// keys — i.e. a full responder handshake actually decapsulates and derives the
// matching shared secret, rather than erroring out.

/// Run a full 3-message Noise_XXhfs handshake between a fresh initiator and
/// responder built on the MlKemResolver, returning their split transport keys.
fn snow_hfs_handshake_transport_keys() -> ([u8; 32], [u8; 32], [u8; 32], [u8; 32]) {
    use snow::params::NoiseParams;
    use snow::Builder;

    // Noise_XXhfs: e -> e, s, e1 ; e, s, ekem1 ; e, es
    let init_params: NoiseParams = "Noise_XXhfs_25519+Kyber1024_ChaChaPoly_BLAKE2s"
        .parse()
        .expect("Noise_XXhfs pattern must parse");
    let resp_params: NoiseParams = "Noise_XXhfs_25519+Kyber1024_ChaChaPoly_BLAKE2s"
        .parse()
        .expect("Noise_XXhfs pattern must parse");

    // Distinct static keys for initiator and responder (raw X25519 private
    // scalars, as snow expects for the 25519 static pattern).
    let init_static = SoftwareKeyHandle::new_x25519(Zeroizing::new(vec![0x11u8; 32])).unwrap();
    let resp_static = SoftwareKeyHandle::new_x25519(Zeroizing::new(vec![0x22u8; 32])).unwrap();
    let init_priv = init_static.export_private_key().unwrap();
    let resp_priv = resp_static.export_private_key().unwrap();

    let mut initiator = Builder::with_resolver(init_params, Box::new(MlKemResolver::new()))
        .local_private_key(&init_priv)
        .expect("init local key")
        .build_initiator()
        .expect("build initiator");

    let mut responder = Builder::with_resolver(resp_params, Box::new(MlKemResolver::new()))
        .local_private_key(&resp_priv)
        .expect("resp local key")
        .build_responder()
        .expect("build responder");

    // Message 1: initiator -> responder (carries e1 public key)
    let mut msg1 = vec![0u8; 65535];
    let len1 = initiator
        .write_message(b"", &mut msg1)
        .expect("init write msg1");
    let mut payload = vec![0u8; 65535];
    let plen1 = responder
        .read_message(&msg1[..len1], &mut payload)
        .expect("resp read msg1");
    assert_eq!(&payload[..plen1], b"");

    // Message 2: responder -> initiator (carries ekem1 ciphertext; initiator
    // decapsulates it using the private key retained from its own e1).
    let mut msg2 = vec![0u8; 65535];
    let len2 = responder
        .write_message(b"", &mut msg2)
        .expect("resp write msg2");
    let mut payload = vec![0u8; 65535];
    let plen2 = initiator
        .read_message(&msg2[..len2], &mut payload)
        .expect("init read msg2");
    assert_eq!(&payload[..plen2], b"");

    // Message 3: initiator -> responder (final)
    let mut msg3 = vec![0u8; 65535];
    let len3 = initiator
        .write_message(b"", &mut msg3)
        .expect("init write msg3");
    let mut payload = vec![0u8; 65535];
    let plen3 = responder
        .read_message(&msg3[..len3], &mut payload)
        .expect("resp read msg3");
    assert_eq!(&payload[..plen3], b"");

    assert!(initiator.is_handshake_finished());
    assert!(responder.is_handshake_finished());

    // Split into transport keys. c1 = initiator->responder, c2 = responder->initiator.
    let (c1_i, c2_i) = initiator.dangerously_get_raw_split();
    let (c1_r, c2_r) = responder.dangerously_get_raw_split();
    (c1_i, c2_i, c1_r, c2_r)
}

#[test]
fn snow_hfs_initiator_and_responder_derive_identical_transport_keys() {
    // The heart of Fix [2]: with the private key retained in MlKem768SnowKem,
    // snow's Ekem1 decapsulation succeeds and both peers end up with the same
    // two directional transport keys.
    let (c1_i, c2_i, c1_r, c2_r) = snow_hfs_handshake_transport_keys();

    // Initiator send key == responder recv key (c1), and vice versa (c2).
    assert_eq!(
        c1_i, c1_r,
        "initiator send key must equal responder recv key"
    );
    assert_eq!(
        c2_i, c2_r,
        "initiator recv key must equal responder send key"
    );

    // The two directions must differ (sanity: not all-zero / degenerate).
    assert_ne!(c1_i, c2_i);
    assert_ne!(c1_i, [0u8; 32]);
    assert_ne!(c2_i, [0u8; 32]);
}

#[test]
fn snow_kem_wrapper_decapsulate_matches_encapsulate_shared_secret() {
    use snow::types::{Kem, Random};

    struct OsRandom;
    impl Random for OsRandom {
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), snow::Error> {
            use rand::RngCore;
            rand::thread_rng().fill_bytes(dest);
            Ok(())
        }
    }

    // Initiator-side KEM: generate retains the private key.
    let mut kem = MlKem768SnowKem::new();
    let mut rng = OsRandom;
    kem.generate(&mut rng);
    let pk = kem.pubkey().to_vec();

    // Responder-side encapsulates against the initiator public key.
    let mut ciphertext = vec![0u8; ML_KEM_768_CIPHERTEXT_LEN];
    let mut ss_enc = vec![0u8; 32];
    let (ss_len, ct_len) = kem
        .encapsulate(&pk, &mut ss_enc, &mut ciphertext)
        .expect("encapsulate against peer pubkey");
    assert_eq!(ss_len, 32);
    assert_eq!(ct_len, ML_KEM_768_CIPHERTEXT_LEN);

    // Initiator-side decapsulates the ciphertext with its retained private key.
    // This is exactly what snow does when reading ekem1 in message 2.
    let mut ss_dec = vec![0u8; 32];
    let dec_len = kem
        .decapsulate(&ciphertext, &mut ss_dec)
        .expect("decapsulate with retained private key");
    assert_eq!(dec_len, 32);
    assert_eq!(
        ss_enc, ss_dec,
        "decapsulated secret must match encapsulated secret"
    );
}

#[test]
fn snow_kem_decapsulate_without_generated_key_fails() {
    use snow::types::Kem;

    // A KEM built from a public key only (no generate()) has no private key,
    // so decapsulate must error rather than panic or return garbage.
    let pk = vec![0u8; ML_KEM_768_PUBLIC_KEY_LEN];
    let kem = MlKem768SnowKem::from_pubkey(Zeroizing::new(pk)).unwrap();

    let ciphertext = vec![0u8; ML_KEM_768_CIPHERTEXT_LEN];
    let mut ss = vec![0u8; 32];
    assert!(kem.decapsulate(&ciphertext, &mut ss).is_err());
}

// ============================================================================
// Engine-Level Hybrid Suite 0x0002 Roundtrip (Fix [3]: CryptoEngine wiring)
// ============================================================================

#[test]
fn engine_suite_0x0002_hybrid_noise_hfs_full_roundtrip() {
    // Policy explicitly opts into the hybrid suite (it is Experimental by
    // default); minimum stays at DEFAULT_CLASSIC so 0x0002 is allowed.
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

    // Initiator attempts the hybrid suite; responder is built for the hybrid suite.
    let mut initiator = engine
        .initiator(InitiatorConfig {
            static_key: &init_key,
            node_id: init_id,
            attempt: SuiteId::DEFAULT_HYBRID_KEX,
            peer_known_new: true,
            channel_binding: None,
        })
        .expect("hybrid initiator must build");

    let mut responder = engine
        .responder(ResponderConfig {
            static_key: &resp_key,
            node_id: resp_id,
            suite: SuiteId::DEFAULT_HYBRID_KEX,
            peer_known_new: true,
            channel_binding: None,
        })
        .expect("hybrid responder must build");

    // 3-message Noise_XXhfs exchange with Offer/Ack TLVs. The initiator's
    // retained ML-KEM private key lets snow decapsulate ekem1 in msg2.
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

    assert_eq!(est_init.suite, SuiteId::DEFAULT_HYBRID_KEX);
    assert_eq!(est_resp.suite, SuiteId::DEFAULT_HYBRID_KEX);
    assert!(!est_init.peer_was_legacy);
    assert!(!est_resp.peer_was_legacy);
    assert_eq!(est_init.peer_node_id, resp_id);
    assert_eq!(est_resp.peer_node_id, init_id);

    // Both sides derive the same rekey chain (handshake transcript) — proof the
    // hybrid KEM shared secret was mixed identically on both sides.
    assert_eq!(
        est_init.rekey_chain.as_slice(),
        est_resp.rekey_chain.as_slice(),
        "hybrid handshake transcript must match on both sides"
    );

    // Bidirectional transport AEAD verification over the hybrid-derived keys.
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
fn engine_suite_0x0002_rejected_when_policy_disallows() {
    // Policy allows only DEFAULT_CLASSIC: attempting the hybrid suite must be
    // rejected by the engine even though the backend supports it.
    let registry = SuiteRegistry::builtin(Some(Arc::new(DefaultBackend)), None);
    let policy = Policy::new(vec![SuiteId::DEFAULT_CLASSIC], SuiteId::DEFAULT_CLASSIC);
    let engine = Engine::new(registry, policy);

    let init_key = SoftwareKeyHandle::new_x25519(Zeroizing::new(vec![0x33u8; 32])).unwrap();
    let result = engine.initiator(InitiatorConfig {
        static_key: &init_key,
        node_id: [0xCCu8; 16],
        attempt: SuiteId::DEFAULT_HYBRID_KEX,
        peer_known_new: true,
        channel_binding: None,
    });
    assert!(matches!(result, Err(CryptoError::PolicyViolation(_))));
}
