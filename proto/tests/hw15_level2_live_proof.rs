use p256::ecdsa::{signature::Signer, SigningKey, VerifyingKey};
use ztlp_proto::agent::device_bound_proof::{
    canonical_device_bound_payload, effective_level2_assurance, verify_device_bound_proof,
    DeviceBoundProof, DeviceBoundProofError, DEVICE_BOUND_PROOF_TTL_SECS,
};

fn sign_proof(sk: &SigningKey, nonce: [u8; 32], ts: u64, aud: &str) -> DeviceBoundProof {
    let payload = canonical_device_bound_payload(&nonce, ts, aud);
    let sig: p256::ecdsa::Signature = sk.sign(&payload);
    let raw: [u8; 64] = sig.to_bytes().into();
    DeviceBoundProof {
        nonce,
        timestamp: ts,
        audience: aud.to_string(),
        signature_rs: raw,
    }
}

#[test]
fn valid_p256_device_bound_proof_verifies_and_roundtrips_wire() {
    let sk = SigningKey::from_slice(&[0x33u8; 32]).expect("test P-256 key");
    let vk = VerifyingKey::from(&sk);
    let sec1 = vk.to_sec1_point(false).as_bytes().to_vec();
    let nonce = [0xABu8; 32];
    let now = 1_767_040_000;

    let proof = sign_proof(&sk, nonce, now, "whoami");
    let wire = proof.to_wire();
    let parsed = DeviceBoundProof::from_wire(&wire).expect("wire roundtrip");
    assert_eq!(parsed, proof);

    verify_device_bound_proof(
        &parsed,
        &sec1,
        &nonce,
        "whoami",
        now + 10,
        DEVICE_BOUND_PROOF_TTL_SECS,
    )
    .expect("valid live proof must verify");
}

#[test]
fn wrong_key_wrong_nonce_wrong_audience_and_stale_proof_all_fail_closed() {
    let sk_real = SigningKey::from_slice(&[0x44u8; 32]).expect("real key");
    let sk_other = SigningKey::from_slice(&[0x55u8; 32]).expect("other key");
    let sec1_real = VerifyingKey::from(&sk_real)
        .to_sec1_point(false)
        .as_bytes()
        .to_vec();
    let nonce = [0x12u8; 32];
    let now = 1_767_040_000;

    // 1. Stolen identity.json without hardware key (signed by wrong P-256 key) -> InvalidSignature
    let forged = sign_proof(&sk_other, nonce, now, "whoami");
    assert_eq!(
        verify_device_bound_proof(&forged, &sec1_real, &nonce, "whoami", now, 300).unwrap_err(),
        DeviceBoundProofError::InvalidSignature
    );

    // 2. Replayed nonce from another session -> NonceMismatch
    let valid = sign_proof(&sk_real, nonce, now, "whoami");
    let other_nonce = [0x99u8; 32];
    assert_eq!(
        verify_device_bound_proof(&valid, &sec1_real, &other_nonce, "whoami", now, 300)
            .unwrap_err(),
        DeviceBoundProofError::NonceMismatch
    );

    // 3. Wrong audience -> AudienceMismatch
    assert_eq!(
        verify_device_bound_proof(&valid, &sec1_real, &nonce, "admin", now, 300).unwrap_err(),
        DeviceBoundProofError::AudienceMismatch
    );

    // 4. Stale (> TTL) or future-dated (> 60s skew) -> Expired / FutureTimestamp
    assert!(matches!(
        verify_device_bound_proof(&valid, &sec1_real, &nonce, "whoami", now + 301, 300)
            .unwrap_err(),
        DeviceBoundProofError::Expired
    ));
    let future = sign_proof(&sk_real, nonce, now + 120, "whoami");
    assert!(matches!(
        verify_device_bound_proof(&future, &sec1_real, &nonce, "whoami", now, 300).unwrap_err(),
        DeviceBoundProofError::FutureTimestamp
    ));
}

#[test]
fn d7_fail_closed_downgrades_unproven_level2_claims_to_software() {
    // Per D-7: Level 2 claims WITHOUT live hardware proof MUST fail closed to "software" (Level 1).
    for claim in ["device-bound", "tpm", "secure_enclave", "hardware"] {
        assert_eq!(
            effective_level2_assurance(claim, false),
            "software",
            "unproven '{claim}' claim must downgrade to software (Level 1)"
        );
        assert_eq!(
            effective_level2_assurance(claim, true),
            "device-bound",
            "proven '{claim}' claim must emit device-bound (Level 2)"
        );
    }
    assert_eq!(effective_level2_assurance("software", false), "software");
    assert_eq!(effective_level2_assurance("software", true), "software");
    assert_eq!(effective_level2_assurance("unknown", false), "unknown");
}
