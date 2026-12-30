#![cfg(feature = "tokio-runtime")]

use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use ztlp_proto::agent::tpm_attestation::{
    build_test_tpms_attest_certify, verify_tpm2_certify_proof, TpmAttestationError,
    TpmCertifyProof, TPM_GENERATED_VALUE, TPM_ST_ATTEST_CERTIFY,
};

#[test]
fn valid_tpm2_certify_proof_verifies_ak_signature_magic_type_and_nonce() {
    assert_eq!(TPM_GENERATED_VALUE, 0xff54_4347);
    assert_eq!(TPM_ST_ATTEST_CERTIFY, 0x8017);

    let ak_sk = SigningKey::from_slice(&[0x55; 32]).expect("valid P-256 signing key");
    let ak_vk = ak_sk.verifying_key().to_encoded_point(false);
    let mut ak_pubkey = [0u8; 65];
    ak_pubkey.copy_from_slice(ak_vk.as_bytes());

    let nonce = [0xAB; 32];
    let certified_name = [0xCD; 34]; // TPM2B_NAME (2B alg + 32B SHA-256)
    let attest_blob = build_test_tpms_attest_certify(&nonce, &certified_name);
    let sig: Signature = ak_sk.sign(&attest_blob);

    let proof = TpmCertifyProof {
        attest_blob: attest_blob.clone(),
        ak_signature_raw: sig.to_bytes().into(),
        ak_pubkey,
        expected_nonce: nonce,
    };

    let verified = verify_tpm2_certify_proof(&proof).expect("valid TPM2_Certify proof must verify");
    assert_eq!(verified.extra_data, nonce);
    assert_eq!(verified.certified_name, certified_name);

    // Wrong nonce must fail closed
    let mut bad_nonce = proof.clone();
    bad_nonce.expected_nonce[0] ^= 0xFF;
    assert!(matches!(
        verify_tpm2_certify_proof(&bad_nonce),
        Err(TpmAttestationError::NonceMismatch)
    ));

    // Tampered attest blob must fail signature verification
    let mut tampered = proof.clone();
    tampered.attest_blob[10] ^= 0x01;
    assert!(matches!(
        verify_tpm2_certify_proof(&tampered),
        Err(TpmAttestationError::InvalidSignature)
    ));

    // Non-TPM magic must fail closed BEFORE trusting fields
    let mut bad_magic = attest_blob;
    bad_magic[0] = 0x00;
    let bad_magic_sig: Signature = ak_sk.sign(&bad_magic);
    let bad_magic_proof = TpmCertifyProof {
        attest_blob: bad_magic,
        ak_signature_raw: bad_magic_sig.to_bytes().into(),
        ak_pubkey,
        expected_nonce: nonce,
    };
    assert!(matches!(
        verify_tpm2_certify_proof(&bad_magic_proof),
        Err(TpmAttestationError::InvalidMagic)
    ));
}
