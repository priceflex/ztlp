//! Windows TPM 2.0 hardware attestation (`TPM2_Certify` / `TPMS_ATTEST`)
//! parsing and Attestation Key (AK) signature verification (HW-19).
//!
//! Follows TCG TPM 2.0 Library Specification Part 2 (`TPMS_ATTEST` & `TPMS_CERTIFY_INFO`):
//! - `magic` (`u32`): MUST equal `TPM_GENERATED_VALUE` (`0xff544347`, `"\xffTCG"`)
//! - `type` (`u16`): MUST equal `TPM_ST_ATTEST_CERTIFY` (`0x8017`)
//! - `qualifiedSigner` (`TPM2B_NAME`: u16 len + bytes)
//! - `extraData` (`TPM2B_DATA`: u16 len + bytes — bound to enrollment challenge nonce)
//! - `clockInfo` (`TPMS_CLOCK_INFO`: 17 bytes = u64 clock + u32 resetCount + u32 restartCount + u8 safe)
//! - `firmwareVersion` (`u64`: 8 bytes)
//! - `attested` (`TPMS_CERTIFY_INFO`: `TPM2B_NAME` name + `TPM2B_NAME` qualifiedName)

use std::fmt;

use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use subtle::ConstantTimeEq;

/// TCG TPM 2.0 `TPM_GENERATED_VALUE` (`0xff544347`).
pub const TPM_GENERATED_VALUE: u32 = 0xff54_4347;

/// TCG TPM 2.0 `TPM_ST_ATTEST_CERTIFY` (`0x8017`).
pub const TPM_ST_ATTEST_CERTIFY: u16 = 0x8017;

/// Input bundle for verifying a `TPM2_Certify` proof signed by a TPM Attestation Key (AK).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TpmCertifyProof {
    /// Raw `TPMS_ATTEST` bytes returned by `TPM2_Certify`.
    pub attest_blob: Vec<u8>,
    /// Raw 64-byte `(r || s)` P-256 ECDSA signature produced by the AK over `attest_blob`.
    pub ak_signature_raw: [u8; 64],
    /// Uncompressed 65-byte SEC1 P-256 public key of the TPM Attestation Key (`0x04 || X || Y`).
    pub ak_pubkey: [u8; 65],
    /// 32-byte server-issued enrollment nonce expected in `TPMS_ATTEST.extraData`.
    pub expected_nonce: [u8; 32],
}

/// Verified fields extracted from a cryptographically validated `TPMS_ATTEST` certify structure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedTpmCertify {
    pub qualified_signer: Vec<u8>,
    pub extra_data: Vec<u8>,
    pub firmware_version: u64,
    pub certified_name: Vec<u8>,
    pub certified_qualified_name: Vec<u8>,
}

/// Errors returned by [`verify_tpm2_certify_proof`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TpmAttestationError {
    InvalidPublicKey,
    InvalidSignature,
    TruncatedAttestBlob,
    TrailingBytes,
    InvalidMagic,
    UnsupportedAttestType(u16),
    NonceMismatch,
    EmptyCertifiedName,
}

impl fmt::Display for TpmAttestationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPublicKey => write!(f, "invalid P-256 TPM Attestation Key public key"),
            Self::InvalidSignature => write!(f, "TPM AK ECDSA signature verification failed"),
            Self::TruncatedAttestBlob => write!(f, "TPMS_ATTEST blob is truncated"),
            Self::TrailingBytes => write!(f, "TPMS_ATTEST blob contains trailing bytes"),
            Self::InvalidMagic => write!(f, "TPMS_ATTEST magic is not TPM_GENERATED_VALUE"),
            Self::UnsupportedAttestType(t) => {
                write!(
                    f,
                    "unsupported TPMS_ATTEST type 0x{t:04x} (expected 0x8017)"
                )
            }
            Self::NonceMismatch => write!(f, "TPMS_ATTEST extraData does not match expected nonce"),
            Self::EmptyCertifiedName => write!(f, "TPMS_CERTIFY_INFO certified name is empty"),
        }
    }
}

impl std::error::Error for TpmAttestationError {}

fn read_u16_be(buf: &[u8], pos: &mut usize) -> Result<u16, TpmAttestationError> {
    let end = pos
        .checked_add(2)
        .ok_or(TpmAttestationError::TruncatedAttestBlob)?;
    let slice = buf
        .get(*pos..end)
        .ok_or(TpmAttestationError::TruncatedAttestBlob)?;
    *pos = end;
    Ok(u16::from_be_bytes([slice[0], slice[1]]))
}

fn read_u32_be(buf: &[u8], pos: &mut usize) -> Result<u32, TpmAttestationError> {
    let end = pos
        .checked_add(4)
        .ok_or(TpmAttestationError::TruncatedAttestBlob)?;
    let slice = buf
        .get(*pos..end)
        .ok_or(TpmAttestationError::TruncatedAttestBlob)?;
    *pos = end;
    Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_be(buf: &[u8], pos: &mut usize) -> Result<u64, TpmAttestationError> {
    let end = pos
        .checked_add(8)
        .ok_or(TpmAttestationError::TruncatedAttestBlob)?;
    let slice = buf
        .get(*pos..end)
        .ok_or(TpmAttestationError::TruncatedAttestBlob)?;
    *pos = end;
    Ok(u64::from_be_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn read_tpm2b(buf: &[u8], pos: &mut usize) -> Result<Vec<u8>, TpmAttestationError> {
    let len = usize::from(read_u16_be(buf, pos)?);
    let end = pos
        .checked_add(len)
        .ok_or(TpmAttestationError::TruncatedAttestBlob)?;
    let slice = buf
        .get(*pos..end)
        .ok_or(TpmAttestationError::TruncatedAttestBlob)?;
    *pos = end;
    Ok(slice.to_vec())
}

/// Cryptographically verify a `TPM2_Certify` proof signed by a P-256 TPM Attestation Key.
///
/// Verification order (fail-closed):
/// 1. Parse `ak_pubkey` on P-256 and verify `ak_signature_raw` over `attest_blob`.
/// 2. Parse `TPMS_ATTEST` and verify `magic == TPM_GENERATED_VALUE` and `type == TPM_ST_ATTEST_CERTIFY`.
/// 3. Verify `extraData` matches `expected_nonce` in constant time.
/// 4. Verify non-empty `certified_name` and zero trailing bytes.
pub fn verify_tpm2_certify_proof(
    proof: &TpmCertifyProof,
) -> Result<VerifiedTpmCertify, TpmAttestationError> {
    let vk = VerifyingKey::from_sec1_bytes(&proof.ak_pubkey)
        .map_err(|_| TpmAttestationError::InvalidPublicKey)?;
    let sig = Signature::from_slice(&proof.ak_signature_raw)
        .map_err(|_| TpmAttestationError::InvalidSignature)?;
    vk.verify(&proof.attest_blob, &sig)
        .map_err(|_| TpmAttestationError::InvalidSignature)?;

    let buf = &proof.attest_blob;
    let mut pos = 0usize;

    let magic = read_u32_be(buf, &mut pos)?;
    if magic != TPM_GENERATED_VALUE {
        return Err(TpmAttestationError::InvalidMagic);
    }

    let attest_type = read_u16_be(buf, &mut pos)?;
    if attest_type != TPM_ST_ATTEST_CERTIFY {
        return Err(TpmAttestationError::UnsupportedAttestType(attest_type));
    }

    let qualified_signer = read_tpm2b(buf, &mut pos)?;
    let extra_data = read_tpm2b(buf, &mut pos)?;

    // TPMS_CLOCK_INFO: clock (8) + resetCount (4) + restartCount (4) + safe (1) = 17 bytes
    let clock_end = pos
        .checked_add(17)
        .ok_or(TpmAttestationError::TruncatedAttestBlob)?;
    if buf.len() < clock_end {
        return Err(TpmAttestationError::TruncatedAttestBlob);
    }
    pos = clock_end;

    let firmware_version = read_u64_be(buf, &mut pos)?;
    let certified_name = read_tpm2b(buf, &mut pos)?;
    let certified_qualified_name = read_tpm2b(buf, &mut pos)?;

    if pos != buf.len() {
        return Err(TpmAttestationError::TrailingBytes);
    }
    if extra_data.len() != proof.expected_nonce.len()
        || !bool::from(extra_data.as_slice().ct_eq(&proof.expected_nonce))
    {
        return Err(TpmAttestationError::NonceMismatch);
    }
    if certified_name.is_empty() {
        return Err(TpmAttestationError::EmptyCertifiedName);
    }

    Ok(VerifiedTpmCertify {
        qualified_signer,
        extra_data,
        firmware_version,
        certified_name,
        certified_qualified_name,
    })
}

/// Build a canonical TCG `TPMS_ATTEST` (`TPM_ST_ATTEST_CERTIFY`) binary blob for tests and vectors.
pub fn build_test_tpms_attest_certify(nonce: &[u8], certified_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&TPM_GENERATED_VALUE.to_be_bytes());
    out.extend_from_slice(&TPM_ST_ATTEST_CERTIFY.to_be_bytes());
    // qualifiedSigner (34-byte synthetic TPM2B_NAME)
    let signer = [0x11u8; 34];
    out.extend_from_slice(&(signer.len() as u16).to_be_bytes());
    out.extend_from_slice(&signer);
    // extraData (nonce)
    out.extend_from_slice(&(nonce.len() as u16).to_be_bytes());
    out.extend_from_slice(nonce);
    // TPMS_CLOCK_INFO (17 bytes: clock=1, reset=0, restart=0, safe=1)
    out.extend_from_slice(&1u64.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.push(1u8);
    // firmwareVersion (8 bytes)
    out.extend_from_slice(&0x0007_0055_0001_0000u64.to_be_bytes());
    // TPMS_CERTIFY_INFO: name + qualifiedName
    out.extend_from_slice(&(certified_name.len() as u16).to_be_bytes());
    out.extend_from_slice(certified_name);
    let qname = [0x22u8; 34];
    out.extend_from_slice(&(qname.len() as u16).to_be_bytes());
    out.extend_from_slice(&qname);
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use p256::ecdsa::{signature::Signer, SigningKey};

    #[test]
    fn rejects_trailing_bytes_and_empty_certified_name() {
        let sk = SigningKey::from_slice(&[0x77; 32]).unwrap();
        let vk_point = sk.verifying_key().to_sec1_point(false);
        let mut ak_pubkey = [0u8; 65];
        ak_pubkey.copy_from_slice(vk_point.as_bytes());
        let nonce = [0x44u8; 32];

        // Trailing bytes rejected
        let mut blob_trailing = build_test_tpms_attest_certify(&nonce, &[0xAA; 34]);
        blob_trailing.push(0x99);
        let sig: Signature = sk.sign(&blob_trailing);
        let proof = TpmCertifyProof {
            attest_blob: blob_trailing,
            ak_signature_raw: sig.to_bytes().into(),
            ak_pubkey,
            expected_nonce: nonce,
        };
        assert_eq!(
            verify_tpm2_certify_proof(&proof),
            Err(TpmAttestationError::TrailingBytes)
        );

        // Empty certified name rejected
        let blob_empty = build_test_tpms_attest_certify(&nonce, &[]);
        let sig2: Signature = sk.sign(&blob_empty);
        let proof2 = TpmCertifyProof {
            attest_blob: blob_empty,
            ak_signature_raw: sig2.to_bytes().into(),
            ak_pubkey,
            expected_nonce: nonce,
        };
        assert_eq!(
            verify_tpm2_certify_proof(&proof2),
            Err(TpmAttestationError::EmptyCertifiedName)
        );
    }

    #[test]
    fn rejects_truncated_blob_and_unsupported_attest_type() {
        let sk = SigningKey::from_slice(&[0x88; 32]).unwrap();
        let vk_point = sk.verifying_key().to_sec1_point(false);
        let mut ak_pubkey = [0u8; 65];
        ak_pubkey.copy_from_slice(vk_point.as_bytes());
        let nonce = [0x55u8; 32];

        // Signed truncated blob -> TruncatedAttestBlob
        let full = build_test_tpms_attest_certify(&nonce, &[0xBB; 34]);
        let truncated = full[..12].to_vec();
        let sig_trunc: Signature = sk.sign(&truncated);
        let proof_trunc = TpmCertifyProof {
            attest_blob: truncated,
            ak_signature_raw: sig_trunc.to_bytes().into(),
            ak_pubkey,
            expected_nonce: nonce,
        };
        assert_eq!(
            verify_tpm2_certify_proof(&proof_trunc),
            Err(TpmAttestationError::TruncatedAttestBlob)
        );

        // Signed wrong attest type (0x8018 Quote instead of 0x8017 Certify) -> UnsupportedAttestType
        let mut wrong_type = full;
        wrong_type[4] = 0x80;
        wrong_type[5] = 0x18;
        let sig_type: Signature = sk.sign(&wrong_type);
        let proof_type = TpmCertifyProof {
            attest_blob: wrong_type,
            ak_signature_raw: sig_type.to_bytes().into(),
            ak_pubkey,
            expected_nonce: nonce,
        };
        assert_eq!(
            verify_tpm2_certify_proof(&proof_type),
            Err(TpmAttestationError::UnsupportedAttestType(0x8018))
        );
    }
}
