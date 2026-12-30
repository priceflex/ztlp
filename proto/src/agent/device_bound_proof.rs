//! HW-15: Level 2 live P-256 device-bound proof verification.
//!
//! Implements a challenge-response proof of hardware-backed key possession.
//! The device signs a canonical payload containing a nonce, timestamp, and
//! audience using its enrolled P-256 private key. The verifier checks:
//! - Nonce matches the expected session challenge.
//! - Audience matches the expected context.
//! - Timestamp is fresh (within TTL) and not from the future.
//! - Signature is valid over the canonical payload using the enrolled SEC1 public key.
//!
//! D-7 fail-closed downgrade: if a claimed Level 2 assurance (device-bound, TPM,
//! secure enclave, etc.) is not backed by a live verified proof, it MUST downgrade
//! to "software" (Level 1).

/// Domain separator for canonical payload construction.
pub const DEVICE_BOUND_PROOF_DOMAIN: &[u8] = b"ztlp-device-bound-v1:";

/// Default TTL for proofs (300 seconds = 5 minutes).
pub const DEVICE_BOUND_PROOF_TTL_SECS: u64 = 300;

/// Maximum tolerated future skew (60 seconds) when verifying timestamps.
pub const DEVICE_BOUND_FUTURE_SKEW_SECS: u64 = 60;

/// Errors that can occur during device-bound proof verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceBoundProofError {
    /// Public key is invalid or not a valid P-256 SEC1 point.
    InvalidPublicKey,
    /// Signature verification failed.
    InvalidSignature,
    /// Nonce in proof does not match expected nonce.
    NonceMismatch,
    /// Audience in proof does not match expected audience.
    AudienceMismatch,
    /// Proof timestamp is older than the TTL.
    Expired,
    /// Proof timestamp is more than `DEVICE_BOUND_FUTURE_SKEW_SECS` in the future.
    FutureTimestamp,
    /// Wire format is malformed.
    MalformedWire(String),
}

impl std::fmt::Display for DeviceBoundProofError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPublicKey => write!(f, "invalid P-256 public key"),
            Self::InvalidSignature => write!(f, "signature verification failed"),
            Self::NonceMismatch => write!(f, "nonce mismatch"),
            Self::AudienceMismatch => write!(f, "audience mismatch"),
            Self::Expired => write!(f, "proof expired"),
            Self::FutureTimestamp => write!(f, "proof timestamp from the future"),
            Self::MalformedWire(msg) => write!(f, "malformed wire format: {}", msg),
        }
    }
}

impl std::error::Error for DeviceBoundProofError {}

/// A device-bound proof of key possession.
///
/// The device signs the canonical payload (domain + nonce + timestamp + audience)
/// using its enrolled P-256 private key. The signature is transmitted as raw 64-byte
/// `r || s` format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceBoundProof {
    /// 32-byte challenge nonce issued by the verifier.
    pub nonce: [u8; 32],
    /// Unix timestamp (seconds since epoch) when the proof was created.
    pub timestamp: u64,
    /// Audience string binding the proof to a specific context (e.g., "whoami", "admin").
    pub audience: String,
    /// Raw 64-byte ECDSA signature (`r || s`).
    pub signature_rs: [u8; 64],
}

impl DeviceBoundProof {
    /// Serialize to an unambiguous wire format.
    ///
    /// Format: `v1;n=<hex64>;ts=<u64>;aud=<hex-audience>;sig=<hex128>`
    ///
    /// The audience is hex-encoded to avoid delimiter conflicts. The wire format
    /// is strictly validated on parse (rejects missing/duplicate/unknown fields,
    /// bad hex lengths, non-v1 version).
    pub fn to_wire(&self) -> String {
        format!(
            "v1;n={};ts={};aud={};sig={}",
            hex::encode(self.nonce),
            self.timestamp,
            hex::encode(self.audience.as_bytes()),
            hex::encode(self.signature_rs)
        )
    }

    /// Parse from wire format.
    ///
    /// Strictly rejects:
    /// - Missing required fields
    /// - Duplicate fields
    /// - Unknown fields
    /// - Invalid hex encoding
    /// - Wrong hex lengths
    /// - Non-v1 version prefix
    pub fn from_wire(wire: &str) -> Result<Self, DeviceBoundProofError> {
        if !wire.starts_with("v1;") {
            return Err(DeviceBoundProofError::MalformedWire(
                "missing or invalid version prefix".to_string(),
            ));
        }

        let parts: Vec<&str> = wire.split(';').collect();
        if parts.len() != 5 {
            return Err(DeviceBoundProofError::MalformedWire(format!(
                "expected 5 fields, got {}",
                parts.len()
            )));
        }

        let mut nonce = None;
        let mut timestamp = None;
        let mut audience = None;
        let mut signature_rs = None;

        for part in &parts[1..] {
            if let Some(rest) = part.strip_prefix("n=") {
                if nonce.is_some() {
                    return Err(DeviceBoundProofError::MalformedWire(
                        "duplicate nonce field".to_string(),
                    ));
                }
                if rest.len() != 64 {
                    return Err(DeviceBoundProofError::MalformedWire(
                        "nonce hex must be 64 characters".to_string(),
                    ));
                }
                let decoded = hex::decode(rest).map_err(|_| {
                    DeviceBoundProofError::MalformedWire("invalid hex in nonce".to_string())
                })?;
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&decoded);
                nonce = Some(arr);
            } else if let Some(rest) = part.strip_prefix("ts=") {
                if timestamp.is_some() {
                    return Err(DeviceBoundProofError::MalformedWire(
                        "duplicate timestamp field".to_string(),
                    ));
                }
                timestamp = Some(rest.parse::<u64>().map_err(|_| {
                    DeviceBoundProofError::MalformedWire("invalid timestamp".to_string())
                })?);
            } else if let Some(rest) = part.strip_prefix("aud=") {
                if audience.is_some() {
                    return Err(DeviceBoundProofError::MalformedWire(
                        "duplicate audience field".to_string(),
                    ));
                }
                let decoded = hex::decode(rest).map_err(|_| {
                    DeviceBoundProofError::MalformedWire("invalid hex in audience".to_string())
                })?;
                let s = String::from_utf8(decoded).map_err(|_| {
                    DeviceBoundProofError::MalformedWire("audience not valid UTF-8".to_string())
                })?;
                audience = Some(s);
            } else if let Some(rest) = part.strip_prefix("sig=") {
                if signature_rs.is_some() {
                    return Err(DeviceBoundProofError::MalformedWire(
                        "duplicate signature field".to_string(),
                    ));
                }
                if rest.len() != 128 {
                    return Err(DeviceBoundProofError::MalformedWire(
                        "signature hex must be 128 characters".to_string(),
                    ));
                }
                let decoded = hex::decode(rest).map_err(|_| {
                    DeviceBoundProofError::MalformedWire("invalid hex in signature".to_string())
                })?;
                let mut arr = [0u8; 64];
                arr.copy_from_slice(&decoded);
                signature_rs = Some(arr);
            } else {
                return Err(DeviceBoundProofError::MalformedWire(format!(
                    "unknown field: {}",
                    part
                )));
            }
        }

        let nonce = nonce
            .ok_or_else(|| DeviceBoundProofError::MalformedWire("missing nonce".to_string()))?;
        let timestamp = timestamp
            .ok_or_else(|| DeviceBoundProofError::MalformedWire("missing timestamp".to_string()))?;
        let audience = audience
            .ok_or_else(|| DeviceBoundProofError::MalformedWire("missing audience".to_string()))?;
        let signature_rs = signature_rs
            .ok_or_else(|| DeviceBoundProofError::MalformedWire("missing signature".to_string()))?;

        Ok(Self {
            nonce,
            timestamp,
            audience,
            signature_rs,
        })
    }
}

/// Construct the canonical payload for signing/verification.
///
/// The payload is:
/// ```text
/// DEVICE_BOUND_PROOF_DOMAIN || nonce (32B) || timestamp.to_be_bytes() (8B) ||
/// (audience.len() as u32).to_be_bytes() (4B) || audience.as_bytes()
/// ```
///
/// This ensures a unique, deterministic serialization for ECDSA signing.
pub fn canonical_device_bound_payload(nonce: &[u8; 32], timestamp: u64, audience: &str) -> Vec<u8> {
    let mut payload =
        Vec::with_capacity(DEVICE_BOUND_PROOF_DOMAIN.len() + 32 + 8 + 4 + audience.len());
    payload.extend_from_slice(DEVICE_BOUND_PROOF_DOMAIN);
    payload.extend_from_slice(nonce);
    payload.extend_from_slice(&timestamp.to_be_bytes());
    payload.extend_from_slice(&(audience.len() as u32).to_be_bytes());
    payload.extend_from_slice(audience.as_bytes());
    payload
}

/// Verify a device-bound proof against the enrolled P-256 public key.
///
/// Checks:
/// 1. Nonce matches `expected_nonce` (constant-time).
/// 2. Audience matches `expected_audience`.
/// 3. Timestamp is fresh: `now_unix - max_age_secs <= proof.timestamp <= now_unix + FUTURE_SKEW`.
/// 4. P-256 signature is valid over the canonical payload.
///
/// # Arguments
///
/// * `proof` - The device-bound proof to verify.
/// * `enrolled_p256_sec1` - The device's enrolled 65-byte uncompressed SEC1 P-256 public key.
/// * `expected_nonce` - The challenge nonce issued by the verifier.
/// * `expected_audience` - The expected audience context.
/// * `now_unix` - Current Unix timestamp (seconds since epoch).
/// * `max_age_secs` - Maximum allowed age for the proof (typically `DEVICE_BOUND_PROOF_TTL_SECS`).
///
/// # Errors
///
/// Returns `DeviceBoundProofError` if any check fails.
pub fn verify_device_bound_proof(
    proof: &DeviceBoundProof,
    enrolled_p256_sec1: &[u8],
    expected_nonce: &[u8; 32],
    expected_audience: &str,
    now_unix: u64,
    max_age_secs: u64,
) -> Result<(), DeviceBoundProofError> {
    use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
    use subtle::ConstantTimeEq;

    // 1. Constant-time nonce comparison.
    if proof.nonce.ct_eq(expected_nonce).unwrap_u8() != 1 {
        return Err(DeviceBoundProofError::NonceMismatch);
    }

    // 2. Audience match.
    if proof.audience != expected_audience {
        return Err(DeviceBoundProofError::AudienceMismatch);
    }

    // 3. Timestamp freshness check.
    if proof.timestamp > now_unix.saturating_add(DEVICE_BOUND_FUTURE_SKEW_SECS) {
        return Err(DeviceBoundProofError::FutureTimestamp);
    }
    if now_unix.saturating_sub(proof.timestamp) > max_age_secs {
        return Err(DeviceBoundProofError::Expired);
    }

    // 4. Verify P-256 signature.
    //    First, validate the public key is 65 bytes with 0x04 prefix (uncompressed SEC1).
    if enrolled_p256_sec1.len() != 65 || enrolled_p256_sec1[0] != 0x04 {
        return Err(DeviceBoundProofError::InvalidPublicKey);
    }

    //    Parse the SEC1 point.
    let verifying_key = VerifyingKey::from_sec1_bytes(enrolled_p256_sec1)
        .map_err(|_| DeviceBoundProofError::InvalidPublicKey)?;

    //    Parse the signature from raw r || s bytes.
    let signature = Signature::from_slice(&proof.signature_rs)
        .map_err(|_| DeviceBoundProofError::InvalidSignature)?;

    //    Construct the canonical payload and verify.
    let payload = canonical_device_bound_payload(&proof.nonce, proof.timestamp, &proof.audience);

    verifying_key
        .verify(&payload, &signature)
        .map_err(|_| DeviceBoundProofError::InvalidSignature)?;

    Ok(())
}

/// Apply D-7 fail-closed downgrade logic to a claimed Level 2 assurance.
///
/// Level 2 hardware claims (`"device-bound"`, `"tpm"`, `"secure_enclave"`, `"secure-enclave"`,
/// `"secureenclave"`, `"hardware"`) MUST be backed by a live verified proof. If
/// `live_proof_verified` is `false`, the assurance downgrades to `"software"` (Level 1) to fail closed.
///
/// When `live_proof_verified` is `true`, all Level 2 claims normalize to the canonical
/// `"device-bound"` wire value (Level 2), regardless of the specific hardware type claimed.
///
/// Other claims (e.g., `"software"`, `"unknown"`) pass through unchanged.
///
/// # Arguments
///
/// * `claimed_assurance` - The claimed assurance level (e.g., "device-bound", "tpm", "software").
/// * `live_proof_verified` - Whether a live P-256 proof was successfully verified.
///
/// # Returns
///
/// The effective assurance level after applying D-7 downgrade logic.
pub fn effective_level2_assurance(claimed_assurance: &str, live_proof_verified: bool) -> String {
    let normalized = claimed_assurance.trim().to_lowercase();

    // Check if this is a Level 2 hardware claim.
    // Note: match both "secure_enclave" and "secure-enclave"/"secureenclave" (case-insensitive)
    // to catch all common spellings of secure enclave claims.
    if matches!(
        normalized.as_str(),
        "device-bound" | "tpm" | "secure_enclave" | "secure-enclave" | "secureenclave" | "hardware"
    ) {
        if live_proof_verified {
            // Verified: normalize to canonical Level 2 wire value.
            // Per HW-15 contract, all proven Level 2 claims become "device-bound".
            "device-bound".to_string()
        } else {
            // D-7: fail closed — unproven Level 2 claim downgrades to Level 1 software.
            "software".to_string()
        }
    } else {
        // Non-hardware claims pass through unchanged.
        normalized
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{signature::Signer, SigningKey, VerifyingKey};

    #[test]
    fn canonical_payload_is_deterministic() {
        let nonce = [0x42u8; 32];
        let timestamp = 1_700_000_000u64;
        let audience = "whoami";

        let payload1 = canonical_device_bound_payload(&nonce, timestamp, audience);
        let payload2 = canonical_device_bound_payload(&nonce, timestamp, audience);

        assert_eq!(payload1, payload2);
        assert!(payload1.starts_with(DEVICE_BOUND_PROOF_DOMAIN));
    }

    #[test]
    fn wire_roundtrip_preserves_all_fields() {
        let proof = DeviceBoundProof {
            nonce: [0xAB; 32],
            timestamp: 1_700_000_000,
            audience: "test-audience".to_string(),
            signature_rs: [0xCD; 64],
        };

        let wire = proof.to_wire();
        let parsed = DeviceBoundProof::from_wire(&wire).expect("wire roundtrip failed");

        assert_eq!(parsed, proof);
    }

    #[test]
    fn wire_rejects_missing_fields() {
        let bad_wires = vec![
            "v1;n=0000000000000000000000000000000000000000000000000000000000000000;ts=123",
            "v1;ts=123;aud=74657374;sig=0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            "v1;n=0000000000000000000000000000000000000000000000000000000000000000;aud=74657374;sig=0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        ];

        for wire in bad_wires {
            assert!(
                DeviceBoundProof::from_wire(wire).is_err(),
                "should reject malformed wire: {}",
                wire
            );
        }
    }

    #[test]
    fn wire_rejects_duplicate_fields() {
        // Exactly 5 fields: the second `n=` REPLACES `ts=` (a required field),
        // so the parser reaches the field loop instead of failing the field count.
        // Assert the specific duplicate-field error, not a generic field-count error.
        let wire = "v1;n=0000000000000000000000000000000000000000000000000000000000000000;n=1111111111111111111111111111111111111111111111111111111111111111;aud=74657374;sig=0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
        let err = DeviceBoundProof::from_wire(wire).unwrap_err();
        assert_eq!(
            err,
            DeviceBoundProofError::MalformedWire("duplicate nonce field".to_string()),
            "expected the specific duplicate-field error, got: {err}"
        );
    }

    #[test]
    fn wire_rejects_unknown_fields() {
        // Exactly 5 fields: `unknown=xyz` REPLACES `ts=` (a required field),
        // so the parser reaches the field loop and hits the unknown-prefix branch.
        // Assert the specific unknown-field error, not a generic field-count error.
        let wire = "v1;n=0000000000000000000000000000000000000000000000000000000000000000;unknown=xyz;aud=74657374;sig=0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
        let err = DeviceBoundProof::from_wire(wire).unwrap_err();
        assert_eq!(
            err,
            DeviceBoundProofError::MalformedWire("unknown field: unknown=xyz".to_string()),
            "expected the specific unknown-field error, got: {err}"
        );
    }

    #[test]
    fn wire_rejects_non_v1_version() {
        let wire = "v2;n=0000000000000000000000000000000000000000000000000000000000000000;ts=123;aud=74657374;sig=0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
        assert!(DeviceBoundProof::from_wire(wire).is_err());
    }

    #[test]
    fn verify_rejects_invalid_public_key() {
        let nonce = [0x12; 32];
        let now = 1_767_040_000;
        let proof = DeviceBoundProof {
            nonce,
            timestamp: now,
            audience: "whoami".to_string(),
            signature_rs: [0u8; 64],
        };

        // Short key.
        assert_eq!(
            verify_device_bound_proof(&proof, &[0x04], &nonce, "whoami", now, 300).unwrap_err(),
            DeviceBoundProofError::InvalidPublicKey
        );

        // Wrong prefix.
        let bad_key = vec![0x02; 65];
        assert_eq!(
            verify_device_bound_proof(&proof, &bad_key, &nonce, "whoami", now, 300).unwrap_err(),
            DeviceBoundProofError::InvalidPublicKey
        );
    }

    #[test]
    fn verify_rejects_expired_proof() {
        let sk = SigningKey::from_slice(&[0x44u8; 32]).expect("test key");
        let vk = VerifyingKey::from(&sk);
        let sec1 = vk.to_sec1_point(false).as_bytes().to_vec();

        let nonce = [0x12; 32];
        let now = 1_767_040_000;
        let proof = {
            use p256::ecdsa::signature::Signer;
            let payload = canonical_device_bound_payload(&nonce, now - 400, "whoami");
            let sig: p256::ecdsa::Signature = sk.sign(&payload);
            DeviceBoundProof {
                nonce,
                timestamp: now - 400,
                audience: "whoami".to_string(),
                signature_rs: sig.to_bytes().into(),
            }
        };

        assert_eq!(
            verify_device_bound_proof(&proof, &sec1, &nonce, "whoami", now, 300).unwrap_err(),
            DeviceBoundProofError::Expired
        );
    }

    #[test]
    fn verify_rejects_future_timestamp() {
        let sk = SigningKey::from_slice(&[0x44u8; 32]).expect("test key");
        let vk = VerifyingKey::from(&sk);
        let sec1 = vk.to_sec1_point(false).as_bytes().to_vec();

        let nonce = [0x12; 32];
        let now = 1_767_040_000;
        let proof = {
            use p256::ecdsa::signature::Signer;
            let payload = canonical_device_bound_payload(&nonce, now + 120, "whoami");
            let sig: p256::ecdsa::Signature = sk.sign(&payload);
            DeviceBoundProof {
                nonce,
                timestamp: now + 120,
                audience: "whoami".to_string(),
                signature_rs: sig.to_bytes().into(),
            }
        };

        assert_eq!(
            verify_device_bound_proof(&proof, &sec1, &nonce, "whoami", now, 300).unwrap_err(),
            DeviceBoundProofError::FutureTimestamp
        );
    }

    #[test]
    fn d7_downgrades_unproven_level2_claims() {
        for claim in &["device-bound", "tpm", "secure_enclave", "hardware"] {
            assert_eq!(
                effective_level2_assurance(claim, false),
                "software",
                "unproven '{}' claim must downgrade to software",
                claim
            );
            assert_eq!(
                effective_level2_assurance(claim, true),
                "device-bound",
                "proven '{}' claim must normalize to device-bound",
                claim
            );
        }

        // Non-hardware claims pass through.
        assert_eq!(effective_level2_assurance("software", false), "software");
        assert_eq!(effective_level2_assurance("software", true), "software");
        assert_eq!(effective_level2_assurance("unknown", false), "unknown");
    }

    #[test]
    fn d7_downgrades_secure_enclave_aliases() {
        // CodeRabbit/Greptile PR #257: unproven "secure-enclave" or "SecureEnclave"
        // (case-insensitive) must downgrade to "software", not pass through as Level 2.
        for claim in &["secure-enclave", "SecureEnclave", "SECURE_ENCLAVE"] {
            assert_eq!(
                effective_level2_assurance(claim, false),
                "software",
                "unproven '{}' claim must downgrade to software",
                claim
            );
            assert_eq!(
                effective_level2_assurance(claim, true),
                "device-bound",
                "proven '{}' claim must normalize to device-bound",
                claim
            );
        }
    }

    #[test]
    fn timestamp_boundary_conditions() {
        let sk = SigningKey::from_slice(&[0x44u8; 32]).expect("test key");
        let vk = VerifyingKey::from(&sk);
        let sec1 = vk.to_sec1_point(false).as_bytes().to_vec();

        let nonce = [0x12; 32];
        let now = 1_767_040_000;

        // Proof signed at `now`; verify from a later wall-clock `then` (skew is
        // checked against the proof timestamp, expiry against `then`).
        let proof = {
            use p256::ecdsa::signature::Signer;
            let payload = canonical_device_bound_payload(&nonce, now, "whoami");
            let sig: p256::ecdsa::Signature = sk.sign(&payload);
            DeviceBoundProof {
                nonce,
                timestamp: now,
                audience: "whoami".to_string(),
                signature_rs: sig.to_bytes().into(),
            }
        };

        let then = now + 1000;

        // then - proof.ts = 1000; skew boundary: then <= proof.ts + 60? No —
        // FutureTimestamp fires when proof.ts > then + SKEW. Instead test the
        // documented boundaries directly: proof at now+60 vs then=now (ok),
        // proof at now+61 vs then=now (FutureTimestamp).
        let future_ok = {
            use p256::ecdsa::signature::Signer;
            let payload = canonical_device_bound_payload(&nonce, now + 60, "whoami");
            let sig: p256::ecdsa::Signature = sk.sign(&payload);
            DeviceBoundProof {
                nonce,
                timestamp: now + 60,
                audience: "whoami".to_string(),
                signature_rs: sig.to_bytes().into(),
            }
        };
        assert!(
            verify_device_bound_proof(&future_ok, &sec1, &nonce, "whoami", now, 300).is_ok(),
            "proof at now+60 with then=now should be accepted (within 60s skew)"
        );

        let future_bad = {
            use p256::ecdsa::signature::Signer;
            let payload = canonical_device_bound_payload(&nonce, now + 61, "whoami");
            let sig: p256::ecdsa::Signature = sk.sign(&payload);
            DeviceBoundProof {
                nonce,
                timestamp: now + 61,
                audience: "whoami".to_string(),
                signature_rs: sig.to_bytes().into(),
            }
        };
        assert_eq!(
            verify_device_bound_proof(&future_bad, &sec1, &nonce, "whoami", now, 300).unwrap_err(),
            DeviceBoundProofError::FutureTimestamp
        );

        // Expiry boundary: proof at `then - 300` is OK, `then - 301` is Expired.
        // Use then = now so proof.ts = now - 300 / now - 301.
        let stale_ok = {
            use p256::ecdsa::signature::Signer;
            let payload = canonical_device_bound_payload(&nonce, then - 300, "whoami");
            let sig: p256::ecdsa::Signature = sk.sign(&payload);
            DeviceBoundProof {
                nonce,
                timestamp: then - 300,
                audience: "whoami".to_string(),
                signature_rs: sig.to_bytes().into(),
            }
        };
        assert!(
            verify_device_bound_proof(&stale_ok, &sec1, &nonce, "whoami", then, 300).is_ok(),
            "proof at then-300 should be accepted (exactly at TTL boundary)"
        );

        let stale_bad = {
            use p256::ecdsa::signature::Signer;
            let payload = canonical_device_bound_payload(&nonce, then - 301, "whoami");
            let sig: p256::ecdsa::Signature = sk.sign(&payload);
            DeviceBoundProof {
                nonce,
                timestamp: then - 301,
                audience: "whoami".to_string(),
                signature_rs: sig.to_bytes().into(),
            }
        };
        assert_eq!(
            verify_device_bound_proof(&stale_bad, &sec1, &nonce, "whoami", then, 300).unwrap_err(),
            DeviceBoundProofError::Expired
        );
    }
}
