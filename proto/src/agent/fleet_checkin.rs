//! ADM-3A (Admin Panel Spec §11 Phase 3): fleet check-in request builder.
//!
//! An enrolled agent periodically POSTs a small telemetry report to the
//! admin panel:
//!
//! ```text
//! POST /api/v1/devices/<node_id>/checkin
//! X-Fleet-Timestamp: <unix seconds>
//! X-Fleet-Signature: <hex Ed25519 signature>
//! Content-Type: application/json
//!
//! {"agent_version":"...","platform":"...","health":{...}}
//! ```
//!
//! Note the X-Fleet-* header names: the hosted admin gateway runs with
//! --http-inject-headers, which strips incoming X-ZTLP-* headers (it
//! injects its own timestamp + HMAC signature under that prefix), so the
//! agent's check-in signature must travel under headers outside the
//! reserved prefix. The panel twin
//! (`admin/app/controllers/api/v1/device_checkins_controller.rb`) reads
//! the same X-Fleet-* names.
//!
//! The panel verifies the signature against the Ed25519 key the device
//! enrolled with (`signing_pubkey_hex` on the DEVICE record). The canonical
//! signed message is:
//!
//! ```text
//! POST\n/api/v1/devices/<node_id>/checkin\n<timestamp>\n<sha256hex(body)>
//! ```
//!
//! — method, request path, timestamp, and the lowercase hex SHA-256 of the
//! EXACT body bytes, joined by single `\n` characters. The body is signed
//! byte-for-byte: the panel hashes `request.raw_post`, so the builder here
//! must serialize the body once and sign those exact bytes (never re-serialize
//! afterwards).
//!
//! The server twin is `admin/app/controllers/api/v1/device_checkins_controller.rb`
//! (`Api::V1::DeviceCheckinsController`); the golden vectors in `mod tests`
//! below pin the wire format on both sides.
//!
//! This module is pure request-building + signing (no HTTP client): the
//! daemon supplies the transport. Uses only crates already in
//! `proto/Cargo.toml` (`ed25519-dalek`, `sha2`, `serde_json`, `hex`) —
//! zero new dependencies.

#![deny(unsafe_code)]

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

/// The check-in request path for a node (the signed path segment).
pub fn checkin_path(node_id_hex: &str) -> String {
    format!("/api/v1/devices/{node_id_hex}/checkin")
}

/// The canonical message the panel verifies the signature over:
///
/// `POST\n<path>\n<timestamp>\n<sha256hex(body)>`
///
/// `body` MUST be the exact bytes that will be POSTed (the panel hashes the
/// raw request body). `timestamp` is the same Unix-seconds value sent in the
/// `X-Fleet-Timestamp` header.
pub fn canonical_message(path: &str, timestamp: u64, body: &[u8]) -> String {
    let digest = Sha256::digest(body);
    format!("POST\n{path}\n{timestamp}\n{}", hex::encode(digest))
}

/// One fleet check-in request, ready to POST.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckinRequest {
    /// Request path, e.g. `/api/v1/devices/<node_id>/checkin`.
    pub path: String,
    /// Unix seconds sent in `X-Fleet-Timestamp` (and bound into the signature).
    pub timestamp: u64,
    /// Exact body bytes to POST (signed byte-for-byte).
    pub body: Vec<u8>,
    /// Lowercase hex Ed25519 signature over [`canonical_message`].
    pub signature_hex: String,
}

impl CheckinRequest {
    /// Value for the `X-Fleet-Timestamp` header.
    pub fn timestamp_header(&self) -> String {
        self.timestamp.to_string()
    }

    /// Value for the `X-Fleet-Signature` header.
    pub fn signature_header(&self) -> &str {
        &self.signature_hex
    }

    /// The canonical signed message this request's signature covers.
    pub fn canonical_message(&self) -> String {
        canonical_message(&self.path, self.timestamp, &self.body)
    }
}

/// Telemetry payload fields for the check-in body.
///
/// `health` keys follow the panel's bounded telemetry vocabulary
/// (`tunnels`, `dns_healthy`, ...); unknown keys are dropped by the panel,
/// so only report what it understands.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CheckinPayload {
    /// Agent version string (e.g. `env!("CARGO_PKG_VERSION")`).
    pub agent_version: String,
    /// Platform string (e.g. `"macos"`, `"windows"`, `"linux"`).
    pub platform: String,
    /// Bounded health telemetry (tunnels count, dns_healthy, ...).
    /// Serialized as a JSON object; an empty map serializes to `{}`.
    pub health: serde_json::Map<String, serde_json::Value>,
}

/// Build the check-in request: serialize the body ONCE, sign those exact
/// bytes with the device's Ed25519 enrollment key, and return everything the
/// HTTP layer needs (path, headers, body).
///
/// `node_id_hex` is the device's 32-char hex node id (as enrolled);
/// `timestamp` is Unix seconds (the panel allows ±300 s skew).
pub fn build_checkin_request(
    signing_key: &SigningKey,
    node_id_hex: &str,
    timestamp: u64,
    payload: &CheckinPayload,
) -> CheckinRequest {
    let path = checkin_path(node_id_hex);
    let body = serde_json::to_vec(&Body {
        agent_version: &payload.agent_version,
        platform: &payload.platform,
        health: &payload.health,
    })
    .unwrap_or_else(|_| b"{}".to_vec());
    let message = canonical_message(&path, timestamp, &body);
    let signature = signing_key.sign(message.as_bytes());
    CheckinRequest {
        path,
        timestamp,
        body,
        signature_hex: hex::encode(signature.to_bytes()),
    }
}

/// Convenience: build from a raw 32-byte Ed25519 seed (the enrollment key).
pub fn build_checkin_request_from_seed(
    seed: &[u8; 32],
    node_id_hex: &str,
    timestamp: u64,
    payload: &CheckinPayload,
) -> CheckinRequest {
    let signing_key = SigningKey::from_bytes(seed);
    build_checkin_request(&signing_key, node_id_hex, timestamp, payload)
}

/// serde shape of the check-in body. Struct fields serialize in declaration
/// order (agent_version, platform, health); the signature covers the exact
/// serialized bytes either way, so the panel never depends on key order.
#[derive(serde::Serialize)]
struct Body<'a> {
    agent_version: &'a str,
    platform: &'a str,
    health: &'a serde_json::Map<String, serde_json::Value>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, Verifier};

    // ── Golden vector ──────────────────────────────────────────────────
    // Pinned against the Rails twin
    // (admin/test/controllers/api_device_checkins_test.rb): the same seed,
    // node id, timestamp and body must produce the same path, message and
    // signature on both sides. Regenerate with:
    //   ruby -r digest -r json -e ' ... ' (see the Rails test's post_checkin).

    const SEED: [u8; 32] = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e,
        0x1f, 0x20,
    ];
    const NODE_ID: &str = "000102030405060708090a0b0c0d0e0f";
    const TIMESTAMP: u64 = 1_790_000_000;

    fn golden_payload() -> CheckinPayload {
        let mut health = serde_json::Map::new();
        health.insert("tunnels".into(), serde_json::json!(2));
        health.insert("dns_healthy".into(), serde_json::json!(true));
        CheckinPayload {
            agent_version: "0.35.17".into(),
            platform: "macos".into(),
            health,
        }
    }

    /// The golden signature for (SEED, NODE_ID, TIMESTAMP, golden_payload),
    /// computed independently (Python `cryptography` Ed25519 over the pinned
    /// canonical message) and pinned here: any change to the canonical
    /// message, the body serialization, or the signing flow breaks this test.
    /// The Rails twin (admin/test/controllers/api_device_checkins_test.rb)
    /// signs the same canonical shape with the same seed.
    // gitleaks:allow — deterministic test vector (seed [0x01..0x20]), not a secret.
    const GOLDEN_SIGNATURE: &str = "331c133cd330092ce22fff6a09bbce7e2ec635b922807d2ff2a416fd60b7f359fc3bf3338e7f246f1c36ae2fee71487470ba7af00a5b3cb31ca9b84fbc15c204";
    /// The Ed25519 public key for SEED (the `signing_pubkey_hex` the panel
    /// stores for this device).
    // gitleaks:allow — deterministic test vector (public key, not a credential).
    const GOLDEN_PUBKEY: &str = "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664";

    #[test]
    fn golden_checkin_request_matches_the_pinned_vector() {
        let req = build_checkin_request_from_seed(&SEED, NODE_ID, TIMESTAMP, &golden_payload());
        // The body is signed byte-for-byte; pin the exact serialization
        // (serde_json sorts object keys: agent_version, health, platform).
        assert_eq!(
            std::str::from_utf8(&req.body).expect("utf8"),
            r#"{"agent_version":"0.35.17","platform":"macos","health":{"dns_healthy":true,"tunnels":2}}"#
        );
        assert_eq!(req.path, format!("/api/v1/devices/{NODE_ID}/checkin"));
        assert_eq!(req.timestamp, TIMESTAMP);
        assert_eq!(req.signature_hex, GOLDEN_SIGNATURE);
        // The signing key derives the pinned public key (the one enrolled).
        let key = SigningKey::from_bytes(&SEED);
        assert_eq!(hex::encode(key.verifying_key().to_bytes()), GOLDEN_PUBKEY);
    }

    #[test]
    fn canonical_message_format() {
        let body = b"{\"a\":1}";
        let msg = canonical_message("/api/v1/devices/ab/checkin", 12345, body);
        let digest = hex::encode(Sha256::digest(body));
        assert_eq!(
            msg,
            format!("POST\n/api/v1/devices/ab/checkin\n12345\n{digest}")
        );
    }

    #[test]
    fn signature_verifies_with_the_enrolling_public_key() {
        let req = build_checkin_request_from_seed(&SEED, NODE_ID, TIMESTAMP, &golden_payload());
        let key = SigningKey::from_bytes(&SEED);
        let verifying = key.verifying_key();
        let sig = Signature::from_bytes(
            &hex::decode(req.signature_hex.as_bytes())
                .expect("hex sig")
                .try_into()
                .expect("64 bytes"),
        );
        verifying
            .verify(req.canonical_message().as_bytes(), &sig)
            .expect("signature must verify");
    }

    #[test]
    fn tampered_body_breaks_verification() {
        let req = build_checkin_request_from_seed(&SEED, NODE_ID, TIMESTAMP, &golden_payload());
        let key = SigningKey::from_bytes(&SEED);
        let verifying = key.verifying_key();
        let sig = Signature::from_bytes(
            &hex::decode(req.signature_hex.as_bytes())
                .expect("hex")
                .try_into()
                .expect("64"),
        );
        let mut tampered = req.body.clone();
        tampered[1] = b'X';
        assert!(verifying
            .verify(
                canonical_message(&req.path, TIMESTAMP, &tampered).as_bytes(),
                &sig
            )
            .is_err());
    }

    #[test]
    fn timestamp_header_matches_timestamp() {
        let req = build_checkin_request_from_seed(&SEED, NODE_ID, TIMESTAMP, &golden_payload());
        assert_eq!(req.timestamp_header(), "1790000000");
        assert_eq!(req.signature_header(), req.signature_hex.as_str());
    }

    #[test]
    fn empty_health_serializes_to_empty_object() {
        let payload = CheckinPayload {
            agent_version: "1.0.0".into(),
            platform: "linux".into(),
            health: serde_json::Map::new(),
        };
        let req = build_checkin_request_from_seed(&SEED, NODE_ID, TIMESTAMP, &payload);
        assert_eq!(
            std::str::from_utf8(&req.body).expect("utf8"),
            r#"{"agent_version":"1.0.0","platform":"linux","health":{}}"#
        );
    }

    #[test]
    fn checkin_path_shape() {
        assert_eq!(checkin_path("deadbeef"), "/api/v1/devices/deadbeef/checkin");
    }
}
