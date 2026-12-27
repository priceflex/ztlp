//! Relay Authorization V3 — Identity-signed CLIENT_ROUTE and GATEWAY_REGISTER
//!
//! Implements the V3 wire format from docs/plans/2026-09-19-relay-auth-v3-identity-signed.md:
//!
//! CLIENT_ROUTE_V3 (0x12):
//!   [1 zone_len][zone][16 node_id][1 svc_len][svc][8 ts][32 pubkey][64 sig]
//!   signed_data = <<0x12, zone_len, zone, node_id, svc_len, svc, ts>>
//!
//! GATEWAY_REGISTER_V3 (0x13):
//!   [1 zone_len][zone][16 node_id][16 svc][4 ttl][8 ts][32 pubkey][64 sig]
//!   signed_data = <<0x13, zone_len, zone, node_id, svc, ttl, ts>>
//!
//! Signatures are Ed25519 over the signed_data using the node's identity signing key.

use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};

/// Frame type bytes for V3 identity-signed frames.
///
/// V3 uses type bytes 0x12/0x13 (not 0x10/0x11) to avoid collision with
/// V1 packet headers, which put 0x10 immediately after the magic bytes
/// (version=1 in the top 4 bits of the 3rd byte). See review comment #1/#11.
pub const CLIENT_ROUTE_V3_TYPE: u8 = 0x12;
pub const GATEWAY_REGISTER_V3_TYPE: u8 = 0x13;

/// Maximum zone ID length (1 byte prefix, RFC1035 DNS label limit).
pub const MAX_ZONE_LEN: usize = 63;

/// Maximum service name length for CLIENT_ROUTE_V3 (1 byte prefix).
pub const CLIENT_ROUTE_MAX_SVC_LEN: usize = 63;

/// Build a CLIENT_ROUTE_V3 frame signed with an Ed25519 key.
///
/// # Arguments
/// * `node_id` - 16-byte node identifier
/// * `zone_id` - zone identifier (1..=63 bytes)
/// * `service` - service name (1..=63 bytes)
/// * `timestamp` - Unix timestamp in seconds (signed i64)
/// * `signing_key` - Ed25519 signing key for the node's identity
///
/// # Returns
/// Complete frame bytes including magic (0x5A 0x37), type, and signature.
pub fn build_client_route_v3(
    node_id: &[u8; 16],
    zone_id: &str,
    service: &str,
    timestamp: i64,
    signing_key: &SigningKey,
) -> Result<Vec<u8>, String> {
    let zone_bytes = zone_id.as_bytes();
    let svc_bytes = service.as_bytes();

    if zone_bytes.is_empty() || zone_bytes.len() > MAX_ZONE_LEN {
        return Err(format!("zone_id must be 1..={} bytes", MAX_ZONE_LEN));
    }
    if svc_bytes.is_empty() || svc_bytes.len() > CLIENT_ROUTE_MAX_SVC_LEN {
        return Err(format!(
            "service must be 1..={} bytes",
            CLIENT_ROUTE_MAX_SVC_LEN
        ));
    }

    let zone_len = zone_bytes.len() as u8;
    let svc_len = svc_bytes.len() as u8;

    // Build signed material: 0x12 || zone_len || zone || node_id || svc_len || svc || ts
    let mut signed_data =
        Vec::with_capacity(1 + 1 + zone_bytes.len() + 16 + 1 + svc_bytes.len() + 8);
    signed_data.push(CLIENT_ROUTE_V3_TYPE);
    signed_data.push(zone_len);
    signed_data.extend_from_slice(zone_bytes);
    signed_data.extend_from_slice(node_id);
    signed_data.push(svc_len);
    signed_data.extend_from_slice(svc_bytes);
    signed_data.extend_from_slice(&timestamp.to_be_bytes());

    // Sign with Ed25519
    let signature = signing_key.sign(&signed_data);
    let pubkey_bytes = signing_key.verifying_key().to_bytes();

    // Build complete frame: magic || type || signed_data || pubkey || sig
    let mut frame = Vec::with_capacity(2 + 1 + signed_data.len() + 32 + 64);
    frame.extend_from_slice(&[0x5A, 0x37]); // magic
    frame.push(CLIENT_ROUTE_V3_TYPE);
    frame.extend_from_slice(&signed_data[1..]); // skip the type byte we already added
    frame.extend_from_slice(&pubkey_bytes);
    frame.extend_from_slice(&signature.to_bytes());

    Ok(frame)
}

/// Build a GATEWAY_REGISTER_V3 frame signed with an Ed25519 key.
///
/// # Arguments
/// * `node_id` - 16-byte node identifier
/// * `zone_id` - zone identifier (1..=63 bytes)
/// * `service` - service name (exactly 16 bytes, zero-padded)
/// * `ttl` - time-to-live in seconds (u32)
/// * `timestamp` - Unix timestamp in seconds (signed i64)
/// * `signing_key` - Ed25519 signing key for the node's identity
///
/// # Returns
/// Complete frame bytes including magic (0x5A 0x37), type, and signature.
pub fn build_gateway_register_v3(
    node_id: &[u8; 16],
    zone_id: &str,
    service: &[u8; 16],
    ttl: u32,
    timestamp: i64,
    signing_key: &SigningKey,
) -> Result<Vec<u8>, String> {
    let zone_bytes = zone_id.as_bytes();

    if zone_bytes.is_empty() || zone_bytes.len() > MAX_ZONE_LEN {
        return Err(format!("zone_id must be 1..={} bytes", MAX_ZONE_LEN));
    }

    let zone_len = zone_bytes.len() as u8;

    // Build signed material: 0x13 || zone_len || zone || node_id || svc || ttl || ts
    let mut signed_data = Vec::with_capacity(1 + 1 + zone_bytes.len() + 16 + 16 + 4 + 8);
    signed_data.push(GATEWAY_REGISTER_V3_TYPE);
    signed_data.push(zone_len);
    signed_data.extend_from_slice(zone_bytes);
    signed_data.extend_from_slice(node_id);
    signed_data.extend_from_slice(service);
    signed_data.extend_from_slice(&ttl.to_be_bytes());
    signed_data.extend_from_slice(&timestamp.to_be_bytes());

    // Sign with Ed25519
    let signature = signing_key.sign(&signed_data);
    let pubkey_bytes = signing_key.verifying_key().to_bytes();

    // Build complete frame: magic || type || signed_data || pubkey || sig
    let mut frame = Vec::with_capacity(2 + 1 + signed_data.len() + 32 + 64);
    frame.extend_from_slice(&[0x5A, 0x37]); // magic
    frame.push(GATEWAY_REGISTER_V3_TYPE);
    frame.extend_from_slice(&signed_data[1..]); // skip the type byte we already added
    frame.extend_from_slice(&pubkey_bytes);
    frame.extend_from_slice(&signature.to_bytes());

    Ok(frame)
}

/// Parse a CLIENT_ROUTE_V3 frame and extract its fields.
///
/// Returns the parsed components or an error if the frame is malformed.
pub fn parse_client_route_v3(frame: &[u8]) -> Result<ClientRouteV3, String> {
    if frame.len() < 3 {
        return Err("frame too short".to_string());
    }

    if frame[0] != 0x5A || frame[1] != 0x37 {
        return Err("invalid magic".to_string());
    }

    if frame[2] != CLIENT_ROUTE_V3_TYPE {
        return Err("invalid frame type".to_string());
    }

    let mut offset = 3;

    if offset >= frame.len() {
        return Err("missing zone_len".to_string());
    }
    let zone_len = frame[offset] as usize;
    offset += 1;

    if zone_len == 0 || zone_len > MAX_ZONE_LEN {
        return Err("invalid zone_len".to_string());
    }

    if offset + zone_len > frame.len() {
        return Err("truncated zone".to_string());
    }
    let zone_id = String::from_utf8(frame[offset..offset + zone_len].to_vec())
        .map_err(|_| "invalid UTF-8 in zone_id")?;
    offset += zone_len;

    if offset + 16 > frame.len() {
        return Err("truncated node_id".to_string());
    }
    let mut node_id = [0u8; 16];
    node_id.copy_from_slice(&frame[offset..offset + 16]);
    offset += 16;

    if offset >= frame.len() {
        return Err("missing svc_len".to_string());
    }
    let svc_len = frame[offset] as usize;
    offset += 1;

    if svc_len == 0 || svc_len > CLIENT_ROUTE_MAX_SVC_LEN {
        return Err("invalid svc_len".to_string());
    }

    if offset + svc_len > frame.len() {
        return Err("truncated service".to_string());
    }
    let service = String::from_utf8(frame[offset..offset + svc_len].to_vec())
        .map_err(|_| "invalid UTF-8 in service")?;
    offset += svc_len;

    if offset + 8 > frame.len() {
        return Err("truncated timestamp".to_string());
    }
    let timestamp = i64::from_be_bytes(frame[offset..offset + 8].try_into().unwrap());
    offset += 8;

    if offset + 32 > frame.len() {
        return Err("truncated pubkey".to_string());
    }
    let mut pubkey_bytes = [0u8; 32];
    pubkey_bytes.copy_from_slice(&frame[offset..offset + 32]);
    offset += 32;

    if offset + 64 > frame.len() {
        return Err("truncated signature".to_string());
    }
    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(&frame[offset..offset + 64]);
    offset += 64;

    if offset != frame.len() {
        return Err("trailing data after signature".to_string());
    }

    Ok(ClientRouteV3 {
        node_id,
        zone_id,
        service,
        timestamp,
        pubkey: VerifyingKey::from_bytes(&pubkey_bytes)
            .map_err(|e| format!("invalid pubkey: {}", e))?,
        signature: ed25519_dalek::Signature::from_bytes(&sig_bytes),
    })
}

/// Parse a GATEWAY_REGISTER_V3 frame and extract its fields.
///
/// Returns the parsed components or an error if the frame is malformed.
pub fn parse_gateway_register_v3(frame: &[u8]) -> Result<GatewayRegisterV3, String> {
    if frame.len() < 3 {
        return Err("frame too short".to_string());
    }

    if frame[0] != 0x5A || frame[1] != 0x37 {
        return Err("invalid magic".to_string());
    }

    if frame[2] != GATEWAY_REGISTER_V3_TYPE {
        return Err("invalid frame type".to_string());
    }

    let mut offset = 3;

    if offset >= frame.len() {
        return Err("missing zone_len".to_string());
    }
    let zone_len = frame[offset] as usize;
    offset += 1;

    if zone_len == 0 || zone_len > MAX_ZONE_LEN {
        return Err("invalid zone_len".to_string());
    }

    if offset + zone_len > frame.len() {
        return Err("truncated zone".to_string());
    }
    let zone_id = String::from_utf8(frame[offset..offset + zone_len].to_vec())
        .map_err(|_| "invalid UTF-8 in zone_id")?;
    offset += zone_len;

    if offset + 16 > frame.len() {
        return Err("truncated node_id".to_string());
    }
    let mut node_id = [0u8; 16];
    node_id.copy_from_slice(&frame[offset..offset + 16]);
    offset += 16;

    if offset + 16 > frame.len() {
        return Err("truncated service".to_string());
    }
    let mut service = [0u8; 16];
    service.copy_from_slice(&frame[offset..offset + 16]);
    offset += 16;

    if offset + 4 > frame.len() {
        return Err("truncated ttl".to_string());
    }
    let ttl = u32::from_be_bytes(frame[offset..offset + 4].try_into().unwrap());
    offset += 4;

    if offset + 8 > frame.len() {
        return Err("truncated timestamp".to_string());
    }
    let timestamp = i64::from_be_bytes(frame[offset..offset + 8].try_into().unwrap());
    offset += 8;

    if offset + 32 > frame.len() {
        return Err("truncated pubkey".to_string());
    }
    let mut pubkey_bytes = [0u8; 32];
    pubkey_bytes.copy_from_slice(&frame[offset..offset + 32]);
    offset += 32;

    if offset + 64 > frame.len() {
        return Err("truncated signature".to_string());
    }
    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(&frame[offset..offset + 64]);
    offset += 64;

    if offset != frame.len() {
        return Err("trailing data after signature".to_string());
    }

    Ok(GatewayRegisterV3 {
        node_id,
        zone_id,
        service,
        ttl,
        timestamp,
        pubkey: VerifyingKey::from_bytes(&pubkey_bytes)
            .map_err(|e| format!("invalid pubkey: {}", e))?,
        signature: ed25519_dalek::Signature::from_bytes(&sig_bytes),
    })
}

/// Parsed CLIENT_ROUTE_V3 frame.
#[derive(Debug, Clone)]
pub struct ClientRouteV3 {
    pub node_id: [u8; 16],
    pub zone_id: String,
    pub service: String,
    pub timestamp: i64,
    pub pubkey: VerifyingKey,
    pub signature: ed25519_dalek::Signature,
}

/// Parsed GATEWAY_REGISTER_V3 frame.
#[derive(Debug, Clone)]
pub struct GatewayRegisterV3 {
    pub node_id: [u8; 16],
    pub zone_id: String,
    pub service: [u8; 16],
    pub ttl: u32,
    pub timestamp: i64,
    pub pubkey: VerifyingKey,
    pub signature: ed25519_dalek::Signature,
}

impl ClientRouteV3 {
    /// Reconstruct the signed material for signature verification.
    pub fn signed_data(&self) -> Vec<u8> {
        let zone_bytes = self.zone_id.as_bytes();
        let svc_bytes = self.service.as_bytes();
        let mut signed =
            Vec::with_capacity(1 + 1 + zone_bytes.len() + 16 + 1 + svc_bytes.len() + 8);
        signed.push(CLIENT_ROUTE_V3_TYPE);
        signed.push(zone_bytes.len() as u8);
        signed.extend_from_slice(zone_bytes);
        signed.extend_from_slice(&self.node_id);
        signed.push(svc_bytes.len() as u8);
        signed.extend_from_slice(svc_bytes);
        signed.extend_from_slice(&self.timestamp.to_be_bytes());
        signed
    }

    /// Verify the signature against the public key.
    pub fn verify(&self) -> Result<(), String> {
        let signed_data = self.signed_data();
        self.pubkey
            .verify(&signed_data, &self.signature)
            .map_err(|e| format!("signature verification failed: {}", e))
    }
}

impl GatewayRegisterV3 {
    /// Reconstruct the signed material for signature verification.
    pub fn signed_data(&self) -> Vec<u8> {
        let zone_bytes = self.zone_id.as_bytes();
        let mut signed = Vec::with_capacity(1 + 1 + zone_bytes.len() + 16 + 16 + 4 + 8);
        signed.push(GATEWAY_REGISTER_V3_TYPE);
        signed.push(zone_bytes.len() as u8);
        signed.extend_from_slice(zone_bytes);
        signed.extend_from_slice(&self.node_id);
        signed.extend_from_slice(&self.service);
        signed.extend_from_slice(&self.ttl.to_be_bytes());
        signed.extend_from_slice(&self.timestamp.to_be_bytes());
        signed
    }

    /// Verify the signature against the public key.
    pub fn verify(&self) -> Result<(), String> {
        let signed_data = self.signed_data();
        self.pubkey
            .verify(&signed_data, &self.signature)
            .map_err(|e| format!("signature verification failed: {}", e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_client_route_v3_layout() {
        let seed = [0x42u8; 32];
        let signing_key = SigningKey::from_bytes(&seed);
        let node_id = [0x01u8; 16];
        let zone = "example.ztlp";
        let service = "demo-service";
        let ts = 1_800_000_000i64;

        let frame = build_client_route_v3(&node_id, zone, service, ts, &signing_key).unwrap();

        // Check magic and type
        assert_eq!(&frame[0..2], &[0x5A, 0x37]);
        assert_eq!(frame[2], CLIENT_ROUTE_V3_TYPE);

        // Check zone_len
        assert_eq!(frame[3], zone.len() as u8);

        // Verify we can parse it back
        let parsed = parse_client_route_v3(&frame).unwrap();
        assert_eq!(parsed.node_id, node_id);
        assert_eq!(parsed.zone_id, zone);
        assert_eq!(parsed.service, service);
        assert_eq!(parsed.timestamp, ts);
    }

    #[test]
    fn test_build_gateway_register_v3_layout() {
        let seed = [0x42u8; 32];
        let signing_key = SigningKey::from_bytes(&seed);
        let node_id = [0x02u8; 16];
        let zone = "example.ztlp";
        let mut service = [0u8; 16];
        service[..3].copy_from_slice(b"gw-");
        let ttl = 60u32;
        let ts = 1_800_000_000i64;

        let frame =
            build_gateway_register_v3(&node_id, zone, &service, ttl, ts, &signing_key).unwrap();

        // Check magic and type
        assert_eq!(&frame[0..2], &[0x5A, 0x37]);
        assert_eq!(frame[2], GATEWAY_REGISTER_V3_TYPE);

        // Verify we can parse it back
        let parsed = parse_gateway_register_v3(&frame).unwrap();
        assert_eq!(parsed.node_id, node_id);
        assert_eq!(parsed.zone_id, zone);
        assert_eq!(parsed.service, service);
        assert_eq!(parsed.ttl, ttl);
        assert_eq!(parsed.timestamp, ts);
    }

    #[test]
    fn test_signature_verification() {
        let seed = [0x42u8; 32];
        let signing_key = SigningKey::from_bytes(&seed);
        let node_id = [0x03u8; 16];
        let zone = "test.ztlp";
        let service = "test-service";
        let ts = 1_800_000_000i64;

        let frame = build_client_route_v3(&node_id, zone, service, ts, &signing_key).unwrap();
        let parsed = parse_client_route_v3(&frame).unwrap();

        // Should verify successfully
        assert!(parsed.verify().is_ok());

        // Tamper with the frame and verify it fails
        // Flip a byte in the signature area (offset 3 + 1 + 8 + 16 + 1 + 12 + 8 + 32 = 81)
        let mut tampered = frame.clone();
        let sig_offset = 3 + 1 + zone.len() + 16 + 1 + service.len() + 8 + 32;
        tampered[sig_offset] ^= 0xFF;
        let tampered_parsed = parse_client_route_v3(&tampered).unwrap();
        assert!(tampered_parsed.verify().is_err());
    }

    #[test]
    fn test_rejects_invalid_zone_len() {
        let seed = [0x42u8; 32];
        let signing_key = SigningKey::from_bytes(&seed);
        let node_id = [0x01u8; 16];

        // Empty zone should fail
        let result = build_client_route_v3(&node_id, "", "svc", 1_800_000_000, &signing_key);
        assert!(result.is_err());

        // Zone too long should fail
        let long_zone = "a".repeat(64);
        let result =
            build_client_route_v3(&node_id, &long_zone, "svc", 1_800_000_000, &signing_key);
        assert!(result.is_err());
    }

    #[test]
    fn test_rejects_invalid_service_len() {
        let seed = [0x42u8; 32];
        let signing_key = SigningKey::from_bytes(&seed);
        let node_id = [0x01u8; 16];

        // Empty service should fail
        let result = build_client_route_v3(&node_id, "zone", "", 1_800_000_000, &signing_key);
        assert!(result.is_err());

        // Service too long should fail
        let long_svc = "a".repeat(64);
        let result =
            build_client_route_v3(&node_id, "zone", &long_svc, 1_800_000_000, &signing_key);
        assert!(result.is_err());
    }
}
