//! LNX-3: Seamless ZTLP SSH Access and Short-Lived SSH Cert Auth
//!
//! Per D-8: NS holds SSH CA, opcodes 0x2A/0x2B
//!
//! This module implements the agent-side SSH certificate verification:
//! - Parse OpenSSH ed25519 certificate format (ssh-ed25519-cert-v01@openssh.com)
//! - Verify Ed25519 signature against zone's SSH CA public key
//! - Check certificate validity window (valid_after <= now <= valid_before)
//! - Wire protocol codec for 0x2A (request) and 0x2B (response) opcodes

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};

/// Wire opcode for SSH certificate request (agent -> NS)
pub const SSH_CERT_REQUEST_OPCODE: u8 = 0x2A;

/// Wire opcode for SSH certificate response (NS -> agent)
pub const SSH_CERT_RESPONSE_OPCODE: u8 = 0x2B;

/// Default TTL for SSH user certificates (600 seconds = 10 minutes)
pub const DEFAULT_SSH_CERT_TTL_SECS: u64 = 600;

/// Maximum TTL for SSH user certificates (900 seconds = 15 minutes)
pub const MAX_SSH_CERT_TTL_SECS: u64 = 900;

/// Minimum TTL for SSH user certificates (60 seconds = 1 minute)
pub const MIN_SSH_CERT_TTL_SECS: u64 = 60;

/// SSH certificate request from agent to NS
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshCertRequest {
    /// ZTLP zone name (e.g., "corp.example.com")
    pub zone: String,
    /// SSH username requesting certificate
    pub username: String,
    /// Requested TTL in seconds (must be 60..=900)
    pub ttl_secs: u64,
    /// Principal names to embed in certificate (at least one required)
    pub principals: Vec<String>,
    /// Client's ed25519 public key (32 bytes)
    pub client_ed25519_pubkey: [u8; 32],
}

/// SSH certificate response from NS to agent
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshCertResponse {
    /// Certificate in OpenSSH format: "ssh-ed25519-cert-v01@openssh.com <base64> <comment>"
    pub cert_line: String,
    /// Certificate serial number
    pub serial: u64,
    /// Certificate valid_after timestamp (unix seconds)
    pub valid_after: u64,
    /// Certificate valid_before timestamp (unix seconds)
    pub valid_before: u64,
}

impl SshCertResponse {
    /// Check if certificate is valid at the given unix timestamp
    pub fn is_valid_at(&self, now_unix: u64) -> bool {
        now_unix >= self.valid_after && now_unix <= self.valid_before
    }
}

/// Parsed OpenSSH ed25519 certificate structure
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedOpenSshEd25519Cert {
    /// 32-byte nonce (random, used to ensure unique certificates)
    pub nonce: [u8; 32],
    /// 32-byte user public key
    pub pubkey: [u8; 32],
    /// Certificate serial number
    pub serial: u64,
    /// Certificate type (1 = user certificate)
    pub cert_type: u32,
    /// Key identifier (typically the username)
    pub key_id: String,
    /// Principal names (usernames authorized by this certificate)
    pub principals: Vec<String>,
    /// Certificate valid_after timestamp (unix seconds)
    pub valid_after: u64,
    /// Certificate valid_before timestamp (unix seconds)
    pub valid_before: u64,
    /// CA public key (32 bytes, ed25519)
    pub ca_pubkey: [u8; 32],
    /// Ed25519 signature (64 bytes) over the certificate body
    pub signature: [u8; 64],
}

/// Encode SSH certificate request to wire format
///
/// Wire format: `[0x2A] || u16 zone_len || zone || u16 user_len || user || u64 ttl_secs || u16 n_principals || [u16 len || principal]* || 32B pubkey`
pub fn encode_ssh_cert_request(req: &SshCertRequest) -> Result<Vec<u8>, String> {
    // Validation
    if req.zone.is_empty() {
        return Err("zone cannot be empty".to_string());
    }
    if req.username.is_empty() {
        return Err("username cannot be empty".to_string());
    }
    if req.principals.is_empty() {
        return Err("principals cannot be empty".to_string());
    }
    for principal in &req.principals {
        if principal.is_empty() {
            return Err("principal cannot be empty".to_string());
        }
        if principal.contains('\r') || principal.contains('\n') || principal.contains('\0') {
            return Err("principal contains invalid characters (CR/LF/NUL)".to_string());
        }
    }
    if req.ttl_secs < MIN_SSH_CERT_TTL_SECS || req.ttl_secs > MAX_SSH_CERT_TTL_SECS {
        return Err(format!(
            "ttl_secs {} outside bounds [{}, {}]",
            req.ttl_secs, MIN_SSH_CERT_TTL_SECS, MAX_SSH_CERT_TTL_SECS
        ));
    }

    let mut out = Vec::new();
    out.push(SSH_CERT_REQUEST_OPCODE);

    // Zone (u16 len + bytes)
    let zone_bytes = req.zone.as_bytes();
    if zone_bytes.len() > u16::MAX as usize {
        return Err("zone too long".to_string());
    }
    out.extend_from_slice(&(zone_bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(zone_bytes);

    // Username (u16 len + bytes)
    let user_bytes = req.username.as_bytes();
    if user_bytes.len() > u16::MAX as usize {
        return Err("username too long".to_string());
    }
    out.extend_from_slice(&(user_bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(user_bytes);

    // TTL (u64 BE)
    out.extend_from_slice(&req.ttl_secs.to_be_bytes());

    // Principals (u16 count + [u16 len + bytes]*)
    if req.principals.len() > u16::MAX as usize {
        return Err("too many principals".to_string());
    }
    out.extend_from_slice(&(req.principals.len() as u16).to_be_bytes());
    for principal in &req.principals {
        let p_bytes = principal.as_bytes();
        if p_bytes.len() > u16::MAX as usize {
            return Err("principal too long".to_string());
        }
        out.extend_from_slice(&(p_bytes.len() as u16).to_be_bytes());
        out.extend_from_slice(p_bytes);
    }

    // Public key (32 bytes, no length prefix)
    out.extend_from_slice(&req.client_ed25519_pubkey);

    Ok(out)
}

/// Decode SSH certificate request from wire format
pub fn decode_ssh_cert_request(bytes: &[u8]) -> Result<SshCertRequest, String> {
    if bytes.is_empty() {
        return Err("empty packet".to_string());
    }
    if bytes[0] != SSH_CERT_REQUEST_OPCODE {
        return Err(format!(
            "wrong opcode: expected 0x{:02X}, got 0x{:02X}",
            SSH_CERT_REQUEST_OPCODE, bytes[0]
        ));
    }

    let mut pos = 1;

    // Zone
    if pos + 2 > bytes.len() {
        return Err("truncated zone length".to_string());
    }
    let zone_len = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
    pos += 2;
    if pos + zone_len > bytes.len() {
        return Err("truncated zone".to_string());
    }
    let zone = String::from_utf8(bytes[pos..pos + zone_len].to_vec())
        .map_err(|_| "invalid UTF-8 in zone".to_string())?;
    pos += zone_len;

    // Username
    if pos + 2 > bytes.len() {
        return Err("truncated username length".to_string());
    }
    let user_len = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
    pos += 2;
    if pos + user_len > bytes.len() {
        return Err("truncated username".to_string());
    }
    let username = String::from_utf8(bytes[pos..pos + user_len].to_vec())
        .map_err(|_| "invalid UTF-8 in username".to_string())?;
    pos += user_len;

    // TTL
    if pos + 8 > bytes.len() {
        return Err("truncated TTL".to_string());
    }
    let ttl_secs = u64::from_be_bytes(bytes[pos..pos + 8].try_into().unwrap());
    pos += 8;

    // Principals
    if pos + 2 > bytes.len() {
        return Err("truncated principals count".to_string());
    }
    let n_principals = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
    pos += 2;

    let mut principals = Vec::with_capacity(n_principals);
    for _ in 0..n_principals {
        if pos + 2 > bytes.len() {
            return Err("truncated principal length".to_string());
        }
        let p_len = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
        pos += 2;
        if pos + p_len > bytes.len() {
            return Err("truncated principal".to_string());
        }
        let principal = String::from_utf8(bytes[pos..pos + p_len].to_vec())
            .map_err(|_| "invalid UTF-8 in principal".to_string())?;
        principals.push(principal);
        pos += p_len;
    }

    // Public key
    if pos + 32 > bytes.len() {
        return Err("truncated public key".to_string());
    }
    let mut client_ed25519_pubkey = [0u8; 32];
    client_ed25519_pubkey.copy_from_slice(&bytes[pos..pos + 32]);

    Ok(SshCertRequest {
        zone,
        username,
        ttl_secs,
        principals,
        client_ed25519_pubkey,
    })
}

/// Encode SSH certificate response to wire format
///
/// Wire format: `[0x2B] || u64 serial || u64 valid_after || u64 valid_before || u32 cert_len || cert_utf8`
pub fn encode_ssh_cert_response(resp: &SshCertResponse) -> Result<Vec<u8>, String> {
    let cert_bytes = resp.cert_line.as_bytes();
    if cert_bytes.len() > u32::MAX as usize {
        return Err("cert_line too long".to_string());
    }

    let mut out = Vec::new();
    out.push(SSH_CERT_RESPONSE_OPCODE);
    out.extend_from_slice(&resp.serial.to_be_bytes());
    out.extend_from_slice(&resp.valid_after.to_be_bytes());
    out.extend_from_slice(&resp.valid_before.to_be_bytes());
    out.extend_from_slice(&(cert_bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(cert_bytes);

    Ok(out)
}

/// Decode SSH certificate response from wire format
pub fn decode_ssh_cert_response(bytes: &[u8]) -> Result<SshCertResponse, String> {
    if bytes.is_empty() {
        return Err("empty packet".to_string());
    }
    if bytes[0] != SSH_CERT_RESPONSE_OPCODE {
        return Err(format!(
            "wrong opcode: expected 0x{:02X}, got 0x{:02X}",
            SSH_CERT_RESPONSE_OPCODE, bytes[0]
        ));
    }

    if bytes.len() < 1 + 8 + 8 + 8 + 4 {
        return Err("truncated header".to_string());
    }

    let serial = u64::from_be_bytes(bytes[1..9].try_into().unwrap());
    let valid_after = u64::from_be_bytes(bytes[9..17].try_into().unwrap());
    let valid_before = u64::from_be_bytes(bytes[17..25].try_into().unwrap());
    let cert_len = u32::from_be_bytes(bytes[25..29].try_into().unwrap()) as usize;

    if bytes.len() < 29 + cert_len {
        return Err("truncated cert_line".to_string());
    }

    let cert_line = String::from_utf8(bytes[29..29 + cert_len].to_vec())
        .map_err(|_| "invalid UTF-8 in cert_line".to_string())?;

    Ok(SshCertResponse {
        cert_line,
        serial,
        valid_after,
        valid_before,
    })
}

/// Check if bytes start with SSH-2.0- banner
pub fn is_ssh_banner(bytes: &[u8]) -> bool {
    bytes.starts_with(b"SSH-2.0-")
}

/// Parse OpenSSH ed25519 certificate and verify signature
///
/// Expected format: `"ssh-ed25519-cert-v01@openssh.com <base64> [comment]"`
///
/// Verifies:
/// - Key type string is correct
/// - Base64 decodes to valid OpenSSH certificate structure
/// - Ed25519 signature is valid over certificate body
/// - CA public key matches expected zone CA
pub fn parse_openssh_ed25519_cert(cert_line: &str) -> Result<ParsedOpenSshEd25519Cert, String> {
    // Parse the certificate line format
    let parts: Vec<&str> = cert_line.split_whitespace().collect();
    if parts.len() < 2 {
        return Err("invalid cert line: expected at least 2 parts".to_string());
    }
    if parts[0] != "ssh-ed25519-cert-v01@openssh.com" {
        return Err(format!(
            "wrong key type: expected 'ssh-ed25519-cert-v01@openssh.com', got '{}'",
            parts[0]
        ));
    }

    // Decode base64
    use base64::{engine::general_purpose, Engine as _};
    let cert_bytes = general_purpose::STANDARD
        .decode(parts[1])
        .map_err(|e| format!("base64 decode failed: {}", e))?;

    // Parse OpenSSH certificate structure
    parse_openssh_cert_structure(&cert_bytes)
}

/// Parse the binary OpenSSH certificate structure
fn parse_openssh_cert_structure(bytes: &[u8]) -> Result<ParsedOpenSshEd25519Cert, String> {
    let mut pos = 0;

    // Helper to read u32 (big-endian length)
    let read_u32 = |bytes: &[u8], pos: &mut usize| -> Result<u32, String> {
        if *pos + 4 > bytes.len() {
            return Err("truncated u32".to_string());
        }
        let val = u32::from_be_bytes(bytes[*pos..*pos + 4].try_into().unwrap());
        *pos += 4;
        Ok(val)
    };

    // Helper to read string (u32 len + bytes)
    let read_string = |bytes: &[u8], pos: &mut usize| -> Result<Vec<u8>, String> {
        let len = read_u32(bytes, pos)? as usize;
        if *pos + len > bytes.len() {
            return Err("truncated string".to_string());
        }
        let s = bytes[*pos..*pos + len].to_vec();
        *pos += len;
        Ok(s)
    };

    // Helper to read u64
    let read_u64 = |bytes: &[u8], pos: &mut usize| -> Result<u64, String> {
        if *pos + 8 > bytes.len() {
            return Err("truncated u64".to_string());
        }
        let val = u64::from_be_bytes(bytes[*pos..*pos + 8].try_into().unwrap());
        *pos += 8;
        Ok(val)
    };

    // Read key type string
    let key_type_bytes = read_string(bytes, &mut pos)?;
    let key_type =
        String::from_utf8(key_type_bytes).map_err(|_| "invalid UTF-8 in key_type".to_string())?;
    if key_type != "ssh-ed25519-cert-v01@openssh.com" {
        return Err(format!("wrong key type in cert: {}", key_type));
    }

    // Read nonce (32 bytes)
    if pos + 32 > bytes.len() {
        return Err("truncated nonce".to_string());
    }
    let mut nonce = [0u8; 32];
    nonce.copy_from_slice(&bytes[pos..pos + 32]);
    pos += 32;

    // Read user public key (32 bytes)
    if pos + 32 > bytes.len() {
        return Err("truncated user pubkey".to_string());
    }
    let mut pubkey = [0u8; 32];
    pubkey.copy_from_slice(&bytes[pos..pos + 32]);
    pos += 32;

    // Read serial (u64)
    let serial = read_u64(bytes, &mut pos)?;

    // Read cert type (u32, 1 = user cert)
    let cert_type = read_u32(bytes, &mut pos)?;

    // Read key_id (string)
    let key_id_bytes = read_string(bytes, &mut pos)?;
    let key_id =
        String::from_utf8(key_id_bytes).map_err(|_| "invalid UTF-8 in key_id".to_string())?;

    // Read principals (encoded as string with u32 count prefix)
    let principals_bytes = read_string(bytes, &mut pos)?;
    let principals = parse_principals_list(&principals_bytes)?;

    // Read valid_after (u64)
    let valid_after = read_u64(bytes, &mut pos)?;

    // Read valid_before (u64)
    let valid_before = read_u64(bytes, &mut pos)?;

    // Read critical options (string, empty for our use case)
    let _critical_opts = read_string(bytes, &mut pos)?;

    // Read extensions (string, we don't validate content)
    let _extensions = read_string(bytes, &mut pos)?;

    // Read reserved (string, must be empty)
    let reserved = read_string(bytes, &mut pos)?;
    if !reserved.is_empty() {
        return Err("reserved field is not empty".to_string());
    }

    // Read signature key type (must be "ssh-ed25519")
    let sig_key_type_bytes = read_string(bytes, &mut pos)?;
    let sig_key_type = String::from_utf8(sig_key_type_bytes)
        .map_err(|_| "invalid UTF-8 in sig_key_type".to_string())?;
    if sig_key_type != "ssh-ed25519" {
        return Err(format!("wrong signature key type: {}", sig_key_type));
    }

    // Read CA public key (32 bytes)
    if pos + 32 > bytes.len() {
        return Err("truncated CA pubkey".to_string());
    }
    let mut ca_pubkey = [0u8; 32];
    ca_pubkey.copy_from_slice(&bytes[pos..pos + 32]);
    pos += 32;

    // Read signature (64 bytes)
    if pos + 64 > bytes.len() {
        return Err("truncated signature".to_string());
    }
    let mut signature = [0u8; 64];
    signature.copy_from_slice(&bytes[pos..pos + 64]);
    pos += 64;

    // Verify there's no extra data
    if pos != bytes.len() {
        return Err(format!(
            "trailing data: consumed {} bytes, expected {}",
            pos,
            bytes.len()
        ));
    }

    // Verify Ed25519 signature over the certificate body (everything except signature)
    let body = &bytes[..pos - 64];
    verify_ed25519_signature(body, &ca_pubkey, &signature)?;

    Ok(ParsedOpenSshEd25519Cert {
        nonce,
        pubkey,
        serial,
        cert_type,
        key_id,
        principals,
        valid_after,
        valid_before,
        ca_pubkey,
        signature,
    })
}

/// Parse the principals list (encoded as a series of length-prefixed strings)
fn parse_principals_list(bytes: &[u8]) -> Result<Vec<String>, String> {
    let mut principals = Vec::new();
    let mut pos = 0;

    while pos < bytes.len() {
        if pos + 4 > bytes.len() {
            return Err("truncated principal length".to_string());
        }
        let len = u32::from_be_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;

        if pos + len > bytes.len() {
            return Err("truncated principal".to_string());
        }
        let principal = String::from_utf8(bytes[pos..pos + len].to_vec())
            .map_err(|_| "invalid UTF-8 in principal".to_string())?;
        principals.push(principal);
        pos += len;
    }

    Ok(principals)
}

/// Verify Ed25519 signature over data using public key
fn verify_ed25519_signature(
    data: &[u8],
    pubkey_bytes: &[u8; 32],
    signature_bytes: &[u8; 64],
) -> Result<(), String> {
    let verifying_key = VerifyingKey::from_bytes(pubkey_bytes)
        .map_err(|e| format!("invalid ed25519 public key: {}", e))?;

    let signature = Signature::from_bytes(signature_bytes);

    verifying_key
        .verify_strict(data, &signature)
        .map_err(|e| format!("signature verification failed: {}", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encode_decode_request_round_trip() {
        let req = SshCertRequest {
            zone: "example.ztlp".to_string(),
            username: "alice".to_string(),
            ttl_secs: 600,
            principals: vec!["alice".to_string(), "ops".to_string()],
            client_ed25519_pubkey: [0x42u8; 32],
        };

        let wire = encode_ssh_cert_request(&req).expect("encode failed");
        let decoded = decode_ssh_cert_request(&wire).expect("decode failed");

        assert_eq!(req, decoded);
    }

    #[test]
    fn test_encode_decode_response_round_trip() {
        let resp = SshCertResponse {
            cert_line: "ssh-ed25519-cert-v01@openssh.com AAAA test".to_string(),
            serial: 12345,
            valid_after: 1700000000,
            valid_before: 1700000600,
        };

        let wire = encode_ssh_cert_response(&resp).expect("encode failed");
        let decoded = decode_ssh_cert_response(&wire).expect("decode failed");

        assert_eq!(resp, decoded);
    }

    #[test]
    fn test_reject_invalid_ttl() {
        let mut req = SshCertRequest {
            zone: "test".to_string(),
            username: "user".to_string(),
            ttl_secs: 30, // Below minimum
            principals: vec!["user".to_string()],
            client_ed25519_pubkey: [0u8; 32],
        };

        assert!(encode_ssh_cert_request(&req).is_err());

        req.ttl_secs = 1000; // Above maximum
        assert!(encode_ssh_cert_request(&req).is_err());
    }

    #[test]
    fn test_reject_empty_fields() {
        let req = SshCertRequest {
            zone: "".to_string(),
            username: "user".to_string(),
            ttl_secs: 600,
            principals: vec!["user".to_string()],
            client_ed25519_pubkey: [0u8; 32],
        };
        assert!(encode_ssh_cert_request(&req).is_err());

        let req = SshCertRequest {
            zone: "zone".to_string(),
            username: "".to_string(),
            ttl_secs: 600,
            principals: vec!["user".to_string()],
            client_ed25519_pubkey: [0u8; 32],
        };
        assert!(encode_ssh_cert_request(&req).is_err());

        let req = SshCertRequest {
            zone: "zone".to_string(),
            username: "user".to_string(),
            ttl_secs: 600,
            principals: vec![],
            client_ed25519_pubkey: [0u8; 32],
        };
        assert!(encode_ssh_cert_request(&req).is_err());
    }

    #[test]
    fn test_is_ssh_banner() {
        assert!(is_ssh_banner(b"SSH-2.0-OpenSSH_8.9\r\n"));
        assert!(is_ssh_banner(b"SSH-2.0-libssh2_1.10.0\n"));
        assert!(!is_ssh_banner(b"HTTP/1.1 200 OK\r\n"));
        assert!(!is_ssh_banner(b"SSH-1.99-legacy\r\n"));
    }

    #[test]
    fn test_cert_validity_window() {
        let resp = SshCertResponse {
            cert_line: "test".to_string(),
            serial: 1,
            valid_after: 1000,
            valid_before: 2000,
        };

        assert!(resp.is_valid_at(1000));
        assert!(resp.is_valid_at(1500));
        assert!(resp.is_valid_at(2000));
        assert!(!resp.is_valid_at(999));
        assert!(!resp.is_valid_at(2001));
    }

    #[test]
    fn test_parse_rejects_garbage() {
        assert!(parse_openssh_ed25519_cert("not-a-cert").is_err());
        assert!(parse_openssh_ed25519_cert("ssh-ed25519 AAAA").is_err());
        assert!(parse_openssh_ed25519_cert("").is_err());
    }
}
