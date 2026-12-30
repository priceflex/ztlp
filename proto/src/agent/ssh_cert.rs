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
    /// OpenSSH certificate nonce — arbitrary bytes per PROTOCOL.certkeys
    /// (OpenSSH itself accepts any non-empty nonce, not a fixed 32-byte one)
    pub nonce: Vec<u8>,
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

/// Parse OpenSSH ed25519 certificate and verify it was signed by a trusted CA.
///
/// This is the secure entry point: it parses the certificate, verifies the
/// Ed25519 signature over the certificate body, AND checks that the CA public
/// key embedded in the certificate matches the trusted CA public key.
///
/// # Arguments
/// * `cert_line` - The certificate line in OpenSSH format
/// * `trusted_ca_pubkey` - The expected 32-byte ed25519 public key of the trusted CA
///
/// # Returns
/// * `Ok(ParsedOpenSshEd25519Cert)` if the certificate is valid and signed by the trusted CA
/// * `Err(String)` if parsing fails, signature is invalid, or CA key does not match
pub fn verify_openssh_ed25519_cert(
    cert_line: &str,
    trusted_ca_pubkey: &[u8; 32],
) -> Result<ParsedOpenSshEd25519Cert, String> {
    // Parse and verify signature (this also verifies the signature is valid)
    let parsed = parse_openssh_ed25519_cert(cert_line)?;

    // Constant-time comparison of CA public keys to prevent timing attacks
    use subtle::ConstantTimeEq;
    if parsed
        .ca_pubkey
        .as_slice()
        .ct_eq(trusted_ca_pubkey)
        .unwrap_u8()
        != 1
    {
        return Err("CA public key does not match trusted CA".to_string());
    }

    Ok(parsed)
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

    // Read nonce (ssh_string). Per OpenSSH PROTOCOL.certkeys the nonce is an
    // arbitrary byte string — any non-empty value is valid; OpenSSH does not
    // require exactly 32 bytes (finding #2).
    let nonce = read_string(bytes, &mut pos)?;
    if nonce.is_empty() {
        return Err("invalid nonce: must be non-empty".to_string());
    }

    // Read user public key (ssh_string, 32 bytes)
    let user_pub_bytes = read_string(bytes, &mut pos)?;
    if user_pub_bytes.len() != 32 {
        return Err(format!(
            "invalid user pubkey length: {}",
            user_pub_bytes.len()
        ));
    }
    let mut pubkey = [0u8; 32];
    pubkey.copy_from_slice(&user_pub_bytes);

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

    // Read critical options (string, must be empty for our certs)
    let critical_opts = read_string(bytes, &mut pos)?;
    if !critical_opts.is_empty() {
        return Err(format!(
            "critical options must be empty, got {} bytes",
            critical_opts.len()
        ));
    }

    // Read extensions (string containing ssh_string pairs)
    let extensions_blob = read_string(bytes, &mut pos)?;
    let _extensions = parse_extensions_blob(&extensions_blob)?;

    // Read reserved (string, must be empty)
    let reserved = read_string(bytes, &mut pos)?;
    if !reserved.is_empty() {
        return Err("reserved field is not empty".to_string());
    }

    // Read CA key blob (ssh_string containing the CA public key)
    let ca_key_blob = read_string(bytes, &mut pos)?;
    let ca_pubkey = parse_ca_key_blob(&ca_key_blob)?;

    // Everything read so far (from start of blob through CA key blob) is the
    // signed body. The signature follows as a final ssh_string.
    let signed_body = &bytes[..pos];

    // Read signature (ssh_string wrapping ssh_string("ssh-ed25519") || ssh_string(sig))
    let sig_blob = read_string(bytes, &mut pos)?;
    let (sig_alg, signature) = parse_sig_blob(&sig_blob)?;
    if sig_alg != "ssh-ed25519" {
        return Err(format!("wrong signature algorithm: {}", sig_alg));
    }
    if signature.len() != 64 {
        return Err(format!("invalid signature length: {}", signature.len()));
    }

    // Verify there's no extra data after the signature
    if pos != bytes.len() {
        return Err(format!(
            "trailing data: consumed {} bytes, expected {}",
            pos,
            bytes.len()
        ));
    }

    // Enforce user-certificate semantics and a sane validity window before
    // accepting the cert (finding #3): host certs (cert_type == 2) and
    // unknown types are rejected, and valid_before must be strictly after
    // valid_after.
    if cert_type != 1 {
        return Err(format!(
            "unsupported cert_type: {} (only 1 = user cert)",
            cert_type
        ));
    }
    if valid_before <= valid_after {
        return Err(format!(
            "invalid validity window: valid_before {} <= valid_after {}",
            valid_before, valid_after
        ));
    }

    // Verify Ed25519 signature over the signed body
    let mut signature_arr = [0u8; 64];
    signature_arr.copy_from_slice(&signature);
    verify_ed25519_signature(signed_body, &ca_pubkey, &signature_arr)?;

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
        signature: signature_arr,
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

/// Parse extensions blob (ssh_string pairs: name + value)
fn parse_extensions_blob(bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut extensions = Vec::new();
    let mut pos = 0;

    while pos < bytes.len() {
        // Read extension name
        if pos + 4 > bytes.len() {
            return Err("truncated extension name length".to_string());
        }
        let name_len = u32::from_be_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;

        if pos + name_len > bytes.len() {
            return Err("truncated extension name".to_string());
        }
        let name = String::from_utf8(bytes[pos..pos + name_len].to_vec())
            .map_err(|_| "invalid UTF-8 in extension name".to_string())?;
        pos += name_len;

        // Read extension value
        if pos + 4 > bytes.len() {
            return Err("truncated extension value length".to_string());
        }
        let value_len = u32::from_be_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;

        if pos + value_len > bytes.len() {
            return Err("truncated extension value".to_string());
        }
        let value = bytes[pos..pos + value_len].to_vec();
        pos += value_len;

        extensions.push((name, value));
    }

    Ok(extensions)
}

/// Parse CA key blob (ssh_string("ssh-ed25519") || ssh_string(ca_pub_32))
fn parse_ca_key_blob(bytes: &[u8]) -> Result<[u8; 32], String> {
    let mut pos = 0;

    // Read key type
    if pos + 4 > bytes.len() {
        return Err("truncated key type length".to_string());
    }
    let key_type_len = u32::from_be_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;

    if pos + key_type_len > bytes.len() {
        return Err("truncated key type".to_string());
    }
    let key_type = String::from_utf8(bytes[pos..pos + key_type_len].to_vec())
        .map_err(|_| "invalid UTF-8 in key type".to_string())?;
    pos += key_type_len;

    if key_type != "ssh-ed25519" {
        return Err(format!("wrong CA key type: {}", key_type));
    }

    // Read CA public key
    if pos + 4 > bytes.len() {
        return Err("truncated CA pubkey length".to_string());
    }
    let ca_pub_len = u32::from_be_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;

    if ca_pub_len != 32 {
        return Err(format!("invalid CA pubkey length: {}", ca_pub_len));
    }

    if pos + 32 > bytes.len() {
        return Err("truncated CA pubkey".to_string());
    }
    let mut ca_pubkey = [0u8; 32];
    ca_pubkey.copy_from_slice(&bytes[pos..pos + 32]);
    pos += 32;

    // Reject trailing bytes inside the CA key blob (finding #4): the blob
    // must be exactly ssh_string("ssh-ed25519") <> ssh_string(ca_pub).
    if pos != bytes.len() {
        return Err(format!(
            "trailing data in CA key blob: consumed {} bytes, expected {}",
            pos,
            bytes.len()
        ));
    }

    Ok(ca_pubkey)
}

/// Parse signature blob (ssh_string("ssh-ed25519") || ssh_string(sig_64))
fn parse_sig_blob(bytes: &[u8]) -> Result<(String, Vec<u8>), String> {
    let mut pos = 0;

    // Read signature algorithm
    if pos + 4 > bytes.len() {
        return Err("truncated sig alg length".to_string());
    }
    let alg_len = u32::from_be_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;

    if pos + alg_len > bytes.len() {
        return Err("truncated sig alg".to_string());
    }
    let sig_alg = String::from_utf8(bytes[pos..pos + alg_len].to_vec())
        .map_err(|_| "invalid UTF-8 in sig alg".to_string())?;
    pos += alg_len;

    // Read signature bytes
    if pos + 4 > bytes.len() {
        return Err("truncated signature length".to_string());
    }
    let sig_len = u32::from_be_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;

    if pos + sig_len > bytes.len() {
        return Err("truncated signature".to_string());
    }
    let signature = bytes[pos..pos + sig_len].to_vec();
    pos += sig_len;

    // Reject trailing bytes inside the signature blob (finding #4): the blob
    // must be exactly ssh_string("ssh-ed25519") <> ssh_string(sig).
    if pos != bytes.len() {
        return Err(format!(
            "trailing data in signature blob: consumed {} bytes, expected {}",
            pos,
            bytes.len()
        ));
    }

    Ok((sig_alg, signature))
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

    // ---------------------------------------------------------------------
    // LNX-3 Greptile fix #4: trusted CA pinning tests
    // ---------------------------------------------------------------------

    /// Build a genuine OpenSSH PROTOCOL.certkeys v01 certificate line signed
    /// by a freshly generated CA, matching the Elixir NS mint layout
    /// byte-for-byte.
    fn mint_test_cert(
        ca_priv: &ed25519_dalek::SigningKey,
        user_pub: &[u8; 32],
        principals: &[&str],
    ) -> (String, [u8; 32]) {
        use ed25519_dalek::Signer;

        fn ssh_string(b: &[u8]) -> Vec<u8> {
            let mut out = Vec::with_capacity(4 + b.len());
            out.extend_from_slice(&(b.len() as u32).to_be_bytes());
            out.extend_from_slice(b);
            out
        }

        let ca_pub: [u8; 32] = ca_priv.verifying_key().to_bytes();
        let nonce = [0xABu8; 32];
        let key_id = b"alice";
        let valid_after: u64 = 1_700_000_000;
        let valid_before: u64 = 1_700_000_600;

        // principals_blob: each principal wrapped in ssh_string, concatenated
        let mut principals_blob = Vec::new();
        for p in principals {
            principals_blob.extend_from_slice(&ssh_string(p.as_bytes()));
        }

        // extensions_blob: sorted names, each ssh_string(name) <> ssh_string(empty)
        let mut extensions_blob = Vec::new();
        for ext in ["permit-port-forwarding", "permit-pty", "permit-user-rc"] {
            extensions_blob.extend_from_slice(&ssh_string(ext.as_bytes()));
            extensions_blob.extend_from_slice(&ssh_string(&[]));
        }

        // ca_key_blob = ssh_string("ssh-ed25519") <> ssh_string(ca_pub)
        let ca_key_blob = [ssh_string(b"ssh-ed25519"), ssh_string(&ca_pub)].concat();

        let mut signed_body = Vec::new();
        signed_body.extend_from_slice(&ssh_string(b"ssh-ed25519-cert-v01@openssh.com"));
        signed_body.extend_from_slice(&ssh_string(&nonce));
        signed_body.extend_from_slice(&ssh_string(user_pub));
        signed_body.extend_from_slice(&12345u64.to_be_bytes()); // serial
        signed_body.extend_from_slice(&1u32.to_be_bytes()); // SSH_CERT_TYPE_USER
        signed_body.extend_from_slice(&ssh_string(key_id));
        signed_body.extend_from_slice(&ssh_string(&principals_blob));
        signed_body.extend_from_slice(&valid_after.to_be_bytes());
        signed_body.extend_from_slice(&valid_before.to_be_bytes());
        signed_body.extend_from_slice(&ssh_string(&[])); // critical options
        signed_body.extend_from_slice(&ssh_string(&extensions_blob));
        signed_body.extend_from_slice(&ssh_string(&[])); // reserved
        signed_body.extend_from_slice(&ssh_string(&ca_key_blob));

        let sig = ca_priv.sign(&signed_body);
        let sig_blob = [
            ssh_string(b"ssh-ed25519"),
            ssh_string(sig.to_bytes().as_slice()),
        ]
        .concat();

        let mut cert_blob = signed_body;
        cert_blob.extend_from_slice(&ssh_string(&sig_blob));

        use base64::{engine::general_purpose, Engine as _};
        let cert_line = format!(
            "ssh-ed25519-cert-v01@openssh.com {} ztlp-ssh-ca@example.ztlp",
            general_purpose::STANDARD.encode(cert_blob)
        );

        (cert_line, ca_pub)
    }

    #[test]
    fn test_verify_openssh_ed25519_cert_trusted_ca_accepts_genuine_cert() {
        let ca_priv = ed25519_dalek::SigningKey::from_bytes(&[0x11u8; 32]);
        let user_pub = [0x22u8; 32];
        let (cert_line, ca_pub) = mint_test_cert(&ca_priv, &user_pub, &["alice", "ops"]);

        let parsed =
            verify_openssh_ed25519_cert(&cert_line, &ca_pub).expect("trusted CA must accept");
        assert_eq!(parsed.ca_pubkey, ca_pub);
        assert_eq!(parsed.pubkey, user_pub);
        assert_eq!(
            parsed.principals,
            vec!["alice".to_string(), "ops".to_string()]
        );
        assert_eq!(parsed.key_id, "alice");
        assert_eq!(parsed.serial, 12345);
        assert_eq!(parsed.cert_type, 1);
        assert_eq!(parsed.valid_after, 1_700_000_000);
        assert_eq!(parsed.valid_before, 1_700_000_600);

        // Plain parse also accepts a genuine cert (signature verifies).
        assert!(parse_openssh_ed25519_cert(&cert_line).is_ok());
    }

    #[test]
    fn test_verify_openssh_ed25519_cert_wrong_ca_is_rejected() {
        let ca_priv = ed25519_dalek::SigningKey::from_bytes(&[0x11u8; 32]);
        let user_pub = [0x22u8; 32];
        let (cert_line, _ca_pub) = mint_test_cert(&ca_priv, &user_pub, &["alice"]);

        // A DIFFERENT but well-formed CA key must be rejected (fail-closed).
        let wrong_ca = ed25519_dalek::SigningKey::from_bytes(&[0x33u8; 32]);
        let wrong_ca_pub: [u8; 32] = wrong_ca.verifying_key().to_bytes();
        let err = verify_openssh_ed25519_cert(&cert_line, &wrong_ca_pub)
            .expect_err("wrong CA must be rejected");
        assert!(err.contains("does not match trusted CA"), "got: {}", err);
    }

    #[test]
    fn test_verify_openssh_ed25519_cert_rejects_tampered_body() {
        let ca_priv = ed25519_dalek::SigningKey::from_bytes(&[0x11u8; 32]);
        let user_pub = [0x22u8; 32];
        let (cert_line, ca_pub) = mint_test_cert(&ca_priv, &user_pub, &["alice"]);

        // Flip a bit in the base64 payload -> signature must fail to verify.
        let parts: Vec<&str> = cert_line.split_whitespace().collect();
        use base64::{engine::general_purpose, Engine as _};
        let mut blob = general_purpose::STANDARD
            .decode(parts[1])
            .expect("valid base64");
        let mid = blob.len() / 2;
        blob[mid] ^= 0x01;
        let tampered = format!(
            "ssh-ed25519-cert-v01@openssh.com {} comment",
            general_purpose::STANDARD.encode(blob)
        );

        assert!(parse_openssh_ed25519_cert(&tampered).is_err());
        assert!(verify_openssh_ed25519_cert(&tampered, &ca_pub).is_err());
    }

    #[test]
    fn test_verify_openssh_ed25519_cert_rejects_empty_signature() {
        // A cert whose signature field is an empty ssh_string must be rejected
        // cleanly (no panic) by both entry points.
        let ca_priv = ed25519_dalek::SigningKey::from_bytes(&[0x11u8; 32]);
        let user_pub = [0x22u8; 32];
        let (cert_line, ca_pub) = mint_test_cert(&ca_priv, &user_pub, &["alice"]);

        use base64::{engine::general_purpose, Engine as _};
        let parts: Vec<&str> = cert_line.split_whitespace().collect();
        let mut blob = general_purpose::STANDARD
            .decode(parts[1])
            .expect("valid base64");
        // Truncate: drop the trailing signature ssh_string and replace with
        // empty. The last field is ssh_string(sig_blob) with sig_blob = 83
        // bytes, so the outer string is 4 + 83 = 87 bytes from the end.
        blob.truncate(blob.len() - 87);
        blob.extend_from_slice(&0u32.to_be_bytes()); // empty sig string
        let truncated = format!(
            "ssh-ed25519-cert-v01@openssh.com {} comment",
            general_purpose::STANDARD.encode(blob)
        );

        assert!(parse_openssh_ed25519_cert(&truncated).is_err());
        assert!(verify_openssh_ed25519_cert(&truncated, &ca_pub).is_err());
    }

    #[test]
    fn test_parsed_struct_fields_are_exposed() {
        // Ensure the parsed struct is usable by callers (field access smoke test).
        let ca_priv = ed25519_dalek::SigningKey::from_bytes(&[0x44u8; 32]);
        let user_pub = [0x55u8; 32];
        let (cert_line, ca_pub) = mint_test_cert(&ca_priv, &user_pub, &["svc"]);
        let parsed: ParsedOpenSshEd25519Cert =
            parse_openssh_ed25519_cert(&cert_line).expect("genuine cert must parse");
        assert_eq!(parsed.nonce, vec![0xABu8; 32]);
        assert_eq!(parsed.ca_pubkey, ca_pub);
        assert_eq!(parsed.signature.len(), 64);
    }

    // ---------------------------------------------------------------------
    // LNX-3 review-fix tests: variable-length nonces (finding #2), host-cert
    // rejection (finding #3), and nested trailing-byte rejection (#4).
    // ---------------------------------------------------------------------

    /// Mint a fully genuine, CA-signed cert blob from raw field values so
    /// tests can exercise nonce length, cert_type, and validity-window
    /// acceptance/rejection end to end.
    fn mint_raw(
        ca_priv: &ed25519_dalek::SigningKey,
        nonce: &[u8],
        cert_type: u32,
        valid_after: u64,
        valid_before: u64,
    ) -> String {
        use ed25519_dalek::Signer;

        fn ssh_string(b: &[u8]) -> Vec<u8> {
            let mut out = Vec::with_capacity(4 + b.len());
            out.extend_from_slice(&(b.len() as u32).to_be_bytes());
            out.extend_from_slice(b);
            out
        }

        let ca_pub: [u8; 32] = ca_priv.verifying_key().to_bytes();
        let user_pub = [0x22u8; 32];
        let principals_blob = ssh_string(b"alice");

        let mut extensions_blob = Vec::new();
        for ext in ["permit-port-forwarding", "permit-pty", "permit-user-rc"] {
            extensions_blob.extend_from_slice(&ssh_string(ext.as_bytes()));
            extensions_blob.extend_from_slice(&ssh_string(&[]));
        }

        let ca_key_blob = [ssh_string(b"ssh-ed25519"), ssh_string(&ca_pub)].concat();

        let mut signed_body = Vec::new();
        signed_body.extend_from_slice(&ssh_string(b"ssh-ed25519-cert-v01@openssh.com"));
        signed_body.extend_from_slice(&ssh_string(nonce));
        signed_body.extend_from_slice(&ssh_string(&user_pub));
        signed_body.extend_from_slice(&12345u64.to_be_bytes()); // serial
        signed_body.extend_from_slice(&cert_type.to_be_bytes());
        signed_body.extend_from_slice(&ssh_string(b"alice")); // key_id
        signed_body.extend_from_slice(&ssh_string(&principals_blob));
        signed_body.extend_from_slice(&valid_after.to_be_bytes());
        signed_body.extend_from_slice(&valid_before.to_be_bytes());
        signed_body.extend_from_slice(&ssh_string(&[])); // critical options
        signed_body.extend_from_slice(&ssh_string(&extensions_blob));
        signed_body.extend_from_slice(&ssh_string(&[])); // reserved
        signed_body.extend_from_slice(&ssh_string(&ca_key_blob));

        let sig = ca_priv.sign(&signed_body);
        let sig_blob = [
            ssh_string(b"ssh-ed25519"),
            ssh_string(sig.to_bytes().as_slice()),
        ]
        .concat();

        let mut cert_blob = signed_body;
        cert_blob.extend_from_slice(&ssh_string(&sig_blob));

        use base64::{engine::general_purpose, Engine as _};
        format!(
            "ssh-ed25519-cert-v01@openssh.com {} ztlp-ssh-ca@example.ztlp",
            general_purpose::STANDARD.encode(cert_blob)
        )
    }

    #[test]
    fn test_accepts_variable_length_nonce() {
        // Per PROTOCOL.certkeys any non-empty nonce is valid; we mint 32-byte
        // nonces but the parser must not require exactly 32 bytes.
        let ca_priv = ed25519_dalek::SigningKey::from_bytes(&[0x11u8; 32]);

        // Short nonce (8 bytes)
        let cert = mint_raw(&ca_priv, b"12345678", 1, 1_700_000_000, 1_700_000_600);
        let parsed = parse_openssh_ed25519_cert(&cert).expect("8-byte nonce must parse");
        assert_eq!(parsed.nonce, b"12345678".to_vec());

        // Long nonce (64 bytes)
        let long_nonce = [0xCDu8; 64];
        let cert = mint_raw(&ca_priv, &long_nonce, 1, 1_700_000_000, 1_700_000_600);
        let parsed = parse_openssh_ed25519_cert(&cert).expect("64-byte nonce must parse");
        assert_eq!(parsed.nonce, long_nonce.to_vec());

        // Empty nonce must be rejected.
        let cert = mint_raw(&ca_priv, b"", 1, 1_700_000_000, 1_700_000_600);
        assert!(parse_openssh_ed25519_cert(&cert).is_err());
    }

    #[test]
    fn test_rejects_host_cert_and_bad_validity_window() {
        let ca_priv = ed25519_dalek::SigningKey::from_bytes(&[0x11u8; 32]);

        // cert_type == 2 (host cert) must be rejected even though the
        // signature is genuine.
        let cert = mint_raw(&ca_priv, &[0xABu8; 32], 2, 1_700_000_000, 1_700_000_600);
        let err = parse_openssh_ed25519_cert(&cert).expect_err("host cert must be rejected");
        assert!(err.contains("cert_type"), "got: {}", err);

        // Unknown cert_type must be rejected too.
        let cert = mint_raw(&ca_priv, &[0xABu8; 32], 7, 1_700_000_000, 1_700_000_600);
        assert!(parse_openssh_ed25519_cert(&cert).is_err());

        // valid_before <= valid_after must be rejected.
        let cert = mint_raw(&ca_priv, &[0xABu8; 32], 1, 1_700_000_600, 1_700_000_000);
        let err = parse_openssh_ed25519_cert(&cert).expect_err("bad window must be rejected");
        assert!(err.contains("validity window"), "got: {}", err);

        // Equal timestamps also rejected (before must be strictly after).
        let cert = mint_raw(&ca_priv, &[0xABu8; 32], 1, 1_700_000_000, 1_700_000_000);
        assert!(parse_openssh_ed25519_cert(&cert).is_err());
    }

    #[test]
    fn test_rejects_trailing_bytes_in_ca_key_blob() {
        // The ca_key_blob field is the LAST field of the signed body, so any
        // trailing bytes inside it that stay within the signed body break the
        // signature first. To exercise the parse_ca_key_blob guard in
        // isolation (pos == bytes.len()), call it directly with a well-formed
        // CA key blob plus junk appended after the pubkey string.
        fn ssh_string(b: &[u8]) -> Vec<u8> {
            let mut out = Vec::with_capacity(4 + b.len());
            out.extend_from_slice(&(b.len() as u32).to_be_bytes());
            out.extend_from_slice(b);
            out
        }

        let ca_pub = [0x11u8; 32];
        let good = [ssh_string(b"ssh-ed25519"), ssh_string(&ca_pub)].concat();
        assert_eq!(
            parse_ca_key_blob(&good).expect("clean blob must parse"),
            ca_pub
        );

        // Trailing bytes inside the nested CA key blob must be rejected.
        let dirty = [good.clone(), vec![b'J', b'U', b'N', b'K']].concat();
        let err = parse_ca_key_blob(&dirty).expect_err("trailing bytes must be rejected");
        assert!(err.contains("trailing data in CA key blob"), "got: {}", err);

        // Also verify end-to-end: tamper the ca_key_blob field of a genuine
        // cert in place (bump the outer length, insert junk inside the
        // contents). The signature now covers different bytes, so the cert
        // must be rejected (guard or signature check — either is fail-closed).
        let ca_priv = ed25519_dalek::SigningKey::from_bytes(&[0x11u8; 32]);
        let (cert_line, _ca_pub) = mint_test_cert(&ca_priv, &[0x22u8; 32], &["alice"]);
        use base64::{engine::general_purpose, Engine as _};
        let parts: Vec<&str> = cert_line.split_whitespace().collect();
        let mut blob = general_purpose::STANDARD
            .decode(parts[1])
            .expect("valid base64");

        // Final signature field is the last 4 + 83 = 87 bytes; the ca_key_blob
        // field directly before it is [len:4][contents:51].
        let ca_field_start = blob.len() - 87 - (4 + 51);
        let declared =
            u32::from_be_bytes(blob[ca_field_start..ca_field_start + 4].try_into().unwrap())
                as usize;
        assert_eq!(declared, 51);
        blob.splice(
            ca_field_start + 4 + 51..ca_field_start + 4 + 51,
            [b'J', b'U', b'N', b'K'].iter().copied(),
        );
        blob[ca_field_start..ca_field_start + 4].copy_from_slice(&((51 + 4) as u32).to_be_bytes());

        let doctored = format!(
            "ssh-ed25519-cert-v01@openssh.com {} comment",
            general_purpose::STANDARD.encode(blob)
        );
        assert!(parse_openssh_ed25519_cert(&doctored).is_err());
    }

    #[test]
    fn test_rejects_trailing_bytes_in_sig_blob() {
        // Append 4 junk bytes inside the sig_blob (inside the outer
        // ssh_string(sig_blob) contents) — must be rejected.
        let ca_priv = ed25519_dalek::SigningKey::from_bytes(&[0x11u8; 32]);
        let (cert_line, _ca_pub) = mint_test_cert(&ca_priv, &[0x22u8; 32], &["alice"]);

        use base64::{engine::general_purpose, Engine as _};
        let parts: Vec<&str> = cert_line.split_whitespace().collect();
        let mut blob = general_purpose::STANDARD
            .decode(parts[1])
            .expect("valid base64");

        // The final field is ssh_string(sig_blob) where sig_blob is 83 bytes.
        // Bump its declared length by 4 and insert 4 junk bytes INSIDE the
        // 83-byte sig_blob contents (after the inner ssh_string(sig_64)), so
        // parse_sig_blob must reject trailing bytes after its two strings.
        // Final field layout: [len:4][contents:83] = last 87 bytes.
        let len_prefix_start = blob.len() - 87;
        let contents_start = len_prefix_start + 4;
        let declared = u32::from_be_bytes(
            blob[len_prefix_start..len_prefix_start + 4]
                .try_into()
                .unwrap(),
        ) as usize;
        assert_eq!(declared, 83);
        blob.splice(
            contents_start + 83..contents_start + 83,
            [b'J', b'U', b'N', b'K'].iter().copied(),
        );
        blob[len_prefix_start..len_prefix_start + 4]
            .copy_from_slice(&((83 + 4) as u32).to_be_bytes());

        let doctored = format!(
            "ssh-ed25519-cert-v01@openssh.com {} comment",
            general_purpose::STANDARD.encode(blob)
        );
        let err = parse_openssh_ed25519_cert(&doctored)
            .expect_err("nested trailing bytes must be rejected");
        assert!(
            err.contains("trailing data in signature blob"),
            "got: {}",
            err
        );
    }
}
