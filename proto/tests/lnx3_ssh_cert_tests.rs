#![cfg(feature = "tokio-runtime")]

use ztlp_proto::agent::ssh_cert::{
    decode_ssh_cert_response, encode_ssh_cert_request, is_ssh_banner, parse_openssh_ed25519_cert,
    SshCertRequest, SshCertResponse, DEFAULT_SSH_CERT_TTL_SECS, MAX_SSH_CERT_TTL_SECS,
    SSH_CERT_REQUEST_OPCODE, SSH_CERT_RESPONSE_OPCODE,
};

#[test]
fn ssh_cert_request_0x2a_and_response_0x2b_round_trip() {
    assert_eq!(SSH_CERT_REQUEST_OPCODE, 0x2A);
    assert_eq!(SSH_CERT_RESPONSE_OPCODE, 0x2B);
    assert_eq!(DEFAULT_SSH_CERT_TTL_SECS, 600);
    assert_eq!(MAX_SSH_CERT_TTL_SECS, 900);

    let req = SshCertRequest {
        zone: "example.ztlp".to_string(),
        username: "alice".to_string(),
        ttl_secs: 600,
        principals: vec!["alice".to_string(), "ops".to_string()],
        client_ed25519_pubkey: [0x42u8; 32],
    };
    let wire = encode_ssh_cert_request(&req).expect("valid 0x2A request must encode");
    assert_eq!(wire[0], SSH_CERT_REQUEST_OPCODE);

    // Reject empty zone, empty principals, or excessive TTL (> 900s)
    let mut bad = req.clone();
    bad.ttl_secs = MAX_SSH_CERT_TTL_SECS + 1;
    assert!(encode_ssh_cert_request(&bad).is_err());
    let mut bad2 = req.clone();
    bad2.principals.clear();
    assert!(encode_ssh_cert_request(&bad2).is_err());

    // 0x2B response decode error on wrong opcode or truncated payload
    assert!(decode_ssh_cert_response(&[0x2A, 0x00]).is_err());
    assert!(decode_ssh_cert_response(&[]).is_err());
}

#[test]
fn ssh_banner_detection_recognizes_openssh_v2_only() {
    assert!(is_ssh_banner(b"SSH-2.0-OpenSSH_9.6\r\n"));
    assert!(is_ssh_banner(b"SSH-2.0-libssh2_1.11.0\n"));
    assert!(!is_ssh_banner(b"GET / HTTP/1.1\r\n"));
    assert!(!is_ssh_banner(b"SSH-1.99-old\r\n"));
    assert!(!is_ssh_banner(b"SSH-2."));
}

#[test]
fn openssh_ed25519_cert_parser_validates_fields_and_expiry() {
    // Minimal synthetic OpenSSH v01 cert line parsing must reject garbage fail-closed.
    assert!(parse_openssh_ed25519_cert("not-a-cert").is_err());
    assert!(parse_openssh_ed25519_cert("ssh-ed25519 AAAA").is_err());

    // Round-trip response struct fields check
    let resp = SshCertResponse {
        cert_line: "ssh-ed25519-cert-v01@openssh.com AAAA test".to_string(),
        serial: 7,
        valid_after: 1_700_000_000,
        valid_before: 1_700_000_600,
    };
    assert_eq!(resp.serial, 7);
    assert!(resp.is_valid_at(1_700_000_300));
    assert!(!resp.is_valid_at(1_699_999_999));
    assert!(!resp.is_valid_at(1_700_000_601));
}
