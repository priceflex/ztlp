#![cfg(feature = "tokio-runtime")]

use ztlp_proto::agent::enroll::{
    build_enroll_packet_with_attestation, build_enroll_packet_with_presence,
    encode_attestation_upload_frame, AttestationExtension, ATTESTATION_INLINE_BODY_LIMIT,
    ATTESTATION_MARKER, ATTESTATION_UPLOAD_MAX_BYTES, ATTESTATION_UPLOAD_OPCODE,
};

fn sample_presence_key() -> [u8; 65] {
    let mut k = [0x11u8; 65];
    k[0] = 0x04;
    k
}

#[test]
fn unattested_enrollment_is_byte_identical_to_build_enroll_packet_with_presence() {
    let token = b"enroll-token-1234";
    let pubkey = [0x22u8; 32];
    let node_id = [0x33u8; 16];
    let signing = [0x44u8; 32];
    let presence = sample_presence_key();

    let baseline = build_enroll_packet_with_presence(
        token,
        &pubkey,
        &node_id,
        "alice.example.ztlp",
        "203.0.113.10:23096",
        Some(&signing),
        Some("hardware"),
        Some("yubikey"),
        Some(&presence),
    );
    let with_none = build_enroll_packet_with_attestation(
        token,
        &pubkey,
        &node_id,
        "alice.example.ztlp",
        "203.0.113.10:23096",
        Some(&signing),
        Some("hardware"),
        Some("yubikey"),
        Some(&presence),
        None,
    )
    .expect("None attestation must succeed");

    assert_eq!(
        baseline, with_none,
        "unattested enrollments MUST be byte-identical to pre-HW-11 packets"
    );
}

#[test]
fn inline_attestation_appends_0xa7_marker_and_rejects_over_1139_byte_body() {
    let token = b"enroll-token-1234";
    let pubkey = [0x22u8; 32];
    let node_id = [0x33u8; 16];
    let signing = [0x44u8; 32];
    let presence = sample_presence_key();

    let small_cbor = vec![0xA1, 0x61, b'v', 0x01]; // tiny valid CBOR map
    let pkt = build_enroll_packet_with_attestation(
        token,
        &pubkey,
        &node_id,
        "alice.example.ztlp",
        "203.0.113.10:23096",
        Some(&signing),
        Some("hardware"),
        Some("yubikey"),
        Some(&presence),
        Some(AttestationExtension::Inline(&small_cbor)),
    )
    .expect("compact inline attestation under 1139B must succeed");

    assert!(pkt.len() <= ATTESTATION_INLINE_BODY_LIMIT);
    let base_len = build_enroll_packet_with_presence(
        token,
        &pubkey,
        &node_id,
        "alice.example.ztlp",
        "203.0.113.10:23096",
        Some(&signing),
        Some("hardware"),
        Some("yubikey"),
        Some(&presence),
    )
    .len();
    assert_eq!(pkt[base_len], ATTESTATION_MARKER);
    let encoded_len = u16::from_be_bytes([pkt[base_len + 1], pkt[base_len + 2]]) as usize;
    assert_eq!(encoded_len, small_cbor.len());
    assert_eq!(&pkt[base_len + 3..], small_cbor.as_slice());

    // Over 1139 B total body must be rejected for Inline tier (caller must use UploadToken).
    let oversized = vec![0xABu8; ATTESTATION_INLINE_BODY_LIMIT];
    let err = build_enroll_packet_with_attestation(
        token,
        &pubkey,
        &node_id,
        "alice.example.ztlp",
        "203.0.113.10:23096",
        Some(&signing),
        Some("hardware"),
        Some("yubikey"),
        Some(&presence),
        Some(AttestationExtension::Inline(&oversized)),
    );
    assert!(
        err.is_err(),
        "inline attestation exceeding 1139B body limit must fail closed"
    );
}

#[test]
fn upload_token_extension_and_0x28_upload_frame_respect_64kib_cap() {
    let token = b"enroll-token-1234";
    let pubkey = [0x22u8; 32];
    let node_id = [0x33u8; 16];
    let signing = [0x44u8; 32];
    let presence = sample_presence_key();
    let upload_token = [0x5Au8; 16];

    let pkt = build_enroll_packet_with_attestation(
        token,
        &pubkey,
        &node_id,
        "alice.example.ztlp",
        "203.0.113.10:23096",
        Some(&signing),
        Some("hardware"),
        Some("yubikey"),
        Some(&presence),
        Some(AttestationExtension::UploadToken(upload_token)),
    )
    .expect("upload-token extension must succeed");

    assert!(pkt.len() <= ATTESTATION_INLINE_BODY_LIMIT);
    // Trailing bytes: 0xA7, 0x00, 0x00, 0x00, 0x10, <16-byte upload_token>
    let tail = &pkt[pkt.len() - 21..];
    assert_eq!(tail[0], ATTESTATION_MARKER);
    assert_eq!(&tail[1..5], &[0x00, 0x00, 0x00, 0x10]);
    assert_eq!(&tail[5..], &upload_token);

    // 0x28 upload frame encoding
    let cbor = vec![0xA1, 0x61, b'k', 0x02];
    let frame = encode_attestation_upload_frame(&upload_token, &cbor)
        .expect("valid CBOR upload frame must encode");
    // 4-byte outer frame length + [0x28, 16B token, 4B cbor len, cbor]
    let outer_len = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    assert_eq!(outer_len, frame.len() - 4);
    assert_eq!(frame[4], ATTESTATION_UPLOAD_OPCODE);
    assert_eq!(&frame[5..21], &upload_token);
    let inner_len = u32::from_be_bytes([frame[21], frame[22], frame[23], frame[24]]) as usize;
    assert_eq!(inner_len, cbor.len());
    assert_eq!(&frame[25..], cbor.as_slice());

    // Exceeding 64 KiB cap must fail closed
    let huge = vec![0u8; ATTESTATION_UPLOAD_MAX_BYTES + 1];
    assert!(encode_attestation_upload_frame(&upload_token, &huge).is_err());
}
