use p256::ecdsa::{signature::hazmat::PrehashSigner, SigningKey, VerifyingKey};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use ztlp_proto::agent::yubikey_piv::{
    der_ecdsa_to_raw_rs, PinPolicy, PivError, PivSlot, PivTransport, TouchPolicy, YubiKeyPivDriver,
};

struct MockPivTransport {
    expected: VecDeque<(Vec<u8>, Vec<u8>)>,
}

impl MockPivTransport {
    fn new(pairs: Vec<(Vec<u8>, Vec<u8>)>) -> Self {
        Self {
            expected: pairs.into(),
        }
    }
}

impl PivTransport for MockPivTransport {
    fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>, PivError> {
        let (want, resp) = self
            .expected
            .pop_front()
            .ok_or_else(|| PivError::Transport("unexpected extra APDU".to_string()))?;
        assert_eq!(apdu, want.as_slice(), "APDU bytes mismatch");
        Ok(resp)
    }
}

#[test]
fn select_version_and_serial_parse_standard_yubikey_apdus() {
    let transport = MockPivTransport::new(vec![
        // SELECT PIV AID A000000308
        (
            vec![0x00, 0xA4, 0x04, 0x00, 0x05, 0xA0, 0x00, 0x00, 0x03, 0x08],
            vec![0x90, 0x00],
        ),
        // GET VERSION -> 5.7.1
        (vec![0x00, 0xFD, 0x00, 0x00], vec![5, 7, 1, 0x90, 0x00]),
        // GET SERIAL -> 0x01020304 = 16909060
        (
            vec![0x00, 0xF8, 0x00, 0x00],
            vec![0x01, 0x02, 0x03, 0x04, 0x90, 0x00],
        ),
    ]);

    let mut drv = YubiKeyPivDriver::new(transport);
    drv.select_piv().expect("select_piv should succeed");
    assert_eq!(drv.get_version().expect("get_version"), (5, 7, 1));
    assert_eq!(drv.get_serial().expect("get_serial"), 16_909_060);
}

#[test]
fn verify_pin_pads_to_8_bytes_with_0xff_and_reports_remaining_retries() {
    // Valid 6-digit PIN "123456" -> padded with 0xFF, 0xFF
    let transport_ok = MockPivTransport::new(vec![(
        vec![
            0x00, 0x20, 0x00, 0x80, 0x08, b'1', b'2', b'3', b'4', b'5', b'6', 0xFF, 0xFF,
        ],
        vec![0x90, 0x00],
    )]);
    let mut drv = YubiKeyPivDriver::new(transport_ok);
    drv.verify_pin("123456").expect("valid PIN succeeds");

    // Wrong PIN -> SW 0x63C2 means 2 retries remaining
    let transport_bad = MockPivTransport::new(vec![(
        vec![
            0x00, 0x20, 0x00, 0x80, 0x08, b'0', b'0', b'0', b'0', b'0', b'0', 0xFF, 0xFF,
        ],
        vec![0x63, 0xC2],
    )]);
    let mut drv_bad = YubiKeyPivDriver::new(transport_bad);
    let err = drv_bad.verify_pin("000000").unwrap_err();
    assert_eq!(err, PivError::WrongPin { retries_left: 2 });
}

#[test]
fn attest_handles_sw_61xx_get_response_chaining() {
    let part1 = vec![0x30, 0x82, 0x00, 0x06];
    let part2 = vec![0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
    let mut resp1 = part1.clone();
    resp1.extend_from_slice(&[0x61, part2.len() as u8]);
    let mut resp2 = part2.clone();
    resp2.extend_from_slice(&[0x90, 0x00]);

    let transport = MockPivTransport::new(vec![
        // ATTEST slot 9c: 00 F9 9C 00
        (vec![0x00, 0xF9, 0x9C, 0x00], resp1),
        // GET RESPONSE: 00 C0 00 00 <len>
        (vec![0x00, 0xC0, 0x00, 0x00, part2.len() as u8], resp2),
    ]);

    let mut drv = YubiKeyPivDriver::new(transport);
    let cert_der = drv.attest_slot(PivSlot::Signature9c).expect("attest_slot");
    let mut expected = part1;
    expected.extend_from_slice(&part2);
    assert_eq!(cert_der, expected);
}

#[test]
fn general_authenticate_signs_p256_digest_and_verifies_raw_rs() {
    let signing_key = SigningKey::from_slice(&[0x42u8; 32]).expect("valid test P-256 key");
    let verifying_key = VerifyingKey::from(&signing_key);
    let message = b"ztlp-hw12-presence-challenge";
    let digest: [u8; 32] = Sha256::digest(message).into();

    let sig: p256::ecdsa::Signature = signing_key.sign_prehash(&digest).expect("sign test digest");
    let der_sig = sig.to_der();
    let der_bytes = der_sig.as_bytes();

    // Build expected GENERAL AUTHENTICATE APDU (00 87 11 9C <Lc> 7C <len> 82 00 81 20 <32B digest> 00)
    let mut dynamic_auth = vec![0x82, 0x00, 0x81, 0x20];
    dynamic_auth.extend_from_slice(&digest);
    let mut data = vec![0x7C, dynamic_auth.len() as u8];
    data.extend_from_slice(&dynamic_auth);
    let mut expected_apdu = vec![0x00, 0x87, 0x11, 0x9C, data.len() as u8];
    expected_apdu.extend_from_slice(&data);

    // Response TLV: 7C <len> 82 <sig_len> <der_sig> 90 00
    let mut inner = vec![0x82, der_bytes.len() as u8];
    inner.extend_from_slice(der_bytes);
    let mut resp = vec![0x7C, inner.len() as u8];
    resp.extend_from_slice(&inner);
    resp.extend_from_slice(&[0x90, 0x00]);

    let transport = MockPivTransport::new(vec![(expected_apdu, resp)]);
    let mut drv = YubiKeyPivDriver::new(transport);
    let raw_rs = drv
        .sign_p256_digest(PivSlot::Signature9c, &digest)
        .expect("sign_p256_digest");
    assert_eq!(raw_rs.len(), 64);

    // Verify raw r||s matches our real P-256 verifying key
    let parsed = p256::ecdsa::Signature::from_slice(&raw_rs).expect("valid 64-byte raw r||s");
    use p256::ecdsa::signature::hazmat::PrehashVerifier;
    verifying_key
        .verify_prehash(&digest, &parsed)
        .expect("P-256 signature must verify");
    // Also verify DER helper directly
    assert_eq!(
        der_ecdsa_to_raw_rs(der_bytes).expect("der_ecdsa_to_raw_rs"),
        raw_rs
    );
    let _ = verifying_key.to_encoded_point(false);
}

#[test]
fn generate_key_encodes_pin_and_touch_policies_and_sw_6982_fails_closed() {
    let sk = SigningKey::from_slice(&[0x11u8; 32]).expect("test key");
    let vk = VerifyingKey::from(&sk);
    let point = vk.to_encoded_point(false);
    let x = point.x().expect("x");
    let y = point.y().expect("y");

    // Expected APDU: 00 47 00 9C 0B AC 09 80 01 11 AA 01 01 AB 01 02
    let expected_gen = vec![
        0x00, 0x47, 0x00, 0x9C, 0x0B, 0xAC, 0x09, 0x80, 0x01, 0x11, 0xAA, 0x01, 0x01, 0xAB, 0x01,
        0x02,
    ];
    // Response: 7F 49 43 86 41 04 <32B X> <32B Y> 90 00
    let mut gen_resp = vec![0x7F, 0x49, 0x43, 0x86, 0x41, 0x04];
    gen_resp.extend_from_slice(x);
    gen_resp.extend_from_slice(y);
    gen_resp.extend_from_slice(&[0x90, 0x00]);

    let transport = MockPivTransport::new(vec![(expected_gen, gen_resp)]);
    let mut drv = YubiKeyPivDriver::new(transport);
    let sec1 = drv
        .generate_p256_key(PivSlot::Signature9c, PinPolicy::Never, TouchPolicy::Always)
        .expect("generate_p256_key");
    assert_eq!(sec1.len(), 65);
    assert_eq!(sec1[0], 0x04);
    assert_eq!(&sec1[1..33], x.as_slice());
    assert_eq!(&sec1[33..65], y.as_slice());

    // SW=0x6982 on signing MUST map to SecurityStatusNotSatisfied (never fabricate sig)
    let digest = [0xAAu8; 32];
    let mut dynamic_auth = vec![0x82, 0x00, 0x81, 0x20];
    dynamic_auth.extend_from_slice(&digest);
    let mut data = vec![0x7C, dynamic_auth.len() as u8];
    data.extend_from_slice(&dynamic_auth);
    let mut sign_apdu = vec![0x00, 0x87, 0x11, 0x9C, data.len() as u8];
    sign_apdu.extend_from_slice(&data);

    let transport_denied = MockPivTransport::new(vec![(sign_apdu, vec![0x69, 0x82])]);
    let mut drv_denied = YubiKeyPivDriver::new(transport_denied);
    assert_eq!(
        drv_denied
            .sign_p256_digest(PivSlot::Signature9c, &digest)
            .unwrap_err(),
        PivError::SecurityStatusNotSatisfied
    );
}
