use ztlp_proto::tunnel::{
    build_client_route_packet, build_client_route_packet_with_nonce, CLIENT_ROUTE_MAGIC,
    CLIENT_ROUTE_NONCE_LEN, CLIENT_ROUTE_TYPE,
};

#[test]
fn same_second_nonce_frames_have_distinct_hmacs_and_expected_layout() {
    let node_id = [0x42u8; 16];
    let service = "whoami.example.ztlp";
    let ts = 1_767_040_000i64;
    let secret = b"test-relay-hmac-secret-rel2";

    let legacy = build_client_route_packet(&node_id, service, ts, Some(secret))
        .expect("legacy CLIENT_ROUTE builds");
    let pkt1 = build_client_route_packet_with_nonce(&node_id, service, ts, &[1u8; 8], Some(secret))
        .expect("nonce CLIENT_ROUTE 1 builds");
    let pkt2 = build_client_route_packet_with_nonce(&node_id, service, ts, &[2u8; 8], Some(secret))
        .expect("nonce CLIENT_ROUTE 2 builds");

    assert_eq!(CLIENT_ROUTE_NONCE_LEN, 8);
    assert_eq!(&pkt1[0..2], &CLIENT_ROUTE_MAGIC);
    assert_eq!(pkt1[2], CLIENT_ROUTE_TYPE);
    assert_eq!(pkt1.len(), legacy.len() + CLIENT_ROUTE_NONCE_LEN);

    let hmac1 = &pkt1[pkt1.len() - 32..];
    let hmac2 = &pkt2[pkt2.len() - 32..];
    let hmac_legacy = &legacy[legacy.len() - 32..];

    assert_ne!(
        hmac1, hmac2,
        "distinct nonces in the same second MUST produce distinct HMACs"
    );
    assert_ne!(hmac1, hmac_legacy);
}

#[test]
fn twenty_same_second_dials_produce_twenty_unique_hmacs() {
    let node_id = [0x99u8; 16];
    let service = "blitz.example.ztlp";
    let ts = 1_767_040_000i64;
    let secret = b"test-relay-hmac-secret-rel2";

    let mut seen = std::collections::HashSet::new();
    for i in 0u64..20 {
        let nonce = i.to_be_bytes();
        let pkt = build_client_route_packet_with_nonce(&node_id, service, ts, &nonce, Some(secret))
            .expect("nonce frame builds");
        let hmac = pkt[pkt.len() - 32..].to_vec();
        assert!(seen.insert(hmac), "HMAC collision at dial {i}");
    }
    assert_eq!(seen.len(), 20);
}
