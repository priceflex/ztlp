use ztlp_proto::pq_transport::{CryptoSuiteConfig, SuiteId};
use ztlp_proto::quic_transport::noise_stream::{
    run_initiator_handshake_with_suite, run_responder_handshake_with_suite,
};
use ztlp_proto::quic_transport::tokio_endpoint::{QuicClientEndpoint, QuicEndpoint};
use ztlp_proto::quic_transport::QuicEndpointConfig;
use ztlp_proto::{NodeId, NodeIdentity};

#[test]
fn suite_id_wire_name_maps_classic_and_hybrid_pq() {
    assert_eq!(SuiteId::DEFAULT_CLASSIC.wire_name(), "classic");
    assert_eq!(SuiteId::DEFAULT_HYBRID_KEX.wire_name(), "hybrid-pq");
}

#[tokio::test]
async fn hybrid_pq_responder_reports_classic_when_classic_client_connects() {
    let server_id = NodeIdentity::generate().expect("server identity");
    let client_id = NodeIdentity::generate().expect("client identity");
    let server_node = NodeId::generate();
    let client_node = NodeId::generate();

    let udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind loopback");
    let server_addr = udp.local_addr().expect("local_addr");
    let server_ep =
        QuicEndpoint::bind_with_socket(QuicEndpointConfig::default(), udp).expect("server ep");
    let client_ep = QuicClientEndpoint::new(QuicEndpointConfig::default())
        .await
        .expect("client ep");

    let srv_id_clone = server_id.clone();
    let server_task = tokio::spawn(async move {
        let conn = server_ep.accept().await.expect("accept");
        let (hs, _svc_hash, _sni) = run_responder_handshake_with_suite(
            &conn,
            &srv_id_clone,
            client_node,
            Some(&CryptoSuiteConfig::HybridPq),
        )
        .await
        .expect("responder handshake");
        (hs.negotiated_suite, conn, server_ep)
    });

    let client_conn = client_ep
        .connect_peer(server_addr, "localhost")
        .await
        .expect("connect");
    let client_hs = run_initiator_handshake_with_suite(
        &client_conn,
        &client_id,
        server_node,
        [0x11u8; 16],
        Some(&CryptoSuiteConfig::Classic),
    )
    .await
    .expect("classic initiator handshake");

    let (server_suite, _srv_conn, _srv_ep) = server_task.await.expect("server join");
    drop(client_conn);
    drop(client_ep);
    assert_eq!(
        server_suite,
        SuiteId::DEFAULT_CLASSIC,
        "HybridPq responder MUST report DEFAULT_CLASSIC when a classic client connects (never hardcoded hybrid-pq)"
    );
    assert_eq!(client_hs.negotiated_suite, SuiteId::DEFAULT_CLASSIC);
}

#[tokio::test]
async fn hybrid_pq_responder_reports_hybrid_pq_when_pq_client_connects() {
    let server_id = NodeIdentity::generate().expect("server identity");
    let client_id = NodeIdentity::generate().expect("client identity");
    let server_node = NodeId::generate();
    let client_node = NodeId::generate();

    let udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind loopback");
    let server_addr = udp.local_addr().expect("local_addr");
    let server_ep =
        QuicEndpoint::bind_with_socket(QuicEndpointConfig::default(), udp).expect("server ep");
    let client_ep = QuicClientEndpoint::new(QuicEndpointConfig::default())
        .await
        .expect("client ep");

    let srv_id_clone = server_id.clone();
    let server_task = tokio::spawn(async move {
        let conn = server_ep.accept().await.expect("accept");
        let (hs, _svc_hash, _sni) = run_responder_handshake_with_suite(
            &conn,
            &srv_id_clone,
            client_node,
            Some(&CryptoSuiteConfig::HybridPq),
        )
        .await
        .expect("responder handshake");
        (hs.negotiated_suite, conn, server_ep)
    });

    let client_conn = client_ep
        .connect_peer(server_addr, "localhost")
        .await
        .expect("connect");
    let client_hs = run_initiator_handshake_with_suite(
        &client_conn,
        &client_id,
        server_node,
        [0x22u8; 16],
        Some(&CryptoSuiteConfig::HybridPq),
    )
    .await
    .expect("hybrid-pq initiator handshake");

    let (server_suite, _srv_conn, _srv_ep) = server_task.await.expect("server join");
    drop(client_conn);
    drop(client_ep);
    assert_eq!(server_suite, SuiteId::DEFAULT_HYBRID_KEX);
    assert_eq!(client_hs.negotiated_suite, SuiteId::DEFAULT_HYBRID_KEX);
}
