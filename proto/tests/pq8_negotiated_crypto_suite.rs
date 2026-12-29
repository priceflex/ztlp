#![cfg(all(feature = "quic-transport", feature = "tokio-runtime"))]

use ztlp_proto::identity::{NodeId, NodeIdentity};
use ztlp_proto::pq_transport::{CryptoSuiteConfig, SuiteId};
use ztlp_proto::quic_transport::noise_stream::{
    run_initiator_handshake_with_suite, run_responder_handshake_with_suite,
};
use ztlp_proto::quic_transport::tokio_endpoint::{QuicClientEndpoint, QuicEndpoint};
use ztlp_proto::quic_transport::QuicEndpointConfig;

#[test]
fn suite_id_wire_name_maps_classic_and_hybrid_pq() {
    assert_eq!(SuiteId::DEFAULT_CLASSIC.wire_name(), "classic");
    assert_eq!(SuiteId::FIPS_CLASSIC.wire_name(), "classic");
    assert_eq!(SuiteId::DEFAULT_HYBRID_KEX.wire_name(), "hybrid-pq");
    assert_eq!(SuiteId::DEFAULT_HYBRID.wire_name(), "hybrid-pq");
    assert_eq!(SuiteId::FIPS_HYBRID_KEX.wire_name(), "hybrid-pq");
    assert_eq!(SuiteId::FIPS_HYBRID.wire_name(), "hybrid-pq");
    assert_eq!(SuiteId(0x9999).wire_name(), "unknown");
}

async fn run_suite_negotiation(
    responder_cfg: CryptoSuiteConfig,
    initiator_cfg: CryptoSuiteConfig,
) -> (SuiteId, SuiteId) {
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
            Some(&responder_cfg),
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
        Some(&initiator_cfg),
    )
    .await
    .expect("initiator handshake");

    let (server_suite, _srv_conn, _srv_ep) = server_task.await.expect("server join");
    drop(client_conn);
    drop(client_ep);
    (server_suite, client_hs.negotiated_suite)
}

#[tokio::test]
async fn hybrid_pq_responder_reports_actual_negotiated_suite_for_classic_and_pq_clients() {
    // 1. HybridPq responder + Classic client -> BOTH sides report DEFAULT_CLASSIC ("classic")
    let (srv_classic, cli_classic) =
        run_suite_negotiation(CryptoSuiteConfig::HybridPq, CryptoSuiteConfig::Classic).await;
    assert_eq!(
        srv_classic,
        SuiteId::DEFAULT_CLASSIC,
        "HybridPq responder MUST report DEFAULT_CLASSIC when a classic client connects"
    );
    assert_eq!(cli_classic, SuiteId::DEFAULT_CLASSIC);

    // 2. HybridPq responder + HybridPq client -> BOTH sides report DEFAULT_HYBRID_KEX ("hybrid-pq")
    let (srv_pq, cli_pq) =
        run_suite_negotiation(CryptoSuiteConfig::HybridPq, CryptoSuiteConfig::HybridPq).await;
    assert_eq!(srv_pq, SuiteId::DEFAULT_HYBRID_KEX);
    assert_eq!(cli_pq, SuiteId::DEFAULT_HYBRID_KEX);
}
