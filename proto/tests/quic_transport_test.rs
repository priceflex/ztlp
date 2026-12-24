//! Integration tests for the experimental QUIC + Noise transport.

#![cfg(feature = "quic-transport")]

use ztlp_proto::quic_transport::{QuicEndpointConfig, SansIoConnection, ZTLP_ALPN};

#[test]
fn alpn_constant_is_reachable_from_integration_test() {
    assert_eq!(ZTLP_ALPN, b"ztlp/1");
}

#[cfg(feature = "tokio-runtime")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multi_stream_loopback_roundtrip() {
    use ztlp_proto::quic_transport::tokio_endpoint::QuicEndpoint;

    let server_cfg = QuicEndpointConfig {
        bind: Some("127.0.0.1:0".parse().expect("valid loopback addr")),
        ..Default::default()
    };
    let server = QuicEndpoint::bind(server_cfg).await.expect("bind server");
    let server_addr = server.inner.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let conn = server.accept().await.expect("accept");
        let mut handles = vec![];
        for _ in 0..8 {
            let (mut send, mut recv) = conn.accept_bi().await.expect("accept_bi");
            handles.push(tokio::spawn(async move {
                let mut buf = vec![0u8; 16];
                recv.read_exact(&mut buf).await.expect("server read");
                send.write_all(&buf).await.expect("server echo");
                send.finish().expect("server finish");
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        std::future::pending::<()>().await;
    });

    // Unique server_name per run: the QUIC TOFU pin is keyed by server_name.
    // Using "localhost" would collide with a stale pin from a prior run (the
    // server's ephemeral cert rotates between runs) and fail the handshake
    // with a fingerprint mismatch. A timestamp-unique name avoids that.
    let server_name = format!(
        "ztlp-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let client = QuicEndpoint::connect(QuicEndpointConfig::default(), server_addr, &server_name)
        .await
        .expect("client connect");

    let mut client_tasks = vec![];
    for i in 0..8u8 {
        let conn_clone = client.clone();
        client_tasks.push(tokio::spawn(async move {
            let (mut send, mut recv) = conn_clone.open_bi().await.expect("open_bi");
            let payload = vec![i; 16];
            send.write_all(&payload).await.expect("client send");
            send.finish().expect("client finish");

            let mut resp = vec![0u8; 16];
            recv.read_exact(&mut resp).await.expect("client recv");
            assert_eq!(payload, resp);
        }));
    }

    for t in client_tasks {
        t.await.unwrap();
    }
    server_task.abort();
}

#[cfg(feature = "tokio-runtime")]
#[tokio::test]
async fn noise_handshake_over_quic_stream_zero() {
    use ztlp_proto::identity::NodeIdentity;
    use ztlp_proto::quic_transport::noise_stream::{
        run_initiator_handshake, run_responder_handshake,
    };
    use ztlp_proto::quic_transport::tokio_endpoint::QuicEndpoint;

    let init_id = NodeIdentity::generate().unwrap();
    let resp_id = NodeIdentity::generate().unwrap();

    let server_cfg = QuicEndpointConfig {
        bind: Some("127.0.0.1:0".parse().expect("valid loopback addr")),
        ..Default::default()
    };
    let server = QuicEndpoint::bind(server_cfg).await.expect("server bind");
    let server_addr = server.inner.local_addr().unwrap();

    let resp_id_clone = resp_id.clone();
    let init_node_id = init_id.node_id.clone();
    let server_task = tokio::spawn(async move {
        let conn = server.accept().await.expect("accept");
        run_responder_handshake(&conn, &resp_id_clone, init_node_id)
            .await
            .expect("responder handshake")
    });

    // Unique server_name per run: the QUIC TOFU pin is keyed by server_name.
    // Using "localhost" would collide with a stale pin from a prior run (the
    // server's ephemeral cert rotates between runs) and fail the handshake
    // with a fingerprint mismatch. A timestamp-unique name avoids that.
    let server_name = format!(
        "ztlp-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let client = QuicEndpoint::connect(QuicEndpointConfig::default(), server_addr, &server_name)
        .await
        .expect("client connect");

    let init_result = run_initiator_handshake(&client, &init_id, resp_id.node_id, [0; 16])
        .await
        .unwrap();
    let resp_result = server_task.await.unwrap();
}

#[test]
fn sans_io_path_compiles_without_tokio() {
    // Phase 4 placeholder: SansIoConnection::new currently returns Ok with
    // an empty inner. iOS FFI will populate it later. This test exists to
    // guarantee the sans-io type compiles in the test crate without pulling
    // tokio in. Once the real init lands (Phase 5), this test should assert
    // on observable state of the returned connection.
    let conn = SansIoConnection::new(QuicEndpointConfig::default())
        .expect("SansIoConnection placeholder should construct cleanly");
    assert!(
        conn.inner.is_none(),
        "Phase 4 placeholder has no inner conn"
    );
}

// ───────────────────────────────────────────────────────────────────────────
// PQ-6 (PR #193): classic interop on a hybrid-capable responder.
//
// A classic (pre-PQ) initiator writes its raw 16-byte service_hash on stream
// 0; a hybrid-PQ initiator writes the ztlp-framed PQ_OFFER (39 bytes). The
// HybridPq responder pre-reads the first 16 bytes, discriminates on the
// 5-byte PQ preamble, and either:
//   - runs the hybrid handshake (PQ peer), or
//   - hands the pre-read service_hash to the classic handshake so classic
//     0x0001 clients interoperate seamlessly (HybridPq responder), or
//   - fails closed (HybridPqOnly responder — no silent downgrade).
// ───────────────────────────────────────────────────────────────────────────

/// Unique-per-run QUIC server name (TOFU pin is keyed by server_name; the
/// server's ephemeral cert rotates between runs).
fn unique_test_server_name(tag: &str) -> String {
    format!(
        "ztlp-{}-{}-{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    )
}

/// A `HybridPq` QUIC responder cleanly accepts a classic `0x0001` initiator.
#[cfg(feature = "tokio-runtime")]
#[tokio::test]
async fn hybrid_pq_responder_accepts_classic_initiator() {
    use ztlp_proto::identity::NodeIdentity;
    use ztlp_proto::pq_transport::CryptoSuiteConfig;
    use ztlp_proto::quic_transport::noise_stream::{
        run_initiator_handshake, run_responder_handshake_with_suite,
    };
    use ztlp_proto::quic_transport::tokio_endpoint::QuicEndpoint;

    let init_id = NodeIdentity::generate().unwrap();
    let resp_id = NodeIdentity::generate().unwrap();
    let service_hash = [0xAB; 16];

    let server_cfg = QuicEndpointConfig {
        bind: Some("127.0.0.1:0".parse().expect("valid loopback addr")),
        ..Default::default()
    };
    let server = QuicEndpoint::bind(server_cfg).await.expect("server bind");
    let server_addr = server.inner.local_addr().unwrap();

    // HybridPq responder: must interoperate with a classic initiator.
    let resp_suite = CryptoSuiteConfig::HybridPq;
    let resp_id_clone = resp_id.clone();
    let init_node_id = init_id.node_id;
    let server_task = tokio::spawn(async move {
        let conn = server.accept().await.expect("accept");
        run_responder_handshake_with_suite(&conn, &resp_id_clone, init_node_id, Some(&resp_suite))
            .await
            .expect("hybrid-pq responder must accept a classic initiator")
    });

    let server_name = unique_test_server_name("pq6-interop");
    let client = QuicEndpoint::connect(QuicEndpointConfig::default(), server_addr, &server_name)
        .await
        .expect("client connect");

    // Classic initiator (run_initiator_handshake == suite None): the wire
    // carries NO PQ preamble — raw service_hash + classic Noise XX.
    let init_result = run_initiator_handshake(&client, &init_id, resp_id.node_id, service_hash)
        .await
        .expect("classic initiator handshake");

    let (resp_result, recorded_service_hash, peer_pubkey_hex) =
        server_task.await.expect("server task join");

    // The responder must have seen the EXACT service_hash the classic
    // initiator sent (proving the pre-read fallback did not drop or corrupt
    // the first 16 bytes).
    assert_eq!(
        recorded_service_hash, service_hash,
        "responder must see the exact service_hash the classic initiator sent"
    );
    // The responder captured the initiator's authenticated static key.
    assert_eq!(
        peer_pubkey_hex.as_deref(),
        Some(hex::encode(&init_id.static_public_key)).as_deref(),
        "responder's captured remote static key must equal the initiator's real pubkey"
    );
    // Both sides derived the SAME session keys (classic 0x0001 Noise_XX).
    assert_eq!(
        init_result.session.send_key, resp_result.session.recv_key,
        "initiator send key must equal responder recv key"
    );
    assert_eq!(
        init_result.session.recv_key, resp_result.session.send_key,
        "initiator recv key must equal responder send key"
    );
    assert_eq!(init_result.session_id, resp_result.session_id);
}

/// A `HybridPqOnly` QUIC responder still fails closed against a classic
/// initiator (no silent downgrade to 0x0001).
#[cfg(feature = "tokio-runtime")]
#[tokio::test]
async fn hybrid_pq_only_responder_fails_closed_against_classic_initiator() {
    use ztlp_proto::identity::NodeIdentity;
    use ztlp_proto::pq_transport::CryptoSuiteConfig;
    use ztlp_proto::quic_transport::noise_stream::{
        run_initiator_handshake, run_responder_handshake_with_suite,
    };
    use ztlp_proto::quic_transport::tokio_endpoint::QuicEndpoint;

    let init_id = NodeIdentity::generate().unwrap();
    let resp_id = NodeIdentity::generate().unwrap();

    let server_cfg = QuicEndpointConfig {
        bind: Some("127.0.0.1:0".parse().expect("valid loopback addr")),
        ..Default::default()
    };
    let server = QuicEndpoint::bind(server_cfg).await.expect("server bind");
    let server_addr = server.inner.local_addr().unwrap();

    // HybridPqOnly responder: a classic peer must be REJECTED, not silently
    // downgraded to 0x0001.
    let resp_suite = CryptoSuiteConfig::HybridPqOnly;
    let resp_id_clone = resp_id.clone();
    let init_node_id = init_id.node_id;
    let server_task = tokio::spawn(async move {
        let conn = server.accept().await.expect("accept");
        run_responder_handshake_with_suite(&conn, &resp_id_clone, init_node_id, Some(&resp_suite))
            .await
    });

    let server_name = unique_test_server_name("pq6-only-closed");
    let client = QuicEndpoint::connect(QuicEndpointConfig::default(), server_addr, &server_name)
        .await
        .expect("client connect");

    // The classic initiator gets its handshake refused (the responder fails
    // closed before any session is established).
    let init_outcome = run_initiator_handshake(&client, &init_id, resp_id.node_id, [0; 16]).await;
    let resp_outcome = server_task.await.expect("server task join");

    let resp_err = match resp_outcome {
        Ok(_) => panic!("hybrid-pq-only responder must fail closed against a classic peer"),
        Err(e) => e.to_string(),
    };
    assert!(
        resp_err.contains("hybrid-pq-only responder requires PQ-capable peer"),
        "fail-closed error must name the reason, got: {resp_err}"
    );
    // The initiator sees the stream die mid-handshake (error, never a
    // silently-established classic session).
    assert!(
        init_outcome.is_err(),
        "classic initiator against a hybrid-pq-only responder must fail, not silently succeed"
    );
}

/// The 5-byte PQ preamble discriminator: a classic service_hash never
/// matches; the real PQ offer bytes do (unit-level, no sockets).
#[cfg(feature = "tokio-runtime")]
#[test]
fn pq_offer_discriminator_separates_classic_and_hybrid_preamble() {
    use ztlp_proto::pq_transport::{
        encode_pq_offer, CryptoSuiteConfig, PQ_WIRE_FRAME_LEN, PQ_WIRE_MAGIC_OFFER, PQ_WIRE_VERSION,
    };
    use ztlp_proto::quic_transport::noise_stream::STREAM0_MAGIC_V1;

    // The helper is private to the module; replicate the discriminator
    // logic here (kept in sync by construction: same constants) so the test
    // pins the DISCRIMINATOR SEMANTICS without exposing internals.
    fn is_pq_offer(first: &[u8]) -> bool {
        first.len() >= 5
            && first[0] == STREAM0_MAGIC_V1
            && u16::from_be_bytes([first[1], first[2]]) == PQ_WIRE_FRAME_LEN as u16
            && first[3] == PQ_WIRE_MAGIC_OFFER
            && first[4] == PQ_WIRE_VERSION
    }

    // Classic peer: raw 16-byte service_hash — never looks like a PQ offer
    // unless the caller deliberately crafts one (digest check would still
    // reject it in PqWireFrame::decode).
    assert!(!is_pq_offer(&[0u8; 16]));
    assert!(!is_pq_offer(&[0xFF; 16]));
    // A service_hash that BEGINS with the magic byte but is not a full offer.
    let mut classic_like_magic = [0u8; 16];
    classic_like_magic[0] = STREAM0_MAGIC_V1;
    classic_like_magic[1] = 0x00;
    classic_like_magic[2] = 0x01; // wrong length (36 = 0x24)
    classic_like_magic[3] = PQ_WIRE_MAGIC_OFFER;
    classic_like_magic[4] = PQ_WIRE_VERSION;
    assert!(
        !is_pq_offer(&classic_like_magic),
        "a service_hash with the right magic but wrong length must not match"
    );

    // Hybrid-PQ peer: the real ztlp-framed PQ_OFFER — magic + len(36 BE) +
    // tag 0x50 + version 0x01.
    let offer = encode_pq_offer(&CryptoSuiteConfig::HybridPq);
    assert_eq!(offer.len(), PQ_WIRE_FRAME_LEN);
    let mut framed = Vec::with_capacity(3 + PQ_WIRE_FRAME_LEN);
    framed.push(STREAM0_MAGIC_V1);
    framed.extend_from_slice(&(PQ_WIRE_FRAME_LEN as u16).to_be_bytes());
    framed.extend_from_slice(&offer);
    assert!(
        framed.len() >= 16,
        "a hybrid PQ initiator always sends >= 16 bytes first (39), so the \
         responder's pre-read never hangs"
    );
    assert!(
        is_pq_offer(&framed[..16]),
        "the real PQ offer preamble must match the discriminator"
    );
}

/// A `HybridPq` QUIC initiator, after an explicit `PQ_REJECT` on its offer
/// stream, falls back to the classic `0x0001` handshake on a FRESH stream of
/// the same QUIC connection (the dirty offer stream cannot carry the classic
/// exchange — the responder would misread the offer bytes as service_hash).
#[cfg(feature = "tokio-runtime")]
#[tokio::test]
async fn hybrid_pq_initiator_falls_back_to_classic_on_fresh_stream_after_reject() {
    use ztlp_proto::identity::NodeIdentity;
    use ztlp_proto::pq_transport::{encode_pq_reject, CryptoSuiteConfig, PQ_WIRE_FRAME_LEN};
    use ztlp_proto::quic_transport::noise_stream::{
        read_ztlp_frame, run_initiator_handshake_with_suite, write_ztlp_frame,
    };
    use ztlp_proto::quic_transport::tokio_endpoint::QuicEndpoint;

    let init_id = NodeIdentity::generate().unwrap();
    let resp_id = NodeIdentity::generate().unwrap();
    let service_hash = [0xCD; 16];

    let server_cfg = QuicEndpointConfig {
        bind: Some("127.0.0.1:0".parse().expect("valid loopback addr")),
        ..Default::default()
    };
    let server = QuicEndpoint::bind(server_cfg).await.expect("server bind");
    let server_addr = server.inner.local_addr().unwrap();

    // Manual responder task:
    //  1. accept stream #1 (the offer stream): read the ztlp-framed PQ_OFFER,
    //     answer with an explicit PQ_REJECT (a peer that cannot run 0x0002).
    //  2. accept stream #2 (the fresh stream): run the CLASSIC responder
    //     handshake (raw service_hash + Noise XX) and report the result.
    let resp_id_clone = resp_id.clone();
    let init_node_id = init_id.node_id;
    let server_task = tokio::spawn(async move {
        // Stream 1: reject the PQ offer.
        let conn1 = server.accept().await.expect("accept connection 1");
        let (mut send1, mut recv1) = conn1.accept_bi().await.expect("accept_bi stream 1");
        let offer_frame = read_ztlp_frame(&mut recv1)
            .await
            .expect("read PQ offer frame");
        assert_eq!(
            offer_frame.len(),
            PQ_WIRE_FRAME_LEN,
            "the initiator's offer must be a full PQ wire frame"
        );
        assert_eq!(offer_frame[0], 0x50, "offer tag must be PQ_OFFER");
        let reject = encode_pq_reject();
        write_ztlp_frame(&mut send1, &reject)
            .await
            .expect("write PQ reject");
        let _ = send1.finish();

        // Stream 2: the classic fallback exchange — the SAME connection
        // carries the fresh stream (that is the whole point of the fallback).
        let (mut send2, mut recv2) = conn1.accept_bi().await.expect("accept_bi stream 2");
        let mut got_service_hash = [0u8; 16];
        recv2
            .read_exact(&mut got_service_hash)
            .await
            .expect("read service_hash");
        // Classic responder: Noise_XX msg1..msg3 via HandshakeContext.
        let mut ctx = ztlp_proto::handshake::HandshakeContext::new_responder(&resp_id_clone)
            .expect("responder ctx");
        let msg1 = read_ztlp_frame(&mut recv2).await.expect("read msg1");
        ctx.read_message(&msg1).expect("read msg1");
        let session_id = ztlp_proto::packet::SessionId::generate();
        send2
            .write_all(session_id.as_bytes())
            .await
            .expect("write sid");
        let msg2 = ctx.write_message(&[]).expect("write msg2");
        write_ztlp_frame(&mut send2, &msg2)
            .await
            .expect("write msg2");
        let msg3 = read_ztlp_frame(&mut recv2).await.expect("read msg3");
        ctx.read_message(&msg3).expect("read msg3");
        let peer_pubkey = ctx.remote_static_hex();
        let (_transport, resp_sess) = ctx.finalize(init_node_id, session_id).expect("finalize");
        let _ = send2.finish();
        (resp_sess, got_service_hash, peer_pubkey, session_id)
    });

    let server_name = unique_test_server_name("pq6-fallback");
    let client = QuicEndpoint::connect(QuicEndpointConfig::default(), server_addr, &server_name)
        .await
        .expect("client connect");

    // HybridPq initiator: offer → explicit PQ_REJECT → classic retry on a
    // FRESH stream of the same connection.
    let init_result = run_initiator_handshake_with_suite(
        &client,
        &init_id,
        resp_id.node_id,
        service_hash,
        Some(&CryptoSuiteConfig::HybridPq),
    )
    .await
    .expect("hybrid-pq initiator must fall back to classic on a fresh stream after PQ_REJECT");

    let (resp_sess, got_service_hash, peer_pubkey, session_id) =
        server_task.await.expect("server task join");

    // The classic fallback carried the EXACT service_hash on the fresh
    // stream (not the offer bytes).
    assert_eq!(got_service_hash, service_hash);
    assert_eq!(init_result.session_id, session_id);
    assert_eq!(
        peer_pubkey.as_deref(),
        Some(hex::encode(&init_id.static_public_key)).as_deref(),
        "the classic fallback must still authenticate the initiator's static key"
    );
    // Session keys agree across the fallback exchange.
    assert_eq!(init_result.session.send_key, resp_sess.recv_key);
    assert_eq!(init_result.session.recv_key, resp_sess.send_key);
}
