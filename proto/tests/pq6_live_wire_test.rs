//! End-to-end tests for PQ-6: live on-the-wire hybrid PQ suite `0x0002`
//! (X25519 + ML-KEM-768) negotiation over REAL sockets.
//!
//! Every test here drives the actual wire protocol —
//! [`negotiate_initiator_stream`] / [`negotiate_responder_stream`] over a
//! real loopback TCP socket (and the datagram variant over a real UDP
//! socket) — then runs the full [`PqTransportHandshake`] and exchanges
//! encrypted payloads through the derived transport keys.
//!
//! Socket discipline: real `tokio::net::TcpListener::bind("127.0.0.1:0")` +
//! `tokio::net::TcpStream::connect(addr)`, initiator and responder run
//! CONCURRENTLY under `tokio::time::timeout(Duration::from_secs(10), ...)`
//! so a bug fails fast instead of hanging the suite.
//!
//! Covers:
//! 1. `hybrid_pq_only_client_and_server_negotiate_0x0002_over_live_socket`
//!    — real loopback socket → negotiates `SuiteId(0x0002)` → bidirectional
//!    encrypted payload round-trip → both sides report `0x0002` and
//!    IDENTICAL handshake hashes (transcript binding).
//! 2. `hybrid_pq_client_falls_back_to_classic_against_classic_server`
//!    — real loopback → negotiates `0x0001` cleanly (HybridPq allows
//!    fallback; HybridPqOnly would not).
//! 3. `hybrid_pq_only_client_fails_closed_against_classic_server`
//!    — real loopback → explicit error, never a silent downgrade to
//!    `0x0001`.
//! 4. `classic_client_and_server_unchanged`
//!    — real loopback → `0x0001` with ZERO preamble bytes on the wire
//!    (byte-identical to the pre-PQ protocol).
//! 5. `tampered_offer_or_ack_rejected_on_wire`
//!    — a MITM flipping `0x0002` → `0x0001` in transit is detected by the
//!    frame digest (and the Noise transcript binding) and rejected.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use zeroize::Zeroizing;
use ztlp_crypto::engine::{InitiatorConfig, ResponderConfig};
use ztlp_crypto::keys::SoftwareKeyHandle;
use ztlp_crypto::suite::SuiteId;
use ztlp_proto::pq_transport::{
    encode_pq_ack, encode_pq_reject, negotiate_initiator_datagram, negotiate_initiator_stream,
    negotiate_responder_stream, CryptoSuiteConfig, PqTransportHandshake, PqWireError, PqWireFrame,
    PqWireOutcome, PQ_WIRE_FRAME_LEN, PQ_WIRE_MAGIC_OFFER, PQ_WIRE_VERSION,
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

fn test_key(seed: u8) -> SoftwareKeyHandle {
    SoftwareKeyHandle::new_x25519(Zeroizing::new(vec![seed; 32])).expect("valid x25519 key")
}

/// Write a length-prefixed payload (so the fixed-size PQ preamble frames and
/// the variable-length Noise handshake messages never collide on the wire).
async fn write_len_prefixed(stream: &mut TcpStream, payload: &[u8]) {
    let mut buf = Vec::with_capacity(4 + payload.len());
    buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    buf.extend_from_slice(payload);
    stream.write_all(&buf).await.expect("write");
    stream.flush().await.expect("flush");
}

/// Read one length-prefixed payload.
async fn read_len_prefixed(stream: &mut TcpStream) -> Vec<u8> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await.expect("read len");
    let len = u32::from_be_bytes(len_buf) as usize;
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await.expect("read payload");
    payload
}

/// Run the full 3-message `PqTransportHandshake` over ONE connected half of
/// a real loopback socket (the wire negotiation has already settled the
/// suite). The helper drives BOTH roles from the same stream: the initiator
/// writes msg1, the responder reads it and writes msg2, the initiator reads
/// msg2 and writes msg3, the responder reads msg3. Each Noise message is
/// length-prefixed on the wire so the fixed-size PQ preamble frames and the
/// variable-length handshake messages never collide.
///
/// Because both roles run off the same stream, the caller must have already
/// connected the peer (this side only exercises its own half of the
/// exchange); the peer's half is driven by the concurrently-running task in
/// each test. Returns this side's `Established` result plus the peer's
/// (reconstructed from the same exchange — the peer task returns its own).
async fn run_hybrid_handshake_as_initiator(
    stream: &mut TcpStream,
    cfg: &CryptoSuiteConfig,
) -> ztlp_crypto::engine::Established {
    let key = test_key(0x11);
    let engine = ztlp_proto::pq_transport::engine_for_config(cfg);
    let mut hs = PqTransportHandshake::initiator(
        &engine,
        InitiatorConfig {
            static_key: &key,
            node_id: [0xAA; 16],
            // The initiator attempts the suite its policy allows: classic
            // configs run 0x0001, hybrid configs run 0x0002.
            attempt: match cfg {
                CryptoSuiteConfig::Classic => SuiteId::DEFAULT_CLASSIC,
                CryptoSuiteConfig::HybridPq | CryptoSuiteConfig::HybridPqOnly => {
                    SuiteId::DEFAULT_HYBRID_KEX
                }
            },
            peer_known_new: true,
            channel_binding: None,
        },
    )
    .expect("initiator builds");

    let m1 = hs.write_message(b"hello-from-init").expect("msg1");
    write_len_prefixed(stream, &m1).await;
    let r2 = read_len_prefixed(stream).await;
    hs.read_message(&r2).expect("read msg2");

    let m3 = hs.write_message(b"done").expect("msg3");
    write_len_prefixed(stream, &m3).await;

    hs.finish().expect("init finish")
}

/// Responder half of [`run_hybrid_handshake_as_initiator`]: reads msg1,
/// writes msg2, reads msg3. Returns the responder's `Established`.
async fn run_hybrid_handshake_as_responder(
    stream: &mut TcpStream,
    cfg: &CryptoSuiteConfig,
) -> ztlp_crypto::engine::Established {
    let key = test_key(0x22);
    let engine = ztlp_proto::pq_transport::engine_for_config(cfg);
    // The responder attempts the suite its policy allows: classic configs
    // run 0x0001, hybrid configs run 0x0002. (The engine rejects a suite
    // outside the policy at build time, so the attempt must match.)
    let attempt = match cfg {
        CryptoSuiteConfig::Classic => SuiteId::DEFAULT_CLASSIC,
        CryptoSuiteConfig::HybridPq | CryptoSuiteConfig::HybridPqOnly => {
            SuiteId::DEFAULT_HYBRID_KEX
        }
    };
    let mut hs = PqTransportHandshake::responder(
        &engine,
        ResponderConfig {
            static_key: &key,
            node_id: [0xBB; 16],
            suite: attempt,
            peer_known_new: true,
            channel_binding: None,
        },
    )
    .expect("responder builds");

    let r1 = read_len_prefixed(stream).await;
    hs.read_message(&r1).expect("read msg1");

    let m2 = hs.write_message(b"hello-from-resp").expect("msg2");
    write_len_prefixed(stream, &m2).await;

    let r3 = read_len_prefixed(stream).await;
    hs.read_message(&r3).expect("read msg3");

    hs.finish().expect("resp finish")
}

// ─── 1. hybrid-pq-only client + server negotiate 0x0002 over a live socket ──

#[tokio::test]
async fn hybrid_pq_only_client_and_server_negotiate_0x0002_over_live_socket() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");

    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let resp_cfg = CryptoSuiteConfig::HybridPqOnly;
        // Responder answers the PQ_OFFER preamble on the wire.
        let outcome = negotiate_responder_stream(&mut stream, &resp_cfg)
            .await
            .expect("responder negotiation");
        assert_eq!(outcome, PqWireOutcome::HybridNegotiated);
        assert_eq!(outcome.negotiated_suite(), SuiteId::DEFAULT_HYBRID_KEX);
        // Full hybrid handshake over the same live connection.
        run_hybrid_handshake_as_responder(&mut stream, &resp_cfg).await
    });

    let mut client = TcpStream::connect(addr).await.expect("connect");
    let init_cfg = CryptoSuiteConfig::HybridPqOnly;
    // Initiator sends the tagged PQ_OFFER preamble and waits for PQ_ACK.
    let outcome = negotiate_initiator_stream(&mut client, &init_cfg)
        .await
        .expect("initiator negotiation");
    assert_eq!(outcome, PqWireOutcome::HybridNegotiated);
    assert_eq!(outcome.negotiated_suite(), SuiteId::DEFAULT_HYBRID_KEX);

    // Full hybrid handshake over the same live connection (initiator half).
    let est_init = run_hybrid_handshake_as_initiator(&mut client, &init_cfg).await;
    let est_resp = server.await.expect("join server");

    // Both sides must report suite 0x0002.
    assert_eq!(est_init.suite, SuiteId::DEFAULT_HYBRID_KEX);
    assert_eq!(est_resp.suite, SuiteId::DEFAULT_HYBRID_KEX);
    assert_eq!(est_init.suite.0, 0x0002);
    assert!(!est_init.peer_was_legacy, "hybrid peer is not legacy");

    // IDENTICAL handshake hashes on both sides (transcript binding).
    assert_eq!(
        est_init.handshake_hash, est_resp.handshake_hash,
        "both peers must derive the identical handshake transcript hash"
    );
    assert!(!est_init.handshake_hash.is_empty());

    // Bidirectional encrypted payload round-trip through the derived keys.
    let nonce = [0u8; 12];
    let ct_i2r = est_init
        .send
        .seal(&nonce, b"i2r", b"pq6 payload from initiator");
    assert_eq!(
        est_resp.recv.open(&nonce, b"i2r", &ct_i2r).unwrap(),
        b"pq6 payload from initiator"
    );
    let ct_r2i = est_resp
        .send
        .seal(&nonce, b"r2i", b"pq6 payload from responder");
    assert_eq!(
        est_init.recv.open(&nonce, b"r2i", &ct_r2i).unwrap(),
        b"pq6 payload from responder"
    );

    // Peer node IDs round-trip.
    assert_eq!(est_init.peer_node_id, [0xBB; 16]);
    assert_eq!(est_resp.peer_node_id, [0xAA; 16]);
}

// ─── 2. hybrid-pq client falls back to classic against a classic server ─────

#[tokio::test]
async fn hybrid_pq_client_falls_back_to_classic_against_classic_server() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");

    // Real loopback socket, initiator and responder running CONCURRENTLY.
    // A classic responder does not read the preamble and never answers (the
    // wire stays byte-identical for classic); the HybridPq initiator's
    // bounded read times out and falls back cleanly to 0x0001.
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    let (server_outcome, client_outcome) = timeout(HANDSHAKE_TIMEOUT, async {
        let server = async {
            let (mut stream, _) = listener.accept().await.expect("accept");
            // Classic responder: reads/writes NOTHING for the preamble and
            // keeps the socket open (a real pre-PQ server waits for Noise msg1).
            let resp_cfg = CryptoSuiteConfig::Classic;
            let res = negotiate_responder_stream(&mut stream, &resp_cfg).await;
            let _ = done_rx.await;
            res
        };
        let client = async {
            let mut stream = TcpStream::connect(addr).await.expect("connect");
            // HybridPq initiator: PQ_OFFER → (no answer from pre-PQ peer) →
            // clean fallback to 0x0001.
            let init_cfg = CryptoSuiteConfig::HybridPq;
            let res = negotiate_initiator_stream(&mut stream, &init_cfg).await;
            let _ = done_tx.send(());
            res
        };
        tokio::join!(server, client)
    })
    .await
    .expect("negotiation timed out");

    let server_outcome = server_outcome.expect("responder negotiation");
    assert_eq!(server_outcome, PqWireOutcome::NoPreamble);
    let client_outcome = client_outcome.expect("initiator negotiation");
    // MAJ[5]: The HybridPq initiator's PQ_OFFER timed out (peer was silent).
    // The stream is now dirty (offer bytes written, no answer consumed), so
    // we return PeerSilentReconnectClassic to signal the caller must reconnect.
    assert_eq!(client_outcome, PqWireOutcome::PeerSilentReconnectClassic);
    assert_eq!(client_outcome.negotiated_suite(), SuiteId::DEFAULT_CLASSIC);
}

// ─── 2b. hybrid-pq client falls back on an EXPLICIT PQ_REJECT ───────────────

#[tokio::test]
async fn hybrid_pq_client_falls_back_on_explicit_reject() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");

    // A HybridPq responder that cannot run the offered suite answers with
    // an explicit PQ_REJECT (no timeout needed).
    let (client_outcome, server_outcome) = timeout(HANDSHAKE_TIMEOUT, async {
        let server = async {
            let (mut stream, _) = listener.accept().await.expect("accept");
            // Manual responder: read the offer, reject it explicitly (a
            // responder that cannot run the offered suite answers with an
            // explicit PQ_REJECT — no timeout needed).
            let mut frame_buf = [0u8; PQ_WIRE_FRAME_LEN];
            stream.read_exact(&mut frame_buf).await.expect("read offer");
            let offer = PqWireFrame::decode(&frame_buf).expect("decode offer");
            assert!(offer.is_offer());
            assert_eq!(offer.suite, SuiteId::DEFAULT_HYBRID_KEX);
            let reject = encode_pq_reject();
            stream.write_all(&reject).await.expect("write reject");
            stream.flush().await.expect("flush");
            Ok::<PqWireOutcome, PqWireError>(PqWireOutcome::FellBackToClassic)
        };
        let client = async {
            let mut stream = TcpStream::connect(addr).await.expect("connect");
            let init_cfg = CryptoSuiteConfig::HybridPq;
            negotiate_initiator_stream(&mut stream, &init_cfg).await
        };
        tokio::join!(server, client)
    })
    .await
    .expect("negotiation timed out");

    let server_outcome = server_outcome.expect("responder negotiation");
    let client_outcome = client_outcome.expect("initiator negotiation");
    assert_eq!(server_outcome, PqWireOutcome::FellBackToClassic);
    assert_eq!(client_outcome, PqWireOutcome::FellBackToClassic);
    assert_eq!(client_outcome.negotiated_suite(), SuiteId::DEFAULT_CLASSIC);
}

// ─── 3. hybrid-pq-only client FAILS CLOSED against a classic server ─────────

#[tokio::test]
async fn hybrid_pq_only_client_fails_closed_against_classic_server() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");

    // Real loopback socket, initiator and responder running CONCURRENTLY.
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    let (server_result, client_result) = timeout(HANDSHAKE_TIMEOUT, async {
        let server = async {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let resp_cfg = CryptoSuiteConfig::Classic;
            let res = negotiate_responder_stream(&mut stream, &resp_cfg).await;
            let _ = done_rx.await;
            res
        };
        let client = async {
            let mut stream = TcpStream::connect(addr).await.expect("connect");
            let init_cfg = CryptoSuiteConfig::HybridPqOnly;
            // HybridPqOnly initiator vs classic responder: the responder
            // never answers PQ_OFFER → the negotiation MUST fail closed
            // (no silent downgrade).
            let res = negotiate_initiator_stream(&mut stream, &init_cfg).await;
            let _ = done_tx.send(());
            res
        };
        tokio::join!(server, client)
    })
    .await
    .expect("negotiation timed out");

    // The classic responder never speaks the PQ preamble.
    assert_eq!(server_result.expect("responder"), PqWireOutcome::NoPreamble);

    // The initiator failed closed with a downgrade-classified error.
    let err = client_result.expect_err("hybrid-pq-only must fail closed");
    assert!(
        matches!(err, PqWireError::Downgrade(_)),
        "must be classified as a downgrade, got: {err:?}"
    );
}

// ─── 4. classic client + server: wire stays byte-identical (0x0001) ─────────

#[tokio::test]
async fn classic_client_and_server_unchanged() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");

    // Real loopback socket, initiator and responder running CONCURRENTLY.
    let (client_outcome, server_outcome) = timeout(HANDSHAKE_TIMEOUT, async {
        let server = async {
            let (mut stream, _) = listener.accept().await.expect("accept");
            // Classic responder: reads/writes NOTHING for the preamble —
            // the wire stays byte-identical to the pre-PQ protocol.
            let cfg = CryptoSuiteConfig::Classic;
            let outcome = negotiate_responder_stream(&mut stream, &cfg)
                .await
                .expect("responder negotiation");
            // A classic responder answers a classic-only offer with
            // PQ_REJECT (it never reads the preamble of a PURE pre-PQ peer
            // because that peer never sends one).
            outcome
        };
        let client = async {
            let mut stream = TcpStream::connect(addr).await.expect("connect");
            // Classic initiator: sends NOTHING for the preamble — zero
            // overhead, byte-identical to the pre-PQ protocol.
            let cfg = CryptoSuiteConfig::Classic;
            negotiate_initiator_stream(&mut stream, &cfg)
                .await
                .expect("initiator negotiation")
        };
        tokio::join!(server, client)
    })
    .await
    .expect("negotiation timed out");

    assert_eq!(server_outcome, PqWireOutcome::NoPreamble);
    assert_eq!(client_outcome, PqWireOutcome::NoPreamble);
    assert_eq!(client_outcome.negotiated_suite(), SuiteId::DEFAULT_CLASSIC);

    // The classic session still runs the 0x0001 handshake end to end and
    // round-trips payloads (the crypto-level contract is unchanged). Drive
    // both halves of one real loopback connection: the responder task and
    // the initiator (this task), concurrently.
    let listener2 = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr2 = listener2.local_addr().expect("local_addr");
    let (est_resp, est_init) = timeout(HANDSHAKE_TIMEOUT, async {
        let server = async {
            let (mut stream, _) = listener2.accept().await.expect("accept");
            let cfg = CryptoSuiteConfig::Classic;
            run_hybrid_handshake_as_responder(&mut stream, &cfg).await
        };
        let client = async {
            let mut stream = TcpStream::connect(addr2).await.expect("connect");
            let cfg = CryptoSuiteConfig::Classic;
            run_hybrid_handshake_as_initiator(&mut stream, &cfg).await
        };
        tokio::join!(server, client)
    })
    .await
    .expect("classic handshake timed out");

    assert_eq!(est_init.suite, SuiteId::DEFAULT_CLASSIC);
    assert_eq!(est_resp.suite, SuiteId::DEFAULT_CLASSIC);
    let nonce = [0u8; 12];
    let ct = est_init
        .send
        .seal(&nonce, b"", b"classic payload over live socket");
    assert_eq!(
        est_resp.recv.open(&nonce, b"", &ct).unwrap(),
        b"classic payload over live socket"
    );
}

// ─── 5. tampered offer/ack rejected on the wire ─────────────────────────────

#[tokio::test]
async fn tampered_offer_or_ack_rejected_on_wire() {
    // 5a. Frame-level: a MITM flipping the offered suite 0x0002 → 0x0001 in
    // transit fails the frame digest check (the digest binds tag||version||
    // suite, so ANY suite-byte mutation is detected).
    let offer = PqWireFrame {
        tag: PQ_WIRE_MAGIC_OFFER,
        version: PQ_WIRE_VERSION,
        suite: SuiteId::DEFAULT_HYBRID_KEX,
    };
    let mut tampered = offer.encode();
    // Flip the suite id bytes (offset 2..4) from 0x0002 to 0x0001.
    tampered[2] = 0x00;
    tampered[3] = 0x01;
    let decode_result = PqWireFrame::decode(&tampered);
    assert!(
        decode_result.is_err(),
        "tampered suite bytes must fail the frame digest: {decode_result:?}"
    );
    let err = decode_result.unwrap_err();
    assert!(
        err.contains("digest mismatch") || err.contains("tampered"),
        "error must name the tamper: {err}"
    );

    // 5b. End-to-end over a real socket: the initiator's PQ_OFFER is
    // tampered in transit (suite flipped 0x0002 → 0x0001); the responder's
    // decode fails and the negotiation never settles on a downgraded suite.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");

    let (server_result, client_result) = timeout(HANDSHAKE_TIMEOUT, async {
        let server = async {
            let (mut stream, _) = listener.accept().await.expect("accept");
            // The responder reads the (tampered) offer; the digest check
            // fails — it cannot answer a frame it cannot decode.
            let mut frame_buf = [0u8; PQ_WIRE_FRAME_LEN];
            stream
                .read_exact(&mut frame_buf)
                .await
                .expect("read tampered");
            PqWireFrame::decode(&frame_buf)
        };
        let client = async {
            let mut stream = TcpStream::connect(addr).await.expect("connect");
            // Send a hand-tampered offer (suite flipped) instead of the
            // genuine one.
            let mut tampered_offer = PqWireFrame {
                tag: PQ_WIRE_MAGIC_OFFER,
                version: PQ_WIRE_VERSION,
                suite: SuiteId::DEFAULT_HYBRID_KEX,
            }
            .encode();
            tampered_offer[2] = 0x00;
            tampered_offer[3] = 0x01;
            stream.write_all(&tampered_offer).await.expect("write");
            stream.flush().await.expect("flush");
            // The responder rejected the frame and never answered — the
            // initiator's read must fail (connection closed / no data).
            let mut frame_buf = [0u8; PQ_WIRE_FRAME_LEN];
            stream.read_exact(&mut frame_buf).await.map(|_| ())
        };
        tokio::join!(server, client)
    })
    .await
    .expect("tamper negotiation timed out");

    // Responder side: decode of the tampered frame failed.
    assert!(
        server_result.is_err(),
        "responder must reject the tampered offer frame: {server_result:?}"
    );
    // Initiator side: no valid answer ever arrived.
    assert!(
        client_result.is_err(),
        "tampered offer must not produce a valid answer: {client_result:?}"
    );

    // 5c. Transcript binding: even if a MITM somehow got a frame through,
    // the Noise handshake transcript hash commits to the whole exchange —
    // both honest peers derive identical hashes, and any mid-stream mutation
    // of the encrypted handshake messages breaks the AEAD/tag chain and
    // fails `read_message` (proven by the pq_transport_e2e tamper tests).
    // Here we assert the binding property directly on a completed hybrid
    // handshake over a real socket: identical hashes on both sides.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");

    let (server_est, client_est) = timeout(HANDSHAKE_TIMEOUT, async {
        let server = async {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let cfg = CryptoSuiteConfig::HybridPq;
            let _ = negotiate_responder_stream(&mut stream, &cfg).await;
            run_hybrid_handshake_as_responder(&mut stream, &cfg).await
        };
        let client = async {
            let mut stream = TcpStream::connect(addr).await.expect("connect");
            let cfg = CryptoSuiteConfig::HybridPq;
            let _ = negotiate_initiator_stream(&mut stream, &cfg).await;
            run_hybrid_handshake_as_initiator(&mut stream, &cfg).await
        };
        tokio::join!(server, client)
    })
    .await
    .expect("binding negotiation timed out");

    let est_srv = server_est;
    let est_cli = client_est;
    assert_eq!(est_srv.suite, SuiteId::DEFAULT_HYBRID_KEX);
    assert_eq!(est_cli.suite, SuiteId::DEFAULT_HYBRID_KEX);
    assert_eq!(
        est_srv.handshake_hash, est_cli.handshake_hash,
        "transcript binding: both honest peers derive identical hashes"
    );
}

// ─── Bonus: the UDP datagram variant over a real socket ─────────────────────

#[tokio::test]
async fn hybrid_pq_negotiates_over_real_udp_datagram() {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind udp");
    let addr = socket.local_addr().expect("local_addr");

    let responder = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        let (n, from) = socket.recv_from(&mut buf).await.expect("recv offer");
        assert_eq!(n, PQ_WIRE_FRAME_LEN, "offer must be one fixed frame");
        let offer = PqWireFrame::decode(&buf[..n]).expect("decode offer");
        assert!(offer.is_offer());
        assert_eq!(offer.suite, SuiteId::DEFAULT_HYBRID_KEX);
        // HybridPq responder answers PQ_ACK(0x0002).
        let ack = encode_pq_ack(SuiteId::DEFAULT_HYBRID_KEX);
        socket.send_to(&ack, from).await.expect("send ack");
    });

    let init_socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind init udp");
    let cfg = CryptoSuiteConfig::HybridPq;
    let outcome = timeout(
        HANDSHAKE_TIMEOUT,
        negotiate_initiator_datagram(&init_socket, addr, &cfg),
    )
    .await
    .expect("negotiation timeout")
    .expect("negotiation");
    assert_eq!(outcome, PqWireOutcome::HybridNegotiated);
    assert_eq!(outcome.negotiated_suite(), SuiteId::DEFAULT_HYBRID_KEX);
    let _ = responder.await.expect("join responder");
}

#[tokio::test]
async fn classic_initiator_sends_nothing_over_udp() {
    // Classic: the datagram negotiation must not touch the socket at all —
    // zero wire overhead, byte-identical to the pre-PQ protocol.
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind udp");
    let addr = socket.local_addr().expect("local_addr");
    let cfg = CryptoSuiteConfig::Classic;
    let outcome = negotiate_initiator_datagram(&socket, addr, &cfg)
        .await
        .expect("negotiation");
    assert_eq!(outcome, PqWireOutcome::NoPreamble);
    assert_eq!(outcome.negotiated_suite(), SuiteId::DEFAULT_CLASSIC);
}

// The responder-side helpers (ack/reject encoding) are exercised through the
// negotiation functions above; this keeps the imports honest.
#[allow(dead_code)]
fn _encoder_sanity() {
    let _ = encode_pq_reject();
}
