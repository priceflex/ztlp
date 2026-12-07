//! UDP data-path key usage and packet-protection properties.
//!
//! These tests only use APIs that also exist in earlier releases
//! (`perform_handshake`, `TransportNode`, `Pipeline`, `tunnel::send_reject`)
//! so they can be run unchanged against older builds.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use tokio::time::timeout;

use ztlp_proto::handshake::perform_handshake;
use ztlp_proto::identity::NodeIdentity;
use ztlp_proto::packet::{DataHeader, DATA_HEADER_SIZE};
use ztlp_proto::pipeline::{compute_header_auth_tag, AdmissionResult, Pipeline};
use ztlp_proto::session::SessionState;
use ztlp_proto::transport::TransportNode;

struct Pair {
    a: TransportNode,
    b: TransportNode,
    a_session: SessionState,
    b_session: SessionState,
}

/// Two transport nodes on loopback with the two halves of one in-process
/// Noise handshake registered (a = initiator, b = responder).
async fn pair() -> Pair {
    let ia = NodeIdentity::generate().unwrap();
    let ib = NodeIdentity::generate().unwrap();
    let hs = perform_handshake(&ia, &ib).unwrap();
    let a = TransportNode::bind("127.0.0.1:0").await.unwrap();
    let b = TransportNode::bind("127.0.0.1:0").await.unwrap();
    a.pipeline
        .lock()
        .await
        .register_session(hs.initiator_session.clone());
    b.pipeline
        .lock()
        .await
        .register_session(hs.responder_session.clone());
    Pair {
        a,
        b,
        a_session: hs.initiator_session,
        b_session: hs.responder_session,
    }
}

async fn recv_raw_within(node: &TransportNode) -> Vec<u8> {
    timeout(Duration::from_secs(2), node.recv_raw())
        .await
        .expect("timed out waiting for packet")
        .unwrap()
        .0
}

fn tag_aad(pkt: &[u8]) -> Vec<u8> {
    let mut aad = pkt[..26].to_vec();
    aad.extend_from_slice(&pkt[42..46]);
    aad
}

fn wire_seq(pkt: &[u8]) -> u64 {
    DataHeader::deserialize(pkt).unwrap().packet_seq
}

/// The HeaderAuthTag of a data packet must be computed with a key that is
/// independent of the payload-encryption key (per-purpose keys).
#[tokio::test]
async fn wire_header_tag_is_not_computable_with_the_payload_key_and_nonce() {
    let p = pair().await;
    for i in 0..4u8 {
        p.a.send_data(p.a_session.session_id, &[i; 40], p.b.local_addr)
            .await
            .unwrap();
        let pkt = recv_raw_within(&p.b).await;
        // Sanity: the receiver accepts the packet.
        assert_eq!(
            p.b.pipeline.lock().await.process(&pkt),
            AdmissionResult::Pass
        );
        let seq = wire_seq(&pkt);
        let same_key_same_nonce =
            compute_header_auth_tag(&p.a_session.send_key, &tag_aad(&pkt), seq);
        assert_ne!(
            &pkt[26..42],
            &same_key_same_nonce[..],
            "header tag of packet seq {seq} was produced with the payload key and payload nonce"
        );
    }
}

/// Sending must stop before the per-key sequence space can wrap; a wrapped
/// sequence would repeat AEAD nonces under the same key.
#[tokio::test]
async fn send_refuses_sequence_numbers_near_wraparound() {
    let p = pair().await;
    let sid = p.a_session.session_id;
    {
        let mut pl = p.a.pipeline.lock().await;
        let s = pl.get_session_mut(&sid).unwrap();
        s.send_seq
            .store(u64::MAX, std::sync::atomic::Ordering::SeqCst);
    }
    let first = p.a.send_data(sid, b"at u64::MAX", p.b.local_addr).await;
    let second = p.a.send_data(sid, b"after wrap", p.b.local_addr).await;
    assert!(
        first.is_err(),
        "send at seq u64::MAX must be refused, got {first:?}"
    );
    assert!(
        second.is_err(),
        "send after the counter wrapped to 0 must be refused (nonce reuse), got {second:?}"
    );
}

/// A REJECT frame must use a fresh packet sequence number, never one that
/// an earlier packet of the same session already used.
#[tokio::test]
async fn reject_frame_does_not_reuse_a_packet_sequence() {
    let p = pair().await;
    let sid = p.a_session.session_id;
    p.a.send_data(sid, b"first data packet", p.b.local_addr)
        .await
        .unwrap();
    let data_pkt = recv_raw_within(&p.b).await;

    ztlp_proto::tunnel::send_reject(&p.a.socket, &p.a.pipeline, sid, p.b.local_addr, b"\x10deny")
        .await
        .unwrap();
    let reject_pkt = recv_raw_within(&p.b).await;

    assert_ne!(
        wire_seq(&data_pkt),
        wire_seq(&reject_pkt),
        "REJECT packet reused packet_seq {} (same AEAD nonce, different plaintext)",
        wire_seq(&reject_pkt)
    );
    // And the receiver can authenticate it.
    assert_eq!(
        p.b.pipeline.lock().await.process(&reject_pkt),
        AdmissionResult::Pass
    );
}

/// A packet reflected back to its sender must not be accepted (directional
/// keys).
#[tokio::test]
async fn reflected_packet_is_rejected_by_its_sender() {
    let p = pair().await;
    let sid = p.a_session.session_id;
    p.a.send_data(sid, b"to b", p.b.local_addr).await.unwrap();
    let pkt = recv_raw_within(&p.b).await;
    // Reflect: send the exact bytes back to a.
    p.b.send_raw(&pkt, p.a.local_addr).await.unwrap();
    let got = timeout(Duration::from_secs(2), p.a.recv_data())
        .await
        .unwrap()
        .unwrap();
    assert!(got.is_none(), "reflected packet was accepted: {got:?}");
    assert_ne!(p.a_session.send_key, p.a_session.recv_key);
    assert_ne!(p.a_session.send_key, p.b_session.send_key);
}

/// Replaying an accepted packet must be rejected.
#[tokio::test]
async fn replayed_packet_is_rejected() {
    let p = pair().await;
    let sid = p.a_session.session_id;
    let observer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    p.a.send_data(sid, b"once", p.b.local_addr).await.unwrap();
    let first = timeout(Duration::from_secs(2), p.b.recv_data())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.unwrap().0, b"once");
    // Capture a copy of the same sealed bytes on a second socket.
    // Re-seal deterministically: send_data_with_seq reproduces the packet.
    p.a.send_data_with_seq(sid, 0, b"once", observer.local_addr().unwrap())
        .await
        .unwrap();
    let mut buf = vec![0u8; 2048];
    let (n, _) = timeout(Duration::from_secs(2), observer.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    observer.send_to(&buf[..n], p.b.local_addr).await.unwrap();
    let replay = timeout(Duration::from_secs(2), p.b.recv_data())
        .await
        .unwrap()
        .unwrap();
    assert!(replay.is_none(), "replayed packet was accepted");
}

/// Any single-bit modification of header or payload must be rejected.
#[tokio::test]
async fn tampered_header_or_payload_is_rejected() {
    let p = pair().await;
    let sid = p.a_session.session_id;
    let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    p.a.send_data(sid, b"integrity", sink.local_addr().unwrap())
        .await
        .unwrap();
    let mut buf = vec![0u8; 2048];
    let (n, _) = sink.recv_from(&mut buf).await.unwrap();
    let pkt = buf[..n].to_vec();
    let rx_pipeline: Arc<Mutex<Pipeline>> = p.b.pipeline.clone();
    // Header bytes other than magic/version/hdrlen/session id (those are
    // routing fields that change admission before any crypto).
    let positions: Vec<usize> = (4..6)
        .chain(18..DATA_HEADER_SIZE)
        .chain(DATA_HEADER_SIZE..n)
        .collect();
    for i in positions {
        let mut m = pkt.clone();
        m[i] ^= 0x01;
        let admitted = rx_pipeline.lock().await.process(&m) == AdmissionResult::Pass;
        if !admitted {
            continue;
        }
        // Passed the header filter (payload byte flipped): the payload AEAD
        // must reject it.
        sink.send_to(&m, p.b.local_addr).await.unwrap();
        let got = timeout(Duration::from_secs(2), p.b.recv_data())
            .await
            .unwrap()
            .unwrap();
        assert!(got.is_none(), "tampered byte {i} was accepted");
    }
    let _: SocketAddr = p.b.local_addr;
}
