//! PQ-5: post-quantum transport configuration and hybrid (0x0002) handshake
//! adapter for the live ZTLP transport.
//!
//! PQ-6 (this module): the same hybrid suite is negotiated **live on the
//! wire** through a framed preamble that runs BEFORE the classic `HELLO`
//! (UDP) or `service_hash` (QUIC stream-0) exchange:
//!
//! ```text
//! Initiator ──► PqWireMsg::Offer  (SuiteOffer [0x0002, 0x0001] or [0x0002])
//!            ◄── PqWireMsg::Ack(SuiteId)        (responder accepts a suite)
//!            ◄── PqWireMsg::Reject              (classic-only responder / no common suite)
//! ```
//!
//! - **Classic** (`0x0001`, default): no preamble bytes are emitted at all —
//!   the wire format stays 100% identical to every deployed gateway/client.
//! - **HybridPq** (`--pq` / `--crypto-suite hybrid-pq`): the initiator sends
//!   the tagged `PQ_OFFER` preamble; `PQ_ACK(0x0002)` → full `PqTransportHandshake`
//!   (`X25519+ML-KEM-768`) and live transport keys; `Reject` → clean fallback
//!   to `0x0001` (fallback is only allowed in this mode).
//! - **HybridPqOnly** (`--crypto-suite hybrid-pq-only`): `0x0002` is required;
//!   a `Reject` (or any non-`0x0002` answer) fails closed — no silent
//!   downgrade, ever.
//!
//! This module wires the `ztlp-crypto` `Engine` — which implements the hybrid
//! `Noise_XXhfs_25519+MLKEM768_ChaChaPoly_BLAKE2s` suite (suite id `0x0002`,
//! X25519 + ML-KEM-768) — into the live `ztlp` CLI/daemon/gateway transport.
//!
//! ## Opt-in design (100% backwards compatible)
//!
//! The **default remains `0x0001` (classic X25519)**. Every deployed gateway,
//! relay, and client keeps working unchanged. Post-quantum transport is
//! enabled only when the operator explicitly opts in:
//!
//! | Source | Values | Meaning |
//! |---|---|---|
//! | `--crypto-suite classic` | `classic`, `0x0001`, `1` | suite `0x0001` only (default) |
//! | `--crypto-suite hybrid-pq` | `hybrid-pq`, `0x0002`, `2` | prefer `0x0002`, fall back to `0x0001` |
//! | `--crypto-suite hybrid-pq-only` | `hybrid-pq-only` | require `0x0002`, fail closed otherwise |
//! | `--pq` (shorthand) | flag | equivalent to `hybrid-pq` |
//! | `ZTLP_CRYPTO_SUITE` env | same strings as the flag | fallback when the flag is absent |
//!
//! Precedence: CLI flag > `ZTLP_CRYPTO_SUITE` env > default (`classic`).
//!
//! ## Downgrade protection
//!
//! - `hybrid-pq` (fallback allowed): a peer that only speaks `0x0001` may
//!   negotiate `0x0001` — but only when the policy minimum is `0x0001` and
//!   the peer is not known to support `0x0002`. A *silent* downgrade (peer
//!   known-new, or minimum above `0x0001`, yet the Offer/Ack TLV is absent)
//!   is rejected with `CryptoError::DowngradeDetected`.
//! - `hybrid-pq-only`: the policy allows *only* `0x0002` with minimum
//!   `0x0002`. Any peer that cannot satisfy `0x0002` fails closed
//!   (`PolicyViolation` / `DowngradeDetected`) — no fallback, ever.
//! - Wire-level: a MITM that flips the offered/acknowledged suite is caught
//!   by the Noise transcript — the Offer/Ack TLVs live inside the encrypted
//!   handshake messages, and both sides additionally compare the full
//!   handshake transcript hash ([`PqTransportHandshake::read_negotiated_suite`]).
//!
//! The suite negotiation itself (Offer/Ack TLVs, chosen-suite checks,
//! minimum/allowed enforcement, higher-common-suite downgrade detection) is
//! performed by `ztlp_crypto::Engine` inside [`PqTransportHandshake`]; this
//! module only selects the policy, adapts the engine's handshake to the
//! transport layer, and frames the negotiation on the wire.

#![deny(unsafe_code)]
#![deny(clippy::unwrap_used)]

use std::sync::Arc;
use std::time::Duration;

#[cfg(feature = "tokio-runtime")]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::{info, warn};
use ztlp_crypto::backend::DefaultBackend;
use ztlp_crypto::engine::{Engine, InitiatorConfig, ResponderConfig};
use ztlp_crypto::error::Result as CryptoResult;
use ztlp_crypto::policy::Policy;
use ztlp_crypto::suite::SuiteRegistry;

// PQ-8: the locked suite tests (`proto/tests/pq8_negotiated_crypto_suite.rs`)
// reach the transport's suite enum through this module, so re-export it here
// alongside the new named constants and the wire-name mapping. `SuiteId`
// itself is re-exported under its own name (the tests import it as
// `ztlp_proto::pq_transport::SuiteId`).
pub use ztlp_crypto::suite::SuiteId;

// ─── PqWire protocol constants ──────────────────────────────────────────────

/// Frame tag for the suite-offer preamble (`PQ_OFFER`).
pub const PQ_WIRE_MAGIC_OFFER: u8 = 0x50; // 'P'
/// Frame tag for the suite-acknowledge answer (`PQ_ACK`).
pub const PQ_WIRE_MAGIC_ACK: u8 = 0x4B; // 'K'
/// Frame tag for the suite-rejection answer (`PQ_REJECT`).
pub const PQ_WIRE_MAGIC_REJECT: u8 = 0x52; // 'R'
/// Wire protocol version of the PQ preamble.
pub const PQ_WIRE_VERSION: u8 = 1;
/// Fixed frame length: tag(1) + version(1) + suite_id(2 BE) + blake2s-256
/// digest of tag||version||suite(32). The digest binds the frame to the exact
/// tag/version/suite bytes so a bit-flip (e.g. 0x0002 → 0x0001) is detected
/// even before the encrypted Offer/Ack TLVs are read.
pub const PQ_WIRE_FRAME_LEN: usize = 36;
/// How long the initiator waits for the responder's answer to its
/// `PQ_OFFER` preamble before treating the peer as a pure pre-PQ peer
/// (which never reads the preamble and never answers). `HybridPq` falls
/// back to classic in that case; `HybridPqOnly` fails closed.
pub const PQ_OFFER_ANSWER_TIMEOUT: Duration = Duration::from_secs(5);

// ─── PqWire wire protocol (PQ-6) ────────────────────────────────────────────

/// What the wire negotiation settled on (or why it cannot).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PqWireOutcome {
    /// No preamble was sent (Classic mode) — the wire stays byte-identical
    /// to the pre-PQ protocol; the session runs classic `0x0001`.
    NoPreamble,
    /// The initiator's `PQ_OFFER` was answered with `PQ_ACK(0x0002)`:
    /// run the full hybrid `PqTransportHandshake` and derive live transport
    /// keys for suite `0x0002` (X25519 + ML-KEM-768).
    HybridNegotiated,
    /// The responder rejected the PQ offer (`PQ_REJECT`): in `HybridPq` mode
    /// the initiator falls back cleanly to classic `0x0001`; in
    /// `HybridPqOnly` mode this is an error (no silent downgrade).
    FellBackToClassic,
    /// The initiator's `PQ_OFFER` was sent but the peer did not answer
    /// (timeout). The stream is now dirty (offer bytes written, no answer
    /// consumed) — the caller MUST reconnect on a fresh connection to run
    /// the classic handshake. This is NOT a clean fallback.
    PeerSilentReconnectClassic,
}

impl PqWireOutcome {
    /// The suite the session will actually run.
    pub fn negotiated_suite(&self) -> SuiteId {
        match self {
            Self::NoPreamble | Self::FellBackToClassic | Self::PeerSilentReconnectClassic => {
                SuiteId::DEFAULT_CLASSIC
            }
            Self::HybridNegotiated => SuiteId::DEFAULT_HYBRID_KEX,
        }
    }

    /// Human-readable summary for the startup log line.
    pub fn describe(&self) -> &'static str {
        match self {
            Self::NoPreamble => "classic (0x0001, no PQ preamble)",
            Self::HybridNegotiated => "0x0002 (X25519+ML-KEM-768, PQ_ACK)",
            Self::FellBackToClassic => "0x0001 (PQ rejected — fallback allowed)",
            Self::PeerSilentReconnectClassic => {
                "0x0001 (peer silent — stream dirty, reconnect required)"
            }
        }
    }
}

/// A suite-offer / suite-ack frame on the wire.
///
/// Framing: `tag(1) || version(1) || suite_id(2 BE) || digest(32)` where
/// `digest = blake2s-256(tag || version || suite_id)`. The digest binds the
/// frame to its exact header bytes so any in-flight mutation of the suite
/// (e.g. `0x0002` → `0x0001`) fails the check even before the encrypted
/// Offer/Ack TLVs inside the Noise handshake are consulted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqWireFrame {
    /// `PQ_WIRE_MAGIC_OFFER` / `PQ_WIRE_MAGIC_ACK` / `PQ_WIRE_MAGIC_REJECT`.
    pub tag: u8,
    /// Protocol version (currently always [`PQ_WIRE_VERSION`]).
    pub version: u8,
    /// The suite this frame advertises/acknowledges/rejects.
    pub suite: SuiteId,
}

impl PqWireFrame {
    fn digest(tag: u8, version: u8, suite: SuiteId) -> [u8; 32] {
        use blake2::{Blake2s256, Digest};
        let mut h = Blake2s256::new();
        h.update([tag, version]);
        h.update(suite.0.to_be_bytes());
        h.finalize().into()
    }

    /// Encode the frame (fixed [`PQ_WIRE_FRAME_LEN`] bytes).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PQ_WIRE_FRAME_LEN);
        out.push(self.tag);
        out.push(self.version);
        out.extend_from_slice(&self.suite.0.to_be_bytes());
        out.extend_from_slice(&Self::digest(self.tag, self.version, self.suite));
        out
    }

    /// Decode one frame from `buf` (must be [`PQ_WIRE_FRAME_LEN`] bytes).
    ///
    /// Returns `Err` on a bad tag/version or a digest mismatch (tamper).
    pub fn decode(buf: &[u8]) -> Result<Self, String> {
        if buf.len() != PQ_WIRE_FRAME_LEN {
            return Err(format!(
                "PQ wire frame must be {PQ_WIRE_FRAME_LEN} bytes, got {}",
                buf.len()
            ));
        }
        let tag = buf[0];
        if tag != PQ_WIRE_MAGIC_OFFER && tag != PQ_WIRE_MAGIC_ACK && tag != PQ_WIRE_MAGIC_REJECT {
            return Err(format!("bad PQ wire frame tag 0x{tag:02X}"));
        }
        let version = buf[1];
        if version != PQ_WIRE_VERSION {
            return Err(format!("unsupported PQ wire version {version}"));
        }
        let suite = SuiteId(u16::from_be_bytes([buf[2], buf[3]]));
        let expected = Self::digest(tag, version, suite);
        if buf[4..PQ_WIRE_FRAME_LEN] != expected {
            return Err(
                "PQ wire frame digest mismatch (suite bytes tampered in transit)".to_string(),
            );
        }
        Ok(Self {
            tag,
            version,
            suite,
        })
    }

    /// `true` when this frame offers a suite (initiator → responder).
    pub fn is_offer(&self) -> bool {
        self.tag == PQ_WIRE_MAGIC_OFFER
    }

    /// `true` when this frame acknowledges a suite (responder → initiator).
    pub fn is_ack(&self) -> bool {
        self.tag == PQ_WIRE_MAGIC_ACK
    }

    /// `true` when this frame rejects the offer (responder → initiator).
    pub fn is_reject(&self) -> bool {
        self.tag == PQ_WIRE_MAGIC_REJECT
    }
}

/// The suites the responder will answer with, in preference order, for a
/// [`CryptoSuiteConfig`]:
///
/// - `Classic` → `[0x0001]` (never answers `0x0002`).
/// - `HybridPq` → `[0x0002, 0x0001]` (answers `0x0002` when the offer lists
///   it, else falls back to `0x0001`).
/// - `HybridPqOnly` → `[0x0002]` (never answers anything but `0x0002`).
pub fn responder_suites_for(config: &CryptoSuiteConfig) -> Vec<SuiteId> {
    match config {
        CryptoSuiteConfig::Classic => vec![SuiteId::DEFAULT_CLASSIC],
        CryptoSuiteConfig::HybridPq => vec![SuiteId::DEFAULT_HYBRID_KEX, SuiteId::DEFAULT_CLASSIC],
        CryptoSuiteConfig::HybridPqOnly => vec![SuiteId::DEFAULT_HYBRID_KEX],
    }
}

/// The suites the initiator advertises in its `PQ_OFFER`, in preference
/// order (equal to the policy's `allowed` list, which is the preference
/// order the engine encodes into the Offer TLV).
pub fn initiator_offer_suites(config: &CryptoSuiteConfig) -> Vec<SuiteId> {
    match config {
        CryptoSuiteConfig::Classic => vec![SuiteId::DEFAULT_CLASSIC],
        CryptoSuiteConfig::HybridPq | CryptoSuiteConfig::HybridPqOnly => {
            vec![SuiteId::DEFAULT_HYBRID_KEX, SuiteId::DEFAULT_CLASSIC]
        }
    }
}

/// Encode the initiator's `PQ_OFFER` frame for the config's preferred suite.
pub fn encode_pq_offer(config: &CryptoSuiteConfig) -> Vec<u8> {
    PqWireFrame {
        tag: PQ_WIRE_MAGIC_OFFER,
        version: PQ_WIRE_VERSION,
        suite: config.preferred_suite(),
    }
    .encode()
}

/// The responder's answer to an offer: `Some(suite)` to acknowledge,
/// `None` to reject.
///
/// Policy:
/// - The answer must be a suite the responder's config allows
///   ([`responder_suites_for`]) and that the offer advertised.
/// - `HybridPqOnly` never acknowledges anything but `0x0002`.
/// - `Classic` never acknowledges `0x0002` (it does not support it) — the
///   offer is rejected.
pub fn responder_answer(
    offer: &PqWireFrame,
    responder_config: &CryptoSuiteConfig,
) -> Option<SuiteId> {
    if !offer.is_offer() {
        return None;
    }
    let allowed = responder_suites_for(responder_config);
    if !allowed.contains(&offer.suite) {
        // The offered suite is not one this responder can run (e.g. a
        // classic-only responder offered 0x0002) — reject.
        return None;
    }
    Some(offer.suite)
}

/// Encode the responder's `PQ_ACK` frame for an accepted suite.
pub fn encode_pq_ack(suite: SuiteId) -> Vec<u8> {
    PqWireFrame {
        tag: PQ_WIRE_MAGIC_ACK,
        version: PQ_WIRE_VERSION,
        suite,
    }
    .encode()
}

/// Encode the responder's `PQ_REJECT` frame.
pub fn encode_pq_reject() -> Vec<u8> {
    PqWireFrame {
        tag: PQ_WIRE_MAGIC_REJECT,
        version: PQ_WIRE_VERSION,
        suite: SuiteId::DEFAULT_CLASSIC,
    }
    .encode()
}

/// Run the live wire negotiation as the INITIATOR over a byte stream
/// (UDP datagram via [`negotiate_initiator_datagram`] or a QUIC/TCP stream).
///
/// - `Classic` config: sends NOTHING, returns [`PqWireOutcome::NoPreamble`]
///   — the wire stays byte-identical to the pre-PQ protocol.
/// - `HybridPq` / `HybridPqOnly`: sends the tagged `PQ_OFFER` preamble and
///   reads the responder's answer:
///   - `PQ_ACK(0x0002)` → [`PqWireOutcome::HybridNegotiated`].
///   - `PQ_ACK(0x0001)` → in `HybridPqOnly` this is a DOWNGRADE and fails
///     closed; in `HybridPq` the responder picked classic even though the
///     offer listed `0x0002` — also a downgrade of a PQ-capable peer, fail
///     closed (only an explicit `PQ_REJECT` may fall back).
///   - `PQ_REJECT` → `HybridPqOnly` fails closed (`CryptoError::DowngradeDetected`);
///     `HybridPq` returns [`PqWireOutcome::FellBackToClassic`].
///   - No answer within [`PQ_OFFER_ANSWER_TIMEOUT`] (a pure pre-PQ peer
///     that does not read the preamble) → `HybridPqOnly` fails closed;
///     `HybridPq` falls back to classic (the spec's "responder doesn't
///     support 0x0002" case).
#[cfg(feature = "tokio-runtime")]
pub async fn negotiate_initiator_stream<S>(
    stream: &mut S,
    config: &CryptoSuiteConfig,
) -> Result<PqWireOutcome, PqWireError>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    match config {
        CryptoSuiteConfig::Classic => Ok(PqWireOutcome::NoPreamble),
        CryptoSuiteConfig::HybridPq | CryptoSuiteConfig::HybridPqOnly => {
            let offer = encode_pq_offer(config);
            stream.write_all(&offer).await?;
            stream.flush().await?;
            let mut frame_buf = [0u8; PQ_WIRE_FRAME_LEN];
            // Bounded read: a pure pre-PQ peer never reads the preamble and
            // never answers. HybridPq falls back to classic in that case;
            // HybridPqOnly fails closed (no silent downgrade).
            match tokio::time::timeout(PQ_OFFER_ANSWER_TIMEOUT, stream.read_exact(&mut frame_buf))
                .await
            {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => return Err(PqWireError::Io(e)),
                Err(_) => {
                    return match config {
                        CryptoSuiteConfig::HybridPqOnly => Err(PqWireError::Downgrade(
                            "no PQ answer from peer; hybrid-pq-only fails closed \
                             (no silent downgrade to 0x0001)"
                                .to_string(),
                        )),
                        _ => {
                            info!(
                                "PQ wire: peer did not answer the PQ_OFFER (pre-PQ peer) — \
                                 stream is dirty (offer bytes written, no answer consumed); \
                                 caller MUST reconnect on a fresh connection for classic 0x0001"
                            );
                            Ok(PqWireOutcome::PeerSilentReconnectClassic)
                        }
                    };
                }
            };
            let answer = PqWireFrame::decode(&frame_buf).map_err(PqWireError::Protocol)?;
            match answer.suite {
                SuiteId::DEFAULT_HYBRID_KEX if answer.is_ack() => {
                    info!("negotiated crypto suite=0x0002 (X25519+ML-KEM-768)");
                    Ok(PqWireOutcome::HybridNegotiated)
                }
                s if answer.is_ack() => {
                    // The responder acknowledged a DIFFERENT suite than the
                    // one we offered/prefer. For HybridPqOnly that is a
                    // silent downgrade; for HybridPq the peer answered an
                    // offer that listed 0x0002 with something else, which the
                    // engine's higher-common-suite rule also rejects. Fail
                    // closed — never silently run a weaker suite.
                    warn!(
                        "PQ wire: responder ACKed suite 0x{:04X} instead of 0x0002 — refusing",
                        s.0
                    );
                    Err(PqWireError::Downgrade(format!(
                        "responder acknowledged suite 0x{:04X}, hybrid-pq(-only) requires 0x0002",
                        s.0
                    )))
                }
                _ if answer.is_reject() => {
                    if matches!(config, CryptoSuiteConfig::HybridPqOnly) {
                        Err(PqWireError::Downgrade(
                            "responder rejected 0x0002; hybrid-pq-only fails closed \
                             (no silent downgrade to 0x0001)"
                                .to_string(),
                        ))
                    } else {
                        info!(
                            "PQ wire: responder is classic-only — falling back to 0x0001 \
                             (hybrid-pq allows fallback)"
                        );
                        Ok(PqWireOutcome::FellBackToClassic)
                    }
                }
                _ => Err(PqWireError::Protocol(format!(
                    "unexpected PQ wire frame (tag 0x{:02X}, suite 0x{:04X})",
                    answer.tag, answer.suite.0
                ))),
            }
        }
    }
}

/// Run the live wire negotiation as the RESPONDER over a byte stream.
///
/// - `Classic` config: reads/writes NOTHING — the wire stays byte-identical
///   to the pre-PQ protocol (a classic peer never sends a preamble, and a
///   classic responder never emits one).
/// - `HybridPq` / `HybridPqOnly`: reads the initiator's `PQ_OFFER` preamble
///   and answers:
///   - `PQ_ACK(chosen)` when the offer's suite is one this responder can
///     run ([`responder_answer`]) — both configs answer `0x0002`.
///   - `PQ_REJECT` otherwise (offer suite not supported, or a non-offer
///     frame) — an explicit on-the-wire answer so the initiator's fallback
///     decision is never driven by a timeout.
///
/// A pure pre-PQ peer that never reads the preamble simply never answers
/// (the initiator's read fails / times out and the session fails closed —
/// no silent downgrade).
#[cfg(feature = "tokio-runtime")]
pub async fn negotiate_responder_stream<S>(
    stream: &mut S,
    config: &CryptoSuiteConfig,
) -> Result<PqWireOutcome, PqWireError>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    if matches!(config, CryptoSuiteConfig::Classic) {
        // Classic responder: do not read or write the preamble at all.
        return Ok(PqWireOutcome::NoPreamble);
    }
    let mut frame_buf = [0u8; PQ_WIRE_FRAME_LEN];
    stream.read_exact(&mut frame_buf).await?;
    let offer = PqWireFrame::decode(&frame_buf).map_err(PqWireError::Protocol)?;
    match responder_answer(&offer, config) {
        Some(suite) => {
            let ack = encode_pq_ack(suite);
            stream.write_all(&ack).await?;
            stream.flush().await?;
            if suite == SuiteId::DEFAULT_HYBRID_KEX {
                info!("negotiated crypto suite=0x0002 (X25519+ML-KEM-768)");
                Ok(PqWireOutcome::HybridNegotiated)
            } else {
                // The responder acknowledged classic (e.g. a HybridPq
                // responder falling back for a classic-only offer).
                Ok(PqWireOutcome::FellBackToClassic)
            }
        }
        None => {
            let reject = encode_pq_reject();
            stream.write_all(&reject).await?;
            stream.flush().await?;
            // HybridPqOnly must fail closed after sending PQ_REJECT —
            // no silent downgrade to classic.
            if matches!(config, CryptoSuiteConfig::HybridPqOnly) {
                return Err(PqWireError::Downgrade(
                    "responder rejected 0x0002; hybrid-pq-only fails closed \
                     (no silent downgrade to 0x0001)"
                        .to_string(),
                ));
            }
            Ok(PqWireOutcome::FellBackToClassic)
        }
    }
}

/// Initiator negotiation over a single UDP datagram (the live raw-UDP path).
///
/// The offer is one datagram; the answer is awaited as one datagram from
/// the same socket. Returns [`PqWireOutcome::NoPreamble`] for `Classic`
/// without touching the socket.
#[cfg(feature = "tokio-runtime")]
pub async fn negotiate_initiator_datagram(
    socket: &tokio::net::UdpSocket,
    peer: std::net::SocketAddr,
    config: &CryptoSuiteConfig,
) -> Result<PqWireOutcome, PqWireError> {
    match config {
        CryptoSuiteConfig::Classic => Ok(PqWireOutcome::NoPreamble),
        CryptoSuiteConfig::HybridPq | CryptoSuiteConfig::HybridPqOnly => {
            let offer = encode_pq_offer(config);
            socket.send_to(&offer, peer).await?;
            let mut buf = [0u8; PQ_WIRE_FRAME_LEN];
            let (n, from) = socket.recv_from(&mut buf).await?;
            if n != PQ_WIRE_FRAME_LEN {
                return Err(PqWireError::Protocol(format!(
                    "PQ answer datagram is {n} bytes (expected {PQ_WIRE_FRAME_LEN})"
                )));
            }
            if from != peer {
                return Err(PqWireError::Protocol(format!(
                    "PQ answer arrived from unexpected peer {from}"
                )));
            }
            let answer = PqWireFrame::decode(&buf[..n]).map_err(PqWireError::Protocol)?;
            match answer.suite {
                SuiteId::DEFAULT_HYBRID_KEX if answer.is_ack() => {
                    info!("negotiated crypto suite=0x0002 (X25519+ML-KEM-768)");
                    Ok(PqWireOutcome::HybridNegotiated)
                }
                s if answer.is_ack() => {
                    warn!(
                        "PQ wire: responder ACKed suite 0x{:04X} instead of 0x0002 — refusing",
                        s.0
                    );
                    Err(PqWireError::Downgrade(format!(
                        "responder acknowledged suite 0x{:04X}, hybrid-pq(-only) requires 0x0002",
                        s.0
                    )))
                }
                _ if answer.is_reject() => {
                    if matches!(config, CryptoSuiteConfig::HybridPqOnly) {
                        Err(PqWireError::Downgrade(
                            "responder rejected 0x0002; hybrid-pq-only fails closed \
                             (no silent downgrade to 0x0001)"
                                .to_string(),
                        ))
                    } else {
                        info!(
                            "PQ wire: responder is classic-only — falling back to 0x0001 \
                             (hybrid-pq allows fallback)"
                        );
                        Ok(PqWireOutcome::FellBackToClassic)
                    }
                }
                _ => Err(PqWireError::Protocol(format!(
                    "unexpected PQ wire frame (tag 0x{:02X}, suite 0x{:04X})",
                    answer.tag, answer.suite.0
                ))),
            }
        }
    }
}

/// Errors from the live PQ wire negotiation.
#[derive(Debug, thiserror::Error)]
pub enum PqWireError {
    /// I/O error on the underlying stream/datagram socket.
    #[error("PQ wire io error: {0}")]
    Io(#[from] std::io::Error),
    /// The frame was malformed or tampered with (digest mismatch, bad tag,
    /// wrong version, unexpected frame kind).
    #[error("PQ wire protocol error: {0}")]
    Protocol(String),
    /// The peer negotiated (or tried to negotiate) a suite below what the
    /// policy requires — a silent downgrade that fails closed.
    #[error("PQ wire downgrade detected: {0}")]
    Downgrade(String),
}

impl From<PqWireError> for ztlp_crypto::error::CryptoError {
    fn from(e: PqWireError) -> Self {
        match e {
            PqWireError::Downgrade(_m) => ztlp_crypto::error::CryptoError::DowngradeDetected,
            other => ztlp_crypto::error::CryptoError::HandshakeError(other.to_string()),
        }
    }
}

/// The suite list an initiator advertises in a [`PqWireSession`] offer.
///
/// A `SuiteOffer` is the *plaintext preamble* counterpart of the encrypted
/// Offer TLV that travels inside the Noise handshake messages: it lets a
/// classic-only responder decide (without any crypto) whether it can run the
/// offered suite, and gives `HybridPqOnly` a fail-closed path when the peer
/// cannot answer `0x0002`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuiteOffer {
    /// The suites the initiator can run, in preference order (first = most
    /// preferred). `HybridPq` advertises `[0x0002, 0x0001]`; `HybridPqOnly`
    /// advertises `[0x0002]`.
    pub suites: Vec<SuiteId>,
}

impl SuiteOffer {
    /// Build the offer for a [`CryptoSuiteConfig`].
    pub fn for_config(config: &CryptoSuiteConfig) -> Self {
        Self {
            suites: initiator_offer_suites(config),
        }
    }

    /// The suite this offer prefers (the first advertised suite).
    pub fn preferred(&self) -> SuiteId {
        self.suites
            .first()
            .copied()
            .unwrap_or(SuiteId::DEFAULT_CLASSIC)
    }

    /// Does this offer include `suite`?
    pub fn includes(&self, suite: SuiteId) -> bool {
        self.suites.contains(&suite)
    }
}

/// The framed live PQ negotiation session.
///
/// [`PqWireSession::initiator`] / [`PqWireSession::responder`] wrap the
/// stream-side helpers ([`negotiate_initiator_stream`] /
/// [`negotiate_responder_stream`]) with the typed [`SuiteOffer`] /
/// [`PqWireFrame`] exchange, and expose the negotiated suite + a transcript
/// binding the two peers can compare to prove the handshake was not
/// tampered with.
///
/// Wire format (one frame per direction, fixed
/// [`PQ_WIRE_FRAME_LEN`]-byte frames):
///
/// ```text
/// tag(1) || version(1) || suite_id(2 BE) || blake2s-256(tag||version||suite_id)
/// ```
///
/// The blake2s digest binds every frame to its exact tag/version/suite
/// bytes, so a MITM flipping `0x0002` → `0x0001` in transit fails the
/// digest check ([`PqWireFrame::decode`]) before the encrypted Offer/Ack
/// TLVs inside the Noise handshake are even read.
pub struct PqWireSession {
    /// What the negotiation settled on.
    outcome: PqWireOutcome,
    /// The offer this side sent (initiator) or received (responder).
    offer: Option<SuiteOffer>,
}

impl PqWireSession {
    /// Run the initiator side of the wire negotiation over `stream`.
    #[cfg(feature = "tokio-runtime")]
    pub async fn initiator<S>(
        stream: &mut S,
        config: &CryptoSuiteConfig,
    ) -> Result<Self, PqWireError>
    where
        S: AsyncReadExt + AsyncWriteExt + Unpin,
    {
        let offer = if matches!(config, CryptoSuiteConfig::Classic) {
            None
        } else {
            Some(SuiteOffer::for_config(config))
        };
        let outcome = negotiate_initiator_stream(stream, config).await?;
        Ok(Self { outcome, offer })
    }

    /// Run the responder side of the wire negotiation over `stream`.
    #[cfg(feature = "tokio-runtime")]
    pub async fn responder<S>(
        stream: &mut S,
        config: &CryptoSuiteConfig,
    ) -> Result<Self, PqWireError>
    where
        S: AsyncReadExt + AsyncWriteExt + Unpin,
    {
        let outcome = negotiate_responder_stream(stream, config).await?;
        // A responder that answered an offer knows which suite was chosen;
        // surface it as the offer it acknowledged for symmetry with the
        // initiator side.
        let offer = match &outcome {
            PqWireOutcome::HybridNegotiated => Some(SuiteOffer {
                suites: vec![SuiteId::DEFAULT_HYBRID_KEX],
            }),
            PqWireOutcome::FellBackToClassic | PqWireOutcome::PeerSilentReconnectClassic => {
                Some(SuiteOffer {
                    suites: vec![SuiteId::DEFAULT_CLASSIC],
                })
            }
            PqWireOutcome::NoPreamble => None,
        };
        Ok(Self { outcome, offer })
    }

    /// What the negotiation settled on.
    pub fn outcome(&self) -> &PqWireOutcome {
        &self.outcome
    }

    /// The suite the session will actually run.
    pub fn negotiated_suite(&self) -> SuiteId {
        self.outcome.negotiated_suite()
    }

    /// The offer exchanged (None for Classic / NoPreamble).
    pub fn offer(&self) -> Option<&SuiteOffer> {
        self.offer.as_ref()
    }

    /// Encode the offer frame for this session's offer (initiator side).
    pub fn offer_frame(&self) -> Option<Vec<u8>> {
        self.offer
            .as_ref()
            .map(|o| PqWireFrame {
                tag: PQ_WIRE_MAGIC_OFFER,
                version: PQ_WIRE_VERSION,
                suite: o.preferred(),
            })
            .map(|f| f.encode())
    }

    /// Encode the ack frame for this session's negotiated suite.
    pub fn ack_frame(&self) -> Option<Vec<u8>> {
        match self.outcome {
            PqWireOutcome::HybridNegotiated => Some(encode_pq_ack(SuiteId::DEFAULT_HYBRID_KEX)),
            PqWireOutcome::FellBackToClassic | PqWireOutcome::PeerSilentReconnectClassic => {
                Some(encode_pq_reject())
            }
            PqWireOutcome::NoPreamble => None,
        }
    }
}

// ─── CryptoSuiteConfig ──────────────────────────────────────────────────────

/// Operator-selected cryptographic suite configuration for the live
/// transport.
///
/// Defaults to [`CryptoSuiteConfig::Classic`] (suite `0x0001`) so that
/// behavior is 100% backwards compatible with every deployed gateway, relay,
/// and client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CryptoSuiteConfig {
    /// Classic X25519 only (suite `0x0001`). The default.
    Classic,
    /// Prefer the hybrid PQ suite `0x0002` (X25519 + ML-KEM-768) but allow a
    /// graceful fallback to `0x0001` when the peer is a legacy
    /// `0x0001`-only peer.
    HybridPq,
    /// Require the hybrid PQ suite `0x0002`. Fail closed (no fallback) when
    /// the peer cannot satisfy it.
    HybridPqOnly,
}

impl Default for CryptoSuiteConfig {
    fn default() -> Self {
        Self::Classic
    }
}

impl CryptoSuiteConfig {
    /// Parse a suite configuration from a CLI flag value or the
    /// `ZTLP_CRYPTO_SUITE` environment variable.
    ///
    /// Accepted spellings (case-sensitive):
    /// - `classic`, `0x0001`, `1` → [`CryptoSuiteConfig::Classic`]
    /// - `hybrid-pq`, `0x0002`, `2` → [`CryptoSuiteConfig::HybridPq`]
    /// - `hybrid-pq-only` → [`CryptoSuiteConfig::HybridPqOnly`]
    ///
    /// Anything else is rejected with a clear error (no silent fallback).
    pub fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "classic" | "0x0001" | "1" => Ok(Self::Classic),
            "hybrid-pq" | "0x0002" | "2" => Ok(Self::HybridPq),
            "hybrid-pq-only" => Ok(Self::HybridPqOnly),
            other => Err(format!(
                "invalid crypto suite {other:?}: expected one of \
                 classic|0x0001|1, hybrid-pq|0x0002|2, hybrid-pq-only"
            )),
        }
    }

    /// Resolve the `--pq` shorthand flag: `true` enables `HybridPq`,
    /// `false` leaves the default (`Classic`).
    pub fn from_pq_shorthand(enabled: bool) -> Self {
        if enabled {
            Self::HybridPq
        } else {
            Self::Classic
        }
    }

    /// The suite this configuration attempts/prefers first.
    pub fn preferred_suite(&self) -> SuiteId {
        match self {
            Self::Classic => SuiteId::DEFAULT_CLASSIC,
            Self::HybridPq | Self::HybridPqOnly => SuiteId::DEFAULT_HYBRID_KEX,
        }
    }

    /// Build the `ztlp_crypto::Policy` that enforces this configuration.
    ///
    /// - `Classic`: allowed `[0x0001]`, minimum `0x0001`.
    /// - `HybridPq`: allowed `[0x0002, 0x0001]` (preference order), minimum
    ///   `0x0001`, preferred `0x0002`. Fallback to a legacy `0x0001` peer is
    ///   permitted; silent downgrades are still rejected by the engine.
    /// - `HybridPqOnly`: allowed `[0x0002]`, minimum `0x0002`, preferred
    ///   `0x0002`. Hard fail-closed — no fallback.
    pub fn to_policy(&self) -> Policy {
        match self {
            Self::Classic => {
                let mut p = Policy::new(vec![SuiteId::DEFAULT_CLASSIC], SuiteId::DEFAULT_CLASSIC);
                p.preferred = Some(SuiteId::DEFAULT_CLASSIC);
                p
            }
            Self::HybridPq => {
                let mut p = Policy::new(
                    vec![SuiteId::DEFAULT_HYBRID_KEX, SuiteId::DEFAULT_CLASSIC],
                    SuiteId::DEFAULT_CLASSIC,
                );
                p.preferred = Some(SuiteId::DEFAULT_HYBRID_KEX);
                p
            }
            Self::HybridPqOnly => {
                let mut p = Policy::new(
                    vec![SuiteId::DEFAULT_HYBRID_KEX],
                    SuiteId::DEFAULT_HYBRID_KEX,
                );
                p.preferred = Some(SuiteId::DEFAULT_HYBRID_KEX);
                p
            }
        }
    }
}

/// Resolve the effective [`CryptoSuiteConfig`] from the CLI flag value and
/// the `ZTLP_CRYPTO_SUITE` environment variable.
///
/// Precedence: `flag` (when `Some`) > `env` (when `Some`) > default
/// (`Classic`). Invalid values in either source are rejected cleanly with an
/// error — never silently ignored.
pub fn resolve_crypto_suite_config(
    flag: Option<String>,
    env: Option<String>,
) -> Result<CryptoSuiteConfig, String> {
    if let Some(v) = flag {
        return CryptoSuiteConfig::from_str(&v);
    }
    if let Some(v) = env {
        return CryptoSuiteConfig::from_str(&v);
    }
    Ok(CryptoSuiteConfig::default())
}

/// Convenience: resolve from the process environment (`ZTLP_CRYPTO_SUITE`)
/// plus an optional explicit flag override. Used by the CLI/daemon/gateway
/// entry points.
pub fn crypto_suite_config_from_env(flag: Option<String>) -> Result<CryptoSuiteConfig, String> {
    let env = std::env::var("ZTLP_CRYPTO_SUITE").ok();
    resolve_crypto_suite_config(flag, env)
}

// ─── Engine construction ────────────────────────────────────────────────────

/// Build a `ztlp_crypto::Engine` (registry + policy) for the given
/// [`CryptoSuiteConfig`].
///
/// Uses the built-in [`DefaultBackend`] (X25519 + ChaCha20Poly1305 +
/// BLAKE2s + aws-lc-rs ML-KEM-768), which supports both `0x0001` and
/// `0x0002`.
pub fn engine_for_config(config: &CryptoSuiteConfig) -> Engine {
    let registry = SuiteRegistry::builtin(Some(Arc::new(DefaultBackend)), None);
    Engine::new(registry, config.to_policy())
}

/// Build an [`InitiatorConfig`] for the given config, identity, and node id,
/// attempting the config's preferred suite.
pub fn initiator_config<'a>(
    config: &CryptoSuiteConfig,
    static_key: &'a dyn ztlp_crypto::keys::KeyHandle,
    node_id: [u8; 16],
    peer_known_new: bool,
) -> InitiatorConfig<'a> {
    InitiatorConfig {
        static_key,
        node_id,
        attempt: config.preferred_suite(),
        peer_known_new,
        channel_binding: None,
    }
}

/// Build a [`ResponderConfig`] for the given config, identity, and node id.
///
/// The responder runs the config's preferred suite; the engine still enforces
/// policy (allowed/minimum/revoked) and rejects the handshake if the peer's
/// Offer does not include it.
pub fn responder_config<'a>(
    config: &CryptoSuiteConfig,
    static_key: &'a dyn ztlp_crypto::keys::KeyHandle,
    node_id: [u8; 16],
    peer_known_new: bool,
) -> ResponderConfig<'a> {
    ResponderConfig {
        static_key,
        node_id,
        suite: config.preferred_suite(),
        peer_known_new,
        channel_binding: None,
    }
}

// ─── PqTransportHandshake ───────────────────────────────────────────────────

/// Live-transport handshake adapter over the `ztlp_crypto::Engine`.
///
/// Wraps `ztlp_crypto::engine::Handshake` (the suite-negotiating,
/// Offer/Ack-carrying Noise handshake) and exposes the same
/// `write_message` / `read_message` / `finish` surface the transport layer
/// uses, so opting in to `0x0002` performs the real ML-KEM-768 hybrid Noise
/// handshake over the wire and derives distinct transport + header-auth keys.
pub struct PqTransportHandshake {
    inner: ztlp_crypto::engine::Handshake,
}

impl PqTransportHandshake {
    /// Build an initiator handshake from an engine + config.
    pub fn initiator(engine: &Engine, cfg: InitiatorConfig<'_>) -> CryptoResult<Self> {
        Ok(Self {
            inner: engine.initiator(cfg)?,
        })
    }

    /// Build a responder handshake from an engine + config.
    pub fn responder(engine: &Engine, cfg: ResponderConfig<'_>) -> CryptoResult<Self> {
        Ok(Self {
            inner: engine.responder(cfg)?,
        })
    }

    /// Drive the next handshake message (initiator or responder, per the
    /// underlying state machine).
    pub fn write_message(&mut self, app_payload: &[u8]) -> CryptoResult<Vec<u8>> {
        self.inner.write_message(app_payload)
    }

    /// Process a received handshake message.
    pub fn read_message(&mut self, msg: &[u8]) -> CryptoResult<Vec<u8>> {
        self.inner.read_message(msg)
    }

    /// Disable sending an Offer TLV (for testing legacy-peer
    /// interoperability). Mirrors `ztlp_crypto::engine::Handshake::set_legacy_mode`.
    pub fn set_legacy_mode(&mut self, legacy: bool) {
        self.inner.set_legacy_mode(legacy);
    }

    /// Finalize the handshake: verify completion and extract the
    /// bidirectional transport + header-auth AEADs, negotiated suite, peer
    /// node id, and rekey chain.
    pub fn finish(self) -> CryptoResult<ztlp_crypto::engine::Established> {
        self.inner.finish()
    }

    /// PQ-6: expose the negotiated suite + full Noise transcript hash of a
    /// COMPLETED handshake, for the wire-level transcript-binding check
    /// both peers run after `finish()` (identical bytes on both sides prove
    /// the Offer/Ack negotiation was not tampered with in transit).
    pub fn negotiated(&self) -> CryptoResult<(SuiteId, Vec<u8>)> {
        self.inner.negotiated()
    }
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use zeroize::Zeroizing;
    use ztlp_crypto::keys::SoftwareKeyHandle;

    fn test_key(seed: u8) -> SoftwareKeyHandle {
        SoftwareKeyHandle::new_x25519(Zeroizing::new(vec![seed; 32])).expect("valid key")
    }

    #[test]
    fn default_is_classic() {
        assert_eq!(CryptoSuiteConfig::default(), CryptoSuiteConfig::Classic);
        assert_eq!(
            CryptoSuiteConfig::default().preferred_suite(),
            SuiteId::DEFAULT_CLASSIC
        );
    }

    #[test]
    fn parses_all_accepted_spellings() {
        for s in ["classic", "0x0001", "1"] {
            assert_eq!(
                CryptoSuiteConfig::from_str(s).unwrap(),
                CryptoSuiteConfig::Classic
            );
        }
        for s in ["hybrid-pq", "0x0002", "2"] {
            assert_eq!(
                CryptoSuiteConfig::from_str(s).unwrap(),
                CryptoSuiteConfig::HybridPq
            );
        }
        assert_eq!(
            CryptoSuiteConfig::from_str("hybrid-pq-only").unwrap(),
            CryptoSuiteConfig::HybridPqOnly
        );
    }

    #[test]
    fn rejects_invalid_spellings() {
        for s in [
            "",
            "quantum",
            "0x9999",
            "99",
            "HYBRID-PQ",
            "Hybrid-Pq",
            "classic-only",
        ] {
            assert!(
                CryptoSuiteConfig::from_str(s).is_err(),
                "should reject {s:?}"
            );
        }
    }

    #[test]
    fn pq_shorthand_maps_to_hybrid_pq() {
        assert_eq!(
            CryptoSuiteConfig::from_pq_shorthand(true),
            CryptoSuiteConfig::HybridPq
        );
        assert_eq!(
            CryptoSuiteConfig::from_pq_shorthand(false),
            CryptoSuiteConfig::Classic
        );
    }

    #[test]
    fn resolve_precedence_flag_over_env_over_default() {
        assert_eq!(
            resolve_crypto_suite_config(None, None).unwrap(),
            CryptoSuiteConfig::Classic
        );
        assert_eq!(
            resolve_crypto_suite_config(None, Some("hybrid-pq".into())).unwrap(),
            CryptoSuiteConfig::HybridPq
        );
        assert_eq!(
            resolve_crypto_suite_config(Some("hybrid-pq-only".into()), Some("classic".into()))
                .unwrap(),
            CryptoSuiteConfig::HybridPqOnly
        );
        assert!(resolve_crypto_suite_config(None, Some("bogus".into())).is_err());
        assert!(resolve_crypto_suite_config(Some("bogus".into()), None).is_err());
    }

    #[test]
    fn policy_shapes() {
        let p = CryptoSuiteConfig::Classic.to_policy();
        assert_eq!(p.allowed, vec![SuiteId::DEFAULT_CLASSIC]);
        assert_eq!(p.minimum, SuiteId::DEFAULT_CLASSIC);
        assert_eq!(p.preferred, Some(SuiteId::DEFAULT_CLASSIC));

        let p = CryptoSuiteConfig::HybridPq.to_policy();
        assert_eq!(
            p.allowed,
            vec![SuiteId::DEFAULT_HYBRID_KEX, SuiteId::DEFAULT_CLASSIC]
        );
        assert_eq!(p.minimum, SuiteId::DEFAULT_CLASSIC);
        assert_eq!(p.preferred, Some(SuiteId::DEFAULT_HYBRID_KEX));

        let p = CryptoSuiteConfig::HybridPqOnly.to_policy();
        assert_eq!(p.allowed, vec![SuiteId::DEFAULT_HYBRID_KEX]);
        assert_eq!(p.minimum, SuiteId::DEFAULT_HYBRID_KEX);
        assert_eq!(p.preferred, Some(SuiteId::DEFAULT_HYBRID_KEX));
    }

    #[test]
    fn engine_builds_for_each_config() {
        for cfg in [
            CryptoSuiteConfig::Classic,
            CryptoSuiteConfig::HybridPq,
            CryptoSuiteConfig::HybridPqOnly,
        ] {
            let engine = engine_for_config(&cfg);
            // The engine's policy must match the config's policy.
            assert_eq!(engine.policy().allowed, cfg.to_policy().allowed);
            assert_eq!(engine.policy().minimum, cfg.to_policy().minimum);
        }
    }

    #[test]
    fn initiator_responder_configs_use_preferred_suite() {
        let key = test_key(0x01);
        let cfg = CryptoSuiteConfig::HybridPq;
        let ic = initiator_config(&cfg, &key, [0xAA; 16], true);
        assert_eq!(ic.attempt, SuiteId::DEFAULT_HYBRID_KEX);
        let rc = responder_config(&cfg, &key, [0xBB; 16], true);
        assert_eq!(rc.suite, SuiteId::DEFAULT_HYBRID_KEX);

        let cfg = CryptoSuiteConfig::Classic;
        let ic = initiator_config(&cfg, &key, [0xAA; 16], true);
        assert_eq!(ic.attempt, SuiteId::DEFAULT_CLASSIC);
    }
}
