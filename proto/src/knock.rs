//! Signed knock admission control for direct QUIC sockets (GH-143).
//!
//! # Problem
//!
//! ZTLP gateways accept QUIC on a public UDP port. Without a pre-QUIC
//! admission layer, every datagram — including spoofed and unauthenticated
//! ones — reaches Quinn's packet processor, burning CPU on TLS-protected
//! Initial decryption and opening the door to state-exhaustion DoS.
//!
//! # Solution: signed knock
//!
//! Before any QUIC handshake, a peer sends a small **signed knock**
//! datagram proving possession of its Ed25519 identity node key:
//!
//! ```text
//! magic(2) | type(1) | version(1) | node_id(16) | gateway_id(16)
//!          | timestamp_unix_secs(8 BE) | nonce(8) | ed25519_sig(64)
//! ```
//!
//! The signature covers
//! `KNOCK_DOMAIN || version || node_id || gateway_id || timestamp || nonce`
//! — the domain separator and version pin the signature to this exact
//! protocol so a knock can never be reinterpreted as (or reused for) any
//! other ZTLP signature context.
//!
//! A [`KnockGate`] verifies the knock, records the source address as
//! *admitted* for a bounded TTL, and every later datagram from that
//! address is forwarded straight to QUIC without re-verification. Both
//! the admitted-peer table and the replay-nonce cache are hard-bounded so
//! an unauthenticated flood cannot grow gateway memory without limit.
//! Invalid, expired, wrong-gateway, replayed, forged, or unknown-node
//! knocks are **dropped silently with zero reply** — a knock oracle that
//! answers bad requests is itself a DoS amplifier.
//!
//! [`KnockFilterSocket`] is a [`quinn::AsyncUdpSocket`] wrapper that applies
//! the gate to every inbound datagram before Quinn sees it (same wrapper
//! pattern as [`crate::punch_socket::PunchSocket`]). Knock datagrams are
//! consumed by the gate and **never forwarded to QUIC**.

#![deny(unsafe_code)]

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::io::IoSliceMut;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Signer, Verifier, VerifyingKey};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Runtime, UdpPoller};

// ── Wire constants ────────────────────────────────────────────────────

/// ZTLP protocol magic `0x5A37`, first two bytes of every knock frame.
pub const KNOCK_MAGIC: [u8; 2] = [0x5A, 0x37];

/// Knock frame type discriminant (third byte).
pub const KNOCK_TYPE: u8 = 0x0A;

/// Knock protocol version (fourth byte). Bump only with a new `KNOCK_DOMAIN`.
pub const KNOCK_VERSION: u8 = 1;

/// Exact wire size of a knock frame:
/// magic(2) + type(1) + version(1) + node_id(16) + gateway_id(16)
/// + timestamp(8) + nonce(8) + signature(64) = 116 bytes.
pub const KNOCK_FRAME_LEN: usize = 2 + 1 + 1 + 16 + 16 + 8 + 8 + 64;

/// Signature domain separator. Prepended to the signed payload so knock
/// signatures can never be confused with (or replayed into) any other
/// ZTLP signature context.
pub const KNOCK_DOMAIN: &[u8] = b"ztlp-knock-v1";

/// Default max clock skew (seconds) accepted on a knock timestamp, in both
/// directions. A knock stamped more than this far from the gateway's clock
/// is dropped.
pub const DEFAULT_REPLAY_WINDOW_SECS: u64 = 30;

/// Default admission TTL (seconds). After this long without a new knock the
/// source address must knock again before its traffic is forwarded.
pub const DEFAULT_ADMISSION_TTL_SECS: u64 = 60;

/// Hard cap on simultaneously admitted source addresses. When full (and
/// expired-entry eviction does not help) new admissions are refused rather
/// than growing memory without bound.
pub const DEFAULT_MAX_ADMITTED_PEERS: usize = 4096;

/// Hard cap on replay-nonce cache entries. When full, entries older than
/// the replay window are evicted first; if still full, new nonces are
/// refused (knock dropped) rather than growing memory without bound.
pub const DEFAULT_MAX_REPLAY_ENTRIES: usize = 8192;

// ── Frame layout offsets ──────────────────────────────────────────────

const OFF_MAGIC: usize = 0;
const OFF_TYPE: usize = 2;
const OFF_VERSION: usize = 3;
const OFF_NODE_ID: usize = 4;
const OFF_GATEWAY_ID: usize = OFF_NODE_ID + 16;
const OFF_TIMESTAMP: usize = OFF_GATEWAY_ID + 16;
const OFF_NONCE: usize = OFF_TIMESTAMP + 8;
const OFF_SIGNATURE: usize = OFF_NONCE + 8;

// ── KnockFrame ────────────────────────────────────────────────────────

/// A parsed (or signable) signed-knock frame.
///
/// Wire layout is fixed and big-endian for multi-byte integers:
///
/// ```text
/// offset  size  field
/// 0       2     magic (0x5A 0x37)
/// 2       1     type  (0x0A)
/// 3       1     version (1)
/// 4       16    node_id
/// 20      16    gateway_id
/// 36      8     timestamp (unix secs, BE)
/// 44      8     nonce
/// 52      64    ed25519 signature
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnockFrame {
    /// 128-bit identity of the knocking node.
    pub node_id: [u8; 16],
    /// 128-bit identity of the gateway this knock is addressed to.
    pub gateway_id: [u8; 16],
    /// Unix timestamp (seconds) at signing time; must be within
    /// `±replay_window_secs` of the verifier's clock.
    pub timestamp: u64,
    /// Random per-knock nonce; identical `(node_id, nonce, timestamp)`
    /// triples are rejected as replays.
    pub nonce: [u8; 8],
    /// Ed25519 signature over the signed payload (see [`KnockFrame::sign`]).
    pub signature: [u8; 64],
}

impl KnockFrame {
    /// Build the canonical signed payload for a knock:
    /// `KNOCK_DOMAIN || version || node_id || gateway_id || timestamp(BE) || nonce`.
    ///
    /// The caller-supplied timestamp/nonce must match what is later passed
    /// to [`KnockFrame::sign`] — the signature binds them together.
    fn signed_payload(
        version: u8,
        node_id: &[u8; 16],
        gateway_id: &[u8; 16],
        timestamp: u64,
        nonce: &[u8; 8],
    ) -> [u8; KNOCK_DOMAIN.len() + 1 + 16 + 16 + 8 + 8] {
        let mut payload = [0u8; KNOCK_DOMAIN.len() + 1 + 16 + 16 + 8 + 8];
        let mut i = 0;
        payload[i..i + KNOCK_DOMAIN.len()].copy_from_slice(KNOCK_DOMAIN);
        i += KNOCK_DOMAIN.len();
        payload[i] = version;
        i += 1;
        payload[i..i + 16].copy_from_slice(node_id);
        i += 16;
        payload[i..i + 16].copy_from_slice(gateway_id);
        i += 16;
        payload[i..i + 8].copy_from_slice(&timestamp.to_be_bytes());
        i += 8;
        payload[i..i + 8].copy_from_slice(nonce);
        payload
    }

    /// Create a properly signed knock frame.
    pub fn sign(
        node_id: [u8; 16],
        gateway_id: [u8; 16],
        timestamp: u64,
        nonce: [u8; 8],
        signing_key: &ed25519_dalek::SigningKey,
    ) -> Self {
        let payload = Self::signed_payload(KNOCK_VERSION, &node_id, &gateway_id, timestamp, &nonce);
        let signature = signing_key.sign(&payload);
        Self {
            node_id,
            gateway_id,
            timestamp,
            nonce,
            signature: signature.to_bytes(),
        }
    }

    /// Serialize to the exact 116-byte wire form.
    pub fn encode(&self) -> [u8; KNOCK_FRAME_LEN] {
        let mut buf = [0u8; KNOCK_FRAME_LEN];
        buf[OFF_MAGIC..OFF_MAGIC + 2].copy_from_slice(&KNOCK_MAGIC);
        buf[OFF_TYPE] = KNOCK_TYPE;
        buf[OFF_VERSION] = KNOCK_VERSION;
        buf[OFF_NODE_ID..OFF_NODE_ID + 16].copy_from_slice(&self.node_id);
        buf[OFF_GATEWAY_ID..OFF_GATEWAY_ID + 16].copy_from_slice(&self.gateway_id);
        buf[OFF_TIMESTAMP..OFF_TIMESTAMP + 8].copy_from_slice(&self.timestamp.to_be_bytes());
        buf[OFF_NONCE..OFF_NONCE + 8].copy_from_slice(&self.nonce);
        buf[OFF_SIGNATURE..OFF_SIGNATURE + 64].copy_from_slice(&self.signature);
        buf
    }

    /// Parse a knock frame. Returns `None` unless `buf` is exactly
    /// [`KNOCK_FRAME_LEN`] bytes with the correct magic, type, and version.
    /// Signature validity is *not* checked here — that requires a key
    /// lookup and lives in [`KnockGate::process_datagram`].
    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() != KNOCK_FRAME_LEN {
            return None;
        }
        if buf[OFF_MAGIC..OFF_MAGIC + 2] != KNOCK_MAGIC {
            return None;
        }
        if buf[OFF_TYPE] != KNOCK_TYPE {
            return None;
        }
        if buf[OFF_VERSION] != KNOCK_VERSION {
            return None;
        }

        let mut node_id = [0u8; 16];
        node_id.copy_from_slice(&buf[OFF_NODE_ID..OFF_NODE_ID + 16]);
        let mut gateway_id = [0u8; 16];
        gateway_id.copy_from_slice(&buf[OFF_GATEWAY_ID..OFF_GATEWAY_ID + 16]);
        let mut ts_bytes = [0u8; 8];
        ts_bytes.copy_from_slice(&buf[OFF_TIMESTAMP..OFF_TIMESTAMP + 8]);
        let mut nonce = [0u8; 8];
        nonce.copy_from_slice(&buf[OFF_NONCE..OFF_NONCE + 8]);
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&buf[OFF_SIGNATURE..OFF_SIGNATURE + 64]);

        Some(Self {
            node_id,
            gateway_id,
            timestamp: u64::from_be_bytes(ts_bytes),
            nonce,
            signature,
        })
    }

    /// Fast O(1) check: is this datagram shaped like a knock?
    ///
    /// Checks length + magic + type only (not version — an unknown version
    /// must still be recognized as *a knock* so the gate can drop it
    /// silently rather than forwarding foreign bytes to QUIC).
    pub fn is_knock_datagram(buf: &[u8]) -> bool {
        buf.len() == KNOCK_FRAME_LEN
            && buf[OFF_MAGIC] == KNOCK_MAGIC[0]
            && buf[OFF_MAGIC + 1] == KNOCK_MAGIC[1]
            && buf[OFF_TYPE] == KNOCK_TYPE
    }
}

// ── Key lookup ────────────────────────────────────────────────────────

/// Resolves a 128-bit `node_id` to the 32-byte Ed25519 *verifying* key the
/// gateway will accept for that node's knocks.
///
/// Implementations back this with whatever the deployment uses (static
/// config, NS-fetched roster, …). Returning `None` means "unknown node"
/// and the knock is dropped.
pub trait KnockKeyLookup: Send + Sync + std::fmt::Debug {
    /// Return the 32-byte Ed25519 verifying key for `node_id`, or `None`
    /// if the node is unknown to this gateway.
    fn verifying_key_for(&self, node_id: &[u8; 16]) -> Option<[u8; 32]>;
}

/// Simple in-memory [`KnockKeyLookup`] for tests and small static
/// deployments.
#[derive(Debug, Clone, Default)]
pub struct StaticKnockKeyMap {
    keys: HashMap<[u8; 16], [u8; 32]>,
}

impl StaticKnockKeyMap {
    /// Empty map.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register (or replace) the verifying key for a node.
    pub fn insert(&mut self, node_id: [u8; 16], verifying_key: [u8; 32]) {
        self.keys.insert(node_id, verifying_key);
    }

    /// Number of registered nodes.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether no nodes are registered.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

impl KnockKeyLookup for StaticKnockKeyMap {
    fn verifying_key_for(&self, node_id: &[u8; 16]) -> Option<[u8; 32]> {
        self.keys.get(node_id).copied()
    }
}

// ── Decisions ─────────────────────────────────────────────────────────

/// Why a datagram was dropped. All reasons are drop-silently: the gateway
/// never replies, so attackers learn nothing about *why* they failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DropReason {
    /// Source is not admitted and the datagram was not a valid knock.
    NotAdmitted,
    /// Knock addressed to a different gateway_id.
    WrongGateway,
    /// Knock timestamp outside `±replay_window_secs` of the local clock.
    TimestampOutOfWindow,
    /// Identical `(node_id, nonce, timestamp)` knock seen before.
    Replay,
    /// Ed25519 signature does not verify under the node's registered key.
    InvalidSignature,
    /// node_id has no registered verifying key.
    UnknownNode,
    /// Admission table full (after expiry eviction) — refuse rather than
    /// grow memory unboundedly.
    CapacityExceeded,
    /// Replay cache full (after window eviction) — refuse the knock rather
    /// than grow memory unboundedly.
    ReplayCapacityExceeded,
}

/// Outcome of passing one datagram through the [`KnockGate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KnockDecision {
    /// A valid knock was verified and consumed; `src` is now admitted for
    /// the admission TTL. The knock datagram itself must NOT be forwarded
    /// to QUIC.
    AdmitKnock { node_id: [u8; 16] },
    /// `src` is currently admitted — forward the datagram to QUIC.
    AllowTraffic,
    /// Drop silently. Never reply.
    Drop(DropReason),
}

// ── KnockGate ─────────────────────────────────────────────────────────

/// Admitted-peer bookkeeping: when `src` was admitted and by which node.
#[derive(Debug, Clone)]
struct AdmittedPeer {
    admitted_at: Instant,
    node_id: [u8; 16],
}

struct GateState {
    admitted: HashMap<SocketAddr, AdmittedPeer>,
    /// Accepted knock triples `(node_id, nonce, timestamp) -> ()`. Bounded
    /// by `max_replay_entries`; entries whose timestamp leaves the replay
    /// window are evicted first.
    ///
    /// **FIX (CodeRabbit PR #173)**: Changed key from `(node_id, nonce)` to
    /// `(node_id, nonce, timestamp)` so that the same `(node_id, nonce)` pair
    /// at different timestamps (e.g., t=1000 and t=1001) are tracked
    /// independently. The old key caused a replay of `(node, nonce, 1000)` to
    /// be accepted after `(node, nonce, 1001)` was seen, because the second
    /// overwrote the first in the map. Now each triple is a distinct key.
    seen_nonces: HashMap<([u8; 16], [u8; 8], u64), ()>,
}

impl std::fmt::Debug for GateState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GateState")
            .field("admitted_count", &self.admitted.len())
            .field("seen_nonces_count", &self.seen_nonces.len())
            .finish()
    }
}

/// Bounded, replay-protected, Ed25519-verified admission gate.
///
/// All mutable state lives behind one [`Mutex`]; the whole decision path
/// is a single lock acquisition, so concurrent `poll_recv` threads cannot
/// interleave a check-then-act race (e.g. two identical knocks both
/// passing the replay check).
#[derive(Debug)]
pub struct KnockGate {
    /// This gateway's 128-bit identity; knocks for any other id are dropped.
    gateway_id: [u8; 16],
    key_lookup: Arc<dyn KnockKeyLookup>,
    replay_window_secs: u64,
    admission_ttl: Duration,
    max_admitted: usize,
    max_replay_entries: usize,
    state: Mutex<GateState>,
}

impl KnockGate {
    /// Build a gate. All bounds are explicit so deployments can tune them;
    /// production callers should pass the `DEFAULT_*` constants.
    pub fn new(
        gateway_id: [u8; 16],
        key_lookup: Arc<dyn KnockKeyLookup>,
        replay_window_secs: u64,
        admission_ttl_secs: u64,
        max_admitted: usize,
        max_replay_entries: usize,
    ) -> Self {
        Self {
            gateway_id,
            key_lookup,
            replay_window_secs,
            admission_ttl: Duration::from_secs(admission_ttl_secs),
            max_admitted: max_admitted.max(1),
            max_replay_entries: max_replay_entries.max(1),
            state: Mutex::new(GateState {
                admitted: HashMap::new(),
                seen_nonces: HashMap::new(),
            }),
        }
    }

    /// Current wall-clock unix seconds (the timestamp clock used for
    /// replay-window checks).
    pub fn now_unix_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    /// Decide what to do with one inbound datagram from `src`.
    ///
    /// - A valid, in-window, non-replayed, correctly-signed knock for this
    ///   gateway admits `src` for `admission_ttl` and returns
    ///   [`KnockDecision::AdmitKnock`] — the caller consumes the datagram.
    /// - A datagram from an admitted (unexpired) source returns
    ///   [`KnockDecision::AllowTraffic`] — forward to QUIC.
    /// - Everything else returns [`KnockDecision::Drop`] — drop silently.
    ///
    /// `now_unix_secs` / `now_instant` are injected so tests can drive
    /// clock skew and TTL expiry deterministically.
    pub fn process_datagram(
        &self,
        src: SocketAddr,
        buf: &[u8],
        now_unix_secs: u64,
        now_instant: Instant,
    ) -> KnockDecision {
        // Fast path: not a knock-shaped datagram → pure admission lookup.
        // Zero crypto, zero allocation.
        if !KnockFrame::is_knock_datagram(buf) {
            return self.check_admitted(src, now_instant);
        }

        let frame = match KnockFrame::decode(buf) {
            Some(f) => f,
            // is_knock_datagram already checked magic/type/length, so this
            // only fails on an unknown version — still "not our knock":
            // drop silently.
            None => return KnockDecision::Drop(DropReason::TimestampOutOfWindow),
        };

        // Addressed to a different gateway? Drop.
        if frame.gateway_id != self.gateway_id {
            return KnockDecision::Drop(DropReason::WrongGateway);
        }

        // Timestamp window (±replay_window_secs, saturating so a u64::MAX
        // stamp cannot overflow the subtraction).
        let skew = if frame.timestamp >= now_unix_secs {
            frame.timestamp - now_unix_secs
        } else {
            now_unix_secs - frame.timestamp
        };
        if skew > self.replay_window_secs {
            return KnockDecision::Drop(DropReason::TimestampOutOfWindow);
        }

        // Unknown node? Drop before spending Ed25519 verification.
        let key_bytes = match self.key_lookup.verifying_key_for(&frame.node_id) {
            Some(k) => k,
            None => return KnockDecision::Drop(DropReason::UnknownNode),
        };

        // Verify the Ed25519 signature over the domain-separated payload.
        let verifying_key = match VerifyingKey::from_bytes(&key_bytes) {
            Ok(k) => k,
            Err(_) => return KnockDecision::Drop(DropReason::InvalidSignature),
        };
        let payload = KnockFrame::signed_payload(
            KNOCK_VERSION,
            &frame.node_id,
            &frame.gateway_id,
            frame.timestamp,
            &frame.nonce,
        );
        let signature = Signature::from_bytes(&frame.signature);
        if verifying_key.verify(&payload, &signature).is_err() {
            return KnockDecision::Drop(DropReason::InvalidSignature);
        }

        // All checks passed — atomically check replay + capacity and record.
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());

        // FIX (CodeRabbit PR #173): Key is the full triple (node_id, nonce,
        // timestamp). A replay is an *exact* triple repeat. Two different
        // timestamps under the same (node_id, nonce) are distinct legitimate
        // re-knocks and must not evict each other from the cache.
        let nonce_key = (frame.node_id, frame.nonce, frame.timestamp);
        if state.seen_nonces.contains_key(&nonce_key) {
            return KnockDecision::Drop(DropReason::Replay);
        }

        // Admission capacity: evict expired entries first; refuse if still
        // full. Never grow the map past max_admitted.
        if !state.admitted.contains_key(&src) && state.admitted.len() >= self.max_admitted {
            self.evict_expired(&mut state, now_instant);
            if state.admitted.len() >= self.max_admitted {
                return KnockDecision::Drop(DropReason::CapacityExceeded);
            }
        }

        // Replay cache capacity: evict out-of-window entries first; refuse
        // the knock if still full. Never grow past max_replay_entries.
        if state.seen_nonces.len() >= self.max_replay_entries
            && !state.seen_nonces.contains_key(&nonce_key)
        {
            self.prune_replay_cache(&mut state, now_unix_secs);
            if state.seen_nonces.len() >= self.max_replay_entries {
                return KnockDecision::Drop(DropReason::ReplayCapacityExceeded);
            }
        }

        state.seen_nonces.insert(nonce_key, ());
        state.admitted.insert(
            src,
            AdmittedPeer {
                admitted_at: now_instant,
                node_id: frame.node_id,
            },
        );

        KnockDecision::AdmitKnock {
            node_id: frame.node_id,
        }
    }

    /// Immediately drop every admission held for `node_id` (e.g. after the
    /// node's key is compromised or it is deprovisioned). Does not clear
    /// the replay cache — old nonces stay burned.
    pub fn revoke_node(&self, node_id: &[u8; 16]) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.admitted.retain(|_, peer| &peer.node_id != node_id);
    }

    /// Number of currently-tracked admitted sources (may include not-yet
    /// evicted expired entries). Exposed for tests/monitoring.
    pub fn admitted_count(&self) -> usize {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.admitted.len()
    }

    /// Number of currently-tracked replay nonces. Exposed for tests.
    pub fn replay_cache_len(&self) -> usize {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.seen_nonces.len()
    }

    /// Drop admissions whose TTL has elapsed. Caller holds the lock.
    fn evict_expired(&self, state: &mut GateState, now_instant: Instant) {
        let ttl = self.admission_ttl;
        state
            .admitted
            .retain(|_, peer| now_instant.saturating_duration_since(peer.admitted_at) < ttl);
    }

    /// Drop replay entries whose timestamp fell out of the replay window.
    /// Caller holds the lock.
    ///
    /// **FIX (CodeRabbit PR #173)**: Updated to work with the new triple-key
    /// structure `(node_id, nonce, timestamp)`. The timestamp is now part of
    /// the key, so we extract it from the key tuple for the window check.
    fn prune_replay_cache(&self, state: &mut GateState, now_unix_secs: u64) {
        let cutoff = now_unix_secs.saturating_sub(self.replay_window_secs);
        state.seen_nonces.retain(|&(_, _, ts), _| ts >= cutoff);
    }

    /// Lazy expiry check for the non-knock fast path. Caller does NOT hold
    /// the lock.
    fn check_admitted(&self, src: SocketAddr, now_instant: Instant) -> KnockDecision {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match state.admitted.get(&src) {
            Some(peer) => {
                if now_instant.saturating_duration_since(peer.admitted_at) < self.admission_ttl {
                    KnockDecision::AllowTraffic
                } else {
                    state.admitted.remove(&src);
                    KnockDecision::Drop(DropReason::NotAdmitted)
                }
            }
            None => KnockDecision::Drop(DropReason::NotAdmitted),
        }
    }
}

// ── KnockFilterSocket (quinn-transport only) ──────────────────────────

/// [`quinn::AsyncUdpSocket`] wrapper applying a [`KnockGate`] to every
/// inbound datagram before Quinn sees it (same wrapper pattern as
/// [`crate::punch_socket::PunchSocket`]).
///
/// `poll_recv` classifies each datagram:
/// - `AllowTraffic` → retained for Quinn via meta-array compaction
/// - `AdmitKnock` → consumed by the gate, never forwarded to QUIC
/// - `Drop(_)` → silently discarded, zero reply
///
/// All other trait methods delegate to the inner socket.
#[cfg(feature = "quic-transport")]
#[derive(Debug)]
pub struct KnockFilterSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    gate: Arc<KnockGate>,
}

#[cfg(feature = "quic-transport")]
impl KnockFilterSocket {
    /// Wrap `inner` so inbound datagrams are admitted through `gate`.
    pub fn new(inner: Arc<dyn AsyncUdpSocket>, gate: Arc<KnockGate>) -> Self {
        Self { inner, gate }
    }

    /// Borrow the gate (for wiring/inspection).
    pub fn gate(&self) -> &Arc<KnockGate> {
        &self.gate
    }
}

#[cfg(feature = "quic-transport")]
impl AsyncUdpSocket for KnockFilterSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        // Send semantics are unchanged — delegate to the inner poller.
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let count = match self.inner.poll_recv(cx, bufs, meta) {
            Poll::Ready(Ok(n)) => n,
            other => return other,
        };

        let now_unix_secs = KnockGate::now_unix_secs();
        let now_instant = Instant::now();

        // Compact retained datagrams into buffer/meta slots 0..write.
        //
        // FIX (CodeRabbit PR #173, MAJOR): when a kept entry `i` is moved
        // down to `out_idx < i`, BOTH the meta entry AND the payload bytes
        // move together — Quinn reads `bufs[j]` keyed by `meta[j].len`, so
        // moving only the meta would hand Quinn the *dropped* entry's
        // bytes under the kept entry's metadata. With coalesced buffers
        // (stride < len) kept segments are compacted inside their buffer;
        // the stride is preserved when multiple segments remain (Quinn
        // splits the buffer into `stride`-byte datagrams) and reset to the
        // new `len` when only one segment is left.
        let mut write = 0usize;
        for read in 0..count {
            let src_addr = meta[read].addr;
            let total = meta[read].len;
            let stride = meta[read].stride;

            // Coalesced GRO-style buffer: classify each stride-sized
            // datagram independently (final segment may be shorter), keep
            // only the admitted ones, compacted inside this buffer.
            if stride > 0 && stride < total {
                // Capture the original stride BEFORE compaction may overwrite
                // meta[read]. Quinn splits a coalesced GRO buffer into
                // stride-byte datagrams, so we must preserve the original
                // stride when multiple segments remain after compaction.
                let orig_stride = stride;
                let (kept, kept_segments) = self.classify_strided_buffer(
                    read,
                    bufs,
                    total,
                    stride,
                    src_addr,
                    now_unix_secs,
                    now_instant,
                );
                if kept > 0 {
                    if write != read {
                        meta[write] = meta[read];
                        // Payload bytes already live in bufs[read] (kept
                        // segments were compacted in place); move them to
                        // slot `write` together with the meta.
                        let (left, right) = bufs.split_at_mut(read);
                        left[write][..kept].copy_from_slice(&right[0][..kept]);
                    }
                    meta[write].len = kept;
                    // FIX (CodeRabbit PR #173, stride): preserve the original
                    // stride when multiple compacted segments remain, because
                    // Quinn splits a coalesced GRO buffer of length `len` into
                    // `stride`-byte datagrams. Reset stride to len only when
                    // exactly one segment remains.
                    if kept_segments == 1 {
                        meta[write].stride = kept;
                    } else {
                        meta[write].stride = orig_stride;
                    }
                    write += 1;
                }
                continue;
            }

            let payload = &bufs[read][..total];

            // FIX (CodeRabbit PR #173): empty datagrams are NOT passed
            // through unexamined. They go through the admission gate like
            // any other datagram: an empty packet from an unadmitted
            // source is dropped, and only an admitted source's empty
            // packet is forwarded to QUIC.
            match self
                .gate
                .process_datagram(src_addr, payload, now_unix_secs, now_instant)
            {
                KnockDecision::AllowTraffic => {
                    if write != read {
                        meta[write] = meta[read];
                        // Move the payload bytes together with the meta so
                        // slot `write` holds the kept entry's actual bytes.
                        let (left, right) = bufs.split_at_mut(read);
                        left[write][..total].copy_from_slice(&right[0][..total]);
                    }
                    write += 1;
                }
                // Valid knock: gate consumed it and admitted `src`.
                // Never forward knock bytes to QUIC.
                KnockDecision::AdmitKnock { .. } => {}
                // Unauthenticated / invalid (including empty datagrams
                // from unadmitted sources): drop silently, zero reply.
                KnockDecision::Drop(_) => {}
            }
        }

        Poll::Ready(Ok(write))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }
}

#[cfg(feature = "quic-transport")]
impl KnockFilterSocket {
    /// Classify every stride-sized datagram inside `bufs[read][..total]`
    /// through the admission gate, compacting the [`KnockDecision::AllowTraffic`]
    /// segments to the front of that buffer in place. Returns `(kept_bytes, kept_segments)`
    /// where `kept_bytes` is the total bytes retained (0 = drop the whole entry) and
    /// `kept_segments` is the number of individual datagrams kept.
    ///
    /// FIX (CodeRabbit PR #173): with GRO coalescing (`stride < len`) each
    /// segment is an independent datagram and must be gated individually —
    /// an admitted segment must not smuggle a coalesced unadmitted one
    /// (or a consumed knock) through to QUIC.
    #[allow(clippy::too_many_arguments)]
    fn classify_strided_buffer(
        &self,
        read: usize,
        bufs: &mut [IoSliceMut<'_>],
        total: usize,
        stride: usize,
        src_addr: SocketAddr,
        now_unix_secs: u64,
        now_instant: Instant,
    ) -> (usize, usize) {
        let buf = &mut bufs[read];
        let mut out = 0usize;
        let mut off = 0usize;
        let mut kept_segments = 0usize;
        while off < total {
            let end = (off + stride).min(total);
            // Copy the segment out: compaction writes below `off` would
            // otherwise alias the slice being read.
            let seg = buf[off..end].to_vec();
            match self
                .gate
                .process_datagram(src_addr, &seg, now_unix_secs, now_instant)
            {
                KnockDecision::AllowTraffic => {
                    buf[out..out + seg.len()].copy_from_slice(&seg);
                    out += seg.len();
                    kept_segments += 1;
                }
                // Knock consumed or dropped — segment never reaches QUIC.
                KnockDecision::AdmitKnock { .. } | KnockDecision::Drop(_) => {}
            }
            off = end;
        }
        (out, kept_segments)
    }
}

// ── Tests ─────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    const NODE_A: [u8; 16] = [0xA1; 16];
    const NODE_B: [u8; 16] = [0xB2; 16];
    const GATEWAY: [u8; 16] = [0x66; 16];

    fn signing_key(seed: u8) -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
    }

    fn key_map(entries: &[([u8; 16], ed25519_dalek::SigningKey)]) -> Arc<StaticKnockKeyMap> {
        let mut map = StaticKnockKeyMap::new();
        for (node_id, sk) in entries {
            map.insert(*node_id, sk.verifying_key().to_bytes());
        }
        Arc::new(map)
    }

    fn default_gate(nodes: &[([u8; 16], ed25519_dalek::SigningKey)]) -> Arc<KnockGate> {
        Arc::new(KnockGate::new(
            GATEWAY,
            key_map(nodes),
            DEFAULT_REPLAY_WINDOW_SECS,
            DEFAULT_ADMISSION_TTL_SECS,
            DEFAULT_MAX_ADMITTED_PEERS,
            DEFAULT_MAX_REPLAY_ENTRIES,
        ))
    }

    fn now() -> u64 {
        KnockGate::now_unix_secs()
    }

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([203, 0, 113, port as u8], port))
    }

    // ── Frame encode/decode ───────────────────────────────────────────

    #[test]
    fn frame_roundtrip_encode_decode() {
        let sk = signing_key(1);
        let frame = KnockFrame::sign(NODE_A, GATEWAY, 1_703_001_234, [7; 8], &sk);
        let encoded = frame.encode();
        assert_eq!(encoded.len(), KNOCK_FRAME_LEN);
        assert_eq!(encoded.len(), 116);

        let decoded = KnockFrame::decode(&encoded).expect("decode");
        assert_eq!(decoded, frame);
        assert_eq!(decoded.node_id, NODE_A);
        assert_eq!(decoded.gateway_id, GATEWAY);
        assert_eq!(decoded.timestamp, 1_703_001_234);
        assert_eq!(decoded.nonce, [7; 8]);
    }

    #[test]
    fn frame_layout_matches_spec() {
        let frame = KnockFrame {
            node_id: [1; 16],
            gateway_id: [2; 16],
            timestamp: 0x0102_0304_0506_0708,
            nonce: [9; 8],
            signature: [0xAA; 64],
        };
        let enc = frame.encode();
        assert_eq!(enc[0..2], [0x5A, 0x37]); // magic
        assert_eq!(enc[2], 0x0A); // type
        assert_eq!(enc[3], 1); // version
        assert_eq!(&enc[4..20], &[1; 16]); // node_id
        assert_eq!(&enc[20..36], &[2; 16]); // gateway_id
        assert_eq!(
            &enc[36..44],
            &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]
        ); // timestamp BE
        assert_eq!(&enc[44..52], &[9; 8]); // nonce
        assert_eq!(&enc[52..116], &[0xAA; 64]); // signature
    }

    #[test]
    fn decode_rejects_wrong_length() {
        let frame = KnockFrame::sign(NODE_A, GATEWAY, now(), [1; 8], &signing_key(1));
        let enc = frame.encode();
        assert!(KnockFrame::decode(&enc[..KNOCK_FRAME_LEN - 1]).is_none());
        assert!(KnockFrame::decode(&{
            let mut v = enc.to_vec();
            v.push(0);
            v
        })
        .is_none());
        assert!(KnockFrame::decode(&[]).is_none());
    }

    #[test]
    fn decode_rejects_bad_magic() {
        let mut enc = KnockFrame::sign(NODE_A, GATEWAY, now(), [1; 8], &signing_key(1)).encode();
        enc[0] = 0x5B;
        assert!(KnockFrame::decode(&enc).is_none());
        enc[1] = 0x38;
        assert!(KnockFrame::decode(&enc).is_none());
    }

    #[test]
    fn decode_rejects_bad_type() {
        let mut enc = KnockFrame::sign(NODE_A, GATEWAY, now(), [1; 8], &signing_key(1)).encode();
        enc[2] = 0x0B; // PUNCH_NOTIFY's type — must not decode as a knock
        assert!(KnockFrame::decode(&enc).is_none());
    }

    #[test]
    fn decode_rejects_bad_version() {
        let mut enc = KnockFrame::sign(NODE_A, GATEWAY, now(), [1; 8], &signing_key(1)).encode();
        enc[3] = 2;
        assert!(KnockFrame::decode(&enc).is_none());
    }

    #[test]
    fn is_knock_datagram_prefix_check() {
        let enc = KnockFrame::sign(NODE_A, GATEWAY, now(), [1; 8], &signing_key(1)).encode();
        assert!(KnockFrame::is_knock_datagram(&enc));

        // Wrong length (one byte short).
        let short = &enc[..KNOCK_FRAME_LEN - 1];
        assert!(!KnockFrame::is_knock_datagram(short));

        // Wrong magic.
        let mut bad_magic = enc.clone();
        bad_magic[1] = 0x00;
        assert!(!KnockFrame::is_knock_datagram(&bad_magic));

        // Wrong type.
        let mut bad_type = enc.clone();
        bad_type[2] = 0x00;
        assert!(!KnockFrame::is_knock_datagram(&bad_type));

        // Unknown version is still knock-*shaped* (gate must drop it
        // silently rather than forward to QUIC).
        let mut future_ver = enc;
        future_ver[3] = 99;
        assert!(KnockFrame::is_knock_datagram(&future_ver));
    }

    #[test]
    fn signed_payload_is_domain_separated() {
        // The signature must bind domain + version + all fields: flipping
        // any one byte invalidates it.
        let sk = signing_key(2);
        let frame = KnockFrame::sign(NODE_A, GATEWAY, 1000, [3; 8], &sk);
        let good = KnockFrame::signed_payload(KNOCK_VERSION, &NODE_A, &GATEWAY, 1000, &[3; 8]);

        let verify = |payload: &[u8]| {
            let vk = sk.verifying_key();
            vk.verify(payload, &Signature::from_bytes(&frame.signature))
                .is_ok()
        };
        assert!(verify(&good));

        // Wrong domain.
        let mut bad = good;
        bad[0] ^= 0x01;
        assert!(!verify(&bad));

        // Wrong version byte.
        let mut bad = good;
        bad[KNOCK_DOMAIN.len()] = KNOCK_VERSION ^ 0xFF;
        assert!(!verify(&bad));

        // Wrong timestamp.
        let mut bad = good;
        bad[KNOCK_DOMAIN.len() + 1 + 32 + 4] ^= 0x01;
        assert!(!verify(&bad));

        // Wrong nonce.
        let mut bad = good;
        *bad.last_mut().unwrap() ^= 0x01;
        assert!(!verify(&bad));
    }

    // ── Gate: happy path ──────────────────────────────────────────────

    #[test]
    fn valid_knock_admits_then_traffic_allowed() {
        let sk = signing_key(1);
        let gate = default_gate(&[(NODE_A, sk.clone())]);
        let src = addr(4001);
        let t = now();

        let frame = KnockFrame::sign(NODE_A, GATEWAY, t, [1; 8], &sk);
        let d = gate.process_datagram(src, &frame.encode(), t, Instant::now());
        assert_eq!(d, KnockDecision::AdmitKnock { node_id: NODE_A });

        // Subsequent non-knock QUIC bytes from src flow through.
        let quic_initial = [0xC0, 0x00, 0x00, 0x01, 0xFF];
        let d = gate.process_datagram(src, &quic_initial, t, Instant::now());
        assert_eq!(d, KnockDecision::AllowTraffic);
        assert_eq!(gate.admitted_count(), 1);
    }

    #[test]
    fn unadmitted_src_dropped() {
        let gate = default_gate(&[]);
        let d = gate.process_datagram(addr(4002), &[0xC0, 0x01, 0x02], now(), Instant::now());
        assert_eq!(d, KnockDecision::Drop(DropReason::NotAdmitted));
    }

    #[test]
    fn wrong_gateway_id_dropped() {
        let sk = signing_key(1);
        let gate = default_gate(&[(NODE_A, sk.clone())]);
        let other_gw = [0xEE; 16];
        let frame = KnockFrame::sign(NODE_A, other_gw, now(), [1; 8], &sk);
        let d = gate.process_datagram(addr(4003), &frame.encode(), now(), Instant::now());
        assert_eq!(d, KnockDecision::Drop(DropReason::WrongGateway));
        // And the source is NOT admitted by the failed attempt.
        let d = gate.process_datagram(addr(4003), &[0xC0], now(), Instant::now());
        assert_eq!(d, KnockDecision::Drop(DropReason::NotAdmitted));
    }

    // ── Gate: timestamp window ────────────────────────────────────────

    #[test]
    fn expired_timestamp_dropped() {
        let sk = signing_key(1);
        let gate = default_gate(&[(NODE_A, sk.clone())]);
        let t = now();
        let stale = t - (DEFAULT_REPLAY_WINDOW_SECS + 1);
        let frame = KnockFrame::sign(NODE_A, GATEWAY, stale, [1; 8], &sk);
        let d = gate.process_datagram(addr(4004), &frame.encode(), t, Instant::now());
        assert_eq!(d, KnockDecision::Drop(DropReason::TimestampOutOfWindow));
    }

    #[test]
    fn far_future_timestamp_dropped() {
        let sk = signing_key(1);
        let gate = default_gate(&[(NODE_A, sk.clone())]);
        let t = now();
        let future = t + (DEFAULT_REPLAY_WINDOW_SECS + 1);
        let frame = KnockFrame::sign(NODE_A, GATEWAY, future, [1; 8], &sk);
        let d = gate.process_datagram(addr(4005), &frame.encode(), t, Instant::now());
        assert_eq!(d, KnockDecision::Drop(DropReason::TimestampOutOfWindow));
    }

    #[test]
    fn timestamp_exactly_at_window_edge_accepted() {
        let sk = signing_key(1);
        let gate = default_gate(&[(NODE_A, sk.clone())]);
        let t = now();
        // Exactly ±window is inside (<=) the window.
        for ts in [
            t - DEFAULT_REPLAY_WINDOW_SECS,
            t + DEFAULT_REPLAY_WINDOW_SECS,
        ] {
            let frame = KnockFrame::sign(NODE_A, GATEWAY, ts, [ts as u8; 8], &sk);
            let d = gate.process_datagram(addr(4006), &frame.encode(), t, Instant::now());
            assert_eq!(
                d,
                KnockDecision::AdmitKnock { node_id: NODE_A },
                "ts={ts} should be within window"
            );
        }
    }

    #[test]
    fn u64_max_timestamp_does_not_overflow() {
        let sk = signing_key(1);
        let gate = default_gate(&[(NODE_A, sk.clone())]);
        let frame = KnockFrame::sign(NODE_A, GATEWAY, u64::MAX, [1; 8], &sk);
        let d = gate.process_datagram(addr(4007), &frame.encode(), now(), Instant::now());
        assert_eq!(d, KnockDecision::Drop(DropReason::TimestampOutOfWindow));
    }

    // ── Gate: replay ──────────────────────────────────────────────────

    #[test]
    fn replayed_identical_knock_dropped_second_time() {
        let sk = signing_key(1);
        let gate = default_gate(&[(NODE_A, sk.clone())]);
        let src = addr(4008);
        let t = now();

        let frame = KnockFrame::sign(NODE_A, GATEWAY, t, [5; 8], &sk);
        let enc = frame.encode();

        let d1 = gate.process_datagram(src, &enc, t, Instant::now());
        assert_eq!(d1, KnockDecision::AdmitKnock { node_id: NODE_A });

        // Identical frame (same nonce + timestamp) is a replay — even from
        // a *different* source address, and even after the src's admission
        // expires, the nonce stays burned.
        let d2 = gate.process_datagram(src, &enc, t, Instant::now());
        assert_eq!(d2, KnockDecision::Drop(DropReason::Replay));

        let d3 = gate.process_datagram(addr(4009), &enc, t, Instant::now());
        assert_eq!(d3, KnockDecision::Drop(DropReason::Replay));
    }

    #[test]
    fn same_nonce_new_timestamp_not_replay() {
        let sk = signing_key(1);
        let gate = default_gate(&[(NODE_A, sk.clone())]);
        let src = addr(4010);
        let t = now();

        let f1 = KnockFrame::sign(NODE_A, GATEWAY, t, [5; 8], &sk);
        let d = gate.process_datagram(src, &f1.encode(), t, Instant::now());
        assert_eq!(d, KnockDecision::AdmitKnock { node_id: NODE_A });

        // Same nonce, different timestamp (re-knock) is accepted.
        let f2 = KnockFrame::sign(NODE_A, GATEWAY, t + 1, [5; 8], &sk);
        let d = gate.process_datagram(src, &f2.encode(), t + 1, Instant::now());
        assert_eq!(d, KnockDecision::AdmitKnock { node_id: NODE_A });
    }

    // ── Gate: signature / key ─────────────────────────────────────────

    #[test]
    fn forged_signature_dropped() {
        let honest = signing_key(1);
        let attacker = signing_key(0xFF); // wrong key entirely
        let gate = default_gate(&[(NODE_A, honest.clone())]);

        let frame = KnockFrame::sign(NODE_A, GATEWAY, now(), [1; 8], &attacker);
        let d = gate.process_datagram(addr(4011), &frame.encode(), now(), Instant::now());
        assert_eq!(d, KnockDecision::Drop(DropReason::InvalidSignature));
    }

    #[test]
    fn tampered_field_dropped() {
        let sk = signing_key(1);
        let gate = default_gate(&[(NODE_A, sk.clone())]);
        let mut enc = KnockFrame::sign(NODE_A, GATEWAY, now(), [1; 8], &sk).encode();

        // Flip one bit in the node_id (attacker tries to claim NODE_B).
        enc[OFF_NODE_ID] ^= 0x01;
        let d = gate.process_datagram(addr(4012), &enc, now(), Instant::now());
        assert_eq!(d, KnockDecision::Drop(DropReason::UnknownNode));

        // Flip one bit in the timestamp of an otherwise-valid knock.
        let mut enc2 = KnockFrame::sign(NODE_A, GATEWAY, now(), [1; 8], &sk).encode();
        enc2[OFF_TIMESTAMP] ^= 0x01;
        let d = gate.process_datagram(addr(4013), &enc2, now(), Instant::now());
        // Either window-violation or signature failure — both are drops.
        assert!(matches!(
            d,
            KnockDecision::Drop(DropReason::TimestampOutOfWindow)
                | KnockDecision::Drop(DropReason::InvalidSignature)
        ));
    }

    #[test]
    fn unknown_node_dropped() {
        let sk = signing_key(1);
        let gate = default_gate(&[(NODE_A, sk.clone())]); // gate knows NODE_A
        let frame = KnockFrame::sign(NODE_B, GATEWAY, now(), [1; 8], &sk);
        let d = gate.process_datagram(addr(4014), &frame.encode(), now(), Instant::now());
        assert_eq!(d, KnockDecision::Drop(DropReason::UnknownNode));
        assert_eq!(gate.admitted_count(), 0);
    }

    #[test]
    fn garbage_knock_shaped_bytes_dropped_not_panicking() {
        let gate = default_gate(&[(NODE_A, signing_key(1))]);
        // Right shape, correct gateway, valid timestamp, random node_id + garbage signature.
        let mut buf = [0x77u8; KNOCK_FRAME_LEN];
        buf[OFF_MAGIC..OFF_MAGIC + 2].copy_from_slice(&KNOCK_MAGIC);
        buf[OFF_TYPE] = KNOCK_TYPE;
        buf[OFF_VERSION] = KNOCK_VERSION;
        buf[OFF_GATEWAY_ID..OFF_GATEWAY_ID + 16].copy_from_slice(&GATEWAY);
        buf[OFF_TIMESTAMP..OFF_TIMESTAMP + 8].copy_from_slice(&now().to_be_bytes());
        let d = gate.process_datagram(addr(4015), &buf, now(), Instant::now());
        assert_eq!(d, KnockDecision::Drop(DropReason::UnknownNode));

        // Right shape, registered node, garbage signature.
        let mut buf2 = KnockFrame::sign(NODE_A, GATEWAY, now(), [1; 8], &signing_key(1)).encode();
        for b in buf2[OFF_SIGNATURE..].iter_mut() {
            *b = 0x42;
        }
        let d = gate.process_datagram(addr(4016), &buf2, now(), Instant::now());
        assert_eq!(d, KnockDecision::Drop(DropReason::InvalidSignature));
    }

    // ── Gate: TTL expiry ──────────────────────────────────────────────

    #[test]
    fn admission_ttl_expiry_blocks_then_reknock_restores() {
        let sk = signing_key(1);
        let gate = Arc::new(KnockGate::new(
            GATEWAY,
            key_map(&[(NODE_A, sk.clone())]),
            DEFAULT_REPLAY_WINDOW_SECS,
            2, // 2s TTL
            DEFAULT_MAX_ADMITTED_PEERS,
            DEFAULT_MAX_REPLAY_ENTRIES,
        ));
        let src = addr(4017);
        let t0 = Instant::now();
        let t = now();

        let frame = KnockFrame::sign(NODE_A, GATEWAY, t, [1; 8], &sk);
        let d = gate.process_datagram(src, &frame.encode(), t, t0);
        assert_eq!(d, KnockDecision::AdmitKnock { node_id: NODE_A });

        // Inside TTL: traffic allowed.
        let d = gate.process_datagram(src, &[0xC0], t, t0 + Duration::from_secs(1));
        assert_eq!(d, KnockDecision::AllowTraffic);

        // Past TTL: dropped as not-admitted (and the stale entry is evicted).
        let d = gate.process_datagram(src, &[0xC0], t, t0 + Duration::from_secs(3));
        assert_eq!(d, KnockDecision::Drop(DropReason::NotAdmitted));
        assert_eq!(gate.admitted_count(), 0);

        // Re-knock with a fresh nonce restores admission.
        let frame2 = KnockFrame::sign(NODE_A, GATEWAY, t, [2; 8], &sk);
        let d = gate.process_datagram(src, &frame2.encode(), t, t0 + Duration::from_secs(3));
        assert_eq!(d, KnockDecision::AdmitKnock { node_id: NODE_A });
        let d = gate.process_datagram(src, &[0xC0], t, t0 + Duration::from_secs(3));
        assert_eq!(d, KnockDecision::AllowTraffic);
    }

    // ── Gate: revocation ──────────────────────────────────────────────

    #[test]
    fn revoke_node_evicts_its_admissions_immediately() {
        let sk_a = signing_key(1);
        let sk_b = signing_key(2);
        let gate = default_gate(&[(NODE_A, sk_a.clone()), (NODE_B, sk_b.clone())]);
        let src_a = addr(4018);
        let src_b = addr(4019);
        let t = now();
        let inst = Instant::now();

        let fa = KnockFrame::sign(NODE_A, GATEWAY, t, [1; 8], &sk_a);
        assert_eq!(
            gate.process_datagram(src_a, &fa.encode(), t, inst),
            KnockDecision::AdmitKnock { node_id: NODE_A }
        );
        let fb = KnockFrame::sign(NODE_B, GATEWAY, t, [2; 8], &sk_b);
        assert_eq!(
            gate.process_datagram(src_b, &fb.encode(), t, inst),
            KnockDecision::AdmitKnock { node_id: NODE_B }
        );

        gate.revoke_node(&NODE_A);

        // NODE_A's source is dead; NODE_B's is untouched.
        let d = gate.process_datagram(src_a, &[0xC0], t, inst);
        assert_eq!(d, KnockDecision::Drop(DropReason::NotAdmitted));
        let d = gate.process_datagram(src_b, &[0xC0], t, inst);
        assert_eq!(d, KnockDecision::AllowTraffic);

        // Revoked node can re-knock, but only with a *fresh* nonce — its
        // burned nonces stay burned (replay cache is not cleared).
        let replay = gate.process_datagram(src_a, &fa.encode(), t, inst);
        assert_eq!(replay, KnockDecision::Drop(DropReason::Replay));
        let f_new = KnockFrame::sign(NODE_A, GATEWAY, t, [3; 8], &sk_a);
        let d = gate.process_datagram(src_a, &f_new.encode(), t, inst);
        assert_eq!(d, KnockDecision::AdmitKnock { node_id: NODE_A });
    }

    // ── Gate: DoS bounds ──────────────────────────────────────────────

    #[test]
    fn admitted_capacity_is_bounded() {
        // 3-node key map, max_admitted=2.
        let sks: Vec<_> = (1u8..=3).map(signing_key).collect();
        let nodes: Vec<([u8; 16], _)> = vec![(NODE_A, sks[0].clone()), (NODE_B, sks[1].clone())];
        let gate = Arc::new(KnockGate::new(
            GATEWAY,
            key_map(&nodes),
            DEFAULT_REPLAY_WINDOW_SECS,
            DEFAULT_ADMISSION_TTL_SECS,
            2, // max_admitted
            DEFAULT_MAX_REPLAY_ENTRIES,
        ));

        let t = now();
        let inst = Instant::now();

        // Fill to capacity with two distinct valid nodes.
        let fa = KnockFrame::sign(NODE_A, GATEWAY, t, [1; 8], &sks[0]);
        assert_eq!(
            gate.process_datagram(addr(5001), &fa.encode(), t, inst),
            KnockDecision::AdmitKnock { node_id: NODE_A }
        );
        let fb = KnockFrame::sign(NODE_B, GATEWAY, t, [2; 8], &sks[1]);
        assert_eq!(
            gate.process_datagram(addr(5002), &fb.encode(), t, inst),
            KnockDecision::AdmitKnock { node_id: NODE_B }
        );
        assert_eq!(gate.admitted_count(), 2);

        // A third distinct node cannot be admitted — refused, not grown.
        // NODE_B re-knocks from a NEW src with a fresh nonce: table is
        // full, nothing expired → CapacityExceeded.
        let fb2 = KnockFrame::sign(NODE_B, GATEWAY, t, [3; 8], &sks[1]);
        let d = gate.process_datagram(addr(5003), &fb2.encode(), t, inst);
        assert_eq!(d, KnockDecision::Drop(DropReason::CapacityExceeded));
        assert_eq!(gate.admitted_count(), 2);

        // Flood of unauthenticated knock-shaped garbage never grows the map.
        for i in 0..100u16 {
            let mut buf = [0x55u8; KNOCK_FRAME_LEN];
            buf[OFF_MAGIC..OFF_MAGIC + 2].copy_from_slice(&KNOCK_MAGIC);
            buf[OFF_TYPE] = KNOCK_TYPE;
            buf[OFF_VERSION] = KNOCK_VERSION;
            let src = SocketAddr::from(([198, 51, 100, i as u8 % 255], 40000 + i));
            let _ = gate.process_datagram(src, &buf, t, inst);
        }
        assert_eq!(
            gate.admitted_count(),
            2,
            "flood must not grow admission map"
        );
    }

    #[test]
    fn expired_admissions_free_capacity() {
        let sks: Vec<_> = (1u8..=3).map(signing_key).collect();
        let gate = Arc::new(KnockGate::new(
            GATEWAY,
            key_map(&[(NODE_A, sks[0].clone()), (NODE_B, sks[1].clone())]),
            DEFAULT_REPLAY_WINDOW_SECS,
            2, // 2s TTL
            2, // max_admitted
            DEFAULT_MAX_REPLAY_ENTRIES,
        ));

        let t = now();
        let t0 = Instant::now();

        let fa = KnockFrame::sign(NODE_A, GATEWAY, t, [1; 8], &sks[0]);
        assert!(matches!(
            gate.process_datagram(addr(5004), &fa.encode(), t, t0),
            KnockDecision::AdmitKnock { .. }
        ));
        let fb = KnockFrame::sign(NODE_B, GATEWAY, t, [2; 8], &sks[1]);
        assert!(matches!(
            gate.process_datagram(addr(5005), &fb.encode(), t, t0),
            KnockDecision::AdmitKnock { .. }
        ));

        // Both expired by t0+3s; a fresh node's knock now evicts-then-admits.
        let fc = KnockFrame::sign(NODE_A, GATEWAY, t, [9; 8], &sks[0]);
        let d = gate.process_datagram(addr(5006), &fc.encode(), t, t0 + Duration::from_secs(3));
        assert_eq!(d, KnockDecision::AdmitKnock { node_id: NODE_A });
        assert_eq!(gate.admitted_count(), 1);
    }

    #[test]
    fn replay_cache_is_bounded() {
        let sk = signing_key(1);
        let gate = Arc::new(KnockGate::new(
            GATEWAY,
            key_map(&[(NODE_A, sk.clone())]),
            DEFAULT_REPLAY_WINDOW_SECS, // 30s window
            DEFAULT_ADMISSION_TTL_SECS,
            DEFAULT_MAX_ADMITTED_PEERS,
            4, // tiny replay cache
        ));

        let t = now();
        let inst = Instant::now();

        // Burn the 4-entry cache with distinct nonces, all within window.
        for n in 0..4u8 {
            let f = KnockFrame::sign(NODE_A, GATEWAY, t, [n; 8], &sk);
            let d = gate.process_datagram(addr(6000 + n as u16), &f.encode(), t, inst);
            assert_eq!(d, KnockDecision::AdmitKnock { node_id: NODE_A });
        }
        assert_eq!(gate.replay_cache_len(), 4);

        // 5th distinct nonce: cache full, nothing old enough to evict →
        // refused rather than grown.
        let f = KnockFrame::sign(NODE_A, GATEWAY, t, [9; 8], &sk);
        let d = gate.process_datagram(addr(6100), &f.encode(), t, inst);
        assert_eq!(d, KnockDecision::Drop(DropReason::ReplayCapacityExceeded));
        assert_eq!(gate.replay_cache_len(), 4, "cache must not grow past cap");

        // Once timestamps age past the window, entries evict and fresh
        // nonces are accepted again.
        let t_later = t + DEFAULT_REPLAY_WINDOW_SECS + 1;
        let f = KnockFrame::sign(NODE_A, GATEWAY, t_later, [10; 8], &sk);
        let d = gate.process_datagram(addr(6101), &f.encode(), t_later, inst);
        assert_eq!(d, KnockDecision::AdmitKnock { node_id: NODE_A });
        assert!(gate.replay_cache_len() <= 4);
    }

    // ── KnockFilterSocket (quinn-transport) ───────────────────────────

    /// Deterministic fake inner socket feeding canned datagrams, mirroring
    /// the PunchSocket test harness.
    #[cfg(feature = "quic-transport")]
    #[derive(Debug)]
    struct FakeSocket {
        queue: Mutex<Vec<(Vec<u8>, SocketAddr)>>,
    }

    #[cfg(feature = "quic-transport")]
    impl FakeSocket {
        fn new(packets: Vec<(Vec<u8>, SocketAddr)>) -> Self {
            Self {
                queue: Mutex::new(packets),
            }
        }
    }

    #[cfg(feature = "quic-transport")]
    impl AsyncUdpSocket for FakeSocket {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            unimplemented!("KnockFilterSocket tests do not exercise writes")
        }

        fn try_send(&self, _transmit: &Transmit) -> io::Result<()> {
            unimplemented!("KnockFilterSocket tests do not exercise writes")
        }

        fn poll_recv(
            &self,
            _cx: &mut Context<'_>,
            bufs: &mut [IoSliceMut<'_>],
            meta: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            let mut q = self.queue.lock().unwrap();
            let n = q.len().min(bufs.len()).min(meta.len());
            for i in 0..n {
                let (payload, src) = q.remove(0);
                let len = payload.len().min(bufs[i].len());
                bufs[i][..len].copy_from_slice(&payload[..len]);
                meta[i] = RecvMeta {
                    addr: src,
                    len,
                    stride: len,
                    ecn: None,
                    dst_ip: None,
                };
            }
            Poll::Ready(Ok(n))
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok("127.0.0.1:0".parse().unwrap())
        }
    }

    #[cfg(feature = "quic-transport")]
    fn make_meta() -> RecvMeta {
        RecvMeta {
            addr: "127.0.0.1:0".parse().unwrap(),
            len: 0,
            stride: 0,
            ecn: None,
            dst_ip: None,
        }
    }

    #[cfg(feature = "quic-transport")]
    fn drive_poll_recv(
        sock: &KnockFilterSocket,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> usize {
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        match sock.poll_recv(&mut cx, bufs, meta) {
            Poll::Ready(Ok(n)) => n,
            other => panic!("expected Ready(Ok), got {other:?}"),
        }
    }

    #[cfg(feature = "quic-transport")]
    #[test]
    fn filter_socket_consumes_knocks_and_admits() {
        let sk = signing_key(1);
        let gate = default_gate(&[(NODE_A, sk.clone())]);
        let src = addr(7001);
        let t = now();

        let knock = KnockFrame::sign(NODE_A, GATEWAY, t, [1; 8], &sk)
            .encode()
            .to_vec();
        let fake = Arc::new(FakeSocket::new(vec![
            (knock.clone(), src),                 // knock → consumed
            (vec![0xC0, 0x01, 0x02], src),        // QUIC bytes → allowed
            (vec![0xC0, 0x03, 0x04], addr(7002)), // unknocked src → dropped
        ]));
        let sock = KnockFilterSocket::new(fake, gate.clone());

        let mut bufs_owned: [[u8; 1500]; 3] = [[0u8; 1500]; 3];
        let mut meta = [make_meta(); 3];
        let mut bufs = {
            let [a, b, c] = &mut bufs_owned;
            [IoSliceMut::new(a), IoSliceMut::new(b), IoSliceMut::new(c)]
        };
        let n = drive_poll_recv(&sock, &mut bufs, &mut meta);

        // Only the admitted QUIC packet is visible to Quinn.
        assert_eq!(n, 1);
        assert_eq!(meta[0].addr, src);
        assert_eq!(&bufs_owned[1][..3], &[0xC0, 0x01, 0x02]);

        // The knock was consumed by the gate; the source is admitted.
        assert_eq!(gate.admitted_count(), 1);
    }

    #[cfg(feature = "quic-transport")]
    #[test]
    fn filter_socket_drops_unknocked_and_invalid() {
        let gate = default_gate(&[]);
        let fake = Arc::new(FakeSocket::new(vec![
            (vec![0xC0, 0x01], addr(7101)), // unknocked → dropped
            (vec![0x00], addr(7102)),       // junk → dropped
        ]));
        let sock = KnockFilterSocket::new(fake, gate.clone());

        let mut buf0 = [0u8; 1500];
        let mut bufs = [IoSliceMut::new(&mut buf0)];
        let mut meta = [make_meta()];
        let n = drive_poll_recv(&sock, &mut bufs, &mut meta);
        assert_eq!(n, 0, "nothing may reach Quinn");
        assert_eq!(gate.admitted_count(), 0);
    }

    /// Real loopback-UDP integration test: bind a std UdpSocket, wrap it
    /// in the quinn tokio runtime + KnockFilterSocket, and verify:
    /// 1. an unknocked UDP packet is silently dropped (receiver sees
    ///    nothing),
    /// 2. a valid signed knock is consumed (also invisible to the QUIC
    ///    reader) and admits the sender,
    /// 3. the next payload packet from the same sender IS delivered.
    #[cfg(feature = "quic-transport")]
    #[tokio::test(flavor = "current_thread")]
    async fn filter_socket_loopback_udp_end_to_end() {
        let sk = signing_key(1);
        let gate = default_gate(&[(NODE_A, sk.clone())]);

        // Plain UDP socket → quinn tokio async socket → knock filter.
        let std_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        std_sock.set_nonblocking(true).unwrap();
        let local = std_sock.local_addr().unwrap();
        let runtime = quinn::TokioRuntime;
        let inner = runtime.wrap_udp_socket(std_sock).unwrap();
        let sock = Arc::new(KnockFilterSocket::new(inner, gate.clone()));

        // A separate std socket plays the "peer".
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.connect(local).unwrap();

        // Helper: drive poll_recv with a real waker that yields to the
        // tokio reactor, so poll_recv_ready can register for wake-ups.
        async fn recv_one(sock: &KnockFilterSocket) -> (Vec<u8>, std::net::SocketAddr) {
            let mut buf = vec![0u8; 1500];
            let mut meta = [make_meta()];
            let waker = std::task::Waker::noop();
            let mut cx = Context::from_waker(waker);
            loop {
                if let Poll::Ready(Ok(1)) =
                    sock.poll_recv(&mut cx, &mut [IoSliceMut::new(&mut buf)], &mut meta)
                {
                    return (buf[..meta[0].len].to_vec(), meta[0].addr);
                }
                // Give the kernel a moment to deliver the datagram.
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }

        // 1. Unknocked payload: silently dropped, never reaches the reader.
        peer.send(&[0xDE, 0xAD, 0xBE, 0xEF]).unwrap();
        let recv = tokio::time::timeout(Duration::from_millis(300), recv_one(&sock)).await;
        // The unknocked packet must never surface: we must timeout.
        assert!(
            recv.is_err(),
            "unknocked datagram must be dropped, not delivered"
        );

        // 2. Valid signed knock: consumed by the gate, not delivered.
        let knock = KnockFrame::sign(NODE_A, GATEWAY, now(), [0x42; 8], &sk).encode();
        peer.send(&knock).unwrap();
        let knock_seen = tokio::time::timeout(Duration::from_millis(300), recv_one(&sock)).await;
        // The knock is consumed by the gate; we should also timeout here.
        assert!(knock_seen.is_err(), "knock datagram must not reach QUIC");

        // The gate admitted the peer.
        assert_eq!(
            gate.admitted_count(),
            1,
            "valid knock must admit the peer's address"
        );

        // 3. Next payload from the same peer IS delivered.
        peer.send(&[0xC0, 0x01, 0x02, 0x03]).unwrap();
        let (payload, src) = tokio::time::timeout(Duration::from_millis(1000), recv_one(&sock))
            .await
            .expect("admitted datagram must be delivered");
        assert_eq!(&payload, &[0xC0, 0x01, 0x02, 0x03]);
        assert_eq!(src, peer.local_addr().unwrap());
    }

    // ── CodeRabbit PR #173 fixes: unit tests ────────────────────────────

    /// FIX 1 (CodeRabbit): Replay triple tracking — same (node_id, nonce)
    /// at t=1000 and t=1001 must be tracked independently. Replaying
    /// t=1000 after t=1001 was accepted must STILL be rejected as Replay.
    #[test]
    fn replay_triple_tracked_independently_by_timestamp() {
        let sk = signing_key(1);
        let gate = default_gate(&[(NODE_A, sk.clone())]);
        let src = addr(8001);

        let node_id = NODE_A;
        let nonce = [0x42; 8];
        let t1 = 1000u64;
        let t2 = 1001u64;
        let inst = Instant::now();

        // First knock at t=1000
        let frame1 = KnockFrame::sign(node_id, GATEWAY, t1, nonce, &sk);
        let d1 = gate.process_datagram(src, &frame1.encode(), t1, inst);
        assert_eq!(d1, KnockDecision::AdmitKnock { node_id });

        // Second knock at t=1001 with same nonce (legitimate re-knock)
        let frame2 = KnockFrame::sign(node_id, GATEWAY, t2, nonce, &sk);
        let d2 = gate.process_datagram(src, &frame2.encode(), t2, inst);
        assert_eq!(d2, KnockDecision::AdmitKnock { node_id });

        // Replay of t=1000 must STILL be rejected, even though t=1001 was
        // accepted in between. The old (node_id, nonce) key would have
        // overwritten t=1000 with t=1001, allowing the replay.
        let d3 = gate.process_datagram(src, &frame1.encode(), t1, inst);
        assert_eq!(
            d3,
            KnockDecision::Drop(DropReason::Replay),
            "replay of (node, nonce, t1) must be caught even after (node, nonce, t2) was seen"
        );
    }

    /// FIX 2 (CodeRabbit, MAJOR): When compacting bufs+meta in poll_recv,
    /// BOTH the meta entry AND the payload bytes must move together. If
    /// bufs[0] is dropped and bufs[1] is allowed, bufs[0] must receive
    /// bufs[1]'s exact payload bytes (not the dropped entry's bytes).
    #[cfg(feature = "quic-transport")]
    #[test]
    fn poll_recv_compacts_payload_bytes_with_meta() {
        let sk = signing_key(1);
        let gate = default_gate(&[(NODE_A, sk.clone())]);
        let src_admitted = addr(8002);
        let src_dropped = addr(8003);
        let t = now();

        // First: admit src_admitted with a knock
        let knock = KnockFrame::sign(NODE_A, GATEWAY, t, [1; 8], &sk)
            .encode()
            .to_vec();

        // Queue: [knock (consumed), unadmitted traffic (dropped), admitted traffic (kept)]
        let fake = Arc::new(FakeSocket::new(vec![
            (knock, src_admitted),                        // consumed
            (vec![0xDE, 0xAD, 0xBE, 0xEF], src_dropped),  // dropped (unknocked)
            (vec![0xC0, 0x01, 0x02, 0x03], src_admitted), // kept (admitted)
        ]));
        let sock = KnockFilterSocket::new(fake, gate.clone());

        let mut bufs_owned: [[u8; 1500]; 3] = [[0u8; 1500]; 3];
        let mut meta = [make_meta(); 3];
        let mut bufs = {
            let [a, b, c] = &mut bufs_owned;
            [IoSliceMut::new(a), IoSliceMut::new(b), IoSliceMut::new(c)]
        };
        let n = drive_poll_recv(&sock, &mut bufs, &mut meta);

        // Only the admitted packet is visible to Quinn
        assert_eq!(n, 1);
        assert_eq!(meta[0].addr, src_admitted);
        assert_eq!(meta[0].len, 4);

        // CRITICAL: bufs[0] must contain the KEPT entry's bytes, not the
        // dropped entry's bytes. The old code would have moved only the meta
        // and left bufs[0] with the dropped entry's payload.
        assert_eq!(
            &bufs_owned[0][..4],
            &[0xC0, 0x01, 0x02, 0x03],
            "bufs[0] must contain the kept entry's payload bytes"
        );
    }

    /// FIX 3 (CodeRabbit): Empty datagrams from unadmitted sources must be
    /// dropped by the admission gate, not passed through harmlessly.
    #[cfg(feature = "quic-transport")]
    #[test]
    fn empty_datagram_from_unadmitted_source_dropped() {
        let gate = default_gate(&[]);
        let src = addr(8004);

        // Queue: empty datagram from unadmitted source
        let fake = Arc::new(FakeSocket::new(vec![
            (vec![], src), // empty, unadmitted
        ]));
        let sock = KnockFilterSocket::new(fake, gate.clone());

        let mut buf0 = [0u8; 1500];
        let mut bufs = [IoSliceMut::new(&mut buf0)];
        let mut meta = [make_meta()];
        let n = drive_poll_recv(&sock, &mut bufs, &mut meta);

        // Empty datagram from unadmitted source must be dropped
        assert_eq!(
            n, 0,
            "empty datagram from unadmitted source must be dropped"
        );
        assert_eq!(gate.admitted_count(), 0);
    }

    /// FIX 4 (CodeRabbit): A GRO-coalesced buffer (`stride < len`) packs
    /// several datagrams into one buffer slot. Each stride-sized segment
    /// must be classified independently: a knock-shaped segment is consumed
    /// (never forwarded to QUIC), unadmitted-source segments are dropped,
    /// admitted segments are kept and compacted to the front (`meta[i].len`
    /// updated; whole entry dropped when no segment is kept).
    #[cfg(feature = "quic-transport")]
    #[test]
    fn strided_buffer_classifies_each_segment_independently() {
        let sk = signing_key(1);
        let gate = default_gate(&[(NODE_A, sk.clone())]);
        let src_admitted = addr(8005);
        let src_unadmitted = addr(8006);
        let t = now();
        let inst = Instant::now();

        // Pre-admit src_admitted with a standalone knock datagram.
        let knock = KnockFrame::sign(NODE_A, GATEWAY, t, [2; 8], &sk);
        assert_eq!(
            gate.process_datagram(src_admitted, &knock.encode(), t, inst),
            KnockDecision::AdmitKnock { node_id: NODE_A }
        );

        // Coalesced buffer with stride=116 (KNOCK_FRAME_LEN): the knock is a
        // full-stride segment, followed by two shorter traffic segments.
        // Segments: [knock (consumed), traffic1 6B (kept), traffic2 10B (kept)].
        let stride = KNOCK_FRAME_LEN;
        let mut buffer = Vec::new();
        let knock_seg = KnockFrame::sign(NODE_A, GATEWAY, t, [3; 8], &sk).encode();
        buffer.extend_from_slice(&knock_seg); // [0..116] knock-shaped → consumed
        buffer.extend_from_slice(&[0xC0, 0x01, 0x02, 0x03, 0xC0, 0x02]); // [116..122] kept
        buffer.extend_from_slice(&[0xC0, 0x03, 0x04, 0x05, 0xC0, 0x04, 0xC0, 0x05, 0xC0, 0x06]); // [122..132] kept
        let total_len = buffer.len();
        assert_eq!(total_len, 132);

        let fake = Arc::new(StridedFakeSocket::new(
            buffer,
            src_admitted,
            total_len,
            stride,
        ));
        let sock = KnockFilterSocket::new(fake, gate.clone());

        let mut buf0 = [0u8; 1500];
        let mut bufs = [IoSliceMut::new(&mut buf0)];
        let mut meta = [make_meta()];

        let n = drive_poll_recv(&sock, &mut bufs, &mut meta);

        // One buffer retained: the knock-shaped segment was consumed by the
        // gate and the two admitted traffic segments were compacted to the
        // front (16 bytes total).
        assert_eq!(n, 1, "coalesced buffer retained");
        assert_eq!(meta[0].len, 16, "116 consumed + 6 + 10 kept");
        // CRITICAL: With stride=116 and total=132, we have 2 segments: [0..116]
        // (knock, consumed) and [116..132] (16 bytes, kept as one segment).
        // After compaction, kept_segments=1 (the 16-byte segment), so stride
        // should be reset to 16. This is the single-segment case.
        assert_eq!(
            meta[0].stride, 16,
            "single kept segment: stride reset to len"
        );
        assert_eq!(meta[0].addr, src_admitted);
        assert_eq!(
            &buf0[..16],
            &[
                0xC0, 0x01, 0x02, 0x03, 0xC0, 0x02, // first kept segment
                0xC0, 0x03, 0x04, 0x05, 0xC0, 0x04, 0xC0, 0x05, 0xC0,
                0x06, // second kept segment
            ]
        );

        // A second coalesced buffer where EVERY segment is from an unadmitted
        // source must vanish entirely (n=0).
        let mut buffer2 = Vec::new();
        buffer2.extend_from_slice(&[0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11]);
        buffer2.extend_from_slice(&[0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22]);
        let total2 = buffer2.len();
        let fake2 = Arc::new(StridedFakeSocket::new(buffer2, src_unadmitted, total2, 8));
        let sock2 = KnockFilterSocket::new(fake2, gate.clone());
        let mut buf1 = [0u8; 1500];
        let mut bufs1 = [IoSliceMut::new(&mut buf1)];
        let mut meta1 = [make_meta()];
        let n1 = drive_poll_recv(&sock2, &mut bufs1, &mut meta1);
        assert_eq!(n1, 0, "buffer with zero admitted segments is dropped whole");

        // CRITICAL TEST: Multiple kept segments preserve original stride.
        // Create a coalesced buffer with stride=8 where ALL segments are
        // admitted traffic (no knock). After compaction, we should have 2 kept
        // segments (16 bytes total), and the stride should be preserved at 8
        // (NOT reset to 16) so Quinn can split the buffer into two 8-byte
        // datagrams.
        let mut buffer3 = Vec::new();
        // Two 8-byte segments from the admitted source
        buffer3.extend_from_slice(&[0xC0, 0x01, 0x02, 0x03, 0xC0, 0x02, 0x00, 0x00]);
        buffer3.extend_from_slice(&[0xC0, 0x03, 0x04, 0x05, 0xC0, 0x04, 0x00, 0x00]);
        let total3 = buffer3.len();
        assert_eq!(total3, 16);

        let fake3 = Arc::new(StridedFakeSocket::new(buffer3, src_admitted, total3, 8));
        let sock3 = KnockFilterSocket::new(fake3, gate.clone());
        let mut buf2 = [0u8; 1500];
        let mut bufs2 = [IoSliceMut::new(&mut buf2)];
        let mut meta2 = [make_meta()];
        let n2 = drive_poll_recv(&sock3, &mut bufs2, &mut meta2);

        assert_eq!(n2, 1, "coalesced buffer with 2 kept segments retained");
        assert_eq!(meta2[0].len, 16, "both 8-byte segments kept");
        // THE KEY ASSERTION: stride must be preserved at 8, NOT reset to 16.
        // Quinn needs stride=8 to split the 16-byte buffer into two 8-byte datagrams.
        assert_eq!(
            meta2[0].stride, 8,
            "stride preserved at original 8 for 2 kept segments (NOT reset to 16)"
        );
        assert_eq!(meta2[0].addr, src_admitted);
        assert_eq!(
            &buf2[..16],
            &[
                0xC0, 0x01, 0x02, 0x03, 0xC0, 0x02, 0x00, 0x00, // first segment
                0xC0, 0x03, 0x04, 0x05, 0xC0, 0x04, 0x00, 0x00, // second segment
            ]
        );
    }

    /// FakeSocket that delivers a single strided buffer
    #[cfg(feature = "quic-transport")]
    #[derive(Debug)]
    struct StridedFakeSocket {
        buffer: Vec<u8>,
        src: SocketAddr,
        total_len: usize,
        stride: usize,
    }

    #[cfg(feature = "quic-transport")]
    impl StridedFakeSocket {
        fn new(buffer: Vec<u8>, src: SocketAddr, total_len: usize, stride: usize) -> Self {
            Self {
                buffer,
                src,
                total_len,
                stride,
            }
        }
    }

    #[cfg(feature = "quic-transport")]
    impl AsyncUdpSocket for StridedFakeSocket {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            unimplemented!("write path not exercised")
        }

        fn try_send(&self, _transmit: &Transmit) -> io::Result<()> {
            unimplemented!("write path not exercised")
        }

        fn poll_recv(
            &self,
            _cx: &mut Context<'_>,
            bufs: &mut [IoSliceMut<'_>],
            meta: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            if bufs.is_empty() || meta.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let len = self.total_len.min(bufs[0].len());
            bufs[0][..len].copy_from_slice(&self.buffer[..len]);
            meta[0] = RecvMeta {
                addr: self.src,
                len,
                stride: self.stride,
                ecn: None,
                dst_ip: None,
            };
            Poll::Ready(Ok(1))
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok("127.0.0.1:0".parse().unwrap())
        }
    }
}

#[cfg(test)]
mod const_safety {
    // Compile-time sanity checks on the wire contract.
    #[test]
    fn frame_len_is_116() {
        assert_eq!(super::KNOCK_FRAME_LEN, 116);
    }

    #[test]
    fn domain_separator_is_stable() {
        assert_eq!(super::KNOCK_DOMAIN, b"ztlp-knock-v1");
    }
}
