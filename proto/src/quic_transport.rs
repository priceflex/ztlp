//! Experimental QUIC transport scaffold (Phase 0).
//!
//! This module is **intentionally empty of working logic**. It exists so
//! the new transport layer has a stable home in the crate while the
//! existing hand-rolled UDP stack (`mux.rs`, `send_controller.rs`,
//! `congestion.rs`, ...) keeps the tree running.
//!
//! See `docs/architecture/quic-noise-handshake.md` for the full design.
//!
//! # Why feature-gated
//!
//! `quinn`, `quinn-proto`, and `rustls` together pull in ~200k LOC of
//! transitive dependencies. We do not want default builds — especially
//! the iOS Network Extension build — paying that cost until the
//! implementation is real. Build with:
//!
//!   cargo build --features quic-transport
//!
//! to opt in. The iOS NE build will use `--features
//! ios-sync,quic-transport` once Phase 4 lands; until then `ios-sync`
//! continues to compile without this module.
//!
//! # Two backends, one feature flag
//!
//! - `quinn::Endpoint` (tokio-backed) — used on Gateway/Relay/macOS.
//!   Only compiled when both `quic-transport` AND `tokio-runtime` are on.
//! - `quinn-proto` sans-io state machine — used by iOS NE.
//!   Compiled whenever `quic-transport` is on.
//!
//! # ALPN
//!
//! Reserved: `ztlp/1`. Stored as a const so all call sites agree.

#![cfg(feature = "quic-transport")]

/// ALPN identifier advertised in QUIC `Initial` packets.
///
/// Distinct ALPN values let us run multiple QUIC-based protocols on
/// the same UDP port without collision and give middleboxes a clean
/// signal that this is ZTLP traffic, not generic HTTP/3.
pub const ZTLP_ALPN: &[u8] = b"ztlp/1";

/// Magic byte prefix on stream-0 control frames.
///
/// `0xZ1` (= `0x5A`, ASCII 'Z') marks a handshake-version-1 frame.
/// Range `0xZ2..=0xZF` is reserved for future stream-0 control
/// messages (rekey, keepalive, graceful close, etc.). Keeping this
/// const centralises the wire-format authority — never hard-code
/// the byte elsewhere.
pub const STREAM0_MAGIC_V1: u8 = b'Z';

/// Errors produced by the QUIC transport scaffold.
///
/// Every variant is a *placeholder* in Phase 0. Real error taxonomy
/// will be defined in Phase 1 once the endpoint is wired.
#[derive(Debug, thiserror::Error)]
pub enum QuicTransportError {
    /// The caller invoked a code path that has not been implemented yet.
    #[error("QUIC transport phase {phase} not yet implemented: {what}")]
    NotImplemented { phase: u8, what: &'static str },

    #[error("endpoint error: {0}")]
    Endpoint(#[from] std::io::Error),

    #[error("connect error: {0}")]
    Connect(String),

    #[error("connection error: {0}")]
    Connection(String),

    #[error("read error: {0}")]
    Read(String),

    #[error("read exact error: {0}")]
    ReadExact(String),

    #[error("write error: {0}")]
    Write(String),

    #[error("bad magic: expected {expected:#04x}, got {got:#04x}")]
    BadMagic { expected: u8, got: u8 },

    #[error("frame too large: {sz}")]
    FrameTooLarge { sz: usize },

    #[error("handshake error: {0}")]
    Handshake(String),
}

impl From<quinn::ConnectError> for QuicTransportError {
    fn from(e: quinn::ConnectError) -> Self {
        QuicTransportError::Connect(e.to_string())
    }
}
impl From<quinn::ConnectionError> for QuicTransportError {
    fn from(e: quinn::ConnectionError) -> Self {
        QuicTransportError::Connection(e.to_string())
    }
}
impl From<quinn::ReadError> for QuicTransportError {
    fn from(e: quinn::ReadError) -> Self {
        QuicTransportError::Read(e.to_string())
    }
}
impl From<quinn::ReadExactError> for QuicTransportError {
    fn from(e: quinn::ReadExactError) -> Self {
        QuicTransportError::ReadExact(e.to_string())
    }
}
impl From<quinn::WriteError> for QuicTransportError {
    fn from(e: quinn::WriteError) -> Self {
        QuicTransportError::Write(e.to_string())
    }
}
impl From<crate::error::HandshakeError> for QuicTransportError {
    fn from(e: crate::error::HandshakeError) -> Self {
        QuicTransportError::Handshake(e.to_string())
    }
}

/// Sans-io QUIC endpoint configuration shared by both backends.
///
/// Phase 0: the struct exists so callers can be wired up against a
/// stable type. Fields will grow in Phase 1 (peer auth keys, ALPN
/// list, transport params) and Phase 4 (iOS-specific tuning).
#[derive(Debug, Clone)]
pub struct QuicEndpointConfig {
    /// Bind address for the underlying UDP socket.
    ///
    /// `None` means "let the OS choose" (used by client-mode
    /// connections that don't accept inbound). Servers must set this.
    pub bind: Option<std::net::SocketAddr>,
    /// ALPN values to advertise. Defaults to `[ZTLP_ALPN]`.
    pub alpn: Vec<Vec<u8>>,
    /// Optional override for Quinn's `max_idle_timeout`. v0.29.3 sets a
    /// 60s default on both client and server so a brief packet-loss window
    /// or a relay-side ETS GC tick doesn't immediately tear down a tunnel.
    /// Quinn's own default is 30s; the ZTLP relay's α-path adds an extra
    /// RTT + UDP loss surface, so we want headroom.
    pub max_idle_timeout_ms: Option<u32>,
    /// Optional override for Quinn's `keep_alive_interval`. v0.29.3 sets a
    /// 15s default so an idle tunnel still emits keepalive packets through
    /// the relay (which both refreshes the relay's `{:client_map, ...}`
    /// inserted_at and prevents the gateway from dropping the connection
    /// on idle).
    pub keep_alive_interval_ms: Option<u32>,
    /// Flow-control windows (receive and send buffers). The default is the
    /// desktop/server profile; a memory-constrained host (the iOS Network
    /// Extension, 50 MiB hard limit) dials with [`TransportWindows::MOBILE`].
    pub windows: TransportWindows,
}

/// QUIC flow-control windows for one endpoint.
///
/// These bound how much data quinn buffers per stream and per connection:
/// a slow local reader fills its stream receive window, parallel uploads
/// fill the send window. On the desktop the generous values keep large
/// transfers in flight through a relay; inside an iOS Network Extension the
/// same values put the process over its 50 MiB limit (measured: ~100 MB
/// with 20 slow readers), hence the second profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportWindows {
    /// Per-stream receive window in bytes.
    pub stream_receive_window: u32,
    /// Connection-level receive window in bytes (sum over all streams).
    pub receive_window: u32,
    /// Connection-level send window in bytes; `None` keeps quinn's default.
    pub send_window: Option<u64>,
}

impl TransportWindows {
    /// Desktop/server values (unchanged since the v0.35 throughput fix):
    /// 4 MiB per stream, 16 MiB per connection, quinn's default send window.
    pub const DESKTOP: Self = Self {
        stream_receive_window: 4 * 1024 * 1024,
        receive_window: 16 * 1024 * 1024,
        send_window: None,
    };

    /// Mobile values: 256 KiB per stream, 8 MiB per connection, 256 KiB send
    /// window. Measured peak ~25 MB under 30 parallel 20 MB uploads plus 20
    /// parallel 20 MB downloads on one shared connection, with no
    /// throughput loss on a LAN.
    pub const MOBILE: Self = Self {
        stream_receive_window: 256 * 1024,
        receive_window: 8 * 1024 * 1024,
        send_window: Some(256 * 1024),
    };
}

impl Default for TransportWindows {
    fn default() -> Self {
        Self::DESKTOP
    }
}

impl Default for QuicEndpointConfig {
    fn default() -> Self {
        Self {
            bind: None,
            alpn: vec![ZTLP_ALPN.to_vec()],
            // 60s idle timeout — long enough to survive a relay sweeper tick
            // (60s) plus jitter, short enough that a truly-dead client doesn't
            // hold a gateway slot forever.
            max_idle_timeout_ms: Some(60_000),
            // 15s keepalive — well under the 60s idle timeout. Picks up after
            // any natural traffic gap (e.g. user-initiated curl through the
            // local-forward) without flooding the relay.
            keep_alive_interval_ms: Some(15_000),
            windows: TransportWindows::default(),
        }
    }
}

// ─── Tokio-backed endpoint (server/desktop) ───────────────────────────────
//
// Only compiled when both `quic-transport` and `tokio-runtime` are on.
// iOS NE builds (`ios-sync`) skip this entire block.

// ---------------------------------------------------------------------------
// Relay-routable client connection IDs (2026-10-20)
// ---------------------------------------------------------------------------
//
// A relay that fronts a NAT'd gateway receives every gateway->client packet
// from the same gateway address, so it must route replies by the QUIC
// Destination Connection ID. quinn servers switch to a fresh client-issued
// CID as soon as the client's first NEW_CONNECTION_ID frame arrives; that
// frame is encrypted, so the relay cannot learn the new CID. Giving every CID
// issued by one client endpoint the same random prefix lets the relay learn
// `prefix -> client address` from the client's Initial (cleartext SCID) and
// keep routing after the switch. One endpoint == one UDP socket == one relay
// client address, so the endpoint is exactly the right granularity.
//
// Trade-off: CIDs of one endpoint are linkable by an on-path observer through
// the prefix. They already share the endpoint's UDP 4-tuple, and ZTLP clients
// do not migrate, so this costs no unlinkability we actually had.

/// Length of the per-endpoint routing prefix at the start of every client CID.
pub const RELAY_CID_PREFIX_LEN: usize = 4;
/// Total client CID length (prefix + random). quinn's default is also 8.
pub const RELAY_CID_LEN: usize = 8;

/// [`quinn_proto::ConnectionIdGenerator`] that stamps a fixed random prefix
/// on every CID it issues. See the module comment above.
#[derive(Debug, Clone, Copy)]
pub struct RelayRoutableCidGenerator {
    prefix: [u8; RELAY_CID_PREFIX_LEN],
}

impl RelayRoutableCidGenerator {
    /// New generator with a fresh random prefix.
    pub fn new() -> Self {
        Self {
            prefix: rand::random(),
        }
    }

    /// The routing prefix shared by every CID this generator issues.
    pub fn prefix(&self) -> [u8; RELAY_CID_PREFIX_LEN] {
        self.prefix
    }
}

impl Default for RelayRoutableCidGenerator {
    fn default() -> Self {
        Self::new()
    }
}

impl quinn_proto::ConnectionIdGenerator for RelayRoutableCidGenerator {
    fn generate_cid(&mut self) -> quinn_proto::ConnectionId {
        let mut bytes = [0u8; RELAY_CID_LEN];
        bytes[..RELAY_CID_PREFIX_LEN].copy_from_slice(&self.prefix);
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut bytes[RELAY_CID_PREFIX_LEN..]);
        quinn_proto::ConnectionId::new(&bytes)
    }

    fn cid_len(&self) -> usize {
        RELAY_CID_LEN
    }

    fn cid_lifetime(&self) -> Option<std::time::Duration> {
        None
    }
}

/// `quinn::EndpointConfig` for every ZTLP **client** endpoint: default config
/// plus [`RelayRoutableCidGenerator`]. quinn calls the factory once per
/// endpoint, so each endpoint gets its own prefix.
pub fn client_endpoint_config() -> quinn::EndpointConfig {
    let mut cfg = quinn::EndpointConfig::default();
    cfg.cid_generator(|| -> Box<dyn quinn_proto::ConnectionIdGenerator> {
        Box::new(RelayRoutableCidGenerator::new())
    });
    cfg
}

#[cfg(feature = "tokio-runtime")]
/// What the name server said about the gateway being dialed
/// (NS-anchored gateway trust, plan section 3.3).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum RecordState {
    /// No NS record consulted (static target, legacy caller).
    #[default]
    None,
    /// The NS answered, but the answer did not verify (legacy device only;
    /// a strict device never gets this far with an unverified answer).
    Unverified,
    /// The SVC/KEY record verified against a trusted NS key and is
    /// unexpired. `fp` is its `quic_cert_sha256` (lowercase hex), absent
    /// for gateways that predate publishing it.
    Verified { fp: Option<String> },
}

/// Everything the QUIC client needs to judge the gateway's certificate.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CertExpectation {
    pub record: RecordState,
    /// The device trusts a name-server key for this name's zone. Derived
    /// from `ns_trust.toml`, never configured: a strict device has no
    /// fallback to TOFU pins for an unverified answer.
    pub strict: bool,
}

/// Outcome of [`decide_cert`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertDecision {
    /// Accept the certificate. `write_pin`: store it as the TOFU pin
    /// (legacy paths only; NS-backed accepts never touch pin files).
    Accept {
        write_pin: bool,
        ns_backed: bool,
    },
    Reject(CertReject),
}

/// Why a certificate was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertReject {
    /// NS-signed fingerprint differs from the presented cert. The caller
    /// re-resolves once (the gateway may have restarted with a new cert and
    /// re-registered) before failing.
    NsMismatch { expected: String },
    /// Strict device, NS answer missing or not verified.
    UnverifiedAnswer,
    /// Legacy TOFU pin mismatch.
    LegacyPinMismatch { pinned: String },
}

/// Marker embedded in rejection messages so callers can recognise an
/// NS fingerprint mismatch through quinn's error chain.
pub const NS_MISMATCH_MARKER: &str = "[ztlp-ns-cert-mismatch]";
/// Marker for a peer that did not present the certificate the device
/// already trusts for it (v0.37.2, `connect_with_socket_trusting`).
pub const TRUSTED_MISMATCH_MARKER: &str = "[ztlp-trusted-cert-mismatch]";
/// Marker for a strict device refusing an unverified answer.
pub const UNVERIFIED_MARKER: &str = "[ztlp-ns-unverified]";

/// Plan table 3.3, as a pure function. `presented` and the expected
/// fingerprints are hex SHA-256 (compared case-insensitively).
pub fn decide_cert(
    expect: &CertExpectation,
    presented: &str,
    cached_pin: Option<&str>,
) -> CertDecision {
    let legacy = |cached_pin: Option<&str>| match cached_pin {
        None => CertDecision::Accept {
            write_pin: true,
            ns_backed: false,
        },
        Some(p) if p.trim().eq_ignore_ascii_case(presented) => CertDecision::Accept {
            write_pin: false,
            ns_backed: false,
        },
        Some(p) => CertDecision::Reject(CertReject::LegacyPinMismatch {
            pinned: p.trim().to_string(),
        }),
    };
    match &expect.record {
        RecordState::Verified { fp: Some(fp) } => {
            if fp.trim().eq_ignore_ascii_case(presented) {
                CertDecision::Accept {
                    write_pin: false,
                    ns_backed: true,
                }
            } else {
                CertDecision::Reject(CertReject::NsMismatch {
                    expected: fp.trim().to_ascii_lowercase(),
                })
            }
        }
        // Verified record from a gateway that does not publish a
        // fingerprint yet (plan 3.5 interim): the TLS signature check still
        // proves key possession; the legacy pin acts as a cache.
        RecordState::Verified { fp: None } => legacy(cached_pin),
        RecordState::Unverified | RecordState::None if expect.strict => {
            CertDecision::Reject(CertReject::UnverifiedAnswer)
        }
        RecordState::Unverified | RecordState::None => legacy(cached_pin),
    }
}

/// The `reason` field of the SEC-9 TOFU fallback warning on the
/// [`decide_cert`](super::decide_cert) accept path. Pure so it is unit-testable
/// without emitting a log line.
///
/// * `!write_pin` — a pin already matched the certificate; nothing was written.
/// * `write_pin && write_ok` — first use, and the pin is now on disk.
/// * `write_pin && !write_ok` — first use, but persistence FAILED; the
///   certificate is still accepted, yet no pin was stored, so the reason must
///   not claim `first_use_pinned_now` (SEC-9 CodeRabbit review: a first-use
///   accept is never reported as pinned before the write succeeds).
fn tofu_fallback_reason(write_pin: bool, write_ok: bool) -> &'static str {
    if !write_pin {
        "existing_pin_matched"
    } else if write_ok {
        "first_use_pinned_now"
    } else {
        "first_use_pin_write_failed"
    }
}

/// The `pin_written` field of the SEC-9 TOFU fallback warning: `true` ONLY
/// when a pin file was actually WRITTEN on this accept.
///
/// * `!write_pin` — the stored pin already matched the certificate; no write
///   was attempted, so `false` (CodeRabbit PR #165 review: an existing-pin
///   match performs no write and must not report `pin_written=true`).
/// * `write_pin && write_ok` — first use, and the pin is now on disk.
/// * `write_pin && !write_ok` — persistence was attempted and FAILED; no pin
///   was stored, so `false`.
fn tofu_pin_written(write_pin: bool, write_ok: bool) -> bool {
    write_pin && write_ok
}

/// The `reason` field of the SEC-9 TOFU fallback warning on the
/// `trusted_fp` accept path (`connect_with_socket_trusting`): the caller
/// pre-trusted this exact fingerprint, but there is still no NS-anchored
/// certificate binding behind the accept, so it is logged too.
fn trusted_fp_fallback_reason(already_pinned: bool, write_ok: bool) -> &'static str {
    if already_pinned {
        "trusted_fp_matched"
    } else if write_ok {
        "trusted_fp_pinned_now"
    } else {
        "trusted_fp_pin_write_failed"
    }
}

/// The `pin_written` field of the SEC-9 TOFU fallback warning on the
/// `trusted_fp` accept path: `true` only when `persist_tofu_pin` actually
/// wrote the pin file. A `trusted_fp_matched` accept performs no write
/// (`already_pinned` skips `persist_tofu_pin`), so `pin_written` is `false`
/// there (CodeRabbit PR #165 review).
fn trusted_fp_pin_written(already_pinned: bool, write_ok: bool) -> bool {
    !already_pinned && write_ok
}

/// Best-effort persist of an accepted fingerprint into the TOFU pin store.
/// Creates the pin directory if needed, then writes the fingerprint. `Ok(())`
/// means the pin file is now on disk. Acceptance of the certificate is NOT
/// gated on this (it is best-effort); the `Result` only feeds the SEC-9
/// warning `reason` / `pin_written` fields.
fn persist_tofu_pin(path: &std::path::Path, fingerprint: &str) -> Result<(), std::io::Error> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let lock_path = path.with_file_name(".pin.lock");
    // Non-blocking lock so best-effort trusted-pin refreshes never stall the
    // synchronous rustls verifier thread (or a single-threaded runtime) while
    // still serializing with `persist_first_pin`.
    let _lock = match PinFileLock::try_acquire(&lock_path) {
        Ok(lock) => lock,
        Err(PinLockError::Contended) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                format!("pin lock {} is busy", lock_path.display()),
            ));
        }
        Err(PinLockError::OpenFailed(e)) => return Err(e),
    };
    publish_pin(path, fingerprint, |tmp| std::fs::rename(tmp, path))
}

/// Outcome of [`persist_first_pin`].
#[derive(Debug, PartialEq, Eq)]
enum FirstPinOutcome {
    /// We wrote the pin (first writer).
    Written,
    /// Another process or thread already published a complete pin.
    Existing(String),
    /// Could not open or write to the pin directory (best-effort persistence
    /// failure: caller may still accept on first use, with `pin_written=false`).
    WriteFailed,
    /// Lock contention timed out or re-reading the pin under the lock failed.
    /// Caller MUST refuse the certificate (fail closed) because a competing
    /// winner may already exist.
    Unverifiable(String),
}

#[derive(Debug)]
enum PinLockError {
    Contended,
    OpenFailed(std::io::Error),
}

/// Cross-process exclusive lock on `<pin_dir>/.pin.lock`.
/// Self-contained on Unix (`libc::flock`) so `ios-sync` / iOS builds compile
/// without `identity_store`.
struct PinFileLock {
    #[cfg(unix)]
    file: std::fs::File,
    #[cfg(all(windows, not(feature = "ios-sync")))]
    _inner: crate::identity_store::IdentityFileLock,
}

impl PinFileLock {
    fn try_acquire(path: &std::path::Path) -> Result<Self, PinLockError> {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(path)
                .map_err(PinLockError::OpenFailed)?;
            #[allow(unsafe_code)]
            let ret = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if ret != 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || matches!(err.raw_os_error(), Some(libc::EWOULDBLOCK | libc::EAGAIN))
                {
                    return Err(PinLockError::Contended);
                }
                return Err(PinLockError::OpenFailed(err));
            }
            Ok(Self { file })
        }
        #[cfg(all(windows, not(feature = "ios-sync")))]
        {
            match crate::identity_store::IdentityFileLock::acquire(path) {
                Ok(inner) => Ok(Self { _inner: inner }),
                Err(crate::error::IdentityError::InvalidKey(_)) => Err(PinLockError::Contended),
                Err(crate::error::IdentityError::Io(e)) => Err(PinLockError::OpenFailed(e)),
                Err(e) => Err(PinLockError::OpenFailed(std::io::Error::other(
                    e.to_string(),
                ))),
            }
        }
        #[cfg(not(any(unix, all(windows, not(feature = "ios-sync")))))]
        {
            let _ = path;
            Ok(Self {})
        }
    }
}

#[cfg(unix)]
impl Drop for PinFileLock {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        #[allow(unsafe_code)]
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

/// Like [`persist_tofu_pin`], but never replaces a pin another process wrote
/// first: returns [`FirstPinOutcome::Existing`] instead. A blank file is filled
/// in. Serialized across processes via `<pin_dir>/.pin.lock`.
fn persist_first_pin(path: &std::path::Path, fingerprint: &str) -> FirstPinOutcome {
    // A competing publisher only holds `.pin.lock` for one temp-file write +
    // rename (~1 ms). Keep the retry budget short so the synchronous rustls
    // verifier thread never stalls for seconds under contention.
    persist_first_pin_with_timeout(path, fingerprint, std::time::Duration::from_millis(250))
}

fn is_unwritable_dir_error(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::NotFound
    ) || matches!(
        e.raw_os_error(),
        Some(libc::EROFS) | Some(libc::EACCES) | Some(libc::EPERM)
    )
}

fn persist_first_pin_with_timeout(
    path: &std::path::Path,
    fingerprint: &str,
    timeout: std::time::Duration,
) -> FirstPinOutcome {
    if let Some(parent) = path.parent() {
        if let Err(e) = std::fs::create_dir_all(parent) {
            return if is_unwritable_dir_error(&e) {
                FirstPinOutcome::WriteFailed
            } else {
                FirstPinOutcome::Unverifiable(format!(
                    "cannot create pin directory {}: {e}",
                    parent.display()
                ))
            };
        }
    }
    let lock_path = path.with_file_name(".pin.lock");
    let deadline = std::time::Instant::now() + timeout;
    let _lock = loop {
        match PinFileLock::try_acquire(&lock_path) {
            Ok(lock) => break lock,
            Err(PinLockError::Contended) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            Err(PinLockError::Contended) => {
                return FirstPinOutcome::Unverifiable(format!(
                    "timed out waiting for pin lock {}",
                    lock_path.display()
                ));
            }
            Err(PinLockError::OpenFailed(e)) => {
                // Re-read the pin before deciding so a concurrently published
                // mismatch is never bypassed; only degrade to best-effort
                // `WriteFailed` when the lock file does not exist and the
                // directory itself is unwritable. An existing inaccessible lock
                // file (e.g. root-owned) fails closed.
                let lock_missing = matches!(
                    std::fs::symlink_metadata(&lock_path),
                    Err(m) if m.kind() == std::io::ErrorKind::NotFound
                );
                match read_pin(path) {
                    Ok(Some(existing)) => return FirstPinOutcome::Existing(existing),
                    Ok(None) if lock_missing && is_unwritable_dir_error(&e) => {
                        return FirstPinOutcome::WriteFailed;
                    }
                    Ok(None) => {
                        return FirstPinOutcome::Unverifiable(format!(
                            "cannot open pin lock {}: {e}",
                            lock_path.display()
                        ));
                    }
                    Err(read_err) => {
                        return FirstPinOutcome::Unverifiable(format!(
                            "cannot open pin lock {} ({e}) or read pin {}: {read_err}",
                            lock_path.display(),
                            path.display()
                        ));
                    }
                }
            }
        }
    };
    match read_pin(path) {
        Ok(Some(existing)) => return FirstPinOutcome::Existing(existing),
        Ok(None) => {}
        Err(e) => {
            return FirstPinOutcome::Unverifiable(format!(
                "cannot read pin {} under lock: {e}",
                path.display()
            ));
        }
    }
    match publish_pin(path, fingerprint, |tmp| std::fs::rename(tmp, path)) {
        Ok(()) => FirstPinOutcome::Written,
        Err(_) => FirstPinOutcome::WriteFailed,
    }
}

/// Write a complete pin to a temporary file and let `publish` put it at `path`.
///
/// Connections to the same server run at the same time. Writing in place would
/// let one read the pin while it is still empty and refuse the server.
fn publish_pin(
    path: &std::path::Path,
    fingerprint: &str,
    publish: impl FnOnce(&std::path::Path) -> Result<(), std::io::Error>,
) -> Result<(), std::io::Error> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_file_name(format!(".pin-{:016x}.tmp", rand::random::<u64>()));
    let write = || {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        file.write_all(fingerprint.as_bytes())?;
        file.sync_all()?;
        drop(file);
        publish(&tmp)
    };
    let result = write();
    // Gone already after a rename.
    let _ = std::fs::remove_file(&tmp);
    // Best effort: without it a crash can lose the pin, which only means the
    // next connection is a first use again.
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        let _ = std::fs::File::open(parent).and_then(|dir| dir.sync_all());
    }
    result
}

/// Read a pin: trimmed and lowercased, `None` when absent or blank. Any other
/// failure is an error, so an unreadable pin is never mistaken for no pin.
fn read_pin(path: &std::path::Path) -> Result<Option<String>, std::io::Error> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text.trim().to_ascii_lowercase()).filter(|pin| !pin.is_empty())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod decide_cert_tests {
    use super::*;

    const FP: &str = "abababababababababababababababababababababababababababababababab";
    const OTHER: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";

    fn e(record: RecordState, strict: bool) -> CertExpectation {
        CertExpectation { record, strict }
    }

    fn verified(fp: &str) -> RecordState {
        RecordState::Verified {
            fp: Some(fp.to_string()),
        }
    }

    #[test]
    fn verified_matching_fp_accepts_without_pins_strict_or_not() {
        for strict in [true, false] {
            assert_eq!(
                decide_cert(&e(verified(FP), strict), FP, Some(OTHER)),
                CertDecision::Accept {
                    write_pin: false,
                    ns_backed: true
                },
                "a stale pin must not matter"
            );
        }
    }

    #[test]
    fn verified_fp_comparison_is_case_insensitive() {
        assert!(matches!(
            decide_cert(&e(verified(&FP.to_uppercase()), true), FP, None),
            CertDecision::Accept {
                ns_backed: true,
                ..
            }
        ));
    }

    #[test]
    fn verified_mismatch_is_ns_mismatch_even_with_a_matching_pin() {
        assert_eq!(
            decide_cert(&e(verified(FP), false), OTHER, Some(OTHER)),
            CertDecision::Reject(CertReject::NsMismatch {
                expected: FP.to_string()
            })
        );
    }

    #[test]
    fn strict_unverified_or_missing_record_is_rejected_even_with_a_matching_pin() {
        for rec in [RecordState::Unverified, RecordState::None] {
            assert_eq!(
                decide_cert(&e(rec, true), FP, Some(FP)),
                CertDecision::Reject(CertReject::UnverifiedAnswer)
            );
        }
    }

    #[test]
    fn non_strict_unverified_keeps_legacy_tofu() {
        for rec in [RecordState::Unverified, RecordState::None] {
            assert_eq!(
                decide_cert(&e(rec.clone(), false), FP, None),
                CertDecision::Accept {
                    write_pin: true,
                    ns_backed: false
                }
            );
            assert_eq!(
                decide_cert(&e(rec.clone(), false), FP, Some(FP)),
                CertDecision::Accept {
                    write_pin: false,
                    ns_backed: false
                }
            );
            assert_eq!(
                decide_cert(&e(rec, false), FP, Some(OTHER)),
                CertDecision::Reject(CertReject::LegacyPinMismatch {
                    pinned: OTHER.to_string()
                })
            );
        }
    }

    #[test]
    fn verified_without_fp_uses_the_pin_as_a_cache_for_strict_devices_too() {
        let rec = RecordState::Verified { fp: None };
        assert!(matches!(
            decide_cert(&e(rec.clone(), true), FP, None),
            CertDecision::Accept {
                write_pin: true,
                ns_backed: false
            }
        ));
        assert!(matches!(
            decide_cert(&e(rec, true), FP, Some(OTHER)),
            CertDecision::Reject(CertReject::LegacyPinMismatch { .. })
        ));
    }

    #[test]
    fn default_expectation_is_legacy() {
        assert_eq!(CertExpectation::default(), e(RecordState::None, false));
    }

    #[test]
    fn sec9_tofu_fallback_warning_classification() {
        // SEC-9: when a non-strict device falls back to TOFU (no NS record
        // or unverified record), the decision MUST carry a warning signal
        // so unpinned cert acceptance is never silent. Verified records
        // (ns_backed=true) never trigger the warning.
        for rec in [RecordState::Unverified, RecordState::None] {
            // No pin: write_pin=true, must warn
            let d = decide_cert(&e(rec.clone(), false), FP, None);
            assert!(
                matches!(
                    d,
                    CertDecision::Accept {
                        write_pin: true,
                        ns_backed: false
                    }
                ),
                "TOFU first-use must write_pin"
            );
            // Matching pin: write_pin=false, must warn
            let d = decide_cert(&e(rec.clone(), false), FP, Some(FP));
            assert!(
                matches!(
                    d,
                    CertDecision::Accept {
                        write_pin: false,
                        ns_backed: false
                    }
                ),
                "TOFU pin match must not write_pin but still warns"
            );
        }
        // Strict device with unverified record: rejected, no warning path
        let d = decide_cert(&e(RecordState::Unverified, true), FP, Some(FP));
        assert!(matches!(
            d,
            CertDecision::Reject(CertReject::UnverifiedAnswer)
        ));
        // Verified record: ns_backed=true, never TOFU, never warns
        let d = decide_cert(&e(verified(FP), false), FP, None);
        assert!(
            matches!(
                d,
                CertDecision::Accept {
                    write_pin: false,
                    ns_backed: true
                }
            ),
            "NS-backed accept must not be TOFU"
        );
    }

    // ── SEC-9 CodeRabbit fixes: warning reason classification ──────────────
    //
    // The TOFU fallback warning's `reason` must never claim a pin was stored
    // before the write actually succeeded (CodeRabbit line 994), and the
    // `trusted_fp` accept path must warn too (CodeRabbit line 988). These are
    // the pure classifiers behind those branches, so they are unit-testable
    // without emitting a log line or racing global tracing state.

    #[test]
    fn tofu_fallback_reason_never_claims_pinned_before_the_write_succeeds() {
        // Existing pin matched: nothing was written, so say so.
        assert_eq!(tofu_fallback_reason(false, true), "existing_pin_matched");
        assert_eq!(tofu_fallback_reason(false, false), "existing_pin_matched");
        // First use + write succeeded: the pin is now on disk.
        assert_eq!(tofu_fallback_reason(true, true), "first_use_pinned_now");
        // First use + write FAILED: the cert is still accepted, but NO pin was
        // stored, so the reason must NOT be `first_use_pinned_now`.
        assert_eq!(
            tofu_fallback_reason(true, false),
            "first_use_pin_write_failed"
        );
    }

    #[test]
    fn trusted_fp_fallback_reason_warns_on_every_accept_branch() {
        // The trusted_fp path (connect_with_socket_trusting) is NOT silent:
        // every accepted branch carries a distinct reason.
        assert_eq!(
            trusted_fp_fallback_reason(true, true),
            "trusted_fp_matched",
            "trusted fp already pinned: matched, nothing rewritten"
        );
        assert_eq!(
            trusted_fp_fallback_reason(false, true),
            "trusted_fp_pinned_now",
            "trusted fp accepted and now persisted"
        );
        assert_eq!(
            trusted_fp_fallback_reason(false, false),
            "trusted_fp_pin_write_failed",
            "trusted fp accepted but persistence failed"
        );
    }

    // ── SEC-9 CodeRabbit PR #165 (line 1207): pin_written accuracy ────────
    //
    // `pin_written` must be true ONLY when a pin file was actually written on
    // this accept. An existing-pin match performs no write, so it must report
    // `pin_written=false` even though the accept succeeded.

    #[test]
    fn tofu_pin_written_is_true_only_when_a_pin_was_actually_written() {
        // Existing pin matched: no write was attempted → false.
        assert!(!tofu_pin_written(false, true));
        // First use + write succeeded: the pin file is on disk → true.
        assert!(tofu_pin_written(true, true));
        // First use + write FAILED: no pin was stored → false.
        assert!(!tofu_pin_written(true, false));
    }

    #[test]
    fn trusted_fp_pin_written_is_true_only_when_a_pin_was_actually_written() {
        // trusted_fp already pinned (matched): no write attempted → false.
        assert!(!trusted_fp_pin_written(true, true));
        // trusted_fp accepted and persisted for the first time → true.
        assert!(trusted_fp_pin_written(false, true));
        // trusted_fp accepted but persistence failed → false.
        assert!(!trusted_fp_pin_written(false, false));
    }

    #[test]
    fn a_pin_is_never_visible_half_written() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let dir = tempfile::tempdir().unwrap();
        let pin = dir.path().join("gw.pin");
        persist_tofu_pin(&pin, FP).unwrap();
        let stop = AtomicBool::new(false);
        let writes = AtomicUsize::new(0);
        // Wait for at least one write before reading, and keep writing until
        // every read finishes, so reads and writes always overlap.
        let (bad_read, written) = std::thread::scope(|scope| {
            let writer = scope.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    persist_tofu_pin(&pin, FP)?;
                    writes.fetch_add(1, Ordering::Release);
                }
                Ok::<_, std::io::Error>(())
            });
            while writes.load(Ordering::Acquire) == 0 && !writer.is_finished() {
                std::thread::yield_now();
            }
            let bad_read = (0..20_000)
                .map(|_| std::fs::read_to_string(&pin))
                .find(|seen| !matches!(seen, Ok(text) if text == FP));
            stop.store(true, Ordering::Relaxed);
            (bad_read, writer.join())
        });
        written.unwrap().unwrap();
        assert!(writes.load(Ordering::Acquire) >= 1);
        assert!(bad_read.is_none(), "unfinished pin: {bad_read:?}");
        let leftover_tmp = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| e.file_name().to_string_lossy().ends_with(".tmp"));
        assert!(!leftover_tmp, "temporary files must not be left behind");
    }

    #[test]
    fn the_first_pin_wins_and_a_blank_one_is_filled_in() {
        let dir = tempfile::tempdir().unwrap();
        // The longest name most filesystems allow.
        let pin = dir.path().join(format!("{}.pin", "a".repeat(251)));
        let other = "cd".repeat(32);
        std::fs::write(&pin, "").unwrap();
        assert_eq!(persist_first_pin(&pin, FP), FirstPinOutcome::Written);
        assert_eq!(
            persist_first_pin(&pin, &other),
            FirstPinOutcome::Existing(FP.to_string())
        );
        assert_eq!(std::fs::read_to_string(&pin).unwrap(), FP);
        let leftover_tmp = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| e.file_name().to_string_lossy().ends_with(".tmp"));
        assert!(!leftover_tmp, "temporary files must not be left behind");
    }

    #[test]
    fn pin_file_lock_serializes_direct_publishers_and_fails_closed_on_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let pin = dir.path().join("gw.pin");
        let lock_path = dir.path().join(".pin.lock");

        // Holding .pin.lock causes a contending publisher to time out and
        // return Unverifiable (never WriteFailed).
        let held = PinFileLock::try_acquire(&lock_path).unwrap();
        let timed_out =
            persist_first_pin_with_timeout(&pin, FP, std::time::Duration::from_millis(30));
        assert!(
            matches!(timed_out, FirstPinOutcome::Unverifiable(_)),
            "expected Unverifiable on lock timeout, got {timed_out:?}"
        );
        drop(held);

        // Eight direct concurrent publishers (bypassing PIN_LOCK) contend on
        // .pin.lock: exactly one writes, the other seven see that exact winner.
        let start = std::sync::Barrier::new(8);
        let outcomes: Vec<FirstPinOutcome> = std::thread::scope(|scope| {
            let jobs: Vec<_> = (0..8u8)
                .map(|n| {
                    let pin = pin.clone();
                    let start = &start;
                    scope.spawn(move || {
                        let fp = format!("{n:02x}").repeat(32);
                        start.wait();
                        persist_first_pin(&pin, &fp)
                    })
                })
                .collect();
            jobs.into_iter().map(|j| j.join().unwrap()).collect()
        });
        let on_disk = std::fs::read_to_string(&pin).unwrap();
        let mut written = 0;
        let mut saw_winner = 0;
        for o in &outcomes {
            match o {
                FirstPinOutcome::Written => written += 1,
                FirstPinOutcome::Existing(w) => {
                    assert_eq!(w, &on_disk);
                    saw_winner += 1;
                }
                other => panic!("unexpected outcome for concurrent publisher: {other:?}"),
            }
        }
        assert_eq!(written, 1, "exactly one publisher must win: {outcomes:?}");
        assert_eq!(saw_winner, 7, "all seven losers must observe the winner");
    }

    #[test]
    fn persist_tofu_pin_reports_failure_when_the_dir_is_unwritable() {
        // A path under a regular FILE cannot be created as a directory, so the
        // write must fail — this is the exact case the line-994 fix guards
        // against: the reason must be `..._write_failed`, never `..._pinned_now`.
        let base = tempfile_dir_for_reason_tests();
        std::fs::create_dir_all(&base).unwrap();
        let blocker = base.join("blocker");
        std::fs::write(&blocker, b"x").unwrap();
        let unreachable_pin = blocker.join("sub").join("gw.pin");
        let res = persist_tofu_pin(&unreachable_pin, FP);
        assert!(res.is_err(), "write under a regular file must fail");
        assert!(
            !unreachable_pin.exists(),
            "no pin file may exist after a failed write"
        );
        // And the classifier maps that failure to the write_failed reason.
        assert_eq!(
            tofu_fallback_reason(true, res.is_ok()),
            "first_use_pin_write_failed"
        );

        // Success path: a writable dir yields Ok and the reason pinned_now.
        let dir = tempfile_dir_for_reason_tests();
        std::fs::create_dir_all(&dir).unwrap();
        let pin = dir.join("gw.pin");
        assert!(persist_tofu_pin(&pin, FP).is_ok());
        assert_eq!(std::fs::read_to_string(&pin).unwrap(), FP);
        assert_eq!(tofu_fallback_reason(true, true), "first_use_pinned_now");

        let _ = std::fs::remove_dir_all(&base);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn tempfile_dir_for_reason_tests() -> std::path::PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let mut dir = std::env::temp_dir();
        dir.push(format!(
            "ztlp_sec9_reason_test_{}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        dir
    }
}

pub mod tokio_endpoint {
    //! `quinn::Endpoint`-backed server/client. Phase 1 deliverable.

    use super::{QuicEndpointConfig, QuicTransportError};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use std::net::SocketAddr;
    use std::sync::Arc;

    /// Return the default ZTLP TLS 1.3 crypto provider (`aws-lc-rs`), whose
    /// `kx_groups` lead with hybrid post-quantum `X25519MLKEM768` followed by
    /// classical `X25519` fallback for legacy/non-PQ peers.
    pub fn default_tls_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
        Arc::new(rustls::crypto::aws_lc_rs::default_provider())
    }

    fn ensure_crypto() {
        static INIT: std::sync::Once = std::sync::Once::new();
        INIT.call_once(|| {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        });
    }

    /// Apply ZTLP transport tuning to a `quinn::TransportConfig`.
    ///
    /// Throughput fix (v0.35.x, quic-pump-throughput): the default quinn
    /// stream receive window (~64 KiB) caused large transfers (>~256 KiB
    /// through a relay) to stall — the sender filled the window and waited
    /// for the peer's `MAX_STREAM_DATA` / `FLOW_CONTROL` updates, which
    /// arrived too slowly over the relay hop, so the transfer truncated and
    /// aborted (reproduced on the AWS box: 32–256 KiB pass byte-exact,
    /// 512 KiB+ truncate at a variable point).
    ///
    /// Fix: raise the per-stream and connection-level receive windows so a
    /// multi-MB transfer stays in flight, and allow many concurrent
    /// bidirectional streams (each ZTLP tunnel stream is a bidi stream).
    /// We keep quinn's built-in congestion control (cubic) — we do NOT
    /// hand-roll a custom CC; quinn's `congestion` trait is the supported
    /// swap point if we later want BBR.
    ///
    /// `max_idle_timeout_ms` / `keep_alive_interval_ms` are carried over from
    /// the existing v0.29.3 tuning (idle timeout / keepalive so gateway-side
    /// tunnels survive the 60 s relay-sweeper tick).
    ///
    /// The window sizes come from `windows`
    /// ([`TransportWindows`](super::TransportWindows)): the desktop default
    /// is the 4 MiB / 16 MiB pair described above; the mobile profile is
    /// smaller and also caps the send window.
    pub(crate) fn apply_ztlp_transport_tuning(
        mut tc: quinn::TransportConfig,
        max_idle_timeout_ms: Option<u32>,
        keep_alive_interval_ms: Option<u32>,
        windows: super::TransportWindows,
    ) -> quinn::TransportConfig {
        // Per-stream receive window (desktop: 4 MiB, lets a single large
        // file transfer stay in flight without stalling on a 64 KiB default).
        tc.stream_receive_window(quinn::VarInt::from_u32(windows.stream_receive_window));
        // Connection-level receive window (desktop: 16 MiB, aggregate across
        // the parallel streams a browser / multi-tool load opens).
        tc.receive_window(quinn::VarInt::from_u32(windows.receive_window));
        // Send window: quinn's default unless the profile caps it (parallel
        // uploads otherwise buffer ~10 MB per connection).
        if let Some(send) = windows.send_window {
            tc.send_window(send);
        }
        // Allow up to 256 concurrent bidi/uni streams (initiated), so 8+
        // parallel tunnel streams never hit the stream-count cap.
        tc.max_concurrent_bidi_streams(quinn::VarInt::from_u32(256));
        tc.max_concurrent_uni_streams(quinn::VarInt::from_u32(256));

        // Windows: quinn coalesces datagrams with UDP_SEND_MSG_SIZE (USO). On
        // the test PC every coalesced send failed with WSAEMSGSIZE (10040),
        // quinn-udp logged "sendmsg error", the QUIC handshake/first flight
        // never left the box, and the browser hung until "connection error:
        // timed out". One datagram per send works everywhere.
        #[cfg(windows)]
        tc.enable_segmentation_offload(false);

        // Preserve the existing idle/keepalive tuning (v0.29.3 idiom).
        if let Some(idle_ms) = max_idle_timeout_ms {
            tc.max_idle_timeout(Some(quinn::VarInt::from_u32(idle_ms).into()));
        }
        if let Some(ka_ms) = keep_alive_interval_ms {
            tc.keep_alive_interval(Some(std::time::Duration::from_millis(ka_ms as u64)));
        }
        tc
    }

    /// [SAST fix: lqq-wjuo] TOFU (Trust On First Use) certificate
    /// verifier for the QUIC transport layer. Replaces the previous
    /// NoCertVerifier, which unconditionally accepted ANY certificate
    /// (removed entirely, not just retired dead code, to avoid it
    /// being accidentally re-wired in later).
    ///
    /// Background: the QUIC server always generates a fresh, ephemeral
    /// self-signed cert on every bind (see `generate_self_signed`
    /// below) — there is no real PKI backing these certs, which is why
    /// `NoCertVerifier` existed (there's genuinely nothing to validate
    /// against a trust anchor). Per the crate's own documented design
    /// (Cargo.toml comment: "we still pin identity via the Noise XX
    /// prologue tunneled over stream 0 ... so the X.509 layer is
    /// effectively ignored"), real ZTLP peer authentication happens via
    /// the Noise_XX handshake running INSIDE the QUIC stream, not via
    /// this TLS layer. That means `NoCertVerifier` does NOT allow a
    /// MITM to forge or decrypt the actual ZTLP session — but it DOES
    /// let a MITM transparently intercept/tamper with the outer QUIC
    /// transport (traffic analysis, connection-level DoS, metadata
    /// exposure), and ships a certificate verifier that unconditionally
    /// accepts ANY certificate, which is dangerous in isolation and
    /// exactly what CWE-295 flags.
    ///
    /// This TOFU verifier closes that gap as defense-in-depth: it
    /// computes the SHA-256 fingerprint of the leaf certificate and
    /// pins it (in `~/.ztlp/quic_pins/<sni>_<ip>_<port>.pin` after
    /// sanitization, see
    /// `pin_key_for`) on first connection to a given gateway endpoint. Every subsequent connection
    /// must present a certificate matching the pinned fingerprint or
    /// verification fails outright — same trust model as SSH host-key
    /// pinning and the rhf-phvo/sjy-yrjl iOS fixes: doesn't protect the
    /// very first connection against an active MITM, but converts a
    /// silent, repeatable MITM into a hard connection failure.
    #[derive(Debug)]
    struct TofuCertVerifier {
        /// The PIN KEY this verifier pins under (`pin_key_for` /
        /// `pin_key_for_service`, or a generated per-endpoint key for a
        /// persistent client). It names the pin FILE — it is NOT the gateway
        /// identity; the warning names the dialed remote via `dial_gateway` /
        /// `dial_sni` below.
        server_name: String,
        /// Directory pins are stored in. Defaults to
        /// `~/.ztlp/quic_pins` via `new()`; overridable via
        /// `with_pin_dir` for tests (avoids needing to mutate $HOME,
        /// which requires `unsafe` in modern Rust and risks races in
        /// a shared test binary).
        pin_dir: std::path::PathBuf,
        /// The gateway this dial actually targeted (host or ip), carried
        /// separately from `server_name` so the TOFU fallback warning can
        /// name the REAL remote. For a persistent client (`QuicClientEndpoint`)
        /// `server_name` is a generated per-endpoint pin key, not a gateway
        /// identity, so logging it would name the generated key instead of the
        /// gateway. This field does NOT participate in the pin key / pin file
        /// name, so carrying it never churns existing pins. Set on every
        /// production dial path; `None` only for test verifiers.
        dial_gateway: Option<String>,
        /// The SNI the dial presented, for the same warning purpose. Set on
        /// every production dial path; `None` only for test verifiers. Never
        /// affects the pin file name.
        dial_sni: Option<String>,
        /// NS-anchored trust: what the name server said about this gateway.
        /// Default = legacy TOFU behavior.
        expect: super::CertExpectation,
        /// The one certificate (lowercase hex SHA-256) the caller already
        /// trusts for the peer behind this dial, from the device's own pin
        /// store (v0.37.2, [`QuicEndpoint::connect_with_socket_trusting`]).
        /// When set it decides alone: see `verify_or_pin`.
        trusted_fp: Option<String>,
    }

    /// TOFU pin identity for a dial: the REMOTE ENDPOINT plus the SNI.
    ///
    /// Every ZTLP dial uses the fixed SNI "localhost" (gateways serve a
    /// self-signed "localhost" cert), so pinning on the SNI alone yielded a
    /// single global pin: the first gateway ever contacted was pinned and
    /// every other gateway was rejected as a fingerprint mismatch (found
    /// live 2026-10-05 with direct-first dialing to a second gateway).
    /// Keying on `ip:port` + SNI gives each gateway its own pin while the
    /// on-wire SNI is unchanged. `TofuCertVerifier::pin_path` sanitizes the
    /// result into one flat filename.
    pub fn pin_key_for(remote: SocketAddr, server_name: &str) -> String {
        format!("{}@{}", server_name, remote)
    }

    /// TOFU pin identity for a dial, scoped to the SERVICE when the dial goes
    /// through a relay (ZT-04).
    ///
    /// Every service behind a relay is dialed at the same `relay_ip:port`
    /// with the same SNI, but each gateway serves its own self-signed cert.
    /// Keying on the endpoint alone therefore gave every relayed service ONE
    /// shared pin: the first service a device used worked and every other
    /// one failed with "QUIC certificate fingerprint ... does not match".
    ///
    /// `relayed_service` is `Some(service)` for a relayed dial: the pin key
    /// gains a `#<service>` suffix (lowercased). It is `None` for a direct
    /// dial, which already has a unique address, so that key is byte-for-byte
    /// what `pin_key_for` returns and existing pins survive an upgrade.
    /// The result still goes through `TofuCertVerifier::pin_path`, which
    /// sanitizes it into one flat filename, so the service name cannot
    /// traverse out of the pin directory.
    pub fn pin_key_for_service(
        remote: SocketAddr,
        server_name: &str,
        relayed_service: Option<&str>,
    ) -> String {
        match relayed_service {
            Some(svc) => format!(
                "{}#{}",
                pin_key_for(remote, server_name),
                svc.trim().to_ascii_lowercase()
            ),
            None => pin_key_for(remote, server_name),
        }
    }

    /// Remove the pin file the pre-2026-10-05 per-SNI scheme wrote for
    /// `sni` (`<sanitized sni>.pin`), if present. Only that exact file:
    /// per-endpoint pins (`<sni>_<ip>_<port>.pin`), operator backups and
    /// unrelated files are untouched. Never creates the directory. Returns
    /// the number of files removed (0 or 1).
    pub(crate) fn remove_legacy_sni_pins(pin_dir: &std::path::Path, sni: &str) -> usize {
        if !pin_dir.is_dir() {
            return 0;
        }
        let legacy = TofuCertVerifier::with_pin_dir_pub(sni, pin_dir.to_path_buf()).pin_path();
        match std::fs::remove_file(&legacy) {
            Ok(()) => 1,
            Err(_) => 0,
        }
    }

    /// Lowercase hex SHA-256 of the DER certificate a QUIC endpoint presents,
    /// read from its TOFU pin file — or `None` when nothing is pinned for it.
    ///
    /// This is the same value [`decide_cert`] compares against, so a caller
    /// can ask "what does this device already trust about that endpoint?"
    /// without dialing it. `pin_key_for_service` gives the key; the file name
    /// derivation lives in [`TofuCertVerifier::pin_path`].
    pub fn pinned_cert_sha256(
        remote: SocketAddr,
        server_name: &str,
        relayed_service: Option<&str>,
        pin_dir: &std::path::Path,
    ) -> Option<String> {
        let verifier = TofuCertVerifier::with_pin_dir_pub(
            &pin_key_for_service(remote, server_name, relayed_service),
            pin_dir.to_path_buf(),
        );
        read_pin_file(&verifier.pin_path())
    }

    /// Directory holding this device's TOFU pins (`$HOME/.ztlp/quic_pins`).
    pub fn default_pin_dir() -> std::path::PathBuf {
        TofuCertVerifier::default_pin_dir()
    }

    /// Read a pin file: trimmed, lowercased, `None` when absent or blank.
    /// Split out so the callers of [`pinned_cert_sha256`] and the verifier
    /// agree on what "pinned" means.
    fn read_pin_file(path: &std::path::Path) -> Option<String> {
        super::read_pin(path).ok().flatten()
    }

    /// Remove the legacy pin for `sni` unless this process already did so,
    /// tracked per SNI in `done`. Returns the number of files removed.
    /// Split out from `cleanup_legacy_pins_once` so the bookkeeping is
    /// testable without touching the real pin directory.
    pub(crate) fn cleanup_legacy_pin_for(
        pin_dir: &std::path::Path,
        sni: &str,
        done: &std::sync::Mutex<std::collections::HashSet<String>>,
    ) -> usize {
        let first_time = match done.lock() {
            Ok(mut g) => g.insert(sni.to_string()),
            // a poisoned lock must not block dialing; skip the cleanup
            Err(_) => false,
        };
        if !first_time {
            return 0;
        }
        remove_legacy_sni_pins(pin_dir, sni)
    }

    /// Run the legacy-pin cleanup for the default pin dir once PER SNI per
    /// process (first dial with that SNI). Cheap, idempotent, logs only when
    /// it actually removed something.
    fn cleanup_legacy_pins_once(sni: &str) {
        static DONE: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> =
            std::sync::OnceLock::new();
        let done = DONE.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()));
        let dir = TofuCertVerifier::default_pin_dir();
        if cleanup_legacy_pin_for(&dir, sni, done) > 0 {
            tracing::info!(
                "removed legacy per-SNI QUIC pin for '{}' from {} (pins are per gateway endpoint now)",
                sni,
                dir.display()
            );
        }
    }

    impl TofuCertVerifier {
        fn new(pin_key: &str) -> Self {
            Self {
                server_name: pin_key.to_string(),
                pin_dir: Self::default_pin_dir(),
                dial_gateway: None,
                dial_sni: None,
                expect: super::CertExpectation::default(),
                trusted_fp: None,
            }
        }

        /// A verifier for a NON-PERSISTENT dial, carrying the caller-supplied
        /// gateway / SNI so the TOFU fallback warning names the REAL remote
        /// instead of the pin key (SEC-9 CodeRabbit review, PR #165 line
        /// 1026: the static dial identity must be populated on every
        /// non-persistent path — ordinary socket, service-scoped, and
        /// trusted-fingerprint dials). Warning metadata only: it never
        /// participates in the pin key / pin file name, so existing pins keep
        /// matching.
        fn for_dial(
            pin_key: &str,
            gateway: String,
            sni: String,
            expect: super::CertExpectation,
        ) -> Self {
            Self {
                dial_gateway: Some(gateway),
                dial_sni: Some(sni),
                expect,
                ..Self::new(pin_key)
            }
        }

        /// The gateway to name in a warning: the real dialed remote when the
        /// dial carried its identity (every production path does), else the
        /// (sanitized) pin key in `server_name` (test verifiers only).
        fn warn_gateway(&self) -> String {
            self.dial_gateway
                .clone()
                .unwrap_or_else(|| self.server_name.clone())
        }

        /// The SNI to name in a warning: the SNI the dial presented when it
        /// carried its identity, else `"-"` (test verifiers built without one;
        /// production dials always know it).
        fn warn_sni(&self) -> String {
            self.dial_sni.clone().unwrap_or_else(|| "-".to_string())
        }

        fn with_pin_dir_pub(pin_key: &str, pin_dir: std::path::PathBuf) -> Self {
            Self {
                server_name: pin_key.to_string(),
                pin_dir,
                dial_gateway: None,
                dial_sni: None,
                expect: super::CertExpectation::default(),
                trusted_fp: None,
            }
        }

        #[cfg(test)]
        fn with_pin_dir(pin_key: &str, pin_dir: std::path::PathBuf) -> Self {
            Self {
                server_name: pin_key.to_string(),
                pin_dir,
                dial_gateway: None,
                dial_sni: None,
                expect: super::CertExpectation::default(),
                trusted_fp: None,
            }
        }

        #[cfg(test)]
        fn with_pin_dir_and_expectation(
            pin_key: &str,
            pin_dir: std::path::PathBuf,
            expect: super::CertExpectation,
        ) -> Self {
            Self {
                server_name: pin_key.to_string(),
                pin_dir,
                dial_gateway: None,
                dial_sni: None,
                expect,
                trusted_fp: None,
            }
        }

        fn default_pin_dir() -> std::path::PathBuf {
            if let Some(dir) = crate::state_home::override_dir() {
                return dir.join(".ztlp").join("quic_pins");
            }
            dirs::home_dir()
                .map(|h| h.join(".ztlp").join("quic_pins"))
                .unwrap_or_else(|| std::path::PathBuf::from(".ztlp/quic_pins"))
        }

        fn pin_path(&self) -> std::path::PathBuf {
            // server_name is attacker-influenced input (it's the
            // caller-supplied connect target) — sanitize before using
            // it as a filename component to avoid path traversal via a
            // crafted server_name like "../../etc/passwd".
            //
            // [caught by test_server_name_sanitized_against_path_traversal]
            // A first attempt allowed '.' through unchanged (to permit
            // normal hostnames like "gw1.example.com"), which meant
            // "../../etc/passwd" sanitized to ".._.._etc_passwd" —
            // slashes were replaced but the ".." sequences survived
            // intact, still a working traversal payload. Fixed by
            // replacing '.' with '_' too, then collapsing repeated
            // underscores — hostnames remain distinguishable
            // (sanitization only needs to prevent traversal +
            // collisions, not preserve exact readability).
            let mut safe_name = String::with_capacity(self.server_name.len());
            for c in self.server_name.chars() {
                if c.is_ascii_alphanumeric() || c == '-' {
                    safe_name.push(c);
                } else {
                    safe_name.push('_');
                }
            }
            // Collapse repeated underscores so ".." (-> "__") and similar
            // patterns can't be used to construct recognizable/colliding
            // paths, and to keep filenames readable.
            let mut collapsed = String::with_capacity(safe_name.len());
            let mut last_was_underscore = false;
            for c in safe_name.chars() {
                if c == '_' {
                    if !last_was_underscore {
                        collapsed.push(c);
                    }
                    last_was_underscore = true;
                } else {
                    collapsed.push(c);
                    last_was_underscore = false;
                }
            }
            self.pin_dir.join(format!("{}.pin", collapsed))
        }

        fn fingerprint(cert: &CertificateDer<'_>) -> String {
            cert_sha256_hex(cert.as_ref())
        }

        /// Returns Ok(()) if this is the first-ever pin for this server
        /// (now pinned) or the fingerprint matches the existing pin.
        /// Returns Err with a descriptive message if it does NOT match
        /// (the connection must be rejected).
        fn verify_or_pin(&self, cert: &CertificateDer<'_>) -> Result<(), String> {
            use super::{
                decide_cert, persist_first_pin, persist_tofu_pin, read_pin, tofu_fallback_reason,
                tofu_pin_written, trusted_fp_fallback_reason, trusted_fp_pin_written, CertDecision,
                CertReject, FirstPinOutcome,
            };
            let fingerprint = Self::fingerprint(cert);
            let path = self.pin_path();
            let (pinned, pin_error) = match read_pin(&path) {
                Ok(pinned) => (pinned, None),
                Err(e) => (None, Some(e)),
            };
            let pin_mismatch = |pinned: &str| {
                format!(
                    "QUIC certificate fingerprint for '{}' does not match the pinned value \
                     (expected {}, got {}). This may indicate a MITM attack, or the server's \
                     certificate was legitimately rotated (delete {} to reset the pin).",
                    self.server_name,
                    pinned,
                    fingerprint,
                    path.display()
                )
            };

            // SEC-9 (M5): the warning emitted on every non-NS-backed accept.
            // `reason` describes the trust state; `pin_written` is true ONLY
            // when a pin file was actually written on this accept (an
            // existing-pin match writes nothing; a failed write stores
            // nothing), so a first-use accept is never reported as pinned
            // before the write succeeds.
            // The message names the missing CERTIFICATE BINDING, not a missing
            // verified record: a gateway with a verified record but no published
            // fingerprint still lands here (see `decide_cert`), and telling the
            // operator to go enroll it would send them the wrong way.
            let warn_tofu_fallback = |reason: &str, pin_written: bool| {
                tracing::warn!(
                    target: "ztlp::quic_transport::tofu_fallback",
                    gateway = %self.warn_gateway(),
                    sni = %self.warn_sni(),
                    fingerprint = %fingerprint,
                    pin_file = %path.display(),
                    reason = reason,
                    pin_written = pin_written,
                    "TOFU fallback: accepting a QUIC certificate WITHOUT NS-anchored \
                     certificate binding — the certificate is not bound to a verified \
                     name-server record (unenrolled name, raw ip:port target, an \
                     unverified NS answer, or a verified record with no published \
                     fingerprint). Trust is trust-on-first-use only; publish the \
                     gateway's `quic_cert_sha256` to move it to NS-anchored trust."
                );
            };

            // v0.37.2: the caller already trusts one certificate for this
            // peer (its pin from an earlier connect to the same peer, e.g.
            // through the relay). Only that certificate is accepted. The pin
            // of THIS address is not consulted: it records what was last seen
            // at the address, and after the gateway replaced its certificate
            // it is the stale half. On success it is brought up to date, so
            // the two pins agree again.
            if let Some(trusted) = &self.trusted_fp {
                if !trusted.trim().eq_ignore_ascii_case(&fingerprint) {
                    return Err(format!(
                        "{} '{}' presented QUIC certificate {} but this device trusts {} \
                         for the peer being dialed",
                        super::TRUSTED_MISMATCH_MARKER,
                        self.server_name,
                        fingerprint,
                        trusted.trim().to_ascii_lowercase()
                    ));
                }
                // SEC-9 (M5): this accept also rides on trust-on-first-use —
                // the caller pre-trusted the fingerprint, but there is no
                // NS-anchored binding behind it — so it is NOT silent. The
                // mismatch rejection above and the strict-mode guard (which
                // lives in `decide_cert`, never reached here) are unchanged.
                let already_pinned = pinned.as_deref().map(str::trim) == Some(fingerprint.as_str());
                let write_ok = if already_pinned {
                    // An existing matching pin: no write is attempted at all.
                    true
                } else {
                    // An unreadable pin is left alone.
                    pin_error.is_none() && persist_tofu_pin(&path, &fingerprint).is_ok()
                };
                warn_tofu_fallback(
                    trusted_fp_fallback_reason(already_pinned, write_ok),
                    trusted_fp_pin_written(already_pinned, write_ok),
                );
                return Ok(());
            }

            match decide_cert(&self.expect, &fingerprint, pinned.as_deref()) {
                CertDecision::Accept {
                    write_pin,
                    ns_backed,
                } => {
                    if ns_backed && pinned.is_some() {
                        // Task 5.5: the NS-signed fingerprint now covers this
                        // gateway; retire its TOFU pin.
                        let _ = std::fs::remove_file(&path);
                    }
                    // Persist BEFORE warning, so `first_use_pinned_now` is only
                    // reported once the write actually succeeded. Certificate
                    // acceptance is unchanged: a failed write still accepts.
                    let (effective_write_pin, write_ok) = if write_pin {
                        // `write_pin` means "no pin yet", which an unreadable
                        // pin does not prove.
                        if let Some(e) = pin_error {
                            return Err(format!(
                                "cannot read the pinned QUIC certificate for '{}' at {}: {e}",
                                self.server_name,
                                path.display()
                            ));
                        }
                        match persist_first_pin(&path, &fingerprint) {
                            FirstPinOutcome::Existing(winner) if winner != fingerprint => {
                                return Err(pin_mismatch(&winner));
                            }
                            // Another process already published the same pin;
                            // this connection did not write it.
                            FirstPinOutcome::Existing(_) => (false, true),
                            FirstPinOutcome::Written => (true, true),
                            FirstPinOutcome::WriteFailed => (true, false),
                            FirstPinOutcome::Unverifiable(why) => {
                                return Err(format!(
                                    "cannot verify the pinned QUIC certificate for '{}' at {}: {why}",
                                    self.server_name,
                                    path.display()
                                ));
                            }
                        }
                    } else {
                        // Not writing a pin; nothing to confirm.
                        (false, true)
                    };
                    if !ns_backed {
                        warn_tofu_fallback(
                            tofu_fallback_reason(effective_write_pin, write_ok),
                            // `pin_written` is true ONLY when the pin file was
                            // actually written (an existing-pin match writes
                            // nothing — CodeRabbit PR #165 line 1207).
                            tofu_pin_written(effective_write_pin, write_ok),
                        );
                    }
                    Ok(())
                }
                CertDecision::Reject(CertReject::NsMismatch { expected }) => Err(format!(
                    "{} gateway '{}' presented QUIC certificate {} but its name-server-signed \
                     record says {}",
                    super::NS_MISMATCH_MARKER,
                    self.server_name,
                    fingerprint,
                    expected
                )),
                CertDecision::Reject(CertReject::UnverifiedAnswer) => Err(format!(
                    "{} no verified name-server record for gateway '{}'; refusing its certificate",
                    super::UNVERIFIED_MARKER,
                    self.server_name
                )),
                CertDecision::Reject(CertReject::LegacyPinMismatch { pinned }) => {
                    Err(pin_mismatch(&pinned))
                }
            }
        }
    }

    impl rustls::client::danger::ServerCertVerifier for TofuCertVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            match self.verify_or_pin(end_entity) {
                Ok(()) => Ok(rustls::client::danger::ServerCertVerified::assertion()),
                Err(msg) => Err(rustls::Error::General(msg)),
            }
        }
        // CertificateVerify MUST be checked against the presented leaf. The
        // leaf cert is public (every client sees it), so the fingerprint
        // check above proves nothing by itself: without this an on-path
        // attacker presents the pinned cert, signs the handshake with its
        // own key and passes. The TLS 1.3 CertificateVerify signature is the
        // only proof the server holds the cert's private key. Noise does not
        // cover this gap on desktop clients (it is not bound to the TLS
        // channel and the gateway's static key is not checked there), so
        // this check is the gateway authentication. Chain validation is
        // still skipped on purpose: there is no PKI, trust comes from the
        // fingerprint (pin today, NS-signed record later).
        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(message, cert, dss, &signature_algorithms())
        }
        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(message, cert, dss, &signature_algorithms())
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            signature_algorithms().supported_schemes()
        }
    }

    /// Signature algorithms of the process crypto provider (`aws-lc-rs`,
    /// installed by [`ensure_crypto`]). Used to verify the server's
    /// CertificateVerify.
    fn signature_algorithms() -> rustls::crypto::WebPkiSupportedAlgorithms {
        ensure_crypto();
        rustls::crypto::CryptoProvider::get_default()
            .map(|p| p.signature_verification_algorithms)
            .unwrap_or_else(|| {
                rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms
            })
    }

    fn generate_self_signed() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        // ZT-06: reuse the cert persisted in `ZTLP_QUIC_CERT_DIR` when the
        // operator mounted one (containers: a volume), else a fresh ephemeral
        // cert exactly as before.
        let dir = quic_cert_dir_from_env();
        let (certs, key) = match &dir {
            Some(dir) => load_or_generate_self_signed_in(dir),
            None => generate_ephemeral_self_signed(),
        };
        publish_server_cert(&certs, dir.as_deref());
        (certs, key)
    }

    /// Lowercase hex SHA-256 of a DER certificate: the value clients pin and
    /// the value a gateway publishes as `quic_cert_sha256` in its SVC record.
    pub fn cert_sha256_hex(der: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(der))
    }

    static PUBLISHED_CERT_SHA256: std::sync::RwLock<Option<String>> = std::sync::RwLock::new(None);

    /// Fingerprint of the cert the QUIC server of this process last bound
    /// (NS-anchored trust, task 3.4). `ztlp listen` publishes it in its SVC
    /// record so clients can check the gateway cert against an NS-signed
    /// value. `None` until a server endpoint is bound.
    pub fn published_server_cert_sha256() -> Option<String> {
        PUBLISHED_CERT_SHA256.read().ok().and_then(|g| g.clone())
    }

    fn publish_server_cert(certs: &[CertificateDer<'static>], dir: Option<&std::path::Path>) {
        let Some(leaf) = certs.first() else { return };
        let fp = cert_sha256_hex(leaf.as_ref());
        match dir {
            Some(d) => tracing::info!("QUIC cert sha256={} persisted={}", fp, d.display()),
            None => tracing::warn!(
                "QUIC cert sha256={} persisted=ephemeral (set ZTLP_QUIC_CERT_DIR so the cert survives restarts)",
                fp
            ),
        }
        if let Ok(mut g) = PUBLISHED_CERT_SHA256.write() {
            *g = Some(fp);
        }
    }

    fn generate_ephemeral_self_signed() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        (
            vec![cert.cert.into()],
            PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into()),
        )
    }

    /// Directory holding the gateway's persisted QUIC identity (ZT-06), from
    /// `ZTLP_QUIC_CERT_DIR`. Unset/blank means "no persistence": a fresh cert
    /// per bind, the historical behaviour.
    ///
    /// Why: clients pin the gateway's self-signed cert on first use (TOFU).
    /// A fresh cert on every process start meant every container recreate or
    /// restart invalidated every client's pin, and each affected device had to
    /// clear its pin by hand before the site would load again.
    fn quic_cert_dir_from_env() -> Option<std::path::PathBuf> {
        parse_cert_dir(std::env::var("ZTLP_QUIC_CERT_DIR").ok().as_deref())
    }

    fn parse_cert_dir(v: Option<&str>) -> Option<std::path::PathBuf> {
        let v = v?.trim();
        if v.is_empty() {
            None
        } else {
            Some(std::path::PathBuf::from(v))
        }
    }

    const QUIC_CERT_FILE: &str = "quic-cert.der";
    const QUIC_KEY_FILE: &str = "quic-key.der";

    /// Load the persisted self-signed cert + key from `dir`, creating and
    /// saving them on first use. Never fatal: if the directory is unusable the
    /// caller still gets a working (ephemeral) cert, and a corrupt or
    /// half-written pair is regenerated rather than crashing the gateway.
    fn load_or_generate_self_signed_in(
        dir: &std::path::Path,
    ) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        // ServerConfig::builder() below needs a process crypto provider.
        ensure_crypto();
        let cert_path = dir.join(QUIC_CERT_FILE);
        let key_path = dir.join(QUIC_KEY_FILE);

        if let (Ok(cert_der), Ok(key_der)) = (std::fs::read(&cert_path), std::fs::read(&key_path)) {
            if !cert_der.is_empty() && !key_der.is_empty() {
                let key = PrivateKeyDer::Pkcs8(key_der.into());
                let cert = CertificateDer::from(cert_der);
                // Refuse a pair rustls cannot actually serve (corrupt file).
                if rustls::ServerConfig::builder()
                    .with_no_client_auth()
                    .with_single_cert(vec![cert.clone()], key.clone_key())
                    .is_ok()
                {
                    return (vec![cert], key);
                }
                tracing::warn!(
                    "persisted QUIC cert in {} is unusable; generating a new one",
                    dir.display()
                );
            }
        }

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der: CertificateDer<'static> = cert.cert.into();
        let key_der = cert.key_pair.serialize_der();

        if let Err(e) = persist_quic_identity(dir, cert_der.as_ref(), &key_der) {
            tracing::warn!(
                "could not persist the QUIC cert to {} ({e}); clients will have to re-pin after a restart",
                dir.display()
            );
        } else {
            tracing::info!(
                "generated and saved a persistent QUIC cert in {}",
                dir.display()
            );
        }
        (vec![cert_der], PrivateKeyDer::Pkcs8(key_der.into()))
    }

    fn persist_quic_identity(
        dir: &std::path::Path,
        cert_der: &[u8],
        key_der: &[u8],
    ) -> std::io::Result<()> {
        std::fs::create_dir_all(dir)?;
        // Write to a temp name then rename, so a crash mid-write can never
        // leave a cert without its key (or vice versa).
        for (name, bytes) in [(QUIC_KEY_FILE, key_der), (QUIC_CERT_FILE, cert_der)] {
            let tmp = dir.join(format!("{name}.tmp"));
            std::fs::write(&tmp, bytes)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if name == QUIC_KEY_FILE {
                    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
                }
            }
            std::fs::rename(&tmp, dir.join(name))?;
        }
        Ok(())
    }

    #[derive(Debug, Clone)]
    pub struct QuicConnection {
        pub inner: quinn::Connection,
        /// Lowercase hex SHA-256 of the peer's DER certificate, captured from
        /// the finished TLS handshake. `None` for a connection this crate did
        /// not establish (or when rustls exposes no leaf).
        peer_cert_sha256: Option<String>,
    }

    impl QuicConnection {
        /// Lowercase hex SHA-256 of the certificate the peer presented, or
        /// `None` when unknown.
        ///
        /// The value is what a gateway publishes as `quic_cert_sha256` in its
        /// SVC record and what a TOFU pin file holds, so it can be compared
        /// against either — that is how the direct-first dial checks that two
        /// candidate addresses belong to the SAME gateway
        /// (`multi_candidate_dial::QuicHandshakeDialer`).
        pub fn peer_cert_sha256(&self) -> Option<&str> {
            self.peer_cert_sha256.as_deref()
        }

        /// Wrap a quinn connection, reading the peer leaf certificate from it.
        fn from_connection(conn: quinn::Connection) -> Self {
            // `rustls` is re-exported by quinn (not a direct dependency of
            // this crate), and this accessor takes quinn's own rustls type.
            // rustls hands up the peer's chain as `Vec<CertificateDer>`; the
            // leaf is the first entry.
            let der = conn.peer_identity().and_then(|id| {
                id.downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
                    .ok()
                    .and_then(|chain| chain.first().cloned())
                    .map(|cert| cert_sha256_hex(cert.as_ref()))
            });
            Self {
                inner: conn,
                peer_cert_sha256: der,
            }
        }

        pub async fn open_bi(
            &self,
        ) -> Result<(quinn::SendStream, quinn::RecvStream), QuicTransportError> {
            Ok(self.inner.open_bi().await?)
        }

        pub async fn accept_bi(
            &self,
        ) -> Result<(quinn::SendStream, quinn::RecvStream), QuicTransportError> {
            Ok(self.inner.accept_bi().await?)
        }

        pub fn close(&self) {
            self.inner.close(0u32.into(), b"closed");
        }
    }

    /// `quinn::Endpoint::client(addr)` equivalent that installs
    /// [`super::client_endpoint_config`] (relay-routable CIDs).
    fn client_endpoint_bind(bind_addr: SocketAddr) -> Result<quinn::Endpoint, QuicTransportError> {
        let socket = std::net::UdpSocket::bind(bind_addr)?;
        socket.set_nonblocking(true)?;
        Ok(quinn::Endpoint::new(
            super::client_endpoint_config(),
            None,
            socket,
            Arc::new(quinn::TokioRuntime),
        )?)
    }

    #[derive(Debug)]
    pub struct QuicEndpoint {
        pub _cfg: QuicEndpointConfig,
        pub inner: quinn::Endpoint,
    }

    impl QuicEndpoint {
        pub async fn bind(cfg: QuicEndpointConfig) -> Result<Self, QuicTransportError> {
            let bind_addr = cfg.bind.unwrap_or_else(|| "0.0.0.0:0".parse().unwrap());
            let std_socket = std::net::UdpSocket::bind(bind_addr)?;
            Self::bind_with_socket(cfg, std_socket)
        }

        /// Bind a QUIC server using a caller-supplied `std::net::UdpSocket`.
        ///
        /// This lets the caller pre-bind the socket so it can do things on
        /// the underlying datagram socket (e.g. send a non-QUIC
        /// GATEWAY_REGISTER packet to a ZTLP relay) *before* handing
        /// ownership to Quinn. Pair with `try_clone()` on the original
        /// `std::net::UdpSocket` if you need to keep using the socket
        /// afterwards (the kernel socket is shared between both fds, so
        /// outbound packets all originate from the same `(ip, port)` —
        /// which is exactly what the relay's GATEWAY_REGISTER address
        /// mapping needs to match the gateway's QUIC listener).
        ///
        /// The supplied socket is automatically put into non-blocking mode
        /// for Quinn's tokio runtime.
        pub fn bind_with_socket(
            cfg: QuicEndpointConfig,
            std_socket: std::net::UdpSocket,
        ) -> Result<Self, QuicTransportError> {
            ensure_crypto();
            let (certs, key) = generate_self_signed();
            let mut server_crypto = rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .map_err(|e| {
                    QuicTransportError::Endpoint(std::io::Error::new(std::io::ErrorKind::Other, e))
                })?;

            server_crypto.alpn_protocols = cfg.alpn.clone();
            let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(
                quinn::crypto::rustls::QuicServerConfig::try_from(server_crypto).unwrap(),
            ));

            // v0.29.3: apply the idle-timeout / keepalive transport tuning so
            // gateway-side tunnels survive a 60s relay-sweeper tick and don't
            // get torn down by Quinn defaults under the relay's added RTT.
            // See QuicEndpointConfig field docs.
            let mut transport_config = apply_ztlp_transport_tuning(
                quinn::TransportConfig::default(),
                cfg.max_idle_timeout_ms,
                cfg.keep_alive_interval_ms,
                cfg.windows,
            );
            server_config.transport_config(Arc::new(transport_config));

            // Quinn requires the socket be non-blocking for the tokio runtime.
            std_socket.set_nonblocking(true)?;

            let endpoint = quinn::Endpoint::new(
                quinn::EndpointConfig::default(),
                Some(server_config),
                std_socket,
                Arc::new(quinn::TokioRuntime),
            )?;

            Ok(Self {
                _cfg: cfg,
                inner: endpoint,
            })
        }

        /// Variant of `bind_with_socket` that accepts a custom
        /// [`quinn::Runtime`] instead of the default `TokioRuntime`.
        ///
        /// Used by `ztlp listen --punch` to install a
        /// [`crate::punch_socket::PunchRuntime`] that intercepts
        /// hole-punch protocol bytes before Quinn sees them. The
        /// runtime's `wrap_udp_socket` is called by quinn with the
        /// provided std socket, producing the AsyncUdpSocket that
        /// powers the endpoint.
        pub fn bind_with_socket_and_runtime(
            cfg: QuicEndpointConfig,
            std_socket: std::net::UdpSocket,
            runtime: Arc<dyn quinn::Runtime>,
        ) -> Result<Self, QuicTransportError> {
            ensure_crypto();
            let (certs, key) = generate_self_signed();
            let mut server_crypto = rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .map_err(|e| QuicTransportError::Endpoint(std::io::Error::other(e)))?;

            server_crypto.alpn_protocols = cfg.alpn.clone();
            let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(
                quinn::crypto::rustls::QuicServerConfig::try_from(server_crypto).unwrap(),
            ));

            let transport_config = apply_ztlp_transport_tuning(
                quinn::TransportConfig::default(),
                cfg.max_idle_timeout_ms,
                cfg.keep_alive_interval_ms,
                cfg.windows,
            );
            server_config.transport_config(Arc::new(transport_config));

            std_socket.set_nonblocking(true)?;

            let endpoint = quinn::Endpoint::new(
                quinn::EndpointConfig::default(),
                Some(server_config),
                std_socket,
                runtime,
            )?;

            Ok(Self {
                _cfg: cfg,
                inner: endpoint,
            })
        }

        pub async fn connect_with_socket(
            cfg: QuicEndpointConfig,
            remote: SocketAddr,
            server_name: &str,
            std_socket: std::net::UdpSocket,
        ) -> Result<QuicConnection, QuicTransportError> {
            Self::connect_with_socket_for_service(
                cfg,
                remote,
                server_name,
                std_socket,
                None,
                super::CertExpectation::default(),
            )
            .await
        }

        /// Same as [`Self::connect_with_socket`], but a RELAYED dial passes
        /// `relayed_service = Some(service)` so the TOFU pin is scoped to that
        /// service instead of being shared by every service behind the relay
        /// (ZT-04, see [`pin_key_for_service`]). Direct dials pass `None`.
        pub async fn connect_with_socket_for_service(
            cfg: QuicEndpointConfig,
            remote: SocketAddr,
            server_name: &str,
            std_socket: std::net::UdpSocket,
            relayed_service: Option<&str>,
            expect: super::CertExpectation,
        ) -> Result<QuicConnection, QuicTransportError> {
            Self::connect_with_socket_in_pin_dir(
                cfg,
                remote,
                server_name,
                std_socket,
                relayed_service,
                expect,
                None,
            )
            .await
        }

        /// Same as [`Self::connect_with_socket_for_service`], with the TOFU
        /// pin directory made explicit. `pin_dir = None` is the default
        /// `~/.ztlp/quic_pins` and is what every production caller passes;
        /// `Some(dir)` lets a caller (tests) keep its pins out of the user's
        /// real pin directory. The pin key, the certificate decision and the
        /// TLS signature check are identical in both cases.
        pub async fn connect_with_socket_in_pin_dir(
            cfg: QuicEndpointConfig,
            remote: SocketAddr,
            server_name: &str,
            std_socket: std::net::UdpSocket,
            relayed_service: Option<&str>,
            expect: super::CertExpectation,
            pin_dir: Option<std::path::PathBuf>,
        ) -> Result<QuicConnection, QuicTransportError> {
            let verifier = TofuCertVerifier::for_dial(
                &pin_key_for_service(remote, server_name, relayed_service),
                remote.to_string(),
                server_name.to_string(),
                expect,
            );
            Self::connect_with_verifier(cfg, remote, server_name, std_socket, verifier, pin_dir)
                .await
        }

        /// A DIRECT dial to a peer whose certificate this device already
        /// trusts (v0.37.2): `trusted_fp` is the lowercase hex SHA-256 from
        /// the device's pin store for that peer, e.g. the pin written when it
        /// was last reached through the relay.
        ///
        /// The peer must present exactly that certificate. The pin of
        /// `remote` itself is not consulted, so a pin left over from the
        /// gateway's previous certificate cannot fail the dial; on success
        /// it is rewritten to the trusted certificate.
        ///
        /// A name-server-verified fingerprint does not go through here: pass
        /// it as the [`CertExpectation`](super::CertExpectation) of
        /// [`Self::connect_with_socket_in_pin_dir`].
        pub async fn connect_with_socket_trusting(
            cfg: QuicEndpointConfig,
            remote: SocketAddr,
            server_name: &str,
            std_socket: std::net::UdpSocket,
            trusted_fp: &str,
            pin_dir: Option<std::path::PathBuf>,
        ) -> Result<QuicConnection, QuicTransportError> {
            let mut verifier = TofuCertVerifier::for_dial(
                &pin_key_for(remote, server_name),
                remote.to_string(),
                server_name.to_string(),
                super::CertExpectation::default(),
            );
            verifier.trusted_fp = Some(trusted_fp.trim().to_ascii_lowercase());
            Self::connect_with_verifier(cfg, remote, server_name, std_socket, verifier, pin_dir)
                .await
        }

        async fn connect_with_verifier(
            cfg: QuicEndpointConfig,
            remote: SocketAddr,
            server_name: &str,
            std_socket: std::net::UdpSocket,
            mut verifier: TofuCertVerifier,
            pin_dir: Option<std::path::PathBuf>,
        ) -> Result<QuicConnection, QuicTransportError> {
            ensure_crypto();
            match pin_dir {
                Some(dir) => verifier.pin_dir = dir,
                // The legacy per-SNI pin only ever lived in the default dir.
                None => cleanup_legacy_pins_once(server_name),
            }
            let mut client_crypto = rustls::ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(verifier))
                .with_no_client_auth();

            client_crypto.alpn_protocols = cfg.alpn.clone();
            let mut client_config = quinn::ClientConfig::new(Arc::new(
                quinn::crypto::rustls::QuicClientConfig::try_from(client_crypto).unwrap(),
            ));

            // v0.29.3: matching transport tuning for the client side. See
            // QuicEndpointConfig field docs for rationale.
            let transport_config = apply_ztlp_transport_tuning(
                quinn::TransportConfig::default(),
                cfg.max_idle_timeout_ms,
                cfg.keep_alive_interval_ms,
                cfg.windows,
            );
            client_config.transport_config(Arc::new(transport_config));

            std_socket.set_nonblocking(true)?;
            let mut endpoint = quinn::Endpoint::new(
                // Relay-routable CIDs: see RelayRoutableCidGenerator.
                super::client_endpoint_config(),
                None,
                std_socket,
                Arc::new(quinn::TokioRuntime),
            )?;
            endpoint.set_default_client_config(client_config);

            let conn = endpoint.connect(remote, server_name)?.await?;
            Ok(QuicConnection::from_connection(conn))
        }

        pub async fn connect(
            cfg: QuicEndpointConfig,
            remote: SocketAddr,
            server_name: &str,
        ) -> Result<QuicConnection, QuicTransportError> {
            ensure_crypto();
            cleanup_legacy_pins_once(server_name);
            let mut client_crypto = rustls::ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(
                    // SEC-9 (CodeRabbit PR #165 line 1026): carry the
                    // caller-supplied gateway / SNI so a TOFU fallback warning
                    // names the REAL remote, not the pin key.
                    TofuCertVerifier::for_dial(
                        &pin_key_for(remote, server_name),
                        remote.to_string(),
                        server_name.to_string(),
                        super::CertExpectation::default(),
                    ),
                ))
                .with_no_client_auth();

            client_crypto.alpn_protocols = cfg.alpn.clone();
            let mut client_config = quinn::ClientConfig::new(Arc::new(
                quinn::crypto::rustls::QuicClientConfig::try_from(client_crypto).unwrap(),
            ));

            // v0.29.3: matching transport tuning for the OS-socket-managed
            // client path.
            let transport_config = apply_ztlp_transport_tuning(
                quinn::TransportConfig::default(),
                cfg.max_idle_timeout_ms,
                cfg.keep_alive_interval_ms,
                cfg.windows,
            );
            client_config.transport_config(Arc::new(transport_config));

            let bind_addr = cfg.bind.unwrap_or_else(|| "0.0.0.0:0".parse().unwrap());
            let mut endpoint = client_endpoint_bind(bind_addr)?;
            endpoint.set_default_client_config(client_config);

            let conn = endpoint.connect(remote, server_name)?.await?;
            Ok(QuicConnection::from_connection(conn))
        }

        pub async fn accept(&self) -> Result<QuicConnection, QuicTransportError> {
            let incoming = self.inner.accept().await.ok_or_else(|| {
                QuicTransportError::Endpoint(std::io::Error::new(
                    std::io::ErrorKind::Other,
                    "endpoint closed",
                ))
            })?;
            Ok(QuicConnection::from_connection(incoming.await?))
        }
    }

    /// Persistent QUIC **client** endpoint.
    ///
    /// Root-cause fix for the reconnect-churn instability (feature/
    /// quic-churn-stability, 2026-08-18 AWS `ztlp-test` validation):
    ///
    /// [`QuicEndpoint::connect`] / [`QuicEndpoint::connect_with_socket`]
    /// each create a *brand-new* `quinn::Endpoint` (a fresh UDP socket +
    /// a fresh driver task + a fresh connection-ID space) for every single
    /// connection. Quinn's `Endpoint` is designed to be **long-lived and
    /// host many connections** on one socket/driver — creating one per
    /// connection is both wasteful and the source of churn instability:
    /// under rapid reconnects (the `ztlp-client` benchmark opens a fresh
    /// tunnel per transfer size, and the auto-reconnect supervisor
    /// re-establishes the tunnel on every disconnect) the rapid
    /// socket-bind / driver-spawn / CID-space churn produces
    /// non-deterministic failures observed live on the AWS box —
    /// `discarding possible duplicate packet`, `failed to authenticate
    /// packet`, and `connect` timeouts on the 2nd+ rapid reconnect.
    ///
    /// This type owns ONE persistent `quinn::Endpoint` and opens many
    /// [`QuicConnection`]s on it via [`connect_peer`](Self::connect_peer).
    /// The socket, driver task, and CID space are stable across reconnects,
    /// so reconnect churn no longer tears down and rebuilds the transport.
    ///
    /// `Clone` is shallow: `quinn::Endpoint` is internally `Arc`-backed, so
    /// cloning shares the SAME underlying socket/driver/CID space — the
    /// clone is another handle to the one persistent endpoint (useful for
    /// concurrent reconnect tasks sharing the endpoint).
    #[derive(Debug, Clone)]
    pub struct QuicClientEndpoint {
        cfg: QuicEndpointConfig,
        inner: quinn::Endpoint,
        bind_addr: SocketAddr,
        /// The endpoint's stable TOFU pin key (generated once, pid + clock).
        /// Every per-connection verifier built by [`connect_peer`](Self::connect_peer)
        /// pins under this key, so the pin file is stable across reconnects.
        pin_key: String,
    }

    impl QuicClientEndpoint {
        /// Create a persistent client endpoint on an ephemeral loopback /
        /// wildcard bind (matching [`QuicEndpoint::connect`]'s bind
        /// behavior). Reuse this endpoint for the lifetime of the session;
        /// every reconnect calls [`connect_peer`](Self::connect_peer) on
        /// the SAME endpoint instead of rebuilding it.
        pub async fn new(cfg: QuicEndpointConfig) -> Result<Self, QuicTransportError> {
            ensure_crypto();
            let bind_addr = cfg.bind.unwrap_or_else(|| "0.0.0.0:0".parse().unwrap());
            let endpoint = client_endpoint_bind(bind_addr)?;
            let actual = endpoint.local_addr()?;
            Self::from_endpoint(cfg, endpoint, actual)
                .await
                .map(|mut e| {
                    e.bind_addr = actual;
                    e
                })
        }

        /// Create a persistent client endpoint over a caller-supplied UDP
        /// socket (matching [`QuicEndpoint::connect_with_socket`]). Use this
        /// when the caller needs to send non-QUIC bytes (relay
        /// `GATEWAY_REGISTER`) on the same socket before connecting.
        pub async fn new_with_socket(
            cfg: QuicEndpointConfig,
            std_socket: std::net::UdpSocket,
        ) -> Result<Self, QuicTransportError> {
            ensure_crypto();
            let bind_addr = std_socket.local_addr()?;
            std_socket.set_nonblocking(true)?;
            let endpoint = quinn::Endpoint::new(
                // Relay-routable CIDs: see RelayRoutableCidGenerator.
                super::client_endpoint_config(),
                None,
                std_socket,
                Arc::new(quinn::TokioRuntime),
            )?;
            Self::from_endpoint(cfg, endpoint, bind_addr).await
        }

        /// Shared setup: build the per-connection client-config factory
        /// (TOFU verifier + ZTLP transport tuning) for the given endpoint.
        async fn from_endpoint(
            cfg: QuicEndpointConfig,
            endpoint: quinn::Endpoint,
            bind_addr: SocketAddr,
        ) -> Result<Self, QuicTransportError> {
            // The pin is keyed by a per-endpoint unique name (pid + clock) so
            // it never collides across runs / multiple persistent endpoints
            // (e.g. in tests, where a fresh server generates a fresh ephemeral
            // cert each run). The pin *value* is still enforced consistently
            // for the endpoint's lifetime.
            //
            // SEC-9 (M5 + CodeRabbit PR #165 line 2056): the key is NOT a
            // gateway identity, so a TOFU fallback warning must not name it.
            // [`connect_peer`](Self::connect_peer) therefore builds a
            // PER-CONNECTION verifier (and per-connection `ClientConfig`)
            // carrying the real remote address + SNI, and connects with it —
            // overlapping dials on one endpoint can never race on a shared
            // identity slot, and the pin key (and pin file) stays the same.
            let pin_key = format!(
                "ztlp-persistent-client-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            );
            // No default client config is installed: every connection supplies
            // its own via `connect_with` (see `connect_peer`).
            Ok(Self {
                cfg,
                inner: endpoint,
                bind_addr,
                pin_key,
            })
        }

        /// Build a per-connection `ClientConfig` for `remote` / `server_name`:
        /// a fresh TOFU verifier pinned under the endpoint's stable pin key,
        /// carrying the REAL dialed gateway + SNI for the warning, plus the
        /// ZTLP transport tuning.
        fn per_connection_client_config(
            &self,
            remote: SocketAddr,
            server_name: &str,
        ) -> quinn::ClientConfig {
            self.per_connection_client_config_with_expect(
                remote,
                server_name,
                super::CertExpectation::default(),
            )
        }

        /// SEC-88 fix: variant that accepts the resolved certificate expectation
        /// from the caller instead of using `CertExpectation::default()`. The
        /// persistent-endpoint path previously discarded the NS-resolved
        /// certificate expectation, allowing a fresh persistent endpoint to
        /// accept a different gateway certificate than the NS record named.
        fn per_connection_client_config_with_expect(
            &self,
            remote: SocketAddr,
            server_name: &str,
            expect: super::CertExpectation,
        ) -> quinn::ClientConfig {
            let verifier = TofuCertVerifier::for_dial(
                &self.pin_key,
                remote.to_string(),
                server_name.to_string(),
                expect,
            );
            let mut client_crypto = rustls::ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(verifier))
                .with_no_client_auth();
            client_crypto.alpn_protocols = self.cfg.alpn.clone();
            let mut client_config = quinn::ClientConfig::new(Arc::new(
                quinn::crypto::rustls::QuicClientConfig::try_from(client_crypto).unwrap(),
            ));
            let transport_config = apply_ztlp_transport_tuning(
                quinn::TransportConfig::default(),
                self.cfg.max_idle_timeout_ms,
                self.cfg.keep_alive_interval_ms,
                self.cfg.windows,
            );
            client_config.transport_config(Arc::new(transport_config));
            client_config
        }

        /// Open a NEW connection to `remote` on this persistent endpoint.
        ///
        /// This is the reconnect path: reuse the same socket / driver /
        /// CID space, only the connection is new. `server_name` is the
        /// ALPN / SNI name (ZTLP uses "localhost" for the inner Noise
        /// handshake; the real peer identity is established by the
        /// Noise_XX prologue over stream 0, not by this TLS layer).
        ///
        /// SEC-9 (CodeRabbit PR #165 line 2056): the connection's TOFU
        /// verifier is built PER CONNECTION and carries the real remote
        /// address (`gateway`) and SNI, so a TOFU fallback warning names the
        /// gateway actually dialed instead of the generated pin key. Because
        /// each dial has its own verifier + `ClientConfig`, overlapping
        /// `connect_peer` calls on one endpoint can never mix dial identities
        /// in a warning. The pin key is unchanged, so existing pin files keep
        /// matching and certificate acceptance is untouched.
        pub async fn connect_peer(
            &self,
            remote: SocketAddr,
            server_name: &str,
        ) -> Result<QuicConnection, QuicTransportError> {
            let client_config = self.per_connection_client_config(remote, server_name);
            let conn = self
                .inner
                .connect_with(client_config, remote, server_name)?
                .await?;
            Ok(QuicConnection::from_connection(conn))
        }

        /// SEC-88 fix: variant that accepts the resolved certificate expectation
        /// from the caller. The persistent-endpoint path previously used
        /// `connect_peer` which always applied `CertExpectation::default()`,
        /// discarding the NS-resolved certificate trust. This variant lets the
        /// caller pass the resolved `ns_expect` so the persistent path enforces
        /// the same certificate decision as ordinary QUIC.
        pub async fn connect_peer_with_expect(
            &self,
            remote: SocketAddr,
            server_name: &str,
            expect: super::CertExpectation,
        ) -> Result<QuicConnection, QuicTransportError> {
            let client_config =
                self.per_connection_client_config_with_expect(remote, server_name, expect);
            let conn = self
                .inner
                .connect_with(client_config, remote, server_name)?
                .await?;
            Ok(QuicConnection::from_connection(conn))
        }

        /// The local (ip, port) this endpoint is bound to. The relay's
        /// `GATEWAY_REGISTER` 5-tuple mapping and the NS `CLIENT_ROUTE`
        /// both key off the client's source address — callers must use
        /// THIS address (not a freshly-bound one) so the mapping stays
        /// consistent across reconnects on the same endpoint.
        pub fn local_addr(&self) -> Result<SocketAddr, QuicTransportError> {
            Ok(self.bind_addr)
        }

        /// The local (ip, port) from the live socket (authoritative —
        /// reflects the kernel-bound port after an ephemeral `:0` bind).
        pub fn actual_local_addr(&self) -> Result<SocketAddr, QuicTransportError> {
            Ok(self.inner.local_addr()?)
        }
    }

    #[cfg(test)]
    mod tofu_tests {
        // Used by `pinned_lookup_tests` below as well.
        use super::*;
        use rustls::client::danger::ServerCertVerifier;

        fn fake_cert(seed: u8) -> CertificateDer<'static> {
            // Not a real X.509 cert — TofuCertVerifier only hashes the
            // raw bytes, it never parses the cert structure (that's
            // the whole point: no PKI, just fingerprint pinning).
            CertificateDer::from(vec![seed; 64])
        }

        fn fixed_now() -> rustls::pki_types::UnixTime {
            rustls::pki_types::UnixTime::since_unix_epoch(std::time::Duration::from_secs(0))
        }

        fn fake_server_name() -> rustls::pki_types::ServerName<'static> {
            rustls::pki_types::ServerName::try_from("test.ztlp.local").unwrap()
        }

        #[test]
        fn test_first_connection_pins_and_accepts() {
            let tmp = tempfile_dir();
            let verifier = TofuCertVerifier::with_pin_dir("gw1.example.com", tmp.clone());
            let cert = fake_cert(0xAA);

            let result =
                verifier.verify_server_cert(&cert, &[], &fake_server_name(), &[], fixed_now());
            assert!(
                result.is_ok(),
                "first connection should be accepted and pinned"
            );

            // A pin file should now exist.
            let pin_path = verifier.pin_path();
            assert!(pin_path.exists(), "pin file should have been created");

            let _ = std::fs::remove_dir_all(&tmp);
        }

        #[test]
        fn test_matching_cert_accepted_on_second_connection() {
            let tmp = tempfile_dir();
            let verifier = TofuCertVerifier::with_pin_dir("gw2.example.com", tmp.clone());
            let cert = fake_cert(0xBB);

            // First connection pins it.
            assert!(verifier
                .verify_server_cert(&cert, &[], &fake_server_name(), &[], fixed_now())
                .is_ok());

            // Second connection with the SAME cert must also succeed.
            let result =
                verifier.verify_server_cert(&cert, &[], &fake_server_name(), &[], fixed_now());
            assert!(
                result.is_ok(),
                "matching cert on 2nd connection should be accepted"
            );

            let _ = std::fs::remove_dir_all(&tmp);
        }

        #[test]
        fn test_mismatched_cert_rejected_mitm_scenario() {
            let tmp = tempfile_dir();
            let verifier = TofuCertVerifier::with_pin_dir("gw3.example.com", tmp.clone());
            let real_cert = fake_cert(0xCC);
            let mitm_cert = fake_cert(0xDD); // different bytes = different fingerprint

            // First connection pins the REAL cert.
            assert!(verifier
                .verify_server_cert(&real_cert, &[], &fake_server_name(), &[], fixed_now())
                .is_ok());

            // A MITM presenting a DIFFERENT cert on a later connection
            // (attempt to the same server_name) must be REJECTED — this
            // is the exact scenario lqq-wjuo's NoCertVerifier failed to
            // stop.
            let result =
                verifier.verify_server_cert(&mitm_cert, &[], &fake_server_name(), &[], fixed_now());
            assert!(
                result.is_err(),
                "MITM presenting a different cert MUST be rejected, not silently accepted"
            );

            let _ = std::fs::remove_dir_all(&tmp);
        }

        #[test]
        fn only_one_certificate_can_win_a_simultaneous_first_use() {
            for _ in 0..50 {
                let dir = tempfile::tempdir().unwrap();
                let start = std::sync::Barrier::new(8);
                let accepted: Vec<bool> = std::thread::scope(|scope| {
                    let dials: Vec<_> = (0..8u8)
                        .map(|n| {
                            let (dir, start) = (dir.path().to_path_buf(), &start);
                            scope.spawn(move || {
                                let verifier = TofuCertVerifier::with_pin_dir("gw.example", dir);
                                start.wait();
                                verifier
                                    .verify_or_pin(&CertificateDer::from(vec![n; 32]))
                                    .is_ok()
                            })
                        })
                        .collect();
                    dials.into_iter().map(|d| d.join().unwrap()).collect()
                });
                assert_eq!(accepted.iter().filter(|ok| **ok).count(), 1);
            }
        }

        #[test]
        fn an_unreadable_pin_is_refused_and_kept() {
            let dir = tempfile::tempdir().unwrap();
            let verifier = TofuCertVerifier::with_pin_dir("gw.example", dir.path().to_path_buf());
            // Not text, so reading it fails for every user, root included.
            let unreadable = [0xFFu8, 0xFE, 0x00];
            std::fs::write(verifier.pin_path(), unreadable).unwrap();
            let cert = CertificateDer::from(vec![1u8; 32]);
            let err = verifier.verify_or_pin(&cert).unwrap_err();
            assert!(err.contains("cannot read"), "{err}");
            assert_eq!(std::fs::read(verifier.pin_path()).unwrap(), unreadable);
        }

        #[test]
        fn a_blank_pin_file_counts_as_not_pinned_yet() {
            // Left behind when an older version was interrupted mid-write.
            let dir = tempfile::tempdir().unwrap();
            let verifier = TofuCertVerifier::with_pin_dir("gw.example", dir.path().to_path_buf());
            let cert = CertificateDer::from(vec![1u8; 32]);
            std::fs::write(verifier.pin_path(), "").unwrap();
            verifier.verify_or_pin(&cert).unwrap();
            // It is now pinned, so another certificate is refused.
            let other = CertificateDer::from(vec![2u8; 32]);
            assert!(verifier.verify_or_pin(&other).is_err());
        }

        #[test]
        fn test_different_server_names_have_independent_pins() {
            let tmp = tempfile_dir();
            let verifier_a = TofuCertVerifier::with_pin_dir("host-a.example.com", tmp.clone());
            let verifier_b = TofuCertVerifier::with_pin_dir("host-b.example.com", tmp.clone());
            let cert_a = fake_cert(0x11);
            let cert_b = fake_cert(0x22);

            assert!(verifier_a
                .verify_server_cert(&cert_a, &[], &fake_server_name(), &[], fixed_now())
                .is_ok());
            assert!(verifier_b
                .verify_server_cert(&cert_b, &[], &fake_server_name(), &[], fixed_now())
                .is_ok());

            // host-a's pinned cert should NOT satisfy host-b's pin and
            // vice versa (independent files).
            assert_ne!(verifier_a.pin_path(), verifier_b.pin_path());

            let _ = std::fs::remove_dir_all(&tmp);
        }

        #[test]
        fn test_server_name_sanitized_against_path_traversal() {
            let tmp = tempfile_dir();
            // A malicious/crafted server_name attempting path traversal.
            let verifier = TofuCertVerifier::with_pin_dir("../../etc/passwd", tmp.clone());
            let path = verifier.pin_path();

            // The resulting path must stay INSIDE tmp — no ".." components
            // should survive sanitization.
            assert!(
                path.starts_with(&tmp),
                "sanitized pin path must stay within the pin directory, got: {}",
                path.display()
            );
            assert!(
                !path.to_string_lossy().contains(".."),
                "sanitized pin path must not contain '..' components"
            );

            let _ = std::fs::remove_dir_all(&tmp);
        }

        // ── ZT-06: gateway cert survives a restart (2026-10-09) ────────────
        //
        // The gateway generated a fresh self-signed cert on every bind, so a
        // container recreate invalidated every client's TOFU pin and each
        // device had to clear a pin file by hand. With ZTLP_QUIC_CERT_DIR set
        // (a mounted volume) the same cert is reused.
        #[test]
        fn persisted_quic_cert_is_reused_across_binds() {
            let dir = tempfile_dir();
            let (c1, _k1) = load_or_generate_self_signed_in(&dir);
            let (c2, _k2) = load_or_generate_self_signed_in(&dir);
            assert_eq!(
                c1[0].as_ref(),
                c2[0].as_ref(),
                "second bind must serve the SAME cert so client pins stay valid"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn without_a_cert_dir_each_bind_still_gets_a_fresh_cert() {
            // historical behaviour must be unchanged when nothing is mounted
            let a = generate_ephemeral_self_signed();
            let b = generate_ephemeral_self_signed();
            assert_ne!(a.0[0].as_ref(), b.0[0].as_ref());
        }

        #[test]
        fn persisted_cert_files_are_written_and_the_key_is_private() {
            let dir = tempfile_dir();
            let _ = load_or_generate_self_signed_in(&dir);
            assert!(dir.join(QUIC_CERT_FILE).is_file());
            assert!(dir.join(QUIC_KEY_FILE).is_file());
            assert!(
                !dir.join(format!("{QUIC_CERT_FILE}.tmp")).exists()
                    && !dir.join(format!("{QUIC_KEY_FILE}.tmp")).exists(),
                "no temp files left behind"
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(dir.join(QUIC_KEY_FILE))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(mode, 0o600, "private key must not be group/world readable");
            }
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn corrupt_persisted_cert_is_regenerated_not_fatal() {
            let dir = tempfile_dir();
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(QUIC_CERT_FILE), b"not a certificate").unwrap();
            std::fs::write(dir.join(QUIC_KEY_FILE), b"not a key").unwrap();
            let (certs, key) = load_or_generate_self_signed_in(&dir);
            // must be a pair rustls can actually serve
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(certs.clone(), key)
                .expect("regenerated pair must be usable");
            // and it replaced the garbage, so the NEXT bind is stable again
            let (again, _) = load_or_generate_self_signed_in(&dir);
            assert_eq!(certs[0].as_ref(), again[0].as_ref());
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn unwritable_cert_dir_falls_back_to_a_working_cert() {
            // a path under a regular FILE cannot be created as a directory
            let base = tempfile_dir();
            std::fs::create_dir_all(&base).unwrap();
            let blocker = base.join("blocker");
            std::fs::write(&blocker, b"x").unwrap();
            let (certs, key) = load_or_generate_self_signed_in(&blocker.join("sub"));
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .expect("must still serve a cert when persistence fails");
            let _ = std::fs::remove_dir_all(&base);
        }

        #[test]
        fn blank_cert_dir_env_means_no_persistence() {
            // exercised through the parser, not the process environment
            // (mutating env in a shared test binary races other tests)
            assert_eq!(parse_cert_dir(None), None);
            assert_eq!(parse_cert_dir(Some("")), None);
            assert_eq!(parse_cert_dir(Some("   ")), None);
            assert_eq!(
                parse_cert_dir(Some(" /data/quic ")),
                Some(std::path::PathBuf::from("/data/quic"))
            );
        }

        // ── ZT-04: relayed dials must pin per SERVICE (2026-10-09) ──────────
        //
        // Every service reached through the relay is dialed at the SAME
        // `relay_ip:23095` with the SNI "localhost", so `pin_key_for` gave
        // the admin gateway and the ChooseForce gateway ONE shared pin. Each
        // has its own self-signed cert, so whichever service a device used
        // first worked and every other relayed service failed with
        // "QUIC certificate fingerprint ... does not match the pinned value".
        // A relayed dial's pin identity therefore includes the service name.
        #[test]
        fn relay_pin_key_is_per_service() {
            let relay: SocketAddr = "198.51.100.7:23095".parse().unwrap();
            let admin = pin_key_for_service(relay, "localhost", Some("admin"));
            let www = pin_key_for_service(relay, "localhost", Some("www"));
            assert_ne!(
                admin, www,
                "two services behind one relay must not share a TOFU pin"
            );
            assert_eq!(
                admin,
                pin_key_for_service(relay, "localhost", Some("admin")),
                "stable for the same service"
            );
        }

        #[test]
        fn direct_pin_key_is_unchanged_so_upgrade_does_not_churn_pins() {
            let gw: SocketAddr = "10.20.30.40:23097".parse().unwrap();
            assert_eq!(
                pin_key_for_service(gw, "localhost", None),
                pin_key_for(gw, "localhost"),
                "a direct dial has its own address, so its key must not change"
            );
        }

        #[test]
        fn relay_pin_key_differs_from_the_unscoped_relay_key() {
            let relay: SocketAddr = "198.51.100.7:23095".parse().unwrap();
            assert_ne!(
                pin_key_for_service(relay, "localhost", Some("admin")),
                pin_key_for(relay, "localhost"),
                "the old shared key must not be reused: it may hold another service's cert"
            );
        }

        #[test]
        fn relay_pin_key_service_is_case_insensitive_and_cannot_escape_the_pin_dir() {
            let relay: SocketAddr = "198.51.100.7:23095".parse().unwrap();
            assert_eq!(
                pin_key_for_service(relay, "localhost", Some("WWW")),
                pin_key_for_service(relay, "localhost", Some("www"))
            );
            // the key becomes a filename: a hostile service name must stay inside it
            let tmp = tempfile_dir();
            let v = TofuCertVerifier::with_pin_dir(
                &pin_key_for_service(relay, "localhost", Some("../../etc/passwd")),
                tmp.clone(),
            );
            let p = v.pin_path();
            assert_eq!(p.parent().unwrap(), tmp.as_path(), "{p:?}");
            let name = p.file_name().unwrap().to_string_lossy().to_string();
            assert!(
                !name.contains('/') && !name.contains('\\') && !name.contains(".."),
                "{name}"
            );
            let _ = std::fs::remove_dir_all(&tmp);
        }

        // ── Pin per GATEWAY ENDPOINT, not per SNI string (2026-10-05) ──────
        //
        // Every agent/CLI dial passes the fixed SNI "localhost" (gateways
        // serve a self-signed "localhost" cert). Keying the TOFU pin on the
        // SNI therefore produced ONE global pin: the first gateway ever
        // contacted was pinned and every other gateway was rejected as a
        // "fingerprint mismatch" (MITM-shaped failure). Found live with
        // direct-first dialing: the AI computer had the demo gateway pinned
        // under `localhost.pin`, so the ChooseForce gateway's direct dial
        // failed in 10 ms and fell back to the relay. `pin_key_for` derives
        // the pin identity from the dialed endpoint instead, so each
        // gateway gets its own TOFU pin while the wire SNI is unchanged.
        #[test]
        fn pin_key_is_per_remote_endpoint_not_per_sni() {
            let a: SocketAddr = "10.20.30.40:23097".parse().unwrap();
            let b: SocketAddr = "198.51.100.7:23095".parse().unwrap();
            let ka = pin_key_for(a, "localhost");
            let kb = pin_key_for(b, "localhost");
            assert_ne!(
                ka, kb,
                "two gateways behind the same SNI must not share a pin"
            );
            // stable for the same endpoint
            assert_eq!(ka, pin_key_for(a, "localhost"));
            // the SNI still participates (same ip:port, different SNI → different pin)
            assert_ne!(ka, pin_key_for(a, "gw.example"));
        }

        #[test]
        fn pin_key_sanitizes_into_a_single_safe_filename() {
            let tmp = tempfile_dir();
            let v6: SocketAddr = "[fe80::1]:23097".parse().unwrap();
            let key = pin_key_for(v6, "localhost");
            let verifier = TofuCertVerifier::with_pin_dir(&key, tmp.clone());
            let path = verifier.pin_path();
            assert!(path.starts_with(&tmp));
            assert_eq!(
                path.parent().unwrap(),
                tmp.as_path(),
                "no nested dirs from ':' or '[]'"
            );
            let _ = std::fs::remove_dir_all(&tmp);
        }

        // ── Legacy per-SNI pin cleanup (2026-10-05) ────────────────────────
        //
        // Installs that ran the per-SNI pinning left `<sni>.pin` files
        // (in practice one: `localhost.pin`). The new key never reads
        // them, so they are dead weight and, worse, misleading to anyone
        // debugging a pin problem. `remove_legacy_sni_pins` deletes exactly
        // the files the OLD scheme would have produced for `sni` and
        // nothing else: per-endpoint pins, backups and foreign files stay.
        #[test]
        fn legacy_cleanup_removes_only_the_old_sni_pin() {
            let tmp = tempfile_dir();
            std::fs::create_dir_all(&tmp).unwrap();
            let legacy = tmp.join("localhost.pin");
            let modern = tmp.join("localhost_10_20_30_40_23097.pin");
            let backup = tmp.join("localhost.pin.bak-demo");
            let other = tmp.join("gw_example.pin");
            for f in [&legacy, &modern, &backup, &other] {
                std::fs::write(f, "ab").unwrap();
            }
            let removed = remove_legacy_sni_pins(&tmp, "localhost");
            assert_eq!(removed, 1);
            assert!(!legacy.exists(), "legacy per-SNI pin must go");
            assert!(modern.exists(), "per-endpoint pin must stay");
            assert!(backup.exists(), "operator backups must stay");
            assert!(other.exists(), "unrelated pins must stay");
            let _ = std::fs::remove_dir_all(&tmp);
        }

        #[test]
        fn legacy_cleanup_is_a_noop_when_nothing_to_remove() {
            let tmp = tempfile_dir();
            // dir does not exist yet: must not panic or create it
            assert_eq!(remove_legacy_sni_pins(&tmp, "localhost"), 0);
            assert!(!tmp.exists());
            std::fs::create_dir_all(&tmp).unwrap();
            assert_eq!(remove_legacy_sni_pins(&tmp, "localhost"), 0);
            let _ = std::fs::remove_dir_all(&tmp);
        }

        // CodeRabbit (PR #117): a single process-wide `Once` cleaned only the
        // FIRST SNI it saw; a later dial with a different SNI never got its
        // legacy pin removed. Track completion per SNI instead.
        #[test]
        fn legacy_cleanup_is_tracked_per_sni_not_once_per_process() {
            let tmp = tempfile_dir();
            std::fs::create_dir_all(&tmp).unwrap();
            let done = std::sync::Mutex::new(std::collections::HashSet::<String>::new());
            std::fs::write(tmp.join("localhost.pin"), "ab").unwrap();
            std::fs::write(tmp.join("gw-example.pin"), "cd").unwrap();

            // first SNI cleaned
            assert_eq!(cleanup_legacy_pin_for(&tmp, "localhost", &done), 1);
            // a DIFFERENT sni is still cleaned afterwards (the old Once skipped it)
            assert_eq!(cleanup_legacy_pin_for(&tmp, "gw-example", &done), 1);
            assert!(!tmp.join("localhost.pin").exists());
            assert!(!tmp.join("gw-example.pin").exists());
            let _ = std::fs::remove_dir_all(&tmp);
        }

        #[test]
        fn legacy_cleanup_for_the_same_sni_runs_once() {
            let tmp = tempfile_dir();
            std::fs::create_dir_all(&tmp).unwrap();
            let done = std::sync::Mutex::new(std::collections::HashSet::<String>::new());
            std::fs::write(tmp.join("localhost.pin"), "ab").unwrap();
            assert_eq!(cleanup_legacy_pin_for(&tmp, "localhost", &done), 1);
            // a legacy file reappearing later in the same process is NOT touched
            // again (idempotent, no repeated filesystem work on the hot path)
            std::fs::write(tmp.join("localhost.pin"), "ab").unwrap();
            assert_eq!(cleanup_legacy_pin_for(&tmp, "localhost", &done), 0);
            assert!(tmp.join("localhost.pin").exists());
            let _ = std::fs::remove_dir_all(&tmp);
        }

        // ── Phase 1 (NS-anchored trust plan): the TLS CertificateVerify
        // signature must really be checked. Without it the pin proves
        // nothing: the cert is public, so a MITM can present the pinned
        // cert and sign the handshake with its own key.

        /// Sign `msg` with an rcgen key pair through the installed rustls
        /// provider (same code path a real QUIC server uses for
        /// CertificateVerify). Returns the scheme and signature bytes.
        fn sign_with(kp: &rcgen::KeyPair, msg: &[u8]) -> (rustls::SignatureScheme, Vec<u8>) {
            ensure_crypto();
            let provider = rustls::crypto::CryptoProvider::get_default().unwrap();
            let key = PrivateKeyDer::Pkcs8(kp.serialize_der().into());
            let signing_key = provider.key_provider.load_private_key(key).unwrap();
            let signer = signing_key
                .choose_scheme(&[rustls::SignatureScheme::ECDSA_NISTP256_SHA256])
                .expect("rcgen default key is ECDSA P-256");
            (signer.scheme(), signer.sign(msg).unwrap())
        }

        /// rustls keeps `DigitallySignedStruct::new` crate-private; build one
        /// from its TLS wire form (scheme u16 | len u16 | sig), exactly as a
        /// CertificateVerify message arrives off the network.
        fn dss_from(
            scheme: rustls::SignatureScheme,
            sig: Vec<u8>,
        ) -> rustls::DigitallySignedStruct {
            use rustls::internal::msgs::codec::Codec;
            let mut wire = Vec::with_capacity(4 + sig.len());
            wire.extend_from_slice(&u16::from(scheme).to_be_bytes());
            wire.extend_from_slice(&(sig.len() as u16).to_be_bytes());
            wire.extend_from_slice(&sig);
            rustls::DigitallySignedStruct::read_bytes(&wire).unwrap()
        }

        fn real_cert_and_key() -> (CertificateDer<'static>, rcgen::KeyPair) {
            let real = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            (real.cert.der().clone(), real.key_pair)
        }

        #[test]
        fn tls13_signature_from_a_different_key_is_rejected() {
            let (cert, _real_key) = real_cert_and_key();
            let attacker = rcgen::KeyPair::generate().unwrap();
            let msg = b"tls13 transcript stand-in";
            let (scheme, sig) = sign_with(&attacker, msg);
            let dss = dss_from(scheme, sig);
            let v = TofuCertVerifier::with_pin_dir("sig.example", tempfile_dir());
            assert!(
                v.verify_tls13_signature(msg, &cert, &dss).is_err(),
                "a CertificateVerify signed by a key other than the cert's must be rejected"
            );
        }

        #[test]
        fn tls12_signature_from_a_different_key_is_rejected() {
            let (cert, _real_key) = real_cert_and_key();
            let attacker = rcgen::KeyPair::generate().unwrap();
            let msg = b"tls12 transcript stand-in";
            let (scheme, sig) = sign_with(&attacker, msg);
            let dss = dss_from(scheme, sig);
            let v = TofuCertVerifier::with_pin_dir("sig.example", tempfile_dir());
            assert!(v.verify_tls12_signature(msg, &cert, &dss).is_err());
        }

        #[test]
        fn tls13_signature_from_the_cert_key_is_accepted() {
            let (cert, real_key) = real_cert_and_key();
            let msg = b"tls13 transcript stand-in";
            let (scheme, sig) = sign_with(&real_key, msg);
            let dss = dss_from(scheme, sig);
            let v = TofuCertVerifier::with_pin_dir("sig.example", tempfile_dir());
            assert!(v.verify_tls13_signature(msg, &cert, &dss).is_ok());
        }

        #[test]
        fn tls13_signature_over_a_different_message_is_rejected() {
            let (cert, real_key) = real_cert_and_key();
            let (scheme, sig) = sign_with(&real_key, b"what the server signed");
            let dss = dss_from(scheme, sig);
            let v = TofuCertVerifier::with_pin_dir("sig.example", tempfile_dir());
            assert!(v
                .verify_tls13_signature(b"what the client hashed", &cert, &dss)
                .is_err());
        }

        #[test]
        fn supported_schemes_come_from_the_provider() {
            ensure_crypto();
            let v = TofuCertVerifier::with_pin_dir("sig.example", tempfile_dir());
            let schemes = v.supported_verify_schemes();
            assert!(schemes.contains(&rustls::SignatureScheme::ECDSA_NISTP256_SHA256));
            let provider = rustls::crypto::CryptoProvider::get_default().unwrap();
            assert_eq!(
                schemes,
                provider
                    .signature_verification_algorithms
                    .supported_schemes()
            );
        }

        /// Loopback server serving exactly what a gateway with
        /// `ZTLP_QUIC_CERT_DIR=<dir>` serves (no env mutation in tests).
        pub(super) fn loopback_server(cert_dir: &std::path::Path) -> quinn::Endpoint {
            ensure_crypto();
            let (certs, key) = load_or_generate_self_signed_in(cert_dir);
            let mut sc = rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap();
            sc.alpn_protocols = vec![b"ztlp-test".to_vec()];
            let server_config = quinn::ServerConfig::with_crypto(Arc::new(
                quinn::crypto::rustls::QuicServerConfig::try_from(sc).unwrap(),
            ));
            quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap()
        }

        async fn loopback_dial(
            server: &quinn::Endpoint,
            pin_dir: std::path::PathBuf,
        ) -> Result<(), String> {
            let mut cc = rustls::ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(TofuCertVerifier::with_pin_dir(
                    "loopback.example",
                    pin_dir,
                )))
                .with_no_client_auth();
            cc.alpn_protocols = vec![b"ztlp-test".to_vec()];
            let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap())
                .map_err(|e| e.to_string())?;
            client.set_default_client_config(quinn::ClientConfig::new(Arc::new(
                quinn::crypto::rustls::QuicClientConfig::try_from(cc).unwrap(),
            )));
            let addr = server.local_addr().unwrap();
            let srv = server.clone();
            let accept = tokio::spawn(async move {
                if let Some(inc) = srv.accept().await {
                    let _ = inc.await;
                }
            });
            let res = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                client
                    .connect(addr, "localhost")
                    .map_err(|e| e.to_string())?,
            )
            .await
            .map_err(|_| "handshake timed out".to_string())?
            .map(|c| c.close(0u32.into(), b"done"))
            .map_err(|e| e.to_string());
            accept.abort();
            client.wait_idle().await;
            res
        }

        /// Task 1.4: with the CertificateVerify check now real, a genuine
        /// handshake against the gateway's persisted rcgen cert must still
        /// succeed (provider accepts rcgen's ECDSA P-256 leaf), both on first
        /// contact and on the pinned second contact. If this fails, every
        /// QUIC dial in the fleet would fail.
        #[tokio::test]
        async fn real_quic_handshake_passes_signature_check_twice() {
            let cert_dir = tempfile_dir();
            std::fs::create_dir_all(&cert_dir).unwrap();
            let pin_dir = tempfile_dir();
            let server = loopback_server(&cert_dir);
            loopback_dial(&server, pin_dir.clone())
                .await
                .expect("first contact must handshake");
            loopback_dial(&server, pin_dir.clone())
                .await
                .expect("pinned second contact must handshake");
            // And a restarted gateway on the same cert dir keeps the pin.
            drop(server);
            let server2 = loopback_server(&cert_dir);
            loopback_dial(&server2, pin_dir.clone())
                .await
                .expect("restart with persisted cert must keep working");
            let _ = std::fs::remove_dir_all(&cert_dir);
            let _ = std::fs::remove_dir_all(&pin_dir);
        }

        /// A gateway that comes back with a different cert is still refused
        /// by a real handshake (legacy pin behavior unchanged in Phase 1).
        #[tokio::test]
        async fn real_quic_handshake_rejects_a_changed_cert() {
            let pin_dir = tempfile_dir();
            let dir_a = tempfile_dir();
            let dir_b = tempfile_dir();
            std::fs::create_dir_all(&dir_a).unwrap();
            std::fs::create_dir_all(&dir_b).unwrap();
            let a = loopback_server(&dir_a);
            loopback_dial(&a, pin_dir.clone())
                .await
                .expect("pins cert A");
            let b = loopback_server(&dir_b);
            assert!(loopback_dial(&b, pin_dir.clone()).await.is_err());
            for d in [pin_dir, dir_a, dir_b] {
                let _ = std::fs::remove_dir_all(d);
            }
        }

        /// Task 3.4: the published fingerprint is the sha256 of the leaf the
        /// server really serves, stable across binds on the same cert dir.
        #[test]
        fn published_fingerprint_matches_the_served_leaf_and_is_stable() {
            ensure_crypto();
            let dir = tempfile_dir();
            std::fs::create_dir_all(&dir).unwrap();
            let (c1, _) = load_or_generate_self_signed_in(&dir);
            publish_server_cert(&c1, Some(&dir));
            let fp1 = published_server_cert_sha256().unwrap();
            assert_eq!(fp1, TofuCertVerifier::fingerprint(&c1[0]));
            assert_eq!(fp1.len(), 64);
            let (c2, _) = load_or_generate_self_signed_in(&dir);
            publish_server_cert(&c2, Some(&dir));
            assert_eq!(published_server_cert_sha256().unwrap(), fp1);
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[tokio::test]
        async fn published_fingerprint_equals_what_a_client_pins() {
            let cert_dir = tempfile_dir();
            std::fs::create_dir_all(&cert_dir).unwrap();
            let pin_dir = tempfile_dir();
            let server = loopback_server(&cert_dir);
            loopback_dial(&server, pin_dir.clone()).await.unwrap();
            let pinned = std::fs::read_dir(&pin_dir)
                .unwrap()
                .filter_map(|e| e.ok())
                .map(|e| e.path())
                .find(|p| p.extension().and_then(|ext| ext.to_str()) == Some("pin"))
                .map(|p| std::fs::read_to_string(p).unwrap())
                .unwrap();
            let (certs, _) = load_or_generate_self_signed_in(&cert_dir);
            assert_eq!(pinned.trim(), cert_sha256_hex(certs[0].as_ref()));
            let _ = std::fs::remove_dir_all(&cert_dir);
            let _ = std::fs::remove_dir_all(&pin_dir);
        }

        // ── Phase 5: verifier honours the NS record state ─────────────

        #[test]
        fn verified_fp_match_ignores_and_retires_a_stale_pin() {
            let tmp = tempfile_dir();
            let cert = fake_cert(0xAA);
            let fp = TofuCertVerifier::fingerprint(&cert);
            let legacy = TofuCertVerifier::with_pin_dir("gw.ns", tmp.clone());
            std::fs::create_dir_all(&tmp).unwrap();
            std::fs::write(legacy.pin_path(), "00".repeat(32)).unwrap();
            let v = TofuCertVerifier::with_pin_dir_and_expectation(
                "gw.ns",
                tmp.clone(),
                crate::quic_transport::CertExpectation {
                    record: crate::quic_transport::RecordState::Verified { fp: Some(fp) },
                    strict: true,
                },
            );
            assert!(v
                .verify_server_cert(&cert, &[], &fake_server_name(), &[], fixed_now())
                .is_ok());
            assert!(!v.pin_path().exists(), "pin retired once NS-backed");
            let _ = std::fs::remove_dir_all(&tmp);
        }

        #[test]
        fn verified_fp_match_needs_no_pin_and_writes_none() {
            let tmp = tempfile_dir();
            let cert = fake_cert(0xAB);
            let v = TofuCertVerifier::with_pin_dir_and_expectation(
                "gw.ns2",
                tmp.clone(),
                crate::quic_transport::CertExpectation {
                    record: crate::quic_transport::RecordState::Verified {
                        fp: Some(TofuCertVerifier::fingerprint(&cert)),
                    },
                    strict: true,
                },
            );
            assert!(v
                .verify_server_cert(&cert, &[], &fake_server_name(), &[], fixed_now())
                .is_ok());
            assert!(!v.pin_path().exists());
            let _ = std::fs::remove_dir_all(&tmp);
        }

        #[test]
        fn strict_unverified_rejects_even_with_a_matching_pin_and_never_says_delete_the_pin() {
            let tmp = tempfile_dir();
            let cert = fake_cert(0xAC);
            let legacy = TofuCertVerifier::with_pin_dir("gw.ns3", tmp.clone());
            std::fs::create_dir_all(&tmp).unwrap();
            std::fs::write(legacy.pin_path(), TofuCertVerifier::fingerprint(&cert)).unwrap();
            let v = TofuCertVerifier::with_pin_dir_and_expectation(
                "gw.ns3",
                tmp.clone(),
                crate::quic_transport::CertExpectation {
                    record: crate::quic_transport::RecordState::Unverified,
                    strict: true,
                },
            );
            let err = v
                .verify_server_cert(&cert, &[], &fake_server_name(), &[], fixed_now())
                .unwrap_err()
                .to_string();
            assert!(
                err.contains(crate::quic_transport::UNVERIFIED_MARKER),
                "{err}"
            );
            assert!(err.contains("gw.ns3"), "{err}");
            assert!(!err.contains("delete"), "{err}");
            let _ = std::fs::remove_dir_all(&tmp);
        }

        #[test]
        fn ns_mismatch_names_the_gateway_and_carries_the_marker() {
            let tmp = tempfile_dir();
            let v = TofuCertVerifier::with_pin_dir_and_expectation(
                "gw.ns4",
                tmp.clone(),
                crate::quic_transport::CertExpectation {
                    record: crate::quic_transport::RecordState::Verified {
                        fp: Some("ab".repeat(32)),
                    },
                    strict: true,
                },
            );
            let err = v
                .verify_server_cert(&fake_cert(0xAD), &[], &fake_server_name(), &[], fixed_now())
                .unwrap_err()
                .to_string();
            assert!(
                err.contains(crate::quic_transport::NS_MISMATCH_MARKER),
                "{err}"
            );
            assert!(err.contains("gw.ns4") && !err.contains("delete"), "{err}");
            let _ = std::fs::remove_dir_all(&tmp);
        }

        async fn loopback_dial_expecting(
            server: &quinn::Endpoint,
            pin_dir: std::path::PathBuf,
            expect: crate::quic_transport::CertExpectation,
        ) -> Result<(), String> {
            let mut cc = rustls::ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(
                    TofuCertVerifier::with_pin_dir_and_expectation("loopback.ns", pin_dir, expect),
                ))
                .with_no_client_auth();
            cc.alpn_protocols = vec![b"ztlp-test".to_vec()];
            let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap())
                .map_err(|e| e.to_string())?;
            client.set_default_client_config(quinn::ClientConfig::new(Arc::new(
                quinn::crypto::rustls::QuicClientConfig::try_from(cc).unwrap(),
            )));
            let addr = server.local_addr().unwrap();
            let srv = server.clone();
            let accept = tokio::spawn(async move {
                if let Some(inc) = srv.accept().await {
                    let _ = inc.await;
                }
            });
            let res = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                client
                    .connect(addr, "localhost")
                    .map_err(|e| e.to_string())?,
            )
            .await
            .map_err(|_| "handshake timed out".to_string())?
            .map(|c| c.close(0u32.into(), b"done"))
            .map_err(|e| e.to_string());
            accept.abort();
            client.wait_idle().await;
            res
        }

        /// Phase 5 over a real handshake: a gateway whose cert matches its
        /// NS-signed fingerprint is accepted with no pin file at all; after
        /// a cert change (restart without a persisted cert) the stale
        /// fingerprint is refused with the NS-mismatch marker the dialer's
        /// retry looks for, and the fresh one is accepted, never pinning.
        #[tokio::test]
        async fn real_handshake_follows_the_ns_fingerprint_without_pins() {
            use crate::quic_transport::{CertExpectation, RecordState, NS_MISMATCH_MARKER};
            let pin_dir = tempfile_dir();
            let (dir_a, dir_b) = (tempfile_dir(), tempfile_dir());
            std::fs::create_dir_all(&dir_a).unwrap();
            std::fs::create_dir_all(&dir_b).unwrap();
            let fp_of = |d: &std::path::Path| {
                let (c, _) = load_or_generate_self_signed_in(d);
                cert_sha256_hex(c[0].as_ref())
            };
            let (fp_a, fp_b) = (fp_of(&dir_a), fp_of(&dir_b));
            let exp = |fp: &str| CertExpectation {
                record: RecordState::Verified {
                    fp: Some(fp.to_string()),
                },
                strict: true,
            };

            let a = loopback_server(&dir_a);
            loopback_dial_expecting(&a, pin_dir.clone(), exp(&fp_a))
                .await
                .expect("matching NS fingerprint accepted");
            drop(a);

            let b = loopback_server(&dir_b); // "restarted with a new cert"
            let err = loopback_dial_expecting(&b, pin_dir.clone(), exp(&fp_a))
                .await
                .unwrap_err();
            assert!(err.contains(NS_MISMATCH_MARKER), "{err}");
            loopback_dial_expecting(&b, pin_dir.clone(), exp(&fp_b))
                .await
                .expect("re-resolved fingerprint accepted");
            assert!(
                !pin_dir.exists() || std::fs::read_dir(&pin_dir).unwrap().next().is_none(),
                "NS-backed dials never write pins"
            );
            for d in [pin_dir, dir_a, dir_b] {
                let _ = std::fs::remove_dir_all(d);
            }
        }

        #[tokio::test]
        async fn real_handshake_strict_device_without_a_record_is_refused() {
            use crate::quic_transport::{CertExpectation, RecordState, UNVERIFIED_MARKER};
            let dir = tempfile_dir();
            std::fs::create_dir_all(&dir).unwrap();
            let s = loopback_server(&dir);
            let err = loopback_dial_expecting(
                &s,
                tempfile_dir(),
                CertExpectation {
                    record: RecordState::None,
                    strict: true,
                },
            )
            .await
            .unwrap_err();
            assert!(err.contains(UNVERIFIED_MARKER), "{err}");
            let _ = std::fs::remove_dir_all(dir);
        }

        // ── SEC-9 CodeRabbit fixes: trusted_fp warning + dialed-gateway naming ──

        /// The `trusted_fp` accept path (connect_with_socket_trusting) must NOT
        /// be silent (CodeRabbit line 988): a matching certificate is accepted
        /// AND the pin is brought up to date, exactly as before — but the call
        /// now also emits the structured fallback warning. We verify the
        /// acceptance + pin-refresh behavior is preserved here; the warning is
        /// covered by the reason-classifier unit tests (no global tracing race).
        #[test]
        fn trusted_fp_accept_is_not_silent_and_still_refreshes_the_pin() {
            let tmp = tempfile_dir();
            let mut verifier = TofuCertVerifier::with_pin_dir("gw-trusted.example", tmp.clone());
            let real = fake_cert(0xE1);
            let real_fp = cert_sha256_hex(real.as_ref());
            verifier.trusted_fp = Some(real_fp.clone());

            // First contact via the trusted path: accepted, and the address's
            // own pin is written to the trusted fingerprint.
            assert!(
                verifier
                    .verify_server_cert(&real, &[], &fake_server_name(), &[], fixed_now())
                    .is_ok(),
                "trusted_fp matching cert must be accepted"
            );
            assert_eq!(
                std::fs::read_to_string(verifier.pin_path()).unwrap(),
                real_fp,
                "trusted accept must bring the address pin up to date"
            );

            // A DIFFERENT cert is still rejected (mismatch rejection preserved).
            let mitm = fake_cert(0xE2);
            let err = verifier
                .verify_server_cert(&mitm, &[], &fake_server_name(), &[], fixed_now())
                .unwrap_err();
            assert!(
                err.to_string()
                    .contains(crate::quic_transport::TRUSTED_MISMATCH_MARKER),
                "trusted_fp mismatch must still be rejected, got: {err}"
            );

            let _ = std::fs::remove_dir_all(&tmp);
        }

        /// The dialed-gateway identity is warning metadata only: a verifier
        /// built for a dial (with the real remote + SNI) must NOT change the
        /// pin file name or the pin key, so existing pins keep matching
        /// (CodeRabbit PR #165 line 2056: the pin key stays unchanged).
        #[test]
        fn dial_identity_does_not_change_the_pin_file_name() {
            let tmp = tempfile_dir();
            let plain = TofuCertVerifier::with_pin_dir("ztlp-persistent-client-1-2", tmp.clone());
            let mut with_identity = TofuCertVerifier::for_dial(
                "ztlp-persistent-client-1-2",
                "203.0.113.7:23097".to_string(),
                "localhost".to_string(),
                super::super::CertExpectation::default(),
            );
            with_identity.pin_dir = tmp.clone();

            assert_eq!(
                plain.pin_path(),
                with_identity.pin_path(),
                "the pin file name must be identical with or without dial identity"
            );

            // Without a dial identity the warning falls back to the pin key.
            assert_eq!(plain.warn_gateway(), "ztlp-persistent-client-1-2");
            assert_eq!(plain.warn_sni(), "-");

            let _ = std::fs::remove_dir_all(&tmp);
        }

        /// A per-connection verifier built for a dial names the REAL gateway /
        /// SNI in the warning instead of the generated pin key (CodeRabbit PR
        /// #165 line 2056), while the pin file name stays fixed.
        #[test]
        fn dial_identity_names_the_real_gateway_in_warnings() {
            let tmp = tempfile_dir();
            let mut verifier = TofuCertVerifier::for_dial(
                "ztlp-persistent-client-9-9",
                "203.0.113.7:23097".to_string(),
                "localhost".to_string(),
                super::super::CertExpectation::default(),
            );
            verifier.pin_dir = tmp.clone();
            let pin_before = verifier.pin_path();

            assert_eq!(verifier.warn_gateway(), "203.0.113.7:23097");
            assert_eq!(verifier.warn_sni(), "localhost");
            // Pin identity untouched by the dial identity.
            assert_eq!(verifier.pin_path(), pin_before);

            let _ = std::fs::remove_dir_all(&tmp);
        }

        pub(super) fn tempfile_dir() -> std::path::PathBuf {
            // A per-process counter makes every name unique. The timestamp
            // alone collided on macOS (microsecond clock): two back-to-back
            // calls returned the SAME dir, so "two different certs" were one
            // cert and the NS-mismatch test passed or failed by chance.
            static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let mut dir = std::env::temp_dir();
            dir.push(format!(
                "ztlp_quic_pin_test_{}_{}_{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos(),
                SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            dir
        }
    }

    /// [`pinned_cert_sha256`] is how the direct-first dial carries existing
    /// trust to a candidate address, so it has to read exactly what the
    /// verifier writes and nothing that is pinned for another endpoint.
    #[cfg(test)]
    mod transport_windows_tests {
        use super::super::{QuicEndpointConfig, TransportWindows};
        use super::apply_ztlp_transport_tuning;

        /// quinn's `TransportConfig` has no getters; its `Debug` output is
        /// the only way to read back what was applied.
        fn applied(windows: TransportWindows) -> String {
            format!(
                "{:?}",
                apply_ztlp_transport_tuning(
                    quinn::TransportConfig::default(),
                    Some(60_000),
                    Some(15_000),
                    windows,
                )
            )
        }

        #[test]
        fn default_endpoint_config_keeps_the_desktop_windows() {
            let cfg = QuicEndpointConfig::default();
            assert_eq!(cfg.windows, TransportWindows::DESKTOP);
            assert_eq!(cfg.windows.stream_receive_window, 4 * 1024 * 1024);
            assert_eq!(cfg.windows.receive_window, 16 * 1024 * 1024);
            assert_eq!(cfg.windows.send_window, None);
        }

        #[test]
        fn mobile_profile_values() {
            let m = TransportWindows::MOBILE;
            assert_eq!(m.stream_receive_window, 256 * 1024);
            assert_eq!(m.receive_window, 8 * 1024 * 1024);
            assert_eq!(m.send_window, Some(256 * 1024));
        }

        #[test]
        fn desktop_windows_are_applied_and_send_window_is_left_at_quinn_default() {
            let stock = format!("{:?}", quinn::TransportConfig::default());
            let stock_send = stock
                .split("send_window: ")
                .nth(1)
                .and_then(|r| r.split(',').next())
                .expect("quinn Debug prints send_window")
                .to_string();
            let got = applied(TransportWindows::DESKTOP);
            assert!(got.contains("stream_receive_window: 4194304"), "{got}");
            assert!(got.contains(" receive_window: 16777216"), "{got}");
            assert!(
                got.contains(&format!("send_window: {stock_send},")),
                "desktop must not touch the send window: {got}"
            );
        }

        #[test]
        fn mobile_windows_are_applied_including_the_send_window() {
            let got = applied(TransportWindows::MOBILE);
            assert!(got.contains("stream_receive_window: 262144"), "{got}");
            assert!(got.contains(" receive_window: 8388608"), "{got}");
            assert!(got.contains("send_window: 262144,"), "{got}");
        }
    }

    #[cfg(test)]
    mod pinned_lookup_tests {
        use super::tofu_tests::{loopback_server, tempfile_dir};
        use super::*;

        fn addr(s: &str) -> SocketAddr {
            s.parse().unwrap()
        }

        #[test]
        fn reads_the_pin_written_for_that_endpoint_and_service() {
            let dir = tempfile_dir();
            std::fs::create_dir_all(&dir).unwrap();
            let relay = addr("203.0.113.9:23095");
            let fp_upper = "AA".repeat(32);
            let fp = fp_upper.to_ascii_lowercase();

            // Nothing pinned yet.
            assert_eq!(
                pinned_cert_sha256(relay, "localhost", Some("ssh"), &dir),
                None
            );

            let verifier = TofuCertVerifier::with_pin_dir_pub(
                &pin_key_for_service(relay, "localhost", Some("ssh")),
                dir.clone(),
            );
            std::fs::write(verifier.pin_path(), format!("{fp_upper}\n")).unwrap();

            assert_eq!(
                pinned_cert_sha256(relay, "localhost", Some("SSH"), &dir).as_deref(),
                Some(fp.as_str()),
                "service matching is case-insensitive and the value is lowercased"
            );
            // A different service or a different endpoint has no pin.
            assert_eq!(
                pinned_cert_sha256(relay, "localhost", Some("www"), &dir),
                None
            );
            assert_eq!(
                pinned_cert_sha256(addr("203.0.113.10:23095"), "localhost", Some("ssh"), &dir),
                None
            );
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn ignores_a_missing_or_blank_pin_file() {
            let dir = tempfile_dir();
            std::fs::create_dir_all(&dir).unwrap();
            let gw = addr("10.20.30.40:23095");
            let verifier =
                TofuCertVerifier::with_pin_dir_pub(&pin_key_for(gw, "localhost"), dir.clone());
            std::fs::write(verifier.pin_path(), "   \n").unwrap();
            assert_eq!(pinned_cert_sha256(gw, "localhost", None, &dir), None);
            // A directory that does not exist is simply "nothing pinned".
            assert_eq!(
                pinned_cert_sha256(gw, "localhost", None, &dir.join("nope")),
                None
            );
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// The loopback handshake really does expose the peer certificate, so
        /// `QuicHandshakeDialer` has a fingerprint to compare at all. If this
        /// ever returns None on a real handshake, the gateway-scoped trust
        /// check would reject every candidate.
        #[tokio::test]
        async fn a_connected_client_sees_the_peers_certificate() {
            let cert_dir = tempfile_dir();
            std::fs::create_dir_all(&cert_dir).unwrap();
            let (certs, _) = load_or_generate_self_signed_in(&cert_dir);
            let expected = cert_sha256_hex(certs[0].as_ref());

            let server = loopback_server(&cert_dir);
            let addr = server.local_addr().unwrap();
            let srv = server.clone();
            let accept = tokio::spawn(async move {
                if let Some(inc) = srv.accept().await {
                    let _ = inc.await;
                }
            });

            let conn = QuicEndpoint::connect(
                QuicEndpointConfig {
                    alpn: vec![b"ztlp-test".to_vec()],
                    ..Default::default()
                },
                addr,
                "localhost",
            )
            .await
            .expect("loopback connect");

            let seen: Option<&str> = conn.peer_cert_sha256();
            assert_eq!(
                seen,
                Some(expected.as_str()),
                "the fingerprint the client sees must equal the published one"
            );
            conn.close();
            accept.abort();
            let _ = std::fs::remove_dir_all(&cert_dir);
        }
    }
}

/// Re-exports so a caller without the `tokio_endpoint` path in mind can read
/// the device's TOFU pins (used by `ztlp connect`'s direct-first race).
#[cfg(feature = "tokio-runtime")]
pub use tokio_endpoint::{default_pin_dir, pinned_cert_sha256};

// PQ-8: the locked suite tests
// (`proto/tests/pq8_negotiated_crypto_suite.rs`) import the handshake
// helpers through the `noise_over_quic` name; alias it to the real
// `noise_stream` module so both spellings resolve.
pub use noise_stream as noise_over_quic;

pub mod noise_stream {
    use super::tokio_endpoint::QuicConnection;
    use super::QuicTransportError;
    use crate::handshake::{HandshakeContext, HandshakeResult};
    use crate::identity::{NodeId, NodeIdentity};
    use crate::pq_transport::{engine_for_config, CryptoSuiteConfig, PqTransportHandshake};
    use zeroize::Zeroizing;
    use ztlp_crypto::engine::{InitiatorConfig, ResponderConfig};
    use ztlp_crypto::keys::SoftwareKeyHandle;
    use ztlp_crypto::suite::SuiteId;

    pub const STREAM0_MAGIC_V1: u8 = super::STREAM0_MAGIC_V1;
    const MAX_FRAME_SIZE: usize = 65536;

    // ── Stack-size discipline (PQ-6) ─────────────────────────────────────────
    // The hybrid PQ handshake bodies (Engine / PqTransportHandshake /
    // ML-KEM structs) are HUGE: `ztlp_crypto::engine::Engine` carries a
    // `SuiteRegistry` (two HashMaps), a `Policy` (three Vecs) and a
    // `LifecyclePolicy` (HashMap), and the Noise `HandshakeState` it wraps
    // embeds a 4096-byte `kem_re` buffer plus 330 bytes of PSK slots. Inlined
    // into the initiator/responder handshake futures, that size multiplied
    // across the `open_bi`/`accept_bi` poll paths and blew the stack of
    // `connect_one` (the daemon reconnect-wiring tests overflowed on a
    // default 2 MiB worker stack). Every branch that touches those types now
    // lives in its own `async fn` invoked through `Box::pin(...).await`, so
    // the outer handshake futures stay tiny and the big state only exists
    // on the heap while its branch runs.

    /// Bytes of a ztlp-framed `PQ_OFFER`: 1 (magic) + 2 (len) +
    /// [`PQ_WIRE_FRAME_LEN`].
    const PQ_OFFER_ZTLP_FRAME_LEN: usize = 3 + crate::pq_transport::PQ_WIRE_FRAME_LEN;

    /// `true` when `first` (the first 16 bytes a peer sent on stream 0)
    /// begins a ztlp-framed `PQ_OFFER` — i.e. the classic
    /// `STREAM0_MAGIC_V1 || len(PQ_WIRE_FRAME_LEN) || 0x50 (PQ_OFFER) || 0x01
    /// (PQ_WIRE_VERSION)` preamble. A classic (pre-PQ) initiator instead
    /// sends a raw 16-byte `service_hash`, so this discriminator never
    /// mistakes one peer type for the other:
    /// `PQ_OFFER_ZTLP_FRAME_LEN (39) >= 16` guarantees the initiator has
    /// written at least the 16 bytes we peek at.
    pub fn peer_stream0_starts_with_pq_offer(first: &[u8]) -> bool {
        first.len() >= 5
            && first[0] == STREAM0_MAGIC_V1
            && u16::from_be_bytes([first[1], first[2]])
                == crate::pq_transport::PQ_WIRE_FRAME_LEN as u16
            && first[3] == crate::pq_transport::PQ_WIRE_MAGIC_OFFER
            && first[4] == crate::pq_transport::PQ_WIRE_VERSION
    }

    /// Build a `SoftwareKeyHandle` over an identity's X25519 static private
    /// key so the PQ-6 hybrid handshake can use the SAME static identity as
    /// the classic `HandshakeContext`.
    fn static_key_handle(identity: &NodeIdentity) -> Result<SoftwareKeyHandle, QuicTransportError> {
        if identity.static_private_key.len() != 32 {
            return Err(QuicTransportError::Handshake(format!(
                "identity X25519 static key must be 32 bytes, got {}",
                identity.static_private_key.len()
            )));
        }
        SoftwareKeyHandle::new_x25519(Zeroizing::new(identity.static_private_key.clone()))
            .map_err(|e| QuicTransportError::Handshake(format!("static key handle: {e}")))
    }

    pub async fn read_ztlp_frame(
        recv: &mut quinn::RecvStream,
    ) -> Result<Vec<u8>, QuicTransportError> {
        let mut magic = [0u8; 1];
        recv.read_exact(&mut magic).await?;
        if magic[0] != STREAM0_MAGIC_V1 {
            return Err(QuicTransportError::BadMagic {
                expected: STREAM0_MAGIC_V1,
                got: magic[0],
            });
        }

        let mut len_bytes = [0u8; 2];
        recv.read_exact(&mut len_bytes).await?;
        let len = u16::from_be_bytes(len_bytes) as usize;

        if len > MAX_FRAME_SIZE {
            return Err(QuicTransportError::FrameTooLarge { sz: len });
        }

        let mut payload = vec![0u8; len];
        recv.read_exact(&mut payload).await?;
        Ok(payload)
    }

    pub async fn write_ztlp_frame(
        send: &mut quinn::SendStream,
        payload: &[u8],
    ) -> Result<(), QuicTransportError> {
        if payload.len() > MAX_FRAME_SIZE {
            return Err(QuicTransportError::FrameTooLarge { sz: payload.len() });
        }

        let len_bytes = (payload.len() as u16).to_be_bytes();
        let mut frame = Vec::with_capacity(1 + 2 + payload.len());
        frame.push(STREAM0_MAGIC_V1);
        frame.extend_from_slice(&len_bytes);
        frame.extend_from_slice(payload);

        send.write_all(&frame).await?;
        Ok(())
    }

    /// Classic (pre-PQ-6) initiator handshake — kept as the thin wrapper the
    /// existing call sites use. Identical wire bytes to the pre-PQ protocol.
    pub async fn run_initiator_handshake(
        conn: &QuicConnection,
        identity: &NodeIdentity,
        responder_id: NodeId,
        service_hash: [u8; 16],
    ) -> Result<HandshakeResult, QuicTransportError> {
        run_initiator_handshake_with_suite(conn, identity, responder_id, service_hash, None).await
    }

    /// Initiator handshake with the PQ-6 live wire negotiation.
    ///
    /// When `suite` is `Some(HybridPq)` / `Some(HybridPqOnly)` the initiator
    /// FIRST sends the tagged `PQ_OFFER` preamble on stream 0 (before the
    /// `service_hash`) and waits for the responder's `PQ_ACK(0x0002)` /
    /// `PQ_REJECT`. On `PQ_ACK(0x0002)` BOTH sides run the full
    /// `PqTransportHandshake` (X25519 + ML-KEM-768 hybrid Noise) and derive
    /// the live transport keys (`send_key`, `recv_key`, `handshake_hash`,
    /// `suite = 0x0002`). On `PQ_REJECT` a `HybridPq` initiator falls back
    /// cleanly to the classic handshake; a `HybridPqOnly` initiator fails
    /// closed. `None` (or `Classic`) keeps the wire byte-identical to the
    /// pre-PQ protocol.
    ///
    /// Stack discipline: the hybrid-PQ branch (Engine / PqTransportHandshake)
    /// runs inside [`hybrid_initiator_handshake`], which the caller drives via
    /// `Box::pin` — see the stack-size note at the top of this module.
    pub async fn run_initiator_handshake_with_suite(
        conn: &QuicConnection,
        identity: &NodeIdentity,
        responder_id: NodeId,
        service_hash: [u8; 16],
        suite: Option<&CryptoSuiteConfig>,
    ) -> Result<HandshakeResult, QuicTransportError> {
        let (send, recv) = conn.open_bi().await?;

        let wants_pq = matches!(
            suite,
            Some(CryptoSuiteConfig::HybridPq) | Some(CryptoSuiteConfig::HybridPqOnly)
        );
        if !wants_pq {
            return classic_initiator_handshake(send, recv, identity, responder_id, service_hash)
                .await;
        }

        let cfg = suite.expect("wants_pq implies Some");
        // Box::pin: the hybrid handshake's Engine / PqTransportHandshake
        // state is far too large to inline into this future.
        match Box::pin(hybrid_initiator_handshake(send, recv, identity, cfg)).await {
            HybridInitiatorOutcome::Established(res) => Ok(*res),
            // PQ_REJECT under HybridPq: the offer stream is dirty (the
            // classic exchange cannot resume on it — the responder would
            // misread the offer bytes as service_hash), but the QUIC
            // connection itself is healthy: open a FRESH stream and run the
            // classic handshake there so a hybrid-pq client still reaches a
            // classic-only gateway without a full reconnect. (HybridPqOnly
            // never gets here: it fails closed inside the hybrid helper.)
            HybridInitiatorOutcome::RejectedClassicPeer => {
                tracing::info!(
                    "PQ wire: responder is classic-only — retrying classic 0x0001 on a fresh stream"
                );
                let (send2, recv2) = conn.open_bi().await?;
                classic_initiator_handshake(send2, recv2, identity, responder_id, service_hash)
                    .await
            }
            HybridInitiatorOutcome::Failed(e) => Err(e),
        }
    }

    /// Outcome of the hybrid-PQ initiator's offer/answer exchange.
    ///
    /// `Established` boxes the (large) `HandshakeResult` so the enum stays
    /// small — clippy's `large_enum_variant` fires otherwise.
    enum HybridInitiatorOutcome {
        /// `PQ_ACK(0x0002)`: the full hybrid handshake completed.
        Established(Box<HandshakeResult>),
        /// Explicit `PQ_REJECT` under `HybridPq`: the offer stream is dirty,
        /// the caller must run the classic handshake on a FRESH stream.
        RejectedClassicPeer,
        /// Any other failure (bad frame, downgrade, HybridPqOnly reject).
        Failed(QuicTransportError),
    }

    /// Classic (pre-PQ-6) initiator exchange over an already-open stream 0.
    /// Byte-identical to the pre-PQ protocol: `service_hash` (16 raw bytes),
    /// ztlp-framed Noise msg1, 12-byte session id, framed msg2, framed msg3.
    async fn classic_initiator_handshake(
        mut send: quinn::SendStream,
        mut recv: quinn::RecvStream,
        identity: &NodeIdentity,
        responder_id: NodeId,
        service_hash: [u8; 16],
    ) -> Result<HandshakeResult, QuicTransportError> {
        let mut ctx = HandshakeContext::new_initiator(identity)?;
        let msg1 = ctx.write_message(&[])?;
        send.write_all(&service_hash).await?;
        write_ztlp_frame(&mut send, &msg1).await?;

        let mut sid_buf = [0u8; 12];
        recv.read_exact(&mut sid_buf).await?;
        let session_id = crate::packet::SessionId(sid_buf);

        let msg2 = read_ztlp_frame(&mut recv).await?;
        ctx.read_message(&msg2)?;

        let msg3 = ctx.write_message(&[])?;
        write_ztlp_frame(&mut send, &msg3).await?;

        let (_, init_sess) = ctx.finalize(responder_id, session_id)?;

        // Close our send side of stream-0 since handhshake is done
        // and we will multiplex data onto separate bi-streams mapped 1:1 to TCP connections
        let _ = send.finish();

        Ok(HandshakeResult {
            session: init_sess.clone(),
            // In a network handshake we only hold the local side's session.
            // Populate both alias fields with it so the struct stays exhaustive;
            // QUIC callers only read `.session` / `.session_id`.
            initiator_session: init_sess.clone(),
            responder_session: init_sess,
            session_id,
            // Classic exchange: suite 0x0001 by definition (PQ-8).
            negotiated_suite: SuiteId::DEFAULT_CLASSIC,
        })
    }

    /// PQ-6 hybrid-PQ initiator: send the `PQ_OFFER` preamble, read the
    /// responder's answer, and on `PQ_ACK(0x0002)` drive the full
    /// `PqTransportHandshake` (3 messages) over stream 0 INSTEAD of the
    /// classic `HandshakeContext` exchange. Session keys come from the
    /// hybrid `Established`.
    ///
    /// Boxed by the caller (`Box::pin`) — the Engine/PQ state must never be
    /// inlined into [`run_initiator_handshake_with_suite`]'s future.
    async fn hybrid_initiator_handshake(
        mut send: quinn::SendStream,
        mut recv: quinn::RecvStream,
        identity: &NodeIdentity,
        cfg: &CryptoSuiteConfig,
    ) -> HybridInitiatorOutcome {
        // Offer frame (tag||version||suite||digest) as a ztlp frame.
        let offer = crate::pq_transport::encode_pq_offer(cfg);
        if let Err(e) = write_ztlp_frame(&mut send, &offer).await {
            return HybridInitiatorOutcome::Failed(e);
        }

        let answer = match read_ztlp_frame(&mut recv).await {
            Ok(a) => a,
            Err(e) => return HybridInitiatorOutcome::Failed(e),
        };
        let frame = match crate::pq_transport::PqWireFrame::decode(&answer) {
            Ok(f) => f,
            Err(e) => {
                return HybridInitiatorOutcome::Failed(QuicTransportError::Handshake(e));
            }
        };
        match frame.suite {
            SuiteId::DEFAULT_HYBRID_KEX if frame.is_ack() => {
                tracing::info!("negotiated crypto suite=0x0002 (X25519+ML-KEM-768)");
                let key = match static_key_handle(identity) {
                    Ok(k) => k,
                    Err(e) => return HybridInitiatorOutcome::Failed(e),
                };
                let engine = engine_for_config(cfg);
                let mut hs = match PqTransportHandshake::initiator(
                    &engine,
                    InitiatorConfig {
                        static_key: &key,
                        node_id: identity.node_id.0,
                        attempt: SuiteId::DEFAULT_HYBRID_KEX,
                        peer_known_new: true,
                        channel_binding: None,
                    },
                ) {
                    Ok(hs) => hs,
                    Err(e) => {
                        return HybridInitiatorOutcome::Failed(QuicTransportError::Handshake(
                            format!("pq initiator: {e}"),
                        ));
                    }
                };

                let m1 = match hs.write_message(&[]) {
                    Ok(m) => m,
                    Err(e) => {
                        return HybridInitiatorOutcome::Failed(QuicTransportError::Handshake(
                            format!("pq msg1: {e}"),
                        ));
                    }
                };
                if let Err(e) = write_ztlp_frame(&mut send, &m1).await {
                    return HybridInitiatorOutcome::Failed(e);
                }

                let r2 = match read_ztlp_frame(&mut recv).await {
                    Ok(r) => r,
                    Err(e) => return HybridInitiatorOutcome::Failed(e),
                };
                if let Err(e) = hs.read_message(&r2) {
                    return HybridInitiatorOutcome::Failed(QuicTransportError::Handshake(format!(
                        "pq msg2: {e}"
                    )));
                }

                let m3 = match hs.write_message(&[]) {
                    Ok(m) => m,
                    Err(e) => {
                        return HybridInitiatorOutcome::Failed(QuicTransportError::Handshake(
                            format!("pq msg3: {e}"),
                        ));
                    }
                };
                if let Err(e) = write_ztlp_frame(&mut send, &m3).await {
                    return HybridInitiatorOutcome::Failed(e);
                }

                let est = match hs.finish() {
                    Ok(e) => e,
                    Err(e) => {
                        return HybridInitiatorOutcome::Failed(QuicTransportError::Handshake(
                            format!("pq finish: {e}"),
                        ));
                    }
                };
                tracing::info!(
                    "negotiated crypto suite=0x{:04X} (X25519+ML-KEM-768)",
                    est.suite.0
                );

                let _ = send.finish();
                HybridInitiatorOutcome::Established(Box::new(hybrid_handshake_result(
                    &est, est.suite,
                )))
            }
            s if frame.is_ack() => {
                // The responder acknowledged a DIFFERENT suite than the
                // one we offered — fail closed, never silently run a
                // weaker suite (HybridPqOnly: silent downgrade; HybridPq:
                // the peer answered an offer that listed 0x0002 with
                // something else, which the engine's higher-common-suite
                // rule also rejects).
                HybridInitiatorOutcome::Failed(QuicTransportError::Handshake(format!(
                    "PQ wire: responder ACKed suite 0x{:04X} instead of 0x0002 — refusing",
                    s.0
                )))
            }
            _ if frame.is_reject() => {
                if matches!(cfg, CryptoSuiteConfig::HybridPqOnly) {
                    HybridInitiatorOutcome::Failed(QuicTransportError::Handshake(
                        "responder rejected 0x0002; hybrid-pq-only fails closed \
                         (no silent downgrade to 0x0001)"
                            .to_string(),
                    ))
                } else {
                    tracing::info!(
                        "PQ wire: responder is classic-only — QUIC handshake falls back to 0x0001"
                    );
                    // The offer stream is dirty (offer written, answer
                    // consumed) — the classic handshake cannot run on it.
                    // Signal the caller to retry on a FRESH stream.
                    HybridInitiatorOutcome::RejectedClassicPeer
                }
            }
            _ => HybridInitiatorOutcome::Failed(QuicTransportError::Handshake(format!(
                "unexpected PQ wire frame (tag 0x{:02X}, suite 0x{:04X})",
                frame.tag, frame.suite.0
            ))),
        }
    }

    /// Build a [`HandshakeResult`] from a completed hybrid `0x0002`
    /// handshake. MAJ[8]: preserve the established directional transport
    /// keys from the crypto engine (send_key/recv_key) instead of creating
    /// dummy keys from the transcript hash.
    fn hybrid_handshake_result(
        est: &ztlp_crypto::engine::Established,
        negotiated: SuiteId,
    ) -> HandshakeResult {
        // MAJ[8]: Use the actual directional payload AND domain-separated
        // header-authentication keys from the Established struct so hybrid
        // sessions preserve the suite's key separation.
        let session_id = crate::packet::SessionId::generate();
        let mut session = crate::session::SessionState::new(
            session_id,
            NodeId::from_bytes(est.peer_node_id),
            est.send_key,
            est.recv_key,
            false,
        );
        session.send_header_key = est.send_header_key;
        session.recv_header_key = est.recv_header_key;
        HandshakeResult {
            session: session.clone(),
            initiator_session: session.clone(),
            responder_session: session,
            session_id,
            // PQ-8: report the suite the hybrid handshake actually
            // negotiated (`est.suite`), not the configured default.
            negotiated_suite: negotiated,
        }
    }

    fn blake2s_digest(data: &[u8]) -> [u8; 32] {
        use blake2::{Blake2s256, Digest};
        let mut h = Blake2s256::new();
        h.update(data);
        h.finalize().into()
    }

    /// Classic (pre-PQ-6) responder handshake — kept as the thin wrapper the
    /// existing call sites use. Identical wire bytes to the pre-PQ protocol.
    pub async fn run_responder_handshake(
        conn: &QuicConnection,
        identity: &NodeIdentity,
        initiator_id: NodeId,
    ) -> Result<(HandshakeResult, [u8; 16], Option<String>), QuicTransportError> {
        run_responder_handshake_with_suite(conn, identity, initiator_id, None).await
    }

    /// Responder handshake with the PQ-6 live wire negotiation.
    ///
    /// When `suite` is `Some(HybridPq)` / `Some(HybridPqOnly)`, the
    /// responder FIRST reads the initiator's `PQ_OFFER` preamble and answers
    /// `PQ_ACK(0x0002)` (or `PQ_REJECT` when it cannot run the offered
    /// suite). On `PQ_ACK(0x0002)` both sides run the full
    /// `PqTransportHandshake`. `None` / `Classic` keeps the wire
    /// byte-identical to the pre-PQ protocol (no preamble is read).
    ///
    /// Classic interoperability (CodeRabbit, proto/src/quic_transport.rs):
    /// a classic (pre-PQ) initiator opens stream 0 by writing its raw 16-byte
    /// `service_hash`, while a hybrid-PQ initiator writes the ztlp-framed
    /// `PQ_OFFER` (39 bytes — always >= 16). The responder therefore always
    /// peeks the first 16 bytes first (both peer types supply them, so the
    /// read never hangs), discriminates on the 5-byte PQ preamble, and then:
    ///   - hybrid-PQ peer → assemble the full frame, answer, and run the
    ///     hybrid handshake (boxed — see the stack-size note);
    ///   - classic peer + `HybridPq` responder → hand the pre-read
    ///     `service_hash` to [`classic_responder_handshake`] so classic
    ///     `0x0001` clients interoperate seamlessly;
    ///   - classic peer + `HybridPqOnly` responder → fail closed (no silent
    ///     downgrade to `0x0001`).
    pub async fn run_responder_handshake_with_suite(
        conn: &QuicConnection,
        identity: &NodeIdentity,
        initiator_id: NodeId,
        suite: Option<&CryptoSuiteConfig>,
    ) -> Result<(HandshakeResult, [u8; 16], Option<String>), QuicTransportError> {
        let (send, mut recv) = conn.accept_bi().await?;

        let wants_pq = matches!(
            suite,
            Some(CryptoSuiteConfig::HybridPq) | Some(CryptoSuiteConfig::HybridPqOnly)
        );
        if !wants_pq {
            // Classic responder: no preamble is read, wire stays byte-identical.
            return classic_responder_handshake(send, recv, identity, initiator_id, None).await;
        }

        let cfg = suite.expect("wants_pq implies Some");

        // MAJ[7]: Detect peer type before committing to a parser. BOTH peer
        // types send at least 16 bytes first — a classic initiator writes the
        // raw 16-byte `service_hash`; a hybrid-PQ initiator writes the
        // ztlp-framed `PQ_OFFER` (3 + PQ_WIRE_FRAME_LEN = 39 bytes) — so this
        // read never hangs regardless of who is on the other end.
        let mut first_16 = [0u8; 16];
        recv.read_exact(&mut first_16).await?;

        // 5-byte PQ preamble discriminator: STREAM0_MAGIC_V1 || len (2 BE) ||
        // PQ_WIRE_MAGIC_OFFER (0x50) || PQ_WIRE_VERSION (0x01). A classic
        // `service_hash` is caller-supplied data, but even the worst case is
        // harmless: the digest check in PqWireFrame::decode rejects it, and
        // `HybridPq` hands it straight to the classic path as the
        // `service_hash` it is.
        let is_pq_offer = peer_stream0_starts_with_pq_offer(&first_16);

        if is_pq_offer {
            // Hybrid-PQ peer: read the rest of the ztlp frame (39 - 16 = 23
            // bytes: the remaining frame bytes + digest), assemble the
            // full 36-byte PQ payload and answer the offer. Boxed — the
            // Engine/PqTransportHandshake state must never inline into this
            // future.
            return Box::pin(hybrid_responder_handshake(
                send,
                recv,
                identity,
                initiator_id,
                cfg,
                first_16,
            ))
            .await;
        }

        // Classic peer on a hybrid-capable responder.
        match cfg {
            CryptoSuiteConfig::HybridPqOnly => {
                // Fail closed: hybrid-pq-only must NEVER silently downgrade
                // to classic 0x0001 for a non-PQ peer.
                Err(QuicTransportError::Handshake(
                    "hybrid-pq-only responder requires PQ-capable peer".to_string(),
                ))
            }
            // HybridPq: seamless interop — run the classic handshake with
            // the pre-read bytes as the initiator's `service_hash` (the
            // classic path's own read is skipped; everything after msg1 is
            // byte-identical to the pre-PQ protocol).
            CryptoSuiteConfig::HybridPq => {
                tracing::debug!(
                    "hybrid responder detected classic peer (first bytes {:02x?}) \
                     — falling back to classic 0x0001 handshake",
                    &first_16[..4]
                );
                classic_responder_handshake(send, recv, identity, initiator_id, Some(first_16))
                    .await
            }
            // Defensive: `Classic` never reaches this match (`!wants_pq`
            // returned above); keep it non-panicking for future refactors.
            CryptoSuiteConfig::Classic => Err(QuicTransportError::Handshake(
                "classic responder cannot reach the hybrid discriminator".to_string(),
            )),
        }
    }

    /// Classic (pre-PQ-6) responder exchange over an already-accepted stream
    /// 0. Byte-identical to the pre-PQ protocol: raw 16-byte `service_hash`,
    /// ztlp-framed Noise msg1, 12-byte session id, framed msg2, framed msg3.
    ///
    /// `pre_read_service_hash`: when the responder is hybrid-capable
    /// ([`CryptoSuiteConfig::HybridPq`]) and the peer turned out to be a
    /// classic initiator, the caller already consumed the peer's first 16
    /// bytes while discriminating peer type and passes them here; the
    /// `service_hash` read is then skipped. `None` reads them off the wire
    /// (the classic responder's only path).
    async fn classic_responder_handshake(
        mut send: quinn::SendStream,
        mut recv: quinn::RecvStream,
        identity: &NodeIdentity,
        initiator_id: NodeId,
        pre_read_service_hash: Option<[u8; 16]>,
    ) -> Result<(HandshakeResult, [u8; 16], Option<String>), QuicTransportError> {
        let mut ctx = HandshakeContext::new_responder(identity)?;

        let mut service_hash = [0u8; 16];
        match pre_read_service_hash {
            Some(pre) => service_hash = pre,
            None => recv.read_exact(&mut service_hash).await?,
        }
        let msg1 = read_ztlp_frame(&mut recv).await?;
        ctx.read_message(&msg1)?;

        let session_id = crate::packet::SessionId::generate();
        send.write_all(session_id.as_bytes()).await?;

        let msg2 = ctx.write_message(&[])?;
        write_ztlp_frame(&mut send, &msg2).await?;

        let msg3 = read_ztlp_frame(&mut recv).await?;
        ctx.read_message(&msg3)?;

        // The Noise IK handshake authenticates the initiator's static
        // X25519 key — capture it BEFORE finalize consumes the context.
        // This is the tunnel's cryptographic identity: callers map it to
        // an operator identity (e.g. admin email) for per-request header
        // injection without any additional per-request authentication.
        let peer_pubkey_hex = ctx.remote_static_hex();

        let (_, resp_sess) = ctx.finalize(initiator_id, session_id)?;

        let _ = send.finish();

        Ok((
            HandshakeResult {
                session: resp_sess.clone(),
                initiator_session: resp_sess.clone(),
                responder_session: resp_sess,
                session_id,
                // Classic exchange: suite 0x0001 by definition (PQ-8).
                negotiated_suite: SuiteId::DEFAULT_CLASSIC,
            },
            service_hash,
            peer_pubkey_hex,
        ))
    }

    /// PQ-6 hybrid-PQ responder: complete the peer's ztlp-framed `PQ_OFFER`
    /// (the first 16 bytes were pre-read by
    /// [`run_responder_handshake_with_suite`]), answer it, and on
    /// `PQ_ACK(0x0002)` drive the full `PqTransportHandshake`.
    ///
    /// Boxed by the caller (`Box::pin`) — the Engine/PQ state must never be
    /// inlined into [`run_responder_handshake_with_suite`]'s future.
    async fn hybrid_responder_handshake(
        mut send: quinn::SendStream,
        mut recv: quinn::RecvStream,
        identity: &NodeIdentity,
        _initiator_id: NodeId,
        cfg: &CryptoSuiteConfig,
        first_16: [u8; 16],
    ) -> Result<(HandshakeResult, [u8; 16], Option<String>), QuicTransportError> {
        // Reassemble the 36-byte PQ payload from the pre-read head plus the
        // remaining 3 + PQ_WIRE_FRAME_LEN - 16 = 23 frame bytes.
        let remaining = PQ_OFFER_ZTLP_FRAME_LEN - 16;
        let mut rest = vec![0u8; remaining];
        recv.read_exact(&mut rest).await?;
        let mut frame_buf = Vec::with_capacity(PQ_OFFER_ZTLP_FRAME_LEN);
        frame_buf.extend_from_slice(&first_16);
        frame_buf.extend_from_slice(&rest);
        // frame_buf = [magic, len_hi, len_lo, <PQ_WIRE_FRAME_LEN payload bytes>]
        let offer = crate::pq_transport::PqWireFrame::decode(&frame_buf[3..])
            .map_err(QuicTransportError::Handshake)?;

        let answer = crate::pq_transport::responder_answer(&offer, cfg);
        match answer {
            Some(chosen) => {
                let ack = crate::pq_transport::encode_pq_ack(chosen);
                write_ztlp_frame(&mut send, &ack).await?;
                if chosen == SuiteId::DEFAULT_HYBRID_KEX {
                    tracing::info!("negotiated crypto suite=0x0002 (X25519+ML-KEM-768)");
                    let key = static_key_handle(identity)?;
                    let engine = engine_for_config(cfg);
                    let mut hs = PqTransportHandshake::responder(
                        &engine,
                        ResponderConfig {
                            static_key: &key,
                            node_id: identity.node_id.0,
                            suite: SuiteId::DEFAULT_HYBRID_KEX,
                            peer_known_new: true,
                            channel_binding: None,
                        },
                    )
                    .map_err(|e| QuicTransportError::Handshake(format!("pq responder: {e}")))?;

                    let r1 = read_ztlp_frame(&mut recv).await?;
                    hs.read_message(&r1)
                        .map_err(|e| QuicTransportError::Handshake(format!("pq msg1: {e}")))?;

                    let m2 = hs
                        .write_message(&[])
                        .map_err(|e| QuicTransportError::Handshake(format!("pq msg2: {e}")))?;
                    write_ztlp_frame(&mut send, &m2).await?;

                    let r3 = read_ztlp_frame(&mut recv).await?;
                    hs.read_message(&r3)
                        .map_err(|e| QuicTransportError::Handshake(format!("pq msg3: {e}")))?;

                    let est = hs
                        .finish()
                        .map_err(|e| QuicTransportError::Handshake(format!("pq finish: {e}")))?;
                    tracing::info!(
                        "negotiated crypto suite=0x{:04X} (X25519+ML-KEM-768)",
                        est.suite.0
                    );

                    let _ = send.finish();
                    let result = hybrid_handshake_result(&est, est.suite);
                    // MAJ[9]: Return the authenticated peer static key in hex format,
                    // matching the classic path's ctx.remote_static_hex() return.
                    let peer_pubkey_hex = if est.peer_static.is_empty() {
                        None
                    } else {
                        Some(
                            est.peer_static
                                .iter()
                                .map(|b| format!("{b:02x}"))
                                .collect::<String>(),
                        )
                    };
                    return Ok((result, [0u8; 16], peer_pubkey_hex));
                }
            }
            None => {
                let reject = crate::pq_transport::encode_pq_reject();
                write_ztlp_frame(&mut send, &reject).await?;
            }
        }
        // The responder offered/rejected a suite other than 0x0002 (a
        // classic-capable peer on a HybridPq responder). The offer stream
        // is dirty — the classic handshake cannot run on it — so fail with
        // a clear error; HybridPqOnly must never silently downgrade here.
        Err(QuicTransportError::Handshake(
            "hybrid responder: PQ offer did not negotiate 0x0002 — failing closed".to_string(),
        ))
    }
}

// ─── Sans-io path (iOS NE — Phase 4) ──────────────────────────────────────
//
// quinn-proto has no IO: the caller drives `Connection` by feeding raw
// UDP datagrams in (`handle_dgram`) and pulling them out (`poll_transmit`).
// Suitable for the NE which owns its own socket and has no tokio runtime.

/// Sans-io QUIC connection state. Phase 0 placeholder.
///
/// Phase 4 will wrap `quinn_proto::Connection`. The current empty
/// struct lets us start writing the iOS-side wiring code (FFI shim
/// in `ffi.rs`) against a stable Rust type without committing to the
/// final field layout.
#[derive(Debug)]
pub struct SansIoConnection {
    // Under `ios-sync`, we wrap quinn-proto. For Phase 4 placeholder tests,
    // we only need it to compile cleanly without pulling tokio.
    pub inner: Option<quinn_proto::Connection>,
}

impl SansIoConnection {
    /// Construct a new sans-io connection.
    pub fn new(_cfg: QuicEndpointConfig) -> Result<Self, QuicTransportError> {
        // We will initialize this from Swift / iOS FFI layer where the certs
        // or keys might come from the native system or our hand-rolled loop,
        // without tokio dependencies. For now, empty Option fulfills the iOS NE path.
        Ok(Self { inner: None })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── relay-routable client CIDs ───────────────────────────────────

    #[test]
    fn relay_cid_generator_stamps_one_prefix_on_every_cid() {
        use quinn_proto::ConnectionIdGenerator;
        let mut g = RelayRoutableCidGenerator::new();
        assert_eq!(g.cid_len(), RELAY_CID_LEN);
        assert_eq!(g.cid_lifetime(), None);
        let cids: Vec<_> = (0..16).map(|_| g.generate_cid()).collect();
        for c in &cids {
            assert_eq!(c.len(), RELAY_CID_LEN);
            assert_eq!(&c[..RELAY_CID_PREFIX_LEN], &g.prefix()[..]);
        }
        // the random tail must differ (16 draws of 32 bits: collision ~3e-8)
        let mut tails: Vec<_> = cids
            .iter()
            .map(|c| c[RELAY_CID_PREFIX_LEN..].to_vec())
            .collect();
        tails.sort();
        tails.dedup();
        assert_eq!(tails.len(), cids.len());
    }

    #[test]
    fn relay_cid_generators_get_independent_prefixes() {
        let prefixes: std::collections::HashSet<_> = (0..64)
            .map(|_| RelayRoutableCidGenerator::new().prefix())
            .collect();
        assert!(prefixes.len() >= 63, "prefixes must be random per endpoint");
    }

    #[test]
    fn alpn_is_stable() {
        // Locking the ALPN string in a test catches accidental edits.
        // Wire-format constants change == handshake breakage in the
        // field, so we treat this like a wire-compat assertion.
        assert_eq!(ZTLP_ALPN, b"ztlp/1");
    }

    #[test]
    fn stream0_magic_is_ascii_z() {
        // 'Z' = 0x5A. The handshake design picks this so a packet
        // capture is human-readable when debugging.
        assert_eq!(STREAM0_MAGIC_V1, 0x5A);
    }

    #[test]
    fn default_config_advertises_ztlp_alpn() {
        let cfg = QuicEndpointConfig::default();
        assert_eq!(cfg.alpn, vec![ZTLP_ALPN.to_vec()]);
        assert!(cfg.bind.is_none());
    }

    /// v0.29.3 regression: the default transport-config knobs MUST set both
    /// a max_idle_timeout and a keep_alive_interval so:
    ///   - relayed QUIC tunnels survive a ~60s sweeper tick + jitter,
    ///   - and idle tunnels emit keepalives that refresh the relay's
    ///     `{:client_map, ...}` mapping. Removing either field would
    ///     reopen the v0.29.0..v0.29.2 handshake-flakiness window.
    #[test]
    fn default_config_has_quinn_transport_tuning() {
        let cfg = QuicEndpointConfig::default();
        assert_eq!(
            cfg.max_idle_timeout_ms,
            Some(60_000),
            "max_idle_timeout regression — see v0.29.3 release notes"
        );
        assert_eq!(
            cfg.keep_alive_interval_ms,
            Some(15_000),
            "keep_alive_interval regression — see v0.29.3 release notes"
        );
        // keepalive must be strictly less than idle timeout; otherwise the
        // peer's idle clock can fire between two keepalives and the tunnel
        // tears down prematurely.
        match (cfg.keep_alive_interval_ms, cfg.max_idle_timeout_ms) {
            (Some(ka), Some(idle)) => assert!(
                ka < idle,
                "keep_alive_interval ({ka}ms) must be < max_idle_timeout ({idle}ms)"
            ),
            _ => unreachable!("we just asserted both fields are Some above"),
        }
    }

    #[test]
    fn sans_io_constructor_returns_ok() {
        let conn = SansIoConnection::new(QuicEndpointConfig::default());
        assert!(conn.is_ok());
    }
}

#[cfg(all(test, feature = "quic-transport"))]
mod pq_kx_tests {
    use super::tokio_endpoint::default_tls_crypto_provider;
    use rustls::pki_types::ServerName;
    use rustls::{ClientConfig, ClientConnection, NamedGroup, ServerConfig, ServerConnection};
    use std::io::Cursor;
    use std::sync::Arc;

    fn drive_tls_handshake(client: &mut ClientConnection, server: &mut ServerConnection) {
        let mut buf = Vec::new();
        for _ in 0..32 {
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
            buf.clear();
            client.write_tls(&mut buf).expect("client write_tls");
            if !buf.is_empty() {
                let mut r = Cursor::new(buf.as_slice());
                server.read_tls(&mut r).expect("server read_tls");
                server.process_new_packets().expect("server process");
            }
            buf.clear();
            server.write_tls(&mut buf).expect("server write_tls");
            if !buf.is_empty() {
                let mut r = Cursor::new(buf.as_slice());
                client.read_tls(&mut r).expect("client read_tls");
                client.process_new_packets().expect("client process");
            }
        }
        assert!(
            !client.is_handshaking() && !server.is_handshaking(),
            "TLS 1.3 handshake did not complete within 32 rounds"
        );
    }

    fn make_self_signed_cert() -> (
        Vec<rustls::pki_types::CertificateDer<'static>>,
        rustls::pki_types::PrivateKeyDer<'static>,
    ) {
        let certified = rcgen::generate_simple_self_signed(vec!["gw.example.ztlp".to_string()])
            .expect("generate self-signed cert");
        let cert_der = certified.cert.der().clone();
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()),
        );
        (vec![cert_der], key_der)
    }

    #[derive(Debug)]
    struct AcceptAnyServerCert;

    impl rustls::client::danger::ServerCertVerifier for AcceptAnyServerCert {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(
                message,
                cert,
                dss,
                &default_tls_crypto_provider().signature_verification_algorithms,
            )
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &default_tls_crypto_provider().signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            default_tls_crypto_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    #[test]
    fn pq1_default_provider_prefers_x25519mlkem768_and_negotiates_hybrid_pq() {
        let provider = default_tls_crypto_provider();
        assert_eq!(
            provider.kx_groups.first().map(|g| g.name()),
            Some(NamedGroup::X25519MLKEM768),
            "default ZTLP TLS provider must prefer hybrid X25519MLKEM768 first"
        );

        let (certs, key) = make_self_signed_cert();
        let server_cfg = Arc::new(
            ServerConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3")
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .expect("server cert"),
        );
        let client_cfg = Arc::new(
            ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3")
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert))
                .with_no_client_auth(),
        );

        let sni = ServerName::try_from("gw.example.ztlp".to_string()).unwrap();
        let mut client = ClientConnection::new(client_cfg, sni).unwrap();
        let mut server = ServerConnection::new(server_cfg).unwrap();
        drive_tls_handshake(&mut client, &mut server);

        assert_eq!(
            client.negotiated_key_exchange_group().map(|g| g.name()),
            Some(NamedGroup::X25519MLKEM768),
            "client must negotiate hybrid X25519MLKEM768 with default peer"
        );
        assert_eq!(
            server.negotiated_key_exchange_group().map(|g| g.name()),
            Some(NamedGroup::X25519MLKEM768),
            "server must negotiate hybrid X25519MLKEM768 with default peer"
        );
    }

    #[test]
    fn pq1_classical_only_server_falls_back_to_x25519() {
        let client_provider = default_tls_crypto_provider();
        let mut classical_server_provider = rustls::crypto::aws_lc_rs::default_provider();
        classical_server_provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
        let classical_server_provider = Arc::new(classical_server_provider);

        let (certs, key) = make_self_signed_cert();
        let server_cfg = Arc::new(
            ServerConfig::builder_with_provider(classical_server_provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3")
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .expect("server cert"),
        );
        let client_cfg = Arc::new(
            ClientConfig::builder_with_provider(client_provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3")
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert))
                .with_no_client_auth(),
        );

        let sni = ServerName::try_from("gw.example.ztlp".to_string()).unwrap();
        let mut client = ClientConnection::new(client_cfg, sni).unwrap();
        let mut server = ServerConnection::new(server_cfg).unwrap();
        drive_tls_handshake(&mut client, &mut server);

        assert_eq!(
            client.negotiated_key_exchange_group().map(|g| g.name()),
            Some(NamedGroup::X25519),
            "client must fall back cleanly to X25519 against classical-only gateways"
        );
        assert_eq!(
            server.negotiated_key_exchange_group().map(|g| g.name()),
            Some(NamedGroup::X25519)
        );
    }
}
