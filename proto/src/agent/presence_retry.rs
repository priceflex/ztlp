// ═══════════════════════════════════════════════════════════════════════════
// HW-5: Agent-side HTTP 428 Precondition Required auto-retry helper
// ═══════════════════════════════════════════════════════════════════════════

use super::hardware_key::{
    AssuranceAttestation, KeyAlgorithm, KeyAssurance, PresenceCache, PresenceChallenge,
    PresenceInspect, PresenceRetryError, PresenceRetryHandler, ZtlpKeyHandle,
    PRESENCE_ATTESTATION_HEADER, PRESENCE_REQUIRED_HEADER,
};
use crate::identity::NodeIdentity;
use std::sync::{Arc, OnceLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::{debug, warn};

/// Cache key identifier used by the daemon's live hardware-presence flow.
pub const LIVE_PRESENCE_KEY_ID: &str = "live-hardware-presence";

/// Maximum 428 response body size (bytes) that `pump_down` will drain in order
/// to keep an HTTP/1.1 keep-alive stream aligned for an automatic retry.
pub const MAX_428_DRAIN_BYTES: usize = 256 * 1024;

/// Maximum request body size (bytes) allowed for buffered bodied 428 retries.
/// POST/PUT/PATCH requests with bodies larger than this are not replayed.
pub const MAX_428_RETRY_BODY_BYTES: usize = 1024 * 1024;

/// Process-wide cache of verified hardware-presence attestations (default 300s
/// grace window) shared across all connections in the agent daemon.
pub fn global_presence_cache() -> &'static Arc<PresenceCache> {
    static CACHE: OnceLock<Arc<PresenceCache>> = OnceLock::new();
    CACHE.get_or_init(|| Arc::new(PresenceCache::new()))
}

/// Look up a fresh cached presence attestation wire value for `target_service`.
pub fn proactive_presence_header(
    cache: &PresenceCache,
    target_service: &str,
    now_unix: u64,
) -> Option<String> {
    cache
        .get_fresh(
            target_service,
            LIVE_PRESENCE_KEY_ID,
            KeyAssurance::Tpm,
            now_unix,
        )
        .map(|att| att.to_wire())
}

/// Sign a device-bound [`AssuranceAttestation`] with the tunnel's Ed25519
/// [`NodeIdentity`] after hardware user-presence has been verified.
pub fn sign_presence_attestation_with_identity(
    identity: &NodeIdentity,
    assurance: KeyAssurance,
    target_service: &str,
    now_unix: u64,
) -> AssuranceAttestation {
    use rand::RngCore;
    let mut nonce = vec![0u8; 16];
    rand::thread_rng().fill_bytes(&mut nonce);

    let device_pubkey = identity.signing_key().verifying_key().to_bytes();
    let timestamp_unix = now_unix as i64;
    let payload = AssuranceAttestation::canonical_payload(
        &device_pubkey,
        assurance,
        KeyAlgorithm::Ed25519,
        timestamp_unix,
        &nonce,
        target_service,
    );
    let signature = identity.sign(&payload);
    AssuranceAttestation {
        device_pubkey,
        assurance,
        algorithm: KeyAlgorithm::Ed25519,
        timestamp_unix,
        nonce,
        signature,
        service: target_service.to_string(),
    }
}

/// Perform a real hardware user-presence verification and mint a
/// hardware-signed [`AssuranceAttestation`] for `target_service`.
///
/// - On macOS: signs the attestation canonical payload **directly** with the
///   device's Secure Enclave `.userPresence` P-256 key (`Touch ID` / Apple
///   Watch / system password) via `AssuranceAttestation::mint_for_service`.
///   The software Ed25519 identity seed is NEVER used — the gateway verifies
///   the hardware ECDSA P-256 signature against the device's NS-enrolled
///   `presence_public_key`. Enforces `min_assurance` before prompting.
/// - On other platforms: fails closed until a platform hardware-presence
///   signer is wired.
pub fn mint_live_presence_attestation(
    target_service: &str,
    min_assurance: KeyAssurance,
    now_unix: u64,
) -> Result<AssuranceAttestation, String> {
    #[cfg(target_os = "macos")]
    {
        use super::hardware_key::{
            cached_macos_presence_pubkey, shared_macos_presence_handle, SecureEnclaveHandle,
        };
        use rand::RngCore;

        if !KeyAssurance::SecureEnclave.meets_minimum(min_assurance) {
            return Err(format!(
                "challenge requires {} assurance, which Secure Enclave does not satisfy",
                min_assurance.as_wire_str()
            ));
        }

        // Non-blocking try_lock: if another connection already has an active
        // (or timed-out) biometric sheet holding the handle, fail fast so this
        // connection forwards its buffered 428 instead of queuing behind it.
        let mut guard = match shared_macos_presence_handle().try_lock() {
            Ok(g) => g,
            Err(std::sync::TryLockError::WouldBlock) => {
                return Err("Secure Enclave presence prompt already in progress".to_string());
            }
            Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
        };
        if guard.is_none() {
            let handle = SecureEnclaveHandle::new_with_presence("ztlp.presence.key", true)
                .map_err(|e| format!("Secure Enclave presence key unavailable: {e}"))?;
            let pk = handle.sec1_public_key().to_vec();
            if pk.len() == 65 && pk[0] == 0x04 {
                let _ = cached_macos_presence_pubkey().set(pk);
            }
            *guard = Some(handle);
        }

        let mut nonce = vec![0u8; 16];
        rand::thread_rng().fill_bytes(&mut nonce);

        let handle = guard
            .as_ref()
            .ok_or_else(|| "Secure Enclave presence key not initialized".to_string())?;
        // Signs directly inside the Secure Enclave (.userPresence -> Touch ID)
        // producing a real P-256 hardware signature verified by the gateway.
        AssuranceAttestation::mint_for_service(handle, now_unix as i64, nonce, target_service)
            .map_err(|e| format!("Secure Enclave user presence signing failed: {e}"))
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = (target_service, min_assurance, now_unix);
        Err("hardware user-presence signing is not available on this platform".to_string())
    }
}

/// Attach (or replace) `X-ZTLP-Presence-Attestation` in a raw HTTP/1.x request
/// head (preserving any trailing bytes after `\r\n\r\n`). Returns `None` if
/// `request` does not contain a complete HTTP header block.
pub fn attach_attestation_header(request: &[u8], attestation_wire: &str) -> Option<Vec<u8>> {
    let head_end = request
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)?;
    let head = &request[..head_end - 2];
    let mut out = Vec::with_capacity(request.len() + attestation_wire.len() + 64);
    let mut pos = 0;
    while pos < head.len() {
        let line_end = head[pos..]
            .iter()
            .position(|b| *b == b'\n')
            .map(|i| pos + i + 1)
            .unwrap_or(head.len());
        let line = &head[pos..line_end];
        let name_end = line.iter().position(|b| *b == b':').unwrap_or(line.len());
        let name = line[..name_end]
            .strip_suffix(b"\r")
            .unwrap_or(&line[..name_end]);
        if !name.eq_ignore_ascii_case(PRESENCE_ATTESTATION_HEADER.as_bytes()) {
            out.extend_from_slice(line);
        }
        pos = line_end;
    }
    out.extend_from_slice(
        format!("{PRESENCE_ATTESTATION_HEADER}: {attestation_wire}\r\n\r\n").as_bytes(),
    );
    out.extend_from_slice(&request[head_end..]);
    Some(out)
}

/// Classification of an outgoing client->tunnel chunk at HTTP/1.1 request
/// boundaries, preventing upload body bytes from ever being mistaken for a
/// new HTTP request head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutgoingChunkKind {
    /// Body bytes, chunked/upgraded stream, or non-HTTP protocol bytes: must
    /// be forwarded verbatim without header injection.
    BodyOrPassthrough,
    /// A partial HTTP/1.x request head (no `\r\n\r\n` yet) is currently being
    /// forwarded across reads: callers MUST hold the replay gate and block 428
    /// replays until the head completes so a replayed request is never spliced
    /// mid-header.
    IncompleteHead,
    /// A split HTTP/1.x request head just finished its `\r\n\r\n` terminator:
    /// forward verbatim (no mid-head injection), but callers MUST push a
    /// non-replayable FIFO slot (preserving `is_head`) so in-flight request
    /// tracking stays 1:1.
    CompletedSplitHead {
        /// True when the completed split request was a `HEAD` request.
        is_head: bool,
    },
    /// A genuine HTTP/1.x request head starting at byte 0 of this chunk.
    RequestHead {
        /// True when the request is bodyless and safe/idempotent to replay on 428.
        replayable: bool,
        /// True when the request is a `HEAD` request.
        is_head: bool,
    },
}

/// FIFO entry tracking an in-flight HTTP/1.x request on a bridged connection.
#[derive(Debug, Clone)]
pub struct InflightHttpRequest {
    /// Buffered request head when eligible for automatic 428 replay.
    pub replay_bytes: Option<Vec<u8>>,
    /// True when this request is `HEAD` (whose HTTP response never carries a
    /// message body even when `Content-Length > 0`).
    pub is_head: bool,
}

/// RFC 9112 chunked transfer-coding parser state for `HttpRequestBoundaryTracker`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ChunkedState {
    /// Reading `<hex-size>[;ext]\r\n`.
    SizeLine(Vec<u8>),
    /// Skipping `remaining` bytes of chunk payload.
    Data(usize),
    /// Skipping the 2-byte `\r\n` after a chunk's payload (`1` or `2` bytes left).
    DataCrlf(usize),
    /// Reading optional trailer headers after the `0\r\n` terminator until
    /// an empty line (`\r\n`). `at_line_start` is true right after a `\r\n`.
    Trailers { at_line_start: bool, prev_cr: bool },
}

/// Tracks HTTP/1.1 request-body framing on a single client->tunnel stream so
/// proactive presence header injection only occurs at true request boundaries
/// and resumes cleanly after `Content-Length` or `Transfer-Encoding: chunked`
/// request bodies (or split request heads).
#[derive(Debug, Default)]
pub struct HttpRequestBoundaryTracker {
    remaining_body: usize,
    chunked: Option<ChunkedState>,
    split_head_buf: Option<Vec<u8>>,
    passthrough_forever: bool,
}

impl HttpRequestBoundaryTracker {
    const MAX_SPLIT_HEAD_BYTES: usize = 16 * 1024;
    const MAX_CHUNK_LINE_BYTES: usize = 1024;

    /// True when a partial HTTP/1.x request head is currently buffered across
    /// reads (before `\r\n\r\n`).
    pub fn has_incomplete_head(&self) -> bool {
        self.split_head_buf.is_some()
    }

    /// True once request-boundary accounting has permanently fallen back to
    /// passthrough (e.g. unknown HTTP extension method, upgrade, coalesced
    /// requests, or non-HTTP stream). Once true, `pump_down` must not replay
    /// 428 responses.
    pub fn is_passthrough_forever(&self) -> bool {
        self.passthrough_forever
    }

    fn could_be_http_method_prefix(chunk: &[u8]) -> bool {
        if chunk.is_empty() || chunk.len() >= 8 {
            return false;
        }
        const METHODS: &[&[u8]] = &[
            b"GET ",
            b"HEAD ",
            b"POST ",
            b"PUT ",
            b"DELETE ",
            b"PATCH ",
            b"OPTIONS ",
            b"CONNECT ",
            b"TRACE ",
        ];
        METHODS.iter().any(|m| m.starts_with(chunk))
    }

    pub fn new() -> Self {
        Self::default()
    }

    fn starts_with_http_method(chunk: &[u8]) -> bool {
        chunk.starts_with(b"GET ")
            || chunk.starts_with(b"HEAD ")
            || chunk.starts_with(b"OPTIONS ")
            || chunk.starts_with(b"DELETE ")
            || chunk.starts_with(b"POST ")
            || chunk.starts_with(b"PUT ")
            || chunk.starts_with(b"PATCH ")
    }

    /// Advance the RFC 9112 chunked decoder across `bytes`. Returns the number
    /// of bytes consumed before the chunked body ended (or `bytes.len()` if
    /// still inside the chunked body). Sets `passthrough_forever` on malformed
    /// chunk framing.
    fn advance_chunked(&mut self, bytes: &[u8]) -> usize {
        let mut i = 0;
        while i < bytes.len() {
            let Some(state) = self.chunked.take() else {
                break;
            };
            match state {
                ChunkedState::SizeLine(mut line) => {
                    while i < bytes.len() {
                        line.push(bytes[i]);
                        i += 1;
                        if line.ends_with(b"\r\n") {
                            let raw = &line[..line.len() - 2];
                            let size_part = match raw.iter().position(|b| *b == b';') {
                                Some(semi) => &raw[..semi],
                                None => raw,
                            };
                            let size_str = match std::str::from_utf8(size_part) {
                                Ok(s) => s.trim(),
                                Err(_) => {
                                    self.passthrough_forever = true;
                                    return bytes.len();
                                }
                            };
                            let Ok(size) = usize::from_str_radix(size_str, 16) else {
                                self.passthrough_forever = true;
                                return bytes.len();
                            };
                            if size == 0 {
                                self.chunked = Some(ChunkedState::Trailers {
                                    at_line_start: true,
                                    prev_cr: false,
                                });
                            } else {
                                self.chunked = Some(ChunkedState::Data(size));
                            }
                            break;
                        }
                        if line.len() > Self::MAX_CHUNK_LINE_BYTES {
                            self.passthrough_forever = true;
                            return bytes.len();
                        }
                    }
                    if self.chunked.is_none() {
                        self.chunked = Some(ChunkedState::SizeLine(line));
                    }
                }
                ChunkedState::Data(rem) => {
                    let avail = bytes.len() - i;
                    if avail < rem {
                        self.chunked = Some(ChunkedState::Data(rem - avail));
                        return bytes.len();
                    }
                    i += rem;
                    self.chunked = Some(ChunkedState::DataCrlf(2));
                }
                ChunkedState::DataCrlf(rem) => {
                    let avail = bytes.len() - i;
                    if avail < rem {
                        self.chunked = Some(ChunkedState::DataCrlf(rem - avail));
                        return bytes.len();
                    }
                    i += rem;
                    self.chunked = Some(ChunkedState::SizeLine(Vec::new()));
                }
                ChunkedState::Trailers {
                    mut at_line_start,
                    mut prev_cr,
                } => {
                    let mut done = false;
                    while i < bytes.len() {
                        let b = bytes[i];
                        i += 1;
                        if prev_cr && b == b'\n' {
                            if at_line_start {
                                // Empty line (`\r\n`) terminates trailers & chunked body.
                                done = true;
                                break;
                            }
                            at_line_start = true;
                            prev_cr = false;
                        } else if b == b'\r' {
                            prev_cr = true;
                        } else {
                            at_line_start = false;
                            prev_cr = false;
                        }
                    }
                    if !done {
                        self.chunked = Some(ChunkedState::Trailers {
                            at_line_start,
                            prev_cr,
                        });
                    }
                }
            }
        }
        i
    }

    /// Parse framing headers (`Content-Length`, `Transfer-Encoding: chunked`,
    /// `Upgrade`) from a complete header block and apply any trailing body
    /// bytes already present in the same chunk.
    fn apply_request_head_framing(&mut self, head_bytes: &[u8], trailing: &[u8]) {
        let head_str = match std::str::from_utf8(head_bytes) {
            Ok(s) => s,
            Err(_) => {
                self.passthrough_forever = true;
                return;
            }
        };

        let mut content_length: usize = 0;
        let mut bad_content_length = false;
        let mut is_chunked = false;
        let mut is_upgrade = false;
        for line in head_str.split("\r\n").skip(1) {
            if let Some((name, value)) = line.split_once(':') {
                let name = name.trim();
                let value = value.trim();
                if name.eq_ignore_ascii_case("content-length") {
                    if let Ok(len) = value.parse::<usize>() {
                        content_length = len;
                    } else {
                        bad_content_length = true;
                    }
                } else if name.eq_ignore_ascii_case("transfer-encoding")
                    && value.to_ascii_lowercase().contains("chunked")
                {
                    is_chunked = true;
                } else if name.eq_ignore_ascii_case("upgrade") {
                    is_upgrade = true;
                }
            }
        }

        if is_upgrade || bad_content_length {
            self.passthrough_forever = true;
        } else if is_chunked {
            self.chunked = Some(ChunkedState::SizeLine(Vec::new()));
            if !trailing.is_empty() {
                let consumed = self.advance_chunked(trailing);
                if consumed < trailing.len() {
                    // Coalesced next request in same chunk; fail closed to passthrough.
                    self.passthrough_forever = true;
                }
            }
        } else if content_length > 0 {
            if trailing.len() > content_length {
                self.passthrough_forever = true;
            } else {
                self.remaining_body = content_length - trailing.len();
            }
        } else if !trailing.is_empty() {
            // Bodyless request followed by coalesced bytes (e.g. pipelined next
            // request in the same read): fail closed to passthrough so the
            // coalesced request's framing is never misparsed.
            self.passthrough_forever = true;
        }
    }

    /// Observe the next outgoing chunk and classify whether it is a genuine
    /// HTTP/1.x request head or body/passthrough bytes.
    pub fn observe_chunk(&mut self, chunk: &[u8]) -> OutgoingChunkKind {
        if self.passthrough_forever {
            return OutgoingChunkKind::BodyOrPassthrough;
        }
        if let Some(mut buf) = self.split_head_buf.take() {
            if buf.len().saturating_add(chunk.len()) > Self::MAX_SPLIT_HEAD_BYTES {
                self.passthrough_forever = true;
                return OutgoingChunkKind::BodyOrPassthrough;
            }
            buf.extend_from_slice(chunk);
            if let Some(head_end) = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4) {
                let head_bytes = buf[..head_end].to_vec();
                let trailing = buf[head_end..].to_vec();
                let is_head = head_bytes.starts_with(b"HEAD ");
                self.apply_request_head_framing(&head_bytes, &trailing);
                return OutgoingChunkKind::CompletedSplitHead { is_head };
            }
            self.split_head_buf = Some(buf);
            return OutgoingChunkKind::IncompleteHead;
        }
        if self.chunked.is_some() {
            let consumed = self.advance_chunked(chunk);
            if consumed < chunk.len() {
                // Coalesced next request after chunked terminator in the same read.
                self.passthrough_forever = true;
            }
            return OutgoingChunkKind::BodyOrPassthrough;
        }
        if self.remaining_body > 0 {
            if chunk.len() <= self.remaining_body {
                self.remaining_body -= chunk.len();
            } else {
                // Coalesced next request after Content-Length body in the same read.
                self.remaining_body = 0;
                self.passthrough_forever = true;
            }
            return OutgoingChunkKind::BodyOrPassthrough;
        }

        if !Self::starts_with_http_method(chunk) {
            if Self::could_be_http_method_prefix(chunk) {
                self.split_head_buf = Some(chunk.to_vec());
                return OutgoingChunkKind::IncompleteHead;
            }
            // Genuine non-HTTP traffic (SSH/RDP/binary): pass through forever.
            self.passthrough_forever = true;
            return OutgoingChunkKind::BodyOrPassthrough;
        }

        let Some(head_end) = chunk
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|p| p + 4)
        else {
            // Split plain-HTTP request head: buffer until CRLFCRLF so we parse
            // its Content-Length / Transfer-Encoding before resuming.
            if chunk.len() > Self::MAX_SPLIT_HEAD_BYTES {
                self.passthrough_forever = true;
                return OutgoingChunkKind::BodyOrPassthrough;
            } else {
                self.split_head_buf = Some(chunk.to_vec());
                return OutgoingChunkKind::IncompleteHead;
            }
        };

        self.apply_request_head_framing(&chunk[..head_end], &chunk[head_end..]);

        OutgoingChunkKind::RequestHead {
            replayable: is_replayable_http_request(chunk),
            is_head: chunk.starts_with(b"HEAD "),
        }
    }
}

/// Classification of a downstream tunnel->client HTTP/1.x frame at response
/// boundaries so `pump_down` never mistakes response body bytes for a new
/// status line and handles split status lines cleanly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IncomingResponseKind {
    /// Body bytes, 1xx interim, or non-HTTP/passthrough stream: do NOT pop the
    /// in-flight request FIFO.
    BodyOrPassthrough,
    /// A complete non-428 HTTP/1.x response head (pop one FIFO slot and forward).
    Non428ResponseHead,
    /// A complete HTTP/1.x 428 response head (eligible for presence retry).
    Challenge428Head,
}

/// Tracks HTTP/1.1 response-body framing on a single tunnel->client stream so
/// `pump_down` only pops the in-flight request FIFO at true response boundaries.
#[derive(Debug, Default)]
pub struct HttpResponseBoundaryTracker {
    remaining_body: usize,
    chunked: Option<ChunkedState>,
    split_head_buf: Option<Vec<u8>>,
    passthrough_forever: bool,
}

impl HttpResponseBoundaryTracker {
    const MAX_SPLIT_HEAD_BYTES: usize = 16 * 1024;
    const MAX_CHUNK_LINE_BYTES: usize = 1024;

    pub fn new() -> Self {
        Self::default()
    }

    fn advance_chunked(&mut self, bytes: &[u8]) -> usize {
        let mut i = 0;
        while i < bytes.len() {
            let Some(state) = self.chunked.take() else {
                break;
            };
            match state {
                ChunkedState::SizeLine(mut line) => {
                    while i < bytes.len() {
                        line.push(bytes[i]);
                        i += 1;
                        if line.ends_with(b"\r\n") {
                            let raw = &line[..line.len() - 2];
                            let size_part = match raw.iter().position(|b| *b == b';') {
                                Some(semi) => &raw[..semi],
                                None => raw,
                            };
                            let size_str = match std::str::from_utf8(size_part) {
                                Ok(s) => s.trim(),
                                Err(_) => {
                                    self.passthrough_forever = true;
                                    return bytes.len();
                                }
                            };
                            let Ok(size) = usize::from_str_radix(size_str, 16) else {
                                self.passthrough_forever = true;
                                return bytes.len();
                            };
                            if size == 0 {
                                self.chunked = Some(ChunkedState::Trailers {
                                    at_line_start: true,
                                    prev_cr: false,
                                });
                            } else {
                                self.chunked = Some(ChunkedState::Data(size));
                            }
                            break;
                        }
                        if line.len() > Self::MAX_CHUNK_LINE_BYTES {
                            self.passthrough_forever = true;
                            return bytes.len();
                        }
                    }
                    if self.chunked.is_none() {
                        self.chunked = Some(ChunkedState::SizeLine(line));
                    }
                }
                ChunkedState::Data(rem) => {
                    let avail = bytes.len() - i;
                    if avail < rem {
                        self.chunked = Some(ChunkedState::Data(rem - avail));
                        return bytes.len();
                    }
                    i += rem;
                    self.chunked = Some(ChunkedState::DataCrlf(2));
                }
                ChunkedState::DataCrlf(rem) => {
                    let avail = bytes.len() - i;
                    if avail < rem {
                        self.chunked = Some(ChunkedState::DataCrlf(rem - avail));
                        return bytes.len();
                    }
                    i += rem;
                    self.chunked = Some(ChunkedState::SizeLine(Vec::new()));
                }
                ChunkedState::Trailers {
                    mut at_line_start,
                    mut prev_cr,
                } => {
                    let mut done = false;
                    while i < bytes.len() {
                        let b = bytes[i];
                        i += 1;
                        if prev_cr && b == b'\n' {
                            if at_line_start {
                                done = true;
                                break;
                            }
                            at_line_start = true;
                            prev_cr = false;
                        } else if b == b'\r' {
                            prev_cr = true;
                        } else {
                            at_line_start = false;
                            prev_cr = false;
                        }
                    }
                    if !done {
                        self.chunked = Some(ChunkedState::Trailers {
                            at_line_start,
                            prev_cr,
                        });
                    }
                }
            }
        }
        i
    }

    /// Could `chunk` be a valid prefix of `HTTP/1.1 ` or `HTTP/1.0 `?
    fn could_be_http_status_prefix(chunk: &[u8]) -> bool {
        if chunk.is_empty() {
            return false;
        }
        let p1 = b"HTTP/1.1 ";
        let p0 = b"HTTP/1.0 ";
        let len = chunk.len().min(p1.len());
        chunk[..len] == p1[..len] || chunk[..len] == p0[..len]
    }

    /// Reset body state after a 428 response was completely drained and replayed.
    pub fn reset_after_drained_428(&mut self) {
        self.remaining_body = 0;
        self.chunked = None;
        self.split_head_buf = None;
    }

    /// Take any buffered split response prefix so the caller can flush it
    /// before closing the client socket on upstream EOF.
    pub fn take_pending_prefix(&mut self) -> Option<Vec<u8>> {
        self.split_head_buf.take().filter(|v| !v.is_empty())
    }

    /// True once response-boundary tracking has permanently fallen back to
    /// passthrough (e.g. upgraded, close-delimited, or non-HTTP stream).
    pub fn is_passthrough_forever(&self) -> bool {
        self.passthrough_forever
    }

    /// Observe the next downstream frame. If a split response head was being
    /// buffered and finishes in this frame, returns `(kind, Some(full_bytes))`
    /// so the caller has the complete assembled response head + trailing bytes.
    pub fn observe_frame(
        &mut self,
        frame: &[u8],
        is_head_request: bool,
    ) -> (IncomingResponseKind, Option<Vec<u8>>) {
        if self.passthrough_forever {
            return (IncomingResponseKind::BodyOrPassthrough, None);
        }
        if self.chunked.is_some() {
            let consumed = self.advance_chunked(frame);
            if consumed < frame.len() {
                self.passthrough_forever = true;
            }
            return (IncomingResponseKind::BodyOrPassthrough, None);
        }
        if self.remaining_body > 0 {
            if frame.len() <= self.remaining_body {
                self.remaining_body -= frame.len();
            } else {
                self.remaining_body = 0;
                self.passthrough_forever = true;
            }
            return (IncomingResponseKind::BodyOrPassthrough, None);
        }

        let assembled: Vec<u8>;
        let bytes: &[u8] = if let Some(mut buf) = self.split_head_buf.take() {
            if buf.len().saturating_add(frame.len()) > Self::MAX_SPLIT_HEAD_BYTES {
                self.passthrough_forever = true;
                buf.extend_from_slice(frame);
                return (IncomingResponseKind::BodyOrPassthrough, Some(buf));
            }
            buf.extend_from_slice(frame);
            if !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                self.split_head_buf = Some(buf);
                return (IncomingResponseKind::BodyOrPassthrough, Some(Vec::new()));
            }
            assembled = buf;
            &assembled
        } else {
            if !Self::could_be_http_status_prefix(frame) {
                self.passthrough_forever = true;
                return (IncomingResponseKind::BodyOrPassthrough, None);
            }
            if !frame.windows(4).any(|w| w == b"\r\n\r\n") {
                if frame.len() > Self::MAX_SPLIT_HEAD_BYTES {
                    self.passthrough_forever = true;
                    return (IncomingResponseKind::BodyOrPassthrough, None);
                }
                self.split_head_buf = Some(frame.to_vec());
                return (IncomingResponseKind::BodyOrPassthrough, Some(Vec::new()));
            }
            frame
        };

        let out_buf = if bytes.as_ptr() == frame.as_ptr() {
            None
        } else {
            Some(bytes.to_vec())
        };

        let Some(head_end) = bytes
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|p| p + 4)
        else {
            self.passthrough_forever = true;
            return (IncomingResponseKind::BodyOrPassthrough, out_buf);
        };
        let head_str = match std::str::from_utf8(&bytes[..head_end]) {
            Ok(s) => s,
            Err(_) => {
                self.passthrough_forever = true;
                return (IncomingResponseKind::BodyOrPassthrough, out_buf);
            }
        };
        let status_code: u16 = head_str
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        if status_code == 0 {
            self.passthrough_forever = true;
            return (IncomingResponseKind::BodyOrPassthrough, out_buf);
        }
        // 1xx interim responses have no body and do not consume the request FIFO slot.
        if (100..200).contains(&status_code) {
            if status_code == 101 {
                self.passthrough_forever = true;
            }
            return (IncomingResponseKind::BodyOrPassthrough, out_buf);
        }

        // Final response (including 428): track its body length so body frames
        // never spoof a status line when a 428 is forwarded without retry.
        // If `pump_down` drains and replays a 428, it resets this state via
        // `reset_after_drained_428()`.
        let no_body = is_head_request || status_code == 204 || status_code == 304;
        if !no_body {
            let mut content_length: Option<usize> = None;
            let mut is_chunked = false;
            for line in head_str.split("\r\n").skip(1) {
                if let Some((name, value)) = line.split_once(':') {
                    let name = name.trim();
                    let value = value.trim();
                    if name.eq_ignore_ascii_case("content-length") {
                        content_length = value.parse::<usize>().ok();
                    } else if name.eq_ignore_ascii_case("transfer-encoding")
                        && value.to_ascii_lowercase().contains("chunked")
                    {
                        is_chunked = true;
                    }
                }
            }
            let trailing = &bytes[head_end..];
            if is_chunked {
                self.chunked = Some(ChunkedState::SizeLine(Vec::new()));
                if !trailing.is_empty() {
                    let consumed = self.advance_chunked(trailing);
                    if consumed < trailing.len() {
                        self.passthrough_forever = true;
                    }
                }
            } else if let Some(cl) = content_length {
                if trailing.len() > cl {
                    self.passthrough_forever = true;
                } else {
                    self.remaining_body = cl - trailing.len();
                }
            } else {
                // Close-delimited response body (no Content-Length or chunked):
                // pass through until EOF.
                self.passthrough_forever = true;
            }
        } else if bytes.len() > head_end {
            self.passthrough_forever = true;
        }

        if status_code == 428 {
            (IncomingResponseKind::Challenge428Head, out_buf)
        } else {
            (IncomingResponseKind::Non428ResponseHead, out_buf)
        }
    }
}

/// Returns true when `request` begins with an HTTP/1.x request method and
/// contains a complete header block (`\r\n\r\n`), regardless of whether it
/// carries a body. Used for proactive cached presence header attachment so
/// `POST`/`PUT`/`PATCH` also benefit from a cached Level 3 touch.
pub fn is_http_request_with_complete_head(request: &[u8]) -> bool {
    let is_http_method = request.starts_with(b"GET ")
        || request.starts_with(b"HEAD ")
        || request.starts_with(b"OPTIONS ")
        || request.starts_with(b"DELETE ")
        || request.starts_with(b"POST ")
        || request.starts_with(b"PUT ")
        || request.starts_with(b"PATCH ");
    is_http_method && request.windows(4).any(|w| w == b"\r\n\r\n")
}

/// Returns true when `request` is a complete, idempotent HTTP/1.x
/// request head (`GET`, `HEAD`, `OPTIONS`, `DELETE`) or a complete POST/PUT/PATCH
/// request with a small, fully-buffered body (≤ `MAX_428_RETRY_BODY_BYTES`) that
/// can be safely replayed on an HTTP `428` challenge.
///
/// Rejects:
/// - Incomplete header block (no `\r\n\r\n`)
/// - Invalid UTF-8 in header block
/// - Any `Transfer-Encoding` header (chunked or other)
/// - Missing or non-numeric `Content-Length` when present
/// - Conflicting duplicate `Content-Length` headers
/// - `Content-Length` exceeding `MAX_428_RETRY_BODY_BYTES`
/// - Incomplete body (bytes present < `Content-Length`)
/// - Pipelined follow-up requests (bytes present > `head_end + Content-Length`)
pub fn is_replayable_http_request(request: &[u8]) -> bool {
    let is_allowed_method = request.starts_with(b"GET ")
        || request.starts_with(b"HEAD ")
        || request.starts_with(b"OPTIONS ")
        || request.starts_with(b"DELETE ")
        || request.starts_with(b"POST ")
        || request.starts_with(b"PUT ")
        || request.starts_with(b"PATCH ");
    if !is_allowed_method {
        return false;
    }
    let Some(head_end) = request
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
    else {
        return false;
    };
    let head_str = match std::str::from_utf8(&request[..head_end]) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let mut content_length: Option<usize> = None;
    let mut bad_content_length = false;
    for line in head_str.split("\r\n").skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim();
            let value = value.trim();
            if name.eq_ignore_ascii_case("transfer-encoding") {
                return false;
            }
            if name.eq_ignore_ascii_case("content-length") {
                match value.parse::<usize>() {
                    Ok(cl) => {
                        if let Some(prev) = content_length {
                            if prev != cl {
                                bad_content_length = true;
                                break;
                            }
                        } else {
                            content_length = Some(cl);
                        }
                    }
                    Err(_) => {
                        bad_content_length = true;
                        break;
                    }
                }
            }
        }
    }
    if bad_content_length {
        return false;
    }
    let cl = content_length.unwrap_or(0);
    if cl > MAX_428_RETRY_BODY_BYTES {
        return false;
    }
    let expected_len = head_end + cl;
    if request.len() != expected_len {
        return false;
    }
    true
}

/// Parsed HTTP `428 Precondition Required` presence challenge response head.
#[derive(Debug, Clone)]
pub struct Parsed428 {
    /// Offset of the first response body byte (just past `\r\n\r\n`).
    pub head_end: usize,
    /// Exact response body length from `Content-Length`, required so we can
    /// drain the 428 body cleanly without desynchronising HTTP/1.1 keep-alive.
    pub content_length: usize,
    /// Minimum hardware assurance level required by the challenge.
    pub min_assurance: KeyAssurance,
}

/// Inspect a downstream frame to see whether it begins an answerable
/// `HTTP/1.x 428` presence challenge whose body can be cleanly drained.
pub fn parse_428_response_head(
    frame: &[u8],
    target_service: &str,
    now_unix: u64,
) -> Option<Parsed428> {
    if !(frame.starts_with(b"HTTP/1.1 428 ") || frame.starts_with(b"HTTP/1.0 428 ")) {
        return None;
    }
    let head_end = frame
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)?;
    let head_str = std::str::from_utf8(&frame[..head_end]).ok()?;

    let is_http_10 = frame.starts_with(b"HTTP/1.0 428 ");
    let mut presence_header: Option<&str> = None;
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut connection_close = false;
    let mut has_keep_alive = false;

    for line in head_str.split("\r\n").skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim();
            let value = value.trim();
            if name.eq_ignore_ascii_case(PRESENCE_REQUIRED_HEADER) {
                presence_header = Some(value);
            } else if name.eq_ignore_ascii_case("content-length") {
                content_length = value.parse::<usize>().ok();
            } else if name.eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if name.eq_ignore_ascii_case("connection") {
                let lower = value.to_ascii_lowercase();
                if lower.contains("close") {
                    connection_close = true;
                }
                if lower.contains("keep-alive") {
                    has_keep_alive = true;
                }
            }
        }
    }

    if is_chunked || connection_close || (is_http_10 && !has_keep_alive) {
        return None;
    }
    let content_length = content_length?;
    if content_length > MAX_428_DRAIN_BYTES {
        return None;
    }
    let header_val = presence_header?;

    // Validate the challenge header using the canonical PresenceChallenge parser
    // (accepts both `1;service=...;min_assurance=...;expires=...` and
    // `level=3; reason=presence_required`).
    let challenge = PresenceChallenge::parse_header_with_fallback(
        header_val,
        None,
        now_unix,
        Some(target_service),
    )
    .ok()?;

    if !challenge.service.is_empty()
        && !target_service.is_empty()
        && !challenge.service.eq_ignore_ascii_case(target_service)
    {
        return None;
    }

    // Reject already-expired challenges before prompting the user.
    if challenge.expires_at <= now_unix {
        return None;
    }

    Some(Parsed428 {
        head_end,
        content_length,
        min_assurance: challenge.min_assurance,
    })
}

/// Result of attempting to forward an HTTP request with presence retry.
#[derive(Debug)]
pub enum ForwardResult {
    /// Request forwarded successfully (no 428 or 428 answered).
    Success,
    /// Request forwarded but 428 could not be answered (unanswerable or signing failed).
    Forwarded428,
    /// Client closed before request completed.
    ClientClosed,
    /// Forwarding failed.
    Error(String),
}

/// Streams returned by [`forward_http_with_presence_retry`] so the caller
/// can continue bidirectional forwarding (Greptile PR #237 P2 fix).
pub struct ForwardedStreams<R, W> {
    /// Client read half (for streaming request body to the backend).
    pub client_read: R,
    /// Client write half (for streaming response body from the backend).
    pub client_write: W,
    /// QUIC send stream to the tunnel.
    pub q_send: quinn::SendStream,
    /// QUIC recv stream from the tunnel.
    pub q_recv: quinn::RecvStream,
    /// The first response frame already read (may be the final response
    /// after a 428 retry, or the original response if no retry was needed).
    pub first_response: Vec<u8>,
}

/// Forward an HTTP request over a tunnel with automatic 428 presence retry.
///
/// This helper:
/// 1. Proactively attaches a cached `X-ZTLP-Presence-Attestation` header if available
/// 2. Sends the request and reads the first response chunk
/// 3. If the response is a 428 with an answerable challenge:
///    - Mints a fresh hardware-backed attestation (via `PresenceRetryHandler`)
///    - Retries the request with the attestation attached
/// 4. Returns the streams + first response frame so the caller can continue
///    bidirectional forwarding (Greptile PR #237 P2 fix).
///
/// # Arguments
/// * `client_read` - Client's read half (for streaming request body)
/// * `client_write` - Client's write half (for forwarding response)
/// * `q_send` - QUIC send stream to tunnel
/// * `q_recv` - QUIC recv stream from tunnel
/// * `initial_request` - Already-buffered request head (up to and including CRLFCRLF)
/// * `handler` - Presence retry handler (holds cache + key handle + callback)
/// * `target_service` - The service FQDN (e.g., "whoami.example.ztlp")
///
/// # Returns
/// `Ok(ForwardedStreams)` with the streams and first response frame, or
/// `Err(ForwardResult)` describing what went wrong.
pub async fn forward_http_with_presence_retry<R, W>(
    mut client_read: R,
    mut client_write: W,
    mut q_send: quinn::SendStream,
    mut q_recv: quinn::RecvStream,
    initial_request: &[u8],
    handler: Arc<PresenceRetryHandler>,
    target_service: String,
) -> Result<ForwardedStreams<R, W>, ForwardResult>
where
    R: AsyncReadExt + Unpin + Send + 'static,
    W: AsyncWriteExt + Unpin + Send + 'static,
{
    use crate::agent::hardware_key::PresenceRetryHandler;

    // Step 1: Proactively attach cached attestation if available.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let mut request_to_send = initial_request.to_vec();
    if let Some(att_wire) =
        handler.proactive_attestation_header(&target_service, KeyAssurance::Tpm, now)
    {
        match handler.attach_attestation_to_request(&request_to_send, &att_wire) {
            Ok(rewritten) => {
                request_to_send = rewritten;
                debug!(
                    "Proactively attached cached presence attestation for {}",
                    target_service
                );
            }
            Err(e) => {
                warn!("Failed to attach proactive attestation: {}", e);
                // Continue without proactive attestation; reactive 428 path will handle it.
            }
        }
    }

    // Step 2: Send the request to the tunnel.
    if let Err(e) =
        crate::quic_transport::noise_stream::write_ztlp_frame(&mut q_send, &request_to_send).await
    {
        return Err(ForwardResult::Error(format!(
            "failed to send request: {}",
            e
        )));
    }

    // Step 3: Read the first response frame from the tunnel.
    let first_response =
        match crate::quic_transport::noise_stream::read_ztlp_frame(&mut q_recv).await {
            Ok(payload) => payload,
            Err(e) => {
                return Err(ForwardResult::Error(format!(
                    "failed to read first response frame: {}",
                    e
                )));
            }
        };

    // Step 4: Check if the response is a 428 presence challenge.
    let inspection = handler.inspect_response(&first_response);
    match inspection {
        PresenceInspect::Passthrough => {
            // Not a 428: return streams for the caller to continue bridging.
            Ok(ForwardedStreams {
                client_read,
                client_write,
                q_send,
                q_recv,
                first_response,
            })
        }
        PresenceInspect::Unanswerable(reason) => {
            // 428 but unanswerable (malformed, unavailable): forward the 428
            // untouched and return streams.
            debug!("428 challenge unanswerable: {}", reason);
            Ok(ForwardedStreams {
                client_read,
                client_write,
                q_send,
                q_recv,
                first_response,
            })
        }
        PresenceInspect::Challenge(challenge) => {
            // 428 with answerable challenge: mint attestation and retry.
            debug!(
                "Received answerable 428 challenge for service {}",
                challenge.service
            );

            // Check if the request is replayable (complete, bounded body).
            // POST/PUT/PATCH with small complete bodies are now replayable;
            // incomplete, chunked, oversized, or pipelined requests pass through.
            if !is_replayable_http_request(&request_to_send) {
                debug!(
                    "Cannot safely replay request (incomplete, chunked, oversized, or pipelined)"
                );
                return Ok(ForwardedStreams {
                    client_read,
                    client_write,
                    q_send,
                    q_recv,
                    first_response,
                });
            }

            // Verify the challenge names the service we're actually talking to
            // (Greptile PR #237 P2 fix: a response naming another service must
            // not make us mint and cache a proof for that service).
            if !challenge.service.eq_ignore_ascii_case(&target_service)
                && !challenge.service.is_empty()
                && !target_service.is_empty()
            {
                debug!(
                    "428 challenge service '{}' does not match target '{}'; not retrying",
                    challenge.service, target_service
                );
                return Ok(ForwardedStreams {
                    client_read,
                    client_write,
                    q_send,
                    q_recv,
                    first_response,
                });
            }

            // Mint the attestation (this may prompt the user).
            let att_wire = match handler.answer_challenge(&challenge, now) {
                Ok(wire) => wire,
                Err(PresenceRetryError::Expired(ts)) => {
                    warn!("Presence challenge expired at {}", ts);
                    return Ok(ForwardedStreams {
                        client_read,
                        client_write,
                        q_send,
                        q_recv,
                        first_response,
                    });
                }
                Err(e) => {
                    warn!("Failed to mint presence attestation: {}", e);
                    return Ok(ForwardedStreams {
                        client_read,
                        client_write,
                        q_send,
                        q_recv,
                        first_response,
                    });
                }
            };

            // Attach the attestation to the request and retry.
            let retried_request =
                match handler.attach_attestation_to_request(&request_to_send, &att_wire) {
                    Ok(rewritten) => rewritten,
                    Err(e) => {
                        warn!("Failed to attach attestation to retry request: {}", e);
                        return Ok(ForwardedStreams {
                            client_read,
                            client_write,
                            q_send,
                            q_recv,
                            first_response,
                        });
                    }
                };

            // Send the retried request.
            if let Err(e) =
                crate::quic_transport::noise_stream::write_ztlp_frame(&mut q_send, &retried_request)
                    .await
            {
                return Err(ForwardResult::Error(format!(
                    "failed to send retried request: {}",
                    e
                )));
            }

            // Read the retried response.
            let retried_response =
                match crate::quic_transport::noise_stream::read_ztlp_frame(&mut q_recv).await {
                    Ok(payload) => payload,
                    Err(e) => {
                        return Err(ForwardResult::Error(format!(
                            "failed to read retried response: {}",
                            e
                        )));
                    }
                };

            debug!("Successfully answered 428 challenge, returning retried response");
            Ok(ForwardedStreams {
                client_read,
                client_write,
                q_send,
                q_recv,
                first_response: retried_response,
            })
        }
    }
}

/// Test helper: create a mock PresenceRetryHandler for unit testing.
#[cfg(test)]
pub fn create_test_presence_handler() -> Arc<PresenceRetryHandler> {
    use crate::agent::hardware_key::{MockHardwareKeyHandle, NoUiPresenceCallback, PresenceCache};

    let cache = Arc::new(PresenceCache::new());
    let handle = Arc::new(MockHardwareKeyHandle::new(42, KeyAssurance::Tpm, true));
    let callback = Arc::new(NoUiPresenceCallback);

    Arc::new(PresenceRetryHandler::new(cache, handle, callback))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::hardware_key::{
        AssuranceAttestation, KeyAssurance, MockHardwareKeyHandle, NoUiPresenceCallback,
        PresenceCache, PresenceCallback, PresenceChallenge, PresenceRetryHandler, ZtlpKeyHandle,
    };
    use std::sync::Arc;

    /// A presence callback that always accepts (test-only).
    struct AutoAcceptCallback;
    impl PresenceCallback for AutoAcceptCallback {
        fn request_presence(
            &self,
            _challenge: &PresenceChallenge,
        ) -> Result<(), crate::agent::hardware_key::HardwareKeyError> {
            Ok(())
        }
    }

    /// Test that the presence retry handler can mint and cache attestations.
    #[test]
    fn test_presence_retry_handler_mints_and_caches() {
        let cache = Arc::new(PresenceCache::new());
        let handle = Arc::new(MockHardwareKeyHandle::new(42, KeyAssurance::Tpm, true));
        let callback = Arc::new(AutoAcceptCallback);
        let handler = PresenceRetryHandler::new(cache.clone(), handle.clone(), callback);

        let now = 1_700_000_000u64;
        let challenge = PresenceChallenge {
            nonce: vec![1, 2, 3, 4],
            service: "test.example.ztlp".to_string(),
            min_assurance: KeyAssurance::Tpm,
            issued_at: now,
            expires_at: now + 300,
        };

        // First call: should mint a new attestation (cache miss).
        let att1 = handler.answer_challenge(&challenge, now).unwrap();
        assert!(!att1.is_empty(), "first call must mint attestation");

        // Second call with same challenge: should use cached attestation (cache hit).
        let att2 = handler.answer_challenge(&challenge, now + 10).unwrap();
        assert_eq!(att1, att2, "second call must reuse cached attestation");

        // Proactive path: should return the cached attestation.
        let proactive =
            handler.proactive_attestation_header("test.example.ztlp", KeyAssurance::Tpm, now + 20);
        assert!(
            proactive.is_some(),
            "proactive must return cached attestation"
        );
        assert_eq!(
            proactive.unwrap(),
            att1,
            "proactive must match cached attestation"
        );
    }

    /// Test that the presence retry handler rejects expired challenges.
    #[test]
    fn test_presence_retry_handler_rejects_expired_challenge() {
        let cache = Arc::new(PresenceCache::new());
        let handle = Arc::new(MockHardwareKeyHandle::new(42, KeyAssurance::Tpm, true));
        let callback = Arc::new(AutoAcceptCallback);
        let handler = PresenceRetryHandler::new(cache, handle, callback);

        let now = 1_700_000_000u64;
        let expired_challenge = PresenceChallenge {
            nonce: vec![1, 2, 3, 4],
            service: "test.example.ztlp".to_string(),
            min_assurance: KeyAssurance::Tpm,
            issued_at: now - 400,
            expires_at: now - 100, // Already expired
        };

        let result = handler.answer_challenge(&expired_challenge, now);
        assert!(result.is_err(), "expired challenge must be rejected");
    }

    /// Test that attach_attestation_to_request correctly rewrites the request.
    #[test]
    fn test_attach_attestation_to_request() {
        let cache = Arc::new(PresenceCache::new());
        let handle = Arc::new(MockHardwareKeyHandle::new(42, KeyAssurance::Tpm, true));
        let callback = Arc::new(AutoAcceptCallback);
        let handler = PresenceRetryHandler::new(cache, handle, callback);

        let request = b"GET /admin HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let attestation_wire = "deadbeef1234567890";

        let rewritten = handler
            .attach_attestation_to_request(request, attestation_wire)
            .unwrap();

        let rewritten_str = String::from_utf8(rewritten).unwrap();
        assert!(
            rewritten_str.contains("X-ZTLP-Presence-Attestation: deadbeef1234567890"),
            "must attach attestation header: {rewritten_str}"
        );
        assert!(
            rewritten_str.starts_with("GET /admin HTTP/1.1\r\n"),
            "must preserve request line: {rewritten_str}"
        );
    }

    #[test]
    fn test_parse_428_response_head_accepts_poc_and_canonical_formats() {
        let now = 1_700_000_000u64;
        let poc_428 = b"HTTP/1.1 428 Precondition Required\r\n\
            Content-Type: text/html\r\n\
            Content-Length: 12\r\n\
            X-ZTLP-Presence-Required: level=3; reason=presence_required\r\n\r\n\
            hello world!";
        let parsed = parse_428_response_head(poc_428, "whoami.example.ztlp", now)
            .expect("must parse simplified level=3 header");
        assert_eq!(parsed.content_length, 12);
        assert_eq!(&poc_428[parsed.head_end..], b"hello world!");

        let canon_428 = format!(
            "HTTP/1.1 428 Precondition Required\r\n\
             Content-Length: 5\r\n\
             X-ZTLP-Presence-Required: 1;service=whoami.example.ztlp;min_assurance=tpm;expires={}\r\n\r\n\
             hello",
            now + 60
        );
        let parsed2 = parse_428_response_head(canon_428.as_bytes(), "whoami.example.ztlp", now)
            .expect("must parse canonical v1 header");
        assert_eq!(parsed2.content_length, 5);

        // Rejects mismatched service
        assert!(
            parse_428_response_head(canon_428.as_bytes(), "other.example.ztlp", now).is_none(),
            "must reject 428 naming another service"
        );

        // Rejects expired canonical challenge
        let expired_428 = format!(
            "HTTP/1.1 428 Precondition Required\r\n\
             Content-Length: 0\r\n\
             X-ZTLP-Presence-Required: 1;service=whoami.example.ztlp;min_assurance=tpm;expires={}\r\n\r\n",
            now - 1
        );
        assert!(
            parse_428_response_head(expired_428.as_bytes(), "whoami.example.ztlp", now).is_none(),
            "must reject expired 428 challenge before minting"
        );

        // Rejects chunked / missing Content-Length / Connection: close
        let chunked_428 = b"HTTP/1.1 428 Precondition Required\r\n\
            Transfer-Encoding: chunked\r\n\
            X-ZTLP-Presence-Required: level=3; reason=presence_required\r\n\r\n";
        assert!(parse_428_response_head(chunked_428, "whoami.example.ztlp", now).is_none());

        let close_428 = b"HTTP/1.1 428 Precondition Required\r\n\
            Content-Length: 0\r\n\
            Connection: close\r\n\
            X-ZTLP-Presence-Required: level=3; reason=presence_required\r\n\r\n";
        assert!(parse_428_response_head(close_428, "whoami.example.ztlp", now).is_none());
    }

    #[test]
    fn test_is_replayable_http_request() {
        assert!(is_replayable_http_request(
            b"GET /level/3 HTTP/1.1\r\nHost: whoami.example.ztlp\r\n\r\n"
        ));
        assert!(is_http_request_with_complete_head(
            b"POST /level/3 HTTP/1.1\r\nHost: whoami.example.ztlp\r\nContent-Length: 4\r\n\r\nbody"
        ));
        // POST with complete small body is now replayable (HW-17)
        assert!(is_replayable_http_request(
            b"POST /level/3 HTTP/1.1\r\nHost: whoami.example.ztlp\r\nContent-Length: 4\r\n\r\nbody"
        ));
        assert!(!is_replayable_http_request(
            b"GET /level/3 HTTP/1.1\r\nHost: whoami.example.ztlp\r\nContent-Length: 10\r\n\r\n"
        ));
        assert!(!is_replayable_http_request(
            b"GET /level/3 HTTP/1.1\r\nHost: whoami.example.ztlp\r\nTransfer-Encoding: chunked\r\n\r\n"
        ));

        // PUT with complete small body is now replayable (HW-17)
        assert!(is_replayable_http_request(
            b"PUT /api/item/1 HTTP/1.1\r\nHost: app.example.ztlp\r\nContent-Length: 11\r\n\r\nname=update"
        ));

        // PATCH with complete small body is now replayable (HW-17)
        assert!(is_replayable_http_request(
            b"PATCH /api/item/1 HTTP/1.1\r\nHost: app.example.ztlp\r\nContent-Length: 11\r\n\r\nname=update"
        ));

        // Incomplete body (declared 20, only 5 present)
        assert!(!is_replayable_http_request(
            b"POST /api HTTP/1.1\r\nHost: app.example.ztlp\r\nContent-Length: 20\r\n\r\nhello"
        ));

        // Pipelined trailing request after body
        assert!(!is_replayable_http_request(
            b"POST /api HTTP/1.1\r\nHost: app.example.ztlp\r\nContent-Length: 2\r\n\r\nokGET /next HTTP/1.1\r\nHost: app.example.ztlp\r\n\r\n"
        ));

        // Chunked Transfer-Encoding
        assert!(!is_replayable_http_request(
            b"POST /api HTTP/1.1\r\nHost: app.example.ztlp\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n"
        ));

        // Conflicting duplicate Content-Length headers
        assert!(!is_replayable_http_request(
            b"POST /api HTTP/1.1\r\nHost: app.example.ztlp\r\nContent-Length: 2\r\nContent-Length: 4\r\n\r\nok"
        ));

        // Oversized body (> MAX_428_RETRY_BODY_BYTES)
        let over = MAX_428_RETRY_BODY_BYTES + 1;
        let mut big = format!(
            "POST /upload HTTP/1.1\r\nHost: app.example.ztlp\r\nContent-Length: {over}\r\n\r\n"
        )
        .into_bytes();
        big.resize(big.len() + over, b'a');
        assert!(!is_replayable_http_request(&big));

        // Proactive attachment works on POST with body intact
        let post_req =
            b"POST /level/3 HTTP/1.1\r\nHost: whoami.example.ztlp\r\nContent-Length: 4\r\n\r\nbody";
        let with_att = attach_attestation_header(post_req, "att-wire-123").unwrap();
        let s = String::from_utf8(with_att).unwrap();
        assert!(s.contains("X-ZTLP-Presence-Attestation: att-wire-123\r\n\r\nbody"));

        // Boundary tracker never mistakes an upload body chunk for a new HTTP request head
        let mut tracker = HttpRequestBoundaryTracker::new();
        let upload_body = b"POST /example HTTP/1.1\r\nHost: x\r\n\r\n";
        let upload_head = format!(
            "POST /upload HTTP/1.1\r\nHost: whoami.example.ztlp\r\nContent-Length: {}\r\n\r\n",
            upload_body.len()
        );
        assert_eq!(
            tracker.observe_chunk(upload_head.as_bytes()),
            OutgoingChunkKind::RequestHead {
                replayable: false,
                is_head: false,
            }
        );
        assert_eq!(
            tracker.observe_chunk(upload_body),
            OutgoingChunkKind::BodyOrPassthrough,
            "upload body chunk starting with POST must never be treated as a request head"
        );
        assert_eq!(
            tracker.observe_chunk(b"GET /after HTTP/1.1\r\nHost: whoami.example.ztlp\r\n\r\n"),
            OutgoingChunkKind::RequestHead {
                replayable: true,
                is_head: false,
            },
            "next request after Content-Length body completes must be detected"
        );

        // Chunked upload whose data literally contains `\r\n0\r\n\r\n` must NOT end early
        assert_eq!(
            tracker.observe_chunk(
                b"POST /stream HTTP/1.1\r\nHost: whoami.example.ztlp\r\nTransfer-Encoding: chunked\r\n\r\n"
            ),
            OutgoingChunkKind::RequestHead {
                replayable: false,
                is_head: false,
            }
        );
        // Chunk 1: 9 bytes containing `\r\n0\r\n\r\n` inside the payload
        assert_eq!(
            tracker.observe_chunk(b"9\r\nAB\r\n0\r\n\r\n\r\n"),
            OutgoingChunkKind::BodyOrPassthrough
        );
        // Chunk 2: payload looks like a fake GET request — must still be body!
        let fake_get = b"GET /fake HTTP/1.1\r\nHost: x\r\n\r\n";
        let chunk2 = format!("{:x}\r\n", fake_get.len());
        assert_eq!(
            tracker.observe_chunk(chunk2.as_bytes()),
            OutgoingChunkKind::BodyOrPassthrough
        );
        assert_eq!(
            tracker.observe_chunk(fake_get),
            OutgoingChunkKind::BodyOrPassthrough,
            "chunked payload containing fake GET must not be treated as a request head"
        );
        assert_eq!(
            tracker.observe_chunk(b"\r\n0\r\n\r\n"),
            OutgoingChunkKind::BodyOrPassthrough
        );
        assert_eq!(
            tracker
                .observe_chunk(b"GET /after-chunked HTTP/1.1\r\nHost: whoami.example.ztlp\r\n\r\n"),
            OutgoingChunkKind::RequestHead {
                replayable: true,
                is_head: false,
            },
            "request detection must resume after real chunked terminator completes"
        );

        // Split plain-HTTP POST head parses Content-Length before resuming
        let split_body = b"POST /fake HTTP/1.1\r\nHost: x\r\n\r\n";
        assert_eq!(
            tracker.observe_chunk(b"POST /split HTTP/1.1\r\nHost: whoami."),
            OutgoingChunkKind::IncompleteHead
        );
        let split_rest = format!(
            "example.ztlp\r\nContent-Length: {}\r\n\r\n",
            split_body.len()
        );
        assert_eq!(
            tracker.observe_chunk(split_rest.as_bytes()),
            OutgoingChunkKind::CompletedSplitHead { is_head: false }
        );
        assert_eq!(
            tracker.observe_chunk(split_body),
            OutgoingChunkKind::BodyOrPassthrough,
            "body of a split-head POST must not be mistaken for a request head"
        );
        assert_eq!(
            tracker
                .observe_chunk(b"GET /after-split HTTP/1.1\r\nHost: whoami.example.ztlp\r\n\r\n"),
            OutgoingChunkKind::RequestHead {
                replayable: true,
                is_head: false,
            },
            "request detection must resume after split-head POST body completes"
        );

        // Response boundary tracker ignores body starting with `HTTP/1.1 200 `
        // and assembles split status lines (`HTT` + `P/1.1 428 ...`)
        let mut resp_tracker = HttpResponseBoundaryTracker::new();
        let fake_resp_body = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        let resp_head = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            fake_resp_body.len()
        );
        assert_eq!(
            resp_tracker.observe_frame(resp_head.as_bytes(), false).0,
            IncomingResponseKind::Non428ResponseHead
        );
        assert_eq!(
            resp_tracker.observe_frame(fake_resp_body, false).0,
            IncomingResponseKind::BodyOrPassthrough,
            "response body starting with HTTP/1.1 200 must not pop the FIFO"
        );
        let (k1, b1) = resp_tracker.observe_frame(b"HTT", false);
        assert_eq!(k1, IncomingResponseKind::BodyOrPassthrough);
        assert_eq!(b1, Some(Vec::new()));
        let (k2, b2) = resp_tracker.observe_frame(
            b"P/1.1 428 Precondition Required\r\nContent-Length: 0\r\nX-ZTLP-Presence-Required: level=3\r\n\r\n",
            false,
        );
        assert_eq!(k2, IncomingResponseKind::Challenge428Head);
        assert!(b2
            .unwrap()
            .starts_with(b"HTTP/1.1 428 Precondition Required\r\n"));
    }

    #[test]
    fn test_live_presence_attestation_upgrades_gateway_to_level_3() {
        use crate::http_injector::{inject_headers, IdentityBundle};
        use p256::ecdsa::{signature::Signer, Signature, SigningKey};
        use sha2::{Digest, Sha256};

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // Simulate an enrolled hardware P-256 user-presence key (e.g. macOS
        // Secure Enclave `.userPresence`) whose 65-byte SEC1 public key is
        // stored in NS RECORD_KEY `presence_public_key`.
        let p256_sk = SigningKey::from_bytes(&[0x33u8; 32].into()).unwrap();
        let sec1_pub = p256_sk
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec();
        assert_eq!(sec1_pub.len(), 65);
        assert_eq!(sec1_pub[0], 0x04);
        let p256_digest: [u8; 32] = Sha256::digest(&sec1_pub).into();

        let nonce = vec![0xAAu8; 16];
        let payload = AssuranceAttestation::canonical_payload(
            &p256_digest,
            KeyAssurance::SecureEnclave,
            KeyAlgorithm::P256,
            now as i64,
            &nonce,
            "whoami.example.ztlp",
        );
        let sig: Signature = p256_sk.sign(&payload);
        let sig_raw: [u8; 64] = sig.to_bytes().into();

        let hw_att = AssuranceAttestation {
            device_pubkey: p256_digest,
            assurance: KeyAssurance::SecureEnclave,
            algorithm: KeyAlgorithm::P256,
            timestamp_unix: now as i64,
            nonce,
            signature: sig_raw,
            service: "whoami.example.ztlp".to_string(),
        };
        let wire = hw_att.to_wire();

        let cache = PresenceCache::new();
        cache.insert_with_policy(
            "whoami.example.ztlp",
            LIVE_PRESENCE_KEY_ID,
            hw_att,
            KeyAssurance::SecureEnclave,
            now,
        );
        let proactive = proactive_presence_header(&cache, "whoami.example.ztlp", now + 5)
            .expect("cached attestation must be returned proactively");
        assert_eq!(proactive, wire);

        let raw_req = b"GET /level/3 HTTP/1.1\r\nHost: whoami.example.ztlp\r\n\r\n";
        let with_att = attach_attestation_header(raw_req, &wire).expect("attach must succeed");

        let bundle = IdentityBundle {
            owner_email: "alice.users.example.ztlp".to_string(),
            device_name: "laptop.example.ztlp".to_string(),
            zone: String::new(),
            group: String::new(),
            assurance: "hardware".to_string(),
            pubkey_fingerprint: hex::encode(p256_digest),
            crypto_suite: Some("hybrid-pq".to_string()),
            peer_pubkey: Some(p256_digest),
            peer_p256_sec1: Some(sec1_pub),
            accept_unattested_presence: false,
            live_proof_verified: true, // Test uses hardware assurance, expects it to pass through
        };
        let injected = inject_headers(
            &with_att,
            &bundle,
            "whoami",
            "2026-12-28T01:30:00Z",
            b"test-secret",
        )
        .expect("inject_headers must succeed");
        let injected_str = String::from_utf8(injected).unwrap();
        assert!(
            injected_str.contains("X-ZTLP-Assurance: hardware-presence\r\n"),
            "gateway must upgrade hardware -> hardware-presence for valid P-256 hardware proof: {injected_str}"
        );
        assert!(
            !injected_str.contains("X-ZTLP-Presence-Attestation"),
            "gateway must strip client presence header before forwarding: {injected_str}"
        );

        // Unattested ("device-bound") hardware upgrades only with the
        // operator's opt-in AND an enrolled key; software never does.
        let assurance_of = |assurance: &str, opt_in: bool, enrolled: bool| {
            let mut b = bundle.clone();
            b.assurance = assurance.to_string();
            b.accept_unattested_presence = opt_in;
            if !enrolled {
                b.peer_p256_sec1 = None;
            }
            let out = inject_headers(&with_att, &b, "whoami", "2026-12-28T01:30:00Z", b"k");
            let out = String::from_utf8(out.unwrap()).unwrap();
            let line = out
                .lines()
                .find_map(|l| l.strip_prefix("X-ZTLP-Assurance: "));
            line.unwrap().to_string()
        };
        assert_eq!(
            assurance_of("device-bound", true, true),
            "device-bound-presence"
        );
        assert_eq!(assurance_of("tpm", false, true), "hardware-presence");
        assert_eq!(assurance_of("device-bound", false, true), "device-bound");
        assert_eq!(assurance_of("device-bound", true, false), "device-bound");
        assert_eq!(assurance_of("software", true, true), "software");

        // A Level-2 client attempting to self-sign with its software Ed25519
        // identity seed MUST be rejected when `peer_p256_sec1` is enrolled.
        let sw_identity = NodeIdentity::generate().unwrap();
        let forged_ed25519 = sign_presence_attestation_with_identity(
            &sw_identity,
            KeyAssurance::SecureEnclave,
            "whoami.example.ztlp",
            now,
        );
        let with_forged = attach_attestation_header(raw_req, &forged_ed25519.to_wire()).unwrap();
        let forged_injected = inject_headers(
            &with_forged,
            &bundle,
            "whoami",
            "2026-12-28T01:30:00Z",
            b"test-secret",
        )
        .expect("inject_headers must succeed");
        let forged_str = String::from_utf8(forged_injected).unwrap();
        assert!(
            forged_str.contains("X-ZTLP-Assurance: device-bound\r\n"),
            "software Ed25519 self-signed proof must NEVER upgrade to hardware-presence: {forged_str}"
        );
    }

    #[tokio::test]
    async fn forward_http_with_presence_retry_replays_post_body_once_on_428() {
        use super::super::hardware_key::{
            HardwareKeyError, KeyAssurance, MockHardwareKeyHandle, PresenceCache, PresenceCallback,
            PresenceChallenge, PresenceRetryHandler,
        };
        use crate::quic_transport::noise_stream::{read_ztlp_frame, write_ztlp_frame};
        use crate::quic_transport::tokio_endpoint::{QuicClientEndpoint, QuicEndpoint};
        use crate::quic_transport::QuicEndpointConfig;

        struct ApprovePresence;
        impl PresenceCallback for ApprovePresence {
            fn request_presence(&self, _c: &PresenceChallenge) -> Result<(), HardwareKeyError> {
                Ok(())
            }
        }

        let std_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = std_sock.local_addr().unwrap();
        let server =
            QuicEndpoint::bind_with_socket(QuicEndpointConfig::default(), std_sock).unwrap();

        let body = br#"{"action":"approve","id":42}"#;
        let mut initial_req = format!(
            "POST /level/3 HTTP/1.1\r\nHost: whoami.example.ztlp\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        initial_req.extend_from_slice(body);

        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let expected_body = body.to_vec();
        let server_task = tokio::spawn(async move {
            let conn = server.accept().await.unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();

            // Attempt 1: initial POST with exact body and no attestation yet.
            let req1 = read_ztlp_frame(&mut recv).await.unwrap();
            assert!(req1.starts_with(b"POST /level/3 HTTP/1.1\r\n"));
            assert!(req1.ends_with(&expected_body));
            assert!(!String::from_utf8_lossy(&req1).contains("X-ZTLP-Presence-Attestation:"));

            // Respond with HTTP 428 presence challenge.
            let resp_428 = b"HTTP/1.1 428 Precondition Required\r\n\
                Content-Length: 0\r\n\
                X-ZTLP-Presence-Required: level=3; reason=presence_required\r\n\r\n";
            write_ztlp_frame(&mut send, resp_428).await.unwrap();

            // Attempt 2: ONE retry carrying exact same POST body + attestation header.
            let req2 = read_ztlp_frame(&mut recv).await.unwrap();
            assert!(req2.starts_with(b"POST /level/3 HTTP/1.1\r\n"));
            let head_end = req2
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .map(|p| p + 4)
                .expect("retry request must have header terminator");
            assert_eq!(
                &req2[head_end..],
                expected_body.as_slice(),
                "retry request body must match expected_body exactly (no duplication or truncation)"
            );
            assert!(
                String::from_utf8_lossy(&req2[..head_end])
                    .contains("X-ZTLP-Presence-Attestation: "),
                "retry request must attach X-ZTLP-Presence-Attestation header"
            );

            let resp_200 = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
            write_ztlp_frame(&mut send, resp_200).await.unwrap();
            // Confirm no third POST frame is replayed before the client finishes.
            let extra = tokio::time::timeout(
                std::time::Duration::from_millis(50),
                read_ztlp_frame(&mut recv),
            )
            .await;
            assert!(
                extra.is_err(),
                "no additional POST frame should be sent after the single 428 retry"
            );
            let _ = done_rx.await;
            let _ = send.finish();
        });

        let client = QuicClientEndpoint::new(QuicEndpointConfig::default())
            .await
            .unwrap();
        let conn = client.connect_peer(addr, "localhost").await.unwrap();
        let (q_send, q_recv) = conn.open_bi().await.unwrap();

        let handler = Arc::new(PresenceRetryHandler::with_fallback_service(
            Arc::new(PresenceCache::new()),
            Arc::new(MockHardwareKeyHandle::new(0x42, KeyAssurance::Tpm, true)),
            Arc::new(ApprovePresence),
            "whoami.example.ztlp",
        ));
        let (client_read, client_write) = tokio::io::duplex(1024);

        let result = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            forward_http_with_presence_retry(
                client_read,
                client_write,
                q_send,
                q_recv,
                &initial_req,
                handler,
                "whoami.example.ztlp".to_string(),
            ),
        )
        .await
        .unwrap()
        .unwrap();

        assert!(
            result.first_response.starts_with(b"HTTP/1.1 200 OK\r\n"),
            "caller must receive retried 200 OK, got: {:?}",
            String::from_utf8_lossy(&result.first_response)
        );
        let _ = done_tx.send(());
        server_task.await.unwrap();
    }
}
