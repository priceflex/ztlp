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

/// Perform a real hardware user-presence verification and mint a device-bound
/// [`AssuranceAttestation`] for `target_service`.
///
/// - On macOS: exercises a Secure Enclave `.userPresence` key (`Touch ID` /
///   Apple Watch / system password). Fails closed on any error or cancellation
///   (never falls back to software).
/// - On other platforms: fails closed until a platform hardware-presence
///   signer is wired.
pub fn mint_live_presence_attestation(
    identity: &NodeIdentity,
    target_service: &str,
    now_unix: u64,
) -> Result<AssuranceAttestation, String> {
    #[cfg(target_os = "macos")]
    {
        use super::hardware_key::SecureEnclaveHandle;
        use rand::RngCore;
        use std::sync::Mutex;

        static SE_PRESENCE_KEY: OnceLock<Mutex<Option<SecureEnclaveHandle>>> = OnceLock::new();
        let mutex = SE_PRESENCE_KEY.get_or_init(|| Mutex::new(None));
        let mut guard = mutex.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            let handle = SecureEnclaveHandle::new_with_presence("ztlp.presence.key", true)
                .map_err(|e| format!("Secure Enclave presence key unavailable: {e}"))?;
            *guard = Some(handle);
        }

        let mut challenge_bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut challenge_bytes);

        let handle = guard
            .as_ref()
            .ok_or_else(|| "Secure Enclave presence key not initialized".to_string())?;
        // Trigger real macOS Touch ID / Watch / password sheet in hardware.
        handle
            .sign(&challenge_bytes)
            .map_err(|e| format!("Secure Enclave user presence verification failed: {e}"))?;

        Ok(sign_presence_attestation_with_identity(
            identity,
            KeyAssurance::SecureEnclave,
            target_service,
            now_unix,
        ))
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = (identity, target_service, now_unix);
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
    /// A genuine HTTP/1.x request head starting at byte 0 of this chunk.
    RequestHead {
        /// True when the request is bodyless and safe/idempotent to replay on 428.
        replayable: bool,
    },
}

/// Tracks HTTP/1.1 request-body framing on a single client->tunnel stream so
/// proactive presence header injection only occurs at true request boundaries
/// and resumes cleanly after `Content-Length` or `Transfer-Encoding: chunked`
/// request bodies (or split request heads).
#[derive(Debug, Default)]
pub struct HttpRequestBoundaryTracker {
    remaining_body: usize,
    in_chunked_body: bool,
    chunked_tail: Vec<u8>,
    in_split_head: bool,
    head_tail: Vec<u8>,
    passthrough_forever: bool,
}

impl HttpRequestBoundaryTracker {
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

    fn scan_chunked_end(&mut self, bytes: &[u8]) -> bool {
        let mut combined = Vec::with_capacity(self.chunked_tail.len() + bytes.len());
        combined.extend_from_slice(&self.chunked_tail);
        combined.extend_from_slice(bytes);
        let ended = combined == b"0\r\n\r\n"
            || combined.ends_with(b"\r\n0\r\n\r\n")
            || combined.windows(7).any(|w| w == b"\r\n0\r\n\r\n");
        if ended {
            self.chunked_tail.clear();
            self.in_chunked_body = false;
            true
        } else {
            let keep = combined.len().min(6);
            self.chunked_tail = combined[combined.len() - keep..].to_vec();
            false
        }
    }

    /// Observe the next outgoing chunk and classify whether it is a genuine
    /// HTTP/1.x request head or body/passthrough bytes.
    pub fn observe_chunk(&mut self, chunk: &[u8]) -> OutgoingChunkKind {
        if self.passthrough_forever {
            return OutgoingChunkKind::BodyOrPassthrough;
        }
        if self.in_split_head {
            let mut combined = Vec::with_capacity(self.head_tail.len() + chunk.len());
            combined.extend_from_slice(&self.head_tail);
            combined.extend_from_slice(chunk);
            if combined.windows(4).any(|w| w == b"\r\n\r\n") {
                self.in_split_head = false;
                self.head_tail.clear();
            } else {
                let keep = combined.len().min(3);
                self.head_tail = combined[combined.len() - keep..].to_vec();
            }
            return OutgoingChunkKind::BodyOrPassthrough;
        }
        if self.in_chunked_body {
            self.scan_chunked_end(chunk);
            return OutgoingChunkKind::BodyOrPassthrough;
        }
        if self.remaining_body > 0 {
            if chunk.len() <= self.remaining_body {
                self.remaining_body -= chunk.len();
            } else {
                self.remaining_body = 0;
            }
            return OutgoingChunkKind::BodyOrPassthrough;
        }

        if !Self::starts_with_http_method(chunk) {
            // Genuine non-HTTP traffic (SSH/RDP/binary): pass through forever.
            self.passthrough_forever = true;
            return OutgoingChunkKind::BodyOrPassthrough;
        }

        let Some(head_end) = chunk
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|p| p + 4)
        else {
            // Split plain-HTTP request head: pass through this head, then resume
            // boundary detection on the next keep-alive request once CRLFCRLF lands.
            self.in_split_head = true;
            let keep = chunk.len().min(3);
            self.head_tail = chunk[chunk.len() - keep..].to_vec();
            return OutgoingChunkKind::BodyOrPassthrough;
        };

        let head_str = match std::str::from_utf8(&chunk[..head_end]) {
            Ok(s) => s,
            Err(_) => {
                self.passthrough_forever = true;
                return OutgoingChunkKind::BodyOrPassthrough;
            }
        };

        let mut content_length: usize = 0;
        let mut is_chunked = false;
        let mut is_upgrade = false;
        for line in head_str.split("\r\n").skip(1) {
            if let Some((name, value)) = line.split_once(':') {
                let name = name.trim();
                let value = value.trim();
                if name.eq_ignore_ascii_case("content-length") {
                    if let Ok(len) = value.parse::<usize>() {
                        content_length = len;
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

        if is_upgrade {
            self.passthrough_forever = true;
        } else if is_chunked {
            self.in_chunked_body = true;
            self.chunked_tail.clear();
            let trailing = &chunk[head_end..];
            if !trailing.is_empty() {
                self.scan_chunked_end(trailing);
            }
        } else if content_length > 0 {
            let body_in_chunk = chunk.len().saturating_sub(head_end);
            self.remaining_body = content_length.saturating_sub(body_in_chunk);
        }

        OutgoingChunkKind::RequestHead {
            replayable: is_replayable_http_request(chunk),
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

/// Returns true when `request` is a complete, bodyless, idempotent HTTP/1.x
/// request head (`GET`, `HEAD`, `OPTIONS`, `DELETE`) that can be safely
/// replayed on an HTTP `428` challenge.
pub fn is_replayable_http_request(request: &[u8]) -> bool {
    let is_safe_method = request.starts_with(b"GET ")
        || request.starts_with(b"HEAD ")
        || request.starts_with(b"OPTIONS ")
        || request.starts_with(b"DELETE ");
    if !is_safe_method {
        return false;
    }
    let Some(head_end) = request
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
    else {
        return false;
    };
    if request.len() > head_end {
        return false;
    }
    let head_str = match std::str::from_utf8(&request[..head_end]) {
        Ok(s) => s,
        Err(_) => return false,
    };
    for line in head_str.split("\r\n").skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                if value.trim().parse::<usize>().unwrap_or(1) > 0 {
                    return false;
                }
            }
            if name.trim().eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
            {
                return false;
            }
        }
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

    let mut presence_header: Option<&str> = None;
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut connection_close = false;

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
            } else if name.eq_ignore_ascii_case("connection")
                && value.to_ascii_lowercase().contains("close")
            {
                connection_close = true;
            }
        }
    }

    if is_chunked || connection_close {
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

    Some(Parsed428 {
        head_end,
        content_length,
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

            // Check if the request had a large body that we can't retry.
            let has_body = request_to_send.windows(4).any(|w| w == b"\r\n\r\n")
                && request_to_send.len()
                    > request_to_send
                        .windows(4)
                        .position(|w| w == b"\r\n\r\n")
                        .unwrap()
                        + 4;

            if has_body {
                debug!("Cannot retry request with body (not implemented in this helper)");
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
        assert!(!is_replayable_http_request(
            b"POST /level/3 HTTP/1.1\r\nHost: whoami.example.ztlp\r\nContent-Length: 4\r\n\r\nbody"
        ));
        assert!(!is_replayable_http_request(
            b"GET /level/3 HTTP/1.1\r\nHost: whoami.example.ztlp\r\nContent-Length: 10\r\n\r\n"
        ));
        assert!(!is_replayable_http_request(
            b"GET /level/3 HTTP/1.1\r\nHost: whoami.example.ztlp\r\nTransfer-Encoding: chunked\r\n\r\n"
        ));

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
            OutgoingChunkKind::RequestHead { replayable: false }
        );
        assert_eq!(
            tracker.observe_chunk(upload_body),
            OutgoingChunkKind::BodyOrPassthrough,
            "upload body chunk starting with POST must never be treated as a request head"
        );
        assert_eq!(
            tracker.observe_chunk(b"GET /after HTTP/1.1\r\nHost: whoami.example.ztlp\r\n\r\n"),
            OutgoingChunkKind::RequestHead { replayable: true },
            "next request after Content-Length body completes must be detected"
        );

        // Chunked upload resumes request detection on next keep-alive request
        assert_eq!(
            tracker.observe_chunk(
                b"POST /stream HTTP/1.1\r\nHost: whoami.example.ztlp\r\nTransfer-Encoding: chunked\r\n\r\n"
            ),
            OutgoingChunkKind::RequestHead { replayable: false }
        );
        assert_eq!(
            tracker.observe_chunk(b"4\r\ndata\r\n0\r\n\r\n"),
            OutgoingChunkKind::BodyOrPassthrough
        );
        assert_eq!(
            tracker
                .observe_chunk(b"GET /after-chunked HTTP/1.1\r\nHost: whoami.example.ztlp\r\n\r\n"),
            OutgoingChunkKind::RequestHead { replayable: true },
            "request detection must resume after chunked upload completes"
        );

        // Split plain-HTTP head resumes request detection on next keep-alive request
        assert_eq!(
            tracker.observe_chunk(b"GET /split HTTP/1.1\r\nHost: whoami."),
            OutgoingChunkKind::BodyOrPassthrough
        );
        assert_eq!(
            tracker.observe_chunk(b"example.ztlp\r\n\r\n"),
            OutgoingChunkKind::BodyOrPassthrough
        );
        assert_eq!(
            tracker
                .observe_chunk(b"GET /after-split HTTP/1.1\r\nHost: whoami.example.ztlp\r\n\r\n"),
            OutgoingChunkKind::RequestHead { replayable: true },
            "request detection must resume after split head completes"
        );
    }

    #[test]
    fn test_live_presence_attestation_upgrades_gateway_to_level_3() {
        use crate::http_injector::{inject_headers, IdentityBundle};
        let identity = NodeIdentity::generate().unwrap();
        let peer_pubkey = identity.signing_key().verifying_key().to_bytes();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let att = sign_presence_attestation_with_identity(
            &identity,
            KeyAssurance::SecureEnclave,
            "whoami.example.ztlp",
            now,
        );
        let wire = att.to_wire();

        let cache = PresenceCache::new();
        cache.insert_with_policy(
            "whoami.example.ztlp",
            LIVE_PRESENCE_KEY_ID,
            att,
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
            pubkey_fingerprint: hex::encode(peer_pubkey),
            crypto_suite: Some("hybrid-pq".to_string()),
            peer_pubkey: Some(peer_pubkey),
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
            "gateway must upgrade hardware -> hardware-presence: {injected_str}"
        );
        assert!(
            !injected_str.contains("X-ZTLP-Presence-Attestation"),
            "gateway must strip client presence header before forwarding: {injected_str}"
        );
    }
}
