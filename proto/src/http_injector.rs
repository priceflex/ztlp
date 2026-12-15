use hmac::{Hmac, Mac};
use httparse;
use sha2::Sha256;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

// Create alias for HMAC-SHA256
type HmacSha256 = Hmac<Sha256>;

/// Maximum number of HTTP headers accepted per request.
/// Requests exceeding this cap fail closed rather than passing through unstripped.
pub const MAX_HEADERS: usize = 256;

/// Cap on buffered header bytes before failing closed
/// (defends against a client that never sends "\r\n\r\n" or sends oversized headers).
const MAX_HEADER_BUF: usize = 64 * 1024;

/// Cap on a single chunk-size line in a chunked request body.
const MAX_CHUNK_LINE_LEN: usize = 4096;

/// Error returned by [`RequestInjector::feed`] when HTTP parsing or framing
/// validation fails. Callers MUST fail closed (close the backend stream without
/// forwarding raw unstripped bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InjectError {
    /// Request headers exceeded `MAX_HEADER_BUF` without completing.
    HeaderTooLarge,
    /// Request line or headers failed HTTP/1.x parsing (or exceeded `MAX_HEADERS`).
    ParseError(String),
    /// Conflicting or malformed `Content-Length` / `Transfer-Encoding` framing.
    AmbiguousFraming(String),
    /// Malformed chunked transfer-coding body or oversized trailers.
    InvalidChunkedBody(String),
    /// Injector already entered the terminal failed state on an earlier chunk.
    AlreadyFailed,
}

impl fmt::Display for InjectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InjectError::HeaderTooLarge => {
                write!(f, "HTTP request headers exceeded {} bytes", MAX_HEADER_BUF)
            }
            InjectError::ParseError(msg) => write!(f, "HTTP parse error: {}", msg),
            InjectError::AmbiguousFraming(msg) => write!(f, "ambiguous HTTP framing: {}", msg),
            InjectError::InvalidChunkedBody(msg) => {
                write!(f, "invalid chunked HTTP body: {}", msg)
            }
            InjectError::AlreadyFailed => {
                write!(f, "HTTP injector previously failed closed")
            }
        }
    }
}

impl std::error::Error for InjectError {}

/// Returns `true` if `prefix` begins with an HTTP/1.x `101 Switching Protocols`
/// status line (`HTTP/1.1 101 ` or `HTTP/1.0 101 `).
///
/// Used by the backend->client response pump to confirm a genuine protocol
/// upgrade before allowing [`RequestInjector`] to transition into `Passthrough`.
pub fn is_switching_protocols_response(prefix: &[u8]) -> bool {
    prefix.starts_with(b"HTTP/1.1 101 ") || prefix.starts_with(b"HTTP/1.0 101 ")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyFraming {
    ContentLength(usize),
    Chunked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ParsedFraming {
    body: BodyFraming,
    has_upgrade: bool,
}

fn parse_framing(headers: &[httparse::Header<'_>]) -> Result<ParsedFraming, InjectError> {
    let mut has_te = false;
    let mut te_tokens: Vec<String> = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut has_upgrade = false;

    for h in headers {
        if h.name.eq_ignore_ascii_case("transfer-encoding") {
            has_te = true;
            let val = std::str::from_utf8(h.value).map_err(|_| {
                InjectError::AmbiguousFraming("non-UTF-8 Transfer-Encoding header".to_string())
            })?;
            let mut found_any = false;
            for part in val.split(',') {
                let token = part.trim_matches(|c: char| c == ' ' || c == '\t');
                if token.is_empty() {
                    continue;
                }
                found_any = true;
                te_tokens.push(token.to_ascii_lowercase());
            }
            if !found_any {
                return Err(InjectError::AmbiguousFraming(
                    "empty Transfer-Encoding header".to_string(),
                ));
            }
        } else if h.name.eq_ignore_ascii_case("content-length") {
            let val = std::str::from_utf8(h.value).map_err(|_| {
                InjectError::AmbiguousFraming("non-UTF-8 Content-Length header".to_string())
            })?;
            let mut found_any = false;
            for part in val.split(',') {
                let trimmed = part.trim_matches(|c: char| c == ' ' || c == '\t');
                if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(InjectError::AmbiguousFraming(format!(
                        "invalid Content-Length value: {:?}",
                        val
                    )));
                }
                let parsed = trimmed.parse::<usize>().map_err(|_| {
                    InjectError::AmbiguousFraming(format!("Content-Length overflow: {:?}", val))
                })?;
                if let Some(prev) = content_length {
                    if prev != parsed {
                        return Err(InjectError::AmbiguousFraming(format!(
                            "conflicting Content-Length values: {} vs {}",
                            prev, parsed
                        )));
                    }
                } else {
                    content_length = Some(parsed);
                }
                found_any = true;
            }
            if !found_any {
                return Err(InjectError::AmbiguousFraming(
                    "empty Content-Length header".to_string(),
                ));
            }
        } else if h.name.eq_ignore_ascii_case("upgrade") {
            let val = std::str::from_utf8(h.value).unwrap_or("");
            if !val.trim().is_empty() {
                has_upgrade = true;
            }
        }
    }

    if has_te && content_length.is_some() {
        return Err(InjectError::AmbiguousFraming(
            "both Transfer-Encoding and Content-Length present".to_string(),
        ));
    }

    let body = if has_te {
        let chunked_count = te_tokens.iter().filter(|t| t.as_str() == "chunked").count();
        if chunked_count == 0 || te_tokens.last().map(|s| s.as_str()) != Some("chunked") {
            return Err(InjectError::AmbiguousFraming(
                "Transfer-Encoding on request must end with chunked".to_string(),
            ));
        }
        if chunked_count > 1 {
            return Err(InjectError::AmbiguousFraming(
                "duplicate chunked in Transfer-Encoding".to_string(),
            ));
        }
        BodyFraming::Chunked
    } else {
        BodyFraming::ContentLength(content_length.unwrap_or(0))
    };

    Ok(ParsedFraming { body, has_upgrade })
}

/// Resolved, NS-authoritative identity for one authenticated ZTLP tunnel.
///
/// Every field here MUST come from a lookup keyed by the tunnel's
/// cryptographically-verified peer pubkey (Noise handshake) — never from
/// anything the connecting agent self-reports. See `gateway_identity.rs`
/// for the resolution + caching logic. This struct is the thing that gets
/// signed and injected into every HTTP request on the tunnel.
#[derive(Debug, Clone, Default)]
pub struct IdentityBundle {
    /// Owning user, resolved via DEVICE record `owner` field.
    pub owner_email: String,
    /// DEVICE record name (ZTLP-NS reverse lookup by pubkey).
    pub device_name: String,
    /// ZTLP zone the device is enrolled in.
    pub zone: String,
    /// The specific `group:` policy rule that authorized this service
    /// (empty if the rule was a direct/exact match, not group-based).
    pub group: String,
    /// "hardware" | "software" | "unknown" — see agent/hardware_key.rs.
    /// NOT currently attested; treat as advisory until a real attestation
    /// path (TPM quote / secure-enclave cert) is added.
    pub assurance: String,
    /// Short hex fingerprint of the tunnel's authenticated static pubkey,
    /// for backend audit logs (not a secret, just an identifier).
    pub pubkey_fingerprint: String,
}

/// Inject a signed, audience-bound identity bundle into one HTTP request.
///
/// `audience` MUST be the target service name (e.g. the SVC/hostname the
/// tunnel resolved to). Binding the signature to the audience is what
/// prevents a signature minted for service A from verifying on service B
/// if they happen to share an HMAC secret.
pub fn inject_headers(
    raw_stream: &[u8],
    bundle: &IdentityBundle,
    audience: &str,
    timestamp: &str,
    hmac_key: &[u8],
) -> Result<Vec<u8>, String> {
    inject_headers_internal(raw_stream, bundle, audience, timestamp, hmac_key, false)
        .map(|(out, _framing)| out)
        .map_err(|e| match e {
            InjectError::ParseError(msg) => msg,
            other => other.to_string(),
        })
}

fn inject_headers_internal(
    raw_stream: &[u8],
    bundle: &IdentityBundle,
    audience: &str,
    timestamp: &str,
    hmac_key: &[u8],
    close_on_upgrade: bool,
) -> Result<(Vec<u8>, ParsedFraming), InjectError> {
    let mut headers = vec![httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut req = httparse::Request::new(&mut headers);

    let res = req
        .parse(raw_stream)
        .map_err(|e| InjectError::ParseError(format!("Failed to parse HTTP request: {}", e)))?;

    if res.is_partial() {
        return Err(InjectError::ParseError(
            "Partial HTTP request received, cannot inject headers safely".to_string(),
        ));
    }

    let headers_len = res.unwrap();

    let method = req
        .method
        .ok_or_else(|| InjectError::ParseError("Missing method".to_string()))?;
    let path = req
        .path
        .ok_or_else(|| InjectError::ParseError("Missing path".to_string()))?;

    let framing = parse_framing(req.headers)?;
    let force_close = close_on_upgrade && framing.has_upgrade;

    // We recreate the HTTP request
    // 1. Keep the same Method and Path and HTTP version (assume 1.1)
    let version = match req.version {
        Some(1) => "1.1",
        Some(0) => "1.0",
        _ => "1.1", // fallback
    };

    // 2. Filter out any existing x-ztlp-* headers, keep everything else
    let mut kept_headers = Vec::new();
    let mut canonical_headers: Vec<(String, String)> = Vec::new();

    for h in req.headers {
        let name_lower = h.name.to_lowercase();
        // Drop any faked ZTLP headers injected by malicious client
        if name_lower.starts_with("x-ztlp-") {
            continue;
        }
        // When we are not observing backend 101 responses and the client sent
        // an Upgrade header, force Connection: close and strip hop-by-hop
        // Connection/Keep-Alive/Upgrade headers so the backend will not
        // upgrade or reuse the socket.
        if force_close
            && (name_lower == "connection" || name_lower == "keep-alive" || name_lower == "upgrade")
        {
            continue;
        }

        let value_str = String::from_utf8_lossy(h.value).into_owned();
        kept_headers.push((h.name.to_string(), value_str));
    }

    if force_close {
        kept_headers.push(("Connection".to_string(), "close".to_string()));
    }

    // 3. Inject new ZTLP identity headers. Every field is NS-resolved
    // (see IdentityBundle doc comment) — none of it is agent-self-reported.
    let fields: [(&str, &str); 8] = [
        ("X-ZTLP-Authenticated", "1"),
        ("X-ZTLP-Admin-Email", &bundle.owner_email),
        ("X-ZTLP-Device-Name", &bundle.device_name),
        ("X-ZTLP-Zone", &bundle.zone),
        ("X-ZTLP-Group", &bundle.group),
        ("X-ZTLP-Assurance", &bundle.assurance),
        ("X-ZTLP-Audience", audience),
        ("X-ZTLP-Timestamp", timestamp),
    ];

    for (name, value) in fields {
        kept_headers.push((name.to_string(), value.to_string()));
        canonical_headers.push((name.to_lowercase(), value.to_string()));
    }

    // Compute HMAC over ALL signed fields, sorted for determinism.
    canonical_headers.sort_by(|a, b| a.0.cmp(&b.0));

    // Canonical format: lowercased "name:value" pairs joined by "\n" — NO
    // trailing newline. (Matches the Ruby/Elixir HeaderVerifier convention
    // for the original 3-field set; extended here to the full bundle.)
    let canonical_string = canonical_headers
        .iter()
        .map(|(k, v)| format!("{}:{}", k, v))
        .collect::<Vec<_>>()
        .join("\n");

    let mut mac =
        HmacSha256::new_from_slice(hmac_key).map_err(|e| InjectError::ParseError(e.to_string()))?;
    mac.update(canonical_string.as_bytes());
    let result = mac.finalize();
    let signature_hex = hex::encode(result.into_bytes());

    kept_headers.push(("X-ZTLP-Signature".to_string(), signature_hex));

    // Reconstruct the request byte stream
    let mut output = Vec::new();
    let req_line = format!("{} {} HTTP/{}\r\n", method, path, version);
    output.extend_from_slice(req_line.as_bytes());

    for (k, v) in kept_headers {
        let header_line = format!("{}: {}\r\n", k, v);
        output.extend_from_slice(header_line.as_bytes());
    }

    output.extend_from_slice(b"\r\n");

    // Append any body right after headers
    output.extend_from_slice(&raw_stream[headers_len..]);

    Ok((output, framing))
}

/// Streaming per-request HTTP header injector.
///
/// Tracks HTTP/1.x request boundaries across an arbitrary sequence of byte
/// chunks (the client→backend pump) so that EVERY request on a keep-alive
/// connection gets fresh signed X-ZTLP-* identity headers — not just the
/// first frame of the stream. The tunnel is authenticated ONCE (Noise
/// handshake); this injector stamps that verified identity onto each
/// request without any per-request crypto beyond one HMAC.
///
/// Security invariants:
/// - **Fail-closed**: parse errors, >`MAX_HEADERS` headers, >`MAX_HEADER_BUF`
///   headers, ambiguous/conflicting framing (`Content-Length` / `Transfer-Encoding`),
///   and malformed chunked bodies return `Err(InjectError)` and NEVER forward
///   raw unstripped bytes.
/// - **Chunked keep-alive**: `Transfer-Encoding: chunked` bodies are parsed
///   through `ChunkSize` -> `ChunkData` -> `ChunkDataCrlf` -> `ChunkTrailers`
///   and return to `Headers`, so every subsequent request is stripped and
///   freshly signed (and `X-ZTLP-*` chunk trailers are stripped).
/// - **Upgrade safety**: `Upgrade` only transitions to `Passthrough` if the
///   caller supplied an `upgraded_101` flag AND the backend confirmed
///   `HTTP/1.x 101 Switching Protocols`. Without `101`, subsequent bytes
///   return to `Headers` (and when no response observer is attached,
///   `Connection: close` is injected).
pub struct RequestInjector {
    bundle: IdentityBundle,
    audience: String,
    hmac_key: Vec<u8>,
    buf: Vec<u8>,
    state: InjectorState,
    upgraded_101: Option<Arc<AtomicBool>>,
}

enum InjectorState {
    Headers,
    Body {
        remaining: usize,
        then_upgrade: bool,
    },
    ChunkSize,
    ChunkData(usize),
    ChunkDataCrlf,
    ChunkTrailers {
        seen_bytes: usize,
    },
    AwaitingUpgrade,
    Passthrough,
    Failed,
}

impl RequestInjector {
    /// `audience` is the resolved target service/hostname for this tunnel —
    /// baked in at construction (once per tunnel) so every request signs
    /// against the same audience the tunnel was actually authorized for.
    pub fn new(bundle: IdentityBundle, audience: &str, hmac_key: &[u8]) -> Self {
        RequestInjector {
            bundle,
            audience: audience.to_string(),
            hmac_key: hmac_key.to_vec(),
            buf: Vec::new(),
            state: InjectorState::Headers,
            upgraded_101: None,
        }
    }

    /// Construct a `RequestInjector` paired with a shared flag that the
    /// backend->client pump sets to `true` only after observing an HTTP/1.x
    /// `101 Switching Protocols` response status line.
    pub fn with_upgrade_flag(
        bundle: IdentityBundle,
        audience: &str,
        hmac_key: &[u8],
        upgraded_101: Arc<AtomicBool>,
    ) -> Self {
        RequestInjector {
            bundle,
            audience: audience.to_string(),
            hmac_key: hmac_key.to_vec(),
            buf: Vec::new(),
            state: InjectorState::Headers,
            upgraded_101: Some(upgraded_101),
        }
    }

    fn fail(&mut self, err: InjectError) -> Result<Vec<u8>, InjectError> {
        self.buf.clear();
        self.state = InjectorState::Failed;
        Err(err)
    }

    /// Feed a chunk of client→backend bytes; returns the bytes to forward.
    /// May return `Ok(vec![])` while headers or chunk metadata are buffering —
    /// callers must not treat an empty vec as EOF.
    /// Returns `Err(InjectError)` on any parse/framing violation; callers MUST
    /// close the connection without forwarding raw bytes.
    pub fn feed(&mut self, chunk: &[u8], timestamp: &str) -> Result<Vec<u8>, InjectError> {
        let mut out = Vec::with_capacity(chunk.len() + 256);
        let mut input = chunk;

        loop {
            match self.state {
                InjectorState::Failed => {
                    return Err(InjectError::AlreadyFailed);
                }
                InjectorState::Passthrough => {
                    out.extend_from_slice(input);
                    return Ok(out);
                }
                InjectorState::AwaitingUpgrade => {
                    if input.is_empty() {
                        return Ok(out);
                    }
                    let confirmed = self
                        .upgraded_101
                        .as_ref()
                        .is_some_and(|flag| flag.load(Ordering::Acquire));
                    if confirmed {
                        self.state = InjectorState::Passthrough;
                    } else {
                        self.state = InjectorState::Headers;
                    }
                }
                InjectorState::Body {
                    ref mut remaining,
                    then_upgrade,
                } => {
                    if input.len() <= *remaining {
                        *remaining -= input.len();
                        out.extend_from_slice(input);
                        if *remaining == 0 {
                            self.state = if then_upgrade {
                                InjectorState::AwaitingUpgrade
                            } else {
                                InjectorState::Headers
                            };
                        }
                        return Ok(out);
                    }
                    let (body, rest) = input.split_at(*remaining);
                    out.extend_from_slice(body);
                    self.state = if then_upgrade {
                        InjectorState::AwaitingUpgrade
                    } else {
                        InjectorState::Headers
                    };
                    input = rest;
                }
                InjectorState::ChunkSize => {
                    self.buf.extend_from_slice(input);
                    let Some(pos) = find_subsequence(&self.buf, b"\r\n") else {
                        if self.buf.len() > MAX_CHUNK_LINE_LEN {
                            return self.fail(InjectError::InvalidChunkedBody(
                                "chunk-size line too long".to_string(),
                            ));
                        }
                        return Ok(out);
                    };

                    if pos > MAX_CHUNK_LINE_LEN {
                        return self.fail(InjectError::InvalidChunkedBody(
                            "chunk-size line too long".to_string(),
                        ));
                    }

                    let line_bytes = &self.buf[..pos];
                    let line_str = match std::str::from_utf8(line_bytes) {
                        Ok(s) => s,
                        Err(_) => {
                            return self.fail(InjectError::InvalidChunkedBody(
                                "non-UTF-8 chunk-size line".to_string(),
                            ));
                        }
                    };
                    // Strip optional chunk extensions (`;ext=val`) and OWS.
                    let size_part = line_str
                        .split(';')
                        .next()
                        .unwrap_or("")
                        .trim_matches(|c: char| c == ' ' || c == '\t');
                    if size_part.is_empty() || !size_part.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return self.fail(InjectError::InvalidChunkedBody(format!(
                            "invalid chunk size: {:?}",
                            line_str
                        )));
                    }
                    let chunk_size = match usize::from_str_radix(size_part, 16) {
                        Ok(n) => n,
                        Err(_) => {
                            return self.fail(InjectError::InvalidChunkedBody(format!(
                                "chunk size overflow: {:?}",
                                size_part
                            )));
                        }
                    };

                    // Emit chunk-size line + CRLF verbatim.
                    out.extend_from_slice(&self.buf[..pos + 2]);
                    let rest = self.buf[pos + 2..].to_vec();
                    self.buf.clear();

                    if chunk_size == 0 {
                        self.state = InjectorState::ChunkTrailers { seen_bytes: 0 };
                    } else {
                        self.state = InjectorState::ChunkData(chunk_size);
                    }

                    if !rest.is_empty() {
                        let mut sub = self.feed(&rest, timestamp)?;
                        out.append(&mut sub);
                    }
                    return Ok(out);
                }
                InjectorState::ChunkData(ref mut remaining) => {
                    if input.len() < *remaining {
                        *remaining -= input.len();
                        out.extend_from_slice(input);
                        return Ok(out);
                    }
                    let (data, rest) = input.split_at(*remaining);
                    out.extend_from_slice(data);
                    self.state = InjectorState::ChunkDataCrlf;
                    input = rest;
                }
                InjectorState::ChunkDataCrlf => {
                    self.buf.extend_from_slice(input);
                    if self.buf.len() < 2 {
                        return Ok(out);
                    }
                    if &self.buf[..2] != b"\r\n" {
                        return self.fail(InjectError::InvalidChunkedBody(
                            "missing CRLF after chunk data".to_string(),
                        ));
                    }
                    out.extend_from_slice(b"\r\n");
                    let rest = self.buf[2..].to_vec();
                    self.buf.clear();
                    self.state = InjectorState::ChunkSize;
                    if !rest.is_empty() {
                        let mut sub = self.feed(&rest, timestamp)?;
                        out.append(&mut sub);
                    }
                    return Ok(out);
                }
                InjectorState::ChunkTrailers { mut seen_bytes } => {
                    self.buf.extend_from_slice(input);
                    loop {
                        let Some(pos) = find_subsequence(&self.buf, b"\r\n") else {
                            if seen_bytes + self.buf.len() > MAX_HEADER_BUF {
                                return self.fail(InjectError::InvalidChunkedBody(
                                    "chunk trailers exceeded limit".to_string(),
                                ));
                            }
                            self.state = InjectorState::ChunkTrailers { seen_bytes };
                            return Ok(out);
                        };

                        seen_bytes += pos + 2;
                        if seen_bytes > MAX_HEADER_BUF {
                            return self.fail(InjectError::InvalidChunkedBody(
                                "chunk trailers exceeded limit".to_string(),
                            ));
                        }

                        if pos == 0 {
                            // Terminating empty line of chunked body.
                            out.extend_from_slice(b"\r\n");
                            let rest = self.buf[2..].to_vec();
                            self.buf.clear();
                            self.state = InjectorState::Headers;
                            if !rest.is_empty() {
                                let mut sub = self.feed(&rest, timestamp)?;
                                out.append(&mut sub);
                            }
                            return Ok(out);
                        }

                        // Trailer header line: strip any forged X-ZTLP-* trailer.
                        let line = &self.buf[..pos];
                        let is_forged_ztlp =
                            line.len() >= 7 && line[..7].eq_ignore_ascii_case(b"x-ztlp-");
                        if !is_forged_ztlp {
                            out.extend_from_slice(&self.buf[..pos + 2]);
                        }
                        self.buf.drain(..pos + 2);
                    }
                }
                InjectorState::Headers => {
                    self.buf.extend_from_slice(input);

                    // Find end of headers in the buffer.
                    let hdr_end = find_subsequence(&self.buf, b"\r\n\r\n");
                    match hdr_end {
                        None => {
                            if self.buf.len() > MAX_HEADER_BUF {
                                return self.fail(InjectError::HeaderTooLarge);
                            }
                            return Ok(out);
                        }
                        Some(pos) => {
                            let split = pos + 4;
                            if split > MAX_HEADER_BUF {
                                return self.fail(InjectError::HeaderTooLarge);
                            }
                            let request_head = self.buf[..split].to_vec();
                            let rest: Vec<u8> = self.buf[split..].to_vec();
                            self.buf.clear();

                            let close_on_upgrade = self.upgraded_101.is_none();
                            let (injected, framing) = match inject_headers_internal(
                                &request_head,
                                &self.bundle,
                                &self.audience,
                                timestamp,
                                &self.hmac_key,
                                close_on_upgrade,
                            ) {
                                Ok(res) => res,
                                Err(e) => {
                                    return self.fail(e);
                                }
                            };

                            out.extend_from_slice(&injected);

                            self.state = match framing.body {
                                BodyFraming::Chunked => InjectorState::ChunkSize,
                                BodyFraming::ContentLength(0) if framing.has_upgrade => {
                                    InjectorState::AwaitingUpgrade
                                }
                                BodyFraming::ContentLength(0) => InjectorState::Headers,
                                BodyFraming::ContentLength(n) => InjectorState::Body {
                                    remaining: n,
                                    then_upgrade: framing.has_upgrade,
                                },
                            };

                            if !rest.is_empty() {
                                let mut sub = self.feed(&rest, timestamp)?;
                                out.append(&mut sub);
                            }
                            return Ok(out);
                        }
                    }
                }
            }
        }
    }
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_bundle(email: &str) -> IdentityBundle {
        IdentityBundle {
            owner_email: email.to_string(),
            device_name: "steves-macbook.demo.ztlp".to_string(),
            zone: "demo.ztlp".to_string(),
            group: "techs@demo.ztlp".to_string(),
            assurance: "hardware".to_string(),
            pubkey_fingerprint: "deadbeef01".to_string(),
        }
    }

    #[test]
    fn test_inject_headers() {
        let raw_req = b"GET /admin HTTP/1.1\r\nHost: example.com\r\nX-ZTLP-Fake: 123\r\nbaz: qux\r\n\r\nBODYDATA";
        let bundle = test_bundle("admin@example.com");
        let audience = "web.demo.spongebob.ztlp";
        let timestamp = "2026-05-20T12:00:00Z";
        let hmac_key = b"supersecretkey";

        let modified = inject_headers(raw_req, &bundle, audience, timestamp, hmac_key).unwrap();
        let modified_str = String::from_utf8(modified.clone()).unwrap();

        // Check stripped header
        assert!(!modified_str.contains("X-ZTLP-Fake"));

        // Check basic header persistence
        assert!(modified_str.contains("Host: example.com"));
        assert!(modified_str.contains("baz: qux"));

        // Check injected headers (full bundle, not just email)
        assert!(modified_str.contains("X-ZTLP-Authenticated: 1"));
        assert!(modified_str.contains("X-ZTLP-Admin-Email: admin@example.com"));
        assert!(modified_str.contains("X-ZTLP-Device-Name: steves-macbook.demo.ztlp"));
        assert!(modified_str.contains("X-ZTLP-Zone: demo.ztlp"));
        assert!(modified_str.contains("X-ZTLP-Group: techs@demo.ztlp"));
        assert!(modified_str.contains("X-ZTLP-Assurance: hardware"));
        assert!(modified_str.contains("X-ZTLP-Audience: web.demo.spongebob.ztlp"));
        assert!(modified_str.contains("X-ZTLP-Timestamp: 2026-05-20T12:00:00Z"));
        assert!(modified_str.contains("X-ZTLP-Signature: "));

        // Verify body preservation
        assert!(modified_str.ends_with("\r\n\r\nBODYDATA"));
    }

    /// BDD: locks the canonical-string format byte-for-byte against the
    /// expanded 8-field bundle. If this test breaks, any downstream
    /// verifier (Ruby/Elixir/Python) needs its canonical-field list
    /// updated to match.
    ///
    /// Canonical rule (unchanged from the original 3-field contract, just
    /// extended to all 8 signed fields):
    ///   headers.map { |n,v| [n.downcase, v] }
    ///          .sort_by { |n,_| n }
    ///          .map { |n,v| "#{n}:#{v}" }
    ///          .join("\n")
    #[test]
    fn test_canonical_string_matches_ruby_contract() {
        // Empty body, multiple non-ztlp headers (must be excluded from MAC),
        // and a pre-existing forged x-ztlp-signature (must be excluded too).
        let raw_req = b"POST /api HTTP/1.1\r\n\
                        Host: bootstrap.example.ztlp\r\n\
                        Content-Length: 0\r\n\
                        X-ZTLP-Signature: forged-deadbeef\r\n\
                        X-Forwarded-For: 10.0.0.1\r\n\
                        \r\n";
        let bundle = test_bundle("ops@techrockstars.com");
        let audience = "bootstrap.example.ztlp";
        let timestamp = "2025-01-01T00:00:00Z";
        let hmac_key = b"shared-tenant-secret";

        // Expected canonical string: all EIGHT injected ZTLP headers,
        // lowercased, sorted, joined by '\n', NO trailing newline.
        let expected_canonical = "x-ztlp-admin-email:ops@techrockstars.com\n\
             x-ztlp-assurance:hardware\n\
             x-ztlp-audience:bootstrap.example.ztlp\n\
             x-ztlp-authenticated:1\n\
             x-ztlp-device-name:steves-macbook.demo.ztlp\n\
             x-ztlp-group:techs@demo.ztlp\n\
             x-ztlp-timestamp:2025-01-01T00:00:00Z\n\
             x-ztlp-zone:demo.ztlp";

        let mut mac = HmacSha256::new_from_slice(hmac_key).unwrap();
        mac.update(expected_canonical.as_bytes());
        let expected_sig = hex::encode(mac.finalize().into_bytes());

        let modified = inject_headers(raw_req, &bundle, audience, timestamp, hmac_key).unwrap();
        let s = String::from_utf8(modified).unwrap();

        // Forged signature must be stripped.
        assert!(!s.contains("forged-deadbeef"));
        // Non-ZTLP headers must be preserved verbatim (case + value).
        assert!(s.contains("Host: bootstrap.example.ztlp\r\n"));
        assert!(s.contains("X-Forwarded-For: 10.0.0.1\r\n"));
        // Trusted signature must match the canonicalization byte-for-byte.
        assert!(
            s.contains(&format!("X-ZTLP-Signature: {}\r\n", expected_sig)),
            "signature mismatch — canonical contract drift. Got body:\n{}",
            s
        );
    }

    /// BDD: a partial/streaming request (no \r\n\r\n boundary yet) MUST be
    /// rejected rather than signed, otherwise we'd be HMAC-signing an
    /// attacker-controlled prefix. Documents the safe-failure contract.
    ///
    /// **Stability contract for tunnel.rs**: the returned error string MUST
    /// start with "Partial HTTP request" — the tunnel.rs HTTP-injection
    /// hook pattern-matches on that prefix to distinguish "need more bytes"
    /// (keep buffering across decrypted chunks) from "non-recoverable
    /// parse error" (drop the connection). Changing this message will
    /// silently break multi-chunk HTTP injection — turbo.min.js requests
    /// and any other request that straddles a TCP frame will start
    /// failing again.
    #[test]
    fn test_partial_request_is_rejected() {
        let partial = b"GET / HTTP/1.1\r\nHost: example.com\r\n"; // no terminator
        let bundle = test_bundle("x@y.z");
        let result = inject_headers(partial, &bundle, "svc.ztlp", "2025-01-01T00:00:00Z", b"k");
        assert!(result.is_err(), "partial requests must not be signed");
        let err = result.unwrap_err();
        assert!(
            err.contains("Partial HTTP request"),
            "partial error message must start with 'Partial HTTP request' \
             (tunnel.rs pattern-matches on this prefix to keep buffering \
             across chunks) — got: {err}"
        );
    }

    /// BDD: when a complete request is reassembled from multiple chunks,
    /// the injector produces the same output as if the request had
    /// arrived in one piece. Locks the "buffer-and-retry" semantics that
    /// the tunnel.rs hook depends on for fragmented HTTP requests.
    #[test]
    fn test_inject_is_idempotent_across_reassembled_chunks() {
        let chunk_a = b"GET /assets/turbo.min.js HTTP/1.1\r\nHost: bootstrap.test.ztlp\r\nCookie: ";
        let chunk_b = b"big_cookie=";
        let chunk_c = &[b'x'; 600][..];
        let chunk_d = b"\r\n\r\n";

        let bundle = test_bundle("admin@example.com");
        let audience = "bootstrap.test.ztlp";
        let ts = "2026-05-20T12:00:00Z";
        let key = b"shared-tenant-secret";

        // Single-shot: the request arrives in one frame.
        let mut single = Vec::new();
        single.extend_from_slice(chunk_a);
        single.extend_from_slice(chunk_b);
        single.extend_from_slice(chunk_c);
        single.extend_from_slice(chunk_d);
        let single_out =
            inject_headers(&single, &bundle, audience, ts, key).expect("single-shot must inject");

        // Buffered: simulate the tunnel.rs accumulator — partial on each
        // chunk until the terminator arrives, then complete.
        let mut acc = Vec::new();
        acc.extend_from_slice(chunk_a);
        assert!(inject_headers(&acc, &bundle, audience, ts, key)
            .unwrap_err()
            .contains("Partial HTTP request"));
        acc.extend_from_slice(chunk_b);
        assert!(inject_headers(&acc, &bundle, audience, ts, key)
            .unwrap_err()
            .contains("Partial HTTP request"));
        acc.extend_from_slice(chunk_c);
        assert!(inject_headers(&acc, &bundle, audience, ts, key)
            .unwrap_err()
            .contains("Partial HTTP request"));
        acc.extend_from_slice(chunk_d);
        let buffered_out =
            inject_headers(&acc, &bundle, audience, ts, key).expect("complete must inject");

        // The two paths MUST produce byte-identical rewrites — the gateway
        // forwarding either one yields the same signed request upstream.
        assert_eq!(
            single_out, buffered_out,
            "reassembled-from-chunks output must match single-shot output"
        );
    }

    // ── RequestInjector (streaming, per-request keep-alive) ─────────────

    #[test]
    fn test_request_injector_multiple_requests_keepalive() {
        // Two GET requests arriving on the same connection (keep-alive):
        // BOTH must get injected headers.
        let key = b"supersecretkey";
        let mut inj = RequestInjector::new(test_bundle("admin@example.com"), "svc.ztlp", key);

        let req1 = b"GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let req2 = b"GET /b HTTP/1.1\r\nHost: example.com\r\n\r\n";

        let out1 = inj.feed(req1, "2026-05-20T12:00:00Z").unwrap();
        let s1 = String::from_utf8_lossy(&out1);
        assert!(s1.contains("GET /a HTTP/1.1"));
        assert!(s1.contains("X-ZTLP-Signature: "));

        let out2 = inj.feed(req2, "2026-05-20T12:00:01Z").unwrap();
        let s2 = String::from_utf8_lossy(&out2);
        assert!(s2.contains("GET /b HTTP/1.1"));
        assert!(
            s2.contains("X-ZTLP-Signature: "),
            "second keep-alive request MUST also be injected, got: {}",
            s2
        );
        assert!(s2.contains("X-ZTLP-Timestamp: 2026-05-20T12:00:01Z"));
    }

    #[test]
    fn test_request_injector_split_across_chunks() {
        // A request head split across 3 chunks must still be injected once
        // complete, with nothing emitted early.
        let key = b"supersecretkey";
        let mut inj = RequestInjector::new(test_bundle("admin@example.com"), "svc.ztlp", key);

        let out = inj.feed(b"GET / HTT", "t").unwrap();
        assert!(out.is_empty());
        let out = inj.feed(b"P/1.1\r\nHost: h\r\n", "t").unwrap();
        assert!(out.is_empty());
        let out = inj.feed(b"\r\n", "t").unwrap();
        let s = String::from_utf8_lossy(&out);
        assert!(s.contains("X-ZTLP-Authenticated: 1"));
    }

    #[test]
    fn test_request_injector_body_passthrough_then_next_request() {
        // POST with a body, then a second request in the same chunk: body
        // bytes pass through untouched and the follow-up request is injected.
        let key = b"supersecretkey";
        let mut inj = RequestInjector::new(test_bundle("admin@example.com"), "svc.ztlp", key);

        let mut input = Vec::new();
        input.extend_from_slice(
            b"POST /submit HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\n\r\nBODY",
        );
        input.extend_from_slice(b"GET /next HTTP/1.1\r\nHost: h\r\n\r\n");

        let out = inj.feed(&input, "t").unwrap();
        let s = String::from_utf8_lossy(&out);
        assert!(s.contains("POST /submit HTTP/1.1"));
        assert!(s.contains("BODY"));
        assert!(s.contains("GET /next HTTP/1.1"));
        // Both requests signed.
        assert_eq!(s.matches("X-ZTLP-Signature: ").count(), 2);
    }

    #[test]
    fn test_request_injector_non_http_fails_closed() {
        // Malformed / non-HTTP traffic MUST fail closed and NEVER forward
        // raw unstripped bytes.
        let key = b"supersecretkey";
        let mut inj = RequestInjector::new(test_bundle("admin@example.com"), "svc.ztlp", key);

        let junk = b"\x00\x01\x02NOTHTTP\r\nX-ZTLP-Admin-Email: evil@example.com\r\n\r\n\x03\x04";
        let err = inj.feed(junk, "t").unwrap_err();
        assert!(
            matches!(err, InjectError::ParseError(_)),
            "expected ParseError, got: {:?}",
            err
        );
        // Once failed, subsequent feeds must remain failed closed.
        assert_eq!(
            inj.feed(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n", "t"),
            Err(InjectError::AlreadyFailed)
        );
    }

    #[test]
    fn test_request_injector_strips_spoofed_headers_every_request() {
        // A client trying to spoof identity on the SECOND request must
        // still get its fake headers stripped.
        let key = b"supersecretkey";
        let mut inj = RequestInjector::new(test_bundle("real@example.com"), "svc.ztlp", key);

        let _ = inj
            .feed(b"GET /a HTTP/1.1\r\nHost: h\r\n\r\n", "t")
            .unwrap();
        let out = inj
            .feed(
                b"GET /b HTTP/1.1\r\nHost: h\r\nX-ZTLP-Admin-Email: fake@evil.com\r\n\r\n",
                "t",
            )
            .unwrap();
        let s = String::from_utf8_lossy(&out);
        assert!(!s.contains("fake@evil.com"));
        assert!(s.contains("X-ZTLP-Admin-Email: real@example.com"));
    }

    #[test]
    fn test_request_injector_65_plus_headers_and_over_cap_fails_closed() {
        let key = b"supersecretkey";

        // 70 headers (previously tripped the 64-header cap and failed open!)
        // now succeeds and strips the forged X-ZTLP-Admin-Email.
        let mut req_70 = String::from("GET /admin HTTP/1.1\r\nHost: example.com\r\n");
        for i in 0..68 {
            req_70.push_str(&format!("X-Pad-{}: val\r\n", i));
        }
        req_70.push_str("X-ZTLP-Admin-Email: attacker@example.com\r\n\r\n");

        let mut inj = RequestInjector::new(test_bundle("real@example.com"), "svc.ztlp", key);
        let out = inj.feed(req_70.as_bytes(), "2026-05-20T12:00:00Z").unwrap();
        let s = String::from_utf8_lossy(&out);
        assert!(!s.contains("attacker@example.com"));
        assert!(s.contains("X-ZTLP-Admin-Email: real@example.com"));

        // Over MAX_HEADERS (260 headers) MUST fail closed, never forward raw bytes.
        let mut req_too_many = String::from("GET /admin HTTP/1.1\r\nHost: example.com\r\n");
        for i in 0..MAX_HEADERS {
            req_too_many.push_str(&format!("X-Pad-{}: val\r\n", i));
        }
        req_too_many.push_str("X-ZTLP-Admin-Email: attacker@example.com\r\n\r\n");

        let mut inj2 = RequestInjector::new(test_bundle("real@example.com"), "svc.ztlp", key);
        let err = inj2
            .feed(req_too_many.as_bytes(), "2026-05-20T12:00:00Z")
            .unwrap_err();
        assert!(
            matches!(err, InjectError::ParseError(_)),
            "expected ParseError on >MAX_HEADERS, got: {:?}",
            err
        );
    }

    #[test]
    fn test_request_injector_oversized_headers_fail_closed() {
        let key = b"supersecretkey";
        let mut inj = RequestInjector::new(test_bundle("real@example.com"), "svc.ztlp", key);

        let mut oversized = Vec::from(&b"GET / HTTP/1.1\r\nHost: example.com\r\nX-ZTLP-Admin-Email: evil@example.com\r\nX-Big: "[..]);
        oversized.extend(std::iter::repeat(b'A').take(MAX_HEADER_BUF + 100));

        let err = inj.feed(&oversized, "t").unwrap_err();
        assert_eq!(err, InjectError::HeaderTooLarge);
        assert_eq!(inj.feed(b"\r\n\r\n", "t"), Err(InjectError::AlreadyFailed));
    }

    #[test]
    fn test_request_injector_chunked_keepalive_strips_second_request() {
        let key = b"supersecretkey";
        let mut inj = RequestInjector::new(test_bundle("real@example.com"), "svc.ztlp", key);

        let stream = b"POST /upload HTTP/1.1\r\n\
                       Host: example.com\r\n\
                       Transfer-Encoding: chunked\r\n\
                       \r\n\
                       5\r\nhello\r\n\
                       6;ext=1\r\n world\r\n\
                       0\r\n\
                       X-ZTLP-Admin-Email: trailer-evil@example.com\r\n\
                       X-Checksum: ok\r\n\
                       \r\n\
                       GET /admin HTTP/1.1\r\n\
                       Host: example.com\r\n\
                       X-ZTLP-Admin-Email: forged@example.com\r\n\
                       \r\n";

        // Feed in small irregular slices to exercise all chunked states.
        let mut out = Vec::new();
        for chunk in stream.chunks(7) {
            out.extend_from_slice(&inj.feed(chunk, "2026-05-20T12:00:00Z").unwrap());
        }

        let s = String::from_utf8_lossy(&out);
        assert!(s.contains("POST /upload HTTP/1.1"));
        assert!(s.contains("5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\n"));
        assert!(s.contains("X-Checksum: ok\r\n"));
        assert!(!s.contains("trailer-evil@example.com"));
        assert!(s.contains("GET /admin HTTP/1.1"));
        assert!(!s.contains("forged@example.com"));
        assert_eq!(s.matches("X-ZTLP-Admin-Email: real@example.com").count(), 2);
        assert_eq!(s.matches("X-ZTLP-Signature: ").count(), 2);
    }

    #[test]
    fn test_request_injector_transfer_encoding_variants() {
        let key = b"supersecretkey";

        for te_header in [
            "Transfer-Encoding:  chunked",
            "Transfer-Encoding:\tchunked",
            "Transfer-Encoding: gzip, chunked",
            "transfer-encoding: GZIP, CHUNKED",
        ] {
            let mut inj = RequestInjector::new(test_bundle("real@example.com"), "svc.ztlp", key);
            let req = format!(
                "POST /u HTTP/1.1\r\nHost: example.com\r\n{}\r\n\r\n4\r\ndata\r\n0\r\n\r\n\
                 GET /next HTTP/1.1\r\nHost: example.com\r\nX-ZTLP-Admin-Email: evil@example.com\r\n\r\n",
                te_header
            );
            let out = inj.feed(req.as_bytes(), "2026-05-20T12:00:00Z").unwrap();
            let s = String::from_utf8_lossy(&out);
            assert!(
                !s.contains("evil@example.com"),
                "forged header leaked for {}",
                te_header
            );
            assert_eq!(
                s.matches("X-ZTLP-Signature: ").count(),
                2,
                "both requests must be signed for {}",
                te_header
            );
        }
    }

    #[test]
    fn test_request_injector_invalid_chunked_body_fails_closed() {
        let key = b"supersecretkey";
        let mut inj = RequestInjector::new(test_bundle("real@example.com"), "svc.ztlp", key);

        let req = b"POST /u HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\nNOTHEX\r\n";
        let err = inj.feed(req, "t").unwrap_err();
        assert!(
            matches!(err, InjectError::InvalidChunkedBody(_)),
            "expected InvalidChunkedBody, got: {:?}",
            err
        );
    }

    #[test]
    fn test_request_injector_fake_upgrade_does_not_bypass_stripping() {
        let key = b"supersecretkey";

        // Case 1: Default RequestInjector::new (no 101 observer) -> injects
        // Connection: close, strips Upgrade, and still parses/strips a 2nd request.
        let mut inj = RequestInjector::new(test_bundle("real@example.com"), "svc.ztlp", key);
        let out1 = inj
            .feed(
                b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: bogus\r\n\r\n",
                "t1",
            )
            .unwrap();
        let s1 = String::from_utf8_lossy(&out1);
        assert!(s1.contains("Connection: close\r\n"));
        assert!(!s1.contains("Upgrade: bogus"));

        let out2 = inj
            .feed(
                b"GET /admin HTTP/1.1\r\nHost: example.com\r\nX-ZTLP-Admin-Email: evil@example.com\r\n\r\n",
                "t2",
            )
            .unwrap();
        let s2 = String::from_utf8_lossy(&out2);
        assert!(!s2.contains("evil@example.com"));
        assert!(s2.contains("X-ZTLP-Admin-Email: real@example.com"));

        // Case 2: With upgrade flag, backend returns 200 OK (flag stays false) ->
        // 2nd request MUST still be stripped and signed.
        let flag = Arc::new(AtomicBool::new(false));
        let mut inj2 = RequestInjector::with_upgrade_flag(
            test_bundle("real@example.com"),
            "svc.ztlp",
            key,
            Arc::clone(&flag),
        );
        let out1 = inj2
            .feed(
                b"GET / HTTP/1.1\r\nHost: example.com\r\nUpgrade: bogus\r\n\r\n",
                "t1",
            )
            .unwrap();
        assert!(String::from_utf8_lossy(&out1).contains("Upgrade: bogus"));

        let out2 = inj2
            .feed(
                b"GET /admin HTTP/1.1\r\nHost: example.com\r\nX-ZTLP-Admin-Email: evil@example.com\r\n\r\n",
                "t2",
            )
            .unwrap();
        let s2 = String::from_utf8_lossy(&out2);
        assert!(!s2.contains("evil@example.com"));
        assert!(s2.contains("X-ZTLP-Admin-Email: real@example.com"));
    }

    #[test]
    fn test_request_injector_confirmed_101_upgrade_enters_passthrough() {
        let key = b"supersecretkey";
        let flag = Arc::new(AtomicBool::new(false));
        let mut inj = RequestInjector::with_upgrade_flag(
            test_bundle("real@example.com"),
            "svc.ztlp",
            key,
            Arc::clone(&flag),
        );

        let out1 = inj
            .feed(
                b"GET /ws HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
                "t1",
            )
            .unwrap();
        assert!(String::from_utf8_lossy(&out1).contains("X-ZTLP-Signature: "));

        // Backend confirms 101 Switching Protocols.
        assert!(is_switching_protocols_response(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n"
        ));
        assert!(!is_switching_protocols_response(b"HTTP/1.1 200 OK\r\n"));
        flag.store(true, Ordering::Release);

        // Raw WebSocket binary frame passes through untouched.
        let ws_frame = b"\x81\x05hello";
        let out2 = inj.feed(ws_frame, "t2").unwrap();
        assert_eq!(&out2[..], ws_frame);
    }

    #[test]
    fn test_request_injector_upgrade_substring_in_other_header_ignored() {
        let key = b"supersecretkey";
        let mut inj = RequestInjector::new(test_bundle("real@example.com"), "svc.ztlp", key);

        let out1 = inj
            .feed(
                b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Other: upgrade: foo\r\n\r\n",
                "t1",
            )
            .unwrap();
        let s1 = String::from_utf8_lossy(&out1);
        assert!(s1.contains("X-Other: upgrade: foo\r\n"));
        assert!(!s1.contains("Connection: close"));

        let out2 = inj
            .feed(
                b"GET /next HTTP/1.1\r\nHost: example.com\r\nX-ZTLP-Admin-Email: evil@example.com\r\n\r\n",
                "t2",
            )
            .unwrap();
        let s2 = String::from_utf8_lossy(&out2);
        assert!(!s2.contains("evil@example.com"));
        assert!(s2.contains("X-ZTLP-Admin-Email: real@example.com"));
    }

    #[test]
    fn test_request_injector_ambiguous_framing_fails_closed() {
        let key = b"supersecretkey";

        let cases: &[&[u8]] = &[
            // Conflicting Content-Length headers
            b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\nContent-Length: 8\r\n\r\n",
            // Invalid Content-Length
            b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: abc\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: +4\r\n\r\n",
            // Both Transfer-Encoding and Content-Length (request smuggling)
            b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n",
            // Transfer-Encoding without chunked
            b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: gzip\r\n\r\n",
        ];

        for raw in cases {
            let mut inj = RequestInjector::new(test_bundle("real@example.com"), "svc.ztlp", key);
            let err = inj.feed(raw, "t").unwrap_err();
            assert!(
                matches!(err, InjectError::AmbiguousFraming(_)),
                "expected AmbiguousFraming for {:?}, got: {:?}",
                String::from_utf8_lossy(raw),
                err
            );
        }
    }

    #[test]
    fn test_audience_binding_prevents_cross_service_replay() {
        // Same bundle + timestamp + secret, different audience, MUST
        // produce different signatures — this is what stops a signature
        // minted for service A from verifying on service B.
        let bundle = test_bundle("admin@example.com");
        let ts = "2026-05-20T12:00:00Z";
        let key = b"shared-tenant-secret";
        let raw_req = b"GET / HTTP/1.1\r\nHost: h\r\n\r\n";

        let out_a = inject_headers(raw_req, &bundle, "service-a.ztlp", ts, key).unwrap();
        let out_b = inject_headers(raw_req, &bundle, "service-b.ztlp", ts, key).unwrap();

        let sig_a = extract_signature(&out_a);
        let sig_b = extract_signature(&out_b);
        assert_ne!(
            sig_a, sig_b,
            "signatures for different audiences must differ — cross-app replay \
             would otherwise be possible"
        );
    }

    fn extract_signature(raw: &[u8]) -> String {
        let s = String::from_utf8_lossy(raw);
        s.lines()
            .find_map(|l| l.strip_prefix("X-ZTLP-Signature: "))
            .unwrap_or("")
            .trim()
            .to_string()
    }
}
