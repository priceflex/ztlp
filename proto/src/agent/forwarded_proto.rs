//! `X-Forwarded-Proto: https` stamping for TLS-terminated agent connections.
//!
//! The agent terminates TLS locally (the browser gets a padlock) and then
//! forwards the DECRYPTED bytes through the tunnel, so the backend sees plain
//! HTTP. A framework behind it (found live 2026-10-05 with a Rails app) then
//! believes the request is `http://`, and rejects every https form POST
//! because the browser's `Origin: https://host` does not match the app's
//! `request.base_url` (`http://host`): HTTP 422, CSRF protection.
//!
//! The fix is the standard reverse-proxy one: tell the backend the client
//! connection was https. [`ForwardedProtoStamper`] rewrites each HTTP/1.x
//! request head on a keep-alive connection, removing any client-supplied
//! `X-Forwarded-Proto` (the agent KNOWS the scheme; a client must not choose
//! it) and adding `X-Forwarded-Proto: https`.
//!
//! It is a streaming state machine because requests arrive in arbitrary
//! chunks: a head can be split anywhere, a body can contain `\r\n\r\n`, and
//! several requests can be pipelined in one read. Bodies pass through
//! verbatim (`Content-Length` framing). Chunked bodies, upgrades
//! (WebSocket) and anything that does not look like HTTP/1.x fall back to
//! passthrough for the rest of the connection, so a stamper can never break a
//! non-HTTP protocol running over the same TLS port.

/// Cap on buffered head bytes before giving up and passing through (defends
/// against a client that never finishes a head).
const MAX_HEAD: usize = 64 * 1024;

/// Cap on a single chunk-size line (SEC-178). A chunk size is a hex number;
/// anything longer is hostile or broken framing.
const MAX_CHUNK_LINE: usize = 16;

/// SEC-PR216-CR4: Cap on incomplete chunk extensions and trailer lines.
/// These are text (not hex), so the 16-byte hex limit is too strict.
/// A valid trailer like `X-Trail: 1234567890` needs more than 16 bytes.
const MAX_FRAME_LINE: usize = 1024;

/// The header the agent adds to every request on a TLS-terminated connection.
pub const FORWARDED_PROTO_HEADER: &str = "X-Forwarded-Proto: https";

enum State {
    /// Buffering a request head until `\r\n\r\n`.
    Headers,
    /// Passing through `n` more body bytes of the current request.
    Body(usize),
    /// SEC-178 (CR-169): inside a chunked body. `ChunkState` tracks where
    /// we are in the chunk framing so that, once the terminating `0` chunk
    /// (and any trailers) have passed, we resume request-head parsing and
    /// keep stamping `X-Forwarded-Proto` on later requests instead of
    /// falling into permanent passthrough.
    Chunked(ChunkState),
    /// No more parsing (upgrade, CONNECT, not HTTP, or malformed framing).
    Passthrough,
}

/// SEC-178 (CR-169): progress through a chunked transfer body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChunkState {
    /// Expecting a chunk-size line (hex digits, optional chunk-extensions
    /// after `;`, ended by CRLF).
    SizeLine,
    /// Passing through `n` bytes of chunk data (excluding the trailing CRLF
    /// the sender must append after each chunk's data).
    Data(usize),
    /// Expecting the CRLF that terminates a chunk's data.
    DataCrlf,
    /// A `0`-size chunk was seen: expecting optional trailer headers, then
    /// the final CRLF that ends the chunked body.
    Trailers,
}

/// How the body of a request is framed, from its head.
enum Framing {
    Length(usize),
    /// SEC-178 (CR-169): chunked — the stamper now TRACKS the chunk
    /// framing (see [`State::Chunked`]) so it can resume stamping after
    /// the terminating chunk instead of going to permanent passthrough.
    Chunked,
    /// Upgrade/CONNECT-style: stop parsing after this head.
    Opaque,
}

pub struct ForwardedProtoStamper {
    buf: Vec<u8>,
    state: State,
    /// SEC-PR216-CR1: buffer for incomplete chunked framing that crosses read boundaries.
    /// When feed_chunked returns true with data left in input, we save it here.
    /// At the start of the next feed(), we prepend this buffered data.
    chunked_pending: Vec<u8>,
}

impl Default for ForwardedProtoStamper {
    fn default() -> Self {
        Self::new()
    }
}

impl ForwardedProtoStamper {
    pub fn new() -> Self {
        Self {
            buf: Vec::new(),
            state: State::Headers,
            chunked_pending: Vec::new(),
        }
    }

    /// Feed a chunk of client-to-backend bytes; returns the bytes to forward.
    /// May return an empty vec while a head is still buffering (callers must
    /// not treat that as EOF).
    pub fn feed(&mut self, chunk: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(chunk.len() + 64);
        // SEC-PR216-CR1: Prepend any buffered chunked framing from previous call.
        let mut input: Vec<u8> = if !self.chunked_pending.is_empty() {
            let mut combined = std::mem::take(&mut self.chunked_pending);
            combined.extend_from_slice(chunk);
            combined
        } else {
            chunk.to_vec()
        };

        loop {
            match std::mem::replace(&mut self.state, State::Headers) {
                State::Passthrough => {
                    self.state = State::Passthrough;
                    out.extend_from_slice(&input);
                    return out;
                }
                State::Body(mut remaining) => {
                    let consumed = input.len().min(remaining);
                    remaining -= consumed;
                    out.extend_from_slice(&input[..consumed]);
                    input.drain(..consumed);
                    // Update state: if body fully consumed, go to Headers;
                    // else stay in Body with updated remaining count.
                    self.state = if remaining == 0 {
                        State::Headers
                    } else {
                        State::Body(remaining)
                    };
                    // If no input left, return; else continue loop to process
                    // any leftover bytes (which may start the next request).
                    if input.is_empty() {
                        return out;
                    }
                }
                State::Chunked(mut cs) => {
                    // SEC-178 (CR-169): track the chunked body framing.
                    // The state was moved out by the `mem::replace` above,
                    // so `feed_chunked` can mutate it (and `self.state`)
                    // freely; we restore it on the still-in-body path.
                    let body_done = self.feed_chunked(&mut cs, &mut input, &mut out);
                    if body_done {
                        // Still inside the chunked body: restore and wait
                        // for more input.
                        self.state = State::Chunked(cs);
                        // SEC-PR216-CR1: Save incomplete chunked framing for next call.
                        if !input.is_empty() {
                            self.chunked_pending.extend_from_slice(&input);
                        }
                        return out;
                    }
                    // The chunked body ended (terminating chunk + trailers
                    // consumed); `input` now holds bytes that may start the
                    // NEXT request head. Resume head parsing.
                    self.state = State::Headers;
                    if input.is_empty() {
                        return out;
                    }
                    // Loop continues: State::Headers will process `input`.
                }
                State::Headers => {
                    self.buf.extend_from_slice(&input);

                    // Not HTTP at all? Release the bytes the moment we can tell.
                    if !looks_like_http_start(&self.buf) {
                        out.append(&mut self.buf);
                        self.state = State::Passthrough;
                        return out;
                    }
                    // `looks_like_http_start` is intentionally loose: it
                    // accepts any uppercase token followed by a space, so a
                    // client-first TEXT protocol on a `terminate` port
                    // (`SEND hello\n`, `PING ...\n`) passes it. If the first
                    // LINE is complete and is provably not an HTTP/1.x
                    // request line (method not a verb, or no `HTTP/1.x`
                    // version), release the whole buffer NOW instead of
                    // holding it until the 64 KiB cap or EOF — none of which
                    // a plain line-oriented protocol produces. (PR #138
                    // review: this branch used to buffer such bytes for up
                    // to 64 KiB.)
                    if non_http_first_line(&self.buf).is_some() {
                        out.append(&mut self.buf);
                        self.state = State::Passthrough;
                        return out;
                    }
                    // The cap bounds the HEAD, not the whole buffer: a complete,
                    // small head followed by body or pipelined bytes in the same
                    // read must still be stamped (PR #119 review).
                    let Some(pos) = find_head_end(&self.buf).filter(|p| p + 4 <= MAX_HEAD) else {
                        if self.buf.len() > MAX_HEAD {
                            // No head end within the cap: hostile or not HTTP.
                            out.append(&mut self.buf);
                            self.state = State::Passthrough;
                        }
                        return out; // otherwise: head incomplete, hold
                    };
                    let split = pos + 4;
                    let head: Vec<u8> = self.buf[..split].to_vec();
                    let rest: Vec<u8> = self.buf[split..].to_vec();
                    self.buf.clear();

                    match stamp_head(&head) {
                        Some((stamped, framing)) => {
                            out.extend_from_slice(&stamped);
                            match framing {
                                Framing::Opaque => {
                                    out.extend_from_slice(&rest);
                                    self.state = State::Passthrough;
                                    return out;
                                }
                                Framing::Chunked => {
                                    // SEC-178: enter chunk tracking with the
                                    // bytes that followed the head.
                                    self.state = State::Chunked(ChunkState::SizeLine);
                                    if rest.is_empty() {
                                        return out;
                                    }
                                    input = rest;
                                }
                                Framing::Length(n) => {
                                    self.state = State::Body(n);
                                    if rest.is_empty() {
                                        return out;
                                    }
                                    input = rest;
                                }
                            }
                        }
                        None => {
                            // Not a parseable HTTP/1.x request head: forward
                            // untouched and stop parsing this connection.
                            out.extend_from_slice(&head);
                            out.extend_from_slice(&rest);
                            self.state = State::Passthrough;
                            return out;
                        }
                    }
                }
            }
        }
    }

    /// SEC-178 (CR-169): advance the chunked-body tracker over as much of
    /// `input` as the current [`ChunkState`] allows, forwarding bytes to
    /// `out` verbatim. Returns `true` when the stream ended mid-body (the
    /// caller should return), `false` when the terminating chunk + trailers
    /// were consumed and `input` now holds post-body bytes (the caller
    /// resumes head parsing with the remainder).
    ///
    /// On broken framing (malformed size line, missing CRLF) the tracker is
    /// abandoned, `input` is flushed to `out`, and `self.state` is set to
    /// `State::Passthrough` so the caller must stop tracking.
    fn feed_chunked(
        &mut self,
        cs: &mut ChunkState,
        input: &mut Vec<u8>,
        out: &mut Vec<u8>,
    ) -> bool {
        // SEC-PR216-CR5: Use offset instead of repeated drains to avoid
        // quadratic copying. Each drain shifts the unread remainder, so
        // processing many small chunks performs O(n²) work. Instead, track
        // a cursor and copy only incomplete framing into chunked_pending.
        let mut offset = 0;
        loop {
            let remaining = &input[offset..];
            match *cs {
                ChunkState::SizeLine => {
                    // Need a CRLF-terminated size line.
                    let Some(nl) = remaining.iter().position(|b| *b == b'\n') else {
                        // Incomplete size line: hold it in `input` for the
                        // next feed. Bound the line so a hostile sender
                        // cannot make us buffer forever.
                        if remaining.len() > MAX_CHUNK_LINE {
                            // Hostile/broken: abandon chunk tracking.
                            out.extend_from_slice(&input[offset..]);
                            offset = input.len();
                            self.state = State::Passthrough;
                            // Trim input to unconsumed portion (empty).
                            input.drain(..offset);
                            return false;
                        }
                        // Trim input to unconsumed portion for next feed.
                        input.drain(..offset);
                        return true;
                    };
                    let line = &remaining[..nl];
                    let size_text = line.split(|b| *b == b';').next().unwrap_or(line);
                    let size_text = size_text.strip_suffix(b"\r").unwrap_or(size_text);
                    let Ok(size) = parse_hex_usize(size_text) else {
                        // Malformed chunk size: abandon tracking, passthrough.
                        out.extend_from_slice(&input[offset..]);
                        offset = input.len();
                        self.state = State::Passthrough;
                        input.drain(..offset);
                        return false;
                    };
                    let consumed = nl + 1;
                    // The size line itself is part of the framing: emit it.
                    out.extend_from_slice(&input[offset..offset + consumed]);
                    offset += consumed;
                    if size == 0 {
                        *cs = ChunkState::Trailers;
                        continue;
                    }
                    *cs = ChunkState::Data(size);
                    // fall through to Data
                }
                ChunkState::Data(n) => {
                    let remaining = &input[offset..];
                    let take = n.min(remaining.len());
                    out.extend_from_slice(&remaining[..take]);
                    offset += take;
                    if take == n {
                        // Full chunk data consumed: next comes the trailing CRLF.
                        *cs = ChunkState::DataCrlf;
                    }
                    if offset == input.len() {
                        input.drain(..offset);
                        return true;
                    }
                    continue;
                }
                ChunkState::DataCrlf => {
                    // Expect exactly CRLF terminating the chunk data.
                    let remaining = &input[offset..];
                    if remaining.is_empty() {
                        input.drain(..offset);
                        return true;
                    }
                    if remaining[0] != b'\r' {
                        // Not CRLF: broken framing. Abandon tracking.
                        out.extend_from_slice(&input[offset..]);
                        offset = input.len();
                        self.state = State::Passthrough;
                        input.drain(..offset);
                        return false;
                    }
                    if remaining.len() == 1 {
                        input.drain(..offset);
                        return true; // wait for the second CRLF byte
                    }
                    if remaining[1] != b'\n' {
                        out.extend_from_slice(&input[offset..]);
                        offset = input.len();
                        self.state = State::Passthrough;
                        input.drain(..offset);
                        return false;
                    }
                    // Emit the CRLF (part of the framing).
                    out.extend_from_slice(&input[offset..offset + 2]);
                    offset += 2;
                    *cs = ChunkState::SizeLine;
                    continue;
                }
                ChunkState::Trailers => {
                    // After the 0-size chunk: optional trailer headers, then
                    // a final CRLF ends the chunked body.
                    let remaining = &input[offset..];
                    if remaining.is_empty() {
                        input.drain(..offset);
                        return true;
                    }
                    if remaining.len() >= 2 && remaining[0] == b'\r' && remaining[1] == b'\n' {
                        // Final CRLF: chunked body complete. Emit it.
                        out.extend_from_slice(&input[offset..offset + 2]);
                        offset += 2;
                        input.drain(..offset);
                        return false;
                    }
                    // A trailer line (or the start of one). Trailers pass
                    // through verbatim; scan for the terminating CRLF.
                    match remaining.iter().position(|b| *b == b'\n') {
                        Some(nl) => {
                            out.extend_from_slice(&input[offset..offset + nl + 1]);
                            offset += nl + 1;
                            // keep scanning for the final CRLF
                        }
                        None => {
                            // Incomplete trailer line: hold.
                            // SEC-PR216-CR4: Use MAX_FRAME_LINE (1024) instead of
                            // MAX_CHUNK_LINE (16) for trailer text, which can be longer.
                            if remaining.len() > MAX_FRAME_LINE {
                                out.extend_from_slice(&input[offset..]);
                                offset = input.len();
                                self.state = State::Passthrough;
                                input.drain(..offset);
                                return false;
                            }
                            input.drain(..offset);
                            return true;
                        }
                    }
                    continue;
                }
            }
        }
    }

    /// Flush anything still buffered (call at EOF so a truncated head is not
    /// silently dropped).
    pub fn finish(&mut self) -> Vec<u8> {
        let mut out = std::mem::take(&mut self.buf);
        // SEC-PR216-CR1: Also flush any buffered chunked framing.
        if !self.chunked_pending.is_empty() {
            out.extend_from_slice(&self.chunked_pending);
            self.chunked_pending.clear();
        }
        out
    }
}

fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// SEC-178 (CR-169): parse a chunk-size line's hex number. Rejects empty
/// input, non-hex characters, and anything that overflows `usize` (a
/// hostile sender must not be able to claim an absurd chunk size).
fn parse_hex_usize(text: &[u8]) -> Result<usize, ()> {
    if text.is_empty() || text.len() > MAX_CHUNK_LINE {
        return Err(());
    }
    let mut n: usize = 0;
    for &b in text {
        let d = match b {
            b'0'..=b'9' => (b - b'0') as usize,
            b'a'..=b'f' => (b - b'a' + 10) as usize,
            b'A'..=b'F' => (b - b'A' + 10) as usize,
            _ => return Err(()),
        };
        n = n.checked_mul(16).and_then(|v| v.checked_add(d)).ok_or(())?;
    }
    Ok(n)
}

/// Cheap "could this be the start of an HTTP/1.x request?" check on the bytes
/// buffered so far, so a non-HTTP protocol is released immediately instead of
/// being held waiting for a blank line that never comes.
fn looks_like_http_start(buf: &[u8]) -> bool {
    // method: 1..=16 uppercase ASCII letters, then a space
    for (i, b) in buf.iter().enumerate() {
        if *b == b' ' {
            return i > 0;
        }
        if !b.is_ascii_uppercase() || i >= 16 {
            return false;
        }
    }
    true // still inside the method token
}

/// `Some(end)` when the first line of `buf` is COMPLETE and is provably NOT
/// an HTTP/1.x request line — so the whole buffer can be released to
/// passthrough immediately. Returns `None` when we cannot yet tell (the first
/// line is incomplete, or it *is* a valid HTTP request line).
///
/// The HTTP-ness test is the **`HTTP/1.x` version token**, NOT a method
/// allowlist: HTTP permits the RFC 9110 fixed verbs plus registrable
/// extension methods (`UNLOCK`, `REPORT`, `ACL`, …). A first line carrying
/// an `HTTP/1.x` version token is treated as HTTP and handed to `stamp_head`
/// — the only place the method is actually judged — exactly as before this
/// change. A line lacking the token (`SEND hello\n`, `PING ...\n`) is
/// provably not an HTTP request line and is released.
///
/// This is conservative: it never releases a real (complete) HTTP request
/// head, so it only ever frees bytes that would otherwise be held for no
/// reason. (PR #138 review: a fixed method list wrongly rejected `UNLOCK`
/// and every extension method, so `stamp_head` no longer stamped them.)
fn non_http_first_line(buf: &[u8]) -> Option<usize> {
    let Some(end) = buf.iter().position(|b| *b == b'\n') else {
        return None; // first line not complete yet
    };
    let line = &buf[..end];
    let text = match std::str::from_utf8(line) {
        Ok(t) => t,
        Err(_) => return Some(end + 1), // non-UTF8 first line: not HTTP
    };
    // An HTTP/1.x request line is `METHOD SP TARGET SP HTTP/1.x`. The
    // version token is the discriminator that rules HTTP in or out; the
    // method is deliberately NOT constrained here (extension methods exist).
    let is_http = text.split(' ').any(|tok| tok.starts_with("HTTP/1."));
    if is_http {
        None
    } else {
        Some(end + 1)
    }
}

/// Rewrite one request head. Returns the stamped head and how its body is
/// framed, or `None` if it is not an HTTP/1.x request head.
fn stamp_head(head: &[u8]) -> Option<(Vec<u8>, Framing)> {
    let text = std::str::from_utf8(head).ok()?;
    let body = text.strip_suffix("\r\n\r\n")?;
    let mut lines = body.split("\r\n");

    let request_line = lines.next()?;
    let mut parts = request_line.split(' ');
    let (method, _target, version) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || !version.starts_with("HTTP/1.") || method.is_empty() {
        return None;
    }

    let mut kept: Vec<&str> = Vec::new();
    let mut dropping = false;
    let mut content_lengths: Vec<&str> = Vec::new();
    let mut opaque = method.eq_ignore_ascii_case("CONNECT");
    // SEC-178 (CR-169): a chunked request is no longer "opaque" — the
    // stamper now tracks the chunk framing and resumes stamping after the
    // terminating chunk. Only upgrade/CONNECT keep the opaque treatment.
    let mut chunked = false;

    for line in lines {
        // Obsolete line folding: a continuation belongs to the previous header.
        if line.starts_with(' ') || line.starts_with('\t') {
            if !dropping {
                kept.push(line);
            }
            continue;
        }
        dropping = false;
        let (name, value) = line.split_once(':').map(|(n, v)| (n.trim(), v.trim()))?;
        if name.eq_ignore_ascii_case("x-forwarded-proto") {
            dropping = true; // the agent decides the scheme, never the client
            continue;
        }
        if name.eq_ignore_ascii_case("content-length") {
            content_lengths.push(value);
        } else if name.eq_ignore_ascii_case("transfer-encoding")
            && value.to_ascii_lowercase().contains("chunked")
        {
            chunked = true;
        } else if name.eq_ignore_ascii_case("upgrade")
            || (name.eq_ignore_ascii_case("connection")
                && value.to_ascii_lowercase().contains("upgrade"))
        {
            opaque = true;
        }
        kept.push(line);
    }

    let framing = if opaque {
        Framing::Opaque
    } else if chunked {
        Framing::Chunked
    } else {
        match content_lengths.as_slice() {
            [] => Framing::Length(0),
            [first, rest @ ..] => match first.parse::<usize>() {
                // duplicate Content-Length values are only safe if they agree
                Ok(n) if rest.iter().all(|v| v.parse::<usize>().ok() == Some(n)) => {
                    Framing::Length(n)
                }
                _ => Framing::Opaque,
            },
        }
    };

    let mut out = String::with_capacity(head.len() + FORWARDED_PROTO_HEADER.len() + 4);
    out.push_str(request_line);
    out.push_str("\r\n");
    for l in kept {
        out.push_str(l);
        out.push_str("\r\n");
    }
    out.push_str(FORWARDED_PROTO_HEADER);
    out.push_str("\r\n\r\n");
    Some((out.into_bytes(), framing))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stamp_all(input: &[u8]) -> String {
        let mut s = ForwardedProtoStamper::new();
        let mut out = s.feed(input);
        out.extend(s.finish());
        String::from_utf8_lossy(&out).into_owned()
    }

    fn count(haystack: &str, needle: &str) -> usize {
        haystack.matches(needle).count()
    }

    const GET: &[u8] = b"GET /up HTTP/1.1\r\nHost: www.app.ztlp\r\nAccept: */*\r\n\r\n";

    #[test]
    fn stamps_a_simple_get_and_keeps_the_rest_intact() {
        let out = stamp_all(GET);
        assert!(out.starts_with("GET /up HTTP/1.1\r\n"), "{out:?}");
        assert!(out.contains("Host: www.app.ztlp\r\n"));
        assert!(out.contains("Accept: */*\r\n"));
        assert_eq!(count(&out, "X-Forwarded-Proto: https\r\n"), 1, "{out:?}");
        assert!(
            out.ends_with("\r\n\r\n"),
            "head must still end with a blank line"
        );
    }

    #[test]
    fn replaces_a_client_supplied_forwarded_proto_case_insensitively() {
        for spoof in [
            "X-Forwarded-Proto: http",
            "x-forwarded-proto:http",
            "X-FORWARDED-PROTO:   ftp",
        ] {
            let req = format!("GET / HTTP/1.1\r\nHost: a\r\n{spoof}\r\n\r\n");
            let out = stamp_all(req.as_bytes());
            assert_eq!(
                out.to_lowercase().matches("x-forwarded-proto:").count(),
                1,
                "exactly one header after replacing {spoof:?}: {out:?}"
            );
            assert!(out.contains("X-Forwarded-Proto: https\r\n"), "{out:?}");
            assert!(
                !out.contains("ftp") && !out.contains(": http\r\n"),
                "{out:?}"
            );
        }
    }

    #[test]
    fn the_422_request_shape_gets_the_header() {
        // What Chrome sent for the failing form POST.
        let req = b"POST /public/results HTTP/1.1\r\nHost: www.app.ztlp\r\nOrigin: https://www.app.ztlp\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 9\r\n\r\nsearch=ab";
        let out = stamp_all(req);
        assert!(out.contains("X-Forwarded-Proto: https\r\n"));
        assert!(
            out.ends_with("\r\n\r\nsearch=ab"),
            "body must be untouched: {out:?}"
        );
    }

    #[test]
    fn every_request_on_a_keep_alive_connection_is_stamped() {
        let mut s = ForwardedProtoStamper::new();
        let a = s.feed(GET);
        let b = s.feed(GET);
        for o in [a, b] {
            let t = String::from_utf8(o).unwrap();
            assert_eq!(count(&t, "X-Forwarded-Proto: https\r\n"), 1, "{t:?}");
        }
    }

    #[test]
    fn pipelined_requests_in_one_chunk_are_all_stamped() {
        let mut two = GET.to_vec();
        two.extend_from_slice(GET);
        let out = stamp_all(&two);
        assert_eq!(count(&out, "X-Forwarded-Proto: https\r\n"), 2, "{out:?}");
        assert_eq!(count(&out, "GET /up HTTP/1.1\r\n"), 2);
    }

    #[test]
    fn a_body_containing_a_blank_line_does_not_confuse_the_parser() {
        let body = "a\r\n\r\nGET /evil HTTP/1.1\r\nHost: x\r\n\r\n";
        let req = format!(
            "POST /p HTTP/1.1\r\nHost: a\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let mut two = req.into_bytes();
        two.extend_from_slice(GET);
        let out = stamp_all(&two);
        // POST + the real GET = 2 stamps; the "request" inside the body is data.
        assert_eq!(count(&out, "X-Forwarded-Proto: https\r\n"), 2, "{out:?}");
        assert!(out.contains(body), "body bytes must be verbatim");
    }

    #[test]
    fn output_is_identical_however_the_input_is_chunked() {
        // Body carries a fake request line inside it (10 bytes cannot be
        // mistaken for a head on its own — it lacks the CRLFCRLF terminator).
        let body = "GET /x HT\r\n"; // looks like a head prefix, but no terminator
        let mut req = format!(
            "POST /p HTTP/1.1\r\nHost: a\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        )
        .into_bytes();
        req.extend_from_slice(GET);
        let whole = stamp_all(&req);

        // one byte at a time
        let mut s = ForwardedProtoStamper::new();
        let mut out = Vec::new();
        for b in &req {
            out.extend(s.feed(&[*b]));
        }
        out.extend(s.finish());
        assert_eq!(String::from_utf8(out).unwrap(), whole);

        // every possible 2-way split
        for cut in 1..req.len() {
            let mut s = ForwardedProtoStamper::new();
            let mut out = s.feed(&req[..cut]);
            out.extend(s.feed(&req[cut..]));
            out.extend(s.finish());
            let got = String::from_utf8(out).unwrap();
            if got != whole {
                eprintln!("cut at {cut}\n got: {got:?}\nwant: {whole:?}");
            }
            assert_eq!(got, whole, "cut at {cut}");
        }
    }

    #[test]
    fn chunked_request_gets_a_stamped_head_then_passes_through() {
        let req = b"POST /u HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        let out = stamp_all(req);
        assert_eq!(count(&out, "X-Forwarded-Proto: https\r\n"), 1, "{out:?}");
        assert!(out.ends_with("\r\n\r\n5\r\nhello\r\n0\r\n\r\n"), "{out:?}");
        // SEC-178 (CR-169): after the chunked body completes, the stamper
        // RESUMES head parsing — a second request on the same connection is
        // stamped, not passed through unmarked.
        let mut s = ForwardedProtoStamper::new();
        let _ = s.feed(req);
        let later = s.feed(GET);
        let later_text = String::from_utf8_lossy(&later);
        assert_eq!(
            count(&later_text, "X-Forwarded-Proto: https\r\n"),
            1,
            "request after a chunked body must be stamped (SEC-178), got: {later_text:?}"
        );
    }

    #[test]
    fn websocket_upgrade_head_is_stamped_then_the_stream_is_opaque() {
        let req =
            b"GET /cable HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
        let mut s = ForwardedProtoStamper::new();
        let head = String::from_utf8(s.feed(req)).unwrap();
        assert_eq!(count(&head, "X-Forwarded-Proto: https\r\n"), 1, "{head:?}");
        let frames = [
            0x81u8, 0x05, b'h', b'e', b'l', b'l', b'o', 0x0d, 0x0a, 0x0d, 0x0a,
        ];
        assert_eq!(s.feed(&frames), frames, "ws frames pass through verbatim");
    }

    #[test]
    fn non_http_bytes_pass_through_immediately_and_unchanged() {
        // SSH banner: completes its first line, which is not an HTTP request line.
        let mut s = ForwardedProtoStamper::new();
        assert_eq!(
            s.feed(b"SSH-2.0-OpenSSH_9.6\r\n"),
            b"SSH-2.0-OpenSSH_9.6\r\n"
        );
        assert_eq!(s.feed(b"\x00\x01\x02 binary"), b"\x00\x01\x02 binary");
        // binary that never contains a CRLF: still must not be held forever
        let mut s = ForwardedProtoStamper::new();
        let big = vec![0xffu8; MAX_HEAD + 10];
        let out = s.feed(&big);
        assert_eq!(
            out.len(),
            big.len(),
            "oversize non-HTTP head is flushed, not stalled"
        );
    }

    // CodeRabbit (PR #138 review): `looks_like_http_start` accepts ANY
    // uppercase token followed by a space, so a client-first TEXT protocol
    // on a `terminate` port (e.g. `SEND hello\n`, `PING ...\n`) makes the
    // stamper think it is HTTP and HOLD the bytes in `self.buf` until a
    // `\r\n\r\n` blank line arrives, or 64 KiB, or EOF — none of which a
    // plain line-oriented protocol ever produces. The first line proving
    // the bytes are not an HTTP/1.x request must release them immediately.
    #[test]
    fn uppercase_non_http_first_line_is_released_not_held_until_64k() {
        // `SEND hello\n` — uppercase method token + space passes
        // `looks_like_http_start`, but `SEND` is not an HTTP verb and there
        // is no `HTTP/1.x` version. Must be released on the first line, not
        // held.
        let mut s = ForwardedProtoStamper::new();
        let out = s.feed(b"SEND hello\n");
        assert_eq!(
            out, b"SEND hello\n",
            "a non-HTTP first line must be released the moment it is proven \
             non-HTTP, not buffered until the 64 KiB cap"
        );

        // The connection is now in Passthrough: everything after the first
        // line flows through byte-for-byte, with no further buffering.
        let more = s.feed(b"more bytes on the next line\n");
        assert_eq!(more, b"more bytes on the next line\n");

        // A method that IS a valid HTTP verb but with no HTTP/1.x version
        // is still not an HTTP request line → released on its first line.
        let mut s2 = ForwardedProtoStamper::new();
        assert_eq!(s2.feed(b"GET stuff\n"), b"GET stuff\n");

        // REGRESSION (PR #138 review #10): `UNLOCK` is a standardized
        // WebDAV method and HTTP allows extension methods, so a complete
        // `UNLOCK … HTTP/1.1` request line MUST still be treated as HTTP and
        // stamped — not released to passthrough by a fixed method allowlist.
        let mut s3 = ForwardedProtoStamper::new();
        let head = String::from_utf8(s3.feed(b"UNLOCK /file HTTP/1.1\r\nHost: a\r\n\r\n")).unwrap();
        assert_eq!(
            count(&head, "X-Forwarded-Proto: https\r\n"),
            1,
            "an extension-method request (UNLOCK) must be stamped, got: {head:?}"
        );
    }

    #[test]
    fn a_partial_head_is_held_then_flushed_at_eof_not_lost() {
        let mut s = ForwardedProtoStamper::new();
        assert!(
            s.feed(b"GET /up HTTP/1.1\r\nHost: a\r\n").is_empty(),
            "head not complete: hold"
        );
        assert_eq!(
            s.finish(),
            b"GET /up HTTP/1.1\r\nHost: a\r\n",
            "EOF flushes the held bytes verbatim"
        );
    }

    #[test]
    fn conflicting_or_invalid_content_length_stops_parsing_safely() {
        // an unparsable length: we cannot know where the body ends, so we must not
        // keep stamping (it could split the stream in the wrong place).
        let req = b"POST /p HTTP/1.1\r\nHost: a\r\nContent-Length: banana\r\n\r\nXXXX";
        let mut s = ForwardedProtoStamper::new();
        let first = String::from_utf8(s.feed(req)).unwrap();
        assert_eq!(count(&first, "X-Forwarded-Proto: https\r\n"), 1);
        assert_eq!(s.feed(GET), GET, "passthrough after unknowable framing");
    }

    // CodeRabbit (PR #119): MAX_HEAD was compared with the WHOLE buffer, so a
    // held partial head plus one big read (the pump reads up to 65 000 bytes)
    // could cross 64 KiB while the head itself was complete and small. The head
    // then went out unstamped and the connection fell into passthrough, so a
    // large https form POST got the Rails 422 this fix exists to prevent. The
    // cap is for a head that never ends, not for head + body.
    #[test]
    fn a_complete_head_is_stamped_even_when_the_buffer_passes_the_head_cap() {
        // A large-but-legal head: ~1 KiB of cookies, split across two reads.
        let cookie = format!("Cookie: {}\r\n", "c".repeat(1000));
        let head_a =
            format!("POST /upload HTTP/1.1\r\nHost: a\r\nContent-Length: 65000\r\n{cookie}");
        let head_a = head_a.as_bytes();
        let head_b = b"Origin: https://a\r\n\r\n";
        let body = vec![b'x'; 65_000];
        let mut s = ForwardedProtoStamper::new();
        // 1st read: only part of the head (held)
        assert!(s.feed(head_a).is_empty());
        // 2nd read: rest of the head + a full-size body slice. head_a (~1.1 KB)
        // + this read (65 021) puts the buffer over MAX_HEAD (65 536).
        let mut second = head_b.to_vec();
        second.extend_from_slice(&body);
        assert!(
            head_a.len() + second.len() > MAX_HEAD,
            "sanity: the buffer must really cross the head cap for this test to mean anything"
        );
        let out = s.feed(&second);
        let text = String::from_utf8_lossy(&out);
        assert_eq!(
            text.matches("X-Forwarded-Proto: https\r\n").count(),
            1,
            "head must be stamped despite a large first body read"
        );
        assert_eq!(
            out.len(),
            head_a.len() + head_b.len() + FORWARDED_PROTO_HEADER.len() + 2 + 65_000,
            "head + added header + the full body, nothing lost"
        );
        // and the connection is NOT stuck in passthrough: the next request is stamped
        let next = s.feed(GET);
        assert_eq!(
            String::from_utf8_lossy(&next)
                .matches("X-Forwarded-Proto: https\r\n")
                .count(),
            1,
            "keep-alive request after a large POST must still be stamped"
        );
    }

    #[test]
    fn a_head_that_really_exceeds_the_cap_is_released_unchanged_not_held_forever() {
        let mut s = ForwardedProtoStamper::new();
        let mut junk = b"GET / HTTP/1.1\r\n".to_vec();
        junk.extend(std::iter::repeat_n(b'a', MAX_HEAD + 100)); // no blank line ever
        let out = s.feed(&junk);
        assert_eq!(
            out.len(),
            junk.len(),
            "an endless head is flushed, not stalled"
        );
        // and once released it stays out of the way
        assert_eq!(s.feed(GET), GET);
    }

    /// SEC-178 (CR-169) regression: after a chunked request completes, the
    /// stamper must RESUME stamping subsequent request heads on the same
    /// keep-alive connection instead of falling into permanent passthrough.
    #[test]
    fn chunked_body_then_keep_alive_request_is_stamped() {
        let req = b"POST /u HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        let mut s = ForwardedProtoStamper::new();
        let first = s.feed(req);
        let first_text = String::from_utf8_lossy(&first);
        assert_eq!(
            count(&first_text, "X-Forwarded-Proto: https\r\n"),
            1,
            "chunked head must be stamped: {first_text:?}"
        );
        // The next request on the same connection MUST be stamped too.
        let later = s.feed(GET);
        let later_text = String::from_utf8_lossy(&later);
        assert_eq!(
            count(&later_text, "X-Forwarded-Proto: https\r\n"),
            1,
            "request after a chunked body must be stamped, got: {later_text:?}"
        );
        assert!(later_text.starts_with("GET /up HTTP/1.1\r\n"));
    }

    /// SEC-178 (CR-169): chunked body with trailers — the final CRLF after
    /// the trailer section ends the body and stamping resumes.
    #[test]
    fn chunked_with_trailers_resumes_stamping() {
        let req = b"POST /u HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX-Trail: yes\r\n\r\n";
        let mut s = ForwardedProtoStamper::new();
        let first = s.feed(req);
        let first_text = String::from_utf8_lossy(&first);
        assert_eq!(count(&first_text, "X-Forwarded-Proto: https\r\n"), 1);
        assert!(
            first_text.contains("X-Trail: yes\r\n"),
            "trailer must pass through: {first_text:?}"
        );
        let later = s.feed(GET);
        let later_text = String::from_utf8_lossy(&later);
        assert_eq!(
            count(&later_text, "X-Forwarded-Proto: https\r\n"),
            1,
            "request after a chunked+trailer body must be stamped: {later_text:?}"
        );
    }

    /// SEC-178 (CR-169): multiple chunked requests in sequence on one
    /// connection are all stamped.
    #[test]
    fn multiple_chunked_requests_are_all_stamped() {
        let req1 = b"POST /a HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n";
        let req2 =
            b"POST /b HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n!\r\n0\r\n\r\n";
        let mut s = ForwardedProtoStamper::new();
        let o1 = s.feed(req1);
        let o2 = s.feed(req2);
        for (i, o) in [o1, o2].into_iter().enumerate() {
            let t = String::from_utf8(o).unwrap();
            assert_eq!(
                count(&t, "X-Forwarded-Proto: https\r\n"),
                1,
                "chunked request #{i} must be stamped: {t:?}"
            );
        }
    }

    /// SEC-178 (CR-169): a malformed chunk size line must not wedge the
    /// stamper — it falls back to passthrough (same as the old behaviour
    /// for unparseable framing) rather than mis-framing the stream.
    #[test]
    fn malformed_chunk_size_falls_back_to_passthrough() {
        let req = b"POST /u HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\nZZZ\r\n";
        let mut s = ForwardedProtoStamper::new();
        let out = s.feed(req);
        // The head is still stamped (it parsed fine); the bad chunk line
        // ends up in passthrough. The important property: no panic, and the
        // bytes are not lost.
        let text = String::from_utf8_lossy(&out);
        assert_eq!(count(&text, "X-Forwarded-Proto: https\r\n"), 1);
        assert!(
            text.contains("ZZZ\r\n"),
            "bad chunk line must not be dropped: {text:?}"
        );
    }

    #[test]
    fn folded_continuation_of_a_dropped_header_is_dropped_too() {
        let req = b"GET / HTTP/1.1\r\nHost: a\r\nX-Forwarded-Proto: http\r\n \tcontinued\r\nAccept: */*\r\n\r\n";
        let out = stamp_all(req);
        assert!(!out.contains("continued"), "{out:?}");
        assert!(out.contains("Accept: */*\r\n"));
    }
}
