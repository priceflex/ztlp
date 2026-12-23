//! HW-5 — Seamless HTTP 428 auto-retry: loopback integration tests.
//!
//! Proves the full presence-retry contract end-to-end over real TCP
//! loopback connections (no mocks at the transport layer):
//!
//! 1. First request to a level-3 (TPM) service -> gateway returns 428 ->
//!    agent invokes the presence callback ONCE -> retries with a fresh
//!    `X-ZTLP-Presence-Attestation` -> returns 200 OK.
//! 2. Second request within the 300s grace window -> the agent attaches a
//!    PROACTIVE cached attestation -> gateway accepts it -> 0 callback
//!    prompts -> 200 OK.
//! 3. Malformed 428 / retry that still returns 428 -> the loop stops after
//!    exactly ONE retry (bounded `PRESENCE_MAX_RETRIES = 1`) and surfaces
//!    the final response cleanly — no infinite loop, no runaway prompts.
//!
//! The "gateway" is a tiny in-test TCP server that speaks just enough HTTP
//! to exercise the challenge/retry contract; the "agent" is the real
//! `PresenceRetryHandler` from `ztlp_proto::agent::hardware_key`.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ztlp_proto::agent::hardware_key::{
    acquire_or_cached_presence, HardwareKeyError, KeyAssurance, PresenceCache, PresenceCallback,
    PresenceChallenge, PresenceInspect, PresenceRetryHandler, ZtlpKeyHandle,
    PRESENCE_ATTESTATION_HEADER, PRESENCE_MAX_RETRIES, PRESENCE_REQUIRED_HEADER,
};

// ── Test doubles ────────────────────────────────────────────────────────

/// A test-only hardware-backed handle: signs with an in-memory Ed25519 key
/// but DECLARES TPM assurance, so the presence policy (min Tpm) accepts it.
/// Mirrors the cfg(test) `MockHardwareKeyHandle` in the lib, which
/// integration tests cannot reach.
struct TestTpmHandle {
    signing_key: ed25519_dalek::SigningKey,
    key_id: String,
}

impl TestTpmHandle {
    fn new(seed: u8) -> Self {
        let mut seed_bytes = [0u8; 32];
        seed_bytes[0] = seed.wrapping_mul(31).wrapping_add(7);
        seed_bytes[31] = seed.wrapping_add(0x5a);
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed_bytes);
        let pk = signing_key.verifying_key().to_bytes();
        Self {
            signing_key,
            key_id: format!("test-tpm-{}", hex::encode(&pk[..4])),
        }
    }
}

impl ZtlpKeyHandle for TestTpmHandle {
    fn public_key(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }
    fn sign(&self, msg: &[u8]) -> Result<[u8; 64], HardwareKeyError> {
        use ed25519_dalek::Signer;
        Ok(self.signing_key.sign(msg).to_bytes())
    }
    fn assurance(&self) -> KeyAssurance {
        KeyAssurance::Tpm
    }
    fn key_id(&self) -> String {
        self.key_id.clone()
    }
    fn requires_user_presence(&self) -> bool {
        true
    }
}

/// Presence callback that counts prompts and (optionally) declines.
struct CountingCb {
    calls: AtomicU32,
    decline: bool,
}

impl CountingCb {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicU32::new(0),
            decline: false,
        })
    }
    fn declining() -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicU32::new(0),
            decline: true,
        })
    }
    fn count(&self) -> u32 {
        self.calls.load(Ordering::SeqCst)
    }
}

impl PresenceCallback for CountingCb {
    fn request_presence(&self, _challenge: &PresenceChallenge) -> Result<(), HardwareKeyError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.decline {
            return Err(HardwareKeyError::PresenceDeclined(
                "test declined".to_string(),
            ));
        }
        Ok(())
    }
}

// ── Minimal HTTP gateway ────────────────────────────────────────────────

/// What the gateway does with a request that carries NO attestation.
#[derive(Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
enum GateMode {
    /// Challenge once, then accept the attestation on retry.
    ChallengeOnce,
    /// Always return 428 (proves the retry budget bounds the loop).
    AlwaysChallenge,
    /// Never challenge (accept everything).
    Open,
    /// Return a 428 WITHOUT the ZTLP challenge header (malformed).
    Malformed428,
}

/// A tiny in-test HTTP gateway. Serves a FIXED number of connections on a
/// background thread so tests never leak a blocked `accept()`.
#[allow(dead_code)]
struct TestGateway {
    addr: String,
    mode: GateMode,
    seen_attestations: Arc<Mutex<Vec<String>>>,
    issued_services: Arc<Mutex<Vec<String>>>,
}

impl TestGateway {
    fn bind(mode: GateMode, connections: usize) -> Arc<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("addr").to_string();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let issued = Arc::new(Mutex::new(Vec::new()));
        let seen_t = Arc::clone(&seen);
        let issued_t = Arc::clone(&issued);

        std::thread::spawn(move || {
            for _ in 0..connections {
                let Ok((mut stream, _)) = listener.accept() else {
                    return;
                };
                stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
                stream.set_write_timeout(Some(Duration::from_secs(5))).ok();

                // Read the request head (until \r\n\r\n) — enough for the
                // contract; we do not need the body.
                let mut req = Vec::new();
                let mut buf = [0u8; 1024];
                loop {
                    let Ok(n) = stream.read(&mut buf) else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    req.extend_from_slice(&buf[..n]);
                    if req.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                    if req.len() > 65536 {
                        break;
                    }
                }
                let req = String::from_utf8_lossy(&req).into_owned();

                let attestation = extract_header(&req, PRESENCE_ATTESTATION_HEADER);
                if let Some(a) = &attestation {
                    seen_t.lock().unwrap().push(a.clone());
                }

                let challenge = match mode {
                    GateMode::ChallengeOnce => attestation.is_none(),
                    GateMode::AlwaysChallenge => true,
                    GateMode::Open => false,
                    GateMode::Malformed428 => true,
                };

                let resp = if challenge {
                    if mode == GateMode::Malformed428 {
                        // 428 with NO X-ZTLP-Presence-Required header.
                        "HTTP/1.1 428 Precondition Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                    } else {
                        let service = extract_header(&req, "host")
                            .unwrap_or_else(|| "svc.example.ztlp".into());
                        issued_t.lock().unwrap().push(service.clone());
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        let ch = PresenceChallenge {
                            nonce: vec![0xaa, 0xbb, 0xcc],
                            service: service.clone(),
                            min_assurance: KeyAssurance::Tpm,
                            issued_at: now,
                            expires_at: now + 300,
                        };
                        let header = format!(
                            "1;service={};min_assurance=tpm;expires={}",
                            ch.service, ch.expires_at
                        );
                        let body = ch.to_json().expect("challenge json");
                        format!(
                            "HTTP/1.1 428 Precondition Required\r\n{PRESENCE_REQUIRED_HEADER}: {header}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    }
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi"
                        .to_string()
                };

                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
                let _ = stream.shutdown(Shutdown::Write);
                // Give the client a moment to read before we close.
                std::thread::sleep(Duration::from_millis(20));
            }
        });

        Arc::new(Self {
            addr,
            mode,
            seen_attestations: seen,
            issued_services: issued,
        })
    }

    fn addr(&self) -> &str {
        &self.addr
    }

    fn seen_attestations(&self) -> Vec<String> {
        self.seen_attestations.lock().unwrap().clone()
    }

    fn issued_services(&self) -> Vec<String> {
        self.issued_services.lock().unwrap().clone()
    }
}

fn extract_header(req: &str, name: &str) -> Option<String> {
    let prefix = format!("{}:", name.to_ascii_lowercase());
    for line in req.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.starts_with(&prefix) {
            return Some(line[prefix.len()..].trim().to_string());
        }
    }
    None
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn attach_header(req: &str, name: &str, value: &str) -> String {
    let idx = req.rfind("\r\n\r\n").expect("head terminator");
    format!(
        "{}\r\n{}: {}\r\n\r\n{}",
        &req[..idx],
        name,
        value,
        &req[idx + 4..]
    )
}

fn send_raw(addr: &str, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(5))).ok();
    stream.write_all(request.as_bytes()).expect("write");
    stream.flush().ok();
    // Read until the server closes (it sends Connection: close + shutdown).
    let mut resp = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => resp.extend_from_slice(&buf[..n]),
            Err(_) => break,
        }
        if resp.len() > 1_000_000 {
            break;
        }
    }
    String::from_utf8_lossy(&resp).into_owned()
}

/// Drive one full request through the agent's presence-retry loop against a
/// live gateway. Returns (final_response, prompts, requests_sent).
fn run_agent_request(
    handler: &PresenceRetryHandler,
    gateway: &TestGateway,
    service: &str,
) -> (String, u32, u32) {
    let mut prompts = 0u32;
    let mut requests = 0u32;
    let mut retries = 0u32;

    // Proactive: attach a cached attestation if we have one (zero extra
    // round-trips on a cache hit).
    let mut request =
        format!("GET /api HTTP/1.1\r\nHost: {service}\r\nX-ZTLP-Authenticated: 1\r\n\r\n");
    if let Some(header) =
        handler.proactive_attestation_header(service, KeyAssurance::Tpm, now_unix())
    {
        request = attach_header(&request, PRESENCE_ATTESTATION_HEADER, &header);
    }

    loop {
        requests += 1;
        let resp = send_raw(gateway.addr(), &request);
        match handler.inspect_response(resp.as_bytes()) {
            PresenceInspect::Passthrough => return (resp, prompts, requests),
            PresenceInspect::Unanswerable(_) => return (resp, prompts, requests),
            PresenceInspect::Challenge(ch) => {
                if retries >= PRESENCE_MAX_RETRIES {
                    // Budget exhausted: return the 428 as-is.
                    return (resp, prompts, requests);
                }
                retries += 1;
                let wire = handler
                    .answer_challenge(&ch, now_unix())
                    .expect("answer challenge");
                prompts += 1;
                request = attach_header(&request, PRESENCE_ATTESTATION_HEADER, &wire);
            }
        }
    }
}

fn build_handler() -> (PresenceRetryHandler, Arc<CountingCb>) {
    let cache = Arc::new(PresenceCache::new());
    let handle = Arc::new(TestTpmHandle::new(70));
    let cb = CountingCb::new();
    let handler = PresenceRetryHandler::new(
        cache,
        Arc::clone(&handle) as Arc<dyn ZtlpKeyHandle>,
        Arc::clone(&cb) as Arc<dyn PresenceCallback>,
    );
    (handler, cb)
}

// ── Tests ───────────────────────────────────────────────────────────────

#[test]
fn hw5_loopback_first_request_challenges_then_retries_to_200() {
    let (handler, cb) = build_handler();
    // One challenge, then accept: the gateway serves 2 connections.
    let gw = TestGateway::bind(GateMode::ChallengeOnce, 2);

    let (resp, prompts, requests) = run_agent_request(&handler, &gw, "svc.example.ztlp");

    assert!(
        resp.starts_with("HTTP/1.1 200"),
        "final response must be 200, got: {resp}"
    );
    assert_eq!(prompts, 1, "the presence callback fires exactly once");
    assert_eq!(cb.count(), 1, "callback count must match");
    assert_eq!(requests, 2, "one challenge + one retry = 2 requests");
    // The gateway saw exactly one attestation (on the retry).
    assert_eq!(gw.seen_attestations().len(), 1);
    assert_eq!(gw.issued_services().len(), 1);
}

#[test]
fn hw5_loopback_second_request_uses_proactive_cache_zero_prompts() {
    let (handler, cb) = build_handler();

    // Warm the cache with a first (challenged) request: 2 connections.
    let gw1 = TestGateway::bind(GateMode::ChallengeOnce, 2);
    let (resp1, _, _) = run_agent_request(&handler, &gw1, "svc.example.ztlp");
    assert!(resp1.starts_with("HTTP/1.1 200"));
    assert_eq!(cb.count(), 1, "first request prompts once");

    // Second request within the grace window: the agent attaches the cached
    // attestation PROACTIVELY, so the gateway never challenges (1 connection).
    let gw2 = TestGateway::bind(GateMode::ChallengeOnce, 1);
    let (resp2, prompts2, requests2) = run_agent_request(&handler, &gw2, "svc.example.ztlp");

    assert!(
        resp2.starts_with("HTTP/1.1 200"),
        "second request must also be 200, got: {resp2}"
    );
    assert_eq!(prompts2, 0, "cached hit must NOT prompt again");
    assert_eq!(cb.count(), 1, "callback still fired only once overall");
    assert_eq!(requests2, 1, "proactive path needs only ONE request");
    // The gateway accepted the proactive attestation without challenging.
    assert_eq!(gw2.seen_attestations().len(), 1);
    assert!(gw2.issued_services().is_empty());
}

#[test]
fn hw5_loopback_retry_still_428_stops_after_one_retry() {
    // Gateway ALWAYS returns 428 (even with a valid attestation): the loop
    // must stop after exactly PRESENCE_MAX_RETRIES retries and surface the
    // 428 cleanly — no infinite loop.
    let (handler, cb) = build_handler();
    let gw = TestGateway::bind(GateMode::AlwaysChallenge, 2);

    let (resp, prompts, requests) = run_agent_request(&handler, &gw, "svc.example.ztlp");

    assert!(
        resp.starts_with("HTTP/1.1 428"),
        "final response must be the 428, got: {resp}"
    );
    assert_eq!(
        requests, 2,
        "exactly one retry: initial + 1 = 2 requests (bounded by PRESENCE_MAX_RETRIES=1)"
    );
    assert_eq!(
        prompts, 1,
        "the callback fires once for the single retry, never more"
    );
    assert_eq!(cb.count(), 1);
}

#[test]
fn hw5_loopback_malformed_428_is_unanswerable_no_retry() {
    // A 428 with an unanswerable challenge (no ZTLP header) must NOT be
    // retried — the loop returns it immediately.
    let (handler, cb) = build_handler();
    let gw = TestGateway::bind(GateMode::Malformed428, 1);

    let request = "GET /api HTTP/1.1\r\nHost: svc.example.ztlp\r\n\r\n";
    let resp = send_raw(gw.addr(), request);

    assert!(resp.starts_with("HTTP/1.1 428"));
    // The agent's inspect must classify it unanswerable (no retry possible).
    let inspect = handler.inspect_response(resp.as_bytes());
    assert!(
        matches!(inspect, PresenceInspect::Unanswerable(_)),
        "malformed 428 must be Unanswerable, got: {inspect:?}"
    );
    assert_eq!(cb.count(), 0, "no prompt for an unanswerable challenge");
}

#[test]
fn hw5_loopback_declined_prompt_surfaces_error_not_retry() {
    // When the user declines the presence prompt, the agent must NOT retry
    // (no attestation to attach) — the challenge stands.
    let cache = Arc::new(PresenceCache::new());
    let handle = Arc::new(TestTpmHandle::new(71));
    let cb = CountingCb::declining();
    let handler = PresenceRetryHandler::new(
        cache,
        handle as Arc<dyn ZtlpKeyHandle>,
        Arc::clone(&cb) as Arc<dyn PresenceCallback>,
    );

    let gw = TestGateway::bind(GateMode::ChallengeOnce, 1);

    // First contact: get the challenge.
    let request = "GET /api HTTP/1.1\r\nHost: svc.example.ztlp\r\n\r\n";
    let resp = send_raw(gw.addr(), request);
    assert!(resp.starts_with("HTTP/1.1 428"));

    // The agent tries to answer; the declining callback fails it.
    let inspect = handler.inspect_response(resp.as_bytes());
    let ch = match inspect {
        PresenceInspect::Challenge(ch) => ch,
        other => panic!("expected Challenge, got {other:?}"),
    };
    let res = handler.answer_challenge(&ch, now_unix());
    assert!(
        res.is_err(),
        "a declined prompt must surface an error, not an attestation"
    );
    assert_eq!(cb.count(), 1, "the callback fired exactly once");
}

#[test]
fn hw5_acquire_or_cached_presence_still_works_alone() {
    // Regression guard: the HW-4 acquire_or_cached_presence contract is
    // unchanged by HW-5 (cache hit = silent, miss = one prompt).
    let cache = PresenceCache::new();
    let handle = TestTpmHandle::new(72);
    let cb = CountingCb::new();
    let ch = PresenceChallenge {
        nonce: vec![1, 2, 3],
        service: "svc.example.ztlp".to_string(),
        min_assurance: KeyAssurance::Tpm,
        issued_at: 1000,
        expires_at: 1300,
    };
    let att = acquire_or_cached_presence(&cache, &handle, cb.as_ref(), &ch, 1000).unwrap();
    assert_eq!(cb.count(), 1);
    assert_eq!(att.nonce, ch.nonce);
    // Second call within the window: silent.
    let _ = acquire_or_cached_presence(&cache, &handle, cb.as_ref(), &ch, 1100).unwrap();
    assert_eq!(cb.count(), 1, "cached hit must be silent");
}
