use hmac::{Hmac, Mac};
use httparse;
use sha2::Sha256;
use std::collections::VecDeque;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

#[cfg(feature = "tokio-runtime")]
use crate::agent::hardware_key::{
    verify_presence_attestation_with_p256_key, AssuranceAttestation, KeyAlgorithm,
};

// Create alias for HMAC-SHA256
type HmacSha256 = Hmac<Sha256>;

/// Derive zone from device_name when NS DEVICE record omits zone.
///
/// Splits on first `.`, returns the zone portion if the device name has
/// valid multi-label structure (label + rest with no empty segments).
/// Returns empty string on malformed or single-label names.
pub fn derive_zone_from_device_name(record_zone: Option<&str>, device_name: &str) -> String {
    // If record_zone is Some(z) with non-empty trimmed value, use it.
    if let Some(z) = record_zone {
        let trimmed = z.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }

    // Otherwise derive from device_name: split on first `.`
    let name = device_name.trim();
    match name.split_once('.') {
        Some((label, rest)) if !label.is_empty() => {
            // Validate: rest must be non-empty, not start/end with `.`, no empty labels
            // (supports both multi-label zones like `example.ztlp` and single-label zones like `ztlp`).
            if !rest.is_empty()
                && !rest.starts_with('.')
                && !rest.ends_with('.')
                && !rest.split('.').any(|s| s.is_empty())
            {
                return rest.to_string();
            }
        }
        _ => {}
    }

    String::new()
}

/// D-7 fail-closed downgrade: if the assurance claims Level 2 hardware
/// (device-bound, tpm, secure_enclave, etc.) but no live proof was verified,
/// downgrade to "software" (Level 1). This is a duplicate of
/// `agent::device_bound_proof::effective_level2_assurance` so that this module
/// compiles without the `tokio-runtime` feature (which gates `crate::agent`).
pub(crate) fn effective_level2_assurance_str(raw: &str, live_proof_verified: bool) -> String {
    let normalized = raw.trim().to_lowercase();

    if matches!(
        normalized.as_str(),
        "device-bound" | "tpm" | "secure_enclave" | "secure-enclave" | "secureenclave" | "hardware"
    ) {
        if live_proof_verified {
            "device-bound".to_string()
        } else {
            "software".to_string()
        }
    } else if matches!(normalized.as_str(), "yubikey" | "fido2") {
        if live_proof_verified {
            normalized
        } else {
            "software".to_string()
        }
    } else {
        normalized
    }
}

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

/// Returns `true` if `prefix` begins with a complete HTTP/1.x `101 Switching Protocols`
/// response head that includes a non-empty `Upgrade` header.
///
/// Used by the backend->client response pump to confirm a genuine protocol
/// upgrade before allowing [`RequestInjector`] to transition into `Passthrough`.
pub fn is_switching_protocols_response(prefix: &[u8]) -> bool {
    let Some(pos) = find_subsequence(prefix, b"\r\n\r\n") else {
        return false;
    };
    matches!(
        parse_response_head(&prefix[..pos + 4]),
        Ok((101, _, ref protocols)) if !protocols.is_empty()
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyFraming {
    ContentLength(usize),
    Chunked,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedFraming {
    body: BodyFraming,
    upgrade_protocols: Vec<String>,
    is_head: bool,
}

impl ParsedFraming {
    fn has_upgrade(&self) -> bool {
        !self.upgrade_protocols.is_empty()
    }
}

fn parse_upgrade_protocols(headers: &[httparse::Header<'_>]) -> Vec<String> {
    let mut protocols = Vec::new();
    for h in headers {
        if h.name.eq_ignore_ascii_case("upgrade") {
            if let Ok(val) = std::str::from_utf8(h.value) {
                for part in val.split(',') {
                    let token = part.trim_matches(|c: char| c == ' ' || c == '\t');
                    if !token.is_empty() {
                        protocols.push(token.to_ascii_lowercase());
                    }
                }
            }
        }
    }
    protocols
}

fn parse_framing(
    method: &str,
    headers: &[httparse::Header<'_>],
) -> Result<ParsedFraming, InjectError> {
    let mut has_te = false;
    let mut te_tokens: Vec<String> = Vec::new();
    let mut content_length: Option<usize> = None;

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

    Ok(ParsedFraming {
        body,
        upgrade_protocols: parse_upgrade_protocols(headers),
        is_head: method == "HEAD",
    })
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
    ///
    /// HW-6: this field also carries the per-peer assurance level resolved
    /// from the device record — either the canonical
    /// [`KeyAssurance`](crate::agent::hardware_key::KeyAssurance) wire
    /// string (`software` / `tpm` / `secure_enclave` / `yubikey` / `fido2`,
    /// e.g. what zero-config hardware enrollment records) or the coarse
    /// `"hardware"` / `"software"` / `"unknown"` legacy values. Use
    /// [`normalize_assurance_wire`] to map any of these onto the canonical
    /// form without breaking older peers.
    pub assurance: String,
    /// Short hex fingerprint of the tunnel's authenticated static pubkey,
    /// for backend audit logs (not a secret, just an identifier).
    pub pubkey_fingerprint: String,
    /// Display-only crypto-suite label for `X-ZTLP-Crypto-Suite` injection.
    ///
    /// When `Some`, a display-only `X-ZTLP-Crypto-Suite` header is injected
    /// AFTER `X-ZTLP-Signature`. The 8 signed fields and the HMAC signature
    /// calculation are UNCHANGED — this header is NOT included in the signed
    /// fields and is treated as display-only metadata by upstream apps
    /// (see `examples/gateway-auth-poc/app.py`).
    ///
    /// Example values: `"hybrid-pq"`, `"classic"`. Must be sanitized to
    /// reject CR/LF/NUL before injection.
    pub crypto_suite: Option<String>,
    /// The raw 32-byte Noise_XX authenticated peer public key, when
    /// available. Used for device-binding the presence attestation
    /// (Greptile PR #237 fix: the injector must require that the
    /// presence key belongs to the authenticated device, not just any
    /// device with a valid same-service proof).
    ///
    /// `None` when the caller cannot provide the raw pubkey (e.g. tests
    /// or legacy code paths). When `None`, the presence upgrade is
    /// SKIPPED (fail-closed) — an attacker cannot replay another device's
    /// presence attestation on a different tunnel.
    pub peer_pubkey: Option<[u8; 32]>,
    /// Enrolled 65-byte uncompressed X9.63 SEC1 P-256 hardware user-presence
    /// public key from the device's NS `RECORD_KEY` (`presence_public_key`).
    /// When `Some`, Level-3 presence verification requires a real hardware
    /// ECDSA P-256 signature verified against this key (rejecting software
    /// Ed25519 self-signed claims).
    pub peer_p256_sec1: Option<Vec<u8>>,
    /// Operator opt-in: report a `device-bound` device (hardware claimed at
    /// enrollment but not attested) as `device-bound-presence` when its proof
    /// verifies under its enrolled P-256 key. Off by default.
    pub accept_unattested_presence: bool,
    /// HW-15 D-7: whether a live P-256 device-bound proof has been verified.
    /// When `false` (default), any Level 2 hardware claim (`device-bound`, `tpm`,
    /// `secure_enclave`, `hardware`, etc.) downgrades to `"software"` (Level 1)
    /// to fail closed. Set to `true` ONLY by callers that have actually verified
    /// a live proof against the enrolled key.
    pub live_proof_verified: bool,
}

/// HW-6: Map any assurance spelling a device record may carry onto the
/// canonical [`KeyAssurance`](crate::agent::hardware_key::KeyAssurance) wire
/// string used by `X-ZTLP-Assurance`, WITHOUT breaking backwards
/// compatibility:
///
/// - canonical values (`software`, `tpm`, `secure_enclave`, `yubikey`,
///   `fido2`, plus the legacy `secure-enclave` alias) pass through unchanged;
/// - the coarse legacy values map deterministically: `"hardware"` →
///   `"tpm"` is WRONG (we cannot know the chip), so `"hardware"` maps to
///   itself and is reported as unverified by callers that need a level;
///   `"software"` and `"unknown"` pass through;
/// - `"device-bound"` (admin Ztlp::Assurance wire for level 3, published by
///   admin `Records.device_data` and the NS roundtrip) passes through — it
///   is a legitimate admin-side assurance spelling, and dropping it to
///   `unknown` made hardware-enrolled devices look unassured in whoami;
/// - numeric HW-6 levels (`"1"`..`"4"`) map to their canonical wire string
///   (1 → software, 2 → tpm, 3 → tpm, 4 → yubikey);
/// - anything else maps to `"unknown"` (never fabricated).
///
/// The 8-field HMAC contract is untouched: this only normalizes the VALUE
/// of the existing `assurance` field before it is signed/injected.
///
/// Compiles without `tokio-runtime` (the lean iOS tree): the typed
/// `KeyAssurance` enum is only consulted when the `agent` module exists;
/// the fallback vocabulary list is identical.
pub fn normalize_assurance_wire(raw: &str) -> String {
    let trimmed = raw.trim();
    // Canonical (and legacy-alias) values pass through unchanged.
    #[cfg(feature = "tokio-runtime")]
    {
        use crate::agent::hardware_key::KeyAssurance;
        if let Some(ka) = KeyAssurance::from_wire_str(trimmed) {
            return ka.as_wire_str().to_string();
        }
        // Numeric HW-6 levels.
        if let Some(ka) = KeyAssurance::from_numeric_level(trimmed) {
            return ka.as_wire_str().to_string();
        }
    }
    #[cfg(not(feature = "tokio-runtime"))]
    {
        if matches!(
            trimmed,
            "software" | "tpm" | "secure_enclave" | "secure-enclave" | "yubikey" | "fido2"
        ) {
            return if trimmed == "secure-enclave" {
                "secure_enclave".to_string()
            } else {
                trimmed.to_string()
            };
        }
        if matches!(trimmed, "1" | "2" | "3" | "4") {
            return match trimmed {
                "1" => "software".to_string(),
                "2" | "3" => "tpm".to_string(),
                _ => "yubikey".to_string(),
            };
        }
    }
    // Coarse legacy vocabulary: pass through verbatim so older backends
    // that switched on "hardware"/"software"/"unknown" keep working.
    // "device-bound" (admin level-3 wire string) also passes through.
    match trimmed {
        "hardware" | "software" | "unknown" | "device-bound" => trimmed.to_string(),
        _ => "unknown".to_string(),
    }
}

/// HW-6: Normalize the `assurance` field of an [`IdentityBundle`] in place
/// to the canonical wire vocabulary (see [`normalize_assurance_wire`]),
/// preserving backwards compatibility for every legacy spelling. Called on
/// NS-resolved bundles before injection so `X-ZTLP-Assurance` carries one
/// clean vocabulary while the 8-field HMAC contract stays byte-identical.
pub fn normalize_bundle_assurance(bundle: &mut IdentityBundle) {
    bundle.assurance = normalize_assurance_wire(&bundle.assurance);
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

/// Sanitize a header value by stripping CR, LF, and NUL bytes to prevent
/// HTTP header injection attacks.
fn sanitize_header_value(s: &str) -> String {
    s.chars()
        .filter(|c| *c != '\r' && *c != '\n' && *c != '\0')
        .collect()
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

    let framing = parse_framing(method, req.headers)?;
    let force_close = close_on_upgrade && framing.has_upgrade();

    // We recreate the HTTP request
    // 1. Keep the same Method and Path and HTTP version (assume 1.1)
    let version = match req.version {
        Some(1) => "1.1",
        Some(0) => "1.0",
        _ => "1.1", // fallback
    };

    // 2. Extract incoming X-ZTLP-Presence-Attestation before stripping x-ztlp-* headers
    let mut incoming_presence_attestation: Option<String> = None;
    let mut kept_headers = Vec::new();
    let mut canonical_headers: Vec<(String, String)> = Vec::new();

    for h in req.headers {
        let name_lower = h.name.to_lowercase();

        // Extract presence attestation before stripping
        if name_lower == "x-ztlp-presence-attestation" {
            incoming_presence_attestation = Some(String::from_utf8_lossy(h.value).to_string());
            continue; // Don't keep it, we'll handle it separately
        }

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

    // 3. Check if we can upgrade to hardware-presence (Level 3)
    // Requirements:
    // - bundle.assurance is already hardware-backed (Level 2+)
    // - incoming X-ZTLP-Presence-Attestation header exists and is valid
    // - attestation is fresh, hardware-backed, and matches the audience service
    #[cfg(feature = "tokio-runtime")]
    let mut effective_assurance = bundle.assurance.clone();
    #[cfg(not(feature = "tokio-runtime"))]
    let effective_assurance = bundle.assurance.clone();

    #[cfg(feature = "tokio-runtime")]
    if let Some(att_wire) = incoming_presence_attestation {
        // Only allow upgrade if bundle is already hardware-backed (exclude
        // software so non-hardware devices can never obtain
        // hardware-presence). Unattested "device-bound" hardware needs the
        // operator's opt-in and an enrolled P-256 key to verify against, and
        // gets its own value so a backend can tell the two apart.
        let unattested = bundle.assurance == "device-bound"
            && bundle.accept_unattested_presence
            && bundle.peer_p256_sec1.is_some();
        let bundle_is_hardware = matches!(
            bundle.assurance.as_str(),
            "secure_enclave"
                | "tpm"
                | "yubikey"
                | "fido2"
                | "hardware"
                | "hardware-attested"
                | "hardware-presence"
        );

        if bundle_is_hardware || unattested {
            // Device binding: require either an enrolled hardware P-256
            // presence key (`peer_p256_sec1`) OR an explicit `peer_pubkey`.
            // When `peer_p256_sec1` is enrolled, ONLY hardware P-256
            // attestations are accepted (a Level-2 client with a software
            // Ed25519 seed cannot forge Level 3).
            if let Some(expected_pubkey) = bundle.peer_pubkey {
                // Parse and verify the attestation
                if let Ok(attestation) = AssuranceAttestation::from_wire(&att_wire) {
                    let algo_allowed = match (&bundle.peer_p256_sec1, attestation.algorithm) {
                        (Some(_), KeyAlgorithm::P256) => true,
                        (Some(_), KeyAlgorithm::Ed25519) => false,
                        (None, _) => true,
                    };
                    if algo_allowed {
                        let now_unix = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs();

                        // Verify signature, freshness, hardware backing, service
                        // match, AND device binding (expected_pubkey + P-256 SEC1).
                        match verify_presence_attestation_with_p256_key(
                            &attestation,
                            Some(&expected_pubkey),
                            bundle.peer_p256_sec1.as_deref(),
                            audience,
                            now_unix,
                            300,
                        ) {
                            Ok(()) => {
                                // Valid hardware-presence attestation: upgrade to Level 3
                                effective_assurance = if unattested {
                                    "device-bound-presence"
                                } else {
                                    "hardware-presence"
                                }
                                .to_string();
                            }
                            Err(_) => {
                                // Invalid attestation: keep bundle.assurance unchanged
                            }
                        }
                    }
                }
            }
            // When peer_pubkey is None, SKIP the upgrade (fail-closed) —
            // an attacker cannot replay another device's presence attestation
            // on a different tunnel.
        }
        // If bundle is software or unknown, NEVER upgrade to hardware-presence
    }

    // Apply HW-15 D-7 fail-closed downgrade: if the assurance claims Level 2 hardware
    // (device-bound, tpm, secure_enclave, etc.) but no live proof was verified, downgrade
    // to "software" (Level 1). This runs AFTER the presence upgrade logic so that a
    // verified Level-3 attestation is not accidentally downgraded.
    let d7_downgraded_assurance =
        effective_level2_assurance_str(&effective_assurance, bundle.live_proof_verified);

    // 4. Inject new ZTLP identity headers. Every field is NS-resolved
    // (see IdentityBundle doc comment) — none of it is agent-self-reported.
    let fields: [(&str, &str); 8] = [
        ("X-ZTLP-Authenticated", "1"),
        ("X-ZTLP-Admin-Email", &bundle.owner_email),
        ("X-ZTLP-Device-Name", &bundle.device_name),
        ("X-ZTLP-Zone", &bundle.zone),
        ("X-ZTLP-Group", &bundle.group),
        ("X-ZTLP-Assurance", &d7_downgraded_assurance),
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

    // Display-only crypto suite header (NOT signed, NOT part of HMAC).
    // Injected AFTER X-ZTLP-Signature so upstream apps see it as a display
    // annotation. Spoofed incoming X-ZTLP-Crypto-Suite headers from the
    // client are already stripped by the x-ztlp-* prefix strip above.
    if let Some(ref suite) = bundle.crypto_suite {
        let sanitized = sanitize_header_value(suite);
        if !sanitized.is_empty() {
            kept_headers.push(("X-ZTLP-Crypto-Suite".to_string(), sanitized));
        }
    }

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
#[derive(Debug, Clone)]
struct PendingRequest {
    is_head: bool,
    upgrade_protocols: Vec<String>,
}

struct UpgradeChannel {
    upgraded_101: AtomicBool,
    pending_requests: Mutex<VecDeque<PendingRequest>>,
}

impl UpgradeChannel {
    fn new() -> Self {
        Self {
            upgraded_101: AtomicBool::new(false),
            pending_requests: Mutex::new(VecDeque::new()),
        }
    }
}

enum UpgradeHook {
    None,
    Flag(Arc<AtomicBool>),
    Channel(Arc<UpgradeChannel>),
}

impl UpgradeHook {
    fn is_none(&self) -> bool {
        matches!(self, UpgradeHook::None)
    }

    fn is_confirmed(&self) -> bool {
        match self {
            UpgradeHook::None => false,
            UpgradeHook::Flag(flag) => flag.load(Ordering::Acquire),
            UpgradeHook::Channel(ch) => ch.upgraded_101.load(Ordering::Acquire),
        }
    }

    fn record_request(&self, framing: &ParsedFraming) -> Result<(), InjectError> {
        if let UpgradeHook::Channel(ch) = self {
            let mut queue = ch.pending_requests.lock().map_err(|_| {
                InjectError::ParseError("pending-response upgrade queue lock poisoned".to_string())
            })?;
            if queue.len() >= 4096 {
                return Err(InjectError::ParseError(
                    "pending-response upgrade queue full (4096)".to_string(),
                ));
            }
            queue.push_back(PendingRequest {
                is_head: framing.is_head,
                upgrade_protocols: framing.upgrade_protocols.clone(),
            });
        }
        Ok(())
    }
}

pub struct RequestInjector {
    bundle: IdentityBundle,
    audience: String,
    hmac_key: Vec<u8>,
    buf: Vec<u8>,
    state: InjectorState,
    upgrade_hook: UpgradeHook,
}

enum InjectorState {
    Headers,
    Body {
        remaining: usize,
        then_upgrade: bool,
    },
    ChunkSize {
        then_upgrade: bool,
    },
    ChunkData {
        remaining: usize,
        then_upgrade: bool,
    },
    ChunkDataCrlf {
        then_upgrade: bool,
    },
    ChunkTrailers {
        seen_bytes: usize,
        then_upgrade: bool,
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
            upgrade_hook: UpgradeHook::None,
        }
    }

    /// Construct a `RequestInjector` paired with a shared flag that the
    /// backend->client pump sets to `true` only after observing a complete
    /// HTTP/1.x `101 Switching Protocols` response head.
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
            upgrade_hook: UpgradeHook::Flag(upgraded_101),
        }
    }

    /// Construct a paired `RequestInjector` and [`ResponseUpgradeObserver`]
    /// sharing request/response correlation state across HTTP/1.x keep-alive
    /// connections.
    ///
    /// The observer tracks HTTP/1.x response boundaries (`Content-Length`,
    /// `Transfer-Encoding: chunked`, and bodyless `1xx`/`204`/`304`/`HEAD`
    /// responses), waits for a complete `\r\n\r\n` response head, and ONLY
    /// enables passthrough when a valid `HTTP/1.x 101` response head arrives
    /// for a pending request that included an `Upgrade` header.
    pub fn with_response_observer(
        bundle: IdentityBundle,
        audience: &str,
        hmac_key: &[u8],
    ) -> (Self, ResponseUpgradeObserver) {
        let channel = Arc::new(UpgradeChannel::new());
        let injector = RequestInjector {
            bundle,
            audience: audience.to_string(),
            hmac_key: hmac_key.to_vec(),
            buf: Vec::new(),
            state: InjectorState::Headers,
            upgrade_hook: UpgradeHook::Channel(Arc::clone(&channel)),
        };
        let observer = ResponseUpgradeObserver {
            buf: Vec::new(),
            state: ResponseObserverState::Headers,
            channel,
        };
        (injector, observer)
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
        if matches!(self.state, InjectorState::Failed) {
            return Err(InjectError::AlreadyFailed);
        }

        let mut out = Vec::with_capacity(chunk.len() + 256);
        let mut input = chunk;

        while !input.is_empty() {
            match self.state {
                InjectorState::Failed => {
                    return Err(InjectError::AlreadyFailed);
                }
                InjectorState::Passthrough => {
                    out.extend_from_slice(input);
                    return Ok(out);
                }
                InjectorState::AwaitingUpgrade => {
                    if self.upgrade_hook.is_confirmed() {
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
                InjectorState::ChunkSize { then_upgrade } => {
                    let Some(pos) = find_crlf_split(&self.buf, input) else {
                        let total = self.buf.len() + input.len();
                        // Do not count a single trailing CR against MAX_CHUNK_LINE_LEN
                        // while waiting for LF on a split CRLF.
                        let effective_len = total - usize::from(input.ends_with(b"\r"));
                        if effective_len > MAX_CHUNK_LINE_LEN {
                            return self.fail(InjectError::InvalidChunkedBody(
                                "chunk-size line too long".to_string(),
                            ));
                        }
                        self.buf.extend_from_slice(input);
                        return Ok(out);
                    };

                    if pos > MAX_CHUNK_LINE_LEN {
                        return self.fail(InjectError::InvalidChunkedBody(
                            "chunk-size line too long".to_string(),
                        ));
                    }

                    let chunk_size = if self.buf.is_empty() {
                        let line_bytes = &input[..pos];
                        let size = match parse_chunk_size_line(line_bytes) {
                            Ok(n) => n,
                            Err(e) => return self.fail(e),
                        };
                        out.extend_from_slice(&input[..pos + 2]);
                        input = &input[pos + 2..];
                        size
                    } else {
                        let take = (pos + 2) - self.buf.len();
                        self.buf.extend_from_slice(&input[..take]);
                        input = &input[take..];
                        let size = match parse_chunk_size_line(&self.buf[..pos]) {
                            Ok(n) => n,
                            Err(e) => return self.fail(e),
                        };
                        out.extend_from_slice(&self.buf[..pos + 2]);
                        self.buf.clear();
                        size
                    };

                    if chunk_size == 0 {
                        self.state = InjectorState::ChunkTrailers {
                            seen_bytes: 0,
                            then_upgrade,
                        };
                    } else {
                        self.state = InjectorState::ChunkData {
                            remaining: chunk_size,
                            then_upgrade,
                        };
                    }
                }
                InjectorState::ChunkData {
                    ref mut remaining,
                    then_upgrade,
                } => {
                    if input.len() < *remaining {
                        *remaining -= input.len();
                        out.extend_from_slice(input);
                        return Ok(out);
                    }
                    let (data, rest) = input.split_at(*remaining);
                    out.extend_from_slice(data);
                    self.state = InjectorState::ChunkDataCrlf { then_upgrade };
                    input = rest;
                }
                InjectorState::ChunkDataCrlf { then_upgrade } => {
                    let need = 2usize.saturating_sub(self.buf.len());
                    if input.len() < need {
                        self.buf.extend_from_slice(input);
                        return Ok(out);
                    }
                    let (take, rest) = input.split_at(need);
                    let crlf_ok = if self.buf.is_empty() {
                        take == b"\r\n"
                    } else {
                        self.buf.extend_from_slice(take);
                        self.buf.as_slice() == b"\r\n"
                    };
                    self.buf.clear();
                    if !crlf_ok {
                        return self.fail(InjectError::InvalidChunkedBody(
                            "missing CRLF after chunk data".to_string(),
                        ));
                    }
                    out.extend_from_slice(b"\r\n");
                    self.state = InjectorState::ChunkSize { then_upgrade };
                    input = rest;
                }
                InjectorState::ChunkTrailers {
                    mut seen_bytes,
                    then_upgrade,
                } => loop {
                    if input.is_empty() {
                        self.state = InjectorState::ChunkTrailers {
                            seen_bytes,
                            then_upgrade,
                        };
                        return Ok(out);
                    }
                    let Some(pos) = find_crlf_split(&self.buf, input) else {
                        if seen_bytes + self.buf.len() + input.len() > MAX_HEADER_BUF {
                            return self.fail(InjectError::InvalidChunkedBody(
                                "chunk trailers exceeded limit".to_string(),
                            ));
                        }
                        self.buf.extend_from_slice(input);
                        self.state = InjectorState::ChunkTrailers {
                            seen_bytes,
                            then_upgrade,
                        };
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
                        let take = 2 - self.buf.len();
                        input = &input[take..];
                        self.buf.clear();
                        out.extend_from_slice(b"\r\n");
                        self.state = if then_upgrade {
                            InjectorState::AwaitingUpgrade
                        } else {
                            InjectorState::Headers
                        };
                        break;
                    }

                    // Validate trailer field syntax BEFORE stripping X-ZTLP-* or forwarding.
                    if self.buf.is_empty() {
                        let line = &input[..pos];
                        let name = match validate_trailer_line(line) {
                            Ok(n) => n,
                            Err(e) => return self.fail(e),
                        };
                        let is_forged_ztlp =
                            name.len() >= 7 && name[..7].eq_ignore_ascii_case(b"x-ztlp-");
                        if !is_forged_ztlp {
                            out.extend_from_slice(&input[..pos + 2]);
                        }
                        input = &input[pos + 2..];
                    } else {
                        let take = (pos + 2) - self.buf.len();
                        self.buf.extend_from_slice(&input[..take]);
                        input = &input[take..];
                        let name = match validate_trailer_line(&self.buf[..pos]) {
                            Ok(n) => n,
                            Err(e) => return self.fail(e),
                        };
                        let is_forged_ztlp =
                            name.len() >= 7 && name[..7].eq_ignore_ascii_case(b"x-ztlp-");
                        if !is_forged_ztlp {
                            out.extend_from_slice(&self.buf[..pos + 2]);
                        }
                        self.buf.clear();
                    }
                },
                InjectorState::Headers => {
                    let Some(pos) = find_crlfcrlf_split(&self.buf, input) else {
                        if self.buf.len() + input.len() > MAX_HEADER_BUF {
                            return self.fail(InjectError::HeaderTooLarge);
                        }
                        self.buf.extend_from_slice(input);
                        return Ok(out);
                    };

                    let split = pos + 4;
                    if split > MAX_HEADER_BUF {
                        return self.fail(InjectError::HeaderTooLarge);
                    }

                    let close_on_upgrade = self.upgrade_hook.is_none();
                    let (injected, framing) = if self.buf.is_empty() {
                        let res = inject_headers_internal(
                            &input[..split],
                            &self.bundle,
                            &self.audience,
                            timestamp,
                            &self.hmac_key,
                            close_on_upgrade,
                        );
                        input = &input[split..];
                        match res {
                            Ok(r) => r,
                            Err(e) => return self.fail(e),
                        }
                    } else {
                        let take = split - self.buf.len();
                        self.buf.extend_from_slice(&input[..take]);
                        input = &input[take..];
                        let res = inject_headers_internal(
                            &self.buf,
                            &self.bundle,
                            &self.audience,
                            timestamp,
                            &self.hmac_key,
                            close_on_upgrade,
                        );
                        self.buf.clear();
                        match res {
                            Ok(r) => r,
                            Err(e) => return self.fail(e),
                        }
                    };

                    // Record request metadata before forwarding so the response
                    // observer always sees the pending request before any reply.
                    if let Err(e) = self.upgrade_hook.record_request(&framing) {
                        return self.fail(e);
                    }

                    out.extend_from_slice(&injected);

                    let has_upgrade = framing.has_upgrade();
                    self.state = match framing.body {
                        BodyFraming::Chunked => InjectorState::ChunkSize {
                            then_upgrade: has_upgrade,
                        },
                        BodyFraming::ContentLength(0) if has_upgrade => {
                            InjectorState::AwaitingUpgrade
                        }
                        BodyFraming::ContentLength(0) => InjectorState::Headers,
                        BodyFraming::ContentLength(n) => InjectorState::Body {
                            remaining: n,
                            then_upgrade: has_upgrade,
                        },
                    };
                }
            }
        }

        Ok(out)
    }
}

/// Streaming HTTP/1.x backend->client response observer paired with a
/// [`RequestInjector`] via [`RequestInjector::with_response_observer`].
///
/// Tracks HTTP/1.x response boundaries across keep-alive connections
/// (`Content-Length`, `Transfer-Encoding: chunked`, and bodyless
/// `1xx`/`204`/`304`/`HEAD` responses), waits for a complete `\r\n\r\n`
/// response head, and publishes upgrade confirmation ONLY when a complete
/// `HTTP/1.x 101` response head arrives for a pending upgrade request.
pub struct ResponseUpgradeObserver {
    buf: Vec<u8>,
    state: ResponseObserverState,
    channel: Arc<UpgradeChannel>,
}

enum ResponseObserverState {
    Headers,
    Body(usize),
    ChunkSize,
    ChunkData(usize),
    ChunkDataCrlf,
    ChunkTrailers { seen_bytes: usize },
    Upgraded,
    CloseDelimited,
    Desynced,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResponseBodyFraming {
    ContentLength(usize),
    Chunked,
    CloseDelimited,
}

impl ResponseUpgradeObserver {
    /// Returns `true` once a complete `HTTP/1.x 101 Switching Protocols`
    /// response head has been confirmed for a pending upgrade request.
    pub fn is_upgraded(&self) -> bool {
        self.channel.upgraded_101.load(Ordering::Acquire)
    }

    fn desync(&mut self) {
        self.buf.clear();
        self.state = ResponseObserverState::Desynced;
    }

    /// Observe a chunk of backend->client response bytes. Never modifies or
    /// blocks the response stream; only updates the shared upgrade flag when
    /// a complete, validated `101` response head matches a pending upgrade
    /// request.
    pub fn feed(&mut self, chunk: &[u8]) {
        let mut input = chunk;

        while !input.is_empty() {
            match self.state {
                ResponseObserverState::Upgraded
                | ResponseObserverState::CloseDelimited
                | ResponseObserverState::Desynced => return,
                ResponseObserverState::Body(ref mut remaining) => {
                    if input.len() <= *remaining {
                        *remaining -= input.len();
                        if *remaining == 0 {
                            self.state = ResponseObserverState::Headers;
                        }
                        return;
                    }
                    let rest = &input[*remaining..];
                    self.state = ResponseObserverState::Headers;
                    input = rest;
                }
                ResponseObserverState::ChunkSize => {
                    let Some(pos) = find_crlf_split(&self.buf, input) else {
                        let total = self.buf.len() + input.len();
                        let effective_len = total - usize::from(input.ends_with(b"\r"));
                        if effective_len > MAX_CHUNK_LINE_LEN {
                            self.desync();
                            return;
                        }
                        self.buf.extend_from_slice(input);
                        return;
                    };

                    if pos > MAX_CHUNK_LINE_LEN {
                        self.desync();
                        return;
                    }

                    let chunk_size = if self.buf.is_empty() {
                        let size = match parse_chunk_size_line(&input[..pos]) {
                            Ok(n) => n,
                            Err(_) => {
                                self.desync();
                                return;
                            }
                        };
                        input = &input[pos + 2..];
                        size
                    } else {
                        let take = (pos + 2) - self.buf.len();
                        self.buf.extend_from_slice(&input[..take]);
                        input = &input[take..];
                        let size = match parse_chunk_size_line(&self.buf[..pos]) {
                            Ok(n) => n,
                            Err(_) => {
                                self.desync();
                                return;
                            }
                        };
                        self.buf.clear();
                        size
                    };

                    if chunk_size == 0 {
                        self.state = ResponseObserverState::ChunkTrailers { seen_bytes: 0 };
                    } else {
                        self.state = ResponseObserverState::ChunkData(chunk_size);
                    }
                }
                ResponseObserverState::ChunkData(ref mut remaining) => {
                    if input.len() < *remaining {
                        *remaining -= input.len();
                        return;
                    }
                    let rest = &input[*remaining..];
                    self.state = ResponseObserverState::ChunkDataCrlf;
                    input = rest;
                }
                ResponseObserverState::ChunkDataCrlf => {
                    let need = 2usize.saturating_sub(self.buf.len());
                    if input.len() < need {
                        self.buf.extend_from_slice(input);
                        return;
                    }
                    let (take, rest) = input.split_at(need);
                    let crlf_ok = if self.buf.is_empty() {
                        take == b"\r\n"
                    } else {
                        self.buf.extend_from_slice(take);
                        self.buf.as_slice() == b"\r\n"
                    };
                    self.buf.clear();
                    if !crlf_ok {
                        self.desync();
                        return;
                    }
                    self.state = ResponseObserverState::ChunkSize;
                    input = rest;
                }
                ResponseObserverState::ChunkTrailers { mut seen_bytes } => loop {
                    if input.is_empty() {
                        self.state = ResponseObserverState::ChunkTrailers { seen_bytes };
                        return;
                    }
                    let Some(pos) = find_crlf_split(&self.buf, input) else {
                        if seen_bytes + self.buf.len() + input.len() > MAX_HEADER_BUF {
                            self.desync();
                            return;
                        }
                        self.buf.extend_from_slice(input);
                        self.state = ResponseObserverState::ChunkTrailers { seen_bytes };
                        return;
                    };

                    seen_bytes += pos + 2;
                    if seen_bytes > MAX_HEADER_BUF {
                        self.desync();
                        return;
                    }

                    let take = (pos + 2) - self.buf.len();
                    input = &input[take..];
                    self.buf.clear();

                    if pos == 0 {
                        self.state = ResponseObserverState::Headers;
                        break;
                    }
                },
                ResponseObserverState::Headers => {
                    let Some(pos) = find_crlfcrlf_split(&self.buf, input) else {
                        if self.buf.len() + input.len() > MAX_HEADER_BUF {
                            self.desync();
                            return;
                        }
                        self.buf.extend_from_slice(input);
                        return;
                    };

                    let split = pos + 4;
                    if split > MAX_HEADER_BUF {
                        self.desync();
                        return;
                    }

                    let parsed = if self.buf.is_empty() {
                        let head = &input[..split];
                        input = &input[split..];
                        parse_response_head(head)
                    } else {
                        let take = split - self.buf.len();
                        self.buf.extend_from_slice(&input[..take]);
                        input = &input[take..];
                        let res = parse_response_head(&self.buf);
                        self.buf.clear();
                        res
                    };

                    let Ok((status, framing, resp_upgrade_protocols)) = parsed else {
                        self.desync();
                        return;
                    };

                    if status == 101 {
                        let allowed = !resp_upgrade_protocols.is_empty()
                            && self
                                .channel
                                .pending_requests
                                .lock()
                                .ok()
                                .and_then(|mut q| {
                                    let matches = q.front().is_some_and(|r| {
                                        !r.upgrade_protocols.is_empty()
                                            && resp_upgrade_protocols.iter().any(|rp| {
                                                r.upgrade_protocols.iter().any(|cp| cp == rp)
                                            })
                                    });
                                    if matches {
                                        q.pop_front();
                                        Some(true)
                                    } else {
                                        Some(false)
                                    }
                                })
                                .unwrap_or(false);
                        if allowed {
                            self.channel.upgraded_101.store(true, Ordering::Release);
                            self.state = ResponseObserverState::Upgraded;
                        } else {
                            self.desync();
                        }
                        return;
                    }

                    // Interim 1xx responses (100 Continue, 102 Processing, 103 Early Hints, etc.)
                    // carry no body and do not consume the pending request.
                    if (100..200).contains(&status) {
                        continue;
                    }

                    let is_head = self
                        .channel
                        .pending_requests
                        .lock()
                        .ok()
                        .and_then(|mut q| q.pop_front())
                        .is_some_and(|r| r.is_head);

                    if is_head || status == 204 || status == 304 {
                        self.state = ResponseObserverState::Headers;
                        continue;
                    }

                    self.state = match framing {
                        ResponseBodyFraming::Chunked => ResponseObserverState::ChunkSize,
                        ResponseBodyFraming::ContentLength(0) => ResponseObserverState::Headers,
                        ResponseBodyFraming::ContentLength(n) => ResponseObserverState::Body(n),
                        ResponseBodyFraming::CloseDelimited => {
                            ResponseObserverState::CloseDelimited
                        }
                    };
                }
            }
        }
    }
}

fn parse_response_head(head: &[u8]) -> Result<(u16, ResponseBodyFraming, Vec<String>), ()> {
    let mut headers = vec![httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut resp = httparse::Response::new(&mut headers);
    let status = resp.parse(head).map_err(|_| ())?;
    let httparse::Status::Complete(parsed_len) = status else {
        return Err(());
    };
    if parsed_len != head.len() {
        return Err(());
    }
    let _version = resp.version.ok_or(())?;
    let code = resp.code.ok_or(())?;
    let framing = parse_response_framing(resp.headers)?;
    let upgrade_protocols = parse_upgrade_protocols(resp.headers);
    Ok((code, framing, upgrade_protocols))
}

fn parse_response_framing(headers: &[httparse::Header<'_>]) -> Result<ResponseBodyFraming, ()> {
    let mut has_te = false;
    let mut te_tokens: Vec<String> = Vec::new();
    let mut content_length: Option<usize> = None;

    for h in headers {
        if h.name.eq_ignore_ascii_case("transfer-encoding") {
            has_te = true;
            let val = std::str::from_utf8(h.value).map_err(|_| ())?;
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
                return Err(());
            }
        } else if h.name.eq_ignore_ascii_case("content-length") {
            let val = std::str::from_utf8(h.value).map_err(|_| ())?;
            let mut found_any = false;
            for part in val.split(',') {
                let trimmed = part.trim_matches(|c: char| c == ' ' || c == '\t');
                if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(());
                }
                let parsed = trimmed.parse::<usize>().map_err(|_| ())?;
                if let Some(prev) = content_length {
                    if prev != parsed {
                        return Err(());
                    }
                } else {
                    content_length = Some(parsed);
                }
                found_any = true;
            }
            if !found_any {
                return Err(());
            }
        }
    }

    if has_te && content_length.is_some() {
        return Err(());
    }

    if has_te {
        let chunked_count = te_tokens.iter().filter(|t| t.as_str() == "chunked").count();
        if chunked_count == 1 && te_tokens.last().map(|s| s.as_str()) == Some("chunked") {
            Ok(ResponseBodyFraming::Chunked)
        } else if chunked_count > 1 {
            Err(())
        } else {
            Ok(ResponseBodyFraming::CloseDelimited)
        }
    } else if let Some(n) = content_length {
        Ok(ResponseBodyFraming::ContentLength(n))
    } else {
        Ok(ResponseBodyFraming::CloseDelimited)
    }
}

fn is_qdtext_byte(b: u8) -> bool {
    b == b'\t'
        || b == b' '
        || b == 0x21
        || (0x23..=0x5B).contains(&b)
        || (0x5D..=0x7E).contains(&b)
        || b >= 0x80
}

fn skip_ows(bytes: &[u8], i: &mut usize) {
    while *i < bytes.len() && matches!(bytes[*i], b' ' | b'\t') {
        *i += 1;
    }
}

fn parse_chunk_size_line(line_bytes: &[u8]) -> Result<usize, InjectError> {
    let mut i = 0;
    // RFC 9112 §7.1.1: chunk-size = 1*HEXDIG
    let size_start = i;
    while i < line_bytes.len() && line_bytes[i].is_ascii_hexdigit() {
        i += 1;
    }
    if i == size_start {
        return Err(InjectError::InvalidChunkedBody(format!(
            "invalid chunk size: {:?}",
            String::from_utf8_lossy(line_bytes)
        )));
    }
    let size_str = std::str::from_utf8(&line_bytes[size_start..i])
        .map_err(|_| InjectError::InvalidChunkedBody("non-UTF-8 chunk size".to_string()))?;
    let size = usize::from_str_radix(size_str, 16).map_err(|_| {
        InjectError::InvalidChunkedBody(format!("chunk size overflow: {:?}", size_str))
    })?;

    // RFC 9112 §7.1.1:
    // chunk-ext      = *( BWS ";" BWS chunk-ext-name [ BWS "=" BWS chunk-ext-val ] )
    // chunk-ext-name = token
    // chunk-ext-val  = token / quoted-string
    skip_ows(line_bytes, &mut i);
    while i < line_bytes.len() {
        if line_bytes[i] != b';' {
            return Err(InjectError::InvalidChunkedBody(format!(
                "unexpected byte in chunk-size line: {:?}",
                String::from_utf8_lossy(line_bytes)
            )));
        }
        i += 1;
        skip_ows(line_bytes, &mut i);

        let name_start = i;
        while i < line_bytes.len() && is_http_token_byte(line_bytes[i]) {
            i += 1;
        }
        if i == name_start {
            return Err(InjectError::InvalidChunkedBody(
                "invalid chunk extension name".to_string(),
            ));
        }

        skip_ows(line_bytes, &mut i);
        if i < line_bytes.len() && line_bytes[i] == b'=' {
            i += 1;
            skip_ows(line_bytes, &mut i);
            if i < line_bytes.len() && line_bytes[i] == b'"' {
                // RFC 9110 §5.6.4: quoted-string = DQUOTE *( qdtext / quoted-pair ) DQUOTE
                i += 1;
                let mut closed = false;
                while i < line_bytes.len() {
                    let b = line_bytes[i];
                    if b == b'"' {
                        i += 1;
                        closed = true;
                        break;
                    } else if b == b'\\' {
                        i += 1;
                        if i >= line_bytes.len() || !is_valid_field_value_byte(line_bytes[i]) {
                            return Err(InjectError::InvalidChunkedBody(
                                "invalid escape in quoted chunk extension".to_string(),
                            ));
                        }
                        i += 1;
                    } else if is_qdtext_byte(b) {
                        i += 1;
                    } else {
                        return Err(InjectError::InvalidChunkedBody(
                            "invalid byte in quoted chunk extension".to_string(),
                        ));
                    }
                }
                if !closed {
                    return Err(InjectError::InvalidChunkedBody(
                        "unterminated quoted chunk extension".to_string(),
                    ));
                }
            } else {
                let val_start = i;
                while i < line_bytes.len() && is_http_token_byte(line_bytes[i]) {
                    i += 1;
                }
                if i == val_start {
                    return Err(InjectError::InvalidChunkedBody(
                        "invalid chunk extension value".to_string(),
                    ));
                }
            }
            skip_ows(line_bytes, &mut i);
        }
    }

    Ok(size)
}

fn is_http_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn is_valid_field_value_byte(b: u8) -> bool {
    b == b'\t' || (0x20..=0x7E).contains(&b) || b >= 0x80
}

fn validate_trailer_line(line: &[u8]) -> Result<&[u8], InjectError> {
    let Some(colon) = line.iter().position(|&b| b == b':') else {
        return Err(InjectError::InvalidChunkedBody(
            "malformed chunk trailer: missing colon".to_string(),
        ));
    };
    let name = &line[..colon];
    let value = &line[colon + 1..];
    if name.is_empty() || !name.iter().all(|&b| is_http_token_byte(b)) {
        return Err(InjectError::InvalidChunkedBody(
            "malformed chunk trailer: invalid field name".to_string(),
        ));
    }
    if !value.iter().all(|&b| is_valid_field_value_byte(b)) {
        return Err(InjectError::InvalidChunkedBody(
            "malformed chunk trailer: invalid control byte in field value".to_string(),
        ));
    }
    Ok(name)
}

/// Find the offset of `\r\n` across the logical concatenation `buf ++ input`,
/// assuming `buf` itself does not already contain `\r\n`.
fn find_crlf_split(buf: &[u8], input: &[u8]) -> Option<usize> {
    if buf.ends_with(b"\r") && input.starts_with(b"\n") {
        return Some(buf.len() - 1);
    }
    find_subsequence(input, b"\r\n").map(|p| buf.len() + p)
}

/// Find the offset of `\r\n\r\n` across the logical concatenation `buf ++ input`,
/// assuming `buf` itself does not already contain `\r\n\r\n`.
fn find_crlfcrlf_split(buf: &[u8], input: &[u8]) -> Option<usize> {
    let blen = buf.len();
    if blen > 0 && !input.is_empty() {
        if blen >= 3 && &buf[blen - 3..] == b"\r\n\r" && input.starts_with(b"\n") {
            return Some(blen - 3);
        }
        if blen >= 2 && &buf[blen - 2..] == b"\r\n" && input.starts_with(b"\r\n") {
            return Some(blen - 2);
        }
        if buf[blen - 1] == b'\r' && input.starts_with(b"\n\r\n") {
            return Some(blen - 1);
        }
    }
    find_subsequence(input, b"\r\n\r\n").map(|p| blen + p)
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

// ═══════════════════════════════════════════════════════════════════════════
// HW-4: HTTP 428 Precondition Required — PresenceRequired challenge helper
// ═══════════════════════════════════════════════════════════════════════════

/// Build an HTTP 428 Precondition Required response telling the client
/// that a hardware-backed user-presence attestation is required before
/// the gateway will forward the request.
///
/// The response carries:
/// - `X-ZTLP-Presence-Required: 1;service=<fqdn>;min_assurance=<wire>;expires=<unix>`
///   — the challenge parameters (see
///   [`crate::agent::hardware_key::PresenceChallenge::to_presence_required_header`]).
/// - A minimal JSON body echoing the challenge so non-header-aware
///   clients can still parse it.
///
/// `challenge_json` is the serialized [`crate::agent::hardware_key::PresenceChallenge`];
/// `header_value` is the value for the `X-ZTLP-Presence-Required` header.
///
/// Returns the complete HTTP response (status line + headers + body).
#[cfg(feature = "tokio-runtime")]
pub fn presence_required_response(challenge_json: &str, header_value: &str) -> Vec<u8> {
    let body = format!(
        "{{\"error\":\"presence_required\",\"challenge\":{}}}",
        challenge_json
    );
    format!(
        "HTTP/1.1 428 Precondition Required\r\n\
         Content-Type: application/json\r\n\
         {}: {}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n\
         {}",
        crate::agent::hardware_key::PRESENCE_REQUIRED_HEADER,
        header_value,
        body.len(),
        body
    )
    .into_bytes()
}

/// Parse an `X-ZTLP-Presence-Attestation` header value from a client
/// request retrying a gated operation.
///
/// Returns the parsed [`crate::agent::hardware_key::AssuranceAttestation`]
/// when the header is present and well-formed, or `None` when absent or
/// malformed (the gateway then re-issues the challenge).
#[cfg(feature = "tokio-runtime")]
pub fn parse_presence_attestation_header(
    value: &str,
) -> Option<crate::agent::hardware_key::AssuranceAttestation> {
    // The header carries the wire-form attestation (hex-encoded canonical
    // payload + signature). See AssuranceAttestation::from_wire.
    crate::agent::hardware_key::AssuranceAttestation::from_wire(value).ok()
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
            crypto_suite: None,
            peer_pubkey: None,
            peer_p256_sec1: None,
            accept_unattested_presence: false,
            // D-7: live_proof_verified=true so "hardware" normalizes to "device-bound"
            // (the canonical Level 2 wire value). Existing tests are updated to expect
            // "device-bound" instead of the raw assurance spelling.
            live_proof_verified: true,
        }
    }

    #[test]
    fn test_inject_crypto_suite_when_set() {
        let raw_req = b"GET /admin HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let mut bundle = test_bundle("admin@example.com");
        bundle.crypto_suite = Some("hybrid-pq".to_string());
        let audience = "web.demo.ztlp";
        let timestamp = "2026-05-20T12:00:00Z";
        let hmac_key = b"secret";

        let modified = inject_headers(raw_req, &bundle, audience, timestamp, hmac_key).unwrap();
        let s = String::from_utf8(modified).unwrap();

        assert!(s.contains("X-ZTLP-Crypto-Suite: hybrid-pq"));
        assert!(s.contains("X-ZTLP-Signature: "));
    }

    #[test]
    fn test_inject_no_crypto_suite_when_none() {
        let raw_req = b"GET /admin HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let bundle = test_bundle("admin@example.com");
        let audience = "web.demo.ztlp";
        let timestamp = "2026-05-20T12:00:00Z";
        let hmac_key = b"secret";

        let modified = inject_headers(raw_req, &bundle, audience, timestamp, hmac_key).unwrap();
        let s = String::from_utf8(modified).unwrap();

        assert!(!s.contains("X-ZTLP-Crypto-Suite"));
        assert!(s.contains("X-ZTLP-Signature: "));
    }

    #[test]
    fn test_crypto_suite_signature_matches_none() {
        let raw_req = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let audience = "svc.ztlp";
        let timestamp = "2026-05-20T12:00:00Z";
        let hmac_key = b"secret";

        // Bundle with crypto_suite = None
        let bundle_none = test_bundle("test@example.com");
        let out_none =
            inject_headers(raw_req, &bundle_none, audience, timestamp, hmac_key).unwrap();
        let s_none = String::from_utf8(out_none).unwrap();

        // Bundle with crypto_suite = Some("hybrid-pq")
        let mut bundle_pq = test_bundle("test@example.com");
        bundle_pq.crypto_suite = Some("hybrid-pq".to_string());
        let out_pq = inject_headers(raw_req, &bundle_pq, audience, timestamp, hmac_key).unwrap();
        let s_pq = String::from_utf8(out_pq).unwrap();

        // Signature must be identical (crypto_suite is NOT signed)
        let sig_none = s_none
            .lines()
            .find(|l| l.starts_with("X-ZTLP-Signature:"))
            .unwrap();
        let sig_pq = s_pq
            .lines()
            .find(|l| l.starts_with("X-ZTLP-Signature:"))
            .unwrap();
        assert_eq!(sig_none, sig_pq);

        // Crypto suite header present only in PQ variant
        assert!(s_pq.contains("X-ZTLP-Crypto-Suite: hybrid-pq"));
        assert!(!s_none.contains("X-ZTLP-Crypto-Suite"));
    }

    #[test]
    fn test_crypto_suite_spoof_stripped_when_none() {
        let raw_req = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-ZTLP-Crypto-Suite: fake\r\n\r\n";
        let bundle = test_bundle("test@example.com");
        let out = inject_headers(raw_req, &bundle, "svc.ztlp", "t", b"k").unwrap();
        let s = String::from_utf8(out).unwrap();
        assert!(!s.contains("fake"));
        assert!(!s.contains("X-ZTLP-Crypto-Suite"));
    }

    #[test]
    fn test_crypto_suite_spoof_replaced_when_some() {
        let raw_req = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-ZTLP-Crypto-Suite: fake\r\n\r\n";
        let mut bundle = test_bundle("test@example.com");
        bundle.crypto_suite = Some("classic".to_string());
        let out = inject_headers(raw_req, &bundle, "svc.ztlp", "t", b"k").unwrap();
        let s = String::from_utf8(out).unwrap();
        assert!(!s.contains("fake"));
        assert!(s.contains("X-ZTLP-Crypto-Suite: classic"));
    }

    #[test]
    fn test_crypto_suite_crlf_injection_stripped() {
        let raw_req = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let mut bundle = test_bundle("test@example.com");
        bundle.crypto_suite = Some("evil\r\nX-Injected: header".to_string());
        let out = inject_headers(raw_req, &bundle, "svc.ztlp", "t", b"k").unwrap();
        let s = String::from_utf8(out).unwrap();
        // CRLF stripped, so only "evilX-Injected: header" remains (on one line)
        assert!(s.contains("X-ZTLP-Crypto-Suite: evilX-Injected: header"));
        // The injected header line should NOT create a second header line.
        // Count header lines starting with "X-Injected:" — should be 0 (only the
        // concatenated value inside X-ZTLP-Crypto-Suite).
        let injected_count = s.lines().filter(|l| l.starts_with("X-Injected:")).count();
        assert_eq!(
            injected_count, 0,
            "CRLF injection created a second header line"
        );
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
        // D-7: "hardware" + live_proof_verified=true normalizes to "device-bound"
        assert!(modified_str.contains("X-ZTLP-Assurance: device-bound"));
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
        // D-7: "hardware" + live_proof_verified=true normalizes to "device-bound"
        let expected_canonical = "x-ztlp-admin-email:ops@techrockstars.com\n\
             x-ztlp-assurance:device-bound\n\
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

    // ── CodeRabbit #151 regression tests (#13-#16) ──────────────────────

    #[test]
    fn test_chunk_size_line_at_max_len_split_crlf() {
        let key = b"supersecretkey";
        let mut inj = RequestInjector::new(test_bundle("real@example.com"), "svc.ztlp", key);

        let headers =
            b"POST /u HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n";
        let _ = inj.feed(headers, "t").unwrap();

        // Exact MAX_CHUNK_LINE_LEN bytes ("1;" + 'a' * (MAX_CHUNK_LINE_LEN - 2))
        // followed by a split CRLF where '\r' arrives in the first feed and '\n' in the next.
        let mut part1 = Vec::with_capacity(MAX_CHUNK_LINE_LEN + 1);
        part1.extend_from_slice(b"1;");
        part1.extend(std::iter::repeat(b'a').take(MAX_CHUNK_LINE_LEN - 2));
        assert_eq!(part1.len(), MAX_CHUNK_LINE_LEN);
        part1.push(b'\r');

        let out1 = inj
            .feed(&part1, "t")
            .expect("exact MAX_CHUNK_LINE_LEN + trailing CR must not fail before LF");
        assert!(out1.is_empty());

        let out2 = inj
            .feed(b"\nx\r\n0\r\n\r\n", "t")
            .expect("completing LF for MAX_CHUNK_LINE_LEN chunk line must succeed");
        assert!(out2.ends_with(b"\r\nx\r\n0\r\n\r\n"));

        // Over MAX_CHUNK_LINE_LEN by 1 byte with split CRLF must still fail closed.
        let mut inj2 = RequestInjector::new(test_bundle("real@example.com"), "svc.ztlp", key);
        let _ = inj2.feed(headers, "t").unwrap();
        let mut too_long = Vec::with_capacity(MAX_CHUNK_LINE_LEN + 2);
        too_long.extend_from_slice(b"1;");
        too_long.extend(std::iter::repeat(b'a').take(MAX_CHUNK_LINE_LEN - 1));
        assert_eq!(too_long.len(), MAX_CHUNK_LINE_LEN + 1);
        too_long.push(b'\r');
        let err = inj2.feed(&too_long, "t").unwrap_err();
        assert!(matches!(err, InjectError::InvalidChunkedBody(_)));
    }

    #[test]
    fn test_many_small_chunks_in_single_frame_no_recursion_blowup() {
        // Run on a modest stack (512 KiB) so any per-chunk recursion overflows immediately.
        let handle = std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(|| {
                let key = b"supersecretkey";
                let mut inj =
                    RequestInjector::new(test_bundle("real@example.com"), "svc.ztlp", key);

                let mut stream = Vec::with_capacity(64 * 1024);
                stream.extend_from_slice(
                    b"POST /u HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n",
                );
                // 6,000 tiny 1-byte chunks in a single frame (~36 KiB).
                for _ in 0..6_000 {
                    stream.extend_from_slice(b"1\r\na\r\n");
                }
                stream.extend_from_slice(b"0\r\n\r\n");
                stream.extend_from_slice(
                    b"GET /after HTTP/1.1\r\nHost: example.com\r\nX-ZTLP-Admin-Email: evil@example.com\r\n\r\n",
                );

                let out = inj.feed(&stream, "2026-05-20T12:00:00Z").unwrap();
                let s = String::from_utf8_lossy(&out);
                assert!(!s.contains("evil@example.com"));
                assert_eq!(s.matches("X-ZTLP-Signature: ").count(), 2);
            })
            .unwrap();
        handle
            .join()
            .expect("chunked feed must not overflow stack on thousands of small chunks");
    }

    #[test]
    fn test_malformed_chunk_trailer_fails_closed() {
        let key = b"supersecretkey";
        let malformed_cases: &[&[u8]] = &[
            // Missing colon
            b"POST /u HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nNotAHeaderLine\r\n\r\n",
            // Empty field name
            b"POST /u HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n: value\r\n\r\n",
            // Space in field name (invalid RFC 7230 token)
            b"POST /u HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nBad Name: value\r\n\r\n",
            // Disallowed control byte in value (0x01)
            b"POST /u HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Good: val\x01ue\r\n\r\n",
            // Forged X-ZTLP-* prefix without colon must still fail closed
            b"POST /u HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-ZTLP-NoColon\r\n\r\n",
        ];

        for raw in malformed_cases {
            let mut inj = RequestInjector::new(test_bundle("real@example.com"), "svc.ztlp", key);
            let err = inj.feed(raw, "t").unwrap_err();
            assert!(
                matches!(err, InjectError::InvalidChunkedBody(_)),
                "expected InvalidChunkedBody for {:?}, got: {:?}",
                String::from_utf8_lossy(raw),
                err
            );
        }
    }

    #[test]
    fn test_chunked_upgrade_request_transitions_to_awaiting_upgrade() {
        let key = b"supersecretkey";
        let flag = Arc::new(AtomicBool::new(false));
        let mut inj = RequestInjector::with_upgrade_flag(
            test_bundle("real@example.com"),
            "svc.ztlp",
            key,
            Arc::clone(&flag),
        );

        let req = b"POST /ws HTTP/1.1\r\n\
                    Host: example.com\r\n\
                    Connection: Upgrade\r\n\
                    Upgrade: websocket\r\n\
                    Transfer-Encoding: chunked\r\n\
                    \r\n\
                    4\r\ninit\r\n\
                    0\r\n\
                    \r\n";
        let out1 = inj.feed(req, "t1").unwrap();
        let s1 = String::from_utf8_lossy(&out1);
        assert!(s1.contains("X-ZTLP-Signature: "));
        assert!(s1.ends_with("4\r\ninit\r\n0\r\n\r\n"));

        // Backend confirms 101 Switching Protocols after consuming the chunked body.
        flag.store(true, Ordering::Release);

        // Next bytes are raw WebSocket protocol traffic and must pass through untouched.
        let ws_frame = b"\x81\x05hello";
        let out2 = inj.feed(ws_frame, "t2").unwrap();
        assert_eq!(&out2[..], ws_frame);
    }

    // ── CodeRabbit #151 regression tests (#10 & #11: ResponseUpgradeObserver) ─

    #[test]
    fn test_response_observer_keepalive_200_then_101_upgrade() {
        let key = b"supersecretkey";
        let (mut inj, mut obs) = RequestInjector::with_response_observer(
            test_bundle("real@example.com"),
            "svc.ztlp",
            key,
        );

        // 1. Keep-alive GET -> 200 OK with Content-Length
        let _ = inj
            .feed(b"GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n", "t1")
            .unwrap();
        obs.feed(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
        assert!(!obs.is_upgraded());

        // 2. Keep-alive GET -> 200 OK with Transfer-Encoding: chunked
        let _ = inj
            .feed(b"GET /b HTTP/1.1\r\nHost: example.com\r\n\r\n", "t2")
            .unwrap();
        obs.feed(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n");
        assert!(!obs.is_upgraded());

        // 3. Keep-alive GET -> 204 No Content (bodyless)
        let _ = inj
            .feed(b"GET /c HTTP/1.1\r\nHost: example.com\r\n\r\n", "t3")
            .unwrap();
        obs.feed(b"HTTP/1.1 204 No Content\r\n\r\n");
        assert!(!obs.is_upgraded());

        // 4. Keep-alive WebSocket upgrade -> interim 100 Continue, then 101 Switching Protocols
        let _ = inj
            .feed(
                b"GET /ws HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
                "t4",
            )
            .unwrap();
        obs.feed(b"HTTP/1.1 100 Continue\r\n\r\n");
        assert!(!obs.is_upgraded());
        obs.feed(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        );
        assert!(obs.is_upgraded());

        // Raw WebSocket binary frame now passes through untouched!
        let ws_frame = b"\x81\x05hello";
        let out = inj.feed(ws_frame, "t5").unwrap();
        assert_eq!(&out[..], ws_frame);
    }

    #[test]
    fn test_response_observer_waits_for_complete_101_head() {
        let key = b"supersecretkey";
        let (mut inj, mut obs) = RequestInjector::with_response_observer(
            test_bundle("real@example.com"),
            "svc.ztlp",
            key,
        );

        let _ = inj
            .feed(
                b"GET /ws HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
                "t1",
            )
            .unwrap();

        // Feed >13 bytes (the full status line and a header), but NOT the final \r\n\r\n.
        obs.feed(b"HTTP/1.1 101 Switching Protocols\r\n");
        assert!(
            !obs.is_upgraded(),
            "must NOT set upgraded_101 after status line alone"
        );
        obs.feed(b"Upgrade: websocket\r\nConnection: Upgrade\r\n");
        assert!(
            !obs.is_upgraded(),
            "must NOT set upgraded_101 before terminating CRLF"
        );

        // Complete the response head with the final \r\n (split byte-by-byte).
        obs.feed(b"\r");
        assert!(!obs.is_upgraded());
        obs.feed(b"\n");
        assert!(
            obs.is_upgraded(),
            "must set upgraded_101 once complete 101 head arrives"
        );

        let ws_frame = b"\x81\x02hi";
        assert_eq!(&inj.feed(ws_frame, "t2").unwrap()[..], ws_frame);
    }

    #[test]
    fn test_response_observer_ignores_unsolicited_101_without_upgrade_request() {
        let key = b"supersecretkey";
        let (mut inj, mut obs) = RequestInjector::with_response_observer(
            test_bundle("real@example.com"),
            "svc.ztlp",
            key,
        );

        // Ordinary GET without Upgrade header.
        let _ = inj
            .feed(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n", "t1")
            .unwrap();
        // Backend unexpectedly sends 101 -> MUST NOT enable passthrough.
        obs.feed(b"HTTP/1.1 101 Switching Protocols\r\n\r\n");
        assert!(!obs.is_upgraded());

        // Subsequent request is still stripped & signed.
        let out = inj
            .feed(
                b"GET /admin HTTP/1.1\r\nHost: example.com\r\nX-ZTLP-Admin-Email: evil@example.com\r\n\r\n",
                "t2",
            )
            .unwrap();
        let s = String::from_utf8_lossy(&out);
        assert!(!s.contains("evil@example.com"));
        assert!(s.contains("X-ZTLP-Admin-Email: real@example.com"));
    }

    #[test]
    fn test_response_observer_head_request_bodyless_then_101() {
        let key = b"supersecretkey";
        let (mut inj, mut obs) = RequestInjector::with_response_observer(
            test_bundle("real@example.com"),
            "svc.ztlp",
            key,
        );

        // HEAD request gets 200 OK with Content-Length: 9999 but NO body.
        let _ = inj
            .feed(b"HEAD /file HTTP/1.1\r\nHost: example.com\r\n\r\n", "t1")
            .unwrap();
        obs.feed(b"HTTP/1.1 200 OK\r\nContent-Length: 9999\r\n\r\n");
        assert!(!obs.is_upgraded());

        // Follow-up Upgrade request + 101 must still be observed in sync.
        let _ = inj
            .feed(
                b"GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n\r\n",
                "t2",
            )
            .unwrap();
        obs.feed(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        );
        assert!(obs.is_upgraded());
    }

    #[test]
    fn test_response_observer_rejected_upgrade_then_confirmed_upgrade() {
        let key = b"supersecretkey";
        let (mut inj, mut obs) = RequestInjector::with_response_observer(
            test_bundle("real@example.com"),
            "svc.ztlp",
            key,
        );

        // First upgrade request rejected with 200 OK.
        let _ = inj
            .feed(
                b"GET /ws1 HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n\r\n",
                "t1",
            )
            .unwrap();
        obs.feed(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nno");
        assert!(!obs.is_upgraded());

        // Second upgrade request on same connection succeeds with 101.
        let out2 = inj
            .feed(
                b"GET /ws2 HTTP/1.1\r\nHost: example.com\r\nX-ZTLP-Admin-Email: evil@example.com\r\nUpgrade: websocket\r\n\r\n",
                "t2",
            )
            .unwrap();
        let s2 = String::from_utf8_lossy(&out2);
        assert!(!s2.contains("evil@example.com"));
        assert!(s2.contains("X-ZTLP-Admin-Email: real@example.com"));

        obs.feed(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        );
        assert!(obs.is_upgraded());
        let ws_frame = b"\x81\x03yes";
        assert_eq!(&inj.feed(ws_frame, "t3").unwrap()[..], ws_frame);
    }

    // ── CodeRabbit #151 round-2 regression tests (#7, #8, #9, #10) ──────

    #[test]
    fn test_response_observer_101_without_upgrade_header_rejected() {
        let key = b"supersecretkey";
        let (mut inj, mut obs) = RequestInjector::with_response_observer(
            test_bundle("real@example.com"),
            "svc.ztlp",
            key,
        );

        let _ = inj
            .feed(
                b"GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n\r\n",
                "t1",
            )
            .unwrap();

        // 101 without Upgrade header must NOT confirm passthrough.
        obs.feed(b"HTTP/1.1 101 Switching Protocols\r\n\r\n");
        assert!(!obs.is_upgraded());
        assert!(!is_switching_protocols_response(
            b"HTTP/1.1 101 Switching Protocols\r\n\r\n"
        ));

        // Subsequent request is still stripped and signed.
        let out = inj
            .feed(
                b"GET /admin HTTP/1.1\r\nHost: example.com\r\nX-ZTLP-Admin-Email: evil@example.com\r\n\r\n",
                "t2",
            )
            .unwrap();
        let s = String::from_utf8_lossy(&out);
        assert!(!s.contains("evil@example.com"));
        assert!(s.contains("X-ZTLP-Admin-Email: real@example.com"));
    }

    #[test]
    fn test_response_observer_101_mismatched_upgrade_protocol_rejected() {
        let key = b"supersecretkey";
        let (mut inj, mut obs) = RequestInjector::with_response_observer(
            test_bundle("real@example.com"),
            "svc.ztlp",
            key,
        );

        let _ = inj
            .feed(
                b"GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n\r\n",
                "t1",
            )
            .unwrap();

        // 101 with Upgrade: h2c when client offered Upgrade: websocket must NOT confirm passthrough.
        obs.feed(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\nConnection: Upgrade\r\n\r\n",
        );
        assert!(!obs.is_upgraded());

        // Subsequent request is still stripped and signed.
        let out = inj
            .feed(
                b"GET /admin HTTP/1.1\r\nHost: example.com\r\nX-ZTLP-Admin-Email: evil@example.com\r\n\r\n",
                "t2",
            )
            .unwrap();
        let s = String::from_utf8_lossy(&out);
        assert!(!s.contains("evil@example.com"));
        assert!(s.contains("X-ZTLP-Admin-Email: real@example.com"));
    }

    #[test]
    fn test_response_observer_101_matching_upgrade_protocol_case_insensitive() {
        let key = b"supersecretkey";
        let (mut inj, mut obs) = RequestInjector::with_response_observer(
            test_bundle("real@example.com"),
            "svc.ztlp",
            key,
        );

        let _ = inj
            .feed(
                b"GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n\r\n",
                "t1",
            )
            .unwrap();

        // 101 with Upgrade: WebSocket matches client's Upgrade: websocket case-insensitively.
        obs.feed(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: WebSocket\r\nConnection: Upgrade\r\n\r\n",
        );
        assert!(obs.is_upgraded());

        let ws_frame = b"\x81\x05hello";
        assert_eq!(&inj.feed(ws_frame, "t2").unwrap()[..], ws_frame);
    }

    #[test]
    fn test_response_observer_lowercase_head_not_treated_as_bodyless() {
        let key = b"supersecretkey";
        let (mut inj, mut obs) = RequestInjector::with_response_observer(
            test_bundle("real@example.com"),
            "svc.ztlp",
            key,
        );

        // Lowercase "head" is NOT RFC 9110 "HEAD"; a 501 response with a body
        // must have its body consumed rather than parsed as the next response head.
        let _ = inj
            .feed(b"head / HTTP/1.1\r\nHost: example.com\r\n\r\n", "t1")
            .unwrap();
        obs.feed(b"HTTP/1.1 501 Not Implemented\r\nContent-Length: 15\r\n\r\nnot implemented");
        assert!(!obs.is_upgraded());

        // Follow-up valid Upgrade + 101 must still be observed in sync.
        let _ = inj
            .feed(
                b"GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n\r\n",
                "t2",
            )
            .unwrap();
        obs.feed(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        );
        assert!(obs.is_upgraded());
    }

    #[test]
    fn test_request_injector_pending_queue_full_fails_closed() {
        let key = b"supersecretkey";
        let (mut inj, _obs) = RequestInjector::with_response_observer(
            test_bundle("real@example.com"),
            "svc.ztlp",
            key,
        );

        let req = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        for _ in 0..4096 {
            let out = inj.feed(req, "t").unwrap();
            assert!(!out.is_empty());
        }

        // 4,097th pipelined request without responses must fail closed before forwarding.
        let err = inj.feed(req, "t").unwrap_err();
        assert!(
            matches!(err, InjectError::ParseError(_)),
            "expected ParseError when pending queue is full, got: {:?}",
            err
        );

        // Injector must now be in terminal Failed state.
        let err2 = inj.feed(req, "t").unwrap_err();
        assert_eq!(err2, InjectError::AlreadyFailed);
    }

    #[test]
    fn test_chunk_extensions_valid_and_malformed() {
        let key = b"supersecretkey";

        // Valid token and quoted chunk extensions (including escaped quote and semicolon in quotes).
        let mut inj = RequestInjector::new(test_bundle("real@example.com"), "svc.ztlp", key);
        let valid = b"POST /u HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n\
                      5;foo=bar;baz=\"a\\\"b\"\r\nhello\r\n\
                      0;flag;q=\"x;y\"\r\n\r\n\
                      GET /next HTTP/1.1\r\nHost: example.com\r\nX-ZTLP-Admin-Email: evil@example.com\r\n\r\n";
        let out = inj.feed(valid, "t").unwrap();
        let s = String::from_utf8_lossy(&out);
        assert!(s.contains("5;foo=bar;baz=\"a\\\"b\"\r\nhello\r\n0;flag;q=\"x;y\"\r\n\r\n"));
        assert!(!s.contains("evil@example.com"));
        assert!(s.contains("X-ZTLP-Admin-Email: real@example.com"));

        // Malformed chunk extensions must fail closed with InvalidChunkedBody.
        let malformed_cases: &[&[u8]] = &[
            // Unterminated quoted string
            b"POST /u HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=\"unterminated\r\nhello\r\n0\r\n\r\n",
            // Invalid extension name (space inside name)
            b"POST /u HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n5;bad name=val\r\nhello\r\n0\r\n\r\n",
            // Empty extension name
            b"POST /u HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n5;=val\r\nhello\r\n0\r\n\r\n",
            // Control byte inside quoted extension value
            b"POST /u HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=\"bad\x01ctl\"\r\nhello\r\n0\r\n\r\n",
            // Trailing escape before end of line in quoted string
            b"POST /u HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=\"abc\\\r\nhello\r\n0\r\n\r\n",
        ];

        for raw in malformed_cases {
            let mut inj = RequestInjector::new(test_bundle("real@example.com"), "svc.ztlp", key);
            let err = inj.feed(raw, "t").unwrap_err();
            assert!(
                matches!(err, InjectError::InvalidChunkedBody(_)),
                "expected InvalidChunkedBody for {:?}, got: {:?}",
                String::from_utf8_lossy(raw),
                err
            );
        }
    }

    // ── HW-1: X-ZTLP-Assurance header propagation + anti-spoofing ──────

    #[test]
    fn test_inject_headers_assurance_hardware() {
        // Bundle with hardware assurance (e.g., TPM, YubiKey)
        let bundle = IdentityBundle {
            owner_email: "admin@example.com".to_string(),
            device_name: "test-device.ztlp".to_string(),
            zone: "test.ztlp".to_string(),
            group: "admins@test.ztlp".to_string(),
            assurance: "tpm".to_string(), // from KeyAssurance::Tpm.as_wire_str()
            pubkey_fingerprint: "abcdef01".to_string(),
            crypto_suite: None,
            peer_pubkey: None,
            peer_p256_sec1: None,
            accept_unattested_presence: false,
            live_proof_verified: true, // Existing test expects tpm to pass through
        };
        let raw_req = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let audience = "svc.test.ztlp";
        let timestamp = "2026-12-22T12:00:00Z";
        let hmac_key = b"test-key";

        let out = inject_headers(raw_req, &bundle, audience, timestamp, hmac_key).unwrap();
        let s = String::from_utf8(out).unwrap();

        // The X-ZTLP-Assurance header MUST be injected with the bundle value.
        // D-7: "tpm" + live_proof_verified=true normalizes to "device-bound"
        assert!(s.contains("X-ZTLP-Assurance: device-bound\r\n"));
        // And the signature covers it (canonical string includes it).
        assert!(s.contains("X-ZTLP-Signature: "));
    }

    #[test]
    fn test_inject_headers_assurance_software() {
        // Bundle with software assurance (fallback).
        let bundle = IdentityBundle {
            owner_email: "user@example.com".to_string(),
            device_name: "laptop.ztlp".to_string(),
            zone: "home.ztlp".to_string(),
            group: "users@home.ztlp".to_string(),
            assurance: "software".to_string(),
            pubkey_fingerprint: "12345678".to_string(),
            crypto_suite: None,
            peer_pubkey: None,
            peer_p256_sec1: None,
            accept_unattested_presence: false,
            live_proof_verified: true, // software passes through regardless
        };
        let raw_req = b"POST /api HTTP/1.1\r\nHost: api.home.ztlp\r\nContent-Length: 0\r\n\r\n";
        let out = inject_headers(
            raw_req,
            &bundle,
            "api.home.ztlp",
            "2026-12-22T13:00:00Z",
            b"key",
        )
        .unwrap();
        let s = String::from_utf8(out).unwrap();
        assert!(s.contains("X-ZTLP-Assurance: software\r\n"));
    }

    #[test]
    fn test_inject_headers_strips_client_forged_assurance() {
        // Anti-spoofing: a client that forges X-ZTLP-Assurance in its request
        // MUST have it stripped; only the NS-resolved bundle assurance is used.
        let bundle = IdentityBundle {
            owner_email: "real@example.com".to_string(),
            device_name: "real.ztlp".to_string(),
            zone: "prod.ztlp".to_string(),
            group: "staff@prod.ztlp".to_string(),
            assurance: "secure_enclave".to_string(),
            pubkey_fingerprint: "deadbeef".to_string(),
            crypto_suite: None,
            peer_pubkey: None,
            peer_p256_sec1: None,
            accept_unattested_presence: false,
            live_proof_verified: true, // Existing test expects secure_enclave to pass through
        };
        // Client forges X-ZTLP-Assurance: tpm (or any value).
        let raw_req = b"GET /admin HTTP/1.1\r\n\
                        Host: admin.prod.ztlp\r\n\
                        X-ZTLP-Assurance: tpm\r\n\
                        X-ZTLP-Admin-Email: fake@example.com\r\n\
                        \r\n";
        let out = inject_headers(
            raw_req,
            &bundle,
            "admin.prod.ztlp",
            "2026-12-22T14:00:00Z",
            b"secret",
        )
        .unwrap();
        let s = String::from_utf8(out).unwrap();

        // The forged headers MUST be gone.
        assert!(!s.contains("fake@example.com"));
        // D-7: "secure_enclave" + live_proof_verified=true normalizes to "device-bound"
        // The injected assurance is the bundle's (normalized to device-bound), NOT the client's (tpm).
        assert!(s.contains("X-ZTLP-Assurance: device-bound\r\n"));
        // And there's only ONE X-ZTLP-Assurance header (no duplicate from forgery).
        assert_eq!(s.matches("X-ZTLP-Assurance: ").count(), 1);
    }

    #[test]
    fn test_inject_headers_assurance_case_insensitive_forgery() {
        // Header names are case-insensitive per RFC 7230; a client sending
        // "x-ztlp-assurance" (lowercase) must also be stripped.
        let bundle = IdentityBundle {
            owner_email: "ops@example.com".to_string(),
            device_name: "server.ztlp".to_string(),
            zone: "corp.ztlp".to_string(),
            group: "ops@corp.ztlp".to_string(),
            assurance: "yubikey".to_string(),
            pubkey_fingerprint: "cafe".to_string(),
            crypto_suite: None,
            peer_pubkey: None,
            peer_p256_sec1: None,
            accept_unattested_presence: false,
            live_proof_verified: true, // Existing test expects yubikey to pass through
        };
        let raw_req = b"GET / HTTP/1.1\r\n\
                        Host: svc.corp.ztlp\r\n\
                        x-ztlp-assurance: software\r\n\
                        \r\n";
        let out = inject_headers(
            raw_req,
            &bundle,
            "svc.corp.ztlp",
            "2026-12-22T15:00:00Z",
            b"k",
        )
        .unwrap();
        let s = String::from_utf8(out).unwrap();
        // The lowercase forged header is stripped (case-insensitive prefix match).
        // Only the injected one remains.
        assert_eq!(s.matches("X-ZTLP-Assurance: ").count(), 1);
        // D-7: "yubikey" is NOT a Level 2 claim (not in the match list), so it passes through unchanged
        assert!(s.contains("X-ZTLP-Assurance: yubikey\r\n"));
        assert!(!s.contains("x-ztlp-assurance: software"));
    }

    #[test]
    fn test_inject_headers_assurance_empty_string() {
        // Edge case: bundle.assurance is "" (unknown/legacy device).
        // The header is still injected with empty value, signed.
        let bundle = IdentityBundle {
            owner_email: "legacy@example.com".to_string(),
            device_name: "old-device.ztlp".to_string(),
            zone: "legacy.ztlp".to_string(),
            group: "legacy@legacy.ztlp".to_string(),
            assurance: "".to_string(),
            pubkey_fingerprint: "00".to_string(),
            crypto_suite: None,
            peer_pubkey: None,
            peer_p256_sec1: None,
            accept_unattested_presence: false,
            live_proof_verified: true, // empty assurance passes through
        };
        let raw_req = b"GET / HTTP/1.1\r\nHost: legacy.ztlp\r\n\r\n";
        let out = inject_headers(
            raw_req,
            &bundle,
            "legacy.ztlp",
            "2026-12-22T16:00:00Z",
            b"key",
        )
        .unwrap();
        let s = String::from_utf8(out).unwrap();
        // Empty assurance value is still injected (backward compat).
        assert!(s.contains("X-ZTLP-Assurance: \r\n") || s.contains("X-ZTLP-Assurance:\r\n"));
        assert!(s.contains("X-ZTLP-Signature: "));
    }

    // ── HW-6: assurance wire normalization ─────────────────────────────

    #[test]
    fn hw6_normalize_assurance_wire_canonical_passes_through() {
        for v in [
            "software",
            "tpm",
            "secure_enclave",
            "yubikey",
            "fido2",
            "secure-enclave", // legacy alias -> canonical spelling
        ] {
            let got = normalize_assurance_wire(v);
            let expected = if v == "secure-enclave" {
                "secure_enclave".to_string()
            } else {
                v.to_string()
            };
            assert_eq!(
                got, expected,
                "canonical value {v} must normalize to {expected}"
            );
        }
    }

    #[test]
    fn hw6_normalize_assurance_wire_numeric_levels() {
        assert_eq!(normalize_assurance_wire("1"), "software");
        assert_eq!(normalize_assurance_wire("2"), "tpm");
        assert_eq!(normalize_assurance_wire("3"), "tpm");
        assert_eq!(normalize_assurance_wire("4"), "yubikey");
        // Out-of-range numerics are unknown, never fabricated.
        assert_eq!(normalize_assurance_wire("0"), "unknown");
        assert_eq!(normalize_assurance_wire("5"), "unknown");
        assert_eq!(normalize_assurance_wire("99"), "unknown");
    }

    #[test]
    fn hw6_normalize_assurance_wire_legacy_coarse_values_pass_through() {
        // Older device records carry the coarse vocabulary; backends that
        // switched on it must keep working.
        assert_eq!(normalize_assurance_wire("hardware"), "hardware");
        assert_eq!(normalize_assurance_wire("software"), "software");
        assert_eq!(normalize_assurance_wire("unknown"), "unknown");
        // Garbage is unknown, never a fabricated level.
        assert_eq!(normalize_assurance_wire("garbage"), "unknown");
        assert_eq!(normalize_assurance_wire(""), "unknown");
        assert_eq!(normalize_assurance_wire("  tpm  "), "tpm");
    }

    #[test]
    fn hw6_normalize_bundle_assurance_in_place() {
        let mut bundle = IdentityBundle {
            owner_email: "a@example.com".to_string(),
            device_name: "d.ztlp".to_string(),
            zone: "z.ztlp".to_string(),
            group: String::new(),
            assurance: "2".to_string(),
            pubkey_fingerprint: "ab".to_string(),
            crypto_suite: None,
            peer_pubkey: None,
            peer_p256_sec1: None,
            accept_unattested_presence: false,
            live_proof_verified: true,
        };
        normalize_bundle_assurance(&mut bundle);
        assert_eq!(bundle.assurance, "tpm");

        // Idempotent: normalizing an already-canonical value is a no-op.
        normalize_bundle_assurance(&mut bundle);
        assert_eq!(bundle.assurance, "tpm");
    }

    #[test]
    fn hw6_normalized_assurance_still_signs_cleanly_8field_contract() {
        // The 8-field HMAC contract must be untouched: a bundle whose
        // assurance was normalized injects + signs exactly like any other.
        let mut bundle = IdentityBundle {
            owner_email: "u@example.com".to_string(),
            device_name: "hw.ztlp".to_string(),
            zone: "z.ztlp".to_string(),
            group: "g@z.ztlp".to_string(),
            assurance: "secure-enclave".to_string(), // legacy alias
            pubkey_fingerprint: "cd".to_string(),
            crypto_suite: None,
            peer_pubkey: None,
            peer_p256_sec1: None,
            accept_unattested_presence: false,
            live_proof_verified: true, // Existing test expects secure-enclave to pass through (after normalize)
        };
        normalize_bundle_assurance(&mut bundle);
        assert_eq!(bundle.assurance, "secure_enclave");

        let raw_req = b"GET / HTTP/1.1\r\nHost: hw.ztlp\r\n\r\n";
        let out = inject_headers(
            raw_req,
            &bundle,
            "hw.ztlp",
            "2026-12-24T00:00:00Z",
            b"hw6-key",
        )
        .expect("injection must succeed");
        let s = String::from_utf8(out).unwrap();
        // D-7: "secure_enclave" (after normalize_bundle_assurance) + live_proof_verified=true
        // normalizes to "device-bound"
        assert!(s.contains("X-ZTLP-Assurance: device-bound\r\n"));
        assert!(s.contains("X-ZTLP-Signature: "));
        // Exactly one assurance header (no duplicates from normalization).
        assert_eq!(s.matches("X-ZTLP-Assurance: ").count(), 1);
    }

    #[test]
    fn test_request_injector_assurance_persists_across_keepalive() {
        // Streaming injector: assurance header is injected on EVERY request
        // on a keep-alive connection, not just the first.
        let key = b"supersecret";
        let mut inj = RequestInjector::new(test_bundle("user@example.com"), "svc.ztlp", key);

        // First request.
        let out1 = inj
            .feed(b"GET /first HTTP/1.1\r\nHost: example.com\r\n\r\n", "t1")
            .unwrap();
        let s1 = String::from_utf8_lossy(&out1);
        // D-7: "hardware" + live_proof_verified=true normalizes to "device-bound"
        assert!(s1.contains("X-ZTLP-Assurance: device-bound\r\n"));

        // Second request (keep-alive).
        let out2 = inj
            .feed(b"GET /second HTTP/1.1\r\nHost: example.com\r\n\r\n", "t2")
            .unwrap();
        let s2 = String::from_utf8_lossy(&out2);
        assert!(s2.contains("X-ZTLP-Assurance: device-bound\r\n"));

        // Both have signatures.
        assert_eq!(s1.matches("X-ZTLP-Signature: ").count(), 1);
        assert_eq!(s2.matches("X-ZTLP-Signature: ").count(), 1);
    }

    #[test]
    fn test_canonical_string_includes_assurance() {
        // BDD: the canonical HMAC string includes x-ztlp-assurance in its
        // sorted field list. This locks the contract for downstream verifiers.
        let bundle = IdentityBundle {
            owner_email: "test@example.com".to_string(),
            device_name: "dev.ztlp".to_string(),
            zone: "test.ztlp".to_string(),
            group: "testers@test.ztlp".to_string(),
            assurance: "fido2".to_string(),
            pubkey_fingerprint: "ff".to_string(),
            crypto_suite: None,
            peer_pubkey: None,
            peer_p256_sec1: None,
            accept_unattested_presence: false,
            live_proof_verified: true, // Existing test expects fido2 to pass through
        };
        let raw_req = b"GET / HTTP/1.1\r\nHost: h\r\n\r\n";
        let audience = "h";
        let timestamp = "2026-12-22T17:00:00Z";
        let hmac_key = b"key";

        // Expected canonical string (8 fields, sorted, joined by \n):
        let expected_canonical = "x-ztlp-admin-email:test@example.com\n\
             x-ztlp-assurance:fido2\n\
             x-ztlp-audience:h\n\
             x-ztlp-authenticated:1\n\
             x-ztlp-device-name:dev.ztlp\n\
             x-ztlp-group:testers@test.ztlp\n\
             x-ztlp-timestamp:2026-12-22T17:00:00Z\n\
             x-ztlp-zone:test.ztlp";

        let mut mac = HmacSha256::new_from_slice(hmac_key).unwrap();
        mac.update(expected_canonical.as_bytes());
        let expected_sig = hex::encode(mac.finalize().into_bytes());

        let out = inject_headers(raw_req, &bundle, audience, timestamp, hmac_key).unwrap();
        let s = String::from_utf8(out).unwrap();

        assert!(
            s.contains(&format!("X-ZTLP-Signature: {}\r\n", expected_sig)),
            "canonical string must include x-ztlp-assurance; got:\n{}",
            s
        );
    }

    // ── HW-4: HTTP 428 PresenceRequired helper ────────────────────────

    #[test]
    fn presence_required_response_is_wellformed_428() {
        use crate::agent::hardware_key::{KeyAssurance, PresenceChallenge};
        let ch = PresenceChallenge {
            nonce: vec![1, 2, 3, 4],
            service: "app.example.ztlp".to_string(),
            min_assurance: KeyAssurance::Tpm,
            issued_at: 1_700_000_000,
            expires_at: 1_700_000_300,
        };
        let json = ch.to_json().unwrap();
        let header = ch.to_presence_required_header();
        let resp = presence_required_response(&json, &header);
        let s = String::from_utf8(resp).unwrap();

        // Status line.
        assert!(s.starts_with("HTTP/1.1 428 Precondition Required\r\n"));
        // Challenge header.
        assert!(s.contains("X-ZTLP-Presence-Required: 1;service=app.example.ztlp;min_assurance=tpm;expires=1700000300\r\n"));
        // JSON body echoes the challenge.
        assert!(s.contains("\"error\":\"presence_required\""));
        assert!(s.contains("\"service\":\"app.example.ztlp\""));
        // Content-Length is correct.
        let body_start = s.find("\r\n\r\n").unwrap() + 4;
        let declared_len: usize = s
            .lines()
            .find(|l| l.starts_with("Content-Length:"))
            .unwrap()
            .split(':')
            .nth(1)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(declared_len, s[body_start..].len());
    }

    #[test]
    fn presence_required_response_unavailable_variant() {
        let resp = presence_required_response("null", "unavailable");
        let s = String::from_utf8(resp).unwrap();
        assert!(s.starts_with("HTTP/1.1 428 Precondition Required\r\n"));
        assert!(s.contains("X-ZTLP-Presence-Required: unavailable\r\n"));
    }

    #[test]
    fn parse_presence_attestation_header_round_trip() {
        use crate::agent::hardware_key::{AssuranceAttestation, KeyAssurance, SoftwareKeyHandle};
        let handle = SoftwareKeyHandle::new(&[77u8; 32]);
        let att = AssuranceAttestation::mint(&handle, 1_700_000_000, vec![9, 8, 7]).unwrap();
        let wire = att.to_wire();
        let parsed = parse_presence_attestation_header(&wire).expect("valid wire form parses");
        assert_eq!(parsed, att);
        // Garbage does not parse (gateway re-issues the challenge).
        assert!(parse_presence_attestation_header("not-hex").is_none());
        assert!(parse_presence_attestation_header("").is_none());
    }

    // ── HW-4 CodeRabbit #3: Presence challenge integration test ───────

    #[test]
    fn presence_required_response_wellformed_with_challenge_json() {
        use crate::agent::hardware_key::{KeyAssurance, PresenceChallenge};
        let ch = PresenceChallenge {
            nonce: vec![1, 2, 3, 4],
            service: "gateway.example.ztlp".to_string(),
            min_assurance: KeyAssurance::Tpm,
            issued_at: 1_700_000_000,
            expires_at: 1_700_000_300,
        };
        let json = ch.to_json().unwrap();
        let header = ch.to_presence_required_header();
        let resp = presence_required_response(&json, &header);
        let s = String::from_utf8(resp).unwrap();

        // Must be a valid 428 response.
        assert!(s.starts_with("HTTP/1.1 428 Precondition Required\r\n"));
        assert!(s.contains("X-ZTLP-Presence-Required: "));
        assert!(s.contains("min_assurance=tpm"));
        assert!(s.contains("\"error\":\"presence_required\""));
        // Content-Length matches body length.
        let body_start = s.find("\r\n\r\n").unwrap() + 4;
        let declared_len: usize = s
            .lines()
            .find(|l| l.starts_with("Content-Length:"))
            .unwrap()
            .split(':')
            .nth(1)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(declared_len, s[body_start..].len());
    }

    #[test]
    fn presence_attestation_header_verification_flow() {
        use crate::agent::hardware_key::{
            verify_presence_for_service, AssuranceAttestation, KeyAssurance, PresenceChallenge,
            SoftwareKeyHandle, ZtlpKeyHandle,
        };
        // Gateway issues a challenge.
        let ch = PresenceChallenge {
            nonce: vec![9, 9, 9],
            service: "gateway.test.ztlp".to_string(),
            min_assurance: KeyAssurance::Tpm,
            issued_at: 1_700_000_000,
            expires_at: 1_700_000_300,
        };

        // Agent mints an attestation bound to the challenge nonce.
        let handle = SoftwareKeyHandle::new(&[99u8; 32]);
        let att = AssuranceAttestation::mint(&handle, 1_700_000_100, ch.nonce.clone()).unwrap();

        // Gateway verifies the attestation.
        // NOTE: SoftwareKeyHandle has KeyAssurance::Software which is < Tpm,
        // so we must use min_assurance=Software for this test to pass.
        let res = verify_presence_for_service(
            Some(&att),
            "gateway.test.ztlp",
            Some(&ch.nonce),
            KeyAssurance::Software, // Software >= Software
            300,
            1_700_000_200,
            &handle.public_key(),
        );
        assert!(res.is_ok(), "valid attestation must verify: {res:?}");

        // Different nonce fails.
        let wrong_nonce = vec![1, 2, 3];
        let res_bad = verify_presence_for_service(
            Some(&att),
            "gateway.test.ztlp",
            Some(&wrong_nonce),
            KeyAssurance::Software,
            300,
            1_700_000_200,
            &handle.public_key(),
        );
        assert_eq!(
            res_bad,
            Err(crate::agent::hardware_key::PresenceChallengeError::NonceMismatch)
        );
    }

    #[test]
    fn test_presence_attestation_upgrades_level2_to_level3() {
        use crate::agent::hardware_key::{
            AssuranceAttestation, KeyAssurance, MockHardwareKeyHandle, ZtlpKeyHandle,
        };

        // Mint a hardware-backed attestation with user_presence=true
        let handle = MockHardwareKeyHandle::new(1, KeyAssurance::SecureEnclave, true);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let att = AssuranceAttestation::mint_for_service(
            &handle,
            now as i64,
            vec![1, 2, 3, 4],
            "whoami.example.ztlp",
        )
        .unwrap();

        // Build a request with the attestation header
        let att_wire = att.to_wire();
        let raw_req = format!(
            "GET /admin HTTP/1.1\r\nHost: example.com\r\nX-ZTLP-Presence-Attestation: {}\r\n\r\n",
            att_wire
        );

        // Bundle has Level 2 (secure_enclave), audience is "whoami"
        let mut bundle = test_bundle("admin@example.com");
        bundle.assurance = "secure_enclave".to_string();
        // Device binding: set peer_pubkey to the handle's public key so the
        // presence attestation's device_pubkey matches (Greptile PR #237 fix).
        bundle.peer_pubkey = Some(handle.public_key());

        let audience = "whoami";
        let timestamp = "2026-05-20T12:00:00Z";
        let hmac_key = b"secret";

        let modified = inject_headers(raw_req.as_bytes(), &bundle, audience, timestamp, hmac_key)
            .expect("inject_headers must succeed");
        let s = String::from_utf8(modified).unwrap();

        // Must upgrade to hardware-presence (Level 3)
        assert!(
            s.contains("X-ZTLP-Assurance: hardware-presence\r\n"),
            "must upgrade to hardware-presence: {s}"
        );
        // Must NOT contain the raw presence attestation header
        assert!(
            !s.contains("X-ZTLP-Presence-Attestation"),
            "must strip attestation header: {s}"
        );
        // Signature must be valid over the upgraded value
        assert!(s.contains("X-ZTLP-Signature: "), "must have signature: {s}");
    }

    #[test]
    fn test_presence_attestation_blocked_for_software_device() {
        use crate::agent::hardware_key::{
            AssuranceAttestation, KeyAssurance, MockHardwareKeyHandle, ZtlpKeyHandle,
        };

        // Mint a hardware-backed attestation (even though bundle is software)
        let handle = MockHardwareKeyHandle::new(1, KeyAssurance::SecureEnclave, true);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let att = AssuranceAttestation::mint_for_service(
            &handle,
            now as i64,
            vec![1, 2, 3, 4],
            "whoami.example.ztlp",
        )
        .unwrap();

        // Build a request with the attestation header
        let att_wire = att.to_wire();
        let raw_req = format!(
            "GET /admin HTTP/1.1\r\nHost: example.com\r\nX-ZTLP-Presence-Attestation: {}\r\n\r\n",
            att_wire
        );

        // Bundle has Level 1 (software), audience is "whoami"
        let mut bundle = test_bundle("admin@example.com");
        bundle.assurance = "software".to_string();

        let audience = "whoami";
        let timestamp = "2026-05-20T12:00:00Z";
        let hmac_key = b"secret";

        let modified = inject_headers(raw_req.as_bytes(), &bundle, audience, timestamp, hmac_key)
            .expect("inject_headers must succeed");
        let s = String::from_utf8(modified).unwrap();

        // Must NOT upgrade — stays at software (Level 1)
        assert!(
            s.contains("X-ZTLP-Assurance: software\r\n"),
            "must stay at software: {s}"
        );
        // Must NOT contain the raw presence attestation header
        assert!(
            !s.contains("X-ZTLP-Presence-Attestation"),
            "must strip attestation header: {s}"
        );
    }

    #[test]
    fn test_presence_attestation_rejected_for_wrong_service() {
        use crate::agent::hardware_key::{
            AssuranceAttestation, KeyAssurance, MockHardwareKeyHandle, ZtlpKeyHandle,
        };

        // Mint an attestation for the wrong service
        let handle = MockHardwareKeyHandle::new(1, KeyAssurance::SecureEnclave, true);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let att = AssuranceAttestation::mint_for_service(
            &handle,
            now as i64,
            vec![1, 2, 3, 4],
            "other.example.ztlp", // WRONG service!
        )
        .unwrap();

        // Build a request with the attestation header
        let att_wire = att.to_wire();
        let raw_req = format!(
            "GET /admin HTTP/1.1\r\nHost: example.com\r\nX-ZTLP-Presence-Attestation: {}\r\n\r\n",
            att_wire
        );

        // Bundle has Level 2 (secure_enclave), audience is "whoami"
        let mut bundle = test_bundle("admin@example.com");
        bundle.assurance = "secure_enclave".to_string();

        let audience = "whoami"; // Target audience does NOT match attestation service
        let timestamp = "2026-05-20T12:00:00Z";
        let hmac_key = b"secret";

        let modified = inject_headers(raw_req.as_bytes(), &bundle, audience, timestamp, hmac_key)
            .expect("inject_headers must succeed");
        let s = String::from_utf8(modified).unwrap();

        // Must NOT upgrade — D-7 normalizes "secure_enclave" + live_proof_verified=true
        // to "device-bound" (Level 2)
        assert!(
            s.contains("X-ZTLP-Assurance: device-bound\r\n"),
            "must stay at device-bound (normalized from secure_enclave): {s}"
        );
        // Must NOT contain the raw presence attestation header
        assert!(
            !s.contains("X-ZTLP-Presence-Attestation"),
            "must strip attestation header: {s}"
        );
    }

    #[test]
    fn test_d7_downgrade_unproven_device_bound() {
        // HW-15 D-7: unproven "device-bound" claim downgrades to "software"
        // when live_proof_verified=false (default).
        let raw_req = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let mut bundle = IdentityBundle {
            owner_email: "admin@example.com".to_string(),
            device_name: "device.ztlp".to_string(),
            zone: "demo.ztlp".to_string(),
            group: "users@demo.ztlp".to_string(),
            assurance: "device-bound".to_string(),
            pubkey_fingerprint: "aa".to_string(),
            crypto_suite: None,
            peer_pubkey: None,
            peer_p256_sec1: None,
            accept_unattested_presence: false,
            live_proof_verified: false, // D-7 fail-closed: unproven claim
        };
        let audience = "svc.ztlp";
        let timestamp = "2026-12-29T12:00:00Z";
        let hmac_key = b"key";

        let modified = inject_headers(raw_req, &bundle, audience, timestamp, hmac_key)
            .expect("inject_headers must succeed");
        let s = String::from_utf8(modified).unwrap();

        // D-7 downgrade: "device-bound" → "software" when unproven
        assert!(
            s.contains("X-ZTLP-Assurance: software\r\n"),
            "unproven device-bound must downgrade to software: {s}"
        );
        assert!(
            !s.contains("X-ZTLP-Assurance: device-bound"),
            "must not retain unproven device-bound: {s}"
        );
    }
}
