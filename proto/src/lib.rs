//! # ZTLP Proto — Zero Trust Layer Protocol Prototype
//!
//! A minimal but real implementation of the ZTLP protocol, demonstrating:
//!
//! - **Identity**: 128-bit NodeID generation and X25519 key management
//! - **Packet format**: Exact bit-level ZTLP headers (handshake + compact data)
//! - **Pipeline**: Three-layer admission (magic → session → auth tag)
//! - **Session**: Session state with anti-replay windows
//! - **Handshake**: Noise_XX mutual authentication
//! - **Transport**: Async UDP with encrypted data flow
//!
//! ```text
//!    ┌────────────────────────────────────────┐
//!    │         Inbound ZTLP Packet            │
//!    └───────────────┬────────────────────────┘
//!                    ▼
//!    ┌────────────────────────────────────────┐
//!    │  Layer 1: Magic == 0x5A37?             │  ← nanoseconds, no crypto
//!    └───────────────┬────────────────────────┘
//!                    ▼
//!    ┌────────────────────────────────────────┐
//!    │  Layer 2: SessionID in allowlist?       │  ← microseconds, no crypto
//!    └───────────────┬────────────────────────┘
//!                    ▼
//!    ┌────────────────────────────────────────┐
//!    │  Layer 3: HeaderAuthTag valid?          │  ← real crypto cost
//!    └───────────────┬────────────────────────┘
//!                    ▼
//!    ┌────────────────────────────────────────┐
//!    │  ✓ Decrypt + Forward                   │
//!    └────────────────────────────────────────┘
//! ```

// Note: unsafe_code is denied in all modules except ffi.rs, which requires
// unsafe for C FFI interop. The ffi module uses #![allow(unsafe_code)] locally.
#![deny(unsafe_code)]

/// SEC-74 (CR-65): validate an enrollment callback URL before it is handed
/// to a subprocess (or recorded for an app to POST).
///
/// The callback arrives percent-decoded from the enrollment URI's `callback`
/// query parameter — attacker-influenceable text. `agent::enroll::confirm_enrollment`
/// passes it to `curl` as the final argument; without validation, option-
/// shaped text (`-o /path`, `--upload-file`, `-K -`) changes curl's
/// operation instead of selecting the destination: a local input can be
/// selected, a file written, or the request redirected entirely.
///
/// Rules:
/// * non-empty, at most 2048 chars (URL sanity cap);
/// * scheme is exactly `http` or `https` (case-insensitive);
/// * has a non-empty host after `://`;
/// * no CR, LF, NUL or space (no header/argument splitting);
/// * no backtick, `$`, `;`, `|`, `&`, `>`, `<` or quote characters.
///
/// Lives at the crate root because the always-built `enrollment` module
/// (URI parsing) must be able to validate too, and that module is NOT
/// gated on `tokio-runtime` like `agent::enroll` is.
pub fn validate_callback_url(url: &str) -> Result<(), String> {
    if url.is_empty() {
        return Err("callback URL must not be empty".into());
    }
    if url.len() > 2048 {
        return Err(format!("callback URL too long ({} chars)", url.len()));
    }
    let lower = url.to_ascii_lowercase();
    let scheme_len = if lower.starts_with("https://") {
        8
    } else if lower.starts_with("http://") {
        7
    } else {
        return Err(format!("callback URL {url:?} is not an http(s) URL"));
    };
    let after_scheme = &url[scheme_len..];
    let host_end = after_scheme
        .find(|c: char| c == '/' || c == '?' || c == '#')
        .unwrap_or(after_scheme.len());
    if host_end == 0 {
        return Err(format!("callback URL {url:?} has no host"));
    }
    for (i, c) in url.char_indices() {
        match c {
            '\r' | '\n' | '\0' | ' ' | '`' | '$' | ';' | '|' | '&' | '>' | '<' | '\'' | '"'
            | '\\' => {
                return Err(format!(
                    "callback URL {url:?} contains forbidden character {:?} at offset {}",
                    c, i
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

// ── Always-available modules (sync, no tokio) ─────────────────────────
pub mod admin;
pub mod admission;
#[cfg(feature = "tokio-runtime")]
pub mod agent;
pub mod android;
pub mod anti_replay;
pub mod audit_log;
pub mod candidate_priority;
pub mod client_profile;
#[cfg(feature = "tokio-runtime")]
pub mod dial_orchestrator;
pub mod enrollment;
pub mod error;
pub mod fec;
// SEC-226 (SEC-73 + SEC-89): encrypted enrollment wire crypto for the
// 0x26 ENCRYPTED_ENROLL / 0x27 ENCRYPTED_ENROLL_RESPONSE exchange. Pure
// crypto (no runtime deps beyond the crates already in Cargo.toml), so it is
// available on every target the lib builds for.
pub mod enroll_crypto;
#[allow(unsafe_code)]
pub mod ffi;
pub mod gateway_ns_verify;
pub mod h10_defaults;
pub mod handshake;
pub mod http_injector;
pub mod identity;
// SEC-19: encrypted identity store with OS-bound sealing (Windows DPAPI, macOS Keychain, Unix machine-HKDF)
#[cfg(not(any(target_os = "ios", feature = "ios-sync")))]
pub mod identity_store;
// GH-143 Part A: signed-knock admission control (Ed25519-signed UDP
// pre-auth before QUIC). KnockGate + KnockFrame are always available;
// KnockFilterSocket (the quinn AsyncUdpSocket wrapper) is gated on
// `quic-transport` inside the module.
/// C interface for the iOS native agent (`include/ztlp_ios.h`): the desktop
/// agent hosted inside the iOS app and Network Extension. Compiled on every
/// target that has the agent, so it is unit-tested on Linux.
#[cfg(all(feature = "tokio-runtime", feature = "quic-transport"))]
#[allow(unsafe_code)]
pub mod ios_agent;
#[cfg(any(target_os = "ios", feature = "ios-sync"))]
pub mod ios_tunnel_engine;
pub mod knock;
/// v0.32 multi-candidate discovery (M1): enumerate the gateway's local
/// non-loopback NIC addresses for advertising as host candidates in
/// PUNCH_REPORT. Pure-fn module; wiring lands in M2.
pub mod local_candidates;
pub mod metrics;
#[cfg(feature = "tokio-runtime")]
pub mod multi_candidate_dial;
#[cfg(feature = "ios-sync")]
pub mod mux;
pub mod ns_cache;
pub mod ns_cbor;
pub mod ns_verify;
pub mod packet;
pub mod packet_router;
pub mod pipeline;
pub mod pmtu;
/// PQ-5: post-quantum transport configuration and hybrid (0x0002) handshake
/// adapter. Wires the ztlp-crypto Engine (ML-KEM-768 hybrid Noise suite) into
/// the live transport behind an opt-in flag.
pub mod pq_transport;
pub mod pqkem;
pub mod r3_pool_consult;
pub mod reject;
pub mod rekey;
/// Relay Authorization V3: identity-signed CLIENT_ROUTE and GATEWAY_REGISTER frames.
pub mod relay_auth_v3;
pub mod relay_pool;
pub mod roaming;
// Nebula-pivot R1: real module deleted; `session_health.rs` is a tiny stub shim for ffi.rs.
pub mod security;
pub mod session;
#[cfg(feature = "ios-sync")]
pub mod session_health;
pub mod state_home;
pub mod stats;
pub mod svc_candidates;
pub mod transport_keys;
pub mod updater;

#[cfg(feature = "quic-transport")]
pub mod quic_transport;

// PQ-8: re-export the QUIC endpoint types at the `quic_transport` module root
// so callers can `use ztlp_proto::quic_transport::{QuicEndpoint,
// QuicClientEndpoint};` without walking through `tokio_endpoint::`.
#[cfg(all(feature = "quic-transport", feature = "tokio-runtime"))]
pub use quic_transport::tokio_endpoint::{QuicClientEndpoint, QuicEndpoint};

// ── Tokio-runtime modules (gated out of iOS NE builds) ────────────────
#[cfg(feature = "tokio-runtime")]
#[allow(unsafe_code)]
pub mod ack_socket;
#[cfg(feature = "tokio-runtime")]
pub mod batch;
// Nebula-pivot R1: real module deleted; `congestion.rs` is a tiny stub shim kept
// only so the 120+ call sites in tunnel.rs continue to type-check until R3 deletes them.
#[cfg(feature = "tokio-runtime")]
pub mod congestion;
#[cfg(feature = "tokio-runtime")]
pub mod dns;
#[cfg(feature = "tokio-runtime")]
pub mod gro_batch;
#[cfg(feature = "tokio-runtime")]
#[allow(unsafe_code)]
pub mod gso;
pub mod mobile;
#[cfg(feature = "tokio-runtime")]
pub mod nat;
// Nebula-pivot R1: real module deleted; `pacing.rs` is a tiny stub shim.
#[cfg(feature = "tokio-runtime")]
pub mod pacing;
#[cfg(feature = "tokio-runtime")]
pub mod policy;
#[cfg(feature = "tokio-runtime")]
pub mod policy_hot_reload;
#[cfg(feature = "tokio-runtime")]
pub mod punch;
#[cfg(feature = "tokio-runtime")]
pub mod punch_agent;
#[cfg(all(feature = "tokio-runtime", feature = "quic-transport"))]
pub mod punch_socket;
#[cfg(feature = "tokio-runtime")]
pub mod relay;
// Nebula-pivot R1: real module deleted; `send_controller.rs` is a tiny stub shim for vip.rs.
#[cfg(feature = "tokio-runtime")]
pub mod send_controller;
#[cfg(feature = "tokio-runtime")]
pub mod session_manager;
#[cfg(feature = "tokio-runtime")]
pub mod transport;
#[cfg(feature = "tokio-runtime")]
pub mod tunnel;
#[cfg(feature = "tokio-runtime")]
pub mod vip;

// ── Convenience re-exports for the LIST_RELAYS (0x0D) wire protocol ───
// Hoisted so callers like `cmd_connect` (R2) can do
// `use ztlp_proto::{encode_list_relays_request, query_ns_for_relays, RelayListing};`
// without having to walk through `punch::`.
#[cfg(feature = "tokio-runtime")]
pub use punch::{
    decode_list_relays_request, decode_list_relays_response, encode_list_relays_request,
    encode_list_relays_response, query_ns_for_relays, RelayListing, MAX_LIST_RELAYS_COUNT,
    NS_LIST_RELAYS,
};

// PQ-8: re-export the identity types at the crate root so callers (and the
// locked suite tests) can `use ztlp_proto::{NodeId, NodeIdentity};` directly.
pub use identity::{NodeId, NodeIdentity};

// Security utilities for LOW severity fixes (SEC-182 to SEC-199)
pub mod security_utils;
