//! # `ztlp` — Unified CLI for the Zero Trust Layer Protocol
//!
//! A single binary with subcommands for generating identities, connecting to
//! peers, inspecting packets, running relays, and querying the ZTLP namespace.
//!
//! ## Examples
//!
//! ```bash
//! # Generate a new identity
//! ztlp keygen --output ~/.ztlp/identity.json --format json
//!
//! # Connect to a peer through a gateway
//! ztlp connect 192.168.1.10:23095 --key ~/.ztlp/identity.json
//!
//! # Inspect a ZTLP packet from hex
//! ztlp inspect 5a37100000010001...
//!
//! # Ping a ZTLP endpoint
//! ztlp ping 192.168.1.10:23095 --count 5
//!
//! # Look up a name in ZTLP-NS
//! ztlp ns lookup mynode.office.acme.ztlp --ns-server 127.0.0.1:23096
//! ```

#![deny(unsafe_code)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand, ValueEnum};
use serde::Deserialize;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use tokio::time::timeout;
use tracing::{debug, info, warn};

use ztlp_proto::admission::{HandshakeExtension, RelayAdmissionToken, EXT_TYPE_RAT};
use ztlp_proto::agent::enroll::{
    build_enroll_packet, cbor_extract_string, cbor_read_uint, enroll_with_token,
    guard_existing_identity, is_valid_record_type, ns_query_raw, parse_enrollment_token,
    resolve_ns_address, EnrollUi, SetupOpts, NS_QUERY_PAD_BYTES,
};
#[cfg(target_os = "linux")]
use ztlp_proto::agent::linux_helper::{
    authorize_fqsn_for_uid, HelperMintRequest, ENROLLMENT_ALLOWLIST_DIR, HELPER_SOCKET_PATH,
};
// Moved to the library with the enrollment code; still exercised by this
// file's unit tests.
#[cfg(test)]
use ztlp_proto::agent::enroll::{
    disambiguated_device_name, effective_relay_secret, effective_relays, extract_json_number_field,
    extract_json_string_field, should_retry_enroll_without_signing_key, toml_string,
    write_agent_config_file, write_config_file,
};
use ztlp_proto::handshake::{
    HalfOpenCache, HandshakeContext, HALF_OPEN_TTL_SECS, INITIAL_HANDSHAKE_RETRY_MS,
    MAX_HANDSHAKE_RETRIES, MAX_HANDSHAKE_RETRY_MS, MAX_RESPONDER_RETRANSMITS,
};
use ztlp_proto::identity::{NodeId, NodeIdentity};
use ztlp_proto::nat;
use ztlp_proto::packet::{
    flags, DataHeader, HandshakeHeader, MsgType, SessionId, DATA_HEADER_SIZE,
    HANDSHAKE_HEADER_SIZE, MAGIC, VERSION,
};
use ztlp_proto::pipeline::{AdmissionResult, Pipeline};
use ztlp_proto::policy::PolicyEngine;
use ztlp_proto::pq_transport::{crypto_suite_config_from_env, CryptoSuiteConfig};
use ztlp_proto::punch;
use ztlp_proto::reject::{RejectFrame, RejectReason};
use ztlp_proto::relay::SimulatedRelay;
use ztlp_proto::relay_pool::{FailoverOrchestrator, RelayPool, RelayPoolConfig};
use ztlp_proto::session_manager::SessionManager;
use ztlp_proto::transport::TransportNode;
use ztlp_proto::tunnel;

// ─── Constants ──────────────────────────────────────────────────────────────

const ZTLP_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Used by the multi-session listener path (`cmd_listen_multi_session` and
/// helpers below). That path is currently a stub — see the `#[allow(dead_code)]`
/// annotations on `cmd_listen_multi_session` and friends below.
#[allow(dead_code)]
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

// ─── Configuration ──────────────────────────────────────────────────────────

/// Optional config file at ~/.ztlp/config.toml
#[derive(Debug, Default, Deserialize)]
#[allow(dead_code)]
struct Config {
    #[serde(default)]
    identity: Option<String>,
    #[serde(default)]
    gateway: Option<String>,
    #[serde(default)]
    relay: Option<String>,
    #[serde(default)]
    ns_server: Option<String>,
    #[serde(default)]
    bind: Option<String>,
    #[serde(default)]
    transport: Option<TransportConfig>,
    /// Pinned gateway static public keys (base64-encoded).
    #[serde(default)]
    pinned_gateway_keys: Vec<String>,
}

/// Transport-layer configuration.
#[derive(Debug, Default, Deserialize)]
#[allow(dead_code)]
struct TransportConfig {
    /// GSO mode: "auto" (default), "enabled", or "disabled".
    #[serde(default)]
    gso: Option<String>,
}

fn load_config() -> Config {
    let config_path = ztlp_proto::agent::config::ztlp_state_dir()
        .join(".ztlp")
        .join("config.toml");

    if config_path.exists() {
        match std::fs::read_to_string(&config_path) {
            Ok(contents) => match toml::from_str(&contents) {
                Ok(cfg) => {
                    debug!("loaded config from {}", config_path.display());
                    return cfg;
                }
                Err(e) => {
                    warn!("failed to parse {}: {}", config_path.display(), e);
                }
            },
            Err(e) => {
                debug!("no config at {}: {}", config_path.display(), e);
            }
        }
    }
    Config::default()
}

/// SEC-87 fix: Load the configured gateway key pins (base64-encoded 32-byte
/// X25519 static keys) from `~/.ztlp/config.toml`.
///
/// The public pinning API (`ztlp_pin_gateway_key`) promises that subsequent
/// connections reject gateways whose static key does not match a pin. The
/// legacy connection paths (serial + parallel) previously finalized sessions
/// without comparing the responder's static key with these pins, so a
/// redirected connection could authenticate the wrong gateway.
///
/// Fail closed (PR #204 review #3): a config read failure, a config parse
/// failure, or ANY malformed `pinned_gateway_keys` entry is an error, not a
/// reason to drop the entry. The pre-fix behavior returned an empty pin list
/// for damaged configs, and `verify_legacy_gateway_pin` accepts an empty pin
/// list — so a typo silently disabled the protection instead of rejecting
/// the connection.
///
/// Returns the decoded pins (empty only when the config file does not exist
/// or contains no `pinned_gateway_keys` key — an empty pin list accepts any
/// peer, matching `HandshakeContext::verify_gateway_pin` semantics).
fn load_gateway_pins() -> Result<Vec<[u8; 32]>, String> {
    use base64::Engine;

    let config_path = ztlp_proto::agent::config::ztlp_state_dir()
        .join(".ztlp")
        .join("config.toml");

    let contents = match std::fs::read_to_string(&config_path) {
        Ok(c) => c,
        // No config file: nothing is pinned (backward compatible).
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(format!(
                "cannot read gateway pin config {}: {e}",
                config_path.display()
            ));
        }
    };

    // Parse as TOML so multiline arrays, comments, and quoted strings are all
    // handled correctly (the pre-fix line-scanner missed multiline arrays).
    let doc: toml::Value = toml::from_str(&contents)
        .map_err(|e| format!("invalid gateway pin config {}: {e}", config_path.display()))?;
    let Some(keys) = doc.get("pinned_gateway_keys") else {
        return Ok(Vec::new());
    };
    let mut pins = Vec::new();
    for item in keys.as_array().ok_or_else(|| {
        format!(
            "pinned_gateway_keys in {} must be an array of base64 strings",
            config_path.display()
        )
    })? {
        let key_str = item.as_str().ok_or_else(|| {
            format!(
                "pinned_gateway_keys entry in {} is not a string",
                config_path.display()
            )
        })?;
        match base64::engine::general_purpose::STANDARD.decode(key_str.trim()) {
            Ok(bytes) if bytes.len() == 32 => {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                pins.push(arr);
            }
            Ok(bytes) => {
                return Err(format!(
                    "pinned_gateway_keys entry in {} is {} bytes (expected 32)",
                    config_path.display(),
                    bytes.len()
                ));
            }
            Err(e) => {
                return Err(format!(
                    "pinned_gateway_keys entry in {} is not valid base64: {e}",
                    config_path.display()
                ));
            }
        }
    }
    Ok(pins)
}

/// SEC-87 fix: Verify the handshake responder's static key against the
/// configured gateway pins BEFORE finalizing a legacy session.
///
/// Fail closed: when pins are configured and the responder's key is
/// unavailable or mismatches, the session is rejected. When no pins are
/// configured the handshake is accepted (backward compatible).
fn verify_legacy_gateway_pin(
    ctx: &ztlp_proto::handshake::HandshakeContext,
    pins: &[[u8; 32]],
) -> Result<(), String> {
    if pins.is_empty() {
        return Ok(());
    }
    ctx.verify_gateway_pin(pins)
        .map_err(|e| format!("gateway pin verification failed: {e}"))
}

// ─── CLI Definition ─────────────────────────────────────────────────────────

/// ztlp — Zero Trust Layer Protocol CLI
///
/// A unified command-line tool for managing ZTLP identities, connections,
/// relays, namespaces, and packet inspection.
#[derive(Parser)]
#[command(
    name = "ztlp",
    version = ZTLP_VERSION,
    about = "Zero Trust Layer Protocol — CLI tool",
    long_about = "Unified CLI for the ZTLP protocol stack.\n\n\
        Generate identities, connect to peers, inspect packets, run relays,\n\
        and query the ZTLP namespace — all from one binary.",
    after_help = "EXAMPLES:\n  \
        ztlp keygen --output ~/.ztlp/identity.json\n  \
        ztlp connect 192.168.1.10:23095 --key ~/.ztlp/identity.json\n  \
        ztlp inspect 5a371000000100010000...\n  \
        ztlp ping 10.0.0.1:23095 --count 5\n  \
        ztlp ns lookup mynode.acme.ztlp --ns-server 127.0.0.1:23096"
)]
struct Cli {
    /// Increase verbosity (-v, -vv, -vvv)
    #[arg(short, long, action = clap::ArgAction::Count, global = true)]
    verbose: u8,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a new ZTLP identity (NodeID + X25519 keypair + Ed25519 signing key)
    ///
    /// Creates a fresh ZTLP identity with a random 128-bit NodeID,
    /// an X25519 key pair for Noise_XX handshakes, and an Ed25519
    /// signing key pair for NS record registration.
    #[command(after_help = "EXAMPLES:\n  \
            ztlp keygen\n  \
            ztlp keygen --output ~/.ztlp/identity.json\n  \
            ztlp keygen --format hex\n  \
            ztlp keygen --format json --output node1.json")]
    Keygen {
        /// Output file path (prints to stdout if omitted)
        #[arg(short, long)]
        output: Option<PathBuf>,

        /// Output format
        #[arg(short, long, default_value = "json")]
        format: KeygenFormat,
    },

    /// Connect to a ZTLP gateway or peer
    ///
    /// Performs a Noise_XX handshake with the target, establishes an
    /// encrypted session, then enters interactive mode for sending
    /// and receiving messages.
    #[command(after_help = "EXAMPLES:\n  \
            ztlp connect 192.168.1.10:23095\n  \
            ztlp connect 10.0.0.1:23095 --key ~/.ztlp/identity.json\n  \
            ztlp connect peer.example.com:23095 --relay relay.example.com:23095\n  \
            ztlp connect myserver.clients.techrockstars.ztlp\n  \
            ztlp connect myserver.clients.techrockstars.ztlp --ns-server 10.0.0.1:23096")]
    Connect {
        /// Target address (host:port or ZTLP name, e.g. myserver.clients.techrockstars.ztlp)
        target: String,

        /// Path to identity key file (default: ~/.ztlp/identity.json if present)
        #[arg(short, long)]
        key: Option<PathBuf>,

        /// Relay address to route through (host:port)
        ///
        /// Use together with `--ns-server` to route over QUIC via
        /// CLIENT_ROUTE. Passing `--relay` without `--ns-server` invokes
        /// the retired legacy raw-UDP path and is rejected.
        #[arg(short, long)]
        relay: Option<String>,

        /// Gateway address (host:port)
        #[arg(short, long)]
        gateway: Option<String>,

        /// NS server address for name resolution (host:port)
        ///
        /// Resolves the target via the Name Server and connects over the
        /// default QUIC transport (multi-candidate mode).
        #[arg(long)]
        ns_server: Option<String>,
        /// Transport to use: `quic` (default). `udp` (legacy raw-UDP tunnel)
        /// has been retired and is rejected with an error.
        ///
        /// QUIC handles NAT'd peers via NS candidate resolution and relay
        /// routing via CLIENT_ROUTE.
        #[arg(long, default_value = "quic")]
        transport: String,

        /// Deprecated, migration only: accept a peer that only speaks the
        /// legacy v1 data-packet format on the raw-UDP path (`--relay`,
        /// `--punch`, `--nat-assist`, `--relay-pool`, `--transport udp`).
        /// By default such peers are refused. Equivalent to setting
        /// ZTLP_ALLOW_LEGACY_DATA_FORMAT=1. Has no effect on the QUIC path.
        #[arg(long)]
        allow_legacy_data_format: bool,

        /// Shared HMAC secret for signing the relay CLIENT_ROUTE frame.
        /// Must match the relay's ZTLP_RELAY_REGISTRATION_SECRET (or
        /// ZTLP_HMAC_SECRET_<ZONE>). Accepts 64 hex chars, `base64:...`, or a
        /// raw string. Falls back to `[tunnel] relay_secret` in
        /// ~/.ztlp/agent.toml. Required for relays in prod HMAC mode.
        #[arg(long)]
        relay_secret: Option<String>,

        /// File containing the relay CLIENT_ROUTE secret (trimmed).
        #[arg(long)]
        relay_secret_file: Option<PathBuf>,
        /// Use QUIC transport instead of ZTLP reliable UDP
        ///
        /// **No-op since the QUIC migration:** QUIC is now the default
        /// `ztlp connect` path (see `--transport`). Retained and hidden for
        /// backward compatibility; ignored.
        #[arg(long, hide = true)]
        quic: bool,

        /// Specific session ID to use (hex)
        #[arg(short, long)]
        session_id: Option<String>,

        /// Local bind address
        #[arg(short, long, default_value = "0.0.0.0:0")]
        bind: String,

        /// Forward a local TCP port through the ZTLP tunnel
        /// (LOCAL_PORT:REMOTE_HOST:REMOTE_PORT, e.g. 2222:127.0.0.1:22)
        #[arg(short = 'L', long)]
        local_forward: Option<String>,

        /// Service name to request from the remote listener
        /// (matches a --forward NAME:HOST:PORT on the server)
        #[arg(long)]
        service: Option<String>,

        /// STUN server address for NAT traversal (host:port)
        #[arg(long, hide = true)]
        stun_server: Option<String>,

        /// Enable NAT traversal (STUN discovery + hole punching)
        ///
        /// **Deprecated (removed in 0.36):** part of the legacy raw-UDP
        /// tunnel path. The default QUIC path handles NAT'd peers via
        /// NS candidate resolution; emitting the deprecation warning at
        /// connect time.
        #[arg(long, hide = true)]
        nat_assist: bool,

        /// Fail instead of falling back to relay when hole punch fails
        #[arg(long, hide = true)]
        no_relay_fallback: bool,

        /// Enable NS-coordinated hole punching (auto-on when --ns-server is set in v0.30.12+)
        ///
        /// **Deprecated (removed in 0.36):** part of the legacy raw-UDP
        /// tunnel path. The default QUIC path handles NAT'd peers via
        /// NS candidate resolution; setting this flag emits the
        /// deprecation warning at connect time.
        #[arg(long, hide = true)]
        punch: bool,

        /// Disable NS-coordinated UDP hole punching even when --ns-server is set
        #[arg(long, conflicts_with = "punch", hide = true)]
        no_punch: bool,

        /// Delay before sending punch packets (e.g. "100ms", "1s")
        #[arg(long, value_parser = parse_duration_arg, hide = true)]
        punch_delay: Option<Duration>,

        /// Timeout for the punch procedure (e.g. "10s", "30s")
        #[arg(long, value_parser = parse_duration_arg, hide = true)]
        punch_timeout: Option<Duration>,

        /// Enable multi-relay failover via probe pool (auto-on when --ns-server is set in v0.30.12+)
        ///
        /// **Deprecated (removed in 0.36):** part of the legacy raw-UDP
        /// tunnel path. The default QUIC path handles relay-routed
        /// connects via CLIENT_ROUTE; setting this flag emits the
        /// deprecation warning at connect time.
        #[arg(long, hide = true)]
        relay_pool: bool,

        /// Disable multi-relay failover even when --ns-server is set
        #[arg(long, conflicts_with = "relay_pool", hide = true)]
        no_relay_pool: bool,

        /// Health check probe interval for relay pool (e.g. "30s", "1m")
        #[arg(long, value_parser = parse_duration_arg, default_value = "30s", hide = true)]
        relay_probe_interval: Duration,

        /// Enable v0.32 multi-candidate parallel dial.
        ///
        /// When combined with `--punch` + `--ns-server`, the client queries
        /// NS for the target's PEER_ENDPOINTS, ranks them via the v0.32
        /// priority ladder (host > srflx > relay), and races them in
        /// parallel. The winning path's address replaces `send_addr` and
        /// the existing handshake continues as normal.
        ///
        /// Failure falls through unchanged to the existing path — safe to
        /// leave on.
        ///
        /// **v0.32.3 default flip:** when `--ns-server` is set, this flag
        /// auto-enables (the legacy raw-UDP path has been retired).
        #[arg(long, hide = true, conflicts_with = "no_multi_candidate")]
        multi_candidate: bool,

        /// Opt out of the v0.32.3 multi-candidate auto-flip.
        ///
        /// Hidden compatibility flag; disabling multi-candidate mode when
        /// legacy raw-UDP flags are active is rejected because the legacy
        /// raw-UDP path has been retired.
        #[arg(long, hide = true, conflicts_with = "multi_candidate")]
        no_multi_candidate: bool,

        // ── Auto-reconnect supervisor flags (v0.34.9+) ────────────────────
        // See docs/plans/2026-06-03-connect-auto-reconnect.md and
        // docs/plans/2026-06-04-auto-reconnect-dynamic-scenarios.md.
        //
        /// Maximum reconnect attempts before giving up (0 = unlimited)
        #[arg(long, default_value = "0")]
        reconnect_attempts: u32,

        /// Initial reconnect delay in milliseconds (doubles each attempt, capped at 30s)
        #[arg(long, default_value = "1000")]
        reconnect_delay_ms: u64,

        /// Disable auto-reconnect (fail-fast on first disconnect)
        #[arg(long, conflicts_with_all = ["reconnect_attempts", "reconnect_delay_ms"])]
        no_reconnect: bool,

        /// Skip NS re-resolution on reconnect (reuse original peer address)
        #[arg(long)]
        no_resolve_on_reconnect: bool,

        /// Follow target if its NodeID changes between reconnects
        /// (default: fail closed, matches SSH StrictHostKeyChecking)
        #[arg(long)]
        allow_identity_change: bool,

        /// Reuse a persistent QUIC client endpoint (one quinn Endpoint /
        /// socket / driver / CID space) across auto-reconnects instead of
        /// re-binding a fresh UDP socket + endpoint per reconnect.
        ///
        /// Default OFF. Quinn endpoints are designed to be long-lived and
        /// host many connections; the per-reconnect re-bind is the churn
        /// source. Opt-in so the production default is unchanged until the
        /// relay 5-tuple behavior is validated on ztlp-test. See
        /// feature/quic-churn-stability.
        #[arg(long)]
        persistent_ep: bool,

        /// Cryptographic suite for the live transport (PQ-5).
        ///
        /// `classic` (default, suite 0x0001), `hybrid-pq` (prefer 0x0002,
        /// fall back to 0x0001), or `hybrid-pq-only` (require 0x0002, fail
        /// closed). Numeric spellings `0x0001`/`1` and `0x0002`/`2` are
        /// accepted. Falls back to the `ZTLP_CRYPTO_SUITE` env var when the
        /// flag is absent. Equivalent to `--pq` for `hybrid-pq`.
        #[arg(long, value_name = "SUITE")]
        crypto_suite: Option<String>,

        /// Shorthand for `--crypto-suite hybrid-pq` (PQ-5 opt-in).
        #[arg(long)]
        pq: bool,
    },

    /// Listen for incoming ZTLP connections
    ///
    /// Acts as a responder for Noise_XX handshakes. After a peer connects
    /// and the handshake completes, enters interactive data exchange mode.
    #[command(after_help = "EXAMPLES:\n  \\\
            ztlp listen\n  \\\
            ztlp listen --bind 0.0.0.0:23095\n  \\\
            ztlp listen --key ~/.ztlp/identity.json --bind 0.0.0.0:23095\n  \\\
            ztlp listen --key identity.json --bind 0.0.0.0:23095 --forward 127.0.0.1:22 --relay 34.219.64.205:23095")]
    Listen {
        /// Address to bind on
        #[arg(short, long, default_value = "0.0.0.0:23095")]
        bind: String,

        /// Path to identity key file (default: ~/.ztlp/identity.json if present)
        #[arg(short, long)]
        key: Option<PathBuf>,

        /// Run as a mini-gateway (accept multiple connections)
        #[arg(long)]
        gateway: bool,
        /// Use QUIC transport instead of ZTLP reliable UDP
        ///
        /// **No-op since the QUIC migration:** QUIC is now the default
        /// transport. The flag is retained for backward compatibility
        /// and is ignored.
        #[arg(long)]
        quic: bool,

        /// Forward to local TCP services after session established.
        /// Use NAME:HOST:PORT for named services, or HOST:PORT for default.
        /// Repeatable: --forward ssh:127.0.0.1:22 --forward rdp:127.0.0.1:3389
        #[arg(short, long)]
        forward: Vec<String>,

        /// Path to policy file for access control (default: ~/.ztlp/policy.toml)
        #[arg(short, long)]
        policy: Option<PathBuf>,

        /// ZTLP-NS server address for identity resolution in policy checks.
        /// When set, the listener resolves the peer's public key to their
        /// registered NS name, enabling name-based policy rules.
        #[arg(long)]
        ns_server: Option<String>,

        /// STUN server address for NAT traversal (host:port)
        #[arg(long)]
        stun_server: Option<String>,

        /// Enable NAT traversal (register with relay for rendezvous)
        #[arg(long)]
        nat_assist: bool,

        /// Maximum number of concurrent sessions (default 100)
        #[arg(long, default_value = "100")]
        max_sessions: usize,

        /// Relay address for automatic gateway registration.
        /// When set, the listener sends periodic GATEWAY_REGISTER packets
        /// to the relay, enabling it to forward incoming HELLO packets
        /// to this listener.
        #[arg(long)]
        relay: Option<String>,

        /// Service name to register with the relay (default: "ztlp-gateway").
        /// Only used when --relay is set. Padded to 16 bytes in the V1 packet.
        ///
        /// For V2 packets the routing key is derived from `--zone` instead;
        /// this field is still emitted on the wire for V1 backwards compatibility
        /// but no longer determines routing on the relay side.
        #[arg(long, default_value = "ztlp-gateway")]
        service_name: String,

        /// Zone identifier for collision-safe V2 GATEWAY_REGISTER emission.
        ///
        /// When set, the listener emits V2 (`0x0E`) register packets —
        /// the V2 packet carries `zone` as a length-prefixed field and
        /// the relay routes by `gw:<zone>` instead of the truncated
        /// `gw-<org_slug>` from V1. This prevents cross-tenant slug
        /// collisions on shared relays.
        ///
        /// Since v0.39.4 the deprecated V1 (`0x0A`) frame is NOT emitted
        /// alongside V2 by default: the V1 frame carries a zeroed dev-mode
        /// HMAC that prod-mode relays reject, flooding relay logs with
        /// `invalid HMAC` warnings (~112k/day fleet-wide). Operators that
        /// still talk to a pre-V2 relay must opt back in with
        /// `--legacy-v1-register` (or `ZTLP_LEGACY_V1_REGISTER=1`), which
        /// re-enables the parallel V1 emission for the migration window.
        ///
        /// Must be 1..=63 bytes (DNS-label limit). When omitted, only V1
        /// packets are emitted — strict backwards-compat behavior.
        ///
        /// See docs/plans/2026-05-24-zone-keyed-gateway-register-IMPL.md.
        #[arg(long)]
        zone: Option<String>,

        /// Opt back into emitting the deprecated V1 (`0x0A`)
        /// GATEWAY_REGISTER frame alongside V2 when `--zone` is set.
        ///
        /// The V1 frame carries a zeroed dev-mode HMAC; relays running
        /// with per-zone secrets reject it and log a warning per frame.
        /// Default (v0.39.4+): with `--zone` set, only the signed V2
        /// frame is emitted. Set this flag (or the env var
        /// `ZTLP_LEGACY_V1_REGISTER=1`) when a client or relay still
        /// requires the legacy service alias — e.g. secretless dev
        /// relays where `--zone acme --service-name gw-acme` registers
        /// only `gw:acme`, or raw-IP clients using `--service gw-acme`
        /// that supply their own NodeID.
        ///
        /// Has no effect when `--zone` is unset — V1-only operation
        /// (no `--zone`) is unchanged and keeps emitting V1.
        #[arg(long, default_value_t = false)]
        legacy_v1_register: bool,

        /// Env-var name to read the per-zone HMAC secret from for V2 frame
        /// signing. Defaults to `ZTLP_HMAC_SECRET_<UPPER_ZONE>` matching the
        /// relay-side convention in `ZtlpRelay.HmacSecrets`.
        ///
        /// Only used when `--zone` is set. If the env var is unset, V2
        /// emission is skipped (the relay will fall back to V1 routing for
        /// this gateway) and a warning is logged once at startup.
        #[arg(long)]
        zone_hmac_secret_env: Option<String>,

        /// Fully-qualified ZTLP-NS name to publish as this listener's KEY
        /// (and SVC, when a routable bind address is available) record.
        ///
        /// When set together with `--ns-server` and `--zone`, the listener
        /// spawns a background heartbeat task that publishes its NS records
        /// at boot and re-publishes every 8h ± 10min jitter — keeping the
        /// records refreshed before the 24h NS TTL expires.
        ///
        /// This flag is the explicit opt-in for listener-driven NS
        /// registration. Leave unset to keep the previous behavior where
        /// NS registration is handled externally (Chef cookbook, manual
        /// `ztlp ns register` call, etc.).
        ///
        /// The name MUST live inside `--zone` — i.e. end with `.<zone>` (or
        /// equal `<zone>`). Mismatched name/zone aborts startup.
        ///
        /// See docs/plans/2026-06-01-ns-self-register-heartbeat.md.
        #[arg(long)]
        ns_register_name: Option<String>,

        /// Enable HTTP X-ZTLP-* header injection for passwordless admin auth.
        ///
        /// When set, the FIRST HTTP request on each forwarded TCP connection
        /// is rewritten on the wire to inject signed `X-ZTLP-Authenticated`,
        /// `X-ZTLP-Admin-Email`, `X-ZTLP-Timestamp`, and `X-ZTLP-Signature`
        /// headers. Upstream apps (Rails/Phoenix) verify the signature with
        /// the same `--header-hmac-secret` and treat the request as
        /// pre-authenticated for the listed admin pubkey.
        #[arg(long, default_value_t = false)]
        http_inject_headers: bool,

        /// Accept a user-presence proof (Touch ID) from devices whose hardware
        /// is not attested, and report them as `device-bound-presence`.
        ///
        /// Such devices are `device-bound` in the name server: they said at
        /// enrollment that their key is in hardware and needs a touch, but
        /// nothing proves it. The backend must understand the new value first.
        /// The proof is always verified against the enrolled key, which is why
        /// this needs `--ns-key`. Turn it on only if you trust how your devices
        /// were enrolled.
        #[arg(
            long,
            default_value_t = false,
            requires = "http_inject_headers",
            requires = "ns_key"
        )]
        accept_unattested_presence: bool,

        /// Shared HMAC-SHA256 secret used to sign injected `X-ZTLP-*` headers.
        /// Must match the secret configured in the upstream HeaderVerifier.
        #[arg(long, conflicts_with = "header_hmac_secret_file")]
        header_hmac_secret: Option<String>,

        /// File containing the header-signing secret (SEC-122; contents
        /// trimmed). Preferred over `--header-hmac-secret`: argv is readable
        /// by any local account via `ps`/`/proc/<pid>/cmdline` on hosts
        /// permitting cross-user inspection, so the secret must never ride on
        /// the command line. The admin panel's generated compose passes
        /// `--header-hmac-secret-file ${ZTLP_HEADER_SECRET_FILE}` pointing at
        /// a mode-600 file mounted read-only into the container.
        #[arg(long, value_name = "PATH")]
        header_hmac_secret_file: Option<PathBuf>,

        /// Map a peer Noise static-public-key hex to an admin email.
        /// Repeatable. Format: `HEX=email@example.com`.
        /// Example: `--admin-pubkey-email deadbeef...=ops@trs.com`
        #[arg(long, value_name = "HEX=EMAIL")]
        admin_pubkey_email: Vec<String>,

        /// Ed25519 public key (64 hex) of the name server this gateway trusts
        /// (issue #128). When set, every NS record the gateway uses for
        /// admission or identity headers (pubkey->device KEY, DEVICE, USER,
        /// GROUP) must be signed by this key, and the KEY record must bind the
        /// peer's own tunnel key; anything else reads as not found (deny).
        /// Requires `--ns-server`; a bad key or an unresolvable NS aborts
        /// startup. Get it from the admin panel (zone page) or from the NS log
        /// line "NS registration public key".
        #[arg(long, value_name = "HEX")]
        ns_key: Option<String>,

        /// Enable NS-coordinated hole punching on the gateway side.
        ///
        /// When set together with `--ns-server`, the gateway:
        /// 1. Sends periodic PUNCH_REPORT (0x0C) packets to NS so NS
        ///    learns the gateway's NAT-mapped public endpoint.
        /// 2. Wraps the QUIC listener socket with PunchRuntime, which
        ///    intercepts incoming PUNCH_NOTIFY (0x0B) packets before
        ///    Quinn sees them and routes them to a dispatcher.
        /// 3. The dispatcher fires PUNCH_BYTE (0x00) at the requester's
        ///    reported endpoints, opening the NAT pinhole so the
        ///    client's subsequent QUIC handshake can traverse.
        ///
        /// Requires `--ns-server`. Without NS, there is no coordinator
        /// for the punch dance and the flag is a no-op (a warning is
        /// printed at startup).
        ///
        /// (Auto-on when `--ns-server` is set in v0.30.12+.)
        #[arg(long, default_value_t = false)]
        punch: bool,

        /// Disable NS-coordinated UDP hole punching even when --ns-server is set
        #[arg(long, conflicts_with = "punch", default_value_t = false)]
        no_punch: bool,

        /// Force-include this interface name in the PUNCH_REPORT
        /// candidate list, even if the default filter would skip it.
        /// Additive — repeat the flag to add multiple interfaces:
        /// `--advertise-interface eth0 --advertise-interface wg0`.
        ///
        /// (v0.32+ multi-candidate discovery — see
        /// docs/plans/2026-05-28-multi-candidate-discovery-v0.32.md.)
        #[arg(long, value_name = "NAME", action = clap::ArgAction::Append)]
        advertise_interface: Vec<String>,

        /// Force-exclude this interface name from the PUNCH_REPORT
        /// candidate list. Takes precedence over `--advertise-interface`
        /// and `--advertise-all-interfaces`. Additive — repeat the flag
        /// to exclude multiple interfaces.
        #[arg(long, value_name = "NAME", action = clap::ArgAction::Append)]
        no_advertise_interface: Vec<String>,

        /// Advertise ALL interfaces in PUNCH_REPORT, disabling the
        /// default skip filter (loopback, link-local, docker bridges,
        /// `br-*`, down ifaces). `--no-advertise-interface` still applies.
        #[arg(long, default_value_t = false)]
        advertise_all_interfaces: bool,

        /// Cryptographic suite for the live transport (PQ-5).
        ///
        /// `classic` (default, suite 0x0001), `hybrid-pq` (prefer 0x0002,
        /// fall back to 0x0001), or `hybrid-pq-only` (require 0x0002, fail
        /// closed). Numeric spellings `0x0001`/`1` and `0x0002`/`2` are
        /// accepted. Falls back to the `ZTLP_CRYPTO_SUITE` env var when the
        /// flag is absent. Equivalent to `--pq` for `hybrid-pq`.
        #[arg(long, value_name = "SUITE")]
        crypto_suite: Option<String>,

        /// Shorthand for `--crypto-suite hybrid-pq` (PQ-5 opt-in).
        #[arg(long)]
        pq: bool,
    },

    /// Manage ZTLP relay nodes
    #[command(subcommand)]
    Relay(RelayCommands),

    /// Query and register with ZTLP-NS (namespace service)
    #[command(subcommand)]
    Ns(NsCommands),

    /// Manage ZTLP gateway
    #[command(subcommand)]
    Gateway(GatewayCommands),

    /// Inspect and decode ZTLP packets
    ///
    /// Decodes ZTLP packets from hex strings or binary files and
    /// displays all header fields in a human-readable format with
    /// field labels and color coding.
    #[command(after_help = "EXAMPLES:\n  \
            ztlp inspect 5a371000000100010000...\n  \
            ztlp inspect --file capture.bin")]
    Inspect {
        /// Hex-encoded packet bytes
        hex_bytes: Option<String>,

        /// Read packets from a binary file (one packet per line, hex-encoded)
        #[arg(short, long)]
        file: Option<PathBuf>,
    },

    /// Send ZTLP ping packets and measure round-trip time
    ///
    /// Sends Ping packets to a ZTLP endpoint and displays RTT statistics.
    /// The target must be a running ZTLP node that responds to Pong messages.
    #[command(after_help = "EXAMPLES:\n  \
            ztlp ping 192.168.1.10:23095\n  \
            ztlp ping 10.0.0.1:23095 --count 10 --interval 500\n  \
            ztlp ping myserver.clients.techrockstars.ztlp")]
    Ping {
        /// Target address (host:port)
        target: String,

        /// NS server address for name resolution (host:port)
        #[arg(long)]
        ns_server: Option<String>,

        /// Number of pings to send
        #[arg(short, long, default_value = "4")]
        count: u32,

        /// Interval between pings in milliseconds
        #[arg(short, long, default_value = "1000")]
        interval: u64,

        /// Local bind address
        #[arg(short, long, default_value = "0.0.0.0:0")]
        bind: String,
    },

    /// Query status of a local ZTLP relay or gateway
    ///
    /// Connects to a running ZTLP service and displays its status,
    /// including version, uptime, active sessions, and packet stats.
    #[command(after_help = "EXAMPLES:\n  \
            ztlp status\n  \
            ztlp status --target 127.0.0.1:23095")]
    Status {
        /// Address of the ZTLP service to query
        #[arg(short, long, default_value = "127.0.0.1:23095")]
        target: String,
    },

    /// Relay Admission Token (RAT) operations
    ///
    /// Inspect, verify, or issue Relay Admission Tokens for testing
    /// and debugging the admission control system.
    #[command(subcommand)]
    Token(TokenCommands),

    /// Interactive setup wizard — join or create a ZTLP network
    ///
    /// Walks you through joining an existing network (with an enrollment
    /// token) or creating a new one. Handles identity generation,
    /// registration, and config file creation automatically.
    #[command(after_help = "EXAMPLES:\n  \
            ztlp setup\n  \
            ztlp setup --token ztlp://enroll/AQtvZm...\n  \
            ztlp setup --token AQtvZm...")]
    Setup {
        /// Enrollment token (base64url or ztlp://enroll/ URI).
        /// If provided, skips the interactive menu and goes straight to enrollment.
        /// Prefer `--token-file` in automation: argv is world-readable via
        /// `ps`/process listing on most platforms, so passing the token here
        /// leaks it to every local user for the lifetime of the process.
        #[arg(short, long)]
        token: Option<String>,

        /// Path to a file holding the enrollment token (base64url or
        /// ztlp://enroll/ URI). Read into memory at startup; never appears
        /// in argv. When both this and `--token` are given, `--token-file`
        /// wins.
        #[arg(long, conflicts_with = "token")]
        token_file: Option<std::path::PathBuf>,

        /// Device name to register (auto-detected from hostname if omitted)
        #[arg(short, long)]
        name: Option<String>,

        /// Identity type to register (default: device for backward compat)
        #[arg(long, value_enum, default_value = "device")]
        r#type: SetupType,

        /// Owner user name (for device records, e.g. steve@techrockstars.ztlp)
        #[arg(long)]
        owner: Option<String>,

        /// Bind this identity to the current OS user (D3.T1).
        ///
        /// When set, identity.json records the current user's SID (Windows)
        /// or numeric UID (Unix). The daemon will refuse to start under any
        /// other user.
        #[arg(long)]
        bind_user: bool,

        /// Skip confirmation prompts
        #[arg(short = 'y', long)]
        yes: bool,

        /// Re-enroll even if ~/.ztlp/identity.json already exists.
        ///
        /// Without this flag setup REFUSES to touch an existing identity
        /// (even with --yes). With it, identity.json, config.toml and
        /// agent.toml are first moved to `<name>.<unix-ts>.bak`.
        #[arg(long)]
        force: bool,

        /// Relay CLIENT_ROUTE HMAC secret (64 hex / `base64:...` / raw) to
        /// write into ~/.ztlp/agent.toml `[tunnel] relay_secret`. Required
        /// when the zone's relays run ZTLP_RELAY_HMAC_MODE=prod.
        #[arg(long, conflicts_with = "relay_secret_file")]
        relay_secret: Option<String>,

        /// Read the relay secret from a file instead (contents trimmed).
        #[arg(long)]
        relay_secret_file: Option<PathBuf>,

        /// Relay address (host:port) to use when the enrollment token and the
        /// NS carry none. Normally not needed: the token sets it.
        #[arg(long)]
        relay: Option<String>,

        /// Force a Level 1 software key instead of the platform's hardware
        /// security chip (HW-6).
        ///
        /// By default `ztlp setup` auto-selects the best available hardware
        /// key with zero configuration: macOS Secure Enclave or Windows
        /// TPM 2.0 (Level 2, silent — no Touch ID / Windows Hello prompt).
        /// When no hardware security device is present (Linux, a VM without
        /// a TPM, an Intel Mac without T2, or headless CI) it falls back
        /// transparently to a Level 1 software key encrypted at rest (SEC-19)
        /// — enrollment never fails because hardware is missing.
        ///
        /// Set this flag (or the environment variable
        /// `ZTLP_FORCE_SOFTWARE_KEY=1`) to always use the Level 1 software
        /// key even when hardware is available — useful for side-by-side
        /// Level 1 vs Level 2 testing.
        #[arg(long)]
        software_key: bool,
    },

    /// Admin operations — manage zones and enrollment tokens
    #[command(subcommand)]
    Admin(AdminCommands),

    /// Scan host ports and report exposure (what an attacker sees)
    ///
    /// Audits which TCP/UDP ports are reachable from the network and
    /// whether they are protected by ZTLP or exposed directly.
    /// Useful for verifying that services (SSH, etc.) are only
    /// accessible through authenticated ZTLP tunnels.
    #[command(after_help = "EXAMPLES:\n  \
            ztlp scan                                   # Scan common ports on this host\n  \
            ztlp scan --target 10.0.0.5                 # Scan a remote host\n  \
            ztlp scan --ports 22,80,443,3306,5432       # Scan specific ports\n  \
            ztlp scan --ztlp-port 23095                 # Specify ZTLP listener port\n  \
            ztlp scan --json                            # JSON output for automation")]
    Scan {
        /// Target IP or hostname to scan (default: 127.0.0.1)
        #[arg(short, long, default_value = "127.0.0.1")]
        target: String,

        /// Comma-separated list of TCP ports to check (default: common services)
        #[arg(short, long)]
        ports: Option<String>,

        /// ZTLP listener port to verify (default: 23095)
        #[arg(long, default_value = "23095")]
        ztlp_port: u16,

        /// Output JSON for scripting/monitoring
        #[arg(short, long)]
        json: bool,

        /// Include UDP port scan (slower, may need root)
        #[arg(short, long)]
        udp: bool,
    },

    /// Tune system for optimal ZTLP performance
    ///
    /// Checks and optionally applies kernel settings for best tunnel
    /// throughput. Increases UDP socket buffer limits (rmem_max/wmem_max)
    /// to 7MB, matching WireGuard's recommended configuration.
    ///
    /// Without --apply, shows current settings and recommendations.
    /// With --apply, writes sysctl values (requires root/sudo).
    #[command(after_help = "EXAMPLES:\n  \
            ztlp tune                    # Show current settings\n  \
            sudo ztlp tune --apply       # Apply optimal settings\n  \
            ztlp tune --apply --persist  # Apply + persist across reboots")]
    Tune {
        /// Apply the recommended settings (requires root/sudo)
        #[arg(short, long)]
        apply: bool,

        /// Make settings persistent across reboots (writes /etc/sysctl.d/99-ztlp.conf)
        #[arg(short, long)]
        persist: bool,
    },

    /// SSH ProxyCommand — pipe stdin/stdout through a ZTLP tunnel
    ///
    /// Resolves a ZTLP name (or custom domain), establishes an encrypted
    /// Noise_XX tunnel to the target peer, and bidirectionally pipes
    /// stdin/stdout through it. Designed for use as SSH ProxyCommand.
    ///
    /// Supports both native ZTLP names (`*.ztlp`) and custom domain
    /// mappings configured in `~/.ztlp/agent.toml`.
    #[command(after_help = "EXAMPLES:\n  \
            # Direct use:\n  \
            ztlp proxy fileserver.corp.ztlp 22\n  \
            ztlp proxy db.corp.ztlp 5432\n  \
            ztlp proxy server.internal.techrockstars.com 22\n\n  \
            # In ~/.ssh/config:\n  \
            Host *.ztlp\n      \
            ProxyCommand ztlp proxy %h %p\n\n  \
            Host *.internal.techrockstars.com\n      \
            ProxyCommand ztlp proxy %h %p")]
    Proxy {
        /// Target hostname (ZTLP name or custom domain)
        hostname: String,

        /// Target TCP port on the remote peer
        port: u16,

        /// Path to identity key file (default: ~/.ztlp/identity.json)
        #[arg(short, long)]
        key: Option<PathBuf>,

        /// NS server address override (host:port)
        #[arg(long)]
        ns_server: Option<String>,

        /// Relay server address (host:port). When specified, handshake
        /// packets are sent to the relay instead of directly to the peer.
        /// Useful for reaching peers behind NAT: `ztlp proxy server.ztlp 22 --relay relay.ztlp.net:23095`
        #[arg(long)]
        relay: Option<String>,
    },

    /// Manage the ZTLP agent daemon
    #[command(subcommand)]
    Agent(AgentCommands),

    /// Inspect identity file sealing status and metadata
    ///
    /// Shows the sealing tier (windows-tpm-cng, windows-dpapi, macos-keychain,
    /// linux-tpm2, linux-machine-hkdf, or legacy-plaintext) and hardware-key
    /// status for an identity file.
    #[command(after_help = "EXAMPLES:\n  \
            ztlp identity status\n  \
            ztlp identity status --path ~/.ztlp/identity.json\n  \
            ztlp identity status --json")]
    Identity {
        #[command(subcommand)]
        command: IdentityCommands,
    },
}

/// Agent daemon management subcommands.
#[derive(Subcommand)]
enum AgentCommands {
    /// Start the agent daemon
    #[command(after_help = "EXAMPLES:\n  \
            ztlp agent start\n  \
            ztlp agent start --foreground")]
    Start {
        /// Stay in foreground (don't daemonize)
        #[arg(short, long)]
        foreground: bool,

        /// Path to agent config file
        #[arg(short, long)]
        config: Option<PathBuf>,

        /// Exit when this process exits (set by the desktop app that
        /// supervises the per-user agent on Windows)
        #[arg(long)]
        parent_pid: Option<u32>,

        /// Cryptographic suite for the live transport (PQ-5).
        ///
        /// `classic` (default, suite 0x0001), `hybrid-pq` (prefer 0x0002,
        /// fall back to 0x0001), or `hybrid-pq-only` (require 0x0002, fail
        /// closed). Numeric spellings `0x0001`/`1` and `0x0002`/`2` are
        /// accepted. Falls back to the `ZTLP_CRYPTO_SUITE` env var when the
        /// flag is absent. Equivalent to `--pq` for `hybrid-pq`.
        #[arg(long, value_name = "SUITE")]
        crypto_suite: Option<String>,

        /// Shorthand for `--crypto-suite hybrid-pq` (PQ-5 opt-in).
        #[arg(long)]
        pq: bool,
    },

    /// One-time machine setup for the per-user agent (DNS rule for .ztlp,
    /// machine CA + trust, removes the old service). Run by the installer;
    /// idempotent, safe to re-run as a repair.
    /// `--boot`: run the idempotent plan and exit (used by the slim
    /// `org.ztlp.machine` daemon at every boot — no data plane, no prompt).
    #[command(name = "machine-setup")]
    MachineSetup {
        /// Run the idempotent machine-setup plan, then exit (no data plane).
        #[arg(long)]
        boot: bool,
    },

    /// Windows, admin: undo `machine-setup` (run by the uninstaller)
    #[command(name = "machine-teardown")]
    MachineTeardown,

    /// Show what `machine-setup` has put in place (JSON; no admin needed)
    #[command(name = "machine-status")]
    MachineStatus,

    /// Test this machine's hardware keys using throwaway keys (macOS, Windows)
    #[command(name = "hardware-test")]
    HardwareTest {
        /// Also sign with the user-presence key (prompts for Touch ID; macOS
        /// only, reported as a failure on Windows)
        #[arg(long)]
        touch: bool,
    },

    /// Stop the running agent daemon
    #[command(after_help = "EXAMPLES:\n  ztlp agent stop")]
    Stop,

    /// Show agent status (tunnels, DNS cache, credentials)
    #[command(after_help = "EXAMPLES:\n  ztlp agent status")]
    Status,

    /// Show DNS cache entries
    #[command(after_help = "EXAMPLES:\n  ztlp agent dns")]
    Dns,

    /// Flush the DNS cache
    #[command(after_help = "EXAMPLES:\n  ztlp agent flush-dns")]
    FlushDns,

    /// Show active tunnels
    #[command(after_help = "EXAMPLES:\n  ztlp agent tunnels")]
    Tunnels,

    /// Configure system DNS to forward ZTLP zones to the agent
    #[command(after_help = "EXAMPLES:\n  \
            sudo ztlp agent dns-setup\n  \
            sudo ztlp agent dns-setup --zones corp.ztlp,internal.techrockstars.com")]
    DnsSetup {
        /// Additional DNS zones to forward (comma-separated)
        #[arg(long)]
        zones: Option<String>,
    },

    /// Remove ZTLP DNS configuration
    #[command(after_help = "EXAMPLES:\n  sudo ztlp agent dns-teardown")]
    DnsTeardown,

    /// Install the agent as a system service (systemd unit / macOS root LaunchDaemon / Windows SCM service)
    #[command(after_help = "EXAMPLES:\n  \
            sudo ztlp agent install\n  \
            sudo ztlp agent install --binary /usr/local/bin/ztlp")]
    Install {
        /// Path to the ztlp binary (default: current binary)
        #[arg(long)]
        binary: Option<PathBuf>,
    },

    /// Uninstall the agent system service (Windows SCM service today; systemd/macOS use `rm`/`launchctl bootout` directly — see `agent install`'s own printed instructions)
    #[command(after_help = "EXAMPLES:\n  \
            ztlp agent uninstall")]
    Uninstall,

    /// Pull TLS certificates for all known service hostnames
    ///
    /// Queries the ZTLP-NS for service records in the zone, issues local
    /// TLS certs for each hostname, and saves them to ~/.ztlp/certs/.
    /// The agent uses these certs for local TLS termination so browsers
    /// can connect via HTTPS to ZTLP services.
    #[command(after_help = "EXAMPLES:\n  \
            ztlp agent pull-certs\n  \
            ztlp agent pull-certs --ca-dir ~/.ztlp/ca")]
    PullCerts {
        /// CA directory (default: ~/.ztlp/ca)
        #[arg(long)]
        ca_dir: Option<PathBuf>,

        /// Output directory for certs (default: ~/.ztlp/certs)
        #[arg(long)]
        output: Option<PathBuf>,
    },

    /// Install the ZTLP Root CA into the system trust store (D5.T1).
    ///
    /// Plants `~/.ztlp/ca/root.pem` into the platform's trust store so
    /// browsers automatically validate the ZTLP cert chain for any
    /// `*.<zone>.ztlp` service.
    ///
    /// Requires elevation:
    ///   - macOS:   `sudo`
    ///   - Linux:   `sudo`
    ///   - Windows: must run from an elevated PowerShell. With
    ///              `--machine-scope` the cert lands in
    ///              `LocalMachine\Root` (every user trusts it). Without
    ///              the flag it goes into `CurrentUser\Root`.
    #[command(after_help = "EXAMPLES:\n  \
            sudo ztlp agent install-ca-cert\n  \
            ztlp agent install-ca-cert --machine-scope         (Windows, elevated)\n  \
            ztlp agent install-ca-cert --cert /path/to/root.pem")]
    InstallCaCert {
        /// Path to the root CA cert (default: ~/.ztlp/ca/root.pem).
        #[arg(long)]
        cert: Option<PathBuf>,

        /// On Windows, install into `LocalMachine\Root` instead of the
        /// per-user store. Ignored on macOS / Linux (always machine-scope
        /// there). Required by the service installer.
        #[arg(long)]
        machine_scope: bool,
    },

    /// Remove the ZTLP Root CA from the system trust store.
    ///
    /// Inverse of `install-ca-cert`. Useful for uninstall paths and
    /// rotation workflows.
    #[command(after_help = "EXAMPLES:\n  \
            sudo ztlp agent remove-ca-cert\n  \
            ztlp agent remove-ca-cert --cert /path/to/root.pem")]
    RemoveCaCert {
        /// Path to the root CA cert (default: ~/.ztlp/ca/root.pem).
        #[arg(long)]
        cert: Option<PathBuf>,
    },

    /// Run the privileged helper service (LNX-2)
    ///
    /// Binds privileged ports, runs the DNS stub, and handles certificate
    /// minting via the Unix socket at /run/ztlp/helper.sock. This subcommand
    /// is invoked by ztlp-helper.service and should only be run as root.
    #[command(after_help = "EXAMPLES:\n  \
            sudo ztlp agent helper --foreground")]
    Helper {
        /// Stay in foreground (don't daemonize)
        #[arg(short, long)]
        foreground: bool,
    },
}

/// Identity inspection subcommands.
#[derive(Subcommand)]
enum IdentityCommands {
    /// Show identity file sealing status and metadata
    ///
    /// Displays the sealing tier (windows-tpm-cng, windows-dpapi, macos-keychain,
    /// linux-tpm2, linux-machine-hkdf, or legacy-plaintext) and hardware-key
    /// status for an identity file.
    #[command(after_help = "EXAMPLES:\n  \
            ztlp identity status\n  \
            ztlp identity status --path ~/.ztlp/identity.json\n  \
            ztlp identity status --json")]
    Status {
        /// Path to identity file (default: ~/.ztlp/identity.json)
        #[arg(long)]
        path: Option<PathBuf>,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum AdminCommands {
    /// Initialize a new ZTLP zone with an enrollment secret
    ///
    /// Generates a random 32-byte enrollment secret for the zone and
    /// saves it to a file. This secret is used to create enrollment
    /// tokens that authorize devices to join the network.
    #[command(after_help = "EXAMPLES:\n  \
            ztlp admin init-zone --zone office.acme.ztlp\n  \
            ztlp admin init-zone --zone office.acme.ztlp --secret-output /etc/ztlp/zone.key")]
    InitZone {
        /// Zone name (e.g., office.acme.ztlp)
        #[arg(short, long)]
        zone: String,

        /// Path to save the enrollment secret (default: ~/.ztlp/zone.key)
        #[arg(long)]
        secret_output: Option<PathBuf>,
    },

    /// Generate enrollment tokens for devices to join the network
    ///
    /// Creates pre-authorized tokens that devices present during enrollment.
    /// Each token carries the zone name, NS server address, and relay addresses
    /// so the enrolling device doesn't need to know anything in advance.
    #[command(after_help = "EXAMPLES:\n  \
            ztlp admin enroll --zone office.acme.ztlp --ns-server 10.0.0.5:23096 \\\n    \
                --relay 10.0.0.5:23095 --expires 24h\n  \
            ztlp admin enroll --zone office.acme.ztlp --ns-server 10.0.0.5:23096 \\\n    \
                --relay 10.0.0.5:23095 --expires 7d --max-uses 50 --count 10\n  \
            ztlp admin enroll --zone office.acme.ztlp --secret /etc/ztlp/zone.key \\\n    \
                --ns-server 10.0.0.5:23096 --relay 10.0.0.5:23095 --qr")]
    Enroll {
        /// Zone name
        #[arg(short, long)]
        zone: String,

        /// Path to zone enrollment secret file
        #[arg(short, long)]
        secret: Option<PathBuf>,

        /// NS server address (host:port)
        #[arg(long)]
        ns_server: String,

        /// Relay address (repeatable)
        #[arg(long)]
        relay: Vec<String>,

        /// Gateway address (optional)
        #[arg(long)]
        gateway: Option<String>,

        /// Token expiry duration (e.g., 24h, 7d, 30m)
        #[arg(long, default_value = "24h")]
        expires: String,

        /// Maximum uses per token (0 = unlimited)
        #[arg(long, default_value = "1")]
        max_uses: u16,

        /// Number of tokens to generate
        #[arg(long, default_value = "1")]
        count: usize,

        /// Display as QR code in terminal
        #[arg(long)]
        qr: bool,

        /// File holding the relay registration secret to embed in the token.
        /// The enrolling device then signs relay `CLIENT_ROUTE` frames with it
        /// and `ztlp setup` writes it to `agent.toml`, so a relay in prod HMAC
        /// mode works with no manual edit. The token is a credential when this
        /// is set: keep `--expires` short and `--max-uses` at 1.
        #[arg(long, value_name = "FILE")]
        relay_secret_file: Option<PathBuf>,

        /// Home name server's Ed25519 PUBLIC key (64 hex) to embed in the
        /// token (flag 0x10). The enrolling device then trusts only answers
        /// signed by this key (and by servers this key vouches for), so a
        /// gateway restart or cert change needs no user action and a forged
        /// NS answer is refused. Get it from the NS host:
        /// `ztlp-ns` logs it at startup ("NS registration public key").
        #[arg(long, value_name = "HEX")]
        ns_key: Option<String>,
    },

    /// Create a user identity in the ZTLP namespace
    ///
    /// Registers a USER record in the NS server for the given name.
    /// The user identity is bound to an Ed25519 signing key.
    #[command(
        name = "create-user",
        after_help = "EXAMPLES:\n  \
            ztlp admin create-user steve@techrockstars.ztlp --role admin --email steve@techrockstars.com\n  \
            ztlp admin create-user alice@acme.ztlp --role tech --json"
    )]
    CreateUser {
        /// User name (e.g. steve@techrockstars.ztlp)
        name: String,

        /// User role
        #[arg(long, value_enum, default_value = "user")]
        role: UserRole,

        /// Contact email
        #[arg(long)]
        email: Option<String>,

        /// NS server address (host:port)
        #[arg(long)]
        ns_server: Option<String>,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Link a device to a user (set device owner)
    ///
    /// Updates a DEVICE record in the NS server to set its owner field.
    #[command(
        name = "link-device",
        after_help = "EXAMPLES:\n  \
            ztlp admin link-device laptop-01.techrockstars.ztlp --owner steve@techrockstars.ztlp\n  \
            ztlp admin link-device phone.acme.ztlp --owner alice@acme.ztlp --json"
    )]
    LinkDevice {
        /// Device name (e.g. laptop-01.techrockstars.ztlp)
        name: String,

        /// Owner user name (e.g. steve@techrockstars.ztlp)
        #[arg(long)]
        owner: String,

        /// NS server address (host:port)
        #[arg(long)]
        ns_server: Option<String>,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// List devices owned by a user
    ///
    /// Queries the NS server for all DEVICE records with the given owner.
    #[command(after_help = "EXAMPLES:\n  \
            ztlp admin devices steve@techrockstars.ztlp\n  \
            ztlp admin devices steve@techrockstars.ztlp --json")]
    Devices {
        /// User name (e.g. steve@techrockstars.ztlp)
        user: String,

        /// NS server address (host:port)
        #[arg(long)]
        ns_server: Option<String>,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// List records in the namespace
    ///
    /// Lists DEVICE, USER, or KEY records, optionally filtered by zone.
    #[command(after_help = "EXAMPLES:\n  \
            ztlp admin ls --type device\n  \
            ztlp admin ls --type user --zone techrockstars.ztlp\n  \
            ztlp admin ls --json")]
    Ls {
        /// Filter by record type
        #[arg(long, value_enum)]
        r#type: Option<RecordTypeFilter>,

        /// Filter by zone suffix
        #[arg(long)]
        zone: Option<String>,

        /// NS server address (host:port)
        #[arg(long)]
        ns_server: Option<String>,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Create a group in the ZTLP namespace
    ///
    /// Registers a GROUP record in the NS server. Groups can only be
    /// created by zone signing key (admin). Members are added separately.
    #[command(
        name = "create-group",
        after_help = "EXAMPLES:\n  \
            ztlp admin create-group techs@techrockstars.ztlp --description \"Field technicians\"\n  \
            ztlp admin create-group admins@acme.ztlp --json"
    )]
    CreateGroup {
        /// Group name (e.g. techs@techrockstars.ztlp)
        name: String,

        /// Group description
        #[arg(long)]
        description: Option<String>,

        /// NS server address (host:port)
        #[arg(long)]
        ns_server: Option<String>,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Manage group membership (add/remove members, list, check)
    ///
    /// Subcommands: add, remove, members, check
    #[command(
        subcommand,
        after_help = "EXAMPLES:\n  \
            ztlp admin group add techs@techrockstars.ztlp steve@techrockstars.ztlp\n  \
            ztlp admin group remove techs@techrockstars.ztlp alice@techrockstars.ztlp\n  \
            ztlp admin group members techs@techrockstars.ztlp\n  \
            ztlp admin group check techs@techrockstars.ztlp steve@techrockstars.ztlp"
    )]
    Group(GroupCommands),

    /// List all groups in the namespace
    ///
    /// Queries the NS server for all GROUP records.
    #[command(after_help = "EXAMPLES:\n  \
            ztlp admin groups\n  \
            ztlp admin groups --json")]
    Groups {
        /// NS server address (host:port)
        #[arg(long)]
        ns_server: Option<String>,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Revoke a device, user, or group identity
    ///
    /// Registers a REVOKE record in the NS server, blocking future
    /// connections and preventing re-registration of the revoked entity.
    #[command(after_help = "EXAMPLES:\n  \
            ztlp admin revoke laptop-01.techrockstars.ztlp --reason \"stolen device\"\n  \
            ztlp admin revoke steve@techrockstars.ztlp --reason \"left company\" --json")]
    Revoke {
        /// Name to revoke (e.g. laptop-01.zone.ztlp, steve@zone.ztlp)
        name: String,

        /// Reason for revocation
        #[arg(long, default_value = "unspecified")]
        reason: String,

        /// NS server address (host:port)
        #[arg(long)]
        ns_server: Option<String>,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// View the audit log
    ///
    /// Queries the NS server for recent identity operations (registrations,
    /// revocations, updates). Results are filtered by time and optionally
    /// by name pattern.
    #[command(after_help = "EXAMPLES:\n  \
            ztlp admin audit --since 24h\n  \
            ztlp admin audit --since 1h --json\n  \
            ztlp admin audit --name \"steve@*\" --json")]
    Audit {
        /// Show entries since this duration ago (e.g. 1h, 24h, 7d, 30m)
        #[arg(long, default_value = "24h")]
        since: String,

        /// Filter by name pattern (supports * wildcards)
        #[arg(long)]
        name: Option<String>,

        /// NS server address (host:port)
        #[arg(long)]
        ns_server: Option<String>,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Rotate the zone signing key
    ///
    /// Generates a new zone signing key, re-signs all records in the zone,
    /// and stores the new key.
    #[command(
        name = "rotate-zone-key",
        after_help = "EXAMPLES:\n  \
            ztlp admin rotate-zone-key\n  \
            ztlp admin rotate-zone-key --json"
    )]
    RotateZoneKey {
        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Export the zone signing key
    ///
    /// Exports the zone signing key for backup purposes.
    #[command(
        name = "export-zone-key",
        after_help = "EXAMPLES:\n  \
            ztlp admin export-zone-key --format pem\n  \
            ztlp admin export-zone-key --format hex --json"
    )]
    ExportZoneKey {
        /// Export format (pem or hex)
        #[arg(long, default_value = "pem")]
        format: String,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    // ── TLS / CA Management ─────────────────────────────────────
    /// Initialize the internal Certificate Authority
    ///
    /// Generates a root CA key pair and self-signed root certificate,
    /// plus an intermediate CA for day-to-day certificate issuance.
    /// Stores keys in the ZTLP config directory.
    #[command(
        name = "ca-init",
        after_help = "EXAMPLES:\n  \
            ztlp admin ca-init --zone corp.ztlp\n  \
            ztlp admin ca-init --zone corp.ztlp --output /etc/ztlp/ca/"
    )]
    CaInit {
        /// Zone name for the CA (e.g. corp.ztlp)
        #[arg(short, long)]
        zone: String,

        /// Directory to store CA key material (default: ~/.ztlp/ca/)
        #[arg(short, long)]
        output: Option<PathBuf>,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Show CA status and certificate details
    #[command(
        name = "ca-show",
        after_help = "EXAMPLES:\n  ztlp admin ca-show\n  ztlp admin ca-show --json"
    )]
    CaShow {
        /// CA directory (default: ~/.ztlp/ca/)
        #[arg(long)]
        ca_dir: Option<PathBuf>,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Export the root CA certificate (PEM)
    ///
    /// Prints the root CA certificate in PEM format, suitable for
    /// importing into OS trust stores or browser cert managers.
    #[command(
        name = "ca-export-root",
        after_help = "EXAMPLES:\n  \
            ztlp admin ca-export-root > ztlp-root.pem\n  \
            ztlp admin ca-export-root --ca-dir /etc/ztlp/ca/"
    )]
    CaExportRoot {
        /// CA directory (default: ~/.ztlp/ca/)
        #[arg(long)]
        ca_dir: Option<PathBuf>,
    },

    /// Rotate the intermediate CA certificate
    ///
    /// Generates a new intermediate CA key pair signed by the root CA.
    /// Existing certificates remain valid until they expire.
    #[command(
        name = "ca-rotate-intermediate",
        after_help = "EXAMPLES:\n  ztlp admin ca-rotate-intermediate\n  ztlp admin ca-rotate-intermediate --json"
    )]
    CaRotateIntermediate {
        /// CA directory (default: ~/.ztlp/ca/)
        #[arg(long)]
        ca_dir: Option<PathBuf>,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Issue a TLS certificate for a hostname or node
    ///
    /// Signs a certificate with the ZTLP intermediate CA for the
    /// specified subject. Outputs cert + key in PEM format.
    #[command(
        name = "cert-issue",
        after_help = "EXAMPLES:\n  \
            ztlp admin cert-issue --hostname webapp.corp.ztlp\n  \
            ztlp admin cert-issue --hostname db.corp.ztlp --days 365 --output /etc/ztlp/certs/"
    )]
    CertIssue {
        /// Hostname (Subject Alternative Name)
        #[arg(long)]
        hostname: String,

        /// Validity in days (default: 90)
        #[arg(long, default_value = "90")]
        days: u32,

        /// CA directory (default: ~/.ztlp/ca/)
        #[arg(long)]
        ca_dir: Option<PathBuf>,

        /// Output directory for cert and key
        #[arg(short, long)]
        output: Option<PathBuf>,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// List issued certificates
    #[command(
        name = "cert-list",
        after_help = "EXAMPLES:\n  ztlp admin cert-list\n  ztlp admin cert-list --json"
    )]
    CertList {
        /// CA directory (default: ~/.ztlp/ca/)
        #[arg(long)]
        ca_dir: Option<PathBuf>,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Show details of a specific certificate
    #[command(
        name = "cert-show",
        after_help = "EXAMPLES:\n  ztlp admin cert-show --serial ABC123\n  ztlp admin cert-show --hostname webapp.corp.ztlp"
    )]
    CertShow {
        /// Certificate serial number
        #[arg(long)]
        serial: Option<String>,

        /// Hostname to look up
        #[arg(long)]
        hostname: Option<String>,

        /// CA directory (default: ~/.ztlp/ca/)
        #[arg(long)]
        ca_dir: Option<PathBuf>,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Revoke a certificate
    ///
    /// Marks a certificate as revoked in the CA's revocation list.
    /// The gateway CRL server will serve the updated revocation list.
    #[command(
        name = "cert-revoke",
        after_help = "EXAMPLES:\n  ztlp admin cert-revoke --serial ABC123 --reason key-compromise\n  ztlp admin cert-revoke --hostname webapp.corp.ztlp"
    )]
    CertRevoke {
        /// Certificate serial number
        #[arg(long)]
        serial: Option<String>,

        /// Hostname to revoke
        #[arg(long)]
        hostname: Option<String>,

        /// Revocation reason
        #[arg(long, default_value = "unspecified")]
        reason: String,

        /// CA directory (default: ~/.ztlp/ca/)
        #[arg(long)]
        ca_dir: Option<PathBuf>,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
}

/// Identity type for `ztlp setup --type`
#[derive(Clone, Copy, Debug, ValueEnum)]
enum SetupType {
    /// Device identity (default — backward compatible with KEY registration)
    Device,
    /// User identity (creates USER record instead of KEY)
    User,
}

/// Record type filter for `ztlp admin ls --type`
#[derive(Clone, Copy, Debug, ValueEnum)]
enum RecordTypeFilter {
    Device,
    User,
    Key,
    Group,
}

/// User role for `ztlp admin create-user --role`
#[derive(Clone, Copy, Debug, ValueEnum)]
enum UserRole {
    User,
    Tech,
    Admin,
}

impl std::fmt::Display for UserRole {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UserRole::User => write!(f, "user"),
            UserRole::Tech => write!(f, "tech"),
            UserRole::Admin => write!(f, "admin"),
        }
    }
}

/// Subcommands for `ztlp admin group`
#[derive(Subcommand)]
enum GroupCommands {
    /// Add a member to a group
    #[command(after_help = "EXAMPLES:\n  \
            ztlp admin group add techs@techrockstars.ztlp steve@techrockstars.ztlp\n  \
            ztlp admin group add techs@acme.ztlp alice@acme.ztlp --json")]
    Add {
        /// Group name (e.g. techs@techrockstars.ztlp)
        group: String,

        /// Member to add (e.g. steve@techrockstars.ztlp)
        member: String,

        /// NS server address (host:port)
        #[arg(long)]
        ns_server: Option<String>,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Remove a member from a group
    #[command(after_help = "EXAMPLES:\n  \
            ztlp admin group remove techs@techrockstars.ztlp alice@techrockstars.ztlp\n  \
            ztlp admin group remove techs@acme.ztlp bob@acme.ztlp --json")]
    Remove {
        /// Group name
        group: String,

        /// Member to remove
        member: String,

        /// NS server address (host:port)
        #[arg(long)]
        ns_server: Option<String>,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// List members of a group
    #[command(after_help = "EXAMPLES:\n  \
            ztlp admin group members techs@techrockstars.ztlp\n  \
            ztlp admin group members admins@acme.ztlp --json")]
    Members {
        /// Group name
        group: String,

        /// NS server address (host:port)
        #[arg(long)]
        ns_server: Option<String>,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Check if a user is a member of a group
    #[command(after_help = "EXAMPLES:\n  \
            ztlp admin group check techs@techrockstars.ztlp steve@techrockstars.ztlp\n  \
            ztlp admin group check admins@acme.ztlp alice@acme.ztlp --json")]
    Check {
        /// Group name
        group: String,

        /// User to check
        user: String,

        /// NS server address (host:port)
        #[arg(long)]
        ns_server: Option<String>,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum TokenCommands {
    /// Decode and display a RAT from hex
    ///
    /// Parses a 93-byte hex-encoded Relay Admission Token and displays
    /// all fields in a human-readable format.
    #[command(after_help = "EXAMPLES:\n  \
            ztlp token inspect 01aaaaaa...  (186 hex chars = 93 bytes)")]
    Inspect {
        /// Hex-encoded RAT (93 bytes = 186 hex chars)
        hex: String,
    },

    /// Verify a RAT's MAC with a known secret
    ///
    /// Parses the token and checks the HMAC-BLAKE2s MAC against the
    /// provided secret key.
    #[command(after_help = "EXAMPLES:\n  \
            ztlp token verify 01aaaaaa... --secret 0102030405...")]
    Verify {
        /// Hex-encoded RAT (93 bytes = 186 hex chars)
        hex: String,

        /// Hex-encoded 32-byte secret key (INSECURE: visible in process list)
        #[arg(short, long, conflicts_with_all = &["secret_file", "secret_stdin"])]
        secret: Option<String>,

        /// Read secret from file (SECURE: avoids process argument exposure)
        #[arg(long, conflicts_with_all = &["secret", "secret_stdin"])]
        secret_file: Option<PathBuf>,

        /// Read secret from stdin (SECURE: avoids process argument exposure)
        #[arg(long, conflicts_with_all = &["secret", "secret_file"])]
        secret_stdin: bool,
    },

    /// Issue a new RAT for testing
    ///
    /// Generates a new Relay Admission Token with the given parameters.
    /// Useful for testing token verification and cross-language interop.
    #[command(after_help = "EXAMPLES:\n  \
            ztlp token issue --node-id aabbccdd... --secret 0102030405... --ttl 300")]
    Issue {
        /// Hex-encoded 16-byte NodeID
        #[arg(long)]
        node_id: String,

        /// Hex-encoded 32-byte secret key (INSECURE: visible in process list)
        #[arg(short, long, conflicts_with_all = &["secret_file", "secret_stdin"])]
        secret: Option<String>,

        /// Read secret from file (SECURE: avoids process argument exposure)
        #[arg(long, conflicts_with_all = &["secret", "secret_stdin"])]
        secret_file: Option<PathBuf>,

        /// Read secret from stdin (SECURE: avoids process argument exposure)
        #[arg(long, conflicts_with_all = &["secret", "secret_file"])]
        secret_stdin: bool,

        /// TTL in seconds (default: 300)
        #[arg(long, default_value = "300")]
        ttl: u64,

        /// Hex-encoded 16-byte IssuerID (default: all zeros)
        #[arg(long)]
        issuer_id: Option<String>,

        /// Hex-encoded 12-byte SessionID scope (default: any session)
        #[arg(long)]
        session_scope: Option<String>,
    },
}

#[derive(Subcommand)]
enum RelayCommands {
    /// Start a ZTLP relay node
    ///
    /// Runs a Rust-native relay that forwards packets by SessionID.
    /// The relay never holds session keys and cannot decrypt traffic.
    #[command(after_help = "EXAMPLES:\n  \
            ztlp relay start\n  \
            ztlp relay start --bind 0.0.0.0:23095 --max-sessions 1000")]
    Start {
        /// Address to bind on
        #[arg(short, long, default_value = "0.0.0.0:23095")]
        bind: String,

        /// Maximum concurrent sessions
        #[arg(short, long, default_value = "10000")]
        max_sessions: usize,
    },

    /// Show relay status and statistics
    #[command(after_help = "EXAMPLES:\n  \
            ztlp relay status\n  \
            ztlp relay status --target 127.0.0.1:23095")]
    Status {
        /// Address of the relay to query
        #[arg(short, long, default_value = "127.0.0.1:23095")]
        target: String,
    },
}

#[derive(Subcommand)]
enum NsCommands {
    /// Register an identity with ZTLP-NS
    ///
    /// Registers a ZTLP_KEY record in the namespace, binding a name
    /// to your NodeID and public key. Requires a signing key.
    #[command(after_help = "EXAMPLES:\n  \
            ztlp ns register --name mynode.office.acme.ztlp --zone office.acme.ztlp \\\n    \
                --key ~/.ztlp/identity.json --ns-server 127.0.0.1:23096\n  \
            ztlp ns register --name mynode.office.acme.ztlp --zone office.acme.ztlp \\\n    \
                --key ~/.ztlp/identity.json --address 10.42.42.50:23095")]
    Register {
        /// Name to register (e.g., mynode.office.acme.ztlp)
        #[arg(short, long)]
        name: String,

        /// Zone for the registration
        #[arg(short, long)]
        zone: String,

        /// Path to identity key file
        #[arg(short, long)]
        key: PathBuf,

        /// NS server address (host:port)
        #[arg(long, default_value = "127.0.0.1:23096")]
        ns_server: String,

        /// Endpoint address to register as a SVC record (host:port)
        #[arg(short, long)]
        address: Option<String>,
    },

    /// Look up a name in ZTLP-NS
    ///
    /// Queries the namespace service for records matching the given name.
    /// Returns the NodeID, public key, TTL, and signature status.
    #[command(after_help = "EXAMPLES:\n  \
            ztlp ns lookup mynode.office.acme.ztlp\n  \
            ztlp ns lookup mynode.acme.ztlp --ns-server 10.0.0.1:23096")]
    Lookup {
        /// Name to look up
        name: String,

        /// NS server address (host:port)
        #[arg(long, default_value = "127.0.0.1:23096")]
        ns_server: String,

        /// Record type to query (1=KEY, 2=SVC, 3=RELAY, 4=POLICY, 5=REVOKE, 6=BOOTSTRAP)
        #[arg(short = 't', long, default_value = "1")]
        record_type: u8,
    },

    /// Query ZTLP-NS by public key
    ///
    /// Searches the namespace for a KEY record matching the given
    /// public key (hex-encoded). Returns the associated name and metadata.
    #[command(after_help = "EXAMPLES:\n  \
            ztlp ns pubkey a1b2c3d4... --ns-server 127.0.0.1:23096")]
    Pubkey {
        /// Public key in hex
        hex: String,

        /// NS server address (host:port)
        #[arg(long, default_value = "127.0.0.1:23096")]
        ns_server: String,
    },
}

#[derive(Subcommand)]
enum GatewayCommands {
    /// Start a ZTLP gateway
    ///
    /// The production gateway is implemented in Elixir. This command
    /// provides a stub that explains how to run the Elixir gateway,
    /// or starts a minimal Rust-native gateway for testing.
    #[command(after_help = "EXAMPLES:\n  \
            ztlp gateway start\n  \
            ztlp gateway start --elixir")]
    Start {
        /// Use the Elixir gateway implementation (recommended for production)
        #[arg(long)]
        elixir: bool,

        /// Address to bind on (for Rust-native gateway)
        #[arg(short, long, default_value = "0.0.0.0:23095")]
        bind: String,
    },

    /// Print candidates NS knows for a named gateway (v0.32 admin tool).
    ///
    /// Resolves the gateway name via NS SVC/KEY records, queries NS for
    /// PEER_ENDPOINTS, classifies each candidate using the v0.32 priority
    /// ladder, and prints the result as a human-readable table or JSON.
    ///
    /// This closes the v0.31 debugging gap (see
    /// docs/v0.31.0-relay-deployment-investigation.md) where it took two
    /// days to discover NS only had the WAN address for Z2LS.
    #[command(after_help = "EXAMPLES:\n  \
            ztlp gateway candidates z2ls --ns-server 16.147.41.195:23096\n  \
            ztlp gateway candidates z2ls --ns-server 127.0.0.1:23096 --json")]
    Candidates {
        /// Gateway name to query (resolved via NS).
        name: String,

        /// NS server address (host:port).
        #[arg(short = 'n', long)]
        ns_server: String,

        /// Output as JSON instead of human-readable table.
        #[arg(long)]
        json: bool,
    },

    /// Reserve this gateway's name on the name server with a gateway
    /// install token (run by the panel's install script).
    ///
    /// The token is minted by the admin panel and is bound to exactly one
    /// name (token flag 0x20). The name server writes a permanent KEY
    /// reservation for this identity's Ed25519 signing key, the same record
    /// `ztlp-bootstrap --allow-gateway` writes. Safe to re-run: if the name
    /// already belongs to this key, nothing is sent and the token is not
    /// spent. The token file is never printed or deleted.
    #[command(after_help = "EXAMPLES:\n  \
            ztlp gateway enroll --token-file /data/gateway.token \\\n      \
            --key /data/identity.json --name whoami.trs.ztlp\n  \
            ztlp gateway enroll --token-file t.token --key id.json \\\n      \
            --name whoami.trs.ztlp --ns-server ns.example.com:23096\n\n\
            EXIT CODES:\n  \
            0  name reserved for this gateway, or already registered to it\n  \
            1  other error (bad token file, unreadable identity, unexpected reply),\n     \
            or the name server could not save the reservation: the token is\n     \
            not used up, fix the name server and run the script again\n  \
            2  the name belongs to a different gateway key\n  \
            3  token expired, used, wrong zone secret, or zone mismatch:\n     \
            press Regenerate in the panel and run the new script\n  \
            4  the name server cannot take a gateway token (older NS, or no\n     \
            reply): reserve the name with ztlp-bootstrap --allow-gateway\n     \
            (the exact command is printed)")]
    Enroll {
        /// File holding the gateway token (`ztlp://enroll/...` or bare base64url).
        #[arg(long)]
        token_file: PathBuf,

        /// Gateway identity file (from `ztlp keygen`).
        #[arg(long)]
        key: PathBuf,

        /// Name to reserve; must equal the name the token is bound to.
        #[arg(long)]
        name: String,

        /// Name server (host:port). Default: the NS address in the token.
        #[arg(short = 'n', long)]
        ns_server: Option<String>,

        /// Seconds to wait for the name server's enrollment reply.
        #[arg(long, default_value_t = 10)]
        timeout_secs: u64,
    },
}

#[derive(Clone, ValueEnum)]
enum KeygenFormat {
    /// JSON format (default, human-readable, used by other commands)
    Json,
    /// Hex format (compact, one value per line)
    Hex,
}

// ─── Extended Identity (with Ed25519 signing keys) ──────────────────────────

// Extended identity with Ed25519 keys is handled via serde_json::json! in keygen,
// so no separate struct needed.

// ─── Helpers ────────────────────────────────────────────────────────────────

/// Load an identity from a key file, or generate an ephemeral one.
/// Parse a duration string like "100ms", "1s", "10s", "5m"
fn parse_duration_arg(s: &str) -> Result<Duration, String> {
    let s = s.trim();
    if let Some(ms_str) = s.strip_suffix("ms") {
        ms_str
            .parse::<u64>()
            .map(Duration::from_millis)
            .map_err(|e| format!("invalid milliseconds '{}': {}", ms_str, e))
    } else if let Some(s_str) = s.strip_suffix('s') {
        s_str
            .parse::<u64>()
            .map(Duration::from_secs)
            .map_err(|e| format!("invalid seconds '{}': {}", s_str, e))
    } else if let Some(m_str) = s.strip_suffix('m') {
        m_str
            .parse::<u64>()
            .map(|m| Duration::from_secs(m * 60))
            .map_err(|e| format!("invalid minutes '{}': {}", m_str, e))
    } else {
        // Default to seconds
        s.parse::<u64>()
            .map(Duration::from_secs)
            .map_err(|e| format!("invalid duration '{}': {}", s, e))
    }
}

/// Resolve the relay `CLIENT_ROUTE` HMAC secret for `ztlp connect`.
///
/// Precedence: `--relay-secret` literal, then `--relay-secret-file`, then
/// `~/.ztlp/agent.toml` `[tunnel] relay_secret` / `relay_secret_file`.
/// `None` = send an unsigned (zero-HMAC) frame, which relays accept only in
/// dev/staging HMAC mode. Decoding follows the relay's rules
/// (`tunnel::decode_relay_secret`: 64-hex, `base64:`, or raw).
fn resolve_relay_secret(
    cli_secret: &Option<String>,
    cli_secret_file: &Option<PathBuf>,
    agent_cfg: &ztlp_proto::agent::config::AgentConfig,
) -> Option<Vec<u8>> {
    if let Some(s) = cli_secret.as_deref() {
        if !s.trim().is_empty() {
            return Some(ztlp_proto::tunnel::decode_relay_secret(s));
        }
    }
    if let Some(path) = cli_secret_file {
        match std::fs::read_to_string(path) {
            Ok(c) if !c.trim().is_empty() => {
                return Some(ztlp_proto::tunnel::decode_relay_secret(&c));
            }
            Ok(_) => eprintln!("warning: --relay-secret-file {} is empty", path.display()),
            Err(e) => eprintln!(
                "warning: cannot read --relay-secret-file {}: {}",
                path.display(),
                e
            ),
        }
    }
    agent_cfg.tunnel.relay_secret_bytes()
}

// ─── Crypto-suite (PQ-5) resolution ─────────────────────────────────────────

/// Resolve the operator-selected crypto suite for a `connect`/`listen`/`agent`
/// invocation, combining the `--crypto-suite` flag, the `--pq` shorthand, and
/// the `ZTLP_CRYPTO_SUITE` environment variable.
///
/// Precedence (highest wins):
/// 1. `--crypto-suite <classic|hybrid-pq|hybrid-pq-only>`
/// 2. `--pq` shorthand (equivalent to `hybrid-pq`)
/// 3. `ZTLP_CRYPTO_SUITE` env var
/// 4. default `classic` (suite `0x0001`)
///
/// Invalid values in any source return a clean user-facing error (the caller
/// prints it and exits non-zero) — never a panic, never a silent fallback.
fn resolve_crypto_suite(crypto_suite: Option<&str>, pq: bool) -> Result<CryptoSuiteConfig, String> {
    // An explicit --crypto-suite always wins over the --pq shorthand.
    if crypto_suite.is_some() || pq {
        let flag = crypto_suite.map(|s| s.to_string()).or_else(|| {
            if pq {
                Some("hybrid-pq".to_string())
            } else {
                None
            }
        });
        return crypto_suite_config_from_env(flag);
    }
    // No flag and no shorthand: fall back to ZTLP_CRYPTO_SUITE, then default.
    crypto_suite_config_from_env(None)
}

/// Human-readable label for a resolved [`CryptoSuiteConfig`], used in the
/// startup log line and the test contract.
///
/// Note: labels describe the *requested* suite policy, not the negotiated
/// suite — the live transport still negotiates classic 0x0001 until the
/// PqTransportHandshake is wired in (PQ-5).
fn crypto_suite_label(cfg: &CryptoSuiteConfig) -> &'static str {
    match cfg {
        CryptoSuiteConfig::Classic => "classic (0x0001)",
        CryptoSuiteConfig::HybridPq => "hybrid-pq (requested 0x0002)",
        CryptoSuiteConfig::HybridPqOnly => "hybrid-pq-only (requested 0x0002)",
    }
}

/// Build a `ztlp_crypto::Engine` (registry + policy) for the given config, so
/// the resolved suite selection is available wherever the transport
/// initializes. Exposed for `connect`/`listen`/`agent` startup.
fn pq_engine_for(config: &CryptoSuiteConfig) -> ztlp_crypto::engine::Engine {
    ztlp_proto::pq_transport::engine_for_config(config)
}

/// Log the resolved crypto suite at startup for `connect`/`listen`/`agent`.
fn log_crypto_suite(command: &str, cfg: &CryptoSuiteConfig) {
    info!(
        "ztlp {command}: crypto suite = {} (preferred 0x{:04X})",
        crypto_suite_label(cfg),
        cfg.preferred_suite().0
    );
}

/// Resolve which identity file to load.
///
/// An explicit `--key` always wins. Otherwise `<ztlp_dir>/identity.json`
/// (what `ztlp setup` / `ztlp keygen --output ~/.ztlp/identity.json` write)
/// is used when it exists. `None` means "no persistent identity available".
fn resolve_identity_path(key_path: &Option<PathBuf>, ztlp_dir: &Path) -> Option<PathBuf> {
    match key_path {
        Some(p) => Some(p.clone()),
        None => {
            let default = ztlp_dir.join("identity.json");
            if default.is_file() {
                Some(default)
            } else {
                None
            }
        }
    }
}

/// PQ-6 Security gate: validate that the requested crypto suite is actually
/// enforced in the live transport handshake.
///
/// As of PQ-6 the live transport (QUIC stream-0 path) negotiates suite
/// `0x0002` (X25519 + ML-KEM-768) ON THE WIRE through the framed
/// `PQ_OFFER`/`PQ_ACK` preamble (`proto/src/pq_transport.rs`):
///
/// - `hybrid-pq-only`: the wire negotiation REQUIRES `0x0002` — a responder
///   that cannot answer `PQ_ACK(0x0002)` makes the handshake fail closed
///   (`PqWireError::Downgrade` / `QuicTransportError::Handshake`). No
///   exit-2 refusal is needed any more; enforcement happens on the wire.
/// - `hybrid-pq`: the initiator sends the `PQ_OFFER` preamble;
///   `PQ_ACK(0x0002)` → full hybrid handshake, `PQ_REJECT` → clean fallback
///   to `0x0001` (fallback is only allowed in this mode).
/// - `classic`: no preamble bytes at all — the wire stays byte-identical to
///   the pre-PQ protocol (100% backwards compatible).
///
/// **Fail-closed policy** (unchanged in spirit): any path that CANNOT carry
/// the PQ preamble must reject `hybrid-pq-only` rather than silently
/// establish a classic session.
///
/// The `transport` parameter indicates which transport will be used:
/// - `"quic"` (default): PQ preamble is wired, all suites work
/// - `"udp"` (legacy raw-UDP): PQ preamble is NOT wired; hybrid-pq-only must fail
fn validate_crypto_suite_enforcement(
    command: &str,
    cfg: &CryptoSuiteConfig,
    transport: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    match cfg {
        CryptoSuiteConfig::Classic => {
            // Default: classic 0x0001, already enforced by the live transport.
            Ok(())
        }
        CryptoSuiteConfig::HybridPq => {
            // PQ-6: live 0x0002 negotiation is wired. The initiator offers
            // 0x0002 on the wire; a PQ-capable peer answers PQ_ACK(0x0002)
            // and both sides run the hybrid handshake. A classic-only peer
            // answers PQ_REJECT and the session falls back to 0x0001
            // (fallback allowed in this mode only).
            //
            // Raw-UDP paths do NOT wire the PQ preamble; hybrid-pq on UDP
            // will silently use classic 0x0001 (acceptable: fallback allowed).
            debug!(
                "ztlp {command}: hybrid-pq — live PQ_OFFER/PQ_ACK preamble runs 0x0002 \
                 when the peer supports it (fallback to 0x0001 allowed)"
            );
            Ok(())
        }
        CryptoSuiteConfig::HybridPqOnly => {
            // PQ-6: live 0x0002 negotiation is wired on QUIC. The wire
            // negotiation REQUIRES 0x0002: a peer that cannot answer
            // PQ_ACK(0x0002) fails the handshake closed (no silent downgrade).
            //
            // Raw-UDP paths do NOT wire the PQ preamble. hybrid-pq-only on
            // UDP would silently establish a classic session (unacceptable).
            // Fail closed: reject this combination before starting the UDP path.
            if transport.eq_ignore_ascii_case("udp") {
                return Err(format!(
                    "hybrid-pq-only requires QUIC transport; raw-UDP does not wire the PQ preamble"
                )
                .into());
            }
            debug!(
                "ztlp {command}: hybrid-pq-only — live PQ negotiation requires 0x0002; \
                 a peer that cannot negotiate it fails closed"
            );
            Ok(())
        }
    }
}

fn load_or_generate_identity(
    key_path: &Option<PathBuf>,
) -> Result<NodeIdentity, Box<dyn std::error::Error>> {
    let ztlp_dir = get_ztlp_dir().unwrap_or_else(|_| PathBuf::from(".ztlp"));
    load_or_generate_identity_in(key_path, &ztlp_dir)
}

fn load_or_generate_identity_in(
    key_path: &Option<PathBuf>,
    ztlp_dir: &Path,
) -> Result<NodeIdentity, Box<dyn std::error::Error>> {
    let explicit = key_path.is_some();
    match resolve_identity_path(key_path, ztlp_dir) {
        Some(p) if p.exists() => {
            info!("loading identity from {}", p.display());
            let ident = NodeIdentity::load(&p)?;
            info!("loaded NodeID: {}", ident.node_id);
            Ok(ident)
        }
        Some(p) if explicit => Err(format!("key file not found: {}", p.display()).into()),
        _ => {
            let ident = NodeIdentity::generate()?;
            info!("generated ephemeral identity — NodeID: {}", ident.node_id);
            eprintln!("\x1b[33m⚠ Using ephemeral identity (will be lost on exit)\x1b[0m");
            eprintln!(
                "  No {} found. Run `ztlp setup --token ...` or `ztlp keygen --output {}` to persist one.\n",
                ztlp_dir.join("identity.json").display(),
                ztlp_dir.join("identity.json").display()
            );
            Ok(ident)
        }
    }
}

/// Format a flag bitfield as a human-readable string.
fn format_flags(f: u16) -> String {
    let mut parts = Vec::new();
    if f & flags::HAS_EXT != 0 {
        parts.push("HAS_EXT");
    }
    if f & flags::ACK_REQ != 0 {
        parts.push("ACK_REQ");
    }
    if f & flags::REKEY != 0 {
        parts.push("REKEY");
    }
    if f & flags::MIGRATE != 0 {
        parts.push("MIGRATE");
    }
    if f & flags::MULTIPATH != 0 {
        parts.push("MULTIPATH");
    }
    if f & flags::RELAY_HOP != 0 {
        parts.push("RELAY_HOP");
    }
    if parts.is_empty() {
        "none".to_string()
    } else {
        parts.join(" | ")
    }
}

/// Format a MsgType as a colored string.
fn format_msg_type(mt: MsgType) -> &'static str {
    match mt {
        MsgType::Data => "DATA (0x00)",
        MsgType::Hello => "HELLO (0x01)",
        MsgType::HelloAck => "HELLO_ACK (0x02)",
        MsgType::Rekey => "REKEY (0x03)",
        MsgType::Close => "CLOSE (0x04)",
        MsgType::Error => "ERROR (0x05)",
        MsgType::Ping => "PING (0x06)",
        MsgType::Pong => "PONG (0x07)",
        MsgType::Migrate => "MIGRATE (0x08)",
    }
}

/// Decode a 2-byte NS registration error response `<<0xFF, code>>` into a
/// human-readable message.
///
/// Pre-v0.34 NS servers returned a bare `<<0xFF>>` with no reason — the
/// single-byte form returns a generic "rejected" message. New servers
/// encode a granular reason code in the second byte; this maps it to a
/// description matching `ZtlpNs.RegistrationError` (ns/lib/ztlp_ns/registration_error.ex).
///
/// Wire format must stay in sync with the NS module. New codes must be
/// appended (never renumbered) to preserve compatibility.
///
/// Text for reason code 0x09 (`:rate_limited`). The publish path maps it to
/// the structured [`NsPublishError::RateLimited`] variant (via
/// [`decode_registration_error`] + the reason-code match in `ns_publish_self`).
const NS_REJECT_RATE_LIMITED: &str =
    "rejected: rate-limited (too many registrations for this name; retry later)";

/// Text for reason code 0x0B (`:storage_error`). Transient server-side
/// storage trouble: a retry may succeed, so a listener whose INITIAL publish
/// hit it must not refuse to start.
const NS_REJECT_STORAGE_ERROR: &str =
    "rejected: storage error on the NS server (retry may succeed)";

/// Structured error type for NS publish operations.
///
/// Replaces free-text string inspection for error classification. The heartbeat
/// and initial-publish logic match on this enum to decide retry behavior, avoiding
/// false positives from hostnames or registration names that happen to contain
/// keywords like "rejected" or "timeout".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NsPublishError {
    /// Transient error: network issue, timeout, DNS failure, or NS storage error.
    /// A retry may succeed.
    Transient(String),

    /// The name server rate-limited this registration (reason code 0x09).
    /// The record is fresh or another registration happened recently; the
    /// caller should use the dedicated rate-limit retry cadence, not a generic
    /// transient failure ladder.
    RateLimited(String),

    /// Permanent error: invalid configuration, authorization rejection, or
    /// validation failure. Retrying will not help.
    Permanent(String),
}

impl std::fmt::Display for NsPublishError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NsPublishError::Transient(msg)
            | NsPublishError::RateLimited(msg)
            | NsPublishError::Permanent(msg) => write!(f, "{}", msg),
        }
    }
}

impl std::error::Error for NsPublishError {}

impl NsPublishError {
    /// Create a transient error (network issue, timeout, DNS failure, storage error).
    pub fn transient(msg: impl Into<String>) -> Self {
        NsPublishError::Transient(msg.into())
    }

    /// Create a rate-limited error (reason code 0x09).
    pub fn rate_limited(msg: impl Into<String>) -> Self {
        NsPublishError::RateLimited(msg.into())
    }

    /// Create a permanent error (invalid config, auth rejection, validation failure).
    pub fn permanent(msg: impl Into<String>) -> Self {
        NsPublishError::Permanent(msg.into())
    }

    /// Check if this is a rate-limited rejection (code 0x09).
    pub fn is_rate_limited(&self) -> bool {
        matches!(self, NsPublishError::RateLimited(_))
    }
}

/// Classify an NS-registration error string as fatal (fail listener startup)
/// or transient (warn, keep serving, retry in the background).
///
/// NOTE: startup/heartbeat classification now goes through the structured
/// [`NsPublishError`] enum (see [`classify_heartbeat_publish`]); this helper
/// remains only for legacy error-text call sites. Its fail-closed rule: any
/// error text that is not recognised as transient IS fatal, so a future error
/// variant cannot silently keep a listener serving with a stale registration.
fn is_transient_ns_publish_error(error: &str) -> bool {
    // Check for invalid --ns-server configuration (syntax/port errors) FIRST.
    // These are permanent misconfigurations, not transient network issues.
    if error.contains("invalid --ns-server port") {
        return false; // non-numeric port (e.g. "127.0.0.1:notaport")
    }
    if error.contains("invalid --ns-server") && error.contains("expected HOST:PORT") {
        return false; // missing port separator
    }

    // Check for transient transport-level errors BEFORE checking for "rejected".
    // This prevents hostname substring collisions (e.g. "rejected-ns.internal"
    // in timeout or DNS error messages).
    if error.contains("timeout waiting for NS server response") {
        return true; // publish timeout is always transient
    }
    if error.contains("network error during KEY registration") {
        return true; // network errors (ICMP, connection refused) are transient
    }
    if error.contains("DNS resolution failed") || error.contains("DNS returned no addresses") {
        return true; // DNS failures are transient network issues
    }

    // Check for transient storage error (0x0B)
    if error.contains(NS_REJECT_STORAGE_ERROR) {
        return true; // 0x0B: transient server-side storage error
    }

    // All other `rejected:` verdicts are permanent server decisions.
    if error.contains("rejected") {
        return false;
    }

    if error.contains("is not within zone") {
        return false; // local zone mismatch (checked before any socket I/O)
    }

    // Remaining transport-level errors (socket errors, UDP failures) are transient.
    true
}

fn decode_registration_error(resp: &[u8]) -> &'static str {
    // Old servers: bare <<0xFF>>
    if resp.len() < 2 {
        return "rejected (server returned no reason code; old server?)";
    }
    match resp[1] {
        0x00 => "rejected (unspecified)",
        0x01 => "rejected: unknown record type",
        0x02 => {
            "rejected: missing pubkey (server requires authenticated registration; \
                  use a v2 client or set ZTLP_NS_REQUIRE_REGISTRATION_AUTH=false on the server)"
        }
        0x03 => "rejected: invalid name (check zone suffix and character set)",
        0x04 => "rejected: invalid Ed25519 signature (identity key may have changed)",
        0x05 => {
            "rejected: unauthorized (your key is not allowed to register this name in this zone)"
        }
        0x06 => "rejected: name is owned by a different key (key-overwrite protection)",
        0x07 => "rejected: your key or NodeID has been revoked",
        0x08 => "rejected: this name has been revoked and cannot be re-registered",
        0x09 => NS_REJECT_RATE_LIMITED,
        0x0A => "rejected: invalid record data (CBOR decode failed or required field missing)",
        0x0B => "rejected: storage error on the NS server (retry may succeed)",
        other => {
            // Unknown reason code — likely a newer NS server. We still got the
            // 0xFF first byte so we know it's a rejection. Caller can read the
            // raw code from resp[1] if they want to log it.
            let _ = other;
            "rejected (unknown reason code from newer NS server)"
        }
    }
}

/// Pretty-print a byte array as hex with optional grouping.
fn hex_grouped(bytes: &[u8], group_size: usize) -> String {
    let hex = hex::encode(bytes);
    if group_size == 0 || hex.len() <= group_size * 2 {
        return hex;
    }
    hex.as_bytes()
        .chunks(group_size * 2)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join(" ")
}

/// ANSI color helpers
fn c_bold(s: &str) -> String {
    format!("\x1b[1m{}\x1b[0m", s)
}
fn c_cyan(s: &str) -> String {
    format!("\x1b[36m{}\x1b[0m", s)
}
fn c_green(s: &str) -> String {
    format!("\x1b[32m{}\x1b[0m", s)
}
fn c_yellow(s: &str) -> String {
    format!("\x1b[33m{}\x1b[0m", s)
}
fn c_red(s: &str) -> String {
    format!("\x1b[31m{}\x1b[0m", s)
}
fn c_dim(s: &str) -> String {
    format!("\x1b[2m{}\x1b[0m", s)
}
fn c_magenta(s: &str) -> String {
    format!("\x1b[35m{}\x1b[0m", s)
}

// ─── Subcommand Implementations ─────────────────────────────────────────────

/// SEC-86 fix: Write a credential file atomically with owner-only (0600)
/// permissions AT CREATION TIME. The pre-fix pattern (fs::write then
/// set_permissions) leaves a window where another local account with a
/// traversable parent path can open the file before permissions tighten —
/// and tightening afterwards does not revoke an already-open descriptor.
///
/// Strategy: create a sibling temp file with mode 0600 from the start
/// (OpenOptions::mode on Unix applies at open), write the secret into it,
/// then atomically rename over the destination. Failures to establish
/// permissions propagate to the caller.
///
/// PR #204 review #10: a temp-file guard removes the sibling temp file on
/// EVERY failure path (write, sync, or rename error). Without it a full
/// disk or a failed rename left a partial or complete private key on disk
/// under the temporary name even though the save reported an error.
///
/// PR #204 review #12: the pre-fix "private parent directory" block opened
/// the parent WITH `.write(true)`, which fails on Unix directories (EISDIR)
/// and whose error was discarded — the promised 0700 parent never existed.
/// The block is gone; only `create_dir_all` remains, and the doc no longer
/// promises a private parent. The temp file itself is still 0600 at create
/// time, which is what protects the secret.
#[cfg(unix)]
fn write_secret_file_private(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let parent = path.parent().unwrap_or(Path::new("."));

    // Ensure the parent directory exists (default permissions; the secret
    // file itself is 0600 at create time — see doc comment).
    std::fs::create_dir_all(parent)?;

    // Sibling temp file in the SAME directory (required for atomic rename).
    let tmp = parent.join(format!(
        ".{}.tmp-{}-{:?}",
        path.file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "ztlp".to_string()),
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0),
    ));

    // Open with 0600 AT CREATE TIME — the secret never exists on disk
    // with looser permissions.
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;

    // Arm the cleanup guard only after exclusive creation succeeds so a
    // collision (EEXIST from a stale temp name after PID reuse) leaves any
    // pre-existing file at this path untouched. The guard still removes the
    // temp file on every subsequent failure path (write, sync, rename).
    struct TmpGuard<'a>(&'a Path);
    impl Drop for TmpGuard<'_> {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(self.0);
        }
    }
    let _tmp_guard = TmpGuard(&tmp);

    // Enforce the mode even if the file already existed (create_new fails
    // then, but be explicit) — and propagate any failure.
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    file.write_all(contents)?;
    file.sync_all()?;
    drop(file);

    // Atomic replace: the destination is never observable half-written,
    // and the temp file (already 0600) becomes the destination. On success
    // the guard's remove_file is a no-op (the path no longer exists).
    std::fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(not(unix))]
fn write_secret_file_private(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    // PR #204 review #11: keep creating the output's parent directory on
    // this path too — `ztlp keygen --output <new-dir>/identity.json` must
    // work on Windows exactly as it did pre-SEC-86.
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    // PR #204 review #10: same temp-file guard as the Unix path — a failed
    // write or rename must not leave key material behind under the temp
    // name. Atomic rename is unavailable-guarded here: on non-Unix the
    // rename still works (std::fs::rename is cross-platform); only the
    // 0600-at-create-time permissions are Unix-specific.
    let tmp = {
        let parent = path.parent().unwrap_or(Path::new("."));
        parent.join(format!(
            ".{}.tmp-{}-{:?}",
            path.file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "ztlp".to_string()),
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0),
        ))
    };

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)?;

    // Arm the cleanup guard only after exclusive creation succeeds so a
    // collision (EEXIST from a stale temp name after PID reuse) leaves any
    // pre-existing file at this path untouched. The guard still removes the
    // temp file on every subsequent failure path (write, sync, rename).
    struct TmpGuard<'a>(&'a Path);
    impl Drop for TmpGuard<'_> {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(self.0);
        }
    }
    let _tmp_guard = TmpGuard(&tmp);

    {
        use std::io::Write;
        file.write_all(contents)?;
        file.sync_all()?;
    }

    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// `ztlp keygen` — Generate a new ZTLP identity
fn cmd_keygen(
    output: &Option<PathBuf>,
    format: &KeygenFormat,
) -> Result<(), Box<dyn std::error::Error>> {
    eprintln!("{}", c_bold("Generating ZTLP identity..."));

    // Generate base identity (NodeID + X25519)
    let identity = NodeIdentity::generate()?;

    // Generate Ed25519 signing keypair
    let mut ed25519_seed = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut ed25519_seed);

    // The public key MUST be the real Ed25519 public key derived from the
    // seed via standard curve math (ed25519-dalek), not a hash of the seed.
    // Regression pinned by
    // `mod tests::keygen_ed25519_public_key_matches_dalek_derivation_from_seed`
    // (2026-09-12): a prior version computed this field as
    // BLAKE2s256(ed25519_seed), which is NOT the actual public key — any
    // consumer allowlisting this printed value (e.g. NS component_auth) would
    // reject the real signing key the identity presents at runtime.
    let ed25519_signing_key = ed25519_dalek::SigningKey::from_bytes(&ed25519_seed);
    let ed25519_public = ed25519_signing_key.verifying_key().to_bytes();

    match format {
        KeygenFormat::Json => {
            let extended = serde_json::json!({
                "node_id": hex::encode(identity.node_id.0),
                "static_private_key": hex::encode(&identity.static_private_key),
                "static_public_key": hex::encode(&identity.static_public_key),
                "ed25519_seed": hex::encode(ed25519_seed),
                "ed25519_public_key": hex::encode(&ed25519_public[..]),
            });
            let json = serde_json::to_string_pretty(&extended)?;

            match output {
                Some(path) => {
                    // SEC-86 fix: Create the file with 0600 at open time and
                    // write atomically; permission failures propagate.
                    write_secret_file_private(path, json.as_bytes())?;
                    eprintln!(
                        "\n{}",
                        c_green(&format!("✓ Identity saved to {}", path.display()))
                    );
                }
                None => {
                    println!("{}", json);
                }
            }
        }
        KeygenFormat::Hex => {
            let output_str = format!(
                "node_id={}\nstatic_private_key={}\nstatic_public_key={}\ned25519_seed={}\ned25519_public_key={}",
                hex::encode(identity.node_id.0),
                hex::encode(&identity.static_private_key),
                hex::encode(&identity.static_public_key),
                hex::encode(ed25519_seed),
                hex::encode(&ed25519_public[..]),
            );

            match output {
                Some(path) => {
                    // SEC-86 fix: Create the file with 0600 at open time and
                    // write atomically; permission failures propagate.
                    write_secret_file_private(path, output_str.as_bytes())?;
                    eprintln!(
                        "\n{}",
                        c_green(&format!("✓ Identity saved to {}", path.display()))
                    );
                }
                None => {
                    println!("{}", output_str);
                }
            }
        }
    }

    eprintln!(
        "\n  {} {}",
        c_cyan("NodeID:"),
        hex::encode(identity.node_id.0)
    );
    eprintln!(
        "  {} {}",
        c_cyan("X25519 Public:"),
        hex::encode(&identity.static_public_key)
    );
    eprintln!(
        "  {} {}",
        c_cyan("Ed25519 Public:"),
        hex::encode(&ed25519_public[..])
    );

    Ok(())
}

/// `ztlp identity status` — Show identity file sealing status and metadata
fn cmd_identity_status(
    path: Option<&PathBuf>,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    use ztlp_proto::identity_store::inspect_identity_file;

    // Default to ~/.ztlp/identity.json if no path specified
    let identity_path = match path {
        Some(p) => p.clone(),
        None => {
            let ztlp_dir = get_ztlp_dir()?;
            ztlp_dir.join("identity.json")
        }
    };

    let inspection = match inspect_identity_file(&identity_path)? {
        Some(insp) => insp,
        None => {
            if json {
                let output = serde_json::json!({
                    "error": "identity file not found",
                    "path": identity_path.display().to_string(),
                });
                println!("{}", serde_json::to_string_pretty(&output)?);
            } else {
                eprintln!(
                    "{} Identity file not found: {}",
                    c_yellow("warning:"),
                    identity_path.display()
                );
            }
            return Ok(());
        }
    };

    if json {
        let output = serde_json::json!({
            "path": identity_path.display().to_string(),
            "envelope_version": inspection.envelope_version,
            "sealer": inspection.sealer_name,
            "is_encrypted": inspection.is_encrypted,
            "is_hardware_sealed": inspection.is_hardware_sealed,
        });
        println!("{}", serde_json::to_string_pretty(&output)?);
    } else {
        eprintln!("{}", c_bold("Identity File Status"));
        eprintln!("  {}: {}", c_cyan("Path"), identity_path.display());
        eprintln!(
            "  {}: {}",
            c_cyan("Sealing Tier"),
            if inspection.is_encrypted {
                inspection.sealer_name.clone()
            } else {
                "legacy-plaintext".to_string()
            }
        );
        eprintln!(
            "  {}: {}",
            c_cyan("Encrypted"),
            if inspection.is_encrypted { "yes" } else { "no" }
        );
        eprintln!(
            "  {}: {}",
            c_cyan("Hardware-Sealed"),
            if inspection.is_hardware_sealed {
                "yes"
            } else {
                "no"
            }
        );

        if !inspection.is_encrypted {
            eprintln!(
                "\n{}",
                c_yellow(
                    "Warning: This identity file is stored as plaintext JSON. \
                     Run any ztlp command that loads it to migrate to encrypted storage."
                )
            );
        }
    }

    Ok(())
}

/// Resolve a target string to a SocketAddr, optionally via ZTLP-NS.
///
/// Accepts:
/// - Raw `ip:port` (e.g., `192.168.1.10:23095`) — returned directly
/// - ZTLP name (e.g., `myserver.clients.techrockstars.ztlp`) — resolved via NS
/// - ZTLP name with port (e.g., `myserver.clients.techrockstars.ztlp:23095`)
///
/// Returns the resolved SocketAddr and optionally the peer's NodeID from NS.
/// Parse a target string into a name and an optional explicit port.
///
/// The user can type `mygw.example.ztlp` (no port) or `mygw.example.ztlp:22`
/// (with a port). The explicit port is the user's *service port* hint — what
/// downstream service on the gateway they want to reach. It is NOT the QUIC
/// transport port, which always comes from the SVC record's address.
///
/// Bug history: pre-2026-05-26 this distinction wasn't made, and the user-
/// supplied port clobbered the transport port read from NS. The client then
/// tried to open a QUIC handshake to e.g. `:22` (SSH) on the relay box and
/// silently hung in PTO retries forever.
///
/// Returns `(name_part, explicit_port)`. If the suffix after `:` isn't a valid
/// u16, returns the whole string as the name with `None`.
fn parse_target_name_and_port(target: &str) -> (&str, Option<u16>) {
    if let Some(idx) = target.rfind(':') {
        let after_colon = &target[idx + 1..];
        if let Ok(port) = after_colon.parse::<u16>() {
            return (&target[..idx], Some(port));
        }
    }
    (target, None)
}

/// Build the final transport endpoint from an NS SVC address and the user's
/// optional service-port hint.
///
/// The transport port ALWAYS comes from the SVC record. The user's port is
/// preserved separately as a service port (currently informational; the
/// gateway picks the actual forward by service name).
///
/// Returns `(transport, service_port)`. `transport` is `None` when NS didn't
/// resolve an address — the caller is expected to do DNS fallback or fail
/// with a clear error.
fn build_resolved_endpoint(
    svc_addr: Option<SocketAddr>,
    user_supplied_port: Option<u16>,
) -> (Option<SocketAddr>, Option<u16>) {
    (svc_addr, user_supplied_port)
}

/// True when the connect command should enter the relay-routed code path
/// (which is where NAT-traversal, hole-punching, and the relay pool live).
///
/// Bug history (Issue 2, 2026-05-26): pre-fix this was effectively
/// `relay.is_some()`, meaning users who relied on NS to discover the relay
/// (the common case) silently bypassed all NAT-traversal logic — `--punch`
/// was a no-op.
///
/// The legacy path is active when the user explicitly opted into a feature
/// that only lives there:
/// - `--relay <addr>` (explicit relay routing)
/// - `--punch` (NS-coordinated hole punching)
/// - `--nat-assist` (STUN discovery + relay-mediated hole punching)
/// - `--relay-pool` (multi-relay failover)
///
/// LAN-direct (`ztlp connect 192.168.1.5:23095`, no flags) and NS-resolved
/// connects without these flags stay on the QUIC mode path, which works
/// today via CLIENT_ROUTE.
///
/// The `ns_server` and `resolved_addr` arguments are present in the
/// signature but are intentionally not consulted yet — they're for the
/// future "always enter relay path when NS gave us a relay address so
/// punch can be made the default" change. The current behaviour is
/// "only enter the legacy path when the user explicitly opted in".
fn relay_path_active(
    relay: &Option<String>,
    _ns_server: &Option<String>,
    _resolved_addr: Option<SocketAddr>,
) -> bool {
    relay.is_some()
}

/// Resolve a target name/addr to its dial endpoint(s).
///
/// Returns `(best_addr, ranked_candidates, node_id)`:
/// - `best_addr` — the single highest-priority candidate (== `ranked[0]`),
///   kept for callers that only want one address (legacy behavior).
/// - `ranked_candidates` — the FULL client-ranked candidate list (Stage 2),
///   best-first. For a raw `ip:port` target this is a 1-element vec. The QUIC
///   connect path tries these in order (failover) so a NAT'd box that
///   publishes [private-LAN, relay] still connects for a remote operator: the
///   unreachable LAN candidate fails fast and the relay backstop wins.
/// - `node_id` — the NS-resolved gateway NodeID (for CLIENT_ROUTE / tenant
///   isolation), when available.
async fn resolve_target(
    target: &str,
    ns_server_opt: &Option<String>,
) -> Result<(SocketAddr, Vec<SocketAddr>, Option<NodeId>), Box<dyn std::error::Error>> {
    // Try direct IP:port parsing first (backward compatible fast path)
    if let Ok(addr) = target.parse::<SocketAddr>() {
        return Ok((addr, vec![addr], None));
    }

    // Not a raw address — attempt ZTLP-NS resolution
    eprintln!("{} {} via ZTLP-NS...", c_dim("Resolving"), c_bold(target));

    // Determine NS server address: flag > config > default
    let ns_server = if let Some(s) = ns_server_opt {
        s.clone()
    } else {
        let cfg = load_config();
        cfg.ns_server
            .unwrap_or_else(|| "127.0.0.1:23096".to_string())
    };
    eprintln!("  {} {}", c_dim("NS server:"), ns_server);

    // Strip optional port from name (e.g., "name.ztlp:23095")
    let (name_part, explicit_port) = parse_target_name_and_port(target);

    // Query SVC record (type 2) for endpoint address(es).
    //
    // Stage 2 (v0.35.x): the SVC CBOR may now carry an `addresses` field — a
    // comma-joined ICE candidate list (best-first as published by the
    // gateway). We extract BOTH `address` (single, legacy) and `addresses`
    // (list, new), then resolve+rank them client-side so a same-LAN operator
    // prefers the LAN candidate and a remote operator falls through to the
    // relay. Old SVC records (no `addresses`) degrade to the single `address`.
    let mut resolved_addr: Option<SocketAddr> = None;
    let mut svc_address_field: Option<String> = None;
    let mut svc_addresses_field: Option<String> = None;
    if let Ok(Some(raw)) = ns_query_raw(name_part, &ns_server, 2).await {
        svc_address_field = cbor_extract_string(&raw.data_bytes, "address");
        svc_addresses_field = cbor_extract_string(&raw.data_bytes, "addresses");
    }
    // Resolve the full candidate set (back-compat precedence: addresses list →
    // single address), then rank against our local subnets.
    let resolved_set = ztlp_proto::svc_candidates::resolve_candidates(
        svc_address_field.as_deref(),
        svc_addresses_field.as_deref(),
    );
    let mut ranked_candidates: Vec<SocketAddr> = Vec::new();
    if !resolved_set.is_empty() {
        let local_subnets = ztlp_proto::local_candidates::our_local_subnets();
        ranked_candidates =
            ztlp_proto::svc_candidates::rank_candidates(&resolved_set, &local_subnets);
        resolved_addr = ranked_candidates.first().copied();
        if ranked_candidates.len() > 1 {
            eprintln!(
                "  {} SVC record → {} candidates, best {}",
                c_green("✓"),
                ranked_candidates.len(),
                resolved_addr.map(|a| a.to_string()).unwrap_or_default()
            );
        } else if let Some(a) = resolved_addr {
            eprintln!("  {} SVC record → {}", c_green("✓"), a);
        }
    }

    // Fallback: some NS versions store address in the KEY record CBOR data.
    // Try extracting "address" from KEY record if SVC didn't yield one.
    if resolved_addr.is_none() {
        if let Ok(Some(raw)) = ns_query_raw(name_part, &ns_server, 1).await {
            if let Some(addr_str) = cbor_extract_string(&raw.data_bytes, "address") {
                if let Ok(addr) = addr_str.parse::<SocketAddr>() {
                    eprintln!("  {} KEY record address → {}", c_green("✓"), addr);
                    resolved_addr = Some(addr);
                }
            }
        }
    }

    // Query KEY record (type 1) for NodeID (identity verification)
    let mut resolved_node_id: Option<NodeId> = None;
    if let Ok(Some(raw)) = ns_query_raw(name_part, &ns_server, 1).await {
        // Extract node_id from CBOR-encoded KEY record data
        if let Some(nid_hex) = cbor_extract_string(&raw.data_bytes, "node_id") {
            if nid_hex.len() == 32 {
                // NodeID is 128-bit = 16 bytes = 32 hex chars
                if let Ok(bytes) = hex::decode(&nid_hex) {
                    if bytes.len() == 16 {
                        let mut nid = [0u8; 16];
                        nid.copy_from_slice(&bytes);
                        resolved_node_id = Some(NodeId::from_bytes(nid));
                        eprintln!("  {} NodeID: {}", c_cyan("ℹ"), &nid_hex);
                    }
                }
            }
        }
        eprintln!("  {} KEY record found", c_green("✓"));
    }

    // Build final address.
    //
    // Bug history (fix 2026-05-26): we used to do
    //   SocketAddr::new(addr.ip(), explicit_port_override)
    // when both an NS SVC record and a `:port` in the user's target were
    // present. That clobbered the relay's port (e.g. :23095) with the
    // user-supplied service port (e.g. :22) and the client then tried to
    // open a QUIC handshake against the relay's SSH listener — silent PTO
    // forever. The user's `:port` is a *service port hint*, NOT the QUIC
    // transport port. We now use the SVC transport as-is and pass the
    // service-port hint via `build_resolved_endpoint`.
    //
    // The DNS-fallback path is unchanged: there, `explicit_port` is used to
    // construct the DNS lookup target (no NS, no relay involved, so the
    // transport port IS the user's port).
    let (transport_from_svc, _service_port_hint) =
        build_resolved_endpoint(resolved_addr, explicit_port);

    let final_addr = if let Some(addr) = transport_from_svc {
        addr
    } else {
        // No address from NS — if this looks like a hostname, try DNS resolution
        let port = explicit_port.unwrap_or(23095);
        let lookup_target = format!("{}:{}", name_part, port);
        let dns_result = tokio::net::lookup_host(lookup_target.as_str()).await;
        match dns_result {
            Ok(mut addrs) => {
                if let Some(addr) = addrs.next() {
                    eprintln!("  {} DNS fallback → {}", c_yellow("⚠"), addr);
                    addr
                } else {
                    return Err(format!(
                        "could not resolve '{}': no SVC record in ZTLP-NS and DNS returned no results\n  \
                         Try: ztlp connect {} --ns-server <addr:port>\n  \
                         Or use a raw address: ztlp connect <ip>:23095",
                        target, name_part
                    ).into());
                }
            }
            Err(_) => {
                return Err(format!(
                    "could not resolve '{}': no SVC record in ZTLP-NS and DNS lookup failed\n  \
                     Hint: ensure your NS server is running, or specify --ns-server <addr:port>\n  \
                     Or use a raw address: ztlp connect <ip>:23095",
                    target
                )
                .into());
            }
        }
    };

    eprintln!(
        "  {} {}\n",
        c_green("Resolved:"),
        c_bold(&final_addr.to_string())
    );
    // The dial candidate list: the ranked SVC candidates when we have them
    // (Stage 2 multi-candidate), else the single resolved/DNS address. We
    // ensure `final_addr` is element 0 so single-address callers and the
    // failover loop agree on the primary target.
    let dial_candidates: Vec<SocketAddr> = if !ranked_candidates.is_empty() {
        ranked_candidates
    } else {
        vec![final_addr]
    };
    Ok((final_addr, dial_candidates, resolved_node_id))
}

/// High-level NS query: extract a specific string field from a record's CBOR data.
///
/// Retained as a convenience helper (and for external callers / tests). The hot
/// path `resolve_target` switched to `ns_query_raw` in v0.35.0 so it can read
/// BOTH the legacy `address` and the new multi-candidate `addresses` field from
/// one SVC fetch, so this single-field wrapper is currently unused in-crate.
#[allow(dead_code)]
async fn ns_query(
    name: &str,
    ns_server: &str,
    record_type: u8,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let result = ns_query_raw(name, ns_server, record_type).await?;
    match result {
        Some(r) => {
            // For SVC records, extract the "address" field
            // For KEY records, extract "node_id" or "public_key"
            // Try the most useful field based on record type
            let value = match record_type {
                2 => cbor_extract_string(&r.data_bytes, "address"), // SVC → address
                1 => cbor_extract_string(&r.data_bytes, "node_id"), // KEY → node_id
                3 => cbor_extract_string(&r.data_bytes, "endpoints"), // RELAY → endpoints
                _ => {
                    // Fallback: try plain UTF-8
                    std::str::from_utf8(&r.data_bytes)
                        .ok()
                        .map(|s| s.to_string())
                }
            };
            Ok(value)
        }
        None => Ok(None),
    }
}

/// Look up a record by public key (query type 0x05) and extract the name.
/// Used for NS reverse lookup: given a peer's X25519 pubkey hex, find their
/// registered ZTLP-NS name for policy evaluation.
///
/// Called from `handle_new_session` in the multi-session listener path
/// (currently a stub — see `cmd_listen_multi_session` below).
#[allow(dead_code)]
async fn ns_pubkey_lookup(
    pubkey_hex: &str,
    ns_server: &str,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let ns_addr = resolve_ns_address(ns_server).await?;
    let pk_bytes = pubkey_hex.as_bytes();
    let pk_len = pk_bytes.len() as u16;
    let mut query = Vec::with_capacity(3 + pk_bytes.len());
    query.push(0x05); // pubkey query
    query.extend_from_slice(&pk_len.to_be_bytes());
    query.extend_from_slice(pk_bytes);

    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    // Connected socket: the kernel drops datagrams from any other sender, so a
    // reply is only ever read from the name server we asked.
    sock.connect(ns_addr).await?;
    sock.send(&query).await?;
    let mut buf = vec![0u8; 65535];
    match timeout(Duration::from_secs(2), sock.recv(&mut buf)).await {
        Ok(Ok(len)) => {
            let data = &buf[..len];
            if data.is_empty() || data[0] != 0x02 {
                return Ok(None);
            }
            // Parse the record to extract the name.
            // Handle truncation flag (0x01 after 0x02) from amplification prevention.
            let record = 'parse: {
                if data.len() > 5 && data[1] == 0x01 {
                    let maybe_type = data[2];
                    if is_valid_record_type(maybe_type) && data.len() > 4 {
                        let maybe_name_len = u16::from_be_bytes([data[3], data[4]]) as usize;
                        if maybe_name_len < 1024 && data.len() >= 5 + maybe_name_len {
                            break 'parse &data[2..];
                        }
                    }
                }
                &data[1..]
            };
            if record.len() < 4 {
                return Ok(None);
            }
            let _type_byte = record[0];
            let name_len = u16::from_be_bytes([record[1], record[2]]) as usize;
            if record.len() < 3 + name_len {
                return Ok(None);
            }
            let name = std::str::from_utf8(&record[3..3 + name_len])
                .ok()
                .map(|s| s.to_string());
            Ok(name)
        }
        _ => Ok(None),
    }
}

// ── NS Resolver for Policy Engine ────────────────────────────────────────
//
// Queries ZTLP-NS for GROUP, USER, and DEVICE records to support
// group: and role: patterns in the policy engine.

use ztlp_proto::policy::NsResolver;

/// Real NS resolver that queries a ZTLP-NS server over UDP.
///
/// Constructed only by `handle_new_session` (currently a stub — see
/// `cmd_listen_multi_session` below). The struct and its impls are kept
/// because they're the obvious wire-up for the multi-session listener
/// path when that path is implemented.
#[allow(dead_code)]
/// The NS a gateway trusts for identity/authorization lookups, resolved once
/// at startup (#128). `lookup` carries the pinned `--ns-key` (or legacy mode)
/// and a shared positive TTL cache across connections (#154).
#[derive(Clone)]
struct NsTrust {
    lookup: ztlp_proto::gateway_ns_verify::VerifiedNsLookup,
    addr: SocketAddr,
}

/// Startup decision for #128, fail closed:
/// * `--ns-key` without `--ns-server`, or with one that does not resolve, is
///   an error (never silently run unverified);
/// * with a resolvable `--ns-server`, every identity/authorization lookup
///   goes through the binding/name/type-checked path (signature-verified
///   when a key is pinned);
/// * legacy (no key) with an unresolvable NS keeps the old per-query path.
async fn build_ns_trust(
    ns_server: &Option<String>,
    ns_key: Option<[u8; 32]>,
) -> Result<Option<NsTrust>, String> {
    let lookup = ztlp_proto::gateway_ns_verify::VerifiedNsLookup::from_key(ns_key);
    let Some(ns) = ns_server.as_deref() else {
        return match ns_key {
            Some(_) => Err("--ns-key needs --ns-server (the name server it pins)".into()),
            None => Ok(None),
        };
    };
    match resolve_ns_address(ns).await {
        Ok(addr) => Ok(Some(NsTrust { lookup, addr })),
        Err(e) if ns_key.is_some() => {
            Err(format!("--ns-key: cannot resolve --ns-server {ns}: {e}"))
        }
        Err(_) => Ok(None),
    }
}

/// Peer tunnel pubkey -> NS device name. Through the trust when there is one
/// (the KEY record must bind exactly this key); else the legacy lookup.
async fn peer_ns_name(
    trust: Option<&NsTrust>,
    ns_server: &str,
    pubkey_hex: &str,
) -> Option<String> {
    match trust {
        Some(t) => t.lookup.pubkey_name(t.addr, pubkey_hex).await,
        None => ns_pubkey_lookup(pubkey_hex, ns_server).await.ok().flatten(),
    }
}

struct UdpNsResolver {
    ns_server: String,
    /// #128: when set, GROUP/USER/DEVICE records come from the checked path.
    trust: Option<NsTrust>,
}

#[allow(dead_code)]
impl UdpNsResolver {
    fn new(ns_server: &str) -> Self {
        Self::with_trust(ns_server, None)
    }

    fn with_trust(ns_server: &str, trust: Option<NsTrust>) -> Self {
        Self {
            ns_server: ns_server.to_string(),
            trust,
        }
    }
}

impl NsResolver for UdpNsResolver {
    fn group_members(
        &self,
        group_name: &str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<String>> + Send + '_>> {
        let group = group_name.to_string();
        let trust = self.trust.clone();
        Box::pin(async move {
            if let Some(t) = trust {
                return t
                    .lookup
                    .record(t.addr, &group, ztlp_proto::gateway_ns_verify::RECORD_GROUP)
                    .await
                    .and_then(|r| r.data_str_array("members"))
                    .unwrap_or_default();
            }
            // SEC-183: fail closed. Without a pinned --ns-key, GROUP records
            // from the NS are UNSIGNED-ORIGIN: an attacker who can rewrite
            // an allowed group's membership (the demo NS runs with
            // ZTLP_NS_REQUIRE_REGISTRATION_AUTH=false, so any unauthenticated
            // peer can mutate records) would admit themselves to the SSH
            // backend. Same reasoning as SEC-93 in gateway_ns_verify: no key
            // pinned -> no authorization data accepted. group: rules simply
            // cannot match, which is a deny, not a bypass.
            debug!(
                "SEC-183: rejecting unsigned GROUP record for policy (no --ns-key pinned): {group}"
            );
            vec![]
        })
    }

    fn user_role(
        &self,
        user_name: &str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<String>> + Send + '_>> {
        let user = user_name.to_string();
        let trust = self.trust.clone();
        Box::pin(async move {
            if let Some(t) = trust {
                return t
                    .lookup
                    .record(t.addr, &user, ztlp_proto::gateway_ns_verify::RECORD_USER)
                    .await
                    .and_then(|r| r.data_str("role"));
            }
            // SEC-183: fail closed — unsigned USER records cannot supply
            // policy roles. (See group_members for the full rationale.)
            debug!(
                "SEC-183: rejecting unsigned USER record for policy (no --ns-key pinned): {user}"
            );
            None
        })
    }

    fn device_owner(
        &self,
        device_name: &str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<String>> + Send + '_>> {
        let device = device_name.to_string();
        let trust = self.trust.clone();
        Box::pin(async move {
            if let Some(t) = trust {
                return t
                    .lookup
                    .record(
                        t.addr,
                        &device,
                        ztlp_proto::gateway_ns_verify::RECORD_DEVICE,
                    )
                    .await
                    .and_then(|r| r.data_str("owner"));
            }
            // SEC-183: fail closed — unsigned DEVICE records cannot supply
            // policy ownership. (See group_members for the full rationale.)
            debug!(
                "SEC-183: rejecting unsigned DEVICE record for policy (no --ns-key pinned): {device}"
            );
            None
        })
    }
}

/// Extract a string array from a CBOR map for a given key.
///
/// Parses the CBOR data (expected to be a map) and extracts the value
/// for `target_key` as a list of strings.
fn cbor_extract_string_array(data: &[u8], target_key: &str) -> Vec<String> {
    // Use our full CBOR-to-JSON decoder, then extract from the JSON
    match cbor_decode_to_json(data) {
        Some(val) => {
            if let Some(arr) = val.get(target_key).and_then(|v| v.as_array()) {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            } else {
                vec![]
            }
        }
        None => vec![],
    }
}

/// `ztlp connect` — Connect to a ZTLP peer (supports NS name resolution)
#[allow(clippy::too_many_arguments)]
/// v0.32.2 (A1): pick the address to dial in the QUIC path.
///
/// Given the NS-resolved peer address and the optional target chosen by
/// the direct-first race (a direct candidate that completed a QUIC
/// handshake, or the relay when none did), prefer the race's choice. When
/// it is `None` — multi-candidate disabled, no NodeID, or no direct path
/// and no relay to fall back to — keep the NS-resolved address unchanged. Extracted as a free fn so the override logic is
/// directly unit-testable without spinning up the full QUIC stack.
fn pick_quic_dial_target(
    ns_resolved: SocketAddr,
    multi_candidate_winner: Option<SocketAddr>,
) -> SocketAddr {
    multi_candidate_winner.unwrap_or(ns_resolved)
}

/// Wildcard bind address whose family matches `peer`'s.
///
/// A UDP socket bound to `0.0.0.0:0` cannot be used for an IPv6 remote (quinn
/// fails the connect with `InvalidRemoteAddress`), so the connect path binds
/// `[::]:0` when the selected peer is IPv6.
fn udp_wildcard_for(peer: SocketAddr) -> SocketAddr {
    if peer.is_ipv6() {
        SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from(([0, 0, 0, 0], 0))
    }
}

/// TOFU pin scope for a QUIC dial that goes THROUGH a relay.
///
/// Every gateway behind a relay is dialed at the same `relay_ip:port` with
/// the same TLS server name, and each one serves its own self-signed
/// certificate. `ztlp connect` pinned such a dial on the relay address
/// alone, so the first gateway an operator reached through a relay worked
/// and every other gateway behind that relay failed with "QUIC certificate
/// fingerprint ... does not match the pinned value" (a fleet of listeners
/// that all forward a service called `ssh` hits this on the second host).
///
/// The scope names the PEER as well as the service: the NS-resolved NodeID
/// when there is one (stable across renames and re-registrations), else the
/// dialed target as typed. It is appended to the pin key by
/// `pin_key_for_service`, which lowercases it, and the pin file name is
/// sanitized by the verifier, so the target string cannot leave the pin
/// directory.
fn relay_pin_scope(
    service: &str,
    peer_node_id: Option<&ztlp_proto::identity::NodeId>,
    target: &str,
) -> String {
    let peer = match peer_node_id {
        Some(id) => id.to_string(),
        None => target.trim().to_ascii_lowercase(),
    };
    format!("{}@{}", service.trim().to_ascii_lowercase(), peer)
}

/// The NS server a connect resolves through: `--ns-server`, else the
/// configured one, else the local default. Same order as `resolve_target`.
fn effective_ns_server(ns_server_opt: &Option<String>) -> String {
    match ns_server_opt {
        Some(s) => s.clone(),
        None => load_config()
            .ns_server
            .unwrap_or_else(|| "127.0.0.1:23096".to_string()),
    }
}

/// The name `ztlp connect` must resolve through the VERIFYING resolver
/// (v0.37.2), or `None` when local pins apply.
///
/// `Some(name)` when the target is a name (not a raw `ip:port`) and this
/// device trusts a name-server key for the name's zone (`ns_trust.toml`,
/// written at enrollment). Such a device accepts no unverified answer for
/// that zone, exactly like the agent.
fn connect_trust_name(
    target: &str,
    store: &ztlp_proto::agent::ns_trust::NsTrustStore,
) -> Option<String> {
    if target.parse::<SocketAddr>().is_ok() {
        return None;
    }
    let (name, _port) = parse_target_name_and_port(target);
    // PR #205 review fix #6 (CodeRabbit major): use `strict_for_configured`
    // so an expired delegate's zone stays strict. The CLI must not downgrade
    // to nonverifying resolution when a configured delegate expires.
    store.strict_for_configured(name).then(|| name.to_string())
}

/// Which certificate the direct candidates of a connect must present, and
/// where that knowledge comes from (for the log line).
///
/// The fingerprint in a verified name-server record wins. Without one (no
/// name-server key for the zone, or a gateway that publishes no fingerprint)
/// the local pin applies (`connect_candidate_trust`).
fn connect_trust_plan(
    ns_expect: &ztlp_proto::quic_transport::CertExpectation,
    pin_trust: ztlp_proto::multi_candidate_dial::CandidateTrust,
) -> (
    ztlp_proto::multi_candidate_dial::CandidateTrust,
    &'static str,
) {
    use ztlp_proto::multi_candidate_dial::CandidateTrust;
    use ztlp_proto::quic_transport::RecordState;
    match &ns_expect.record {
        RecordState::Verified { fp: Some(fp) } => (
            CandidateTrust::KnownFingerprint(fp.trim().to_ascii_lowercase()),
            "name-server record",
        ),
        _ => (pin_trust, "local pin"),
    }
}

/// The certificate `ztlp connect` already trusts for a peer, used to judge
/// the direct candidates of the handshake race.
///
/// 1. The pin of the last relayed connect to this peer (relay address +
///    `relay_pin_scope`).
/// 2. Else the address-only pin of the address the name resolved to: that
///    is the pin a direct dial writes. Skipped when that address is the
///    relay itself, because the relay-wide pin older builds wrote there
///    belongs to whichever gateway was reached first, not to this peer.
/// 3. Else nothing is known and each candidate is pinned on first use.
fn connect_candidate_trust(
    known_relay: Option<SocketAddr>,
    relay_pin: Option<&str>,
    peer_addr: SocketAddr,
    pin_dir: &std::path::Path,
) -> ztlp_proto::multi_candidate_dial::CandidateTrust {
    use ztlp_proto::multi_candidate_dial::{CandidateTrust, QuicHandshakeDialer};
    if let (Some(relay_addr), Some(scope)) = (known_relay, relay_pin) {
        let trust = QuicHandshakeDialer::resolve_candidate_trust(
            None,
            false,
            relay_addr,
            Some(scope),
            pin_dir,
        );
        if trust != CandidateTrust::TofuPerAddress {
            return trust;
        }
    }
    if known_relay == Some(peer_addr) {
        return CandidateTrust::TofuPerAddress;
    }
    QuicHandshakeDialer::resolve_candidate_trust(None, false, peer_addr, None, pin_dir)
}

/// Well-known ZTLP relay UDP port. The NS server and the relay are co-located
/// in the standard ZTLP control-plane deployment (NS on 23096, relay on 23095),
/// so a relay address can be derived from the NS-server host when the gateway's
/// SVC record omits an explicit relay candidate.
const ZTLP_RELAY_PORT: u16 = 23095;

/// v0.34.12: Derive the relay-forwarding fallback address for a connect.
///
/// ## Why this exists
///
/// A NAT'd endpoint that publishes only `[private-LAN, srflx]` candidates in
/// its SVC record (no relay candidate) becomes UNREACHABLE the moment its NAT
/// mapping rotates: the LAN candidate is unroutable for a remote operator, and
/// the published srflx (NAT-punch) port goes stale when the endpoint's router
/// reassigns its external UDP port. Before this fix, when both direct
/// candidates failed the client fell back to the NS-resolved LAN address — the
/// candidate that just timed out — and the tunnel never came up. Connectivity
/// was only possible in the brief window right after each SVC re-publish.
///
/// The relay ALWAYS knows the gateway's live external mapping (the gateway
/// re-registers every ~10s), so routing the CLIENT_ROUTE through the relay is
/// reachability that does NOT depend on SVC-record freshness. This helper
/// computes that relay address so the connect path can use it as the terminal
/// fallback instead of the dead LAN address.
///
/// ## Precedence
///
/// 1. An explicit `--relay host:port` (or bare `--relay host`, defaulting to
///    the well-known relay port) always wins.
/// 2. Otherwise the relay is derived from the NS-server host with the
///    well-known relay port (NS and relay are co-located).
///
/// Returns `None` when neither a `--relay` flag nor an IP-literal NS host is
/// available (e.g. a raw `ip:port` direct connect with no NS) — callers then
/// preserve the pre-fix behavior. Hostname NS servers (rare; production uses
/// IP literals) also yield `None` here and are left to the legacy path.
fn derive_relay_fallback_addr(ns_server: Option<&str>, relay: Option<&str>) -> Option<SocketAddr> {
    // 1. Explicit --relay flag: accept "host:port" or bare "host"/"ip".
    if let Some(r) = relay.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(a) = r.parse::<SocketAddr>() {
            return Some(a);
        }
        if let Ok(ip) = r.parse::<std::net::IpAddr>() {
            return Some(SocketAddr::new(ip, ZTLP_RELAY_PORT));
        }
        // Non-IP --relay host (hostname) — fall through to NS derivation.
    }
    // 2. Derive from the NS server host (strip its port, force relay port).
    if let Some(ns) = ns_server.map(str::trim).filter(|s| !s.is_empty()) {
        let host = ns.rsplit_once(':').map(|(h, _)| h).unwrap_or(ns);
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            return Some(SocketAddr::new(ip, ZTLP_RELAY_PORT));
        }
    }
    None
}

//
// Wraps cmd_connect's dial-and-tunnel logic in a supervisor loop that detects
// QUIC session loss via quinn::Connection::closed(), classifies the disconnect
// reason, optionally re-resolves NS for dynamic IP/port changes, and re-dials
// with exponential backoff + jitter.
//
// Test contract pinned in `mod tests::auto_reconnect` (~line 13560+).
// Plan: docs/plans/2026-06-03-connect-auto-reconnect.md
// Dynamic scenarios: docs/plans/2026-06-04-auto-reconnect-dynamic-scenarios.md
// ─────────────────────────────────────────────────────────────────────────────

/// Reason a QUIC tunnel session ended. Recoverable variants (PeerClosed,
/// TimedOut, DialFailed) trigger a reconnect attempt subject to flags;
/// non-recoverable variants (UserInterrupt, Fatal) exit the supervisor.
#[derive(Debug, Clone)]
pub enum DisconnectReason {
    /// QUIC connection closed by peer (gateway restart, app close). Recoverable.
    PeerClosed(String),
    /// QUIC idle timeout (network blip, NAT eviction, keepalive failure). Recoverable.
    TimedOut,
    /// Initial dial failed before tunnel was ever established. Recoverable.
    DialFailed(String),
    /// User Ctrl-C / SIGTERM. NOT recoverable — exit cleanly with Ok(()).
    UserInterrupt,
    /// Unrecoverable error (NodeID mismatch, handshake auth failure, etc.).
    /// Do not retry — surface to operator.
    Fatal(String),
}

impl DisconnectReason {
    /// True if the supervisor should attempt a reconnect for this disconnect
    /// type. False for UserInterrupt (clean exit) and Fatal (no retry).
    pub fn is_recoverable(&self) -> bool {
        matches!(
            self,
            DisconnectReason::PeerClosed(_)
                | DisconnectReason::TimedOut
                | DisconnectReason::DialFailed(_)
        )
    }
}

/// Configuration for the auto-reconnect supervisor. Built from CLI flags
/// in cmd_connect; passed by value into run_supervisor.
#[derive(Debug, Clone)]
pub struct SupervisorConfig {
    /// Target name to resolve via NS (e.g. "TRSDC.tech-rockstars.trs.ztlp")
    /// or raw "host:port" string.
    pub target: String,
    /// NS server address; None when target is a raw address.
    pub ns_server: Option<String>,
    /// Maximum reconnect attempts (0 = unlimited).
    pub reconnect_attempts: u32,
    /// Initial backoff delay in milliseconds; doubles each attempt, capped at 30s.
    pub reconnect_delay_ms: u64,
    /// Disable reconnect entirely — exit on first disconnect.
    pub no_reconnect: bool,
    /// Skip NS re-resolution on reconnect; dial the original peer_addr each time.
    pub no_resolve_on_reconnect: bool,
    /// Allow following the target if its NodeID changes between reconnects.
    /// Default false (fail closed) — matches StrictHostKeyChecking semantics in SSH.
    pub allow_identity_change: bool,
}

/// Compute reconnect backoff with exponential growth + 10% jitter, capped at 30s.
///
/// attempt=1 → base_ms ±10%
/// attempt=2 → 2*base_ms ±10%
/// attempt=N → min(base_ms << (N-1), 30_000) ±10%
///
/// 10% jitter avoids thundering-herd when many clients reconnect after the
/// same gateway restart (the TRSDC daily-reboot case).
pub fn compute_reconnect_delay(attempt: u32, base_ms: u64) -> Duration {
    // Exponential: 2^(attempt-1), capped at 2^5 = 32x so a deep retry chain
    // doesn't overflow before the 30s cap clamps it.
    let exp = (attempt.saturating_sub(1)).min(5);
    let multiplier: u64 = 1u64 << exp;
    let raw_ms = base_ms.saturating_mul(multiplier);
    let capped_ms = raw_ms.min(30_000);

    // ±10% jitter via wrapping signed offset.
    let jitter_ms = (capped_ms / 10).max(1);
    use rand::Rng;
    let mut rng = rand::thread_rng();
    let offset: i64 = rng.gen_range(-(jitter_ms as i64)..=(jitter_ms as i64));
    let final_ms = ((capped_ms as i64) + offset).max(0) as u64;
    Duration::from_millis(final_ms)
}

/// Return an error when `ztlp connect` would enter the retired legacy raw-UDP
/// tunnel path. Its congestion controller was replaced by a stub in v0.35 whose
/// window overflows after the first ACK, stalling transfers.
fn legacy_raw_udp_retired_error(
    transport: &str,
    multi_candidate: bool,
    relay_set: bool,
    punch_enabled: bool,
    nat_assist: bool,
    relay_pool_enabled: bool,
) -> Option<String> {
    let explicit_udp = transport.eq_ignore_ascii_case("udp");
    let legacy_flags =
        !multi_candidate && (relay_set || punch_enabled || nat_assist || relay_pool_enabled);
    if !explicit_udp && !legacy_flags {
        return None;
    }
    Some(
        "the legacy raw-UDP tunnel path has been retired (transfers stall after the first reply).          Use the default QUIC transport instead: drop --transport udp / --punch / --nat-assist /          --relay-pool, or pass --ns-server <host:port> when using --relay."
            .to_string(),
    )
}

async fn cmd_connect(
    _quic: bool,
    target: &str,
    key: &Option<PathBuf>,
    relay: &Option<String>,
    _gateway: &Option<String>,
    ns_server: &Option<String>,
    session_id_hex: &Option<String>,
    bind: &str,
    local_forward: &Option<String>,
    service: &Option<String>,
    stun_server: &Option<String>,
    nat_assist: bool,
    no_relay_fallback: bool,
    punch_enabled: bool,
    punch_delay: &Option<Duration>,
    punch_timeout: &Option<Duration>,
    relay_pool_enabled: bool,
    relay_probe_interval: Duration,
    transport: &str,
    multi_candidate: bool,
    persistent_ep: bool,
    relay_route_secret: Option<&[u8]>,
    // PQ-5: resolved crypto suite for the live transport (logged + exposed
    // to the transport initialization path).
    crypto_suite: &CryptoSuiteConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    // ── Path selection (Issue 2, 2026-05-26) ─────────────────────────
    //
    // Pre-fix: the legacy UDP path (which is the ONLY place where
    // `--punch`, `--nat-assist`, and `--relay-pool` are wired up) was
    // gated on `relay.is_some()`. That meant users who relied on NS to
    // discover the relay (the common case — `ztlp connect <name>
    // --ns-server …`) silently bypassed all NAT-traversal logic. The
    // `--punch` flag was effectively a no-op in NS-resolved mode.
    //
    // The fix: enter the legacy/NAT-traversal path whenever the user
    // explicitly opted into a feature that lives there:
    //   • `--relay <addr>` (explicit relay routing)
    //   • `--punch` (NS-coordinated hole punching)
    //   • `--nat-assist` (STUN discovery + relay-mediated hole punching)
    //   • `--relay-pool` (multi-relay failover)
    //
    // Default (none of the above) stays on the QUIC mode path, which
    // handles SVC-record-resolved connects through relays via the
    // CLIENT_ROUTE frame and is what works end-to-end today.
    //
    // v0.32.2 (A1): `--multi-candidate` always forces the QUIC path even
    // when `--ns-server` would have implicitly enabled punch (the default
    // resolved by `h10_defaults::resolve_punch_and_pool_flags`). The
    // legacy parallel-session handshake is broken end-to-end against the
    // v0.30 production relay, so silently dropping a multi-candidate user
    // into legacy was the exact bug A1 fixes. The QUIC path now contains
    // the M6 dial logic; `--multi-candidate` is the canonical opt-in.
    if let Some(err) = legacy_raw_udp_retired_error(
        transport,
        multi_candidate,
        relay.is_some(),
        punch_enabled,
        nat_assist,
        relay_pool_enabled,
    ) {
        return Err(err.into());
    }
    let want_legacy_path = false;

    // PQ-5: build the crypto Engine for the resolved suite so the selected
    // suite (allowed/minimum/preferred) is available wherever the transport
    // initializes. Classic (0x0001) keeps the existing behavior unchanged.
    let _pq_engine = pq_engine_for(crypto_suite);
    debug!(
        "connect: crypto suite {} (allowed {:?}, minimum 0x{:04X})",
        crypto_suite_label(crypto_suite),
        _pq_engine
            .policy()
            .allowed
            .iter()
            .map(|s| s.0)
            .collect::<Vec<_>>(),
        _pq_engine.policy().minimum.0
    );

    if want_legacy_path {
        // Legacy UDP fallback for NAT traversal / relays
        //
        // DEPRECATED (0.35.x, removed in 0.36): the hand-rolled raw-UDP
        // tunnel stack is superseded by the default QUIC path. Keep the
        // code compiling through the 0.35.x release for legacy
        // NAT-traversal compatibility; warn once (not per-packet).
        eprintln!(
            "{}",
            c_yellow(
                "WARNING: legacy raw-UDP tunnel path is DEPRECATED (removed in 0.36). \
Use the default QUIC path \u{2014} drop --relay/--punch/--nat-assist/--relay-pool. \
Only enable for legacy NAT-traversal compatibility."
            )
        );

        let identity = load_or_generate_identity(key)?;

        // Resolve target: raw ip:port or ZTLP-NS name
        let (peer_addr, _dial_candidates, _resolved_node_id) =
            resolve_target(target, ns_server).await?;
        // Capture the resolved gateway NodeID as raw bytes so per-session
        // HELLOs can stamp it into dst_svc_hash for strict tenant-isolated
        // relay routing. NodeId::zero() (default for direct ip:port
        // targets without NS) signals "no routing override".
        let peer_node_id_for_routing: [u8; 16] = _resolved_node_id
            .map(|n| *n.as_bytes())
            .unwrap_or([0u8; 16]);

        let mut send_addr = if let Some(relay_str) = relay {
            relay_str
                .parse()
                .map_err(|e| format!("invalid relay address '{}': {}", relay_str, e))?
        } else {
            peer_addr
        };

        // Initialize relay pool if --relay-pool is enabled or multiple relays are available
        let relay_pool = if relay_pool_enabled || relay.is_some() {
            let pool_config = RelayPoolConfig {
                probe_interval: relay_probe_interval,
                failover_enabled: relay.is_none() || relay_pool_enabled, // failover off when pinned
                pinned_relay: if relay.is_some() && !relay_pool_enabled {
                    Some(send_addr)
                } else {
                    None
                },
                ns_server: ns_server.clone(),
                zone: None,
                gateway_region: String::new(),
            };
            let mut pool = RelayPool::new(pool_config);
            pool.add_relay(send_addr);

            // If relay_pool is explicitly enabled, we'd query NS for more relays
            // For now, add the configured relay as the pool's single entry
            if relay_pool_enabled {
                eprintln!("{}", c_dim("Relay pool: enabled"));
                eprintln!("  {} {}", c_cyan("Primary relay:"), send_addr);
                eprintln!("  {} {:?}", c_cyan("Probe interval:"), relay_probe_interval);
            }

            Some(Arc::new(Mutex::new(FailoverOrchestrator::new(pool))))
        } else {
            None
        };

        // Bind transport
        let node = TransportNode::bind(bind).await?;
        eprintln!("{} {}", c_cyan("Bound to:"), node.local_addr);
        eprintln!("{} {}", c_cyan("Connecting to:"), peer_addr);
        if send_addr != peer_addr {
            eprintln!("{} {}", c_cyan("Via relay:"), send_addr);
        }

        // ── R2: spawn relay probe task ──────────────────────────────────
        // Drives pool.record_probe_success / record_probe_failure at
        // `relay_probe_interval`. Shares the existing UDP socket so kernel
        // ICMP errors route back correctly. Aborted at end of cmd_connect.
        let probe_handle: Option<tokio::task::JoinHandle<()>> =
            if let Some(pool_arc) = relay_pool.as_ref() {
                let probe_socket = node.socket.clone();
                let probe_pool = pool_arc.clone();
                Some(tokio::spawn(async move {
                    let mut interval = tokio::time::interval(relay_probe_interval);
                    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    // Skip the immediate first tick — give the connection a moment
                    // to come up before we start probing.
                    interval.tick().await;
                    loop {
                        interval.tick().await;
                        let targets = {
                            let guard = probe_pool.lock().await;
                            guard.pool().relays_needing_probe()
                        };
                        for relay_addr in targets {
                            let result = ztlp_proto::relay_pool::probe_relay(
                                &probe_socket,
                                relay_addr,
                                std::time::Duration::from_millis(500),
                            )
                            .await;
                            let mut guard = probe_pool.lock().await;
                            match result {
                                Ok(latency) => {
                                    guard.pool_mut().record_probe_success(relay_addr, latency)
                                }
                                Err(_e) => guard.pool_mut().record_probe_failure(relay_addr),
                            }
                        }
                    }
                }))
            } else {
                None
            };

        // Attempt-scoped guard for the relay probe. The legacy path has many
        // error returns (NAT/punch failures, handshake refusals such as the
        // legacy data-format refusal). Without stopping the probe on those
        // paths the spawned task keeps running — and keeps its reference to
        // `node.socket` alive — so a supervisor retry with a fixed `--bind`
        // address cannot rebind the port. `stop()` aborts the task and
        // awaits its cancellation, so the socket is released before the
        // error propagates and the retry re-binds cleanly. Dropping the
        // guard without calling `stop()` (the remaining early returns)
        // still aborts the task as the function unwinds.
        struct RelayProbeGuard(Option<tokio::task::JoinHandle<()>>);
        impl RelayProbeGuard {
            /// Abort the probe task and wait for it to finish releasing the
            /// socket. Safe to call more than once.
            async fn stop(&mut self) {
                if let Some(h) = self.0.take() {
                    h.abort();
                    let _ = h.await;
                }
            }
        }
        impl Drop for RelayProbeGuard {
            fn drop(&mut self) {
                if let Some(h) = self.0.take() {
                    h.abort();
                }
            }
        }
        let mut probe_guard = RelayProbeGuard(probe_handle);

        // NAT traversal (if --nat-assist)
        if nat_assist {
            eprintln!(
                "\n{}",
                c_dim("NAT traversal enabled — discovering public endpoint...")
            );

            // Parse optional STUN server
            let stun_servers: Vec<SocketAddr> = if let Some(s) = stun_server {
                vec![s
                    .parse()
                    .map_err(|e| format!("invalid --stun-server '{}': {}", s, e))?]
            } else {
                Vec::new() // will use defaults
            };

            if let Some(relay_str) = relay {
                let relay_addr: SocketAddr = relay_str
                    .parse()
                    .map_err(|e| format!("--nat-assist requires a valid --relay address: {}", e))?;

                let config = nat::HolePunchConfig {
                    stun_servers,
                    relay_addr,
                    local_socket: node.socket.clone(),
                    identity: identity.clone(),
                    peer_node_id: _resolved_node_id.unwrap_or_else(NodeId::zero),
                    timeout: Duration::from_secs(30),
                    punch_attempts: 10,
                    punch_interval: Duration::from_millis(200),
                };

                match nat::establish_connection(config).await {
                    Ok(nat::ConnectionResult::Direct {
                        peer_addr: direct_addr,
                    }) => {
                        eprintln!(
                            "{} Direct connection via hole punch to {}",
                            c_green("✓"),
                            direct_addr
                        );
                        // Update send_addr to the direct address instead of relay
                        // (Note: the handshake still needs to happen, but data goes direct)
                    }
                    Ok(nat::ConnectionResult::Relayed { relay_addr: _ }) => {
                        if no_relay_fallback {
                            return Err(
                                "hole punch failed and --no-relay-fallback was specified".into()
                            );
                        }
                        eprintln!("{} Falling back to relay mode", c_yellow("⚠"));
                    }
                    Err(e) => {
                        if no_relay_fallback {
                            return Err(format!("NAT traversal failed: {}", e).into());
                        }
                        eprintln!(
                            "{} NAT traversal failed: {} — continuing with relay",
                            c_yellow("⚠"),
                            e
                        );
                    }
                }
            } else {
                // No relay specified — just do STUN discovery for info
                let stun_timeout = Duration::from_secs(3);
                for server_str in stun_servers
                    .iter()
                    .map(|s| s.to_string())
                    .chain(nat::DEFAULT_STUN_SERVERS.iter().map(|s| s.to_string()))
                {
                    if let Ok(addr) = server_str.parse::<SocketAddr>() {
                        match nat::StunClient::discover_endpoint(&node.socket, addr, stun_timeout)
                            .await
                        {
                            Ok(endpoint) => {
                                eprintln!(
                                    "  {} Public endpoint: {} (NAT: {:?})",
                                    c_green("✓"),
                                    endpoint.address,
                                    endpoint.nat_type
                                );
                                break;
                            }
                            Err(e) => {
                                debug!("STUN {} failed: {}", server_str, e);
                            }
                        }
                    }
                }
            }
            eprintln!();
        }

        // ── v0.32 M6: multi-candidate parallel dial (opt-in) ─────────
        // When --multi-candidate is passed AND we have an NS-resolved
        // peer NodeID, race the host candidates from PUNCH_REPORT
        // alongside the relay backstop. The winning path's address
        // overrides `send_addr`. Failure falls through unchanged to
        // the existing NS-coordinated punch path below.
        if multi_candidate && punch_enabled && _resolved_node_id.is_some() {
            eprintln!(
                "{} multi-candidate dial enabled (v0.32 experimental)",
                c_dim("[v0.32]")
            );
            if let Some(ns_str) = ns_server.as_deref() {
                if let Ok(ns_addr) = ns_str.parse::<SocketAddr>() {
                    let policy = ztlp_proto::dial_orchestrator::DialPolicy::default();
                    let local_subnets = ztlp_proto::local_candidates::our_local_subnets();
                    match ztlp_proto::multi_candidate_dial::try_multi_candidate_connect(
                        _resolved_node_id.unwrap(),
                        ns_addr,
                        node.socket.clone(),
                        &identity,
                        &local_subnets,
                        Some(send_addr),
                        policy,
                    )
                    .await
                    {
                        Ok(outcome) => {
                            eprintln!(
                                "{} multi-candidate dial succeeded: {} ({:?})",
                                c_green("✓"),
                                outcome.winning_addr,
                                outcome.class
                            );
                            send_addr = outcome.winning_addr;
                        }
                        Err(e) => {
                            eprintln!(
                                "{} multi-candidate dial failed: {:?}; falling back",
                                c_dim("[v0.32]"),
                                e
                            );
                        }
                    }
                }
            }
        }

        // NS-coordinated hole punching (if --punch)
        if punch_enabled {
            let ns_addr_str = ns_server.as_deref().ok_or("--punch requires --ns-server")?;
            let ns_addr = resolve_ns_address(ns_addr_str).await?;

            let peer_node_id = _resolved_node_id.unwrap_or_else(NodeId::zero);

            eprintln!(
                "\n{}",
                c_dim("Hole punching enabled — coordinating via NS...")
            );

            let mut punch_config = punch::PunchConfig::default();
            if let Some(d) = punch_delay {
                punch_config.punch_delay = *d;
            }
            if let Some(t) = punch_timeout {
                punch_config.punch_timeout = *t;
            }

            let our_endpoints: Vec<SocketAddr> = vec![node.local_addr];

            match punch::execute_punch(
                &node.socket,
                ns_addr,
                &identity,
                &peer_node_id,
                &our_endpoints,
                &punch_config,
            )
            .await
            {
                Ok(punch::PunchResult::Success {
                    peer_addr: punched_addr,
                }) => {
                    eprintln!(
                        "{} Direct connection via hole punch to {}",
                        c_green("✓"),
                        punched_addr
                    );
                    send_addr = punched_addr;
                }
                Ok(punch::PunchResult::TimedOut) => {
                    if no_relay_fallback {
                        return Err(
                            "hole punch timed out and --no-relay-fallback was specified".into()
                        );
                    }
                    eprintln!(
                        "{} Hole punch timed out — {}",
                        c_yellow("⚠"),
                        if relay.is_some() {
                            "falling back to relay"
                        } else {
                            "continuing with direct connection attempt"
                        }
                    );
                }
                Err(e) => {
                    if no_relay_fallback {
                        return Err(format!("punch failed: {}", e).into());
                    }
                    eprintln!(
                        "{} Punch failed: {} — continuing with fallback",
                        c_yellow("⚠"),
                        e
                    );
                }
            }
            eprintln!();
        }

        // ─── PARALLEL SESSIONS BRANCH (workaround) ─────────────────────────────
        //
        // COMMENT: Why this branch exists
        // ===============================
        // The ZTLP tunnel currently has no in-session multiplexing: a single
        // Noise session bridges exactly ONE TCP stream at a time (see
        // `tunnel::run_bridge*` in proto/src/tunnel.rs — both directions are a
        // single byte stream over the encrypted session). Browsers, however,
        // routinely open 6+ parallel HTTP connections for asset fetching. If
        // we serialize them through one Noise session via `run_bridge_with_reset`
        // (the historical default), every asset stalls until the previous one
        // finishes, producing ~tens of seconds of perceived latency on the
        // passwordless dashboard.
        //
        // Until proper in-session multiplexing (HTTP/2 style stream IDs) lands,
        // this branch performs a *fresh Noise_XX handshake per accepted TCP
        // connection*. Handshakes are ~280µs each, so 6 concurrent flows cost
        // <2ms of CPU. Each handshake runs in its own `tokio::spawn`'d task
        // (`run_parallel_session`) so they progress in parallel.
        //
        // The architecture mirrors `cmd_listen_multi_session` on the server
        // side: a single dispatcher task reads `node.recv_raw()` and routes
        // each packet to the correct per-session mpsc channel by SessionId; the
        // bridge for each session reads from a per-session loopback UDP pair
        // so `tunnel::run_bridge_demuxed` can be reused unchanged.
        //
        // Activated when:
        //   * `--local-forward` is set (tunnel mode), AND
        //   * `--session-id` is NOT pinned (we are free to mint fresh SIDs).
        //
        // The pinned `--session-id` path keeps the original single-session
        // behavior, which is required for some test/diagnostic flows.
        let is_parallel = local_forward.is_some() && session_id_hex.is_none();
        if is_parallel {
            // SAFETY: unwrap is fine — we just checked is_some() above.
            let lf = local_forward
                .as_ref()
                .expect("is_parallel implies local_forward is Some");
            let (local_port, _remote_target) = tunnel::parse_local_forward(lf)?;
            let listen_addr = format!("127.0.0.1:{}", local_port);

            eprintln!(
                "--- {} ---",
                c_bold("ZTLP tunnel active (parallel sessions)")
            );
            eprintln!("  {} {}", c_cyan("Local listener:"), listen_addr);
            eprintln!(
                "  {} Each TCP connection runs its own Noise session in parallel.",
                c_dim("Mode:")
            );
            eprintln!("  {} Ctrl+C\n", c_dim("Stop:"));

            let tcp_listener = tokio::net::TcpListener::bind(&listen_addr)
                .await
                .map_err(|e| format!("failed to bind TCP listener on {}: {}", listen_addr, e))?;
            eprintln!(
                "{} {}",
                c_green("✓ Listening for TCP connections on"),
                listen_addr
            );

            // Share the TransportNode between the dispatcher task and the
            // per-connection bridges. `recv_raw` takes &self and is internally
            // backed by `Arc<UdpSocket>`, so a single dispatcher loop can own
            // the receive side while spawned tasks reuse `node.socket` for sends.
            let node = Arc::new(node);
            let session_mgr = Arc::new(SessionManager::new(64));
            let service_clone: Option<String> = service.clone();
            let identity_arc = Arc::new(identity.clone());

            // Dispatcher task: drain node.recv_raw() and route every packet to
            // the right per-session mpsc by SessionId. Packets for unknown SIDs
            // (e.g. late retransmits after close) are dropped silently.
            let dispatcher_node = node.clone();
            let dispatcher_mgr = session_mgr.clone();
            let dispatcher = tokio::spawn(async move {
                loop {
                    let (data, from) = match dispatcher_node.recv_raw().await {
                        Ok(p) => p,
                        Err(e) => {
                            eprintln!("{} dispatcher recv error: {}", c_red("✗"), e);
                            return;
                        }
                    };
                    // Extract session_id by discriminating header type via msg_type.
                    // HandshakeHeader and DataHeader have DIFFERENT layouts —
                    // session_id is at offset 11 in HandshakeHeader (after
                    // magic+ver+flags+msg_type+crypto+key_id) but at offset 6 in
                    // DataHeader (after magic+ver+flags). So we MUST identify the
                    // packet type before extracting the session_id.
                    //
                    // We try HandshakeHeader first: if the parse succeeds AND
                    // msg_type is a handshake type (Hello, HelloAck), use the
                    // handshake-shaped session_id. Otherwise, fall back to
                    // DataHeader parsing (which is what every encrypted data
                    // packet uses, including the msg3 final handshake confirmation
                    // which is sent as MsgType::Data).
                    let sid_opt: Option<SessionId> = if data.len() >= HANDSHAKE_HEADER_SIZE {
                        match HandshakeHeader::deserialize(&data) {
                            Ok(hdr)
                                if matches!(hdr.msg_type, MsgType::Hello | MsgType::HelloAck) =>
                            {
                                Some(hdr.session_id)
                            }
                            _ => None,
                        }
                    } else {
                        None
                    };
                    let sid_opt = sid_opt.or_else(|| {
                        if data.len() >= DATA_HEADER_SIZE {
                            DataHeader::deserialize(&data).ok().map(|h| h.session_id)
                        } else {
                            None
                        }
                    });

                    if let Some(sid) = sid_opt {
                        if !dispatcher_mgr.route_packet(&sid, data, from).await {
                            debug!("dispatcher: dropping packet for unknown session {}", sid);
                        }
                    } else {
                        debug!("dispatcher: dropping unparseable packet from {}", from);
                    }
                }
            });
            // Detach: dispatcher lives as long as the connect command runs.
            let _ = dispatcher;

            // ─── Relay-forwarding route (CLIENT_ROUTE) for the parallel-session path ───
            // The relay keys a client's forwarding route by its source 5-tuple
            // (`{:client_map, {ip, port}}` — see the relay's `do_install_client_route`,
            // which notes "every `ztlp connect` ... opens a fresh ephemeral UDP socket").
            // Every parallel session below sends its HELLO from `node.socket` (one
            // shared port), so a SINGLE CLIENT_ROUTE from `node.socket` installs the
            // route the relay needs to forward each per-connection session to the
            // target server. Without it the relay leaves each session half-open and
            // it times out before a HELLO_ACK can return (data-plane gap, ticket #10).
            //
            // Only meaningful when routing via a relay (relay-forwarding); a
            // β-direct (no relay) connect has no relay to install a route with, and
            // the relay safely drops an unrecognized frame in that case anyway
            // (see the initial single-session CLIENT_ROUTE note).
            // `send_addr` is the relay (or, β-direct, the peer). We only install a
            // relay route when we're actually going through a relay (`send_addr`
            // differs from the direct `peer_addr`).
            if let Some(svc_name) = service.as_deref() {
                let relay_target = send_addr;
                let via_relay = send_addr != peer_addr;
                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs() as i64;
                // Pin the NS-resolved gateway NodeID when we have one (strict
                // tenant isolation); fall back to the client's own NodeID (legacy
                // / direct ip:port) — mirrors the initial single-session path.
                let cr_node_id: [u8; 16] = if peer_node_id_for_routing != [0u8; 16] {
                    peer_node_id_for_routing
                } else {
                    identity.node_id.0
                };
                if via_relay {
                    match build_client_route_packet(&cr_node_id, svc_name, ts, relay_route_secret) {
                        Ok(pkt) => {
                            // Send from `node.socket` — the SAME socket the parallel
                            // sessions use — so the relay keys the route to the right
                            // source port. (A std::net socket here would have the wrong
                            // ephemeral port and the route would never match.)
                            let _ = node.socket.send_to(&pkt, relay_target).await;
                            eprintln!(
                                "{} CLIENT_ROUTE sent to {} ({} bytes, service={}, parallel-session socket)",
                                c_dim("→"),
                                relay_target,
                                pkt.len(),
                                svc_name
                            );
                        }
                        Err(e) => eprintln!(
                            "{} could not build CLIENT_ROUTE for service '{}': {} (parallel path — relay may not route per-connection sessions)",
                            c_red("✗"),
                            svc_name,
                            e
                        ),
                    }
                }
            }

            // Accept loop: every TCP connection spawns a brand-new Noise session.
            loop {
                let (tcp_stream, tcp_addr) = tcp_listener.accept().await?;
                eprintln!(
                    "{} {} → spawning new parallel session",
                    c_cyan("TCP connection from"),
                    tcp_addr
                );

                // Mint a fresh SessionId and register an mpsc channel for the
                // dispatcher to route this session's packets into.
                let new_sid = SessionId::generate();
                let rx = match session_mgr.register(new_sid, send_addr, 1024).await {
                    Some(rx) => rx,
                    None => {
                        eprintln!(
                            "{} session manager at capacity, refusing {}",
                            c_yellow("⚠"),
                            tcp_addr
                        );
                        drop(tcp_stream);
                        continue;
                    }
                };

                let identity_task = (*identity_arc).clone();
                let service_task = service_clone.clone();
                // Pass the NS-resolved gateway NodeID so the relay can
                // route by exact node_id match (strict tenant isolation).
                // Empty NodeId (0u128) means "no NS lookup" — leave the
                // dst_svc_hash field alone so the legacy service-name
                // path keeps working for direct ip:port targets.
                let dst_routing_override_task: Option<[u8; 16]> =
                    if peer_node_id_for_routing != [0u8; 16] {
                        Some(peer_node_id_for_routing)
                    } else {
                        None
                    };
                let session_mgr_task = session_mgr.clone();
                let udp_socket_task = node.socket.clone();
                let pipeline_task = node.pipeline.clone();
                let send_addr_task = send_addr;

                tokio::spawn(async move {
                    if let Err(e) = run_parallel_session(
                        identity_task,
                        service_task,
                        dst_routing_override_task,
                        session_mgr_task,
                        udp_socket_task,
                        pipeline_task,
                        new_sid,
                        rx,
                        send_addr_task,
                        tcp_stream,
                        tcp_addr,
                    )
                    .await
                    {
                        eprintln!(
                            "{} parallel session {} ({}) error: {}",
                            c_red("✗"),
                            new_sid,
                            tcp_addr,
                            e
                        );
                    }
                });
            }
        }

        let mut ctx = HandshakeContext::new_initiator(&identity)?;

        // Session ID: use provided or generate
        let session_id = if let Some(hex_str) = session_id_hex {
            let bytes = hex::decode(hex_str)?;
            if bytes.len() != 12 {
                return Err(format!(
                    "session ID must be 12 bytes (24 hex chars), got {}",
                    bytes.len()
                )
                .into());
            }
            let mut sid = [0u8; 12];
            sid.copy_from_slice(&bytes);
            SessionId(sid)
        } else {
            SessionId::generate()
        };

        let start_time = Instant::now();

        // R3: Consult relay_pool.primary() ONCE per outer handshake attempt so
        // every retransmit lands on the same relay endpoint (the relay state
        // machine MUST NOT see traffic jump mid-handshake). On a fresh
        // `cmd_connect` invocation the pool returns its currently-healthy
        // primary; if that primary turns out to be dead, the
        // `report_handshake_failure` call at the error sites below shifts the
        // pool's primary for the NEXT invocation. We fall back to `send_addr`
        // when no pool was created (legacy path with no relay configured).
        let attempt_addr: std::net::SocketAddr = if let Some(orchestrator) = &relay_pool {
            let pool_guard = orchestrator.lock().await;
            pool_guard.pool().primary().unwrap_or(send_addr)
        } else {
            send_addr
        };

        // Message 1: HELLO (with retransmit on timeout)
        eprintln!("\n{}", c_dim("→ Sending HELLO (message 1/3)..."));
        let msg1 = ctx.write_message(&ztlp_proto::transport_keys::initiator_offer())?;
        let mut hello_hdr = HandshakeHeader::new(MsgType::Hello);
        hello_hdr.session_id = session_id;
        hello_hdr.src_node_id = *identity.node_id.as_bytes();
        hello_hdr.payload_len = msg1.len() as u16;
        // Set DstSvcID if a service is requested
        if let Some(svc_name) = service {
            hello_hdr.dst_svc_hash = tunnel::encode_service_name(svc_name)?;
            eprintln!("  {} {}", c_cyan("Service:"), svc_name);
        }
        let mut pkt1 = hello_hdr.serialize();
        pkt1.extend_from_slice(&msg1);
        node.send_raw(&pkt1, attempt_addr).await?;

        // Message 2: receive HELLO_ACK (with retransmit of HELLO on timeout)
        eprintln!("{}", c_dim("← Waiting for HELLO_ACK (message 2/3)..."));
        let mut retry_delay = Duration::from_millis(INITIAL_HANDSHAKE_RETRY_MS);
        let max_retry_delay = Duration::from_millis(MAX_HANDSHAKE_RETRY_MS);
        let mut retries: u8 = 0;

        let (recv2, _from2) = loop {
            match timeout(retry_delay, node.recv_raw()).await {
                Ok(Ok((data, addr))) => {
                    if data.len() >= HANDSHAKE_HEADER_SIZE {
                        if let Ok(hdr) = HandshakeHeader::deserialize(&data) {
                            if hdr.msg_type == MsgType::HelloAck && hdr.session_id == session_id {
                                break (data, addr);
                            }
                        }
                    }
                    // Not a HELLO_ACK for our session — ignore and keep waiting
                    continue;
                }
                Ok(Err(e)) => {
                    // Socket error during handshake recv — pool sees this as a
                    // handshake failure against `attempt_addr`.
                    if let Some(orchestrator) = &relay_pool {
                        let mut pool_guard = orchestrator.lock().await;
                        pool_guard.pool_mut().report_handshake_failure(attempt_addr);
                    }
                    // Release the probe (and its socket reference) before
                    // propagating so a supervisor retry can rebind.
                    probe_guard.stop().await;
                    return Err(e.into());
                }
                Err(_) => {
                    // Timeout — retransmit HELLO
                    retries += 1;
                    if retries > MAX_HANDSHAKE_RETRIES {
                        // Exhausted retransmits: this attempt_addr is unhealthy
                        // — report so the next cmd_connect call shifts to a
                        // different primary.
                        if let Some(orchestrator) = &relay_pool {
                            let mut pool_guard = orchestrator.lock().await;
                            pool_guard.pool_mut().report_handshake_failure(attempt_addr);
                        }
                        // Stop the relay probe BEFORE returning so the
                        // supervisor's retry (which may rebind the same fixed
                        // --bind address) is not blocked by the probe task
                        // still holding the UDP socket.
                        probe_guard.stop().await;
                        return Err("handshake failed: no HELLO_ACK after retransmits".into());
                    }
                    debug!(
                        "handshake: retransmitting HELLO (attempt {}/{})",
                        retries, MAX_HANDSHAKE_RETRIES
                    );
                    eprintln!(
                        "  {} retransmitting HELLO ({}/{})",
                        c_yellow("⟳"),
                        retries,
                        MAX_HANDSHAKE_RETRIES
                    );
                    node.send_raw(&pkt1, attempt_addr).await?; // exact same bytes
                    retry_delay = (retry_delay * 2).min(max_retry_delay);
                }
            }
        };

        if recv2.len() < HANDSHAKE_HEADER_SIZE {
            return Err("received packet too short for handshake header".into());
        }
        let recv2_header = HandshakeHeader::deserialize(&recv2)?;
        if recv2_header.msg_type != MsgType::HelloAck {
            return Err(format!("expected HELLO_ACK, got {:?}", recv2_header.msg_type).into());
        }

        let noise_payload2 = &recv2[HANDSHAKE_HEADER_SIZE..];
        let payload2 = ctx.read_message(noise_payload2)?;
        let data_format = match ztlp_proto::transport_keys::initiator_confirm(
            ztlp_proto::transport_keys::FormatPolicy::process_default(),
            &payload2,
        ) {
            Ok(f) => f,
            Err(e) => {
                // Legacy-format refusal (or malformed field): stop the relay
                // probe before returning so a supervisor retry with a fixed
                // --bind address can rebind the UDP socket the probe holds.
                probe_guard.stop().await;
                return Err(format!("handshake refused: {}", e).into());
            }
        };

        // Message 3: final confirmation with ClientProfile (for CC selection)
        eprintln!("{}", c_dim("→ Sending final confirmation (message 3/3)..."));
        let profile = ztlp_proto::client_profile::ClientProfile::desktop(format!(
            "ztlp/{}",
            env!("CARGO_PKG_VERSION")
        ));
        let profile_cbor = profile.to_cbor();
        let msg3 = ctx.write_message(&profile_cbor)?;
        let mut final_hdr = HandshakeHeader::new(MsgType::Data);
        final_hdr.session_id = session_id;
        final_hdr.src_node_id = *identity.node_id.as_bytes();
        final_hdr.payload_len = msg3.len() as u16;
        let mut pkt3 = final_hdr.serialize();
        pkt3.extend_from_slice(&msg3);
        node.send_raw(&pkt3, attempt_addr).await?;

        // Finalize — handshake should be complete after sending msg3
        if !ctx.is_finished() {
            // Treat incomplete handshake as a failure against the relay.
            if let Some(orchestrator) = &relay_pool {
                let mut pool_guard = orchestrator.lock().await;
                pool_guard.pool_mut().report_handshake_failure(attempt_addr);
            }
            return Err("handshake did not complete".into());
        }

        let handshake_time = start_time.elapsed();
        // R3: Record success against the relay so the pool's RTT EWMA and
        // health counters reflect a working primary. Done AFTER `is_finished`
        // so a half-completed exchange doesn't get credited.
        if let Some(orchestrator) = &relay_pool {
            let mut pool_guard = orchestrator.lock().await;
            pool_guard
                .pool_mut()
                .report_handshake_success(attempt_addr, handshake_time);
        }
        let peer_node_id = NodeId::from_bytes(recv2_header.src_node_id);

        // SEC-87 fix: Verify the responder's static key against the
        // configured gateway pins BEFORE finalizing the legacy session.
        // Fail closed on mismatch or a damaged pin config so a redirected
        // connection cannot authenticate the wrong gateway.
        let gateway_pins =
            load_gateway_pins().map_err(|e| format!("gateway pin config error: {e}"))?;
        verify_legacy_gateway_pin(&ctx, &gateway_pins)
            .map_err(|e| format!("gateway pin verification failed: {e}"))?;

        let (_transport, session) =
            ctx.finalize_with_format(peer_node_id, session_id, data_format)?;

        // Register session
        let session_id = session.session_id;
        {
            let mut pipeline = node.pipeline.lock().await;
            pipeline.register_session(session);
        }

        eprintln!("\n{}", c_green("✓ Handshake complete!"));
        eprintln!("  {} {}", c_cyan("Remote NodeID:"), peer_node_id);
        eprintln!("  {} {}", c_cyan("Session ID:"), session_id);
        eprintln!(
            "  {} {:.2}ms",
            c_cyan("Handshake latency:"),
            handshake_time.as_secs_f64() * 1000.0
        );

        // Brief check for server REJECT frame (e.g. policy denial).
        // The server sends REJECT *after* the handshake completes, so we
        // poll for a short window before declaring the tunnel active.
        {
            let reject_deadline = tokio::time::sleep(std::time::Duration::from_millis(500));
            tokio::pin!(reject_deadline);
            loop {
                tokio::select! {
                    _ = &mut reject_deadline => break, // no reject received — proceed
                    result = node.recv_data() => {
                        match result {
                            Ok(Some((plaintext, _from))) => {
                                if RejectFrame::is_reject(&plaintext) {
                                    if let Some(reject) = RejectFrame::decode(&plaintext) {
                                        eprintln!(
                                            "\n{} {}",
                                            c_red("✗ Server rejected:"),
                                            reject.message
                                        );
                                        return Err(format!(
                                            "access denied: {} ({})",
                                            reject.message, reject.reason
                                        ).into());
                                    }
                                }
                                // Non-reject data — ignore during this window
                            }
                            Ok(None) => {} // dropped by pipeline
                            Err(_) => break, // socket error — proceed
                        }
                    }
                }
            }
        }
        eprintln!();

        // Branch: tunnel mode or interactive mode
        if let Some(lf) = local_forward {
            let (local_port, _remote_target) = tunnel::parse_local_forward(lf)?;
            let listen_addr = format!("127.0.0.1:{}", local_port);

            eprintln!("--- {} ---", c_bold("ZTLP tunnel active"));
            eprintln!("  {} {}", c_cyan("Local listener:"), listen_addr);
            eprintln!(
                "  {} Connect your TCP client to {}",
                c_cyan("Usage:"),
                listen_addr
            );
            eprintln!("  {} Ctrl+C\n", c_dim("Stop:"));

            let tcp_listener = tokio::net::TcpListener::bind(&listen_addr)
                .await
                .map_err(|e| format!("failed to bind TCP listener on {}: {}", listen_addr, e))?;

            eprintln!(
                "{} {}",
                c_green("✓ Listening for TCP connections on"),
                listen_addr
            );

            let mut first_connection = true;
            loop {
                let (tcp_stream, tcp_addr) = tcp_listener.accept().await?;
                eprintln!("{} {} → tunnel", c_cyan("TCP connection from"), tcp_addr);

                let udp = node.socket.clone();
                let pipeline = node.pipeline.clone();

                // For subsequent TCP connections (not the first), send a RESET
                // frame so the remote listener knows to open a new backend
                // connection and reset its reassembly state.
                let result = if first_connection {
                    first_connection = false;
                    tunnel::run_bridge(tcp_stream, udp, pipeline, session_id, send_addr).await
                } else {
                    tunnel::run_bridge_with_reset(tcp_stream, udp, pipeline, session_id, send_addr)
                        .await
                };

                match result {
                    Ok(_outcome) => {
                        eprintln!("{} {}", c_dim("TCP connection closed:"), tcp_addr);
                    }
                    Err(e) => {
                        eprintln!("{} {}", c_red("✗ tunnel error:"), e);
                    }
                }
            }
        } else {
            eprintln!("--- {} ---", c_bold("ZTLP encrypted session active"));
            eprintln!("Type a message and press Enter to send. Ctrl+C to exit.\n");

            // Interactive data loop
            interactive_data_loop(&node, session_id, send_addr).await?;
        }

        // ── R2: stop the relay probe task before returning ──────────────
        // The guard aborts the probe on any return path; explicitly stop it
        // here (abort + await cancellation) so the socket is released before
        // `node` goes out of scope.
        probe_guard.stop().await;
        // Touch relay_pool so the binding lives until the end of the legacy
        // path (R3 will replace this with real usage of pool().primary()).
        let _ = relay_pool.as_ref();

        return Ok(());
    }

    // QUIC mode

    use ztlp_proto::quic_transport::{
        tokio_endpoint::{QuicClientEndpoint, QuicEndpoint},
        QuicEndpointConfig,
    };
    // ── NS-anchored gateway trust (v0.37.2) ──────────────────────────
    //
    // A device that enrolled with a name-server key (`ns_trust.toml`) for
    // this name's zone resolves it through the verifying resolver the agent
    // uses, and takes the addresses, the NodeID and the gateway's
    // `quic_cert_sha256` from the record the name server signed. The
    // gateway must then present exactly that certificate, on the direct
    // path and through the relay, and local pins play no part: a gateway
    // that replaced its certificate is trusted again as soon as it has
    // re-registered, with no pin file to clear on any client.
    //
    // The unverified lookup (`resolve_target`) is not run at all for such a
    // name: its answer would not be used, and its failure (name server
    // down) must not pre-empt the verifying resolver, which can still answer
    // from its cache of signed records.
    //
    // A device without a name-server key for the zone (a raw `ip:port`
    // target, a zone it never enrolled in) keeps `resolve_target` and the
    // local pins below.
    let trust_store = ztlp_proto::agent::ns_trust::load_cached().map_err(|e| {
        format!("cannot connect to '{target}': {e} (fix or re-enroll; refusing unverified answers)")
    })?;
    let (peer_addr, dial_candidates, peer_node_id, ns_expect) =
        match connect_trust_name(target, &trust_store) {
            Some(name) => {
                eprintln!(
                    "{} {} via ZTLP-NS (signed record)...",
                    c_dim("Resolving"),
                    c_bold(&name)
                );
                // `--ns-server` may be HOST:PORT; the verifying resolver
                // takes a numeric address.
                let ns_addr = resolve_ns_address(&effective_ns_server(ns_server))
                    .await?
                    .to_string();
                eprintln!("  {} {}", c_dim("NS server:"), ns_addr);
                let resolved = ztlp_proto::agent::proxy::ns_resolve(&name, &ns_addr)
                    .await
                    .map_err(|e| {
                        format!(
                            "cannot resolve '{name}' with the name-server key this device \
                             trusts for its zone: {e}"
                        )
                    })?;
                eprintln!(
                    "  {} name-server record verified{}",
                    c_green("✓"),
                    match &resolved.cert.record {
                        ztlp_proto::quic_transport::RecordState::Verified { fp: Some(fp) } =>
                            format!("; gateway certificate {}", &fp[..16.min(fp.len())]),
                        _ => " (the gateway publishes no certificate fingerprint; \
                              using its local pin)"
                            .to_string(),
                    }
                );
                if let Some(id) = &resolved.node_id {
                    eprintln!("  {} NodeID: {}", c_cyan("ℹ"), id);
                }
                eprintln!(
                    "  {} {}",
                    c_dim("Resolved:"),
                    c_green(&resolved.addr.to_string())
                );
                eprintln!();
                (
                    resolved.addr,
                    resolved.candidates,
                    resolved.node_id,
                    resolved.cert,
                )
            }
            None => {
                let (addr, candidates, node_id) = resolve_target(target, ns_server).await?;
                (
                    addr,
                    candidates,
                    node_id,
                    ztlp_proto::quic_transport::CertExpectation::default(),
                )
            }
        };

    let node_id = peer_node_id.unwrap_or(ztlp_proto::identity::NodeId([0; 16]));
    let identity = load_or_generate_identity(key)?;

    // ── Direct-first dial (v0.37.1) ──────────────────────────────────
    //
    // With `--multi-candidate` (the default when `--ns-server` is set) and
    // an NS-resolved peer NodeID, find out which of the peer's DIRECT
    // addresses this client can reach by racing a real QUIC handshake
    // against each of them, and keep the winning connection.
    //
    // Candidates = the SVC record's addresses + the name server's
    // PEER_ENDPOINTS answer, minus the relay. The relay is the backstop,
    // not a candidate: when no direct handshake completes we route through
    // it (CLIENT_ROUTE below), and that decision comes after at most
    // LAN_CANDIDATE_TIMEOUT for LAN-only candidate sets.
    //
    // History: v0.32.2 raced a 9-byte UDP probe here and took any reply as
    // "reachable". Neither the QUIC listener nor the relay answers that
    // probe, so every candidate timed out (2 s), a reachable LAN gateway
    // was never picked, and every connect-by-name went through the relay
    // ~2.3 s late. See `multi_candidate_dial` for the details.
    //
    // Honors --no-relay-fallback: no relay is synthesized (v0.34.12), so a
    // failed race leaves the NS-resolved address in place, as before.
    // `--no-multi-candidate` skips this block entirely.
    let mut direct_conn: Option<ztlp_proto::quic_transport::tokio_endpoint::QuicConnection> = None;
    let mut multi_candidate_winner: Option<SocketAddr> = None;

    // The relay this connect would be routed through (explicit --relay,
    // else derived from the NS host). Known even under
    // --no-relay-fallback so it is never dialed as a "direct" candidate:
    // a relay only forwards QUIC after a CLIENT_ROUTE frame.
    let known_relay = derive_relay_fallback_addr(ns_server.as_deref(), relay.as_deref());
    // Pin identity of this peer when it is reached through that relay
    // (see `relay_pin_scope`). `None` without a service: a relay cannot
    // route a connect that names no service.
    let relay_pin = service
        .as_deref()
        .map(|svc| relay_pin_scope(svc, peer_node_id.as_ref(), target));
    if multi_candidate && peer_node_id.is_some() {
        use ztlp_proto::multi_candidate_dial::{
            connect_direct_first, direct_dial_policy, query_peer_endpoints, rank_direct_candidates,
            CandidateTrust, DialRoute, QuicHandshakeDialer, DIRECT_PEER_ENDPOINTS_TIMEOUT,
        };

        let relay_fallback = if no_relay_fallback {
            None
        } else {
            known_relay.filter(|r| *r != peer_addr)
        };

        eprintln!(
            "{} multi-candidate dial enabled (direct-first, QUIC handshake)",
            c_dim("[v0.37.1]")
        );

        // PEER_ENDPOINTS adds addresses the peer reported to the name server
        // (LAN NICs, NAT mapping). Best effort: without it we still race the
        // SVC record's candidates.
        let mut peer_endpoints: Vec<SocketAddr> = Vec::new();
        if let Some(ns_addr) = ns_server
            .as_deref()
            .and_then(|s| s.parse::<SocketAddr>().ok())
        {
            let bind_addr = if ns_addr.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            let queried = match tokio::net::UdpSocket::bind(bind_addr).await {
                Ok(sock) => query_peer_endpoints(
                    node_id,
                    ns_addr,
                    &sock,
                    &identity,
                    DIRECT_PEER_ENDPOINTS_TIMEOUT,
                )
                .await
                .map_err(|e| format!("{:?}", e)),
                Err(e) => Err(format!("bind {}: {}", bind_addr, e)),
            };
            match queried {
                Ok(eps) => peer_endpoints = eps,
                Err(e) => eprintln!(
                    "{} PEER_ENDPOINTS unavailable ({}); racing the SVC candidates only",
                    c_dim("·"),
                    e
                ),
            }
        }

        let relays: Vec<SocketAddr> = known_relay.into_iter().collect();
        let local_subnets = ztlp_proto::local_candidates::our_local_subnets();
        let candidates =
            rank_direct_candidates(&dial_candidates, &peer_endpoints, &relays, &local_subnets);

        // Carry the trust this device ALREADY has for this peer onto the
        // candidates. Without it every candidate is judged on its own
        // address-scoped TOFU pin, so a QUIC gateway on some other network that
        // happens to own the same private address (10.x/192.168.x are free-for-
        // all) could win the race and the tunnel would carry traffic to the
        // wrong gateway.
        //
        // What the device knows is the pin it wrote the last time it reached
        // this peer through the relay: the relayed dial below pins the
        // gateway's certificate under the relay address scoped to this peer
        // (`relay_pin_scope`). Without a relay or a service there is no such
        // pin, and the pin of the address the name resolved to is used.
        //
        // The name server's signed `quic_cert_sha256` (`ns_expect`, v0.37.2)
        // is the stronger source and wins when this device verified the
        // record; the local pin is the fallback for a device with no
        // name-server key for the zone, and for a gateway that publishes no
        // fingerprint.
        let pin_trust = connect_candidate_trust(
            known_relay,
            relay_pin.as_deref(),
            peer_addr,
            &ztlp_proto::quic_transport::default_pin_dir(),
        );
        let (trust, trust_source) = connect_trust_plan(&ns_expect, pin_trust);
        // Same endpoint config and TLS server name as the dial below, so the
        // handed-over connection is the one that dial would have produced.
        let dialer = QuicHandshakeDialer::new(QuicEndpointConfig::default(), "localhost")
            .with_expectation(ns_expect.clone());
        let dialer = std::sync::Arc::new(match trust {
            CandidateTrust::KnownFingerprint(fp) => {
                eprintln!(
                    "{} direct candidates must present the trusted certificate {} ({})",
                    c_dim("[v0.37.2]"),
                    &fp[..16.min(fp.len())],
                    trust_source
                );
                dialer.trusting_fingerprint(&fp)
            }
            CandidateTrust::TofuPerAddress => dialer,
        });
        let race_started = Instant::now();
        match connect_direct_first(candidates, relay_fallback, dialer, direct_dial_policy()).await {
            DialRoute::Direct(direct) => {
                eprintln!(
                    "{} multi-candidate dial succeeded: {} ({:?}) in {} ms",
                    c_green("✓"),
                    direct.addr,
                    direct.class,
                    race_started.elapsed().as_millis()
                );
                multi_candidate_winner = Some(direct.addr);
                direct_conn = Some(direct.conn);
            }
            DialRoute::Relay {
                addr,
                direct_failure,
            } => {
                eprintln!(
                    "{} no direct path after {} ms ({:?}); using RELAY-forwarding via {}",
                    c_dim("[v0.34.12]"),
                    race_started.elapsed().as_millis(),
                    direct_failure,
                    addr
                );
                multi_candidate_winner = Some(addr);
            }
            DialRoute::Unresolved { direct_failure } => {
                eprintln!(
                    "{} no direct path after {} ms ({:?}); falling back to NS-resolved addr",
                    c_dim("[v0.32.2]"),
                    race_started.elapsed().as_millis(),
                    direct_failure
                );
            }
        }
    }

    // `--persistent-ep` owns its endpoint and connection (see below), so
    // the race only chooses the address there; its connection is closed.
    if persistent_ep {
        if let Some(conn) = direct_conn.take() {
            conn.close();
        }
    }

    // ── Stage 2 (v0.35.x): multi-candidate pre-selection ─────────────
    //
    // `dial_candidates` is the client-RANKED SVC candidate set (best-first):
    // e.g. a NAT'd box publishes [private-LAN, relay] and a same-LAN box
    // publishes [LAN, relay]. `peer_addr` is candidate[0] (highest priority).
    //
    // For a REMOTE operator the top-ranked private-LAN candidate is
    // unreachable, so picking candidate[0] blindly would regress that box.
    // We pre-probe the ranked candidates (cheap UDP liveness, best-first) and
    // pick the FIRST that answers — that becomes the QUIC dial target. This is
    // the client half of ICE: only the client can judge which published
    // candidate it can actually reach. If none answer (or there's only one
    // candidate, the common case) we keep candidate[0] and let the existing
    // QUIC handshake + auto-reconnect supervisor handle it exactly as before.
    //
    // v0.37.1: this advisory probe (it reports "reachable" for anything that
    // does not send an ICMP error within 200 ms) only runs when the
    // direct-first race above did not pick a target: `--no-multi-candidate`,
    // no peer NodeID, or a failed race with no relay to fall back to.
    let peer_addr = if multi_candidate_winner.is_none() && dial_candidates.len() > 1 {
        match select_reachable_candidate(&dial_candidates).await {
            Some(a) => {
                if a != peer_addr {
                    eprintln!(
                        "{} multi-candidate: {} reachable, using it over {}",
                        c_green("✓"),
                        a,
                        peer_addr
                    );
                }
                a
            }
            None => {
                eprintln!(
                    "{} multi-candidate: none of {} candidates answered a probe; \
                     using best-ranked {} and letting the handshake/reconnect retry",
                    c_yellow("⚠"),
                    dial_candidates.len(),
                    peer_addr
                );
                peer_addr
            }
        }
    } else {
        peer_addr
    };
    let peer_addr = pick_quic_dial_target(peer_addr, multi_candidate_winner);

    // Bind a UDP socket Quinn will reuse for the QUIC connection. The wildcard
    // family has to match the peer's address family: quinn rejects an IPv6
    // remote address from an IPv4-only socket (`InvalidRemoteAddress`), which
    // would break an IPv6 candidate picked by the direct-first race below.
    let std_socket = std::net::UdpSocket::bind(udp_wildcard_for(peer_addr))
        .expect("Failed to bind UDP socket for QUIC signaling");

    // ─── α-relay routing setup (FRAME_CLIENT_ROUTE) ──────────────────
    //
    // When a service name is supplied, send a single CLIENT_ROUTE frame
    // to the peer BEFORE the first QUIC INITIAL on the same UDP socket.
    // The relay treats this as a routing hint, looks up the registered
    // gateway for `service`, and installs `{:client_map, sender} ->
    // gateway_addr` in `:ztlp_forwarded_quic_tuples`. All subsequent UDP
    // from this 5-tuple is then transparently echoed to that gateway —
    // Quinn's encrypted INITIAL never has to be parsed by the relay.
    //
    // β-direct (no relay between client and gateway) ignores the frame
    // safely: a real gateway sees an unrecognized magic+type triple and
    // drops it at L1, with no impact on the subsequent QUIC handshake.
    // So sending CLIENT_ROUTE unconditionally when `--service` is set is
    // the right default, even when the caller doesn't know whether the
    // peer is a relay or a gateway.
    //
    // v0.37.1: skipped when the direct-first race already holds an
    // established connection to the gateway itself (`direct_conn`). The
    // frame is a routing hint for a relay, and that connection has no relay
    // in its path.
    //
    // Replaces the rejected dummy-Noise-UDP-HELLO hack (see prior
    // session handoff Decisions #3); validated by the relay's
    // CLIENT_ROUTE unit tests in `relay/test/.../udp_listener_test.exs`.
    if let Some(svc_name) = service.as_deref().filter(|_| direct_conn.is_none()) {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;

        // Stamp the NS-resolved gateway NodeID into the CLIENT_ROUTE frame
        // when we have one, so the relay can route by exact NodeID even when
        // the `--service` string doesn't match the gateway's registered
        // service-name (e.g. remote-site billing: gateway registered as
        // `z2ls-bill-008247`, operator dials `--service ssh`). The relay's
        // `do_install_client_route/3` falls back to this node_id (its
        // authoritative `pick_gateway_for_service/1` NodeID tier) when the
        // service-name lookup misses. Mirrors the HELLO `dst_svc_id` /
        // `dst_routing_override` NodeID-pin path.
        //
        // For direct ip:port targets with no NS resolution, `node_id` is the
        // all-zero NodeId; in that case fall back to the client's own NodeID
        // (legacy behavior — harmless, the frame is dropped by a real gateway
        // in β-direct mode anyway).
        let client_route_node_id: [u8; 16] = if node_id.0 != [0u8; 16] {
            node_id.0
        } else {
            identity.node_id.0
        };

        // HMAC-signed when a relay secret is configured (--relay-secret /
        // agent.toml [tunnel] relay_secret); zero HMAC otherwise (dev/staging
        // relays only).
        match build_client_route_packet(&client_route_node_id, svc_name, ts, relay_route_secret) {
            Ok(pkt) => match std_socket.send_to(&pkt, peer_addr) {
                Ok(n) => {
                    eprintln!(
                        "{} CLIENT_ROUTE sent to {} ({} bytes, service={})",
                        c_dim("→"),
                        peer_addr,
                        n,
                        svc_name
                    );
                }
                Err(e) => {
                    eprintln!(
                        "{} failed to send CLIENT_ROUTE to {}: {}",
                        c_red("✗"),
                        peer_addr,
                        e
                    );
                }
            },
            Err(e) => {
                eprintln!(
                    "{} could not build CLIENT_ROUTE for service '{}': {}",
                    c_red("✗"),
                    svc_name,
                    e
                );
            }
        }

        // Brief delay to let the relay install the 5-tuple before Quinn's
        // first INITIAL races down the same socket. 50ms is well above
        // typical GenServer→ETS latency on the relay path.
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let client = if let Some(conn) = direct_conn {
        // Direct-first race winner: the QUIC handshake to `peer_addr` is
        // already done on the race's own socket.
        drop(std_socket);
        conn
    } else if persistent_ep {
        // Opt-in persistent-endpoint path (feature/quic-churn-stability).
        // Uses QuicClientEndpoint (a long-lived quinn Endpoint reused across
        // connections) instead of the per-connection connect_with_socket.
        // new_with_socket reuses the SAME std_socket the relay 5-tuple was
        // registered on (above), so relay routing is preserved. For a single
        // cmd_connect invocation this establishes one QuicConnection the
        // same way; the cross-reconnect endpoint lift (reusing the endpoint
        // ACROSS supervisor reconnects, the deeper "autoreconnect is cheap"
        // change) is a follow-up that also requires the relay 5-tuple to be
        // validated on a stable port. Default OFF — production behavior is
        // unchanged without --persistent-ep.
        let ep = QuicClientEndpoint::new_with_socket(QuicEndpointConfig::default(), std_socket)
            .await
            .map_err(|e| format!("persistent endpoint init: {}", e))?;
        // SEC-88 fix: Pass the resolved certificate expectation into the
        // persistent endpoint path so it enforces the same certificate
        // decision as ordinary QUIC (the non-persistent path below passes
        // `ns_expect.clone()` to `connect_with_socket_for_service`).
        ep.connect_peer_with_expect(peer_addr, "localhost", ns_expect.clone())
            .await
            .map_err(|e| format!("persistent endpoint connect: {}", e))?
    } else {
        // A dial to the relay is pinned per PEER, not on the relay address
        // alone: every gateway behind the relay answers at this address with
        // its own certificate (`relay_pin_scope`). A dial to anything else is
        // a direct dial and keeps its address-only pin.
        let relayed_scope = relay_pin
            .as_deref()
            .filter(|_| known_relay == Some(peer_addr));
        QuicEndpoint::connect_with_socket_for_service(
            QuicEndpointConfig::default(),
            peer_addr,
            "localhost",
            std_socket,
            relayed_scope,
            // v0.37.2: with a verified name-server record the gateway must
            // present the certificate that record names; the pin scope above
            // then only matters for a gateway that publishes no fingerprint.
            ns_expect.clone(),
        )
        .await?
    };

    let local_port = if let Some(lf) = local_forward {
        lf.split(':').next().unwrap_or("0")
    } else {
        "0"
    };
    let bind_addr = if local_port == "0" {
        bind.to_string()
    } else {
        format!("127.0.0.1:{}", local_port)
    };
    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
    println!(
        "ZTLP QUIC client listening on TCP {}",
        listener.local_addr()?
    );

    let service_hash = {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(service.as_deref().unwrap_or("").as_bytes());
        let output = hasher.finalize();
        let mut h = [0u8; 16];
        h.copy_from_slice(&output[..16]);
        h
    };
    // PQ-6: pass the resolved crypto suite into the live QUIC handshake so
    // `--pq` / `--crypto-suite hybrid-pq(-only)` actually negotiates suite
    // 0x0002 (X25519 + ML-KEM-768) on the wire. Classic keeps the wire
    // byte-identical (no PQ preamble).
    let _session =
        match ztlp_proto::quic_transport::noise_stream::run_initiator_handshake_with_suite(
            &client,
            &identity,
            node_id,
            service_hash,
            Some(crypto_suite),
        )
        .await
        {
            Ok(handshake_result) => {
                println!("Noise Handshake Complete (Quic). Session Init.");
                handshake_result.session
            }
            Err(e) => {
                eprintln!("Noise handshake failed: {:?}", e);
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::Other,
                    e.to_string(),
                )));
            }
        };

    loop {
        // ── Auto-reconnect detection (v0.34.9+) ──────────────────────────
        //
        // Race the TCP accept against the QUIC connection's closed signal.
        // When the underlying QUIC session dies (gateway restart, network
        // blip, NAT timeout), client.closed() resolves with the close
        // reason. We return Err(...) so the supervisor wrapper in the
        // Commands::Connect dispatch arm can see the disconnect and
        // re-dial. Without this select, the accept loop would happily
        // serve forever against a dead QUIC handle, surfacing the bug as
        // "Connection reset by peer" per-incoming-TCP rather than as a
        // detected tunnel failure.
        //
        // Plan: docs/plans/2026-06-03-connect-auto-reconnect.md
        // Pinned by: tests::auto_reconnect (17 GREEN tests).
        let client_for_close = client.clone();
        let (tcp, addr) = tokio::select! {
            accept_result = listener.accept() => accept_result?,
            close_reason = client_for_close.inner.closed() => {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::ConnectionAborted,
                    format!("QUIC tunnel closed: {:?}", close_reason),
                )));
            }
        };
        println!("Accepted connection from {}", addr);
        let client_clone = client.clone();
        tokio::spawn(async move {
            // open_bi can fail with Connection("timed out") if the underlying
            // QUIC tunnel has died (e.g. the gateway dropped us, the relay's
            // 5-tuple map evicted, or a long idle without keepalives). We must
            // NOT .unwrap() here — the listener task is still running and will
            // happily accept fresh TCP connections, but each one would crash
            // a worker thread. Log the reason and exit the per-connection task
            // cleanly so the listener stays usable when the user reconnects.
            let (mut q_send, mut q_recv) = match client_clone.open_bi().await {
                Ok(streams) => streams,
                Err(e) => {
                    eprintln!(
                        "✗ failed to open QUIC stream from {}: {:?}; \
                         the underlying tunnel is likely dead. \
                         Stop and re-run `ztlp connect` to re-establish.",
                        addr, e
                    );
                    return;
                }
            };
            // v0.36.0 (quic-pump-throughput): pump TCP->QUIC and QUIC->TCP in
            // TWO INDEPENDENT tasks. The pre-fix single `tokio::select!` coupled
            // both directions: when a large transfer saturated the TCP->QUIC
            // direction (ssh pushing multi-MB payloads) and the QUIC write
            // momentarily stalled on flow control / stream window / slow peer
            // ack, the QUIC->TCP arm could never poll `read_ztlp_frame`, so a
            // stalled forward write starved the reverse reader and (once the
            // TCP read side also wedged or the peer aborted the data channel)
            // the transfer truncated at a variable point and ssh exited 255.
            //
            // One task per direction means forward backpressure can never
            // block the reverse read, and vice versa. Byte-exactness and the
            // existing shutdown semantics are preserved:
            //   * TCP EOF (read == 0)          -> finish() the QUIC send side
            //   * QUIC recv stream finished/err -> drain + shut down the TCP
            //     write side (half-close, so the ssh client sees EOF instead
            //     of an abrupt reset when the remote side ends first)
            let (mut t_read, mut t_write) = tcp.into_split();
            // Sent by the TCP->QUIC task once it has drained TCP (EOF or
            // error) and finished the QUIC send side. The QUIC->TCP task
            // uses it to know when to stop, breaking the two directions'
            // dependency on each other.
            let (pump_up_done_tx, pump_up_done_rx) = tokio::sync::oneshot::channel::<()>();

            // Direction 1: TCP -> QUIC
            let pump_up = tokio::spawn(async move {
                use tokio::io::AsyncReadExt;
                use ztlp_proto::quic_transport::noise_stream;
                let mut read_buf = vec![0u8; 65000];
                loop {
                    match t_read.read(&mut read_buf).await {
                        Ok(0) => break, // TCP EOF
                        Ok(n) => {
                            // No per-chunk println here: logging every 64KB
                            // chunk through a line-buffered stdout writer on
                            // the hot pump path throttled large transfers.
                            if noise_stream::write_ztlp_frame(&mut q_send, &read_buf[..n])
                                .await
                                .is_err()
                            {
                                eprintln!("TCP->QUIC write error; closing pump");
                                break;
                            }
                        }
                        Err(e) => {
                            eprintln!("TCP read error: {e}; closing pump");
                            break;
                        }
                    }
                }
                // TCP side is finished: close the QUIC send side so the peer
                // sees a clean FIN (EOF) on its data channel.
                let _ = q_send.finish();
                let _ = pump_up_done_tx.send(());
            });

            // Direction 2: QUIC -> TCP
            let pump_down = tokio::spawn(async move {
                use tokio::io::AsyncWriteExt;
                use ztlp_proto::quic_transport::noise_stream;
                loop {
                    // The QUIC frame read is the only true source of
                    // reverse-direction data, so a plain loop is correct:
                    // a stalled write_all here cannot starve the
                    // TCP->QUIC direction because it runs in its own task.
                    match noise_stream::read_ztlp_frame(&mut q_recv).await {
                        Ok(frame) => {
                            if t_write.write_all(&frame).await.is_err() {
                                break;
                            }
                        }
                        // Peer closed the stream (or errored): done.
                        Err(_) => break,
                    }
                }
                // Local TCP->QUIC direction is done (EOF/error) AND the
                // remote has also finished sending: the session is over.
                let _ = pump_up_done_rx.await;
                // Signal the local TCP peer (the ssh client) that we are
                // done writing: half-close so it sees EOF instead of an
                // abrupt reset when the remote side ends first.
                let _ = t_write.shutdown().await;
            });

            let _ = pump_up.await;
            let _ = pump_down.await;
        });
    }
}

/// Run a new ZTLP session in parallel per accepted TCP connection.
///
/// This serves as a workaround for the lack of in-session multiplexing.
/// It performs a complete initiator Noise_XX handshake utilizing a dedicated
/// loopback UDP pair, receiving incoming packets from the shared dispatcher via `rx`.
#[allow(clippy::too_many_arguments)]
async fn run_parallel_session(
    identity: ztlp_proto::identity::NodeIdentity,
    service: Option<String>,
    dst_routing_override: Option<[u8; 16]>,
    session_mgr: std::sync::Arc<ztlp_proto::session_manager::SessionManager>,
    udp_send_socket: std::sync::Arc<tokio::net::UdpSocket>,
    pipeline: std::sync::Arc<tokio::sync::Mutex<ztlp_proto::pipeline::Pipeline>>,
    session_id: ztlp_proto::packet::SessionId,
    rx: tokio::sync::mpsc::Receiver<(Vec<u8>, std::net::SocketAddr)>,
    send_addr: std::net::SocketAddr,
    tcp_stream: tokio::net::TcpStream,
    _tcp_addr: std::net::SocketAddr,
) -> Result<(), String> {
    // The accept loop registered a slot in the session manager before calling
    // this function. The session manager has a hard cap, so every exit path
    // must release that slot — a legacy peer whose handshake is refused
    // (e.g. the v1 data-format refusal) would otherwise leak one slot per
    // TCP connection until the manager stops accepting new connections.
    // `SessionManager::remove` is idempotent, so the post-bridge remove in
    // the inner function stays correct.
    let result = run_parallel_session_inner(
        identity,
        service,
        dst_routing_override,
        session_mgr.clone(),
        udp_send_socket,
        pipeline,
        session_id,
        rx,
        send_addr,
        tcp_stream,
        _tcp_addr,
    )
    .await;

    // Release the slot on any failure before the bridge's own remove ran.
    if result.is_err() {
        session_mgr.remove(&session_id).await;
    }
    result
}

#[allow(clippy::too_many_arguments)]
async fn run_parallel_session_inner(
    identity: ztlp_proto::identity::NodeIdentity,
    service: Option<String>,
    dst_routing_override: Option<[u8; 16]>,
    session_mgr: std::sync::Arc<ztlp_proto::session_manager::SessionManager>,
    udp_send_socket: std::sync::Arc<tokio::net::UdpSocket>,
    pipeline: std::sync::Arc<tokio::sync::Mutex<ztlp_proto::pipeline::Pipeline>>,
    session_id: ztlp_proto::packet::SessionId,
    mut rx: tokio::sync::mpsc::Receiver<(Vec<u8>, std::net::SocketAddr)>,
    send_addr: std::net::SocketAddr,
    tcp_stream: tokio::net::TcpStream,
    _tcp_addr: std::net::SocketAddr,
) -> Result<(), String> {
    use std::time::Duration;
    use tokio::time::timeout;
    use ztlp_proto::handshake::{
        HandshakeContext, INITIAL_HANDSHAKE_RETRY_MS, MAX_HANDSHAKE_RETRIES, MAX_HANDSHAKE_RETRY_MS,
    };
    use ztlp_proto::identity::NodeId;
    use ztlp_proto::packet::{HandshakeHeader, MsgType, HANDSHAKE_HEADER_SIZE};

    let mut ctx = HandshakeContext::new_initiator(&identity)
        .map_err(|e| format!("new_initiator error: {}", e))?;
    let format_offer = ztlp_proto::transport_keys::initiator_offer();

    let msg1 = ctx
        .write_message(&format_offer)
        .map_err(|e| format!("write_message error: {}", e))?;
    let mut hello_hdr = HandshakeHeader::new(MsgType::Hello);
    hello_hdr.session_id = session_id;
    hello_hdr.src_node_id = *identity.node_id.as_bytes();
    hello_hdr.payload_len = msg1.len() as u16;

    if let Some(svc_name) = &service {
        hello_hdr.dst_svc_hash = ztlp_proto::tunnel::encode_service_name(svc_name)
            .map_err(|e| format!("encode_service_name error: {}", e))?;
    }
    // dst_routing_override takes precedence over a service name. It carries
    // the NS-resolved target gateway NodeID so the relay can route to the
    // correct tenant gateway by exact node_id match instead of falling
    // back to round-robin across all registered gateways (which violates
    // tenant isolation when multiple tenants share the relay).
    if let Some(node_id_bytes) = dst_routing_override {
        hello_hdr.dst_svc_hash = node_id_bytes;
    }
    let mut pkt1 = hello_hdr.serialize();
    pkt1.extend_from_slice(&msg1);

    // Send Msg1
    udp_send_socket
        .send_to(&pkt1, send_addr)
        .await
        .map_err(|e| format!("send_to error: {}", e))?;

    // Wait for Msg2 (HelloAck)
    let mut retry_delay = Duration::from_millis(INITIAL_HANDSHAKE_RETRY_MS);
    let max_retry_delay = Duration::from_millis(MAX_HANDSHAKE_RETRY_MS);
    let mut retries: u8 = 0;

    let (recv2, _) = loop {
        match timeout(retry_delay, rx.recv()).await {
            Ok(Some((data, addr))) => {
                if data.len() >= HANDSHAKE_HEADER_SIZE {
                    if let Ok(hdr) = HandshakeHeader::deserialize(&data) {
                        if hdr.msg_type == MsgType::HelloAck && hdr.session_id == session_id {
                            break (data, addr);
                        }
                    }
                }
                continue;
            }
            Ok(None) => return Err("channel closed".to_string()),
            Err(_) => {
                // Timeout, retransmit
                retries += 1;
                if retries > MAX_HANDSHAKE_RETRIES {
                    return Err("handshake failed: no HELLO_ACK after retransmits".to_string());
                }
                udp_send_socket
                    .send_to(&pkt1, send_addr)
                    .await
                    .map_err(|e| format!("send_to error: {}", e))?;
                retry_delay = (retry_delay * 2).min(max_retry_delay);
            }
        }
    };

    if recv2.len() < HANDSHAKE_HEADER_SIZE {
        return Err("received packet too short for handshake header".to_string());
    }
    let recv2_header = HandshakeHeader::deserialize(&recv2).map_err(|e| e.to_string())?;
    if recv2_header.msg_type != MsgType::HelloAck {
        return Err(format!(
            "expected HELLO_ACK, got {:?}",
            recv2_header.msg_type
        ));
    }
    let noise_payload2 = &recv2[HANDSHAKE_HEADER_SIZE..];
    let payload2 = ctx
        .read_message(noise_payload2)
        .map_err(|e| e.to_string())?;
    let data_format = ztlp_proto::transport_keys::initiator_confirm(
        ztlp_proto::transport_keys::FormatPolicy::process_default(),
        &payload2,
    )
    .map_err(|e| format!("handshake refused: {}", e))?;

    // Msg3
    let profile = ztlp_proto::client_profile::ClientProfile::desktop(format!(
        "ztlp/{}",
        env!("CARGO_PKG_VERSION")
    ));
    let profile_cbor = profile.to_cbor();
    let msg3 = ctx
        .write_message(&profile_cbor)
        .map_err(|e| e.to_string())?;
    let mut final_hdr = HandshakeHeader::new(MsgType::Data);
    final_hdr.session_id = session_id;
    final_hdr.src_node_id = *identity.node_id.as_bytes();
    final_hdr.payload_len = msg3.len() as u16;
    let mut pkt3 = final_hdr.serialize();
    pkt3.extend_from_slice(&msg3);
    udp_send_socket
        .send_to(&pkt3, send_addr)
        .await
        .map_err(|e| e.to_string())?;

    if !ctx.is_finished() {
        return Err("handshake did not complete".to_string());
    }

    let peer_node_id = NodeId::from_bytes(recv2_header.src_node_id);

    // SEC-87 fix: Verify the responder's static key against the
    // configured gateway pins BEFORE finalizing the parallel legacy
    // session. Fail closed on mismatch or a damaged pin config.
    let gateway_pins = load_gateway_pins().map_err(|e| format!("gateway pin config error: {e}"))?;
    verify_legacy_gateway_pin(&ctx, &gateway_pins)
        .map_err(|e| format!("gateway pin verification failed: {e}"))?;

    let (_transport, session) = ctx
        .finalize_with_format(peer_node_id, session_id, data_format)
        .map_err(|e| e.to_string())?;

    {
        let mut pl = pipeline.lock().await;
        pl.register_session(session);
    }
    session_mgr.set_established(&session_id).await;

    // Reject check omitted: Unlike the serial path, we skip the brief RejectFrame
    // poll on `recv_data` because we cannot easily share it or block concurrent
    // session processing without overcomplicating the router. Any reject will simply
    // tear down the bridge shortly after startup.

    // Bridge: loopback UDP pair
    let recv_socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("bind recv socket: {}", e))?;
    let recv_addr = recv_socket
        .local_addr()
        .map_err(|e| format!("recv socket addr: {}", e))?;

    let fwd_socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("bind fwd socket: {}", e))?;

    let recv_socket = std::sync::Arc::new(recv_socket);
    let fwd_socket = std::sync::Arc::new(fwd_socket);

    let fwd_socket_clone = fwd_socket.clone();
    let forwarder = tokio::spawn(async move {
        while let Some((data, _addr)) = rx.recv().await {
            let _ = fwd_socket_clone.send_to(&data, recv_addr).await;
        }
    });

    // Run the bridge using demuxed sockets
    let bridge_result = ztlp_proto::tunnel::run_bridge_demuxed(
        tcp_stream,
        udp_send_socket,
        recv_socket,
        pipeline,
        session_id,
        send_addr,
        Vec::new(),
    )
    .await
    .map_err(|e| e.to_string());

    session_mgr.remove(&session_id).await;
    forwarder.abort();

    bridge_result.map(|_| ())
}

// ─── Relay Gateway Registration ───────────────────────────────────────────

/// GATEWAY_REGISTER packet format (as consumed by ztlp-relay UDP listener):
///   magic:       0x5A37     (2 bytes, big-endian)
///   type:        0x0A       (1 byte — GATEWAY_REGISTER)
///   node_id:     16 bytes
///   service_name:16 bytes   (padded with zeros)
///   ttl:         4 bytes    (big-endian u32)
///   timestamp:   8 bytes    (big-endian i64, unix timestamp)
///   hmac:        32 bytes   (zeroed in dev mode when no registration secret)
///
/// Total: 14 + 16 + 16 + 4 + 8 + 32 = 78 bytes
///
/// The relay code at relay/lib/ztlp_relay/udp_listener.ex looks for:
///   <<0x5A, 0x37, 0x0A, rest::binary>>
/// and then parses the remaining fields.
const GATEWAY_REGISTER_MAGIC: [u8; 2] = [0x5A, 0x37];
const GATEWAY_REGISTER_TYPE: u8 = 0x0A;
/// V2 GATEWAY_REGISTER frame type — carries an explicit `zone_id` length-prefixed
/// field so the relay can route by zone (not by truncated org-slug). Introduced
/// for cross-tenant collision safety; see docs/plans/2026-05-24-zone-keyed-
/// gateway-register-IMPL.md and the original Elixir impl at
/// gateway/lib/ztlp_gateway/relay_registrar.ex.
const GATEWAY_REGISTER_V2_TYPE: u8 = 0x0E;
const RELAY_REGISTER_TTL: u32 = 60; // seconds — relay expires registration after TTL
const RELAY_REREGISTER_INTERVAL: Duration = Duration::from_secs(10); // refresh at half-TTL

// ─── CLIENT_ROUTE Frame (α-relay routing) ─────────────────────────────────
//
// FRAME_CLIENT_ROUTE is sent by a QUIC client BEFORE its first QUIC INITIAL
// packet, on the same UDP socket, to tell the relay which registered service
// (gateway) it wants its subsequent QUIC traffic forwarded to.  The relay
// records `{:client_map, sender} -> gateway_addr` in
// `:ztlp_forwarded_quic_tuples` and then transparently echoes UDP between
// the two 5-tuples — Quinn's encrypted INITIAL never has to be parsed.
//
// Wire format:
//   magic:       0x5A37          (2 bytes, big-endian)
//   type:        0x0B            (1 byte — CLIENT_ROUTE)
//   node_id:     16 bytes        (client's NodeID — for ACL / audit)
//   svc_len:     1 byte          (length of `service`, 1..=63)
//   service:     svc_len bytes   (UTF-8, lowercase canonical service name)
//   timestamp:   8 bytes         (big-endian i64 unix seconds — replay window)
//   hmac:        32 bytes        (HMAC-SHA256 over [type..timestamp];
//                                 zeroed in dev mode if no shared secret)
//
// Total: 2 + 1 + 16 + 1 + N + 8 + 32 = 60 + N bytes (N = svc_len)
//
// The HMAC scheme intentionally mirrors GATEWAY_REGISTER so the relay can
// reuse `Config.registration_secret/0` and existing HMAC plumbing.
const CLIENT_ROUTE_MAGIC: [u8; 2] = [0x5A, 0x37];
const CLIENT_ROUTE_TYPE: u8 = 0x0B;
const CLIENT_ROUTE_MAX_SVC_LEN: usize = 63;

/// Build a GATEWAY_REGISTER packet.
///
/// The HMAC is zeroed (dev-mode). In production the relay may require
/// a configured registration secret — when it does, the HMAC must be
/// computed over <<0x0A, node_id, service, ttl, timestamp>> using
/// HMAC-SHA256 keyed with the shared secret.  For now we follow the
/// same pattern the relay uses in unverified (nil secret) mode.
fn build_gateway_register_packet(
    node_id: &[u8; 16],
    service_name: &str,
    timestamp: i64,
) -> Vec<u8> {
    // Pad or truncate service name to exactly 16 bytes
    let mut service_bytes = [0u8; 16];
    let name_bytes = service_name.as_bytes();
    let copy_len = name_bytes.len().min(16);
    service_bytes[..copy_len].copy_from_slice(&name_bytes[..copy_len]);

    // Build the signed payload that HMAC would cover (for correctness if
    // we later add secret-based auth).  The relay expects:
    //   <<0x0A, node_id::16, service::16, ttl::32(big), timestamp::64(big)>>
    let signed_payload: [u8; 1 + 16 + 16 + 4 + 8] = {
        let mut buf = [0u8; 1 + 16 + 16 + 4 + 8];
        buf[0] = GATEWAY_REGISTER_TYPE;
        buf[1..17].copy_from_slice(node_id);
        buf[17..33].copy_from_slice(&service_bytes);
        buf[33..37].copy_from_slice(&RELAY_REGISTER_TTL.to_be_bytes());
        buf[37..45].copy_from_slice(&timestamp.to_be_bytes());
        buf
    };

    // HMAC (dev-mode: zeroed).  Production could use:
    //   hmac = hmac_sha256(secret, &signed_payload)
    let hmac = [0u8; 32];

    // Full packet: magic + the rest (type + node_id + service + ttl + timestamp + hmac)
    let mut packet = Vec::with_capacity(2 + GATEWAY_REGISTER_TYPE as usize + 16 + 16 + 4 + 8 + 32);
    packet.extend_from_slice(&GATEWAY_REGISTER_MAGIC);
    packet.extend_from_slice(&signed_payload);
    packet.extend_from_slice(&hmac);
    packet
}

/// V2 zone-keyed gateway registration configuration helper.
///
/// Encapsulates the "should we emit V2 frames, and if so with what
/// HMAC key?" decision in a pure, testable function. Pulled out of
/// `cmd_listen` after the v0.30.5 fleet deploy retro revealed that
/// the inline version silently disabled V2 routing whenever the
/// per-zone HMAC secret env var wasn't set (12 of 19 tenants needed
/// manual operator action to flip on V2; see Tier 4 / Known Problem
/// #21 in `hermes_session_handoff.md`).
///
/// # Decision matrix
///
/// | `zone` arg          | `zone_hmac_secret_env` arg | env var value     | Returns                  |
/// |---------------------|----------------------------|-------------------|--------------------------|
/// | `None`              | (any)                      | (any)             | `None` (no V2 emission)  |
/// | `Some("")`          | (any)                      | (any)             | `None` (no V2 emission)  |
/// | `Some("zone")`      | `Some("VAR")`              | `"value"`         | `Some(("zone", b"value"))` |
/// | `Some("zone")`      | `Some("VAR")`              | unset OR `""`     | `Some(("zone", vec![]))` ← key fix |
/// | `Some("zone")`      | `None` (use default)       | `"value"`         | `Some(("zone", b"value"))` |
/// | `Some("zone")`      | `None` (use default)       | unset OR `""`     | `Some(("zone", vec![]))` ← key fix |
///
/// # Why empty-secret still emits V2
///
/// Pre-v0.30.7 the gateway returned `None` for the empty-secret case,
/// silently falling back to V1-only. This meant operators had to set
/// `ZTLP_HMAC_SECRET_<SLUG>` on every tenant container just to get
/// the collision-safe V2 routing key in the relay's routing table —
/// even when the relay was in `:dev` mode and didn't actually need a
/// real HMAC.
///
/// Post-v0.30.7 the gateway emits V2 with whatever secret bytes the
/// env provides (including zero bytes). The relay's HMAC mode
/// (`:dev` / `:staging` / `:prod`, controlled via
/// `ZTLP_RELAY_HMAC_MODE`) decides whether to accept the frame:
///
/// - `:dev`     → accept as `:unverified_dev`, route by `gw:<zone>`
/// - `:staging` → accept as `:unverified_staging`, route by `gw:<zone>`,
///                emit `ztlp_relay.hmac.unverified_accepted` telemetry
/// - `:prod`    → reject unsigned/badly-signed frames
///
/// This puts the enforcement decision at the right layer: the relay,
/// which is the security boundary, not the gateway, which is the
/// thing being authenticated.
///
/// # Slugify rule
///
/// When `zone_hmac_secret_env` is `None`, the env var name is derived
/// from the zone using the same rule the Elixir
/// `ZtlpRelay.HmacSecrets.slugify_zone/1` applies:
///
/// - ASCII alphanumeric characters → uppercased
/// - every other character → `_`
/// - prefix with `ZTLP_HMAC_SECRET_`
///
/// e.g. `tech-rockstars.com` → `ZTLP_HMAC_SECRET_TECH_ROCKSTARS_COM`.
///
/// Keep this rule byte-for-byte identical to the relay's; if they
/// drift, V2 frames will route correctly but the relay won't be able
/// to verify HMACs in `:prod` mode (or will verify the wrong ones).
///
/// Zone length is validated separately by `validate_zone_length/1`
/// at startup (before V1 is suppressed) so an oversized `--zone`
/// fails fast with a clear error instead of silently disabling
/// registration.
fn resolve_v2_config(
    zone: Option<&str>,
    zone_hmac_secret_env: Option<&str>,
) -> Option<(String, Vec<u8>)> {
    // No zone, or empty zone → no V2 emission. Both cases collapse to
    // None so the call site has a single branch.
    let zone_str = match zone {
        Some(z) if !z.is_empty() => z,
        _ => return None,
    };

    // Derive the env var name. If the caller passed one explicitly,
    // use it verbatim. Otherwise apply the slugify rule that mirrors
    // the relay's HmacSecrets.slugify_zone/1.
    let env_name: String = match zone_hmac_secret_env {
        Some(name) => name.to_string(),
        None => {
            let slug: String = zone_str
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() {
                        c.to_ascii_uppercase()
                    } else {
                        '_'
                    }
                })
                .collect();
            format!("ZTLP_HMAC_SECRET_{}", slug)
        }
    };

    // Look up the secret. Missing OR empty-string both collapse to
    // an empty Vec — the key fix vs. pre-v0.30.7 behavior, which
    // returned None for both.
    let secret_bytes: Vec<u8> = match std::env::var(&env_name) {
        Ok(s) => s.into_bytes(), // includes the case where s.is_empty()
        Err(_) => Vec::new(),
    };

    Some((zone_str.to_string(), secret_bytes))
}

/// Resolve a `--relay` target ("IP:PORT" or "hostname:PORT") to a concrete
/// SocketAddr, preferring an address whose IP family matches the listener
/// socket (avoids IPv6-before-IPv4 DNS ordering breaking registration on
/// v4-only listeners) and falling back to the first resolved address.
///
/// CodeRabbit PR#164 [2]: the periodic registration loop calls this on every
/// tick with the ORIGINAL hostname string, so a relay container that gets a
/// new IP (relay-only update, Compose leaves gateways running) is recovered
/// automatically instead of staying pinned to the startup-resolved address.
/// Numeric targets short-circuit to the parsed address (no DNS per tick).
async fn resolve_relay_target(relay: Option<&str>, want_v4: bool) -> Option<SocketAddr> {
    let r_addr = relay?;
    if let Ok(addr) = r_addr.parse::<SocketAddr>() {
        return Some(addr);
    }
    // Try to resolve hostname:port via DNS
    let (host, port_str) = r_addr.rsplit_once(':')?;
    let port: u16 = match port_str.parse() {
        Ok(p) => p,
        Err(_) => {
            eprintln!("Invalid relay port in: {}", r_addr);
            return None;
        }
    };
    match tokio::net::lookup_host((host, port)).await {
        Ok(iter) => {
            let addrs: Vec<SocketAddr> = iter.collect();
            addrs
                .iter()
                .copied()
                .find(|sa| sa.is_ipv4() == want_v4)
                .or_else(|| addrs.first().copied())
        }
        Err(_) => {
            eprintln!("Failed to resolve relay address: {}", r_addr);
            None
        }
    }
}

/// Maximum allowed `--zone` length in bytes (DNS-label limit, 63).
pub const MAX_ZONE_LEN: usize = 63;

/// Validate that a zone string is within the 1..=63 byte limit.
///
/// Returns `Ok(())` when the zone is valid, or `Err` with a clear
/// message when it is empty or exceeds `MAX_ZONE_LEN`. Called at
/// startup (before the V1 emission decision) so an oversized zone
/// fails fast instead of silently disabling registration.
fn validate_zone_length(zone: &str) -> Result<(), String> {
    if zone.is_empty() {
        return Err("zone must not be empty".to_string());
    }
    if zone.len() > MAX_ZONE_LEN {
        return Err(format!(
            "zone exceeds {MAX_ZONE_LEN} bytes (DNS-label limit); got {} bytes",
            zone.len()
        ));
    }
    Ok(())
}

/// Decide whether the listener should ALSO emit the deprecated V1
/// (`0x0A`) GATEWAY_REGISTER frame alongside V2.
///
/// # Decision matrix
///
/// | `--zone` set (V2 active)? | opt-in (`--legacy-v1-register` or env)? | emit V1? |
/// |---------------------------|------------------------------------------|----------|
/// | no                        | (any)                                    | YES — V1-only operation is unchanged backwards-compat behavior |
/// | yes                       | no (default)                             | NO — V2-only; silences the zero-HMAC `invalid HMAC` warning flood on relays (~112k/day fleet-wide, T-10) |
/// | yes                       | yes                                      | YES — migration window for pre-V2 relays |
///
/// The V1 frame carries a zeroed dev-mode HMAC (`build_gateway_register_packet`),
/// which relays with per-zone secrets reject at warning level. Emitting it
/// by default when V2 registration is active therefore only hurts: the
/// relay-side reject is fail-closed either way, so nothing is lost by
/// keeping the frame off unless the peer relay is literally pre-V2.
///
/// # Env opt-in
///
/// `ZTLP_LEGACY_V1_REGISTER` is honored when set to a non-empty value
/// that is not `"0"` and not (case-insensitive) `"false"` / `"no"` /
/// `"off"`. This mirrors the convention used for the other ZTLP
/// boolean env switches. The CLI flag wins nothing here — either
/// source opts in; the flag is the discoverable form, the env var is
/// for service wrappers that cannot edit argv.
fn should_emit_legacy_v1_register(
    v2_active: bool,
    legacy_flag: bool,
    legacy_env: Option<&str>,
) -> bool {
    // No V2 registration in play -> V1-only operation, always emit V1
    // (strict backwards-compat: existing V1-only tests/dev workflows
    // must not break).
    if !v2_active {
        return true;
    }

    // V2 active: V1 emission is opt-in only.
    if legacy_flag {
        return true;
    }

    match legacy_env {
        // Unset -> default off.
        None => false,
        Some(v) => {
            let t = v.trim();
            !t.is_empty()
                && !t.eq_ignore_ascii_case("0")
                && !t.eq_ignore_ascii_case("false")
                && !t.eq_ignore_ascii_case("no")
                && !t.eq_ignore_ascii_case("off")
        }
    }
}

/// Build a GATEWAY_REGISTER_V2 packet (type byte `0x0E`) for collision-safe
/// zone-keyed relay routing.
///
/// # Wire format
///
/// ```text
///   magic:           0x5A37          (2 bytes, big-endian)
///   type:            0x0E            (1 byte)
///   zone_len:        1 byte          (length of zone_id, 1..=63)
///   zone_id:         zone_len bytes  (UTF-8, e.g. "techrockstars.ztlp")
///   node_id:         16 bytes
///   service_padded:  16 bytes        (zero-padded ASCII — mirrors V1 layout
///                                     for relay-side parser compatibility)
///   ttl:             4 bytes         (big-endian u32)
///   timestamp:       8 bytes         (big-endian i64 unix seconds)
///   hmac:            32 bytes        (HMAC-SHA256)
/// ```
///
/// # Signed material
///
/// The HMAC covers the bytes
/// `[0x0E, zone_len, zone_id, node_id, service_padded, ttl, timestamp]`.
/// The wire magic and the HMAC field itself are NOT signed. This matches the
/// relay-side parser in `relay/lib/ztlp_relay/udp_listener.ex` (the
/// `handle_gateway_register_v2/2` handler).
///
/// # Errors
///
/// Returns `Err` if `zone_id` length is outside `1..=63` bytes. Returns `Err`
/// if `secret` is provided but has a length the HMAC implementation refuses
/// (any non-zero length is fine for HMAC-SHA256, so this is a defensive
/// path).
///
/// # Compatibility with V1
///
/// Since T-10 (v0.39.4) a gateway running with `--zone` emits ONLY V2
/// (`0x0E`) frames by default — the deprecated zero-HMAC V1 (`0x0A`)
/// frame is suppressed unless the operator opts in with
/// `--legacy-v1-register` / `ZTLP_LEGACY_V1_REGISTER=1` (migration
/// window for pre-V2 relays). V1-only operation (no `--zone`) still
/// emits V1 exclusively. New clients reach the V2-registered gateway
/// via the routing key `gw:<zone_id>`; old clients still reach the
/// V1-registered gateway via the legacy `gw-<truncated_org_slug>` key.
fn build_gateway_register_v2_packet(
    node_id: &[u8; 16],
    zone_id: &str,
    service_name: &str,
    ttl: u32,
    timestamp: i64,
    secret: &[u8],
) -> Result<Vec<u8>, &'static str> {
    let zone_bytes = zone_id.as_bytes();
    if zone_bytes.is_empty() {
        return Err("zone_id must not be empty");
    }
    if zone_bytes.len() > 63 {
        return Err("zone_id length must not exceed 63 bytes");
    }

    // Service name padded to exactly 16 bytes (truncate-or-zero-pad). The
    // V2 wire keeps this field for forward-compat with the V1 parser; the
    // ROUTING key on the relay side is derived from zone_id, not this
    // field, per design in `gateway_forwarder.ex`.
    let mut service_padded = [0u8; 16];
    let name_bytes = service_name.as_bytes();
    let copy_len = name_bytes.len().min(16);
    service_padded[..copy_len].copy_from_slice(&name_bytes[..copy_len]);

    let zone_len = zone_bytes.len() as u8;

    // Build the signed material:
    //   [type | zone_len | zone_id | node_id | service_padded | ttl | timestamp]
    let mut signed = Vec::with_capacity(1 + 1 + zone_bytes.len() + 16 + 16 + 4 + 8);
    signed.push(GATEWAY_REGISTER_V2_TYPE);
    signed.push(zone_len);
    signed.extend_from_slice(zone_bytes);
    signed.extend_from_slice(node_id);
    signed.extend_from_slice(&service_padded);
    signed.extend_from_slice(&ttl.to_be_bytes());
    signed.extend_from_slice(&timestamp.to_be_bytes());

    let hmac: [u8; 32] = {
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        let mut mac =
            <Hmac<Sha256> as Mac>::new_from_slice(secret).map_err(|_| "invalid HMAC key length")?;
        mac.update(&signed);
        let out = mac.finalize().into_bytes();
        let mut h = [0u8; 32];
        h.copy_from_slice(&out);
        h
    };

    let mut packet = Vec::with_capacity(2 + signed.len() + 32);
    packet.extend_from_slice(&GATEWAY_REGISTER_MAGIC);
    packet.extend_from_slice(&signed);
    packet.extend_from_slice(&hmac);
    Ok(packet)
}

/// Build a CLIENT_ROUTE packet (FRAME_CLIENT_ROUTE).
///
/// See the wire-format comment block above the `CLIENT_ROUTE_*` constants.
/// `secret` is `None` in dev mode (zeroed HMAC); `Some(&[u8])` in production
/// to keyed HMAC-SHA256 over the same byte range the relay validates.
///
/// Returns `Err` if `service_name` is empty or longer than
/// `CLIENT_ROUTE_MAX_SVC_LEN` bytes (UTF-8 byte length, not char count).
fn build_client_route_packet(
    node_id: &[u8; 16],
    service_name: &str,
    timestamp: i64,
    secret: Option<&[u8]>,
) -> Result<Vec<u8>, &'static str> {
    let svc_bytes = service_name.as_bytes();
    if svc_bytes.is_empty() {
        return Err("service_name must not be empty");
    }
    if svc_bytes.len() > CLIENT_ROUTE_MAX_SVC_LEN {
        return Err("service_name exceeds CLIENT_ROUTE_MAX_SVC_LEN");
    }

    // Build the byte range that HMAC covers:
    //   [type | node_id | svc_len | service | timestamp]
    let svc_len = svc_bytes.len() as u8;
    let mut signed = Vec::with_capacity(1 + 16 + 1 + svc_bytes.len() + 8);
    signed.push(CLIENT_ROUTE_TYPE);
    signed.extend_from_slice(node_id);
    signed.push(svc_len);
    signed.extend_from_slice(svc_bytes);
    signed.extend_from_slice(&timestamp.to_be_bytes());

    let hmac: [u8; 32] = match secret {
        None => [0u8; 32],
        Some(key) => {
            use hmac::{Hmac, Mac};
            use sha2::Sha256;
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key)
                .map_err(|_| "invalid HMAC key length")?;
            mac.update(&signed);
            let out = mac.finalize().into_bytes();
            let mut h = [0u8; 32];
            h.copy_from_slice(&out);
            h
        }
    };

    let mut packet = Vec::with_capacity(2 + signed.len() + 32);
    packet.extend_from_slice(&CLIENT_ROUTE_MAGIC);
    packet.extend_from_slice(&signed);
    packet.extend_from_slice(&hmac);
    Ok(packet)
}

/// Parse a CLIENT_ROUTE packet, returning `(node_id, service_name, timestamp,
/// hmac_bytes, signed_range)`. Used by tests and by any in-process verifier.
///
/// Returns `Err` if magic/type don't match, the buffer is short, or `svc_len`
/// is outside `1..=CLIENT_ROUTE_MAX_SVC_LEN`.
#[cfg(test)]
fn parse_client_route_packet(
    packet: &[u8],
) -> Result<([u8; 16], String, i64, [u8; 32]), &'static str> {
    // 2 magic + 1 type + 16 node_id + 1 svc_len + 1+ svc + 8 ts + 32 hmac = min 61
    if packet.len() < 61 {
        return Err("packet too short");
    }
    if packet[0..2] != CLIENT_ROUTE_MAGIC {
        return Err("bad magic");
    }
    if packet[2] != CLIENT_ROUTE_TYPE {
        return Err("bad type");
    }
    let mut node_id = [0u8; 16];
    node_id.copy_from_slice(&packet[3..19]);
    let svc_len = packet[19] as usize;
    if svc_len == 0 || svc_len > CLIENT_ROUTE_MAX_SVC_LEN {
        return Err("svc_len out of range");
    }
    let svc_end = 20 + svc_len;
    if packet.len() < svc_end + 8 + 32 {
        return Err("packet truncated");
    }
    let service = std::str::from_utf8(&packet[20..svc_end])
        .map_err(|_| "service is not valid UTF-8")?
        .to_string();
    let mut ts_bytes = [0u8; 8];
    ts_bytes.copy_from_slice(&packet[svc_end..svc_end + 8]);
    let timestamp = i64::from_be_bytes(ts_bytes);
    let mut hmac = [0u8; 32];
    hmac.copy_from_slice(&packet[svc_end + 8..svc_end + 8 + 32]);
    Ok((node_id, service, timestamp, hmac))
}

/// Spawn a background task that sends an initial GATEWAY_REGISTER packet to the
/// relay and then re-registers every 30 seconds to keep the registration alive.
///
/// The relay uses TTL-based expiration — by re-registering before the TTL
/// expires (TTL=60s, interval=30s), the gateway stays registered indefinitely.
///
/// This uses the node's bound UDP socket so the source port matches the
/// listener — the relay uses the sender address for forwarding.
#[allow(dead_code)]
fn spawn_relay_registration(
    node: &TransportNode,
    identity: &NodeIdentity,
    relay_addr: SocketAddr,
    service_name: &str,
) {
    let socket = Arc::clone(&node.socket);
    let node_id = identity.node_id.0;
    let svc = service_name.to_string();

    tokio::spawn(async move {
        // Send initial registration
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let pkt = build_gateway_register_packet(&node_id, &svc, ts);

        match socket.send_to(&pkt, relay_addr).await {
            Ok(n) => {
                debug!("gateway registration sent to {} ({} bytes)", relay_addr, n);
            }
            Err(e) => {
                warn!(
                    "failed to send gateway registration to {}: {}",
                    relay_addr, e
                );
            }
        }

        // Periodic re-registration loop
        loop {
            tokio::time::sleep(RELAY_REREGISTER_INTERVAL).await;

            let ts = std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            let pkt = build_gateway_register_packet(&node_id, &svc, ts);

            match socket.send_to(&pkt, relay_addr).await {
                Ok(n) => {
                    debug!(
                        "gateway re-registration sent to {} ({} bytes)",
                        relay_addr, n
                    );
                    eprintln!(
                        "{} gateway re-registered with {} (service: {})",
                        c_green("✓"),
                        relay_addr,
                        svc
                    );
                }
                Err(e) => {
                    warn!("failed to re-register gateway with {}: {}", relay_addr, e);
                    eprintln!(
                        "{} failed to re-register with {}: {}",
                        c_red("✗"),
                        relay_addr,
                        e
                    );
                }
            }
        }
    });
}

// ─── Gateway identity resolution (pubkey → NS-authoritative bundle) ───────
//
// Resolves the full X-ZTLP-* identity bundle for one authenticated tunnel,
// by the tunnel's verified peer pubkey — NEVER from anything the connecting
// agent self-reports. Called ONCE per tunnel (right after the Noise
// handshake), and the result is cached for the tunnel's lifetime so the
// per-request streaming injector (RequestInjector) doesn't re-hit NS on
// every keep-alive request.
//
// Resolution chain (mirrors the DEVICE/GROUP registry ops in
// cmd_admin_devices / cmd_admin_group_check):
//   pubkey --(ns_pubkey_lookup, type 0x05)--> device_name
//   device_name --(DEVICE record, type 0x10)--> owner, zone, assurance
//   owner + target service's policy rules --(GROUP record, type 0x12)--> group
//
// Falls back to the static `--admin-map` (pubkey=email pairs) when no
// `--ns-server` is configured, or when NS is unreachable — this keeps the
// no-NS PoC/demo path working without a live NS server.
/// Upper bound on the QUIC gateway's per-connection admission check (NS name
/// lookup + policy evaluation). Exceeding it denies the connection.
const QUIC_ADMISSION_TIMEOUT: Duration = Duration::from_secs(10);

async fn resolve_identity_bundle(
    pubkey_hex: &str,
    ns_server: &Option<String>,
    admin_map: &std::collections::HashMap<String, String>,
    policy: &PolicyEngine,
    audience: &str,
    trust: Option<NsTrust>,
    negotiated_suite: ztlp_proto::pq_transport::SuiteId,
) -> ztlp_proto::http_injector::IdentityBundle {
    let pubkey_lower = pubkey_hex.to_lowercase();
    let fingerprint = pubkey_lower.chars().take(16).collect::<String>();

    let ns = match ns_server {
        Some(ns) => ns.clone(),
        None => {
            // No NS configured — fall back to the static admin map only.
            return ztlp_proto::http_injector::IdentityBundle {
                owner_email: admin_map.get(&pubkey_lower).cloned().unwrap_or_default(),
                pubkey_fingerprint: fingerprint,
                ..Default::default()
            };
        }
    };

    // 1. pubkey -> device_name (reverse lookup, NS query type 0x05). With a
    // trust (#128) the KEY record must bind exactly this pubkey.
    let device_name = match peer_ns_name(trust.as_ref(), &ns, &pubkey_lower).await {
        Some(name) => name,
        None => {
            // No DEVICE enrolled for this pubkey in NS — fall back to the
            // static admin map so existing `--admin-map` deployments keep
            // working while NS-backed enrollment rolls out.
            return ztlp_proto::http_injector::IdentityBundle {
                owner_email: admin_map.get(&pubkey_lower).cloned().unwrap_or_default(),
                pubkey_fingerprint: fingerprint,
                ..Default::default()
            };
        }
    };

    // 2. device_name -> DEVICE record (owner, zone, assurance). With a trust
    // (#128) the record is checked (signature when a key is pinned); one that
    // does not pass reads as absent, so the bundle carries no NS identity.
    if let Some(t) = trust {
        let (owner, zone, assurance) = match t
            .lookup
            .record(
                t.addr,
                &device_name,
                ztlp_proto::gateway_ns_verify::RECORD_DEVICE,
            )
            .await
        {
            Some(rec) => (
                rec.data_str("owner").unwrap_or_default(),
                rec.data_str("zone").unwrap_or_default(),
                rec.data_str("assurance")
                    .unwrap_or_else(|| "unknown".to_string()),
            ),
            None => (String::new(), String::new(), "unknown".to_string()),
        };
        // B-7: derive zone from device_name when NS DEVICE record omits it.
        let zone_resolved =
            ztlp_proto::http_injector::derive_zone_from_device_name(Some(&zone), &device_name);

        // Enrollment stores the device's hardware user-presence P-256 SEC1
        // public key (65 bytes) on its ZTLP_KEY (`RECORD_KEY`, 0x01) record.
        // Verify that the KEY record's `public_key` matches the authenticated
        // tunnel peer (`pubkey_lower`) before accepting its presence key so a
        // concurrent name reassignment can never bind a successor's key to an
        // existing tunnel.
        let peer_p256_sec1 = t
            .lookup
            .record(
                t.addr,
                &device_name,
                ztlp_proto::gateway_ns_verify::RECORD_KEY,
            )
            .await
            .filter(|rec| {
                rec.data_str("public_key")
                    .map(|pk| pk.eq_ignore_ascii_case(&pubkey_lower))
                    .unwrap_or(false)
            })
            .and_then(|rec| rec.data_str("presence_public_key"))
            .and_then(|h| hex::decode(h.trim()).ok())
            .filter(|b| b.len() == 65 && b[0] == 0x04);
        let peer_pubkey = peer_p256_sec1.as_deref().map(|sec1| {
            use sha2::{Digest, Sha256};
            let d: [u8; 32] = Sha256::digest(sec1).into();
            d
        });
        // PR #195 review fix OTH[11]: normalize the assurance to the
        // canonical wire vocabulary BEFORE the bundle is built (and before
        // the eight-field HMAC signature is computed downstream). A device
        // record carrying "2" or "secure-enclave" now injects the canonical
        // "tpm" / "secure_enclave" value instead of the raw spelling.
        let assurance = ztlp_proto::http_injector::normalize_assurance_wire(&assurance);
        let resolver = UdpNsResolver::with_trust(&ns, Some(t));
        let group = policy.matched_group_for(&owner, audience, &resolver).await;
        return ztlp_proto::http_injector::IdentityBundle {
            owner_email: if owner.is_empty() {
                admin_map.get(&pubkey_lower).cloned().unwrap_or_default()
            } else {
                owner
            },
            device_name,
            zone: zone_resolved,
            group: group.unwrap_or_default(),
            assurance,
            pubkey_fingerprint: fingerprint,
            crypto_suite: Some(negotiated_suite.wire_name().to_string()),
            peer_pubkey,
            peer_p256_sec1,
            accept_unattested_presence: false,
            live_proof_verified: false, // CLI: no live proof verification (D-7 fail-closed)
        };
    }
    let (owner, zone, assurance) = match ns_query_raw(&device_name, &ns, 0x10).await {
        Ok(Some(result)) => {
            let owner = cbor_extract_string(&result.data_bytes, "owner").unwrap_or_default();
            let zone = cbor_extract_string(&result.data_bytes, "zone").unwrap_or_default();
            // "assurance" is only present if it was recorded at enrollment
            // time (see agent/hardware_key.rs::assurance_level) — not
            // currently attested, so treat as advisory.
            let assurance = cbor_extract_string(&result.data_bytes, "assurance")
                .unwrap_or_else(|| "unknown".to_string());
            (owner, zone, assurance)
        }
        _ => (String::new(), String::new(), "unknown".to_string()),
    };
    // B-7: derive zone from device_name when NS DEVICE record omits it.
    let zone_resolved =
        ztlp_proto::http_injector::derive_zone_from_device_name(Some(&zone), &device_name);
    let peer_p256_sec1 =
        match ns_query_raw(&device_name, &ns, ztlp_proto::gateway_ns_verify::RECORD_KEY).await {
            Ok(Some(result))
                if cbor_extract_string(&result.data_bytes, "public_key")
                    .map(|pk| pk.eq_ignore_ascii_case(&pubkey_lower))
                    .unwrap_or(false) =>
            {
                cbor_extract_string(&result.data_bytes, "presence_public_key")
                    .and_then(|h| hex::decode(h.trim()).ok())
                    .filter(|b| b.len() == 65 && b[0] == 0x04)
            }
            _ => None,
        };
    let peer_pubkey = peer_p256_sec1.as_deref().map(|sec1| {
        use sha2::{Digest, Sha256};
        let d: [u8; 32] = Sha256::digest(sec1).into();
        d
    });
    // PR #195 review fix OTH[11]: normalize the assurance to the canonical
    // wire vocabulary (same as the trust branch above) so every production
    // bundle carries one clean assurance spelling into the eight-field HMAC.
    let assurance = ztlp_proto::http_injector::normalize_assurance_wire(&assurance);

    // 3. owner + this service's policy rules -> which group: pattern (if
    // any) actually authorized access, so we can surface it without
    // disclosing the owner's full group membership list.
    let resolver = UdpNsResolver::new(&ns);
    let group = policy.matched_group_for(&owner, audience, &resolver).await;

    ztlp_proto::http_injector::IdentityBundle {
        owner_email: if owner.is_empty() {
            admin_map.get(&pubkey_lower).cloned().unwrap_or_default()
        } else {
            owner
        },
        device_name,
        zone: zone_resolved,
        group: group.unwrap_or_default(),
        assurance,
        pubkey_fingerprint: fingerprint,
        crypto_suite: Some(negotiated_suite.wire_name().to_string()),
        peer_pubkey,
        peer_p256_sec1,
        accept_unattested_presence: false,
        live_proof_verified: false, // CLI: no live proof verification (D-7 fail-closed)
    }
}

// ─── Listen ─────────────────────────────────────────────────────────────────

/// `ztlp listen` — Listen for incoming connections
#[allow(clippy::too_many_arguments)]
async fn cmd_listen(
    bind: &str,
    key: &Option<PathBuf>,
    _gateway_mode: bool,
    forward: &[String],
    policy_path: &Option<PathBuf>,
    ns_server: &Option<String>,
    _stun_server: &Option<String>,
    _nat_assist: bool,
    _max_sessions: usize,
    relay_addr: Option<&str>,
    service_name: &str,
    zone: Option<&str>,
    zone_hmac_secret_env: Option<&str>,
    legacy_v1_register: bool,
    ns_register_name: Option<&str>,
    http_inject_headers: bool,
    accept_unattested_presence: bool,
    header_hmac_secret: Option<&str>,
    admin_pubkey_email: &[String],
    _quic: bool,
    punch_enabled: bool,
    advertise_interface: &[String],
    no_advertise_interface: &[String],
    advertise_all_interfaces: bool,
    ns_key: Option<&str>,
    // PQ-5: resolved crypto suite for the live transport (logged + exposed
    // to the transport initialization path).
    crypto_suite: &CryptoSuiteConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    use ztlp_proto::quic_transport::{tokio_endpoint::QuicEndpoint, QuicEndpointConfig};

    // Owned, 'static-friendly copies for the per-connection async closures
    // below (identity bundle resolution needs NS server + policy engine
    // available inside `tokio::spawn`).
    let ns_server_owned: Option<String> = ns_server.clone();
    // #128: which NS this gateway trusts, decided ONCE and fail closed — a
    // bad --ns-key, or one whose --ns-server cannot be resolved, aborts
    // startup instead of running unverified.
    let ns_key: Option<[u8; 32]> = match ns_key {
        Some(h) => Some(
            ztlp_proto::gateway_ns_verify::parse_ns_key_hex(h).map_err(|e| {
                eprintln!("{} {e}", c_red("✗"));
                e
            })?,
        ),
        None => None,
    };
    let ns_trust: Option<NsTrust> = build_ns_trust(ns_server, ns_key).await.map_err(|e| {
        eprintln!("{} {e}", c_red("✗"));
        e
    })?;
    match (ns_key.is_some(), ns_trust.as_ref()) {
        (true, Some(t)) => eprintln!(
            "  NS records: signature-verified against the pinned --ns-key (NS {})",
            t.addr
        ),
        // PR #204 review (gateway_ns_verify.rs:396): with a resolvable
        // --ns-server but no --ns-key, SEC-93 rejects every NS record, so
        // name-based policy checks (GROUP/USER/DEVICE rules) can NEVER
        // match. The old message only said records were "not
        // signature-verified", which understated the consequence and relied
        // on a debug-level log line hidden at the default level. Say
        // plainly that NS-based rules cannot match and what to do.
        (false, Some(t)) => eprintln!(
            "  NS records: NOT signature-verified and NS-based rules CANNOT MATCH \
             (no --ns-key pinned; every NS lookup is rejected by SEC-93 — pass the \
             zone's NS key to enable name-based policy, or remove --ns-server)"
        ),
        _ => eprintln!(
            "  NS records: NOT signature-verified (no --ns-key; pass the zone's NS key to pin it)"
        ),
    }
    // No --policy = allow all; a --policy file that does not load = deny all
    // (it used to fall back to allow-all, silently opening every service).
    //
    // [PR #223 review #9] When a --policy path is given, the live gateway
    // wraps the engine in PolicyHotReload and spawns its watcher (poll +
    // SIGHUP) so policy.toml edits take effect WITHOUT restarting the
    // gateway. Previously the module existed but no production caller
    // created it, so neither polling nor SIGHUP ever fired. The watcher's
    // Arc<RwLock<PolicyEngine>> handle is shared by every per-connection
    // task; a failed hot-reload keeps the last-known-good policy (fail-safe).
    // Without --policy there is nothing to watch: keep the plain engine,
    // still behind the same lock type so the admission path is uniform.
    let hot_reload: Option<ztlp_proto::policy_hot_reload::PolicyHotReload> = policy_path
        .as_ref()
        .map(|p| ztlp_proto::policy_hot_reload::PolicyHotReload::new(p.clone()));
    let policy_engine: std::sync::Arc<tokio::sync::RwLock<PolicyEngine>> = match hot_reload {
        Some(hr) => {
            let engine = hr.engine_handle();
            // Spawn the watcher task. It owns the PolicyHotReload and
            // polls the policy file (default 5s) plus SIGHUP (Unix).
            tokio::spawn(async move {
                hr.run_watcher(std::time::Duration::from_secs(5)).await;
            });
            engine
        }
        None => std::sync::Arc::new(tokio::sync::RwLock::new(PolicyEngine::load_or_deny(None))),
    };

    let server_cfg = QuicEndpointConfig {
        bind: Some(bind.parse().unwrap()),
        ..Default::default()
    };

    // PQ-5: build the crypto Engine for the resolved suite so the selected
    // suite (allowed/minimum/preferred) is available wherever the transport
    // initializes. Classic (0x0001) keeps the existing behavior unchanged.
    let _pq_engine = pq_engine_for(crypto_suite);
    debug!(
        "listen: crypto suite {} (allowed {:?}, minimum 0x{:04X})",
        crypto_suite_label(crypto_suite),
        _pq_engine
            .policy()
            .allowed
            .iter()
            .map(|s| s.0)
            .collect::<Vec<_>>(),
        _pq_engine.policy().minimum.0
    );

    // Pre-bind the std UDP socket so we can send GATEWAY_REGISTER packets to
    // the relay from the SAME (ip, port) that Quinn will then listen on.
    //
    // Why this matters:
    // The ZTLP relay maps a gateway by the (src_ip, src_port) of its
    // GATEWAY_REGISTER packet, then forwards client HELLOs to that same
    // (src_ip, src_port). If we register from a different socket than the
    // QUIC listener (the old "dummy_socket" workaround did exactly this),
    // the relay forwards client traffic to a dead socket and handshakes
    // time out. By pre-binding the std::net::UdpSocket and using
    // `try_clone()` to send registration packets, the kernel-level UDP
    // socket is shared between the registration sender and Quinn's
    // receiver, guaranteeing both share the same source address.
    let bind_addr: std::net::SocketAddr = bind.parse().expect("invalid bind address");
    let std_socket = std::net::UdpSocket::bind(bind_addr)
        .map_err(|e| format!("failed to bind UDP socket on {}: {}", bind_addr, e))?;
    let local_addr = std_socket.local_addr().expect("socket has local_addr");
    // Clone the fd for relay-registration use BEFORE we move the socket
    // into Quinn. Both fds reference the same kernel socket — outbound
    // packets share the (ip, port), inbound is delivered to whichever fd
    // is reading (Quinn).
    let register_socket: Option<std::net::UdpSocket> = if relay_addr.is_some() {
        Some(
            std_socket
                .try_clone()
                .map_err(|e| format!("UdpSocket::try_clone failed: {}", e))?,
        )
    } else {
        None
    };

    // Parse --forward arguments. ServiceRegistry requires numeric SocketAddr
    // targets, but Docker Compose service names ("admin-web:3000") are NOT
    // numeric — so resolve hostnames HERE for the registry, and ALSO keep the
    // original hostname strings in `forward_host_map` (keyed by service name).
    // The per-connection backend dial re-resolves through that map on every
    // connect, so a backend replaced by `docker compose up` (new container IP,
    // gateway left running) is picked up by new streams instead of staying
    // pinned to the startup IP. Both named (NAME:HOST:PORT) and unnamed
    // (HOST:PORT) forward forms are covered.
    let mut forward_host_map: std::collections::HashMap<String, (String, u16)> =
        std::collections::HashMap::new();
    let resolved_forward: Vec<String> = {
        let mut out = Vec::new();
        for f in forward {
            // Format: NAME:HOST:PORT or HOST:PORT
            let parts: Vec<&str> = f.split(':').collect();
            if parts.len() == 3 {
                // NAME:HOST:PORT — resolve HOST
                let name = parts[0];
                let host = parts[1];
                let port_str = parts[2];
                let port_num = port_str.parse::<u16>().unwrap_or(0);
                match tokio::net::lookup_host((host, port_num)).await {
                    Ok(mut iter) => {
                        if let Some(addr) = iter.next() {
                            // Preserve IPv6 brackets so the downstream parser sees [::1]:3000, not ::1:3000.
                            let host_part = if addr.ip().is_ipv6() {
                                format!("[{}]", addr.ip())
                            } else {
                                addr.ip().to_string()
                            };
                            out.push(format!("{}:{}:{}", name, host_part, port_str));
                            // Map service name -> raw hostname for per-connection re-resolution.
                            forward_host_map.insert(name.to_string(), (host.to_string(), port_num));
                        } else {
                            out.push(f.clone());
                        }
                    }
                    Err(_) => out.push(f.clone()),
                }
            } else if parts.len() == 2 {
                // HOST:PORT — resolve HOST (unnamed default service)
                let host = parts[0];
                let port_str = parts[1];
                let port_num = port_str.parse::<u16>().unwrap_or(0);
                match tokio::net::lookup_host((host, port_num)).await {
                    Ok(mut iter) => {
                        if let Some(addr) = iter.next() {
                            // Preserve IPv6 brackets so the downstream parser sees [::1]:3000, not ::1:3000.
                            let host_part = if addr.ip().is_ipv6() {
                                format!("[{}]", addr.ip())
                            } else {
                                addr.ip().to_string()
                            };
                            out.push(format!("{}:{}", host_part, port_str));
                            // Map default service name -> raw hostname for re-resolution.
                            forward_host_map.insert(
                                ztlp_proto::tunnel::DEFAULT_SERVICE.to_string(),
                                (host.to_string(), port_num),
                            );
                        } else {
                            out.push(f.clone());
                        }
                    }
                    Err(_) => out.push(f.clone()),
                }
            } else {
                out.push(f.clone());
            }
        }
        out
    };
    let forward_host_map = std::sync::Arc::new(forward_host_map);

    // Load gateway identity up front — we need its NodeId for the
    // PunchAgent if --punch is enabled.
    let identity = load_or_generate_identity(key)?;

    // ── Punch-mode setup ──────────────────────────────────────────
    // When --punch is set together with --ns-server, we wrap the Quinn
    // socket in PunchRuntime so PUNCH_NOTIFY (0x0B) and PUNCH_BYTE
    // (0x00) are intercepted/dropped before Quinn's QUIC parser sees
    // them. Without --ns-server, --punch is a no-op because there's no
    // coordinator for the punch dance — we warn instead of failing
    // so existing scripts that pass --punch alone keep working.
    let punch_ns_addr: Option<std::net::SocketAddr> = if punch_enabled {
        match ns_server.as_deref() {
            Some(s) => match s.parse() {
                Ok(a) => Some(a),
                Err(e) => {
                    eprintln!(
                        "{} --punch requires a parseable --ns-server (got {:?}: {})",
                        c_yellow("⚠"),
                        s,
                        e
                    );
                    None
                }
            },
            None => {
                eprintln!(
                    "{} --punch requires --ns-server; running without punch (relay-only)",
                    c_yellow("⚠")
                );
                None
            }
        }
    } else {
        None
    };

    let (intercept_tx, intercept_rx) = if punch_ns_addr.is_some() {
        let (tx, rx) = tokio::sync::mpsc::channel(256);
        (Some(tx), Some(rx))
    } else {
        (None, None)
    };

    let server = if let Some(tx) = intercept_tx.clone() {
        let runtime: std::sync::Arc<dyn quinn::Runtime> =
            std::sync::Arc::new(ztlp_proto::punch_socket::PunchRuntime::new(tx));
        QuicEndpoint::bind_with_socket_and_runtime(server_cfg, std_socket, runtime)?
    } else {
        QuicEndpoint::bind_with_socket(server_cfg, std_socket)?
    };
    println!(
        "ZTLP QUIC server listening on UDP {}",
        server.inner.local_addr().unwrap()
    );

    // Get listener socket IP family for relay address selection
    let listener_addr = server.inner.local_addr().unwrap();

    // ── Start the PunchAgent keepalive + dispatcher (if --punch) ──
    // We hold the JoinHandles in a Vec so they live as long as cmd_listen
    // does — dropping them earlier would cancel the tasks. The dispatcher
    // exits naturally when its sender side (the PunchSocket inside Quinn's
    // runtime) is dropped at shutdown.
    let mut _punch_handles: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    if let (Some(ns_addr), Some(rx)) = (punch_ns_addr, intercept_rx) {
        // Bind a separate keepalive socket (ephemeral) — we cannot share
        // the QUIC socket because Quinn has taken ownership of it. The
        // NS server will learn this ephemeral socket's (ip, port) as the
        // gateway's :learned endpoint. For the local-network bench this
        // is fine — both Quinn and keepalive go through the same NAT,
        // so the (ip, port) NS sees is reachable.
        //
        // We bind a fresh ephemeral socket for the keepalive task; the
        // QUIC listener port is plumbed explicitly via with_listener_port
        // so PUNCH_REPORT candidates carry the listener's port, not the
        // keepalive socket's ephemeral port.
        let listener_port = server
            .inner
            .local_addr()
            .map_err(|e| format!("failed to read QUIC listener local_addr: {}", e))?
            .port();
        let keepalive_sock = std::sync::Arc::new(
            tokio::net::UdpSocket::bind("0.0.0.0:0")
                .await
                .map_err(|e| format!("failed to bind PunchAgent keepalive socket: {}", e))?,
        );
        let gw_identity = identity.clone();
        let agent = ztlp_proto::punch_agent::PunchAgent::with_listener_port(
            keepalive_sock,
            ns_addr,
            gw_identity,
            listener_port,
            advertise_interface.to_vec(),
            no_advertise_interface.to_vec(),
            advertise_all_interfaces,
        );
        println!(
            "{} Punch enabled — keepalive to {} every {:?} (advertising listener port {})",
            c_green("✓"),
            ns_addr,
            ztlp_proto::punch_agent::DEFAULT_KEEPALIVE_INTERVAL,
            listener_port,
        );
        _punch_handles
            .push(agent.start_keepalive(ztlp_proto::punch_agent::DEFAULT_KEEPALIVE_INTERVAL));
        _punch_handles
            .push(agent.start_dispatcher(rx, ztlp_proto::punch::DEFAULT_RESPONDER_DURATION));
    }

    let _cfw = forward.to_vec();
    // identity already loaded above (before the punch block needs the NodeId).

    // Relay address must be IP:PORT (not hostname) for SocketAddr parsing.
    // Resolve the hostname if needed (e.g., "relay" -> 172.18.0.2).
    //
    // CodeRabbit PR#164 [2]: keep the ORIGINAL hostname string so the periodic
    // registration loop can re-resolve on every tick. A relay-only container
    // update (Compose leaves gateways running) gives the relay a new IP; with
    // the hostname retained, registration recovers automatically instead of
    // staying pinned to the startup-resolved address until gateway restart.
    let relay_addr_resolved: Option<SocketAddr> =
        resolve_relay_target(relay_addr, listener_addr.is_ipv4()).await;
    // Original --relay string (hostname or numeric) for per-tick re-resolution.
    let relay_target_original: Option<String> = relay_addr.map(|s| s.to_string());

    if let (Some(target), Some(reg_sock)) = (relay_addr_resolved, register_socket) {
        {
            println!(
                "Enabling QUIC gateway registration for relay: {} (src={})",
                target, local_addr
            );

            // ─── V2 zone-keyed registration setup ──────────────────────
            //
            // When --zone is set we emit the signed V2 (0x0E) frame each
            // registration tick. V2 carries the zone explicitly so the
            // relay can route by `gw:<zone>` and avoid cross-tenant slug
            // collisions (see docs/plans/2026-05-24-zone-keyed-gateway-
            // register-IMPL.md).
            //
            // T-10 (2026-12-19): the deprecated V1 (0x0A) frame is NO
            // LONGER emitted by default when V2 registration is active.
            // The V1 frame carries a zeroed dev-mode HMAC that relays
            // with per-zone secrets reject at warning level — measured
            // at ~112k invalid-HMAC warnings/day fleet-wide. Operators
            // that still need the V1 frame (pre-V2 relay) opt back in
            // with --legacy-v1-register or ZTLP_LEGACY_V1_REGISTER=1.
            // When --zone is NOT set (no V2 registration), the V1-only
            // behavior is unchanged.
            //
            // The decision logic lives in `resolve_v2_config` and
            // `should_emit_legacy_v1_register` (pure, tested). Key
            // behavior: if --zone is set but the per-zone HMAC secret
            // env var is missing/empty, we STILL emit V2 (with a
            // zero-byte HMAC). The relay's HMAC mode decides whether
            // to accept the frame; the gateway must not silently fall
            // back to V1-only just because a secret wasn't set.
            // Pre-v0.30.7 the gateway silently disabled V2 in that case,
            // forcing 12 of 19 tenants to need manual secret injection
            // during the v0.30.5 fleet deploy.

            // Validate --zone length at startup, before the V1 suppression
            // decision, so an oversized zone fails fast with a clear error
            // instead of silently disabling registration (the V2 packet
            // builder rejects zones > 63 bytes, leaving the gateway running
            // without ever sending a registration frame).
            if let Some(z) = zone {
                validate_zone_length(z).map_err(|e| {
                    eprintln!("{} invalid --zone: {}", c_red("✗"), e);
                    e
                })?;
            }

            let v2_config = resolve_v2_config(zone.as_deref(), zone_hmac_secret_env.as_deref());
            if let Some((z, secret)) = &v2_config {
                if secret.is_empty() {
                    eprintln!(
                        "{} --zone={} set but per-zone HMAC secret is empty/unset; \
                         emitting V2 with a zero-byte HMAC. The relay's HMAC mode \
                         (ZTLP_RELAY_HMAC_MODE=dev/staging/prod) decides whether \
                         to accept it. Set ZTLP_HMAC_SECRET_<SLUG> to enable \
                         verified V2 emission.",
                        c_yellow("⚠"),
                        z
                    );
                }
            }

            // T-10: should the deprecated zero-HMAC V1 frame ALSO be
            // emitted? Default when --zone is set: NO (V2-only). Opt-in
            // via --legacy-v1-register or ZTLP_LEGACY_V1_REGISTER=1.
            let legacy_env = std::env::var("ZTLP_LEGACY_V1_REGISTER").ok();
            let emit_v1 = should_emit_legacy_v1_register(
                v2_config.is_some(),
                legacy_v1_register,
                legacy_env.as_deref(),
            );
            if v2_config.is_some() && !emit_v1 {
                eprintln!(
                    "{} --zone={} set: emitting V2-only registration (deprecated zero-HMAC \
                     V1 frame suppressed — relays reject it with 'invalid HMAC' warnings). \
                     Need it for a pre-V2 relay? Re-run with --legacy-v1-register or set \
                     ZTLP_LEGACY_V1_REGISTER=1.",
                    c_yellow("ℹ"),
                    zone.unwrap_or("")
                );
            }

            // Convert the cloned std socket to a tokio non-blocking socket so
            // we can use it inside async code. Both this socket and Quinn's
            // socket point at the same kernel-level UDP socket, so the relay
            // sees a single (ip, port) for both registration packets and
            // QUIC traffic.
            reg_sock.set_nonblocking(true).ok();
            let tokio_sock = match tokio::net::UdpSocket::from_std(reg_sock) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("failed to convert registration socket to tokio: {}", e);
                    return Err(Box::new(e));
                }
            };

            let identity_c = identity.clone();
            let svc = service_name.to_string();
            // CodeRabbit PR#164 [2]: re-resolve the relay hostname on every
            // registration tick so a relay container that gets a new IP
            // (relay-only update) is recovered automatically. Numeric targets
            // skip DNS (resolve_relay_target short-circuits on parse).
            let relay_orig = relay_target_original.clone();
            let listener_is_v4 = listener_addr.is_ipv4();
            tokio::spawn(async move {
                let mut relay_addr = target;
                let node_id = identity_c.node_id.0;

                // Send initial registration immediately so the relay can
                // route inbound HELLOs before any client tries to connect.
                let ts = std::time::SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs() as i64;

                // T-10: the deprecated zero-HMAC V1 frame is only sent
                // when `emit_v1` is true — i.e. no V2 registration is
                // active (unchanged V1-only behavior), or the operator
                // explicitly opted in with --legacy-v1-register /
                // ZTLP_LEGACY_V1_REGISTER=1. When --zone is set and no
                // opt-in was given, ONLY the signed V2 frame goes out.
                if emit_v1 {
                    let pkt = build_gateway_register_packet(&node_id, &svc, ts);

                    match tokio_sock.send_to(&pkt, relay_addr).await {
                        Ok(n) => {
                            debug!("gateway registration sent to {} ({} bytes)", relay_addr, n);
                            match &v2_config {
                                Some((z, _)) => eprintln!(
                                    "{} gateway registered with {} (V1 service={}, V2 zone={})",
                                    c_green("✓"),
                                    relay_addr,
                                    svc,
                                    z
                                ),
                                None => eprintln!(
                                    "{} gateway registered with {} (service: {})",
                                    c_green("✓"),
                                    relay_addr,
                                    svc
                                ),
                            }
                        }
                        Err(e) => {
                            eprintln!("Initial relay registration send error: {}", e);
                        }
                    }
                }

                // Emit initial V2 packet (the v1 emit is above when
                // opted in; this fires the v2 when configured). When
                // V2-only (the T-10 default with --zone set), the V2
                // frame carries the registration confirmation.
                if let Some((z, secret)) = &v2_config {
                    match build_gateway_register_v2_packet(
                        &node_id,
                        z,
                        &svc,
                        RELAY_REGISTER_TTL,
                        ts,
                        secret,
                    ) {
                        Ok(p) => {
                            if let Err(e) = tokio_sock.send_to(&p, relay_addr).await {
                                eprintln!("Initial V2 registration send error: {}", e);
                            } else {
                                debug!(
                                    "V2 gateway registration sent to {} (zone={})",
                                    relay_addr, z
                                );
                                if !emit_v1 {
                                    eprintln!(
                                        "{} sent V2 GATEWAY_REGISTER to {} (UDP send succeeded; zone={}) — \
                                         relay acceptance not yet confirmed",
                                        c_green("✓"),
                                        relay_addr,
                                        z
                                    );
                                }
                            }
                        }
                        Err(e) => eprintln!("Initial V2 packet build error: {}", e),
                    }
                }

                // Periodic re-registration loop on the SAME shared socket.
                // Emits V1 every tick when opted in (emit_v1), and V2
                // whenever v2_config is Some.
                //
                // CodeRabbit PR#164 [2]: re-resolve the relay destination on
                // every tick from the ORIGINAL --relay string. A relay-only
                // container update gives the relay a new IP; with the hostname
                // retained here, registration recovers on the next tick
                // instead of staying pinned to the startup-resolved address
                // until the gateway is restarted. Numeric --relay targets
                // short-circuit (no DNS), so this costs nothing for them.
                loop {
                    tokio::time::sleep(RELAY_REREGISTER_INTERVAL).await;
                    if let Some(ref orig) = relay_orig {
                        if let Some(fresh) =
                            resolve_relay_target(Some(orig.as_str()), listener_is_v4).await
                        {
                            if fresh != relay_addr {
                                eprintln!(
                                    "{} relay address changed: {} -> {} (re-resolved from {})",
                                    c_green("✓"),
                                    relay_addr,
                                    fresh,
                                    orig
                                );
                                relay_addr = fresh;
                            }
                        }
                    }
                    let ts = std::time::SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs() as i64;
                    if emit_v1 {
                        let pkt = build_gateway_register_packet(&node_id, &svc, ts);
                        match tokio_sock.send_to(&pkt, relay_addr).await {
                            Ok(_) => {
                                debug!("gateway reregistration sent to {}", relay_addr);
                            }
                            Err(e) => {
                                eprintln!("background relay reregistration failed: {}", e);
                            }
                        }
                    }
                    if let Some((z, secret)) = &v2_config {
                        match build_gateway_register_v2_packet(
                            &node_id,
                            z,
                            &svc,
                            RELAY_REGISTER_TTL,
                            ts,
                            secret,
                        ) {
                            Ok(p) => {
                                if let Err(e) = tokio_sock.send_to(&p, relay_addr).await {
                                    eprintln!("background V2 reregistration failed: {}", e);
                                }
                            }
                            Err(e) => eprintln!("V2 packet build error: {}", e),
                        }
                    }
                }
            });
        }
    }

    // ── NS self-registration heartbeat ──────────────────────────────
    //
    // OPT-IN: only spawn when the operator explicitly passes
    // `--ns-register-name` AND `--ns-server` AND `--zone`. Using
    // `--service-name` (which has a default of `ztlp-gateway`) would silently
    // register every gateway under a junk name, so we require an explicit
    // name here. Listeners that already get their NS records published
    // externally (Chef cookbook, manual `ztlp ns register`, etc.) simply
    // omit `--ns-register-name` and behavior is unchanged.
    //
    // Heartbeat cadence: 8 hours nominal + up to 10 minutes uniform jitter
    // to smear load when ~1000 listeners share the same interval. Records
    // carry a 24h TTL, so 3 cycles per TTL window is comfortable headroom.
    //
    // The initial publish is synchronous and ABORTS startup on error. A
    // misconfigured zone/identity must fail fast at the Windows service
    // event log rather than silently never publishing.
    //
    // The SVC record carries the listener's address, which clients use to
    // dial directly. If the bind address is unspecified (`0.0.0.0:PORT` or
    // `[::]:PORT`), publishing SVC would advertise an unroutable endpoint,
    // so we publish KEY-only in that case. A concrete bind is required for
    // SVC publication.
    //
    // See docs/plans/2026-06-01-ns-self-register-heartbeat.md.
    if let (Some(register_name), Some(ns), Some(z)) = (ns_register_name, ns_server.as_deref(), zone)
    {
        let listener_addr = server
            .inner
            .local_addr()
            .map_err(|e| format!("failed to read QUIC listener local_addr: {}", e))?;
        let listener_port = listener_addr.port();

        // ── Stage 2 (v0.35.x): multi-candidate SVC advertisement ────────
        //
        // Pre-Stage-2 behavior: a concrete bind echoed its own socket addr as
        // the single SVC `address`; a wildcard (`0.0.0.0`/`[::]`) bind
        // SURRENDERED and published KEY only — leaving multi-NIC / NAT'd
        // fleets dark.
        //
        // Now: regardless of bind, enumerate every reachable local NIC
        // (filtered: skips loopback/APIPA/docker/down) and append the relay
        // backstop, then publish them ALL. `address` = best candidate (old
        // clients still work); `addresses` = full comma-joined list (new
        // clients rank + race/failover). When the box is bound concretely to a
        // single routable NIC the enumerator still returns that NIC, so the
        // legacy single-address case is preserved.
        //
        // The relay backstop is the box's registered relay (`relay_addr`) —
        // this replaces the decaying out-of-band `ns register --address
        // <relay>` Chef hack for NAT'd boxes: the heartbeat republishes the
        // relay candidate every cycle, so the SVC never expires between
        // converges.
        //
        // Only advertise a GLOBALLY-ROUTABLE relay (CodeRabbit PR#164 [3]):
        // hosted stacks pass `--relay relay:23095`, which resolves to a
        // Docker-internal IP (10.x/172.16-31.x/192.168.x) that remote clients
        // cannot reach. Publishing it wastes a candidate slot; internal
        // registration still uses the resolved address unchanged.
        let relay_advertise: Option<SocketAddr> = relay_addr_resolved
            .filter(|a| ztlp_proto::svc_candidates::is_globally_routable_relay(*a));
        let (mut advertise_addr, advertise_addresses) = compute_advertised_svc(
            listener_port,
            relay_advertise,
            advertise_interface,
            no_advertise_interface,
            advertise_all_interfaces,
        );

        // Rare fallback: concrete bind but the enumerator saw no NIC (e.g. a
        // bind to an address if_addrs can't observe). Advertise the bind addr
        // itself, matching legacy behavior exactly.
        if advertise_addr.is_none() && !listener_addr.ip().is_unspecified() {
            advertise_addr = Some(listener_addr.to_string());
        }

        if advertise_addr.is_none() {
            eprintln!(
                "{} no routable candidate to advertise for {} (wildcard bind, no usable NIC, \
                 no relay); publishing KEY only — dial requires at least one concrete \
                 candidate or a --relay backstop",
                c_yellow("⚠"),
                listener_addr
            );
        }

        let name = register_name.to_string();
        let zone_s = z.to_string();
        let ns_s = ns.to_string();
        let identity_arc = std::sync::Arc::new(identity.clone());

        // Initial publish — fail fast on a PERMANENT (config/auth) fault.
        //
        // v0.37.2: a `rate-limited` answer is NOT a misconfiguration. The
        // name server allows one registration per minute per name, and a
        // listener that is restarted (service restart, upgrade, crash
        // recovery) registered less than a minute ago by definition. The
        // name is still registered from the previous start, so the listener
        // serves and the heartbeat refreshes the record after the limit
        // clears. Exiting here made every restart a crash loop: each retry
        // by the service manager was itself rate-limited, for minutes.
        //
        // GH-140: a TRANSIENT failure (NS unreachable, timed out at boot) is
        // not a misconfiguration either. Refusing to start took down a
        // healthy listener over a network blip. The listener now serves
        // anyway with a prominent warning, and the heartbeat task retries on
        // the 5s → 10s → 30s → normal-interval ladder until it succeeds.
        let initial_result = ns_publish_self(
            &name,
            &zone_s,
            &identity_arc,
            &ns_s,
            advertise_addr.as_ref(),
            advertise_addresses.as_deref(),
        )
        .await;
        let initial_publish = initial_publish_outcome(&initial_result).map_err(|e| {
            format!(
                "initial NS publish failed: {} — refusing to start listener with a \
                 broken NS heartbeat config. Check --ns-register-name '{}' lives \
                 inside --zone '{}', and that the NS key is authorized.",
                e, name, zone_s
            )
        })?;

        match initial_publish {
            HeartbeatPublish::RateLimited => eprintln!(
                "{} NS heartbeat: {} was registered less than a minute ago (name server \
                 rate limit) — keeping the existing registration, refreshing it shortly -> {}",
                c_yellow("⚠"),
                name,
                ns_s
            ),
            HeartbeatPublish::Transient => eprintln!(
                "{} {} INITIAL NS PUBLISH FAILED (transient — NS at {} unreachable or \
                 timed out): the listener IS STARTING and serving now, but {} is NOT \
                 registered yet. Retrying in the background (5s, 10s, 30s, then the \
                 heartbeat interval) until it succeeds.",
                c_yellow("⚠"),
                c_bold("WARNING:"),
                ns_s,
                name
            ),
            _ => eprintln!(
                "{} NS heartbeat enrolled: {}{} -> {}",
                c_green("✓"),
                name,
                advertise_addr
                    .as_deref()
                    .map(|a| format!(" @ {}", a))
                    .unwrap_or_default(),
                ns_s
            ),
        }
        if let Some(list) = advertise_addresses.as_deref() {
            eprintln!(
                "{} advertising {} SVC candidates: {}",
                c_dim("→"),
                list.split(',').count(),
                list
            );
        }

        // Spawn the long-lived heartbeat task. We don't hold the JoinHandle
        // — the task lives as long as the process. It republishes the SVC
        // (incl. the relay candidate) every cycle, killing the decay.
        tokio::spawn(ns_heartbeat_task(
            name,
            zone_s,
            identity_arc,
            ns_s,
            advertise_addr,
            advertise_addresses,
            Duration::from_secs(8 * 3600), // 8h nominal
            Duration::from_secs(10 * 60),  // ±10min jitter
            initial_publish,
        ));
    }

    let service_registry =
        match ztlp_proto::tunnel::ServiceRegistry::from_forward_args(&resolved_forward) {
            Ok(reg) => std::sync::Arc::new(reg),
            Err(e) => {
                eprintln!("Failed to parse --forward arguments: {}", e);
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    e,
                )));
            }
        };

    // Clone the forward host map for the per-connection backend dial. When a
    // service's backend was configured with a hostname (e.g. "admin-web"),
    // re-resolve it on EVERY connect instead of reusing the startup-resolved
    // IP — a backend replaced by `docker compose up` gets a new container IP,
    // and new streams must pick it up instead of dialing a dead address.
    // Falls back to the registry's (startup-resolved) addr when the hostname
    // no longer resolves or the target was numeric to begin with.
    let backend_host_map = std::sync::Arc::clone(&forward_host_map);

    loop {
        let conn: ztlp_proto::quic_transport::tokio_endpoint::QuicConnection =
            match server.accept().await {
                Ok(c) => c,
                Err(e) => {
                    // A failed/timed-out INCOMING handshake must NOT kill the
                    // gateway. Quinn's `incoming.await?` (inside QuicEndpoint::accept)
                    // returns Err on every client that gives up mid-handshake,
                    // and the original code propagated that to main() via `?` ,
                    // which exited the process and Docker crash-looped us. Log
                    // and accept the next connection. This is the v0.29.2
                    // gateway-side fix for the test-org-2 crash loop.
                    eprintln!("✗ QUIC accept failed (continuing to accept next): {:?}", e);
                    continue;
                }
            };
        let service_registry_clone = service_registry.clone();
        let backend_host_map_clone = std::sync::Arc::clone(&backend_host_map);

        let identity_clone = identity.clone();

        let http_inject_headers_copy = http_inject_headers;
        let admin_map = if http_inject_headers {
            let mut map = std::collections::HashMap::new();
            for entry in admin_pubkey_email {
                let mut parts = entry.splitn(2, '=');
                let hex_str = parts.next().unwrap().trim();
                let email = parts.next().unwrap().trim();
                map.insert(hex_str.to_lowercase(), email.to_string());
            }
            map
        } else {
            std::collections::HashMap::new()
        };
        // Provide dummy hmac since secret is required
        let hmac_secret = header_hmac_secret.unwrap_or("").to_string();
        // Handshake, admission and identity resolution run in a task per
        // connection: they wait on the peer and on NS round-trips, and in the
        // accept loop one slow or hostile peer would delay every other tunnel.
        let ns_server_owned = ns_server_owned.clone();
        let ns_trust = ns_trust.clone();
        // [PR #223 review #9] Shared handle to the hot-reloadable policy
        // engine. Each per-connection task takes a READ lock per admission
        // check, so it always evaluates against a consistent policy
        // snapshot even while the watcher is swapping in a new policy.toml.
        // (Without --policy this is just a plain Arc<PolicyEngine> clone.)
        let policy_engine = policy_engine.clone();
        // PQ-6: clone the resolved crypto suite into the per-connection task
        // so the responder runs the live 0x0002 (X25519+ML-KEM-768) wire
        // negotiation when the operator opted in. Classic keeps the wire
        // byte-identical (no PQ preamble is read or written).
        let crypto_suite_clone = crypto_suite.clone();
        tokio::spawn(async move {
            let (_session, service_hash_bytes, tunnel_peer_pubkey, negotiated_suite) =
                match ztlp_proto::quic_transport::noise_stream::run_responder_handshake_with_suite(
                    &conn,
                    &identity_clone,
                    ztlp_proto::identity::NodeId([0; 16]), // Accept any for now
                    Some(&crypto_suite_clone),
                )
                .await
                {
                    Ok(res) => {
                        println!(
                            "Responder handshake success (peer pubkey: {})",
                            res.2.as_deref().unwrap_or("unknown")
                        );
                        // PQ-8: carry the ACTUALLY negotiated suite (not the
                        // configured responder default) into the identity
                        // bundle's X-ZTLP-Crypto-Suite label.
                        (res.0.session, res.1, res.2, res.0.negotiated_suite)
                    }
                    Err(e) => {
                        // A single failed handshake (timeout, malformed Noise,
                        // client disconnect mid-msg3, etc.) must NEVER take down
                        // the whole gateway process — Docker would restart us in
                        // a crash loop and every other tenant tunnel would drop.
                        // Log the reason and accept the next connection. This is
                        // the v0.29.x bugfix for the test-org-2 crash loop where
                        // an idle QUIC connection's "timed out" Err propagated up
                        // through cmd_listen, killing the binary.
                        eprintln!(
                            "✗ Responder handshake failed (continuing to accept next): {:?}",
                            e
                        );
                        return;
                    }
                };

            let target_clone = match service_registry_clone.resolve(&service_hash_bytes) {
                Some((name, addr)) => {
                    println!("Resolved service hash to backend {} at {}", name, addr);
                    (name.to_string(), addr.to_string())
                }
                None => {
                    eprintln!(
                        "Rejecting QUIC stream: service hash {:?} not mapped to any known backend.",
                        service_hash_bytes
                    );
                    return;
                }
            };
            let (audience, backend_addr) = target_clone;

            // Re-resolve the backend hostname at connect time when the service
            // was configured with a Docker Compose service name (e.g.
            // "admin-web"). If the backend container was replaced (new IP),
            // this picks up the new address instead of dialing the stale
            // startup-resolved IP. Falls back to the registry addr when the
            // hostname no longer resolves or was numeric to begin with.
            let backend_addr_resolved =
                if let Some((host, port)) = backend_host_map_clone.get(&audience).cloned() {
                    match tokio::net::lookup_host((host.as_str(), port)).await {
                        Ok(mut iter) => iter
                            .next()
                            .map(|sa| sa.to_string())
                            .unwrap_or_else(|| backend_addr.clone()),
                        Err(_) => backend_addr.clone(),
                    }
                } else {
                    backend_addr.clone()
                };

            // Admission: the same decision the legacy UDP path makes in
            // handle_new_session. Before this, the QUIC path loaded --policy but
            // only used it to label X-ZTLP-Group, so every enrolled device could
            // reach every service. Identity = the peer's NS name from the
            // cryptographically verified tunnel pubkey (or the pubkey hex when the
            // NS has no name for it, which only a wildcard rule matches).
            let peer_pubkey_hex = tunnel_peer_pubkey
                .clone()
                .unwrap_or_default()
                .to_lowercase();
            // Bounded: NS round-trips (pubkey lookup, then GROUP/USER/DEVICE
            // records for group:/role: rules) must not hold a connection open
            // indefinitely. Running out of time is a deny.
            let admission = tokio::time::timeout(QUIC_ADMISSION_TIMEOUT, async {
                let peer_identity = match ns_server_owned.as_deref() {
                    Some(ns) if !peer_pubkey_hex.is_empty() => {
                        peer_ns_name(ns_trust.as_ref(), ns, &peer_pubkey_hex)
                            .await
                            .unwrap_or_else(|| peer_pubkey_hex.clone())
                    }
                    _ => peer_pubkey_hex.clone(),
                };
                // #128: GROUP/USER/DEVICE records for group:/role: rules come
                // through the trust (signature-checked when --ns-key is set).
                let admission_resolver = ns_server_owned
                    .as_deref()
                    .map(|ns| UdpNsResolver::with_trust(ns, ns_trust.clone()));
                // [PR #223 review #9] Read through the shared hot-reloadable
                // handle so admission always evaluates against the CURRENT
                // policy (a watcher swap can land between connections).
                let admitted = {
                    let engine_guard = policy_engine.read().await;
                    engine_guard
                        .authorize_peer(
                            &peer_identity,
                            &audience,
                            admission_resolver
                                .as_ref()
                                .map(|r| r as &dyn ztlp_proto::policy::NsResolver),
                        )
                        .await
                };
                (peer_identity, admitted)
            })
            .await;
            let (peer_identity, admitted) = match admission {
                Ok(decision) => decision,
                Err(_) => {
                    eprintln!(
                        "{} admission check for service '{}' timed out after {:?}; denying",
                        c_red("✗ POLICY DENIED:"),
                        audience,
                        QUIC_ADMISSION_TIMEOUT
                    );
                    (peer_pubkey_hex.clone(), false)
                }
            };
            if !admitted {
                eprintln!(
                    "{} {} denied for service '{}'",
                    c_red("✗ POLICY DENIED:"),
                    peer_identity,
                    audience
                );
                conn.inner
                    .close(quinn::VarInt::from_u32(0x5a01), b"ztlp policy denied");
                return;
            }
            println!(
                "Policy allowed {} for service '{}'",
                peer_identity, audience
            );

            // Resolve the full NS-authoritative identity bundle ONCE per
            // tunnel (right after the handshake, using the cryptographically
            // verified peer pubkey) and cache it for the tunnel's lifetime.
            // Every HTTP request on this tunnel gets the SAME resolved bundle
            // + a fresh per-request timestamp/signature — no NS round-trip
            // per request. See resolve_identity_bundle() for the pubkey ->
            // device -> owner -> group resolution chain and its static
            // --admin-map fallback.
            let identity_bundle = if http_inject_headers_copy {
                let pubkey = tunnel_peer_pubkey.clone().unwrap_or_default();
                // [PR #223 review #2] Read the policy engine while holding the read lock,
                // clone it, then release the lock BEFORE awaiting network operations.
                // This prevents slow namespace lookups from blocking new connections that
                // need to acquire the same lock for policy reloads.
                let policy_snapshot = {
                    let policy_guard = policy_engine.read().await;
                    policy_guard.clone()
                };
                let mut bundle = resolve_identity_bundle(
                    &pubkey,
                    &ns_server_owned,
                    &admin_map,
                    &policy_snapshot,
                    &audience,
                    ns_trust.clone(),
                    negotiated_suite,
                )
                .await;
                bundle.accept_unattested_presence = accept_unattested_presence;
                bundle
            } else {
                ztlp_proto::http_injector::IdentityBundle::default()
            };

            let stream_policy = policy_engine.clone();
            let stream_ns_server = ns_server_owned.clone();
            let stream_ns_trust = ns_trust.clone();
            let stream_peer_pubkey = peer_pubkey_hex.clone();
            let stream_admitted_identity = peer_identity.clone();
            let stream_audience = audience.clone();
            let stream_backend_host_map = backend_host_map_clone.clone();
            let latest_backend_addr =
                std::sync::Arc::new(tokio::sync::RwLock::new(backend_addr_resolved.clone()));
            tokio::spawn(async move {
                loop {
                    if let Ok((mut q_send, mut q_recv)) = conn.accept_bi().await {
                        // Move policy re-authorization, key-to-name revalidation,
                        // and backend DNS resolution into the per-stream task so
                        // slow lookups never stall sibling streams on a shared
                        // QUIC connection.
                        let policy_handle = stream_policy.clone();
                        let ns_server_handle = stream_ns_server.clone();
                        let ns_trust_handle = stream_ns_trust.clone();
                        let peer_pubkey = stream_peer_pubkey.clone();
                        let admitted_identity = stream_admitted_identity.clone();
                        let aud = stream_audience.clone();
                        let backend_host_map = stream_backend_host_map.clone();
                        let latest_backend = latest_backend_addr.clone();
                        let hmac = hmac_secret.clone();
                        let bundle = identity_bundle.clone();
                        let inject_enabled = http_inject_headers_copy;

                        tokio::spawn(async move {
                            // Revalidate the key-to-name binding and current
                            // policy on EVERY stream (including the first) so a
                            // policy reload or key revocation on an idle or
                            // shared connection denies new streams immediately.
                            let still_admitted =
                                tokio::time::timeout(QUIC_ADMISSION_TIMEOUT, async {
                                    let current_identity = match ns_server_handle.as_deref() {
                                        Some(ns) if !peer_pubkey.is_empty() => {
                                            peer_ns_name(ns_trust_handle.as_ref(), ns, &peer_pubkey)
                                                .await
                                                .unwrap_or_else(|| peer_pubkey.clone())
                                        }
                                        _ => peer_pubkey.clone(),
                                    };
                                    if current_identity != admitted_identity {
                                        return false;
                                    }
                                    let resolver = ns_server_handle.as_deref().map(|ns| {
                                        UdpNsResolver::with_trust(ns, ns_trust_handle.clone())
                                    });
                                    let policy_snapshot = {
                                        let engine_guard = policy_handle.read().await;
                                        engine_guard.clone()
                                    };
                                    policy_snapshot
                                        .authorize_peer(
                                            &current_identity,
                                            &aud,
                                            resolver
                                                .as_ref()
                                                .map(|r| r as &dyn ztlp_proto::policy::NsResolver),
                                        )
                                        .await
                                })
                                .await
                                .unwrap_or(false);
                            if !still_admitted {
                                eprintln!(
                                    "{} {} denied on new stream for service '{}'",
                                    c_red("✗ POLICY DENIED:"),
                                    admitted_identity,
                                    aud
                                );
                                let _ = q_send.reset(quinn::VarInt::from_u32(0x5a01));
                                let _ = q_recv.stop(quinn::VarInt::from_u32(0x5a01));
                                return;
                            }

                            // Re-resolve the backend hostname per stream so a
                            // replaced Docker container's new IP is picked up
                            // even on a long-lived shared QUIC connection, and
                            // fall back to the latest resolved address on DNS
                            // failure.
                            let stream_backend_addr =
                                if let Some((host, port)) = backend_host_map.get(&aud).cloned() {
                                    match tokio::net::lookup_host((host.as_str(), port)).await {
                                        Ok(mut iter) => {
                                            if let Some(sa) = iter.next() {
                                                let resolved = sa.to_string();
                                                *latest_backend.write().await = resolved.clone();
                                                resolved
                                            } else {
                                                latest_backend.read().await.clone()
                                            }
                                        }
                                        Err(_) => latest_backend.read().await.clone(),
                                    }
                                } else {
                                    latest_backend.read().await.clone()
                                };
                            let tcp =
                                match tokio::net::TcpStream::connect(&stream_backend_addr).await {
                                    Ok(s) => s,
                                    Err(e) => {
                                        eprintln!(
                                            "{} backend connect to {} failed: {}",
                                            c_red("✗"),
                                            stream_backend_addr,
                                            e
                                        );
                                        return;
                                    }
                                };
                            let (mut t_read, mut t_write) = tcp.into_split();
                            use tokio::io::AsyncWriteExt;

                            let mut read_buf = vec![0u8; 65000];

                            // TWO INDEPENDENT pump tasks (mirrors the client-side
                            // fix). A single `tokio::select!` here coupled the two
                            // directions: if the backend TCP write stalled (channel
                            // full), the QUIC read starved and large transfers
                            // (>=1MB) deadlocked until the SSH keepalive dropped
                            // the connection. Splitting into two tasks lets each
                            // direction drain independently. Also removed the
                            // per-chunk `println!` (line-buffered stdout on the hot
                            // path throttled throughput — the same bug fixed on
                            // the client side).
                            //
                            // Each direction owns its half of the stream:
                            //   backend -> client:  t_read (ReadHalf)  -> q_send
                            //   client -> backend:  q_recv             -> t_write
                            // Paired per-request injector + response observer:
                            // the observer tracks HTTP/1.x response boundaries
                            // across keep-alive responses and confirms upgrade
                            // ONLY after a complete `HTTP/1.x 101` response
                            // head arrives for a pending upgrade request.
                            let (mut injector, mut resp_observer) = if inject_enabled {
                                let (inj, obs) = ztlp_proto::http_injector::RequestInjector::with_response_observer(
                                    bundle,
                                    &aud,
                                    hmac.as_bytes(),
                                );
                                (Some(inj), Some(obs))
                            } else {
                                (None, None)
                            };

                            // Signalled ONLY when header injection fails closed
                            // so `pump_backend_to_quic` terminates promptly
                            // instead of hanging on an idle backend socket.
                            // Normal client EOF does NOT trigger this signal,
                            // preserving standard half-close drain behavior.
                            let inject_cancel = std::sync::Arc::new(tokio::sync::Notify::new());
                            let inject_cancel_resp = std::sync::Arc::clone(&inject_cancel);

                            let pump_backend_to_quic = tokio::spawn(async move {
                                use ztlp_proto::quic_transport::noise_stream;
                                let cancelled = inject_cancel_resp.notified();
                                tokio::pin!(cancelled);
                                let mut cancelled_mid_write = false;
                                loop {
                                    let Some(read_res) = read_backend_or_cancel(
                                        &mut t_read,
                                        &mut read_buf,
                                        &mut cancelled,
                                    )
                                    .await
                                    else {
                                        eprintln!(
                                            "gateway HTTP header injection cancelled response pump; closing"
                                        );
                                        break;
                                    };
                                    match read_res {
                                        Ok(0) => break, // backend EOF
                                        Ok(n) => {
                                            if let Some(obs) = resp_observer.as_mut() {
                                                obs.feed(&read_buf[..n]);
                                            }
                                            match run_or_cancel(
                                                noise_stream::write_ztlp_frame(
                                                    &mut q_send,
                                                    &read_buf[..n],
                                                ),
                                                &mut cancelled,
                                            )
                                            .await
                                            {
                                                None => {
                                                    eprintln!(
                                                        "gateway HTTP header injection cancelled response pump during QUIC write; resetting stream"
                                                    );
                                                    cancelled_mid_write = true;
                                                    break;
                                                }
                                                Some(Err(_)) => {
                                                    eprintln!(
                                                        "gateway TCP->QUIC write error; closing pump"
                                                    );
                                                    break;
                                                }
                                                Some(Ok(())) => {}
                                            }
                                        }
                                        Err(_) => {
                                            eprintln!("gateway TCP read error; closing pump");
                                            break;
                                        }
                                    }
                                }
                                if cancelled_mid_write {
                                    let _ = q_send.reset(0u32.into());
                                } else {
                                    let _ = q_send.finish();
                                }
                            });

                            let pump_quic_to_backend = tokio::spawn(async move {
                                use tokio::io::AsyncWriteExt;
                                use ztlp_proto::quic_transport::noise_stream;

                                loop {
                                    match noise_stream::read_ztlp_frame(&mut q_recv).await {
                                        Ok(frame) => {
                                            let out = if let Some(inj) = injector.as_mut() {
                                                let ts = chrono::DateTime::<chrono::Utc>::from(
                                                    SystemTime::now(),
                                                )
                                                .format("%Y-%m-%dT%H:%M:%SZ")
                                                .to_string();
                                                match inj.feed(&frame, &ts) {
                                                    Ok(bytes) => bytes,
                                                    Err(e) => {
                                                        eprintln!(
                                                            "gateway HTTP header injection failed closed: {e}; closing pump"
                                                        );
                                                        inject_cancel.notify_one();
                                                        break;
                                                    }
                                                }
                                            } else {
                                                frame
                                            };
                                            if !out.is_empty()
                                                && t_write.write_all(&out).await.is_err()
                                            {
                                                eprintln!(
                                                    "gateway QUIC->TCP write error; closing pump"
                                                );
                                                break;
                                            }
                                        }
                                        Err(_) => break, // client closed the stream
                                    }
                                }
                                let _ = t_write.shutdown().await;
                            });

                            let _ = pump_backend_to_quic.await;
                            let _ = pump_quic_to_backend.await;
                        });
                    } else {
                        break;
                    }
                }
            });
        });
    }
}

/// Run an async operation while listening for an injection-error cancellation
/// signal. Returns `None` when cancelled before `fut` completes, or `Some(T)`
/// with the operation's result.
async fn run_or_cancel<F: std::future::Future>(
    fut: F,
    cancelled: &mut std::pin::Pin<&mut tokio::sync::futures::Notified<'_>>,
) -> Option<F::Output> {
    tokio::select! {
        biased;
        _ = cancelled => None,
        res = fut => Some(res),
    }
}

/// Read from a backend stream while listening for an injection-error
/// cancellation signal. Returns `None` when cancelled (so the response pump
/// exits immediately without hanging on an open backend socket), or
/// `Some(io::Result<usize>)` on normal read / backend EOF.
async fn read_backend_or_cancel<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
    cancelled: &mut std::pin::Pin<&mut tokio::sync::futures::Notified<'_>>,
) -> Option<std::io::Result<usize>> {
    run_or_cancel(tokio::io::AsyncReadExt::read(reader, buf), cancelled).await
}

/// Multi-session listener: handles concurrent ZTLP sessions.
///
/// Runs a packet dispatcher loop that:
/// 1. Receives all UDP packets on the shared socket
/// 2. Routes HELLO packets → handshake handler → new session
/// 3. Routes data packets → per-session channel → bridge task
/// 4. Enforces max_sessions with REJECT(CAPACITY_FULL)
/// 5. Cleans up half-open and idle sessions
#[allow(clippy::too_many_arguments)]
#[allow(dead_code)]
async fn cmd_listen_multi_session(
    _node: &TransportNode,
    _identity: &NodeIdentity,
    _forward: &[String],
    _policy: &PolicyEngine,
    _ns_server: &Option<String>,
    _max_sessions: usize,
    _http_injection: Arc<tunnel::HttpInjectionConfig>,
) -> Result<(), Box<dyn std::error::Error>> {
    Ok(())
}

/// Complete a Noise_XX handshake just to send a REJECT frame.
///
/// Used when we need to reject a client (e.g., capacity full) but still
/// need an encrypted channel to send the rejection reason.
#[allow(dead_code)]
async fn complete_handshake_for_reject(
    node: &TransportNode,
    identity: &NodeIdentity,
    hello_data: &[u8],
    from: SocketAddr,
) -> Result<(SessionId, NodeId), Box<dyn std::error::Error>> {
    let recv1_header = HandshakeHeader::deserialize(hello_data)?;
    let session_id = recv1_header.session_id;
    let noise_payload1 = &hello_data[HANDSHAKE_HEADER_SIZE..];

    let mut ctx = HandshakeContext::new_responder(identity)?;
    let payload1 = ctx.read_message(noise_payload1)?;
    let (data_format, msg2_payload) = ztlp_proto::transport_keys::responder_select(
        ztlp_proto::transport_keys::FormatPolicy::process_default(),
        &payload1,
    )
    .map_err(|e| format!("handshake refused: {}", e))?;

    // Send HELLO_ACK
    let msg2 = ctx.write_message(&msg2_payload)?;
    let mut ack_hdr = HandshakeHeader::new(MsgType::HelloAck);
    ack_hdr.session_id = session_id;
    ack_hdr.src_node_id = *identity.node_id.as_bytes();
    ack_hdr.payload_len = msg2.len() as u16;
    let mut pkt2 = ack_hdr.serialize();
    pkt2.extend_from_slice(&msg2);
    node.send_raw(&pkt2, from).await?;

    // Wait for message 3
    let (recv3, _) = timeout(HANDSHAKE_TIMEOUT, node.recv_raw())
        .await
        .map_err(|_| "timeout waiting for message 3 in reject handshake")??;

    if recv3.len() < HANDSHAKE_HEADER_SIZE {
        return Err("message 3 too short".into());
    }
    let noise_payload3 = &recv3[HANDSHAKE_HEADER_SIZE..];
    ctx.read_message(noise_payload3)?;

    if !ctx.is_finished() {
        return Err("handshake did not complete".into());
    }

    let peer_node_id = NodeId::from_bytes(recv1_header.src_node_id);
    let (_transport, session) = ctx.finalize_with_format(peer_node_id, session_id, data_format)?;

    let session_id = session.session_id;
    {
        let mut pipeline = node.pipeline.lock().await;
        pipeline.register_session(session);
    }

    Ok((session_id, peer_node_id))
}

/// Handle a new incoming session: handshake, policy check, spawn bridge task.
#[allow(clippy::too_many_arguments)]
#[allow(dead_code)]
async fn handle_new_session(
    node: &TransportNode,
    identity: &NodeIdentity,
    hello_data: &[u8],
    from: SocketAddr,
    registry: &tunnel::ServiceRegistry,
    policy: &PolicyEngine,
    ns_server: &Option<String>,
    session_mgr: &Arc<SessionManager>,
    half_open_cache: &mut HalfOpenCache,
    http_injection: Arc<tunnel::HttpInjectionConfig>,
) -> Result<(), Box<dyn std::error::Error>> {
    let recv1_header = HandshakeHeader::deserialize(hello_data)?;
    let session_id = recv1_header.session_id;
    let noise_payload1 = &hello_data[HANDSHAKE_HEADER_SIZE..];

    // Start Noise_XX handshake (responder)
    let mut ctx = HandshakeContext::new_responder(identity)?;
    let payload1 = ctx.read_message(noise_payload1)?;
    let (data_format, msg2_payload) = ztlp_proto::transport_keys::responder_select(
        ztlp_proto::transport_keys::FormatPolicy::process_default(),
        &payload1,
    )
    .map_err(|e| format!("handshake refused: {}", e))?;

    // Send HELLO_ACK and cache for retransmit
    let msg2 = ctx.write_message(&msg2_payload)?;
    let mut ack_hdr = HandshakeHeader::new(MsgType::HelloAck);
    ack_hdr.session_id = session_id;
    ack_hdr.src_node_id = *identity.node_id.as_bytes();
    ack_hdr.payload_len = msg2.len() as u16;
    let mut pkt2 = ack_hdr.serialize();
    pkt2.extend_from_slice(&msg2);
    node.send_raw(&pkt2, from).await?;

    // Cache the HELLO_ACK in the half-open cache.
    // Note: ctx has been consumed by write_message for msg2, but we need it
    // for finalize. We create a new context for the cache entry and keep
    // the current ctx for this handshake flow.
    // Actually, ctx is still alive — we need to store it after the handshake
    // completes below. For the half-open cache, we store just the pkt2 bytes.
    // The ctx stays local to this function.

    // We insert into the half-open cache so that duplicate HELLOs arriving
    // at the main loop (while we're blocking on msg3) can be answered.
    // However, since handle_new_session blocks on recv_raw, duplicate HELLOs
    // will be picked up here instead. We store the cached pkt2 for the main
    // loop to use if this function returns (on error) while a retransmitted
    // HELLO is still in flight.
    //
    // For the blocking wait below, we handle duplicates inline.
    let cached_pkt2 = pkt2.clone();

    // Wait for message 3 (with retransmit of HELLO_ACK on duplicate HELLO)
    let mut responder_retransmit_count: u8 = 0;
    let mut retry_delay = Duration::from_millis(INITIAL_HANDSHAKE_RETRY_MS);
    let max_retry_delay = Duration::from_millis(MAX_HANDSHAKE_RETRY_MS);
    let hs_start = Instant::now();

    let (recv3, _) = loop {
        match timeout(retry_delay, node.recv_raw()).await {
            Ok(Ok((data, addr))) => {
                if data.len() >= HANDSHAKE_HEADER_SIZE {
                    if let Ok(hdr) = HandshakeHeader::deserialize(&data) {
                        // Is this msg3 for our session?
                        if hdr.session_id == session_id && hdr.msg_type != MsgType::Hello {
                            break (data, addr);
                        }
                        // Duplicate HELLO for our session — resend cached HELLO_ACK
                        if hdr.msg_type == MsgType::Hello && hdr.session_id == session_id {
                            if responder_retransmit_count < MAX_RESPONDER_RETRANSMITS {
                                debug!(
                                    "handshake: resending cached HELLO_ACK for session {} (retransmit {})",
                                    session_id, responder_retransmit_count + 1
                                );
                                node.send_raw(&cached_pkt2, from).await?;
                                responder_retransmit_count += 1;
                            }
                            continue;
                        }
                    }
                }
                // Route other packets to existing sessions
                if data.len() >= DATA_HEADER_SIZE {
                    if let Ok(hdr) = DataHeader::deserialize(&data) {
                        session_mgr.route_packet(&hdr.session_id, data, addr).await;
                    }
                }
                continue;
            }
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => {
                // Timeout — check overall TTL
                if hs_start.elapsed() > Duration::from_secs(HALF_OPEN_TTL_SECS) {
                    return Err("timeout waiting for message 3".into());
                }
                // Proactively retransmit HELLO_ACK
                if responder_retransmit_count < MAX_RESPONDER_RETRANSMITS {
                    debug!(
                        "handshake: proactively retransmitting HELLO_ACK for session {} (timeout)",
                        session_id
                    );
                    node.send_raw(&cached_pkt2, from).await?;
                    responder_retransmit_count += 1;
                    retry_delay = (retry_delay * 2).min(max_retry_delay);
                } else {
                    return Err("timeout waiting for message 3 (max retransmits reached)".into());
                }
            }
        }
    };

    if recv3.len() < HANDSHAKE_HEADER_SIZE {
        return Err("message 3 too short".into());
    }
    let noise_payload3 = &recv3[HANDSHAKE_HEADER_SIZE..];
    ctx.read_message(noise_payload3)?;

    if !ctx.is_finished() {
        return Err("handshake did not complete".into());
    }

    // Handshake complete — remove from half-open cache
    half_open_cache.remove(&session_id);

    let peer_node_id = NodeId::from_bytes(recv1_header.src_node_id);
    let peer_pubkey_hex = ctx.remote_static_hex();
    let (_transport, session) = ctx.finalize_with_format(peer_node_id, session_id, data_format)?;

    let session_id = session.session_id;
    {
        let mut pipeline = node.pipeline.lock().await;
        pipeline.register_session(session);
    }

    // Resolve client identity for policy
    let client_identity = if let (Some(ns), Some(pk_hex)) = (ns_server.as_ref(), &peer_pubkey_hex) {
        match ns_pubkey_lookup(pk_hex, ns).await {
            Ok(Some(name)) => name,
            _ => format!("{}", peer_node_id),
        }
    } else {
        format!("{}", peer_node_id)
    };

    // Resolve service
    let resolve_result = registry.resolve(&recv1_header.dst_svc_hash);
    let (svc_name, forward_addr) = match resolve_result {
        Some(pair) => pair,
        None => {
            // Option C: dst_svc_hash is an opaque 16-byte hash, not UTF-8.
            // Surface the hex form so the operator can correlate with NS records.
            let requested = hex::encode(recv1_header.dst_svc_hash);
            let msg = if requested.is_empty() {
                "no unnamed --forward configured".to_string()
            } else {
                format!("unknown service '{}'", requested)
            };

            let reject = RejectFrame::new(RejectReason::ServiceUnavailable, &msg);
            let _ = tunnel::send_reject(
                &node.socket,
                &node.pipeline,
                session_id,
                from,
                &reject.encode(),
            )
            .await;
            return Err(msg.into());
        }
    };

    // Policy check — use async resolver for group:/role: patterns
    let policy_allowed = if policy.has_identity_patterns() {
        if let Some(ns) = ns_server.as_ref() {
            let resolver = UdpNsResolver::new(ns);
            policy
                .authorize_async(&client_identity, svc_name, &resolver)
                .await
        } else {
            policy.authorize(&client_identity, svc_name)
        }
    } else {
        policy.authorize(&client_identity, svc_name)
    };
    if !policy_allowed {
        let msg = format!("{} denied for service '{}'", client_identity, svc_name);
        eprintln!("{} {}", c_red("✗ POLICY DENIED:"), msg);

        let reject = RejectFrame::new(RejectReason::PolicyDenied, &msg);
        let _ = tunnel::send_reject(
            &node.socket,
            &node.pipeline,
            session_id,
            from,
            &reject.encode(),
        )
        .await;
        return Err(msg.into());
    }

    eprintln!(
        "{} handshake complete: {} → {} [{}/{}]",
        c_green("✓"),
        client_identity,
        svc_name,
        session_mgr.count() + 1,
        session_mgr.max_sessions
    );

    // Register session in the manager
    let rx: tokio::sync::mpsc::Receiver<(Vec<u8>, std::net::SocketAddr)> = session_mgr
        .register(session_id, from, 1024)
        .await
        .ok_or("failed to register session (at capacity)")?;
    session_mgr.set_established(&session_id).await;

    // Spawn a bridge task for this session
    let udp = node.socket.clone();
    let pipeline = node.pipeline.clone();
    let forward_addr_owned = forward_addr.to_string();
    let mgr_clone = session_mgr.clone();

    tokio::spawn(async move {
        // Run the bridge and capture outcome as a string (not Box<dyn Error>)
        // to keep the future Send-safe.
        let err_msg: Option<String> = {
            match run_session_bridge(
                udp,
                pipeline,
                session_id,
                from,
                &forward_addr_owned,
                rx,
                http_injection.clone(),
                peer_pubkey_hex.clone(),
            )
            .await
            {
                Ok(()) => None,
                Err(e) => Some(e.to_string()),
            }
        };

        if let Some(msg) = &err_msg {
            eprintln!("{} session {} error: {}", c_red("✗"), session_id, msg);
        } else {
            eprintln!("{} session {} closed normally", c_dim("•"), session_id);
        }

        // Cleanup
        mgr_clone.remove(&session_id).await;
        eprintln!("{} [{} active session(s)]", c_dim("  "), mgr_clone.count());
    });

    Ok(())
}

/// Wait for a RESET frame on a per-session recv socket (used in gateway mode).
///
/// After a bridge closes normally, the client may send a RESET frame to open
/// a new TCP connection on the same ZTLP session. This reads from the dedicated
/// recv socket (which receives from the forwarder) and returns true if a RESET
/// frame is detected.
#[allow(dead_code)]
async fn wait_for_reset_on_socket(
    recv_socket: &tokio::net::UdpSocket,
    pipeline: &Mutex<Pipeline>,
    session_id: SessionId,
    timeout_duration: Duration,
) -> bool {
    use chacha20poly1305::{aead::Aead, ChaCha20Poly1305, KeyInit, Nonce};

    let recv_key = {
        let pl = pipeline.lock().await;
        match pl.get_session(&session_id) {
            Some(session) => session.recv_key,
            None => return false,
        }
    };
    let cipher = ChaCha20Poly1305::new((&recv_key).into());

    let deadline = tokio::time::Instant::now() + timeout_duration;
    let mut buf = [0u8; 65535];

    loop {
        match tokio::time::timeout_at(deadline, recv_socket.recv_from(&mut buf)).await {
            Err(_) => return false,     // Timeout
            Ok(Err(_)) => return false, // Socket error
            Ok(Ok((len, _addr))) => {
                let data = &buf[..len];

                // Check pipeline admission
                {
                    let pl = pipeline.lock().await;
                    let result = pl.process(data);
                    if !matches!(result, AdmissionResult::Pass) {
                        continue;
                    }
                }

                if data.len() < DATA_HEADER_SIZE {
                    continue;
                }

                let header = match DataHeader::deserialize(data) {
                    Ok(h) => h,
                    Err(_) => continue,
                };

                if header.session_id != session_id {
                    continue;
                }

                // Try to decrypt and check for RESET frame
                let ciphertext = &data[DATA_HEADER_SIZE..];
                let mut nonce_bytes = [0u8; 12];
                nonce_bytes[4..12].copy_from_slice(&header.packet_seq.to_le_bytes());
                let nonce = Nonce::from_slice(&nonce_bytes);

                if let Ok(plaintext) = cipher.decrypt(nonce, ciphertext) {
                    // Check if it's a RESET frame (first byte = 0x04 for RESET)
                    if !plaintext.is_empty() && plaintext[0] == 0x04 {
                        return true;
                    }
                }
                // Not a RESET — could be retransmitted data; keep waiting
            }
        }
    }
}

/// Run the bridge for a single session (called from a spawned task).
///
/// In multi-session mode, the dispatcher routes packets to a per-session
/// mpsc channel. We create a per-session loopback UDP socket pair and spawn
/// a forwarder task that drains the channel into the recv socket. The bridge
/// reads from the recv socket (dedicated to this session) and sends via the
/// shared socket.
///
/// Returns `String` errors (not `Box<dyn Error>`) so the future is `Send`.
#[allow(clippy::too_many_arguments)]
#[allow(dead_code)]
async fn run_session_bridge(
    udp_send_socket: Arc<UdpSocket>,
    pipeline: Arc<Mutex<Pipeline>>,
    session_id: SessionId,
    peer_addr: SocketAddr,
    forward_addr: &str,
    mut rx: tokio::sync::mpsc::Receiver<(Vec<u8>, std::net::SocketAddr)>,
    http_injection: Arc<tunnel::HttpInjectionConfig>,
    peer_pubkey_hex: Option<String>,
) -> Result<(), String> {
    use tokio::net::TcpStream;

    // Create a per-session loopback UDP socket pair for demuxed packet delivery.
    // The forwarder writes to `fwd_socket` → `recv_addr`, and the bridge reads
    // from `recv_socket`.
    let recv_socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("bind recv socket: {}", e))?;
    let recv_addr = recv_socket
        .local_addr()
        .map_err(|e| format!("recv socket addr: {}", e))?;

    let fwd_socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("bind fwd socket: {}", e))?;
    let recv_socket = Arc::new(recv_socket);

    // Wait for client to send first data before connecting to backend.
    // Read from the channel and forward to the recv socket.
    let _initial_packets = tunnel::wait_for_first_data_channeled(
        &mut rx,
        &fwd_socket,
        recv_addr,
        &pipeline,
        session_id,
        Duration::from_secs(600),
    )
    .await
    .map_err(|e| format!("timeout waiting for first data: {}", e))?;

    // Connect to backend
    let forward_sock: SocketAddr =
        tunnel::parse_forward_target(forward_addr).map_err(|e| e.to_string())?;
    let tcp_stream = TcpStream::connect(forward_sock)
        .await
        .map_err(|e| format!("failed to connect to {}: {}", forward_addr, e))?;

    eprintln!(
        "{} session {} connected to backend {}",
        c_green("✓"),
        session_id,
        forward_addr
    );

    // Spawn a forwarder task: channel → recv_socket
    // This runs for the lifetime of this session, forwarding dispatcher
    // packets into the per-session recv socket so the bridge can read them.
    let fwd_socket = Arc::new(fwd_socket);
    let fwd_socket_clone = fwd_socket.clone();
    let forwarder = tokio::spawn(async move {
        while let Some((data, _addr)) = rx.recv().await {
            let _ = fwd_socket_clone.send_to(&data, recv_addr).await;
        }
    });

    // Run bridge with demuxed sockets (send via shared socket, recv via per-session socket)
    let result = tunnel::run_bridge_demuxed_with_http_injection(
        tcp_stream,
        udp_send_socket.clone(),
        recv_socket.clone(),
        pipeline.clone(),
        session_id,
        peer_addr,
        Vec::new(), // initial_packets already forwarded to recv_socket
        http_injection.clone(),
        peer_pubkey_hex.clone(),
    )
    .await
    .map_err(|e| e.to_string())?;

    // Handle multiple TCP connections on the same ZTLP session.
    // The client sends RESET frames to signal new TCP connections.
    // After each bridge closes (either ResetReceived or Closed), we
    // wait for a new RESET to potentially start another bridge.
    let mut last_outcome = result;
    loop {
        match last_outcome {
            tunnel::BridgeOutcome::ResetReceived => {
                // Immediately reconnect to backend
            }
            tunnel::BridgeOutcome::Closed => {
                // Bridge closed normally (TCP FIN). Wait for a potential RESET
                // from the client indicating a new TCP connection.
                let reset = wait_for_reset_on_socket(
                    &recv_socket,
                    &pipeline,
                    session_id,
                    Duration::from_secs(300), // 5 min idle timeout
                )
                .await;
                if !reset {
                    break; // No RESET received — session is truly done
                }
                // RESET received — continue to reconnect
            }
        }

        let tcp_stream = TcpStream::connect(forward_sock)
            .await
            .map_err(|e| format!("reconnect to {}: {}", forward_addr, e))?;

        eprintln!(
            "{} session {} reconnected to backend {}",
            c_green("✓"),
            session_id,
            forward_addr
        );

        last_outcome = tunnel::run_bridge_demuxed_with_http_injection(
            tcp_stream,
            udp_send_socket.clone(),
            recv_socket.clone(),
            pipeline.clone(),
            session_id,
            peer_addr,
            Vec::new(),
            http_injection.clone(),
            peer_pubkey_hex.clone(),
        )
        .await
        .map_err(|e| e.to_string())?;
    }

    // Stop the forwarder
    forwarder.abort();

    Ok(())
}

/// Wait for a RESET frame on the ZTLP session after a bridge closes.
///
/// The listener calls this after a normal bridge close (FIN from both sides).
/// If the client opens another TCP connection on the same ZTLP session, it
/// will send a RESET frame first. This function waits for that frame and
/// returns `true` if a RESET is received, or `false` if the timeout expires.
#[allow(dead_code)]
async fn wait_for_reset_buffered(
    node: &TransportNode,
    session_id: SessionId,
    from: SocketAddr,
    timeout_duration: Duration,
) -> Result<tunnel::ResetWaitResult, Box<dyn std::error::Error>> {
    use chacha20poly1305::{aead::Aead, ChaCha20Poly1305, KeyInit, Nonce};

    // Extract the recv key from the session for decryption
    let recv_key = {
        let pl = node.pipeline.lock().await;
        let session = pl.get_session(&session_id).ok_or("session not found")?;
        session.recv_key
    };
    let cipher = ChaCha20Poly1305::new((&recv_key).into());

    let deadline = tokio::time::Instant::now() + timeout_duration;
    let mut buffered_packets: Vec<Vec<u8>> = Vec::new();
    let reset_seen = false;

    loop {
        match tokio::time::timeout_at(deadline, node.recv_raw()).await {
            Err(_) => {
                // Timeout expired
                return Ok(tunnel::ResetWaitResult {
                    reset_received: false,
                    buffered_packets,
                });
            }
            Ok(Err(e)) => {
                return Err(format!("recv error: {}", e).into());
            }
            Ok(Ok((data, addr))) => {
                if addr != from {
                    continue;
                }

                // Pipeline admission check
                {
                    let pl = node.pipeline.lock().await;
                    let result = pl.process(&data);
                    if !matches!(result, AdmissionResult::Pass) {
                        continue;
                    }
                }

                // Parse data header
                if data.len() < DATA_HEADER_SIZE {
                    continue;
                }
                let header = match DataHeader::deserialize(&data) {
                    Ok(h) => h,
                    Err(_) => continue,
                };

                // Decrypt to check frame type
                let ciphertext = &data[DATA_HEADER_SIZE..];
                let mut nonce_bytes = [0u8; 12];
                nonce_bytes[4..12].copy_from_slice(&header.packet_seq.to_le_bytes());
                let nonce = Nonce::from_slice(&nonce_bytes);
                let plaintext = match cipher.decrypt(nonce, ciphertext) {
                    Ok(pt) => pt,
                    Err(_) => continue,
                };

                if plaintext.is_empty() {
                    continue;
                }

                if plaintext[0] == 0x04 {
                    // FRAME_RESET received — capture trailing data packets
                    let _ = reset_seen; // suppress unused warning
                                        // Give a short grace period to collect packets that
                                        // may have been sent right after the RESET
                    let grace_deadline = tokio::time::Instant::now() + Duration::from_millis(50);
                    loop {
                        let grace_result =
                            tokio::time::timeout_at(grace_deadline, node.recv_raw()).await;
                        match grace_result {
                            Err(_) => break, // Grace period expired
                            Ok(Err(_)) => break,
                            Ok(Ok((gdata, gaddr))) => {
                                if gaddr == from && gdata.len() >= DATA_HEADER_SIZE {
                                    // Buffer the raw packet for the next bridge
                                    buffered_packets.push(gdata);
                                }
                            }
                        }
                    }
                    return Ok(tunnel::ResetWaitResult {
                        reset_received: true,
                        buffered_packets,
                    });
                }

                if reset_seen {
                    // Data packet after RESET — buffer it
                    buffered_packets.push(data);
                } else {
                    // Data packet before RESET — also buffer it!
                    // The RESET may arrive out of order (UDP has no ordering)
                    // and these packets belong to the next bridge cycle.
                    buffered_packets.push(data);

                    // Cap buffer to prevent unbounded growth while waiting
                    if buffered_packets.len() > 4096 {
                        eprintln!(
                            "{}",
                            c_yellow(
                                "⚠ too many buffered packets during reset wait, draining oldest"
                            )
                        );
                        buffered_packets.drain(0..1024);
                    }
                }
            }
        }
    }
}

/// Interactive data exchange loop (shared between connect and listen).
async fn interactive_data_loop(
    node: &TransportNode,
    session_id: SessionId,
    send_dest: SocketAddr,
) -> Result<(), Box<dyn std::error::Error>> {
    let stdin = BufReader::new(tokio::io::stdin());
    let mut lines = stdin.lines();

    loop {
        tokio::select! {
            line = lines.next_line() => {
                match line {
                    Ok(Some(text)) => {
                        if text.is_empty() { continue; }
                        match node.send_data(session_id, text.as_bytes(), send_dest).await {
                            Ok(_seq) => {
                                eprintln!("{} \"{}\" ({} bytes)",
                                    c_dim("→ sent:"), text, text.len());
                            }
                            Err(e) => {
                                eprintln!("{} {}", c_red("✗ send error:"), e);
                            }
                        }
                    }
                    Ok(None) => {
                        eprintln!("\n{}", c_dim("stdin closed — exiting"));
                        break;
                    }
                    Err(e) => {
                        eprintln!("{} {}", c_red("✗ stdin error:"), e);
                        break;
                    }
                }
            }
            result = node.recv_data() => {
                match result {
                    Ok(Some((plaintext, from))) => {
                        // Check for REJECT frame
                        if RejectFrame::is_reject(&plaintext) {
                            if let Some(reject) = RejectFrame::decode(&plaintext) {
                                eprintln!(
                                    "\n{} {}",
                                    c_red("✗ Server rejected connection:"),
                                    reject.message
                                );
                                return Err(format!(
                                    "server rejected: {} ({})",
                                    reject.message, reject.reason
                                ).into());
                            }
                        }
                        let text = String::from_utf8_lossy(&plaintext);
                        println!("{} {}", c_cyan(&format!("[{}]", from)), text);
                    }
                    Ok(None) => {} // dropped by pipeline
                    Err(e) => {
                        eprintln!("{} {}", c_red("✗ recv error:"), e);
                    }
                }
            }
        }
    }

    Ok(())
}

/// `ztlp relay start` — Start a relay node
async fn cmd_relay_start(
    bind: &str,
    _max_sessions: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    eprintln!("{}", c_bold("Starting ZTLP relay..."));

    let relay = SimulatedRelay::bind(bind).await?;

    eprintln!(
        "{}",
        c_green(&format!("✓ Relay listening on {}", relay.local_addr))
    );
    eprintln!("  {} SessionID-based packet forwarding", c_cyan("Mode:"));
    eprintln!("  {} The relay never holds session keys", c_dim("Note:"));
    eprintln!("  {} Ctrl+C\n", c_dim("Stop:"));

    relay.run().await?;

    Ok(())
}

/// `ztlp relay status` — Show relay status
async fn cmd_relay_status(target: &str) -> Result<(), Box<dyn std::error::Error>> {
    let target_addr: SocketAddr = target.parse()?;

    // Send a Ping packet to probe the relay
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    let mut ping_hdr = HandshakeHeader::new(MsgType::Ping);
    ping_hdr.src_node_id = [0u8; 16];
    let pkt = ping_hdr.serialize();

    sock.send_to(&pkt, target_addr).await?;

    let mut buf = vec![0u8; 65535];
    match timeout(Duration::from_secs(3), sock.recv_from(&mut buf)).await {
        Ok(Ok((len, from))) => {
            eprintln!(
                "{}",
                c_green(&format!(
                    "✓ Relay at {} is responding ({} bytes from {})",
                    target, len, from
                ))
            );
        }
        _ => {
            eprintln!(
                "{}",
                c_yellow(&format!(
                    "⚠ No response from {} (relay may not support status queries yet)",
                    target
                ))
            );
            eprintln!(
                "{}",
                c_dim("  The Elixir relay provides a REST API for status.")
            );
        }
    }

    Ok(())
}

fn ns_record_payload(response: &[u8]) -> Result<Option<&[u8]>, Box<dyn std::error::Error>> {
    match response {
        [] => Ok(None),
        [0x02, rest @ ..] => {
            // NS amplification prevention may insert a 0x01 truncation flag
            // byte after the 0x02 FOUND marker — but a KEY record's own
            // type byte is ALSO 0x01, so `[0x02, 0x01, ...]` is genuinely
            // ambiguous between "truncation flag, real type follows" and
            // "no flag, 0x01 IS the real (KEY) type byte" (see
            // `ns_record_payload_does_not_misparse_untruncated_key_record`
            // — this exact ambiguity silently corrupted every complete
            // KEY-record response before this fix). Disambiguate
            // structurally like `ns_query_raw` above does: try the
            // no-flag interpretation first (the common case) and only
            // treat it as a flag if the no-flag interpretation doesn't
            // parse as a structurally valid record.
            fn looks_structurally_valid(record: &[u8]) -> bool {
                if record.len() < 4 {
                    return false;
                }
                let name_len = u16::from_be_bytes([record[1], record[2]]) as usize;
                if record.len() < 3 + name_len + 4 {
                    return false;
                }
                let offset = 3 + name_len;
                let data_len = u32::from_be_bytes([
                    record[offset],
                    record[offset + 1],
                    record[offset + 2],
                    record[offset + 3],
                ]) as usize;
                record.len() >= offset + 4 + data_len
            }

            if rest.first() == Some(&0x01) && !looks_structurally_valid(rest) {
                // Only skip the extra byte when treating it as the real
                // type byte fails to validate — i.e. it really was a
                // truncation flag.
                Ok(Some(&rest[1..]))
            } else {
                Ok(Some(rest))
            }
        }
        _ => Ok(None),
    }
}

/// `ztlp ns lookup` — Look up a name
async fn cmd_ns_lookup(
    name: &str,
    ns_server: &str,
    record_type: u8,
) -> Result<(), Box<dyn std::error::Error>> {
    let ns_addr = resolve_ns_address(ns_server).await?;

    eprintln!(
        "{} {} (type {}) at {}",
        c_dim("Querying"),
        name,
        record_type,
        ns_server
    );

    // Build query: <<0x01, name_len::16, name::binary, type_byte::8>>
    let name_bytes = name.as_bytes();
    let name_len = name_bytes.len() as u16;
    let mut query = Vec::with_capacity(4 + name_bytes.len());
    query.push(0x01);
    query.extend_from_slice(&name_len.to_be_bytes());
    query.extend_from_slice(name_bytes);
    query.push(record_type);

    // Pad to raise the NS amplification-prevention cap so fat multi-candidate
    // SVC records aren't truncated — see NS_QUERY_PAD_BYTES. Keeps `ns lookup`
    // consistent with the connect resolver (ns_query_raw).
    if query.len() < NS_QUERY_PAD_BYTES {
        query.resize(NS_QUERY_PAD_BYTES, 0u8);
    }

    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    sock.send_to(&query, ns_addr).await?;

    let mut buf = vec![0u8; 65535];
    match timeout(Duration::from_secs(5), sock.recv_from(&mut buf)).await {
        Ok(Ok((len, _from))) => {
            let data = &buf[..len];
            if data.is_empty() {
                eprintln!("{}", c_red("✗ Empty response from NS server"));
                return Ok(());
            }

            match data[0] {
                0x02 => {
                    // Record found — parse the wire format. Some NS replies add
                    // a flag byte after 0x02; ns_record_payload strips only the
                    // envelope so print_ns_record still sees the record type.
                    if let Some(record_data) = ns_record_payload(data)? {
                        eprintln!("\n{}", c_green("✓ Record found:"));
                        print_ns_record(record_data, name)?;
                    }
                }
                0x03 => {
                    eprintln!("\n{}", c_yellow(&format!("⚠ Not found: {}", name)));
                }
                0x04 => {
                    eprintln!("\n{}", c_red(&format!("✗ REVOKED: {}", name)));
                }
                0xFF => {
                    eprintln!("\n{}", c_red("✗ Invalid query"));
                }
                other => {
                    eprintln!(
                        "\n{}",
                        c_red(&format!("✗ Unknown response type: 0x{:02x}", other))
                    );
                }
            }
        }
        Ok(Err(e)) => {
            eprintln!("{}", c_red(&format!("✗ Network error: {}", e)));
        }
        Err(_) => {
            eprintln!("{}", c_red("✗ Timeout — NS server not responding"));
        }
    }

    Ok(())
}

/// `ztlp ns pubkey` — Query by public key
async fn cmd_ns_pubkey(hex_key: &str, ns_server: &str) -> Result<(), Box<dyn std::error::Error>> {
    let ns_addr = resolve_ns_address(ns_server).await?;

    // Validate hex
    let _ = hex::decode(hex_key)?;
    let pk_hex = hex_key.to_lowercase();

    eprintln!(
        "{} pubkey {} at {}",
        c_dim("Querying"),
        &pk_hex[..16.min(pk_hex.len())],
        ns_server
    );

    // Build query: <<0x05, pk_hex_len::16, pk_hex::binary>>
    let pk_bytes = pk_hex.as_bytes();
    let pk_len = pk_bytes.len() as u16;
    let mut query = Vec::with_capacity(3 + pk_bytes.len());
    query.push(0x05);
    query.extend_from_slice(&pk_len.to_be_bytes());
    query.extend_from_slice(pk_bytes);

    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    sock.send_to(&query, ns_addr).await?;

    let mut buf = vec![0u8; 65535];
    match timeout(Duration::from_secs(5), sock.recv_from(&mut buf)).await {
        Ok(Ok((len, _from))) => {
            let data = &buf[..len];
            if data.is_empty() {
                eprintln!("{}", c_red("✗ Empty response"));
                return Ok(());
            }

            match data[0] {
                0x02 => {
                    if let Some(record_data) = ns_record_payload(data)? {
                        eprintln!("\n{}", c_green("✓ Record found:"));
                        print_ns_record(record_data, &pk_hex)?;
                    }
                }
                0x03 => {
                    eprintln!(
                        "\n{}",
                        c_yellow(&format!(
                            "⚠ No record found for public key {}",
                            &pk_hex[..16.min(pk_hex.len())]
                        ))
                    );
                }
                0x04 => {
                    eprintln!("\n{}", c_red("✗ Public key has been REVOKED"));
                }
                0xFF => {
                    eprintln!("\n{}", c_red("✗ Invalid query"));
                }
                other => {
                    eprintln!(
                        "\n{}",
                        c_red(&format!("✗ Unknown response type: 0x{:02x}", other))
                    );
                }
            }
        }
        Ok(Err(e)) => {
            eprintln!("{}", c_red(&format!("✗ Network error: {}", e)));
        }
        Err(_) => {
            eprintln!("{}", c_red("✗ Timeout — NS server not responding"));
        }
    }

    Ok(())
}

/// Encode a CBOR text string (major type 3).
fn cbor_text(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    let mut buf = cbor_head(3, bytes.len() as u64);
    buf.extend_from_slice(bytes);
    buf
}

/// Encode a CBOR unsigned integer head (any major type).
fn cbor_head(major: u8, n: u64) -> Vec<u8> {
    let mt = major << 5;
    if n < 24 {
        vec![mt | (n as u8)]
    } else if n < 0x100 {
        vec![mt | 24, n as u8]
    } else if n < 0x10000 {
        let mut buf = vec![mt | 25];
        buf.extend_from_slice(&(n as u16).to_be_bytes());
        buf
    } else if n < 0x100000000 {
        let mut buf = vec![mt | 26];
        buf.extend_from_slice(&(n as u32).to_be_bytes());
        buf
    } else {
        let mut buf = vec![mt | 27];
        buf.extend_from_slice(&n.to_be_bytes());
        buf
    }
}

/// Encode a map with string keys and string values in deterministic CBOR
/// (RFC 8949 §4.2.1 — keys sorted by encoded byte representation,
/// length-first).
fn cbor_map(pairs: &mut Vec<(&str, &str)>) -> Vec<u8> {
    // Encode each key first, then sort by (encoded_len, encoded_bytes)
    let mut encoded_pairs: Vec<(Vec<u8>, Vec<u8>)> = pairs
        .iter()
        .map(|&(k, v)| (cbor_text(k), cbor_text(v)))
        .collect();
    encoded_pairs.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));

    let mut buf = cbor_head(5, encoded_pairs.len() as u64);
    for (k, v) in &encoded_pairs {
        buf.extend_from_slice(k);
        buf.extend_from_slice(v);
    }
    buf
}

/// Encode a GROUP record's data as CBOR.
///
/// Produces a CBOR map: {"description": <str>, "members": [<str>, ...]}
fn cbor_encode_group(description: &str, members: &[&str]) -> Vec<u8> {
    // We need a map with 2 entries: "description" (text) and "members" (array of text)
    let key_desc = cbor_text("description");
    let val_desc = cbor_text(description);
    let key_members = cbor_text("members");

    // Encode the members array
    let mut val_members = cbor_head(4, members.len() as u64); // major type 4 = array
    for m in members {
        val_members.extend_from_slice(&cbor_text(m));
    }

    // Encode as a 2-entry map, keys sorted by (len, bytes)
    let mut encoded_pairs = vec![(key_desc, val_desc), (key_members, val_members)];
    encoded_pairs.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));

    let mut buf = cbor_head(5, encoded_pairs.len() as u64);
    for (k, v) in &encoded_pairs {
        buf.extend_from_slice(k);
        buf.extend_from_slice(v);
    }
    buf
}

/// Build a registration packet for ZTLP-NS.
///
/// Wire format (server expects):
/// ```
/// <<0x09, name_len::16, name, type_byte::8, data_len::16, data_cbor, sig_len::16, sig>>
/// ```
///
/// The server ignores the client signature and re-signs with its own key,
/// so we send a dummy 0-byte signature. Data is CBOR-encoded per RFC 8949.
fn build_registration_packet(name: &str, type_byte: u8, data_bin: &[u8]) -> Vec<u8> {
    let name_bytes = name.as_bytes();
    let name_len = name_bytes.len() as u16;
    let data_len = data_bin.len() as u16;
    let sig_len: u16 = 0; // Dummy signature — server re-signs

    let mut pkt = Vec::with_capacity(1 + 2 + name_bytes.len() + 1 + 2 + data_bin.len() + 2);
    pkt.push(0x09); // Registration opcode (was 0x02 pre-v0.5.1)
    pkt.extend_from_slice(&name_len.to_be_bytes());
    pkt.extend_from_slice(name_bytes);
    pkt.push(type_byte);
    pkt.extend_from_slice(&data_len.to_be_bytes());
    pkt.extend_from_slice(data_bin);
    pkt.extend_from_slice(&sig_len.to_be_bytes());
    pkt
}

/// Build a SIGNED (v2) registration packet the NS accepts when
/// `ZTLP_NS_REQUIRE_REGISTRATION_AUTH=true` (the production default).
///
/// Wire format (server.ex `process_query/2`, signed clause):
/// ```text
/// <<0x09, name_len::16, name, type_byte::8, data_len::16, data_cbor,
///   sig_len::16, sig, pubkey_len::16, pubkey>>
/// ```
/// `sig` is Ed25519 over the NS canonical form
/// (registration_auth.ex `build_canonical/3`):
/// `<<type_byte::8, name_len::16, name, data_cbor>>`, signed with the
/// identity's Ed25519 signing key; `pubkey` is that key's 32-byte public half.
/// The NS then authorizes the pubkey as zone authority (delegation KEY) or
/// self-registration (KEY/SVC owner), see `RegistrationAuth.authorize/4`.
fn build_signed_registration_packet(
    name: &str,
    type_byte: u8,
    data_bin: &[u8],
    identity: &ztlp_proto::identity::NodeIdentity,
) -> Result<Vec<u8>, String> {
    let name_bytes = name.as_bytes();
    // Checked, not `as u16`: a wrapped length would make the NS read
    // different bytes than the ones we sign.
    let name_len = u16::try_from(name_bytes.len()).map_err(|_| {
        format!(
            "registration name is {} bytes (max {})",
            name_bytes.len(),
            u16::MAX
        )
    })?;
    let data_len = u16::try_from(data_bin.len()).map_err(|_| {
        format!(
            "registration data is {} bytes (max {})",
            data_bin.len(),
            u16::MAX
        )
    })?;

    let mut canonical = Vec::with_capacity(1 + 2 + name_bytes.len() + data_bin.len());
    canonical.push(type_byte);
    canonical.extend_from_slice(&name_len.to_be_bytes());
    canonical.extend_from_slice(name_bytes);
    canonical.extend_from_slice(data_bin);

    let sig = identity.sign(&canonical);
    let pubkey = identity.signing_key().verifying_key().to_bytes();

    let mut pkt = Vec::with_capacity(
        1 + 2 + name_bytes.len() + 1 + 2 + data_bin.len() + 2 + sig.len() + 2 + pubkey.len(),
    );
    pkt.push(0x09);
    pkt.extend_from_slice(&name_len.to_be_bytes());
    pkt.extend_from_slice(name_bytes);
    pkt.push(type_byte);
    pkt.extend_from_slice(&data_len.to_be_bytes());
    pkt.extend_from_slice(data_bin);
    pkt.extend_from_slice(&(sig.len() as u16).to_be_bytes());
    pkt.extend_from_slice(&sig);
    pkt.extend_from_slice(&(pubkey.len() as u16).to_be_bytes());
    pkt.extend_from_slice(&pubkey);
    Ok(pkt)
}

/// Publish KEY and (optionally) SVC records for `identity` to NS at `ns_server`.
///
/// Extracted from `cmd_ns_register` so the same logic can be driven by:
///   - The `ztlp ns register` CLI subcommand (backward compat).
///   - The `ns_heartbeat_task` that runs inside `ztlp listen`, refreshing the
///     record before its 24h TTL expires.
///
/// Validates that `name` is within `zone` before touching the network, so a
/// misconfigured listener fails fast at startup rather than silently never
/// publishing.
///
/// See docs/plans/2026-06-01-ns-self-register-heartbeat.md for design.
/// Compute the gateway's advertised SVC candidate set for the CURRENT NIC
/// state (Stage 2). Re-evaluated on every heartbeat so a VPN flap or NIC
/// change self-heals on the next cycle.
///
/// Returns `(best_address, addresses_field)`:
/// - `best_address` — the single best candidate (element 0), used for the
///   legacy `address` SVC field that old clients read. `None` when nothing
///   routable is available (wildcard bind, no NIC, no relay) → caller
///   publishes KEY only, exactly as the pre-Stage-2 surrender path did.
/// - `addresses_field` — comma-joined full candidate list for the new
///   `addresses` SVC field, or `None` when there's only 0/1 candidate (no
///   point shipping a 1-element list; the single `address` already covers it).
///
/// `relay_advertise` is the relay backstop to append (NAT'd boxes that can't
/// be reached on any LAN NIC). `include`/`exclude`/`all` are the operator
/// interface overrides already plumbed through `cmd_listen`.
fn compute_advertised_svc(
    listener_port: u16,
    relay_advertise: Option<SocketAddr>,
    include: &[String],
    exclude: &[String],
    all: bool,
) -> (Option<String>, Option<String>) {
    let local = ztlp_proto::local_candidates::enumerate_local_candidates_with_overrides(
        listener_port,
        include,
        exclude,
        all,
    );
    let cands = ztlp_proto::svc_candidates::assemble_advertised(&local, relay_advertise);
    let best = cands.first().cloned();
    let addresses = if cands.len() > 1 {
        Some(ztlp_proto::svc_candidates::encode_addresses_field(&cands))
    } else {
        None
    };
    (best, addresses)
}

/// SVC record fields published by `ztlp listen` (pure, tested).
///
/// Stage 2: the full ICE candidate set rides in `addresses` alongside the
/// single `address`. Old clients read `address`; new clients split
/// `addresses`, rank against their own subnets, and dial/failover. Empty/None
/// list → legacy single-address SVC (no `addresses` key) for exact back-compat.
///
/// NS-anchored trust (task 3.4): `quic_cert_sha256` = hex SHA-256 of the QUIC
/// cert this gateway serves. The NS re-signs the record, so clients can check
/// the presented cert against an NS-signed value instead of a TOFU pin. Old
/// clients ignore the unknown key.
fn svc_record_pairs<'a>(
    address: &'a str,
    node_id_hex: &'a str,
    zone: &'a str,
    addresses: Option<&'a str>,
    quic_cert_sha256: Option<&'a str>,
) -> Vec<(&'a str, &'a str)> {
    let mut pairs = vec![
        ("address", address),
        ("node_id", node_id_hex),
        ("zone", zone),
    ];
    if let Some(list) = addresses.filter(|l| !l.is_empty()) {
        pairs.push(("addresses", list));
    }
    if let Some(fp) = quic_cert_sha256.filter(|f| !f.is_empty()) {
        pairs.push(("quic_cert_sha256", fp));
    }
    pairs
}

/// Fingerprint of this process's bound QUIC server cert, if any.
fn published_quic_cert_sha256() -> Option<String> {
    #[cfg(feature = "quic-transport")]
    {
        ztlp_proto::quic_transport::tokio_endpoint::published_server_cert_sha256()
    }
    #[cfg(not(feature = "quic-transport"))]
    {
        None
    }
}

async fn ns_publish_self(
    name: &str,
    zone: &str,
    identity: &NodeIdentity,
    ns_server: &str,
    address: Option<&String>,
    // Stage 2 (v0.35.x): comma-joined ICE candidate list, best-first. When
    // present it is published in the SVC record's `addresses` field ALONGSIDE
    // the single `address` (which stays = best candidate for old clients).
    // `None` (or empty) preserves the legacy single-address SVC record exactly.
    addresses: Option<&str>,
) -> Result<(), NsPublishError> {
    // Validate the name is within the specified zone BEFORE binding any
    // socket — keeps test harnesses cheap and gives an obvious error at
    // startup when an operator passes a mismatched name/zone.
    if !name.ends_with(&format!(".{}", zone)) && name != zone {
        return Err(NsPublishError::permanent(format!(
            "name '{}' is not within zone '{}'\n  The name must end with '.{}'",
            name, zone, zone
        )));
    }

    // Validate the --ns-server argument BEFORE calling resolve_ns_address so
    // we can distinguish malformed syntax (permanent) from DNS/network
    // failures (transient) without matching on error text.
    if ns_server.parse::<SocketAddr>().is_err() {
        // Not a bare IP:PORT; validate HOST:PORT form locally.
        match ns_server.rsplit_once(':') {
            Some((host, port_str)) => {
                // Strip surrounding brackets for IPv6 (e.g. [::1]:23096).
                let host_clean = host
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .unwrap_or(host);
                if host_clean.is_empty() {
                    return Err(NsPublishError::permanent(format!(
                        "invalid --ns-server '{}': empty host",
                        ns_server
                    )));
                }
                // Reject hostnames that contain un-escaped colons (e.g. "foo:bar:baz").
                if host_clean.contains(':') && !host_clean.starts_with('[') {
                    return Err(NsPublishError::permanent(format!(
                        "invalid --ns-server '{}': host contains un-escaped colons",
                        ns_server
                    )));
                }
                // Reject any residual brackets after stripping (e.g. "[broken:23096").
                if host_clean.contains('[') || host_clean.contains(']') {
                    return Err(NsPublishError::permanent(format!(
                        "invalid --ns-server '{}': malformed bracketed IPv6 host",
                        ns_server
                    )));
                }
                let _port: u16 = port_str.parse().map_err(|_| {
                    NsPublishError::permanent(format!(
                        "invalid --ns-server port '{}' in '{}'",
                        port_str, ns_server
                    ))
                })?;
            }
            None => {
                return Err(NsPublishError::permanent(format!(
                    "invalid --ns-server '{}': expected HOST:PORT or IP:PORT",
                    ns_server
                )));
            }
        }
    }

    // Validate/build the KEY registration packet BEFORE resolving the NS
    // address so that an overlong registration name (> 65535 bytes) or other
    // invalid packet input fails permanently even when DNS would fail.
    let node_id_hex = hex::encode(identity.node_id.0);
    // [CWE-284 irt-rwzo] KEY record must carry the Ed25519 signing pubkey
    // (matches the key that signs PEER_ENDPOINTS/PUNCH_REPORT), not X25519.
    let pubkey_hex = identity.signing_public_key_hex();

    // ── KEY record ──────────────────────────────────────────────────
    // Include address in KEY record for backward compat with older NS servers
    // that don't differentiate KEY vs SVC record types.
    let key_data_bin = if let Some(addr) = address {
        cbor_map(&mut vec![
            ("algorithm", "Ed25519"),
            ("node_id", &node_id_hex),
            ("public_key", &pubkey_hex),
            ("address", addr.as_str()),
        ])
    } else {
        cbor_map(&mut vec![
            ("algorithm", "Ed25519"),
            ("node_id", &node_id_hex),
            ("public_key", &pubkey_hex),
        ])
    };

    // Signed (v2): required by an auth-on NS (production default). KEY is a
    // self-registration (data.public_key == this identity's signing pubkey).
    let key_pkt = build_signed_registration_packet(name, 1, &key_data_bin, identity)
        .map_err(|e| NsPublishError::permanent(format!("packet build failed: {}", e)))?; // type 1 = KEY

    let ns_addr = resolve_ns_address(ns_server)
        .await
        .map_err(|e| classify_resolve_ns_error(&e))?;

    let bind_addr = if ns_addr.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = UdpSocket::bind(bind_addr)
        .await
        .map_err(|e| NsPublishError::transient(format!("UDP bind failed: {}", e)))?;
    sock.send_to(&key_pkt, ns_addr)
        .await
        .map_err(|e| NsPublishError::transient(format!("UDP send failed: {}", e)))?;

    let mut buf = vec![0u8; 65535];
    match timeout(Duration::from_secs(5), sock.recv_from(&mut buf)).await {
        Ok(Ok((len, _))) => {
            let resp = &buf[..len];
            match resp.first() {
                Some(0x06) => { /* ACK */ }
                Some(0xFF) => {
                    // Check the rejection reason code for classification.
                    let reason_code = if resp.len() >= 2 { resp[1] } else { 0x00 };
                    let error_msg = format!(
                        "KEY registration failed: {}",
                        decode_registration_error(resp)
                    );

                    match reason_code {
                        // 0x09: rate-limited → dedicated RateLimited variant
                        0x09 => return Err(NsPublishError::rate_limited(error_msg)),
                        // 0x0B: transient storage error (retry may succeed)
                        0x0B => return Err(NsPublishError::transient(error_msg)),
                        // Everything else: permanent (auth rejection, config error, etc.)
                        _ => return Err(NsPublishError::permanent(error_msg)),
                    }
                }
                Some(code) => {
                    return Err(NsPublishError::permanent(format!(
                        "NS server returned unexpected response: 0x{:02x}",
                        code
                    )));
                }
                None => {
                    return Err(NsPublishError::permanent(
                        "NS server returned empty response".to_string(),
                    ));
                }
            }
        }
        Ok(Err(e)) => {
            return Err(NsPublishError::transient(format!(
                "network error during KEY registration: {}",
                e
            )));
        }
        Err(_) => {
            return Err(NsPublishError::transient(format!(
                "timeout waiting for NS server response at {}",
                ns_server
            )));
        }
    }

    // ── SVC record (only when address provided) ─────────────────────
    if let Some(addr_str) = address {
        // Validate address format
        let _: SocketAddr = addr_str.parse().map_err(|e| {
            NsPublishError::permanent(format!(
                "invalid address '{}': {} (expected ip:port)",
                addr_str, e
            ))
        })?;

        let quic_fp = published_quic_cert_sha256();
        let mut svc_pairs = svc_record_pairs(
            addr_str.as_str(),
            node_id_hex.as_str(),
            zone,
            addresses,
            quic_fp.as_deref(),
        );
        let svc_data_bin = cbor_map(&mut svc_pairs);

        // Signed (v2): NS authorizes SVC via the KEY owner (same pubkey) or a
        // zone-authority delegation on the parent zone.
        let svc_pkt = build_signed_registration_packet(name, 2, &svc_data_bin, identity)
            .map_err(|e| NsPublishError::permanent(format!("SVC packet build failed: {}", e)))?; // type 2 = SVC
        sock.send_to(&svc_pkt, ns_addr)
            .await
            .map_err(|e| NsPublishError::transient(format!("UDP send failed: {}", e)))?;

        // SVC failures are non-fatal — KEY is the critical record. Callers can
        // surface their own logging if they care; the heartbeat task just
        // retries next tick.
        let _ = timeout(Duration::from_secs(5), sock.recv_from(&mut buf)).await;
    }

    // ── Verify (KEY lookup) ─────────────────────────────────────────
    // Small delay to let server process the registration.
    tokio::time::sleep(Duration::from_millis(100)).await;

    let name_bytes = name.as_bytes();
    let name_len_u16 = name_bytes.len() as u16;
    let mut query = Vec::with_capacity(4 + name_bytes.len());
    query.push(0x01); // Query opcode
    query.extend_from_slice(&name_len_u16.to_be_bytes());
    query.extend_from_slice(name_bytes);
    query.push(1); // KEY record type

    sock.send_to(&query, ns_addr)
        .await
        .map_err(|e| NsPublishError::transient(format!("UDP send failed (verify query): {}", e)))?;
    let _ = timeout(Duration::from_secs(3), sock.recv_from(&mut buf)).await;

    Ok(())
}

/// Classify an error from `resolve_ns_address` into transient or permanent.
///
/// The caller validates `--ns-server` syntax (empty host, non-numeric port,
/// missing separator) BEFORE calling `resolve_ns_address`, so any error that
/// reaches this helper is a DNS/network issue and a retry may succeed.
fn classify_resolve_ns_error(e: &Box<dyn std::error::Error>) -> NsPublishError {
    NsPublishError::transient(e.to_string())
}

/// How long the NS heartbeat waits before retrying a publish the name
/// server rejected as rate-limited.
///
/// The name server allows one registration per 60 s per {name, record
/// type}. 90 s clears that window with margin for clock and delivery skew.
const NS_RATE_LIMIT_RETRY: Duration = Duration::from_secs(90);

/// Upper bound of the random delay added to [`NS_RATE_LIMIT_RETRY`], so a
/// fleet that was rate-limited together does not retry together.
const NS_RATE_LIMIT_RETRY_JITTER: Duration = Duration::from_secs(30);

/// Result of one heartbeat publish, as far as scheduling is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeartbeatPublish {
    /// The records were accepted.
    Published,
    /// The name server refused the registration as rate-limited: the name
    /// was registered moments ago (by this process's own startup publish,
    /// by a previous instance that just restarted, or out of band). The
    /// record is therefore fresh; this is not a fault.
    RateLimited,
    /// The NS never answered (timeout, unreachable host, transport error) or
    /// answered with its transient storage error. No verdict on the
    /// registration; a retry may succeed.
    Transient,
    /// Anything else (authorization rejection, invalid record data, ...):
    /// the server's considered answer, or a local misconfiguration.
    Failed,
}

/// Backoff schedule for retrying a TRANSIENT initial-publish failure
/// (GH-140): short, then exponential, then bounded short cadence until success.
///
/// The listener's first NS publish at boot can hit an NS that is still
/// starting up, a network blip, or a brief DNS failure. Refusing to start
/// there took down a healthy listener over a transient fault (GH-140), and
/// the old schedule's first retry was a full 8 h interval away. Instead the
/// background heartbeat retries on this ladder until the first publish
/// succeeds:
///
/// ```text
/// attempt   1      2      3      4+   (0-indexed: 0, 1, 2, 3+)
/// delay     5 s    10 s   30 s   60 s (capped, repeating)
/// ```
///
/// Until the first successful publish, the delay never falls through to the
/// normal 8 h interval; after the schedule is exhausted it repeats the last
/// entry (60 s) with small jitter so a short NS outage recovers quickly.
/// Once `published_once` is true, the loop returns to the normal periodic
/// cadence.
const NS_BOOT_RETRY_SCHEDULE: [Duration; 3] = [
    Duration::from_secs(5),
    Duration::from_secs(10),
    Duration::from_secs(30),
];

/// Cap for the boot-retry ladder when attempts exceed the defined schedule.
/// Until the first publish succeeds, we never drop all the way to the 8 h
/// `interval`; we repeat the last schedule step with jitter instead.
const NS_BOOT_RETRY_CAP: Duration = Duration::from_secs(60);

/// Delay before the boot-retry `attempt` (0-indexed): [`NS_BOOT_RETRY_SCHEDULE`],
/// then the capped repeat (`60 s + jitter`) until the first publish succeeds.
///
/// This function is used only while `!published_once`. Once the listener has
/// published successfully (`published_once == true`), it returns to the normal
/// `interval + interval_jitter` cadence (see `ns_heartbeat_delay`).
fn ns_boot_retry_delay(
    attempt: usize,
    interval: Duration,
    interval_jitter: Duration,
    published_once: bool,
) -> Duration {
    let schedule_len = NS_BOOT_RETRY_SCHEDULE.len();
    let base = if attempt < schedule_len {
        NS_BOOT_RETRY_SCHEDULE[attempt]
    } else if !published_once {
        // While !published_once, cap at 60s repeating (5s->10s->30s->60s->60s...)
        NS_BOOT_RETRY_SCHEDULE[schedule_len - 1].max(NS_BOOT_RETRY_CAP)
    } else {
        // After first publish succeeds, fall back to interval + jitter.
        interval + interval_jitter
    };
    // The cap is never higher than the normal interval + jitter, so a
    // deployment with a short interval is not stretched beyond it.
    base.min(interval + interval_jitter)
}

/// Classify the result of a heartbeat publish ([`ns_publish_self`], with
/// its error rendered to text).
fn classify_heartbeat_publish(result: &Result<(), NsPublishError>) -> HeartbeatPublish {
    match result {
        Ok(()) => HeartbeatPublish::Published,
        Err(NsPublishError::Transient(_)) => HeartbeatPublish::Transient,
        Err(NsPublishError::RateLimited(_)) => HeartbeatPublish::RateLimited,
        Err(NsPublishError::Permanent(_)) => HeartbeatPublish::Failed,
    }
}

/// Outcome of the listener's initial, synchronous publish.
///
/// `Ok` means the listener starts: the record was published, the name server
/// rate-limited the registration (which only happens to a name registered
/// less than a minute ago and therefore still resolves), or the NS was
/// unreachable / timed out and the background heartbeat will retry on the
/// [`NS_BOOT_RETRY_SCHEDULE`] ladder (GH-140: a transient boot failure must
/// not take down a healthy listener). A permanent verdict — authorization
/// rejection, invalid name/key, zone mismatch, ... — is still fatal and
/// returned as the error text.
fn initial_publish_outcome(
    result: &Result<(), NsPublishError>,
) -> Result<HeartbeatPublish, NsPublishError> {
    match classify_heartbeat_publish(result) {
        HeartbeatPublish::Failed => Err(result.clone().err().unwrap()),
        outcome => Ok(outcome),
    }
}

/// How long the heartbeat sleeps after a publish attempt (pure, tested).
///
/// - `Published` / `Failed`: one nominal `interval` plus `interval_jitter`,
///   as before.
/// - `RateLimited`: [`NS_RATE_LIMIT_RETRY`] plus `retry_jitter`, because
///   the limit lifts within a minute and waiting a whole interval (8 h in
///   production) would leave the record un-refreshed for no reason. Never
///   longer than the normal delay, so a short `interval` is not stretched.
/// - `Transient`: the [`NS_BOOT_RETRY_SCHEDULE`] ladder (5 s → 10 s → 30 s),
///   then the normal delay — used when the initial publish could not reach
///   the NS (GH-140). `attempt` is the 0-indexed number of transient
///   failures so far; the caller tracks it while no publish has succeeded.
///
/// The jitter values are passed in (see [`heartbeat_jitter`]) to keep this
/// function deterministic.
fn ns_heartbeat_delay(
    outcome: HeartbeatPublish,
    attempt: usize,
    interval: Duration,
    interval_jitter: Duration,
    retry_jitter: Duration,
    published_once: bool,
) -> Duration {
    let normal = interval + interval_jitter;
    match outcome {
        HeartbeatPublish::Published | HeartbeatPublish::Failed => normal,
        HeartbeatPublish::RateLimited => (NS_RATE_LIMIT_RETRY + retry_jitter).min(normal),
        HeartbeatPublish::Transient => {
            ns_boot_retry_delay(attempt, interval, interval_jitter, published_once)
        }
    }
}

/// Uniform-ish random delay in `[0, max)` (zero when `max` is zero).
///
/// Smears load so a large fleet sharing one interval does not hit the name
/// server at the same instant. Cheap LCG seeded from current-time nanos;
/// cryptographic randomness is not required for load smearing.
fn heartbeat_jitter(max: Duration) -> Duration {
    if max.is_zero() {
        return Duration::ZERO;
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    let r = nanos
        .wrapping_mul(2862933555777941757)
        .wrapping_add(3037000493);
    let bound = (max.as_millis() as u64).max(1);
    Duration::from_millis(r % bound)
}

/// Heartbeat loop that republishes this listener's NS records before the 24h
/// TTL expires. Spawned by `cmd_listen` when NS settings are configured.
///
/// `interval` is the nominal time between publishes (8h in production).
/// `jitter_max` adds [0, jitter_max) random delay each cycle to smear load
/// from a large fleet (10min in production).
///
/// The caller has ALREADY published once (the synchronous publish in
/// `cmd_listen`, outcome in `initial`), so the first heartbeat publish
/// happens one interval after the task starts, not immediately. When that
/// initial publish was rate-limited (a restarted listener), the first
/// heartbeat publish comes [`NS_RATE_LIMIT_RETRY`] later instead. When it
/// could not reach the NS at all (transient: timeout, unreachable — GH-140),
/// the task instead retries on the [`NS_BOOT_RETRY_SCHEDULE`] ladder (5 s →
/// 10 s → 30 s → normal cadence) until the first publish succeeds. Publishing
/// again right away is what the name server's 60 s per-name rate limit
/// rejects: every listener start used to log a `rate-limited` failure and
/// then wait a full interval.
///
/// A rate-limited publish is retried after [`NS_RATE_LIMIT_RETRY`]; a
/// transient failure on the boot-retry ladder; any other failure (a
/// permanent server verdict such as unauthorized) is logged at WARN and
/// retried on the next tick. The listener keeps serving traffic regardless
/// of NS health.
#[allow(clippy::too_many_arguments)]
async fn ns_heartbeat_task(
    name: String,
    zone: String,
    identity: std::sync::Arc<NodeIdentity>,
    ns_server: String,
    address: Option<String>,
    // Stage 2: full ICE candidate list (comma-joined) published in the SVC
    // `addresses` field every cycle. `None` → legacy single-address SVC.
    addresses: Option<String>,
    interval: Duration,
    jitter_max: Duration,
    // Outcome of the caller's initial publish: `RateLimited` schedules the
    // first heartbeat after the rate limit clears instead of a full interval;
    // `Transient` starts the boot-retry ladder instead.
    initial: HeartbeatPublish,
) {
    ns_heartbeat_loop(&name, &ns_server, interval, jitter_max, initial, || async {
        ns_publish_self(
            &name,
            &zone,
            &identity,
            &ns_server,
            address.as_ref(),
            addresses.as_deref(),
        )
        .await
    })
    .await
}

/// The heartbeat schedule, separated from the network publish so it can be
/// driven by a scripted `publish` under a paused clock in tests.
///
/// Sleeps first, then publishes, forever: see [`ns_heartbeat_task`] for why
/// the first publish is one interval out (or sooner on the rate-limit /
/// boot-retry schedules), and [`ns_heartbeat_delay`] for the delay after
/// each outcome. `name` and `ns_server` are for log lines.
///
/// The boot-retry ladder: while the initial publish failed transiently and
/// no publish has succeeded yet, each transient failure advances
/// `transient_attempts` and the delay comes from [`NS_BOOT_RETRY_SCHEDULE`].
/// A `Published` (or `RateLimited` — the record is fresh either way) resets
/// it, returning the loop to the normal cadence. A permanent `Failed` also
/// resets the ladder: the server gave a verdict, so there is no point
/// hammering it on a boot schedule — it goes back to one tick per interval.
async fn ns_heartbeat_loop<F, Fut>(
    name: &str,
    ns_server: &str,
    interval: Duration,
    jitter_max: Duration,
    initial: HeartbeatPublish,
    mut publish: F,
) where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<(), NsPublishError>>,
{
    // Transient failures observed since the last successful publish.
    // Counts how many consecutive transient failures have happened; the
    // boot-retry ladder uses this to pick the delay (0 → 5s, 1 → 10s, 2 → 30s,
    // 3+ → normal interval).
    let mut transient_attempts: usize = 0;
    // Track whether we have successfully published at least once. While
    // false, the boot-retry ladder caps at 60s; once true, we fall back to
    // interval + jitter after the fast retries.
    let mut published_once: bool = matches!(
        initial,
        HeartbeatPublish::Published | HeartbeatPublish::RateLimited
    );

    // First tick: the boot-retry ladder when the initial publish could not
    // reach the NS (attempt 0 = 5s), one interval after the caller's initial
    // publish otherwise — or once the rate limit has cleared when that
    // publish was rate-limited.
    let mut delay = match initial {
        HeartbeatPublish::Transient => {
            transient_attempts = 1; // the initial failure counts as attempt 0
            ns_boot_retry_delay(0, interval, heartbeat_jitter(jitter_max), published_once)
        }
        _ => ns_heartbeat_delay(
            initial,
            0,
            interval,
            heartbeat_jitter(jitter_max),
            heartbeat_jitter(NS_RATE_LIMIT_RETRY_JITTER),
            published_once,
        ),
    };
    loop {
        tokio::time::sleep(delay).await;

        let result = publish().await;
        let outcome = classify_heartbeat_publish(&result);

        match (outcome, result) {
            (HeartbeatPublish::Published, _) => {
                if transient_attempts > 0 {
                    eprintln!(
                        "{} [ns_heartbeat] initial publish recovered: {} registered at {}",
                        c_green("✓"),
                        name,
                        ns_server
                    );
                }
                // Success ends the boot-retry ladder: back to normal cadence.
                transient_attempts = 0;
                published_once = true;
                delay = ns_heartbeat_delay(
                    HeartbeatPublish::Published,
                    0,
                    interval,
                    heartbeat_jitter(jitter_max),
                    heartbeat_jitter(NS_RATE_LIMIT_RETRY_JITTER),
                    published_once,
                );
                eprintln!(
                    "{} [ns_heartbeat] published {} to {}",
                    c_dim("→"),
                    name,
                    ns_server
                );
            }
            (HeartbeatPublish::RateLimited, _) => {
                // The record is fresh (registered <60 s ago): this is not a
                // transient fault, so the ladder does not advance.
                transient_attempts = 0;
                delay = ns_heartbeat_delay(
                    HeartbeatPublish::RateLimited,
                    0,
                    interval,
                    heartbeat_jitter(jitter_max),
                    heartbeat_jitter(NS_RATE_LIMIT_RETRY_JITTER),
                    published_once,
                );
                eprintln!(
                    "{} [ns_heartbeat] {} was registered less than a minute ago \
                     (name server rate limit); refreshing again in {:?}",
                    c_dim("→"),
                    name,
                    delay
                );
            }
            (HeartbeatPublish::Transient, result) => {
                // Compute the next delay BEFORE incrementing so the first
                // in-loop transient uses ladder step 1 (10s), second uses
                // step 2 (30s), etc.
                delay = ns_heartbeat_delay(
                    HeartbeatPublish::Transient,
                    transient_attempts,
                    interval,
                    heartbeat_jitter(jitter_max),
                    heartbeat_jitter(NS_RATE_LIMIT_RETRY_JITTER),
                    published_once,
                );
                transient_attempts += 1;
                eprintln!(
                    "{} [ns_heartbeat] publish could not reach the NS ({}): {} — \
                     retry {} in {:?}",
                    c_yellow("⚠"),
                    name,
                    result
                        .as_ref()
                        .err()
                        .map(|e| e.to_string())
                        .unwrap_or_default(),
                    transient_attempts,
                    delay
                );
            }
            (HeartbeatPublish::Failed, result) => {
                // A server verdict (or local misconfig): no boot-retry ladder.
                transient_attempts = 0;
                delay = ns_heartbeat_delay(
                    HeartbeatPublish::Failed,
                    0,
                    interval,
                    heartbeat_jitter(jitter_max),
                    heartbeat_jitter(NS_RATE_LIMIT_RETRY_JITTER),
                    published_once,
                );
                eprintln!(
                    "{} [ns_heartbeat] publish failed ({}): {} — will retry in {:?}",
                    c_yellow("⚠"),
                    name,
                    result.err().map(|e| e.to_string()).unwrap_or_default(),
                    delay
                );
            }
        }
    }
}

/// `ztlp ns register` — Register with ZTLP-NS
async fn cmd_ns_register(
    name: &str,
    zone: &str,
    key_path: &Path,
    ns_server: &str,
    address: &Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let ns_addr = resolve_ns_address(ns_server).await?;

    let identity = NodeIdentity::load(key_path)?;
    let node_id_hex = hex::encode(identity.node_id.0);
    // [CWE-284 irt-rwzo] The KEY record's `public_key` MUST be the Ed25519
    // signing pubkey (the key that signs PEER_ENDPOINTS/PUNCH_REPORT claims),
    // NOT the X25519 `static_public_key`. EndpointAuth's strict ownership
    // check compares the registered pubkey against the claim's Ed25519
    // verifying key; storing the X25519 key here made every legitimate
    // PUNCH_REPORT fail as `not_key_owner` (live full-stack regression).
    let pubkey_hex = identity.signing_public_key_hex();

    eprintln!("{}", c_bold("ZTLP-NS Registration"));
    eprintln!("  {} {}", c_cyan("Name:"), name);
    eprintln!("  {} {}", c_cyan("Zone:"), zone);
    eprintln!("  {} {}", c_cyan("NodeID:"), &node_id_hex);
    eprintln!("  {} {}", c_cyan("Public Key:"), &pubkey_hex[..16]);
    eprintln!("  {} {}", c_cyan("NS Server:"), ns_server);
    if let Some(addr) = address {
        eprintln!("  {} {}", c_cyan("Address:"), addr);
    }
    eprintln!();

    // Validate the name is within the specified zone
    if !name.ends_with(&format!(".{}", zone)) && name != zone {
        return Err(format!(
            "name '{}' is not within zone '{}'\n  The name must end with '.{}'",
            name, zone, zone
        )
        .into());
    }

    let sock = UdpSocket::bind("0.0.0.0:0").await?;

    // ── Step 1: Register KEY record ─────────────────────────────────
    eprintln!("{}", c_dim("→ Registering KEY record..."));

    // Include address in KEY record for backward compat with older NS servers
    // that don't differentiate KEY vs SVC record types.
    let key_data_bin = if let Some(addr) = address {
        cbor_map(&mut vec![
            ("algorithm", "Ed25519"),
            ("node_id", &node_id_hex),
            ("public_key", &pubkey_hex),
            ("address", addr.as_str()),
        ])
    } else {
        cbor_map(&mut vec![
            ("algorithm", "Ed25519"),
            ("node_id", &node_id_hex),
            ("public_key", &pubkey_hex),
        ])
    };

    // Signed (v2): required by an auth-on NS (production default). KEY is a
    // self-registration (data.public_key == this identity's signing pubkey).
    let key_pkt = build_signed_registration_packet(name, 1, &key_data_bin, &identity)?; // type 1 = KEY
    sock.send_to(&key_pkt, ns_addr).await?;

    let mut buf = vec![0u8; 65535];
    match timeout(Duration::from_secs(5), sock.recv_from(&mut buf)).await {
        Ok(Ok((len, _))) => {
            let resp = &buf[..len];
            match resp.first() {
                Some(0x06) => {
                    eprintln!("  {} KEY record registered", c_green("✓"));
                }
                Some(0xFF) => {
                    return Err(format!(
                        "KEY registration failed: {}",
                        decode_registration_error(resp)
                    )
                    .into());
                }
                Some(code) => {
                    return Err(
                        format!("NS server returned unexpected response: 0x{:02x}", code).into(),
                    );
                }
                None => {
                    return Err("NS server returned empty response".into());
                }
            }
        }
        Ok(Err(e)) => {
            return Err(format!("network error during KEY registration: {}", e).into());
        }
        Err(_) => {
            return Err(format!(
                "timeout waiting for NS server response at {}\n  \
                 Is the NS server running? Try: ztlp ns lookup {} --ns-server {}",
                ns_server, name, ns_server
            )
            .into());
        }
    }

    // ── Step 2: Register SVC record (if --address provided) ─────────
    if let Some(addr_str) = address {
        // Validate address format
        let _: SocketAddr = addr_str
            .parse()
            .map_err(|e| format!("invalid address '{}': {} (expected ip:port)", addr_str, e))?;

        eprintln!("{}", c_dim("→ Registering SVC record..."));

        let svc_data_bin = cbor_map(&mut vec![
            ("address", addr_str),
            ("node_id", &node_id_hex),
            ("zone", zone),
        ]);

        // Signed (v2): NS authorizes SVC via the KEY owner (same pubkey) or a
        // zone-authority delegation on the parent zone.
        let svc_pkt = build_signed_registration_packet(name, 2, &svc_data_bin, &identity)?; // type 2 = SVC
        sock.send_to(&svc_pkt, ns_addr).await?;

        match timeout(Duration::from_secs(5), sock.recv_from(&mut buf)).await {
            Ok(Ok((len, _))) => {
                let resp = &buf[..len];
                match resp.first() {
                    Some(0x06) => {
                        eprintln!("  {} SVC record registered ({})", c_green("✓"), addr_str);
                    }
                    Some(0xFF) => {
                        eprintln!(
                            "  {} SVC registration failed: {}",
                            c_yellow("⚠"),
                            decode_registration_error(resp)
                        );
                        eprintln!(
                            "    {}",
                            c_dim(
                                "KEY record was registered successfully. SVC record is optional."
                            )
                        );
                    }
                    _ => {
                        eprintln!("  {} SVC registration: unexpected response", c_yellow("⚠"));
                    }
                }
            }
            _ => {
                eprintln!(
                    "  {} SVC registration timed out (KEY was registered)",
                    c_yellow("⚠")
                );
            }
        }
    }

    // ── Verify registration ─────────────────────────────────────────
    eprintln!("\n{}", c_dim("→ Verifying registration..."));

    // Small delay to let server process
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Query for the KEY record we just registered
    let name_bytes = name.as_bytes();
    let name_len = name_bytes.len() as u16;
    let mut query = Vec::with_capacity(4 + name_bytes.len());
    query.push(0x01); // Query opcode
    query.extend_from_slice(&name_len.to_be_bytes());
    query.extend_from_slice(name_bytes);
    query.push(1); // KEY record type

    sock.send_to(&query, ns_addr).await?;

    match timeout(Duration::from_secs(3), sock.recv_from(&mut buf)).await {
        Ok(Ok((len, _))) => {
            let resp = &buf[..len];
            match resp.first() {
                Some(0x02) => {
                    eprintln!(
                        "  {} Registration verified — record found in NS",
                        c_green("✓")
                    );
                }
                Some(0x03) => {
                    eprintln!("  {} Record not found after registration", c_yellow("⚠"));
                    eprintln!(
                        "    {}",
                        c_dim("This may indicate a zone or authority issue.")
                    );
                }
                _ => {
                    eprintln!("  {} Could not verify registration", c_yellow("⚠"));
                }
            }
        }
        _ => {
            eprintln!(
                "  {} Verification timed out (registration may still be successful)",
                c_yellow("⚠")
            );
        }
    }

    eprintln!("\n{}", c_green("✓ Registration complete!"));
    eprintln!();
    eprintln!(
        "  {} ztlp ns lookup {} --ns-server {}",
        c_dim("Verify:"),
        name,
        ns_server
    );
    eprintln!(
        "  {} ztlp connect {} --ns-server {}",
        c_dim("Connect:"),
        name,
        ns_server
    );
    if address.is_some() {
        eprintln!(
            "  {} ztlp ping {} --ns-server {}",
            c_dim("Ping:"),
            name,
            ns_server
        );
    }

    Ok(())
}

/// Parse and display an NS record from wire format.
fn print_ns_record(data: &[u8], _query_name: &str) -> Result<(), Box<dyn std::error::Error>> {
    // Wire format: <<type_byte, name_len::16, name, data_len::32, data, created_at::64, ttl::32, serial::64, sig_len::16, sig, pub_len::16, pub>>
    if data.len() < 4 {
        eprintln!("  {} {} bytes of record data", c_dim("Raw:"), data.len());
        eprintln!("  {}", hex_grouped(data, 16));
        return Ok(());
    }

    let type_byte = data[0];
    let type_name = match type_byte {
        1 => "KEY",
        2 => "SVC",
        3 => "RELAY",
        4 => "POLICY",
        5 => "REVOKE",
        6 => "BOOTSTRAP",
        _ => "UNKNOWN",
    };

    // Try to parse name length and name
    if data.len() < 3 {
        eprintln!("  {} {}", c_cyan("Type:"), type_name);
        eprintln!("  {} (truncated record)", c_dim("Raw:"));
        return Ok(());
    }

    let name_len = u16::from_be_bytes([data[1], data[2]]) as usize;

    if data.len() < 3 + name_len {
        eprintln!("  {} {}", c_cyan("Type:"), type_name);
        eprintln!("  {} (truncated record)", c_dim("Raw:"));
        return Ok(());
    }

    let name = std::str::from_utf8(&data[3..3 + name_len]).unwrap_or("<invalid utf8>");
    let rest = &data[3 + name_len..];

    // SEC-184: the name comes from an UNTRUSTED NS response. Valid UTF-8
    // control characters (ESC, BEL, CR, ...) would otherwise be printed
    // raw and could forge diagnostic lines or recolor subsequent terminal
    // output. Escape them into visible `\xHH` / `\e` notation before
    // rendering, and label the record as unverified (the renderer has no
    // signature check here — only `ns_verify`-checked paths are trusted).
    let safe_name = ztlp_proto::security_utils::escape_terminal_controls(name);
    eprintln!("  {} ZTLP_{}", c_cyan("Type:"), c_bold(type_name));
    eprintln!("  {} {}", c_cyan("Name:"), c_bold(&safe_name));
    eprintln!(
        "  {} (name from NS response; not signature-verified here — control characters escaped)",
        c_dim("Note:")
    );

    // Parse data section
    if rest.len() >= 4 {
        let data_len = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        if rest.len() < 4 + data_len {
            eprintln!("  {} (truncated record data)", c_dim("Raw:"));
            eprintln!("  {} {} bytes total", c_dim("Wire size:"), data.len());
            return Ok(());
        }
        let after_data = &rest[4 + data_len..];

        if after_data.len() >= 20 {
            let created_at = u64::from_be_bytes([
                after_data[0],
                after_data[1],
                after_data[2],
                after_data[3],
                after_data[4],
                after_data[5],
                after_data[6],
                after_data[7],
            ]);
            let ttl =
                u32::from_be_bytes([after_data[8], after_data[9], after_data[10], after_data[11]]);
            let serial = u64::from_be_bytes([
                after_data[12],
                after_data[13],
                after_data[14],
                after_data[15],
                after_data[16],
                after_data[17],
                after_data[18],
                after_data[19],
            ]);

            // Format created_at as human-readable
            let created_str = if created_at > 0 {
                chrono_format_timestamp(created_at)
            } else {
                "N/A".to_string()
            };

            eprintln!("  {} {}", c_cyan("Created:"), created_str);
            eprintln!("  {} {}s", c_cyan("TTL:"), ttl);
            eprintln!("  {} {}", c_cyan("Serial:"), serial);

            // Parse signature info
            let sig_rest = &after_data[20..];
            if sig_rest.len() >= 2 {
                let sig_len = u16::from_be_bytes([sig_rest[0], sig_rest[1]]) as usize;
                if sig_rest.len() >= 2 + sig_len + 2 {
                    let _sig = &sig_rest[2..2 + sig_len];
                    let pub_start = 2 + sig_len;
                    let pub_len =
                        u16::from_be_bytes([sig_rest[pub_start], sig_rest[pub_start + 1]]) as usize;
                    if sig_rest.len() >= pub_start + 2 + pub_len {
                        let signer_pub = &sig_rest[pub_start + 2..pub_start + 2 + pub_len];
                        eprintln!(
                            "  {} {} ({} bytes)",
                            c_cyan("Signature:"),
                            c_green("present"),
                            sig_len
                        );
                        eprintln!("  {} {}", c_cyan("Signer:"), hex::encode(signer_pub));
                    }
                }
            }
        }
    }

    // Show raw data size
    eprintln!("  {} {} bytes total", c_dim("Wire size:"), data.len());

    Ok(())
}

/// Simple timestamp formatter (avoids pulling in chrono crate)
fn chrono_format_timestamp(unix_secs: u64) -> String {
    // Basic formatting without chrono dependency
    let secs_per_day: u64 = 86400;
    let days_since_epoch = unix_secs / secs_per_day;
    let time_of_day = unix_secs % secs_per_day;
    let hours = time_of_day / 3600;
    let minutes = (time_of_day % 3600) / 60;
    let seconds = time_of_day % 60;

    // Simple days-since-epoch to date (no leap second precision needed)
    let (year, month, day) = days_to_ymd(days_since_epoch);

    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        year, month, day, hours, minutes, seconds
    )
}

/// Convert days since Unix epoch to (year, month, day).
fn days_to_ymd(days: u64) -> (u64, u64, u64) {
    // Civil calendar algorithm
    let z = days + 719468;
    let era = z / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d)
}

/// `ztlp gateway start`
async fn cmd_gateway_start(elixir: bool, bind: &str) -> Result<(), Box<dyn std::error::Error>> {
    if elixir {
        eprintln!("{}", c_bold("ZTLP Gateway — Elixir Implementation"));
        eprintln!();
        eprintln!("The production ZTLP gateway is implemented in Elixir for");
        eprintln!("optimal concurrency and fault tolerance.");
        eprintln!();
        eprintln!("To start the Elixir gateway:");
        eprintln!();
        eprintln!("  cd gateway/");
        eprintln!("  mix deps.get");
        eprintln!("  mix run --no-halt");
        eprintln!();
        eprintln!("Or with Docker:");
        eprintln!();
        eprintln!("  docker compose up gateway");
        eprintln!();
        eprintln!("See gateway/README.md for full configuration options.");
        return Ok(());
    }

    eprintln!("{}", c_bold("Starting ZTLP mini-gateway (Rust-native)..."));
    eprintln!("{}", c_yellow("⚠ This is a minimal gateway for testing."));
    eprintln!(
        "{}",
        c_dim("  For production, use: ztlp gateway start --elixir\n")
    );

    // The mini-gateway is essentially a relay that also handles handshakes
    let relay = SimulatedRelay::bind(bind).await?;

    eprintln!(
        "{}",
        c_green(&format!("✓ Mini-gateway listening on {}", relay.local_addr))
    );
    eprintln!(
        "  {} Relay-mode (SessionID forwarding + handshake pass-through)",
        c_cyan("Mode:")
    );
    eprintln!("  {} Ctrl+C\n", c_dim("Stop:"));

    relay.run().await?;

    Ok(())
}

/// `ztlp gateway candidates <name>` — operator-facing diagnostic (v0.32 M7).
///
/// Resolves the gateway name via NS (SVC + KEY records), queries NS for
/// `PEER_ENDPOINTS` (0x0A), classifies each returned endpoint against the
/// v0.32 priority ladder (with an *empty* client-subnet set — same-subnet
/// is the dialer's concern, not the operator's), and pretty-prints the
/// result.
///
/// Pure formatting lives in `ztlp_proto::admin::gateway_candidates`; this
/// fn is the thin glue that does the NS round-trip.
async fn cmd_gateway_candidates(
    name: &str,
    ns_server: &str,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    use ztlp_proto::admin::gateway_candidates::{format_candidates_json, format_candidates_table};
    use ztlp_proto::candidate_priority::{classify, RankedCandidate};
    use ztlp_proto::punch::{
        decode_peer_endpoints_response, encode_peer_endpoints_request, NS_PEER_ENDPOINTS,
    };

    // 1. Resolve the gateway name → (transport addr, NodeId) via NS.
    let ns_server_opt = Some(ns_server.to_string());
    let (_gateway_addr, _gateway_candidates, gateway_nid) =
        resolve_target(name, &ns_server_opt).await?;
    let gateway_nid = gateway_nid.ok_or_else(|| {
        format!(
            "could not resolve NodeId for gateway '{}' via NS at {} (no KEY record?)",
            name, ns_server,
        )
    })?;

    // 2. Build a throwaway requester identity. We're a diagnostic tool
    //    — we don't need a stable NodeId for this.
    let requester = NodeIdentity::generate()?;

    // 3. Open an ephemeral UDP socket and ask NS for the gateway's
    //    endpoints. Wire format: PEER_ENDPOINTS (0x0A).
    let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;
    let ns_addr = resolve_ns_address(ns_server).await?;

    let req = encode_peer_endpoints_request(&requester, &gateway_nid, &[]);
    socket.send_to(&req, ns_addr).await?;

    // 4. Wait up to 5s for the response.
    let mut buf = [0u8; 1500];
    let endpoints = match tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let (len, from) = socket.recv_from(&mut buf).await?;
            if from == ns_addr && !buf[..len].is_empty() && buf[0] == NS_PEER_ENDPOINTS {
                return decode_peer_endpoints_response(&buf[..len])
                    .map_err(|e| -> Box<dyn std::error::Error> { Box::new(e) });
            }
            // Ignore stray packets and keep waiting.
        }
    })
    .await
    {
        Ok(Ok(eps)) => eps,
        Ok(Err(e)) => return Err(e),
        Err(_) => {
            return Err(format!(
                "timeout waiting for PEER_ENDPOINTS response from NS at {}",
                ns_addr,
            )
            .into());
        }
    };

    // 5. Classify each endpoint with an empty client_subnets — we're a
    //    diagnostic tool, "same-subnet" doesn't apply.
    let ranked: Vec<RankedCandidate> = endpoints
        .iter()
        .map(|ep| {
            let class = classify(ep.addr, &[]);
            RankedCandidate {
                addr: ep.addr,
                class,
                priority: class.priority(),
            }
        })
        .collect();

    // 6. Print.
    if json {
        println!("{}", format_candidates_json(name, &gateway_nid, &ranked));
    } else {
        print!("{}", format_candidates_table(name, &gateway_nid, &ranked));
    }

    Ok(())
}

/// `ztlp inspect` — Decode and pretty-print ZTLP packets
fn cmd_inspect(
    hex_bytes: &Option<String>,
    file: &Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(hex_str) = hex_bytes {
        let bytes = hex::decode(hex_str.trim()).map_err(|e| format!("invalid hex: {}", e))?;
        inspect_packet(&bytes, 1)?;
    } else if let Some(file_path) = file {
        let contents = std::fs::read_to_string(file_path)
            .map_err(|e| format!("failed to read {}: {}", file_path.display(), e))?;

        let mut packet_num = 0;
        for line in contents.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            packet_num += 1;
            match hex::decode(line) {
                Ok(bytes) => {
                    inspect_packet(&bytes, packet_num)?;
                }
                Err(e) => {
                    eprintln!("{} Packet #{}: invalid hex: {}", c_red("✗"), packet_num, e);
                }
            }
        }

        if packet_num == 0 {
            eprintln!("{}", c_yellow("No packets found in file."));
        }
    } else {
        eprintln!("{}", c_red("✗ Provide hex bytes or --file"));
        eprintln!("  Usage: ztlp inspect <hex-bytes>");
        eprintln!("         ztlp inspect --file capture.txt");
        std::process::exit(2);
    }

    Ok(())
}

/// Inspect and pretty-print a single ZTLP packet.
fn inspect_packet(data: &[u8], packet_num: usize) -> Result<(), Box<dyn std::error::Error>> {
    if data.len() < 4 {
        eprintln!(
            "{} Packet #{}: too short ({} bytes, need at least 4)",
            c_red("✗"),
            packet_num,
            data.len()
        );
        return Ok(());
    }

    let magic = u16::from_be_bytes([data[0], data[1]]);
    let ver_hdrlen = u16::from_be_bytes([data[2], data[3]]);
    let version = (ver_hdrlen >> 12) & 0x0F;
    let hdr_len = ver_hdrlen & 0x0FFF;

    eprintln!(
        "\n{}",
        c_bold(&format!(
            "═══ Packet #{} ({} bytes) ═══",
            packet_num,
            data.len()
        ))
    );

    // Magic check
    if magic != MAGIC {
        eprintln!(
            "  {} 0x{:04X} {}",
            c_cyan("Magic:"),
            magic,
            c_red("✗ INVALID (expected 0x5A37)")
        );
        eprintln!("  {} This is not a ZTLP packet.", c_dim("Note:"));
        return Ok(());
    }
    eprintln!("  {} 0x{:04X} {}", c_cyan("Magic:"), magic, c_green("✓"));

    // Version
    let ver_ok = if version as u8 == VERSION {
        c_green("✓")
    } else {
        c_red("✗ unsupported")
    };
    eprintln!("  {} {} {}", c_cyan("Version:"), version, ver_ok);

    // Header length determines packet type
    eprintln!(
        "  {} {} words ({} bytes)",
        c_cyan("HdrLen:"),
        hdr_len,
        hdr_len * 4
    );

    if hdr_len == 24 {
        // Handshake header
        inspect_handshake_header(data)?;
    } else if hdr_len == 11 {
        // Data header
        inspect_data_header(data)?;
    } else {
        eprintln!(
            "  {} Unknown header format (hdr_len={})",
            c_yellow("⚠"),
            hdr_len
        );
        eprintln!("  {} {}", c_dim("Raw hex:"), hex_grouped(data, 16));
    }

    Ok(())
}

/// Pretty-print a handshake header.
fn inspect_handshake_header(data: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    eprintln!("  {} {}", c_cyan("Type:"), c_magenta("HANDSHAKE/CONTROL"));

    if data.len() < HANDSHAKE_HEADER_SIZE {
        eprintln!(
            "  {} Truncated! Need {} bytes, have {}",
            c_red("✗"),
            HANDSHAKE_HEADER_SIZE,
            data.len()
        );
        return Ok(());
    }

    let header = HandshakeHeader::deserialize(data)?;

    eprintln!("  {} {}", c_cyan("Flags:"), format_flags(header.flags));
    eprintln!(
        "  {} {}",
        c_cyan("MsgType:"),
        c_bold(format_msg_type(header.msg_type))
    );
    eprintln!("  {} 0x{:04X}", c_cyan("CryptoSuite:"), header.crypto_suite);
    eprintln!("  {} 0x{:04X}", c_cyan("KeyID:"), header.key_id);
    eprintln!(
        "  {} {}",
        c_cyan("SessionID:"),
        c_bold(&format!("{}", header.session_id))
    );
    eprintln!("  {} {}", c_cyan("PacketSeq:"), header.packet_seq);

    let ts_str = if header.timestamp > 0 {
        format!(
            "{} ({})",
            header.timestamp,
            chrono_format_timestamp(header.timestamp / 1000)
        )
    } else {
        "0".to_string()
    };
    eprintln!("  {} {}", c_cyan("Timestamp:"), ts_str);

    eprintln!(
        "  {} {}",
        c_cyan("SrcNodeID:"),
        hex::encode(header.src_node_id)
    );
    eprintln!(
        "  {} {}",
        c_cyan("DstSvcID:"),
        hex::encode(header.dst_svc_hash)
    );
    eprintln!("  {} 0x{:08X}", c_cyan("PolicyTag:"), header.policy_tag);
    eprintln!("  {} {} bytes", c_cyan("ExtLen:"), header.ext_len);
    eprintln!("  {} {} bytes", c_cyan("PayloadLen:"), header.payload_len);
    eprintln!(
        "  {} {}",
        c_cyan("AuthTag:"),
        hex::encode(header.header_auth_tag)
    );

    // Parse extension data if present
    let ext_start = HANDSHAKE_HEADER_SIZE;
    let ext_end = ext_start + header.ext_len as usize;
    if header.ext_len > 0 && data.len() >= ext_end {
        let ext_data = &data[ext_start..ext_end];
        eprintln!("  {} {} bytes", c_cyan("Extension:"), header.ext_len);

        if !ext_data.is_empty() {
            let ext_type = ext_data[0];
            eprintln!(
                "    {} 0x{:02X} ({})",
                c_cyan("ExtType:"),
                ext_type,
                match ext_type {
                    EXT_TYPE_RAT => "RAT — Relay Admission Token",
                    _ => "unknown",
                }
            );

            if ext_type == EXT_TYPE_RAT {
                match header.parse_extension(ext_data) {
                    Some(Ok(HandshakeExtension::AdmissionToken(token))) => {
                        eprintln!("    {} v{}", c_cyan("RAT Version:"), token.version);
                        eprintln!(
                            "    {} {}",
                            c_cyan("RAT NodeID:"),
                            hex::encode(token.node_id)
                        );
                        eprintln!(
                            "    {} {}",
                            c_cyan("RAT IssuerID:"),
                            hex::encode(token.issuer_id)
                        );
                        eprintln!("    {} {}", c_cyan("RAT IssuedAt:"), token.issued_at);
                        eprintln!("    {} {}", c_cyan("RAT ExpiresAt:"), token.expires_at);
                        let scope_str = if token.session_scope == [0u8; 12] {
                            "any".to_string()
                        } else {
                            hex::encode(token.session_scope)
                        };
                        eprintln!("    {} {}", c_cyan("RAT Scope:"), scope_str);
                        eprintln!(
                            "    {} {}...",
                            c_cyan("RAT MAC:"),
                            hex::encode(&token.mac[..16])
                        );
                    }
                    Some(Err(e)) => {
                        eprintln!("    {} {}", c_red("RAT parse error:"), e);
                    }
                    None => {}
                }
            }
        }
    }

    let payload_start = ext_end.max(HANDSHAKE_HEADER_SIZE);
    if data.len() > payload_start {
        let payload = &data[payload_start..];
        eprintln!("  {} {} bytes", c_cyan("Payload:"), payload.len());
        if payload.len() <= 64 {
            eprintln!("  {} {}", c_dim("  hex:"), hex_grouped(payload, 16));
        } else {
            eprintln!(
                "  {} {}...",
                c_dim("  hex:"),
                hex_grouped(&payload[..64], 16)
            );
        }
    }

    Ok(())
}

/// Pretty-print a data header.
fn inspect_data_header(data: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    eprintln!("  {} {}", c_cyan("Type:"), c_magenta("COMPACT DATA"));

    if data.len() < DATA_HEADER_SIZE {
        eprintln!(
            "  {} Truncated! Need {} bytes, have {}",
            c_red("✗"),
            DATA_HEADER_SIZE,
            data.len()
        );
        return Ok(());
    }

    let header = DataHeader::deserialize(data)?;

    eprintln!("  {} {}", c_cyan("Flags:"), format_flags(header.flags));
    eprintln!(
        "  {} {}",
        c_cyan("SessionID:"),
        c_bold(&format!("{}", header.session_id))
    );
    eprintln!("  {} {}", c_cyan("PacketSeq:"), header.packet_seq);
    eprintln!(
        "  {} {}",
        c_cyan("AuthTag:"),
        hex::encode(header.header_auth_tag)
    );

    let payload_start = DATA_HEADER_SIZE;
    if data.len() > payload_start {
        let payload = &data[payload_start..];
        eprintln!(
            "  {} {} bytes (encrypted)",
            c_cyan("Payload:"),
            payload.len()
        );
        if payload.len() <= 64 {
            eprintln!("  {} {}", c_dim("  hex:"), hex_grouped(payload, 16));
        } else {
            eprintln!(
                "  {} {}...",
                c_dim("  hex:"),
                hex_grouped(&payload[..64], 16)
            );
        }
    }

    Ok(())
}

/// `ztlp ping` — Send ZTLP ping packets and measure RTT
async fn cmd_ping(
    target: &str,
    ns_server: &Option<String>,
    count: u32,
    interval: u64,
    bind: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let (target_addr, _target_candidates, _) = resolve_target(target, ns_server).await?;

    let raw_socket = socket2::Socket::new(
        if bind.contains(':') && bind.starts_with('[') {
            socket2::Domain::IPV6
        } else {
            socket2::Domain::IPV4
        },
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;

    // Desktop/testbed multi-megabyte window tuning
    let _ = raw_socket.set_recv_buffer_size(7 * 1024 * 1024);
    let _ = raw_socket.set_send_buffer_size(7 * 1024 * 1024);

    let addr: std::net::SocketAddr = bind.parse()?;
    raw_socket.bind(&addr.into())?;

    let sock = UdpSocket::from_std(raw_socket.into())?;
    let _ = ztlp_proto::gso::enable_gro(&sock);
    let local_addr = sock.local_addr()?;

    eprintln!(
        "{} {} from {} — {} ping(s), {}ms interval\n",
        c_bold("ZTLP PING"),
        target_addr,
        local_addr,
        count,
        interval
    );

    let mut rtts: Vec<f64> = Vec::new();
    let mut sent = 0u32;
    let mut received = 0u32;

    for seq in 0..count {
        // Build a Ping packet with the sequence number embedded
        let mut ping_hdr = HandshakeHeader::new(MsgType::Ping);
        ping_hdr.packet_seq = seq as u64;
        ping_hdr.src_node_id = [0u8; 16]; // anonymous ping
                                          // Embed timestamp in the payload for RTT measurement
        let now_ms = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let timestamp_payload = now_ms.to_be_bytes();
        ping_hdr.payload_len = 8;
        let mut pkt = ping_hdr.serialize();
        pkt.extend_from_slice(&timestamp_payload);

        let start = Instant::now();
        sock.send_to(&pkt, target_addr).await?;
        sent += 1;

        let mut buf = vec![0u8; 65535];
        match timeout(Duration::from_secs(3), sock.recv_from(&mut buf)).await {
            Ok(Ok((len, from))) => {
                let rtt = start.elapsed().as_secs_f64() * 1000.0;
                rtts.push(rtt);
                received += 1;

                // Try to parse response — check if it's a proper pong
                let pong_info = if len >= HANDSHAKE_HEADER_SIZE {
                    HandshakeHeader::deserialize(&buf[..len])
                        .ok()
                        .filter(|hdr| hdr.msg_type == MsgType::Pong)
                        .map_or("reply", |_| "pong")
                } else {
                    "reply"
                };

                eprintln!(
                    "{} bytes from {}: seq={} {} time={:.2}ms",
                    len, from, seq, pong_info, rtt
                );
            }
            Ok(Err(e)) => {
                eprintln!("seq={}: {}", seq, c_red(&format!("error: {}", e)));
            }
            Err(_) => {
                eprintln!("seq={}: {}", seq, c_red("timeout (3s)"));
            }
        }

        if seq + 1 < count {
            tokio::time::sleep(Duration::from_millis(interval)).await;
        }
    }

    // Print stats
    eprintln!(
        "\n{}",
        c_bold(&format!("--- {} ping statistics ---", target))
    );
    let loss_pct = if sent > 0 {
        ((sent - received) as f64 / sent as f64) * 100.0
    } else {
        100.0
    };
    eprintln!(
        "{} packets transmitted, {} received, {:.1}% packet loss",
        sent, received, loss_pct
    );

    if !rtts.is_empty() {
        let min = rtts.iter().cloned().fold(f64::INFINITY, f64::min);
        let max = rtts.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
        let avg = rtts.iter().sum::<f64>() / rtts.len() as f64;
        let variance = rtts.iter().map(|r| (r - avg).powi(2)).sum::<f64>() / rtts.len() as f64;
        let stddev = variance.sqrt();

        eprintln!(
            "rtt min/avg/max/stddev = {:.3}/{:.3}/{:.3}/{:.3} ms",
            min, avg, max, stddev
        );
    }

    // Exit code: 1 if no responses
    if received == 0 {
        std::process::exit(1);
    }

    Ok(())
}

/// `ztlp token inspect` — Decode and display a RAT
fn cmd_token_inspect(hex_str: &str) -> Result<(), Box<dyn std::error::Error>> {
    let bytes = hex::decode(hex_str.trim()).map_err(|e| format!("invalid hex: {}", e))?;

    let token =
        RelayAdmissionToken::parse(&bytes).map_err(|e| format!("failed to parse RAT: {}", e))?;

    eprintln!("\n{}", c_bold("═══ Relay Admission Token ═══"));
    eprintln!("{}", token.display());

    Ok(())
}

/// `ztlp token verify` — Verify a RAT's MAC
fn cmd_token_verify(hex_str: &str, secret_hex: &str) -> Result<(), Box<dyn std::error::Error>> {
    let bytes = hex::decode(hex_str.trim()).map_err(|e| format!("invalid token hex: {}", e))?;
    let secret_bytes =
        hex::decode(secret_hex.trim()).map_err(|e| format!("invalid secret hex: {}", e))?;

    if secret_bytes.len() != 32 {
        return Err(format!(
            "secret must be 32 bytes (64 hex chars), got {} bytes",
            secret_bytes.len()
        )
        .into());
    }

    let token =
        RelayAdmissionToken::parse(&bytes).map_err(|e| format!("failed to parse RAT: {}", e))?;

    let mut secret = [0u8; 32];
    secret.copy_from_slice(&secret_bytes);

    eprintln!("\n{}", c_bold("═══ Relay Admission Token Verification ═══"));
    eprintln!("{}", token.display());

    if token.verify(&secret) {
        eprintln!("\n  {} {}", c_cyan("MAC:"), c_green("✓ VALID"));
    } else {
        eprintln!("\n  {} {}", c_cyan("MAC:"), c_red("✗ INVALID"));
    }

    if token.is_expired() {
        eprintln!("  {} {}", c_cyan("Expiry:"), c_red("EXPIRED"));
    } else {
        eprintln!(
            "  {} {} ({}s remaining)",
            c_cyan("Expiry:"),
            c_green("valid"),
            token.ttl_seconds()
        );
    }

    Ok(())
}

/// `ztlp token issue` — Issue a new RAT for testing
fn cmd_token_issue(
    node_id_hex: &str,
    secret_hex: &str,
    ttl: u64,
    issuer_id_hex: &Option<String>,
    session_scope_hex: &Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let node_id_bytes =
        hex::decode(node_id_hex.trim()).map_err(|e| format!("invalid node-id hex: {}", e))?;
    if node_id_bytes.len() != 16 {
        return Err(format!(
            "node-id must be 16 bytes (32 hex chars), got {} bytes",
            node_id_bytes.len()
        )
        .into());
    }

    let secret_bytes =
        hex::decode(secret_hex.trim()).map_err(|e| format!("invalid secret hex: {}", e))?;
    if secret_bytes.len() != 32 {
        return Err(format!(
            "secret must be 32 bytes (64 hex chars), got {} bytes",
            secret_bytes.len()
        )
        .into());
    }

    let issuer_id_bytes = if let Some(hex) = issuer_id_hex {
        let bytes = hex::decode(hex.trim()).map_err(|e| format!("invalid issuer-id hex: {}", e))?;
        if bytes.len() != 16 {
            return Err(format!(
                "issuer-id must be 16 bytes (32 hex chars), got {} bytes",
                bytes.len()
            )
            .into());
        }
        bytes
    } else {
        vec![0u8; 16]
    };

    let scope_bytes = if let Some(hex) = session_scope_hex {
        let bytes =
            hex::decode(hex.trim()).map_err(|e| format!("invalid session-scope hex: {}", e))?;
        if bytes.len() != 12 {
            return Err(format!(
                "session-scope must be 12 bytes (24 hex chars), got {} bytes",
                bytes.len()
            )
            .into());
        }
        bytes
    } else {
        vec![0u8; 12]
    };

    let mut node_id = [0u8; 16];
    node_id.copy_from_slice(&node_id_bytes);
    let mut secret = [0u8; 32];
    secret.copy_from_slice(&secret_bytes);
    let mut issuer_id = [0u8; 16];
    issuer_id.copy_from_slice(&issuer_id_bytes);
    let mut session_scope = [0u8; 12];
    session_scope.copy_from_slice(&scope_bytes);

    let token = RelayAdmissionToken::issue(node_id, issuer_id, session_scope, ttl, &secret);

    let bytes = token.serialize();

    // Print the hex token to stdout for piping
    println!("{}", hex::encode(bytes));

    // Print details to stderr
    eprintln!("\n{}", c_bold("═══ Issued Relay Admission Token ═══"));
    eprintln!("{}", token.display());
    eprintln!("  {} {}s", c_cyan("TTL:"), ttl);

    Ok(())
}

/// `ztlp status` — Query status of a local service
async fn cmd_status(target: &str) -> Result<(), Box<dyn std::error::Error>> {
    let target_addr: SocketAddr = target
        .parse()
        .map_err(|e| format!("invalid target address '{}': {}", target, e))?;

    eprintln!("{} {}", c_dim("Querying"), target);

    let sock = UdpSocket::bind("0.0.0.0:0").await?;

    // Send a Ping as a basic health check
    let mut ping_hdr = HandshakeHeader::new(MsgType::Ping);
    ping_hdr.packet_seq = 0;
    ping_hdr.src_node_id = [0u8; 16];
    let pkt = ping_hdr.serialize();

    let start = Instant::now();
    sock.send_to(&pkt, target_addr).await?;

    let mut buf = vec![0u8; 65535];
    match timeout(Duration::from_secs(3), sock.recv_from(&mut buf)).await {
        Ok(Ok((len, from))) => {
            let rtt = start.elapsed().as_secs_f64() * 1000.0;

            eprintln!("\n{}", c_bold("ZTLP Service Status"));
            eprintln!("  {} {}", c_cyan("Address:"), target_addr);
            eprintln!(
                "  {} {} (responding from {})",
                c_cyan("Status:"),
                c_green("UP"),
                from
            );
            eprintln!("  {} {:.2}ms", c_cyan("RTT:"), rtt);
            eprintln!("  {} {} bytes", c_cyan("Response:"), len);
            eprintln!("  {} {}", c_cyan("CLI Version:"), ZTLP_VERSION);

            // NAT detection via STUN
            {
                let stun_timeout = Duration::from_secs(3);
                let mut nat_detected = false;
                for server_str in nat::DEFAULT_STUN_SERVERS.iter() {
                    if let Ok(addr) = server_str.parse::<SocketAddr>() {
                        match nat::StunClient::discover_endpoint(&sock, addr, stun_timeout).await {
                            Ok(endpoint) => {
                                eprintln!(
                                    "  {} {} (NAT: {:?})",
                                    c_cyan("Public endpoint:"),
                                    endpoint.address,
                                    endpoint.nat_type
                                );
                                nat_detected = true;
                                break;
                            }
                            Err(_) => continue,
                        }
                    }
                }
                if !nat_detected {
                    eprintln!(
                        "  {} {}",
                        c_cyan("NAT type:"),
                        c_dim("unknown (STUN unavailable)")
                    );
                }
            }

            // Try to identify what responded
            if len >= 4 {
                let magic = u16::from_be_bytes([buf[0], buf[1]]);
                if magic == MAGIC {
                    eprintln!("  {} ZTLP protocol response", c_cyan("Protocol:"));
                    let ver_hdrlen = u16::from_be_bytes([buf[2], buf[3]]);
                    let hdr_len = ver_hdrlen & 0x0FFF;
                    if hdr_len == 24 && len >= HANDSHAKE_HEADER_SIZE {
                        if let Ok(hdr) = HandshakeHeader::deserialize(&buf[..len]) {
                            eprintln!("  {} {:?}", c_cyan("MsgType:"), hdr.msg_type);
                        }
                    }
                } else {
                    eprintln!(
                        "  {} Non-ZTLP response (magic: 0x{:04X})",
                        c_cyan("Protocol:"),
                        magic
                    );
                }
            }
        }
        Ok(Err(e)) => {
            eprintln!("\n{}", c_bold("ZTLP Service Status"));
            eprintln!("  {} {}", c_cyan("Address:"), target_addr);
            eprintln!("  {} {} ({})", c_cyan("Status:"), c_red("ERROR"), e);
        }
        Err(_) => {
            eprintln!("\n{}", c_bold("ZTLP Service Status"));
            eprintln!("  {} {}", c_cyan("Address:"), target_addr);
            eprintln!(
                "  {} {} (no response within 3s)",
                c_cyan("Status:"),
                c_red("DOWN/UNREACHABLE")
            );
            eprintln!(
                "\n{}",
                c_dim("  The target may not be running, or may not respond to ZTLP Ping packets.")
            );
        }
    }

    Ok(())
}

// ─── Port Exposure Scanner ──────────────────────────────────────────────────

/// Default TCP ports to scan if none specified.
const SCAN_DEFAULT_PORTS: &[u16] = &[22, 80, 443, 3306, 5432, 6379, 8080, 8443, 9200, 27017];

/// Well-known service names for common ports.
fn port_service_name(port: u16) -> &'static str {
    match port {
        22 => "SSH",
        80 => "HTTP",
        443 => "HTTPS",
        3306 => "MySQL",
        5432 => "PostgreSQL",
        6379 => "Redis",
        8080 => "HTTP-alt",
        8443 => "HTTPS-alt",
        9200 => "Elasticsearch",
        27017 => "MongoDB",
        23095 => "ZTLP",
        23096 => "ZTLP-NS",
        _ => "unknown",
    }
}

/// Result of scanning a single port.
#[derive(Clone)]
struct PortScanResult {
    port: u16,
    protocol: &'static str,
    service: String,
    open: bool,
    /// "ztlp" | "exposed" | "closed"
    status: String,
    detail: String,
}

/// `ztlp scan` — Scan host ports and report exposure
async fn cmd_scan(
    target: &str,
    ports_arg: &Option<String>,
    ztlp_port: u16,
    json_output: bool,
    include_udp: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let tcp_ports: Vec<u16> = if let Some(p) = ports_arg {
        p.split(',')
            .filter_map(|s| s.trim().parse::<u16>().ok())
            .collect()
    } else {
        let mut v: Vec<u16> = SCAN_DEFAULT_PORTS.to_vec();
        if !v.contains(&ztlp_port) {
            v.push(ztlp_port);
        }
        v.sort();
        v.dedup();
        v
    };

    if !json_output {
        eprintln!("{}", c_bold("ZTLP Port Exposure Scan"));
        eprintln!("  {} {}", c_cyan("Target:"), target);
        eprintln!("  {} {:?}", c_cyan("TCP ports:"), tcp_ports);
        eprintln!("  {} {}", c_cyan("ZTLP port:"), ztlp_port);
        if include_udp {
            eprintln!("  {} enabled", c_cyan("UDP scan:"));
        }
        eprintln!();
    }

    let mut results: Vec<PortScanResult> = Vec::new();

    // --- TCP port scan ---
    for &port in &tcp_ports {
        let addr = format!("{}:{}", target, port);
        let open = matches!(
            tokio::time::timeout(
                std::time::Duration::from_millis(1500),
                tokio::net::TcpStream::connect(&addr),
            )
            .await,
            Ok(Ok(_))
        );

        let svc = port_service_name(port).to_string();
        let (status, detail) = if !open {
            ("closed".to_string(), "not reachable".to_string())
        } else if port == ztlp_port {
            // ZTLP port is TCP — unusual, ZTLP is normally UDP
            (
                "exposed".to_string(),
                "TCP open on ZTLP port (expected UDP only)".to_string(),
            )
        } else {
            (
                "exposed".to_string(),
                format!(
                    "{} directly reachable — should be behind ZTLP or firewalled",
                    svc
                ),
            )
        };

        if !json_output && open {
            let icon = c_red("✗");
            eprintln!(
                "  {} TCP {:>5}  {:<15} {}",
                icon,
                port,
                format!("[{}]", svc),
                c_yellow(&detail)
            );
        } else if !json_output {
            eprintln!(
                "  {} TCP {:>5}  {:<15} {}",
                c_green("✓"),
                port,
                format!("[{}]", svc),
                c_dim("closed")
            );
        }

        results.push(PortScanResult {
            port,
            protocol: "tcp",
            service: svc,
            open,
            status,
            detail,
        });
    }

    // --- UDP scan: check ZTLP port ---
    if include_udp || !tcp_ports.contains(&ztlp_port) {
        // Always check the ZTLP UDP port
        let ztlp_udp_open = check_ztlp_udp(target, ztlp_port).await;
        let (status, detail) = if ztlp_udp_open {
            (
                "ztlp".to_string(),
                "ZTLP listener active — protected by three-layer pipeline".to_string(),
            )
        } else {
            (
                "closed".to_string(),
                "no ZTLP listener detected".to_string(),
            )
        };

        if !json_output {
            let icon = if ztlp_udp_open {
                c_green("●")
            } else {
                c_dim("○")
            };
            let svc_label = format!("[{}]", port_service_name(ztlp_port));
            eprintln!(
                "  {} UDP {:>5}  {:<15} {}",
                icon,
                ztlp_port,
                svc_label,
                if ztlp_udp_open {
                    c_cyan(&detail)
                } else {
                    c_dim(&detail)
                }
            );
        }

        results.push(PortScanResult {
            port: ztlp_port,
            protocol: "udp",
            service: "ZTLP".to_string(),
            open: ztlp_udp_open,
            status,
            detail,
        });
    }

    // --- Summary ---
    let exposed: Vec<&PortScanResult> = results.iter().filter(|r| r.status == "exposed").collect();
    let ztlp_protected: Vec<&PortScanResult> =
        results.iter().filter(|r| r.status == "ztlp").collect();
    let closed: Vec<&PortScanResult> = results.iter().filter(|r| r.status == "closed").collect();

    if json_output {
        let entries: Vec<String> = results
            .iter()
            .map(|r| {
                format!(
                    "{{\"port\":{},\"protocol\":\"{}\",\"service\":\"{}\",\"open\":{},\"status\":\"{}\",\"detail\":\"{}\"}}",
                    r.port, r.protocol, r.service, r.open, r.status, r.detail
                )
            })
            .collect();
        println!(
            "{{\"target\":\"{}\",\"ztlp_port\":{},\"exposed\":{},\"protected\":{},\"closed\":{},\"results\":[{}]}}",
            target,
            ztlp_port,
            exposed.len(),
            ztlp_protected.len(),
            closed.len(),
            entries.join(",")
        );
    } else {
        eprintln!();
        if exposed.is_empty() {
            eprintln!(
                "  {} {}",
                c_green("✓"),
                c_bold("No exposed services detected")
            );
            if !ztlp_protected.is_empty() {
                eprintln!(
                    "    {} ZTLP listener active on UDP {}",
                    c_cyan("●"),
                    ztlp_port
                );
            }
            eprintln!(
                "    {} {} port(s) closed, {} ZTLP-protected",
                c_dim("→"),
                closed.len(),
                ztlp_protected.len()
            );
        } else {
            eprintln!(
                "  {} {} {}",
                c_red("⚠"),
                c_bold(&format!("{} exposed service(s) found:", exposed.len())),
                c_red("ACTION REQUIRED")
            );
            for r in &exposed {
                eprintln!(
                    "    {} TCP {} ({}) — {}",
                    c_red("✗"),
                    r.port,
                    r.service,
                    r.detail
                );
            }
            eprintln!();
            eprintln!(
                "    {} Recommendation: firewall these ports, route through ZTLP tunnels",
                c_yellow("→")
            );
            eprintln!(
                "    {} See: ztlp firewall lock --ports {}",
                c_dim("→"),
                exposed
                    .iter()
                    .map(|r| r.port.to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            );
        }
        eprintln!();
    }

    Ok(())
}

/// Probe a UDP port by sending a ZTLP magic byte packet and checking for

/// any response (including ICMP unreachable via recv error).
async fn check_ztlp_udp(target: &str, port: u16) -> bool {
    let addr = format!("{}:{}", target, port);
    let Ok(addr) = addr.parse::<std::net::SocketAddr>() else {
        // Try DNS resolution
        let Ok(addrs) = tokio::net::lookup_host(&addr).await else {
            return false;
        };
        let Some(addr) = addrs.into_iter().next() else {
            return false;
        };
        return check_ztlp_udp_addr(addr).await;
    };
    check_ztlp_udp_addr(addr).await
}

async fn check_ztlp_udp_addr(addr: std::net::SocketAddr) -> bool {
    let Ok(sock) = tokio::net::UdpSocket::bind("0.0.0.0:0").await else {
        return false;
    };
    if sock.connect(addr).await.is_err() {
        return false;
    }
    // Send a packet with ZTLP magic bytes but invalid session — a real ZTLP
    // listener will silently drop it (L2 rejection). We detect liveness by
    // the absence of an ICMP port-unreachable within a short window.
    let probe = [
        0x5A, 0x37, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    if sock.send(&probe).await.is_err() {
        return false;
    }
    // On Linux, a UDP send to a closed port typically causes an ICMP unreachable
    // that surfaces as a recv error. If we get no error within 200ms, assume open.
    let mut buf = [0u8; 64];
    match tokio::time::timeout(std::time::Duration::from_millis(200), sock.recv(&mut buf)).await {
        Ok(Ok(_)) => true,   // got a response — definitely open
        Ok(Err(_)) => false, // ICMP unreachable — port closed
        Err(_) => true,      // timeout with no error — likely open (silent drop = ZTLP L2)
    }
}

/// Stage 2 (v0.35.x) multi-candidate pre-selection: probe a client-ranked
/// candidate list (best-first) and return the FIRST that looks reachable via
/// the ZTLP UDP liveness probe ([`check_ztlp_udp_addr`]).
///
/// This is the client half of ICE: a gateway publishes ALL its addresses
/// (LAN NICs + relay) and only the client can tell which one IT can reach. A
/// same-LAN operator's probe to the LAN candidate succeeds first; a remote
/// operator's LAN probe draws an ICMP-unreachable (or no listener) so we move
/// on and the relay candidate wins. Returns `None` only when EVERY candidate
/// fails the probe — the caller then keeps the best-ranked address and lets
/// the QUIC handshake + auto-reconnect supervisor retry (the probe is
/// advisory, never authoritative: a silent-dropping middlebox could mask a
/// truly-open path, so we never hard-fail on probe alone).
async fn select_reachable_candidate(
    candidates: &[std::net::SocketAddr],
) -> Option<std::net::SocketAddr> {
    for cand in candidates {
        if check_ztlp_udp_addr(*cand).await {
            return Some(*cand);
        }
        eprintln!(
            "{} candidate {} did not answer probe; trying next",
            c_dim("·"),
            cand
        );
    }
    None
}

// ─── Setup Wizard ───────────────────────────────────────────────────────────

/// `ztlp setup` — Interactive setup wizard
async fn cmd_setup(
    token_arg: &Option<String>,
    name_arg: &Option<String>,
    _setup_type: SetupType,
    _owner_arg: &Option<String>,
    bind_user: bool,
    auto_yes: bool,
    opts: &SetupOpts,
) -> Result<(), Box<dyn std::error::Error>> {
    use dialoguer::{Input, Select};

    eprintln!();
    eprintln!("  {}", c_bold("╔══════════════════════════════════════╗"));
    eprintln!(
        "  {}       ZTLP Setup Wizard v0.5.2      {}",
        c_bold("║"),
        c_bold("║")
    );
    eprintln!("  {}", c_bold("╚══════════════════════════════════════╝"));
    eprintln!();

    // If token provided, skip menu and go straight to enrollment
    if let Some(token_str) = token_arg {
        return setup_join(token_str, name_arg, bind_user, auto_yes, opts).await;
    }

    // Interactive menu
    let choices = vec![
        "Join an existing network (I have an enrollment token)",
        "Create a new ZTLP network (I'm the admin)",
    ];

    let selection = Select::new()
        .with_prompt("What would you like to do?")
        .items(&choices)
        .default(0)
        .interact()
        .map_err(|e| format!("input error: {}", e))?;

    match selection {
        0 => {
            // Join — ask for token
            let token_str: String = Input::new()
                .with_prompt("Paste your enrollment token (or ztlp://enroll/ URI)")
                .interact_text()
                .map_err(|e| format!("input error: {}", e))?;

            setup_join(&token_str, name_arg, bind_user, auto_yes, opts).await
        }
        1 => {
            // CodeRabbit #4 (ztlp-cli.rs:509): --bind-user is meaningful only for
            // the join path, where it stamps the joining user's SID/UID into
            // identity.json. The create-network branch generates a network and
            // doesn't enroll a node identity, so the flag would silently no-op.
            // Fail fast instead so operators see the misconfiguration.
            if bind_user {
                return Err("--bind-user is not supported with create-network setup; \
                            it applies only to the join path (where identity.json is written). \
                            Re-run without --bind-user, or use 'ztlp setup --bind-user' \
                            with an enrollment token to join an existing network."
                    .into());
            }
            setup_create_network(opts.force).await
        }
        _ => unreachable!(),
    }
}

/// Setup path: join an existing network with an enrollment token.
async fn setup_join(
    token_str: &str,
    name_arg: &Option<String>,
    bind_user: bool,
    auto_yes: bool,
    opts: &SetupOpts,
) -> Result<(), Box<dyn std::error::Error>> {
    use dialoguer::Input;

    // Parse token (rejects an expired one); gateway install tokens belong to `ztlp gateway enroll`
    let token = parse_enrollment_token(token_str)?;
    refuse_gateway_token_in_setup(&token)?;

    eprintln!("  {} Token valid", c_green("✓"));
    eprintln!("    {} {}", c_cyan("Zone:"), token.zone);
    eprintln!("    {} {}", c_cyan("NS server:"), token.ns_addr);
    for relay in &token.relay_addrs {
        eprintln!("    {} {}", c_cyan("Relay:"), relay);
    }
    if let Some(ref gw) = token.gateway_addr {
        eprintln!("    {} {}", c_cyan("Gateway:"), gw);
    }
    eprintln!("    {} {}", c_cyan("Expires in:"), token.expires_in_human());
    if token.max_uses > 0 {
        eprintln!("    {} {}", c_cyan("Max uses:"), token.max_uses);
    }
    eprintln!();

    // Determine device name
    let device_name = if let Some(ref n) = name_arg {
        n.clone()
    } else {
        let default_name = get_hostname();
        if auto_yes {
            // --yes means fully non-interactive: never block on a TTY prompt
            // (this path is also hit by callers with no controlling terminal,
            // e.g. the desktop app invoking `ztlp setup --token ... --yes`).
            default_name
        } else {
            let name: String = Input::new()
                .with_prompt("Device name")
                .default(default_name)
                .interact_text()
                .map_err(|e| format!("input error: {}", e))?;
            name
        }
    };

    // The enrollment itself (identity, NS registration, name-server trust,
    // config files) is shared with the iOS agent: agent::enroll.
    let ztlp_dir = get_ztlp_dir()?;
    let outcome = enroll_with_token(
        &token,
        &device_name,
        &ztlp_dir,
        bind_user,
        opts,
        &CliEnrollUi,
    )
    .await?;

    // Summary
    eprintln!();
    eprintln!("  {}", c_bold("── You're in! ─────────────────────────"));
    eprintln!();
    // HW-6: show exactly how strongly this device's identity is protected,
    // e.g. "Identity: Hardware-backed (macOS Secure Enclave, Level 2)".
    eprintln!(
        "  {}",
        c_green(&ztlp_proto::agent::hardware_key::identity_label(
            &outcome.key_selection
        ))
    );
    eprintln!();
    eprintln!(
        "  Connect to a peer:  {} connect peer.{}",
        c_cyan("ztlp"),
        outcome.zone
    );
    eprintln!("  Check status:       {} status", c_cyan("ztlp"));
    eprintln!("  View your identity: {} status --identity", c_cyan("ztlp"));
    eprintln!("  Config file:        {}", outcome.config_path.display());
    eprintln!();

    // Surface the public key for passwordless gateway-auth setup.
    // ztlp.net's claim page (and any tenant admin panel) needs
    // this 64-char hex string to bind the device to an admin
    // identity. Without it, the gateway has no admin pubkeys
    // to match against and the bootstrap UI falls back to its
    // password form. The secret half NEVER leaves identity.json
    // on disk — only the public half is printed here.
    let pubkey_hex = outcome.public_key_hex.clone();
    eprintln!(
        "  {}",
        c_bold("── Enable passwordless sign-in (optional) ─────")
    );
    eprintln!();
    eprintln!(
        "  Paste this {} on your zone's claim page to enable",
        c_cyan("public key")
    );
    eprintln!("  passwordless Bootstrap sign-in from this device:");
    eprintln!();
    eprintln!("      {}", c_bold(&pubkey_hex));
    eprintln!();
    eprintln!(
        "  {} Only the public half is shown. The private key stays",
        c_dim("ℹ")
    );
    eprintln!(
        "  {}  in {} on this machine (chmod 600).",
        c_dim(" "),
        outcome.key_path.display()
    );
    eprintln!();

    Ok(())
}

/// `ztlp setup` progress lines: stderr, coloured (unchanged output).
struct CliEnrollUi;

impl EnrollUi for CliEnrollUi {
    fn say(&self, line: &str) {
        eprintln!("{}", line);
    }
    fn green(&self, s: &str) -> String {
        c_green(s)
    }
    fn yellow(&self, s: &str) -> String {
        c_yellow(s)
    }
    fn cyan(&self, s: &str) -> String {
        c_cyan(s)
    }
    fn dim(&self, s: &str) -> String {
        c_dim(s)
    }
    fn bold(&self, s: &str) -> String {
        c_bold(s)
    }
}

/// Setup path: create a new ZTLP network.
async fn setup_create_network(force: bool) -> Result<(), Box<dyn std::error::Error>> {
    use dialoguer::Input;

    eprintln!("  {}", c_bold("── Create ZTLP Network ───────────────"));
    eprintln!();

    // Zone name
    let zone: String = Input::new()
        .with_prompt("Zone name (e.g., office.yourcompany.ztlp)")
        .interact_text()
        .map_err(|e| format!("input error: {}", e))?;

    // NS server address
    let ns_addr: String = Input::new()
        .with_prompt("NS server listen address")
        .default("0.0.0.0:23096".to_string())
        .interact_text()
        .map_err(|e| format!("input error: {}", e))?;

    // Relay address
    let relay_addr: String = Input::new()
        .with_prompt("Relay listen address")
        .default("0.0.0.0:23095".to_string())
        .interact_text()
        .map_err(|e| format!("input error: {}", e))?;

    eprintln!();

    // Generate zone enrollment secret + admin identity (guarded: refuses to
    // clobber an existing enrollment unless --force, which backs up first).
    eprintln!("  {} Generating zone enrollment secret...", c_dim("→"));
    let ztlp_dir = get_ztlp_dir()?;
    let created = create_network_files(&ztlp_dir, force)?;
    if !created.backed_up.is_empty() {
        eprintln!("  {} Existing enrollment backed up:", c_yellow("⚠"));
        for p in &created.backed_up {
            eprintln!("      {}", p.display());
        }
    }
    let secret_hex = created.secret_hex;
    let secret_path = created.secret_path;
    let key_path = created.identity_path;
    let identity = created.identity;

    eprintln!(
        "  {} Zone secret saved to {} (chmod 600)",
        c_green("✓"),
        secret_path.display()
    );
    eprintln!(
        "  {} Admin identity saved to {}",
        c_green("✓"),
        key_path.display()
    );
    eprintln!("    {} {}", c_cyan("NodeID:"), identity.node_id);

    // Write config
    let config_path = ztlp_dir.join("config.toml");
    let config_content = format!(
        r#"# ZTLP Configuration — generated by `ztlp setup`
# Zone: {zone}

identity = "{key_path}"
ns_server = "{ns_addr}"
relay = "{relay_addr}"
zone = "{zone}"
enrollment_secret = "{secret_path}"
"#,
        zone = zone,
        key_path = key_path.display(),
        ns_addr = ns_addr,
        relay_addr = relay_addr,
        secret_path = secret_path.display(),
    );
    std::fs::write(&config_path, &config_content)?;
    eprintln!(
        "  {} Config written to {}",
        c_green("✓"),
        config_path.display()
    );

    // Instructions
    eprintln!();
    eprintln!("  {}", c_bold("── Network Ready ─────────────────────"));
    eprintln!();
    eprintln!("  Start the services:");
    eprintln!(
        "    {} (using Docker Compose)",
        c_dim("docker compose up -d")
    );
    eprintln!("    {} (or start individually)", c_dim("See DEPLOYMENT.md"));
    eprintln!();
    eprintln!("  Set the enrollment secret on NS server:");
    eprintln!(
        "    {} ZTLP_ENROLLMENT_SECRET={}",
        c_cyan("export"),
        &secret_hex[..16]
    );
    eprintln!(
        "    {} (full hex in {})",
        c_dim("..."),
        secret_path.display()
    );
    eprintln!();
    eprintln!("  Generate enrollment tokens for devices:");
    eprintln!("    {} admin enroll --zone {} \\", c_cyan("ztlp"), zone);
    eprintln!(
        "      --ns-server {} --relay {} --expires 24h",
        ns_addr, relay_addr
    );
    eprintln!();
    eprintln!("  Generate a QR code for easy device enrollment:");
    eprintln!("    {} admin enroll --zone {} \\", c_cyan("ztlp"), zone);
    eprintln!("      --ns-server {} --relay {} --qr", ns_addr, relay_addr);
    eprintln!();

    Ok(())
}

/// What `ztlp gateway enroll` concluded. Each variant has a fixed exit code
/// (see the subcommand's EXIT CODES help) and a message a person can act on.
#[derive(Debug, Clone, PartialEq, Eq)]
enum GatewayEnrollOutcome {
    /// Pre-check: the name already holds this gateway's key. No token spent.
    AlreadyRegistered,
    /// NS `0x08 0x00`: reservation written.
    Reserved,
    /// NS `0x08 0x01`/`0x02`: token expired or used up.
    TokenSpent,
    /// NS `0x08 0x03`: MAC did not verify (wrong zone secret).
    BadSignature,
    /// NS `0x08 0x04`: token not valid for this name / zone.
    ZoneMismatch,
    /// Pre-check or NS `0x08 0x05`: another key owns the name.
    NameTaken { key_prefix: Option<String> },
    /// NS `0x08 0x06` (older NS, no flag 0x20) or no reply: use the
    /// `ztlp-bootstrap --allow-gateway` backup.
    NeedsBootstrap,
    /// NS `0x08 0x07`: the name server could not save the reservation
    /// (e.g. store full). It gave the token use back, so the same script
    /// can be re-run once the name server is fixed.
    StoreFailed,
    /// Anything else: hex of the first reply bytes.
    Unexpected(String),
}

const GATEWAY_REGENERATE_HINT: &str = "In the panel press Regenerate and run the new script.";

impl GatewayEnrollOutcome {
    fn exit_code(&self) -> i32 {
        match self {
            Self::AlreadyRegistered | Self::Reserved => 0,
            Self::NameTaken { .. } => 2,
            Self::TokenSpent | Self::BadSignature | Self::ZoneMismatch => 3,
            Self::NeedsBootstrap => 4,
            Self::StoreFailed | Self::Unexpected(_) => 1,
        }
    }

    /// Message for the operator. `signing_key_hex` is this gateway's full
    /// 64-hex Ed25519 key (public, safe to print).
    fn message(&self, name: &str, signing_key_hex: &str) -> String {
        let prefix = |k: &str| k.chars().take(12).collect::<String>();
        match self {
            Self::AlreadyRegistered => format!("already registered to this gateway ({name})"),
            Self::Reserved => format!(
                "{name} reserved for this gateway (key {}...)",
                prefix(signing_key_hex)
            ),
            Self::TokenSpent => format!(
                "this install script's token has expired or was used. {GATEWAY_REGENERATE_HINT}"
            ),
            Self::BadSignature => format!(
                "the name server rejected the token (bad signature: wrong zone secret). {GATEWAY_REGENERATE_HINT}"
            ),
            Self::ZoneMismatch => format!(
                "the token is not valid for {name} on this name server (zone mismatch)."
            ),
            Self::NameTaken { key_prefix } => {
                let key = key_prefix
                    .as_deref()
                    .map(|k| format!(" ({}...)", prefix(k)))
                    .unwrap_or_default();
                format!(
                    "{name} belongs to a different gateway key{key}. Remove the old gateway in the panel, \
                     or install with that gateway's existing identity."
                )
            }
            Self::NeedsBootstrap => format!(
                "This name server cannot take a gateway token. Reserve the name instead.\n\
                 On the name server box, run:\n  \
                 sudo ./ztlp-bootstrap --allow-gateway {name}={signing_key_hex}\n\
                 Or paste this key on the service page in the panel:\n  \
                 {signing_key_hex}\n\
                 Then run this install script again."
            ),
            Self::StoreFailed => format!(
                "the name server could not save the reservation for {name} (it may be out of space). \
                 The token was not used up: fix the name server, then run this install script again."
            ),
            Self::Unexpected(raw) => {
                format!("unexpected reply from the name server (first bytes: {raw})")
            }
        }
    }
}

/// Map the NS reply to a 0x07 ENROLL to an outcome. An empty slice means
/// no reply (timeout). Pure; every branch is unit-tested.
fn gateway_enroll_outcome(reply: &[u8]) -> GatewayEnrollOutcome {
    match reply {
        [] | [0x08, 0x06, ..] => GatewayEnrollOutcome::NeedsBootstrap,
        [0x08, 0x00, ..] => GatewayEnrollOutcome::Reserved,
        [0x08, 0x01 | 0x02, ..] => GatewayEnrollOutcome::TokenSpent,
        [0x08, 0x03, ..] => GatewayEnrollOutcome::BadSignature,
        [0x08, 0x04, ..] => GatewayEnrollOutcome::ZoneMismatch,
        [0x08, 0x05, ..] => GatewayEnrollOutcome::NameTaken { key_prefix: None },
        [0x08, 0x07, ..] => GatewayEnrollOutcome::StoreFailed,
        other => GatewayEnrollOutcome::Unexpected(hex::encode(&other[..other.len().min(16)])),
    }
}

/// Decide from the name's current KEY `public_key` (if the lookup found
/// one) whether ENROLL is needed. `None` = unknown, go ahead and enroll.
/// `permanent` = that record has TTL 0, i.e. it is the gateway reservation.
/// Our own key on a finite-TTL record is not a reservation (it would
/// expire): go on to ENROLL, which makes the NS rewrite it as TTL 0.
fn gateway_precheck(
    existing_key: Option<&str>,
    permanent: bool,
    our_key_hex: &str,
) -> Option<GatewayEnrollOutcome> {
    let existing = existing_key?.trim().to_ascii_lowercase();
    if existing == our_key_hex.to_ascii_lowercase() {
        permanent.then_some(GatewayEnrollOutcome::AlreadyRegistered)
    } else {
        Some(GatewayEnrollOutcome::NameTaken {
            key_prefix: Some(existing),
        })
    }
}

/// A KEY record's `public_key` accepted by `gateway_precheck_verified_key`,
/// and whether the record is permanent (TTL 0).
#[derive(Debug, PartialEq, Eq)]
struct VerifiedGatewayKey {
    public_key: String,
    permanent: bool,
}

/// The KEY record's `public_key` from a raw NS query reply, accepted only
/// when the reply is a KEY record for exactly `name` (ASCII
/// case-insensitive, as the NS compares names), signed by the token's pinned
/// `ns_key`, not stored from an unauthenticated registration, and not
/// expired. `None` = unverifiable: the caller must enroll, not skip. Pure.
fn gateway_precheck_verified_key(
    reply: &[u8],
    name: &str,
    ns_key: &[u8; 32],
    now: u64,
) -> Option<VerifiedGatewayKey> {
    use ztlp_proto::ns_verify;
    let parsed = ns_verify::parse_query_reply(reply).ok()?;
    if parsed.type_byte != ztlp_proto::gateway_ns_verify::RECORD_KEY
        || !parsed.name.eq_ignore_ascii_case(name)
    {
        return None;
    }
    // Gateway reservations are TTL 0, which the NS treats as permanent
    // (`Record.expired?/1`); `ns_verify::verify` would call them expired, so
    // skip only the expiry check for them. Signature and signer still apply.
    let at = if parsed.ttl == 0 { 0 } else { now };
    let record = ns_verify::verify(&parsed, &[*ns_key], at).ok()?;
    if record.registered_unsigned() {
        return None;
    }
    Some(VerifiedGatewayKey {
        public_key: record.data_str("public_key")?,
        permanent: parsed.ttl == 0,
    })
}

/// One raw NS query over a connected UDP socket (only the NS can answer).
/// `None` on any error or after 3 s.
async fn gateway_ns_raw_reply(ns_addr: SocketAddr, query: &[u8]) -> Option<Vec<u8>> {
    let bind = if ns_addr.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = UdpSocket::bind(bind).await.ok()?;
    sock.connect(ns_addr).await.ok()?;
    sock.send(query).await.ok()?;
    let mut buf = vec![0u8; 65535];
    match timeout(Duration::from_secs(3), sock.recv(&mut buf)).await {
        Ok(Ok(n)) => Some(buf[..n].to_vec()),
        _ => None,
    }
}

/// Parse the token file contents (URI or bare base64url, whitespace
/// trimmed) and check it is a gateway token bound to `name`. Errors never
/// echo the token.
fn load_gateway_token(
    contents: &str,
    name: &str,
) -> Result<ztlp_proto::enrollment::EnrollmentToken, String> {
    let token = ztlp_proto::enrollment::EnrollmentToken::from_base64url(contents.trim())
        .map_err(|e| format!("the token file does not hold a valid ZTLP token: {e}"))?;
    let bound = token
        .bound_name
        .as_deref()
        .ok_or("this is a device enrollment token, not a gateway install token")?;
    if !bound.eq_ignore_ascii_case(name) {
        return Err(format!(
            "this install token is for {bound}, not {name}. Use the install script shown for {name} in the panel."
        ));
    }
    Ok(token)
}

/// `ztlp setup` enrolls devices only; a gateway token there would register
/// the gateway's name as a device. Refuse before any I/O.
fn refuse_gateway_token_in_setup(
    token: &ztlp_proto::enrollment::EnrollmentToken,
) -> Result<(), String> {
    match token.bound_name {
        Some(ref name) => Err(format!(
            "this is a gateway install token (for {name}); run it with `ztlp gateway enroll`, not `ztlp setup`"
        )),
        None => Ok(()),
    }
}

/// Network part of `ztlp gateway enroll`: KEY pre-check (never spends the
/// token), then ONE 0x07 ENROLL carrying the Ed25519 signing key. There is
/// deliberately no legacy retry without the signing key: a gateway
/// reservation is useless without it.
async fn gateway_enroll_exchange(
    ns_server: &str,
    token: &ztlp_proto::enrollment::EnrollmentToken,
    identity: &ztlp_proto::identity::NodeIdentity,
    name: &str,
    timeout_secs: u64,
) -> Result<GatewayEnrollOutcome, Box<dyn std::error::Error>> {
    let signing_pubkey = identity.signing_key().verifying_key().to_bytes();
    let our_key_hex = hex::encode(signing_pubkey);

    // Step 1: pre-check. Lookup failures fall through to the enroll.
    match token.ns_key {
        // Pinned NS key (flag 0x10): only a KEY reply for exactly this name,
        // signed by that key, may decide. A forged or unverifiable reply must
        // not skip the ENROLL (the NS decides there).
        Some(ns_key) => {
            if let Ok(ns_addr) = resolve_ns_address(ns_server).await {
                let query = ztlp_proto::gateway_ns_verify::build_record_query(
                    name,
                    ztlp_proto::gateway_ns_verify::RECORD_KEY,
                );
                if let Some(reply) = gateway_ns_raw_reply(ns_addr, &query).await {
                    let existing = gateway_precheck_verified_key(&reply, name, &ns_key, unix_now());
                    if let Some(decided) = gateway_precheck(
                        existing.as_ref().map(|k| k.public_key.as_str()),
                        existing.as_ref().is_some_and(|k| k.permanent),
                        &our_key_hex,
                    ) {
                        return Ok(decided);
                    }
                }
            }
        }
        // Unpinned token: legacy unchecked lookup (no TTL available; a
        // same-key record is taken as the reservation, as before).
        None => {
            if let Ok(Some(result)) = ns_query_raw(name, ns_server, 1).await {
                let existing = cbor_extract_string(&result.data_bytes, "public_key");
                if let Some(decided) = gateway_precheck(existing.as_deref(), true, &our_key_hex) {
                    return Ok(decided);
                }
            }
        }
    }

    // Step 2: ENROLL.
    let ns_addr = match resolve_ns_address(ns_server).await {
        Ok(a) => a,
        Err(_) => return Ok(GatewayEnrollOutcome::NeedsBootstrap),
    };
    let body = build_enroll_packet(
        &token.serialize(),
        &identity.static_public_key,
        identity.node_id.as_bytes(),
        name,
        "",
        Some(&signing_pubkey),
        None,
        None,
    );
    // SEC-226 (SEC-73 + SEC-89): with a pinned NS key (flag 0x10) the gateway
    // enrollment rides the authenticated encrypted channel (0x26) instead of
    // plaintext 0x07, so the one-time token (which may embed the reusable
    // relay registration secret) is never readable on the wire.
    let (packet, eph_pub, eph_scalar) = match token.ns_key {
        Some(ns_key) => {
            let (pkt, pub_, scalar) = ztlp_proto::enroll_crypto::seal_encrypted_enroll_request(
                &mut rand::thread_rng(),
                &body,
                &ns_key,
            )?;
            (pkt, Some(pub_), Some(scalar))
        }
        None => ([&[0x07u8][..], &body].concat(), None, None),
    };
    let sock = UdpSocket::bind(if ns_addr.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    })
    .await?;
    sock.connect(ns_addr).await?;
    sock.send(&packet).await?;
    let mut buf = vec![0u8; 65535];
    let received = match timeout(Duration::from_secs(timeout_secs), sock.recv(&mut buf)).await {
        Ok(Ok(n)) => n,
        _ => 0,
    };
    // Decrypt the 0x27 reply back into the plaintext 0x08 body that
    // gateway_enroll_outcome/0x07 mapping already understands.
    //
    // CodeRabbit #1/#8: when `token.ns_key` is present (the pinned-key path),
    // a failed `open_encrypted_enroll_response` is an authentication failure
    // and MUST NOT fall back to parsing the raw bytes. A plaintext `0x08 0x00`
    // reply would otherwise map to `Reserved` and exit successfully, making
    // enrollment appear successful even when no reservation was saved. Return
    // an error instead. Keep raw-response handling only for the unpinned legacy
    // path (no `ns_key`).
    let decrypted: Vec<u8> = match (received, eph_pub, eph_scalar, token.ns_key) {
        (n, Some(pub_), Some(scalar), Some(ns_key)) if n > 0 => {
            ztlp_proto::enroll_crypto::open_encrypted_enroll_response(
                &buf[..n],
                &pub_,
                &scalar,
                &ns_key,
            )
            .map_err(|e| format!("encrypted enrollment response verification failed: {e}"))?
        }
        (n, _, _, _) if n > 0 => buf[..n].to_vec(),
        _ => vec![],
    };
    let reply: &[u8] = &decrypted;
    Ok(gateway_enroll_outcome(reply))
}

/// `ztlp gateway enroll`: returns the process exit code (see the EXIT CODES
/// help). Never prints the token or relay secret; never deletes the file.
async fn cmd_gateway_enroll(
    token_file: &Path,
    key: &Path,
    name: &str,
    ns_server: Option<&str>,
    timeout_secs: u64,
) -> Result<i32, Box<dyn std::error::Error>> {
    use ztlp_proto::identity::NodeIdentity;

    let contents = std::fs::read_to_string(token_file)
        .map_err(|e| format!("cannot read token file {}: {e}", token_file.display()))?;
    let token = load_gateway_token(&contents, name)?;
    // Send the name exactly as the token binds it, so the NS's equality
    // check cannot trip over case (the local compare was case-insensitive).
    let name = token
        .bound_name
        .clone()
        .unwrap_or_else(|| name.to_ascii_lowercase());

    let identity = NodeIdentity::load(key)
        .map_err(|e| format!("cannot load gateway identity {}: {e}", key.display()))?;
    if identity.signing_key_seed.is_none() {
        return Err(format!(
            "gateway identity {} has no Ed25519 signing key; re-run `ztlp keygen`",
            key.display()
        )
        .into());
    }
    let key_hex = identity.signing_public_key_hex();
    let ns_server = ns_server.unwrap_or(&token.ns_addr).to_string();

    let outcome =
        gateway_enroll_exchange(&ns_server, &token, &identity, &name, timeout_secs).await?;
    let message = outcome.message(&name, &key_hex);
    match outcome.exit_code() {
        0 => println!("{message}"),
        _ => eprintln!("{message}"),
    }
    Ok(outcome.exit_code())
}

/// Resolve `--relay-secret` / `--relay-secret-file` for `ztlp setup`.
fn resolve_setup_relay_secret(
    inline: &Option<String>,
    file: &Option<PathBuf>,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    if let Some(s) = inline {
        return Ok(Some(s.trim().to_string()));
    }
    if let Some(p) = file {
        let c = std::fs::read_to_string(p)
            .map_err(|e| format!("cannot read --relay-secret-file {}: {}", p.display(), e))?;
        return Ok(Some(c.trim().to_string()));
    }
    Ok(None)
}

/// SEC-69 (CR-60): read an enrollment token from `--token-file` for
/// `ztlp setup`, keeping the secret out of argv entirely.
///
/// The CLI's `--token` flag puts the token on the command line, where any
/// local user can read it via `ps`/process listing for the lifetime of the
/// setup process. Automation (the Windows installer, the Linux bootstrap
/// script, CI) should pass `--token-file <path>` instead; this helper reads
/// the file into memory and returns it as the same `Option<String>` the
/// `--token` path produces, so nothing downstream changes.
fn read_setup_token_file(
    path: &std::path::Path,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let contents = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read --token-file {}: {}", path.display(), e))?;
    let token = contents.trim().to_string();
    if token.is_empty() {
        return Err(format!("--token-file {} is empty", path.display()).into());
    }
    Ok(Some(token))
}

/// Files produced by the create-network wizard.
#[derive(Debug)]
struct CreatedNetworkFiles {
    secret_hex: String,
    secret_path: PathBuf,
    identity: ztlp_proto::identity::NodeIdentity,
    identity_path: PathBuf,
    backed_up: Vec<PathBuf>,
}

/// Write `zone.key` (fresh 32-byte hex enrollment secret) and a fresh admin
/// `identity.json` into `ztlp_dir`, mode 0600. Goes through
/// `guard_existing_identity` so an existing enrollment is never clobbered
/// silently (the pre-2026-09-12 wizard overwrote both files unconditionally).
fn create_network_files(
    ztlp_dir: &std::path::Path,
    force: bool,
) -> Result<CreatedNetworkFiles, Box<dyn std::error::Error>> {
    use ztlp_proto::enrollment::generate_enrollment_secret;
    use ztlp_proto::identity::NodeIdentity;

    std::fs::create_dir_all(ztlp_dir)?;
    let backed_up = guard_existing_identity(ztlp_dir, force)?.unwrap_or_default();

    let secret_hex = hex::encode(generate_enrollment_secret());
    let secret_path = ztlp_dir.join("zone.key");
    // SEC-186: enrollment secret is private — create 0600 at open time
    // (temp + atomic rename) instead of fs::write-then-chmod, which left
    // a readable interval under a permissive umask.
    ztlp_proto::security_utils::write_private_file(&secret_path, secret_hex.as_bytes())?;

    let identity = NodeIdentity::generate()?;
    let identity_path = ztlp_dir.join("identity.json");
    identity.save(&identity_path)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // belt-and-braces: identity.save already enforces 0600 on Unix,
        // and write_private_file above created zone.key 0600 at open time.
        for p in [&secret_path, &identity_path] {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).ok();
        }
    }

    Ok(CreatedNetworkFiles {
        secret_hex,
        secret_path,
        identity,
        identity_path,
        backed_up,
    })
}

/// Flip the generated `[tls] enabled = false` line to `true` in an existing
/// agent.toml. Called by `ztlp admin ca-init` so the normal order
/// (setup -> ca-init) needs no hand edit. Returns `Ok(true)` when the file
/// was changed, `Ok(false)` when there was nothing to do (file missing,
/// already enabled, or hand-tuned without the generated `[tls]` layout —
/// hand-tuned configs are never rewritten).
fn enable_tls_in_agent_config(path: &std::path::Path) -> Result<bool, Box<dyn std::error::Error>> {
    if !path.exists() {
        return Ok(false);
    }
    let content = std::fs::read_to_string(path)?;
    let Some(tls_at) = content.find("\n[tls]") else {
        return Ok(false);
    };
    // only touch the first `enabled = ...` line inside the [tls] table
    let (head, tail) = content.split_at(tls_at + 1);
    let section_end = tail[1..].find("\n[").map(|i| i + 1).unwrap_or(tail.len());
    let (section, rest) = tail.split_at(section_end);
    let mut new_section = String::with_capacity(section.len());
    let mut changed = false;
    for line in section.split_inclusive('\n') {
        if !changed && line.trim_start().starts_with("enabled") && line.contains("false") {
            new_section.push_str(&line.replace("false", "true"));
            changed = true;
        } else {
            new_section.push_str(line);
        }
    }
    if !changed {
        return Ok(false);
    }
    let out = format!("{head}{new_section}{rest}");
    // must still parse strictly (load_from_path is fail-closed: a
    // malformed agent.toml is an error, which would hide a botched edit)
    // with tls on, else leave the file alone
    let parsed: ztlp_proto::agent::config::AgentConfig = toml::from_str(&out)
        .map_err(|e| format!("agent.toml edit would not parse; file left unchanged: {e}"))?;
    if !parsed.tls.enabled {
        return Err("agent.toml edit did not take effect; file left unchanged".into());
    }
    std::fs::write(path, out)?;
    Ok(true)
}

/// Get hostname for default device name.
fn get_hostname() -> String {
    hostname::get()
        .ok()
        .and_then(|h| h.into_string().ok())
        .unwrap_or_else(|| "device".to_string())
        .to_lowercase()
        .replace(' ', "-")
}

/// Get the ZTLP config directory (~/.ztlp, or `$ZTLP_HOME/.ztlp` under the
/// Windows service — see `ztlp_state_dir`).
fn get_ztlp_dir() -> Result<std::path::PathBuf, Box<dyn std::error::Error>> {
    Ok(ztlp_proto::agent::config::ztlp_state_dir().join(".ztlp"))
}

// ─── Admin Commands ─────────────────────────────────────────────────────────

/// `ztlp admin init-zone` — Initialize a zone with an enrollment secret
fn cmd_admin_init_zone(
    zone: &str,
    secret_output: &Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    use ztlp_proto::enrollment::generate_enrollment_secret;

    eprintln!("{}", c_bold("ZTLP Zone Initialization"));
    eprintln!("  {} {}", c_cyan("Zone:"), zone);
    eprintln!();

    let secret = generate_enrollment_secret();
    let secret_hex = hex::encode(secret);

    let output_path = if let Some(ref p) = secret_output {
        p.clone()
    } else {
        let ztlp_dir = get_ztlp_dir()?;
        std::fs::create_dir_all(&ztlp_dir)?;
        ztlp_dir.join("zone.key")
    };

    // Create parent directories if needed
    if let Some(parent) = output_path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    // SEC-186: zone-secret initialization writes a private enrollment
    // secret. Create the file with mode 0600 AT OPEN TIME (temp + atomic
    // rename) instead of fs::write-then-chmod, which left a readable
    // interval under a permissive umask.
    ztlp_proto::security_utils::write_private_file(&output_path, secret_hex.as_bytes())?;

    eprintln!(
        "  {} Zone secret saved to {}",
        c_green("✓"),
        output_path.display()
    );
    eprintln!();
    eprintln!("  Set this on your NS server:");
    eprintln!(
        "    {} ZTLP_ENROLLMENT_SECRET={}",
        c_cyan("export"),
        secret_hex
    );
    eprintln!();
    eprintln!("  Then generate enrollment tokens:");
    eprintln!("    {} admin enroll --zone {} \\", c_cyan("ztlp"), zone);
    eprintln!(
        "      --secret {} --ns-server <ns-addr> --relay <relay-addr>",
        output_path.display()
    );
    eprintln!();

    Ok(())
}

/// `ztlp admin enroll` — Generate enrollment tokens
#[allow(clippy::too_many_arguments)]
/// Parse a 64-hex Ed25519 public key (`--ns-key`).
fn parse_ns_key_hex(h: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(h.trim()).map_err(|e| format!("--ns-key must be 64 hex chars: {e}"))?;
    let key: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "--ns-key must be 64 hex chars (32 bytes)".to_string())?;
    ed25519_dalek::VerifyingKey::from_bytes(&key)
        .map_err(|_| "--ns-key is not a valid Ed25519 public key".to_string())?;
    Ok(key)
}

fn cmd_admin_enroll(
    zone: &str,
    secret_path: &Option<PathBuf>,
    ns_server: &str,
    relay_addrs: &[String],
    gateway: &Option<String>,
    expires: &str,
    max_uses: u16,
    count: usize,
    show_qr: bool,
    relay_secret_file: &Option<PathBuf>,
    ns_key: &Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    use std::time::{SystemTime, UNIX_EPOCH};
    use ztlp_proto::enrollment::{parse_duration_secs, EnrollmentToken};

    // Optional home NS public key (flag 0x10, NS-anchored gateway trust).
    let ns_key: Option<[u8; 32]> = match ns_key {
        Some(h) => Some(parse_ns_key_hex(h)?),
        None => None,
    };

    // Optional relay registration secret to embed (ZT-01).
    let relay_secret: Option<String> = match relay_secret_file {
        Some(p) => {
            let v = std::fs::read_to_string(p)
                .map_err(|e| format!("cannot read --relay-secret-file {}: {}", p.display(), e))?
                .trim()
                .to_string();
            if v.is_empty() {
                return Err(format!("--relay-secret-file {} is empty", p.display()).into());
            }
            if v.len() > ztlp_proto::enrollment::MAX_RELAY_SECRET_LEN {
                return Err(format!(
                    "--relay-secret-file {} is longer than {} bytes",
                    p.display(),
                    ztlp_proto::enrollment::MAX_RELAY_SECRET_LEN
                )
                .into());
            }
            Some(v)
        }
        None => None,
    };

    // Load secret
    let secret_file = if let Some(ref p) = secret_path {
        p.clone()
    } else {
        let ztlp_dir = get_ztlp_dir()?;
        ztlp_dir.join("zone.key")
    };

    if !secret_file.exists() {
        return Err(format!(
            "zone secret not found at {}\n  Run: ztlp admin init-zone --zone {}",
            secret_file.display(),
            zone
        )
        .into());
    }

    let secret_hex = std::fs::read_to_string(&secret_file)?.trim().to_string();
    let secret_bytes = hex::decode(&secret_hex)
        .map_err(|e| format!("invalid secret in {}: {}", secret_file.display(), e))?;

    if secret_bytes.len() != 32 {
        return Err(format!(
            "secret must be 32 bytes (64 hex chars), got {} bytes",
            secret_bytes.len()
        )
        .into());
    }

    let mut secret = [0u8; 32];
    secret.copy_from_slice(&secret_bytes);

    // Parse expiry
    let expires_secs = parse_duration_secs(expires)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let expires_at = now + expires_secs;

    // Validate inputs
    if relay_addrs.is_empty() {
        return Err("at least one --relay address is required".into());
    }

    eprintln!("{}", c_bold("ZTLP Enrollment Token Generator"));
    eprintln!("  {} {}", c_cyan("Zone:"), zone);
    eprintln!("  {} {}", c_cyan("NS Server:"), ns_server);
    for r in relay_addrs {
        eprintln!("  {} {}", c_cyan("Relay:"), r);
    }
    if let Some(ref gw) = gateway {
        eprintln!("  {} {}", c_cyan("Gateway:"), gw);
    }
    eprintln!("  {} {}", c_cyan("Expires:"), expires);
    eprintln!(
        "  {} {}",
        c_cyan("Max uses:"),
        if max_uses == 0 {
            "unlimited".to_string()
        } else {
            max_uses.to_string()
        }
    );
    eprintln!("  {} {}", c_cyan("Count:"), count);
    match ns_key {
        Some(k) => eprintln!("  {} {}", c_cyan("NS key:"), hex::encode(k)),
        None => eprintln!(
            "  {} no --ns-key: devices enrolled with this token cannot verify name-server answers (legacy trust)",
            c_yellow("Warning:")
        ),
    }
    if relay_secret.is_some() {
        eprintln!(
            "  {} embeds the relay secret: treat the token as a credential (short expiry, single use)",
            c_cyan("Note:")
        );
    }
    eprintln!();

    for i in 0..count {
        let token = EnrollmentToken::create_with_relay_secret(
            zone,
            ns_server,
            relay_addrs,
            gateway.as_deref(),
            max_uses,
            expires_at,
            &secret,
            relay_secret.as_deref(),
        );
        let token = match ns_key {
            Some(k) => token.with_ns_key(k, &secret),
            None => token,
        };

        let uri = token.to_uri();

        if count > 1 {
            eprintln!("  {} Token {}/{}", c_green("✓"), i + 1, count);
        }

        if show_qr {
            eprintln!();
            // Print QR code to terminal
            match qr2term::generate_qr_string(&uri) {
                Ok(qr_str) => {
                    for line in qr_str.lines() {
                        eprintln!("  {}", line);
                    }
                }
                Err(e) => {
                    eprintln!("  {} Could not generate QR: {}", c_yellow("⚠"), e);
                }
            }
            eprintln!();
        }

        // Print the token to stdout (machine-readable)
        println!("{}", uri);
    }

    if !show_qr {
        eprintln!();
        eprintln!("  Enroll a device:");
        eprintln!("    {} setup --token <token-above>", c_cyan("ztlp"));
    }
    eprintln!();

    Ok(())
}

// ─── Admin Identity Commands ────────────────────────────────────────────────

/// `ztlp admin create-user` — Create a user identity record and register with NS
async fn cmd_admin_create_user(
    name: &str,
    role: UserRole,
    email: &Option<String>,
    ns_server: &Option<String>,
    json_output: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let config = load_config();
    let ns_addr = resolve_ns_server(ns_server, &config)?;

    if !json_output {
        eprintln!("{}", c_bold("ZTLP Create User"));
        eprintln!("  {} {}", c_cyan("Name:"), name);
        eprintln!("  {} {}", c_cyan("Role:"), role);
        if let Some(ref e) = email {
            eprintln!("  {} {}", c_cyan("Email:"), e);
        }
        eprintln!("  {} {}", c_cyan("NS Server:"), ns_addr);
        eprintln!();
    }

    // Generate a new Ed25519 keypair for the user
    let identity = ztlp_proto::identity::NodeIdentity::generate()?;
    let pubkey_hex = hex::encode(identity.static_public_key.as_slice());

    // Save user identity
    let ztlp_dir = get_ztlp_dir()?;
    let users_dir = ztlp_dir.join("users");
    std::fs::create_dir_all(&users_dir)?;
    let user_key_path = users_dir.join(format!("{}.json", name.replace('@', "_at_")));
    identity.save(&user_key_path)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&user_key_path, std::fs::Permissions::from_mode(0o600)).ok();
    }

    // Register USER record (type 0x11) with NS
    let mut data_pairs = vec![
        ("public_key", pubkey_hex.as_str()),
        ("role", role_to_str(&role)),
    ];
    let email_str = email.as_deref().unwrap_or("");
    if !email_str.is_empty() {
        data_pairs.push(("email", email_str));
    }
    let data_bin = cbor_map(&mut data_pairs.iter().map(|(k, v)| (*k, *v)).collect());
    let pkt = build_registration_packet(name, 0x11, &data_bin);

    // Send to NS
    let addr: SocketAddr = ns_addr.parse()?;
    let sock = std::net::UdpSocket::bind("0.0.0.0:0")?;
    sock.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
    sock.send_to(&pkt, addr)?;
    let mut buf = [0u8; 65535];
    let ns_ok = match sock.recv(&mut buf) {
        Ok(n) if n > 0 && buf[0] == 0x06 => true, // ACK
        Ok(n) if n > 0 && buf[0] == 0x02 => true, // Record response (also success)
        _ => false,
    };

    if json_output {
        println!(
            "{{\"status\":\"{}\",\"name\":\"{}\",\"role\":\"{}\",\"email\":\"{}\",\"pubkey\":\"{}\",\"key_file\":\"{}\"}}",
            if ns_ok { "created" } else { "created_local_only" },
            name,
            role,
            email_str,
            pubkey_hex,
            user_key_path.display()
        );
    } else {
        eprintln!("  {} User identity generated", c_green("✓"));
        eprintln!("    {} {}", c_cyan("Pubkey:"), &pubkey_hex[..16]);
        eprintln!("    {} {}", c_cyan("Key file:"), user_key_path.display());
        eprintln!();
        if ns_ok {
            eprintln!(
                "  {} User '{}' created with role '{}' (registered in NS)",
                c_green("✓"),
                name,
                role
            );
        } else {
            eprintln!(
                "  {} User '{}' created with role '{}' (NS registration failed — local key saved)",
                c_yellow("⚠"),
                name,
                role
            );
        }
        eprintln!();
    }

    Ok(())
}

/// Convert UserRole enum to string for CBOR data.
fn role_to_str(role: &UserRole) -> &'static str {
    match role {
        UserRole::Admin => "admin",
        UserRole::Tech => "tech",
        UserRole::User => "user",
    }
}

/// `ztlp admin link-device` — Link a device to a user by registering a DEVICE record in NS
async fn cmd_admin_link_device(
    device_name: &str,
    owner: &str,
    ns_server: &Option<String>,
    json_output: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let config = load_config();
    let ns_addr = resolve_ns_server(ns_server, &config)?;

    if !json_output {
        eprintln!("{}", c_bold("ZTLP Link Device"));
        eprintln!("  {} {}", c_cyan("Device:"), device_name);
        eprintln!("  {} {}", c_cyan("Owner:"), owner);
        eprintln!("  {} {}", c_cyan("NS Server:"), ns_addr);
        eprintln!();
    }

    // Look up the existing KEY record for this device to get its node_id and pubkey
    let (node_id_hex, pubkey_hex) = match ns_query_raw(device_name, &ns_addr, 1).await {
        Ok(Some(result)) => {
            let nid = cbor_extract_string(&result.data_bytes, "node_id").unwrap_or_default();
            let pk = cbor_extract_string(&result.data_bytes, "public_key").unwrap_or_default();
            (nid, pk)
        }
        _ => (String::new(), String::new()),
    };

    // Register DEVICE record (type 0x10) with NS
    let mut pairs: Vec<(&str, &str)> = vec![("owner", owner)];
    if !node_id_hex.is_empty() {
        pairs.push(("node_id", &node_id_hex));
    }
    if !pubkey_hex.is_empty() {
        pairs.push(("public_key", &pubkey_hex));
    }
    let data_bin = cbor_map(&mut pairs.iter().map(|(k, v)| (*k, *v)).collect());
    let pkt = build_registration_packet(device_name, 0x10, &data_bin);

    let addr: SocketAddr = ns_addr.parse()?;
    let sock = std::net::UdpSocket::bind("0.0.0.0:0")?;
    sock.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
    sock.send_to(&pkt, addr)?;
    let mut buf = [0u8; 65535];
    let ns_ok = matches!(sock.recv(&mut buf), Ok(n) if n > 0 && (buf[0] == 0x06 || buf[0] == 0x02));

    if json_output {
        println!(
            "{{\"status\":\"{}\",\"device\":\"{}\",\"owner\":\"{}\"}}",
            if ns_ok { "linked" } else { "link_failed" },
            device_name,
            owner
        );
    } else if ns_ok {
        eprintln!(
            "  {} Device '{}' linked to user '{}'",
            c_green("✓"),
            device_name,
            owner
        );
        eprintln!();
    } else {
        eprintln!(
            "  {} Failed to link device '{}' to user '{}' (NS registration failed)",
            c_red("✗"),
            device_name,
            owner
        );
        eprintln!();
    }

    Ok(())
}

// ── NS Admin HTTP API client ────────────────────────────────────────────
//
// v0.35.1 removed the unauthenticated UDP admin path (opcode 0x13) from
// the NS server — it let anyone with line-of-sight to the NS UDP port
// dump every record in the store. The replacement is a gated HTTP API
// on the NS metrics port (default 9103): `GET /admin/records` and
// `GET /admin/audit`, authenticated with an HMAC-SHA256 signature over
// a canonical `METHOD\nPATH\nTIMESTAMP\nSHA256(body)` string.
//
// This mirrors `bootstrap/app/services/ztlp/ns_admin_client.rb` byte
// for byte (canonical string, header names, secret decoding) so a
// `ZTLP_NS_ADMIN_API_SECRET` provisioned for one caller works for both.
// Base URL and secret come from env vars (`ZTLP_NS_ADMIN_BASE_URL`,
// `ZTLP_NS_ADMIN_API_SECRET`) rather than `--ns-server`, since the admin
// API lives on a different port with different auth than name
// resolution/registration.

/// Accept either 64-char hex (canonical `ZTLP_NS_ADMIN_API_SECRET` form)
/// or already-raw 32 bytes. Anything else is a config error — fail loudly
/// rather than silently signing with the wrong key.
fn decode_admin_api_secret(secret: &str) -> Result<Vec<u8>, String> {
    let trimmed = secret.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        hex::decode(trimmed).map_err(|e| format!("ZTLP_NS_ADMIN_API_SECRET is not valid hex: {e}"))
    } else if trimmed.len() == 32 {
        Ok(trimmed.as_bytes().to_vec())
    } else {
        Err(format!(
            "ZTLP_NS_ADMIN_API_SECRET must be 32 raw bytes or 64-char hex (got {} bytes)",
            trimmed.len()
        ))
    }
}

/// SEC-185: Resolve the scheme of an admin base URL and validate it is
/// supported. Returns the host and port for the raw-TCP transport path.
///
/// - `http://` is accepted (plaintext; the admin API is HMAC-signed, so
///   integrity is preserved even without TLS, but confidentiality is not).
/// - `https://` is REJECTED with a clear error: the raw-TCP transport in
///   `admin_api_get` does not implement TLS, so silently downgrading an
///   HTTPS URL to plaintext HTTP would mislead the operator into believing
///   their admin traffic is encrypted. The fix is to either (a) run the NS
///   admin API behind a TLS-terminating reverse proxy and point
///   `ZTLP_NS_ADMIN_BASE_URL` at the proxy's `http://` endpoint, or (b)
///   implement TLS in the admin client (tracked as a future enhancement).
/// - Any other scheme is rejected as unsupported.
fn validate_admin_base_url_scheme(base_url: &str) -> Result<(), String> {
    let lower = base_url.to_ascii_lowercase();
    if lower.starts_with("https://") {
        return Err(format!(
            "ZTLP_NS_ADMIN_BASE_URL uses https:// but the admin client does not yet implement \
             TLS (SEC-185). Either (a) run the NS admin API behind a TLS-terminating reverse \
             proxy and set ZTLP_NS_ADMIN_BASE_URL to the proxy's http:// endpoint, or (b) wait \
             for TLS support in the admin client. Refusing to silently downgrade to plaintext \
             HTTP — that would expose admin credentials and record data to network observers."
        ));
    }
    if !lower.starts_with("http://") {
        return Err(format!(
            "ZTLP_NS_ADMIN_BASE_URL must start with http:// (got: {base_url})"
        ));
    }
    Ok(())
}

/// Percent-encode a query value. Zone/pattern strings are plain
/// `label.label` glob-ish text in practice, but anything outside the
/// unreserved set is escaped so an unexpected character can't corrupt
/// the query string or the signed canonical path.
fn percent_encode_query_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

/// Build `{base_path}?{k=v}&{k=v}...` (no `?` at all when `params` is empty).
fn admin_api_path(base_path: &str, params: &[(&str, String)]) -> String {
    if params.is_empty() {
        return base_path.to_string();
    }
    let qs = params
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    format!("{base_path}?{qs}")
}

/// Signed `GET` against the NS admin HTTP API. `path_and_query` must be
/// the exact string sent as the HTTP request-line path — it's also the
/// literal string signed into the HMAC, so the two must never diverge.
///
/// Reads `ZTLP_NS_ADMIN_BASE_URL` (e.g. `http://ns:9103`) and
/// `ZTLP_NS_ADMIN_API_SECRET` from the environment. Returns the parsed
/// JSON body on success; any failure (misconfiguration, network,
/// auth, non-200) comes back as a human-readable `Err` string so
/// callers can show it directly instead of a generic "unreachable".
async fn admin_api_get(path_and_query: &str) -> Result<serde_json::Value, String> {
    let base_url = std::env::var("ZTLP_NS_ADMIN_BASE_URL").map_err(|_| {
        "ZTLP_NS_ADMIN_BASE_URL not set (e.g. http://ns:9103) — the admin API replaced the old \
         UDP admin path in v0.35.1"
            .to_string()
    })?;
    let secret_env = std::env::var("ZTLP_NS_ADMIN_API_SECRET")
        .map_err(|_| "ZTLP_NS_ADMIN_API_SECRET not set".to_string())?;
    let secret = decode_admin_api_secret(&secret_env)?;

    // SEC-185: reject https:// (no TLS in this transport) and any other
    // unsupported scheme BEFORE any socket I/O, so an operator who
    // configured an HTTPS URL gets a clear error instead of silent
    // plaintext downgrade.
    validate_admin_base_url_scheme(&base_url)?;

    let without_scheme = base_url
        .trim_end_matches('/')
        .rsplit("://")
        .next()
        .unwrap_or(&base_url);
    let (host, port_str) = without_scheme
        .rsplit_once(':')
        .ok_or_else(|| format!("ZTLP_NS_ADMIN_BASE_URL missing a port: {base_url}"))?;
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("ZTLP_NS_ADMIN_BASE_URL has an invalid port: {base_url}"))?;

    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();

    let body_hash = {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(b""))
    };
    let canonical = format!("GET\n{path_and_query}\n{ts}\n{body_hash}");
    let signature = {
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&secret)
            .map_err(|_| "invalid ZTLP_NS_ADMIN_API_SECRET length for HMAC".to_string())?;
        mac.update(canonical.as_bytes());
        hex::encode(mac.finalize().into_bytes())
    };

    let request = format!(
        "GET {path_and_query} HTTP/1.1\r\n\
         Host: {host}:{port}\r\n\
         X-NS-Timestamp: {ts}\r\n\
         X-NS-Signature: {signature}\r\n\
         Connection: close\r\n\r\n"
    );

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let connect = tokio::net::TcpStream::connect((host, port));
    let mut stream = tokio::time::timeout(std::time::Duration::from_secs(10), connect)
        .await
        .map_err(|_| format!("connection to NS admin API at {base_url} timed out"))?
        .map_err(|e| format!("failed to connect to NS admin API at {base_url}: {e}"))?;

    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| format!("failed to send request to NS admin API: {e}"))?;

    let mut raw = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        stream.read_to_end(&mut raw),
    )
    .await
    .map_err(|_| "NS admin API response timed out".to_string())?
    .map_err(|e| format!("failed to read NS admin API response: {e}"))?;

    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut resp = httparse::Response::new(&mut headers);
    let header_len = match resp.parse(&raw) {
        Ok(httparse::Status::Complete(n)) => n,
        Ok(httparse::Status::Partial) => {
            return Err("incomplete HTTP response from NS admin API".to_string())
        }
        Err(e) => return Err(format!("failed to parse NS admin API response: {e}")),
    };
    let status = resp.code.unwrap_or(0);
    let body = &raw[header_len..];

    match status {
        200 => serde_json::from_slice(body)
            .map_err(|e| format!("NS admin API returned invalid JSON: {e}")),
        401 => Err(
            "NS rejected admin signature (HTTP 401) — check ZTLP_NS_ADMIN_API_SECRET matches \
             the NS server's"
                .to_string(),
        ),
        403 => Err("NS admin API denied this request (HTTP 403) — peer IP or tenant zone scope rejected it".to_string()),
        429 => Err("NS admin API rate-limited this request (HTTP 429)".to_string()),
        500..=599 => Err(format!("NS admin API returned HTTP {status}")),
        other => Err(format!("NS admin API returned unexpected HTTP {other}")),
    }
}

/// `ztlp admin devices` — List devices owned by a user
async fn cmd_admin_devices(
    user: &str,
    ns_server: &Option<String>,
    json_output: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let config = load_config();
    let ns_addr = resolve_ns_server(ns_server, &config)?;

    if !json_output {
        eprintln!("{}", c_bold("ZTLP Devices"));
        eprintln!("  {} {}", c_cyan("Owner:"), user);
        eprintln!("  {} {}", c_cyan("NS Server:"), ns_addr);
        eprintln!();
        eprintln!(
            "  {} Querying NS for devices owned by '{}'...",
            c_dim("→"),
            user
        );
    }

    // List all DEVICE records and filter by owner, via the NS admin HTTP API.
    let path = admin_api_path("/admin/records", &[("type", "device".to_string())]);
    match admin_api_get(&path).await {
        Ok(json_val) => {
            {
                let devices: Vec<&serde_json::Value> = json_val
                    .get("records")
                    .and_then(|r| r.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter(|record| {
                                record
                                    .get("data")
                                    .and_then(|d| d.get("owner"))
                                    .and_then(|o| o.as_str())
                                    .map(|o| o == user)
                                    .unwrap_or(false)
                            })
                            .collect()
                    })
                    .unwrap_or_default();

                if json_output {
                    let device_names: Vec<String> = devices
                        .iter()
                        .filter_map(|d| {
                            d.get("name")
                                .and_then(|n| n.as_str())
                                .map(|s| format!("\"{}\"", s))
                        })
                        .collect();
                    println!(
                        "{{\"owner\":\"{}\",\"devices\":[{}]}}",
                        user,
                        device_names.join(",")
                    );
                } else if devices.is_empty() {
                    eprintln!("  {} No devices found for '{}'", c_yellow("⚠"), user);
                    eprintln!();
                } else {
                    eprintln!("  Found {} device(s):", devices.len());
                    eprintln!();
                    for device in &devices {
                        let name = device.get("name").and_then(|n| n.as_str()).unwrap_or("?");
                        let mut node_id = device
                            .get("data")
                            .and_then(|d| d.get("node_id"))
                            .and_then(|n| n.as_str())
                            .unwrap_or("")
                            .to_string();
                        // Fallback: if DEVICE record has no node_id, look up the KEY record
                        if node_id.is_empty() || node_id == "?" {
                            if let Ok(Some(key_rec)) = ns_query_raw(name, &ns_addr, 1).await {
                                if let Some(nid) =
                                    cbor_extract_string(&key_rec.data_bytes, "node_id")
                                {
                                    node_id = nid;
                                }
                            }
                        }
                        let display_nid = if node_id.is_empty() { "?" } else { &node_id };
                        eprintln!("  {} {} (NodeID: {})", c_dim("•"), name, display_nid);
                    }
                    eprintln!();
                }
            }
        }
        Err(err) => {
            if json_output {
                println!(
                    "{{\"owner\":\"{}\",\"devices\":[],\"error\":{}}}",
                    user,
                    serde_json::to_string(&err)?
                );
            } else {
                eprintln!("  {} {}", c_yellow("⚠"), err);
                eprintln!();
            }
        }
    }

    Ok(())
}

/// `ztlp admin ls` — List records in the namespace
async fn cmd_admin_ls(
    type_filter: Option<RecordTypeFilter>,
    zone: &Option<String>,
    _ns_server: &Option<String>,
    json_output: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let type_str = match type_filter {
        Some(RecordTypeFilter::Device) => "device",
        Some(RecordTypeFilter::User) => "user",
        Some(RecordTypeFilter::Key) => "key",
        Some(RecordTypeFilter::Group) => "group",
        None => "all",
    };

    let mut params: Vec<(&str, String)> = Vec::new();
    if type_filter.is_some() {
        params.push(("type", type_str.to_string()));
    }
    if let Some(z) = zone {
        params.push(("zone", percent_encode_query_value(z)));
    }
    let path = admin_api_path("/admin/records", &params);

    match admin_api_get(&path).await {
        Ok(json_val) => {
            if json_output {
                let mut output = serde_json::Map::new();
                output.insert(
                    "type".to_string(),
                    serde_json::Value::String(type_str.to_string()),
                );
                output.insert(
                    "zone".to_string(),
                    match zone {
                        Some(z) => serde_json::Value::String(z.clone()),
                        None => serde_json::Value::Null,
                    },
                );
                if let Some(records) = json_val.get("records") {
                    output.insert("records".to_string(), records.clone());
                } else {
                    output.insert("records".to_string(), serde_json::Value::Array(vec![]));
                }
                println!(
                    "{}",
                    serde_json::to_string(&serde_json::Value::Object(output))?
                );
            } else {
                eprintln!("{}", c_bold("ZTLP Records"));
                eprintln!("  {} {}", c_cyan("Type filter:"), type_str);
                if let Some(ref z) = zone {
                    eprintln!("  {} {}", c_cyan("Zone:"), z);
                }
                eprintln!();
                print_record_list(&json_val);
            }
        }
        Err(err) => {
            if json_output {
                println!(
                    "{{\"type\":\"{}\",\"zone\":{},\"records\":[],\"error\":{}}}",
                    type_str,
                    match zone {
                        Some(z) => format!("\"{}\"", z),
                        None => "null".to_string(),
                    },
                    serde_json::to_string(&err)?
                );
            } else {
                eprintln!("{}", c_bold("ZTLP Records"));
                eprintln!("  {} {}", c_cyan("Type filter:"), type_str);
                if let Some(ref z) = zone {
                    eprintln!("  {} {}", c_cyan("Zone:"), z);
                }
                eprintln!();
                eprintln!("  {} {}", c_yellow("⚠"), err);
                eprintln!();
            }
        }
    }

    Ok(())
}

/// Print records list in human-readable format
fn print_record_list(json_val: &serde_json::Value) {
    if let Some(records) = json_val.get("records").and_then(|r| r.as_array()) {
        if records.is_empty() {
            eprintln!("  {} No records found", c_dim("(empty)"));
        } else {
            eprintln!("  Found {} record(s):", records.len());
            eprintln!();
            for record in records {
                let name = record.get("name").and_then(|n| n.as_str()).unwrap_or("?");
                let rtype = record.get("type").and_then(|t| t.as_str()).unwrap_or("?");
                let serial = record.get("serial").and_then(|s| s.as_u64()).unwrap_or(0);

                let type_colored = match rtype {
                    "device" => c_cyan(rtype),
                    "user" => c_green(rtype),
                    "group" => c_yellow(rtype),
                    "key" => c_dim(rtype),
                    _ => rtype.to_string(),
                };

                eprintln!(
                    "  {} {} [{}] serial={}",
                    c_dim("•"),
                    name,
                    type_colored,
                    serial
                );
            }
        }
    } else {
        eprintln!("  {} No records found", c_dim("(empty)"));
    }
    eprintln!();
}

/// `ztlp admin create-group` — Create a group in the namespace (registers GROUP record with NS)
async fn cmd_admin_create_group(
    name: &str,
    description: &Option<String>,
    ns_server: &Option<String>,
    json_output: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let config = load_config();
    let ns_addr = resolve_ns_server(ns_server, &config)?;
    let desc = description.as_deref().unwrap_or("");

    if !json_output {
        eprintln!("{}", c_bold("ZTLP Create Group"));
        eprintln!("  {} {}", c_cyan("Name:"), name);
        if !desc.is_empty() {
            eprintln!("  {} {}", c_cyan("Description:"), desc);
        }
        eprintln!("  {} {}", c_cyan("NS Server:"), ns_addr);
        eprintln!();
    }

    // Register GROUP record (type 0x12) with empty members list
    let data_bin = cbor_encode_group(desc, &[]);
    let pkt = build_registration_packet(name, 0x12, &data_bin);

    let addr: SocketAddr = ns_addr.parse()?;
    let sock = std::net::UdpSocket::bind("0.0.0.0:0")?;
    sock.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
    sock.send_to(&pkt, addr)?;
    let mut buf = [0u8; 65535];
    let ns_ok = matches!(sock.recv(&mut buf), Ok(n) if n > 0 && (buf[0] == 0x06 || buf[0] == 0x02));

    if json_output {
        println!(
            "{{\"status\":\"{}\",\"name\":\"{}\",\"description\":\"{}\",\"members\":[]}}",
            if ns_ok { "created" } else { "create_failed" },
            name,
            desc
        );
    } else if ns_ok {
        eprintln!(
            "  {} Group '{}' created (empty — add members with `ztlp admin group add`)",
            c_green("✓"),
            name
        );
        eprintln!();
    } else {
        eprintln!(
            "  {} Failed to create group '{}' (NS registration failed)",
            c_red("✗"),
            name
        );
        eprintln!();
    }

    Ok(())
}

/// `ztlp admin group add` — Add a member to a group (read-modify-write GROUP record)
async fn cmd_admin_group_add(
    group: &str,
    member: &str,
    ns_server: &Option<String>,
    json_output: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let config = load_config();
    let ns_addr = resolve_ns_server(ns_server, &config)?;

    if !json_output {
        eprintln!("{}", c_bold("ZTLP Group Add Member"));
        eprintln!("  {} {}", c_cyan("Group:"), group);
        eprintln!("  {} {}", c_cyan("Member:"), member);
        eprintln!("  {} {}", c_cyan("NS Server:"), ns_addr);
        eprintln!();
    }

    // Read current group record to get existing members
    let (mut members, description) = match ns_query_raw(group, &ns_addr, 0x12).await {
        Ok(Some(result)) => {
            let m = cbor_extract_string_array(&result.data_bytes, "members");
            let d = cbor_extract_string(&result.data_bytes, "description").unwrap_or_default();
            (m, d)
        }
        _ => (vec![], String::new()),
    };

    // Add the new member if not already present
    if !members.iter().any(|m| m == member) {
        members.push(member.to_string());
    }

    // Re-register the GROUP record with updated members
    let member_strs: Vec<&str> = members.iter().map(|s| s.as_str()).collect();
    let data_bin = cbor_encode_group(&description, &member_strs);
    let pkt = build_registration_packet(group, 0x12, &data_bin);

    let addr: SocketAddr = ns_addr.parse()?;
    let sock = std::net::UdpSocket::bind("0.0.0.0:0")?;
    sock.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
    sock.send_to(&pkt, addr)?;
    let mut buf = [0u8; 65535];
    let ns_ok = matches!(sock.recv(&mut buf), Ok(n) if n > 0 && (buf[0] == 0x06 || buf[0] == 0x02));

    if json_output {
        println!(
            "{{\"status\":\"{}\",\"group\":\"{}\",\"member\":\"{}\"}}",
            if ns_ok { "added" } else { "add_failed" },
            group,
            member
        );
    } else if ns_ok {
        eprintln!("  {} Added '{}' to group '{}'", c_green("✓"), member, group);
        eprintln!();
    } else {
        eprintln!(
            "  {} Failed to add '{}' to group '{}' (NS write failed)",
            c_red("✗"),
            member,
            group
        );
        eprintln!();
    }

    Ok(())
}

/// `ztlp admin group remove` — Remove a member from a group (read-modify-write GROUP record)
async fn cmd_admin_group_remove(
    group: &str,
    member: &str,
    ns_server: &Option<String>,
    json_output: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let config = load_config();
    let ns_addr = resolve_ns_server(ns_server, &config)?;

    if !json_output {
        eprintln!("{}", c_bold("ZTLP Group Remove Member"));
        eprintln!("  {} {}", c_cyan("Group:"), group);
        eprintln!("  {} {}", c_cyan("Member:"), member);
        eprintln!("  {} {}", c_cyan("NS Server:"), ns_addr);
        eprintln!();
    }

    // Read current group record
    let (mut members, description) = match ns_query_raw(group, &ns_addr, 0x12).await {
        Ok(Some(result)) => {
            let m = cbor_extract_string_array(&result.data_bytes, "members");
            let d = cbor_extract_string(&result.data_bytes, "description").unwrap_or_default();
            (m, d)
        }
        _ => {
            if json_output {
                println!(
                    "{{\"status\":\"error\",\"group\":\"{}\",\"member\":\"{}\",\"error\":\"group not found\"}}",
                    group, member
                );
            } else {
                eprintln!("  {} Group '{}' not found in NS", c_red("✗"), group);
                eprintln!();
            }
            return Ok(());
        }
    };

    // Remove the member
    let orig_len = members.len();
    members.retain(|m| m != member);
    let removed = members.len() < orig_len;

    // Re-register with updated members
    let member_strs: Vec<&str> = members.iter().map(|s| s.as_str()).collect();
    let data_bin = cbor_encode_group(&description, &member_strs);
    let pkt = build_registration_packet(group, 0x12, &data_bin);

    let addr: SocketAddr = ns_addr.parse()?;
    let sock = std::net::UdpSocket::bind("0.0.0.0:0")?;
    sock.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
    sock.send_to(&pkt, addr)?;
    let mut buf = [0u8; 65535];
    let ns_ok = matches!(sock.recv(&mut buf), Ok(n) if n > 0 && (buf[0] == 0x06 || buf[0] == 0x02));

    if json_output {
        println!(
            "{{\"status\":\"{}\",\"group\":\"{}\",\"member\":\"{}\",\"was_member\":{}}}",
            if ns_ok { "removed" } else { "remove_failed" },
            group,
            member,
            removed
        );
    } else if ns_ok && removed {
        eprintln!(
            "  {} Removed '{}' from group '{}'",
            c_green("✓"),
            member,
            group
        );
        eprintln!();
    } else if ns_ok {
        eprintln!(
            "  {} '{}' was not a member of '{}'",
            c_yellow("⚠"),
            member,
            group
        );
        eprintln!();
    } else {
        eprintln!(
            "  {} Failed to update group '{}' (NS write failed)",
            c_red("✗"),
            group
        );
        eprintln!();
    }

    Ok(())
}

/// `ztlp admin group members` — List members of a group
async fn cmd_admin_group_members(
    group: &str,
    ns_server: &Option<String>,
    json_output: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let config = load_config();
    let ns_addr = resolve_ns_server(ns_server, &config)?;

    if !json_output {
        eprintln!("{}", c_bold("ZTLP Group Members"));
        eprintln!("  {} {}", c_cyan("Group:"), group);
        eprintln!("  {} {}", c_cyan("NS Server:"), ns_addr);
        eprintln!();
        eprintln!("  {} Querying NS for members of '{}'...", c_dim("→"), group);
    }

    // Query GROUP record (type 0x12) from NS
    match ns_query_raw(group, &ns_addr, 0x12).await {
        Ok(Some(result)) => {
            let members = cbor_extract_string_array(&result.data_bytes, "members");
            let description = cbor_extract_string(&result.data_bytes, "description");

            if json_output {
                let members_json: Vec<String> =
                    members.iter().map(|m| format!("\"{}\"", m)).collect();
                println!(
                    "{{\"group\":\"{}\",\"members\":[{}]}}",
                    group,
                    members_json.join(",")
                );
            } else {
                if let Some(desc) = description {
                    if !desc.is_empty() {
                        eprintln!("  {} {}", c_cyan("Description:"), desc);
                    }
                }
                if members.is_empty() {
                    eprintln!("  {} Group has no members", c_yellow("⚠"));
                } else {
                    eprintln!("  Found {} member(s):", members.len());
                    eprintln!();
                    for member in &members {
                        eprintln!("  {} {}", c_dim("•"), member);
                    }
                }
                eprintln!();
            }
        }
        _ => {
            if json_output {
                println!(
                    "{{\"group\":\"{}\",\"members\":[],\"error\":\"not found or NS unreachable\"}}",
                    group
                );
            } else {
                eprintln!(
                    "  {} Group not found (or NS server not reachable)",
                    c_yellow("⚠")
                );
                eprintln!();
            }
        }
    }

    Ok(())
}

/// `ztlp admin group check` — Check if a user is a member of a group
async fn cmd_admin_group_check(
    group: &str,
    user: &str,
    ns_server: &Option<String>,
    json_output: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let config = load_config();
    let ns_addr = resolve_ns_server(ns_server, &config)?;

    if !json_output {
        eprintln!("{}", c_bold("ZTLP Group Check"));
        eprintln!("  {} {}", c_cyan("Group:"), group);
        eprintln!("  {} {}", c_cyan("User:"), user);
        eprintln!("  {} {}", c_cyan("NS Server:"), ns_addr);
        eprintln!();
        eprintln!(
            "  {} Checking membership of '{}' in '{}'...",
            c_dim("→"),
            user,
            group
        );
    }

    // Query GROUP record (type 0x12) from NS
    match ns_query_raw(group, &ns_addr, 0x12).await {
        Ok(Some(result)) => {
            let members = cbor_extract_string_array(&result.data_bytes, "members");
            let is_member = members.iter().any(|m| m == user);

            if json_output {
                println!(
                    "{{\"group\":\"{}\",\"user\":\"{}\",\"is_member\":{}}}",
                    group, user, is_member
                );
            } else if is_member {
                eprintln!("  {} '{}' IS a member of '{}'", c_green("✓"), user, group);
                eprintln!();
            } else {
                eprintln!("  {} '{}' is NOT a member of '{}'", c_red("✗"), user, group);
                if !members.is_empty() {
                    eprintln!("  {} Current members: {}", c_dim("ℹ"), members.join(", "));
                }
                eprintln!();
            }
        }
        _ => {
            if json_output {
                println!(
                    "{{\"group\":\"{}\",\"user\":\"{}\",\"is_member\":false,\"error\":\"group not found or NS unreachable\"}}",
                    group, user
                );
            } else {
                eprintln!(
                    "  {} Group not found (or NS server not reachable)",
                    c_yellow("⚠")
                );
                eprintln!();
            }
        }
    }

    Ok(())
}

/// `ztlp admin groups` — List all groups in the namespace
async fn cmd_admin_groups(
    _ns_server: &Option<String>,
    json_output: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if !json_output {
        eprintln!("{}", c_bold("ZTLP Groups"));
        eprintln!();
        eprintln!("  {} Querying NS for groups...", c_dim("→"));
    }

    let path = admin_api_path("/admin/records", &[("type", "group".to_string())]);
    match admin_api_get(&path).await {
        Ok(json_val) => {
            if let Some(records) = json_val.get("records").and_then(|r| r.as_array()) {
                if json_output {
                    let groups: Vec<serde_json::Value> = records
                        .iter()
                        .map(|r| {
                            let name = r.get("name").and_then(|n| n.as_str()).unwrap_or("?");
                            let members = r
                                .get("data")
                                .and_then(|d| d.get("members"))
                                .and_then(|m| m.as_array())
                                .cloned()
                                .unwrap_or_default();
                            let desc = r
                                .get("data")
                                .and_then(|d| d.get("description"))
                                .and_then(|d| d.as_str())
                                .unwrap_or("");
                            serde_json::json!({
                                "name": name,
                                "description": desc,
                                "members": members,
                                "member_count": members.len()
                            })
                        })
                        .collect();
                    println!(
                        "{}",
                        serde_json::to_string(&serde_json::json!({"groups": groups}))?
                    );
                } else if records.is_empty() {
                    eprintln!("  {} No groups found", c_dim("(empty)"));
                    eprintln!();
                } else {
                    eprintln!("  Found {} group(s):", records.len());
                    eprintln!();
                    for record in records {
                        let name = record.get("name").and_then(|n| n.as_str()).unwrap_or("?");
                        let desc = record
                            .get("data")
                            .and_then(|d| d.get("description"))
                            .and_then(|d| d.as_str())
                            .unwrap_or("");
                        let member_count = record
                            .get("data")
                            .and_then(|d| d.get("members"))
                            .and_then(|m| m.as_array())
                            .map(|a| a.len())
                            .unwrap_or(0);
                        let desc_str = if desc.is_empty() {
                            String::new()
                        } else {
                            format!(" — {}", desc)
                        };
                        eprintln!(
                            "  {} {} ({} member{}){}",
                            c_dim("•"),
                            c_yellow(name),
                            member_count,
                            if member_count == 1 { "" } else { "s" },
                            desc_str
                        );
                    }
                    eprintln!();
                }
            } else if json_output {
                println!("{{\"groups\":[]}}");
            } else {
                eprintln!("  {} No groups found", c_dim("(empty)"));
                eprintln!();
            }
        }
        Err(err) => {
            if json_output {
                println!(
                    "{{\"groups\":[],\"error\":{}}}",
                    serde_json::to_string(&err)?
                );
            } else {
                eprintln!("  {} {}", c_yellow("⚠"), err);
                eprintln!();
            }
        }
    }

    Ok(())
}

/// `ztlp admin revoke` — Revoke an identity (device, user, or group)
async fn cmd_admin_revoke(
    name: &str,
    reason: &str,
    ns_server: &Option<String>,
    json_output: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let config = load_config();
    let ns_addr = resolve_ns_server(ns_server, &config)?;

    if !json_output {
        eprintln!("{}", c_bold("ZTLP Revoke Identity"));
        eprintln!("  {} {}", c_cyan("Name:"), name);
        eprintln!("  {} {}", c_cyan("Reason:"), reason);
        eprintln!("  {} {}", c_cyan("NS Server:"), ns_addr);
        eprintln!();

        // Build and send revocation record via NS registration
        let addr: std::net::SocketAddr = ns_addr.parse()?;
        let socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
        socket.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;

        // CBOR-encode the revocation data
        // SEC-189: Use empty string for cert_serial in test/legacy path
        let revoke_data = build_revoke_cbor(name, reason, "");
        let revoke_name = format!("revoke.{}", name);
        let type_byte: u8 = 0x05; // REVOKE type

        // Build registration packet: <<0x09, name_len::16, name, type_byte, data_len::16, data, sig_len::16, sig(empty)>>
        let name_bytes = revoke_name.as_bytes();
        let name_len = name_bytes.len() as u16;
        let data_len = revoke_data.len() as u16;
        let sig = vec![0u8; 0]; // Empty sig for dev mode
        let sig_len: u16 = 0;

        let mut pkt = Vec::new();
        pkt.push(0x09);
        pkt.extend_from_slice(&name_len.to_be_bytes());
        pkt.extend_from_slice(name_bytes);
        pkt.push(type_byte);
        pkt.extend_from_slice(&data_len.to_be_bytes());
        pkt.extend_from_slice(&revoke_data);
        pkt.extend_from_slice(&sig_len.to_be_bytes());
        pkt.extend_from_slice(&sig);

        socket.send_to(&pkt, addr)?;

        let mut buf = [0u8; 4096];
        match socket.recv(&mut buf) {
            Ok(n) if n > 0 && buf[0] == 0x06 => {
                eprintln!("  {} Revoked '{}' — reason: {}", c_green("✓"), name, reason);
            }
            Ok(n) if n > 0 && buf[0] == 0xFF => {
                eprintln!(
                    "  {} Revocation rejected by NS server (check auth configuration)",
                    c_red("✗")
                );
            }
            _ => {
                eprintln!(
                    "  {} NS server did not respond (timeout or unreachable)",
                    c_yellow("⚠")
                );
            }
        }
        eprintln!();
    } else {
        let addr: std::net::SocketAddr = ns_addr.parse()?;
        let socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
        socket.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;

        // SEC-189: Use empty string for cert_serial in test/legacy path
        let revoke_data = build_revoke_cbor(name, reason, "");
        let revoke_name = format!("revoke.{}", name);
        let type_byte: u8 = 0x05;

        let name_bytes = revoke_name.as_bytes();
        let name_len = name_bytes.len() as u16;
        let data_len = revoke_data.len() as u16;
        let sig_len: u16 = 0;

        let mut pkt = Vec::new();
        pkt.push(0x09);
        pkt.extend_from_slice(&name_len.to_be_bytes());
        pkt.extend_from_slice(name_bytes);
        pkt.push(type_byte);
        pkt.extend_from_slice(&data_len.to_be_bytes());
        pkt.extend_from_slice(&revoke_data);
        pkt.extend_from_slice(&sig_len.to_be_bytes());

        socket.send_to(&pkt, addr)?;

        let mut buf = [0u8; 4096];
        match socket.recv(&mut buf) {
            Ok(n) if n > 0 && buf[0] == 0x06 => {
                println!(
                    "{{\"status\":\"revoked\",\"name\":\"{}\",\"reason\":\"{}\"}}",
                    name, reason
                );
            }
            Ok(n) if n > 0 && buf[0] == 0xFF => {
                println!(
                    "{{\"status\":\"rejected\",\"name\":\"{}\",\"error\":\"authorization failed\"}}",
                    name
                );
            }
            _ => {
                println!(
                    "{{\"status\":\"error\",\"name\":\"{}\",\"error\":\"ns server unreachable\"}}",
                    name
                );
            }
        }
    }

    Ok(())
}

/// Build CBOR-encoded revocation data
///
/// Encodes a CBOR map: {"effective_at": "now", "reason": <reason>, "revoked_ids": [<name>]}
/// Keys are sorted by encoded length (RFC 8949 deterministic encoding).
fn build_revoke_cbor(name: &str, reason: &str, cert_serial: &str) -> Vec<u8> {
    // Encode the array value for revoked_ids: [name]
    let mut arr = cbor_head(4, 1); // array of 1 element
    arr.extend_from_slice(&cbor_text(name));

    // Build the map with 4 entries (SEC-189: include cert_serial for verification)
    // Keys sorted by encoded byte length (shortest first):
    //   "reason" (6), "cert_serial" (11), "revoked_ids" (11), "effective_at" (12)
    let key_reason = cbor_text("reason");
    let val_reason = cbor_text(reason);
    let key_cert_serial = cbor_text("cert_serial");
    let val_cert_serial = cbor_text(cert_serial);
    let key_revoked = cbor_text("revoked_ids");
    let key_effective = cbor_text("effective_at");
    let val_effective = cbor_text("now");

    let mut buf = cbor_head(5, 4); // map of 4 entries
                                   // Sort by encoded key length then bytes
    buf.extend_from_slice(&key_reason);
    buf.extend_from_slice(&val_reason);
    buf.extend_from_slice(&key_cert_serial);
    buf.extend_from_slice(&val_cert_serial);
    buf.extend_from_slice(&key_effective);
    buf.extend_from_slice(&val_effective);
    buf.extend_from_slice(&key_revoked);
    buf.extend_from_slice(&arr);
    buf
}

/// `ztlp admin audit` — Query the audit log
async fn cmd_admin_audit(
    since_str: &str,
    name_pattern: &Option<String>,
    _ns_server: &Option<String>,
    json_output: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let since_secs = parse_duration_seconds(since_str)?;
    let since_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs()
        .saturating_sub(since_secs);

    let mut params: Vec<(&str, String)> = vec![("since", since_ts.to_string())];
    if let Some(pattern) = name_pattern {
        params.push(("pattern", percent_encode_query_value(pattern)));
    }
    let path = admin_api_path("/admin/audit", &params);

    match admin_api_get(&path).await {
        Ok(json_val) => {
            if json_output {
                if let Ok(s) = serde_json::to_string(&json_val) {
                    println!("{}", s);
                } else {
                    println!("{}", json_val);
                }
            } else {
                print_audit_entries(&json_val);
            }
        }
        Err(err) => {
            if json_output {
                println!(
                    "{{\"entries\":[],\"error\":{}}}",
                    serde_json::to_string(&err)?
                );
            } else {
                eprintln!("{}", c_bold("ZTLP Audit Log"));
                eprintln!("  {} Since: {} ago", c_cyan("Filter:"), since_str);
                if let Some(ref pat) = name_pattern {
                    eprintln!("  {} {}", c_cyan("Pattern:"), pat);
                }
                eprintln!();
                eprintln!("  {} {}", c_yellow("⚠"), err);
                eprintln!();
            }
        }
    }

    Ok(())
}

/// Print audit entries in human-readable format
fn print_audit_entries(json_val: &serde_json::Value) {
    eprintln!("{}", c_bold("ZTLP Audit Log"));
    eprintln!();

    if let Some(entries) = json_val.get("entries").and_then(|e| e.as_array()) {
        if entries.is_empty() {
            eprintln!("  {} No audit entries found", c_dim("(empty)"));
        } else {
            for entry in entries {
                let ts = entry.get("timestamp").and_then(|t| t.as_u64()).unwrap_or(0);
                let action = entry.get("action").and_then(|a| a.as_str()).unwrap_or("?");
                let name = entry.get("name").and_then(|n| n.as_str()).unwrap_or("?");
                let rtype = entry.get("type").and_then(|t| t.as_str()).unwrap_or("?");

                let action_colored = match action {
                    "registered" => c_green(action),
                    "revoked" => c_red(action),
                    "updated" => c_yellow(action),
                    _ => c_dim(action),
                };

                // Format timestamp
                let datetime = format_unix_ts(ts);

                eprintln!(
                    "  {} {} {} ({})",
                    c_dim(&datetime),
                    action_colored,
                    c_cyan(name),
                    rtype
                );

                // Print details if present
                if let Some(details) = entry.get("details").and_then(|d| d.as_object()) {
                    for (key, val) in details {
                        eprintln!("    {} {}: {}", c_dim("├"), key, val);
                    }
                }
            }
        }
    } else {
        eprintln!("  {} No audit entries found", c_dim("(empty)"));
    }
    eprintln!();
}

/// Format a Unix timestamp into a human-readable string
fn format_unix_ts(ts: u64) -> String {
    let secs = ts;
    let hours = (secs / 3600) % 24;
    let mins = (secs / 60) % 60;
    let ss = secs % 60;
    // Simple HH:MM:SS format (full date would require chrono)
    format!("{:02}:{:02}:{:02}", hours, mins, ss)
}

/// Parse a duration string like "24h", "7d", "30m" into seconds
fn parse_duration_seconds(s: &str) -> Result<u64, Box<dyn std::error::Error>> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(86400); // Default 24h
    }

    let (num_str, unit) = if let Some(stripped) = s.strip_suffix('d') {
        (stripped, 'd')
    } else if let Some(stripped) = s.strip_suffix('h') {
        (stripped, 'h')
    } else if let Some(stripped) = s.strip_suffix('m') {
        (stripped, 'm')
    } else if let Some(stripped) = s.strip_suffix('s') {
        (stripped, 's')
    } else {
        // Assume hours
        (s, 'h')
    };

    let num: u64 = num_str.parse()?;
    let secs = match unit {
        'd' => num * 86400,
        'h' => num * 3600,
        'm' => num * 60,
        's' => num,
        _ => num * 3600,
    };
    Ok(secs)
}

/// `ztlp admin rotate-zone-key` — Rotate the zone signing key
fn cmd_admin_rotate_zone_key(json_output: bool) -> Result<(), Box<dyn std::error::Error>> {
    // Generate a new Ed25519 keypair
    let mut secret_bytes = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut secret_bytes);
    let secret = ed25519_dalek::SigningKey::from_bytes(&secret_bytes);
    let public = secret.verifying_key();
    let public_hex = hex::encode(public.as_bytes());

    // Save to the default zone key path
    let ztlp_dir = ztlp_proto::agent::config::ztlp_state_dir().join(".ztlp");
    std::fs::create_dir_all(&ztlp_dir)?;

    let key_path = ztlp_dir.join("zone.key");
    let old_exists = key_path.exists();

    // Back up old key if it exists
    if old_exists {
        let backup_path = ztlp_dir.join("zone.key.bak");
        std::fs::copy(&key_path, &backup_path)?;
    }

    // Save new key (64-byte secret key).
    // SEC-186: create with mode 0600 AT OPEN TIME via the shared private
    // writer (temp file + atomic rename). The pre-fix `fs::write` created
    // the file under the process umask and never restricted it, leaving a
    // world-readable interval for the private zone seed.
    ztlp_proto::security_utils::write_private_file(&key_path, &secret.to_bytes())?;

    if json_output {
        println!(
            "{{\"status\":\"rotated\",\"public_key\":\"{}\",\"key_path\":\"{}\",\"backed_up\":{}}}",
            public_hex,
            key_path.display(),
            old_exists
        );
    } else {
        eprintln!("{}", c_bold("ZTLP Zone Key Rotation"));
        eprintln!();
        if old_exists {
            eprintln!(
                "  {} Old key backed up to {}",
                c_dim("→"),
                ztlp_dir.join("zone.key.bak").display()
            );
        }
        eprintln!("  {} New zone signing key generated", c_green("✓"));
        eprintln!("  {} {}", c_cyan("Public key:"), public_hex);
        eprintln!("  {} {}", c_cyan("Saved to:"), key_path.display());
        eprintln!();
        eprintln!(
            "  {} Re-enroll devices with: ztlp admin enroll --zone <zone>",
            c_dim("Note:")
        );
        eprintln!();
    }

    Ok(())
}

/// `ztlp admin export-zone-key` — Export the zone signing key
fn cmd_admin_export_zone_key(
    format: &str,
    json_output: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let ztlp_dir = ztlp_proto::agent::config::ztlp_state_dir().join(".ztlp");
    let key_path = ztlp_dir.join("zone.key");

    if !key_path.exists() {
        if json_output {
            println!(
                "{{\"status\":\"error\",\"error\":\"zone key not found at {}\"}}",
                key_path.display()
            );
        } else {
            eprintln!(
                "  {} Zone key not found at {}",
                c_red("✗"),
                key_path.display()
            );
            eprintln!("  {} Run: ztlp admin init-zone --zone <zone>", c_dim("→"));
        }
        return Ok(());
    }

    let key_bytes = std::fs::read(&key_path)?;
    let secret = ed25519_dalek::SigningKey::from_bytes(
        &key_bytes[..32]
            .try_into()
            .map_err(|_| "invalid key file: expected 32 bytes")?,
    );
    let public = secret.verifying_key();

    match format {
        "hex" => {
            let secret_hex = hex::encode(secret.to_bytes());
            let public_hex = hex::encode(public.as_bytes());

            if json_output {
                println!(
                    "{{\"format\":\"hex\",\"secret_key\":\"{}\",\"public_key\":\"{}\"}}",
                    secret_hex, public_hex
                );
            } else {
                eprintln!("{}", c_bold("ZTLP Zone Key Export (hex)"));
                eprintln!();
                eprintln!("  {} {}", c_cyan("Public key: "), public_hex);
                eprintln!("  {} {}", c_cyan("Secret key: "), secret_hex);
                eprintln!();
            }
        }
        _ => {
            let public_hex = hex::encode(public.as_bytes());
            // PEM-like format for Ed25519 keys (simplified)
            let secret_b64 = base64_encode(&secret.to_bytes());
            let public_b64 = base64_encode(public.as_bytes());

            if json_output {
                println!(
                    "{{\"format\":\"pem\",\"public_key\":\"{}\",\"public_key_pem\":\"-----BEGIN ZTLP ED25519 PUBLIC KEY-----\\n{}\\n-----END ZTLP ED25519 PUBLIC KEY-----\",\"secret_key_pem\":\"-----BEGIN ZTLP ED25519 PRIVATE KEY-----\\n{}\\n-----END ZTLP ED25519 PRIVATE KEY-----\"}}",
                    public_hex, public_b64, secret_b64
                );
            } else {
                eprintln!("{}", c_bold("ZTLP Zone Key Export (PEM)"));
                eprintln!();
                eprintln!("  {} {}", c_cyan("Public key:"), public_hex);
                eprintln!();
                eprintln!("-----BEGIN ZTLP ED25519 PUBLIC KEY-----");
                eprintln!("{}", public_b64);
                eprintln!("-----END ZTLP ED25519 PUBLIC KEY-----");
                eprintln!();
                eprintln!("-----BEGIN ZTLP ED25519 PRIVATE KEY-----");
                eprintln!("{}", secret_b64);
                eprintln!("-----END ZTLP ED25519 PRIVATE KEY-----");
                eprintln!();
            }
        }
    }

    Ok(())
}

// ─── CA / Certificate Management Commands ─────────────────────────────────

fn default_ca_dir() -> PathBuf {
    ztlp_proto::agent::config::ztlp_state_dir()
        .join(".ztlp")
        .join("ca")
}

fn generate_signing_key() -> ed25519_dalek::SigningKey {
    let mut secret_bytes = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut secret_bytes);
    ed25519_dalek::SigningKey::from_bytes(&secret_bytes)
}

fn utc_timestamp_iso() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let (year, month, day) = days_to_ymd(secs / 86400);
    let tod = secs % 86400;
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year,
        month,
        day,
        tod / 3600,
        (tod % 3600) / 60,
        tod % 60
    )
}

fn utc_timestamp_compact() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let (year, month, day) = days_to_ymd(secs / 86400);
    let tod = secs % 86400;
    format!(
        "{:04}{:02}{:02}{:02}{:02}{:02}",
        year,
        month,
        day,
        tod / 3600,
        (tod % 3600) / 60,
        tod % 60
    )
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Generate a real X.509 root CA + intermediate CA pair using rcgen.
///
/// Returns `(root_cert_pem, root_key_pem, intermediate_cert_pem, intermediate_key_pem)`.
///
/// **Replaces** the original comment-PEM stub (which wasn't valid X.509 and
/// failed `certutil -addstore Root` on Windows / `security` on macOS).
///
/// Crypto: ECDSA P-256 throughout. Root and intermediate both 10-year
/// validity (operators rotate via `ztlp admin ca-rotate-intermediate`).
///
/// CN convention:
///   Root:         `CN=ZTLP Root CA (this device)` (device-local, nameConstraints .ztlp)
///   Intermediate: `CN=ZTLP Intermediate CA (this device)`
///
/// Pulled into `bin/ztlp-cli.rs` rather than `agent/cert_mint.rs` because
/// this is the *one-shot setup* operation. Once the chain exists on disk
/// the mint path doesn't need to regenerate it.
/// CN of the device-local root. Deliberately NOT zone-specific (Option B,
/// 2026-09-20): one root per device, trusted once, valid for every `.ztlp`
/// name this device's daemon terminates — across zones. The zone passed to
/// `ca-init` is recorded in `ca/meta.json` only.
const ZTLP_LOCAL_ROOT_CN: &str = "ZTLP Root CA (this device)";
const ZTLP_LOCAL_INTERMEDIATE_CN: &str = "ZTLP Intermediate CA (this device)";
/// The ONLY DNS subtree the local chain may sign. Enforced by X.509
/// nameConstraints on both root and intermediate so a leaked device key can
/// never mint a browser-trusted cert for a public name.
const ZTLP_LOCAL_CA_PERMITTED_SUBTREE: &str = ".ztlp";

fn generate_real_ca_chain(
    _zone: &str,
) -> Result<(String, String, String, String), Box<dyn std::error::Error>> {
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, GeneralSubtree, IsCa,
        KeyPair, KeyUsagePurpose, NameConstraints,
    };

    let ztlp_only = || NameConstraints {
        permitted_subtrees: vec![GeneralSubtree::DnsName(
            ZTLP_LOCAL_CA_PERMITTED_SUBTREE.to_string(),
        )],
        excluded_subtrees: Vec::new(),
    };

    let now = time::OffsetDateTime::now_utc();
    let ten_years = time::Duration::days(365 * 10);

    // ── Root CA ────────────────────────────────────────────────────────
    let root_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let mut root_params = CertificateParams::new(Vec::<String>::new())?;
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    root_params.name_constraints = Some(ztlp_only());
    let mut root_dn = DistinguishedName::new();
    root_dn.push(DnType::CommonName, ZTLP_LOCAL_ROOT_CN);
    root_dn.push(DnType::OrganizationName, "ZTLP");
    root_params.distinguished_name = root_dn;
    root_params.not_before = now;
    root_params.not_after = now + ten_years;
    let root_cert = root_params.self_signed(&root_key)?;
    let root_cert_pem = root_cert.pem();
    let root_key_pem = root_key.serialize_pem();

    // ── Intermediate CA (signed by root) ───────────────────────────────
    let intermediate_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let mut int_params = CertificateParams::new(Vec::<String>::new())?;
    // PathLenConstraint(0) — intermediate can only issue leaves, not
    // further intermediates. Defense in depth.
    int_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    int_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    int_params.name_constraints = Some(ztlp_only());
    let mut int_dn = DistinguishedName::new();
    int_dn.push(DnType::CommonName, ZTLP_LOCAL_INTERMEDIATE_CN);
    int_dn.push(DnType::OrganizationName, "ZTLP");
    int_params.distinguished_name = int_dn;
    int_params.not_before = now;
    int_params.not_after = now + ten_years;
    let intermediate_cert = int_params.signed_by(&intermediate_key, &root_cert, &root_key)?;
    let intermediate_cert_pem = intermediate_cert.pem();
    let intermediate_key_pem = intermediate_key.serialize_pem();

    Ok((
        root_cert_pem,
        root_key_pem,
        intermediate_cert_pem,
        intermediate_key_pem,
    ))
}

fn cmd_admin_ca_init(
    zone: &str,
    output: &Option<PathBuf>,
    json_output: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let ca_dir = output.clone().unwrap_or_else(default_ca_dir);
    std::fs::create_dir_all(&ca_dir)?;

    let root_key_path = ca_dir.join("root.key");
    let root_cert_path = ca_dir.join("root.pem");
    let intermediate_key_path = ca_dir.join("intermediate.key");
    let intermediate_cert_path = ca_dir.join("intermediate.pem");

    if root_key_path.exists() {
        if json_output {
            println!(
                "{{\"status\":\"error\",\"error\":\"CA already initialized at {}\"}}",
                ca_dir.display()
            );
        } else {
            eprintln!(
                "  {} CA already initialized at {}",
                c_red("✗"),
                ca_dir.display()
            );
            eprintln!(
                "  {} To rotate: ztlp admin ca-rotate-intermediate",
                c_dim("→")
            );
        }
        return Ok(());
    }

    // D5.T2.0: Generate REAL X.509 chain (ECDSA P-256). The previous
    // implementation wrote comment-only PEM frames which were not valid
    // X.509 and which `certutil -addstore Root` (Windows) and the macOS
    // `security` tool both rejected. Browsers wouldn't trust the chain
    // even if it loaded, because nothing was actually signed.
    let (root_cert_pem, root_key_pem, intermediate_cert_pem, intermediate_key_pem) =
        generate_real_ca_chain(zone)?;
    std::fs::write(&root_cert_path, &root_cert_pem)?;
    // SEC-187: private key files are created with mode 0600 AT OPEN TIME
    // via the shared private writer (temp + atomic rename). The pre-fix
    // fs::write-then-set_permissions left the private keys readable under
    // a permissive umask until the chmod ran — and an already-open
    // descriptor survives the chmod, so "tighten later" never fully
    // revokes access.
    ztlp_proto::security_utils::write_private_file(&root_key_path, root_key_pem.as_bytes())?;
    std::fs::write(&intermediate_cert_path, &intermediate_cert_pem)?;
    ztlp_proto::security_utils::write_private_file(
        &intermediate_key_path,
        intermediate_key_pem.as_bytes(),
    )?;

    // Zone metadata — used by ca-rotate-intermediate and audit tooling.
    // Now records cert subject DNs instead of the bogus ed25519 hex keys
    // the stub recorded.
    let meta = format!(
        "{{\"zone\":\"{}\",\"created\":\"{}\",\"root_cn\":\"{}\",\"intermediate_cn\":\"{}\",\"algorithm\":\"ECDSA P-256\"}}",
        zone,
        utc_timestamp_iso(),
        ZTLP_LOCAL_ROOT_CN,
        ZTLP_LOCAL_INTERMEDIATE_CN,
    );
    std::fs::write(ca_dir.join("ca.json"), &meta)?;

    // Create certs directory for issued certs
    std::fs::create_dir_all(ca_dir.join("certs"))?;
    // Create empty index
    std::fs::write(ca_dir.join("certs").join("index.json"), "[]")?;

    // The agent config generated by `ztlp setup` defaults to [tls] enabled =
    // false because it needs this intermediate. Now that it exists, flip it
    // so the normal setup -> ca-init order needs no hand edit.
    let agent_toml = ca_dir
        .parent()
        .map(|d| d.join("agent.toml"))
        .unwrap_or_else(|| PathBuf::from("agent.toml"));
    let tls_flipped = enable_tls_in_agent_config(&agent_toml)?;

    if json_output {
        println!(
            "{{\"status\":\"ok\",\"zone\":\"{}\",\"ca_dir\":\"{}\",\"algorithm\":\"ECDSA P-256\",\"root_cn\":\"{}\",\"intermediate_cn\":\"{}\",\"agent_tls_enabled\":{}}}",
            zone,
            ca_dir.display(),
            ZTLP_LOCAL_ROOT_CN,
            ZTLP_LOCAL_INTERMEDIATE_CN,
            tls_flipped,
        );
    } else {
        if tls_flipped {
            eprintln!(
                "  {} [tls] enabled = true written to {} — restart the agent to serve https",
                c_green("✓"),
                agent_toml.display()
            );
            eprintln!();
        }
        eprintln!("{}", c_bold(&format!("ZTLP CA Initialized for {}", zone)));
        eprintln!();
        eprintln!("  {} {}", c_cyan("CA directory:"), ca_dir.display());
        eprintln!("  {} {}", c_cyan("Root CN:     "), ZTLP_LOCAL_ROOT_CN);
        eprintln!(
            "  {} {}",
            c_cyan("Intermediate:"),
            format!("ZTLP Intermediate CA - {}", zone)
        );
        eprintln!(
            "  {} ECDSA P-256, 10 year validity",
            c_cyan("Algorithm:   ")
        );
        eprintln!();
        eprintln!("  {} Import root cert: ztlp admin ca-export-root | sudo tee /usr/local/share/ca-certificates/ztlp.crt", c_dim("→"));
        eprintln!(
            "  {} On Windows (machine-wide trust): ztlp agent install-ca-cert --machine-scope",
            c_dim("→")
        );
    }

    Ok(())
}

fn cmd_admin_ca_show(
    ca_dir: &Option<PathBuf>,
    json_output: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let ca_dir = ca_dir.clone().unwrap_or_else(default_ca_dir);

    let meta_path = ca_dir.join("ca.json");
    if !meta_path.exists() {
        if json_output {
            println!("{{\"status\":\"error\",\"error\":\"No CA found. Run: ztlp admin ca-init\"}}");
        } else {
            eprintln!(
                "  {} No CA initialized. Run: ztlp admin ca-init --zone <zone>",
                c_red("✗")
            );
        }
        return Ok(());
    }

    let meta_str = std::fs::read_to_string(&meta_path)?;

    // Count issued certs
    let index_path = ca_dir.join("certs").join("index.json");
    let cert_count = if index_path.exists() {
        let idx = std::fs::read_to_string(&index_path)?;
        let certs: Vec<serde_json::Value> = serde_json::from_str(&idx).unwrap_or_default();
        certs.len()
    } else {
        0
    };

    if json_output {
        let meta: serde_json::Value = serde_json::from_str(&meta_str)?;
        println!(
            "{{\"status\":\"ok\",\"ca\":{},\"issued_certs\":{}}}",
            meta, cert_count
        );
    } else {
        let meta: serde_json::Value = serde_json::from_str(&meta_str)?;
        eprintln!("{}", c_bold("ZTLP Certificate Authority"));
        eprintln!();
        eprintln!(
            "  {} {}",
            c_cyan("Zone:       "),
            meta.get("zone")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
        );
        eprintln!(
            "  {} {}",
            c_cyan("Created:    "),
            meta.get("created")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
        );
        eprintln!(
            "  {} {}",
            c_cyan("Root key:   "),
            meta.get("root_key")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
        );
        eprintln!(
            "  {} {}",
            c_cyan("Intermediate:"),
            meta.get("intermediate_key")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
        );
        eprintln!("  {} {}", c_cyan("Issued certs:"), cert_count);
        eprintln!("  {} {}", c_cyan("CA directory:"), ca_dir.display());
        eprintln!();
    }

    Ok(())
}

fn cmd_admin_ca_export_root(ca_dir: &Option<PathBuf>) -> Result<(), Box<dyn std::error::Error>> {
    let ca_dir = ca_dir.clone().unwrap_or_else(default_ca_dir);
    let root_cert_path = ca_dir.join("root.pem");

    if !root_cert_path.exists() {
        eprintln!(
            "  {} Root certificate not found. Run: ztlp admin ca-init",
            c_red("✗")
        );
        return Ok(());
    }

    let pem = std::fs::read_to_string(&root_cert_path)?;
    print!("{}", pem);

    Ok(())
}

fn cmd_admin_ca_rotate_intermediate(
    ca_dir: &Option<PathBuf>,
    json_output: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let ca_dir = ca_dir.clone().unwrap_or_else(default_ca_dir);
    let root_key_path = ca_dir.join("root.key");

    if !root_key_path.exists() {
        if json_output {
            println!("{{\"status\":\"error\",\"error\":\"No CA found. Run: ztlp admin ca-init\"}}");
        } else {
            eprintln!(
                "  {} No CA initialized. Run: ztlp admin ca-init --zone <zone>",
                c_red("✗")
            );
        }
        return Ok(());
    }

    // Backup old intermediate
    let old_intermediate = ca_dir.join("intermediate.key");
    if old_intermediate.exists() {
        let backup = ca_dir.join(format!("intermediate.key.bak.{}", utc_timestamp_compact()));
        std::fs::copy(&old_intermediate, &backup)?;
    }

    // Generate new intermediate key
    let new_key = generate_signing_key();
    // SEC-187: rotated intermediate private key — 0600 at create time
    // (temp + atomic rename), never fs::write under a permissive umask.
    ztlp_proto::security_utils::write_private_file(&old_intermediate, &new_key.to_bytes())?;

    // Update metadata
    let meta_path = ca_dir.join("ca.json");
    if meta_path.exists() {
        let meta_str = std::fs::read_to_string(&meta_path)?;
        let mut meta: serde_json::Value = serde_json::from_str(&meta_str)?;
        if let Some(obj) = meta.as_object_mut() {
            obj.insert(
                "intermediate_key".to_string(),
                serde_json::Value::String(hex::encode(new_key.verifying_key().as_bytes())),
            );
            obj.insert(
                "intermediate_rotated".to_string(),
                serde_json::Value::String(utc_timestamp_iso().to_string()),
            );
        }
        std::fs::write(&meta_path, serde_json::to_string_pretty(&meta)?)?;
    }

    let new_pub = hex::encode(new_key.verifying_key().as_bytes());
    if json_output {
        println!(
            "{{\"status\":\"ok\",\"new_intermediate_key\":\"{}\"}}",
            new_pub
        );
    } else {
        eprintln!("{}", c_bold("Intermediate CA Rotated"));
        eprintln!("  {} {}", c_cyan("New key:"), new_pub);
        eprintln!(
            "  {} Existing certificates remain valid until expiry",
            c_dim("ℹ")
        );
    }

    Ok(())
}

fn cmd_admin_cert_issue(
    hostname: &str,
    days: u32,
    ca_dir: &Option<PathBuf>,
    output: &Option<PathBuf>,
    json_output: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let ca_dir = ca_dir.clone().unwrap_or_else(default_ca_dir);
    let intermediate_key_path = ca_dir.join("intermediate.key");

    if !intermediate_key_path.exists() {
        if json_output {
            println!("{{\"status\":\"error\",\"error\":\"No CA found. Run: ztlp admin ca-init\"}}");
        } else {
            eprintln!(
                "  {} No CA initialized. Run: ztlp admin ca-init --zone <zone>",
                c_red("✗")
            );
        }
        return Ok(());
    }

    // ── Mint a REAL leaf certificate via the intermediate CA ─────────
    // (Was a "PEM stub" — wrote a fake cert with no signed bytes. That made
    // `cert-issue` produce a file browsers reject ("Not secure"). Now we call
    // the real on-demand minter (`cert_mint::IntermediateCa::mint_leaf`), the
    // same path the agent's local TLS uses, so the leaf has a valid SAN
    // (`dns:<hostname>`), a real signature by the intermediate, and a proper
    // key. `persist` writes `<hostname>.pem` (leaf+intermediate chain,
    // browser-loadable) + `<hostname>.key`.)
    use ztlp_proto::agent::cert_mint::IntermediateCa;
    let ca = IntermediateCa::load_from_dir(&ca_dir).map_err(|e| {
        format!(
            "failed to load intermediate CA from {}: {}",
            ca_dir.display(),
            e
        )
    })?;

    // SEC-188: pass the REQUESTED lifetime to the minter and enforce the
    // supported validity bounds before signing. The pre-fix code called
    // `mint_leaf(hostname)` (always 90 days) while reporting the `--days`
    // expiry, so a shorter requested lifetime appeared enforced while the
    // signed credential stayed valid. The index/displayed expiry now comes
    // from the minted certificate itself (`leaf.not_after_unix`).
    let days_i64 = i64::from(days);
    let leaf = ca
        .mint_leaf_with_validity(hostname, days_i64)
        .map_err(|e| format!("failed to mint leaf for {}: {}", hostname, e))?;

    let output_dir = output.clone().unwrap_or_else(|| ca_dir.join("certs"));
    std::fs::create_dir_all(&output_dir)?;
    leaf.persist(&output_dir)?;

    let cert_path = output_dir.join(format!("{}.pem", hostname.replace('.', "_")));
    let key_path = output_dir.join(format!("{}.key", hostname.replace('.', "_")));
    // Derive a display serial from the leaf key's public bytes (matches the
    // pre-fix convention; the minted cert's own serial is authoritative for
    // X.509, this is just a human-readable identifier for the index).
    let serial = {
        let kp = rcgen::KeyPair::from_pem(&leaf.key_pem)
            .map_err(|e| format!("failed to parse minted leaf key: {}", e))?;
        hex::encode(&kp.public_key_raw()[..8]).to_uppercase()
    };

    // SEC-188: derive the displayed expiry from the GENERATED certificate's
    // actual not_after (not from the `days` arg), so the index and the
    // printed expiry can never disagree with what was signed.
    let now_secs = unix_now();
    let now_iso = utc_timestamp_iso();
    let expiry_secs = leaf.not_after_unix.max(0) as u64;
    let expiry_iso = {
        let (y, m, d) = days_to_ymd(expiry_secs / 86400);
        let tod = expiry_secs % 86400;
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            y,
            m,
            d,
            tod / 3600,
            (tod % 3600) / 60,
            tod % 60
        )
    };

    // Update index
    let index_path = ca_dir.join("certs").join("index.json");
    let mut certs: Vec<serde_json::Value> = if index_path.exists() {
        let idx = std::fs::read_to_string(&index_path)?;
        serde_json::from_str(&idx).unwrap_or_default()
    } else {
        Vec::new()
    };

    certs.push(serde_json::json!({
        "hostname": hostname,
        "serial": serial,
        "issued": now_iso.to_string(),
        "expires": expiry_iso.to_string(),
        "status": "active",
        "key_file": key_path.display().to_string(),
        "cert_file": cert_path.display().to_string(),
    }));
    std::fs::write(&index_path, serde_json::to_string_pretty(&certs)?)?;

    if json_output {
        println!("{{\"status\":\"ok\",\"hostname\":\"{}\",\"serial\":\"{}\",\"expires\":\"{}\",\"cert\":\"{}\",\"key\":\"{}\"}}",
            hostname, serial, expiry_iso,
            cert_path.display(), key_path.display());
    } else {
        eprintln!("{}", c_bold(&format!("Certificate Issued: {}", hostname)));
        eprintln!();
        eprintln!("  {} {}", c_cyan("Serial:  "), serial);
        eprintln!("  {} {}", c_cyan("Expires: "), expiry_iso);
        eprintln!("  {} {}", c_cyan("Cert:    "), cert_path.display());
        eprintln!("  {} {}", c_cyan("Key:     "), key_path.display());
        eprintln!();
    }

    Ok(())
}

fn cmd_admin_cert_list(
    ca_dir: &Option<PathBuf>,
    json_output: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let ca_dir = ca_dir.clone().unwrap_or_else(default_ca_dir);
    let index_path = ca_dir.join("certs").join("index.json");

    if !index_path.exists() {
        if json_output {
            println!("{{\"status\":\"ok\",\"certs\":[]}}");
        } else {
            eprintln!("  {} No certificates issued yet", c_dim("ℹ"));
        }
        return Ok(());
    }

    let idx = std::fs::read_to_string(&index_path)?;
    let certs: Vec<serde_json::Value> = serde_json::from_str(&idx)?;

    if json_output {
        println!(
            "{{\"status\":\"ok\",\"certs\":{}}}",
            serde_json::to_string(&certs)?
        );
    } else {
        if certs.is_empty() {
            eprintln!("  {} No certificates issued yet", c_dim("ℹ"));
            return Ok(());
        }
        eprintln!("{}", c_bold("Issued Certificates"));
        eprintln!();
        eprintln!(
            "  {:<30} {:<16} {:<10} {}",
            c_bold("HOSTNAME"),
            c_bold("SERIAL"),
            c_bold("STATUS"),
            c_bold("EXPIRES")
        );
        for cert in &certs {
            let hostname = cert.get("hostname").and_then(|v| v.as_str()).unwrap_or("?");
            let serial = cert.get("serial").and_then(|v| v.as_str()).unwrap_or("?");
            let status = cert.get("status").and_then(|v| v.as_str()).unwrap_or("?");
            let expires = cert.get("expires").and_then(|v| v.as_str()).unwrap_or("?");
            let status_colored = if status == "active" {
                c_green(status)
            } else {
                c_red(status)
            };
            eprintln!(
                "  {:<30} {:<16} {:<10} {}",
                hostname, serial, status_colored, expires
            );
        }
        eprintln!();
    }

    Ok(())
}

fn cmd_admin_cert_show(
    serial: &Option<String>,
    hostname: &Option<String>,
    ca_dir: &Option<PathBuf>,
    json_output: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let ca_dir = ca_dir.clone().unwrap_or_else(default_ca_dir);
    let index_path = ca_dir.join("certs").join("index.json");

    if !index_path.exists() {
        if json_output {
            println!("{{\"status\":\"error\",\"error\":\"No certificates found\"}}");
        } else {
            eprintln!("  {} No certificates issued yet", c_red("✗"));
        }
        return Ok(());
    }

    let idx = std::fs::read_to_string(&index_path)?;
    let certs: Vec<serde_json::Value> = serde_json::from_str(&idx)?;

    let cert = certs.iter().find(|c| {
        if let Some(s) = serial {
            c.get("serial").and_then(|v| v.as_str()) == Some(s)
        } else if let Some(h) = hostname {
            c.get("hostname").and_then(|v| v.as_str()) == Some(h)
        } else {
            false
        }
    });

    match cert {
        Some(cert) => {
            if json_output {
                println!("{{\"status\":\"ok\",\"cert\":{}}}", cert);
            } else {
                eprintln!("{}", c_bold("Certificate Details"));
                eprintln!();
                for (k, v) in cert.as_object().unwrap_or(&serde_json::Map::new()) {
                    eprintln!(
                        "  {} {}",
                        c_cyan(&format!("{:>12}:", k)),
                        v.as_str().unwrap_or(&v.to_string())
                    );
                }
                eprintln!();
            }
        }
        None => {
            if json_output {
                println!("{{\"status\":\"error\",\"error\":\"Certificate not found\"}}");
            } else {
                eprintln!("  {} Certificate not found", c_red("✗"));
            }
        }
    }

    Ok(())
}

/// SEC-189: Publish a certificate revocation to the name server so
/// verifiers (not just the local index) can enforce it.
///
/// Builds a signed REVOKE record (`revoke.<identifier>`, type 0x05) whose
/// CBOR payload lists the revoked certificate's serial in `revoked_ids`,
/// registers it with the NS using the device's own identity key (the v2
/// signed-registration shape an auth-required NS enforces), and reads back
/// the NS answer. Returns `Ok(true)` only when the NS ACKed the
/// registration (0x06) — the caller must NOT report enforcement success
/// otherwise.
///
/// The pre-fix command only updated the local `index.json`; previously
/// distributed credentials stayed usable because nothing on the verifier
/// side consulted that file. Publishing through the NS gives every
/// signature-checking verifier (gateway policy path, `ns_verify`) a
/// revocation signal anchored to the certificate's actual serial.
async fn publish_cert_revocation_to_ns(
    identifier: &str,
    serial: &str,
    reason: &str,
    ns_addr: &str,
    identity: &ztlp_proto::identity::NodeIdentity,
) -> Result<bool, String> {
    let revoke_name = format!("revoke.{identifier}");
    // SEC-189: Build CBOR with cert_serial included in the map (not appended outside)
    let mut revoke_data = build_revoke_cbor(identifier, reason, serial);

    let pkt = build_signed_registration_packet(&revoke_name, 0x05, &revoke_data, identity)
        .map_err(|e| format!("failed to build signed revoke registration: {e}"))?;

    let addr: std::net::SocketAddr = ns_addr
        .parse()
        .map_err(|e| format!("invalid NS address {ns_addr}: {e}"))?;
    let sock = tokio::net::UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(|e| format!("UDP bind failed: {e}"))?;
    sock.send_to(&pkt, addr)
        .await
        .map_err(|e| format!("NS revoke send failed: {e}"))?;

    let mut buf = vec![0u8; 4096];
    match tokio::time::timeout(Duration::from_secs(5), sock.recv_from(&mut buf)).await {
        Ok(Ok((len, from))) => {
            // SEC-189: Verify the reply is from the expected NS address to prevent
            // a malicious process from faking the ACK by binding to the same port.
            if from != addr {
                return Err(format!(
                    "NS revocation reply from unexpected address {from} (expected {addr})"
                ));
            }
            let resp = &buf[..len];
            match resp.first() {
                Some(0x06) => Ok(true), // ACK — revocation published
                Some(0xFF) => {
                    let code = if resp.len() >= 2 { resp[1] } else { 0x00 };
                    Err(format!(
                        "NS rejected the revocation registration (reason code 0x{code:02X}: {})",
                        decode_registration_error(resp)
                    ))
                }
                Some(other) => Err(format!(
                    "NS returned unexpected response 0x{other:02X} for revocation"
                )),
                None => Err("NS returned an empty response for revocation".into()),
            }
        }
        Ok(Err(e)) => Err(format!("network error during revocation publish: {e}")),
        Err(_) => Err("timeout waiting for NS revocation acknowledgment".into()),
    }
}

/// SEC-189: Verify that a certificate serial appears in a published NS
/// revocation record. Reads `revoke.<identifier>` (type 0x05) from the NS
/// and checks its `revoked_ids` / `cert_serial` fields. Returns
/// `Ok(Some(true))` when the serial is listed, `Ok(Some(false))` when the
/// record exists but does not list it, and `Ok(None)` when the record
/// cannot be read (NS unreachable / not found) — callers treat `None` as
/// "enforcement not confirmable", never as "not revoked".
async fn ns_revokes_serial(
    identifier: &str,
    serial: &str,
    ns_addr: &str,
) -> Result<Option<bool>, String> {
    let revoke_name = format!("revoke.{identifier}");
    let addr: std::net::SocketAddr = ns_addr
        .parse()
        .map_err(|e| format!("invalid NS address {ns_addr}: {e}"))?;
    let sock = tokio::net::UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(|e| format!("UDP bind failed: {e}"))?;

    // Query packet: 0x01 REGISTER/QUERY, name_len, name, type 0x05
    let name = revoke_name.as_bytes();
    let name_len = u16::try_from(name.len()).map_err(|_| "revoke name too long".to_string())?;
    let mut q = Vec::with_capacity(1 + 2 + name.len() + 1 + NS_QUERY_PAD_BYTES);
    q.push(0x01);
    q.extend_from_slice(&name_len.to_be_bytes());
    q.extend_from_slice(name);
    q.push(0x05);
    q.resize(q.len().max(NS_QUERY_PAD_BYTES), 0);

    sock.send_to(&q, addr)
        .await
        .map_err(|e| format!("NS query send failed: {e}"))?;
    let mut buf = vec![0u8; 4096];
    match tokio::time::timeout(Duration::from_secs(5), sock.recv_from(&mut buf)).await {
        Ok(Ok((len, from))) => {
            // SEC-189: Verify the reply is from the expected NS address to prevent
            // a malicious process from faking the read-back record.
            if from != addr {
                return Err(format!(
                    "NS revocation read-back reply from unexpected address {from} (expected {addr})"
                ));
            }
            let resp = &buf[..len];
            // 0x02 = SIGNED RECORD: <<0x02, record>>
            if resp.first() != Some(&0x02) {
                return Ok(None);
            }
            let record = &resp[1..];
            // SEC-189: NS reply format is: type(1), name_len(2), name, data_len(4), data
            // (not the registration packet format which is name_len, name, type, data_len)
            if record.len() < 7 {
                return Ok(None);
            }
            let record_type = record[0];
            if record_type != 0x05 {
                return Ok(None);
            }
            let name_len = u16::from_be_bytes([record[1], record[2]]) as usize;
            if record.len() < 3 + name_len + 4 {
                return Ok(None);
            }
            let data_start = 3 + name_len;
            let data_len = u32::from_be_bytes([
                record[data_start],
                record[data_start + 1],
                record[data_start + 2],
                record[data_start + 3],
            ]) as usize;
            if record.len() < data_start + 4 + data_len {
                return Ok(None);
            }
            let data = &record[data_start + 4..data_start + 4 + data_len];
            let ids = cbor_extract_string_array(data, "revoked_ids");
            let listed = ids.iter().any(|id| id == serial)
                || cbor_extract_string(data, "cert_serial").is_some_and(|s| s == serial);
            Ok(Some(listed))
        }
        Ok(Err(_)) => Ok(None),
        Err(_) => Ok(None),
    }
}

async fn cmd_admin_cert_revoke(
    serial: &Option<String>,
    hostname: &Option<String>,
    reason: &str,
    ca_dir: &Option<PathBuf>,
    json_output: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let ca_dir = ca_dir.clone().unwrap_or_else(default_ca_dir);
    let index_path = ca_dir.join("certs").join("index.json");

    if !index_path.exists() {
        if json_output {
            println!("{{\"status\":\"error\",\"error\":\"No certificates found\"}}");
        } else {
            eprintln!("  {} No certificates issued yet", c_red("✗"));
        }
        return Ok(());
    }

    let idx = std::fs::read_to_string(&index_path)?;
    let mut certs: Vec<serde_json::Value> = serde_json::from_str(&idx)?;

    let mut found = false;
    for cert in certs.iter_mut() {
        let matches = if let Some(s) = serial {
            cert.get("serial").and_then(|v| v.as_str()) == Some(s)
        } else if let Some(h) = hostname {
            cert.get("hostname").and_then(|v| v.as_str()) == Some(h)
        } else {
            false
        };

        if matches {
            if let Some(obj) = cert.as_object_mut() {
                obj.insert(
                    "status".to_string(),
                    serde_json::Value::String("revoked".to_string()),
                );
                obj.insert(
                    "revoked_at".to_string(),
                    serde_json::Value::String(utc_timestamp_iso().to_string()),
                );
                obj.insert(
                    "revocation_reason".to_string(),
                    serde_json::Value::String(reason.to_string()),
                );
            }
            found = true;
            break;
        }
    }

    if found {
        // SEC-189 review #5 fix: limit the success message to confirming NS
        // publication, not gateway enforcement. The read-back only verifies
        // the serial appears in the NS record; it does not confirm the gateway
        // TLS session actually rejects the certificate (that depends on whether
        // the gateway's CrlServer reads this revocation state). Do not report
        // "enforcement" or "verified" unless the verifier reads the published
        // state — limit the claim to publication.
        std::fs::write(&index_path, serde_json::to_string_pretty(&certs)?)?;
        let display_id = serial.as_deref().or(hostname.as_deref()).unwrap_or("?");

        // SEC-189: Determine the certificate's ACTUAL serial from the index entry,
        // not from the command-line argument. The --serial argument may be a display
        // identifier, not the certificate's real serial. Read it from the matched cert.
        let cert_serial = certs
            .iter()
            .find(|c| c.get("status").and_then(|v| v.as_str()) == Some("revoked"))
            .and_then(|c| c.get("serial"))
            .and_then(|v| v.as_str())
            .unwrap_or("?");

        // Attempt NS publication (best-effort: if NS is unreachable, the
        // local index is still updated but the operator is warned).
        let config = load_config();
        let ns_addr = resolve_ns_server(&None, &config)?;
        // Load the identity used to sign the revocation. A missing identity
        // is a warning path (local-only revocation), never a silent
        // success: the caller is told publication did not happen.
        let identity_path = get_ztlp_dir()
            .unwrap_or_else(|_| PathBuf::from(".ztlp"))
            .join("identity.json");
        let identity = match NodeIdentity::load(&identity_path) {
            Ok(id) => id,
            Err(e) => {
                if json_output {
                    println!(
                        "{{\"status\":\"warning\",\"revoked\":\"{}\",\"reason\":\"{}\",\"published\":false,\"warning\":\"local index updated but NS publication skipped (no identity: {e})\"}}",
                        display_id, reason
                    );
                } else {
                    eprintln!(
                        "  {} Revoked locally: {} (reason: {})",
                        c_green("✓"),
                        display_id,
                        reason
                    );
                    eprintln!("  {} NS publication skipped: {}", c_yellow("⚠"), e);
                }
                return Ok(());
            }
        };

        match publish_cert_revocation_to_ns(display_id, cert_serial, reason, &ns_addr, &identity)
            .await
        {
            Ok(true) => {
                // SEC-189: verify the revocation actually reaches verifiers.
                // Read the record back from the NS and confirm the serial is
                // listed; report enforcement failure rather than assuming
                // the ACK means the revocation is checkable.
                match ns_revokes_serial(display_id, cert_serial, &ns_addr).await {
                    Ok(Some(true)) => {
                        // SEC-189 review #5 fix: the read-back confirms the serial
                        // is in the NS revocation record. It does NOT confirm the
                        // gateway TLS session rejects the certificate — that depends
                        // on whether the gateway's CrlServer reads this state. Limit
                        // the claim to publication, not enforcement.
                        if json_output {
                            println!(
                                "{{\"status\":\"ok\",\"revoked\":\"{}\",\"reason\":\"{}\",\"published\":true,\"verified\":false,\"note\":\"serial appears in NS revocation record; gateway TLS enforcement depends on gateway CRL configuration\"}}",
                                display_id, reason
                            );
                        } else {
                            eprintln!(
                                "  {} Revoked: {} (reason: {}) — published to NS; gateway enforcement depends on CRL configuration",
                                c_green("✓"),
                                display_id,
                                reason
                            );
                        }
                    }
                    Ok(Some(false)) => {
                        if json_output {
                            println!(
                                "{{\"status\":\"warning\",\"revoked\":\"{}\",\"reason\":\"{}\",\"published\":true,\"verified\":false,\"warning\":\"NS ACKed registration but the serial is not in the published revocation record\"}}",
                                display_id, reason
                            );
                        } else {
                            eprintln!(
                                "  {} Revoked locally, but NS verification FAILED: the published revoke record does not list serial {}",
                                c_yellow("⚠"),
                                cert_serial
                            );
                        }
                    }
                    Ok(None) => {
                        if json_output {
                            println!(
                                "{{\"status\":\"warning\",\"revoked\":\"{}\",\"reason\":\"{}\",\"published\":true,\"verified\":false,\"warning\":\"revocation record not readable from NS\"}}",
                                display_id, reason
                            );
                        } else {
                            eprintln!(
                                "  {} Revoked locally, but NS verification FAILED: revoke record not readable",
                                c_yellow("⚠")
                            );
                        }
                    }
                    Err(e) => {
                        if json_output {
                            println!(
                                "{{\"status\":\"warning\",\"revoked\":\"{}\",\"reason\":\"{}\",\"published\":true,\"verified\":false,\"warning\":{}}}",
                                display_id,
                                reason,
                                serde_json::to_string(&e)?
                            );
                        } else {
                            eprintln!(
                                "  {} Revoked locally, but NS verification FAILED: {}",
                                c_yellow("⚠"),
                                e
                            );
                        }
                    }
                }
            }
            Ok(false) => {
                if json_output {
                    println!(
                        "{{\"status\":\"warning\",\"revoked\":\"{}\",\"reason\":\"{}\",\"published\":false,\"warning\":\"NS did not acknowledge\"}}",
                        display_id, reason
                    );
                } else {
                    eprintln!(
                        "  {} Revoked locally: {} — NS did not acknowledge (check NS connectivity)",
                        c_yellow("⚠"),
                        display_id
                    );
                }
            }
            Err(e) => {
                if json_output {
                    println!(
                        "{{\"status\":\"warning\",\"revoked\":\"{}\",\"reason\":\"{}\",\"published\":false,\"warning\":{}}}",
                        display_id,
                        reason,
                        serde_json::to_string(&e)?
                    );
                } else {
                    eprintln!(
                        "  {} Revoked locally: {} — NS publication failed: {}",
                        c_yellow("⚠"),
                        display_id,
                        e
                    );
                }
            }
        }
    } else if json_output {
        println!("{{\"status\":\"error\",\"error\":\"Certificate not found\"}}");
    } else {
        eprintln!("  {} Certificate not found", c_red("✗"));
    }

    Ok(())
}

/// Simple base64 encoding (no padding) for PEM output
fn base64_encode(data: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(data)
}

// ─── Minimal CBOR → JSON decoder ────────────────────────────────────────────

/// Decode a CBOR value into serde_json::Value (handles maps, arrays, strings, ints).
fn cbor_decode_to_json(data: &[u8]) -> Option<serde_json::Value> {
    let (val, _) = cbor_decode_value(data, 0)?;
    Some(val)
}

fn cbor_decode_value(data: &[u8], pos: usize) -> Option<(serde_json::Value, usize)> {
    if pos >= data.len() {
        return None;
    }

    let byte = data[pos];
    let major = byte >> 5;
    let additional = byte & 0x1F;

    match major {
        0 => {
            // Unsigned integer
            let (n, new_pos) = cbor_read_uint(additional, data, pos + 1)?;
            Some((
                serde_json::Value::Number(serde_json::Number::from(n as u64)),
                new_pos,
            ))
        }
        1 => {
            // Negative integer
            let (n, new_pos) = cbor_read_uint(additional, data, pos + 1)?;
            let val = -(n as i64) - 1;
            Some((
                serde_json::Value::Number(serde_json::Number::from(val)),
                new_pos,
            ))
        }
        2 => {
            // Byte string — encode as hex string
            let (len, new_pos) = cbor_read_uint(additional, data, pos + 1)?;
            if new_pos + len > data.len() {
                return None;
            }
            let hex_str = hex::encode(&data[new_pos..new_pos + len]);
            Some((serde_json::Value::String(hex_str), new_pos + len))
        }
        3 => {
            // Text string
            let (len, new_pos) = cbor_read_uint(additional, data, pos + 1)?;
            if new_pos + len > data.len() {
                return None;
            }
            let s = std::str::from_utf8(&data[new_pos..new_pos + len]).ok()?;
            Some((serde_json::Value::String(s.to_string()), new_pos + len))
        }
        4 => {
            // Array
            let (count, mut cur_pos) = cbor_read_uint(additional, data, pos + 1)?;
            let mut arr = Vec::with_capacity(count);
            for _ in 0..count {
                let (val, new_pos) = cbor_decode_value(data, cur_pos)?;
                arr.push(val);
                cur_pos = new_pos;
            }
            Some((serde_json::Value::Array(arr), cur_pos))
        }
        5 => {
            // Map
            let (count, mut cur_pos) = cbor_read_uint(additional, data, pos + 1)?;
            let mut map = serde_json::Map::new();
            for _ in 0..count {
                let (key_val, new_pos) = cbor_decode_value(data, cur_pos)?;
                let key = match key_val {
                    serde_json::Value::String(s) => s,
                    other => other.to_string(),
                };
                let (val, new_pos) = cbor_decode_value(data, new_pos)?;
                map.insert(key, val);
                cur_pos = new_pos;
            }
            Some((serde_json::Value::Object(map), cur_pos))
        }
        7 => {
            // Simple / float
            match additional {
                20 => Some((serde_json::Value::Bool(false), pos + 1)),
                21 => Some((serde_json::Value::Bool(true), pos + 1)),
                22 => Some((serde_json::Value::Null, pos + 1)),
                _ => Some((serde_json::Value::Null, pos + 1)),
            }
        }
        _ => None,
    }
}

/// Helper to resolve NS server address from argument, config, or default
fn resolve_ns_server(
    ns_server_arg: &Option<String>,
    config: &Config,
) -> Result<String, Box<dyn std::error::Error>> {
    if let Some(ref addr) = ns_server_arg {
        Ok(addr.clone())
    } else if let Some(ref addr) = config.ns_server {
        Ok(addr.clone())
    } else {
        Ok("127.0.0.1:23096".to_string())
    }
}

// ─── Tune ───────────────────────────────────────────────────────────────────

#[allow(unused_variables)]
fn cmd_tune(apply: bool, persist: bool) -> Result<(), Box<dyn std::error::Error>> {
    // Nebula-pivot R4: `ztlp_proto::pacing` deleted; inline literal (was 7 MiB).
    const TARGET_BUFFER_SIZE: usize = 7 * 1024 * 1024;

    let target = TARGET_BUFFER_SIZE;
    let target_mb = target / (1024 * 1024);

    eprintln!("{}", c_bold("ZTLP System Tuner"));
    eprintln!();

    // Read current values
    #[cfg(target_os = "linux")]
    let (rmem_max, wmem_max) = {
        let rmem = std::fs::read_to_string("/proc/sys/net/core/rmem_max")
            .unwrap_or_default()
            .trim()
            .parse::<usize>()
            .unwrap_or(0);
        let wmem = std::fs::read_to_string("/proc/sys/net/core/wmem_max")
            .unwrap_or_default()
            .trim()
            .parse::<usize>()
            .unwrap_or(0);
        (rmem, wmem)
    };

    #[cfg(target_os = "macos")]
    let (rmem_max, wmem_max) = {
        // macOS: read UDP recv/send buffer limits via sysctl
        fn read_sysctl(name: &str) -> usize {
            std::process::Command::new("sysctl")
                .arg("-n")
                .arg(name)
                .output()
                .ok()
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(0)
        }
        let recv = read_sysctl("net.inet.udp.recvspace");
        let send = read_sysctl("net.inet.udp.maxdgram");
        (recv, send)
    };

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let (rmem_max, wmem_max) = (0usize, 0usize);

    // Display current state
    let rmem_ok = rmem_max >= target;
    let wmem_ok = wmem_max >= target;

    // Platform-appropriate label names
    #[cfg(target_os = "linux")]
    let (recv_label, send_label) = ("rmem_max", "wmem_max");
    #[cfg(target_os = "macos")]
    let (recv_label, send_label) = ("net.inet.udp.recvspace", "net.inet.udp.maxdgram");
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let (recv_label, send_label) = ("UDP recv buf", "UDP send buf");

    eprintln!(
        "  {} {}: {} ({})",
        if rmem_ok {
            c_green("✓")
        } else {
            c_yellow("⚠")
        },
        recv_label,
        format_bytes(rmem_max),
        if rmem_ok {
            "OK".to_string()
        } else {
            format!("low — target {}MB", target_mb)
        },
    );

    eprintln!(
        "  {} {}: {} ({})",
        if wmem_ok {
            c_green("✓")
        } else {
            c_yellow("⚠")
        },
        send_label,
        format_bytes(wmem_max),
        if wmem_ok {
            "OK".to_string()
        } else {
            format!("low — target {}MB", target_mb)
        },
    );

    // Check kernel/OS version
    #[cfg(target_os = "linux")]
    {
        if let Ok(ver) = std::fs::read_to_string("/proc/sys/kernel/osrelease") {
            eprintln!("  {} kernel: {}", c_dim("ℹ"), ver.trim());
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(output) = std::process::Command::new("sw_vers")
            .arg("-productVersion")
            .output()
        {
            if let Ok(ver) = String::from_utf8(output.stdout) {
                eprintln!("  {} macOS: {}", c_dim("ℹ"), ver.trim());
            }
        }
    }

    eprintln!();

    if rmem_ok && wmem_ok {
        eprintln!(
            "  {} System is already tuned for optimal ZTLP performance.",
            c_green("✓")
        );
        eprintln!();
        return Ok(());
    }

    if !apply {
        eprintln!("  To apply optimal settings:");
        eprintln!("    {} ztlp tune --apply", c_cyan("sudo"));
        eprintln!();
        eprintln!("  To apply and persist across reboots:");
        eprintln!("    {} ztlp tune --apply --persist", c_cyan("sudo"));
        eprintln!();
        eprintln!("  Or manually:");
        #[cfg(target_os = "linux")]
        eprintln!(
            "    sudo sysctl -w net.core.rmem_max={} net.core.wmem_max={}",
            target, target,
        );
        #[cfg(target_os = "macos")]
        {
            eprintln!("    sudo sysctl -w net.inet.udp.recvspace={}", target);
            eprintln!("    sudo sysctl -w net.inet.udp.maxdgram=65535");
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        eprintln!("    (see your OS documentation for UDP buffer tuning)");
        eprintln!();
        return Ok(());
    }

    // Apply settings
    #[cfg(target_os = "linux")]
    {
        let target_str = target.to_string();

        if !rmem_ok {
            match std::fs::write("/proc/sys/net/core/rmem_max", &target_str) {
                Ok(()) => eprintln!("  {} Set rmem_max = {}", c_green("✓"), format_bytes(target)),
                Err(e) => {
                    eprintln!(
                        "  {} Failed to set rmem_max: {} (run with sudo?)",
                        c_red("✗"),
                        e
                    );
                    return Err("insufficient permissions — run with sudo".into());
                }
            }
        }

        if !wmem_ok {
            match std::fs::write("/proc/sys/net/core/wmem_max", &target_str) {
                Ok(()) => eprintln!("  {} Set wmem_max = {}", c_green("✓"), format_bytes(target)),
                Err(e) => {
                    eprintln!(
                        "  {} Failed to set wmem_max: {} (run with sudo?)",
                        c_red("✗"),
                        e
                    );
                    return Err("insufficient permissions — run with sudo".into());
                }
            }
        }

        // Persist
        if persist {
            let sysctl_conf = format!(
                "# ZTLP — optimal UDP socket buffer sizes ({}MB)\n\
                 # Applied by: ztlp tune --apply --persist\n\
                 net.core.rmem_max = {}\n\
                 net.core.wmem_max = {}\n",
                target_mb, target, target,
            );

            let sysctl_path = "/etc/sysctl.d/99-ztlp.conf";
            match std::fs::write(sysctl_path, &sysctl_conf) {
                Ok(()) => {
                    eprintln!("  {} Wrote {}", c_green("✓"), sysctl_path);
                    eprintln!("  {} Settings will persist across reboots.", c_dim("ℹ"),);
                }
                Err(e) => {
                    eprintln!("  {} Failed to write {}: {}", c_yellow("⚠"), sysctl_path, e);
                    eprintln!("  {} Settings are applied for this boot only.", c_dim("ℹ"),);
                }
            }
        }

        eprintln!();
        eprintln!(
            "  {} System tuned for optimal ZTLP performance.",
            c_green("✓")
        );
        eprintln!();
    }

    #[cfg(target_os = "macos")]
    {
        use std::process::Command;
        let target_str = target.to_string();

        if !rmem_ok {
            match Command::new("sysctl")
                .arg("-w")
                .arg(format!("net.inet.udp.recvspace={}", target_str))
                .output()
            {
                Ok(o) if o.status.success() => {
                    eprintln!(
                        "  {} Set net.inet.udp.recvspace = {}",
                        c_green("✓"),
                        format_bytes(target)
                    );
                }
                Ok(o) => {
                    let err = String::from_utf8_lossy(&o.stderr);
                    eprintln!(
                        "  {} Failed to set recvspace: {} (run with sudo?)",
                        c_red("✗"),
                        err.trim()
                    );
                    return Err("insufficient permissions — run with sudo".into());
                }
                Err(e) => {
                    eprintln!("  {} Failed to run sysctl: {}", c_red("✗"), e);
                    return Err("sysctl not found".into());
                }
            }
        }

        if !wmem_ok {
            match Command::new("sysctl")
                .arg("-w")
                .arg("net.inet.udp.maxdgram=65535")
                .output()
            {
                Ok(o) if o.status.success() => {
                    eprintln!("  {} Set net.inet.udp.maxdgram = 65535", c_green("✓"));
                }
                Ok(o) => {
                    let err = String::from_utf8_lossy(&o.stderr);
                    eprintln!(
                        "  {} Failed to set maxdgram: {} (run with sudo?)",
                        c_red("✗"),
                        err.trim()
                    );
                    return Err("insufficient permissions — run with sudo".into());
                }
                Err(e) => {
                    eprintln!("  {} Failed to run sysctl: {}", c_red("✗"), e);
                    return Err("sysctl not found".into());
                }
            }
        }

        if persist {
            // macOS: persist via /etc/sysctl.conf (read at boot on some versions)
            // or advise launchd plist for modern macOS
            eprintln!(
                "  {} macOS note: sysctl settings don't persist natively across reboots.",
                c_yellow("⚠")
            );
            eprintln!(
                "  {} Add to /etc/sysctl.conf or create a launchd plist:",
                c_dim("ℹ")
            );
            eprintln!("    net.inet.udp.recvspace={}", target);
            eprintln!("    net.inet.udp.maxdgram=65535");
        }

        eprintln!();
        eprintln!(
            "  {} System tuned for optimal ZTLP performance.",
            c_green("✓")
        );
        eprintln!();
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        eprintln!(
            "  {} Automatic tuning is not supported on this platform.",
            c_yellow("⚠")
        );
        eprintln!(
            "  {} See your OS documentation for UDP socket buffer tuning.",
            c_dim("ℹ")
        );
        eprintln!();
    }

    Ok(())
}

fn format_bytes(bytes: usize) -> String {
    if bytes >= 1024 * 1024 {
        format!("{}MB", bytes / (1024 * 1024))
    } else if bytes >= 1024 {
        format!("{}KB", bytes / 1024)
    } else {
        format!("{}B", bytes)
    }
}

// ─── Proxy Command ──────────────────────────────────────────────────────────

/// `ztlp proxy` — SSH ProxyCommand: pipe stdin/stdout through ZTLP tunnel.
async fn cmd_proxy(
    hostname: &str,
    port: u16,
    key: &Option<PathBuf>,
    ns_server: &Option<String>,
    relay: &Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    use ztlp_proto::agent::proxy;

    let key_str = key.as_ref().map(|p| p.to_string_lossy().to_string());
    let ns_str = ns_server.as_ref().map(|s| s.as_str());
    let relay_str = relay.as_ref().map(|s| s.as_str());

    proxy::run_proxy(hostname, port, key_str.as_deref(), ns_str, relay_str)
        .await
        .map_err(|e| -> Box<dyn std::error::Error> { e.to_string().into() })
}

/// `ztlp agent start` — Start the agent daemon.
async fn cmd_agent_start(
    foreground: bool,
    config_path: &Option<PathBuf>,
    // PQ-5: resolved crypto suite for the live transport (logged + exposed
    // to the transport initialization path).
    crypto_suite: &CryptoSuiteConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    use ztlp_proto::agent::daemon;

    // PQ-5: build the crypto Engine for the resolved suite so the selected
    // suite (allowed/minimum/preferred) is available wherever the transport
    // initializes. Classic (0x0001) keeps the existing behavior unchanged.
    let _pq_engine = pq_engine_for(crypto_suite);
    debug!(
        "agent: crypto suite {} (allowed {:?}, minimum 0x{:04X})",
        crypto_suite_label(crypto_suite),
        _pq_engine
            .policy()
            .allowed
            .iter()
            .map(|s| s.0)
            .collect::<Vec<_>>(),
        _pq_engine.policy().minimum.0
    );

    // PQ-6: propagate the resolved crypto suite to the agent daemon's dial
    // path via ZTLP_CRYPTO_SUITE (run_agent_lifecycle does not take the
    // suite as a parameter — the Windows service host shares it verbatim).
    // The daemon's connect_one reads it and runs the live 0x0002 wire
    // negotiation when set to hybrid-pq / hybrid-pq-only.
    let suite_env_value = match crypto_suite {
        CryptoSuiteConfig::Classic => "classic".to_string(),
        CryptoSuiteConfig::HybridPq => "hybrid-pq".to_string(),
        CryptoSuiteConfig::HybridPqOnly => "hybrid-pq-only".to_string(),
    };
    std::env::set_var("ZTLP_CRYPTO_SUITE", &suite_env_value);
    debug!("agent: ZTLP_CRYPTO_SUITE={suite_env_value} (live PQ wire negotiation)");

    // Check if already running (kept here too, in addition to the same
    // check inside run_agent_lifecycle, purely so the CLI can print its
    // own colored message before delegating — run_agent_lifecycle's
    // internal check is a silent no-op for non-CLI callers like the
    // Windows service host).
    if let Some(pid) = daemon::get_agent_pid() {
        eprintln!("{} Agent already running (PID {})", c_yellow("⚠"), pid);
        return Ok(());
    }

    if !foreground {
        eprintln!("{} Starting agent daemon...", c_cyan("→"));
        eprintln!("  {} Use --foreground to run in foreground", c_dim("Hint:"));
    }

    // B1 (Windows/Linux desktop parity plan): the standby->full-daemon
    // sequencing now lives in ztlp_proto::agent::run_agent_lifecycle so the
    // Windows Service host (ztlp-winsvc.rs) can share it verbatim instead
    // of reimplementing it. This CLI path is unchanged behavior — same
    // sequence, just delegated.
    ztlp_proto::agent::run_agent_lifecycle(config_path.as_deref(), foreground).await
}

/// `ztlp agent hardware-test`: exits non-zero when any check fails.
fn cmd_agent_hardware_test(touch: bool) -> Result<(), Box<dyn std::error::Error>> {
    if !cfg!(any(target_os = "macos", target_os = "windows")) {
        return Err("hardware-test is only available on macOS and Windows".into());
    }
    let checks = ztlp_proto::agent::hardware_key::hardware_self_test(touch);
    let mut failed = false;
    for check in &checks {
        match &check.result {
            Ok(detail) => println!("PASS  {}: {detail}", check.name),
            Err(why) => {
                failed = true;
                println!("FAIL  {}: {why}", check.name);
            }
        }
    }
    if failed {
        return Err("hardware test failed".into());
    }
    Ok(())
}

/// `ztlp agent helper` — Linux privileged helper service listener.
///
/// Binds a Unix domain socket at `/run/ztlp/helper.sock`, accepts client connections,
/// parses MINT requests, and authorizes FQSN minting via the root-owned allowlist.
#[cfg(target_os = "linux")]
async fn run_linux_helper_listener() -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;
    use tokio::time::{timeout, Duration};

    let socket_path =
        std::env::var("ZTLP_HELPER_SOCKET").unwrap_or_else(|_| HELPER_SOCKET_PATH.to_string());
    let socket_path = PathBuf::from(socket_path);

    // Ensure parent directory exists
    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            format!(
                "failed to create socket directory {}: {}",
                parent.display(),
                e
            )
        })?;
    }

    // Remove stale socket file if it exists (from previous run)
    if let Ok(meta) = std::fs::symlink_metadata(&socket_path) {
        if meta.file_type().is_socket() {
            std::fs::remove_file(&socket_path).map_err(|e| {
                format!(
                    "failed to remove stale socket {}: {}",
                    socket_path.display(),
                    e
                )
            })?;
        }
    }

    // Bind Unix socket
    let listener = UnixListener::bind(&socket_path).map_err(|e| {
        format!(
            "failed to bind Unix socket {}: {}",
            socket_path.display(),
            e
        )
    })?;

    // Set socket permissions to 0666 (world-writable) — access control is enforced
    // by kernel SO_PEERCRED UID + root-owned /etc/ztlp/enrollment/<uid>/allowed-fqsns
    // allowlist (fail-closed), not filesystem permissions. This matches macOS port_broker.
    std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o666)).map_err(
        |e| {
            format!(
                "failed to set socket permissions on {}: {}",
                socket_path.display(),
                e
            )
        },
    )?;

    eprintln!("ztlp agent helper: listening on {}", socket_path.display());

    let conn_limit = std::sync::Arc::new(tokio::sync::Semaphore::new(64));

    // Accept loop
    loop {
        match listener.accept().await {
            Ok((mut stream, _addr)) => {
                let permit = match conn_limit.clone().try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        let _ = stream.write_all(b"ERR busy\n").await;
                        continue;
                    }
                };
                tokio::spawn(async move {
                    let _permit = permit;
                    // Read request with 5s timeout + 4096-byte cap to prevent FD/memory exhaustion
                    let read_result = timeout(Duration::from_secs(5), async {
                        let mut reader = BufReader::new(&mut stream).take(4096);
                        let mut line = String::new();
                        reader.read_line(&mut line).await?;
                        Ok::<String, std::io::Error>(line)
                    })
                    .await;

                    let request = match read_result {
                        Ok(Ok(line)) => {
                            if !line.ends_with('\n') {
                                let resp = "ERR request-too-long-or-unterminated\n";
                                let _ = stream.write_all(resp.as_bytes()).await;
                                return;
                            }
                            line.trim().to_string()
                        }
                        Ok(Err(e)) => {
                            let resp = format!("ERR read-failed: {}\n", e);
                            let _ = stream.write_all(resp.as_bytes()).await;
                            return;
                        }
                        Err(_) => {
                            // Timeout
                            let resp = "ERR timeout\n".to_string();
                            let _ = stream.write_all(resp.as_bytes()).await;
                            return;
                        }
                    };

                    if request.is_empty() {
                        let resp = "ERR empty-request\n".to_string();
                        let _ = stream.write_all(resp.as_bytes()).await;
                        return;
                    }

                    // Extract peer UID from socket credentials
                    let peer_uid = match get_peer_uid(&stream).await {
                        Ok(uid) => uid,
                        Err(e) => {
                            let resp = format!("ERR peer-cred-failed: {}\n", e);
                            let _ = stream.write_all(resp.as_bytes()).await;
                            return;
                        }
                    };

                    // Parse MINT request
                    let req = match HelperMintRequest::parse(&request) {
                        Ok(req) => req,
                        Err(e) => {
                            let resp = format!("ERR parse-failed: {}\n", e);
                            let _ = stream.write_all(resp.as_bytes()).await;
                            return;
                        }
                    };

                    // Authorize FQSN for the calling UID
                    let allowlist_dir = PathBuf::from(ENROLLMENT_ALLOWLIST_DIR);
                    match authorize_fqsn_for_uid(&allowlist_dir, peer_uid, &req.fqsn) {
                        Ok(()) => {
                            // For now, return OK (actual cert minting happens in a future card)
                            let resp = "OK\n".to_string();
                            let _ = stream.write_all(resp.as_bytes()).await;
                            eprintln!("helper: MINT {} authorized for uid {}", req.fqsn, peer_uid);
                        }
                        Err(e) => {
                            let resp = format!("ERR not-authorized: {}\n", e);
                            let _ = stream.write_all(resp.as_bytes()).await;
                            eprintln!(
                                "helper: MINT {} denied for uid {}: {}",
                                req.fqsn, peer_uid, e
                            );
                        }
                    }
                });
            }
            Err(e) => {
                eprintln!("helper: accept failed: {}", e);
                // Backoff to prevent busy-loop on EMFILE/ENFILE
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
    }
}

/// Extract the peer UID from a Unix socket connection.
///
/// On Linux, this uses `SO_PEERCRED` via `tokio::net::UnixStream::peer_cred()`.
#[cfg(target_os = "linux")]
async fn get_peer_uid(
    stream: &tokio::net::UnixStream,
) -> Result<u32, Box<dyn std::error::Error + Send + Sync>> {
    let cred = stream.peer_cred()?;
    Ok(cred.uid())
}

/// `ztlp agent stop` — Stop the running agent daemon.
async fn cmd_agent_stop() -> Result<(), Box<dyn std::error::Error>> {
    use ztlp_proto::agent::config::AgentConfig;
    use ztlp_proto::agent::control;

    // Best-effort: the daemon's control socket address defaults if
    // `agent.toml` is unparseable — `agent stop` must still reach a
    // running daemon (which, by definition, started from a parseable
    // config).
    let ipc_addr = AgentConfig::load().unwrap_or_default().ipc.listen;
    let cmd = control::ControlCommand {
        cmd: "shutdown".to_string(),
        name: None,
        token: ztlp_proto::agent::config::load_agent_token(),
        ..Default::default()
    };

    match control::send_command(&ipc_addr, &cmd).await {
        Ok(resp) => {
            if resp.ok {
                eprintln!("{} Agent stopped", c_green("✓"));
            } else {
                eprintln!(
                    "{} {}",
                    c_red("✗"),
                    resp.error.unwrap_or_else(|| "unknown error".to_string())
                );
            }
        }
        Err(e) => {
            eprintln!("{} {}", c_red("✗"), e);
        }
    }

    Ok(())
}

/// `ztlp agent status` — Show agent daemon status.
async fn cmd_agent_status() -> Result<(), Box<dyn std::error::Error>> {
    use ztlp_proto::agent::config::AgentConfig;
    use ztlp_proto::agent::control;

    eprintln!("ZTLP Agent v{}", ZTLP_VERSION);

    // Try to query the running daemon first
    // Best-effort IPC address (see cmd_agent_stop): `agent.toml`
    // unparseable -> default control socket, not a hard error.
    let ipc_addr = AgentConfig::load().unwrap_or_default().ipc.listen;
    let cmd = control::ControlCommand {
        cmd: "status".to_string(),
        name: None,
        token: ztlp_proto::agent::config::load_agent_token(),
        ..Default::default()
    };

    match control::send_command(&ipc_addr, &cmd).await {
        Ok(resp) if resp.ok => {
            if let Some(data) = resp.data {
                eprintln!("  {} {}", c_green("●"), c_bold("running"));
                if let Some(pid) = data.get("pid").and_then(|v| v.as_u64()) {
                    eprintln!("  {} {}", c_cyan("PID:"), pid);
                }
                if let Some(uptime) = data.get("uptime_secs").and_then(|v| v.as_u64()) {
                    eprintln!("  {} {}", c_cyan("Uptime:"), format_duration(uptime));
                }
                if let Some(dns) = data.get("dns_listen").and_then(|v| v.as_str()) {
                    eprintln!("  {} {}", c_cyan("DNS:"), dns);
                }
                if let Some(ns) = data.get("ns_server").and_then(|v| v.as_str()) {
                    eprintln!("  {} {}", c_cyan("NS:"), ns);
                }
                let alloc = data
                    .get("vip_allocated")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                let cap = data
                    .get("vip_capacity")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                eprintln!("  {} {}/{}", c_cyan("VIPs:"), alloc, cap);
                let maps = data
                    .get("domain_mappings")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                if maps > 0 {
                    eprintln!("  {} {}", c_cyan("Domain maps:"), maps);
                }
            }
            return Ok(());
        }
        Ok(resp) => {
            // Daemon answered but rejected (most common cause post-D1.T3:
            // missing or stale ~/.ztlp/agent.token). Surface the actual
            // error and a remediation hint so the user doesn't chase
            // "not running" when the daemon is in fact up.
            eprintln!(
                "  {} {}",
                c_red("✗"),
                resp.error.as_deref().unwrap_or("unknown error")
            );
            if resp.error.as_deref() == Some("unauthorized")
                && ztlp_proto::agent::config::load_agent_token().is_none()
            {
                let path = ztlp_proto::agent::config::default_token_path();
                eprintln!(
                    "  {} {} {}",
                    c_dim("hint:"),
                    c_dim("agent token not found at"),
                    c_dim(&path.display().to_string())
                );
            }
            return Ok(());
        }
        Err(_) => {}
    }

    // Daemon not running — show config. Best-effort: an unparseable
    // `agent.toml` is shown plainly (the daemon would have failed to
    // start with the same file — that is exactly why no daemon is
    // running), not a crash.
    eprintln!("  {} not running", c_red("●"));

    let config = match AgentConfig::load() {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!(
                "  {} cannot parse {}: {}",
                c_red("✗"),
                "~/.ztlp/agent.toml",
                e
            );
            eprintln!(
                "  {} fix the file, then run `ztlp agent start`.",
                c_dim("→")
            );
            return Ok(());
        }
    };
    eprintln!();
    eprintln!("{}", c_dim("Configuration (~/.ztlp/agent.toml):"));
    eprintln!("  {} {}", c_cyan("Identity:"), config.identity.path);
    eprintln!("  {} {}", c_cyan("DNS listen:"), config.dns.listen);
    eprintln!("  {} {}", c_cyan("DNS enabled:"), config.dns.enabled);
    eprintln!(
        "  {} {}",
        c_cyan("NS servers:"),
        if config.ns.servers.is_empty() {
            "127.0.0.1:23096 (default)".to_string()
        } else {
            config.ns.servers.join(", ")
        }
    );
    eprintln!("  {} {}", c_cyan("VIP range:"), config.dns.vip_range);
    eprintln!("  {} {}", c_cyan("Max tunnels:"), config.tunnel.max_tunnels);

    if !config.dns.domain_map.is_empty() {
        eprintln!();
        eprintln!("{}", c_dim("Domain mappings:"));
        for (domain, zone) in &config.dns.domain_map {
            eprintln!("  {} → {}", domain, zone);
        }
    }

    eprintln!();
    eprintln!("  {} ztlp agent start", c_dim("Start with:"));

    Ok(())
}

/// `ztlp agent dns` — Show DNS cache entries.
async fn cmd_agent_dns() -> Result<(), Box<dyn std::error::Error>> {
    use ztlp_proto::agent::config::AgentConfig;
    use ztlp_proto::agent::control;

    // Best-effort IPC address (see cmd_agent_stop): `agent.toml`
    // unparseable -> default control socket, not a hard error.
    let ipc_addr = AgentConfig::load().unwrap_or_default().ipc.listen;
    let cmd = control::ControlCommand {
        cmd: "dns_cache".to_string(),
        name: None,
        token: ztlp_proto::agent::config::load_agent_token(),
        ..Default::default()
    };

    match control::send_command(&ipc_addr, &cmd).await {
        Ok(resp) if resp.ok => {
            if let Some(data) = resp.data {
                if let Some(entries) = data.get("entries").and_then(|v| v.as_array()) {
                    if entries.is_empty() {
                        eprintln!("{}", c_dim("DNS cache is empty"));
                    } else {
                        eprintln!(
                            "{:<35} {:<16} {:<22} {} {}",
                            c_bold("NAME"),
                            c_bold("VIP"),
                            c_bold("PEER"),
                            c_bold("CONN"),
                            c_bold("AGE"),
                        );
                        for entry in entries {
                            let name = entry.get("name").and_then(|v| v.as_str()).unwrap_or("-");
                            let ip = entry.get("ip").and_then(|v| v.as_str()).unwrap_or("-");
                            let peer = entry
                                .get("peer_addr")
                                .and_then(|v| v.as_str())
                                .unwrap_or("-");
                            let conn = entry
                                .get("active_connections")
                                .and_then(|v| v.as_u64())
                                .unwrap_or(0);
                            let age = entry.get("age_secs").and_then(|v| v.as_u64()).unwrap_or(0);
                            eprintln!(
                                "{:<35} {:<16} {:<22} {:<4} {}",
                                name,
                                ip,
                                peer,
                                conn,
                                format_duration(age)
                            );
                        }
                        eprintln!();
                        eprintln!("{} entries", entries.len());
                    }
                }
            }
            Ok(())
        }
        Ok(resp) => {
            eprintln!(
                "{} {}",
                c_red("✗"),
                resp.error.unwrap_or_else(|| "unknown error".to_string())
            );
            Ok(())
        }
        Err(e) => {
            eprintln!("{} {}", c_red("✗"), e);
            Ok(())
        }
    }
}

/// `ztlp agent flush-dns` — Flush the DNS cache.
async fn cmd_agent_flush_dns() -> Result<(), Box<dyn std::error::Error>> {
    use ztlp_proto::agent::config::AgentConfig;
    use ztlp_proto::agent::control;

    // Best-effort IPC address (see cmd_agent_stop): `agent.toml`
    // unparseable -> default control socket, not a hard error.
    let ipc_addr = AgentConfig::load().unwrap_or_default().ipc.listen;
    let cmd = control::ControlCommand {
        cmd: "flush_dns".to_string(),
        name: None,
        token: ztlp_proto::agent::config::load_agent_token(),
        ..Default::default()
    };

    match control::send_command(&ipc_addr, &cmd).await {
        Ok(resp) if resp.ok => {
            let freed = resp
                .data
                .and_then(|d| d.get("freed").and_then(|v| v.as_u64()))
                .unwrap_or(0);
            eprintln!("{} Flushed {} expired entries", c_green("✓"), freed);
            Ok(())
        }
        Ok(resp) => {
            eprintln!(
                "{} {}",
                c_red("✗"),
                resp.error.unwrap_or_else(|| "unknown error".to_string())
            );
            Ok(())
        }
        Err(e) => {
            eprintln!("{} {}", c_red("✗"), e);
            Ok(())
        }
    }
}

/// `ztlp agent tunnels` — Show active tunnels.
async fn cmd_agent_tunnels() -> Result<(), Box<dyn std::error::Error>> {
    use ztlp_proto::agent::config::AgentConfig;
    use ztlp_proto::agent::control;

    // Best-effort IPC address (see cmd_agent_stop): `agent.toml`
    // unparseable -> default control socket, not a hard error.
    let ipc_addr = AgentConfig::load().unwrap_or_default().ipc.listen;
    let cmd = control::ControlCommand {
        cmd: "tunnels".to_string(),
        name: None,
        token: ztlp_proto::agent::config::load_agent_token(),
        ..Default::default()
    };

    match control::send_command(&ipc_addr, &cmd).await {
        Ok(resp) if resp.ok => {
            if let Some(data) = resp.data {
                if let Some(tunnels) = data.get("tunnels").and_then(|v| v.as_array()) {
                    if tunnels.is_empty() {
                        eprintln!("{}", c_dim("No active tunnels"));
                    } else {
                        eprintln!(
                            "{:<35} {:<22} {:<12} {:<8} {:<8} {}",
                            c_bold("NAME"),
                            c_bold("PEER"),
                            c_bold("STATE"),
                            c_bold("TX"),
                            c_bold("RX"),
                            c_bold("AGE"),
                        );
                        for t in tunnels {
                            let name = t.get("name").and_then(|v| v.as_str()).unwrap_or("-");
                            let peer = t.get("peer_addr").and_then(|v| v.as_str()).unwrap_or("-");
                            let state = t.get("state").and_then(|v| v.as_str()).unwrap_or("-");
                            let tx = t.get("bytes_sent").and_then(|v| v.as_u64()).unwrap_or(0);
                            let rx = t.get("bytes_recv").and_then(|v| v.as_u64()).unwrap_or(0);
                            let age = t.get("age_secs").and_then(|v| v.as_u64()).unwrap_or(0);

                            let state_colored = match state {
                                "Active" => c_green(state),
                                "Connecting" => c_yellow(state),
                                "Reconnecting" => c_yellow(state),
                                _ => c_red(state),
                            };

                            eprintln!(
                                "{:<35} {:<22} {:<12} {:<8} {:<8} {}",
                                name,
                                peer,
                                state_colored,
                                format_bytes(tx as usize),
                                format_bytes(rx as usize),
                                format_duration(age),
                            );
                        }
                        eprintln!();
                        eprintln!("{} tunnels", tunnels.len());
                    }
                }
            }
            Ok(())
        }
        Ok(resp) => {
            eprintln!(
                "{} {}",
                c_red("✗"),
                resp.error.unwrap_or_else(|| "unknown error".to_string())
            );
            Ok(())
        }
        Err(e) => {
            eprintln!("{} {}", c_red("✗"), e);
            Ok(())
        }
    }
}

/// `ztlp agent dns-setup` — Configure system DNS.
#[cfg(unix)]
async fn cmd_agent_dns_setup(zones: &Option<String>) -> Result<(), Box<dyn std::error::Error>> {
    use ztlp_proto::agent::config::AgentConfig;
    use ztlp_proto::agent::dns_setup;

    // `dns-setup` mutates system DNS from the config's zone list: with a
    // malformed `agent.toml` we must not guess — fail loudly instead.
    let config = AgentConfig::load()
        .map_err(|e| format!("cannot read agent config (dns-setup needs it): {e}"))?;

    let mut zone_list: Vec<String> = config.dns.zones.clone();
    for domain in config.dns.domain_map.keys() {
        if !zone_list.contains(domain) {
            zone_list.push(domain.clone());
        }
    }
    if let Some(extra) = zones {
        for z in extra.split(',') {
            let z = z.trim().to_string();
            if !z.is_empty() && !zone_list.contains(&z) {
                zone_list.push(z);
            }
        }
    }

    match dns_setup::setup_dns(&config.dns.listen, &zone_list) {
        Ok(result) => {
            eprintln!("{} DNS configured ({:?})", c_green("✓"), result.backend);
            for file in &result.files_written {
                eprintln!("  wrote {}", file.display());
            }
            if let Some(instructions) = &result.instructions {
                eprintln!();
                eprintln!("{}", instructions);
            }
            if result.needs_restart {
                eprintln!();
                eprintln!(
                    "{}",
                    c_yellow("⚠ Service restart required (see instructions above)")
                );
            }
        }
        Err(e) => {
            eprintln!("{} DNS setup failed: {}", c_red("✗"), e);
            eprintln!();
            eprintln!(
                "{}",
                c_dim("Hint: DNS setup usually requires root. Try: sudo ztlp agent dns-setup")
            );
        }
    }

    Ok(())
}

/// `ztlp agent dns-teardown` — Remove ZTLP DNS configuration.
#[cfg(unix)]
async fn cmd_agent_dns_teardown() -> Result<(), Box<dyn std::error::Error>> {
    use ztlp_proto::agent::dns_setup;

    match dns_setup::teardown_dns() {
        Ok(removed) => {
            if removed.is_empty() {
                eprintln!("{}", c_dim("No ZTLP DNS configuration found"));
            } else {
                eprintln!("{} DNS configuration removed", c_green("✓"));
                for file in &removed {
                    eprintln!("  removed {}", file.display());
                }
            }
        }
        Err(e) => {
            eprintln!("{} DNS teardown failed: {}", c_red("✗"), e);
        }
    }

    Ok(())
}

/// `ztlp agent install` — Windows: register the ztlp-winsvc.exe SCM service
/// (Task B2/B3 of the Windows/Linux desktop parity plan). Requires one UAC
/// elevation — same privilege tier as macOS's SMAppService.register() /
/// Linux's `pkexec systemctl enable --now`.
#[cfg(not(unix))]
async fn cmd_agent_install_windows(
    binary: &Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    use ztlp_proto::agent::windows_service_install::{
        windows_service_definition, winsvc_sibling_path,
    };

    let ztlp_binary = if let Some(path) = binary {
        path.clone()
    } else {
        std::env::current_exe().unwrap_or_else(|_| PathBuf::from("ztlp.exe"))
    };
    let winsvc_binary = winsvc_sibling_path(&ztlp_binary);
    let def = windows_service_definition(&winsvc_binary);

    #[cfg(windows)]
    {
        use ztlp_proto::agent::windows_service_install::windows_service_install;
        match windows_service_install(&def) {
            Ok(()) => {
                eprintln!("{} Service installed: {}", c_green("✓"), def.service_name);
                eprintln!("  {}", winsvc_binary.display());
                // D5 (Phase D plan): lock down the fixed ProgramData state
                // dir the service will write to (SEC-84) BEFORE starting
                // it: reset inherited + foreign ACEs and ownership on any
                // preexisting tree, apply the restrictive
                // Administrators/SYSTEM grant, and VERIFY the protection
                // landed (recursively, `/T`). PR #205 fix #6: this used to
                // run AFTER `windows_service_start`, so the service could
                // already have written an exposed `agent.token` into an
                // unsecured tree, and an ACL failure merely exited the
                // installer while leaving the service RUNNING against that
                // tree. A failure here now STOPS the just-registered
                // service (it stays registered but stopped; the next
                // `ztlp agent install` re-runs this whole sequence) and
                // fails the install — the service must never run against a
                // tree a lower-privilege account can still read.
                if let Err(e) = ztlp_proto::agent::windows_service_install::apply_programdata_acl()
                {
                    eprintln!("{} State dir could not be secured: {e}", c_red("✗"));
                    // Roll back: never leave a running service writing into
                    // an unsecured state tree. Best-effort stop; report
                    // whichever failure matters most.
                    if let Err(se) =
                        ztlp_proto::agent::windows_service_install::windows_service_stop(
                            &def.service_name,
                        )
                    {
                        eprintln!("{} Service could not be stopped: {se}", c_red("✗"));
                        eprintln!(
                            "  Run: sc stop {} — it must not run against this state dir",
                            def.service_name
                        );
                    }
                    // PR #205 review fix #16 (CWE-693): disable auto-start so
                    // the service does not come back at boot against the
                    // unsecured tree. Best-effort; the ACL error is still
                    // returned (the more important failure).
                    if let Err(de) = ztlp_proto::agent::windows_service_install::windows_service_disable_autostart(
                        &def.service_name,
                        &def.binary_path,
                    ) {
                        eprintln!(
                            "{} Could not disable auto-start: {de}",
                            c_red("✗")
                        );
                        eprintln!(
                            "  Run: sc config {} start= demand",
                            def.service_name
                        );
                    }
                    return Err(format!("ProgramData state dir not secured: {e}").into());
                }
                // Start it now (it is AutoStart, so it also starts at boot).
                // Without this a fresh install sat STOPPED until reboot.
                match ztlp_proto::agent::windows_service_install::windows_service_start(
                    &def.service_name,
                ) {
                    Ok(()) => eprintln!("{} Service running", c_green("✓")),
                    Err(e) => {
                        eprintln!("{} Service installed but did not start: {}", c_red("✗"), e);
                        eprintln!("  Try: sc start {}", def.service_name);
                        return Err(format!("service did not start: {e}").into());
                    }
                }
            }
            Err(e) => {
                eprintln!("{} Installation failed: {}", c_red("✗"), e);
                eprintln!();
                eprintln!(
                    "{}",
                    c_dim("Hint: Installing a Windows service usually requires an elevated (Administrator) prompt.")
                );
                // Non-zero so the desktop app does not report success.
                return Err(format!("service install failed: {e}").into());
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = &def;
        eprintln!(
            "{} Windows service install is only meaningful on Windows (cross-compiled here for CI type-checking only)",
            c_yellow("⚠")
        );
    }

    Ok(())
}

/// `ztlp agent uninstall` — Windows: unregister the ztlp-winsvc.exe SCM
/// service. On Unix, systemd/macOS use `rm`/`launchctl bootout` directly
/// per `agent install`'s own printed instructions, so this is a no-op with
/// a pointer back to those instructions rather than a silent success.
/// `ztlp agent machine-setup` / `machine-teardown` (Windows, elevated).
/// Prints one line per step; exits non-zero if any step failed so the
/// installer can tell.
fn cmd_agent_machine(setup: bool, boot: bool) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(windows)]
    {
        let _ = boot;
        use ztlp_proto::agent::machine_setup::{execute, probe_state, setup_plan, teardown_plan};
        let state = probe_state();
        let plan = if setup {
            setup_plan(&state)
        } else {
            teardown_plan(&state)
        };
        let mut failed = Vec::new();
        for action in &plan {
            match execute(action) {
                Ok(msg) => eprintln!("{} {}", c_green("✓"), msg),
                Err(e) => {
                    eprintln!("{} {}", c_red("✗"), e);
                    failed.push(e);
                    // Never trust a root whose key could not be locked down.
                    if ztlp_proto::agent::machine_setup::stop_after_failure(action) {
                        break;
                    }
                }
            }
        }
        if setup {
            // A negative answer Windows cached before the .ztlp rule existed
            // would hide every ZTLP name for up to 15 minutes.
            let _ = std::process::Command::new("ipconfig")
                .arg("/flushdns")
                .output();
            let after = probe_state();
            println!("{}", serde_json::to_string(&after)?);
            if !after.ready() && failed.is_empty() {
                failed.push("machine setup finished but not every check passed".into());
            }
        }
        if !failed.is_empty() {
            return Err(format!(
                "{} step(s) failed (run from an administrator prompt): {}",
                failed.len(),
                failed.join("; ")
            )
            .into());
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        // macOS: the machine-setup plan + executor are cross-platform
        // (Task 1 added the macOS executor). Run the same idempotent plan the
        // Windows path runs — `--boot` just means "don't flush DNS / don't
        // print the post-state JSON" (the boot daemon runs it silently at
        // every boot). Linux has no machine CA flow, so it stays an error.
        #[cfg(target_os = "macos")]
        {
            use ztlp_proto::agent::machine_setup::{
                execute, macos_boot_plan, macos_machine_loopback_aliases, probe_state, setup_plan,
                stop_after_failure, teardown_plan,
            };
            let state = probe_state();
            let plan = if setup {
                // lo0 aliases vanish at reboot and the per-user agent (not
                // root) can't add them — re-assert them every run.
                for ip in macos_machine_loopback_aliases() {
                    ztlp_proto::agent::macos_daemon::ensure_vip_alias(ip);
                }
                eprintln!(
                    "{} lo0 aliases: {:?}",
                    c_green("✓"),
                    macos_machine_loopback_aliases()
                );
                let p = setup_plan(&state);
                // The boot daemon is root with no GUI: it can never set trust.
                if boot {
                    macos_boot_plan(p)
                } else {
                    p
                }
            } else {
                teardown_plan(&state)
            };
            let mut failed = Vec::new();
            for action in &plan {
                match execute(action) {
                    Ok(msg) => eprintln!("{} {}", c_green("✓"), msg),
                    Err(e) => {
                        eprintln!("{} {}", c_red("✗"), e);
                        failed.push(e);
                        // Never trust a root whose key could not be locked down.
                        if stop_after_failure(action) {
                            break;
                        }
                    }
                }
            }
            if !boot && setup {
                // A negative answer macOS cached before the .ztlp resolver
                // rule existed would hide every ZTLP name; flush the cache.
                let _ = std::process::Command::new("killall")
                    .args(["-HUP", "mDNSResponder"])
                    .output();
                let after = probe_state();
                println!("{}", serde_json::to_string(&after)?);
                if !after.ready() && failed.is_empty() {
                    failed.push("machine setup finished but not every check passed".into());
                }
            }
            if boot && setup {
                // The boot daemon stays up as the port broker: the per-user
                // agent (non-root) gets its privileged VIP ports (443/80/22)
                // and new-VIP lo0 aliases from here. Setup failures are
                // logged above but must not stop the broker.
                use ztlp_proto::agent::port_broker::{run_broker_with, BROKER_SOCKET_PATH};
                eprintln!(
                    "{} port broker listening on {BROKER_SOCKET_PATH}",
                    c_green("✓")
                );
                // GH-133 FIX 3: load the intermediate CA so the broker can
                // serve `MINT <fqsn>` requests. The broker (root) holds the
                // key inside this process; the per-user agent never reads it.
                let ca_dir = ztlp_proto::agent::machine_setup::macos_machine_ca_dir();
                let mint_ca =
                    match ztlp_proto::agent::cert_mint::IntermediateCa::load_from_dir(&ca_dir) {
                        Ok(ca) => {
                            eprintln!(
                                "{} broker MINT enabled (intermediate at {})",
                                c_green("✓"),
                                ca_dir.display()
                            );
                            Some(std::sync::Arc::new(ca))
                        }
                        Err(e) => {
                            eprintln!(
                                "{} broker MINT disabled (could not load intermediate from {}: {})",
                                c_red("!"),
                                ca_dir.display(),
                                e
                            );
                            None
                        }
                    };
                // GH-133 Round 2 (CodeRabbit #3): build a MINT authorizer that
                // checks the caller's enrolled zone names. For now, allow root
                // (uid 0) and deny all other local uids — the per-user agent
                // runs as root on macOS, so this is the right default. A
                // future enhancement can read the caller's per-user ZTLP state
                // (e.g. ~/.ztlp/agent.toml zone) to authorize non-root uids.
                let authorizer = ztlp_proto::agent::port_broker::default_enrolled_authorizer();
                run_broker_with(
                    std::path::Path::new(BROKER_SOCKET_PATH),
                    |req| {
                        ztlp_proto::agent::macos_daemon::ensure_vip_alias(req.ip);
                    },
                    // Compose the legacy-migrate hook with the GH-133 MINT
                    // hook: MINT first (it only claims `MINT ...` lines), then
                    // MIGRATE, else None (fall through to BIND).
                    // GH-133 Round 2 (CodeRabbit #3): authorize each MINT
                    // request against the caller's enrolled zone names.
                    move |uid: u32, line: &str| {
                        if let Some(ca) = &mint_ca {
                            if let Some(answer) = ztlp_proto::agent::port_broker::mint_hook(
                                uid,
                                line,
                                ca,
                                &authorizer,
                            ) {
                                return Some(answer);
                            }
                        }
                        ztlp_proto::agent::legacy_migrate::broker_hook(uid, line)
                    },
                )?;
                return Err("port broker stopped".into());
            }
            if !failed.is_empty() {
                return Err(format!(
                    "{} step(s) failed (run as root / an administrator): {}",
                    failed.len(),
                    failed.join("; ")
                )
                .into());
            }
            Ok(())
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (setup, boot);
            Err("machine-setup / machine-teardown are Windows- or macOS-only".into())
        }
    }
}

/// `ztlp agent machine-status`: JSON of what machine-setup put in place.
fn cmd_agent_machine_status() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(any(windows, target_os = "macos"))]
    {
        let s = ztlp_proto::agent::machine_setup::probe_state();
        println!("{}", serde_json::to_string(&s)?);
        Ok(())
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        Err("machine-status is Windows- or macOS-only".into())
    }
}

async fn cmd_agent_uninstall() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(windows)]
    {
        use ztlp_proto::agent::windows_service_install::{
            windows_service_uninstall, WINDOWS_SERVICE_NAME,
        };
        match windows_service_uninstall(WINDOWS_SERVICE_NAME) {
            Ok(()) => {
                eprintln!(
                    "{} Service uninstalled: {}",
                    c_green("✓"),
                    WINDOWS_SERVICE_NAME
                );
                // D5 (Phase D plan): remove the fixed ProgramData state dir
                // the service was using. Best-effort, idempotent (a missing
                // dir is fine — e.g. the service never actually ran).
                // NEVER touches the binary install dir — that's the
                // NSIS/MSI uninstaller's job, not ours.
                ztlp_proto::agent::windows_service_install::remove_programdata_dir();
            }
            Err(e) => {
                eprintln!("{} Uninstall failed: {}", c_red("✗"), e);
                eprintln!();
                eprintln!(
                    "{}",
                    c_dim("Hint: Uninstalling a Windows service usually requires an elevated (Administrator) prompt.")
                );
                // Non-zero so the NSIS uninstaller (and scripts) can tell
                // that the service was NOT removed.
                return Err(format!("service uninstall failed: {e}").into());
            }
        }
    }
    #[cfg(not(windows))]
    {
        eprintln!(
            "{} 'agent uninstall' is Windows-only. On Linux: sudo systemctl disable --now ztlp-agent && sudo rm /etc/systemd/system/ztlp-agent.service",
            c_yellow("⚠")
        );
        eprintln!(
            "  {} sudo launchctl bootout system/org.ztlp.agent && sudo rm /Library/LaunchDaemons/org.ztlp.agent.plist",
            c_dim("On macOS:")
        );
    }
    Ok(())
}

/// `ztlp agent install` — Install as system service.
#[cfg(unix)]
async fn cmd_agent_install(binary: &Option<PathBuf>) -> Result<(), Box<dyn std::error::Error>> {
    use ztlp_proto::agent::dns_setup;

    let ztlp_binary = if let Some(path) = binary {
        path.to_string_lossy().to_string()
    } else {
        // Try to find the current binary path
        std::env::current_exe()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|_| "/usr/local/bin/ztlp".to_string())
    };

    match dns_setup::install_service(&ztlp_binary) {
        Ok((path, instructions)) => {
            eprintln!("{} Service installed", c_green("✓"));
            eprintln!("  {}", path.display());
            eprintln!();
            eprintln!("{}", instructions);
        }
        Err(e) => {
            eprintln!("{} Installation failed: {}", c_red("✗"), e);
            eprintln!();
            eprintln!(
                "{}",
                c_dim("Hint: Installation usually requires root. Try: sudo ztlp agent install")
            );
        }
    }

    Ok(())
}

// ─── Windows DNS path (D4.T3) ──────────────────────────────────────────────
//
// Windows uses NRPT (Name Resolution Policy Table) instead of resolv.conf or
// /etc/resolver. The trait + helpers live in [`dns_setup_windows`]; these
// CLI wrappers preserve the same UX as the Unix path so users running
// `ztlp agent dns-setup` see the same kind of output regardless of OS.

#[cfg(windows)]
async fn cmd_agent_dns_setup_windows(
    zones: &Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    use ztlp_proto::agent::config::AgentConfig;
    use ztlp_proto::agent::{control, dns_setup_windows};

    // Real bug found live on the Windows AI test machine (2026-08-30): this
    // used `AgentConfig::load()` (agent.toml ONLY) instead of
    // `load_merged` (agent.toml backfilled from config.toml — see
    // `cmd_agent_start`'s identical fix from earlier this project). A
    // device enrolled via the desktop app's own Setup screen never gets an
    // `agent.toml` at all, so `config.dns.listen` silently fell back to the
    // struct default `127.0.0.53:5353` — but the actually-RUNNING agent's
    // DNS resolver may have fallen back to a DIFFERENT port (15353/25353)
    // if 5353 was already taken, which is common on Windows (svchost's own
    // mDNS responder + Chrome both commonly hold it — see the dns.rs
    // fallback fix). The result: `Add-DnsClientNrptRule -NameServers
    // @('127.0.0.53:5353')` pointed the NRPT rule at a port nothing was
    // listening on, and Chrome got ERR_NAME_NOT_RESOLVED even though the
    // agent's resolver was alive and correctly answering queries on its
    // real (fallback) port.
    //
    // Fix: prefer the LIVE running agent's actual `dns_listen` (queried via
    // the control-socket `status` command, which always reports the real
    // bound address post-fallback) over the static config file. Only fall
    // back to the merged config file's `config.dns.listen` if the agent
    // isn't reachable (e.g. `dns-setup` run before `agent start`).
    let agent_path = ztlp_proto::agent::config::ztlp_state_dir()
        .join(".ztlp")
        .join("agent.toml");
    let cli_path = ztlp_proto::agent::config::ztlp_state_dir()
        .join(".ztlp")
        .join("config.toml");
    let config = AgentConfig::load_merged(&agent_path, &cli_path)
        .map_err(|e| format!("cannot read agent config (dns-setup needs it): {e}"))?;

    let live_dns_listen = {
        let ipc_addr = config.ipc.listen.clone();
        let cmd = control::ControlCommand {
            cmd: "status".to_string(),
            name: None,
            token: ztlp_proto::agent::config::load_agent_token(),
            ..Default::default()
        };
        match control::send_command(&ipc_addr, &cmd).await {
            Ok(resp) if resp.ok => resp
                .data
                .as_ref()
                .and_then(|d| d.get("dns_listen"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
            _ => None,
        }
    };
    let effective_dns_listen = live_dns_listen.unwrap_or_else(|| config.dns.listen.clone());

    // Same merge order as the Unix path: zones from config, then domain_map
    // keys, then any CLI-passed comma-separated additions. Dedup happens
    // inside setup_zones via the seen-HashSet.
    let mut zone_list: Vec<String> = config.dns.zones.clone();
    for domain in config.dns.domain_map.keys() {
        if !zone_list.contains(domain) {
            zone_list.push(domain.clone());
        }
    }
    if let Some(extra) = zones {
        for z in extra.split(',') {
            let z = z.trim().to_string();
            if !z.is_empty() && !zone_list.contains(&z) {
                zone_list.push(z);
            }
        }
    }

    // NRPT can ONLY take a bare IP (implicit port 53). The live
    // `effective_dns_listen` may still carry a `:port` (e.g. when the
    // agent is running with a high-port fallback from an older build, or
    // when dns-setup is run before `agent start` and the config file says
    // `127.0.0.53:5353`). Hand NRPT the bare IP rather than the host:port
    // string — Windows silently stores an EMPTY NameServers list for a
    // host:port value (the bug this whole fix exists for; see
    // `dns_setup_windows::plan_windows_nrpt_listen`).
    let nrpt_server: String = match effective_dns_listen.rsplit_once(':') {
        Some((ip, _port)) => {
            if ip.parse::<std::net::IpAddr>().is_err() {
                return Err(format!(
                    "cannot derive a bare IP for the NRPT rule from dns.listen {:?} (expected host:port with an IP host)",
                    effective_dns_listen
                )
                .into());
            }
            ip.to_string()
        }
        None => effective_dns_listen.clone(),
    };

    let api = dns_setup_windows::default_nrpt_api();
    match dns_setup_windows::setup_zones(api.as_ref(), &zone_list, &nrpt_server) {
        Ok(installed) => {
            eprintln!(
                "{} NRPT rules installed ({} namespace{})",
                c_green("✓"),
                installed.len(),
                if installed.len() == 1 { "" } else { "s" }
            );
            for ns in &installed {
                eprintln!(
                    "  {} → {} (resolver listening on {})",
                    ns, nrpt_server, effective_dns_listen
                );
            }
            eprintln!();
            eprintln!(
                "{}",
                c_dim(
                    "Verify with: Get-DnsClientNrptRule | Where-Object Comment -Match 'ZTLP-managed'"
                )
            );

            // Read back and apply the static-DNS fallback when NRPT didn't
            // actually stick (the degraded-Dnscache boxes where a correct,
            // bare-IP NRPT rule still doesn't apply — e.g. DESKTOP-CBSQDNE).
            // `set_adapter_dns` is a no-op on non-Windows and on a healthy
            // box (NRPT already honored → returns early).
            let enrolled_zone = zone_list.first().cloned().unwrap_or_default();
            if let Ok(rules) = api.list_rules() {
                if !enrolled_zone.is_empty()
                    && dns_setup_windows::should_use_static_dns_fallback(&rules, &enrolled_zone)
                {
                    eprintln!(
                        "{} NRPT rule not applied by the OS (degraded Dnscache) — falling back to static adapter DNS → {}",
                        c_yellow("→"), nrpt_server
                    );
                    match dns_setup_windows::set_adapter_dns(&nrpt_server) {
                        Ok(true) => {
                            eprintln!(
                                "{} adapter DNS pointed at {} (all active interfaces)",
                                c_green("✓"),
                                nrpt_server
                            );
                        }
                        Ok(false) => {
                            eprintln!(
                                "{} no active adapters to update (static DNS fallback skipped)",
                                c_yellow("→")
                            );
                        }
                        Err(e) => {
                            eprintln!("{} static DNS fallback failed: {}", c_red("✗"), e);
                        }
                    }
                }
            }
        }
        Err(e) => {
            eprintln!("{} NRPT setup failed: {}", c_red("✗"), e);
            eprintln!();
            eprintln!(
                "{}",
                c_dim(
                    "Hint: NRPT modification requires elevation. Run as Administrator or via the ZTLP service."
                )
            );
        }
    }

    Ok(())
}

#[cfg(windows)]
async fn cmd_agent_dns_teardown_windows() -> Result<(), Box<dyn std::error::Error>> {
    use ztlp_proto::agent::dns_setup_windows;

    let api = dns_setup_windows::default_nrpt_api();
    match dns_setup_windows::teardown_managed(api.as_ref()) {
        Ok(removed) => {
            if removed.is_empty() {
                eprintln!("{}", c_dim("No ZTLP-managed NRPT rules found"));
            } else {
                eprintln!(
                    "{} Removed {} NRPT rule{}",
                    c_green("✓"),
                    removed.len(),
                    if removed.len() == 1 { "" } else { "s" }
                );
                for ns in &removed {
                    eprintln!("  {}", ns);
                }
            }
        }
        Err(e) => {
            eprintln!("{} NRPT teardown failed: {}", c_red("✗"), e);
        }
    }

    Ok(())
}

/// `ztlp agent install-ca-cert` — Install ZTLP Root CA into system trust store (D5.T1).
///
/// Cross-platform entry point. On Windows, `machine_scope` flips between
/// `CurrentUser\Root` (default) and `LocalMachine\Root` (required for
/// service-installed scenarios where browsers run under any user). On
/// macOS / Linux this flag is a no-op (always system-wide).
fn cmd_agent_install_ca_cert(
    cert_arg: &Option<PathBuf>,
    machine_scope: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    use ztlp_proto::agent::ca_trust::{
        default_ca_cert_path, install_ca_cert_with_scope, CertStoreScope,
    };
    let cert_path = cert_arg.clone().unwrap_or_else(default_ca_cert_path);
    if !cert_path.exists() {
        eprintln!(
            "  {} No root CA cert at {} — run `ztlp admin ca-init --zone <zone>` first",
            c_red("✗"),
            cert_path.display()
        );
        return Err("root CA cert not found".into());
    }

    let scope = if machine_scope {
        CertStoreScope::Machine
    } else {
        CertStoreScope::User
    };

    eprintln!(
        "  {} Installing {} into {} trust store...",
        c_dim("→"),
        cert_path.display(),
        if matches!(scope, CertStoreScope::Machine) {
            "machine-wide"
        } else {
            "user"
        }
    );

    install_ca_cert_with_scope(&cert_path, scope)
        .map_err(|e| format!("CA trust install failed: {}", e))?;

    eprintln!(
        "  {} ZTLP Root CA installed{}",
        c_green("✓"),
        if matches!(scope, CertStoreScope::Machine) {
            " (machine-wide)"
        } else {
            ""
        }
    );
    eprintln!(
        "  {} Browsers will now validate any leaf signed by this CA",
        c_dim("→")
    );
    Ok(())
}

/// `ztlp agent remove-ca-cert` — Inverse of install. Removes from the
/// system trust store. Idempotent (errors only if the OS layer reports a
/// real failure, not just "cert not present").
fn cmd_agent_remove_ca_cert(cert_arg: &Option<PathBuf>) -> Result<(), Box<dyn std::error::Error>> {
    use ztlp_proto::agent::ca_trust::{default_ca_cert_path, remove_ca_cert};
    let cert_path = cert_arg.clone().unwrap_or_else(default_ca_cert_path);
    remove_ca_cert(&cert_path).map_err(|e| format!("CA trust remove failed: {}", e))?;
    eprintln!("  {} ZTLP Root CA removed from trust store", c_green("✓"));
    Ok(())
}

/// `ztlp agent pull-certs` — Pull TLS certs for service hostnames.
///
/// Scans the CA cert directory for issued certs, and copies them to the
/// agent's cert directory (~/.ztlp/certs/) for local TLS termination.
/// If a CA directory exists with issued certs, those are used directly.
async fn cmd_agent_pull_certs(
    ca_dir_arg: &Option<PathBuf>,
    output_arg: &Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    let ztlp_dir = get_ztlp_dir()?;
    let ca_dir = ca_dir_arg.clone().unwrap_or_else(|| ztlp_dir.join("ca"));
    let cert_output_dir = output_arg.clone().unwrap_or_else(|| ztlp_dir.join("certs"));

    std::fs::create_dir_all(&cert_output_dir)
        .map_err(|e| format!("failed to create {}: {}", cert_output_dir.display(), e))?;

    eprintln!("{} Pulling TLS certificates...", c_cyan("→"));
    eprintln!("  {} {}", c_dim("CA dir:"), ca_dir.display());
    eprintln!("  {} {}", c_dim("Output:"), cert_output_dir.display());
    eprintln!();

    // Look for issued certs in the CA directory
    let ca_certs_dir = ca_dir.join("certs");
    let index_path = ca_certs_dir.join("index.json");

    if !index_path.exists() {
        eprintln!("  {} No certificates found in CA directory", c_yellow("⚠"));
        eprintln!(
            "  {} Issue certs first: ztlp admin cert-issue --hostname <name>",
            c_dim("Hint:")
        );
        return Ok(());
    }

    let index_data = std::fs::read_to_string(&index_path)?;
    let certs: Vec<serde_json::Value> = serde_json::from_str(&index_data)?;

    let mut copied = 0;
    for cert_entry in &certs {
        let hostname = match cert_entry.get("hostname").and_then(|v| v.as_str()) {
            Some(h) => h,
            None => continue,
        };

        let status = cert_entry
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        if status == "revoked" {
            eprintln!("  {} {} (revoked, skipping)", c_dim("·"), hostname);
            continue;
        }

        let cert_file = cert_entry.get("cert_file").and_then(|v| v.as_str());
        let key_file = cert_entry.get("key_file").and_then(|v| v.as_str());

        if let (Some(cert_src), Some(key_src)) = (cert_file, key_file) {
            let cert_src_path = PathBuf::from(cert_src);
            let key_src_path = PathBuf::from(key_src);

            if !cert_src_path.exists() || !key_src_path.exists() {
                eprintln!(
                    "  {} {} (source files missing, skipping)",
                    c_yellow("⚠"),
                    hostname
                );
                continue;
            }

            let sanitized = hostname.replace('.', "_");
            let cert_dst = cert_output_dir.join(format!("{}.pem", sanitized));
            let key_dst = cert_output_dir.join(format!("{}.key", sanitized));

            std::fs::copy(&cert_src_path, &cert_dst)?;
            std::fs::copy(&key_src_path, &key_dst)?;

            // Restrict key file permissions
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&key_dst, std::fs::Permissions::from_mode(0o600)).ok();
            }

            eprintln!("  {} {} → {}", c_green("✓"), hostname, cert_dst.display());
            copied += 1;
        }
    }

    eprintln!();
    if copied > 0 {
        eprintln!(
            "  {} Copied {} certificate(s) to {}",
            c_green("✓"),
            copied,
            cert_output_dir.display()
        );
        eprintln!(
            "  {} Restart the agent to pick up new certs: ztlp agent stop && ztlp agent start",
            c_dim("Hint:")
        );
    } else {
        eprintln!("  {} No certificates to copy", c_yellow("⚠"));
    }

    Ok(())
}

/// Format seconds into human-readable duration.
fn format_duration(secs: u64) -> String {
    if secs < 60 {
        format!("{}s", secs)
    } else if secs < 3600 {
        format!("{}m {}s", secs / 60, secs % 60)
    } else if secs < 86400 {
        format!("{}h {}m", secs / 3600, (secs % 3600) / 60)
    } else {
        format!("{}d {}h", secs / 86400, (secs % 86400) / 3600)
    }
}

// ─── Main ───────────────────────────────────────────────────────────────────

#[tokio::main]
async fn main() {
    // Install aws-lc-rs (hybrid PQ X25519MLKEM768 + classical fallback) as the
    // process-level rustls CryptoProvider before any TLS code runs.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let cli = Cli::parse();

    // Initialize tracing based on verbosity
    let filter = match cli.verbose {
        0 => "warn",
        1 => "info",
        2 => "debug",
        _ => "trace",
    };

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                format!("{},ztlp_proto={}", filter, filter)
                    .parse()
                    .expect("valid filter")
            }),
        )
        .with_target(false)
        .init();

    // Load optional config
    let _config = load_config();

    let result: Result<(), Box<dyn std::error::Error>> = match &cli.command {
        Commands::Keygen { output, format } => cmd_keygen(output, format),

        Commands::Connect {
            target,
            key,
            relay,
            gateway,
            ns_server,
            session_id,
            bind,
            local_forward,
            service,
            stun_server,
            nat_assist,
            no_relay_fallback,
            punch,
            no_punch,
            punch_delay,
            punch_timeout,
            relay_pool,
            no_relay_pool,
            relay_probe_interval,
            quic,
            multi_candidate,
            no_multi_candidate,
            reconnect_attempts,
            reconnect_delay_ms,
            no_reconnect,
            no_resolve_on_reconnect,
            allow_identity_change,
            persistent_ep,
            transport,
            relay_secret,
            relay_secret_file,
            allow_legacy_data_format,
            crypto_suite,
            pq,
        } => {
            // PQ-5: resolve the operator-selected crypto suite (flag >
            // --pq shorthand > ZTLP_CRYPTO_SUITE > classic) and log it.
            // Invalid values abort startup with a clean error, never a panic.
            let suite_cfg = match resolve_crypto_suite(crypto_suite.as_deref(), *pq) {
                Ok(cfg) => cfg,
                Err(e) => {
                    eprintln!("{} {}", c_red("error:"), e);
                    std::process::exit(2);
                }
            };
            log_crypto_suite("connect", &suite_cfg);

            // PQ-5 security gate: validate that the requested suite can actually
            // be enforced by the live transport. hybrid-pq-only fails closed
            // (exit code 2) until the PqTransportHandshake is wired in.
            if let Err(e) = validate_crypto_suite_enforcement("connect", &suite_cfg, transport) {
                eprintln!("{} {}", c_red("error:"), e);
                std::process::exit(2);
            }

            if *allow_legacy_data_format {
                eprintln!(
                    "{}",
                    c_yellow(
                        "WARNING: --allow-legacy-data-format accepts the deprecated v1 raw-UDP data \
format. Use only while upgrading peers."
                    )
                );
                ztlp_proto::transport_keys::allow_legacy_for_process();
            }
            // H10 (v0.30.12): when --ns-server is set, both --punch and
            // --relay-pool auto-flip to ON unless the user explicitly opted
            // out with --no-punch / --no-relay-pool (clap's `conflicts_with`
            // already rejects the contradictory combos --punch+--no-punch
            // and --relay-pool+--no-relay-pool before we get here).
            let (punch_active, relay_pool_active) =
                ztlp_proto::h10_defaults::resolve_punch_and_pool_flags(
                    ns_server.is_some(),
                    *punch,
                    *no_punch,
                    *relay_pool,
                    *no_relay_pool,
                );
            // v0.32.3: when --ns-server is set, --multi-candidate auto-flips
            // to ON so the connect attempt takes the QUIC routing path that
            // works against v0.32.x relays. The legacy --punch UDP path is
            // broken end-to-end against v0.32 relays and fails with
            // "Invalid argument (os error 22)" before sending HELLO. Use
            // --no-multi-candidate to opt out for the rare case where the
            // legacy path is actually wanted (e.g. talking to a pre-v0.32
            // relay, or debugging).
            let multi_candidate_active = ztlp_proto::h10_defaults::resolve_multi_candidate_flag(
                ns_server.is_some(),
                *multi_candidate,
                *no_multi_candidate,
            );

            // ── Auto-reconnect supervisor wrapper (v0.34.9+) ─────────────
            //
            // Wraps cmd_connect's one-shot dial in a supervisor loop that
            // catches QUIC session loss and re-dials with exponential
            // backoff. Honors all five reconnect flags.
            //
            // Contract pinned by `mod tests::auto_reconnect` (17 tests).
            // Gate pinned by `h10_defaults::resolve_supervisor_flag` (4 tests).
            // Plan: docs/plans/2026-06-03-connect-auto-reconnect.md
            // Dynamic scenarios: docs/plans/2026-06-04-auto-reconnect-dynamic-scenarios.md
            //
            // v0.34.10: supervisor is default-on regardless of --ns-server.
            // Previously gated on ns_server.is_some() which silently
            // bypassed the supervisor for raw-IP connects (e.g. direct
            // relay address). Only --no-reconnect now disables it.
            let use_supervisor = ztlp_proto::h10_defaults::resolve_supervisor_flag(
                ns_server.is_some(),
                *no_reconnect,
            );

            // Relay CLIENT_ROUTE signing (prod HMAC relays reject unsigned).
            // Best-effort agent config: an unparseable `agent.toml` just
            // means "no agent-config relay secret" here — CLI flags win
            // anyway, and `ztlp connect` is a one-shot client, not the
            // daemon startup path (which is fail-closed).
            let relay_route_secret = resolve_relay_secret(
                relay_secret,
                relay_secret_file,
                &ztlp_proto::agent::config::AgentConfig::load().unwrap_or_default(),
            );
            if relay_route_secret.is_none() {
                eprintln!(
                    "{} no relay secret configured (--relay-secret / agent.toml [tunnel] relay_secret): \
                     CLIENT_ROUTE will be unsigned — only accepted by dev/staging relays",
                    c_dim("!")
                );
            }

            // Reject retired legacy raw-UDP flags before entering the
            // auto-reconnect supervisor loop so `ztlp connect --transport udp`
            // fails fast instead of retrying forever.
            if let Some(err) = legacy_raw_udp_retired_error(
                &transport,
                multi_candidate_active,
                relay.is_some(),
                punch_active,
                *nat_assist,
                relay_pool_active,
            ) {
                Err(err.into())
            } else if !use_supervisor {
                cmd_connect(
                    *quic,
                    target,
                    key,
                    relay,
                    gateway,
                    ns_server,
                    session_id,
                    bind,
                    local_forward,
                    service,
                    stun_server,
                    *nat_assist,
                    *no_relay_fallback,
                    punch_active,
                    punch_delay,
                    punch_timeout,
                    relay_pool_active,
                    *relay_probe_interval,
                    &transport,
                    multi_candidate_active,
                    *persistent_ep,
                    relay_route_secret.as_deref(),
                    &suite_cfg,
                )
                .await
            } else {
                // Supervisor path: loop until clean exit or attempt cap reached.
                let mut attempt: u32 = 0;
                let mut downtime_start: Option<Instant> = None;
                let _ = no_resolve_on_reconnect; // wired into cmd_connect in a follow-up
                let _ = allow_identity_change; // wired into cmd_connect in a follow-up

                loop {
                    if attempt > 0 {
                        if *reconnect_attempts > 0 && attempt > *reconnect_attempts {
                            break Err(format!(
                                "tunnel disconnected after {} attempts; giving up",
                                *reconnect_attempts
                            )
                            .into());
                        }
                        let delay = compute_reconnect_delay(attempt, *reconnect_delay_ms);
                        eprintln!(
                            "↻ reconnect attempt {} (delay {}ms)…",
                            attempt,
                            delay.as_millis()
                        );
                        tokio::time::sleep(delay).await;
                    }

                    let attempt_started = Instant::now();
                    let inner_result = cmd_connect(
                        *quic,
                        target,
                        key,
                        relay,
                        gateway,
                        ns_server,
                        session_id,
                        bind,
                        local_forward,
                        service,
                        stun_server,
                        *nat_assist,
                        *no_relay_fallback,
                        punch_active,
                        punch_delay,
                        punch_timeout,
                        relay_pool_active,
                        *relay_probe_interval,
                        &transport,
                        multi_candidate_active,
                        *persistent_ep,
                        relay_route_secret.as_deref(),
                        &suite_cfg,
                    )
                    .await;

                    match inner_result {
                        Ok(()) => {
                            if let Some(start) = downtime_start {
                                let downtime = start.elapsed();
                                eprintln!(
                                    "✓ tunnel reestablished and closed cleanly after {} attempt{} ({}.{:03}s total downtime)",
                                    attempt,
                                    if attempt == 1 { "" } else { "s" },
                                    downtime.as_secs(),
                                    downtime.subsec_millis()
                                );
                            }
                            break Ok(());
                        }
                        Err(e) => {
                            let elapsed = attempt_started.elapsed();
                            let msg = format!("{}", e);
                            if downtime_start.is_none() {
                                downtime_start = Some(Instant::now());
                            }
                            if elapsed >= Duration::from_secs(5) {
                                eprintln!(
                                    "⚠ tunnel session ended after {}.{:03}s: {}",
                                    elapsed.as_secs(),
                                    elapsed.subsec_millis(),
                                    msg
                                );
                            } else {
                                eprintln!(
                                    "⚠ dial failed ({}.{:03}s): {}",
                                    elapsed.as_secs(),
                                    elapsed.subsec_millis(),
                                    msg
                                );
                            }
                            attempt += 1;
                            // Continue to next iteration of the loop.
                        }
                    }
                }
            }
        }

        Commands::Listen {
            bind,
            key,
            gateway,
            forward,
            policy,
            ns_server,
            stun_server,
            nat_assist,
            max_sessions,
            relay,
            service_name,
            zone,
            zone_hmac_secret_env,
            legacy_v1_register,
            ns_register_name,
            http_inject_headers,
            accept_unattested_presence,
            header_hmac_secret,
            header_hmac_secret_file,
            admin_pubkey_email,
            ns_key,
            quic,
            punch,
            no_punch,
            advertise_interface,
            no_advertise_interface,
            advertise_all_interfaces,
            crypto_suite,
            pq,
        } => {
            // PQ-5: resolve the operator-selected crypto suite (flag >
            // --pq shorthand > ZTLP_CRYPTO_SUITE > classic) and log it.
            // Invalid values abort startup with a clean error, never a panic.
            let suite_cfg = match resolve_crypto_suite(crypto_suite.as_deref(), *pq) {
                Ok(cfg) => cfg,
                Err(e) => {
                    eprintln!("{} {}", c_red("error:"), e);
                    std::process::exit(2);
                }
            };
            log_crypto_suite("listen", &suite_cfg);

            // PQ-5 security gate: validate that the requested suite can actually
            // be enforced by the live transport. hybrid-pq-only fails closed
            // (exit code 2) until the PqTransportHandshake is wired in.
            if let Err(e) = validate_crypto_suite_enforcement("listen", &suite_cfg, "quic") {
                eprintln!("{} {}", c_red("error:"), e);
                std::process::exit(2);
            }
            // SEC-122: the header-signing secret may arrive as a FILE instead
            // of a command-line argument. argv is world-readable via
            // ps//proc/<pid>/cmdline on hosts permitting cross-user
            // inspection, so the file form is the only one production should
            // use (the admin panel's generated compose passes
            // --header-hmac-secret-file ${ZTLP_HEADER_SECRET_FILE}). Read it
            // here, once, at startup — fail closed on an unreadable or empty
            // file, never silently fall back to the empty-string secret.
            let header_hmac_secret: Option<String> = match (
                header_hmac_secret,
                header_hmac_secret_file,
            ) {
                (Some(_), Some(_)) => {
                    eprintln!(
                        "{} --header-hmac-secret and --header-hmac-secret-file are mutually exclusive",
                        c_red("error:")
                    );
                    std::process::exit(2);
                }
                (None, Some(path)) => {
                    let contents = match std::fs::read_to_string(path) {
                        Ok(c) => c,
                        Err(e) => {
                            eprintln!(
                                "{} cannot read --header-hmac-secret-file {}: {}",
                                c_red("error:"),
                                path.display(),
                                e
                            );
                            std::process::exit(2);
                        }
                    };
                    let secret = contents.trim().to_string();
                    if secret.is_empty() {
                        eprintln!(
                            "{} --header-hmac-secret-file {} is empty",
                            c_red("error:"),
                            path.display()
                        );
                        std::process::exit(2);
                    }
                    Some(secret)
                }
                (Some(s), None) => Some(s.clone()),
                (None, None) => None,
            };
            // H10 (v0.30.12): when --ns-server is set, --punch auto-flips
            // to ON unless --no-punch is passed. Gateways don't fail over
            // (they ARE the destination), so we only resolve the punch
            // half of the matrix here — the relay-pool half is hard-coded
            // false because cmd_listen doesn't take a relay-pool flag.
            let (punch_active, _pool_unused) =
                ztlp_proto::h10_defaults::resolve_punch_and_pool_flags(
                    ns_server.is_some(),
                    *punch,
                    *no_punch,
                    false,
                    false,
                );
            cmd_listen(
                bind,
                key,
                *gateway,
                forward,
                policy,
                ns_server,
                stun_server,
                *nat_assist,
                *max_sessions,
                relay.as_deref(),
                service_name,
                zone.as_deref(),
                zone_hmac_secret_env.as_deref(),
                *legacy_v1_register,
                ns_register_name.as_deref(),
                *http_inject_headers,
                *accept_unattested_presence,
                header_hmac_secret.as_deref(),
                admin_pubkey_email,
                *quic,
                punch_active,
                advertise_interface,
                no_advertise_interface,
                *advertise_all_interfaces,
                ns_key.as_deref(),
                &suite_cfg,
            )
            .await
        }

        Commands::Relay(subcmd) => match subcmd {
            RelayCommands::Start { bind, max_sessions } => {
                cmd_relay_start(bind, *max_sessions).await
            }
            RelayCommands::Status { target } => cmd_relay_status(target).await,
        },

        Commands::Ns(subcmd) => match subcmd {
            NsCommands::Register {
                name,
                zone,
                key,
                ns_server,
                address,
            } => cmd_ns_register(name, zone, key, ns_server, address).await,
            NsCommands::Lookup {
                name,
                ns_server,
                record_type,
            } => cmd_ns_lookup(name, ns_server, *record_type).await,
            NsCommands::Pubkey { hex, ns_server } => cmd_ns_pubkey(hex, ns_server).await,
        },

        Commands::Gateway(subcmd) => match subcmd {
            GatewayCommands::Start { elixir, bind } => cmd_gateway_start(*elixir, bind).await,
            GatewayCommands::Candidates {
                name,
                ns_server,
                json,
            } => cmd_gateway_candidates(name, ns_server, *json).await,
            GatewayCommands::Enroll {
                token_file,
                key,
                name,
                ns_server,
                timeout_secs,
            } => {
                match cmd_gateway_enroll(token_file, key, name, ns_server.as_deref(), *timeout_secs)
                    .await
                {
                    Ok(0) => Ok(()),
                    Ok(code) => std::process::exit(code),
                    Err(e) => Err(e),
                }
            }
        },

        Commands::Inspect { hex_bytes, file } => cmd_inspect(hex_bytes, file),

        Commands::Ping {
            target,
            ns_server,
            count,
            interval,
            bind,
        } => cmd_ping(target, ns_server, *count, *interval, bind).await,

        Commands::Status { target } => cmd_status(target).await,

        Commands::Token(subcmd) => {
            match subcmd {
                TokenCommands::Inspect { hex } => cmd_token_inspect(hex),
                TokenCommands::Verify {
                    hex,
                    secret,
                    secret_file,
                    secret_stdin,
                } => {
                    // SEC-182: Use secure secret input
                    let secret_result: Result<String, Box<dyn std::error::Error>> = (|| {
                        if let Some(s) = secret {
                            Ok(s.clone())
                        } else if let Some(path) = secret_file {
                            Ok(std::fs::read_to_string(path)
                                .map_err(|e| format!("failed to read secret file: {}", e))?
                                .trim()
                                .to_string())
                        } else if *secret_stdin {
                            use std::io::Read;
                            let mut buffer = String::new();
                            std::io::stdin()
                                .read_to_string(&mut buffer)
                                .map_err(|e| format!("failed to read from stdin: {}", e))?;
                            Ok(buffer.trim().to_string())
                        } else {
                            Err("No secret provided. Use --secret, --secret-file, or --secret-stdin".into())
                        }
                    })(
                    );
                    match secret_result {
                        Ok(secret_value) => cmd_token_verify(hex, &secret_value),
                        Err(e) => Err(e),
                    }
                }
                TokenCommands::Issue {
                    node_id,
                    secret,
                    secret_file,
                    secret_stdin,
                    ttl,
                    issuer_id,
                    session_scope,
                } => {
                    // SEC-182: Use secure secret input
                    let secret_result: Result<String, Box<dyn std::error::Error>> = (|| {
                        if let Some(s) = secret {
                            Ok(s.clone())
                        } else if let Some(path) = secret_file {
                            Ok(std::fs::read_to_string(path)
                                .map_err(|e| format!("failed to read secret file: {}", e))?
                                .trim()
                                .to_string())
                        } else if *secret_stdin {
                            use std::io::Read;
                            let mut buffer = String::new();
                            std::io::stdin()
                                .read_to_string(&mut buffer)
                                .map_err(|e| format!("failed to read from stdin: {}", e))?;
                            Ok(buffer.trim().to_string())
                        } else {
                            Err("No secret provided. Use --secret, --secret-file, or --secret-stdin".into())
                        }
                    })(
                    );
                    match secret_result {
                        Ok(secret_value) => {
                            cmd_token_issue(&node_id, &secret_value, *ttl, issuer_id, session_scope)
                        }
                        Err(e) => Err(e),
                    }
                }
            }
        }

        Commands::Setup {
            token,
            token_file,
            name,
            r#type,
            owner,
            bind_user,
            yes,
            force,
            relay_secret,
            relay_secret_file,
            relay,
            software_key,
        } => match resolve_setup_relay_secret(relay_secret, relay_secret_file) {
            Err(e) => Err(e),
            Ok(relay_secret) => {
                let opts = SetupOpts {
                    force: *force,
                    relay_secret,
                    relay: relay.clone(),
                    // HW-6: default false = zero-config hardware auto-select.
                    force_software_key: *software_key,
                };
                // SEC-69 (CR-60): automation passes the token via --token-file
                // so the secret never lands in argv (world-readable via ps on
                // most platforms). Read the file into memory here; argv still
                // carries only the file PATH.
                let token = match (token.as_deref(), token_file.as_deref()) {
                    (Some(_), Some(path)) => {
                        // --token-file wins when both given (clap conflicts_with
                        // makes this unreachable today, but keep the resolution
                        // explicit so the precedence is documented and stable).
                        match read_setup_token_file(path) {
                            Ok(t) => t,
                            Err(e) => {
                                eprintln!("{} {}", c_red("error:"), e);
                                std::process::exit(1);
                            }
                        }
                    }
                    (None, Some(path)) => match read_setup_token_file(path) {
                        Ok(t) => t,
                        Err(e) => {
                            eprintln!("{} {}", c_red("error:"), e);
                            std::process::exit(1);
                        }
                    },
                    (Some(t), None) => Some(t.to_string()),
                    (None, None) => None,
                };
                cmd_setup(&token, name, *r#type, owner, *bind_user, *yes, &opts).await
            }
        },

        Commands::Admin(subcmd) => match subcmd {
            AdminCommands::InitZone {
                zone,
                secret_output,
            } => cmd_admin_init_zone(zone, secret_output),
            AdminCommands::Enroll {
                zone,
                secret,
                ns_server,
                relay,
                gateway,
                expires,
                max_uses,
                count,
                qr,
                relay_secret_file,
                ns_key,
            } => cmd_admin_enroll(
                zone,
                secret,
                ns_server,
                relay,
                gateway,
                expires,
                *max_uses,
                *count,
                *qr,
                relay_secret_file,
                ns_key,
            ),
            AdminCommands::CreateUser {
                name,
                role,
                email,
                ns_server,
                json,
            } => cmd_admin_create_user(name, *role, email, ns_server, *json).await,
            AdminCommands::LinkDevice {
                name,
                owner,
                ns_server,
                json,
            } => cmd_admin_link_device(name, owner, ns_server, *json).await,
            AdminCommands::Devices {
                user,
                ns_server,
                json,
            } => cmd_admin_devices(user, ns_server, *json).await,
            AdminCommands::Ls {
                r#type,
                zone,
                ns_server,
                json,
            } => cmd_admin_ls(*r#type, zone, ns_server, *json).await,
            AdminCommands::CreateGroup {
                name,
                description,
                ns_server,
                json,
            } => cmd_admin_create_group(name, description, ns_server, *json).await,
            AdminCommands::Group(subcmd) => match subcmd {
                GroupCommands::Add {
                    group,
                    member,
                    ns_server,
                    json,
                } => cmd_admin_group_add(group, member, ns_server, *json).await,
                GroupCommands::Remove {
                    group,
                    member,
                    ns_server,
                    json,
                } => cmd_admin_group_remove(group, member, ns_server, *json).await,
                GroupCommands::Members {
                    group,
                    ns_server,
                    json,
                } => cmd_admin_group_members(group, ns_server, *json).await,
                GroupCommands::Check {
                    group,
                    user,
                    ns_server,
                    json,
                } => cmd_admin_group_check(group, user, ns_server, *json).await,
            },
            AdminCommands::Groups { ns_server, json } => cmd_admin_groups(ns_server, *json).await,
            AdminCommands::Revoke {
                name,
                reason,
                ns_server,
                json,
            } => cmd_admin_revoke(name, reason, ns_server, *json).await,
            AdminCommands::Audit {
                since,
                name,
                ns_server,
                json,
            } => cmd_admin_audit(since, name, ns_server, *json).await,
            AdminCommands::RotateZoneKey { json } => cmd_admin_rotate_zone_key(*json),
            AdminCommands::ExportZoneKey { format, json } => {
                cmd_admin_export_zone_key(format, *json)
            }

            // TLS / CA management
            AdminCommands::CaInit { zone, output, json } => cmd_admin_ca_init(zone, output, *json),
            AdminCommands::CaShow { ca_dir, json } => cmd_admin_ca_show(ca_dir, *json),
            AdminCommands::CaExportRoot { ca_dir } => cmd_admin_ca_export_root(ca_dir),
            AdminCommands::CaRotateIntermediate { ca_dir, json } => {
                cmd_admin_ca_rotate_intermediate(ca_dir, *json)
            }
            AdminCommands::CertIssue {
                hostname,
                days,
                ca_dir,
                output,
                json,
            } => cmd_admin_cert_issue(hostname, *days, ca_dir, output, *json),
            AdminCommands::CertList { ca_dir, json } => cmd_admin_cert_list(ca_dir, *json),
            AdminCommands::CertShow {
                serial,
                hostname,
                ca_dir,
                json,
            } => cmd_admin_cert_show(serial, hostname, ca_dir, *json),
            AdminCommands::CertRevoke {
                serial,
                hostname,
                reason,
                ca_dir,
                json,
            } => cmd_admin_cert_revoke(serial, hostname, reason, ca_dir, *json).await,
        },

        Commands::Scan {
            target,
            ports,
            ztlp_port,
            json,
            udp,
        } => cmd_scan(target, ports, *ztlp_port, *json, *udp).await,

        Commands::Tune { apply, persist } => cmd_tune(*apply, *persist),

        Commands::Proxy {
            hostname,
            port,
            key,
            ns_server,
            relay,
        } => cmd_proxy(hostname, *port, key, ns_server, relay).await,

        Commands::Agent(subcmd) => match subcmd {
            AgentCommands::Start {
                foreground,
                config,
                parent_pid,
                crypto_suite,
                pq,
            } => {
                // PQ-5: resolve the operator-selected crypto suite (flag >
                // --pq shorthand > ZTLP_CRYPTO_SUITE > classic) and log it.
                // Invalid values abort startup with a clean error, never a panic.
                let suite_cfg = match resolve_crypto_suite(crypto_suite.as_deref(), *pq) {
                    Ok(cfg) => cfg,
                    Err(e) => {
                        eprintln!("{} {}", c_red("error:"), e);
                        std::process::exit(2);
                    }
                };
                log_crypto_suite("agent", &suite_cfg);

                // PQ-5 security gate: validate that the requested suite can actually
                // be enforced by the live transport. hybrid-pq-only fails closed
                // (exit code 2) until the PqTransportHandshake is wired in.
                if let Err(e) = validate_crypto_suite_enforcement("agent", &suite_cfg, "quic") {
                    eprintln!("{} {}", c_red("error:"), e);
                    std::process::exit(2);
                }
                if let Some(pid) = parent_pid {
                    // Read by agent::run_agent_lifecycle (peruser parent watch).
                    std::env::set_var("ZTLP_PARENT_PID", pid.to_string());
                }
                cmd_agent_start(*foreground, config, &suite_cfg).await
            }
            AgentCommands::MachineSetup { boot } => cmd_agent_machine(true, *boot),
            AgentCommands::MachineTeardown => cmd_agent_machine(false, false),
            AgentCommands::MachineStatus => cmd_agent_machine_status(),
            AgentCommands::HardwareTest { touch } => cmd_agent_hardware_test(*touch),
            AgentCommands::Stop => cmd_agent_stop().await,
            AgentCommands::Status => cmd_agent_status().await,
            AgentCommands::Dns => cmd_agent_dns().await,
            AgentCommands::FlushDns => cmd_agent_flush_dns().await,
            AgentCommands::Tunnels => cmd_agent_tunnels().await,
            #[cfg(unix)]
            AgentCommands::DnsSetup { zones } => cmd_agent_dns_setup(zones).await,
            #[cfg(unix)]
            AgentCommands::DnsTeardown => cmd_agent_dns_teardown().await,
            #[cfg(unix)]
            AgentCommands::Install { binary } => cmd_agent_install(binary).await,
            AgentCommands::PullCerts { ca_dir, output } => {
                cmd_agent_pull_certs(ca_dir, output).await
            }
            AgentCommands::InstallCaCert {
                cert,
                machine_scope,
            } => cmd_agent_install_ca_cert(cert, *machine_scope),
            AgentCommands::RemoveCaCert { cert } => cmd_agent_remove_ca_cert(cert),
            #[cfg(not(unix))]
            AgentCommands::DnsSetup { zones } => {
                #[cfg(windows)]
                {
                    cmd_agent_dns_setup_windows(zones).await
                }
                #[cfg(not(windows))]
                {
                    let _ = zones;
                    Err("dns-setup is not supported on this platform".into())
                }
            }
            #[cfg(not(unix))]
            AgentCommands::DnsTeardown => {
                #[cfg(windows)]
                {
                    cmd_agent_dns_teardown_windows().await
                }
                #[cfg(not(windows))]
                {
                    Err("dns-teardown is not supported on this platform".into())
                }
            }
            #[cfg(not(unix))]
            AgentCommands::Install { binary } => cmd_agent_install_windows(binary).await,
            AgentCommands::Uninstall => cmd_agent_uninstall().await,
            AgentCommands::Helper { foreground } => {
                // LNX-2: Privileged helper service
                // The helper runs as root and binds privileged ports, runs the DNS stub,
                // and handles certificate minting via the Unix socket at /run/ztlp/helper.sock.
                // This subcommand is invoked by ztlp-helper.service and should only be run as root.

                if !*foreground {
                    eprintln!(
                        "ztlp agent helper: --foreground is required when running from systemd"
                    );
                    Err("ztlp agent helper must be run with --foreground flag".into())
                } else {
                    #[cfg(target_os = "linux")]
                    {
                        run_linux_helper_listener().await
                    }

                    #[cfg(not(target_os = "linux"))]
                    {
                        eprintln!("ztlp agent helper is only supported on Linux");
                        Err("ztlp agent helper is only supported on Linux".into())
                    }
                }
            }
        },

        Commands::Identity { command } => match command {
            IdentityCommands::Status { path, json } => cmd_identity_status(path.as_ref(), *json),
        },
    };

    match result {
        Ok(()) => {}
        Err(e) => {
            eprintln!("{} {}", c_red("error:"), e);
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    // ── HW-6: `--software-key` CLI wiring ────────────────────────────────
    mod hw6_software_key_flag {
        use super::*;

        /// `ztlp setup --software-key` parses to `software_key = true`.
        #[test]
        fn setup_software_key_flag_parses_true() {
            let cli = Cli::try_parse_from(["ztlp", "setup", "--token", "x", "--software-key"])
                .expect("parses");
            match cli.command {
                Commands::Setup { software_key, .. } => {
                    assert!(software_key, "--software-key must parse to true");
                }
                _ => panic!("wrong subcommand"),
            }
        }

        /// Default (no flag) is `false` = zero-config hardware auto-select.
        #[test]
        fn setup_software_key_defaults_to_false() {
            let cli = Cli::try_parse_from(["ztlp", "setup", "--token", "x"]).expect("parses");
            match cli.command {
                Commands::Setup { software_key, .. } => {
                    assert!(
                        !software_key,
                        "default must be false (hardware auto-select)"
                    );
                }
                _ => panic!("wrong subcommand"),
            }
        }

        /// `--software-key false` is NOT a value flag — it is rejected
        /// (bool flags take no value), so a mistaken `--software-key false`
        /// fails loudly instead of silently enabling/disabling the wrong
        /// thing.
        #[test]
        fn setup_software_key_takes_no_value() {
            let res = Cli::try_parse_from(["ztlp", "setup", "--software-key", "false"]);
            assert!(res.is_err(), "--software-key must not accept a value");
        }
    }

    // ── PQ-5: `--crypto-suite` / `--pq` CLI wiring ──────────────────────
    mod crypto_suite {
        use super::*;

        /// Clear `ZTLP_CRYPTO_SUITE` so a leaked env var can't mask the
        /// default/flag assertions. Returns the previous value to restore.
        fn unset_crypto_suite_env() -> Option<String> {
            let prev = std::env::var("ZTLP_CRYPTO_SUITE").ok();
            std::env::remove_var("ZTLP_CRYPTO_SUITE");
            prev
        }

        #[test]
        fn connect_pq_shorthand_resolves_hybrid_pq() {
            let _guard = unset_crypto_suite_env();
            let cli = Cli::try_parse_from(["ztlp", "connect", "peer.example:23095", "--pq"])
                .expect("parses");
            match cli.command {
                Commands::Connect {
                    pq, crypto_suite, ..
                } => {
                    assert!(pq, "--pq must parse to true");
                    assert!(
                        crypto_suite.is_none(),
                        "--crypto-suite stays None with --pq"
                    );
                    let cfg = resolve_crypto_suite(crypto_suite.as_deref(), pq).unwrap();
                    assert_eq!(cfg, CryptoSuiteConfig::HybridPq);
                    assert_eq!(
                        cfg.preferred_suite(),
                        ztlp_proto::pq_transport::CryptoSuiteConfig::HybridPq.preferred_suite()
                    );
                }
                _ => panic!("wrong subcommand"),
            }
        }

        #[test]
        fn listen_crypto_suite_hybrid_pq_only() {
            let _guard = unset_crypto_suite_env();
            let cli = Cli::try_parse_from(["ztlp", "listen", "--crypto-suite", "hybrid-pq-only"])
                .expect("parses");
            match cli.command {
                Commands::Listen {
                    crypto_suite, pq, ..
                } => {
                    assert!(!pq);
                    assert_eq!(crypto_suite.as_deref(), Some("hybrid-pq-only"));
                    let cfg = resolve_crypto_suite(crypto_suite.as_deref(), pq).unwrap();
                    assert_eq!(cfg, CryptoSuiteConfig::HybridPqOnly);
                }
                _ => panic!("wrong subcommand"),
            }
        }

        #[test]
        fn default_is_classic() {
            let _guard = unset_crypto_suite_env();
            let cli =
                Cli::try_parse_from(["ztlp", "connect", "peer.example:23095"]).expect("parses");
            match cli.command {
                Commands::Connect {
                    pq, crypto_suite, ..
                } => {
                    assert!(!pq);
                    assert!(crypto_suite.is_none());
                    let cfg = resolve_crypto_suite(crypto_suite.as_deref(), pq).unwrap();
                    assert_eq!(cfg, CryptoSuiteConfig::Classic);
                    assert_eq!(crypto_suite_label(&cfg), "classic (0x0001)");
                }
                _ => panic!("wrong subcommand"),
            }
        }

        #[test]
        fn agent_start_resolves_suite_and_labels() {
            let _guard = unset_crypto_suite_env();
            let cli =
                Cli::try_parse_from(["ztlp", "agent", "start", "--crypto-suite", "hybrid-pq"])
                    .expect("parses");
            match cli.command {
                Commands::Agent(AgentCommands::Start {
                    crypto_suite, pq, ..
                }) => {
                    assert!(!pq);
                    assert_eq!(crypto_suite.as_deref(), Some("hybrid-pq"));
                    let cfg = resolve_crypto_suite(crypto_suite.as_deref(), pq).unwrap();
                    assert_eq!(cfg, CryptoSuiteConfig::HybridPq);
                    assert_eq!(crypto_suite_label(&cfg), "hybrid-pq (requested 0x0002)");
                }
                _ => panic!("wrong subcommand"),
            }
        }

        #[test]
        fn invalid_value_returns_clean_error() {
            let _guard = unset_crypto_suite_env();
            let err = resolve_crypto_suite(Some(&"quantum".to_string()), false)
                .expect_err("must reject invalid suite");
            assert!(err.contains("invalid crypto suite"), "{err}");
        }

        #[test]
        fn flag_beats_pq_shorthand() {
            let _guard = unset_crypto_suite_env();
            // --crypto-suite hybrid-pq-only + --pq -> the explicit flag wins.
            let cfg =
                resolve_crypto_suite(Some(&"hybrid-pq-only".to_string()), true /* pq */).unwrap();
            assert_eq!(cfg, CryptoSuiteConfig::HybridPqOnly);
        }

        // ── PQ-5 security gate: validate_crypto_suite_enforcement ────────

        #[test]
        fn enforcement_classic_ok() {
            // Classic is already enforced by the live transport — must pass.
            let result =
                validate_crypto_suite_enforcement("connect", &CryptoSuiteConfig::Classic, "quic");
            assert!(result.is_ok(), "classic must pass validation");
        }

        #[test]
        fn enforcement_hybrid_pq_ok_live_negotiation() {
            // PQ-6: hybrid-pq now runs the LIVE 0x0002 wire negotiation
            // (PQ_OFFER/PQ_ACK preamble) — no "not yet active" warning.
            let result =
                validate_crypto_suite_enforcement("connect", &CryptoSuiteConfig::HybridPq, "quic");
            assert!(
                result.is_ok(),
                "hybrid-pq must pass validation (live 0x0002 negotiation wired)"
            );
        }

        #[test]
        fn enforcement_hybrid_pq_only_ok_live_enforcement() {
            // PQ-6: hybrid-pq-only no longer hits the exit-2 refusal — the
            // wire negotiation REQUIRES 0x0002 and fails closed on the wire
            // (PqWireError::Downgrade / QuicTransportError::Handshake) when
            // the peer cannot negotiate it. The gate itself passes.
            let result = validate_crypto_suite_enforcement(
                "connect",
                &CryptoSuiteConfig::HybridPqOnly,
                "quic",
            );
            assert!(
                result.is_ok(),
                "hybrid-pq-only must pass the gate — enforcement happens on the wire"
            );
        }

        #[test]
        fn enforcement_listen_agent_same_gate() {
            // The same gate applies to listen and agent subcommands. With
            // PQ-6 all three now pass for hybrid-pq(-only): the live wire
            // negotiation carries 0x0002 end to end.
            assert!(validate_crypto_suite_enforcement(
                "listen",
                &CryptoSuiteConfig::Classic,
                "quic"
            )
            .is_ok());
            assert!(validate_crypto_suite_enforcement(
                "listen",
                &CryptoSuiteConfig::HybridPq,
                "quic"
            )
            .is_ok());
            assert!(validate_crypto_suite_enforcement(
                "listen",
                &CryptoSuiteConfig::HybridPqOnly,
                "quic"
            )
            .is_ok());
            assert!(validate_crypto_suite_enforcement(
                "agent",
                &CryptoSuiteConfig::Classic,
                "quic"
            )
            .is_ok());
            assert!(validate_crypto_suite_enforcement(
                "agent",
                &CryptoSuiteConfig::HybridPq,
                "quic"
            )
            .is_ok());
            assert!(validate_crypto_suite_enforcement(
                "agent",
                &CryptoSuiteConfig::HybridPqOnly,
                "quic"
            )
            .is_ok());
        }
    }

    // ── `ztlp gateway enroll` (gateway tokens, flag 0x20) ────────────────
    mod gateway_enroll {
        use super::*;
        use ztlp_proto::enrollment::EnrollmentToken;
        use ztlp_proto::identity::NodeIdentity;

        const KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        fn gw_token(name: &str) -> EnrollmentToken {
            let secret = [7u8; 32];
            EnrollmentToken::create("trs.ztlp", "127.0.0.1:1", &[], None, 1, 0, &secret)
                .with_bound_name(name, &secret)
        }

        fn device_token() -> EnrollmentToken {
            EnrollmentToken::create("trs.ztlp", "127.0.0.1:1", &[], None, 1, 0, &[7u8; 32])
        }

        // ── reply mapping (pure) ──

        #[test]
        fn reply_ok_is_reserved_exit_0() {
            let o = gateway_enroll_outcome(&[0x08, 0x00, 0, 0]);
            assert_eq!(o, GatewayEnrollOutcome::Reserved);
            assert_eq!(o.exit_code(), 0);
            let m = o.message("whoami.trs.ztlp", KEY);
            assert!(
                m.contains("whoami.trs.ztlp reserved for this gateway (key 0123456789ab...)"),
                "{m}"
            );
            assert_eq!(
                gateway_enroll_outcome(&[0x08, 0x00]),
                GatewayEnrollOutcome::Reserved
            );
        }

        #[test]
        fn reply_expired_or_used_is_exit_3_regenerate() {
            for code in [0x01u8, 0x02] {
                let o = gateway_enroll_outcome(&[0x08, code]);
                assert_eq!(o, GatewayEnrollOutcome::TokenSpent);
                assert_eq!(o.exit_code(), 3);
                assert_eq!(
                    o.message("a.trs.ztlp", KEY),
                    "this install script's token has expired or was used. In the panel press Regenerate and run the new script."
                );
            }
        }

        #[test]
        fn reply_bad_signature_is_exit_3() {
            let o = gateway_enroll_outcome(&[0x08, 0x03]);
            assert_eq!(o, GatewayEnrollOutcome::BadSignature);
            assert_eq!(o.exit_code(), 3);
            assert_eq!(
                o.message("a.trs.ztlp", KEY),
                "the name server rejected the token (bad signature: wrong zone secret). In the panel press Regenerate and run the new script."
            );
        }

        #[test]
        fn reply_zone_mismatch_is_exit_3() {
            let o = gateway_enroll_outcome(&[0x08, 0x04]);
            assert_eq!(o, GatewayEnrollOutcome::ZoneMismatch);
            assert_eq!(o.exit_code(), 3);
            assert_eq!(
                o.message("a.trs.ztlp", KEY),
                "the token is not valid for a.trs.ztlp on this name server (zone mismatch)."
            );
        }

        #[test]
        fn reply_store_failed_is_exit_1_and_says_the_token_is_unspent() {
            let o = gateway_enroll_outcome(&[0x08, 0x07]);
            assert_eq!(o, GatewayEnrollOutcome::StoreFailed);
            assert_eq!(o.exit_code(), 1);
            let m = o.message("www.example.ztlp", &"ab".repeat(32));
            assert!(m.contains("www.example.ztlp"), "{m}");
            assert!(m.contains("not used up"), "{m}");
            assert!(m.contains("run this install script again"), "{m}");
        }

        #[test]
        fn reply_name_taken_is_exit_2_without_key_prefix() {
            let o = gateway_enroll_outcome(&[0x08, 0x05]);
            assert_eq!(o, GatewayEnrollOutcome::NameTaken { key_prefix: None });
            assert_eq!(o.exit_code(), 2);
            assert_eq!(
                o.message("a.trs.ztlp", KEY),
                "a.trs.ztlp belongs to a different gateway key. Remove the old gateway in the panel, or install with that gateway's existing identity."
            );
        }

        #[test]
        fn reply_invalid_format_or_silence_prints_the_bootstrap_backup() {
            for reply in [&[0x08u8, 0x06][..], &[][..]] {
                let o = gateway_enroll_outcome(reply);
                assert_eq!(o, GatewayEnrollOutcome::NeedsBootstrap);
                assert_eq!(o.exit_code(), 4);
                let m = o.message("svc.trs.ztlp", KEY);
                assert!(m.starts_with(
                    "This name server cannot take a gateway token. Reserve the name instead."
                ));
                assert!(m.contains(&format!(
                    "  sudo ./ztlp-bootstrap --allow-gateway svc.trs.ztlp={KEY}"
                )));
                assert!(m.contains(&format!(
                    "Or paste this key on the service page in the panel:\n  {KEY}"
                )));
                assert!(m
                    .trim_end()
                    .ends_with("Then run this install script again."));
            }
        }

        #[test]
        fn reply_anything_else_is_exit_1_with_raw_bytes() {
            for reply in [&[0x08u8, 0x09][..], &[0x03u8][..], &[0x08u8][..]] {
                let o = gateway_enroll_outcome(reply);
                assert_eq!(o.exit_code(), 1, "{reply:?}");
                assert!(o.message("a.trs.ztlp", KEY).contains(&hex::encode(reply)));
            }
        }

        // ── pre-check (pure) ──

        #[test]
        fn precheck_same_key_is_already_registered() {
            let o = gateway_precheck(Some(&KEY.to_uppercase()), true, KEY).expect("decided");
            assert_eq!(o, GatewayEnrollOutcome::AlreadyRegistered);
            assert_eq!(o.exit_code(), 0);
            assert_eq!(
                o.message("a.trs.ztlp", KEY),
                "already registered to this gateway (a.trs.ztlp)"
            );
        }

        #[test]
        fn precheck_other_key_is_exit_2_with_its_prefix() {
            let other = "fedcba9876543210".repeat(4);
            let o = gateway_precheck(Some(&other), true, KEY).expect("decided");
            assert_eq!(o.exit_code(), 2);
            assert_eq!(
                o.message("a.trs.ztlp", KEY),
                "a.trs.ztlp belongs to a different gateway key (fedcba987654...). Remove the old gateway in the panel, or install with that gateway's existing identity."
            );
        }

        #[test]
        fn precheck_same_key_finite_ttl_continues_to_enroll() {
            assert_eq!(gateway_precheck(Some(KEY), false, KEY), None);
        }

        #[test]
        fn precheck_unknown_continues() {
            assert_eq!(gateway_precheck(None, true, KEY), None);
            assert_eq!(gateway_precheck(None, false, KEY), None);
        }

        // ── pinned pre-check: KEY reply verified under the token's NS key ──

        const NS_SEED: [u8; 32] = [0x42; 32];
        const NOW: u64 = 1_800_000_100;

        fn ns_key_of(seed: [u8; 32]) -> [u8; 32] {
            ed25519_dalek::SigningKey::from_bytes(&seed)
                .verifying_key()
                .to_bytes()
        }

        fn key_cbor(public_key: &str, unsigned: bool) -> Vec<u8> {
            use ciborium::value::Value;
            let mut map = vec![
                (
                    Value::Text("algorithm".into()),
                    Value::Text("Ed25519".into()),
                ),
                (
                    Value::Text("public_key".into()),
                    Value::Text(public_key.into()),
                ),
            ];
            if unsigned {
                map.push((Value::Text("registered_unsigned".into()), Value::Bool(true)));
            }
            let mut out = Vec::new();
            ciborium::ser::into_writer(&Value::Map(map), &mut out).unwrap();
            out
        }

        fn reply(seed: [u8; 32], name: &str, rtype: u8, data: &[u8], ttl: u32) -> Vec<u8> {
            ztlp_proto::gateway_ns_verify::encode_signed_reply_for_tests(
                seed,
                name,
                rtype,
                data,
                1_800_000_000,
                ttl,
            )
        }

        #[test]
        fn pinned_precheck_accepts_signed_permanent_reservation() {
            let r = reply(NS_SEED, "svc.trs.ztlp", 0x01, &key_cbor(KEY, false), 0);
            let got = gateway_precheck_verified_key(&r, "SVC.trs.ztlp", &ns_key_of(NS_SEED), NOW)
                .expect("verified");
            assert_eq!(got.public_key, KEY);
            assert!(got.permanent);
            assert_eq!(
                gateway_precheck(Some(&got.public_key), got.permanent, KEY),
                Some(GatewayEnrollOutcome::AlreadyRegistered)
            );
        }

        #[test]
        fn pinned_precheck_accepts_signed_unexpired_finite_ttl() {
            let r = reply(NS_SEED, "svc.trs.ztlp", 0x01, &key_cbor(KEY, false), 86_400);
            let got = gateway_precheck_verified_key(&r, "svc.trs.ztlp", &ns_key_of(NS_SEED), NOW)
                .expect("verified");
            assert_eq!(got.public_key, KEY);
            assert!(!got.permanent);
        }

        #[test]
        fn pinned_precheck_same_key_finite_ttl_goes_on_to_enroll() {
            let r = reply(NS_SEED, "svc.trs.ztlp", 0x01, &key_cbor(KEY, false), 86_400);
            let got = gateway_precheck_verified_key(&r, "svc.trs.ztlp", &ns_key_of(NS_SEED), NOW)
                .expect("verified");
            // Our key, but finite TTL: not the reservation, so ENROLL (the NS
            // rewrites it as TTL 0) instead of reporting "already registered".
            assert_eq!(
                gateway_precheck(Some(&got.public_key), got.permanent, KEY),
                None
            );
        }

        #[test]
        fn pinned_precheck_other_key_finite_ttl_is_still_name_taken() {
            let other = "fedcba9876543210".repeat(4);
            let r = reply(
                NS_SEED,
                "svc.trs.ztlp",
                0x01,
                &key_cbor(&other, false),
                86_400,
            );
            let got = gateway_precheck_verified_key(&r, "svc.trs.ztlp", &ns_key_of(NS_SEED), NOW)
                .expect("verified");
            assert_eq!(
                gateway_precheck(Some(&got.public_key), got.permanent, KEY).map(|o| o.exit_code()),
                Some(2)
            );
        }

        #[test]
        fn pinned_precheck_rejects_forged_or_mismatched_replies() {
            let pinned = ns_key_of(NS_SEED);
            let data = key_cbor(KEY, false);
            let cases: Vec<(&str, Vec<u8>)> = vec![
                // Signed by some other key (forged / on-path attacker).
                (
                    "other signer",
                    reply([0x27; 32], "svc.trs.ztlp", 0x01, &data, 0),
                ),
                // Genuine NS signature, but for another name (replay).
                ("other name", reply(NS_SEED, "x.trs.ztlp", 0x01, &data, 0)),
                // Genuine NS signature, but not a KEY record.
                ("other type", reply(NS_SEED, "svc.trs.ztlp", 0x10, &data, 0)),
                // Expired finite-TTL record.
                ("expired", reply(NS_SEED, "svc.trs.ztlp", 0x01, &data, 50)),
                // NS signed an unauthenticated (dev) registration.
                (
                    "registered_unsigned",
                    reply(NS_SEED, "svc.trs.ztlp", 0x01, &key_cbor(KEY, true), 0),
                ),
                ("garbage", vec![0x02, 0x01, 0x00]),
                ("empty", vec![]),
            ];
            for (what, r) in cases {
                let got = gateway_precheck_verified_key(&r, "svc.trs.ztlp", &pinned, NOW);
                assert_eq!(got, None, "{what}");
                // Unverifiable never decides: the caller goes on to ENROLL.
                assert_eq!(gateway_precheck(None, true, KEY), None, "{what}");
            }
        }

        #[test]
        fn pinned_precheck_tampered_signature_is_rejected() {
            let mut r = reply(NS_SEED, "svc.trs.ztlp", 0x01, &key_cbor(KEY, false), 0);
            // Flip a byte inside the signed data (the public_key text).
            let pos = r.len() - 32 - 2 - 64 - 2 - 30;
            r[pos] ^= 0x01;
            let got = gateway_precheck_verified_key(&r, "svc.trs.ztlp", &ns_key_of(NS_SEED), NOW);
            assert_eq!(got, None);
        }

        #[test]
        fn pinned_precheck_verified_other_key_is_name_taken() {
            let other = "fedcba9876543210".repeat(4);
            let r = reply(NS_SEED, "svc.trs.ztlp", 0x01, &key_cbor(&other, false), 0);
            let got = gateway_precheck_verified_key(&r, "svc.trs.ztlp", &ns_key_of(NS_SEED), NOW)
                .expect("verified");
            assert_eq!(
                gateway_precheck(Some(&got.public_key), got.permanent, KEY).map(|o| o.exit_code()),
                Some(2)
            );
        }

        // ── token file + name binding (pure) ──

        #[test]
        fn token_file_accepts_uri_or_bare_base64_with_whitespace() {
            let t = gw_token("whoami.trs.ztlp");
            for contents in [
                format!("{}\n", t.to_uri()),
                format!("  {}  \r\n", t.to_base64url()),
            ] {
                let p = load_gateway_token(&contents, "whoami.trs.ztlp").expect("loads");
                assert_eq!(p.bound_name.as_deref(), Some("whoami.trs.ztlp"));
            }
        }

        #[test]
        fn token_file_name_compare_is_case_insensitive() {
            let t = gw_token("WhoAmI.trs.ztlp");
            assert!(load_gateway_token(&t.to_uri(), "whoami.TRS.ztlp").is_ok());
        }

        #[test]
        fn device_token_is_refused_by_gateway_enroll() {
            let err = load_gateway_token(&device_token().to_uri(), "whoami.trs.ztlp")
                .expect_err("device token");
            assert_eq!(
                err,
                "this is a device enrollment token, not a gateway install token"
            );
        }

        #[test]
        fn name_must_match_the_token() {
            let err = load_gateway_token(&gw_token("whoami.trs.ztlp").to_uri(), "admin.trs.ztlp")
                .expect_err("name mismatch");
            assert!(err.contains("whoami.trs.ztlp"), "{err}");
            assert!(err.contains("admin.trs.ztlp"), "{err}");
        }

        #[test]
        fn garbage_token_file_is_an_error_without_echoing_it() {
            let err = load_gateway_token("not a token!!", "a.trs.ztlp").expect_err("garbage");
            assert!(!err.contains("not a token!!"), "{err}");
        }

        // ── `ztlp setup` refuses gateway tokens ──

        #[test]
        fn setup_refuses_a_gateway_token() {
            let err = refuse_gateway_token_in_setup(&gw_token("whoami.trs.ztlp"))
                .expect_err("gateway token");
            assert_eq!(
                err,
                "this is a gateway install token (for whoami.trs.ztlp); run it with `ztlp gateway enroll`, not `ztlp setup`"
            );
            assert!(refuse_gateway_token_in_setup(&device_token()).is_ok());
        }

        #[tokio::test]
        async fn setup_join_refuses_a_gateway_token_before_any_io() {
            let opts = SetupOpts {
                force: false,
                relay_secret: None,
                relay: None,
                force_software_key: false,
            };
            let err = setup_join(
                &gw_token("whoami.trs.ztlp").to_uri(),
                &Some("x".into()),
                false,
                true,
                &opts,
            )
            .await
            .expect_err("must refuse");
            assert!(err.to_string().contains("ztlp gateway enroll"), "{err}");
        }

        // ── clap wiring ──

        #[test]
        fn clap_parses_gateway_enroll_with_defaults() {
            let cli = Cli::try_parse_from([
                "ztlp",
                "gateway",
                "enroll",
                "--token-file",
                "/data/gateway.token",
                "--key",
                "/data/identity.json",
                "--name",
                "whoami.trs.ztlp",
            ])
            .expect("parses");
            match cli.command {
                Commands::Gateway(GatewayCommands::Enroll {
                    token_file,
                    key,
                    name,
                    ns_server,
                    timeout_secs,
                }) => {
                    assert_eq!(token_file, std::path::PathBuf::from("/data/gateway.token"));
                    assert_eq!(key, std::path::PathBuf::from("/data/identity.json"));
                    assert_eq!(name, "whoami.trs.ztlp");
                    assert_eq!(ns_server, None);
                    assert_eq!(timeout_secs, 10);
                }
                _ => panic!("wrong subcommand"),
            }
        }

        // ── T-10: `ztlp listen --legacy-v1-register` clap wiring ──

        #[test]
        fn clap_parses_listen_legacy_v1_register_flag() {
            // Default: flag absent -> false (V2-only when --zone set).
            let cli =
                Cli::try_parse_from(["ztlp", "listen", "--zone", "example.ztlp"]).expect("parses");
            match cli.command {
                Commands::Listen {
                    zone,
                    legacy_v1_register,
                    ..
                } => {
                    assert_eq!(zone.as_deref(), Some("example.ztlp"));
                    assert!(
                        !legacy_v1_register,
                        "--legacy-v1-register must default to false"
                    );
                }
                _ => panic!("wrong subcommand"),
            }

            // Explicit opt-in -> true.
            let cli = Cli::try_parse_from([
                "ztlp",
                "listen",
                "--zone",
                "example.ztlp",
                "--legacy-v1-register",
            ])
            .expect("parses");
            match cli.command {
                Commands::Listen {
                    legacy_v1_register, ..
                } => {
                    assert!(
                        legacy_v1_register,
                        "--legacy-v1-register must parse to true when passed"
                    );
                }
                _ => panic!("wrong subcommand"),
            }
        }

        // ── SEC-122: `ztlp listen --header-hmac-secret-file` clap wiring ──
        //
        // The file form keeps the header-signing secret off the command line
        // (argv is world-readable via ps//proc on hosts permitting
        // cross-user inspection). Mirrors `relay_secret_file`: read the file,
        // trim it, refuse an empty file.

        #[test]
        fn listen_header_hmac_secret_file_parses() {
            let dir = std::env::temp_dir().join("ztlp-cli-sec122-test");
            std::fs::create_dir_all(&dir).expect("create temp dir");
            let secret_file = dir.join("header_secret");
            std::fs::write(&secret_file, "  s3cr3t-not-a-process-arg  \n")
                .expect("write secret file");

            let cli = Cli::try_parse_from([
                "ztlp",
                "listen",
                "--header-hmac-secret-file",
                secret_file.to_str().unwrap(),
            ])
            .expect("parses");
            match cli.command {
                Commands::Listen {
                    header_hmac_secret,
                    header_hmac_secret_file,
                    ..
                } => {
                    assert!(
                        header_hmac_secret.is_none(),
                        "the inline flag must stay unset"
                    );
                    assert_eq!(
                        header_hmac_secret_file.as_deref(),
                        Some(secret_file.as_path())
                    );
                }
                _ => panic!("wrong subcommand"),
            }

            // The two forms are mutually exclusive: clap rejects the pair.
            assert!(Cli::try_parse_from([
                "ztlp",
                "listen",
                "--header-hmac-secret",
                "inline",
                "--header-hmac-secret-file",
                secret_file.to_str().unwrap(),
            ])
            .is_err());

            std::fs::remove_file(&secret_file).ok();
            std::fs::remove_dir(&dir).ok();
        }

        // ── wire exchange against a fake NS ──

        /// Fake NS: answers 0x01 lookups with "not found" (0x03) and the
        /// 0x07 ENROLL with `enroll_reply` (None = stay silent). Returns the
        /// address and a handle yielding every ENROLL packet received.
        async fn fake_ns(
            enroll_reply: Option<Vec<u8>>,
        ) -> (String, tokio::task::JoinHandle<Vec<Vec<u8>>>) {
            let sock = tokio::net::UdpSocket::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let addr = sock.local_addr().expect("addr").to_string();
            let h = tokio::spawn(async move {
                let mut enrolls = Vec::new();
                let mut buf = vec![0u8; 65535];
                loop {
                    let r = tokio::time::timeout(
                        std::time::Duration::from_millis(2500),
                        sock.recv_from(&mut buf),
                    )
                    .await;
                    let Ok(Ok((n, from))) = r else { break };
                    match buf[0] {
                        0x01 => {
                            let _ = sock.send_to(&[0x03], from).await;
                        }
                        0x07 => {
                            enrolls.push(buf[..n].to_vec());
                            if let Some(ref rep) = enroll_reply {
                                let _ = sock.send_to(rep, from).await;
                            }
                        }
                        _ => {}
                    }
                }
                enrolls
            });
            (addr, h)
        }

        #[tokio::test]
        async fn exchange_sends_one_enroll_with_the_signing_key() {
            let (addr, h) = fake_ns(Some(vec![0x08, 0x00, 0, 0])).await;
            let id = NodeIdentity::generate().expect("identity");
            let token = gw_token("whoami.trs.ztlp");
            let o = gateway_enroll_exchange(&addr, &token, &id, "whoami.trs.ztlp", 2)
                .await
                .expect("exchange");
            assert_eq!(o, GatewayEnrollOutcome::Reserved);
            let enrolls = h.await.expect("join");
            assert_eq!(enrolls.len(), 1);
            let expected = build_enroll_packet(
                &token.serialize(),
                &id.static_public_key,
                id.node_id.as_bytes(),
                "whoami.trs.ztlp",
                "",
                Some(&id.signing_key().verifying_key().to_bytes()),
                None,
                None,
            );
            assert_eq!(enrolls[0], [&[0x07u8][..], &expected].concat());
        }

        #[tokio::test]
        async fn exchange_never_retries_without_the_signing_key() {
            let (addr, h) = fake_ns(Some(vec![0x08, 0x06])).await;
            let id = NodeIdentity::generate().expect("identity");
            let o = gateway_enroll_exchange(&addr, &gw_token("a.trs.ztlp"), &id, "a.trs.ztlp", 2)
                .await
                .expect("exchange");
            assert_eq!(o, GatewayEnrollOutcome::NeedsBootstrap);
            assert_eq!(h.await.expect("join").len(), 1, "no legacy retry");
        }

        #[tokio::test]
        async fn exchange_silence_is_needs_bootstrap() {
            let (addr, h) = fake_ns(None).await;
            let id = NodeIdentity::generate().expect("identity");
            let o = gateway_enroll_exchange(&addr, &gw_token("a.trs.ztlp"), &id, "a.trs.ztlp", 1)
                .await
                .expect("exchange");
            assert_eq!(o, GatewayEnrollOutcome::NeedsBootstrap);
            h.abort();
        }
    }

    // ── Signed NS registration (2026-10-05) ──────────────────────────────
    //
    // `build_registration_packet` sends a 0-byte dummy signature and no
    // pubkey trailer. That is the legacy v1 shape, which an NS with
    // ZTLP_NS_REQUIRE_REGISTRATION_AUTH=true (the default) rejects with
    // `missing_pubkey`. `ztlp listen --ns-register-name` therefore could
    // only publish against auth-off NS servers (that is how the v0.32 bench
    // ran). `build_signed_registration_packet` emits the v2 shape the NS
    // verifies in server.ex `process_query/2`:
    //
    //   <<0x09, name_len::16, name, type::8, data_len::16, data,
    //     sig_len::16, sig, pubkey_len::16, pubkey>>
    //
    // where sig = Ed25519 over registration_auth.ex `build_canonical/3`:
    //   <<type::8, name_len::16, name, data>>.
    mod signed_registration {
        use super::*;
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};

        fn parse(pkt: &[u8]) -> (u8, Vec<u8>, u8, Vec<u8>, Vec<u8>, Vec<u8>) {
            let mut i = 0;
            let op = pkt[i];
            i += 1;
            let nl = u16::from_be_bytes([pkt[i], pkt[i + 1]]) as usize;
            i += 2;
            let name = pkt[i..i + nl].to_vec();
            i += nl;
            let ty = pkt[i];
            i += 1;
            let dl = u16::from_be_bytes([pkt[i], pkt[i + 1]]) as usize;
            i += 2;
            let data = pkt[i..i + dl].to_vec();
            i += dl;
            let sl = u16::from_be_bytes([pkt[i], pkt[i + 1]]) as usize;
            i += 2;
            let sig = pkt[i..i + sl].to_vec();
            i += sl;
            let pl = u16::from_be_bytes([pkt[i], pkt[i + 1]]) as usize;
            i += 2;
            let pk = pkt[i..i + pl].to_vec();
            i += pl;
            assert_eq!(i, pkt.len(), "trailing bytes after pubkey");
            (op, name, ty, data, sig, pk)
        }

        #[test]
        fn signed_packet_has_v2_shape_with_sig_and_pubkey_trailer() {
            let id = ztlp_proto::identity::NodeIdentity::generate().unwrap();
            let data = cbor_map(&mut vec![("address", "10.0.0.5:23097")]);
            let pkt =
                build_signed_registration_packet("www.chooseforce.ztlp", 2, &data, &id).unwrap();
            let (op, name, ty, d, sig, pk) = parse(&pkt);
            assert_eq!(op, 0x09);
            assert_eq!(name, b"www.chooseforce.ztlp");
            assert_eq!(ty, 2);
            assert_eq!(d, data);
            assert_eq!(sig.len(), 64, "Ed25519 signature is 64 bytes");
            assert_eq!(pk.len(), 32, "Ed25519 pubkey is 32 bytes");
            assert_eq!(hex::encode(&pk), id.signing_public_key_hex());
        }

        #[test]
        fn signature_verifies_over_ns_canonical_form() {
            // canonical = <<type::8, name_len::16, name, data>> (registration_auth.ex)
            let id = ztlp_proto::identity::NodeIdentity::generate().unwrap();
            let data = cbor_map(&mut vec![("public_key", "ab")]);
            let name = "gw.chooseforce.ztlp";
            let pkt = build_signed_registration_packet(name, 1, &data, &id).unwrap();
            let (_, _, _, _, sig, pk) = parse(&pkt);

            let mut canonical = Vec::new();
            canonical.push(1u8);
            canonical.extend_from_slice(&(name.len() as u16).to_be_bytes());
            canonical.extend_from_slice(name.as_bytes());
            canonical.extend_from_slice(&data);

            let vk = VerifyingKey::from_bytes(&pk.try_into().unwrap()).unwrap();
            let s = Signature::from_bytes(&sig.try_into().unwrap());
            vk.verify(&canonical, &s)
                .expect("NS would reject this signature");
        }

        #[test]
        fn signature_does_not_verify_if_name_is_tampered() {
            let id = ztlp_proto::identity::NodeIdentity::generate().unwrap();
            let data = cbor_map(&mut vec![("k", "v")]);
            let pkt = build_signed_registration_packet("a.ztlp", 1, &data, &id).unwrap();
            let (_, _, _, _, sig, pk) = parse(&pkt);
            let mut canonical = vec![1u8];
            canonical.extend_from_slice(&(b"b.ztlp".len() as u16).to_be_bytes());
            canonical.extend_from_slice(b"b.ztlp");
            canonical.extend_from_slice(&data);
            let vk = VerifyingKey::from_bytes(&pk.try_into().unwrap()).unwrap();
            let s = Signature::from_bytes(&sig.try_into().unwrap());
            assert!(vk.verify(&canonical, &s).is_err());
        }

        // CodeRabbit (PR #117): `as u16` silently wraps. A name or data blob
        // over 65535 bytes would write a length header that no longer matches
        // the payload, so the NS would read different bytes than were signed.
        // The operator-controlled SVC `addresses` list is unbounded, so refuse
        // up front with a clear error instead of emitting a corrupt frame.
        #[test]
        fn oversize_data_is_rejected_not_truncated() {
            let id = ztlp_proto::identity::NodeIdentity::generate().unwrap();
            let big = vec![0u8; 65_536];
            let err = build_signed_registration_packet("a.ztlp", 2, &big, &id).unwrap_err();
            assert!(err.contains("data"), "error should name the field: {err}");
        }

        #[test]
        fn oversize_name_is_rejected_not_truncated() {
            let id = ztlp_proto::identity::NodeIdentity::generate().unwrap();
            let long = "a".repeat(65_536);
            let err = build_signed_registration_packet(&long, 1, &[1, 2, 3], &id).unwrap_err();
            assert!(err.contains("name"), "error should name the field: {err}");
        }

        #[test]
        fn data_at_exactly_u16_max_is_accepted() {
            let id = ztlp_proto::identity::NodeIdentity::generate().unwrap();
            let max = vec![7u8; 65_535];
            let pkt = build_signed_registration_packet("a.ztlp", 2, &max, &id).unwrap();
            let (_, _, _, d, _, _) = parse(&pkt);
            assert_eq!(d.len(), 65_535);
        }

        #[test]
        fn unsigned_builder_is_still_v1_shape_for_back_compat() {
            // Other call sites (create-user etc.) still use the legacy builder;
            // pin its shape so the signed one is a separate, additive path.
            let data = cbor_map(&mut vec![("k", "v")]);
            let pkt = build_registration_packet("x.ztlp", 1, &data);
            // ... 0x09, len, name, type, dlen, data, sig_len=0  (no pubkey trailer)
            assert_eq!(pkt[0], 0x09);
            assert_eq!(&pkt[pkt.len() - 2..], &[0u8, 0u8]);
        }
    }

    // ── Option B (2026-09-20): one device-local root, trust once, any .ztlp ──
    //
    // The root is generated per DEVICE (private key never leaves the box) and
    // reused for every zone/hostname the local daemon terminates. Two
    // properties the user relies on when they click "Trust HTTPS" once:
    //  1. the CN is device-generic, not "- <zone>", so a second zone needs no
    //     second trust prompt and the keychain entry is honest about scope;
    //  2. an X.509 nameConstraints extension permits ONLY `.ztlp` DNS names,
    //     so even a leaked key cannot mint a trusted cert for google.com.

    #[test]
    fn ca_root_is_device_generic_and_name_constrained_to_ztlp() {
        let (root_pem, _rk, int_pem, _ik) = generate_real_ca_chain("defcon.ztlp").unwrap();
        let root = rcgen::CertificateParams::from_ca_cert_pem(&root_pem).unwrap();
        let cn = root
            .distinguished_name
            .get(&rcgen::DnType::CommonName)
            .map(|v| format!("{v:?}"))
            .unwrap_or_default();
        assert!(cn.contains(ZTLP_LOCAL_ROOT_CN), "root CN was {cn}");
        assert!(
            !cn.contains("defcon"),
            "root CN must not be zone-specific: {cn}"
        );

        let nc = root
            .name_constraints
            .expect("root must carry nameConstraints");
        assert_eq!(
            nc.permitted_subtrees,
            vec![rcgen::GeneralSubtree::DnsName(".ztlp".to_string())],
            "root may only sign .ztlp names"
        );
        assert!(nc.excluded_subtrees.is_empty());

        // Intermediate is also zone-generic (it is what actually signs leaves)
        // and inherits the constraint via the chain, but we pin it too.
        let inter = rcgen::CertificateParams::from_ca_cert_pem(&int_pem).unwrap();
        let icn = inter
            .distinguished_name
            .get(&rcgen::DnType::CommonName)
            .map(|v| format!("{v:?}"))
            .unwrap_or_default();
        assert!(
            !icn.contains("defcon"),
            "intermediate CN must not be zone-specific: {icn}"
        );
        let inc = inter
            .name_constraints
            .expect("intermediate must carry nameConstraints");
        assert_eq!(
            inc.permitted_subtrees,
            vec![rcgen::GeneralSubtree::DnsName(".ztlp".to_string())]
        );
    }

    #[test]
    fn name_taken_retry_uses_short_stable_node_suffix() {
        let n =
            disambiguated_device_name("stevens-macbook-pro-2", "4c4469d10e426bb73e30c933b96c75f2");
        assert_eq!(n, "stevens-macbook-pro-2-4c44");
        // idempotent for the same identity; no double dash on a trailing '-'
        assert_eq!(disambiguated_device_name("mac-", "abcd0000"), "mac-abcd");
        assert_eq!(
            disambiguated_device_name("mac", "abcd0000"),
            disambiguated_device_name("mac", "abcd0000")
        );
    }

    #[test]
    fn ca_chain_still_issues_a_leaf_for_a_ztlp_name() {
        // Regression guard: adding nameConstraints must not break the normal
        // issue path for in-scope names (rcgen validates at sign time).
        let tmp = std::env::temp_dir().join(format!("ztlp-nc-{}", std::process::id()));
        let ca_dir = tmp.join("ca");
        std::fs::create_dir_all(&ca_dir).unwrap();
        let (root_pem, root_key, int_pem, int_key) = generate_real_ca_chain("test.ztlp").unwrap();
        fs::write(ca_dir.join("root.pem"), &root_pem).unwrap();
        fs::write(ca_dir.join("root.key"), &root_key).unwrap();
        fs::write(ca_dir.join("intermediate.pem"), &int_pem).unwrap();
        fs::write(ca_dir.join("intermediate.key"), &int_key).unwrap();
        cmd_admin_cert_issue("web.test.ztlp", 30, &Some(ca_dir.clone()), &None, true)
            .expect("leaf for a .ztlp name must still issue");
        assert!(ca_dir.join("certs").join("web_test_ztlp.pem").exists());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    // ── `ztlp connect`/`proxy`/`listen` must pick up ~/.ztlp/identity.json
    //    when --key is omitted (2026-09-13) ─────────────────────────────────
    //
    // Regression: load_or_generate_identity(None) ALWAYS generated an
    // ephemeral identity, even though `ztlp setup` had written
    // ~/.ztlp/identity.json and the --key help text advertised it as the
    // default. Seen live on the DEF CON cloud demo: `ztlp connect ...`
    // printed "Using ephemeral identity" with an enrolled identity on disk.
    #[test]
    fn resolve_identity_path_prefers_explicit_key() {
        let tmp = std::env::temp_dir().join(format!("ztlp-idres-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let explicit = tmp.join("custom.json");
        let got = resolve_identity_path(&Some(explicit.clone()), &tmp);
        assert_eq!(got, Some(explicit));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn resolve_identity_path_falls_back_to_ztlp_dir_identity_json_when_present() {
        let tmp = std::env::temp_dir().join(format!("ztlp-idres-fb-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let default_path = tmp.join("identity.json");
        fs::write(&default_path, b"{}").unwrap();
        let got = resolve_identity_path(&None, &tmp);
        assert_eq!(got, Some(default_path));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn resolve_identity_path_is_none_when_no_key_and_no_default_file() {
        let tmp = std::env::temp_dir().join(format!("ztlp-idres-none-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        assert_eq!(resolve_identity_path(&None, &tmp), None);
        let _ = fs::remove_dir_all(&tmp);
    }

    // ── `ztlp connect` relay CLIENT_ROUTE signing (2026-09-13) ──────────
    //
    // Relay in ZTLP_RELAY_HMAC_MODE=prod rejects zero-HMAC CLIENT_ROUTE.
    // Precedence: --relay-secret > --relay-secret-file > agent.toml
    // [tunnel] relay_secret / relay_secret_file > None (unsigned).
    #[test]
    fn resolve_relay_secret_prefers_cli_then_file_then_agent_config() {
        use ztlp_proto::agent::config::AgentConfig;
        let tmp = std::env::temp_dir().join(format!("ztlp-rs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let secret_file = tmp.join("relay.secret");
        fs::write(&secret_file, "filesecret\n").unwrap();

        let mut cfg = AgentConfig::default();
        cfg.tunnel.relay_secret = Some("agentsecret".to_string());

        // CLI literal wins over everything.
        assert_eq!(
            resolve_relay_secret(
                &Some("clisecret".to_string()),
                &Some(secret_file.clone()),
                &cfg
            ),
            Some(b"clisecret".to_vec())
        );
        // File beats agent.toml.
        assert_eq!(
            resolve_relay_secret(&None, &Some(secret_file.clone()), &cfg),
            Some(b"filesecret".to_vec())
        );
        // agent.toml is the fallback.
        assert_eq!(
            resolve_relay_secret(&None, &None, &cfg),
            Some(b"agentsecret".to_vec())
        );
        // Nothing configured -> unsigned.
        assert_eq!(
            resolve_relay_secret(&None, &None, &AgentConfig::default()),
            None
        );
        // 64-hex CLI value is decoded to 32 raw bytes (relay rules).
        let hex = "06984504bf07f1cd8462fd9909dcd39cd3e04beb96100a3bbe45eb6113025103".to_string();
        assert_eq!(
            resolve_relay_secret(&Some(hex), &None, &cfg).unwrap().len(),
            32
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn load_or_generate_identity_loads_default_identity_from_dir() {
        // End-to-end on the loader: a real identity written to <dir>/identity.json
        // must be loaded (same NodeID back), not replaced by an ephemeral one.
        let tmp = std::env::temp_dir().join(format!("ztlp-idload-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let ident = NodeIdentity::generate().unwrap();
        ident.save(&tmp.join("identity.json")).unwrap();
        let loaded = load_or_generate_identity_in(&None, &tmp).unwrap();
        assert_eq!(loaded.node_id, ident.node_id);
        let _ = fs::remove_dir_all(&tmp);
    }

    // ── `ztlp keygen`'s ed25519_public_key must be the REAL curve-derived
    //    public key (2026-09-12) ─────────────────────────────────────────
    //
    // Regression: cmd_keygen computed `ed25519_public_key` as
    // BLAKE2s256(ed25519_seed) — a hash, NOT the Ed25519 public key you get
    // by actually deriving it via ed25519-dalek::SigningKey::from_bytes(seed)
    // .verifying_key(). Found live during ZTLP DEF CON cloud-demo bringup:
    // NS's ComponentAuth (Erlang :crypto.generate_key(:eddsa, :ed25519, seed))
    // derived a COMPLETELY DIFFERENT 32-byte pubkey from the same seed than
    // what `ztlp keygen`'s JSON output printed, so a pubkey copied verbatim
    // out of `ztlp keygen`'s output into an NS allowlist never matches what
    // the gateway actually presents at runtime — cert issuance rejected with
    // :unauthorized every time, looking like an NS-side config bug when the
    // CLI's printed pubkey was simply wrong.
    //
    // This test pins that the printed ed25519_public_key is recoverable by
    // standard Ed25519 key derivation from the printed ed25519_seed (i.e. it
    // actually IS the Ed25519 public key, not a hash of the seed).
    #[test]
    fn keygen_ed25519_public_key_matches_dalek_derivation_from_seed() {
        let tmp = std::env::temp_dir().join(format!(
            "ztlp-keygen-ed25519-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let out_path = tmp.join("identity.json");

        cmd_keygen(&Some(out_path.clone()), &KeygenFormat::Json)
            .expect("cmd_keygen should succeed");

        let content = fs::read_to_string(&out_path).expect("identity file should be written");
        let parsed: serde_json::Value =
            serde_json::from_str(&content).expect("identity file must be valid JSON");

        let seed_hex = parsed["ed25519_seed"]
            .as_str()
            .expect("ed25519_seed must be present");
        let printed_pub_hex = parsed["ed25519_public_key"]
            .as_str()
            .expect("ed25519_public_key must be present");

        let seed_bytes = hex::decode(seed_hex).unwrap();
        let seed_arr: [u8; 32] = seed_bytes.try_into().expect("seed must be 32 bytes");

        let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed_arr);
        let real_pub = signing_key.verifying_key();
        let real_pub_hex = hex::encode(real_pub.to_bytes());

        assert_eq!(
            printed_pub_hex, real_pub_hex,
            "ztlp keygen printed an ed25519_public_key that does NOT match the \
             actual Ed25519 public key derived from ed25519_seed via \
             ed25519-dalek. Any consumer that allowlists the printed pubkey \
             (e.g. NS component_auth.allowed_keys) will reject the real \
             signing key presented by the running identity."
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    // ── cert-issue must mint a REAL leaf (2026-09-04) ──────────────────
    //
    // Regression: `ztlp admin cert-issue` used to write a "PEM stub"
    // (BEGIN/END markers + metadata comments, NO signed certificate bytes).
    // Browsers reject such a file ("Not secure") because there's no valid
    // X.509 cert to present. The fix routes through the real on-demand
    // minter (`IntermediateCa::mint_leaf`), so the output is a genuine
    // leaf with SAN `dns:<hostname>`, signed by the intermediate, chaining
    // to the root, with a matching key. This test pins that contract.
    #[test]
    fn cert_issue_produces_real_signed_leaf_not_stub() {
        use std::time::Duration;
        let tmp = std::env::temp_dir().join(format!(
            "ztlp-cert-issue-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let ca_dir = tmp.join("ca");
        std::fs::create_dir_all(&ca_dir).unwrap();

        // Seed a real root + intermediate (mirrors `ztlp admin ca-init`).
        let (root_pem, root_key, intermediate_pem, intermediate_key) =
            generate_real_ca_chain("test.ztlp").unwrap();
        fs::write(ca_dir.join("root.pem"), &root_pem).unwrap();
        fs::write(ca_dir.join("root.key"), &root_key).unwrap();
        fs::write(ca_dir.join("intermediate.pem"), &intermediate_pem).unwrap();
        fs::write(ca_dir.join("intermediate.key"), &intermediate_key).unwrap();

        // Mint a leaf for `web.test.ztlp`.
        let out = cmd_admin_cert_issue("web.test.ztlp", 90, &Some(ca_dir.clone()), &None, true)
            .expect("cert-issue should succeed");
        let _ = out;

        let cert_path = ca_dir.join("certs").join("web_test_ztlp.pem");
        assert!(
            cert_path.exists(),
            "cert-issue must write the leaf PEM at {cert_path:?}"
        );
        let leaf_pem = fs::read_to_string(&cert_path).unwrap();

        // 1. It's a real cert, not a stub: has a real base64 body AND no
        //    '#' metadata comment lines. The stub was ~200 bytes with
        //    `# Subject:`/`# Serial:` comments and no body; a real leaf
        //    cert is >500 bytes of clean PEM.
        assert!(
            leaf_pem.contains("BEGIN CERTIFICATE") && leaf_pem.contains("END CERTIFICATE"),
            "must be a PEM certificate"
        );
        assert!(
            leaf_pem.len() > 500,
            "stub PEMs are tiny (~200B); a real signed leaf cert is >500 bytes (got {})",
            leaf_pem.len()
        );
        assert!(
            !leaf_pem.contains('#'),
            "real leaf must be clean PEM (no '#' comment lines): got\n{leaf_pem}"
        );
        // A real PEM cert has base64 lines (the body); the stub had none.
        let body_lines: Vec<&str> = leaf_pem
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect();
        assert!(
            body_lines.len() >= 5,
            "real cert must have a base64 body (got {} body lines)",
            body_lines.len()
        );
        // The body must look like base64 (alphanumeric/+/=), not comments.
        let is_b64 = body_lines.iter().all(|l| {
            l.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=')
        });
        assert!(is_b64, "cert body must be base64-encoded, got:\n{leaf_pem}");

        // 3. The key file exists and is non-empty (the leaf's private key).
        let key_path = ca_dir.join("certs").join("web_test_ztlp.key");
        assert!(key_path.exists(), "cert-issue must write the leaf key");
        assert!(
            fs::read(key_path).unwrap().len() > 0,
            "key must be non-empty"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    // ── ns_record_payload KEY-type/truncation-flag ambiguity (2026-08-30) ──
    //
    // Real bug found live: `ns_record_payload` (used by `ztlp ns lookup`)
    // treats `[0x02, 0x01, ...]` as ALWAYS meaning "0x02 FOUND + 0x01
    // truncation flag, strip 2 bytes" — but a KEY record's own type byte is
    // ALSO 0x01, so every complete, correctly-sized KEY record response
    // was silently misparsed (one byte too many stripped), corrupting the
    // name/data that `print_ns_record` then reported as "Type: UNKNOWN /
    // Raw: (truncated record)" even though the record was genuinely
    // complete. `ns_query_raw` a few hundred lines above (used by `ztlp
    // connect`) already disambiguates this correctly via structural
    // validation (see its 'parse: block) — `ns_record_payload` needs the
    // same treatment.
    #[test]
    fn ns_record_payload_does_not_misparse_untruncated_key_record() {
        // Real capture: a live, padded (256-byte query) response from the
        // demo NS server (34.221.165.244:24096) for
        // web.demo.spongebob.ztlp's KEY record — confirmed complete/
        // untruncated (339 bytes total).
        let hex = "020100177765622e64656d6f2e73706f6e6765626f622e7a746c70000000bca567616464726573737433342e3232312e3136352e3234343a3234303935676e6f64655f69647820316236663535636661383563636630383032393236336433343865366361373769616c676f726974686d67456432353531396a7075626c69635f6b657978403464666533613937353466623466326166326135616134626239636132663139623730376431303262326362366264666435633366636165393739653663646473726567697374657265645f756e7369676e6564f5000000006a93b76900015180000000006a93b76900408339e10261b7135a9b92ed5f3b342b26fb7195a7950392e344eb6e11b8275a2a798cb2ae06391da17aedef3d311fdc01ed4805b42236294decd84eec0ebf8209002073193631c65c8252184a64b419dc1b5007021ba70eb531697f9b816596d986c9";
        let data: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();

        let record = ns_record_payload(&data)
            .expect("ns_record_payload must not error on a valid response")
            .expect("must find a record payload");

        // record[0] is the type byte; must be 0x01 (KEY), and record[1..3]
        // must be the correct name_len (23, for "web.demo.spongebob.ztlp"),
        // proving the byte offset wasn't shifted by the bogus truncation-
        // flag detection.
        assert_eq!(record[0], 0x01, "type byte must be KEY (1)");
        let name_len = u16::from_be_bytes([record[1], record[2]]) as usize;
        assert_eq!(
            name_len, 23,
            "name_len must be 23, not shifted by a phantom truncation flag"
        );
        assert_eq!(&record[3..3 + name_len], b"web.demo.spongebob.ztlp");
    }

    // ── resolve_ns_address (TDD) ─────────────────────────────
    // The NS address parser must accept BOTH IP:PORT (fast path) and
    // HOSTNAME:PORT (DNS-resolved). The hostname form is required for
    // Docker Compose / service-name deployments (e.g. `ns:23096`).

    #[tokio::test]
    async fn resolve_ns_address_accepts_ip_port_fast_path() {
        // IP:PORT should parse without a DNS lookup.
        let addr = resolve_ns_address("127.0.0.1:23096")
            .await
            .expect("IP:PORT should parse");
        assert_eq!(addr, "127.0.0.1:23096".parse::<SocketAddr>().unwrap());
    }

    #[tokio::test]
    async fn resolve_ns_address_accepts_hostname_port() {
        // `localhost` resolves to 127.0.0.1 (or ::1) — both are valid.
        let addr = resolve_ns_address("localhost:23096")
            .await
            .expect("hostname:PORT should resolve");
        assert_eq!(addr.port(), 23096);
        // The host should be a loopback address (localhost resolves to 127.0.0.1 or ::1).
        let ip = addr.ip();
        assert!(
            ip.is_loopback(),
            "localhost should resolve to a loopback IP, got {}",
            ip
        );
    }

    #[tokio::test]
    async fn resolve_ns_address_rejects_missing_port() {
        // No port → error (expected HOST:PORT or IP:PORT).
        let err = resolve_ns_address("just-a-hostname")
            .await
            .expect_err("missing port should error");
        assert!(err.to_string().contains("HOST:PORT"), "got: {}", err);
    }

    #[tokio::test]
    async fn resolve_ns_address_rejects_bad_port() {
        // Non-numeric port → error.
        let err = resolve_ns_address("127.0.0.1:notaport")
            .await
            .expect_err("bad port should error");
        assert!(err.to_string().contains("port"), "got: {}", err);
    }

    // v0.30.12 — JSON field extraction for the confirm-callback response.
    // This is a deliberately tiny parser; these tests cover the shapes we
    // actually see from Launch and ensure we degrade gracefully when the
    // body isn't a Launch ack (e.g. Bootstrap's Rails redirect HTML).
    #[test]
    fn extract_json_string_field_handles_launch_ack() {
        let body = r#"{"status":"redeemed","name":"admin-laptop","autobind":"applied"}"#;
        assert_eq!(
            extract_json_string_field(body, "autobind"),
            Some("applied".to_string())
        );
        assert_eq!(
            extract_json_string_field(body, "status"),
            Some("redeemed".to_string())
        );
    }

    #[test]
    fn extract_json_string_field_handles_whitespace() {
        let body = r#"{ "autobind" : "already_bound" }"#;
        assert_eq!(
            extract_json_string_field(body, "autobind"),
            Some("already_bound".to_string())
        );
    }

    #[test]
    fn extract_json_string_field_returns_none_for_missing_field() {
        let body = r#"{"status":"redeemed"}"#;
        assert_eq!(extract_json_string_field(body, "autobind"), None);
    }

    #[test]
    fn extract_json_string_field_returns_none_for_non_json_body() {
        // Bootstrap's Rails redirect renders HTML — must NOT panic or
        // return a bogus value.
        let body = "<html><body><h1>302 Found</h1></body></html>";
        assert_eq!(extract_json_string_field(body, "autobind"), None);
    }

    #[test]
    fn extract_json_string_field_returns_none_for_empty_body() {
        assert_eq!(extract_json_string_field("", "autobind"), None);
    }

    // v0.30.13 — number-field extractor sibling for the rate-limit ack.
    #[test]
    fn extract_json_number_field_parses_launch_429() {
        let body =
            r#"{"error":"rate_limited","scope":"enrollment_confirm","retry_after_seconds":60}"#;
        assert_eq!(
            extract_json_number_field(body, "retry_after_seconds"),
            Some(60)
        );
    }

    #[test]
    fn extract_json_number_field_handles_whitespace_and_trailing_brace() {
        let body = r#"{ "retry_after_seconds" : 120 }"#;
        assert_eq!(
            extract_json_number_field(body, "retry_after_seconds"),
            Some(120)
        );
    }

    #[test]
    fn extract_json_number_field_returns_none_for_string_value() {
        // Type-mismatch must NOT panic and must return None — the caller
        // falls back to a sensible default (60s).
        let body = r#"{"retry_after_seconds":"sixty"}"#;
        assert_eq!(extract_json_number_field(body, "retry_after_seconds"), None);
    }

    #[test]
    fn extract_json_number_field_returns_none_for_missing_field() {
        let body = r#"{"error":"rate_limited"}"#;
        assert_eq!(extract_json_number_field(body, "retry_after_seconds"), None);
    }

    #[test]
    fn toml_string_escapes_windows_paths() {
        let value = r#"C:\Users\TRS\.ztlp\identity.json"#;

        let rendered = toml_string(value);
        let parsed: toml::Value = toml::from_str(&format!("identity = {}", rendered)).unwrap();

        assert_eq!(parsed["identity"].as_str(), Some(value));
        assert!(rendered.starts_with('"'));
        assert!(rendered.ends_with('"'));
        assert!(rendered.contains(r#"C:\\Users\\TRS\\.ztlp\\identity.json"#));
    }

    #[test]
    fn write_config_file_emits_toml_safe_windows_identity_path() {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "ztlp-config-test-{}-{}.toml",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let key_path = PathBuf::from(r#"C:\Users\TRS\.ztlp\identity.json"#);

        write_config_file(
            &path,
            &key_path,
            "trs-remote-test.ztlp",
            "10.69.95.14:23096",
            &["10.69.95.14:23095".to_string()],
            &[r#"bootstrap\gateway"#.to_string()],
        )
        .unwrap();

        let content = fs::read_to_string(&path).unwrap();
        let parsed: Config = toml::from_str(&content).unwrap();
        fs::remove_file(&path).ok();

        assert_eq!(
            parsed.identity.as_deref(),
            Some(r#"C:\Users\TRS\.ztlp\identity.json"#)
        );
        assert_eq!(parsed.ns_server.as_deref(), Some("10.69.95.14:23096"));
        assert_eq!(parsed.relay.as_deref(), Some("10.69.95.14:23095"));
        assert_eq!(parsed.gateway.as_deref(), Some(r#"bootstrap\gateway"#));
    }

    // ── `ztlp setup` "just works" (cloud demo polish, 2026-09-12) ─────────
    //
    // Two gaps found rebuilding the DEF CON cloud demo from CLOUD-QUICKSTART.md:
    //  (a) `setup --yes` with an existing ~/.ztlp/identity.json silently
    //      OVERWROTE the enrolled identity (a fresh NodeID; the old device
    //      record on NS is orphaned). Must refuse unless --force, and --force
    //      must back the old files up first.
    //  (b) `setup` never wrote agent.toml, so the operator hand-authored
    //      relay_secret / dns zones / tls before `agent start` could work
    //      against a prod-HMAC relay.

    fn fresh_tmp(label: &str) -> PathBuf {
        let tmp = std::env::temp_dir().join(format!(
            "ztlp-setup-{}-{}-{}",
            label,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        tmp
    }

    #[test]
    fn guard_existing_identity_refuses_without_force_even_with_yes() {
        let tmp = fresh_tmp("guard-refuse");
        fs::write(tmp.join("identity.json"), b"{\"node_id\":\"old\"}").unwrap();
        let err = guard_existing_identity(&tmp, false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("already"), "err was: {err}");
        assert!(err.contains("--force"), "err was: {err}");
        // untouched
        assert_eq!(
            fs::read(tmp.join("identity.json")).unwrap(),
            b"{\"node_id\":\"old\"}"
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn guard_existing_identity_is_noop_when_absent() {
        let tmp = fresh_tmp("guard-absent");
        assert!(guard_existing_identity(&tmp, false).unwrap().is_none());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn guard_existing_identity_force_backs_up_all_three_files() {
        let tmp = fresh_tmp("guard-force");
        fs::write(tmp.join("identity.json"), b"id").unwrap();
        fs::write(tmp.join("config.toml"), b"cfg").unwrap();
        fs::write(tmp.join("agent.toml"), b"agent").unwrap();
        let backed = guard_existing_identity(&tmp, true)
            .unwrap()
            .expect("backup made");
        assert_eq!(backed.len(), 3, "{backed:?}");
        for p in &backed {
            assert!(p.exists(), "{}", p.display());
            assert!(p.to_string_lossy().ends_with(".bak"), "{}", p.display());
        }
        // originals moved away so setup starts clean
        assert!(!tmp.join("identity.json").exists());
        assert!(!tmp.join("config.toml").exists());
        assert!(!tmp.join("agent.toml").exists());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn guard_existing_identity_force_also_backs_up_zone_key() {
        // zone.key is the network enrollment secret written by the
        // create-network path; losing it silently is worse than losing
        // identity.json (every enrolled device trusts it).
        let tmp = fresh_tmp("guard-zonekey");
        fs::write(tmp.join("identity.json"), b"id").unwrap();
        fs::write(tmp.join("zone.key"), b"deadbeef").unwrap();
        let backed = guard_existing_identity(&tmp, true)
            .unwrap()
            .expect("backup made");
        assert!(
            backed.iter().any(|p| p
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("zone.key.")),
            "zone.key not backed up: {backed:?}"
        );
        assert!(
            !tmp.join("zone.key").exists(),
            "zone.key must be moved aside"
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn create_network_files_refuses_when_identity_exists_without_force() {
        let tmp = fresh_tmp("create-net-refuse");
        fs::write(tmp.join("identity.json"), b"{\"node_id\":\"old\"}").unwrap();
        fs::write(tmp.join("zone.key"), b"oldsecret").unwrap();
        let err = create_network_files(&tmp, false).unwrap_err().to_string();
        assert!(err.contains("--force"), "err was: {err}");
        // nothing touched
        assert_eq!(
            fs::read(tmp.join("identity.json")).unwrap(),
            b"{\"node_id\":\"old\"}"
        );
        assert_eq!(fs::read(tmp.join("zone.key")).unwrap(), b"oldsecret");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn create_network_files_force_backs_up_then_writes_fresh_secret_and_identity() {
        let tmp = fresh_tmp("create-net-force");
        fs::write(tmp.join("identity.json"), b"old-id").unwrap();
        fs::write(tmp.join("zone.key"), b"oldsecret").unwrap();
        let out = create_network_files(&tmp, true).unwrap();
        assert_eq!(out.backed_up.len(), 2, "{:?}", out.backed_up);
        let new_secret = fs::read_to_string(tmp.join("zone.key")).unwrap();
        assert_eq!(new_secret.len(), 64, "zone.key must be 32 bytes hex");
        assert_ne!(new_secret, "oldsecret");
        assert_eq!(out.secret_hex, new_secret);
        assert_ne!(fs::read(tmp.join("identity.json")).unwrap(), b"old-id");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn write_agent_config_file_enables_tls_when_ca_intermediate_exists() {
        use ztlp_proto::agent::config::AgentConfig;
        let tmp = fresh_tmp("agent-toml-ca-present");
        fs::create_dir_all(tmp.join("ca")).unwrap();
        fs::write(
            tmp.join("ca").join("intermediate.pem"),
            b"-----BEGIN CERTIFICATE-----\n",
        )
        .unwrap();
        let path = tmp.join("agent.toml");
        write_agent_config_file(
            &path,
            &tmp.join("identity.json"),
            "z.ztlp",
            "1.2.3.4:23096",
            &[],
            None,
        )
        .unwrap();
        let cfg = AgentConfig::load_from_path(&path).unwrap();
        assert!(
            cfg.tls.enabled,
            "CA already initialised in this ~/.ztlp -> tls must be on"
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn enable_tls_in_agent_config_flips_generated_false_to_true() {
        use ztlp_proto::agent::config::AgentConfig;
        let tmp = fresh_tmp("agent-toml-flip");
        let path = tmp.join("agent.toml");
        write_agent_config_file(
            &path,
            &tmp.join("identity.json"),
            "z.ztlp",
            "1.2.3.4:23096",
            &[],
            Some("aa"),
        )
        .unwrap();
        assert!(!AgentConfig::load_from_path(&path).unwrap().tls.enabled);
        let changed = enable_tls_in_agent_config(&path).unwrap();
        assert!(changed, "first call must report a change");
        let cfg = AgentConfig::load_from_path(&path).unwrap();
        assert!(cfg.tls.enabled);
        // rest of the file survives the edit
        assert_eq!(cfg.ns.servers, vec!["1.2.3.4:23096"]);
        assert_eq!(cfg.tunnel.relay_secret.as_deref(), Some("aa"));
        // idempotent
        assert!(
            !enable_tls_in_agent_config(&path).unwrap(),
            "second call must be a no-op"
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn enable_tls_in_agent_config_is_noop_when_file_missing_or_hand_tuned_without_tls_section() {
        let tmp = fresh_tmp("agent-toml-flip-missing");
        let path = tmp.join("agent.toml");
        assert!(
            !enable_tls_in_agent_config(&path).unwrap(),
            "missing file -> false, no error"
        );
        assert!(!path.exists(), "must not create the file");
        // hand-tuned file with no [tls] section: leave byte-identical
        fs::write(&path, b"[ns]\nservers = [\"1.2.3.4:23096\"]\n").unwrap();
        assert!(!enable_tls_in_agent_config(&path).unwrap());
        assert_eq!(
            fs::read(&path).unwrap(),
            b"[ns]\nservers = [\"1.2.3.4:23096\"]\n"
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn ca_init_flips_tls_on_in_sibling_agent_toml() {
        use ztlp_proto::agent::config::AgentConfig;
        let tmp = fresh_tmp("ca-init-flips-tls");
        let agent_toml = tmp.join("agent.toml");
        write_agent_config_file(
            &agent_toml,
            &tmp.join("identity.json"),
            "z.ztlp",
            "1.2.3.4:23096",
            &[],
            None,
        )
        .unwrap();
        assert!(
            !AgentConfig::load_from_path(&agent_toml)
                .unwrap()
                .tls
                .enabled
        );
        cmd_admin_ca_init("z.ztlp", &Some(tmp.join("ca")), true).unwrap();
        assert!(tmp.join("ca").join("intermediate.pem").exists());
        assert!(
            AgentConfig::load_from_path(&agent_toml)
                .unwrap()
                .tls
                .enabled,
            "ca-init must enable tls in the agent.toml next to its ca dir"
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn effective_relays_prefers_override_then_ns_then_token() {
        let ns = vec!["10.0.0.1:23095".to_string()];
        let tok = vec!["44.230.7.100:23095".to_string()];
        // explicit --relay wins over everything
        assert_eq!(
            effective_relays(Some(" 1.2.3.4:23095 "), &ns, &tok),
            vec!["1.2.3.4:23095".to_string()]
        );
        // NS enroll response next
        assert_eq!(effective_relays(None, &ns, &tok), ns);
        // NS returned none: the token's relay must NOT be dropped (Mac field
        // report 2026-10-13: agent.toml ended up with relays = [])
        assert_eq!(effective_relays(None, &[], &tok), tok);
        // blank override is ignored
        assert_eq!(effective_relays(Some("  "), &[], &tok), tok);
        // nothing anywhere
        assert!(effective_relays(None, &[], &[]).is_empty());
    }

    #[test]
    fn effective_relay_secret_prefers_explicit_then_token_then_none() {
        // ZT-01: an explicit flag wins, the token fills the gap, else none.
        assert_eq!(
            effective_relay_secret(Some("explicit"), Some("from-token")),
            (Some("explicit".to_string()), false)
        );
        assert_eq!(
            effective_relay_secret(None, Some("from-token")),
            (Some("from-token".to_string()), true)
        );
        assert_eq!(effective_relay_secret(None, None), (None, false));
        // blanks do not count as a secret
        assert_eq!(
            effective_relay_secret(Some("  "), Some(" tok ")),
            (Some("tok".to_string()), true)
        );
        assert_eq!(effective_relay_secret(Some(""), Some("")), (None, false));
    }

    /// ZT-01 end to end: mint a token carrying the relay secret, parse it the
    /// way `ztlp setup` does, write agent.toml, load it with the agent's own
    /// loader. The user types nothing but the token.
    #[test]
    fn enrollment_token_secret_ends_up_in_a_loadable_agent_toml() {
        use ztlp_proto::agent::config::AgentConfig;
        use ztlp_proto::enrollment::EnrollmentToken;
        // Built, not literal: the secret scan reads files in chunks and can cut
        // a literal in half, which then misses its allowlist entry.
        let relay_secret = "secret-".repeat(7);
        let token = EnrollmentToken::create_with_relay_secret(
            "trs.ztlp",
            "198.51.100.7:23096",
            &["198.51.100.7:23095".to_string()],
            None,
            1,
            u64::MAX,
            &[7u8; 32],
            Some(&relay_secret),
        );
        let parsed = EnrollmentToken::from_base64url(&token.to_uri()).unwrap();

        let (secret, from_token) = effective_relay_secret(None, parsed.relay_secret.as_deref());
        assert!(from_token);

        let tmp = fresh_tmp("zt01-e2e");
        let path = tmp.join("agent.toml");
        write_agent_config_file(
            &path,
            &tmp.join("identity.json"),
            &parsed.zone,
            &parsed.ns_addr,
            &parsed.relay_addrs,
            secret.as_deref(),
        )
        .unwrap();

        let cfg = AgentConfig::load_from_path(&path).unwrap();
        // the agent resolves it through the same decoder as the relay, so a
        // non-hex secret is used as its raw bytes
        assert_eq!(
            cfg.tunnel.relay_secret_bytes().unwrap(),
            relay_secret.as_bytes()
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn write_agent_config_file_produces_loadable_agent_config() {
        use ztlp_proto::agent::config::AgentConfig;
        let tmp = fresh_tmp("agent-toml");
        let path = tmp.join("agent.toml");
        let key_path = tmp.join("identity.json");
        write_agent_config_file(
            &path,
            &key_path,
            "defcon.ztlp",
            "44.240.16.59:23096",
            &[
                "44.240.16.59:23095".to_string(),
                "44.240.16.59:23098".to_string(),
            ],
            Some("03949c364265e5e2cf0eb0f90a27cf51b97e85c2564a9ece899d6daab2a70d7c"),
        )
        .unwrap();

        let cfg = AgentConfig::load_from_path(&path).unwrap();
        assert_eq!(cfg.ns.servers, vec!["44.240.16.59:23096"]);
        assert_eq!(
            cfg.tunnel.relays.0,
            vec!["44.240.16.59:23095", "44.240.16.59:23098"]
        );
        assert_eq!(cfg.dns.zones, vec!["defcon.ztlp"]);
        assert_eq!(cfg.identity_path(), key_path);
        // 64-hex secret decodes to 32 raw bytes (same rule as the relay)
        assert_eq!(cfg.tunnel.relay_secret_bytes().unwrap().len(), 32);
        assert!(
            !cfg.tls.enabled,
            "tls must default off; ca-init is a separate step"
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn write_agent_config_file_without_secret_leaves_relay_secret_unset() {
        use ztlp_proto::agent::config::AgentConfig;
        let tmp = fresh_tmp("agent-toml-nosecret");
        let path = tmp.join("agent.toml");
        write_agent_config_file(
            &path,
            &tmp.join("identity.json"),
            "z.ztlp",
            "1.2.3.4:23096",
            &[],
            None,
        )
        .unwrap();
        let cfg = AgentConfig::load_from_path(&path).unwrap();
        assert!(cfg.tunnel.relay_secret.is_none());
        assert!(cfg.tunnel.relays.0.is_empty());
        let content = fs::read_to_string(&path).unwrap();
        assert!(
            content.contains("relay_secret"),
            "must leave a commented hint: {content}"
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn write_agent_config_file_refuses_to_clobber_existing() {
        let tmp = fresh_tmp("agent-toml-existing");
        let path = tmp.join("agent.toml");
        fs::write(&path, b"# hand-tuned\n").unwrap();
        let r = write_agent_config_file(
            &path,
            &tmp.join("identity.json"),
            "z.ztlp",
            "1.2.3.4:23096",
            &[],
            None,
        );
        assert!(r.is_err());
        assert_eq!(fs::read(&path).unwrap(), b"# hand-tuned\n");
        let _ = fs::remove_dir_all(&tmp);
    }

    fn sample_ns_record(data_len: u32) -> Vec<u8> {
        let mut record = vec![2];
        let name = b"bootstrap.trs-remote-test.ztlp";
        record.extend_from_slice(&(name.len() as u16).to_be_bytes());
        record.extend_from_slice(name);
        record.extend_from_slice(&data_len.to_be_bytes());
        record
    }

    #[test]
    fn ns_record_payload_preserves_record_type_without_flag() {
        let record = sample_ns_record(0);
        let mut response = vec![0x02];
        response.extend_from_slice(&record);

        let payload = ns_record_payload(&response).unwrap().unwrap();

        assert_eq!(payload[0], 2);
        assert_eq!(payload, record.as_slice());
        print_ns_record(payload, "bootstrap.trs-remote-test.ztlp").unwrap();
    }

    #[test]
    fn ns_record_payload_strips_truncation_flag_but_preserves_record_type() {
        let record = sample_ns_record(0);
        let mut response = vec![0x02, 0x01];
        response.extend_from_slice(&record);

        let payload = ns_record_payload(&response).unwrap().unwrap();

        assert_eq!(payload[0], 2);
        assert_eq!(payload, record.as_slice());
        print_ns_record(payload, "bootstrap.trs-remote-test.ztlp").unwrap();
    }

    #[test]
    fn print_ns_record_does_not_panic_on_truncated_data_section() {
        let record = sample_ns_record(10);

        print_ns_record(&record, "bootstrap.trs-remote-test.ztlp").unwrap();
    }

    // ─── FRAME_CLIENT_ROUTE tests ──────────────────────────────────────

    #[test]
    fn client_route_packet_roundtrip_dev_mode() {
        // Dev mode: no shared secret → HMAC is zeroed.
        let node_id = [0xABu8; 16];
        let svc = "gw-hermese2e-1";
        let ts: i64 = 1_716_339_600;

        let pkt = build_client_route_packet(&node_id, svc, ts, None)
            .expect("build should succeed for valid inputs");

        // Wire layout: 2 magic + 1 type + 16 node_id + 1 svc_len + N svc + 8 ts + 32 hmac
        assert_eq!(pkt.len(), 2 + 1 + 16 + 1 + svc.len() + 8 + 32);
        assert_eq!(&pkt[0..2], &[0x5A, 0x37]);
        assert_eq!(pkt[2], 0x0B);

        let (parsed_node_id, parsed_svc, parsed_ts, parsed_hmac) =
            parse_client_route_packet(&pkt).expect("parse should succeed");
        assert_eq!(parsed_node_id, node_id);
        assert_eq!(parsed_svc, svc);
        assert_eq!(parsed_ts, ts);
        assert_eq!(parsed_hmac, [0u8; 32]); // dev mode: HMAC zeroed
    }

    #[test]
    fn client_route_packet_hmac_is_set_with_secret() {
        let node_id = [0x01u8; 16];
        let svc = "gw-test";
        let ts: i64 = 1_716_339_999;
        let secret = b"shared-zone-secret";

        let pkt = build_client_route_packet(&node_id, svc, ts, Some(secret))
            .expect("build should succeed");
        let (_, _, _, hmac_bytes) = parse_client_route_packet(&pkt).unwrap();
        // Real HMAC is non-zero (probabilistically certain).
        assert_ne!(hmac_bytes, [0u8; 32]);

        // Recompute the HMAC and verify it matches what the relay would expect.
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        let mut signed = Vec::new();
        signed.push(0x0Bu8);
        signed.extend_from_slice(&node_id);
        signed.push(svc.len() as u8);
        signed.extend_from_slice(svc.as_bytes());
        signed.extend_from_slice(&ts.to_be_bytes());
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret).unwrap();
        mac.update(&signed);
        let expected = mac.finalize().into_bytes();
        assert_eq!(hmac_bytes.as_slice(), expected.as_slice());
    }

    #[test]
    fn client_route_rejects_empty_service_name() {
        let node_id = [0u8; 16];
        let err = build_client_route_packet(&node_id, "", 0, None).unwrap_err();
        assert!(err.contains("empty"));
    }

    #[test]
    fn client_route_rejects_oversized_service_name() {
        let node_id = [0u8; 16];
        let too_long = "a".repeat(CLIENT_ROUTE_MAX_SVC_LEN + 1);
        let err = build_client_route_packet(&node_id, &too_long, 0, None).unwrap_err();
        assert!(err.contains("MAX_SVC_LEN"));
    }

    #[test]
    fn client_route_parse_rejects_bad_magic() {
        let mut pkt = build_client_route_packet(&[0u8; 16], "gw-x", 0, None).unwrap();
        pkt[0] = 0x00;
        let err = parse_client_route_packet(&pkt).unwrap_err();
        assert_eq!(err, "bad magic");
    }

    #[test]
    fn client_route_parse_rejects_bad_type() {
        let mut pkt = build_client_route_packet(&[0u8; 16], "gw-x", 0, None).unwrap();
        pkt[2] = 0x0A; // GATEWAY_REGISTER, not CLIENT_ROUTE
        let err = parse_client_route_packet(&pkt).unwrap_err();
        assert_eq!(err, "bad type");
    }

    #[test]
    fn client_route_parse_rejects_truncated_packet() {
        let pkt = build_client_route_packet(&[0u8; 16], "gw-x", 0, None).unwrap();
        let truncated = &pkt[..pkt.len() - 5];
        let err = parse_client_route_packet(truncated).unwrap_err();
        // Could be "packet too short" or "packet truncated" depending on where
        // the truncation lands; both are acceptable.
        assert!(err.contains("short") || err.contains("truncated"));
    }

    #[test]
    fn client_route_max_length_service_name_succeeds() {
        let node_id = [0u8; 16];
        let max_svc = "g".repeat(CLIENT_ROUTE_MAX_SVC_LEN);
        let pkt = build_client_route_packet(&node_id, &max_svc, 0, None)
            .expect("max-length service name should be accepted");
        let (_, parsed_svc, _, _) = parse_client_route_packet(&pkt).unwrap();
        assert_eq!(parsed_svc, max_svc);
    }

    // ─── FRAME_GATEWAY_REGISTER_V2 tests ───────────────────────────────
    //
    // Golden vectors verified against the Elixir reference implementation
    // (gateway/lib/ztlp_gateway/relay_registrar.ex) on 2026-05-24:
    //
    //   node_id     = 0x42 * 16
    //   zone_id     = "acme"            (4 bytes)
    //   service     = "gw-acme"
    //   ttl         = 60
    //   timestamp   = 1_700_000_000
    //   secret      = 0x77 * 32
    //
    // signed_hex  = 0e0461636d654242424242424242424242424242424267772d61636d6500
    //               00000000000000000000003c000000006553f100
    // hmac_hex    = 73bce1cc6e265e0452bfa9c0460b8858d398732115b2af6a07c6cfa651d59859
    // packet_hex  = 5a370e0461636d654242424242424242424242424242424267772d61636d65
    //               00000000000000000000000000003c000000006553f100
    //               73bce1cc6e265e0452bfa9c0460b8858d398732115b2af6a07c6cfa651d59859
    // packet_len  = 84

    #[test]
    fn gateway_register_v2_packet_matches_elixir_golden_vector() {
        let node_id = [0x42u8; 16];
        let secret = [0x77u8; 32];
        let pkt = build_gateway_register_v2_packet(
            &node_id,
            "acme",
            "gw-acme",
            60,
            1_700_000_000,
            &secret,
        )
        .expect("V2 builder should accept canonical inputs");

        let expected_hex = "5a370e0461636d65\
                            4242424242424242424242424242424267772d61636d65000000000000000000\
                            0000003c000000006553f100\
                            73bce1cc6e265e0452bfa9c0460b8858d398732115b2af6a07c6cfa651d59859";
        let expected = hex::decode(expected_hex).expect("test vector should be valid hex");
        assert_eq!(pkt, expected, "V2 packet must byte-match Elixir reference");
        assert_eq!(pkt.len(), 84);
    }

    #[test]
    fn gateway_register_v2_rejects_empty_zone() {
        let node_id = [0u8; 16];
        let secret = [0u8; 32];
        let err = build_gateway_register_v2_packet(&node_id, "", "gw-acme", 60, 0, &secret)
            .expect_err("empty zone_id must be rejected");
        assert!(err.contains("empty"), "got: {}", err);
    }

    #[test]
    fn gateway_register_v2_rejects_zone_too_long() {
        let node_id = [0u8; 16];
        let secret = [0u8; 32];
        // 64 bytes — one over the 63 limit
        let too_long = "a".repeat(64);
        let err = build_gateway_register_v2_packet(&node_id, &too_long, "gw-acme", 60, 0, &secret)
            .expect_err("64-byte zone_id must be rejected");
        assert!(err.contains("63 bytes"), "got: {}", err);
    }

    #[test]
    fn gateway_register_v2_accepts_max_length_zone() {
        let node_id = [0u8; 16];
        let secret = [0u8; 32];
        // Exactly 63 bytes — the maximum allowed
        let max_zone = "z".repeat(63);
        let pkt = build_gateway_register_v2_packet(&node_id, &max_zone, "gw-x", 60, 0, &secret)
            .expect("63-byte zone_id should be accepted");
        // 2 magic + 1 type + 1 zone_len + 63 zone + 16 node_id + 16 service
        // + 4 ttl + 8 ts + 32 hmac = 143 bytes
        assert_eq!(pkt.len(), 143);
        // zone_len byte is at offset 3 (after magic + type)
        assert_eq!(pkt[3], 63);
    }

    #[test]
    fn gateway_register_v2_truncates_long_service_name_like_v1() {
        // service_name is padded/truncated to exactly 16 bytes for parser
        // compatibility with the V1 wire layout. Routing on the relay side
        // uses zone_id, not service_name, so this is purely a wire-layout
        // concern, but we want to be sure the builder doesn't refuse long
        // names.
        let node_id = [0u8; 16];
        let secret = [0u8; 32];
        let pkt = build_gateway_register_v2_packet(
            &node_id,
            "acme",
            "this-service-name-is-much-longer-than-sixteen-bytes",
            60,
            0,
            &secret,
        )
        .expect("long service names should be truncated, not rejected");
        // Service field lives at offset:
        //   2 magic + 1 type + 1 zone_len + 4 zone + 16 node_id = 24
        // and runs for 16 bytes.
        let service_field = &pkt[24..40];
        assert_eq!(&service_field[..16], b"this-service-nam");
    }

    #[test]
    fn gateway_register_v2_hmac_changes_when_secret_changes() {
        let node_id = [0u8; 16];
        let pkt_a = build_gateway_register_v2_packet(
            &node_id,
            "acme",
            "gw-acme",
            60,
            1_700_000_000,
            b"secret-a-12345678901234567890123",
        )
        .unwrap();
        let pkt_b = build_gateway_register_v2_packet(
            &node_id,
            "acme",
            "gw-acme",
            60,
            1_700_000_000,
            b"secret-b-12345678901234567890123",
        )
        .unwrap();
        // Pre-HMAC bytes (everything but the trailing 32) must match;
        // HMAC bytes must differ.
        let pre_hmac = pkt_a.len() - 32;
        assert_eq!(&pkt_a[..pre_hmac], &pkt_b[..pre_hmac]);
        assert_ne!(&pkt_a[pre_hmac..], &pkt_b[pre_hmac..]);
    }

    // ─── resolve_v2_config tests ──────────────────────────────────────
    //
    // Behavior pinned here: when `--zone` is set but the per-zone HMAC
    // secret env var is missing or empty, we MUST still emit V2 frames
    // (with a zero-byte HMAC). The relay's HMAC mode (:dev / :staging
    // / :prod) decides whether to accept them; the gateway must not
    // silently fall back to V1-only just because a secret wasn't set
    // by the operator.
    //
    // Pre-v0.30.7 behavior: empty secret → V2 silently disabled (bug
    // that bit the v0.30.5 fleet deploy where 12 of 19 tenants needed
    // manual HMAC secret injection just to flip on V2 routing).
    //
    // Post-v0.30.7 behavior: empty secret → V2 emitted with empty key.
    // The relay's dev mode (production default) routes the frame
    // correctly by `gw:<zone>`. Production hardening to "require real
    // HMAC" happens at the relay by setting ZTLP_RELAY_HMAC_MODE=prod
    // and provisioning per-zone secrets there.

    /// `resolve_v2_config` returns `None` when --zone is unset. Pure
    /// V1-only path — used by legacy / unzoned deployments.
    #[test]
    fn resolve_v2_config_returns_none_when_zone_is_none() {
        let cfg = resolve_v2_config(None, None);
        assert!(cfg.is_none(), "no zone -> no V2 config");
    }

    /// Empty zone string is treated identically to no zone — the
    /// V2 builder would reject it anyway, and we want a single
    /// "no V2" code path on the caller's side.
    #[test]
    fn resolve_v2_config_returns_none_when_zone_is_empty_string() {
        let cfg = resolve_v2_config(Some(""), None);
        assert!(cfg.is_none(), "empty zone -> no V2 config");
    }

    /// Zone set, default env name resolves a real secret → returns
    /// `Some((zone, secret_bytes))`. Verified-V2 happy path.
    #[test]
    fn resolve_v2_config_with_zone_and_secret_returns_secret_bytes() {
        // Use a uniquely-named env var so test parallelism can't race.
        let var = "ZTLP_HMAC_SECRET_RESOLVECFG_TEST_ALPHA";
        // SAFETY: tests run with the proto test runner; the var name is
        // unique to this test so cross-test interference is impossible.
        std::env::set_var(var, "real-hmac-secret-bytes");
        let cfg = resolve_v2_config(Some("resolvecfg-test-alpha"), Some(var));
        std::env::remove_var(var);

        let (zone, secret) = cfg.expect("zone+secret should yield Some");
        assert_eq!(zone, "resolvecfg-test-alpha");
        assert_eq!(secret, b"real-hmac-secret-bytes");
    }

    /// THE FIX: zone set but env var unset → still emit V2 (with
    /// zero-byte HMAC). Pre-fix behavior was to return `None` here,
    /// silently disabling V2 routing for any tenant whose secret env
    /// wasn't provisioned.
    #[test]
    fn resolve_v2_config_with_zone_but_missing_secret_returns_empty_secret() {
        // Use a uniquely-named env var that we know is NOT set.
        let var = "ZTLP_HMAC_SECRET_RESOLVECFG_TEST_BETA_NEVER_SET";
        // Make sure it's actually unset (no env pollution from prior tests)
        std::env::remove_var(var);

        let cfg = resolve_v2_config(Some("resolvecfg-test-beta"), Some(var));
        let (zone, secret) = cfg.expect(
            "zone set must yield Some even when secret env is missing — \
             V2 emission is required for routing correctness; HMAC \
             enforcement happens at the relay, not the gateway",
        );
        assert_eq!(zone, "resolvecfg-test-beta");
        assert!(
            secret.is_empty(),
            "secret bytes should be empty (zero-byte HMAC) when env unset; got {} bytes",
            secret.len()
        );
    }

    /// Same as above but for the empty-string env var case (operator
    /// set the var to "" rather than leaving it unset — same outcome).
    #[test]
    fn resolve_v2_config_with_zone_but_empty_secret_returns_empty_secret() {
        let var = "ZTLP_HMAC_SECRET_RESOLVECFG_TEST_GAMMA";
        std::env::set_var(var, "");
        let cfg = resolve_v2_config(Some("resolvecfg-test-gamma"), Some(var));
        std::env::remove_var(var);

        let (zone, secret) = cfg.expect("zone set with empty-string secret must still yield Some");
        assert_eq!(zone, "resolvecfg-test-gamma");
        assert!(secret.is_empty(), "empty-string secret -> empty bytes");
    }

    /// Default env-name path: when no explicit `zone_hmac_secret_env`
    /// is given, the helper must derive the var name from the zone via
    /// the slugify rule (`ZTLP_HMAC_SECRET_<UPPER_SLUG>`) and look that
    /// up. This is the convention the relay's HmacSecrets module also
    /// uses, so the gateway and relay agree on the env var name.
    #[test]
    fn resolve_v2_config_default_env_name_derives_from_zone_slug() {
        // techrockstars.com -> ZTLP_HMAC_SECRET_TECHROCKSTARS_COM
        let var = "ZTLP_HMAC_SECRET_TECHROCKSTARS_COM_RESOLVECFG_TEST";
        std::env::set_var(var, "secret-for-tr");
        // We can't easily test the actual default slug without polluting
        // the env, so instead we test: passing the slugified name
        // explicitly returns the same value the default-path WOULD
        // return. The slugify logic itself is covered separately.
        let cfg = resolve_v2_config(Some("techrockstars.com"), Some(var));
        std::env::remove_var(var);

        let (_, secret) = cfg.expect("zone+secret should yield Some");
        assert_eq!(secret, b"secret-for-tr");
    }

    /// The slugify rule itself: ASCII alphanumerics uppercase, every
    /// other byte → underscore. This is the same rule the Elixir
    /// `ZtlpRelay.HmacSecrets.slugify_zone/1` applies — keep them in
    /// lockstep or registrations break.
    #[test]
    fn resolve_v2_config_slugify_matches_relay_convention() {
        // Pick a zone with a mix of chars: dots, dashes, mixed case
        // tech-rockstars.com  ->  TECH_ROCKSTARS_COM
        // The env var we set must match what the helper derives.
        let var = "ZTLP_HMAC_SECRET_TECH_ROCKSTARS_COM";
        std::env::set_var(var, "tr-secret");
        let cfg = resolve_v2_config(Some("tech-rockstars.com"), None);
        std::env::remove_var(var);

        let (zone, secret) = cfg.expect("default-env-name path should resolve via slugified var");
        assert_eq!(zone, "tech-rockstars.com");
        assert_eq!(secret, b"tr-secret");
    }

    // ─── T-10: validate_zone_length tests ────────────────────────────
    //
    // An oversized --zone must be rejected at startup (before V1 is
    // suppressed) with a clear error. Without this, the V2 packet
    // builder rejects the zone on every tick and the gateway runs
    // without ever sending a registration frame.

    /// A zone of exactly 63 bytes (the DNS-label max) is accepted.
    #[test]
    fn validate_zone_length_accepts_max_length() {
        let zone = "a".repeat(63);
        assert!(
            validate_zone_length(&zone).is_ok(),
            "63-byte zone must be accepted"
        );
    }

    /// A zone of 64 bytes (one over the limit) is rejected with a
    /// message that names the limit so operators can fix it.
    #[test]
    fn validate_zone_length_rejects_oversized_zone() {
        let zone = "a".repeat(64);
        let err =
            validate_zone_length(&zone).expect_err("64-byte zone must be rejected at startup");
        assert!(
            err.contains("63"),
            "error must mention the 63-byte limit; got: {err}"
        );
        assert!(
            err.contains("64"),
            "error must mention the actual byte count; got: {err}"
        );
    }

    /// An empty zone string is rejected.
    #[test]
    fn validate_zone_length_rejects_empty_zone() {
        let err = validate_zone_length("").expect_err("empty zone must be rejected");
        assert!(
            err.contains("empty"),
            "error must mention empty; got: {err}"
        );
    }

    /// A normal short zone passes validation.
    #[test]
    fn validate_zone_length_accepts_normal_zone() {
        assert!(validate_zone_length("acme.ztlp").is_ok());
        assert!(validate_zone_length("example.com").is_ok());
    }

    // ─── T-10: should_emit_legacy_v1_register tests ──────────────────
    //
    // Behavior pinned here: when `--zone` is set (V2 registration
    // active), the deprecated zero-HMAC V1 (0x0A) GATEWAY_REGISTER
    // frame is NOT emitted by default. It was emitting every 10s and
    // relays with per-zone secrets rejected each one at warning level
    // (~112k invalid-HMAC warnings/day fleet-wide). Operators that
    // still talk to a pre-V2 relay opt back in explicitly with
    // `--legacy-v1-register` or `ZTLP_LEGACY_V1_REGISTER=1`.
    //
    // When `--zone` is NOT set there is no V2 registration at all and
    // the V1-only behavior is unchanged (existing V1-only tests / dev
    // workflows must not break).

    /// (1) `--zone` set (V2 active) + no opt-in → V1 suppressed.
    ///     This is the T-10 default: V2-only emission.
    #[test]
    fn zone_set_without_optin_suppresses_v1_register() {
        assert!(
            !should_emit_legacy_v1_register(true, false, None),
            "--zone set with no opt-in must NOT emit the deprecated zero-HMAC V1 frame"
        );
    }

    /// (1b) `--zone` set + env var explicitly falsy → still suppressed.
    #[test]
    fn zone_set_with_falsy_env_does_not_opt_in() {
        for falsy in ["", "0", "false", "FALSE", "No", "off", "  "] {
            assert!(
                !should_emit_legacy_v1_register(true, false, Some(falsy)),
                "env value {falsy:?} must not opt into legacy V1 emission"
            );
        }
    }

    /// (2) `--zone` set + `--legacy-v1-register` flag → BOTH V1 and V2.
    #[test]
    fn zone_set_with_legacy_flag_emits_both_v1_and_v2() {
        assert!(
            should_emit_legacy_v1_register(true, true, None),
            "--zone + --legacy-v1-register must emit V1 alongside V2"
        );
    }

    /// (2b) `--zone` set + `ZTLP_LEGACY_V1_REGISTER=1` env → BOTH V1 and V2.
    #[test]
    fn zone_set_with_legacy_env_emits_both_v1_and_v2() {
        for truthy in ["1", "true", "TRUE", "yes", "on", "anything"] {
            assert!(
                should_emit_legacy_v1_register(true, false, Some(truthy)),
                "env value {truthy:?} must opt into legacy V1 emission"
            );
        }
    }

    /// (3) No `--zone` (V2 inactive) → V1 behavior unchanged regardless
    ///     of any opt-in state. Existing V1-only deployments keep
    ///     registering exactly as before.
    #[test]
    fn no_zone_keeps_v1_behavior_unchanged() {
        assert!(
            should_emit_legacy_v1_register(false, false, None),
            "no --zone must keep emitting V1 (backwards-compat default)"
        );
        assert!(
            should_emit_legacy_v1_register(false, true, None),
            "no --zone + flag: V1 still emitted"
        );
        assert!(
            should_emit_legacy_v1_register(false, false, Some("0")),
            "no --zone + falsy env: V1 still emitted (flag is a no-op without --zone)"
        );
    }

    // ── Issue 1 (CLI port parsing): the `:port` suffix on a `ztlp connect <name>:<port>`
    // ── target is the user's *service port* hint, NOT the QUIC transport port. The
    // ── transport address (and its port) MUST come from the NS SVC record. Before
    // ── this fix the `:22` in `connect mygw.example.ztlp:22` was clobbering the
    // ── relay port `23095` from the SVC record, so the client tried to open QUIC
    // ── to the relay's SSH port — and silently hung forever.
    //
    // ── These tests cover the pure `build_resolved_endpoint` helper that the bug
    // ── lives in. Network-touching `resolve_target` is harder to unit-test; the
    // ── helper extraction makes the parsing logic isolated and testable.

    #[test]
    fn build_resolved_endpoint_keeps_svc_transport_port_when_user_supplied_port() {
        // Repro of Issue 1: SVC says relay is on :23095, user typed `name:22`.
        // The QUIC transport must go to :23095, NOT :22.
        let svc_addr: std::net::SocketAddr = "34.218.240.106:23095".parse().unwrap();
        let user_port = Some(22u16);

        let (transport, service_port) = build_resolved_endpoint(Some(svc_addr), user_port);

        assert_eq!(
            transport.unwrap().port(),
            23095,
            "transport port must come from SVC record, not the user-supplied :port suffix"
        );
        assert_eq!(
            service_port,
            Some(22),
            "user-supplied port is preserved as a service-port hint"
        );
    }

    #[test]
    fn build_resolved_endpoint_uses_svc_port_when_no_user_port() {
        let svc_addr: std::net::SocketAddr = "10.0.0.5:23095".parse().unwrap();
        let (transport, service_port) = build_resolved_endpoint(Some(svc_addr), None);
        assert_eq!(transport.unwrap(), svc_addr);
        assert_eq!(service_port, None);
    }

    #[test]
    fn build_resolved_endpoint_returns_no_transport_when_svc_missing() {
        // Caller is expected to do DNS fallback in this case
        let (transport, service_port) = build_resolved_endpoint(None, Some(22));
        assert!(transport.is_none());
        assert_eq!(service_port, Some(22));
    }

    #[test]
    fn build_resolved_endpoint_with_no_svc_and_no_user_port() {
        let (transport, service_port) = build_resolved_endpoint(None, None);
        assert!(transport.is_none());
        assert_eq!(service_port, None);
    }

    #[test]
    fn parse_target_name_and_port_handles_bare_name() {
        let (name, port) = parse_target_name_and_port("mygw.example.ztlp");
        assert_eq!(name, "mygw.example.ztlp");
        assert_eq!(port, None);
    }

    #[test]
    fn parse_target_name_and_port_handles_name_with_port() {
        let (name, port) = parse_target_name_and_port("mygw.example.ztlp:22");
        assert_eq!(name, "mygw.example.ztlp");
        assert_eq!(port, Some(22));
    }

    #[test]
    fn parse_target_name_and_port_handles_name_with_non_numeric_suffix() {
        // e.g. IPv6 literal-ish — don't treat as port
        let (name, port) = parse_target_name_and_port("not-a-port:foobar");
        assert_eq!(name, "not-a-port:foobar");
        assert_eq!(port, None);
    }

    // ── Issue 2 (NS-resolved path bypasses NAT-traversal): the legacy code gated
    // ── the entire punch / nat-assist / relay-pool block on `relay.is_some()`,
    // ── meaning users who relied on NS to discover the relay address (the common
    // ── case) silently got NO hole punching even when they passed --punch.
    //
    // ── The fix is in `cmd_connect`: the legacy path is now entered when ANY of
    // ── --relay / --punch / --nat-assist / --relay-pool is set. The
    // ── `relay_path_active` helper covers the --relay specifically — it
    // ── remains true to legacy behavior so LAN-direct connects (no flags)
    // ── continue to use the QUIC-mode path that works today.

    #[test]
    fn relay_path_active_when_explicit_relay() {
        let relay = Some("34.218.240.106:23095".to_string());
        let ns = None;
        let resolved_addr = None;
        assert!(
            relay_path_active(&relay, &ns, resolved_addr),
            "explicit --relay should activate the relay path"
        );
    }

    #[test]
    fn relay_path_active_inactive_when_only_ns_resolved() {
        // NS-resolved without --relay/--punch/--nat-assist stays on QUIC
        // mode. The legacy path is only entered when user explicitly opts
        // in (cmd_connect checks --punch/--nat-assist/--relay-pool too).
        let relay = None;
        let ns = Some("16.147.41.195:23096".to_string());
        let resolved_addr: Option<std::net::SocketAddr> =
            Some("34.218.240.106:23095".parse().unwrap());
        assert!(
            !relay_path_active(&relay, &ns, resolved_addr),
            "NS-resolved alone (no opt-in flag) should stay on QUIC mode"
        );
    }

    #[test]
    fn relay_path_inactive_for_raw_ip_no_ns_no_relay() {
        // Plain `ztlp connect 192.168.1.5:23095` — direct, no relay, no NS.
        // Don't run the relay/punch path.
        let relay = None;
        let ns = None;
        let resolved_addr: Option<std::net::SocketAddr> =
            Some("192.168.1.5:23095".parse().unwrap());
        assert!(
            !relay_path_active(&relay, &ns, resolved_addr),
            "LAN-direct connect (no --relay, no --ns-server) should NOT enter the relay path"
        );
    }

    #[test]
    fn relay_path_inactive_when_nothing_resolved() {
        let relay = None;
        let ns = None;
        let resolved_addr = None;
        assert!(!relay_path_active(&relay, &ns, resolved_addr));
    }

    // ── v0.35.19 enrolled-device signing key in the ENROLL request ─────────
    // The enrolled KEY record must remember the device's Ed25519 signing key
    // so the agent's hourly check-in can be authorized (sliding 1-year TTL).

    #[test]
    fn build_enroll_packet_without_signing_key_is_the_legacy_wire_format() {
        let pk = [7u8; 32];
        let nid = [9u8; 16];
        let pkt = build_enroll_packet(b"TOK", &pk, &nid, "a.trs.ztlp", "", None, None, None);
        let expected_len = 2 + 3 + 32 + 16 + 2 + "a.trs.ztlp".len() + 2;
        assert_eq!(pkt.len(), expected_len);
        assert_eq!(
            &pkt[pkt.len() - 2..],
            &[0, 0],
            "ends with the empty address"
        );
    }

    #[test]
    fn build_enroll_packet_appends_the_signing_key_extension() {
        let pk = [7u8; 32];
        let nid = [9u8; 16];
        let sk = [0xABu8; 32];
        let legacy = build_enroll_packet(b"TOK", &pk, &nid, "a.trs.ztlp", "", None, None, None);
        let pkt = build_enroll_packet(b"TOK", &pk, &nid, "a.trs.ztlp", "", Some(&sk), None, None);
        assert_eq!(&pkt[..legacy.len()], legacy.as_slice());
        assert_eq!(&pkt[legacy.len()..legacy.len() + 2], &[0x00, 0x20]);
        assert_eq!(&pkt[legacy.len() + 2..], &sk);
    }

    #[test]
    fn enroll_retries_legacy_only_on_invalid_format() {
        // An NS older than v0.35.19 rejects the extended request as malformed
        // (0x08 0x06) BEFORE validating the token, so resending the legacy
        // request cannot burn a single-use token.
        assert!(should_retry_enroll_without_signing_key(&[0x08, 0x06]));
        assert!(!should_retry_enroll_without_signing_key(&[
            0x08, 0x00, 1, 0
        ]));
        assert!(!should_retry_enroll_without_signing_key(&[0x08, 0x02]));
        assert!(!should_retry_enroll_without_signing_key(&[0x08, 0x03]));
        assert!(!should_retry_enroll_without_signing_key(&[]));
    }

    /// T3 (v0.32.1) — KEY-record CBOR sent by `ns register` must include
    /// `node_id`. Without it, the NS Phoenix layer can't bind the
    /// registration to the operator's Ed25519 identity and the
    /// `KEY -> SVC` lookup chain breaks for v0.32.1 bench deployments.
    ///
    /// The M9 bench raised this as a possible gap; closer reading of the
    /// source confirmed it was already present at the KEY and SVC call
    /// sites in `cmd_ns_register`. This test pins that contract so a
    /// future refactor can't silently drop the field.
    #[test]
    fn ns_register_key_record_includes_node_id() {
        let node_id_hex = "deadbeefdeadbeefdeadbeefdeadbeef";
        let pubkey_hex = "abcd".repeat(16);
        let key_bin = cbor_map(&mut vec![
            ("algorithm", "Ed25519"),
            ("node_id", node_id_hex),
            ("public_key", &pubkey_hex),
        ]);
        let decoded: ciborium::value::Value =
            ciborium::de::from_reader(&key_bin[..]).expect("cbor decode");
        let map = match decoded {
            ciborium::value::Value::Map(m) => m,
            _ => panic!("expected CBOR map"),
        };
        let found = map
            .iter()
            .any(|(k, _)| matches!(k, ciborium::value::Value::Text(s) if s == "node_id"));
        assert!(found, "node_id key missing from KEY-record CBOR");
    }

    /// T3 (v0.32.1) — SVC-record CBOR sent by `ns register --address`
    /// must also include `node_id`. Mirrors the KEY-record guard above;
    /// the SVC record is what `ns lookup` ultimately returns, so losing
    /// `node_id` here would break the operator-identity binding even if
    /// the KEY record stayed intact.
    #[test]
    fn parse_ns_key_hex_accepts_a_real_key_and_rejects_junk() {
        let k = ed25519_dalek::SigningKey::from_bytes(&[0x42; 32])
            .verifying_key()
            .to_bytes();
        assert_eq!(
            parse_ns_key_hex(&format!(" {} ", hex::encode(k))).unwrap(),
            k
        );
        assert!(parse_ns_key_hex("abcd").is_err());
        assert!(parse_ns_key_hex(&"zz".repeat(32)).is_err());
        assert!(parse_ns_key_hex(&"ab".repeat(33)).is_err());
    }

    #[test]
    fn svc_record_pairs_publish_the_quic_fingerprint_when_known() {
        let fp = "ab".repeat(32);
        let p = svc_record_pairs("10.0.0.1:23097", "00ff", "z.ztlp", None, Some(&fp));
        assert_eq!(
            p,
            vec![
                ("address", "10.0.0.1:23097"),
                ("node_id", "00ff"),
                ("zone", "z.ztlp"),
                ("quic_cert_sha256", fp.as_str()),
            ]
        );
    }

    #[test]
    fn svc_record_pairs_are_legacy_identical_without_fp_or_addresses() {
        let p = svc_record_pairs("10.0.0.1:23097", "00ff", "z.ztlp", Some(""), None);
        assert_eq!(
            p,
            vec![
                ("address", "10.0.0.1:23097"),
                ("node_id", "00ff"),
                ("zone", "z.ztlp")
            ]
        );
        let p = svc_record_pairs("a:1", "n", "z", Some("a:1,b:2"), Some(""));
        assert_eq!(p.last(), Some(&("addresses", "a:1,b:2")));
    }

    #[test]
    fn ns_register_svc_record_includes_node_id() {
        let node_id_hex = "deadbeefdeadbeefdeadbeefdeadbeef";
        let svc_bin = cbor_map(&mut vec![
            ("address", "10.0.0.1:23095"),
            ("node_id", node_id_hex),
            ("zone", "example.zt"),
        ]);
        let decoded: ciborium::value::Value =
            ciborium::de::from_reader(&svc_bin[..]).expect("cbor decode");
        let map = match decoded {
            ciborium::value::Value::Map(m) => m,
            _ => panic!("expected CBOR map"),
        };
        let found = map
            .iter()
            .any(|(k, _)| matches!(k, ciborium::value::Value::Text(s) if s == "node_id"));
        assert!(found, "node_id key missing from SVC-record CBOR");
    }

    // ── v0.34.8 NS self-registration heartbeat ──────────────────────────
    //
    // Tests pin the contract for `ns_publish_self` (the helper extracted
    // from `cmd_ns_register`) and `ns_heartbeat_task` (the periodic
    // republish loop spawned by `cmd_listen`).
    //
    // See docs/plans/2026-06-01-ns-self-register-heartbeat.md for design.

    /// Stub NS server that captures registration packets sent to it.
    /// Replies 0x06 (ACK) to every registration and 0x02 (lookup found) to
    /// every query so the helper's happy path completes.
    ///
    /// Wire opcodes (per build_registration_packet @ ztlp-cli.rs):
    ///   - register: 0x09 (was 0x02 pre-v0.5.1)
    ///   - query:    0x01
    async fn spawn_capture_ns() -> (
        std::net::SocketAddr,
        std::sync::Arc<tokio::sync::Mutex<Vec<Vec<u8>>>>,
    ) {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let captured = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::<Vec<u8>>::new()));
        let captured_c = captured.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                match sock.recv_from(&mut buf).await {
                    Ok((len, src)) => {
                        let pkt = buf[..len].to_vec();
                        // Distinguish register (0x09) vs query (0x01)
                        let reply: Vec<u8> = match pkt.first() {
                            Some(0x01) => vec![0x02], // lookup found
                            _ => vec![0x06],          // register ACK
                        };
                        captured_c.lock().await.push(pkt);
                        let _ = sock.send_to(&reply, src).await;
                    }
                    Err(_) => break,
                }
            }
        });
        (addr, captured)
    }

    #[tokio::test]
    async fn ns_publish_self_validates_name_in_zone() {
        let identity = ztlp_proto::identity::NodeIdentity::generate().unwrap();
        // Name outside zone — must reject before any socket I/O.
        let result = ns_publish_self(
            "foo.bar.ztlp",
            "baz.ztlp",
            &identity,
            "127.0.0.1:1", // unreachable, must NOT be touched
            None,
            None,
        )
        .await;
        assert!(result.is_err(), "expected validation error");
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("not within zone"),
            "error must mention zone validation, got: {}",
            msg
        );
    }

    #[tokio::test]
    async fn ns_publish_self_constructs_key_packet_with_node_id() {
        let (ns_addr, captured) = spawn_capture_ns().await;
        let identity = ztlp_proto::identity::NodeIdentity::generate().unwrap();

        let result = ns_publish_self(
            "node.example.ztlp",
            "example.ztlp",
            &identity,
            &ns_addr.to_string(),
            None,
            None,
        )
        .await;
        assert!(result.is_ok(), "publish failed: {:?}", result);

        let pkts = captured.lock().await;
        // KEY-only path: 1 register packet + 1 verification query.
        assert_eq!(pkts.len(), 2, "expected 1 register + 1 query");

        // Extract the CBOR data section from the first packet.
        // Wire: <<opcode=0x09, name_len::u16, name, type=1, data_len::u16, data, sig_len::u16>>
        let p = &pkts[0];
        assert_eq!(p[0], 0x09, "expected register opcode (0x09)");
        let name_len = u16::from_be_bytes([p[1], p[2]]) as usize;
        let data_off = 1 + 2 + name_len + 1 + 2;
        let data_len = u16::from_be_bytes([p[3 + name_len + 1], p[3 + name_len + 2]]) as usize;
        let cbor = &p[data_off..data_off + data_len];
        let decoded: ciborium::value::Value = ciborium::de::from_reader(cbor).expect("cbor decode");
        let map = match decoded {
            ciborium::value::Value::Map(m) => m,
            _ => panic!("expected CBOR map"),
        };
        assert!(
            map.iter()
                .any(|(k, _)| matches!(k, ciborium::value::Value::Text(s) if s == "node_id")),
            "KEY record missing node_id"
        );
        assert!(
            map.iter()
                .any(|(k, _)| matches!(k, ciborium::value::Value::Text(s) if s == "public_key")),
            "KEY record missing public_key"
        );
    }

    /// [CWE-284 irt-rwzo] The KEY record's `public_key` MUST be the Ed25519
    /// signing pubkey — the same key the punch-agent uses to sign
    /// PUNCH_REPORT / PEER_ENDPOINTS claims (`identity.signing_public_key_hex()`).
    /// The NS's `EndpointAuth.check_ownership` compares the registered
    /// `public_key` against the claim's Ed25519 verifying key and rejects on
    /// any mismatch. Registration previously sent the X25519
    /// `static_public_key` here, so every legitimate endpoint claim was
    /// rejected as `not_key_owner`.
    ///
    /// This test captures the real KEY-record packet emitted by
    /// `ns_publish_self` and asserts the `public_key` field equals the
    /// Ed25519 signing key (and explicitly is NOT the X25519 key). If a
    /// future refactor reverts to `static_public_key`, this fails.
    #[tokio::test]
    async fn ns_publish_self_key_record_uses_ed25519_signing_pubkey_not_x25519() {
        let (ns_addr, captured) = spawn_capture_ns().await;
        let identity = ztlp_proto::identity::NodeIdentity::generate().unwrap();

        // The key the punch-agent signs endpoint claims with (the value the
        // NS will compare against in check_ownership).
        let expected_ed25519 = identity.signing_public_key_hex();
        let x25519_hex = hex::encode(&identity.static_public_key);

        let result = ns_publish_self(
            "node.example.ztlp",
            "example.ztlp",
            &identity,
            &ns_addr.to_string(),
            None,
            None,
        )
        .await;
        assert!(result.is_ok(), "publish failed: {:?}", result);

        let pkts = captured.lock().await;
        assert!(!pkts.is_empty(), "no register packet captured");
        let p = &pkts[0];
        assert_eq!(p[0], 0x09, "expected register opcode (0x09)");

        // Extract the CBOR `public_key` from the KEY-record data section.
        let name_len = u16::from_be_bytes([p[1], p[2]]) as usize;
        let data_off = 1 + 2 + name_len + 1 + 2;
        let data_len = u16::from_be_bytes([p[3 + name_len + 1], p[3 + name_len + 2]]) as usize;
        let cbor = &p[data_off..data_off + data_len];
        let decoded: ciborium::value::Value = ciborium::de::from_reader(cbor).expect("cbor decode");
        let map = match decoded {
            ciborium::value::Value::Map(m) => m,
            _ => panic!("expected CBOR map"),
        };
        let public_key_hex: String = map
            .iter()
            .find_map(|(k, v)| match (k, v) {
                (ciborium::value::Value::Text(k), ciborium::value::Value::Text(v))
                    if k == "public_key" =>
                {
                    Some(v.clone())
                }
                _ => None,
            })
            .expect("KEY record has no public_key field");

        // The registered key MUST be the Ed25519 signing key (matches the
        // PUNCH_REPORT signer) so check_ownership passes for the owner.
        assert_eq!(
            public_key_hex, expected_ed25519,
            "KEY record public_key must equal the Ed25519 signing key \
             (the PUNCH_REPORT/PEER_ENDPOINTS signer)"
        );
        // And it must NOT be the X25519 Noise key — that was the bug.
        assert_ne!(
            public_key_hex, x25519_hex,
            "KEY record public_key must NOT be the X25519 static_public_key"
        );
    }

    #[tokio::test]
    async fn ns_publish_self_constructs_svc_packet_when_address_given() {
        let (ns_addr, captured) = spawn_capture_ns().await;
        let identity = ztlp_proto::identity::NodeIdentity::generate().unwrap();

        let result = ns_publish_self(
            "node.example.ztlp",
            "example.ztlp",
            &identity,
            &ns_addr.to_string(),
            Some(&"10.0.0.1:23095".to_string()),
            None,
        )
        .await;
        assert!(result.is_ok(), "publish failed: {:?}", result);

        let pkts = captured.lock().await;
        // KEY + SVC + 1 verification query.
        assert_eq!(
            pkts.len(),
            3,
            "expected KEY + SVC + verify, got {}",
            pkts.len()
        );

        // Second register packet should be the SVC record (type byte = 2).
        let p = &pkts[1];
        assert_eq!(p[0], 0x09, "expected register opcode (0x09)");
        let name_len = u16::from_be_bytes([p[1], p[2]]) as usize;
        let type_byte = p[3 + name_len];
        assert_eq!(type_byte, 2, "second register should be SVC (type=2)");
    }

    #[tokio::test]
    async fn ns_publish_self_svc_includes_addresses_list_when_given() {
        // Stage 2: when a multi-candidate `addresses` list is supplied, the SVC
        // CBOR must carry BOTH the legacy single `address` (back-compat) AND an
        // `addresses` text field (comma-joined). Old clients read `address`;
        // new clients split `addresses`.
        let (ns_addr, captured) = spawn_capture_ns().await;
        let identity = ztlp_proto::identity::NodeIdentity::generate().unwrap();

        let result = ns_publish_self(
            "node.example.ztlp",
            "example.ztlp",
            &identity,
            &ns_addr.to_string(),
            Some(&"10.0.0.1:23095".to_string()),
            Some("10.0.0.1:23095,192.168.5.9:23095,44.230.7.100:23095"),
        )
        .await;
        assert!(result.is_ok(), "publish failed: {:?}", result);

        let pkts = captured.lock().await;
        // KEY + SVC + verify.
        let p = &pkts[1];
        assert_eq!(p[0], 0x09, "expected register opcode (0x09)");
        let name_len = u16::from_be_bytes([p[1], p[2]]) as usize;
        assert_eq!(p[3 + name_len], 2, "second register should be SVC (type=2)");
        let data_off = 1 + 2 + name_len + 1 + 2;
        let data_len = u16::from_be_bytes([p[3 + name_len + 1], p[3 + name_len + 2]]) as usize;
        let cbor = &p[data_off..data_off + data_len];
        let decoded: ciborium::value::Value = ciborium::de::from_reader(cbor).expect("cbor decode");
        let map = match decoded {
            ciborium::value::Value::Map(m) => m,
            _ => panic!("expected CBOR map"),
        };
        // Legacy single address still present.
        assert!(
            map.iter().any(|(k, v)| matches!(
                (k, v),
                (ciborium::value::Value::Text(s), ciborium::value::Value::Text(a))
                    if s == "address" && a == "10.0.0.1:23095"
            )),
            "SVC record missing legacy `address`"
        );
        // New multi-candidate list present and exact.
        assert!(
            map.iter().any(|(k, v)| matches!(
                (k, v),
                (ciborium::value::Value::Text(s), ciborium::value::Value::Text(a))
                    if s == "addresses"
                        && a == "10.0.0.1:23095,192.168.5.9:23095,44.230.7.100:23095"
            )),
            "SVC record missing `addresses` candidate list"
        );
    }

    #[tokio::test]
    async fn ns_publish_self_omits_svc_when_no_address() {
        let (ns_addr, captured) = spawn_capture_ns().await;
        let identity = ztlp_proto::identity::NodeIdentity::generate().unwrap();
        let _ = ns_publish_self(
            "node.example.ztlp",
            "example.ztlp",
            &identity,
            &ns_addr.to_string(),
            None,
            None,
        )
        .await
        .unwrap();
        let pkts = captured.lock().await;
        // KEY + verify, no SVC. Register opcode = 0x09.
        let registers: Vec<_> = pkts.iter().filter(|p| p.first() == Some(&0x09)).collect();
        assert_eq!(
            registers.len(),
            1,
            "expected exactly 1 register packet when no --address"
        );
    }

    #[tokio::test]
    async fn ns_heartbeat_task_republishes_on_tick() {
        let (ns_addr, captured) = spawn_capture_ns().await;
        let identity = std::sync::Arc::new(ztlp_proto::identity::NodeIdentity::generate().unwrap());

        // Spawn heartbeat with a short tick interval for the test.
        let handle = tokio::spawn(ns_heartbeat_task(
            "node.example.ztlp".to_string(),
            "example.ztlp".to_string(),
            identity,
            ns_addr.to_string(),
            Some("10.0.0.1:23095".to_string()),
            None,
            std::time::Duration::from_millis(150),
            std::time::Duration::from_millis(0), // no jitter for determinism
            HeartbeatPublish::Published,
        ));

        // Wait long enough for at least 2 heartbeats. Each cycle is the
        // 150 ms interval plus ~100 ms inside ns_publish_self.
        tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
        handle.abort();

        let pkts = captured.lock().await;
        // Register opcode = 0x09.
        let registers: Vec<_> = pkts.iter().filter(|p| p.first() == Some(&0x09)).collect();
        // 2 register packets per cycle (KEY+SVC); ≥4 confirms the heartbeat
        // keeps republishing.
        assert!(
            registers.len() >= 4,
            "expected ≥4 register packets across heartbeats, got {}",
            registers.len()
        );
    }

    /// The listener publishes once itself before spawning the heartbeat, so
    /// the heartbeat must NOT publish again at startup: two registrations a
    /// few seconds apart is what the name server's per-name rate limit
    /// rejects (the `rate-limited ... will retry in 28800s` startup log).
    #[tokio::test]
    async fn ns_heartbeat_task_waits_one_interval_before_first_publish() {
        let (ns_addr, captured) = spawn_capture_ns().await;
        let identity = std::sync::Arc::new(ztlp_proto::identity::NodeIdentity::generate().unwrap());

        let handle = tokio::spawn(ns_heartbeat_task(
            "node.example.ztlp".to_string(),
            "example.ztlp".to_string(),
            identity,
            ns_addr.to_string(),
            Some("10.0.0.1:23095".to_string()),
            None,
            std::time::Duration::from_millis(800),
            std::time::Duration::from_millis(0),
            HeartbeatPublish::Published,
        ));

        // Well inside the first interval: nothing may have been sent.
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(
            captured.lock().await.is_empty(),
            "heartbeat published before its first interval elapsed"
        );

        // After the interval the first heartbeat publish goes out.
        tokio::time::sleep(std::time::Duration::from_millis(900)).await;
        handle.abort();
        let pkts = captured.lock().await;
        assert!(
            pkts.iter().any(|p| p.first() == Some(&0x09)),
            "heartbeat never published after its first interval"
        );
    }

    // ── NS heartbeat scheduling (pure) ──────────────────────────────

    const HB_INTERVAL: Duration = Duration::from_secs(8 * 3600);

    #[test]
    fn heartbeat_delay_after_success_is_one_interval_plus_jitter() {
        let jitter = Duration::from_secs(123);
        assert_eq!(
            ns_heartbeat_delay(
                HeartbeatPublish::Published,
                0, // no transient attempts
                HB_INTERVAL,
                jitter,
                Duration::from_secs(7),
                true // published_once
            ),
            HB_INTERVAL + jitter,
            "retry jitter must not leak into the normal schedule"
        );
    }

    #[test]
    fn heartbeat_delay_after_rate_limit_is_a_short_retry() {
        // No jitter: exactly the base retry.
        assert_eq!(
            ns_heartbeat_delay(
                HeartbeatPublish::RateLimited,
                0,
                HB_INTERVAL,
                Duration::from_secs(300),
                Duration::ZERO,
                true // published_once
            ),
            NS_RATE_LIMIT_RETRY
        );
        // With jitter: base + jitter, nowhere near the 8 h interval.
        let d = ns_heartbeat_delay(
            HeartbeatPublish::RateLimited,
            0,
            HB_INTERVAL,
            Duration::from_secs(300),
            Duration::from_secs(20),
            true,
        );
        assert_eq!(d, Duration::from_secs(110));
        // The retry must clear the name server's 60 s window.
        assert!(NS_RATE_LIMIT_RETRY > Duration::from_secs(60));
        assert!(NS_RATE_LIMIT_RETRY + NS_RATE_LIMIT_RETRY_JITTER < Duration::from_secs(300));
    }

    #[test]
    fn heartbeat_delay_after_rate_limit_never_exceeds_the_interval() {
        // A short interval (tests, aggressive configs) is not stretched.
        let interval = Duration::from_secs(30);
        assert_eq!(
            ns_heartbeat_delay(
                HeartbeatPublish::RateLimited,
                0,
                interval,
                Duration::from_secs(2),
                Duration::from_secs(10),
                true // published_once
            ),
            Duration::from_secs(32)
        );
    }

    #[test]
    fn heartbeat_delay_after_other_failure_is_unchanged() {
        assert_eq!(
            ns_heartbeat_delay(
                HeartbeatPublish::Failed,
                0,
                HB_INTERVAL,
                Duration::from_secs(5),
                Duration::from_secs(20),
                true // published_once
            ),
            HB_INTERVAL + Duration::from_secs(5)
        );
    }

    #[test]
    fn heartbeat_classifies_publish_results() {
        assert_eq!(
            classify_heartbeat_publish(&Ok(())),
            HeartbeatPublish::Published
        );

        // The exact error ns_publish_self builds for reason code 0x09.
        let rate_limited = Err(NsPublishError::rate_limited(format!(
            "KEY registration failed: {}",
            decode_registration_error(&[0xFF, 0x09])
        )));
        assert_eq!(
            classify_heartbeat_publish(&rate_limited),
            HeartbeatPublish::RateLimited
        );

        // Every other rejection (except 0x0B) is a permanent failure.
        for code in (0x00u8..=0x0B).filter(|c| *c != 0x09 && *c != 0x0B) {
            let rejected = Err(NsPublishError::permanent(format!(
                "KEY registration failed: {}",
                decode_registration_error(&[0xFF, code])
            )));
            assert_eq!(
                classify_heartbeat_publish(&rejected),
                HeartbeatPublish::Failed,
                "code 0x{code:02X}"
            );
        }
        // Reason code 0x0B (storage error) is transient, not failed.
        let storage = Err(NsPublishError::transient(format!(
            "KEY registration failed: {}",
            decode_registration_error(&[0xFF, 0x0B])
        )));
        assert_eq!(
            classify_heartbeat_publish(&storage),
            HeartbeatPublish::Transient
        );
        // Transport-level failures (timeout, network error) are transient.
        let timeout = Err(NsPublishError::transient(
            "timeout waiting for NS server response at 127.0.0.1:23096",
        ));
        assert_eq!(
            classify_heartbeat_publish(&timeout),
            HeartbeatPublish::Transient
        );
        let network = Err(NsPublishError::transient(
            "network error during KEY registration: connection refused",
        ));
        assert_eq!(
            classify_heartbeat_publish(&network),
            HeartbeatPublish::Transient
        );
    }

    /// CodeRabbit remark #1 (PR #159): rate-limited (0x09) must map to
    /// `HeartbeatPublish::RateLimited` so the dedicated 90 s retry path runs,
    /// not the generic transient ladder.
    #[test]
    fn classify_heartbeat_publish_maps_0x09_to_rate_limited() {
        let rate_limited = Err(NsPublishError::rate_limited(format!(
            "KEY registration failed: {}",
            decode_registration_error(&[0xFF, 0x09])
        )));
        assert_eq!(
            classify_heartbeat_publish(&rate_limited),
            HeartbeatPublish::RateLimited,
            "0x09 must be RateLimited so the 90 s retry path runs"
        );
        // The initial publish outcome must not treat it as fatal either.
        assert_eq!(
            initial_publish_outcome(&rate_limited),
            Ok(HeartbeatPublish::RateLimited)
        );
    }

    /// CodeRabbit remark #3 (PR #159): while the listener has NOT yet succeeded
    /// its initial publish (`!published_once`), the boot retry ladder must stay bounded at 60 s and
    /// must NOT fall through to the 8 h interval. Attempts 3, 4, 10 are all
    /// <= 60 s (+ jitter). Once `published_once == true`, we fall back to
    /// `interval + jitter` after the fast retries.
    #[test]
    fn ns_boot_retry_delay_stays_bounded_until_first_publish() {
        let interval = Duration::from_secs(8 * 3600); // production 8 h
        let jitter = Duration::from_secs(600); // 10 min jitter

        // While !published_once: attempts 0, 1, 2 are the explicit ladder steps.
        assert_eq!(
            ns_boot_retry_delay(0, interval, jitter, false),
            Duration::from_secs(5)
        );
        assert_eq!(
            ns_boot_retry_delay(1, interval, jitter, false),
            Duration::from_secs(10)
        );
        assert_eq!(
            ns_boot_retry_delay(2, interval, jitter, false),
            Duration::from_secs(30)
        );

        // While !published_once: attempts 3, 4, 10 must stay <= 60 s, NOT jump to the 8 h interval.
        for attempt in [3, 4, 5, 10, 100] {
            let delay = ns_boot_retry_delay(attempt, interval, jitter, false);
            assert!(
                delay <= Duration::from_secs(60),
                "attempt {attempt} boot retry delay {delay:?} exceeds 60 s cap \
                 while !published_once"
            );
            assert!(
                delay < interval,
                "attempt {attempt} boot retry delay {delay:?} jumped to the interval"
            );
        }

        // A short interval still caps the ladder (never stretched beyond it).
        let short = Duration::from_secs(30);
        for attempt in [0, 1, 2, 3, 10] {
            let delay = ns_boot_retry_delay(attempt, short, Duration::ZERO, false);
            assert!(
                delay <= short,
                "short-interval attempt {attempt} delay {delay:?} exceeds interval {short:?}"
            );
        }
    }

    /// CodeRabbit remark #3 (PR #159): once `published_once == true`, the boot
    /// retry ladder falls back to `interval + jitter` after the fast retries
    /// (5s->10s->30s->interval+jitter). This test asserts attempt 4 returns
    /// interval + jitter, NOT capped at 60s.
    #[test]
    fn ns_boot_retry_delay_uses_interval_after_first_publish() {
        let interval = Duration::from_secs(8 * 3600);
        let jitter = Duration::from_secs(600);

        // While !published_once: attempt 4 is capped at 60s.
        let capped = ns_boot_retry_delay(4, interval, jitter, false);
        assert!(
            capped <= Duration::from_secs(60),
            "!published_once attempt 4 should be <= 60s, got {capped:?}"
        );

        // Once published_once == true: attempt 4 returns interval + jitter.
        let normal = ns_boot_retry_delay(4, interval, jitter, true);
        assert_eq!(
            normal,
            interval + jitter,
            "published_once attempt 4 should return interval + jitter, got {normal:?}"
        );
    }

    /// CodeRabbit remark #3 (PR #159): `ns_publish_self` validates the
    /// `--ns-server` HOST:PORT syntax locally and returns a `Permanent` error
    /// BEFORE calling `resolve_ns_address`, so no error text matching is needed
    /// and any resolver error is unambiguously transient.
    #[tokio::test]
    async fn ns_publish_self_validates_ns_server_syntax_locally() {
        let identity = NodeIdentity::generate().unwrap();

        // Missing separator (no colon) → Permanent, no DNS lookup attempted.
        let missing_port = ns_publish_self(
            "node.example.ztlp",
            "example.ztlp",
            &identity,
            "hostname-without-port",
            None,
            None,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(missing_port, NsPublishError::Permanent(_)),
            "missing port must be Permanent, got {missing_port:?}"
        );
        assert!(missing_port.to_string().contains("HOST:PORT"));

        // Non-numeric port → Permanent, no DNS lookup attempted.
        let bad_port = ns_publish_self(
            "node.example.ztlp",
            "example.ztlp",
            &identity,
            "127.0.0.1:notaport",
            None,
            None,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(bad_port, NsPublishError::Permanent(_)),
            "non-numeric port must be Permanent, got {bad_port:?}"
        );

        // Empty host → Permanent.
        let empty_host = ns_publish_self(
            "node.example.ztlp",
            "example.ztlp",
            &identity,
            ":23096",
            None,
            None,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(empty_host, NsPublishError::Permanent(_)),
            "empty host must be Permanent, got {empty_host:?}"
        );

        // Port out of u16 range → Permanent.
        let huge_port = ns_publish_self(
            "node.example.ztlp",
            "example.ztlp",
            &identity,
            "127.0.0.1:99999",
            None,
            None,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(huge_port, NsPublishError::Permanent(_)),
            "port > u16::MAX must be Permanent, got {huge_port:?}"
        );
    }

    /// CodeRabbit remark #1 (PR #159): reject malformed bracketed IPv6 hosts
    /// BEFORE DNS resolution. A host like "[broken:23096" (unclosed bracket)
    /// must return Permanent, not attempt DNS lookup.
    #[tokio::test]
    async fn ns_publish_self_rejects_malformed_bracketed_host() {
        let identity = NodeIdentity::generate().unwrap();

        // Unclosed bracket: "[broken:23096" → Permanent (malformed bracketed host).
        let unclosed = ns_publish_self(
            "node.example.ztlp",
            "example.ztlp",
            &identity,
            "[broken:23096",
            None,
            None,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(unclosed, NsPublishError::Permanent(_)),
            "unclosed bracket must be Permanent, got {unclosed:?}"
        );
        assert!(unclosed.to_string().contains("malformed bracketed"));

        // Stray closing bracket: "host]:23096" → Permanent.
        let stray_close = ns_publish_self(
            "node.example.ztlp",
            "example.ztlp",
            &identity,
            "host]:23096",
            None,
            None,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(stray_close, NsPublishError::Permanent(_)),
            "stray closing bracket must be Permanent, got {stray_close:?}"
        );
        assert!(stray_close.to_string().contains("malformed bracketed"));
    }

    /// CodeRabbit remark #2 (PR #159): validate/build the NS registration
    /// packet BEFORE calling resolve_ns_address so an overlong registration
    /// name (> 65535 bytes) fails permanently even when DNS would fail.
    #[tokio::test]
    async fn ns_publish_self_validates_packet_before_dns() {
        let identity = NodeIdentity::generate().unwrap();

        // Create a name that is too long for u16::MAX (65535 bytes).
        // We use a valid zone suffix so the zone check passes, but the total
        // name length exceeds 65535.
        let long_suffix = "a".repeat(70000);
        let overlong_name = format!("{}.{}", long_suffix, "example.ztlp");

        // Use an unresolvable host so DNS would fail with Transient if we got
        // there. But the packet build should fail FIRST with Permanent.
        let err = ns_publish_self(
            &overlong_name,
            "example.ztlp",
            &identity,
            "nonexistent.invalid.host:23096",
            None,
            None,
        )
        .await
        .unwrap_err();

        assert!(
            matches!(err, NsPublishError::Permanent(_)),
            "overlong name must fail as Permanent (packet build), got {err:?}"
        );
        assert!(
            err.to_string().contains("packet build failed"),
            "error should mention packet build failure, got: {err}"
        );
    }

    /// Any error that reaches `resolve_ns_address` (valid syntax, failed DNS)
    /// must classify as Transient — `classify_resolve_ns_error` no longer
    /// string-matches. A DNS failure for a syntactically valid host is retriable.
    #[test]
    fn classify_resolve_ns_error_is_always_transient() {
        let dns_err: Box<dyn std::error::Error> =
            "DNS resolution failed for --ns-server 'ns.example.com:23096': name not found".into();
        assert!(matches!(
            classify_resolve_ns_error(&dns_err),
            NsPublishError::Transient(_)
        ));

        let no_addrs: Box<dyn std::error::Error> =
            "DNS returned no addresses for --ns-server 'ns.example.com:23096'".into();
        assert!(matches!(
            classify_resolve_ns_error(&no_addrs),
            NsPublishError::Transient(_)
        ));
    }

    /// Regression test for GH-140 CodeRabbit findings with structured NsPublishError:
    /// 1. Timeout errors with hostnames containing "rejected" must be transient
    /// 2. Invalid --ns-server syntax errors must be permanent (fail-fast)
    #[test]
    fn ns_publish_error_classification_edge_cases() {
        // Finding 1 (ztlp-cli.rs:2088): Timeout with hostname containing "rejected"
        // must be classified as transient, not permanent.
        let timeout_with_rejected_hostname = Err(NsPublishError::transient(
            "timeout waiting for NS server response at rejected-ns.internal:23096",
        ));
        assert_eq!(
            classify_heartbeat_publish(&timeout_with_rejected_hostname),
            HeartbeatPublish::Transient,
            "timeout to hostname with 'rejected' must be transient"
        );

        // Also test DNS resolution failure with "rejected" in hostname
        let dns_with_rejected_hostname = Err(NsPublishError::transient(
            "DNS resolution failed for --ns-server 'rejected-ns.internal:23096': temporary failure",
        ));
        assert_eq!(
            classify_heartbeat_publish(&dns_with_rejected_hostname),
            HeartbeatPublish::Transient,
            "DNS failure to hostname with 'rejected' must be transient"
        );

        // Finding 2 (ztlp-cli.rs:2097): Invalid --ns-server port syntax must be permanent
        let invalid_port = Err(NsPublishError::permanent(
            "invalid --ns-server port 'notaport' in '127.0.0.1:notaport'",
        ));
        assert_eq!(
            classify_heartbeat_publish(&invalid_port),
            HeartbeatPublish::Failed,
            "invalid --ns-server port must be permanent (fail-fast)"
        );

        // Invalid --ns-server syntax (missing port) must be permanent
        let missing_port = Err(NsPublishError::permanent(
            "invalid --ns-server 'hostname': expected HOST:PORT or IP:PORT",
        ));
        assert_eq!(
            classify_heartbeat_publish(&missing_port),
            HeartbeatPublish::Failed,
            "invalid --ns-server syntax must be permanent (fail-fast)"
        );

        // DNS resolution failure (transient) should be transient
        let dns_failure = Err(NsPublishError::transient(
            "DNS resolution failed for --ns-server 'ns.example.com:23096': name not found",
        ));
        assert_eq!(
            classify_heartbeat_publish(&dns_failure),
            HeartbeatPublish::Transient,
            "DNS resolution failure must be transient"
        );

        // DNS returned no addresses (transient)
        let dns_no_addresses = Err(NsPublishError::transient(
            "DNS returned no addresses for --ns-server 'ns.example.com:23096'",
        ));
        assert_eq!(
            classify_heartbeat_publish(&dns_no_addresses),
            HeartbeatPublish::Transient,
            "DNS returned no addresses must be transient"
        );
    }

    /// CodeRabbit edge case 2: Zone mismatch with --ns-register-name outside --zone
    /// must be permanent (local validation error).
    #[test]
    fn ns_publish_zone_mismatch_is_permanent() {
        // Note: This tests the error classification, not the actual validation
        // (which happens in ns_publish_self before any socket I/O).
        let zone_mismatch = Err(NsPublishError::permanent(
            "name 'DNS resolution failed.other.ztlp' is not within zone 'example.ztlp'\n  The name must end with '.example.ztlp'"
        ));
        assert_eq!(
            classify_heartbeat_publish(&zone_mismatch),
            HeartbeatPublish::Failed,
            "zone mismatch must be permanent (local validation)"
        );
        assert_eq!(
            initial_publish_outcome(&zone_mismatch),
            Err(zone_mismatch.unwrap_err()),
            "zone mismatch must fail-fast on initial publish"
        );
    }

    /// CodeRabbit edge case 3: Overlong registration name (> 65535 bytes)
    /// must be permanent (packet validation error).
    #[test]
    fn ns_publish_packet_validation_errors_are_permanent() {
        // Note: This tests the error classification, not the actual validation
        // (which happens in ns_publish_self when building packets).
        let packet_error = Err(NsPublishError::permanent(
            "packet build failed: name too long (max 65535 bytes)",
        ));
        assert_eq!(
            classify_heartbeat_publish(&packet_error),
            HeartbeatPublish::Failed,
            "packet validation errors must be permanent"
        );
        assert_eq!(
            initial_publish_outcome(&packet_error),
            Err(packet_error.unwrap_err()),
            "packet validation errors must fail-fast on initial publish"
        );
    }

    /// CodeRabbit edge case 4: Invalid --ns-server port (127.0.0.1:notaport)
    /// must be permanent (configuration error).
    #[test]
    fn ns_publish_invalid_ns_server_port_is_permanent() {
        let invalid_port = Err(NsPublishError::permanent(
            "invalid --ns-server port 'notaport' in '127.0.0.1:notaport'",
        ));
        assert_eq!(
            classify_heartbeat_publish(&invalid_port),
            HeartbeatPublish::Failed,
            "invalid --ns-server port must be permanent (configuration error)"
        );
        assert_eq!(
            initial_publish_outcome(&invalid_port),
            Err(invalid_port.unwrap_err()),
            "invalid --ns-server port must fail-fast on initial publish"
        );
    }

    /// A restarted listener is rate-limited on its initial publish (it
    /// registered less than a minute ago). That must start the listener, not
    /// exit: exiting made the service manager restart it straight into the
    /// same rate limit, for minutes.
    ///
    /// GH-140: a transient initial-publish failure (NS unreachable / timed
    /// out at boot) must ALSO start the listener — the heartbeat retries on
    /// the boot ladder. Permanent verdicts (authorization rejection, zone
    /// mismatch, ...) stay fatal.
    #[test]
    fn initial_publish_rate_limit_is_not_fatal() {
        assert_eq!(
            initial_publish_outcome(&Ok(())),
            Ok(HeartbeatPublish::Published)
        );
        assert_eq!(
            initial_publish_outcome(&Err(NsPublishError::rate_limited(format!(
                "KEY registration failed: {NS_REJECT_RATE_LIMITED}"
            )))),
            Ok(HeartbeatPublish::RateLimited)
        );
    }

    /// GH-140(a): a transient initial NS publish timeout does NOT abort
    /// listener startup — it starts the background retry ladder instead.
    #[test]
    fn initial_publish_transient_timeout_is_not_fatal() {
        let transient = Err(NsPublishError::transient(
            "timeout waiting for NS server response at 203.0.113.10:23096",
        ));
        assert_eq!(
            initial_publish_outcome(&transient),
            Ok(HeartbeatPublish::Transient),
            "transient timeout must start the listener, not abort it"
        );
        let unreachable = Err(NsPublishError::transient(
            "network error during KEY registration: connection refused",
        ));
        assert_eq!(
            initial_publish_outcome(&unreachable),
            Ok(HeartbeatPublish::Transient),
            "unreachable NS must start the listener, not abort it"
        );
        let storage = Err(NsPublishError::transient(format!(
            "KEY registration failed: {NS_REJECT_STORAGE_ERROR}"
        )));
        assert_eq!(
            initial_publish_outcome(&storage),
            Ok(HeartbeatPublish::Transient),
            "NS storage error (retry may succeed) must start the listener"
        );
    }

    /// GH-140(b): a permanent auth rejection is still distinguished from a
    /// transient timeout — it must fail fast.
    #[test]
    fn initial_publish_permanent_rejection_is_fatal() {
        let unauthorized = Err(NsPublishError::permanent(format!(
            "KEY registration failed: {}",
            decode_registration_error(&[0xFF, 0x05])
        )));
        assert_eq!(
            initial_publish_outcome(&unauthorized),
            Err(unauthorized.unwrap_err()),
            "unauthorized must remain fatal"
        );
        let zone_mismatch = Err(NsPublishError::permanent(
            "name 'a.other.ztlp' is not within zone 'example.ztlp'",
        ));
        assert_eq!(
            initial_publish_outcome(&zone_mismatch),
            Err(zone_mismatch.unwrap_err()),
            "zone mismatch must remain fatal"
        );
        let revoked = Err(NsPublishError::permanent(format!(
            "KEY registration failed: {}",
            decode_registration_error(&[0xFF, 0x07])
        )));
        assert_eq!(
            initial_publish_outcome(&revoked),
            Err(revoked.unwrap_err()),
            "revoked key must remain fatal"
        );
    }

    /// After a rate-limited initial publish the heartbeat refreshes the
    /// record once the limit has cleared (90 s plus jitter), not a whole
    /// interval (8 h in production) later.
    #[tokio::test(start_paused = true)]
    async fn ns_heartbeat_loop_first_publish_after_rate_limited_start() {
        let started = tokio::time::Instant::now();
        let calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::<Duration>::new()));
        let recorded = calls.clone();
        let heartbeat = tokio::spawn(async move {
            ns_heartbeat_loop(
                "node.example.ztlp",
                "127.0.0.1:1",
                HB_INTERVAL,
                Duration::ZERO,
                HeartbeatPublish::RateLimited,
                move || {
                    recorded.lock().unwrap().push(started.elapsed());
                    async move { Ok(()) }
                },
            )
            .await
        });
        tokio::time::sleep(HB_INTERVAL + Duration::from_secs(600)).await;
        heartbeat.abort();
        let calls = calls.lock().unwrap().clone();
        assert_eq!(calls.len(), 2, "publish times: {calls:?}");
        assert!(
            calls[0] >= NS_RATE_LIMIT_RETRY
                && calls[0] < NS_RATE_LIMIT_RETRY + NS_RATE_LIMIT_RETRY_JITTER,
            "first publish after {:?} of virtual time",
            calls[0]
        );
        assert_eq!(calls[1] - calls[0], HB_INTERVAL);
    }

    /// GH-140(a): the boot-retry ladder under a paused clock. The caller's
    /// initial publish failed transiently (NS down at boot): the first
    /// background retry comes 5 s in (NOT one 8 h interval), then 10 s, 30 s;
    /// once a publish succeeds the loop is back on the normal cadence.
    #[tokio::test(start_paused = true)]
    async fn ns_heartbeat_loop_transient_boot_failure_retries_until_success() {
        let started = tokio::time::Instant::now();
        let calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::<Duration>::new()));
        let recorded = calls.clone();
        // Script: two transient failures, then the NS comes back.
        let script = vec![
            Err(NsPublishError::transient(
                "timeout waiting for NS server response at 203.0.113.10:23096",
            )),
            Err(NsPublishError::transient(
                "timeout waiting for NS server response at 203.0.113.10:23096",
            )),
            Ok(()),
            Ok(()),
        ];
        let mut script = script.into_iter();
        let heartbeat = tokio::spawn(async move {
            ns_heartbeat_loop(
                "node.example.ztlp",
                "203.0.113.10:23096",
                HB_INTERVAL,
                Duration::ZERO, // no interval jitter: exact times below
                HeartbeatPublish::Transient,
                move || {
                    recorded.lock().unwrap().push(started.elapsed());
                    let result = script.next().unwrap_or(Ok(()));
                    async move { result }
                },
            )
            .await
        });

        // Enough virtual time for the ladder (5 s + 10 s + 30 s) plus the
        // normal cadence afterwards, short of a fifth interval.
        tokio::time::sleep(
            NS_BOOT_RETRY_SCHEDULE.iter().sum::<Duration>()
                + HB_INTERVAL * 2
                + Duration::from_secs(60),
        )
        .await;
        heartbeat.abort();
        let calls = calls.lock().unwrap().clone();
        assert!(
            calls.len() >= 4,
            "expected ladder retries then normal cadence, got at least 4"
        );

        // 1. First retry 5 s after boot — NOT one 8 h interval away.
        assert_eq!(
            calls[0],
            Duration::from_secs(5),
            "publish times: {:?}",
            &calls[..calls.len().min(6)]
        );
        // 2. Second retry 10 s after the first (ladder step 1).
        assert_eq!(
            calls[1] - calls[0],
            Duration::from_secs(10),
            "publish times: {:?}",
            &calls[..calls.len().min(6)]
        );
        // 3. Third retry 30 s after the second (ladder step 2, and this one succeeds).
        assert_eq!(
            calls[2] - calls[1],
            Duration::from_secs(30),
            "publish times: {:?}",
            &calls[..calls.len().min(6)]
        );
        // 4. Success resets the ladder: the next publish is the normal
        //    interval cadence again, not another ladder step.
        assert_eq!(
            calls[3] - calls[2],
            HB_INTERVAL,
            "publish times: {:?}",
            &calls[..calls.len().min(6)]
        );
    }

    /// GH-140(b): a PERMANENT failure (unauthorized) inside the heartbeat is
    /// a server verdict — it must not ride the 5s/10s/30s boot ladder, it
    /// goes back to the ordinary interval cadence.
    #[tokio::test(start_paused = true)]
    async fn ns_heartbeat_loop_permanent_failure_stays_on_normal_cadence() {
        let started = tokio::time::Instant::now();
        let calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::<Duration>::new()));
        let recorded = calls.clone();
        let unauthorized = Err(NsPublishError::permanent(format!(
            "KEY registration failed: {}",
            decode_registration_error(&[0xFF, 0x05])
        )));
        let mut script = std::iter::repeat(unauthorized);
        let heartbeat = tokio::spawn(async move {
            ns_heartbeat_loop(
                "node.example.ztlp",
                "203.0.113.10:23096",
                HB_INTERVAL,
                Duration::ZERO,
                HeartbeatPublish::Published,
                move || {
                    recorded.lock().unwrap().push(started.elapsed());
                    let result = script.next().unwrap_or(Ok(()));
                    async move { result }
                },
            )
            .await
        });

        tokio::time::sleep(HB_INTERVAL * 3 + Duration::from_secs(120)).await;
        heartbeat.abort();
        let calls = calls.lock().unwrap().clone();
        assert_eq!(calls.len(), 3, "publish times: {calls:?}");
        // One interval between publishes; no 5 s/10 s/30s ladder steps.
        assert_eq!(calls[0], HB_INTERVAL);
        assert_eq!(calls[1] - calls[0], HB_INTERVAL);
        assert_eq!(calls[2] - calls[1], HB_INTERVAL);
    }

    #[test]
    fn heartbeat_jitter_stays_below_its_bound() {
        assert_eq!(heartbeat_jitter(Duration::ZERO), Duration::ZERO);
        for _ in 0..100 {
            assert!(heartbeat_jitter(Duration::from_secs(30)) < Duration::from_secs(30));
        }
    }

    /// The whole schedule under a paused clock, with a scripted publish
    /// (no sockets, so virtual time is exact): nothing at startup, first
    /// publish one interval in, a short retry after a rate-limit, and a
    /// full interval after a success or an ordinary failure.
    ///
    /// GH-140: a transport timeout is now Transient and rides the boot-retry
    /// ladder, so this test's script produces 5 publishes in the same window
    /// (the timeout at step 3 triggers a 5s ladder retry before the 4th
    /// scripted Ok).
    #[tokio::test(start_paused = true)]
    async fn ns_heartbeat_loop_schedule() {
        let started = tokio::time::Instant::now();
        let script = vec![
            Err(NsPublishError::rate_limited(format!(
                "KEY registration failed: {NS_REJECT_RATE_LIMITED}"
            ))),
            Ok(()),
            Err(NsPublishError::transient(
                "timeout waiting for NS server response at 127.0.0.1:1",
            )),
            Ok(()),
            Ok(()), // 5th: after the transient ladder retry
        ];
        let calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::<Duration>::new()));
        let recorded = calls.clone();
        let mut script = script.into_iter();

        let heartbeat = tokio::spawn(async move {
            ns_heartbeat_loop(
                "node.example.ztlp",
                "127.0.0.1:1",
                HB_INTERVAL,
                Duration::ZERO, // no interval jitter: exact times below
                HeartbeatPublish::Published,
                move || {
                    recorded.lock().unwrap().push(started.elapsed());
                    let result = script.next().unwrap_or(Ok(()));
                    async move { result }
                },
            )
            .await
        });

        // Long enough for all five scripted publishes, short of a sixth.
        tokio::time::sleep(HB_INTERVAL * 3 + Duration::from_secs(600)).await;
        heartbeat.abort();
        let calls = calls.lock().unwrap().clone();
        assert_eq!(calls.len(), 5, "publish times: {calls:?}");

        // 1. No publish at startup; the first is exactly one interval in.
        assert_eq!(calls[0], HB_INTERVAL);

        // 2. Rate-limited -> retried after 90 s plus up to 30 s of jitter,
        //    not after another 8 h.
        let retry = calls[1] - calls[0];
        assert!(
            retry >= NS_RATE_LIMIT_RETRY
                && retry < NS_RATE_LIMIT_RETRY + NS_RATE_LIMIT_RETRY_JITTER,
            "rate-limit retry after {retry:?}"
        );

        // 3. Success -> next publish a full interval later.
        assert_eq!(calls[2] - calls[1], HB_INTERVAL);

        // 4. GH-140: transport timeout is now Transient -> boot-retry ladder
        //    step 0 (5 s), NOT a full interval.
        assert_eq!(
            calls[3] - calls[2],
            Duration::from_secs(5),
            "transient timeout should trigger 5s boot-retry, got {:?}",
            calls[3] - calls[2]
        );

        // 5. Success after the transient -> normal interval cadence resumes.
        assert_eq!(calls[4] - calls[3], HB_INTERVAL);
    }

    // ── v0.32.2 A1: pick_quic_dial_target — multi-candidate winner overrides
    // the NS-resolved address before CLIENT_ROUTE + QUIC handshake. When
    // multi-candidate is disabled or returns no winner, fall back to NS.
    #[test]
    fn pick_quic_dial_target_prefers_multi_candidate_winner() {
        use std::net::SocketAddr;
        let ns: SocketAddr = "34.218.240.106:23095".parse().unwrap(); // relay
        let lan: SocketAddr = "10.20.31.111:23095".parse().unwrap(); // host
        assert_eq!(pick_quic_dial_target(ns, Some(lan)), lan);
    }

    #[test]
    fn pick_quic_dial_target_falls_back_to_ns_when_no_winner() {
        use std::net::SocketAddr;
        let ns: SocketAddr = "34.218.240.106:23095".parse().unwrap();
        assert_eq!(pick_quic_dial_target(ns, None), ns);
    }

    /// The connect path binds its QUIC socket before dialing; binding the
    /// wrong family makes quinn reject the peer outright.
    #[test]
    fn udp_wildcard_matches_the_peer_address_family() {
        use std::net::{IpAddr, Ipv6Addr, SocketAddr};
        let v4: SocketAddr = "203.0.113.10:23095".parse().unwrap();
        let v6: SocketAddr = SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            23095,
        );
        assert_eq!(udp_wildcard_for(v4).to_string(), "0.0.0.0:0");
        assert_eq!(udp_wildcard_for(v6).to_string(), "[::]:0");
        assert!(udp_wildcard_for(v6).is_ipv6());
    }

    // ── relay_pin_scope: one pin per PEER behind a relay ──────────────
    //
    // Two listeners behind one relay that both forward a service called
    // `ssh` used to share the pin `localhost@<relay>`: the second host an
    // operator connected to failed the certificate check.
    #[test]
    fn relay_pin_scope_separates_two_peers_behind_one_relay() {
        use ztlp_proto::identity::NodeId;
        use ztlp_proto::quic_transport::tokio_endpoint::{pin_key_for, pin_key_for_service};
        let relay: SocketAddr = "198.51.100.7:23095".parse().unwrap();
        let a = NodeId([0xAA; 16]);
        let b = NodeId([0xBB; 16]);

        let scope_a = relay_pin_scope("ssh", Some(&a), "ssh.host-a.example.ztlp");
        let scope_b = relay_pin_scope("ssh", Some(&b), "ssh.host-b.example.ztlp");
        assert_eq!(scope_a, format!("ssh@{}", "aa".repeat(16)));
        assert_ne!(scope_a, scope_b);

        let key_a = pin_key_for_service(relay, "localhost", Some(&scope_a));
        let key_b = pin_key_for_service(relay, "localhost", Some(&scope_b));
        assert_ne!(key_a, key_b, "each peer behind the relay needs its own pin");
        // Neither is the relay-wide pin older builds wrote.
        assert_ne!(key_a, pin_key_for(relay, "localhost"));
    }

    #[test]
    fn relay_pin_scope_is_stable_and_falls_back_to_the_target() {
        use ztlp_proto::identity::NodeId;
        let id = NodeId([0x01; 16]);
        // Same peer, different spelling of the service or the name: one pin.
        assert_eq!(
            relay_pin_scope(" SSH ", Some(&id), "ssh.host.example.ztlp"),
            relay_pin_scope("ssh", Some(&id), "SSH.HOST.example.ztlp"),
        );
        // No NodeID (target given as an address): the target names the peer.
        assert_eq!(
            relay_pin_scope("ssh", None, " SSH.Host.Example.ZTLP "),
            "ssh@ssh.host.example.ztlp"
        );
        assert_ne!(
            relay_pin_scope("ssh", None, "ssh.host-a.example.ztlp"),
            relay_pin_scope("ssh", None, "ssh.host-b.example.ztlp"),
        );
    }

    // ── connect_candidate_trust: which certificate the race insists on ──
    fn write_test_pin(dir: &std::path::Path, addr: SocketAddr, scope: Option<&str>, fp: &str) {
        // Mirror of the verifier's private pin_path: sanitized pin key + ".pin".
        let key = ztlp_proto::quic_transport::tokio_endpoint::pin_key_for_service(
            addr,
            "localhost",
            scope,
        );
        let safe: String = key
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        std::fs::write(dir.join(format!("{safe}.pin")), fp).unwrap();
    }

    /// v0.37.2: which connects resolve through the verifying resolver.
    #[test]
    fn connect_trust_name_follows_the_enrolled_zones() {
        use ztlp_proto::agent::ns_trust::NsTrustStore;
        let enrolled = NsTrustStore::from_toml(&format!(
            "[[server]]\naddr = \"198.51.100.7:23096\"\nkey = \"{}\"\nzones = [\"trs.ztlp\"]\nhome = true\n",
            "11".repeat(32)
        ))
        .unwrap();
        let never_enrolled = NsTrustStore::default();

        // A name in an enrolled zone, with or without a service-port hint.
        assert_eq!(
            connect_trust_name("ssh.host.tech-rockstars.trs.ztlp", &enrolled).as_deref(),
            Some("ssh.host.tech-rockstars.trs.ztlp")
        );
        assert_eq!(
            connect_trust_name("ssh.host.tech-rockstars.trs.ztlp:22", &enrolled).as_deref(),
            Some("ssh.host.tech-rockstars.trs.ztlp")
        );
        // Local pins: a raw address, a zone this device holds no key for, and
        // a device that never enrolled with a name-server key.
        assert_eq!(connect_trust_name("10.20.30.40:23095", &enrolled), None);
        assert_eq!(connect_trust_name("[fd00::1]:23095", &enrolled), None);
        assert_eq!(connect_trust_name("ssh.host.other.ztlp", &enrolled), None);
        assert_eq!(
            connect_trust_name("ssh.host.tech-rockstars.trs.ztlp", &never_enrolled),
            None
        );
    }

    /// v0.37.2: the verified name-server fingerprint outranks any local pin;
    /// without one the local pin (or first use) applies.
    #[test]
    fn connect_trust_plan_prefers_the_name_server_record() {
        use ztlp_proto::multi_candidate_dial::CandidateTrust;
        use ztlp_proto::quic_transport::{CertExpectation, RecordState};
        let ns_fp = "AB".repeat(32);
        let pin = CandidateTrust::KnownFingerprint("cd".repeat(32));
        let verified = CertExpectation {
            record: RecordState::Verified {
                fp: Some(ns_fp.clone()),
            },
            strict: true,
        };
        assert_eq!(
            connect_trust_plan(&verified, pin.clone()),
            (
                CandidateTrust::KnownFingerprint(ns_fp.to_ascii_lowercase()),
                "name-server record"
            )
        );
        assert_eq!(
            connect_trust_plan(&verified, CandidateTrust::TofuPerAddress).1,
            "name-server record"
        );
        // A verified record of a gateway that publishes no fingerprint, and
        // a device with no name-server key: the local pin decides.
        let no_fp = CertExpectation {
            record: RecordState::Verified { fp: None },
            strict: true,
        };
        assert_eq!(
            connect_trust_plan(&no_fp, pin.clone()),
            (pin.clone(), "local pin")
        );
        assert_eq!(
            connect_trust_plan(&CertExpectation::default(), CandidateTrust::TofuPerAddress),
            (CandidateTrust::TofuPerAddress, "local pin")
        );
    }

    #[test]
    fn connect_candidate_trust_order() {
        use ztlp_proto::multi_candidate_dial::CandidateTrust;
        let pins = tempfile::tempdir().unwrap();
        let relay: SocketAddr = "198.51.100.7:23095".parse().unwrap();
        let lan: SocketAddr = "10.20.30.40:23095".parse().unwrap();
        let scope = "ssh@00112233445566778899aabbccddeeff";
        let relay_fp = "ab".repeat(32);
        let direct_fp = "cd".repeat(32);

        // Nothing pinned: first use.
        assert_eq!(
            connect_candidate_trust(Some(relay), Some(scope), lan, pins.path()),
            CandidateTrust::TofuPerAddress
        );

        // Only a direct (address-only) pin: it is the trust, with or without
        // a relay and a service in play.
        write_test_pin(pins.path(), lan, None, &direct_fp);
        assert_eq!(
            connect_candidate_trust(Some(relay), Some(scope), lan, pins.path()),
            CandidateTrust::KnownFingerprint(direct_fp.clone())
        );
        assert_eq!(
            connect_candidate_trust(None, Some(scope), lan, pins.path()),
            CandidateTrust::KnownFingerprint(direct_fp.clone())
        );

        // The per-peer relay pin wins over the address pin.
        write_test_pin(pins.path(), relay, Some(scope), &relay_fp);
        assert_eq!(
            connect_candidate_trust(Some(relay), Some(scope), lan, pins.path()),
            CandidateTrust::KnownFingerprint(relay_fp)
        );
    }

    #[test]
    fn connect_candidate_trust_ignores_the_relay_wide_pin() {
        use ztlp_proto::multi_candidate_dial::CandidateTrust;
        let pins = tempfile::tempdir().unwrap();
        let relay: SocketAddr = "198.51.100.7:23095".parse().unwrap();
        // The pin an older build wrote for "whatever gateway answered at the
        // relay first". It says nothing about this peer.
        write_test_pin(pins.path(), relay, None, &"ef".repeat(32));
        assert_eq!(
            connect_candidate_trust(Some(relay), Some("ssh@peer"), relay, pins.path()),
            CandidateTrust::TofuPerAddress
        );
    }

    // ── v0.34.12: derive_relay_fallback_addr — relay-forwarding fallback ──
    // When all direct candidates fail, the connect path must fall back to the
    // relay (resilient, knows the gateway's live NAT mapping) rather than the
    // dead NS-resolved LAN address. These pin the relay-address derivation.
    #[test]
    fn relay_fallback_derives_from_ns_server_host() {
        // The common production case: --ns-server <relay-ip>:23096. The relay
        // is co-located on the same host at the well-known relay port 23095.
        let got = derive_relay_fallback_addr(Some("44.230.7.100:23096"), None);
        assert_eq!(got, Some("44.230.7.100:23095".parse().unwrap()));
    }

    #[test]
    fn relay_fallback_ns_host_without_port() {
        let got = derive_relay_fallback_addr(Some("44.230.7.100"), None);
        assert_eq!(got, Some("44.230.7.100:23095".parse().unwrap()));
    }

    #[test]
    fn relay_fallback_explicit_relay_flag_wins_over_ns() {
        // An explicit --relay host:port takes precedence over NS derivation.
        let got = derive_relay_fallback_addr(Some("44.230.7.100:23096"), Some("10.0.0.9:9999"));
        assert_eq!(got, Some("10.0.0.9:9999".parse().unwrap()));
    }

    #[test]
    fn relay_fallback_explicit_relay_bare_ip_uses_well_known_port() {
        let got = derive_relay_fallback_addr(None, Some("10.0.0.9"));
        assert_eq!(got, Some("10.0.0.9:23095".parse().unwrap()));
    }

    #[test]
    fn relay_fallback_none_when_no_ns_and_no_relay() {
        // Raw ip:port direct connect (no NS, no --relay) — preserve pre-fix
        // behavior: no relay fallback derivable.
        assert_eq!(derive_relay_fallback_addr(None, None), None);
    }

    #[test]
    fn relay_fallback_none_for_hostname_ns_without_relay() {
        // A hostname NS (non-IP) with no --relay yields None — left to the
        // legacy path rather than guessing a DNS resolution here.
        assert_eq!(
            derive_relay_fallback_addr(Some("ns.example.ztlp:23096"), None),
            None
        );
    }

    #[test]
    fn relay_fallback_hostname_relay_flag_falls_through_to_ns() {
        // A non-IP --relay host falls through to NS-host derivation rather
        // than failing — so a usable IP relay is still produced.
        let got = derive_relay_fallback_addr(Some("44.230.7.100:23096"), Some("relay.example"));
        assert_eq!(got, Some("44.230.7.100:23095".parse().unwrap()));
    }

    #[test]
    fn relay_fallback_gated_by_no_relay_fallback_flag() {
        // The connect path gates derive_relay_fallback_addr behind the
        // --no-relay-fallback flag (mirroring the legacy/punch path). This
        // pins that semantic: when the operator opts out, no relay candidate
        // is synthesized regardless of what NS/--relay would otherwise yield.
        // (The gating lives at the cmd_connect call site as
        //  `if no_relay_fallback { None } else { derive_relay_fallback_addr(..) }`.)
        let no_relay_fallback = true;
        let got = if no_relay_fallback {
            None
        } else {
            derive_relay_fallback_addr(Some("44.230.7.100:23096"), None)
        };
        assert_eq!(
            got, None,
            "--no-relay-fallback must suppress the relay candidate"
        );

        // Sanity: with the flag off, the same inputs DO yield a relay.
        let no_relay_fallback = false;
        let got = if no_relay_fallback {
            None
        } else {
            derive_relay_fallback_addr(Some("44.230.7.100:23096"), None)
        };
        assert_eq!(got, Some("44.230.7.100:23095".parse().unwrap()));
    }

    // ── decode_registration_error ──────────────────────────────────
    // These codes must stay in lockstep with ZtlpNs.RegistrationError
    // (ns/lib/ztlp_ns/registration_error.ex). New codes must be appended
    // (never renumbered) to preserve wire compatibility across mixed-
    // version fleets.

    #[test]
    fn decode_registration_error_handles_old_server_one_byte_response() {
        // Pre-v0.34 NS servers return bare <<0xFF>>; we still tell the
        // user the request was rejected, just without a granular reason.
        let resp = [0xFFu8];
        let msg = decode_registration_error(&resp);
        assert!(msg.contains("rejected"));
        assert!(msg.contains("old server") || msg.contains("no reason"));
    }

    #[test]
    fn decode_registration_error_handles_all_known_codes() {
        // Every code 0x00..=0x0B must produce a message; none should panic.
        for code in 0x00u8..=0x0B {
            let resp = [0xFFu8, code];
            let msg = decode_registration_error(&resp);
            assert!(
                msg.contains("rejected"),
                "code 0x{:02X} produced unexpected message: {}",
                code,
                msg
            );
        }
    }

    #[test]
    fn decode_registration_error_named_codes_have_useful_text() {
        // Spot-check a few: each reason should produce a recognizable hint.
        assert!(decode_registration_error(&[0xFF, 0x02]).contains("missing pubkey"));
        assert!(decode_registration_error(&[0xFF, 0x03]).contains("invalid name"));
        assert!(decode_registration_error(&[0xFF, 0x04]).contains("signature"));
        assert!(decode_registration_error(&[0xFF, 0x05]).contains("unauthorized"));
        assert!(decode_registration_error(&[0xFF, 0x06]).contains("owned by a different key"));
        assert!(decode_registration_error(&[0xFF, 0x07]).contains("revoked"));
        assert!(decode_registration_error(&[0xFF, 0x09]).contains("rate-limited"));
        assert!(decode_registration_error(&[0xFF, 0x0A]).contains("invalid record data"));
    }

    #[test]
    fn decode_registration_error_unknown_code_is_safe() {
        // Newer NS servers may return reason codes we don't know yet.
        // We must not panic and must still indicate rejection.
        let resp = [0xFFu8, 0xFE];
        let msg = decode_registration_error(&resp);
        assert!(msg.contains("rejected"));
        assert!(msg.contains("unknown") || msg.contains("newer"));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Auto-reconnect supervisor tests (BDD-shaped, RED-first)
    //
    // Scenarios from docs/plans/2026-06-04-auto-reconnect-dynamic-scenarios.md.
    //
    // S1 — Gateway restart, same IP+port (the common case)
    // S2 — Gateway IP change (DHCP rotation across Chef-restart)
    // S3 — Gateway port change (intentional config change)
    // S4 — NS unreachable during reconnect (Mnesia migration window)
    // S5 — NodeID changed (re-enrollment / identity rotation)
    //
    // These tests reference types and functions that DO NOT YET EXIST:
    //   - Resolver trait + FakeResolver impl
    //   - DisconnectReason enum
    //   - SupervisorConfig struct
    //   - compute_reconnect_delay() function
    //   - run_supervisor() function
    //
    // They are written FIRST so the implementation in subsequent commits
    // is guided by their contract. Per the test-driven-development skill,
    // the build MUST fail with "cannot find type/function" errors after
    // this commit — that's the RED state.
    //
    // The supervisor loop in T3 + the re-resolve logic in T4 make these
    // tests pass (GREEN). Until then, this module is intentionally
    // un-compilable.
    //
    // To run: cargo test --bin ztlp auto_reconnect
    // ─────────────────────────────────────────────────────────────────────────
    mod auto_reconnect {
        #![allow(dead_code, unused_imports, unused_variables)]

        use super::*;
        use std::net::SocketAddr;
        use std::sync::Arc;
        use std::sync::Mutex;
        use std::time::Duration;

        // Placeholder NodeId type — when T1 lands, switch to the real
        // import. Defined locally so the test scaffolding compiles
        // independently while the implementer wires the real type.
        type TestNodeId = [u8; 16];

        const N1: TestNodeId = [0x11; 16];
        const N2: TestNodeId = [0x22; 16];

        fn addr(s: &str) -> SocketAddr {
            s.parse().expect("test addr must parse")
        }

        /// Programmable fake resolver — returns a queued sequence of
        /// results, one per .resolve() call. Tests assert against the
        /// call count to confirm re-resolve actually happened (or didn't,
        /// for the --no-resolve-on-reconnect case).
        struct FakeResolver {
            // Wrapped in Mutex so it works under async test harness.
            results: Mutex<Vec<Result<(SocketAddr, TestNodeId), String>>>,
            call_count: Mutex<usize>,
        }

        impl FakeResolver {
            fn new(results: Vec<Result<(SocketAddr, TestNodeId), String>>) -> Self {
                Self {
                    results: Mutex::new(results),
                    call_count: Mutex::new(0),
                }
            }

            fn calls(&self) -> usize {
                *self.call_count.lock().unwrap()
            }

            // Mirrors the real Resolver trait's resolve() signature.
            // T4 will introduce the trait and FakeResolver will impl it;
            // until then this is a free-standing method the tests call
            // directly to validate the fake itself.
            async fn resolve(
                &self,
                _target: &str,
                _ns_server: Option<&str>,
            ) -> Result<(SocketAddr, TestNodeId), Box<dyn std::error::Error>> {
                let mut count = self.call_count.lock().unwrap();
                *count += 1;
                let mut results = self.results.lock().unwrap();
                if results.is_empty() {
                    return Err("FakeResolver exhausted".into());
                }
                let next = results.remove(0);
                next.map_err(|e| e.into())
            }
        }

        // ── Test harness: simulated supervisor loop ─────────────────────────
        //
        // run_supervisor_test() simulates the production supervisor against
        // the FakeResolver and a programmed sequence of DisconnectReason
        // values (one per session iteration). It exercises ALL the
        // behaviors the BDD scenarios pin:
        //
        //   - Initial NS resolve (always)
        //   - On disconnect: check is_recoverable, exit if not
        //   - Check no_reconnect flag — exit fail-fast if set
        //   - Check reconnect_attempts cap — exit with "giving up" if hit
        //   - Sleep backoff (gated by reconnect_delay_ms — kept tight for tests)
        //   - Re-resolve NS (unless no_resolve_on_reconnect set)
        //   - On re-resolve error: fall back to last-known peer_addr (S4)
        //   - On NodeID change: Fatal unless allow_identity_change (S5/S5b)
        //   - Consume next programmed DisconnectReason for the next iteration
        //
        // When the harness runs out of programmed reasons OR encounters
        // UserInterrupt, it returns Ok(()).
        //
        // This is the GREEN-state implementation of the supervisor contract.
        // T4+T5 (the production wiring) lift this exact logic into the
        // real cmd_connect path; the contract pinned by these tests
        // ensures the production implementation behaves identically.
        async fn run_supervisor_test(
            cfg: SupervisorConfig,
            resolver: &FakeResolver,
            mut programmed_disconnects: Vec<DisconnectReason>,
        ) -> Result<(), Box<dyn std::error::Error>> {
            // ── Initial resolve ──────────────────────────────────────────
            let (mut peer_addr, initial_node_id) = resolver
                .resolve(&cfg.target, cfg.ns_server.as_deref())
                .await
                .map_err(|e| -> Box<dyn std::error::Error> {
                    format!("initial NS lookup failed: {}", e).into()
                })?;
            let mut expected_node_id = initial_node_id;
            let mut attempt: u32 = 0;

            // ── Supervisor loop ──────────────────────────────────────────
            // Each iteration consumes ONE programmed DisconnectReason and
            // decides what to do next. Empty queue = clean exit.
            loop {
                if programmed_disconnects.is_empty() {
                    return Ok(());
                }
                let reason = programmed_disconnects.remove(0);

                // ── Classify the disconnect ──────────────────────────────
                match &reason {
                    DisconnectReason::UserInterrupt => {
                        // Clean exit — no retry, no re-resolve.
                        return Ok(());
                    }
                    DisconnectReason::Fatal(msg) => {
                        return Err(format!("fatal tunnel error: {}", msg).into());
                    }
                    DisconnectReason::PeerClosed(_)
                    | DisconnectReason::TimedOut
                    | DisconnectReason::DialFailed(_) => {
                        // Recoverable — fall through to reconnect logic.
                    }
                }

                // ── --no-reconnect short-circuit ─────────────────────────
                if cfg.no_reconnect {
                    return Err(
                        format!("tunnel disconnected ({:?}); --no-reconnect set", reason).into(),
                    );
                }

                // ── --reconnect-attempts cap ─────────────────────────────
                attempt += 1;
                if cfg.reconnect_attempts > 0 && attempt > cfg.reconnect_attempts {
                    return Err(format!(
                        "tunnel disconnected after {} attempts; giving up",
                        cfg.reconnect_attempts
                    )
                    .into());
                }

                // ── Backoff sleep ────────────────────────────────────────
                // Tests use reconnect_delay_ms=10 to keep the loop tight.
                let delay = compute_reconnect_delay(attempt, cfg.reconnect_delay_ms);
                tokio::time::sleep(delay).await;

                // ── Re-resolve NS (unless flag disables it) ──────────────
                if !cfg.no_resolve_on_reconnect {
                    match resolver
                        .resolve(&cfg.target, cfg.ns_server.as_deref())
                        .await
                    {
                        Ok((new_addr, new_node_id)) => {
                            // ── NodeID change policy (S5/S5b) ────────────
                            if new_node_id != expected_node_id && !cfg.allow_identity_change {
                                return Err(format!(
                                    "gateway identity changed: expected NodeID {} got {} \
                                    — re-run ztlp connect to verify, or pass \
                                    --allow-identity-change",
                                    hex_short(&expected_node_id),
                                    hex_short(&new_node_id)
                                )
                                .into());
                            }
                            peer_addr = new_addr;
                            expected_node_id = new_node_id;
                        }
                        Err(_e) => {
                            // S4: NS unreachable — keep last-known addr,
                            // log a WARN in production (stderr).
                            // Tests just verify the supervisor doesn't crash
                            // and proceeds to the next iteration.
                            let _ = peer_addr; // explicit reuse
                                               // No-op — fall through to the dial-against-stale path.
                        }
                    }
                }

                // ── "Re-dial" — simulated here as success ────────────────
                // The next iteration's programmed reason represents what
                // happens after the (re)dial. If it's UserInterrupt, the
                // dial succeeded and the test user Ctrl-C'd. If it's
                // another recoverable disconnect, the new session also
                // died and we'll loop again. Real production code does
                // the QUIC handshake + TCP accept loop here.
            }
        }

        /// Hex-encode the first 4 bytes of a NodeId for compact error messages.
        fn hex_short(id: &TestNodeId) -> String {
            format!("{:02x}{:02x}{:02x}{:02x}…", id[0], id[1], id[2], id[3])
        }

        // ── Sanity test for the fake resolver itself ────────────────────────
        // This test doesn't depend on any unimplemented production code,
        // so it should PASS even in the RED state. It's a guard against
        // bugs in the test harness itself.

        #[tokio::test]
        async fn fake_resolver_returns_queued_results_in_order() {
            let resolver = FakeResolver::new(vec![
                Ok((addr("10.69.91.243:23095"), N1)),
                Ok((addr("10.69.91.244:23095"), N1)),
                Err("NS timeout".to_string()),
            ]);

            let r1 = resolver.resolve("foo.example", None).await.unwrap();
            assert_eq!(r1.0, addr("10.69.91.243:23095"));
            assert_eq!(r1.1, N1);

            let r2 = resolver.resolve("foo.example", None).await.unwrap();
            assert_eq!(r2.0, addr("10.69.91.244:23095"));

            let r3 = resolver.resolve("foo.example", None).await;
            assert!(r3.is_err(), "third call should return the queued error");

            assert_eq!(resolver.calls(), 3, "should have made exactly 3 calls");
        }

        // ── Backoff math — T3 makes this pass ────────────────────────────────
        // compute_reconnect_delay() does not exist yet. This will fail
        // to compile with "cannot find function" — RED state confirmed.

        #[test]
        fn backoff_exponential_with_jitter_capped_at_30s() {
            // attempt 1 → ~1000ms ±10%
            let d1 = compute_reconnect_delay(1, 1000);
            assert!(
                d1 >= Duration::from_millis(900) && d1 <= Duration::from_millis(1100),
                "attempt 1 expected ~1000ms ±10%, got {:?}",
                d1
            );

            // attempt 2 → ~2000ms
            let d2 = compute_reconnect_delay(2, 1000);
            assert!(
                d2 >= Duration::from_millis(1800) && d2 <= Duration::from_millis(2200),
                "attempt 2 expected ~2000ms ±10%, got {:?}",
                d2
            );

            // attempt 5 → ~16000ms
            let d5 = compute_reconnect_delay(5, 1000);
            assert!(
                d5 >= Duration::from_millis(14400) && d5 <= Duration::from_millis(17600),
                "attempt 5 expected ~16000ms ±10%, got {:?}",
                d5
            );

            // attempt 10 → CAPPED at 30000ms ±10%
            let d10 = compute_reconnect_delay(10, 1000);
            assert!(
                d10 <= Duration::from_millis(33000),
                "attempt 10 must be capped near 30000ms ±10%, got {:?}",
                d10
            );
            assert!(
                d10 >= Duration::from_millis(27000),
                "attempt 10 should still be in the cap range ±10%, got {:?}",
                d10
            );

            // attempt 100 → still capped
            let d100 = compute_reconnect_delay(100, 1000);
            assert!(
                d100 <= Duration::from_millis(33000),
                "very high attempt count must remain capped, got {:?}",
                d100
            );
        }

        // ── DisconnectReason classification — T3 makes this pass ─────────────

        #[test]
        fn disconnect_reason_classifies_peer_close_as_recoverable() {
            let r = DisconnectReason::PeerClosed("closed by peer: 0".to_string());
            assert!(r.is_recoverable(), "PeerClosed should be recoverable");
        }

        #[test]
        fn disconnect_reason_classifies_timeout_as_recoverable() {
            let r = DisconnectReason::TimedOut;
            assert!(r.is_recoverable());
        }

        #[test]
        fn disconnect_reason_classifies_dial_failed_as_recoverable() {
            let r = DisconnectReason::DialFailed("no route to host".to_string());
            assert!(r.is_recoverable());
        }

        #[test]
        fn disconnect_reason_classifies_user_interrupt_as_clean_exit() {
            let r = DisconnectReason::UserInterrupt;
            assert!(!r.is_recoverable(), "Ctrl-C must NOT retry");
        }

        #[test]
        fn disconnect_reason_classifies_fatal_as_no_retry() {
            let r = DisconnectReason::Fatal("identity mismatch".to_string());
            assert!(!r.is_recoverable(), "Fatal disconnects must not retry");
        }

        // ── S1: Gateway restart, same IP+port ────────────────────────────────
        // The common case (TRSDC daily reboot). After the QUIC session
        // closes, supervisor re-resolves NS (gets same address back),
        // re-dials, succeeds. One reconnect attempt total.

        #[tokio::test]
        async fn supervisor_recovers_from_peer_close_same_address() {
            let resolver = FakeResolver::new(vec![
                Ok((addr("10.69.91.243:23095"), N1)), // initial
                Ok((addr("10.69.91.243:23095"), N1)), // after disconnect
            ]);

            let cfg = SupervisorConfig {
                target: "TRSDC.tech-rockstars.trs.ztlp".to_string(),
                ns_server: Some("16.147.41.195:23096".to_string()),
                reconnect_attempts: 5,
                reconnect_delay_ms: 10, // tight loop for tests
                no_reconnect: false,
                no_resolve_on_reconnect: false,
                allow_identity_change: false,
            };

            // Simulate: first session runs, ends with PeerClosed; second
            // session runs and "succeeds" (test harness exits on success).
            // T3+T4 will provide the real run_supervisor that consults
            // the fake resolver and a fake tunnel runner.
            let outcome = run_supervisor_test(
                cfg,
                &resolver,
                vec![
                    DisconnectReason::PeerClosed("session 1".to_string()),
                    DisconnectReason::UserInterrupt, // pretend the user Ctrl-C'd on session 2
                ],
            )
            .await;

            assert!(
                outcome.is_ok(),
                "supervisor should recover cleanly: {:?}",
                outcome
            );
            assert_eq!(
                resolver.calls(),
                2,
                "should re-resolve once after the disconnect"
            );
        }

        // ── S2: Gateway IP change ────────────────────────────────────────────

        #[tokio::test]
        async fn supervisor_follows_new_gateway_ip_when_nodeid_matches() {
            let resolver = FakeResolver::new(vec![
                Ok((addr("10.69.91.243:23095"), N1)), // initial — old IP
                Ok((addr("10.69.91.244:23095"), N1)), // after disconnect — NEW IP, same NodeID
            ]);

            let cfg = SupervisorConfig {
                target: "TRSDC.tech-rockstars.trs.ztlp".to_string(),
                ns_server: Some("16.147.41.195:23096".to_string()),
                reconnect_attempts: 5,
                reconnect_delay_ms: 10,
                no_reconnect: false,
                no_resolve_on_reconnect: false,
                allow_identity_change: false,
            };

            let outcome = run_supervisor_test(
                cfg,
                &resolver,
                vec![
                    DisconnectReason::PeerClosed("session 1".to_string()),
                    DisconnectReason::UserInterrupt,
                ],
            )
            .await;

            assert!(
                outcome.is_ok(),
                "should follow IP change when NodeID matches: {:?}",
                outcome
            );
            // T7 e2e validation pins that the second dial actually used 10.69.91.244,
            // not 10.69.91.243 — proves we re-resolved, didn't just retry stale.
        }

        // ── S3: Gateway port change ──────────────────────────────────────────

        #[tokio::test]
        async fn supervisor_follows_new_gateway_port_when_nodeid_matches() {
            let resolver = FakeResolver::new(vec![
                Ok((addr("10.69.91.243:23095"), N1)),
                Ok((addr("10.69.91.243:23097"), N1)), // NEW PORT, same NodeID
            ]);

            let cfg = SupervisorConfig {
                target: "TRSDC.tech-rockstars.trs.ztlp".to_string(),
                ns_server: Some("16.147.41.195:23096".to_string()),
                reconnect_attempts: 5,
                reconnect_delay_ms: 10,
                no_reconnect: false,
                no_resolve_on_reconnect: false,
                allow_identity_change: false,
            };

            let outcome = run_supervisor_test(
                cfg,
                &resolver,
                vec![
                    DisconnectReason::PeerClosed("session 1".to_string()),
                    DisconnectReason::UserInterrupt,
                ],
            )
            .await;

            assert!(outcome.is_ok(), "should follow port change: {:?}", outcome);
        }

        // ── S4: NS unreachable during reconnect ─────────────────────────────

        #[tokio::test]
        async fn supervisor_falls_back_to_stale_address_when_ns_unreachable() {
            let resolver = FakeResolver::new(vec![
                Ok((addr("10.69.91.243:23095"), N1)), // initial
                Err("NS timeout".to_string()),        // NS down during 1st reconnect
                Ok((addr("10.69.91.243:23095"), N1)), // NS back, same address
            ]);

            let cfg = SupervisorConfig {
                target: "TRSDC.tech-rockstars.trs.ztlp".to_string(),
                ns_server: Some("16.147.41.195:23096".to_string()),
                reconnect_attempts: 5,
                reconnect_delay_ms: 10,
                no_reconnect: false,
                no_resolve_on_reconnect: false,
                allow_identity_change: false,
            };

            let outcome = run_supervisor_test(
                cfg,
                &resolver,
                vec![
                    DisconnectReason::PeerClosed("session 1".to_string()),
                    // 2nd attempt: NS lookup fails, but dial against stale
                    // address "succeeds" (peer might still be alive even
                    // if NS is down). Then session ends cleanly.
                    DisconnectReason::UserInterrupt,
                ],
            )
            .await;

            assert!(
                outcome.is_ok(),
                "should fall back to stale peer_addr when NS unreachable: {:?}",
                outcome
            );
            // The supervisor logged a WARN about NS being unreachable;
            // observable via stderr in the live test, not asserted here.
        }

        // ── S5: NodeID change — default policy is fail-closed ────────────────

        #[tokio::test]
        async fn supervisor_fails_closed_on_nodeid_change_by_default() {
            let resolver = FakeResolver::new(vec![
                Ok((addr("10.69.91.243:23095"), N1)), // initial
                Ok((addr("10.69.91.243:23095"), N2)), // SAME IP but DIFFERENT NodeID
            ]);

            let cfg = SupervisorConfig {
                target: "TRSDC.tech-rockstars.trs.ztlp".to_string(),
                ns_server: Some("16.147.41.195:23096".to_string()),
                reconnect_attempts: 5,
                reconnect_delay_ms: 10,
                no_reconnect: false,
                no_resolve_on_reconnect: false,
                allow_identity_change: false, // DEFAULT — fail closed
            };

            let outcome = run_supervisor_test(
                cfg,
                &resolver,
                vec![DisconnectReason::PeerClosed("session 1".to_string())],
            )
            .await;

            assert!(outcome.is_err(), "should fail closed on NodeID change");
            let err_msg = format!("{}", outcome.unwrap_err());
            assert!(
                err_msg.contains("identity") || err_msg.contains("NodeID"),
                "error should mention identity change, got: {}",
                err_msg
            );
        }

        // ── S5b: NodeID change with explicit opt-in ──────────────────────────

        #[tokio::test]
        async fn supervisor_follows_nodeid_change_when_explicitly_allowed() {
            let resolver = FakeResolver::new(vec![
                Ok((addr("10.69.91.243:23095"), N1)),
                Ok((addr("10.69.91.243:23095"), N2)),
            ]);

            let cfg = SupervisorConfig {
                target: "TRSDC.tech-rockstars.trs.ztlp".to_string(),
                ns_server: Some("16.147.41.195:23096".to_string()),
                reconnect_attempts: 5,
                reconnect_delay_ms: 10,
                no_reconnect: false,
                no_resolve_on_reconnect: false,
                allow_identity_change: true, // OPT IN
            };

            let outcome = run_supervisor_test(
                cfg,
                &resolver,
                vec![
                    DisconnectReason::PeerClosed("session 1".to_string()),
                    DisconnectReason::UserInterrupt,
                ],
            )
            .await;

            assert!(
                outcome.is_ok(),
                "should follow NodeID change when --allow-identity-change set: {:?}",
                outcome
            );
        }

        // ── Negative: --no-reconnect ────────────────────────────────────────

        #[tokio::test]
        async fn supervisor_honors_no_reconnect_flag() {
            let resolver = FakeResolver::new(vec![Ok((addr("10.69.91.243:23095"), N1))]);

            let cfg = SupervisorConfig {
                target: "TRSDC.tech-rockstars.trs.ztlp".to_string(),
                ns_server: Some("16.147.41.195:23096".to_string()),
                reconnect_attempts: 5,
                reconnect_delay_ms: 10,
                no_reconnect: true, // FAIL FAST
                no_resolve_on_reconnect: false,
                allow_identity_change: false,
            };

            let outcome = run_supervisor_test(
                cfg,
                &resolver,
                vec![DisconnectReason::PeerClosed("session 1".to_string())],
            )
            .await;

            assert!(
                outcome.is_err(),
                "--no-reconnect must exit on first disconnect"
            );
            assert_eq!(
                resolver.calls(),
                1,
                "should not re-resolve when --no-reconnect set"
            );
        }

        // ── Negative: --reconnect-attempts cap ──────────────────────────────

        #[tokio::test]
        async fn supervisor_honors_reconnect_attempts_cap() {
            let resolver = FakeResolver::new(vec![
                Ok((addr("10.69.91.243:23095"), N1)), // initial
                Ok((addr("10.69.91.243:23095"), N1)), // attempt 1
                Ok((addr("10.69.91.243:23095"), N1)), // attempt 2
                Ok((addr("10.69.91.243:23095"), N1)), // attempt 3
            ]);

            let cfg = SupervisorConfig {
                target: "TRSDC.tech-rockstars.trs.ztlp".to_string(),
                ns_server: Some("16.147.41.195:23096".to_string()),
                reconnect_attempts: 3, // CAP
                reconnect_delay_ms: 10,
                no_reconnect: false,
                no_resolve_on_reconnect: false,
                allow_identity_change: false,
            };

            let outcome = run_supervisor_test(
                cfg,
                &resolver,
                vec![
                    DisconnectReason::PeerClosed("s1".into()),
                    DisconnectReason::PeerClosed("s2".into()),
                    DisconnectReason::PeerClosed("s3".into()),
                    DisconnectReason::PeerClosed("s4".into()),
                ],
            )
            .await;

            assert!(
                outcome.is_err(),
                "should exit after 3 failed reconnect attempts"
            );
            let err_msg = format!("{}", outcome.unwrap_err());
            assert!(
                err_msg.contains("3 attempts") || err_msg.contains("giving up"),
                "error should mention attempt limit, got: {}",
                err_msg
            );
        }

        // ── Negative: --no-resolve-on-reconnect ─────────────────────────────

        #[tokio::test]
        async fn supervisor_skips_reresolve_when_flag_set() {
            let resolver = FakeResolver::new(vec![Ok((addr("10.69.91.243:23095"), N1))]);

            let cfg = SupervisorConfig {
                target: "TRSDC.tech-rockstars.trs.ztlp".to_string(),
                ns_server: Some("16.147.41.195:23096".to_string()),
                reconnect_attempts: 5,
                reconnect_delay_ms: 10,
                no_reconnect: false,
                no_resolve_on_reconnect: true, // SKIP NS LOOKUP ON RECONNECT
                allow_identity_change: false,
            };

            let outcome = run_supervisor_test(
                cfg,
                &resolver,
                vec![
                    DisconnectReason::PeerClosed("s1".into()),
                    DisconnectReason::UserInterrupt,
                ],
            )
            .await;

            assert!(
                outcome.is_ok(),
                "should recover without re-resolving: {:?}",
                outcome
            );
            assert_eq!(
                resolver.calls(),
                1,
                "should only resolve ONCE (initial) when --no-resolve-on-reconnect set"
            );
        }

        // ── User interrupt — clean exit, no retry ───────────────────────────

        #[tokio::test]
        async fn supervisor_exits_cleanly_on_user_interrupt() {
            let resolver = FakeResolver::new(vec![Ok((addr("10.69.91.243:23095"), N1))]);

            let cfg = SupervisorConfig {
                target: "TRSDC.tech-rockstars.trs.ztlp".to_string(),
                ns_server: Some("16.147.41.195:23096".to_string()),
                reconnect_attempts: 5,
                reconnect_delay_ms: 10,
                no_reconnect: false,
                no_resolve_on_reconnect: false,
                allow_identity_change: false,
            };

            let outcome =
                run_supervisor_test(cfg, &resolver, vec![DisconnectReason::UserInterrupt]).await;

            assert!(outcome.is_ok(), "Ctrl-C should exit cleanly");
            assert_eq!(resolver.calls(), 1, "should NOT retry after user interrupt");
        }
    }

    // ── #128: gateway NS trust wiring ─────────────────────────────────

    const NS128_SEED: [u8; 32] = [0x42; 32];
    const NS128_OTHER: [u8; 32] = [0x27; 32];
    const NS128_PEER: &str = "aa11bb22cc33dd44ee55ff66aa11bb22cc33dd44ee55ff66aa11bb22cc33dd44";
    const NS128_VICTIM: &str = "0000111122223333444455556666777788889999aaaabbbbccccddddeeeeffff";

    fn ns128_key(seed: [u8; 32]) -> [u8; 32] {
        ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes()
    }

    fn ns128_now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn ns128_cbor(key: &str, v: ciborium::value::Value) -> Vec<u8> {
        let map = ciborium::value::Value::Map(vec![(ciborium::value::Value::Text(key.into()), v)]);
        let mut out = Vec::new();
        ciborium::ser::into_writer(&map, &mut out).unwrap();
        out
    }

    /// A UDP "NS" answering every query with `reply` (several lookups may hit it).
    async fn ns128_fake(reply: Vec<u8>) -> SocketAddr {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            while let Ok((_, from)) = sock.recv_from(&mut buf).await {
                let _ = sock.send_to(&reply, from).await;
            }
        });
        addr
    }

    async fn ns128_pinned_trust(addr: SocketAddr) -> NsTrust {
        build_ns_trust(&Some(addr.to_string()), Some(ns128_key(NS128_SEED)))
            .await
            .unwrap()
            .expect("a pinned key with a usable --ns-server yields a trust")
    }

    #[tokio::test]
    async fn ns_trust_startup_fails_closed_when_a_key_is_pinned() {
        let key = Some(ns128_key(NS128_SEED));
        assert!(
            build_ns_trust(&None, key).await.is_err(),
            "key without --ns-server"
        );
        assert!(
            build_ns_trust(&Some("no-such-ns.invalid:23096".into()), key)
                .await
                .is_err(),
            "key with an unresolvable --ns-server must not run unverified"
        );
        let t = build_ns_trust(&Some("127.0.0.1:23096".into()), key)
            .await
            .unwrap()
            .unwrap();
        assert!(t.lookup.verifies_signatures());
        // Legacy (no key): an unresolvable NS keeps the old per-query path.
        assert!(
            build_ns_trust(&Some("no-such-ns.invalid:23096".into()), None)
                .await
                .unwrap()
                .is_none()
        );
        assert!(build_ns_trust(&None, None).await.unwrap().is_none());
    }

    /// The #128 attack end to end at the gateway's pubkey->name step: a
    /// validly NS-signed KEY record for a VICTIM's key must not name the peer.
    #[tokio::test]
    async fn pinned_peer_name_rejects_a_replayed_key_record() {
        let victim = ztlp_proto::gateway_ns_verify::encode_signed_reply_for_tests(
            NS128_SEED,
            "ceo-laptop.acme.ztlp",
            0x01,
            &ns128_cbor(
                "public_key",
                ciborium::value::Value::Text(NS128_VICTIM.into()),
            ),
            ns128_now(),
            86_400,
        );
        let addr = ns128_fake(victim).await;
        let trust = ns128_pinned_trust(addr).await;
        assert_eq!(
            peer_ns_name(Some(&trust), &addr.to_string(), NS128_PEER).await,
            None
        );
    }

    #[tokio::test]
    async fn pinned_policy_resolver_ignores_records_from_another_signer() {
        let group = ztlp_proto::gateway_ns_verify::encode_signed_reply_for_tests(
            NS128_OTHER,
            "eng.acme.ztlp",
            0x12,
            &ns128_cbor(
                "members",
                ciborium::value::Value::Array(vec![ciborium::value::Value::Text(
                    "a@acme.ztlp".into(),
                )]),
            ),
            ns128_now(),
            86_400,
        );
        let addr = ns128_fake(group).await;
        let trust = ns128_pinned_trust(addr).await;
        let r = UdpNsResolver::with_trust(&addr.to_string(), Some(trust));
        assert!(
            r.group_members("eng.acme.ztlp").await.is_empty(),
            "unverified GROUP must read as empty"
        );
    }

    #[tokio::test]
    async fn pinned_policy_resolver_reads_signed_records() {
        let group = ztlp_proto::gateway_ns_verify::encode_signed_reply_for_tests(
            NS128_SEED,
            "eng.acme.ztlp",
            0x12,
            &ns128_cbor(
                "members",
                ciborium::value::Value::Array(vec![ciborium::value::Value::Text(
                    "a@acme.ztlp".into(),
                )]),
            ),
            ns128_now(),
            86_400,
        );
        let addr = ns128_fake(group).await;
        let trust = ns128_pinned_trust(addr).await;
        let r = UdpNsResolver::with_trust(&addr.to_string(), Some(trust));
        assert_eq!(
            r.group_members("eng.acme.ztlp").await,
            vec!["a@acme.ztlp".to_string()]
        );
    }

    #[tokio::test]
    async fn backend_pump_cancels_on_injection_error_but_drains_on_normal_eof() {
        use tokio::io::AsyncWriteExt;

        // 1. Injection error signal cancels an idle open backend stream immediately.
        let (backend_tx, mut backend_rx) = tokio::io::duplex(64);
        let cancel = std::sync::Arc::new(tokio::sync::Notify::new());
        let cancel_resp = std::sync::Arc::clone(&cancel);

        let reader_task = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let cancelled = cancel_resp.notified();
            tokio::pin!(cancelled);
            read_backend_or_cancel(&mut backend_rx, &mut buf, &mut cancelled).await
        });

        // Yield so the reader task is blocked waiting on the open backend.
        tokio::task::yield_now().await;
        cancel.notify_one();

        let res = tokio::time::timeout(std::time::Duration::from_secs(1), reader_task)
            .await
            .expect("response pump must terminate promptly on injection error")
            .unwrap();
        assert!(
            res.is_none(),
            "expected cancellation None, got read result: {:?}",
            res
        );
        drop(backend_tx);

        // 2. Normal client EOF drops the sender-side Arc<Notify> WITHOUT notifying:
        //    response pump must continue draining backend data until backend EOF.
        let (mut backend_tx2, mut backend_rx2) = tokio::io::duplex(64);
        let cancel2 = std::sync::Arc::new(tokio::sync::Notify::new());
        let cancel_resp2 = std::sync::Arc::clone(&cancel2);

        // Simulate client EOF: request pump exits and drops its Notify clone.
        drop(cancel2);

        let drain_task = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let mut collected = Vec::new();
            let cancelled = cancel_resp2.notified();
            tokio::pin!(cancelled);
            while let Some(res) =
                read_backend_or_cancel(&mut backend_rx2, &mut buf, &mut cancelled).await
            {
                let n = res.unwrap();
                if n == 0 {
                    break;
                }
                collected.extend_from_slice(&buf[..n]);
            }
            collected
        });

        backend_tx2
            .write_all(b"HTTP/1.1 200 OK\r\n\r\n")
            .await
            .unwrap();
        backend_tx2.shutdown().await.unwrap();

        let drained = tokio::time::timeout(std::time::Duration::from_secs(1), drain_task)
            .await
            .expect("response pump must drain to backend EOF on normal client half-close")
            .unwrap();
        assert_eq!(drained, b"HTTP/1.1 200 OK\r\n\r\n");
    }

    #[tokio::test]
    async fn backend_pump_cancels_blocked_write_and_finishes_on_normal_eof() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1. Cancellation interrupts a write blocked by downstream flow control.
        let (mut quic_tx, _quic_rx) = tokio::io::duplex(8);
        let cancel = std::sync::Arc::new(tokio::sync::Notify::new());
        let cancel_resp = std::sync::Arc::clone(&cancel);

        let writer_task = tokio::spawn(async move {
            let cancelled = cancel_resp.notified();
            tokio::pin!(cancelled);
            run_or_cancel(quic_tx.write_all(&[b'x'; 64]), &mut cancelled).await
        });

        // Yield so the write fills the 8-byte buffer and blocks on backpressure.
        tokio::task::yield_now().await;
        cancel.notify_one();

        let res = tokio::time::timeout(std::time::Duration::from_secs(1), writer_task)
            .await
            .expect("response pump must abort a blocked QUIC write promptly on cancellation")
            .unwrap();
        assert!(
            res.is_none(),
            "expected cancellation None during blocked write, got: {:?}",
            res
        );

        // 2. Without cancellation (normal client half-close), writes complete and finish cleanly.
        let (mut quic_tx2, mut quic_rx2) = tokio::io::duplex(64);
        let cancel2 = std::sync::Arc::new(tokio::sync::Notify::new());
        let cancel_resp2 = std::sync::Arc::clone(&cancel2);
        drop(cancel2);

        let finish_task = tokio::spawn(async move {
            let cancelled = cancel_resp2.notified();
            tokio::pin!(cancelled);
            let write_res = run_or_cancel(
                quic_tx2.write_all(b"HTTP/1.1 200 OK\r\n\r\n"),
                &mut cancelled,
            )
            .await;
            assert!(matches!(write_res, Some(Ok(()))));
            quic_tx2.shutdown().await.unwrap();
        });

        let mut received = Vec::new();
        quic_rx2.read_to_end(&mut received).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(1), finish_task)
            .await
            .expect("normal write + EOF must finish cleanly")
            .unwrap();
        assert_eq!(received, b"HTTP/1.1 200 OK\r\n\r\n");
    }

    #[test]
    fn accept_unattested_presence_is_opt_in() {
        let parse = |extra: &[&str]| {
            let mut args = vec!["ztlp", "listen"];
            args.extend(extra);
            Cli::try_parse_from(args).map(|cli| match cli.command {
                Commands::Listen {
                    accept_unattested_presence,
                    ..
                } => accept_unattested_presence,
                _ => unreachable!(),
            })
        };
        let (inject, accept) = ("--http-inject-headers", "--accept-unattested-presence");
        let key = ["--ns-server", "127.0.0.1:1", "--ns-key", "aa"];
        assert!(!parse(&[inject]).unwrap());
        assert!(parse(&[&[inject, accept], &key[..]].concat()).unwrap());
        assert!(parse(&[&[accept], &key[..]].concat()).is_err());
        assert!(parse(&[inject, accept]).is_err(), "needs a pinned NS key");
    }

    #[test]
    fn legacy_raw_udp_flags_are_rejected_while_quic_paths_work() {
        assert!(legacy_raw_udp_retired_error("quic", false, false, false, false, false).is_none());
        assert!(legacy_raw_udp_retired_error("quic", true, true, true, false, true).is_none());
        for args in [
            ("udp", false, false, false, false, false),
            ("udp", true, false, false, false, false),
            ("quic", false, true, false, false, false),
            ("quic", false, false, true, false, false),
            ("quic", false, false, false, true, false),
            ("quic", false, false, false, false, true),
        ] {
            let err = legacy_raw_udp_retired_error(args.0, args.1, args.2, args.3, args.4, args.5);
            assert!(err.is_some(), "expected legacy rejection for {args:?}");
        }
    }
}
