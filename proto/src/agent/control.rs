//! TCP Loopback IPC control interface for the ZTLP agent daemon.
//!
//! The agent exposes a TCP loopback socket (default: `127.100.255.1:4433`)
//! that the CLI uses to communicate with the running daemon. Commands and
//! responses are JSON-encoded, one per line.
//!
//! ## Protocol
//!
//! Client sends a JSON command, daemon responds with a JSON response:
//!
//! ```json
//! → {"cmd": "status"}
//! ← {"ok": true, "data": {"pid": 4821, "uptime": "3d 14h", ...}}
//!
//! → {"cmd": "tunnels"}
//! ← {"ok": true, "data": {"tunnels": [...]}}
//!
//! → {"cmd": "dns_cache"}
//! ← {"ok": true, "data": {"entries": [...]}}
//!
//! → {"cmd": "flush_dns"}
//! ← {"ok": true}
//!
//! → {"cmd": "shutdown"}
//! ← {"ok": true}
//! ```

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

use super::dns::DnsResolverState;

// ─── Command/Response types ─────────────────────────────────────────────────

/// A control command from the CLI.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct ControlCommand {
    pub cmd: String,
    /// Optional name parameter (for connect/disconnect/enroll's device name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Bearer token authenticating this caller.
    ///
    /// `None` is permitted on the wire for backward compatibility with
    /// pre-D1 CLI binaries. The daemon decides whether to require a
    /// token based on whether `AgentState::expected_token` is set
    /// (configured via `~/.ztlp/agent.token` — D1.T3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// Task 6a: `ztlp://enroll/...` URI (or raw base64url token), used only
    /// by the `"enroll"` command. NOT the bearer auth token above — kept as
    /// a separate field to avoid any ambiguity between "who is calling us"
    /// and "what enrollment token should the daemon consume".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrollment_uri: Option<String>,
    /// Task 6a / plan §4a option A-or-B: optional relay CLIENT_ROUTE HMAC
    /// secret to write into the daemon's own `agent.toml [tunnel]
    /// relay_secret`, used only by the `"enroll"` command. Mirrors
    /// `ztlp setup --relay-secret`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_secret: Option<String>,
    /// Optional relay address for the `"enroll"` command, used only when the
    /// token and NS carry none. Mirrors `ztlp setup --relay` (2026-10-13).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<String>,
    /// SEC-172 (CR-164): explicit operator/app approval to REPLACE the
    /// existing identity (`ztlp setup --force`). Required, together with an
    /// advisory check-in report of `not_registered`/`revoked`, before the
    /// daemon will move an existing enrollment aside. The unauthenticated
    /// check-in state alone is never sufficient authority for replacement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replace_identity: Option<bool>,
}

/// A control response to the CLI.
#[derive(Debug, Serialize, Deserialize)]
pub struct ControlResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

impl ControlResponse {
    pub fn ok(data: serde_json::Value) -> Self {
        Self {
            ok: true,
            error: None,
            data: Some(data),
        }
    }

    pub fn ok_empty() -> Self {
        Self {
            ok: true,
            error: None,
            data: None,
        }
    }

    pub fn err(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(msg.into()),
            data: None,
        }
    }
}

/// Status info returned by the status command.
#[derive(Debug, Serialize)]
pub struct StatusInfo {
    pub pid: u32,
    pub uptime_secs: u64,
    pub version: String,
    pub dns_listen: String,
    pub vip_allocated: usize,
    pub vip_capacity: u32,
    pub ns_server: String,
    pub domain_mappings: usize,
    /// First configured relay (`[tunnel] relays`), empty when none. Shown
    /// read-only in the desktop apps' Settings so a user can see what the
    /// enrollment token configured (2026-10-13). Additive: older UIs ignore it.
    #[serde(default)]
    pub relay: String,
    /// NS-anchored gateway trust: "verified" | "legacy" | "invalid".
    #[serde(default)]
    pub ns_trust: String,
    /// Session locked: no new connections (desktop sent `freeze`).
    #[serde(default)]
    pub frozen: bool,
    /// Last NS check-in outcome (None until the first one completes).
    #[serde(default)]
    pub ns_checkin: Option<crate::agent::peruser::CheckinRecord>,
    /// Enrolled zone (from config.toml / agent.toml), empty if unknown.
    /// Lets the desktop skip the heavier `setup_status` on every poll.
    #[serde(default)]
    pub zone: String,
}

/// Setup wizard status — what the UI shows on the Setup page.
///
/// Each field is `true` when that step is complete and `false` otherwise.
/// The UI uses this snapshot to render checkmarks and to know which
/// button to enable next. We DO NOT report partial states (e.g. "CA
/// half-installed"); the wizard treats each step as a discrete success
/// the moment its persistence artifact exists on disk / in the trust
/// store.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SetupStatus {
    /// `~/.ztlp/identity.json` exists and contains a NodeID.
    pub identity_present: bool,
    /// `~/.ztlp/identity.json` shows a non-empty zone (enrollment succeeded).
    pub identity_enrolled: bool,
    /// `~/.ztlp/ca/root.pem` and `intermediate.pem` are real X.509 certs.
    pub ca_initialized: bool,
    /// On Windows, the root CA thumbprint is in `LocalMachine\Root`.
    /// On macOS/Linux, checks the system trust store (Keychain /
    /// /usr/local/share/ca-certificates). `None` only on unsupported OSes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ca_installed_system_trust: Option<bool>,
    /// On Windows, NRPT rule is present for the device's zone.
    /// On macOS/Linux, checks the active DNS backend's ZTLP config
    /// (systemd-resolved drop-in / resolv.conf / /etc/resolver).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_configured: Option<bool>,
    /// The agent daemon is running and reachable (we are the daemon, so
    /// this is always `true` when this struct is returned — it lets the UI
    /// distinguish "daemon down" (IPC timeout) from "daemon up but step
    /// incomplete").
    pub daemon_running: bool,
    /// The detected zone the wizard will operate on. Empty until enrolled.
    pub zone: String,
    /// Filesystem paths the UI surfaces in tooltips. Always present so the
    /// JS doesn't have to guess them.
    pub ca_root_pem_path: String,
    pub identity_path: String,
    /// Whether the agent control-plane token file exists AND is readable by
    /// the interactive console user (not just the daemon/root user). Only
    /// set when we can actually determine this — `None` when the console
    /// user can't be resolved (e.g. nobody logged in yet) or on a platform
    /// where we don't yet have a way to check. Surfacing this lets the
    /// wizard distinguish "token not yet shared with the GUI user" (the
    /// macOS `TokenGuiReadable` / Windows `icacls` step hasn't run or
    /// failed) from "all setup steps done" — mirrors the macOS checklist's
    /// existing token-sharing checkmark.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_shared_with_gui: Option<bool>,
}

/// DNS cache entry for reporting.
#[derive(Debug, Serialize)]
pub struct DnsCacheEntry {
    pub name: String,
    pub ip: String,
    pub peer_addr: Option<String>,
    pub active_connections: u32,
    pub age_secs: u64,
}

// ─── Control socket server ──────────────────────────────────────────────────

/// Agent state shared between the control socket and other components.
/// Results of the slow, process-spawning `setup_status` probes (ZT-11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupProbes {
    pub ca_installed_system_trust: Option<bool>,
    pub dns_configured: Option<bool>,
    pub token_shared_with_gui: Option<bool>,
}

/// How long a probe result is reused. The desktop polls every 2 s; without
/// a cache every poll spawned powershell + certutil + icacls (~0.9 s on a
/// quiet box, several seconds under endpoint security), queued every other
/// control command behind them, and tripped the desktop's 5 s budget so a
/// healthy agent was painted "not running". Setup steps that change the
/// answer call [`SetupProbeCache::invalidate`], so the TTL only bounds how
/// stale an answer can be when nothing changed.
pub const SETUP_PROBE_TTL: Duration = Duration::from_secs(5);

/// Cache for [`SetupProbes`]: the probes run on a blocking thread (never on
/// the control-plane runtime) and the result is reused for
/// [`SETUP_PROBE_TTL`]. Keyed by zone, since enrolling changes the answer.
pub struct SetupProbeCache {
    /// (zone, stamped when the probe FINISHED, result, generation it was
    /// probed under).
    inner: Mutex<Option<(String, Instant, SetupProbes)>>,
    /// Single-flight: held for the whole probe so concurrent polls on a cold
    /// cache wait for the one run instead of each spawning their own.
    probe_lock: Mutex<()>,
    /// Bumped by `invalidate`. A probe that started under an older
    /// generation must not write its (now stale) result back.
    generation: std::sync::atomic::AtomicU64,
}

impl Default for SetupProbeCache {
    fn default() -> Self {
        Self::new()
    }
}

impl SetupProbeCache {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(None),
            probe_lock: Mutex::new(()),
            generation: std::sync::atomic::AtomicU64::new(0),
        }
    }

    async fn fresh_hit(&self, zone: &str, now: Instant) -> Option<SetupProbes> {
        let guard = self.inner.lock().await;
        match guard.as_ref() {
            Some((z, at, p))
                if z == zone && now.saturating_duration_since(*at) < SETUP_PROBE_TTL =>
            {
                Some(p.clone())
            }
            _ => None,
        }
    }

    /// Return the cached probes for `zone` if fresh at `now`, else run
    /// `probe` on a blocking thread (one at a time), store and return it.
    ///
    /// Review findings folded in (PR #122): the entry is stamped when the
    /// probe finishes, not when it starts, so a probe slower than the TTL
    /// is still a hit afterwards; concurrent cold polls share one run; and
    /// an `invalidate` during the run wins over the run's stale result.
    pub async fn get_or_probe<F>(&self, zone: &str, now: Instant, probe: F) -> SetupProbes
    where
        F: FnOnce() -> SetupProbes + Send + 'static,
    {
        use std::sync::atomic::Ordering;
        if let Some(hit) = self.fresh_hit(zone, now).await {
            return hit;
        }
        let _single = self.probe_lock.lock().await;
        // Another poll may have filled the cache while we waited for the
        // lock. Judge freshness from the caller's `now` (never earlier than
        // it) so a caller that already decided its view is stale is not
        // handed the entry it just rejected.
        if let Some(hit) = self.fresh_hit(zone, now.max(Instant::now())).await {
            return hit;
        }
        let started_gen = self.generation.load(Ordering::SeqCst);
        // Off the runtime: these spawn processes and can take seconds.
        let fresh = match tokio::task::spawn_blocking(probe).await {
            Ok(p) => p,
            Err(_) => SetupProbes {
                ca_installed_system_trust: None,
                dns_configured: None,
                token_shared_with_gui: None,
            },
        };
        if self.generation.load(Ordering::SeqCst) == started_gen {
            // Stamp with the real completion time. (A previous version used
            // `now.max(Instant::now())`, which let a caller-supplied clock
            // push the stamp into the future; on a slow CI runner that made
            // an entry look fresh past its TTL.)
            *self.inner.lock().await = Some((zone.to_string(), Instant::now(), fresh.clone()));
        }
        fresh
    }

    /// Drop the cached answer so the next poll probes again. Called after
    /// any step that changes trust, DNS or the token ACL. Also outruns any
    /// probe already in flight: its result will not be stored.
    pub async fn invalidate(&self) {
        self.generation
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        *self.inner.lock().await = None;
    }
}

pub struct AgentState {
    pub dns_state: Arc<Mutex<DnsResolverState>>,
    pub tunnel_pool: Arc<Mutex<super::tunnel_pool::TunnelPool>>,
    pub start_time: Instant,
    pub dns_listen: String,
    pub shutdown_tx: tokio::sync::broadcast::Sender<()>,
    /// Bearer token the daemon requires on every control command.
    ///
    /// When `Some(_)`, the daemon authenticates every incoming
    /// `ControlCommand` against this value (constant-time compare) and
    /// returns `{"ok":false,"error":"unauthorized"}` on mismatch. When
    /// `None`, no authentication is performed — preserved for backward
    /// compatibility with pre-D1 builds. D1.T3 wires the real value
    /// from `~/.ztlp/agent.token`.
    ///
    /// Held behind `Arc` because `AgentState` is shared across all the
    /// short-lived per-connection tasks the control socket spawns.
    ///
    /// SEC-77 (CR-68): behind a shared Mutex (`Arc<Mutex<…>>`) so the Linux
    /// token-share refresher can ROTATE the live bearer when the selected
    /// graphical user changes or logs out. A rotated value invalidates every
    /// copied bearer held by the former recipient immediately (the next
    /// control request compares against the new value and rejects the old
    /// one), which a file-only rotation could not do: the daemon
    /// authenticates against this in-memory value, not the file.
    pub expected_token: Arc<Mutex<Option<Arc<String>>>>,
    /// Cache for the process-spawning `setup_status` probes (ZT-11).
    pub setup_probes: Arc<SetupProbeCache>,
}

/// Constant-time byte-slice equality.
///
/// We compare both lengths and bytes without short-circuiting so the
/// runtime depends only on `max(a.len(), b.len())`, not on the position
/// of the first differing byte. This prevents a local attacker from
/// recovering the token one byte at a time via response-time timing.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    // Lengths are public (a is the configured token, b is the wire input —
    // the wire input length is observable via the JSON we just parsed). We
    // start the accumulator at 1 for any length mismatch so the function
    // returns `false` regardless of byte content; the byte loop still runs
    // up to the longer of the two so timing depends only on the longer
    // input. This avoids the narrow corner where a 256-byte all-zero token
    // would have compared equal to an empty token via a u8-truncated
    // (a.len() ^ b.len()) length term.
    let len = a.len().max(b.len());
    let mut diff: u8 = if a.len() == b.len() { 0 } else { 1 };
    for i in 0..len {
        let ai = *a.get(i).unwrap_or(&0);
        let bi = *b.get(i).unwrap_or(&0);
        diff |= ai ^ bi;
    }
    diff == 0
}

#[cfg(test)]
mod constant_time_eq_tests {
    use super::constant_time_eq;

    #[test]
    fn equal_inputs_return_true() {
        assert!(constant_time_eq(b"", b""));
        assert!(constant_time_eq(b"a", b"a"));
        assert!(constant_time_eq(&[0u8; 256], &[0u8; 256]));
        assert!(constant_time_eq(b"deadbeefcafef00d", b"deadbeefcafef00d"));
    }

    #[test]
    fn different_inputs_return_false() {
        assert!(!constant_time_eq(b"a", b"b"));
        assert!(!constant_time_eq(b"deadbeef", b"DEADBEEF"));
    }

    #[test]
    fn length_mismatch_returns_false_even_when_bytes_align() {
        // Regression: an earlier version XOR-ed the lengths and truncated
        // to u8, so a 256-byte all-zero token compared equal to an empty
        // token because (0 ^ 256) as u8 == 0. The new length-mismatch
        // seed is 1 whenever the lengths differ, so this case correctly
        // returns false.
        assert!(!constant_time_eq(b"", &[0u8; 256]));
        assert!(!constant_time_eq(&[0u8; 256], b""));
        assert!(!constant_time_eq(b"secret", b"secret-extra"));
        assert!(!constant_time_eq(b"secret-extra", b"secret"));
    }

    #[test]
    fn empty_vs_empty_is_equal() {
        assert!(constant_time_eq(b"", b""));
    }
}

/// Run the control socket server.
///
/// Listens on the TCP loopback socket and handles commands from the CLI.
/// This is a long-running task that should be spawned as a tokio task.
pub async fn run_control_socket(
    ipc_addr: &str,
    state: Arc<AgentState>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let listener = bind_control_socket(ipc_addr).await?;
    run_control_socket_on(listener, state).await
}

/// Bind the control listener (split from the accept loop so the daemon can
/// report "listeners bound" before it starts serving).
pub async fn bind_control_socket(
    ipc_addr: &str,
) -> Result<TcpListener, Box<dyn std::error::Error + Send + Sync>> {
    let listener = TcpListener::bind(ipc_addr)
        .await
        .map_err(|e| format!("failed to bind control socket {}: {}", ipc_addr, e))?;

    info!("control socket listening on {}", ipc_addr);
    Ok(listener)
}

/// Serve control requests on an already-bound listener.
pub async fn run_control_socket_on(
    listener: TcpListener,
    state: Arc<AgentState>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(result) => result,
            Err(e) => {
                warn!("control socket accept error: {}", e);
                continue;
            }
        };

        let state = state.clone();

        tokio::spawn(async move {
            let (reader, mut writer) = stream.into_split();
            let mut buf_reader = BufReader::new(reader);
            let mut line = String::new();

            match buf_reader.read_line(&mut line).await {
                Ok(0) => return,
                Ok(_) => {}
                Err(e) => {
                    debug!("control socket read error: {}", e);
                    return;
                }
            }

            let json = handle_request_line(&state, &line).await;
            let _ = writer.write_all(json.as_bytes()).await;
            let _ = writer.write_all(b"\n").await;
        });
    }
}

/// Parse one JSON request line, enforce the optional Bearer-token gate,
/// dispatch the command, and return the serialized response.
///
/// Extracted from the accept loop so it can be unit-tested without
/// standing up a TCP socket. Returns the response body (no trailing
/// newline) — the caller is responsible for framing.
///
/// ## Auth model
///
/// * If `state.expected_token` is `None`, no authentication is performed
///   (legacy/single-user mode — preserved for backward compatibility).
/// * If `state.expected_token` is `Some(expected)`, every command must
///   carry a `token` field whose bytes match `expected` under
///   [`constant_time_eq`]. On mismatch (including missing token), the
///   command is **not** dispatched and we return
///   `{"ok":false,"error":"unauthorized"}` verbatim.
///
/// Parse errors (malformed JSON) short-circuit *before* the auth check
/// and return a distinct `"invalid command: …"` error so that the
/// unauthorized path cannot be distinguished from a parse failure by an
/// attacker probing with garbage.
pub async fn handle_request_line(state: &AgentState, line: &str) -> String {
    let cmd: ControlCommand = match serde_json::from_str(line) {
        Ok(c) => c,
        Err(e) => {
            return serde_json::to_string(&ControlResponse::err(format!("invalid command: {}", e)))
                .unwrap_or_else(|_| r#"{"ok":false,"error":"invalid command"}"#.to_string());
        }
    };

    if let Some(expected) = state.expected_token.lock().await.as_ref() {
        let provided = cmd.token.as_deref().unwrap_or("");
        if !constant_time_eq(expected.as_bytes(), provided.as_bytes()) {
            return serde_json::to_string(&ControlResponse::err("unauthorized"))
                .unwrap_or_else(|_| r#"{"ok":false,"error":"unauthorized"}"#.to_string());
        }
    }

    let resp = handle_command(cmd, state).await;
    serde_json::to_string(&resp)
        .unwrap_or_else(|_| r#"{"ok":false,"error":"response serialization failed"}"#.to_string())
}

/// B4 (HANDOFF-2026-09-20): request handler for the UNENROLLED STANDBY
/// mode — the daemon has no identity.json yet, so there is no
/// `AgentState` (no VIP pool, no DNS, no tunnels). Only the bearer-token
/// gate and a tiny command surface exist:
///
/// * `status` / `setup_status` → `{ok:true, data:{standby:true,
///   enrolled:false, identity_enrolled:false, ...}}` so the GUI's
///   readiness checklist can show "Service: Running / Identity: Not
///   enrolled" instead of a connect timeout.
/// * `enroll` → the real [`cmd_enroll`] (re-exec `ztlp setup --token-file …`
///   under the daemon's own HOME; SEC-69: the token rides in a 0600 file,
///   never on argv). Once identity.json lands, the standby
///   loop in `daemon.rs` notices and hands over to the full daemon.
/// * `shutdown` → honoured (returns `Some(())` to the caller).
/// * anything else → a clear `not enrolled yet` error.
///
/// Returns `(response_json, shutdown_requested)`.
pub async fn handle_standby_request_line(expected_token: &str, line: &str) -> (String, bool) {
    handle_standby_request_line_tracked(expected_token, line, None).await
}

/// Like [`handle_standby_request_line`] but bumps `enroll_in_flight` for
/// the whole duration of an `enroll` command. The standby loop must not
/// hand over to the full daemon while this is non-zero: `ztlp setup`
/// writes identity.json FIRST and the follow-up ca-init (which flips
/// `[tls] enabled = true`) lands seconds later — leaving on identity.json
/// alone started the full daemon with TLS disabled (live, 2026-09-20).
pub async fn handle_standby_request_line_tracked(
    expected_token: &str,
    line: &str,
    enroll_in_flight: Option<&std::sync::atomic::AtomicUsize>,
) -> (String, bool) {
    let cmd: ControlCommand = match serde_json::from_str(line) {
        Ok(c) => c,
        Err(e) => {
            return (
                serde_json::to_string(&ControlResponse::err(format!("invalid command: {}", e)))
                    .unwrap_or_else(|_| r#"{"ok":false,"error":"invalid command"}"#.to_string()),
                false,
            );
        }
    };

    let provided = cmd.token.as_deref().unwrap_or("");
    if !constant_time_eq(expected_token.as_bytes(), provided.as_bytes()) {
        return (
            serde_json::to_string(&ControlResponse::err("unauthorized"))
                .unwrap_or_else(|_| r#"{"ok":false,"error":"unauthorized"}"#.to_string()),
            false,
        );
    }

    let (resp, shutdown) = match cmd.cmd.as_str() {
        "status" | "setup_status" => (
            ControlResponse::ok(serde_json::json!({
                "standby": true,
                "enrolled": false,
                "identity_present": false,
                "identity_enrolled": false,
                "daemon_running": true,
                "version": env!("CARGO_PKG_VERSION"),
                "pid": std::process::id(),
                "message": "service running, not enrolled yet — send \"enroll\"",
            })),
            false,
        ),
        "enroll" => {
            use std::sync::atomic::Ordering;
            if let Some(c) = enroll_in_flight {
                c.fetch_add(1, Ordering::SeqCst);
            }
            let r = cmd_enroll(&cmd).await;
            if let Some(c) = enroll_in_flight {
                c.fetch_sub(1, Ordering::SeqCst);
            }
            (r, false)
        }
        "shutdown" => (ControlResponse::ok_empty(), true),
        "freeze" | "thaw" => (cmd_freeze(cmd.cmd == "freeze"), false),
        other => (
            ControlResponse::err(format!(
                "not enrolled yet: \"{}\" is unavailable until the daemon has an identity (send \"enroll\")",
                other
            )),
            false,
        ),
    };
    (
        serde_json::to_string(&resp).unwrap_or_else(|_| {
            r#"{"ok":false,"error":"response serialization failed"}"#.to_string()
        }),
        shutdown,
    )
}

/// Handle a control command.
async fn handle_command(cmd: ControlCommand, state: &AgentState) -> ControlResponse {
    match cmd.cmd.as_str() {
        "status" => cmd_status(state).await,
        "tunnels" => cmd_tunnels(state).await,
        "dns_cache" => cmd_dns_cache(state).await,
        "flush_dns" => cmd_flush_dns(state).await,
        "shutdown" => cmd_shutdown(state).await,
        "setup_status" => cmd_setup_status(state).await,
        "freeze" => cmd_freeze(true),
        "thaw" => cmd_freeze(false),
        "enroll" => {
            let resp = cmd_enroll(&cmd).await;
            // enrollment rewrites zone, CA and DNS: next poll must re-probe
            state.setup_probes.invalidate().await;
            resp
        }
        other => ControlResponse::err(format!("unknown command: {}", other)),
    }
}

/// First configured relay address, or "" when the agent has none.
pub(crate) fn first_relay(cfg: &crate::agent::config::AgentConfig) -> String {
    cfg.tunnel.relays.0.first().cloned().unwrap_or_default()
}

/// `freeze` / `thaw`: the desktop app reports a Windows session lock /
/// unlock. While frozen no new VIP connection is accepted and ZTLP names
/// answer NXDOMAIN; established streams run until they idle out.
fn cmd_freeze(frozen: bool) -> ControlResponse {
    let was = crate::agent::peruser::set_frozen(frozen);
    if was && !frozen {
        // NXDOMAIN answers given while frozen sit in the Windows DNS client
        // cache; clear it so names work right after unlock.
        crate::agent::peruser::flush_os_dns_cache();
        // Evict stale shared QUIC connections cached before sleep/lock and
        // trigger background prewarm on the awake network (parity with iOS).
        crate::agent::daemon::notify_network_changed();
    }
    if was != frozen {
        info!(
            "{}",
            if frozen {
                "session locked: agent frozen (no new connections)"
            } else {
                "session unlocked: agent thawed"
            }
        );
    }
    ControlResponse::ok(serde_json::json!({ "frozen": frozen }))
}

async fn cmd_status(state: &AgentState) -> ControlResponse {
    let dns = state.dns_state.lock().await;
    let status = StatusInfo {
        pid: std::process::id(),
        uptime_secs: state.start_time.elapsed().as_secs(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        dns_listen: state.dns_listen.clone(),
        vip_allocated: dns.vip_pool.allocated_count(),
        vip_capacity: dns.vip_pool.capacity(),
        ns_server: dns.ns_server.clone(),
        domain_mappings: dns.domain_mapper.len(),
        relay: String::new(),
        ns_trust: super::ns_trust::TrustStatus::of(&super::ns_trust::NsTrustStore::load(
            &super::ns_trust::default_path(),
        ))
        .as_str()
        .to_string(),
        frozen: crate::agent::peruser::is_frozen(),
        ns_checkin: crate::agent::peruser::last_checkin(),
        zone: read_zone_from_config(&crate::agent::config::ztlp_state_dir()).unwrap_or_default(),
    };
    drop(dns);
    let mut status = status;
    // Best-effort: the status reply must never fail to be delivered because
    // of a config parse issue — a malformed `agent.toml` just leaves the
    // relay field empty here.
    status.relay = match crate::agent::config::AgentConfig::load() {
        Ok(cfg) => first_relay(&cfg),
        Err(e) => {
            tracing::warn!("agent.toml unparseable for status relay: {e}");
            String::new()
        }
    };

    ControlResponse::ok(serde_json::to_value(status).unwrap_or_default())
}

async fn cmd_tunnels(state: &AgentState) -> ControlResponse {
    let pool = state.tunnel_pool.lock().await;
    let tunnels: Vec<serde_json::Value> = pool
        .tunnel_info()
        .into_iter()
        .map(|t| {
            let state_str = match &t.state {
                super::tunnel_pool::TunnelState::Connecting => "Connecting",
                super::tunnel_pool::TunnelState::Active => "Active",
                super::tunnel_pool::TunnelState::Reconnecting { .. } => "Reconnecting",
                super::tunnel_pool::TunnelState::Closed => "Closed",
            };
            serde_json::json!({
                "name": t.name,
                "peer_addr": t.peer_addr.to_string(),
                "state": state_str,
                "age_secs": t.age_secs,
                "idle_secs": t.idle_secs,
                "bytes_sent": t.bytes_sent,
                "bytes_recv": t.bytes_recv,
            })
        })
        .collect();
    drop(pool);

    ControlResponse::ok(serde_json::json!({
        "tunnels": tunnels,
        "active": tunnels.iter().filter(|t| t.get("state").and_then(|v| v.as_str()) == Some("Active")).count(),
        "total": tunnels.len(),
    }))
}

async fn cmd_dns_cache(state: &AgentState) -> ControlResponse {
    let dns = state.dns_state.lock().await;
    let entries: Vec<DnsCacheEntry> = dns
        .vip_pool
        .entries()
        .map(|e| DnsCacheEntry {
            name: e.ztlp_name.clone(),
            ip: e.ip.to_string(),
            peer_addr: e.peer_addr.map(|a| a.to_string()),
            active_connections: e.active_connections,
            age_secs: e.created_at.elapsed().as_secs(),
        })
        .collect();
    drop(dns);

    ControlResponse::ok(serde_json::json!({ "entries": entries }))
}

async fn cmd_flush_dns(state: &AgentState) -> ControlResponse {
    let mut dns = state.dns_state.lock().await;
    let freed = dns.vip_pool.gc_expired();
    drop(dns);

    ControlResponse::ok(serde_json::json!({ "freed": freed }))
}

async fn cmd_shutdown(state: &AgentState) -> ControlResponse {
    info!("shutdown requested via control socket");
    let _ = state.shutdown_tx.send(());
    ControlResponse::ok_empty()
}

// ─── Task 6a: daemon-owned enrollment ───────────────────────────────────────
//
// "Where the daemon's config dir should be AND how the enrollment written
// by the user-level GUI (`ztlp setup`) lands in the root-owned dir. Likely
// answer: the GUI sends the token to the daemon over the control API and
// the DAEMON runs the enrollment." — ZTLP-MAC-PLAN-2026-09-19.md §3
// UNCERTAIN. This is that answer: the daemon re-execs its OWN binary
// (`std::env::current_exe()`) through the exact same `ztlp setup
// --token-file ... --yes` path that session 2 already live-proved
// end-to-end (§5.7) — no enrollment logic is duplicated here, we just
// trigger the proven CLI
// path from inside the process that owns the root-level HOME (`/Library/
// Application Support/ZTLP` on macOS via the LaunchDaemon's
// EnvironmentVariables), so identity.json/config.toml/agent.toml land in
// the daemon's own directory instead of a human's ~/.ztlp.

/// Pure builder: what `cmd_enroll` will exec, given a parsed command.
///
/// Separated from the actual `tokio::process::Command` so the argument
/// construction (including the plan §4a relay-secret plumbing) is
/// unit-testable without spawning a real subprocess.
#[derive(Debug, PartialEq, Eq)]
pub struct EnrollExecPlan {
    pub args: Vec<String>,
}

/// Write `content` to a fresh, unique file inside `dir` and return its path.
///
/// SEC-69 (CR-60): the enrollment token and relay secret must never ride on
/// the child process's argv — argv is world-readable via `ps`/process
/// listing on every platform we ship, so a secret on argv is a secret read
/// by every local user for the lifetime of the setup child. The caller
/// writes the secret to a file the child opens itself (`--token-file` /
/// `--relay-secret-file`), and the file is created with mode 0600 so only
/// the owning user can read it while the child runs.
///
/// The file name is randomised (`ztlp-enroll-<pid>-<nanos>`) so two enroll
/// requests racing in the same directory never collide or clobber each
/// other, and the token is never predictable. The file is created with
/// `create_new(true)` so an attacker who somehow pre-created the path
/// cannot get the write to land somewhere of theirs.
fn write_secret_file(dir: &Path, prefix: &str, content: &str) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let path = dir.join(format!("{prefix}-{}-{nanos}", std::process::id()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&path)?;
    use std::io::Write;
    // PR #206 review #6: if the write or flush fails, the file already
    // exists at `path` with partial (or zero) secret bytes. Remove it so a
    // failed staging write never leaves a secret fragment on disk.
    if let Err(e) = file
        .write_all(content.as_bytes())
        .and_then(|_| file.flush())
    {
        drop(file);
        let _ = std::fs::remove_file(&path);
        return Err(e);
    }
    Ok(path)
}

/// Build the `ztlp setup ...` argv for a daemon-driven enroll request.
///
/// Returns `Err` with a user-facing message if the command is missing its
/// required `enrollment_uri` field — enroll can't proceed without one.
pub fn build_enroll_exec_plan(cmd: &ControlCommand) -> Result<EnrollExecPlan, String> {
    build_enroll_exec_plan_with(cmd, false)
}

/// Should an app-driven enroll replace the existing identity? Only when the
/// name server has definitively said this device is unknown or revoked —
/// then the local identity is useless (whoami: Device/Person empty) and
/// `ztlp setup` would otherwise refuse with "already enrolled". `setup
/// --force` backs the old files up to *.bak first. A failed check-in
/// (network) or a healthy one never replaces anything.
///
/// SEC-172 (CR-164): the check-in state is an UNAUTHENTICATED network
/// report (a datagram injected into the active registration-status query
/// socket can claim "not_registered" or "revoked"). It is therefore
/// ADVISORY only: it never by itself authorizes identity replacement.
/// Replacement additionally requires explicit operator approval carried
/// on the enroll request itself (`replace_identity: true`, set by a
/// human/app that has independently verified the replacement). See
/// [`enroll_replace_approved`].
pub fn enroll_should_replace_identity(last_checkin_state: Option<&str>) -> bool {
    matches!(last_checkin_state, Some("not_registered") | Some("revoked"))
}

/// SEC-172 (CR-164): the FULL replacement decision. Identity replacement
/// (`ztlp setup --force`) requires BOTH:
///
/// 1. an advisory check-in report saying the NS does not know this device
///    (`not_registered` / `revoked`) — necessary but NOT sufficient, and
/// 2. explicit approval on the enroll request itself
///    (`ControlCommand::replace_identity == Some(true)`), which a human
///    operator or the desktop app sets after independently confirming the
///    replacement is intended.
///
/// An unauthenticated network report alone can no longer move the current
/// enrollment aside: the stored check-in state is advisory, and the
/// `--force` flag is only ever added when the request carries explicit
/// approval AND the advisory state agrees.
pub fn enroll_replace_approved(last_checkin_state: Option<&str>, cmd: &ControlCommand) -> bool {
    cmd.replace_identity == Some(true) && enroll_should_replace_identity(last_checkin_state)
}

/// [`build_enroll_exec_plan`] with `replace_existing` -> `--force`.
///
/// SEC-69 (CR-60): the enrollment URI and relay secret are written to
/// 0600 files in the daemon's state directory and passed to the child as
/// `--token-file` / `--relay-secret-file`. They never ride on argv, which
/// is world-readable via `ps` on every platform we ship.
pub fn build_enroll_exec_plan_with(
    cmd: &ControlCommand,
    replace_existing: bool,
) -> Result<EnrollExecPlan, String> {
    let uri = cmd
        .enrollment_uri
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "enroll requires \"enrollment_uri\"".to_string())?;

    // Write the token to a 0600 file; pass the path to the child.
    let state_dir = crate::agent::config::ztlp_state_dir();
    let token_path = write_secret_file(&state_dir, "ztlp-enroll-token", uri)
        .map_err(|e| format!("cannot stage enrollment token file: {e}"))?;

    let mut args = vec![
        "setup".to_string(),
        "--token-file".to_string(),
        token_path.to_string_lossy().to_string(),
        "--yes".to_string(),
    ];
    if replace_existing {
        args.push("--force".to_string());
    }

    if let Some(name) = cmd.name.as_deref().filter(|s| !s.trim().is_empty()) {
        args.push("--name".to_string());
        args.push(name.to_string());
    }

    if let Some(secret) = cmd.relay_secret.as_deref().filter(|s| !s.trim().is_empty()) {
        // Write the relay secret to a 0600 file; pass the path to the child.
        // PR #206 review #6: if this write fails, the token file staged
        // above is already on disk — remove it before returning Err so a
        // failed plan build never leaves a staged secret behind.
        let secret_path = match write_secret_file(&state_dir, "ztlp-enroll-relay-secret", secret) {
            Ok(p) => p,
            Err(e) => {
                let _ = std::fs::remove_file(&token_path);
                return Err(format!("cannot stage relay secret file: {e}"));
            }
        };
        args.push("--relay-secret-file".to_string());
        args.push(secret_path.to_string_lossy().to_string());
    }

    if let Some(relay) = cmd
        .relay
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        args.push("--relay".to_string());
        args.push(relay.to_string());
    }

    Ok(EnrollExecPlan { args })
}

/// Resolve the binary `cmd_enroll` should re-exec to run `ztlp setup`.
///
/// D5 live-test fix (2026-09-21): `cmd_enroll` used to assume
/// `std::env::current_exe()` IS the `ztlp` CLI binary and re-exec it
/// directly. That's true for the CLI's own `ztlp agent start` (foreground
/// daemon) but FALSE for the Windows service host: the SCM launches
/// `ztlp-winsvc.exe`, whose `main()` is `service_dispatcher::start(...)`
/// only — it has no `setup` subcommand and re-execing it as a plain
/// child process fails immediately with Windows error 1063 ("The service
/// process could not connect to the service controller"). Reproduced
/// live on 10.170.3.207: a real `enroll` control command against a
/// freshly-installed, running `ZtlpAgent` service returned exactly that
/// error instead of running `ztlp setup`.
///
/// Fix: if the running binary's file stem is `ztlp-winsvc` (case-
/// insensitive, extension-agnostic — covers `ztlp-winsvc.exe` on Windows
/// and a hypothetical extensionless build), resolve the sibling `ztlp`
/// binary in the same directory instead (same install layout `agent
/// install`/`windows_service_install.rs` already assumes: `ztlp.exe` and
/// `ztlp-winsvc.exe` are installed side by side). Otherwise, `current_exe`
/// unmodified is correct (the CLI's own foreground `agent start`, or any
/// non-Windows daemon binary, which is always `ztlp`/`ztlp-node` itself).
///
/// Pure path logic — no filesystem access, no existence check (the
/// subprocess spawn itself surfaces a clear "no such file" error if the
/// sibling genuinely isn't there, same as any other exec failure).
pub fn resolve_enroll_exec_path(current_exe: &std::path::Path) -> std::path::PathBuf {
    let is_winsvc = current_exe
        .file_stem()
        .and_then(|s| s.to_str())
        .map(|s| s.eq_ignore_ascii_case("ztlp-winsvc"))
        .unwrap_or(false);
    if !is_winsvc {
        return current_exe.to_path_buf();
    }
    let ext = current_exe.extension();
    let sibling_name = match ext {
        Some(e) => format!("ztlp.{}", e.to_string_lossy()),
        None => "ztlp".to_string(),
    };
    match current_exe.parent() {
        Some(dir) => dir.join(sibling_name),
        None => std::path::PathBuf::from(sibling_name),
    }
}

/// Lines of `ztlp setup` output that explain a fallback to a software key.
fn software_fallback_lines(output: &str) -> impl Iterator<Item = String> + '_ {
    output
        .lines()
        .map(str::trim)
        .filter(|l| {
            l.contains("[software]")
                || l.contains("No hardware security device")
                || l.contains("provisioning failed")
                || l.contains("signing proof failed")
                || l.contains("presence key unavailable")
        })
        .map(str::to_string)
}

/// `"enroll"` control command: have the daemon enroll ITSELF (its own
/// identity, under its own HOME) by re-execing `ztlp setup --token-file ...
/// --yes` via its own already-running binary. SEC-69 (CR-60): the token
/// rides in a 0600 file, never on argv.
///
/// This intentionally does NOT touch `AgentState` — it shells out to a
/// fresh subprocess rather than reimplementing `setup_join()`'s logic
/// in-process, so the daemon always enrolls through the exact same code
/// path a human running `ztlp setup` from a terminal would use (already
/// live-proven, plan §5.7). The subprocess inherits the daemon's own
/// environment (including `HOME`), so `~/.ztlp` resolves to the daemon's
/// own config dir, not a human user's.
async fn cmd_enroll(cmd: &ControlCommand) -> ControlResponse {
    // The desktop enrolls by running `ztlp setup` as a child process. iOS
    // cannot exec: the app enrolls in-process through `ztlp_ios_enroll`
    // (same code, `agent::enroll`).
    if cfg!(target_os = "ios") {
        return ControlResponse::err(
            "enroll over the control socket is not available on iOS; the app enrolls in-process",
        );
    }
    let last = crate::agent::peruser::last_checkin();
    // SEC-172 (CR-164): replacement requires BOTH the advisory check-in
    // report AND explicit approval on the request. The unauthenticated
    // network report alone never authorizes `--force`.
    let replace = enroll_replace_approved(last.as_ref().map(|r| r.state.as_str()), cmd);
    if replace {
        info!("enroll: the name server has no record of this device AND the request carries explicit replacement approval — replacing the old identity (backed up to *.bak)");
    }
    let plan = match build_enroll_exec_plan_with(cmd, replace) {
        Ok(p) => p,
        Err(e) => return ControlResponse::err(e),
    };

    // PR #206 review #6: from here on, EVERY early return must remove the
    // staged secret files. `build_enroll_exec_plan_with` already wrote them
    // to disk (0600); leaking them on an error path leaves the enrollment
    // token / relay secret readable in the state dir until something else
    // deletes them. The cleanup runs after the child exits on the success
    // path (below) and on every early-return error path via the guard
    // closure.
    let cleanup_staged_secrets = |plan: &EnrollExecPlan| {
        for (i, arg) in plan.args.iter().enumerate() {
            if (arg == "--token-file" || arg == "--relay-secret-file") && i + 1 < plan.args.len() {
                let p = std::path::Path::new(&plan.args[i + 1]);
                let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if name.starts_with("ztlp-enroll-token-")
                    || name.starts_with("ztlp-enroll-relay-secret-")
                {
                    if let Err(e) = std::fs::remove_file(p) {
                        warn!(
                            "enroll: could not remove staged secret file {}: {e}",
                            p.display()
                        );
                    }
                }
            }
        }
    };

    let exe = match std::env::current_exe() {
        Ok(p) => resolve_enroll_exec_path(&p),
        Err(e) => {
            cleanup_staged_secrets(&plan);
            return ControlResponse::err(format!("cannot resolve own binary path: {}", e));
        }
    };

    info!(
        "enroll requested via control socket: {} (name={:?})",
        exe.display(),
        cmd.name
    );

    let output = tokio::process::Command::new(&exe)
        .args(&plan.args)
        .output()
        .await;

    // SEC-69 (CR-60) / PR #206 review #6: the staged token / relay-secret
    // files held the secrets for the child's lifetime only. Remove them
    // now that the child has exited (success OR failure — a failed setup
    // must not leave the enrollment token readable on disk any longer than
    // necessary).
    cleanup_staged_secrets(&plan);

    match output {
        Ok(out) if out.status.success() => {
            let mut stdout = String::from_utf8_lossy(&out.stdout).into_owned();
            // Enrollment succeeds on a software key too, so say why here:
            // the child's own output is not logged anywhere else.
            for line in software_fallback_lines(&stdout).chain(software_fallback_lines(
                &String::from_utf8_lossy(&out.stderr),
            )) {
                warn!("enroll: {line}");
            }
            // B4(b): `ztlp setup` never runs ca-init, so a daemon enrolled
            // this way came up with TLS disabled (Safari cert warning).
            // Provision the local CA + system trust right here, in the same
            // root process that owns HOME. Best-effort: enrollment itself
            // already succeeded, so a TLS-provisioning failure is reported
            // in `tls_warning` rather than failing the whole command.
            let mut tls_warning: Option<String> = None;
            match crate::agent::config::ztlp_state_dir() {
                home if home != std::path::PathBuf::from(".") => {
                    match build_post_enroll_tls_plan(&home) {
                        Ok(steps) => {
                            for args in steps {
                                info!(
                                    "post-enroll TLS provisioning: {} {}",
                                    exe.display(),
                                    args.join(" ")
                                );
                                match tokio::process::Command::new(&exe)
                                    .args(&args)
                                    .output()
                                    .await
                                {
                                    Ok(o) if o.status.success() => {
                                        stdout.push_str(&String::from_utf8_lossy(&o.stdout));
                                    }
                                    Ok(o) => {
                                        let msg = format!(
                                            "{} failed (exit {}): {}",
                                            args.join(" "),
                                            o.status.code().unwrap_or(-1),
                                            String::from_utf8_lossy(&o.stderr).trim()
                                        );
                                        warn!("post-enroll TLS provisioning: {msg}");
                                        tls_warning = Some(msg);
                                        break;
                                    }
                                    Err(e) => {
                                        let msg =
                                            format!("failed to spawn {}: {e}", args.join(" "));
                                        warn!("post-enroll TLS provisioning: {msg}");
                                        tls_warning = Some(msg);
                                        break;
                                    }
                                }
                            }
                        }
                        Err(e) => tls_warning = Some(e),
                    }
                }
                _ => tls_warning = Some("cannot resolve home directory".to_string()),
            }
            let mut data =
                serde_json::json!({ "output": stdout, "tls_provisioned": tls_warning.is_none() });
            if let Some(w) = tls_warning {
                data["tls_warning"] = serde_json::Value::String(w);
            }
            // ── Windows service: re-run the privileged startup plan (CA
            // trust / NRPT / token ACL) post-enrollment — Phase D plan D3.
            // On first enrollment under the ZtlpAgent service, the CA
            // may not have been minted yet at daemon-start time (D3's
            // daemon-post-bind hook skips InstallCaCertMachine when
            // ca_root_pem_exists == false); once enrollment completes the
            // CA exists and must be trusted + NRPT re-pointed here, in
            // this same LocalSystem process. No-op off Windows, and no-op
            // for a non-service `ztlp.exe agent start` (is_windows_service
            // false — mirrors the daemon-post-bind guard exactly.
            // Best-effort: a malformed `agent.toml` must not wedge the
            // whole enroll reply — the daemon's own startup path is
            // fail-closed; here we just skip the Windows CA/NRPT plan.
            #[cfg(target_os = "windows")]
            if crate::agent::windows_daemon::is_windows_service() {
                if let Ok(cfg) = crate::agent::config::AgentConfig::load() {
                    let inputs = crate::agent::windows_daemon::WindowsStartupInputs {
                        is_service: true,
                        dns_listen: cfg.dns.listen.clone(),
                        ca_root_pem: crate::agent::ca_trust::default_ca_cert_path(),
                        ca_root_pem_exists: crate::agent::ca_trust::default_ca_cert_path().exists(),
                        ca_already_trusted: crate::agent::ca_trust::is_ca_installed(),
                        token_path: crate::agent::config::default_token_path(),
                        zones: cfg.dns.zones.clone(),
                    };
                    for action in crate::agent::windows_daemon::windows_startup_plan(&inputs) {
                        action.execute();
                    }
                } else {
                    tracing::warn!("agent.toml unparseable; skipping Windows CA/NRPT plan");
                }
            }
            ControlResponse::ok(data)
        }
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
            let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
            let full = if stderr.trim().is_empty() {
                stdout
            } else {
                stderr
            };
            // A failed setup may have written identity.json before NS said
            // no. Leave it and the next Enroll is refused with "already
            // enrolled" (live wedge 2026-09-20). Remove the orphan; a
            // complete enrollment is never touched.
            let home = crate::agent::config::ztlp_state_dir();
            if home != std::path::PathBuf::from(".") {
                let idp = home.join(".ztlp").join("identity.json");
                crate::agent::daemon::remove_orphan_identity(&idp);
            }
            ControlResponse::err(format!(
                "enrollment failed (exit {}): {}",
                out.status.code().unwrap_or(-1),
                summarize_setup_failure(&full)
            ))
        }
        Err(e) => ControlResponse::err(format!("failed to spawn ztlp setup: {}", e)),
    }
}

/// The wizard prints a banner + progress before the actual failure line, and
/// the GUI shows the first ~200 chars — so users saw "ZTLP Setup Wizard …
/// Token valid …" and never the reason (live, 2026-09-20). Put the LAST
/// `error:`-ish line first, then the full transcript for the log.
pub fn summarize_setup_failure(transcript: &str) -> String {
    let strip_ansi = |s: &str| -> String {
        let mut out = String::with_capacity(s.len());
        let mut chars = s.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '\u{1b}' {
                // skip until a letter terminates the CSI sequence
                for d in chars.by_ref() {
                    if d.is_ascii_alphabetic() {
                        break;
                    }
                }
            } else {
                out.push(c);
            }
        }
        out
    };
    let clean = strip_ansi(transcript);
    let reason = clean
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| {
            let low = l.to_ascii_lowercase();
            low.starts_with("error") || low.contains("failed") || low.starts_with("✗")
        })
        .or_else(|| clean.lines().rev().map(str::trim).find(|l| !l.is_empty()))
        .unwrap_or("")
        .to_string();
    if reason.is_empty() {
        clean
    } else {
        format!("{}\n\n--- full output ---\n{}", reason, clean)
    }
}

#[cfg(test)]
mod setup_failure_summary_tests {
    use super::summarize_setup_failure;

    #[test]
    fn puts_the_real_error_line_first() {
        let t = "┌──┐\n│ ZTLP Setup Wizard │\n└──┘\n\u{1b}[32m✓\u{1b}[0m Token valid\n  Zone: defcon.ztlp\n  → Registering with namespace server...\n\u{1b}[31merror:\u{1b}[0m enrollment failed: token has been used up (max uses reached)\n";
        let s = summarize_setup_failure(t);
        assert!(
            s.starts_with("error: enrollment failed: token has been used up (max uses reached)"),
            "{s}"
        );
        assert!(s.contains("--- full output ---"));
        assert!(!s.contains('\u{1b}'), "ANSI stripped");
    }

    #[test]
    fn falls_back_to_last_nonempty_line() {
        let s = summarize_setup_failure("banner\nsomething odd\n\n");
        assert!(s.starts_with("something odd"), "{s}");
    }
}

/// B4(b): the argv list (each a `ztlp` subcommand) the daemon runs right
/// after a successful daemon-side enrollment so HTTPS works without any
/// human `sudo`:
///
/// 1. `admin ca-init --zone <zone>` — only when `~/.ztlp/ca/root.key` does
///    not exist yet (ca-init refuses to overwrite an existing CA, so we skip
///    it rather than fail). ca-init also flips `[tls] enabled = true` in
///    agent.toml (see `enable_tls_in_agent_config` in the CLI).
/// 2. `agent install-ca-cert --cert ~/.ztlp/ca/root.pem` — trusts the root
///    in the System keychain / OS store. `--cert` is HOME-independent.
///
/// Pure (no I/O beyond `exists()` checks) so it is unit-testable; zone is
/// read from the config `ztlp setup` just wrote via [`read_zone_from_config`].
pub fn build_post_enroll_tls_plan(home: &std::path::Path) -> Result<Vec<Vec<String>>, String> {
    // macOS: a root LaunchDaemon with no GUI session is REFUSED by
    // SecTrustSettingsSetTrustSettings ("no user interaction was possible" —
    // live, 2026-09-20). The GUI app performs the one trust step with the
    // standard admin prompt (Home row 3 "Trust HTTPS"), so the daemon must
    // not attempt (and fail) it here.
    build_post_enroll_tls_plan_for(
        home,
        cfg!(target_os = "macos"),
        crate::agent::peruser::machine_ca_available(),
    )
}

/// [`build_post_enroll_tls_plan_with`] plus whether the installer-made
/// machine CA is usable (Windows per-user agent).
pub fn build_post_enroll_tls_plan_for(
    home: &std::path::Path,
    gui_owns_trust: bool,
    machine_ca_usable: bool,
) -> Result<Vec<Vec<String>>, String> {
    if machine_ca_usable {
        // The installer created the machine CA and trusted it machine-wide;
        // the agent mints from it (peruser::effective_ca_dir) and turns TLS
        // on by itself (peruser::effective_tls_enabled). Nothing to run.
        return Ok(Vec::new());
    }
    build_post_enroll_tls_plan_with(home, gui_owns_trust)
}

/// `gui_owns_trust` = skip the `install-ca-cert` step (macOS).
pub fn build_post_enroll_tls_plan_with(
    home: &std::path::Path,
    gui_owns_trust: bool,
) -> Result<Vec<Vec<String>>, String> {
    let zone = read_zone_from_config(home).ok_or_else(|| {
        "cannot determine zone from ~/.ztlp/config.toml after enrollment".to_string()
    })?;
    let ca_dir = home.join(".ztlp").join("ca");
    let root_pem = ca_dir.join("root.pem");
    let mut steps = Vec::new();
    if !ca_dir.join("root.key").exists() {
        steps.push(vec![
            "admin".to_string(),
            "ca-init".to_string(),
            "--zone".to_string(),
            zone,
        ]);
    }
    if !gui_owns_trust {
        steps.push(vec![
            "agent".to_string(),
            "install-ca-cert".to_string(),
            "--cert".to_string(),
            root_pem.to_string_lossy().into_owned(),
        ]);
    }
    Ok(steps)
}

/// Read the enrolled zone name from whichever ZTLP config file exists on
/// disk, checking both known shapes.
///
/// - `~/.ztlp/config.toml` (written by `ztlp setup --token ...`, the exact
///   path the desktop app's own enroll flow uses): flat `zone = "..."` key.
/// - `~/.ztlp/agent.toml` (the older/manual agent-config shape): `zones =
///   [...]` under a `[dns]` section — the first entry is used.
///
/// Returns `None` if neither file exists or neither yields a zone.
/// The process-spawning part of `setup_status`. Runs on a blocking thread
/// via [`SetupProbeCache`]; never call it from an async context directly.
fn run_setup_probes(zone: &str, ca_root: &std::path::Path) -> SetupProbes {
    // Windows-only: cert in machine root + NRPT rule present.
    #[cfg(target_os = "windows")]
    let (ca_installed_system_trust, dns_configured) = {
        // Probe the SAME root setup_status reports (the machine CA on the
        // per-user model), not the per-user default path.
        let ca = Some(crate::agent::ca_trust::is_ca_installed_at(ca_root));
        let dns = if !zone.is_empty() {
            let api = crate::agent::dns_setup_windows::default_nrpt_api();
            match api.list_rules() {
                Ok(rules) => Some(rules.iter().any(|r| {
                    // The rule must target this zone AND carry a usable
                    // NameServers list: Windows NRPT silently stores an
                    // EMPTY list when handed a host:port string (real bug,
                    // 2026-08-30, DESKTOP-CBSQDNE — Chrome got
                    // DNS_PROBE_FINISHED_NXDOMAIN because the rule
                    // "existed" but pointed nowhere). A rule with no usable
                    // server must count as NOT configured so the wizard
                    // re-runs dns-setup instead of showing a false green
                    // checkmark.
                    r.namespace
                        .trim_start_matches('.')
                        .eq_ignore_ascii_case(zone)
                        && !r.name_servers.is_empty()
                        && r.name_servers.iter().all(|s| !s.contains(':'))
                })),
                Err(_) => Some(false),
            }
        } else {
            Some(false)
        };
        (ca, dns)
    };
    #[cfg(not(target_os = "windows"))]
    let (ca_installed_system_trust, dns_configured) = {
        // Trust of the root the agent actually mints from (machine CA on
        // the per-user model) — see cmd_setup_status.
        let ca = Some(crate::agent::ca_trust::is_ca_installed_at(ca_root));
        let dns = if !zone.is_empty() {
            Some(crate::agent::dns_setup::is_dns_configured())
        } else {
            Some(false)
        };
        (ca, dns)
    };

    let token_path = crate::agent::config::default_token_path();
    // PR #112 review fix: windows_daemon::token_shared_with_gui is compiled
    // on Windows and on non-macOS only, so calling it unconditionally broke
    // the macOS build (E0425). Pick the platform's own implementation.
    #[cfg(target_os = "macos")]
    let token_shared_with_gui = crate::agent::macos_daemon::token_shared_with_gui(&token_path);
    #[cfg(not(target_os = "macos"))]
    let token_shared_with_gui = crate::agent::windows_daemon::token_shared_with_gui(&token_path);

    SetupProbes {
        ca_installed_system_trust,
        dns_configured,
        token_shared_with_gui,
    }
}

fn read_zone_from_config(home: &std::path::Path) -> Option<String> {
    let ztlp_dir = home.join(".ztlp");

    if let Ok(text) = std::fs::read_to_string(ztlp_dir.join("config.toml")) {
        let flat_zone = text
            .lines()
            .find(|l| l.trim_start().starts_with("zone "))
            .or_else(|| text.lines().find(|l| l.trim_start().starts_with("zone=")))
            .and_then(|l| l.split('"').nth(1))
            .map(|s| s.to_string());
        if let Some(z) = flat_zone {
            return Some(z);
        }
    }

    if let Ok(text) = std::fs::read_to_string(ztlp_dir.join("agent.toml")) {
        let dns_zone = text
            .lines()
            .find(|l| l.trim_start().starts_with("zones"))
            .and_then(|l| l.split('"').nth(1))
            .map(|s| s.to_string());
        if let Some(z) = dns_zone {
            return Some(z);
        }
    }

    None
}

/// Compute the wizard's setup status.
///
/// This is a thin observability call: it reads the filesystem and (on
/// Windows) the cert/NRPT stores. It never modifies anything. The UI
/// polls this once per page load and after each button click so the
/// checkmarks update.
///
/// Daemon-running is implicitly `true` (we ARE the daemon answering).
async fn cmd_setup_status(state: &AgentState) -> ControlResponse {
    let home = crate::agent::config::ztlp_state_dir();
    if home == std::path::PathBuf::from(".") {
        return ControlResponse::err("cannot resolve home directory");
    }
    let identity_path = home.join(".ztlp").join("identity.json");
    // Per-user model: the agent mints from the MACHINE CA when it is usable
    // (peruser::effective_ca_dir), so report THAT CA — not the per-user
    // ~/.ztlp/ca, which doesn't exist there. Reporting the per-user path
    // left the HTTPS row on "Setting up certificate…" forever with no
    // Trust HTTPS button, and pointed Trust HTTPS at a missing file.
    let ca_dir = crate::agent::peruser::effective_ca_dir(
        &home.join(".ztlp").join("ca"),
        crate::agent::peruser::machine_ca_dir().as_deref(),
    );
    let ca_root_path = ca_dir.join("root.pem");
    let ca_intermediate_path = ca_dir.join("intermediate.pem");

    // Identity presence: does identity.json exist and parse?
    //
    // Real bug found live on the Windows AI test machine (2026-08-30): this
    // used to ALSO try to read a `"zone"` field directly out of
    // identity.json to decide `identity_enrolled` — but identity.json's
    // real schema (confirmed live, repeatedly) is
    // `{node_id, static_private_key, static_public_key, signing_key_seed}`.
    // There has never been a `zone` field in identity.json; the zone lives
    // in `config.toml` (written by `ztlp setup`, flat `zone = "..."` key)
    // or the older `agent.toml` ([dns] `zones = [...]`). So
    // `identity_enrolled` was ALWAYS false for every real device, which
    // silently blocked the ENTIRE zero-click auto-provisioning chain in
    // app.js's `autoProvision()` (its very first gate is
    // `status.identity_enrolled`) even on a genuinely, successfully
    // enrolled device — confirmed live: Home showed "Active" (a different,
    // correct code path) while CA-init/CA-install/DNS-setup silently never
    // ran, and a real Chrome navigation to the zone hostname failed with
    // ERR_NAME_NOT_RESOLVED because the NRPT rule was never (correctly)
    // installed.
    //
    // MAJ[8] fix: use the envelope-aware identity reader instead of raw JSON
    // parsing, so both encrypted ZTLPID2\0 envelopes AND legacy plaintext JSON
    // are recognized.
    let identity_present = {
        // Try to load as an encrypted identity (handles both envelope and legacy)
        crate::identity::NodeIdentity::load(&identity_path).is_ok()
    };

    let zone = read_zone_from_config(&home).unwrap_or_default();
    let identity_enrolled = identity_present && !zone.is_empty();

    // CA initialized: both root + intermediate PEMs present AND parseable as X.509.
    let ca_initialized = ca_root_path.exists()
        && ca_intermediate_path.exists()
        && std::fs::read_to_string(&ca_root_path)
            .map(|s| s.contains("-----BEGIN CERTIFICATE-----"))
            .unwrap_or(false);

    // The remaining probes spawn processes (certutil / powershell / icacls):
    // slow, and slower still under endpoint security. They run on a
    // blocking thread through the cache (ZT-11) so this handler, and every
    // other control command, answers in microseconds between refreshes.
    let zone_for_probe = zone.clone();
    let root_for_probe = ca_root_path.clone();
    let probes = state
        .setup_probes
        .get_or_probe(&zone, Instant::now(), move || {
            run_setup_probes(&zone_for_probe, &root_for_probe)
        })
        .await;
    let ca_installed_system_trust = probes.ca_installed_system_trust;
    let dns_configured = probes.dns_configured;
    let token_shared_with_gui = probes.token_shared_with_gui;

    let status = SetupStatus {
        identity_present,
        identity_enrolled,
        ca_initialized,
        ca_installed_system_trust,
        dns_configured,
        daemon_running: true,
        zone,
        ca_root_pem_path: ca_root_path.display().to_string(),
        identity_path: identity_path.display().to_string(),
        token_shared_with_gui,
    };

    ControlResponse::ok(serde_json::to_value(status).unwrap_or_default())
}

// ─── Client side (for CLI commands) ─────────────────────────────────────────

/// Send a command to the running agent and return the response.
pub async fn send_command(
    ipc_addr: &str,
    command: &ControlCommand,
) -> Result<ControlResponse, Box<dyn std::error::Error + Send + Sync>> {
    let stream = tokio::net::TcpStream::connect(ipc_addr)
        .await
        .map_err(|e| {
            format!(
                "cannot connect to agent ({}): {}\n\
             Is the agent running? Start it with: ztlp agent start",
                ipc_addr, e
            )
        })?;

    let (reader, mut writer) = stream.into_split();

    let json = serde_json::to_string(command)?;
    writer.write_all(json.as_bytes()).await?;
    writer.write_all(b"\n").await?;

    let mut buf_reader = BufReader::new(reader);
    let mut line = String::new();
    buf_reader.read_line(&mut line).await?;

    let response: ControlResponse = serde_json::from_str(&line)?;
    Ok(response)
}

pub fn default_ipc_address() -> String {
    "127.100.255.1:4433".to_string()
}

/// Get the default PID file path.
pub fn default_pid_path() -> PathBuf {
    let home = crate::agent::config::ztlp_state_dir();
    if home == PathBuf::from(".") {
        return PathBuf::from("/tmp/ztlp-agent.pid");
    }
    home.join(".ztlp").join("agent.pid")
}

/// Write the PID file.
pub fn write_pid_file(path: &Path) -> Result<(), std::io::Error> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, std::process::id().to_string())
}

/// Read the PID from a PID file.
pub fn read_pid_file(path: &Path) -> Option<u32> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse().ok())
}

/// Remove the PID file.
pub fn remove_pid_file(path: &Path) {
    std::fs::remove_file(path).ok();
}

/// Check if a process is running by PID.
#[allow(unsafe_code)]
pub fn is_process_running(pid: u32) -> bool {
    // On Unix, sending signal 0 checks if process exists without affecting it.
    #[cfg(unix)]
    {
        // SAFETY: kill(pid, 0) performs no action on the target process —
        // it only checks for existence and permission. The pid is a valid u32
        // cast to pid_t, and signal 0 is explicitly defined as a no-op probe
        // by POSIX (IEEE Std 1003.1-2017, kill(2)).
        unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
    }
    #[cfg(windows)]
    {
        // v0.36 fix: this used to be hardcoded `false` on every non-Unix
        // target, which silently disabled `ztlp agent start`'s
        // "already running" duplicate-start guard on Windows — the
        // platform the desktop app actually ships on. Shell out to
        // `tasklist /FI "PID eq N"` (no extra crate/dependency needed) and
        // check whether that PID is actually listed in the output.
        let output = std::process::Command::new("tasklist")
            .args(["/FI", &format!("PID eq {}", pid), "/NH", "/FO", "CSV"])
            .output();
        match output {
            Ok(out) if out.status.success() => {
                let stdout = String::from_utf8_lossy(&out.stdout);
                tasklist_output_contains_pid(&stdout, pid)
            }
            _ => false,
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        false
    }
}

/// Pure parsing core of the Windows liveness check: does `tasklist`'s
/// stdout actually list `pid`? Separated from the `Command::new("tasklist")`
/// call so this logic is unit-testable without a live Windows process.
///
/// Uses `/FO CSV` output (`"ztlp.exe","12345","Console","1","18,432 K"`) and
/// checks the quoted PID field exactly — a naive substring search on the raw
/// table output would let PID 123 false-positive-match a row for PID 12345.
#[cfg_attr(not(windows), allow(dead_code))]
fn tasklist_output_contains_pid(output: &str, pid: u32) -> bool {
    let pid_str = pid.to_string();
    output.lines().any(|line| {
        line.split(',')
            .nth(1)
            .map(|field| field.trim().trim_matches('"') == pid_str)
            .unwrap_or(false)
    })
}

/// Extract the Image Name field (field 0) from a `tasklist /FO CSV` line.
///
/// `tasklist /NH /FO CSV` emits `"ztlp-desktop.exe","6404","Console","1","18,432 K"`.
/// Field 0 is the image name, always quoted. Returns `None` for a blank line
/// or one with no second comma (a header-less `/NH` table that somehow came
/// back non-CSV, or an empty result). Pure — unit-testable without a
/// Windows process.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn tasklist_row_image_name(line: &str) -> Option<&str> {
    let field = line.split(',').next()?;
    // The image name is field 0. A CSV line always has the field followed by
    // a comma (there is at least a PID column after it).
    if !line.contains(',') {
        return None;
    }
    let trimmed = field.trim().trim_matches('"');
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

/// Is this Windows image name one of our own ZTLP agent binaries?
///
/// On Windows the agent ships as `ztlp.exe` (installed service/agent) or
/// `ztlp-desktop.exe` (the desktop app's per-user agent, started by the UI).
/// Any other image name means the PID in `agent.pid` was recycled by the OS
/// to an unrelated process (the live bug observed on RommelPCAsusTUF, where
/// the stale PID had been taken by `MsMpEng.exe`). Pure decision core.
pub(crate) fn image_name_is_ztlp(image_name: &str) -> bool {
    // Case-insensitive on Windows; trim a trailing ".exe" if present so both
    // `ztlp` and `ztlp.exe` (and the desktop variant) are recognised.
    let base = image_name.to_ascii_lowercase();
    let base = base.trim_end_matches(".exe");
    base == "ztlp" || base == "ztlp-desktop"
}

/// Look up the image name of a live PID on Windows via `tasklist`.
///
/// Returns `Some(image_name)` when the PID is present in `tasklist` output,
/// `None` when the PID is not listed (process exited) or we are not on
/// Windows (callers fall back to plain liveness). Uses the same
/// `tasklist /FI "PID eq N"` invocation as [`is_process_running`].
#[cfg(windows)]
pub(crate) fn tasklist_image_name_for_pid(pid: u32) -> Option<String> {
    let output = std::process::Command::new("tasklist")
        .args(["/FI", &format!("PID eq {}", pid), "/NH", "/FO", "CSV"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout
        .lines()
        .find_map(|line| tasklist_row_image_name(line).map(|s| s.to_string()))
}

/// `None` on non-Windows so the pure core stays usable in unit tests, and
/// the Windows binary-name check simply is not applied there.
#[cfg(not(windows))]
pub(crate) fn tasklist_image_name_for_pid(_pid: u32) -> Option<String> {
    None
}

/// Get the PID of the running agent, if any — with recycled-PID self-heal.
///
/// Reads the PID file and confirms the PID is alive (see
/// [`is_process_running`]). On Windows it additionally verifies that the
/// live process is actually a ZTLP binary (`ztlp` / `ztlp-desktop`): if the
/// OS recycled the recorded PID to an unrelated program, the PID file is
/// stale and is removed so the next start proceeds instead of permanently
/// bailing out with "Agent already running (PID …)". This is the fix for the
/// live wedge observed on RommelPCAsusTUF, where a stale `agent.pid` held a
/// PID that had been reassigned to `MsMpEng.exe` (Windows Defender).
///
/// Non-Windows platforms have no `tasklist` identity check, so behaviour is
/// identical to a plain liveness read (a recycled PID on Unix would be caught
/// by the signal-0 probe only if the slot is genuinely free; the file is
/// cleared in that case too, for consistency).
pub fn get_agent_pid() -> Option<u32> {
    let pid_path = default_pid_path();
    let pid = read_pid_file(&pid_path)?;
    if !is_process_running(pid) {
        // Slot is free: clear the stale file and report no agent.
        remove_pid_file(&pid_path);
        return None;
    }
    // The PID is alive. On Windows, prove it is one of ours before trusting it.
    if let Some(image) = tasklist_image_name_for_pid(pid) {
        if image_name_is_ztlp(&image) {
            return Some(pid);
        }
        // Alive but NOT a ZTLP binary → the PID was recycled. Clear the
        // stale file so a fresh agent can start, and report no agent.
        remove_pid_file(&pid_path);
        return None;
    }
    // No identity signal (non-Windows, or `tasklist` unavailable): trust the
    // liveness probe — the historical behaviour.
    Some(pid)
}

/// Test-only helpers exposed for integration tests in `tests/`.
///
/// These aren't gated on `#[cfg(test)]` because `cfg(test)` only fires
/// for the crate's own unit-test pass, not for downstream integration
/// tests. `#[doc(hidden)]` keeps them out of the public docs surface,
/// and they construct no resources beyond a tiny in-memory VIP pool +
/// an empty tunnel pool + a broadcast channel — cheap to ship even in
/// release builds and not exercised by production code paths.
#[doc(hidden)]
impl AgentState {
    /// Test-only: build an `AgentState` with auth enabled.
    ///
    /// Uses a minimal in-memory DNS resolver state (a /30 VIP pool with
    /// no domain mappings) and an empty 1-slot tunnel pool. Sufficient
    /// for the `status` command and the auth gate; not suitable for
    /// commands that exercise tunnel-pool or DNS-resolver behavior.
    pub fn test_with_token(token: Arc<String>) -> Self {
        Self::test_state(Some(token))
    }

    /// Test-only: build an `AgentState` with no token configured
    /// (legacy/unauthenticated mode).
    pub fn test_without_token() -> Self {
        Self::test_state(None)
    }

    fn test_state(expected_token: Option<Arc<String>>) -> Self {
        let vip_pool = super::vip_pool::VipPool::new("127.200.0.0/30")
            .expect("test VIP pool /30 must construct");
        let dns_state = Arc::new(Mutex::new(DnsResolverState {
            vip_pool,
            domain_mapper: super::domain_map::DomainMapper::empty(),
            ns_server: "127.0.0.53:53".to_string(),
            upstream_dns: "1.1.1.1:53".to_string(),
            vip_state_path: None,
            health_vip: super::peruser::HEALTH_VIP,
            single: None,
        }));
        let tunnel_pool = Arc::new(Mutex::new(super::tunnel_pool::TunnelPool::new(1)));
        let (shutdown_tx, _) = tokio::sync::broadcast::channel::<()>(1);
        Self {
            dns_state,
            tunnel_pool,
            start_time: Instant::now(),
            dns_listen: "127.0.0.53:53".to_string(),
            shutdown_tx,
            expected_token: Arc::new(Mutex::new(expected_token)),
            setup_probes: Arc::new(SetupProbeCache::new()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── resolve_enroll_exec_path() (D5 live-test fix, 2026-09-21) ───────
    //
    // Real bug found live on 10.170.3.207: a real `enroll` control command
    // against a freshly-installed, running ZtlpAgent service returned
    // Windows error 1063 ("service process could not connect to the
    // service controller") instead of running `ztlp setup`. Root cause:
    // cmd_enroll re-execs current_exe() unmodified, but current_exe()
    // under the SCM is ztlp-winsvc.exe, which has no CLI subcommands at
    // all — only windows_service::service_dispatcher::start().

    #[test]
    fn resolve_enroll_exec_path_redirects_winsvc_to_sibling_ztlp_exe() {
        // Forward slashes, not backslashes: std::path::Path only treats
        // the OS's native separator specially, and this test must run
        // (and mean something) on Linux CI too, not just real Windows.
        // Windows itself accepts forward slashes identically, so this
        // exercises the exact same component-splitting logic that runs
        // against a real `C:\...\ztlp-winsvc.exe` in production.
        let winsvc = std::path::Path::new("C:/Users/trs/AppData/Local/ZTLP/ztlp-winsvc.exe");
        assert_eq!(
            resolve_enroll_exec_path(winsvc),
            std::path::PathBuf::from("C:/Users/trs/AppData/Local/ZTLP/ztlp.exe")
        );
    }

    #[test]
    fn resolve_enroll_exec_path_is_case_insensitive_on_stem() {
        // Defensive: Windows filesystems are case-insensitive, and we
        // shouldn't silently fail this redirect just because something
        // upstream normalized the case differently.
        let winsvc = std::path::Path::new("C:/ZTLP/ZTLP-WinSvc.exe");
        assert_eq!(
            resolve_enroll_exec_path(winsvc),
            std::path::PathBuf::from("C:/ZTLP/ztlp.exe")
        );
    }

    #[test]
    fn resolve_enroll_exec_path_leaves_non_winsvc_binaries_unchanged() {
        // The CLI's own foreground `ztlp agent start` — current_exe() IS
        // already the right binary to re-exec, must not be redirected.
        let cli = std::path::Path::new("C:/Users/trs/AppData/Local/ZTLP/ztlp.exe");
        assert_eq!(resolve_enroll_exec_path(cli), cli.to_path_buf());
    }

    #[test]
    fn resolve_enroll_exec_path_leaves_unix_daemon_binaries_unchanged() {
        // Linux/macOS: the daemon binary IS ztlp (or ztlp-node); there is
        // no winsvc concept on those platforms at all.
        let unix = std::path::Path::new("/usr/local/bin/ztlp");
        assert_eq!(resolve_enroll_exec_path(unix), unix.to_path_buf());
    }

    #[test]
    fn resolve_enroll_exec_path_handles_extensionless_winsvc() {
        // Hypothetical/defensive: an extensionless build (e.g. renamed by
        // an installer) should still redirect to an extensionless sibling,
        // not silently produce a wrong path with a stray leftover
        // extension inherited from the wrong source.
        let winsvc = std::path::Path::new("/opt/ztlp/ztlp-winsvc");
        assert_eq!(
            resolve_enroll_exec_path(winsvc),
            std::path::PathBuf::from("/opt/ztlp/ztlp")
        );
    }

    #[test]
    fn resolve_enroll_exec_path_falls_back_to_bare_name_with_no_parent_dir() {
        let winsvc = std::path::Path::new("ztlp-winsvc.exe");
        assert_eq!(
            resolve_enroll_exec_path(winsvc),
            std::path::PathBuf::from("ztlp.exe")
        );
    }

    // ── read_zone_from_config (2026-08-30) ─────────────────────────────
    //
    // Real bug found live on the Windows AI test machine: `cmd_setup_status`
    // used to read a `"zone"` field directly out of identity.json to decide
    // `identity_enrolled` -- but identity.json never has a `zone` field
    // (confirmed live, repeatedly: its real schema is
    // {node_id, static_private_key, static_public_key, signing_key_seed}).
    // This silently blocked app.js's ENTIRE auto-provisioning chain
    // (CA-init, CA-install, DNS-setup) on every real device, even ones that
    // had just completed a genuinely successful UI enrollment -- Home
    // showed "Active" (a different, correct code path) while a real Chrome
    // navigation to the zone hostname failed with ERR_NAME_NOT_RESOLVED.

    #[test]
    fn reads_zone_from_config_toml_flat_key() {
        let dir = std::env::temp_dir().join(format!("ztlp-control-test-{}-a", std::process::id()));
        let ztlp_dir = dir.join(".ztlp");
        std::fs::create_dir_all(&ztlp_dir).unwrap();
        std::fs::write(
            ztlp_dir.join("config.toml"),
            "# ZTLP Configuration\nzone = \"demo.spongebob.ztlp\"\nns_server = \"34.221.165.244:24096\"\n",
        )
        .unwrap();

        let zone = read_zone_from_config(&dir);
        assert_eq!(zone.as_deref(), Some("demo.spongebob.ztlp"));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn reads_zone_from_agent_toml_dns_section() {
        let dir = std::env::temp_dir().join(format!("ztlp-control-test-{}-b", std::process::id()));
        let ztlp_dir = dir.join(".ztlp");
        std::fs::create_dir_all(&ztlp_dir).unwrap();
        std::fs::write(
            ztlp_dir.join("agent.toml"),
            "[dns]\nzones = [\"demo.spongebob.ztlp\"]\n",
        )
        .unwrap();

        let zone = read_zone_from_config(&dir);
        assert_eq!(zone.as_deref(), Some("demo.spongebob.ztlp"));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn returns_none_when_no_config_files_exist() {
        let dir = std::env::temp_dir().join(format!("ztlp-control-test-{}-c", std::process::id()));
        // Deliberately do NOT create the directory or any files.
        let zone = read_zone_from_config(&dir);
        assert_eq!(zone, None);
    }

    #[test]
    fn test_control_response_ok() {
        let resp = ControlResponse::ok(serde_json::json!({"test": true}));
        assert!(resp.ok);
        assert!(resp.error.is_none());
        assert!(resp.data.is_some());
    }

    #[test]
    fn test_control_response_err() {
        let resp = ControlResponse::err("something broke");
        assert!(!resp.ok);
        assert_eq!(resp.error, Some("something broke".to_string()));
        assert!(resp.data.is_none());
    }

    #[test]
    fn test_serialize_response() {
        let resp = ControlResponse::ok_empty();
        let json = serde_json::to_string(&resp).unwrap();
        assert_eq!(json, r#"{"ok":true}"#);
    }

    #[test]
    fn test_deserialize_command() {
        let json = r#"{"cmd": "status"}"#;
        let cmd: ControlCommand = serde_json::from_str(json).unwrap();
        assert_eq!(cmd.cmd, "status");
        assert!(cmd.name.is_none());
    }

    #[test]
    fn test_deserialize_command_with_name() {
        let json = r#"{"cmd": "connect", "name": "server.corp.ztlp"}"#;
        let cmd: ControlCommand = serde_json::from_str(json).unwrap();
        assert_eq!(cmd.cmd, "connect");
        assert_eq!(cmd.name, Some("server.corp.ztlp".to_string()));
    }

    #[test]
    fn test_default_ipc_address() {
        let addr = default_ipc_address();
        assert_eq!(addr, "127.100.255.1:4433");
    }

    #[test]
    fn test_default_pid_path() {
        let path = default_pid_path();
        assert!(path.to_string_lossy().contains("agent.pid"));
    }

    // ── Windows liveness check (2026-08-30) ──────────────────────────────
    //
    // `is_process_running` was hardcoded `false` on every non-Unix target
    // (`#[cfg(not(unix))] { let _ = pid; false }`), so `ztlp agent start`'s
    // "already running" duplicate-start guard silently never fired on
    // Windows — the platform every desktop-app user actually runs on. The
    // symptom this produced: the desktop app's "Connect" button spawning a
    // SECOND `ztlp agent start` on top of an already-running agent, which
    // then failed to bind its IPC/DNS ports and surfaced as a spurious
    // error banner even though an agent was already up and working fine.
    //
    // `tasklist_output_contains_pid` is the pure, OS-call-free parsing core
    // of the Windows liveness check — it takes `tasklist /FI "PID eq N"`'s
    // stdout and decides whether that PID is actually listed. Kept
    // separate from the `Command::new("tasklist")` call itself so the
    // matching logic is unit-testable without a live Windows process.

    #[test]
    fn test_tasklist_output_contains_pid_when_present() {
        // Real `tasklist /FI "PID eq N" /NH /FO CSV` output shape.
        let output = "\"ztlp.exe\",\"12345\",\"Console\",\"1\",\"18,432 K\"";
        assert!(tasklist_output_contains_pid(output, 12345));
    }

    #[test]
    fn test_tasklist_output_contains_pid_absent_when_not_found() {
        // tasklist with a /FI filter that matches nothing prints exactly
        // this message instead of a CSV row — must not be misread as a hit.
        let output = "INFO: No tasks are running which match the specified criteria.";
        assert!(!tasklist_output_contains_pid(output, 12345));
    }

    #[test]
    fn test_tasklist_output_contains_pid_does_not_false_positive_on_substring() {
        // PID 123 must not match a row for PID 12345 (naive substring
        // search on the raw output would get this wrong).
        let output = "\"ztlp.exe\",\"12345\",\"Console\",\"1\",\"18,432 K\"";
        assert!(!tasklist_output_contains_pid(output, 123));
    }

    #[test]
    fn test_tasklist_output_contains_pid_empty_output() {
        assert!(!tasklist_output_contains_pid("", 12345));
    }

    // ── Recycled-PID self-heal: pure cores ──────────────────────────────
    //
    // `tasklist_row_image_name` + `image_name_is_ztlp` are the OS-call-free
    // decision cores of `get_agent_pid`'s identity check. They let the unit
    // tests prove the self-heal decision without a live Windows process.

    #[test]
    fn tasklist_row_image_name_extracts_first_field() {
        // Real `tasklist /NH /FO CSV` row shape.
        assert_eq!(
            tasklist_row_image_name("\"ztlp-desktop.exe\",\"6404\",\"Console\",\"1\",\"18,432 K\""),
            Some("ztlp-desktop.exe")
        );
        assert_eq!(
            tasklist_row_image_name("\"MsMpEng.exe\",\"6404\",\"Console\",\"1\",\"12,000 K\""),
            Some("MsMpEng.exe")
        );
    }

    #[test]
    fn tasklist_row_image_name_rejects_non_csv_and_blank() {
        // A bare word with no comma is not a usable CSV row.
        assert_eq!(tasklist_row_image_name("INFO: No tasks are running"), None);
        // Empty image-name field (no content before the comma) is unusable.
        assert_eq!(tasklist_row_image_name(",6404,Console",), None);
        assert_eq!(tasklist_row_image_name(""), None);
    }

    #[test]
    fn image_name_is_ztlp_true_for_agent_binaries() {
        assert!(image_name_is_ztlp("ztlp.exe"));
        assert!(image_name_is_ztlp("ztlp-desktop.exe"));
        assert!(image_name_is_ztlp("ztlp"));
        assert!(image_name_is_ztlp("ZTLP-Desktop.EXE"), "case-insensitive");
    }

    #[test]
    fn image_name_is_ztlp_false_for_unrelated_processes() {
        // The exact binary that stole the recycled PID on RommelPCAsusTUF.
        assert!(!image_name_is_ztlp("MsMpEng.exe"));
        assert!(!image_name_is_ztlp("explorer.exe"));
        assert!(!image_name_is_ztlp("svchost.exe"));
        // Substring must not count: "ztlp-notours" is not "ztlp".
        assert!(!image_name_is_ztlp("ztlp-notours.exe"));
    }

    // ── Task 6a: daemon-owned enroll (build_enroll_exec_plan) ────────────
    //
    // Pure argv-builder tests — no subprocess spawned. Mirrors `ztlp setup`'s
    // real flag names exactly so a human debugging a failed enroll can copy
    // the logged argv straight into a terminal.
    //
    // SEC-69 (CR-60): the token and relay secret are no longer argv values.
    // `build_enroll_exec_plan` writes them to 0600 files under the state dir
    // and passes `--token-file` / `--relay-secret-file`. These tests pin the
    // NEW shape (flag + staged path) and assert the secret NEVER appears in
    // argv.

    fn cmd(
        enrollment_uri: Option<&str>,
        name: Option<&str>,
        relay_secret: Option<&str>,
    ) -> ControlCommand {
        ControlCommand {
            cmd: "enroll".to_string(),
            name: name.map(String::from),
            token: None,
            enrollment_uri: enrollment_uri.map(String::from),
            relay_secret: relay_secret.map(String::from),
            relay: None,
            replace_identity: None,
        }
    }

    /// SEC-69: serialize enroll-plan tests so they don't race each other or
    /// the live daemon over `ZTLP_HOME` (the builder writes staged secret
    /// files into the state dir).
    static ENROLL_PLAN_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Run `f` with `ZTLP_HOME` pointed at a fresh temp dir, returning the
    /// dir so the caller can inspect the staged files. Restores the previous
    /// `ZTLP_HOME` afterwards (best-effort; the process is short-lived).
    fn with_fake_state_dir<T>(f: impl FnOnce(&std::path::Path) -> T) -> T {
        let _guard = ENROLL_PLAN_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!(
            "ztlp-sec69-state-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let prev = std::env::var("ZTLP_HOME").ok();
        std::env::set_var("ZTLP_HOME", &dir);
        let out = f(&dir);
        match prev {
            Some(v) => std::env::set_var("ZTLP_HOME", v),
            None => std::env::remove_var("ZTLP_HOME"),
        }
        let _ = std::fs::remove_dir_all(&dir);
        out
    }

    /// SEC-69: assert `secret` does not appear anywhere in `args`.
    fn assert_secret_not_in_argv(args: &[String], secret: &str) {
        assert!(
            !args.iter().any(|a| a == secret || a.contains(secret)),
            "secret {secret:?} must never ride on argv; got {args:?}"
        );
    }

    #[test]
    fn enroll_plan_passes_relay_override_when_present() {
        with_fake_state_dir(|_dir| {
            let mut c = cmd(Some("ztlp://enroll/abc"), None, None);
            c.relay = Some(" 44.230.7.100:23095 ".into());
            let plan = build_enroll_exec_plan(&c).unwrap();
            let i = plan
                .args
                .iter()
                .position(|a| a == "--relay")
                .expect("--relay present");
            assert_eq!(plan.args[i + 1], "44.230.7.100:23095");
        });
    }

    #[test]
    fn enroll_plan_omits_blank_relay_override() {
        with_fake_state_dir(|_dir| {
            let mut c = cmd(Some("ztlp://enroll/abc"), None, None);
            c.relay = Some("  ".into());
            let plan = build_enroll_exec_plan(&c).unwrap();
            assert!(!plan.args.iter().any(|a| a == "--relay"));
        });
    }

    #[test]
    fn enroll_plan_requires_enrollment_uri() {
        with_fake_state_dir(|_dir| {
            // Re-enroll over a dead identity: only a definite NS "unknown /
            // revoked" adds --force (live on the Studio: identity.json existed
            // but the NS had no record, and setup refused "already enrolled").
            assert!(enroll_should_replace_identity(Some("not_registered")));
            assert!(enroll_should_replace_identity(Some("revoked")));
            for keep in [None, Some("ok"), Some("not_renewable"), Some("failed")] {
                assert!(!enroll_should_replace_identity(keep), "{keep:?}");
            }
            let c = cmd(Some("ztlp://enroll/abc123"), None, None);
            assert!(build_enroll_exec_plan_with(&c, true)
                .unwrap()
                .args
                .contains(&"--force".to_string()));
            assert!(!build_enroll_exec_plan_with(&c, false)
                .unwrap()
                .args
                .contains(&"--force".to_string()));
            let err = build_enroll_exec_plan(&cmd(None, None, None)).unwrap_err();
            assert!(err.contains("enrollment_uri"));
        });
    }

    /// SEC-172 (CR-164): an unauthenticated check-in report alone must NOT
    /// authorize identity replacement. `--force` requires BOTH the advisory
    /// NS report AND explicit approval on the enroll request.
    #[test]
    fn sec172_checkin_state_alone_never_authorizes_replacement() {
        with_fake_state_dir(|_dir| {
            // No explicit approval on the request -> no replacement, even
            // when the (unauthenticated) check-in says not_registered.
            let mut c = cmd(Some("ztlp://enroll/abc123"), None, None);
            c.replace_identity = None;
            assert!(!enroll_replace_approved(Some("not_registered"), &c));
            assert!(!enroll_replace_approved(Some("revoked"), &c));

            // Explicit approval + advisory report -> replacement allowed.
            c.replace_identity = Some(true);
            assert!(enroll_replace_approved(Some("not_registered"), &c));
            assert!(enroll_replace_approved(Some("revoked"), &c));

            // Approval without a replacement-worthy advisory state -> still
            // no --force (a healthy device is never silently replaced).
            assert!(!enroll_replace_approved(Some("ok"), &c));
            assert!(!enroll_replace_approved(None, &c));
            assert!(!enroll_replace_approved(Some("failed"), &c));

            // Approval explicitly false -> never.
            c.replace_identity = Some(false);
            assert!(!enroll_replace_approved(Some("revoked"), &c));

            // And the exec plan only carries --force when approved: the
            // command-driven path (build_enroll_exec_plan) never forces.
            let c2 = cmd(Some("ztlp://enroll/abc123"), None, None);
            assert!(!build_enroll_exec_plan(&c2)
                .unwrap()
                .args
                .contains(&"--force".to_string()));
        });
    }

    #[test]
    fn enroll_plan_rejects_blank_enrollment_uri() {
        with_fake_state_dir(|_dir| {
            let err = build_enroll_exec_plan(&cmd(Some("   "), None, None)).unwrap_err();
            assert!(err.contains("enrollment_uri"));
        });
    }

    #[test]
    fn enroll_plan_minimal_uri_only() {
        with_fake_state_dir(|dir| {
            let plan =
                build_enroll_exec_plan(&cmd(Some("ztlp://enroll/abc123"), None, None)).unwrap();
            // SEC-69: token goes to a --token-file, never onto argv.
            assert_eq!(plan.args.len(), 4, "{:?}", plan.args);
            assert_eq!(plan.args[0], "setup");
            assert_eq!(plan.args[1], "--token-file");
            let token_path = std::path::Path::new(&plan.args[2]);
            assert_eq!(plan.args[3], "--yes");
            assert!(
                token_path.starts_with(dir),
                "token file must live under the state dir: {:?}",
                token_path
            );
            assert!(token_path.exists(), "staged token file must exist");
            assert_eq!(
                std::fs::read_to_string(token_path).unwrap(),
                "ztlp://enroll/abc123"
            );
            assert_secret_not_in_argv(&plan.args, "ztlp://enroll/abc123");
        });
    }

    #[test]
    fn enroll_plan_includes_name_when_present() {
        with_fake_state_dir(|_dir| {
            let plan =
                build_enroll_exec_plan(&cmd(Some("ztlp://enroll/abc123"), Some("mac-llm4"), None))
                    .unwrap();
            assert_eq!(plan.args[0], "setup");
            assert_eq!(plan.args[1], "--token-file");
            assert_eq!(plan.args[3], "--yes");
            let i = plan
                .args
                .iter()
                .position(|a| a == "--name")
                .expect("--name present");
            assert_eq!(plan.args[i + 1], "mac-llm4");
            assert_secret_not_in_argv(&plan.args, "ztlp://enroll/abc123");
        });
    }

    #[test]
    fn enroll_plan_includes_relay_secret_when_present() {
        with_fake_state_dir(|dir| {
            let plan =
                build_enroll_exec_plan(&cmd(Some("ztlp://enroll/abc123"), None, Some("deadbeef")))
                    .unwrap();
            assert_eq!(plan.args[1], "--token-file");
            // SEC-69: relay secret goes to a --relay-secret-file, never argv.
            let i = plan
                .args
                .iter()
                .position(|a| a == "--relay-secret-file")
                .expect("--relay-secret-file present");
            let secret_path = std::path::Path::new(&plan.args[i + 1]);
            assert!(
                secret_path.starts_with(dir),
                "secret file must live under the state dir: {:?}",
                secret_path
            );
            assert_eq!(std::fs::read_to_string(secret_path).unwrap(), "deadbeef");
            assert_secret_not_in_argv(&plan.args, "deadbeef");
            assert_secret_not_in_argv(&plan.args, "ztlp://enroll/abc123");
        });
    }

    #[test]
    fn enroll_plan_includes_name_and_relay_secret_together() {
        with_fake_state_dir(|dir| {
            let plan = build_enroll_exec_plan(&cmd(
                Some("ztlp://enroll/abc123"),
                Some("mac-llm4"),
                Some("deadbeef"),
            ))
            .unwrap();
            assert_eq!(plan.args[1], "--token-file");
            let ni = plan
                .args
                .iter()
                .position(|a| a == "--name")
                .expect("--name present");
            assert_eq!(plan.args[ni + 1], "mac-llm4");
            let si = plan
                .args
                .iter()
                .position(|a| a == "--relay-secret-file")
                .expect("--relay-secret-file present");
            assert_eq!(
                std::fs::read_to_string(&plan.args[si + 1]).unwrap(),
                "deadbeef"
            );
            assert_secret_not_in_argv(&plan.args, "deadbeef");
            assert_secret_not_in_argv(&plan.args, "ztlp://enroll/abc123");
            let _ = dir;
        });
    }

    #[test]
    fn enroll_plan_ignores_blank_name_and_relay_secret() {
        with_fake_state_dir(|_dir| {
            let plan =
                build_enroll_exec_plan(&cmd(Some("ztlp://enroll/abc123"), Some("  "), Some("")))
                    .unwrap();
            assert_eq!(plan.args.len(), 4, "{:?}", plan.args);
            assert_eq!(plan.args[1], "--token-file");
            assert_eq!(plan.args[3], "--yes");
            // Blank name/secret add no extra flags.
            assert!(!plan.args.iter().any(|a| a == "--name"));
            assert!(!plan
                .args
                .iter()
                .any(|a| a == "--relay-secret-file" || a == "--relay-secret"));
            assert_secret_not_in_argv(&plan.args, "ztlp://enroll/abc123");
        });
    }

    /// SEC-69 (CR-60): the staged secret file must be 0600 on Unix so no
    /// other local user can read the token while the child setup runs.
    #[cfg(unix)]
    #[test]
    fn enroll_plan_staged_token_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        with_fake_state_dir(|_dir| {
            let plan =
                build_enroll_exec_plan(&cmd(Some("ztlp://enroll/abc123"), None, Some("deadbeef")))
                    .unwrap();
            let token_path = std::path::Path::new(&plan.args[2]);
            let mode = std::fs::metadata(token_path).unwrap().permissions().mode();
            assert_eq!(
                mode & 0o777,
                0o600,
                "staged token must be 0600, got {:o}",
                mode & 0o777
            );
            let si = plan
                .args
                .iter()
                .position(|a| a == "--relay-secret-file")
                .unwrap();
            let secret_path = std::path::Path::new(&plan.args[si + 1]);
            let mode = std::fs::metadata(secret_path).unwrap().permissions().mode();
            assert_eq!(
                mode & 0o777,
                0o600,
                "staged relay secret must be 0600, got {:o}",
                mode & 0o777
            );
        });
    }

    #[test]
    fn enroll_command_deserializes_full_shape() {
        let json = r#"{"cmd":"enroll","enrollment_uri":"ztlp://enroll/abc","name":"mac-llm4","relay_secret":"deadbeef","token":"bearer-xyz"}"#;
        let cmd: ControlCommand = serde_json::from_str(json).unwrap();
        assert_eq!(cmd.cmd, "enroll");
        assert_eq!(cmd.enrollment_uri.as_deref(), Some("ztlp://enroll/abc"));
        assert_eq!(cmd.name.as_deref(), Some("mac-llm4"));
        assert_eq!(cmd.relay_secret.as_deref(), Some("deadbeef"));
        assert_eq!(cmd.token.as_deref(), Some("bearer-xyz"));
    }

    // ── B4(b): post-enroll TLS provisioning plan ─────────────────────────
    //
    // HANDOFF-2026-09-20 B4 second gap: `ztlp setup` does not run ca-init,
    // so a daemon enrolled via the control command came up with "TLS:
    // disabled" and Safari warned. The daemon must follow a successful
    // enroll with `admin ca-init --zone <zone>` (idempotent: skipped when
    // ca/root.key exists) and `agent install-ca-cert --cert <root.pem>`.

    fn tmp_home(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("ztlp-tlsplan-{}-{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join(".ztlp")).unwrap();
        d
    }

    #[test]
    fn post_enroll_tls_plan_fresh_home_runs_ca_init_then_install() {
        let home = tmp_home("fresh");
        std::fs::write(home.join(".ztlp/config.toml"), "zone = \"defcon.ztlp\"\n").unwrap();
        let plan = build_post_enroll_tls_plan_with(&home, false).unwrap();
        let root_pem = home
            .join(".ztlp/ca/root.pem")
            .to_string_lossy()
            .into_owned();
        assert_eq!(
            plan,
            vec![
                vec![
                    "admin".to_string(),
                    "ca-init".into(),
                    "--zone".into(),
                    "defcon.ztlp".into()
                ],
                vec![
                    "agent".to_string(),
                    "install-ca-cert".into(),
                    "--cert".into(),
                    root_pem
                ],
            ]
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn post_enroll_tls_plan_skips_ca_init_when_ca_exists() {
        let home = tmp_home("existing");
        std::fs::write(home.join(".ztlp/config.toml"), "zone = \"defcon.ztlp\"\n").unwrap();
        std::fs::create_dir_all(home.join(".ztlp/ca")).unwrap();
        std::fs::write(home.join(".ztlp/ca/root.key"), "k").unwrap();
        std::fs::write(home.join(".ztlp/ca/root.pem"), "p").unwrap();
        let plan = build_post_enroll_tls_plan_with(&home, false).unwrap();
        assert_eq!(plan.len(), 1, "{plan:?}");
        assert_eq!(plan[0][1], "install-ca-cert");
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn post_enroll_tls_plan_is_empty_when_the_machine_ca_is_usable() {
        // Windows per-user agent: the installer made + trusted the machine
        // CA; the user's enroll must not create (or try to trust) its own.
        let home = tmp_home("machineca");
        std::fs::write(home.join(".ztlp/config.toml"), "zone = \"defcon.ztlp\"\n").unwrap();
        assert!(build_post_enroll_tls_plan_for(&home, false, true)
            .unwrap()
            .is_empty());
        // without a machine CA the old two-step plan is unchanged
        assert_eq!(
            build_post_enroll_tls_plan_for(&home, false, false)
                .unwrap()
                .len(),
            2
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn freeze_and_thaw_commands_flip_the_flag_and_status_reports_it() {
        let _g = crate::agent::peruser::FREEZE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let before = crate::agent::peruser::set_frozen(false);
        let state = AgentState::test_without_token();
        let r = handle_request_line(&state, r#"{"cmd":"freeze"}"#).await;
        assert!(r.contains("\"ok\":true"), "{r}");
        assert!(crate::agent::peruser::is_frozen());
        let s = handle_request_line(&state, r#"{"cmd":"status"}"#).await;
        assert!(s.contains("\"frozen\":true"), "{s}");
        let r = handle_request_line(&state, r#"{"cmd":"thaw"}"#).await;
        assert!(r.contains("\"ok\":true"), "{r}");
        assert!(!crate::agent::peruser::is_frozen());
        crate::agent::peruser::set_frozen(before);
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn status_reports_last_ns_checkin() {
        let _g = crate::agent::peruser::CHECKIN_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::agent::peruser::record_checkin("ok", "box.trs.ztlp");
        let state = AgentState::test_without_token();
        let s = handle_request_line(&state, r#"{"cmd":"status"}"#).await;
        let v: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert_eq!(v["data"]["ns_checkin"]["state"], "ok", "{s}");
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn standby_accepts_freeze_and_thaw() {
        let _g = crate::agent::peruser::FREEZE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let before = crate::agent::peruser::set_frozen(false);
        let (r, stop) = handle_standby_request_line("t", r#"{"cmd":"freeze","token":"t"}"#).await;
        assert!(r.contains("\"ok\":true") && !stop, "{r}");
        let (r, _) = handle_standby_request_line("t", r#"{"cmd":"thaw","token":"t"}"#).await;
        assert!(r.contains("\"ok\":true"), "{r}");
        crate::agent::peruser::set_frozen(before);
    }

    #[test]
    fn post_enroll_tls_plan_macos_leaves_trust_to_the_gui() {
        // Option B: the daemon inits the CA but never calls install-ca-cert
        // on macOS (it cannot write trust settings unattended).
        let home = tmp_home("macgui");
        std::fs::write(home.join(".ztlp/config.toml"), "zone = \"defcon.ztlp\"\n").unwrap();
        let plan = build_post_enroll_tls_plan_with(&home, true).unwrap();
        assert_eq!(plan.len(), 1, "{plan:?}");
        assert_eq!(plan[0][1], "ca-init");
        // and with an existing CA there is nothing at all left to run
        std::fs::create_dir_all(home.join(".ztlp/ca")).unwrap();
        std::fs::write(home.join(".ztlp/ca/root.key"), "k").unwrap();
        assert!(build_post_enroll_tls_plan_with(&home, true)
            .unwrap()
            .is_empty());
        // the cfg-dispatching wrapper agrees with the current OS
        let via_wrapper = build_post_enroll_tls_plan(&home).unwrap();
        assert_eq!(via_wrapper.is_empty(), cfg!(target_os = "macos"));
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn post_enroll_tls_plan_errors_without_zone() {
        let home = tmp_home("nozone");
        // Hermetic: no machine CA (the wrapper short-circuits to Ok(empty)
        // on any host that has a usable machine CA, e.g. a dev Mac).
        let err =
            build_post_enroll_tls_plan_for(&home, cfg!(target_os = "macos"), false).unwrap_err();
        assert!(err.contains("zone"), "{err}");
        let _ = std::fs::remove_dir_all(&home);
    }

    // ── ZT-11: setup_status must not block the control plane (2026-10-11) ──
    //
    // Live on TRSWCRM2: the desktop app sat at "ZTLP (Not Responding)" with
    // the Setup page claiming "ZTLP agent is not running" while the agent
    // was fine and answering TCP in 6 ms. `setup_status` shells out
    // (powershell for NRPT, certutil for the trust store, icacls for the
    // token ACL): ~0.9 s on a quiet box, and far more under ThreatLocker /
    // Defender inspecting every spawned process. Two things went wrong:
    //
    //  1. The spawns ran INSIDE the async control handler, so every other
    //     control command queued behind them.
    //  2. The desktop asks every 2 s and gives up after 5 s, so a slow
    //     answer is painted as "agent not running".
    //
    // Fix: the slow probes run on a blocking thread and the result is
    // cached for a few seconds, so polls are answered in microseconds.
    mod status_relay {
        use super::super::first_relay;
        use crate::agent::config::AgentConfig;

        #[test]
        fn first_relay_from_array() {
            let cfg: AgentConfig =
                toml::from_str("[tunnel]\nrelays = [\"44.230.7.100:23095\", \"1.2.3.4:23095\"]\n")
                    .unwrap();
            assert_eq!(first_relay(&cfg), "44.230.7.100:23095");
        }

        #[test]
        fn first_relay_from_single_string() {
            let cfg: AgentConfig =
                toml::from_str("[tunnel]\nrelay = \"44.230.7.100:23095\"\n").unwrap();
            assert_eq!(first_relay(&cfg), "44.230.7.100:23095");
        }

        #[test]
        fn first_relay_empty_when_unset() {
            let cfg: AgentConfig = toml::from_str("").unwrap();
            assert_eq!(first_relay(&cfg), "");
        }

        #[test]
        fn status_json_carries_relay_field() {
            let s = super::super::StatusInfo {
                pid: 1,
                uptime_secs: 0,
                version: "x".into(),
                dns_listen: "".into(),
                vip_allocated: 0,
                vip_capacity: 0,
                ns_server: "".into(),
                domain_mappings: 0,
                relay: "44.230.7.100:23095".into(),
                ns_trust: "legacy".into(),
                frozen: false,
                ns_checkin: None,
                zone: String::new(),
            };
            let v = serde_json::to_value(s).unwrap();
            assert_eq!(v["relay"], "44.230.7.100:23095");
        }
    }

    mod setup_probe_cache {
        use super::super::{SetupProbeCache, SetupProbes, SETUP_PROBE_TTL};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        fn probes(n: u8) -> SetupProbes {
            SetupProbes {
                ca_installed_system_trust: Some(n % 2 == 0),
                dns_configured: Some(n % 3 == 0),
                token_shared_with_gui: Some(n % 5 == 0),
            }
        }

        #[tokio::test]
        async fn second_call_within_ttl_is_served_from_cache_without_probing() {
            let cache = SetupProbeCache::new();
            let runs = Arc::new(AtomicUsize::new(0));
            let r = runs.clone();
            let probe = move || {
                r.fetch_add(1, Ordering::SeqCst);
                probes(1)
            };
            let now = Instant::now();
            let a = cache.get_or_probe("trs.ztlp", now, probe.clone()).await;
            let b = cache
                .get_or_probe("trs.ztlp", now + Duration::from_secs(1), probe)
                .await;
            assert_eq!(a, b);
            assert_eq!(runs.load(Ordering::SeqCst), 1, "one probe, one cached hit");
        }

        #[tokio::test]
        async fn expired_entry_is_probed_again() {
            // The cache stamps entries with the REAL completion time
            // (std::time::Instant, which tokio's paused clock does not
            // move), so expiry is tested against the real clock: a second
            // call whose `now` is one full TTL after the first call's
            // completion must probe again. The margin is 1 s so a slow
            // runner cannot flake it (the first version of this test
            // flaked on CI with a 1 ms margin against a caller-supplied
            // clock).
            let cache = SetupProbeCache::new();
            let runs = Arc::new(AtomicUsize::new(0));
            let r = runs.clone();
            let probe = move || {
                r.fetch_add(1, Ordering::SeqCst);
                probes(2)
            };
            cache
                .get_or_probe("trs.ztlp", Instant::now(), probe.clone())
                .await;
            let after_first = Instant::now();
            cache
                .get_or_probe(
                    "trs.ztlp",
                    after_first + SETUP_PROBE_TTL + Duration::from_secs(1),
                    probe,
                )
                .await;
            assert_eq!(runs.load(Ordering::SeqCst), 2);
        }

        #[tokio::test]
        async fn a_zone_change_invalidates_the_cache() {
            // enrolling changes the zone; the DNS answer for the old zone
            // must never be served for the new one
            let cache = SetupProbeCache::new();
            let runs = Arc::new(AtomicUsize::new(0));
            let r = runs.clone();
            let probe = move || {
                r.fetch_add(1, Ordering::SeqCst);
                probes(3)
            };
            let now = Instant::now();
            cache.get_or_probe("", now, probe.clone()).await;
            cache.get_or_probe("trs.ztlp", now, probe).await;
            assert_eq!(runs.load(Ordering::SeqCst), 2);
        }

        #[tokio::test]
        async fn invalidate_forces_a_fresh_probe() {
            // a setup step (CA install, DNS install) must be visible on the
            // very next poll, not after the TTL
            let cache = SetupProbeCache::new();
            let runs = Arc::new(AtomicUsize::new(0));
            let r = runs.clone();
            let probe = move || {
                r.fetch_add(1, Ordering::SeqCst);
                probes(4)
            };
            let now = Instant::now();
            cache.get_or_probe("trs.ztlp", now, probe.clone()).await;
            cache.invalidate().await;
            cache.get_or_probe("trs.ztlp", now, probe).await;
            assert_eq!(runs.load(Ordering::SeqCst), 2);
        }

        #[tokio::test]
        async fn slow_probe_does_not_block_other_control_work() {
            // the probe runs on a blocking thread: while it is busy, a
            // concurrent task on the runtime must keep making progress
            let cache = Arc::new(SetupProbeCache::new());
            let c = cache.clone();
            let slow = tokio::spawn(async move {
                c.get_or_probe("trs.ztlp", Instant::now(), || {
                    std::thread::sleep(Duration::from_millis(400));
                    probes(5)
                })
                .await
            });
            let started = Instant::now();
            let ticks = tokio::spawn(async {
                let mut n = 0;
                for _ in 0..20 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    n += 1;
                }
                n
            });
            assert_eq!(ticks.await.unwrap(), 20);
            assert!(
                started.elapsed() < Duration::from_millis(390),
                "the ticker finished before the slow probe, so the runtime was not blocked"
            );
            slow.await.unwrap();
        }

        // ── CodeRabbit findings on PR #122 (all confirmed against the code) ──

        #[tokio::test(start_paused = true)]
        async fn a_probe_slower_than_the_ttl_is_still_cached_afterwards() {
            // The entry used to be stamped with the time the probe STARTED,
            // so a probe slower than the TTL was already expired when it was
            // written and every later poll missed the cache forever.
            let cache = SetupProbeCache::new();
            let runs = Arc::new(AtomicUsize::new(0));
            let r = runs.clone();
            let slow = move || {
                // slower than SETUP_PROBE_TTL (real clock: spawn_blocking)
                std::thread::sleep(SETUP_PROBE_TTL + Duration::from_millis(200));
                r.fetch_add(1, Ordering::SeqCst);
                probes(6)
            };
            cache.get_or_probe("trs.ztlp", Instant::now(), slow).await;
            let r2 = runs.clone();
            cache
                .get_or_probe("trs.ztlp", Instant::now(), move || {
                    r2.fetch_add(1, Ordering::SeqCst);
                    probes(6)
                })
                .await;
            assert_eq!(
                runs.load(Ordering::SeqCst),
                1,
                "the poll right after a slow probe must be a cache hit"
            );
        }

        #[tokio::test]
        async fn concurrent_polls_on_a_cold_cache_run_one_probe_not_many() {
            // Desktop polls every 2 s; a slow host used to get a new
            // powershell/certutil/icacls run per poll, all overlapping.
            let cache = Arc::new(SetupProbeCache::new());
            let runs = Arc::new(AtomicUsize::new(0));
            let mut tasks = Vec::new();
            for _ in 0..4 {
                let c = cache.clone();
                let r = runs.clone();
                tasks.push(tokio::spawn(async move {
                    c.get_or_probe("trs.ztlp", Instant::now(), move || {
                        std::thread::sleep(Duration::from_millis(150));
                        r.fetch_add(1, Ordering::SeqCst);
                        probes(7)
                    })
                    .await
                }));
            }
            let mut results = Vec::new();
            for t in tasks {
                results.push(t.await.unwrap());
            }
            assert_eq!(runs.load(Ordering::SeqCst), 1, "single-flight: one probe");
            assert!(
                results.iter().all(|r| *r == probes(7)),
                "all callers got that result"
            );
        }

        #[tokio::test]
        async fn invalidate_during_a_probe_is_not_overwritten_by_the_stale_result() {
            // enroll() invalidates; a probe that was already running must not
            // write its pre-enrollment answer back afterwards
            let cache = Arc::new(SetupProbeCache::new());
            let c = cache.clone();
            let inflight = tokio::spawn(async move {
                c.get_or_probe("trs.ztlp", Instant::now(), || {
                    std::thread::sleep(Duration::from_millis(200));
                    probes(8) // "old" answer
                })
                .await
            });
            tokio::time::sleep(Duration::from_millis(50)).await;
            cache.invalidate().await;
            inflight.await.unwrap();
            // the next poll must probe again, not get the stale answer
            let runs = Arc::new(AtomicUsize::new(0));
            let r = runs.clone();
            let got = cache
                .get_or_probe("trs.ztlp", Instant::now(), move || {
                    r.fetch_add(1, Ordering::SeqCst);
                    probes(9)
                })
                .await;
            assert_eq!(
                runs.load(Ordering::SeqCst),
                1,
                "stale result must not have been cached"
            );
            assert_eq!(got, probes(9));
        }

        #[test]
        fn ttl_is_short_enough_that_a_setup_step_is_seen_promptly() {
            // the desktop polls every 2 s; the TTL must keep the answer
            // fresh enough that a user never waits long after a setup step,
            // and long enough that polls do not re-spawn processes
            assert!(SETUP_PROBE_TTL >= Duration::from_secs(2));
            assert!(SETUP_PROBE_TTL <= Duration::from_secs(10));
        }
    }

    #[test]
    fn software_fallback_is_reported_and_hardware_is_quiet() {
        let sw = "  Generating identity...\n  Identity: Software (encrypted at rest, Level 1) [software]\n    No hardware security device found\n";
        assert_eq!(software_fallback_lines(sw).count(), 2);
        let hw = "  Identity: Hardware-backed (macOS Secure Enclave, Level 2) [secure_enclave]\n";
        assert_eq!(software_fallback_lines(hw).count(), 0);
    }
}
