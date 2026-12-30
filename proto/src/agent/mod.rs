//! ZTLP Agent — background daemon with DNS resolver, TCP proxy, and SSH integration.
//!
//! The agent makes ZTLP connections seamless and transparent. Instead of
//! manually running `ztlp connect` with IP addresses, users simply use
//! ZTLP names (or custom domain names) as regular hostnames.
//!
//! ## Components
//!
//! - **config** — Agent configuration (TOML)
//! - **domain_map** — Custom domain → ZTLP zone mapping
//! - **proxy** — SSH ProxyCommand (stdin/stdout ↔ ZTLP tunnel)
//! - **vip_pool** — Virtual IP allocator
//! - **dns** — DNS resolver for `*.ztlp` + custom zones
//! - **control** — Unix socket control interface
//! - **daemon** — Agent daemon main loop
//! - **stream** — Stream multiplexing over ZTLP tunnels
//! - **tunnel_pool** — Managed tunnel lifecycle with auto-reconnect

pub mod auto_update;
pub mod ca_trust;
pub mod cert_install;
pub mod cert_mint;
pub mod config;
pub mod conn_cache;
pub mod control;
pub mod daemon;
/// HW-15: Level 2 live P-256 device-bound proof verification and D-7
/// fail-closed assurance downgrade (Level 2 -> Level 1 software).
pub mod device_bound_proof;
pub mod discovery;
pub mod dns;
#[cfg(unix)]
pub mod dns_setup;
#[cfg(windows)]
pub mod os_trust;
// dns_setup_windows defines the NrptApi trait + FakeNrptApi used everywhere
// (so the agent crate builds on Linux/macOS CI). The production WindowsNrptApi
// inside it is gated to `cfg(windows)` in D4.T2.
pub mod dns_setup_windows;
pub mod domain_map;
pub mod enroll;
pub mod enroll_trust;
pub mod forwarded_proto;
pub mod hardware_key;
/// HW-18: Multi-key hardware key rotation with lockout-safe revocation.
pub mod key_rotation;
pub mod linux_helper;
// Linux system-service token sharing (PR #112 review fix). Pure planners
// compile everywhere; the executor is cfg(target_os = "linux").
pub mod linux_daemon;
pub mod local_tls;
// Installer-time machine setup (NRPT + machine CA), Windows per-user agent.
pub mod machine_setup;
// macOS: hand the old root agent's enrollment to the per-user agent.
#[cfg(unix)]
pub mod legacy_migrate;
// macOS root-LaunchDaemon planning (pure) + executor. Compiles on every
// platform so the plan/plist tests run in Linux CI; only invoked from
// daemon.rs behind cfg!(target_os = "macos").
#[cfg(unix)]
pub mod macos_daemon;
pub mod name_route;
pub mod ns_checkin;
pub mod ns_trust;
pub mod nsset;
// ADM-3A: fleet check-in request builder (signed POST to the admin panel).
pub mod fleet_checkin;
#[cfg(unix)]
pub mod port_broker;
// Per-user (unelevated) agent support: freeze/thaw, health probe, machine CA.
pub mod peruser;
// Admin Panel Phase 3B (spec §11): signed agent policy pull — verification
// of the panel's zone-authority signature and application to AgentConfig.
pub mod policy_pull;
/// POS-2: Cross-platform device posture collector (Windows, macOS, Linux).
/// Implements the 7-check hygiene catalog from docs/plans/device-posture.md
/// with zero prompts (no UAC/Keychain/polkit), compact JSON output, and
/// pure parsers for unit testing on all platforms.
pub mod posture;
pub mod presence_retry;
pub mod proxy;
pub(crate) mod reconnect;
pub mod renewal;
pub mod session_lock;
/// DESK-1: Session supervisor for crash-isolated multi-threaded session management.
/// Implements per-session panic isolation, bounded exponential-backoff restart,
/// and circuit-breaker protection. See docs/plans/wayfinder-desktop-client/issues/03-05.
pub mod session_supervisor;
pub mod splash;
pub mod splash_gate;
/// LNX-3: Seamless ZTLP SSH Access and Short-Lived SSH Cert Auth (D-8)
pub mod ssh_cert;
pub mod stream;
/// HW-19: Windows TPM 2.0 TPMS_ATTEST certify proof and AK signature verification.
pub mod tpm_attestation;
pub mod tunnel_pool;
pub mod user_binding;
pub mod vip_pool;
/// HW-12: Native PC/SC YubiKey PIV APDU driver with P-256 signing + attestation.
pub mod yubikey_piv;
/// HW-13: Level 4 Desktop & macOS YubiKey UX status and HTTP 428 touch prompt state machine.
pub mod yubikey_ux;
// Windows service-tier locations/planning (pure) + executor. Compiles on
// every platform so the plan/path tests run in Linux CI; only invoked from
// daemon.rs behind cfg(windows) + a real "are we the service" check.
// Phase D plan: docs/handoffs/WINDOWS-SERVICE-PARITY-PHASE-D-PLAN-2026-09-21.md
pub mod windows_daemon;
pub mod windows_service_install;

/// Install `aws-lc-rs` (with hybrid post-quantum `X25519MLKEM768` preferred
/// first and classical `X25519` fallback) as the process-level rustls
/// `CryptoProvider` if none is installed yet. Safe to call any number of times
/// from any host binary. Returns `true` once a provider is in place (either
/// just installed or already present).
pub fn ensure_rustls_crypto_provider() -> bool {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    rustls::crypto::CryptoProvider::get_default().is_some()
}

/// Shared standby-then-full-daemon startup sequence (Task B1 of the
/// Windows/Linux desktop parity plan,
/// docs/plans/2026-09-21-windows-linux-desktop-parity.md).
///
/// Extracted out of the CLI's `cmd_agent_start` (`ztlp-cli.rs`) so BOTH the
/// CLI's `ztlp agent start` (foreground/background) AND the Windows Service
/// host (`ztlp-winsvc.rs`) can share the exact same B4 unenrolled-standby
/// sequencing instead of the service reimplementing it. Refactor-only —
/// behavior is unchanged from the pre-extraction `cmd_agent_start` body,
/// verified by the existing `unenrolled_standby` test suite in
/// `agent::daemon` still passing unchanged after the extraction.
///
/// Sequence:
/// 1. If already running (PID file), return `Ok(())` immediately (no-op).
/// 2. If `config_path` is `None`, run the B4 unenrolled-standby wait — a
///    fresh service/unit with no `identity.json` answers status/enroll on
///    the control socket instead of exiting 1, and hands over into the
///    same process once enrollment completes (`daemon::run_unenrolled_standby`).
/// 3. Load the config (merged `agent.toml`+`config.toml`, or an explicit
///    path) and run the full daemon loop (`daemon::run_daemon`).
pub async fn run_agent_lifecycle(
    config_path: Option<&std::path::Path>,
    foreground: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    use config::AgentConfig;

    // Bug D (HANDOFF-2026-09-21-session5): both `ring` and `aws-lc-rs` are
    // in the dep tree, so rustls cannot auto-select a process-level
    // CryptoProvider and PANICS the first time local TLS builds a config
    // ("Could not automatically determine the process-level
    // CryptoProvider"). The CLI's `main()` installs ring up front, so a
    // foreground `ztlp agent start` never hit it — but `ztlp-winsvc.exe`
    // has its own `main()` and never did. Caught live 2026-09-28 by the
    // winsvc panic hook, right after post-enroll handover
    // (tls.enabled=true). Installing here covers EVERY host of the shared
    // lifecycle. Idempotent: `Err` just means one is already installed.
    ensure_rustls_crypto_provider();

    // Check if already running.
    if let Some(pid) = daemon::get_agent_pid() {
        tracing::warn!("Agent already running (PID {})", pid);
        return Ok(());
    }

    // Per-user agent (Windows): exit with the desktop app that started us.
    if let Some(ppid) = peruser::parent_pid_from_env() {
        // Backstop poll (also covers a manual `--parent-pid` from a shell).
        peruser::spawn_parent_watch(ppid, std::time::Duration::from_secs(10));
        if peruser::parent_stdin_watch_requested() {
            peruser::spawn_stdin_parent_watch();
        }
    }

    // Another user's agent already owns the control socket (fast user
    // switching): say so plainly instead of half-starting. The desktop app
    // shows "in use by another user" and retries. A malformed `agent.toml`
    // must stop startup loudly here (PR #138 review) — the load errors are
    // descriptive (file + parse failure), so propagate them as-is.
    {
        let listen = match config_path {
            Some(p) => AgentConfig::load_from_path(p)?.ipc.listen,
            None => AgentConfig::load()?.ipc.listen,
        };
        if peruser::control_addr_owned_by_other(&listen) {
            return Err(format!(
                "{}: {listen} is held by another process (another user's ZTLP agent?)",
                peruser::PORTS_OWNED_BY_OTHER
            )
            .into());
        }
    }

    // macOS upgrade from the root agent (desktop <= 1.3.0): its enrollment
    // is in a root-only directory this agent cannot read. Take it over
    // through the machine service BEFORE anything below looks at ~/.ztlp
    // (see `legacy_migrate`). A no-op on every Mac without such a directory.
    #[cfg(target_os = "macos")]
    if config_path.is_none() && !macos_daemon::is_root() {
        let user_dir = config::ztlp_state_dir().join(".ztlp");
        let outcome = tokio::task::spawn_blocking(move || {
            legacy_migrate::migrate_if_needed(
                std::path::Path::new(legacy_migrate::LEGACY_DIR),
                &user_dir,
                std::path::Path::new(port_broker::BROKER_SOCKET_PATH),
                std::time::Duration::from_secs(20),
            )
        })
        .await
        .ok()
        .flatten();
        if let Some(msg) = outcome {
            tracing::warn!("{msg}");
        }
    }

    // B4 (macOS, HANDOFF-2026-09-20; cross-platform since Task A2): a fresh
    // service/unit has no identity yet. Instead of exiting 1 (KeepAlive/SCM
    // crash-loop, GUI can never reach the control socket to deliver
    // `enroll`), wait in UNENROLLED STANDBY serving status/enroll on the
    // control socket. Done HERE, before the config load below, so the
    // agent.toml/config.toml that `ztlp setup` + ca-init just wrote (zone,
    // NS, relay secret, tls=true) are picked up by the very same process —
    // no restart.
    if config_path.is_none() {
        let pre = AgentConfig::load()?;
        let identity_path = pre.identity_path();
        if daemon::should_enter_unenrolled_standby(&identity_path) {
            let proceed = daemon::run_unenrolled_standby(
                &pre.ipc.listen,
                &identity_path,
                &config::default_token_path(),
                std::time::Duration::from_secs(1),
            )
            .await
            .map_err(|e| -> Box<dyn std::error::Error> { e.to_string().into() })?;
            if !proceed {
                return Ok(());
            }
            tracing::info!("Enrollment detected — starting full agent");
        }
    }

    let config = if let Some(path) = config_path {
        AgentConfig::load_from_path(path)?
    } else {
        // v0.36 fix: `agent start` used to read only `~/.ztlp/agent.toml`,
        // a file `ztlp setup` never writes. A freshly-enrolled device's
        // agent silently started against AgentConfig::default()
        // (127.0.0.1:23096, no relay) instead of the zone the operator
        // just joined via `ztlp setup --token ... --yes`. load_merged
        // backfills ns_server/relay/identity from `~/.ztlp/config.toml`
        // (the file `setup` DOES write) whenever agent.toml leaves those
        // fields at their bare default — see agent::config for the full
        // rationale and unit tests.
        // D5 live-test fix (2026-09-21): must resolve through
        // `config::ztlp_state_dir()` (ZTLP_HOME-aware, D1), not
        // dirs::home_dir() directly — this is the SAME process that just
        // ran the pre-standby check and (via `ztlp setup`'s subprocess)
        // wrote agent.toml/config.toml under the Windows service's
        // ProgramData state dir. Reproduced live on 10.170.3.207: a fresh
        // enroll wrote everything correctly to
        // C:\ProgramData\ZTLP\.ztlp\{agent,config}.toml, `enroll` reported
        // tls_provisioned: true, standby handed over — and then the
        // service crashed (exit 1067) because THIS code loaded
        // agent.toml/config.toml from LocalSystem's real profile dir
        // instead, where neither file exists.
        let state_dir = config::ztlp_state_dir();
        let agent_path = state_dir.join(".ztlp").join("agent.toml");
        let cli_path = state_dir.join(".ztlp").join("config.toml");
        AgentConfig::load_merged(&agent_path, &cli_path)?
    };

    daemon::run_daemon(&config, foreground)
        .await
        .map_err(|e| -> Box<dyn std::error::Error> { e.to_string().into() })
}

#[cfg(test)]
mod crypto_provider_tests {
    /// Bug D regression: the agent lifecycle must leave a process-level
    /// rustls CryptoProvider installed. Without it, the first
    /// `ServerConfig::builder()` in local TLS panics under any host binary
    /// whose own main() didn't install one (the Windows service).
    #[test]
    fn ensure_rustls_crypto_provider_installs_and_is_idempotent() {
        assert!(super::ensure_rustls_crypto_provider());
        assert!(super::ensure_rustls_crypto_provider());
        assert!(rustls::crypto::CryptoProvider::get_default().is_some());
        // The exact call that panicked live must now succeed.
        let _ = rustls::ServerConfig::builder().with_no_client_auth();
    }
}
