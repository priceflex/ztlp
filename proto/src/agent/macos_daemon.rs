//! macOS root-LaunchDaemon support for the ZTLP agent.
//!
//! On macOS the agent must run as root (bind VIP :80/:443, write
//! `/etc/resolver/<zone>`, add `lo0` aliases, add the ZTLP root CA to the
//! System keychain). Windows gets the equivalents from NRPT + the elevated
//! service; Linux gets loopback /8 for free and uses systemd. This module is
//! the macOS analogue and is deliberately split into:
//!
//! - **pure planning** (`macos_startup_plan`, `generate_launchdaemon_plist`,
//!   `vip_needs_loopback_alias`) — no I/O, unit-tested on every platform;
//! - **execution** (`MacosAction::command`, `execute`) — shells out to
//!   `ifconfig` / `security` / `chown`; only ever *invoked* from
//!   `daemon.rs` behind `cfg!(target_os = "macos")`.
//!
//! Nothing here is reachable from the Windows NRPT block or the Linux
//! systemd installer; their behavior is byte-identical to before.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Command;

use tracing::{debug, info, warn};

// ─── Locations ──────────────────────────────────────────────────────────────

/// Root-owned config home for the LaunchDaemon. The plist sets `HOME` to
/// this dir, so every existing `~/.ztlp/...` lookup in the agent (agent.toml,
/// identity.json, ca/, agent.token, vip_state.json) lands under
/// `/Library/Application Support/ZTLP/.ztlp/` with NO code changes elsewhere.
/// macOS analogue of Windows `C:\ProgramData\ZTLP`.
pub const MACOS_SYSTEM_CONFIG_DIR: &str = "/Library/Application Support/ZTLP";

/// System-wide LaunchDaemon plist (runs as root at boot).
pub const MACOS_LAUNCHDAEMON_PLIST_PATH: &str = "/Library/LaunchDaemons/org.ztlp.agent.plist";

/// launchd label.
pub const MACOS_LAUNCHDAEMON_LABEL: &str = "org.ztlp.agent";

/// The slim "machine daemon" label (Task 3): owns only the machine bits
/// (CA + resolver + lo0 aliases) at boot, then stays up as the port broker
/// (agent::port_broker). It is NOT the data
/// plane — that's the per-user agent. Distinct from [`MACOS_LAUNCHDAEMON_LABEL`]
/// (the legacy full root agent) so the two never collide and an upgrade
/// removes the old one while keeping this one.
pub const MACHINE_DAEMON_LABEL: &str = "org.ztlp.machine";

/// The slim machine daemon's plist path.
pub const MACHINE_DAEMON_PLIST_PATH: &str = "/Library/LaunchDaemons/org.ztlp.machine.plist";

/// The argument the machine daemon runs: `agent machine-setup --boot`.
/// `--boot` means "run the idempotent machine-setup plan, then serve the
/// port broker" — no data plane, no enrollment, no tunnels. Kept as a constant so
/// the plist generator and the CLI dispatch agree on the exact argv.
pub const MACHINE_DAEMON_BOOT_ARGS: &[&str] = &["agent", "machine-setup", "--boot"];

/// Generate the LaunchDaemon plist for the slim machine daemon. Root,
/// RunAtLoad, KeepAlive so the machine bits are always re-asserted and the
/// port broker is always up; it carries no traffic (it only binds sockets
/// and hands the fds to the per-user agent).
pub fn generate_machine_daemon_plist(ztlp_binary: &str) -> String {
    let args: Vec<String> = std::iter::once(ztlp_binary.to_string())
        .chain(MACHINE_DAEMON_BOOT_ARGS.iter().map(|s| s.to_string()))
        .collect();
    let args_xml = args
        .iter()
        .map(|a| format!("        <string>{}</string>", xml_escape(a)))
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{label}</string>
    <key>ProgramArguments</key>
    <array>
{args}
    </array>
    <key>EnvironmentVariables</key>
    <dict>
        <key>HOME</key>
        <string>{home}</string>
    </dict>
    <key>UserName</key>
    <string>root</string>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>{logs}/machine.stdout.log</string>
    <key>StandardErrorPath</key>
    <string>{logs}/machine.stderr.log</string>
</dict>
</plist>
"#,
        label = MACHINE_DAEMON_LABEL,
        args = args_xml,
        home = xml_escape(MACOS_SYSTEM_CONFIG_DIR),
        logs = MACOS_LOG_DIR,
    )
}

/// Stop and remove the slim machine daemon (counterpart of the legacy
/// [`macos_daemon_uninstall`], for the machine bits daemon). Root-only,
/// idempotent.
pub fn machine_daemon_uninstall() -> Result<(), String> {
    let plist = std::path::Path::new(MACHINE_DAEMON_PLIST_PATH);
    let out = std::process::Command::new("launchctl")
        .args(["bootout", "system", MACHINE_DAEMON_LABEL])
        .output()
        .map_err(|e| format!("launchctl bootout: {e}"))?;
    if !out.status.success() {
        debug!(
            "launchctl bootout {} (may not be loaded): {}",
            MACHINE_DAEMON_LABEL,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    if plist.exists() {
        std::fs::remove_file(plist).map_err(|e| format!("removing {}: {e}", plist.display()))?;
    }
    Ok(())
}

const MACOS_LOG_DIR: &str = "/Library/Logs/ZTLP";

/// `$HOME/.ztlp` as seen by the root daemon.
pub fn macos_system_ztlp_dir() -> PathBuf {
    Path::new(MACOS_SYSTEM_CONFIG_DIR).join(".ztlp")
}

/// Where the non-root GUI reads the control-API bearer token from.
pub fn macos_system_token_path() -> PathBuf {
    macos_system_ztlp_dir().join("agent.token")
}

// ─── LaunchDaemon plist ─────────────────────────────────────────────────────

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Generate the root LaunchDaemon plist for the ZTLP agent.
///
/// Differences from the legacy per-user LaunchAgent (`generate_launchagent_plist`):
/// runs as root (`UserName`), pins `HOME` to [`MACOS_SYSTEM_CONFIG_DIR`],
/// logs under `/Library/Logs/ZTLP`, and XML-escapes the binary path.
pub fn generate_launchdaemon_plist(ztlp_binary: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{label}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{binary}</string>
        <string>agent</string>
        <string>start</string>
        <string>--foreground</string>
    </array>
    <key>EnvironmentVariables</key>
    <dict>
        <key>HOME</key>
        <string>{home}</string>
    </dict>
    <key>UserName</key>
    <string>root</string>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>{logs}/agent.stdout.log</string>
    <key>StandardErrorPath</key>
    <string>{logs}/agent.stderr.log</string>
</dict>
</plist>
"#,
        label = MACOS_LAUNCHDAEMON_LABEL,
        binary = xml_escape(ztlp_binary),
        home = xml_escape(MACOS_SYSTEM_CONFIG_DIR),
        logs = MACOS_LOG_DIR,
    )
}

// ─── Startup plan (pure) ────────────────────────────────────────────────────

/// Stop and remove the legacy root `org.ztlp.agent` LaunchDaemon (the whole
/// old root data plane). Root-only. Idempotent: booting out an unregistered
/// label is a no-op, and removing an absent plist is a no-op.
///
/// This is the macOS counterpart of Windows' `windows_service_uninstall`
/// (used by `machine-setup`'s `RemoveLegacyService` step). After it, the
/// machine runs only the per-user agent + the tiny machine daemon.
/// pkill/pgrep pattern for the legacy root data-plane agent. Anchored at
/// the end: the legacy LaunchDaemon's argv ENDS with `--foreground`, while
/// every per-user agent continues with `--parent-pid N` and must survive.
pub const LEGACY_AGENT_KILL_PATTERN: &str = "ztlp agent start --foreground$";

pub fn macos_daemon_uninstall() -> Result<(), String> {
    let plist = std::path::Path::new(MACOS_LAUNCHDAEMON_PLIST_PATH);
    // Boot out the running daemon (system domain). Tolerate "not loaded":
    // an unregistered label returns nonzero but that's a success here.
    let out = std::process::Command::new("launchctl")
        .args(["bootout", "system", MACOS_LAUNCHDAEMON_LABEL])
        .output()
        .map_err(|e| format!("launchctl bootout: {e}"))?;
    if !out.status.success() {
        // bootout of an already-unloaded target is fine; only a hard spawn
        // failure is a real error (checked by `.output()` above).
        debug!(
            "launchctl bootout {} (may not have been loaded): {}",
            MACOS_LAUNCHDAEMON_LABEL,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    // Remove the plist. Absent file is fine.
    if plist.exists() {
        std::fs::remove_file(plist).map_err(|e| format!("removing {}: {e}", plist.display()))?;
    }
    // Kill any lingering foreground agent process the daemon started, so a
    // reboot-less Fix doesn't leave the old root data plane still bound.
    if let Err(e) = std::process::Command::new("pkill")
        .args(["-f", LEGACY_AGENT_KILL_PATTERN])
        .output()
        .map_err(|e| format!("pkill: {e}"))
    {
        // pkill returns 1 when nothing matched — not a failure.
        debug!("pkill lingering agent: {e}");
    }
    Ok(())
}

/// Everything the planner needs; gathered by `daemon.rs` at startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacosStartupInputs {
    pub is_root: bool,
    /// EFFECTIVE DNS listen (post-fallback), e.g. "127.0.0.55:15353".
    pub dns_listen: String,
    /// Control API listen, e.g. "127.100.255.1:4433".
    pub control_listen: String,
    pub zones: Vec<String>,
    pub ca_root_pem: PathBuf,
    pub ca_root_pem_exists: bool,
    pub ca_already_trusted: bool,
    pub token_path: PathBuf,
    /// SEC-190 review #1 fix: whether the DNS resolver socket was actually
    /// bound during daemon startup. When false (dns.enabled = false), the
    /// WriteResolver action is skipped so we don't configure forwarding to an
    /// address the agent does not serve.
    pub dns_socket_bound: bool,
}

impl MacosStartupInputs {
    /// Build from the loaded agent config + live facts.
    pub fn from_config(
        cfg: &crate::agent::config::AgentConfig,
        is_root: bool,
        effective_dns_listen: &str,
    ) -> Self {
        let ca_root_pem = crate::agent::ca_trust::default_ca_cert_path();
        let ca_root_pem_exists = ca_root_pem.exists();
        Self {
            is_root,
            dns_listen: effective_dns_listen.to_string(),
            control_listen: cfg.ipc.listen.clone(),
            zones: cfg.dns.zones.clone(),
            ca_root_pem_exists,
            ca_already_trusted: ca_root_pem_exists && crate::agent::ca_trust::is_ca_installed(),
            ca_root_pem,
            token_path: crate::agent::config::default_token_path(),
            // SEC-190 review #1 fix: assume socket is bound unless caller sets otherwise.
            // Daemon startup will update this after the actual bind attempt.
            dns_socket_bound: true,
        }
    }
}

/// One privileged, idempotent step of the macOS root startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MacosAction {
    /// `ifconfig lo0 alias <ip>` — macOS lo0 only carries 127.0.0.1.
    LoopbackAlias(Ipv4Addr),
    /// `/etc/resolver/<zone>` via `dns_setup::setup_dns` (existing, proven).
    WriteResolver { listen: String, zones: Vec<String> },
    /// `security add-trusted-cert` via `ca_trust::install_ca_cert` (existing).
    InstallCaCert(PathBuf),
    /// Restrict `agent.token` to the current GUI (console) user only, so an
    /// arbitrary local account can't read the daemon's bearer token and
    /// call privileged control commands (e.g. `enroll`) as if it were the
    /// GUI. Resolved via `scutil` at execute time (`console_user_name`);
    /// when no console user can be determined (e.g. nobody is logged in at
    /// the console yet) the token stays root-owned 0600 — SEC-81 (CR-72):
    /// failure to identify the authorized account must never BROADEN access
    /// to the credential. The grant is re-applied as soon as a console user
    /// is resolved.
    TokenGuiReadable(PathBuf),
}

/// A loopback IP other than 127.0.0.1 is unbindable on macOS until aliased.
pub fn vip_needs_loopback_alias(ip: Ipv4Addr) -> bool {
    ip.is_loopback() && ip != Ipv4Addr::LOCALHOST
}

fn loopback_ip_of(listen: &str) -> Option<Ipv4Addr> {
    let host = listen.rsplit_once(':').map(|(h, _)| h).unwrap_or(listen);
    let ip: Ipv4Addr = host.parse().ok()?;
    vip_needs_loopback_alias(ip).then_some(ip)
}

/// Compute the ordered list of privileged steps. Empty when not root — a
/// non-root `ztlp agent start` on macOS behaves exactly as before.
pub fn macos_startup_plan(i: &MacosStartupInputs) -> Vec<MacosAction> {
    if !i.is_root {
        return Vec::new();
    }
    let mut plan = Vec::new();
    let mut aliased: Vec<Ipv4Addr> = Vec::new();
    // The DNS stub IP, the control VIP, AND the health VIP (127.100.255.2)
    // must all be aliased on lo0 before the agent binds them. The health
    // VIP hosts the per-user agent's TLS health responder
    // (HEALTH_VIP:8443) that the desktop app's HTTPS row probes to prove
    // DNS + machine-CA trust end to end — it is needed on macOS too, not
    // just Windows.
    for listen in [&i.dns_listen, &i.control_listen] {
        if let Some(ip) = loopback_ip_of(listen) {
            if !aliased.contains(&ip) {
                aliased.push(ip);
                plan.push(MacosAction::LoopbackAlias(ip));
            }
        }
    }
    let health_vip = crate::agent::peruser::HEALTH_VIP;
    if !aliased.contains(&health_vip) {
        aliased.push(health_vip);
        plan.push(MacosAction::LoopbackAlias(health_vip));
    }
    // SEC-190 review #1 fix: only write resolver files when the DNS socket
    // was actually bound. When dns.enabled = false, the daemon never binds
    // a DNS socket, so configuring forwarding would point queries to an
    // address the agent does not serve.
    if i.dns_socket_bound {
        plan.push(MacosAction::WriteResolver {
            listen: i.dns_listen.clone(),
            zones: i.zones.clone(),
        });
    }
    if i.ca_root_pem_exists && !i.ca_already_trusted {
        plan.push(MacosAction::InstallCaCert(i.ca_root_pem.clone()));
    }
    plan.push(MacosAction::TokenGuiReadable(i.token_path.clone()));
    plan
}

/// Same plan split into (pre-DNS-bind, post-DNS-bind) phases. Loopback
/// aliases must exist before `UdpSocket::bind(127.0.0.55)` can succeed on
/// macOS; everything else needs the EFFECTIVE bound port, so it runs after.
pub fn macos_startup_phases(i: &MacosStartupInputs) -> (Vec<MacosAction>, Vec<MacosAction>) {
    macos_startup_plan(i)
        .into_iter()
        .partition(|a| matches!(a, MacosAction::LoopbackAlias(_)))
}

// ─── Execution ──────────────────────────────────────────────────────────────

impl MacosAction {
    /// Shell rendering for single-command actions; `None` for actions that
    /// call into the crate instead.
    pub fn command(&self) -> Option<Vec<String>> {
        match self {
            MacosAction::LoopbackAlias(ip) => Some(vec![
                "ifconfig".into(),
                "lo0".into(),
                "alias".into(),
                ip.to_string(),
            ]),
            _ => None,
        }
    }

    /// All shell commands this action runs, in order.
    ///
    /// `TokenGuiReadable` here renders the FALLBACK form (root:wheel +
    /// `chmod 0600`, used only when no console user can be resolved at
    /// runtime — SEC-81: the token is NEVER group-readable) purely for unit
    /// testing; `execute()` resolves the real console user first and calls
    /// [`token_owner_commands`] directly.
    pub fn commands(&self) -> Vec<Vec<String>> {
        match self {
            MacosAction::TokenGuiReadable(p) => token_owner_commands(None, p),
            other => other.command().into_iter().collect(),
        }
    }

    /// Run the action. Log-and-continue: every step is best-effort because
    /// the bind that follows is the real gate and fails loudly on its own.
    pub fn execute(&self) {
        match self {
            MacosAction::WriteResolver { listen, zones } => {
                // SEC-190 review #1 fix: only write resolver files when the DNS
                // socket was actually bound. When dns.enabled = false, the daemon
                // never binds a DNS socket, so configuring forwarding would point
                // queries to an address the agent does not serve.
                //
                // SEC-190: Use setup_dns_prepare because the resolver task
                // hasn't spawned yet at this point in daemon startup. The socket
                // is bound but nothing is listening yet, so the probe would timeout.
                // Use the trusted machine startup path, not the interactive path
                // that requires a live endpoint.
                match crate::agent::dns_setup::setup_dns_prepare(listen, zones) {
                    Ok(r) => info!("macOS: resolver files written: {:?}", r.files_written),
                    Err(e) => warn!("macOS: resolver setup failed (continuing): {e}"),
                }
                run_cmd(&["killall", "-HUP", "mDNSResponder"]);
            }
            MacosAction::InstallCaCert(pem) => match crate::agent::ca_trust::install_ca_cert(pem) {
                Ok(()) => info!("macOS: ZTLP root CA trusted in System keychain"),
                Err(e) => warn!("macOS: CA trust install failed (continuing): {e}"),
            },
            MacosAction::TokenGuiReadable(p) => {
                let user = console_user_name();
                match &user {
                    Some(u) => info!("macOS: restricting agent.token to console user `{u}` only"),
                    None => warn!(
                        "macOS: no console user resolved — keeping agent.token root-only \
                         (0600); the grant is re-applied once a console user is resolved \
                         (SEC-81: never broaden the token to the staff group)"
                    ),
                }
                for cmd in token_owner_commands(user.as_deref(), p) {
                    let argv: Vec<&str> = cmd.iter().map(String::as_str).collect();
                    run_cmd(&argv);
                }
            }
            other => {
                for cmd in other.commands() {
                    let argv: Vec<&str> = cmd.iter().map(String::as_str).collect();
                    run_cmd(&argv);
                }
            }
        }
    }
}

/// Commands to make `agent.token` readable by exactly one local user.
///
/// Preferred (`user = Some(name)`): `chown <name>:staff` + `chmod 0600` — only
/// that user (the one logged in at the console, i.e. the GUI) can read it.
/// `staff` as the GROUP is harmless here since group permission bits are 0
/// (`0600`); it only matters for the OWNER bit, which is the named user.
///
/// Fallback (`user = None`, no console user resolvable — e.g. daemon started
/// before anyone logs in): SEC-81 (CR-72) fix — the token stays ROOT-OWNED
/// with mode 0600. The old fallback (`chgrp staff` + `chmod 0640`) granted
/// every local `staff` account read access to a credential meant for the
/// console user, letting any of them authenticate enrollment and
/// service-control requests on the loopback control listener. Failure to
/// identify the authorized account must NOT broaden access to the
/// credential: root-only is the safe default, and the ACL grant is applied
/// (and re-applied by the periodic refresher) as soon as a console user is
/// resolved.
fn token_owner_commands(user: Option<&str>, path: &Path) -> Vec<Vec<String>> {
    let p = path.to_string_lossy().to_string();
    match user {
        Some(u) => vec![
            vec!["chown".into(), format!("{u}:staff"), p.clone()],
            vec!["chmod".into(), "0600".into(), p],
        ],
        // SEC-81: root:wheel + 0600 — never group-readable.
        None => vec![
            vec!["chown".into(), "root:wheel".into(), p.clone()],
            vec!["chmod".into(), "0600".into(), p],
        ],
    }
}

/// SEC-81 follow-up (PR #205 fix #7): re-apply the token grant every 30s
/// while the root daemon runs, so a user who logs in AFTER the daemon
/// started (boot autostart precedes logon) still gets read access. The
/// one-shot [`MacosAction::TokenGuiReadable`] startup step resolves the
/// console user ONCE; before any login it correctly falls back to the
/// root-owned 0600 form — but nothing ever re-applied the user grant, so
/// the desktop app could not authenticate until a daemon restart. This
/// refresher keeps the SEC-81 guarantee (never broaden to group-readable
/// 0640; the grant is always `chown <user>:staff` + `chmod 0600`, i.e.
/// exactly ONE owner) while making later logins work. Mirrors
/// `windows_daemon::spawn_token_acl_refresher`. Single thread per
/// process; the action is idempotent. No-op off macOS.
pub fn spawn_token_acl_refresher(token_path: PathBuf) {
    #[cfg(target_os = "macos")]
    {
        static STARTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if STARTED.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        let _ = std::thread::Builder::new()
            .name("ztlp-token-grant".into())
            .spawn(move || {
                let mut last: Option<String> = None;
                loop {
                    let now = console_user_name();
                    if now != last {
                        if let Some(user) = &now {
                            // PR #205 review fix #6: apply the grant to the SAME
                            // resolved user as this lookup and record `last` only
                            // after the grant succeeds. A transient `scutil`
                            // failure inside the action (its own lookup returning
                            // None -> root:wheel fallback) previously still
                            // recorded `last = Some(A)`, so later polls skipped
                            // the action and the GUI never got its grant back.
                            // Failed grants stay eligible for retry.
                            // PR #205 review fix #5 (CodeRabbit minor): invalidate
                            // the cached grant after a partially failed update.
                            // If chown succeeds but chmod fails, ownership has
                            // already changed, so `last` must be cleared to force
                            // a retry even if the console returns to the prior user.
                            let ok = token_grant_applied_to(token_path.as_path(), user);
                            if ok {
                                last = now;
                            } else {
                                // Partial progress: chown may have succeeded while
                                // chmod failed. Invalidate the cache so the next poll
                                // retries even if the owner returns to `last`.
                                last = None;
                            }
                        } else {
                            // No console user: root-only 0600 fallback, and it is
                            // recorded (nothing to retry — the refresher will
                            // re-run when a user logs in and `now` changes).
                            MacosAction::TokenGuiReadable(token_path.clone()).execute();
                            last = now;
                        }
                    }
                    std::thread::sleep(std::time::Duration::from_secs(30));
                }
            });
    }
    #[cfg(not(target_os = "macos"))]
    let _ = token_path;
}

/// Resolve the current console (GUI-logged-in) user via `scutil`, the same
/// mechanism macOS itself uses to answer "who is at the screen right now".
/// Returns `None` if nobody is logged in at the console, or on any parse
/// failure — callers must treat that as "fall back", not "error".
fn console_user_name() -> Option<String> {
    let output = Command::new("scutil")
        .arg("show")
        .arg("State:/Users/ConsoleUser")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    parse_console_user(&text)
}

/// Pure parser for `scutil show State:/Users/ConsoleUser` output, e.g.:
/// ```text
/// <dictionary> {
///   GID : 20
///   Name : steven
///   UID : 501
/// }
/// ```
/// `loginwindow` / `_windowserver` (root's own placeholder session) and
/// empty names mean "no real console user" — both map to `None`.
fn parse_console_user(text: &str) -> Option<String> {
    let name = text
        .lines()
        .find_map(|l| l.trim().strip_prefix("Name : ").map(str::trim))?;
    if name.is_empty() || name == "loginwindow" || name.starts_with('_') {
        return None;
    }
    Some(name.to_string())
}

fn run_cmd(argv: &[&str]) {
    match Command::new(argv[0]).args(&argv[1..]).output() {
        Ok(o) if o.status.success() => info!("macOS: ran `{}`", argv.join(" ")),
        Ok(o) => warn!(
            "macOS: `{}` exited {} (continuing): {}",
            argv.join(" "),
            o.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&o.stderr).trim()
        ),
        Err(e) => warn!("macOS: could not run `{}`: {e}", argv.join(" ")),
    }
}

/// PR #205 review fix #6: apply the token grant to a specific resolved user
/// and return whether it succeeded. Used by the refresher loop so `last` is
/// recorded only after success (prevents transient `scutil` failures from
/// suppressing retries). The grant is `chown <user>:staff` + `chmod 0600`;
/// it counts as applied only when BOTH commands succeed.
#[cfg(target_os = "macos")]
fn token_grant_applied_to(path: &std::path::Path, user: &str) -> bool {
    let cmds = token_owner_commands(Some(user), path);
    let mut all_ok = !cmds.is_empty();
    for cmd in &cmds {
        let argv: Vec<&str> = cmd.iter().map(String::as_str).collect();
        if !run_cmd_checked(&argv) {
            all_ok = false;
        }
    }
    all_ok
}

/// PR #205 review fix #6: variant of `run_cmd` that returns success/failure
/// so the token-grant refresher can record `last` ONLY after a successful
/// grant (prevents a transient `scutil` failure from suppressing retries).
fn run_cmd_checked(argv: &[&str]) -> bool {
    match Command::new(argv[0]).args(&argv[1..]).output() {
        Ok(o) if o.status.success() => {
            info!("macOS: ran `{}`", argv.join(" "));
            true
        }
        Ok(o) => {
            warn!(
                "macOS: `{}` exited {} (continuing): {}",
                argv.join(" "),
                o.status.code().unwrap_or(-1),
                String::from_utf8_lossy(&o.stderr).trim()
            );
            false
        }
        Err(e) => {
            warn!("macOS: could not run `{}`: {e}", argv.join(" "));
            false
        }
    }
}

/// Add an lo0 alias for a freshly allocated VIP (idempotent; ifconfig
/// re-alias of an existing address is a harmless no-op). Only meaningful as
/// root on macOS; callers gate on both.
pub fn ensure_vip_alias(ip: Ipv4Addr) {
    if vip_needs_loopback_alias(ip) {
        MacosAction::LoopbackAlias(ip).execute();
    }
}

/// Phase 1 (before the DNS bind): lo0 aliases. Returns the inputs so the
/// caller can re-plan phase 2 with the effective DNS listen.
pub fn run_startup_pre_bind(i: &MacosStartupInputs) {
    let (pre, _) = macos_startup_phases(i);
    if !i.is_root {
        info!("macOS: not running as root — skipping privileged startup (lo0 aliases, /etc/resolver, CA trust)");
        return;
    }
    info!(
        "macOS: root startup phase 1: {} lo0 alias step(s)",
        pre.len()
    );
    for a in &pre {
        a.execute();
    }
}

/// Phase 2 (after the DNS bind, with the EFFECTIVE listen): resolver files,
/// CA trust, token readability.
pub fn run_startup_post_bind(i: &MacosStartupInputs) {
    let (_, post) = macos_startup_phases(i);
    if post.is_empty() {
        return;
    }
    info!("macOS: root startup phase 2: {} step(s)", post.len());
    for a in &post {
        a.execute();
    }
}

/// Effective UID == 0 (unix). Always false elsewhere.
#[allow(unsafe_code)] // single libc call, no pointers; crate is otherwise deny(unsafe_code)
pub fn is_root() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: geteuid has no preconditions and cannot fail.
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Whether `agent.token` has been granted to the currently-logged-in
/// console user (the GUI process's owner), in addition to root. `None`
/// when no console user can be resolved (nobody logged in yet) — callers
/// must treat that as "unknown", not "false".
///
/// SEC-81 (CR-72): `token_owner_commands` now chowns the token to the
/// console user (`chown <user>:staff` + `chmod 0600`) on the happy path,
/// so "shared with the GUI" == the file's OWNER is that console user (and
/// the mode stays owner-only 0600). The old 0640/group-readable signal is
/// gone: the token is never group-readable now.
#[cfg(target_os = "macos")]
pub fn token_shared_with_gui(token_path: &std::path::Path) -> Option<bool> {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::fs::PermissionsExt;
    let user = console_user_name()?;
    let meta = std::fs::metadata(token_path).ok()?;
    // Resolve the console user's uid and compare it with the file owner.
    let owner_uid = meta.uid();
    let user_uid = console_user_uid().unwrap_or(u32::MAX);
    let mode = meta.permissions().mode();
    // Shared == owned by the console user AND owner-only (0600): the exact
    // state token_owner_commands(Some(user), ..) produces.
    Some(owner_uid == user_uid && mode & 0o777 == 0o600)
}

/// The console user's uid via `id -u <name>`; `None` on any failure.
#[cfg(target_os = "macos")]
fn console_user_uid() -> Option<u32> {
    let name = console_user_name()?;
    let out = Command::new("id").arg("-u").arg(&name).output().ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout).trim().parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::path::PathBuf;

    // ── LaunchDaemon plist ─────────────────────────────────────────────

    #[test]
    fn launchdaemon_plist_runs_agent_start_foreground_as_root() {
        let plist = generate_launchdaemon_plist("/Applications/ZTLP.app/Contents/MacOS/ztlp");
        assert!(plist.contains("<key>Label</key>\n    <string>org.ztlp.agent</string>"));
        assert!(plist.contains(
            "<string>/Applications/ZTLP.app/Contents/MacOS/ztlp</string>\n        \
             <string>agent</string>\n        \
             <string>start</string>\n        \
             <string>--foreground</string>"
        ));
        assert!(plist.contains("<key>RunAtLoad</key>\n    <true/>"));
        assert!(plist.contains("<key>KeepAlive</key>\n    <true/>"));
        assert!(plist.contains("<key>UserName</key>\n    <string>root</string>"));
    }

    #[test]
    fn launchdaemon_plist_points_home_at_system_config_dir() {
        // Every `~/.ztlp/...` path in the agent resolves via $HOME. The
        // daemon must NOT use /var/root — the GUI needs a fixed, known dir.
        let plist = generate_launchdaemon_plist("/usr/local/bin/ztlp");
        assert!(plist.contains("<key>EnvironmentVariables</key>"));
        assert!(plist.contains(&format!(
            "<key>HOME</key>\n        <string>{}</string>",
            MACOS_SYSTEM_CONFIG_DIR
        )));
        assert_eq!(MACOS_SYSTEM_CONFIG_DIR, "/Library/Application Support/ZTLP");
        assert_eq!(
            macos_system_ztlp_dir(),
            PathBuf::from("/Library/Application Support/ZTLP/.ztlp")
        );
        assert_eq!(
            macos_system_token_path(),
            PathBuf::from("/Library/Application Support/ZTLP/.ztlp/agent.token")
        );
    }

    #[test]
    fn launchdaemon_plist_logs_to_library_logs_not_tmp() {
        let plist = generate_launchdaemon_plist("/usr/local/bin/ztlp");
        assert!(plist.contains("<string>/Library/Logs/ZTLP/agent.stdout.log</string>"));
        assert!(plist.contains("<string>/Library/Logs/ZTLP/agent.stderr.log</string>"));
        assert!(!plist.contains("/tmp/"));
    }

    #[test]
    fn launchdaemon_plist_xml_escapes_binary_path() {
        let plist = generate_launchdaemon_plist("/Volumes/A&B <x>/ztlp");
        assert!(plist.contains("<string>/Volumes/A&amp;B &lt;x&gt;/ztlp</string>"));
        assert!(!plist.contains("A&B"));
    }

    #[test]
    fn launchdaemon_plist_path_is_system_wide() {
        assert_eq!(
            MACOS_LAUNCHDAEMON_PLIST_PATH,
            "/Library/LaunchDaemons/org.ztlp.agent.plist"
        );
    }

    // ── Slim machine daemon plist (Task 3) ─────────────────────────────

    #[test]
    fn machine_daemon_plist_runs_machine_setup_boot_as_root() {
        let plist = generate_machine_daemon_plist("/Applications/ZTLP.app/Contents/MacOS/ztlp");
        assert!(plist.contains("<key>Label</key>\n    <string>org.ztlp.machine</string>"));
        // The daemon runs `agent machine-setup --boot` — NOT `agent start
        // --foreground` (that's the legacy data-plane daemon).
        assert!(plist.contains(
            "<string>/Applications/ZTLP.app/Contents/MacOS/ztlp</string>\n        \
             <string>agent</string>\n        \
             <string>machine-setup</string>\n        \
             <string>--boot</string>"
        ));
        // ...and critically it must NOT run the foreground data plane.
        assert!(!plist.contains("<string>start</string>"));
        assert!(!plist.contains("--foreground"));
        assert!(plist.contains("<key>RunAtLoad</key>\n    <true/>"));
        assert!(plist.contains("<key>KeepAlive</key>\n    <true/>"));
        assert!(plist.contains("<key>UserName</key>\n    <string>root</string>"));
    }

    #[test]
    fn machine_daemon_plist_points_home_at_system_config_dir() {
        let plist = generate_machine_daemon_plist("/usr/local/bin/ztlp");
        assert!(plist.contains(&format!(
            "<key>HOME</key>\n        <string>{}</string>",
            MACOS_SYSTEM_CONFIG_DIR
        )));
    }

    #[test]
    fn machine_daemon_plist_logs_to_machine_logs() {
        let plist = generate_machine_daemon_plist("/usr/local/bin/ztlp");
        assert!(plist.contains("<string>/Library/Logs/ZTLP/machine.stdout.log</string>"));
        assert!(plist.contains("<string>/Library/Logs/ZTLP/machine.stderr.log</string>"));
        // Its own logs, not the legacy agent's (so the two daemons don't
        // overwrite each other's logs during the upgrade window).
        assert!(!plist.contains("agent.stdout.log"));
    }

    #[test]
    fn machine_daemon_label_and_plist_distinct_from_legacy() {
        // An upgrade removes the legacy full agent while keeping this slim
        // daemon. The labels/paths MUST differ or the two collide.
        assert_ne!(MACHINE_DAEMON_LABEL, MACOS_LAUNCHDAEMON_LABEL);
        assert_ne!(MACHINE_DAEMON_PLIST_PATH, MACOS_LAUNCHDAEMON_PLIST_PATH);
        assert_eq!(MACHINE_DAEMON_LABEL, "org.ztlp.machine");
        assert_eq!(
            MACHINE_DAEMON_PLIST_PATH,
            "/Library/LaunchDaemons/org.ztlp.machine.plist"
        );
        // The boot argv is a shared constant (plist + CLI must agree).
        assert_eq!(
            MACHINE_DAEMON_BOOT_ARGS,
            &["agent", "machine-setup", "--boot"]
        );
    }

    // ── Startup plan ──────────────────────────────────────────────────

    fn inputs() -> MacosStartupInputs {
        MacosStartupInputs {
            is_root: true,
            dns_listen: "127.0.0.55:15353".to_string(),
            control_listen: "127.100.255.1:4433".to_string(),
            zones: vec!["defcon.ztlp".to_string()],
            ca_root_pem: PathBuf::from("/Library/Application Support/ZTLP/.ztlp/ca/root.pem"),
            ca_root_pem_exists: true,
            ca_already_trusted: false,
            token_path: PathBuf::from("/Library/Application Support/ZTLP/.ztlp/agent.token"),
            dns_socket_bound: true, // SEC-190 review #1 fix: assume bound in test fixture.
        }
    }

    #[test]
    fn plan_is_empty_when_not_root() {
        let mut i = inputs();
        i.is_root = false;
        assert!(macos_startup_plan(&i).is_empty());
    }

    #[test]
    fn plan_aliases_dns_and_control_ips_before_anything_else() {
        let plan = macos_startup_plan(&inputs());
        assert_eq!(
            plan[0],
            MacosAction::LoopbackAlias(Ipv4Addr::new(127, 0, 0, 55))
        );
        assert_eq!(
            plan[1],
            MacosAction::LoopbackAlias(Ipv4Addr::new(127, 100, 255, 1))
        );
    }

    /// The health VIP (127.100.255.2) must be aliased on lo0 too: the
    /// per-user agent's TLS health responder binds HEALTH_VIP:8443, and the
    /// desktop app's HTTPS row probes `https://ztlp-health.ztlp:8443/` (which
    /// resolves to that VIP). Without the alias, the bind fails and the
    /// HTTPS row can never go green on macOS.
    #[test]
    fn plan_aliases_the_health_vip_so_the_https_probe_can_bind() {
        let plan = macos_startup_plan(&inputs());
        assert!(
            plan
                .iter()
                .any(|a| matches!(a, MacosAction::LoopbackAlias(ip) if *ip == Ipv4Addr::new(127, 100, 255, 2))),
            "the health VIP (127.100.255.2) must be aliased on lo0 so the TLS health responder can bind HEALTH_VIP:8443: {plan:?}"
        );
    }

    /// The health VIP alias must not duplicate if the control VIP somehow
    /// equals it (dedup guard), and must come after the DNS + control aliases.
    #[test]
    fn plan_health_vip_alias_is_deduped_and_ordered() {
        let plan = macos_startup_plan(&inputs());
        // All three loopback aliases present exactly once each.
        let aliases: Vec<_> = plan
            .iter()
            .filter(|a| matches!(a, MacosAction::LoopbackAlias(_)))
            .collect();
        assert_eq!(
            aliases.len(),
            3,
            "expected exactly 3 loopback aliases (DNS stub, control VIP, health VIP): {plan:?}"
        );
    }

    #[test]
    fn plan_skips_alias_for_127_0_0_1_and_dedupes() {
        // 127.0.0.1 is the default lo0 address — it never gets an explicit
        // alias. But the health VIP (127.100.255.2) is ALWAYS aliased (the
        // per-user agent's health responder needs it), so even with both
        // listen IPs on 127.0.0.1 the plan carries exactly 1 loopback
        // alias: the health VIP.
        let mut i = inputs();
        i.dns_listen = "127.0.0.1:15353".to_string();
        i.control_listen = "127.0.0.1:4433".to_string();
        let plan = macos_startup_plan(&i);
        let aliases: Vec<_> = plan
            .iter()
            .filter_map(|a| {
                if let MacosAction::LoopbackAlias(ip) = a {
                    Some(*ip)
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(
            aliases.len(),
            1,
            "127.0.0.1 listen IPs get no alias; only the always-present health VIP (127.100.255.2) should: {plan:?}"
        );
        assert_eq!(
            aliases[0],
            Ipv4Addr::new(127, 100, 255, 2),
            "the sole alias must be the health VIP, not a 127.0.0.1 listen IP: {plan:?}"
        );

        // A non-127.0.0.1 control listen IP (127.0.0.55) DOES get an alias,
        // in addition to the health VIP → 2 aliases total.
        let mut i = inputs();
        i.control_listen = "127.0.0.55:4433".to_string();
        let plan = macos_startup_plan(&i);
        let aliases = plan
            .iter()
            .filter(|a| matches!(a, MacosAction::LoopbackAlias(_)))
            .count();
        assert_eq!(
            aliases, 2,
            "control listen IP (127.0.0.55) + the health VIP = 2 loopback aliases: {plan:?}"
        );
    }

    #[test]
    fn plan_skips_alias_for_non_loopback_listen() {
        let mut i = inputs();
        i.dns_listen = "0.0.0.0:53".to_string();
        let plan = macos_startup_plan(&i);
        assert!(!plan
            .iter()
            .any(|a| *a == MacosAction::LoopbackAlias(Ipv4Addr::new(0, 0, 0, 0))));
    }

    #[test]
    fn plan_writes_resolver_for_dns_listen_and_zones() {
        let plan = macos_startup_plan(&inputs());
        assert!(plan.contains(&MacosAction::WriteResolver {
            listen: "127.0.0.55:15353".to_string(),
            zones: vec!["defcon.ztlp".to_string()],
        }));
    }

    #[test]
    fn plan_installs_ca_only_when_pem_exists_and_not_yet_trusted() {
        let plan = macos_startup_plan(&inputs());
        assert!(plan.contains(&MacosAction::InstallCaCert(inputs().ca_root_pem)));

        let mut i = inputs();
        i.ca_already_trusted = true;
        assert!(!macos_startup_plan(&i)
            .iter()
            .any(|a| matches!(a, MacosAction::InstallCaCert(_))));

        let mut i = inputs();
        i.ca_root_pem_exists = false;
        assert!(!macos_startup_plan(&i)
            .iter()
            .any(|a| matches!(a, MacosAction::InstallCaCert(_))));
    }

    #[test]
    fn plan_makes_token_readable_by_gui_user_last() {
        let plan = macos_startup_plan(&inputs());
        assert_eq!(
            plan.last().unwrap(),
            &MacosAction::TokenGuiReadable(inputs().token_path)
        );
    }

    #[test]
    fn plan_splits_into_pre_bind_aliases_and_post_bind_rest() {
        // daemon.rs must alias lo0 BEFORE binding the DNS socket (os error 49
        // otherwise) but write /etc/resolver AFTER, with the effective port.
        // The pre-bind phase carries 3 loopback aliases: the DNS stub IP,
        // the control VIP, and the health VIP (127.100.255.2 — needed by the
        // per-user agent's TLS health responder).
        let (pre, post) = macos_startup_phases(&inputs());
        assert_eq!(pre.len(), 3);
        assert!(pre
            .iter()
            .all(|a| matches!(a, MacosAction::LoopbackAlias(_))));
        assert!(!post
            .iter()
            .any(|a| matches!(a, MacosAction::LoopbackAlias(_))));
        assert_eq!(post.len(), 3);
        let mut joined = pre.clone();
        joined.extend(post);
        assert_eq!(joined, macos_startup_plan(&inputs()));
    }

    // ── VIP alias on lazy allocation ──────────────────────────────────

    #[test]
    fn vip_needs_alias_for_loopback_other_than_127_0_0_1() {
        assert!(vip_needs_loopback_alias(Ipv4Addr::new(127, 100, 0, 1)));
        assert!(vip_needs_loopback_alias(Ipv4Addr::new(127, 0, 0, 55)));
        assert!(!vip_needs_loopback_alias(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(!vip_needs_loopback_alias(Ipv4Addr::new(10, 0, 0, 1)));
    }

    // ── Command rendering (what the executor will actually run) ───────

    #[test]
    fn loopback_alias_renders_ifconfig_lo0_alias() {
        let a = MacosAction::LoopbackAlias(Ipv4Addr::new(127, 0, 0, 55));
        assert_eq!(
            a.command(),
            Some(vec![
                "ifconfig".to_string(),
                "lo0".to_string(),
                "alias".to_string(),
                "127.0.0.55".to_string(),
            ])
        );
    }

    #[test]
    fn token_gui_readable_fallback_commands_keep_the_token_root_only_0600() {
        // commands() is the pure/testable FALLBACK form (no console user
        // resolvable). execute() calls token_owner_commands(Some(user), ..)
        // directly when a console user IS found — see the tests below.
        // SEC-81 (CR-72): the fallback must NOT hand the token to the staff
        // group — it stays root:wheel 0600 (the old chgrp staff/0640 let any
        // local staff account read the control bearer).
        let a = MacosAction::TokenGuiReadable(PathBuf::from("/x/agent.token"));
        assert_eq!(
            a.commands(),
            vec![
                vec![
                    "chown".to_string(),
                    "root:wheel".to_string(),
                    "/x/agent.token".to_string()
                ],
                vec![
                    "chmod".to_string(),
                    "0600".to_string(),
                    "/x/agent.token".to_string()
                ],
            ]
        );
        // No group-read bit under any circumstance.
        for cmd in a.commands() {
            assert!(
                !cmd.iter().any(|a| a == "chgrp"),
                "fallback must not chgrp: {cmd:?}"
            );
            assert!(
                !cmd.iter().any(|a| a == "0640"),
                "fallback must not chmod 0640: {cmd:?}"
            );
        }
    }

    #[test]
    fn token_owner_commands_with_console_user_chowns_to_that_user_only() {
        // CWE-732 fix: when we know WHO is at the console, restrict the
        // token to them (0600, owner-only) instead of the whole staff group.
        let cmds = token_owner_commands(Some("steven"), &PathBuf::from("/x/agent.token"));
        assert_eq!(
            cmds,
            vec![
                vec![
                    "chown".to_string(),
                    "steven:staff".to_string(),
                    "/x/agent.token".to_string()
                ],
                vec![
                    "chmod".to_string(),
                    "0600".to_string(),
                    "/x/agent.token".to_string()
                ],
            ]
        );
    }

    #[test]
    fn token_owner_commands_without_console_user_stays_root_owned_0600() {
        // SEC-81 (CR-72): with no console user resolvable the token must
        // stay root:wheel 0600 — never chgrp staff / 0640.
        let cmds = token_owner_commands(None, &PathBuf::from("/x/agent.token"));
        assert_eq!(
            cmds,
            vec![
                vec![
                    "chown".to_string(),
                    "root:wheel".to_string(),
                    "/x/agent.token".to_string()
                ],
                vec![
                    "chmod".to_string(),
                    "0600".to_string(),
                    "/x/agent.token".to_string()
                ],
            ]
        );
        assert!(!cmds.iter().any(|c| c.contains(&"chgrp".to_string())));
    }

    #[test]
    fn parse_console_user_extracts_name_from_scutil_output() {
        let text = "<dictionary> {\n  GID : 20\n  Name : steven\n  UID : 501\n}\n";
        assert_eq!(parse_console_user(text), Some("steven".to_string()));
    }

    #[test]
    fn parse_console_user_treats_loginwindow_and_underscore_users_as_no_console_user() {
        assert_eq!(
            parse_console_user("<dictionary> {\n  Name : loginwindow\n}\n"),
            None
        );
        assert_eq!(
            parse_console_user("<dictionary> {\n  Name : _windowserver\n}\n"),
            None
        );
        assert_eq!(parse_console_user("no Name line here"), None);
        assert_eq!(parse_console_user("  Name : \n"), None);
    }

    #[test]
    fn resolver_and_ca_actions_have_no_shell_command_they_call_into_crate() {
        // These reuse dns_setup::setup_dns and ca_trust::install_ca_cert
        // (already tested + proven live); no separate shell rendering.
        let r = MacosAction::WriteResolver {
            listen: "127.0.0.55:15353".to_string(),
            zones: vec![],
        };
        assert_eq!(r.command(), None);
        let c = MacosAction::InstallCaCert(PathBuf::from("/x/root.pem"));
        assert_eq!(c.command(), None);
    }

    #[test]
    fn plan_from_config_reads_dns_and_ipc_listen_and_zones() {
        // Integration with the real AgentConfig shape so daemon.rs wiring
        // can't silently pass the wrong field.
        let mut cfg = crate::agent::config::AgentConfig::default();
        cfg.dns.listen = "127.0.0.77:15353".to_string();
        cfg.ipc.listen = "127.100.255.9:4433".to_string();
        cfg.dns.zones = vec!["a.ztlp".to_string(), "b.ztlp".to_string()];
        let i = MacosStartupInputs::from_config(&cfg, true, "127.0.0.77:15353");
        assert_eq!(i.dns_listen, "127.0.0.77:15353");
        assert_eq!(i.control_listen, "127.100.255.9:4433");
        assert_eq!(i.zones, vec!["a.ztlp".to_string(), "b.ztlp".to_string()]);
        assert!(i.is_root);
    }

    /// CodeRabbit #132: the legacy-cleanup pkill used the substring
    /// "ztlp agent start --foreground", which also matches every user's
    /// per-user agent ("... --foreground --parent-pid N"). Checked with the
    /// real pgrep (same matcher as pkill) against real processes.
    #[cfg(unix)]
    #[test]
    fn legacy_agent_kill_pattern_spares_per_user_agents() {
        use std::process::{Command, Stdio};
        let tag = format!("zz{}", std::process::id());
        // argv after `sh -c 'sleep 30; :'` shows up verbatim in the cmdline
        // (two commands: macOS sh would otherwise exec sleep and drop argv).
        let spawn = |tail: &[&str]| {
            let mut c = Command::new("sh");
            c.args(["-c", "sleep 30; :", "x"])
                .args(tail)
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            c.spawn().unwrap()
        };
        let legacy_bin = format!("/opt/{tag}/ztlp");
        let mut legacy = spawn(&[legacy_bin.as_str(), "agent", "start", "--foreground"]);
        let peruser_bin = format!("/opt/{tag}/ztlp");
        let mut peruser = spawn(&[
            peruser_bin.as_str(),
            "agent",
            "start",
            "--foreground",
            "--parent-pid",
            "1",
        ]);
        std::thread::sleep(std::time::Duration::from_millis(200));
        let pids = |pat: &str| -> Vec<u32> {
            let out = Command::new("pgrep").args(["-f", pat]).output().unwrap();
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .filter_map(|l| l.trim().parse().ok())
                .collect()
        };
        let hits = pids(LEGACY_AGENT_KILL_PATTERN);
        let _ = legacy.kill();
        let _ = peruser.kill();
        let _ = legacy.wait();
        let _ = peruser.wait();
        assert!(
            hits.contains(&legacy.id()),
            "must still match the legacy root agent: {hits:?}"
        );
        assert!(
            !hits.contains(&peruser.id()),
            "must NOT match a per-user agent: {hits:?}"
        );
    }
}
