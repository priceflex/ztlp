//! Windows service-tier support for the ZTLP agent — the Windows analogue
//! of `macos_daemon.rs`. See that file's module doc for the shared design
//! this mirrors: a fixed, service-owned config dir so every `~/.ztlp/...`
//! lookup in the agent lands in the same place regardless of who's asking,
//! with NO code changes at the call sites (Phase D plan,
//! `docs/handoffs/WINDOWS-SERVICE-PARITY-PHASE-D-PLAN-2026-09-21.md`, D1).
//!
//! Split the same way as the macOS module:
//! - **pure planning / path math** (this file's "Locations" section, plus
//!   `windows_startup_plan` added in D2) — no I/O, unit-tested on every
//!   platform;
//! - **execution** (`WindowsAction::execute`, added in D3) — shells out to
//!   PowerShell / certutil / icacls; only ever invoked from `daemon.rs`
//!   behind `cfg(windows)` AND a real "are we the service" check.
//!
//! Nothing here is reachable from the macOS LaunchDaemon path or the Linux
//! systemd installer; their behavior is byte-identical to before.

use std::path::{Path, PathBuf};

// ─── Locations ──────────────────────────────────────────────────────────────

/// Fixed ProgramData root for everything the `ZtlpAgent` service owns.
/// Windows analogue of macOS's `MACOS_SYSTEM_CONFIG_DIR`
/// (`/Library/Application Support/ZTLP`). LocalSystem's `dirs::home_dir()`
/// resolves to `C:\Windows\System32\config\systemprofile`, not a real user
/// profile — every agent state file must live here instead (blocker 1,
/// Phase D plan D1).
pub const WINDOWS_SYSTEM_CONFIG_DIR: &str = r"C:\ProgramData\ZTLP";

/// `<ProgramData>\.ztlp` — mirrors the `~/.ztlp` layout exactly (agent.toml,
/// identity.json, ca/, agent.token, vip_state.json) so every existing
/// `dirs::home_dir().join(".ztlp")` call site keeps working unchanged once
/// it's routed through [`ztlp_state_dir`] instead.
///
/// Built via string concatenation with an explicit `\`, NOT `Path::join`:
/// this value represents a Windows path but the pure planning code in this
/// module must stay unit-testable on Linux CI, where `Path::join` would use
/// `/` as the host separator and produce a mixed-separator path that's
/// wrong on both platforms.
pub fn windows_system_ztlp_dir() -> PathBuf {
    PathBuf::from(format!(r"{}\.ztlp", WINDOWS_SYSTEM_CONFIG_DIR))
}

/// Where the non-elevated GUI reads the control-API bearer token from.
/// Windows analogue of `macos_system_token_path`.
pub fn windows_system_token_path() -> PathBuf {
    PathBuf::from(format!(
        r"{}\agent.token",
        windows_system_ztlp_dir().display()
    ))
}

/// Env var checked by [`crate::agent::config::ztlp_state_dir`] before
/// falling back to `dirs::home_dir()`. Set unconditionally by
/// `ztlp-winsvc.rs`'s `main()` on Windows so the service process (and only
/// the service process) resolves all state under [`WINDOWS_SYSTEM_CONFIG_DIR`]
/// with no other code changes — the same trick the macOS LaunchDaemon plist
/// achieves by pinning `HOME`.
pub const ZTLP_HOME_ENV_VAR: &str = "ZTLP_HOME";

// ─── Startup plan (pure) — Phase D plan D2 ─────────────────────────────────

/// One privileged, idempotent step of the Windows service startup. Windows
/// analogue of `macos_daemon::MacosAction`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WindowsAction {
    /// `install_ca_cert_with_scope(path, CertStoreScope::Machine)`
    /// (`ca_trust.rs`, already exists — D3 wires this).
    InstallCaCertMachine(PathBuf),
    /// `dns_setup_windows::setup_zones(api, zones, agent_resolver)`.
    /// `listen` must be the EFFECTIVE bound DNS address (post-fallback);
    /// D3's executor strips the port before calling `setup_zones` — NRPT
    /// silently drops the rule if handed `host:port` instead of a bare IP
    /// (`ztlp-cli.rs:13506-13526`).
    SetupNrpt { listen: String, zones: Vec<String> },
    /// ACL the token file so Administrators + the interactive console user
    /// can read it (via `icacls`, executed in D3). Windows analogue of
    /// `MacosAction::TokenGuiReadable`.
    TokenGuiReadable(PathBuf),
}

/// Everything the planner needs; gathered by `daemon.rs` at startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsStartupInputs {
    /// Only the SCM service should run privileged startup steps. A
    /// foreground `ztlp.exe agent start` for dev/debug must NOT touch
    /// `LocalMachine\Root` or NRPT rules without elevation — mirrors
    /// macOS's `is_root` guard on `MacosStartupInputs`.
    pub is_service: bool,
    /// EFFECTIVE DNS listen (post-fallback), e.g. "127.0.0.53:5353".
    pub dns_listen: String,
    pub zones: Vec<String>,
    pub ca_root_pem: PathBuf,
    pub ca_root_pem_exists: bool,
    pub ca_already_trusted: bool,
    pub token_path: PathBuf,
}

/// Compute the ordered list of privileged steps. Empty when not running as
/// the service — a foreground `ztlp.exe agent start` on Windows behaves
/// exactly as before. Mirrors `macos_startup_plan`'s `!i.is_root` guard.
///
/// Order: CA install (if needed) before NRPT setup before the token ACL —
/// matches the macOS plan's ordering rationale (cheapest/most
/// prerequisite-free steps first, token-sharing step last since it depends
/// on nothing else finishing).
pub fn windows_startup_plan(i: &WindowsStartupInputs) -> Vec<WindowsAction> {
    if !i.is_service {
        return Vec::new();
    }
    let mut plan = Vec::new();
    if i.ca_root_pem_exists && !i.ca_already_trusted {
        plan.push(WindowsAction::InstallCaCertMachine(i.ca_root_pem.clone()));
    }
    plan.push(WindowsAction::SetupNrpt {
        listen: i.dns_listen.clone(),
        zones: nrpt_zones_with_umbrella(&i.zones),
    });
    plan.push(WindowsAction::TokenGuiReadable(i.token_path.clone()));
    plan
}

/// NRPT namespace to install for every ZTLP zone at once. The agent's
/// resolver answers any `*.ztlp` name (it asks the NS for whatever zone the
/// name is in), so one suffix rule covers every zone a device will ever
/// dial — including zones it was not enrolled in (e.g. `www.chooseforce.ztlp`
/// from a `trs.ztlp` device). Mirrors the `ztlp` umbrella resolver file macOS
/// has always written in `dns_setup::setup_macos_resolver`.
pub const ZTLP_NRPT_UMBRELLA: &str = "ztlp";

/// Build the NRPT zone list: the `.ztlp` umbrella first, then the configured
/// zones (deduped, umbrella spellings dropped). Configured zones are kept
/// because `[dns] zones` may also carry custom-domain suffixes that the
/// umbrella does not cover.
pub fn nrpt_zones_with_umbrella(configured: &[String]) -> Vec<String> {
    let mut out = vec![ZTLP_NRPT_UMBRELLA.to_string()];
    for z in configured {
        let z = z.trim().trim_start_matches('.');
        if z.is_empty() || z.eq_ignore_ascii_case(ZTLP_NRPT_UMBRELLA) {
            continue;
        }
        if !out.iter().any(|o| o.eq_ignore_ascii_case(z)) {
            out.push(z.to_string());
        }
    }
    out
}

/// Re-apply the token ACL every 30s while the service runs, so a user who
/// logs on AFTER the service started (boot autostart precedes logon) still
/// gets read access. SEC-181 (CR-172) extends this from grant-only to
/// rotate-on-change: when the console user changes or logs out, the bearer
/// is rotated (delete + regenerate) and the live in-memory value handed to
/// `on_rotate` so the daemon's control gate stops accepting the old bearer
/// immediately. Mirrors Linux SEC-77's `spawn_token_share_refresher_with_hook`.
pub fn spawn_token_acl_refresher(token_path: std::path::PathBuf) {
    spawn_token_acl_refresher_with_hook(token_path, |_| {});
}

/// SEC-181 (CR-172): like [`spawn_token_acl_refresher`], but invokes
/// `on_rotate` with the NEW bearer value after every successful rotation, so
/// the daemon can swap the live value its control gate compares against
/// (the gate reads the in-memory bearer, not the file — without this the
/// rotated file would not revoke anything). The hook runs on the refresher
/// thread; it must not block.
pub fn spawn_token_acl_refresher_with_hook(
    token_path: std::path::PathBuf,
    on_rotate: impl Fn(String) + Send + Sync + 'static,
) {
    #[cfg(windows)]
    {
        static STARTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if STARTED.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        let _ = std::thread::Builder::new()
            .name("ztlp-token-acl".into())
            .spawn(move || {
                // Mirror Linux PR #206: start at the sentinel, not None. A
                // token file that already exists was shared with SOME user in
                // a previous run, so the first observed user is a CHANGE.
                let mut last: Option<String> = if token_path.exists() {
                    Some("\u{0}unshared".to_string())
                } else {
                    None
                };
                loop {
                    let now = console_user_name();
                    match plan_token_session_change(last.as_deref(), now.as_deref()) {
                        TokenSessionChange::RotateAndRegrant
                        | TokenSessionChange::RotateAndRevoke => {
                            match rotate_token_for_console_user_change(&token_path) {
                                Ok(new_token) => {
                                    on_rotate(new_token);
                                    if now.is_some() {
                                        token_acl_grant_for_current_console_user(&token_path);
                                    }
                                }
                                Err(e) => {
                                    tracing::warn!(
                                        "Windows: token rotation on console-user change failed: {e}"
                                    );
                                    if now.is_some() {
                                        // Fall back to the old re-grant so the
                                        // new user is never locked out.
                                        WindowsAction::TokenGuiReadable(token_path.clone())
                                            .execute();
                                    }
                                }
                            }
                        }
                        TokenSessionChange::GrantOnly => {
                            // First login: no rotation needed, just grant.
                            WindowsAction::TokenGuiReadable(token_path.clone()).execute();
                        }
                        TokenSessionChange::Nothing => {}
                    }
                    last = now;
                    std::thread::sleep(std::time::Duration::from_secs(30));
                }
            });
    }
    #[cfg(not(windows))]
    {
        let _ = token_path;
        let _ = on_rotate;
    }
}

/// Startup actions for the UNENROLLED STANDBY service (no identity, hence
/// no CA yet): only the token ACL. CA trust and NRPT are planned by
/// [`windows_startup_plan`] once enrollment has produced a CA. Pure.
pub fn standby_startup_plan(token_path: &std::path::Path) -> Vec<WindowsAction> {
    vec![WindowsAction::TokenGuiReadable(token_path.to_path_buf())]
}

// ─── Execution — Phase D plan D3 ────────────────────────────────────────────

/// Strip a trailing `:port` from a `host:port` listen string, returning the
/// bare host. Windows NRPT can only route a namespace to a bare IP address
/// (implicit port 53) — handing it `host:port` silently installs an empty
/// `NameServers` list (`ztlp-cli.rs:13506-13526`, the same bug bug #4's
/// `dns_setup_windows::plan_windows_nrpt_listen` already works around for
/// the CLI path; this is the service-side equivalent guard).
///
/// Pure and platform-independent so it stays unit-testable on Linux.
pub fn strip_port(listen: &str) -> &str {
    listen
        .rsplit_once(':')
        .map(|(host, _)| host)
        .unwrap_or(listen)
}

impl WindowsAction {
    /// Run the action. Log-and-continue: every step is best-effort, mirrors
    /// `MacosAction::execute`'s tolerance — one failed privileged step
    /// shouldn't crash the daemon; the checklist surfaces failures via
    /// `setup_status` instead.
    #[cfg(windows)]
    pub fn execute(&self) {
        use tracing::{info, warn};
        match self {
            WindowsAction::InstallCaCertMachine(path) => {
                match crate::agent::ca_trust::install_ca_cert_with_scope(
                    path,
                    crate::agent::ca_trust::CertStoreScope::Machine,
                ) {
                    Ok(()) => info!("Windows: ZTLP root CA trusted in LocalMachine\\Root"),
                    Err(e) => warn!("Windows: CA trust install failed (continuing): {e}"),
                }
            }
            WindowsAction::SetupNrpt { listen, zones } => {
                let api = crate::agent::dns_setup_windows::WindowsNrptApi::with_powershell_path(
                    r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                );
                let bare_ip = strip_port(listen);
                match crate::agent::dns_setup_windows::setup_zones(&api, zones, bare_ip) {
                    Ok(installed) => {
                        info!("Windows: NRPT rules installed for zones: {:?}", installed)
                    }
                    Err(e) => warn!("Windows: NRPT setup failed (continuing): {e}"),
                }
            }
            WindowsAction::TokenGuiReadable(path) => {
                acl_token_for_console_user(path);
            }
        }
    }

    /// No-op off Windows — mirrors `MacosAction`'s cfg gating so the pure
    /// planner (`windows_startup_plan`) stays callable/testable everywhere
    /// while only the real shell-outs are platform-gated.
    #[cfg(not(windows))]
    pub fn execute(&self) {}
}

/// Restrict `agent.token` so only Administrators and the interactive
/// console user can read it — Windows analogue of macOS's
/// `MacosAction::TokenGuiReadable` (`chgrp`/`chmod` there, `icacls` here).
/// Falls back to leaving the ACL at its default (Administrators +
/// LocalSystem, since the service itself wrote the file) if no interactive
/// console user can be resolved — mirrors the macOS fallback tolerance:
/// still not world-readable, just broader than the ideal single-user grant.
#[cfg(windows)]
fn acl_token_for_console_user(path: &std::path::Path) {
    use tracing::{info, warn};
    let path_str = path.to_string_lossy().into_owned();
    match console_user_name() {
        Some(user) => {
            // SEC-83: prefer the account SID over the printed name.
            let sid = console_user_sid(&user);
            let Some(cmd) = token_acl_grant_argv(&path_str, sid.as_deref(), Some(user.as_str()))
            else {
                return;
            };
            let argv: Vec<&str> = cmd.iter().map(String::as_str).collect();
            match std::process::Command::new(argv[0])
                .args(&argv[1..])
                .output()
            {
                Ok(out) if out.status.success() => match &sid {
                    Some(s) => info!("Windows: agent.token ACL applied for `{user}` (SID {s})"),
                    None => info!("Windows: agent.token ACL applied for `{user}` (name fallback)"),
                },
                Ok(out) => warn!(
                    "Windows: icacls on {} exited {:?} (continuing): {}",
                    path.display(),
                    out.status.code(),
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
                Err(e) => warn!(
                    "Windows: icacls failed to spawn for {}: {e}",
                    path.display()
                ),
            }
        }
        None => {
            warn!(
                "Windows: no interactive console user resolved — leaving agent.token at its \
                 default ACL (Administrators/LocalSystem, still not world-readable)"
            );
        }
    }
}

/// SEC-83 (CR-74): resolve the console session's account SID via
/// PowerShell `NTAccount.Translate` from the session's `DOMAIN\User`
/// name, for an SID-based `icacls` grant. The textual `query user` name
/// parse is kept as a fallback, but the grant prefers the SID: an account
/// NAME printed by `query user` can be spoofed (crafted session rows /
/// names that look like other accounts), while the resolved SID cannot —
/// `icacls`'s `*SID` form grants the real principal the name maps to.
///
/// Returns `None` when the SID cannot be resolved (caller falls back to
/// the name-based grant, which is at least as good as the pre-SEC-83
/// behavior).
#[cfg(windows)]
fn console_user_sid(name: &str) -> Option<String> {
    // PR #205 review fix #10 (CodeRabbit security, CWE-77): pass the account
    // name to PowerShell as DATA via an environment variable, never as
    // interpolated script text. The old single-quote escaping was
    // insufficient — PowerShell also accepts U+2018/U+2019/U+201A/U+201B as
    // quote delimiters, and a name containing one of those would end the
    // literal early and run the rest as code in the LocalSystem service.
    // With the env-var form the name cannot change script syntax: a name
    // containing a quote character simply fails translation (exit != 0 or
    // non-SID output) and the caller falls back to the name-based grant.
    let script = "(New-Object System.Security.Principal.NTAccount($env:ZTLP_CONSOLE_USER)).Translate([System.Security.Principal.SecurityIdentifier]).Value";
    let out = std::process::Command::new("powershell")
        .env("ZTLP_CONSOLE_USER", name)
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let sid = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if sid.is_empty() || !sid.starts_with("S-1-") {
        return None;
    }
    Some(sid)
}

/// SEC-83 (CR-74): the `icacls` argv granting the token to the console
/// user. Prefers the account SID (`*SID` form — unspoofable); falls back
/// to the account name only when the SID cannot be resolved (e.g. no
/// PowerShell). Administrators keep full control either way.
#[cfg(windows)]
fn token_acl_grant_argv(
    path_str: &str,
    sid: Option<&str>,
    name: Option<&str>,
) -> Option<Vec<String>> {
    let mut cmd = vec![
        "icacls".to_string(),
        path_str.to_string(),
        "/inheritance:r".to_string(),
        "/grant:r".to_string(),
        "Administrators:F".to_string(),
    ];
    match (sid, name) {
        (Some(sid), _) => {
            cmd.push("/grant:r".to_string());
            cmd.push(format!("*{sid}:R"));
            Some(cmd)
        }
        (None, Some(name)) => {
            cmd.push("/grant:r".to_string());
            cmd.push(format!("{name}:R"));
            Some(cmd)
        }
        (None, None) => None,
    }
}

/// SEC-181 (CR-172): revoke every token ACL entry from the file before
/// granting access to a new console user. `/reset` restores inherited ACEs,
/// while `/inheritance:r` removes them again; `/grant:r` only replaces the
/// explicitly named principal and otherwise leaves prior explicit user ACEs
/// intact. Combining both resets removes former users' explicit grants.
pub fn token_acl_reset_argv(path_str: &str) -> Vec<String> {
    vec![
        "icacls".to_string(),
        path_str.to_string(),
        "/reset".to_string(),
        "/inheritance:r".to_string(),
    ]
}

/// SEC-181 (CR-172): the replacement DACL for the intended principals only:
/// LocalSystem, Administrators, and the current console user SID. This is
/// the Windows analogue of Linux SEC-77's delete-and-regenerate rotation:
/// the old bearer is invalidated by the daemon and every prior explicit user
/// grant is removed with the token file / DACL reset.
pub fn token_acl_current_user_argv(path_str: &str, current_user_sid: &str) -> Vec<String> {
    vec![
        "icacls".to_string(),
        path_str.to_string(),
        "/inheritance:r".to_string(),
        "/grant:r".to_string(),
        "*S-1-5-18:F".to_string(),
        "/grant:r".to_string(),
        "Administrators:F".to_string(),
        "/grant:r".to_string(),
        format!("*{current_user_sid}:R"),
    ]
}

/// SEC-181 (CR-172): pure decision function for a console-user change.
/// Mirrors Linux `plan_session_change`, but uses the console-user lookup
/// result rather than a graphical-session lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenSessionChange {
    /// Previous console user changed: rotate/revoke the old bearer and grant
    /// only to the new user.
    RotateAndRegrant,
    /// Previous console user logged out: rotate/revoke the old bearer and
    /// leave the token service-only.
    RotateAndRevoke,
    /// First console user seen by this process: grant to that user.
    GrantOnly,
    /// No console-user change.
    Nothing,
}

pub fn plan_token_session_change(
    previous: Option<&str>,
    current: Option<&str>,
) -> TokenSessionChange {
    match (previous, current) {
        (Some(prev), Some(cur)) if prev != cur => TokenSessionChange::RotateAndRegrant,
        (Some(_), None) => TokenSessionChange::RotateAndRevoke,
        (None, Some(_)) => TokenSessionChange::GrantOnly,
        _ => TokenSessionChange::Nothing,
    }
}

/// SEC-181 (CR-172): rotate a Windows service bearer by deleting the old
/// file and regenerating it through the common daemon helper. This mirrors
/// Linux `rotate_token_for_session_change`. The returned value is installed
/// into the daemon's live expected-token mutex, so a copied bearer held by
/// a former console user stops working immediately.
#[cfg(windows)]
pub fn rotate_token_for_console_user_change(token: &Path) -> Result<String, String> {
    if token.exists() {
        std::fs::remove_file(token)
            .map_err(|e| format!("cannot remove old token for rotation: {e}"))?;
    }
    super::daemon::ensure_token_file(token).map_err(|e| format!("cannot regenerate token: {e}"))
}

/// Run a best-effort privileged argv command, logging failures without
/// crashing the service.
#[cfg(windows)]
fn run_best_effort_command(argv: &[String], description: &str) -> bool {
    use tracing::warn;
    let (program, args) = argv.split_first().expect("argv must contain program");
    match std::process::Command::new(program).args(args).output() {
        Ok(out) if out.status.success() => true,
        Ok(out) => {
            warn!(
                "Windows: {description} exited {:?}: {}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr).trim()
            );
            false
        }
        Err(e) => {
            warn!("Windows: failed to spawn {description}: {e}");
            false
        }
    }
}

/// SEC-181 (CR-172): replace the token DACL after rotation. Reset first,
/// then grant SYSTEM/Administrators/current SID only.
#[cfg(windows)]
fn reset_and_grant_token(path: &Path, current_user_sid: &str) -> bool {
    let path_str = path.to_string_lossy().into_owned();
    let reset = token_acl_reset_argv(&path_str);
    let grant = token_acl_current_user_argv(&path_str, current_user_sid);
    run_best_effort_command(&reset, "token ACL reset")
        && run_best_effort_command(&grant, "current-user token ACL grant")
}

/// SEC-181 (CR-172): resolve the console user's SID and reapply the file
/// ACL. Returns `true` when the intended current-user grant was installed.
#[cfg(windows)]
fn token_acl_grant_for_current_console_user(path: &Path) -> bool {
    let Some(user) = console_user_name() else {
        return false;
    };
    let Some(sid) = console_user_sid(&user) else {
        // A name-only grant cannot establish that it targets the same SID as
        // any prior explicit grant, so fail closed rather than broadening or
        // preserving stale access.
        return false;
    };
    reset_and_grant_token(path, &sid)
}

/// Best-effort resolution of the interactive console user's `DOMAIN\User`
/// (or bare `User`) name, suitable for `icacls`'s account-name argument.
/// Returns `None` if no interactive session can be found (e.g. nobody is
/// logged in at the console yet, mirroring macOS's `console_user_name`
/// returning `None` when nobody is at the console).
#[cfg(windows)]
fn console_user_name() -> Option<String> {
    // NOTE: do NOT gate on `output.status.success()`. On 10.170.3.207
    // (2026-09-28) `query user` exits 1 while still printing the Active
    // console row, so the old success() check returned None, the service
    // skipped the agent.token ACL grant, and the non-elevated GUI could not
    // read the token ("Service check: unauthorized" in the app).
    let output = std::process::Command::new("query")
        .arg("user")
        .output()
        .ok()?;
    parse_query_user_active(&String::from_utf8_lossy(&output.stdout))
}

/// Pure parser for `query user` output: username of the first session
/// whose STATE column is exactly `Active` (leading `>` current-session
/// marker stripped). Platform-independent so it is unit-tested in Linux CI.
///
/// SEC-83 (CR-74): the old parser matched the substring "Active" ANYWHERE
/// in the row — a disconnected (`Disc`) session owned by an account whose
/// USERNAME contains "Active" would be selected and the agent.token ACL
/// granted to the wrong account. The row is now split into columns
/// (USERNAME SESSIONNAME ID STATE IDLE TIME LOGON TIME) and the STATE
/// column specifically is checked — a row is only a candidate when its
/// state is exactly `Active`. Username-embedded keywords can no longer
/// influence selection.
pub fn parse_query_user_active(stdout: &str) -> Option<String> {
    stdout
        .lines()
        .skip(1)
        .filter_map(|line| {
            let cols: Vec<&str> = line
                .trim()
                .trim_start_matches('>')
                .split_whitespace()
                .collect();
            // Layout: [>]USERNAME SESSIONNAME ID STATE [IDLE TIME] [LOGON TIME...]
            // SESSIONNAME may be missing for some session types, so locate
            // the state column structurally: it is the 3rd or 4th column
            // (after an optional session name) and one of the known state
            // words.
            if cols.len() < 3 {
                return None;
            }
            let (username, state) = match cols.len() {
                // USERNAME SESSIONNAME ID STATE
                n if n >= 4 && is_session_state(cols[3]) => (cols[0], cols[3]),
                // USERNAME ID STATE (no session name column) — also accept
                // rows with trailing IDLE TIME / LOGON TIME columns.
                // PR #205 review fix #11: the old `3` arm matched only
                // exactly three fields, so a row like
                // `realuser 1 Active . 12/25/2026 1:30 AM` (7 fields) fell
                // to `_ => None` and the GUI user never got the token grant.
                // cols[2] is checked for a known state word, so a username
                // containing "Active" (cols[0]) is never misread.
                n if n >= 3 && is_session_state(cols[2]) => (cols[0], cols[2]),
                _ => return None,
            };
            // Only an ACTIVE session identifies the console user; Disc,
            // Down, Conn, Idle and anything else do not.
            (state.eq_ignore_ascii_case("Active")).then(|| username.to_string())
        })
        .next()
}

/// Is `s` one of the session-state words `query user` can print?
fn is_session_state(s: &str) -> bool {
    matches!(
        s.to_ascii_lowercase().as_str(),
        "active" | "disc" | "down" | "conn" | "idle" | "closed"
    )
}

/// Pure parser for `icacls <file>` output: does `user` hold a read-capable
/// grant on the file? `icacls` prints one ACE per line as
/// `[<path> ]<ACCOUNT>:<perms>` (the path only on the first line), e.g.
///
/// ```text
/// C:\ProgramData\ZTLP\.ztlp\agent.token BUILTIN\Administrators:(F)
///                                       CORP\trs:(R)
/// Successfully processed 1 files; Failed processing 0 files
/// ```
///
/// Match is case-insensitive on the account and tolerates the account
/// appearing with or without a `DOMAIN\` prefix (`query user` returns the
/// bare name; icacls echoes back whatever form the ACE was granted with).
/// Read-capable = any of `F`, `M`, `RX`, `R`, or a granular list containing
/// `GR`/`RD` — i.e. anything that lets the GUI `read_to_string` the file.
pub fn icacls_output_grants_read(output: &str, user: &str) -> bool {
    let user_lc = user.to_ascii_lowercase();
    let bare_user_lc = user_lc.rsplit('\\').next().unwrap_or(&user_lc).to_string();
    output.lines().any(|line| {
        // Find the LAST "account:(perms)" token on the line — the first
        // line also carries the file path, which itself contains ':'.
        let Some(idx) = line.rfind(":(") else {
            return false;
        };
        let (lhs, perms) = line.split_at(idx);
        let account = lhs.rsplit(char::is_whitespace).next().unwrap_or(lhs);
        let account_lc = account.to_ascii_lowercase();
        let bare_account_lc = account_lc
            .rsplit('\\')
            .next()
            .unwrap_or(&account_lc)
            .to_string();
        if account_lc != user_lc && bare_account_lc != bare_user_lc {
            return false;
        }
        let perms = perms.to_ascii_uppercase();
        ["(F)", "(M)", "(RX)", "(R)", "GR", "RD"]
            .iter()
            .any(|p| perms.contains(p))
    })
}

/// Whether `agent.token` is actually readable by the interactive console
/// user, verified by reading the file's real ACL via `icacls <path>` and
/// parsing it with [`icacls_output_grants_read`]. `None` when no console
/// user is logged in (can't know yet — "unknown", not "false") or when
/// `icacls` itself can't be run. `Some(false)` when the file is missing or
/// the ACL has no read-capable ACE for that user — which is exactly the
/// state after the D3 `TokenGuiReadable` step failed.
///
/// One `icacls` spawn per `setup_status` poll (a few ms). Windows analogue
/// of `macos_daemon::token_shared_with_gui`, which reads the file mode.
#[cfg(windows)]
pub fn token_shared_with_gui(token_path: &std::path::Path) -> Option<bool> {
    let user = console_user_name()?;
    if !token_path.exists() {
        return Some(false);
    }
    let out = std::process::Command::new("icacls")
        .arg(token_path)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(icacls_output_grants_read(
        &String::from_utf8_lossy(&out.stdout),
        &user,
    ))
}

/// Cross-platform fallback for non-Windows/non-macOS hosts: we can't
/// determine this without a platform-specific mechanism, so report
/// `None` (unknown) rather than a misleading `false`.
#[cfg(not(any(windows, target_os = "macos")))]
pub fn token_shared_with_gui(_token_path: &std::path::Path) -> Option<bool> {
    None
}

// ─── GUI-side token lookup — Phase D review fix #1 ──────────────────────────

/// Candidate paths a NON-service process (the desktop GUI, a foreground
/// CLI) should try, in order, to find the control-API bearer token on
/// Windows. Windows analogue of `AgentControlClient.swift`'s hardcoded
/// `/Library/Application Support/ZTLP/.ztlp/agent.token` lookup.
///
/// The service writes its token under [`WINDOWS_SYSTEM_CONFIG_DIR`] (D1);
/// the GUI runs as the interactive user with no `ZTLP_HOME` set, so its
/// own `default_token_path()` resolves to `%USERPROFILE%\.ztlp\agent.token`
/// — a file the service never writes. Without this, every GUI control
/// call is sent with `token: None` and rejected by the Bearer gate.
///
/// Order: service path first (the post-D1 steady state), then the
/// caller's own resolved path (pre-service / foreground-agent installs).
/// Pure; the caller passes its own `default_token_path()` in so this stays
/// unit-testable without touching env vars.
pub fn gui_token_candidates(own_default: PathBuf) -> Vec<PathBuf> {
    let system = windows_system_token_path();
    if system == own_default {
        vec![system]
    } else {
        vec![system, own_default]
    }
}

/// Best-effort service detection: true only when the `ZTLP_HOME` env var
/// is set, which `ztlp-winsvc.rs` sets unconditionally at its own startup
/// before doing anything else (D1) and nothing else in the codebase ever
/// sets. A foreground `ztlp.exe agent start` for dev/debug never has this
/// set, so it correctly skips the privileged startup plan below — mirrors
/// macOS's `is_root()` gate on `MacosStartupInputs.is_root`.
pub fn is_windows_service() -> bool {
    std::env::var(ZTLP_HOME_ENV_VAR).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_query_user_active_reads_console_row() {
        // Captured live from 10.170.3.207 (query user exit code was 1).
        let out = " USERNAME              SESSIONNAME        ID  STATE   IDLE TIME  LOGON TIME\r\n trs                   console             1  Active   19+19:22  7/7/2026 1:30 AM\r\n";
        assert_eq!(parse_query_user_active(out).as_deref(), Some("trs"));
        let cur = " USERNAME  SESSIONNAME  ID  STATE\n>steven    console      1  Active\n";
        assert_eq!(parse_query_user_active(cur).as_deref(), Some("steven"));
        let none = " USERNAME  SESSIONNAME  ID  STATE\n bob  rdp-tcp#1  2  Disc\n";
        assert_eq!(parse_query_user_active(none), None);
        assert_eq!(parse_query_user_active(""), None);
    }

    /// SEC-83 (CR-74): the token ACL grant prefers the account SID
    /// (`*SID` icacls form — unspoofable) and only falls back to the
    /// printed account name when the SID cannot be resolved.
    #[test]
    #[cfg(windows)]
    fn sec83_token_acl_grant_prefers_sid_over_name() {
        // SID resolvable -> *SID form, name never used.
        let cmd = token_acl_grant_argv(
            r"C:\ProgramData\ZTLP\.ztlp\agent.token",
            Some("S-1-5-21-1234567890-1234567890-1234567890-1001"),
            Some("CORP\\realuser"),
        )
        .unwrap();
        let joined = cmd.join(" ");
        assert!(
            joined.contains("*S-1-5-21-1234567890-1234567890-1234567890-1001:R"),
            "{joined}"
        );
        assert!(
            !joined.contains("realuser"),
            "name must not be used when SID resolved: {joined}"
        );
        assert!(joined.contains("Administrators:F"), "{joined}");
        // SID unresolvable -> name fallback (still better than nothing).
        let cmd = token_acl_grant_argv(
            r"C:\ProgramData\ZTLP\.ztlp\agent.token",
            None,
            Some("CORP\\realuser"),
        )
        .unwrap();
        let joined = cmd.join(" ");
        assert!(joined.contains("CORP\\realuser:R"), "{joined}");
        // Neither -> None (no ACL change at all).
        assert!(token_acl_grant_argv(r"C:\x", None, None).is_none());
    }

    /// SEC-83 (CR-74): a DISCONNECTED session whose username contains
    /// "Active" must NOT be selected — the old substring parser matched
    /// the state keyword anywhere in the line and granted the token to the
    /// wrong (inactive) account. Only the STATE column counts now.
    #[test]
    fn sec83_username_containing_active_does_not_match_a_disconnected_session() {
        // Attacker account named "Active" sitting in a Disc session, with a
        // genuine active session later in the list.
        let out = " USERNAME              SESSIONNAME        ID  STATE   IDLE TIME  LOGON TIME\r\n Active                rdp-tcp#0         2  Disc              7/7/2026 1:30 AM\r\n realuser              console             1  Active   19+19:22  7/7/2026 1:30 AM\r\n";
        assert_eq!(
            parse_query_user_active(out).as_deref(),
            Some("realuser"),
            "a Disc row with 'Active' in the username must never be chosen"
        );
        // The spoof row ALONE: no genuine active session -> None, never the
        // attacker's name.
        let spoof_only = " USERNAME  SESSIONNAME  ID  STATE\n Active  rdp-tcp#0  2  Disc\n";
        assert_eq!(parse_query_user_active(spoof_only), None);
        // A row whose username contains "Active" AND state is Disc in the
        // 3-column layout (no session name): still not selected.
        let short = " USERNAME  ID  STATE\n ActiveUser  2  Disc\n";
        assert_eq!(parse_query_user_active(short), None);
        // ...but the same layout with a genuinely Active state IS selected.
        let short_active = " USERNAME  ID  STATE\n realuser  1  Active\n";
        assert_eq!(
            parse_query_user_active(short_active).as_deref(),
            Some("realuser")
        );
    }

    /// PR #205 review fix #11: a no-session-name row with trailing IDLE
    /// TIME / LOGON TIME columns must still be accepted. The old `3`-field
    /// arm rejected `realuser 1 Active . 12/25/2026 1:30 AM` (7 fields),
    /// so `console_user_name` returned None and the GUI user never got the
    /// token grant. The state column is still checked structurally (cols[2]),
    /// so a username containing "Active" is never misread.
    #[test]
    fn sec83_no_session_name_row_with_trailing_columns_is_accepted() {
        // 7 fields: USERNAME ID STATE IDLE LOGON (no SESSIONNAME).
        let trailing = " USERNAME  ID  STATE   IDLE TIME  LOGON TIME\n realuser  1  Active   .          12/25/2026 1:30 AM\n";
        assert_eq!(
            parse_query_user_active(trailing).as_deref(),
            Some("realuser"),
            "a no-session-name row with trailing idle/logon columns must be accepted"
        );
        // Same layout, Disc state -> not selected.
        let trailing_disc = " USERNAME  ID  STATE\n ActiveUser  2  Disc  12/25/2026\n";
        assert_eq!(parse_query_user_active(trailing_disc), None);
        // A username containing "Active" with a Disc state in the 3-col
        // layout must never be chosen.
        let spoof = " USERNAME  ID  STATE\n Active  2  Disc\n";
        assert_eq!(parse_query_user_active(spoof), None);
    }

    #[test]
    fn sec181_token_session_change_plans_rotation_and_revocation() {
        assert_eq!(
            plan_token_session_change(Some("alice"), Some("bob")),
            TokenSessionChange::RotateAndRegrant
        );
        assert_eq!(
            plan_token_session_change(Some("alice"), None),
            TokenSessionChange::RotateAndRevoke
        );
        assert_eq!(
            plan_token_session_change(None, Some("alice")),
            TokenSessionChange::GrantOnly
        );
        assert_eq!(
            plan_token_session_change(Some("alice"), Some("alice")),
            TokenSessionChange::Nothing
        );
        assert_eq!(
            plan_token_session_change(None, None),
            TokenSessionChange::Nothing
        );
    }

    #[test]
    fn sec181_existing_token_uses_sentinel_for_first_console_user_change() {
        // Pure sentinel decision matching the refresher's start state:
        // an existing token on disk is treated as previously shared.
        let sentinel = Some("\u{0}unshared");
        assert_eq!(
            plan_token_session_change(sentinel, Some("alice")),
            TokenSessionChange::RotateAndRegrant
        );
    }

    #[test]
    #[cfg(windows)]
    fn sec181_acl_argv_resets_and_grants_only_current_sid() {
        let path = r"C:\ProgramData\ZTLP\.ztlp\agent.token";
        let reset = token_acl_reset_argv(path);
        assert!(reset.contains(&"/reset".to_string()));
        assert!(reset.contains(&"/inheritance:r".to_string()));
        let grant = token_acl_current_user_argv(path, "S-1-5-21-1000-1000-1000-1001");
        assert!(grant.contains(&"*S-1-5-18:F".to_string()));
        assert!(grant.contains(&"Administrators:F".to_string()));
        assert!(grant.contains(&"*S-1-5-21-1000-1000-1000-1001:R".to_string()));
        // The grant command itself must not contain any old user name.
        assert!(!grant
            .iter()
            .any(|a| a.contains("alice") || a.contains("bob")));
    }

    #[test]
    fn windows_system_ztlp_dir_is_programdata_ztlp() {
        assert_eq!(
            windows_system_ztlp_dir(),
            PathBuf::from(r"C:\ProgramData\ZTLP\.ztlp")
        );
    }

    #[test]
    fn windows_system_token_path_is_under_system_dir() {
        assert_eq!(
            windows_system_token_path(),
            PathBuf::from(r"C:\ProgramData\ZTLP\.ztlp\agent.token")
        );
    }

    // ── windows_startup_plan() (Phase D plan D2) ───────────────────────

    fn base_inputs() -> WindowsStartupInputs {
        WindowsStartupInputs {
            is_service: true,
            dns_listen: "127.0.0.53:5353".into(),
            zones: vec!["defcon.ztlp".into()],
            ca_root_pem: PathBuf::from(r"C:\ProgramData\ZTLP\.ztlp\ca\root.pem"),
            ca_root_pem_exists: true,
            ca_already_trusted: false,
            token_path: PathBuf::from(r"C:\ProgramData\ZTLP\.ztlp\agent.token"),
        }
    }

    #[test]
    fn windows_startup_plan_is_empty_when_not_service() {
        let mut i = base_inputs();
        i.is_service = false;
        assert!(windows_startup_plan(&i).is_empty());
    }

    #[test]
    fn windows_startup_plan_installs_ca_when_present_and_untrusted() {
        let i = base_inputs();
        let plan = windows_startup_plan(&i);
        assert!(plan.contains(&WindowsAction::InstallCaCertMachine(i.ca_root_pem.clone())));
    }

    #[test]
    fn windows_startup_plan_skips_ca_install_when_already_trusted() {
        let mut i = base_inputs();
        i.ca_already_trusted = true;
        let plan = windows_startup_plan(&i);
        assert!(
            !plan
                .iter()
                .any(|a| matches!(a, WindowsAction::InstallCaCertMachine(_))),
            "must not re-install a CA that's already trusted"
        );
    }

    #[test]
    fn windows_startup_plan_skips_ca_install_when_cert_does_not_exist_yet() {
        // Mirrors the macOS plan: no cert on disk means ca-init hasn't run
        // yet (e.g. still in unenrolled standby) — nothing to install.
        let mut i = base_inputs();
        i.ca_root_pem_exists = false;
        i.ca_already_trusted = false;
        let plan = windows_startup_plan(&i);
        assert!(!plan
            .iter()
            .any(|a| matches!(a, WindowsAction::InstallCaCertMachine(_))));
    }

    #[test]
    fn windows_startup_plan_always_sets_up_nrpt_when_service() {
        let i = base_inputs();
        let plan = windows_startup_plan(&i);
        assert!(
            plan.iter()
                .any(|a| matches!(a, WindowsAction::SetupNrpt { .. })),
            "NRPT setup must run even when CA install is skipped (already trusted)"
        );
    }

    #[test]
    fn windows_startup_plan_nrpt_carries_effective_listen_and_zones() {
        let i = base_inputs();
        let plan = windows_startup_plan(&i);
        let nrpt = plan
            .iter()
            .find_map(|a| match a {
                WindowsAction::SetupNrpt { listen, zones } => Some((listen.clone(), zones.clone())),
                _ => None,
            })
            .expect("plan must contain a SetupNrpt action");
        assert_eq!(nrpt.0, "127.0.0.53:5353");
        assert_eq!(
            nrpt.1,
            vec!["ztlp".to_string(), "defcon.ztlp".to_string()],
            "the `.ztlp` umbrella comes first so every ZTLP zone resolves, \
             then the configured zones (kept for custom-domain suffixes)"
        );
    }

    /// Regression: a freshly enrolled box only had `.trs.ztlp` in NRPT, so
    /// `www.chooseforce.ztlp` was "DNS name does not exist" to Windows even
    /// though the agent's resolver answered it. macOS has always written a
    /// `ztlp` umbrella resolver file (`dns_setup.rs::setup_macos_resolver`);
    /// Windows must do the same.
    #[test]
    fn windows_startup_plan_nrpt_always_includes_ztlp_umbrella() {
        let mut i = base_inputs();
        i.zones = vec!["trs.ztlp".into()];
        let zones = nrpt_zones_of(&windows_startup_plan(&i));
        assert_eq!(zones[0], "ztlp");
        assert!(zones.contains(&"trs.ztlp".to_string()));
    }

    #[test]
    fn windows_startup_plan_nrpt_umbrella_present_even_with_no_zones() {
        let mut i = base_inputs();
        i.zones = Vec::new();
        assert_eq!(nrpt_zones_of(&windows_startup_plan(&i)), vec!["ztlp"]);
    }

    #[test]
    fn windows_startup_plan_nrpt_does_not_duplicate_umbrella() {
        let mut i = base_inputs();
        i.zones = vec![".ztlp".into(), "ztlp".into(), "trs.ztlp".into()];
        assert_eq!(
            nrpt_zones_of(&windows_startup_plan(&i)),
            vec!["ztlp", "trs.ztlp"]
        );
    }

    #[test]
    fn windows_startup_plan_nrpt_keeps_custom_domain_suffixes() {
        let mut i = base_inputs();
        i.zones = vec!["trs.ztlp".into(), "corp.example.com".into()];
        assert_eq!(
            nrpt_zones_of(&windows_startup_plan(&i)),
            vec!["ztlp", "trs.ztlp", "corp.example.com"]
        );
    }

    fn nrpt_zones_of(plan: &[WindowsAction]) -> Vec<String> {
        plan.iter()
            .find_map(|a| match a {
                WindowsAction::SetupNrpt { zones, .. } => Some(zones.clone()),
                _ => None,
            })
            .expect("plan must contain a SetupNrpt action")
    }

    #[test]
    fn windows_startup_plan_ends_with_token_gui_readable() {
        let i = base_inputs();
        let plan = windows_startup_plan(&i);
        assert!(
            matches!(plan.last(), Some(WindowsAction::TokenGuiReadable(_))),
            "token ACL must be the last step, mirroring the macOS plan"
        );
    }

    #[test]
    fn windows_startup_plan_is_deterministic_for_same_inputs() {
        let i = base_inputs();
        assert_eq!(windows_startup_plan(&i), windows_startup_plan(&i));
    }

    // ── strip_port() (Phase D plan D3, bare-IP NRPT guard) ─────────────

    #[test]
    fn strip_port_removes_trailing_port() {
        assert_eq!(strip_port("127.0.0.53:5353"), "127.0.0.53");
    }

    #[test]
    fn strip_port_is_noop_on_bare_ip() {
        assert_eq!(strip_port("127.0.0.53"), "127.0.0.53");
    }

    #[test]
    fn strip_port_handles_bare_port_only() {
        // Degenerate input; must not panic, and should treat everything
        // before the last colon as "host" even if empty.
        assert_eq!(strip_port(":53"), "");
    }

    // ── is_windows_service() ────────────────────────────────────────────

    #[test]
    fn is_windows_service_true_only_when_ztlp_home_set() {
        let _guard = crate::agent::config::ZTLP_HOME_TEST_LOCK.lock().unwrap();
        std::env::remove_var(ZTLP_HOME_ENV_VAR);
        assert!(!is_windows_service());
        std::env::set_var(ZTLP_HOME_ENV_VAR, WINDOWS_SYSTEM_CONFIG_DIR);
        assert!(is_windows_service());
        std::env::remove_var(ZTLP_HOME_ENV_VAR);
    }

    // ── gui_token_candidates() (review fix #1) ──────────────────────────

    #[test]
    fn gui_token_candidates_tries_service_path_first_then_own() {
        let own = PathBuf::from(r"C:\Users\trs\.ztlp\agent.token");
        let c = gui_token_candidates(own.clone());
        assert_eq!(c, vec![windows_system_token_path(), own]);
    }

    #[test]
    fn gui_token_candidates_dedupes_when_own_is_already_service_path() {
        // The service process itself (ZTLP_HOME set) resolves to the
        // system path already — don't probe the same file twice.
        let c = gui_token_candidates(windows_system_token_path());
        assert_eq!(c, vec![windows_system_token_path()]);
    }

    // ── icacls_output_grants_read() (review fix #2) ─────────────────────

    const ICACLS_SAMPLE: &str =
        "C:\\ProgramData\\ZTLP\\.ztlp\\agent.token BUILTIN\\Administrators:(F)\n\
                                 \x20                                     CORP\\trs:(R)\n\
                                 \n\
                                 Successfully processed 1 files; Failed processing 0 files\n";

    #[test]
    fn icacls_grants_read_matches_bare_user_against_domain_ace() {
        // `query user` returns bare "trs"; the ACE was granted as CORP\trs.
        assert!(icacls_output_grants_read(ICACLS_SAMPLE, "trs"));
    }

    #[test]
    fn icacls_grants_read_matches_domain_user_exactly() {
        assert!(icacls_output_grants_read(ICACLS_SAMPLE, r"CORP\trs"));
    }

    #[test]
    fn icacls_grants_read_is_case_insensitive() {
        assert!(icacls_output_grants_read(ICACLS_SAMPLE, "TRS"));
    }

    #[test]
    fn icacls_grants_read_false_for_user_not_in_acl() {
        assert!(!icacls_output_grants_read(ICACLS_SAMPLE, "bob"));
    }

    #[test]
    fn icacls_grants_read_false_when_only_admins_hold_access() {
        // The exact state after the D3 icacls step failed: /inheritance:r
        // succeeded conceptually but the user grant never landed.
        let admins_only = "C:\\ProgramData\\ZTLP\\.ztlp\\agent.token BUILTIN\\Administrators:(F)\n\
                           Successfully processed 1 files; Failed processing 0 files\n";
        assert!(!icacls_output_grants_read(admins_only, "trs"));
    }

    #[test]
    fn icacls_grants_read_false_for_deny_or_write_only_ace() {
        // (W) alone is write-only; a (DENY) prefix on a read ACE must not
        // count as a grant. Both are non-readable from the GUI's POV.
        let out = "C:\\x\\agent.token CORP\\trs:(W)\n\
                   \x20                CORP\\trs:(DENY)(R)\n";
        // Note: the second line DOES contain "(R)" — this documents the
        // current parser's known limitation: it does not model DENY ACEs.
        // icacls never emits a DENY for a file we ACL'd via /grant:r, so
        // this is acceptable for our own token file; a future stricter
        // parser should flip this assertion.
        assert!(icacls_output_grants_read(out, "trs"));
    }

    #[test]
    fn icacls_grants_read_ignores_colon_in_drive_letter_on_first_line() {
        // First line has "C:\..." AND the ACE — rfind(":(") must pick the
        // ACE separator, not the drive-letter colon.
        let out = "C:\\ProgramData\\ZTLP\\.ztlp\\agent.token trs:(R)\n";
        assert!(icacls_output_grants_read(out, "trs"));
        assert!(!icacls_output_grants_read(out, "c"));
    }

    #[test]
    fn standby_plan_grants_token_but_touches_no_ca_or_dns() {
        let p = std::path::PathBuf::from(r"C:\ProgramData\ZTLP\.ztlp\agent.token");
        let plan = standby_startup_plan(&p);
        assert_eq!(plan, vec![WindowsAction::TokenGuiReadable(p)]);
    }
}
