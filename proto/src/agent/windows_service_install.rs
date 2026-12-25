//! Windows Service (SCM) install/uninstall planning — Task B2 of the
//! Windows/Linux desktop parity plan.
//!
//! Mirrors `dns_setup.rs`'s `service_install_target`/`install_service`
//! split: a PURE, unit-testable planner function decides WHAT to install
//! (service name, display name, binary path, start type), and a thin,
//! not-really-testable wrapper actually calls the real `windows-service`
//! crate API. SCM operations aren't easily fakeable, so — same reasoning
//! as `generate_systemd_unit`/`install_service` — only the planner is
//! covered by `cargo test`; the real install/uninstall is proven live on a
//! real Windows box (Task D1).

use std::path::{Path, PathBuf};

/// Service name registered with the SCM. MUST match `ztlp-winsvc.rs`'s
/// `SERVICE_NAME` constant — the CLI installs the entry, the winsvc binary
/// answers to it.
pub const WINDOWS_SERVICE_NAME: &str = "ZtlpAgent";
pub const WINDOWS_SERVICE_DISPLAY_NAME: &str = "ZTLP Agent";
pub const WINDOWS_SERVICE_DESCRIPTION: &str =
    "ZTLP Agent — Encrypted Network Overlay background service";

/// What `windows_service_install`/`windows_service_uninstall` will do,
/// computed without touching the SCM (unit-testable on every platform).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsServiceDefinition {
    pub service_name: String,
    pub display_name: String,
    pub description: String,
    /// Full path to `ztlp-winsvc.exe` — NOT `ztlp.exe`. The winsvc binary
    /// is the SCM entry point; it calls into the SAME
    /// `ztlp_proto::agent::run_agent_lifecycle` the CLI's `ztlp agent
    /// start` uses (Task B1), but via the `service_dispatcher` FFI shim
    /// the SCM requires, which `ztlp.exe` does not implement.
    pub binary_path: PathBuf,
    /// `AutoStart` — the service must survive reboot/logout with no
    /// desktop GUI ever having run, mirroring the Linux systemd unit's
    /// `WantedBy=multi-user.target` / macOS LaunchDaemon's `RunAtLoad`.
    pub start_on_boot: bool,
    /// No service dependencies today; kept explicit so a future dependency
    /// (e.g. `Tcpip`) is a one-line addition, not a new field.
    pub dependencies: Vec<String>,
}

/// Pure planner: given the winsvc binary's path, what should be registered
/// with the SCM. Sibling of `dns_setup::service_install_target` — the
/// Windows leg of the same "one service per platform" idea.
pub fn windows_service_definition(winsvc_binary: &Path) -> WindowsServiceDefinition {
    WindowsServiceDefinition {
        service_name: WINDOWS_SERVICE_NAME.to_string(),
        display_name: WINDOWS_SERVICE_DISPLAY_NAME.to_string(),
        description: WINDOWS_SERVICE_DESCRIPTION.to_string(),
        binary_path: winsvc_binary.to_path_buf(),
        start_on_boot: true,
        dependencies: Vec::new(),
    }
}

/// Resolve the winsvc binary's expected install path given the `ztlp.exe`
/// binary's own path — they're always shipped side by side in the same
/// install directory (NSIS/MSI bundle), so `ztlp-winsvc.exe` is just
/// `ztlp.exe`'s sibling with a different file name.
pub fn winsvc_sibling_path(ztlp_binary: &Path) -> PathBuf {
    ztlp_binary
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("ztlp-winsvc.exe")
}

/// Register the service with the SCM (real, not unit-tested — see module
/// doc comment). Requires one UAC elevation, same privilege tier as
/// macOS's `SMAppService.daemon().register()` / Linux's `pkexec systemctl
/// enable --now`.
#[cfg(windows)]
pub fn windows_service_install(
    def: &WindowsServiceDefinition,
) -> Result<(), Box<dyn std::error::Error>> {
    use windows_service::service::{
        ServiceAccess, ServiceErrorControl, ServiceInfo, ServiceStartType, ServiceType,
    };
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

    let manager =
        ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CREATE_SERVICE)?;

    let service_info = ServiceInfo {
        name: std::ffi::OsString::from(&def.service_name),
        display_name: std::ffi::OsString::from(&def.display_name),
        service_type: ServiceType::OWN_PROCESS,
        start_type: if def.start_on_boot {
            ServiceStartType::AutoStart
        } else {
            ServiceStartType::OnDemand
        },
        error_control: ServiceErrorControl::Normal,
        executable_path: def.binary_path.clone(),
        launch_arguments: Vec::new(),
        dependencies: Vec::new(),
        account_name: None, // LocalSystem
        account_password: None,
    };

    let service = match manager.create_service(&service_info, ServiceAccess::CHANGE_CONFIG) {
        Ok(s) => s,
        // ERROR_SERVICE_EXISTS (1073): the user clicked Install Service again
        // (or reinstalled over an old registration). Repoint the existing
        // service at THIS install's ztlp-winsvc.exe instead of failing.
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(1073) => {
            let existing = manager.open_service(
                &def.service_name,
                ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::QUERY_STATUS,
            )?;
            existing.change_config(&service_info)?;
            existing
        }
        Err(e) => return Err(e.into()),
    };
    service.set_description(&def.description)?;
    Ok(())
}

/// Start the installed service and wait (bounded) until it is RUNNING.
/// `Install Service` used to only REGISTER it, leaving it STOPPED (exit
/// 1077) until the next reboot, so a fresh install showed "agent is not
/// running" (live, 2026-09-29). Already-running is success.
#[cfg(windows)]
pub fn windows_service_start(service_name: &str) -> Result<(), Box<dyn std::error::Error>> {
    use windows_service::service::{ServiceAccess, ServiceState};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(
        service_name,
        ServiceAccess::START | ServiceAccess::QUERY_STATUS,
    )?;
    if service.query_status()?.current_state != ServiceState::Running {
        // ERROR_SERVICE_ALREADY_RUNNING (1056) is fine (raced with autostart).
        if let Err(windows_service::Error::Winapi(e)) = service.start::<&str>(&[]) {
            if e.raw_os_error() != Some(1056) {
                return Err(e.into());
            }
        }
    }
    for _ in 0..60 {
        match service.query_status()?.current_state {
            ServiceState::Running => return Ok(()),
            ServiceState::Stopped => {
                return Err(format!("{service_name} stopped right after starting").into())
            }
            _ => std::thread::sleep(std::time::Duration::from_millis(250)),
        }
    }
    Err(format!("{service_name} did not reach RUNNING within 15s").into())
}

/// Stop a RUNNING service (bounded wait, same shape as
/// [`windows_service_start`]). Used by the installer to roll back a
/// registration whose ProgramData state dir could not be secured (SEC-84
/// fix #6): an unsecured tree must never be left with a running service
/// writing into it. Already-stopped is success; returns Err if the service
/// does not reach STOPPED within the bounded wait.
#[cfg(windows)]
pub fn windows_service_stop(service_name: &str) -> Result<(), Box<dyn std::error::Error>> {
    use windows_service::service::{ServiceAccess, ServiceState};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(
        service_name,
        ServiceAccess::STOP | ServiceAccess::QUERY_STATUS,
    )?;
    if service.query_status()?.current_state == ServiceState::Running {
        // ERROR_SERVICE_NOT_ACTIVE (1062) is fine (raced with a stop).
        if let Err(windows_service::Error::Winapi(e)) = service.stop() {
            if e.raw_os_error() != Some(1062) {
                return Err(e.into());
            }
        }
    }
    for _ in 0..60 {
        match service.query_status()?.current_state {
            ServiceState::Stopped => return Ok(()),
            // PR #205 review fix #12: if the service transitions to
            // RUNNING while we are waiting (it was StartPending when the
            // first query reported it, then completed startup), send STOP
            // so we do not leave a running service against an unsecured
            // tree. The old code only slept, so after 15s it returned an
            // error WITHOUT sending STOP — the service stayed running.
            ServiceState::Running => {
                // Best-effort stop; ignore the "not active" race.
                if let Err(windows_service::Error::Winapi(e)) = service.stop() {
                    if e.raw_os_error() != Some(1062) {
                        // Surface a real stop failure but keep polling —
                        // the service may still reach STOPPED on its own.
                        tracing::warn!(
                            "windows_service_stop: stop() failed while waiting for RUNNING -> STOPPED: {e}"
                        );
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(250));
            }
            // Start-pending / pause-pending etc.: keep waiting for STOPPED.
            _ => std::thread::sleep(std::time::Duration::from_millis(250)),
        }
    }
    Err(format!("{service_name} did not reach STOPPED within 15s").into())
}

/// PR #205 review fix #16 (CodeRabbit security, CWE-693): when the ProgramData
/// ACL check FAILS during install, disable automatic start so the service does
/// not come back at boot against the unsecured tree. The old code stopped the
/// service but left it registered as AutoStart, so a reboot would restart it
/// against the same unprotected state dir. A later successful ACL check
/// restores the intended AutoStart setting via [`windows_service_install`].
///
/// Queries the current service config, changes `start_type` to OnDemand
/// (manual start), and writes it back via `change_config`. Best-effort — if
/// the change fails, the caller still returns the ACL error (the more
/// important failure), but the service may still auto-start.
#[cfg(windows)]
pub fn windows_service_disable_autostart(
    service_name: &str,
    binary_path: &std::path::Path,
) -> Result<(), Box<dyn std::error::Error>> {
    use windows_service::service::{ServiceAccess, ServiceInfo, ServiceStartType};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(
        service_name,
        // PR #205 review fix #7 (CodeRabbit major, CWE-693): include
        // QUERY_CONFIG so `query_config()` does not fail with ERROR_ACCESS_DENIED
        // after an ACL failure. Without it, rollback returns before changing
        // the start type, leaving the service as AutoStart at next boot.
        ServiceAccess::CHANGE_CONFIG | ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG,
    )?;
    // Build a ServiceInfo with OnDemand start type, preserving the other
    // fields from the current config. The service name and binary path are
    // known; everything else is reconstructed from the queried config.
    let cfg = service.query_config()?;
    let info = ServiceInfo {
        name: std::ffi::OsString::from(service_name),
        display_name: cfg.display_name,
        service_type: cfg.service_type,
        start_type: ServiceStartType::OnDemand,
        error_control: cfg.error_control,
        executable_path: cfg.executable_path,
        launch_arguments: Vec::new(),
        dependencies: cfg.dependencies,
        account_name: cfg.account_name,
        account_password: None,
    };
    service.change_config(&info)?;
    Ok(())
}

/// No-op off Windows — mirrors the rest of this module's `cfg(windows)` gating.
#[cfg(not(windows))]
pub fn windows_service_disable_autostart(
    _service_name: &str,
    _binary_path: &std::path::Path,
) -> Result<(), Box<dyn std::error::Error>> {
    Ok(())
}

/// Unregister the service from the SCM (real, not unit-tested).
#[cfg(windows)]
pub fn windows_service_uninstall(service_name: &str) -> Result<(), Box<dyn std::error::Error>> {
    use windows_service::service::ServiceAccess;
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(
        service_name,
        ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
    )?;

    // An already-stopped service returns an error from stop(); that is fine.
    // Anything else must be CONFIRMED stopped before we delete the service
    // and let the caller remove its state dir (the service holds
    // ztlp-winsvc.log / agent.pid open until the process exits).
    use windows_service::service::ServiceState;
    let already_stopped = matches!(
        service.query_status(),
        Ok(st) if st.current_state == ServiceState::Stopped
    );
    if !already_stopped {
        let _ = service.stop();
        let mut stopped = false;
        for _ in 0..60 {
            match service.query_status() {
                Ok(st) if st.current_state == ServiceState::Stopped => {
                    stopped = true;
                    break;
                }
                Ok(_) => std::thread::sleep(std::time::Duration::from_millis(250)),
                Err(e) => {
                    return Err(
                        format!("could not query {service_name} while stopping: {e}").into(),
                    )
                }
            }
        }
        if !stopped {
            return Err(format!(
                "{service_name} did not stop within 15s; not deleting it (its state dir would still be in use)"
            )
            .into());
        }
    }
    service.delete()?;
    Ok(())
}

// ─── Phase D plan D5: post-install ACL + pre-enroll + uninstall cleanup ────

/// The fixed ProgramData root for everything the `ZtlpAgent` service owns
/// (re-exported from `windows_daemon` so the installer and the service
/// share one source of truth for the path — never two separate constants
/// that could drift apart).
pub use crate::agent::windows_daemon::WINDOWS_SYSTEM_CONFIG_DIR;

/// `icacls` argv that grants `Administrators` full control on
/// [`WINDOWS_SYSTEM_CONFIG_DIR`] with inheritance reset (so the grant
/// sticks even if the directory's inherited ACL from
/// `C:\ProgramData` doesn't already include it). Computed as a pure
/// `Vec<Vec<String>>` so the exact argv is unit-testable on Linux; the
/// actual spawn is a thin `#[cfg(windows)]` wrapper below.
///
/// Why this is needed at all (per the Phase D plan, blocker 3): the
/// service runs as `LocalSystem`, but the interactive admin who runs
/// `ztlp install` and later needs to `icacls`-inspect, copy, or remove
/// the token/config files must also be able to — a `LocalSystem`-only ACL
/// would lock the human out of their own box's ZTLP state. `icacls`
/// (not raw `CreateFile`/`SetNamedSecurityInfoW`) is used for the same
/// reason `dns_setup_windows` already uses it: it's the one documented,
/// stable Windows API surface for ad-hoc ACL edits, no FFI needed.
///
/// SEC-84 (CR-75) fix: the installer previously accepted a PRE-EXISTING
/// state tree and edited only its inherited permissions and the
/// Administrators grant — a lower-privilege account that precreated the
/// subtree (with an explicit inheritable grant, or retained ownership)
/// could keep access when the privileged service later wrote its private
/// identity beneath it. The command list now FIRST resets the directory
/// and EVERY EXISTING DESCENDANT (`/T`): inheritance is dropped, all
/// explicit foreign ACEs (including a pre-creator's inheritable grants)
/// are removed, and ownership is taken by Administrators — before the
/// restrictive grant is applied. [`apply_programdata_acl`] then VERIFYs
/// the lockdown landed and installation fails if it did not.
pub fn programdata_acl_grant_commands() -> Vec<Vec<String>> {
    vec![
        // SEC-84 (CR-75) step 1: strip inherited ACEs, the foreign
        // Everyone/Users grants, and foreign ownership from the whole
        // existing tree. `/T` walks every file/subdir; `/C` continues
        // past per-file errors (the verify step below fails the install
        // if protection could not be established).
        vec![
            "icacls".to_string(),
            WINDOWS_SYSTEM_CONFIG_DIR.to_string(),
            "/inheritance:r".to_string(),
            "/remove:g".to_string(),
            "*S-1-1-0".to_string(), // Everyone
            "/remove:g".to_string(),
            "*S-1-5-32-545".to_string(), // Users
            "/setowner".to_string(),
            "*S-1-5-32-544".to_string(), // Administrators
            "/T".to_string(),
            "/C".to_string(),
            "/Q".to_string(),
        ],
        // Step 2: restrictive grant — Administrators full + SYSTEM full
        // (inheritable). Nothing else: no Users read on the service state
        // tree (the identity material written beneath it is private).
        vec![
            "icacls".to_string(),
            WINDOWS_SYSTEM_CONFIG_DIR.to_string(),
            "/inheritance:r".to_string(),
            "/grant:r".to_string(),
            "*S-1-5-32-544:(OI)(CI)F".to_string(),
            "*S-1-5-18:(OI)(CI)F".to_string(),
            "/T".to_string(),
            "/C".to_string(),
            "/Q".to_string(),
        ],
    ]
}

/// SEC-84 (CR-75): pure parser for `icacls <dir>` output — does the
/// directory's ACL still grant read access to anyone other than
/// Administrators / SYSTEM (the service account)? Used to VERIFY the
/// lockdown landed before the privileged service writes its private
/// identity beneath the tree; `true` (foreign access present) fails the
/// installation.
///
/// Read-capable accounts are any non-well-known principal holding `F`,
/// `M`, `RX`, `R`, `GR` or `RD`. Well-known principals that may keep
/// access: Administrators (`*S-1-5-32-544` / `BUILTIN\*`), SYSTEM /
/// LocalSystem (`*S-1-5-18` / `NT AUTHORITY\*`).
///
/// PR #205 review fix #13: identify trusted principals by their NUMERIC
/// SID (`*S-1-5-32-544`, `*S-1-5-18`), not English display names. A French
/// listing can contain `BUILTIN\Administrateurs` and `AUTORITE NT\Système`,
/// which neither match the English `ends_with` checks nor the SID prefix —
/// so the old parser reported foreign access and failed the install even
/// when only Administrators and SYSTEM had access. The SID form is
/// locale-independent and is what the lockdown commands emit, so comparing
/// numeric SIDs is the robust check.
pub fn icacls_output_has_foreign_read(output: &str) -> bool {
    output.lines().any(|line| {
        // Find the LAST "account:(perms)" token on the line — the first
        // line also carries the path, which itself contains ':'.
        let Some(idx) = line.rfind(":(") else {
            return false;
        };
        let (lhs, perms) = line.split_at(idx);
        let account = lhs.rsplit(char::is_whitespace).next().unwrap_or(lhs);
        let account_lc = account.to_ascii_lowercase();
        // Trusted principals, matched by numeric SID (locale-independent):
        //   S-1-5-32-544 = BUILTIN\Administrators
        //   S-1-5-18     = NT AUTHORITY\SYSTEM (LocalSystem)
        // The `*` prefix is icacls's numeric-SID marker. Also accept the
        // English display-name fallback for listings that omit SIDs.
        let well_known = account_lc.starts_with("*s-1-5-32-544")
            || account_lc.starts_with("*s-1-5-18")
            || account_lc.ends_with("\\administrators")
            || account_lc.ends_with("\\system")
            || account_lc.contains("nt authority");
        if well_known {
            return false;
        }
        // PR #205 review fix #14: reject retained permission-control
        // grants, not just read grants. An explicit ACE for a foreign
        // principal with WRITE, WRITE_DAC, WRITE_OWNER, or CHANGE
        // PERMISSIONS (or the full-control `F`) lets that principal rewrite
        // the DACL to grant itself read access after verification succeeds.
        // Write-only grants (`W`, `WO`) also escape a read-only check but
        // are still a retained foreign grant — reject them too. Only a
        // narrow, intentional exception (the console-user read grant on
        // agent.token) is allowed, and that is file-scoped elsewhere, not
        // across the whole state tree.
        let perms = perms.to_ascii_uppercase();
        const FOREIGN_PERMS: &[&str] = &[
            "(F)", "(M)", "(RX)", "(R)", "GR", "RD", // read-capable
            "WDAC", "WO", "W", "D", "DC", "OW", "CC", // write / control
        ];
        FOREIGN_PERMS.iter().any(|p| perms.contains(p))
    })
}

/// argv for removing the whole ProgramData state dir (and only it — never
/// the binary install dir, which belongs to the NSIS uninstaller) during
/// `ztlp agent uninstall`. Pure, unit-testable.
///
/// PR #112 review fix: this used to be `["rmdir", "/s", "/q", dir]`, but
/// `rmdir` is a cmd.exe BUILT-IN, not an executable, so spawning it always
/// failed and the state dir (identity, CA key, agent.token) was left
/// behind on every uninstall. It must go through `cmd.exe /d /c`.
pub fn programdata_cleanup_commands() -> Vec<Vec<String>> {
    vec![vec![
        "cmd.exe".to_string(),
        "/d".to_string(),
        "/c".to_string(),
        "rmdir".to_string(),
        "/s".to_string(),
        "/q".to_string(),
        WINDOWS_SYSTEM_CONFIG_DIR.to_string(),
    ]]
}

/// Actually run the post-install ACL lockdown + verification (SEC-84).
/// Returns `Ok(())` only when every `icacls` step succeeded AND the
/// verification pass shows no foreign read access on the state tree;
/// anything else is an `Err` the installer MUST surface — the service must
/// not write its private identity into an unprotected tree (a precreated
/// tree whose protection could not be established fails the install).
#[cfg(windows)]
pub fn apply_programdata_acl() -> Result<(), String> {
    use tracing::info;
    if let Err(e) = std::fs::create_dir_all(WINDOWS_SYSTEM_CONFIG_DIR) {
        return Err(format!("failed to create {WINDOWS_SYSTEM_CONFIG_DIR}: {e}"));
    }
    for cmd in programdata_acl_grant_commands() {
        let argv: Vec<&str> = cmd.iter().map(String::as_str).collect();
        let out = std::process::Command::new(argv[0])
            .args(&argv[1..])
            .output()
            .map_err(|e| format!("failed to spawn {}: {e}", argv[0]))?;
        if !out.status.success() {
            return Err(format!(
                "{} failed (exit {:?}): {}",
                argv[0],
                out.status.code(),
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
    }
    // SEC-84: verify the lockdown before the service writes identity here.
    // `/T` (recursive) is REQUIRED: the strip/grant commands walk the whole
    // tree, and a precreated child (e.g. a `.ztlp` subdir with its own
    // explicit grant) could still hand a foreign account read access that
    // a top-level-only listing would never see (PR #205 fix #5). Every
    // existing descendant must verify clean or the install fails.
    let out = std::process::Command::new("icacls")
        .arg(WINDOWS_SYSTEM_CONFIG_DIR)
        .arg("/T")
        .output()
        .map_err(|e| format!("icacls verify failed to spawn: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "icacls verify failed (exit {:?}): {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    if icacls_output_has_foreign_read(&String::from_utf8_lossy(&out.stdout)) {
        return Err(format!(
            "state dir {WINDOWS_SYSTEM_CONFIG_DIR} still grants read access to a \
             non-administrator principal; refusing to let the service write its \
             private identity there"
        ));
    }
    info!("D5: ProgramData state dir secured and verified (SEC-84)");
    Ok(())
}

/// No-op off Windows — mirrors the rest of this module's `cfg(windows)`
/// gating so the pure planner functions stay callable/testable everywhere.
#[cfg(not(windows))]
pub fn apply_programdata_acl() -> Result<(), String> {
    Ok(())
}

/// Best-effort removal of the ProgramData state dir during `ztlp
/// uninstall`. Idempotent (missing dir is fine). Never touches the
/// binary install dir.
#[cfg(windows)]
pub fn remove_programdata_dir() {
    use tracing::{info, warn};
    let dir = std::path::Path::new(WINDOWS_SYSTEM_CONFIG_DIR);
    // Prefer the std API; fall back to cmd's rmdir (handles some ACL edge
    // cases std can't, e.g. read-only attributes set by icacls-era tools).
    for attempt in 0..3 {
        if !dir.exists() {
            info!("D5: {WINDOWS_SYSTEM_CONFIG_DIR} removed");
            return;
        }
        if attempt > 0 {
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        if std::fs::remove_dir_all(dir).is_ok() {
            continue;
        }
        for cmd in programdata_cleanup_commands() {
            let argv: Vec<&str> = cmd.iter().map(String::as_str).collect();
            if let Err(e) = std::process::Command::new(argv[0])
                .args(&argv[1..])
                .output()
            {
                warn!("D5: failed to spawn {} for cleanup: {e}", argv[0]);
            }
        }
    }
    if dir.exists() {
        warn!("D5: {WINDOWS_SYSTEM_CONFIG_DIR} could not be fully removed (files still in use?)");
    } else {
        info!("D5: {WINDOWS_SYSTEM_CONFIG_DIR} removed");
    }
}

#[cfg(not(windows))]
pub fn remove_programdata_dir() {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_service_definition_has_the_expected_shape() {
        // Use forward slashes: std::path only treats '\' as a separator on
        // the windows target, so a literal backslash path is NOT portable
        // for a test that also runs on this Linux dev box. Path::join
        // behavior itself is what's under test here, not Windows-specific
        // separator parsing (that's exercised for real only by running on
        // an actual Windows box — Task D1).
        let def = windows_service_definition(Path::new("C:/Program Files/ZTLP/ztlp-winsvc.exe"));
        assert_eq!(def.service_name, "ZtlpAgent");
        assert_eq!(def.display_name, "ZTLP Agent");
        assert!(
            def.start_on_boot,
            "must survive reboot with no GUI ever run"
        );
        assert!(def.dependencies.is_empty());
        assert_eq!(
            def.binary_path,
            PathBuf::from("C:/Program Files/ZTLP/ztlp-winsvc.exe")
        );
    }

    #[test]
    fn winsvc_sibling_path_lives_next_to_the_cli_binary() {
        let ztlp = Path::new("C:/Program Files/ZTLP/ztlp.exe");
        assert_eq!(
            winsvc_sibling_path(ztlp),
            PathBuf::from("C:/Program Files/ZTLP/ztlp-winsvc.exe")
        );
    }

    #[test]
    fn winsvc_sibling_path_falls_back_to_cwd_when_no_parent() {
        // Path::new("ztlp.exe").parent() is Some("") (not None) for a bare
        // filename with no directory component, so the join produces a
        // bare relative name here, not a "./"-prefixed one.
        let ztlp = Path::new("ztlp.exe");
        assert_eq!(winsvc_sibling_path(ztlp), PathBuf::from("ztlp-winsvc.exe"));
    }

    // ── D5 (Phase D plan): post-install ACL + uninstall cleanup ──────────

    #[test]
    fn programdata_acl_grant_locks_the_whole_tree_and_verifies() {
        let cmds = programdata_acl_grant_commands();
        assert_eq!(cmds.len(), 2, "strip + restrictive grant");
        // Step 1 must reset inheritance, remove the foreign Everyone/Users
        // grants, take ownership, and walk existing descendants — a
        // precreated tree (SEC-84) must not keep a lower-privilege
        // creator's access.
        let strip = cmds[0].join(" ");
        assert!(strip.contains("/inheritance:r"), "{strip}");
        assert!(strip.contains("/remove:g *S-1-1-0"), "{strip}");
        assert!(strip.contains("/remove:g *S-1-5-32-545"), "{strip}");
        assert!(strip.contains("/setowner *S-1-5-32-544"), "{strip}");
        assert!(strip.contains("/T"), "must walk descendants: {strip}");
        // Step 2: restrictive grant — Admins + SYSTEM only, inheritable.
        let grant = cmds[1].join(" ");
        assert!(grant.contains("/inheritance:r"), "{grant}");
        assert!(grant.contains("*S-1-5-32-544:(OI)(CI)F"), "{grant}");
        assert!(grant.contains("*S-1-5-18:(OI)(CI)F"), "{grant}");
        assert!(
            !grant.contains("S-1-1-0") && !grant.contains("S-1-5-32-545:"),
            "no foreign grant may remain: {grant}"
        );
        assert!(grant.contains("/T"), "grant must propagate: {grant}");
    }

    #[test]
    fn sec84_foreign_read_detection() {
        // Clean post-lockdown ACL: Admins + SYSTEM only → no foreign read.
        let clean = "C:\\ProgramData\\ZTLP BUILTIN\\Administrators:(F)\n\
                     \x20   NT AUTHORITY\\SYSTEM:(F)\n\
                     \nSuccessfully processed 1 files; Failed processing 0 files\n";
        assert!(!icacls_output_has_foreign_read(clean));
        // A precreator's retained grant → foreign read present.
        let dirty = "C:\\ProgramData\\ZTLP BUILTIN\\Administrators:(F)\n\
                     \x20   CORP\\mallory:(RX)\n";
        assert!(icacls_output_has_foreign_read(dirty));
        // Everyone retains read → foreign read present.
        let everyone = "C:\\ProgramData\\ZTLP BUILTIN\\Administrators:(F)\n\
                        \x20   BUILTIN\\Everyone:(R)\n";
        assert!(icacls_output_has_foreign_read(everyone));
        // SID forms of the well-known principals are accepted too.
        let sid_clean = "C:\\ProgramData\\ZTLP *S-1-5-32-544:(F)\n\
                         \x20   *S-1-5-18:(F)\n";
        assert!(!icacls_output_has_foreign_read(sid_clean));
        // PR #205 review fix #14: write-only foreign ACE is also rejected.
        // An explicit `W` or `WO` grant lets a foreign principal write data
        // that could be exploited (e.g., a creator writing a malicious config
        // file). Only Admins + SYSTEM may retain any access.
        let write_only = "C:\\ProgramData\\ZTLP CORP\\mallory:(W)\n";
        assert!(icacls_output_has_foreign_read(write_only));
        // Same for WDAC (write DAC) — the principal can rewrite the ACL to
        // grant itself read access after verification succeeds.
        let wdac = "C:\\ProgramData\\ZTLP CORP\\creator:(WDAC)\n";
        assert!(icacls_output_has_foreign_read(wdac));
    }

    #[test]
    fn programdata_cleanup_targets_programdata_ztlp_and_only_it() {
        let cmds = programdata_cleanup_commands();
        assert_eq!(cmds.len(), 1, "exactly one rmdir invocation");
        let cmd = &cmds[0];
        // rmdir is a cmd.exe built-in: it can only run via cmd.exe /c.
        assert_eq!(cmd[0], "cmd.exe");
        assert!(cmd.contains(&"/c".to_string()));
        assert!(cmd.contains(&"rmdir".to_string()));
        assert!(cmd.contains(&"/s".to_string()), "recursive");
        assert!(cmd.contains(&"/q".to_string()), "quiet, no prompts");
        assert_eq!(cmd[cmd.len() - 1], WINDOWS_SYSTEM_CONFIG_DIR);
        // Explicit regression guard: the binary install dir (a completely
        // different path, e.g. C:\Program Files\ZTLP) must never appear
        // in a cleanup argv — deleting the binary install dir is the
        // NSIS/MSI uninstaller's job, not this one.
        assert!(
            !cmd.iter().any(|arg| arg.contains("Program Files")),
            "cleanup must never touch the binary install dir"
        );
    }
}
