//! Windows-specific posture collectors.
//!
//! All collectors are unprivileged (no UAC prompts). They use
//! read-only commands and registry reads to check device hygiene.

use super::{CheckResult, CheckStatus, PosturePolicy};
use std::process::Command;

/// Collect the `login_password_set` check.
pub fn collect_login_password_set() -> CheckResult {
    // First check if auto-logon is enabled (HKLM\...\Winlogon\AutoAdminLogon == "1")
    if let Ok(output) = Command::new("reg")
        .args([
            "query",
            "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
            "/v",
            "AutoAdminLogon",
        ])
        .output()
    {
        if output.status.success() {
            if let Ok(stdout) = String::from_utf8(output.stdout) {
                for line in stdout.lines() {
                    if line.contains("AutoAdminLogon") {
                        if let Some(value) = super::win_parsers::parse_reg_query_value(line) {
                            if value.trim() == "1" {
                                return CheckResult {
                                    name: "login_password_set".to_string(),
                                    status: CheckStatus::Fail,
                                    observed: Some("Windows auto-logon is enabled".to_string()),
                                    remediation: Some(
                                        "Disable auto-logon and set a user password".to_string(),
                                    ),
                                };
                            }
                        }
                    }
                }
            }
        }
    }

    // Get current username from `whoami` (more reliable than USERNAME env var)
    // Output format: DOMAIN\username (or just username for local accounts)
    let whoami_output = match Command::new("whoami").output() {
        Ok(o) => o,
        Err(_) => {
            return CheckResult {
                name: "login_password_set".to_string(),
                status: CheckStatus::Unknown,
                observed: Some("could not execute whoami".to_string()),
                remediation: None,
            };
        }
    };

    let whoami_str = match String::from_utf8(whoami_output.stdout) {
        Ok(s) => s.trim().to_string(),
        Err(_) => {
            return CheckResult {
                name: "login_password_set".to_string(),
                status: CheckStatus::Unknown,
                observed: Some("could not parse whoami output".to_string()),
                remediation: None,
            };
        }
    };

    if whoami_str.is_empty() {
        return CheckResult {
            name: "login_password_set".to_string(),
            status: CheckStatus::Unknown,
            observed: Some("whoami returned empty output".to_string()),
            remediation: None,
        };
    }

    // Parse DOMAIN\username — split on backslash to get domain and user
    let (domain, username) = if let Some(pos) = whoami_str.find('\\') {
        let (d, u) = whoami_str.split_at(pos);
        (d.to_string(), u[1..].to_string()) // skip the backslash
    } else {
        (String::new(), whoami_str.clone())
    };

    if username.is_empty() {
        return CheckResult {
            name: "login_password_set".to_string(),
            status: CheckStatus::Unknown,
            observed: Some("could not extract username from whoami".to_string()),
            remediation: None,
        };
    }

    // Check if domain matches local machine (case-insensitive)
    // If domain is empty or matches COMPUTERNAME, use `net user <user>` (local)
    // Otherwise, use `net user <user> /domain` (domain-joined)
    let is_local = domain.is_empty()
        || std::env::var("COMPUTERNAME")
            .ok()
            .and_then(|cn| {
                if cn.eq_ignore_ascii_case(&domain) {
                    Some(())
                } else {
                    None
                }
            })
            .is_some();

    // Check net user output for "Password required"
    let net_args = if is_local {
        vec!["user", &username]
    } else {
        vec!["user", &username, "/domain"]
    };

    if let Ok(output) = Command::new("net").args(&net_args).output() {
        if output.status.success() {
            if let Ok(stdout) = String::from_utf8(output.stdout) {
                let status = super::win_parsers::parse_windows_net_user_password_required(&stdout);
                let observed = match status {
                    CheckStatus::Pass => "Password is required for user account".to_string(),
                    CheckStatus::Fail => {
                        "Password not required (blank password allowed)".to_string()
                    }
                    CheckStatus::Unknown => "Could not determine password requirement".to_string(),
                    CheckStatus::NotApplicable => "Password check not applicable".to_string(),
                };
                return CheckResult {
                    name: "login_password_set".to_string(),
                    status,
                    observed: Some(observed),
                    remediation: None,
                };
            }
        }
    }

    CheckResult {
        name: "login_password_set".to_string(),
        status: CheckStatus::Unknown,
        observed: Some("Windows password check requires elevated context".to_string()),
        remediation: None,
    }
}

/// Collect the `screen_lock_idle_secs` check.
pub fn collect_screen_lock_idle_secs(policy: &PosturePolicy) -> CheckResult {
    // Security fix: Query managed policy FIRST before user HKCU prefs
    // Query HKCU\Software\Policies\Microsoft\Windows\Control Panel\Desktop FIRST
    // for ScreenSaveActive, ScreenSaverIsSecure, ScreenSaveTimeOut,
    // falling back to HKCU\Control Panel\Desktop only when the policy value is absent!

    let mut idle_secs = None;
    let mut saver_active = None;

    // Try policy path first
    let policy_path = "HKCU\\Software\\Policies\\Microsoft\\Windows\\Control Panel\\Desktop";
    let user_path = "HKCU\\Control Panel\\Desktop";

    // Query ScreenSaveTimeOut from policy, then user
    for reg_path in &[policy_path, user_path] {
        if idle_secs.is_some() {
            break;
        }
        if let Ok(output) = Command::new("reg")
            .args(["query", reg_path, "/v", "ScreenSaveTimeOut"])
            .output()
        {
            if output.status.success() {
                if let Ok(stdout) = String::from_utf8(output.stdout) {
                    for line in stdout.lines() {
                        if line.contains("ScreenSaveTimeOut") {
                            if let Some(value) = super::win_parsers::parse_reg_query_value(line) {
                                // Value is in seconds, but Windows stores it as a string
                                if let Ok(secs) = value.trim().parse::<u64>() {
                                    idle_secs = Some(secs);
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Query ScreenSaveActive from policy, then user
    for reg_path in &[policy_path, user_path] {
        if saver_active.is_some() {
            break;
        }
        if let Ok(output) = Command::new("reg")
            .args(["query", reg_path, "/v", "ScreenSaveActive"])
            .output()
        {
            if output.status.success() {
                if let Ok(stdout) = String::from_utf8(output.stdout) {
                    for line in stdout.lines() {
                        if line.contains("ScreenSaveActive") {
                            if let Some(value) = super::win_parsers::parse_reg_query_value(line) {
                                saver_active = Some(value.trim() == "1");
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    // If screen saver is explicitly disabled, fail immediately
    if saver_active == Some(false) {
        return CheckResult {
            name: "screen_lock_idle_secs".to_string(),
            status: CheckStatus::Fail,
            observed: Some("Screen saver lock is disabled".to_string()),
            remediation: Some("Enable screen saver and set a lock timeout".to_string()),
        };
    }

    // Security fix: When saver_active is None (unreadable), return Unknown (NOT Pass)
    if saver_active.is_none() {
        return CheckResult {
            name: "screen_lock_idle_secs".to_string(),
            status: CheckStatus::Unknown,
            observed: Some("Could not determine screen saver active state".to_string()),
            remediation: None,
        };
    }

    // Otherwise, evaluate the idle timeout vs policy
    let status = super::evaluate_idle_lock_timeout(idle_secs, policy.max_idle_lock_secs);
    let observed = match status {
        CheckStatus::Unknown => "Could not determine screen lock timeout".to_string(),
        CheckStatus::Pass => {
            if let Some(secs) = idle_secs {
                format!("Screen lock timeout {}s meets policy", secs)
            } else {
                "Screen lock check unknown".to_string()
            }
        }
        CheckStatus::Fail => {
            if let Some(secs) = idle_secs {
                format!(
                    "Screen lock timeout {}s exceeds policy maximum {}s",
                    secs, policy.max_idle_lock_secs
                )
            } else {
                "Screen lock timeout violates policy".to_string()
            }
        }
        CheckStatus::NotApplicable => "Screen lock check not applicable".to_string(),
    };

    CheckResult {
        name: "screen_lock_idle_secs".to_string(),
        status,
        observed: Some(observed),
        remediation: None,
    }
}

/// Collect the `password_on_wake` check.
pub fn collect_password_on_wake() -> CheckResult {
    // Check 1: ScreenSaverIsSecure from HKCU\Control Panel\Desktop
    let mut screensaver_secure: Option<bool> = None;
    if let Ok(output) = Command::new("reg")
        .args([
            "query",
            "HKCU\\Control Panel\\Desktop",
            "/v",
            "ScreenSaverIsSecure",
        ])
        .output()
    {
        if output.status.success() {
            if let Ok(stdout) = String::from_utf8(output.stdout) {
                for line in stdout.lines() {
                    if line.contains("ScreenSaverIsSecure") {
                        if let Some(value) = super::win_parsers::parse_reg_query_value(line) {
                            match value.trim() {
                                "1" => screensaver_secure = Some(true),
                                "0" => screensaver_secure = Some(false),
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
    }

    // Check 2: powercfg /q SCHEME_CURRENT SUB_NONE CONSOLELOCK
    // This is the sleep-resume password requirement
    // AC/DC Current Power Setting Index: 0x00000001 = password required, 0x00000000 = not required
    let mut ac_lock: Option<bool> = None;
    let mut dc_lock: Option<bool> = None;
    if let Ok(output) = Command::new("powercfg")
        .args(["/q", "SCHEME_CURRENT", "SUB_NONE", "CONSOLELOCK"])
        .output()
    {
        if output.status.success() {
            if let Ok(stdout) = String::from_utf8(output.stdout) {
                // Look for "Current AC Power Setting Index" and "Current DC Power Setting Index" separately
                for line in stdout.lines() {
                    let upper = line.to_uppercase();
                    if let Some(value) = line.split(':').last() {
                        let trimmed = value.trim();
                        let lock_val = if trimmed == "0x00000001" || trimmed == "1" {
                            Some(true)
                        } else if trimmed == "0x00000000" || trimmed == "0" {
                            Some(false)
                        } else {
                            None
                        };

                        if lock_val.is_some() {
                            if upper.contains("CURRENT AC POWER SETTING INDEX") {
                                ac_lock = lock_val;
                            } else if upper.contains("CURRENT DC POWER SETTING INDEX") {
                                dc_lock = lock_val;
                            }
                        }
                    }
                }
            }
        }
    }

    // Determine the final status:
    // Require BOTH AC and DC to be explicitly true to pass
    // If EITHER AC or DC is explicitly false -> Fail
    // Otherwise -> Unknown
    match (screensaver_secure, ac_lock, dc_lock) {
        (Some(false), _, _) | (_, Some(false), _) | (_, _, Some(false)) => CheckResult {
            name: "password_on_wake".to_string(),
            status: CheckStatus::Fail,
            observed: Some(
                "Password not required on wake (screen saver or sleep-resume disabled)".to_string(),
            ),
            remediation: Some("Enable password requirement on resume from sleep".to_string()),
        },
        (Some(true), Some(true), Some(true)) => CheckResult {
            name: "password_on_wake".to_string(),
            status: CheckStatus::Pass,
            observed: Some("Password required on wake".to_string()),
            remediation: None,
        },
        _ => CheckResult {
            name: "password_on_wake".to_string(),
            status: CheckStatus::Unknown,
            observed: Some("Windows wake lock check requires registry read".to_string()),
            remediation: None,
        },
    }
}

/// Collect the `full_disk_encryption` check.
pub fn collect_full_disk_encryption() -> CheckResult {
    // Security fix: Read SystemDrive env var (e.g. "D:") instead of hardcoding "C:"
    // Normalize to e.g. "D:\" for manage-bde, defaulting to "C:" only if unset/empty
    let system_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    let volume = if system_drive.ends_with(':') {
        format!("{}\\", system_drive)
    } else {
        format!("{}:\\", system_drive)
    };

    // manage-bde -status <volume>
    if let Ok(output) = Command::new("manage-bde")
        .args(["-status", &volume])
        .output()
    {
        if let Ok(stdout) = String::from_utf8(output.stdout) {
            let status = super::parse_windows_bitlocker(&stdout);
            return CheckResult {
                name: "full_disk_encryption".to_string(),
                status,
                observed: Some("BitLocker status checked".to_string()),
                remediation: None,
            };
        }
    }

    CheckResult {
        name: "full_disk_encryption".to_string(),
        status: CheckStatus::Unknown,
        observed: Some("could not check BitLocker status".to_string()),
        remediation: None,
    }
}

/// Collect the `host_firewall_enabled` check.
pub fn collect_host_firewall() -> CheckResult {
    // netsh advfirewall show allprofiles state
    if let Ok(output) = Command::new("netsh")
        .args(["advfirewall", "show", "allprofiles", "state"])
        .output()
    {
        if let Ok(stdout) = String::from_utf8(output.stdout) {
            let status = super::win_parsers::parse_windows_firewall(&stdout);
            let observed = match status {
                CheckStatus::Pass => "Windows Firewall enabled for all profiles",
                CheckStatus::Fail => "Windows Firewall disabled for at least one profile",
                CheckStatus::Unknown => "could not determine firewall state",
                CheckStatus::NotApplicable => "Firewall check not applicable",
            };
            return CheckResult {
                name: "host_firewall_enabled".to_string(),
                status,
                observed: Some(observed.to_string()),
                remediation: None,
            };
        }
    }

    CheckResult {
        name: "host_firewall_enabled".to_string(),
        status: CheckStatus::Unknown,
        observed: Some("could not determine firewall state".to_string()),
        remediation: None,
    }
}

/// Collect the `os_updates_current` check.
pub fn collect_os_updates() -> CheckResult {
    // Security fix: Check AUOptions value (4 = auto download & schedule install;
    // 2/3 = notify only -> NOT Pass), not just NoAutoUpdate=0 alone!

    // Check Windows Update policy: HKLM\...\WindowsUpdate\AU\NoAutoUpdate
    let mut no_auto_update: Option<u32> = None;
    if let Ok(output) = Command::new("reg")
        .args([
            "query",
            "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU",
            "/v",
            "NoAutoUpdate",
        ])
        .output()
    {
        if output.status.success() {
            if let Ok(stdout) = String::from_utf8(output.stdout) {
                for line in stdout.lines() {
                    if line.contains("NoAutoUpdate") {
                        if let Some(value) = super::win_parsers::parse_reg_query_value(line) {
                            match value.trim() {
                                "0x1" => {
                                    no_auto_update = Some(1);
                                }
                                "0x0" => {
                                    no_auto_update = Some(0);
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
    }

    // If NoAutoUpdate is explicitly 1, updates are disabled
    if no_auto_update == Some(1) {
        return CheckResult {
            name: "os_updates_current".to_string(),
            status: CheckStatus::Fail,
            observed: Some("Automatic updates disabled by policy".to_string()),
            remediation: Some("Enable automatic Windows updates".to_string()),
        };
    }

    // Check AUOptions: 4 = auto download & schedule install, 2/3 = notify only
    let mut au_options: Option<u32> = None;
    if let Ok(output) = Command::new("reg")
        .args([
            "query",
            "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU",
            "/v",
            "AUOptions",
        ])
        .output()
    {
        if output.status.success() {
            if let Ok(stdout) = String::from_utf8(output.stdout) {
                for line in stdout.lines() {
                    if line.contains("AUOptions") {
                        if let Some(value) = super::win_parsers::parse_reg_query_value(line) {
                            // Parse hex or decimal value
                            let parsed = if value.trim().starts_with("0x") {
                                u32::from_str_radix(value.trim().trim_start_matches("0x"), 16).ok()
                            } else {
                                value.trim().parse::<u32>().ok()
                            };
                            au_options = parsed;
                        }
                    }
                }
            }
        }
    }

    // AUOptions=4 means auto download & schedule install -> Pass
    // AUOptions=2 or 3 means notify only -> Fail (not automatic installation)
    if let Some(options) = au_options {
        if options == 4 {
            return CheckResult {
                name: "os_updates_current".to_string(),
                status: CheckStatus::Pass,
                observed: Some(
                    "Windows Update automatic updates enabled (AUOptions=4)".to_string(),
                ),
                remediation: None,
            };
        } else if options == 2 || options == 3 {
            return CheckResult {
                name: "os_updates_current".to_string(),
                status: CheckStatus::Fail,
                observed: Some(format!(
                    "Windows Update notification only (AUOptions={options}, not auto-install)"
                )),
                remediation: Some("Enable automatic Windows update installation".to_string()),
            };
        }
    }

    // If NoAutoUpdate=0 and AUOptions not found, check for recent installed update timestamp
    // (as a fallback when AUOptions is not configured)
    if no_auto_update == Some(0) {
        // Check Windows Update log for recent activity
        let wua_log = std::path::Path::new("C:\\Windows\\Logs\\WindowsUpdate.log");
        if let Ok(metadata) = std::fs::metadata(wua_log) {
            if let Ok(modified) = metadata.modified() {
                if let Ok(elapsed) = modified.elapsed() {
                    // If log was updated within 30 days, updates are running
                    if elapsed.as_secs() <= 2_592_000 {
                        return CheckResult {
                            name: "os_updates_current".to_string(),
                            status: CheckStatus::Pass,
                            observed: Some(
                                "Windows Update automatic updates enabled (NoAutoUpdate=0, recent log)"
                                    .to_string(),
                            ),
                            remediation: None,
                        };
                    }
                }
            }
        }
        // If log not found or stale, return Unknown (can't confirm auto-install is working)
        return CheckResult {
            name: "os_updates_current".to_string(),
            status: CheckStatus::Unknown,
            observed: Some(
                "Windows Update enabled (NoAutoUpdate=0) but auto-install not confirmed"
                    .to_string(),
            ),
            remediation: None,
        };
    }

    // If reg query succeeded but NoAutoUpdate was not found, the parent key exists and
    // the value is absent = Windows default (automatic updates enabled). Return Pass.
    // But if reg query failed entirely (not Ok, or non-success status), return Unknown.
    match Command::new("reg")
        .args([
            "query",
            "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU",
        ])
        .output()
    {
        Ok(output) if output.status.success() => {
            // Parent key exists, NoAutoUpdate not set = Windows default (enabled)
            CheckResult {
                name: "os_updates_current".to_string(),
                status: CheckStatus::Pass,
                observed: Some("Windows Update automatic updates enabled (default)".to_string()),
                remediation: None,
            }
        }
        Ok(output) => {
            // reg query returned non-success: key might not exist or access denied
            let stderr = String::from_utf8_lossy(&output.stderr).to_lowercase();
            if stderr.contains("unable to find") || stderr.contains("was unable to find") {
                // Key/value absent = Windows default (enabled)
                CheckResult {
                    name: "os_updates_current".to_string(),
                    status: CheckStatus::Pass,
                    observed: Some(
                        "Windows Update automatic updates enabled (policy key absent)".to_string(),
                    ),
                    remediation: None,
                }
            } else {
                // Access denied or other error
                CheckResult {
                    name: "os_updates_current".to_string(),
                    status: CheckStatus::Unknown,
                    observed: Some(
                        "could not read Windows Update policy (access denied or error)".to_string(),
                    ),
                    remediation: None,
                }
            }
        }
        Err(_) => {
            // reg command failed to start
            CheckResult {
                name: "os_updates_current".to_string(),
                status: CheckStatus::Unknown,
                observed: Some("could not execute reg query".to_string()),
                remediation: None,
            }
        }
    }
}

/// Collect the `platform_tamper_resistance` check.
pub fn collect_platform_tamper() -> CheckResult {
    let mut uac_enabled: Option<bool> = None;
    let mut secure_boot_enabled: Option<bool> = None;
    let mut defender_rtp_enabled: Option<bool> = None;

    // Check UAC: EnableLUA should be 0x1
    if let Ok(output) = Command::new("reg")
        .args([
            "query",
            "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
            "/v",
            "EnableLUA",
        ])
        .output()
    {
        if let Ok(stdout) = String::from_utf8(output.stdout) {
            for line in stdout.lines() {
                if line.contains("EnableLUA") {
                    if let Some(value) = super::win_parsers::parse_reg_query_value(line) {
                        if value.trim() == "0x1" {
                            uac_enabled = Some(true);
                        } else if value.trim() == "0x0" {
                            uac_enabled = Some(false);
                        }
                    }
                }
            }
        }
    }

    // Check Secure Boot: UEFISecureBootEnabled should be 0x1
    if let Ok(output) = Command::new("reg")
        .args([
            "query",
            "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State",
            "/v",
            "UEFISecureBootEnabled",
        ])
        .output()
    {
        if let Ok(stdout) = String::from_utf8(output.stdout) {
            for line in stdout.lines() {
                if line.contains("UEFISecureBootEnabled") {
                    if let Some(value) = super::win_parsers::parse_reg_query_value(line) {
                        if value.trim() == "0x1" {
                            secure_boot_enabled = Some(true);
                        } else if value.trim() == "0x0" {
                            secure_boot_enabled = Some(false);
                        }
                    }
                }
            }
        }
    }

    // Check Defender RTP: DisableRealtimeMonitoring should NOT be 0x1
    if let Ok(output) = Command::new("reg")
        .args([
            "query",
            "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection",
            "/v",
            "DisableRealtimeMonitoring",
        ])
        .output()
    {
        if let Ok(stdout) = String::from_utf8(output.stdout) {
            for line in stdout.lines() {
                if line.contains("DisableRealtimeMonitoring") {
                    if let Some(value) = super::win_parsers::parse_reg_query_value(line) {
                        // If DisableRealtimeMonitoring is 0x1, RTP is OFF
                        defender_rtp_enabled = Some(value.trim() != "0x1");
                    }
                }
            }
        }
    }

    // Fail if any control is explicitly disabled
    if uac_enabled == Some(false) {
        return CheckResult {
            name: "platform_tamper_resistance".to_string(),
            status: CheckStatus::Fail,
            observed: Some("UAC is disabled".to_string()),
            remediation: Some("Enable User Account Control (UAC)".to_string()),
        };
    }

    if defender_rtp_enabled == Some(false) {
        return CheckResult {
            name: "platform_tamper_resistance".to_string(),
            status: CheckStatus::Fail,
            observed: Some("Windows Defender Real-Time Protection is disabled".to_string()),
            remediation: Some("Enable Windows Defender Real-Time Protection".to_string()),
        };
    }

    // Pass if UAC, Defender RTP, AND Secure Boot are all explicitly enabled
    let uac_ok = uac_enabled == Some(true);
    let defender_ok = defender_rtp_enabled == Some(true);
    let secure_boot_ok = secure_boot_enabled == Some(true);

    if uac_ok && defender_ok && secure_boot_ok {
        return CheckResult {
            name: "platform_tamper_resistance".to_string(),
            status: CheckStatus::Pass,
            observed: Some("UAC, Secure Boot, and Defender RTP are enabled".to_string()),
            remediation: None,
        };
    }

    // If Secure Boot is explicitly disabled, that's a fail
    if secure_boot_enabled == Some(false) {
        return CheckResult {
            name: "platform_tamper_resistance".to_string(),
            status: CheckStatus::Fail,
            observed: Some("Secure Boot is disabled".to_string()),
            remediation: Some("Enable UEFI Secure Boot".to_string()),
        };
    }

    // If we couldn't read any of the controls, return Unknown
    if uac_enabled.is_none() && secure_boot_enabled.is_none() && defender_rtp_enabled.is_none() {
        return CheckResult {
            name: "platform_tamper_resistance".to_string(),
            status: CheckStatus::Unknown,
            observed: Some("Could not read platform tamper resistance controls".to_string()),
            remediation: None,
        };
    }

    // Fallback: if at least one was read and none failed, call it Unknown
    CheckResult {
        name: "platform_tamper_resistance".to_string(),
        status: CheckStatus::Unknown,
        observed: Some("Platform tamper resistance partially checked".to_string()),
        remediation: None,
    }
}
