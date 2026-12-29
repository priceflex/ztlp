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

    // Get current username from environment
    let username = match std::env::var("USERNAME") {
        Ok(u) => u,
        Err(_) => {
            return CheckResult {
                name: "login_password_set".to_string(),
                status: CheckStatus::Unknown,
                observed: Some("USERNAME environment variable not set".to_string()),
                remediation: None,
            };
        }
    };

    // Check net user output for "Password required"
    if let Ok(output) = Command::new("net").args(["user", &username]).output() {
        if let Ok(stdout) = String::from_utf8(output.stdout) {
            let status = super::win_parsers::parse_windows_net_user_password_required(&stdout);
            let observed = match status {
                CheckStatus::Pass => "Password is required for user account",
                CheckStatus::Fail => "No password required (blank password allowed)",
                CheckStatus::Unknown => "Could not determine password requirement",
                CheckStatus::NotApplicable => "Password check not applicable",
            };
            return CheckResult {
                name: "login_password_set".to_string(),
                status,
                observed: Some(observed.to_string()),
                remediation: None,
            };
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
    // Query ScreenSaveTimeOut from HKCU\Control Panel\Desktop
    let mut idle_secs = None;
    let mut saver_active = None;

    if let Ok(output) = Command::new("reg")
        .args([
            "query",
            "HKCU\\Control Panel\\Desktop",
            "/v",
            "ScreenSaveTimeOut",
        ])
        .output()
    {
        if let Ok(stdout) = String::from_utf8(output.stdout) {
            for line in stdout.lines() {
                if line.contains("ScreenSaveTimeOut") {
                    if let Some(value) = super::win_parsers::parse_reg_query_value(line) {
                        // Value is in seconds, but Windows stores it as a string
                        if let Ok(secs) = value.trim().parse::<u64>() {
                            idle_secs = Some(secs);
                        }
                    }
                }
            }
        }
    }

    // Check ScreenSaveActive to see if screen saver is enabled
    if let Ok(output) = Command::new("reg")
        .args([
            "query",
            "HKCU\\Control Panel\\Desktop",
            "/v",
            "ScreenSaveActive",
        ])
        .output()
    {
        if let Ok(stdout) = String::from_utf8(output.stdout) {
            for line in stdout.lines() {
                if line.contains("ScreenSaveActive") {
                    if let Some(value) = super::win_parsers::parse_reg_query_value(line) {
                        saver_active = Some(value.trim() == "1");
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
    // Check ScreenSaverIsSecure from HKCU\Control Panel\Desktop
    if let Ok(output) = Command::new("reg")
        .args([
            "query",
            "HKCU\\Control Panel\\Desktop",
            "/v",
            "ScreenSaverIsSecure",
        ])
        .output()
    {
        if let Ok(stdout) = String::from_utf8(output.stdout) {
            for line in stdout.lines() {
                if line.contains("ScreenSaverIsSecure") {
                    if let Some(value) = super::win_parsers::parse_reg_query_value(line) {
                        match value.trim() {
                            "1" => {
                                return CheckResult {
                                    name: "password_on_wake".to_string(),
                                    status: CheckStatus::Pass,
                                    observed: Some("Password required on wake".to_string()),
                                    remediation: None,
                                };
                            }
                            "0" => {
                                return CheckResult {
                                    name: "password_on_wake".to_string(),
                                    status: CheckStatus::Fail,
                                    observed: Some("Password not required on wake".to_string()),
                                    remediation: Some(
                                        "Enable screen saver lock on resume".to_string(),
                                    ),
                                };
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }

    CheckResult {
        name: "password_on_wake".to_string(),
        status: CheckStatus::Unknown,
        observed: Some("Windows wake lock check requires registry read".to_string()),
        remediation: None,
    }
}

/// Collect the `full_disk_encryption` check.
pub fn collect_full_disk_encryption() -> CheckResult {
    // manage-bde -status C:
    if let Ok(output) = Command::new("manage-bde").args(["-status", "C:"]).output() {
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
    // Check Windows Update policy: HKLM\...\WindowsUpdate\AU\NoAutoUpdate
    if let Ok(output) = Command::new("reg")
        .args([
            "query",
            "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU",
            "/v",
            "NoAutoUpdate",
        ])
        .output()
    {
        if let Ok(stdout) = String::from_utf8(output.stdout) {
            for line in stdout.lines() {
                if line.contains("NoAutoUpdate") {
                    if let Some(value) = super::win_parsers::parse_reg_query_value(line) {
                        match value.trim() {
                            "0x1" => {
                                return CheckResult {
                                    name: "os_updates_current".to_string(),
                                    status: CheckStatus::Fail,
                                    observed: Some(
                                        "Automatic updates disabled by policy".to_string(),
                                    ),
                                    remediation: Some(
                                        "Enable automatic Windows updates".to_string(),
                                    ),
                                };
                            }
                            "0x0" => {
                                return CheckResult {
                                    name: "os_updates_current".to_string(),
                                    status: CheckStatus::Pass,
                                    observed: Some(
                                        "Windows Update automatic updates enabled".to_string(),
                                    ),
                                    remediation: None,
                                };
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }

    // If key/value absent or not explicitly set, assume updates are enabled by default
    CheckResult {
        name: "os_updates_current".to_string(),
        status: CheckStatus::Pass,
        observed: Some("Windows Update automatic updates enabled".to_string()),
        remediation: None,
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

    // Pass if UAC and RTP are enabled (and Secure Boot is enabled or not explicitly disabled)
    let uac_ok = uac_enabled == Some(true);
    let defender_ok = defender_rtp_enabled == Some(true);
    let secure_boot_ok = secure_boot_enabled == Some(true) || secure_boot_enabled.is_none();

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
