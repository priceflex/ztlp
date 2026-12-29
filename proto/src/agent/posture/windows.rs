//! Windows-specific posture collectors.
//!
//! All collectors are unprivileged (no UAC prompts). They use
//! read-only commands and registry reads to check device hygiene.

use super::{CheckResult, CheckStatus, PosturePolicy};
use std::process::Command;

/// Collect the `login_password_set` check.
pub fn collect_login_password_set() -> CheckResult {
    // Windows: check if the account has a password via net user or Get-LocalUser.
    // For simplicity, return Unknown (complex to check reliably without elevation).
    CheckResult {
        name: "login_password_set".to_string(),
        status: CheckStatus::Unknown,
        observed: Some("Windows password check requires elevated context".to_string()),
        remediation: None,
    }
}

/// Collect the `screen_lock_idle_secs` check.
pub fn collect_screen_lock_idle_secs(_policy: &PosturePolicy) -> CheckResult {
    // Windows: read HKCU\Control Panel\Desktop\ScreenSaveTimeOut
    // and ScreenSaverIsSecure.
    // For simplicity, return Unknown (requires registry read, complex).
    CheckResult {
        name: "screen_lock_idle_secs".to_string(),
        status: CheckStatus::Unknown,
        observed: Some("Windows screen lock check requires registry read".to_string()),
        remediation: None,
    }
}

/// Collect the `password_on_wake` check.
pub fn collect_password_on_wake() -> CheckResult {
    // Windows: check ScreenSaverIsSecure registry value.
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
            // Look for "State: ON" in the output
            let mut all_on = true;
            let mut found_state = false;
            for line in stdout.lines() {
                if line.contains("State:") {
                    found_state = true;
                    if !line.to_uppercase().contains("ON") {
                        all_on = false;
                        break;
                    }
                }
            }
            if found_state {
                if all_on {
                    return CheckResult {
                        name: "host_firewall_enabled".to_string(),
                        status: CheckStatus::Pass,
                        observed: Some("Windows Firewall enabled for all profiles".to_string()),
                        remediation: None,
                    };
                } else {
                    return CheckResult {
                        name: "host_firewall_enabled".to_string(),
                        status: CheckStatus::Fail,
                        observed: Some(
                            "Windows Firewall disabled for at least one profile".to_string(),
                        ),
                        remediation: None,
                    };
                }
            }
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
    // Windows: check auto-update state via registry or Get-HotFix.
    // For simplicity, return Unknown (complex to check reliably).
    CheckResult {
        name: "os_updates_current".to_string(),
        status: CheckStatus::Unknown,
        observed: Some("Windows update check requires registry or PowerShell".to_string()),
        remediation: None,
    }
}

/// Collect the `platform_tamper_resistance` check.
pub fn collect_platform_tamper() -> CheckResult {
    // Windows: check Defender RTP, UAC, Secure Boot.
    // For simplicity, return Unknown (requires multiple reads).
    CheckResult {
        name: "platform_tamper_resistance".to_string(),
        status: CheckStatus::Unknown,
        observed: Some("Windows tamper resistance check requires multiple probes".to_string()),
        remediation: None,
    }
}
