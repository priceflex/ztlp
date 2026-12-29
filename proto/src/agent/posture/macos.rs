//! macOS-specific posture collectors.
//!
//! All collectors are unprivileged (no Keychain prompts). They use
//! read-only commands and filesystem reads to check device hygiene.

use super::{CheckResult, CheckStatus, PosturePolicy};
use std::process::Command;

/// Collect the `login_password_set` check.
pub fn collect_login_password_set() -> CheckResult {
    // Check if auto-login is off: defaults read /Library/Preferences/com.apple.loginwindow autoLoginUser
    let autologin_check = Command::new("defaults")
        .args([
            "read",
            "/Library/Preferences/com.apple.loginwindow",
            "autoLoginUser",
        ])
        .output();

    if let Ok(output) = autologin_check {
        if output.status.success() {
            // Auto-login is configured, return Unknown (don't accuse)
            return CheckResult {
                name: "login_password_set".to_string(),
                status: CheckStatus::Unknown,
                observed: Some("auto-login configured, cannot verify password state".to_string()),
                remediation: None,
            };
        }
    }

    // Auto-login is off. Check if password is set via dscl.
    let username = std::env::var("USER").unwrap_or_default();
    if username.is_empty() {
        return CheckResult {
            name: "login_password_set".to_string(),
            status: CheckStatus::Unknown,
            observed: Some("could not determine current username".to_string()),
            remediation: None,
        };
    }

    // dscl . -read /Users/$USER AuthenticationAuthority
    if let Ok(output) = Command::new("dscl")
        .args([
            ".",
            "-read",
            &format!("/Users/{username}"),
            "AuthenticationAuthority",
        ])
        .output()
    {
        if output.status.success() {
            if let Ok(stdout) = String::from_utf8(output.stdout) {
                // If AuthenticationAuthority contains ShadowHash or SecureToken, password is set.
                if stdout.contains("ShadowHash") || stdout.contains("SecureToken") {
                    return CheckResult {
                        name: "login_password_set".to_string(),
                        status: CheckStatus::Pass,
                        observed: Some(
                            "password hash present in AuthenticationAuthority".to_string(),
                        ),
                        remediation: None,
                    };
                }
            }
        }
    }

    CheckResult {
        name: "login_password_set".to_string(),
        status: CheckStatus::Unknown,
        observed: Some("could not determine password state".to_string()),
        remediation: None,
    }
}

/// Collect the `screen_lock_idle_secs` check.
pub fn collect_screen_lock_idle_secs(_policy: &PosturePolicy) -> CheckResult {
    // pmset -g custom to get displaysleep
    if let Ok(output) = Command::new("pmset").args(["-g", "custom"]).output() {
        if output.status.success() {
            if let Ok(stdout) = String::from_utf8(output.stdout) {
                // Look for "displaysleep" line
                for line in stdout.lines() {
                    if line.contains("displaysleep") {
                        // Parse the number after the colon
                        if let Some(secs_str) = line.split(':').nth(1) {
                            if let Ok(secs) = secs_str.trim().parse::<u64>() {
                                return CheckResult {
                                    name: "screen_lock_idle_secs".to_string(),
                                    status: CheckStatus::Pass,
                                    observed: Some(format!("displaysleep {secs}s")),
                                    remediation: None,
                                };
                            }
                        }
                    }
                }
            }
        }
    }

    // Fallback: defaults -currentHost read com.apple.screensaver idleTime
    if let Ok(output) = Command::new("defaults")
        .args(["-currentHost", "read", "com.apple.screensaver", "idleTime"])
        .output()
    {
        if output.status.success() {
            if let Ok(stdout) = String::from_utf8(output.stdout) {
                if let Ok(secs) = stdout.trim().parse::<u64>() {
                    return CheckResult {
                        name: "screen_lock_idle_secs".to_string(),
                        status: CheckStatus::Pass,
                        observed: Some(format!("screensaver idleTime {secs}s")),
                        remediation: None,
                    };
                }
            }
        }
    }

    CheckResult {
        name: "screen_lock_idle_secs".to_string(),
        status: CheckStatus::Unknown,
        observed: Some("could not determine screen lock idle timeout".to_string()),
        remediation: None,
    }
}

/// Collect the `password_on_wake` check.
pub fn collect_password_on_wake() -> CheckResult {
    // defaults read com.apple.screensaver askForPassword
    if let Ok(output) = Command::new("defaults")
        .args(["read", "com.apple.screensaver", "askForPassword"])
        .output()
    {
        if output.status.success() {
            if let Ok(stdout) = String::from_utf8(output.stdout) {
                if stdout.trim() == "1" {
                    return CheckResult {
                        name: "password_on_wake".to_string(),
                        status: CheckStatus::Pass,
                        observed: Some("askForPassword=1".to_string()),
                        remediation: None,
                    };
                }
            }
        }
    }

    CheckResult {
        name: "password_on_wake".to_string(),
        status: CheckStatus::Unknown,
        observed: Some("could not determine wake lock state".to_string()),
        remediation: None,
    }
}

/// Collect the `full_disk_encryption` check.
pub fn collect_full_disk_encryption() -> CheckResult {
    // fdesetup status
    if let Ok(output) = Command::new("fdesetup").arg("status").output() {
        if let Ok(stdout) = String::from_utf8(output.stdout) {
            let status = super::parse_macos_filevault(&stdout);
            return CheckResult {
                name: "full_disk_encryption".to_string(),
                status,
                observed: Some("FileVault status checked".to_string()),
                remediation: None,
            };
        }
    }

    CheckResult {
        name: "full_disk_encryption".to_string(),
        status: CheckStatus::Unknown,
        observed: Some("could not check FileVault status".to_string()),
        remediation: None,
    }
}

/// Collect the `host_firewall_enabled` check.
pub fn collect_host_firewall() -> CheckResult {
    // /usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate
    if let Ok(output) = Command::new("/usr/libexec/ApplicationFirewall/socketfilterfw")
        .arg("--getglobalstate")
        .output()
    {
        if let Ok(stdout) = String::from_utf8(output.stdout) {
            if stdout.contains("State: On") {
                return CheckResult {
                    name: "host_firewall_enabled".to_string(),
                    status: CheckStatus::Pass,
                    observed: Some("Application Firewall is on".to_string()),
                    remediation: None,
                };
            } else if stdout.contains("State: Off") {
                return CheckResult {
                    name: "host_firewall_enabled".to_string(),
                    status: CheckStatus::Fail,
                    observed: Some("Application Firewall is off".to_string()),
                    remediation: None,
                };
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
    // defaults read /Library/Preferences/com.apple.SoftwareUpdate
    if let Ok(output) = Command::new("defaults")
        .args(["read", "/Library/Preferences/com.apple.SoftwareUpdate"])
        .output()
    {
        if let Ok(stdout) = String::from_utf8(output.stdout) {
            if stdout.contains("AutomaticCheckEnabled") && stdout.contains("1") {
                return CheckResult {
                    name: "os_updates_current".to_string(),
                    status: CheckStatus::Pass,
                    observed: Some("automatic updates enabled".to_string()),
                    remediation: None,
                };
            }
        }
    }

    CheckResult {
        name: "os_updates_current".to_string(),
        status: CheckStatus::Unknown,
        observed: Some("could not determine auto-update state".to_string()),
        remediation: None,
    }
}

/// Collect the `platform_tamper_resistance` check.
pub fn collect_platform_tamper() -> CheckResult {
    // csrutil status (SIP)
    let mut sip_status = CheckStatus::Unknown;
    if let Ok(output) = Command::new("csrutil").arg("status").output() {
        if let Ok(stdout) = String::from_utf8(output.stdout) {
            if stdout.contains("enabled") {
                sip_status = CheckStatus::Pass;
            } else if stdout.contains("disabled") {
                sip_status = CheckStatus::Fail;
            }
        }
    }

    // spctl --status (Gatekeeper)
    let mut gatekeeper_status = CheckStatus::Unknown;
    if let Ok(output) = Command::new("spctl").arg("--status").output() {
        if let Ok(stdout) = String::from_utf8(output.stdout) {
            if stdout.contains("assessments enabled") {
                gatekeeper_status = CheckStatus::Pass;
            } else if stdout.contains("assessments disabled") {
                gatekeeper_status = CheckStatus::Fail;
            }
        }
    }

    // Composite: pass only if both SIP and Gatekeeper are pass.
    if sip_status == CheckStatus::Pass && gatekeeper_status == CheckStatus::Pass {
        return CheckResult {
            name: "platform_tamper_resistance".to_string(),
            status: CheckStatus::Pass,
            observed: Some("SIP enabled + Gatekeeper enabled".to_string()),
            remediation: None,
        };
    }

    if sip_status == CheckStatus::Fail || gatekeeper_status == CheckStatus::Fail {
        return CheckResult {
            name: "platform_tamper_resistance".to_string(),
            status: CheckStatus::Fail,
            observed: Some("SIP or Gatekeeper disabled".to_string()),
            remediation: None,
        };
    }

    CheckResult {
        name: "platform_tamper_resistance".to_string(),
        status: CheckStatus::Unknown,
        observed: Some("could not fully determine tamper resistance".to_string()),
        remediation: None,
    }
}
