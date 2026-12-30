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
pub fn collect_screen_lock_idle_secs(policy: &PosturePolicy) -> CheckResult {
    // pmset -g custom to get displaysleep
    // Output format: entries like " displaysleep 10" (whitespace-separated, minutes)
    // Parse ALL profiles (Battery + AC) and evaluate each one separately
    if let Ok(output) = Command::new("pmset").args(["-g", "custom"]).output() {
        if output.status.success() {
            if let Ok(stdout) = String::from_utf8(output.stdout) {
                // Collect ALL displaysleep entries across all profiles
                let mut parsed_profiles: Vec<u64> = Vec::new();

                for line in stdout.lines() {
                    if line.contains("displaysleep") {
                        // Parse whitespace-separated: "displaysleep <minutes>"
                        let parts: Vec<&str> = line.split_whitespace().collect();
                        if parts.len() >= 2 {
                            if let Ok(minutes) = parts[1].parse::<u64>() {
                                // Convert minutes to seconds
                                let secs = minutes * 60;
                                parsed_profiles.push(secs);
                            }
                        }
                    }
                }

                // If we parsed at least one profile, evaluate ALL of them
                if !parsed_profiles.is_empty() {
                    let mut all_pass = true;
                    let mut any_fail = false;
                    let mut observed_parts: Vec<String> = Vec::new();

                    for secs in &parsed_profiles {
                        let status = super::evaluate_idle_lock_timeout(
                            Some(*secs),
                            policy.max_idle_lock_secs,
                        );
                        match status {
                            CheckStatus::Pass => {
                                observed_parts.push(format!("displaysleep {secs}s meets policy"));
                            }
                            CheckStatus::Fail => {
                                any_fail = true;
                                observed_parts.push(format!(
                                    "displaysleep {secs}s exceeds policy max {}s",
                                    policy.max_idle_lock_secs
                                ));
                            }
                            _ => {}
                        }
                    }

                    // Fail if ANY profile fails; pass only if ALL pass and at least one parsed
                    let final_status = if any_fail {
                        CheckStatus::Fail
                    } else {
                        CheckStatus::Pass
                    };

                    let observed = observed_parts.join("; ");
                    return CheckResult {
                        name: "screen_lock_idle_secs".to_string(),
                        status: final_status,
                        observed: Some(observed),
                        remediation: None,
                    };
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
                if let Ok(idle_secs) = stdout.trim().parse::<u64>() {
                    // Evaluate against policy
                    let status = super::evaluate_idle_lock_timeout(
                        Some(idle_secs),
                        policy.max_idle_lock_secs,
                    );
                    let observed = match status {
                        CheckStatus::Pass => {
                            format!("screensaver idleTime {idle_secs}s meets policy")
                        }
                        CheckStatus::Fail => format!(
                            "screensaver idleTime {idle_secs}s exceeds policy max {}s",
                            policy.max_idle_lock_secs
                        ),
                        _ => format!("screensaver idleTime {idle_secs}s"),
                    };
                    return CheckResult {
                        name: "screen_lock_idle_secs".to_string(),
                        status,
                        observed: Some(observed),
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
                let trimmed = stdout.trim();
                if trimmed == "1" {
                    // Security fix: also check askForPasswordDelay
                    // If askForPasswordDelay >= 2147483647 (or > 300s grace), return Fail
                    let delay_check = Command::new("defaults")
                        .args(["read", "com.apple.screensaver", "askForPasswordDelay"])
                        .output();

                    if let Ok(delay_output) = delay_check {
                        if delay_output.status.success() {
                            if let Ok(delay_stdout) = String::from_utf8(delay_output.stdout) {
                                if let Ok(delay_secs) = delay_stdout.trim().parse::<u64>() {
                                    // If delay is unreasonably high (> 300s), treat as effectively disabled
                                    if delay_secs > 300 {
                                        return CheckResult {
                                            name: "password_on_wake".to_string(),
                                            status: CheckStatus::Fail,
                                            observed: Some(format!(
                                                "askForPassword=1 but askForPasswordDelay={delay_secs}s (unreasonable delay)"
                                            )),
                                            remediation: Some(
                                                "Set askForPasswordDelay to 0 or a reasonable value"
                                                    .to_string(),
                                            ),
                                        };
                                    }
                                }
                            }
                        }
                    }

                    return CheckResult {
                        name: "password_on_wake".to_string(),
                        status: CheckStatus::Pass,
                        observed: Some("askForPassword=1".to_string()),
                        remediation: None,
                    };
                } else if trimmed == "0" {
                    return CheckResult {
                        name: "password_on_wake".to_string(),
                        status: CheckStatus::Fail,
                        observed: Some("askForPassword=0".to_string()),
                        remediation: Some(
                            "Enable 'Require password' in System Preferences".to_string(),
                        ),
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
    // Real output: "Firewall is enabled. (State = 1)." or "Firewall is disabled. (State = 0)."
    if let Ok(output) = Command::new("/usr/libexec/ApplicationFirewall/socketfilterfw")
        .arg("--getglobalstate")
        .output()
    {
        if let Ok(stdout) = String::from_utf8(output.stdout) {
            let status = super::parse_macos_firewall(&stdout);
            if status != CheckStatus::Unknown {
                return CheckResult {
                    name: "host_firewall_enabled".to_string(),
                    status,
                    observed: Some("Application Firewall state checked".to_string()),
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
    // Security fix: require AutomaticallyInstallMacOSUpdates == 1 OR CriticalUpdateInstall == 1
    // in addition to AutomaticCheckEnabled == 1, not just AutomaticCheckEnabled == 1 alone.

    // Read AutomaticCheckEnabled
    let automatic_check_enabled = if let Ok(output) = Command::new("defaults")
        .args([
            "read",
            "/Library/Preferences/com.apple.SoftwareUpdate",
            "AutomaticCheckEnabled",
        ])
        .output()
    {
        if output.status.success() {
            if let Ok(stdout) = String::from_utf8(output.stdout) {
                Some(stdout.trim() == "1")
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    // Read AutomaticallyInstallMacOSUpdates
    let auto_install = if let Ok(output) = Command::new("defaults")
        .args([
            "read",
            "/Library/Preferences/com.apple.SoftwareUpdate",
            "AutomaticallyInstallMacOSUpdates",
        ])
        .output()
    {
        if output.status.success() {
            if let Ok(stdout) = String::from_utf8(output.stdout) {
                Some(stdout.trim() == "1")
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    // Read CriticalUpdateInstall
    let critical_install = if let Ok(output) = Command::new("defaults")
        .args([
            "read",
            "/Library/Preferences/com.apple.SoftwareUpdate",
            "CriticalUpdateInstall",
        ])
        .output()
    {
        if output.status.success() {
            if let Ok(stdout) = String::from_utf8(output.stdout) {
                Some(stdout.trim() == "1")
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    // Determine status based on all three settings
    match (automatic_check_enabled, auto_install, critical_install) {
        (Some(true), Some(true), _) | (Some(true), _, Some(true)) => {
            // AutomaticCheckEnabled=1 AND (AutomaticallyInstallMacOSUpdates=1 OR CriticalUpdateInstall=1)
            CheckResult {
                name: "os_updates_current".to_string(),
                status: CheckStatus::Pass,
                observed: Some("AutomaticCheckEnabled=1 and automatic install enabled".to_string()),
                remediation: None,
            }
        }
        (Some(false), _, _) => {
            // AutomaticCheckEnabled=0 (update checks disabled)
            CheckResult {
                name: "os_updates_current".to_string(),
                status: CheckStatus::Fail,
                observed: Some("AutomaticCheckEnabled=0 (update checks disabled)".to_string()),
                remediation: Some(
                    "Enable automatic update checks in System Preferences".to_string(),
                ),
            }
        }
        (Some(true), Some(false), Some(false)) => {
            // AutomaticCheckEnabled=1 but both install settings are 0 (notification only)
            CheckResult {
                name: "os_updates_current".to_string(),
                status: CheckStatus::Fail,
                observed: Some(
                    "AutomaticCheckEnabled=1 but no automatic install (notification only)"
                        .to_string(),
                ),
                remediation: Some(
                    "Enable automatic macOS update installation in System Preferences".to_string(),
                ),
            }
        }
        _ => {
            // Could not determine or partial data
            CheckResult {
                name: "os_updates_current".to_string(),
                status: CheckStatus::Unknown,
                observed: Some("could not determine auto-update state".to_string()),
                remediation: None,
            }
        }
    }
}

/// Collect the `platform_tamper_resistance` check.
pub fn collect_platform_tamper() -> CheckResult {
    // csrutil status (SIP)
    // Security fix: parse the overall "System Integrity Protection status:" line,
    // not substring matching anywhere in custom component output
    let mut sip_status = CheckStatus::Unknown;
    if let Ok(output) = Command::new("csrutil").arg("status").output() {
        if let Ok(stdout) = String::from_utf8(output.stdout) {
            // Look for the overall status line: "System Integrity Protection status: enabled." or "disabled."
            for line in stdout.lines() {
                let trimmed = line.trim();
                if trimmed
                    .to_lowercase()
                    .contains("system integrity protection status")
                {
                    // Check if this is the overall status (not a custom component line)
                    if trimmed.to_lowercase().contains("enabled") {
                        sip_status = CheckStatus::Pass;
                        break;
                    } else if trimmed.to_lowercase().contains("disabled") {
                        sip_status = CheckStatus::Fail;
                        break;
                    }
                }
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
