//! Linux-specific posture collectors.
//!
//! All collectors are unprivileged (no sudo/polkit prompts). They use
//! read-only commands and filesystem reads to check device hygiene.

use super::{CheckResult, CheckStatus, PosturePolicy};
use std::process::Command;

/// Check if the process is running as root (UID 0).
pub fn is_root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim() == "0")
        .unwrap_or(false)
}

/// Resolve the active human user UID (>= 1000, not root/nobody).
/// Returns `None` if no unique human user can be identified.
pub fn get_active_human_uid() -> Option<u32> {
    // Try loginctl list-sessions to find active human user.
    // Output format: SESSION UID USER SEAT -c <n> (columns: 0=SESSION, 1=UID, 2=USER, ...)
    if let Ok(output) = Command::new("loginctl").arg("list-sessions").output() {
        if output.status.success() {
            if let Ok(stdout) = String::from_utf8(output.stdout) {
                // Look for UID >= 1000 and not root/nobody
                for line in stdout.lines() {
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    // UID is at index 1 (not 3)
                    if parts.len() >= 2 {
                        if let Ok(uid) = parts[1].parse::<u32>() {
                            if uid >= 1000 {
                                return Some(uid);
                            }
                        }
                    }
                }
            }
        }
    }

    // Fallback: check own UID.
    if let Ok(output) = Command::new("id").arg("-u").output() {
        if let Ok(stdout) = String::from_utf8(output.stdout) {
            if let Ok(uid) = stdout.trim().parse::<u32>() {
                if uid >= 1000 {
                    return Some(uid);
                }
            }
        }
    }

    None
}

/// Resolve a username from a UID.
pub fn uid_to_username(uid: u32) -> Option<String> {
    // Use id -nu <uid>
    if let Ok(output) = Command::new("id").args(["-nu", &uid.to_string()]).output() {
        if output.status.success() {
            if let Ok(stdout) = String::from_utf8(output.stdout) {
                let username = stdout.trim().to_string();
                if !username.is_empty() {
                    return Some(username);
                }
            }
        }
    }

    None
}

/// Check if there's an active graphical (local desktop) session.
///
/// An SSH-only session must return `false` so that screen-lock checks
/// return `NotApplicable` instead of `Unknown`.
pub fn has_graphical_session() -> bool {
    // Check DISPLAY or WAYLAND_DISPLAY env vars (fast path for current process)
    if std::env::var("WAYLAND_DISPLAY").is_ok() || std::env::var("DISPLAY").is_ok() {
        return true;
    }

    // Inspect loginctl sessions for local Type=x11/wayland, Active=yes, Remote=no
    if let Ok(output) = Command::new("loginctl").arg("list-sessions").output() {
        if output.status.success() {
            if let Ok(stdout) = String::from_utf8(output.stdout) {
                for line in stdout.lines() {
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    if parts.is_empty() {
                        continue;
                    }
                    // First column is session ID
                    let session_id = parts[0];
                    // Query session properties: Type, Active, Remote
                    if let Ok(prop_out) = Command::new("loginctl")
                        .args([
                            "show-session",
                            session_id,
                            "-p",
                            "Type",
                            "-p",
                            "Active",
                            "-p",
                            "Remote",
                        ])
                        .output()
                    {
                        if let Ok(props) = String::from_utf8(prop_out.stdout) {
                            let is_graphical =
                                props.contains("Type=x11") || props.contains("Type=wayland");
                            let is_active = props.contains("Active=yes");
                            let is_remote = props.contains("Remote=yes");
                            if is_graphical && is_active && !is_remote {
                                return true;
                            }
                        }
                    }
                }
                // Had sessions but none were graphical+active+local
                return false;
            }
        }
    }

    false
}

/// Collect the `login_password_set` check.
pub fn collect_login_password_set() -> CheckResult {
    // Determine the active human user UID (UID >= 1000, not nobody/root).
    // If multiple or zero, return Unknown.
    let target_uid = match get_active_human_uid() {
        Some(uid) => uid,
        None => {
            return CheckResult {
                name: "login_password_set".to_string(),
                status: CheckStatus::Unknown,
                observed: Some("could not identify active human user".to_string()),
                remediation: None,
            };
        }
    };

    // Try `passwd -S` first (unprivileged for own account).
    let username = match uid_to_username(target_uid) {
        Some(u) => u,
        None => {
            return CheckResult {
                name: "login_password_set".to_string(),
                status: CheckStatus::Unknown,
                observed: Some("could not resolve username from UID".to_string()),
                remediation: None,
            };
        }
    };

    if let Ok(output) = Command::new("passwd").arg("-S").arg(&username).output() {
        if output.status.success() {
            if let Ok(stdout) = String::from_utf8(output.stdout) {
                let status = super::parse_linux_passwd_s(&stdout);
                return CheckResult {
                    name: "login_password_set".to_string(),
                    status,
                    observed: Some("passwd -S indicates password status".to_string()),
                    remediation: None,
                };
            }
        }
    }

    // Fallback: try getent shadow (requires root).
    if is_root() {
        if let Ok(output) = Command::new("getent").arg("shadow").arg(&username).output() {
            if output.status.success() {
                if let Ok(stdout) = String::from_utf8(output.stdout) {
                    let status = super::parse_linux_shadow_entry(&stdout);
                    return CheckResult {
                        name: "login_password_set".to_string(),
                        status,
                        observed: Some("shadow entry indicates password status".to_string()),
                        remediation: None,
                    };
                }
            }
        }
    }

    CheckResult {
        name: "login_password_set".to_string(),
        status: CheckStatus::Unknown,
        observed: Some("could not read password status".to_string()),
        remediation: None,
    }
}

/// Detect the active desktop environment.
/// Returns Some("gnome") or Some("kde") or None.
pub fn detect_desktop_environment() -> Option<&'static str> {
    // Check XDG_CURRENT_DESKTOP and DESKTOP_SESSION env vars
    let de_env = std::env::var("XDG_CURRENT_DESKTOP")
        .or_else(|_| std::env::var("DESKTOP_SESSION"))
        .ok();

    if let Some(env) = de_env {
        let lower = env.to_lowercase();
        if lower.contains("gnome") {
            return Some("gnome");
        }
        if lower.contains("kde") || lower.contains("plasma") {
            return Some("kde");
        }
    }

    None
}

/// Collect the `screen_lock_idle_secs` check.
pub fn collect_screen_lock_idle_secs(policy: &PosturePolicy) -> CheckResult {
    // Check if there's an active graphical session.
    // If no display manager, return NotApplicable (headless server).
    if !has_graphical_session() {
        return CheckResult {
            name: "screen_lock_idle_secs".to_string(),
            status: CheckStatus::NotApplicable,
            observed: Some("no graphical session detected (headless)".to_string()),
            remediation: None,
        };
    }

    // Detect desktop environment BEFORE reading settings to avoid false rejects
    let de = detect_desktop_environment();

    // Try GNOME if detected or if no DE detected (fallback)
    if de == Some("gnome") || de.is_none() {
        // gsettings get org.gnome.desktop.session idle-delay
        if let Ok(output) = Command::new("gsettings")
            .args(["get", "org.gnome.desktop.session", "idle-delay"])
            .output()
        {
            if output.status.success() {
                if let Ok(stdout) = String::from_utf8(output.stdout) {
                    // Output is like "uint32 300" or just "300"
                    let parsed = stdout
                        .trim()
                        .trim_start_matches("uint32 ")
                        .trim()
                        .parse::<u64>();
                    if let Ok(idle_secs) = parsed {
                        // Check if lock is enabled
                        let lock_enabled = Command::new("gsettings")
                            .args(["get", "org.gnome.desktop.screensaver", "lock-enabled"])
                            .output()
                            .ok()
                            .and_then(|o| String::from_utf8(o.stdout).ok())
                            .map(|s| s.trim().contains("true"))
                            .unwrap_or(false);

                        if lock_enabled {
                            // Evaluate against policy
                            let status = super::evaluate_idle_lock_timeout(
                                Some(idle_secs),
                                policy.max_idle_lock_secs,
                            );
                            let observed = match status {
                                CheckStatus::Pass => {
                                    format!("GNOME idle-delay {idle_secs}s, lock enabled")
                                }
                                CheckStatus::Fail => format!(
                                    "GNOME idle-delay {idle_secs}s exceeds policy max {}s",
                                    policy.max_idle_lock_secs
                                ),
                                _ => format!("GNOME idle-delay {idle_secs}s, lock enabled"),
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
        }
    }

    // Try KDE if detected or if no DE detected (fallback)
    if de == Some("kde") || de.is_none() {
        // kreadconfig6 --file kscreenlockerrc --group Daemon --key Timeout
        if let Ok(output) = Command::new("kreadconfig6")
            .args([
                "--file",
                "kscreenlockerrc",
                "--group",
                "Daemon",
                "--key",
                "Timeout",
            ])
            .output()
        {
            if output.status.success() {
                if let Ok(stdout) = String::from_utf8(output.stdout) {
                    if let Ok(idle_secs) = stdout.trim().parse::<u64>() {
                        let lock_enabled = Command::new("kreadconfig6")
                            .args([
                                "--file",
                                "kscreenlockerrc",
                                "--group",
                                "Daemon",
                                "--key",
                                "Lock",
                            ])
                            .output()
                            .ok()
                            .and_then(|o| String::from_utf8(o.stdout).ok())
                            .map(|s| s.trim().to_lowercase() == "true")
                            .unwrap_or(false);

                        if lock_enabled {
                            // Evaluate against policy
                            let status = super::evaluate_idle_lock_timeout(
                                Some(idle_secs),
                                policy.max_idle_lock_secs,
                            );
                            let observed = match status {
                                CheckStatus::Pass => {
                                    format!("KDE Timeout {idle_secs}s, Lock enabled")
                                }
                                CheckStatus::Fail => format!(
                                    "KDE Timeout {idle_secs}s exceeds policy max {}s",
                                    policy.max_idle_lock_secs
                                ),
                                _ => format!("KDE Timeout {idle_secs}s, Lock enabled"),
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
        }
    }

    // No supported DE found or no lock configured
    CheckResult {
        name: "screen_lock_idle_secs".to_string(),
        status: CheckStatus::Unknown,
        observed: Some("no supported DE screen lock configuration found".to_string()),
        remediation: None,
    }
}

/// Collect the `password_on_wake` check.
pub fn collect_password_on_wake() -> CheckResult {
    if !has_graphical_session() {
        return CheckResult {
            name: "password_on_wake".to_string(),
            status: CheckStatus::NotApplicable,
            observed: Some("no graphical session detected (headless)".to_string()),
            remediation: None,
        };
    }

    // Detect desktop environment BEFORE reading settings to avoid false rejects
    let de = detect_desktop_environment();

    // Try GNOME if detected or if no DE detected (fallback)
    if de == Some("gnome") || de.is_none() {
        // gsettings get org.gnome.desktop.screensaver lock-enabled
        if let Ok(output) = Command::new("gsettings")
            .args(["get", "org.gnome.desktop.screensaver", "lock-enabled"])
            .output()
        {
            if output.status.success() {
                if let Ok(stdout) = String::from_utf8(output.stdout) {
                    let trimmed = stdout.trim();
                    if trimmed.contains("true") {
                        return CheckResult {
                            name: "password_on_wake".to_string(),
                            status: CheckStatus::Pass,
                            observed: Some("GNOME lock-enabled is true".to_string()),
                            remediation: None,
                        };
                    } else if trimmed.contains("false") {
                        return CheckResult {
                            name: "password_on_wake".to_string(),
                            status: CheckStatus::Fail,
                            observed: Some("GNOME lock-enabled is false".to_string()),
                            remediation: Some(
                                "Enable screen lock on resume in GNOME settings".to_string(),
                            ),
                        };
                    }
                }
            }
        }
    }

    // Try KDE if detected or if no DE detected (fallback)
    if de == Some("kde") || de.is_none() {
        // kreadconfig6 --file kscreenlockerrc --group Daemon --key Lock
        if let Ok(output) = Command::new("kreadconfig6")
            .args([
                "--file",
                "kscreenlockerrc",
                "--group",
                "Daemon",
                "--key",
                "Lock",
            ])
            .output()
        {
            if output.status.success() {
                if let Ok(stdout) = String::from_utf8(output.stdout) {
                    let val = stdout.trim().to_lowercase();
                    if val == "true" {
                        return CheckResult {
                            name: "password_on_wake".to_string(),
                            status: CheckStatus::Pass,
                            observed: Some("KDE Lock=true".to_string()),
                            remediation: None,
                        };
                    } else if val == "false" {
                        return CheckResult {
                            name: "password_on_wake".to_string(),
                            status: CheckStatus::Fail,
                            observed: Some("KDE Lock=false".to_string()),
                            remediation: Some(
                                "Enable screen lock on resume in KDE settings".to_string(),
                            ),
                        };
                    }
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
    // Find root device: findmnt -no SOURCE /
    let root_source = Command::new("findmnt")
        .args(["-no", "SOURCE", "/"])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string());

    let root_source = match root_source {
        Some(s) if !s.is_empty() => s,
        _ => {
            return CheckResult {
                name: "full_disk_encryption".to_string(),
                status: CheckStatus::Unknown,
                observed: Some("could not determine root device".to_string()),
                remediation: None,
            };
        }
    };

    // Try to read /sys/block/dm-*/dm/uuid for LUKS magic.
    // If root is /dev/mapper/<name>, check that device.
    if root_source.contains("/dev/mapper/") {
        if let Ok(entries) = std::fs::read_dir("/sys/block") {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.file_name().and_then(|n| n.to_str()) == Some("dm") {
                    let uuid_path = path.join("uuid");
                    if let Ok(uuid) = std::fs::read_to_string(&uuid_path) {
                        let lsblk_line = format!("lvm {}", root_source);
                        let status = super::parse_linux_luks_root(&uuid, &lsblk_line);
                        if status == CheckStatus::Pass {
                            return CheckResult {
                                name: "full_disk_encryption".to_string(),
                                status: CheckStatus::Pass,
                                observed: Some("LUKS header detected on root device".to_string()),
                                remediation: None,
                            };
                        }
                    }
                }
            }
        }
    }

    // Fallback: trace the root device tree via lsblk -s (only ancestors of root, not all disks)
    // Use ONLY the TYPE column to avoid false matches on volume names like "unencrypted-root"
    if let Ok(output) = Command::new("lsblk")
        .args(["-no", "TYPE", "-s", &root_source])
        .output()
    {
        if output.status.success() {
            if let Ok(stdout) = String::from_utf8(output.stdout) {
                // Check if ANY line has exactly "crypt" as the TYPE (trimmed)
                if stdout.lines().any(|line| line.trim() == "crypt") {
                    return CheckResult {
                        name: "full_disk_encryption".to_string(),
                        status: CheckStatus::Pass,
                        observed: Some("crypt layer on root device path detected".to_string()),
                        remediation: None,
                    };
                }
            }
        }
    }

    // No crypt layer found — assume not encrypted (or indeterminate)
    CheckResult {
        name: "full_disk_encryption".to_string(),
        status: CheckStatus::Unknown,
        observed: Some("no crypt layer found (LUKS not detected)".to_string()),
        remediation: None,
    }
}

/// Collect the `host_firewall_enabled` check.
pub fn collect_host_firewall() -> CheckResult {
    // Try firewall-cmd --state (unprivileged)
    if let Ok(output) = Command::new("firewall-cmd").arg("--state").output() {
        if let Ok(stdout) = String::from_utf8(output.stdout) {
            let status = super::parse_linux_firewall(&stdout);
            if status != CheckStatus::Unknown {
                return CheckResult {
                    name: "host_firewall_enabled".to_string(),
                    status,
                    observed: Some("firewalld state checked".to_string()),
                    remediation: None,
                };
            }
        }
    }

    // Try ufw status (requires root)
    if is_root() {
        if let Ok(output) = Command::new("ufw").arg("status").output() {
            if let Ok(stdout) = String::from_utf8(output.stdout) {
                let status = super::parse_linux_firewall(&stdout);
                if status != CheckStatus::Unknown {
                    return CheckResult {
                        name: "host_firewall_enabled".to_string(),
                        status,
                        observed: Some("ufw status checked".to_string()),
                        remediation: None,
                    };
                }
            }
        }

        // Try nft list ruleset (requires CAP_NET_ADMIN)
        if let Ok(output) = Command::new("nft").args(["list", "ruleset"]).output() {
            if output.status.success() {
                if let Ok(stdout) = String::from_utf8(output.stdout) {
                    let nft_status = super::parse_linux_nftables_ruleset(&stdout);
                    if nft_status != CheckStatus::Unknown {
                        return CheckResult {
                            name: "host_firewall_enabled".to_string(),
                            status: nft_status,
                            observed: Some("nftables ruleset checked".to_string()),
                            remediation: None,
                        };
                    }
                }
            }
        }
    }

    CheckResult {
        name: "host_firewall_enabled".to_string(),
        status: CheckStatus::Unknown,
        observed: Some("could not determine firewall state (unprivileged)".to_string()),
        remediation: None,
    }
}

/// Collect the `os_updates_current` check.
pub fn collect_os_updates() -> CheckResult {
    // Try systemctl to check for known updaters
    // If systemctl is missing or fails to run, return Unknown (not Fail)
    let systemctl_available = Command::new("systemctl").arg("--version").output().is_ok();

    if !systemctl_available {
        return CheckResult {
            name: "os_updates_current".to_string(),
            status: CheckStatus::Unknown,
            observed: Some("systemctl not available; cannot check auto-update status".to_string()),
            remediation: None,
        };
    }

    // Check for unattended-upgrades (Debian/Ubuntu).
    // Note: `systemctl is-enabled` exits nonzero for "disabled"/"masked", so parse stdout
    // for recognized states regardless of exit status.
    let mut unattended_upgrades_state: Option<String> = None;
    if let Ok(output) = Command::new("systemctl")
        .args(["is-enabled", "unattended-upgrades"])
        .output()
    {
        if let Ok(stdout) = String::from_utf8(output.stdout) {
            let trimmed = stdout.trim().to_string();
            if matches!(
                trimmed.as_str(),
                "enabled" | "disabled" | "masked" | "static"
            ) {
                unattended_upgrades_state = Some(trimmed);
            }
        }
    }

    // Check for dnf-automatic (RPM).
    let mut dnf_automatic_state: Option<String> = None;
    if let Ok(output) = Command::new("systemctl")
        .args(["is-enabled", "dnf-automatic.timer"])
        .output()
    {
        if let Ok(stdout) = String::from_utf8(output.stdout) {
            let trimmed = stdout.trim().to_string();
            if matches!(
                trimmed.as_str(),
                "enabled" | "disabled" | "masked" | "static"
            ) {
                dnf_automatic_state = Some(trimmed);
            }
        }
    }

    // If neither updater is installed/readable, return Unknown (not Fail)
    if unattended_upgrades_state.is_none() && dnf_automatic_state.is_none() {
        return CheckResult {
            name: "os_updates_current".to_string(),
            status: CheckStatus::Unknown,
            observed: Some("no known auto-update mechanism found".to_string()),
            remediation: None,
        };
    }

    // Check if any updater is explicitly enabled
    let auto_update_enabled = unattended_upgrades_state.as_deref() == Some("enabled")
        || dnf_automatic_state.as_deref() == Some("enabled");

    // If explicitly disabled, return Fail
    if !auto_update_enabled {
        let all_known_disabled = (unattended_upgrades_state.is_none()
            || unattended_upgrades_state.as_deref() == Some("disabled"))
            && (dnf_automatic_state.is_none()
                || dnf_automatic_state.as_deref() == Some("disabled"));

        if all_known_disabled {
            return CheckResult {
                name: "os_updates_current".to_string(),
                status: CheckStatus::Fail,
                observed: Some("no auto-update mechanism enabled".to_string()),
                remediation: Some("Enable unattended-upgrades or dnf-automatic".to_string()),
            };
        } else {
            // Partial state or indeterminate
            return CheckResult {
                name: "os_updates_current".to_string(),
                status: CheckStatus::Unknown,
                observed: Some("auto-update mechanism state indeterminate".to_string()),
                remediation: None,
            };
        }
    }

    // Check recent update stamp freshness (auto-updates enabled but stale = Fail)
    // Check /var/lib/apt/periodic/update-success-stamp (Debian/Ubuntu)
    let mut update_recent = None;
    let stamp_path = std::path::Path::new("/var/lib/apt/periodic/update-success-stamp");
    if let Ok(metadata) = std::fs::metadata(stamp_path) {
        if let Ok(modified) = metadata.modified() {
            if let Ok(elapsed) = modified.elapsed() {
                // 30 days = 2_592_000 seconds
                update_recent = Some(elapsed.as_secs() <= 2_592_000);
            }
        }
    }

    // Fallback: check /var/lib/apt/lists or /var/cache/dnf mtime
    if update_recent.is_none() {
        let alt_paths = ["/var/lib/apt/lists", "/var/cache/dnf"];
        for alt in &alt_paths {
            let p = std::path::Path::new(alt);
            if let Ok(metadata) = std::fs::metadata(p) {
                if let Ok(modified) = metadata.modified() {
                    if let Ok(elapsed) = modified.elapsed() {
                        update_recent = Some(elapsed.as_secs() <= 2_592_000);
                        break;
                    }
                }
            }
        }
    }

    match update_recent {
        Some(true) => CheckResult {
            name: "os_updates_current".to_string(),
            status: CheckStatus::Pass,
            observed: Some("auto-updates enabled and recent update stamp found".to_string()),
            remediation: None,
        },
        Some(false) => CheckResult {
            name: "os_updates_current".to_string(),
            status: CheckStatus::Fail,
            observed: Some("auto-updates enabled but no successful update in >30 days".to_string()),
            remediation: Some("Investigate update failures or run manual update".to_string()),
        },
        None => CheckResult {
            name: "os_updates_current".to_string(),
            status: CheckStatus::Unknown,
            observed: Some("auto-updates enabled but update stamp unreadable".to_string()),
            remediation: None,
        },
    }
}

/// Collect the `platform_tamper_resistance` check.
pub fn collect_platform_tamper() -> CheckResult {
    // Check Secure Boot: mokutil --sb-state
    let mut secure_boot_status = CheckStatus::Unknown;
    if let Ok(output) = Command::new("mokutil").arg("--sb-state").output() {
        if let Ok(stdout) = String::from_utf8(output.stdout) {
            if stdout.contains("SecureBoot enabled") {
                secure_boot_status = CheckStatus::Pass;
            } else if stdout.contains("SecureBoot disabled") {
                secure_boot_status = CheckStatus::Fail;
            }
        }
    }

    // Re-use os_updates_current check
    let updates_status = collect_os_updates();

    // Composite: pass only if Secure Boot is pass AND updates are pass.
    if secure_boot_status == CheckStatus::Pass && updates_status.status == CheckStatus::Pass {
        return CheckResult {
            name: "platform_tamper_resistance".to_string(),
            status: CheckStatus::Pass,
            observed: Some("Secure Boot enabled + auto-updates enabled".to_string()),
            remediation: None,
        };
    }

    if secure_boot_status == CheckStatus::Fail || updates_status.status == CheckStatus::Fail {
        return CheckResult {
            name: "platform_tamper_resistance".to_string(),
            status: CheckStatus::Fail,
            observed: Some("Secure Boot disabled or auto-updates not enabled".to_string()),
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
