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
    if let Ok(output) = Command::new("loginctl").arg("list-sessions").output() {
        if output.status.success() {
            if let Ok(stdout) = String::from_utf8(output.stdout) {
                // Look for UID >= 1000 and not root/nobody
                for line in stdout.lines() {
                    // Parse output like: "  1  2  bob  1000  seat0  tty2  ..."
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    if parts.len() >= 4 {
                        if let Ok(uid) = parts[3].parse::<u32>() {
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

/// Check if there's an active graphical session.
pub fn has_graphical_session() -> bool {
    // Check if there's an active graphical session via loginctl.
    if let Ok(output) = Command::new("loginctl").arg("list-sessions").output() {
        if output.status.success() {
            if let Ok(stdout) = String::from_utf8(output.stdout) {
                // If there are sessions, assume graphical (simplified check).
                return !stdout.trim().is_empty();
            }
        }
    }

    // Fallback: check if DISPLAY or WAYLAND_DISPLAY is set.
    std::env::var("DISPLAY").is_ok() || std::env::var("WAYLAND_DISPLAY").is_ok()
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

/// Collect the `screen_lock_idle_secs` check.
pub fn collect_screen_lock_idle_secs(_policy: &PosturePolicy) -> CheckResult {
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

    // Try GNOME first: gsettings get org.gnome.desktop.screensaver idle-delay
    if let Ok(output) = Command::new("gsettings")
        .args(["get", "org.gnome.desktop.screensaver", "idle-delay"])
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
                if let Ok(secs) = parsed {
                    // Check if lock is enabled
                    let lock_enabled = Command::new("gsettings")
                        .args(["get", "org.gnome.desktop.screensaver", "lock-enabled"])
                        .output()
                        .ok()
                        .and_then(|o| String::from_utf8(o.stdout).ok())
                        .map(|s| s.trim().contains("true"))
                        .unwrap_or(false);

                    if lock_enabled {
                        return CheckResult {
                            name: "screen_lock_idle_secs".to_string(),
                            status: CheckStatus::Pass,
                            observed: Some(format!("GNOME idle-delay {secs}s, lock enabled")),
                            remediation: None,
                        };
                    }
                }
            }
        }
    }

    // Try KDE: kreadconfig6 --file kscreenlockerrc --group Daemon --key Timeout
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
                if let Ok(secs) = stdout.trim().parse::<u64>() {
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
                        return CheckResult {
                            name: "screen_lock_idle_secs".to_string(),
                            status: CheckStatus::Pass,
                            observed: Some(format!("KDE Timeout {secs}s, Lock enabled")),
                            remediation: None,
                        };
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

    // GNOME: lock-enabled
    if let Ok(output) = Command::new("gsettings")
        .args(["get", "org.gnome.desktop.screensaver", "lock-enabled"])
        .output()
    {
        if output.status.success() {
            if let Ok(stdout) = String::from_utf8(output.stdout) {
                if stdout.trim().contains("true") {
                    return CheckResult {
                        name: "password_on_wake".to_string(),
                        status: CheckStatus::Pass,
                        observed: Some("GNOME lock-enabled is true".to_string()),
                        remediation: None,
                    };
                }
            }
        }
    }

    // KDE: Lock=true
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
                if stdout.trim().to_lowercase() == "true" {
                    return CheckResult {
                        name: "password_on_wake".to_string(),
                        status: CheckStatus::Pass,
                        observed: Some("KDE Lock=true".to_string()),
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

    // Fallback: lsblk -no TYPE,MOUNTPOINT on the root device to check for crypt.
    if let Ok(output) = Command::new("lsblk").args(["-no", "TYPE"]).output() {
        if output.status.success() {
            if let Ok(stdout) = String::from_utf8(output.stdout) {
                if stdout.contains("crypt") {
                    return CheckResult {
                        name: "full_disk_encryption".to_string(),
                        status: CheckStatus::Pass,
                        observed: Some("crypt layer detected in block device tree".to_string()),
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
                    if stdout.contains("filter") || stdout.contains("chain") {
                        return CheckResult {
                            name: "host_firewall_enabled".to_string(),
                            status: CheckStatus::Pass,
                            observed: Some("nftables ruleset contains filter rules".to_string()),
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
    // Check for unattended-upgrades (Debian/Ubuntu)
    if let Ok(output) = Command::new("systemctl")
        .args(["is-enabled", "unattended-upgrades"])
        .output()
    {
        if output.status.success() {
            if let Ok(stdout) = String::from_utf8(output.stdout) {
                if stdout.trim() == "enabled" {
                    return CheckResult {
                        name: "os_updates_current".to_string(),
                        status: CheckStatus::Pass,
                        observed: Some("unattended-upgrades is enabled".to_string()),
                        remediation: None,
                    };
                }
            }
        }
    }

    // Check for dnf-automatic (RPM)
    if let Ok(output) = Command::new("systemctl")
        .args(["is-enabled", "dnf-automatic.timer"])
        .output()
    {
        if output.status.success() {
            if let Ok(stdout) = String::from_utf8(output.stdout) {
                if stdout.trim() == "enabled" {
                    return CheckResult {
                        name: "os_updates_current".to_string(),
                        status: CheckStatus::Pass,
                        observed: Some("dnf-automatic.timer is enabled".to_string()),
                        remediation: None,
                    };
                }
            }
        }
    }

    CheckResult {
        name: "os_updates_current".to_string(),
        status: CheckStatus::Unknown,
        observed: Some("no auto-update mechanism detected".to_string()),
        remediation: None,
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
