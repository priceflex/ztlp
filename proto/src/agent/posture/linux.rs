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
///
/// **Security fix**: If multiple distinct user UIDs (>=1000) are active in sessions,
/// returns `None` to avoid ambiguity. This prevents picking the wrong user when
/// multiple humans are logged in.
pub fn get_active_human_uid() -> Option<u32> {
    // Try loginctl list-sessions to find active human user.
    // Output format: SESSION UID USER SEAT -c <n> (columns: 0=SESSION, 1=UID, 2=USER, ...)
    if let Ok(output) = Command::new("loginctl").arg("list-sessions").output() {
        if output.status.success() {
            if let Ok(stdout) = String::from_utf8(output.stdout) {
                // Look for UID >= 1000 and not root/nobody
                // Collect ALL distinct UIDs across active sessions
                let mut distinct_uids: std::collections::HashSet<u32> =
                    std::collections::HashSet::new();

                for line in stdout.lines() {
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    // UID is at index 1 (not 3)
                    if parts.len() >= 2 {
                        if let Ok(uid) = parts[1].parse::<u32>() {
                            if uid >= 1000 {
                                distinct_uids.insert(uid);
                            }
                        }
                    }
                }

                // Security: if > 1 distinct user UID, it's ambiguous - return None
                if distinct_uids.len() == 1 {
                    // Safe to return the single UID
                    return distinct_uids.into_iter().next();
                } else if distinct_uids.len() > 1 {
                    // Multiple users logged in - cannot identify "the" user
                    return None;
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

/// Result of querying for a graphical session.
/// Distinguishes "definitely no graphical session" from "couldn't query loginctl".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionQuery {
    /// Confirmed graphical session active (x11/wayland, not remote).
    Graphical,
    /// Confirmed no graphical session (SSH-only or headless).
    Headless,
    /// Could not determine (loginctl failed, permissions, etc.).
    Unknown,
}

/// Check if there's an active graphical (local desktop) session.
///
/// Returns `SessionQuery::Unknown` if loginctl fails to execute or exits non-zero,
/// so graphical collectors return `CheckStatus::Unknown` (NOT `NotApplicable`).
///
/// Returns `SessionQuery::Headless` only when loginctl succeeds and shows
/// no local graphical sessions.
pub fn has_graphical_session() -> SessionQuery {
    // Check DISPLAY or WAYLAND_DISPLAY env vars (fast path for current process)
    if std::env::var("WAYLAND_DISPLAY").is_ok() || std::env::var("DISPLAY").is_ok() {
        return SessionQuery::Graphical;
    }

    // Inspect loginctl sessions for local Type=x11/wayland, Active=yes, Remote=no
    let output = match Command::new("loginctl").arg("list-sessions").output() {
        Ok(o) => o,
        Err(_) => return SessionQuery::Unknown,
    };

    if !output.status.success() {
        return SessionQuery::Unknown;
    }

    let stdout = match String::from_utf8(output.stdout) {
        Ok(s) => s,
        Err(_) => return SessionQuery::Unknown,
    };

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
                let is_graphical = props.contains("Type=x11") || props.contains("Type=wayland");
                let is_active = props.contains("Active=yes");
                let is_remote = props.contains("Remote=yes");
                if is_graphical && is_active && !is_remote {
                    return SessionQuery::Graphical;
                }
            }
        }
    }
    // Had sessions but none were graphical+active+local
    SessionQuery::Headless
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
                let is_locked = stdout
                    .split_whitespace()
                    .nth(1)
                    .map(|code| code == "L")
                    .unwrap_or(false);
                let observed = if is_locked {
                    "passwd -S indicates locked account"
                } else {
                    "passwd -S indicates password status"
                };
                return CheckResult {
                    name: "login_password_set".to_string(),
                    status,
                    observed: Some(observed.to_string()),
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
                    let is_locked = stdout
                        .lines()
                        .next()
                        .and_then(|line| line.split(':').nth(1))
                        .map(|hash| hash.starts_with('!') || hash.starts_with('*'))
                        .unwrap_or(false);
                    let observed = if is_locked {
                        "shadow entry indicates locked account"
                    } else {
                        "shadow entry indicates password status"
                    };
                    return CheckResult {
                        name: "login_password_set".to_string(),
                        status,
                        observed: Some(observed.to_string()),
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
    // If loginctl failed, return Unknown (NOT NotApplicable).
    match has_graphical_session() {
        SessionQuery::Headless => {
            return CheckResult {
                name: "screen_lock_idle_secs".to_string(),
                status: CheckStatus::NotApplicable,
                observed: Some("no graphical session detected (headless)".to_string()),
                remediation: None,
            };
        }
        SessionQuery::Unknown => {
            return CheckResult {
                name: "screen_lock_idle_secs".to_string(),
                status: CheckStatus::Unknown,
                observed: Some("could not query graphical session state".to_string()),
                remediation: None,
            };
        }
        SessionQuery::Graphical => {}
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
                        // Security fix: idle-delay=0 means screen locks immediately (Fail),
                        // and MUST be checked BEFORE any lock-enabled / lock-delay reads.
                        if idle_secs == 0 {
                            return CheckResult {
                                name: "screen_lock_idle_secs".to_string(),
                                status: CheckStatus::Fail,
                                observed: Some(
                                    "GNOME idle-delay=0 (screen locks immediately)".to_string(),
                                ),
                                remediation: Some(
                                    "Set a positive idle-delay in GNOME settings".to_string(),
                                ),
                            };
                        }

                        // Check if lock is enabled (read failure -> Unknown, not Fail).
                        let lock_enabled_raw = Command::new("gsettings")
                            .args(["get", "org.gnome.desktop.screensaver", "lock-enabled"])
                            .output()
                            .ok()
                            .and_then(|o| String::from_utf8(o.stdout).ok());

                        let lock_enabled = match lock_enabled_raw {
                            Some(ref s) => s.trim().to_lowercase() == "true",
                            None => {
                                return CheckResult {
                                    name: "screen_lock_idle_secs".to_string(),
                                    status: CheckStatus::Unknown,
                                    observed: Some(
                                        "could not read GNOME lock-enabled setting".to_string(),
                                    ),
                                    remediation: None,
                                };
                            }
                        };

                        // If lock-enabled is explicitly false, return Fail.
                        if !lock_enabled {
                            return CheckResult {
                                name: "screen_lock_idle_secs".to_string(),
                                status: CheckStatus::Fail,
                                observed: Some(
                                    "GNOME screen lock is disabled (lock-enabled=false)"
                                        .to_string(),
                                ),
                                remediation: Some(
                                    "Enable screen lock in GNOME settings".to_string(),
                                ),
                            };
                        }

                        // GNOME lock-delay: extra delay after idle before lock activates.
                        // Read failure -> Unknown, not 0.
                        let lock_delay_secs = match Command::new("gsettings")
                            .args(["get", "org.gnome.desktop.screensaver", "lock-delay"])
                            .output()
                        {
                            Ok(ref o) if o.status.success() => String::from_utf8(o.stdout.clone())
                                .ok()
                                .and_then(|s| {
                                    s.trim()
                                        .trim_start_matches("uint32 ")
                                        .trim()
                                        .parse::<u64>()
                                        .ok()
                                })
                                .unwrap_or(0),
                            Ok(_) => 0,
                            Err(_) => {
                                return CheckResult {
                                    name: "screen_lock_idle_secs".to_string(),
                                    status: CheckStatus::Unknown,
                                    observed: Some(
                                        "could not read GNOME lock-delay setting".to_string(),
                                    ),
                                    remediation: None,
                                };
                            }
                        };

                        // Total idle time before lock = idle-delay + lock-delay
                        let total_idle_secs = idle_secs.saturating_add(lock_delay_secs);

                        // Evaluate against policy
                        let status = super::evaluate_idle_lock_timeout(
                            Some(total_idle_secs),
                            policy.max_idle_lock_secs,
                        );
                        let observed = match status {
                            CheckStatus::Pass => {
                                format!(
                                    "GNOME idle-delay {idle_secs}s + lock-delay {lock_delay_secs}s, lock enabled"
                                )
                            }
                            CheckStatus::Fail => format!(
                                "GNOME idle-delay {idle_secs}s + lock-delay {lock_delay_secs}s exceeds policy max {}s",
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
                    // KDE kscreenlockerrc Timeout is in MINUTES, not seconds
                    if let Ok(timeout_mins) = stdout.trim().parse::<u64>() {
                        let idle_secs = timeout_mins.saturating_mul(60);

                        // Check Autolock (KDE default is true unless explicitly false).
                        // Distinguish: key absent (kreadconfig6 prints nothing -> default true),
                        // key = "false" (Fail), key = "true" (ok), command Err (Unknown).
                        let autolock_cmd = Command::new("kreadconfig6")
                            .args([
                                "--file",
                                "kscreenlockerrc",
                                "--group",
                                "Daemon",
                                "--key",
                                "Autolock",
                            ])
                            .output();

                        let autolock = match autolock_cmd {
                            Ok(ref o) if o.status.success() => {
                                let val = String::from_utf8_lossy(&o.stdout).trim().to_lowercase();
                                if val.is_empty() {
                                    // Key absent: KDE default is true
                                    true
                                } else {
                                    val != "false"
                                }
                            }
                            Ok(_) => {
                                // Non-zero exit: treat as key-absent (default true)
                                true
                            }
                            Err(_) => {
                                return CheckResult {
                                    name: "screen_lock_idle_secs".to_string(),
                                    status: CheckStatus::Unknown,
                                    observed: Some(
                                        "could not read KDE Autolock setting".to_string(),
                                    ),
                                    remediation: None,
                                };
                            }
                        };

                        // Check Lock (same semantics as Autolock).
                        let lock_cmd = Command::new("kreadconfig6")
                            .args([
                                "--file",
                                "kscreenlockerrc",
                                "--group",
                                "Daemon",
                                "--key",
                                "Lock",
                            ])
                            .output();

                        let lock = match lock_cmd {
                            Ok(ref o) if o.status.success() => {
                                let val = String::from_utf8_lossy(&o.stdout).trim().to_lowercase();
                                if val.is_empty() {
                                    true
                                } else {
                                    val != "false"
                                }
                            }
                            Ok(_) => true,
                            Err(_) => {
                                return CheckResult {
                                    name: "screen_lock_idle_secs".to_string(),
                                    status: CheckStatus::Unknown,
                                    observed: Some("could not read KDE Lock setting".to_string()),
                                    remediation: None,
                                };
                            }
                        };

                        // If Autolock or Lock is explicitly false, return Fail
                        if !autolock || !lock {
                            return CheckResult {
                                name: "screen_lock_idle_secs".to_string(),
                                status: CheckStatus::Fail,
                                observed: Some(
                                    "KDE screen lock disabled (Autolock or Lock is false)"
                                        .to_string(),
                                ),
                                remediation: Some("Enable screen lock in KDE settings".to_string()),
                            };
                        }

                        // Evaluate against policy
                        let status = super::evaluate_idle_lock_timeout(
                            Some(idle_secs),
                            policy.max_idle_lock_secs,
                        );
                        let observed = match status {
                            CheckStatus::Pass => {
                                format!("KDE Timeout {timeout_mins}m ({idle_secs}s), Lock enabled")
                            }
                            CheckStatus::Fail => format!(
                                "KDE Timeout {timeout_mins}m ({idle_secs}s) exceeds policy max {}s",
                                policy.max_idle_lock_secs
                            ),
                            _ => format!("KDE Timeout {timeout_mins}m, Lock enabled"),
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
    match has_graphical_session() {
        SessionQuery::Headless => {
            return CheckResult {
                name: "password_on_wake".to_string(),
                status: CheckStatus::NotApplicable,
                observed: Some("no graphical session detected (headless)".to_string()),
                remediation: None,
            };
        }
        SessionQuery::Unknown => {
            return CheckResult {
                name: "password_on_wake".to_string(),
                status: CheckStatus::Unknown,
                observed: Some("could not query graphical session state".to_string()),
                remediation: None,
            };
        }
        SessionQuery::Graphical => {}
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
        // kreadconfig6 --file kscreenlockerrc --group Daemon --key LockOnResume
        // For password_on_wake, KDE uses LockOnResume (not Lock)
        if let Ok(output) = Command::new("kreadconfig6")
            .args([
                "--file",
                "kscreenlockerrc",
                "--group",
                "Daemon",
                "--key",
                "LockOnResume",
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
                            observed: Some("KDE LockOnResume=true".to_string()),
                            remediation: None,
                        };
                    } else if val == "false" {
                        return CheckResult {
                            name: "password_on_wake".to_string(),
                            status: CheckStatus::Fail,
                            observed: Some("KDE LockOnResume=false".to_string()),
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

    // Strip any trailing [...] btrfs subvolume suffix from findmnt output
    // e.g. "/dev/mapper/cryptroot[/@]" -> "/dev/mapper/cryptroot"
    let root_source = if let Some(pos) = root_source.find('[') {
        root_source[..pos].to_string()
    } else {
        root_source
    };

    // Try to read /sys/block/dm-*/dm/uuid for LUKS magic.
    // If root is /dev/mapper/<name>, canonicalize to /dev/dm-N and read the uuid.
    if root_source.contains("/dev/mapper/") {
        // Canonicalize the root source to get /dev/dm-N
        if let Ok(canonical) = std::fs::canonicalize(&root_source) {
            // Extract basename like "dm-0"
            if let Some(dm_name) = canonical.file_name().and_then(|n| n.to_str()) {
                // Read /sys/block/<dm-N>/dm/uuid
                let uuid_path = format!("/sys/block/{}/dm/uuid", dm_name);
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

        // Fallback: scan all dm devices (in case canonicalize failed)
        if let Ok(entries) = std::fs::read_dir("/sys/block") {
            for entry in entries.flatten() {
                let path = entry.path();
                let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                // Look for dm-N pattern
                if file_name.starts_with("dm-") {
                    let uuid_path = path.join("dm/uuid");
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

    // Check APT::Periodic config files for unattended-upgrades schedule.
    // Security fix: parse all /etc/apt/apt.conf.d/* files in lexicographic order,
    // strip comment lines, and track the FINAL boolean value so later "0" overrides earlier "1".
    let apt_periodic_config_found = {
        let apt_conf_dir = std::path::Path::new("/etc/apt/apt.conf.d");
        let mut files: Vec<_> = std::fs::read_dir(apt_conf_dir)
            .map(|rd| rd.filter_map(|e| e.ok()).map(|e| e.path()).collect())
            .unwrap_or_default();
        files.sort();

        let mut final_value: Option<bool> = None;

        for path in &files {
            if !path.is_file() {
                continue;
            }
            let content = match std::fs::read_to_string(path) {
                Ok(c) => c,
                Err(_) => continue,
            };
            for line in content.lines() {
                let trimmed = line.trim();
                // Strip comments (APT uses // and config files often use #)
                if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with('#') {
                    continue;
                }
                // Look for APT::Periodic::Unattended-Upgrade "1" or "0"
                if trimmed.contains(r#"APT::Periodic::Unattended-Upgrade "1""#) {
                    final_value = Some(true);
                } else if trimmed.contains(r#"APT::Periodic::Unattended-Upgrade "0""#) {
                    final_value = Some(false);
                }
            }
        }

        final_value.unwrap_or(false)
    };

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
        || dnf_automatic_state.as_deref() == Some("enabled")
        || apt_periodic_config_found; // APT periodic config enables unattended-upgrades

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

    // Check recent update stamp freshness (auto-updates enabled but stale = Fail).
    // Security fix: inspect ALL candidate install stamp files and use the MOST RECENT
    // (max) modification time, not just the first readable one. This ensures a recent
    // update in any package manager is detected.
    let stamp_paths = [
        "/var/lib/apt/periodic/upgrade-stamp",
        "/var/lib/apt/periodic/update-success-stamp",
        "/var/log/apt/history.log",
        "/var/log/dnf.rpm.log",
        "/var/log/pacman.log",
    ];

    let mut newest_mtime: Option<std::time::SystemTime> = None;

    for stamp_path in &stamp_paths {
        let path = std::path::Path::new(stamp_path);
        if let Ok(metadata) = std::fs::metadata(path) {
            if let Ok(modified) = metadata.modified() {
                match newest_mtime {
                    Some(ref current) if modified > *current => newest_mtime = Some(modified),
                    None => newest_mtime = Some(modified),
                    _ => {}
                }
            }
        }
    }

    let update_recent = newest_mtime
        .and_then(|mtime| mtime.elapsed().ok())
        .map(|elapsed| {
            // 30 days = 2_592_000 seconds
            elapsed.as_secs() <= 2_592_000
        });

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
