//! End-user Device Security Checklist view-model, OS-specific fix instructions,
//! settings deep-links, and non-blocking policy warning banner (POS-3).

use serde::{Deserialize, Serialize};

use super::{CheckStatus, PostureReport};

/// Target desktop OS for checklist guidance and deep-links.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChecklistPlatform {
    Macos,
    Windows,
    Linux,
}

/// User-facing status badge shown on each row of the Device Security Checklist.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChecklistBadge {
    Pass,
    ActionNeeded,
    Unavailable,
}

/// Single rendered row in the Device Security Checklist panel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChecklistItem {
    pub id: String,
    pub title: String,
    pub badge: ChecklistBadge,
    pub policy_required: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed: Option<String>,
    pub fix_steps: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub settings_deep_link: Option<String>,
}

/// Full view-model consumed by macOS ZTLP.app and the Tauri desktop app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChecklistView {
    pub checked_at: u64,
    pub summary_badge: ChecklistBadge,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_warning_banner: Option<String>,
    pub items: Vec<ChecklistItem>,
}

fn title_for_check(id: &str) -> String {
    match id {
        "login_password_set" => "Login password required".to_string(),
        "screen_lock_idle_secs" => "Automatic screen lock timeout".to_string(),
        "password_on_wake" => "Require password on wake".to_string(),
        "full_disk_encryption" => "Full-disk encryption".to_string(),
        "host_firewall_enabled" => "Host firewall enabled".to_string(),
        "os_updates_current" => "Operating system updates".to_string(),
        "platform_tamper_resistance" => "Platform tamper protection".to_string(),
        other => other.replace('_', " "),
    }
}

fn guidance_for_check(id: &str, platform: ChecklistPlatform) -> (Vec<String>, Option<String>) {
    match (id, platform) {
        ("full_disk_encryption", ChecklistPlatform::Macos) => (
            vec![
                "Open System Settings > Privacy & Security > FileVault.".to_string(),
                "Turn on FileVault and store your recovery key safely.".to_string(),
            ],
            Some("x-apple.systempreferences:com.apple.preference.security?FDE".to_string()),
        ),
        ("full_disk_encryption", ChecklistPlatform::Windows) => (
            vec![
                "Open Settings > Privacy & security > Device encryption (or BitLocker).".to_string(),
                "Enable encryption for the OS drive and back up the recovery key.".to_string(),
            ],
            Some("ms-settings:deviceencryption".to_string()),
        ),
        ("full_disk_encryption", ChecklistPlatform::Linux) => (
            vec![
                "Enable LUKS full-disk encryption on the root volume or use an encrypted workstation image.".to_string(),
            ],
            None,
        ),
        ("host_firewall_enabled", ChecklistPlatform::Macos) => (
            vec![
                "Open System Settings > Network > Firewall.".to_string(),
                "Toggle Firewall to On.".to_string(),
            ],
            Some("x-apple.systempreferences:com.apple.preference.security?Firewall".to_string()),
        ),
        ("host_firewall_enabled", ChecklistPlatform::Windows) => (
            vec![
                "Open Windows Security > Firewall & network protection.".to_string(),
                "Turn on Microsoft Defender Firewall for Domain, Private, and Public profiles.".to_string(),
            ],
            Some("ms-settings:windowsdefender".to_string()),
        ),
        ("host_firewall_enabled", ChecklistPlatform::Linux) => (
            vec![
                "Enable your distribution firewall (e.g. `sudo ufw enable` or `sudo systemctl enable --now firewalld`).".to_string(),
            ],
            None,
        ),
        ("screen_lock_idle_secs" | "password_on_wake", ChecklistPlatform::Macos) => (
            vec![
                "Open System Settings > Lock Screen.".to_string(),
                "Set the screen lock timeout within your organization's policy maximum (default 15 minutes or less) and require password immediately after sleep or screen saver.".to_string(),
            ],
            Some("x-apple.systempreferences:com.apple.Lock-Screen-Settings.extension".to_string()),
        ),
        ("screen_lock_idle_secs" | "password_on_wake", ChecklistPlatform::Windows) => (
            vec![
                "Open Settings > Accounts > Sign-in options and Personalization > Lock screen.".to_string(),
                "Set the screen lock timeout within your organization's policy maximum (default 15 minutes or less) and require sign-in on resume.".to_string(),
            ],
            Some("ms-settings:signinoptions".to_string()),
        ),
        ("screen_lock_idle_secs" | "password_on_wake", ChecklistPlatform::Linux) => (
            vec![
                "Open Desktop Settings > Privacy / Screen Lock.".to_string(),
                "Enable Automatic Screen Lock within your organization's policy maximum (default 15 minutes or less) and lock on suspend.".to_string(),
            ],
            None,
        ),
        ("login_password_set", ChecklistPlatform::Macos) => (
            vec![
                "Open System Settings > Users & Groups and disable Automatic login.".to_string(),
            ],
            Some("x-apple.systempreferences:com.apple.Users-Groups-Settings.extension".to_string()),
        ),
        ("login_password_set", ChecklistPlatform::Windows) => (
            vec![
                "Open Settings > Accounts > Sign-in options and set a strong account password or Windows Hello PIN.".to_string(),
                "Run `netplwiz` and ensure 'Users must enter a user name and password to use this computer' is checked (disabling AutoAdminLogon).".to_string(),
            ],
            Some("ms-settings:signinoptions".to_string()),
        ),
        ("login_password_set", ChecklistPlatform::Linux) => (
            vec![
                "Run `passwd` to set a strong login password and disable auto-login in your display manager.".to_string(),
            ],
            None,
        ),
        ("os_updates_current", ChecklistPlatform::Macos) => (
            vec![
                "Open System Settings > General > Software Update, turn on Automatic Updates, and install any pending security updates.".to_string(),
            ],
            Some("x-apple.systempreferences:com.apple.Software-Update-Settings.extension".to_string()),
        ),
        ("os_updates_current", ChecklistPlatform::Windows) => (
            vec![
                "Open Settings > Windows Update, enable automatic update downloads and installation, and install any pending updates.".to_string(),
            ],
            Some("ms-settings:windowsupdate".to_string()),
        ),
        ("os_updates_current", ChecklistPlatform::Linux) => (
            vec![
                "Install pending OS updates and enable unattended security upgrades.".to_string(),
            ],
            None,
        ),
        ("platform_tamper_resistance", ChecklistPlatform::Macos) => (
            vec![
                "Open System Settings > Privacy & Security and ensure Gatekeeper allows only App Store and identified developers.".to_string(),
                "Verify System Integrity Protection (SIP) is enabled (`csrutil status`; re-enable with `csrutil enable` in macOS Recovery if disabled).".to_string(),
            ],
            Some("x-apple.systempreferences:com.apple.preference.security".to_string()),
        ),
        (_, ChecklistPlatform::Macos) => (
            vec!["Open System Settings > Privacy & Security and review platform security settings.".to_string()],
            Some("x-apple.systempreferences:com.apple.preference.security".to_string()),
        ),
        (_, ChecklistPlatform::Windows) => (
            vec!["Open Windows Security and verify Defender real-time protection, UAC, and Secure Boot.".to_string()],
            Some("ms-settings:windowsdefender".to_string()),
        ),
        (_, ChecklistPlatform::Linux) => (
            vec!["Review host security controls and Secure Boot state in firmware/OS settings.".to_string()],
            None,
        ),
    }
}

/// Build a structured [`ChecklistView`] for the desktop GUI from a [`PostureReport`].
pub fn build_checklist_view(
    report: &PostureReport,
    platform: ChecklistPlatform,
    required_checks: &[String],
) -> ChecklistView {
    let mut items = Vec::with_capacity(report.checks.len());
    let mut failing_required = Vec::new();
    let mut seen_ids = std::collections::BTreeSet::new();
    let mut any_action_needed = false;
    let mut any_unavailable = false;

    let pw_unlockable = report
        .checks
        .iter()
        .find(|c| c.name == "login_password_set")
        .map(|c| {
            c.status == CheckStatus::Pass
                && !c
                    .observed
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .contains("locked")
        })
        .unwrap_or(false);

    for check in &report.checks {
        seen_ids.insert(check.name.as_str());
        let badge = match check.status {
            CheckStatus::Pass => ChecklistBadge::Pass,
            CheckStatus::Fail => {
                any_action_needed = true;
                ChecklistBadge::ActionNeeded
            }
            CheckStatus::Unknown => {
                any_unavailable = true;
                ChecklistBadge::Unavailable
            }
            CheckStatus::NotApplicable => ChecklistBadge::Unavailable,
        };
        let policy_required = required_checks
            .iter()
            .any(|r| r.trim() == check.name.as_str());
        if policy_required && matches!(check.status, CheckStatus::Fail | CheckStatus::Unknown) {
            failing_required.push(title_for_check(&check.name));
        }
        let (mut fix_steps, settings_deep_link) =
            if matches!(check.status, CheckStatus::Pass | CheckStatus::NotApplicable) {
                (Vec::new(), None)
            } else {
                guidance_for_check(&check.name, platform)
            };
        if !pw_unlockable
            && !fix_steps.is_empty()
            && matches!(
                check.name.as_str(),
                "screen_lock_idle_secs" | "password_on_wake"
            )
        {
            fix_steps.insert(
                0,
                "First set an unlockable login password (do not enable screen lock before a password is set).".to_string(),
            );
        }
        items.push(ChecklistItem {
            id: check.name.clone(),
            title: title_for_check(&check.name),
            badge,
            policy_required,
            observed: check.observed.clone(),
            fix_steps,
            settings_deep_link,
        });
    }

    // Surface any policy-required check that was omitted from the report.
    for req in required_checks {
        let req_id = req.trim();
        if req_id.is_empty() || seen_ids.contains(req_id) {
            continue;
        }
        seen_ids.insert(req_id);
        any_unavailable = true;
        let title = title_for_check(req_id);
        failing_required.push(title.clone());
        let (mut fix_steps, settings_deep_link) = guidance_for_check(req_id, platform);
        if !pw_unlockable
            && !fix_steps.is_empty()
            && matches!(req_id, "screen_lock_idle_secs" | "password_on_wake")
        {
            fix_steps.insert(
                0,
                "First set an unlockable login password (do not enable screen lock before a password is set).".to_string(),
            );
        }
        items.push(ChecklistItem {
            id: req_id.to_string(),
            title,
            badge: ChecklistBadge::Unavailable,
            policy_required: true,
            observed: Some("Check not reported by agent".to_string()),
            fix_steps,
            settings_deep_link,
        });
    }

    let summary_badge = if any_action_needed {
        ChecklistBadge::ActionNeeded
    } else if any_unavailable {
        ChecklistBadge::Unavailable
    } else {
        ChecklistBadge::Pass
    };

    let policy_warning_banner = if failing_required.is_empty() {
        None
    } else {
        Some(format!(
            "Action needed for organization policy: {}",
            failing_required.join(", ")
        ))
    };

    ChecklistView {
        checked_at: report.checked_at,
        summary_badge,
        policy_warning_banner,
        items,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::agent::posture::CheckResult;

    #[test]
    fn all_passing_report_has_pass_summary_and_no_warning_banner() {
        let report = PostureReport::from_checks(
            1_700_000_000,
            vec![CheckResult {
                name: "host_firewall_enabled".to_string(),
                status: CheckStatus::Pass,
                observed: None,
                remediation: None,
            }],
        );
        let view = build_checklist_view(
            &report,
            ChecklistPlatform::Linux,
            &["host_firewall_enabled".to_string()],
        );
        assert_eq!(view.summary_badge, ChecklistBadge::Pass);
        assert!(view.policy_warning_banner.is_none());
        assert!(view.items[0].fix_steps.is_empty());
    }
}
