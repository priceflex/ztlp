//! Safe, opt-in device posture remediation planner (POS-5).
//!
//! Safety rails enforced unconditionally:
//! 1. **Explicit org opt-in required** (`org_opt_in: true`) — defaults to `false`.
//! 2. **Strict action allowlist** — only explicitly allowlisted controls are planned.
//! 3. **Passwordless lockout protection** — NEVER enforces lock-screen password
//!    or idle-lock unless `login_password_set` is explicitly [`CheckStatus::Pass`].
//! 4. **Dry-run preview & rollback metadata** — every step carries a human-readable
//!    rollback hint and respects `dry_run: true`.

use serde::{Deserialize, Serialize};

use super::{CheckStatus, PostureReport};

/// Target OS for remediation planning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemediationTarget {
    Windows,
    Linux,
    Macos,
}

/// Allowlisted OS posture controls eligible for Phase-2 remediation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemediationAction {
    EnforceScreenLock,
    EnableHostFirewall,
}

/// Admin-signed remediation policy delivered to agents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemediationPolicy {
    #[serde(default)]
    pub org_opt_in: bool,
    #[serde(default = "default_dry_run")]
    pub dry_run: bool,
    #[serde(default)]
    pub allowed_actions: Vec<RemediationAction>,
    #[serde(default = "default_max_idle_lock_secs")]
    pub max_idle_lock_secs: u64,
}

fn default_dry_run() -> bool {
    true
}

fn default_max_idle_lock_secs() -> u64 {
    900
}

impl Default for RemediationPolicy {
    fn default() -> Self {
        Self {
            org_opt_in: false,
            dry_run: true,
            allowed_actions: Vec::new(),
            max_idle_lock_secs: default_max_idle_lock_secs(),
        }
    }
}

/// High-level outcome of [`plan_remediation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemediationOutcome {
    OptInRequired,
    NothingToRemediate,
    DryRunPreview,
    ReadyToApply,
}

/// A single concrete remediation step with rollback guidance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemediationStep {
    pub action: RemediationAction,
    pub target: RemediationTarget,
    pub summary: String,
    pub rollback_hint: Option<String>,
}

/// A remediation action skipped due to safety rails or OS limitations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedRemediation {
    pub action: RemediationAction,
    pub reason: String,
}

/// Planned remediation result returned by [`plan_remediation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemediationPlan {
    pub outcome: RemediationOutcome,
    pub steps: Vec<RemediationStep>,
    pub skipped: Vec<SkippedRemediation>,
}

fn check_status(report: &PostureReport, name: &str) -> Option<CheckStatus> {
    report
        .checks
        .iter()
        .find(|c| c.name == name)
        .map(|c| c.status)
}

/// Plan safe, allowlisted remediation steps for a failing [`PostureReport`].
pub fn plan_remediation(
    report: &PostureReport,
    policy: &RemediationPolicy,
    target: RemediationTarget,
) -> RemediationPlan {
    if !policy.org_opt_in {
        return RemediationPlan {
            outcome: RemediationOutcome::OptInRequired,
            steps: Vec::new(),
            skipped: Vec::new(),
        };
    }

    let mut steps = Vec::new();
    let mut skipped = Vec::new();
    let mut seen_screen_lock = false;
    let mut seen_firewall = false;

    for &action in &policy.allowed_actions {
        match action {
            RemediationAction::EnforceScreenLock => {
                if seen_screen_lock {
                    continue;
                }
                seen_screen_lock = true;

                let screen_needs_fix = matches!(
                    check_status(report, "screen_lock_idle_secs"),
                    Some(CheckStatus::Fail)
                ) || matches!(
                    check_status(report, "password_on_wake"),
                    Some(CheckStatus::Fail)
                );
                if !screen_needs_fix {
                    continue;
                }

                // Hard safety rail: NEVER enforce screen-lock unless login_password_set == Pass
                // and observed state does not indicate a locked/non-unlockable account.
                let pw_check = report
                    .checks
                    .iter()
                    .find(|c| c.name == "login_password_set");
                let pw_unlockable = match pw_check {
                    Some(c) if c.status == CheckStatus::Pass => !c
                        .observed
                        .as_deref()
                        .unwrap_or("")
                        .to_ascii_lowercase()
                        .contains("locked"),
                    _ => false,
                };
                if !pw_unlockable {
                    skipped.push(SkippedRemediation {
                        action,
                        reason: "refused by safety rail: login_password_set is not an unlockable Pass (cannot enforce lock screen on passwordless, locked, or unknown account)".to_string(),
                    });
                    continue;
                }

                let timeout = policy.max_idle_lock_secs.clamp(1, 3600);
                match target {
                    RemediationTarget::Windows => steps.push(RemediationStep {
                        action,
                        target,
                        summary: format!(
                            "Set Windows ScreenSaveActive=1, ScreenSaveTimeOut={timeout}, ScreenSaverIsSecure=1, and CONSOLELOCK=1 via elevated ZTLP service"
                        ),
                        rollback_hint: Some(
                            "Restore previous HKCU\\Control Panel\\Desktop ScreenSaveActive/ScreenSaveTimeOut/ScreenSaverIsSecure and CONSOLELOCK values from audit log".to_string(),
                        ),
                    }),
                    RemediationTarget::Linux => steps.push(RemediationStep {
                        action,
                        target,
                        summary: format!(
                            "Configure GNOME/KDE idle-delay={timeout}s, lock-delay=0s, and lock-enabled=true for active desktop session"
                        ),
                        rollback_hint: Some(
                            "Restore prior gsettings/kscreenlockerrc idle-delay, lock-delay, and lock-enabled values".to_string(),
                        ),
                    }),
                    RemediationTarget::Macos => skipped.push(SkippedRemediation {
                        action,
                        reason: "macOS screen-lock enforcement requires signed MDM configuration profile export (respecting SIP/TCC)".to_string(),
                    }),
                }
            }
            RemediationAction::EnableHostFirewall => {
                if seen_firewall {
                    continue;
                }
                seen_firewall = true;

                if check_status(report, "host_firewall_enabled") != Some(CheckStatus::Fail) {
                    continue;
                }

                match target {
                    RemediationTarget::Windows => steps.push(RemediationStep {
                        action,
                        target,
                        summary: "Enable Windows Defender Firewall on Domain/Private/Public profiles via elevated ZTLP service".to_string(),
                        rollback_hint: Some(
                            "Restore previous per-profile NetFirewallProfile Enabled state from audit log".to_string(),
                        ),
                    }),
                    RemediationTarget::Linux => skipped.push(SkippedRemediation {
                        action,
                        reason: "Linux host firewall remediation requires explicit admin confirmation to avoid severing remote SSH sessions".to_string(),
                    }),
                    RemediationTarget::Macos => skipped.push(SkippedRemediation {
                        action,
                        reason: "macOS ALF firewall remediation requires signed MDM configuration profile export".to_string(),
                    }),
                }
            }
        }
    }

    let outcome = if steps.is_empty() {
        RemediationOutcome::NothingToRemediate
    } else if policy.dry_run {
        RemediationOutcome::DryRunPreview
    } else {
        RemediationOutcome::ReadyToApply
    };

    RemediationPlan {
        outcome,
        steps,
        skipped,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::agent::posture::CheckResult;

    fn report(checks: Vec<(&str, CheckStatus)>) -> PostureReport {
        PostureReport::from_checks(
            1_700_000_000,
            checks
                .into_iter()
                .map(|(n, s)| CheckResult {
                    name: n.to_string(),
                    status: s,
                    observed: None,
                    remediation: None,
                })
                .collect(),
        )
    }

    #[test]
    fn macos_defers_to_mdm_profile_export() {
        let r = report(vec![
            ("login_password_set", CheckStatus::Pass),
            ("screen_lock_idle_secs", CheckStatus::Fail),
            ("host_firewall_enabled", CheckStatus::Fail),
        ]);
        let p = RemediationPolicy {
            org_opt_in: true,
            dry_run: false,
            allowed_actions: vec![
                RemediationAction::EnforceScreenLock,
                RemediationAction::EnableHostFirewall,
            ],
            max_idle_lock_secs: 600,
        };
        let plan = plan_remediation(&r, &p, RemediationTarget::Macos);
        assert_eq!(plan.outcome, RemediationOutcome::NothingToRemediate);
        assert_eq!(plan.skipped.len(), 2);
        assert!(plan.skipped.iter().all(|s| s.reason.contains("MDM")));
    }

    #[test]
    fn default_policy_is_opt_in_false_and_dry_run_true() {
        let p: RemediationPolicy = serde_json::from_str("{}").unwrap();
        assert!(!p.org_opt_in);
        assert!(p.dry_run);
        assert_eq!(p.max_idle_lock_secs, 900);
    }
}
