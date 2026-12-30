#![cfg(feature = "tokio-runtime")]

use ztlp_proto::agent::posture::remediation::{
    plan_remediation, RemediationAction, RemediationOutcome, RemediationPolicy, RemediationTarget,
};
use ztlp_proto::agent::posture::{CheckResult, CheckStatus, PostureReport};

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
fn remediation_refuses_without_explicit_org_opt_in() {
    let r = report(vec![
        ("login_password_set", CheckStatus::Pass),
        ("host_firewall_enabled", CheckStatus::Fail),
    ]);
    let policy = RemediationPolicy {
        org_opt_in: false,
        dry_run: false,
        allowed_actions: vec![RemediationAction::EnableHostFirewall],
        max_idle_lock_secs: 900,
    };
    let plan = plan_remediation(&r, &policy, RemediationTarget::Windows);
    assert!(plan.steps.is_empty());
    assert_eq!(plan.outcome, RemediationOutcome::OptInRequired);
}

#[test]
fn remediation_never_enforces_lock_screen_password_on_passwordless_account() {
    // Safety rail: login_password_set is Fail (or Unknown) -> MUST refuse lock-screen
    // enforcement so we NEVER lock out a passwordless user!
    for bad_pw_state in [CheckStatus::Fail, CheckStatus::Unknown] {
        let r = report(vec![
            ("login_password_set", bad_pw_state),
            ("password_on_wake", CheckStatus::Fail),
            ("screen_lock_idle_secs", CheckStatus::Fail),
            ("host_firewall_enabled", CheckStatus::Fail),
        ]);
        let policy = RemediationPolicy {
            org_opt_in: true,
            dry_run: false,
            allowed_actions: vec![
                RemediationAction::EnforceScreenLock,
                RemediationAction::EnableHostFirewall,
            ],
            max_idle_lock_secs: 600,
        };
        let plan = plan_remediation(&r, &policy, RemediationTarget::Windows);
        assert!(
            plan.steps
                .iter()
                .all(|s| s.action != RemediationAction::EnforceScreenLock),
            "must NEVER emit EnforceScreenLock when login_password_set={bad_pw_state:?}"
        );
        assert!(
            plan.skipped
                .iter()
                .any(|s| s.action == RemediationAction::EnforceScreenLock
                    && s.reason.contains("password")),
            "must record explicit safety-rail skip reason for EnforceScreenLock"
        );
        // Safe allowlisted firewall remediation still proceeds
        assert!(plan
            .steps
            .iter()
            .any(|s| s.action == RemediationAction::EnableHostFirewall));
    }
}

#[test]
fn dry_run_mode_produces_preview_steps_without_applying() {
    let r = report(vec![
        ("login_password_set", CheckStatus::Pass),
        ("screen_lock_idle_secs", CheckStatus::Fail),
    ]);
    let policy = RemediationPolicy {
        org_opt_in: true,
        dry_run: true,
        allowed_actions: vec![RemediationAction::EnforceScreenLock],
        max_idle_lock_secs: 900,
    };
    let plan = plan_remediation(&r, &policy, RemediationTarget::Linux);
    assert_eq!(plan.outcome, RemediationOutcome::DryRunPreview);
    assert_eq!(plan.steps.len(), 1);
    assert_eq!(plan.steps[0].action, RemediationAction::EnforceScreenLock);
    assert!(plan.steps[0].rollback_hint.is_some());
}
