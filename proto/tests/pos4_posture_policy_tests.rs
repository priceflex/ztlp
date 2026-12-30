#![cfg(feature = "tokio-runtime")]

use ztlp_proto::agent::posture::policy::{
    evaluate_posture_policy, format_posture_headers, PolicyDecision, PostureMode, PosturePolicy,
};
use ztlp_proto::agent::posture::{CheckResult, CheckStatus, PostureReport};

fn make_report(checks: Vec<(&str, CheckStatus)>) -> PostureReport {
    let items: Vec<CheckResult> = checks
        .into_iter()
        .map(|(name, status)| CheckResult {
            name: name.to_string(),
            status,
            observed: None,
            remediation: None,
        })
        .collect();
    PostureReport::from_checks("linux", 1_700_000_000, items)
}

#[test]
fn audit_mode_warns_while_enforce_mode_blocks_fail_and_unknown_required_checks() {
    let policy = PosturePolicy {
        mode: PostureMode::Audit,
        required_checks: vec![
            "full_disk_encryption".to_string(),
            "host_firewall_enabled".to_string(),
            "login_password_set".to_string(),
        ],
        inject_posture_headers: true,
    };

    let failing_report = make_report(vec![
        ("full_disk_encryption", CheckStatus::Pass),
        ("host_firewall_enabled", CheckStatus::Fail),
        ("login_password_set", CheckStatus::Pass),
    ]);

    // Audit mode allows with failed list populated (D-9 default)
    let audit = evaluate_posture_policy(&failing_report, &policy);
    assert_eq!(audit.decision, PolicyDecision::AllowAuditWarn);
    assert_eq!(audit.failed_checks, vec!["host_firewall_enabled"]);

    // Enforce mode blocks on Fail
    let enforce_policy = PosturePolicy {
        mode: PostureMode::Enforce,
        ..policy.clone()
    };
    let enforce_fail = evaluate_posture_policy(&failing_report, &enforce_policy);
    assert_eq!(enforce_fail.decision, PolicyDecision::Deny);
    assert_eq!(enforce_fail.failed_checks, vec!["host_firewall_enabled"]);

    // Enforce mode ALSO fails closed when a required check is Unknown or missing!
    let unknown_report = make_report(vec![
        ("full_disk_encryption", CheckStatus::Pass),
        ("host_firewall_enabled", CheckStatus::Unknown),
    ]);
    let enforce_unknown = evaluate_posture_policy(&unknown_report, &enforce_policy);
    assert_eq!(enforce_unknown.decision, PolicyDecision::Deny);
    assert!(enforce_unknown
        .failed_checks
        .contains(&"host_firewall_enabled".to_string()));
    assert!(enforce_unknown
        .failed_checks
        .contains(&"login_password_set".to_string()));
}

#[test]
fn posture_headers_respect_opt_in_flag_and_format_canonical_values() {
    let report = make_report(vec![
        ("full_disk_encryption", CheckStatus::Pass),
        ("host_firewall_enabled", CheckStatus::Fail),
        ("login_password_set", CheckStatus::Pass),
    ]);
    let policy_off = PosturePolicy {
        mode: PostureMode::Audit,
        required_checks: vec![
            "full_disk_encryption".to_string(),
            "host_firewall_enabled".to_string(),
        ],
        inject_posture_headers: false,
    };
    assert!(format_posture_headers(&report, &policy_off).is_empty());

    let policy_on = PosturePolicy {
        inject_posture_headers: true,
        ..policy_off
    };
    let headers = format_posture_headers(&report, &policy_on);
    let get = |k: &str| {
        headers
            .iter()
            .find(|(hk, _)| hk.eq_ignore_ascii_case(k))
            .map(|(_, v)| v.as_str())
    };
    assert_eq!(get("X-ZTLP-Posture"), Some("non-compliant"));
    assert_eq!(get("X-ZTLP-Posture-Failed"), Some("host_firewall_enabled"));
    assert_eq!(get("X-ZTLP-Posture-Checked-At"), Some("1700000000"));
    assert!(get("X-ZTLP-Posture-Flags")
        .unwrap()
        .contains("full_disk_encryption=pass"));
}
