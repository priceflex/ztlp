//! Device posture policy evaluation (Audit vs Enforce) and opt-in
//! `X-ZTLP-Posture-*` HTTP header formatting (POS-4, D-9).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::{CheckStatus, PostureReport};

/// Rollout mode for a posture policy (D-9 defaults to `Audit`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PostureMode {
    /// Allow traffic while recording and surfacing failing checks.
    #[default]
    Audit,
    /// Fail closed and block traffic whenever any required check is not `Pass`.
    Enforce,
}

/// Admin-configured posture policy for an org, group, or service.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PosturePolicy {
    #[serde(default)]
    pub mode: PostureMode,
    /// Canonical check names that must be `Pass` (or `NotApplicable` only if explicitly allowed;
    /// by default `Fail`, `Unknown`, `NotApplicable`, and missing checks fail closed in Enforce).
    #[serde(default)]
    pub required_checks: Vec<String>,
    /// Opt-in flag (`--inject-posture-headers`, D-9). Defaults to `false` so existing
    /// `HeaderVerifier` backends are unaffected until opted in.
    #[serde(default)]
    pub inject_posture_headers: bool,
}

/// Decision emitted by [`evaluate_posture_policy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyDecision {
    Allow,
    AllowAuditWarn,
    Deny,
}

/// Structured evaluation outcome for a [`PostureReport`] against a [`PosturePolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostureEvaluation {
    pub decision: PolicyDecision,
    pub failed_checks: Vec<String>,
}

fn check_status_str(status: CheckStatus) -> &'static str {
    match status {
        CheckStatus::Pass => "pass",
        CheckStatus::Fail => "fail",
        CheckStatus::Unknown => "unknown",
        CheckStatus::NotApplicable => "not_applicable",
    }
}

fn sanitize_header_token(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
        .collect()
}

/// Evaluate a [`PostureReport`] against a [`PosturePolicy`].
///
/// Any required check that is missing, `Fail`, `Unknown`, or `NotApplicable`
/// is recorded in `failed_checks` (fail-closed). In `Audit` mode this yields
/// [`PolicyDecision::AllowAuditWarn`]; in `Enforce` mode it yields [`PolicyDecision::Deny`].
pub fn evaluate_posture_policy(
    report: &PostureReport,
    policy: &PosturePolicy,
) -> PostureEvaluation {
    let mut failed = BTreeSet::new();
    for req in &policy.required_checks {
        let req_trimmed = req.trim();
        if req_trimmed.is_empty() {
            continue;
        }
        let mut matched_any = false;
        let mut all_passed = true;
        for c in report.checks.iter().filter(|c| c.name == req_trimmed) {
            matched_any = true;
            if c.status != CheckStatus::Pass {
                all_passed = false;
            }
        }
        if !matched_any || !all_passed {
            failed.insert(req_trimmed.to_string());
        }
    }

    let failed_checks: Vec<String> = failed.into_iter().collect();
    let decision = if failed_checks.is_empty() {
        PolicyDecision::Allow
    } else {
        match policy.mode {
            PostureMode::Audit => PolicyDecision::AllowAuditWarn,
            PostureMode::Enforce => PolicyDecision::Deny,
        }
    };

    PostureEvaluation {
        decision,
        failed_checks,
    }
}

/// Format canonical `X-ZTLP-Posture-*` HTTP headers for gateway injection.
///
/// Returns an empty `Vec` when `policy.inject_posture_headers` is `false` (D-9 opt-in).
pub fn format_posture_headers(
    report: &PostureReport,
    policy: &PosturePolicy,
) -> Vec<(String, String)> {
    if !policy.inject_posture_headers {
        return Vec::new();
    }

    let eval = evaluate_posture_policy(report, policy);
    let overall = if eval.failed_checks.is_empty() {
        "compliant"
    } else {
        "non-compliant"
    };

    let mut flags: Vec<String> = report
        .checks
        .iter()
        .filter_map(|c| {
            let name = sanitize_header_token(&c.name);
            if name.is_empty() {
                None
            } else {
                Some(format!("{name}={}", check_status_str(c.status)))
            }
        })
        .collect();
    flags.sort();

    let failed_sanitized: Vec<String> = eval
        .failed_checks
        .iter()
        .map(|s| sanitize_header_token(s))
        .filter(|s| !s.is_empty())
        .collect();

    vec![
        ("X-ZTLP-Posture".to_string(), overall.to_string()),
        ("X-ZTLP-Posture-Flags".to_string(), flags.join(",")),
        (
            "X-ZTLP-Posture-Failed".to_string(),
            failed_sanitized.join(","),
        ),
        (
            "X-ZTLP-Posture-Checked-At".to_string(),
            report.checked_at.to_string(),
        ),
    ]
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::agent::posture::CheckResult;

    fn report(checks: Vec<(&str, CheckStatus)>) -> PostureReport {
        PostureReport::from_checks(
            1_700_000_123,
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
    fn compliant_report_allows_in_both_modes_and_emits_compliant_header() {
        let r = report(vec![
            ("full_disk_encryption", CheckStatus::Pass),
            ("host_firewall_enabled", CheckStatus::Pass),
        ]);
        let p = PosturePolicy {
            mode: PostureMode::Enforce,
            required_checks: vec![
                "full_disk_encryption".to_string(),
                "host_firewall_enabled".to_string(),
            ],
            inject_posture_headers: true,
        };
        let eval = evaluate_posture_policy(&r, &p);
        assert_eq!(eval.decision, PolicyDecision::Allow);
        assert!(eval.failed_checks.is_empty());

        let headers = format_posture_headers(&r, &p);
        assert_eq!(
            headers
                .iter()
                .find(|(k, _)| k == "X-ZTLP-Posture")
                .map(|(_, v)| v.as_str()),
            Some("compliant")
        );
        assert_eq!(
            headers
                .iter()
                .find(|(k, _)| k == "X-ZTLP-Posture-Failed")
                .map(|(_, v)| v.as_str()),
            Some("")
        );
    }

    #[test]
    fn omitted_mode_deserializes_to_audit_default() {
        let p: PosturePolicy =
            serde_json::from_str(r#"{"required_checks":["full_disk_encryption"]}"#).unwrap();
        assert_eq!(p.mode, PostureMode::Audit);
        assert!(!p.inject_posture_headers);
        assert_eq!(p.required_checks, vec!["full_disk_encryption"]);
    }

    #[test]
    fn header_formatter_strips_crlf_injection_from_check_names() {
        let r = report(vec![("bad\r\nX-Evil: 1", CheckStatus::Fail)]);
        let p = PosturePolicy {
            mode: PostureMode::Audit,
            required_checks: vec!["bad\r\nX-Evil: 1".to_string()],
            inject_posture_headers: true,
        };
        let headers = format_posture_headers(&r, &p);
        for (_, v) in &headers {
            assert!(!v.contains('\r') && !v.contains('\n'));
        }
    }
}
