use ztlp_proto::agent::posture::{
    collect_local_posture, evaluate_idle_lock_timeout, parse_linux_firewall, parse_linux_luks_root,
    parse_linux_passwd_s, parse_linux_shadow_entry, parse_macos_filevault, parse_windows_bitlocker,
    CheckResult, CheckStatus, PosturePolicy, PostureReport, PostureVerdict,
};

#[test]
fn verdict_precedence_handles_compliant_noncompliant_and_mixed_unknown() {
    let mk = |name: &str, status: CheckStatus| CheckResult {
        name: name.to_string(),
        status,
        observed: None,
        remediation: None,
    };

    let all_pass = PostureReport::from_checks(
        1_767_040_000,
        vec![
            mk("login_password_set", CheckStatus::Pass),
            mk("screen_lock_idle_secs", CheckStatus::NotApplicable),
            mk("full_disk_encryption", CheckStatus::Pass),
        ],
    );
    assert_eq!(all_pass.verdict(), PostureVerdict::Compliant);
    assert!(all_pass.failed_flags().is_empty());

    let mixed_unknown = PostureReport::from_checks(
        1_767_040_000,
        vec![
            mk("login_password_set", CheckStatus::Pass),
            mk("os_updates_current", CheckStatus::Unknown),
        ],
    );
    assert_eq!(
        mixed_unknown.verdict(),
        PostureVerdict::Unknown,
        "pass + unknown with zero fails must yield Unknown, never Compliant"
    );

    let has_fail = PostureReport::from_checks(
        1_767_040_000,
        vec![
            mk("login_password_set", CheckStatus::Pass),
            mk("os_updates_current", CheckStatus::Unknown),
            mk("host_firewall_enabled", CheckStatus::Fail),
        ],
    );
    assert_eq!(has_fail.verdict(), PostureVerdict::NonCompliant);
    assert_eq!(has_fail.failed_flags(), vec!["host_firewall_enabled"]);
}

#[test]
fn linux_luks_parser_rejects_unencrypted_lvm_and_accepts_crypt_luks() {
    assert_ne!(
        parse_linux_luks_root("LVM-abc123", "lvm /"),
        CheckStatus::Pass,
        "unencrypted LVM under /dev/mapper must NEVER pass full_disk_encryption"
    );
    assert_eq!(
        parse_linux_luks_root("CRYPT-LUKS2-abcdef", "crypt /"),
        CheckStatus::Pass
    );
    assert_eq!(parse_linux_luks_root("", "part /"), CheckStatus::Fail);
}

#[test]
fn linux_passwd_and_shadow_parsers_are_distinct_and_accurate() {
    assert_eq!(
        parse_linux_passwd_s("alice P 01/01/2026 0 99999 7 -1"),
        CheckStatus::Pass
    );
    assert_eq!(
        parse_linux_passwd_s("alice NP 01/01/2026 0 99999 7 -1"),
        CheckStatus::Fail
    );
    assert_eq!(
        parse_linux_shadow_entry("alice:$6$saltedhash:19000:0:99999:7:::"),
        CheckStatus::Pass
    );
    assert_eq!(
        parse_linux_shadow_entry("alice::19000:0:99999:7:::"),
        CheckStatus::Fail
    );
    assert_eq!(
        parse_linux_shadow_entry("alice:!:19000:0:99999:7:::"),
        CheckStatus::Pass
    );
}

#[test]
fn firewall_filevault_bitlocker_and_idle_timeout_parsers() {
    assert_eq!(parse_linux_firewall("Status: active\n"), CheckStatus::Pass);
    assert_eq!(
        parse_linux_firewall("Status: inactive\n"),
        CheckStatus::Fail
    );
    assert_eq!(
        parse_macos_filevault("FileVault is On.\n"),
        CheckStatus::Pass
    );
    assert_eq!(
        parse_macos_filevault("FileVault is Off.\n"),
        CheckStatus::Fail
    );
    assert_eq!(
        parse_windows_bitlocker("Protection Status:    Protection On\r\n"),
        CheckStatus::Pass
    );
    assert_eq!(
        parse_windows_bitlocker("Protection Status:    Protection Off\r\n"),
        CheckStatus::Fail
    );
    assert_eq!(
        evaluate_idle_lock_timeout(Some(300), 900),
        CheckStatus::Pass
    );
    assert_eq!(
        evaluate_idle_lock_timeout(Some(1800), 900),
        CheckStatus::Fail
    );
    assert_eq!(evaluate_idle_lock_timeout(Some(0), 900), CheckStatus::Fail);
    assert_eq!(evaluate_idle_lock_timeout(None, 900), CheckStatus::Unknown);
}

#[test]
fn collect_local_posture_returns_all_seven_checks_and_compact_json() {
    let report = collect_local_posture(&PosturePolicy::default());
    let names: Vec<&str> = report.checks.iter().map(|c| c.name.as_str()).collect();
    for required in [
        "login_password_set",
        "screen_lock_idle_secs",
        "password_on_wake",
        "full_disk_encryption",
        "host_firewall_enabled",
        "os_updates_current",
        "platform_tamper_resistance",
    ] {
        assert!(
            names.contains(&required),
            "collect_local_posture missing required check '{required}'"
        );
    }
    let json = serde_json::to_string(&report).expect("posture report serializes to JSON");
    assert!(
        json.len() < 2048,
        "compact check-in posture JSON must fit well inside 2048 bytes, got {} bytes",
        json.len()
    );
}
