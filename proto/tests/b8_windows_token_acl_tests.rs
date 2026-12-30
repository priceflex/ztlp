use ztlp_proto::agent::daemon::{build_windows_token_sddl, is_stale_token_tmp_name, TokenAclScope};

#[test]
fn per_user_windows_token_sddl_includes_current_user_system_and_admins_with_protected_dacl() {
    let user_sid = "S-1-5-21-3623811015-3361044348-30300820-1013";
    let sddl = build_windows_token_sddl(TokenAclScope::PerUser { user_sid })
        .expect("per-user SDDL must build when user SID is provided");

    assert!(
        sddl.starts_with("D:P"),
        "DACL must be protected (D:P) to block inherited ACEs; got {sddl}"
    );
    assert!(
        sddl.contains(&format!("(A;;GA;;;{user_sid})")),
        "per-user token DACL MUST grant Full Control to the current user SID; got {sddl}"
    );
    assert!(
        sddl.contains("(A;;GA;;;SY)"),
        "per-user token DACL must grant Local System; got {sddl}"
    );
    assert!(
        sddl.contains("(A;;GA;;;BA)"),
        "per-user token DACL must grant Built-in Administrators; got {sddl}"
    );
    // Must never grant Everyone (WD), Users (BU), or Authenticated Users (AU)
    for forbidden in [";;;WD)", ";;;BU)", ";;;AU)"] {
        assert!(
            !sddl.contains(forbidden),
            "token DACL must NEVER grant broad principal {forbidden}; got {sddl}"
        );
    }
}

#[test]
fn per_user_windows_token_sddl_fails_closed_on_empty_or_invalid_sid() {
    for bad in [
        "",
        "   ",
        "not-a-sid",
        "S-1-5-21-bad;injected",
        "S-1-5-21-1(A;;GA;;;WD)",
    ] {
        assert!(
            build_windows_token_sddl(TokenAclScope::PerUser { user_sid: bad }).is_err(),
            "invalid/empty SID '{bad}' must fail closed (never emit unhardened or injected SDDL)"
        );
    }
}

#[test]
fn service_scope_windows_token_sddl_restricts_to_system_and_admins() {
    let sddl =
        build_windows_token_sddl(TokenAclScope::SystemService).expect("service SDDL must build");
    assert_eq!(sddl, "D:P(A;;GA;;;SY)(A;;GA;;;BA)");
}

#[test]
fn stale_token_tmp_name_matcher_recognizes_legacy_and_unique_tmp_files_only() {
    assert!(is_stale_token_tmp_name("agent.token", "agent.token.tmp"));
    assert!(is_stale_token_tmp_name(
        "agent.token",
        "agent.token.1234.abcdef01.tmp"
    ));
    assert!(!is_stale_token_tmp_name("agent.token", "agent.token"));
    assert!(!is_stale_token_tmp_name("agent.token", "identity.json"));
    assert!(!is_stale_token_tmp_name("agent.token", "other.token.tmp"));
}
