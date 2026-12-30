#![cfg(feature = "tokio-runtime")]

use ztlp_proto::agent::posture::checklist::{
    build_checklist_view, ChecklistBadge, ChecklistPlatform,
};
use ztlp_proto::agent::posture::{CheckResult, CheckStatus, PostureReport};

#[test]
fn checklist_maps_statuses_os_fix_steps_deep_links_and_policy_banner() {
    let report = PostureReport::from_checks(
        1_700_000_000,
        vec![
            CheckResult {
                name: "full_disk_encryption".to_string(),
                status: CheckStatus::Fail,
                observed: Some("FileVault off".to_string()),
                remediation: None,
            },
            CheckResult {
                name: "host_firewall_enabled".to_string(),
                status: CheckStatus::Pass,
                observed: None,
                remediation: None,
            },
            CheckResult {
                name: "os_updates_current".to_string(),
                status: CheckStatus::Unknown,
                observed: None,
                remediation: None,
            },
        ],
    );

    let required = vec!["full_disk_encryption".to_string()];

    // macOS deep-links & fix steps
    let mac_view = build_checklist_view(&report, ChecklistPlatform::Macos, &required);
    assert_eq!(mac_view.checked_at, 1_700_000_000);
    assert!(mac_view.policy_warning_banner.is_some());
    assert_eq!(mac_view.items.len(), 3);

    let fde = mac_view
        .items
        .iter()
        .find(|i| i.id == "full_disk_encryption")
        .expect("fde item");
    assert_eq!(fde.badge, ChecklistBadge::ActionNeeded);
    assert!(fde.policy_required);
    assert!(!fde.fix_steps.is_empty());
    assert!(fde
        .settings_deep_link
        .as_deref()
        .unwrap_or("")
        .starts_with("x-apple.systempreferences:"));

    let fw = mac_view
        .items
        .iter()
        .find(|i| i.id == "host_firewall_enabled")
        .expect("fw item");
    assert_eq!(fw.badge, ChecklistBadge::Pass);

    let upd = mac_view
        .items
        .iter()
        .find(|i| i.id == "os_updates_current")
        .expect("upd item");
    assert_eq!(upd.badge, ChecklistBadge::Unavailable);

    // Windows deep-links
    let win_view = build_checklist_view(&report, ChecklistPlatform::Windows, &required);
    let win_fde = win_view
        .items
        .iter()
        .find(|i| i.id == "full_disk_encryption")
        .expect("win fde item");
    assert!(win_fde
        .settings_deep_link
        .as_deref()
        .unwrap_or("")
        .starts_with("ms-settings:"));
}
