//! Integration tests for policy hot-reload.
//!
//! Tests the full hot-reload flow: mtime detection, content hash dedup,
//! atomic policy swap, and fail-safe behavior on invalid TOML.

use std::time::Duration;
use tempfile::TempDir;
use ztlp_proto::policy_hot_reload::PolicyHotReload;

#[tokio::test]
async fn test_policy_hot_reload_full_flow() {
    let dir = TempDir::new().unwrap();
    let policy_path = dir.path().join("policy.toml");

    // Create initial policy
    std::fs::write(
        &policy_path,
        r#"
default = "deny"

[[services]]
name = "web"
allow = ["*.example.ztlp"]
"#,
    )
    .unwrap();

    let mut hot_reload = PolicyHotReload::new(policy_path.clone());

    // Initial check — no change
    let changed = hot_reload.check_and_reload().await.unwrap();
    assert!(!changed);

    // Verify initial policy
    let engine = hot_reload.engine_handle();
    {
        let engine = engine.read().await;
        assert!(engine.authorize("test.example.ztlp", "web"));
        assert!(!engine.authorize("test.ops.ztlp", "web"));
    }

    // Update policy
    tokio::time::sleep(Duration::from_millis(50)).await;
    std::fs::write(
        &policy_path,
        r#"
default = "deny"

[[services]]
name = "web"
allow = ["*.ops.ztlp"]
"#,
    )
    .unwrap();

    // Check and reload
    let changed = hot_reload.check_and_reload().await.unwrap();
    assert!(changed);

    // Verify updated policy
    let engine = hot_reload.engine_handle();
    {
        let engine = engine.read().await;
        assert!(!engine.authorize("test.example.ztlp", "web"));
        assert!(engine.authorize("test.ops.ztlp", "web"));
    }
}

#[tokio::test]
async fn test_policy_hot_reload_invalid_toml_keeps_last_known_good() {
    let dir = TempDir::new().unwrap();
    let policy_path = dir.path().join("policy.toml");

    // Create valid initial policy
    std::fs::write(
        &policy_path,
        r#"
default = "deny"

[[services]]
name = "web"
allow = ["*.example.ztlp"]
"#,
    )
    .unwrap();

    let mut hot_reload = PolicyHotReload::new(policy_path.clone());

    // Write invalid TOML (typo in key)
    tokio::time::sleep(Duration::from_millis(50)).await;
    std::fs::write(
        &policy_path,
        r#"
default = "deny"
[[services]]
nmae = "web"  # typo: should be "name"
allow = ["*.ops.ztlp"]
"#,
    )
    .unwrap();

    // Reload should fail
    let result = hot_reload.check_and_reload().await;
    assert!(result.is_err());

    // Engine should still have the old policy (fail-safe)
    let engine = hot_reload.engine_handle();
    {
        let engine = engine.read().await;
        assert!(
            engine.authorize("test.example.ztlp", "web"),
            "Old policy should be retained after invalid reload"
        );
        assert!(
            !engine.authorize("test.ops.ztlp", "web"),
            "New (invalid) policy should NOT be applied"
        );
    }
}

#[tokio::test]
async fn test_policy_hot_reload_touch_without_change() {
    let dir = TempDir::new().unwrap();
    let policy_path = dir.path().join("policy.toml");

    // Create initial policy
    std::fs::write(
        &policy_path,
        r#"
default = "deny"

[[services]]
name = "web"
allow = ["*.example.ztlp"]
"#,
    )
    .unwrap();

    let mut hot_reload = PolicyHotReload::new(policy_path.clone());

    // Touch the file (change mtime but not content)
    tokio::time::sleep(Duration::from_millis(50)).await;
    std::fs::write(
        &policy_path,
        r#"
default = "deny"

[[services]]
name = "web"
allow = ["*.example.ztlp"]
"#,
    )
    .unwrap();

    // Check — should detect mtime change but content hash matches, so no reload
    let changed = hot_reload.check_and_reload().await.unwrap();
    assert!(
        !changed,
        "Touch without content change should not trigger reload"
    );
}

#[tokio::test]
async fn test_policy_hot_reload_force_reload() {
    let dir = TempDir::new().unwrap();
    let policy_path = dir.path().join("policy.toml");

    // Create initial policy
    std::fs::write(
        &policy_path,
        r#"
default = "deny"

[[services]]
name = "web"
allow = ["*.example.ztlp"]
"#,
    )
    .unwrap();

    let mut hot_reload = PolicyHotReload::new(policy_path.clone());

    // Update policy
    tokio::time::sleep(Duration::from_millis(50)).await;
    std::fs::write(
        &policy_path,
        r#"
default = "deny"

[[services]]
name = "web"
allow = ["*.ops.ztlp"]
"#,
    )
    .unwrap();

    // Force reload (bypasses mtime/hash checks)
    hot_reload.force_reload().await.unwrap();

    // Verify updated policy
    let engine = hot_reload.engine_handle();
    {
        let engine = engine.read().await;
        assert!(!engine.authorize("test.example.ztlp", "web"));
        assert!(engine.authorize("test.ops.ztlp", "web"));
    }
}
