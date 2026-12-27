//! Integration tests for policy hot-reload.
//!
//! Tests the full hot-reload flow: mtime detection, content hash dedup,
//! atomic policy swap, and fail-safe behavior on invalid TOML.
//!
//! Gated on `tokio-runtime` like the module under test (the module is only
//! compiled with that feature, so `--no-default-features --features ios-sync`
//! must not build this file).

#![cfg(feature = "tokio-runtime")]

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

#[tokio::test]
async fn test_policy_hot_reload_equal_length_edit_after_byte_64() {
    // Regression for PR #223 review #2/#24: an equal-length change to a
    // later allow rule (e.g. swapping one zone pattern for another of the
    // same length) must be detected. The old fingerprint (length + first 64
    // bytes) missed it; a full-content SHA-256 does not.
    let dir = TempDir::new().unwrap();
    let policy_path = dir.path().join("policy.toml");

    // >64-byte comment header so the edited rule sits well past byte 64
    let initial = r#"# ============================================================
# policy.toml — initial
# ============================================================
default = "deny"

[[services]]
name = "web"
allow = ["alice.ops.ztlp"]
"#;

    // Same length (alice -> carol), everything else identical
    let updated = r#"# ============================================================
# policy.toml — initial
# ============================================================
default = "deny"

[[services]]
name = "web"
allow = ["carol.ops.ztlp"]
"#;

    assert_eq!(initial.len(), updated.len());
    std::fs::write(&policy_path, initial).unwrap();

    let mut hot_reload = PolicyHotReload::new(policy_path.clone());

    // Sanity: initial state
    {
        let engine = hot_reload.engine_handle();
        let engine = engine.read().await;
        assert!(engine.authorize("alice.ops.ztlp", "web"));
        assert!(!engine.authorize("carol.ops.ztlp", "web"));
    }

    // Edit the file WITHOUT advancing mtime (preserve timestamp) so the
    // change can only be caught by content comparison, and sleep first so
    // even an mtime-sensitive path would see movement.
    tokio::time::sleep(Duration::from_millis(50)).await;
    std::fs::write(&policy_path, updated).unwrap();

    // The change must be detected and reloaded
    let changed = hot_reload.check_and_reload().await.unwrap();
    assert!(
        changed,
        "equal-length edit after byte 64 must trigger reload"
    );

    // New pattern allowed, revoked pattern denied
    {
        let engine = hot_reload.engine_handle();
        let engine = engine.read().await;
        assert!(engine.authorize("carol.ops.ztlp", "web"));
        assert!(!engine.authorize("alice.ops.ztlp", "web"));
    }
}

#[tokio::test]
async fn test_policy_hot_reload_preserved_mtime_still_reloads() {
    // Regression for PR #223 review #3/#23: a timestamp-preserving replace
    // (backup restore, `cp -p`, atomic rename of an older-mtime file) must
    // not be skipped. mtime is a hint only — content decides.
    let dir = TempDir::new().unwrap();
    let policy_path = dir.path().join("policy.toml");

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

    let before = std::fs::metadata(&policy_path).unwrap().modified().unwrap();

    // Write different content, then restore the ORIGINAL mtime so the
    // timestamp moves backward / stays equal.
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
    std::fs::File::options()
        .write(true)
        .open(&policy_path)
        .unwrap()
        .set_modified(before)
        .unwrap();

    let changed = hot_reload.check_and_reload().await.unwrap();
    assert!(
        changed,
        "content change with preserved (non-increasing) mtime must reload"
    );

    {
        let engine = hot_reload.engine_handle();
        let engine = engine.read().await;
        assert!(engine.authorize("test.ops.ztlp", "web"));
        assert!(!engine.authorize("test.example.ztlp", "web"));
    }
}

#[tokio::test]
async fn test_policy_hot_reload_from_engine_first_poll_loads_file() {
    // PR #223 review #22: from_engine must not record metadata from a file
    // it never loaded — the first poll has to load the file's content.
    let dir = TempDir::new().unwrap();
    let policy_path = dir.path().join("policy.toml");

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

    // External engine: allow-all (opposite of the file's policy)
    let external = ztlp_proto::policy::PolicyEngine::allow_all();
    let mut hot_reload = PolicyHotReload::from_engine(external, policy_path.clone());

    // First poll must load the file (allow-all -> file rules = change)
    let changed = hot_reload.check_and_reload().await.unwrap();
    assert!(changed, "first poll after from_engine must load the file");

    {
        let engine = hot_reload.engine_handle();
        let engine = engine.read().await;
        assert!(engine.authorize("test.example.ztlp", "web"));
        assert!(!engine.authorize("random.other.ztlp", "web"));
    }
}
