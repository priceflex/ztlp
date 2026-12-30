#![cfg(feature = "tokio-runtime")]

use std::sync::Mutex;
use std::time::Duration;
use ztlp_proto::agent::control::handle_standby_request_line;
use ztlp_proto::agent::daemon::{network_change_runs, spawn_shared_tunnel_keeper};

static B9_TEST_LOCK: Mutex<()> = Mutex::new(());

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn thaw_after_freeze_triggers_network_change_to_evict_stale_shared_tunnels() {
    let _guard = B9_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let keeper = spawn_shared_tunnel_keeper(None);
    tokio::time::sleep(Duration::from_millis(20)).await;

    let before = network_change_runs();

    let (r_freeze, _) = handle_standby_request_line("", r#"{"cmd":"freeze"}"#).await;
    assert!(
        r_freeze.contains("\"ok\":true"),
        "freeze failed: {r_freeze}"
    );
    // Freeze itself must NOT trigger a wake/network-change notification.
    tokio::time::sleep(Duration::from_millis(350)).await;
    assert_eq!(
        network_change_runs(),
        before,
        "freeze alone must not trigger notify_network_changed()"
    );

    let (r_thaw, _) = handle_standby_request_line("", r#"{"cmd":"thaw"}"#).await;
    assert!(r_thaw.contains("\"ok\":true"), "thaw failed: {r_thaw}");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while network_change_runs() == before && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let after = network_change_runs();
    keeper.abort();
    assert!(
        after > before,
        "thaw after freeze MUST trigger notify_network_changed() to evict stale shared QUIC connections (before={before}, after={after})"
    );
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn redundant_thaw_when_already_thawed_does_not_churn_shared_tunnels() {
    let _guard = B9_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let keeper = spawn_shared_tunnel_keeper(None);
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Ensure we start thawed and drain any coalesced event.
    let _ = handle_standby_request_line("", r#"{"cmd":"thaw"}"#).await;
    tokio::time::sleep(Duration::from_millis(350)).await;
    let before = network_change_runs();

    let (r, _) = handle_standby_request_line("", r#"{"cmd":"thaw"}"#).await;
    assert!(r.contains("\"ok\":true"), "thaw failed: {r}");
    tokio::time::sleep(Duration::from_millis(350)).await;

    let after = network_change_runs();
    keeper.abort();
    assert_eq!(
        before, after,
        "redundant thaw while already thawed must not evict healthy shared connections"
    );
}
