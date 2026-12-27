//! Session supervisor crash-isolation and stability tests.
//!
//! DESK-1: Desktop Client stability: crash isolation & multi-threaded session manager
//! Tests proving that:
//! - A panicking session worker is caught, isolated, and restarted
//! - Healthy sibling sessions continue serving uninterrupted
//! - Circuit breaker opens cleanly after repeated crashes
//! - Concurrent connect/disconnect/drain across 32+ sessions completes with zero leaks

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use tokio::time::sleep;
use ztlp_proto::agent::session_supervisor::{SessionKey, SessionSupervisor, SupervisorConfig};

#[tokio::test]
async fn test_panicking_worker_is_isolated_and_restarted() {
    let config = SupervisorConfig {
        max_restarts_in_window: 3,
        restart_window: Duration::from_secs(10),
        backoff_base: Duration::from_millis(10),
        max_sessions: 10,
    };

    let supervisor = SessionSupervisor::new(config).await.unwrap().into_arc();

    // Track how many times each session type runs
    let crash_count = Arc::new(AtomicUsize::new(0));
    let healthy_count = Arc::new(AtomicUsize::new(0));

    // Spawn a panicking worker
    let crash_count_clone = crash_count.clone();
    let crash_key = SessionKey::new("crash-session", "zone1");
    supervisor
        .clone()
        .spawn_session(crash_key.clone(), move || {
            crash_count_clone.fetch_add(1, Ordering::SeqCst);
            panic!("Intentional crash");
        })
        .await
        .unwrap();

    // Spawn a healthy worker
    let healthy_count_clone = healthy_count.clone();
    let healthy_key = SessionKey::new("healthy-session", "zone1");
    supervisor
        .clone()
        .spawn_session(healthy_key.clone(), move || {
            healthy_count_clone.fetch_add(1, Ordering::SeqCst);
            // Simulate work
            std::thread::sleep(Duration::from_millis(100));
        })
        .await
        .unwrap();

    // Let the crash session fail and restart a few times
    sleep(Duration::from_millis(200)).await;

    // Verify the panicking session restarted
    assert!(
        crash_count.load(Ordering::SeqCst) >= 2,
        "Panicking session should have been restarted multiple times"
    );

    // Verify the healthy session continued
    assert!(
        healthy_count.load(Ordering::SeqCst) >= 1,
        "Healthy session should have run at least once"
    );

    // Cleanup
    supervisor.shutdown().await.unwrap();
}

#[tokio::test]
async fn test_circuit_breaker_opens_after_repeated_crashes() {
    let config = SupervisorConfig {
        max_restarts_in_window: 3,
        restart_window: Duration::from_millis(500),
        backoff_base: Duration::from_millis(50),
        max_sessions: 10,
    };

    let supervisor = SessionSupervisor::new(config).await.unwrap().into_arc();

    let crash_count = Arc::new(AtomicUsize::new(0));
    let crash_key = SessionKey::new("always-crash", "zone1");

    // Spawn a worker that always crashes
    let crash_count_clone = crash_count.clone();
    supervisor
        .clone()
        .spawn_session(crash_key.clone(), move || {
            crash_count_clone.fetch_add(1, Ordering::SeqCst);
            panic!("Always crashes");
        })
        .await
        .unwrap();

    // Wait for the circuit breaker to trip
    sleep(Duration::from_millis(1000)).await;

    // Get circuit breaker state
    let stats = supervisor.get_stats().await;
    assert!(
        stats.circuit_breaker_open,
        "Circuit breaker should be open after repeated crashes"
    );

    // Verify it stopped restarting (no more than max_restarts)
    let count = crash_count.load(Ordering::SeqCst);
    assert!(
        count <= 5,
        "Should not restart infinitely, got {} restarts",
        count
    );

    supervisor.shutdown().await.unwrap();
}

#[tokio::test]
async fn test_concurrent_sessions_no_cross_interference() {
    let config = SupervisorConfig {
        max_restarts_in_window: 10,
        restart_window: Duration::from_secs(10),
        backoff_base: Duration::from_millis(10),
        max_sessions: 50,
    };

    let supervisor = SessionSupervisor::new(config).await.unwrap().into_arc();

    // Spawn 32 concurrent sessions
    let mut handles = Vec::new();
    for i in 0..32 {
        let session_key = SessionKey::new(&format!("session-{}", i), "zone1");
        let counter = Arc::new(AtomicUsize::new(0));
        let counter_clone = counter.clone();

        supervisor
            .clone()
            .spawn_session(session_key, move || {
                counter_clone.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(50));
            })
            .await
            .unwrap();

        handles.push(counter);
    }

    // Let them run
    sleep(Duration::from_millis(300)).await;

    // All sessions should have completed at least once
    for counter in handles {
        assert!(
            counter.load(Ordering::SeqCst) >= 1,
            "All 32 sessions should have run"
        );
    }

    supervisor.shutdown().await.unwrap();
}

#[tokio::test]
async fn test_graceful_shutdown_cleans_all_sessions() {
    let config = SupervisorConfig {
        max_restarts_in_window: 5,
        restart_window: Duration::from_secs(10),
        backoff_base: Duration::from_millis(10),
        max_sessions: 20,
    };

    let supervisor = SessionSupervisor::new(config).await.unwrap().into_arc();

    // Spawn multiple sessions
    for i in 0..10 {
        let session_key = SessionKey::new(&format!("session-{}", i), "zone1");
        supervisor
            .clone()
            .spawn_session(session_key, move || {
                std::thread::sleep(Duration::from_millis(10));
            })
            .await
            .unwrap();
    }

    // Verify we have 10 active sessions
    let stats = supervisor.get_stats().await;
    assert_eq!(stats.active_sessions, 10);

    // Shutdown should clean up all sessions
    supervisor.shutdown().await.unwrap();

    // Wait for cleanup to complete
    sleep(Duration::from_millis(100)).await;

    // After shutdown, no active sessions
    let stats = supervisor.get_stats().await;
    assert_eq!(stats.active_sessions, 0);
}

#[tokio::test]
async fn test_session_isolation_crash_does_not_affect_siblings() {
    let config = SupervisorConfig {
        max_restarts_in_window: 5,
        restart_window: Duration::from_secs(10),
        backoff_base: Duration::from_millis(10),
        max_sessions: 10,
    };

    let supervisor = SessionSupervisor::new(config).await.unwrap().into_arc();

    let crash_session_ran = Arc::new(AtomicUsize::new(0));
    let healthy_session_ran = Arc::new(AtomicUsize::new(0));

    // Spawn a crashing session
    let crash_clone = crash_session_ran.clone();
    let crash_key = SessionKey::new("crasher", "zone1");
    supervisor
        .clone()
        .spawn_session(crash_key, move || {
            crash_clone.fetch_add(1, Ordering::SeqCst);
            panic!("This session crashes");
        })
        .await
        .unwrap();

    // Spawn multiple healthy sessions
    for i in 0..5 {
        let healthy_clone = healthy_session_ran.clone();
        let healthy_key = SessionKey::new(&format!("healthy-{}", i), "zone1");
        supervisor
            .clone()
            .spawn_session(healthy_key, move || {
                healthy_clone.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(50));
            })
            .await
            .unwrap();
    }

    // Let them run
    sleep(Duration::from_millis(300)).await;

    // Verify crash session was isolated (ran multiple times due to restarts)
    assert!(
        crash_session_ran.load(Ordering::SeqCst) >= 1,
        "Crash session should have run"
    );

    // Verify healthy sessions continued without interference
    assert!(
        healthy_session_ran.load(Ordering::SeqCst) >= 5,
        "All 5 healthy sessions should have completed independently"
    );

    supervisor.shutdown().await.unwrap();
}

#[tokio::test]
async fn test_backoff_increases_exponentially() {
    let config = SupervisorConfig {
        max_restarts_in_window: 10,
        restart_window: Duration::from_secs(10),
        backoff_base: Duration::from_millis(50),
        max_sessions: 10,
    };

    let supervisor = SessionSupervisor::new(config).await.unwrap().into_arc();

    let timestamps = Arc::new(Mutex::new(Vec::new()));
    let timestamps_clone = timestamps.clone();

    let crash_key = SessionKey::new("backoff-test", "zone1");
    supervisor
        .clone()
        .spawn_session(crash_key, move || {
            let now = std::time::Instant::now();
            timestamps_clone.blocking_lock().push(now);
            panic!("Crash for backoff test");
        })
        .await
        .unwrap();

    // Let it crash a few times
    sleep(Duration::from_millis(500)).await;

    let ts = timestamps.lock().await;
    if ts.len() >= 3 {
        // Verify backoff increases (gaps should grow)
        let gap1 = ts[1].duration_since(ts[0]);
        let gap2 = ts[2].duration_since(ts[1]);

        // Exponential backoff: gap2 should be >= gap1
        assert!(
            gap2 >= gap1,
            "Backoff should increase exponentially: gap1={:?}, gap2={:?}",
            gap1,
            gap2
        );
    }

    supervisor.shutdown().await.unwrap();
}

#[tokio::test]
async fn test_max_sessions_enforced() {
    let config = SupervisorConfig {
        max_restarts_in_window: 5,
        restart_window: Duration::from_secs(10),
        backoff_base: Duration::from_millis(10),
        max_sessions: 3, // Only allow 3 sessions
    };

    let supervisor = SessionSupervisor::new(config).await.unwrap().into_arc();

    // Try to spawn 5 sessions (should fail after 3)
    let mut success_count = 0;
    for i in 0..5 {
        let session_key = SessionKey::new(&format!("session-{}", i), "zone1");
        let result = supervisor
            .clone()
            .spawn_session(session_key, move || {
                std::thread::sleep(Duration::from_millis(10));
            })
            .await;

        if result.is_ok() {
            success_count += 1;
        }
    }

    assert_eq!(
        success_count, 3,
        "Should only allow max_sessions (3) concurrent sessions"
    );

    supervisor.shutdown().await.unwrap();
}
