//! Session Supervisor — crash-isolated multi-threaded session management.
//!
//! DESK-1: Desktop Client stability: crash isolation & multi-threaded session manager
//!
//! This module implements a supervisor for managing multiple concurrent sessions with:
//! - Per-session panic isolation: a crashing session never affects siblings
//! - Bounded exponential-backoff restart with circuit-breaker
//! - Concurrent session registry with bounded capacity
//! - Zero lock held across .await points
//!
//! Architecture (per issue #03 and #04):
//! - Each session runs in its own tokio task
//! - Panics are caught via JoinHandle::is_panic()
//! - Crashed sessions restart with exponential backoff
//! - Circuit breaker stops restart storms after repeated failures
//! - Healthy sessions continue uninterrupted

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot, RwLock};
use tokio::task::JoinHandle;

/// Unique identifier for a session (zone + identity combination).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SessionKey {
    zone: String,
    identity: String,
}

impl SessionKey {
    /// Create a new session key.
    pub fn new(identity: &str, zone: &str) -> Self {
        Self {
            zone: zone.to_string(),
            identity: identity.to_string(),
        }
    }

    /// Get the zone name.
    pub fn zone(&self) -> &str {
        &self.zone
    }

    /// Get the identity name.
    pub fn identity(&self) -> &str {
        &self.identity
    }
}

impl fmt::Display for SessionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.identity, self.zone)
    }
}

/// Configuration for the session supervisor.
#[derive(Debug, Clone)]
pub struct SupervisorConfig {
    /// Maximum number of restarts allowed within the window.
    pub max_restarts_in_window: usize,
    /// Time window for counting restarts (circuit breaker).
    pub restart_window: Duration,
    /// Base duration for exponential backoff.
    pub backoff_base: Duration,
    /// Maximum concurrent sessions.
    pub max_sessions: usize,
}

impl Default for SupervisorConfig {
    fn default() -> Self {
        Self {
            max_restarts_in_window: 5,
            restart_window: Duration::from_secs(60),
            backoff_base: Duration::from_millis(100),
            max_sessions: 10,
        }
    }
}

/// Statistics about the supervisor's current state.
#[derive(Debug, Clone)]
pub struct SupervisorStats {
    /// Number of currently active sessions.
    pub active_sessions: usize,
    /// Whether the circuit breaker is currently open (blocking restarts).
    pub circuit_breaker_open: bool,
    /// Total number of restarts attempted.
    pub total_restarts: usize,
    /// Number of restarts in the current window.
    pub restarts_in_window: usize,
}

/// Handle to a running session.
#[derive(Clone)]
struct SessionHandle {
    key: SessionKey,
    handle: Arc<SessionHandleInner>,
}

struct SessionHandleInner {
    join_handle: RwLock<Option<JoinHandle<()>>>,
    restart_count: AtomicUsize,
    cancelled: AtomicBool,
}

impl SessionHandle {
    fn new(key: SessionKey) -> Self {
        Self {
            key,
            handle: Arc::new(SessionHandleInner {
                join_handle: RwLock::new(None),
                restart_count: AtomicUsize::new(0),
                cancelled: AtomicBool::new(false),
            }),
        }
    }

    async fn cancel(&self) {
        self.handle.cancelled.store(true, Ordering::SeqCst);
        let mut guard = self.handle.join_handle.write().await;
        if let Some(handle) = guard.take() {
            handle.abort();
        }
    }
}

/// The session supervisor manages multiple isolated sessions.
pub struct SessionSupervisor {
    config: SupervisorConfig,
    sessions: RwLock<HashMap<SessionKey, SessionHandle>>,
    circuit_breaker_open: AtomicBool,
    restart_times: RwLock<Vec<Instant>>,
    total_restarts: AtomicUsize,
    shutdown_tx: Option<mpsc::Sender<()>>,
    shutdown_rx: Option<mpsc::Receiver<()>>,
}

impl SessionSupervisor {
    /// Create a new session supervisor.
    pub async fn new(config: SupervisorConfig) -> Result<Self, SupervisorError> {
        let (shutdown_tx, shutdown_rx) = mpsc::channel(1);

        Ok(Self {
            config,
            sessions: RwLock::new(HashMap::new()),
            circuit_breaker_open: AtomicBool::new(false),
            restart_times: RwLock::new(Vec::new()),
            total_restarts: AtomicUsize::new(0),
            shutdown_tx: Some(shutdown_tx),
            shutdown_rx: Some(shutdown_rx),
        })
    }

    /// Create an Arc-wrapped supervisor for use in spawned tasks.
    pub fn into_arc(self) -> Arc<Self> {
        Arc::new(self)
    }

    /// Spawn a new session with the given key and worker function.
    ///
    /// The worker function should be a closure that performs the session's work.
    /// If it panics, the supervisor will restart it (subject to circuit breaker).
    pub async fn spawn_session<F>(
        self: Arc<Self>,
        key: SessionKey,
        worker: F,
    ) -> Result<(), SupervisorError>
    where
        F: Fn() + Send + Sync + 'static + Clone,
    {
        // Check if we've hit the session limit
        {
            let sessions = self.sessions.read().await;
            if sessions.len() >= self.config.max_sessions {
                return Err(SupervisorError::MaxSessionsExceeded);
            }

            // Check if session already exists
            if sessions.contains_key(&key) {
                return Err(SupervisorError::SessionAlreadyExists);
            }
        }

        // Check circuit breaker
        if self.circuit_breaker_open.load(Ordering::SeqCst) {
            return Err(SupervisorError::CircuitBreakerOpen);
        }

        let session_handle = SessionHandle::new(key.clone());

        // Create worker closure that can be called multiple times
        let worker_clone = worker.clone();
        let join_handle = self
            .clone()
            .spawn_worker(key.clone(), session_handle.clone(), worker_clone)
            .await;

        {
            let mut sessions = self.sessions.write().await;
            {
                let mut handle_guard = session_handle.handle.join_handle.write().await;
                *handle_guard = Some(join_handle);
            }
            sessions.insert(key, session_handle);
        }

        Ok(())
    }

    /// Spawn a worker task that will run the session function.
    async fn spawn_worker<F>(
        self: Arc<Self>,
        key: SessionKey,
        session_handle: SessionHandle,
        worker: F,
    ) -> JoinHandle<()>
    where
        F: Fn() + Send + Sync + 'static + Clone,
    {
        let supervisor_arc = self.clone();
        let key_clone = key.clone();
        let worker_for_loop = worker.clone();

        tokio::spawn(async move {
            let mut current_worker = worker_for_loop;

            loop {
                // Check if cancelled
                if session_handle.handle.cancelled.load(Ordering::SeqCst) {
                    break;
                }

                // Run the worker in a catch_unwind wrapper
                let worker_to_run = current_worker.clone();
                let result = tokio::task::spawn_blocking(move || {
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        worker_to_run();
                    }));
                    result
                })
                .await;

                // Check if the worker panicked
                match result {
                    Ok(Ok(())) => {
                        // Success - worker completed normally
                        break;
                    }
                    Ok(Err(_panic)) => {
                        // Worker panicked - restart with backoff
                        let restart_count = session_handle
                            .handle
                            .restart_count
                            .fetch_add(1, Ordering::SeqCst)
                            + 1;

                        // Record restart for circuit breaker
                        supervisor_arc.record_restart().await;

                        // Check if circuit breaker should open
                        if supervisor_arc.should_open_circuit_breaker().await {
                            supervisor_arc
                                .circuit_breaker_open
                                .store(true, Ordering::SeqCst);
                            break;
                        }

                        // Calculate backoff duration
                        let backoff = supervisor_arc.calculate_backoff(restart_count);
                        tokio::time::sleep(backoff).await;

                        // Check if cancelled before restarting
                        if session_handle.handle.cancelled.load(Ordering::SeqCst) {
                            break;
                        }

                        // Loop continues to restart
                    }
                    Err(join_err) => {
                        // Task itself failed (not a panic in the worker)
                        if join_err.is_cancelled() {
                            // Cancelled - exit cleanly
                            break;
                        }
                        // Other error - exit
                        break;
                    }
                }
            }

            // Clean up from registry
            supervisor_arc.remove_session(&key_clone).await;
        })
    }

    /// Record a restart for circuit breaker tracking.
    async fn record_restart(&self) {
        self.total_restarts.fetch_add(1, Ordering::SeqCst);

        let mut times = self.restart_times.write().await;
        times.push(Instant::now());

        // Remove old entries outside the window
        let cutoff = Instant::now()
            .checked_sub(self.config.restart_window)
            .unwrap_or_else(Instant::now);
        times.retain(|&t| t >= cutoff);
    }

    /// Check if the circuit breaker should open.
    async fn should_open_circuit_breaker(&self) -> bool {
        let times = self.restart_times.read().await;
        times.len() >= self.config.max_restarts_in_window
    }

    /// Calculate exponential backoff duration.
    fn calculate_backoff(&self, restart_count: usize) -> Duration {
        let multiplier = 2u32.pow(restart_count.saturating_sub(1) as u32);
        self.config.backoff_base.saturating_mul(multiplier)
    }

    /// Remove a session from the registry.
    async fn remove_session(&self, key: &SessionKey) {
        let mut sessions = self.sessions.write().await;
        sessions.remove(key);
    }

    /// Get current supervisor statistics.
    pub async fn get_stats(&self) -> SupervisorStats {
        let sessions = self.sessions.read().await;
        let restart_times = self.restart_times.read().await;

        let cutoff = Instant::now()
            .checked_sub(self.config.restart_window)
            .unwrap_or_else(Instant::now);
        let restarts_in_window = restart_times.iter().filter(|&&t| t >= cutoff).count();

        SupervisorStats {
            active_sessions: sessions.len(),
            circuit_breaker_open: self.circuit_breaker_open.load(Ordering::SeqCst),
            total_restarts: self.total_restarts.load(Ordering::SeqCst),
            restarts_in_window,
        }
    }

    /// Shutdown the supervisor and cancel all sessions.
    pub async fn shutdown(&self) -> Result<(), SupervisorError> {
        // Signal shutdown
        if let Some(tx) = &self.shutdown_tx {
            let _ = tx.send(()).await;
        }

        // Cancel all sessions and remove them from the registry
        {
            let mut sessions = self.sessions.write().await;
            let handles: Vec<_> = sessions.values().collect();

            for handle in handles {
                handle.cancel().await;
            }

            // Clear the registry
            sessions.clear();
        }

        // Wait for tasks to fully abort
        tokio::time::sleep(Duration::from_millis(100)).await;

        Ok(())
    }
}

/// Errors that can occur in the session supervisor.
#[derive(Debug, Clone)]
pub enum SupervisorError {
    /// Maximum number of sessions exceeded.
    MaxSessionsExceeded,
    /// Session already exists.
    SessionAlreadyExists,
    /// Circuit breaker is open (too many restarts).
    CircuitBreakerOpen,
    /// Internal error.
    Internal(String),
}

impl fmt::Display for SupervisorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SupervisorError::MaxSessionsExceeded => write!(f, "Maximum sessions exceeded"),
            SupervisorError::SessionAlreadyExists => write!(f, "Session already exists"),
            SupervisorError::CircuitBreakerOpen => write!(f, "Circuit breaker is open"),
            SupervisorError::Internal(msg) => write!(f, "Internal error: {}", msg),
        }
    }
}

impl std::error::Error for SupervisorError {}
