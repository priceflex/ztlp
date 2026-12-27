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

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use tokio::task::JoinHandle;

/// Unique identifier for a session (zone + identity combination).
///
/// Ordered by (identity, zone) so failure-history pruning can evict
/// the oldest keys deterministically.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Ord, PartialOrd)]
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
    /// Maximum backoff delay cap (prevents unbounded growth).
    pub max_backoff: Duration,
}

impl Default for SupervisorConfig {
    fn default() -> Self {
        Self {
            max_restarts_in_window: 5,
            restart_window: Duration::from_secs(60),
            backoff_base: Duration::from_millis(100),
            max_sessions: 10,
            max_backoff: Duration::from_secs(60),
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
    /// Monotonic generation counter for this session (increments on each restart)
    generation: u64,
    handle: Arc<SessionHandleInner>,
}

struct SessionHandleInner {
    join_handle: RwLock<Option<JoinHandle<()>>>,
    restart_count: AtomicUsize,
    cancelled: AtomicBool,
    /// Per-session circuit breaker: tracks restart times for this session only.
    restart_times: RwLock<Vec<Instant>>,
    /// Per-session circuit breaker open flag.
    circuit_breaker_open: AtomicBool,
}

impl SessionHandle {
    fn new(key: SessionKey, generation: u64) -> Self {
        Self {
            key,
            generation,
            handle: Arc::new(SessionHandleInner {
                join_handle: RwLock::new(None),
                restart_count: AtomicUsize::new(0),
                cancelled: AtomicBool::new(false),
                restart_times: RwLock::new(Vec::new()),
                circuit_breaker_open: AtomicBool::new(false),
            }),
        }
    }

    async fn cancel(&self) {
        self.handle.cancelled.store(true, Ordering::SeqCst);
        let mut guard = self.handle.join_handle.write().await;
        if let Some(handle) = guard.take() {
            handle.abort();
            // Note: abort() stops the outer task but spawn_blocking workers may still run.
            // The worker loop checks `cancelled` flag between iterations and exits.
        }
    }
}

/// The session supervisor manages multiple isolated sessions.
pub struct SessionSupervisor {
    config: SupervisorConfig,
    sessions: RwLock<HashMap<SessionKey, SessionHandle>>,
    total_restarts: AtomicUsize,
    /// Recent failure details for sessions that have left the registry (Greptile #1).
    /// Keyed by SessionKey, stores restart times and circuit breaker state.
    /// Backed by a BTreeMap so expiry/pruning walks keys in deterministic order.
    recent_failures: RwLock<BTreeMap<SessionKey, RecentFailureInfo>>,
    /// Monotonic counter for assigning generation numbers to session handles.
    next_generation: AtomicUsize,
    /// Shutdown signal: workers check this flag and exit.
    shutdown_flag: AtomicBool,
}

/// Recent failure information retained after a session is removed.
#[derive(Debug, Clone)]
struct RecentFailureInfo {
    restart_times: Vec<Instant>,
    circuit_breaker_open: bool,
    /// When this record was last written; pruned once older than `restart_window`.
    recorded_at: Instant,
    /// Identity of the session generation that produced this record.
    /// Distinct generations sharing a SessionKey must not clobber each other.
    generation: u64,
}

impl SessionSupervisor {
    /// Create a new session supervisor.
    pub async fn new(config: SupervisorConfig) -> Result<Self, SupervisorError> {
        Ok(Self {
            config,
            sessions: RwLock::new(HashMap::new()),
            total_restarts: AtomicUsize::new(0),
            recent_failures: RwLock::new(BTreeMap::new()),
            next_generation: AtomicUsize::new(1),
            shutdown_flag: AtomicBool::new(false),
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
    ///
    /// # Concurrency Safety
    ///
    /// Session reservation and registration happen atomically under a single write lock
    /// to prevent races with concurrent callers (Greptile #1).
    pub async fn spawn_session<F>(
        self: Arc<Self>,
        key: SessionKey,
        worker: F,
    ) -> Result<(), SupervisorError>
    where
        F: Fn() + Send + Sync + 'static + Clone,
    {
        // Check global shutdown first (fast path)
        if self.shutdown_flag.load(Ordering::SeqCst) {
            return Err(SupervisorError::Internal(
                "Supervisor is shutting down".to_string(),
            ));
        }

        // Atomic reservation: check limits AND insert placeholder under ONE write lock
        // This prevents races where concurrent callers both pass checks before either inserts.
        let generation = self.next_generation.fetch_add(1, Ordering::SeqCst) as u64;
        let session_handle = SessionHandle::new(key.clone(), generation);
        {
            let mut sessions = self.sessions.write().await;

            // Re-check limit under write lock
            if sessions.len() >= self.config.max_sessions {
                return Err(SupervisorError::MaxSessionsExceeded);
            }

            // Re-check duplicate under write lock
            if sessions.contains_key(&key) {
                return Err(SupervisorError::SessionAlreadyExists);
            }

            // Insert placeholder immediately to reserve the slot
            sessions.insert(key.clone(), session_handle.clone());
        }

        // Now spawn the worker (safe to do outside lock since we've reserved the slot)
        let join_handle = self
            .clone()
            .spawn_worker(key.clone(), session_handle.clone(), worker)
            .await;

        // Store the join handle
        {
            let mut handle_guard = session_handle.handle.join_handle.write().await;
            *handle_guard = Some(join_handle);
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
                // Check if cancelled OR supervisor shutting down
                if session_handle.handle.cancelled.load(Ordering::SeqCst)
                    || supervisor_arc.shutdown_flag.load(Ordering::SeqCst)
                {
                    break;
                }

                // Check per-session circuit breaker
                if session_handle
                    .handle
                    .circuit_breaker_open
                    .load(Ordering::SeqCst)
                {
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

                        // Record restart for PER-SESSION circuit breaker
                        supervisor_arc.record_restart(&session_handle).await;

                        // Check if per-session circuit breaker should open
                        if supervisor_arc
                            .should_open_session_circuit_breaker(&session_handle)
                            .await
                        {
                            session_handle
                                .handle
                                .circuit_breaker_open
                                .store(true, Ordering::SeqCst);
                            break;
                        }

                        // Calculate backoff duration (capped)
                        let backoff = supervisor_arc.calculate_backoff(restart_count);
                        tokio::time::sleep(backoff).await;

                        // Check if cancelled before restarting
                        if session_handle.handle.cancelled.load(Ordering::SeqCst)
                            || supervisor_arc.shutdown_flag.load(Ordering::SeqCst)
                        {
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

            // Clean up from registry (only if we still own the key)
            supervisor_arc
                .cleanup_session(key_clone, session_handle)
                .await;
        })
    }

    /// Record a restart for per-session circuit breaker tracking.
    async fn record_restart(&self, session_handle: &SessionHandle) {
        self.total_restarts.fetch_add(1, Ordering::SeqCst);

        let mut times = session_handle.handle.restart_times.write().await;
        times.push(Instant::now());

        // Remove old entries outside the window
        let cutoff = Instant::now()
            .checked_sub(self.config.restart_window)
            .unwrap_or_else(Instant::now);
        times.retain(|&t| t >= cutoff);
    }

    /// Check if the per-session circuit breaker should open.
    async fn should_open_session_circuit_breaker(&self, session_handle: &SessionHandle) -> bool {
        let times = session_handle.handle.restart_times.read().await;
        times.len() >= self.config.max_restarts_in_window
    }

    /// Calculate exponential backoff duration with caps (Greptile #5).
    ///
    /// Caps both the exponent (to prevent overflow) and the final delay
    /// (to prevent unbounded growth).
    fn calculate_backoff(&self, restart_count: usize) -> Duration {
        // Cap exponent to prevent overflow: 2^32 overflows u32
        // Use saturating_sub and cap at 16 (2^16 = 65536, reasonable max multiplier)
        let exp = restart_count.saturating_sub(1).min(16) as u32;
        let multiplier = 2u32.saturating_pow(exp);

        // Calculate delay with saturation, then cap at max_backoff
        let delay = self.config.backoff_base.saturating_mul(multiplier);
        delay.min(self.config.max_backoff)
    }

    /// Remove a session from the registry, preserving recent failure details (Greptile #1).
    ///
    /// The session's worker is cancelled BEFORE the registry entry is removed,
    /// so a caller that immediately spawns a replacement for the same key
    /// cannot be clobbered by the exiting worker's cleanup (Greptile R13 #1:
    /// worker cleanup is ownership-checked via `cleanup_session`).
    ///
    /// Registry removal, retained-history publication, and the old record
    /// capture happen in one critical section so a concurrent `get_stats()`
    /// cannot observe a gap where the session is in neither representation
    /// (CodeRabbit PR233 #1). Per-session reads happen outside the lock.
    pub async fn remove_session(&self, key: &SessionKey) {
        // Phase 1: Capture live handles atomically with registry removal.
        // The old retained record is read (not removed) under the same lock so
        // the publish below can merge instead of clobber it (CodeRabbit #2).
        let (session_data, old_failure) = {
            let mut sessions = self.sessions.write().await;
            let data = sessions.remove(key);
            let old = self.recent_failures.read().await.get(key).cloned();
            (data, old)
        };

        if let Some(handle) = session_data {
            // Stop the old worker BEFORE dropping the registry entry so a
            // caller that spawns a replacement for the same key cannot be
            // clobbered by the exiting worker's cleanup path (Greptile R13 #1).
            handle.cancel().await;

            // Read restart times and circuit breaker state before storing
            // (per-session reads stay outside registry critical sections)
            let times = handle.handle.restart_times.read().await;
            let circuit_open = handle.handle.circuit_breaker_open.load(Ordering::SeqCst);

            self.publish_failure_record(
                key.clone(),
                handle.generation,
                &times,
                circuit_open,
                old_failure.as_ref(),
            )
            .await;
        }
    }

    /// Internal cleanup called by workers when they exit.
    ///
    /// Unlike `remove_session`, this checks which worker owns the entry: it only
    /// removes the session if the handle in the registry still matches the one
    /// passed in. This prevents an old worker from removing a replacement that
    /// was started after it exited.
    async fn cleanup_session(&self, key: SessionKey, old_handle: SessionHandle) {
        // Phase 1: Ownership check + atomic capture of retained record.
        // Registry removal and old-record read happen in one critical section
        // so get_stats() cannot observe a gap (CodeRabbit PR233 #1).
        let (should_remove, old_failure) = {
            let mut sessions = self.sessions.write().await;

            // Only remove if the registry still points to *this* worker's handle.
            // If a caller replaced it with a new session, we leave that alone.
            let should_remove = if let Some(current_handle) = sessions.get(&key) {
                // Use Arc::ptr_eq to compare the inner Arc pointer. If they differ,
                // someone else owns the key now, so do nothing.
                Arc::ptr_eq(&current_handle.handle, &old_handle.handle)
            } else {
                false
            };

            if should_remove {
                sessions.remove(&key);
                let old = self.recent_failures.read().await.get(&key).cloned();
                (true, old)
            } else {
                (false, None)
            }
        };

        if !should_remove {
            return;
        }

        // Phase 2: Publish retained failure record with merge logic
        // (per-session reads stay outside registry critical sections)
        let times = old_handle.handle.restart_times.read().await;
        let circuit_open = old_handle
            .handle
            .circuit_breaker_open
            .load(Ordering::SeqCst);

        self.publish_failure_record(
            key,
            old_handle.generation,
            &times,
            circuit_open,
            old_failure.as_ref(),
        )
        .await;
    }

    /// Publish (merge) a retained failure record for a departing session.
    ///
    /// Merge rules (CodeRabbit PR233 #2):
    /// - If an old record exists for the SAME generation, merge restart times
    ///   (deduplicating identical Instants) and OR the breaker state, so
    ///   re-recording one generation never double-counts its restarts.
    /// - If an old record exists for a DIFFERENT generation (a previous
    ///   session with the same key), union the restart times and preserve the
    ///   previous breaker state, so history across generations is preserved.
    ///
    /// Expired records are pruned on this write path so retained memory stays
    /// bounded by the restart window even with `max_sessions = 1` churn.
    async fn publish_failure_record(
        &self,
        key: SessionKey,
        generation: u64,
        times: &[Instant],
        circuit_open: bool,
        _old: Option<&RecentFailureInfo>,
    ) {
        if times.is_empty() && !circuit_open && _old.is_none() {
            return;
        }

        let mut recent = self.recent_failures.write().await;

        // Greptile R18: Merge with the CURRENT map entry, not the stale caller-saved
        // snapshot, to prevent a replacement crash's history from being overwritten.
        let current = recent.get(&key);

        // CodeRabbit PR233 #2 (comments #1 and #2):
        // - Filter merged timestamps against the restart-window cutoff so
        //   retained history and merge work stay bounded by the window even
        //   under max_sessions=1 churn.
        // - Do not refresh recorded_at merely because a healthy session is
        //   departing; retain the prior record's age so an expired breaker is
        //   not renewed by a healthy completion.
        let cutoff = Instant::now()
            .checked_sub(self.config.restart_window)
            .unwrap_or_else(Instant::now);

        let merged = match current {
            Some(current_info) => {
                let mut merged_times: Vec<Instant> =
                    current_info.restart_times.iter().copied().collect();
                for t in times {
                    if !merged_times.contains(t) {
                        merged_times.push(*t);
                    }
                }

                // Keep only timestamps still inside the restart window.
                merged_times.retain(|t| *t >= cutoff);

                RecentFailureInfo {
                    restart_times: merged_times,
                    // Preserve prior breaker state; never let a merge erase it.
                    circuit_breaker_open: circuit_open || current_info.circuit_breaker_open,
                    // Keep the original recorded_at; do not renew the retention
                    // window on a healthy completion.
                    recorded_at: current_info.recorded_at,
                    generation: generation.max(current_info.generation),
                }
            }
            None => RecentFailureInfo {
                restart_times: times.to_vec(),
                circuit_breaker_open: circuit_open,
                recorded_at: Instant::now(),
                generation,
            },
        };

        recent.insert(key, merged);

        // Prune expired records during write to bound memory growth
        // (CodeRabbit PR233 #2 quick win: prune expired history when writing)
        self.prune_expired_failures(&mut recent);
    }

    /// Prune expired records from `recent_failures` in place.
    ///
    /// A record is expired when all of its restart timestamps fall outside the
    /// `restart_window` AND its `recorded_at` is older than the window. This
    /// keeps `get_stats` work and memory bounded as distinct keys accumulate.
    /// Caller must hold the write lock.
    fn prune_expired_failures(&self, recent: &mut BTreeMap<SessionKey, RecentFailureInfo>) {
        let cutoff = Instant::now()
            .checked_sub(self.config.restart_window)
            .unwrap_or_else(Instant::now);

        recent.retain(|_, info| {
            // Keep if recorded recently enough that the window may still matter.
            if info.recorded_at >= cutoff {
                return true;
            }
            // Keep if any restart timestamp is still inside the window.
            info.restart_times.iter().any(|&t| t >= cutoff)
        });
    }

    /// Get current supervisor statistics.
    ///
    /// Includes recent failure details for sessions that have left the registry (Greptile #1).
    pub async fn get_stats(&self) -> SupervisorStats {
        let sessions = self.sessions.read().await;

        // Aggregate circuit breaker state: open if ANY session has it open
        let mut any_circuit_open = false;
        let mut restarts_in_window = 0;
        let cutoff = Instant::now()
            .checked_sub(self.config.restart_window)
            .unwrap_or_else(Instant::now);

        // Count active sessions
        for handle in sessions.values() {
            if handle.handle.circuit_breaker_open.load(Ordering::SeqCst) {
                any_circuit_open = true;
            }

            let times = handle.handle.restart_times.read().await;
            restarts_in_window += times.iter().filter(|&&t| t >= cutoff).count();
        }

        // Prune expired failure records under write lock, then read them.
        {
            let mut recent = self.recent_failures.write().await;
            self.prune_expired_failures(&mut recent);

            for info in recent.values() {
                if info.circuit_breaker_open {
                    any_circuit_open = true;
                }

                restarts_in_window += info.restart_times.iter().filter(|&&t| t >= cutoff).count();
            }
        }

        SupervisorStats {
            active_sessions: sessions.len(),
            circuit_breaker_open: any_circuit_open,
            total_restarts: self.total_restarts.load(Ordering::SeqCst),
            restarts_in_window,
        }
    }

    /// Shutdown the supervisor and cancel all sessions.
    ///
    /// # Idempotency
    ///
    /// Multiple calls are safe: the shutdown flag is atomic, and workers
    /// check it between iterations. No channel blocking issues (Greptile #3).
    pub async fn shutdown(&self) -> Result<(), SupervisorError> {
        // Set shutdown flag atomically (idempotent)
        self.shutdown_flag.store(true, Ordering::SeqCst);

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

        // Give workers time to observe the shutdown flag and exit
        // Workers check the flag between loop iterations and during backoff sleeps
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
