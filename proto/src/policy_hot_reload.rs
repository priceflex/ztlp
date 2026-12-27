//! Policy hot-reload wrapper for the ZTLP gateway.
//!
//! Provides thread-safe hot-reload of `policy.toml` with mtime/SIGHUP detection.
//! On valid policy changes, atomically swaps the policy engine so new connections
//! immediately enforce the updated allow-list without dropping active sessions.
//! On invalid/unparseable TOML, keeps the last-known-good policy (fail-safe).

#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::sync::RwLock;
use tracing::{error, info};

use crate::policy::PolicyEngine;
use sha2::{Digest, Sha256};

/// Thread-safe hot-reload wrapper for PolicyEngine.
///
/// Holds the current policy engine in an `Arc<RwLock<PolicyEngine>>` so it can
/// be atomically swapped when the policy file changes. Readers (the gateway
/// accept loops) clone the `Arc` and read through the lock — they always see
/// a consistent policy snapshot, even while a reload is in progress.
pub struct PolicyHotReload {
    /// The current policy engine, behind a lock for atomic swap.
    engine: Arc<RwLock<PolicyEngine>>,
    /// Path to the policy file being watched.
    policy_path: PathBuf,
    /// Last known mtime of the policy file.
    last_mtime: Option<SystemTime>,
    /// Last known content hash (SHA-256 of complete file content).
    last_content_hash: Option<Vec<u8>>,
    /// Consecutive error count for log suppression (limits repeated messages).
    error_count: u32,
}

impl PolicyHotReload {
    /// Create a new PolicyHotReload wrapper.
    ///
    /// # Arguments
    ///
    /// * `policy_path` - Path to the policy.toml file to watch
    ///
    /// # Returns
    ///
    /// A new PolicyHotReload instance with the initial policy loaded.
    /// If the file cannot be loaded, falls back to deny-all (fail-closed).
    pub fn new(policy_path: PathBuf) -> Self {
        // Capture one snapshot: read file content once, then derive engine + metadata from it.
        // This prevents the race where the file changes between separate reads.
        let snapshot = read_policy_snapshot(&policy_path);

        let engine = match &snapshot {
            Ok((content, _mtime)) => PolicyEngine::from_toml(content)
                .unwrap_or_else(|_| PolicyEngine::load_or_deny(Some(policy_path.as_path()))),
            Err(_) => PolicyEngine::load_or_deny(Some(policy_path.as_path())),
        };

        let (last_mtime, last_content_hash) = match snapshot {
            Ok((content, mtime)) => (Some(mtime), Some(hash_content(content.as_bytes()))),
            Err(_) => (None, None),
        };

        Self {
            engine: Arc::new(RwLock::new(engine)),
            policy_path,
            last_mtime,
            last_content_hash,
            error_count: 0,
        }
    }

    /// Create a PolicyHotReload from an existing PolicyEngine.
    ///
    /// Useful for testing or when the policy is loaded externally.
    /// Note: does not set baseline metadata — the first poll will load the file.
    pub fn from_engine(engine: PolicyEngine, policy_path: PathBuf) -> Self {
        Self {
            engine: Arc::new(RwLock::new(engine)),
            policy_path,
            last_mtime: None,
            last_content_hash: None,
            error_count: 0,
        }
    }

    /// Get a clone of the current policy engine (for use in accept loops).
    ///
    /// The returned `Arc` can be cloned and passed to multiple tasks.
    /// Each task reads through the `RwLock`, so they all see a consistent
    /// policy snapshot even while a reload is in progress.
    pub fn engine_handle(&self) -> Arc<RwLock<PolicyEngine>> {
        self.engine.clone()
    }

    /// Check if the policy file has changed and reload if necessary.
    ///
    /// Returns `true` if the policy was reloaded, `false` if unchanged.
    /// mtime is only a change-detection hint: equal or decreasing timestamps
    /// (timestamp-preserving restores, backups) still reload when the content
    /// hash differs. On error (invalid TOML, read failure), keeps the
    /// last-known-good policy and logs a warning — never panics, never falls
    /// open to allow-all.
    pub async fn check_and_reload(&mut self) -> Result<bool, String> {
        // One snapshot: content + mtime read together so the engine, the
        // recorded mtime and the recorded hash always describe the same file
        // state (a concurrent replace can never pair an old engine with new
        // metadata).
        let (content, current_mtime) = match read_policy_snapshot(&self.policy_path) {
            Ok(snap) => snap,
            Err(e) => {
                self.log_watcher_error(&format!("failed to read policy snapshot: {e}"));
                return Err(format!("failed to read policy file: {e}"));
            }
        };

        let current_hash = hash_content(content.as_bytes());

        // Content fingerprint decides; mtime only suppresses the re-parse
        // work when nothing changed. Equal/decreasing mtimes are NOT proof
        // of unchanged content (restored backups, cp -p, atomic replaces).
        if self.last_mtime == Some(current_mtime)
            && self.last_content_hash.as_deref() == Some(current_hash.as_slice())
        {
            return Ok(false);
        }

        if let Some(ref last_hash) = self.last_content_hash {
            if current_hash == *last_hash {
                // Content unchanged (touch without edit) — record mtime only.
                self.last_mtime = Some(current_mtime);
                return Ok(false);
            }
        }

        // Content changed — parse the captured snapshot (not a second read).
        info!(
            "policy file '{}' changed, attempting hot-reload",
            self.policy_path.display()
        );

        match PolicyEngine::from_toml(&content) {
            Ok(new_engine) => {
                // Atomic swap: replace the engine in the lock
                let mut engine = self.engine.write().await;
                *engine = new_engine;

                // Update state from the same snapshot the engine was parsed from
                self.last_mtime = Some(current_mtime);
                self.last_content_hash = Some(current_hash);
                self.error_count = 0;

                info!("policy hot-reload succeeded");
                Ok(true)
            }
            Err(e) => {
                // Fail-safe: keep last-known-good policy, log error
                error!(
                    "policy hot-reload FAILED ({}): keeping last-known-good policy",
                    e
                );
                // Update mtime anyway so we don't keep retrying the same bad file
                self.last_mtime = Some(current_mtime);
                Err(format!("policy reload failed: {e}"))
            }
        }
    }

    /// Force a reload regardless of mtime/content changes.
    ///
    /// Useful for SIGHUP handlers or manual triggers.
    pub async fn force_reload(&mut self) -> Result<(), String> {
        // One snapshot: parse and record mtime/hash from the same read so an
        // edit landing mid-reload can never be marked as already loaded.
        let (content, mtime) = match read_policy_snapshot(&self.policy_path) {
            Ok(snap) => snap,
            Err(e) => {
                self.log_watcher_error(&format!("failed to read policy snapshot: {e}"));
                return Err(format!("failed to read policy file: {e}"));
            }
        };

        match PolicyEngine::from_toml(&content) {
            Ok(new_engine) => {
                let mut engine = self.engine.write().await;
                *engine = new_engine;

                self.last_mtime = Some(mtime);
                self.last_content_hash = Some(hash_content(content.as_bytes()));
                self.error_count = 0;

                info!("policy force-reload succeeded");
                Ok(())
            }
            Err(e) => {
                error!("policy force-reload FAILED: {e}");
                Err(format!("policy force-reload failed: {e}"))
            }
        }
    }

    /// Get the path to the policy file being watched.
    pub fn policy_path(&self) -> &Path {
        &self.policy_path
    }

    /// Log a watcher-loop error, suppressing repeats: the first occurrence
    /// and then every 64th consecutive failure (keeps a persistently missing
    /// or unreadable policy file visible without flooding the log).
    fn log_watcher_error(&mut self, msg: &str) {
        self.error_count = self.error_count.saturating_add(1);
        if self.error_count == 1 || self.error_count % 64 == 0 {
            error!(
                "policy watcher error (consecutive count {}): {}",
                self.error_count, msg
            );
        }
    }

    /// Run the hot-reload watcher loop.
    ///
    /// Polls the policy file every `poll_interval` and reloads on change.
    /// Also listens for SIGHUP (Unix only) to trigger immediate reload.
    ///
    /// This is a long-running task — spawn it in a background tokio task.
    pub async fn run_watcher(self, poll_interval: Duration) {
        #[cfg(unix)]
        let mut sighup = {
            use tokio::signal::unix::{signal, SignalKind};
            match signal(SignalKind::hangup()) {
                Ok(s) => s,
                Err(e) => {
                    // Cannot register the SIGHUP handler — degrade to polling
                    // only instead of taking the gateway down.
                    error!("failed to register SIGHUP handler ({e}); polling only");
                    return self.run_poll_loop(poll_interval).await;
                }
            }
        };

        #[cfg(not(unix))]
        let mut sighup: Option<()> = None;

        let mut this = self;

        loop {
            #[cfg(unix)]
            tokio::select! {
                _ = tokio::time::sleep(poll_interval) => {
                    if let Err(e) = this.check_and_reload().await {
                        // Errors from stat/read/parse are logged at the
                        // watcher boundary with repeat suppression.
                        this.log_watcher_error(&e);
                    }
                }
                _ = sighup.recv() => {
                    info!("SIGHUP received, forcing policy reload");
                    if let Err(e) = this.force_reload().await {
                        this.log_watcher_error(&e);
                    }
                }
            }
            #[cfg(not(unix))]
            {
                // Fallback for non-Unix: just poll
                let _ = &mut sighup;
                tokio::time::sleep(poll_interval).await;
                if let Err(e) = this.check_and_reload().await {
                    this.log_watcher_error(&e);
                }
            }
        }
    }

    /// Poll-only watcher loop (non-Unix, or SIGHUP registration failed).
    #[allow(dead_code)]
    async fn run_poll_loop(self, poll_interval: Duration) {
        let mut this = self;
        loop {
            tokio::time::sleep(poll_interval).await;
            if let Err(e) = this.check_and_reload().await {
                this.log_watcher_error(&e);
            }
        }
    }
}

/// Compute a SHA-256 hash of the given content.
fn hash_content(content: &[u8]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(content);
    hasher.finalize().to_vec()
}

/// Read a policy file and return its content plus mtime as one snapshot.
///
/// This ensures the engine and metadata come from the same file state,
/// preventing the race where the file changes between separate reads (comment #10).
fn read_policy_snapshot(path: &Path) -> Result<(String, SystemTime), String> {
    let metadata = std::fs::metadata(path)
        .map_err(|e| format!("failed to stat '{}': {}", path.display(), e))?;

    let mtime = metadata
        .modified()
        .map_err(|e| format!("failed to get mtime of '{}': {}", path.display(), e))?;

    let content = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read '{}': {}", path.display(), e))?;

    Ok((content, mtime))
}

#[cfg(test)]
mod tests {
    // Test code may unwrap — the deny lint is for production code paths only.
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_policy_hot_reload_new() {
        let dir = TempDir::new().unwrap();
        let policy_path = dir.path().join("policy.toml");

        // Create a valid policy file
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

        let hot_reload = PolicyHotReload::new(policy_path.clone());
        assert_eq!(hot_reload.policy_path(), policy_path.as_path());
    }

    #[tokio::test]
    async fn test_check_and_reload_detects_change() {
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

        // No change — should return false
        let changed = hot_reload.check_and_reload().await.unwrap();
        assert!(!changed);

        // Modify the file
        tokio::time::sleep(Duration::from_millis(10)).await;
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

        // Change detected — should return true
        let changed = hot_reload.check_and_reload().await.unwrap();
        assert!(changed);
    }

    #[tokio::test]
    async fn test_invalid_policy_keeps_last_known_good() {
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

        // Write invalid policy — sleep to ensure mtime changes (filesystem granularity)
        tokio::time::sleep(Duration::from_millis(100)).await;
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

        // Reload should fail but keep last-known-good
        let result = hot_reload.check_and_reload().await;
        assert!(result.is_err());

        // Engine should still have the old policy
        let engine = hot_reload.engine_handle();
        let engine = engine.read().await;
        assert!(engine.authorize("test.example.ztlp", "web"));
        assert!(!engine.authorize("test.ops.ztlp", "web"));
    }
}
