//! Policy hot-reload wrapper for the ZTLP gateway.
//!
//! Provides thread-safe hot-reload of `policy.toml` with mtime/SIGHUP detection.
//! On valid policy changes, atomically swaps the policy engine so new connections
//! immediately enforce the updated allow-list without dropping active sessions.
//! On invalid/unparseable TOML, keeps the last-known-good policy (fail-safe).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::sync::RwLock;
use tracing::{error, info};

use crate::policy::PolicyEngine;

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
    /// Last known content hash (to detect touch-without-change).
    last_content_hash: Option<Vec<u8>>,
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
        let engine = PolicyEngine::load_or_deny(Some(policy_path.as_path()));
        let last_mtime = get_mtime(&policy_path).ok();
        let last_content_hash = read_content_hash(&policy_path).ok();

        Self {
            engine: Arc::new(RwLock::new(engine)),
            policy_path,
            last_mtime,
            last_content_hash,
        }
    }

    /// Create a PolicyHotReload from an existing PolicyEngine.
    ///
    /// Useful for testing or when the policy is loaded externally.
    pub fn from_engine(engine: PolicyEngine, policy_path: PathBuf) -> Self {
        let last_mtime = get_mtime(&policy_path).ok();
        let last_content_hash = read_content_hash(&policy_path).ok();

        Self {
            engine: Arc::new(RwLock::new(engine)),
            policy_path,
            last_mtime,
            last_content_hash,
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
    /// On error (invalid TOML, read failure), keeps the last-known-good policy
    /// and logs a warning — never panics, never falls open to allow-all.
    pub async fn check_and_reload(&mut self) -> Result<bool, String> {
        // Check mtime first (fast path)
        let current_mtime = get_mtime(&self.policy_path)
            .map_err(|e| format!("failed to stat policy file: {}", e))?;

        if let Some(last) = self.last_mtime {
            if current_mtime <= last {
                // No change
                return Ok(false);
            }
        }

        // Mtime changed — check content hash to avoid spurious reloads
        let current_hash = read_content_hash(&self.policy_path)?;

        if let Some(ref last_hash) = self.last_content_hash {
            if current_hash == *last_hash {
                // Content unchanged (touch without edit) — update mtime only
                self.last_mtime = Some(current_mtime);
                return Ok(false);
            }
        }

        // Content changed — attempt reload
        info!(
            "policy file '{}' changed, attempting hot-reload",
            self.policy_path.display()
        );

        match PolicyEngine::from_file(&self.policy_path) {
            Ok(new_engine) => {
                // Atomic swap: replace the engine in the lock
                let mut engine = self.engine.write().await;
                *engine = new_engine;

                // Update state
                self.last_mtime = Some(current_mtime);
                self.last_content_hash = Some(current_hash);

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
                Err(format!("policy reload failed: {}", e))
            }
        }
    }

    /// Force a reload regardless of mtime/content changes.
    ///
    /// Useful for SIGHUP handlers or manual triggers.
    pub async fn force_reload(&mut self) -> Result<(), String> {
        let current_hash = read_content_hash(&self.policy_path)?;

        match PolicyEngine::from_file(&self.policy_path) {
            Ok(new_engine) => {
                let mut engine = self.engine.write().await;
                *engine = new_engine;

                self.last_mtime = get_mtime(&self.policy_path).ok();
                self.last_content_hash = Some(current_hash);

                info!("policy force-reload succeeded");
                Ok(())
            }
            Err(e) => {
                error!("policy force-reload FAILED: {}", e);
                Err(format!("policy force-reload failed: {}", e))
            }
        }
    }

    /// Get the path to the policy file being watched.
    pub fn policy_path(&self) -> &Path {
        &self.policy_path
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
            signal(SignalKind::hangup()).expect("failed to register SIGHUP handler")
        };

        let mut this = self;

        loop {
            #[cfg(unix)]
            tokio::select! {
                _ = tokio::time::sleep(poll_interval) => {
                    if let Err(e) = this.check_and_reload().await {
                        // Error already logged in check_and_reload
                        let _ = e;
                    }
                }
                _ = sighup.recv() => {
                    info!("SIGHUP received, forcing policy reload");
                    if let Err(e) = this.force_reload().await {
                        // Error already logged in force_reload
                        let _ = e;
                    }
                }
            }
            #[cfg(not(unix))]
            {
                // Fallback for non-Unix: just poll
                tokio::time::sleep(poll_interval).await;
                if let Err(e) = this.check_and_reload().await {
                    let _ = e;
                }
            }
        }
    }
}

/// Get the mtime of a file.
fn get_mtime(path: &Path) -> Result<SystemTime, String> {
    let metadata = std::fs::metadata(path)
        .map_err(|e| format!("failed to stat '{}': {}", path.display(), e))?;

    metadata
        .modified()
        .map_err(|e| format!("failed to get mtime of '{}': {}", path.display(), e))
}

/// Read the content of a file and return a simple hash.
///
/// Uses a basic hash (length + first 64 bytes) to detect content changes.
/// This is not cryptographic — just enough to distinguish different content.
fn read_content_hash(path: &Path) -> Result<Vec<u8>, String> {
    let content =
        std::fs::read(path).map_err(|e| format!("failed to read '{}': {}", path.display(), e))?;

    // Simple hash: length (8 bytes LE) + first 64 bytes of content
    let mut hash = Vec::with_capacity(8 + 64);
    hash.extend_from_slice(&(content.len() as u64).to_le_bytes());
    hash.extend_from_slice(&content.iter().take(64).cloned().collect::<Vec<_>>());

    Ok(hash)
}

#[cfg(test)]
mod tests {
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
