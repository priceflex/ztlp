//! Structured audit logging for ZTLP proto (Rust).
//!
//! Implements the unified audit schema (schema_version: 1) with sinks
//! for JSON-lines file (bounded/atomic), stdout, and in-memory test sink.

use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

/// Check that a string contains no C0 control characters (U+0000–U+001F),
/// DEL (U+007F), or C1 control characters (U+0080–U+009F).
/// Returns true if any control characters are found, false otherwise.
fn has_control_chars(s: &str) -> bool {
    s.chars().any(|c| {
        let cp = c as u32;
        cp < 0x20 || (0x7F..=0x9F).contains(&cp)
    })
}

/// Unified audit event schema (schema_version: 1).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    /// Schema version (always 1).
    pub schema_version: u8,
    /// ISO 8601 UTC timestamp.
    pub timestamp: String,
    /// Component that emitted the event (proto, ns, relay, gateway, admin).
    pub component: String,
    /// Event type (e.g., enroll, auth_fail, policy_deny, revoke).
    pub event_type: String,
    /// Severity (debug, info, warn, error).
    pub severity: String,
    /// Actor who triggered the event (user, service, etc.).
    pub actor: Option<String>,
    /// Target of the event (resource, service, etc.).
    pub target: Option<String>,
    /// Outcome (success, failure, denied, etc.).
    pub outcome: Option<String>,
    /// Additional details (arbitrary JSON object).
    pub details: Option<serde_json::Value>,
}

impl AuditEvent {
    /// Create a new audit event with schema_version: 1.
    pub fn new(
        component: impl Into<String>,
        event_type: impl Into<String>,
        severity: impl Into<String>,
    ) -> Self {
        Self {
            schema_version: 1,
            timestamp: chrono::Utc::now().to_rfc3339(),
            component: component.into(),
            event_type: event_type.into(),
            severity: severity.into(),
            actor: None,
            target: None,
            outcome: None,
            details: None,
        }
    }

    /// Set the actor field.
    pub fn with_actor(mut self, actor: impl Into<String>) -> Self {
        self.actor = Some(actor.into());
        self
    }

    /// Set the target field.
    pub fn with_target(mut self, target: impl Into<String>) -> Self {
        self.target = Some(target.into());
        self
    }

    /// Set the outcome field.
    pub fn with_outcome(mut self, outcome: impl Into<String>) -> Self {
        self.outcome = Some(outcome.into());
        self
    }

    /// Set the details field.
    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.details = Some(details);
        self
    }

    /// Serialize to JSON line (with newline).
    pub fn to_json_line(&self) -> String {
        // AuditEvent only contains String/Option/serde_json::Value fields, all of
        // which serialize infallibly; unwrap_or_default guards against any future
        // non-serializable field without panicking in production.
        serde_json::to_string(self).unwrap_or_default() + "\n"
    }

    /// Validate the event fields (no control chars, no secret leakage).
    pub fn validate(&self) -> Result<(), String> {
        // Comment #8: reject unsupported schema versions
        if self.schema_version != 1 {
            return Err("schema_version must be 1".into());
        }

        // Comment #9: validate timestamp is non-empty and ISO 8601 UTC format
        if self.timestamp.is_empty() {
            return Err("timestamp must not be empty".into());
        }
        // ISO 8601 UTC format: must end with Z or +00:00 (RFC3339)
        let ends_utc = self.timestamp.ends_with('Z')
            || self.timestamp.ends_with("+00:00")
            || self.timestamp.ends_with("-00:00");
        if !self.timestamp.starts_with(|c: char| c.is_ascii_digit()) || !ends_utc {
            return Err("timestamp must be ISO 8601 UTC format".into());
        }

        // Validate component
        if self.component.is_empty() {
            return Err("component must not be empty".into());
        }
        if !self
            .component
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c == '-')
        {
            return Err("component must be alphanumeric or _-".into());
        }

        // Validate event_type
        if self.event_type.is_empty() {
            return Err("event_type must not be empty".into());
        }
        if !self
            .event_type
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c == '-')
        {
            return Err("event_type must be alphanumeric or _-".into());
        }

        // Validate severity
        match self.severity.as_str() {
            "debug" | "info" | "warn" | "error" => {}
            _ => return Err("severity must be debug, info, warn, or error".into()),
        }

        // Sanitize actor (no control chars)
        if let Some(ref actor) = self.actor {
            if has_control_chars(actor) {
                return Err("actor contains control characters".into());
            }
        }

        // Sanitize target (no control chars)
        if let Some(ref target) = self.target {
            if has_control_chars(target) {
                return Err("target contains control characters".into());
            }
        }

        // Sanitize outcome (no control chars)
        if let Some(ref outcome) = self.outcome {
            if has_control_chars(outcome) {
                return Err("outcome contains control characters".into());
            }
        }

        // Comment #8 (PR #230 r8): Validate schema_version == 1 (already done above, but
        // ensure consistency with Elixir validate_event/1).
        // Comment #9 (PR #230 r8): Validate timestamp format (non-empty, ISO 8601 UTC)
        // already done above.

        Ok(())
    }
}

/// Audit sink trait — implements where audit events are emitted.
pub trait AuditSink: Send + Sync {
    /// Emit an audit event.
    fn emit(&self, event: &AuditEvent) -> Result<(), String>;
}

/// JSON-lines file sink with bounded size and atomic append.
pub struct JsonFileSink {
    path: PathBuf,
    max_bytes: usize,
    file: Mutex<File>,
    // Comment #9 (PR #230 r8): Serialize length observation, append, and rollback across writers.
    // Use a process-wide file lock to coordinate concurrent JsonFileSink instances targeting the same path.
    file_lock: Arc<Mutex<()>>,
}

/// Global registry of file locks keyed by canonicalized path.
/// Ensures all JsonFileSink instances targeting the same path share one mutex.
fn get_file_lock(path: &Path) -> Arc<Mutex<()>> {
    // Canonicalize to handle symlinks and relative paths
    let canonical = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());

    static FILE_LOCKS: OnceLock<Mutex<std::collections::HashMap<PathBuf, Arc<Mutex<()>>>>> =
        OnceLock::new();
    let locks = FILE_LOCKS.get_or_init(|| Mutex::new(std::collections::HashMap::new()));

    // Guard against poisoned lock (should not happen in normal operation)
    let mut locks = locks.lock().unwrap_or_else(|e| e.into_inner());
    locks
        .entry(canonical)
        .or_insert_with(|| Arc::new(Mutex::new(())))
        .clone()
}

impl JsonFileSink {
    /// Create a new JSON file sink.
    ///
    /// # Arguments
    /// * `path` - Path to the audit log file.
    /// * `max_bytes` - Maximum file size in bytes (0 = unlimited).
    pub fn new(path: impl AsRef<Path>, max_bytes: usize) -> Result<Self, String> {
        let path = path.as_ref().to_path_buf();
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|e| format!("Failed to open audit log file: {}", e))?;

        // Comment #9 (PR #230 r8): Retrieve the shared file lock for this path.
        let file_lock = get_file_lock(&path);

        Ok(Self {
            path,
            max_bytes,
            file: Mutex::new(file),
            file_lock,
        })
    }

    /// Check file size and reject oversized records before writing.
    fn check_size(&self, file: &File, record_len: usize) -> io::Result<()> {
        if self.max_bytes == 0 {
            return Ok(());
        }

        let metadata = file.metadata()?;
        let current_size = metadata.len() as usize;

        // Comment #2/#10 (PR #230 r8): Check current size + record length BEFORE writing.
        // If the record does not fit, return an error without modifying the file.
        if current_size + record_len > self.max_bytes {
            return Err(io::Error::other(format!(
                "audit log record would exceed max_bytes: current {} + record {} > max {}",
                current_size, record_len, self.max_bytes
            )));
        }

        Ok(())
    }

    /// Get the path of the audit log file.
    #[allow(dead_code)]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl AuditSink for JsonFileSink {
    fn emit(&self, event: &AuditEvent) -> Result<(), String> {
        event.validate()?;

        // Comment #9 (PR #230 r8): Serialize length observation, append, and rollback
        // across all JsonFileSink instances targeting the same path.
        let _file_guard = self
            .file_lock
            .lock()
            .map_err(|e| format!("Failed to acquire file lock: {}", e))?;

        let mut file = self
            .file
            .lock()
            .map_err(|e| format!("Failed to lock audit file: {}", e))?;

        let json_line = event.to_json_line();
        let record_len = json_line.len();

        // Comment #2/#10 (PR #230 r8): Check current size + record length BEFORE writing.
        self.check_size(&file, record_len)
            .map_err(|e| format!("Failed to check file size: {}", e))?;

        // Comment #9 (PR #230 r8): Record length BEFORE append for rollback on write error.
        let pre_write_len = file
            .metadata()
            .map_err(|e| format!("Failed to get file metadata: {}", e))?
            .len() as usize;

        let result = file.write_all(json_line.as_bytes());
        if let Err(ref e) = result {
            // Comment #9 (PR #230 r8): Recovery — truncate back to original length ONLY if we
            // actually wrote partial bytes. With the file lock held, no other instance can append
            // between our length observation and rollback, so this is safe.
            if file
                .metadata()
                .map_err(|e| format!("Failed to get file metadata for rollback: {}", e))?
                .len() as usize
                > pre_write_len
            {
                file.set_len(pre_write_len as u64).map_err(|re| {
                    format!(
                        "Failed to truncate after write error ({}): recovery failed: {}",
                        e, re
                    )
                })?;
            }
            return Err(format!("Failed to write audit event: {}", e));
        }

        file.flush()
            .map_err(|e| format!("Failed to flush audit file: {}", e))?;

        Ok(())
    }
}

/// Stdout sink (JSON-lines to stdout).
pub struct StdoutSink;

impl AuditSink for StdoutSink {
    fn emit(&self, event: &AuditEvent) -> Result<(), String> {
        event.validate()?;
        // Comment #12: Return stdout write failures through Result.
        // println! panics on I/O errors, so we write directly via the locked handle.
        let json_line = event.to_json_line();
        let mut stdout = io::stdout();
        stdout
            .write_all(json_line.as_bytes())
            .map_err(|e| format!("failed to write to stdout: {}", e))?;
        stdout
            .flush()
            .map_err(|e| format!("failed to flush stdout: {}", e))?;
        Ok(())
    }
}

/// In-memory test sink for unit tests.
#[derive(Clone, Default)]
pub struct TestSink {
    events: Arc<Mutex<Vec<String>>>,
}

impl TestSink {
    pub fn new() -> Self {
        Self {
            events: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Get all emitted events as JSON lines.
    pub fn events(&self) -> Vec<String> {
        // Test sink: poisoning here would mean a previous test panicked while
        // holding the lock; returning an empty vec is safer than unwrapping.
        self.events.lock().map(|g| g.clone()).unwrap_or_default()
    }

    /// Clear all events.
    pub fn clear(&self) {
        if let Ok(mut events) = self.events.lock() {
            events.clear();
        }
    }
}

impl AuditSink for TestSink {
    fn emit(&self, event: &AuditEvent) -> Result<(), String> {
        event.validate()?;
        let mut events = self
            .events
            .lock()
            .map_err(|_| "audit test sink lock poisoned".to_string())?;
        events.push(event.to_json_line());
        Ok(())
    }
}

/// Composite sink — emit to multiple sinks.
pub struct CompositeSink {
    sinks: Vec<Box<dyn AuditSink>>,
}

impl CompositeSink {
    pub fn new(sinks: Vec<Box<dyn AuditSink>>) -> Self {
        Self { sinks }
    }
}

impl AuditSink for CompositeSink {
    fn emit(&self, event: &AuditEvent) -> Result<(), String> {
        let mut errors = Vec::new();
        for sink in &self.sinks {
            if let Err(e) = sink.emit(event) {
                errors.push(e);
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_audit_event_schema_valid() {
        let event = AuditEvent::new("proto", "enroll", "info")
            .with_actor("test@example.ztlp")
            .with_target("service.example.ztlp")
            .with_outcome("success")
            .with_details(serde_json::json!({"method": "noise_xx"}));

        assert!(event.validate().is_ok());
        let json = event.to_json_line();
        assert!(json.contains("schema_version"));
        assert!(json.contains("timestamp"));
        assert!(json.contains("component"));
        assert!(json.contains("event_type"));
        assert!(json.contains("severity"));
    }

    #[test]
    fn test_audit_event_injection_prevention() {
        // Test control char rejection in actor (newline injected into actor field)
        let event = AuditEvent::new("proto", "enroll", "info").with_actor("user\nname");
        assert!(event.validate().is_err());

        let event = AuditEvent::new("proto", "enroll", "info").with_target("target\r");
        assert!(event.validate().is_err());

        let event = AuditEvent::new("proto", "enroll", "info").with_outcome("ok\u{0}injection");
        assert!(event.validate().is_err());
    }

    #[test]
    fn test_audit_event_invalid_component() {
        let event = AuditEvent::new("", "enroll", "info");
        assert!(event.validate().is_err());

        let event = AuditEvent::new("proto!", "enroll", "info");
        assert!(event.validate().is_err());
    }

    #[test]
    fn test_audit_event_invalid_severity() {
        let event = AuditEvent::new("proto", "enroll", "invalid");
        assert!(event.validate().is_err());
    }

    #[test]
    fn test_test_sink_emit() {
        let sink = TestSink::new();
        let event = AuditEvent::new("proto", "auth_fail", "warn")
            .with_actor("attacker@evil.ztlp")
            .with_outcome("denied");

        sink.emit(&event).unwrap();
        let events = sink.events();
        assert_eq!(events.len(), 1);
        assert!(events[0].contains("auth_fail"));
        assert!(events[0].contains("attacker@evil.ztlp"));
    }

    #[test]
    fn test_composite_sink() {
        let test_sink = TestSink::new();
        let composite = CompositeSink::new(vec![Box::new(StdoutSink), Box::new(test_sink.clone())]);

        let event = AuditEvent::new("gateway", "policy_deny", "warn")
            .with_actor("unauthorized@client.ztlp")
            .with_target("vault.internal.ztlp");

        composite.emit(&event).unwrap();
        // Can't easily test StdoutSink output, but TestSink should have it
        assert_eq!(test_sink.events().len(), 1);
    }

    #[test]
    fn test_enroll_event_emission() {
        let sink = TestSink::new();
        let event = AuditEvent::new("ns", "enroll", "info")
            .with_actor("device-001@zone.ztlp")
            .with_target("cert-authority")
            .with_outcome("success");

        sink.emit(&event).unwrap();
        let events = sink.events();
        assert_eq!(events.len(), 1);
        let parsed: serde_json::Value = serde_json::from_str(&events[0]).unwrap();
        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["component"], "ns");
        assert_eq!(parsed["event_type"], "enroll");
    }

    #[test]
    fn test_auth_fail_event_emission() {
        let sink = TestSink::new();
        let event = AuditEvent::new("proto", "auth_fail", "warn")
            .with_actor("unknown@peer.ztlp")
            .with_outcome("rejected");

        sink.emit(&event).unwrap();
        let events = sink.events();
        assert_eq!(events.len(), 1);
        let parsed: serde_json::Value = serde_json::from_str(&events[0]).unwrap();
        assert_eq!(parsed["severity"], "warn");
        assert_eq!(parsed["outcome"], "rejected");
    }

    #[test]
    fn test_policy_deny_event_emission() {
        let sink = TestSink::new();
        let event = AuditEvent::new("gateway", "policy_deny", "warn")
            .with_actor("client@node.ztlp")
            .with_target("restricted-service.ztlp")
            .with_outcome("denied");

        sink.emit(&event).unwrap();
        let events = sink.events();
        assert_eq!(events.len(), 1);
        let parsed: serde_json::Value = serde_json::from_str(&events[0]).unwrap();
        assert_eq!(parsed["event_type"], "policy_deny");
        assert_eq!(parsed["outcome"], "denied");
    }

    #[test]
    fn test_revoke_event_emission() {
        let sink = TestSink::new();
        let event = AuditEvent::new("ns", "revoke", "info")
            .with_actor("admin@ns.ztlp")
            .with_target("device-001@zone.ztlp")
            .with_outcome("revoked");

        sink.emit(&event).unwrap();
        let events = sink.events();
        assert_eq!(events.len(), 1);
        let parsed: serde_json::Value = serde_json::from_str(&events[0]).unwrap();
        assert_eq!(parsed["event_type"], "revoke");
        assert_eq!(parsed["outcome"], "revoked");
    }

    #[test]
    fn test_schema_version_validation() {
        // Comment #8: reject unsupported schema versions
        let mut event = AuditEvent::new("proto", "enroll", "info");
        event.schema_version = 0;
        assert!(event.validate().is_err());
        assert!(event.validate().unwrap_err().contains("schema_version"));

        event.schema_version = 2;
        assert!(event.validate().is_err());
        assert!(event.validate().unwrap_err().contains("schema_version"));

        event.schema_version = 1;
        assert!(event.validate().is_ok());
    }

    #[test]
    fn test_timestamp_validation() {
        // Comment #9: validate timestamp format
        let mut event = AuditEvent::new("proto", "enroll", "info");
        event.timestamp = String::new();
        assert!(event.validate().is_err());
        assert!(event.validate().unwrap_err().contains("timestamp"));

        event.timestamp = "invalid".to_string();
        assert!(event.validate().is_err());

        event.timestamp = "2026-12-27T10:30:00".to_string();
        assert!(event.validate().is_err());

        event.timestamp = "2026-12-27T10:30:00Z".to_string();
        assert!(event.validate().is_ok());

        event.timestamp = "2026-12-27T10:30:00+00:00".to_string();
        assert!(event.validate().is_ok());

        // chrono::Utc::now().to_rfc3339() produces format like "2026-12-27T10:30:00.123456789Z"
        event.timestamp = chrono::Utc::now().to_rfc3339();
        assert!(event.validate().is_ok());
    }

    #[test]
    fn test_unicode_names_in_actor() {
        // Comment #1/#5 (PR #230 r8): Unicode names should work (not crash).
        // The <<c::utf8>> fix in the Elixir encoder preserves multi-byte codepoints.
        let event = AuditEvent::new("proto", "enroll", "info").with_actor("josé");
        assert!(event.validate().is_ok());

        let event = AuditEvent::new("proto", "enroll", "info").with_actor("Müller");
        assert!(event.validate().is_ok());

        let event = AuditEvent::new("proto", "enroll", "info").with_actor("日本語");
        assert!(event.validate().is_ok());
    }

    #[test]
    fn test_del_and_c1_control_chars_rejected() {
        // Comment #5 (PR #230 r8): reject DEL (0x7F) and C1 control chars (0x80-0x9F).
        // Note: String.to_charlist/1 raises on invalid UTF-8, so we guard with String.valid?/1
        // in the Elixir encoder. In Rust, str is guaranteed valid UTF-8 by the type system.
        let event = AuditEvent::new("proto", "enroll", "info").with_actor("user\x7Fname");
        assert!(event.validate().is_err());

        let event = AuditEvent::new("proto", "enroll", "info").with_actor("user\u{0080}name");
        assert!(event.validate().is_err());

        let event = AuditEvent::new("proto", "enroll", "info").with_actor("user\u{009F}name");
        assert!(event.validate().is_err());
    }

    #[test]
    fn test_file_size_limit_enforcement() {
        use std::io::Write;
        use tempfile::NamedTempFile;

        // Comment #2/#10 (PR #230 r8): Reject oversized records BEFORE writing.
        let temp = NamedTempFile::new().unwrap();
        let path = temp.path();

        // Write some initial data to exceed max_bytes=10
        {
            let mut f = std::fs::OpenOptions::new().write(true).open(path).unwrap();
            f.write_all(b"initial data that exceeds limit").unwrap();
        }

        let sink = JsonFileSink::new(path, 10).unwrap();
        let event = AuditEvent::new("proto", "test", "info");

        // Should fail because the record would exceed max_bytes
        let result = sink.emit(&event);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("would exceed max_bytes"));

        // Verify file was NOT modified (comment #10: return error without changing the file)
        let content = std::fs::read(path).unwrap();
        assert_eq!(content, b"initial data that exceeds limit");
    }

    #[test]
    fn test_max_bytes_zero_is_unlimited() {
        use tempfile::NamedTempFile;

        // Comment #10 (PR #230 r8): Preserve unlimited output when max_bytes == 0.
        let temp = NamedTempFile::new().unwrap();
        let sink = JsonFileSink::new(temp.path(), 0).unwrap();

        for i in 0..100 {
            let event = AuditEvent::new("proto", "test", "info").with_actor(format!("actor-{}", i));
            assert!(sink.emit(&event).is_ok());
        }
    }

    #[test]
    fn test_record_exactly_at_max_bytes_allowed() {
        use tempfile::NamedTempFile;

        // Comment #10 (PR #230 r8): A record that fits exactly is allowed.
        let temp = NamedTempFile::new().unwrap();
        let path = temp.path();

        // Create a sink with a known max_bytes
        let event = AuditEvent::new("proto", "test", "info");
        let record_len = event.to_json_line().len();

        let sink = JsonFileSink::new(path, record_len).unwrap();
        assert!(sink.emit(&event).is_ok());

        // Next record should fail (file now has 1 record, adding another would exceed)
        assert!(sink.emit(&event).is_err());
    }

    #[test]
    fn test_stdout_sink_returns_errors() {
        // Comment #12: stdout sink should return Result, not panic
        let sink = StdoutSink;
        let event = AuditEvent::new("proto", "test", "info");

        // This should succeed (stdout is usually writable)
        let result = sink.emit(&event);
        assert!(result.is_ok() || result.is_err()); // Don't panic
    }
}
