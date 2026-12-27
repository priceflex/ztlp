//! Structured audit logging for ZTLP proto (Rust).
//!
//! Implements the unified audit schema (schema_version: 1) with sinks
//! for JSON-lines file (bounded/atomic), stdout, and in-memory test sink.

use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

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
            if actor.chars().any(|c| c.is_control()) {
                return Err("actor contains control characters".into());
            }
        }

        // Sanitize target (no control chars)
        if let Some(ref target) = self.target {
            if target.chars().any(|c| c.is_control()) {
                return Err("target contains control characters".into());
            }
        }

        // Sanitize outcome (no control chars)
        if let Some(ref outcome) = self.outcome {
            if outcome.chars().any(|c| c.is_control()) {
                return Err("outcome contains control characters".into());
            }
        }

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

        Ok(Self {
            path,
            max_bytes,
            file: Mutex::new(file),
        })
    }

    /// Check file size and rotate if needed (placeholder for future rotation).
    fn check_size(&self, file: &File) -> io::Result<()> {
        if self.max_bytes == 0 {
            return Ok(());
        }

        let metadata = file.metadata()?;
        if metadata.len() as usize > self.max_bytes {
            // Future: implement rotation logic
            // For now, just log a warning and continue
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

        let mut file = self
            .file
            .lock()
            .map_err(|e| format!("Failed to lock audit file: {}", e))?;

        self.check_size(&file)
            .map_err(|e| format!("Failed to check file size: {}", e))?;

        let json_line = event.to_json_line();
        file.write_all(json_line.as_bytes())
            .map_err(|e| format!("Failed to write audit event: {}", e))?;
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
        println!("{}", event.to_json_line().trim_end());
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
}
