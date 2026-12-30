//! Linux helper service: FQSN validation, allowlist authorization, and systemd integration.
//!
//! Implements the LNX-2 card requirements for the root helper service that:
//! - Validates ZTLP FQSNs for certificate minting
//! - Enforces per-UID enrollment allowlists (fail-closed)
//! - Renders systemd-resolved drop-in configs
//! - Parses MINT protocol requests
//!
//! Security model: The helper runs as root and is the only process allowed to write
//! `/etc/systemd/resolved.conf.d/` and `/etc/ztlp/enrollment/`. User agents connect via
//! Unix socket and must be authorized before minting certificates.

use std::path::{Path, PathBuf};

/// Path to the systemd-resolved drop-in config managed by ztlp-helper.
pub const SYSTEMD_RESOLVED_DROPIN_PATH: &str = "/etc/systemd/resolved.conf.d/ztlp.conf";

/// Unix socket path for user agent ↔ helper communication.
pub const HELPER_SOCKET_PATH: &str = "/run/ztlp/helper.sock";

/// Directory containing per-UID enrollment allowlists (root:root, 0644).
pub const ENROLLMENT_ALLOWLIST_DIR: &str = "/etc/ztlp/enrollment";

/// Validate a ZTLP FQSN for certificate minting.
///
/// Requirements:
/// - Not empty
/// - ≤ 253 characters
/// - No whitespace, CR/LF, NUL, or control characters
/// - No wildcards (`*`)
/// - No path traversal (`..`, `/`, `\`)
/// - Ends with `.ztlp` (lowercase)
/// - At least 2 labels before `.ztlp` (e.g., `app.example.ztlp`)
/// - Each DNS label: `[a-z0-9-]`, non-empty, ≤ 63 chars, no leading/trailing `-`
///
/// Returns the normalized (lowercase) FQSN on success, or an error message.
pub fn validate_mint_fqsn(fqsn: &str) -> Result<String, String> {
    if fqsn.is_empty() {
        return Err("FQSN cannot be empty".to_string());
    }

    if fqsn.len() > 253 {
        return Err("FQSN exceeds 253 characters".to_string());
    }

    // Reject any control characters, whitespace, or path separators
    if fqsn.chars().any(|c| {
        c.is_whitespace()
            || c == '\r'
            || c == '\n'
            || c == '\0'
            || c == '*'
            || c == '/'
            || c == '\\'
    }) {
        return Err(
            "FQSN contains forbidden characters (whitespace, *, /, \\, or control chars)"
                .to_string(),
        );
    }

    // Reject path traversal
    if fqsn.contains("..") {
        return Err("FQSN contains path traversal (..)".to_string());
    }

    let fqsn_lower = fqsn.to_lowercase();

    // Must end with .ztlp
    if !fqsn_lower.ends_with(".ztlp") {
        return Err("FQSN must end with .ztlp".to_string());
    }

    // Strip .ztlp suffix for label validation
    let name_part = &fqsn_lower[..fqsn_lower.len() - 5]; // .ztlp = 5 chars

    if name_part.is_empty() {
        return Err("FQSN must have at least 2 labels before .ztlp".to_string());
    }

    // Split into labels and validate each
    let labels: Vec<&str> = name_part.split('.').collect();
    if labels.len() < 2 {
        return Err("FQSN must have at least 2 labels before .ztlp".to_string());
    }

    for label in &labels {
        if label.is_empty() {
            return Err("FQSN label cannot be empty".to_string());
        }
        if label.len() > 63 {
            return Err("FQSN label exceeds 63 characters".to_string());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("FQSN label cannot start or end with '-'".to_string());
        }
        if !label
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            return Err("FQSN label contains invalid characters (must be [a-z0-9-])".to_string());
        }
    }

    Ok(fqsn_lower)
}

/// Authorize a FQSN for a given UID by checking the root-owned allowlist.
///
/// The allowlist is at `<base_dir>/<uid>/allowed-fqsns` (one FQSN per line, `#` for comments).
/// Fails closed: if the allowlist is missing or unreadable, authorization is denied.
///
/// # Arguments
/// * `base_dir` - Base directory containing per-UID subdirs (typically `/etc/ztlp/enrollment`)
/// * `uid` - User ID to authorize
/// * `fqsn` - FQSN to check
///
/// # Returns
/// * `Ok(())` if the FQSN is in the allowlist
/// * `Err(msg)` if the FQSN is not authorized or the allowlist is missing
pub fn authorize_fqsn_for_uid(base_dir: &Path, uid: u32, fqsn: &str) -> Result<(), String> {
    // First validate the FQSN itself
    let normalized = validate_mint_fqsn(fqsn)?;

    // Build path to the allowlist file
    let uid_dir = base_dir.join(uid.to_string());
    let allowlist_path = uid_dir.join("allowed-fqsns");

    // Read the allowlist (fail-closed if missing/unreadable)
    let content = match std::fs::read_to_string(&allowlist_path) {
        Ok(c) => c,
        Err(e) => {
            return Err(format!(
                "mint_unauthorized: cannot read allowlist at {}: {}",
                allowlist_path.display(),
                e
            ));
        }
    };

    // Parse lines: skip empty and # comments, normalize to lowercase
    let allowed: Vec<String> = content
        .lines()
        .map(|line| line.trim())
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| line.to_lowercase())
        .collect();

    // Check if normalized FQSN is in the allowlist
    if allowed.contains(&normalized) {
        Ok(())
    } else {
        Err(format!(
            "mint_unauthorized: caller uid {} not authorized for {}",
            uid, fqsn
        ))
    }
}

/// Render a systemd-resolved drop-in config for ZTLP split-DNS.
///
/// # Arguments
/// * `dns_listen` - DNS listen address (e.g., `127.0.0.53:5353`)
/// * `domains` - Domains to route to the ZTLP DNS stub (e.g., `&["ztlp", "example.ztlp"]`)
///
/// # Returns
/// Valid systemd drop-in config as a string.
///
/// # Example
/// ```
/// use ztlp_proto::agent::linux_helper::render_resolved_dropin;
/// let config = render_resolved_dropin("127.0.0.53:5353", &["example.ztlp", "ztlp"]);
/// assert!(config.contains("DNS=127.0.0.53:5353"));
/// assert!(config.contains("Domains=~example.ztlp ~ztlp"));
/// ```
pub fn render_resolved_dropin(dns_listen: &str, domains: &[&str]) -> String {
    // Build the Domains= line with ~ prefix for each domain
    let domains_formatted: Vec<String> = domains
        .iter()
        .map(|d| {
            // Strip any leading ~ or . before adding ~
            let cleaned = d.trim_start_matches('~').trim_start_matches('.');
            format!("~{}", cleaned)
        })
        .collect();

    let domains_line = domains_formatted.join(" ");

    // DNSSEC=no is scoped to the ZTLP drop-in per LNX-1 §2.2: ZTLP's internal
    // DNS stub does not implement DNSSEC validation, so DNSSEC must be disabled
    // for .ztlp domains only. This is NOT a host-wide DNSSEC disable — other
    // resolvers and domains continue using the system DNSSEC policy. Use
    // DNSSEC=allow-downgrade instead if host-wide DNSSEC is required and the
    // ZTLP stub can be configured to accept downgraded responses.
    format!(
        r#"[Resolve]
DNS={}
Domains={}
DNSSEC=no
"#,
        dns_listen, domains_line
    )
}

/// Parsed MINT request from the helper socket.
///
/// Protocol: `MINT <fqsn>\n`
///
/// # Security
/// The FQSN is validated before parsing completes. Wildcards, path traversal, and
/// malformed hostnames are rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperMintRequest {
    pub fqsn: String,
}

impl HelperMintRequest {
    /// Parse a MINT request line.
    ///
    /// Expects exactly two tokens: `["MINT", "<fqsn>"]`
    ///
    /// # Returns
    /// * `Ok(Self)` if the line is a valid MINT request
    /// * `Err(msg)` if the line is malformed or the FQSN is invalid
    pub fn parse(line: &str) -> Result<Self, String> {
        let tokens: Vec<&str> = line.split_ascii_whitespace().collect();

        if tokens.len() != 2 {
            return Err(format!(
                "Invalid MINT request: expected 2 tokens, got {}",
                tokens.len()
            ));
        }

        if tokens[0] != "MINT" {
            return Err(format!(
                "Invalid MINT request: expected verb 'MINT', got '{}'",
                tokens[0]
            ));
        }

        let fqsn = validate_mint_fqsn(tokens[1])?;

        Ok(Self { fqsn })
    }
}

/// Render the systemd unit file for `ztlp-helper.service`.
///
/// This is the root-owned helper service that binds privileged ports, runs the DNS stub,
/// and handles certificate minting.
pub fn render_helper_systemd_unit() -> &'static str {
    r#"[Unit]
Description=ZTLP Helper — Privileged Port Broker and DNS Stub
After=network-online.target systemd-resolved.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/ztlp agent helper --foreground
Restart=always
RestartSec=5

# Security hardening
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
# /etc/resolv.conf may be a symlink to /run/systemd/resolve/resolv.conf;
# list both the file and its target so ProtectSystem=strict does not block
# fallback DNS writes (§2.3).
ReadWritePaths=/run/ztlp -/etc/systemd/resolved.conf.d /etc/resolv.conf -/run/systemd/resolve
RuntimeDirectory=ztlp
StateDirectory=ztlp
PrivateTmp=yes
ProtectKernelTunables=yes

# Only the capabilities needed
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN

[Install]
WantedBy=multi-user.target
"#
}

/// Render the systemd user unit template for `ztlp-agent@.service`.
///
/// This is the per-user agent service that runs unprivileged, owns `~/.ztlp`,
/// and connects to the helper via Unix socket.
pub fn render_user_agent_systemd_unit() -> &'static str {
    r#"[Unit]
Description=ZTLP Agent — Encrypted Network Overlay (user %i)
After=network-online.target ztlp-helper.service
Wants=network-online.target

[Service]
Type=simple
Environment=HOME=%h
Environment=ZTLP_HELPER_SOCKET=/run/ztlp/helper.sock
ExecStartPre=/bin/mkdir -p %h/.ztlp
ExecStart=/usr/local/bin/ztlp agent start --foreground
Restart=always
RestartSec=5

# Security hardening
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=-%h/.ztlp
RuntimeDirectory=ztlp
StateDirectory=ztlp
PrivateTmp=yes

[Install]
WantedBy=default.target
"#
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;

    #[test]
    fn test_validate_mint_fqsn_valid() {
        assert!(validate_mint_fqsn("app.example.ztlp").is_ok());
        assert!(validate_mint_fqsn("db-01.corp.ztlp").is_ok());
        assert!(validate_mint_fqsn("a.b.ztlp").is_ok());
        assert!(validate_mint_fqsn("test-123.example.ztlp").is_ok());
    }

    #[test]
    fn test_validate_mint_fqsn_rejects_wildcards() {
        assert!(validate_mint_fqsn("*.example.ztlp").is_err());
        assert!(validate_mint_fqsn("app.*.ztlp").is_err());
        assert!(validate_mint_fqsn("*.*.ztlp").is_err());
    }

    #[test]
    fn test_validate_mint_fqsn_rejects_path_traversal() {
        assert!(validate_mint_fqsn("../etc/passwd.ztlp").is_err());
        assert!(validate_mint_fqsn("app.example.ztlp/../foo").is_err());
        assert!(validate_mint_fqsn("app\\example.ztlp").is_err());
    }

    #[test]
    fn test_validate_mint_fqsn_rejects_non_ztlp() {
        assert!(validate_mint_fqsn("app.example.com").is_err());
        assert!(validate_mint_fqsn("app.example").is_err());
    }

    #[test]
    fn test_validate_mint_fqsn_rejects_control_chars() {
        assert!(validate_mint_fqsn("").is_err());
        assert!(validate_mint_fqsn("app.example.ztlp\r\nEvil: 1").is_err());
        assert!(validate_mint_fqsn("app.example.ztlp\nfoo").is_err());
        assert!(validate_mint_fqsn("app.example.ztlp	bar").is_err());
    }

    #[test]
    fn test_validate_mint_fqsn_rejects_too_long() {
        let long_name = "a".repeat(250);
        let fqsn = format!("{}.example.ztlp", long_name);
        assert!(validate_mint_fqsn(&fqsn).is_err());
    }

    #[test]
    fn test_validate_mint_fqsn_rejects_bad_labels() {
        // Empty label
        assert!(validate_mint_fqsn("app..example.ztlp").is_err());

        // Label too long (> 63 chars)
        let long_label = "a".repeat(64);
        let fqsn = format!("{}.example.ztlp", long_label);
        assert!(validate_mint_fqsn(&fqsn).is_err());

        // Leading/trailing dash
        assert!(validate_mint_fqsn("-app.example.ztlp").is_err());
        assert!(validate_mint_fqsn("app-.example.ztlp").is_err());

        // Invalid characters (underscore is not allowed)
        assert!(validate_mint_fqsn("app_example.example.ztlp").is_err());
    }

    #[test]
    fn test_validate_mint_fqsn_requires_two_labels() {
        assert!(validate_mint_fqsn("app.ztlp").is_err());
        assert!(validate_mint_fqsn(".ztlp").is_err());
        assert!(validate_mint_fqsn("app.example.ztlp").is_ok());
    }

    #[test]
    fn test_validate_mint_fqsn_normalizes_to_lowercase() {
        // Uppercase input is normalized to lowercase and accepted
        let result = validate_mint_fqsn("APP.EXAMPLE.ZTLP");
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), "app.example.ztlp");
    }

    #[test]
    fn test_authorize_fqsn_for_uid_allows_valid_entries() {
        let dir = tempfile::tempdir().unwrap();
        let uid_dir = dir.path().join("1000");
        fs::create_dir_all(&uid_dir).unwrap();

        let allowlist = uid_dir.join("allowed-fqsns");
        let mut file = fs::File::create(&allowlist).unwrap();
        writeln!(file, "app.example.ztlp").unwrap();
        writeln!(file, "# comment line").unwrap();
        writeln!(file, "admin.example.ztlp").unwrap();
        writeln!(file, "").unwrap();

        assert!(authorize_fqsn_for_uid(dir.path(), 1000, "app.example.ztlp").is_ok());
        assert!(authorize_fqsn_for_uid(dir.path(), 1000, "admin.example.ztlp").is_ok());
    }

    #[test]
    fn test_authorize_fqsn_for_uid_rejects_unlisted() {
        let dir = tempfile::tempdir().unwrap();
        let uid_dir = dir.path().join("1000");
        fs::create_dir_all(&uid_dir).unwrap();

        let allowlist = uid_dir.join("allowed-fqsns");
        let mut file = fs::File::create(&allowlist).unwrap();
        writeln!(file, "app.example.ztlp").unwrap();

        assert!(authorize_fqsn_for_uid(dir.path(), 1000, "other.example.ztlp").is_err());
    }

    #[test]
    fn test_authorize_fqsn_for_uid_fails_closed_missing_allowlist() {
        let dir = tempfile::tempdir().unwrap();
        // No uid dir created

        assert!(authorize_fqsn_for_uid(dir.path(), 1000, "app.example.ztlp").is_err());
    }

    #[test]
    fn test_authorize_fqsn_for_uid_fails_closed_wrong_uid() {
        let dir = tempfile::tempdir().unwrap();
        let uid_dir = dir.path().join("1000");
        fs::create_dir_all(&uid_dir).unwrap();

        let allowlist = uid_dir.join("allowed-fqsns");
        let mut file = fs::File::create(&allowlist).unwrap();
        writeln!(file, "app.example.ztlp").unwrap();

        // UID 1001 has no allowlist
        assert!(authorize_fqsn_for_uid(dir.path(), 1001, "app.example.ztlp").is_err());
    }

    #[test]
    fn test_render_resolved_dropin() {
        let config = render_resolved_dropin("127.0.0.53:5353", &["example.ztlp", "ztlp"]);

        assert!(config.contains("[Resolve]"));
        assert!(config.contains("DNS=127.0.0.53:5353"));
        assert!(config.contains("Domains=~example.ztlp ~ztlp"));
        assert!(config.contains("DNSSEC=no"));
    }

    #[test]
    fn test_render_resolved_dropin_strips_leading_tilde() {
        let config = render_resolved_dropin("127.0.0.53:5353", &["~example.ztlp", ".ztlp"]);

        assert!(config.contains("Domains=~example.ztlp ~ztlp"));
    }

    #[test]
    fn test_helper_mint_request_parse_valid() {
        let req = HelperMintRequest::parse("MINT app.example.ztlp").unwrap();
        assert_eq!(req.fqsn, "app.example.ztlp");
    }

    #[test]
    fn test_helper_mint_request_parse_rejects_wrong_verb() {
        assert!(HelperMintRequest::parse("BIND 127.100.0.1 443").is_err());
        assert!(HelperMintRequest::parse("LISTEN app.example.ztlp").is_err());
    }

    #[test]
    fn test_helper_mint_request_parse_rejects_invalid_fqsn() {
        assert!(HelperMintRequest::parse("MINT *.example.ztlp").is_err());
        assert!(HelperMintRequest::parse("MINT app.example.com").is_err());
    }

    #[test]
    fn test_helper_mint_request_parse_rejects_extra_tokens() {
        assert!(HelperMintRequest::parse("MINT app.example.ztlp extra").is_err());
        assert!(HelperMintRequest::parse("MINT").is_err());
    }

    #[test]
    fn test_render_helper_systemd_unit() {
        let unit = render_helper_systemd_unit();

        assert!(unit.contains("[Unit]"));
        assert!(unit.contains("Description=ZTLP Helper"));
        assert!(unit.contains("ExecStart=/usr/local/bin/ztlp agent helper --foreground"));
        assert!(unit.contains("NoNewPrivileges=yes"));
        assert!(unit.contains("ProtectSystem=strict"));
        assert!(unit.contains("CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN"));
    }

    #[test]
    fn test_render_user_agent_systemd_unit() {
        let unit = render_user_agent_systemd_unit();

        assert!(unit.contains("[Unit]"));
        assert!(unit.contains("Description=ZTLP Agent"));
        assert!(unit.contains("user %i"));
        assert!(unit.contains("ExecStart=/usr/local/bin/ztlp agent start"));
        assert!(unit.contains("NoNewPrivileges=yes"));
        assert!(unit.contains("ProtectSystem=strict"));
        assert!(unit.contains("ReadWritePaths=-%h/.ztlp"));
    }
}
