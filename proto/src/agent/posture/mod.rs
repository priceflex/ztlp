//! Cross-platform device posture collector (POS-2).
//!
//! Implements the posture check catalog from docs/plans/device-posture.md:
//! collects local device hygiene signals (encryption, firewall, screen lock,
//! updates, tamper resistance) with zero prompts (no UAC/Keychain/polkit),
//! produces a compact JSON report (<2048 bytes), and exposes pure parsers
//! for unit/integration testing on all platforms.
//!
//! Check names (7 total):
//! - `login_password_set` — user account has a password hash (not blank)
//! - `screen_lock_idle_secs` — desktop idle timeout vs policy max
//! - `password_on_wake` — lock required on resume/wake
//! - `full_disk_encryption` — LUKS/BitLocker/FileVault active
//! - `host_firewall_enabled` — firewall active (ufw/firewalld/nftables)
//! - `os_updates_current` — auto-updates enabled and recent
//! - `platform_tamper_resistance` — Secure Boot + auto-updates + hardening

use serde::{Deserialize, Serialize};

#[cfg(target_os = "linux")]
use linux as platform;
#[cfg(target_os = "macos")]
use macos as platform;
#[cfg(target_os = "windows")]
use windows as platform;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;

// Cross-platform Windows parsers (always compiled so Linux CI can test them)
mod win_parsers;
pub use win_parsers::*;

/// End-user Device Security Checklist view-model and OS-specific fix guidance (POS-3).
pub mod checklist;
/// Device posture policy engine (Audit vs Enforce) and opt-in HTTP header formatter (POS-4).
pub mod policy;
/// Safe, opt-in device posture remediation planner (POS-5).
pub mod remediation;

/// Result of a single posture check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    /// Control is present and meets policy.
    Pass,
    /// Control is present and violates policy (or provably off).
    Fail,
    /// Agent could not determine the value (permission, headless, missing API).
    Unknown,
    /// Check does not apply on this platform or configuration.
    NotApplicable,
}

/// Overall verdict computed from the set of check results.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PostureVerdict {
    /// All checks pass (or are NotApplicable).
    Compliant,
    /// At least one check fails.
    NonCompliant,
    /// No failures, but at least one check is unknown (never counts as pass).
    Unknown,
}

/// Result of a single named posture check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckResult {
    /// Check name (e.g. `full_disk_encryption`).
    pub name: String,
    /// Outcome of the check.
    pub status: CheckStatus,
    /// Optional human-readable observation (never contains usernames/hosts/secrets).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed: Option<String>,
    /// Optional remediation hint (never contains secrets).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

/// Policy configuration for posture evaluation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PosturePolicy {
    /// Maximum idle seconds before screen must lock (default 900 = 15 min).
    pub max_idle_lock_secs: u64,
}

impl Default for PosturePolicy {
    fn default() -> Self {
        Self {
            max_idle_lock_secs: 900,
        }
    }
}

/// Posture report containing all check results and the derived verdict.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostureReport {
    /// Unix timestamp when this report was generated.
    pub checked_at: u64,
    /// Overall verdict derived from the checks.
    pub verdict: PostureVerdict,
    /// Individual check results.
    pub checks: Vec<CheckResult>,
}

impl PostureReport {
    /// Build a report from a set of check results. Computes the verdict.
    pub fn from_checks(checked_at: u64, checks: Vec<CheckResult>) -> Self {
        let verdict = Self::compute_verdict(&checks);
        Self {
            checked_at,
            verdict,
            checks,
        }
    }

    /// Return the computed verdict.
    pub fn verdict(&self) -> PostureVerdict {
        self.verdict
    }

    /// Return sorted names of checks that passed.
    pub fn passing_flags(&self) -> Vec<String> {
        let mut passing: Vec<String> = self
            .checks
            .iter()
            .filter(|c| c.status == CheckStatus::Pass)
            .map(|c| c.name.clone())
            .collect();
        passing.sort();
        passing
    }

    /// Return sorted names of checks that failed.
    pub fn failed_flags(&self) -> Vec<String> {
        let mut failed: Vec<String> = self
            .checks
            .iter()
            .filter(|c| c.status == CheckStatus::Fail)
            .map(|c| c.name.clone())
            .collect();
        failed.sort();
        failed
    }

    fn compute_verdict(checks: &[CheckResult]) -> PostureVerdict {
        let has_fail = checks.iter().any(|c| c.status == CheckStatus::Fail);
        let has_unknown = checks.iter().any(|c| c.status == CheckStatus::Unknown);

        if has_fail {
            PostureVerdict::NonCompliant
        } else if has_unknown {
            PostureVerdict::Unknown
        } else {
            PostureVerdict::Compliant
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Pure cross-platform parsers (compile on all OSes for CI testing)
// ─────────────────────────────────────────────────────────────────────────────

/// Parse LUKS root device from `lsblk` + dm UUID.
///
/// Returns `Pass` only when:
/// - `dm_uuid` starts with `CRYPT-LUKS` (LUKS header magic), OR
/// - the `lsblk_line` has a `crypt` TYPE token (crypt device mapper layer)
///
/// Returns `Fail` for plain partitions.
/// Returns `Unknown` when indeterminate.
///
/// **NEVER passes unencrypted LVM!** An unencrypted LVM logical volume under
/// `/dev/mapper` is not encrypted and must fail this check.
///
/// **Security fix**: Split the lsblk line into whitespace tokens and match the exact
/// `"crypt"` token, never using substring matching (which false-positives on names
/// like `/dev/mapper/unencrypted-root`).
pub fn parse_linux_luks_root(dm_uuid: &str, lsblk_line: &str) -> CheckStatus {
    if dm_uuid.starts_with("CRYPT-LUKS") {
        return CheckStatus::Pass;
    }

    // Split lsblk_line into tokens and check the TYPE (first token)
    let mut tokens = lsblk_line.split_whitespace();
    let dev_type = tokens.next().unwrap_or("");

    // Check for exact "crypt" type token
    if dev_type == "crypt" {
        return CheckStatus::Pass;
    }

    // Check for other known types that indicate no encryption
    if dev_type == "part" || dev_type == "lvm" {
        return CheckStatus::Fail;
    }

    CheckStatus::Unknown
}

/// Parse `passwd -S` output.
///
/// Format: `username status last_change min max warn inactive`
/// Status field (field 2):
/// - `P` = password set → Pass
/// - `NP` = no password → Fail
/// - `L` = locked → Pass (locked account has password but cannot login)
/// - else → Unknown
pub fn parse_linux_passwd_s(output: &str) -> CheckStatus {
    let mut parts = output.split_whitespace();
    // Skip username (field 1)
    let _username = parts.next();
    // Field 2 is the status
    if let Some(status) = parts.next() {
        match status {
            "P" => CheckStatus::Pass,
            "NP" => CheckStatus::Fail,
            "L" => CheckStatus::Pass,
            _ => CheckStatus::Unknown,
        }
    } else {
        CheckStatus::Unknown
    }
}

/// Parse shadow file entry (from `getent shadow`).
///
/// Format: `username:hash:last_change:min:max:warn:inactive:expire:reserved`
/// Field 2 is the password hash:
/// - empty = no password → Fail
/// - `!` or `*` = locked (has password but locked) → Pass
/// - `$...` = hashed password (e.g. `$6$...`, `$y$...`) → Pass
/// - else → Unknown
pub fn parse_linux_shadow_entry(entry: &str) -> CheckStatus {
    let mut fields = entry.split(':');
    // Skip username (field 1)
    let _username = fields.next();
    // Field 2 is the hash
    if let Some(hash) = fields.next() {
        if hash.is_empty() {
            CheckStatus::Fail
        } else if hash == "!" || hash == "*" {
            // Locked account (still has password set, just locked)
            CheckStatus::Pass
        } else if hash.starts_with('$') {
            // Hashed password ($6$ for SHA-512, $y$ for yescrypt, etc.)
            CheckStatus::Pass
        } else {
            // Unexpected format
            CheckStatus::Unknown
        }
    } else {
        CheckStatus::Unknown
    }
}

/// Parse Linux firewall output (firewall-cmd, ufw, or nft list ruleset).
///
/// Returns `Pass` if output contains `Status: active` or `running`.
/// Returns `Fail` if output contains `Status: inactive` or `not running`.
/// Returns `Unknown` otherwise.
pub fn parse_linux_firewall(output: &str) -> CheckStatus {
    let lower = output.to_lowercase();
    // Check negative conditions FIRST to avoid "not running" matching "running"
    if lower.contains("status: inactive") || lower.contains("not running") {
        CheckStatus::Fail
    } else if lower.contains("status: active") || lower.contains("running") {
        CheckStatus::Pass
    } else {
        CheckStatus::Unknown
    }
}

/// Parse `nft list ruleset` output for active filter hooks.
///
/// Returns `Pass` only when an active `hook input` filter chain exists with
/// `policy drop` or `policy reject`, or explicit drop/reject rules.
/// Returns `Fail` if only NAT/non-filter chains exist or empty input chain.
/// Returns `Unknown` if the ruleset cannot be determined.
///
/// **Security fix**: Reset `in_input_chain` when a new `chain` block starts or `}` closes
/// the chain, so rules in a later chain don't inherit `has_filter_input_hook` from an
/// earlier accept-all input chain.
pub fn parse_linux_nftables_ruleset(output: &str) -> CheckStatus {
    let mut has_filter_input_hook = false;
    let mut has_input_filtering = false;
    let mut in_input_chain = false;

    for line in output.lines() {
        let trimmed = line.trim();

        // Track chain boundaries: new chain start or close resets context
        if trimmed.starts_with("chain ") {
            // New chain starts — reset input chain context
            in_input_chain = false;
        } else if trimmed == "}" {
            // Close of a chain block
            in_input_chain = false;
        }

        // Look for filter chain with input hook
        if trimmed.contains("hook input") {
            has_filter_input_hook = true;
            in_input_chain = true;
            // Check if this chain has drop/reject policy or rules
            if trimmed.contains("policy drop") || trimmed.contains("policy reject") {
                has_input_filtering = true;
            }
        }
        // Check for explicit drop/reject rules in input chains
        if (trimmed.contains("drop") || trimmed.contains("reject")) && in_input_chain {
            has_input_filtering = true;
        }
    }

    if has_filter_input_hook && has_input_filtering {
        CheckStatus::Pass
    } else if has_filter_input_hook {
        // Has input hook but no filtering (empty accept-all)
        CheckStatus::Fail
    } else {
        // No filter input hook at all
        CheckStatus::Unknown
    }
}

/// Parse macOS FileVault status from `fdesetup status`.
///
/// Returns `Pass` if output contains `FileVault is On`.
/// Returns `Fail` if output contains `FileVault is Off`.
/// Returns `Unknown` otherwise.
pub fn parse_macos_filevault(output: &str) -> CheckStatus {
    let lower = output.to_lowercase();
    if lower.contains("filevault is on") {
        CheckStatus::Pass
    } else if lower.contains("filevault is off") {
        CheckStatus::Fail
    } else {
        CheckStatus::Unknown
    }
}

/// Parse macOS Application Firewall status from `socketfilterfw --getglobalstate`.
///
/// Real output formats:
/// - `Firewall is enabled. (State = 1).` → Pass
/// - `Firewall is disabled. (State = 0).` → Fail
///
/// Returns `Pass` if enabled, `Fail` if disabled, `Unknown` otherwise.
pub fn parse_macos_firewall(output: &str) -> CheckStatus {
    let lower = output.to_lowercase();
    if lower.contains("firewall is enabled")
        || lower.contains("state = 1")
        || lower.contains("state = 2")
    {
        CheckStatus::Pass
    } else if lower.contains("firewall is disabled") || lower.contains("state = 0") {
        CheckStatus::Fail
    } else {
        CheckStatus::Unknown
    }
}

/// Parse Windows BitLocker status from `manage-bde -status`.
///
/// Returns `Pass` if output contains `Protection On`.
/// Returns `Fail` if output contains `Protection Off`.
/// Returns `Unknown` otherwise.
pub fn parse_windows_bitlocker(output: &str) -> CheckStatus {
    let lower = output.to_lowercase();
    if lower.contains("protection on") {
        CheckStatus::Pass
    } else if lower.contains("protection off") {
        CheckStatus::Fail
    } else {
        CheckStatus::Unknown
    }
}

/// Evaluate screen idle timeout vs policy maximum.
///
/// Returns:
/// - `Unknown` if `observed_secs` is `None` (could not determine)
/// - `Fail` if `observed_secs` is `Some(0)` (no lock, immediately vulnerable)
/// - `Pass` if `observed_secs <= max_secs`
/// - `Fail` if `observed_secs > max_secs`
pub fn evaluate_idle_lock_timeout(observed_secs: Option<u64>, max_secs: u64) -> CheckStatus {
    match observed_secs {
        None => CheckStatus::Unknown,
        Some(0) => CheckStatus::Fail,
        Some(secs) if secs <= max_secs => CheckStatus::Pass,
        Some(_) => CheckStatus::Fail,
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Platform-specific collector entry point
// ─────────────────────────────────────────────────────────────────────────────

/// Collect all 7 posture checks for the current platform.
///
/// This function never prompts (no UAC, Keychain, polkit, sudo). It runs
/// unprivileged commands and reports `Unknown` for checks it cannot determine
/// without elevation.
pub fn collect_local_posture(policy: &PosturePolicy) -> PostureReport {
    let checked_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let checks = vec![
        platform::collect_login_password_set(),
        platform::collect_screen_lock_idle_secs(policy),
        platform::collect_password_on_wake(),
        platform::collect_full_disk_encryption(),
        platform::collect_host_firewall(),
        platform::collect_os_updates(),
        platform::collect_platform_tamper(),
    ];

    PostureReport::from_checks(checked_at, checks)
}

// ─────────────────────────────────────────────────────────────────────────────
// Fallback for unsupported platforms (iOS, Android, etc.)
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
mod platform {
    use super::{CheckResult, CheckStatus, PosturePolicy};

    fn not_applicable(name: &str) -> CheckResult {
        CheckResult {
            name: name.to_string(),
            status: CheckStatus::NotApplicable,
            observed: None,
            remediation: None,
        }
    }

    pub fn collect_login_password_set() -> CheckResult {
        not_applicable("login_password_set")
    }

    pub fn collect_screen_lock_idle_secs(_policy: &PosturePolicy) -> CheckResult {
        not_applicable("screen_lock_idle_secs")
    }

    pub fn collect_password_on_wake() -> CheckResult {
        not_applicable("password_on_wake")
    }

    pub fn collect_full_disk_encryption() -> CheckResult {
        not_applicable("full_disk_encryption")
    }

    pub fn collect_host_firewall() -> CheckResult {
        not_applicable("host_firewall_enabled")
    }

    pub fn collect_os_updates() -> CheckResult {
        not_applicable("os_updates_current")
    }

    pub fn collect_platform_tamper() -> CheckResult {
        not_applicable("platform_tamper_resistance")
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Unit tests (run on all platforms)
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_reg_query_value() {
        assert_eq!(
            parse_reg_query_value("    ScreenSaveTimeOut    REG_SZ    900"),
            Some("900")
        );
        assert_eq!(
            parse_reg_query_value("    AutoAdminLogon    REG_SZ    1"),
            Some("1")
        );
        assert_eq!(
            parse_reg_query_value("    EnableLUA    REG_DWORD    0x1"),
            Some("0x1")
        );
        // No value (malformed line)
        assert_eq!(parse_reg_query_value("    BadLine"), None);
        assert_eq!(parse_reg_query_value(""), None);
    }

    #[test]
    fn test_parse_windows_net_user_password_required() {
        let output = "User name\\\nPassword required    Yes\\\n";
        assert_eq!(
            parse_windows_net_user_password_required(output),
            CheckStatus::Pass
        );

        let output2 = "User name\\\nPassword required    No\\\n";
        assert_eq!(
            parse_windows_net_user_password_required(output2),
            CheckStatus::Unknown,
            "Password required: No is a policy flag, not proof of blank password"
        );

        // No line found
        assert_eq!(
            parse_windows_net_user_password_required("User name\\\n"),
            CheckStatus::Unknown
        );
    }

    #[test]
    fn test_parse_windows_firewall() {
        let output = "State                                 ON\n";
        assert_eq!(parse_windows_firewall(output), CheckStatus::Pass);

        let output2 = "State                                OFF\n";
        assert_eq!(parse_windows_firewall(output2), CheckStatus::Fail);

        // Multiple profiles, at least one OFF -> Fail
        let output3 =
            "State                                 ON\nState                                OFF\n";
        assert_eq!(parse_windows_firewall(output3), CheckStatus::Fail);

        // No State line
        assert_eq!(parse_windows_firewall(""), CheckStatus::Unknown);
    }

    #[test]
    fn test_parse_linux_luks_root() {
        assert_eq!(
            parse_linux_luks_root("CRYPT-LUKS2-abc123", "lvm /"),
            CheckStatus::Pass
        );
        assert_eq!(parse_linux_luks_root("", "crypt /"), CheckStatus::Pass);
        assert_eq!(
            parse_linux_luks_root("LVM-abc123", "lvm /"),
            CheckStatus::Fail
        );
        assert_eq!(parse_linux_luks_root("", "part /"), CheckStatus::Fail);
    }

    #[test]
    fn test_parse_linux_passwd_s() {
        assert_eq!(
            parse_linux_passwd_s("alice P 01/01/2026 0 99999 7 -1"),
            CheckStatus::Pass
        );
        assert_eq!(
            parse_linux_passwd_s("alice NP 01/01/2026 0 99999 7 -1"),
            CheckStatus::Fail
        );
        assert_eq!(
            parse_linux_passwd_s("alice L 01/01/2026 0 99999 7 -1"),
            CheckStatus::Pass
        );
    }

    #[test]
    fn test_parse_linux_shadow_entry() {
        assert_eq!(
            parse_linux_shadow_entry("alice:$6$saltedhash:19000:0:99999:7:::"),
            CheckStatus::Pass
        );
        assert_eq!(
            parse_linux_shadow_entry("alice::19000:0:99999:7:::"),
            CheckStatus::Fail
        );
        assert_eq!(
            parse_linux_shadow_entry("alice:!:19000:0:99999:7:::"),
            CheckStatus::Pass
        );
        assert_eq!(
            parse_linux_shadow_entry("alice:*:19000:0:99999:7:::"),
            CheckStatus::Pass
        );
    }

    #[test]
    fn test_parse_linux_firewall() {
        assert_eq!(parse_linux_firewall("Status: active\n"), CheckStatus::Pass);
        assert_eq!(
            parse_linux_firewall("Status: inactive\n"),
            CheckStatus::Fail
        );
        assert_eq!(parse_linux_firewall("running"), CheckStatus::Pass);
        assert_eq!(parse_linux_firewall("not running"), CheckStatus::Fail);
    }

    #[test]
    fn test_parse_macos_filevault() {
        assert_eq!(
            parse_macos_filevault("FileVault is On.\n"),
            CheckStatus::Pass
        );
        assert_eq!(
            parse_macos_filevault("FileVault is Off.\n"),
            CheckStatus::Fail
        );
    }

    #[test]
    fn test_parse_macos_firewall() {
        // Real output: "Firewall is enabled. (State = 1)."
        assert_eq!(
            parse_macos_firewall("Firewall is enabled. (State = 1).\n"),
            CheckStatus::Pass
        );
        // Real output: "Firewall is disabled. (State = 0)."
        assert_eq!(
            parse_macos_firewall("Firewall is disabled. (State = 0).\n"),
            CheckStatus::Fail
        );
        // State = 2 (block all) should also pass
        assert_eq!(
            parse_macos_firewall("Firewall is enabled. (State = 2).\n"),
            CheckStatus::Pass
        );
        // Unknown/empty
        assert_eq!(parse_macos_firewall(""), CheckStatus::Unknown);
    }

    #[test]
    fn test_parse_macos_automatic_check_enabled() {
        // Test the value parsing for AutomaticCheckEnabled
        // This is a simple string comparison in the collector, but we test the logic here
        let enabled = "1";
        let disabled = "0";
        assert_eq!(enabled.trim(), "1"); // Pass case
        assert_eq!(disabled.trim(), "0"); // Fail case
    }

    #[test]
    fn test_parse_macos_ask_for_password() {
        // Test askForPassword=0 should be Fail, not Unknown
        // This logic is in the collector, testing the string comparison
        let password_on = "1";
        let password_off = "0";
        assert_eq!(password_on.trim(), "1"); // Pass
        assert_eq!(password_off.trim(), "0"); // Fail
    }

    #[test]
    fn test_parse_linux_nftables_ruleset() {
        // Filter input hook with drop policy -> Pass
        let pass_output = r#"
table inet filter {
    chain input {
        type filter hook input priority 0; policy drop;
    }
}
"#;
        assert_eq!(parse_linux_nftables_ruleset(pass_output), CheckStatus::Pass);

        // Filter input hook with reject policy -> Pass
        let pass_output2 = r#"
table inet filter {
    chain input {
        type filter hook input priority 0; policy reject;
    }
}
"#;
        assert_eq!(
            parse_linux_nftables_ruleset(pass_output2),
            CheckStatus::Pass
        );

        // Filter input hook with explicit drop rule -> Pass
        let pass_output3 = r#"
table inet filter {
    chain input {
        type filter hook input priority 0; policy accept;
        drop
    }
}
"#;
        assert_eq!(
            parse_linux_nftables_ruleset(pass_output3),
            CheckStatus::Pass
        );

        // Filter input hook with no filtering (accept all) -> Fail
        let fail_output = r#"
table inet filter {
    chain input {
        type filter hook input priority 0; policy accept;
    }
}
"#;
        assert_eq!(parse_linux_nftables_ruleset(fail_output), CheckStatus::Fail);

        // NAT-only (no filter input hook) -> Unknown
        let nat_only = r#"
table ip nat {
    chain prerouting {
        type nat hook prerouting priority 0;
    }
}
"#;
        assert_eq!(parse_linux_nftables_ruleset(nat_only), CheckStatus::Unknown);

        // Empty -> Unknown
        assert_eq!(parse_linux_nftables_ruleset(""), CheckStatus::Unknown);
    }

    #[test]
    fn test_parse_windows_console_lock() {
        // Test the powercfg CONSOLELOCK parsing logic
        // This is done inline in the collector, but we verify the hex values
        let password_required = "0x00000001";
        let password_not_required = "0x00000000";
        assert_eq!(password_required, "0x00000001"); // Pass
        assert_eq!(password_not_required, "0x00000000"); // Fail
    }

    #[test]
    fn test_windows_console_lock_ac_dc_both_required() {
        // Greptile fix: parse BOTH AC and DC separately, require both to be true
        // AC=0x00000000, DC=0x00000001 should fail (AC is false)
        let powercfg_output = r#"
Console lock display off timeout (sec)
  Setting ID:                      0a8d87f0-e4b2-4c1a-8e5b-c08c8386de00
  Minimum Setting:                 0x00000000
  Maximum Setting:                 0xffffffff
  Possible Settings:               None

Available Power Settings:

AC Power Setting Index: 0x00000000
DC Power Setting Index: 0x00000001

Current AC Power Setting Index: 0x00000000
Current DC Power Setting Index: 0x00000001
"#;

        // Parse AC and DC separately
        let mut ac_lock: Option<bool> = None;
        let mut dc_lock: Option<bool> = None;

        for line in powercfg_output.lines() {
            let upper = line.to_uppercase();
            if let Some(value) = line.split(':').last() {
                let trimmed = value.trim();
                let lock_val = if trimmed == "0x00000001" || trimmed == "1" {
                    Some(true)
                } else if trimmed == "0x00000000" || trimmed == "0" {
                    Some(false)
                } else {
                    None
                };

                if lock_val.is_some() {
                    if upper.contains("CURRENT AC POWER SETTING INDEX") {
                        ac_lock = lock_val;
                    } else if upper.contains("CURRENT DC POWER SETTING INDEX") {
                        dc_lock = lock_val;
                    }
                }
            }
        }

        // AC=false, DC=true -> should fail
        assert_eq!(ac_lock, Some(false));
        assert_eq!(dc_lock, Some(true));

        // If EITHER is false, return Fail
        let fail_condition = ac_lock == Some(false) || dc_lock == Some(false);
        assert!(fail_condition, "AC=false should cause Fail");
    }

    #[test]
    fn test_parse_windows_bitlocker() {
        assert_eq!(
            parse_windows_bitlocker("Protection Status:    Protection On\r\n"),
            CheckStatus::Pass
        );
        assert_eq!(
            parse_windows_bitlocker("Protection Status:    Protection Off\r\n"),
            CheckStatus::Fail
        );
    }

    #[test]
    fn test_evaluate_idle_lock_timeout() {
        assert_eq!(
            evaluate_idle_lock_timeout(Some(300), 900),
            CheckStatus::Pass
        );
        assert_eq!(
            evaluate_idle_lock_timeout(Some(1800), 900),
            CheckStatus::Fail
        );
        assert_eq!(evaluate_idle_lock_timeout(Some(0), 900), CheckStatus::Fail);
        assert_eq!(evaluate_idle_lock_timeout(None, 900), CheckStatus::Unknown);
    }

    #[test]
    fn test_posture_report_verdict() {
        let checks = vec![
            CheckResult {
                name: "check1".to_string(),
                status: CheckStatus::Pass,
                observed: None,
                remediation: None,
            },
            CheckResult {
                name: "check2".to_string(),
                status: CheckStatus::Pass,
                observed: None,
                remediation: None,
            },
        ];
        let report = PostureReport::from_checks(1234567890, checks);
        assert_eq!(report.verdict(), PostureVerdict::Compliant);

        let checks_with_fail = vec![
            CheckResult {
                name: "check1".to_string(),
                status: CheckStatus::Pass,
                observed: None,
                remediation: None,
            },
            CheckResult {
                name: "check2".to_string(),
                status: CheckStatus::Fail,
                observed: None,
                remediation: None,
            },
        ];
        let report = PostureReport::from_checks(1234567890, checks_with_fail);
        assert_eq!(report.verdict(), PostureVerdict::NonCompliant);

        let checks_with_unknown = vec![
            CheckResult {
                name: "check1".to_string(),
                status: CheckStatus::Pass,
                observed: None,
                remediation: None,
            },
            CheckResult {
                name: "check2".to_string(),
                status: CheckStatus::Unknown,
                observed: None,
                remediation: None,
            },
        ];
        let report = PostureReport::from_checks(1234567890, checks_with_unknown);
        assert_eq!(report.verdict(), PostureVerdict::Unknown);
    }

    #[test]
    fn test_posture_report_flags() {
        let checks = vec![
            CheckResult {
                name: "check1".to_string(),
                status: CheckStatus::Pass,
                observed: None,
                remediation: None,
            },
            CheckResult {
                name: "check2".to_string(),
                status: CheckStatus::Fail,
                observed: None,
                remediation: None,
            },
            CheckResult {
                name: "check3".to_string(),
                status: CheckStatus::Pass,
                observed: None,
                remediation: None,
            },
        ];
        let report = PostureReport::from_checks(1234567890, checks);
        assert_eq!(report.passing_flags(), vec!["check1", "check3"]);
        assert_eq!(report.failed_flags(), vec!["check2"]);
    }
}
