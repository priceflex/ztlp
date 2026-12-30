//! Pure parser helpers for Windows posture collectors.
//!
//! These parsers run on all platforms and are unit-tested by the Linux CI
//! to ensure the Windows-specific parsing logic remains correct.
//!
//! They are invoked by the platform-specific collectors in `windows.rs`,
//! which feed real `reg query` or `net` output into these functions.

use super::CheckStatus;

/// Parse the value from a `reg query` line.
///
/// Example input:
/// ```text
///     ScreenSaveTimeOut    REG_SZ    900
/// ```
///
/// Returns the value as a `&str` if the line contains a value after
/// one or more spaces, otherwise `None`.
///
/// Handles typical `reg query` output where fields are separated by
/// one or more spaces or tabs. The first field is the value name;
/// the second is the type (e.g. `REG_SZ`); the rest is the data.
pub fn parse_reg_query_value(line: &str) -> Option<&str> {
    // Split on whitespace; expect at least 3 tokens for typical output
    // (value name, type, data)
    let mut parts = line.split_whitespace();
    let _name = parts.next()?;
    let _reg_type = parts.next()?;
    parts.next()
}

/// Parse `net user <username>` output to determine if password is required.
///
/// The output is a multi-line block, e.g.:
///
/// ```text
/// User name
/// Comments
/// Password last set
/// Password required    Yes
/// ...
/// ```
///
/// Returns:
/// - `CheckStatus::Pass` if `Password required` is `Yes` (account has real password)
/// - `CheckStatus::Unknown` if `Password required` is `No` (policy flag, not proof of blank password)
/// - `CheckStatus::Unknown` if the line is not present or value is unexpected
///
/// **Security fix**: Use `starts_with("password required")` instead of `.contains()` to
/// prevent false matches on lines like `Comment    Password required Yes`.
pub fn parse_windows_net_user_password_required(output: &str) -> CheckStatus {
    for line in output.lines() {
        let trimmed = line.trim().to_ascii_lowercase();
        if trimmed.starts_with("password required") {
            // Look for "Yes" or "No" in the same line (after the prefix)
            let rest = &trimmed["password required".len()..];
            if rest.contains("yes") {
                return CheckStatus::Pass;
            } else if rest.contains("no") {
                // "Password required: No" means blank password is ALLOWED, not that one doesn't exist.
                // Return Unknown to avoid false-failing a user who has a real password.
                return CheckStatus::Unknown;
            }
        }
    }
    CheckStatus::Unknown
}

/// Parse `netsh advfirewall show allprofiles state` output.
///
/// Expected lines are:
///
/// ```text
/// State                                 ON
/// ```
///
/// (NO colon after `State`!)
///
/// Returns:
/// - `CheckStatus::Pass` if any `State` line contains `ON`
/// - `CheckStatus::Fail` if any `State` line contains `OFF`
/// - `CheckStatus::Unknown` if no state line is found
pub fn parse_windows_firewall(output: &str) -> CheckStatus {
    let mut found_state = false;

    for line in output.lines() {
        // Look for lines starting with "State" (no colon)
        if line.trim().to_uppercase().starts_with("STATE") {
            found_state = true;
            let upper = line.to_uppercase();
            if upper.contains("ON") {
                // At least one ON; if we see OFF elsewhere we'll flip later
            } else if upper.contains("OFF") {
                return CheckStatus::Fail;
            }
        }
    }

    if found_state {
        // No OFF found; assume at least one ON (typical output has multiple
        // profiles, and if one were OFF we would have already returned Fail)
        CheckStatus::Pass
    } else {
        CheckStatus::Unknown
    }
}
