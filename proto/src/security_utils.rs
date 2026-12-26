//! Security utilities for LOW severity fixes (SEC-182 to SEC-199).
//!
//! This module provides helper functions for the security hardening
//! implemented in response to the CodeRabbit security scan findings.

use std::io::{self, Read};
use std::path::Path;

/// SEC-184: Escape terminal control characters in strings.
///
/// Replaces control characters (ASCII 0-31, 127) with visible representations
/// to prevent terminal injection attacks from untrusted input.
pub fn escape_terminal_controls(input: &str) -> String {
    let mut result = String::with_capacity(input.len());

    for ch in input.chars() {
        match ch {
            '\x07' => result.push_str("\\a"), // Bell
            '\x08' => result.push_str("\\b"), // Backspace
            '\x09' => result.push_str("\\t"), // Tab
            '\x0a' => result.push_str("\\n"), // Line feed
            '\x0d' => result.push_str("\\r"), // Carriage return
            '\x1b' => result.push_str("\\e"), // Escape
            c if c.is_control() => {
                // Replace other control chars with \xHH notation
                result.push_str(&format!("\\x{:02x}", c as u32));
            }
            c => result.push(c),
        }
    }

    result
}

/// SEC-182: Read secret from file or stdin securely.
///
/// Provides alternatives to command-line arguments for sensitive data.
pub fn read_secret_securely(
    secret_arg: &Option<String>,
    secret_file: Option<&Path>,
    secret_stdin: bool,
) -> Result<String, Box<dyn std::error::Error>> {
    if let Some(s) = secret_arg {
        return Ok(s.clone());
    }

    if let Some(path) = secret_file {
        let content = std::fs::read_to_string(path)?;
        return Ok(content.trim().to_string());
    }

    if secret_stdin {
        let mut buffer = String::new();
        io::stdin().read_to_string(&mut buffer)?;
        return Ok(buffer.trim().to_string());
    }

    Err("No secret provided. Use --secret, --secret-file, or --secret-stdin".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_escape_terminal_controls() {
        let input = "test\u{0007}bell\u{001b}[31mcolor";
        let escaped = escape_terminal_controls(input);

        assert!(!escaped.contains('\u{0007}'));
        assert!(!escaped.contains('\u{001b}'));
        assert!(escaped.contains("\\a"));
        assert!(escaped.contains("\\e"));
    }

    #[test]
    fn test_escape_preserves_normal_text() {
        let input = "normal text without controls";
        let escaped = escape_terminal_controls(input);
        assert_eq!(input, escaped);
    }
}
