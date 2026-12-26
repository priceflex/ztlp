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

/// SEC-186/SEC-187: Write a private credential file with mode 0600 at
/// create time, atomically, never exposing private bytes under looser
/// permissions.
///
/// Creates a sibling temporary file in the destination's directory with
/// `create_new` + mode 0600 (Unix), writes the bytes, fsyncs, then
/// atomically renames over `path`. The destination is therefore never
/// observable half-written, and on Unix the secret bytes never exist on
/// disk with permissions looser than 0600 — regardless of the process
/// umask. A guard removes the temp file on every failure path so a failed
/// write never leaves key material behind under the temporary name.
///
/// On non-Unix platforms the atomic write still happens (rename is
/// cross-platform); the 0600-at-create-time guarantee is Unix-specific
/// (Windows ACLs govern access there).
///
/// Permission/IO failures propagate to the caller — they are never
/// swallowed.
pub fn write_private_file(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let parent = path.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent)?;

    // SEC-186 review fix: use a bounded temporary basename independent of the
    // destination name. A valid 240-byte ASCII destination basename becomes
    // longer than the usual 255-byte component limit with the old suffix,
    // causing ENAMETOOLONG before the credential is written. Use a short,
    // fixed prefix instead so even long destination names stay within limits.
    let tmp = parent.join(format!(
        ".ztlp-tmp-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0),
    ));

    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;

        // 0600 AT CREATE TIME — the secret never exists on disk with
        // looser permissions, even under a permissive umask.
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;

        // Cleanup guard armed after exclusive creation succeeds: a stale
        // temp-name collision (EEXIST) leaves any pre-existing file at
        // this path untouched, and every subsequent failure path still
        // removes the temp file.
        struct TmpGuard<'a>(&'a Path);
        impl Drop for TmpGuard<'_> {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(self.0);
            }
        }
        let _tmp_guard = TmpGuard(&tmp);

        file.write_all(contents)?;
        file.sync_all()?;
        drop(file);

        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    #[cfg(not(unix))]
    {
        std::fs::write(&tmp, contents)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }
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

    /// SEC-186/187: `write_private_file` creates the file with mode 0600
    /// at create time on Unix, regardless of umask, and writes the exact
    /// bytes.
    #[cfg(unix)]
    #[test]
    fn test_write_private_file_creates_0600_and_writes_bytes() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("zone.key");
        write_private_file(&path, b"super-secret-seed").unwrap();

        assert_eq!(std::fs::read(&path).unwrap(), b"super-secret-seed");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "credential file must be 0600");
        // No temp files left behind.
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".ztlp-tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "no temp files may remain");
    }

    /// SEC-186/187: replacing an existing file goes through the private
    /// temp + atomic rename, so the replacement is also 0600 and complete.
    #[cfg(unix)]
    #[test]
    fn test_write_private_file_replaces_existing_atomically() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.json");
        std::fs::write(&path, b"old-content-with-looser-mode").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

        write_private_file(&path, b"new-private-content").unwrap();

        assert_eq!(std::fs::read(&path).unwrap(), b"new-private-content");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
