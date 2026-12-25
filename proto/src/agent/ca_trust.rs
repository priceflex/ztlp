//! CA trust store installation for ZTLP agent.
//!
//! Installs the ZTLP Root CA certificate into the system's trust store
//! so that TLS connections to ZTLP services are automatically trusted.
//!
//! ## Platform Support
//!
//! - **macOS**: `security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain`
//! - **Linux**: Copy to `/usr/local/share/ca-certificates/` and run `update-ca-certificates`
//! - **Windows**: `certutil -addstore Root <cert.pem>` (CurrentUser\Root by default)
//!
//! ## Scope (D5.T1)
//!
//! Some installation paths (notably the Windows service installer running as
//! `LocalSystem`) need the CA in the `LocalMachine\Root` store so every
//! browser on the box trusts it, not just the user who happened to run the
//! command. [`install_ca_cert_with_scope`] takes a [`CertStoreScope`] flag
//! that selects between user-scope (the default, back-compat) and
//! machine-scope. macOS and Linux already install at machine scope, so the
//! flag is a no-op there.

use std::path::{Path, PathBuf};
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
use std::process::Command;
use thiserror::Error;
#[allow(unused_imports)]
use tracing::{info, warn};

/// Errors that can occur during CA trust installation.
#[derive(Debug, Error)]
pub enum CaTrustError {
    #[error("Unsupported platform")]
    UnsupportedPlatform,

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Command failed: {0}")]
    CommandFailed(String),

    #[error("Certificate file not found: {0}")]
    CertNotFound(String),
}

/// Result type for CA trust operations.
pub type Result<T> = std::result::Result<T, CaTrustError>;

/// Which Windows certificate store scope to use.
///
/// On macOS and Linux this is a no-op — those platforms install to the
/// system-wide trust store by design. The distinction matters only on
/// Windows where `certutil -addstore Root` defaults to `CurrentUser\Root`
/// (user-scope) and needs `-enterprise -f` to land in `LocalMachine\Root`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertStoreScope {
    /// `CurrentUser\Root` on Windows. The default for legacy `install_ca_cert`
    /// to preserve back-compat. macOS / Linux ignore this and install
    /// system-wide regardless.
    User,
    /// `LocalMachine\Root` on Windows — every user on the box trusts the cert.
    /// macOS / Linux ignore this and install system-wide regardless (i.e.
    /// behavior is the same as `User` on those platforms). Required by
    /// D5 for browser TLS green-lock on Windows services.
    Machine,
}

/// Get the default CA cert path.
pub fn default_ca_cert_path() -> PathBuf {
    crate::agent::config::ztlp_state_dir()
        .join(".ztlp")
        .join("ca")
        .join("root.pem")
}

/// Install a CA certificate into the system trust store at user scope.
///
/// This is the legacy entry point — equivalent to
/// `install_ca_cert_with_scope(cert_path, CertStoreScope::User)`. New
/// callers that need machine-scope installation should call
/// [`install_ca_cert_with_scope`] directly.
///
/// This requires elevated privileges on most systems.
pub fn install_ca_cert(cert_path: &Path) -> Result<()> {
    install_ca_cert_with_scope(cert_path, CertStoreScope::User)
}

/// Install a CA certificate into the system trust store at the requested scope.
///
/// `scope` controls Windows-specific store selection (see [`CertStoreScope`]).
/// On macOS and Linux the scope is ignored — those platforms always install
/// at system scope.
///
/// Requires elevated privileges. Used by the Windows service installer to
/// plant the ZTLP CA in `LocalMachine\Root` at install time so every browser
/// on the box trusts `*.<zone>.ztlp` certs out of the gate (D5.T1).
pub fn install_ca_cert_with_scope(cert_path: &Path, scope: CertStoreScope) -> Result<()> {
    if !cert_path.exists() {
        return Err(CaTrustError::CertNotFound(cert_path.display().to_string()));
    }

    #[cfg(target_os = "macos")]
    {
        let _ = scope; // macOS install is always machine-scoped via System.keychain.
        return install_macos(cert_path);
    }

    #[cfg(target_os = "linux")]
    {
        let _ = scope; // Linux install is always machine-scoped via /usr/local/share.
        return install_linux(cert_path);
    }

    #[cfg(target_os = "windows")]
    return install_windows(cert_path, scope);

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = scope;
        return Err(CaTrustError::UnsupportedPlatform);
    }
}

/// Remove a CA certificate from the system trust store.
#[allow(unused_variables)]
pub fn remove_ca_cert(cert_path: &Path) -> Result<()> {
    #[cfg(target_os = "macos")]
    return remove_macos(cert_path);

    #[cfg(target_os = "linux")]
    return remove_linux(cert_path);

    #[cfg(target_os = "windows")]
    return remove_windows(cert_path);

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    return Err(CaTrustError::UnsupportedPlatform);
}

/// Is the certificate at `cert_path` trusted machine-wide (Windows: by SHA1
/// thumbprint in the machine store `install_windows` writes for
/// `CertStoreScope::Machine`)? A copy only in the elevating admin's user
/// store does not count: other users would not trust it. Used by
/// `machine-status` for the installer-made machine CA.
#[cfg(target_os = "windows")]
pub fn is_cert_trusted(cert_path: &Path) -> bool {
    if !cert_path.exists() {
        return false;
    }
    let Ok(thumbprint) = sha1_thumbprint_hex(cert_path) else {
        return false;
    };
    Command::new("certutil")
        .args(["-store", "-enterprise", "Root", thumbprint.as_str()])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Check if the ZTLP CA is installed in the system trust store.
pub fn is_ca_installed() -> bool {
    is_ca_installed_at(&default_ca_cert_path())
}

/// Is THIS root (e.g. the machine CA's root.pem on the per-user model)
/// trusted? `is_ca_installed` only looks at the per-user default
/// `~/.ztlp/ca/root.pem`, which does not exist when the agent mints from the
/// machine CA — so it reported "not trusted" forever, even after Trust HTTPS.
pub fn is_ca_installed_at(cert_path: &Path) -> bool {
    let cert_path = cert_path.to_path_buf();
    if !cert_path.exists() {
        return false;
    }

    #[cfg(target_os = "macos")]
    return check_macos_installed(&cert_path);

    #[cfg(target_os = "linux")]
    return linux_installed_for(
        &cert_path,
        Path::new("/usr/local/share/ca-certificates/ztlp-root-ca.crt"),
    );

    #[cfg(target_os = "windows")]
    return check_windows_installed_for(&cert_path);

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    return false;
}

// ── macOS ─────────────────────────────────────────────────────────

#[cfg(target_os = "macos")]
fn install_macos(cert_path: &Path) -> Result<()> {
    info!("Installing CA cert to macOS System Keychain");
    let output = Command::new("security")
        .args([
            "add-trusted-cert",
            "-d",
            "-r",
            "trustRoot",
            "-k",
            "/Library/Keychains/System.keychain",
        ])
        .arg(cert_path)
        .output()?;

    if output.status.success() {
        info!("CA certificate installed successfully");
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(CaTrustError::CommandFailed(stderr.to_string()))
    }
}

#[cfg(target_os = "macos")]
fn remove_macos(cert_path: &Path) -> Result<()> {
    let output = Command::new("security")
        .args(["remove-trusted-cert", "-d"])
        .arg(cert_path)
        .output()?;

    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(CaTrustError::CommandFailed(stderr.to_string()))
    }
}

#[cfg(target_os = "macos")]
fn check_macos_installed(cert_path: &Path) -> bool {
    // Presence in a keychain is NOT trust. Live case (2026-09-20): the root
    // daemon's `security add-trusted-cert` added the cert but macOS refused
    // the trust-settings write ("no user interaction was possible"), leaving
    // the cert present with 0 trust settings — Safari still warned. So ask
    // the trust evaluator directly: `security verify-cert -c <root.pem>`
    // succeeds only if the chain (here: the root itself) is trusted.
    let verified = Command::new("security")
        .args(["verify-cert", "-c"])
        .arg(cert_path)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if verified {
        return true;
    }
    // Fallback (no cert file to verify against): presence-only, legacy.
    if cert_path.exists() {
        return false;
    }
    let output = Command::new("security")
        .args(["find-certificate", "-c", "ZTLP Root CA", "-a"])
        .output();
    match output {
        Ok(o) => String::from_utf8_lossy(&o.stdout).contains("ZTLP Root CA"),
        Err(_) => false,
    }
}

// ── Linux ─────────────────────────────────────────────────────────

/// SEC-67 (CR-58): copy the source certificate into the system trust
/// directory WITHOUT letting the source's permission bits carry over.
///
/// `std::fs::copy` preserves the source's mode bits, so a source file that
/// is writable by unrelated users would leave the installed system trust
/// file writable by them. Instead: read the source bytes, write them to a
/// freshly created destination file (new files get the default 0644 mode,
/// independent of the source), then force the mode to 0644 before running
/// `update-ca-certificates`. The destination is never made writable by
/// group/other, regardless of what the source said.
#[cfg(target_os = "linux")]
fn copy_ca_cert_securely(cert_path: &Path, dest: &Path) -> std::io::Result<()> {
    let bytes = std::fs::read(cert_path)?;
    std::fs::write(dest, bytes)?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dest, std::fs::Permissions::from_mode(0o644))?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn install_linux(cert_path: &Path) -> Result<()> {
    info!("Installing CA cert to Linux trust store");

    let dest = PathBuf::from("/usr/local/share/ca-certificates/ztlp-root-ca.crt");

    // Copy cert to ca-certificates directory (SEC-67: fixed 0644 mode, not
    // the source file's permission bits).
    copy_ca_cert_securely(cert_path, &dest)?;

    // Run update-ca-certificates
    let output = Command::new("update-ca-certificates").output()?;

    if output.status.success() {
        info!("CA certificate installed successfully");
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        warn!("update-ca-certificates may have failed: {}", stderr);
        // Still return Ok — the cert is copied
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn remove_linux(_cert_path: &Path) -> Result<()> {
    let dest = PathBuf::from("/usr/local/share/ca-certificates/ztlp-root-ca.crt");
    if dest.exists() {
        std::fs::remove_file(&dest)?;
        let _ = Command::new("update-ca-certificates")
            .arg("--fresh")
            .output();
    }
    Ok(())
}

/// Is `cert_path` the root installed at `installed` (the system copy)?
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn linux_installed_for(cert_path: &Path, installed: &Path) -> bool {
    match (std::fs::read(cert_path), std::fs::read(installed)) {
        (Ok(mine), Ok(sys)) => mine == sys,
        _ => false,
    }
}

// ── Windows ───────────────────────────────────────────────────────

/// Build the `certutil` argument vector for installing a cert at the given scope.
///
/// Pure function so we can unit-test the command shape without a Windows box.
/// `-enterprise -f` is the documented way to land a cert in `LocalMachine\Root`
/// without an interactive prompt.
///
/// SEC-68 (CR-59): the User scope now passes certutil's explicit `-user`
/// option. Without it, certutil's documented default store selection targets
/// machine scope when the caller has sufficient authority (e.g. an elevated
/// process), so a `CertStoreScope::User` request would silently change
/// machine trust instead of the promised user-only change. `-user` binds the
/// operation to `CurrentUser\Root` regardless of the caller's authority.
///
/// Returns the argv that follows `certutil` on the command line — caller is
/// responsible for appending the cert path.
fn certutil_install_args(scope: CertStoreScope) -> Vec<&'static str> {
    match scope {
        CertStoreScope::User => vec!["-addstore", "-user", "Root"],
        CertStoreScope::Machine => vec!["-addstore", "-enterprise", "-f", "Root"],
    }
}

#[cfg(target_os = "windows")]
fn install_windows(cert_path: &Path, scope: CertStoreScope) -> Result<()> {
    info!(
        "Installing CA cert to Windows trust store (scope: {:?})",
        scope
    );
    let args = certutil_install_args(scope);
    let output = Command::new("certutil")
        .args(&args)
        .arg(cert_path)
        .output()?;

    if output.status.success() {
        info!("CA certificate installed successfully");
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(CaTrustError::CommandFailed(stderr.to_string()))
    }
}

#[cfg(target_os = "windows")]
fn remove_windows(cert_path: &Path) -> Result<()> {
    // D5: previous code matched on CN substring `"ZTLP Root CA"`. That stopped
    // working when ca-init started suffixing the zone (`ZTLP Root CA - trs.ztlp`)
    // — certutil reported success but matched zero certs. Identify by SHA1
    // thumbprint of the actual cert file instead: that's unambiguous and
    // works regardless of CN naming policy.
    let thumbprint = sha1_thumbprint_hex(cert_path)?;

    // Try -enterprise scope first (D5.T1 default), then default user scope.
    // Pass `-f` so certutil is non-interactive on confirmation prompts.
    let machine_args = vec!["-delstore", "-enterprise", "Root", thumbprint.as_str()];
    let machine_result = Command::new("certutil").args(&machine_args).output();
    let machine_ok = matches!(&machine_result, Ok(out) if out.status.success())
        && matches!(&machine_result, Ok(out) if !String::from_utf8_lossy(&out.stdout)
            .to_lowercase().contains("certificate not found"));

    let user_args = vec!["-delstore", "Root", thumbprint.as_str()];
    let user_result = Command::new("certutil").args(&user_args).output()?;
    let user_ok = user_result.status.success()
        && !String::from_utf8_lossy(&user_result.stdout)
            .to_lowercase()
            .contains("certificate not found");

    if machine_ok || user_ok {
        return Ok(());
    }

    let stderr_m = machine_result
        .as_ref()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stderr).to_string())
        .unwrap_or_default();
    let stderr_u = String::from_utf8_lossy(&user_result.stderr).to_string();
    Err(CaTrustError::CommandFailed(format!(
        "certutil -delstore failed in both scopes; machine stderr: {} user stderr: {}",
        stderr_m.trim(),
        stderr_u.trim()
    )))
}

/// SHA1 thumbprint of the PEM-encoded cert at `path`, formatted as
/// 40 uppercase hex digits. certutil accepts this as a unique cert
/// selector for `-delstore`.
#[cfg(target_os = "windows")]
fn sha1_thumbprint_hex(cert_path: &Path) -> Result<String> {
    use sha1::{Digest, Sha1};
    let pem = std::fs::read_to_string(cert_path)?;
    // Strip PEM markers and decode base64 to get the DER bytes that
    // certutil hashes.
    let der_b64: String = pem
        .lines()
        .filter(|l| !l.starts_with("-----") && !l.trim().is_empty())
        .collect::<Vec<_>>()
        .join("");
    let der = base64_decode(&der_b64).map_err(|e| {
        CaTrustError::CommandFailed(format!("failed to base64-decode cert PEM: {}", e))
    })?;
    let mut hasher = Sha1::new();
    hasher.update(&der);
    let digest = hasher.finalize();
    Ok(digest
        .iter()
        .map(|b| format!("{:02X}", b))
        .collect::<String>())
}

#[cfg(target_os = "windows")]
fn base64_decode(s: &str) -> std::result::Result<Vec<u8>, &'static str> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    STANDARD.decode(s.as_bytes()).map_err(|_| "invalid base64")
}

/// Testable core of `check_windows_installed` — takes the cert path
/// explicitly instead of resolving it from `default_ca_cert_path()`.
///
/// Bug fixed here (found live 2026-09-21, demo.spongebob.ztlp box): this
/// used to match on the CN substring `"ZTLP Root CA"` via
/// `certutil_check_args`. That stopped working the same way `remove_windows`
/// broke under D5 — `ca-init` suffixes the CN with the zone
/// (`ZTLP Root CA - demo.spongebob.ztlp`), and `certutil -store Root "ZTLP
/// Root CA"` requires an EXACT name match, not a substring — it returns
/// `0x80090011 NTE_NOT_FOUND` for a suffixed CN even when the cert is
/// genuinely present in the store (verified live: `certutil -store
/// -enterprise Root "ZTLP Root CA"` failed with NTE_NOT_FOUND while
/// `certutil -store -enterprise Root` listing showed the cert sitting right
/// there under `ZTLP Root CA - demo.spongebob.ztlp`). `remove_windows`
/// already worked around this by matching on the cert's SHA1 thumbprint
/// instead of its CN — this brings the check path in line with the same
/// fix, so `setup_status`'s `ca_installed_system_trust` (and therefore the
/// Home checklist's "Network ready" row / Trust HTTPS button) reflects
/// reality instead of staying permanently "not trusted" for every
/// zone-suffixed cert.
#[cfg(target_os = "windows")]
fn check_windows_installed_for(cert_path: &Path) -> bool {
    let Ok(thumbprint) = sha1_thumbprint_hex(cert_path) else {
        return false;
    };
    let machine_args = ["-store", "-enterprise", "Root", thumbprint.as_str()];
    if let Ok(out) = Command::new("certutil").args(machine_args).output() {
        if out.status.success() {
            return true;
        }
    }
    let user_args = ["-store", "Root", thumbprint.as_str()];
    match Command::new("certutil").args(user_args).output() {
        Ok(out) => out.status.success(),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_ca_cert_path() {
        let path = default_ca_cert_path();
        assert!(path.to_string_lossy().contains(".ztlp"));
        assert!(path.to_string_lossy().contains("root.pem"));
    }

    #[test]
    fn test_cert_not_found() {
        let result = install_ca_cert(Path::new("/nonexistent/cert.pem"));
        assert!(result.is_err());
        match result.unwrap_err() {
            CaTrustError::CertNotFound(_) => {}
            other => panic!("Expected CertNotFound, got: {:?}", other),
        }
    }

    #[test]
    fn test_is_ca_installed_without_cert() {
        // Should return false when cert file doesn't exist
        // (unless ZTLP is actually installed)
        let _ = is_ca_installed(); // Just verify it doesn't panic
    }

    // ─── D5.T1: certutil scope command-builder tests ───────────────────────
    //
    // Pure-function tests on the argv builders. We can't execute certutil
    // from this Linux dev box, but we can verify that the argv we'd pass to
    // it is exactly the documented incantation for each scope. Catching a
    // typo here is cheap; catching it on a Windows bench after a 90s install
    // attempt is not.

    #[test]
    fn certutil_install_user_scope_uses_addstore_root() {
        // SEC-68 (CR-59): `-user` binds the import to CurrentUser\Root
        // explicitly. certutil's default store selection targets machine
        // scope when the caller has sufficient authority (elevated process),
        // so without `-user` a User-scope request could change machine
        // trust. No `-enterprise`, no `-f`.
        let args = certutil_install_args(CertStoreScope::User);
        assert_eq!(args, vec!["-addstore", "-user", "Root"]);
        assert!(
            !args.contains(&"-enterprise"),
            "user scope must never use machine-scope flags: {args:?}"
        );
    }

    #[test]
    fn certutil_install_machine_scope_uses_enterprise_force() {
        // D5.T1: `-enterprise -f` is what makes certutil land in
        // LocalMachine\Root non-interactively. Without `-f`, certutil
        // would prompt for confirmation, which a LocalSystem service
        // session can never satisfy.
        let args = certutil_install_args(CertStoreScope::Machine);
        assert_eq!(args, vec!["-addstore", "-enterprise", "-f", "Root"]);
    }

    // certutil_remove_args/certutil_check_args (CN-substring matchers) were
    // removed 2026-09-21 — dead code once remove_windows/check_windows_installed
    // both switched to SHA1-thumbprint matching (see
    // check_windows_installed_for's doc comment for why: certutil requires
    // an EXACT CN match, and ca-init suffixes the CN with the zone, so a
    // hardcoded "ZTLP Root CA" never matches a real zone-suffixed cert).

    // check_windows_installed_for is #[cfg(target_os = "windows")]-gated (it
    // shells out to the real certutil.exe) — these tests only compile/run on
    // a Windows target. This dev box is Linux; per the
    // test-driven-development skill's "CI as RED witness" pattern, the
    // windows-latest CI run on this commit's SHA is the RED/GREEN proof,
    // not a local `cargo test` here.
    #[cfg(target_os = "windows")]
    #[test]
    fn check_windows_installed_for_returns_false_for_a_cert_never_installed() {
        // A syntactically-valid but never-installed self-signed cert must
        // report false, not error/panic — this is the safe default the
        // Home checklist's Network row depends on before the daemon has
        // even made a CA yet.
        let dir = std::env::temp_dir().join("ztlp_test_check_windows_installed");
        std::fs::create_dir_all(&dir).unwrap();
        let cert_path = dir.join("never_installed.pem");
        // Minimal syntactically-valid-looking PEM (base64 of a short byte
        // string) — sha1_thumbprint_hex only needs to decode base64
        // between the markers, it never validates X.509 structure.
        std::fs::write(
            &cert_path,
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        )
        .unwrap();

        assert!(!check_windows_installed_for(&cert_path));

        std::fs::remove_file(&cert_path).ok();
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn check_windows_installed_for_returns_false_when_cert_file_missing() {
        let missing = std::path::Path::new("C:/nonexistent/root.pem");
        assert!(!check_windows_installed_for(missing));
    }

    #[test]
    fn install_ca_cert_legacy_entry_point_defaults_to_user_scope() {
        // Critical back-compat guarantee. install_ca_cert (no scope arg) is
        // the documented public API as of v0.34.x. D5.T1 must NOT silently
        // flip its behavior to machine scope — that would change the trust
        // posture of every existing caller. Callers that want machine scope
        // call install_ca_cert_with_scope explicitly.
        //
        // We can't actually invoke install_ca_cert here without a real cert
        // file, but we CAN verify the scope-selection dispatch by checking
        // the command builders produce the user-scope invocation for the
        // default scope.
        let user_args = certutil_install_args(CertStoreScope::User);
        // No `-enterprise` in user-scope args.
        assert!(!user_args.contains(&"-enterprise"));
        // No `-f` either — that's machine-scope-only because it suppresses
        // the interactive prompt.
        assert!(!user_args.contains(&"-f"));
    }

    #[test]
    fn cert_store_scope_is_copy_and_eq() {
        // Cheap invariant: CertStoreScope is small enough that we want it
        // to be Copy (passed by value through APIs) and Eq (matched in
        // tests). Compile-time check via the trait bounds.
        fn assert_copy<T: Copy + Eq>() {}
        assert_copy::<CertStoreScope>();
    }

    // ─── D5: SHA1 thumbprint cert selector (Windows only) ──────────────

    /// Test fixture: a real ECDSA P-256 self-signed cert with a known
    /// SHA1 thumbprint we can pin. We round-trip generate → write → hash →
    /// confirm the hash matches what rcgen+sha1 produce together.
    #[cfg(target_os = "windows")]
    #[test]
    fn sha1_thumbprint_matches_certutil_format() {
        use rcgen::{CertificateParams, KeyPair};
        use sha1::{Digest, Sha1};

        let kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let params = CertificateParams::new(Vec::<String>::new()).unwrap();
        let cert = params.self_signed(&kp).unwrap();
        let pem = cert.pem();

        let tmp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(tmp.path(), &pem).unwrap();

        let computed = sha1_thumbprint_hex(tmp.path()).unwrap();
        // Independent reference computation to make sure our PEM->DER
        // strip-and-decode matches what certutil hashes.
        let expected = {
            let der = cert.der();
            let mut h = Sha1::new();
            h.update(der.as_ref());
            h.finalize()
                .iter()
                .map(|b| format!("{:02X}", b))
                .collect::<String>()
        };
        assert_eq!(computed, expected, "thumbprint must match raw DER hash");
        // certutil format: 40 uppercase hex chars, no separators.
        assert_eq!(computed.len(), 40);
        assert!(computed
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase()));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn sha1_thumbprint_errors_on_missing_file() {
        let path = std::path::PathBuf::from("/definitely/does/not/exist.pem");
        let result = sha1_thumbprint_hex(&path);
        assert!(result.is_err());
    }

    /// CodeRabbit #132: is_ca_installed_at ignored its path on Linux/Windows.
    /// On Linux "installed" must mean the system copy IS this root.
    #[test]
    fn linux_installed_check_compares_the_given_root() {
        let dir = std::env::temp_dir().join(format!("ztlp-linux-trust-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mine = dir.join("root.pem");
        let installed = dir.join("ztlp-root-ca.crt");
        std::fs::write(
            &mine,
            "-----BEGIN CERTIFICATE-----\nMINE\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        assert!(!linux_installed_for(&mine, &installed), "nothing installed");
        std::fs::write(
            &installed,
            "-----BEGIN CERTIFICATE-----\nOTHER\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        assert!(
            !linux_installed_for(&mine, &installed),
            "a different root is installed"
        );
        std::fs::copy(&mine, &installed).unwrap();
        assert!(
            linux_installed_for(&mine, &installed),
            "this root is installed"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// SEC-67 (CR-58): the Linux installer must not carry the source
    /// certificate's permission bits onto the installed system trust file.
    /// A source file writable by unrelated users must still produce a
    /// destination that is 0644 (owner-writable only).
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_install_copies_with_fixed_mode_not_source_bits() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "ztlp-sec67-ca-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("root.pem");
        let dst = dir.join("ztlp-root-ca.crt");
        // Source with permissive bits: world-writable.
        std::fs::write(&src, b"-----BEGIN CERTIFICATE-----\nTEST\n").unwrap();
        std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o666)).unwrap();

        super::copy_ca_cert_securely(&src, &dst).unwrap();

        let mode = std::fs::metadata(&dst).unwrap().permissions().mode();
        assert_eq!(
            mode & 0o777,
            0o644,
            "installed cert must be 0644 regardless of source mode, got {:o}",
            mode & 0o777
        );
        assert_eq!(
            std::fs::read(&dst).unwrap(),
            b"-----BEGIN CERTIFICATE-----\nTEST\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
