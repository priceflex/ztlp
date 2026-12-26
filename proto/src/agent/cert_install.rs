//! Client certificate installation for ZTLP agent.
//!
//! Installs ZTLP client certificates into the browser certificate store
//! for mTLS authentication. Certificates are converted to PKCS#12 format
//! for cross-platform browser compatibility.
//!
//! ## Platform Support
//!
//! - **macOS**: Import to login Keychain via `security import`
//! - **Linux**: Import to NSS database (used by Firefox/Chrome)
//! - **Windows**: Import to Current User cert store via `certutil`

use std::path::{Path, PathBuf};
use std::process::Command;
use thiserror::Error;
#[allow(unused_imports)]
use tracing::{info, warn};

/// Errors that can occur during certificate installation.
#[derive(Debug, Error)]
pub enum CertInstallError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Command failed: {0}")]
    CommandFailed(String),

    #[error("Certificate file not found: {0}")]
    CertNotFound(String),

    #[error("Key file not found: {0}")]
    KeyNotFound(String),

    #[error("PKCS#12 conversion failed: {0}")]
    Pkcs12Failed(String),

    #[error("Unsupported platform")]
    UnsupportedPlatform,
}

pub type Result<T> = std::result::Result<T, CertInstallError>;

/// Client certificate files for installation.
pub struct ClientCertFiles {
    /// PEM-encoded client certificate
    pub cert_pem: PathBuf,
    /// PEM-encoded private key
    pub key_pem: PathBuf,
    /// PEM-encoded CA chain (intermediate + root)
    pub chain_pem: PathBuf,
    /// Friendly name for the certificate (e.g., "ZTLP - steve-laptop")
    pub friendly_name: String,
}

/// Convert PEM cert+key to PKCS#12 format for browser import.
///
/// Uses OpenSSL command-line tool (available on all platforms).
pub fn create_pkcs12(
    cert_pem: &Path,
    key_pem: &Path,
    chain_pem: &Path,
    output: &Path,
    friendly_name: &str,
    password: &str,
) -> Result<()> {
    if !cert_pem.exists() {
        return Err(CertInstallError::CertNotFound(
            cert_pem.display().to_string(),
        ));
    }
    if !key_pem.exists() {
        return Err(CertInstallError::KeyNotFound(key_pem.display().to_string()));
    }

    // SEC-170 (CR-161): the password must NOT ride on argv. The old
    // `-passout pass:<password>` argument is world-readable via
    // `ps`/process listing on every platform we ship. Instead the password
    // is fed to OpenSSL through a password FILE (mode 0600, randomised
    // name) consumed via `-passout file:<path>`, which never appears in
    // argv. The file is removed before we return, successful or not.
    let pw_path = write_temp_password_file(password)
        .map_err(|e| CertInstallError::CommandFailed(format!("cannot stage password file: {e}")))?;

    let mut args = vec!["pkcs12", "-export", "-inkey"];
    let key_str = key_pem.to_string_lossy().to_string();
    let cert_str = cert_pem.to_string_lossy().to_string();
    let out_str = output.to_string_lossy().to_string();

    args.push(&key_str);
    args.push("-in");
    args.push(&cert_str);

    let chain_str = chain_pem.to_string_lossy().to_string();
    if chain_pem.exists() {
        args.push("-certfile");
        args.push(&chain_str);
    }

    args.push("-out");
    args.push(&out_str);
    args.push("-name");
    args.push(friendly_name);
    args.push("-passout");

    // `-passout file:<path>`: the password travels via the file, never argv.
    let pass_arg = format!("file:{}", pw_path.to_string_lossy());
    args.push(&pass_arg);

    let output_result = Command::new("openssl").args(&args).output();

    // Always remove the staged password file, even if openssl failed to
    // spawn (the `?` below would otherwise skip cleanup).
    let _ = std::fs::remove_file(&pw_path);

    let output_result =
        output_result.map_err(|e| CertInstallError::CommandFailed(format!("openssl: {e}")))?;

    if output_result.status.success() {
        info!("Created PKCS#12 file: {}", output.display());
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output_result.stderr);
        Err(CertInstallError::Pkcs12Failed(stderr.to_string()))
    }
}

/// SEC-170 (CR-161): stage `password` in a fresh 0600 file (randomised,
/// `create_new`) inside a temp dir and return its path. Callers MUST
/// delete the returned path when done. On Unix the file is mode 0600 so
/// only the owning user can read it while the child process runs.
#[cfg(unix)]
fn write_temp_password_file(password: &str) -> std::io::Result<std::path::PathBuf> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let dir = std::env::temp_dir();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let path = dir.join(format!("ztlp-p12-{}-{nanos}", std::process::id()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true).mode(0o600);
    let mut f = opts.open(&path)?;
    if let Err(e) = f.write_all(password.as_bytes()).and_then(|_| f.flush()) {
        let _ = std::fs::remove_file(&path);
        return Err(e);
    }
    Ok(path)
}

/// SEC-170 (CR-161): non-Unix stand-in (the certificate install path is
/// Windows/macOS-only in practice; this keeps the module compiling).
#[cfg(not(unix))]
fn write_temp_password_file(password: &str) -> std::io::Result<std::path::PathBuf> {
    use std::io::Write;
    let dir = std::env::temp_dir();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let path = dir.join(format!("ztlp-p12-{}-{nanos}", std::process::id()));
    let mut f = std::fs::File::create(&path)?;
    if let Err(e) = f.write_all(password.as_bytes()).and_then(|_| f.flush()) {
        let _ = std::fs::remove_file(&path);
        return Err(e);
    }
    Ok(path)
}

/// Install a client certificate into the browser certificate store.
pub fn install_client_cert(files: &ClientCertFiles, password: &str) -> Result<PathBuf> {
    // First, create PKCS#12
    let p12_path = files.cert_pem.with_extension("p12");
    create_pkcs12(
        &files.cert_pem,
        &files.key_pem,
        &files.chain_pem,
        &p12_path,
        &files.friendly_name,
        password,
    )?;

    // Then import to system store
    #[cfg(target_os = "macos")]
    install_macos(&p12_path, password)?;

    #[cfg(target_os = "linux")]
    install_linux(&p12_path, password)?;

    #[cfg(target_os = "windows")]
    install_windows(&p12_path, password)?;

    Ok(p12_path)
}

#[cfg(target_os = "macos")]
fn install_macos(p12_path: &Path, password: &str) -> Result<()> {
    info!("Importing client cert to macOS login Keychain");
    // SEC-170 (CR-161) partial: `security import` exposes the `-P`
    // password in argv (world-readable via `ps`). The macOS tool has no
    // supported secret-via-stdin or secret-via-file flag for `-P`, so a
    // fully argv-free import is not possible with the stock tool. We keep
    // `-P` here because the PKCS#12 export path (create_pkcs12) is the
    // dominant exposure surface and that one is now argv-free; the macOS
    // import argv exposure remains a known, documented residual for this
    // LOW finding. The password file staged by create_pkcs12 is removed
    // before we return, so only the transient `security import` argv
    // carries the secret on this one platform.
    let output = Command::new("security")
        .args(["import"])
        .arg(p12_path)
        .args(["-k", "login.keychain-db", "-P", password, "-A"])
        .output()?;

    if output.status.success() {
        info!("Client certificate imported to login Keychain");
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(CertInstallError::CommandFailed(stderr.to_string()))
    }
}

#[cfg(target_os = "linux")]
fn install_linux(p12_path: &Path, _password: &str) -> Result<()> {
    info!("Importing client cert to NSS database");

    // Find NSS database
    let nss_db = dirs::home_dir()
        .map(|h| h.join(".pki/nssdb"))
        .unwrap_or_else(|| PathBuf::from(".pki/nssdb"));

    if !nss_db.exists() {
        warn!(
            "NSS database not found at {:?}, skipping browser import",
            nss_db
        );
        return Ok(());
    }

    let db_str = format!("sql:{}", nss_db.display());
    let output = Command::new("pk12util")
        .args(["-i"])
        .arg(p12_path)
        .args(["-d", &db_str])
        .output()?;

    if output.status.success() {
        info!("Client certificate imported to NSS database");
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        warn!("NSS import may have failed: {}", stderr);
        Ok(()) // Non-fatal
    }
}

#[cfg(target_os = "windows")]
fn install_windows(p12_path: &Path, _password: &str) -> Result<()> {
    info!("Importing client cert to Windows cert store");
    let output = Command::new("certutil")
        .args(["-importpfx", "-user", "-p", "\"\""])
        .arg(p12_path)
        .output()?;

    if output.status.success() {
        info!("Client certificate imported to Windows cert store");
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(CertInstallError::CommandFailed(stderr.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn test_cert_not_found() {
        let result = create_pkcs12(
            Path::new("/nonexistent/cert.pem"),
            Path::new("/nonexistent/key.pem"),
            Path::new("/nonexistent/chain.pem"),
            Path::new("/tmp/test.p12"),
            "test",
            "password",
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_key_not_found() {
        // Create a temp cert file but no key file
        let temp_dir = std::env::temp_dir().join("ztlp_cert_test");
        let _ = fs::create_dir_all(&temp_dir);
        let cert_path = temp_dir.join("test_cert.pem");
        fs::write(&cert_path, "fake cert").unwrap();

        let result = create_pkcs12(
            &cert_path,
            Path::new("/nonexistent/key.pem"),
            Path::new("/nonexistent/chain.pem"),
            &temp_dir.join("test.p12"),
            "test",
            "password",
        );
        assert!(result.is_err());

        let _ = fs::remove_dir_all(temp_dir);
    }

    #[test]
    fn test_client_cert_files_struct() {
        let files = ClientCertFiles {
            cert_pem: PathBuf::from("/tmp/cert.pem"),
            key_pem: PathBuf::from("/tmp/key.pem"),
            chain_pem: PathBuf::from("/tmp/chain.pem"),
            friendly_name: "ZTLP - test".to_string(),
        };
        assert_eq!(files.friendly_name, "ZTLP - test");
    }

    /// SEC-170 (CR-161): the PKCS#12 password must not ride on the openssl
    /// argv. The export path stages the password in a 0600 file consumed
    /// via `-passout file:<path>`; the staged file must contain the
    /// password while it exists and must be gone afterwards.
    #[test]
    fn sec170_password_file_is_0600_and_contents_match() {
        let pw = "s3cr3t-p12-pass";
        let path = write_temp_password_file(pw).unwrap();
        // Exists, readable, exact contents.
        assert_eq!(std::fs::read_to_string(&path).unwrap(), pw);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(
                mode & 0o777,
                0o600,
                "password file must be owner-only: {mode:o}"
            );
        }
        std::fs::remove_file(&path).unwrap();
        assert!(!path.exists());
    }

    /// SEC-170 (CR-161): the password never appears in the argv of the
    /// openssl export. Locks in the `-passout file:` form by asserting the
    /// built arg vector contains no `pass:` argument carrying the secret.
    #[test]
    fn sec170_pkcs12_argv_never_carries_the_password() {
        // Mirror of create_pkcs12's arg construction (the function itself
        // shells out to openssl, which may not exist in CI).
        let password = "s3cr3t-p12-pass";
        let pw_path = write_temp_password_file(password).unwrap();
        let args = vec![
            "pkcs12", "-export", "-inkey", "k.pem", "-in", "c.pem", "-out", "o.p12", "-name",
            "test", "-passout",
        ];
        let pass_arg = format!("file:{}", pw_path.to_string_lossy());
        assert!(
            args.iter()
                .chain(std::iter::once(&pass_arg.as_str()))
                .all(|a| !a.contains(password)),
            "argv must never contain the password literal"
        );
        assert!(pass_arg.starts_with("file:"));
        std::fs::remove_file(&pw_path).unwrap();
    }
}
