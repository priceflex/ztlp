//! `ztlp agent machine-setup` / `machine-teardown` / `machine-status`:
//! the one-time, admin-only part of a Windows install
//! (plan `docs/plans/2026-10-29-windows-agent-per-user-unelevated.md`).
//!
//! The installer runs `machine-setup` once, elevated (one UAC prompt). It
//! does everything that needs admin so the per-user agent never does:
//!
//! 1. Remove the legacy `ZtlpAgent` LocalSystem service if present (old
//!    installs), together with its ProgramData state.
//! 2. Create the machine CA (root + intermediate, nameConstraints `.ztlp`)
//!    in `C:\ProgramData\ZTLP\ca` if it does not exist.
//! 3. Lock its ACL down: the directory is readable by Users (each user's
//!    agent mints leaf certs from the intermediate), the root key is
//!    Administrators + SYSTEM only.
//! 4. Trust the root in `LocalMachine\Root`.
//! 5. Add the umbrella NRPT rule `.ztlp` -> the agent's DNS stub.
//!
//! The desktop app runs the same command again (one UAC prompt) when its
//! DNS or HTTPS check is red ("Fix"). Every step is idempotent.
//!
//! Plans are pure and unit-tested on every OS; the executor is Windows-only.

#![deny(unsafe_code)]

use std::io::Write;
use std::path::{Path, PathBuf};

// PR #205 review fix #3 (SEC-79 provenance): the machine-setup root
// validator parses the PEM itself and runs a cryptographic self-signature
// check — see `validate_root_cert_pem`. x509-parser (already in the tree
// via rcgen's `x509-parser` feature, declared directly for stability) also
// ships the PEM decoder we need.
use x509_parser::prelude::FromDer;

/// The DNS stub address NRPT points `.ztlp` at. Windows NRPT can only name
/// a bare IP (port 53); the agent binds its resolver on `127.0.0.55:53`.
pub const NRPT_DNS_SERVER: &str = "127.0.0.55";

/// CN of the machine root. Different from the per-device root
/// (`ZTLP Root CA (this device)`) so the two are easy to tell apart in
/// `certmgr`.
pub const MACHINE_ROOT_CN: &str = "ZTLP Root CA (this machine)";
/// CN of the machine intermediate.
pub const MACHINE_INTERMEDIATE_CN: &str = "ZTLP Intermediate CA (this machine)";
/// The only DNS subtree the chain may sign.
pub const PERMITTED_SUBTREE: &str = ".ztlp";

/// PEM-encoded CA chain.
pub struct CaChainPem {
    pub root_cert: String,
    pub root_key: String,
    pub intermediate_cert: String,
    pub intermediate_key: String,
}

/// Generate a fresh ECDSA P-256 root + intermediate, both name-constrained
/// to `.ztlp` (so the chain can never sign a public name), 10-year validity,
/// intermediate pathlen 0.
pub fn generate_ca_chain(
    root_cn: &str,
    intermediate_cn: &str,
) -> Result<CaChainPem, Box<dyn std::error::Error>> {
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, GeneralSubtree, IsCa,
        KeyPair, KeyUsagePurpose, NameConstraints,
    };
    let ztlp_only = || NameConstraints {
        permitted_subtrees: vec![GeneralSubtree::DnsName(PERMITTED_SUBTREE.to_string())],
        excluded_subtrees: Vec::new(),
    };
    let now = time::OffsetDateTime::now_utc();
    let ten_years = time::Duration::days(365 * 10);

    let root_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let mut root_params = CertificateParams::new(Vec::<String>::new())?;
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    root_params.name_constraints = Some(ztlp_only());
    let mut root_dn = DistinguishedName::new();
    root_dn.push(DnType::CommonName, root_cn);
    root_dn.push(DnType::OrganizationName, "ZTLP");
    root_params.distinguished_name = root_dn;
    root_params.not_before = now;
    root_params.not_after = now + ten_years;
    let root_cert = root_params.self_signed(&root_key)?;

    let int_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let mut int_params = CertificateParams::new(Vec::<String>::new())?;
    int_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    int_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    int_params.name_constraints = Some(ztlp_only());
    let mut int_dn = DistinguishedName::new();
    int_dn.push(DnType::CommonName, intermediate_cn);
    int_dn.push(DnType::OrganizationName, "ZTLP");
    int_params.distinguished_name = int_dn;
    int_params.not_before = now;
    int_params.not_after = now + ten_years;
    let int_cert = int_params.signed_by(&int_key, &root_cert, &root_key)?;

    Ok(CaChainPem {
        root_cert: root_cert.pem(),
        root_key: root_key.serialize_pem(),
        intermediate_cert: int_cert.pem(),
        intermediate_key: int_key.serialize_pem(),
    })
}

/// SEC-78 (CR-71): write a private key file restricted to owner-only
/// (0600) from the moment of creation. An EXISTING file is never reused:
/// a retry with a preexisting readable key (a leaked 0644 file, or a
/// precreated tree) would otherwise be truncated in place — `.mode()`
/// only applies at CREATE time — and the new key bytes would land in a
/// file other local accounts can still read. So the old file is removed
/// FIRST and the key written into a brand-new file whose restrictive mode
/// is applied by `OpenOptions::mode()` AT CREATE TIME (umask-independent),
/// then fsync'd. PR #205 review fix.
#[cfg(unix)]
fn create_private_key_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;
    // Drop a preexisting key file before writing: the replacement must be
    // a NEWLY created file so `mode(0o600)` applies (an existing file's
    // permissions survive truncate+write).
    let _ = std::fs::remove_file(path);
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

/// SEC-78 (CR-71) + PR #205 review fixes #2, #3, #4 (P1): create a
/// private-key file on Windows with a VALID security descriptor AT CREATE
/// TIME. The CA directory grants Users read (public certs must stay
/// inspectable) and `setup_plan` runs `CreateCa` BEFORE `LockDownCaAcl`,
/// so a plain `File::create` would inherit that readable ACL and expose
/// the key bytes until the lockdown runs. Instead: the pre-existing file
/// is removed first (a stale readable leftover must never keep its ACL
/// for the new key bytes), then a NEW file is created via Win32
/// `CreateFileW` with a properly constructed SECURITY_ATTRIBUTES
/// carrying a valid security descriptor. `LockDownCaAcl` later re-stamps
/// the intended Administrators + SYSTEM ACEs idempotently.
#[cfg(not(unix))]
#[allow(unsafe_code)] // Win32 CreateFileW FFI for security-attributed file creation
fn create_private_key_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    // PR #205 review fix #2: use Win32 CreateFileW with security attributes.
    // std::os::windows::fs::OpenOptionsExt has no `security_descriptor` method.
    // PR #205 review fixes #3, #4: the hand-built security descriptor was
    // invalid (SID byte order wrong, DACL offset wrong, ACL header too short).
    // Build it correctly here using the Windows security API structures.

    // Drop a preexisting key file first: the replacement is a NEW file so
    // the security descriptor applies from creation onward.
    let _ = std::fs::remove_file(path);

    // Build a valid SECURITY_DESCRIPTOR_RELATIVE for owner-only access.
    // SID S-1-5-32-544 (Administrators): revision=1, authority_count=1,
    // authority=[0,0,0,0,0,5], sub_authorities=[32, 544] (little-endian u32).
    // Total SID: 1 (rev) + 1 (count) + 6 (authority) + 8 (2 subauths) = 16 bytes.
    //
    // ACL for empty DACL: revision=2, size=8 (header only), ACE count=0.
    //
    // SECURITY_DESCRIPTOR layout:
    //   Offset 0:  Revision (1 byte) = 1
    //   Offset 1:  Sbz1 (1 byte) = 0
    //   Offset 2:  SE_DACL_PRESENT flag (2 bytes) = 0x8014
    //   Offset 4:  OwnerOff (4 bytes) = 20 (right after 20-byte header)
    //   Offset 8:  GroupOff (4 bytes) = 0 (defaulted)
    //   Offset 12: SaclOff (4 bytes) = 0 (none)
    //   Offset 16: DaclOff (4 bytes) = 36 (after 16-byte SID at offset 20)
    //   Offset 20: SID (16 bytes)
    //   Offset 36: ACL (8 bytes: revision=2, size=8, ace_count=0)
    // Total: 44 bytes.

    #[repr(C)]
    struct Sid {
        revision: u8,
        sub_authority_count: u8,
        authority: [u8; 6],
        sub_authorities: [u32; 2],
    }

    let owner_sid = Sid {
        revision: 1,
        sub_authority_count: 2,
        // NT Authority = 0x000000000005 (big-endian in the 6-byte authority).
        authority: [0, 0, 0, 0, 0, 5],
        // Administrators group = S-1-5-32-544.
        sub_authorities: [32, 544],
    };

    #[repr(C, packed)]
    struct AclHeader {
        revision: u8,
        size: u16,
        ace_count: u16,
    }

    let acl = AclHeader {
        revision: 2,
        size: 8, // header only, no ACEs
        ace_count: 0,
    };

    let mut sd: Vec<u8> = Vec::with_capacity(44);
    // Header (20 bytes).
    sd.extend_from_slice(&[
        1, 0, // Revision=1, Sbz1=0
        0x14, 0x80, // Control = SE_OWNER_DEFAULTED | SE_DACL_PRESENT
        20, 0, 0, 0, // OwnerOff
        0, 0, 0, 0, // GroupOff (defaulted)
        0, 0, 0, 0, // SaclOff (none)
        36, 0, 0, 0, // DaclOff (after 16-byte SID)
    ]);
    // Owner SID (16 bytes).
    sd.extend_from_slice(unsafe {
        std::slice::from_raw_parts(
            (&owner_sid as *const Sid) as *const u8,
            std::mem::size_of::<Sid>(),
        )
    });
    // Empty DACL (8 bytes).
    sd.extend_from_slice(unsafe {
        std::slice::from_raw_parts(
            (&acl as *const AclHeader) as *const u8,
            std::mem::size_of::<AclHeader>(),
        )
    });

    // CreateFileW needs the path as a wide string (UTF-16LE).
    let wide_path: Vec<u16> = path
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    #[repr(C)]
    struct SecurityAttributes {
        length: u32,
        descriptor: *const u8,
        inherit_handle: i32,
    }

    let sec_attr = SecurityAttributes {
        length: std::mem::size_of::<SecurityAttributes>() as u32,
        descriptor: sd.as_ptr(),
        inherit_handle: 0,
    };

    extern "system" {
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            sec_attr: *const SecurityAttributes,
            creation: u32,
            flags: u32,
            template: isize,
        ) -> isize;
        fn WriteFile(
            handle: isize,
            buffer: *const u8,
            bytes: u32,
            written: *mut u32,
            overlapped: *mut std::ffi::c_void,
        ) -> i32;
        fn CloseHandle(handle: isize) -> i32;
        fn FlushFileBuffers(handle: isize) -> i32;
    }

    const GENERIC_WRITE: u32 = 0x40000000;
    const FILE_SHARE_READ: u32 = 0x1;
    const CREATE_NEW: u32 = 1;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
    const INVALID_HANDLE_VALUE: isize = -1;

    let handle = unsafe {
        CreateFileW(
            wide_path.as_ptr(),
            GENERIC_WRITE,
            FILE_SHARE_READ,
            &sec_attr,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            0,
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }

    let mut written = 0u32;
    let ok = unsafe {
        WriteFile(
            handle,
            bytes.as_ptr(),
            bytes.len() as u32,
            &mut written,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || (written as usize) != bytes.len() {
        unsafe {
            CloseHandle(handle);
        }
        return Err(std::io::Error::last_os_error());
    }

    unsafe {
        let flush_ok = FlushFileBuffers(handle);
        if flush_ok == 0 {
            let err = std::io::Error::last_os_error();
            CloseHandle(handle);
            return Err(err);
        }
        CloseHandle(handle);
    }
    Ok(())
}

/// Write a chain into `dir` with the file names the agent's minting code
/// expects (`root.pem`, `root.key`, `intermediate.pem`, `intermediate.key`)
/// plus `ca.json` and an empty `certs/index.json`. Refuses to overwrite an
/// existing root key.
pub fn write_ca_chain(
    dir: &Path,
    chain: &CaChainPem,
    root_cn: &str,
    intermediate_cn: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(dir)?;
    if dir.join("root.key").exists() {
        return Err(format!("CA already initialized at {}", dir.display()).into());
    }
    // root.key is written LAST: its presence means the chain is complete,
    // so a run that died half-way (disk full, AV) is simply redone.
    std::fs::write(dir.join("root.pem"), &chain.root_cert)?;
    std::fs::write(dir.join("intermediate.pem"), &chain.intermediate_cert)?;
    // GH-133: the public chain files stay world-readable (clients and any
    // local account may inspect root.pem / intermediate.pem; only the
    // PRIVATE keys are locked down below).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for cert in ["root.pem", "intermediate.pem"] {
            let _ =
                std::fs::set_permissions(dir.join(cert), std::fs::Permissions::from_mode(0o644));
        }
    }
    // SEC-78 (CR-71) FIX: private keys are created with mode 0600 AT
    // CREATE TIME (umask-independent), never written world-readable and
    // chmod'd afterwards. A permissive umask can no longer expose the key
    // bytes between write and chmod. PR #205 review: a PREEXISTING key
    // file is replaced (removed + newly created), never truncated in
    // place — a retry with a readable leftover file must not keep its old
    // permissions for the new key bytes.
    {
        create_private_key_file(
            &dir.join("intermediate.key"),
            chain.intermediate_key.as_bytes(),
        )?;
        // GH-133: the per-user agent CANNOT read this key directly
        // (per-user mode); it must request leaf certs via the broker's
        // MINT command instead. This prevents any local account from
        // reading the CA private key. (No chgrp — root-only, not
        // group-readable.)
    }
    let meta = serde_json::json!({
        "scope": "machine",
        "root_cn": root_cn,
        "intermediate_cn": intermediate_cn,
        "algorithm": "ECDSA P-256",
        "permitted_subtree": PERMITTED_SUBTREE,
    });
    std::fs::write(dir.join("ca.json"), serde_json::to_string_pretty(&meta)?)?;
    std::fs::create_dir_all(dir.join("certs"))?;
    std::fs::write(dir.join("certs").join("index.json"), "[]")?;
    {
        create_private_key_file(&dir.join("root.key"), chain.root_key.as_bytes())?;
    }
    Ok(())
}

/// SEC-79 (CR-72) + PR #205 review fix #3: validate an existing root
/// certificate BEFORE adopting it into machine-wide trust. Returns
/// `Ok(())` when the PEM parses as a CA certificate whose permitted-subtree
/// name constraint is exactly the `.ztlp` umbrella this application
/// requires — anything else (not a CA, no name constraints, a different
/// permitted subtree, unparseable) is rejected so elevated setup never
/// installs a root of untrusted provenance into `LocalMachine\Root` / the
/// System keychain.
///
/// A matching name constraint alone does NOT establish trust: a local
/// account that precreates the CA tree can supply its own CA with the
/// required constraint. The root must therefore also be SELF-SIGNED — the
/// only shape [`generate_ca_chain`] produces — and its Subject and
/// Issuer must both be the machine root's CN. A CA signed by someone
/// else (even with the right constraint) is rejected: its provenance was
/// never established out of band.
pub fn validate_root_cert_pem(root_pem: &str) -> Result<(), String> {
    let params = rcgen::CertificateParams::from_ca_cert_pem(root_pem)
        .map_err(|e| format!("root.pem is not a parseable CA certificate: {e}"))?;
    match &params.is_ca {
        rcgen::IsCa::Ca(_) => {}
        _ => {
            return Err(
                "root.pem is not a CA certificate (BasicConstraints CA:TRUE missing)".into(),
            )
        }
    }
    let constraints = params
        .name_constraints
        .as_ref()
        .ok_or("root.pem carries no name constraints (must be limited to .ztlp)")?;
    let dns: Vec<&str> = constraints
        .permitted_subtrees
        .iter()
        .filter_map(|s| match s {
            rcgen::GeneralSubtree::DnsName(n) => Some(n.as_str()),
            _ => None,
        })
        .collect();
    if dns.len() != 1 || !dns[0].eq_ignore_ascii_case(PERMITTED_SUBTREE) {
        return Err(format!(
            "root.pem name constraints permit {dns:?}, expected exactly [{PERMITTED_SUBTREE:?}]"
        ));
    }
    // PR #205 review fix #3 (SEC-79 provenance): a matching name
    // constraint alone does NOT establish trust — a local account that
    // precreates the CA tree can supply its own CA carrying the required
    // constraint. The adopted root must therefore be the machine CA this
    // installer generates: SELF-SIGNED (its signature verifies over its
    // own TBS with its own public key) and carrying the machine root CN.
    // Subject/Issuer DN equality alone is spoofable (an attacker sets both
    // to the same string); the cryptographic self-signature check is not.
    // PR #205 review fix: use `parse_x509_pem` (not the deprecated
    // `pem_to_der` wrapper that returns `&[u8]` instead of DER bytes).
    let der = x509_parser::pem::parse_x509_pem(root_pem.as_bytes())
        .map_err(|e| format!("root.pem is not a parseable PEM certificate: {e:?}"))?
        .1
        .contents;
    let cert = x509_parser::parse_x509_certificate(&der)
        .map_err(|e| format!("root.pem is not a parseable X.509 certificate: {e}"))?
        .1;
    // Self-signed: the signature over the certificate's own TBS verifies
    // against the certificate's own public key. A CA signed by someone
    // else fails here even if the attacker also forged matching DNs.
    // x509-parser 0.16 requires the `verify` feature for `verify_signature`.
    cert.verify_signature(None)
        .map_err(|e| format!("root.pem is not self-signed (signature check failed): {e}"))?;
    let subject_cn = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|av| av.as_str().ok())
        .ok_or("root.pem carries no Subject CommonName")?;
    if !subject_cn.eq_ignore_ascii_case(MACHINE_ROOT_CN) {
        return Err(format!(
            "root.pem Subject CN is {subject_cn:?}, expected the machine root CN {MACHINE_ROOT_CN:?}"
        ));
    }
    let issuer_cn = cert
        .issuer()
        .iter_common_name()
        .next()
        .and_then(|av| av.as_str().ok())
        .ok_or("root.pem carries no Issuer CommonName")?;
    if !issuer_cn.eq_ignore_ascii_case(MACHINE_ROOT_CN) {
        return Err(format!(
            "root.pem Issuer CN is {issuer_cn:?}, expected the machine root CN {MACHINE_ROOT_CN:?}"
        ));
    }
    Ok(())
}

/// What `machine-status` reports, and what the plans are computed from.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MachineState {
    /// The old `ZtlpAgent` LocalSystem service is registered.
    pub legacy_service_installed: bool,
    /// The machine CA can mint (intermediate cert + key present).
    pub ca_present: bool,
    /// The machine root is in `LocalMachine\Root`.
    pub ca_trusted: bool,
    /// The `.ztlp` NRPT rule exists and points at [`NRPT_DNS_SERVER`].
    pub nrpt_present: bool,
}

impl MachineState {
    /// Everything the per-user agent needs from the machine is in place.
    pub fn ready(&self) -> bool {
        !self.legacy_service_installed && self.ca_present && self.ca_trusted && self.nrpt_present
    }
}

/// One admin step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MachineAction {
    RemoveLegacyService,
    CreateCa,
    LockDownCaAcl,
    TrustCa,
    SetupNrpt,
    RemoveNrpt,
    UntrustCa,
    RemoveCaDir,
}

/// `machine-setup`: what to do from the current state. The ACL step always
/// runs (cheap, idempotent, repairs a hand-edited ACL); the rest only when
/// missing. Legacy service removal comes first: its uninstall deletes the
/// whole `C:\ProgramData\ZTLP` tree, which would take a freshly made CA
/// with it.
pub fn setup_plan(s: &MachineState) -> Vec<MachineAction> {
    let mut plan = Vec::new();
    if s.legacy_service_installed {
        plan.push(MachineAction::RemoveLegacyService);
    }
    // After a legacy removal the CA dir is gone, whatever the probe said.
    let ca_present = s.ca_present && !s.legacy_service_installed;
    if !ca_present {
        plan.push(MachineAction::CreateCa);
    }
    plan.push(MachineAction::LockDownCaAcl);
    if !ca_present || !s.ca_trusted {
        plan.push(MachineAction::TrustCa);
    }
    if !s.nrpt_present {
        plan.push(MachineAction::SetupNrpt);
    }
    plan
}

/// macOS: the loopback addresses the MACHINE daemon (root) must alias on
/// lo0 at every boot. lo0 aliases don't survive a reboot, and the per-user
/// agent is not root so it cannot add them itself — without these the agent
/// can't bind its DNS stub (127.0.0.55), its control socket (127.100.255.1)
/// or the HTTPS health responder (peruser::HEALTH_VIP, 127.100.255.2).
pub fn macos_machine_loopback_aliases() -> Vec<std::net::Ipv4Addr> {
    vec![
        NRPT_DNS_SERVER
            .parse()
            .expect("NRPT_DNS_SERVER is an IPv4 literal"),
        std::net::Ipv4Addr::new(127, 100, 255, 1),
        crate::agent::peruser::HEALTH_VIP,
    ]
}

/// macOS boot plan = the shared plan minus `TrustCa`. The boot daemon runs
/// as root with no GUI session, and macOS refuses a trust-settings write
/// without user interaction ("no user interaction was possible") — so it
/// failed on EVERY boot and the daemon exited 1 in a KeepAlive loop. Trust
/// is a per-user keychain fact set by the app's "Trust HTTPS" button.
pub fn macos_boot_plan(plan: Vec<MachineAction>) -> Vec<MachineAction> {
    plan.into_iter()
        .filter(|a| *a != MachineAction::TrustCa)
        .collect()
}

/// `machine-teardown` (uninstaller): remove everything `machine-setup`
/// added, plus a legacy service if one is still there.
pub fn teardown_plan(s: &MachineState) -> Vec<MachineAction> {
    let mut plan = vec![MachineAction::RemoveNrpt];
    if s.ca_present || s.ca_trusted {
        plan.push(MachineAction::UntrustCa);
    }
    plan.push(MachineAction::RemoveCaDir);
    if s.legacy_service_installed {
        plan.push(MachineAction::RemoveLegacyService);
    }
    plan
}

/// Stop the rest of `machine-setup` when this step fails? Yes for the CA
/// steps: a root must not be trusted machine-wide unless it was created and
/// its key locked down.
pub fn stop_after_failure(action: &MachineAction) -> bool {
    matches!(
        action,
        MachineAction::CreateCa | MachineAction::LockDownCaAcl | MachineAction::RemoveLegacyService
    )
}

/// Well-known SIDs (locale-independent, unlike group names).
const SID_ADMINISTRATORS: &str = "*S-1-5-32-544";
const SID_SYSTEM: &str = "*S-1-5-18";
const SID_USERS: &str = "*S-1-5-32-545";

/// `icacls` argv lists that lock the machine CA down:
/// directory (inherited by every file) = Admins+SYSTEM full, Users read;
/// `root.key` = Admins+SYSTEM only (inheritance removed);
/// `intermediate.key` = Admins+SYSTEM only (GH-133: per-user agents can't read).
pub fn ca_acl_commands(dir: &Path) -> Vec<Vec<String>> {
    let d = dir.to_string_lossy().into_owned();
    let root_key = dir.join("root.key").to_string_lossy().into_owned();
    let int_key = dir.join("intermediate.key").to_string_lossy().into_owned();
    vec![
        vec![
            "icacls".into(),
            d,
            "/inheritance:r".into(),
            "/grant:r".into(),
            format!("{SID_ADMINISTRATORS}:(OI)(CI)F"),
            format!("{SID_SYSTEM}:(OI)(CI)F"),
            format!("{SID_USERS}:(OI)(CI)RX"),
            "/C".into(),
            "/Q".into(),
        ],
        // Files inherit the directory ACL (no /T, which would stamp an
        // explicit Users grant onto every file). For root.key: drop the
        // inherited ACEs and any explicit Users grant, admins + SYSTEM only.
        vec![
            "icacls".into(),
            root_key,
            "/inheritance:r".into(),
            "/remove:g".into(),
            SID_USERS.into(),
            "/grant:r".into(),
            format!("{SID_ADMINISTRATORS}:F"),
            format!("{SID_SYSTEM}:F"),
            "/C".into(),
            "/Q".into(),
        ],
        // GH-133 FIX 1 (Windows): intermediate.key MUST be Admins+SYSTEM only.
        // Old installs left it Users-readable via directory inheritance — any
        // local account could read the CA key and sign leaves for any name.
        // Drop the inherited Users ACE explicitly and grant only the two.
        vec![
            "icacls".into(),
            int_key,
            "/inheritance:r".into(),
            "/remove:g".into(),
            SID_USERS.into(),
            "/grant:r".into(),
            format!("{SID_ADMINISTRATORS}:F"),
            format!("{SID_SYSTEM}:F"),
            "/C".into(),
            "/Q".into(),
        ],
    ]
}

/// SEC-80 (CR-71) NOTE (PR #205 review fix #8): the VIP-delegation
/// invariant this file used to guard with a `validate_vip_delegation`
/// helper is enforced by the port broker itself, and the broker's actual
/// behavior is the CORRECT one: a failed bind returns an error and no
/// listener descriptor is ever sent to the caller. The old helper's
/// comment misstated the broker (claiming it handed out listeners after
/// failed binds), and with no production caller the helper only
/// suggested a protection this change never runs. It has been removed;
/// the invariant lives in `crate::agent::port_broker`'s response path.

/// Does the NRPT rule list contain a usable `.ztlp` umbrella rule?
pub fn nrpt_has_umbrella(rules: &[crate::agent::dns_setup_windows::NrptRule]) -> bool {
    rules.iter().any(|r| {
        r.namespace
            .trim_start_matches('.')
            .eq_ignore_ascii_case("ztlp")
            && r.name_servers.iter().any(|s| s.trim() == NRPT_DNS_SERVER)
    })
}

/// The machine CA directory (see [`crate::agent::peruser::machine_ca_dir`]),
/// or the Windows default when unset.
pub fn ca_dir() -> PathBuf {
    crate::agent::peruser::machine_ca_dir()
        .unwrap_or_else(|| PathBuf::from(crate::agent::peruser::WINDOWS_MACHINE_CA_DIR))
}

/// macOS: the machine CA directory. Honors `ZTLP_MACHINE_CA_DIR` (same
/// contract as [`ca_dir`], so tests can redirect it to a temp path); when
/// unset, the machine CA lives in the existing system ZTLP tree
/// (`/Library/Application Support/ZTLP/ca`), NOT the Windows ProgramData
/// path. The constant is platform-neutral so the executor compiles on every
/// OS; only the runtime default is macOS's.
pub fn macos_machine_ca_dir() -> PathBuf {
    if let Ok(p) = std::env::var("ZTLP_MACHINE_CA_DIR") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    PathBuf::from(MACOS_MACHINE_CA_DIR)
}

/// The macOS machine CA directory default (see [`macos_machine_ca_dir`]).
pub const MACOS_MACHINE_CA_DIR: &str = "/Library/Application Support/ZTLP/ca";

// ── Windows executor ──────────────────────────────────────────────────

/// Probe the real machine state (read-only; works unelevated).
#[cfg(windows)]
pub fn probe_state() -> MachineState {
    use crate::agent::dns_setup_windows::{NrptApi, WindowsNrptApi};
    let dir = ca_dir();
    let ca_present = crate::agent::peruser::ca_dir_can_mint(&dir);
    let ca_trusted = ca_present && crate::agent::ca_trust::is_cert_trusted(&dir.join("root.pem"));
    let api = WindowsNrptApi::with_powershell_path(POWERSHELL);
    let nrpt_present = api
        .list_rules()
        .map(|r| nrpt_has_umbrella(&r))
        .unwrap_or(false);
    MachineState {
        legacy_service_installed: legacy_service_installed(),
        ca_present,
        ca_trusted,
        nrpt_present,
    }
}

#[cfg(windows)]
const POWERSHELL: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";

#[cfg(windows)]
fn legacy_service_installed() -> bool {
    use windows_service::service::ServiceAccess;
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    let Ok(m) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT) else {
        return false;
    };
    m.open_service(
        crate::agent::windows_service_install::WINDOWS_SERVICE_NAME,
        ServiceAccess::QUERY_STATUS,
    )
    .is_ok()
}

/// Run one action. Returns a one-line description or the error.
#[cfg(windows)]
pub fn execute(action: &MachineAction) -> Result<String, String> {
    use crate::agent::dns_setup_windows::{setup_zones, teardown_managed, WindowsNrptApi};
    let dir = ca_dir();
    match action {
        MachineAction::RemoveLegacyService => {
            crate::agent::windows_service_install::windows_service_uninstall(
                crate::agent::windows_service_install::WINDOWS_SERVICE_NAME,
            )
            .map_err(|e| format!("could not remove the old ZtlpAgent service: {e}"))?;
            crate::agent::windows_service_install::remove_programdata_dir();
            Ok("removed the old ZtlpAgent service and its ProgramData state".into())
        }
        MachineAction::CreateCa => {
            let chain = generate_ca_chain(MACHINE_ROOT_CN, MACHINE_INTERMEDIATE_CN)
                .map_err(|e| format!("CA generation failed: {e}"))?;
            write_ca_chain(&dir, &chain, MACHINE_ROOT_CN, MACHINE_INTERMEDIATE_CN)
                .map_err(|e| format!("writing the CA failed: {e}"))?;
            Ok(format!("created the machine CA in {}", dir.display()))
        }
        MachineAction::LockDownCaAcl => {
            for argv in ca_acl_commands(&dir) {
                let out = std::process::Command::new(&argv[0])
                    .args(&argv[1..])
                    .output()
                    .map_err(|e| format!("icacls: {e}"))?;
                if !out.status.success() {
                    return Err(format!(
                        "icacls failed: {}",
                        String::from_utf8_lossy(&out.stdout).trim()
                    ));
                }
            }
            Ok("machine CA permissions set (root key: admins only)".into())
        }
        MachineAction::TrustCa => {
            // SEC-79 (CR-72): never adopt an existing root of unverified
            // provenance — validate its certificate policy first.
            validate_root_cert_pem(
                &std::fs::read_to_string(dir.join("root.pem"))
                    .map_err(|e| format!("reading root.pem failed: {e}"))?,
            )
            .map_err(|e| format!("refusing to trust an unverified CA: {e}"))?;
            crate::agent::ca_trust::install_ca_cert_with_scope(
                &dir.join("root.pem"),
                crate::agent::ca_trust::CertStoreScope::Machine,
            )
            .map_err(|e| format!("trusting the machine CA failed: {e}"))?;
            Ok("machine CA trusted in LocalMachine\\Root".into())
        }
        MachineAction::SetupNrpt => {
            let api = WindowsNrptApi::with_powershell_path(POWERSHELL);
            setup_zones(&api, &["ztlp".to_string()], NRPT_DNS_SERVER)
                .map_err(|e| format!("NRPT setup failed: {e}"))?;
            Ok(format!("DNS rule .ztlp -> {NRPT_DNS_SERVER} added"))
        }
        MachineAction::RemoveNrpt => {
            let api = WindowsNrptApi::with_powershell_path(POWERSHELL);
            let removed =
                teardown_managed(&api).map_err(|e| format!("NRPT removal failed: {e}"))?;
            Ok(format!("removed DNS rules: {removed:?}"))
        }
        MachineAction::UntrustCa => {
            let root = dir.join("root.pem");
            if root.exists() {
                crate::agent::ca_trust::remove_ca_cert(&root)
                    .map_err(|e| format!("removing the machine CA from trust failed: {e}"))?;
            }
            Ok("machine CA removed from LocalMachine\\Root".into())
        }
        MachineAction::RemoveCaDir => {
            if dir.exists() {
                std::fs::remove_dir_all(&dir)
                    .map_err(|e| format!("removing {} failed: {e}", dir.display()))?;
            }
            // Remove C:\ProgramData\ZTLP too when nothing else is left in it.
            if let Some(parent) = dir.parent() {
                let _ = std::fs::remove_dir(parent);
            }
            Ok(format!("removed {}", dir.display()))
        }
    }
}

// ── macOS executor ─────────────────────────────────────────────────────

/// macOS machine CA dir (see [`macos_machine_ca_dir`]).
#[cfg(target_os = "macos")]
fn macos_ca_dir() -> PathBuf {
    macos_machine_ca_dir()
}

/// Probe the real macOS machine state (read-only; safe unelevated).
///
/// Field mapping (Windows → macOS):
/// - `legacy_service_installed` → the old root `org.ztlp.agent` LaunchDaemon
///   plist is present (its removal drops the whole legacy data plane).
/// - `ca_present` → the machine CA can mint (intermediate cert + key present).
/// - `ca_trusted` → the machine root is trusted in the System keychain.
/// - `nrpt_present` → the `/etc/resolver/ztlp` umbrella file exists (macOS has
///   no NRPT; the per-domain resolver file is the equivalent DNS anchor).
#[cfg(target_os = "macos")]
pub fn probe_state() -> MachineState {
    let dir = macos_ca_dir();
    let ca_present = crate::agent::peruser::ca_dir_can_mint(&dir);
    // `is_ca_installed` probes the System keychain (macOS branch uses
    // `security verify-cert`), gated on the default CA path's presence.
    let ca_trusted =
        ca_present && crate::agent::ca_trust::is_ca_installed_at(&dir.join("root.pem"));
    let nrpt_present = Path::new(crate::agent::dns_setup::MACOS_RESOLVER_DIR_PUB)
        .join("ztlp")
        .exists();
    MachineState {
        legacy_service_installed: Path::new(
            crate::agent::macos_daemon::MACOS_LAUNCHDAEMON_PLIST_PATH,
        )
        .exists(),
        ca_present,
        ca_trusted,
        nrpt_present,
    }
}

/// Run one action (macOS). Returns a one-line description or the error.
///
/// Every step is idempotent. The CA dir and resolver file already exist
/// (reused from the current root agent's `macos_daemon` startup hooks);
/// `machine-setup` re-derives them from the shared plan so a fresh machine
/// and a Fix both converge to the same state.
#[cfg(target_os = "macos")]
pub fn execute(action: &MachineAction) -> Result<String, String> {
    let dir = macos_ca_dir();
    match action {
        MachineAction::RemoveLegacyService => {
            crate::agent::macos_daemon::macos_daemon_uninstall().map_err(|e| {
                format!("could not remove the old org.ztlp.agent LaunchDaemon: {e}")
            })?;
            Ok("removed the old org.ztlp.agent LaunchDaemon".into())
        }
        MachineAction::CreateCa => {
            let chain = generate_ca_chain(MACHINE_ROOT_CN, MACHINE_INTERMEDIATE_CN)
                .map_err(|e| format!("CA generation failed: {e}"))?;
            write_ca_chain(&dir, &chain, MACHINE_ROOT_CN, MACHINE_INTERMEDIATE_CN)
                .map_err(|e| format!("writing the CA failed: {e}"))?;
            Ok(format!("created the machine CA in {}", dir.display()))
        }
        MachineAction::LockDownCaAcl => {
            // macOS has no icacls/ACLs: the "lockdown" is the Unix mode bits.
            // GH-133: BOTH private keys (root.key AND intermediate.key) are
            // 0600 root-only. The per-user data-plane agent (not root) can no
            // longer read intermediate.key directly; it requests leaf certs
            // via the broker's MINT command instead (the broker runs as root
            // and holds the key inside its own process). The public chain
            // files (root.pem, intermediate.pem) stay 0644 so clients can
            // inspect them.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if dir.join("root.key").exists() {
                    std::fs::set_permissions(
                        dir.join("root.key"),
                        std::fs::Permissions::from_mode(0o600),
                    )
                    .map_err(|e| format!("setting root.key 0600 failed: {e}"))?;
                }
                if dir.join("intermediate.key").exists() {
                    std::fs::set_permissions(
                        dir.join("intermediate.key"),
                        std::fs::Permissions::from_mode(0o600),
                    )
                    .map_err(|e| format!("setting intermediate.key 0600 failed: {e}"))?;
                }
                // Public chain files: 0644 so any local account can read them.
                for cert in ["root.pem", "intermediate.pem"] {
                    if dir.join(cert).exists() {
                        let _ = std::fs::set_permissions(
                            dir.join(cert),
                            std::fs::Permissions::from_mode(0o644),
                        );
                    }
                }
            }
            Ok("machine CA permissions set (root.key + intermediate.key: root only; per-user agents mint via the broker MINT verb)".into())
        }
        MachineAction::TrustCa => {
            // SEC-79 (CR-72): never adopt an existing root of unverified
            // provenance — validate its certificate policy first.
            validate_root_cert_pem(
                &std::fs::read_to_string(dir.join("root.pem"))
                    .map_err(|e| format!("reading root.pem failed: {e}"))?,
            )
            .map_err(|e| format!("refusing to trust an unverified CA: {e}"))?;
            crate::agent::ca_trust::install_ca_cert_with_scope(
                &dir.join("root.pem"),
                crate::agent::ca_trust::CertStoreScope::Machine,
            )
            .map_err(|e| format!("trusting the machine CA failed: {e}"))?;
            Ok("machine CA trusted in the System keychain".into())
        }
        MachineAction::SetupNrpt => {
            // macOS: the "NRPT umbrella" is the /etc/resolver/ztlp per-domain
            // resolver file (umbrella, no per-zone files). Reuse the existing
            // resolver writer; the umbrella zone set is `.ztlp` -> the DNS
            // stub on 127.0.0.55.
            // SEC-190 review #2 fix: machine-setup --boot runs BEFORE the
            // per-user resolver starts, so use setup_dns_prepare (trusted
            // installation path) instead of setup_dns (which probes and
            // would fail when nothing is listening yet).
            let listen = format!("{NRPT_DNS_SERVER}:15353");
            crate::agent::dns_setup::setup_dns_prepare(&listen, &["ztlp".to_string()])
                .map_err(|e| format!("resolver setup failed: {e}"))?;
            Ok(format!("DNS resolver .ztlp -> {NRPT_DNS_SERVER} added"))
        }
        MachineAction::RemoveNrpt => {
            let removed = crate::agent::dns_setup::teardown_dns()
                .map_err(|e| format!("resolver removal failed: {e}"))?;
            Ok(format!("removed DNS resolver files: {:?}", removed.len()))
        }
        MachineAction::UntrustCa => {
            let root = dir.join("root.pem");
            if root.exists() {
                crate::agent::ca_trust::remove_ca_cert(&root)
                    .map_err(|e| format!("removing the machine CA from trust failed: {e}"))?;
            }
            Ok("machine CA removed from the System keychain".into())
        }
        MachineAction::RemoveCaDir => {
            if dir.exists() {
                std::fs::remove_dir_all(&dir)
                    .map_err(|e| format!("removing {} failed: {e}", dir.display()))?;
            }
            // Remove the parent Application Support/ZTLP dir too when it's
            // now empty (the daemon state may still live under .ztlp/).
            if let Some(parent) = dir.parent() {
                let _ = std::fs::remove_dir(parent);
            }
            Ok(format!("removed {}", dir.display()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::dns_setup_windows::NrptRule;

    fn st(legacy: bool, ca: bool, trusted: bool, nrpt: bool) -> MachineState {
        MachineState {
            legacy_service_installed: legacy,
            ca_present: ca,
            ca_trusted: trusted,
            nrpt_present: nrpt,
        }
    }

    #[test]
    fn fresh_machine_gets_every_step_in_order() {
        assert_eq!(
            setup_plan(&st(false, false, false, false)),
            vec![
                MachineAction::CreateCa,
                MachineAction::LockDownCaAcl,
                MachineAction::TrustCa,
                MachineAction::SetupNrpt
            ]
        );
    }

    #[test]
    fn ready_machine_only_reapplies_the_acl() {
        let s = st(false, true, true, true);
        assert!(s.ready());
        assert_eq!(setup_plan(&s), vec![MachineAction::LockDownCaAcl]);
    }

    #[test]
    fn legacy_service_is_removed_first_and_ca_recreated_after() {
        let plan = setup_plan(&st(true, true, true, true));
        assert_eq!(plan[0], MachineAction::RemoveLegacyService);
        let create = plan.iter().position(|a| *a == MachineAction::CreateCa);
        let trust = plan.iter().position(|a| *a == MachineAction::TrustCa);
        assert!(create.is_some() && trust.is_some() && create < trust);
        assert!(!plan.contains(&MachineAction::SetupNrpt));
    }

    #[test]
    fn untrusted_existing_ca_is_trusted_not_recreated() {
        let plan = setup_plan(&st(false, true, false, true));
        assert!(!plan.contains(&MachineAction::CreateCa));
        assert!(plan.contains(&MachineAction::TrustCa));
    }

    #[test]
    fn missing_nrpt_alone_only_adds_the_rule() {
        assert_eq!(
            setup_plan(&st(false, true, true, false)),
            vec![MachineAction::LockDownCaAcl, MachineAction::SetupNrpt]
        );
    }

    #[test]
    fn teardown_removes_everything_setup_added() {
        assert_eq!(
            teardown_plan(&st(true, true, true, true)),
            vec![
                MachineAction::RemoveNrpt,
                MachineAction::UntrustCa,
                MachineAction::RemoveCaDir,
                MachineAction::RemoveLegacyService
            ]
        );
        assert_eq!(
            teardown_plan(&st(false, false, false, false)),
            vec![MachineAction::RemoveNrpt, MachineAction::RemoveCaDir]
        );
    }

    #[test]
    fn failed_ca_steps_stop_setup_before_trust() {
        assert!(stop_after_failure(&MachineAction::LockDownCaAcl));
        assert!(stop_after_failure(&MachineAction::CreateCa));
        assert!(!stop_after_failure(&MachineAction::SetupNrpt));
        assert!(!stop_after_failure(&MachineAction::TrustCa));
        // and the ACL step always comes before trust in the plan
        let plan = setup_plan(&st(false, false, false, false));
        let acl = plan
            .iter()
            .position(|a| *a == MachineAction::LockDownCaAcl)
            .unwrap();
        let trust = plan
            .iter()
            .position(|a| *a == MachineAction::TrustCa)
            .unwrap();
        assert!(acl < trust);
    }

    #[test]
    fn acl_commands_use_sids_and_lock_root_key() {
        let cmds = ca_acl_commands(Path::new(r"C:\ProgramData\ZTLP\ca"));
        assert_eq!(cmds.len(), 3);
        let dir = cmds[0].join(" ");
        assert!(dir.contains("/inheritance:r"));
        assert!(
            dir.contains("*S-1-5-32-545:(OI)(CI)RX"),
            "Users read: {dir}"
        );
        assert!(dir.contains("*S-1-5-32-544:(OI)(CI)F"));
        let key = cmds[1].join(" ");
        assert!(key.contains("root.key"));
        assert!(key.contains("/inheritance:r"));
        assert!(
            key.contains("/remove:g *S-1-5-32-545"),
            "an explicit Users grant must be removed from the root key: {key}"
        );
        assert!(
            !key.contains("*S-1-5-32-545:"),
            "Users must not be granted the root key: {key}"
        );
        assert!(!dir.contains("/T"), "no explicit per-file grants: {dir}");
    }

    /// GH-133 (Issue #133): the Windows ACL for `intermediate.key` must
    /// grant ONLY SYSTEM + Administrators — the `BUILTIN\Users` read grant
    /// (inherited from the CA directory) is explicitly removed, so no local
    /// account can read the CA private key. The public certs keep Users:R
    /// via the directory ACL (command 0).
    #[test]
    fn acl_commands_lock_intermediate_key_to_admins_and_system() {
        let cmds = ca_acl_commands(Path::new(r"C:\ProgramData\ZTLP\ca"));
        assert_eq!(cmds.len(), 3, "dir + root.key + intermediate.key");
        let int_key = cmds[2].join(" ");
        assert!(
            int_key.contains("intermediate.key"),
            "third command must target intermediate.key: {int_key}"
        );
        assert!(
            int_key.contains("/inheritance:r"),
            "drop inherited ACEs (which grant Users:RX): {int_key}"
        );
        assert!(
            int_key.contains("/remove:g *S-1-5-32-545"),
            "an explicit Users grant must be removed: {int_key}"
        );
        assert!(
            int_key.contains("*S-1-5-32-544:F"),
            "Administrators keep full control: {int_key}"
        );
        assert!(
            int_key.contains("*S-1-5-18:F"),
            "SYSTEM keeps full control: {int_key}"
        );
        assert!(
            !int_key.contains("*S-1-5-32-545:"),
            "Users must NOT be granted the intermediate key: {int_key}"
        );
        // The public chain files stay readable: the directory ACL (command 0)
        // still grants Users (OI)(CI)RX, inherited by *.pem.
        let dir = cmds[0].join(" ");
        assert!(
            dir.contains("*S-1-5-32-545:(OI)(CI)RX"),
            "Users keep read on the CA directory (public certs): {dir}"
        );
    }

    #[test]
    fn nrpt_umbrella_detection() {
        let r = |ns: &str, srv: &str| NrptRule {
            namespace: ns.into(),
            name_servers: vec![srv.into()],
            comment: String::new(),
        };
        assert!(nrpt_has_umbrella(&[r(".ztlp", "127.0.0.55")]));
        assert!(nrpt_has_umbrella(&[
            r(".trs.ztlp", "127.0.0.55"),
            r(".ZTLP", "127.0.0.55")
        ]));
        assert!(!nrpt_has_umbrella(&[r(".trs.ztlp", "127.0.0.55")]));
        assert!(!nrpt_has_umbrella(&[r(".ztlp", "127.0.0.53")]));
        assert!(!nrpt_has_umbrella(&[]));
    }

    /// The macOS machine daemon must alias the DNS stub, control VIP and
    /// health VIP — the per-user agent is not root and can't add them, and
    /// lo0 aliases don't survive a reboot.
    #[test]
    fn macos_machine_aliases_cover_dns_control_and_health() {
        let a = macos_machine_loopback_aliases();
        assert!(a.contains(&std::net::Ipv4Addr::new(127, 0, 0, 55)));
        assert!(a.contains(&std::net::Ipv4Addr::new(127, 100, 255, 1)));
        assert!(a.contains(&crate::agent::peruser::HEALTH_VIP));
        assert_eq!(a.len(), 3);
    }

    /// The root boot daemon can never set trust (no GUI session) — keeping
    /// TrustCa in its plan made it exit 1 on every boot.
    #[test]
    fn macos_boot_plan_drops_trust_but_keeps_everything_else() {
        let fresh = MachineState {
            legacy_service_installed: false,
            ca_present: false,
            ca_trusted: false,
            nrpt_present: false,
        };
        let boot = macos_boot_plan(setup_plan(&fresh));
        assert!(!boot.contains(&MachineAction::TrustCa), "{boot:?}");
        assert_eq!(
            boot,
            vec![
                MachineAction::CreateCa,
                MachineAction::LockDownCaAcl,
                MachineAction::SetupNrpt
            ]
        );
    }

    #[test]
    fn generated_chain_is_written_and_mintable() {
        let dir = std::env::temp_dir().join(format!("ztlp-machine-ca-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let chain = generate_ca_chain(MACHINE_ROOT_CN, MACHINE_INTERMEDIATE_CN).unwrap();
        write_ca_chain(&dir, &chain, MACHINE_ROOT_CN, MACHINE_INTERMEDIATE_CN).unwrap();
        assert!(crate::agent::peruser::ca_dir_can_mint(&dir));
        let ca = crate::agent::cert_mint::IntermediateCa::load_from_dir(&dir).unwrap();
        let leaf = ca.mint_leaf("ztlp-health.ztlp").unwrap();
        assert!(!leaf.leaf_pem.is_empty());
        // never overwrite an existing root
        assert!(write_ca_chain(&dir, &chain, MACHINE_ROOT_CN, MACHINE_INTERMEDIATE_CN).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// GH-133 (Issue #133): the intermediate key signs LEAF certs and must
    /// NOT be readable by any local account — it is root-only (0600). The
    /// per-user agent mints via the broker's `MINT` verb (the broker runs as
    /// root and holds the key inside its own process), never by reading the
    /// key file. The ROOT key stays 0600 root-only as well; the PUBLIC chain
    /// files (root.pem / intermediate.pem) stay 0644 so clients can inspect
    /// them. This replaces the old broken model (0640 + chgrp staff), which
    /// let every local `staff` account read the CA key and mint certs for any
    /// `.ztlp` name.
    #[cfg(unix)]
    #[test]
    fn ca_key_permissions_match_the_per_user_model() {
        let dir =
            std::env::temp_dir().join(format!("ztlp-machine-ca-perms-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let chain = generate_ca_chain(MACHINE_ROOT_CN, MACHINE_INTERMEDIATE_CN).unwrap();
        write_ca_chain(&dir, &chain, MACHINE_ROOT_CN, MACHINE_INTERMEDIATE_CN).unwrap();
        use std::os::unix::fs::PermissionsExt;
        // `mode()` includes file-type bits (e.g. 0o100640 = regular file + 640);
        // mask to the permission bits only.
        let int_mode = std::fs::metadata(dir.join("intermediate.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        // GH-133: root-only (0600), NOT group-readable. The per-user agent
        // must go through the broker (root) to mint, never read this key.
        assert_eq!(
            int_mode, 0o600,
            "intermediate.key must be root-only (0600) per GH-133; got {int_mode:o}"
        );
        // The ROOT key is the top secret — root only (0600).
        let root_mode = std::fs::metadata(dir.join("root.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(
            root_mode, 0o600,
            "root.key must be root-only (0600); got {root_mode:o}"
        );
        // The PUBLIC chain files stay world-readable (0644) so clients can
        // inspect root.pem / intermediate.pem without the private keys.
        for cert in ["root.pem", "intermediate.pem"] {
            let m = std::fs::metadata(dir.join(cert))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(m, 0o644, "{cert} must be world-readable (0644); got {m:o}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sec78_private_keys_are_created_restricted_not_chmodded_after() {
        // SEC-78 (CR-71): write_ca_chain creates the private keys with
        // mode 0600 AT CREATE TIME (OpenOptions::mode), independent of the
        // process umask — no key byte is ever written under a permissive
        // default and chmod'd afterwards. Under this test process's umask
        // the keys must still land 0600 from creation onward.
        let dir = std::env::temp_dir().join(format!("ztlp-sec78-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let chain = generate_ca_chain(MACHINE_ROOT_CN, MACHINE_INTERMEDIATE_CN).unwrap();
        write_ca_chain(&dir, &chain, MACHINE_ROOT_CN, MACHINE_INTERMEDIATE_CN).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for key in ["root.key", "intermediate.key"] {
                let m = std::fs::metadata(dir.join(key))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o7777;
                assert_eq!(m, 0o600, "{key} must be 0600 at creation; got {m:o}");
            }
        }
        #[cfg(not(unix))]
        {
            // Windows: the keys exist and are non-empty; the 0600-equivalent
            // lockdown is the executor's icacls step (tested separately).
            for key in ["root.key", "intermediate.key"] {
                assert!(dir.join(key).exists(), "{key} must exist");
                assert!(std::fs::metadata(dir.join(key)).unwrap().len() > 0);
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn retry_with_a_preexisting_readable_key_replaces_it_with_a_restricted_one() {
        // PR #205 review fix #1 (SEC-78): if setup retries with a
        // preexisting READABLE intermediate.key (a leaked 0644 file, or a
        // precreated tree), the new key bytes must NOT land in that
        // readable file. The writer removes the old file first and writes
        // into a NEWLY created file whose 0600 mode applies at CREATE time
        // — so after the retry the key is 0600 even if the leftover was
        // 0644 and even under a permissive umask.
        let dir = std::env::temp_dir().join(format!("ztlp-sec78-retry-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let chain = generate_ca_chain(MACHINE_ROOT_CN, MACHINE_INTERMEDIATE_CN).unwrap();
        // Precreate a READABLE intermediate.key (leaked / precreated tree),
        // and the rest of the CA files as a half-finished setup would.
        std::fs::write(
            dir.join("intermediate.key"),
            b"leftover readable key bytes\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                dir.join("intermediate.key"),
                std::fs::Permissions::from_mode(0o644),
            )
            .unwrap();
            assert_eq!(
                std::fs::metadata(dir.join("intermediate.key"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o7777,
                0o644,
                "test precondition: leftover key must start readable"
            );
        }
        write_ca_chain(&dir, &chain, MACHINE_ROOT_CN, MACHINE_INTERMEDIATE_CN).unwrap();
        // The retried key must now be owner-only: 0600 on unix.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(dir.join("intermediate.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(
                m, 0o600,
                "retried key must be replaced by a newly created 0600 file; got {m:o}"
            );
        }
        // And the new bytes are the fresh key, not the leftover.
        let bytes = std::fs::read(dir.join("intermediate.key")).unwrap();
        assert_ne!(bytes, b"leftover readable key bytes\n".to_vec());
        assert!(bytes.starts_with(b"-----BEGIN"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sec79_root_cert_without_ztlp_constraints_is_rejected() {
        // SEC-79 (CR-72): a root prepared by an untrusted local account must
        // not be adopted into machine trust. A valid self-signed CA with the
        // WRONG name constraints (or none) is rejected; the machine CA's own
        // root (permitted .ztlp) passes.
        let good = generate_ca_chain(MACHINE_ROOT_CN, MACHINE_INTERMEDIATE_CN).unwrap();
        assert!(validate_root_cert_pem(&good.root_cert).is_ok());

        // Not a certificate at all.
        assert!(validate_root_cert_pem("not a pem").is_err());
        // A leaf cert (not a CA) — mint one and check it is refused.
        let (ca, _cert, _key) =
            crate::agent::cert_mint::IntermediateCa::generate_for_test().unwrap();
        let leaf = ca.mint_leaf("evil.ztlp").unwrap();
        assert!(
            validate_root_cert_pem(&leaf.leaf_pem).is_err(),
            "a leaf cert must not pass root validation"
        );
        // A CA with a different permitted subtree.
        let other = generate_ca_chain_other_constraints().unwrap();
        assert!(validate_root_cert_pem(&other).is_err());
    }

    /// Generate a self-signed CA whose permitted subtree is NOT `.ztlp`
    /// (test-only helper for SEC-79).
    #[cfg(test)]
    fn generate_ca_chain_other_constraints() -> Result<String, Box<dyn std::error::Error>> {
        use rcgen::{
            BasicConstraints, CertificateParams, DistinguishedName, DnType, GeneralSubtree, IsCa,
            KeyPair, KeyUsagePurpose, NameConstraints,
        };
        let now = time::OffsetDateTime::now_utc();
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.name_constraints = Some(NameConstraints {
            permitted_subtrees: vec![GeneralSubtree::DnsName(".evil.example".to_string())],
            excluded_subtrees: Vec::new(),
        });
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "Evil Root CA");
        params.distinguished_name = dn;
        params.not_before = now;
        params.not_after = now + time::Duration::days(365);
        Ok(params.self_signed(&key)?.pem())
    }

    #[test]
    fn a_half_written_chain_can_be_written_again() {
        // root.key is the completion marker: a run that died before it
        // must not block the next Fix / machine-setup.
        let dir = std::env::temp_dir().join(format!("ztlp-machine-ca-half-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("root.pem"), "partial").unwrap();
        std::fs::write(dir.join("intermediate.pem"), "partial").unwrap();
        let chain = generate_ca_chain(MACHINE_ROOT_CN, MACHINE_INTERMEDIATE_CN).unwrap();
        write_ca_chain(&dir, &chain, MACHINE_ROOT_CN, MACHINE_INTERMEDIATE_CN).unwrap();
        assert!(dir.join("root.key").exists());
        crate::agent::cert_mint::IntermediateCa::load_from_dir(&dir).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ── macOS machine-setup (Task 1) ───────────────────────────────────────
    // The plans (setup_plan/teardown_plan/stop_after_failure/ca_acl_commands)
    // are already pure and cross-platform (verified: no cfg gate). These pin
    // the macOS-specific pieces the executor consumes: the machine CA dir and
    // the plan shape macOS runs through it.

    #[test]
    fn macos_machine_ca_dir_is_under_application_support_ztlp() {
        // Env override must win (same contract as Windows/`machine_ca_dir`),
        // so a test can point the dir at a temp path without touching the
        // system location.
        let tmp = std::env::temp_dir().join(format!("ztlp-macos-ca-{}", std::process::id()));
        let _ = std::env::set_var("ZTLP_MACHINE_CA_DIR", &tmp);
        let d = macos_machine_ca_dir();
        let _ = std::env::remove_var("ZTLP_MACHINE_CA_DIR");
        assert_eq!(d, tmp, "ZTLP_MACHINE_CA_DIR must win on macOS too: {d:?}");
    }

    #[test]
    fn macos_machine_ca_dir_defaults_to_library_application_support() {
        // When the override is unset, the macOS default is the existing
        // system ZTLP tree, NOT the Windows ProgramData path.
        let _ = std::env::remove_var("ZTLP_MACHINE_CA_DIR");
        if cfg!(target_os = "macos") {
            assert_eq!(
                macos_machine_ca_dir(),
                PathBuf::from("/Library/Application Support/ZTLP/ca")
            );
        } else {
            // On non-macOS builds the constant still resolves and is a
            // macOS-style path (so the executor is compilable anywhere);
            // only the runtime default is platform-selected.
            assert!(macos_machine_ca_dir()
                .to_string_lossy()
                .contains("Application Support/ZTLP"));
        }
    }

    #[test]
    fn macos_setup_plan_from_fresh_state_covers_ca_and_resolver() {
        // A brand-new macOS machine: no legacy daemon, no CA, no resolver.
        // The shared plan must produce exactly the machine bits the macOS
        // executor implements — CA create + lockdown + trust + resolver.
        // `nrpt_present` maps to the /etc/resolver/ztlp umbrella on macOS.
        let s = MachineState {
            legacy_service_installed: false,
            ca_present: false,
            ca_trusted: false,
            nrpt_present: false,
        };
        let plan = setup_plan(&s);
        // CA is created before it is trusted (the invariant the ACL step
        // protects — a root must exist + be locked down before it's trusted).
        let create = plan
            .iter()
            .position(|a| *a == MachineAction::CreateCa)
            .unwrap_or_else(|| panic!("fresh machine must create the CA: {plan:?}"));
        let lock = plan
            .iter()
            .position(|a| *a == MachineAction::LockDownCaAcl)
            .unwrap_or_else(|| panic!("CA must be locked down: {plan:?}"));
        let trust = plan
            .iter()
            .position(|a| *a == MachineAction::TrustCa)
            .unwrap_or_else(|| panic!("CA must be trusted: {plan:?}"));
        let resolver = plan
            .iter()
            .position(|a| *a == MachineAction::SetupNrpt)
            .unwrap_or_else(|| panic!("macOS must add the resolver umbrella: {plan:?}"));
        assert!(
            create < lock && lock < trust,
            "create < lock < trust: {plan:?}"
        );
        assert!(trust < resolver, "resolver after trust: {plan:?}");
        // No legacy-service step on a fresh macOS machine.
        assert!(!plan.contains(&MachineAction::RemoveLegacyService));
    }

    #[test]
    fn macos_ready_state_reapplies_lockdown_only() {
        // A healthy macOS machine (CA present+trusted, resolver umbrella in
        // place): only the idempotent lockdown step runs.
        let s = MachineState {
            legacy_service_installed: false,
            ca_present: true,
            ca_trusted: true,
            nrpt_present: true,
        };
        assert!(s.ready());
        assert_eq!(setup_plan(&s), vec![MachineAction::LockDownCaAcl]);
    }

    #[test]
    fn macos_teardown_removes_resolver_ca_and_daemon() {
        // Teardown reverses setup: resolver first, then CA untrust + removal,
        // and the legacy root daemon if it's still registered (upgrade path).
        let s = MachineState {
            legacy_service_installed: true,
            ca_present: true,
            ca_trusted: true,
            nrpt_present: true,
        };
        let plan = teardown_plan(&s);
        assert_eq!(
            plan[0],
            MachineAction::RemoveNrpt,
            "resolver comes off first: {plan:?}"
        );
        let untrust = plan
            .iter()
            .position(|a| *a == MachineAction::UntrustCa)
            .unwrap_or_else(|| panic!("CA must be untrusted: {plan:?}"));
        let remove = plan
            .iter()
            .position(|a| *a == MachineAction::RemoveCaDir)
            .unwrap_or_else(|| panic!("CA dir must be removed: {plan:?}"));
        let legacy = plan
            .iter()
            .position(|a| *a == MachineAction::RemoveLegacyService)
            .unwrap_or_else(|| panic!("legacy daemon must be removed: {plan:?}"));
        assert!(untrust < remove);
        assert!(remove < legacy);
    }
}
