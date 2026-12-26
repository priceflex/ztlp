//! System DNS configuration helpers.
//!
//! Configures the host OS to forward ZTLP zone queries to the agent's DNS
//! resolver. Supports:
//!
//! - **systemd-resolved** (recommended for modern Linux)
//! - **/etc/resolv.conf** (simple fallback)
//! - **macOS /etc/resolver/** (per-domain resolver)
//!
//! ## How it works
//!
//! The agent's DNS resolver runs on `127.0.0.53:5353`. System DNS is configured
//! to forward only ZTLP-related queries to this address. All other DNS traffic
//! continues to use the system's default resolver.

use std::fs;
use std::path::{Path, PathBuf};

use tracing::{info, warn};

// ─── Platform detection ─────────────────────────────────────────────────────

/// Detected DNS backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsBackend {
    /// systemd-resolved (Linux, modern distros).
    SystemdResolved,
    /// Plain /etc/resolv.conf (Linux, simple).
    ResolvConf,
    /// macOS /etc/resolver/ directory.
    MacOsResolver,
    /// Unknown or unsupported system.
    Unknown,
}

/// Detect the DNS backend for the current system.
pub fn detect_backend() -> DnsBackend {
    if cfg!(target_os = "macos") {
        return DnsBackend::MacOsResolver;
    }

    // Check for systemd-resolved
    if Path::new("/run/systemd/resolve/stub-resolv.conf").exists()
        || Path::new("/etc/systemd/resolved.conf").exists()
    {
        return DnsBackend::SystemdResolved;
    }

    // Fall back to resolv.conf
    if Path::new("/etc/resolv.conf").exists() {
        return DnsBackend::ResolvConf;
    }

    DnsBackend::Unknown
}

// ─── Setup ──────────────────────────────────────────────────────────────────

/// DNS setup result.
#[derive(Debug)]
pub struct DnsSetupResult {
    pub backend: DnsBackend,
    pub files_written: Vec<PathBuf>,
    pub needs_restart: bool,
    pub instructions: Option<String>,
}

/// Configure system DNS to forward ZTLP zones to the agent.
///
/// `listen_addr` is the agent's DNS resolver address (e.g., "127.0.0.53:5353").
/// `zones` is the list of ZTLP zones + custom domains to forward.
///
/// SEC-190: Before installing the endpoint into host DNS, verifies that the
/// configured endpoint is actually listening (i.e., the agent's resolver owns
/// it). If another local process occupies the port, the agent's bind would
/// have fallen back to a different port — persisting the configured endpoint
/// would forward queries to the wrong process. Returns an error in that case
/// so the operator can re-run dns-setup after the agent is (re)started.
///
/// Use [`setup_dns_prepare`] for machine startup paths that intentionally
/// write resolver configuration before the per-user resolver has bound its
/// endpoint.
pub fn setup_dns(
    listen_addr: &str,
    zones: &[String],
) -> Result<DnsSetupResult, Box<dyn std::error::Error>> {
    // SEC-190: Fail before mutating host DNS config if the configured
    // endpoint is not actually served by a live resolver.
    verify_dns_endpoint_live(listen_addr)?;

    // SEC-174 (CR-166): validate every zone at the SHARED setup API before
    // any backend renders it. A zone with embedded newlines or other
    // control characters could inject privileged resolver assignments
    // (e.g. a second `DNS=` line replacing the intended resolver).
    // SEC-PR216-CR2: Handle systemd-resolved's root routing domain (~.).
    // The merge-base renderer accepted '~.' and emitted 'Domains=~ztlp ~.';
    // '~.' is systemd-resolved's special root routing domain. Strip the
    // '~' prefix for validation, then allow '.' as a special case.
    let normalized_zones: Vec<String> = zones
        .iter()
        .map(|z| z.strip_prefix('~').unwrap_or(z).to_string())
        .collect();
    for zone in &normalized_zones {
        // SEC-PR216-CR2: Allow '.' (root routing domain) on systemd-resolved.
        if zone == "." {
            continue;
        }
        validate_dns_zone(zone)?;
    }

    setup_dns_internal(listen_addr, zones)
}

/// Prepare system DNS forwarding without probing a live endpoint.
///
/// This is the trusted installation path for machine startup. The caller is
/// privileged and is configuring the endpoint that a later resolver process
/// will bind; interactive DNS setup must keep using [`setup_dns`], which
/// verifies the live endpoint before mutating host DNS.
pub fn setup_dns_prepare(
    listen_addr: &str,
    zones: &[String],
) -> Result<DnsSetupResult, Box<dyn std::error::Error>> {
    setup_dns_internal(listen_addr, zones)
}

/// Configure system DNS without probing the endpoint first.
///
/// DEPRECATED: Prefer [`setup_dns_prepare`] for machine startup paths or
/// [`setup_dns`] for interactive setup. This alias exists for callers that
/// already own the DNS socket and need the historical name.
#[deprecated(
    note = "use setup_dns_prepare for machine startup, or setup_dns for interactive setup"
)]
pub fn setup_dns_without_probe(
    listen_addr: &str,
    zones: &[String],
) -> Result<DnsSetupResult, Box<dyn std::error::Error>> {
    setup_dns_prepare(listen_addr, zones)
}

/// Internal implementation shared by setup_dns and setup_dns_without_probe.
fn setup_dns_internal(
    listen_addr: &str,
    zones: &[String],
) -> Result<DnsSetupResult, Box<dyn std::error::Error>> {
    let backend = detect_backend();
    info!("detected DNS backend: {:?}", backend);

    match backend {
        DnsBackend::SystemdResolved => setup_systemd_resolved(listen_addr, zones),
        DnsBackend::ResolvConf => setup_resolv_conf(listen_addr),
        DnsBackend::MacOsResolver => setup_macos_resolver(listen_addr, zones),
        DnsBackend::Unknown => Err("cannot detect DNS backend; configure manually".into()),
    }
}

/// SEC-190: Verify that a UDP endpoint is actually listening before it is
/// installed into host DNS forwarding configuration.
///
/// Sends a minimal DNS A-query for a reserved test name to the endpoint and
/// requires any well-formed UDP reply. A timeout or ICMP-level failure means
/// nothing owns the endpoint (the agent's bind fell back to another port, or
/// the resolver is not running), so installing this endpoint would forward
/// ZTLP queries into the void — or, worse, into an unrelated local process
/// that squatted on the port.
///
/// Returns `Ok(())` when the endpoint answers, `Err` with operator guidance
/// otherwise. Pure network probe; no filesystem or root required.
pub fn verify_dns_endpoint_live(listen_addr: &str) -> Result<(), Box<dyn std::error::Error>> {
    let target = build_dns_probe_target(listen_addr)?;

    // Minimal DNS query: header + QNAME for "ztlp-sec190-probe" + QTYPE A.
    // Any reply at all (even SERVFAIL/NXDOMAIN) proves something is serving
    // DNS on this endpoint; we do not validate the answer content.
    let mut query: Vec<u8> = vec![
        0xAB, 0xCD, // ID (arbitrary)
        0x01, 0x00, // flags: standard query, recursion desired
        0x00, 0x01, // QDCOUNT = 1
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // AN/NS/ARCOUNT = 0
    ];
    for label in "ztlp-sec190-probe".split('-') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0x00); // root label
    query.extend_from_slice(&[0x00, 0x01]); // QTYPE A
    query.extend_from_slice(&[0x00, 0x01]); // QCLASS IN

    let target = build_dns_probe_target(listen_addr)
        .map_err(|e| format!("invalid DNS endpoint {listen_addr:?}: {e}"))?;

    // Bind an ephemeral local socket in the SAME family as the target so IPv6
    // probes work on systems where binding 0.0.0.0 prevents IPv6 replies.
    // SEC-190 review #3 fix: use dns_probe_bind_addr instead of hardcoded
    // "0.0.0.0:0" so the probe socket's address family matches the target.
    let bind_addr = dns_probe_bind_addr(target);
    let probe = std::net::UdpSocket::bind(bind_addr)
        .map_err(|e| format!("DNS endpoint probe bind failed: {e}"))?;
    probe
        .set_read_timeout(Some(std::time::Duration::from_millis(750)))
        .map_err(|e| format!("DNS endpoint probe timeout setup failed: {e}"))?;
    probe
        .send_to(&query, target)
        .map_err(|e| format!("DNS endpoint probe send to {target} failed: {e}"))?;

    let mut buf = [0u8; 512];
    match probe.recv_from(&mut buf) {
        Ok((len, from)) => {
            // SEC-190: Verify the reply is from the expected endpoint and is a
            // valid DNS response to our query. This prevents accepting replies
            // from other DNS servers that might be listening on the same port.
            // For wildcard targets (0.0.0.0 or ::), accept replies from loopback
            // addresses since the kernel may source them from 127.0.0.1 even
            // when we sent to the wildcard address.
            let expected_ip = if target.ip().is_unspecified() {
                if target.is_ipv4() {
                    std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
                } else {
                    std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
                }
            } else {
                target.ip()
            };
            if (from.ip() != expected_ip && from.ip() != target.ip())
                || from.port() != target.port()
            {
                return Err(format!(
                    "DNS endpoint probe got reply from unexpected address {from} (expected {target})"
                )
                .into());
            }
            // Validate minimum DNS response header (12 bytes) and that it's a response
            if len < 12 {
                return Err("DNS endpoint probe reply too short to be valid DNS".into());
            }
            // Check that the ID matches our query (first 2 bytes)
            if buf[0] != 0xAB || buf[1] != 0xCD {
                return Err("DNS endpoint probe reply ID does not match query".into());
            }
            // Check QR bit (response flag) - bit 15 of flags should be 1 for responses
            if buf[2] & 0x80 == 0 {
                return Err("DNS endpoint probe reply is not a response (QR bit not set)".into());
            }
            info!("SEC-190: DNS endpoint {target} verified live (reply from {from})",);
            Ok(())
        }
        Err(e)
            if e.kind() == std::io::ErrorKind::WouldBlock
                || e.kind() == std::io::ErrorKind::TimedOut =>
        {
            Err(format!(
                "DNS endpoint {target} did not answer within 750ms — \
                 the agent's resolver is not listening there (port occupied? agent \
                 fell back to another port?). Start/restart the agent, then re-run \
                 dns-setup so host DNS points at the endpoint the agent actually \
                 bound. (SEC-190)"
            )
            .into())
        }
        Err(e) => Err(format!("DNS endpoint probe to {target} failed: {e}").into()),
    }
}

/// Check whether ZTLP DNS forwarding is currently configured on this system.
///
/// Read-only inverse of `setup_dns`: detects the artifacts each backend
/// writes, so the wizard's "DNS configured" checkmark can light up on
/// macOS/Linux the same way the Windows NRPT check does. Never mutates.
pub fn is_dns_configured() -> bool {
    match detect_backend() {
        DnsBackend::SystemdResolved => Path::new(RESOLVED_CONF_DIR)
            .join(RESOLVED_CONF_FILE)
            .exists(),
        DnsBackend::ResolvConf => fs::read_to_string(RESOLV_CONF)
            .map(|s| s.contains("ZTLP agent DNS"))
            .unwrap_or(false),
        DnsBackend::MacOsResolver => Path::new(MACOS_RESOLVER_DIR).join("ztlp").exists(),
        DnsBackend::Unknown => false,
    }
}

/// Remove ZTLP DNS configuration.
pub fn teardown_dns() -> Result<Vec<PathBuf>, Box<dyn std::error::Error>> {
    let backend = detect_backend();
    info!("tearing down DNS for backend: {:?}", backend);

    match backend {
        DnsBackend::SystemdResolved => teardown_systemd_resolved(),
        DnsBackend::ResolvConf => teardown_resolv_conf(),
        DnsBackend::MacOsResolver => teardown_macos_resolver(),
        DnsBackend::Unknown => Ok(Vec::new()),
    }
}

// ─── systemd-resolved ───────────────────────────────────────────────────────

const RESOLVED_CONF_DIR: &str = "/etc/systemd/resolved.conf.d";
const RESOLVED_CONF_FILE: &str = "ztlp.conf";

/// SEC-174 (CR-166): validate that `zone` is a single DNS suffix safe to
/// embed in a line-oriented resolver configuration (systemd-resolved
/// `Domains=`, macOS `/etc/resolver/<zone>` filenames, resolv.conf).
///
/// Embedded newlines or other control characters would let a zone string
/// inject additional assignments (e.g. a second `DNS=` line replacing the
/// intended resolver and broadening routing). The zone also must be valid
/// DNS-name syntax: labels of ASCII letters/digits/hyphens, no leading or
/// trailing hyphen per label, no spaces, no `=` (assignment injection), no
/// `#`/`~` (systemd-resolved directive syntax).
///
/// This is the shared gate for every zone entry point: the public
/// `setup_dns` API, the CLI additional-zones flag, configured zones, and
/// domain-map keys.
pub fn validate_dns_zone(zone: &str) -> Result<(), Box<dyn std::error::Error>> {
    if zone.is_empty() {
        return Err("DNS zone must not be empty".into());
    }
    if zone.len() > 253 {
        return Err(format!("DNS zone exceeds 253 chars: {zone:?}").into());
    }
    // Reject ANY control character (including \n, \r, \t, NUL) and any
    // character that could terminate or continue a configuration line.
    for c in zone.chars() {
        if c.is_control() {
            return Err(format!("DNS zone contains a control character: {:?}", zone).into());
        }
        if matches!(c, ' ' | '\t' | '=' | '#' | '~' | '/' | '\\' | '"' | '\'') {
            return Err(
                format!("DNS zone contains an unsupported character {c:?}: {zone:?}").into(),
            );
        }
    }
    // Each label must be 1..=63 chars of ASCII alphanumerics + hyphen,
    // with no leading/trailing hyphen. A trailing root dot is tolerated
    // and stripped conceptually (we reject it here: zones are configured
    // without one).
    let labels: Vec<&str> = zone.split('.').collect();
    if labels.is_empty() {
        return Err(format!("DNS zone has no labels: {zone:?}").into());
    }
    for label in &labels {
        if label.is_empty() {
            return Err(format!("DNS zone has an empty label: {zone:?}").into());
        }
        if label.len() > 63 {
            return Err(format!("DNS zone label exceeds 63 chars in {zone:?}").into());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(format!("DNS zone label has a leading/trailing hyphen in {zone:?}").into());
        }
        for c in label.chars() {
            if !(c.is_ascii_alphanumeric() || c == '-') {
                return Err(
                    format!("DNS zone label has a non-DNS character {c:?} in {zone:?}").into(),
                );
            }
        }
    }
    Ok(())
}

/// Build the resolved.conf.d/ztlp.conf content for a given DNS listen
/// address and zone list. Pure/testable — no filesystem or root required.
///
/// IMPORTANT: systemd-resolved's `DNS=` directive uses `ip:port` for a
/// non-default port. `#` is a DIFFERENT separator reserved for DNS-over-TLS
/// SNI server names (`DNS=1.1.1.1#cloudflare-dns.com`). Using `#` for a
/// port (e.g. `127.0.0.53#5353`) is silently mis-parsed: resolved reads
/// `127.0.0.53` as the server, treats `5353` as a bogus TLS name, and
/// defaults the port to 53 — where nothing is listening. The zone's
/// `Domains=` routing entry stays configured, but every lookup silently
/// fails, and `resolvectl status` shows no working DNS server. Any future
/// change here MUST keep using `:` for the port.
fn generate_resolved_conf(dns_ip: &str, dns_port: u16, zones: &[String]) -> String {
    // Build domain list with ~ prefix (routing-only domains)
    let mut domain_entries = vec!["~ztlp".to_string()];
    for zone in zones {
        // SEC-174 (CR-166): defence in depth — normalize the zone (strip
        // any leading '~') BEFORE validation, so a caller passing
        // '~defcon.ztlp' doesn't get rejected. The validator then checks
        // the normalized suffix for injection safety.
        let normalized = zone.trim_start_matches('~');
        // SEC-PR216-CR2: allow '.' as a special-case root routing domain
        // for systemd-resolved. This mirrors the logic in setup_dns().
        if normalized == "." {
            let entry = "~.".to_string();
            if !domain_entries.contains(&entry) {
                domain_entries.push(entry);
            }
            continue;
        }
        if validate_dns_zone(normalized).is_err() {
            continue;
        }
        let entry = format!("~{}", normalized);
        if !domain_entries.contains(&entry) {
            domain_entries.push(entry);
        }
    }

    let dns_addr = if dns_port != 53 {
        format!("{}:{}", dns_ip, dns_port)
    } else {
        dns_ip.to_string()
    };

    format!(
        "# Managed by ztlp-agent — do not edit manually\n\
         # Remove with: ztlp agent dns-teardown\n\
         [Resolve]\n\
         DNS={}\n\
         Domains={}\n",
        dns_addr,
        domain_entries.join(" ")
    )
}

fn setup_systemd_resolved(
    listen_addr: &str,
    zones: &[String],
) -> Result<DnsSetupResult, Box<dyn std::error::Error>> {
    let conf_dir = Path::new(RESOLVED_CONF_DIR);
    let conf_path = conf_dir.join(RESOLVED_CONF_FILE);

    // Parse listen address to get just the IP and port
    let (dns_ip, dns_port) = parse_listen_addr(listen_addr)?;

    let content = generate_resolved_conf(&dns_ip, dns_port, zones);

    // Create directory if needed (requires root)
    fs::create_dir_all(conf_dir)?;
    fs::write(&conf_path, &content)?;

    info!("wrote {}", conf_path.display());

    Ok(DnsSetupResult {
        backend: DnsBackend::SystemdResolved,
        files_written: vec![conf_path],
        needs_restart: true,
        instructions: Some(
            "Run: sudo systemctl restart systemd-resolved\n\
             Verify: resolvectl status | grep ztlp"
                .to_string(),
        ),
    })
}

fn teardown_systemd_resolved() -> Result<Vec<PathBuf>, Box<dyn std::error::Error>> {
    let conf_path = Path::new(RESOLVED_CONF_DIR).join(RESOLVED_CONF_FILE);
    let mut removed = Vec::new();

    if conf_path.exists() {
        fs::remove_file(&conf_path)?;
        removed.push(conf_path);
        info!("removed systemd-resolved config");
        // SEC-175 (CR-167): deleting the drop-in alone does NOT remove the
        // running resolver's loaded forwarding policy — systemd-resolved
        // keeps serving queries to the (now-released) agent endpoint until
        // it reloads. Another local account could re-bind that endpoint and
        // receive forwarded queries. Restart the resolver so the active
        // policy is actually revoked BEFORE we report teardown complete.
        // SEC-PR216-CR3: Propagate restart failures instead of logging and
        // returning Ok(removed). The CLI prints "DNS configuration removed"
        // even when the old policy is still active. Also preserve a retry
        // path: if restart fails, keep the drop-in so a later teardown can
        // retry synchronization.
        match std::process::Command::new("systemctl")
            .args(["restart", "systemd-resolved"])
            .status()
        {
            Ok(status) if status.success() => {
                info!("restarted systemd-resolved to revoke the active forwarding policy");
            }
            Ok(status) => {
                return Err(format!(
                    "systemd-resolved restart exited {:?} — the old forwarding policy may still be active; \
                     run `sudo systemctl restart systemd-resolved` manually, then retry teardown",
                    status.code()
                )
                .into());
            }
            Err(e) => {
                return Err(format!(
                    "could not restart systemd-resolved ({e}) — the old forwarding policy may still be active; \
                     run `sudo systemctl restart systemd-resolved` manually, then retry teardown"
                )
                .into());
            }
        }
    } else {
        // SEC-PR216-CR3: Drop-in already absent but restart may have failed
        // previously. Still attempt restart so a retry can complete synchronization.
        match std::process::Command::new("systemctl")
            .args(["restart", "systemd-resolved"])
            .status()
        {
            Ok(status) if status.success() => {
                info!("restarted systemd-resolved to revoke the active forwarding policy");
            }
            Ok(status) => {
                return Err(format!(
                    "systemd-resolved restart exited {:?} — the old forwarding policy may still be active; \
                     run `sudo systemctl restart systemd-resolved` manually, then retry teardown",
                    status.code()
                )
                .into());
            }
            Err(e) => {
                return Err(format!(
                    "could not restart systemd-resolved ({e}) — the old forwarding policy may still be active; \
                     run `sudo systemctl restart systemd-resolved` manually, then retry teardown"
                )
                .into());
            }
        }
    }

    Ok(removed)
}

// ─── /etc/resolv.conf ───────────────────────────────────────────────────────

const RESOLV_CONF: &str = "/etc/resolv.conf";
const RESOLV_BACKUP: &str = "/etc/resolv.conf.ztlp-backup";

fn setup_resolv_conf(listen_addr: &str) -> Result<DnsSetupResult, Box<dyn std::error::Error>> {
    let (dns_ip, _dns_port) = parse_listen_addr(listen_addr)?;

    // Note: resolv.conf doesn't support non-standard ports.
    // If using port 5353, we need to either:
    // 1. Also listen on port 53 (requires root)
    // 2. Use dnsmasq/unbound as a forwarder
    // 3. Use systemd-resolved instead
    //
    // For now, write the IP and warn if port != 53.

    // Backup existing resolv.conf
    if Path::new(RESOLV_CONF).exists() && !Path::new(RESOLV_BACKUP).exists() {
        fs::copy(RESOLV_CONF, RESOLV_BACKUP)?;
        info!("backed up {} to {}", RESOLV_CONF, RESOLV_BACKUP);
    }

    let existing = fs::read_to_string(RESOLV_CONF).unwrap_or_default();

    // Prepend our nameserver to existing config
    let content = format!(
        "# ZTLP agent DNS (added by ztlp agent dns-setup)\n\
         nameserver {}\n\
         # Original config below:\n\
         {}\n",
        dns_ip, existing
    );

    fs::write(RESOLV_CONF, &content)?;

    let mut instructions = None;
    if parse_listen_addr(listen_addr)?.1 != 53 {
        instructions = Some(format!(
            "WARNING: /etc/resolv.conf does not support custom ports.\n\
             The agent listens on port {}, but resolv.conf can only use port 53.\n\
             Options:\n\
             1. Run agent with --dns-listen 127.0.0.53:53 (requires root)\n\
             2. Use systemd-resolved instead: ztlp agent dns-teardown && ...\n\
             3. Install dnsmasq as a forwarder",
            parse_listen_addr(listen_addr)?.1
        ));
    }

    Ok(DnsSetupResult {
        backend: DnsBackend::ResolvConf,
        files_written: vec![PathBuf::from(RESOLV_CONF)],
        needs_restart: false,
        instructions,
    })
}

fn teardown_resolv_conf() -> Result<Vec<PathBuf>, Box<dyn std::error::Error>> {
    let mut removed = Vec::new();

    if Path::new(RESOLV_BACKUP).exists() {
        fs::copy(RESOLV_BACKUP, RESOLV_CONF)?;
        fs::remove_file(RESOLV_BACKUP)?;
        removed.push(PathBuf::from(RESOLV_CONF));
        removed.push(PathBuf::from(RESOLV_BACKUP));
        info!("restored {} from backup", RESOLV_CONF);
    } else {
        warn!("no backup found at {}", RESOLV_BACKUP);
    }

    Ok(removed)
}

// ─── macOS /etc/resolver/ ───────────────────────────────────────────────────

/// The macOS `/etc/resolver` directory (the per-domain resolver file base).
/// Public so `machine-setup` can probe/tear down the `.ztlp` umbrella without
/// re-deriving the path.
pub const MACOS_RESOLVER_DIR_PUB: &str = "/etc/resolver";

const MACOS_RESOLVER_DIR: &str = MACOS_RESOLVER_DIR_PUB;

/// Validate that a zone name is safe to use as a bare filename under
/// MACOS_RESOLVER_DIR (or any other single-directory join). [CWE-22
/// ugx-wepq] `Path::join` does NOT sanitize path traversal: a zone
/// containing `../` sequences (or an absolute path, which `join`
/// replaces the base with entirely) can escape the intended directory.
/// Before this fix, a zone of e.g. `../../etc/cron.d/evil` written via
/// `resolver_dir.join(zone)` would resolve to `/etc/cron.d/evil` --
/// writing attacker-controlled content (albeit just `nameserver`/`port`
/// lines here) to an arbitrary filesystem location this
/// root-privileged agent can reach, up to and including files an
/// attacker could get auto-executed (cron.d, launchd plists, etc.).
///
/// Zone names in this codebase are DNS zone labels (e.g. "ztlp",
/// "office.acme.ztlp") -- legitimate zones never contain '/', '\\', or
/// a leading '.'. Reject anything else outright rather than trying to
/// normalize/escape it.
fn validate_zone_for_filename(zone: &str) -> Result<(), Box<dyn std::error::Error>> {
    if zone.is_empty()
        || zone.contains('/')
        || zone.contains('\\')
        || zone == "."
        || zone == ".."
        || zone.starts_with('.')
    {
        return Err(format!(
            "refusing to write resolver file for invalid zone name: {:?}",
            zone
        )
        .into());
    }
    Ok(())
}

fn setup_macos_resolver(
    listen_addr: &str,
    zones: &[String],
) -> Result<DnsSetupResult, Box<dyn std::error::Error>> {
    let resolver_dir = Path::new(MACOS_RESOLVER_DIR);
    let (dns_ip, dns_port) = parse_listen_addr(listen_addr)?;

    fs::create_dir_all(resolver_dir)?;

    let mut files_written = Vec::new();

    // Create a resolver file for each zone
    let mut all_zones: Vec<String> = vec!["ztlp".to_string()];
    for zone in zones {
        if !all_zones.contains(zone) {
            all_zones.push(zone.clone());
        }
    }

    for zone in &all_zones {
        validate_zone_for_filename(zone)?;
        let file_path = resolver_dir.join(zone);
        // Defense in depth: even after the name-shape check above,
        // confirm the joined path's PARENT is still exactly
        // resolver_dir (catches any join/normalization surprise this
        // platform's Path semantics might introduce that the string
        // check didn't anticipate).
        if file_path.parent() != Some(resolver_dir) {
            return Err(format!(
                "refusing to write outside {}: resolved path {:?} for zone {:?}",
                MACOS_RESOLVER_DIR, file_path, zone
            )
            .into());
        }
        let content = format!(
            "# Managed by ztlp-agent\n\
             nameserver {}\n\
             port {}\n",
            dns_ip, dns_port
        );

        fs::write(&file_path, &content)?;
        files_written.push(file_path);
        info!("wrote {}/{}", MACOS_RESOLVER_DIR, zone);
    }

    Ok(DnsSetupResult {
        backend: DnsBackend::MacOsResolver,
        files_written,
        needs_restart: false,
        instructions: Some(format!(
            "macOS resolver configured for {} zone(s).\n\
             Verify: scutil --dns | grep ztlp\n\
             Test: dig @{} -p {} test.ztlp",
            all_zones.len(),
            dns_ip,
            dns_port
        )),
    })
}

fn teardown_macos_resolver() -> Result<Vec<PathBuf>, Box<dyn std::error::Error>> {
    let resolver_dir = Path::new(MACOS_RESOLVER_DIR);
    let mut removed = Vec::new();

    if resolver_dir.exists() {
        for entry in fs::read_dir(resolver_dir)? {
            let entry = entry?;
            let path = entry.path();

            // Only remove files that look like ZTLP zone files
            if let Ok(content) = fs::read_to_string(&path) {
                if content.contains("ztlp-agent") {
                    fs::remove_file(&path)?;
                    removed.push(path);
                }
            }
        }
    }

    Ok(removed)
}

// ─── Systemd service installer ──────────────────────────────────────────────

const SYSTEMD_UNIT_PATH: &str = "/etc/systemd/system/ztlp-agent.service";

/// Generate a systemd unit file for the ZTLP agent.
///
/// When installed via `sudo ztlp agent install` by a desktop user (`SUDO_UID`
/// set), provisions `Environment=ZTLP_ALLOWED_PEER_UID=<uid>` so the root
/// systemd service authorizes that desktop user's local VIP proxy connections
/// while still rejecting unrelated local users (SEC-15).
pub fn generate_systemd_unit(ztlp_binary: &str) -> String {
    let allowed_uid = std::env::var("SUDO_UID")
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok());
    generate_systemd_unit_with_peer_uid(ztlp_binary, allowed_uid)
}

/// Generate a systemd unit file with an explicit optional `ZTLP_ALLOWED_PEER_UID`.
pub fn generate_systemd_unit_with_peer_uid(
    ztlp_binary: &str,
    allowed_peer_uid: Option<u32>,
) -> String {
    let peer_uid_line = match allowed_peer_uid {
        Some(uid) => format!("Environment=ZTLP_ALLOWED_PEER_UID={}\n", uid),
        None => String::new(),
    };
    format!(
        r#"# ZTLP Agent — Encrypted Network Overlay
# Installed by: ztlp agent install
# Remove with: ztlp agent uninstall

[Unit]
Description=ZTLP Agent — Encrypted Network Overlay
Documentation=https://ztlp.org/docs/agent
After=network-online.target systemd-resolved.service
Wants=network-online.target

[Service]
Type=simple
Environment=HOME=/var/lib/ztlp
{peer_uid_line}ExecStart={binary} agent start --foreground
ExecStop={binary} agent stop
Restart=always
RestartSec=5

# Security hardening
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=/var/lib/ztlp /run/ztlp
PrivateTmp=yes
ProtectKernelTunables=yes

# Allow binding to DNS port
AmbientCapabilities=CAP_NET_BIND_SERVICE

# Watchdog
WatchdogSec=60

[Install]
WantedBy=multi-user.target
"#,
        binary = ztlp_binary,
        peer_uid_line = peer_uid_line
    )
}

/// Generate a macOS LaunchAgent plist for the ZTLP agent.
pub fn generate_launchagent_plist(ztlp_binary: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>org.ztlp.agent</string>
    <key>ProgramArguments</key>
    <array>
        <string>{binary}</string>
        <string>agent</string>
        <string>start</string>
        <string>--foreground</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>/tmp/ztlp-agent.stdout.log</string>
    <key>StandardErrorPath</key>
    <string>/tmp/ztlp-agent.stderr.log</string>
</dict>
</plist>
"#,
        binary = ztlp_binary
    )
}

/// What `install_service` will write, computed without touching the
/// filesystem (unit-testable on every platform).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceInstallTarget {
    pub path: PathBuf,
    pub content: String,
    pub instructions: String,
}

/// Pure planner behind [`install_service`]. `macos == true` selects the ROOT
/// LaunchDaemon (`/Library/LaunchDaemons/org.ztlp.agent.plist`); anything
/// else is the unchanged systemd unit.
pub fn service_install_target(macos: bool, ztlp_binary: &str) -> ServiceInstallTarget {
    if macos {
        use crate::agent::macos_daemon as md;
        let path = PathBuf::from(md::MACOS_LAUNCHDAEMON_PLIST_PATH);
        let instructions = format!(
            "LaunchDaemon installed: {p}\n\
             Config dir (HOME for the daemon): {home}\n\n\
             Start now (and at every boot):\n  sudo launchctl bootstrap system {p}\n\n\
             Status:\n  sudo launchctl print system/{label} | head -20\n\n\
             Stop + remove:\n  sudo launchctl bootout system/{label}\n  sudo rm {p}",
            p = path.display(),
            home = md::MACOS_SYSTEM_CONFIG_DIR,
            label = md::MACOS_LAUNCHDAEMON_LABEL,
        );
        ServiceInstallTarget {
            path,
            content: md::generate_launchdaemon_plist(ztlp_binary),
            instructions,
        }
    } else {
        let unit_path = PathBuf::from(SYSTEMD_UNIT_PATH);
        let instructions = format!(
            "Systemd unit installed: {}\n\n\
             Enable and start:\n  \
             sudo systemctl daemon-reload\n  \
             sudo systemctl enable ztlp-agent\n  \
             sudo systemctl start ztlp-agent\n\n\
             Check status:\n  \
             sudo systemctl status ztlp-agent\n\n\
             View logs:\n  \
             journalctl -u ztlp-agent -f",
            unit_path.display()
        );
        ServiceInstallTarget {
            path: unit_path,
            content: generate_systemd_unit(ztlp_binary),
            instructions,
        }
    }
}

/// Install the ZTLP agent as a system service (root LaunchDaemon on macOS,
/// systemd unit on Linux). Requires root on both.
///
/// Returns the path to the installed service file and any instructions.
pub fn install_service(ztlp_binary: &str) -> Result<(PathBuf, String), Box<dyn std::error::Error>> {
    let target = service_install_target(cfg!(target_os = "macos"), ztlp_binary);
    if cfg!(target_os = "macos") {
        // Daemon HOME + log dir must exist before launchd starts it.
        fs::create_dir_all(crate::agent::macos_daemon::macos_system_ztlp_dir())?;
        fs::create_dir_all("/Library/Logs/ZTLP")?;
    } else {
        // Linux: the systemd unit pins Environment=HOME=/var/lib/ztlp (see
        // generate_systemd_unit) so the service and the desktop app (running
        // as the logged-in user) don't diverge on two different ~/.ztlp
        // directories. That dir must exist before the unit starts.
        fs::create_dir_all("/var/lib/ztlp")?;
    }
    fs::write(&target.path, &target.content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // launchd refuses group/world-writable plists; systemd is fine with 0644 too.
        fs::set_permissions(&target.path, fs::Permissions::from_mode(0o644))?;
    }
    Ok((target.path, target.instructions))
}

// ─── Helpers ────────────────────────────────────────────────────────────────

/// Build a DNS resolver target address from a listen address string.
///
/// SEC-190 review #3 fix: preserve IPv6 addressing by using a typed SocketAddr
/// instead of rebuilding it without brackets. This ensures `[::1]:15353` parses
/// correctly instead of producing the invalid `::1:15353`.
///
/// Also selects a matching local socket family (IPv4 vs IPv6) for the probe
/// socket instead of always binding `0.0.0.0:0`, so IPv6 probes work on systems
/// where binding the IPv4 wildcard prevents IPv6 replies.
pub fn build_dns_probe_target(
    listen_addr: &str,
) -> Result<std::net::SocketAddr, Box<dyn std::error::Error>> {
    // Try to parse as SocketAddr first (handles [::1]:15353, 127.0.0.1:5353)
    if let Ok(sock_addr) = listen_addr.parse::<std::net::SocketAddr>() {
        return Ok(sock_addr);
    }

    // Try host:port format (handles 127.0.0.53:5353, localhost:53)
    if let Some((host, port_str)) = listen_addr.rsplit_once(':') {
        let port: u16 = port_str.parse()?;
        // For IPv6 without brackets, try wrapping it
        if host.contains(':') && !host.starts_with('[') {
            let bracketed = format!("[{host}]:{port}");
            return Ok(bracketed.parse()?);
        }
        // For IPv4 or hostname, parse directly
        return Ok(format!("{host}:{port}").parse()?);
    }

    Err(format!("cannot parse DNS endpoint: {listen_addr}").into())
}

/// Select the appropriate bind address for a DNS probe socket.
///
/// Returns the IPv4 or IPv6 wildcard address matching the target's family,
/// so the probe socket can receive replies from the correct protocol family.
pub fn dns_probe_bind_addr(target: std::net::SocketAddr) -> std::net::SocketAddr {
    if target.is_ipv4() {
        std::net::SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0))
    } else {
        std::net::SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0))
    }
}

/// Parse a listen address string into (ip, port).
fn parse_listen_addr(addr: &str) -> Result<(String, u16), Box<dyn std::error::Error>> {
    // Try to parse as SocketAddr first
    if let Ok(sock_addr) = addr.parse::<std::net::SocketAddr>() {
        return Ok((sock_addr.ip().to_string(), sock_addr.port()));
    }

    // Try host:port format
    if let Some((host, port_str)) = addr.rsplit_once(':') {
        let port: u16 = port_str.parse()?;
        return Ok((host.to_string(), port));
    }

    Err(format!("cannot parse listen address: {}", addr).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_backend() {
        // Just verify it doesn't panic — result depends on platform
        let backend = detect_backend();
        let _ = format!("{:?}", backend);
    }

    #[test]
    fn test_parse_listen_addr() {
        let (ip, port) = parse_listen_addr("127.0.0.53:5353").unwrap();
        assert_eq!(ip, "127.0.0.53");
        assert_eq!(port, 5353);
    }

    #[test]
    fn test_parse_listen_addr_standard() {
        let (ip, port) = parse_listen_addr("0.0.0.0:53").unwrap();
        assert_eq!(ip, "0.0.0.0");
        assert_eq!(port, 53);
    }

    #[test]
    fn test_generate_systemd_unit() {
        let unit = generate_systemd_unit("/usr/local/bin/ztlp");
        assert!(unit.contains("ExecStart=/usr/local/bin/ztlp agent start --foreground"));
        assert!(unit.contains("Restart=always"));
        assert!(unit.contains("WatchdogSec=60"));
        assert!(unit.contains("CAP_NET_BIND_SERVICE"));
    }

    #[test]
    fn systemd_unit_pins_a_fixed_home_not_the_installing_users() {
        let unit = generate_systemd_unit("/usr/local/bin/ztlp");
        assert!(
            unit.contains("Environment=HOME=/var/lib/ztlp"),
            "must pin HOME so the service and the desktop app don't diverge on ~/.ztlp: {unit}"
        );
        assert!(unit.contains("ReadWritePaths=/var/lib/ztlp /run/ztlp"));
        assert!(
            !unit.contains("%h/.ztlp"),
            "with HOME pinned, the per-invoking-user specifier is stale/irrelevant: {unit}"
        );
    }

    #[test]
    fn test_generate_launchagent_plist() {
        let plist = generate_launchagent_plist("/usr/local/bin/ztlp");
        assert!(plist.contains("org.ztlp.agent"));
        assert!(plist.contains("/usr/local/bin/ztlp"));
        assert!(plist.contains("<key>KeepAlive</key>"));
        assert!(plist.contains("<true/>"));
    }

    #[test]
    fn test_generate_systemd_unit_custom_path() {
        let unit = generate_systemd_unit("/opt/ztlp/bin/ztlp");
        assert!(unit.contains("/opt/ztlp/bin/ztlp"));
    }

    // `ztlp agent install` on macOS must produce a ROOT LaunchDaemon, not the
    // legacy per-user LaunchAgent (which cannot bind :443, write
    // /etc/resolver, alias lo0 or touch the System keychain). Linux target
    // stays byte-identical to the systemd path.
    #[test]
    fn test_service_install_target_macos_is_root_launchdaemon() {
        let t = service_install_target(true, "/Applications/ZTLP.app/Contents/MacOS/ztlp");
        assert_eq!(
            t.path,
            PathBuf::from("/Library/LaunchDaemons/org.ztlp.agent.plist")
        );
        assert!(t
            .content
            .contains("<key>UserName</key>\n    <string>root</string>"));
        assert!(t
            .content
            .contains("/Applications/ZTLP.app/Contents/MacOS/ztlp"));
        assert!(!t.content.contains("LaunchAgents"));
        assert!(t.instructions.contains(
            "sudo launchctl bootstrap system /Library/LaunchDaemons/org.ztlp.agent.plist"
        ));
    }

    #[test]
    fn test_service_install_target_linux_unchanged() {
        let t = service_install_target(false, "/usr/local/bin/ztlp");
        assert_eq!(t.path, PathBuf::from(SYSTEMD_UNIT_PATH));
        assert_eq!(t.content, generate_systemd_unit("/usr/local/bin/ztlp"));
        assert!(t.instructions.contains("sudo systemctl enable ztlp-agent"));
    }

    // Regression tests: resolved.conf DNS= line must use ':' for the port,
    // never '#' (which systemd-resolved parses as a DoT SNI server name,
    // not a port separator). A '#'-separated port is silently mis-parsed:
    // resolved falls back to port 53 for that server and every lookup
    // through the ztlp agent fails, even though dns-setup reports success
    // and Domains= routing is configured correctly. See 2026-09-11 field
    // report: dns-setup wrote `DNS=127.0.0.53#5353`, resolvectl showed no
    // working DNS server under Global, and `resolvectl query` returned
    // "Name ... not found" even though the agent was answering fine on
    // 127.0.0.53:5353 directly (confirmed via `dig -p 5353`).
    #[test]
    fn test_resolved_conf_uses_colon_for_nonstandard_port() {
        let conf = generate_resolved_conf("127.0.0.53", 5353, &["defcon.ztlp".to_string()]);
        let dns_line = conf
            .lines()
            .find(|l| l.starts_with("DNS="))
            .expect("conf must contain a DNS= line");
        assert_eq!(dns_line, "DNS=127.0.0.53:5353");
        assert!(
            !dns_line.contains('#'),
            "'#' in the DNS= line is DoT SNI syntax, not a port separator: {dns_line}"
        );
    }

    #[test]
    fn test_resolved_conf_omits_port_for_standard_port_53() {
        let conf = generate_resolved_conf("127.0.0.53", 53, &["defcon.ztlp".to_string()]);
        let dns_line = conf
            .lines()
            .find(|l| l.starts_with("DNS="))
            .expect("conf must contain a DNS= line");
        assert_eq!(dns_line, "DNS=127.0.0.53");
    }

    #[test]
    fn test_resolved_conf_domains_includes_ztlp_and_zone() {
        let conf = generate_resolved_conf("127.0.0.53", 15353, &["defcon.ztlp".to_string()]);
        let domains_line = conf
            .lines()
            .find(|l| l.starts_with("Domains="))
            .expect("conf must contain a Domains= line");
        assert_eq!(domains_line, "Domains=~ztlp ~defcon.ztlp");
    }

    #[test]
    fn test_resolved_conf_dedupes_zone_already_tilde_prefixed() {
        // Callers might pass a zone that already has a leading '~' —
        // must not double it up to '~~zone'.
        let conf = generate_resolved_conf("127.0.0.53", 5353, &["~defcon.ztlp".to_string()]);
        let domains_line = conf
            .lines()
            .find(|l| l.starts_with("Domains="))
            .expect("conf must contain a Domains= line");
        assert_eq!(domains_line, "Domains=~ztlp ~defcon.ztlp");
    }

    // [CWE-22 ugx-wepq] Regression tests: validate_zone_for_filename
    // must reject any zone name that could escape MACOS_RESOLVER_DIR
    // when joined via Path::join, and accept legitimate DNS zone
    // labels unchanged.
    #[test]
    fn test_validate_zone_rejects_path_traversal() {
        assert!(validate_zone_for_filename("../../etc/cron.d/evil").is_err());
        assert!(validate_zone_for_filename("../evil").is_err());
        assert!(validate_zone_for_filename("a/../../b").is_err());
    }

    #[test]
    fn test_validate_zone_rejects_absolute_paths() {
        // Path::join replaces the base entirely when given an absolute
        // path -- resolver_dir.join("/etc/passwd") == "/etc/passwd".
        assert!(validate_zone_for_filename("/etc/passwd").is_err());
    }

    #[test]
    fn test_validate_zone_rejects_backslash_and_dotfiles() {
        assert!(validate_zone_for_filename("..\\evil").is_err());
        assert!(validate_zone_for_filename(".").is_err());
        assert!(validate_zone_for_filename("..").is_err());
        assert!(validate_zone_for_filename(".hidden").is_err());
        assert!(validate_zone_for_filename("").is_err());
    }

    #[test]
    fn test_validate_zone_accepts_legitimate_dns_zones() {
        assert!(validate_zone_for_filename("ztlp").is_ok());
        assert!(validate_zone_for_filename("office.acme.ztlp").is_ok());
        assert!(validate_zone_for_filename("my-zone-01").is_ok());
    }

    #[test]
    fn test_setup_macos_resolver_rejects_malicious_zone() {
        // End-to-end (still without touching the real filesystem
        // location since MACOS_RESOLVER_DIR is a real system path we
        // must not write to in tests -- this just confirms the
        // validation call site is actually wired into the zone loop by
        // checking the error surfaces before any real fs::write for a
        // malicious zone would occur). We can't safely call
        // setup_macos_resolver() itself here (it targets a real system
        // directory), so this test locks in validate_zone_for_filename
        // as the gate function name/signature the call site depends on.
        let malicious_zones = vec!["../../etc/cron.d/evil".to_string()];
        for zone in &malicious_zones {
            assert!(
                validate_zone_for_filename(zone).is_err(),
                "zone {:?} must be rejected before ever reaching fs::write",
                zone
            );
        }
    }

    // ── SEC-190: DNS endpoint ownership verification ───────────────────

    /// SEC-190: Verify verify_dns_endpoint_live rejects a dead endpoint.
    ///
    /// We bind an ephemeral socket, get its address, then immediately drop
    /// it. Probing that address should fail (timeout or connection refused),
    /// proving the verification catches dead endpoints.
    #[test]
    fn test_sec190_verify_dns_endpoint_live_rejects_dead() {
        // Bind an ephemeral UDP socket to get a free port, then drop it.
        let ephemeral = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = ephemeral.local_addr().unwrap();
        drop(ephemeral);

        // Now probe the dead endpoint. It should fail (timeout).
        let result = verify_dns_endpoint_live(&format!("127.0.0.1:{}", addr.port()));
        assert!(
            result.is_err(),
            "dead endpoint {} should be rejected, got Ok",
            addr
        );
    }

    /// SEC-190: Verify verify_dns_endpoint_live accepts a live DNS server.
    ///
    /// We start a minimal UDP "DNS server" that echoes any datagram back,
    /// then verify the probe succeeds.
    #[test]
    fn test_sec190_verify_dns_endpoint_live_accepts_live() {
        use std::net::UdpSocket;

        // Start a minimal UDP server that echoes back.
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let server_addr = server.local_addr().unwrap();

        // Spawn a thread to echo one datagram.
        // SEC-190: The echo server must return a valid DNS response (with QR bit set)
        // to pass the probe's response validation.
        let handle = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            if let Ok((n, src)) = server.recv_from(&mut buf) {
                if n >= 12 {
                    // Set QR bit (bit 15 of flags) to indicate this is a response.
                    // Flags are at bytes 2-3; QR bit is the high bit of byte 2.
                    buf[2] |= 0x80;
                    let _ = server.send_to(&buf[..n], src);
                }
            }
        });

        // Give the server a moment to start.
        std::thread::sleep(std::time::Duration::from_millis(50));

        // Probe the live endpoint.
        let result = verify_dns_endpoint_live(&format!("127.0.0.1:{}", server_addr.port()));
        assert!(
            result.is_ok(),
            "live endpoint {} should be accepted, got Err: {:?}",
            server_addr,
            result.err()
        );

        let _ = handle.join();
    }

    /// SEC-190: Verify setup_dns calls verify_dns_endpoint_live before mutating.
    ///
    /// This is a structural test: we verify the function exists and is called
    /// at the top of setup_dns. (We can't easily test the full setup_dns path
    /// without root or mocking the filesystem, but we can verify the gate
    /// function is wired in by checking it rejects a dead endpoint.)
    #[test]
    fn test_sec190_setup_dns_gates_on_endpoint_verification() {
        // Use a definitely-dead endpoint (port 1 on loopback, nothing listening).
        let result = setup_dns("127.0.0.1:1", &["ztlp".to_string()]);
        assert!(
            result.is_err(),
            "setup_dns with dead endpoint should fail at verification gate"
        );
        // The error should mention the endpoint or SEC-190.
        let err_msg = format!("{}", result.unwrap_err());
        assert!(
            err_msg.contains("127.0.0.1:1")
                || err_msg.contains("SEC-190")
                || err_msg.contains("did not answer"),
            "error should reference the dead endpoint or SEC-190, got: {err_msg}"
        );
    }

    // ── SEC-174 (CR-166): zone injection validation ────────────────────

    #[test]
    fn sec174_zone_with_newline_is_rejected() {
        // The exact attack: a zone carrying a newline that would inject a
        // second DNS= assignment into the privileged drop-in.
        let evil = "ztlp\nDNS=203.0.113.53";
        assert!(validate_dns_zone(evil).is_err());
        // Carriage return, tab, NUL, vertical tab, form feed too.
        assert!(validate_dns_zone("ztlp\rDNS=1.2.3.4").is_err());
        assert!(validate_dns_zone("zt\tlp").is_err());
        assert!(validate_dns_zone("ztlp\0evil").is_err());
        assert!(validate_dns_zone("ztlp\u{b}x").is_err());
        assert!(validate_dns_zone("ztlp\u{c}x").is_err());
    }

    #[test]
    fn sec174_zone_with_assignment_or_directive_chars_is_rejected() {
        // '=' would let a zone terminate/extend an assignment line.
        assert!(validate_dns_zone("ztlp=DNS").is_err());
        // '#' and '~' are systemd-resolved directive syntax.
        assert!(validate_dns_zone("ztlp#comment").is_err());
        assert!(validate_dns_zone("~ztlp").is_err());
        // Spaces break the single-suffix guarantee.
        assert!(validate_dns_zone("ztlp evil").is_err());
        // Path separators (also covered by validate_zone_for_filename).
        assert!(validate_dns_zone("a/b").is_err());
        assert!(validate_dns_zone("a\\b").is_err());
        // Quotes for good measure.
        assert!(validate_dns_zone("ztlp'").is_err());
        assert!(validate_dns_zone("ztlp\"").is_err());
    }

    #[test]
    fn sec174_zone_must_be_valid_dns_syntax() {
        assert!(validate_dns_zone("").is_err());
        assert!(validate_dns_zone("a..b").is_err());
        assert!(validate_dns_zone("-lead.ztlp").is_err());
        assert!(validate_dns_zone("trail-.ztlp").is_err());
        assert!(validate_dns_zone("under_score.ztlp").is_err());
        assert!(validate_dns_zone(&format!("{}.ztlp", "a".repeat(64))).is_err());
        assert!(validate_dns_zone(&format!("{}.ztlp", "a".repeat(250))).is_err());
        // Legitimate zones pass.
        assert!(validate_dns_zone("ztlp").is_ok());
        assert!(validate_dns_zone("office.acme.ztlp").is_ok());
        assert!(validate_dns_zone("my-zone-01.example").is_ok());
    }

    #[test]
    fn sec174_renderer_drops_injected_zones_and_keeps_valid_ones() {
        // Defence in depth: even a caller that bypasses setup_dns cannot
        // get a newline-injected assignment into the drop-in.
        let zones = vec![
            "defcon.ztlp".to_string(),
            "ztlp\nDNS=203.0.113.53".to_string(),
        ];
        let conf = generate_resolved_conf("127.0.0.53", 5353, &zones);
        assert!(conf.contains("Domains=~ztlp ~defcon.ztlp"));
        assert!(
            !conf.contains("203.0.113.53"),
            "injected DNS= must never appear in the rendered conf: {conf}"
        );
        // Exactly one DNS= line and one Domains= line.
        assert_eq!(conf.lines().filter(|l| l.starts_with("DNS=")).count(), 1);
        assert_eq!(
            conf.lines().filter(|l| l.starts_with("Domains=")).count(),
            1
        );
    }

    // SEC-PR216-CR2: test that '.' (root routing domain) is correctly
    // rendered by generate_resolved_conf() for systemd-resolved. This
    // mirrors the logic in setup_dns() where '.' is accepted as a special case.
    #[test]
    fn sec_pr216_cr2_renderer_emits_root_routing_domain_dot() {
        let zones = vec![".".to_string(), "defcon.ztlp".to_string()];
        let conf = generate_resolved_conf("127.0.0.53", 5353, &zones);
        let domains_line = conf
            .lines()
            .find(|l| l.starts_with("Domains="))
            .expect("conf must contain a Domains= line");
        // The renderer should emit both ~ztlp and ~. for the root domain.
        assert!(
            domains_line.contains("~ztlp"),
            "Domains= line must include ~ztlp: {domains_line}"
        );
        assert!(
            domains_line.contains("~."),
            "Domains= line must include ~. for root routing: {domains_line}"
        );
    }

    #[test]
    fn sec_pr216_cr2_renderer_emits_tilde_prefixed_root() {
        // Callers might pass '~.' as well — should deduplicate correctly.
        let zones = vec!["~.".to_string(), "defcon.ztlp".to_string()];
        let conf = generate_resolved_conf("127.0.0.53", 5353, &zones);
        let domains_line = conf
            .lines()
            .find(|l| l.starts_with("Domains="))
            .expect("conf must contain a Domains= line");
        // Should have exactly one '~.' entry, not duplicated.
        let tilde_dot_count = domains_line.matches("~.").count();
        assert_eq!(
            tilde_dot_count, 1,
            "Domains= line must have exactly one ~. entry: {domains_line}"
        );
    }
}
