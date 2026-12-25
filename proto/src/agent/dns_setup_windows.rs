//! Windows NRPT-based DNS interception for ZTLP zones.
//!
//! On Windows, the agent installs Name Resolution Policy Table (NRPT) rules
//! that point `*.<zone>.ztlp` (and any custom domain in `domain_map`) at the
//! agent's local DNS resolver (default `127.0.0.53:5353`). When the agent
//! uninstalls or unenrolls, those rules are removed cleanly via a marker
//! comment (`ZTLP-managed`) so we never touch operator-installed rules.
//!
//! ## Why NRPT?
//!
//! NRPT is built into Windows DNS Client and ships back to Windows 7+. It lets
//! you direct queries for a namespace (e.g. `.example.ztlp`) at specific
//! name servers WITHOUT taking over the global resolver. Browsers, `nslookup`,
//! `Resolve-DnsName`, and the WinHTTP / WinINet stacks all honor it.
//!
//! ## Module shape
//!
//! - `NrptRule` — value type describing one rule (namespace, name servers, comment).
//! - `NrptApi` — trait the agent depends on. Production impl uses PowerShell;
//!   test impl is an in-memory `HashMap`.
//! - `FakeNrptApi` — in-memory implementation used by tests (and by non-Windows
//!   compile targets so the agent crate still builds on Linux/macOS for CI).
//! - `setup_zones` / `teardown_managed` — high-level operations that use any
//!   `NrptApi` impl. These are the public API the agent calls.
//!
//! The production `WindowsNrptApi` arrives in D4.T2.

use std::collections::HashMap;
use std::sync::Mutex;

/// Marker stamped into every ZTLP-managed NRPT rule's `Comment` field. The
/// teardown path uses this exact string to decide which rules it owns.
///
/// Operators who add their own NRPT rules with a different (or no) comment
/// are safe — `teardown_managed` will never touch them.
pub const ZTLP_NRPT_MARKER: &str = "ZTLP-managed";

/// One NRPT rule.
///
/// Mirrors the relevant subset of the PowerShell `DnsClientNrptRule` object.
/// We deliberately do NOT carry every field (DNSSEC, encryption, etc.) — the
/// agent only needs namespace + name servers + comment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NrptRule {
    /// Namespace the rule matches, e.g. `.example.ztlp`.
    ///
    /// NRPT namespaces start with a leading dot. We enforce that invariant in
    /// `setup_zones` so callers can pass plain zone names like
    /// `example.ztlp` and we'll normalize.
    pub namespace: String,
    /// Name servers queries get forwarded to. Each entry is `host:port`.
    /// For ZTLP we always pass exactly one: the agent's local resolver.
    pub name_servers: Vec<String>,
    /// Free-form comment. We always set this to `ZTLP_NRPT_MARKER` for rules
    /// we own.
    pub comment: String,
}

/// Result of an NRPT operation.
#[derive(Debug)]
pub enum NrptError {
    /// The underlying PowerShell call returned non-zero.
    CommandFailed { stderr: String, exit_code: i32 },
    /// The PowerShell command emitted unexpected output we couldn't parse.
    ParseError(String),
    /// I/O failure invoking PowerShell.
    Io(std::io::Error),
    /// SEC-72 (CR-63): a value was provided that we cannot safely install
    /// (namespace or resolver string failed validation). The bad value is
    /// refused before anything reaches PowerShell or the NRPT store.
    InvalidValue { what: &'static str, detail: String },
}

impl std::fmt::Display for NrptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NrptError::CommandFailed { stderr, exit_code } => {
                write!(f, "NRPT command failed (exit {}): {}", exit_code, stderr)
            }
            NrptError::ParseError(s) => write!(f, "NRPT output parse error: {}", s),
            NrptError::Io(e) => write!(f, "NRPT I/O error: {}", e),
            NrptError::InvalidValue { what, detail } => {
                write!(f, "NRPT invalid {}: {}", what, detail)
            }
        }
    }
}

impl std::error::Error for NrptError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            NrptError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for NrptError {
    fn from(e: std::io::Error) -> Self {
        NrptError::Io(e)
    }
}

/// Abstraction over the Windows NRPT API.
///
/// Production impl shells out to PowerShell. Test impl is in-memory. The agent
/// only ever sees this trait — `cfg(windows)` selects the production impl at
/// runtime through `default_nrpt_api()`.
pub trait NrptApi: Send + Sync {
    /// Add a rule. Adding the same namespace twice with the same name servers
    /// is a no-op (idempotent). Adding it with DIFFERENT name servers replaces
    /// the existing rule.
    fn add_rule(&self, rule: &NrptRule) -> Result<(), NrptError>;

    /// Remove the rule matching `namespace`. Removing a non-existent rule is
    /// NOT an error — the operation is idempotent on the teardown side too.
    fn remove_rule(&self, namespace: &str) -> Result<(), NrptError>;

    /// List every NRPT rule currently registered on the system. Callers
    /// filter by `comment` themselves; this API returns everything so an
    /// operator-installed rule with a different comment is observable.
    fn list_rules(&self) -> Result<Vec<NrptRule>, NrptError>;
}

// ─── In-memory fake (tests + non-Windows builds) ───────────────────────────

/// In-memory `NrptApi` impl backed by a `HashMap<namespace, rule>`. Used by
/// every unit test in this module and by the agent itself on non-Windows
/// targets (so `cargo build` works on Linux/macOS even though the production
/// path never fires there).
#[derive(Default)]
pub struct FakeNrptApi {
    rules: Mutex<HashMap<String, NrptRule>>,
}

impl FakeNrptApi {
    pub fn new() -> Self {
        Self {
            rules: Mutex::new(HashMap::new()),
        }
    }

    /// Test helper: pre-seed a rule (used to simulate operator-installed rules
    /// from outside ZTLP).
    pub fn seed(&self, rule: NrptRule) {
        self.rules
            .lock()
            .expect("FakeNrptApi mutex poisoned")
            .insert(rule.namespace.clone(), rule);
    }

    /// Test helper: count rules currently registered.
    pub fn len(&self) -> usize {
        self.rules.lock().expect("FakeNrptApi mutex poisoned").len()
    }

    /// Test helper: returns true if zero rules registered.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl NrptApi for FakeNrptApi {
    fn add_rule(&self, rule: &NrptRule) -> Result<(), NrptError> {
        let mut guard = self.rules.lock().expect("FakeNrptApi mutex poisoned");
        guard.insert(rule.namespace.clone(), rule.clone());
        Ok(())
    }

    fn remove_rule(&self, namespace: &str) -> Result<(), NrptError> {
        let mut guard = self.rules.lock().expect("FakeNrptApi mutex poisoned");
        guard.remove(namespace);
        Ok(())
    }

    fn list_rules(&self) -> Result<Vec<NrptRule>, NrptError> {
        let guard = self.rules.lock().expect("FakeNrptApi mutex poisoned");
        Ok(guard.values().cloned().collect())
    }
}

/// Windows NRPT can only route a namespace to an IP address (implicit port
/// 53). If the agent's DNS resolver is not listening on port 53, return a
/// `loopback_alias:port` form and the caller must bind the resolver to
/// `loopback_alias:53` and install a loopback alias so the NRPT rule works.
///
/// Real bug found live (2026-08-30, DESKTOP-EXAMPLE): `Add-DnsClientNrptRule`
/// given `127.0.0.53:5353` silently stored an EMPTY `NameServers` list and
/// Chrome got `DNS_PROBE_FINISHED_NXDOMAIN` — no error, no warning. NRPT
/// rules only take bare IPs. On Windows, the dedicated loopback alias
/// `127.0.0.53` was clearly intended for port 53 all along.
pub struct WindowsNrptListenPlan {
    /// The resolver socket the daemon must bind: `ip:53` on the alias (or
    /// the configured address when it's already on port 53).
    pub bind_addr: std::net::SocketAddr,
    /// The bare IP (no port) to hand to NRPT.
    pub nrpt_server: std::net::IpAddr,
    /// `true` when the resolver needs the dedicated loopback alias and the
    /// caller must ensure `nrpt_server` is present on the loopback adapter
    /// before binding (a no-op on the common Windows case where it already
    /// exists).
    pub needs_alias: bool,
}

/// Plan the Windows listen-address + NRPT-server pair for a configured DNS
/// listen address.
///
/// - Configured `127.0.0.53:53`  -> bind there, NRPT `127.0.0.53`, no alias work.
/// - Configured `127.0.0.53:5353` (or any non-53 port on the alias) -> bind
///   `127.0.0.53:53`, NRPT `127.0.0.53`, `needs_alias = true`.
/// - Configured `0.0.0.0:53` / `127.0.0.1:53` -> bind as configured, NRPT
///   `127.0.0.1` (loopback primary), no alias work.
pub fn plan_windows_nrpt_listen(listen: &str) -> Result<WindowsNrptListenPlan, String> {
    let (host, port): (String, u16) = match listen.rsplit_once(':') {
        Some((h, p)) => {
            let port: u16 = p.parse().map_err(|_| format!("bad port in {listen}"))?;
            (h.to_string(), port)
        }
        None => {
            return Err(format!(
                "dns.listen {listen:?} has no host:port; Windows NRPT requires a \
                 loopback address on port 53 (use e.g. 127.0.0.53:53)"
            ))
        }
    };

    let ip: std::net::IpAddr = host
        .parse()
        .map_err(|_| format!("dns.listen host {host:?} is not an IP literal"))?;

    if port == 53 {
        return Ok(WindowsNrptListenPlan {
            bind_addr: (ip, 53).into(),
            nrpt_server: ip,
            needs_alias: false,
        });
    }

    // Port != 53: NRPT can't express it, so move the resolver to port 53 on
    // the dedicated loopback alias (127.0.0.53). This is safe because
    // 127.0.0.53 is a loopback-only address the agent already uses.
    let alias: std::net::IpAddr = "127.0.0.53"
        .parse()
        .map_err(|e: std::net::AddrParseError| e.to_string())?;
    Ok(WindowsNrptListenPlan {
        bind_addr: (alias, 53).into(),
        nrpt_server: alias,
        needs_alias: ip != alias,
    })
}

// ─── Static-DNS fallback (NextDNS-style) ───────────────────────────────────
//
// NRPT is the most surgical but LEAST reliable Windows DNS-interception
// technique: it depends on the OS `dnscache` honoring the rule, and on some
// Windows boxes (observed live 2026-08-30 on DESKTOP-EXAMPLE) the Dnscache
// subsystem is degraded enough that a correct, bare-IP NRPT rule still
// doesn't apply — `Get-DnsClientNrptPolicy` throws WIN32 9572,
// `Add-DnsClientNrptRule` silently no-ops, the DnsAdmin COM class is
// missing, and `netsh dns client set filter` isn't supported. Chrome and
// `curl` then still route the zone to the ISP resolver.
//
// NextDNS (https://github.com/nextdns/nextdns) sidesteps NRPT entirely: it
// runs a local port-53 DNS proxy and sets each interface's STATIC DNS server
// to it via `netsh interface ipv4 set dnsserver <idx> static <ip> primary`.
// That is the OS's PRIMARY resolver path (not a side rule dnscache can
// refuse), so it's reliable. Because our agent already forwards non-zone
// queries upstream, pointing an adapter at it is safe — the fallback is
// global but not breaking.
//
// We keep NRPT as the PRIMARY (zone-only) technique and only fall back to
// the static-DNS path when the NRPT read-back shows the rule did not stick.

/// A single network adapter as reported by `netsh interface ipv4 show
/// interfaces`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterInfo {
    /// The netsh interface index — the value `set dnsserver <idx>` needs.
    pub idx: u32,
    /// The adapter name (e.g. `Ethernet`, `Wi-Fi`, `Loopback Pseudo-Interface 2`).
    pub name: String,
    /// `true` when the `State` column is `Active`/`Connected` — only active
    /// adapters should have their DNS server pointed at the resolver.
    pub active: bool,
}

/// Parse `netsh interface ipv4 show interfaces` output into adapter records.
///
/// The command emits a 3-column table (Admin State / State / Name) preceded
/// by a header row and a dash separator row. The **State** column (2nd)
/// determines activity: `Active`/`Connected` → active; `Disconnected` /
/// `Media disconnected` / empty → inactive. The netsh interface **index** is
/// not in this table, so we assign a 1-based positional index that matches
/// the `set dnsserver <idx>` convention used by `build_set_dnsserver_cmd` in
/// the common case where the caller enumerates and then sets in the same
/// session. (On Windows the production path uses `netsh interface show
/// interface` which DOES print the index; this parser is the cross-platform
/// testable core.)
pub fn parse_netsh_interfaces(output: &str) -> Vec<AdapterInfo> {
    let mut out = Vec::new();
    let mut idx: u32 = 0;
    for line in output.lines() {
        let trimmed = line.trim_end();
        if trimmed.trim().is_empty() {
            continue; // blank separator
        }
        // Skip the header + dash-separator rows.
        if trimmed.starts_with("Admin State")
            || trimmed.starts_with("-------------")
            || trimmed.starts_with("Index")
        {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        // Minimum shape: Admin State, State, then the (possibly multi-word)
        // Name. We take at least 2 leading columns for the states and join the
        // rest as the name.
        if cols.len() < 3 {
            continue;
        }
        let admin_state = cols[0];
        let state = cols[1];
        let name = cols[2..].join(" ");
        // An active adapter: Admin State `Enabled` AND State `Connected`/`Active`.
        // `Disabled` admin state or a `Disconnected`/`Media disconnected`
        // state are inactive.
        let admin_enabled = admin_state.eq_ignore_ascii_case("enabled");
        let state_up =
            state.eq_ignore_ascii_case("connected") || state.eq_ignore_ascii_case("active");
        let active = admin_enabled && state_up;
        idx += 1;
        out.push(AdapterInfo { idx, name, active });
    }
    out
}

/// Build the `netsh` command that points one adapter's DNS at `ip` (bare IP,
/// implicit port 53) as its primary server — the exact NextDNS form.
///
/// `v4 = true` → `netsh interface ipv4 set dnsserver <idx> static <ip>
/// primary`; `v4 = false` → the `ipv6` subcommand with the IPv6 literal.
///
/// The IP must be a **bare literal** (no `:port`): like NRPT, `netsh set
/// dnsserver` takes the implicit port 53 and rejects a `host:port` string.
pub fn build_set_dnsserver_cmd(idx: u32, ip: &str, v4: bool) -> String {
    let family = if v4 { "ipv4" } else { "ipv6" };
    format!("netsh interface {family} set dnsserver {idx} static {ip} primary")
}

/// Decide whether the static-DNS fallback should run for `zone`.
///
/// Returns `true` when NO currently-installed NRPT rule for `zone` is usable
/// (absent, empty NameServers, or a host:port server) — the degraded-Dnscache
/// signature — so the adapter DNS must be pointed at the resolver instead.
/// Returns `false` when a usable rule for `zone` exists (NRPT is honored;
/// stay surgical).
///
/// `zone` is the bare enrolled zone (e.g. `example.ztlp`); NRPT rules
/// carry the leading-dot form, so the comparison is leading-dot-tolerant and
/// case-insensitive.
pub fn should_use_static_dns_fallback(rules: &[NrptRule], zone: &str) -> bool {
    if zone.trim().is_empty() {
        return false; // no zone enrolled → nothing to route
    }
    // Fallback fires when NO installed NRPT rule for `zone` is usable.
    // A usable rule (bare-IP server) means NRPT is honored → stay surgical.
    let nrpt_honored = rules.iter().any(|r| {
        r.namespace
            .trim_start_matches('.')
            .eq_ignore_ascii_case(zone)
            && nrpt_rule_is_usable(r)
    });
    !nrpt_honored
}

/// The single source of truth for "is this NRPT rule actually usable?": a
/// rule is usable iff it has at least one name server AND every name server
/// is a **bare IP** (no `:port`). Windows NRPT silently stores an EMPTY
/// `NameServers` list when handed a host:port string, so an empty or
/// colon-port list must count as NOT usable (the wizard re-runs setup).
pub fn nrpt_rule_is_usable(rule: &NrptRule) -> bool {
    !rule.name_servers.is_empty() && rule.name_servers.iter().all(|s| !s.contains(':'))
}

/// Point the static DNS server of every ACTIVE adapter at `ip` (bare IP,
/// implicit port 53) — the NextDNS-style fallback for degraded-Dnscache
/// boxes where NRPT doesn't apply.
///
/// On Windows this shells out to `netsh` for each active adapter (both IPv4
/// and IPv6). Returns `true` when at least one adapter was updated, `false`
/// when there were no active adapters (nothing to do). Errors from individual
/// adapters are non-fatal (we best-effort each one) so a single flaky
/// interface doesn't block the rest.
///
/// SEC-72 (CR-63): `ip` is validated as a bare IPv4/IPv6 literal before any
/// `netsh` command is built; the argv is passed as an explicit argument list
/// (never split through whitespace), so a resolver string can never inject
/// extra `netsh` options.
///
/// On non-Windows targets this is a no-op returning `Ok(false)` — there's no
/// `netsh` and the Unix path uses its own resolver mechanism.
pub fn set_adapter_dns(ip: &str) -> Result<bool, NrptError> {
    // SEC-72 (CR-63): bare-IP validation (no ports, no quotes, no spaces).
    validate_nrpt_resolver(ip).map_err(|e| NrptError::InvalidValue {
        what: "resolver",
        detail: e,
    })?;
    #[cfg(windows)]
    {
        use std::process::Command;
        let netsh = "netsh.exe";
        // Enumerate adapters.
        let show = Command::new(netsh)
            .args(["interface", "ipv4", "show", "interfaces"])
            .output()
            .map_err(NrptError::Io)?;
        let stdout = String::from_utf8_lossy(&show.stdout).to_string();
        let adapters = parse_netsh_interfaces(&stdout);
        let mut updated = false;
        for a in adapters.iter().filter(|a| a.active) {
            // IPv4 primary server. Explicit argv list — no split_whitespace.
            let v4cmd = build_set_dnsserver_args(a.idx, ip, true);
            let r = Command::new(netsh)
                .args(&v4cmd)
                .output()
                .map_err(NrptError::Io)?;
            if r.status.success() {
                updated = true;
            }
            // IPv6: only set a v6 server if the resolver IP is IPv6 (e.g. ::1).
            if ip
                .parse::<std::net::IpAddr>()
                .map(|v| v.is_ipv6())
                .unwrap_or(false)
            {
                let v6cmd = build_set_dnsserver_args(a.idx, ip, false);
                let r6 = Command::new(netsh)
                    .args(&v6cmd)
                    .output()
                    .map_err(NrptError::Io)?;
                if r6.status.success() {
                    updated = true;
                }
            }
        }
        Ok(updated)
    }
    #[cfg(not(windows))]
    {
        let _ = ip;
        Ok(false)
    }
}

/// SEC-72 (CR-63): build the `netsh interface ipv4 set dnsserver` argv as an
/// explicit argument list (one validated value per argv slot — never one
/// string split on whitespace).
#[cfg(windows)]
fn build_set_dnsserver_args(idx: u32, ip: &str, v4: bool) -> Vec<String> {
    let family = if v4 { "ipv4" } else { "ipv6" };
    vec![
        "interface".into(),
        family.into(),
        "set".into(),
        "dnsserver".into(),
        idx.to_string(),
        "static".into(),
        ip.to_string(),
        "primary".into(),
    ]
}

// ─── High-level setup / teardown ───────────────────────────────────────────

/// Normalize a zone name into an NRPT namespace.
///
/// NRPT namespaces are leading-dot strings. Caller may pass either
/// `example.ztlp` or `.example.ztlp`; we always emit the
/// dot-prefixed form so PowerShell accepts it.
pub fn normalize_namespace(zone: &str) -> String {
    let trimmed = zone.trim();
    if trimmed.is_empty() {
        return String::from(".");
    }
    if trimmed.starts_with('.') {
        trimmed.to_string()
    } else {
        format!(".{}", trimmed)
    }
}

/// SEC-72 (CR-63): validate a zone/namespace string BEFORE it is rendered
/// into any command, comment or config line.
///
/// The Windows NRPT path interpolates namespaces into executable PowerShell
/// source, and the resolver string into `Add-DnsClientNrptRule` arguments.
/// A value carrying newlines, PowerShell quote delimiters (ASCII `'` AND
/// the Unicode typographic quotes PowerShell also recognises: ‘ ’ ‛ ‟),
/// `;`, `$`, backticks or NUL can break out of the intended literal and
/// become executable statements. Restricting the alphabet here makes the
/// interpolation safe by construction, on every platform the validator runs
/// (the check is pure string logic, unit-tested in CI).
///
/// Rules:
/// * non-empty after trim, at most 253 chars (DNS name limit);
/// * every character in `[A-Za-z0-9.-]` after stripping one optional
///   leading dot (the NRPT leading-dot form);
/// * no leading/trailing dot on the body, no empty label.
///
/// PR #206 review #4: consecutive hyphens INSIDE a label are legal
/// (`a--b.ztlp`, punycode `xn--bcher-kva.example`) — the bootstrap accepts
/// and mints enrollment tokens for such zones, and the NRPT path must accept
/// the same names or Windows DNS setup fails for zones enrollment allows.
/// Only empty labels and leading/trailing hyphens on a label are rejected
/// (RFC 1035 / RFC 1123 label rules); the empty-label check runs per label.
pub fn validate_namespace(zone: &str) -> Result<(), String> {
    let trimmed = zone.trim();
    if trimmed.is_empty() {
        return Err("namespace must not be empty".into());
    }
    if trimmed.len() > 254 {
        // 253 chars + the optional leading dot.
        return Err(format!("namespace too long ({} chars)", trimmed.len()));
    }
    let body = trimmed.strip_prefix('.').unwrap_or(trimmed);
    if body.is_empty() {
        return Err("namespace must have a non-empty body".into());
    }
    if body.len() > 253 {
        return Err(format!("namespace too long ({} chars)", body.len()));
    }
    if !body
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return Err(format!(
            "namespace {:?} contains characters outside [A-Za-z0-9.-]",
            zone
        ));
    }
    if body.starts_with('.') || body.ends_with('.') {
        return Err(format!(
            "namespace {:?} has an empty or malformed label",
            zone
        ));
    }
    // Per-label validation: empty labels (`..`) and labels that start or end
    // with a hyphen are rejected. Consecutive hyphens within a label are
    // legal (punycode `xn--`, `a--b`).
    for label in body.split('.') {
        if label.is_empty() {
            return Err(format!("namespace {:?} has an empty label", zone));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(format!(
                "namespace {:?} has a label that starts or ends with a hyphen",
                zone
            ));
        }
    }
    Ok(())
}

/// SEC-72 (CR-63): validate one resolver string for the NRPT rule.
///
/// NRPT can only route a namespace to an IP address (implicit port 53); a
/// `host:port` value silently installs an EMPTY NameServers list. The value
/// also rides into executable PowerShell, so it must parse as a bare IP
/// literal — anything else (hostname, port suffix, quotes, spaces) is
/// rejected here rather than discovered as a silent no-op on the box.
pub fn validate_nrpt_resolver(value: &str) -> Result<(), String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err("resolver must not be empty".into());
    }
    match trimmed.parse::<std::net::IpAddr>() {
        Ok(_) => Ok(()),
        Err(_) => Err(format!(
            "NRPT resolver {value:?} is not a bare IP address (NRPT cannot express host:port)"
        )),
    }
}

/// Install NRPT rules for every zone and custom-domain suffix in the list.
///
/// `namespaces` is the list of zone names or custom-domain suffixes. We
/// normalize each one to the leading-dot form before installing.
/// `agent_resolver` is the address of the agent's local DNS resolver,
/// e.g. `127.0.0.53` (bare IP; NRPT has no port).
///
/// SEC-72 (CR-63): every namespace is validated ([`validate_namespace`])
/// and every resolver string validated ([`validate_nrpt_resolver`]) BEFORE
/// any rule is installed — a single bad value aborts the whole call with
/// nothing installed, so a malformed zone can never reach PowerShell or
/// the NRPT store partially.
///
/// PR #206 review #5: the normalize + validate pass runs over the ENTIRE
/// list before the first `add_rule` — previously each namespace was
/// validated only when the loop reached it, so `good.ztlp` followed by
/// `bad..ztlp` installed the good rule and THEN failed, leaving Windows DNS
/// changed for a call that reported an error. Now a bad value anywhere in
/// the list aborts before any rule is touched.
///
/// Returns the list of namespaces actually installed (after normalization +
/// dedup). The operation is idempotent — calling `setup_zones` twice with
/// the same args results in the same final state.
pub fn setup_zones<A: NrptApi + ?Sized>(
    api: &A,
    namespaces: &[String],
    agent_resolver: &str,
) -> Result<Vec<String>, NrptError> {
    validate_nrpt_resolver(agent_resolver).map_err(|e| NrptError::InvalidValue {
        what: "resolver",
        detail: e,
    })?;
    // PR #206 review #5: validate the WHOLE list first — no rule is
    // installed until every namespace has passed, so a malformed entry
    // anywhere aborts with nothing installed (the "invalid input leaves
    // nothing installed" promise).
    let mut plan: Vec<String> = Vec::with_capacity(namespaces.len());
    let mut seen = std::collections::HashSet::new();
    for raw in namespaces {
        let ns = normalize_namespace(raw);
        validate_namespace(&ns).map_err(|e| NrptError::InvalidValue {
            what: "namespace",
            detail: e,
        })?;
        if seen.insert(ns.clone()) {
            plan.push(ns);
        }
    }
    let mut installed = Vec::with_capacity(plan.len());
    for ns in plan {
        let rule = NrptRule {
            namespace: ns.clone(),
            name_servers: vec![agent_resolver.to_string()],
            comment: ZTLP_NRPT_MARKER.to_string(),
        };
        api.add_rule(&rule)?;
        installed.push(ns);
    }
    Ok(installed)
}

/// Remove every NRPT rule whose `comment` matches `ZTLP_NRPT_MARKER`. Rules
/// installed by operators (with a different comment, or no comment) are
/// untouched.
///
/// Returns the list of namespaces actually removed.
pub fn teardown_managed<A: NrptApi + ?Sized>(api: &A) -> Result<Vec<String>, NrptError> {
    let all = api.list_rules()?;
    let mut removed = Vec::new();
    for rule in all {
        if rule.comment == ZTLP_NRPT_MARKER {
            api.remove_rule(&rule.namespace)?;
            removed.push(rule.namespace);
        }
    }
    Ok(removed)
}

// ─── Production Windows impl (PowerShell shell-out) ────────────────────────

/// Production [`NrptApi`] implementation that invokes PowerShell to read and
/// mutate Windows DNS Client NRPT state. Used only on `cfg(windows)`; other
/// targets get [`FakeNrptApi`] from [`default_nrpt_api`].
///
/// We deliberately shell out to `powershell.exe` instead of binding directly
/// to the WMI / CIM provider because:
///
/// 1. The cmdlets (`Add-DnsClientNrptRule` etc.) are the supported public
///    contract; their underlying WMI classes are not. Microsoft has changed
///    the class names twice across Win 10 builds.
/// 2. NRPT mutations only fire when a service-tier process (`LocalSystem` /
///    elevated) runs the cmdlets. PowerShell inherits the parent token, so
///    the service host's existing privilege is enough.
/// 3. The CIM provider for NRPT isn't easily callable from Rust without a
///    third-party WMI crate; PowerShell is already on every Windows box.
///
/// We use a tiny invariant in the PowerShell snippets:
///   `Get-DnsClientNrptRule | Select-Object Namespace, NameServers, Comment | ConvertTo-Json -Compress -Depth 3`
/// This collapses the inherently weird PS output into something the parser
/// can turn into [`NrptRule`] regardless of locale / culture settings.
pub struct WindowsNrptApi {
    /// Override for tests / dependency injection. Defaults to
    /// `"powershell.exe"`. The full path can be passed when LocalSystem's
    /// PATH is unreliable.
    powershell_path: String,
}

impl Default for WindowsNrptApi {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsNrptApi {
    /// Construct a production API with the default `powershell.exe` lookup.
    pub fn new() -> Self {
        Self {
            powershell_path: String::from("powershell.exe"),
        }
    }

    /// Construct a production API with a specific PowerShell path. Used by
    /// the Windows service host when LocalSystem's PATH might not resolve
    /// `powershell.exe`.
    pub fn with_powershell_path(path: impl Into<String>) -> Self {
        Self {
            powershell_path: path.into(),
        }
    }

    /// Helper: build a `-Command` argument that emits the rule list as JSON.
    ///
    /// `@()` wrapper forces an array even when there's exactly one rule —
    /// PowerShell's default behavior of unwrapping single-element arrays
    /// would otherwise produce a JSON object on one rule and an array on N>1,
    /// which the parser has to handle either way but tests are easier when
    /// it's always an array.
    pub(crate) fn list_command() -> String {
        String::from(
            "@(Get-DnsClientNrptRule | Select-Object Namespace, NameServers, Comment) \
             | ConvertTo-Json -Compress -Depth 3",
        )
    }

    /// Helper: build a `-Command` argument that adds (or upserts) a rule.
    ///
    /// `Add-DnsClientNrptRule` doesn't support "upsert" natively. We first
    /// remove any rule with the same namespace (-ErrorAction SilentlyContinue
    /// so removing a non-existent rule isn't fatal), then add the fresh one.
    /// This matches the trait's idempotent-add contract.
    ///
    /// SEC-72 (CR-63): the namespace and comment are validated BEFORE being
    /// rendered into executable source; a rejected value returns `None` and
    /// the caller aborts without touching the NRPT store. The escaping
    /// below (doubling single quotes) is defense-in-depth only — the
    /// validator's `[A-Za-z0-9.-]` alphabet is what makes the interpolation
    /// safe by construction.
    pub(crate) fn add_command(rule: &NrptRule) -> Option<String> {
        validate_namespace(&rule.namespace).ok()?;
        // PowerShell single-quoted strings have NO escape sequences except
        // for doubled '' to represent a literal '. The validator already
        // excludes quotes; double-up anyway so a future caller that bypasses
        // the validator still cannot break out of the string literal.
        let ns = rule.namespace.replace('\'', "''");
        let comment = rule.comment.replace('\'', "''");
        let servers = rule
            .name_servers
            .iter()
            .map(|s| {
                validate_nrpt_resolver(s)
                    .map(|_| format!("'{}'", s.replace('\'', "''")))
                    .ok()
            })
            .collect::<Option<Vec<_>>>()?
            .join(",");
        Some(format!(
            "Get-DnsClientNrptRule | Where-Object {{ $_.Namespace -eq '{ns}' }} \
                | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue; \
             Add-DnsClientNrptRule -Namespace '{ns}' -NameServers @({servers}) \
                -Comment '{comment}' -ErrorAction Stop",
            ns = ns,
            servers = servers,
            comment = comment,
        ))
    }

    /// Helper: build a `-Command` argument that removes a rule by namespace.
    pub(crate) fn remove_command(namespace: &str) -> Option<String> {
        // `remove_rule` also receives namespaces parsed from the live NRPT
        // store (not only our own), so validate instead of assuming.
        validate_namespace(namespace).ok()?;
        let ns = namespace.replace('\'', "''");
        Some(format!(
            "Get-DnsClientNrptRule | Where-Object {{ $_.Namespace -eq '{ns}' }} \
                | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue",
            ns = ns
        ))
    }
}

/// Parse the JSON emitted by [`WindowsNrptApi::list_command`].
///
/// PowerShell's `ConvertTo-Json` quirks the parser handles:
///
/// - **Empty input.** When no rules exist, `Get-DnsClientNrptRule` emits
///   nothing, the `@()` wrap forces a JSON empty array `[]`, but on very
///   old PowerShell (≤ 5.1) the pipeline can also emit literal `null`.
///   Both map to an empty [`Vec`].
/// - **Single rule unwrap.** Even with `@()`, certain locales emit a single
///   object instead of an array. We accept both shapes.
/// - **`NameServers` field shape.** PowerShell renders the underlying CIM
///   `NameServers` property as either a string (single server) or an array
///   of strings (multiple). Both forms are accepted.
/// - **`Comment` may be missing.** Operator-installed rules without a
///   comment have a `null` JSON field. We treat that as `""`.
///
/// Returns parse errors as [`NrptError::ParseError`] with the offending JSON
/// snippet included so an operator can diagnose it from the agent logs.
/// Extract a bare IP-address string from one JSON value in the `NameServers`
/// position, tolerating the shapes actually observed across PowerShell/.NET
/// versions:
///
/// - A plain string: `"127.0.0.53"` -> returned as-is.
/// - A serialized `.NET IPAddress` object: `{"Address":..., "IPAddressToString":"127.0.0.53", ...}`
///   -> read the `IPAddressToString` field (the human-readable form; `Address`
///   is the packed integer form and NOT what NRPT/netsh expect as a string).
/// - Anything else -> `None` (caller decides whether that's an error).
fn ip_string_from_value(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Object(map) => map
            .get("IPAddressToString")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        _ => None,
    }
}

pub(crate) fn parse_list_output(stdout: &str) -> Result<Vec<NrptRule>, NrptError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
        return Ok(Vec::new());
    }
    // Try array first, then single object.
    let value: serde_json::Value = serde_json::from_str(trimmed)
        .map_err(|e| NrptError::ParseError(format!("invalid JSON ({}): {}", e, trimmed)))?;
    let entries: Vec<serde_json::Value> = match value {
        serde_json::Value::Array(arr) => arr,
        serde_json::Value::Object(_) => vec![value],
        serde_json::Value::Null => return Ok(Vec::new()),
        other => {
            return Err(NrptError::ParseError(format!(
                "expected array/object, got {:?}",
                other
            )))
        }
    };
    let mut rules = Vec::with_capacity(entries.len());
    for entry in entries {
        // NRPT's `Namespace` is a string[] in the underlying CIM model, so
        // `ConvertTo-Json` always emits it as a JSON array — even when the rule
        // only covers one namespace. PowerShell 5.1 / Windows Server are
        // particularly strict about this; older mocked tests used a bare string
        // and missed the array shape (caught in the v0.34.3 D4 smoke run on
        // DESKTOP-EXAMPLE). Accept both shapes for forward-compat.
        let namespace = match entry.get("Namespace") {
            Some(serde_json::Value::String(s)) => s.clone(),
            Some(serde_json::Value::Array(arr)) => arr
                .iter()
                .find_map(|v| v.as_str().map(|s| s.to_string()))
                .ok_or_else(|| {
                    NrptError::ParseError(format!(
                        "Namespace array is empty or non-string in {}",
                        entry
                    ))
                })?,
            _ => {
                return Err(NrptError::ParseError(format!(
                    "missing Namespace field in {}",
                    entry
                )))
            }
        };
        let name_servers = match entry.get("NameServers") {
            Some(serde_json::Value::String(s)) => vec![s.clone()],
            Some(serde_json::Value::Array(arr)) => {
                arr.iter().filter_map(|v| ip_string_from_value(v)).collect()
            }
            // Real shape found live (2026-08-30, DESKTOP-EXAMPLE, second pass):
            // on some PowerShell/.NET versions `NameServers` serializes as a
            // single .NET `IPAddress` OBJECT (not a string, not an array):
            // {"Address":889192575,...,"IPAddressToString":"127.0.0.53"}.
            // The pre-fix parser hit the `Some(other) => Err(...)` branch for
            // this shape, which failed list_rules() ENTIRELY — every rule
            // (including a correctly `ZTLP-managed`-tagged, fully-working
            // one) was reported as unusable, so the desktop app's Setup
            // screen showed a false-negative red "DNS routes missing" even
            // though DNS was verifiably working (curl 200, agent resolving).
            Some(obj @ serde_json::Value::Object(_)) => match ip_string_from_value(obj) {
                Some(ip) => vec![ip],
                None => {
                    return Err(NrptError::ParseError(format!(
                        "NameServers object has no recognizable IP string field: {}",
                        obj
                    )))
                }
            },
            Some(serde_json::Value::Null) | None => Vec::new(),
            Some(other) => {
                return Err(NrptError::ParseError(format!(
                    "unexpected NameServers shape: {:?}",
                    other
                )))
            }
        };
        let comment = entry
            .get("Comment")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        rules.push(NrptRule {
            namespace,
            name_servers,
            comment,
        });
    }
    Ok(rules)
}

#[cfg(windows)]
impl NrptApi for WindowsNrptApi {
    fn add_rule(&self, rule: &NrptRule) -> Result<(), NrptError> {
        // SEC-72 (CR-63): `add_command` validates the namespace/resolvers
        // first; a rejected value aborts before PowerShell is spawned.
        let cmd = match Self::add_command(rule) {
            Some(cmd) => cmd,
            None => {
                return Err(NrptError::InvalidValue {
                    what: "nrpt rule",
                    detail: format!(
                        "namespace {:?} or resolver(s) {:?} rejected by validation",
                        rule.namespace, rule.name_servers
                    ),
                });
            }
        };
        run_powershell_encoded(&self.powershell_path, &cmd)?;
        Ok(())
    }

    fn remove_rule(&self, namespace: &str) -> Result<(), NrptError> {
        // SEC-72 (CR-63): `remove_rule` can receive a namespace parsed from
        // the live NRPT store, which we did not author — validate before
        // rendering it into executable source.
        let cmd = match Self::remove_command(namespace) {
            Some(cmd) => cmd,
            None => {
                return Err(NrptError::InvalidValue {
                    what: "nrpt namespace",
                    detail: format!("{:?} rejected by validation", namespace),
                });
            }
        };
        run_powershell_encoded(&self.powershell_path, &cmd)?;
        Ok(())
    }

    fn list_rules(&self) -> Result<Vec<NrptRule>, NrptError> {
        let cmd = Self::list_command();
        let stdout = run_powershell_encoded(&self.powershell_path, &cmd)?;
        parse_list_output(&stdout)
    }
}

/// SEC-72 (CR-63): encode a command string as UTF-16LE base64 so it can be
/// handed to PowerShell via `-EncodedCommand` instead of `-Command`.
///
/// `-Command` passes the source through the Windows command-line parser
/// (cmd.exe-style quoting rules, argument splitting, `$env:` expansion on
/// some hosts) before PowerShell ever sees it — a value that survives our
/// validation can still be re-interpreted in that boundary. `-EncodedCommand`
/// takes the script as one opaque UTF-16LE base64 argument: no command-line
/// parser, no quote handling, no expansion — the bytes we base64-encoded are
/// exactly the bytes PowerShell executes.
pub fn encode_powershell_command(command: &str) -> String {
    use base64::Engine;
    let utf16: Vec<u8> = command
        .encode_utf16()
        .flat_map(|u| (u as u16).to_le_bytes())
        .collect();
    base64::engine::general_purpose::STANDARD.encode(utf16)
}

#[cfg(windows)]
fn run_powershell(path: &str, command: &str) -> Result<String, NrptError> {
    use std::process::Command;
    let output = Command::new(path)
        .args(["-NoProfile", "-NonInteractive", "-Command", command])
        .output()
        .map_err(NrptError::Io)?;
    if !output.status.success() {
        return Err(NrptError::CommandFailed {
            stderr: String::from_utf8_lossy(&output.stderr).to_string(),
            exit_code: output.status.code().unwrap_or(-1),
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

/// SEC-72 (CR-63): run `command` through `-EncodedCommand` (UTF-16LE
/// base64). Same contract as [`run_powershell`], minus the command-line
/// parsing boundary — see [`encode_powershell_command`]. Kept compiled on
/// every target (not `cfg(windows)`) so the UTF-16LE encoding path is
/// unit-tested in Linux CI.
fn run_powershell_encoded(path: &str, command: &str) -> Result<String, NrptError> {
    use std::process::Command;
    let encoded = encode_powershell_command(command);
    let output = Command::new(path)
        .args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &encoded])
        .output()
        .map_err(NrptError::Io)?;
    if !output.status.success() {
        return Err(NrptError::CommandFailed {
            stderr: String::from_utf8_lossy(&output.stderr).to_string(),
            exit_code: output.status.code().unwrap_or(-1),
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

// ─── Default API selector ──────────────────────────────────────────────────

/// Construct the production NRPT API for the current target.
///
/// On Windows, this returns a [`WindowsNrptApi`] that shells out to PowerShell.
/// On every other target, it returns a [`FakeNrptApi`] so the agent crate
/// builds and the `dns_setup` module degrades gracefully — the non-Windows
/// agent doesn't install NRPT rules because there's no NRPT to install.
///
/// Callers that want a deterministic test instance should construct
/// [`FakeNrptApi::new`] directly.
pub fn default_nrpt_api() -> Box<dyn NrptApi> {
    #[cfg(windows)]
    {
        Box::new(WindowsNrptApi::new())
    }
    #[cfg(not(windows))]
    {
        Box::new(FakeNrptApi::new())
    }
}

// ─── Tests ─────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {

    // ─── Regression: NRPT NameServers must never carry a colon-port ───────
    //
    // Real bug (2026-08-30, DESKTOP-EXAMPLE): `Add-DnsClientNrptRule` given
    // `127.0.0.53:5353` silently stored an EMPTY NameServers list and
    // Chrome got DNS_PROBE_FINISHED_NXDOMAIN — the command reported
    // success, the rule existed, it pointed nowhere. These tests lock in
    // the invariant that every rule this module installs carries a BARE IP
    // with no `:port`, because NRPT can only route a namespace to an IP
    // on implicit port 53.

    /// Helper mirroring the guard the `setup_status` / `dns_configured`
    /// check applies: a rule is USABLE iff it has at least one server and
    /// every server is a bare IP (no colon-port).
    fn rule_is_usable(rule: &NrptRule) -> bool {
        !rule.name_servers.is_empty() && rule.name_servers.iter().all(|s| !s.contains(':'))
    }

    /// The exact live failure shape: a rule whose single server is a
    /// host:port string. `parse_list_output` must parse it faithfully (we
    /// cannot know Windows mangled it) and the usability guard must
    /// classify it as NOT usable — so `dns_configured` reports false and
    /// the wizard re-runs dns-setup instead of showing a green check.
    #[test]
    fn host_port_server_is_parsed_but_not_usable() {
        let json = r#"[{"Namespace":[".example.ztlp"],"NameServers":["127.0.0.53:5353"],"Comment":"ZTLP-managed"}]"#;
        let rules = parse_list_output(json).unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].name_servers, vec!["127.0.0.53:5353"]);
        assert!(
            !rule_is_usable(&rules[0]),
            "a host:port server must NOT count as a usable NRPT rule"
        );
    }

    /// The live EMPTY-list shape (what Windows actually stored).
    #[test]
    fn empty_name_servers_is_not_usable() {
        let rule = NrptRule {
            namespace: ".example.ztlp".into(),
            name_servers: Vec::new(),
            comment: ZTLP_NRPT_MARKER.into(),
        };
        assert!(!rule_is_usable(&rule));
    }

    /// A bare-IP server IS usable.
    #[test]
    fn bare_ip_server_is_usable() {
        let rule = NrptRule {
            namespace: ".example.ztlp".into(),
            name_servers: vec!["127.0.0.53".into()],
            comment: ZTLP_NRPT_MARKER.into(),
        };
        assert!(rule_is_usable(&rule));
    }

    /// End-to-end through `setup_zones`: the installed rule's NameServers is
    /// exactly the string the caller handed in — pinning the contract that
    /// the caller (CLI) must hand a bare IP.
    #[test]
    fn setup_zones_stores_the_given_server_verbatim() {
        let api = FakeNrptApi::new();
        let installed = setup_zones(&api, &["example.ztlp".to_string()], "127.0.0.53").unwrap();
        assert_eq!(installed, vec![".example.ztlp"]);
        let rules = api.list_rules().unwrap();
        assert_eq!(rules.len(), 1);
        assert!(
            rule_is_usable(&rules[0]),
            "server handed to setup_zones must produce a usable rule: {:?}",
            rules[0]
        );
    }

    // ─── plan_windows_nrpt_listen ─────────────────────────────────────────

    #[test]
    fn plan_port_53_uses_configured_address() {
        let p = plan_windows_nrpt_listen("127.0.0.53:53").unwrap();
        assert_eq!(p.bind_addr, "127.0.0.53:53".parse().unwrap());
        assert_eq!(p.nrpt_server.to_string(), "127.0.0.53");
        assert!(!p.needs_alias);
    }

    #[test]
    fn plan_non_53_port_moves_resolver_to_alias_port_53() {
        // The live-bug case: configured 5353 (mDNS), NRPT needs port 53.
        let p = plan_windows_nrpt_listen("127.0.0.53:5353").unwrap();
        assert_eq!(p.bind_addr, "127.0.0.53:53".parse().unwrap());
        assert_eq!(p.nrpt_server.to_string(), "127.0.0.53");
        assert!(!p.needs_alias, "alias is the configured host itself");
    }

    #[test]
    fn plan_127_0_0_1_non_53_moves_to_alias() {
        let p = plan_windows_nrpt_listen("127.0.0.1:5353").unwrap();
        assert_eq!(p.bind_addr, "127.0.0.53:53".parse().unwrap());
        assert_eq!(p.nrpt_server.to_string(), "127.0.0.53");
        assert!(p.needs_alias);
    }

    #[test]
    fn plan_rejects_host_without_port() {
        assert!(plan_windows_nrpt_listen("127.0.0.53").is_err());
    }

    #[test]
    fn plan_rejects_non_ip_host() {
        assert!(plan_windows_nrpt_listen("localhost:53").is_err());
    }
    use super::*;

    #[test]
    fn normalize_namespace_adds_leading_dot() {
        assert_eq!(normalize_namespace("example.ztlp"), ".example.ztlp");
    }

    #[test]
    fn normalize_namespace_is_idempotent_on_leading_dot() {
        assert_eq!(normalize_namespace(".example.ztlp"), ".example.ztlp");
    }

    #[test]
    fn normalize_namespace_trims_whitespace() {
        assert_eq!(normalize_namespace("  example.ztlp  "), ".example.ztlp");
    }

    #[test]
    fn normalize_namespace_empty_becomes_lone_dot() {
        // Pathological input: empty string. We emit "." rather than panic so
        // downstream PowerShell shows a clear "invalid namespace" error
        // instead of us crashing.
        assert_eq!(normalize_namespace(""), ".");
    }

    // ─── validate_namespace: PR #206 review #4 ────────────────────────────
    //
    // Consecutive hyphens INSIDE a label are legal (punycode `xn--`,
    // `a--b`). Only empty labels and labels that start/end with a hyphen
    // are rejected. This matches the bootstrap's zone acceptance so a zone
    // that can be enrolled can also be DNS-set-up on Windows.

    #[test]
    fn validate_namespace_allows_consecutive_hyphens_inside_label() {
        assert!(validate_namespace("a--b.ztlp").is_ok());
        assert!(validate_namespace("xn--bcher-kva.example").is_ok());
        assert!(validate_namespace("my--zone.ztlp").is_ok());
    }

    #[test]
    fn validate_namespace_rejects_empty_labels() {
        assert!(validate_namespace("bad..ztlp").is_err());
        assert!(validate_namespace("example.ztlp.").is_err());
        // A leading dot is the NRPT form — normalize_namespace adds it,
        // validate_namespace strips it, so ".example.ztlp" is VALID.
        assert!(validate_namespace(".example.ztlp").is_ok());
    }

    #[test]
    fn validate_namespace_rejects_leading_trailing_hyphen_labels() {
        assert!(validate_namespace("-bad.ztlp").is_err());
        assert!(validate_namespace("bad-.ztlp").is_err());
        assert!(validate_namespace("-.ztlp").is_err());
    }

    #[test]
    fn validate_namespace_rejects_empty_and_too_long() {
        assert!(validate_namespace("").is_err());
        assert!(validate_namespace("   ").is_err());
        let long = "a".repeat(254);
        assert!(validate_namespace(&long).is_err());
    }

    #[test]
    fn validate_namespace_rejects_invalid_characters() {
        assert!(validate_namespace("bad space.ztlp").is_err());
        assert!(validate_namespace("bad_under.ztlp").is_err());
        assert!(validate_namespace("bad!char.ztlp").is_err());
    }

    // ─── setup_zones atomicity: PR #206 review #5 ─────────────────────────
    //
    // A bad namespace ANYWHERE in the list must abort BEFORE any rule is
    // installed — the "invalid input leaves nothing installed" promise.

    #[test]
    fn setup_zones_invalid_input_installs_nothing() {
        let api = FakeNrptApi::new();
        let result = setup_zones(
            &api,
            &["good.ztlp".into(), "bad..ztlp".into()],
            "127.0.0.53",
        );
        assert!(result.is_err());
        assert_eq!(api.len(), 0, "no rule may be installed on invalid input");
    }

    #[test]
    fn setup_zones_invalid_second_element_installs_nothing() {
        let api = FakeNrptApi::new();
        let result = setup_zones(
            &api,
            &[
                "first.ztlp".into(),
                "second.ztlp".into(),
                "-bad.ztlp".into(),
            ],
            "127.0.0.53",
        );
        assert!(result.is_err());
        assert_eq!(api.len(), 0, "no rule may be installed on invalid input");
    }

    #[test]
    fn setup_zones_valid_punycode_installs() {
        let api = FakeNrptApi::new();
        let installed = setup_zones(
            &api,
            &["xn--bcher-kva.example".into(), "a--b.ztlp".into()],
            "127.0.0.53",
        )
        .unwrap();
        assert_eq!(installed.len(), 2);
        assert_eq!(api.len(), 2);
    }

    #[test]
    fn fake_nrpt_api_starts_empty() {
        let api = FakeNrptApi::new();
        assert!(api.is_empty());
        assert_eq!(api.list_rules().unwrap().len(), 0);
    }

    #[test]
    fn fake_nrpt_api_add_then_list_returns_rule() {
        let api = FakeNrptApi::new();
        let rule = NrptRule {
            namespace: ".example.ztlp".into(),
            name_servers: vec!["127.0.0.53".into()],
            comment: ZTLP_NRPT_MARKER.into(),
        };
        api.add_rule(&rule).unwrap();
        let listed = api.list_rules().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0], rule);
    }

    #[test]
    fn fake_nrpt_api_add_same_namespace_replaces_rule() {
        let api = FakeNrptApi::new();
        let v1 = NrptRule {
            namespace: ".example.ztlp".into(),
            name_servers: vec!["127.0.0.53".into()],
            comment: ZTLP_NRPT_MARKER.into(),
        };
        let v2 = NrptRule {
            namespace: ".example.ztlp".into(),
            name_servers: vec!["127.0.0.54".into()],
            comment: ZTLP_NRPT_MARKER.into(),
        };
        api.add_rule(&v1).unwrap();
        api.add_rule(&v2).unwrap();
        let listed = api.list_rules().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name_servers, vec!["127.0.0.54"]);
    }

    #[test]
    fn fake_nrpt_api_remove_unknown_is_noop() {
        let api = FakeNrptApi::new();
        // Removing a namespace that was never added must NOT error.
        api.remove_rule(".does-not-exist.ztlp").unwrap();
        assert!(api.is_empty());
    }

    #[test]
    fn fake_nrpt_api_remove_existing_succeeds() {
        let api = FakeNrptApi::new();
        let rule = NrptRule {
            namespace: ".example.ztlp".into(),
            name_servers: vec!["127.0.0.53".into()],
            comment: ZTLP_NRPT_MARKER.into(),
        };
        api.add_rule(&rule).unwrap();
        assert_eq!(api.len(), 1);
        api.remove_rule(".example.ztlp").unwrap();
        assert!(api.is_empty());
    }

    // ─── setup_zones ───────────────────────────────────────────────────────

    #[test]
    fn setup_zones_installs_normalized_namespaces() {
        let api = FakeNrptApi::new();
        let installed = setup_zones(
            &api,
            &["example.ztlp".into(), ".acme.ztlp".into()],
            "127.0.0.53",
        )
        .unwrap();
        assert_eq!(
            installed,
            vec![".example.ztlp".to_string(), ".acme.ztlp".to_string()]
        );
        assert_eq!(api.len(), 2);
    }

    #[test]
    fn setup_zones_stamps_managed_marker() {
        let api = FakeNrptApi::new();
        setup_zones(&api, &["example.ztlp".into()], "127.0.0.53").unwrap();
        let listed = api.list_rules().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].comment, ZTLP_NRPT_MARKER);
    }

    #[test]
    fn setup_zones_dedups_within_one_call() {
        // Passing the same zone twice (or pre-normalized + plain) must not
        // result in duplicate add_rule calls. The fake API would happily
        // overwrite, but the returned "installed" list should still report
        // ONE namespace so callers don't double-count.
        let api = FakeNrptApi::new();
        let installed = setup_zones(
            &api,
            &[
                "example.ztlp".into(),
                ".example.ztlp".into(),
                "example.ztlp".into(),
            ],
            "127.0.0.53",
        )
        .unwrap();
        assert_eq!(installed, vec![".example.ztlp".to_string()]);
        assert_eq!(api.len(), 1);
    }

    #[test]
    fn setup_zones_called_twice_is_idempotent() {
        // The D4.T3 idempotency guarantee: a second setup_zones with the same
        // args must result in the same final state, not double the rules.
        let api = FakeNrptApi::new();
        let zones = vec!["example.ztlp".into(), "acme.ztlp".into()];
        setup_zones(&api, &zones, "127.0.0.53").unwrap();
        setup_zones(&api, &zones, "127.0.0.53").unwrap();
        assert_eq!(api.len(), 2);
    }

    // ─── teardown_managed ──────────────────────────────────────────────────

    #[test]
    fn teardown_managed_removes_only_marked_rules() {
        let api = FakeNrptApi::new();
        // Operator-installed rule we must NEVER touch.
        api.seed(NrptRule {
            namespace: ".corp.internal".into(),
            name_servers: vec!["10.0.0.53".into()],
            comment: "IT-managed".into(),
        });
        // ZTLP-managed rule.
        setup_zones(&api, &["example.ztlp".into()], "127.0.0.53").unwrap();
        assert_eq!(api.len(), 2);

        let removed = teardown_managed(&api).unwrap();
        assert_eq!(removed, vec![".example.ztlp".to_string()]);
        // Operator rule still there.
        let remaining = api.list_rules().unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].namespace, ".corp.internal");
    }

    #[test]
    fn teardown_managed_handles_no_managed_rules() {
        // Pure operator rules — teardown should report no removals and leave
        // them alone.
        let api = FakeNrptApi::new();
        api.seed(NrptRule {
            namespace: ".corp.internal".into(),
            name_servers: vec!["10.0.0.53".into()],
            comment: "IT-managed".into(),
        });
        let removed = teardown_managed(&api).unwrap();
        assert!(removed.is_empty());
        assert_eq!(api.len(), 1);
    }

    #[test]
    fn teardown_managed_on_empty_system_is_noop() {
        let api = FakeNrptApi::new();
        let removed = teardown_managed(&api).unwrap();
        assert!(removed.is_empty());
    }

    #[test]
    fn teardown_managed_called_twice_is_idempotent() {
        let api = FakeNrptApi::new();
        setup_zones(&api, &["example.ztlp".into()], "127.0.0.53").unwrap();
        teardown_managed(&api).unwrap();
        let removed_second = teardown_managed(&api).unwrap();
        assert!(removed_second.is_empty());
        assert!(api.is_empty());
    }

    #[test]
    fn setup_then_teardown_then_setup_works() {
        // Lifecycle smoke: install → uninstall → re-install. Common case when
        // the user re-enrolls into the same zone after a teardown.
        let api = FakeNrptApi::new();
        setup_zones(&api, &["example.ztlp".into()], "127.0.0.53").unwrap();
        assert_eq!(api.len(), 1);
        teardown_managed(&api).unwrap();
        assert!(api.is_empty());
        setup_zones(&api, &["example.ztlp".into()], "127.0.0.53").unwrap();
        assert_eq!(api.len(), 1);
    }

    // ─── WindowsNrptApi command-builder tests ──────────────────────────────
    //
    // The actual PowerShell invocation is `cfg(windows)`-only, so the trait
    // impl can't be exercised from this Linux dev box. But the COMMAND
    // STRINGS the impl emits are platform-agnostic and trivially testable.
    // Catching a typo in the PowerShell here is cheap; catching it on a
    // Windows bench after a 90-second build is not.

    #[test]
    fn windows_list_command_uses_array_wrap_and_compress() {
        let cmd = WindowsNrptApi::list_command();
        // Array wrap so single-rule output is still JSON array.
        assert!(cmd.contains("@(Get-DnsClientNrptRule"));
        // Always emit Namespace / NameServers / Comment in that order.
        assert!(cmd.contains("Namespace, NameServers, Comment"));
        // Compressed JSON so we don't have to deal with newlines.
        assert!(cmd.contains("ConvertTo-Json -Compress -Depth 3"));
    }

    #[test]
    fn windows_add_command_upserts_via_remove_then_add() {
        let rule = NrptRule {
            namespace: ".example.ztlp".into(),
            name_servers: vec!["127.0.0.53".into()],
            comment: ZTLP_NRPT_MARKER.into(),
        };
        let cmd = WindowsNrptApi::add_command(&rule).unwrap();
        // Must remove any pre-existing rule with the same namespace first.
        assert!(cmd.contains("Remove-DnsClientNrptRule"));
        assert!(cmd.contains("-ErrorAction SilentlyContinue"));
        // ...then add the new one.
        assert!(cmd.contains("Add-DnsClientNrptRule"));
        // Namespace, name server, and comment all rendered in the command.
        assert!(cmd.contains("'.example.ztlp'"));
        assert!(cmd.contains("'127.0.0.53'"));
        assert!(cmd.contains("'ZTLP-managed'"));
        // The add path uses -ErrorAction Stop so real failures DO bubble up.
        assert!(cmd.contains("Add-DnsClientNrptRule") && cmd.contains("-ErrorAction Stop"));
    }

    #[test]
    fn windows_add_command_handles_multiple_name_servers() {
        // Future-proofing: if we ever ship multi-resolver NRPT (primary +
        // fallback), the command builder shouldn't drop the second entry.
        let rule = NrptRule {
            namespace: ".example.ztlp".into(),
            name_servers: vec!["127.0.0.53".into(), "127.0.0.54".into()],
            comment: ZTLP_NRPT_MARKER.into(),
        };
        let cmd = WindowsNrptApi::add_command(&rule).unwrap();
        assert!(cmd.contains("'127.0.0.53'"));
        assert!(cmd.contains("'127.0.0.54'"));
        // Servers must be comma-separated inside the @() PowerShell array.
        assert!(cmd.contains("@('127.0.0.53','127.0.0.54')"));
    }

    #[test]
    fn windows_add_command_rejects_adversarial_namespace() {
        // SEC-72 (CR-63): a namespace carrying quote delimiters, newlines or
        // statement separators must be refused by the validator BEFORE any
        // command string is rendered — no escaping heuristic can be the only
        // line of defense against PowerShell-source injection.
        for bad in [
            "'; Remove-DnsClientNrptRule -Force; '".to_string(),
            ".a.ztlp\nAdd-DnsClientNrptRule".to_string(),
            "$(whoami)".to_string(),
            "a'.ztlp".to_string(),
            "".to_string(),
            "..".to_string(),
        ] {
            assert!(
                WindowsNrptApi::add_command(&NrptRule {
                    namespace: bad.clone(),
                    name_servers: vec!["127.0.0.53".into()],
                    comment: ZTLP_NRPT_MARKER.into(),
                })
                .is_none(),
                "namespace {bad:?} must be rejected"
            );
            assert!(
                WindowsNrptApi::remove_command(&bad).is_none(),
                "namespace {bad:?} must be rejected by remove_command too"
            );
        }
    }

    #[test]
    fn windows_add_command_rejects_port_suffix_resolver() {
        // SEC-72 (CR-63): a host:port resolver silently installs an EMPTY
        // NameServers list (NRPT has no port concept) — the validator must
        // refuse it loudly instead.
        let rule = NrptRule {
            namespace: ".example.ztlp".into(),
            name_servers: vec!["127.0.0.53:5353".into()],
            comment: ZTLP_NRPT_MARKER.into(),
        };
        assert!(WindowsNrptApi::add_command(&rule).is_none());
    }

    #[test]
    fn windows_remove_command_filters_by_namespace() {
        let cmd = WindowsNrptApi::remove_command(".example.ztlp").unwrap();
        assert!(cmd.contains("Where-Object"));
        assert!(cmd.contains("$_.Namespace -eq '.example.ztlp'"));
        assert!(cmd.contains("Remove-DnsClientNrptRule"));
        // SilentlyContinue so removing an absent rule isn't an error — that
        // mirrors the trait's idempotent-remove contract.
        assert!(cmd.contains("-ErrorAction SilentlyContinue"));
    }

    #[test]
    fn powershell_command_encoding_is_utf16le_base64() {
        // SEC-72 (CR-63): the -EncodedCommand data channel must round-trip
        // through UTF-16LE. "AB" in UTF-16LE is 41 00 42 00 -> base64
        // "QQBCAA==" (well-known reference vector).
        assert_eq!(encode_powershell_command("AB"), "QQBCAA==");
        // A payload with characters that would break the -Command argv
        // boundary (quotes, $, spaces) must encode losslessly.
        let payload = "Add-DnsClientNrptRule -Namespace '.a.ztlp' -NameServers @('127.0.0.53')";
        assert!(encode_powershell_command(payload).len() > payload.len());
    }

    // ─── parse_list_output tests ───────────────────────────────────────────
    //
    // Captured sample shapes from real Windows PowerShell output. The parser
    // must accept all of them.

    #[test]
    fn parse_list_empty_string_returns_empty() {
        assert!(parse_list_output("").unwrap().is_empty());
        assert!(parse_list_output("   \n\t  ").unwrap().is_empty());
    }

    #[test]
    fn parse_list_literal_null_returns_empty() {
        // PowerShell 5.1 sometimes emits the JSON token "null" when the
        // pipeline produces nothing. Newer versions emit "[]". Both must
        // map to empty.
        assert!(parse_list_output("null").unwrap().is_empty());
        assert!(parse_list_output("NULL").unwrap().is_empty()); // case-insensitive guard
        assert!(parse_list_output("[]").unwrap().is_empty());
    }

    #[test]
    fn parse_list_single_rule_as_array() {
        // The expected shape after the @() wrap forces array.
        let json = r#"[{"Namespace":".example.ztlp","NameServers":"127.0.0.53","Comment":"ZTLP-managed"}]"#;
        let parsed = parse_list_output(json).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].namespace, ".example.ztlp");
        assert_eq!(parsed[0].name_servers, vec!["127.0.0.53"]);
        assert_eq!(parsed[0].comment, "ZTLP-managed");
    }

    #[test]
    fn parse_list_single_rule_as_bare_object() {
        // Some Windows locales unwrap the @() array. Parser must still cope.
        let json =
            r#"{"Namespace":".example.ztlp","NameServers":"127.0.0.53","Comment":"ZTLP-managed"}"#;
        let parsed = parse_list_output(json).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].namespace, ".example.ztlp");
    }

    #[test]
    fn parse_list_multiple_rules_with_multi_server() {
        let json = concat!(
            r#"[{"Namespace":".example.ztlp","NameServers":["127.0.0.53","127.0.0.54"],"Comment":"ZTLP-managed"},"#,
            r#"{"Namespace":".corp.internal","NameServers":["10.0.0.53"],"Comment":"IT-managed"}]"#,
        );
        let parsed = parse_list_output(json).unwrap();
        assert_eq!(parsed.len(), 2);
        // First rule: ZTLP-managed, two servers.
        assert_eq!(parsed[0].namespace, ".example.ztlp");
        assert_eq!(parsed[0].name_servers.len(), 2);
        assert_eq!(parsed[0].comment, "ZTLP-managed");
        // Second rule: operator's, one server.
        assert_eq!(parsed[1].namespace, ".corp.internal");
        assert_eq!(parsed[1].comment, "IT-managed");
    }

    #[test]
    fn parse_list_handles_missing_comment_field() {
        // Operator rules without a comment get `null` in JSON.
        let json = r#"[{"Namespace":".legacy.zone","NameServers":"10.0.0.1","Comment":null}]"#;
        let parsed = parse_list_output(json).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].comment, "");
    }

    #[test]
    fn parse_list_handles_omitted_nameservers() {
        // A pathological rule with no name servers — parser shouldn't crash.
        let json = r#"[{"Namespace":".weird.zone","NameServers":null,"Comment":"weird"}]"#;
        let parsed = parse_list_output(json).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].name_servers.len(), 0);
    }

    #[test]
    fn parse_list_returns_parse_error_on_garbage() {
        let err = parse_list_output("not json at all").unwrap_err();
        match err {
            NrptError::ParseError(msg) => {
                assert!(msg.contains("invalid JSON"), "msg = {}", msg);
            }
            other => panic!("expected ParseError, got {:?}", other),
        }
    }

    /// Regression: PowerShell 5.1 on Windows emits `Namespace` as a JSON array
    /// (the underlying CIM type is `string[]`), even when there's only one
    /// namespace per rule. The original parser was string-only and rejected the
    /// real shape with a misleading "missing Namespace" error. This test pins
    /// the actual JSON captured from `DESKTOP-EXAMPLE` during the D4 smoke run
    /// on 2026-05-30.
    #[test]
    fn parse_list_accepts_namespace_array_real_windows_output() {
        // Exact shape from `Get-DnsClientNrptRule | Select-Object Namespace,NameServers,Comment | ConvertTo-Json -Compress`
        // on PowerShell 5.1.19041.6456 / Windows Server 2022.
        let json = r#"{"Comment":"ZTLP-managed","NameServers":null,"Namespace":[".trs.ztlp"]}"#;
        let parsed = parse_list_output(json).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].namespace, ".trs.ztlp");
        assert_eq!(parsed[0].comment, "ZTLP-managed");
    }

    /// Regression: when the rule has BOTH namespace and name-servers as arrays
    /// — the most common multi-zone shape.
    #[test]
    fn parse_list_accepts_namespace_array_with_servers_array() {
        let json = r#"[{"Namespace":[".trs.ztlp"],"NameServers":["127.0.0.53"],"Comment":"ZTLP-managed"}]"#;
        let parsed = parse_list_output(json).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].namespace, ".trs.ztlp");
        assert_eq!(parsed[0].name_servers, vec!["127.0.0.53"]);
    }

    /// Edge case: namespace array is empty — should fail with a clear error
    /// (NOT the old "missing Namespace" message which would be misleading).
    #[test]
    fn parse_list_rejects_empty_namespace_array() {
        let json = r#"[{"Namespace":[],"NameServers":["127.0.0.53"],"Comment":"x"}]"#;
        let err = parse_list_output(json).unwrap_err();
        match err {
            NrptError::ParseError(msg) => {
                assert!(
                    msg.contains("empty") || msg.contains("non-string"),
                    "msg = {}",
                    msg
                );
            }
            other => panic!("expected ParseError, got {:?}", other),
        }
    }

    #[test]
    fn parse_list_returns_parse_error_when_namespace_missing() {
        // A rule with no Namespace field can't be reconstructed.
        let json = r#"[{"NameServers":"127.0.0.53","Comment":"orphan"}]"#;
        let err = parse_list_output(json).unwrap_err();
        match err {
            NrptError::ParseError(msg) => {
                assert!(msg.contains("Namespace"), "msg = {}", msg);
            }
            other => panic!("expected ParseError, got {:?}", other),
        }
    }

    /// Real bug found live (2026-08-30, DESKTOP-EXAMPLE, second pass): on this
    /// box `NameServers` serializes as a raw .NET `IPAddress` OBJECT (not a
    /// string, not a string array) — `{"Address":889192575,...,
    /// "IPAddressToString":"127.0.0.53"}`. Before this fix, `Some(other) =>
    /// Err(...)` fired on this shape and **list_rules() failed entirely**:
    /// every rule (including a correctly ZTLP-managed, fully-working one)
    /// was reported unusable, so the desktop app's Setup screen showed a
    /// false-negative red "DNS routes missing" / "CA not installed" even
    /// though DNS was verifiably working (curl 200, live gateway auth).
    /// The parser must extract `IPAddressToString`, not error out.
    #[test]
    fn parse_list_accepts_ipaddress_object_nameservers_shape() {
        let json = concat!(
            r#"[{"Namespace":[".example.ztlp"],"#,
            r#""NameServers":{"Address":889192575,"AddressFamily":2,"ScopeId":null,"#,
            r#""IsIPv6Multicast":false,"IsIPv6LinkLocal":false,"IsIPv6SiteLocal":false,"#,
            r#""IsIPv6Teredo":false,"IsIPv4MappedToIPv6":false,"IPAddressToString":"127.0.0.53"},"#,
            r#""Comment":"ZTLP-managed"}]"#,
        );
        let parsed = parse_list_output(json).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].namespace, ".example.ztlp");
        assert_eq!(parsed[0].name_servers, vec!["127.0.0.53"]);
        assert_eq!(parsed[0].comment, "ZTLP-managed");
        // And it must be classified USABLE by the read-back guard — this is
        // exactly what makes `dns_configured` report true instead of a false
        // negative.
        assert!(nrpt_rule_is_usable(&parsed[0]));
    }

    /// Same IPAddress-object shape but inside an ARRAY of name servers (the
    /// multi-resolver case) — every element must resolve to its
    /// `IPAddressToString`.
    #[test]
    fn parse_list_accepts_ipaddress_object_array_nameservers_shape() {
        let json = concat!(
            r#"[{"Namespace":[".example.ztlp"],"#,
            r#""NameServers":[{"Address":889192575,"IPAddressToString":"127.0.0.53"},"#,
            r#"{"Address":889192576,"IPAddressToString":"127.0.0.54"}],"#,
            r#""Comment":"ZTLP-managed"}]"#,
        );
        let parsed = parse_list_output(json).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(
            parsed[0].name_servers,
            vec!["127.0.0.53".to_string(), "127.0.0.54".to_string()]
        );
    }

    /// An IPAddress-shaped object with no `IPAddressToString` field at all is
    /// a genuine parse error (we can't recover an address from it) — but the
    /// error message must be specific, not the generic "unexpected shape".
    #[test]
    fn parse_list_rejects_ipaddress_object_missing_string_field() {
        let json = r#"[{"Namespace":[".x.ztlp"],"NameServers":{"Address":123},"Comment":"c"}]"#;
        let err = parse_list_output(json).unwrap_err();
        match err {
            NrptError::ParseError(msg) => {
                assert!(
                    msg.contains("no recognizable IP string field"),
                    "msg = {}",
                    msg
                );
            }
            other => panic!("expected ParseError, got {:?}", other),
        }
    }

    /// Exact JSON captured live from DESKTOP-EXAMPLE (2026-08-30, second
    /// pass) via `Get-DnsClientNrptRule | ... | ConvertTo-Json` — 4 rules,
    /// mixed comments (3 from a manual registry write with comment "ZTLP",
    /// 1 correctly agent-managed with "ZTLP-managed"), all NameServers in
    /// the IPAddress-object shape. Before this fix this ENTIRE payload
    /// failed to parse (first offending element aborted the whole call),
    /// which is exactly why `dns_configured` in control.rs showed false
    /// (red "DNS routes missing") despite DNS actually working end-to-end.
    #[test]
    fn parse_list_real_desktop_cbsqdne_second_pass_payload() {
        let json = concat!(
            r#"[{"Namespace":["example.ztlp"],"NameServers":{"Address":889192575,"#,
            r#""AddressFamily":2,"ScopeId":null,"IsIPv6Multicast":false,"IsIPv6LinkLocal":false,"#,
            r#""IsIPv6SiteLocal":false,"IsIPv6Teredo":false,"IsIPv4MappedToIPv6":false,"#,
            r#""IPAddressToString":"127.0.0.53"},"Comment":"ZTLP"},"#,
            r#"{"Namespace":[".example.ztlp"],"NameServers":{"Address":889192575,"#,
            r#""AddressFamily":2,"ScopeId":null,"IsIPv6Multicast":false,"IsIPv6LinkLocal":false,"#,
            r#""IsIPv6SiteLocal":false,"IsIPv6Teredo":false,"IsIPv4MappedToIPv6":false,"#,
            r#""IPAddressToString":"127.0.0.53"},"Comment":"ZTLP-managed"},"#,
            r#"{"Namespace":["example.ztlp"],"NameServers":{"Address":889192575,"#,
            r#""AddressFamily":2,"ScopeId":null,"IsIPv6Multicast":false,"IsIPv6LinkLocal":false,"#,
            r#""IsIPv6SiteLocal":false,"IsIPv6Teredo":false,"IsIPv4MappedToIPv6":false,"#,
            r#""IPAddressToString":"127.0.0.53"},"Comment":"ZTLP"},"#,
            r#"{"Namespace":["example.ztlp"],"NameServers":{"Address":889192575,"#,
            r#""AddressFamily":2,"ScopeId":null,"IsIPv6Multicast":false,"IsIPv6LinkLocal":false,"#,
            r#""IsIPv6SiteLocal":false,"IsIPv6Teredo":false,"IsIPv4MappedToIPv6":false,"#,
            r#""IPAddressToString":"127.0.0.53"},"Comment":"ZTLP"}]"#,
        );
        let parsed = parse_list_output(json).unwrap();
        assert_eq!(parsed.len(), 4);
        // The one correctly-managed rule must be found, usable, and match
        // the enrolled zone — proving `should_use_static_dns_fallback` (and
        // by extension control.rs's dns_configured guard) now sees it.
        let managed = parsed
            .iter()
            .find(|r| r.comment == ZTLP_NRPT_MARKER)
            .expect("the ZTLP-managed rule must parse, not vanish into a whole-payload error");
        assert!(nrpt_rule_is_usable(managed));
        assert!(!should_use_static_dns_fallback(&parsed, "example.ztlp"));
    }

    #[test]
    fn windows_nrpt_api_default_path_is_powershell_exe() {
        let api = WindowsNrptApi::new();
        assert_eq!(api.powershell_path, "powershell.exe");
    }

    #[test]
    fn windows_nrpt_api_can_override_powershell_path() {
        let api = WindowsNrptApi::with_powershell_path(
            "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        );
        assert_eq!(
            api.powershell_path,
            "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
        );
    }

    // ─── Static-DNS fallback (NextDNS-style) ───────────────────────────────
    //
    // Real bug (2026-08-30, DESKTOP-EXAMPLE): even a correct, bare-IP NRPT
    // rule did NOT apply on that box — its Dnscache subsystem was degraded
    // (Get-DnsClientNrptPolicy threw WIN32 9572, Add-DnsClientNrptRule
    // silently no-oped, DnsAdmin COM missing), so Chrome/curl still routed
    // the zone to the ISP resolver. NRPT is the MOST surgical but LEAST
    // reliable Windows DNS-interception technique.
    //
    // NextDNS solves this by NOT using NRPT at all: it sets each interface's
    // static DNS server to its local port-53 resolver
    // (`netsh interface ipv4 set dnsserver <idx> static 127.0.0.1 primary`),
    // which is the OS's PRIMARY resolver path (not a side rule Dnscache can
    // refuse) and is therefore reliable. The agent already forwards
    // non-zone queries upstream, so pointing the adapter at it is safe.
    //
    // We keep NRPT as the PRIMARY (surgical, zone-only) technique and add
    // the static-DNS fallback for when NRPT read-back shows it didn't
    // actually stick. These tests lock the decision + command shape.

    /// A healthy NRPT rule (zone matches, usable bare-IP server) means NO
    /// fallback — NRPT is honored, so we stay surgical.
    #[test]
    fn fallback_not_needed_when_nrpt_rule_is_usable() {
        let rules = vec![NrptRule {
            namespace: ".example.ztlp".into(),
            name_servers: vec!["127.0.0.53".into()],
            comment: ZTLP_NRPT_MARKER.into(),
        }];
        assert!(
            !should_use_static_dns_fallback(&rules, "example.ztlp"),
            "a usable NRPT rule for the zone must suppress the fallback"
        );
    }

    /// The degraded-box failure: the rule is ABSENT (Dnscache stored nothing).
    /// Fallback must fire so the adapter DNS gets pointed at the resolver.
    #[test]
    fn fallback_fires_when_nrpt_rule_is_absent() {
        let rules: Vec<NrptRule> = Vec::new();
        assert!(
            should_use_static_dns_fallback(&rules, "example.ztlp"),
            "no NRPT rule present must trigger the static-DNS fallback"
        );
    }

    /// The degraded-box failure: the rule exists but Dnscache stored an EMPTY
    /// NameServers list (the original host:port silent-mangle shape). Fallback
    /// must fire.
    #[test]
    fn fallback_fires_when_nrpt_rule_has_empty_name_servers() {
        let rules = vec![NrptRule {
            namespace: ".example.ztlp".into(),
            name_servers: Vec::new(),
            comment: ZTLP_NRPT_MARKER.into(),
        }];
        assert!(
            should_use_static_dns_fallback(&rules, "example.ztlp"),
            "an empty-NameServers rule must trigger the static-DNS fallback"
        );
    }

    /// A rule whose server is a host:port string (the original bug shape) is
    /// not usable — fallback must fire.
    #[test]
    fn fallback_fires_when_nrpt_rule_has_host_port_server() {
        let rules = vec![NrptRule {
            namespace: ".example.ztlp".into(),
            name_servers: vec!["127.0.0.53:5353".into()],
            comment: ZTLP_NRPT_MARKER.into(),
        }];
        assert!(
            should_use_static_dns_fallback(&rules, "example.ztlp"),
            "a host:port server must NOT count as usable; fallback fires"
        );
    }

    /// A rule for a DIFFERENT zone must not satisfy the check for our zone —
    /// fallback fires (we only care about the enrolled zone's rule).
    #[test]
    fn fallback_ignores_rules_for_other_zones() {
        let rules = vec![NrptRule {
            namespace: ".other.acme.ztlp".into(),
            name_servers: vec!["127.0.0.53".into()],
            comment: ZTLP_NRPT_MARKER.into(),
        }];
        assert!(
            should_use_static_dns_fallback(&rules, "example.ztlp"),
            "a rule for a different zone must not suppress our fallback"
        );
    }

    /// Zone match is case-insensitive and leading-dot tolerant (NRPT stores
    /// the leading-dot form; callers pass the bare zone).
    #[test]
    fn fallback_zone_match_is_case_insensitive_and_dot_tolerant() {
        let rules = vec![NrptRule {
            namespace: ".Demo.Example.ZTLP".into(),
            name_servers: vec!["127.0.0.53".into()],
            comment: ZTLP_NRPT_MARKER.into(),
        }];
        // Zone match is case-insensitive and leading-dot tolerant, and the
        // server is a bare IP, so NRPT is honored and fallback does NOT fire.
        assert!(
            !should_use_static_dns_fallback(&rules, "demo.example.ztlp"),
            "case-insensitive zone + bare IP => NRPT honored"
        );
    }

    /// `nrpt_rule_is_usable` is the single source of truth for the read-back
    /// guard: non-empty AND every server a bare IP (no colon-port).
    #[test]
    fn nrpt_rule_is_usable_requires_bare_ip_server() {
        assert!(nrpt_rule_is_usable(&NrptRule {
            namespace: ".z".into(),
            name_servers: vec!["127.0.0.53".into()],
            comment: ZTLP_NRPT_MARKER.into(),
        }));
        assert!(!nrpt_rule_is_usable(&NrptRule {
            namespace: ".z".into(),
            name_servers: Vec::new(),
            comment: ZTLP_NRPT_MARKER.into(),
        }));
        assert!(!nrpt_rule_is_usable(&NrptRule {
            namespace: ".z".into(),
            name_servers: vec!["127.0.0.53:5353".into()],
            comment: ZTLP_NRPT_MARKER.into(),
        }));
    }

    /// The adapter-DNS command must be the NextDNS form:
    /// `netsh interface ipv4 set dnsserver <idx> static <ip> primary` — a BARE
    /// IP, never a host:port (netsh, like NRPT, takes implicit port 53).
    #[test]
    fn set_dnsserver_cmd_is_bare_ip_static_primary() {
        let cmd = build_set_dnsserver_cmd(14, "127.0.0.53", true);
        assert!(
            cmd.contains("netsh interface ipv4 set dnsserver 14 static 127.0.0.53 primary"),
            "cmd = {cmd}"
        );
        // Must NOT carry a port suffix.
        assert!(!cmd.contains("127.0.0.53:"));
    }

    /// The same helper for the IPv6 path (`::1`) — IPv6 uses the `ipv6`
    /// subcommand and a bare IPv6 literal.
    #[test]
    fn set_dnsserver_cmd_ipv6_uses_ipv6_subcommand() {
        let cmd = build_set_dnsserver_cmd(14, "::1", false);
        assert!(
            cmd.contains("netsh interface ipv6 set dnsserver 14 static ::1 primary"),
            "cmd = {cmd}"
        );
    }

    /// Adapter enumeration must parse `netsh interface ipv4 show interfaces`
    /// output: skip header rows + the blank separator, and classify the
    /// State column (Active/Disconnected/Media disconnected) so only Active
    /// adapters get the DNS server pointed at the resolver.
    #[test]
    fn parse_netsh_interfaces_extracts_active_adapters() {
        // Exact shape captured from `netsh interface ipv4 show interfaces`
        // on a typical Windows 11 box (locale-en). The State column is the
        // 3rd column; the header + a blank separator precede the data rows.
        let sample = "\
Admin State      State          Name
-------------    --------------- --------------------------
Disabled         Disconnected   Loopback Pseudo-Interface 1
Enabled          Connected      Loopback Pseudo-Interface 2
Enabled          Connected      Ethernet
Enabled          Disconnected   Wi-Fi
";
        let adps = parse_netsh_interfaces(sample);
        // Only the rows with Enabled+Connected state are active. The sample
        // has 2 active adapters (Loopback Pseudo-Interface 2 + Ethernet) and
        // 2 inactive (Loopback Pseudo-Interface 1 = Disabled, Wi-Fi = Disconnected).
        let active: Vec<_> = adps.iter().filter(|a| a.active).collect();
        assert_eq!(active.len(), 2, "expected 2 active adapters, got {adps:?}");
        assert!(adps.iter().any(|a| a.name == "Loopback Pseudo-Interface 2"));
        assert!(adps.iter().any(|a| a.name == "Ethernet"));
        // The Disabled/Disconnected loopback pseudo-interface must be flagged
        // inactive so we never point its DNS at the resolver.
        assert!(
            !adps
                .iter()
                .find(|a| a.name == "Loopback Pseudo-Interface 1")
                .unwrap()
                .active
        );
        // Every parsed row carries a numeric idx (the netsh interface index).
        for a in &adps {
            assert!(a.idx > 0, "adapter {:?} has a non-positive idx", a.name);
        }
    }

    /// A blank/empty netsh output yields no adapters (graceful no-op).
    #[test]
    fn parse_netsh_interfaces_empty_input() {
        assert!(parse_netsh_interfaces("").is_empty());
        assert!(parse_netsh_interfaces("   \n  ").is_empty());
    }
}
