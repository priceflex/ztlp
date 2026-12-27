//! Lightweight DNS resolver for the ZTLP agent.
//!
//! Listens on UDP (default `127.0.0.53:5353`) and handles:
//! - `*.ztlp` queries → ZTLP-NS resolution → virtual IP from pool
//! - Custom domain queries (via domain_map) → ZTLP-NS → virtual IP
//! - Everything else → forward to upstream DNS
//!
//! Implements enough of RFC 1035 to satisfy standard DNS clients (dig, nslookup,
//! SSH, curl, etc.) — specifically A record queries and responses.
//!
//! ## Wire format (RFC 1035 minimal subset)
//!
//! ```text
//! DNS Header (12 bytes):
//!   ID (2) | Flags (2) | QDCOUNT (2) | ANCOUNT (2) | NSCOUNT (2) | ARCOUNT (2)
//!
//! Question:
//!   QNAME (variable, label-encoded) | QTYPE (2) | QCLASS (2)
//!
//! Answer (A record):
//!   NAME (pointer 0xC00C) | TYPE=1 (2) | CLASS=1 (2) | TTL (4) | RDLENGTH=4 (2) | RDATA (4)
//! ```

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

use super::domain_map::DomainMapper;
use super::proxy;
use super::vip_pool::VipPool;

// ─── DNS constants ──────────────────────────────────────────────────────────

/// DNS header size.
const DNS_HEADER_SIZE: usize = 12;

/// DNS query type: A record (IPv4 address).
const QTYPE_A: u16 = 1;
/// DNS query type: AAAA record (IPv6 address).
const QTYPE_AAAA: u16 = 28;
/// DNS query class: IN (Internet).
const QCLASS_IN: u16 = 1;

/// DNS response flags:
/// QR=1 (response), Opcode=0 (standard query), AA=1, TC=0, RD=1, RA=1, RCODE=0.
const FLAGS_RESPONSE_OK: u16 = 0x8580;
/// QR=1, Opcode=0, AA=0, TC=0, RD=1, RA=1, RCODE=3 (NXDOMAIN).
const FLAGS_RESPONSE_NXDOMAIN: u16 = 0x8583;
/// QR=1, Opcode=0, AA=0, TC=0, RD=1, RA=1, RCODE=2 (SERVFAIL).
const FLAGS_RESPONSE_SERVFAIL: u16 = 0x8582;

/// B-3 FIX: Default TTL for ZTLP DNS responses (30 seconds).
///
/// This MUST be significantly shorter than the VIP idle timeout to prevent
/// macOS mDNSResponder from caching stale mappings after the VIP is reaped.
///
/// INVARIANT: DNS_RESPONSE_TTL_SECS * 10 <= VIP_IDLE_TIMEOUT_SECS
/// (DNS TTL should be at least 10x shorter than VIP idle timeout for safety margin)
pub const DNS_RESPONSE_TTL_SECS: u32 = 30;

/// B-3 FIX (CR #6, GT #2): VIP allocation lifetime — the time an existing
/// allocation stays valid WITHOUT being renewed by a DNS answer.
///
/// CR #6: The DNS response TTL (30s) is what OS resolvers cache. The VIP
/// allocation itself must outlive the cached answer by a comfortable margin
/// so a client that reconnects while its cached A record is still valid
/// still finds a live VIP (and its listeners). The 600-second
/// `VIP_IDLE_TIMEOUT_SECS` in daemon.rs is the *reaping* timeout for idle
/// allocations; this constant is the *allocation* lifetime handed to
/// `VipPool::allocate`. It is renewed on every DNS answer (see
/// `allocate_resolved_vip`), so an actively-resolved name never expires.
///
/// INVARIANT: VIP_ALLOCATION_TTL_SECS <= VIP_IDLE_TIMEOUT_SECS
/// (an allocation must never outlive the idle-reap window, or GC would
/// remove it while DNS still answers for it)
pub const VIP_ALLOCATION_TTL_SECS: u32 = 300;

/// Default TTL for ZTLP DNS responses (30 seconds, see DNS_RESPONSE_TTL_SECS).
const DEFAULT_TTL: u32 = DNS_RESPONSE_TTL_SECS;

/// Maximum DNS message size for UDP.
const MAX_DNS_MSG: usize = 512;

// ─── Shared state ───────────────────────────────────────────────────────────

/// Shared agent state accessible by the DNS resolver.
pub struct DnsResolverState {
    /// Virtual IP pool.
    pub vip_pool: VipPool,
    /// Domain mapper.
    pub domain_mapper: DomainMapper,
    /// NS server address.
    pub ns_server: String,
    /// Upstream DNS server for non-ZTLP queries.
    pub upstream_dns: String,
    /// Where name→VIP allocations are persisted across agent restarts
    /// (`~/.ztlp/vip_state.json`). `None` disables persistence.
    pub vip_state_path: Option<std::path::PathBuf>,
    /// Address answered for the health name (`ztlp-health.ztlp`):
    /// [`peruser::HEALTH_VIP`](super::peruser::HEALTH_VIP) unless
    /// `[tls] health_ip` moves it.
    pub health_vip: Ipv4Addr,
    /// Single-address (name-routed) mode, `[dns] single_address`: every
    /// site name is answered with this one address and no VIP is
    /// allocated. `None` (the default) is the VIP-per-site behaviour.
    pub single: Option<super::name_route::SingleAddress>,
}

impl DnsResolverState {
    /// Allocate (or reuse) a VIP for a freshly NS-resolved name, cache the
    /// peer address/NodeID on the entry, and persist the name→ip map.
    ///
    /// CR #6 / GT #2 FIX: The VIP allocation lifetime is
    /// [`VIP_ALLOCATION_TTL_SECS`] (300s), NOT the DNS response TTL (30s).
    /// Every DNS answer for an existing name RENEWS the allocation's
    /// expiry, so a name that keeps resolving never expires while its
    /// cached A record (30s TTL) is still being answered. Before this fix
    /// the allocation used the 30s DNS TTL, so a cached answer could outlive
    /// the allocation and the GC would remove the VIP out from under live
    /// clients (listeners closed while the OS still answered the name).
    ///
    /// Returns `None` when the pool is exhausted.
    pub fn allocate_resolved_vip(
        &mut self,
        ztlp_name: &str,
        resolution: &proxy::NsResolution,
    ) -> Option<Ipv4Addr> {
        // CR #6 FIX: renew with the longer allocation lifetime.
        let ttl = Duration::from_secs(VIP_ALLOCATION_TTL_SECS as u64);
        let ip = self.vip_pool.allocate(ztlp_name, Some(ttl))?;
        // CR #6 FIX: `VipPool::allocate` returns the existing entry WITHOUT
        // refreshing its expiry. Renew explicitly so answering DNS always
        // extends the allocation's validity.
        if let Some(entry) = self.vip_pool.lookup_name_mut(ztlp_name) {
            entry.expires_at = Some(std::time::Instant::now() + ttl);
        }
        // Store the resolved peer address AND NodeID.
        //
        // The NodeID matters for the automatic tunnel dialer's CLIENT_ROUTE
        // frame — a shared relay's fallback-by-NodeID lookup requires the
        // PEER's NodeID (not the client's own), and without caching it here
        // alongside peer_addr, `run_tcp_proxy` (which reads cached
        // `VipEntry.peer_node_id`, not a fresh NS lookup) always saw `None`
        // even after `ns_resolve` itself was fixed to return a real NodeID —
        // found live 2026-08-30.
        if let Some(entry) = self.vip_pool.lookup_name_mut(ztlp_name) {
            entry.peer_addr = Some(resolution.addr);
            entry.peer_node_id = resolution.node_id;
            entry.peer_candidates = resolution.candidates.clone();
            super::daemon::set_peer_candidates(ztlp_name, &resolution.candidates);
            super::daemon::set_peer_cert(ztlp_name, &resolution.cert);
        }
        if let Some(path) = &self.vip_state_path {
            if let Err(e) = self.vip_pool.save_to(path) {
                warn!(
                    "[DNS] could not persist VIP state to {}: {}",
                    path.display(),
                    e
                );
            }
        }
        Some(ip)
    }

    /// Restore persisted VIP allocations (agent start). Returns the count.
    pub fn restore_vips(&mut self) -> usize {
        let Some(path) = &self.vip_state_path else {
            return 0;
        };
        match self.vip_pool.restore_from(path) {
            Ok(n) => n,
            Err(e) => {
                warn!(
                    "[DNS] could not restore VIP state from {}: {}",
                    path.display(),
                    e
                );
                0
            }
        }
    }
}

// ─── DNS resolver server ────────────────────────────────────────────────────

/// Parse a "host:port" listen address into (host, port), defaulting the port
/// to 5353 if the string has no `:port` suffix (defensive — `config.rs`
/// always supplies one, but this keeps `bind_dns_socket_with_fallback`
/// robust to a bare-host caller too).
fn split_host_port(listen_addr: &str) -> (String, u16) {
    match listen_addr.rsplit_once(':') {
        Some((host, port_str)) => match port_str.parse::<u16>() {
            Ok(port) => (host.to_string(), port),
            Err(_) => (listen_addr.to_string(), 5353),
        },
        None => (listen_addr.to_string(), 5353),
    }
}

/// Ensure the dedicated ZTLP loopback alias `127.0.0.53` exists on the
/// Windows loopback adapter (a no-op when it's already present — which is
/// the default on stock Windows 10/11). The NRPT fix needs the resolver on
/// `127.0.0.53:53`; a bare `127.0.0.1/8` loopback only has `127.0.0.1`
/// unless an alias is added. Requires elevation (matches the NRPT rule
/// write, which also requires Administrator).
///
/// Failure is non-fatal: the bind step that follows is the real gate, and
/// the NRPT step then fails loudly with a clear error if the alias is
/// still missing.
#[cfg(target_os = "windows")]
pub fn ensure_loopback_alias_127_0_0_53() {
    use std::process::Command;
    let out = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            r#"Get-NetIPConfiguration -Loopback | Where-Object { $_.IPv4Address -notcontains 127.0.0.53 } | ForEach-Object { New-NetIPAddress -InterfaceIndex $_.InterfaceIndex -IPAddress 127.0.0.53 -PrefixLength 32 -PrefixOrigin Dhcp -SuffixOrigin Dhcp -AddressFamily IPv4 }"#,
        ])
        .output();
    match out {
        Ok(o) if o.status.success() => {
            debug!("ensured loopback alias 127.0.0.53 present");
        }
        Ok(o) => {
            warn!(
                "could not ensure loopback alias 127.0.0.53 (exit {}): {}",
                o.status.code().unwrap_or(-1),
                String::from_utf8_lossy(&o.stderr)
            );
        }
        Err(e) => {
            warn!("could not invoke PowerShell for loopback alias check: {e}");
        }
    }
}

/// Real bug found live on Windows (2026-08-30): the configured DNS listen
/// port (`5353`, standard mDNS) is frequently ALREADY occupied system-wide —
/// Windows' own mDNS responder service (svchost) and even Chrome itself both
/// bind it — so `UdpSocket::bind` on the configured address fails with
/// `WSAEACCES`/`os error 10013` (confirmed via a raw .NET UdpClient bind
/// probe on a real Windows box: `Get-NetUDPEndpoint -LocalPort 5353` showed
/// BOTH svchost and chrome already owning it). On Linux/macOS this port is
/// typically free, so the bug was invisible until tested on real Windows
/// hardware. The old code had no fallback at all — a bind failure killed the
/// whole automatic DNS-capture flow with a Linux-oriented error message
/// ("port 53 requires root") that didn't even describe the real problem.
///
/// Fix: try the configured port first (unchanged behavior when it's free —
/// the common case on Linux/macOS), then fall back to a small set of
/// alternate high ports before giving up. Returns the bound socket AND the
/// actual `SocketAddr` it ended up on, so callers (Windows NRPT/DNS-routing
/// setup) can be told the REAL port instead of assuming the configured one.
pub async fn bind_dns_socket_with_fallback(
    listen_addr: &str,
) -> Result<(UdpSocket, SocketAddr), std::io::Error> {
    let (host, primary_port) = split_host_port(listen_addr);

    // Fallback ports tried in order after the configured one. 15353/25353
    // are unassigned by IANA and unlikely to collide with anything else a
    // desktop OS or browser claims by default (unlike 5353/mDNS).
    //
    // Windows gets EXTRA candidates up front: NRPT (the Windows NRPT rule
    // installer) can only route a namespace to an IP with an implicit
    // port 53, so on Windows the resolver's end goal is port 53 on the
    // dedicated loopback alias 127.0.0.53 (see
    // `dns_setup_windows::plan_windows_nrpt_listen`). If the configured
    // high port is taken (common: svchost mDNS + Chrome both hold 5353),
    // falling back to port 53 on the alias FIRST means NRPT can point at
    // `127.0.0.53` and the rule actually works. A real bug found live
    // (2026-08-30, DESKTOP-CBSQDNE): NRPT given `127.0.0.53:15353`
    // silently stored an EMPTY NameServers list and Chrome got
    // DNS_PROBE_FINISHED_NXDOMAIN — the high-port fallback "worked" but
    // the rule pointed at nothing NRPT can express.
    #[cfg(target_os = "windows")]
    let mut candidates: Vec<u16> = {
        // Ensure the alias exists before attempting the port-53 bind.
        ensure_loopback_alias_127_0_0_53();
        let mut c = Vec::new();
        if primary_port == 53 {
            c.push(53);
        } else if primary_port != 53 {
            // Port 53 on the alias first (the NRPT-compatible address),
            // then the configured high port as a last resort.
            c.push(53);
            c.push(primary_port);
        }
        for fallback in [15353u16, 25353u16] {
            if !c.contains(&fallback) {
                c.push(fallback);
            }
        }
        c
    };
    #[cfg(not(target_os = "windows"))]
    let mut candidates: Vec<u16> = {
        let mut c = vec![primary_port];
        for fallback in [15353u16, 25353u16] {
            if fallback != primary_port {
                c.push(fallback);
            }
        }
        c
    };

    let mut last_err: Option<std::io::Error> = None;
    for port in candidates {
        let addr = format!("{}:{}", host, port);
        match UdpSocket::bind(&addr).await {
            Ok(socket) => {
                let bound_addr = socket.local_addr()?;
                if port != primary_port {
                    warn!(
                        "DNS resolver: configured port {} unavailable, fell back to {}",
                        primary_port, port
                    );
                }
                return Ok((socket, bound_addr));
            }
            Err(e) => last_err = Some(e),
        }
    }

    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::AddrInUse, "no candidate port available")
    }))
}

/// Run the DNS resolver on the given address.
///
/// This is a long-running task that processes DNS queries in a loop.
/// It should be spawned as a tokio task.
pub async fn run_dns_resolver(
    listen_addr: &str,
    state: Arc<Mutex<DnsResolverState>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (socket, bound_addr) = bind_dns_socket_with_fallback(listen_addr)
        .await
        .map_err(|e| {
            format!(
                "failed to bind DNS resolver on {} or any fallback port: {} \
                 (hint: on Linux, port 53 requires root — use 5353 or configure \
                 systemd-resolved; on Windows, port 5353 is often already used by \
                 the OS mDNS responder or a browser — this should have fallen back \
                 automatically, so a failure here means even the fallback ports are \
                 taken)",
                listen_addr, e
            )
        })?;

    info!("DNS resolver listening on {}", bound_addr);
    run_dns_resolver_on_socket(socket, state).await
}

/// Same as [`run_dns_resolver`] but takes an already-bound socket.
///
/// Split out so callers that need to know the REAL listening address before
/// the resolver loop starts (e.g. `run_daemon`, which must publish the
/// actual bound port into `AgentState.dns_listen` for the control API and
/// for Windows NRPT/DNS-routing setup — both of which are wrong if they
/// assume the *configured* port when a fallback silently kicked in) can
/// bind up front via [`bind_dns_socket_with_fallback`], read
/// `socket.local_addr()`, and only then hand the socket off to this loop.
pub async fn run_dns_resolver_on_socket(
    socket: UdpSocket,
    state: Arc<Mutex<DnsResolverState>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut buf = vec![0u8; MAX_DNS_MSG];

    loop {
        let (len, src) = match socket.recv_from(&mut buf).await {
            Ok(result) => result,
            Err(e) => {
                warn!("DNS recv error: {}", e);
                continue;
            }
        };

        let query_data = buf[..len].to_vec();
        let socket_ref = &socket;
        let state_ref = state.clone();

        // Process inline (DNS must be fast — don't spawn a task per query)
        let response = process_dns_query(&query_data, &state_ref).await;

        match response {
            Ok(resp_data) => {
                if let Err(e) = socket_ref.send_to(&resp_data, src).await {
                    debug!("DNS send error to {}: {}", src, e);
                }
            }
            Err(e) => {
                debug!("DNS query processing error from {}: {}", src, e);
                // Send SERVFAIL response
                if let Ok(servfail) = build_error_response(&query_data, FLAGS_RESPONSE_SERVFAIL) {
                    let _ = socket_ref.send_to(&servfail, src).await;
                }
            }
        }
    }
}

/// Largest DNS message accepted over TCP. Queries are tiny; this only
/// bounds what a misbehaving client can make us buffer.
const MAX_TCP_DNS_MSG: usize = 4096;
/// A TCP DNS client that sends nothing for this long is dropped.
const TCP_DNS_IDLE: Duration = Duration::from_secs(10);

/// DNS over TCP (RFC 1035 4.2.2: each message is prefixed with its 16-bit
/// length) on an already-bound listener, answering exactly like the UDP
/// resolver. Enabled by `[dns] tcp = true`; an OS resolver falls back to
/// TCP when it wants to, and a tunnel that only delivers to the agent's
/// address has nothing else to answer it.
pub async fn run_dns_tcp_resolver_on_listener(
    listener: tokio::net::TcpListener,
    state: Arc<Mutex<DnsResolverState>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    loop {
        let (mut stream, peer) = match listener.accept().await {
            Ok(s) => s,
            Err(e) => {
                debug!("[DNS/TCP] accept error: {}", e);
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        let state = state.clone();
        tokio::spawn(async move {
            loop {
                let mut len_buf = [0u8; 2];
                match tokio::time::timeout(TCP_DNS_IDLE, stream.read_exact(&mut len_buf)).await {
                    Ok(Ok(_)) => {}
                    _ => break, // closed, error or idle
                }
                let len = u16::from_be_bytes(len_buf) as usize;
                if len == 0 || len > MAX_TCP_DNS_MSG {
                    debug!("[DNS/TCP] {}: refusing a {}-byte message", peer, len);
                    break;
                }
                let mut query = vec![0u8; len];
                match tokio::time::timeout(TCP_DNS_IDLE, stream.read_exact(&mut query)).await {
                    Ok(Ok(_)) => {}
                    _ => break,
                }
                let response = match process_dns_query(&query, &state).await {
                    Ok(r) => r,
                    Err(e) => {
                        debug!("[DNS/TCP] query from {} failed: {}", peer, e);
                        match build_error_response(&query, FLAGS_RESPONSE_SERVFAIL) {
                            Ok(r) => r,
                            Err(_) => break,
                        }
                    }
                };
                if response.len() > u16::MAX as usize {
                    break;
                }
                let mut out = Vec::with_capacity(2 + response.len());
                out.extend_from_slice(&(response.len() as u16).to_be_bytes());
                out.extend_from_slice(&response);
                if stream.write_all(&out).await.is_err() {
                    break;
                }
            }
        });
    }
}

/// Process a single DNS query and return the response bytes.
async fn process_dns_query(
    query: &[u8],
    state: &Mutex<DnsResolverState>,
) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    process_dns_query_with_freeze(query, state, super::peruser::is_frozen()).await
}

/// [`process_dns_query`] with the freeze flag passed in (testable).
async fn process_dns_query_with_freeze(
    query: &[u8],
    state: &Mutex<DnsResolverState>,
    frozen: bool,
) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    process_dns_query_with(query, state, frozen, |name, ns_server| async move {
        proxy::ns_resolve(&name, &ns_server).await
    })
    .await
}

/// [`process_dns_query_with_freeze`] with the name-server lookup passed in
/// (`proxy::ns_resolve` outside tests).
async fn process_dns_query_with<F, Fut>(
    query: &[u8],
    state: &Mutex<DnsResolverState>,
    frozen: bool,
    ns_resolve: F,
) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>>
where
    F: FnOnce(String, String) -> Fut,
    Fut: std::future::Future<
        Output = Result<proxy::NsResolution, Box<dyn std::error::Error + Send + Sync>>,
    >,
{
    if query.len() < DNS_HEADER_SIZE {
        return Err("query too short".into());
    }

    // Parse header
    let _id = u16::from_be_bytes([query[0], query[1]]);
    let flags = u16::from_be_bytes([query[2], query[3]]);
    let qdcount = u16::from_be_bytes([query[4], query[5]]);

    // Only handle standard queries (QR=0, Opcode=0)
    if flags & 0x8000 != 0 {
        return Err("not a query (QR=1)".into());
    }
    if (flags >> 11) & 0xF != 0 {
        return Err("non-standard opcode".into());
    }
    if qdcount == 0 {
        return Err("no questions".into());
    }

    // Parse the first question
    let (qname, qtype, _qclass, _question_end) = parse_question(&query[DNS_HEADER_SIZE..])?;
    let qname_lower = qname.to_lowercase();

    debug!("DNS query: {} type={} from question", qname_lower, qtype);

    // Only handle A queries for ZTLP names
    if qtype != QTYPE_A && qtype != QTYPE_AAAA {
        // Forward non-A/AAAA queries upstream
        let st = state.lock().await;
        let upstream = st.upstream_dns.clone();
        drop(st);
        return forward_to_upstream(query, &upstream).await;
    }

    // Per-user agent health probe: a fixed local answer, no NS, no VIP.
    if super::peruser::is_health_name(&qname_lower) {
        if qtype == QTYPE_AAAA {
            return build_empty_response(query);
        }
        let health_vip = state.lock().await.health_vip;
        return build_a_response(query, health_vip, 5);
    }

    // Check if this is a ZTLP name or custom domain
    let st = state.lock().await;
    let ztlp_name = st.domain_mapper.to_ztlp_name(&qname_lower);
    let ns_server = st.ns_server.clone();
    let upstream = st.upstream_dns.clone();
    drop(st);

    let ztlp_name = match ztlp_name {
        Some(name) => name,
        None => {
            // Not a ZTLP name — forward upstream
            return forward_to_upstream(query, &upstream).await;
        }
    };

    // Session locked (desktop app sent `freeze`): no new names resolve.
    if super::peruser::dns_decision(&ztlp_name, frozen) == super::peruser::DnsDecision::Refuse {
        debug!("DNS: frozen, refusing {}", ztlp_name);
        return build_error_response(query, FLAGS_RESPONSE_NXDOMAIN);
    }

    // AAAA for ZTLP names → empty response (no IPv6 VIPs)
    if qtype == QTYPE_AAAA {
        return build_empty_response(query);
    }

    // Resolve via ZTLP-NS and allocate a VIP
    info!("[DNS] resolving {} via ZTLP-NS ({})", ztlp_name, ns_server);

    match ns_resolve(ztlp_name.clone(), ns_server.clone()).await {
        Ok(resolution) => {
            let mut st = state.lock().await;
            // Single-address mode: same checks up to here, but the answer
            // is the one shared address. No VIP, no listener to wait for;
            // the site is remembered for the name-routed listeners.
            if let Some(single) = st.single.as_mut() {
                let addr = single.addr;
                single.record(&ztlp_name, &resolution, std::time::Instant::now());
                drop(st);
                debug!(
                    "DNS: {} → {} (single address {})",
                    qname_lower, ztlp_name, addr
                );
                return build_a_response(query, addr, DEFAULT_TTL);
            }
            let pool_before = st.vip_pool.allocated_count();
            let alloc_result = st.allocate_resolved_vip(&ztlp_name, &resolution);
            let pool_after = st.vip_pool.allocated_count();
            info!(
                "[DNS] allocate({}) → {:?} (pool {} → {})",
                ztlp_name, alloc_result, pool_before, pool_after
            );
            if let Some(ip) = alloc_result {
                drop(st);

                // Give the TCP proxy's poll loop a chance to create the
                // listener on the newly-allocated VIP before we return the
                // A record to the client. The client's TCP connect follows
                // the DNS response within milliseconds; if the listener
                // isn't bound yet, the connect is refused. The proxy polls
                // every 50ms, so a 60ms sleep guarantees the listener is
                // up before the client connects.
                tokio::time::sleep(Duration::from_millis(60)).await;

                debug!("DNS: {} → {} (VIP {})", qname_lower, ztlp_name, ip);
                build_a_response(query, ip, DEFAULT_TTL)
            } else {
                drop(st);
                warn!("DNS: VIP pool exhausted for {}", ztlp_name);
                build_error_response(query, FLAGS_RESPONSE_SERVFAIL)
            }
        }
        Err(e) => {
            debug!("DNS: NS resolution failed for {}: {}", ztlp_name, e);
            if let Some(single) = state.lock().await.single.as_mut() {
                single.record_failure(&ztlp_name, std::time::Instant::now());
            }
            build_error_response(query, FLAGS_RESPONSE_NXDOMAIN)
        }
    }
}

// ─── DNS message construction ───────────────────────────────────────────────

/// Build a DNS response with a single A record.
fn build_a_response(
    query: &[u8],
    ip: Ipv4Addr,
    ttl: u32,
) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    if query.len() < DNS_HEADER_SIZE {
        return Err("query too short for response".into());
    }

    let id = u16::from_be_bytes([query[0], query[1]]);

    // Find the end of the question section
    let (_, _, _, question_len) = parse_question(&query[DNS_HEADER_SIZE..])?;
    let question_bytes = &query[DNS_HEADER_SIZE..DNS_HEADER_SIZE + question_len];

    let mut resp = Vec::with_capacity(DNS_HEADER_SIZE + question_len + 16);

    // Header
    resp.extend_from_slice(&id.to_be_bytes()); // ID
    resp.extend_from_slice(&FLAGS_RESPONSE_OK.to_be_bytes()); // Flags
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT = 1
    resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0

    // Question section (echo back)
    resp.extend_from_slice(question_bytes);

    // Answer: A record
    resp.extend_from_slice(&[0xC0, 0x0C]); // Name pointer to question
    resp.extend_from_slice(&QTYPE_A.to_be_bytes()); // TYPE = A
    resp.extend_from_slice(&QCLASS_IN.to_be_bytes()); // CLASS = IN
    resp.extend_from_slice(&ttl.to_be_bytes()); // TTL
    resp.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH = 4
    resp.extend_from_slice(&ip.octets()); // RDATA = IPv4 address

    Ok(resp)
}

/// Build an empty response (no answer records) — used for AAAA queries on VIPs.
fn build_empty_response(query: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    if query.len() < DNS_HEADER_SIZE {
        return Err("query too short".into());
    }

    let id = u16::from_be_bytes([query[0], query[1]]);
    let (_, _, _, question_len) = parse_question(&query[DNS_HEADER_SIZE..])?;
    let question_bytes = &query[DNS_HEADER_SIZE..DNS_HEADER_SIZE + question_len];

    let mut resp = Vec::with_capacity(DNS_HEADER_SIZE + question_len);
    resp.extend_from_slice(&id.to_be_bytes());
    resp.extend_from_slice(&FLAGS_RESPONSE_OK.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    resp.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    resp.extend_from_slice(question_bytes);

    Ok(resp)
}

/// Build a DNS error response (NXDOMAIN, SERVFAIL, etc.)
fn build_error_response(
    query: &[u8],
    flags: u16,
) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    if query.len() < DNS_HEADER_SIZE {
        return Err("query too short".into());
    }

    let id = u16::from_be_bytes([query[0], query[1]]);

    // Try to include the question section for well-formed responses
    let question_bytes = if query.len() > DNS_HEADER_SIZE {
        match parse_question(&query[DNS_HEADER_SIZE..]) {
            Ok((_, _, _, len)) => Some(&query[DNS_HEADER_SIZE..DNS_HEADER_SIZE + len]),
            Err(_) => None,
        }
    } else {
        None
    };

    let qdcount: u16 = if question_bytes.is_some() { 1 } else { 0 };

    let mut resp = Vec::with_capacity(DNS_HEADER_SIZE + question_bytes.map_or(0, |b| b.len()));
    resp.extend_from_slice(&id.to_be_bytes());
    resp.extend_from_slice(&flags.to_be_bytes());
    resp.extend_from_slice(&qdcount.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    if let Some(qb) = question_bytes {
        resp.extend_from_slice(qb);
    }

    Ok(resp)
}

// ─── DNS message parsing ────────────────────────────────────────────────────

/// Parse a DNS question section.
///
/// Returns (name, qtype, qclass, bytes_consumed).
fn parse_question(
    data: &[u8],
) -> Result<(String, u16, u16, usize), Box<dyn std::error::Error + Send + Sync>> {
    let (name, name_end) = parse_dns_name(data)?;

    if data.len() < name_end + 4 {
        return Err("question truncated after name".into());
    }

    let qtype = u16::from_be_bytes([data[name_end], data[name_end + 1]]);
    let qclass = u16::from_be_bytes([data[name_end + 2], data[name_end + 3]]);

    Ok((name, qtype, qclass, name_end + 4))
}

/// Parse a DNS label-encoded name.
///
/// Returns (decoded_name, bytes_consumed).
fn parse_dns_name(
    data: &[u8],
) -> Result<(String, usize), Box<dyn std::error::Error + Send + Sync>> {
    let mut labels = Vec::new();
    let mut pos = 0;

    loop {
        if pos >= data.len() {
            return Err("name extends past end of data".into());
        }

        let label_len = data[pos] as usize;

        if label_len == 0 {
            pos += 1; // skip the null terminator
            break;
        }

        // Check for compression pointer (top 2 bits = 11)
        if label_len & 0xC0 == 0xC0 {
            // We don't follow pointers in queries — shouldn't happen
            // but skip 2 bytes
            pos += 2;
            break;
        }

        if label_len > 63 {
            return Err(format!("label too long: {} bytes", label_len).into());
        }

        pos += 1;
        if pos + label_len > data.len() {
            return Err("label extends past end of data".into());
        }

        let label = std::str::from_utf8(&data[pos..pos + label_len])
            .map_err(|_| "invalid UTF-8 in DNS label")?;
        labels.push(label.to_string());
        pos += label_len;
    }

    Ok((labels.join("."), pos))
}

/// Encode a hostname as DNS label-encoded wire format.
pub fn encode_dns_name(name: &str) -> Vec<u8> {
    let mut encoded = Vec::new();
    for label in name.split('.') {
        if label.is_empty() {
            continue;
        }
        encoded.push(label.len() as u8);
        encoded.extend_from_slice(label.as_bytes());
    }
    encoded.push(0); // null terminator
    encoded
}

/// Build a DNS A query for upstream forwarding.
#[allow(dead_code)]
fn build_dns_query(name: &str, id: u16) -> Vec<u8> {
    let mut query = Vec::new();

    // Header
    query.extend_from_slice(&id.to_be_bytes()); // ID
    query.extend_from_slice(&0x0100u16.to_be_bytes()); // Flags: RD=1
    query.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    query.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    query.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    query.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

    // Question
    query.extend_from_slice(&encode_dns_name(name));
    query.extend_from_slice(&QTYPE_A.to_be_bytes());
    query.extend_from_slice(&QCLASS_IN.to_be_bytes());

    query
}

/// Forward a DNS query to the upstream resolver and return the response.
///
/// Validates that the response:
/// 1. Arrives from the upstream address we sent the query to (prevents UDP spoofing)
/// 2. Contains the same Transaction ID as the query (prevents response confusion)
///
/// Mismatched responses are silently discarded and the socket continues waiting.
pub async fn forward_to_upstream(
    query: &[u8],
    upstream: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    let upstream_addr: SocketAddr = upstream
        .parse()
        .map_err(|e| format!("invalid upstream DNS '{}': {}", upstream, e))?;

    // Extract our query's Transaction ID for response validation
    let query_id = if query.len() >= 2 {
        u16::from_be_bytes([query[0], query[1]])
    } else {
        return Err("query too short to contain Transaction ID".into());
    };

    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    sock.send_to(query, upstream_addr).await?;

    let mut buf = vec![0u8; 4096];
    let result: Result<Result<Vec<u8>, std::io::Error>, tokio::time::error::Elapsed> =
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let (len, src) = sock.recv_from(&mut buf).await?;
                // Must come from the upstream we sent the query to
                if src != upstream_addr {
                    debug!(
                        "upstream DNS: dropped response from {} (expected {})",
                        src, upstream_addr
                    );
                    continue;
                }
                // Response Transaction ID must match our query
                if len >= 2 {
                    let resp_id = u16::from_be_bytes([buf[0], buf[1]]);
                    if resp_id == query_id {
                        return Ok(buf[..len].to_vec());
                    }
                    debug!(
                        "upstream DNS: dropped response with ID {resp_id} (expected {query_id})"
                    );
                    continue;
                }
                // Response too short to be valid DNS — discard
                debug!("upstream DNS: dropped response too short ({len} bytes)");
            }
        })
        .await;

    match result {
        Ok(Ok(resp)) => Ok(resp),
        Ok(Err(e)) => Err(format!("upstream DNS error: {}", e).into()),
        Err(_) => Err("upstream DNS timeout".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── bind_dns_socket_with_fallback / split_host_port (2026-08-30) ──────
    //
    // Real bug found live on Windows: port 5353 (the configured DNS listen
    // port) is frequently already occupied system-wide by Windows' own mDNS
    // responder service AND by Chrome — confirmed via `Get-NetUDPEndpoint
    // -LocalPort 5353` on a real Windows box showing both svchost and
    // chrome.exe already bound. The old code had zero fallback, so the
    // entire automatic DNS-capture flow died with a Linux-oriented "port 53
    // requires root" message that didn't even match the real problem.

    // ── VIP persistence wiring (2026-09-12) ─────────────────────────────

    fn state_with_persist(tag: &str) -> (DnsResolverState, std::path::PathBuf) {
        let path = std::env::temp_dir().join(format!(
            "ztlp-dns-vipstate-{}-{}-{}.json",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_file(&path);
        let st = DnsResolverState {
            vip_pool: VipPool::new("127.100.0.0/24").unwrap(),
            domain_mapper: super::super::domain_map::DomainMapper::empty(),
            ns_server: "127.0.0.1:1".to_string(),
            upstream_dns: "1.1.1.1:53".to_string(),
            vip_state_path: Some(path.clone()),
            health_vip: super::super::peruser::HEALTH_VIP,
            single: None,
        };
        (st, path)
    }

    // ── single-address mode ([dns] single_address) ──────────────────────

    type BoxErr = Box<dyn std::error::Error + Send + Sync>;

    fn single_state() -> Mutex<DnsResolverState> {
        let mut map = std::collections::HashMap::new();
        map.insert(
            "apps.example.com".to_string(),
            "office.example.ztlp".to_string(),
        );
        Mutex::new(DnsResolverState {
            vip_pool: VipPool::new("127.100.0.0/24").unwrap(),
            domain_mapper: DomainMapper::new(&map),
            ns_server: "192.0.2.1:23096".to_string(),
            upstream_dns: "192.0.2.53:53".to_string(),
            vip_state_path: None,
            health_vip: Ipv4Addr::LOCALHOST,
            single: Some(super::super::name_route::SingleAddress::new(
                Ipv4Addr::LOCALHOST,
            )),
        })
    }

    fn query_of_type(name: &str, qtype: u16) -> Vec<u8> {
        let mut q = build_dns_query(name, 0x4242);
        let n = q.len();
        q[n - 4..n - 2].copy_from_slice(&qtype.to_be_bytes());
        q
    }

    /// A name server that knows every name, and records what it was asked.
    fn ns_ok(
        asked: Arc<std::sync::Mutex<Vec<String>>>,
    ) -> impl FnOnce(String, String) -> std::future::Ready<Result<proxy::NsResolution, BoxErr>>
    {
        move |name, _ns| {
            asked.lock().unwrap().push(name.clone());
            std::future::ready(Ok(fake_resolution(&name)))
        }
    }

    fn ns_unknown(
    ) -> impl FnOnce(String, String) -> std::future::Ready<Result<proxy::NsResolution, BoxErr>>
    {
        |name, _ns| std::future::ready(Err(format!("{name}: not found").into()))
    }

    #[tokio::test]
    async fn single_address_answers_every_site_with_the_one_address_and_no_vip() {
        let state = single_state();
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        for name in ["Wiki.Office.Example.ZTLP", "mail.office.example.ztlp"] {
            let q = query_of_type(name, QTYPE_A);
            let resp = process_dns_query_with(&q, &state, false, ns_ok(asked.clone()))
                .await
                .unwrap();
            let n = resp.len();
            assert_eq!(&resp[2..4], &FLAGS_RESPONSE_OK.to_be_bytes());
            assert_eq!(&resp[6..8], &[0, 1], "one answer");
            assert_eq!(&resp[n - 4..], &[127, 0, 0, 1], "{name}");
            assert_eq!(&resp[n - 10..n - 6], &DEFAULT_TTL.to_be_bytes());
        }
        assert_eq!(
            *asked.lock().unwrap(),
            vec!["wiki.office.example.ztlp", "mail.office.example.ztlp"],
            "the name server is asked exactly as for a VIP"
        );
        let st = state.lock().await;
        assert_eq!(st.vip_pool.allocated_count(), 0, "no VIP in this mode");
        let single = st.single.as_ref().unwrap();
        assert_eq!(single.live_sites(std::time::Instant::now()), 2);
        assert!(matches!(
            single.lookup("wiki.office.example.ztlp", std::time::Instant::now()),
            super::super::name_route::Lookup::Hit(_)
        ));
    }

    #[tokio::test]
    async fn single_address_maps_a_custom_domain_like_the_vip_resolver() {
        let state = single_state();
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        let q = query_of_type("wiki.apps.example.com", QTYPE_A);
        let resp = process_dns_query_with(&q, &state, false, ns_ok(asked.clone()))
            .await
            .unwrap();
        assert_eq!(&resp[resp.len() - 4..], &[127, 0, 0, 1]);
        assert_eq!(*asked.lock().unwrap(), vec!["wiki.office.example.ztlp"]);
    }

    #[tokio::test]
    async fn single_address_negative_and_other_answers_match_the_vip_resolver() {
        // The same queries against a VIP-mode state and a single-address
        // state must produce byte-identical answers for: a name the name
        // server does not know, AAAA, the health name, a locked session.
        let vip_state = {
            let st = single_state();
            st.lock().await.single = None;
            st
        };
        let single = single_state();

        let cases: Vec<(Vec<u8>, bool)> = vec![
            (query_of_type("gone.office.example.ztlp", QTYPE_A), false),
            (query_of_type("wiki.office.example.ztlp", QTYPE_AAAA), false),
            (query_of_type("ztlp-health.ztlp", QTYPE_A), false),
            (query_of_type("ztlp-health.ztlp", QTYPE_AAAA), false),
            (query_of_type("wiki.office.example.ztlp", QTYPE_A), true),
        ];
        for (q, frozen) in cases {
            let a = process_dns_query_with(&q, &vip_state, frozen, ns_unknown())
                .await
                .unwrap();
            let b = process_dns_query_with(&q, &single, frozen, ns_unknown())
                .await
                .unwrap();
            assert_eq!(a, b, "frozen={frozen} query={q:02x?}");
        }
        // and the unknown name is NXDOMAIN, the health name its address
        let nx = process_dns_query_with(
            &query_of_type("gone.office.example.ztlp", QTYPE_A),
            &single,
            false,
            ns_unknown(),
        )
        .await
        .unwrap();
        assert_eq!(&nx[2..4], &FLAGS_RESPONSE_NXDOMAIN.to_be_bytes());
        let st = single.lock().await;
        assert_eq!(st.vip_pool.allocated_count(), 0);
        assert_eq!(
            st.single
                .as_ref()
                .unwrap()
                .live_sites(std::time::Instant::now()),
            0
        );
    }

    fn fake_resolution(name: &str) -> proxy::NsResolution {
        proxy::NsResolution {
            addr: "10.9.8.7:23095".parse().unwrap(),
            node_id: None,
            ztlp_name: name.to_string(),
            candidates: vec!["10.9.8.7:23095".parse().unwrap()],
            cert: Default::default(),
        }
    }

    #[test]
    fn allocate_resolved_vip_persists_to_state_file_and_survives_restart() {
        let (mut st, path) = state_with_persist("persist");
        let ip = st
            .allocate_resolved_vip(
                "demo-dashboard.defcon.ztlp",
                &fake_resolution("demo-dashboard.defcon.ztlp"),
            )
            .expect("pool not exhausted");
        assert!(path.exists(), "state file must be written on allocate");
        // peer info cached in memory as before
        let e = st
            .vip_pool
            .lookup_name("demo-dashboard.defcon.ztlp")
            .unwrap();
        assert_eq!(e.peer_addr, Some("10.9.8.7:23095".parse().unwrap()));

        // restart: new state, same file
        let (mut st2, _) = state_with_persist("persist-unused");
        st2.vip_state_path = Some(path.clone());
        assert_eq!(st2.restore_vips(), 1);
        assert_eq!(
            st2.vip_pool
                .lookup_name("demo-dashboard.defcon.ztlp")
                .unwrap()
                .ip,
            ip
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn allocate_resolved_vip_without_persist_path_writes_nothing() {
        let (mut st, path) = state_with_persist("nopersist");
        st.vip_state_path = None;
        st.allocate_resolved_vip("a.z.ztlp", &fake_resolution("a.z.ztlp"))
            .unwrap();
        assert!(!path.exists());
        assert_eq!(st.restore_vips(), 0);
    }

    /// CR #6 / GT #2: the VIP allocation lifetime is renewed on every DNS
    /// answer and outlives the DNS response TTL. A cached answer (30s TTL)
    /// must stay backed by a live allocation (300s, renewed) — the GC must
    /// not remove it while the name keeps resolving.
    #[test]
    fn vip_allocation_is_renewed_on_every_dns_answer() {
        let (mut st, _path) = state_with_persist("renew");
        st.vip_state_path = None;
        let name = "wiki.office.example.ztlp";
        let res = fake_resolution(name);

        // First answer: allocation created with the LONG allocation TTL.
        let ip = st.allocate_resolved_vip(name, &res).expect("allocated");
        let first_expiry = st
            .vip_pool
            .lookup_name(name)
            .expect("entry")
            .expires_at
            .expect("expiry set");
        // The allocation lifetime must be well beyond the DNS response TTL.
        assert!(
            VIP_ALLOCATION_TTL_SECS >= DNS_RESPONSE_TTL_SECS * 5,
            "allocation TTL must outlive the DNS TTL with margin"
        );

        // Simulate time passing: rewind the expiry to near-now, then answer
        // DNS again. The renewal must push it back out.
        {
            let entry = st.vip_pool.lookup_name_mut(name).unwrap();
            entry.expires_at = Some(std::time::Instant::now() + std::time::Duration::from_secs(1));
        }
        let ip2 = st.allocate_resolved_vip(name, &res).expect("re-allocated");
        assert_eq!(ip, ip2, "the same name keeps its address");
        let renewed = st
            .vip_pool
            .lookup_name(name)
            .unwrap()
            .expires_at
            .expect("expiry set after renewal");
        assert!(
            renewed
                > first_expiry - std::time::Duration::from_secs(VIP_ALLOCATION_TTL_SECS as u64 - 5),
            "the expiry must be renewed on re-answer"
        );
        // And the renewed allocation survives an immediate GC tick.
        assert_eq!(
            st.vip_pool.gc_expired(),
            0,
            "a renewed allocation must not be GC'd"
        );
        assert!(st.vip_pool.lookup_name(name).is_some());
    }

    /// CR #6 / GT #2: an UNanswered allocation does expire (the allocation
    /// TTL is not infinite) — the idle-reap path still works.
    #[test]
    fn unanswered_vip_allocation_still_expires() {
        let mut pool = VipPool::new("127.100.0.0/24").unwrap();
        // Allocate with a 0-second TTL to simulate an already-expired entry.
        pool.allocate("dead.ztlp", Some(Duration::from_secs(0)))
            .unwrap();
        std::thread::sleep(Duration::from_millis(2));
        assert_eq!(pool.gc_expired(), 1, "an expired allocation is reaped");
        assert!(pool.lookup_name("dead.ztlp").is_none());
    }

    // ── per-user agent: health name + freeze (2026-10-29) ─────────────
    fn a_query(name: &str, qtype: u16) -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        q.extend_from_slice(&encode_dns_name(name));
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());
        q
    }

    fn rcode(resp: &[u8]) -> u16 {
        u16::from_be_bytes([resp[2], resp[3]]) & 0x000F
    }

    #[tokio::test]
    async fn health_name_answers_fixed_vip_without_ns() {
        let (st, _) = state_with_persist("health");
        let st = Mutex::new(st);
        let resp = process_dns_query(&a_query("ztlp-health.ztlp", QTYPE_A), &st)
            .await
            .unwrap();
        assert_eq!(rcode(&resp), 0, "NOERROR");
        assert_eq!(&resp[resp.len() - 4..], &[127, 100, 255, 2]);
        // nothing allocated from the VIP pool
        assert_eq!(st.lock().await.vip_pool.allocated_count(), 0);
    }

    #[tokio::test]
    async fn health_name_follows_a_configured_health_address() {
        let (mut st, _) = state_with_persist("health-moved");
        st.health_vip = "100.64.77.1".parse().unwrap();
        let st = Mutex::new(st);
        let resp = process_dns_query(&a_query("ztlp-health.ztlp", QTYPE_A), &st)
            .await
            .unwrap();
        assert_eq!(rcode(&resp), 0, "NOERROR");
        assert_eq!(&resp[resp.len() - 4..], &[100, 64, 77, 1]);
    }

    #[tokio::test]
    async fn tcp_resolver_answers_length_prefixed_queries_like_udp() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (st, _) = state_with_persist("tcp");
        let state = Arc::new(Mutex::new(st));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(run_dns_tcp_resolver_on_listener(listener, state.clone()));

        let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
        // two queries on one connection
        for _ in 0..2 {
            let q = a_query("ztlp-health.ztlp", QTYPE_A);
            c.write_all(&(q.len() as u16).to_be_bytes()).await.unwrap();
            c.write_all(&q).await.unwrap();
            let mut len = [0u8; 2];
            c.read_exact(&mut len).await.unwrap();
            let mut resp = vec![0u8; u16::from_be_bytes(len) as usize];
            c.read_exact(&mut resp).await.unwrap();
            let udp = process_dns_query(&q, &state).await.unwrap();
            assert_eq!(resp, udp, "TCP answer must equal the UDP answer");
            assert_eq!(&resp[resp.len() - 4..], &[127, 100, 255, 2]);
        }

        // an oversized length prefix closes the connection instead of
        // allocating for it
        let mut c2 = tokio::net::TcpStream::connect(addr).await.unwrap();
        c2.write_all(&u16::MAX.to_be_bytes()).await.unwrap();
        let mut one = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(5), c2.read(&mut one))
            .await
            .expect("server must close promptly")
            .unwrap_or(0);
        assert_eq!(n, 0);
        server.abort();
    }

    #[tokio::test]
    async fn health_name_still_answers_while_frozen() {
        let (st, _) = state_with_persist("health-frozen");
        let st = Mutex::new(st);
        let resp = process_dns_query_with_freeze(&a_query("ztlp-health.ztlp", QTYPE_A), &st, true)
            .await
            .unwrap();
        assert_eq!(&resp[resp.len() - 4..], &[127, 100, 255, 2]);
    }

    #[tokio::test]
    async fn frozen_agent_answers_nxdomain_without_asking_ns() {
        let (st, _) = state_with_persist("frozen");
        let st = Mutex::new(st);
        // NS 127.0.0.1:1 would time out / error: a fast NXDOMAIN proves we
        // never asked it.
        let t0 = std::time::Instant::now();
        let resp = process_dns_query_with_freeze(&a_query("whoami.trs.ztlp", QTYPE_A), &st, true)
            .await
            .unwrap();
        assert_eq!(rcode(&resp), 3, "NXDOMAIN");
        assert!(t0.elapsed() < Duration::from_millis(500));
    }

    #[test]
    fn split_host_port_parses_host_and_port() {
        assert_eq!(
            split_host_port("127.0.0.53:5353"),
            ("127.0.0.53".to_string(), 5353)
        );
    }

    #[test]
    fn split_host_port_defaults_port_when_missing() {
        assert_eq!(
            split_host_port("127.0.0.53"),
            ("127.0.0.53".to_string(), 5353)
        );
    }

    #[tokio::test]
    async fn bind_dns_socket_with_fallback_uses_configured_port_when_free() {
        // Use port 0 (OS picks a free ephemeral port) as the "configured"
        // port to avoid any real port-collision flakiness in CI — this
        // still exercises the "primary port succeeds" path since port 0
        // always succeeds immediately (no fallback needed).
        let (_, bound_addr) = bind_dns_socket_with_fallback("127.0.0.1:0").await.unwrap();
        assert_eq!(bound_addr.ip().to_string(), "127.0.0.1");
        assert_ne!(bound_addr.port(), 0, "OS must have assigned a real port");
    }

    #[tokio::test]
    async fn bind_dns_socket_with_fallback_falls_back_when_primary_port_taken() {
        // Occupy an arbitrary high port first (simulating "something else
        // already has 5353"), then verify bind_dns_socket_with_fallback
        // configured to use THAT exact port still succeeds by falling
        // through to one of its hardcoded fallback candidates (15353/25353)
        // instead of failing outright.
        let blocker = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let taken_port = blocker.local_addr().unwrap().port();

        let (_, bound_addr) = bind_dns_socket_with_fallback(&format!("127.0.0.1:{}", taken_port))
            .await
            .unwrap();

        assert_ne!(
            bound_addr.port(),
            taken_port,
            "must NOT report success on the already-taken port"
        );
        assert!(
            bound_addr.port() == 15353 || bound_addr.port() == 25353,
            "must fall back to one of the documented fallback ports, got {}",
            bound_addr.port()
        );
        drop(blocker);
    }

    #[test]
    fn test_encode_dns_name() {
        let encoded = encode_dns_name("server.corp.ztlp");
        assert_eq!(
            encoded,
            vec![
                6, b's', b'e', b'r', b'v', b'e', b'r', 4, b'c', b'o', b'r', b'p', 4, b'z', b't',
                b'l', b'p', 0, // null terminator
            ]
        );
    }

    #[test]
    fn test_encode_dns_name_single_label() {
        let encoded = encode_dns_name("localhost");
        assert_eq!(
            encoded,
            vec![9, b'l', b'o', b'c', b'a', b'l', b'h', b'o', b's', b't', 0]
        );
    }

    #[test]
    fn test_parse_dns_name() {
        let wire = vec![
            6, b's', b'e', b'r', b'v', b'e', b'r', 4, b'c', b'o', b'r', b'p', 4, b'z', b't', b'l',
            b'p', 0,
        ];
        let (name, consumed) = parse_dns_name(&wire).unwrap();
        assert_eq!(name, "server.corp.ztlp");
        assert_eq!(consumed, wire.len());
    }

    #[test]
    fn test_parse_question() {
        // Build a question: server.corp.ztlp A IN
        let mut question = encode_dns_name("server.corp.ztlp");
        question.extend_from_slice(&QTYPE_A.to_be_bytes());
        question.extend_from_slice(&QCLASS_IN.to_be_bytes());

        let (name, qtype, qclass, consumed) = parse_question(&question).unwrap();
        assert_eq!(name, "server.corp.ztlp");
        assert_eq!(qtype, QTYPE_A);
        assert_eq!(qclass, QCLASS_IN);
        assert_eq!(consumed, question.len());
    }

    #[test]
    fn test_build_a_response() {
        // Build a fake query
        let mut query = vec![0x12, 0x34]; // ID
        query.extend_from_slice(&0x0100u16.to_be_bytes()); // Flags
        query.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        query.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
        query.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
        query.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
        query.extend_from_slice(&encode_dns_name("test.ztlp"));
        query.extend_from_slice(&QTYPE_A.to_be_bytes());
        query.extend_from_slice(&QCLASS_IN.to_be_bytes());

        let ip = Ipv4Addr::new(127, 100, 0, 1);
        let resp = build_a_response(&query, ip, 300).unwrap();

        // Check response header
        assert_eq!(resp[0], 0x12); // ID preserved
        assert_eq!(resp[1], 0x34);

        // ANCOUNT = 1
        let ancount = u16::from_be_bytes([resp[6], resp[7]]);
        assert_eq!(ancount, 1);

        // Find the answer section (after header + question)
        // The answer should end with the IP address bytes
        let len = resp.len();
        assert_eq!(resp[len - 4], 127);
        assert_eq!(resp[len - 3], 100);
        assert_eq!(resp[len - 2], 0);
        assert_eq!(resp[len - 1], 1);
    }

    #[test]
    fn test_build_error_response_nxdomain() {
        let mut query = vec![0xAB, 0xCD]; // ID
        query.extend_from_slice(&0x0100u16.to_be_bytes());
        query.extend_from_slice(&1u16.to_be_bytes());
        query.extend_from_slice(&0u16.to_be_bytes());
        query.extend_from_slice(&0u16.to_be_bytes());
        query.extend_from_slice(&0u16.to_be_bytes());
        query.extend_from_slice(&encode_dns_name("nope.ztlp"));
        query.extend_from_slice(&QTYPE_A.to_be_bytes());
        query.extend_from_slice(&QCLASS_IN.to_be_bytes());

        let resp = build_error_response(&query, FLAGS_RESPONSE_NXDOMAIN).unwrap();

        // Check ID preserved
        assert_eq!(resp[0], 0xAB);
        assert_eq!(resp[1], 0xCD);

        // Check RCODE = 3 (NXDOMAIN)
        let flags = u16::from_be_bytes([resp[2], resp[3]]);
        assert_eq!(flags & 0xF, 3);

        // ANCOUNT = 0
        let ancount = u16::from_be_bytes([resp[6], resp[7]]);
        assert_eq!(ancount, 0);
    }

    #[test]
    fn test_build_empty_response() {
        let mut query = vec![0x00, 0x01];
        query.extend_from_slice(&0x0100u16.to_be_bytes());
        query.extend_from_slice(&1u16.to_be_bytes());
        query.extend_from_slice(&0u16.to_be_bytes());
        query.extend_from_slice(&0u16.to_be_bytes());
        query.extend_from_slice(&0u16.to_be_bytes());
        query.extend_from_slice(&encode_dns_name("test.ztlp"));
        query.extend_from_slice(&QTYPE_AAAA.to_be_bytes());
        query.extend_from_slice(&QCLASS_IN.to_be_bytes());

        let resp = build_empty_response(&query).unwrap();

        // ANCOUNT = 0
        let ancount = u16::from_be_bytes([resp[6], resp[7]]);
        assert_eq!(ancount, 0);

        // RCODE = 0 (no error)
        let flags = u16::from_be_bytes([resp[2], resp[3]]);
        assert_eq!(flags & 0xF, 0);
    }

    #[test]
    fn test_roundtrip_name_encoding() {
        let names = vec![
            "a.ztlp",
            "server.corp.ztlp",
            "deep.nested.sub.domain.ztlp",
            "x.internal.techrockstars.com",
        ];

        for name in names {
            let encoded = encode_dns_name(name);
            let (decoded, consumed) = parse_dns_name(&encoded).unwrap();
            assert_eq!(decoded, name, "roundtrip failed for '{}'", name);
            assert_eq!(consumed, encoded.len());
        }
    }
}
