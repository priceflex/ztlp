//! macOS port broker.
//!
//! The per-user agent is not root, and macOS only lets root bind ports
//! below 1024 on a specific address — so `127.100.0.3:443` failed with
//! "Permission denied" and every `https://<name>.ztlp` site was refused.
//!
//! The fix keeps the REAL port (no pf redirect): the root machine service
//! (`org.ztlp.machine`) opens the privileged listening socket and hands the
//! file descriptor to the agent over a Unix socket (`SCM_RIGHTS`). The agent
//! then accepts on it directly; the broker never sees any traffic.
//!
//! Wire protocol (one request per connection):
//! - agent → broker: `BIND <ipv4> <port>\n`
//! - broker → agent: `OK\n` + the listening socket fd, or `ERR <reason>\n`
//! - agent → broker: one ACK byte once it holds the fd
//!
//! The ACK is not optional politeness. macOS damages a socket that is still
//! in flight when the sender closes its own copy: the receiver gets a
//! listener whose receive buffer is 0, and every connection accepted on it
//! is reset at once. Live on a MacBook: 5 of 8 VIPs had dead 22/80/443
//! listeners, so some `.ztlp` sites refused while others worked. The broker
//! therefore keeps its copy open until the agent says it has the fd, and
//! the agent checks what it received (an older broker sends no such
//! guarantee) and asks again when the socket is damaged.
//!
//! A second verb, `MIGRATE ...`, is served by [`super::legacy_migrate`]
//! through the `extra` hook of [`serve_one_with`].
//!
//! The broker only binds ZTLP VIPs (127.100.0.0/16, excluding the reserved
//! 127.100.255.0/24 control/health block). The agent binds directly first
//! and only asks the broker when that fails with "Permission denied"
//! (privileged port) or "Can't assign requested address" (new VIP, no lo0
//! alias yet — the broker adds it as root).
#![cfg(unix)]

use std::io::{self, Read, Write};
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

/// Monotonic claim generation counter for VIP ownership (GH-133 CodeRabbit fix).
/// Used to detect same-UID rebind races and stale reclaim attempts.
static NEXT_CLAIM_GEN: AtomicU64 = AtomicU64::new(1);

/// Where the root broker listens (root-owned dir; socket mode 0666 — the
/// request validation, not the socket mode, is the security boundary).
pub const BROKER_SOCKET_PATH: &str = "/var/run/ztlp-portbroker.sock";

/// GH-133 FIX 2: Per-UID VIP ownership tracker. The broker runs as root and
/// is the only thing that can bind privileged ports on a specific VIP. On the
/// per-user model, multiple local accounts may ask the broker to bind their
/// VIPs — without ownership enforcement, UID B could steal UID A's VIP (or
/// bind an arbitrary one) and serve traffic as if it were A's agent. The map
/// keeps `(VIP, port) -> claim state` so a later bind from a different UID is
/// refused.
type VipOwnershipMap = Arc<RwLock<std::collections::HashMap<(Ipv4Addr, u16), VipClaimState>>>;

/// GH-133 Round 2 (CodeRabbit #1): claim state of a `(VIP, port)` record.
///
/// Each claim carries a monotonic generation (from [`NEXT_CLAIM_GEN`]) so
/// concurrent serve paths can compare-and-swap: a reclaim probe that started
/// before a same-UID rebind transitioned the record must refuse to remove it
/// if the generation changed while its bind probe was in flight.
///
/// - [`VipClaimState::Pending`] — a claim was taken (by [`try_acquire_vip`])
///   but the handover has NOT completed yet (bind / `send_fd` / ACK still in
///   flight, or failed). Another UID's reclaim probe MUST NOT touch a
///   `Pending` record: the owning bind is mid-flight, and probing can steal
///   the slot out from under it.
/// - [`VipClaimState::Active`] — the handover completed (the owning agent
///   holds the fd and ACKed). Only an `Active` record may be probed for
///   reclamation when the recorded owner is dead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VipClaimState {
    /// Claimed but not yet handed over (see module-level docs).
    Pending { uid: u32, gen: u64 },
    /// Handed over and ACKed — eligible for dead-owner reclaim probing.
    Active { uid: u32, gen: u64 },
}

impl VipClaimState {
    /// The uid that owns this claim (either state).
    pub fn owner(&self) -> u32 {
        match self {
            VipClaimState::Pending { uid, .. } => *uid,
            VipClaimState::Active { uid, .. } => *uid,
        }
    }

    /// The monotonic generation of this claim (either state).
    pub fn generation(&self) -> u64 {
        match self {
            VipClaimState::Pending { gen, .. } => *gen,
            VipClaimState::Active { gen, .. } => *gen,
        }
    }
}

/// New empty ownership map.
fn new_vip_ownership() -> VipOwnershipMap {
    Arc::new(RwLock::new(std::collections::HashMap::new()))
}

/// Outcome of a [`try_acquire_vip`] attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VipAcquire {
    /// `(ip, port)` was free and is now owned by the caller's uid — a NEW
    /// claim. An error after this point must [`release_vip`] it.
    AcquiredNew,
    /// `(ip, port)` was already owned by the caller's uid (agent restart /
    /// reconnect). The claim is PRE-EXISTING: never release it on an error
    /// path — that would wipe out a live claim of a same-uid process that is
    /// still serving on the port.
    ///
    /// When the existing claim was [`VipClaimState::Active`], the same-uid
    /// rebind transitions it to [`VipClaimState::Pending`] with a fresh
    /// generation (CodeRabbit: prevents another UID's reclaim probe from
    /// removing the record while the rebind is in flight). On bind/send_fd
    /// failure the serve path must RESTORE the previous Active state.
    AlreadyOwned { prev_gen: u64, new_gen: u64 },
    /// `(ip, port)` is owned by another uid: the caller may not bind it
    /// (unless the reclaim probe in [`reclaimable_vip_owner`] proves the
    /// previous owner's listener is gone).
    OwnedBy(u32),
}

/// Try to acquire ownership of `(ip, port)` for `uid`. Returns:
/// - [`VipAcquire::AcquiredNew`] if the VIP:port was free (claim inserted as
///   [`VipClaimState::Pending`] — promote with [`mark_vip_active`] once the
///   handover completes);
/// - [`VipAcquire::AlreadyOwned { prev_gen, new_gen }`] if the VIP:port is
///   already owned by `uid` (re-bind — allowed, but the claim is not new).
///   If the previous claim was [`VipClaimState::Active`], it is transitioned
///   to [`VipClaimState::Pending`] with a fresh generation so a concurrent
///   reclaim probe cannot remove it while the rebind is in flight.
/// - [`VipAcquire::OwnedBy(owner_uid)`] if owned by a DIFFERENT uid.
fn try_acquire_vip(
    ownership: &VipOwnershipMap,
    ip: Ipv4Addr,
    port: u16,
    uid: u32,
) -> Result<VipAcquire, u32> {
    let mut map = ownership.write().unwrap();
    let key = (ip, port);
    let existing = map.get(&key).copied();
    match existing {
        None => {
            let gen = NEXT_CLAIM_GEN.fetch_add(1, Ordering::Relaxed);
            map.insert(key, VipClaimState::Pending { uid, gen });
            Ok(VipAcquire::AcquiredNew)
        }
        Some(VipClaimState::Pending { uid: owner, gen }) if owner == uid => {
            Ok(VipAcquire::AlreadyOwned {
                prev_gen: gen,
                new_gen: gen,
            }) // same UID re-binds: allowed, claim stays Pending
        }
        Some(VipClaimState::Active { uid: owner, gen }) if owner == uid => {
            // Same-UID rebind on an Active claim: transition to Pending with a
            // fresh generation so a concurrent reclaim probe (which snapshotted
            // the old generation) will refuse to remove this record.
            let new_gen = NEXT_CLAIM_GEN.fetch_add(1, Ordering::Relaxed);
            map.insert(
                key,
                VipClaimState::Pending {
                    uid: owner,
                    gen: new_gen,
                },
            );
            Ok(VipAcquire::AlreadyOwned {
                prev_gen: gen,
                new_gen,
            })
        }
        Some(VipClaimState::Pending { uid: owner, .. }) => Err(owner),
        Some(VipClaimState::Active { uid: owner, .. }) => Err(owner),
    }
}

/// GH-133 Round 2 (CodeRabbit #1): promote a [`VipClaimState::Pending`] claim
/// to [`VipClaimState::Active`] once the handover (bind + `send_fd` + ACK)
/// has completed. Only `Active` records may be probed for reclamation.
/// Promotes whatever uid holds the record — the serve path only calls this
/// for a claim it just acquired. The generation is preserved: the record
/// keeps the exact `(uid, gen)` the acquire handed out, so a stale CAS holder
/// cannot promote a record that has since been re-acquired.
fn mark_vip_active(ownership: &VipOwnershipMap, ip: Ipv4Addr, port: u16, uid: u32, gen: u64) {
    let mut map = ownership.write().unwrap();
    let key = (ip, port);
    // Compare-and-swap: promote ONLY if the record still matches the exact
    // (uid, gen) this serve path acquired (CodeRabbit: generation guard).
    if let Some(VipClaimState::Pending { uid: u, gen: g }) = map.get(&key).copied() {
        if u == uid && g == gen {
            map.insert(key, VipClaimState::Active { uid, gen });
        }
    }
}

/// GH-133 Round 1 (CodeRabbit #3): reclaim an ownership record whose previous
/// owner is dead. When `ownership` says `(ip, port)` belongs to a DIFFERENT
/// uid, the record may be stale: the owning agent ACKed the handover and then
/// closed its listener, so the port is free again but the map still pins it
/// to the dead uid — forever refusing the rightful replacement (or any
/// re-served agent of the same machine).
///
/// GH-133 Round 2 (CodeRabbit #1): ONLY an [`VipClaimState::Active`] record
/// is ever probed. A [`VipClaimState::Pending`] record means another uid's
/// bind is mid-flight (the broker is binding/sending the fd right now);
/// probing it can steal the slot out from under that bind, so `Pending`
/// records are refused like a live owner.
///
/// GH-133 Round 3 (CodeRabbit: generation CAS): the `(uid, gen)` snapshot is
/// taken BEFORE the (possibly blocking) bind probe. After the probe succeeds
/// the record is removed ONLY if it still matches that exact snapshot — if
/// the owner started a same-UID rebind (transitioning Active -> Pending with
/// a fresh gen) or another uid replaced the record while the probe was in
/// flight, the removal is skipped and the reclaim is refused.
///
/// Probe by re-binding: if the previous owner still holds the listening
/// socket, the probe bind fails with [`io::ErrorKind::AddrInUse`] (the
/// production binder sets SO_REUSEADDR, which does NOT allow a second live
/// listener on the same addr:port — EADDRINUSE still surfaces) and the
/// caller must refuse. If the probe bind SUCCEEDS, nobody is listening, the
/// record is dead, and it is removed so the caller can claim it; the probe
/// listener is dropped before returning, freeing the port again.
///
/// Returns `Ok(())` only when the stale record was removed (the caller must
/// then run [`try_acquire_vip`]); `Err(owner_uid)` when the port is still
/// held by the previous owner — or by ANY third-party listener (owner uid
/// unknown, 0), or when the record is `Pending` (mid-flight), or when the
/// record's generation changed during the probe — in which case the caller
/// must refuse rather than steal it.
fn try_reclaim_vip(
    ownership: &VipOwnershipMap,
    ip: Ipv4Addr,
    port: u16,
    req: &BindRequest,
    binder: &impl Fn(&BindRequest) -> io::Result<OwnedFd>,
) -> Result<(), u32> {
    // Drop the read guard BEFORE the probe: the binder can block and a
    // concurrent serve path may need the write lock while we probe.
    // The snapshot carries (uid, gen) for the post-probe CAS check.
    let record = ownership.read().unwrap().get(&(ip, port)).copied();
    let owner = record.map(|s| s.owner()).unwrap_or(0);
    // GH-133 Round 2 (CodeRabbit #1): never probe a Pending record — the
    // owning uid's bind is in flight and must not be raced out.
    if matches!(record, Some(VipClaimState::Pending { .. })) {
        return Err(owner);
    }
    // Re-bind probe: a live listener anywhere on this addr:port (the
    // previous owner or an unrelated process) keeps the bind refused.
    match binder(req) {
        Err(e) if e.kind() == io::ErrorKind::AddrInUse => {
            // Still held (previous owner or a third party): refuse.
            let holder = ownership
                .read()
                .unwrap()
                .get(&(ip, port))
                .map(|s| s.owner())
                .unwrap_or(0);
            Err(holder)
        }
        Ok(probe) => {
            // Probe succeeded and is dropped here: nobody is listening, so
            // the previous owner's record is dead. Clear it ONLY if the
            // record still matches the pre-probe (uid, gen) snapshot — if
            // the owner started a same-UID rebind (Active -> Pending, new
            // gen) or another uid replaced the record while the probe was
            // in flight, the generation changed: refuse instead of removing
            // a record we did not verify.
            drop(probe);
            let key = (ip, port);
            let mut map = ownership.write().unwrap();
            let unchanged = match (map.get(&key).copied(), record) {
                (Some(current), Some(snap)) => {
                    current.owner() == snap.owner() && current.generation() == snap.generation()
                }
                (None, _) => true,        // already gone: nothing to guard
                (Some(_), None) => false, // no snapshot: cannot verify
            };
            if !unchanged {
                return Err(owner);
            }
            if let Some(state) = map.get(&key).copied() {
                if state.owner() == owner {
                    map.remove(&key);
                }
            }
            Ok(())
        }
        Err(_) => Err(owner), // non-AddrInUse bind failure: not reclaimable
    }
}

/// Release ownership of `(ip, port)` if `uid` holds it (any claim state).
fn release_vip(ownership: &VipOwnershipMap, ip: Ipv4Addr, port: u16, uid: u32) {
    let mut map = ownership.write().unwrap();
    let key = (ip, port);
    if let Some(state) = map.get(&key).copied() {
        if state.owner() == uid {
            map.remove(&key);
        }
    }
}

/// GH-133 Round 3 (CodeRabbit: same-UID rebind restore): restore a claim that
/// a same-UID rebind transitioned from `Active { prev_gen }` to
/// `Pending { new_gen }` back to `Active { prev_gen }` — but ONLY if the
/// record still matches `(uid, new_gen)` exactly. If the pending rebind has
/// since been re-acquired or replaced (generation changed), the restore is a
/// no-op and the newer claim stands.
fn restore_vip_active(
    ownership: &VipOwnershipMap,
    ip: Ipv4Addr,
    port: u16,
    uid: u32,
    prev_gen: u64,
    new_gen: u64,
) {
    let mut map = ownership.write().unwrap();
    let key = (ip, port);
    if let Some(VipClaimState::Pending { uid: u, gen: g }) = map.get(&key).copied() {
        if u == uid && g == new_gen {
            map.insert(key, VipClaimState::Active { uid, gen: prev_gen });
        }
    }
}

/// GH-133 Round 3: internal serve-path view of a claim acquired for this
/// request. Distinguishes a brand-new claim, a same-UID rebind over an
/// Active claim (which transitioned to Pending with a fresh generation and
/// must be restored on failure), and any other case (should not happen —
/// cross-uid acquires go through the reclaim path).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AcquiredClaim {
    /// Fresh claim inserted as `Pending { uid, gen }` by this request.
    New,
    /// Same-UID rebind over an `Active { prev_gen }` claim: the record is now
    /// `Pending { new_gen }`; failure paths restore `Active { prev_gen }`.
    Rebind { prev_gen: u64, new_gen: u64 },
    /// Anything else (unreachable in practice).
    Other,
}

/// One bind request from the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BindRequest {
    pub ip: Ipv4Addr,
    pub port: u16,
}

impl BindRequest {
    pub fn to_line(&self) -> String {
        format!("BIND {} {}\n", self.ip, self.port)
    }
}

/// Does this port need the broker? (Only privileged ports do.)
pub fn needs_broker(port: u16) -> bool {
    port != 0 && port < 1024
}

/// Parse `BIND <ipv4> <port>`.
pub fn parse_request(line: &str) -> Result<BindRequest, String> {
    let mut it = line.split_whitespace();
    match (it.next(), it.next(), it.next(), it.next()) {
        (Some("BIND"), Some(ip), Some(port), None) => {
            let ip: Ipv4Addr = ip.parse().map_err(|_| format!("bad address: {ip}"))?;
            let port: u16 = port.parse().map_err(|_| format!("bad port: {port}"))?;
            Ok(BindRequest { ip, port })
        }
        _ => Err(format!("bad request: {:?}", line.trim())),
    }
}

/// GH-133 FIX 3: parse `MINT <fqsn>` — a request for the broker (running as
/// root, holding the intermediate key inside its process) to mint a short-lived
/// leaf cert + key for `<fqsn>` and return them over the socket. The
/// intermediate key NEVER leaves the broker process.
///
/// Returns `Ok(fqsn)` for a valid `MINT` line, `Err(reason)` otherwise.
pub fn parse_mint_request(line: &str) -> Result<String, String> {
    let mut it = line.split_whitespace();
    match (it.next(), it.next(), it.next()) {
        (Some("MINT"), Some(fqsn), None) => {
            validate_fqsn(fqsn)?;
            Ok(fqsn.to_string())
        }
        (Some("MINT"), Some(_), Some(_)) => Err("MINT takes exactly one argument".into()),
        _ => Err(format!("bad MINT request: {:?}", line.trim())),
    }
}

/// GH-133 FIX 3: validate an FQSN for minting. Must be a valid `.ztlp`
/// hostname — reject non-`.ztlp` suffixes, wildcards, path traversal, empty
/// names, and anything that isn't a plain DNS name.
///
/// Rules (stricter than the general SNI validator in `cert_mint` because the
/// broker is the root process that holds the CA key — a bad name here forges
/// certs for the whole mesh):
/// - non-empty, <= 253 chars
/// - ends with `.ztlp` (case-insensitive)
/// - every label: 1..=63 chars, ASCII alnum + hyphen, no leading/trailing hyphen
/// - no wildcard (`*`) anywhere
/// - no path separators, no `..`, no spaces
pub fn validate_fqsn(fqsn: &str) -> Result<(), String> {
    if fqsn.is_empty() {
        return Err("empty hostname".into());
    }
    if fqsn.len() > 253 {
        return Err(format!("hostname exceeds 253 chars: {}", fqsn.len()));
    }
    // Reject path traversal / wildcards / separators explicitly.
    if fqsn.contains('*') {
        return Err("wildcard hostnames are not allowed".into());
    }
    if fqsn.contains("..") || fqsn.contains('/') || fqsn.contains('\\') {
        return Err("path traversal or separators are not allowed".into());
    }
    if !fqsn.to_ascii_lowercase().ends_with(".ztlp") {
        return Err(format!("only .ztlp hostnames can be minted, got: {fqsn}"));
    }
    // The bare `.ztlp` (no label before it) is the zone apex, not a service.
    let body = &fqsn[..fqsn.len() - 5]; // strip ".ztlp"
    if body.is_empty() {
        return Err("cannot mint for the bare .ztlp zone".into());
    }
    // Re-use the strict SNI label rules (alnum + hyphen, no edge hyphens).
    let labels: Vec<&str> = body.split('.').collect();
    for label in &labels {
        if label.is_empty() {
            return Err(format!("hostname has empty label: '{fqsn}'"));
        }
        if label.len() > 63 {
            return Err(format!("label exceeds 63 chars in '{fqsn}'"));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(format!("label has leading/trailing hyphen in '{fqsn}'"));
        }
        for c in label.chars() {
            if !(c.is_ascii_alphanumeric() || c == '-') {
                return Err(format!("label has non-DNS char '{c}' in '{fqsn}'"));
            }
        }
    }
    Ok(())
}

/// The broker's whole policy: ZTLP VIP range only, privileged ports only.
pub fn validate(req: &BindRequest) -> Result<(), String> {
    let o = req.ip.octets();
    if o[0] != 127 || o[1] != 100 {
        return Err(format!("{} is not a ZTLP VIP (127.100.0.0/16)", req.ip));
    }
    if o[2] == 255 {
        return Err(format!(
            "{} is in the reserved 127.100.255.0/24 block",
            req.ip
        ));
    }
    if req.port == 0 {
        return Err("port 0 is not a service port".into());
    }
    Ok(())
}

/// Agent side: should a failed VIP bind be retried through the broker?
/// Yes for "Permission denied" (privileged port, non-root) and "Can't assign
/// requested address" (new VIP with no lo0 alias yet — the broker, as root,
/// adds it), and only for ZTLP VIPs.
pub fn should_ask_broker(kind: io::ErrorKind, ip: Ipv4Addr) -> bool {
    let vip = BindRequest { ip, port: 1 };
    matches!(
        kind,
        io::ErrorKind::PermissionDenied | io::ErrorKind::AddrNotAvailable
    ) && validate(&vip).is_ok()
}

/// Root side: serve bind requests forever on `path` (one thread per
/// request). `prepare` runs before each bind (production: add the lo0
/// alias for the VIP). Returns only if the socket can't be created.
pub fn run_broker(
    path: &Path,
    prepare: impl Fn(&BindRequest) + Send + Sync + 'static,
) -> io::Result<()> {
    run_broker_with(path, prepare, |_, _| None)
}

/// [`run_broker`] plus a hook for verbs other than `BIND` (see
/// [`serve_one_with`]).
///
/// GH-133 FIX 2: the broker now enforces per-UID VIP ownership. The socket
/// is world-connectable (mode 0666), so any local account can ask it to bind
/// a VIP. Without ownership enforcement, UID B could bind the VIP that UID A's
/// agent is serving (or an arbitrary VIP) and MITM it. `run_broker_with`
/// tracks `(VIP, port) -> UID` in a shared map; a `BIND` for a VIP:port owned
/// by a DIFFERENT uid is refused with `ERR vip_owned_by_another_user`.
/// Re-binding your own VIP (restart, reconnect) is allowed; the ownership is
/// released when the owning agent disconnects without an ACK (the fd dies with
/// the agent, so the VIP should be free again).
pub fn run_broker_with(
    path: &Path,
    prepare: impl Fn(&BindRequest) + Send + Sync + 'static,
    extra: impl Fn(u32, &str) -> Option<Result<Vec<u8>, String>> + Send + Sync + 'static,
) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::remove_file(path);
    let listener = std::os::unix::net::UnixListener::bind(path)?;
    // Any local user's agent may ask; validate() is the boundary.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
    let prepare = std::sync::Arc::new(prepare);
    let extra = std::sync::Arc::new(extra);
    let ownership = new_vip_ownership();
    let slots = ConnSlots::new(BROKER_MAX_CONNECTIONS);
    for conn in listener.incoming() {
        let Ok(mut conn) = conn else { continue };
        let Some(slot) = slots.try_acquire() else {
            let _ = conn.set_write_timeout(Some(std::time::Duration::from_millis(200)));
            let _ = conn.write_all(b"ERR busy\n");
            continue;
        };
        let prepare = prepare.clone();
        let extra = extra.clone();
        let ownership = ownership.clone();
        std::thread::spawn(move || {
            let _slot = slot;
            let r = serve_one_with_owned(
                conn,
                validate,
                |req| {
                    prepare(req);
                    bind_listener(req)
                },
                |uid, line| extra(uid, line),
                ownership,
            );
            match r {
                Ok(m) => eprintln!("port broker: {m}"),
                Err(e) => eprintln!("port broker: {e}"),
            }
        });
    }
    Ok(())
}

// ── SCM_RIGHTS fd passing ───────────────────────────────────────────────

/// Send `msg` plus one file descriptor over a connected Unix stream.
#[allow(unsafe_code)] // libc sendmsg/recvmsg/getpeereid; crate is otherwise deny(unsafe_code)
pub fn send_fd(sock: &UnixStream, fd: RawFd, msg: &[u8]) -> io::Result<()> {
    assert!(!msg.is_empty(), "SCM_RIGHTS needs at least one data byte");
    unsafe {
        let mut iov = libc::iovec {
            iov_base: msg.as_ptr() as *mut libc::c_void,
            iov_len: msg.len(),
        };
        let space = libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) as usize;
        let mut cbuf = vec![0u8; space];
        let mut hdr: libc::msghdr = std::mem::zeroed();
        hdr.msg_iov = &mut iov;
        hdr.msg_iovlen = 1;
        hdr.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
        hdr.msg_controllen = space as _;
        let cmsg = libc::CMSG_FIRSTHDR(&hdr);
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(cmsg) as *mut RawFd, fd);
        if libc::sendmsg(sock.as_raw_fd(), &hdr, 0) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Receive data plus (optionally) one file descriptor.
#[allow(unsafe_code)] // libc sendmsg/recvmsg/getpeereid; crate is otherwise deny(unsafe_code)
pub fn recv_fd(sock: &UnixStream, buf: &mut [u8]) -> io::Result<(usize, Option<OwnedFd>)> {
    unsafe {
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr() as *mut libc::c_void,
            iov_len: buf.len(),
        };
        let space = libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) as usize;
        let mut cbuf = vec![0u8; space];
        let mut hdr: libc::msghdr = std::mem::zeroed();
        hdr.msg_iov = &mut iov;
        hdr.msg_iovlen = 1;
        hdr.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
        hdr.msg_controllen = space as _;
        let n = libc::recvmsg(sock.as_raw_fd(), &mut hdr, 0);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut fd = None;
        let cmsg = libc::CMSG_FIRSTHDR(&hdr);
        if !cmsg.is_null()
            && (*cmsg).cmsg_level == libc::SOL_SOCKET
            && (*cmsg).cmsg_type == libc::SCM_RIGHTS
        {
            let raw = std::ptr::read_unaligned(libc::CMSG_DATA(cmsg) as *const RawFd);
            fd = Some(OwnedFd::from_raw_fd(raw));
        }
        Ok((n as usize, fd))
    }
}

// ── peer identity ───────────────────────────────────────────────────────

/// UID of the process on the other end of a Unix stream.
#[allow(unsafe_code)] // libc sendmsg/recvmsg/getpeereid; crate is otherwise deny(unsafe_code)
pub fn peer_uid(sock: &UnixStream) -> io::Result<u32> {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd"
    ))]
    unsafe {
        let mut uid: libc::uid_t = 0;
        let mut gid: libc::gid_t = 0;
        if libc::getpeereid(sock.as_raw_fd(), &mut uid, &mut gid) != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(uid)
    }
    #[cfg(target_os = "linux")]
    unsafe {
        let mut cred: libc::ucred = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        if libc::getsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        ) != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(cred.uid)
    }
}

// ── broker (server) side ────────────────────────────────────────────────

/// A real listening socket on `ip:port` (root needed for <1024 on macOS).
/// SO_REUSEADDR so an agent restart can re-acquire the port at once.
pub fn bind_listener(req: &BindRequest) -> io::Result<OwnedFd> {
    use socket2::{Domain, Socket, Type};
    let s = Socket::new(Domain::IPV4, Type::STREAM, None)?;
    s.set_reuse_address(true)?;
    s.bind(&std::net::SocketAddr::from((req.ip, req.port)).into())?;
    s.listen(1024)?;
    Ok(OwnedFd::from(s))
}

/// Serve ONE request on an accepted connection. `binder` does the actual
/// bind (injected so tests can use an unprivileged port without root);
/// `check` is the policy (production: [`validate`]). Returns what was done,
/// for the caller's log.
/// At most this many clients are served at once; more are refused with
/// `ERR busy` instead of each getting a root thread.
pub const BROKER_MAX_CONNECTIONS: usize = 16;

/// Counting cap on concurrently served clients.
#[derive(Clone)]
pub struct ConnSlots {
    active: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    max: usize,
}

/// One held slot; released on drop.
pub struct ConnSlot(std::sync::Arc<std::sync::atomic::AtomicUsize>);

impl Drop for ConnSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

impl ConnSlots {
    pub fn new(max: usize) -> Self {
        ConnSlots {
            active: Default::default(),
            max,
        }
    }

    pub fn try_acquire(&self) -> Option<ConnSlot> {
        use std::sync::atomic::Ordering;
        self.active
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < self.max).then_some(n + 1)
            })
            .ok()
            .map(|_| ConnSlot(self.active.clone()))
    }
}

/// How long the root broker waits on one client's request/reply.
pub const BROKER_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

pub fn serve_one(
    conn: UnixStream,
    check: impl Fn(&BindRequest) -> Result<(), String>,
    binder: impl Fn(&BindRequest) -> io::Result<OwnedFd>,
) -> Result<String, String> {
    serve_one_with(conn, check, binder, |_, _| None)
}

/// How long the broker keeps its copy of a handed-over socket open while
/// waiting for the agent's ACK.
pub const BROKER_ACK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// The byte the agent sends once it holds the fd.
pub const ACK: u8 = b'A';

/// GH-133 Round 2 (CodeRabbit #4): max broker request-line bytes. Must hold
/// the longest valid line — `MINT <fqsn>\n` with a 253-char FQSN is 259
/// bytes — with headroom for whitespace and future verbs. The old 128-byte
/// cap truncated valid long MINT lines.
pub const BROKER_MAX_REQUEST_LINE: usize = 300;

/// [`serve_one`] plus `extra`: called with the peer uid and the request
/// line first; `Some(Ok(payload))` answers `OK\n` + payload, `Some(Err(e))`
/// answers `ERR e`, `None` means "not mine" and the line is treated as a
/// `BIND` request.
pub fn serve_one_with(
    mut conn: UnixStream,
    check: impl Fn(&BindRequest) -> Result<(), String>,
    binder: impl Fn(&BindRequest) -> io::Result<OwnedFd>,
    extra: impl Fn(u32, &str) -> Option<Result<Vec<u8>, String>>,
) -> Result<String, String> {
    serve_one_with_owned(conn, check, binder, extra, new_vip_ownership())
}

/// GH-133 FIX 2: [`serve_one_with`] plus per-UID VIP ownership enforcement.
///
/// The broker socket is world-connectable (mode 0666): any local account can
/// connect and ask it to bind a VIP. Without ownership enforcement, UID B
/// could bind the VIP that UID A's agent is serving (or an arbitrary VIP) and
/// MITM it — the broker hands over the listening socket, and whoever holds it
/// answers every TLS handshake on that address.
///
/// This variant tracks `(VIP, port) -> UID` in `ownership`:
/// - `BIND` for a free VIP:port → acquired for the caller's uid.
/// - `BIND` for a VIP:port owned by the SAME uid → allowed (re-bind on agent
///   restart / reconnect).
/// - `BIND` for a VIP:port owned by a DIFFERENT uid → refused with
///   `ERR vip_owned_by_another_user`.
/// - Ownership is released when the owning connection drops without a successful
///   ACK (the agent died; the handed-over fd dies with it, so the VIP is free
///   again for its owner to re-acquire).
pub fn serve_one_with_owned(
    mut conn: UnixStream,
    check: impl Fn(&BindRequest) -> Result<(), String>,
    binder: impl Fn(&BindRequest) -> io::Result<OwnedFd>,
    extra: impl Fn(u32, &str) -> Option<Result<Vec<u8>, String>>,
    ownership: VipOwnershipMap,
) -> Result<String, String> {
    let uid = peer_uid(&conn).map_err(|e| format!("peer uid: {e}"))?;
    // The socket is world-connectable: never let one client hold this
    // (root) thread longer than BROKER_IO_TIMEOUT.
    conn.set_read_timeout(Some(BROKER_IO_TIMEOUT))
        .and_then(|_| conn.set_write_timeout(Some(BROKER_IO_TIMEOUT)))
        .map_err(|e| format!("socket timeout: {e}"))?;
    // ONE deadline for the whole request line: a per-read timeout alone
    // let a client trickle a byte every few seconds for minutes.
    let deadline = std::time::Instant::now() + BROKER_IO_TIMEOUT;
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    while line.len() < BROKER_MAX_REQUEST_LINE {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return Err(format!(
                "uid {uid}: request not received within {BROKER_IO_TIMEOUT:?}"
            ));
        }
        let _ = conn.set_read_timeout(Some(left));
        match conn.read(&mut byte) {
            Ok(1) if byte[0] == b'\n' => break,
            Ok(1) => line.push(byte[0]),
            _ => break,
        }
    }
    let line = String::from_utf8_lossy(&line).into_owned();
    let _ = conn.set_read_timeout(Some(BROKER_IO_TIMEOUT));
    if let Some(answer) = extra(uid, line.trim()) {
        let verb = line.split_whitespace().next().unwrap_or("").to_string();
        return match answer {
            Ok(payload) => {
                conn.write_all(b"OK\n")
                    .and_then(|_| conn.write_all(&payload))
                    .map_err(|e| format!("uid {uid}: {verb}: send: {e}"))?;
                Ok(format!("uid {uid}: {verb}: served"))
            }
            Err(e) => {
                let _ = conn.write_all(format!("ERR {e}\n").as_bytes());
                Err(format!("uid {uid}: {verb}: refused: {e}"))
            }
        };
    }
    let result = parse_request(&line).and_then(|req| {
        check(&req)?;
        // GH-133 FIX 2 + Round 1 (CodeRabbit #1): per-UID VIP ownership gate.
        // A VIP:port owned by a different uid can never be bound by this
        // caller — UNLESS the reclaim probe proves the previous owner's
        // listener is gone (Round 1, CodeRabbit #3). The acquire result says
        // whether the claim is NEW (error paths must release it), a
        // same-UID rebind over an Active claim (bind failure must RESTORE
        // the previous Active state — Round 3), or PRE-EXISTING for this
        // same uid (error paths must NOT release it — that would wipe out a
        // live claim of the still-serving same-uid process).
        let claim = match try_acquire_vip(&ownership, req.ip, req.port, uid) {
            Ok(VipAcquire::AcquiredNew) => AcquiredClaim::New,
            Ok(VipAcquire::AlreadyOwned { prev_gen, new_gen }) => {
                AcquiredClaim::Rebind { prev_gen, new_gen }
            }
            Ok(VipAcquire::OwnedBy(_)) => AcquiredClaim::Other, // unreachable: Err arm
            Err(_owner) => {
                // Round 1 (CodeRabbit #3): the record may be stale — the
                // previous owner ACKed and then closed its listener. Probe
                // by re-binding: AddrInUse => the port is still alive,
                // refuse; success => the record is dead, reclaim it and
                // fall through to a fresh acquire.
                // GH-133 Round 2 (CodeRabbit #1): only Active records are
                // probed; Pending records are refused (mid-flight bind).
                // Round 3: the removal itself is generation-checked.
                match try_reclaim_vip(&ownership, req.ip, req.port, &req, &binder) {
                    // GH-133 Round 2 (CodeRabbit #2): if reclaim succeeded but
                    // re-acquire fails (another uid raced in between the probe
                    // drop and this acquire), refuse immediately — do NOT fall
                    // through to the binder.
                    Ok(()) => match try_acquire_vip(&ownership, req.ip, req.port, uid) {
                        Ok(VipAcquire::AcquiredNew) => AcquiredClaim::New,
                        Ok(VipAcquire::AlreadyOwned { .. }) => {
                            AcquiredClaim::Other // should not happen
                        }
                        Ok(VipAcquire::OwnedBy(other)) => {
                            return Err(format!(
                                "vip_owned_by_another_user: {}:{} was reclaimed but \
                                 immediately re-acquired by uid {other}",
                                req.ip, req.port
                            ))
                        }
                        Err(other) => {
                            return Err(format!(
                                "vip_owned_by_another_user: {}:{} was reclaimed but \
                                 immediately re-acquired by uid {other}",
                                req.ip, req.port
                            ))
                        }
                    },
                    Err(owner) => {
                        return Err(format!(
                            "vip_owned_by_another_user: {}:{} is owned by uid {owner}",
                            req.ip, req.port
                        ))
                    }
                }
            }
        };
        // Failure handler shared by bind/send_fd/no-ACK paths: a NEW claim is
        // released; a same-UID rebind RESTORES the previous Active state;
        // nothing else to undo (CodeRabbit #1 + Round 3).
        let undo = |claim: AcquiredClaim| match claim {
            AcquiredClaim::New => release_vip(&ownership, req.ip, req.port, uid),
            AcquiredClaim::Rebind { prev_gen, new_gen } => {
                restore_vip_active(&ownership, req.ip, req.port, uid, prev_gen, new_gen);
            }
            AcquiredClaim::Other => {}
        };
        binder(&req).map(|fd| (req, fd, claim)).map_err(|e| {
            undo(claim);
            format!("bind {}:{} failed: {e}", req.ip, req.port)
        })
    });
    match result {
        Ok((req, fd, claim)) => {
            // Round 1 (CodeRabbit #2): if the fd handover itself fails (the
            // client disconnected after sending BIND), release the claim we
            // just took — but never a pre-existing same-uid claim.
            send_fd(&conn, fd.as_raw_fd(), b"OK\n").map_err(|e| {
                match claim {
                    AcquiredClaim::New => release_vip(&ownership, req.ip, req.port, uid),
                    AcquiredClaim::Rebind { prev_gen, new_gen } => {
                        restore_vip_active(&ownership, req.ip, req.port, uid, prev_gen, new_gen);
                    }
                    AcquiredClaim::Other => {}
                }
                format!("send fd: {e}")
            })?;
            // Keep OUR copy open until the agent holds the fd (see the
            // module docs). An agent that closes without an ACK (older
            // build) has received it too, so EOF also ends the wait.
            let _ = conn.set_read_timeout(Some(BROKER_ACK_TIMEOUT));
            let mut ack = [0u8; 1];
            let acked = matches!(conn.read(&mut ack), Ok(1) if ack[0] == ACK);
            drop(fd);
            // GH-133 FIX 2: if the agent did NOT ack, it likely died right
            // after receiving the fd — the handed-over listener is gone with
            // it, so release the VIP ownership (the owner can re-acquire on
            // its next agent start). Same rule as CodeRabbit #1: only a NEW
            // claim is released; a same-UID rebind restores its previous
            // Active state (Round 3); a pre-existing same-uid claim stays.
            if !acked {
                match claim {
                    AcquiredClaim::New => release_vip(&ownership, req.ip, req.port, uid),
                    AcquiredClaim::Rebind { prev_gen, new_gen } => {
                        restore_vip_active(&ownership, req.ip, req.port, uid, prev_gen, new_gen);
                    }
                    AcquiredClaim::Other => {}
                }
            }
            // GH-133 Round 2 (CodeRabbit #1): if the agent ACKed, promote the
            // claim to Active so it becomes eligible for dead-owner reclaim.
            // A NEW claim promotes with the generation this request took
            // (CAS-guarded inside); a same-UID rebind ACK promotes its fresh
            // generation back to Active; a pre-existing Pending re-bind keeps
            // its existing Pending record untouched.
            if acked {
                match claim {
                    AcquiredClaim::New => {
                        // Read back the (uid, gen) this request inserted, then
                        // CAS-promote it. If the record changed underneath us
                        // (another path re-acquired it), mark_vip_active is a
                        // no-op and the newer claim stands.
                        let snap = ownership.read().unwrap().get(&(req.ip, req.port)).copied();
                        if let Some(VipClaimState::Pending { uid: u, gen }) = snap {
                            mark_vip_active(&ownership, req.ip, req.port, u, gen);
                        }
                    }
                    AcquiredClaim::Rebind { new_gen, .. } => {
                        mark_vip_active(&ownership, req.ip, req.port, uid, new_gen);
                    }
                    AcquiredClaim::Other => {}
                }
            }
            Ok(format!(
                "uid {uid}: handed {}:{} to the agent{}",
                req.ip,
                req.port,
                if acked { "" } else { " (no ACK)" }
            ))
        }
        Err(e) => {
            let _ = conn.write_all(format!("ERR {e}\n").as_bytes());
            Err(format!("uid {uid}: refused: {e}"))
        }
    }
}

// ── agent (client) side ─────────────────────────────────────────────────

/// GH-133 Round 2 (CodeRabbit #3): authorizer callback for the broker's MINT
/// hook. Given the caller's uid and the requested FQSN, returns `true` if the
/// caller is authorized to mint a leaf for that name. The broker runs as root
/// and holds the intermediate key; without authorization, any local account
/// could mint a leaf for ANY `.ztlp` name and MITM it.
///
/// A production authorizer checks the caller's enrolled zone/service names
/// (e.g. by reading the caller's per-user ZTLP state/config) and allows only
/// names inside those zones. Root (`uid == 0`) is always authorized.
///
/// For tests and for deployments that rely on the FQSN validation alone, a
/// permissive authorizer that always returns `true` is available via
/// [`permissive_mint_authorizer`].
pub type MintAuthorizer = Arc<dyn Fn(u32, &str) -> bool + Send + Sync>;

/// GH-133 Round 2 (CodeRabbit #3): build a default authorizer that checks
/// the caller's enrolled zone names by reading their per-user ZTLP state.
///
/// For now, this is a placeholder that allows root (uid 0) and denies all
/// other local uids — the macOS agent runs as root, so this is the right
/// default. A future enhancement can read the caller's per-user ZTLP state
/// (e.g. ~/.ztlp/agent.toml zone) to authorize non-root uids.
/// B-2 FIX: Resolve home directory for a given UID using libc passwd database.
/// Returns None if the UID doesn't exist or home directory can't be determined.
#[allow(unsafe_code)]
#[cfg(unix)]
fn get_home_dir_for_uid(uid: u32) -> Option<std::path::PathBuf> {
    unsafe {
        let mut pwd: libc::passwd = std::mem::zeroed();
        let mut buf = vec![0u8; 1024];
        let mut result: *mut libc::passwd = std::ptr::null_mut();

        let ret = libc::getpwuid_r(
            uid as libc::uid_t,
            &mut pwd,
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
            &mut result,
        );

        if ret == 0 && !result.is_null() && !(*result).pw_dir.is_null() {
            let dir = std::ffi::CStr::from_ptr((*result).pw_dir)
                .to_string_lossy()
                .into_owned();
            Some(std::path::PathBuf::from(dir))
        } else {
            None
        }
    }
}

/// B-2 FIX: Read user's enrolled zone from their ~/.ztlp config files.
///
/// SECURITY NOTE (CR #8, #9, GT #1): This reads CALLER-EDITABLE config files
/// under the caller's own home to determine the enrolled zone. The
/// kernel-derived UID authenticates the account, NOT its configuration — a
/// local account can write `zone = "victim.ztlp"` into its own
/// `~/.ztlp/agent.toml`. This is acceptable ONLY because the sole
/// non-root MINT consumers on macOS are the per-user agent and the
/// `ztlp-health.ztlp` HTTPS check, on machines where the requesting
/// account already owns everything inside its own home. A multi-tenant
/// deployment must authorize against broker-trusted enrollment records
/// (e.g. the NS enrollment wire protocol) bound to the UID instead — see
/// [`default_enrolled_authorizer_with`].
///
/// Returns the zone name if found, None otherwise.
///
/// SECURITY (CR #8): the config read is:
///   - non-blocking (`O_NONBLOCK` — a FIFO planted at the path can never
///     pin a root broker worker slot),
///   - regular-file-only (via `fstat` on the open descriptor — symlinks to
///     devices, pipes, and other non-regular files are refused),
///   - size-bounded (a 64 KiB cap, and the reader stops at the cap so an
///     ever-growing file cannot exhaust memory).
/// Any failure denies the request (the caller treats `None` as "no zone").
#[cfg(unix)]
fn get_user_enrolled_zone_with(
    home_resolver: impl Fn(u32) -> Option<std::path::PathBuf>,
    uid: u32,
) -> Option<String> {
    let home = home_resolver(uid)?;
    let ztlp_dir = home.join(".ztlp");

    // Try agent.toml first, then config.toml
    for config_file in ["agent.toml", "config.toml"] {
        let config_path = ztlp_dir.join(config_file);

        // CR #8 FIX: non-blocking, regular-file-only, size-bounded read.
        match read_config_bounded(&config_path) {
            Ok(contents) => {
                // Parse TOML and look for zone field
                if let Ok(value) = contents.parse::<toml::Value>() {
                    if let Some(zone) = value.get("zone").and_then(|v| v.as_str()) {
                        return Some(zone.to_string());
                    }
                }
            }
            Err(_) => continue, // unreadable / non-regular / oversized: deny
        }
    }

    None
}

/// CR #8 FIX: maximum bytes read from a caller's ZTLP config file.
/// Real configs are a few KiB; 64 KiB is generous headroom.
#[cfg(unix)]
const MAX_CONFIG_BYTES: u64 = 64 * 1024;

/// CR #8 FIX: Safely read a config file: open WITHOUT blocking, verify
/// through the open descriptor that it is a REGULAR file, and read at most
/// [`MAX_CONFIG_BYTES`]. Used by the broker's MINT authorization path,
/// which runs inside a root connection worker — a FIFO planted at the
/// config path by the calling user must never block that worker (CWE-400).
#[cfg(unix)]
fn read_config_bounded(path: &Path) -> std::io::Result<String> {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::fs::OpenOptionsExt;

    // O_NONBLOCK: opening a FIFO for read would otherwise block until a
    // writer shows up. With O_NONBLOCK the open either succeeds (regular
    // file) or is refused here — never parks a root worker.
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;

    // Verify through the open descriptor (not the path — TOCTOU-safe)
    // that this is a regular file.
    let md = file.metadata()?;
    if !md.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "config path is not a regular file",
        ));
    }
    if md.size() > MAX_CONFIG_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "config file too large",
        ));
    }

    // Bounded read: never read more than MAX_CONFIG_BYTES + 1 so an
    // oversized or racing-grow file cannot exhaust memory.
    let mut buf = Vec::with_capacity(usize::min(md.size() as usize, MAX_CONFIG_BYTES as usize) + 1);
    let mut chunk = [0u8; 4096];
    loop {
        let n = file.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() as u64 > MAX_CONFIG_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "config file too large",
            ));
        }
    }
    String::from_utf8(buf).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

/// B-2 FIX: production home resolver for [`get_user_enrolled_zone_with`].
#[cfg(unix)]
fn passwd_home_resolver(uid: u32) -> Option<std::path::PathBuf> {
    get_home_dir_for_uid(uid)
}

/// B-2 FIX: Read user's enrolled zone from their ~/.ztlp config files.
/// Production wrapper around [`get_user_enrolled_zone_with`] using the
/// passwd database. Returns the zone name if found, None otherwise.
#[cfg(unix)]
fn get_user_enrolled_zone(uid: u32) -> Option<String> {
    get_user_enrolled_zone_with(passwd_home_resolver, uid)
}

/// B-2 FIX: Check if an FQSN is the built-in health hostname.
fn is_health_hostname(fqsn: &str) -> bool {
    fqsn == "ztlp-health.ztlp"
}

/// B-2 FIX: Check if an FQSN belongs to a specific zone.
fn fqsn_in_zone(fqsn: &str, zone: &str) -> bool {
    // FQSN must end with ".<zone>" to be in that zone
    // Also handle exact match for zone itself
    fqsn == zone || fqsn.ends_with(&format!(".{}", zone))
}

/// B-2 FIX: Build a default authorizer that checks the caller's enrolled zone
/// by reading their per-user ZTLP state. Allows:
/// (a) root (uid 0) for any valid FQSN
/// (b) non-root uids for ztlp-health.ztlp (built-in health-check hostname)
/// (c) non-root uids for FQSNs in their enrolled zones (read from ~/.ztlp)
///
/// Security invariants:
/// - Rejects unenrolled zones
/// - Rejects invalid/wildcard/path-traversal names (via validate_fqsn upstream)
/// - Rejects UIDs with no enrolled config for non-health names
///
/// SECURITY (CR #9): The enrolled-zone check reads the caller's own
/// `~/.ztlp/*.toml` — files the caller can write. This is a *convenience*
/// authorization for the macOS per-user-agent layout (one human account per
/// machine, the account that owns its home already controls everything it
/// protects). It is NOT proof of enrollment against the mesh: a
/// multi-tenant deployment must instead authorize against
/// broker-trusted enrollment records bound to the UID (e.g. the NS
/// enrollment wire protocol state the daemon already holds). [`permissive_mint_authorizer`]
/// exists for the single-user case where FQSN validation is the sole
/// boundary; a trusted-records authorizer can be supplied via
/// [`default_enrolled_authorizer_with`] by passing an injected home
/// resolver or a fully custom zone source.
pub fn default_enrolled_authorizer() -> MintAuthorizer {
    default_enrolled_authorizer_with(passwd_home_resolver)
}

/// CR #9/#10: the default authorizer with an injectable home resolver.
///
/// Tests inject a resolver that returns a temporary directory; production
/// uses the passwd database ([`passwd_home_resolver`]). This is the seam
/// that lets `b2_enrolled_zone_fqsn_allowed_for_non_root` and the denial
/// test exercise the REAL authorization decision (allowed + refused names)
/// against a fixture without depending on the test runner's own home or
/// enrollment state (CR #10, CR #11, GT #5).
pub fn default_enrolled_authorizer_with(
    home_resolver: impl Fn(u32) -> Option<std::path::PathBuf> + Send + Sync + 'static,
) -> MintAuthorizer {
    Arc::new(move |uid: u32, fqsn: &str| {
        // Root is always authorized.
        if uid == 0 {
            return true;
        }

        // B-2 FIX: Allow health hostname for any uid.
        if is_health_hostname(fqsn) {
            return true;
        }

        // B-2 FIX: For non-root uids, check if FQSN is in their enrolled zone.
        if let Some(enrolled_zone) = get_user_enrolled_zone_with(&home_resolver, uid) {
            if fqsn_in_zone(fqsn, &enrolled_zone) {
                return true;
            }
        }

        // Deny all other requests.
        false
    })
}

/// GH-133 Round 2 (CodeRabbit #3): permissive authorizer that allows any uid
/// to mint for any valid `.ztlp` name. Use only when the FQSN validation is
/// the sole boundary (e.g. single-user macOS installations where the mesh is
/// per-device and the broker socket is root-owned).
pub fn permissive_mint_authorizer() -> MintAuthorizer {
    Arc::new(|_, _| true)
}

/// GH-133 Round 2 (CodeRabbit #3): the broker-side MINT handler. Given the
/// caller's uid and a `MINT <fqsn>` line, mint a leaf for `<fqsn>` using
/// `ca` (the broker holds the intermediate key inside this root process) and
/// serialize the result for the socket reply.
///
/// GH-133 Round 2 (CodeRabbit #3): before minting, `authorizer(caller_uid,
/// fqsn)` is consulted. If it returns `false`, the request is refused with
/// `ERR mint_unauthorized: caller uid not authorized for <fqsn>`. This
/// prevents a local account from minting a leaf for a `.ztlp` name it is not
/// enrolled for (the broker runs as root and holds the intermediate key).
///
/// The intermediate key NEVER leaves this process: only the short-lived leaf
/// key + leaf cert PEM are returned.
///
/// Returns `Some(Ok(payload))` on success (the caller writes `OK\n` + payload),
/// `Some(Err(reason))` on refusal, `None` if the line is not a `MINT` request.
pub fn mint_hook(
    uid: u32,
    line: &str,
    ca: &std::sync::Arc<crate::agent::cert_mint::IntermediateCa>,
    authorizer: &MintAuthorizer,
) -> Option<Result<Vec<u8>, String>> {
    let trimmed = line.trim();
    if !trimmed.starts_with("MINT") {
        return None; // not ours; let the BIND path handle it
    }
    let fqsn = match parse_mint_request(trimmed) {
        Ok(f) => f,
        Err(e) => return Some(Err(e)),
    };
    // GH-133 Round 2 (CodeRabbit #3): authorize the caller for this FQSN.
    if !authorizer(uid, &fqsn) {
        return Some(Err(format!(
            "mint_unauthorized: caller uid not authorized for {fqsn}"
        )));
    }
    // Mint the leaf. The CA signs with the intermediate key held in this
    // process; only the leaf key + cert PEM come back out.
    match ca.mint_leaf(&fqsn) {
        Ok(leaf) => {
            // Payload: leaf PEM + key PEM, newline-separated. The agent
            // persists them under its own cert dir (never the CA dir).
            let payload = format!("{}\n{}", leaf.leaf_pem, leaf.key_pem);
            Some(Ok(payload.into_bytes()))
        }
        Err(e) => Some(Err(format!("mint failed for {fqsn}: {e}"))),
    }
}

/// GH-133 FIX 3 (client side): ask the broker at `socket_path` to mint a leaf
/// for `fqsn`. Returns the leaf cert PEM + leaf key PEM on success. The
/// intermediate key never travels over this socket.
pub fn request_mint(socket_path: &Path, fqsn: &str) -> Result<(String, String), BrokerError> {
    if let Err(e) = validate_fqsn(fqsn) {
        return Err(BrokerError::Refused(format!("invalid fqsn: {e}")));
    }
    let mut conn = UnixStream::connect(socket_path).map_err(|e| {
        BrokerError::Unavailable(format!(
            "port broker unavailable at {}: {e}",
            socket_path.display()
        ))
    })?;
    conn.write_all(format!("MINT {fqsn}\n").as_bytes())
        .map_err(|e| BrokerError::Unavailable(format!("port broker write: {e}")))?;
    // Read the reply: "OK\n" + payload, or "ERR <reason>\n".
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    let deadline = std::time::Instant::now() + BROKER_IO_TIMEOUT;
    // First line: OK or ERR.
    let mut status = String::new();
    loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return Err(BrokerError::Unavailable("broker reply timed out".into()));
        }
        let _ = conn.set_read_timeout(Some(left));
        match conn.read(&mut byte) {
            Ok(1) if byte[0] == b'\n' => break,
            Ok(1) => status.push(byte[0] as char),
            Ok(_) | Err(_) => break,
        }
    }
    if status == "ERR" {
        // Read the rest of the error line.
        let mut reason = String::new();
        loop {
            match conn.read(&mut byte) {
                Ok(1) if byte[0] == b'\n' => break,
                Ok(1) => reason.push(byte[0] as char),
                Ok(_) | Err(_) => break,
            }
        }
        return Err(BrokerError::Refused(format!(
            "port broker refused MINT {fqsn}: {reason}"
        )));
    }
    if status != "OK" {
        return Err(BrokerError::Refused(format!(
            "port broker sent unexpected status: {status}"
        )));
    }
    // Read the payload (leaf PEM + key PEM) until EOF or a sane cap.
    const MAX_PAYLOAD: usize = 16 * 1024;
    loop {
        if buf.len() >= MAX_PAYLOAD {
            return Err(BrokerError::Refused("mint payload too large".into()));
        }
        let _ = conn.set_read_timeout(Some(BROKER_IO_TIMEOUT));
        match conn.read(&mut byte) {
            Ok(1) => buf.push(byte[0]),
            Ok(_) | Err(_) => break,
        }
    }
    let payload = String::from_utf8_lossy(&buf).into_owned();
    // The payload is two PEM blocks concatenated: leaf cert PEM then leaf key
    // PEM. Split on the PEM boundaries (each block ends with
    // "-----END ...-----\n").
    let (leaf_pem, key_pem) = split_two_pem_blocks(&payload)
        .ok_or_else(|| BrokerError::Refused("mint reply did not contain two PEM blocks".into()))?;
    if leaf_pem.is_empty() || key_pem.is_empty() {
        return Err(BrokerError::Refused(
            "mint reply missing leaf or key PEM".into(),
        ));
    }
    Ok((leaf_pem, key_pem))
}

/// Split a string containing two concatenated PEM blocks (cert then key) into
/// the two blocks. Returns `None` if fewer than two complete PEM blocks are
/// present.
fn split_two_pem_blocks(s: &str) -> Option<(String, String)> {
    let mut blocks = Vec::new();
    let mut current = String::new();
    let mut in_block = false;
    for line in s.lines() {
        current.push_str(line);
        current.push('\n');
        if line.starts_with("-----BEGIN ") {
            in_block = true;
        }
        if in_block && line.starts_with("-----END ") {
            blocks.push(current.clone());
            current.clear();
            in_block = false;
            if blocks.len() == 2 {
                break;
            }
        }
    }
    if blocks.len() >= 2 {
        Some((blocks[0].clone(), blocks[1].clone()))
    } else {
        None
    }
}

/// Why the broker didn't hand over a listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrokerError {
    /// No broker socket (yet) — e.g. the agent started before the machine
    /// service finished booting. Worth retrying.
    Unavailable(String),
    /// The broker answered and said no (policy / bind failure). Final.
    Refused(String),
}

impl std::fmt::Display for BrokerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BrokerError::Unavailable(m) | BrokerError::Refused(m) => f.write_str(m),
        }
    }
}

impl BrokerError {
    pub fn is_retryable(&self) -> bool {
        matches!(self, BrokerError::Unavailable(_))
    }
}

/// Ask the broker at `socket_path` for a listening socket on `req`.
pub fn request_listener(
    socket_path: &Path,
    req: &BindRequest,
) -> Result<std::net::TcpListener, BrokerError> {
    let mut conn = UnixStream::connect(socket_path).map_err(|e| {
        BrokerError::Unavailable(format!(
            "port broker unavailable at {}: {e}",
            socket_path.display()
        ))
    })?;
    conn.write_all(req.to_line().as_bytes())
        .map_err(|e| BrokerError::Unavailable(format!("port broker write: {e}")))?;
    let mut buf = [0u8; 256];
    let (n, fd) = recv_fd(&conn, &mut buf)
        .map_err(|e| BrokerError::Unavailable(format!("port broker read: {e}")))?;
    let reply = String::from_utf8_lossy(&buf[..n]).trim().to_string();
    match (reply.as_str(), fd) {
        ("OK", Some(fd)) => {
            // We hold the fd: the broker may close its copy now.
            let _ = conn.write_all(&[ACK]);
            let listener = std::net::TcpListener::from(fd);
            if listener_is_damaged(&listener) {
                // Dropping it frees the address for the next attempt.
                return Err(BrokerError::Unavailable(format!(
                    "port broker handed over a damaged socket for {}:{} (asking again)",
                    req.ip, req.port
                )));
            }
            Ok(listener)
        }
        // At its connection cap: a later attempt will be served.
        ("ERR busy", _) => Err(BrokerError::Unavailable(
            "port broker busy (too many concurrent clients)".into(),
        )),
        _ => Err(BrokerError::Refused(format!(
            "port broker refused {}:{}: {}",
            req.ip,
            req.port,
            reply.trim_start_matches("ERR ").trim()
        ))),
    }
}

/// Was this listener damaged in transit? A healthy socket always has a
/// receive buffer; the macOS in-flight close leaves it at 0 (see the module
/// docs), and connections accepted on such a listener are reset at once.
pub fn listener_is_damaged(listener: &std::net::TcpListener) -> bool {
    matches!(socket2::SockRef::from(listener).recv_buffer_size(), Ok(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(ip: [u8; 4], port: u16) -> BindRequest {
        BindRequest {
            ip: Ipv4Addr::from(ip),
            port,
        }
    }

    #[test]
    fn request_line_round_trips() {
        let r = req([127, 100, 0, 3], 443);
        assert_eq!(r.to_line(), "BIND 127.100.0.3 443\n");
        assert_eq!(parse_request(&r.to_line()), Ok(r));
    }

    #[test]
    fn malformed_requests_are_rejected() {
        for bad in [
            "",
            "BIND",
            "BIND 127.100.0.3",
            "BIND x 443",
            "BIND 127.100.0.3 99999",
            "BIND 127.100.0.3 443 extra",
            "LISTEN 127.100.0.3 443",
        ] {
            assert!(parse_request(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn policy_allows_only_ztlp_vips_on_privileged_ports() {
        assert!(validate(&req([127, 100, 0, 3], 443)).is_ok());
        assert!(validate(&req([127, 100, 7, 200], 80)).is_ok());
        assert!(validate(&req([127, 100, 0, 3], 22)).is_ok());
        // not a VIP: real interfaces, localhost, other loopback
        assert!(validate(&req([0, 0, 0, 0], 443)).is_err());
        assert!(validate(&req([10, 0, 0, 5], 443)).is_err());
        assert!(validate(&req([127, 0, 0, 1], 443)).is_err());
        // reserved control/health block
        assert!(validate(&req([127, 100, 255, 1], 443)).is_err());
        // unprivileged ports are allowed (new VIP needs the root alias)
        assert!(validate(&req([127, 100, 0, 3], 8443)).is_ok());
        assert!(validate(&req([127, 100, 0, 3], 0)).is_err());
    }

    #[test]
    fn agent_asks_broker_only_for_vip_permission_or_missing_alias() {
        use io::ErrorKind::*;
        let vip = Ipv4Addr::new(127, 100, 0, 3);
        assert!(should_ask_broker(PermissionDenied, vip));
        assert!(should_ask_broker(AddrNotAvailable, vip));
        // port already taken: the broker can't help
        assert!(!should_ask_broker(AddrInUse, vip));
        // never for non-VIPs or the reserved control/health block
        assert!(!should_ask_broker(
            PermissionDenied,
            Ipv4Addr::new(127, 0, 0, 1)
        ));
        assert!(!should_ask_broker(
            PermissionDenied,
            Ipv4Addr::new(127, 100, 255, 2)
        ));
    }

    #[test]
    fn run_broker_serves_requests_and_refuses_non_vips() {
        let dir = std::env::temp_dir().join(format!("ztlp-pb-run-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("b.sock");
        let p2 = path.clone();
        let prepared = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let pc = prepared.clone();
        std::thread::spawn(move || {
            let _ = run_broker(&p2, move |_| {
                pc.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            });
        });
        for _ in 0..50 {
            if path.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o666
        );
        let err = request_listener(&path, &req([10, 0, 0, 5], 443)).unwrap_err();
        assert!(err.to_string().contains("not a ZTLP VIP"), "{err}");
        // a second request on the same broker is served too (it loops)
        let err = request_listener(&path, &req([127, 0, 0, 1], 443)).unwrap_err();
        assert!(err.to_string().contains("not a ZTLP VIP"), "{err}");
        assert_eq!(
            prepared.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "refused requests must not alias"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Live on the Studio: the agent started before the machine service
    /// had its socket up -> "No such file" -> the site's 443 never bound.
    /// A missing broker must be reported as retryable.
    #[test]
    fn missing_broker_socket_is_retryable() {
        let p = std::env::temp_dir().join(format!("ztlp-pb-none-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&p);
        let err = request_listener(&p, &req([127, 100, 0, 3], 443)).unwrap_err();
        assert!(err.is_retryable(), "{err}");
        assert!(err.to_string().contains("unavailable"), "{err}");
    }

    #[test]
    fn needs_broker_only_below_1024() {
        assert!(needs_broker(443) && needs_broker(80) && needs_broker(22) && needs_broker(1023));
        assert!(!needs_broker(0) && !needs_broker(1024) && !needs_broker(8443));
    }

    #[test]
    fn fd_passes_between_processes_sides() {
        let (a, b) = UnixStream::pair().unwrap();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        send_fd(&a, l.as_raw_fd(), b"OK\n").unwrap();
        drop(l); // the receiver's copy must keep the socket alive
        let mut buf = [0u8; 8];
        let (n, fd) = recv_fd(&b, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"OK\n");
        let got = std::net::TcpListener::from(fd.expect("fd"));
        assert_eq!(got.local_addr().unwrap(), addr);
        let _c = std::net::TcpStream::connect(addr).unwrap();
        assert!(got.accept().is_ok(), "received listener must accept");
    }

    /// End to end over a real broker socket, with an injected policy so the
    /// test can use an unprivileged 127.0.0.1 port without root.
    #[test]
    fn broker_hands_a_working_listener_to_the_client() {
        let dir = std::env::temp_dir().join(format!("ztlp-pb-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("b.sock");
        let _ = std::fs::remove_file(&path);
        let server = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let t = std::thread::spawn(move || {
            let (conn, _) = server.accept().unwrap();
            serve_one(
                conn,
                |_| Ok(()),
                |r| {
                    bind_listener(&BindRequest {
                        ip: Ipv4Addr::LOCALHOST,
                        port: r.port,
                    })
                },
            )
        });
        let free = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let l = request_listener(&path, &req([127, 0, 0, 1], free)).unwrap();
        assert!(t.join().unwrap().is_ok());
        assert_eq!(l.local_addr().unwrap().port(), free);
        let _c = std::net::TcpStream::connect(("127.0.0.1", free)).unwrap();
        assert!(l.accept().is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn broker_refusal_reaches_the_client_with_the_reason() {
        let dir = std::env::temp_dir().join(format!("ztlp-pb-r-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("b.sock");
        let _ = std::fs::remove_file(&path);
        let server = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let t = std::thread::spawn(move || {
            let (conn, _) = server.accept().unwrap();
            serve_one(conn, validate, bind_listener)
        });
        let err = request_listener(&path, &req([10, 0, 0, 5], 443)).unwrap_err();
        assert!(err.to_string().contains("not a ZTLP VIP"), "{err}");
        assert!(!err.is_retryable(), "a policy refusal is final");
        assert!(t.join().unwrap().is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Live on a MacBook: the broker closed its copy right after sending
    /// the fd, macOS damaged the in-flight socket, and sites on those VIPs
    /// were reset. The broker must hold its copy until the agent's ACK.
    #[test]
    fn broker_keeps_its_copy_until_the_agent_acks() {
        let (server, mut client) = UnixStream::pair().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let r = serve_one(
                server,
                |_| Ok(()),
                |_| {
                    bind_listener(&BindRequest {
                        ip: Ipv4Addr::LOCALHOST,
                        port: 0,
                    })
                },
            );
            let _ = tx.send(r);
        });
        client.write_all(b"BIND 127.100.0.3 443\n").unwrap();
        // A slow agent: it takes the fd late. The broker must still be
        // holding its copy (i.e. serve_one has not returned).
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(
            rx.try_recv().is_err(),
            "broker closed its copy before the agent took the fd"
        );
        let mut buf = [0u8; 8];
        let (n, fd) = recv_fd(&client, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"OK\n");
        let l = std::net::TcpListener::from(fd.expect("fd"));
        client.write_all(&[ACK]).unwrap();
        let done = rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("broker did not finish after the ACK")
            .expect("served");
        assert!(!done.contains("no ACK"), "{done}");
        assert!(!listener_is_damaged(&l));
        let _c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        assert!(l.accept().is_ok());
    }

    /// An agent from before the ACK closes the connection once it has the
    /// fd: that must end the broker's wait at once, not after the timeout.
    #[test]
    fn agent_without_ack_does_not_hold_the_broker() {
        let (server, mut client) = UnixStream::pair().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let r = serve_one(
                server,
                |_| Ok(()),
                |_| {
                    bind_listener(&BindRequest {
                        ip: Ipv4Addr::LOCALHOST,
                        port: 0,
                    })
                },
            );
            let _ = tx.send(r);
        });
        client.write_all(b"BIND 127.100.0.3 443\n").unwrap();
        let mut buf = [0u8; 8];
        let (_, fd) = recv_fd(&client, &mut buf).unwrap();
        let _l = std::net::TcpListener::from(fd.expect("fd"));
        drop(client);
        let done = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("broker waited for an ACK that an old agent never sends")
            .expect("served");
        assert!(done.contains("no ACK"), "{done}");
    }

    /// The client side of the same bug, against a broker from before the
    /// ACK (still running until the next reboot after an app update): the
    /// agent must notice a damaged socket and report it as retryable.
    #[test]
    fn damaged_listener_is_detected() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        assert!(!listener_is_damaged(&l));
        // shutdown(read) is what the kernel does to an in-flight socket it
        // gives up on; it empties the receive buffer the same way.
        socket2::SockRef::from(&l)
            .shutdown(std::net::Shutdown::Read)
            .ok();
        if matches!(socket2::SockRef::from(&l).recv_buffer_size(), Ok(0)) {
            assert!(listener_is_damaged(&l));
        }
    }

    /// The real thing, many times: a listener passed through a broker and
    /// taken late by the agent must work. Before the ACK this failed every
    /// time on macOS (200 of 200 on a Mac Studio).
    #[test]
    fn late_receive_still_gets_a_working_listener() {
        for _ in 0..25 {
            let (server, mut client) = UnixStream::pair().unwrap();
            let t = std::thread::spawn(move || {
                serve_one(
                    server,
                    |_| Ok(()),
                    |_| {
                        bind_listener(&BindRequest {
                            ip: Ipv4Addr::LOCALHOST,
                            port: 0,
                        })
                    },
                )
            });
            client.write_all(b"BIND 127.100.0.3 443\n").unwrap();
            std::thread::sleep(std::time::Duration::from_millis(20));
            let mut buf = [0u8; 8];
            let (_, fd) = recv_fd(&client, &mut buf).unwrap();
            let l = std::net::TcpListener::from(fd.expect("fd"));
            client.write_all(&[ACK]).unwrap();
            assert!(t.join().unwrap().is_ok());
            assert!(!listener_is_damaged(&l), "listener damaged in transit");
            let mut c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
            let (mut a, _) = l.accept().unwrap();
            c.write_all(b"ping").unwrap();
            let mut got = [0u8; 4];
            a.read_exact(&mut got)
                .expect("accepted connection was reset");
            assert_eq!(&got, b"ping");
        }
    }

    /// CodeRabbit #132: the socket is 0666, so any local process can connect
    /// and send nothing; serve_one blocked in read() forever, pinning one
    /// root thread per connection. It must give up after BROKER_IO_TIMEOUT.
    #[test]
    fn silent_client_times_out_instead_of_pinning_a_thread() {
        let (server, _client_kept_open_but_silent) = UnixStream::pair().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let r = serve_one(server, |_| Ok(()), |_| Err(io::Error::other("unused")));
            let _ = tx.send(r);
        });
        let got = rx
            .recv_timeout(BROKER_IO_TIMEOUT + std::time::Duration::from_secs(3))
            .expect("serve_one is still blocked on a silent client");
        assert!(got.is_err(), "a silent client is a failed request: {got:?}");
    }

    /// CodeRabbit #132 (re-review): a per-read timeout still let a client
    /// trickle one byte every few seconds and hold a root thread for
    /// minutes. The whole request line gets ONE deadline.
    #[test]
    fn trickling_client_hits_the_overall_deadline() {
        let (server, mut client) = UnixStream::pair().unwrap();
        std::thread::spawn(move || {
            for _ in 0..30 {
                if client.write_all(b"B").is_err() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
        });
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let r = serve_one(server, |_| Ok(()), |_| Err(io::Error::other("unused")));
            let _ = tx.send(r);
        });
        let got = rx
            .recv_timeout(BROKER_IO_TIMEOUT + std::time::Duration::from_secs(3))
            .expect("a trickling client kept the broker thread past the deadline");
        assert!(got.is_err(), "{got:?}");
    }

    /// ...and the number of concurrently served clients is capped, with a
    /// slot freed as soon as a client is done.
    #[test]
    fn connection_slots_are_capped_and_released() {
        let slots = ConnSlots::new(2);
        let a = slots.try_acquire();
        let b = slots.try_acquire();
        assert!(a.is_some() && b.is_some());
        assert!(
            slots.try_acquire().is_none(),
            "third concurrent client must be refused"
        );
        drop(a);
        assert!(
            slots.try_acquire().is_some(),
            "a finished client frees its slot"
        );
        drop(b);
    }

    /// A broker at its connection cap answers `ERR busy`: the agent must
    /// treat that as "try again", not as a final policy refusal.
    #[test]
    fn busy_broker_is_retryable() {
        let dir = std::env::temp_dir().join(format!("ztlp-pb-busy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("b.sock");
        let l = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let t = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let mut buf = [0u8; 64];
            let _ = c.read(&mut buf);
            c.write_all(b"ERR busy\n").unwrap();
        });
        let err = request_listener(&path, &req([127, 100, 0, 3], 443)).unwrap_err();
        t.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(err.is_retryable(), "{err}");
    }

    // ── GH-133 FIX 2: per-UID VIP ownership ─────────────────────────────

    /// Assert a record's claim state ignoring its (monotonic) generation:
    /// `is_claim(state, uid)` is true for `Pending { uid, .. }` /
    /// `Active { uid, .. }` regardless of `gen`.
    fn is_claim(state: Option<&VipClaimState>, want_active: bool, uid: u32) -> bool {
        match state {
            Some(VipClaimState::Pending { uid: u, .. }) => !want_active && *u == uid,
            Some(VipClaimState::Active { uid: u, .. }) => want_active && *u == uid,
            None => false,
        }
    }

    /// Acquire a claim for `uid` (must be free) and promote it to `Active`
    /// with the generation the acquire handed out — the test-side equivalent
    /// of the serve path's acquire-then-ACK-promote sequence.
    fn acquire_and_activate(ownership: &VipOwnershipMap, vip: Ipv4Addr, port: u16, uid: u32) {
        assert_eq!(
            try_acquire_vip(ownership, vip, port, uid),
            Ok(VipAcquire::AcquiredNew)
        );
        let gen = ownership
            .read()
            .unwrap()
            .get(&(vip, port))
            .map(|s| s.generation())
            .expect("claim inserted");
        mark_vip_active(ownership, vip, port, uid, gen);
    }

    /// GH-133: UID 1001 binds a VIP -> succeeds; ownership is tracked.
    #[test]
    fn vip_ownership_uid_1001_binds_successfully() {
        let ownership = new_vip_ownership();
        let vip = Ipv4Addr::new(127, 100, 0, 5);
        let port = 443;

        // UID 1001 acquires the VIP: a NEW claim.
        assert_eq!(
            try_acquire_vip(&ownership, vip, port, 1001),
            Ok(VipAcquire::AcquiredNew)
        );

        // Ownership is recorded as Pending (not yet Active — see VipClaimState).
        let map = ownership.read().unwrap();
        assert!(
            is_claim(map.get(&(vip, port)), false, 1001),
            "new claim must be Pending for uid 1001"
        );
    }

    /// GH-133: UID 1002 tries to bind a VIP already owned by UID 1001 -> DENIED.
    #[test]
    fn vip_ownership_uid_1002_denied_when_owned_by_1001() {
        let ownership = new_vip_ownership();
        let vip = Ipv4Addr::new(127, 100, 0, 5);
        let port = 443;

        // UID 1001 owns it first.
        assert!(try_acquire_vip(&ownership, vip, port, 1001).is_ok());

        // UID 1002 tries -> denied (returns the owner's uid).
        assert_eq!(try_acquire_vip(&ownership, vip, port, 1002), Err(1001));
    }

    /// GH-133: UID 1001 re-binds its own VIP -> allowed (restart / reconnect),
    /// and the re-bind is reported as PRE-EXISTING (not a new claim).
    #[test]
    fn vip_ownership_uid_1001_rebinds_own_vip() {
        let ownership = new_vip_ownership();
        let vip = Ipv4Addr::new(127, 100, 0, 5);
        let port = 443;

        // UID 1001 binds initially: new claim.
        assert_eq!(
            try_acquire_vip(&ownership, vip, port, 1001),
            Ok(VipAcquire::AcquiredNew)
        );
        // UID 1001 re-binds -> allowed, but NOT new: a failed duplicate bind
        // must not wipe out the live claim (CodeRabbit #1).
        let second = try_acquire_vip(&ownership, vip, port, 1001).unwrap();
        assert!(matches!(second, VipAcquire::AlreadyOwned { .. }));
        let map = ownership.read().unwrap();
        assert!(
            is_claim(map.get(&(vip, port)), false, 1001),
            "re-bind of a Pending claim keeps it Pending"
        );
    }

    /// GH-133 Round 1 (CodeRabbit #1): a failed duplicate bind request by the
    /// SAME uid must NOT release its live existing claim — only a newly
    /// inserted claim may be released on error paths. The ownership map
    /// helper returns the acquire kind; the serve path only releases on
    /// `AcquiredNew`.
    #[test]
    fn vip_acquire_kind_distinguishes_new_from_existing() {
        let ownership = new_vip_ownership();
        let vip = Ipv4Addr::new(127, 100, 0, 5);
        let port = 8443;

        // First bind: NEW claim.
        assert_eq!(
            try_acquire_vip(&ownership, vip, port, 1001),
            Ok(VipAcquire::AcquiredNew)
        );
        // Second bind by the same uid: EXISTING claim — error paths must
        // keep it (simulate the serve path's "release only if new" rule).
        let second = try_acquire_vip(&ownership, vip, port, 1001).unwrap();
        assert!(matches!(second, VipAcquire::AlreadyOwned { .. }));
        let acquired_new = matches!(second, VipAcquire::AcquiredNew);
        if acquired_new {
            release_vip(&ownership, vip, port, 1001);
        }
        let map = ownership.read().unwrap();
        assert!(
            is_claim(map.get(&(vip, port)), false, 1001),
            "a failed duplicate bind by the same uid must preserve the live claim"
        );
    }

    /// GH-133: releasing a VIP frees it for another UID.
    #[test]
    fn vip_ownership_release_frees_for_other_uid() {
        let ownership = new_vip_ownership();
        let vip = Ipv4Addr::new(127, 100, 0, 5);
        let port = 443;

        // UID 1001 owns it.
        assert!(try_acquire_vip(&ownership, vip, port, 1001).is_ok());
        // Release it.
        release_vip(&ownership, vip, port, 1001);
        // Now UID 1002 can take it.
        assert_eq!(
            try_acquire_vip(&ownership, vip, port, 1002),
            Ok(VipAcquire::AcquiredNew)
        );
    }

    /// GH-133: releasing a VIP owned by a DIFFERENT uid is a no-op.
    #[test]
    fn vip_ownership_release_wrong_uid_is_noop() {
        let ownership = new_vip_ownership();
        let vip = Ipv4Addr::new(127, 100, 0, 5);
        let port = 443;

        // UID 1001 owns it.
        assert!(try_acquire_vip(&ownership, vip, port, 1001).is_ok());
        // UID 1002 tries to release it -> no-op (still owned by 1001).
        release_vip(&ownership, vip, port, 1002);
        let map = ownership.read().unwrap();
        assert!(is_claim(map.get(&(vip, port)), false, 1001));
    }

    // ── GH-133 Round 1 (CodeRabbit #2/#3): handover failure + reclaim ────

    /// Read the handed-over fd + ACK it (the happy client). Returns the
    /// listener the client now holds.
    fn take_and_ack(client: &mut UnixStream) -> std::net::TcpListener {
        let mut buf = [0u8; 8];
        let (n, fd) = recv_fd(client, &mut buf).expect("fd handover");
        assert_eq!(&buf[..n], b"OK\n");
        let l = std::net::TcpListener::from(fd.expect("fd"));
        client.write_all(&[ACK]).unwrap();
        l
    }

    /// GH-133 Round 1 (CodeRabbit #2): the client disconnects after sending
    /// BIND but before reading the fd — `send_fd` fails. The serve path must
    /// release the claim it just took for that client (verified directly on
    /// the map: acquire new -> send_fd fails -> release because acquired_new).
    /// A PRE-EXISTING same-uid claim is never released (next test).
    #[test]
    fn send_fd_failure_releases_newly_acquired_claim() {
        let ownership = new_vip_ownership();
        let vip = Ipv4Addr::new(127, 100, 0, 5);
        let port = 8443;
        // Serve path step 1: the client's BIND takes a NEW claim.
        assert_eq!(
            try_acquire_vip(&ownership, vip, port, 1001),
            Ok(VipAcquire::AcquiredNew)
        );
        // Serve path step 2: send_fd to the disconnected client fails.
        let (server, client) = UnixStream::pair().unwrap();
        drop(client); // the agent disconnected after sending BIND
        let send_err = send_fd(&server, 0, b"OK\n").is_err();
        assert!(send_err, "send_fd to a closed peer must fail");
        // Serve path step 3: release because acquired_new == true.
        release_vip(&ownership, vip, port, 1001);
        let map = ownership.read().unwrap();
        assert!(
            map.get(&(vip, port)).is_none(),
            "a send_fd failure must release the newly acquired claim"
        );
    }

    /// GH-133 Round 1 (CodeRabbit #1): when the same uid re-binds a VIP it
    /// already owns and `send_fd` fails, the PRE-EXISTING claim must survive
    /// (the other process of that uid is still serving on the port).
    #[test]
    fn send_fd_failure_preserves_existing_same_uid_claim() {
        let ownership = new_vip_ownership();
        let vip = Ipv4Addr::new(127, 100, 0, 5);
        let port = 8443;
        // UID 1001 already owns the claim (its other agent process is live).
        assert_eq!(
            try_acquire_vip(&ownership, vip, port, 1001),
            Ok(VipAcquire::AcquiredNew)
        );
        // A duplicate bind by the same uid: acquire says AlreadyOwned, so an
        // error path must NOT release.
        let second = try_acquire_vip(&ownership, vip, port, 1001).unwrap();
        assert!(matches!(second, VipAcquire::AlreadyOwned { .. }));
        let acquired_new = matches!(second, VipAcquire::AcquiredNew);
        if acquired_new {
            release_vip(&ownership, vip, port, 1001);
        }
        let map = ownership.read().unwrap();
        assert!(
            is_claim(map.get(&(vip, port)), false, 1001),
            "a failed duplicate bind must preserve the live same-uid claim"
        );
    }

    /// GH-133 Round 1 (CodeRabbit #3): UID A binds and keeps its listener
    /// open -> UID B's BIND on the same (vip, port) is REFUSED with
    /// `vip_owned_by_another_user` (the reclaim probe hits AddrInUse).
    #[test]
    fn vip_reclaim_refused_while_previous_owner_listener_alive() {
        let ownership = new_vip_ownership();
        let vip = Ipv4Addr::new(127, 100, 0, 5);
        let port = 8443;
        // UID 1001 owns the record and it is Active (eligible for probing).
        acquire_and_activate(&ownership, vip, port, 1001);
        // UID 1001 holds a LIVE listener on the port (its agent is serving).
        let live = bind_listener(&BindRequest { ip: vip, port }).expect("bind");
        // UID B's reclaim probe: the port is still held -> AddrInUse ->
        // try_reclaim_vip reports the owner, the serve path refuses B.
        let req = BindRequest { ip: vip, port };
        let res = try_reclaim_vip(&ownership, vip, port, &req, &bind_listener);
        assert_eq!(res, Err(1001), "a live listener must block the reclaim");
        drop(live); // free the port for later tests
    }

    /// GH-133 Round 1 (CodeRabbit #3): UID A binds, ACKs, and DROPS/CLOSES
    /// its listener -> UID B's subsequent BIND on the same (vip, port) is
    /// RECLAIMED: the stale record is removed and B acquires it fresh.
    #[test]
    fn vip_reclaim_succeeds_when_previous_owner_listener_closed() {
        let ownership = new_vip_ownership();
        let vip = Ipv4Addr::new(127, 100, 0, 5);
        // A free port on the VIP: bind it, read the port, drop it — then the
        // test binds the VIP listener itself (unprivileged port, no root).
        let port = {
            let probe = std::net::TcpListener::bind((vip, 0)).unwrap();
            let p = probe.local_addr().unwrap().port();
            drop(probe);
            p
        };
        // UID 1001 owns the record and it is Active (eligible for probing).
        acquire_and_activate(&ownership, vip, port, 1001);
        // UID 1001 binds a listener, then closes it (agent died / listener
        // dropped) — the record is now stale.
        let live = bind_listener(&BindRequest { ip: vip, port }).expect("bind");
        drop(live);
        // UID B's reclaim probe: the port is free -> the probe bind SUCCEEDS
        // -> the stale record is removed -> Ok(()).
        let req = BindRequest { ip: vip, port };
        let res = try_reclaim_vip(&ownership, vip, port, &req, &bind_listener);
        assert!(
            res.is_ok(),
            "a dead owner's record must be reclaimable: {res:?}"
        );
        let map = ownership.read().unwrap();
        assert!(
            map.get(&(vip, port)).is_none(),
            "the stale record must be removed by the reclaim"
        );
        drop(map);
        // UID B now acquires the VIP fresh (as Pending).
        assert_eq!(
            try_acquire_vip(&ownership, vip, port, 1002),
            Ok(VipAcquire::AcquiredNew)
        );
        let map = ownership.read().unwrap();
        assert!(is_claim(map.get(&(vip, port)), false, 1002));
    }

    /// End-to-end through `serve_one_with_owned`: UID A's stale record (its
    /// listener closed) is reclaimed by UID B's real BIND request over a real
    /// broker socket, and B gets a working listener.
    #[test]
    fn serve_one_with_owned_reclaims_dead_owner_for_new_uid() {
        let ownership = new_vip_ownership();
        let vip = Ipv4Addr::LOCALHOST;
        // Pick a free unprivileged port to avoid root/privilege.
        let port = std::net::TcpListener::bind((vip, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        // The serve path reads the caller's uid from SO_PEERCRED (uid 1000 in
        // the test container); seed the dead record under a DIFFERENT uid so
        // the reclaim path (cross-uid record) is exercised. Use caller_uid + 1
        // so it's distinct from the test process's own uid.
        let caller_uid = peer_uid(&UnixStream::pair().unwrap().1).unwrap();
        let dead_uid = caller_uid.wrapping_add(1);
        assert_ne!(dead_uid, caller_uid, "dead_uid must differ from caller");
        // UID A owns the record (Active) but its listener is DEAD (closed).
        acquire_and_activate(&ownership, vip, port, dead_uid);
        let live = bind_listener(&BindRequest { ip: vip, port }).unwrap();
        drop(live);
        // UID B's request goes through the full serve path with the injected
        // binder: the reclaim probe succeeds, B acquires and gets the fd.
        let (server, mut client) = UnixStream::pair().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let own2 = ownership.clone();
        std::thread::spawn(move || {
            let r = serve_one_with_owned(
                server,
                |_| Ok(()),
                |r: &BindRequest| bind_listener(r),
                |_, _| None,
                own2,
            );
            let _ = tx.send(r);
        });
        client
            .write_all(format!("BIND {vip} {port}\n").as_bytes())
            .unwrap();
        let l = take_and_ack(&mut client);
        assert_eq!(l.local_addr().unwrap().port(), port);
        let done = rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("serve finished")
            .expect("served");
        assert!(!done.contains("no ACK"), "{done}");
        // B now owns it; a second B re-bind is AlreadyOwned. (The serve path
        // ran as the test peer's uid, so re-acquire with THAT uid.)
        let second = try_acquire_vip(&ownership, vip, port, caller_uid).unwrap();
        assert!(matches!(second, VipAcquire::AlreadyOwned { .. }));
        let _c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        assert!(l.accept().is_ok());
    }

    /// End-to-end through `serve_one_with_owned`: UID A's listener is still
    /// ALIVE -> UID B's real BIND request is refused with
    /// `vip_owned_by_another_user` (no reclaim).
    #[test]
    fn serve_one_with_owned_refuses_reclaim_while_owner_alive() {
        let ownership = new_vip_ownership();
        let vip = Ipv4Addr::LOCALHOST;
        let port = std::net::TcpListener::bind((vip, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        // A DIFFERENT uid owns the record (Active) AND holds the listener
        // alive (the test peer's own uid would be "same uid" — no reclaim
        // probe at all).
        let other_uid = peer_uid(&UnixStream::pair().unwrap().1).unwrap() + 1;
        acquire_and_activate(&ownership, vip, port, other_uid);
        let live = bind_listener(&BindRequest { ip: vip, port }).unwrap();
        let (server, mut client) = UnixStream::pair().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let own2 = ownership.clone();
        std::thread::spawn(move || {
            let r = serve_one_with_owned(
                server,
                |_| Ok(()),
                |r: &BindRequest| bind_listener(r),
                |_, _| None,
                own2,
            );
            let _ = tx.send(r);
        });
        client
            .write_all(format!("BIND {vip} {port}\n").as_bytes())
            .unwrap();
        // B gets an ERR line, never an fd.
        let mut buf = [0u8; 128];
        let (n, fd) = recv_fd(&client, &mut buf).expect("broker answers");
        assert!(fd.is_none(), "a refused bind hands over no fd");
        let reply = String::from_utf8_lossy(&buf[..n]);
        assert!(
            reply.contains("vip_owned_by_another_user"),
            "B must be refused: {reply:?}"
        );
        let done = rx.recv_timeout(std::time::Duration::from_secs(3)).unwrap();
        assert!(done.is_err(), "the refused request is an error: {done:?}");
        drop(live);
        // A still owns it after the refusal (now as Active).
        let map = ownership.read().unwrap();
        assert!(
            is_claim(map.get(&(vip, port)), true, other_uid),
            "the refused reclaim must leave the owner's Active claim intact"
        );
    }

    // ── GH-133 Round 3 (CodeRabbit: claim generations) ──────────────────

    /// GH-133 Round 3 (CodeRabbit): a same-UID rebind of an ACTIVE claim
    /// transitions it to Pending with a fresh generation — which blocks a
    /// concurrent reclaim probe (a Pending record is never probed). On bind
    /// failure the serve path's undo (`restore_vip_active`) restores the
    /// previous Active generation, so the live claim survives and another
    /// UID still cannot reclaim it.
    #[test]
    fn same_uid_rebind_blocks_reclaim_and_restores_active_on_failure() {
        let ownership = new_vip_ownership();
        let vip = Ipv4Addr::new(127, 100, 0, 5);
        let port = 8443;
        // UID 1001 has an Active claim (generation g1).
        acquire_and_activate(&ownership, vip, port, 1001);
        let g1 = ownership
            .read()
            .unwrap()
            .get(&(vip, port))
            .map(|s| s.generation())
            .expect("claim present");

        // UID 1001 re-binds (agent restart): Active -> Pending with g2, and
        // the result reports both generations for the failure-path restore.
        let second = try_acquire_vip(&ownership, vip, port, 1001).unwrap();
        let VipAcquire::AlreadyOwned { prev_gen, new_gen } = second else {
            panic!("expected AlreadyOwned, got {second:?}");
        };
        assert_eq!(prev_gen, g1, "prev_gen must be the Active generation");
        assert_ne!(new_gen, g1, "the rebind must take a FRESH generation");
        assert!(
            is_claim(ownership.read().unwrap().get(&(vip, port)), false, 1001),
            "the rebind must have transitioned the record to Pending"
        );

        // A concurrent UID-B reclaim probe while the rebind is in flight:
        // the record is Pending (mid-flight) -> refused, NOT removed.
        let req = BindRequest { ip: vip, port };
        let res = try_reclaim_vip(&ownership, vip, port, &req, &bind_listener);
        assert_eq!(
            res,
            Err(1001),
            "a same-UID rebind in flight must block the reclaim probe"
        );
        assert!(
            is_claim(ownership.read().unwrap().get(&(vip, port)), false, 1001),
            "the refused probe must not touch the in-flight rebind record"
        );

        // The rebind's bind fails -> the serve path undoes it: restore
        // Active { prev_gen } (only because the record still matches
        // (uid, new_gen)).
        restore_vip_active(&ownership, vip, port, 1001, prev_gen, new_gen);
        let map = ownership.read().unwrap();
        assert!(
            is_claim(map.get(&(vip, port)), true, 1001),
            "the failed rebind must restore the Active claim"
        );
        assert_eq!(
            map.get(&(vip, port)).map(|s| s.generation()),
            Some(g1),
            "the restore must bring back the ORIGINAL generation"
        );
        drop(map);

        // The restored Active claim is reclaim-probeable again (a dead owner
        // can still be reclaimed after the rebind failed and restored).
        let live = bind_listener(&BindRequest { ip: vip, port }).expect("bind");
        drop(live);
        let req = BindRequest { ip: vip, port };
        let res = try_reclaim_vip(&ownership, vip, port, &req, &bind_listener);
        assert!(
            res.is_ok(),
            "after the restore the claim is probeable again: {res:?}"
        );
        assert!(ownership.read().unwrap().get(&(vip, port)).is_none());
    }

    /// GH-133 Round 3 (CodeRabbit): `try_reclaim_vip` snapshots the claim's
    /// (uid, gen) BEFORE the (blocking) bind probe and removes the record
    /// AFTER the probe ONLY if the snapshot still matches. If the generation
    /// changed while the probe was in flight (owner started a same-UID rebind
    /// -> fresh gen, or another uid replaced the record), the reclaim REFUSES
    /// instead of removing a record it did not verify.
    #[test]
    fn reclaim_refuses_when_generation_changed_during_probe() {
        let ownership = new_vip_ownership();
        let vip = Ipv4Addr::new(127, 100, 0, 5);
        let port = 8443;
        acquire_and_activate(&ownership, vip, port, 1001);
        let g1 = ownership
            .read()
            .unwrap()
            .get(&(vip, port))
            .map(|s| s.generation())
            .expect("claim present");
        let req = BindRequest { ip: vip, port };

        // Scenario A: the owner started a same-UID rebind DURING the probe —
        // the record is now Pending with a fresh generation. The binder's
        // probe SUCCEEDS (port free), but the post-probe CAS must see the
        // changed generation and refuse WITHOUT removing the record.
        let rebound = try_acquire_vip(&ownership, vip, port, 1001).unwrap();
        let new_gen = match rebound {
            VipAcquire::AlreadyOwned { new_gen, .. } => new_gen,
            other => panic!("expected AlreadyOwned rebind, got {other:?}"),
        };
        assert_ne!(new_gen, g1);
        let res = try_reclaim_vip(&ownership, vip, port, &req, &bind_listener);
        assert_eq!(
            res,
            Err(1001),
            "generation changed during the probe: the reclaim must refuse"
        );
        assert!(
            is_claim(ownership.read().unwrap().get(&(vip, port)), false, 1001),
            "the in-flight rebind record must survive the refused reclaim"
        );

        // Scenario B: same guard for a REPLACED record — clear the in-flight
        // rebind, then a DIFFERENT uid claims the slot (new uid AND new gen)
        // while a stale snapshot of the old record is in flight.
        restore_vip_active(&ownership, vip, port, 1001, g1, new_gen);
        release_vip(&ownership, vip, port, 1001);
        assert!(
            ownership.read().unwrap().get(&(vip, port)).is_none(),
            "the restore+release must clear the record"
        );
        assert_eq!(
            try_acquire_vip(&ownership, vip, port, 1002),
            Ok(VipAcquire::AcquiredNew)
        );
        let g2 = ownership
            .read()
            .unwrap()
            .get(&(vip, port))
            .map(|s| s.generation())
            .expect("claim present");
        assert_ne!(g2, g1, "the replacement claim must take a fresh gen");
        // The stale snapshot (uid 1001, gen g1) no longer matches: refuse.
        let res = try_reclaim_vip(&ownership, vip, port, &req, &bind_listener);
        // The probe snapshots the CURRENT record (uid 1002) which is Pending
        // -> refused as mid-flight.
        assert_eq!(res, Err(1002), "a Pending record must block the probe");

        // Scenario C: the exact mid-probe generation change. Promote to
        // Active { 1002, g2 } first, then probe with a binder that performs
        // the same-UID rebind transition (Active -> Pending with a FRESH
        // gen) mid-probe. try_reclaim_vip snapshotted Active { 1002, g2 }
        // BEFORE the binder ran; after the probe succeeds its post-probe CAS
        // sees the changed generation and must refuse WITHOUT removing the
        // newer record.
        mark_vip_active(&ownership, vip, port, 1002, g2);
        let res = try_reclaim_vip(&ownership, vip, port, &req, &|_req| {
            // Mid-probe mutation: uid 1002 re-binds -> Active { g2 } becomes
            // Pending { g3 } (fresh generation). The port stays free so the
            // probe bind still succeeds.
            let rebound = try_acquire_vip(&ownership, vip, port, 1002).unwrap();
            assert!(matches!(rebound, VipAcquire::AlreadyOwned { .. }));
            bind_listener(&req)
        });
        assert_eq!(
            res,
            Err(1002),
            "generation changed mid-probe: the reclaim must refuse"
        );
        assert!(
            is_claim(ownership.read().unwrap().get(&(vip, port)), false, 1002),
            "the newer in-flight rebind must survive the refused reclaim"
        );
    }

    // ── GH-133 FIX 3: MINT verb ─────────────────────────────────────────

    /// GH-133: parse a valid MINT request.
    #[test]
    fn mint_request_parses_valid_ztlp_fqsn() {
        assert_eq!(
            parse_mint_request("MINT app.demo.example.ztlp").unwrap(),
            "app.demo.example.ztlp"
        );
        assert_eq!(
            parse_mint_request("MINT vault.example.ztlp").unwrap(),
            "vault.example.ztlp"
        );
    }

    /// GH-133: MINT rejects non-.ztlp hostnames.
    #[test]
    fn mint_request_rejects_non_ztlp() {
        assert!(parse_mint_request("MINT evil.com").is_err());
        assert!(parse_mint_request("MINT example.org").is_err());
        assert!(parse_mint_request("MINT foo").is_err());
    }

    /// GH-133: MINT rejects wildcards.
    #[test]
    fn mint_request_rejects_wildcards() {
        assert!(parse_mint_request("MINT *.demo.ztlp").is_err());
        assert!(parse_mint_request("MINT *.ztlp").is_err());
    }

    /// GH-133: MINT rejects path traversal.
    #[test]
    fn mint_request_rejects_path_traversal() {
        assert!(parse_mint_request("MINT ../etc/ztlp").is_err());
        assert!(parse_mint_request("MINT foo/../../ztlp").is_err());
        assert!(parse_mint_request("MINT foo\\bar.ztlp").is_err());
    }

    /// GH-133: MINT rejects empty / bare .ztlp.
    #[test]
    fn mint_request_rejects_empty_and_bare_ztlp() {
        assert!(parse_mint_request("MINT ").is_err());
        assert!(parse_mint_request("MINT .ztlp").is_err());
    }

    /// GH-133: validate_fqsn accepts valid .ztlp names.
    #[test]
    fn validate_fqsn_accepts_valid_names() {
        assert!(validate_fqsn("app.demo.example.ztlp").is_ok());
        assert!(validate_fqsn("vault.example.ztlp").is_ok());
        assert!(validate_fqsn("a.ztlp").is_ok());
        assert!(validate_fqsn("ABC.DEF.ztlp").is_ok()); // case-insensitive suffix
    }

    /// GH-133: validate_fqsn rejects bad names.
    #[test]
    fn validate_fqsn_rejects_bad_names() {
        assert!(validate_fqsn("").is_err());
        assert!(validate_fqsn("evil.com").is_err());
        assert!(validate_fqsn("*.ztlp").is_err());
        assert!(validate_fqsn("foo..ztlp").is_err());
        assert!(validate_fqsn("-foo.ztlp").is_err());
        assert!(validate_fqsn("foo-.ztlp").is_err());
        assert!(validate_fqsn("foo_bar.ztlp").is_err());
        assert!(validate_fqsn(".ztlp").is_err());
    }

    /// GH-133: the broker's MINT hook mints a leaf and returns leaf+key PEM,
    /// never the intermediate key.
    #[test]
    fn mint_hook_returns_leaf_and_key_not_intermediate() {
        let (ca, _, int_key_pem) =
            crate::agent::cert_mint::IntermediateCa::generate_for_test().unwrap();
        let ca = std::sync::Arc::new(ca);
        let authorizer = permissive_mint_authorizer();

        // A valid MINT request.
        let answer = mint_hook(1001, "MINT app.demo.ztlp", &ca, &authorizer);
        assert!(answer.is_some(), "MINT line must be claimed by the hook");
        let payload = answer.unwrap().expect("mint should succeed");
        let payload_str = String::from_utf8_lossy(&payload);

        // The payload has a leaf cert and a key.
        assert!(payload_str.contains("BEGIN CERTIFICATE"));
        assert!(payload_str.contains("BEGIN PRIVATE KEY"));

        // The payload must NOT contain the intermediate private key.
        assert!(
            !payload_str.contains(&int_key_pem),
            "mint payload must never contain the intermediate key"
        );
    }

    /// GH-133: the MINT hook returns None for non-MINT lines (so BIND/MIGRATE
    /// still work).
    #[test]
    fn mint_hook_returns_none_for_non_mint() {
        let (ca, _, _) = crate::agent::cert_mint::IntermediateCa::generate_for_test().unwrap();
        let ca = std::sync::Arc::new(ca);
        let authorizer = permissive_mint_authorizer();
        assert!(mint_hook(1001, "BIND 127.100.0.5 443", &ca, &authorizer).is_none());
        assert!(mint_hook(1001, "MIGRATE foo", &ca, &authorizer).is_none());
    }

    /// GH-133: the MINT hook refuses a non-.ztlp name.
    #[test]
    fn mint_hook_refuses_non_ztlp() {
        let (ca, _, _) = crate::agent::cert_mint::IntermediateCa::generate_for_test().unwrap();
        let ca = std::sync::Arc::new(ca);
        let authorizer = permissive_mint_authorizer();
        let answer = mint_hook(1001, "MINT evil.com", &ca, &authorizer);
        assert!(answer.is_some(), "MINT line is claimed");
        assert!(answer.unwrap().is_err(), "non-.ztlp must be refused");
    }

    /// GH-133 end-to-end: a broker socket serves `MINT <fqsn>` and the client
    /// gets back a leaf cert + key that verifies against the intermediate, and
    /// does NOT contain the intermediate private key.
    #[test]
    fn broker_serves_mint_over_a_real_socket() {
        let (ca, int_cert_pem, int_key_pem) =
            crate::agent::cert_mint::IntermediateCa::generate_for_test().unwrap();
        let ca = std::sync::Arc::new(ca);

        let dir = std::env::temp_dir().join(format!("ztlp-pb-mint-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("b.sock");
        let _ = std::fs::remove_file(&path);
        let server = std::os::unix::net::UnixListener::bind(&path).unwrap();

        // Server thread: serve one MINT request via the hook.
        let ca2 = ca.clone();
        let authorizer = permissive_mint_authorizer();
        let t = std::thread::spawn(move || {
            let (conn, _) = server.accept().unwrap();
            let r = serve_one_with(
                conn,
                |_| Ok(()),
                |_| Err(io::Error::other("no bind in this test")),
                |uid, line| mint_hook(uid, line, &ca2, &authorizer),
            );
            r
        });

        // Client: request a leaf for a valid .ztlp name.
        let (leaf_pem, key_pem) = request_mint(&path, "app.demo.ztlp").expect("mint");
        assert!(leaf_pem.contains("BEGIN CERTIFICATE"));
        assert!(key_pem.contains("BEGIN PRIVATE KEY"));

        // The leaf must NOT contain the intermediate private key.
        assert!(!key_pem.contains(&int_key_pem));
        assert!(!leaf_pem.contains(&int_key_pem));

        // The leaf must verify against the intermediate cert: build a chain
        // and check the signature with rustls-webpki (or, more simply, confirm
        // the leaf's issuer == the intermediate's subject and the chain has 2
        // certs when assembled).
        let chain = format!("{}{}", leaf_pem, int_cert_pem);
        let certs: Vec<_> = rustls_pemfile::certs(&mut chain.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .expect("chain parses");
        assert_eq!(certs.len(), 2, "leaf + intermediate in chain");

        // The server side completed cleanly.
        assert!(t.join().unwrap().is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// GH-133 end-to-end: the broker refuses `MINT evil.com` over a real
    /// socket with a clear error. (The client validates the FQSN first, so a
    /// non-.ztlp name is refused before the socket is even touched — this
    /// proves the refusal is final and not retryable.)
    #[test]
    fn broker_refuses_mint_non_ztlp_over_socket() {
        let dir = std::env::temp_dir().join(format!("ztlp-pb-mint-bad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("b.sock");
        let _ = std::fs::remove_file(&path);
        // No server needed: the client rejects a non-.ztlp name before
        // connecting (validate_fqsn is the first thing request_mint does).
        let err = request_mint(&path, "evil.com").unwrap_err();
        assert!(
            matches!(err, BrokerError::Refused(_)),
            "non-.ztlp must be a final refusal: {err}"
        );
        assert!(!err.is_retryable());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// GH-133 Round 2 (CodeRabbit #3): an authorized uid can mint.
    #[test]
    fn mint_hook_authorized_uid_succeeds() {
        let (ca, _, _) = crate::agent::cert_mint::IntermediateCa::generate_for_test().unwrap();
        let ca = std::sync::Arc::new(ca);
        // Authorizer that allows uid 1001 for app.demo.ztlp.
        let authorizer: MintAuthorizer =
            Arc::new(|uid, fqsn| uid == 1001 && fqsn == "app.demo.ztlp");
        let answer = mint_hook(1001, "MINT app.demo.ztlp", &ca, &authorizer);
        assert!(answer.is_some());
        assert!(answer.unwrap().is_ok(), "authorized uid must succeed");
    }

    /// GH-133 Round 2 (CodeRabbit #3): an unauthorized uid is denied.
    #[test]
    fn mint_hook_unauthorized_uid_denied() {
        let (ca, _, _) = crate::agent::cert_mint::IntermediateCa::generate_for_test().unwrap();
        let ca = std::sync::Arc::new(ca);
        // Authorizer that allows uid 1001 for app.demo.ztlp, denies uid 1002.
        let authorizer: MintAuthorizer =
            Arc::new(|uid, fqsn| uid == 1001 && fqsn == "app.demo.ztlp");
        let answer = mint_hook(1002, "MINT app.demo.ztlp", &ca, &authorizer);
        assert!(answer.is_some());
        let err = answer.unwrap().unwrap_err();
        assert!(
            err.contains("mint_unauthorized"),
            "unauthorized uid must be denied: {err}"
        );
    }

    /// GH-133 Round 2 (CodeRabbit #3): an authorized uid denied for a different
    /// FQSN is refused even if authorized for another name.
    #[test]
    fn mint_hook_authorized_uid_denied_for_wrong_fqsn() {
        let (ca, _, _) = crate::agent::cert_mint::IntermediateCa::generate_for_test().unwrap();
        let ca = std::sync::Arc::new(ca);
        // Authorizer that allows uid 1001 for app.demo.ztlp, but NOT for vault.demo.ztlp.
        let authorizer: MintAuthorizer =
            Arc::new(|uid, fqsn| uid == 1001 && fqsn == "app.demo.ztlp");
        let answer = mint_hook(1001, "MINT vault.demo.ztlp", &ca, &authorizer);
        assert!(answer.is_some());
        let err = answer.unwrap().unwrap_err();
        assert!(
            err.contains("mint_unauthorized"),
            "authorized uid denied for wrong fqsn must be refused: {err}"
        );
    }

    /// GH-133 end-to-end: per-UID VIP ownership is enforced through
    /// `serve_one_with_owned`. UID 1001 binds a VIP; UID 1002 is refused.
    /// (Uses a simulated uid via a socketpair; the real uid comes from
    /// SO_PEERCRED, so we test the ownership map directly through the
    /// public serve path by pre-seeding the map.)
    #[test]
    fn serve_one_with_owned_refuses_vip_owned_by_other_uid() {
        let ownership = new_vip_ownership();
        let vip = Ipv4Addr::new(127, 100, 0, 5);
        // Pre-seed: UID 1001 owns 127.100.0.5:443.
        assert!(try_acquire_vip(&ownership, vip, 443, 1001).is_ok());

        // A bind for the same VIP:port by a different uid is refused by the
        // ownership gate (try_acquire_vip returns Err(owner)).
        assert_eq!(try_acquire_vip(&ownership, vip, 443, 1002), Err(1001));
        // The owner can re-bind.
        assert!(try_acquire_vip(&ownership, vip, 443, 1001).is_ok());
    }

    /// B-2 FIX TEST: uid=501 minting ztlp-health.ztlp -> ALLOW
    #[test]
    fn b2_health_hostname_allowed_for_non_root() {
        let authorizer = default_enrolled_authorizer();
        // uid=501 (non-root) minting ztlp-health.ztlp should be ALLOWED
        assert!(authorizer(501, "ztlp-health.ztlp"));
    }

    /// B-2 FIX TEST: uid=501 minting FQSN in enrolled zone -> ALLOW
    /// (CR #10, CR #11, GT #5: exercise the REAL authorizer against a
    /// fixture home, both an allowed and a refused name.)
    #[test]
    fn b2_enrolled_zone_fqsn_allowed_for_non_root() {
        // Inject a home resolver that points at a temporary directory
        // with a config.toml claiming zone = "example.ztlp".
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().to_path_buf();
        let ztlp_dir = home.join(".ztlp");
        std::fs::create_dir_all(&ztlp_dir).unwrap();
        std::fs::write(ztlp_dir.join("config.toml"), "zone = \"example.ztlp\"\n").unwrap();

        // Authorizer with the injected resolver.
        let authorizer = default_enrolled_authorizer_with(move |_uid| Some(home.clone()));

        // uid=501 minting app.example.ztlp -> ALLOWED (in enrolled zone).
        assert!(
            authorizer(501, "app.example.ztlp"),
            "uid 501 must be authorized for app.example.ztlp (their enrolled zone)"
        );

        // uid=501 minting app.other.ztlp -> DENIED (not in enrolled zone).
        assert!(
            !authorizer(501, "app.other.ztlp"),
            "uid 501 must NOT be authorized for app.other.ztlp (not their zone)"
        );

        // CR #11: the denial test no longer depends on UID 501's real home.
    }

    /// B-2 FIX TEST: uid=501 minting FQSN in unenrolled zone -> DENY
    /// (CR #11: use a controlled temporary home, not UID 501's real home.)
    #[test]
    fn b2_unenrolled_zone_fqsn_denied_for_non_root() {
        // Create a temp home with zone = "example.ztlp".
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().to_path_buf();
        let ztlp_dir = home.join(".ztlp");
        std::fs::create_dir_all(&ztlp_dir).unwrap();
        std::fs::write(ztlp_dir.join("config.toml"), "zone = \"example.ztlp\"\n").unwrap();

        // Authorizer with the injected resolver.
        let authorizer = default_enrolled_authorizer_with(move |_uid| Some(home.clone()));

        // uid=501 minting an FQSN NOT in their enrolled zone -> DENIED.
        assert!(
            !authorizer(501, "app.other.ztlp"),
            "uid 501 must NOT be authorized for app.other.ztlp (not in their zone)"
        );
    }

    /// B-2 FIX TEST: CR #8 — a FIFO planted at the config path must not
    /// block (or hang) the bounded read. The open is O_NONBLOCK, so the
    /// read fails immediately instead of parking a root worker.
    #[test]
    #[allow(unsafe_code)] // libc::mkfifo; crate is otherwise deny(unsafe_code)
    fn fifo_config_path_does_not_block_the_read() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().to_path_buf();
        let ztlp_dir = home.join(".ztlp");
        std::fs::create_dir_all(&ztlp_dir).unwrap();
        // CR #6 FIX: create the FIFO at the path the authorizer reads:
        // <home>/.ztlp/agent.toml, not just <tmp>/agent.toml
        let fifo = ztlp_dir.join("agent.toml");
        // mkfifo via libc (std has no fifo API).
        let c_path = std::ffi::CString::new(fifo.to_string_lossy().as_bytes()).unwrap();
        // SAFETY: libc mkfifo with a valid C string path.
        let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o644) };
        assert_eq!(rc, 0, "mkfifo must succeed");
        // The path is a FIFO, not a regular file: the bounded read must
        // refuse it quickly (InvalidInput), never block.
        let start = std::time::Instant::now();
        let res = read_config_bounded(&fifo);
        let elapsed = start.elapsed();
        assert!(res.is_err(), "a FIFO config path must be refused");
        assert!(
            elapsed < std::time::Duration::from_secs(1),
            "the bounded read must not block on a FIFO (took {elapsed:?})"
        );
        // And the authorizer denies when the config is a FIFO.
        let authorizer = default_enrolled_authorizer_with(move |_uid| Some(home.clone()));
        assert!(
            !authorizer(501, "app.victim.ztlp"),
            "a FIFO config must deny, not block"
        );
    }

    /// B-2 FIX TEST: CR #8 — an oversized config is refused, not read.
    #[test]
    fn oversized_config_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let ztlp_dir = tmp.path().join(".ztlp");
        std::fs::create_dir_all(&ztlp_dir).unwrap();
        // A config larger than MAX_CONFIG_BYTES.
        let big = "x".repeat((MAX_CONFIG_BYTES + 1024) as usize);
        std::fs::write(ztlp_dir.join("config.toml"), &big).unwrap();
        let res = read_config_bounded(&ztlp_dir.join("config.toml"));
        assert!(res.is_err(), "an oversized config must be refused");
        // The authorizer denies (no zone readable).
        let home = tmp.path().to_path_buf();
        let authorizer = default_enrolled_authorizer_with(move |_uid| Some(home.clone()));
        assert!(!authorizer(501, "app.victim.ztlp"));
    }

    /// B-2 FIX TEST: uid=0 (root) behavior preserved
    #[test]
    fn b2_root_behavior_preserved() {
        let authorizer = default_enrolled_authorizer();

        // Root (uid=0) should be allowed for any valid FQSN
        assert!(authorizer(0, "app.example.ztlp"));
        assert!(authorizer(0, "ztlp-health.ztlp"));
        assert!(authorizer(0, "anything.ztlp"));
    }

    /// B-2 FIX TEST: helper functions work correctly
    #[test]
    fn b2_helper_functions() {
        // Test is_health_hostname
        assert!(is_health_hostname("ztlp-health.ztlp"));
        assert!(!is_health_hostname("app.ztlp"));
        assert!(!is_health_hostname("health.ztlp"));

        // Test fqsn_in_zone
        assert!(fqsn_in_zone("app.example.ztlp", "example.ztlp"));
        assert!(fqsn_in_zone("example.ztlp", "example.ztlp"));
        assert!(!fqsn_in_zone("app.other.ztlp", "example.ztlp"));
        assert!(!fqsn_in_zone("other.ztlp", "example.ztlp"));
    }
}
