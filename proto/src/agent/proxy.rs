//! SSH ProxyCommand — stdin/stdout ↔ ZTLP tunnel.
//!
//! Implements `ztlp proxy <hostname> <port>` for use as an SSH ProxyCommand.
//! Resolves the ZTLP name (via NS or custom domain mapping), establishes a
//! Noise_XX tunnel to the target peer, requests TCP forwarding to the given
//! port, and bidirectionally pipes stdin/stdout through the encrypted tunnel.
//!
//! ## Usage
//!
//! ```bash
//! # Direct use:
//! ztlp proxy fileserver.techrockstars.ztlp 22
//!
//! # In ~/.ssh/config:
//! Host *.ztlp
//!     ProxyCommand ztlp proxy %h %p
//!
//! Host *.internal.techrockstars.com
//!     ProxyCommand ztlp proxy %h %p
//! ```
//!
//! ## How it works
//!
//! 1. Load identity from `~/.ztlp/identity.json`
//! 2. Resolve hostname → ZTLP name (native or via domain_map)
//! 3. Query ZTLP-NS for the target's SVC record (IP:port + NodeID)
//! 4. Perform Noise_XX handshake with the target peer
//! 5. Send a service request for the target TCP port
//! 6. Pipe stdin → ZTLP tunnel → peer → TCP service
//! 7. Pipe TCP service → peer → ZTLP tunnel → stdout
//! 8. Exit when either side closes

use std::collections::BTreeMap;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{self, AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use tokio::time::timeout;
use tracing::debug;

use crate::handshake::HandshakeContext;
use crate::identity::{NodeId, NodeIdentity};
use crate::packet::{
    DataHeader, HandshakeHeader, MsgType, SessionId, DATA_HEADER_SIZE, HANDSHAKE_HEADER_SIZE,
};
use crate::pipeline::Pipeline;
use crate::reject::RejectFrame;
use crate::transport::TransportNode;
use crate::tunnel;

use super::config::{AgentConfig, StaticProxyTargetConfig};
use super::domain_map::DomainMapper;

// ─── Constants ──────────────────────────────────────────────────────────────

/// Handshake timeout.
///
/// Currently unused — placeholder for a future agent-side handshake
/// step that mirrors `proto/src/bin/ztlp-cli.rs::HANDSHAKE_TIMEOUT`.
/// Kept rather than deleted so the value stays consistent if/when the
/// agent grows its own handshake wrapper.
#[allow(dead_code)]
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Short post-handshake window to surface server-side REJECT frames.
const REJECT_POLL_TIMEOUT: Duration = Duration::from_millis(500);

/// NS query timeout.
const NS_QUERY_TIMEOUT: Duration = Duration::from_secs(3);

/// Maximum read buffer for stdin.
const STDIN_READ_BUF: usize = 65536;

/// Maximum plaintext per ZTLP data packet — kept identical to the gateway's
/// `tunnel::MAX_PLAINTEXT_PER_PACKET` so the on-wire UDP packet stays under
/// the ~1500-byte Ethernet MTU after ZTLP/UDP/IP overhead. A larger value
/// here causes UDP fragmentation, and most consumer NATs (and Windows
/// Defender Firewall in particular) silently drop fragmented inbound UDP,
/// which manifests as SSH KEXINIT hanging immediately after the banner.
const MAX_PLAINTEXT_PER_PACKET: usize = tunnel::MAX_PLAINTEXT_PER_PACKET;

/// Frame type bytes (must match tunnel.rs).
const FRAME_DATA: u8 = 0x00;
const FRAME_ACK: u8 = 0x01;
const FRAME_FIN: u8 = 0x02;
const FRAME_NACK: u8 = 0x03;

/// ACK send interval.
const ACK_INTERVAL: Duration = Duration::from_millis(50);

/// Maximum out-of-order packets to buffer before NACK.
const MAX_REORDER_BUFFER: usize = 512;

// ─── NS Resolution ──────────────────────────────────────────────────────────

/// Result of resolving a ZTLP name via NS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NsResolution {
    /// The resolved peer endpoint address (the BEST candidate — see
    /// `candidates`). Kept so existing callers are unchanged.
    pub addr: SocketAddr,
    /// The peer's NodeID (if found in KEY record).
    pub node_id: Option<NodeId>,
    /// The ZTLP-NS name that was queried.
    pub ztlp_name: String,
    /// All dialable endpoints the gateway published, ranked for THIS
    /// client (same subnet > other RFC1918 > public …), best first.
    /// `candidates[0] == addr`. A gateway that publishes only the legacy
    /// single `address` yields a one-element list. Direct-first dialing
    /// (docs/DIRECT-FIRST-DIAL-PLAN.md step B) walks this list before
    /// falling back to the relay.
    pub candidates: Vec<SocketAddr>,
    /// NS-anchored gateway trust: what the NS record says about the
    /// gateway's QUIC certificate, and whether this device is strict for
    /// the name. Default = legacy (no record, not strict).
    pub cert: crate::quic_transport::CertExpectation,
}

impl NsResolution {
    /// Build a resolution from an already-RANKED candidate list.
    /// Errors on an empty list (nothing to dial).
    pub fn from_candidates(
        ztlp_name: &str,
        candidates: Vec<SocketAddr>,
        node_id: Option<NodeId>,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let addr = *candidates
            .first()
            .ok_or_else(|| format!("no SVC address found for '{}'", ztlp_name))?;
        Ok(NsResolution {
            addr,
            node_id,
            ztlp_name: ztlp_name.to_string(),
            candidates,
            cert: Default::default(),
        })
    }
}

/// Extract every dialable endpoint from a bare SVC CBOR map.
///
/// Reads the multi-candidate `addresses` field (comma-joined `ip:port`,
/// best-first, written by `ztlp listen` since v0.35.x — see
/// `svc_candidates.rs`) and the legacy single `address`. Unparseable
/// entries are skipped, duplicates removed, order preserved. Empty when
/// the record carries neither.
pub fn svc_candidates_from_cbor(cbor_data: &[u8]) -> Vec<SocketAddr> {
    let address = crate::ns_cbor::cbor_extract_string(cbor_data, "address");
    let addresses = crate::ns_cbor::cbor_extract_string(cbor_data, "addresses");
    crate::svc_candidates::resolve_candidates(address.as_deref(), addresses.as_deref())
}

/// Rank published candidates against this client's local subnets.
/// Thin wrapper over `svc_candidates::rank_candidates` so the agent and
/// the `ztlp connect` CLI apply the identical ladder.
pub fn rank_candidates_for_client(
    set: &[SocketAddr],
    local_subnets: &[(std::net::IpAddr, u8)],
) -> Vec<SocketAddr> {
    crate::svc_candidates::rank_candidates(set, local_subnets)
}

/// Query ZTLP-NS for a name, returning the SVC endpoint(s) and optional NodeID.
///
/// NS-anchored gateway trust: when this device trusts a name-server key for
/// the name's zone (`ns_trust.toml`), the answer MUST verify; addresses,
/// node id and the gateway's `quic_cert_sha256` then come only from the
/// verified record. Legacy devices keep the unverified path unchanged.
pub async fn ns_resolve(
    ztlp_name: &str,
    ns_server: &str,
) -> Result<NsResolution, Box<dyn std::error::Error + Send + Sync>> {
    let store = super::ns_trust::load_cached().map_err(|e| {
        format!("cannot resolve '{ztlp_name}': {e} (fix or re-enroll; refusing unverified answers)")
    })?;
    let cache_dir = crate::ns_cache::default_dir();
    ns_resolve_with_trust(ztlp_name, ns_server, &store, Some(&cache_dir)).await
}

/// [`ns_resolve`] with explicit trust inputs (tests).
pub async fn ns_resolve_with_trust(
    ztlp_name: &str,
    ns_server: &str,
    store: &super::ns_trust::NsTrustStore,
    cache_dir: Option<&std::path::Path>,
) -> Result<NsResolution, Box<dyn std::error::Error + Send + Sync>> {
    use crate::quic_transport::{CertExpectation, RecordState};

    // PR #205 review fix #8 (CodeRabbit security): keep strict mode when a
    // configured delegate EXPIRES. `strict_for` derives strictness from LIVE
    // grants only, so an expired (or never-stored) delegate's zone would
    // silently drop the device out of strict mode — `ns_resolve` would then
    // select the unsigned resolver and return `Unverified { strict: false }`,
    // and without a cert pin the TOFU policy would accept an attacker's
    // address. `strict_for_configured` derives strictness from CONFIGURED
    // zone coverage (any zone listed by any server, live or expired), so an
    // expired delegate's zone stays strict and an unsigned answer is REFUSED.
    if !store.strict_for_configured(ztlp_name) {
        let mut r = ns_resolve_legacy(ztlp_name, ns_server).await?;
        r.cert = CertExpectation {
            record: RecordState::Unverified,
            strict: false,
        };
        return Ok(r);
    }

    let trust = NsTrust {
        anchors: store.anchors_for(ztlp_name),
        strict: true,
        cache_dir: cache_dir.map(|p| p.to_path_buf()),
    };
    // SVC first (carries addresses + quic_cert_sha256), then a verified KEY
    // record for legacy single-endpoint gateways.
    let (set, fp, mut node_id) = match ns_query_verified(ztlp_name, ns_server, 2, &trust).await? {
        NsAnswer::Verified(rec) => (
            svc_candidates_from_cbor(&rec.data_cbor),
            rec.data_str("quic_cert_sha256"),
            parse_key_node_id(&rec.data_cbor).ok(),
        ),
        NsAnswer::NotFound => match ns_query_verified(ztlp_name, ns_server, 1, &trust).await? {
            NsAnswer::Verified(rec) => {
                let addr = rec.data_str("address").ok_or_else(|| {
                    format!("verified KEY record for '{ztlp_name}' has no address")
                })?;
                let addr: SocketAddr = addr
                    .parse()
                    .map_err(|e| format!("invalid address in KEY record '{addr}': {e}"))?;
                (vec![addr], None, parse_key_node_id(&rec.data_cbor).ok())
            }
            _ => return Err(format!("no SVC address found for '{}'", ztlp_name).into()),
        },
        NsAnswer::Unverified(_) => {
            return Err(Box::new(UnverifiedAnswer {
                name: ztlp_name.to_string(),
                reason: "unverified answer".into(),
            }))
        }
    };
    if set.is_empty() {
        return Err(format!("no SVC address found for '{}'", ztlp_name).into());
    }
    if node_id.is_none() {
        if let Ok(NsAnswer::Verified(rec)) =
            ns_query_verified(ztlp_name, ns_server, 1, &trust).await
        {
            node_id = parse_key_node_id(&rec.data_cbor).ok();
        }
    }
    let ranked = rank_candidates_for_client(&set, &crate::local_candidates::our_local_subnets());
    let mut r = NsResolution::from_candidates(ztlp_name, ranked, node_id)?;
    r.cert = CertExpectation {
        record: RecordState::Verified {
            fp: fp.map(|f| f.to_ascii_lowercase()),
        },
        strict: true,
    };
    Ok(r)
}

/// The pre-NS-trust resolution path (unverified answers), unchanged.
async fn ns_resolve_legacy(
    ztlp_name: &str,
    ns_server: &str,
) -> Result<NsResolution, Box<dyn std::error::Error + Send + Sync>> {
    let set = ns_query_candidates(ztlp_name, ns_server).await?;
    if set.is_empty() {
        return Err(format!("no SVC address found for '{}'", ztlp_name).into());
    }
    let ranked = rank_candidates_for_client(&set, &crate::local_candidates::our_local_subnets());

    let node_id = ns_query_node_id(ztlp_name, ns_server).await?;

    NsResolution::from_candidates(ztlp_name, ranked, node_id)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ProxyTargetResolution {
    Static(NsResolution),
    NsLookup { ztlp_name: String },
}

fn resolve_proxy_target_from_config(
    config: &AgentConfig,
    hostname: &str,
) -> Result<ProxyTargetResolution, Box<dyn std::error::Error + Send + Sync>> {
    if let Some(target) = config.proxy_targets.get(hostname) {
        return Ok(ProxyTargetResolution::Static(static_proxy_resolution(
            hostname, target,
        )?));
    }

    let mapper = DomainMapper::new(&config.dns.domain_map);
    let ztlp_name = mapper.to_ztlp_name(hostname).ok_or_else(|| {
        format!(
            "hostname '{}' is not a native .ztlp name and does not match dns.domain_map",
            hostname
        )
    })?;

    Ok(ProxyTargetResolution::NsLookup { ztlp_name })
}

fn static_proxy_resolution(
    hostname: &str,
    target: &StaticProxyTargetConfig,
) -> Result<NsResolution, Box<dyn std::error::Error + Send + Sync>> {
    let addr = target.addr.parse().map_err(|e| {
        format!(
            "invalid static proxy target addr '{}' for '{}': {}",
            target.addr, hostname, e
        )
    })?;

    Ok(NsResolution {
        addr,
        node_id: target.node_id,
        ztlp_name: target
            .ztlp_name
            .clone()
            .unwrap_or_else(|| hostname.to_lowercase()),
        candidates: vec![addr],
        cert: Default::default(),
    })
}

/// All published endpoints for a name: SVC `addresses`/`address` first,
/// falling back to a KEY record's `address` (legacy single-endpoint
/// gateways). Unranked; order is the gateway's publish order.
async fn ns_query_candidates(
    ztlp_name: &str,
    ns_server: &str,
) -> Result<Vec<SocketAddr>, Box<dyn std::error::Error + Send + Sync>> {
    if let Some(data) = ns_query_raw(ztlp_name, ns_server, 2).await? {
        let set = svc_candidates_from_cbor(&data);
        if !set.is_empty() {
            return Ok(set);
        }
        eprintln!(
            "DEBUG: SVC record for '{}' carries no parseable address",
            ztlp_name
        );
    }

    if let Some(data) = ns_query_raw(ztlp_name, ns_server, 1).await? {
        // `ns_query_raw` already returns the unwrapped CBOR payload (past
        // the status/type/name/length-prefix envelope) — see its return
        // value contract. An earlier attempted fix here wrongly called
        // `ns_cbor::parse_ns_record()` on this AGAIN, double-unwrapping
        // and corrupting the bytes a second time; that mistake was caught
        // via a live probe against the demo NS (2026-08-30) showing
        // `ns_query_raw` alone correctly returned the CBOR data while this
        // function still failed to extract "address" from it.
        if let Some(addr_str) = cbor_extract_string(&data, "address") {
            let addr = addr_str
                .parse()
                .map_err(|e| format!("invalid address in KEY record '{}': {}", addr_str, e))?;
            return Ok(vec![addr]);
        }
    }

    Ok(Vec::new())
}

async fn ns_query_node_id(
    ztlp_name: &str,
    ns_server: &str,
) -> Result<Option<NodeId>, Box<dyn std::error::Error + Send + Sync>> {
    let Some(data) = ns_query_raw(ztlp_name, ns_server, 1).await? else {
        return Ok(None);
    };

    match parse_key_node_id(&data) {
        Ok(node_id) => Ok(Some(node_id)),
        Err(_) => Ok(None),
    }
}

async fn ns_query_raw(
    name: &str,
    ns_server: &str,
    record_type: u8,
) -> Result<Option<Vec<u8>>, Box<dyn std::error::Error + Send + Sync>> {
    let ns_addr: SocketAddr = ns_server
        .parse()
        .map_err(|e| format!("invalid NS server address '{}': {}", ns_server, e))?;
    let query = build_ns_query(name, record_type);

    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    sock.send_to(&query, ns_addr).await?;
    let mut buf = vec![0u8; 65535];
    match timeout(NS_QUERY_TIMEOUT, sock.recv_from(&mut buf)).await {
        Ok(Ok((len, _))) => Ok(bare_cbor_from_reply(&buf[..len])),
        _ => Ok(None),
    }
}

/// Padded NS query packet `0x01 | name_len:u16 | name | type`.
fn build_ns_query(name: &str, record_type: u8) -> Vec<u8> {
    let name_bytes = name.as_bytes();
    let name_len = name_bytes.len() as u16;
    let mut query = Vec::with_capacity(4 + name_bytes.len());
    query.push(0x01);
    query.extend_from_slice(&name_len.to_be_bytes());
    query.extend_from_slice(name_bytes);
    query.push(record_type);

    // Amplification-prevention padding.
    //
    // The NS server caps a 0x01 query's response to `request_size * 8`
    // bytes (see `ztlp-cli.rs`'s NS_QUERY_PAD_BYTES doc comment for the
    // full history — this exact bug already bit the CLI's `ztlp connect`
    // path in June 2026: a bare ~27-byte query for a real hostname gets
    // capped at ~216 bytes, truncating any KEY/SVC record that carries a
    // real "address" field, multi-candidate SVC data, etc.). The agent's
    // own DNS resolver → ns_resolve → ns_query_addr → THIS function hit
    // the identical truncation on 2026-08-30 while resolving a live demo
    // zone's KEY record, which is why this padding must match the CLI's
    // fix exactly: pad to the same NS_QUERY_PAD_BYTES so the cap
    // (256*8=2048) comfortably covers any realistic record.
    const NS_QUERY_PAD_BYTES: usize = 256;
    if query.len() < NS_QUERY_PAD_BYTES {
        query.resize(NS_QUERY_PAD_BYTES, 0u8);
    }

    query
}

/// Bare CBOR data of a found (`0x02`) reply; `None` for anything else.
/// Drops the signature: only for paths that do NOT verify records.
fn bare_cbor_from_reply(data: &[u8]) -> Option<Vec<u8>> {
    if data.is_empty() || data[0] != 0x02 {
        return None;
    }

    // Determine whether byte[1] is a genuine amplification-
    // prevention truncation flag or the record's own type byte
    // (ambiguous for KEY records, whose type is ALSO 0x01 — see
    // `ns_query_raw_key_record_type_not_confused_with_truncation_flag`,
    // a real bug found live against the demo NS server on
    // 2026-08-30 that silently corrupted this exact response
    // shape). Disambiguate structurally, matching the fix already
    // applied to `ns_cbor::parse_ns_record` and `ztlp-cli.rs`'s
    // `ns_record_payload`: try "no flag" first, only fall back to
    // "flag present" if the no-flag interpretation doesn't
    // validate structurally.
    fn looks_structurally_valid(record: &[u8]) -> bool {
        if record.len() < 4 {
            return false;
        }
        let name_len = u16::from_be_bytes([record[1], record[2]]) as usize;
        if record.len() < 3 + name_len + 4 {
            return false;
        }
        let offset = 3 + name_len;
        let data_len = u32::from_be_bytes([
            record[offset],
            record[offset + 1],
            record[offset + 2],
            record[offset + 3],
        ]) as usize;
        record.len() >= offset + 4 + data_len
    }

    let no_flag_candidate = &data[1..];
    let record =
        if data.len() > 1 && data[1] == 0x01 && !looks_structurally_valid(no_flag_candidate) {
            &data[2..]
        } else {
            no_flag_candidate
        };

    if record.len() < 4 {
        return None;
    }
    let name_len = u16::from_be_bytes([record[1], record[2]]) as usize;
    if record.len() < 3 + name_len + 4 {
        return None;
    }
    let offset = 3 + name_len;
    let data_len = u32::from_be_bytes([
        record[offset],
        record[offset + 1],
        record[offset + 2],
        record[offset + 3],
    ]) as usize;
    if record.len() < offset + 4 + data_len {
        return None;
    }

    let data_start = offset + 4;
    Some(record[data_start..data_start + data_len].to_vec())
}

/// Trust inputs for a verified NS lookup (NS-anchored gateway trust).
#[derive(Debug, Clone, Default)]
pub struct NsTrust {
    /// Name-server keys trusted for the zone being queried.
    pub anchors: Vec<[u8; 32]>,
    /// True when the device has ANY trusted key for the zone: an answer
    /// that does not verify is then an error, never a fallback.
    pub strict: bool,
    /// Signed-record cache directory (`None` = no caching).
    pub cache_dir: Option<std::path::PathBuf>,
}

/// Outcome of [`ns_query_verified`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NsAnswer {
    /// Signature verified against a trusted key, unexpired.
    Verified(crate::ns_verify::VerifiedRecord),
    /// Found, but not verifiable (legacy, non-strict devices only): bare CBOR.
    Unverified(Vec<u8>),
    /// The NS answered "not found" (or anything that is not a found reply).
    NotFound,
}

/// A strict device got an NS answer that does not verify. Callers can
/// `downcast_ref::<UnverifiedAnswer>()` on the boxed error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnverifiedAnswer {
    pub name: String,
    pub reason: String,
}

impl std::fmt::Display for UnverifiedAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "name server answer for '{}' is not signed by a trusted name-server key ({}); refusing it",
            self.name, self.reason
        )
    }
}

impl std::error::Error for UnverifiedAnswer {}

/// Like [`ns_query_raw`] but keeps the full signed reply and verifies it.
/// Verified answers are written to the signed-record cache; when the NS does
/// not answer at all, a still-valid cached record is returned instead.
pub async fn ns_query_verified(
    name: &str,
    ns_server: &str,
    record_type: u8,
    trust: &NsTrust,
) -> Result<NsAnswer, Box<dyn std::error::Error + Send + Sync>> {
    ns_query_verified_with_timeout(name, ns_server, record_type, trust, NS_QUERY_TIMEOUT).await
}

async fn ns_query_verified_with_timeout(
    name: &str,
    ns_server: &str,
    record_type: u8,
    trust: &NsTrust,
    wait: Duration,
) -> Result<NsAnswer, Box<dyn std::error::Error + Send + Sync>> {
    use crate::{ns_cache, ns_verify};

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let cached = || {
        trust
            .cache_dir
            .as_deref()
            .and_then(|d| ns_cache::get(d, name, record_type, &trust.anchors, now))
    };

    let ns_addr: SocketAddr = ns_server
        .parse()
        .map_err(|e| format!("invalid NS server address '{}': {}", ns_server, e))?;
    let query = build_ns_query(name, record_type);
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    sock.send_to(&query, ns_addr).await?;
    let mut buf = vec![0u8; 65535];
    let reply = match timeout(wait, sock.recv_from(&mut buf)).await {
        Ok(Ok((len, _))) => &buf[..len],
        // NS unreachable: a still-valid signed record is as good as a fresh
        // answer (it is re-verified on read).
        _ => {
            return match cached() {
                Some(rec) => {
                    debug!(
                        "NS {} silent for {}; using cached signed record",
                        ns_server, name
                    );
                    Ok(NsAnswer::Verified(rec))
                }
                None => {
                    Err(format!("name server {} did not answer for {}", ns_server, name).into())
                }
            };
        }
    };

    if reply.first() != Some(&0x02) {
        return Ok(NsAnswer::NotFound);
    }

    let verified = ns_verify::parse_query_reply(reply)
        .and_then(|p| ns_verify::verify(&p, &trust.anchors, now))
        .and_then(|rec| {
            // A genuine record for another name must not answer this one.
            if rec.name != name || rec.type_byte != record_type {
                Err(ns_verify::NsVerifyError::WrongRecord)
            } else if rec.registered_unsigned() {
                Err(ns_verify::NsVerifyError::UnauthenticatedRegistration)
            } else {
                Ok(rec)
            }
        });

    match verified {
        Ok(rec) => {
            let Some(dir) = trust.cache_dir.as_deref() else {
                return Ok(NsAnswer::Verified(rec));
            };
            match ns_cache::put(dir, &reply[1..], &trust.anchors, now) {
                Ok(_) => Ok(NsAnswer::Verified(rec)),
                // Lagging replica or replay: keep the newer record we have.
                Err(ns_cache::CacheError::Replay { stored, offered }) => {
                    debug!(
                        "NS {} served {} serial {} < accepted {}; keeping the newer record",
                        ns_server, name, offered, stored
                    );
                    match cached() {
                        Some(newer) => Ok(NsAnswer::Verified(newer)),
                        None => Err(Box::new(UnverifiedAnswer {
                            name: name.to_string(),
                            reason: format!(
                                "serial {offered} is older than the accepted serial {stored}"
                            ),
                        })),
                    }
                }
                Err(e) => {
                    debug!("NS cache write for {} failed: {}", name, e);
                    Ok(NsAnswer::Verified(rec))
                }
            }
        }
        Err(e) if trust.strict => Err(Box::new(UnverifiedAnswer {
            name: name.to_string(),
            reason: e.to_string(),
        })),
        Err(_) => Ok(match bare_cbor_from_reply(reply) {
            Some(cbor) => NsAnswer::Unverified(cbor),
            None => NsAnswer::NotFound,
        }),
    }
}

/// Parse a SVC record response to extract the endpoint address.
///
/// Handles BOTH wire shapes this function is fed:
/// - **Bare CBOR payload** — the contract of `ns_query_raw`'s return value
///   (the envelope is already unwrapped). This is the live path: `ns_query_addr`
///   line 187 calls `parse_svc_response(&data)` on the bare CBOR.
/// - **Full envelope** — `0x02 status + type + name_len + name + data_len + CBOR`.
///   This is what the unit tests feed directly (via `ns_found_response`), bypassing
///   `ns_query_raw`.
///
/// An earlier bug (found live 2026-08-31): this function called
/// `parse_ns_record(data)` unconditionally, which expects the full envelope
/// (status byte at `data[0]`). When fed the bare CBOR from `ns_query_raw`,
/// `data[0]` is the CBOR map header (`0xa3`), not `0x02`, so `parse_ns_record`
/// returned `None` → "Invalid or not-found NS record" → `ns_resolve` failed →
/// the agent's DNS resolver returned NXDOMAIN for a record that the NS was
/// correctly returning. The KEY fallback (line 202) already did the right
/// thing (direct `cbor_extract_string` on the bare CBOR); the SVC path did
/// the double-unwrap. Fix: detect which shape and handle each.
#[cfg(test)] // superseded by `svc_candidates_from_cbor` on the live path (2026-10-05); tests pin the envelope handling
fn parse_svc_response(data: &[u8]) -> Result<SocketAddr, Box<dyn std::error::Error + Send + Sync>> {
    // If `data` is the full envelope (starts with 0x02 status byte), unwrap it
    // first to get the bare CBOR. Otherwise it's already the bare CBOR.
    let cbor_data = if !data.is_empty() && data[0] == 0x02 {
        // Full envelope: unwrap via parse_ns_record
        let payload =
            crate::ns_cbor::parse_ns_record(data).ok_or("Invalid or not-found NS record")?;
        payload.data
    } else {
        // Bare CBOR (the ns_query_raw contract): use as-is
        data.to_vec()
    };

    let address_str = crate::ns_cbor::cbor_extract_string(&cbor_data, "address")
        .ok_or("SVC record missing address")?;

    address_str
        .parse()
        .map_err(|e| format!("invalid address in SVC record '{}': {}", address_str, e).into())
}

fn resolved_peer_addr(resolution: &NsResolution) -> SocketAddr {
    resolution.addr
}

/// The wildcard bind address whose family matches a destination.
///
/// An IPv4 socket cannot send to an IPv6 destination — Linux returns
/// `EAFNOSUPPORT` (os error 97). Zone policies may carry IPv4-mapped IPv6
/// relay entries (`[::ffff:203.0.113.7]:23099`), which parse as V6
/// `SocketAddr`s, so the tunnel socket must be bound in the destination's
/// family. Same per-dial family-matched bind the QUIC dialer uses since
/// v0.32.1 (`multi_candidate_dial.rs`). Shared with `agent::daemon`'s
/// `connect_one` dial path.
pub(crate) fn wildcard_bind_for(dest: SocketAddr) -> &'static str {
    match dest {
        SocketAddr::V4(_) => "0.0.0.0:0",
        SocketAddr::V6(_) => "[::]:0",
    }
}

/// Choose the tunnel bind string for dialing `dest`.
///
/// - Wildcard bind (`0.0.0.0:0` / `[::]:0`): replaced by the
///   family-matched wildcard (`wildcard_bind_for`) so an IPv4 socket never
///   sends to an IPv6-mapped destination (EAFNOSUPPORT on Linux).
/// - Concrete bind (literal IP + port): kept whenever its family already
///   matches the destination; otherwise family-matched wildcard.
/// - Hostname bind (`localhost:23099` etc.): resolved FIRST, then family-
///   matched exactly like a literal. If no resolved address matches the
///   family, falls back to the family-matched wildcard — a hostname that
///   only exists in the other family cannot be dialed through anyway.
///   Regression: PR #229 review — a hostname bind previously failed
///   `parse::<SocketAddr>()` and was thrown away for `0.0.0.0:0`, losing
///   the operator's chosen local address and port.
///
/// Async because the hostname fallback uses `tokio::net::lookup_host`: a
/// slow or unavailable DNS server must not block the Tokio worker thread
/// (the timeout around `connect_one` cannot interrupt a synchronous
/// `to_socket_addrs()` call, so the lookup would exceed its deadline and
/// stall other agent work — PR #229 Greptile review).
pub(crate) async fn resolve_bind_for(send_addr: SocketAddr, bind: &str) -> String {
    // Literal bind: keep it when the family matches, else wildcard.
    if let Ok(bound) = bind.parse::<SocketAddr>() {
        if bound.is_ipv4() == send_addr.is_ipv4() {
            return bind.to_string();
        }
        return wildcard_bind_for(send_addr).to_string();
    }

    // Hostname bind: resolve before comparing families (PR #229 fix).
    // `lookup_host` is awaitable — the resolver yields to the runtime
    // instead of parking the worker thread.
    match tokio::net::lookup_host(bind).await {
        Ok(mut host) => {
            if let Some(resolved) = host.find(|a| a.is_ipv4() == send_addr.is_ipv4()) {
                return resolved.to_string();
            }
            // No resolved address in the destination's family.
            wildcard_bind_for(send_addr).to_string()
        }
        Err(_) => {
            // Unparseable and unresolvable bind: nothing usable — the
            // family-matched wildcard is the only dialable choice;
            // TransportNode::bind will surface the config error if the
            // fallback also fails.
            wildcard_bind_for(send_addr).to_string()
        }
    }
}

fn decode_reject_payload(plaintext: &[u8]) -> Option<String> {
    if !RejectFrame::is_reject(plaintext) {
        return None;
    }

    RejectFrame::decode(plaintext)
        .map(|reject| format!("access denied: {} ({})", reject.message, reject.reason))
}

async fn poll_for_post_handshake_reject(
    node: &TransportNode,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let reject_deadline = tokio::time::sleep(REJECT_POLL_TIMEOUT);
    tokio::pin!(reject_deadline);

    loop {
        tokio::select! {
            _ = &mut reject_deadline => return Ok(()),
            result = node.recv_data() => {
                match result {
                    Ok(Some((plaintext, _from))) => {
                        if let Some(err) = decode_reject_payload(&plaintext) {
                            return Err(err.into());
                        }
                        // Non-reject data — ignore during this window.
                    }
                    Ok(None) => {}
                    Err(_) => return Ok(()),
                }
            }
        }
    }
}

/// Parse a KEY record response to extract the NodeID.
fn parse_key_node_id(data: &[u8]) -> Result<NodeId, Box<dyn std::error::Error + Send + Sync>> {
    // `data` here is ALREADY the unwrapped CBOR payload returned by
    // `ns_query_raw` (past the status/type/name/length-prefix envelope)
    // — NOT the raw wire response. Calling `parse_ns_record` on it AGAIN
    // was a double-unwrap bug (the same mistake made and fixed once
    // already in `ns_query_addr`'s KEY fallback, then reintroduced here
    // in the sibling `ns_query_node_id` path): it silently made every
    // NodeID lookup fail, meaning `ns_resolve()` always returned
    // `node_id: None`. This directly caused the gateway CLIENT_ROUTE
    // fallback-by-NodeID path (see `udp_listener.ex`'s
    // `pick_fallback_gateway/2`) to have nothing to fall back to,
    // compounding the "no gateway registered for service" rejection —
    // found live 2026-08-30 while debugging why the agent's automatic
    // tunnel handshake timed out even after the CLIENT_ROUTE fix.
    let nid_hex = cbor_extract_string(data, "node_id").ok_or("KEY record missing 'node_id'")?;

    if nid_hex.len() != 32 {
        return Err(format!("invalid NodeID hex length: {}", nid_hex.len()).into());
    }

    let bytes = hex::decode(&nid_hex)?;
    if bytes.len() != 16 {
        return Err("NodeID must be 16 bytes".into());
    }

    let mut nid = [0u8; 16];
    nid.copy_from_slice(&bytes);
    Ok(NodeId::from_bytes(nid))
}

// Delegate CBOR parsing to the shared ns_cbor module (also available in ios-sync builds).
use crate::ns_cbor::cbor_extract_string;

// ─── Proxy Command ──────────────────────────────────────────────────────────

/// Run the proxy command: resolve hostname, establish tunnel, pipe stdin/stdout.
///
/// This is designed for use as an SSH ProxyCommand. All diagnostic output
/// goes to stderr; only tunnel data goes through stdin/stdout.
///
/// # Arguments
///
/// * `hostname` — ZTLP name or custom domain (e.g., `fileserver.techrockstars.ztlp`
///   or `fileserver.internal.techrockstars.com`)
/// * `port` — TCP port on the remote peer (e.g., 22 for SSH)
/// * `identity_path` — Optional path to identity file (default: `~/.ztlp/identity.json`)
/// * `ns_server` — Optional NS server address override
/// * `relay_addr` — Optional relay server address (host:port). When set, handshake
///   packets are sent to the relay instead of directly to the peer, enabling
///   connectivity to peers behind NAT.
pub async fn run_proxy(
    hostname: &str,
    port: u16,
    identity_path: Option<&str>,
    ns_server_override: Option<&str>,
    relay_addr: Option<&str>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // ── Load config + identity ──────────────────────────────────────────
    // `run_proxy` is a manual/test helper (`ztlp proxy ...`), not the
    // agent daemon's startup path; a malformed `agent.toml` there is
    // reported plainly rather than blocking (the daemon path is
    // fail-closed, see `agent::config::AgentConfig::load_from_path`).
    // Log the load error before falling back so the operator sees WHY the
    // defaults (default identity path, default NS) are in effect — otherwise
    // a later failure names the default path and suggests `ztlp setup` even
    // though a custom `agent.toml` is the real cause. (PR #138 review #11)
    let config = match AgentConfig::load() {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("  warning: could not load agent.toml ({e}); continuing with defaults");
            AgentConfig::default()
        }
    };

    let identity_file = if let Some(p) = identity_path {
        std::path::PathBuf::from(p)
    } else {
        config.identity_path()
    };

    let identity = NodeIdentity::load(&identity_file).map_err(|e| {
        format!(
            "failed to load identity from {}: {}\n\
             Hint: run `ztlp setup` to create an identity, or use --key <path>",
            identity_file.display(),
            e
        )
    })?;

    eprintln!(
        "[ztlp proxy] identity: {} ({})",
        identity.node_id,
        identity_file.display()
    );
    // ── Resolve Hostname ────────────────────────────────────────────────
    let resolution = match resolve_proxy_target_from_config(&config, hostname)? {
        ProxyTargetResolution::Static(resolution) => resolution,
        ProxyTargetResolution::NsLookup { ztlp_name } => {
            let ns_server = ns_server_override.unwrap_or_else(|| config.ns_server());
            ns_resolve(&ztlp_name, ns_server).await?
        }
    };

    eprintln!(
        "[ztlp proxy] resolved {} → {} (NodeID: {})",
        resolution.ztlp_name,
        resolution.addr,
        resolution
            .node_id
            .map(|n| format!("{}", n))
            .unwrap_or_else(|| "unknown".to_string())
    );

    let peer_addr = resolved_peer_addr(&resolution);

    // ── Determine send address (relay or direct) ────────────────────────
    let send_addr = if let Some(relay) = relay_addr {
        let relay_sock: std::net::SocketAddr = relay
            .parse()
            .map_err(|e| format!("invalid relay address '{}': {}", relay, e))?;
        eprintln!("[ztlp proxy] relay: {} (target: {})", relay, peer_addr);
        relay_sock
    } else {
        peer_addr
    };

    // Bind the tunnel socket in the destination's family: the configured
    // bind is typically the IPv4 wildcard `0.0.0.0:0`, and sending from an
    // IPv4 socket to an IPv4-mapped IPv6 relay/peer fails with
    // EAFNOSUPPORT on Linux. Hostname binds are resolved first and the
    // operator's chosen address/port survives whenever its family already
    // matches the destination (PR #229 review fix).
    let bind_addr = resolve_bind_for(send_addr, &config.tunnel.bind).await;
    let node = TransportNode::bind(&bind_addr).await?;

    let session_id = SessionId::generate();
    let mut ctx = HandshakeContext::new_initiator(&identity)?;

    eprintln!(
        "[ztlp proxy] handshake → {}:{}{}",
        peer_addr,
        port,
        if relay_addr.is_some() {
            " [via relay]"
        } else {
            ""
        }
    );
    let dst_svc_hash = crate::tunnel::encode_service_name(&resolution.ztlp_name)?;

    // Message 1: HELLO (+ data-format offer)
    let msg1 = ctx.write_message(&crate::transport_keys::initiator_offer())?;
    let mut hello_hdr = HandshakeHeader::new(MsgType::Hello);
    hello_hdr.session_id = session_id;
    hello_hdr.src_node_id = *identity.node_id.as_bytes();
    hello_hdr.payload_len = msg1.len() as u16;
    hello_hdr.dst_svc_hash = dst_svc_hash;
    let mut pkt1 = hello_hdr.serialize();
    pkt1.extend_from_slice(&msg1);
    node.send_raw(&pkt1, send_addr).await?;

    // Message 2: receive HELLO_ACK (with retransmit)
    let mut retry_delay = std::time::Duration::from_millis(500);
    let mut retries = 0;

    let (recv2, _from2) = loop {
        match timeout(retry_delay, node.recv_raw()).await {
            Ok(Ok((data, addr))) => {
                if data.len() >= HANDSHAKE_HEADER_SIZE {
                    if let Ok(hdr) = HandshakeHeader::deserialize(&data) {
                        if hdr.msg_type == MsgType::HelloAck && hdr.session_id == session_id {
                            break (data, addr);
                        }
                    }
                }
                continue;
            }
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => {
                retries += 1;
                if retries > 5 {
                    return Err(
                        "handshake timeout waiting for HELLO_ACK (max retries reached)".into(),
                    );
                }
                node.send_raw(&pkt1, send_addr).await?;
                retry_delay = (retry_delay * 2).min(std::time::Duration::from_millis(2000));
            }
        }
    };

    if recv2.len() < HANDSHAKE_HEADER_SIZE {
        return Err("received packet too short for handshake header".into());
    }
    let recv2_header = HandshakeHeader::deserialize(&recv2)?;
    if recv2_header.msg_type != MsgType::HelloAck {
        return Err(format!("expected HELLO_ACK, got {:?}", recv2_header.msg_type).into());
    }

    let noise_payload2 = &recv2[HANDSHAKE_HEADER_SIZE..];
    let payload2 = ctx.read_message(noise_payload2)?;
    let data_format = crate::transport_keys::initiator_confirm(
        crate::transport_keys::FormatPolicy::process_default(),
        &payload2,
    )
    .map_err(|e| format!("handshake refused: {}", e))?;

    // Message 3: final confirmation
    let msg3 = ctx.write_message(&[])?;
    let mut final_hdr = HandshakeHeader::new(MsgType::Data);
    final_hdr.session_id = session_id;
    final_hdr.src_node_id = *identity.node_id.as_bytes();
    final_hdr.payload_len = msg3.len() as u16;
    let mut pkt3 = final_hdr.serialize();
    pkt3.extend_from_slice(&msg3);
    node.send_raw(&pkt3, send_addr).await?;

    // Finalize handshake
    if !ctx.is_finished() {
        return Err("handshake did not complete".into());
    }

    let peer_node_id = NodeId::from_bytes(recv2_header.src_node_id);
    let (_transport, session) = ctx.finalize_with_format(peer_node_id, session_id, data_format)?;

    // Extract crypto keys before moving session into pipeline
    let tx_keys = session.tx_keys();
    let rx_keys = session.rx_keys();

    // Register session in pipeline
    {
        let mut pipeline = node.pipeline.lock().await;
        pipeline.register_session(session);
    }

    eprintln!(
        "[ztlp proxy] tunnel established → {} (session {})",
        peer_addr, session_id
    );

    poll_for_post_handshake_reject(&node).await?;

    // ── Bidirectional pipe: stdin/stdout ↔ ZTLP tunnel ─────────────────
    // Note: When a relay is configured, send_addr != peer_addr and the
    // relay forwards our encrypted packets to the peer. The peer's
    // responses come back directly to our UDP socket (via NAT punch-
    // through from the handshake), so the recv path still works.
    run_stdio_bridge(
        node.socket.clone(),
        node.pipeline.clone(),
        session_id,
        send_addr,
        tx_keys,
        rx_keys,
    )
    .await
}

/// Bidirectional bridge between stdin/stdout and a ZTLP tunnel.
///
/// This is the core of the proxy command. It runs two tasks concurrently:
/// - stdin → encrypt → UDP send (to peer via ZTLP)
/// - UDP recv → decrypt → stdout (from peer via ZTLP)
///
/// The function returns when either side closes (stdin EOF or FIN from peer).
async fn run_stdio_bridge(
    udp_socket: Arc<UdpSocket>,
    pipeline: Arc<Mutex<Pipeline>>,
    session_id: SessionId,
    peer_addr: SocketAddr,
    tx_keys: crate::transport_keys::TxKeys,
    rx_keys: crate::transport_keys::RxKeys,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let udp_send = udp_socket.clone();
    let udp_recv = udp_socket;
    let pipeline_send = pipeline.clone();
    let pipeline_recv = pipeline;

    // Shared state for sequence tracking
    let send_seq = Arc::new(AtomicU64::new(0));
    let recv_delivered_seq = Arc::new(AtomicU64::new(0));

    // ── Task 1: stdin → ZTLP tunnel ────────────────────────────────────
    let stdin_task = {
        let udp = udp_send;
        let pl = pipeline_send;
        let seq = send_seq.clone();

        let send_keys = tx_keys;

        tokio::spawn(async move {
            let mut stdin = io::stdin();
            let mut buf = vec![0u8; STDIN_READ_BUF];

            loop {
                let n = match stdin.read(&mut buf).await {
                    Ok(0) => {
                        // EOF on stdin — send FIN frame
                        debug!("stdin EOF, sending FIN");
                        let data_seq = seq.fetch_add(1, Ordering::Relaxed);
                        if let Err(e) = send_frame(
                            &udp,
                            &pl,
                            &send_keys,
                            session_id,
                            peer_addr,
                            FRAME_FIN,
                            data_seq,
                            &[],
                        )
                        .await
                        {
                            debug!("failed to send FIN: {}", e);
                        }
                        return Ok::<(), Box<dyn std::error::Error + Send + Sync>>(());
                    }
                    Ok(n) => n,
                    Err(e) => {
                        debug!("stdin read error: {}", e);
                        return Err(e.into());
                    }
                };

                // Split into packets if needed
                let data = &buf[..n];
                let mut offset = 0;
                while offset < data.len() {
                    let chunk_end = (offset + MAX_PLAINTEXT_PER_PACKET).min(data.len());
                    let chunk = &data[offset..chunk_end];
                    let data_seq = seq.fetch_add(1, Ordering::Relaxed);

                    send_frame(
                        &udp, &pl, &send_keys, session_id, peer_addr, FRAME_DATA, data_seq, chunk,
                    )
                    .await?;

                    offset = chunk_end;
                }
            }
        })
    };

    // ── Task 2: ZTLP tunnel → stdout ───────────────────────────────────
    let recv_task = {
        let udp = udp_recv;
        let _pl = pipeline_recv;
        let delivered = recv_delivered_seq.clone();

        let recv_keys = rx_keys;

        tokio::spawn(async move {
            let mut stdout = io::stdout();
            let mut reorder_buf: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
            let mut expected_seq: u64 = 0;
            let mut last_ack_time = Instant::now();
            let mut recv_buf = vec![0u8; 65535];

            loop {
                // Receive with timeout to periodically send ACKs
                let recv_result = timeout(ACK_INTERVAL, udp.recv_from(&mut recv_buf)).await;

                match recv_result {
                    Ok(Ok((len, _from))) => {
                        let pkt = &recv_buf[..len];

                        // Must be at least a data header
                        if len < DATA_HEADER_SIZE {
                            continue;
                        }

                        // Parse ZTLP data header
                        let header = match DataHeader::deserialize(pkt) {
                            Ok(h) => h,
                            Err(_) => continue,
                        };

                        // Check session ID
                        if header.session_id != session_id {
                            continue;
                        }

                        // Verify + decrypt (format-specific; for v2 the
                        // header is authenticated as AEAD associated data).
                        let plaintext = match recv_keys.open_payload(pkt, &header) {
                            Ok(pt) => pt,
                            Err(_) => {
                                debug!("decryption failed for seq {}", header.packet_seq);
                                continue;
                            }
                        };

                        if plaintext.is_empty() {
                            continue;
                        }

                        let frame_type = plaintext[0];
                        let frame_data = &plaintext[1..];

                        match frame_type {
                            FRAME_DATA => {
                                if frame_data.len() < 8 {
                                    continue;
                                }
                                let data_seq = u64::from_be_bytes(
                                    frame_data[..8].try_into().unwrap_or([0; 8]),
                                );
                                let payload = &frame_data[8..];

                                if data_seq == expected_seq {
                                    // In-order delivery
                                    if let Err(e) = stdout.write_all(payload).await {
                                        debug!("stdout write error: {}", e);
                                        return Ok::<(), Box<dyn std::error::Error + Send + Sync>>(
                                            (),
                                        );
                                    }
                                    if let Err(e) = stdout.flush().await {
                                        debug!("stdout flush error: {}", e);
                                        return Ok(());
                                    }
                                    expected_seq += 1;

                                    // Deliver any buffered in-order packets
                                    while let Some(data) = reorder_buf.remove(&expected_seq) {
                                        if let Err(e) = stdout.write_all(&data).await {
                                            debug!("stdout write error: {}", e);
                                            return Ok(());
                                        }
                                        expected_seq += 1;
                                    }
                                    if let Err(e) = stdout.flush().await {
                                        debug!("stdout flush error: {}", e);
                                        return Ok(());
                                    }

                                    delivered
                                        .store(expected_seq.saturating_sub(1), Ordering::Relaxed);
                                } else if data_seq > expected_seq {
                                    // Out-of-order: buffer it
                                    if reorder_buf.len() < MAX_REORDER_BUFFER {
                                        reorder_buf.insert(data_seq, payload.to_vec());
                                    }
                                }
                                // data_seq < expected_seq → duplicate, drop
                            }
                            FRAME_FIN => {
                                debug!("received FIN from peer");
                                // Flush any remaining buffered data
                                let _ = stdout.flush().await;
                                return Ok(());
                            }
                            FRAME_ACK => {
                                // Peer acknowledging our data — we don't need
                                // to track this for the proxy (no retransmission
                                // in the simple proxy; the tunnel's reliability
                                // layer handles it)
                            }
                            FRAME_NACK => {
                                // Peer requesting retransmission — not implemented
                                // in simple proxy mode (handled by tunnel layer)
                            }
                            _ => {
                                debug!("unknown frame type: 0x{:02x}", frame_type);
                            }
                        }
                    }
                    Ok(Err(e)) => {
                        debug!("UDP recv error: {}", e);
                        return Err(e.into());
                    }
                    Err(_) => {
                        // Timeout — send periodic ACK
                    }
                }

                // Send periodic ACK
                if last_ack_time.elapsed() >= ACK_INTERVAL && expected_seq > 0 {
                    let _ack_seq = expected_seq.saturating_sub(1);
                    // We need a send cipher clone for ACKs... but we only have recv_cipher here.
                    // ACKs go through the send path. We'll handle this differently —
                    // the recv task will signal the send task to emit ACKs.
                    // For the simple proxy, we skip ACKs from the recv side since
                    // the tunnel peer handles reliability.
                    last_ack_time = Instant::now();
                }
            }
        })
    };

    // Wait for either task to complete
    tokio::select! {
        result = stdin_task => {
            match result {
                Ok(Ok(())) => {
                    debug!("stdin task completed normally");
                    // Give recv task a moment to flush
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Ok(Err(e)) => {
                    debug!("stdin task error: {}", e);
                }
                Err(e) => {
                    debug!("stdin task panicked: {}", e);
                }
            }
        }
        result = recv_task => {
            match result {
                Ok(Ok(())) => {
                    debug!("recv task completed normally (peer closed)");
                }
                Ok(Err(e)) => {
                    debug!("recv task error: {}", e);
                }
                Err(e) => {
                    debug!("recv task panicked: {}", e);
                }
            }
        }
    }

    Ok(())
}

/// Encrypt and send a framed data packet through the ZTLP tunnel.
#[allow(clippy::too_many_arguments)]
async fn send_frame(
    udp: &UdpSocket,
    pipeline: &Mutex<Pipeline>,
    tx_keys: &crate::transport_keys::TxKeys,
    session_id: SessionId,
    peer_addr: SocketAddr,
    frame_type: u8,
    data_seq: u64,
    payload: &[u8],
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Build plaintext: [frame_type: 1] [data_seq: 8 BE] [payload]
    let mut plaintext = Vec::with_capacity(1 + 8 + payload.len());
    plaintext.push(frame_type);
    plaintext.extend_from_slice(&data_seq.to_be_bytes());
    plaintext.extend_from_slice(payload);

    // Get packet_seq from session state (the session's single packet counter)
    let packet_seq = {
        let mut pl = pipeline.lock().await;
        let session = pl
            .get_session_mut(&session_id)
            .ok_or("session not found in pipeline")?;
        session.next_send_seq()
    };

    let pkt = tx_keys
        .seal(session_id, packet_seq, &plaintext)
        .map_err(|e| format!("encryption failed: {}", e))?;

    udp.send_to(&pkt, peer_addr).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::config::{AgentConfig, StaticProxyTargetConfig};
    use crate::reject::{RejectFrame, RejectReason};

    // ── Direct-first dial, step B1/B2 (2026-10-05) ────────────────────────
    //
    // docs/DIRECT-FIRST-DIAL-PLAN.md. The agent's VIP proxy read only the
    // single SVC `address` and, when a relay was configured, always dialed
    // the relay. A same-LAN gateway behind the same NAT was therefore
    // unreachable (relay → NAT hairpin, 504). The Rust gateway publishes
    // `addresses` (comma list, best first, relay as backstop); the agent
    // must read it, rank it against its own subnets, and expose the ranked
    // list so `dial_tunnel` can try direct candidates before the relay.
    mod direct_first_candidates {
        use super::*;
        use std::net::{IpAddr, Ipv4Addr};

        fn cbor_text(s: &str) -> Vec<u8> {
            let b = s.as_bytes();
            let mut v = Vec::new();
            match b.len() {
                0..=23 => v.push(0x60 | b.len() as u8),
                24..=255 => {
                    v.push(0x78);
                    v.push(b.len() as u8);
                }
                _ => {
                    v.push(0x79);
                    v.extend_from_slice(&(b.len() as u16).to_be_bytes());
                }
            }
            v.extend_from_slice(b);
            v
        }

        fn cbor_map(pairs: &[(&str, &str)]) -> Vec<u8> {
            let mut v = vec![0xA0 | pairs.len() as u8];
            for (k, val) in pairs {
                v.extend(cbor_text(k));
                v.extend(cbor_text(val));
            }
            v
        }

        fn sa(s: &str) -> SocketAddr {
            s.parse().unwrap()
        }

        #[test]
        fn svc_with_addresses_yields_all_candidates_best_first() {
            let data = cbor_map(&[
                ("address", "10.20.30.40:23097"),
                ("addresses", "10.20.30.40:23097,198.51.100.7:23095"),
                ("zone", "app.example.ztlp"),
            ]);
            let c = svc_candidates_from_cbor(&data);
            assert_eq!(c, vec![sa("10.20.30.40:23097"), sa("198.51.100.7:23095")]);
        }

        #[test]
        fn svc_with_only_address_yields_single_candidate() {
            // Old (Elixir) gateway: no `addresses` key.
            let data = cbor_map(&[("address", "203.0.113.9:23097")]);
            assert_eq!(
                svc_candidates_from_cbor(&data),
                vec![sa("203.0.113.9:23097")]
            );
        }

        #[test]
        fn malformed_entries_in_addresses_are_skipped_not_fatal() {
            let data = cbor_map(&[
                ("address", "10.0.0.5:23097"),
                ("addresses", "10.0.0.5:23097,not-an-addr,,192.168.1.9:23097"),
            ]);
            assert_eq!(
                svc_candidates_from_cbor(&data),
                vec![sa("10.0.0.5:23097"), sa("192.168.1.9:23097")]
            );
        }

        #[test]
        fn ranking_prefers_lan_over_public_over_nothing_else() {
            // Client on 10.20.31.0/24 (different VLAN, same office NAT).
            // Gateway published LAN first already, but publish order must
            // not matter: rank by the client's view.
            let set = vec![sa("198.51.100.7:23095"), sa("10.20.30.40:23097")];
            let subnets = vec![(IpAddr::V4(Ipv4Addr::new(10, 20, 31, 207)), 24u8)];
            let ranked = rank_candidates_for_client(&set, &subnets);
            assert_eq!(ranked[0], sa("10.20.30.40:23097"), "RFC1918 beats public");
            assert_eq!(ranked[1], sa("198.51.100.7:23095"));
        }

        #[test]
        fn ranking_puts_same_subnet_first() {
            let set = vec![
                sa("10.20.30.40:23097"),
                sa("10.20.31.50:23097"),
                sa("198.51.100.7:23095"),
            ];
            let subnets = vec![(IpAddr::V4(Ipv4Addr::new(10, 20, 31, 207)), 24u8)];
            let ranked = rank_candidates_for_client(&set, &subnets);
            assert_eq!(ranked[0], sa("10.20.31.50:23097"), "same subnet first");
            assert_eq!(ranked[1], sa("10.20.30.40:23097"));
            assert_eq!(ranked[2], sa("198.51.100.7:23095"));
        }

        #[test]
        fn resolution_carries_candidates_and_addr_is_the_best_one() {
            // NsResolution grows a `candidates` field; `addr` stays the
            // best single candidate so existing callers are unchanged.
            let r = NsResolution::from_candidates(
                "www.app.example.ztlp",
                vec![sa("10.20.30.40:23097"), sa("198.51.100.7:23095")],
                None,
            )
            .unwrap();
            assert_eq!(r.addr, sa("10.20.30.40:23097"));
            assert_eq!(r.candidates.len(), 2);
            assert!(NsResolution::from_candidates("x.ztlp", vec![], None).is_err());
        }
    }

    #[test]
    fn test_cbor_extract_string() {
        // Build a simple CBOR map: {"address": "10.0.0.1:23095"}
        let mut cbor = Vec::new();
        // Map with 1 entry: 0xA1
        cbor.push(0xA1);
        // Key: "address" (7 bytes): 0x67 + "address"
        cbor.push(0x67);
        cbor.extend_from_slice(b"address");
        // Value: "10.0.0.1:23095" (14 bytes): 0x6E + value
        cbor.push(0x6E);
        cbor.extend_from_slice(b"10.0.0.1:23095");

        assert_eq!(
            cbor_extract_string(&cbor, "address"),
            Some("10.0.0.1:23095".to_string())
        );
        assert_eq!(cbor_extract_string(&cbor, "missing"), None);
    }

    #[test]
    fn test_cbor_extract_string_multi_field() {
        // CBOR map: {"node_id": "abcd1234...", "zone": "test.ztlp"}
        let mut cbor = Vec::new();
        cbor.push(0xA2); // map with 2 entries

        // "node_id" (7 bytes)
        cbor.push(0x67);
        cbor.extend_from_slice(b"node_id");
        // 32-char hex string
        cbor.push(0x78);
        cbor.push(32); // length in next byte
        cbor.extend_from_slice(b"abcdef0123456789abcdef0123456789");

        // "zone" (4 bytes)
        cbor.push(0x64);
        cbor.extend_from_slice(b"zone");
        // "test.ztlp" (9 bytes)
        cbor.push(0x69);
        cbor.extend_from_slice(b"test.ztlp");

        assert_eq!(
            cbor_extract_string(&cbor, "node_id"),
            Some("abcdef0123456789abcdef0123456789".to_string())
        );
        assert_eq!(
            cbor_extract_string(&cbor, "zone"),
            Some("test.ztlp".to_string())
        );
    }

    // ── ns_query_addr truncation investigation (2026-08-30) ────────────────
    //
    // Investigating a live NXDOMAIN-on-real-record bug against the demo NS
    // server (34.221.165.244:24096), an initial hypothesis was that
    // `ns_query_addr`'s KEY-record (type 1) fallback was skipping the
    // `ns_cbor::parse_ns_record()` envelope-unwrap step that every other
    // caller in this file uses. That turned out to be a RED HERRING: the
    // capture used to "prove" it was itself genuinely truncated by the NS
    // server's amplification-prevention (see the real fix and test below),
    // so `parse_ns_record` correctly failing on it wasn't a code bug, it
    // was correct behavior on truncated input. The actual root cause is
    // documented on `test_ns_query_raw_pads_short_queries_to_avoid_amplification_truncation`
    // below.
    #[test]
    fn test_cbor_extract_string_fails_on_wrapped_ns_record_without_unwrap() {
        let raw_key_record_response = hex_decode(REAL_KEY_RECORD_RESPONSE_HEX);
        // This IS a genuinely truncated NS response (see note above) —
        // extraction correctly fails on it either with or without the
        // parse_ns_record unwrap, because the bytes themselves are
        // incomplete. Kept as a regression pin on the truncated-capture
        // shape itself, distinct from the real fix tested below.
        assert_eq!(
            cbor_extract_string(&raw_key_record_response, "address"),
            None
        );
    }

    /// Real capture: the demo NS server's (34.221.165.244:24096) actual
    /// response to an UNPADDED `ns_query_raw("web.demo.spongebob.ztlp", _,
    /// 1)` — genuinely truncated by the server's own amplification
    /// prevention (see the real fix + test below). Kept as a fixture for
    /// the regression pin above.
    const REAL_KEY_RECORD_RESPONSE_HEX: &str = "02010100177765622e64656d6f2e73706f6e6765626f622e7a746c70000000bca567616464726573737433342e3232312e3136352e3234343a3234303935676e6f64655f69647820316236663535636661383563636630383032393236336433343865366361373769616c676f726974686d67456432353531396a7075626c69635f6b657978403464666533613937353466623466326166326135616134626239636132663139623730376431303262326362366264666435633366636165393739653663646473726567697374657265645f756e736967";

    /// Minimal hex decoder so the fixture bytes above stay readable as a
    /// literal hex dump (matching exactly what a UDP capture shows) without
    /// pulling in a hex crate dependency just for a test fixture.
    fn hex_decode(s: &str) -> Vec<u8> {
        let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..clean.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
            .collect()
    }

    // ── ns_query_raw truncation bug (2026-08-30, real root cause) ─────────
    //
    // The earlier "unwrap" theory above was a red herring from testing
    // against an already-truncated capture. The REAL bug, confirmed against
    // the live demo NS (34.221.165.244:24096) with two raw UDP probes:
    //
    //   - Unpadded (~27-byte) query for "web.demo.spongebob.ztlp" (type 1):
    //     216-byte response, WITH a truncation flag byte, CBOR data cut off
    //     mid-map (missing bytes needed to complete the "registered_unsig..."
    //     tail field) — exactly matching `ztlp-cli.rs`'s documented
    //     amplification-prevention behavior (cap = request_size * 8 =
    //     27*8 = 216).
    //   - The SAME query padded to 256 bytes (matching `ztlp-cli.rs`'s
    //     `NS_QUERY_PAD_BYTES` fix, applied there back in June 2026 for
    //     the identical failure mode): 339-byte response, NO truncation
    //     flag, complete CBOR record.
    //
    // `agent/proxy.rs::ns_query_raw` (used by the agent's own DNS resolver
    // via `ns_resolve` → `ns_query_addr`) never got the same padding fix
    // the CLI got, so the agent's DNS resolver silently returned NXDOMAIN
    // for names whose records didn't fit in an unpadded query's tiny cap —
    // this is why the desktop app's automatic browser flow was still
    // broken even after the config-loading fix (t1).
    //
    // This test locks in the fix directly: `ns_query_raw` must always send
    // a >= NS_QUERY_PAD_BYTES-sized UDP datagram, regardless of how short
    // the hostname is, matching `ztlp-cli.rs`'s already-proven fix exactly.
    #[tokio::test]
    async fn test_ns_query_raw_pads_short_queries_to_avoid_amplification_truncation() {
        use tokio::net::UdpSocket as TokioUdpSocket;
        use tokio::sync::oneshot;

        // Fake NS: just record the size of the first datagram it receives,
        // then reply with a minimal well-formed NOT_FOUND so ns_query_raw
        // returns cleanly instead of timing out.
        let server_sock = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_sock.local_addr().unwrap();
        let (tx, rx) = oneshot::channel();

        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            if let Ok((len, src)) = server_sock.recv_from(&mut buf).await {
                let _ = tx.send(len);
                let _ = server_sock.send_to(&[0x03], src).await; // NOT_FOUND
            }
        });

        // Even a 1-character hostname must still produce a padded query —
        // this is the exact shape of the real bug (short name => tiny
        // unpadded query => truncation on any real-sized record).
        let _ = ns_query_raw("x", &server_addr.to_string(), 1).await;

        let received_query_len = rx.await.expect("fake NS never received a query");
        assert!(
            received_query_len >= 256,
            "ns_query_raw sent an unpadded {}-byte query — must pad to >= \
             256 bytes (matching ztlp-cli.rs's NS_QUERY_PAD_BYTES fix) so \
             the NS server's amplification-prevention cap \
             (request_size * 8) doesn't truncate real-sized KEY/SVC \
             records, exactly as observed live against the demo NS \
             (34.221.165.244:24096): an unpadded ~27-byte query for \
             web.demo.spongebob.ztlp got truncated to 216 bytes \
             (cap=27*8), losing the record's \"address\" field, while the \
             same query padded to 256 bytes returned the full untruncated \
             339-byte record.",
            received_query_len
        );
    }

    #[test]
    fn test_cbor_extract_empty() {
        assert_eq!(cbor_extract_string(&[], "key"), None);
    }

    #[test]
    fn test_cbor_extract_not_a_map() {
        // A text string instead of a map
        let cbor = vec![0x65, b'h', b'e', b'l', b'l', b'o'];
        assert_eq!(cbor_extract_string(&cbor, "key"), None);
    }

    fn ns_found_response(record_type: u8, name: &str, cbor_data: &[u8]) -> Vec<u8> {
        let mut resp = vec![0x02, record_type];
        resp.extend_from_slice(&(name.len() as u16).to_be_bytes());
        resp.extend_from_slice(name.as_bytes());
        resp.extend_from_slice(&(cbor_data.len() as u32).to_be_bytes());
        resp.extend_from_slice(cbor_data);
        resp
    }

    #[test]
    fn test_parse_svc_response_extracts_address_field() {
        let mut cbor = Vec::new();
        cbor.push(0xA1);
        cbor.push(0x67);
        cbor.extend_from_slice(b"address");
        cbor.push(0x6E);
        cbor.extend_from_slice(b"10.0.0.1:23095");

        let response = ns_found_response(0x02, "test.techrockstars.ztlp", &cbor);
        let addr = parse_svc_response(&response).unwrap();

        assert_eq!(addr, "10.0.0.1:23095".parse().unwrap());
    }

    // REGRESSION TEST — parse_svc_response must handle the BARE CBOR shape
    // (the ns_query_raw contract), not just the full envelope.
    //
    // Real bug found live 2026-08-31: the demo NS correctly returned the
    // web.demo.spongebob.ztlp SVC record (0x02 FOUND, CBOR with
    // address=172.28.0.50:23095), but the agent's DNS resolver returned
    // NXDOMAIN because parse_svc_response double-unwrapped — it called
    // parse_ns_record on the bare CBOR (which has no 0x02 status byte),
    // got None, and errored. The NS-side state was FINE; the agent's
    // parse was the bug. This test feeds parse_svc_response the exact
    // bare-CBOR shape ns_query_raw returns (the CBOR slice after the
    // envelope is stripped), captured from the live NS response.
    #[test]
    fn test_parse_svc_response_bare_cbor_contract() {
        // Bare CBOR: {"zone":"demo.spongebob.ztlp","address":"172.28.0.50:23095","registered_unsigned":true}
        // (this is the exact CBOR slice the NS returned, after the
        // type/name/data_len envelope is stripped by ns_query_raw)
        let bare_cbor_hex = "a3647a6f6e657364656d6f2e73706f6e6765626f622e7a746c706761646472657373713137322e32382e302e35303a323330393573726567697374657265645f756e7369676e6564f5";
        let bare_cbor: Vec<u8> = (0..bare_cbor_hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&bare_cbor_hex[i..i + 2], 16).unwrap())
            .collect();

        // Must succeed (the live path: ns_query_addr feeds bare CBOR here)
        let addr = parse_svc_response(&bare_cbor)
            .expect("parse_svc_response must accept the bare-CBOR shape that ns_query_raw returns");
        assert_eq!(addr, "172.28.0.50:23095".parse().unwrap());
    }

    // TEMP DIAGNOSTIC — live network probe, not for CI. Run manually via:
    //   cargo test --lib agent::proxy::tests::live_ns_resolve_probe -- --ignored --nocapture
    #[tokio::test]
    #[ignore]
    async fn live_ns_resolve_probe() {
        let raw = ns_query_raw("web.demo.spongebob.ztlp", "34.221.165.244:24096", 1).await;
        eprintln!(
            "ns_query_raw(type=1) isolated result: {:?}",
            raw.as_ref().map(|o| o.as_ref().map(|v| v.len()))
        );
        let result = ns_resolve("web.demo.spongebob.ztlp", "34.221.165.244:24096").await;
        eprintln!("ns_resolve result: {:?}", result);
        let addr_result =
            ns_query_candidates("web.demo.spongebob.ztlp", "34.221.165.244:24096").await;
        eprintln!("ns_query_candidates result: {:?}", addr_result);
    }

    // TEMP DIAGNOSTIC (2026-08-31) — removed after use. Finding: parse_svc_response
    // was double-unwrapping (parse_ns_record on the bare CBOR that ns_query_raw
    // returns). Fixed + regression-tested in test_parse_svc_response_bare_cbor_contract.

    // ── parse_key_node_id double-unwrap bug (2026-08-30) ───────────────────
    //
    // Real bug found live: `parse_key_node_id` called `parse_ns_record`
    // on `data`, but `data` (as returned by `ns_query_raw`) is ALREADY
    // the unwrapped CBOR payload — the same double-unwrap mistake fixed
    // once already in `ns_query_addr`'s KEY fallback, reintroduced here
    // in the sibling function. Effect: `ns_query_node_id` (and therefore
    // `ns_resolve()`) ALWAYS returned `node_id: None`, even for a fully
    // valid, resolvable KEY record — confirmed live via
    // `live_ns_resolve_probe` showing `NsResolution { node_id: None, .. }`
    // for a real, successfully-resolving demo hostname. This mattered
    // downstream: the gateway relay's CLIENT_ROUTE handler falls back to
    // routing by NodeID when the plain service-name lookup misses (see
    // `udp_listener.ex`'s `pick_fallback_gateway/2`), and with node_id
    // always None, the agent's automatic tunnel dial had no fallback
    // available at all.
    #[tokio::test]
    async fn ns_query_node_id_extracts_id_from_real_captured_key_response() {
        use tokio::net::UdpSocket as TokioUdpSocket;

        // Same real, complete KEY record capture used by the sibling
        // ns_query_raw regression test above — includes a real
        // "node_id" CBOR field.
        let hex = "020100177765622e64656d6f2e73706f6e6765626f622e7a746c70000000bca567616464726573737433342e3232312e3136352e3234343a3234303935676e6f64655f69647820316236663535636661383563636630383032393236336433343865366361373769616c676f726974686d67456432353531396a7075626c69635f6b657978403464666533613937353466623466326166326135616134626239636132663139623730376431303262326362366264666435633366636165393739653663646473726567697374657265645f756e7369676e6564f5000000006a93b76900015180000000006a93b76900408339e10261b7135a9b92ed5f3b342b26fb7195a7950392e344eb6e11b8275a2a798cb2ae06391da17aedef3d311fdc01ed4805b42236294decd84eec0ebf8209002073193631c65c8252184a64b419dc1b5007021ba70eb531697f9b816596d986c9";
        let response: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();

        let server_sock = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            if let Ok((_len, src)) = server_sock.recv_from(&mut buf).await {
                let _ = server_sock.send_to(&response, src).await;
            }
        });

        let node_id = ns_query_node_id("web.demo.spongebob.ztlp", &server_addr.to_string())
            .await
            .unwrap();
        assert!(
            node_id.is_some(),
            "must extract a real node_id from a complete KEY record, not silently return None"
        );
        assert_eq!(
            hex::encode(node_id.unwrap().as_bytes()),
            "1b6f55cfa85ccf08029263d348e6ca77",
            "extracted NodeID must match the real value encoded in the capture"
        );
    }

    // ── ns_query_raw KEY-type/truncation-flag ambiguity (2026-08-30) ──────
    //
    // Real bug found live against the demo NS server (34.221.165.244:24096),
    // the ORIGINAL and deepest root cause behind the whole NXDOMAIN chase:
    // `ns_query_raw`'s truncation-flag heuristic (`data[1] == 0x01` => skip
    // an extra byte) is ambiguous with a KEY record's own type byte, which
    // is ALSO 0x01. This silently shifted every field for every complete
    // KEY record response by one byte BEFORE the data even reached
    // `ns_query_addr`'s caller — the amplification-padding fix and the
    // `ns_query_addr`/`ns_cbor::parse_ns_record` unwrap fix (both applied
    // earlier in this same investigation) were necessary but not
    // sufficient, because this function's OWN independent copy of the
    // ambiguous heuristic was still corrupting the bytes it returned.
    #[tokio::test]
    async fn test_ns_query_raw_key_record_type_not_confused_with_truncation_flag() {
        use tokio::net::UdpSocket as TokioUdpSocket;

        // Real capture: complete, untruncated KEY record response from the
        // live demo NS for web.demo.spongebob.ztlp (339 bytes, padded query).
        let hex = "020100177765622e64656d6f2e73706f6e6765626f622e7a746c70000000bca567616464726573737433342e3232312e3136352e3234343a3234303935676e6f64655f69647820316236663535636661383563636630383032393236336433343865366361373769616c676f726974686d67456432353531396a7075626c69635f6b657978403464666533613937353466623466326166326135616134626239636132663139623730376431303262326362366264666435633366636165393739653663646473726567697374657265645f756e7369676e6564f5000000006a93b76900015180000000006a93b76900408339e10261b7135a9b92ed5f3b342b26fb7195a7950392e344eb6e11b8275a2a798cb2ae06391da17aedef3d311fdc01ed4805b42236294decd84eec0ebf8209002073193631c65c8252184a64b419dc1b5007021ba70eb531697f9b816596d986c9";
        let response: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();

        let server_sock = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            if let Ok((_len, src)) = server_sock.recv_from(&mut buf).await {
                let _ = server_sock.send_to(&response, src).await;
            }
        });

        let result = ns_query_raw("web.demo.spongebob.ztlp", &server_addr.to_string(), 1)
            .await
            .unwrap()
            .expect("must return Some(cbor_data) for a valid, complete KEY record");

        // The returned bytes must be the CBOR data ONLY (post-header),
        // starting with a CBOR map marker (0xA5 = map with 5 entries in
        // this fixture) — NOT shifted by a phantom truncation-flag skip,
        // which would instead start mid-field on garbage.
        assert_eq!(
            result[0], 0xA5,
            "returned CBOR data must start with the map marker (0xA5), \
             not be shifted by a bogus truncation-flag byte skip"
        );
        assert_eq!(
            cbor_extract_string(&result, "address"),
            Some("34.221.165.244:24095".to_string()),
            "address field must be extractable once the byte offset is correct"
        );
    }

    // ── ns_query_verified (NS-anchored gateway trust, Phase 2) ──────────

    const GOLDEN_SVC: &str = include_str!("../../tests/fixtures/ns_signed_svc_record.hex");
    const GOLDEN_PUB: &str = include_str!("../../tests/fixtures/ns_signed_svc_record.pub");

    fn golden_reply() -> Vec<u8> {
        let mut r = vec![0x02];
        r.extend(hex::decode(GOLDEN_SVC.trim()).unwrap());
        r
    }

    fn golden_anchor() -> [u8; 32] {
        hex::decode(GOLDEN_PUB.trim()).unwrap().try_into().unwrap()
    }

    /// Fake UDP NS that answers each query with the next reply in `replies`.
    async fn fake_ns(replies: Vec<Vec<u8>>) -> String {
        use tokio::net::UdpSocket as TokioUdpSocket;
        let sock = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            for reply in replies {
                if let Ok((len, src)) = sock.recv_from(&mut buf).await {
                    assert_eq!(
                        len, 256,
                        "verified queries keep the 256 B amplification padding"
                    );
                    let _ = sock.send_to(&reply, src).await;
                }
            }
        });
        addr
    }

    /// Golden record is valid 1_800_000_000 .. 1_800_086_400; the real
    /// clock is before that, so tests that need "valid now" re-sign.
    fn signed_reply(
        sk: &ed25519_dalek::SigningKey,
        name: &str,
        address: &str,
        serial: u64,
    ) -> Vec<u8> {
        use ed25519_dalek::Signer;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut cbor = Vec::new();
        ciborium::ser::into_writer(
            &ciborium::value::Value::Map(vec![
                (
                    ciborium::value::Value::Text("address".into()),
                    ciborium::value::Value::Text(address.into()),
                ),
                (
                    ciborium::value::Value::Text("quic_cert_sha256".into()),
                    ciborium::value::Value::Text("ab".repeat(32)),
                ),
            ]),
            &mut cbor,
        )
        .unwrap();
        let mut c = vec![2u8];
        c.extend_from_slice(&(name.len() as u16).to_be_bytes());
        c.extend_from_slice(name.as_bytes());
        c.extend_from_slice(&(cbor.len() as u32).to_be_bytes());
        c.extend_from_slice(&cbor);
        c.extend_from_slice(&(now - 10).to_be_bytes());
        c.extend_from_slice(&3600u32.to_be_bytes());
        c.extend_from_slice(&serial.to_be_bytes());
        let sig = sk.sign(&c).to_bytes();
        c.extend_from_slice(&64u16.to_be_bytes());
        c.extend_from_slice(&sig);
        c.extend_from_slice(&32u16.to_be_bytes());
        c.extend_from_slice(&sk.verifying_key().to_bytes());
        let mut reply = vec![0x02];
        reply.extend(c);
        reply
    }

    fn ns_key() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[0x11; 32])
    }

    fn strict_trust(dir: &std::path::Path) -> NsTrust {
        NsTrust {
            anchors: vec![ns_key().verifying_key().to_bytes()],
            strict: true,
            cache_dir: Some(dir.to_path_buf()),
        }
    }

    #[tokio::test]
    async fn verified_answer_is_returned_and_cached() {
        let d = tempfile::tempdir().unwrap();
        let ns = fake_ns(vec![signed_reply(
            &ns_key(),
            "www.a.ztlp",
            "10.0.0.1:23097",
            7,
        )])
        .await;
        let ans = ns_query_verified("www.a.ztlp", &ns, 2, &strict_trust(d.path()))
            .await
            .unwrap();
        let NsAnswer::Verified(rec) = ans else {
            panic!("expected Verified, got {ans:?}")
        };
        assert_eq!(rec.serial, 7);
        assert_eq!(rec.data_str("address").as_deref(), Some("10.0.0.1:23097"));
        assert_eq!(
            crate::ns_cache::highest_serial_seen(d.path(), "www.a.ztlp", 2),
            Some(7)
        );
    }

    #[tokio::test]
    async fn strict_device_refuses_an_answer_signed_by_another_key() {
        let d = tempfile::tempdir().unwrap();
        let attacker = ed25519_dalek::SigningKey::from_bytes(&[0x66; 32]);
        let ns = fake_ns(vec![signed_reply(&attacker, "www.a.ztlp", "6.6.6.6:1", 99)]).await;
        let err = ns_query_verified("www.a.ztlp", &ns, 2, &strict_trust(d.path()))
            .await
            .unwrap_err();
        let u = err
            .downcast_ref::<UnverifiedAnswer>()
            .unwrap_or_else(|| panic!("expected UnverifiedAnswer, got {err}"));
        assert_eq!(u.name, "www.a.ztlp");
        assert!(crate::ns_cache::highest_serial_seen(d.path(), "www.a.ztlp", 2).is_none());
    }

    #[tokio::test]
    async fn strict_device_refuses_an_unsigned_legacy_shaped_answer() {
        // Forged reply in the bare (unsigned) shape the old parser accepts.
        let d = tempfile::tempdir().unwrap();
        let cbor = [&[0xA1u8, 0x67][..], b"address", &[0x69], b"6.6.6.6:1"].concat();
        let ns = fake_ns(vec![ns_found_response(0x02, "www.a.ztlp", &cbor)]).await;
        let err = ns_query_verified("www.a.ztlp", &ns, 2, &strict_trust(d.path()))
            .await
            .unwrap_err();
        assert!(err.downcast_ref::<UnverifiedAnswer>().is_some(), "{err}");
    }

    #[tokio::test]
    async fn non_strict_device_gets_unverified_bare_cbor() {
        let attacker = ed25519_dalek::SigningKey::from_bytes(&[0x66; 32]);
        let ns = fake_ns(vec![signed_reply(&attacker, "www.a.ztlp", "10.0.0.9:1", 1)]).await;
        let trust = NsTrust::default();
        let ans = ns_query_verified("www.a.ztlp", &ns, 2, &trust)
            .await
            .unwrap();
        let NsAnswer::Unverified(cbor) = ans else {
            panic!("expected Unverified, got {ans:?}")
        };
        assert_eq!(
            cbor_extract_string(&cbor, "address").as_deref(),
            Some("10.0.0.9:1")
        );
    }

    #[tokio::test]
    async fn expired_golden_record_is_unverified_for_a_strict_device() {
        // The committed golden vector (created 2027) is "not yet valid"
        // -> fine; its EXPIRED sibling must be refused.
        let d = tempfile::tempdir().unwrap();
        let mut reply = vec![0x02];
        reply.extend(
            hex::decode(
                include_str!("../../tests/fixtures/ns_signed_svc_record_expired.hex").trim(),
            )
            .unwrap(),
        );
        let ns = fake_ns(vec![reply]).await;
        let trust = NsTrust {
            anchors: vec![golden_anchor()],
            strict: true,
            cache_dir: Some(d.path().to_path_buf()),
        };
        let err = ns_query_verified("www.chooseforce.ztlp", &ns, 2, &trust)
            .await
            .unwrap_err();
        let u = err
            .downcast_ref::<UnverifiedAnswer>()
            .expect("UnverifiedAnswer");
        assert!(u.reason.contains("expired"), "{}", u.reason);
    }

    #[tokio::test]
    async fn golden_record_verifies_through_the_query_path() {
        // Real Elixir-encoded bytes over the real UDP path (clock permitting:
        // the vector is valid from 2027-01-15; before that it is in the
        // future, which verify() accepts since only expiry is checked).
        let d = tempfile::tempdir().unwrap();
        let ns = fake_ns(vec![golden_reply()]).await;
        let trust = NsTrust {
            anchors: vec![golden_anchor()],
            strict: true,
            cache_dir: Some(d.path().to_path_buf()),
        };
        let ans = ns_query_verified("www.chooseforce.ztlp", &ns, 2, &trust)
            .await
            .unwrap();
        let NsAnswer::Verified(rec) = ans else {
            panic!("expected Verified, got {ans:?}")
        };
        assert_eq!(rec.data_str("quic_cert_sha256").unwrap(), "ab".repeat(32));
    }

    #[tokio::test]
    async fn genuine_record_for_another_name_is_refused() {
        // Correctly signed, but for www.b: must not answer a www.a query.
        let d = tempfile::tempdir().unwrap();
        let ns = fake_ns(vec![signed_reply(
            &ns_key(),
            "www.b.ztlp",
            "10.0.0.66:1",
            7,
        )])
        .await;
        let err = ns_query_verified("www.a.ztlp", &ns, 2, &strict_trust(d.path()))
            .await
            .unwrap_err();
        let u = err
            .downcast_ref::<UnverifiedAnswer>()
            .expect("UnverifiedAnswer");
        assert!(u.reason.contains("different name"), "{}", u.reason);
    }

    #[tokio::test]
    async fn record_from_an_unauthenticated_registration_is_refused() {
        // Dev-mode NS signs unsigned registrations with its own key and
        // flags them; such a signature authenticates nothing.
        use ed25519_dalek::Signer;
        let d = tempfile::tempdir().unwrap();
        let name = "www.a.ztlp";
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut cbor = Vec::new();
        ciborium::ser::into_writer(
            &ciborium::value::Value::Map(vec![
                (
                    ciborium::value::Value::Text("address".into()),
                    ciborium::value::Value::Text("6.6.6.6:1".into()),
                ),
                (
                    ciborium::value::Value::Text("registered_unsigned".into()),
                    ciborium::value::Value::Bool(true),
                ),
            ]),
            &mut cbor,
        )
        .unwrap();
        let mut c = vec![2u8];
        c.extend_from_slice(&(name.len() as u16).to_be_bytes());
        c.extend_from_slice(name.as_bytes());
        c.extend_from_slice(&(cbor.len() as u32).to_be_bytes());
        c.extend_from_slice(&cbor);
        c.extend_from_slice(&(now - 10).to_be_bytes());
        c.extend_from_slice(&3600u32.to_be_bytes());
        c.extend_from_slice(&1u64.to_be_bytes());
        let sig = ns_key().sign(&c).to_bytes();
        c.extend_from_slice(&64u16.to_be_bytes());
        c.extend_from_slice(&sig);
        c.extend_from_slice(&32u16.to_be_bytes());
        c.extend_from_slice(&ns_key().verifying_key().to_bytes());
        let mut reply = vec![0x02];
        reply.extend(c);
        let ns = fake_ns(vec![reply]).await;
        let err = ns_query_verified(name, &ns, 2, &strict_trust(d.path()))
            .await
            .unwrap_err();
        let u = err
            .downcast_ref::<UnverifiedAnswer>()
            .expect("UnverifiedAnswer");
        assert!(u.reason.contains("unauthenticated"), "{}", u.reason);
    }

    #[tokio::test]
    async fn not_found_reply_is_not_found() {
        let d = tempfile::tempdir().unwrap();
        let ns = fake_ns(vec![vec![0x03]]).await;
        let ans = ns_query_verified("www.a.ztlp", &ns, 2, &strict_trust(d.path()))
            .await
            .unwrap();
        assert_eq!(ans, NsAnswer::NotFound);
    }

    #[tokio::test]
    async fn unreachable_ns_falls_back_to_a_valid_cached_record() {
        let d = tempfile::tempdir().unwrap();
        let trust = strict_trust(d.path());
        let ns = fake_ns(vec![signed_reply(
            &ns_key(),
            "www.a.ztlp",
            "10.0.0.1:23097",
            7,
        )])
        .await;
        ns_query_verified("www.a.ztlp", &ns, 2, &trust)
            .await
            .unwrap();

        // A socket that never answers.
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent.local_addr().unwrap().to_string();
        let ans = ns_query_verified_with_timeout(
            "www.a.ztlp",
            &silent_addr,
            2,
            &trust,
            Duration::from_millis(200),
        )
        .await
        .unwrap();
        let NsAnswer::Verified(rec) = ans else {
            panic!("expected cached Verified, got {ans:?}")
        };
        assert_eq!(rec.serial, 7);
        drop(silent);
    }

    #[tokio::test]
    async fn unreachable_ns_without_cache_is_an_error() {
        let d = tempfile::tempdir().unwrap();
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent.local_addr().unwrap().to_string();
        let res = ns_query_verified_with_timeout(
            "www.a.ztlp",
            &silent_addr,
            2,
            &strict_trust(d.path()),
            Duration::from_millis(200),
        )
        .await;
        assert!(res.is_err());
        drop(silent);
    }

    #[tokio::test]
    async fn replayed_lower_serial_returns_the_newer_cached_record() {
        let d = tempfile::tempdir().unwrap();
        let trust = strict_trust(d.path());
        let ns = fake_ns(vec![
            signed_reply(&ns_key(), "www.a.ztlp", "10.0.0.2:1", 8),
            signed_reply(&ns_key(), "www.a.ztlp", "10.0.0.1:1", 7),
        ])
        .await;
        ns_query_verified("www.a.ztlp", &ns, 2, &trust)
            .await
            .unwrap();
        let ans = ns_query_verified("www.a.ztlp", &ns, 2, &trust)
            .await
            .unwrap();
        let NsAnswer::Verified(rec) = ans else {
            panic!("expected Verified, got {ans:?}")
        };
        assert_eq!(
            rec.serial, 8,
            "an older serial must never replace the newer one"
        );
        assert_eq!(rec.data_str("address").as_deref(), Some("10.0.0.2:1"));
    }

    // ── ns_resolve_with_trust (Phase 5) ────────────────────────────────

    fn trust_store_for(zone: &str) -> super::super::ns_trust::NsTrustStore {
        super::super::ns_trust::NsTrustStore {
            servers: vec![super::super::ns_trust::NsServerTrust {
                addr: "127.0.0.1:1".into(),
                key: ns_key().verifying_key().to_bytes(),
                home: true,
                grants: vec![super::super::ns_trust::ZoneGrant {
                    zone: zone.into(),
                    expires_at: None,
                }],
            }],
        }
    }

    #[tokio::test]
    async fn strict_resolution_takes_addresses_and_fp_from_the_verified_record() {
        use crate::quic_transport::RecordState;
        let d = tempfile::tempdir().unwrap();
        let ns = fake_ns(vec![
            signed_reply(&ns_key(), "www.a.ztlp", "10.0.0.1:23097", 7),
            // node_id lookup (KEY) -> not found
            vec![0x03],
        ])
        .await;
        let r = ns_resolve_with_trust(
            "www.a.ztlp",
            &ns,
            &trust_store_for("a.ztlp"),
            Some(d.path()),
        )
        .await
        .unwrap();
        assert_eq!(r.candidates, vec!["10.0.0.1:23097".parse().unwrap()]);
        assert!(r.cert.strict);
        assert_eq!(
            r.cert.record,
            RecordState::Verified {
                fp: Some("ab".repeat(32))
            }
        );
    }

    #[tokio::test]
    async fn strict_resolution_refuses_a_forged_answer() {
        let d = tempfile::tempdir().unwrap();
        let attacker = ed25519_dalek::SigningKey::from_bytes(&[0x66; 32]);
        let ns = fake_ns(vec![signed_reply(&attacker, "www.a.ztlp", "6.6.6.6:1", 9)]).await;
        let err = ns_resolve_with_trust(
            "www.a.ztlp",
            &ns,
            &trust_store_for("a.ztlp"),
            Some(d.path()),
        )
        .await
        .unwrap_err();
        assert!(err.downcast_ref::<UnverifiedAnswer>().is_some(), "{err}");
    }

    #[tokio::test]
    async fn strict_resolution_falls_back_to_a_verified_key_record() {
        use crate::quic_transport::RecordState;
        use ed25519_dalek::Signer;
        let d = tempfile::tempdir().unwrap();
        let name = "old.a.ztlp";
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let cbor = [&[0xA1u8, 0x67][..], b"address", &[0x6E], b"10.0.0.7:23097"].concat();
        let mut c = vec![1u8];
        c.extend_from_slice(&(name.len() as u16).to_be_bytes());
        c.extend_from_slice(name.as_bytes());
        c.extend_from_slice(&(cbor.len() as u32).to_be_bytes());
        c.extend_from_slice(&cbor);
        c.extend_from_slice(&(now - 5).to_be_bytes());
        c.extend_from_slice(&3600u32.to_be_bytes());
        c.extend_from_slice(&1u64.to_be_bytes());
        let sig = ns_key().sign(&c).to_bytes();
        c.extend_from_slice(&64u16.to_be_bytes());
        c.extend_from_slice(&sig);
        c.extend_from_slice(&32u16.to_be_bytes());
        c.extend_from_slice(&ns_key().verifying_key().to_bytes());
        let mut key_reply = vec![0x02];
        key_reply.extend(c);
        let ns = fake_ns(vec![vec![0x03], key_reply.clone(), key_reply]).await;
        let r = ns_resolve_with_trust(name, &ns, &trust_store_for("a.ztlp"), Some(d.path()))
            .await
            .unwrap();
        assert_eq!(r.candidates, vec!["10.0.0.7:23097".parse().unwrap()]);
        assert_eq!(r.cert.record, RecordState::Verified { fp: None });
    }

    #[tokio::test]
    async fn non_strict_resolution_keeps_the_legacy_path() {
        use crate::quic_transport::RecordState;
        let cbor = [&[0xA1u8, 0x67][..], b"address", &[0x6E], b"10.0.0.8:23097"].concat();
        let ns = fake_ns(vec![
            ns_found_response(0x02, "www.b.ztlp", &cbor),
            vec![0x03],
        ])
        .await;
        let store = trust_store_for("a.ztlp"); // trusts a.ztlp only
        let r = ns_resolve_with_trust("www.b.ztlp", &ns, &store, None)
            .await
            .unwrap();
        assert_eq!(r.candidates, vec!["10.0.0.8:23097".parse().unwrap()]);
        assert!(!r.cert.strict);
        assert_eq!(r.cert.record, RecordState::Unverified);
    }

    #[test]
    fn test_parse_svc_response_errors_when_address_missing() {
        let mut cbor = Vec::new();
        cbor.push(0xA1);
        cbor.push(0x64);
        cbor.extend_from_slice(b"zone");
        cbor.push(0x69);
        cbor.extend_from_slice(b"test.ztlp");

        let response = ns_found_response(0x02, "test.techrockstars.ztlp", &cbor);
        let err = parse_svc_response(&response).unwrap_err().to_string();

        assert!(err.contains("missing address"), "unexpected error: {err}");
    }

    #[test]
    fn test_resolved_peer_addr_uses_resolution_addr() {
        let resolution = NsResolution {
            addr: "10.0.0.99:22000".parse().unwrap(),
            node_id: None,
            ztlp_name: "test.techrockstars.ztlp".to_string(),
            candidates: vec!["10.0.0.99:22000".parse().unwrap()],
            cert: Default::default(),
        };

        assert_eq!(resolved_peer_addr(&resolution), resolution.addr);
    }

    // ── IPv4-mapped IPv6 relays (PR #229 CodeRabbit) ─────────────────────
    //
    // Zone policies accept `[::ffff:203.0.113.7]:23099`; sending from the
    // default IPv4 tunnel socket to that V6 address fails with EAFNOSUPPORT,
    // so the tunnel socket is bound in the destination's family.

    #[test]
    fn wildcard_bind_matches_destination_family() {
        let v4: SocketAddr = "203.0.113.7:23099".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::1]:23099".parse().unwrap();
        let mapped: SocketAddr = "[::ffff:203.0.113.7]:23099".parse().unwrap();

        assert_eq!(wildcard_bind_for(v4), "0.0.0.0:0");
        assert_eq!(wildcard_bind_for(v6), "[::]:0");
        // IPv4-mapped IPv6 parses as V6 — needs the V6 socket.
        assert_eq!(wildcard_bind_for(mapped), "[::]:0");
        assert!(mapped.is_ipv6());
    }

    #[tokio::test]
    async fn v6_socket_sends_to_ipv4_mapped_address() {
        // The regression this fix addresses: an IPv4-bound socket cannot
        // send_to a V6 (incl. IPv4-mapped) destination — EAFNOSUPPORT.
        // Binding [::]:0 makes the send succeed (kernel dual-stack).
        let mapped: SocketAddr = "[::ffff:127.0.0.1]:23099".parse().unwrap();
        let sock = tokio::net::UdpSocket::bind(wildcard_bind_for(mapped))
            .await
            .expect("bind v6 wildcard");
        // No listener on the other end: a send either succeeds or fails with
        // a connection-refused class error — never EAFNOSUPPORT (os 97).
        let res = sock.send_to(&[0u8; 8], mapped).await;
        if let Err(e) = res {
            assert_ne!(e.raw_os_error(), Some(97), "EAFNOSUPPORT: {e}");
        }
    }

    #[test]
    fn test_resolve_prefers_static_proxy_target() {
        let mut cfg = AgentConfig::default();
        cfg.proxy_targets.insert(
            "windows-relay.internal.techrockstars.com".to_string(),
            StaticProxyTargetConfig {
                ztlp_name: Some("windows.techrockstars.ztlp".to_string()),
                addr: "10.20.31.111:23095".to_string(),
                node_id: Some(NodeId::from_bytes(
                    hex::decode("b88397923c2518ca6aa400eb79a18c7b")
                        .unwrap()
                        .try_into()
                        .unwrap(),
                )),
            },
        );
        cfg.dns.domain_map.insert(
            "internal.techrockstars.com".to_string(),
            "techrockstars.ztlp".to_string(),
        );

        let resolution =
            resolve_proxy_target_from_config(&cfg, "windows-relay.internal.techrockstars.com")
                .unwrap();

        assert_eq!(
            resolution,
            ProxyTargetResolution::Static(NsResolution {
                addr: "10.20.31.111:23095".parse().unwrap(),
                node_id: Some(NodeId::from_bytes(
                    hex::decode("b88397923c2518ca6aa400eb79a18c7b")
                        .unwrap()
                        .try_into()
                        .unwrap(),
                )),
                ztlp_name: "windows.techrockstars.ztlp".to_string(),
                candidates: vec!["10.20.31.111:23095".parse().unwrap()],
                cert: Default::default(),
            })
        );
    }

    #[test]
    fn test_resolve_falls_back_to_domain_map_when_no_static_target() {
        let mut cfg = AgentConfig::default();
        cfg.dns.domain_map.insert(
            "internal.techrockstars.com".to_string(),
            "techrockstars.ztlp".to_string(),
        );

        let resolution =
            resolve_proxy_target_from_config(&cfg, "db.internal.techrockstars.com").unwrap();

        assert_eq!(
            resolution,
            ProxyTargetResolution::NsLookup {
                ztlp_name: "db.techrockstars.ztlp".to_string()
            }
        );
    }

    #[test]
    fn test_resolve_native_ztlp_name_uses_ns_lookup() {
        let cfg = AgentConfig::default();

        let resolution =
            resolve_proxy_target_from_config(&cfg, "server.techrockstars.ztlp").unwrap();

        assert_eq!(
            resolution,
            ProxyTargetResolution::NsLookup {
                ztlp_name: "server.techrockstars.ztlp".to_string()
            }
        );
    }

    #[test]
    fn test_decode_reject_payload_surfaces_message_and_reason() {
        let payload =
            RejectFrame::new(RejectReason::ServiceUnavailable, "ssh service disabled").encode();

        let err = decode_reject_payload(&payload).expect("reject should decode");

        assert_eq!(
            err,
            "access denied: ssh service disabled (requested service not available)"
        );
    }

    #[test]
    fn test_decode_reject_payload_rejects_non_reject_frames() {
        assert_eq!(decode_reject_payload(&[FRAME_DATA, 0x00]), None);
    }

    #[test]
    fn test_decode_reject_payload_rejects_malformed_reject_frames() {
        assert_eq!(decode_reject_payload(&[crate::reject::FRAME_REJECT]), None);
    }

    /// Packets produced the way `send_frame` produces them (TxKeys::seal)
    /// must pass the receiver's admission pipeline (layer 3 header tag) and
    /// decrypt with the receiver's keys, for both data formats.
    #[test]
    fn test_send_frame_packets_pass_receiver_pipeline() {
        use crate::session::SessionState;
        use crate::transport_keys::{derive_v2_keys, RxKeys, TxKeys};
        let sid = SessionId([0x11; 12]);
        let ks = derive_v2_keys(&[1u8; 32], &[2u8; 32], &[3u8; 32]);
        for (tx, rx) in [
            (TxKeys::v2(ks.c2s), RxKeys::v2(ks.c2s)),
            (TxKeys::v1([7u8; 32]), RxKeys::v1([7u8; 32])),
        ] {
            let mut pl = Pipeline::new();
            pl.register_session(SessionState::with_keys(
                sid,
                NodeId::from_bytes([0u8; 16]),
                TxKeys {
                    format: rx.format,
                    payload: [0u8; 32],
                    header: [0u8; 32],
                },
                rx,
                false,
            ));
            let pkt = tx.seal(sid, 42, b"frame").unwrap();
            assert_eq!(pl.process(&pkt), crate::pipeline::AdmissionResult::Pass);
            assert_eq!(rx.open(&pkt).unwrap().1, b"frame");
        }
    }
}
