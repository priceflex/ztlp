//! Gateway-side NS record verification (issue #128).
//!
//! The Rust gateway resolves a tunnel peer's identity and authorization data
//! over plain NS UDP queries: the `0x05` pubkey reverse lookup (peer X25519
//! key -> device name) and `0x01` DEVICE / USER / GROUP record queries. Every
//! one of those replies is a record signed by the name server's registration
//! key (Ed25519 over the canonical bytes, followed by the signer key — see
//! `ns/lib/ztlp_ns/record.ex` and [`crate::ns_verify`]); the NS re-signs every
//! stored record with that key, including enrolled-device check-ins.
//!
//! Before #128 the gateway never checked those signatures. A sender able to
//! forge the NS source address and win the race could map an attacker's
//! tunnel key to a victim's device name, or inject group membership, and so
//! pass an allow rule or carry signed identity headers under a name the NS
//! never assigned.
//!
//! With the NS key pinned (`ztlp listen --ns-key <hex>`):
//! * every reply must verify under that key, and
//! * the pubkey reverse lookup must return a KEY record whose `public_key`
//!   IS the peer's key (a validly signed record for someone else's key is a
//!   replay, not an answer),
//! * the record must carry the name (ASCII case-insensitive, as the NS
//!   compares names) and type that were asked for,
//! * a record the NS stored from an unauthenticated (dev/demo) registration
//!   (`registered_unsigned: true`) is rejected — the NS signature on it
//!   vouches for nothing.
//!
//! Any failure is "not found", so an unverifiable answer can only DENY.
//!
//! IMPORTANT (SEC-93 / PR #204 review #13): a pinned NS key is REQUIRED.
//! Without `--ns-key` the listener rejects EVERY record — the legacy
//! "accept unverified records, skip only the signature check" mode was
//! removed because an attacker on the network path could bind their tunnel
//! key to a victim's device name and pass policy rules. Configuring a
//! listener without `--ns-key` therefore produces a listener whose NS-based
//! allow rules can never match; operators must pin the zone's NS key.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tracing::debug;

use tokio::net::UdpSocket;
use tokio::time::timeout;

use crate::ns_verify::{self, VerifiedRecord};

/// KEY record type byte (`0x01`).
pub const RECORD_KEY: u8 = 0x01;
/// DEVICE record type byte.
pub const RECORD_DEVICE: u8 = 0x10;
/// USER record type byte.
pub const RECORD_USER: u8 = 0x11;
/// GROUP record type byte.
pub const RECORD_GROUP: u8 = 0x12;

/// Queries are zero-padded to this size: the NS caps a reply at 8x the
/// request size (amplification guard), and a signed GROUP record with many
/// members needs the room. Same value the agent and CLI use.
pub const NS_QUERY_PAD_BYTES: usize = 256;

/// Overall worst-case budget for one NS lookup across all retry attempts.
#[cfg(test)]
const NS_QUERY_TIMEOUT: Duration = Duration::from_secs(3);

/// Per-attempt UDP timeout for gateway NS lookups.
/// Three attempts (800 ms each + 100 ms / 200 ms backoff) complete in ~2.7 s
/// worst-case — well inside the 10 s QUIC admission timeout — while surviving
/// single or double WAN UDP packet drops without causing false `POLICY DENIED`.
const NS_QUERY_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(800);

/// Maximum UDP attempts per NS lookup on timeout / transient I/O error.
/// Explicit replies (including `0x03` NOT_FOUND) are never retried.
const NS_QUERY_MAX_ATTEMPTS: usize = 3;

/// Default TTL for positive gateway NS cache entries (15 seconds).
///
/// Cuts per-connection gateway->NS UDP traffic (including deduplicating
/// `authorize_peer` and `resolve_identity_bundle` on the same handshake) while
/// bounding revocation, key-rebind, and group/role-removal staleness to at
/// most 15 seconds (including for permanent `ttl == 0` NS records).
pub const NS_CACHE_DEFAULT_TTL: Duration = Duration::from_secs(15);

/// Upper bound per cache map so a peer-flood cannot grow gateway memory
/// unboundedly.
const NS_CACHE_MAX_ENTRIES: usize = 4096;

#[derive(Debug, Default)]
struct NsCache {
    pubkey_names: HashMap<(SocketAddr, String), (String, Instant)>,
    records: HashMap<(SocketAddr, String, u8), (VerifiedNsData, Instant)>,
}

impl NsCache {
    fn get_pubkey(&self, ns: SocketAddr, pubkey_lower: &str, now: Instant) -> Option<String> {
        let key = (ns, pubkey_lower.to_string());
        self.pubkey_names
            .get(&key)
            .and_then(|(name, exp)| (*exp > now).then(|| name.clone()))
    }

    fn put_pubkey(
        &mut self,
        ns: SocketAddr,
        pubkey_lower: String,
        name: String,
        exp: Instant,
        now: Instant,
    ) {
        let key = (ns, pubkey_lower);
        if self.pubkey_names.len() >= NS_CACHE_MAX_ENTRIES && !self.pubkey_names.contains_key(&key)
        {
            self.pubkey_names.retain(|_, (_, e)| *e > now);
            if self.pubkey_names.len() >= NS_CACHE_MAX_ENTRIES {
                if let Some(oldest) = self
                    .pubkey_names
                    .iter()
                    .min_by_key(|(_, (_, e))| *e)
                    .map(|(k, _)| k.clone())
                {
                    self.pubkey_names.remove(&oldest);
                }
            }
        }
        self.pubkey_names.insert(key, (name, exp));
    }

    fn get_record(
        &self,
        ns: SocketAddr,
        name_lower: &str,
        record_type: u8,
        now: Instant,
    ) -> Option<VerifiedNsData> {
        let key = (ns, name_lower.to_string(), record_type);
        self.records
            .get(&key)
            .and_then(|(data, exp)| (*exp > now).then(|| data.clone()))
    }

    fn put_record(
        &mut self,
        ns: SocketAddr,
        name_lower: String,
        record_type: u8,
        data: VerifiedNsData,
        exp: Instant,
        now: Instant,
    ) {
        let key = (ns, name_lower, record_type);
        if self.records.len() >= NS_CACHE_MAX_ENTRIES && !self.records.contains_key(&key) {
            self.records.retain(|_, (_, e)| *e > now);
            if self.records.len() >= NS_CACHE_MAX_ENTRIES {
                if let Some(oldest) = self
                    .records
                    .iter()
                    .min_by_key(|(_, (_, e))| *e)
                    .map(|(k, _)| k.clone())
                {
                    self.records.remove(&oldest);
                }
            }
        }
        self.records.insert(key, (data, exp));
    }
}

/// One accepted record plus its CBOR data, ready for field extraction.
#[derive(Debug, Clone)]
pub struct VerifiedNsData {
    pub record: VerifiedRecord,
}

impl VerifiedNsData {
    /// Top-level CBOR text value for `key` (e.g. `owner`, `zone`, `role`).
    pub fn data_str(&self, key: &str) -> Option<String> {
        self.record.data_str(key)
    }

    /// Top-level CBOR string array for `key` (e.g. `members`).
    pub fn data_str_array(&self, key: &str) -> Option<Vec<String>> {
        let value: ciborium::value::Value =
            ciborium::de::from_reader(self.record.data_cbor.as_slice()).ok()?;
        let arr = value
            .as_map()?
            .iter()
            .find(|(k, _)| k.as_text() == Some(key))?
            .1
            .as_array()?
            .iter()
            .filter_map(|item| item.as_text().map(str::to_string))
            .collect();
        Some(arr)
    }
}

/// The gateway's trust + shared positive-cache state for NS replies.
/// Cheap to clone (`Arc`-backed cache is shared across all connections).
#[derive(Debug, Clone)]
pub struct VerifiedNsLookup {
    /// `Some` = the operator pinned the NS key; `None` = no key pinned, in
    /// which case every record is REJECTED (SEC-93: unverified records are
    /// never accepted — see the module docs).
    key: Option<[u8; 32]>,
    cache_ttl: Duration,
    attempt_timeout: Duration,
    cache: Arc<RwLock<NsCache>>,
}

impl Default for VerifiedNsLookup {
    fn default() -> Self {
        Self::from_key(None)
    }
}

/// Parse `--ns-key`: 64 hex chars that decode to a valid Ed25519 public key.
pub fn parse_ns_key_hex(hex_key: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(hex_key.trim()).map_err(|e| format!("--ns-key: bad hex: {e}"))?;
    let key: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
        format!(
            "--ns-key must be 64 hex chars (32 bytes), got {}",
            bytes.len() * 2
        )
    })?;
    ed25519_dalek::VerifyingKey::from_bytes(&key)
        .map_err(|_| "--ns-key is not a valid Ed25519 public key".to_string())?;
    Ok(key)
}

impl VerifiedNsLookup {
    /// `None` = no key pinned; every record is then rejected (SEC-93 —
    /// unverified records are never accepted). A pinned key is REQUIRED for
    /// a listener whose NS-based rules should ever match.
    pub fn from_key(key: Option<[u8; 32]>) -> Self {
        Self {
            key,
            cache_ttl: NS_CACHE_DEFAULT_TTL,
            attempt_timeout: NS_QUERY_ATTEMPT_TIMEOUT,
            cache: Arc::new(RwLock::new(NsCache::default())),
        }
    }

    /// Construct with a custom positive-cache TTL and per-attempt UDP timeout.
    pub fn with_timeouts(
        key: Option<[u8; 32]>,
        cache_ttl: Duration,
        attempt_timeout: Duration,
    ) -> Self {
        Self {
            key,
            cache_ttl,
            attempt_timeout,
            cache: Arc::new(RwLock::new(NsCache::default())),
        }
    }

    /// Whether replies must verify under a pinned key.
    pub fn verifies_signatures(&self) -> bool {
        self.key.is_some()
    }

    /// Peer tunnel pubkey (hex) -> device name, from a KEY record that binds
    /// exactly that key. `None` when absent, unverifiable, or bound to a
    /// different key.
    pub async fn pubkey_name(&self, ns: SocketAddr, pubkey_hex: &str) -> Option<String> {
        let pubkey_lower = pubkey_hex.trim().to_ascii_lowercase();
        let now = Instant::now();
        if !self.cache_ttl.is_zero() {
            if let Ok(guard) = self.cache.read() {
                if let Some(cached) = guard.get_pubkey(ns, &pubkey_lower, now) {
                    return Some(cached);
                }
            }
        }

        let reply = raw_query(ns, build_pubkey_query(pubkey_hex), self.attempt_timeout).await?;
        let rec = self.accept(&reply, None, RECORD_KEY)?;
        // The record must bind THIS key: a validly signed KEY record for some
        // other device's key is a replay that would hand the peer that
        // device's name, owner and groups.
        let bound = rec.data_str("public_key")?;
        if !bound.eq_ignore_ascii_case(pubkey_hex.trim()) {
            return None;
        }
        let name = rec.name.clone();
        if let Some((now, exp)) = self.effective_cache_deadline(&rec) {
            if let Ok(mut guard) = self.cache.write() {
                guard.put_pubkey(ns, pubkey_lower, name.clone(), exp, now);
            }
        }
        Some(name)
    }

    /// Record `record_type` for `name`, accepted only per the module rules.
    pub async fn record(
        &self,
        ns: SocketAddr,
        name: &str,
        record_type: u8,
    ) -> Option<VerifiedNsData> {
        // Match `accept`'s exact ASCII case-insensitive comparison (no trim):
        // the NS lowercases names without trimming, so a whitespace-padded name
        // must never hit a cached entry for the unpadded name (CWE-863).
        let name_lower = name.to_ascii_lowercase();
        let now = Instant::now();
        if !self.cache_ttl.is_zero() {
            if let Ok(guard) = self.cache.read() {
                if let Some(cached) = guard.get_record(ns, &name_lower, record_type, now) {
                    return Some(cached);
                }
            }
        }

        let reply = raw_query(
            ns,
            build_record_query(name, record_type),
            self.attempt_timeout,
        )
        .await?;
        let rec = self.accept(&reply, Some(name), record_type)?;
        let data = VerifiedNsData { record: rec };
        if let Some((now, exp)) = self.effective_cache_deadline(&data.record) {
            if let Ok(mut guard) = self.cache.write() {
                guard.put_record(ns, name_lower, record_type, data.clone(), exp, now);
            }
        }
        Some(data)
    }

    /// Compute `(now, deadline)` for a verified positive cache entry.
    ///
    /// Samples `Instant::now()` BEFORE `SystemTime::now()` so any thread pause
    /// between the two samples can only shorten (never extend) the cached
    /// lifetime relative to a finite record's wall-clock expiry.
    ///
    /// Accepted revocation tradeoff (CWE-613): cached pubkey-to-name, DEVICE,
    /// USER, and GROUP entries are not actively invalidated when the NS changes,
    /// so a revoked/rebound device or removed group member may be served from
    /// cache for up to `self.cache_ttl` (default 15 s). For permanent NS records
    /// (`rec.ttl == 0`), `self.cache_ttl` bounds the cache entry directly; for
    /// finite-TTL records (`rec.ttl > 0`), the entry is additionally capped by
    /// the record's remaining lifetime (`created_at + ttl - now`).
    fn effective_cache_deadline(&self, rec: &VerifiedRecord) -> Option<(Instant, Instant)> {
        if self.cache_ttl.is_zero() {
            return None;
        }
        let now = Instant::now();
        if rec.ttl == 0 {
            return Some((now, now + self.cache_ttl));
        }
        let exp_unix = rec.created_at.saturating_add(u64::from(rec.ttl));
        let now_since_epoch = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let remaining = Duration::from_secs(exp_unix).checked_sub(now_since_epoch)?;
        if remaining.is_zero() {
            return None;
        }
        Some((now, now + self.cache_ttl.min(remaining)))
    }

    /// Parse + check one reply: the expected type, the expected name (when
    /// given), not expired, and — when a key is pinned — signed by it.
    ///
    /// SEC-93 fix: When no key is pinned (`self.key == None`), this method
    /// previously accepted unverified NS records and used their names and
    /// attributes to enforce service policies. An attacker on the network
    /// path could replace a KEY response to bind their tunnel key to an
    /// allowed name, or replace GROUP/USER/DEVICE responses to supply
    /// membership/role/ownership attributes that satisfy policy rules.
    ///
    /// Fix: When no key is pinned, reject the record outright instead of
    /// accepting it unverified. The caller (`cmd_listen`) must pass `--ns-key`
    /// for production use; the unverified path is now fail-closed.
    fn accept(&self, reply: &[u8], name: Option<&str>, record_type: u8) -> Option<VerifiedRecord> {
        let parsed = ns_verify::parse_query_reply(reply).ok()?;
        if parsed.type_byte != record_type {
            return None;
        }
        // The NS canonicalizes names to ASCII lowercase for lookup, so case
        // differences are the same name.
        if name.is_some_and(|n| !parsed.name.eq_ignore_ascii_case(n)) {
            return None;
        }
        match &self.key {
            // A dev/demo NS signs UNAUTHENTICATED registrations with its own
            // key too (`registered_unsigned`): that vouches for nothing.
            Some(key) => ns_verify::verify(&parsed, &[*key], unix_now())
                .ok()
                .filter(|record| !record.registered_unsigned()),
            // SEC-93: No key pinned — reject instead of accepting unverified.
            // The operator must pass `--ns-key` for production; unverified
            // records cannot be trusted to enforce policy.
            None => {
                debug!("SEC-93: rejecting unverified NS record (no --ns-key pinned)");
                None
            }
        }
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `0x05` pubkey reverse-lookup query, padded.
pub fn build_pubkey_query(pubkey_hex: &str) -> Vec<u8> {
    let mut q = vec![0x05];
    q.extend_from_slice(&(pubkey_hex.len() as u16).to_be_bytes());
    q.extend_from_slice(pubkey_hex.as_bytes());
    q.resize(q.len().max(NS_QUERY_PAD_BYTES), 0);
    q
}

/// `0x01` record query, padded.
pub fn build_record_query(name: &str, record_type: u8) -> Vec<u8> {
    let mut q = vec![0x01];
    q.extend_from_slice(&(name.len() as u16).to_be_bytes());
    q.extend_from_slice(name.as_bytes());
    q.push(record_type);
    q.resize(q.len().max(NS_QUERY_PAD_BYTES), 0);
    q
}

/// Encode a record exactly as the NS sends it (`<<0x02, Record.encode>>`),
/// signed with the Ed25519 key derived from `seed`. Test support for this
/// module and the gateway binary's tests; never used on a live path.
#[doc(hidden)]
pub fn encode_signed_reply_for_tests(
    seed: [u8; 32],
    name: &str,
    record_type: u8,
    data_cbor: &[u8],
    created_at: u64,
    ttl: u32,
) -> Vec<u8> {
    use ed25519_dalek::Signer;
    let mut canonical = vec![record_type];
    canonical.extend_from_slice(&(name.len() as u16).to_be_bytes());
    canonical.extend_from_slice(name.as_bytes());
    canonical.extend_from_slice(&(data_cbor.len() as u32).to_be_bytes());
    canonical.extend_from_slice(data_cbor);
    canonical.extend_from_slice(&created_at.to_be_bytes());
    canonical.extend_from_slice(&ttl.to_be_bytes()); // ttl:32
    canonical.extend_from_slice(&created_at.to_be_bytes()); // serial
    let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
    let sig = sk.sign(&canonical);
    let mut out = vec![0x02];
    out.extend_from_slice(&canonical);
    out.extend_from_slice(&64u16.to_be_bytes());
    out.extend_from_slice(&sig.to_bytes());
    out.extend_from_slice(&32u16.to_be_bytes());
    out.extend_from_slice(&sk.verifying_key().to_bytes());
    out
}

async fn raw_query(ns: SocketAddr, query: Vec<u8>, attempt_timeout: Duration) -> Option<Vec<u8>> {
    let bind = if ns.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let mut buf = vec![0u8; 65535];
    for attempt in 0..NS_QUERY_MAX_ATTEMPTS {
        // Fresh connected socket per attempt: the kernel drops datagrams from
        // any other sender, and a late reply to an earlier attempt cannot be
        // misread on a retry.
        if let Ok(sock) = UdpSocket::bind(bind).await {
            if sock.connect(ns).await.is_ok() && sock.send(&query).await.is_ok() {
                if let Ok(Ok(len)) = timeout(attempt_timeout, sock.recv(&mut buf)).await {
                    return Some(buf[..len].to_vec());
                }
            }
        }
        if attempt + 1 < NS_QUERY_MAX_ATTEMPTS {
            let backoff_ms = 100u64.saturating_mul((attempt as u64) + 1);
            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const NS_SEED: [u8; 32] = [0x42; 32];
    const OTHER_SEED: [u8; 32] = [0x27; 32];
    const PEER: &str = "aa11bb22cc33dd44ee55ff66aa11bb22cc33dd44ee55ff66aa11bb22cc33dd44";
    const VICTIM: &str = "0000111122223333444455556666777788889999aaaabbbbccccddddeeeeffff";

    fn key_of(seed: [u8; 32]) -> [u8; 32] {
        ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes()
    }

    fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn cbor(pairs: &[(&str, ciborium::value::Value)]) -> Vec<u8> {
        let map = ciborium::value::Value::Map(
            pairs
                .iter()
                .map(|(k, v)| (ciborium::value::Value::Text((*k).into()), v.clone()))
                .collect(),
        );
        let mut out = Vec::new();
        ciborium::ser::into_writer(&map, &mut out).unwrap();
        out
    }

    fn text(s: &str) -> ciborium::value::Value {
        ciborium::value::Value::Text(s.into())
    }

    fn signed_reply(
        seed: [u8; 32],
        name: &str,
        rtype: u8,
        data: &[u8],
        created_at: u64,
        ttl: u32,
    ) -> Vec<u8> {
        encode_signed_reply_for_tests(seed, name, rtype, data, created_at, ttl)
    }

    fn key_record(seed: [u8; 32], name: &str, bound_pubkey: &str) -> Vec<u8> {
        signed_reply(
            seed,
            name,
            RECORD_KEY,
            &cbor(&[("public_key", text(bound_pubkey))]),
            now(),
            86_400,
        )
    }

    /// A real UDP "NS" that answers the first query with `reply` and hands
    /// the query back. Spawned BEFORE the lookup runs (no deadlock).
    async fn fake_ns(reply: Vec<u8>) -> (SocketAddr, tokio::task::JoinHandle<Vec<u8>>) {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let h = tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            let (n, from) = sock.recv_from(&mut buf).await.unwrap();
            sock.send_to(&reply, from).await.unwrap();
            buf[..n].to_vec()
        });
        (addr, h)
    }

    fn pinned() -> VerifiedNsLookup {
        VerifiedNsLookup::from_key(Some(key_of(NS_SEED)))
    }

    // ── pubkey -> name (the identity binding) ──────────────────────────

    #[tokio::test]
    async fn pubkey_name_accepts_a_signed_key_record_binding_this_key() {
        let (ns, q) = fake_ns(key_record(NS_SEED, "laptop.acme.ztlp", PEER)).await;
        assert_eq!(
            pinned().pubkey_name(ns, PEER).await.as_deref(),
            Some("laptop.acme.ztlp")
        );
        let q = q.await.unwrap();
        assert_eq!(q[0], 0x05);
        assert_eq!(q.len(), NS_QUERY_PAD_BYTES, "query padded");
    }

    /// The attack #128 is about: a validly NS-signed KEY record for a
    /// VICTIM's device, replayed as the answer for the attacker's key.
    #[tokio::test]
    async fn pubkey_name_rejects_a_signed_record_bound_to_another_key() {
        let (ns, _q) = fake_ns(key_record(NS_SEED, "ceo-laptop.acme.ztlp", VICTIM)).await;
        assert_eq!(pinned().pubkey_name(ns, PEER).await, None);
    }

    #[tokio::test]
    async fn pubkey_name_rejects_a_record_signed_by_another_key() {
        let (ns, _q) = fake_ns(key_record(OTHER_SEED, "laptop.acme.ztlp", PEER)).await;
        assert_eq!(pinned().pubkey_name(ns, PEER).await, None);
    }

    /// SEC-93: Legacy mode (no `--ns-key`) now rejects unverified records.
    /// Previously this test asserted that legacy mode accepts a KEY record
    /// signed by an arbitrary signer; that allowed an attacker on the network
    /// path to bind their tunnel key to an allowed name. Fail-closed: the
    /// operator must pass `--ns-key` for production.
    #[tokio::test]
    async fn pubkey_name_binding_is_checked_in_legacy_mode_too() {
        let (ns, _q) = fake_ns(key_record(OTHER_SEED, "ceo-laptop.acme.ztlp", VICTIM)).await;
        assert_eq!(
            VerifiedNsLookup::default().pubkey_name(ns, PEER).await,
            None
        );
        let (ns, _q) = fake_ns(key_record(OTHER_SEED, "laptop.acme.ztlp", PEER)).await;
        assert_eq!(
            VerifiedNsLookup::default()
                .pubkey_name(ns, PEER)
                .await
                .as_deref(),
            None,
            "SEC-93: legacy mode now rejects unverified records too"
        );
    }

    #[tokio::test]
    async fn pubkey_name_key_comparison_ignores_hex_case() {
        let (ns, _q) = fake_ns(key_record(
            NS_SEED,
            "laptop.acme.ztlp",
            &PEER.to_uppercase(),
        ))
        .await;
        assert_eq!(
            pinned().pubkey_name(ns, PEER).await.as_deref(),
            Some("laptop.acme.ztlp")
        );
    }

    #[tokio::test]
    async fn pubkey_name_not_found_reply_is_none() {
        let mut nf = vec![0x03];
        nf.extend_from_slice(&(PEER.len() as u16).to_be_bytes());
        nf.extend_from_slice(PEER.as_bytes());
        nf.push(0);
        let (ns, _q) = fake_ns(nf).await;
        assert_eq!(pinned().pubkey_name(ns, PEER).await, None);
    }

    // ── DEVICE / USER / GROUP records ──────────────────────────────────

    #[tokio::test]
    async fn record_accepts_a_signed_record_and_reads_fields() {
        let data = cbor(&[(
            "members",
            ciborium::value::Value::Array(vec![text("a@acme.ztlp"), text("b@acme.ztlp")]),
        )]);
        let (ns, q) = fake_ns(signed_reply(
            NS_SEED,
            "eng.acme.ztlp",
            RECORD_GROUP,
            &data,
            now(),
            86_400,
        ))
        .await;
        let rec = pinned()
            .record(ns, "eng.acme.ztlp", RECORD_GROUP)
            .await
            .unwrap();
        assert_eq!(
            rec.data_str_array("members").unwrap(),
            vec!["a@acme.ztlp", "b@acme.ztlp"]
        );
        let q = q.await.unwrap();
        assert_eq!((q[0], q.len()), (0x01, NS_QUERY_PAD_BYTES));
    }

    #[tokio::test]
    async fn record_rejects_wrong_signer_name_or_type() {
        let owner = cbor(&[("owner", text("a@acme.ztlp"))]);
        let (ns, _q) = fake_ns(signed_reply(
            OTHER_SEED,
            "pc.acme.ztlp",
            RECORD_DEVICE,
            &owner,
            now(),
            86_400,
        ))
        .await;
        assert!(
            pinned()
                .record(ns, "pc.acme.ztlp", RECORD_DEVICE)
                .await
                .is_none(),
            "signer"
        );
        let (ns, _q) = fake_ns(signed_reply(
            NS_SEED,
            "other.acme.ztlp",
            RECORD_DEVICE,
            &owner,
            now(),
            86_400,
        ))
        .await;
        assert!(
            pinned()
                .record(ns, "pc.acme.ztlp", RECORD_DEVICE)
                .await
                .is_none(),
            "name"
        );
        let (ns, _q) = fake_ns(signed_reply(
            NS_SEED,
            "pc.acme.ztlp",
            RECORD_USER,
            &owner,
            now(),
            86_400,
        ))
        .await;
        assert!(
            pinned()
                .record(ns, "pc.acme.ztlp", RECORD_DEVICE)
                .await
                .is_none(),
            "type"
        );
    }

    #[tokio::test]
    async fn record_rejects_an_expired_record_in_both_modes() {
        let owner = cbor(&[("owner", text("a@acme.ztlp"))]);
        let old = now() - 10_000;
        let (ns, _q) = fake_ns(signed_reply(
            NS_SEED,
            "pc.acme.ztlp",
            RECORD_DEVICE,
            &owner,
            old,
            60,
        ))
        .await;
        assert!(pinned()
            .record(ns, "pc.acme.ztlp", RECORD_DEVICE)
            .await
            .is_none());
        let (ns, _q) = fake_ns(signed_reply(
            NS_SEED,
            "pc.acme.ztlp",
            RECORD_DEVICE,
            &owner,
            old,
            60,
        ))
        .await;
        assert!(VerifiedNsLookup::default()
            .record(ns, "pc.acme.ztlp", RECORD_DEVICE)
            .await
            .is_none());
    }

    /// SEC-93: Legacy mode (no `--ns-key`) now rejects unverified records.
    /// Previously this test asserted that legacy mode accepts a record signed
    /// by an arbitrary (unpinned) signer; that allowed an attacker on the
    /// network path to supply GROUP/USER/DEVICE membership and role attributes
    /// that satisfy policy rules. Fail-closed: the operator must pass
    /// `--ns-key` for production.
    #[tokio::test]
    async fn legacy_mode_rejects_an_unpinned_signer() {
        let owner = cbor(&[("owner", text("a@acme.ztlp"))]);
        let (ns, _q) = fake_ns(signed_reply(
            OTHER_SEED,
            "pc.acme.ztlp",
            RECORD_DEVICE,
            &owner,
            now(),
            86_400,
        ))
        .await;
        assert!(
            VerifiedNsLookup::default()
                .record(ns, "pc.acme.ztlp", RECORD_DEVICE)
                .await
                .is_none(),
            "SEC-93: legacy mode now rejects unverified records too"
        );
    }

    #[tokio::test]
    async fn a_truncated_reply_cannot_verify() {
        let owner = cbor(&[("owner", text("a@acme.ztlp"))]);
        let full = signed_reply(
            NS_SEED,
            "pc.acme.ztlp",
            RECORD_DEVICE,
            &owner,
            now(),
            86_400,
        );
        let mut truncated = vec![0x02, 0x01];
        truncated.extend_from_slice(&full[1..full.len() / 2]);
        let (ns, _q) = fake_ns(truncated).await;
        assert!(pinned()
            .record(ns, "pc.acme.ztlp", RECORD_DEVICE)
            .await
            .is_none());
    }

    #[tokio::test]
    async fn no_reply_is_none_not_a_hang() {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap(); // never answers
        let ns = sock.local_addr().unwrap();
        let t0 = std::time::Instant::now();
        assert!(pinned()
            .record(ns, "pc.acme.ztlp", RECORD_DEVICE)
            .await
            .is_none());
        assert!(t0.elapsed() < NS_QUERY_TIMEOUT + Duration::from_secs(2));
    }

    /// CodeRabbit #131: the NS looks names up case-insensitively
    /// (`NameValidator.canonicalize`), so a mixed-case rule name gets the
    /// stored spelling back; that is the same name, not a mismatch.
    #[tokio::test]
    async fn record_name_match_ignores_ascii_case() {
        let owner = cbor(&[("owner", text("a@acme.ztlp"))]);
        let (ns, _q) = fake_ns(signed_reply(
            NS_SEED,
            "eng.acme.ztlp",
            RECORD_GROUP,
            &owner,
            now(),
            86_400,
        ))
        .await;
        assert!(pinned()
            .record(ns, "Eng.ACME.ztlp", RECORD_GROUP)
            .await
            .is_some());
    }

    /// CodeRabbit #131: a dev/demo NS signs records from UNAUTHENTICATED
    /// registrations with its own key and marks them `registered_unsigned`;
    /// that signature vouches for nothing, so a pinned gateway rejects them
    /// (as the agent does).
    ///
    /// SEC-93 update: Legacy mode (no `--ns-key`) now ALSO rejects them.
    /// Previously legacy mode accepted unverified records, but that allowed
    /// an attacker on the network path to replace KEY/GROUP/USER/DEVICE
    /// responses and bind their own tunnel key to an allowed name or supply
    /// membership/role attributes that satisfy policy rules. Fail-closed:
    /// the operator must pass `--ns-key` for production.
    #[tokio::test]
    async fn pinned_mode_rejects_records_from_unauthenticated_registrations() {
        let data = cbor(&[
            ("public_key", text(PEER)),
            ("registered_unsigned", ciborium::value::Value::Bool(true)),
        ]);
        let reply = signed_reply(
            NS_SEED,
            "laptop.acme.ztlp",
            RECORD_KEY,
            &data,
            now(),
            86_400,
        );
        let (ns, _q) = fake_ns(reply.clone()).await;
        assert_eq!(pinned().pubkey_name(ns, PEER).await, None, "pinned");
        let (ns, _q) = fake_ns(reply).await;
        assert_eq!(
            VerifiedNsLookup::default()
                .pubkey_name(ns, PEER)
                .await
                .as_deref(),
            None,
            "SEC-93: legacy mode now rejects unverified records too"
        );
    }

    // ── --ns-key parsing ────────────────────────────────────────────────

    #[test]
    fn ns_key_parsing() {
        let good = hex::encode(key_of(NS_SEED));
        assert_eq!(parse_ns_key_hex(&good).unwrap(), key_of(NS_SEED));
        assert_eq!(
            parse_ns_key_hex(&format!("  {}\n", good.to_uppercase())).unwrap(),
            key_of(NS_SEED)
        );
        assert!(parse_ns_key_hex("nothex").is_err());
        assert!(parse_ns_key_hex("abcd").is_err());
        assert!(parse_ns_key_hex(&"00".repeat(33)).is_err());
    }

    // ── GH #154: UDP retry + positive TTL cache ─────────────────────────

    async fn counting_ns(
        drop_first: usize,
        reply: Vec<u8>,
    ) -> (SocketAddr, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let count = std::sync::Arc::new(AtomicUsize::new(0));
        let c = count.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((_len, peer)) = sock.recv_from(&mut buf).await {
                let n = c.fetch_add(1, Ordering::SeqCst);
                if n >= drop_first {
                    let _ = sock.send_to(&reply, peer).await;
                }
            }
        });
        (addr, count)
    }

    #[tokio::test]
    async fn pubkey_name_retries_after_two_dropped_udp_packets() {
        use std::sync::atomic::Ordering;
        let data = cbor(&[("public_key", text(PEER))]);
        let reply = signed_reply(
            NS_SEED,
            "laptop.example.ztlp",
            RECORD_KEY,
            &data,
            now(),
            3600,
        );
        let (ns, count) = counting_ns(2, reply).await;
        let lookup = VerifiedNsLookup::with_timeouts(
            Some(key_of(NS_SEED)),
            Duration::from_secs(30),
            Duration::from_millis(80),
        );
        assert_eq!(
            lookup.pubkey_name(ns, PEER).await.as_deref(),
            Some("laptop.example.ztlp")
        );
        assert_eq!(count.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn record_retries_after_dropped_udp_packet() {
        use std::sync::atomic::Ordering;
        let data = cbor(&[("owner", text("alice@example.ztlp"))]);
        let reply = signed_reply(
            NS_SEED,
            "laptop.example.ztlp",
            RECORD_DEVICE,
            &data,
            now(),
            3600,
        );
        let (ns, count) = counting_ns(1, reply).await;
        let lookup = VerifiedNsLookup::with_timeouts(
            Some(key_of(NS_SEED)),
            Duration::from_secs(30),
            Duration::from_millis(80),
        );
        let rec = lookup
            .record(ns, "laptop.example.ztlp", RECORD_DEVICE)
            .await
            .expect("should succeed on retry");
        assert_eq!(rec.data_str("owner").as_deref(), Some("alice@example.ztlp"));
        assert_eq!(count.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn positive_results_cached_across_clones_and_refreshed_after_ttl() {
        use std::sync::atomic::Ordering;
        let data = cbor(&[("public_key", text(PEER))]);
        let reply = signed_reply(
            NS_SEED,
            "laptop.example.ztlp",
            RECORD_KEY,
            &data,
            now(),
            3600,
        );
        let (ns, count) = counting_ns(0, reply).await;

        let lookup = VerifiedNsLookup::with_timeouts(
            Some(key_of(NS_SEED)),
            Duration::from_millis(120),
            Duration::from_millis(80),
        );
        let lookup_clone = lookup.clone();

        // First call hits NS; second call on a clone hits the shared cache.
        assert_eq!(
            lookup.pubkey_name(ns, PEER).await.as_deref(),
            Some("laptop.example.ztlp")
        );
        assert_eq!(
            lookup_clone
                .pubkey_name(ns, &PEER.to_uppercase())
                .await
                .as_deref(),
            Some("laptop.example.ztlp")
        );
        assert_eq!(count.load(Ordering::SeqCst), 1);

        // After TTL expires, next call re-queries NS.
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(
            lookup.pubkey_name(ns, PEER).await.as_deref(),
            Some("laptop.example.ztlp")
        );
        assert_eq!(count.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn not_found_is_not_retried_and_not_cached() {
        use std::sync::atomic::Ordering;
        // 0x03 = explicit NOT_FOUND
        let (ns, count) = counting_ns(0, vec![0x03]).await;
        let lookup = VerifiedNsLookup::with_timeouts(
            Some(key_of(NS_SEED)),
            Duration::from_secs(30),
            Duration::from_millis(80),
        );
        assert_eq!(lookup.pubkey_name(ns, PEER).await, None);
        // Must NOT retry on an explicit NOT_FOUND reply.
        assert_eq!(count.load(Ordering::SeqCst), 1);
        // Must NOT cache negative results: second call queries NS again.
        assert_eq!(lookup.pubkey_name(ns, PEER).await, None);
        assert_eq!(count.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn bad_signature_is_not_retried_and_not_cached() {
        use std::sync::atomic::Ordering;
        let data = cbor(&[("public_key", text(PEER))]);
        let forged = signed_reply(
            OTHER_SEED,
            "laptop.example.ztlp",
            RECORD_KEY,
            &data,
            now(),
            3600,
        );
        let (ns, count) = counting_ns(0, forged).await;
        let lookup = VerifiedNsLookup::with_timeouts(
            Some(key_of(NS_SEED)),
            Duration::from_secs(30),
            Duration::from_millis(80),
        );
        assert_eq!(lookup.pubkey_name(ns, PEER).await, None);
        assert_eq!(count.load(Ordering::SeqCst), 1);
        assert_eq!(lookup.pubkey_name(ns, PEER).await, None);
        assert_eq!(count.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn cache_caps_entry_lifetime_by_record_remaining_ttl() {
        use std::sync::atomic::Ordering;
        let data = cbor(&[("public_key", text(PEER))]);
        // Record TTL is 1s, while lookup cache TTL is 30s.
        let reply = signed_reply(NS_SEED, "laptop.example.ztlp", RECORD_KEY, &data, now(), 1);
        let (ns, count) = counting_ns(0, reply).await;
        let lookup = VerifiedNsLookup::with_timeouts(
            Some(key_of(NS_SEED)),
            Duration::from_secs(30),
            Duration::from_millis(80),
        );
        assert_eq!(
            lookup.pubkey_name(ns, PEER).await.as_deref(),
            Some("laptop.example.ztlp")
        );
        assert_eq!(count.load(Ordering::SeqCst), 1);
        tokio::time::sleep(Duration::from_millis(1150)).await;
        // Cached entry must have expired after 1s even though cache_ttl=30s;
        // re-querying returns None because the record itself is now expired.
        assert_eq!(lookup.pubkey_name(ns, PEER).await, None);
        assert_eq!(count.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn padded_record_name_never_hits_unpadded_cache_entry() {
        use std::sync::atomic::Ordering;
        let data = cbor(&[(
            "members",
            ciborium::value::Value::Array(vec![text("alice@example.ztlp")]),
        )]);
        let reply = signed_reply(
            NS_SEED,
            "eng.example.ztlp",
            RECORD_GROUP,
            &data,
            now(),
            3600,
        );
        let (ns, count) = counting_ns(0, reply).await;
        let lookup = VerifiedNsLookup::with_timeouts(
            Some(key_of(NS_SEED)),
            Duration::from_secs(30),
            Duration::from_millis(80),
        );
        // Warm cache for the real unpadded group name.
        assert!(lookup
            .record(ns, "eng.example.ztlp", RECORD_GROUP)
            .await
            .is_some());
        assert_eq!(count.load(Ordering::SeqCst), 1);
        // A whitespace-padded name must miss cache, query NS, and fail accept().
        assert!(lookup
            .record(ns, " eng.example.ztlp ", RECORD_GROUP)
            .await
            .is_none());
        assert_eq!(count.load(Ordering::SeqCst), 2);
    }
}
