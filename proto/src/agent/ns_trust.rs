//! Trusted name-server keys (NS-anchored gateway trust, Phase 2).
//!
//! Machine-managed file `~/.ztlp/ns_trust.toml`, next to `agent.toml`:
//!
//! ```toml
//! # Managed by ztlp (enrollment token + home-signed NSSET). Do not edit.
//! [[server]]
//! addr  = "203.0.113.10:23096"
//! key   = "<64 hex Ed25519 public key>"
//! zones = ["example.ztlp", "example-app.ztlp"]
//! home  = true
//! ```
//!
//! Kept out of `agent.toml` on purpose: that file is generated from a
//! hand-formatted template and hand-tuned by operators (NSSET updates would
//! have to rewrite it hourly), and any parse error there silently falls back
//! to defaults, which would quietly turn strict mode off. Here a malformed
//! file is an error the caller must surface, never "no trust".
//!
//! `strict` is derived, not configured: a device is strict for a name as
//! soon as it trusts ANY key for a zone covering that name.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// One trusted name server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NsServerTrust {
    pub addr: String,
    pub key: [u8; 32],
    /// The device's home server (key from the enrollment token). Only the
    /// home key may vouch for other servers (NSSET, Phase 3).
    pub home: bool,
    /// PR #205 review fix #4 (SEC-82 follow-up): the home-issued
    /// authorizations for this delegate — ONE entry per (key, zone) grant,
    /// each with its own NSSET expiration. A server serving two zones is
    /// trusted for each zone exactly until THAT zone's authorizing NSSET
    /// lapses: refreshing zone B's NSSET can no longer extend zone A's
    /// authorization (the old single `grant_expires_at` field overwrote it
    /// on every merge), and a shorter zone-B grant can no longer reject a
    /// still-authorized zone-A delegate too early.
    ///
    /// Empty for the home server (authorized out of band by the enrollment
    /// token, never expiring). A delegate whose expiration was never
    /// stored (legacy file / failed refresh) counts as expired until a
    /// fresh home-signed NSSET stores one — see
    /// [`NsServerTrust::grant_valid_for`].
    ///
    /// Not a serde field: persistence goes through `ServerRepr`/TOML
    /// (below), which carries `grants` explicitly.
    pub grants: Vec<ZoneGrant>,
}

/// One (key, zone) delegation with its own NSSET expiration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneGrant {
    /// Lowercase, no trailing dot.
    pub zone: String,
    /// Unix time (seconds) after which this zone's authorization lapses
    /// (`created_at + ttl` of the authorizing NSSET record). `None` =
    /// expiration never stored — treat as expired (renewal required).
    pub expires_at: Option<u64>,
}

impl NsServerTrust {
    /// Zones this server's key is trusted for (lowercase, no trailing
    /// dot), derived from [`NsServerTrust::grants`].
    pub fn zones(&self) -> Vec<String> {
        self.grants.iter().map(|g| g.zone.clone()).collect()
    }

    /// SEC-82 + PR #205 fix #4: is this server's delegation for `zone`
    /// still valid at unix time `now`?
    ///
    /// - home server: never expires (enrollment-token provenance);
    /// - `expires_at = Some(t)`: valid while `now < t`;
    /// - `expires_at = None`: UNKNOWN provenance — a delegate whose
    ///   expiration was never stored must be renewed by a fresh
    ///   home-signed NSSET before it may anchor answers again, so it
    ///   counts as expired.
    pub fn grant_valid_for(&self, zone: &str, now: u64) -> bool {
        if self.home {
            return true;
        }
        self.grants
            .iter()
            .any(|g| g.zone == zone && g.expires_at.is_some_and(|exp| now < exp))
    }

    /// Is ANY of this server's zone grants still valid at `now`?
    pub fn grant_valid_at(&self, now: u64) -> bool {
        if self.home {
            return true;
        }
        self.grants
            .iter()
            .any(|g| g.expires_at.is_some_and(|exp| now < exp))
    }
}

/// All trusted name servers of this device.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NsTrustStore {
    pub servers: Vec<NsServerTrust>,
}

/// Error loading the trust file. A present-but-bad file must not read as
/// "no trust" (that would silently disable strict mode).
#[derive(Debug)]
pub enum NsTrustError {
    Io(std::io::Error),
    Parse(String),
}

impl std::fmt::Display for NsTrustError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "ns_trust.toml: {e}"),
            Self::Parse(e) => write!(f, "ns_trust.toml is invalid: {e}"),
        }
    }
}

impl std::error::Error for NsTrustError {}

pub const FILE_NAME: &str = "ns_trust.toml";

/// `~/.ztlp/ns_trust.toml`.
pub fn default_path() -> PathBuf {
    super::config::ztlp_state_dir()
        .join(".ztlp")
        .join(FILE_NAME)
}

fn normalize_zone(z: &str) -> String {
    z.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// `name` is `zone` or a label-aligned subdomain of it.
///
/// PR #205 review fix #9: made `pub` so `daemon.rs`'s cached-dial grant-
/// liveness check can reuse the same covering-zone logic.
pub fn zone_covers(zone: &str, name: &str) -> bool {
    let name = normalize_zone(name);
    name == zone
        || name
            .strip_suffix(zone)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

impl NsTrustStore {
    /// Load `path`. Missing file = empty store (legacy device). Present but
    /// unreadable or malformed = error.
    pub fn load(path: &Path) -> Result<Self, NsTrustError> {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::from_toml(&text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(NsTrustError::Io(e)),
        }
    }

    /// Parse TOML text.
    pub fn from_toml(text: &str) -> Result<Self, NsTrustError> {
        let repr: FileRepr =
            toml::from_str(text).map_err(|e| NsTrustError::Parse(e.to_string()))?;
        let mut servers = Vec::with_capacity(repr.server.len());
        for (i, r) in repr.server.into_iter().enumerate() {
            let key: [u8; 32] = hex::decode(r.key.trim())
                .ok()
                .and_then(|b| b.try_into().ok())
                .ok_or_else(|| {
                    NsTrustError::Parse(format!(
                        "server {} ({}): key must be 64 hex chars",
                        i + 1,
                        r.addr
                    ))
                })?;
            // PR #205 review fix #4: one grant entry per zone, each
            // carrying its own NSSET expiration. Legacy files wrote a
            // single `zones` + `grant_expires_at` pair; those are read as
            // one shared expiration across the listed zones (the old,
            // overwriting semantics) until the next refresh rewrites them.
            let zones: Vec<String> = r
                .zones
                .iter()
                .map(|z| normalize_zone(z))
                .filter(|z| !z.is_empty())
                .collect();
            if zones.is_empty() && r.grants.is_empty() {
                return Err(NsTrustError::Parse(format!(
                    "server {} ({}): zones must not be empty",
                    i + 1,
                    r.addr
                )));
            }
            let grants: Vec<ZoneGrant> = if !r.grants.is_empty() {
                r.grants
                    .into_iter()
                    .map(|g| ZoneGrant {
                        zone: normalize_zone(&g.zone),
                        expires_at: g.expires_at,
                    })
                    .filter(|g| !g.zone.is_empty())
                    .collect()
            } else {
                zones
                    .iter()
                    .map(|z| ZoneGrant {
                        zone: z.clone(),
                        // SEC-82: the home server's authorization comes
                        // from the enrollment token (out of band) and
                        // never expires; delegates always carry the
                        // authorizing NSSET's expiry (merge_nsset sets
                        // it from the verified record).
                        expires_at: if r.home { None } else { r.grant_expires_at },
                    })
                    .collect()
            };
            // PR #205 review fix #7: the guard above checks the RAW arrays,
            // but normalization can remove every entry (e.g. `grants =
            // [{ zone = "." }]` — "." normalizes to "" and is dropped,
            // leaving an empty vector while the raw array was nonempty).
            // A server whose CONSTRUCTED grants are empty would save as
            // empty zones+grants and then fail this very guard on reload,
            // breaking the load/save round trip. Reject at parse time
            // instead: a server with no usable zone is not usable.
            if grants.is_empty() {
                return Err(NsTrustError::Parse(format!(
                    "server {} ({}): no usable zone grants after normalization",
                    i + 1,
                    r.addr
                )));
            }
            servers.push(NsServerTrust {
                addr: r.addr,
                key,
                home: r.home,
                grants,
            });
        }
        if servers.iter().filter(|s| s.home).count() > 1 {
            return Err(NsTrustError::Parse("more than one home server".into()));
        }
        Ok(Self { servers })
    }

    /// Serialize to TOML text (with the "managed" header).
    pub fn to_toml(&self) -> String {
        let repr = FileRepr {
            server: self
                .servers
                .iter()
                .map(|s| ServerRepr {
                    addr: s.addr.clone(),
                    key: hex::encode(s.key),
                    home: s.home,
                    // PR #205 fix #4: per-zone grants, each with its own
                    // expiration. The legacy flat `zones`/`grant_expires_at`
                    // pair is NOT written for delegates (the home server
                    // keeps `zones` for human readability; its grants are
                    // empty).
                    zones: if s.home { s.zones() } else { Vec::new() },
                    grant_expires_at: None,
                    grants: s
                        .grants
                        .iter()
                        .map(|g| GrantRepr {
                            zone: g.zone.clone(),
                            expires_at: g.expires_at,
                        })
                        .collect(),
                })
                .collect(),
        };
        let body = toml::to_string(&repr).expect("plain strings/bools always serialize");
        format!("# Managed by ztlp (enrollment token + home-signed NSSET). Do not edit.\n\n{body}")
    }

    /// Atomically write `path` (temp file + rename).
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension(format!("toml.tmp{}", std::process::id()));
        std::fs::write(&tmp, self.to_toml())?;
        std::fs::rename(&tmp, path).inspect_err(|_| {
            let _ = std::fs::remove_file(&tmp);
        })
    }

    /// The home server, if enrolled with a name-server key.
    pub fn home(&self) -> Option<&NsServerTrust> {
        self.servers.iter().find(|s| s.home)
    }

    /// True iff some trusted server lists a zone covering `name` AND its
    /// home-issued delegation for the covering zone is still valid at this
    /// instant (SEC-82: strictness is derived from LIVE grants only).
    pub fn strict_for(&self, name: &str) -> bool {
        self.strict_for_at(name, now_unix())
    }

    /// [`strict_for`] with an explicit unix-time `now` (tests).
    pub fn strict_for_at(&self, name: &str, now: u64) -> bool {
        self.servers.iter().any(|s| {
            s.zones()
                .iter()
                .any(|z| zone_covers(z, name) && s.grant_valid_for(z, now))
        })
    }

    /// PR #205 review fix #8 (CodeRabbit security): keep strict mode when a
    /// configured delegate EXPIRES. The old `strict_for` derived strictness
    /// from LIVE grants only, so an expired (or never-stored) delegate's
    /// zone would silently drop the device out of strict mode for names it
    /// once covered — `ns_resolve` would then select the unsigned resolver
    /// and return `RecordState::Unverified { strict: false }`, and without a
    /// cert pin the TOFU policy would accept an attacker-supplied address.
    ///
    /// This variant derives strictness from CONFIGURED zone coverage (any
    /// zone listed by any server, live or expired). Expired keys are still
    /// filtered from `anchors_for` (a former delegate cannot keep authorizing
    /// answers), but the namespace stays strict so an unsigned answer is
    /// REFUSED rather than silently accepted. An empty legacy store keeps its
    /// current (non-strict) behavior.
    pub fn strict_for_configured(&self, name: &str) -> bool {
        self.servers
            .iter()
            .any(|s| s.zones().iter().any(|z| zone_covers(z, name)))
    }

    /// PR #205 review fix #8 (CodeRabbit security): when a configured
    /// delegate's grant EXPIRES (or was never stored), the namespace must
    /// KEEP strict mode for that delegate's zones — an expired grant must
    /// not silently downgrade the device to unverified/TOFU for names the
    /// delegate once covered. An attacker controlling the NS reply could
    /// then supply an unsigned address.
    ///
    /// This returns ALL configured zones (live or expired) so callers can
    /// derive strictness from CONFIGURED coverage, not just live grants.
    pub fn configured_zones(&self) -> Vec<String> {
        let mut zones: Vec<String> = Vec::new();
        for s in &self.servers {
            for z in s.zones() {
                if !zones.contains(&z) {
                    zones.push(z);
                }
            }
        }
        zones
    }

    /// Keys trusted for `name` (every server whose zones cover it AND
    /// whose home-issued delegation for the covering zone is still valid
    /// at this instant).
    ///
    /// SEC-82 (CR-73) + PR #205 review fix #4: expired delegates —
    /// including delegates whose authorizing NSSET expiration was never
    /// stored (legacy file / failed refresh) — are EXCLUDED per ZONE, so
    /// a former delegate cannot keep authorizing namespace answers after
    /// its home-issued authorization lapsed, even after a restart or a
    /// failed refresh; and one zone's renewal can never extend another
    /// zone's authorization. The home anchor is never affected
    /// (enrollment-token provenance).
    pub fn anchors_for(&self, name: &str) -> Vec<[u8; 32]> {
        self.anchors_for_at(name, now_unix())
    }

    /// [`anchors_for`] with an explicit unix-time `now` (tests).
    pub fn anchors_for_at(&self, name: &str, now: u64) -> Vec<[u8; 32]> {
        let mut keys: Vec<[u8; 32]> = Vec::new();
        for s in &self.servers {
            if s.zones()
                .iter()
                .any(|z| zone_covers(z, name) && s.grant_valid_for(z, now))
                && !keys.contains(&s.key)
            {
                keys.push(s.key);
            }
        }
        keys
    }
}

/// Current unix time in seconds (SEC-82 grant-expiry clock). Saturates to
/// 0 on a system clock before the epoch rather than failing.
pub(super) fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `ns_trust.toml` at the default path, re-read only when its mtime
/// changes (the dial path consults it per connection). A missing file is
/// the empty legacy store; an unreadable/malformed file is returned as an
/// error every time (never silently "no trust").
pub fn load_cached() -> Result<NsTrustStore, String> {
    load_cached_from(&default_path())
}

/// [`load_cached`] for an explicit path (tests).
pub fn load_cached_from(path: &Path) -> Result<NsTrustStore, String> {
    type Slot = Option<(PathBuf, Option<std::time::SystemTime>, NsTrustStore)>;
    static CACHE: std::sync::Mutex<Slot> = std::sync::Mutex::new(None);
    let mtime = std::fs::metadata(path).and_then(|m| m.modified()).ok();
    if let Ok(g) = CACHE.lock() {
        if let Some((p, m, store)) = g.as_ref() {
            if p == path && *m == mtime && mtime.is_some() {
                return Ok(store.clone());
            }
        }
    }
    let store = NsTrustStore::load(path).map_err(|e| e.to_string())?;
    if let Ok(mut g) = CACHE.lock() {
        *g = Some((path.to_path_buf(), mtime, store.clone()));
    }
    Ok(store)
}

/// Summary of a device's name-server trust, for logs and `status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustStatus {
    /// Enrolled with a name-server key: answers are verified.
    Verified { home: String, servers: usize },
    /// No key (token without 0x10): legacy, answers are not verified.
    Legacy,
    /// The trust file exists but cannot be used.
    Invalid(String),
}

impl TrustStatus {
    /// Classify a `load` result.
    pub fn of(loaded: &Result<NsTrustStore, NsTrustError>) -> Self {
        match loaded {
            Ok(s) => match s.home() {
                Some(h) => Self::Verified {
                    home: h.addr.clone(),
                    servers: s.servers.len(),
                },
                None => Self::Legacy,
            },
            Err(e) => Self::Invalid(e.to_string()),
        }
    }

    /// Short machine value for `status` JSON.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Verified { .. } => "verified",
            Self::Legacy => "legacy",
            Self::Invalid(_) => "invalid",
        }
    }

    /// Human message for the agent's startup log.
    pub fn message(&self) -> String {
        match self {
            Self::Verified { home, servers } => format!(
                "name-server answers are verified (home {home}, {servers} trusted server(s))"
            ),
            Self::Legacy => "enrolled without a name-server key: name-server answers are NOT \
                 verified. Re-enroll with a token made by `ztlp admin enroll --ns-key`."
                .to_string(),
            Self::Invalid(e) => format!("name-server trust file unusable: {e}"),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct FileRepr {
    #[serde(default)]
    server: Vec<ServerRepr>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerRepr {
    addr: String,
    key: String,
    /// Legacy flat zone list (pre-PR-#205 files). Still READ for older
    /// stores; a fresh save writes `zones` only for the home server and
    /// per-zone `grants` for everyone.
    #[serde(default)]
    zones: Vec<String>,
    #[serde(default)]
    home: bool,
    /// SEC-82 (CR-73): unix seconds after which this delegate's
    /// home-issued NSSET authorization expires (legacy flat form: ONE
    /// expiration shared by every zone in `zones`). Optional: absent on
    /// the home server and on files written by older builds (such
    /// delegates are excluded from anchor selection until renewed — see
    /// [`NsServerTrust::grant_valid_for`]).
    #[serde(default)]
    grant_expires_at: Option<u64>,
    /// PR #205 review fix #4: per-zone authorizations, each with its own
    /// NSSET expiration. Written by fresh saves; absent in legacy files.
    #[serde(default)]
    grants: Vec<GrantRepr>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantRepr {
    zone: String,
    /// `None` = expiration never stored (treated as expired until a
    /// fresh NSSET stores one).
    #[serde(default)]
    expires_at: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    const K1: &str = "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12";
    const K2: &str = "73193631c65c8252184a64b419dc1b5007021ba70eb531697f9b816596d986c9";

    fn key(h: &str) -> [u8; 32] {
        hex::decode(h).unwrap().try_into().unwrap()
    }

    fn sample() -> String {
        format!(
            r#"
[[server]]
addr  = "203.0.113.10:23096"
key   = "{K1}"
zones = ["example.ztlp", "example-app.ztlp."]
home  = true

[[server]]
addr  = "203.0.113.20:23096"
key   = "{K2}"
zones = ["customers.ztlp"]
"#
        )
    }

    #[test]
    fn parses_servers_and_normalizes_zones() {
        let s = NsTrustStore::from_toml(&sample()).unwrap();
        assert_eq!(s.servers.len(), 2);
        assert_eq!(s.servers[0].key, key(K1));
        assert_eq!(
            s.servers[0].zones(),
            vec!["example.ztlp", "example-app.ztlp"]
        );
        assert!(s.servers[0].home);
        assert!(!s.servers[1].home, "home defaults to false");
        assert_eq!(s.home().unwrap().addr, "203.0.113.10:23096");
    }

    #[test]
    fn toml_round_trip() {
        let s = NsTrustStore::from_toml(&sample()).unwrap();
        let text = s.to_toml();
        assert!(text.starts_with("# Managed by ztlp"), "{text}");
        assert_eq!(NsTrustStore::from_toml(&text).unwrap(), s);
    }

    #[test]
    fn save_and_load_round_trip_atomically() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join(FILE_NAME);
        let s = NsTrustStore::from_toml(&sample()).unwrap();
        s.save(&p).unwrap();
        assert_eq!(NsTrustStore::load(&p).unwrap(), s);
        let leftovers: Vec<_> = std::fs::read_dir(d.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(leftovers, vec![std::ffi::OsString::from(FILE_NAME)]);
    }

    #[test]
    fn missing_file_is_an_empty_legacy_store() {
        let d = tempfile::tempdir().unwrap();
        let s = NsTrustStore::load(&d.path().join(FILE_NAME)).unwrap();
        assert!(s.servers.is_empty());
        assert!(!s.strict_for("www.example-app.ztlp"));
        assert!(s.home().is_none());
    }

    #[test]
    fn empty_file_is_an_empty_store() {
        assert!(NsTrustStore::from_toml("").unwrap().servers.is_empty());
    }

    #[test]
    fn malformed_file_is_an_error_not_an_empty_store() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join(FILE_NAME);
        std::fs::write(&p, "[[server]\naddr = ").unwrap();
        assert!(matches!(
            NsTrustStore::load(&p),
            Err(NsTrustError::Parse(_))
        ));
    }

    #[test]
    fn bad_keys_are_errors() {
        for bad in ["abcd", &"zz".repeat(32), &"ab".repeat(33), ""] {
            let t = format!("[[server]]\naddr = \"a:1\"\nkey = \"{bad}\"\nzones = [\"x.ztlp\"]\n");
            assert!(NsTrustStore::from_toml(&t).is_err(), "key {bad:?} accepted");
        }
    }

    #[test]
    fn unknown_fields_are_errors() {
        // A typo like `zone =` must not silently mean "trusted for nothing".
        let t = format!("[[server]]\naddr = \"a:1\"\nkey = \"{K1}\"\nzone = [\"x.ztlp\"]\n");
        assert!(NsTrustStore::from_toml(&t).is_err());
    }

    #[test]
    fn server_without_zones_is_an_error() {
        let t = format!("[[server]]\naddr = \"a:1\"\nkey = \"{K1}\"\nzones = []\n");
        assert!(NsTrustStore::from_toml(&t).is_err());
    }

    #[test]
    fn at_most_one_home_server() {
        let t = format!(
            "[[server]]\naddr = \"a:1\"\nkey = \"{K1}\"\nzones = [\"a.ztlp\"]\nhome = true\n\
             [[server]]\naddr = \"b:1\"\nkey = \"{K2}\"\nzones = [\"b.ztlp\"]\nhome = true\n"
        );
        assert!(NsTrustStore::from_toml(&t).is_err());
    }

    #[test]
    fn strict_and_anchors_follow_zone_suffixes() {
        let s = NsTrustStore::from_toml(&sample()).unwrap();
        // SEC-82: the sample's delegate has no stored expiration, so it is
        // excluded until renewed; only the home anchor is live.
        let now = now_unix();
        assert!(s.strict_for_at("www.example-app.ztlp", now));
        assert!(s.strict_for_at("WWW.example-app.ztlp.", now));
        assert!(
            s.strict_for_at("example-app.ztlp", now),
            "the zone apex itself"
        );
        assert!(s.strict_for_at("_ns.example.ztlp", now));
        assert!(
            !s.strict_for_at("evilexample-app.ztlp", now),
            "suffix must be label-aligned"
        );
        assert!(!s.strict_for_at("www.other.ztlp", now));
        assert_eq!(s.anchors_for_at("www.example-app.ztlp", now), vec![key(K1)]);
        assert_eq!(
            s.anchors_for_at("x.customers.ztlp", now),
            Vec::<[u8; 32]>::new()
        );
        assert!(s.anchors_for_at("www.other.ztlp", now).is_empty());
    }

    // ── SEC-82 (CR-73): expired delegates lose gateway authority ──────

    fn delegate_with_expiry(exp: Option<u64>) -> NsTrustStore {
        let mut s = NsTrustStore::from_toml(&sample()).unwrap();
        s.servers[1].grants[0].expires_at = exp;
        s
    }

    #[test]
    fn sec82_a_live_delegate_still_anchors() {
        let s = delegate_with_expiry(Some(now_unix() + 3600));
        assert_eq!(
            s.anchors_for_at("x.customers.ztlp", now_unix()),
            vec![key(K2)]
        );
        assert!(s.strict_for_at("x.customers.ztlp", now_unix()));
    }

    #[test]
    fn sec82_an_expired_delegate_is_excluded_from_anchors_and_strictness() {
        let s = delegate_with_expiry(Some(now_unix() - 1));
        // The expired delegate may not authorize answers ...
        assert_eq!(
            s.anchors_for_at("x.customers.ztlp", now_unix()),
            Vec::<[u8; 32]>::new(),
            "an expired delegate must never be returned as a trusted anchor"
        );
        // ... and its zone must not keep the device strict on its own.
        assert!(!s.strict_for_at("x.customers.ztlp", now_unix()));
        // The home server is unaffected (enrollment-token provenance).
        assert_eq!(
            s.anchors_for_at("www.example.ztlp", now_unix()),
            vec![key(K1)]
        );
        assert!(s.strict_for_at("www.example.ztlp", now_unix()));
    }

    #[test]
    fn sec82_a_delegate_with_never_stored_expiration_requires_renewal() {
        // grant_expires_at absent (legacy file / failed refresh): the
        // delegate counts as expired until a fresh NSSET stores one.
        let s = delegate_with_expiry(None);
        assert!(s.anchors_for_at("x.customers.ztlp", now_unix()).is_empty());
        assert!(!s.strict_for_at("x.customers.ztlp", now_unix()));
        // A renewed NSSET (expiration stored in the future) restores it.
        let renewed = delegate_with_expiry(Some(now_unix() + 86_400));
        assert_eq!(
            renewed.anchors_for_at("x.customers.ztlp", now_unix()),
            vec![key(K2)]
        );
    }

    #[test]
    fn sec82_expiry_survives_the_toml_round_trip() {
        let s = delegate_with_expiry(Some(1_900_000_000));
        let text = s.to_toml();
        assert!(text.contains("expires_at"), "{text}");
        let back = NsTrustStore::from_toml(&text).unwrap();
        assert_eq!(back.servers[1].grants[0].expires_at, Some(1_900_000_000));
        // And an OLD file (legacy flat zones/grant_expires_at form) still
        // parses — its shared expiration becomes each zone's grant
        // expiration (as None → renewal required), never "trust forever".
        let old = sample();
        assert!(!old.contains("grant_expires_at"));
        let parsed_old = NsTrustStore::from_toml(&old).unwrap();
        assert!(parsed_old.servers[1]
            .grants
            .iter()
            .all(|g| g.expires_at.is_none()));
        assert!(!parsed_old.servers[1].grant_valid_at(now_unix()));
    }

    #[test]
    fn a_zone_listed_by_two_servers_trusts_both_keys_once_each() {
        let t = format!(
            "[[server]]\naddr = \"a:1\"\nkey = \"{K1}\"\nzones = [\"a.ztlp\"]\nhome = true\n\
             [[server]]\naddr = \"b:1\"\nkey = \"{K2}\"\nzones = [\"a.ztlp\"]\ngrant_expires_at = 9999999999\n\
             [[server]]\naddr = \"c:1\"\nkey = \"{K2}\"\nzones = [\"a.ztlp\"]\ngrant_expires_at = 9999999999\n"
        );
        let s = NsTrustStore::from_toml(&t).unwrap();
        assert_eq!(s.anchors_for("w.a.ztlp"), vec![key(K1), key(K2)]);
    }

    #[test]
    fn trust_status_classifies_load_results() {
        let s = NsTrustStore::from_toml(&sample()).unwrap();
        let v = TrustStatus::of(&Ok(s));
        assert_eq!(v.as_str(), "verified");
        assert!(v.message().contains("203.0.113.10:23096"));
        let l = TrustStatus::of(&Ok(NsTrustStore::default()));
        assert_eq!(l, TrustStatus::Legacy);
        assert!(l.message().contains("re-enroll") || l.message().contains("Re-enroll"));
        let i = TrustStatus::of(&Err(NsTrustError::Parse("x".into())));
        assert_eq!(i.as_str(), "invalid");
    }

    #[test]
    fn default_path_is_next_to_agent_toml() {
        let p = default_path();
        assert!(p.ends_with(".ztlp/ns_trust.toml"), "{}", p.display());
    }
}
