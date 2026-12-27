//! Admin Panel Phase 3B (spec §11): signed agent policy pull — verification
//! and application of the zone policy the admin panel serves at
//! `GET /api/v1/devices/<node_id>/policy`.
//!
//! The panel signs the canonical policy JSON with the zone's Ed25519
//! authority key (`zone.authority_seed_ct`, the same key the NS signs device
//! records with). The agent trusts a policy only when:
//!
//!   1. the Ed25519 signature verifies over the EXACT canonical JSON bytes
//!      against the trusted zone authority public key (fail-closed),
//!   2. `expires_at` has not passed (a stale policy is never applied),
//!   3. `zone` matches the zone this device enrolled into,
//!   4. every relay entry is a valid `host:port` and every DNS zone entry a
//!      valid DNS name (an invalid entry rejects the WHOLE policy — a
//!      half-trusted policy is a downgrade attack).
//!
//! Verified policies are applied to [`AgentConfig`] with an atomic write
//! (temp file + rename, owner-only permissions — agent.toml holds the relay
//! secret) and a no-op when nothing changed.
//!
//! Pure, synchronous, no network: the HTTP pull itself is the caller's job
//! (the daemon's renewal loop); this module owns verification + application.

use std::path::Path;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

use super::config::{AgentConfig, RelayAddrs};
use crate::security_utils::write_private_file;

/// Policy shape version the agent understands. A policy carrying any other
/// version is refused (the panel bumps it when the shape changes).
pub const POLICY_VERSION: u32 = 1;

/// Why a pulled policy was not accepted. Every variant is a hard refusal:
/// the caller keeps the current configuration.
#[derive(Debug)]
pub enum PolicyError {
    /// The response body is not valid JSON / does not match the policy shape.
    Malformed(String),
    /// The policy signature does not verify against the trusted key.
    BadSignature,
    /// `expires_at` is in the past (unix seconds).
    Expired,
    /// The policy is for a different zone than this device enrolled into.
    WrongZone,
    /// The policy carries a version this agent does not understand.
    UnsupportedVersion(u32),
    /// A relay entry is not a valid `host:port`.
    BadRelay(String),
    /// A DNS zone entry is not a valid DNS name.
    BadZone(String),
    /// The policy shape is missing a required field.
    MissingField(&'static str),
    /// Writing the updated config failed (the old config is untouched).
    Io(std::io::Error),
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed(e) => write!(f, "policy is malformed: {e}"),
            Self::BadSignature => write!(f, "policy signature does not verify"),
            Self::Expired => write!(f, "policy expired"),
            Self::WrongZone => write!(f, "policy is for a different zone"),
            Self::UnsupportedVersion(v) => write!(f, "policy version {v} is not supported"),
            Self::BadRelay(r) => write!(f, "policy relay '{r}' is not a valid host:port"),
            Self::BadZone(z) => write!(f, "policy DNS zone '{z}' is not a valid DNS name"),
            Self::MissingField(field) => write!(f, "policy is missing field '{field}'"),
            Self::Io(e) => write!(f, "policy config write failed: {e}"),
        }
    }
}

impl std::error::Error for PolicyError {}

impl From<std::io::Error> for PolicyError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// The canonical policy document the panel signs (admin panel Phase 3B:
/// `admin/app/controllers/api/device_policies_controller.rb`). Field names
/// and nesting must match the panel's `build_policy` exactly — the signature
/// covers the canonical JSON bytes, so any drift breaks verification.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ZonePolicy {
    /// Policy shape version (see [`POLICY_VERSION`]).
    pub version: u32,
    /// The zone this policy belongs to (must match the device's enrolled zone).
    pub zone: String,
    /// Unix seconds the policy was issued.
    pub issued_at: u64,
    /// Unix seconds the policy stops being honored.
    pub expires_at: u64,
    /// Tunnel settings: relay list + prefer-relay flag.
    pub tunnel: TunnelPolicy,
    /// DNS settings: the zone names the resolver serves.
    pub dns: DnsPolicy,
    /// Gateway pins (node id + Noise signing pubkey), informational here:
    /// the agent's `[gateway] pinned_keys` are X25519 static keys, a
    /// different material — kept for future pin migration, not applied.
    #[serde(default)]
    pub pinned_gateways: Vec<PinnedGateway>,
    /// Service allow-list (names the device may reach), informational.
    #[serde(default)]
    pub service_allow_list: Vec<ServiceAllow>,
}

/// `[tunnel]` section of the policy.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TunnelPolicy {
    /// Relay addresses (`host:port`).
    pub relays: Vec<String>,
    /// Prefer relay routing even when direct is possible.
    pub prefer_relay: bool,
}

/// `[dns]` section of the policy.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct DnsPolicy {
    /// DNS zone names the resolver serves.
    pub zones: Vec<String>,
}

/// One pinned gateway (informational; see [`ZonePolicy::pinned_gateways`]).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PinnedGateway {
    /// Gateway node id (32 hex chars).
    pub node_id: String,
    /// Gateway Noise signing public key (64 hex chars).
    pub signing_pubkey_hex: String,
}

/// One service allow-list entry (informational).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ServiceAllow {
    /// Service name.
    pub name: String,
    /// Allow literals (same form as the gateway policy renderer).
    pub allow: Vec<String>,
}

/// The wire envelope the panel returns: the policy, its signature over the
/// canonical JSON bytes, and the signer's public key.
#[derive(Debug, Clone, Deserialize)]
pub struct PolicyEnvelope {
    /// The policy document (re-serialized canonically before verification —
    /// the panel signs `JSON.parse`-stable canonical bytes; see
    /// `Ztlp::Ed25519.canonical_json`).
    pub policy: serde_json::Value,
    /// Ed25519 signature (128 hex chars) over the canonical policy bytes.
    pub signature_hex: String,
    /// The signer's public key (64 hex chars). MUST equal the trusted zone
    /// authority key — a policy signed by anyone else is refused even if the
    /// signature is internally valid.
    pub signer_pubkey_hex: String,
}

/// Verify the envelope's signature over the canonical policy bytes against
/// `trusted_zone_pubkey`, check expiry and zone, and validate every relay /
/// DNS entry. Returns the parsed policy on success.
///
/// `now` is unix seconds (injected for tests). Fail-closed on every check.
pub fn verify_policy(
    envelope: &PolicyEnvelope,
    trusted_zone_pubkey: &[u8; 32],
    expected_zone: &str,
    now: u64,
) -> Result<ZonePolicy, PolicyError> {
    // 1. The signer must BE the trusted zone authority key.
    let signer_bytes = hex::decode(&envelope.signer_pubkey_hex)
        .map_err(|_| PolicyError::Malformed("signer_pubkey_hex is not hex".into()))?;
    if signer_bytes.as_slice() != trusted_zone_pubkey {
        return Err(PolicyError::BadSignature);
    }

    // 2. Re-serialize the policy canonically (sorted keys, no whitespace) —
    //    the exact bytes the panel signed. serde_json's `to_vec` preserves
    //    the map order the panel emitted; the panel's canonical form sorts
    //    keys, so we sort here too before comparing.
    let canonical = canonical_json(&envelope.policy);

    // 3. Verify the Ed25519 signature over the canonical bytes.
    let sig_bytes = hex::decode(&envelope.signature_hex)
        .map_err(|_| PolicyError::Malformed("signature_hex is not hex".into()))?;
    if sig_bytes.len() != 64 {
        return Err(PolicyError::Malformed(format!(
            "signature is {} bytes, want 64",
            sig_bytes.len()
        )));
    }
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_bytes);
    let vk = VerifyingKey::from_bytes(trusted_zone_pubkey).map_err(|_| {
        PolicyError::Malformed("trusted zone pubkey is not a valid Ed25519 key".into())
    })?;
    vk.verify(canonical.as_bytes(), &Signature::from_bytes(&sig_arr))
        .map_err(|_| PolicyError::BadSignature)?;

    // 4. Parse the policy and run the semantic checks.
    let policy: ZonePolicy = serde_json::from_value(envelope.policy.clone())
        .map_err(|e| PolicyError::Malformed(e.to_string()))?;
    validate_policy(&policy, expected_zone, now)?;
    Ok(policy)
}

/// Semantic validation shared by [`verify_policy`] and direct callers:
/// version, expiry, zone match, relay/DNS entry validity.
pub fn validate_policy(
    policy: &ZonePolicy,
    expected_zone: &str,
    now: u64,
) -> Result<(), PolicyError> {
    if policy.version != POLICY_VERSION {
        return Err(PolicyError::UnsupportedVersion(policy.version));
    }
    if policy.expires_at <= now {
        return Err(PolicyError::Expired);
    }
    if policy.zone != expected_zone {
        return Err(PolicyError::WrongZone);
    }
    for relay in &policy.tunnel.relays {
        if !valid_relay(relay) {
            return Err(PolicyError::BadRelay(relay.clone()));
        }
    }
    for zone in &policy.dns.zones {
        if !valid_dns_name(zone) {
            return Err(PolicyError::BadZone(zone.clone()));
        }
    }
    Ok(())
}

/// Apply a verified policy to `config_path` (the agent's agent.toml):
/// rewrite `[tunnel] relays` / `[tunnel] prefer_relay` and `[dns] zones`
/// with a syntax-aware TOML edit (toml_edit), write atomically (temp file +
/// rename, 0600 — agent.toml holds the relay secret), and return `true`
/// when something changed (`false` = no-op, the file is untouched).
///
/// The edit is syntax-aware so operator comments, key order and unrelated
/// sections survive untouched — a full re-serialize would destroy them.
pub fn apply_policy(config_path: &Path, policy: &ZonePolicy) -> Result<bool, PolicyError> {
    // Treat NotFound as an empty document (agent.toml may not exist yet on a fresh box)
    let contents = match std::fs::read_to_string(config_path) {
        Ok(contents) => contents,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e.into()),
    };
    let mut doc = contents
        .parse::<toml_edit::DocumentMut>()
        .map_err(|e| PolicyError::Malformed(format!("agent.toml does not parse: {e}")))?;

    let mut changed = false;

    // [tunnel] relays = [...] and prefer_relay.
    let mut tunnel_table = table_mut(&mut doc, "tunnel")?;
    // The legacy `relay` alias (RelayAddrs::visit_str accepts both forms):
    // remove it before comparison AND write, so a nonempty policy never
    // leaves both keys behind (duplicate field = AgentConfig rejects the
    // file) and an empty policy also clears the legacy value.
    let legacy_relay = tunnel_table.remove("relay");
    let relays_item = tunnel_table.get("relays");
    let current_relays = string_array(relays_item);
    if legacy_relay.is_some() || relays_item.is_none() || current_relays != policy.tunnel.relays {
        let arr: toml_edit::Array = policy.tunnel.relays.iter().map(|r| r.as_str()).collect();
        tunnel_table.insert(
            "relays",
            toml_edit::Item::Value(toml_edit::Value::Array(arr)),
        );
        changed = true;
    }
    let current_prefer = tunnel_table.get("prefer_relay").and_then(|v| v.as_bool());
    if current_prefer != Some(policy.tunnel.prefer_relay) {
        tunnel_table.insert(
            "prefer_relay",
            toml_edit::Item::Value(toml_edit::Value::from(policy.tunnel.prefer_relay)),
        );
        changed = true;
    }

    // [dns] zones = [...]
    let mut dns_table = table_mut(&mut doc, "dns")?;
    let current_zones = string_array(dns_table.get("zones"));
    if current_zones != policy.dns.zones {
        let arr: toml_edit::Array = policy.dns.zones.iter().map(|z| z.as_str()).collect();
        dns_table.insert(
            "zones",
            toml_edit::Item::Value(toml_edit::Value::Array(arr)),
        );
        changed = true;
    }

    if !changed {
        return Ok(false); // no-op: the file on disk already matches
    }

    // Guard: the edited document must still load as AgentConfig BEFORE the
    // file is replaced — a result the agent cannot parse would brick the
    // restart.
    let edited = doc.to_string();
    let _: AgentConfig = toml::from_str(&edited)
        .map_err(|e| PolicyError::Malformed(format!("edited config would not load: {e}")))?;

    write_private(config_path, &edited)?;
    Ok(true)
}

/// Get-or-create a root table, erroring when the key exists but is not a
/// table (a malformed agent.toml must fail loudly, never be mangled).
fn table_mut<'a>(
    doc: &'a mut toml_edit::DocumentMut,
    key: &str,
) -> Result<&'a mut dyn toml_edit::TableLike, PolicyError> {
    if !doc.contains_table(key) && doc.get(key).is_none() {
        doc[key] = toml_edit::Table::new().into();
    }
    match doc.get_mut(key) {
        Some(item) => item
            .as_table_like_mut()
            .ok_or_else(|| PolicyError::Malformed(format!("[{key}] is not a table"))),
        None => Err(PolicyError::Malformed(format!("[{key}] is not a table"))),
    }
}

/// The string values of a TOML array value (empty when absent / not an
/// array of strings — the comparison against the desired list then decides).
/// Also accepts the scalar string form accepted by RelayAddrs::visit_str.
fn string_array(value: Option<&toml_edit::Item>) -> Vec<String> {
    match value {
        Some(toml_edit::Item::Value(v)) if v.is_str() => {
            vec![v.as_str().unwrap_or_default().to_string()]
        }
        Some(item) => item
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default(),
        None => Vec::new(),
    }
}

/// Update the in-memory [`AgentConfig`] from a verified policy (relay list,
/// prefer_relay, DNS zones). Used by callers that hold the config in memory
/// (the daemon) instead of re-reading agent.toml.
pub fn apply_policy_to_config(config: &mut AgentConfig, policy: &ZonePolicy) {
    config.tunnel.relays = RelayAddrs(policy.tunnel.relays.clone());
    config.tunnel.prefer_relay = policy.tunnel.prefer_relay;
    config.dns.zones = policy.dns.zones.clone();
}

/// Canonical JSON: keys sorted at every level, no whitespace — mirrors the
/// panel's `Ztlp::Ed25519.canonical_json` byte for byte.
fn canonical_json(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .iter()
                .map(|k| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(k).unwrap_or_else(|_| format!("\"{k}\"")),
                        canonical_json(&map[*k])
                    )
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        serde_json::Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(canonical_json).collect();
            format!("[{}]", parts.join(","))
        }
        other => other.to_string(),
    }
}

/// A relay entry must be `host:port` with a numeric port 1..=65535 and a
/// non-empty host that is a bare IP literal (the agent dials relays as a
/// SocketAddr, so hostnames are rejected — a hostname relay would parse-fail
/// before the connection plan is built).
/// A relay must parse as SocketAddr with port >= 1 (matches what the agent dials).
/// Unbracketed IPv6 (e.g. 2001:db8::1:23099) and bracketed IPv4 (e.g. [203.0.113.7]:23099) fail.
fn valid_relay(relay: &str) -> bool {
    relay
        .parse::<std::net::SocketAddr>()
        .is_ok_and(|addr| addr.port() >= 1)
}

/// A DNS zone name: lowercase labels of [a-z0-9-], not starting/ending with
/// a hyphen, at least two labels (mirrors the panel's Zone::DNS_NAME).
fn valid_dns_name(name: &str) -> bool {
    let labels: Vec<&str> = name.split('.').collect();
    labels.len() >= 2
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        })
}

/// Write a file atomically, owner-only (agent.toml holds the relay secret).
/// Reuses the exclusive-creation private writer from security_utils so an
/// attacker-planted readable temp file is never reused for secrets.
fn write_private(path: &Path, contents: &str) -> std::io::Result<()> {
    write_private_file(path, contents.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    /// Deterministic test seed — programmatic, never a literal key in source.
    fn test_seed() -> [u8; 32] {
        [0x11u8; 32]
    }

    fn test_keys() -> (SigningKey, [u8; 32]) {
        let sk = SigningKey::from_bytes(&test_seed());
        let pubkey = sk.verifying_key().to_bytes();
        (sk, pubkey)
    }

    fn sample_policy(zone: &str) -> ZonePolicy {
        ZonePolicy {
            version: POLICY_VERSION,
            zone: zone.to_string(),
            issued_at: 1_700_000_000,
            expires_at: 1_700_003_600,
            tunnel: TunnelPolicy {
                relays: vec![
                    "203.0.113.10:23099".to_string(),
                    "203.0.113.11:23099".to_string(),
                ],
                prefer_relay: true,
            },
            dns: DnsPolicy {
                zones: vec![zone.to_string()],
            },
            pinned_gateways: vec![],
            service_allow_list: vec![],
        }
    }

    /// Build the exact envelope the panel returns: canonical JSON of the
    /// policy, signed with the zone authority seed.
    fn signed_envelope(policy: &ZonePolicy, sk: &SigningKey) -> PolicyEnvelope {
        let value = serde_json::to_value(policy).expect("policy serializes");
        let canonical = canonical_json(&value);
        let sig = sk.sign(canonical.as_bytes());
        PolicyEnvelope {
            policy: value,
            signature_hex: hex::encode(sig.to_bytes()),
            signer_pubkey_hex: hex::encode(sk.verifying_key().to_bytes()),
        }
    }

    const NOW: u64 = 1_700_000_100; // inside the sample policy's validity

    // ── verification: happy path ───────────────────────────────────

    #[test]
    fn verifies_a_correctly_signed_policy() {
        let (sk, zone_pub) = test_keys();
        let policy = sample_policy("example.ztlp");
        let envelope = signed_envelope(&policy, &sk);

        let verified =
            verify_policy(&envelope, &zone_pub, "example.ztlp", NOW).expect("must verify");
        assert_eq!(verified.zone, "example.ztlp");
        assert_eq!(verified.tunnel.relays.len(), 2);
        assert!(verified.tunnel.prefer_relay);
        assert_eq!(verified.dns.zones, vec!["example.ztlp".to_string()]);
    }

    #[test]
    fn cross_language_signature_verification_openssl_style() {
        // Cross-language check: the envelope below was produced by the RUBY
        // side (Ztlp::Ed25519.sign over Ztlp::Ed25519.canonical_json —
        // OpenSSL 3 raw Ed25519, JSON.generate of a deep-sorted policy) and
        // checked in at admin/test/fixtures/policy_envelope_fixture.json.
        // The Ruby tests verify the same fixture's contents, so a drift
        // between the panel's JSON bytes / field types and what this
        // Rust verifier expects fails BOTH test suites.
        let fixture = include_str!("../../../admin/test/fixtures/policy_envelope_fixture.json");
        let envelope: PolicyEnvelope =
            serde_json::from_str(fixture).expect("fixture envelope parses");

        // The trusted zone pubkey for the deterministic test seed [0x11; 32].
        let (_sk, zone_pub) = test_keys();
        assert_eq!(
            envelope.signer_pubkey_hex,
            hex::encode(zone_pub),
            "fixture must be signed by the deterministic test zone key"
        );

        // Full pipeline verifies the RUBY-produced signature over the
        // canonical JSON bytes the Ruby endpoint signed.
        let policy = verify_policy(&envelope, &zone_pub, "fixture.ztlp", NOW)
            .expect("ruby-produced envelope must verify");
        assert_eq!(policy.zone, "fixture.ztlp");
        assert_eq!(
            policy.tunnel.relays,
            vec![
                "203.0.113.10:23099".to_string(),
                "203.0.113.11:23099".to_string()
            ]
        );
        assert!(policy.tunnel.prefer_relay);
        assert_eq!(policy.dns.zones, vec!["fixture.ztlp".to_string()]);
        assert_eq!(policy.pinned_gateways.len(), 1);
        assert_eq!(policy.service_allow_list.len(), 1);
        assert_eq!(policy.service_allow_list[0].name, "internal-api");
    }

    // ── verification: fail-closed ──────────────────────────────────

    #[test]
    fn rejects_a_policy_signed_by_the_wrong_key() {
        let (_sk, zone_pub) = test_keys();
        let other = SigningKey::from_bytes(&[0x22u8; 32]);
        let policy = sample_policy("example.ztlp");
        let mut envelope = signed_envelope(&policy, &other);
        // The panel would report the OTHER key as signer — but the agent
        // trusts only the zone authority, so this must fail closed.
        envelope.signer_pubkey_hex = hex::encode(other.verifying_key().to_bytes());

        assert!(matches!(
            verify_policy(&envelope, &zone_pub, "example.ztlp", NOW),
            Err(PolicyError::BadSignature)
        ));
    }

    #[test]
    fn rejects_a_tampered_policy_body() {
        let (sk, zone_pub) = test_keys();
        let policy = sample_policy("example.ztlp");
        let mut envelope = signed_envelope(&policy, &sk);
        // Tamper: widen the DNS zones after signing.
        envelope.policy["dns"]["zones"] = serde_json::json!(["example.ztlp", "evil.ztlp"]);

        assert!(matches!(
            verify_policy(&envelope, &zone_pub, "example.ztlp", NOW),
            Err(PolicyError::BadSignature)
        ));
    }

    #[test]
    fn rejects_an_expired_policy() {
        let (sk, zone_pub) = test_keys();
        let policy = sample_policy("example.ztlp");
        let envelope = signed_envelope(&policy, &sk);

        assert!(matches!(
            verify_policy(&envelope, &zone_pub, "example.ztlp", policy.expires_at),
            Err(PolicyError::Expired)
        ));
        assert!(matches!(
            verify_policy(&envelope, &zone_pub, "example.ztlp", policy.expires_at + 1),
            Err(PolicyError::Expired)
        ));
    }

    #[test]
    fn rejects_a_policy_for_the_wrong_zone() {
        let (sk, zone_pub) = test_keys();
        let policy = sample_policy("other.ztlp");
        let envelope = signed_envelope(&policy, &sk);

        assert!(matches!(
            verify_policy(&envelope, &zone_pub, "example.ztlp", NOW),
            Err(PolicyError::WrongZone)
        ));
    }

    #[test]
    fn rejects_an_unsupported_version() {
        let (sk, zone_pub) = test_keys();
        let mut policy = sample_policy("example.ztlp");
        policy.version = POLICY_VERSION + 1;
        let envelope = signed_envelope(&policy, &sk);

        let result = verify_policy(&envelope, &zone_pub, "example.ztlp", NOW);
        assert!(matches!(result, Err(PolicyError::UnsupportedVersion(_))));
    }

    #[test]
    fn rejects_a_policy_with_an_invalid_relay() {
        let (sk, zone_pub) = test_keys();
        let mut policy = sample_policy("example.ztlp");
        policy.tunnel.relays.push("not-a-relay".to_string());
        let envelope = signed_envelope(&policy, &sk);

        let result = verify_policy(&envelope, &zone_pub, "example.ztlp", NOW);
        assert!(matches!(result, Err(PolicyError::BadRelay(_))));
    }

    #[test]
    fn rejects_unbracketed_ipv6_relay() {
        // SocketAddr rejects unbracketed IPv6 (2001:db8::1:23099 splits wrong)
        let (sk, zone_pub) = test_keys();
        let mut policy = sample_policy("example.ztlp");
        policy.tunnel.relays.push("2001:db8::1:23099".to_string());
        let envelope = signed_envelope(&policy, &sk);

        let result = verify_policy(&envelope, &zone_pub, "example.ztlp", NOW);
        assert!(matches!(result, Err(PolicyError::BadRelay(_))));
    }

    #[test]
    fn rejects_bracketed_ipv4_relay() {
        // SocketAddr rejects bracketed IPv4 ([203.0.113.7]:23099)
        let (sk, zone_pub) = test_keys();
        let mut policy = sample_policy("example.ztlp");
        policy.tunnel.relays.push("[203.0.113.7]:23099".to_string());
        let envelope = signed_envelope(&policy, &sk);

        let result = verify_policy(&envelope, &zone_pub, "example.ztlp", NOW);
        assert!(matches!(result, Err(PolicyError::BadRelay(_))));
    }

    #[test]
    fn accepts_bracketed_ipv6_relay() {
        // SocketAddr accepts properly bracketed IPv6 ([2001:db8::1]:23099)
        let (sk, zone_pub) = test_keys();
        let mut policy = sample_policy("example.ztlp");
        policy.tunnel.relays.push("[2001:db8::1]:23099".to_string());
        let envelope = signed_envelope(&policy, &sk);

        let result = verify_policy(&envelope, &zone_pub, "example.ztlp", NOW);
        assert!(result.is_ok(), "properly bracketed IPv6 should be accepted");
    }

    #[test]
    fn rejects_a_policy_with_an_invalid_dns_zone() {
        let (sk, zone_pub) = test_keys();
        let mut policy = sample_policy("example.ztlp");
        policy.dns.zones.push("EVIL!!".to_string());
        let envelope = signed_envelope(&policy, &sk);

        let result = verify_policy(&envelope, &zone_pub, "example.ztlp", NOW);
        assert!(matches!(result, Err(PolicyError::BadZone(_))));
    }

    #[test]
    fn rejects_a_malformed_signature_hex() {
        let (_sk, trusted) = test_keys();
        let policy = sample_policy("example.ztlp");
        let envelope = PolicyEnvelope {
            policy: serde_json::to_value(&policy).expect("serializes"),
            signature_hex: "zzzz".into(),
            signer_pubkey_hex: hex::encode(trusted),
        };

        assert!(matches!(
            verify_policy(&envelope, &trusted, "example.ztlp", NOW),
            Err(PolicyError::Malformed(_))
        ));
    }

    #[test]
    fn rejects_a_short_signature() {
        let (sk, zone_pub) = test_keys();
        let policy = sample_policy("example.ztlp");
        let mut envelope = signed_envelope(&policy, &sk);
        envelope.signature_hex = hex::encode([0xabu8; 32]); // 32 bytes, want 64

        assert!(matches!(
            verify_policy(&envelope, &zone_pub, "example.ztlp", NOW),
            Err(PolicyError::Malformed(_))
        ));
    }

    // ── relay / DNS validation ─────────────────────────────────────

    #[test]
    fn relay_validation_rules() {
        // Hostnames are rejected: the agent dials relays as a SocketAddr, so
        // only IP literals are usable (Greptile #3).
        assert!(!valid_relay("relay.example.ztlp:23099")); // hostname
        assert!(valid_relay("127.0.0.1:1"));
        assert!(valid_relay("203.0.113.7:65535"));
        assert!(valid_relay("[2001:db8::1]:23099")); // IPv6 literal
        assert!(!valid_relay("relay.example.ztlp")); // no port
        assert!(!valid_relay(":23099")); // empty host
        assert!(!valid_relay("203.0.113.7:0")); // port 0
        assert!(!valid_relay("203.0.113.7:99999")); // port overflow
        assert!(!valid_relay("127.0.0.1:notaport")); // non-numeric port
        assert!(!valid_relay("rel ay:23099")); // whitespace in host
        assert!(!valid_relay("")); // empty
    }

    #[test]
    fn dns_zone_validation_rules() {
        assert!(valid_dns_name("example.ztlp"));
        assert!(valid_dns_name("a.b.c.ztlp"));
        assert!(!valid_dns_name("example")); // single label
        assert!(!valid_dns_name("Example.ztlp")); // uppercase
        assert!(!valid_dns_name("-example.ztlp")); // leading hyphen
        assert!(!valid_dns_name("example-.ztlp")); // trailing hyphen
        assert!(!valid_dns_name("exa mple.ztlp")); // whitespace
        assert!(!valid_dns_name("")); // empty
    }

    // ── application: file ──────────────────────────────────────────

    fn write_agent_toml(dir: &Path) -> std::path::PathBuf {
        let path = dir.join("agent.toml");
        std::fs::write(
            &path,
            "# operator comment — must survive\n[tunnel]\nrelays = [\"old.example.ztlp:1111\"]\nprefer_relay = false\nmax_tunnels = 256\n\n[dns]\nzones = [\"old.ztlp\"]\nenabled = true\n",
        )
        .expect("write test agent.toml");
        path
    }

    #[test]
    fn apply_policy_rewrites_relays_and_zones_atomically() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = write_agent_toml(dir.path());
        let policy = sample_policy("example.ztlp");

        assert!(
            apply_policy(&path, &policy).expect("apply"),
            "must report a change"
        );

        let contents = std::fs::read_to_string(&path).expect("read back");
        assert!(contents.contains("203.0.113.10:23099"));
        assert!(contents.contains("203.0.113.11:23099"));
        assert!(contents.contains("prefer_relay = true"));
        assert!(contents.contains("example.ztlp"));
        // Operator content survives the syntax-aware edit.
        assert!(contents.contains("# operator comment"));
        assert!(contents.contains("max_tunnels = 256"));
        assert!(contents.contains("enabled = true"));
        // The old values are gone.
        assert!(!contents.contains("old.example.ztlp"));
        assert!(!contents.contains("old.ztlp"));

        // No temp file left behind — the directory should contain only agent.toml.
        let entries: Vec<_> = std::fs::read_dir(dir.path())
            .expect("read dir")
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(
            entries.len(),
            1,
            "directory must contain only agent.toml, no temp files leaked"
        );
        assert_eq!(entries[0].file_name(), "agent.toml");
    }

    #[test]
    fn apply_policy_is_a_noop_when_nothing_changed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = write_agent_toml(dir.path());
        let policy = ZonePolicy {
            tunnel: TunnelPolicy {
                relays: vec!["old.example.ztlp:1111".to_string()],
                prefer_relay: false,
            },
            dns: DnsPolicy {
                zones: vec!["old.ztlp".to_string()],
            },
            ..sample_policy("example.ztlp")
        };

        let before = std::fs::metadata(&path)
            .expect("stat")
            .modified()
            .expect("mtime");
        assert!(
            !apply_policy(&path, &policy).expect("apply"),
            "must be a no-op"
        );
        let after = std::fs::metadata(&path)
            .expect("stat")
            .modified()
            .expect("mtime");
        assert_eq!(before, after, "a no-op must not touch the file");
    }

    #[test]
    fn apply_policy_survives_a_missing_section() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("agent.toml");
        std::fs::write(&path, "# fresh box, no sections yet\n").expect("write");
        let policy = sample_policy("example.ztlp");

        assert!(apply_policy(&path, &policy).expect("apply"));
        let contents = std::fs::read_to_string(&path).expect("read back");
        assert!(contents.contains("203.0.113.10:23099"));
        assert!(contents.contains("example.ztlp"));
    }

    #[test]
    fn apply_policy_survives_a_missing_file() {
        // Greptile #8 / CodeRabbit #8: a missing agent.toml is valid defaults
        // for AgentConfig::load_from_path, so apply_policy must create the
        // file instead of returning an I/O error.
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("agent.toml");
        assert!(!path.exists());
        let policy = sample_policy("example.ztlp");

        assert!(apply_policy(&path, &policy).expect("apply on missing file"));
        let contents = std::fs::read_to_string(&path).expect("read back");
        assert!(contents.contains("203.0.113.10:23099"));
        assert!(contents.contains("example.ztlp"));
    }

    #[test]
    fn apply_policy_handles_scalar_legacy_relay_alias() {
        // CodeRabbit #9 / Greptile #10: `relay = "addr"` is a supported
        // scalar alias for `relays`. Removing all relays via policy must
        // not be a silent no-op because the scalar parsed as an empty list.
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("agent.toml");
        std::fs::write(
            &path,
            "[tunnel]\nrelay = \"203.0.113.99:23099\"\nprefer_relay = false\n\n[dns]\nzones = [\"old.ztlp\"]\n",
        )
        .expect("write");
        // Policy removes ALL relays.
        let mut policy = sample_policy("example.ztlp");
        policy.tunnel.relays.clear();

        assert!(
            apply_policy(&path, &policy).expect("apply"),
            "a scalar legacy relay must be removed, not treated as equal to []"
        );
        let contents = std::fs::read_to_string(&path).expect("read back");
        assert!(
            !contents.contains("203.0.113.99"),
            "legacy relay must be gone"
        );
        assert!(
            contents.contains("relays = []"),
            "explicit empty list written"
        );
        // The result must still load as AgentConfig (duplicate relay/relays
        // would brick the restart).
        let _: AgentConfig = toml::from_str(&contents).expect("loads as AgentConfig");
    }

    #[test]
    fn apply_policy_removes_legacy_relay_alias_when_setting_relays() {
        // Greptile #1 / CodeRabbit #10: with `relay = "..."` present and a
        // nonempty policy list, writing `relays` beside the alias would make
        // AgentConfig reject the file (duplicate field). The alias must be
        // removed.
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("agent.toml");
        std::fs::write(
            &path,
            "[tunnel]\nrelay = \"203.0.113.99:23099\"\nprefer_relay = false\n",
        )
        .expect("write");
        let policy = sample_policy("example.ztlp");

        assert!(apply_policy(&path, &policy).expect("apply"));
        let contents = std::fs::read_to_string(&path).expect("read back");
        assert!(
            !contents.contains("203.0.113.99"),
            "legacy alias must be gone"
        );
        assert!(
            !contents
                .lines()
                .any(|l| l.trim_start().starts_with("relay ")),
            "no scalar relay key remains"
        );
        assert!(contents.contains("203.0.113.10:23099"));
        // The result must still load as AgentConfig.
        let _: AgentConfig = toml::from_str(&contents).expect("loads as AgentConfig");
    }

    #[test]
    fn apply_policy_handles_inline_toml_tables() {
        // Greptile #4 / CodeRabbit #11: `tunnel = { ... }` (inline table) is
        // valid TOML that AgentConfig reads, but `as_table_mut` only casts
        // standard tables. The edit must go through TableLike so inline
        // tables are supported and their other fields survive.
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("agent.toml");
        std::fs::write(
            &path,
            "tunnel = { relays = [\"203.0.113.99:23099\"], prefer_relay = false, max_tunnels = 512 }\ndns = { zones = [\"old.ztlp\"] }\n",
        )
        .expect("write");
        let policy = sample_policy("example.ztlp");

        assert!(apply_policy(&path, &policy).expect("apply inline tables"));
        let contents = std::fs::read_to_string(&path).expect("read back");
        assert!(contents.contains("203.0.113.10:23099"));
        assert!(contents.contains("example.ztlp"));
        // The other inline fields survive.
        assert!(contents.contains("max_tunnels = 512"));
        let _: AgentConfig = toml::from_str(&contents).expect("loads as AgentConfig");
    }

    #[test]
    fn empty_policy_relay_list_survives_load_merged_restart() {
        // Greptile #2 / CodeRabbit #10: a policy that empties the relay list
        // must not have the enrollment relay backfilled from config.toml on
        // the next restart (load_merged). An explicit `relays = []` in
        // agent.toml means "no relays" — not "unset, backfill me".
        let dir = tempfile::tempdir().expect("tempdir");
        let agent_path = dir.path().join("agent.toml");
        let cli_path = dir.path().join("config.toml");
        std::fs::write(&cli_path, "relay = \"203.0.113.99:23099\"\n").expect("write cli config");

        // A policy-managed empty relay list, as apply_policy writes it.
        std::fs::write(&agent_path, "[tunnel]\nrelays = []\nprefer_relay = false\n")
            .expect("write agent config");

        let merged = AgentConfig::load_merged(&agent_path, &cli_path).expect("load_merged");
        assert!(
            merged.tunnel.relays.0.is_empty(),
            "policy-managed empty relays must stay empty across restart"
        );

        // Control: a genuinely UNSET relay field still backfills (enrollment).
        std::fs::write(&agent_path, "[tunnel]\nprefer_relay = false\n")
            .expect("write agent config");
        let merged = AgentConfig::load_merged(&agent_path, &cli_path).expect("load_merged");
        assert_eq!(
            merged.tunnel.relays.0,
            vec!["203.0.113.99:23099".to_string()],
            "unset relays still backfill from config.toml"
        );
    }

    #[test]
    fn apply_policy_guard_rejects_result_that_would_not_load() {
        // Greptile #1 / CodeRabbit #5: the guard must fail closed — if the edited document
        // would not parse as AgentConfig, apply_policy errors and the file is left untouched.
        // Seed a config with a field that would break the policy write.
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("agent.toml");
        // Pre-seed a config with max_tunnels as a string (AgentConfig expects an integer).
        std::fs::write(&path, "[tunnel]\nmax_tunnels = \"abc\"\n").expect("write agent config");
        let original_bytes = std::fs::read(&path).expect("read original");

        let policy = sample_policy("example.ztlp");
        let result = apply_policy(&path, &policy);

        // The guard must catch that the edited result would not load as AgentConfig.
        assert!(
            matches!(result, Err(PolicyError::Malformed(_))),
            "guard must reject result that would not load"
        );

        // The file bytes must remain unchanged.
        let final_bytes = std::fs::read(&path).expect("read after failed apply");
        assert_eq!(
            original_bytes, final_bytes,
            "file must be unchanged when guard fails"
        );
    }

    // ── application: in-memory ─────────────────────────────────────

    #[test]
    fn apply_policy_to_config_updates_the_live_config() {
        let mut config = AgentConfig::default();
        let policy = sample_policy("example.ztlp");

        apply_policy_to_config(&mut config, &policy);

        assert_eq!(config.tunnel.relays.0, policy.tunnel.relays);
        assert!(config.tunnel.prefer_relay);
        assert_eq!(config.dns.zones, policy.dns.zones);
    }

    // ── canonical JSON ─────────────────────────────────────────────

    #[test]
    fn canonical_json_sorts_keys_and_drops_whitespace() {
        let value = serde_json::json!({
            "b": 1,
            "a": {"z": [3, 1, 2], "y": true},
        });
        assert_eq!(
            canonical_json(&value),
            r#"{"a":{"y":true,"z":[3,1,2]},"b":1}"#
        );
    }

    #[test]
    fn apply_policy_explicit_empty_relays_when_key_absent_and_policy_empty() {
        // CodeRabbit #3: when agent.toml has NO relays key and policy has empty relays,
        // apply_policy must write explicit `relays = []` so load_merged does NOT backfill
        // from config.toml on the next restart.
        let dir = tempfile::tempdir().expect("tempdir");
        let agent_path = dir.path().join("agent.toml");
        let cli_path = dir.path().join("config.toml");

        // Write a config.toml with a relay (enrollment relay).
        std::fs::write(&cli_path, "relay = \"203.0.113.99:23099\"\n").expect("write cli config");

        // Write an agent.toml with NO relays key (key absent, not empty).
        std::fs::write(&agent_path, "[tunnel]\nprefer_relay = false\n")
            .expect("write agent config");

        // Apply a policy with EMPTY relays.
        let mut policy = sample_policy("example.ztlp");
        policy.tunnel.relays.clear();

        assert!(
            apply_policy(&agent_path, &policy).expect("apply"),
            "must report change when adding explicit empty relays"
        );

        // The file must now contain explicit relays = [].
        let contents = std::fs::read_to_string(&agent_path).expect("read back");
        assert!(
            contents.contains("relays = []"),
            "must write explicit empty relays array"
        );

        // After restart, load_merged must NOT backfill the enrollment relay.
        let merged = AgentConfig::load_merged(&agent_path, &cli_path).expect("load_merged");
        assert!(
            merged.tunnel.relays.0.is_empty(),
            "explicit empty relays in agent.toml must suppress backfill from config.toml"
        );
    }
}
