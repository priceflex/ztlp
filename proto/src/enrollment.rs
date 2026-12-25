//! # ZTLP Enrollment Token
//!
//! Enrollment tokens are short-lived, pre-authorized capabilities that allow
//! new devices to join a ZTLP network. An admin generates tokens using a
//! zone's enrollment secret; devices present tokens to NS during registration.
//!
//! ## Wire Format (variable length, typically ~120-280 bytes)
//!
//! ```text
//! ┌────────────────────────────────────────────────────────────┐
//! │  version       : u8        (0x01)                         │
//! │  flags         : u8        (bit 0: has gateway, bit 1: cb) │
//! │  zone_len      : u16       (big-endian)                   │
//! │  zone          : [u8; zone_len]                           │
//! │  ns_addr_len   : u16       (big-endian)                   │
//! │  ns_addr       : [u8; ns_addr_len]  (e.g. "10.0.0.5:23096") │
//! │  relay_count   : u8                                       │
//! │  relay_addrs   : [u16 len + addr] × relay_count           │
//! │  gateway_addr_len : u16    (only if flag bit 0 set)       │
//! │  gateway_addr  : [u8; gateway_addr_len]                   │
//! │  callback_url_len : u16   (only if flag bit 1 set)        │
//! │  callback_url  : [u8; callback_url_len]                   │
//! │  max_uses      : u16       (0 = unlimited)                │
//! │  expires_at    : u64       (unix timestamp, big-endian)   │
//! │  nonce         : [u8; 16]  (random, prevents replay)      │
//! │  mac           : [u8; 32]  (HMAC-BLAKE2s over all above)  │
//! └────────────────────────────────────────────────────────────┘
//! ```

#![deny(clippy::unwrap_used)]

use rand::RngCore;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

// SEC-74 (CR-65): crate-root validator shared with the tokio-gated
// `agent::enroll` module (see lib.rs).
use crate::validate_callback_url;

/// Current enrollment token version.
const TOKEN_VERSION: u8 = 0x01;

/// Flag: token includes a gateway address.
const FLAG_HAS_GATEWAY: u8 = 0x01;

/// Flag: token includes a callback URL (covered by MAC to prevent SSRF).
///
/// **Security: crf-mpxh (CWE-918).** Before this fix, `callback_url` was
/// only delivered via the ``&callback=`` query-param on
/// ``ztlp://enroll/?…`` URIs but was NOT included in the canonical
/// serialization that the HMAC-BLAKE2s MAC covers. An attacker who could
/// intercept and modify the enrollment URI could replace the callback URL
/// with an attacker-controlled endpoint, and the MAC would still validate.
/// The CLI would then POST the device's Noise static pubkey, node ID and
/// enrollment metadata to the attacker's server.
///
/// Fix: include `callback_url` in the wire-format serialization covered by
/// the HMAC. Both the Rust side (``serialize_without_mac()``) and the
/// Python side (``_serialize_enrollment_token_for_signing()``) now write
/// the callback as a length-prefixed string when present. The flag bit
/// ensures backward compatibility — tokens minted without a callback
/// (or the older binary-only format) are unaffected.
const FLAG_HAS_CALLBACK: u8 = 0x02;

/// Flag: token carries the relay registration secret (ZT-01).
///
/// A relay in prod HMAC mode drops `CLIENT_ROUTE` frames that are not signed
/// with its registration secret. The token used not to carry it, so a device
/// that enrolled with nothing but a token 504'd on every relayed site until
/// someone hand-edited `agent.toml`. The secret now rides in the token, inside
/// the MAC (like the callback URL), and `ztlp setup` writes it for the user.
/// Wire position: after the callback URL, before `max_uses`. Flag clear =
/// zero extra bytes, so tokens minted without it are byte-identical to before.
const FLAG_HAS_RELAY_SECRET: u8 = 0x08;

/// Flags this build understands. Any other bit set means a newer token format;
/// reading it anyway would misparse the new field as `max_uses`/`expires_at`,
/// so it is rejected with a clear message instead.
/// Flag bit 4: the token carries the home name server's Ed25519 public key
/// (32 raw bytes, covered by the MAC). NS-anchored gateway trust: this key is
/// the device's only trust root for name-server answers, delivered out of
/// band with the token (no trust on first use). The NS parser must skip the
/// field too (`ns/lib/ztlp_ns/enrollment.ex`), or enrollment breaks the way
/// the 0x02 skew did.
const FLAG_HAS_NS_KEY: u8 = 0x10;

/// Flag bit 5: a gateway install token, valid for exactly this name
/// (`[bn_len::16 bound_name]`, right after the 0x10 NS key, covered by the
/// MAC). It registers a gateway reservation (`ztlp gateway enroll`), never a
/// device: the client cannot pick another name, so a leaked token cannot
/// claim `admin.<zone>`. Old parsers reject the unknown bit cleanly.
pub const FLAG_BOUND_NAME: u8 = 0x20;

/// Longest DNS-style name a bound-name token may carry.
pub const MAX_BOUND_NAME_LEN: usize = 253;

const KNOWN_FLAGS: u8 = FLAG_HAS_GATEWAY
    | FLAG_HAS_CALLBACK
    | FLAG_HAS_RELAY_SECRET
    | FLAG_HAS_NS_KEY
    | FLAG_BOUND_NAME;

/// Upper bound on the embedded relay secret (hex or raw text). Real secrets
/// are 48-64 bytes; the cap stops a hostile token from bloating the parser.
pub const MAX_RELAY_SECRET_LEN: usize = 256;

/// An enrollment token that authorizes a device to join a ZTLP zone.
#[derive(Clone)]
pub struct EnrollmentToken {
    pub version: u8,
    pub zone: String,
    pub ns_addr: String,
    pub relay_addrs: Vec<String>,
    pub gateway_addr: Option<String>,
    pub max_uses: u16,
    pub expires_at: u64,
    pub nonce: [u8; 16],
    pub mac: [u8; 32],
    /// Token identifier (hex string from query-param URI `token` parameter).
    /// Used for enrollment confirmation callback.
    pub token_id: Option<String>,
    /// Optional callback URL for the CLI to confirm enrollment usage
    /// (populated from query-param URI `callback` parameter).
    pub callback_url: Option<String>,
    /// Relay registration secret the device must sign `CLIENT_ROUTE` with
    /// (ZT-01, flag `0x08`). Covered by the MAC. Never printed by `Debug`.
    pub relay_secret: Option<String>,
    /// Home name server's Ed25519 public key (flag 0x10), if minted with one.
    pub ns_key: Option<[u8; 32]>,
    /// Gateway install token (flag 0x20): the one name this token may
    /// reserve. `Some` means a gateway token, never a device token.
    pub bound_name: Option<String>,
}

impl std::fmt::Debug for EnrollmentToken {
    // Manual impl: `relay_secret` is a credential and tokens get logged.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnrollmentToken")
            .field("version", &self.version)
            .field("zone", &self.zone)
            .field("ns_addr", &self.ns_addr)
            .field("relay_addrs", &self.relay_addrs)
            .field("gateway_addr", &self.gateway_addr)
            .field("max_uses", &self.max_uses)
            .field("expires_at", &self.expires_at)
            .field("nonce", &self.nonce)
            .field("mac", &self.mac)
            .field("token_id", &self.token_id)
            .field("callback_url", &self.callback_url)
            .field(
                "relay_secret",
                &self.relay_secret.as_ref().map(|_| "<redacted>"),
            )
            .field("ns_key", &self.ns_key.map(hex::encode))
            .field("bound_name", &self.bound_name)
            .finish()
    }
}

/// Result of token validation.
#[derive(Debug, Clone, PartialEq)]
pub enum TokenValidation {
    Valid,
    Expired,
    InvalidMac,
    InvalidVersion,
    Malformed(String),
}

impl std::fmt::Display for TokenValidation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TokenValidation::Valid => write!(f, "valid"),
            TokenValidation::Expired => write!(f, "token expired"),
            TokenValidation::InvalidMac => write!(f, "invalid MAC (wrong secret?)"),
            TokenValidation::InvalidVersion => write!(f, "unsupported token version"),
            TokenValidation::Malformed(msg) => write!(f, "malformed: {}", msg),
        }
    }
}

impl EnrollmentToken {
    /// Create a new enrollment token for a zone.
    ///
    /// The caller provides the zone enrollment secret to compute the MAC.
    pub fn create(
        zone: &str,
        ns_addr: &str,
        relay_addrs: &[String],
        gateway_addr: Option<&str>,
        max_uses: u16,
        expires_at: u64,
        secret: &[u8; 32],
    ) -> Self {
        Self::create_with_relay_secret(
            zone,
            ns_addr,
            relay_addrs,
            gateway_addr,
            max_uses,
            expires_at,
            secret,
            None,
        )
    }

    /// Like [`Self::create`], additionally embedding the relay registration
    /// secret (ZT-01) so the enrolling device can sign `CLIENT_ROUTE` frames
    /// with no manual `agent.toml` edit. `None` produces exactly the legacy
    /// token.
    #[allow(clippy::too_many_arguments)]
    pub fn create_with_relay_secret(
        zone: &str,
        ns_addr: &str,
        relay_addrs: &[String],
        gateway_addr: Option<&str>,
        max_uses: u16,
        expires_at: u64,
        secret: &[u8; 32],
        relay_secret: Option<&str>,
    ) -> Self {
        let mut nonce = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut nonce);

        let mut token = Self {
            version: TOKEN_VERSION,
            zone: zone.to_string(),
            ns_addr: ns_addr.to_string(),
            relay_addrs: relay_addrs.to_vec(),
            gateway_addr: gateway_addr.map(String::from),
            max_uses,
            expires_at,
            nonce,
            mac: [0u8; 32],
            token_id: None,
            callback_url: None,
            relay_secret: relay_secret.map(|s| s.trim().to_string()),
            ns_key: None,
            bound_name: None,
        };

        // Serialize everything except the MAC field, then compute MAC
        let data = token.serialize_without_mac();
        token.mac = hmac_blake2s(secret, &data);
        token
    }

    /// Embed the home name server's public key (flag 0x10) and re-MAC.
    pub fn with_ns_key(mut self, ns_key: [u8; 32], secret: &[u8; 32]) -> Self {
        self.ns_key = Some(ns_key);
        self.mac = hmac_blake2s(secret, &self.serialize_without_mac());
        self
    }

    /// Bind the token to one gateway name (flag 0x20) and re-MAC. The token
    /// then reserves exactly `name` for a gateway and can never enroll a device.
    pub fn with_bound_name(mut self, name: &str, secret: &[u8; 32]) -> Self {
        self.bound_name = Some(name.to_string());
        self.mac = hmac_blake2s(secret, &self.serialize_without_mac());
        self
    }

    /// Serialize the token to binary wire format.
    pub fn serialize(&self) -> Vec<u8> {
        let mut buf = self.serialize_without_mac();
        buf.extend_from_slice(&self.mac);
        buf
    }

    /// Serialize to base64url for use in CLI tokens and QR codes.
    pub fn to_base64url(&self) -> String {
        use base64::Engine;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(self.serialize())
    }

    /// Serialize with `ztlp://enroll/` URI prefix.
    pub fn to_uri(&self) -> String {
        format!("ztlp://enroll/{}", self.to_base64url())
    }

    /// Parse a token from binary wire format.
    pub fn deserialize(data: &[u8]) -> Result<Self, String> {
        let mut pos = 0;

        // Version
        if data.is_empty() {
            return Err("empty token data".to_string());
        }
        let version = data[pos];
        pos += 1;

        if version != TOKEN_VERSION {
            return Err(format!("unsupported version: 0x{:02x}", version));
        }

        // Flags
        if pos >= data.len() {
            return Err("truncated at flags".to_string());
        }
        let flags = data[pos];
        pos += 1;
        if flags & !KNOWN_FLAGS != 0 {
            return Err(format!(
                "unsupported token flags 0x{:02x}: this token was made by a newer ZTLP; update ZTLP and try again",
                flags & !KNOWN_FLAGS
            ));
        }

        // Zone
        let zone = read_len_prefixed_string(data, &mut pos)?;

        // NS address
        let ns_addr = read_len_prefixed_string(data, &mut pos)?;

        // Relay addresses
        if pos >= data.len() {
            return Err("truncated at relay count".to_string());
        }
        let relay_count = data[pos] as usize;
        pos += 1;

        let mut relay_addrs = Vec::with_capacity(relay_count);
        for i in 0..relay_count {
            let addr = read_len_prefixed_string(data, &mut pos)
                .map_err(|e| format!("relay addr {}: {}", i, e))?;
            relay_addrs.push(addr);
        }

        // Gateway address (optional)
        let gateway_addr = if flags & FLAG_HAS_GATEWAY != 0 {
            Some(read_len_prefixed_string(data, &mut pos)?)
        } else {
            None
        };

        // Callback URL (optional) — crf-mpxh fix: covered by HMAC
        let callback_url = if flags & FLAG_HAS_CALLBACK != 0 {
            Some(read_len_prefixed_string(data, &mut pos)?)
        } else {
            None
        };

        // Relay registration secret (optional) — ZT-01, covered by the MAC
        let relay_secret = if flags & FLAG_HAS_RELAY_SECRET != 0 {
            let rs = read_len_prefixed_string(data, &mut pos)?;
            if rs.is_empty() || rs.len() > MAX_RELAY_SECRET_LEN {
                return Err(format!(
                    "relay secret length {} is outside 1..={}",
                    rs.len(),
                    MAX_RELAY_SECRET_LEN
                ));
            }
            Some(rs)
        } else {
            None
        };

        // Home NS public key (optional) — 32 raw bytes, covered by the MAC
        let ns_key = if flags & FLAG_HAS_NS_KEY != 0 {
            if pos + 32 > data.len() {
                return Err("truncated at ns key".to_string());
            }
            let mut k = [0u8; 32];
            k.copy_from_slice(&data[pos..pos + 32]);
            pos += 32;
            Some(k)
        } else {
            None
        };

        // Bound gateway name (optional) — flag 0x20, covered by the MAC
        let bound_name = if flags & FLAG_BOUND_NAME != 0 {
            let name = read_len_prefixed_string(data, &mut pos)
                .map_err(|e| format!("bound name: {}", e))?;
            if name.is_empty() || name.len() > MAX_BOUND_NAME_LEN {
                return Err(format!(
                    "bound name length {} is outside 1..={}",
                    name.len(),
                    MAX_BOUND_NAME_LEN
                ));
            }
            Some(name)
        } else {
            None
        };

        // Max uses
        if pos + 2 > data.len() {
            return Err("truncated at max_uses".to_string());
        }
        let max_uses = u16::from_be_bytes([data[pos], data[pos + 1]]);
        pos += 2;

        // Expires at
        if pos + 8 > data.len() {
            return Err("truncated at expires_at".to_string());
        }
        let expires_at = u64::from_be_bytes([
            data[pos],
            data[pos + 1],
            data[pos + 2],
            data[pos + 3],
            data[pos + 4],
            data[pos + 5],
            data[pos + 6],
            data[pos + 7],
        ]);
        pos += 8;

        // Nonce
        if pos + 16 > data.len() {
            return Err("truncated at nonce".to_string());
        }
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&data[pos..pos + 16]);
        pos += 16;

        // MAC
        if pos + 32 > data.len() {
            return Err("truncated at mac".to_string());
        }
        let mut mac = [0u8; 32];
        mac.copy_from_slice(&data[pos..pos + 32]);

        Ok(Self {
            version,
            zone,
            ns_addr,
            relay_addrs,
            gateway_addr,
            max_uses,
            expires_at,
            nonce,
            mac,
            token_id: None, // Binary tokens don't carry token IDs
            callback_url,   // Parsed from wire format if flag bit 1 set
            relay_secret,   // Parsed from wire format if flag bit 3 set (ZT-01)
            ns_key,         // Parsed from wire format if flag bit 4 set
            bound_name,     // Parsed from wire format if flag bit 5 set
        })
    }

    /// Parse from base64url string, `ztlp://enroll/<base64>` URI, or
    /// `ztlp://enroll/?zone=...&token=...` query-param URI (Bootstrap format).
    pub fn from_base64url(input: &str) -> Result<Self, String> {
        use base64::Engine;

        // Handle Bootstrap-style query-param URIs:
        // ztlp://enroll/?zone=foo.ztlp&ns=1.2.3.4:23096&relay=5.6.7.8:23095&token=abcd&expires=1773728471
        if input.contains("?") && input.contains("token=") {
            return Self::from_query_param_uri(input);
        }

        let b64 = if let Some(stripped) = input.strip_prefix("ztlp://enroll/") {
            stripped
        } else {
            input
        };

        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(b64)
            .map_err(|e| format!("base64 decode error: {}", e))?;

        Self::deserialize(&bytes)
    }

    /// Parse from Bootstrap-style query-param URI.
    /// Format: ztlp://enroll/?zone=<zone>&ns=<host:port>&relay=<host:port>&token=<hex>&expires=<unix>
    ///         [&gateway=<host:port>][&callback=<url>][&nonce=<32hex>&mac=<64hex>]
    ///
    /// **Signed form (v0.30.10+):** when `&nonce=` and `&mac=` are present,
    /// the token's `nonce` and `mac` fields are populated from those params
    /// instead of being zeroed. This lets the NS verify the token via its
    /// existing HMAC-BLAKE2s path with `ZTLP_NS_REQUIRE_REGISTRATION_AUTH=true`.
    ///
    /// **Legacy form:** without `&nonce=` and `&mac=`, the token has a
    /// zeroed MAC and zero nonce. The NS must run with
    /// `ZTLP_NS_REQUIRE_REGISTRATION_AUTH=false` to accept it. The Bootstrap
    /// app tracks token validity server-side in that case.
    fn from_query_param_uri(input: &str) -> Result<Self, String> {
        // Extract query string
        let query = input
            .split('?')
            .nth(1)
            .ok_or_else(|| "no query string in URI".to_string())?;

        let mut zone = None;
        let mut ns_addr = None;
        let mut relay_addrs = Vec::new();
        let mut token_hex = None;
        let mut expires = None;
        let mut gateway_addr = None;
        let mut callback_url = None;
        let mut nonce_hex: Option<String> = None;
        let mut mac_hex: Option<String> = None;

        for pair in query.split('&') {
            let mut kv = pair.splitn(2, '=');
            let key = kv.next().unwrap_or("");
            let val = kv.next().unwrap_or("");
            match key {
                "zone" => zone = Some(val.to_string()),
                "ns" => ns_addr = Some(val.to_string()),
                "relay" => relay_addrs.push(val.to_string()),
                "gateway" => gateway_addr = Some(val.to_string()),
                "token" => token_hex = Some(val.to_string()),
                "expires" => {
                    expires = Some(
                        val.parse::<u64>()
                            .map_err(|_| "invalid expires timestamp".to_string())?,
                    )
                }
                "callback" => {
                    // v0.30.9 Launch / Bootstrap percent-encode the URL
                    // per RFC 3986 (`https://` → `https%3A//`). Without
                    // decoding here, `confirm_enrollment` curls a literal
                    // `https%3A//www.…` and gets curl exit 3 ("URL
                    // malformed"). v0.30.11 fix.
                    //
                    // SEC-74 (CR-65): the decoded value is attacker-
                    // influenceable text that later rides into a curl
                    // subprocess. Validate the http(s) scheme + character
                    // set HERE, at the parse boundary, so a malformed or
                    // option-shaped callback never becomes part of a
                    // parsed token (and can never reach the curl argv,
                    // the deferred-callback file, or the desktop app).
                    // [`crate::validate_callback_url`] lives at the crate
                    // root so both this always-built module and the
                    // tokio-gated `agent::enroll` module can use it.
                    let decoded = percent_decode(val)?;
                    if let Err(e) = validate_callback_url(&decoded) {
                        return Err(format!("invalid callback parameter: {}", e));
                    }
                    callback_url = Some(decoded);
                }
                "nonce" => nonce_hex = Some(val.to_string()),
                "mac" => mac_hex = Some(val.to_string()),
                _ => {} // ignore unknown params
            }
        }

        let zone = zone.ok_or("missing zone parameter")?;
        let ns_addr = ns_addr.ok_or("missing ns parameter")?;
        let token_id = token_hex.ok_or("missing token parameter")?;
        let expires_at = expires.ok_or("missing expires parameter")?;

        // Decode signed-form params if present. Both must appear together
        // or neither; one without the other is a malformed URI.
        let (nonce_bytes, mac_bytes) = match (nonce_hex.as_deref(), mac_hex.as_deref()) {
            (Some(n), Some(m)) => {
                let n_bytes = hex_decode_fixed::<16>(n, "nonce")?;
                let m_bytes = hex_decode_fixed::<32>(m, "mac")?;
                (n_bytes, m_bytes)
            }
            (Some(_), None) => {
                return Err("URI has &nonce= but no &mac=; signed form requires both".to_string());
            }
            (None, Some(_)) => {
                return Err("URI has &mac= but no &nonce=; signed form requires both".to_string());
            }
            (None, None) => ([0u8; 16], [0u8; 32]),
        };

        Ok(EnrollmentToken {
            version: TOKEN_VERSION,
            zone,
            ns_addr,
            relay_addrs,
            gateway_addr,
            max_uses: 1,
            expires_at,
            nonce: nonce_bytes,
            mac: mac_bytes,
            token_id: Some(token_id),
            callback_url,
            // Query-param (Bootstrap) tokens never carried one; the signed
            // binary form is the only carrier (ZT-01).
            relay_secret: None,
            ns_key: None,
            bound_name: None,
        })
    }

    /// Validate the token: check version, MAC, and expiration.
    pub fn validate(&self, secret: &[u8; 32]) -> TokenValidation {
        if self.version != TOKEN_VERSION {
            return TokenValidation::InvalidVersion;
        }

        // Verify MAC
        let data = self.serialize_without_mac();
        let expected_mac = hmac_blake2s(secret, &data);
        if !constant_time_eq(&self.mac, &expected_mac) {
            return TokenValidation::InvalidMac;
        }

        // A gateway token may only name something inside its own zone.
        if let Some(ref name) = self.bound_name {
            let suffix = format!(".{}", self.zone.to_ascii_lowercase());
            let lower = name.to_ascii_lowercase();
            if !lower.ends_with(&suffix) || lower.len() == suffix.len() {
                return TokenValidation::Malformed(format!(
                    "bound name {} is not inside zone {}",
                    name, self.zone
                ));
            }
        }

        // Check expiration
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        if self.expires_at > 0 && now > self.expires_at {
            return TokenValidation::Expired;
        }

        TokenValidation::Valid
    }

    /// Check if the token is expired (without MAC verification).
    pub fn is_expired(&self) -> bool {
        if self.expires_at == 0 {
            return false;
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        now > self.expires_at
    }

    /// Human-readable expiry description.
    pub fn expires_in_human(&self) -> String {
        if self.expires_at == 0 {
            return "never".to_string();
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if now > self.expires_at {
            return "expired".to_string();
        }
        let remaining = self.expires_at - now;
        if remaining < 60 {
            format!("{}s", remaining)
        } else if remaining < 3600 {
            format!("{}m", remaining / 60)
        } else if remaining < 86400 {
            format!("{}h", remaining / 3600)
        } else {
            format!("{}d", remaining / 86400)
        }
    }

    // ── Internal ────────────────────────────────────────────────────

    fn serialize_without_mac(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256);

        // Version
        buf.push(self.version);

        // Flags
        let mut flags: u8 = 0;
        if self.gateway_addr.is_some() {
            flags |= FLAG_HAS_GATEWAY;
        }
        if self.callback_url.is_some() {
            flags |= FLAG_HAS_CALLBACK;
        }
        if self.relay_secret.is_some() {
            flags |= FLAG_HAS_RELAY_SECRET;
        }
        if self.ns_key.is_some() {
            flags |= FLAG_HAS_NS_KEY;
        }
        if self.bound_name.is_some() {
            flags |= FLAG_BOUND_NAME;
        }
        buf.push(flags);

        // Zone
        write_len_prefixed_string(&mut buf, &self.zone);

        // NS address
        write_len_prefixed_string(&mut buf, &self.ns_addr);

        // Relay addresses
        buf.push(self.relay_addrs.len() as u8);
        for addr in &self.relay_addrs {
            write_len_prefixed_string(&mut buf, addr);
        }

        // Gateway address (if present)
        if let Some(ref gw) = self.gateway_addr {
            write_len_prefixed_string(&mut buf, gw);
        }

        // Callback URL (if present) — crf-mpxh fix: covered by HMAC
        if let Some(ref cb) = self.callback_url {
            write_len_prefixed_string(&mut buf, cb);
        }

        // Relay registration secret (if present) — covered by the MAC (ZT-01)
        if let Some(ref rs) = self.relay_secret {
            write_len_prefixed_string(&mut buf, rs);
        }

        // Home NS public key (if present) — covered by the MAC
        if let Some(ref k) = self.ns_key {
            buf.extend_from_slice(k);
        }

        // Bound gateway name (if present) — flag 0x20, covered by the MAC
        if let Some(ref name) = self.bound_name {
            write_len_prefixed_string(&mut buf, name);
        }

        // Max uses
        buf.extend_from_slice(&self.max_uses.to_be_bytes());

        // Expires at
        buf.extend_from_slice(&self.expires_at.to_be_bytes());

        // Nonce
        buf.extend_from_slice(&self.nonce);

        buf
    }
}

// ── Wire format helpers ─────────────────────────────────────────────

fn write_len_prefixed_string(buf: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    buf.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    buf.extend_from_slice(bytes);
}

/// Decode a lowercase hex string into a fixed-size byte array.
///
/// Used by `from_query_param_uri` to parse the v0.30.10 `&nonce=` and
/// `&mac=` URI params. Strict: rejects odd-length input, non-hex chars,
/// and wrong byte count. The `field` argument is folded into the error
/// message so misformatted URIs blame the right param.
fn hex_decode_fixed<const N: usize>(s: &str, field: &str) -> Result<[u8; N], String> {
    if s.len() != N * 2 {
        return Err(format!(
            "{} param must be {} hex chars ({} bytes), got {} chars",
            field,
            N * 2,
            N,
            s.len()
        ));
    }
    let mut out = [0u8; N];
    for (i, chunk) in s.as_bytes().chunks(2).enumerate() {
        let hi = hex_nibble(chunk[0]).ok_or_else(|| format!("{} param: invalid hex", field))?;
        let lo = hex_nibble(chunk[1]).ok_or_else(|| format!("{} param: invalid hex", field))?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

/// Percent-decode a URL query-parameter value.
///
/// Decodes `%XX` triples into their byte values; passes everything else
/// through unchanged. Validates that `%` is always followed by exactly
/// two hex digits — malformed `%` triggers an error so we don't silently
/// store a half-decoded callback URL.
///
/// Required for the `&callback=` URI param introduced in v0.30.9: the
/// URL contains `:` and `/` which Launch percent-encodes (`%3A`, `%2F`)
/// per RFC 3986. Without this, the CLI would `curl https%3A//www.…` —
/// curl exit 3 ("URL malformed"), Bootstrap callback never fires, and
/// the Launch dashboard never flips `ready → redeemed`.
///
/// Does NOT decode `+` as space (URL-encoded forms use `+`, but query
/// params do not — Launch and Bootstrap both emit literal `%20`).
fn percent_decode(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(format!(
                    "truncated percent-encoding at offset {} in {:?}",
                    i, input
                ));
            }
            let hi = hex_nibble(bytes[i + 1])
                .ok_or_else(|| format!("invalid percent-encoding at offset {}", i))?;
            let lo = hex_nibble(bytes[i + 2])
                .ok_or_else(|| format!("invalid percent-encoding at offset {}", i))?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|e| format!("percent-decoded value is not valid UTF-8: {}", e))
}

fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn read_len_prefixed_string(data: &[u8], pos: &mut usize) -> Result<String, String> {
    if *pos + 2 > data.len() {
        return Err("truncated length prefix".to_string());
    }
    let len = u16::from_be_bytes([data[*pos], data[*pos + 1]]) as usize;
    *pos += 2;

    if *pos + len > data.len() {
        return Err(format!(
            "truncated string: need {} bytes at offset {}, have {}",
            len,
            *pos,
            data.len()
        ));
    }
    let s = String::from_utf8(data[*pos..*pos + len].to_vec())
        .map_err(|e| format!("invalid UTF-8: {}", e))?;
    *pos += len;
    Ok(s)
}

// ── HMAC-BLAKE2s ────────────────────────────────────────────────────

/// Compute HMAC-BLAKE2s-256 per RFC 2104.
///
/// **CRITICAL:** This is the standard HMAC construction (with ipad/opad), NOT
/// BLAKE2s's native keyed-hash mode. The Elixir NS at `ZtlpNs.Enrollment.hmac_blake2s/2`
/// uses RFC 2104 HMAC, so any deviation here breaks token verification across
/// the Rust/Elixir boundary.
///
/// Historical bug: prior to the v0.30.0 fix this function used BLAKE2s keyed
/// mode (`Blake2sMac256::new_from_slice(key)`), which produces a *different*
/// 32-byte MAC from RFC 2104 HMAC even though both are "BLAKE2s with a key".
/// Tokens minted by the buggy Rust side were silently rejected by NS with the
/// uninformative `0x08 0x03` "invalid token" wire error. See PR adding this
/// comment for the full diagnosis.
///
/// Delegates to `admission::hmac_blake2s` which already had the correct
/// RFC 2104 implementation and is byte-compatible with the Elixir relay.
pub fn hmac_blake2s(key: &[u8], data: &[u8]) -> [u8; 32] {
    crate::admission::hmac_blake2s(key, data)
}

/// Constant-time comparison to prevent timing attacks.
fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    use subtle::ConstantTimeEq;
    a.ct_eq(b).into()
}

/// Generate a random 32-byte enrollment secret.
pub fn generate_enrollment_secret() -> [u8; 32] {
    let mut secret = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut secret);
    secret
}

/// Pin a gateway's static Noise public key to the config file.
///
/// Reads the existing config, adds the key (base64-encoded) to the
/// `pinned_gateway_keys` list if not already present, and writes it back.
///
/// This is called after a successful first enrollment to bind the client
/// to the specific gateway it enrolled with. Subsequent connections will
/// reject gateways with different static keys.
///
/// PR #204 review (ffi.rs:907): `pinned_gateway_keys` is a TOML **root**
/// key. The pre-fix implementation appended the pins line to the END of
/// the file, so a config ending with a table (`[transport]`) got the pins
/// written INSIDE that table; the root-only pin loaders (`doc.get(...)` in
/// `ffi.rs` / `ztlp-cli.rs`) then saw no pins at all and both FFI
/// connection paths silently skipped gateway-pin verification even though
/// this function returned success. The writer now parses the config,
/// reads/migrates/validates the existing pins through TOML, and edits the
/// document with `toml_edit` (syntax-aware, NOT a line-prefix scan) so pins
/// are spliced at the TOML **root** regardless of multiline string values
/// (`identity = '''...'''`), comments, or trailing tables — always where the
/// loaders look. A `pinned_gateway_keys` key nested inside a table is
/// rejected with an actionable error rather than silently treated as absent.
pub fn pin_gateway_key(
    config_path: &Path,
    key: &[u8; 32],
) -> Result<(), Box<dyn std::error::Error>> {
    use base64::Engine;

    let encoded = base64::engine::general_purpose::STANDARD.encode(key);

    // Read existing config content (or start fresh)
    let contents = if config_path.exists() {
        std::fs::read_to_string(config_path)?
    } else {
        String::new()
    };

    let mut doc: Option<toml::Value> = None;
    if !contents.trim().is_empty() {
        doc = Some(
            contents
                .parse::<toml::Value>()
                .map_err(|e| format!("cannot parse {}: {e}", config_path.display()))?,
        );
    }

    // PR #204 review: collect the existing pins from the TOML ROOT.
    // `pinned_gateway_keys = []` (deliberately empty) is preserved and the
    // new key appended to it. A root key that is not an array of base64
    // strings, or a same-named key nested inside any table, is an error —
    // never a silent "no pins" (which would disable pin verification).
    let mut existing_keys: Vec<String> = Vec::new();
    if let Some(d) = doc.as_ref() {
        if let Some(raw) = d.get("pinned_gateway_keys") {
            let arr = raw.as_array().ok_or_else(|| {
                format!(
                    "pinned_gateway_keys in {} must be an array of base64 strings",
                    config_path.display()
                )
            })?;
            for item in arr {
                let s = item.as_str().ok_or_else(|| {
                    format!(
                        "pinned_gateway_keys entry in {} is not a string",
                        config_path.display()
                    )
                })?;
                existing_keys.push(s.trim().to_string());
            }
        }
        // A `pinned_gateway_keys` written inside a table (the pre-fix append
        // bug) would be invisible to the root-only loaders; reject it so the
        // operator migrates it to the root instead of silently losing pins.
        if d.get("pinned_gateway_keys").is_none() {
            for (name, value) in d.as_table().into_iter().flatten() {
                if name == "pinned_gateway_keys" {
                    let _ = value;
                    return Err(format!(
                        "pinned_gateway_keys in {} is nested inside a table; move it to the \
                         TOML root (the pin loaders only read root-level pins)",
                        config_path.display()
                    )
                    .into());
                }
                // One level of nesting is what the pre-fix writer produced
                // (e.g. `[transport]` with pins appended under it).
                if let Some(tbl) = value.as_table() {
                    if tbl.contains_key("pinned_gateway_keys") {
                        return Err(format!(
                            "pinned_gateway_keys in {} is nested inside [{name}]; move it to \
                             the TOML root (the pin loaders only read root-level pins)",
                            config_path.display()
                        )
                        .into());
                    }
                }
            }
        }
    }

    // Already pinned? (compare the decoded root pins, not a raw substring —
    // a substring match could hit a pin inside a nested table or a comment.)
    if existing_keys.iter().any(|k| k == &encoded) {
        return Ok(());
    }
    existing_keys.push(encoded.clone());

    // Splice the pins into the ROOT key/value section with a SYNTAX-AWARE
    // edit (toml_edit): the insertion point is found by the TOML parser, not
    // by a line-prefix scan, so multiline strings (`identity = '''...'''`),
    // comments, and trailing whitespace all survive untouched. Appending at
    // the end of the file (the pre-fix behaviour) would place the pins inside
    // whatever table the config ends with.
    //
    // PR #204 review: if a root `pinned_gateway_keys` already exists, REPLACE
    // its array in place with the combined list — never insert a second
    // declaration, which would produce duplicate TOML keys and fail the
    // reparse below before saving.
    let new_contents = {
        let mut doc = match contents.parse::<toml_edit::DocumentMut>() {
            Ok(d) => d,
            // Unparseable config: the toml::Value parse above would have
            // failed already; be explicit rather than silently mangling.
            Err(e) => {
                return Err(format!("cannot parse {}: {e}", config_path.display()).into());
            }
        };
        // `Table::entry` on the root table appends a NEW key/value pair at
        // the end of the root section when vacant (after the last root
        // key/value, before any `[table]` header) and returns the existing
        // item when occupied — exactly the replace-or-insert semantics we
        // need, with zero text scanning.
        match doc.entry("pinned_gateway_keys") {
            toml_edit::Entry::Occupied(occ) => {
                let item = occ.into_mut();
                let arr = item.as_array_mut().ok_or_else(|| {
                    format!(
                        "pinned_gateway_keys in {} must be an array of base64 strings",
                        config_path.display()
                    )
                })?;
                arr.push(toml_edit::Value::from(encoded.clone()));
            }
            toml_edit::Entry::Vacant(vac) => {
                let arr: toml_edit::Array = existing_keys
                    .iter()
                    .cloned()
                    .map(toml_edit::Value::from)
                    .collect();
                vac.insert(toml_edit::Item::Value(toml_edit::Value::Array(arr)));
            }
        }
        doc.to_string()
    };

    // Verify the result parses and the pins land at the root before writing.
    let reparsed: toml::Value = new_contents.parse().map_err(|e| {
        format!(
            "internal error: reparsed config for {}: {e}",
            config_path.display()
        )
    })?;
    let root_pins = reparsed
        .get("pinned_gateway_keys")
        .and_then(|v| v.as_array());
    let ok =
        root_pins.is_some_and(|arr| arr.iter().filter_map(|v| v.as_str()).any(|s| s == encoded));
    if !ok {
        return Err(format!(
            "internal error: failed to write root-level pinned_gateway_keys to {}",
            config_path.display()
        )
        .into());
    }

    std::fs::write(config_path, new_contents)?;
    Ok(())
}

/// Parse a duration string like "24h", "7d", "30m", "3600s" into seconds.
pub fn parse_duration_secs(s: &str) -> Result<u64, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("empty duration".to_string());
    }

    let (num_str, multiplier) = if let Some(n) = s.strip_suffix('d') {
        (n, 86400u64)
    } else if let Some(n) = s.strip_suffix('h') {
        (n, 3600u64)
    } else if let Some(n) = s.strip_suffix('m') {
        (n, 60u64)
    } else if let Some(n) = s.strip_suffix('s') {
        (n, 1u64)
    } else {
        // Assume seconds if no suffix
        (s, 1u64)
    };

    let num: u64 = num_str
        .parse()
        .map_err(|e| format!("invalid number '{}': {}", num_str, e))?;

    Ok(num * multiplier)
}

// ── Tests ───────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // ── ZT-01: relay secret carried in the token (flag 0x08) ───────────
    //
    // A prod-mode relay drops CLIENT_ROUTE frames that are not signed with
    // its registration secret, and the token used not to carry that secret,
    // so a freshly enrolled device 504'd on every relayed site until
    // someone edited agent.toml by hand. The secret rides inside the signed
    // token (so it is MAC-covered, like the callback URL) and `ztlp setup`
    // writes it for the user.

    const RELAY_SECRET: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    // ── 0x10 FLAG_HAS_NS_KEY (NS-anchored gateway trust) ──────────────

    fn ns_key_token() -> (EnrollmentToken, [u8; 32]) {
        let secret = [7u8; 32];
        let t = EnrollmentToken::create_with_relay_secret(
            "trs.ztlp",
            "44.227.148.151:23096",
            &["44.227.148.151:23095".to_string()],
            None,
            1,
            0,
            &secret,
            Some("ab".repeat(32).as_str()),
        )
        .with_ns_key([0x42; 32], &secret);
        (t, secret)
    }

    #[test]
    fn ns_key_round_trips_and_is_covered_by_the_mac() {
        let (t, secret) = ns_key_token();
        let bytes = t.serialize();
        assert_eq!(bytes[1] & FLAG_HAS_NS_KEY, FLAG_HAS_NS_KEY);
        let parsed = EnrollmentToken::deserialize(&bytes).expect("test value");
        assert_eq!(parsed.ns_key, Some([0x42; 32]));
        assert_eq!(parsed.relay_secret, t.relay_secret);
        assert_eq!(parsed.validate(&secret), TokenValidation::Valid);
        // Tamper with one key byte: MAC must fail.
        let pos = bytes
            .windows(32)
            .position(|w| w == [0x42; 32])
            .expect("test value");
        let mut bad = bytes.clone();
        bad[pos] ^= 1;
        let tampered = EnrollmentToken::deserialize(&bad).expect("test value");
        assert_eq!(tampered.validate(&secret), TokenValidation::InvalidMac);
    }

    #[test]
    fn token_without_ns_key_is_byte_identical_to_the_legacy_layout() {
        let secret = [7u8; 32];
        let t = EnrollmentToken::create("trs.ztlp", "1.2.3.4:23096", &[], None, 1, 0, &secret);
        assert_eq!(t.ns_key, None);
        let bytes = t.serialize();
        assert_eq!(bytes[1] & FLAG_HAS_NS_KEY, 0);
        // version, flags, zone, ns, relay count, max_uses, expires, nonce, mac
        let expected_len = 1 + 1 + (2 + 8) + (2 + 13) + 1 + 2 + 8 + 16 + 32;
        assert_eq!(bytes.len(), expected_len);
        assert_eq!(
            EnrollmentToken::deserialize(&bytes)
                .expect("test value")
                .ns_key,
            None
        );
    }

    #[test]
    fn truncated_ns_key_is_rejected() {
        let (t, _) = ns_key_token();
        let bytes = t.serialize_without_mac();
        // Cut inside the key: everything after relay secret is shorter than 32.
        let pos = bytes
            .windows(32)
            .position(|w| w == [0x42; 32])
            .expect("test value");
        let err = EnrollmentToken::deserialize(&bytes[..pos + 10]).expect_err("must fail");
        assert!(err.contains("ns key"), "{err}");
    }

    #[test]
    fn uri_round_trip_keeps_the_ns_key() {
        let (t, secret) = ns_key_token();
        let parsed = EnrollmentToken::from_base64url(&t.to_uri()).expect("test value");
        assert_eq!(parsed.ns_key, Some([0x42; 32]));
        assert_eq!(parsed.validate(&secret), TokenValidation::Valid);
    }

    /// PR #204 review (ffi.rs:907): pinning into a config that already
    /// contains tables must write `pinned_gateway_keys` at the TOML ROOT,
    /// not inside the last table — the root-only pin loaders would
    /// otherwise see no pins and silently skip gateway-pin verification.
    #[test]
    fn pin_gateway_key_writes_root_pins_even_when_config_ends_with_tables() {
        let dir = std::env::temp_dir().join(format!("ztlp-pin-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("test value");
        let cfg = dir.join("config.toml");
        std::fs::write(&cfg, "identity = \"abc\"\n\n[transport]\ngso = \"auto\"\n")
            .expect("test value");

        let key = [0x42u8; 32];
        super::pin_gateway_key(&cfg, &key).expect("test value");

        let contents = std::fs::read_to_string(&cfg).expect("test value");
        let doc: toml::Value = contents.parse().expect("test value");
        // The pins must be a ROOT array containing the new key...
        let pins = doc
            .get("pinned_gateway_keys")
            .and_then(|v| v.as_array())
            .expect("pinned_gateway_keys must be at the TOML root");
        use base64::Engine;
        let encoded = base64::engine::general_purpose::STANDARD.encode(key);
        assert!(
            pins.iter().any(|v| v.as_str() == Some(encoded.as_str())),
            "root pins must contain the new key: {contents}"
        );
        // ...and the pre-existing table must be intact.
        assert_eq!(
            doc.get("transport")
                .and_then(|t| t.get("gso"))
                .and_then(|v| v.as_str()),
            Some("auto")
        );

        // Idempotent: pinning the same key again is a no-op success.
        super::pin_gateway_key(&cfg, &key).expect("test value");
        let doc2: toml::Value = std::fs::read_to_string(&cfg)
            .expect("test value")
            .parse()
            .expect("test value");
        let pins2 = doc2
            .get("pinned_gateway_keys")
            .and_then(|v| v.as_array())
            .expect("test value");
        assert_eq!(pins2.len(), 1);

        // A misplaced (nested) pins key from the pre-fix writer is rejected,
        // not silently treated as absent.
        std::fs::write(
            &cfg,
            "[transport]\ngso = \"auto\"\npinned_gateway_keys = [\"x\"]\n",
        )
        .expect("test value");
        let err = super::pin_gateway_key(&cfg, &[0x99u8; 32]).expect_err("must fail");
        assert!(
            format!("{err}").contains("nested"),
            "expected nested-pins error, got: {err}"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// PR #204 review (enrollment.rs:983): a multiline string value whose
    /// continuation lines start with `[` (e.g. `identity = '''\n[work]/...\n'''`)
    /// must NOT be mistaken for a table header by the insertion-point scan.
    /// The pre-fix line-prefix scan treated the continuation as a `[table]`
    /// header and inserted the pins inside the string, so the reparse found
    /// no root `pinned_gateway_keys` and the call failed. The syntax-aware
    /// toml_edit writer preserves multiline values and lands the pins at the
    /// root regardless.
    #[test]
    fn pin_gateway_key_preserves_multiline_string_values() {
        let dir = std::env::temp_dir().join(format!("ztlp-pin-ml-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("test value");
        let cfg = dir.join("config.toml");
        // Multiline string with a `[` at the start of a continuation line.
        std::fs::write(
            &cfg,
            "identity = '''\n[work]/identity.json\nzone = \"test\"\n'''\n",
        )
        .expect("test value");

        let key = [0xABu8; 32];
        super::pin_gateway_key(&cfg, &key).expect("test value");

        let contents = std::fs::read_to_string(&cfg).expect("test value");
        let doc: toml::Value = contents.parse().expect("test value");

        // The multiline string must be intact...
        assert_eq!(
            doc.get("identity").and_then(|v| v.as_str()),
            Some("[work]/identity.json\nzone = \"test\"\n"),
            "multiline string must survive untouched: {contents}"
        );
        // ...and the pins must be at the root.
        use base64::Engine;
        let encoded = base64::engine::general_purpose::STANDARD.encode(key);
        let pins = doc
            .get("pinned_gateway_keys")
            .and_then(|v| v.as_array())
            .expect("pinned_gateway_keys must be at the TOML root");
        assert!(
            pins.iter().any(|v| v.as_str() == Some(encoded.as_str())),
            "root pins must contain the new key: {contents}"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Cross-language vector: the NS enrollment test enrolls with these exact
    /// bytes (`ns/test/ztlp_ns/enrollment_test.exs`), so a parser skew on
    /// either side (the 0x02 bug class) fails a test. Regenerate only for an
    /// intentional format change: `ZTLP_WRITE_GOLDEN=1 cargo test --lib
    /// enrollment::tests::token_with_every_flag_matches_the_shared_vector`.
    #[test]
    fn token_with_every_flag_matches_the_shared_vector() {
        let secret = [7u8; 32];
        let mut t = EnrollmentToken::create_with_relay_secret(
            "trs.ztlp",
            "127.0.0.1:23096",
            &["127.0.0.1:23095".to_string()],
            Some("127.0.0.1:23097"),
            0,
            0,
            &secret,
            Some("cd".repeat(32).as_str()),
        );
        t.callback_url = Some("https://example.invalid/cb".to_string());
        t.nonce = [0x5a; 16];
        let t = t.with_ns_key([0x42; 32], &secret);
        let hex_now = hex::encode(t.serialize());
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/enrollment_token_all_flags.hex");
        if std::env::var("ZTLP_WRITE_GOLDEN").as_deref() == Ok("1") {
            std::fs::write(&path, format!("{hex_now}\n")).expect("test value");
        }
        let committed = std::fs::read_to_string(&path).expect("test value");
        assert_eq!(committed.trim(), hex_now);
        assert_eq!(t.serialize()[1], 0x01 | 0x02 | 0x08 | 0x10);
    }

    // ── 0x20 FLAG_BOUND_NAME (gateway install token) ──────────────────

    fn gateway_vector_token() -> (EnrollmentToken, [u8; 32]) {
        let secret = [7u8; 32];
        let mut t = EnrollmentToken::create_with_relay_secret(
            "trs.ztlp",
            "127.0.0.1:23096",
            &["127.0.0.1:23095".to_string()],
            Some("127.0.0.1:23097"),
            1,
            0,
            &secret,
            Some("cd".repeat(32).as_str()),
        );
        t.callback_url = Some("https://example.invalid/cb".to_string());
        t.nonce = [0x5a; 16];
        let t = t
            .with_ns_key([0x42; 32], &secret)
            .with_bound_name("whoami.trs.ztlp", &secret);
        (t, secret)
    }

    /// Cross-language vector shared with the NS (`parse_token`) and the
    /// panel minter. Generated independently; never regenerate it from here.
    #[test]
    fn gateway_token_matches_the_shared_vector() {
        let (t, secret) = gateway_vector_token();
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/enrollment_token_gateway_bound_name.hex");
        let committed = std::fs::read_to_string(&path).expect("fixture present");
        let bytes = t.serialize();
        assert_eq!(hex::encode(&bytes), committed.trim());
        assert_eq!(bytes[1], 0x3B);

        let raw = hex::decode(committed.trim()).expect("fixture is hex");
        let parsed = EnrollmentToken::deserialize(&raw).expect("fixture parses");
        assert_eq!(parsed.bound_name.as_deref(), Some("whoami.trs.ztlp"));
        assert_eq!(parsed.ns_key, Some([0x42; 32]));
        assert_eq!(parsed.max_uses, 1);
        assert_eq!(parsed.validate(&secret), TokenValidation::Valid);
        assert_eq!(parsed.serialize(), raw);
    }

    #[test]
    fn bound_name_is_covered_by_the_mac() {
        let (t, secret) = gateway_vector_token();
        let mut bytes = t.serialize();
        let at = bytes
            .windows(b"whoami".len())
            .position(|w| w == b"whoami")
            .expect("name in wire bytes");
        bytes[at] = b'x';
        let tampered = EnrollmentToken::deserialize(&bytes).expect("still parses");
        assert_eq!(tampered.validate(&secret), TokenValidation::InvalidMac);
    }

    #[test]
    fn bound_name_round_trips_without_other_optional_fields() {
        let secret = [9u8; 32];
        let t = EnrollmentToken::create("trs.ztlp", "1.2.3.4:23096", &[], None, 1, 0, &secret)
            .with_bound_name("svc.trs.ztlp", &secret);
        assert_eq!(t.serialize()[1], FLAG_BOUND_NAME);
        let p = EnrollmentToken::from_base64url(&t.to_uri()).expect("parses");
        assert_eq!(p.bound_name.as_deref(), Some("svc.trs.ztlp"));
        assert_eq!(p.validate(&secret), TokenValidation::Valid);
    }

    #[test]
    fn token_without_bound_name_has_no_flag_and_no_extra_bytes() {
        let secret = [7u8; 32];
        let t = EnrollmentToken::create("trs.ztlp", "1.2.3.4:23096", &[], None, 1, 0, &secret);
        assert_eq!(t.bound_name, None);
        let bytes = t.serialize();
        assert_eq!(bytes[1] & FLAG_BOUND_NAME, 0);
        let expected_len = 1 + 1 + (2 + 8) + (2 + 13) + 1 + 2 + 8 + 16 + 32;
        assert_eq!(bytes.len(), expected_len);
        assert_eq!(
            EnrollmentToken::deserialize(&bytes)
                .expect("parses")
                .bound_name,
            None
        );
    }

    fn token_with_raw_bound_name(name: &[u8]) -> Vec<u8> {
        // Build the wire bytes by hand so invalid names can be encoded.
        let secret = [7u8; 32];
        let t = EnrollmentToken::create("trs.ztlp", "1.2.3.4:23096", &[], None, 1, 0, &secret);
        let legacy = t.serialize_without_mac();
        // legacy layout: ver, flags, zone, ns, relay_count(0) | max_uses ...
        let head_len = 1 + 1 + (2 + 8) + (2 + 13) + 1;
        let mut out = legacy[..head_len].to_vec();
        out[1] |= FLAG_BOUND_NAME;
        out.extend_from_slice(&(name.len() as u16).to_be_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(&legacy[head_len..]);
        let mac = hmac_blake2s(&secret, &out);
        out.extend_from_slice(&mac);
        out
    }

    #[test]
    fn empty_bound_name_is_rejected_on_parse() {
        let err = EnrollmentToken::deserialize(&token_with_raw_bound_name(b""))
            .expect_err("empty name must not parse");
        assert!(err.contains("bound name"), "{err}");
    }

    #[test]
    fn oversized_bound_name_is_rejected_on_parse() {
        let long = format!("{}.trs.ztlp", "a".repeat(250));
        let err = EnrollmentToken::deserialize(&token_with_raw_bound_name(long.as_bytes()))
            .expect_err("oversized name must not parse");
        assert!(err.contains("bound name"), "{err}");
    }

    #[test]
    fn non_utf8_bound_name_is_rejected_on_parse() {
        assert!(
            EnrollmentToken::deserialize(&token_with_raw_bound_name(b"\xff\xfe.trs.ztlp")).is_err()
        );
    }

    #[test]
    fn bound_name_outside_the_zone_fails_validation() {
        let secret = [7u8; 32];
        for bad in ["admin.other.ztlp", "trs.ztlp", "eviltrs.ztlp"] {
            let t = EnrollmentToken::create("trs.ztlp", "1.2.3.4:23096", &[], None, 1, 0, &secret)
                .with_bound_name(bad, &secret);
            let p = EnrollmentToken::deserialize(&t.serialize()).expect("parses");
            assert!(
                matches!(p.validate(&secret), TokenValidation::Malformed(_)),
                "{bad} must not validate"
            );
        }
    }

    #[test]
    fn debug_output_shows_the_bound_name() {
        let (t, _) = gateway_vector_token();
        assert!(format!("{t:?}").contains("whoami.trs.ztlp"));
    }

    #[test]
    fn flag_0x40_is_still_unknown() {
        let mut bytes = token_with_relay_secret(None).serialize();
        bytes[1] |= 0x40;
        let err = EnrollmentToken::deserialize(&bytes).expect_err("0x40 is unknown");
        assert!(err.contains("unsupported"), "{err}");
    }

    fn token_with_relay_secret(secret: Option<&str>) -> EnrollmentToken {
        EnrollmentToken::create_with_relay_secret(
            "office.acme.ztlp",
            "10.0.0.5:23096",
            &["10.0.0.5:23095".to_string()],
            None,
            1,
            u64::MAX,
            &test_secret(),
            secret,
        )
    }

    #[test]
    fn relay_secret_roundtrips_through_the_wire_format() {
        let t = token_with_relay_secret(Some(RELAY_SECRET));
        let parsed = EnrollmentToken::deserialize(&t.serialize()).expect("parses");
        assert_eq!(parsed.relay_secret.as_deref(), Some(RELAY_SECRET));
        assert_eq!(parsed.validate(&test_secret()), TokenValidation::Valid);
    }

    #[test]
    fn relay_secret_roundtrips_through_the_uri() {
        let t = token_with_relay_secret(Some(RELAY_SECRET));
        let parsed = EnrollmentToken::from_base64url(&t.to_uri()).expect("parses");
        assert_eq!(parsed.relay_secret.as_deref(), Some(RELAY_SECRET));
    }

    #[test]
    fn token_without_relay_secret_is_byte_identical_to_the_old_format() {
        // Flag 0x08 unset: nothing may change on the wire, so tokens minted
        // without a secret still parse on every existing client and the NS.
        let with_none = token_with_relay_secret(None);
        let old = EnrollmentToken::create(
            "office.acme.ztlp",
            "10.0.0.5:23096",
            &["10.0.0.5:23095".to_string()],
            None,
            1,
            u64::MAX,
            &test_secret(),
        );
        assert_eq!(with_none.relay_secret, None);
        assert_eq!(
            with_none.serialize_without_mac()[1] & FLAG_HAS_RELAY_SECRET,
            0,
            "flag must stay clear"
        );
        assert_eq!(
            old.serialize_without_mac().len(),
            with_none.serialize_without_mac().len(),
            "no extra bytes when there is no secret"
        );
    }

    #[test]
    fn relay_secret_is_covered_by_the_mac() {
        let t = token_with_relay_secret(Some(RELAY_SECRET));
        let mut bytes = t.serialize();
        // flip one byte of the secret inside the wire bytes
        let at = bytes
            .windows(RELAY_SECRET.len())
            .position(|w| w == RELAY_SECRET.as_bytes())
            .expect("secret present in the wire bytes");
        bytes[at] ^= 0x01;
        let tampered = EnrollmentToken::deserialize(&bytes).expect("still parses");
        assert_eq!(
            tampered.validate(&test_secret()),
            TokenValidation::InvalidMac,
            "a tampered secret must fail the MAC"
        );
    }

    #[test]
    fn relay_secret_does_not_displace_callback_or_gateway() {
        let mut t = token_with_relay_secret(Some(RELAY_SECRET));
        t.gateway_addr = Some("10.0.0.5:23097".into());
        t.callback_url = Some("https://example.invalid/cb".into());
        t.mac = hmac_blake2s(&test_secret(), &t.serialize_without_mac());
        let p = EnrollmentToken::deserialize(&t.serialize()).expect("parses");
        assert_eq!(p.gateway_addr.as_deref(), Some("10.0.0.5:23097"));
        assert_eq!(
            p.callback_url.as_deref(),
            Some("https://example.invalid/cb")
        );
        assert_eq!(p.relay_secret.as_deref(), Some(RELAY_SECRET));
        assert_eq!(p.max_uses, 1);
        assert_eq!(p.validate(&test_secret()), TokenValidation::Valid);
    }

    #[test]
    fn unknown_flag_bits_are_rejected_not_misparsed() {
        // An old client handed a token with a flag it does not know must say
        // so instead of silently reading the new field as max_uses/expiry.
        let mut bytes = token_with_relay_secret(Some(RELAY_SECRET)).serialize();
        bytes[1] |= 0x80; // reserved bit
        let Err(err) = EnrollmentToken::deserialize(&bytes) else {
            panic!("a token with an unknown flag bit must not parse");
        };
        assert!(err.contains("unsupported"), "{err}");
    }

    #[test]
    fn oversized_relay_secret_is_rejected_on_parse() {
        let mut t = token_with_relay_secret(Some(RELAY_SECRET));
        t.relay_secret = Some("a".repeat(MAX_RELAY_SECRET_LEN + 1));
        t.mac = hmac_blake2s(&test_secret(), &t.serialize_without_mac());
        let Err(err) = EnrollmentToken::deserialize(&t.serialize()) else {
            panic!("an oversized relay secret must not parse");
        };
        assert!(err.contains("relay secret"), "{err}");
    }

    #[test]
    fn debug_output_never_prints_the_relay_secret() {
        let t = token_with_relay_secret(Some(RELAY_SECRET));
        assert!(
            !format!("{t:?}").contains(RELAY_SECRET),
            "Debug must redact the relay secret"
        );
    }

    fn test_secret() -> [u8; 32] {
        let mut s = [0u8; 32];
        s[0] = 0x42;
        s[31] = 0xFF;
        s
    }

    #[test]
    fn test_create_and_serialize_roundtrip() {
        let secret = test_secret();
        let token = EnrollmentToken::create(
            "office.acme.ztlp",
            "10.0.0.5:23096",
            &["10.0.0.5:23095".to_string()],
            Some("10.0.0.5:23097"),
            10,
            u64::MAX, // far future
            &secret,
        );

        let bytes = token.serialize();
        let parsed = EnrollmentToken::deserialize(&bytes).expect("should parse");

        assert_eq!(parsed.version, TOKEN_VERSION);
        assert_eq!(parsed.zone, "office.acme.ztlp");
        assert_eq!(parsed.ns_addr, "10.0.0.5:23096");
        assert_eq!(parsed.relay_addrs, vec!["10.0.0.5:23095"]);
        assert_eq!(parsed.gateway_addr, Some("10.0.0.5:23097".to_string()));
        assert_eq!(parsed.max_uses, 10);
        assert_eq!(parsed.nonce, token.nonce);
        assert_eq!(parsed.mac, token.mac);
    }

    #[test]
    fn test_base64url_roundtrip() {
        let secret = test_secret();
        let token = EnrollmentToken::create(
            "test.ztlp",
            "127.0.0.1:23096",
            &["127.0.0.1:23095".to_string()],
            None,
            1,
            u64::MAX,
            &secret,
        );

        let b64 = token.to_base64url();
        let parsed = EnrollmentToken::from_base64url(&b64).expect("should parse");
        assert_eq!(parsed.zone, "test.ztlp");
        assert_eq!(parsed.gateway_addr, None);
    }

    #[test]
    fn test_uri_roundtrip() {
        let secret = test_secret();
        let token = EnrollmentToken::create(
            "test.ztlp",
            "127.0.0.1:23096",
            &[],
            None,
            0,
            u64::MAX,
            &secret,
        );

        let uri = token.to_uri();
        assert!(uri.starts_with("ztlp://enroll/"));
        let parsed = EnrollmentToken::from_base64url(&uri).expect("should parse URI");
        assert_eq!(parsed.zone, "test.ztlp");
    }

    #[test]
    fn test_validate_valid_token() {
        let secret = test_secret();
        let token = EnrollmentToken::create(
            "test.ztlp",
            "127.0.0.1:23096",
            &[],
            None,
            0,
            u64::MAX,
            &secret,
        );

        assert_eq!(token.validate(&secret), TokenValidation::Valid);
    }

    #[test]
    fn test_validate_wrong_secret() {
        let secret = test_secret();
        let token = EnrollmentToken::create(
            "test.ztlp",
            "127.0.0.1:23096",
            &[],
            None,
            0,
            u64::MAX,
            &secret,
        );

        let wrong_secret = [0xAA; 32];
        assert_eq!(token.validate(&wrong_secret), TokenValidation::InvalidMac);
    }

    #[test]
    fn test_validate_expired_token() {
        let secret = test_secret();
        let token = EnrollmentToken::create(
            "test.ztlp",
            "127.0.0.1:23096",
            &[],
            None,
            0,
            1, // expired: unix timestamp 1
            &secret,
        );

        assert_eq!(token.validate(&secret), TokenValidation::Expired);
    }

    #[test]
    fn test_validate_tampered_zone() {
        let secret = test_secret();
        let token = EnrollmentToken::create(
            "test.ztlp",
            "127.0.0.1:23096",
            &[],
            None,
            0,
            u64::MAX,
            &secret,
        );

        let mut bytes = token.serialize();
        // Tamper with a byte in the zone name
        bytes[4] = b'X';
        let tampered = EnrollmentToken::deserialize(&bytes).expect("should parse");
        assert_eq!(tampered.validate(&secret), TokenValidation::InvalidMac);
    }

    #[test]
    fn test_multiple_relay_addrs() {
        let secret = test_secret();
        let relays = vec![
            "10.0.0.1:23095".to_string(),
            "10.0.0.2:23095".to_string(),
            "10.0.0.3:23095".to_string(),
        ];
        let token = EnrollmentToken::create(
            "mesh.acme.ztlp",
            "10.0.0.1:23096",
            &relays,
            None,
            100,
            u64::MAX,
            &secret,
        );

        let bytes = token.serialize();
        let parsed = EnrollmentToken::deserialize(&bytes).expect("should parse");
        assert_eq!(parsed.relay_addrs.len(), 3);
        assert_eq!(parsed.relay_addrs, relays);
        assert_eq!(parsed.validate(&secret), TokenValidation::Valid);
    }

    #[test]
    fn test_hmac_blake2s_deterministic() {
        let key = [0x42u8; 32];
        let data = b"hello world";
        let mac1 = hmac_blake2s(&key, data);
        let mac2 = hmac_blake2s(&key, data);
        assert_eq!(mac1, mac2);
    }

    #[test]
    fn test_hmac_blake2s_different_keys() {
        let key1 = [0x42u8; 32];
        let key2 = [0x43u8; 32];
        let data = b"hello world";
        let mac1 = hmac_blake2s(&key1, data);
        let mac2 = hmac_blake2s(&key2, data);
        assert_ne!(mac1, mac2);
    }

    #[test]
    fn test_parse_duration_secs() {
        assert_eq!(parse_duration_secs("24h").ok(), Some(86400));
        assert_eq!(parse_duration_secs("7d").ok(), Some(604800));
        assert_eq!(parse_duration_secs("30m").ok(), Some(1800));
        assert_eq!(parse_duration_secs("3600s").ok(), Some(3600));
        assert_eq!(parse_duration_secs("3600").ok(), Some(3600));
        assert!(parse_duration_secs("").is_err());
        assert!(parse_duration_secs("abc").is_err());
    }

    #[test]
    fn test_generate_enrollment_secret() {
        let s1 = generate_enrollment_secret();
        let s2 = generate_enrollment_secret();
        assert_ne!(s1, s2); // extremely unlikely to collide
        assert_eq!(s1.len(), 32);
    }

    #[test]
    fn test_deserialize_truncated() {
        assert!(EnrollmentToken::deserialize(&[]).is_err());
        assert!(EnrollmentToken::deserialize(&[0x01]).is_err());
        assert!(EnrollmentToken::deserialize(&[0x01, 0x00]).is_err());
    }

    #[test]
    fn test_deserialize_wrong_version() {
        let mut data = vec![0x02, 0x00]; // version 2
        data.extend_from_slice(&[0x00, 0x04]); // zone len
        data.extend_from_slice(b"test");
        let err = EnrollmentToken::deserialize(&data).expect_err("should fail on bad version");
        assert!(err.contains("unsupported version"));
    }

    #[test]
    fn test_expires_in_human() {
        let secret = test_secret();

        // Never expires
        let token = EnrollmentToken::create("t.ztlp", "1:1", &[], None, 0, 0, &secret);
        assert_eq!(token.expires_in_human(), "never");

        // Already expired
        let token = EnrollmentToken::create("t.ztlp", "1:1", &[], None, 0, 1, &secret);
        assert_eq!(token.expires_in_human(), "expired");

        // Far future (should show days)
        let far_future = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() + 86400 * 30)
            .unwrap_or(0);
        let token = EnrollmentToken::create("t.ztlp", "1:1", &[], None, 0, far_future, &secret);
        assert!(token.expires_in_human().ends_with('d'));
    }

    #[test]
    fn test_from_query_param_uri() {
        let uri = "ztlp://enroll/?zone=techrockstars.ztlp&ns=52.39.59.34:23096&relay=54.188.93.13:23095&token=8935f613470affc4&expires=1773728471";
        let token = EnrollmentToken::from_base64url(uri).expect("should parse query-param URI");
        assert_eq!(token.zone, "techrockstars.ztlp");
        assert_eq!(token.ns_addr, "52.39.59.34:23096");
        assert_eq!(token.relay_addrs, vec!["54.188.93.13:23095"]);
        assert_eq!(token.expires_at, 1773728471);
        assert_eq!(token.max_uses, 1);
        assert_eq!(token.version, TOKEN_VERSION);
    }

    #[test]
    fn test_from_query_param_uri_multiple_relays() {
        let uri = "ztlp://enroll/?zone=test.ztlp&ns=10.0.0.1:23096&relay=10.0.0.2:23095&relay=10.0.0.3:23095&token=abcd1234&expires=9999999999";
        let token = EnrollmentToken::from_base64url(uri).expect("should parse multi-relay URI");
        assert_eq!(token.relay_addrs.len(), 2);
    }

    #[test]
    fn test_from_query_param_uri_with_gateway() {
        let uri = "ztlp://enroll/?zone=test.ztlp&ns=10.0.0.1:23096&relay=10.0.0.2:23095&gateway=10.0.0.4:23098&token=abcd&expires=9999999999";
        let token = EnrollmentToken::from_base64url(uri).expect("should parse with gateway");
        assert_eq!(token.gateway_addr, Some("10.0.0.4:23098".to_string()));
    }

    // ── v0.30.11: percent-decode the &callback= URI param ─────────────
    //
    // Launch & Bootstrap mint URIs with `&callback=https%3A//www.…/api/...`
    // per RFC 3986 (the `:` and `/` of the URL must be percent-encoded
    // inside a query-param value). Before v0.30.11 the CLI stored the
    // raw `https%3A//www.…` string and curl'd it literally, getting
    // exit code 3 ("URL malformed") and a "! Bootstrap callback failed
    // to connect" message. The enrollment still succeeded at the NS
    // layer, but the Launch dashboard never auto-flipped
    // `ready → redeemed`. These tests pin the fix.

    #[test]
    fn test_percent_decode_handles_callback_url_encoded_chars() {
        assert_eq!(
            percent_decode("https%3A//www.ztlp.net/api/enrollment/confirm").expect("decode"),
            "https://www.ztlp.net/api/enrollment/confirm"
        );
        // Mixed encoded + literal slashes (Launch's actual output shape).
        assert_eq!(
            percent_decode("https%3A%2F%2Fwww.ztlp.net%2Fapi%2Fconfirm").expect("decode"),
            "https://www.ztlp.net/api/confirm"
        );
        // Plain ASCII passes through untouched.
        assert_eq!(
            percent_decode("https://plain.example.com/").expect("decode"),
            "https://plain.example.com/"
        );
        // Empty string is valid.
        assert_eq!(percent_decode("").expect("decode"), "");
    }

    #[test]
    fn test_percent_decode_rejects_malformed_encoding() {
        // Truncated `%` (no hex chars after)
        assert!(percent_decode("foo%").is_err());
        // Truncated `%X` (one hex char after)
        assert!(percent_decode("foo%A").is_err());
        // Non-hex chars after `%`
        assert!(percent_decode("foo%ZZ").is_err());
        assert!(percent_decode("foo%XYbar").is_err());
    }

    #[test]
    fn test_percent_decode_does_not_treat_plus_as_space() {
        // ZTLP URIs are query-param-style but per RFC 3986 they do not
        // treat `+` as space (that's HTML form encoding, RFC 1866). Both
        // Launch and Bootstrap emit literal `%20`, never `+`.
        assert_eq!(percent_decode("foo+bar").expect("decode"), "foo+bar");
        assert_eq!(percent_decode("foo%20bar").expect("decode"), "foo bar");
    }

    #[test]
    fn test_from_query_param_uri_decodes_callback() {
        // Production-shape URI minted by Launch v0.30.10. The
        // `https://` MUST come out of `parsed.callback_url` properly
        // decoded — otherwise `confirm_enrollment` curls a literal
        // `https%3A//` and fails with curl exit 3.
        let uri = "ztlp://enroll/?zone=test.ztlp&ns=10.0.0.1:23096&token=abcd&expires=9999999999\
                   &callback=https%3A//www.ztlp.net/api/enrollment/confirm";
        let token = EnrollmentToken::from_base64url(uri).expect("should parse");

        assert_eq!(
            token.callback_url,
            Some("https://www.ztlp.net/api/enrollment/confirm".to_string()),
            "callback_url must be percent-decoded from %3A → :"
        );
    }

    #[test]
    fn test_from_query_param_uri_full_v030_10_shape_decodes_callback() {
        // Exact shape Launch emits in production: callback with %3A,
        // plus the v0.30.10 signed params &nonce= and &mac=. Pins that
        // the percent-decode hook doesn't interfere with sig params.
        let uri = "ztlp://enroll/?zone=hermes-e2e.ztlp\
                   &ns=35.91.88.177:23096\
                   &token=a9e6648a95c43a5c4c389720deebfe02\
                   &expires=1779802154\
                   &callback=https%3A//www.ztlp.net/api/enrollment/confirm\
                   &nonce=b41cf2f9015c8360545bba1d3f65a73a\
                   &mac=38db590efa0ee85134b284e22d0f05b51512bd033a9ac0eea298eb52a1264291";
        let token = EnrollmentToken::from_base64url(uri).expect("should parse v0.30.10 shape");
        assert_eq!(
            token.callback_url.as_deref(),
            Some("https://www.ztlp.net/api/enrollment/confirm")
        );
        // Signed params still round-trip unchanged.
        assert_ne!(token.nonce, [0u8; 16]);
        assert_ne!(token.mac, [0u8; 32]);
    }

    #[test]
    fn test_from_query_param_uri_malformed_callback_rejected() {
        // A truncated/garbage `callback` should surface as a parse
        // error rather than silently storing garbage.
        let uri = "ztlp://enroll/?zone=test.ztlp&ns=10.0.0.1:23096&token=abcd&expires=9999999999&callback=https%3";
        assert!(
            EnrollmentToken::from_base64url(uri).is_err(),
            "malformed percent-encoding in callback must fail the parse"
        );
    }

    #[test]
    fn test_from_query_param_uri_missing_zone() {
        let uri = "ztlp://enroll/?ns=10.0.0.1:23096&token=abcd&expires=9999999999";
        assert!(EnrollmentToken::from_base64url(uri).is_err());
    }

    #[test]
    fn test_from_query_param_uri_missing_token() {
        let uri = "ztlp://enroll/?zone=test.ztlp&ns=10.0.0.1:23096&expires=9999999999";
        assert!(EnrollmentToken::from_base64url(uri).is_err());
    }

    #[test]
    fn test_binary_format_still_works() {
        // Ensure base64url binary format is not broken by query-param addition
        let secret = test_secret();
        let relays = vec!["10.0.0.2:23095".to_string()];
        let original = EnrollmentToken::create(
            "test.ztlp",
            "10.0.0.1:23096",
            &relays,
            None,
            1,
            9999999999,
            &secret,
        );
        let b64 = original.to_base64url();
        let parsed = EnrollmentToken::from_base64url(&b64).expect("binary round-trip");
        assert_eq!(parsed.zone, "test.ztlp");
        assert_eq!(parsed.ns_addr, "10.0.0.1:23096");
    }

    #[test]
    fn test_uri_format_still_works() {
        // ztlp://enroll/<base64> format
        let secret = test_secret();
        let relays = vec!["10.0.0.2:23095".to_string()];
        let original = EnrollmentToken::create(
            "test.ztlp",
            "10.0.0.1:23096",
            &relays,
            None,
            1,
            9999999999,
            &secret,
        );
        let uri = original.to_uri();
        assert!(uri.starts_with("ztlp://enroll/"));
        let parsed = EnrollmentToken::from_base64url(&uri).expect("URI round-trip");
        assert_eq!(parsed.zone, "test.ztlp");
    }

    // ── v0.30.10: signed query-param URIs (&nonce= &mac=) ──────────────
    //
    // Launch issues `ztlp://enroll/?…&nonce=<hex>&mac=<hex>` URIs when
    // ZTLP_ENROLLMENT_SECRET is configured. The CLI MUST parse these new
    // params into the EnrollmentToken struct so NS can verify the MAC via
    // its existing HMAC-BLAKE2s code path.
    //
    // Backward compat: when the params are ABSENT, behaviour falls back
    // to zero nonce + zero MAC (current legacy path).

    #[test]
    fn test_from_query_param_uri_parses_mac_and_nonce_when_present() {
        // URI with signed-form trailing params. The MAC value is irrelevant
        // for parsing — we just need the hex to round-trip through into
        // the EnrollmentToken.mac field.
        let uri = "ztlp://enroll/?zone=signed.example.ztlp\
                   &ns=192.0.2.10:23096\
                   &token=deadbeef\
                   &expires=1893456000\
                   &nonce=00112233445566778899aabbccddeeff\
                   &mac=f320ecd5c86cd29835b106e9b82d371b3c09650baf13bcb1e0f61b5b0af907a1";

        let parsed = EnrollmentToken::from_base64url(uri).expect("signed URI parses");

        assert_eq!(parsed.zone, "signed.example.ztlp");
        assert_eq!(parsed.ns_addr, "192.0.2.10:23096");

        // Nonce filled from &nonce=, NOT zeros
        let expected_nonce: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD,
            0xEE, 0xFF,
        ];
        assert_eq!(
            parsed.nonce, expected_nonce,
            "nonce must be parsed from &nonce= hex"
        );

        // MAC filled from &mac=, NOT zeros
        let mac_hex = parsed
            .mac
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<String>();
        assert_eq!(
            mac_hex, "f320ecd5c86cd29835b106e9b82d371b3c09650baf13bcb1e0f61b5b0af907a1",
            "mac must be parsed from &mac= hex"
        );
    }

    #[test]
    fn test_from_query_param_uri_zeros_when_absent() {
        // Legacy URI: no &nonce= or &mac= → struct has zeroed fields,
        // backward-compatible with NS running REGISTRATION_AUTH=false.
        let uri = "ztlp://enroll/?zone=legacy.ztlp\
                   &ns=192.0.2.10:23096\
                   &token=abc\
                   &expires=1893456000";

        let parsed = EnrollmentToken::from_base64url(uri).expect("legacy URI parses");
        assert_eq!(parsed.nonce, [0u8; 16]);
        assert_eq!(parsed.mac, [0u8; 32]);
    }

    #[test]
    fn test_signed_query_param_token_validates_against_secret() {
        // End-to-end: build a token via Launch's canonical serialization,
        // compute the HMAC, embed it in a URI, parse it back, validate it.
        // This is the golden path that NS will execute on every signed
        // enrollment request.
        let secret: [u8; 32] = [0xAA; 32];

        // Build the canonical bytes matching Launch's Python serialization.
        // Exactly the same shape as the golden vector in
        // ns/test/ztlp_ns/enrollment_test.exs and
        // ztlp.net/tests/test_launch_app.py.
        let zone = "golden.example.ztlp";
        let ns_addr = "192.0.2.10:23096";
        let relay = "192.0.2.20:23095";
        let gateway = "192.0.2.30:23097";
        let nonce: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD,
            0xEE, 0xFF,
        ];
        let expires_at: u64 = 1_893_456_000;

        let mut buf = Vec::new();
        buf.push(0x01u8); // version
        buf.push(0x01u8); // flags (gateway present)
        buf.extend_from_slice(&(zone.len() as u16).to_be_bytes());
        buf.extend_from_slice(zone.as_bytes());
        buf.extend_from_slice(&(ns_addr.len() as u16).to_be_bytes());
        buf.extend_from_slice(ns_addr.as_bytes());
        buf.push(1u8); // relay_count
        buf.extend_from_slice(&(relay.len() as u16).to_be_bytes());
        buf.extend_from_slice(relay.as_bytes());
        buf.extend_from_slice(&(gateway.len() as u16).to_be_bytes());
        buf.extend_from_slice(gateway.as_bytes());
        buf.extend_from_slice(&1u16.to_be_bytes()); // max_uses
        buf.extend_from_slice(&expires_at.to_be_bytes());
        buf.extend_from_slice(&nonce);

        let mac = hmac_blake2s(&secret, &buf);
        let mac_hex = mac.iter().map(|b| format!("{:02x}", b)).collect::<String>();

        // Build the URI Launch would produce.
        let uri = format!(
            "ztlp://enroll/?zone={}&ns={}&token=abc&expires={}\
             &relay={}&gateway={}&nonce={}&mac={}",
            zone,
            ns_addr,
            expires_at,
            relay,
            gateway,
            nonce
                .iter()
                .map(|b| format!("{:02x}", b))
                .collect::<String>(),
            mac_hex
        );

        let parsed = EnrollmentToken::from_base64url(&uri).expect("signed URI parses");
        // Per the validate() implementation: serialize_without_mac() over
        // the parsed struct, HMAC-BLAKE2s with the secret, compare to the
        // mac field. This is the same path NS runs.
        let result = parsed.validate(&secret);
        assert!(
            matches!(result, TokenValidation::Valid),
            "signed token should validate against the secret, got {:?}",
            result
        );
    }

    #[test]
    fn test_signed_query_param_token_rejects_wrong_secret() {
        // Same URI as above, but validate against a different secret —
        // must reject with InvalidMac.
        let signing_secret: [u8; 32] = [0xAA; 32];
        let wrong_secret: [u8; 32] = [0xBB; 32];

        let zone = "wrong-secret.ztlp";
        let ns_addr = "192.0.2.10:23096";
        let nonce: [u8; 16] = [0xAA; 16];
        let expires_at: u64 = 1_893_456_000;

        let mut buf = Vec::new();
        buf.push(0x01u8);
        buf.push(0x00u8); // no gateway
        buf.extend_from_slice(&(zone.len() as u16).to_be_bytes());
        buf.extend_from_slice(zone.as_bytes());
        buf.extend_from_slice(&(ns_addr.len() as u16).to_be_bytes());
        buf.extend_from_slice(ns_addr.as_bytes());
        buf.push(0u8); // no relays
        buf.extend_from_slice(&1u16.to_be_bytes());
        buf.extend_from_slice(&expires_at.to_be_bytes());
        buf.extend_from_slice(&nonce);

        let mac = hmac_blake2s(&signing_secret, &buf);
        let mac_hex = mac.iter().map(|b| format!("{:02x}", b)).collect::<String>();

        let uri = format!(
            "ztlp://enroll/?zone={}&ns={}&token=abc&expires={}\
             &nonce={}&mac={}",
            zone,
            ns_addr,
            expires_at,
            nonce
                .iter()
                .map(|b| format!("{:02x}", b))
                .collect::<String>(),
            mac_hex
        );

        let parsed = EnrollmentToken::from_base64url(&uri).expect("URI parses");
        assert!(
            matches!(parsed.validate(&wrong_secret), TokenValidation::InvalidMac),
            "token signed with secret A must NOT validate under secret B"
        );
    }
}
