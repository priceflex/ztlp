//! Per-purpose session keys and the versioned data-packet format for the
//! UDP data path.
//!
//! ## Data formats
//!
//! * **v1** (legacy): one key per direction (the Noise split key) for both
//!   the payload AEAD and the HeaderAuthTag; the payload AEAD has empty
//!   associated data. Deprecated; kept only for explicit, opt-in
//!   interoperability with peers that have not been upgraded.
//! * **v2**: four independent keys are derived from the Noise handshake
//!   (one payload key and one header key per direction) with HKDF-SHA256,
//!   salted with the final Noise handshake hash, so every key is bound to the
//!   complete handshake transcript (including the negotiated format). The
//!   payload AEAD authenticates the data header as associated data; the
//!   HeaderAuthTag is an independent MAC under the header key and is only an
//!   early-reject filter. Every v2 data header carries [`FLAG_DATA_V2`].
//!
//! ## Negotiation
//!
//! The initiator offers the format in its first handshake message
//! (`[FORMAT_FIELD_TYPE, 1, version]` after the NodeID prefix). The message
//! is cleartext but mixed into the Noise handshake hash, so tampering makes
//! the responder's second message fail to authenticate. The responder echoes
//! the chosen format in the (encrypted) second message. A peer that sends no
//! format field is a v1 peer; it is refused unless the local policy
//! explicitly allows the legacy format. There is no silent fallback.

#![deny(unsafe_code)]
#![deny(clippy::unwrap_used)]

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::packet::{DataHeader, SessionId, DATA_HEADER_SIZE};
use std::io::Write as _;

/// Wire value of the legacy data format.
pub const DATA_FORMAT_V1: u8 = 1;
/// Wire value of the current data format.
pub const DATA_FORMAT_V2: u8 = 2;

/// Type byte of the data-format field carried in handshake payloads.
pub const FORMAT_FIELD_TYPE: u8 = 0xD5;

/// Flag bit set on every v2 data header (authenticated by both the
/// HeaderAuthTag and the payload AEAD).
pub const FLAG_DATA_V2: u16 = 1 << 9;

/// Exclusive upper bound for data packet sequence numbers under one key.
///
/// The legacy UDP path has no in-band rekey, so a session must be torn down
/// and re-established before this many packets have been sent in one
/// direction. 2^48 packets is far below the 2^64 nonce space (no wrap can
/// occur) and is unreachable in practice (~9 years at 1M packets/s).
pub const MAX_DATA_SEQ: u64 = 1 << 48;

/// Reserve `n` consecutive packet sequence numbers from a session's shared
/// counter and return the first. The counter saturates instead of wrapping,
/// so a sequence number (and therefore an AEAD nonce) can never repeat;
/// once it reaches [`MAX_DATA_SEQ`] every seal is refused.
pub fn reserve_seqs(counter: &std::sync::atomic::AtomicU64, n: u64) -> u64 {
    use std::sync::atomic::Ordering;
    match counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
        Some(v.saturating_add(n))
    }) {
        Ok(prev) | Err(prev) => prev,
    }
}

/// Environment variable that opts a process into accepting the legacy v1
/// data format. Intended only for a bounded migration window.
pub const ALLOW_LEGACY_ENV: &str = "ZTLP_ALLOW_LEGACY_DATA_FORMAT";

const LABEL_C2S_PAYLOAD: &[u8] = b"ztlp v2 c2s payload";
const LABEL_C2S_HEADER: &[u8] = b"ztlp v2 c2s header";
const LABEL_S2C_PAYLOAD: &[u8] = b"ztlp v2 s2c payload";
const LABEL_S2C_HEADER: &[u8] = b"ztlp v2 s2c header";

/// Negotiated data-packet format of a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataFormat {
    /// Legacy format. Opt-in only.
    V1,
    /// Current format (per-purpose keys, header bound as AEAD AD).
    V2,
}

impl DataFormat {
    /// Wire value used in handshake payloads.
    pub fn wire(self) -> u8 {
        match self {
            DataFormat::V1 => DATA_FORMAT_V1,
            DataFormat::V2 => DATA_FORMAT_V2,
        }
    }
}

/// Local acceptance policy for peers' data formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FormatPolicy {
    /// Only v2 is accepted (default).
    #[default]
    RequireV2,
    /// v2 is preferred; a peer that only speaks v1 is accepted with a warning.
    AllowLegacyV1,
}

static PROCESS_ALLOWS_LEGACY: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Opt this process into accepting legacy v1 peers (e.g. from a CLI flag).
/// Logs a warning; there is no way to opt back out except restarting.
pub fn allow_legacy_for_process() {
    tracing::warn!("legacy v1 data format explicitly allowed for this process");
    PROCESS_ALLOWS_LEGACY.store(true, std::sync::atomic::Ordering::SeqCst);
}

impl FormatPolicy {
    /// Policy used by the UDP data-path handshakes of this process:
    /// [`FormatPolicy::RequireV2`] unless [`allow_legacy_for_process`] was
    /// called or [`ALLOW_LEGACY_ENV`] is set.
    pub fn process_default() -> Self {
        Self::from_flag_or_env(PROCESS_ALLOWS_LEGACY.load(std::sync::atomic::Ordering::SeqCst))
    }

    /// Policy from an explicit flag OR the [`ALLOW_LEGACY_ENV`] environment
    /// variable (`1`/`true`/`yes`). Anything else requires v2.
    pub fn from_flag_or_env(allow_legacy_flag: bool) -> Self {
        let env_allows = std::env::var(ALLOW_LEGACY_ENV)
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);
        if allow_legacy_flag || env_allows {
            FormatPolicy::AllowLegacyV1
        } else {
            FormatPolicy::RequireV2
        }
    }
}

/// Errors from data-format negotiation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FormatError {
    /// The peer did not negotiate v2 and the local policy requires it.
    #[error(
        "peer does not support data format v2 (it is a legacy v1 peer); refusing the session. \
         Upgrade the peer, or set {ALLOW_LEGACY_ENV}=1 / --allow-legacy-data-format on BOTH \
         sides to accept the deprecated legacy format temporarily"
    )]
    LegacyPeerRefused,
    /// The format field is present but not well-formed.
    #[error("malformed data-format field in handshake payload")]
    Malformed,
    /// The format field names a version this build does not implement.
    #[error("unsupported data-format version {0} offered by peer")]
    Unsupported(u8),
}

/// Encode the handshake payload field announcing `format`.
///
/// v1 is announced by sending NO field (that is what v1 peers do), so this
/// returns an empty vector for [`DataFormat::V1`].
pub fn encode_format_field(format: DataFormat) -> Vec<u8> {
    match format {
        DataFormat::V1 => Vec::new(),
        DataFormat::V2 => vec![FORMAT_FIELD_TYPE, 1, DATA_FORMAT_V2],
    }
}

/// Parse a handshake payload that may carry a data-format field.
///
/// * empty payload → `Ok(None)` (legacy v1 peer)
/// * `[FORMAT_FIELD_TYPE, 1, 2]` → `Ok(Some(V2))`
/// * a well-formed field with another version → `Err(Unsupported(v))`
/// * anything else → `Err(Malformed)`
pub fn parse_format_field(payload: &[u8]) -> Result<Option<DataFormat>, FormatError> {
    match payload {
        [] => Ok(None),
        [FORMAT_FIELD_TYPE, 1, v] => match *v {
            DATA_FORMAT_V2 => Ok(Some(DataFormat::V2)),
            other => Err(FormatError::Unsupported(other)),
        },
        _ => Err(FormatError::Malformed),
    }
}

/// Initiator: payload to place in handshake message 1.
pub fn initiator_offer() -> Vec<u8> {
    encode_format_field(DataFormat::V2)
}

/// Responder: choose the session format from the initiator's message-1
/// payload. Returns the format and the payload to place in message 2.
pub fn responder_select(
    policy: FormatPolicy,
    msg1_payload: &[u8],
) -> Result<(DataFormat, Vec<u8>), FormatError> {
    let format = match parse_format_field(msg1_payload)? {
        Some(f) => f,
        None => legacy_or_refuse(policy)?,
    };
    Ok((format, encode_format_field(format)))
}

/// Initiator: determine the session format from the responder's message-2
/// payload (after offering v2 in message 1).
pub fn initiator_confirm(
    policy: FormatPolicy,
    msg2_payload: &[u8],
) -> Result<DataFormat, FormatError> {
    match parse_format_field(msg2_payload)? {
        Some(f) => Ok(f),
        None => legacy_or_refuse(policy),
    }
}

fn legacy_or_refuse(policy: FormatPolicy) -> Result<DataFormat, FormatError> {
    match policy {
        FormatPolicy::RequireV2 => Err(FormatError::LegacyPeerRefused),
        FormatPolicy::AllowLegacyV1 => {
            tracing::warn!(
                "accepting LEGACY v1 data format from peer because it was explicitly allowed \
                 ({ALLOW_LEGACY_ENV}/--allow-legacy-data-format); v1 is deprecated and must \
                 not be used beyond migration"
            );
            // Non-panicking stderr write: `eprintln!` panics on a failed
            // write (e.g. EPIPE/ENOSPC), which would abort the handshake in
            // the opted-in legacy path. The tracing line above already
            // carries the same warning, so dropping the result is safe.
            let _ = writeln!(
                std::io::stderr(),
                "WARNING: session uses the LEGACY v1 data format (explicitly allowed). \
                 Upgrade the peer and remove the legacy opt-in."
            );
            Ok(DataFormat::V1)
        }
    }
}

// ── Key derivation ──────────────────────────────────────────────────────

type HmacSha256 = Hmac<Sha256>;

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    // HMAC accepts keys of any length; new_from_slice cannot fail for HMAC.
    let mut mac = match <HmacSha256 as Mac>::new_from_slice(key) {
        Ok(m) => m,
        Err(_) => unreachable_hmac(),
    };
    for p in parts {
        mac.update(p);
    }
    let out = mac.finalize().into_bytes();
    let mut k = [0u8; 32];
    k.copy_from_slice(&out);
    k
}

#[cold]
fn unreachable_hmac() -> ! {
    // HMAC-SHA256 accepts any key length (RFC 2104); this is unreachable.
    panic!("HMAC-SHA256 rejected a key")
}

/// HKDF-Extract (RFC 5869) with SHA-256.
pub fn hkdf_sha256_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    hmac_sha256(salt, &[ikm])
}

/// HKDF-Expand (RFC 5869) with SHA-256 for a single 32-byte output block.
pub fn hkdf_sha256_expand32(prk: &[u8; 32], info: &[u8]) -> [u8; 32] {
    hmac_sha256(prk, &[info, &[1u8]])
}

/// Keys for one direction of a session.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DirectionKeys {
    /// ChaCha20-Poly1305 key for payload encryption.
    pub payload: [u8; 32],
    /// ChaCha20-Poly1305 key used only for the HeaderAuthTag.
    pub header: [u8; 32],
}

impl std::fmt::Debug for DirectionKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DirectionKeys { .. }")
    }
}

/// v2 keys for both directions (c2s = initiator→responder).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct V2KeySet {
    pub c2s: DirectionKeys,
    pub s2c: DirectionKeys,
}

/// Derive the v2 key set from the Noise split output and handshake hash.
///
/// `PRK = HKDF-Extract(salt = handshake_hash, IKM = i2r || r2i)`, then one
/// HKDF-Expand per label (`"ztlp v2 c2s payload"`, `"ztlp v2 c2s header"`,
/// `"ztlp v2 s2c payload"`, `"ztlp v2 s2c header"`).
pub fn derive_v2_keys(i2r: &[u8; 32], r2i: &[u8; 32], handshake_hash: &[u8]) -> V2KeySet {
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(i2r);
    ikm[32..].copy_from_slice(r2i);
    let prk = hkdf_sha256_extract(handshake_hash, &ikm);
    V2KeySet {
        c2s: DirectionKeys {
            payload: hkdf_sha256_expand32(&prk, LABEL_C2S_PAYLOAD),
            header: hkdf_sha256_expand32(&prk, LABEL_C2S_HEADER),
        },
        s2c: DirectionKeys {
            payload: hkdf_sha256_expand32(&prk, LABEL_S2C_PAYLOAD),
            header: hkdf_sha256_expand32(&prk, LABEL_S2C_HEADER),
        },
    }
}

// ── Packet sealing / opening ────────────────────────────────────────────

/// Errors from sealing or opening a data packet.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DataPacketError {
    /// The sequence space of this key is exhausted; the session must be
    /// re-established.
    #[error("packet sequence {0} is at or beyond the per-key limit; re-establish the session")]
    SequenceExhausted(u64),
    /// Payload does not fit the 16-bit PayloadLen field.
    #[error("payload too large for a data packet ({0} bytes)")]
    TooLarge(usize),
    /// Packet shorter than a data header.
    #[error("packet too short")]
    TooShort,
    /// Header did not parse.
    #[error("malformed data header")]
    Malformed,
    /// A v2 session received a packet without the v2 marker (or vice versa).
    #[error("data packet format does not match the session's negotiated format")]
    FormatMismatch,
    /// AEAD failure (tampering, wrong key, wrong direction).
    #[error("payload authentication failed")]
    AuthFailed,
}

/// 12-byte AEAD nonce for a packet sequence number.
pub fn seq_nonce(seq: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..12].copy_from_slice(&seq.to_le_bytes());
    n
}

/// Tag-free header bytes used as associated data (bytes 0..26 ++ 42..46).
fn header_aad_from_wire(packet: &[u8]) -> Option<[u8; 30]> {
    if packet.len() < DATA_HEADER_SIZE {
        return None;
    }
    let mut aad = [0u8; 30];
    aad[..26].copy_from_slice(&packet[..26]);
    aad[26..].copy_from_slice(&packet[42..46]);
    Some(aad)
}

/// MAC-only ChaCha20-Poly1305 tag over `aad` (empty message).
fn mac_tag(key: &[u8; 32], aad: &[u8], seq: u64) -> [u8; 16] {
    crate::pipeline::compute_header_auth_tag(key, aad, seq)
}

/// Sending keys of a session.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TxKeys {
    pub format: DataFormat,
    pub payload: [u8; 32],
    pub header: [u8; 32],
}

impl std::fmt::Debug for TxKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "TxKeys {{ format: {:?}, .. }}", self.format)
    }
}

impl TxKeys {
    /// Legacy v1 keys (one key for payload and header).
    pub fn v1(key: [u8; 32]) -> Self {
        Self {
            format: DataFormat::V1,
            payload: key,
            header: key,
        }
    }

    /// v2 keys for one direction.
    pub fn v2(keys: DirectionKeys) -> Self {
        Self {
            format: DataFormat::V2,
            payload: keys.payload,
            header: keys.header,
        }
    }

    /// Build a complete wire packet (header + encrypted payload).
    pub fn seal(
        &self,
        session_id: SessionId,
        seq: u64,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, DataPacketError> {
        if seq >= MAX_DATA_SEQ {
            return Err(DataPacketError::SequenceExhausted(seq));
        }
        let ct_len = plaintext.len() + 16;
        if ct_len > u16::MAX as usize {
            return Err(DataPacketError::TooLarge(plaintext.len()));
        }
        let nonce_bytes = seq_nonce(seq);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let mut header = DataHeader::new(session_id, seq);
        match self.format {
            DataFormat::V1 => {
                let cipher = ChaCha20Poly1305::new((&self.payload).into());
                let ct = cipher
                    .encrypt(nonce, plaintext)
                    .map_err(|_| DataPacketError::AuthFailed)?;
                header.payload_len = ct.len() as u16;
                let aad = header.aad_bytes();
                header.header_auth_tag = mac_tag(&self.header, &aad, seq);
                let mut out = header.serialize();
                out.extend_from_slice(&ct);
                Ok(out)
            }
            DataFormat::V2 => {
                header.flags |= FLAG_DATA_V2;
                header.payload_len = ct_len as u16;
                let aad = header.aad_bytes();
                let cipher = ChaCha20Poly1305::new((&self.payload).into());
                let ct = cipher
                    .encrypt(
                        nonce,
                        Payload {
                            msg: plaintext,
                            aad: &aad,
                        },
                    )
                    .map_err(|_| DataPacketError::AuthFailed)?;
                header.header_auth_tag = mac_tag(&self.header, &aad, seq);
                let mut out = header.serialize();
                out.extend_from_slice(&ct);
                Ok(out)
            }
        }
    }
}

/// Receiving keys of a session.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RxKeys {
    pub format: DataFormat,
    pub payload: [u8; 32],
    pub header: [u8; 32],
}

impl std::fmt::Debug for RxKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RxKeys {{ format: {:?}, .. }}", self.format)
    }
}

impl RxKeys {
    /// Legacy v1 keys (one key for payload and header).
    pub fn v1(key: [u8; 32]) -> Self {
        Self {
            format: DataFormat::V1,
            payload: key,
            header: key,
        }
    }

    /// v2 keys for one direction.
    pub fn v2(keys: DirectionKeys) -> Self {
        Self {
            format: DataFormat::V2,
            payload: keys.payload,
            header: keys.header,
        }
    }

    /// Early-reject check of a data packet's HeaderAuthTag (and, for v2,
    /// the format marker and sequence bound). Does not touch the payload.
    pub fn verify_header(&self, packet: &[u8]) -> bool {
        let Some(aad) = header_aad_from_wire(packet) else {
            return false;
        };
        let flags = u16::from_be_bytes([packet[4], packet[5]]);
        let mut seq_b = [0u8; 8];
        seq_b.copy_from_slice(&packet[18..26]);
        let seq = u64::from_be_bytes(seq_b);
        if self.format == DataFormat::V2 && (flags & FLAG_DATA_V2 == 0 || seq >= MAX_DATA_SEQ) {
            return false;
        }
        let expected = mac_tag(&self.header, &aad, seq);
        // Constant-time compare.
        use subtle::ConstantTimeEq;
        bool::from(expected.ct_eq(&packet[26..42]))
    }

    /// Verify and decrypt a complete data packet. Returns the parsed header
    /// and the plaintext. For v2 the header is authenticated by the payload
    /// AEAD as well, so this is safe to call even when the caller skipped
    /// [`RxKeys::verify_header`].
    pub fn open(&self, packet: &[u8]) -> Result<(DataHeader, Vec<u8>), DataPacketError> {
        if packet.len() < DATA_HEADER_SIZE {
            return Err(DataPacketError::TooShort);
        }
        let header = DataHeader::deserialize(packet).map_err(|_| DataPacketError::Malformed)?;
        // The v1 payload AEAD uses empty AAD, so the HeaderAuthTag is the
        // only thing authenticating the header fields. Verify it here so
        // this public API honours its "verify and decrypt" contract even
        // when the caller skipped [`RxKeys::verify_header`]. v2 packets
        // re-check the tag inside `open_payload`.
        if self.format == DataFormat::V1 && !self.verify_header(packet) {
            return Err(DataPacketError::AuthFailed);
        }
        let pt = self.open_payload(packet, &header)?;
        Ok((header, pt))
    }

    /// Decrypt the payload of `packet` whose header was already parsed.
    pub fn open_payload(
        &self,
        packet: &[u8],
        header: &DataHeader,
    ) -> Result<Vec<u8>, DataPacketError> {
        let aad = header_aad_from_wire(packet).ok_or(DataPacketError::TooShort)?;
        let ct = &packet[DATA_HEADER_SIZE..];
        let seq = header.packet_seq;
        let nonce_bytes = seq_nonce(seq);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let cipher = ChaCha20Poly1305::new((&self.payload).into());
        match self.format {
            DataFormat::V1 => cipher
                .decrypt(nonce, ct)
                .map_err(|_| DataPacketError::AuthFailed),
            DataFormat::V2 => {
                if header.flags & FLAG_DATA_V2 == 0 {
                    return Err(DataPacketError::FormatMismatch);
                }
                if seq >= MAX_DATA_SEQ {
                    return Err(DataPacketError::SequenceExhausted(seq));
                }
                // The header tag carries no information of its own, but
                // checking it here keeps v2 packets fully non-malleable
                // even on receive paths that skip the early filter.
                if !self.verify_header(packet) {
                    return Err(DataPacketError::AuthFailed);
                }
                cipher
                    .decrypt(nonce, Payload { msg: ct, aad: &aad })
                    .map_err(|_| DataPacketError::AuthFailed)
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// RFC 5869 Appendix A.1 (HKDF-SHA256 basic test case).
    #[test]
    fn hkdf_sha256_matches_rfc5869_case1() {
        let ikm = [0x0bu8; 22];
        let salt: Vec<u8> = (0x00u8..=0x0c).collect();
        let info: Vec<u8> = (0xf0u8..=0xf9).collect();
        let prk = hkdf_sha256_extract(&salt, &ikm);
        assert_eq!(
            hex::encode(prk),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        );
        let okm = hkdf_sha256_expand32(&prk, &info);
        // First 32 bytes of the 42-byte OKM from the RFC.
        assert_eq!(
            hex::encode(okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        );
    }

    #[test]
    fn v2_keys_are_pairwise_distinct_and_transcript_bound() {
        let i2r = [1u8; 32];
        let r2i = [2u8; 32];
        let a = derive_v2_keys(&i2r, &r2i, &[9u8; 32]);
        let keys = [a.c2s.payload, a.c2s.header, a.s2c.payload, a.s2c.header];
        for i in 0..keys.len() {
            assert_ne!(keys[i], i2r);
            assert_ne!(keys[i], r2i);
            for j in (i + 1)..keys.len() {
                assert_ne!(keys[i], keys[j], "keys {i} and {j} collide");
            }
        }
        let b = derive_v2_keys(&i2r, &r2i, &[8u8; 32]);
        assert_ne!(a, b, "different handshake hash must give different keys");
    }

    #[test]
    fn format_field_parsing() {
        assert_eq!(parse_format_field(&[]), Ok(None));
        assert_eq!(
            parse_format_field(&[FORMAT_FIELD_TYPE, 1, 2]),
            Ok(Some(DataFormat::V2))
        );
        assert_eq!(
            parse_format_field(&[FORMAT_FIELD_TYPE, 1, 1]),
            Err(FormatError::Unsupported(1))
        );
        assert_eq!(
            parse_format_field(&[FORMAT_FIELD_TYPE, 1, 0xFF]),
            Err(FormatError::Unsupported(0xFF))
        );
        for bad in [
            &[FORMAT_FIELD_TYPE][..],
            &[FORMAT_FIELD_TYPE, 1][..],
            &[FORMAT_FIELD_TYPE, 2, 2, 0][..],
            &[FORMAT_FIELD_TYPE, 1, 2, 0][..],
            &[0x00, 1, 2][..],
            &[0xA0][..],
        ] {
            assert_eq!(
                parse_format_field(bad),
                Err(FormatError::Malformed),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn negotiation_matrix() {
        // v2 <-> v2
        let (f, p2) = responder_select(FormatPolicy::RequireV2, &initiator_offer()).unwrap();
        assert_eq!(f, DataFormat::V2);
        assert_eq!(
            initiator_confirm(FormatPolicy::RequireV2, &p2),
            Ok(DataFormat::V2)
        );
        // v1 initiator -> strict responder: refused
        assert_eq!(
            responder_select(FormatPolicy::RequireV2, &[]),
            Err(FormatError::LegacyPeerRefused)
        );
        // v1 initiator -> opted-in responder: v1, msg2 carries no field
        let (f, p2) = responder_select(FormatPolicy::AllowLegacyV1, &[]).unwrap();
        assert_eq!(f, DataFormat::V1);
        assert!(p2.is_empty());
        // strict initiator <- v1 responder (empty msg2): refused
        assert_eq!(
            initiator_confirm(FormatPolicy::RequireV2, &[]),
            Err(FormatError::LegacyPeerRefused)
        );
        // opted-in initiator <- v1 responder: v1
        assert_eq!(
            initiator_confirm(FormatPolicy::AllowLegacyV1, &[]),
            Ok(DataFormat::V1)
        );
        // malformed / unknown versions never fall back, even when opted in
        assert_eq!(
            responder_select(FormatPolicy::AllowLegacyV1, &[FORMAT_FIELD_TYPE, 1, 7]),
            Err(FormatError::Unsupported(7))
        );
        assert_eq!(
            initiator_confirm(FormatPolicy::AllowLegacyV1, &[0xEE, 0xEE]),
            Err(FormatError::Malformed)
        );
    }

    fn v2_pair() -> (TxKeys, RxKeys) {
        let ks = derive_v2_keys(&[3u8; 32], &[4u8; 32], &[5u8; 32]);
        (TxKeys::v2(ks.c2s), RxKeys::v2(ks.c2s))
    }

    #[test]
    fn v2_seal_open_roundtrip_and_marker() {
        let (tx, rx) = v2_pair();
        let sid = SessionId::generate();
        let pkt = tx.seal(sid, 7, b"hello").unwrap();
        let hdr = DataHeader::deserialize(&pkt).unwrap();
        assert_ne!(hdr.flags & FLAG_DATA_V2, 0);
        assert_eq!(hdr.payload_len as usize, pkt.len() - DATA_HEADER_SIZE);
        assert!(rx.verify_header(&pkt));
        assert_eq!(rx.open(&pkt).unwrap().1, b"hello");
    }

    #[test]
    fn v2_header_tag_is_not_the_payload_key_tag() {
        let (tx, _rx) = v2_pair();
        let pkt = tx.seal(SessionId::generate(), 3, b"x").unwrap();
        let aad = header_aad_from_wire(&pkt).unwrap();
        let with_payload_key = mac_tag(&tx.payload, &aad, 3);
        assert_ne!(&pkt[26..42], &with_payload_key[..]);
    }

    #[test]
    fn v2_every_header_or_payload_bit_flip_is_rejected() {
        let (tx, rx) = v2_pair();
        let pkt = tx
            .seal(SessionId::generate(), 11, b"payload bytes")
            .unwrap();
        for i in 0..pkt.len() {
            for bit in 0..8 {
                let mut m = pkt.clone();
                m[i] ^= 1 << bit;
                assert!(
                    rx.open(&m).is_err(),
                    "flip byte {i} bit {bit} was accepted by open()"
                );
                if i < DATA_HEADER_SIZE {
                    assert!(
                        !rx.verify_header(&m),
                        "flip header byte {i} bit {bit} passed verify_header"
                    );
                }
            }
        }
    }

    #[test]
    fn v2_rejects_v1_packet_and_wrong_direction() {
        let ks = derive_v2_keys(&[3u8; 32], &[4u8; 32], &[5u8; 32]);
        let sid = SessionId::generate();
        // v1 packet under the same payload key
        let v1 = TxKeys::v1(ks.c2s.payload).seal(sid, 1, b"a").unwrap();
        let rx = RxKeys::v2(ks.c2s);
        assert!(!rx.verify_header(&v1));
        assert_eq!(rx.open(&v1).unwrap_err(), DataPacketError::FormatMismatch);
        // c2s packet presented to the c2s sender's own receive side (s2c keys)
        let c2s_pkt = TxKeys::v2(ks.c2s).seal(sid, 1, b"a").unwrap();
        let reflected_rx = RxKeys::v2(ks.s2c);
        assert!(!reflected_rx.verify_header(&c2s_pkt));
        assert!(reflected_rx.open(&c2s_pkt).is_err());
    }

    #[test]
    fn reserve_seqs_saturates_instead_of_wrapping() {
        use std::sync::atomic::AtomicU64;
        let c = AtomicU64::new(u64::MAX - 1);
        assert_eq!(reserve_seqs(&c, 1), u64::MAX - 1);
        assert_eq!(reserve_seqs(&c, 1), u64::MAX);
        assert_eq!(reserve_seqs(&c, 1), u64::MAX, "counter wrapped");
        assert_eq!(reserve_seqs(&c, 5), u64::MAX);
        let c = AtomicU64::new(10);
        assert_eq!(reserve_seqs(&c, 4), 10);
        assert_eq!(reserve_seqs(&c, 1), 14);
    }

    #[test]
    fn seal_refuses_at_sequence_limit() {
        let (tx, _) = v2_pair();
        let sid = SessionId::generate();
        assert!(tx.seal(sid, MAX_DATA_SEQ - 1, b"ok").is_ok());
        assert_eq!(
            tx.seal(sid, MAX_DATA_SEQ, b"no"),
            Err(DataPacketError::SequenceExhausted(MAX_DATA_SEQ))
        );
        assert!(tx.seal(sid, u64::MAX, b"no").is_err());
        let v1 = TxKeys::v1([1u8; 32]);
        assert!(v1.seal(sid, MAX_DATA_SEQ, b"no").is_err());
    }

    #[test]
    fn v1_seal_is_byte_identical_to_legacy_construction() {
        // v1 output must stay byte-identical to the pre-v2 construction so
        // opted-in interop with legacy peers keeps working.
        let key = [0x42u8; 32];
        let sid = SessionId([7u8; 12]);
        let pkt = TxKeys::v1(key).seal(sid, 5, b"legacy").unwrap();
        let cipher = ChaCha20Poly1305::new((&key).into());
        let n = seq_nonce(5);
        let ct = cipher
            .encrypt(Nonce::from_slice(&n), &b"legacy"[..])
            .unwrap();
        let mut h = DataHeader::new(sid, 5);
        h.payload_len = ct.len() as u16;
        let aad = h.aad_bytes();
        h.header_auth_tag = mac_tag(&key, &aad, 5);
        let mut expected = h.serialize();
        expected.extend_from_slice(&ct);
        assert_eq!(pkt, expected);
    }
}
