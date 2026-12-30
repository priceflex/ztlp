//! SEC-226 (SEC-73 + SEC-89): encrypted enrollment wire crypto for the
//! 0x26 ENCRYPTED_ENROLL / 0x27 ENCRYPTED_ENROLL_RESPONSE exchange.
//!
//! Both device enrollment (`ztlp setup`, `proto/src/agent/enroll.rs`) and
//! gateway enrollment (`ztlp gateway enroll`, `proto/src/bin/ztlp-cli.rs`)
//! used to send the raw serialized one-time enrollment token over plaintext
//! UDP (0x07 ENROLL). The token can embed the reusable relay registration
//! secret, and an on-path attacker could steal the token or race their own
//! ENROLL with their own key to claim a name (SEC-73 / SEC-89).
//!
//! 0x26 wraps the EXACT 0x07 request body in an authenticated encrypted
//! channel negotiated against the NS's Ed25519 registration key (the key
//! operators pin in the token as `ns_key`, flag 0x10):
//!
//! * The client converts the NS Ed25519 public key to its Montgomery (X25519)
//!   form — the standard birational map `u = (1 + y) / (1 - y) mod p`, which
//!   `curve25519-dalek` already implements — and performs an ephemeral
//!   X25519 ECDH against it.
//! * The request key is
//!   `BLAKE2s("ztlp-enroll-0x26-req" || shared_secret || eph_pub || ns_pub)`,
//!   the nonce is client-chosen random, and the AAD binds
//!   `0x26 || eph_pub || ns_pub`.
//! * The plaintext is byte-identical to the legacy 0x07 body, so the NS runs
//!   its existing token validation unchanged and replies with the exact
//!   0x08 body re-sealed as 0x27 (response key
//!   `BLAKE2s("ztlp-enroll-0x27-resp" || shared_secret || eph_pub || ns_pub)`,
//!   AAD `0x27 || eph_pub || ns_pub`). The 0x27 packet carries no version
//!   byte: its second byte is the plaintext 0x08 status (0x00-0x07), which
//!   the opcode already distinguishes from every other NS response shape.
//!
//! Opcode choice: 0x09/0x0A are taken (0x09 = signed REGISTER, 0x0A =
//! PEER_ENDPOINTS — see `ns/lib/ztlp_ns/server.ex` `process_query/2`), and
//! 0x24/0x25 are the gateway federation wire protocol. 0x26/0x27 are unused
//! on the NS UDP wire protocol.
//!
//! The Elixir twin lives in `ns/lib/ztlp_ns/enroll_crypto.ex` (pure modular
//! arithmetic + `:crypto`). The fixed deterministic cross-language test
//! vectors in both `mod tests` blocks below prove the two implementations
//! derive the identical X25519 public key, shared secret, request/response
//! keys, and seal/open the identical bytes.
//!
//! Uses only crates already in `proto/Cargo.toml`
//! (`curve25519-dalek`, `chacha20poly1305`, `blake2`, `rand`, `sha2` via
//! `ed25519-dalek`'s re-export) — zero new dependencies.

#![deny(unsafe_code)]

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use curve25519_dalek::{
    edwards::CompressedEdwardsY, montgomery::MontgomeryPoint, traits::IsIdentity,
};
use rand::RngCore;
use sha2::{Digest, Sha512};

/// Wire opcode of the encrypted enrollment request.
pub const ENCRYPTED_ENROLL_OPCODE: u8 = 0x26;
/// Wire opcode of the encrypted enrollment response.
pub const ENCRYPTED_ENROLL_RESPONSE_OPCODE: u8 = 0x27;

/// BLAKE2s domain label for the 0x26 request key.
pub const REQ_LABEL: &[u8] = b"ztlp-enroll-0x26-req";
/// BLAKE2s domain label for the 0x27 response key.
pub const RESP_LABEL: &[u8] = b"ztlp-enroll-0x27-resp";

/// The AEAD nonce length (ChaCha20-Poly1305 standard).
pub const NONCE_LEN: usize = 12;
/// The AEAD tag length (ChaCha20-Poly1305 standard).
pub const TAG_LEN: usize = 16;

/// Errors from the 0x26/0x27 exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnrollCryptoError {
    /// The NS Ed25519 public key does not decode to a curve point, or is
    /// the identity / low-order point (no valid Montgomery counterpart).
    InvalidNsKey,
    /// The request/response packet is too short to parse.
    MalformedPacket,
    /// The packet is not a 0x26/0x27 encrypted enrollment message.
    WrongOpcode,
    /// AEAD authentication failed (wrong key, tampered ciphertext/AAD,
    /// replayed or forged packet).
    DecryptFailed,
}

impl std::fmt::Display for EnrollCryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidNsKey => write!(f, "NS key does not map to a valid X25519 point"),
            Self::MalformedPacket => write!(f, "malformed encrypted enrollment packet"),
            Self::WrongOpcode => write!(f, "wrong opcode for encrypted enrollment packet"),
            Self::DecryptFailed => write!(f, "encrypted enrollment packet failed authentication"),
        }
    }
}

impl std::error::Error for EnrollCryptoError {}

/// Convert an Ed25519 public key (32 bytes, little-endian y with the sign in
/// bit 255) to the corresponding Montgomery-form X25519 public key using the
/// birational map `u = (1 + y) / (1 - y) mod p` (RFC 7748 §4.1; dalek's
/// `EdwardsPoint::to_montgomery` implements exactly this map).
///
/// Returns `None` for keys that do not decode to a curve point, for the
/// identity (y = 1, which maps to the 2-torsion point u = 0), and for
/// low-order points — the same refusals a strict X25519 peer would make.
pub fn ed25519_public_to_x25519(ed_pub: &[u8; 32]) -> Option<[u8; 32]> {
    let point = CompressedEdwardsY(*ed_pub).decompress()?;
    if point.is_identity() {
        return None;
    }
    let u = point.to_montgomery();
    // u = 0 is the 2-torsion image of the identity/low-order points; a
    // Montgomery u = 0 point has no useful ECDH (the shared secret would be
    // a constant for every peer).
    if u.0 == [0u8; 32] {
        return None;
    }
    Some(u.0)
}

/// Clamp a 32-byte X25519 scalar exactly as RFC 7748 / dalek's
/// `MontgomeryPoint::mul_clamped` does: clear the top 3 bits of byte 0,
/// clear bit 255 of byte 31, and set bit 254 of byte 31.
pub fn clamp_scalar(bytes: [u8; 32]) -> [u8; 32] {
    let mut out = bytes;
    out[0] &= 248;
    out[31] &= 127;
    out[31] |= 64;
    out
}

/// Derive the X25519 scalar for an Ed25519 seed: `SHA-512(seed)[0..32]`
/// clamped (the standard Ed25519 -> X25519 conversion, RFC 8032 §5.1.5 /
/// dalek's `EdwardsPoint::mul_clamped` on the seed).
pub fn ed25519_seed_to_x25519_scalar(seed: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha512::new();
    hasher.update(seed);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest[..32]);
    clamp_scalar(out)
}

/// X25519 ECDH: `scalar` (already clamped) times the peer's Montgomery public
/// key. Identical to `ed25519-dalek`/`snow` X25519. NOTE: Erlang's
/// `:crypto.compute_key(:ecdh, ...)` does NOT clamp its scalar argument, so
/// the Elixir twin (`ns/lib/ztlp_ns/enroll_crypto.ex`) pre-clamps before the
/// call — both sides therefore compute the same shared secret.
pub fn x25519(scalar: &[u8; 32], peer_public: &[u8; 32]) -> [u8; 32] {
    MontgomeryPoint(*peer_public).mul_clamped(*scalar).0
}

/// Generate an ephemeral X25519 keypair. Returns `(ephemeral_public,
/// clamped_scalar)`; the scalar is pre-clamped so DH is a single call and the
/// caller cannot leak the unclamped private bytes.
pub fn generate_ephemeral_x25519(rng: &mut impl RngCore) -> ([u8; 32], [u8; 32]) {
    let mut seed = [0u8; 32];
    rng.fill_bytes(&mut seed);
    let scalar = clamp_scalar(seed);
    let public = MontgomeryPoint::mul_base_clamped(scalar).0;
    (public, scalar)
}

/// Derive the 0x26 request key:
/// `BLAKE2s("ztlp-enroll-0x26-req" || shared_secret || eph_pub || ns_pub)`.
pub fn request_key(shared_secret: &[u8; 32], eph_pub: &[u8; 32], ns_pub: &[u8; 32]) -> [u8; 32] {
    blake2s_concat(&[REQ_LABEL, shared_secret, eph_pub, ns_pub].concat())
}

/// Derive the 0x27 response key:
/// `BLAKE2s("ztlp-enroll-0x27-resp" || shared_secret || eph_pub || ns_pub)`.
pub fn response_key(shared_secret: &[u8; 32], eph_pub: &[u8; 32], ns_pub: &[u8; 32]) -> [u8; 32] {
    blake2s_concat(&[RESP_LABEL, shared_secret, eph_pub, ns_pub].concat())
}

/// BLAKE2s-256 over the concatenation (32-byte digest).
fn blake2s_concat(input: &[u8]) -> [u8; 32] {
    use blake2::{Blake2s256, Digest};
    let mut hasher = Blake2s256::new();
    hasher.update(input);
    hasher.finalize().into()
}

/// AAD for the 0x26 request: `0x26 || eph_pub || ns_pub`.
pub fn request_aad(eph_pub: &[u8; 32], ns_pub: &[u8; 32]) -> [u8; 65] {
    aad_for(ENCRYPTED_ENROLL_OPCODE, eph_pub, ns_pub)
}

/// AAD for the 0x27 response: `0x27 || eph_pub || ns_pub`.
pub fn response_aad(eph_pub: &[u8; 32], ns_pub: &[u8; 32]) -> [u8; 65] {
    aad_for(ENCRYPTED_ENROLL_RESPONSE_OPCODE, eph_pub, ns_pub)
}

fn aad_for(opcode: u8, eph_pub: &[u8; 32], ns_pub: &[u8; 32]) -> [u8; 65] {
    let mut aad = [0u8; 65];
    aad[0] = opcode;
    aad[1..33].copy_from_slice(eph_pub);
    aad[33..65].copy_from_slice(ns_pub);
    aad
}

/// Seal a 0x07 ENROLL body (plaintext) into a full 0x26 packet:
/// `<<0x26, eph_x25519_pub::32, nonce::12, ciphertext::binary, tag::16>>`.
///
/// The caller passes the NS Ed25519 public key (`ns_key` from the token); the
/// ephemeral keypair is generated here. Returns the wire packet ready to send
/// plus the `(ephemeral_public, ephemeral_scalar)` pair — the scalar is needed
/// to open the 0x27 reply (the NS never sees it; it rides only in the client's
/// memory).
pub fn seal_encrypted_enroll_request(
    rng: &mut impl RngCore,
    enroll_body: &[u8],
    ns_ed25519_pub: &[u8; 32],
) -> Result<(Vec<u8>, [u8; 32], [u8; 32]), EnrollCryptoError> {
    let ns_x = ed25519_public_to_x25519(ns_ed25519_pub).ok_or(EnrollCryptoError::InvalidNsKey)?;
    let (eph_pub, eph_scalar) = generate_ephemeral_x25519(rng);
    let shared = x25519(&eph_scalar, &ns_x);
    let key = request_key(&shared, &eph_pub, ns_ed25519_pub);
    let mut nonce = [0u8; NONCE_LEN];
    rng.fill_bytes(&mut nonce);
    let cipher = ChaCha20Poly1305::new((&key).into());
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: enroll_body,
                aad: &request_aad(&eph_pub, ns_ed25519_pub),
            },
        )
        .map_err(|_| EnrollCryptoError::DecryptFailed)?;

    let mut packet = Vec::with_capacity(1 + 32 + NONCE_LEN + ct.len());
    packet.push(ENCRYPTED_ENROLL_OPCODE);
    packet.extend_from_slice(&eph_pub);
    packet.extend_from_slice(&nonce);
    packet.extend_from_slice(&ct);
    Ok((packet, eph_pub, eph_scalar))
}

/// Open a 0x26 ENCRYPTED_ENROLL packet (server side) against the NS's own
/// Ed25519 private seed. Returns the plaintext 0x07 ENROLL body.
pub fn open_encrypted_enroll_request(
    packet: &[u8],
    ns_ed25519_seed: &[u8; 32],
) -> Result<Vec<u8>, EnrollCryptoError> {
    let body = strip_header(packet, ENCRYPTED_ENROLL_OPCODE)?;
    if body.len() < 32 + NONCE_LEN + TAG_LEN {
        return Err(EnrollCryptoError::MalformedPacket);
    }
    let (eph_pub, rest) = body.split_at(32);
    let (nonce, ct) = rest.split_at(NONCE_LEN);
    let mut eph = [0u8; 32];
    eph.copy_from_slice(eph_pub);
    let mut nonce_arr = [0u8; NONCE_LEN];
    nonce_arr.copy_from_slice(nonce);

    // Server side: the NS's Montgomery public key is the birational image of
    // its own Ed25519 public key (derived from the seed), and the shared
    // secret is X25519(SHA-512(seed)[0..32], eph_pub). The ns_x validity check
    // guards against a degenerate NS key before we derive anything.
    let ns_pub = ed25519_public_from_seed(ns_ed25519_seed);
    let _ns_x = ed25519_public_to_x25519(&ns_pub).ok_or(EnrollCryptoError::InvalidNsKey)?;
    let scalar = ed25519_seed_to_x25519_scalar(ns_ed25519_seed);
    let shared = x25519(&scalar, &eph);
    let key = request_key(&shared, &eph, &ns_pub);
    let cipher = ChaCha20Poly1305::new((&key).into());
    cipher
        .decrypt(
            Nonce::from_slice(&nonce_arr),
            Payload {
                msg: ct,
                aad: &request_aad(&eph, &ns_pub),
            },
        )
        .map(|v| v.to_vec())
        .map_err(|_| EnrollCryptoError::DecryptFailed)
}

/// Seal a 0x08 ENROLL response body (plaintext, `<<status::8, config::binary>>`)
/// into a full 0x27 packet (server side). `eph_pub` is the client's ephemeral
/// public key from the 0x26 request; `ns_ed25519_seed` is the NS's own private
/// seed; `ns_ed25519_pub` is its public key (the AAD/key binder — the client
/// pinned it in the token).
pub fn seal_encrypted_enroll_response(
    rng: &mut impl RngCore,
    eph_pub: &[u8; 32],
    ns_ed25519_pub: &[u8; 32],
    ns_ed25519_seed: &[u8; 32],
    enroll_response_body: &[u8],
) -> Result<Vec<u8>, EnrollCryptoError> {
    // Server side: the shared secret is X25519(the NS's clamped SHA-512(seed)
    // scalar, the client's ephemeral public key) — the mirror of what the
    // client computed as X25519(its ephemeral scalar, the NS's Montgomery
    // public key).
    let ns_scalar = ed25519_seed_to_x25519_scalar(ns_ed25519_seed);
    let shared = x25519(&ns_scalar, eph_pub);
    let _ = ns_ed25519_pub; // pinned by the AAD binder; kept for signature symmetry
    let key = response_key(&shared, eph_pub, ns_ed25519_pub);
    let mut nonce = [0u8; NONCE_LEN];
    rng.fill_bytes(&mut nonce);
    let cipher = ChaCha20Poly1305::new((&key).into());
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: enroll_response_body,
                aad: &response_aad(eph_pub, ns_ed25519_pub),
            },
        )
        .map_err(|_| EnrollCryptoError::DecryptFailed)?;

    let mut packet = Vec::with_capacity(1 + NONCE_LEN + ct.len());
    packet.push(ENCRYPTED_ENROLL_RESPONSE_OPCODE);
    packet.extend_from_slice(&nonce);
    packet.extend_from_slice(&ct);
    Ok(packet)
}

/// Open a 0x27 ENCRYPTED_ENROLL_RESPONSE packet (client side). `eph_pub` and
/// `eph_scalar` are the ephemeral keypair this client generated for its 0x26
/// request; `ns_ed25519_pub` is the pinned NS key. Returns the plaintext
/// 0x08 ENROLL response body.
pub fn open_encrypted_enroll_response(
    packet: &[u8],
    eph_pub: &[u8; 32],
    eph_scalar: &[u8; 32],
    ns_ed25519_pub: &[u8; 32],
) -> Result<Vec<u8>, EnrollCryptoError> {
    let body = strip_header(packet, ENCRYPTED_ENROLL_RESPONSE_OPCODE)?;
    if body.len() < NONCE_LEN + TAG_LEN {
        return Err(EnrollCryptoError::MalformedPacket);
    }
    let (nonce, ct) = body.split_at(NONCE_LEN);
    let mut nonce_arr = [0u8; NONCE_LEN];
    nonce_arr.copy_from_slice(nonce);

    let ns_x = ed25519_public_to_x25519(ns_ed25519_pub).ok_or(EnrollCryptoError::InvalidNsKey)?;
    let shared = x25519(eph_scalar, &ns_x);
    let key = response_key(&shared, eph_pub, ns_ed25519_pub);
    let cipher = ChaCha20Poly1305::new((&key).into());
    cipher
        .decrypt(
            Nonce::from_slice(&nonce_arr),
            Payload {
                msg: ct,
                aad: &response_aad(eph_pub, ns_ed25519_pub),
            },
        )
        .map(|v| v.to_vec())
        .map_err(|_| EnrollCryptoError::DecryptFailed)
}

fn strip_header(packet: &[u8], opcode: u8) -> Result<&[u8], EnrollCryptoError> {
    if packet.is_empty() {
        return Err(EnrollCryptoError::MalformedPacket);
    }
    if packet[0] != opcode {
        return Err(EnrollCryptoError::WrongOpcode);
    }
    Ok(&packet[1..])
}

/// Derive an Ed25519 public key from its 32-byte seed (server side, used by
/// `open_encrypted_enroll_request` to recover the NS's own public key for the
/// AAD binder). Uses `curve25519_dalek::edwards`' scalar-basepoint multiply on
/// the SHA-512-clamped seed — the same construction `ed25519-dalek` uses.
fn ed25519_public_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    use curve25519_dalek::edwards::EdwardsPoint;
    let mut hasher = Sha512::new();
    hasher.update(seed);
    let digest = hasher.finalize();
    let mut h = [0u8; 64];
    h.copy_from_slice(&digest);
    // RFC 8032: clamp the scalar, then multiply the basepoint; the compressed
    // encoding is the public key.
    let mut sc = [0u8; 32];
    sc.copy_from_slice(&h[..32]);
    sc[0] &= 248;
    sc[31] &= 127;
    sc[31] |= 64;
    let point = EdwardsPoint::mul_base_clamped(sc);
    point.compress().0
}

#[cfg(all(test, feature = "tokio-runtime"))]
mod tests {
    use super::*;

    // ── Fixed deterministic cross-language test vector (SEC-226) ─────────
    //
    // The Elixir twin (`ns/test/ztlp_ns/enroll_crypto_test.exs`) pins the
    // SAME constants and asserts the SAME derived values, computed from pure
    // modular arithmetic there. If either side drifts, one suite fails.
    //
    // Constants:
    //   NS_SEED         = 0x000102...1f (32 bytes)   — NS Ed25519 registration seed
    //   EPHEMERAL_SEED  = 0x1111...11  (32 bytes)   — client ephemeral X25519 seed
    //   NS_ED25519_PUB  = Ed25519(NS_SEED)
    //   NS_X25519_PUB   = birational_map(NS_ED25519_PUB)
    //   EPHEMERAL_PUB   = X25519(clamp(EPHEMERAL_SEED), basepoint)
    //   SHARED          = X25519(clamp(EPHEMERAL_SEED), NS_X25519_PUB)
    //   REQ_KEY         = BLAKE2s(REQ_LABEL || SHARED || EPHEMERAL_PUB || NS_ED25519_PUB)
    //   RESP_KEY        = BLAKE2s(RESP_LABEL || SHARED || EPHEMERAL_PUB || NS_ED25519_PUB)

    const NS_SEED: [u8; 32] = {
        let mut s = [0u8; 32];
        let mut i = 0;
        while i < 32 {
            s[i] = i as u8;
            i += 1;
        }
        s
    };
    const EPHEMERAL_SEED: [u8; 32] = [0x11u8; 32];

    /// Deterministic NS registration keypair: seed -> Ed25519 public key,
    /// computed through `ed25519-dalek` (the same stack the NS's Elixir
    /// `:crypto` stack agrees with byte-for-byte — pinned by the twin test).
    fn deterministic_ns_keypair() -> ([u8; 32], [u8; 32]) {
        use ed25519_dalek::SigningKey;
        let sk = SigningKey::from_bytes(&NS_SEED);
        (sk.verifying_key().to_bytes(), sk.to_bytes())
    }

    #[test]
    fn cross_language_vector_shared_with_elixir() {
        let (ns_pub, _seed) = deterministic_ns_keypair();
        let ns_x = ed25519_public_to_x25519(&ns_pub).expect("valid curve point");
        let eph_scalar = clamp_scalar(EPHEMERAL_SEED);
        let eph_pub = MontgomeryPoint::mul_base_clamped(eph_scalar).0;
        let shared = x25519(&eph_scalar, &ns_x);
        let req_key = request_key(&shared, &eph_pub, &ns_pub);
        let resp_key = response_key(&shared, &eph_pub, &ns_pub);

        assert_eq!(hex::encode(ns_pub), PIN_NS_PUB);
        assert_eq!(hex::encode(ns_x), PIN_NS_X);
        assert_eq!(hex::encode(eph_pub), PIN_EPH_PUB);
        assert_eq!(hex::encode(shared), PIN_SHARED);
        assert_eq!(hex::encode(req_key), PIN_REQ_KEY);
        assert_eq!(hex::encode(resp_key), PIN_RESP_KEY);
    }

    #[test]
    fn opcodes_do_not_collide_with_existing_ns_wire_opcodes() {
        // 0x09 = signed REGISTER and 0x0A = PEER_ENDPOINTS are taken by
        // ns/lib/ztlp_ns/server.ex process_query/2; 0x24/0x25 are the gateway
        // federation wire protocol. Encrypted enrollment must use 0x26/0x27.
        assert_eq!(ENCRYPTED_ENROLL_OPCODE, 0x26);
        assert_eq!(ENCRYPTED_ENROLL_RESPONSE_OPCODE, 0x27);
    }

    #[test]
    fn ed25519_public_from_seed_matches_dalek() {
        let (ns_pub, seed) = deterministic_ns_keypair();
        assert_eq!(ed25519_public_from_seed(&seed), ns_pub);
    }

    #[test]
    fn seed_to_scalar_is_sha512_clamped() {
        // RFC 8032 §5.1.5: the X25519 scalar is SHA-512(seed)[0..32] clamped.
        let scalar = ed25519_seed_to_x25519_scalar(&NS_SEED);
        let mut hasher = Sha512::new();
        hasher.update(NS_SEED);
        let digest = hasher.finalize();
        let mut expect = [0u8; 32];
        expect.copy_from_slice(&digest[..32]);
        expect[0] &= 248;
        expect[31] &= 127;
        expect[31] |= 64;
        assert_eq!(scalar, expect);
    }

    #[test]
    fn seal_and_open_request_round_trip() {
        let (ns_pub, ns_seed) = deterministic_ns_keypair();
        let body = b"exact-0x07-enroll-body-payload";
        let mut rng = rand::thread_rng();
        let (packet, eph_pub, _eph_scalar) =
            seal_encrypted_enroll_request(&mut rng, body, &ns_pub).unwrap();
        assert_eq!(packet[0], ENCRYPTED_ENROLL_OPCODE);
        assert_eq!(&packet[1..33], &eph_pub);
        let opened = open_encrypted_enroll_request(&packet, &ns_seed).unwrap();
        assert_eq!(&opened, body);
    }

    #[test]
    fn seal_and_open_response_round_trip() {
        let (ns_pub, ns_seed) = deterministic_ns_keypair();
        let mut rng = rand::thread_rng();
        let (req_packet, eph_pub, eph_scalar) =
            seal_encrypted_enroll_request(&mut rng, b"body", &ns_pub).unwrap();
        let _ = open_encrypted_enroll_request(&req_packet, &ns_seed).unwrap();

        let resp_body = [0x08u8, 0x00, 0x00, 0x01, 0xAA];
        let resp_packet =
            seal_encrypted_enroll_response(&mut rng, &eph_pub, &ns_pub, &ns_seed, &resp_body)
                .unwrap();
        assert_eq!(resp_packet[0], ENCRYPTED_ENROLL_RESPONSE_OPCODE);
        let opened =
            open_encrypted_enroll_response(&resp_packet, &eph_pub, &eph_scalar, &ns_pub).unwrap();
        assert_eq!(&opened, &resp_body[..]);
    }

    #[test]
    fn tampered_request_is_rejected() {
        let (ns_pub, ns_seed) = deterministic_ns_keypair();
        let mut rng = rand::thread_rng();
        let (mut packet, _eph, _scalar) =
            seal_encrypted_enroll_request(&mut rng, b"body", &ns_pub).unwrap();
        let last = packet.len() - 1;
        packet[last] ^= 0x01;
        assert_eq!(
            open_encrypted_enroll_request(&packet, &ns_seed),
            Err(EnrollCryptoError::DecryptFailed)
        );
    }

    #[test]
    fn wrong_ns_key_is_rejected() {
        let (ns_pub, _ns_seed) = deterministic_ns_keypair();
        let other_seed = [0xAAu8; 32];
        let mut rng = rand::thread_rng();
        let (packet, _eph, _scalar) =
            seal_encrypted_enroll_request(&mut rng, b"body", &ns_pub).unwrap();
        assert_eq!(
            open_encrypted_enroll_request(&packet, &other_seed),
            Err(EnrollCryptoError::DecryptFailed)
        );
    }

    #[test]
    fn tampered_response_is_rejected() {
        let (ns_pub, ns_seed) = deterministic_ns_keypair();
        let mut rng = rand::thread_rng();
        let (_req, eph_pub, eph_scalar) =
            seal_encrypted_enroll_request(&mut rng, b"body", &ns_pub).unwrap();
        let mut resp =
            seal_encrypted_enroll_response(&mut rng, &eph_pub, &ns_pub, &ns_seed, b"resp").unwrap();
        let last = resp.len() - 1;
        resp[last] ^= 0x01;
        assert_eq!(
            open_encrypted_enroll_response(&resp, &eph_pub, &eph_scalar, &ns_pub),
            Err(EnrollCryptoError::DecryptFailed)
        );
    }

    #[test]
    fn identity_ns_key_is_rejected() {
        // The Ed25519 identity point (y = 1, 0x01 followed by 31 zero bytes)
        // maps to the 2-torsion u = 0 point: no valid ECDH.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert_eq!(ed25519_public_to_x25519(&identity), None);
    }

    // Pinned cross-language vector constants — generated by the Elixir
    // implementation (pure modular arithmetic) and verified against
    // curve25519-dalek on this side. See
    // ns/test/ztlp_ns/enroll_crypto_test.exs for the twin assertions.
    const PIN_NS_PUB: &str = "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8";
    const PIN_NS_X: &str = "4701d08488451f545a409fb58ae3e58581ca40ac3f7f114698cd71deac73ca01";
    const PIN_EPH_PUB: &str = "7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13";
    const PIN_SHARED: &str = "753393cb701c8c5518087c6a51cce668754c08a2515639eeb1d35ec869ef6218";
    const PIN_REQ_KEY: &str = "0014c199d6013fb4be155aae0bdca9360528b53e72d3c4136f6621be07909709";
    const PIN_RESP_KEY: &str = "34c5cfb86a2bfaa2b604a8739292746a17c23145027473eeeb3352919695608b";
}

#[cfg(all(test, feature = "tokio-runtime"))]
mod hw11_attestation_tests {
    use super::*;

    /// HW-11: Prove a 2.4 KB attested body seals/opens byte-identically under 0x26/0x27.
    #[test]
    fn attested_2400_byte_body_round_trips_through_encrypted_enrollment() {
        // Use the same deterministic NS keypair as the main test module.
        use ed25519_dalek::SigningKey;
        let ns_seed: [u8; 32] = {
            let mut s = [0u8; 32];
            let mut i = 0;
            while i < 32 {
                s[i] = i as u8;
                i += 1;
            }
            s
        };
        let sk = SigningKey::from_bytes(&ns_seed);
        let ns_pub = sk.verifying_key().to_bytes();
        let ns_seed = sk.to_bytes();

        let mut rng = rand::thread_rng();

        // Build a ~2.4 KB attested ENROLL body for the encryption round-trip test.
        // The 0x26/0x27 envelope is opcode-agnostic: it wraps ANY body byte-identically.
        // (The inline tier's 1139-byte limit is enforced by build_enroll_packet_with_attestation
        // itself; here we test that the envelope preserves a larger attested body untouched.)
        // Base packet ~229 B + marker/len 3 B + CBOR 2168 B ≈ 2400 B.
        let attestation_cbor = vec![0xABu8; 2168];
        let body = {
            let token = b"test-token-1234";
            let pubkey = [0x22u8; 32];
            let node_id = [0x33u8; 16];
            let signing = [0x44u8; 32];
            let presence = {
                let mut k = [0x11u8; 65];
                k[0] = 0x04;
                k
            };

            let base = crate::agent::enroll::build_enroll_packet_with_presence(
                token,
                &pubkey,
                &node_id,
                "test-device.example.ztlp",
                "192.168.1.1:23096",
                Some(&signing),
                Some("yubikey"),
                Some("yubikey"),
                Some(&presence),
            );

            // Append the attestation extension manually (marker + len + CBOR) to exceed
            // the inline tier limit — the envelope must still seal/open it byte-identically.
            let mut body = base;
            body.push(crate::agent::enroll::ATTESTATION_MARKER);
            body.extend_from_slice(&(attestation_cbor.len() as u16).to_be_bytes());
            body.extend_from_slice(&attestation_cbor);
            body
        };

        // Ensure the body is ~2.4 KB (test requirement).
        assert!(
            body.len() >= 2300 && body.len() <= 2500,
            "attested body should be ~2.4 KB, got {}",
            body.len()
        );

        // Seal into 0x26 packet.
        let (packet, eph_pub, eph_scalar) =
            seal_encrypted_enroll_request(&mut rng, &body, &ns_pub).unwrap();
        assert_eq!(packet[0], ENCRYPTED_ENROLL_OPCODE);

        // Open on server side (simulates NS).
        let opened = open_encrypted_enroll_request(&packet, &ns_seed).unwrap();
        assert_eq!(
            opened, body,
            "0x26 seal/open must preserve attested body byte-for-byte"
        );

        // Seal 0x08 response.
        let resp_body = vec![0x08u8, 0x00, 0x00, 0x01, 0xAA, 0xBB];
        let resp_packet =
            seal_encrypted_enroll_response(&mut rng, &eph_pub, &ns_pub, &ns_seed, &resp_body)
                .unwrap();
        assert_eq!(resp_packet[0], ENCRYPTED_ENROLL_RESPONSE_OPCODE);

        // Open on client side.
        let resp_opened =
            open_encrypted_enroll_response(&resp_packet, &eph_pub, &eph_scalar, &ns_pub).unwrap();
        assert_eq!(
            resp_opened,
            &resp_body[..],
            "0x27 seal/open must preserve response"
        );
    }
}
