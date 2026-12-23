//! Shared C ABI for NS/Admin Ed25519 + BLAKE2s + suite policy/negotiation.
//!
//! Exports `extern "C"` functions with null-pointer and length bounds checks,
//! returning explicit integer error codes (never unwinding across FFI). Every
//! export that accepts raw pointers is declared `unsafe`: null/length guards
//! catch misuse, but they cannot establish that a pointer is valid, aligned,
//! or backed by a writable allocation of the claimed size, so callers must
//! uphold the documented invariants.
//!
//! Error codes:
//! - 0: Success
//! - -1: Null pointer argument
//! - -2: Invalid length
//! - -3: Invalid key or signature
//! - -4: Verification failed
//! - -5: Suite not known or not supported
//! - -6: Negotiation failed (policy violation, downgrade, etc.)
//! - -7: Internal error (should not happen; backend failure)

use std::slice;
use zeroize::Zeroizing;

use crate::keys::{KeyHandle, SoftwareKeyHandle};
use crate::policy::Policy;
use crate::suite::{Family, SuiteId, SuiteRegistry};
use crate::Engine;

/// BLAKE2s-256 hash: `ztlp_crypto_blake2s_256(out, out_len, data, data_len) -> i32`
///
/// Writes the 32-byte BLAKE2s hash of `data` into `out`.
/// Returns 0 on success, negative on error.
///
/// # Safety
///
/// - `out` must be non-null, properly aligned, and point to a writable
///   allocation of at least `out_len` bytes. On success at least 32 bytes are
///   written there.
/// - `data` must be non-null, properly aligned, and point to a readable
///   allocation of at least `data_len` bytes.
/// - The two buffers must not overlap.
#[no_mangle]
pub unsafe extern "C" fn ztlp_crypto_blake2s_256(
    out: *mut u8,
    out_len: usize,
    data: *const u8,
    data_len: usize,
) -> i32 {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if out.is_null() || data.is_null() {
            return -1;
        }
        if out_len < 32 {
            return -2;
        }

        let data_slice = unsafe { slice::from_raw_parts(data, data_len) };

        use blake2::{Blake2s256, Digest};
        let mut hasher = Blake2s256::new();
        hasher.update(data_slice);
        let hash = hasher.finalize();

        unsafe {
            std::ptr::copy_nonoverlapping(hash.as_ptr(), out, 32);
        }

        0
    }));

    result.unwrap_or(-7)
}

/// Ed25519 verify: `ztlp_crypto_ed25519_verify(public_key, pk_len, msg, msg_len, sig, sig_len) -> i32`
///
/// Verifies an Ed25519 signature. Returns 0 on success, -4 on verification failure,
/// negative on other errors.
///
/// # Safety
///
/// - `public_key` must be non-null, properly aligned, and point to a readable
///   allocation of at least `pk_len` bytes.
/// - `msg` must be non-null, properly aligned, and point to a readable
///   allocation of at least `msg_len` bytes.
/// - `sig` must be non-null, properly aligned, and point to a readable
///   allocation of at least `sig_len` bytes.
/// - The buffers must not overlap.
#[no_mangle]
pub unsafe extern "C" fn ztlp_crypto_ed25519_verify(
    public_key: *const u8,
    pk_len: usize,
    msg: *const u8,
    msg_len: usize,
    sig: *const u8,
    sig_len: usize,
) -> i32 {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if public_key.is_null() || msg.is_null() || sig.is_null() {
            return -1;
        }
        if pk_len != 32 || sig_len != 64 {
            return -2;
        }

        let pk_slice = unsafe { slice::from_raw_parts(public_key, pk_len) };
        let msg_slice = unsafe { slice::from_raw_parts(msg, msg_len) };
        let sig_slice = unsafe { slice::from_raw_parts(sig, sig_len) };

        use ed25519_dalek::{Signature, Verifier, VerifyingKey};

        let verifying_key = match VerifyingKey::from_bytes(pk_slice.try_into().unwrap()) {
            Ok(k) => k,
            Err(_) => return -3,
        };

        // ed25519-dalek 3.0: Signature::from_bytes takes &[u8; 64] directly
        let sig_array: [u8; 64] = match sig_slice.try_into() {
            Ok(a) => a,
            Err(_) => return -3,
        };
        let signature = Signature::from_bytes(&sig_array);

        match verifying_key.verify(msg_slice, &signature) {
            Ok(()) => 0,
            Err(_) => -4,
        }
    }));

    result.unwrap_or(-7)
}

/// Suite known check: `ztlp_crypto_suite_is_known(suite_id) -> i32`
///
/// Returns 1 if the suite is known and supported, 0 if not, negative on error.
#[no_mangle]
pub extern "C" fn ztlp_crypto_suite_is_known(suite_id: u16) -> i32 {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let registry = SuiteRegistry::builtin(
            Some(std::sync::Arc::new(crate::backend::DefaultBackend)),
            None,
        );

        match registry.get(SuiteId(suite_id)) {
            Some(_) => 1,
            None => 0,
        }
    }));

    result.unwrap_or(-7)
}

/// Negotiate suite: `ztlp_crypto_negotiate_suite(out, out_len, peer_suites, peer_suites_len, allowed, allowed_len, minimum) -> i32`
///
/// Performs suite negotiation given peer's supported suites and local policy.
/// Writes the negotiated suite ID (u16, big-endian) into `out`.
/// Returns 0 on success, negative on error (policy violation, no common suite, etc.).
///
/// # Safety
///
/// - `out` must be non-null, properly aligned, and point to a writable
///   allocation of at least `out_len` bytes. On success 2 bytes are written.
/// - `peer_suites` must be non-null, properly aligned, and point to a readable
///   allocation of at least `peer_suites_len * 2` bytes (an array of
///   `peer_suites_len` big-endian `u16` values).
/// - `allowed` must be non-null, properly aligned, and point to a readable
///   allocation of at least `allowed_len * 2` bytes (an array of `allowed_len`
///   big-endian `u16` values).
/// - The buffers must not overlap.
#[no_mangle]
pub unsafe extern "C" fn ztlp_crypto_negotiate_suite(
    out: *mut u8,
    out_len: usize,
    peer_suites: *const u16,
    peer_suites_len: usize,
    allowed: *const u16,
    allowed_len: usize,
    minimum: u16,
) -> i32 {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if out.is_null() || peer_suites.is_null() || allowed.is_null() {
            return -1;
        }
        if out_len < 2 {
            return -2;
        }

        let peer_slice = unsafe { slice::from_raw_parts(peer_suites, peer_suites_len) };
        let allowed_slice = unsafe { slice::from_raw_parts(allowed, allowed_len) };

        let peer_suites_vec: Vec<SuiteId> = peer_slice.iter().map(|&x| SuiteId(x)).collect();
        let allowed_vec: Vec<SuiteId> = allowed_slice.iter().map(|&x| SuiteId(x)).collect();

        let policy = Policy::new(allowed_vec, SuiteId(minimum));

        match crate::policy::choose_attempt_suite(&peer_suites_vec, &policy) {
            Ok(chosen) => {
                let bytes = chosen.0.to_be_bytes();
                unsafe {
                    std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, 2);
                }
                0
            }
            Err(_) => -6,
        }
    }));

    result.unwrap_or(-7)
}

/// Token MAC: `ztlp_crypto_token_mac(out, out_len, family, key, key_len, data, data_len) -> i32`
///
/// Computes a token MAC (HMAC-BLAKE2s for Default family, HMAC-SHA256 for FIPS).
/// Writes the 32-byte MAC into `out`.
/// Returns 0 on success, negative on error.
///
/// # Safety
///
/// - `out` must be non-null, properly aligned, and point to a writable
///   allocation of at least `out_len` bytes. On success 32 bytes are written.
/// - `key` must be non-null, properly aligned, and point to a readable
///   allocation of at least `key_len` bytes.
/// - `data` must be non-null, properly aligned, and point to a readable
///   allocation of at least `data_len` bytes.
/// - The buffers must not overlap.
#[no_mangle]
pub unsafe extern "C" fn ztlp_crypto_token_mac(
    out: *mut u8,
    out_len: usize,
    family: u8,
    key: *const u8,
    key_len: usize,
    data: *const u8,
    data_len: usize,
) -> i32 {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if out.is_null() || key.is_null() || data.is_null() {
            return -1;
        }
        if out_len < 32 {
            return -2;
        }

        let family_enum = match family {
            0 => Family::Default,
            1 => Family::Fips,
            _ => return -2,
        };

        let key_slice = unsafe { slice::from_raw_parts(key, key_len) };
        let data_slice = unsafe { slice::from_raw_parts(data, data_len) };

        // Build a minimal engine for token_mac
        let registry = SuiteRegistry::builtin(
            Some(std::sync::Arc::new(crate::backend::DefaultBackend)),
            None,
        );
        let policy = Policy::new(vec![SuiteId::DEFAULT_CLASSIC], SuiteId::DEFAULT_CLASSIC);
        let engine = Engine::new(registry, policy);

        let mac = engine.token_mac(family_enum, key_slice, data_slice);

        unsafe {
            std::ptr::copy_nonoverlapping(mac.as_ptr(), out, 32);
        }

        0
    }));

    result.unwrap_or(-7)
}

/// Ed25519 sign: `ztlp_crypto_ed25519_sign(out, out_len, private_key, pk_len, msg, msg_len) -> i32`
///
/// Signs a message with an Ed25519 private key. Writes the 64-byte signature into `out`.
/// Returns 0 on success, negative on error.
///
/// # Safety
///
/// - `out` must be non-null, properly aligned, and point to a writable
///   allocation of at least `out_len` bytes. On success 64 bytes are written.
/// - `private_key` must be non-null, properly aligned, and point to a readable
///   allocation of at least `pk_len` bytes (a 32-byte Ed25519 seed).
/// - `msg` must be non-null, properly aligned, and point to a readable
///   allocation of at least `msg_len` bytes.
/// - The buffers must not overlap.
#[no_mangle]
pub unsafe extern "C" fn ztlp_crypto_ed25519_sign(
    out: *mut u8,
    out_len: usize,
    private_key: *const u8,
    pk_len: usize,
    msg: *const u8,
    msg_len: usize,
) -> i32 {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if out.is_null() || private_key.is_null() || msg.is_null() {
            return -1;
        }
        if out_len < 64 || pk_len != 32 {
            return -2;
        }

        let pk_slice = unsafe { slice::from_raw_parts(private_key, pk_len) };
        let msg_slice = unsafe { slice::from_raw_parts(msg, msg_len) };

        let key_handle = match SoftwareKeyHandle::new_ed25519(Zeroizing::new(pk_slice.to_vec())) {
            Ok(k) => k,
            Err(_) => return -3,
        };

        match key_handle.sign(msg_slice) {
            Ok(sig) => {
                if sig.len() != 64 {
                    return -7;
                }
                unsafe {
                    std::ptr::copy_nonoverlapping(sig.as_ptr(), out, 64);
                }
                0
            }
            Err(_) => -3,
        }
    }));

    result.unwrap_or(-7)
}
