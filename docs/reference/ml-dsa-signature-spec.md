# ML-DSA Signature Suite Specification (PQ-7)

**Version:** 1.0 | **Date:** 2026-12-27 | **Status:** Proposed for ZTLP Suite 0x0003 / 0x0103

---

## Overview

ML-DSA (Module-Lattice-Based Digital Signature Algorithm) is the NIST FIPS 204 standard for post-quantum digital signatures. ZTLP adopts ML-DSA-65 and ML-DSA-87 for hybrid and pure post-quantum signature suites, providing quantum-resistant identity and record authentication.

This document specifies the wire format, suite IDs, and migration path for ML-DSA integration into ZTLP's cryptographic agility engine.

---

## 1. Algorithm Parameters (FIPS 204)

| Variant | Security Level | Public Key Size | Signature Size | Use Case |
|---------|----------------|-----------------|----------------|----------|
| **ML-DSA-44** | L2 (≈128-bit) | 1,312 bytes | 2,420 bytes | Low-resource devices (future suite 0x0004) |
| **ML-DSA-65** | L3 (≈192-bit) | 1,952 bytes | 3,309 bytes | Default hybrid signatures (suite 0x0003) |
| **ML-DSA-87** | L5 (≈256-bit) | 2,592 bytes | 4,627 bytes | CNSA 2.0 TOP SECRET (suite 0x0104) |

---

## 2. Suite ID Registry

ML-DSA appears in the following ZTLP crypto suites (see `crypto/src/suite.rs`):

| Suite ID | Name | Key Exchange | Signatures | Status |
|----------|------|--------------|------------|--------|
| `0x0001` | DEFAULT-CLASSIC | X25519 | Ed25519 | Active |
| `0x0002` | DEFAULT-HYBRID-KEX | X25519 + ML-KEM-768 | Ed25519 | Experimental |
| **`0x0003`** | **DEFAULT-HYBRID** | X25519 + ML-KEM-768 | **Ed25519 + ML-DSA-65** | Proposed |
| `0x0101` | FIPS-CLASSIC | P-256 | ECDSA P-256 | Active |
| `0x0102` | FIPS-HYBRID-KEX | P-256 + ML-KEM-768 | ECDSA P-256 | Experimental |
| **`0x0103`** | **FIPS-HYBRID** | P-256 + ML-KEM-768 | **ECDSA P-256 + ML-DSA-65** | Proposed |
| `0x0104` | FIPS-PQ (CNSA 2.0) | ML-KEM-1024 | **ML-DSA-87** | Reserved |

**Suite ID allocation rule:** High byte = family (`0x00` default, `0x01` FIPS), low byte = step. Hybrid signatures are step `0x03`, pure PQ is step `0x04`.

---

## 3. Composite Signature Wire Format

For hybrid suites (0x0003, 0x0103), signatures are **composite**: both the classical and post-quantum signatures must verify.

### 3.1 Encoding

```
composite_signature ::= len16(sig_classic) || sig_classic || len16(sig_pq) || sig_pq
```

- `len16` = 2-byte big-endian unsigned integer
- `sig_classic` = Ed25519 (64 bytes) or ECDSA P-256 (≤72 bytes DER)
- `sig_pq` = ML-DSA-65 (3,309 bytes) or ML-DSA-87 (4,627 bytes)

**Total size for 0x0003 (Ed25519 + ML-DSA-65):**
- 2 + 64 + 2 + 3,309 = **3,377 bytes**

**Total size for 0x0103 (ECDSA P-256 + ML-DSA-65):**
- 2 + 72 + 2 + 3,309 = **3,385 bytes** (DER-encoded ECDSA signature max 72 bytes)

### 3.2 Verification

A composite signature is **valid** if and only if **both** components verify:
1. `verify_classical(sig_classic, public_key_classic, message)` succeeds
2. `verify_pq(sig_pq, public_key_pq, message)` succeeds

If either verification fails, the composite signature is rejected.

### 3.3 Rust Implementation

```rust
// crypto/src/hybrid_sig.rs
pub enum HybridSigAlg {
    Ed25519MlDsa65,
    EcdsaP256MlDsa65,
    Ed25519MlDsa87,
    EcdsaP256MlDsa87,
}

impl HybridSigAlg {
    pub fn encode_composite(classical: &[u8], pq: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + classical.len() + 2 + pq.len());
        out.extend_from_slice(&(classical.len() as u16).to_be_bytes());
        out.extend_from_slice(classical);
        out.extend_from_slice(&(pq.len() as u16).to_be_bytes());
        out.extend_from_slice(pq);
        out
    }
    
    pub fn decode_composite(composite: &[u8]) -> Result<(&[u8], &[u8]), CryptoError> {
        if composite.len() < 4 {
            return Err(CryptoError::InvalidSignature);
        }
        let classical_len = u16::from_be_bytes([composite[0], composite[1]]) as usize;
        if composite.len() < 2 + classical_len + 2 {
            return Err(CryptoError::InvalidSignature);
        }
        let classical = &composite[2..2 + classical_len];
        let pq_len = u16::from_be_bytes([
            composite[2 + classical_len],
            composite[3 + classical_len]
        ]) as usize;
        if composite.len() < 4 + classical_len + pq_len {
            return Err(CryptoError::InvalidSignature);
        }
        let pq = &composite[4 + classical_len..4 + classical_len + pq_len];
        Ok((classical, pq))
    }
}
```

---

## 4. KEY Record Extensions

ML-DSA requires new fields in KEY records (NS record type `0x01`).

### 4.1 Current KEY Record (Suite 0x0001)

```cbor
{
  "algorithm": "Ed25519",
  "public_key": <<32 bytes>>  ; X25519 tunnel key (misleading label!)
}
```

**Note:** The current `algorithm: "Ed25519"` label is incorrect. The `public_key` field contains the X25519 **tunnel key**, not the Ed25519 signing key. The signing key is stored separately in the device's `identity.json` as `signing_key_seed`.

### 4.2 Extended KEY Record (Suite 0x0003)

```cbor
{
  "tunnel_key_type": "X25519",
  "tunnel_public_key": <<32 bytes>>,
  "signing_key_type": "Ed25519+ML-DSA-65",
  "signing_public_key_classical": <<32 bytes>>,  ; Ed25519 verify key
  "signing_public_key_pq": <<1952 bytes>>,       ; ML-DSA-65 verify key
  "sig_suite": 0x0003
}
```

**New fields:**
- `tunnel_key_type` — `"X25519"` or `"P-256"` (for FIPS)
- `tunnel_public_key` — tunnel key (formerly `public_key`)
- `signing_key_type` — `"Ed25519"`, `"ECDSA-P256"`, `"Ed25519+ML-DSA-65"`, etc.
- `signing_public_key_classical` — classical signing key
- `signing_public_key_pq` — ML-DSA-65 or ML-DSA-87 verify key
- `sig_suite` — suite ID that this record was signed with

**Backward compatibility:** During the migration period, KEY records MUST retain legacy fields alongside the new extended fields:

- `algorithm` — deprecated, retained for one release cycle
- `public_key` — retained as alias for `tunnel_public_key` until all readers upgrade
- `node_id` — REQUIRED by current readers (`enrolled_refresh_match?/3` checks all three: `public_key`, `signing_public_key`, `node_id`)
- `signing_public_key` — REQUIRED by current readers; maps to `signing_public_key_classical` in the new schema

**Reader upgrade requirement:** Old NS/agent readers cannot parse extended 0x0003 KEY records without these legacy fields. The NS MUST NOT serve 0x0003 KEY records to readers that have not been upgraded to understand the extended schema. Upgrade order: (1) NS store schema, (2) agent/proto readers, (3) gateway verifiers, (4) admin panel display.

**Example extended record with compatibility fields:**

The new fields (`tunnel_public_key`, `signing_public_key_classical`, `signing_public_key_pq`) are CBOR byte strings. The legacy fields (`public_key`, `signing_public_key`, `node_id`) MUST stay lowercase hexadecimal text: enrollment stores them that way (`ns/lib/ztlp_ns/enrollment.ex`), and the NS store indexes/compares them as text (`enrolled_refresh_match?/3`, registration auth). Encoding the legacy fields as byte strings would break those lookups. Hex values below shown as `<hex…>` placeholders:

```cbor
{
  "algorithm": "Ed25519+ML-DSA-65",
  "public_key": "<64-char lowercase hex>",           ; legacy alias for tunnel_public_key (hex text, NOT bytes)
  "tunnel_key_type": "X25519",
  "tunnel_public_key": <<32 bytes>>,
  "signing_key_type": "Ed25519+ML-DSA-65",
  "signing_public_key": "<64-char lowercase hex>",   ; legacy alias for signing_public_key_classical (hex text, NOT bytes)
  "signing_public_key_classical": <<32 bytes>>,
  "signing_public_key_pq": <<1952 bytes>>,
  "node_id": "<32-char lowercase hex>",              ; REQUIRED by current readers (hex text, NOT bytes)
  "sig_suite": 0x0003
}
```

### 4.3 Record Signing

All records signed with suite 0x0003 use the composite signature format (Section 3). The `sig_suite` field inside the signed bytes binds the suite to the record.

**Canonical bytes for signing:**
```
"ZTLP-SIG-v2" || sig_suite (u16) || record_data
```

This ensures that a record signed with suite 0x0001 cannot be replayed as 0x0003.

---

## 5. Migration Path

### 5.1 Default Family (0x0001 → 0x0002 → 0x0003)

**Phase 1: Hybrid Key Exchange (0x0002)**
1. Agents and gateways advertise suite 0x0002 in their `Offer` TLV.
2. Policy allows both 0x0001 and 0x0002: `{allowed: [1, 2], minimum: 1, preferred: 2}`.
3. New sessions negotiate 0x0002 (X25519 + ML-KEM-768); old sessions stay on 0x0001.
4. Monitor admin panel: devices without 0x0002 support, gateway sessions per suite.

**Phase 2: Hybrid Signatures (0x0003)**
1. **Prerequisite:** NS large-record transport (S11) — ML-DSA-65 signatures (3,309 bytes) exceed the 2,048-byte padded UDP query cap.
2. Agents generate a **composite identity** (Ed25519 + ML-DSA-65) and register it via signed check-in.
3. Policy advances to `{allowed: [2, 3], minimum: 2, preferred: 3}`.
4. New sessions negotiate 0x0003; old sessions stay on 0x0002.
5. After all devices support 0x0003, policy advances to `{allowed: [3], minimum: 3}`.

**No cross-family migration:** Default family (0x00xx) and FIPS family (0x01xx) are isolated. A FIPS zone requires re-enrollment with P-256 keys.

### 5.2 FIPS Family (0x0101 → 0x0102 → 0x0103)

**Phase 1: FIPS Hybrid KEX (0x0102)**
1. FIPS-only builds (agent, gateway, NS) with `aws-lc-rs` FIPS module.
2. P-256 static keys, AES-256-GCM, SHA-256, HKDF.
3. Policy: `{allowed: [0x0101, 0x0102], minimum: 0x0101, preferred: 0x0102}`.

**Phase 2: FIPS Hybrid Signatures (0x0103)**
1. Same prerequisites as default family (S11 large-record transport).
2. Composite identity: ECDSA P-256 + ML-DSA-65.
3. Policy: `{allowed: [0x0102, 0x0103], minimum: 0x0102, preferred: 0x0103}`.

**CNSA 2.0 (0x0104):** Reserved for future use. Requires ML-KEM-1024 and ML-DSA-87. Not planned for 2026-2027.

---

## 6. Implementation Checklist

### 6.1 Crypto Crate (`crypto/`)

- [x] `SigAlg` enum includes `MlDsa65`, `MlDsa87`, `Composite(&'static [SigAlg])`
- [x] `KeyType` enum includes `MlDsa65`, `MlDsa87`
- [x] `HybridSigAlg` and `HybridSigVerifier` implemented in `hybrid_sig.rs`
- [x] Composite signature encoding/decoding (Section 3)
- [ ] ML-DSA-65 key generation and signing (requires `aws-lc-rs` with `fips` feature or non-FIPS build)
- [ ] ML-DSA-87 key generation and signing
- [ ] Test vectors from NIST FIPS 204 known-answer tests

### 6.2 Protocol Crate (`proto/`)

- [ ] KEY record CBOR encoding/decoding with new fields (Section 4.2)
- [ ] Encode every extended key field explicitly as a CBOR byte string: `tunnel_public_key`, `signing_public_key_classical`, and `signing_public_key_pq`; do not rely on `Record.serialize/1`, whose generic encoder represents UTF-8-valid binaries as CBOR text strings
- [ ] When implementing the extended KEY reader, require byte strings for all three extended key fields and reject text-string encodings
- [ ] Keep legacy `public_key`, `signing_public_key`, and `node_id` fields as lowercase hexadecimal text strings for existing readers
- [ ] Agent identity generation: Ed25519 + ML-DSA-65 composite keypair
- [ ] Check-in payload includes `signing_key_type` and `signing_public_key_pq`
- [ ] Verifier branches on `sig_suite` and `signing_key_type`
- [ ] Record canonical bytes include `sig_suite` (Section 4.3)

### 6.3 NS Service (`ns/`)

- [ ] NS store schema extended for new KEY record fields
- [ ] NS query returns extended KEY records
- [ ] Anti-entropy Merkle hash covers new fields
- [ ] Large-record transport (S11) before 0x0003 rollout

### 6.4 Gateway (`gateway/`)

- [ ] Gateway verifies composite signatures during session establishment
- [ ] Gateway stores and forwards extended KEY records
- [ ] Audit log includes `sig_suite` for each session

### 6.5 Admin Panel (`admin/`)

- [ ] Admin UI displays device `sig_suite` and supported suites
- [ ] Operator can publish suite policy with ML-DSA suites
- [ ] Per-zone dashboard: devices by signature suite

---

## 7. Size and Performance Impact

### 7.1 Record Size

| Suite | Record Size (bytes) | Overhead vs 0x0001 |
|-------|---------------------|---------------------|
| 0x0001 (Ed25519) | ~200 | baseline |
| 0x0003 (Ed25519 + ML-DSA-65) | ~5,500 | +2,650% |
| 0x0103 (ECDSA P-256 + ML-DSA-65) | ~5,500 | +2,650% |

**NS limits:** Max request 8,192 bytes. Unauthenticated replies capped at 8× request (≈2,048 bytes with client padding). **ML-DSA-65 signatures exceed this limit.** Large-record transport (S11) is a prerequisite.

### 7.2 Handshake Latency

| Operation | Latency (µs) |
|-----------|--------------|
| ML-KEM-768 keygen | 27 |
| ML-KEM-768 encapsulate | 42 |
| ML-KEM-768 decapsulate | 44 |
| ML-DSA-65 sign | 58 |
| ML-DSA-65 verify | 41 |

**Hybrid handshake (0x0003):** ≈450 µs (X25519 + ML-KEM-768 + Ed25519 + ML-DSA-65 verification). Still under 1 ms budget.

### 7.3 Memory

- **Per-session:** +2.5 KB (ML-KEM-768 keypair + shared secret)
- **Per-device:** +2 KB (ML-DSA-65 keypair)
- **iOS limit:** 50 MB. Current usage ≈4 MB. No measurable impact.

---

## 8. Security Considerations

### 8.1 Hybrid Security Model

A hybrid signature (Ed25519 + ML-DSA-65) is secure if **either** algorithm remains unbroken:
- **Classical attacker:** Must break both Ed25519 and ML-DSA-65.
- **Quantum attacker:** Must break ML-DSA-65 (Ed25519 is broken by Shor's algorithm).

This provides defense-in-depth during the transition period.

### 8.2 Key Compromise

If an attacker compromises a device's ML-DSA-65 signing key:
- The attacker cannot forge Ed25519 signatures without the classical key.
- The attacker cannot forge classical signatures without the ML-DSA key.
- **Recommendation:** Rotate both keys independently. Compromise of one key does not require full re-enrollment if the other key remains trusted.

### 8.3 Downgrade Protection

Suite negotiation (Section 4 in `docs/plans/2026-12-04-crypto-agility-engine.md`) prevents downgrade attacks:
- Initiator commits to suite in `Offer` TLV (hashed into Noise transcript).
- Responder echoes chosen suite in `Ack` TLV (encrypted).
- Initiator aborts if `Ack` names a different suite (`DOWNGRADE_DETECTED`).

---

## 9. References

1. **NIST FIPS 204** — *Module-Lattice-Based Digital Signature Standard (ML-DSA)*. August 2024.
2. **NIST FIPS 203** — *Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)*. August 2024.
3. **ZTLP Crypto Agility Engine Design** — `docs/plans/2026-12-04-crypto-agility-engine.md`
4. **ZTLP Suite Registry** — `crypto/src/suite.rs`
5. **aws-lc-rs ML-DSA** — https://github.com/aws/aws-lc-rs (ML-DSA available with `fips` feature)

---

## 10. Open Questions

1. **ML-DSA-44 for low-resource devices?** FIPS 204 L2 security (1,312-byte public key, 2,420-byte signature) may fit embedded devices better than ML-DSA-65. Requires suite 0x0004 (pure PQ) or a new hybrid variant.

2. **SLH-DSA for zone authority keys?** SLH-DSA-SHA2-128s (FIPS 205) has a 32-byte public key and 7,856-byte signature. Signatures are large but verification is fast. Suitable for delegation records signed infrequently.

3. **Composite key storage format?** How to store Ed25519 + ML-DSA-65 keypairs in `identity.json`? Separate files or a single composite file with type tags?

4. **Cross-platform ML-DSA support?** aws-lc-rs provides ML-DSA on Linux, macOS, and Windows. iOS support requires CryptoKit (iOS 26+) or a pure-Rust implementation (RustCrypto `ml-dsa`, not FIPS-validated).

---

**Status:** This specification is **proposed** and not yet implemented. Implementation is tracked in issue #146 (crypto agility engine) and depends on slices S7 (suite 0x0002), S9 (FIPS backend), S11 (large-record transport), and S12 (hybrid signatures).
