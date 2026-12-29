# HW-9 — Level 4 YubiKey PIV attestation: design and implementation plan

**Card:** HW-9 (Level 4 Research: YubiKey PIV vs FIDO2 attestation, PC/SC crates, and Yubico Root CA spec)
**Status:** Design complete; HW-10..HW-14 unblocked.
**Decisions incorporated (Blitz):**
- **D-5:** default to Touch-only (pin policy = never, touch policy = always) for smooth
  UX, with an Admin Panel policy toggle to require **PIN once per session + Touch**
  (pin = once, touch = always) for high-security orgs/services.
- **D-6:** a physical YubiKey is on hand for real macOS and Windows E2E testing in HW-14.

---

## 0. Codebase discoveries that drive this design

Read at `5ff553cc` (origin/main, v0.44.0):

| Where | What exists today | Why it matters for HW-10..HW-14 |
|---|---|---|
| `proto/src/agent/hardware_key.rs` | `ZtlpKeyHandle` trait (64-byte fixed signature, 32-byte public key); `KeyAssurance` (`software`/`tpm`/`secure_enclave`/`yubikey`/`fido2`, `numeric_level()` maps yubikey→4); `AssuranceAttestation` v4 wire form (canonical payload + hex); `PresenceChallenge`/`PresenceCache`/`PresenceRetryHandler` (HTTP 428 loop, 300 s grace); `verify_p256_signature` (raw r‖s); `YubiKeyCommandRunner` seam | The trait is the integration point: HW-12 must implement `ZtlpKeyHandle` for a PC/SC-backed YubiKey handle. The 32-byte `public_key()` cannot carry a P-256 point — Level-4 evidence must travel out-of-band (0x09 extension, §5). |
| same file | `YubiKeyPivKeyHandle` is **command-backed only**: `detect_yubikey()` shells out to `ykman info`; `sign()` returns `Unavailable("…lands in HW-1 Phase 2")`; `sign_digest_cmd()` returns `Unavailable`. Signing is never real, never fabricated | HW-12 replaces the external-tool path with in-process PC/SC. Zero fake signatures / fail-closed contract must be preserved. |
| same file | `verify_attestation_signature` **rejects all `KeyAlgorithm::P256` attestations** at the signature layer unless the caller supplies the full SEC1 key via `verify_presence_attestation_with_p256_key` (Greptile PR #237 fix); `http_injector.rs` already passes `bundle.peer_p256_sec1` | A YubiKey PIV handle signs P-256. The gateway-side verification path already supports it via the NS-enrolled `presence_public_key`. HW-10/HW-12 must keep using that path, not the Ed25519 one. |
| `proto/src/agent/enroll.rs` | `build_enroll_packet_with_presence` appends trailing, length-prefixed extensions in strict order: signing key `<<32::16, ed25519::32>>` → assurance `<<len::16, str>>` → key_source `<<len::16, str>>` → presence key `<<65::16, 0x04, x::64>>`. `should_retry_enroll_without_signing_key` triggers on `0x08 0x06` and steps down progressively | HW-11 adds one MORE trailing extension after the presence key. Older NS must answer `0x08 0x06` so the agent can downgrade — the retry ladder already exists, it just gains a step. |
| `proto/src/enroll_crypto.rs` | 0x26 ENCRYPTED_ENROLL / 0x27 ENCRYPTED_ENROLL_RESPONSE wraps the byte-identical 0x07/0x08 body in ChaCha20-Poly1305 (X25519 ECDH against the NS's pinned Ed25519 registration key; AAD binds opcode + ephemeral key). Opcodes 0x26/0x27 are the newest allocated; 0x09/0x0A are taken by signed REGISTER / PEER_ENDPOINTS | The attestation extension rides inside the 0x26 envelope for free (plaintext is the exact 0x07 body). HW-11 must not touch the envelope; opcode space for a new "attestation upload" message must skip 0x09/0x0A/0x24/0x25/0x26/0x27. |
| `ns/lib/ztlp_ns/server.ex` | UDP only (`:gen_udp`), `max_packet_size` default **8192** (silent drop above); per-IP rate limit; 0x01 responses capped to `request_size × 8` amplification threshold; 0x26 handler decrypts → runs unchanged `Enrollment.process_enroll/1` → re-seals 0x08 as 0x27; silent-drop contract on auth failure | The 0x07 body itself is NOT size-capped for enrollment (only 0x01 reads are), and 8192 > worst-case attestation packet (§5.3). But real-world UDP MTU ~1200–1400 means an attestation-carrying ENROLL can fragment/drop on the wire → HW-11 adds an explicit size gate on the FINAL 0x26 packet (≤ 1200 B, under the IPv6 1232-byte floor) + TCP upload tier (§5.4). |
| `ns/lib/ztlp_ns/large_record_framing.ex` | Length-prefixed (u32 BE) TCP framing helper, 64 KiB cap, incremental decode — **exists but only used for large records, not enrollment** | Reuse its framing shape for the attestation-upload TCP path (§5.4) rather than inventing new framing. |
| `ns/lib/ztlp_ns/enrollment.ex` | `process_enroll/1` is an ordered binary-pattern ladder (HW-5 full format first, then B-4, signing-key-only, legacy, catch-all `<<0x08, 0x06>>`). KEY record stores `assurance`, `key_source`, `presence_public_key` (hex) only when hardware-assured and a valid SEC1 point | HW-11 inserts one new clause for the attestation extension. Storage: add `attestation_leaf`, `attestation_intermediate`, `attestation_verified`, `attestation_serial`, `attestation_touch_policy` to the KEY record data (CBOR map; additive, old readers ignore). |
| `ns/lib/ztlp_ns/attestation.ex` | `verify/2` returns `:hardware` only if `verify_chain_structure` passes — which today just checks each cert is signed by the next (no root pinning, no OID/policy checks). Comment: "Placeholder for future Yubico PIV attestation root verification" | HW-10 is exactly this: real chain verification with pinned roots + D-5 policy enforcement. |
| `ns/lib/ztlp_ns/x509.ex` | `verify_cert(cert_der, ca_cert_der)` signature checker; ZTLP private OID arc `1.3.6.1.4.1.59999` (`.1` assurance, `.2` key source, `.3` attestation-verified) already defined for client certs | HW-10 builds on `ZtlpNs.X509.verify_cert/2` + `:public_key`; the assurance OID extension is how a verified Level-4 KEY record should advertise itself to gateways. |
| `gateway/lib/ztlp_gateway/attestation.ex` | **The reference implementation already exists**: full X.509 chain verification with `:public_key`, bundled Yubico PIV Root CA (Serial 263751), leaf-not-CA check, critical-extension whitelist, validity window, issuer/subject chain matching, claimed-public-key binding, and extraction of OIDs `41482.3.3/.3.7/.3.8/.3.9` including the two-byte pin/touch DER decode (`<<2,1,pin,2,1,touch>>`). Note: it bundles ONLY the pre-5.7.4 root (263751) — the 2025 "Yubico Attestation Root 1" chain is not yet handled. | HW-10 should PORT this module's YubiKey path into the NS (or extract a shared module), not rewrite it, and extend it with the 2025 root + intermediate bundle (§2.2). |
| `proto/Cargo.toml` | `x509-parser 0.16` (via rcgen), `p256 0.14`, `ed25519-dalek 3`, `ciborium 0.2`, `serde` all present. No PC/SC crate yet | HW-12 adds `pcsc` (+ `pcsc-sys`) and can verify DER with the existing `x509-parser`; no new crypto deps. |
| `docs/admin-panel/BUILD_LOOP.md` | "Level 4 is displayed as 'hardware (unverified)' until attestation lands" | The Admin Panel toggle for D-5 lands behind that same display path. |

---

## 1. YubiKey PIV vs FIDO2/CTAP2 for ZTLP (non-browser desktop, macOS + Windows)

### 1.1 Why PIV is the primary path

| Dimension | PIV (slot 9c, P-256) | FIDO2/CTAP2 |
|---|---|---|
| Transport from a desktop daemon | PC/SC (`PCSC.framework` on macOS, `winscard.dll` on Windows) — OS-built-in, no browser needed | HID/CTAP also works from a daemon, but every non-browser stack (libfido2, `node-fido2`, etc.) adds a dependency; `webauthn-rs` in pure Rust is browser-shaped |
| Key model | Classic smart-card objects: generate P-256 key **in a slot**, touch/PIN policy per slot, attestation certificate per slot signed by the factory slot-f9 key | Resident/discoverable credentials or non-resident key handles; RP-id-scoped; attestation only at registration |
| Attestation | **Per-key X.509 certificate chain** (leaf + f9 intermediate + Yubico root) — exactly the evidence model ZTLP's NS/Gateway attestation modules already verify | FIDO attestation statement (packed/tpm/…) with a *different* trust model (metadata service, AAGUID) — no X.509 chain to the PIV root |
| Fit with existing code | `ZtlpKeyHandle::sign` returns raw 64-byte r‖s — PIV `GENERAL AUTHENTICATE`/`PSO` with ECDSA-P256-SHA256 returns exactly that after DER unwrap. `verify_p256_signature` + NS-enrolled `presence_public_key` already verify it | Would need a new `KeyAssurance::Fido2Hardware` verify path, CTAP2 framing, and RP-id policy — none of which exist |
| Cross-platform parity | Identical APDU sequence on macOS and Windows (YubiKey PIV applet is CCID/PCSC on both) | HID raw on Windows needs exclusive-access handling; on macOS works via the same PCSC only for the PIV applet, FIDO2 needs HID |
| Existing ZTLP vocabulary | `KeyAssurance::YubiKeyPiv` → numeric level **4**; `EnrollmentKeyBackend::YubiKeyPiv`; `key_source "yubikey"`; NS KEY record `presence_public_key` (SEC1 P-256) | `KeyAssurance::Fido2Hardware` exists but has no verifier, no wire path, no NS storage |

**Decision:** PIV slot 9c (retail signature slot), curve P-256 (secp256r1), is the primary
path. FIDO2 is out of scope for HW-10..HW-14; `KeyAssurance::Fido2Hardware` stays a
placeholder.

### 1.2 Slot choice

- **9c (PIV ATTESTATION-capable signature slot, "digital signature")** — the canonical
  place for a user signing key. Touch and PIN policies are set at generation and
  cannot be changed afterwards (YubiKey constraint), so policy compliance is checked
  from the attestation leaf (§2.3), exactly once, at enrollment.
- **9a (PIV Authentication)** is the alternative; we standardize on **9c** because it is
  the slot Yubico's own tooling/docs use for signing keys and because the admin panel
  and future PIV metadata features key off it. 9a remains available for an
  authentication-only variant later without protocol change (slot is carried in the
  attestation leaf subject: `"YubiKey PIV Attestation 9c"`).
- **f9** is the factory attestation key slot — read-only for us (we read its cert as
  the intermediate; we never write it).

### 1.3 User-presence semantics (why Touch-only default)

PIV signatures can require a physical touch (LED blinks) and/or PIN verification.
Per D-5:

- **Default policy:** `pin = never (0x01)`, `touch = always (0x02)`. One touch per
  signature; zero prompts on macOS/Windows; works for every user of the org.
- **High-security toggle (Admin Panel):** `pin = once (0x02)`, `touch = always (0x02)`.
  PIN entered once per PC/SC session (agent process lifetime), touch per signature.
  The agent must keep the PIN-verified session open (do NOT disconnect the card
  between signatures) — see HW-12's session rules.
- **Rejected policies:** `touch = never (0x01)` fails any org policy; `pin = always
  (0x03)` is not offered (PIN fatigue); `touch = cached (0x03)` (15 s cache) is
  **rejected for all ZTLP attestation policies** — cached-touch satisfies neither
  "one touch per signature" (default) nor the high-security "touch always"
  requirement.

The verifier enforces this from the leaf certificate extension (§2.3); the agent
enforces it at key-generation time and re-checks at every 428 presence mint.

---

## 2. YubiKey PIV attestation chain and exact OID verification

### 2.1 The chain

```
leaf slot certificate (slot 9c)
  subject: "YubiKey PIV Attestation 9c"   (generated on-device at key generation)
  issuer:  subject of the slot-f9 certificate
  signature: ECDSA-SHA256 (f9 key is ECDSA P-256 on 5-series)
      │
slot f9 certificate ("Yubico PIV Attestation" intermediate, factory-loaded)
  read from the device via GET CERTIFICATE (slot f9)
      │
Yubico root CA — TWO variants, disambiguated by firmware version (§2.2):
  a) "Yubico PIV Root CA Serial 263751" (RSA-2048, valid 2016-03-14 .. 2052-04-17)
     for firmware <= 5.7.3
  b) "Yubico Attestation Root 1" (issued 2024-12-01) for firmware >= 5.7.4,
     reached through Yubico's shared intermediate bundle
     (https://developers.yubico.com/PKI/yubico-intermediate.pem)
```

Evidence the agent collects at enrollment (HW-12/HW-13):

1. Generate (or adopt) the P-256 key in slot 9c with the org policy (§1.3).
2. `ATTEST` command → **leaf DER** (the slot-9c attestation certificate).
3. `GET CERTITIFICATE f9` → **intermediate DER** (the factory f9 cert).
4. Root(s) are **bundled in the NS** (never sent by the agent): root 263751 and
   Yubico Attestation Root 1 (+ the shared intermediate bundle), pinned by SHA-256
   fingerprint in NS config. The gateway module `gateway/lib/ztlp_gateway/attestation.ex`
   already bundles root 263751 as `@yubico_piv_root_ca_der` — HW-10 adds the 2025 root
   and the intermediate bundle beside it.

### 2.2 Root pinning by firmware version

The leaf's issuer CN and the firmware-version extension (`41482.3.3`) determine which
root applies. HW-10 verification order:

1. Try chain against root **263751** (pre-5.7.4 keys).
2. Try chain against root **Yubico Attestation Root 1** via the intermediate bundle
   (5.7.4+ keys).
3. Exactly one must succeed; a chain that verifies under neither is rejected.

Fingerprints to pin (record in NS config / boot script, verified against Yubico's
published `yubico-ca-certs.txt` at deploy time — do NOT hardcode from memory; the
fingerprint strings below are the verification *procedure*, the values come from the
pinned PEM files):

```
openssl x509 -in yubico-piv-ca-1.pem -noout -fingerprint -sha256   # root 263751
openssl x509 -in yubico-ca-1.pem    -noout -fingerprint -sha256   # Attestation Root 1
```

### 2.3 Exact OIDs to verify on the leaf (attestation statement)

All under Yubico's enterprise arc `1.3.6.1.4.1.41482.3`:

| OID | Name | Encoding | HW-10 check |
|---|---|---|---|
| `1.3.6.1.4.1.41482.3.3` | Firmware version | **Native:** 3 raw version bytes (major.minor.patch), rendered as `"5.7.2"` by the gateway decoder. **Compat:** DER `PrintableString` / `IA5String` wrappers (e.g. `"5.7.2"`). | Informational + root-selection input (§2.2). Reject firmware < 4.3 (no attestation feature). |
| `1.3.6.1.4.1.41482.3.7` | Serial number | **Native:** 4-byte big-endian integer (DER-wrapped or bare). **Compat:** DER `PrintableString` / `IA5String` wrapper (decimal string). | Record on the KEY record (`attestation_serial`). Must equal the serial the agent reported from `ykman info`/GET SERIAL at enrollment — mismatch = evidence swap. |
| `1.3.6.1.4.1.41482.3.8` | **Usage policy** (PIN policy byte + Touch policy byte) | OCTET STRING of 2 bytes: DER `SEQUENCE { INTEGER pin, INTEGER touch }` per Yubico (the gateway decoder accepts both the DER form `<<2,1,pin,2,1,touch>>` and the raw 2-byte form `<<pin,touch>>`) | **D-5 enforcement.** Pin values: `0x01` never, `0x02` once per session, `0x03` always. Touch values: `0x01` never, `0x02` always, `0x03` cached 15 s. |
| `1.3.6.1.4.1.41482.3.9` | Form factor | OCTET STRING 1 byte (`0x01` USB-A keychain … `0x05` NFC+USB-C) | Informational only (no policy). |

**D-5 policy acceptance table (HW-10):**

| Org policy (Admin Panel) | Required pin byte | Required touch byte | Accept |
|---|---|---|---|
| default (Touch-only) | `0x01` (never) | `0x02` (always) | pin=never ∧ touch=always |
| high-security (PIN once + Touch) | `0x02` (once) | `0x02` (always) | pin=once ∧ touch=always |

Everything else (`touch=0x01` never, `touch=0x03` cached, `pin=0x03` always, any other combination) →
`attestation_verified: false`, KEY record stays at its pre-attestation assurance
(never upgrade on failure).

**Re-evaluation on policy change:** when an organization toggles its Admin Panel
policy (e.g., default → high-security), the NS must re-evaluate all enrolled devices
against the new policy. Devices enrolled under the old policy (e.g., `pin=never`)
whose `attestation_pin_policy` / `attestation_touch_policy` do not satisfy the new
requirement are immediately marked `attestation_compliant: false` by the gateway
before granting any policy-dependent access, **without** requiring the device to
re-enroll. The server-owned `attestation_pin_policy` and `attestation_touch_policy`
fields (§5.5) are stored on the KEY record and compared against the current org policy
on every access-check, so the toggle takes effect for existing devices instantly.

Additional leaf checks (port from `gateway/lib/ztlp_gateway/attestation.ex`):

- Leaf must NOT be a CA (`BasicConstraints CA=false`).
- Every cert in validity window at verification time.
- Critical-extension whitelist (BasicConstraints, KeyUsage, SKI, AKI, the four Yubico
  OIDs); any other critical extension → reject (RFC 5280).
- Leaf `subjectPublicKeyInfo` must bind to the `presence_public_key` (65-byte SEC1
  uncompressed, `0x04 || X || Y`) the agent enrolled — this is the anti-swap binding.
- Chain signature verification via `ZtlpNs.X509.verify_cert/2` (leaf←intermediate,
  intermediate←root) or the gateway's richer `verify_chain_to_root`.

---

## 3. Rust PC/SC crate evaluation (zero external `ykman` dependency)

### 3.1 Candidates

| Crate | Version | Transport | Verdict |
|---|---|---|---|
| **`pcsc` / `pcsc-sys`** (bluetech/pcsc-rust) | 2.9.0 / 1.3.0 | Windows: built-in `winscard.dll` + Smart Card service; macOS: built-in `PCSC.framework`; Linux: `libpcsclite` | **Chosen.** Safe ergonomic wrapper over the exact system APIs the card requires; MIT; ~1.9M downloads; MSRV 1.56; no runtime deps beyond the OS PC/SC stack. |
| `yubikey` (Yubico/Arcieri) | 0.8.0 / 0.9.0-rc | Built on `pcsc` | Too high-level for our APDU-level policy work (we need raw `ATTEST`, `GET DATA`, policy TLVs); its `pcsc` dependency is the same one we pick. Reference only. |
| `yubirs` | 0.11.0 | `pcsc_sys` direct | Workspace crate with its own HAL trait; heavier than needed; young. |
| `proxcard-pcsc` / `nfctap-pcsc` | 0.2 / 0.3 | winscard/libpcsclite/PCSC.framework | NFC/tag-focused; wrong domain. |
| Roll own FFI to `winscard.dll`/`PCSC.framework` | — | — | Rejected: `pcsc-sys` already is that FFI, audited, and cross-target. |

**Choice: `pcsc = "2.9"` + `pcsc-sys = "1.3"`**, used directly for APDU framing.
All PIV operations HW-12 needs are raw APDUs against the PIV applet
(AID `A0 00 00 03 08`): `SELECT` (applet), `GET DATA` (certificates, objects),
`ATTEST` (0x87 per YubiKey PIV spec — generate attestation cert for a slot),
`GENERAL AUTHENTICATE` (0x87 is also the ISO INS for attest; the sign op is
`GENERAL AUTHENTICATE` INS `0x87`? — no: implement per YubiKey PIV manual:
INS `0x87` = ATTEST, signing is via `GENERAL AUTHENTICATE` INS `0x87`… **HW-12
pins the exact INS bytes from the YubiKey PIV manual during implementation and
covers them with recorded-APDU unit tests**; the plan intentionally does not
guess instruction bytes in prose).

### 3.2 Cross-compile notes

- `x86_64-pc-windows-gnu`: `pcsc-sys` links `winscard` — on the GNU target this
  resolves via the MinGW import library (`-lwinscard`); CI must add
  `rustup target add x86_64-pc-windows-gnu` and confirm the link step. No
  MSVC-specific build script logic in `pcsc-sys`, so GNU target is safe.
- `aarch64-apple-darwin`: `pcsc-sys` links the system `PCSC.framework`
  (`-framework PCSC`); universal/ARM Macs supported natively. Verify with
  `cargo build --target aarch64-apple-darwin` in CI before HW-14.
- Exact PIV instruction bytes (SELECT / GET DATA / ATTEST / GET CERTIFICATE /
  GENERAL AUTHENTICATE, plus the touch/PIN policy TLV layout) are pinned from the
  YubiKey PIV manual during HW-12 implementation and covered by recorded-APDU
  unit tests; this plan deliberately does not restate instruction bytes in prose.
- The `ZtlpKeyHandle` impl is `#[cfg]`-gated only at the *provisioning* seam
  (the APDU layer is platform-neutral); the trait stays cross-platform so Linux
  CI can run the pure-logic tests against a mock APDU runner (same pattern as
  the existing `YubiKeyCommandRunner` test seam).

### 3.3 cargo-audit / supply chain

- `pcsc` + `pcsc-sys` are pure FFI wrappers (no C compilation, no build.rs
  network fetches) — minimal audit surface. Add both to `cargo audit` runs in
  CI; pin exact versions in `Cargo.lock` (repo already commits the lockfile).
- No `unsafe` in our own code beyond the crate boundary; `#![deny(unsafe_code)]`
  stays on `ztlp-proto` (enroll_crypto.rs already carries it) — the PC/SC FFI is
  contained in `pcsc-sys`, our wrapper code is safe Rust.

### 3.4 Session rules (matters for D-5 pin=once)

- One PC/SC connection + `SCardBeginTransaction` held for the agent process
  lifetime when the high-security policy is active, so "PIN once per session"
  is genuinely once per session.
- Card removal mid-session → `HardwareKeyError::Unavailable`; the 428 presence
  loop degrades to "challenge unavailable" (never fabricates).
- `SCardEstablishContext` retry with backoff; never block the tunnel pump
  (the existing `try_lock` pattern in `presence_retry.rs` for the Secure Enclave
  handle is the template).

---

## 4. (Reserved — section numbering follows the card; transport is §5)

---

## 5. 0x09 encrypted-ENROLL wire-format extension for attestation evidence

### 5.1 Naming note

The card says "0x09 encrypted ENROLL". In the codebase, **0x09 is the signed
REGISTER opcode** (`ns/lib/ztlp_ns/server.ex` `process_query`), and the encrypted
enrollment exchange is **0x26 ENCRYPTED_ENROLL / 0x27 ENCRYPTED_ENROLL_RESPONSE**
wrapping the **0x07 ENROLL** body. This plan implements the attestation extension on
the **0x07 body inside the 0x26 envelope** (the only encrypted enrollment path that
exists); "0x09" in the card is read as "the encrypted-enrollment extension work".
If the intent was a new signed-REGISTER-adjacent message, the framing below still
applies unchanged — only the opcode changes, and 0x28+ is free.

### 5.2 Extension placement and format (append-only, zero breakage)

The 0x07 body is a flat sequence of trailing optional extensions, each
`<<len::16 BE, bytes>>`, matched by an ordered binary-pattern ladder in
`Enrollment.process_enroll/1`. The attestation evidence appends **after** the
HW-5 presence-key extension, in this order:

```
... existing tail: <<65::16, 0x04, sec1_x::binary-32, sec1_y::binary-32>>   (presence key)

NEW: attestation block, present only when the device has PIV evidence:

<<0xA7,                                   ; extension marker (unused opcode-space byte,
                                          ; chosen so no existing length-prefixed parse
                                          ; can misread it as a length: see note below)
  att_len::16,                            ; total bytes of the attestation block that follows
  CBOR(attestation_map)>>                 ; ciborium-encoded map (ciborium 0.2 already a dep)
```

`attestation_map` (CBOR, text keys — matches the KEY-record CBOR style):

```cbor
{
  "leaf_der":        b64/bytes,   ; slot-9c attestation certificate, DER
  "intermediate_der": bytes,      ; slot-f9 factory certificate, DER
  "key_source":      "yubikey",   ; redundant with the B-4 field; cross-check only
  "slot":            0x9c,
  "algorithm":       "p256",
  "pin_policy":      1 | 2,       ; as observed in leaf OID .3.8 (agent-side check)
  "touch_policy":    2,           ; only 0x02 (always) accepted; 0x03 (cached) rejected
  "firmware":        "5.7.x",     ; from OID .3.3
  "serial":          33554432,    ; from OID .3.7 (INTEGER)
}
```

**Why a marker byte (`0xA7`) before the length:** every existing trailing
extension is `<<len::16, ...>>` and the NS ladder matches exact sizes. A bare
CBOR blob would be indistinguishable from a future extension and a misparse would
consume the token validation path incorrectly. The marker byte makes the new
clause unambiguous and lets the ladder try it FIRST without disturbing the
older clauses. `0xA7` is not used anywhere in the 0x07/0x08/0x26/0x27 shapes
(verified against `enrollment.ex` clauses and `enroll_crypto.rs`).

**Why CBOR:** `ciborium` is already in `proto/Cargo.toml`, the NS speaks CBOR
natively (`ZtlpNs.Cbor`), and DER certs are just bytes inside it. No new
dependency on either side.

**Zero breakage rules:**

1. The extension is **optional**. Unattested enrollments (software keys,
   Secure Enclave, TPM, no YubiKey) send exactly today's bytes — the ladder's
   existing clauses match, nothing changes.
2. Old NS + new agent: the NS ladder's catch-all answers `<<0x08, 0x06>>`;
   `should_retry_enroll_without_signing_key` fires and the agent steps down
   (drop attestation → drop presence key → …). Enrollment still succeeds, just
   unattested. The retry ladder in `enroll.rs` gains one more step in the chain.
3. New NS + old agent: no marker byte ever arrives; behavior identical to today.
4. The 0x26 envelope is untouched — it wraps the body byte-identically.

### 5.3 Size math vs UDP MTU

Worst-case attestation block:

| Component | Typical | Worst |
|---|---|---|
| Leaf cert (P-256, slot 9c) | ~700 B | ~900 B (extensions + 4 Yubico OIDs) |
| f9 intermediate cert | ~640 B | ~900 B |
| CBOR map overhead + serial/firmware/strings | ~80 B | ~120 B |
| Marker + length | 3 B | 3 B |
| **Attestation block** | **~1.4 KB** | **~1.9 KB** |

Plus the existing 0x07 body (token ~200 B + pubkey/nodeid/name/addr ~100 B +
signing key 34 B + assurance/key_source ~40 B + presence key 67 B) ≈ 0.5 KB.

- **Total worst case ≈ 2.4 KB.** Under the NS `max_packet_size` (8192) and the
  0x07 path has no amplification cap (only 0x01 reads are capped at 8×).
- **But** on-path UDP MTU is ~1200–1400 bytes usable (1500 MTU minus
  headers/tunnels; VPN/PPPoE can be lower). A 2.4 KB single datagram fragments
  at IP level and is routinely dropped by firewalls/NATs that filter fragments —
  the enrollment would silently time out (the 10 s `recv_from` timeout in
  `enroll.rs`), which is exactly the class of bug the zero-touch tracker (ZT-01..10)
  exists to prevent.

### 5.4 Transport / framing plan (exact)

**Two-tier, decided by size:**

**Size gate applies to the FINAL packet** (the complete `0x26` envelope, not just
the `0x07` body): the 61-byte ChaCha20-Poly1305 envelope overhead (12-byte nonce
+ opcode/key headers + 16-byte tag + 32-byte ephemeral pubkey framing) means a
1200-byte `0x07` body becomes a 1261-byte UDP payload — exceeding the IPv6 minimum
reassembly size of 1232 bytes. The limit is therefore **≤ 1139 bytes total 0x07
body**, which keeps the final packet at ≤ 1200 bytes and safely under the 1232-byte
IPv6 MTU floor.

1. **Inline tier (≤ 1139 bytes total 0x07 body):** send the attestation block
   inline in the 0x07/0x26 ENROLL as specified in §5.2. This covers the common
   case where both DER certs are compact (typical 5-series leaves are ~700 B,
   f9 ~640 B → total ~1.4 KB *exceeds* 1139, so in practice most attested
   enrollments take tier 2 — the inline tier exists for future compact evidence
   and for LAN deployments with jumbo UDP).

2. **Upload tier (> 1139 bytes):** two-message exchange, reusing the existing
   length-prefixed framing shape from `ZtlpNs.LargeRecordFraming`:

   ```
   step 1: ENROLL (0x07 body, no attestation block, plus one extra trailing
           extension)  <<0xA7, 0x00, 0x00, 0x00, 0x10, upload_token::binary-16>>
           ; 0xA7 marker, att_len = 0 (empty inline block), then a 16-byte
           ; upload token = BLAKE2s("ztlp-enroll-attest" || node_id || nonce)
           ; the NS stores upload_token → pending-attestation slot keyed by it,
           ; TTL 120 s, and completes enrollment WITHOUT the attestation
           ; (KEY record written with assurance as today, attestation_verified
           ;  = false, attestation_pending = true).

   step 2: ATTESTATION_UPLOAD (new opcode 0x28 — next free after 0x27; 0x09/0x0A
           taken, 0x24/0x25 federation, 0x26/0x27 enroll):
           <<0x28, upload_token::binary-16, u32 BE total_len, CBOR block>>
           sent over **TCP** to the NS admin/attestation port (the NS already runs
           gen_tcp for metrics; a dedicated `attestation_port` config, default
           disabled, is added in HW-11). Framing = 4-byte length prefix + body,
           cap 64 KiB (LargeRecordFraming shape), authenticated by the upload
           token (single-use, 120 s TTL, bound to node_id + enrollment nonce) and
           encrypted in transit: the payload MUST be wrapped in the same
           Noise/TLS channel used for 0x26 enrollment, or encrypted with the NS
           public key (matching 0x26's envelope encryption), never sent as
           plaintext TCP.

   step 3: NS verifies (HW-10 verifier), writes attestation fields onto the
           KEY record, flips attestation_verified = true, and the agent's next
           hourly signed check-in refreshes the record (existing
           enrolled_refresh? path — no new protocol needed for propagation).
   ```

   **Why TCP for the upload:** the NS is a UDP GenServer with no TCP listener for
   queries; adding one listener dedicated to attestation upload (token-authenticated,
   64 KiB cap, 120 s TTL) is far cheaper than IP-fragmentation roulette, and the
   upload token means a TCP listener needs no PKI to be safe. QUIC is not an option
   for the NS today (QUIC lives on the gateway/relay path); if the NS ever grows a
   QUIC listener, the upload tier moves there unchanged (same token, same CBOR).

   **Recovery after a committed enrollment:** if step 1 succeeds but step 2
   (TCP upload) fails (port disabled, timeout, network), the agent **must not**
   retry the inline ENROLL — step 1 already committed the device name and the
   server's `reserve_device` refuses an existing name (`0x08 0x05`) even when the
   tunnel key matches. Instead:

   - When the TCP port is disabled (default today), retain the successfully
     enrolled `device-bound` record with `attestation_pending = true`.
   - The agent exposes an **authenticated, retryable attestation-attach path**
     (opcode `0x28`, bound to the tunnel key's enrolled identity and the existing
     `upload_token` or a server-minted replacement) that re-sends the CBOR
     attestation block **without re-running `0x07` ENROLL**.
   - Lost success replies after step 1 are handled by a pre-step liveness probe:
     if the agent detects the record exists (e.g., signed check-in returns
     `enrolled_refresh?`), it skips ENROLL and moves directly to step 2. On
     step 1 success, the agent MUST immediately persist the relay/gateway/
     NS-trust configuration returned in the enrollment response before
     attempting step 2 — this config is committed as soon as step 1 succeeds,
     so step 2's 0x28 retry only upgrades the attestation fields on the
     already-saved config (no re-run of enrollment or config-fetch via
     check-in needed).
   - Repeated step 2 failures print a loud warning (same UX contract as the
     relay-secret warnings in `enroll.rs`); enrollment NEVER fails because
     attestation transport failed — the honest-assurance rule (`effective_assurance`)
     already enforces this.

### 5.5 NS storage and propagation (HW-10/HW-11 boundary)

KEY record data gains (additive CBOR keys; old readers ignore unknown keys):

```
"attestation_leaf":        <DER bytes>
"attestation_intermediate": <DER bytes>
"attestation_verified":    true | false
"attestation_serial":      <integer from OID .3.7>
"attestation_touch_policy": <integer from OID .3.8 byte 2>
"attestation_pin_policy":  <integer from OID .3.8 byte 1>
"attestation_firmware":    <string from OID .3.3>
"attestation_pending":     true   (upload tier only, cleared on step 3)
```

**Server ownership of `attestation_*` fields:**

- **Registration path (`registration_auth.ex` / `server.ex`):** both the
  `scrub_enrollment_ref` scrubber (KEY record branch) and the registration
  handler must **discard all client-supplied `attestation_*` keys** on KEY
  registration. The scrubber currently preserves `assurance`, `key_source`,
  `enrollment_ref`, and `presence_public_key`; it must also delete any incoming
  `attestation_leaf`, `attestation_intermediate`, `attestation_verified`,
  `attestation_serial`, `attestation_pin_policy`, `attestation_touch_policy`,
  `attestation_firmware`, and `attestation_pending` from the registrant's payload.
  Only the NS's own verifier (HW-10) writes these fields after successful
  chain/policy verification.

- **Check-in preservation path (`server.ex` signed check-in /
  `registration_auth.scrub_enrollment_ref`):** when an enrolled device performs
  a signed check-in (`enrolled_refresh? = true`) with the same tunnel key,
  `scrub_enrollment_ref` currently carries forward only `enrollment_ref`,
  `assurance`, `key_source`, and (conditionally) `presence_public_key`. It must
  **also carry forward all eight `attestation_*` fields** from the existing
  record. Without this, the next hourly check-in after a successful upload
  (§5.4 step 3) would erase the verified attestation evidence and flip the
  device back to unattested. Add a test that uploads evidence, then refreshes
  the device, and asserts all §5.5 fields survive.

Gateways read these off the KEY record (they already read `assurance` /
`key_source` / `presence_public_key` from there) and can refuse a
`X-ZTLP-Presence-Attestation` upgrade for a device whose
`attestation_verified != true` when org policy demands it (Admin Panel toggle).

The gateway also compares the stored `attestation_pin_policy` and
`attestation_touch_policy` against the **current** org policy on every
access-check, so a toggle (e.g., default → high-security) immediately marks
previously-compliant devices noncompliant without requiring re-enrollment
(§2.3 re-evaluation rule).

---

## 6. Work breakdown: HW-10 .. HW-14

### HW-10 — NS verifier (`ns/lib/ztlp_ns/attestation.ex` + new `ns/lib/ztlp_ns/yubikey_piv.ex`)

**Files:**
- `ns/lib/ztlp_ns/yubikey_piv.ex` (new): port the YubiKey path from
  `gateway/lib/ztlp_gateway/attestation.ex` — chain parse (PEM bundle /
  `{leaf, intermediates}` / single DER), `:public_key` decode, validity window,
  leaf-not-CA, critical-extension whitelist, `verify_chain_to_root`, claimed-key
  binding, OID extraction (`41482.3.3/.3.7/.3.8/.3.9`) with the two-byte
  pin/touch DER decoder.
- `ns/lib/ztlp_ns/attestation.ex`: replace the placeholder `verify_yubikey_attestation/1`
  with a call into `YubiKeyPiv.verify/2`; add root pinning (263751 + Attestation
  Root 1 + intermediate bundle, fingerprints from NS config); add the D-5 policy
  table check (§2.3); return `attestation_verified` + parsed policy fields.
- `ns/lib/ztlp_ns/x509.ex`: no change expected (reuse `verify_cert/2`); if the
  gateway port needs richer chain matching, extend there.
- `ns/test/ztlp_ns/yubikey_piv_test.exs` (new), `ns/test/ztlp_ns/attestation_test.exs`.

**Acceptance criteria:**
- [ ] A real slot-9c leaf + f9 intermediate verifies to `:hardware` under BOTH
      root variants (fixture chains captured in HW-14, synthetic chains in CI).
- [ ] Chain that roots at an untrusted CA → `attestation_verified: false`.
- [ ] Leaf with `touch=0x01` → rejected under both org policies.
- [ ] Leaf with `touch=0x03` (cached) → rejected under both org policies.
- [ ] Default policy accepts `pin=0x01 ∧ touch=0x02`; high-security policy accepts
      only `pin=0x02 ∧ touch=0x02`; `pin=0x03` rejected everywhere.
- [ ] Leaf SPKI ≠ claimed `presence_public_key` → rejected (binding check).
- [ ] Expired leaf / leaf marked CA / unsupported critical extension → rejected.
- [ ] Serial from `.3.7` and firmware from `.3.3` surface in the result map.
- [ ] Native encoding tests: 3 raw bytes for firmware, 4 big-endian bytes for
      serial; compatibility wrapper tests: PrintableString/IA5String forms.
- [ ] `mix test` green; no new NS dependencies.

### HW-11 — 0x07/0x26 ENROLL wire format + upload tier

**Files:**
- `proto/src/agent/enroll.rs`: `build_enroll_packet_with_attestation(...)` adding
  the `0xA7` marker + CBOR block (§5.2); retry-ladder step for `0x08 0x06`
  (drop attestation, keep everything else); upload-tier client (opcode 0x28,
  token, TCP, 64 KiB cap) with the **attestation-attach recovery path**
  (§5.4: never re-send `0x07` after a committed step 1; retry step 2 only).
- `ns/lib/ztlp_ns/enrollment.ex`: new ladder clause for the `0xA7` extension
  (inline + empty-inline+upload-token variants); `attestation_pending` flow;
  KEY-record fields (§5.5); `normalize` the new fields into the allowed
  vocabulary; **strip all client-supplied `attestation_*` keys** from the
  parsed 0x07 body before storing.
- `ns/lib/ztlp_ns/server.ex`: opcode 0x28 routing to a small TCP acceptor
  (new `attestation_port` config, default off) reusing `LargeRecordFraming`
  encode/decode shape; single-use token store (TTL 120 s); **preserve
  `attestation_*` fields across signed check-ins** in the record-replacement
  path (extend `RegistrationAuth.scrub_enrollment_ref` or the check-in handler
  to carry forward the eight §5.5 fields when `enrolled_refresh? = true`).
- `ns/lib/ztlp_ns/registration_auth.ex`: extend `scrub_enrollment_ref/4` to
  **delete all `attestation_*` keys** from the registrant's payload (KEY branch)
  and **preserve the server-verified `attestation_*` fields** from the existing
  record when `enrolled_refresh? = true`.
- `proto/src/enroll_crypto.rs`: no change (envelope untouched) — add a test
  proving a 2.4 KB attested body seals/opens byte-identically.
- Cross-language test vectors: Rust builder ⇄ Elixir ladder clause (same pattern
  as the existing `enroll_crypto` vectors).

**Acceptance criteria:**
- [ ] Unattested enrollments produce byte-identical packets to today (golden test).
- [ ] Attested inline body ≤ 1139 B (final 0x26 packet, including 61-byte envelope)
      round-trips Rust→NS and back; 1140 B is rejected before sending.
- [ ] Upload tier: token minted, stored, single-use (second use rejected),
      120 s expiry, 64 KiB cap enforced, wrong-token rejected without oracle.
- [ ] Old NS (`0x08 0x06`) → agent steps down and still enrolls (integration
      test with a stub NS).
- [ ] KEY record after verified upload carries all §5.5 fields; after failed
      verification `attestation_verified: false` and assurance unchanged.
- [ ] **Signed check-in after verified upload preserves all §5.5 fields**
      (upload evidence → hourly refresh → `attestation_verified` still true).
- [ ] **Upload failure after committed step 1:** agent retries step 2 only
      (0x28 attestation-attach), never re-sends 0x07 ENROLL; record remains
      `device-bound` with `attestation_pending = true` until step 2 succeeds.
- [ ] **Lost success reply after step 1:** agent detects existing record via
      signed check-in and moves directly to step 2 without ENROLL.
- [ ] `cargo test -p ztlp-proto` + `mix test` green.

### HW-12 — Rust PC/SC driver (`proto/src/agent/yubikey_pcsc.rs` new)

**Files:**
- `proto/Cargo.toml`: add `pcsc = "2.9"`, `pcsc-sys = "1.3"` (locked).
- `proto/src/agent/yubikey_pcsc.rs` (new): context/reader/card lifecycle; PIV
  applet SELECT (AID `A0 00 00 03 08`); `GET DATA` for slot objects; `ATTEST`
  for the leaf; `GET CERTIFICATE f9` for the intermediate; `GENERAL AUTHENTICATE`
  signing returning raw 64-byte r‖s (DER-unwrap with the existing `p256` crate);
  PIN-verify session handling for the high-security policy; card-removal →
  `HardwareKeyError::Unavailable`.
- `proto/src/agent/hardware_key.rs`: implement `ZtlpKeyHandle` for
  `YubiKeyPivPcscHandle` (`algorithm() = P256`, `assurance() = YubiKeyPiv`,
  `key_id() = "yubikey-piv-<serial>"`, `requires_user_presence() = true`);
  keep `YubiKeyPivKeyHandle` (ykman path) as the fallback when PC/SC is absent;
  wire `SystemHardwareKeyProvisioner::YubiKeyPiv` to the PC/SC handle first.
- Test seam: a `PcscRunner` trait mirroring `YubiKeyCommandRunner` so CI runs
  recorded-APDU unit tests without hardware (same philosophy as the existing
  command-runner tests).

**Acceptance criteria:**
- [ ] `sign()` over a 32-byte digest produces a 64-byte r‖s that
      `verify_p256_signature` accepts against the slot's public key (recorded
      APDUs in CI; real device in HW-14).
- [ ] No fabricated signatures on any failure path (token absent, blocked,
      wrong PIN, removed mid-session) — every path returns `Err`.
- [ ] Attestation collection (`ATTEST` + `GET CERTIFICATE f9`) returns leaf +
      intermediate DER that HW-10's verifier accepts (fixture).
- [ ] Cross-compiles: `cargo build --target x86_64-pc-windows-gnu` and
      `--target aarch64-apple-darwin` succeed in CI.
- [ ] `cargo audit` clean with the new crates; `#![deny(unsafe_code)]` intact.
- [ ] 428 presence loop (`presence_retry.rs`) mints a P-256 attestation through
      the new handle and the gateway verifies it via
      `verify_presence_attestation_with_p256_key` against the enrolled
      `presence_public_key`.

### HW-13 — Desktop / macOS UX

**Files:**
- `desktop/` (Tauri): enrollment screen shows detected YubiKey (serial,
  firmware), policy choice (default Touch-only vs org high-security), and the
  attestation result ("Level 4 verified — YubiKey PIV slot 9c, serial N");
  428 prompt path surfaces touch-required state.
- Admin Panel (`admin/`): D-5 policy toggle (default / high-security) persisted
  per org; device list shows `attestation_verified` + serial + firmware;
  "hardware (unverified)" display (BUILD_LOOP.md) flips to "hardware (verified)"
  when the KEY record carries `attestation_verified: true`.
- `proto/src/bin/ztlp-cli.rs`: `ztlp setup` prints the attestation outcome line
  (verified / pending-upload / degraded) in the same style as the existing
  hardware-selection lines.

**Acceptance criteria:**
- [ ] Enrollment with a YubiKey shows serial + "Level 4" before the NS reply,
      and the verified badge after.
- [ ] High-security toggle changes the generation policy (pin=once) and the
      agent keeps the PIN session open across signatures.
- [ ] Unattested/degraded path is loud but never fatal (enrollment completes).
- [ ] No new browser dependency anywhere in the flow.

### HW-14 — Real YubiKey E2E (D-6: physical key on hand)

**Files:** `tests/e2e/` (or `interop/`) scenario scripts + recorded evidence
fixtures fed back into HW-10/HW-12 test corpora.

**Acceptance criteria:**
- [ ] macOS (Apple Silicon + Intel if available): generate slot-9c key,
      enroll, attestation verified, 428 presence flow works with touch,
      `ztlp status` shows Level 4.
- [ ] Windows (x86_64): same flow via `winscard.dll`, Smart Card service
      running; GNU-target build of the agent runs E2E.
- [ ] Both root variants exercised if two firmware generations are available
      (pre-5.7.4 and ≥5.7.4); otherwise the 263751 path is E2E-verified and the
      2025-root path is fixture-verified.
- [ ] Card removal mid-signature degrades cleanly (no panic, no fake signature,
      clear user message).
- [ ] Captured leaf + intermediate DER from the real key become committed test
      fixtures (public certificates only — never key material of any kind).
- [ ] Full regression: `cargo test --workspace`, `mix test` (ns, gateway),
      desktop build, and the zero-touch acceptance check still green.

---

## 7. Risks and open items

1. **Root CA drift:** Yubico updated the root in 2025 (Attestation Root 1). HW-10
   pins fingerprints at deploy time from Yubico's published files; add a CI job
   that re-fetches and diffs the pinned PEMs quarterly.
2. **UDP fragmentation:** mitigated by the §5.4 two-tier design; the inline tier
   is deliberately size-gated at 1139 B (final 0x26 packet ≤ 1200 B, safely under
   the IPv6 1232-byte MTU floor) so the common case never fragments.
3. **`pcsc` crate staleness:** last release ~2 years old but stable and tiny;
   the `PcscRunner` seam means a future swap (e.g. to `yubikey`/`yubirs`) is
   contained to one module.
4. **Slot-policy immutability:** PIN/touch policies cannot be changed after key
   generation — a key generated under the wrong org policy must be re-generated
   (HW-13 UX must say this before generation, not after).
5. **Card text "0x09":** resolved in §5.1 — implemented on the 0x07/0x26
   encrypted-enrollment path with a new 0x28 upload opcode; if the conductor
   meant a different message, only the opcode changes.
6. **FIDO2 deferred:** `KeyAssurance::Fido2Hardware` remains a placeholder; no
   CTAP2 code in this plan.