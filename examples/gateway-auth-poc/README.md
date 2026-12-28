# ZTLP Gateway-Auth PoC

The "dashboard access" proof for the ZTLP gateway-auth path: a tiny webpage
reachable **only** through a ZTLP tunnel. The gateway
(`ztlp listen --http-inject-headers`) rewrites **every** HTTP request on the
tunnel — keep-alive included — injecting signed `X-ZTLP-*` identity headers;
this page renders them and independently re-checks the HMAC-SHA256 signature,
the audience binding, and the timestamp freshness.

**HW-7 upgrade:** the page now also parses the `X-ZTLP-Assurance` header into
a 0–4 assurance level, renders a live **Post-Quantum Crypto Suite** badge from
the (optional, display-only) `X-ZTLP-Crypto-Suite` header, and serves four
**4-Level Assurance Gates** (`/level/1` … `/level/4`) — including an
HTTP 428 "presence required" challenge for Level 3 actions.

This directory is the **source of truth** for the PoC backend
(`ztlp-poc:latest` image). Before this, the deployed `/app/app.py` was
hot-patched into the running container with `docker cp`, so a container
recreate silently reverted it (open item #5 in
`~/ztlp-gateway-auth-next-steps.md`). Build from here instead.

## Headers the gateway injects

`proto/src/http_injector.rs::inject_headers` / `RequestInjector` stamp these
onto every request (one Noise handshake per tunnel; the bundle is resolved
once at the handshake and cached — NOT re-queried per request):

| Header | Value |
|---|---|
| `X-ZTLP-Authenticated` | `1` |
| `X-ZTLP-Admin-Email` | owner email — NS-resolved by the tunnel's authenticated Noise pubkey (falls back to the gateway's static `--admin-map` when no `--ns-server` is configured) |
| `X-ZTLP-Device-Name` | NS DEVICE record name (empty without `--ns-server` / enrollment) |
| `X-ZTLP-Zone` | ZTLP zone (same caveat) |
| `X-ZTLP-Group` | the `group:` policy rule that authorized this request (same caveat) |
| `X-ZTLP-Assurance` | hardware / software / unknown (same caveat; self-reported until attestation lands). Also accepts numeric/level aliases — see below |
| `X-ZTLP-Audience` | target service name — binds the signature to THIS service, so a signature minted for service A can't replay against service B |
| `X-ZTLP-Timestamp` | UTC timestamp — freshness-bounded (the page rejects signatures older than `ZTLP_MAX_TIMESTAMP_AGE`, default 30s) |
| `X-ZTLP-Signature` | HMAC-SHA256 over the sorted, lowercased `name:value` pairs of the eight signed fields, joined by `\n` (no trailing newline), keyed with `--header-hmac-secret` |

Optional, **display-only** (NOT part of the signed 8-field contract):

| Header | Value |
|---|---|
| `X-ZTLP-Crypto-Suite` | negotiated wire suite id, e.g. `0x0002` (X25519+ML-KEM-768 hybrid post-quantum) or `0x0001` (classic X25519). Rendered as a badge on the dashboard; absent → "Not reported by gateway" |

## Assurance levels (0–4)

`parse_assurance_level()` in `app.py` maps **both** the gateway's string
forms and numeric level forms to a level:

| Level | Badge | Accepted raw values |
|---|---|---|
| 4 | Level 4 — Attested Hardware | `4`, `hardware-attested`, `attested`, `level4`, `l4` |
| 3 | Level 3 — Hardware + User Presence | `3`, `hardware-presence`, `presence`, `level3`, `l3`; also `device-bound-presence` (claimed presence, unattested hardware; labelled as such) |
| 2 | Level 2 — Hardware Key | `2`, `hardware`, `hardware_key`, `yubikey`, `fido2`, `tpm`, `secure-enclave` (and `secure_enclave`), `level2`, `l2` |
| 1 | Level 1 — Software Key | `1`, `software`, `level1`, `l1` |
| 0 | Level 0 — Unknown / Unverified | anything else, `unknown`, `""` |

`hardware_key`, `yubikey`, and `fido2` are the canonical `KeyAssurance::as_wire_str`
values emitted by the gateway (see `proto/src/agent/hardware_key.rs`). They map to
the hardware tier (Level 2) — device type alone does not imply verified presence or
manufacturer attestation.

## The 4-Level Gates

| Endpoint | Gate | Pass condition | Below threshold |
|---|---|---|---|
| `GET /level/1` | General Access | verified + level ≥ 1 | 403 |
| `GET /level/2` | Admin Page | verified + level ≥ 2 (hardware key: Mac Secure Enclave / Windows TPM 2.0) | 403 |
| `GET /level/3` | Sensitive Action | verified + level ≥ 3 (Touch ID / Windows Hello / YubiKey tap) | **428 Precondition Required** + `X-ZTLP-Presence-Required: level=3; reason=presence_required` |
| `GET /level/4` | High-Assurance Vault | verified + level ≥ 4 (manufacturer-attested hardware key) | 403 |

**Security rule:** when `ZTLP_HEADER_HMAC_SECRET` is configured, every
`/level/{1..4}` request must present a **valid signature first**. A request
that spoofs `X-ZTLP-Assurance: 4` with a forged/missing/garbage signature is
rejected 403 — unverified headers never grant access, at any level.

**JSON mode:** `/` and `/level/{1..4}` answer with JSON (instead of HTML)
when the request carries `Accept: application/json` **or** `?format=json`,
so automated tests and CLI tools can inspect responses cleanly. JSON gate
responses carry `status` (`granted` / `denied` / `presence_required` /
`denied_signature_unverified`), the parsed `assurance` block, and — for 428
— a `presence_required` block listing the accepted methods
(`touchid`, `windows_hello`, `yubikey_tap`).

## Build & run

```bash
cd examples/gateway-auth-poc
docker build -t ztlp-poc .
docker run -d --name ztlp-poc -p 18080:8080 \
  -e ZTLP_HEADER_HMAC_SECRET=<gateway --header-hmac-secret> \
  -e ZTLP_EXPECTED_AUDIENCE=web \
  ztlp-poc
```

Or via compose (fill in the real HMAC secret first):

```bash
docker compose -f examples/gateway-auth-poc/docker-compose.yml up -d --build
```

The two `ZTLP_*` env vars must match the gateway's launch args exactly, or
every request is rejected with 401/403 (by design).

## Verifying end-to-end (from a ZTLP-enrolled client)

```bash
# 1. Trigger the VIP (lazy bind on first DNS query)
nslookup web.demo.spongebob.ztlp 127.0.0.53 | findstr 100

# 2. curl through the tunnel
curl.exe -s -m 20 -o body.html -w "HTTP %{http_code} t=%{time_total}s" \
  "http://web.demo.spongebob.ztlp/"
```

Expect `HTTP 200`, and in `body.html`:
- `GATEWAY-AUTHENTICATED` (not `NOT VERIFIED`)
- `✓ signature VALID` with `age=` well under the 30s max
- an **Assurance Level** badge (e.g. `Level 2 — Hardware Key`) and a
  **Post-Quantum Crypto Suite** badge (`0x0002 (X25519+ML-KEM-768 Hybrid PQ)`
  when the tunnel negotiated the hybrid suite, `0x0001 (Classic X25519)` for
  classic, or "Not reported by gateway")

Two sequential keep-alive requests 3s apart get independently fresh
`X-ZTLP-Timestamp` + `X-ZTLP-Signature` (two requests <1s apart share a
timestamp — 1s resolution, not a bug).

## Automated verification (no tunnel, no container)

`verify_direct.py` is self-contained: it starts `app.py` in-process on a free
loopback port with the HMAC secret + audience configured, forges header sets,
and checks every response over raw sockets:

```bash
python3 verify_direct.py   # exits 0 only when every check passes
```

It covers:

1. **Signature contract (backwards compat)** — valid-fresh 200,
   cross-audience rejected, stale-timestamp rejected, forged-secret rejected,
   plus the JSON mirror and the unknown-path fallback.
2. **4-Level gates** — for each assurance level (`software` → L1,
   `hardware` → L2, `hardware-presence` → L3, `hardware-attested` → L4) the
   full `/level/1..4` matrix: L1 gets 200/403/428/403, L2 gets 200/200/428/403,
   L3 gets 200/200/200/403, L4 gets 200/200/200/200. Numeric/alias forms
   (`4`, `l3`, `tpm`, `secure_enclave`, …) map to the same levels; empty /
   `unknown` / garbage assurance is denied even with a valid signature.
3. **Spoof rejection** — a request claiming `X-ZTLP-Assurance: 4` with a
   forged secret, a missing signature, or a garbage signature is 403 on all
   four gates (HTML + JSON).
4. **PQC badge** — `X-ZTLP-Crypto-Suite: 0x0002` renders the Hybrid PQ
   ML-KEM-768 badge on `/` (HTML + JSON); `0x0001` renders Classic X25519;
   absence renders "Not reported by gateway"; and because the suite header is
   NOT signed, adding it never breaks the 8-field HMAC verification.
5. **Presence challenge shape** — `/level/3` below Level 3 returns
   `HTTP 428` + `X-ZTLP-Presence-Required: level=3; reason=presence_required`
   with Touch ID / Windows Hello / YubiKey guidance in the body (and a
   structured `presence_required` block in JSON mode).

## Manual testing of the 4 levels + PQC badge

With the PoC running (any of the run modes above), forge a signed request
with the level you want to test (the HMAC secret must match the server's):

```bash
SECRET=<your 64-hex secret>
TS=$(date -u +%Y-%m-%dT%H:%M:%SZ)

# Canonical form = the eight signed fields, sorted lowercased "name:value"
# lines joined by \n (no trailing newline). Every field the server signs must
# appear here with the SAME value you send in the request headers; an omitted
# header contributes its empty value. Keep this in sync with the curl below.
CANON=$(printf '%s\n' \
  'x-ztlp-admin-email:demo-user@example.ztlp' \
  'x-ztlp-assurance:hardware' \
  'x-ztlp-audience:web' \
  'x-ztlp-authenticated:1' \
  'x-ztlp-device-name:poc-test-device' \
  'x-ztlp-group:poc-group' \
  "x-ztlp-timestamp:$TS" \
  'x-ztlp-zone:poc-zone' | sort)

# SIG = only the hexadecimal digest (openssl's -hex prints "<stdin>= HMAC...";
# cut it down to the bare digest).
SIG=$(printf '%s' "$CANON" | openssl dgst -sha256 -hmac "$SECRET" -hex | awk '{print $NF}')

curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:18080/level/2 \
  -H "X-ZTLP-Authenticated: 1" \
  -H "X-ZTLP-Admin-Email: demo-user@example.ztlp" \
  -H "X-ZTLP-Device-Name: poc-test-device" \
  -H "X-ZTLP-Zone: poc-zone" \
  -H "X-ZTLP-Group: poc-group" \
  -H "X-ZTLP-Assurance: hardware" \
  -H "X-ZTLP-Audience: web" \
  -H "X-ZTLP-Timestamp: $TS" \
  -H "X-ZTLP-Signature: $SIG"
```

All eight header values above must match the canonical `CANON` block exactly
(case-insensitively; the server lowercases the names). Change a value in one
place and change it in the other, or the HMAC will not match.

…or simply use `verify_direct.py`, which does all of this for you and prints
a PASS/FAIL line per check. To see the PQC badge, add
`-H "X-ZTLP-Crypto-Suite: 0x0002"` to any `/` request (it is not signed).

## Verification scenarios (direct, no tunnel)

Against the running container (bypassing the tunnel, forging headers):

1. **Valid + fresh** — correct HMAC, correct audience, current timestamp → 200
2. **Cross-audience replay** — valid signature for a different `X-ZTLP-Audience` → reject
3. **Stale replay** — valid signature, old timestamp → reject
4. **Forged secret** — wrong HMAC key → reject
5. **Assurance gates** — see the 4-Level Gates table above; every gate
   requires a valid signature first when an HMAC secret is configured
6. **PQC badge** — `X-ZTLP-Crypto-Suite` present → badge; absent →
   "Not reported by gateway"

## Notes

- Stdlib-only Python (no pip deps).
- The signature is **not** a bearer token: it's a per-request freshness
  marker bound to one service. Treat it as a demo/PoC primitive until
  per-service secrets / attestation land (see
  `~/ztlp-gateway-auth-next-steps.md` items 1–3, 7).
- `X-ZTLP-Crypto-Suite` is deliberately **not** in `SIGNED_FIELDS`: the
  gateway's 8-field HMAC contract stays byte-identical, and the suite badge
  is display-only.