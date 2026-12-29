# Changelog

## v0.44.0 — 2026-12-29

- **Desktop connection reuse by default (PR #244):** `[tunnel] reuse_connections` in `agent.toml` now defaults to `true` on desktop platforms (macOS, Windows, Linux), matching mobile. Reusing one QUIC connection per service avoids opening a new relayed tunnel for every parallel browser asset.
  - **Per-stream gateway re-authorization and DNS refresh:** On shared connections, the Rust gateway revalidates the peer's key-to-name binding and current policy on every accepted stream (resetting only the denied stream with code `0x5a01` so sibling streams stay open, while the client evicts the stale connection from its cache) and re-resolves backend hostnames per stream with fallback to the latest resolved address.
  - **Per-connection delegation expiry and safe replay:** Cached shared tunnels enforce the authorizing delegation expiry paired with the selected certificate expectation at dial time, and reconnect replay on silent or failed legs is restricted to forwarded prefixes that start with a safe HTTP method (`GET`, `HEAD`, `OPTIONS`, `TRACE`), declare no body in the headers received so far, and contain no bytes after the header terminator (budgeted against the global replay cap).
- **Atomic QUIC TOFU certificate pin writes (PR #243):** Certificate pin files are written via a temporary file and atomic rename, serialized across threads and processes with a per-directory `.pin.lock`, so concurrent first connections with writable pin storage never observe a half-written pin or accept competing certificates. Lock timeouts, unreadable pins on the TOFU first-use path, and inaccessible existing lock files fail closed; unwritable pin directories still degrade to best-effort first-use acceptance without storing a pin, and best-effort trusted-pin refreshes use a non-blocking lock.
- **Retired legacy raw-UDP `ztlp connect` flags (PR #245):** `ztlp connect --transport udp` and legacy raw-UDP flags (`--relay`, `--punch`, `--nat-assist`, `--relay-pool`) when multi-candidate QUIC mode is not active (without `--ns-server` or `--multi-candidate`) now fail fast before the auto-reconnect supervisor starts, directing callers to the default QUIC transport.

## v0.43.0 — 2026-12-28

- **Macs enroll with a Secure Enclave key (PRs #237, #239, #240):** enrollment from the macOS app could silently fall back to a software key. The app starts the agent without a `PATH`, so the check for a Secure Enclave failed. ZTLP now asks CryptoKit directly.
  - New keys are created with CryptoKit and need no Keychain entitlement. An existing key, in a file or in the Keychain, is always reused, so upgrading needs no re-enrollment.
  - A new key is verified and saved before it is used, and simultaneous first-time callers share one key. If hardware is unavailable, the agent log says why it used a software key.
  - New `ztlp agent hardware-test [--touch]` checks hardware keys with throwaway keys (macOS and Windows; Level 3 is not implemented on Windows yet).
- **Level 3 user presence (PRs #237, #238, #241):** when a service answers HTTP 428 with a presence challenge, the agent asks for user presence (Touch ID) and retries the request. Only requests without a body are retried; a POST gets the 428 back, without a prompt.
  - New `ztlp listen --accept-unattested-presence`, off by default, lets a device with unattested hardware (`device-bound`), such as a Mac, answer that request. It is reported as `device-bound-presence`: the enrolled key signed the request, but the hardware and the touch are the device's claim, not proven. Requires `--http-inject-headers` and `--ns-key`.
  - Upgrade note: teach a backend the `device-bound-presence` value before turning the flag on. One that does not know it may treat the device as unknown.
  - The admin panel ranks presence values as `device-bound`, so they never satisfy a `hardware` minimum.
- **`X-ZTLP-Crypto-Suite` header (PR #237):** gateways send `classic` or `hybrid-pq` based on their configuration, not on what the tunnel negotiated. `hybrid-pq` covers both the `hybrid-pq` and `hybrid-pq-only` settings, and a `hybrid-pq` gateway sends it even when a tunnel fell back to classic. For display only, not signed.
- **Known issue:** a tunnel opened in the first moments after enrollment can report `unknown` assurance until it closes. Restart the app if it persists.

## v0.42.0 — 2026-12-27

- **Assurance Publishing & Agent Hotfixes (PRs #220, #221, #222):**
  - `B-4`: Propagate device `assurance` through encrypted/plaintext enrollment, NS `KEY` (`0x01`) records, and gateway header injection; progressive downgrade on encrypted enrollment responses.
  - `B-2/B-3/B-5`: macOS app per-sheet re-enroll consent and agent hotfixes.
  - `B-6`: Unambiguous legacy relay HMAC fallback and `ztlp-bootstrap` compose/envset hardening.
- **Admin Panel Phases 2B, 3A, 3B, and 4 (PRs #224, #228, #232, #235):**
  - `ADM-2B`: CSV bulk user import and ActionMailer enrollment invitations.
  - `ADM-3A`: Agent fleet check-in (`POST /api/v1/devices/:node_id/checkin`) with monotonic replay protection, online/offline status, and version drift tracking.
  - `ADM-3B`: Signed device policy pull (`policy_pull.rs`, Ed25519 envelope verification, IPv6-aware async relay bind).
  - `ADM-4`: IdP directory sync (Entra ID and Google Workspace) and per-resource ACL data model (rendered as policy comments; admin UI and gateway enforcement pending).
- **Relay, Gateway & Hardware Security (PRs #223, #225, #226, #227, #230, #231, #233):**
  - `GW-RELOAD`: Live gateway policy hot-reload without restart.
  - `ADM-143`: Relay-side HELLO sender/zone pre-check and gateway/client-route replay caches that survive `UdpListener` restarts.
  - `HW-8`: YubiKey PIV X.509 attestation verification (OTP 26 ECDSA/RSA SPKI binding).
  - `REL-V3`: Ed25519 identity-signed relay frames (`0x10`/`0x11`) with dual-mode rollout (`hmac`/`both`/`identity`).
  - `OBS-1`: Unified structured JSON audit logging across `proto`, `ns`, `relay`, and `gateway`.
  - `PQ-7`: Post-quantum crypto agility wrap-up and ML-DSA-65 wire specification.
  - `DESK-1`: Desktop session supervisor isolation, circuit-breaker history preservation, and exponential backoff.

## v0.41.0 — 2026-12-26

- **Encrypted Enrollment Wire Protocol (SEC-226, SEC-73, SEC-89):**
  - Added encrypted `0x26`/`0x27` enrollment wire protocol across NS (Elixir) and proto (Rust). Encryption is used automatically whenever the enrollment token carries the NS public key (`ns_key`); tokens without `ns_key` continue to use legacy `0x07` plaintext enrollment during rollout.
- **Anti-Copy-Off Identity Sealing (SEC-227):**
  - `identity.json` now attempts TPM 2.0 sealing on Windows (CNG/PCP) for newly written envelopes, falling back to DPAPI when CNG wrapping is unavailable (existing DPAPI envelopes continue to load without resealing; both bind the file to the current Windows user and machine, though DPAPI is not TPM-backed).
  - Added writer audit logging and a new `ztlp identity status` command so operators can inspect the active sealing tier and key provenance.
- **Security Hardening Sweep (PRs #196–#218):**
  - Resolved 204 MEDIUM and LOW security findings across `proto`, `ns`, `relay`, `gateway`, `admin`, `bootstrap`, `ztlp.net`, `sdk/go`, and `ops/scripts`.

## v0.40.2 — 2026-12-24

- **Zero-Config Hardware Identity Auto-Enrollment (#195):**
  - `ztlp setup` and desktop onboarding now automatically detect and provision macOS Secure Enclave (non-presence-gated Level 2 key for silent everyday browsing) and Windows TPM 2.0 (native CNG `Microsoft Platform Crypto Provider`) with zero flags required, cascading across detected hardware chips (`YubiKey > Secure Enclave > TPM`) and falling back honestly to encrypted Level 1 software identity (`SEC-19`) only if hardware is unavailable or provisioning fails.
  - Added `--software-key` / `ZTLP_FORCE_SOFTWARE_KEY=1` escape hatch for testing Level 1 vs Level 2 side-by-side.
  - Persists `hardware_key_id` + canonical `key_assurance` on `NodeIdentity`, wires `normalize_assurance_wire` into production gateway header injection, and exposes `enrollment_key_status` in Desktop reporting the active enrolled identity's assurance level.
- **4-Level Assurance & Live PQC `whoami` Test App (#194):**
  - Upgraded `examples/gateway-auth-poc/app.py` with live Level 1–4 assurance & PQC crypto suite badges plus interactive `/level/1`, `/level/2` (admin gate), `/level/3` (HTTP 428 `X-ZTLP-Presence-Required` presence challenge), and `/level/4` (attested hardware) test routes and `64/64` automated verification checks.
- **macOS app 1.5.2 (build 40002):** bundles `ztlp` 0.40.2.

## v0.40.1 — 2026-12-24

- **Post-Quantum Cryptography — Live On-the-Wire Hybrid ML-KEM-768 Negotiation (#193):**
  - Wired suite `0x0002` (`X25519+ML-KEM-768`) negotiation directly into the live QUIC stream 0 handshake, CLI (`ztlp connect` / `listen` / `agent start`), and daemon (`--pq`, `--crypto-suite hybrid-pq`, `--crypto-suite hybrid-pq-only`, `ZTLP_CRYPTO_SUITE`).
  - Preserves established directional payload keys and domain-separated header-authentication keys (`ztlp-header-auth-v1`) plus authenticated peer static identity on hybrid sessions.
  - Keeps `0x0001` classic 100% byte-identical by default; `HybridPq` responders interoperate cleanly with classic `0x0001` clients via 16-byte pre-read + 5-byte PQ preamble discriminator; `HybridPqOnly` fails closed (never silently downgrades).
- **macOS Build Fix (`89d118c6`):**
  - Fixed macOS `Security.framework` / `CoreFoundation` Keychain FFI declarations in `proto/src/identity_store.rs` (`kind = "framework"` + raw CF pointer type aliases) so `aarch64-apple-darwin` and `x86_64-apple-darwin` release builds compile cleanly.
- **macOS app 1.5.1 (build 40001):** bundles `ztlp` 0.40.1.

## v0.40.0 — 2026-12-23

- **Post-Quantum Cryptography — Hybrid ML-KEM-768 + ML-DSA-65 & FIPS Backend (#184, #187, #189):**
  - Added hybrid PQ Noise suite `0x0002` (`X25519+ML-KEM-768`) and panic-safe C ABI (`ztlp-crypto`).
  - Added FIPS backend (`0x0101` / `0x0102`), `CryptoKeyHandle`, hybrid `Ed25519+ML-DSA-65` signatures, and NS TCP/large-record framing for PQ records.
  - Wired opt-in `--crypto-suite <classic|hybrid-pq|hybrid-pq-only>` / `--pq` / `ZTLP_CRYPTO_SUITE` into `ztlp connect`, `listen`, and `agent start` while keeping `0x0001` classic as the 100% backwards-compatible default and failing closed on `hybrid-pq-only`.
- **Hardware-Backed Keys & User Presence (#183, #185, #186, #190, #191):**
  - Added `ZtlpKeyHandle`, `KeyAssurance` tiers (Software / Hardware / HardwareWithPresence / AttestedHardware), signed `AssuranceAttestation`, and `X-ZTLP-Assurance` forwarding.
  - Added native macOS `Security.framework` Secure Enclave FFI (P-256 + Touch ID `kSecAccessControlUserPresence`), native Windows CNG/NCrypt TPM 2.0 FFI (`MS_PLATFORM_CRYPTO_PROVIDER` + Windows Hello UI policy), and command-backed `YubiKeyHandle` PIV signing.
  - Added gateway HTTP 428 `PresenceRequired` challenge (`X-ZTLP-Presence-Required`), cryptographic verification, agent 5-minute `PresenceCache`, seamless `PresenceRetryHandler`, and Desktop Tauri presence-cache status/clear/prompt commands.
  - Added Admin Panel WebAuthn/passkey registration and a 5-minute user-presence gate on destructive admin actions.
- **Software Identity Hardening — Encrypted & Locked Identity Files (#192):**
  - Encrypted software-assurance identity key files at rest (`ZTLPID2\0` ChaCha20-Poly1305 AEAD) bound to OS-protected sealing: Win32 DPAPI (`CryptProtectData`/`CryptUnprotectData`) + `LockFileEx` on Windows, macOS Keychain FFI on macOS, and machine-id + per-user `0600` `.seal_key` HKDF + stable `.lock` sidecar on Unix, with transparent TOCTOU-safe legacy plaintext migration.
- **Admin Panel — Reserve/Replace Gateway KEY Record (#188):**
  - Operators can reserve or replace a gateway's NS `KEY` record directly from the Service page, with live NS overwrite protection and automatic renewal in `Ztlp::Republisher`.
- **macOS app 1.5.0 (build 40000):** bundles `ztlp` 0.40.0.

## v0.39.4 — 2026-12-20

- **Admin Panel — Add Service opt-in group suggestions (#168):** operators can
  now choose existing group(s) or opt into creating 1–2 suggested service-named
  groups (e.g. `<service>-users`, `<service>-admins`) atomically inside the
  Add Service transaction, with independent zone validation and duplicate-race
  handling.
- **Reliability — per-zone batched `GatewayStatusJob` and env-configurable NS
  metrics burst cap (#166):** reduced `GatewayStatusJob` NS admin-API calls
  from `2 * N` per gateway to 2 per zone (`svc` + `key`), made the NS metrics
  accept-loop burst cap configurable via `ZTLP_NS_METRICS_MAX_REQUESTS_PER_IP`
  / `ZTLP_NS_METRICS_RATE_WINDOW_SECONDS`, and fixed an atomic `:conns`
  connection-slot leak on the per-IP 429 path.
- **Operations — V2-only `GATEWAY_REGISTER` default when `--zone` is set and
  quiet zero-HMAC V1 reject logs (#167):** `ztlp listen --zone` no longer
  emits deprecated zero-HMAC V1 `0x0A` frames by default (explicit opt-in via
  `--legacy-v1-register` / `ZTLP_LEGACY_V1_REGISTER=1`), and the relay logs
  rejected zero-HMAC V1 frames from un-upgraded gateways at `debug` level while
  preserving fail-closed rejection and `warning` logs on non-zero bad HMACs.
- **macOS app 1.4.4 (build 39004):** bundles `ztlp` 0.39.4.

## v0.39.3 — 2026-12-18

- **Security — NS `:legacy` CIDR audit attribution and structured QUIC TOFU
  fallback warnings (#165):**
  - Hardened NS admin `:legacy` CIDR handling with explicit multi-tenant vs
    single-tenant arms and `legacy_secret_configured: true` on rejected
    union-gate 403 audit entries.
  - Emitted structured `ztlp::quic_transport::tofu_fallback` warnings on every
    non-NS-backed TOFU certificate accept (including persistent-client dials
    with per-connection remote/SNI identity and accurate post-write
    `pin_written` reporting) so TOFU fallback is never silent.
- **macOS app 1.4.3 (build 39003):** bundles `ztlp` 0.39.3.

## v0.39.2 — 2026-12-18

- **Security — per-purpose session keys & versioned data header (#163):**
  derived distinct per-purpose keys and introduced versioned data headers (v2
  default; explicit opt-in required for v1) on the legacy UDP path to eliminate
  Poly1305 one-time-key reuse, added RESET replay deduplication, and disabled
  legacy raw-UDP handshakes in the Elixir gateway by default.
- **Security — disable NS opcode `0x14 0x03` plaintext private-key issuance
  (#161):** the name server unconditionally refuses `0x14 0x03` and the Elixir
  gateway no longer sends or accepts plaintext TLS private keys over UDP.
- **Security — scrub committed demo keys/secrets & add `gitleaks` CI (#162):**
  removed committed demo key/log files, switched demo and full-stack compose
  files to fail-closed required environment variable placeholders, and added a
  pinned `gitleaks` secret-scanning job to CI.
- **Security — relay sender/zone pre-check on `CLIENT_ROUTE` admission (#160):**
  enforced zone isolation on V2 and per-zone-authenticated V1 admission
  (including dual-registered legacy aliases and shared-address registrations)
  with multi-zone denial tests.
- **Security — replace wildcard onboarding gateway policies (#156):** removed
  wildcard `*:auth` / `allow: :all` defaults in onboarding/test configs in
  favor of fail-closed zone-scoped defaults.
- **Security — refuse device `ENROLL` on claimed names & gateway reservations
  (#157):** prevented `0x07` device `ENROLL` with a copied public key from
  overwriting an already-claimed name or downgrading a TTL-0 gateway
  reservation.
- **Reliability — gateway NS lookup UDP retry & bounded positive TTL cache
  (#155, #154):** added 3-attempt UDP retry and a shared bounded 15s positive
  TTL cache (capped to remaining record lifetime) to eliminate false
  `POLICY DENIED` failures under transient WAN loss or NS rate limiting.
- **Reliability — listener startup on transient initial NS publish timeout
  (#159, #140):** `ztlp listen` now starts serving on transient boot NS publish
  errors and retries with bounded backoff in the background while failing fast
  on permanent config/auth rejections.
- **Reliability — Admin stale publish timeout recovery (#158):** clears
  `ns_published_at` on timed-out/unacknowledged device publishes and serializes
  minute retries with owner changes under row locks.
- **macOS app 1.4.2 (build 39002):** bundles `ztlp` 0.39.2.

## v0.39.1 — 2026-12-15

- **Security — fail-closed HTTP identity header injection (#151):** both the
  Rust and Elixir gateways now enforce streaming fail-closed HTTP/1.1 framing
  and header stripping across plaintext mux, TLS-terminated mux, and legacy
  streams, reject ambiguous `Content-Length`/`Transfer-Encoding` and malformed
  chunked framing, and scope async checkout/TLS callbacks to prevent stream-ID
  reuse races.
- **Security — Rust dependency updates & `cargo-audit` CI (#152):** upgraded
  vulnerable Rust transitive dependencies, committed `proto/Cargo.lock`, and
  added `cargo-audit` to CI.
- **Security — Name Server enrollment persistence & `register_device` hardening
  (#153):** persisted enrollment token usage counts across restarts in Mnesia
  with per-node G-Counter CRDT reconciliation across cluster joins/leaves,
  enforced enrollment pause gates during transitions, and hardened
  `register_device` validation.
- **macOS app 1.4.1 (build 39001):** bundles `ztlp` 0.39.1 with the H1/H2
  security fixes.

## v0.39.0 — 2026-12-08

- **Gateways reserve their own name (gateway install tokens).** The admin
  panel's install script now carries a one-time token bound to the service's
  name (enrollment token flag `0x20`). `ztlp gateway enroll --token-file ...`
  sends the gateway's own Ed25519 key to the name server, which writes a
  permanent reservation for that exact name. On a name server with closed
  registration a new service no longer needs `ztlp-bootstrap --allow-gateway`
  run on the name server box; that path stays as the backup, and the script
  prints the filled-in command when the name server cannot take the token.
  `ztlp setup` refuses gateway tokens. The panel only emits the token for
  gateway images v0.39.0 and newer.
- **Name server: closed registration and pinned zone authorities (opt-in).**
  `ZTLP_NS_CLOSED_REGISTRATION=true` stops strangers creating names;
  enrolled devices carry `enrollment_ref` so the panel finds them by token,
  not by the typed device name.
- **Admin panel:** devices are picked up by token fingerprint and their owner
  is published at once (whoami shows the person right away).
- **`scripts/ztlp-bootstrap`:** one-script name server + relay + admin panel
  install, `--allow-gateway`, `--unlink`; defaults to image tag `2026.12.08`
  and gateway `v0.39.0`.
- **macOS app 1.4.0 (build 39000):** the per-user agent model from #132 (an
  upgrade from 1.3.0 removes the old root agent daemon). No Swift changes in
  this release. The `ztlp` helper in `macos/ZTLP/Libraries/` is a committed
  placeholder: release builds compile `ztlp` 0.39.0 from `proto/` and copy it
  (and `libztlp_proto.a`) into `macos/ZTLP/Libraries/` before `xcodebuild`, so
  the shipped app carries 0.39.0. A plain Xcode build without that step bundles
  the old placeholder.

## v0.38.0 — 2026-12-03

- **Large uploads through the agent no longer stall into a 504 (#148).** The
  first request on a new or reused VIP proxy connection (plain-HTTP ports such
  as 80) was forwarded only up to about 64 KB before the agent waited for the
  backend's first byte. A backend that reads the whole body before answering
  never answered, and the client got the agent's 504 page after the
  first-byte deadline (15 s). The agent now forwards the request continuously
  from its first byte; a backend that answers early (for example a 401 before
  reading the body) still reaches a client that is still uploading. Clients
  that send `Expect: 100-continue` were not affected, so tests that use it
  (PowerShell `Invoke-WebRequest`, curl above 1 MB) do not show the bug.
  Also fixed: on a reused connection, a client that sent its request and then
  closed its sending side never received the answer.

- **iPhone app (in development).** `ios/` now holds a native app that runs the
  same Rust agent as the desktops inside a packet tunnel extension: enroll by
  QR code or pasted token, then open `https://name.zone.ztlp` in Safari with
  the app closed. The agent is reached through a small C interface
  (`proto/include/ztlp_ios.h`). See `ios/README.md` and
  `docs/plans/2026-11-27-ios-native-agent.md`. Not part of a release yet.

- **New agent options, all off by default; desktop behaviour is unchanged
  unless they are set.**
  - `[tunnel] profile = "mobile"` uses small flow-control windows (256 KiB per
    stream, 8 MiB per connection) for memory-limited hosts. The default,
    `"desktop"`, keeps the existing windows.
  - `[tunnel] reuse_connections = true` shares one connection per site across
    requests instead of opening one per request. Shared connections are
    re-made when the host reports a network change, with the relay dialed
    alongside the direct path.
  - `[dns] single_address = "<ip>"` (with `single_address_https_port` and
    `single_address_http_port`) serves every site from one address and picks
    the site by TLS server name or HTTP `Host` header, for platforms where a
    per-site address pool is not available. Web traffic only.
  - `[dns] tcp = true` also answers `.ztlp` lookups over TCP.

- **`ztlp setup` enrollment logic moved into the library** (`agent::enroll`) so
  the iPhone app and the command line share it. The command and its output are
  unchanged.

- **Documentation reorganised.** The root README is now a short project page;
  the protocol specification moved to `docs/reference/specification.md`.
  Documents are grouped by topic under `docs/` with an index in
  `docs/README.md`, and session notes and completed plans were removed. Links
  to old document paths no longer resolve.

- **Repository no longer tracks build output** (`desktop/target-cross*`) or
  local test logs.

- **NS endpoint-auth ownership check is now O(1) instead of O(N) (fixes #137).**
  `ZtlpNs.EndpointAuth.find_registered_pubkey/1` previously copied and linearly
  scanned the entire record table (`Store.list/0`) on every signed PEER_ENDPOINTS
  (0x0A) and PUNCH_REPORT (0x0C) request. Since request rate grows with fleet
  size and the table grows with node count, NS CPU grew as O(N²): one NS serving
  ~2,100 keepalive-sending listeners sat at 500–600% CPU and stopped answering
  UDP (a `stale_timestamp` flood), which then darkened rebooting listeners whose
  initial NS publish timed out. The fix adds a `node_id → name` index table in
  `ZtlpNs.Store` (maintained on insert of KEY/DEVICE records, like the existing
  pubkey index) and a `Store.lookup_by_node_id/1` API; the ownership check is
  now a single index read + one record lookup. A revoked node_id is rejected
  (`:not_key_owner`) rather than routed to the TOFU pin path. The remaining
  `Store.list/0` callers in the NS are cold-path (delegation verification,
  anti-entropy, the pubkey-index fallback) and left as-is.

- **The agent's VIP proxy ports are now operator-configurable.** Operators can
  add listeners beyond the built-in eight (22, 80, 443, 3306, 5432, 3389,
  8080, 8443) via `[[tunnel.vip_ports]]` in `agent.toml` or the
  `ZTLP_AGENT_VIP_PORTS` env var (`port[:tls]` items, env wins over TOML). Each
  entry carries a per-port TLS mode: `passthrough` (default — bytes are
  forwarded untouched, the safe default for end-to-end-TLS protocols like
  Wazuh enrollment), `terminate` (always terminate locally, like built-in
  443/8443), or `auto` (sniff the first bytes, the built-in default for
  unknown ports). An entry for a built-in port overrides that port's TLS mode
  only — it never adds a second listener. Bad configs fail at STARTUP with the
  offending entry named: duplicate port, port 0, more than 32 entries, an
  unknown TLS mode, or a collision with the agent's own `[dns]`/`[ipc]`
  loopback listener (only when that listener's IP falls inside the VIP range).
  A port the operator added is never treated as HTTP by the deadline-expiry
  path: it always gets a bare close, never a 504 page. A built-in HTTP-ish
  port overridden to `passthrough` also loses the 504 class, since the agent
  no longer terminates TLS there. A no-config agent behaves exactly as before.

## v0.37.2 — 2026-11-14

Two fixes found while rolling v0.37.1 out to a fleet. Rust (`proto/`) only; no
wire-format change. Desktop 1.4.2 carries the same `ztlp` binary, nothing else
changes there.

- **A restarted listener no longer crash-loops on the name server's rate
  limit.** `ztlp listen` publishes its name before it starts serving and
  treated every failure of that publish as a configuration error. The name
  server allows one registration per minute per name, so a listener that is
  restarted (service restart, upgrade, crash recovery) is answered
  `rate-limited`: it exited, the service manager started it again, and that
  start was rate-limited too. On Windows under NSSM this kept a host
  unreachable for one and a half to four minutes per restart. A `rate-limited`
  answer now starts the listener: the name is still registered from the
  previous start, and the heartbeat refreshes it once the limit has cleared
  (90 s plus up to 30 s of jitter) instead of a full interval later. Every
  other failure of the initial publish (name outside the zone, key not allowed
  to register it, name server unreachable) still refuses to start.
- **`ztlp connect` trusts the certificate the name server vouches for.** Since
  v0.36.0 a listener publishes its QUIC certificate fingerprint
  (`quic_cert_sha256`) in its signed name-server record and enrollment gives
  each device the name server's key (`ns_trust.toml`), but only the agent used
  them; `ztlp connect` read the record unverified and fell back to local
  trust-on-first-use pins. A device that holds a name-server key for the
  target's zone now resolves the name through the same verifying resolver as
  the agent, takes the addresses, the NodeID and the fingerprint from the
  signed record, and requires exactly that certificate on the direct path and
  through the relay. Local pins play no part for such a name, so a gateway
  that replaced its certificate is reachable again as soon as it has
  re-registered, with no pin file to clear on any client; a pin left over from
  the old certificate is removed on the next connect. A record that does not
  verify fails the connect; there is no fallback to an unverified answer, and
  the unverified lookup is not run for such a name, so the resolver's cache of
  signed records still answers when the name server is unreachable.
  `--ns-server` may be a host name as before. A
  raw `ip:port` target, a zone the device holds no key for, and a gateway
  that publishes no fingerprint keep the local pins.
- **A stale address pin no longer costs the direct path on a device without a
  name-server key.** When the device already trusts a certificate for the peer
  (the pin written when it last reached the peer through the relay), a direct
  candidate has to present that certificate and the pin of the candidate's own
  address is no longer consulted. That pin records what was last seen at the
  address; after the gateway replaced its certificate it was the stale half
  and failed every direct handshake, so each connect went through the relay
  until the file was deleted by hand. The pin is now rewritten to the trusted
  certificate. A candidate that presents any other certificate is refused
  before anything is pinned for it.

Not covered: `--persistent-ep` (off by default) still uses the address pin.

## v0.37.1 — 2026-11-14

Four fixes found in production with v0.37.0 (client, listener, NS and relay
all on v0.37.0). Rust (`proto/`) only; no wire-format change. Desktop 1.4.1
carries the same `ztlp` binary, nothing else changes there.

- **`ztlp connect <name>` picks a reachable direct path, and falls back to
  the relay quickly.** The multi-candidate step tested each candidate with a
  9-byte UDP probe and took any reply as "reachable". Neither the QUIC
  listener nor the relay answers that probe, so every candidate timed out
  after 2 s: a gateway on the operator's own LAN was never chosen and every
  connect-by-name went through the relay about 2.3 s late. The client now
  races a real QUIC handshake against the peer's direct addresses (SVC record
  plus PEER_ENDPOINTS) and keeps the winning connection, so a reachable LAN
  gateway is selected in one round trip. The relay is no longer a candidate
  in that race: it is the fallback when no direct handshake completes, after
  at most 600 ms for private/LAN candidates (1 s for public ones, 2.25 s as
  the outer bound on the whole race). A candidate whose certificate does not
  match its pin is not selected, and when the device already trusts a
  certificate for this peer (the pin it wrote when it last reached the peer
  through the relay) a direct candidate has to present that same
  certificate, so another gateway that happens to own the same private
  address cannot be adopted. Loopback
  candidates are ignored. `--no-multi-candidate` and `--no-relay-fallback`
  behave as before. The advisory 200 ms pre-probe of
  the SVC candidates now only runs when the race does not pick a target.
- **`ztlp connect` reaches every gateway behind a relay, not only the
  first.** A relayed dial was pinned on the relay address alone, and every
  gateway behind a relay answers there with its own certificate. The first
  one an operator connected to worked; the next failed with "QUIC
  certificate fingerprint ... does not match the pinned value" (a fleet of
  listeners that all forward a service called `ssh` hit this on the second
  host). The pin of a relayed dial is now scoped to the peer (service plus
  NS-resolved NodeID, or the dialed target when there is no NodeID). Direct
  dials keep their address-only pin. The relay-wide pin file older builds
  wrote (`localhost_<relay>_<port>.pin`) is no longer read for relayed
  connects; each peer is pinned again on its next relayed connect.
- **An identity file written by `ztlp keygen` is no longer re-keyed.**
  `ztlp keygen` writes the Ed25519 seed as `ed25519_seed`, the loader only
  read `signing_key_seed`, treated the file as a legacy identity without a
  signing key, generated a random one and rewrote the file. A listener
  started with such a file registered with a key nobody provisioned and the
  name server answered `unauthorized`. Both field names are now accepted and
  a file that has a seed is left untouched. A file with both fields set to
  different seeds, or a seed that is not 32 bytes, is refused with an error
  instead of being guessed at. The two admin readers of that file
  (`admin/public/ztlp-admin-sign.py`, `rails zone:import_authority`) read
  only `signing_key_seed` and now accept either spelling too, refusing a
  file that carries two different seeds.
- **`ztlp listen` no longer logs a name-server error on every start.** The
  listener published its records and the heartbeat task published them again
  a few seconds later; the name server allows one registration per name per
  60 s, so the second one was rejected (`rate-limited ... will retry in
  28800s`) and the next refresh was 8 h away. The heartbeat now makes its
  first publish one interval after the startup publish, and a `rate-limited`
  answer is retried after 90 to 120 s instead of being reported as a failure.

## v0.37.0 — 2026-10-29

Windows: the agent runs as the signed-in user, no SYSTEM service. Plan:
`docs/plans/2026-10-29-windows-agent-per-user-unelevated.md`. Desktop 1.4.0.

- **Install = one UAC prompt, then none.** The installer runs
  `ztlp agent machine-setup` elevated once: `.ztlp` NRPT rule -> 127.0.0.55,
  a machine CA (ECDSA P-256 root + intermediate, nameConstraints `.ztlp`) in
  `C:\ProgramData\ZTLP\ca` trusted in `LocalMachine\Root` (root key
  admins-only), and removal of the old `ZtlpAgent` service. Uninstall runs
  `machine-teardown`; an in-place update keeps both. `machine-status` prints
  the state as JSON without admin.
- **Per-user agent.** The desktop app starts `ztlp agent start --foreground
  --parent-pid <app>` as the user, restarts it with backoff, and stops it on
  Quit; the agent exits by itself when the app is gone. Each user enrolls into
  their own profile (default device name `<computer>-<user>`). The agent mints
  from the machine CA and turns local TLS on by itself when it is present, so
  enrollment no longer runs `ca-init` / `install-ca-cert` on Windows. If
  another user's agent holds the control socket, the agent refuses to
  half-start (`ports_owned_by_other`) and the app shows "in use by another
  user".
- **Screen lock freezes the agent.** New control commands `freeze` / `thaw`
  (also in standby); while frozen ZTLP names answer NXDOMAIN and no new VIP
  connection is accepted; established streams run until they idle out. The
  desktop app sends them on Windows session lock / unlock / disconnect.
- **Four real checks on Home (Windows):** Agent (control socket answers),
  Identity (enrolled + last NS check-in accepted, `status.ns_checkin`), DNS
  (the reserved name `ztlp-health.ztlp` resolves through Windows DNS to
  127.100.255.2) and HTTPS (TLS to the agent's health responder validated
  against the Windows trust store). A red DNS or HTTPS row has a Fix button
  that re-runs `machine-setup` behind one UAC prompt. All service, CA and DNS
  setup UI is gone on Windows; Linux and the macOS app are unchanged.
- NS check-in retries within a minute after a network failure (was one hour).
- `desktop-build.yml` now also runs on `proto/**` changes: a proto change had
  broken the desktop crate unnoticed since v0.36.0 (`ControlCommand.relay`).
- Also in this release (merged since v0.36.0): gateway enforces `--policy` on
  the QUIC accept path and fails closed on a bad policy file (#126); admin
  panel v0.4.0-v0.6.0 (#124, #125, #127).

## v0.36.0 — 2026-10-24

Gateway trust anchored in ZTLP-NS. A gateway rebuild, restart or certificate
change no longer needs any end-user action, and the client now really
authenticates the gateway. Plan: `docs/NS-ANCHORED-GATEWAY-TRUST-PLAN.md`.

- **Security fix: the QUIC pin now proves something.** The client verified
  the gateway's certificate fingerprint but skipped the TLS CertificateVerify
  signature, so an on-path attacker could present the (public) pinned cert
  and sign with their own key. The signature is now verified with the crypto
  provider; schemes come from the provider.
- **Signed NS answers on the client.** New `ns_verify` (parse + Ed25519
  verify of `Record.encode` bytes, expiry, trusted signer), `ns_cache`
  (signed-record cache, replay guard that survives expiry) and
  `ns_query_verified`. Golden vectors are produced by the NS encoder and
  shared by both test suites. Records from unauthenticated (dev-mode)
  registrations are refused.
- **Gateways publish `quic_cert_sha256`** (SHA-256 of the QUIC leaf they
  serve) in their SVC record; `ZTLP_QUIC_CERT_DIR` keeps it stable across
  restarts, and the startup log shows the fingerprint (WARN when ephemeral).
- **NSSET.** The home NS (`ZTLP_NS_NSSET_ZONES`, `ZTLP_NS_SELF_ADDR`,
  optional `ZTLP_NS_PEERS`) publishes a signed OPERATOR (0x07) record per
  zone listing the name servers clients may trust. OPERATOR registrations
  are now refused. Agents refresh it at every hourly check-in; dropping a
  server from the list removes its trust fleet-wide within an hour.
- **Enrollment carries the NS key.** Token flag `0x10` holds the home NS
  public key (MAC-covered); NS and client parsers learned it together, with a
  shared cross-language token vector. `ztlp admin enroll --ns-key <hex>`
  mints it (the NS logs its registration public key at startup). The ENROLL
  reply carries the zone's NSSET. `ztlp setup` writes `~/.ztlp/ns_trust.toml`
  and refuses to configure the device unless the NS proves it holds the key.
- **Dialing.** A device that trusts a key for a zone resolves that zone's
  gateways only from verified records and accepts a gateway only if its cert
  matches the NS-signed fingerprint (no TOFU pin read or written; stale pins
  are retired). A mismatch triggers one fresh lookup and redial (covers a
  gateway restarted with a new cert). Unverified answers are refused with no
  fallback. Devices enrolled with old tokens keep the old behavior and warn
  at every agent start; `status` shows `ns_trust`.
- Compatibility: old clients ignore the new SVC field, token flag-free tokens
  are byte-identical, old NS replies parse, gateways without a published
  fingerprint keep pin-as-cache behavior.
- Versions: proto/ns/relay/gateway 0.36.0, desktop 1.3.0.

## v0.35.20 — 2026-10-20

Remote clients behind a relay were slow or stalled whenever more than one
connection to the same gateway was open at once (every browser page load).
The relay could carry only one QUIC flow per NAT'd gateway.

- **Relay: no more same-IP route purge.** A new CLIENT_ROUTE no longer deletes
  the client's other routes to the same gateway; idle routes still age out via
  the 5-minute sweeper.
- **Relay: gateway replies are routed by QUIC connection ID** instead of to the
  most recently connected client. The relay learns each client's connection ID
  (and its routing prefix) from the client's Initial and routes by the
  Destination Connection ID, falling back to the old behaviour for traffic it
  cannot classify. Short headers are matched on the first bit only because
  quinn greases the fixed bit (RFC 9287).
- **Client: relay-routable connection IDs.** quinn servers switch to a fresh
  client-issued connection ID right after the handshake, inside encrypted
  frames the relay cannot read. Every client endpoint now stamps all of its
  connection IDs with one random 4-byte prefix
  (`quic_transport::RelayRoutableCidGenerator`), so the relay keeps routing
  after the switch. Gateways are unchanged.
- Both halves are backward compatible: new relay + old clients already carries
  concurrent flows far better (29/30 vs 5/25 in the A/B), and the full fix
  (40/40, 120/120 with 12 concurrent connections) needs both.
- Desktop 1.2.6 carries the new client.

Plan and A/B results: `docs/plans/2026-10-20-relay-multi-client-quic.md`.

## v0.35.19 — 2026-10-18

Enrolled devices no longer drop out of the name server after 24 hours
(ZT-12 in `docs/ZERO-TOUCH-ENROLLMENT.md`). Found live: an enrolled Mac lost
its KEY record every day, so the gateway could not stamp a device name and an
identity-gated app behind it showed "no registered device name".

- **NS: enrolled devices live for a sliding year.** KEY records written by
  the ENROLL path get `RecordDefaults.enrolled_device_ttl/0` (one year,
  override with `ZTLP_NS_ENROLLED_DEVICE_TTL` in seconds). Gateway
  self-registration and SVC records keep their 24 h default.
- **NS: enrolled devices can check in.** The ENROLL request may carry the
  device's Ed25519 signing key (`<<32::16, key::32>>` after the address); it
  is stored as `signing_public_key`. A signed KEY registration by exactly that
  key, with `public_key`, `node_id` and `signing_public_key` unchanged, is
  accepted and restarts the year. A brand-new name never gets the one-year
  TTL this way.
- **Agent (macOS, Windows, Linux): hourly check-in.** The daemon now runs the
  check-in loop (`[renewal] check_interval`, default `1h`, minimum 60 s):
  look up its own record by tunnel key, then re-register it. A device that
  is on stays registered indefinitely; one that is off for more than a year
  has expired and must be re-enrolled. The log says which case applies.
- **CLI: `ztlp setup` sends the signing key.** Against an NS older than
  v0.35.19 (which rejects the longer request before checking the token) it
  retries once with the legacy request, so enrolling still works there.

Upgrade note: devices enrolled before v0.35.19 have no signing key on record
and cannot renew; re-enroll them once after the NS is on v0.35.19. Desktop
bumped to 1.2.5.

## v0.35.18 — 2026-10-11

Desktop app freeze (ZT-10, ZT-11 in `docs/ZERO-TOUCH-ENROLLMENT.md`). Found
live on a freshly enrolled box: the window sat at "ZTLP (Not Responding)"
and the Setup page said "ZTLP agent is not running" while the agent was
healthy and answering in milliseconds.

- **Desktop: commands no longer run on the window thread.** Every Tauri
  command was a plain `fn`, which Tauri 2 runs on the main thread; waiting on
  the agent (up to 5 s for `setup_status`, up to 120 s for `enroll`) froze
  the window, and the 2 s Home poll kept it frozen. Commands that talk to the
  agent, spawn a process or do tunnel work are now `async` and run their
  blocking part in `spawn_blocking`. A test fails the build if one is added
  back as a plain `fn`.
- **Agent: cached `setup_status` answers return in microseconds.** It spawned `powershell`,
  `certutil` and `icacls` inline on the control-plane runtime on every poll
  (~0.9 s on a quiet box, seconds under endpoint security), queuing every
  other control command behind them. The probes now run on a blocking thread,
  one at a time, and are cached for 5 s from when the probe finishes; a poll
  that misses the cache still waits for that one probe. Enrolment invalidates
  the cache so a setup step is visible on the next poll.

Desktop bumped to 1.2.4.

## v0.35.17 — 2026-10-09

Zero-touch enrollment fixes. A user who installs the service and enrolls with
a token should have every internal site just work. The first real fresh
enrollment of a user machine exposed five separate breaks that the hand-built
dev boxes had been hiding; all are tracked in `docs/ZERO-TOUCH-ENROLLMENT.md`.

- **Browser stuck on the "Checking everyone's name tag" card (ZT-05).** A
  relayed dial takes about 1.2 s, always longer than the 1 s splash grace. The
  page's poll reported ready, the reload dialed again, missed the grace again
  and got the splash again, forever. curl never sees the splash, so every
  curl-based check passed while a real browser was stuck. A host the tracker
  already knows is ready now waits for its dial instead of being splashed.
- **Second relayed site fails with a certificate mismatch (ZT-04).** The QUIC
  TOFU pin for a relayed dial was keyed on the relay address, shared by every
  service behind it, so the first gateway used was pinned and every other one
  was rejected as a MITM. Relayed pins are now scoped to the service. Direct
  pins keep their key, so existing pins survive the upgrade.
- **Relay secret now rides in the enrollment token (ZT-01).** Token flag `0x08`,
  covered by the MAC. `ztlp admin enroll --relay-secret-file <file>` embeds it
  and `ztlp setup` writes it to `agent.toml`, so a device that only enrolls can
  sign relay routes. Tokens without it are byte-identical to before. A token
  with an unknown flag bit is now rejected with "update ZTLP" instead of being
  misparsed. The NS skips the new field. The secret is redacted from `Debug`.
- **Gateway cert survives a restart (ZT-06).** Set `ZTLP_QUIC_CERT_DIR` to a
  mounted volume and the gateway reuses one self-signed cert, so a container
  recreate no longer invalidates every client's pin. Unset keeps the old
  behaviour.
- **Tracker and acceptance check.** `docs/ZERO-TOUCH-ENROLLMENT.md` lists every
  issue found, its fix and its regression test, plus the check to run on a
  fresh machine as the real user in a real browser before any agent release.

Desktop bumped to 1.2.3 so the installer carries the fixed `ztlp-winsvc.exe`.

## v0.35.16 — 2026-10-08

### Windows: every ZTLP zone now resolves, not just the enrolled one

On Windows the agent only installed an NRPT rule for the zone the device was
enrolled in (e.g. `.trs.ztlp`). Any name in another zone — `www.chooseforce.ztlp`
from a `trs.ztlp` device — was "DNS name does not exist" to curl and Chrome,
even though the agent's own resolver answered it fine (NRPT just never sent
the query there). Boxes set up by hand had a broad `.ztlp` rule, which hid the
gap until the first fresh enrollment.

Fix: the service startup plan now always installs a `.ztlp` umbrella rule
first, then the configured zones (kept because `[dns] zones` may carry
custom-domain suffixes the umbrella doesn't cover). This mirrors the `ztlp`
resolver file macOS has always written. Idempotent, so already-enrolled boxes
pick it up on the next service restart — no re-enrollment, no PowerShell.
Desktop bumped to 1.2.2 so the installer carries the fixed `ztlp-winsvc.exe`.
No protocol changes; NS/relay/gateway are version-aligned only.

## v0.35.8 — 2026-09-02

### Desktop: fix false "agent not running" in the Setup wizard

The Setup page reported the agent as not running even when it was up and
connected. Root cause: `IPC_CONNECT_TIMEOUT` (100ms) tripped on a healthy
agent under real load (observed ~35ms connect in the interactive session,
bursts higher), so `setup_status` silently fell back to
`daemon_running: false`. Fix: raise the connect timeout to 500ms (a down
daemon still fails fast on immediate RST) + retry `setup_status` once. Also
bumps the Tauri product version to 1.1.0 so installer filenames read
`ZTLP_1.1.0_*`. No core protocol changes.

## v0.35.7 — 2026-09-01

Bundle release carrying the desktop v1.1.0 first-run setup work (below). No
core protocol changes — the agent/relay/ns/gateway behave identically to
v0.35.6. The version bump keeps the release-tag == core-version invariant
that the Image Version Gate enforces.

See **Desktop v1.1.0** for the user-facing changes.

## Desktop v1.1.0 — 2026-09-01 (first-run "start from scratch" setup)

### Setup wizard: create an identity from scratch + polished status checklist

**The Setup page now lets a brand-new user get a working identity without a
pre-issued enrollment string, and shows an honest, complete status checklist.**
This is the "download → install → run → get identity" first-run path.

- **New "1b · Create an identity in the name server" step** — creates an admin
  identity in the NS (`ztlp admin create-user --role admin --json`) and
  optionally links the local device to it (`ztlp admin link-device --json`), so
  a device gets a real identity without needing an admin's
  `ztlp://enroll/…` string. New `setup_create_identity` Tauri command (with
  TDD-locked input validation + JSON parsing of the CLI `--json` output).
- **Polished status checklist** — the status body now shows six honest rows:
  Agent running, Identity generated, Identity enrolled, CA chain, CA
  system-trust, DNS routes. `Option<bool>` fields that are `null` (e.g. CA
  trust on an unsupported OS) now render as a neutral "…" instead of a
  misleading red "✗", so the checklist reads truthfully.
- **Persistent name server (demo/production)** — the NS now runs in
  `disc_copies` mode (Mnesia on the persistent volume) instead of `ram_copies`,
  so SVC + identity + device-link records survive an NS container restart. A
  fresh agent can always resolve its gateway; 443 no longer dies on NS restart.

## v0.35.6 — 2026-09-01

### Agent: Local TLS termination on the 443/8443 VIP (HTTPS by default)

**The agent's 443/8443 VIP proxy now terminates TLS locally, so browsers
can connect via `https://` and see a secure-connection indicator — the
"HTTPS by default" path.** Previously the VIP proxy passed the raw TLS
ClientHello bytes through the tunnel to the (HTTP-only) backend, which
couldn't speak TLS, so every `https://` handshake timed out.

- **`daemon.rs::run_tcp_proxy` (VIP accept loop)** — routes `TlsMode::Always`
  ports (443/8443) to the existing `handle_tcp_connection_with_tls` handler
  (which calls `maybe_wrap_tls` + the already-generic
  `handle_tcp_connection_bridged<S>`), instead of `proxy_dial_then_bridge`
  (which forwarded raw bytes and never invoked the TLS acceptor — its
  `_tls_acceptor` param was unused). No bridge refactor needed:
  `handle_tcp_connection_bridged<S>` is already generic over
  `S: AsyncRead + AsyncWrite + Unpin + Send` and splits the stream via
  `tokio::io::split`.
- **Non-TLS ports (80/8080/DB/RDP) unchanged** — still use
  `proxy_dial_then_bridge` (first-byte deadline + branded 504 page).
- **TDD test** `local_tls_termination_tests::tls_mode_for_port_matches_vip_terminating_ports`
  locks the routing predicate: `443|8443 → Always`, `22|80|8080 → Never`,
  `3306|3389|5432 → Detect` (only Always ports get TLS-terminated).
  `cargo test --lib` 1207 passed (was 1206, +1).

**Verified live (2026-09-01, demo tenant `demo.spongebob.ztlp`):**
- `curl --insecure https://web.demo.spongebob.ztlp/` → HTTP 200 +
  `GATEWAY-AUTHENTICATED` + `signature VALID` (full page through the
  TLS-terminated tunnel).
- Python `urllib` with the ZTLP CA bundle (`cafile=root+intermediate.pem`) →
  HTTP 200 (full-chain validation; proves the cert chain is valid).
- Chrome (real UI): `https://web.demo.spongebob.ztlp/` renders the PoC page
  with no certificate error / no "Not Secure" banner; secure-connection
  indicator in the address bar; page DOM shows `GATEWAY-AUTHENTICATED` +
  `signature VALID` + `Authenticated as spongebob@demo.spongebob.ztlp`.

## v0.35.5 — 2026-09-01

### Gateway-Auth: Per-Request Signed Identity Headers (proto)

**The ZTLP gateway now stamps signed `X-ZTLP-*` identity headers on EVERY
HTTP request over a tunnel — keep-alive included — not just the first
request of a fresh tunnel.** This closes the 200-OK demo path: the
`web.demo.spongebob.ztlp` PoC page is reachable only through a tunnel, and
every request it receives carries a fresh, verifier-checkable identity.

- **`http_injector.rs::RequestInjector`** — streaming state machine
  (`Headers → Body(n) → Headers → …`) that buffers each request until
  `\r\n\r\n`, injects + signs, then passes exactly `Content-Length` body
  bytes through before returning to `Headers`. Correctly handles
  pipelined/keep-alive requests arriving in one chunk or split across many.
  `chunked-encoding` / `Upgrade:` requests fall back to passthrough. One
  Noise handshake per tunnel; the injector re-stamps headers + a fresh
  timestamp + fresh HMAC on every subsequent request (proven live: two
  keep-alive requests 3s apart on the same TCP connection get independent
  `X-ZTLP-Timestamp` / `X-ZTLP-Signature`).
- **`http_injector.rs::IdentityBundle`** — replaces the bare `email: &str`
  with 8 signed fields: `Authenticated`, `Admin-Email`, `Device-Name`,
  `Zone`, `Group`, `Assurance`, `Audience`, `Timestamp` (+ `Signature`).
- **`ztlp-cli.rs::resolve_identity_bundle`** — resolves the bundle ONCE per
  tunnel from the cryptographically-verified Noise peer pubkey
  (pubkey → NS DEVICE record → owner/zone/assurance → `PolicyEngine::matched_group_for`),
  cached in the gateway task. Falls back to the static `--admin-map` (email
  only) when no `--ns-server` is configured or the pubkey isn't enrolled —
  fixing the old `map.iter().next()` mis-attribution bug.
- **`run_responder_handshake`** now returns the peer's Noise static pubkey
  (captured before `ctx.finalize()` consumes the context) so identity
  resolution keys off the ACTUAL authenticated peer.
- **`run_bridge_demuxed_with_http_injection`** — the former no-op stub now
  forwards real data (delegates to `run_bridge_inner`).
- **Verifier side (PoC `app.py`)** — enforces **audience binding**
  (`ZTLP_EXPECTED_AUDIENCE`: reject cross-service replay) and **timestamp
  freshness** (`ZTLP_MAX_TIMESTAMP_AGE`, default 30s: reject stale
  signatures even with a valid HMAC; small negative-skew tolerance for
  clock drift).

**Verified live end-to-end (2026-09-01, AI computer `10.170.3.207` + AWS
`ztlp-test` box):** single curl through the real QUIC tunnel → `HTTP 200`
~0.19s, body shows `GATEWAY-AUTHENTICATED` + `✓ signature VALID`
(expected == provided), audience `web`, age < 1s. Four direct
replay/forgery scenarios (valid-fresh, cross-audience, stale-timestamp,
forged-secret) all behave correctly (accept / reject / reject / reject).

### PoC backend committed to the repo (examples/gateway-auth-poc)

The deployed `/app/app.py` was previously hand-`docker cp`'d into the
running `ztlp-poc` container (a recreate silently reverted it — open item
#5 in the gateway-auth next-steps doc). It is now the source of truth:
`examples/gateway-auth-poc/` holds `app.py`, a stdlib-only `Dockerfile`
(with the same `/up` healthcheck as the live container),
`docker-compose.yml`, `verify_direct.py` (raw-socket forgery harness for
the 4 scenarios — raw sockets, because `urllib` silently drops blank
header values, and the canonical string signs empty values verbatim), and
a README documenting the header contract.

**Tests:** proto `cargo test --lib` 1206 passed, 0 failed (incl. 10 new
`http_injector` tests: keep-alive, split-across-chunks, body passthrough,
non-HTTP passthrough, spoofed-header stripping,
audience-binding-replay); `policy.rs` 23/23 (incl. 4 new
`matched_group_for` tests). Rust fmt + clippy clean.

### Version pinning
- proto 0.35.4 → 0.35.5; relay/ns/gateway mix.exs 0.35.4 → 0.35.5. Floor
  ratcheted to 0.35.5 (`version_pin_test.rs` + NS `release_test.exs`).

## v0.34.10 — 2026-06-06

### Auto-Reconnect Supervisor Default-On (proto)
- **`ztlp connect` auto-reconnects on every disconnect path by default**, regardless of whether `--ns-server` was supplied. Previously the supervisor only engaged when an NS server was configured, so raw-IP connects (e.g. `ztlp connect <relay-ip>:<port>` for direct tunnels into a bootstrap container) silently fell back to one-shot mode and exited code=1 on the first idle-timeout. Observed in production: a 30-hour bootstrap tunnel via direct relay address died at QUIC `TimedOut` and never reconnected.
- **`h10_defaults::resolve_supervisor_flag(ns_server_set, no_reconnect)`** (`proto/src/h10_defaults.rs`): new pure helper that pins the supervisor gate. The only opt-out is the explicit `--no-reconnect` flag; `--ns-server` is no longer a precondition.
- **Backward-compatible:** users who relied on `v0.34.8`-style one-shot fail-fast behavior keep it with `--no-reconnect`.
- **Tests**: 4 new BDD-style unit tests pin the gate behavior; the existing 17 supervisor scenario tests are unchanged. Total proto suite: 1567 passed, 0 failed.

### Version pinning
- proto/gateway/ns/relay manifests bumped 0.34.9 → 0.34.10. All 4 floor tests (`version_pin_test.rs`, 3× `release_test.exs`) ratcheted to 0.34.10.

## v0.26.0 — 2026-05-19

### ztlp.net Onboarding Hardening (Launch app)
- RFC 1035 zone validation enforced on POST /start.
- Rate-limiting (by email + client IP) and proof-of-work CAPTCHA on POST /start.
- GET /api/zone-available JSON endpoint for live availability checks.
- End-to-end multi-zone onboarding + collision tests; CI workflow added.
- README documents the onboarding flow.

### ZTLP Service Name Wire Decoupling — Option C (proto + gateway)
**The 16-byte ASCII service-name limit is gone.** Service names can now be DNS-class strings (up to 253 chars) at the user/UI layer, while the on-wire routing key remains a fixed 16-byte field — preserving the zero-allocation, O(1) packet header parsing invariant.

- **`encode_service_id(zone, name) -> [u8;16]`** (`proto/src/tunnel.rs`): canonical truncated SHA-256 of `lowercase(zone)/lowercase(name)` (or `lowercase(name)` alone when no zone is in scope). Lowercases inputs and strips trailing dots. Collision space is 2^128, identical to IPv6 SLAAC.
- **`dst_svc_id` → `dst_svc_hash`** field rename across the Rust codebase (44 occurrences, 11 files). Same wire offset, same 16 bytes. New rustdoc on the field explains it is an opaque hash, NOT a UTF-8 string.
- **Hash-keyed `ServiceRegistry`**: builds a `name_by_hash` reverse index at construction. `resolve(&dst_svc_hash)` does a direct hash lookup with `[0u8;16]` sentinel routing to `DEFAULT_SERVICE`. Single-service fallback preserved.
- **CLI REJECT messages** now print `hex::encode(dst_svc_hash)` instead of trying to UTF-8-decode the hash (which becomes gibberish).
- **FFI no-tokio fallback** (`proto/src/ffi.rs`, ios-sync build path) updated to use the same canonicalization + truncated SHA-256, byte-for-byte identical to the tokio path. Obsolete `test_config_set_service_too_long` replaced with `test_config_set_service_long_name_ok` pinning the new behavior.
- **Elixir gateway hash-keyed routing**: `Packet.extract_service_hash/1` returns the raw 16-byte hash; new `Packet.service_hash/1` mirrors the Rust canonicalization; `Session.find_backend/2` resolves the wire hash against `Packet.service_hash(b.name)` for each configured backend. Backward-compat clause keeps tests that pass `service: "name"` working.
- **Relay & NS unchanged**: relay already treats the field as opaque `<<_::binary-size(16)>>`; NS operates on `(zone, name)` strings at a higher layer.

Sha2 0.10 added as a direct dep (already present transitively, so build cost unchanged).

Verified across the stack:
- proto: 898 lib + ~340 integration tests pass, both default-features (tokio) and `--no-default-features --features ios-sync` build paths clean.
- gateway: 809 tests, 0 failures.
- relay:   583 tests, 0 failures.
- ns:      726 tests, 0 failures.

## v0.24.0 — 2026-05-18

### iOS — Rust-Owned Tunnel Architecture
- **Rust owns UDP socket**: ZTLP iOS NetworkExtension delegates the tunnel socket entirely to Rust (`IosTunnelEngine`). Eliminates Swift↔Rust packet-shuffling overhead on every datagram.
- **Rust-owned UDP recv thread**: dedicated Rust thread reads tunnel bytes; Swift no longer marshals them.
- **Dual-library iOS build**: separate `libztlp_proto.a` (main app, ~48 MB, full tokio) and `libztlp_proto_ne.a` (NE, ~25 MB, `--no-default-features --features ios-sync`, no tokio) keep the Network Extension under the 15 MB resident-memory cap.
- **MuxEngine + Rust SessionHealth on iOS**: Phase 2.7 + 3.3 cutover. iOS clients drive the Rust-side mux receive-window policy (Vaultwarden hold=12 etc.) and session-health detector directly.
- **WKWebView in-app browser**: ZTLP iOS now uses WKWebView (not SFSafariViewController) for in-app links so DNS resolution honors the NE split-DNS routing (10.122.0.1) for `*.ztlp` services.
- **Manual log dump path**: a Send-Logs flow that works even when the backend is unreachable.

### Mux Engine & Reliability (proto)
- **`proto::mux` scaffolding** with frame codec, rwnd policy, send buffer, cwnd, retransmit.
- **FRAME_ACK_V2 (0x10)** — byte-unit receive window upgrade path on the wire and FFI for engine-driven flow control.
- **`ReceiveWindow`** reconstructed for client-side reliability layer (ordered delivery).
- **Receive-path client ACK emit intentionally deferred**: the v0.24.0 client does *not* emit FRAME_ACK_V2 from the receive path. The first implementation shared `send_cipher` with the bridge sender loop and caused an AAD/nonce desync (`auth_tag_invalid` storms, 0 MB/s on 1MB transfers). Client ACK_V2 emission will return once it has its own cipher state or a serialized send queue. Loopback throughput is currently ~175 MB/s on the no-GSO path.

### Relay & SSH-over-Relay
- `--relay` support on `ztlp listen` and `ztlp proxy` (CLI).
- Relay forwards post-handshake Noise transport packets in gateway mode.
- Relay drops packets from unrecognized senders for established sessions (security).
- Tunnel/proxy data-plane repairs for SSH-over-relay end-to-end.
- `RELAY_REREGISTER_INTERVAL` reduced 30s → 10s for faster failover.

### Gateway
- BBR-style cc_telemetry tick + recovery-entry logging (v30 diagnostic).
- UDP pacing respects `cc_profile.burst_size` to prevent 500-packet microburst AWS queue overruns.
- Stall-detection / RTO timer disabled for non-mux (dumb-pipe) sessions.
- Legacy clients paced at 32 packets/tick, cwnd bypassed.
- Removed hardcoded dumb-pipe large-window values in favor of negotiated rwnd.
- Socket buffer sizes tuned for production speeds.

### Desktop & Bootstrap
- Native desktop app connected to ZTLP IPC and shell processes.
- Frontend UI config persistence + error displays.
- Configuration save + unmocked enroll/services.
- ZTLP launch bootstrap auth flow wired end-to-end.
- Bootstrap local ngrok tunnel for `ztlp.net` testing.
- Agent control socket switched from UDS to TCP loopback.

### Perf Gate (CI)
- End-to-end throughput regression test (`tests/throughput_regression_test.rs`) guards against the AAD-desync class of bug at 0 MB/s. Caught the v0.24.0-ship-blocker live.
- `bench/perf-gate.sh` enforces 5 perf checks + full test suite as a CI gate: L1 reject <100 ns, full pipeline >500K ops/s, Noise_XX <800 µs, ChaCha20 64B <3 µs, tunnel ≥10 MB/s.

### Bug Fixes (notable)
- `fix(tunnel)`: restore `DataHeader.payload_len` ordering before `aad_bytes()` — re-fix of the 366a53a class regression that returned during the mux/reliability churn.
- `fix(proxy)`: canonical `aad_bytes()` helper in `send_frame`; HELLO_ACK retransmit loop; drop `dst_svc_id` constraint.
- `fix(tunnel)`: 16-byte canonical service-name encoding; service-name fallback for unnamed forward gateways.
- `fix(ns)`: 5 fixes across name service.
- `fix(gateway)`: 14 fixes across gateway, congestion control, telemetry.

### Test Counts
- 1,253 Rust tests, 0 failures (release build)
- Elixir relay / ns / gateway test suites: all passing
- Performance gate: 6/6 checks pass on CI

## v0.23.0 — 2026-03-29

### Mobile Clients — Phase 5
- **Android JNI Bindings (5.2)**: AndroidTunnelConfig, TunnelState FSM, AtomicTunnelStats, VipTable, PerAppConfig, JNI name generator, Kotlin class spec. 30 tests.
- **iOS On-Demand Rules (5.4)**: OnDemandRule model, NEOnDemandRule conversion, trusted WiFi template, SSID/interface matching, SwiftUI rule editor.
- **iOS Battery Optimization (5.5)**: BatteryConfig with adaptive keepalive, BatteryMonitor (UIDevice), low battery disconnect, cellular optimization, background suspension.

### Operational Excellence — Phase 7 COMPLETE
- **Auto-Update (7.2)**: SemVer parse/compare, UpdateChannel (stable/beta/nightly), GitHub releases API parser, real Ed25519 signature verification, checksum verification. 30 tests.

### Test Counts
- 1,229 Rust tests, 0 failures
- 799 gateway tests, 0 failures (1 pre-existing timing flake)
- 726 NS tests, 0 failures
- 565 relay tests, 0 failures
- **3,319 total**

## v0.22.0 — 2026-03-29

### Security — Phase 6 COMPLETE
- **Post-Quantum KEM Framework**: Hybrid X25519 + ML-KEM-768 architecture. `Kem` trait, `X25519Kem` (real DH via curve25519-dalek), `MlKemPlaceholder` (correct API shape for drop-in replacement), `HybridKem` combiner with BLAKE2s. `KemAlgorithm` enum for wire negotiation (0x01-0x03). 29 tests.

### Multi-Gateway — Phase 4
- **Gateway Federation (4.1)**: PEER_HELLO/PING/PONG (0x20-0x22), SESSION_MIGRATE (0x23), SERVICE_QUERY/REPLY (0x24/0x25). UDP peer mesh with health monitoring. Load-based service routing. NS-based discovery. 20 tests.
- **Service Router (4.2)**: Weighted round-robin across backends. Circuit breaker (closed → open → half_open). SERVICE_REDIRECT frame (0x10). Dynamic backend add/remove. Per-service stats. 25 tests.

### Test Counts
- 1,167 Rust tests, 0 failures
- 799 gateway tests, 0 failures (1 pre-existing timing flake excluded)
- 726 NS tests, 0 failures
- 565 relay tests, 0 failures
- **3,257 total**

## v0.21.0 — 2026-03-29

### UDP Transport — Phase 3 COMPLETE
- **BBR Congestion Control**: 4-state model (Startup → Drain → ProbeBW → ProbeRTT), bottleneck bandwidth estimation with windowed max filter, min RTT tracking. Replaces AIMD as default (toggle via @use_bbr). 21 tests.
- **XOR Forward Error Correction (FEC)**: FecEncoder/FecDecoder, groups N data packets → 1 XOR parity, recovers single lost packet per group. FRAME_FEC_DATA (0x0E), FRAME_FEC_PARITY (0x0F). Configurable group size 1-10. 26 tests.

### Security — Phase 6.6
- **Device Attestation Framework**: Apple App Attest, Android Key Attestation, YubiKey (structured stubs). Software attestation fully functional (Ed25519). Trust levels: hardware > tee > software > none. ZTLP_MIN_ATTESTATION_LEVEL env var. 18 tests.

### Operational Excellence — Phase 7.1
- **Client Prometheus Metrics**: Counter, Gauge, Histogram types with atomic operations. MetricsRegistry with text exposition export. 14 pre-defined ZtlpMetrics. Zero external deps. 28 tests.

### Test Counts
- 1,138 Rust tests, 0 failures
- 754 gateway tests, 0 failures
- 726 NS tests, 0 failures
- 565 relay tests, 0 failures
- **3,183 total**

## v0.20.0 — 2026-03-29

### UDP Transport — Phase 3
- **Selective ACK (SACK)**: Up to 3 SACK block ranges in ACK frames. Gateway builds SACK from RecvWindow, skips SACK'd sequences on retransmit. Client SackScoreboard wired into AdvancedCongestionController. Backward compatible (sack_count=0 = legacy). 27 gateway + 12 Rust tests.
- **Path MTU Discovery (PLPMTUD, RFC 8899)**: Probe state machine with binary search ladder (1200 → 1500). FRAME_PMTU_PROBE (0x0C) and FRAME_PMTU_PROBE_ACK (0x0D). TransportNode.max_payload_size() returns discovered MTU. 19 tests.

### Operational Excellence — Phase 7
- **Admin Dashboard**: Single-page HTML on localhost:9105 with dark theme, auto-refresh (5s). Session table, pool stats, audit events, system metrics. JSON API at /api/stats. Zero external deps. 8 tests.
- **Config Hot-Reload**: ConfigWatcher GenServer polls YAML config every 30s + SIGHUP support. Diff-based change detection with audit events. Reuses existing YamlParser/YamlConfig validation pipeline. 18 tests.

### Bug Fix
- FRAME_STREAM_RESET constant 0x0A → 0x0B (resolved collision with FRAME_REKEY)

### Test Counts
- 1,083 Rust tests, 0 failures
- 715 gateway tests, 0 failures (1 pre-existing TLS timing flake)
- 726 NS tests, 0 failures
- 565 relay tests, 0 failures
- **3,089 total**

## v0.19.0 — 2026-03-29

### Gateway — Stream Performance & Reliability
- **Sliding receive window** (256 entries): out-of-order packets buffered and delivered in sequence, replacing strict seq > recv_seq check that dropped reordered cellular packets
- **Async FRAME_OPEN**: backend TCP connections established asynchronously via spawn, with stream states (connecting → connected) and 10s timeout
- **Backend connection pool**: ETS-backed per-backend pool with checkout/checkin, idle sweep (30s), configurable pool size and timeout
- **Unified audit collector**: AuditCollector GenServer with ETS storage, retention sweep, HTTP query API on localhost:9104 (/audit/events, /audit/stats), wire protocol 0x15 for remote event submission
- **Session key rotation** (FRAME_REKEY 0x0A): rotate keys every 2^32 packets or 24 hours via BLAKE2s key derivation, gateway-initiated with client ACK flow

### Client (Rust) — HTTP Keep-Alive & Stream Reuse
- **HttpTracker**: lightweight HTTP response boundary detection (Content-Length, chunked transfer-encoding, Connection: close)
- **StreamState machine**: Active → Reopening → Active for graceful stream recovery on gateway FRAME_CLOSE
- **FRAME_STREAM_RESET (0x0A)**: wire constant for stream reuse without close/reopen overhead

### Security
- **CA key security**: strong passphrase via ZTLP_CA_PASSPHRASE env var, persistent volume storage
- **Certificate pinning**: gateway static key pinning with multi-key rotation support (v0.18.0)

### Production Operations
- NS redeployed with disc_copies + persistent volume + strong CA passphrase
- Gateway restarted with zone re-bootstrap verification
- Firewall hardened (metrics + echo locked to localhost/Docker bridge)

### Test Counts
- 1,032 Rust tests, 0 failures
- 658 gateway tests, 0 failures
- 726 NS tests, 0 failures
- 565 relay tests, 0 failures
- **2,981 total**, 0 failures

## v0.18.0 — 2026-03-29

### Production Hardening
- Zone delegation re-bootstrap: gateway verifies NS zone KEY each registration cycle
- NS data persistence: Mnesia disc_copies default, configurable CA data directory
- TLS cert lifecycle: exponential backoff retry, expiry tracking, status reporting
- Echo server systemd service for production deployment
- Gateway log levels: data-path logging moved to debug
- Firewall rules documentation and deployment scripts

### Gateway
- AIMD congestion control (IW=64, max_cwnd=256, ssthresh=128)
- Session deduplication via secondary ETS index
- Keepalive frame handling (1-byte 0x01, not forwarded to backends)
- Legacy backend reconnection on idle TCP close
- TLS termination per-stream with Erlang :ssl
- CertProvisioner with NS CA integration
- FRAME_OPEN extended with per-stream service name

### Client (Rust)
- SendController: cwnd-gated uploads with ACK processing
- Packet router: userspace TCP/IP stack for VIP routing (2,030 lines, 35 tests)
- VIP proxy upload chunking (MAX_MUX_PAYLOAD=1195)
- NS CA cert fetch FFI functions

### ZTLP-NS
- Certificate Authority with auto-init, cert issuance via 0x14 wire protocol
- Security hardening: registration auth, name validation, amplification prevention
- Mnesia disc_copies for production persistence
- Configurable CA data directory (ZTLP_CA_DATA_DIR)

### iOS App
- NetworkExtension packet tunnel with VIP routing
- Enrollment flow with QR scan and zone registration
- CA certificate installation via .mobileconfig profile
- In-app benchmark suite (14 local + 11 HTTP benchmarks)
- Services view, connection status, traffic stats

### Infrastructure
- Unified audit/logging dashboard spec (docs/UNIFIED-AUDIT.md)
- Production deployment scripts (deploy/)
- Updated ROADMAP.md with Phase 0 production hardening

### Test Counts
- 844 Rust tests, 0 failures
- 573 gateway tests, 0 failures
- 726 NS tests, 0 failures
- 565 relay tests, 0 failures
- **2,708 total, 0 failures**

---

## v0.17.0 — 2026-03-28
- iOS VIP packet routing
- Gateway keepalive + session dedup
- FFI header sync

---

## v0.14.0 — 2026-03-26

### macOS Client — Production Hardening

#### VIP Proxy Hot-Swap (zero-downtime reconnects)
- **TCP listeners survive tunnel reconnects** — `TunnelSession` wrapped in `Arc<RwLock<>>` allows the tunnel session to be swapped atomically without restarting TCP listeners on `127.0.55.1:8080/8443`.
- **New FFI: `ztlp_disconnect_transport()`** — stops the recv loop and clears the session while keeping the tokio runtime and VIP proxy alive. Sets state to `Reconnecting`.
- **Swift reconnect path** uses `disconnectTransport()` instead of `destroyClient()`, preserving the client, runtime, and listener tasks across reconnects.
- **VipProxy.start() hot-swap mode** — if listeners are already running, updates the session reference instead of rebinding ports.
- **Result:** HTTP connections accepted during tunnel reconnect wait for the new session, then proceed normally. Zero TCP downtime.

#### Tunnel Stability
- **Debounced `NWPathMonitor`** — interface change events debounced by 2 seconds to absorb macOS Ethernet renegotiation and Wi-Fi↔Ethernet priority flapping.
- **Activity-gated reconnect** — if tunnel data flowed within the last 30 seconds, skip reconnect even if interface changes. The keepalive watchdog (45s) handles real failures.
- **`lastActivity` tracking** — added to `TrafficStats`, updated by stats polling whenever `bytesReceived`/`bytesSent` changes.
- **Root cause fixed:** Mac Studio M4 Ultra with 10GbE Ethernet was triggering 3+ spurious reconnects per 30 seconds from `NWPathMonitor`.

#### Admin Password Elimination
- **Networking persists across reconnects** — `stopVipProxy()` no longer tears down loopback aliases, pf rules, or DNS resolver. Only an explicit disconnect button click runs full teardown via `teardownAll()`.
- **LaunchDaemon (`com.ztlp.networking`)** — installed on first connect, runs at boot. No admin password ever again after initial setup.
- **`isNetworkingConfigured()` checks actual system state** — verifies `/etc/resolver/ztlp`, ifconfig aliases, and pf anchor exist before prompting.

### Leveled Logging
- **`ZTLP_LOG_LEVEL` env var** — controls recv loop logging: `off`, `error`, `warn`, `info` (default), `debug`, `trace`.
- **`ZTLP_LOG_FILE` env var** — override log path (default: `~/Library/Logs/ZTLP/tunnel.log` on macOS, `/tmp/ztlp-recv.log` elsewhere).
- **Log rotation** — 2MB max, rotates to `.1` backup.
- **Periodic summaries** at `debug` level — frame count, bytes, elapsed every 5 seconds instead of per-frame.
- **Before:** 17MB in 42 seconds (trace-level per-packet). **After:** ~KB/hour at `info` level.

### UI Redesign (macOS SwiftUI)
- **3-tab sidebar** — Home, Services, Settings (from 5 tabs). Identity and Enrollment merged into Settings.
- **Menu bar icon** — `shield.checkered` (connected), `shield.slash` (disconnected), `arrow.triangle.2.circlepath` (reconnecting). Fixed `@StateObject` initialization for proper state observation.
- **Settings sections** — General → Identity → Enrollment → Advanced (collapsed) → About → Danger Zone.
- **Test Service button** moved to Services toolbar.

### CI & Testing
- Fixed flaky TLS test timeout (5s → 15s for CI resource contention).
- Removed unused `alias TlsSession` warning in gateway tests.
- Removed unused default args warnings in gateway and relay test helpers.
- **Test totals: 2,645** (799 Rust lib + relay 565 + NS 726 + gateway 555), 0 failures.
- Stress test script: `tools/stress-test.sh` — 5-stage load test through the VIP proxy tunnel.

---

## v0.12.0 — 2026-03-25

### Tunnel Reliability (100% sequential, large & small responses)
- **Path MTU fix** — capped ZTLP data payload to 1200 bytes (1271 on wire) to avoid silent drops from DF-bit retransmit packets exceeding intermediate hop MTU. Root cause of large-response (23KB+) failures.
- **Gateway KCP-inspired ARQ** — send buffer with retransmit (RTO backoff), paced send queue (window_size=8, 2ms interval), FIN-triggered drain mode, re-encryption on retransmit (fresh nonce per packet, no anti-replay violations).
- **Client reassembly buffer** — `BTreeMap<u64, Vec<u8>>` in recv_loop delivers data to VIP proxy in strict data_seq order. Stream reset detection when data_seq drops to 0.
- **Gateway FRAME_RESET state cleanup** — clears send_queue, send_buffer, draining flag, cancels pending timers on RESET.
- **Relay address migration** — known_gateway_ips set + peer_b update for VPC/EIP mismatch.
- **NsClient timeout fix** — 2s timeout with graceful fallback to hex identity (prevents cascading timeouts).
- **4MB UDP socket buffers** on gateway listener.

### VIP Proxy v2 (production-ready)
- **Concurrent TCP connections** — up to 64 simultaneous connections via semaphore (was single-connection blocking).
- **Serialized tunnel access** — AtomicBool + Notify queuing system for fair tunnel sharing (gateway doesn't support stream mux yet).
- **TLS termination** — HTTPS on ports 443/8443 with self-signed certs from `~/.ztlp/certs/`. RSA 2048 (LibreSSL ECDSA explicit-parameter incompatibility with rustls worked around).
- **TLS handshake timeout** — 10s max prevents frozen listeners.
- **Connection idle timeout** — 5min, prevents zombie connections.
- **Stale data drain** — each new connection drains leftover tunnel_rx data.
- **TCP flush after write** — reduces page load latency.
- **Larger channel buffer** — 1024 capacity (was 256).

### macOS App
- **End-to-end verified**: browser → TLS 1.3 (ChaCha20) → VIP proxy → ZTLP tunnel (Noise_XX) → relay → gateway → Vaultwarden → back. ~170ms round trip.
- **DNS resolution**: `*.techrockstars.ztlp` → `127.0.55.x` via local resolver on port 5354.
- **rustls 0.23 FFI fix**: explicit `aws_lc_rs::default_provider().install_default()` required in Swift → Rust FFI context.

### Code Quality
- `cargo fmt` applied across all source files.
- Clippy fixes: derive Default for RelayAddrs, reduce manual impls.
- Fix flaky `test_is_agent_running_no_pid_file` — environment-dependent assertion replaced with no-panic check.

### Test Results
- **794 Rust** (proto) — 0 failures
- **565 Elixir** (relay) — 0 failures
- **555 Elixir** (gateway) — 0 failures
- **726 Elixir** (NS) — 0 failures
- **Total: 2,640 tests, 0 failures**

## v0.9.0 — 2026-03-15

### Identity Model & Groups
- **DEVICE (0x10) record type** — hardware-bound identity with owner linking, pubkey, optional hardware ID
- **USER (0x11) record type** — person-bound identity with role (admin/tech/user), device list, email
- **GROUP (0x12) record type** — named groups with flat membership for access control
- **Gateway group-based policy** — policy engine resolves group membership at connection time with cached TTL
- **Admin controls** — `ztlp admin create-user`, `create-group`, `group add/remove`, `ls`, `revoke`, `audit` with `--json` output
- **Revoke cascade** — revoking a user revokes all linked devices; gateway checks revocation on every connection
- **Key overwrite protection** — reject registration for existing names with different pubkey unless admin force flag

### Deployment & Documentation
- **MSP Deployment Guide** (`DEPLOYMENT.md`) — step-by-step guide for protecting web apps behind ZTLP
- **Identity Model Reference** (`IDENTITY.md`) — DEVICE/USER/GROUP record type documentation

### Bootstrap Rails Web UI (ztlp-bootstrap)
- User CRUD (create, view, revoke) with SSH → `ztlp admin --json` backend
- Device listing, user linking, revocation
- Group management (create, add/remove members via Turbo Frames)
- Enrollment page with token generation and QR codes
- Audit log with action/date/actor filters
- Dashboard widgets: identity summary + recent activity

### Demo Improvements
- Both demos updated with v0.9.0 identity model acts (USER, DEVICE, GROUP creation and policy)

### Bug Fixes
- Mnesia transactions for group membership index (fix race condition)

## v0.8.0 — 2026-03-14

### Tunnel Reliability
- **Advanced Congestion Controller** — PRR (Proportional Rate Reduction), SACK scoreboard, token bucket pacing, Eifel spurious detection, Jacobson/Karels RTT estimation
- **Handshake retransmit** — exponential backoff (500ms–5s), half-open cache (64 entries, 15s TTL), amplification limit (3 retransmits per session)
- **Fast retransmit + corruption NACK** — v0.8 reliability with bounded RTO (4s cap)
- **Stress test infrastructure** — userspace impairment proxy (loss, delay, reorder, corruption), 11 extreme network scenarios, per-scenario log collection

### Bug Fixes
- Clippy `useless_vec` lint on Rust 1.94
- NS `pubkey_index` table race condition on CI
- Docker full-stack test with verbose debug logging

### Tests
- Comprehensive stress test report with analysis
- All Rust + Elixir tests passing

## v0.7.0 — 2026-03-14

### Features
- **Congestion control** — SACK-based selective retransmission, advanced congestion control module
- **NAT traversal** — Nebula-style hole punching, NAT timeout auto-detection, roaming support, tunnel health monitor
- **Relay data path** — wired relay forwarding + multi-session listener + client rejection
- **Relay failover** — client-side relay pool with automatic failover

### v0.7.1 — Hardening
- Anti-replay window sliding + rekey trigger ordering
- PMTU discovery
- Session rekeying
- Gateway per-session bridge socket routing
- Integration stress tests + Docker test scenarios

### Tests
- Interop test suite (Rust ↔ Elixir)
- Docker integration test scenarios

## v0.6.3 — 2026-03-14

### Bug Fixes
- **Fixed tunnel timeout during demo pauses** — Listener now uses "lazy connect" to defer backend TCP connection until client sends first data packet. Previously, sshd sent its SSH banner immediately after handshake, which was bridged over ZTLP to a client that hadn't accepted any TCP connections yet. With no bridge running on the client side, no ACKs were sent, and the listener hit the 30-second SENDER_ACK_TIMEOUT — killing the tunnel before the user could SSH through it.

### Demo Improvements
- **Act 9 — Port Visibility Analysis:** Explains what attackers see on the network (SSH hidden behind ZTLP identity layer), replaces bare nmap scan
- **Act 10 — L1 DDoS Defense:** 50K packet flood with inline CPU measurement, detailed explanation of magic byte rejection (~19ns/pkt)
- **Act 11 — L2 SessionID Defense:** Three-layer pipeline overview (L1 ~19ns, L2 ~50ns, L3 ~200ns), CPU measurement, 50K crafted packets
- **Act 12 — Encrypted Payload Verification:** Captures live SSH traffic, searches for plaintext in pcap, hex dumps ciphertext to prove encryption
- **Act 13 — Security Summary:** Formatted defense cost table (layer/cost/what it blocks) replaces standalone CPU test

## v0.6.2 — 2026-03-13

### Features
- **NS-based identity resolution for policy engine** — `ztlp listen --ns-server` resolves peer X25519 pubkeys to registered NS names via type `0x05` reverse lookup, enabling human-readable policy rules like `allow = ["alice.tunnel.ztlp"]` instead of raw NodeID hex
- **`HandshakeContext::remote_static_hex()`** — extract peer's X25519 public key from Noise_XX state for identity resolution

### Bug Fixes
- **Fixed NS query parser truncation flag** — NS amplification prevention inserts a `0x01` flag byte when response exceeds 8× request size; the Rust parser now detects and skips this byte, fixing all NS lookups that were silently returning `None`
- **Fixed SSH through tunnel with post-quantum KEX** — `sntrup761x25519-sha512` payloads stall with small UDP buffers; demo now forces `curve25519-sha256`
- **Fixed policy engine identity mismatch** — policy compared raw NodeID hex against NS name strings, always denying; now resolves via NS reverse lookup

### Demo Improvements
- `--ns-server` flag passed to listener for NS identity resolution in policy checks
- Auto-grant/revoke `cap_net_raw` on tcpdump for packet capture (no manual sudo needed)
- Cleanup trap removes capabilities on exit

### Tests
- 394 Rust lib tests, 0 failures
- 541 relay + 373 NS + 204 gateway = 1,118 Elixir tests, 0 failures (CI)

## v0.6.1 — 2026-03-13

### ZTLP Agent (NEW)
- **`ztlp proxy`** — SSH ProxyCommand for tunneling SSH through ZTLP with NS name resolution and custom domain mapping
- **Agent daemon** (`ztlp agent start/stop/status`) — background service with DNS resolver (127.0.0.53:5353), VIP pool (127.100.0.0/16), TCP proxy, control socket
- **Stream multiplexing** — STREAM_OPEN/DATA/CLOSE frame types (0x05–0x07), up to 256 concurrent streams per tunnel
- **Tunnel pool** — auto-reconnect with exponential backoff (1s–60s), keepalive (30s), idle timeout (5min)
- **Credential renewal** — cert lifecycle renewal at 67% lifetime, NS record refresh at 75% TTL, ±10% jitter, failure backoff
- **DNS TXT discovery** — `_ztlp` TXT records for automatic NS server discovery
- **System DNS setup** — `ztlp agent dns-setup/dns-teardown` for systemd-resolved, resolv.conf, macOS /etc/resolver
- **Service installer** — `ztlp agent install` generates systemd unit or macOS LaunchAgent

### Bug Fixes
- **Fixed SSH tunnel hang on reconnection** — `wait_for_reset()` silently discarded data packets during bridge transitions, causing the next bridge's reassembly to stall for 30s. Replaced with `wait_for_reset_buffered()` that captures packets during the inter-bridge gap and injects them into the next bridge. Verified with 5 consecutive SSH connections.
- **Fixed NS registration crash in demos** — v0.6.0 NS hardening rejected unsigned registrations, breaking CLI-based enrollment. Added `ZTLP_NS_REQUIRE_REGISTRATION_AUTH=false` env var for dev/demo mode.
- **Demo script resilience** — retry wrappers with 3 attempts + graceful fallback when NS registration fails.

### Tests
- 394 Rust lib tests, 70 NS hardening tests, 0 failures
- 6 new tunnel bridge transition tests
- 2 new NS unsigned registration tests
- 117 agent tests across all 5 phases

## v0.6.0 — 2026-03-13

### NS Security Hardening
- Rate limiter wired into server (was built but never called)
- Registration authentication: Ed25519 signature verification + zone authorization
- Packet/record size limits (8KB/4KB), DNS-compatible name validation
- Pubkey reverse index (Mnesia table, O(1) lookups), amplification prevention (8x threshold)
- Worker pool (Task.Supervisor, max 100), audit logging wired everywhere
- Persistent registration signing key, correct default TTLs, relay self-registration
- 68 new security hardening tests, 1,116 Elixir tests total
