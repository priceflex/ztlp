# Cross-Domain Trust & Federation Administration

Status: Design (tracked on Blitz board as `FED-1`..`FED-4`).

## 1. Goal

Allow an administrator of one ZTLP domain (e.g., `company-a.example.ztlp`, hosting `powerbooks.company-a.example.ztlp`) to establish, test, scope, and revoke trust with a second ZTLP domain (e.g., `company-b.example.ztlp`) so authorized users or groups from Company B can access specific services in Company A — **without**:
- re-enrolling end-user laptops or phones,
- manually copying certificates or keys between gateways, or
- exposing every internal service in Company A to every user in Company B.

---

## 2. Canonical Naming & Shorthand (Verified Against Existing Code)

ZTLP's Name Server and Admin Panel already define canonical DNS-style NS record names:

| Entity | Canonical NS Record Name (Wire / Policy) | Human / Admin UI Shorthand | Source in Code |
|---|---|---|---|
| **User** | `alice.users.company-b.example.ztlp` | `alice@company-b.example.ztlp` | `admin/app/models/user.rb:23` |
| **Group** | `bookkeepers.groups.company-b.example.ztlp` | `company-b.example.ztlp:bookkeepers` (also accepts `group:bookkeepers@company-b.example.ztlp`) | `admin/app/models/group.rb:14`, `proto/src/policy.rs:30` |
| **Service** | `powerbooks.company-a.example.ztlp` | `powerbooks.company-a.example.ztlp` | `admin/app/models/service.rb` |

**Design rule:**
- **Accept both** canonical NS names and human shorthand in the Admin Panel UI and CLI (`alice@company-b.example.ztlp` -> `alice.users.company-b.example.ztlp`; `company-b.example.ztlp:bookkeepers` -> `bookkeepers.groups.company-b.example.ztlp`).
- **Store and query canonical NS names** on the wire, in NS records, and in gateway policy evaluation so there is zero ambiguity between users, groups, and services.
- **Display domain-first group badges** (`company-b.example.ztlp:bookkeepers`) in Service Access lists so admins immediately see which external organization owns a group.

---

## 3. Two-Layer Trust Model (Least Privilege)

Separating **lookup trust** from **service authorization** prevents over-broad access:

### Layer 1: Domain Lookup Trust (Name Server Federation)
- Establishes cryptographic trust between two domains' Name Servers.
- Stores:
  - `domain`: foreign zone name (e.g. `company-a.example.ztlp`, unique per local zone)
  - `ns_endpoints`: **plural** ordered list of `ip:port` or `host:port` (e.g. `["203.0.113.10:23096", "203.0.113.11:23096"]`) for HA/failover
  - `ns_pubkey_hex`: 64-char Ed25519 public key of the foreign NS (pins cryptographic trust so answers cannot be spoofed or MITM'd even if an IP changes)
  - `lookup_secret_enc`: optional revocable 256-bit shared secret (encrypted at rest in Admin DB / NS config) used to authenticate cross-NS lookups (interoperates with `GH-143` Part B signed/authenticated NS lookups so random scanners still get zero answers)
  - `direction`: `inbound` (they can reach our selected services), `outbound` (our users can look up & reach their services), or `mutual` (two-way)
  - `status`: `active`, `paused`, or `revoked`
  - `last_verified_at` / `last_verify_status`: cached health probe result per NS endpoint

### Layer 2: Per-Service External Access (Gateway Policy)
- Trusting `company-b.example.ztlp` **does not** grant any Company B user access to any Company A service by default.
- On `powerbooks.company-a.example.ztlp` -> **Access**, Company A's admin explicitly adds either:
  - a federated group: `company-b.example.ztlp:bookkeepers` (`bookkeepers.groups.company-b.example.ztlp`), or
  - a specific federated user: `alice@company-b.example.ztlp` (`alice.users.company-b.example.ztlp`).
- Company A's gateway verifies the connecting device's identity key and group membership against Company B's pinned `ns_pubkey_hex` (via Company A's home NS federation resolver) before allowing the tunnel/HTTP request.

---

## 4. End-to-End Lookup & Connection Flow

Example: `alice@company-b.example.ztlp` (member of `company-b.example.ztlp:bookkeepers`) opens `https://powerbooks.company-a.example.ztlp`.

1. **Agent Lookup (Zero Re-Enrollment):**
   - Alice's agent sees `.ztlp` suffix and queries her own home NS (`company-b.example.ztlp`) — no changes or re-enrollment needed on Alice's laptop.
2. **Home-NS Federated Forwarding & Verification:**
   - Company B's home NS sees `company-a.example.ztlp` is an `active` outbound/mutual trusted domain.
   - Company B's NS queries Company A's `ns_endpoints` (trying primary, failing over to secondary on timeout), attaching the lookup auth proof (`lookup_secret` HMAC or signed NS-to-NS query).
   - Company B's NS cryptographically verifies Company A's signed `SVC`/`KEY` answer against Company A's pinned `ns_pubkey_hex`, caches it up to TTL (capped at e.g. 60s), and returns the verified answer to Alice's agent.
3. **Direct/Relayed QUIC + Noise_XX Handshake:**
   - Alice's agent dials Company A's gateway using the verified `SVC` record and QUIC certificate pin.
4. **Gateway Federated Identity & Group Verification:**
   - Company A's gateway sees Alice's device identity belongs to trusted inbound/mutual domain `company-b.example.ztlp`.
   - Company A's gateway asks Company A's home NS to verify:
     1. Alice's device public key is currently active and owned by `alice.users.company-b.example.ztlp` (verified against Company B's pinned `ns_pubkey_hex`).
     2. `alice.users.company-b.example.ztlp` is a member of `bookkeepers.groups.company-b.example.ztlp` (verified against Company B's pinned `ns_pubkey_hex`, cached for short TTL e.g. 60s).
   - Policy matches `company-b.example.ztlp:bookkeepers` -> gateway admits Alice to PowerBooks and injects `X-ZTLP-Admin-Email` / `X-ZTLP-Group: company-b.example.ztlp:bookkeepers`.
5. **Instant Revocation:**
   - **Revoke one user:** Company B removes Alice from `bookkeepers` (or revokes her device). Within cache TTL (<= 60s), Company A's gateway rejects new sessions.
   - **Revoke entire partner domain:** Either Company A or Company B clicks **Pause** or **Revoke** on the Trusted Domain in their Admin Panel. Lookups and federated verifications stop immediately; rotating the `lookup_secret` also invalidates any stale credentials.

---

## 5. Admin Panel UX ("Trusted Domains")

1. **Navigation:** Zone -> **Trusted Domains** (`/trusted_domains`).
2. **Export Our Trust Bundle (1-click):**
   - Generates a copyable signed/structured Trust Bundle (`ztlp-trust-v1:...` base64 JSON) containing:
     - `domain`: local zone name
     - `ns_endpoints`: all configured NS `ip:port` entries (plural)
     - `ns_pubkey_hex`: local zone's Ed25519 NS public key
     - `lookup_secret`: freshly generated 32-byte revocable secret (shown once, stored encrypted)
     - `expires_at` (optional pairing hint)
3. **Import Peer Trust Bundle (or Manual Entry):**
   - Paste peer's Trust Bundle (auto-fills domain, plural NS endpoints, pubkey, secret) OR enter fields manually.
   - Choose `direction` (`Outbound`, `Inbound`, or `Mutual`).
   - Click **Test Trust**: panel probes EVERY NS endpoint in `ns_endpoints`, verifies the peer's signed response against `ns_pubkey_hex`, and displays per-endpoint status (e.g., `2/2 NS reachable & signature verified`).
4. **Ongoing Management:**
   - Edit `ns_endpoints` (add/remove/reorder IPs without breaking trust).
   - **Rotate Secret** (with optional grace overlap or immediate cutover).
   - **Pause / Resume / Revoke** toggle.
5. **Service Access Integration (`services/:id`):**
   - In the Service Access form, add a **"Trusted Domain Access"** picker alongside local groups/users:
     - Pick Trusted Domain (e.g. `company-b.example.ztlp`)
     - Enter/pick external group (`company-b.example.ztlp:bookkeepers`) or external user (`alice@company-b.example.ztlp`)
     - Panel normalizes to canonical NS name (`bookkeepers.groups.company-b.example.ztlp` / `alice.users.company-b.example.ztlp`) and saves the policy rule.

---

## 6. Phased Implementation Plan (Blitz Cards `FED-1`..`FED-4`)

- **`FED-1` (Epic — Tracking):** Cross-domain trust administration umbrella.
- **`FED-2` (Phase 1 — Admin Panel & Data Model):**
  - `trusted_domains` DB table (`zone_id`, `domain`, `ns_endpoints` JSON array, `ns_pubkey_hex`, encrypted `lookup_secret`, `direction`, `status`, `last_verified_at`, `last_verify_error`).
  - Admin Panel `/trusted_domains` CRUD, 1-click Export/Import Trust Bundle, multi-NS live `Test Trust` probe, Rotate Secret, Pause/Revoke.
  - Publish signed `TRUST` config record to the local NS (`ZtlpNs`) whenever a trusted domain is created/updated/paused/revoked.
- **`FED-3` (Phase 2 — Name Server Federation & Multi-NS Forwarding):**
  - `ns/`: store trusted peer domain configs (domain -> `[ns_endpoints]`, `ns_pubkey_hex`, `lookup_secret`, direction, status).
  - Forward/failover lookups for active outbound/mutual trusted domains across plural `ns_endpoints`, authenticate with `lookup_secret` (and signed NS query when `GH-143` Part B is enabled), cryptographically verify signed replies against pinned `ns_pubkey_hex`, and cache with bounded TTL (<= 60s).
  - Enforce inbound lookup authorization: only answer foreign-domain lookup requests from active inbound/mutual trusted peers when federation auth is enabled.
- **`FED-4` (Phase 3 — Per-Service External Access & Gateway Enforcement):**
  - Admin Panel Service Access UI: allow granting `company-b.example.ztlp:bookkeepers` (group) or `alice@company-b.example.ztlp` (user), normalizing to canonical `*.groups.<domain>` / `*.users.<domain>`.
  - `proto/src/policy.rs` + `proto/src/gateway_ns_verify.rs`: accept `domain:group` shorthand alongside `group:name@domain` / `name.groups.domain`, resolve foreign device ownership & group membership through the home NS's federated lookup, and enforce short TTL caching + immediate rejection on trust pause/revocation.
  - End-to-end interop test: Company B user in `bookkeepers` accesses Company A `powerbooks` service; non-member is denied; pausing/revoking trust cuts off access immediately.
