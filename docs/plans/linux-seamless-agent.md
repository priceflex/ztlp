# LNX-1: Linux Privilege and DNS Architecture — Parity with macOS port_broker and seamless SSH

**Status:** DESIGN AGREED 2026-12-29
**Author:** Hermes (research for LNX-1 card)
**Scope:** Linux desktop/laptop agent privilege model, split-DNS integration, 1-step enrollment, and seamless SSH CA architecture. Parity with macOS `port_broker.rs` and Windows per-user agent design.
**Base:** v0.42.x, commit `5ff553cc` on `origin/main`

---

## Executive Summary

The Linux ZTLP agent currently runs as **root** in a single systemd unit (`/etc/systemd/system/ztlp-agent.service`) with `CAP_NET_BIND_SERVICE`, owning `/var/lib/ztlp/.ztlp/`. This creates two problems:

1. **No per-user identity isolation:** All users share one root-owned identity and one control-plane bearer token. The `linux_daemon.rs` token-sharing logic (ACL grant to the graphical-session user) is a workaround, not a security boundary.
2. **No parity with macOS/Windows:** macOS runs a per-user agent in `~/.ztlp` (0700/0600) with a minimal root port broker (`org.ztlp.machine`) handing over listening sockets via `SCM_RIGHTS`. Windows (post-2026-10-29 plan) runs a per-user unelevated agent with a one-time elevated machine-setup.

**LNX-1 design:** Split the Linux agent into **two units**:

- **`ztlp-helper.service`** (root, minimal): owns privileged VIP ports 80/443/22, runs the local split-DNS stub on `127.0.0.53:5353`, listens on a Unix socket `/run/ztlp/helper.sock` (mode 0666) for per-user bind/mint requests. Implements the **same SO_PEERCRED UID ownership model** as macOS `port_broker.rs` (per-VIP claim map, generation-checked reclaim, MINT verb for leaf certs).

- **`ztlp-agent@.service`** (per-user, unprivileged, `systemd --user`): owns `~/.ztlp` (0700/0600), generates the user's identity, dials the tunnel, proxies TCP via VIPs obtained from `ztlp-helper`, and authenticates to the helper over the Unix socket using `SO_PEERCRED`. The helper refuses any bind/mint for a `(VIP, port)` already claimed by a different UID.

**DNS:** `ztlp-helper` writes `/etc/systemd/resolved.conf.d/ztlp.conf` once at install (same as today), forwarding `~ztlp` queries to `127.0.0.53:5353`. No per-user DNS config needed — systemd-resolved is system-wide.

**Enrollment:** `ztlp enroll` (new CLI subcommand) prompts for a paste-token, auto-detects the NS/zone, enrolls the identity into `~/.ztlp`, installs/starts `ztlp-helper.service` (one `sudo` prompt), configures split-DNS, installs the local HTTPS CA into the system trust store (`/usr/local/share/ca-certificates` + `update-ca-certificates` + NSS `certutil` for Firefox), and verifies connectivity. One command, one `sudo` prompt.

**Seamless SSH (`ssh user@host.zone.ztlp`):** The NS (`ztlp-ns`) holds a per-zone **ZTLP SSH CA** (Ed25519, per D-8 decision) and mints short-lived OpenSSH user certificates (5-15 min TTL) carrying the verified ZTLP user identity + authorized group principals. The agent automatically loads the cert into `ssh-agent` before the connection. Target servers trust the CA via `TrustedUserCAKeys` and enforce principals via `AuthorizedPrincipalsFile`. No ProxyCommand, no manual flags — the VIP port-22 forwarding is transparent.

---

## 1. Linux Privilege Separation Model (parity with macOS `port_broker.rs`)

### 1.1 Current State

The existing Linux systemd unit (`dns_setup.rs::generate_systemd_unit`):

```ini
[Service]
Environment=HOME=/var/lib/ztlp
ExecStart=/usr/local/bin/ztlp agent start --foreground
AmbientCapabilities=CAP_NET_BIND_SERVICE
ProtectSystem=strict
ReadWritePaths=/var/lib/ztlp /run/ztlp
```

- Runs as **root** with `HOME=/var/lib/ztlp`.
- Owns the identity at `/var/lib/ztlp/.ztlp/identity.json` (0600).
- Shares the control-plane bearer token (`/var/lib/ztlp/.ztlp/agent.token`) with the graphical-session user via ACL (`linux_daemon.rs::share_token_with_gui_if_service`).
- Binds VIP ports 80/443/22 directly (root can bind <1024).

**Problem:** No per-user identity. One root-owned identity serves all users. The ACL grant is a workaround for the GUI, not a security boundary.

### 1.2 Target State: Two-Unit Model

#### Unit 1: `ztlp-helper.service` (root, minimal)

**Purpose:** Privileged port binding + DNS stub + cert minting. No identity, no tunnel, no user config.

**File:** `/etc/systemd/system/ztlp-helper.service`

```ini
[Unit]
Description=ZTLP Helper — Privileged Port Broker and DNS Stub
After=network-online.target systemd-resolved.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/ztlp-helper --foreground
Restart=always
RestartSec=5

# Security hardening
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
# /etc/resolv.conf may be a symlink to /run/systemd/resolve/resolv.conf;
# list both the file and its target so ProtectSystem=strict does not block
# fallback DNS writes (§2.3).
ReadWritePaths=/run/ztlp -/etc/systemd/resolved.conf.d /etc/resolv.conf -/run/systemd/resolve
RuntimeDirectory=ztlp
StateDirectory=ztlp
PrivateTmp=yes
ProtectKernelTunables=yes

# Only the capabilities needed
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN

[Install]
WantedBy=multi-user.target
```

**Responsibilities:**

1. **Bind VIP ports:** Listen on `/run/ztlp/helper.sock` (Unix socket, mode 0666). Accept `BIND <ip> <port>` requests from per-user agents. For each request:
   - Extract the caller's UID via `SO_PEERCRED` (Linux) or `getpeereid` (BSD/macOS).
   - Validate the `(ip, port)` is in the ZTLP VIP range (127.100.0.0/16, excluding 127.100.255.0/24).
   - Check the per-UID VIP ownership map (see §1.3). If `(ip, port)` is owned by a different UID, refuse with `ERR vip_owned_by_another_user`.
   - If free or owned by the same UID, bind the listener, hand over the fd via `SCM_RIGHTS`, and wait for the agent's ACK.
   - Promote the claim from `Pending` to `Active` once the ACK arrives.

2. **Mint leaf certs:** Accept `MINT <fqsn>` requests. Validate the FQSN (must be a valid `.ztlp` hostname, no wildcards, no path traversal). **Authorize the request against root-owned enrollment metadata:** before minting, the helper checks the requested FQSN against `/etc/ztlp/enrollment/<uid>/allowed-fqsns` (root:root, 0644). Only the helper (running as root) may write these files; a user agent cannot modify them. Mint a short-lived leaf cert + key signed by the intermediate CA (held in the helper's memory or loaded from `/etc/ztlp/ca/intermediate.key.enc`). Return the PEM over the socket. The intermediate key NEVER leaves the helper process.

3. **DNS stub:** Bind UDP `127.0.0.53:5353` and run the ZTLP DNS resolver (answers A/AAAA/CNAME for `*.zone.ztlp` from the NS). On resolving a name, the helper allocates a VIP, queries the NS for the SVC record, and writes the allocation to `/run/ztlp/vip-map/<fqsn>` (root-owned). The helper then sends a `LISTEN_REQUEST` message over `/run/ztlp/helper.sock` to the authenticated user agent (matched by the ZTLP identity in the enrollment record). The agent receives the VIP + peer info, starts a TCP proxy listener on that VIP:port, and sends a `LISTEN_ACK` back. Only after the ACK does the helper return the DNS answer with the allocated VIP.

   **Multi-user DNS model:** LNX-2 targets the single-active-enrolled-user workstation model (matching macOS). Per-user VIP/DNS isolation is implemented by: (a) running a per-user DNS stub on a unique port when multiple enrolled users are detected, or (b) mapping queries to the single active desktop user's UID via `/run/ztlp/vip-map/<fqsn>` metadata. When multi-user isolation is enabled, the helper resolves the requester UID via `SO_PEERCRED` (socket peer), cgroup (login session), or policy metadata and refuses conflicting claims with `ERR vip_owned_by_another_user`. The helper's DNS stub is system-wide (systemd-resolved), but the VIP allocation map is UID-scoped; the helper writes `(VIP, port, UID)` to `/run/ztlp/vip-map/<fqsn>` and validates ownership before returning the DNS answer. This prevents User B from claiming a VIP already held by User A. If a second user enrolls on the same machine, the helper detects multiple enrollment records under `/etc/ztlp/enrollment/<uid>/` and switches to per-user DNS isolation mode (each user gets a dedicated DNS stub or a UID-aware resolver policy).

4. **Split-DNS config:** At startup, write `/etc/systemd/resolved.conf.d/ztlp.conf`:

   ```ini
   # Managed by ztlp-helper — do not edit manually
   # Remove with: ztlp agent dns-teardown
   [Resolve]
   DNS=127.0.0.53:5353
   Domains=~ztlp
   ```

   Then `systemctl restart systemd-resolved` (or `resolvectl reload`).

5. **Ownership tracking:** Maintain a per-UID `(VIP, port) -> claim` map in memory (same as macOS `port_broker.rs::VipOwnershipMap`). Claims transition `Pending -> Active` on ACK. On agent disconnect without ACK, release the claim. On agent restart (same UID), allow rebind over an `Active` claim (transition to `Pending` with a fresh generation, restore `Active` on failure).

**Binary:** `/usr/local/bin/ztlp-helper` (new Rust binary, `proto/src/bin/ztlp-helper.rs`). Reuses the existing `port_broker.rs` logic (bind, ownership map, reclaim probe, MINT verb) and `dns.rs` (resolver). No identity, no tunnel, no agent.toml.

#### Unit 2: `ztlp-agent@.service` (per-user, unprivileged)

**Purpose:** Per-user identity, tunnel, TCP proxy, control socket.

**File:** `/usr/lib/systemd/user/ztlp-agent@.service` (template unit, instantiated per user via `systemctl --user start ztlp-agent@1000.service`).

```ini
[Unit]
Description=ZTLP Agent — Encrypted Network Overlay (user %i)
After=network-online.target ztlp-helper.service
Wants=network-online.target

[Service]
Type=simple
Environment=HOME=%h
Environment=ZTLP_HELPER_SOCKET=/run/ztlp/helper.sock
ExecStart=/usr/local/bin/ztlp agent start --foreground --helper-socket ${ZTLP_HELPER_SOCKET}
Restart=always
RestartSec=5

# Security hardening
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=%h/.ztlp
RuntimeDirectory=ztlp
StateDirectory=ztlp
PrivateTmp=yes

[Install]
WantedBy=default.target
```

**Responsibilities:**

1. **Load identity:** Read `~/.ztlp/identity.json` (0600, user-owned). Generate if missing (first-run enrollment, see §3).

2. **Dial tunnel:** Establish a Noise_XX tunnel to the NS/gateway using the user's identity. Maintain the tunnel (keepalive, reconnect).

3. **Bind VIPs:** For each ZTLP name the user wants to reach (on-demand, via DNS resolution), request a VIP:port from `ztlp-helper` over the Unix socket. The helper binds the privileged port (if <1024) and hands over the fd. The agent accepts on the fd directly — the helper never sees any traffic.

4. **TCP proxy:** For each VIP, run a TCP proxy that accepts local connections, establishes a ZTLP tunnel stream to the target, and pipes bytes. No ProxyCommand — the VIP is a real loopback address.

5. **Control socket:** Listen on `/run/user/<uid>/ztlp/control.sock` (mode 0600, user-owned). Accept CLI commands (`ztlp agent status`, `ztlp agent stop`, etc.). Authenticate via the user's own bearer token (`~/.ztlp/agent.token`, 0600).

6. **SSH cert loading (seamless SSH, see §4):** Before an outbound SSH connection to `host.zone.ztlp`, request a short-lived OpenSSH user cert from the NS (via the agent's tunnel), load it into `ssh-agent`, and let `ssh` pick it up automatically.

**Binary:** `/usr/local/bin/ztlp` (existing CLI + agent daemon, no changes to the agent loop — it already runs unprivileged on macOS/Windows).

**Socket path:** `/run/ztlp/helper.sock` (helper-owned, mode 0666). The agent connects, sends `BIND <ip> <port>\n`, receives `OK\n` + the listening socket fd, sends one ACK byte (`A`). The helper keeps its copy open until the ACK, then closes.

### 1.3 Per-UID VIP Ownership (parity with macOS GH-133 fix)

The helper's ownership map prevents UID B from stealing UID A's VIP:

```rust
type VipOwnershipMap = HashMap<(Ipv4Addr, u16), VipClaimState>;

enum VipClaimState {
    Pending { uid: u32, gen: u64 },
    Active { uid: u32, gen: u64 },
}
```

- **New claim:** `(ip, port)` is free → insert as `Pending { uid, gen }`. On successful handover + ACK, promote to `Active { uid, gen }`.
- **Same-UID rebind:** `(ip, port)` is owned by the same UID → allowed. If `Active`, transition to `Pending { uid, new_gen }` (prevents a concurrent reclaim probe from removing it mid-flight). On failure, restore `Active { uid, prev_gen }`.
- **Different-UID claim:** Refuse with `ERR vip_owned_by_another_user`.
- **Reclaim probe:** If `(ip, port)` is owned by a different UID and the owner is dead (agent crashed without releasing), the caller may probe by re-binding. If the probe bind succeeds (nobody is listening), the record is dead → remove it and allow the new claim. If the probe bind fails (AddrInUse), the owner is still alive → refuse.

**Generation counter:** A monotonic `AtomicU64` ensures that a stale reclaim probe (which snapshotted `(uid, gen)` before a blocking bind) cannot remove a record that was re-acquired or rebound while the probe was in flight.

**Implementation:** Reuse the existing `port_broker.rs` logic (lines 140–330). The helper is the Linux port of the macOS `org.ztlp.machine` broker.

### 1.4 SO_PEERCRED UID Extraction

The helper extracts the caller's UID from the Unix socket connection:

```rust
#[cfg(target_os = "linux")]
fn peer_uid(sock: &UnixStream) -> io::Result<u32> {
    unsafe {
        let mut cred: libc::ucred = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        if libc::getsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        ) != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(cred.uid)
    }
}
```

**Security boundary:** The socket is mode 0666 (world-connectable), but the **request validation + UID ownership check** is the security boundary — not the socket mode. Any local user can connect, but they can only bind VIPs they own (or free VIPs). They cannot impersonate another user's identity or steal their VIPs.

**Existing precedent:** macOS `port_broker.rs` already uses `SO_PEERCRED` (line 637) and the ownership map (lines 140–330). The Linux helper is a direct port.

---

## 2. Linux Split-DNS Integration

### 2.1 Current State

`dns_setup.rs::setup_systemd_resolved` writes `/etc/systemd/resolved.conf.d/ztlp.conf`:

```ini
[Resolve]
DNS=127.0.0.53:5353
Domains=~ztlp
```

Then instructs the user to run `sudo systemctl restart systemd-resolved`.

**Problem:** The per-user agent cannot write to `/etc/systemd/resolved.conf.d/` (requires root). The current root agent does it, but the per-user model needs the helper to do it.

### 2.2 Target State: Helper Owns DNS Config

The `ztlp-helper` service (root) writes the DNS drop-in at startup:

1. **Check if already configured:** If `/etc/systemd/resolved.conf.d/ztlp.conf` exists and contains `DNS=127.0.0.53:5353`, skip.
2. **Write the drop-in:** Create `/etc/systemd/resolved.conf.d/ztlp.conf` with the content above.
3. **Reload systemd-resolved:** Run `systemctl restart systemd-resolved` (or `resolvectl reload` if available).

**Verification:** After restart, `resolvectl status | grep ztlp` should show the `~ztlp` domain routed to `127.0.0.53:5353`.

**Teardown:** `ztlp agent dns-teardown` (CLI, requires `sudo`) removes the drop-in and restarts `systemd-resolved`. The helper does NOT auto-remove on shutdown — the DNS config is persistent across agent restarts.

### 2.3 Fallback: `/etc/resolv.conf` (non-systemd-resolved systems)

If systemd-resolved is not present (rare on modern distros), the helper falls back to a local DNS forwarder on port 53:

1. **Read `/etc/resolv.conf`:** Check if it already contains a `nameserver 127.0.0.1` line with a `# ZTLP agent DNS` comment.
2. **Prepend:** If not present, prepend `nameserver 127.0.0.1` + the comment (so the helper forwarder is tried first).
3. **Bind port 53:** The helper starts a UDP/TCP listener on `127.0.0.1:53` (requires `CAP_NET_BIND_SERVICE` or `AUTH_CAP_DNS`). The forwarder answers `.ztlp` queries from its own resolver (same logic as the 5353 stub) and forwards all other queries to the upstream nameservers listed later in `/etc/resolv.conf`.
4. **No reload needed:** `/etc/resolv.conf` is read on every query.

**Security:** The helper's write permission to `/etc/resolv.conf` is granted by the systemd unit's `ReadWritePaths=` directive (runs as root). The unit includes:

```ini
[Service]
ReadWritePaths=/etc/resolv.conf /etc/systemd/resolved.conf.d
```

If `/etc/resolv.conf` is a symlink (e.g., to `/run/systemd/resolve/resolv.conf`), the helper writes to the symlink target and creates a static copy. The install step ensures `/etc/systemd/resolved.conf.d` exists and is writable before the helper starts (via `mkdir -p /etc/systemd/resolved.conf.d`). The `ProtectSystem=strict` sandbox is configured to allow writes to these paths.

### 2.4 macOS `/etc/resolver/` (for reference)

macOS uses per-domain resolver files: `/etc/resolver/ztlp` contains `nameserver 127.0.0.53`. The agent writes this at startup (requires root). Teardown removes the file.

**Not relevant for Linux** — Linux uses systemd-resolved or `/etc/resolv.conf`, not `/etc/resolver/`.

---

## 3. One-Step Interactive `ztlp enroll` Paste-Token UX

### 3.1 Current State

Enrollment is split across two commands:

1. `sudo ztlp agent install` (installs the systemd unit, requires root).
2. `ztlp setup --token <token>` (enrolls the identity, writes `~/.ztlp/`).

**Problem:** Two commands, two prompts (one for `sudo`, one for the token). The user must know the order.

### 3.2 Target State: `ztlp enroll` (one command, one `sudo` prompt)

**New CLI subcommand:** `ztlp enroll`

**Flow:**

```bash
$ ztlp enroll
Paste your enrollment token (or ztlp://enroll/... URI):
[User pastes token]

→ Enrolling as alice workstation-1.example.ztlp
→ Generating identity...
  → Level 1: software key (encrypted at rest)
  ✓ Identity saved to /home/alice/.ztlp/identity.json
    NodeID: abc123...

→ Registering with namespace server...
  ✓ Device registered (KEY + SVC records)

→ Installing ZTLP helper service...
  [sudo prompt]
  ✓ ztlp-helper.service installed and started
  ✓ Split-DNS configured (systemd-resolved)

→ Installing local HTTPS CA...
  ✓ Root CA added to system trust store (/usr/local/share/ca-certificates)
  ✓ NSS trust store updated (Firefox)

→ Verifying connectivity...
  ✓ DNS: example.ztlp resolves to 127.100.0.42
  ✓ Tunnel: dial successful (relay fallback)
  ✓ HTTPS: https://workstation-1.example.ztlp reachable

✓ Enrollment complete. The agent is already running.
```

**Steps:**

1. **Prompt for token:** Read from stdin (or `--token <token>` flag for scripting).
2. **Parse token:** Extract NS address, zone, relay secret, NS key (if present).
3. **Generate identity:** Call `enroll_with_token` (existing `enroll.rs` logic). Write `~/.ztlp/identity.json` (0600), `~/.ztlp/config.toml`, `~/.ztlp/agent.toml`.
4. **Register with NS:** Send the enrollment packet (0x07 plaintext or 0x26 encrypted, depending on token flags). Receive the KEY + SVC records.
5. **Provision the helper CA:** Run `sudo ztlp-helper ca-provision` (called by `ztlp enroll` during the `sudo` step). This command is **idempotent**: it first verifies the **complete** CA bundle under `/etc/ztlp/ca/` — `root.pem`, `intermediate.pem`, and `intermediate.key.enc` must all exist, parse cleanly, match each other (intermediate signed by root and matching intermediate key), and be unexpired. Only when the complete bundle is valid does it reuse the existing CA and skip key generation. If only the intermediate artifact is missing or corrupted while a valid root certificate and root key still exist, it preserves the existing root and re-issues a fresh intermediate signed by that root (so other users' trust stores remain valid). Full root regeneration occurs only on a fresh host (no valid root) or explicit `--rotate-root` (which updates `/usr/local/share/ca-certificates/ztlp-root-ca.crt` + system trust store and prints the exact NSS refresh loop for any other enrolled users' Chrome/Chromium (`~/.pki/nssdb`) and Firefox (`~/.mozilla/firefox/*/cert9.db`) profiles: `for db in "$HOME/.pki/nssdb" "$HOME"/.mozilla/firefox/*; do [ -f "$db/cert9.db" ] || continue; certutil -d sql:"$db" -D -n "ZTLP Root CA" 2>/dev/null; certutil -d sql:"$db" -A -t "C,," -n "ZTLP Root CA" -i /usr/local/share/ca-certificates/ztlp-root-ca.crt; done`). All generated files are staged in a sibling directory `/etc/ztlp/ca.tmp.<pid>` (directory `root:root, 0700`, private key files `root:root, 0600`, public cert `0644`), fsynced, and published atomically via sibling swap (or symlink flip to `/etc/ztlp/ca-gen-<n>`) so `/etc/ztlp/ca` (`0700` so the helper can traverse it while private keys remain `0600`) is never observed half-written, followed by restarting `ztlp-helper.service` if already active so it reloads the intermediate key in memory, and writing the enrollment record `/etc/ztlp/enrollment/<uid>/allowed-fqsns` (root:root, 0644) listing the FQSNs the user may mint. Subsequent `ztlp enroll` invocations for different users will reuse the machine-wide root CA and only create per-user enrollment records.
6. **Install helper service:** Record whether a legacy root `ztlp-agent.service` was active and/or enabled, stop it so it releases `127.0.0.53:5353`, and run `sudo systemctl enable --now ztlp-helper.service`. If `ztlp-helper.service` fails to start, roll back by restoring the legacy unit's recorded enabled/active state (only re-enabling if it was previously enabled and restarting if it was previously active) before returning an error. This requires `sudo` — prompt once. The helper loads the intermediate key from `/etc/ztlp/ca/intermediate.key.enc` (or holds it in memory).
7. **Configure split-DNS:** The helper writes `/etc/systemd/resolved.conf.d/ztlp.conf` at startup (see §2.2). No additional user action needed.
8. **Install HTTPS CA:** Install the root CA cert (generated in step 5) into:
   - **System trust store:** Copy to `/usr/local/share/ca-certificates/ztlp-root-ca.crt` + run `sudo update-ca-certificates`.
   - **NSS trust store (Chrome/Firefox):** Import from the readable system trust copy `/usr/local/share/ca-certificates/ztlp-root-ca.crt` into `~/.pki/nssdb` and each Firefox profile containing `cert9.db`: `for db in "$HOME/.pki/nssdb" "$HOME"/.mozilla/firefox/*; do [ -f "$db/cert9.db" ] || continue; certutil -d sql:"$db" -A -t "C,," -n "ZTLP Root CA" -i /usr/local/share/ca-certificates/ztlp-root-ca.crt; done`.
9. **Start the user agent:** Run `systemctl --user enable --now ztlp-agent@$(id -u).service` so it starts immediately and persists across reboots. The agent connects to the helper, loads the identity, and dials the tunnel.
10. **Verify connectivity:** Query the NS for the device's own SVC record, dial the tunnel, resolve a test name, and curl an HTTPS endpoint.

**Error handling:**

- **Token expired:** Print the expiry date and ask the user to mint a new token.
- **NS unreachable:** Retry 3 times with backoff, then fail with a diagnostic (check firewall, DNS, NS address).
- **`sudo` failed:** Print the manual commands the user can run (`sudo systemctl enable --now ztlp-helper.service`, etc.).
- **CA install failed:** Print the manual commands (`sudo cp ...`, `sudo update-ca-certificates`, `certutil ...`).

**Idempotency:** If `~/.ztlp/identity.json` already exists, refuse with `--force` required (same as today's `ztlp setup`). If the helper service is already running, skip the install step.

---

## 4. Seamless `ssh user@host.zone.ztlp` Architecture

### 4.1 Current State

SSH over ZTLP requires a ProxyCommand:

```bash
# ~/.ssh/config
Host *.zone.ztlp
    ProxyCommand ztlp proxy %h %p
```

**Problem:** Not transparent. The user must edit `~/.ssh/config` and know the zone name.

### 4.2 Target State: Transparent VIP + Short-Lived SSH Certs

**Goal:** `ssh user@host.zone.ztlp` works with zero flags, zero ProxyCommand, zero manual cert management.

**Architecture:**

1. **DNS resolution:** `host.zone.ztlp` resolves to a VIP (e.g., `127.100.0.42`) via the agent's DNS stub. The VIP is allocated on-demand (the agent's resolver queries the NS for the SVC record, allocates a VIP, and starts a TCP proxy).

2. **Transparent port-22 forwarding:** The VIP listens on port 22. The agent's TCP proxy accepts the connection, establishes a ZTLP tunnel stream to the target peer, and pipes bytes. From `ssh`'s perspective, it's a normal TCP connection to `127.100.0.42:22`.

3. **ZTLP SSH CA (D-8 decision):** The NS (`ztlp-ns`) holds a per-zone **ZTLP SSH CA** (Ed25519 keypair). The CA cert is published as a `ZTLP_CA` record (type `:ca`). The NS mints short-lived OpenSSH user certificates (5-15 min TTL) on request.

4. **Agent requests a cert:** Before the SSH connection, the agent requests a cert from the NS over the ZTLP tunnel:

   ```
   Agent → NS: SSH_CERT_REQUEST (0x2A)
     - ZTLP user name (verified by the NS via the KEY record)
     - Client public key (Ed25519, generated ephemeral per-session by the agent)
     - Requested principals (e.g., "alice", "group:developers")
     - TTL (e.g., 600 seconds)

   NS → Agent: SSH_CERT_RESPONSE (0x2B)
     - OpenSSH user cert (format v01, signed by the ZTLP SSH CA, certifying the client public key)
     - Valid after/before timestamps
   ```

5. **Agent loads the key + cert into `ssh-agent`:** The agent generates an ephemeral Ed25519 keypair (`ssh-keygen -t ed25519 -f /tmp/ztlp-ssh-key-<serial> -N ""`) and includes its public key in the 0x2A request. The NS signs that public key and returns the cert. The agent loads both into the user's `ssh-agent` (see §4.4 for socket discovery):

   ```bash
   ssh-add /tmp/ztlp-ssh-key-<serial>             # loads the private key
   ssh-add /tmp/ztlp-ssh-key-<serial>-cert.pub   # loads the matching cert (OpenSSH convention)
   ```

   If `ssh-agent` is not running, the agent starts one on `/run/user/<uid>/ztlp/ssh-agent.sock` (deterministic path, see §4.4).

6. **SSH uses the cert:** The user runs `ssh user@host.zone.ztlp`. OpenSSH picks up the cert from `ssh-agent` automatically (no `-i` flag needed). The target server trusts the ZTLP SSH CA via `TrustedUserCAKeys /etc/ztlp/ssh_ca.pub` and enforces principals via `AuthorizedPrincipalsFile /etc/ztlp/authorized_principals/%u`.

7. **Cert expiry:** The cert is short-lived (5-15 min). The agent re-requests a new cert before expiry (or on-demand for each connection). The NS revokes the old cert (by serial) when a new one is minted.

### 4.3 NS-Side SSH CA Implementation (per D-8)

**New NS module:** `ns/lib/ztlp_ns/ssh_ca.ex`

**Responsibilities:**

1. **Generate the SSH CA keypair:** Ed25519 (OpenSSH format). Store the private key encrypted at rest (same as the X.509 intermediate key, using `ZtlpNs.CertAuthority.encrypt_key/2`).

2. **Publish the CA cert:** Create a `ZTLP_CA` record (type `:ca`) with the SSH CA public key (OpenSSH cert format). The record name is `<zone>.ssh-ca`.

3. **Mint user certs:** On request (0x2A packet), validate the requester's ZTLP identity (KEY record), extract their user name + authorized groups, and mint an OpenSSH user cert with:
   - **Serial:** Monotonic counter (per-zone).
   - **Key ID:** `<zone>:<username>`.
   - **Principals:** `[username, "group:<group1>", "group:<group2>", ...]` (from the USER + GROUP records).
   - **Valid after/before:** `now` to `now + TTL` (default 600 seconds, max 900 seconds).
   - **Permissions:** `permit-ptype-allow-all` (or restrict to specific ptypes).

4. **Track issued certs:** Store each issued cert in the NS store (type `:cert`) for audit + revocation.

**OpenSSH cert format:** Use the `ssh_key_openssh` library (or the `ssh-keygen` CLI) to sign the cert. The cert is in OpenSSH format v01 (the same format as `~/.ssh/id_ed25519-cert.pub`).

**Example cert generation:**

```elixir
defmodule ZtlpNs.SshCa do
  def mint_user_cert(zone, username, principals, ttl_seconds) do
    # Load the SSH CA private key (encrypted at rest)
    {:ok, ca_key} = load_ssh_ca_key()

    # Generate a random serial
    serial = :rand.uniform(0xFFFFFFFF)

    # Validity window
    now = DateTime.utc_now()
    valid_after = now
    valid_before = DateTime.add(now, ttl_seconds, :second)

    # Create the cert (OpenSSH format v01)
    cert = :ssh.sign_user_cert(
      ca_key,
      %{
        serial: serial,
        type: :user,
        key_id: "#{zone}:#{username}",
        principals: principals,
        valid_after: valid_after,
        valid_before: valid_before,
        extensions: [],
        reserve: <<0, 0, 0, 0, 0, 0, 0, 1>> # permit-ptype-allow-all
      }
    )

    {:ok, cert}
  end
end
```

**Wire protocol:**

- **0x2A SSH_CERT_REQUEST:** `[node_id, timestamp, nonce, zone, username, ttl_seconds, principals_list, client_public_key, ed25519_signature]`
- **0x2B SSH_CERT_RESPONSE:** `[cert_pem, serial, valid_after, valid_before]`

**Authentication:** Because `ZtlpNs.Server` receives UDP datagrams (`{ip, port, socket}`), `0x2A SSH_CERT_REQUEST` is authenticated cryptographically rather than by source IP: the agent carries `node_id`, a fresh timestamp/nonce, and an Ed25519 signature made with the device's enrolled signing key (same verification pattern as signed `0x09 REGISTER`). The NS looks up the device's stored `KEY` record, verifies the Ed25519 signature and replay window, derives the user name and authorized principals from the NS record (never trusting unverified client-supplied principals), and mints the cert.

### 4.4 Agent-Side SSH Integration

**New module:** `proto/src/agent/ssh_cert.rs`

**Responsibilities:**

1. **Detect SSH connections:** When the agent's TCP proxy accepts a connection to a VIP on port 22, it knows this is an SSH connection (the first bytes will be `SSH-2.0-...`).

2. **Request a cert:** Before piping the first byte, request an SSH cert from the NS (0x2A packet). The NS returns the cert.
3. **Load the key + cert into `ssh-agent`:** The agent starts (or reuses) a per-user `ssh-agent` on the deterministic socket `/run/user/<uid>/ztlp/ssh-agent.sock` **before** the user runs `ssh`. It loads both the ephemeral private key and the signed certificate:

   ```bash
   # Ensure the agent is running on the deterministic socket
   if [ ! -S /run/user/$(id -u)/ztlp/ssh-agent.sock ]; then
     eval "$(ssh-agent -a /run/user/$(id -u)/ztlp/ssh-agent.sock)"
   fi
   # Export SSH_AUTH_SOCK unconditionally (whether starting fresh or reusing)
   export SSH_AUTH_SOCK="/run/user/$(id -u)/ztlp/ssh-agent.sock"
   # Load the key pair as one identity
   ssh-add /tmp/ztlp-ssh-key-<serial>
   ssh-add /tmp/ztlp-ssh-key-<serial>-cert.pub
   ```

   The user's `~/.ssh/config` block (written during `ztlp enroll`) sets `IdentityAgent` using the literal local numeric UID (e.g., `IdentityAgent /run/user/1000/ztlp/ssh-agent.sock`) or OpenSSH's `${XDG_RUNTIME_DIR}` expansion (e.g., `IdentityAgent ${XDG_RUNTIME_DIR}/ztlp/ssh-agent.sock`). **Never use `%r`** — `%r` is the remote login name in OpenSSH config, not the local UID. This ensures `ssh` discovers the agent **before** it connects.

4. **Pipe the connection:** Once the cert is loaded, pipe the TCP connection through the ZTLP tunnel.

**Alternative (simpler):** The agent writes the cert to `~/.ztlp/ssh-certs/<serial>-cert.pub` and the user's `~/.ssh/config` includes:

```ssh-config
Host *.zone.ztlp
    CertificateFile ~/.ztlp/ssh-certs/latest-cert.pub
```

The agent updates `latest-cert.pub` (symlink to the newest cert) before each connection. This avoids `ssh-agent` entirely.

**Recommended approach:** Use `ssh-agent` (the first approach) — it's more standard and doesn't require the user to edit `~/.ssh/config`.

### 4.5 Target Server Configuration

**File:** `/etc/ssh/sshd_config.d/ztlp.conf`

```ssh-config
# Trust the ZTLP SSH CA
TrustedUserCAKeys /etc/ztlp/ssh_ca.pub

# Enforce principals (optional, for fine-grained access control)
AuthorizedPrincipalsFile /etc/ztlp/authorized_principals/%u
```

**File:** `/etc/ztlp/authorized_principals/<username>` (one file per user, one principal per line)

```
# For user alice
alice
group:developers
```

**Installation:** The ZTLP Chef cookbook (`ztlp` cookbook) installs the SSH CA public key and the `authorized_principals` file on target servers. The CA public key is fetched from the NS (`ZTLP_CA` record, type `:ca`, name `<zone>.ssh-ca`).

### 4.6 Cert Lifecycle

1. **Mint:** The agent requests a cert before each SSH connection (or batches requests for multiple connections). The NS mints a 5-15 min cert.

2. **Use:** The agent loads the cert into `ssh-agent`. The user runs `ssh user@host.zone.ztlp`. OpenSSH picks up the cert automatically.

3. **Expiry:** The cert expires after 5-15 min. The agent re-requests a new cert before the next connection.

4. **Revocation:** The NS tracks issued certs (type `:cert`). If a user is revoked (KEY record deleted), the NS refuses to mint new certs. Existing certs expire naturally (5-15 min).

5. **Audit:** The NS logs every cert mint (user, principals, serial, timestamp). The agent logs every cert request (for debugging).

---

## 5. Concrete File Map

### 5.1 New Files

| Path | Purpose |
|------|---------|
| `proto/src/bin/ztlp-helper.rs` | New binary: the root helper service (bind + DNS + MINT). |
| `proto/src/agent/helper.rs` | Helper logic: Unix socket server, ownership map, bind/mint handlers. |
| `ns/lib/ztlp_ns/ssh_ca.ex` | NS-side SSH CA: generate keypair, mint user certs, track issued certs. |
| `proto/src/agent/ssh_cert.rs` | Agent-side SSH cert integration: detect SSH, request cert, load into `ssh-agent`. |
| `/etc/systemd/system/ztlp-helper.service` | Systemd unit for the helper (installed by `ztlp enroll`). |
| `/usr/lib/systemd/user/ztlp-agent@.service` | Template unit for the per-user agent (installed by `ztlp enroll`). |

### 5.2 Modified Files

| Path | Change |
|------|--------|
| `proto/src/bin/ztlp-cli.rs` | Add `ztlp enroll` subcommand (one-step enrollment). |
| `proto/src/agent/enroll.rs` | Refactor `enroll_with_token` to accept a helper-socket path + install CA into system trust store. |
| `proto/src/agent/daemon.rs` | Add `--helper-socket` flag; connect to the helper for VIP binds instead of binding directly. |
| `proto/src/agent/dns_setup.rs` | Move `generate_systemd_unit` to `generate_helper_unit` (root helper, not per-user agent). |
| `proto/src/agent/linux_daemon.rs` | Retire token-sharing logic (no longer needed — each user owns their own token). |
| `ns/lib/ztlp_ns/server.ex` | Add 0x2A/0x2B handlers for SSH cert requests/responses. |
| `ns/lib/ztlp_ns/record.ex` | Add `:ssh_ca` record type (or reuse `:ca` with a subtype flag). |

### 5.3 Deleted Files

| Path | Reason |
|------|--------|
| `proto/src/agent/macos_daemon.rs` | (Not deleted — macOS stays as-is. This is Linux-only.) |

---

## 6. Acceptance Criteria

### LNX-2: Helper Service + Per-User Agent

- [ ] `ztlp-helper.service` runs as root, binds VIP ports 80/443/22, listens on `/run/ztlp/helper.sock`.
- [ ] `ztlp-agent@.service` runs per-user (unprivileged), owns `~/.ztlp` (0700/0600), connects to the helper socket.
- [ ] Per-UID VIP ownership map enforced: UID B cannot bind a VIP owned by UID A.
- [ ] `SO_PEERCRED` UID extraction works on Linux.
- [ ] Reclaim probe works: if UID A's agent crashes, UID B can reclaim UID A's VIP after a successful bind probe.
- [ ] MINT verb works: the helper mints leaf certs for `.ztlp` hostnames (rate-limited, validated FQSN).
- [ ] DNS stub binds `127.0.0.53:5353` and answers A/AAAA/CNAME for `*.zone.ztlp`.
- [ ] Split-DNS config written to `/etc/systemd/resolved.conf.d/ztlp.conf` at helper startup.

### LNX-3: One-Step Enrollment

- [ ] `ztlp enroll` prompts for a paste-token, enrolls the identity, installs the helper service, configures DNS, installs the CA, and verifies connectivity.
- [ ] One `sudo` prompt (for `systemctl enable --now ztlp-helper.service` + `update-ca-certificates`).
- [ ] Idempotent: re-running `ztlp enroll` on an already-enrolled machine refuses with `--force` required.
- [ ] Error handling: token expired, NS unreachable, `sudo` failed, CA install failed — all print diagnostic + manual commands.

### LNX-4: Seamless SSH

- [ ] `ssh user@host.zone.ztlp` works with zero flags, zero ProxyCommand.
- [ ] DNS resolves `host.zone.ztlp` to a VIP (on-demand allocation).
- [ ] The agent requests a short-lived SSH cert from the NS before each connection.
- [ ] The cert is loaded into `ssh-agent` automatically.
- [ ] Target servers trust the ZTLP SSH CA via `TrustedUserCAKeys`.
- [ ] Cert TTL is 5-15 min; the agent re-requests before expiry.
- [ ] NS tracks issued certs for audit + revocation.

---

## 7. Implementation Order

1. **LNX-2a:** Implement `ztlp-helper.rs` (bind + ownership map + MINT + DNS stub). Reuse `port_broker.rs` logic.
2. **LNX-2b:** Modify `daemon.rs` to connect to the helper socket for VIP binds (instead of binding directly).
3. **LNX-2c:** Write `ztlp-helper.service` + `ztlp-agent@.service` systemd units.
4. **LNX-3:** Implement `ztlp enroll` subcommand (one-step enrollment). Refactor `enroll.rs` to install the CA into the system trust store.
5. **LNX-4a:** Implement `ns/lib/ztlp_ns/ssh_ca.ex` (generate SSH CA keypair, mint user certs).
6. **LNX-4b:** Add 0x2A/0x2B wire protocol handlers to `ns/lib/ztlp_ns/server.ex`.
7. **LNX-4c:** Implement `proto/src/agent/ssh_cert.rs` (detect SSH, request cert, load into `ssh-agent`).
8. **LNX-4d:** Write the Chef cookbook to install the SSH CA public key on target servers.

---

## 8. Open Questions (for LNX-2..LNX-4)

1. **Helper binary packaging:** Should `ztlp-helper` be a separate binary, or a subcommand of `ztlp` (`ztlp helper --foreground`)? Separate binary is cleaner (smaller attack surface), but adds a packaging step.

2. **Per-user agent instantiation:** Should `ztlp-agent@.service` be a template unit (instantiated per UID), or should each user's `systemctl --user` instance run `ztlp-agent.service` (non-template)? Template is more explicit, but non-template is simpler.

3. **SSH cert caching:** Should the agent cache SSH certs (reuse a cert for multiple connections within the TTL window), or request a fresh cert for each connection? Caching reduces NS load, but fresh certs are more secure.

4. **SSH cert fallback:** If the NS is unreachable, should the agent fall back to the user's existing `~/.ssh/id_ed25519` key, or refuse the connection? Fallback is more user-friendly, but breaks the "zero trust" model.

5. **NSS trust store path:** The NSS trust store path varies by distro (`~/.pki/nssdb` on most, but some use `~/.mozilla/firefox/<profile>/`). Should `ztlp enroll` detect the path, or require the user to specify it?

6. **System trust store update:** `update-ca-certificates` requires root. Should `ztlp enroll` prompt for `sudo` once (and run all root commands together), or prompt multiple times (one per command)?

7. **Helper socket path:** Should the helper socket be `/run/ztlp/helper.sock` (world-connectable, mode 0666) or `/run/ztlp/<uid>/helper.sock` (per-user, mode 0600)? World-connectable is simpler, but per-user is more secure.

---

## 9. References

- **macOS port broker:** `proto/src/agent/port_broker.rs` (lines 140–330: ownership map, reclaim probe; lines 620–646: SO_PEERCRED).
- **Linux systemd unit:** `proto/src/agent/dns_setup.rs` (lines 729–784: `generate_systemd_unit`).
- **Linux token sharing:** `proto/src/agent/linux_daemon.rs` (lines 22–250: ACL grant logic).
- **Enrollment logic:** `proto/src/agent/enroll.rs` (lines 93–500: `enroll_with_token`).
- **NS cert authority:** `ns/lib/ztlp_ns/cert_authority.ex` (lines 284–500: CA init, key encryption).
- **NS cert issuer:** `ns/lib/ztlp_ns/cert_issuer.ex` (lines 43–172: server/client cert issuance).
- **VIP pool:** `proto/src/agent/vip_pool.rs` (lines 1–80: VIP allocation, loopback rationale).
- **DNS setup:** `proto/src/agent/dns_setup.rs` (lines 296–500: systemd-resolved config, teardown).
- **Windows per-user agent plan:** `docs/plans/2026-10-29-windows-agent-per-user-unelevated.md`.
- **D-8 decision:** NS holds the per-zone ZTLP SSH CA, mints short-lived OpenSSH user certs (5-15 min TTL).

---

**End of LNX-1 plan.**
