# Device Posture: cross-OS check catalog, schema, and header contract

> Card: POS-1 (device posture research). Status: plan, not implemented.
> Owner decisions (Blitz, incorporated): D-9 posture ships in Audit mode
> first and header injection is opt-in via `--inject-posture-headers`;
> posture is orthogonal to the 4-level Key Assurance model (never "Level 5");
> checks are named booleans/thresholds with pass/fail/unknown results,
> never an opaque 0-100 score.
>
> Codebase references below were read in-tree at `origin/main` 5ff553cc.

## 1. What Device Posture is (and is not)

Device posture is an **advisory, agent-reported hygiene report**: did the
device enable its firewall, full-disk encryption, screen lock, and security
updates? ZTLP surfaces it to backends as signed headers so an app can gate
sensitive flows on "the endpoint looks well-configured", and so the fleet
dashboard can show which devices need remediation.

It is explicitly **not** part of the cryptographic assurance ladder
(`docs/architecture/tls-termination.md`, as implemented by the gateway PoC
and `hardware_key.rs`):

```
Level 4: attested hardware — private key generated on and never leaves a
                             dedicated hardware device; manufacturer attestation
                             verified (YubiKey PIV, TPM EK, Secure Enclave
                             attestation)
Level 3: user presence     — hardware key gated by verified user presence
                             (Touch ID / Windows Hello / YubiKey tap)
Level 2: hardware / device-bound — non-exportable key in device secure
                             hardware (macOS Secure Enclave / Windows TPM 2.0)
Level 1: software          — software key, encrypted file on disk
```

This matches the implemented 4-level model: the agent maps software keys to
Level 1 and TPM / Secure Enclave keys to Level 2
(`proto/src/agent/hardware_key.rs`), and the gateway PoC app labels Level 3
"hardware + verified user presence" and Level 4 "attested hardware"
(`examples/gateway-auth-poc/app.py`). The older numbering in
`docs/architecture/tls-termination.md` (software = Level 2) is the TLS-plan
proposal, not the current implementation; the implementation wins here.

**Current Level 4 state:** today `hardware_key.rs` maps a YubiKey to Level 4
by key type only (PIV applet present), but does **not** verify manufacturer
attestation. Full attestation (YubiKey PIV certificate chain, TPM EK,
Secure Enclave attestation) requires the HW-10..HW-14 work stream and is
not yet implemented — until then, Level 4 means "hardware key type match",
not "cryptographically proven manufacturer attestation".

There is no "Level 5". A perfectly-postured laptop is still Level 2 if it
enrolled with a hardware key without presence gating; a Level-4 YubiKey on an
unpatched, unlocked, unencrypted machine is still Level 4 with bad posture.
The two axes never feed each other:

- `X-ZTLP-Assurance` — where the signing key lives and whether it is
  attested. Cryptographic, verified by the NS/gateway.
- `X-ZTLP-Posture-*` — what OS-level hygiene the agent observed. Advisory,
  self-reported, timestamped, never trusted for access control by itself.

### Threat model (honest version)

Posture data is produced by the agent **on the device it reports on**. The
device's own agent could be compromised, and a compromised device will lie.
What posture headers give you:

1. **Fleet hygiene telemetry** — which devices are missing FDE, firewall,
   lock screen, updates; drives remediation work.
2. **Risk weighting** — an app can treat "software key + unencrypted disk +
   no firewall" as higher risk than "software key + everything on", while
   never treating posture alone as authentication.
3. **Deterrence, not proof** — an attacker who compromised the device can
   forge a "healthy" posture report. The report is only as trustworthy as
   the device. That is why posture never replaces Level 1-4 key assurance
   and never gates a request by itself; it annotates verified identity.

Cryptographic attestation (TPM quotes, Secure Enclave, measured boot) is a
separate, later program. Phase 2 remediation rails (§7) are the only place
posture may drive behavior, and they are human-in-the-loop by design.

### Why Audit mode first (D-9)

Existing deployments run apps with fixed header lists (`SIGNED_FIELDS` in
`examples/gateway-auth-poc/app.py`, `ZtlpGateway.HeaderSigner.canonical_string/2`
in the Elixir gateway). Any new header that changes the signed set breaks
them. So:

- Posture checks run, are reported, and are logged **in Audit (warn) mode**.
- The gateway only injects posture headers when the operator passes
  `--inject-posture-headers` (default false).
- Posture headers ride **outside** the 8-field HMAC set by default, exactly
  like `X-ZTLP-Crypto-Suite` does today.

## 2. Cross-OS check catalog

### Result model

Every check returns one of three named states — never a score:

| State | Meaning |
|---|---|
| `pass` | The control is present and meets policy. |
| `fail` | The control is present and violates policy (or is provably off). |
| `unknown` | The agent could not determine the value (permission, headless, unsupported OS, missing API). `unknown` never counts as pass. |

Checks are **named and stable**; new checks are added by name. A policy file
or zone policy references checks by name with optional thresholds.

### Privilege model (hard rule: zero interactive prompts)

The Windows agent runs **per-user and unelevated** (plan
`2026-10-29-windows-agent-per-user-unelevated.md`); macOS/Linux can run
either a root daemon or a user agent. Posture checks must therefore:

1. **Never trigger UAC, Keychain authorization, or polkit prompts.** Every
   check below is read-only. Any check that would prompt is either skipped
   (report `unknown`) or gated behind "only run when already elevated".
2. **Degraded-by-default.** The user-level agent reports what it can without
   elevation; `unknown` for the rest. The elevated Linux daemon / root
   LaunchDaemon / elevated Windows install may report a richer set.
3. **Cache and throttle.** Posture is re-checked on agent start and at most
   every `posture_interval_secs` (default 900). Checks that shell out or
   walk registries are cheap; nothing in the catalog is on the hot path.

### Windows

Read APIs are all unprivileged registry / CLI queries except BitLocker,
which needs an elevation-free `manage-bde` variant (see below).

| Check id | What it reads | Command / API | Privileges | N/A rule |
|---|---|---|---|---|
| `login_password_set` | Account has a non-empty NT password hash (no blank-password auto-logon) | `net user %USERNAME%` → "Password required" line; or `Get-LocalUser` PowerShell (`PasswordRequired` / `PasswordExpires`) | none (own account) | n/a on domain-joined machines where password policy is enforced by GPO → report `unknown` unless local read succeeds |
| `screen_lock_idle_secs` | Effective machine screensaver lock timeout | registry `HKCU\Control Panel\Desktop\ScreenSaveTimeOut` (seconds) + `HKCU\Control Panel\Desktop\ScreenSaverIsSecure` (`"1"` = lock on resume); domain GPO overrides at `HKLM\SOFTWARE\Policies\Microsoft\Windows\ControlPanel\Desktop` | none for HKCU; HKLM read needs no elevation | `unknown` if neither key exists |
| `password_on_wake` | "On resume, display logon screen" | same `ScreenSaverIsSecure` registry value as above | none | `unknown` if key absent |
| `full_disk_encryption` | BitLocker protection state for the OS volume | `manage-bde -status C:` parsed for "Protection Status: Protection On"; or `Get-BitLockerVolume` (PS, needs elevation — avoid); fallback: registry `HKLM\SYSTEM\CurrentControlSet\Control\BitLocker` presence is NOT sufficient, always confirm via `manage-bde` | `manage-bde -status` runs unelevated and reports protection state | `unknown` if `manage-bde` absent (Server Core minimal / Nano) or command fails |
| `host_firewall_enabled` | Windows Defender Firewall public/private/domain profiles on | `netsh advfirewall show allprofiles state` → parse `State: ON/OFF` per profile; or registry `HKLM\SYSTEM\CurrentControlSet\Services\mpservice\Parameters` (unreliable — prefer netsh) | none (netsh show is read-only, unelevated) | `unknown` if a third-party firewall replaced WDF (netsh reports `mpservice` stopped but a product like a corporate EPP firewall is active — detect via `Get-CimInstance -Namespace root\SecurityCenter2 -ClassName FirewallProduct`; if that read fails → `unknown`, not `fail`) |
| `os_updates_current` | Pending security updates / auto-update state | PowerShell `Get-HotFix` sorted by `InstalledOn` descending, take first → compare `InstalledOn` age vs policy max age days; auto-update state: registry `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update` → `AUOptions` value (4 = auto download+install) | none (both reads unprivileged) | `unknown` if WSUS-managed (server) or `Get-HotFix` returns nothing |
| `platform_tamper_resistance` | Defender RTP on + UAC at sane level + Secure Boot on | Three sub-probes: (a) PowerShell `Get-MpComputerStatus` → `RealTimeProtectionEnabled` (unelevated); (b) registry `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` → `EnableLUA == 1` and `ConsentPromptBehaviorAdmin` in {0,2,5}; (c) PowerShell `Confirm-SecureBootUEFI` or registry `HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State` → `UEFIRomPolicy` | all three reads are unprivileged | report as a single composite: `pass` only if all three pass; `fail` if any provably fails; `unknown` if any probe errors (e.g. non-UEFI boot for SecureBoot) |

Windows notes:

- Everything above is read-only. The install-time elevation (one UAC prompt
  at install, per the per-user plan) is unchanged — posture adds zero new
  prompts.
- Do NOT call `Test-Path` on BitLocker registry keys as a proxy for
  encryption state; BitLocker can be "encrypted but suspended" or
  "encryption in progress". `manage-bde -status` is the only honest read.

### macOS

All checks below are unprivileged `defaults`/`system_profiler`/file reads.
SIP and FileVault status are readable without sudo on every supported macOS
version; nothing touches the Keychain or an authorization DB.

| Check id | What it reads | Command / API | Privileges | N/A rule |
|---|---|---|---|---|
| `login_password_set` | Account is not auto-logged-in and has a password | Two unprivileged reads: (1) auto-login off: `defaults read /Library/Preferences/com.apple.loginwindow autoLoginUser` → must be absent or empty; (2) password set: `dscl . -read /Users/$USER AuthenticationAuthority` → presence of `ShadowHash`/`SecureToken` indicates a password hash exists; blank-password accounts have `AuthenticationAuthority` absent or only `; NoProxy`. Do NOT use `dscl . -authonly` (may prompt) or `sysadminctl` (may prompt) | none | `unknown` if `dscl` read fails (MDM-managed mobile accounts) |
| `screen_lock_idle_secs` | Display sleep + screen-lock idle timeout | Unprivileged truth: `pmset -g custom` (reads power-management settings without elevation) → `displaysleep` (**minutes — multiply by 60 to convert to seconds**) and `hibernatemode` lines; screensaver idle itself: `defaults -currentHost read com.apple.screensaver idleTime` (seconds, may be absent). Screen-lock-after-idle is governed by `askForPassword`/`askForPasswordDelay` (next check), not by idleTime alone | none (`pmset -g` and `defaults read` are unprivileged) | `unknown` if `pmset` output lacks the keys |
| `password_on_wake` | Require password immediately/after N after sleep or screen saver | `defaults read com.apple.screensaver askForPassword` (1) and `askForPasswordDelay` (seconds; 0 = immediately) | none | `unknown` if keys absent (treated as 0 by OS = password required; report `pass` only if `askForPassword == 1`) |
| `full_disk_encryption` | FileVault enabled + recovery complete | `fdesetup status` → "FileVault is On." (unprivileged, no sudo); encrypted-but-not-enabled state distinguishable from output | none | `unknown` if command missing (extremely old macOS) or output unrecognized |
| `host_firewall_enabled` | Application Layer Firewall on + stealth | `/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate` → "State: On"; `--getstealthmode` optional sub-check | none (`socketfilterfw --get*` is unprivileged) | `unknown` if `socketfilterfw` absent |
| `os_updates_current` | Auto-update installed + last combo update age | `defaults read /Library/Preferences/com.apple.SoftwareUpdate` → `AutomaticCheckEnabled`, `AutomaticInstallRecommendedUpdates` (or `AutomaticDownload`); last-update age via `softwareupdate --history` (unprivileged) | none | `unknown` if MDM defers updates (detected by `profiles`-managed preference keys being present → still report `unknown`, not `fail`) |
| `platform_tamper_resistance` | SIP on + Gatekeeper enabled | `csrutil status` → "System Integrity Protection status: enabled." (unprivileged); Gatekeeper: `spctl --status` → "assessments enabled" | none | `unknown` if `csrutil`/`spctl` unavailable |

macOS notes:

- `fdesetup status` and `socketfilterfw --getglobalstate` are the two
  unprivileged reads that make macOS the cleanest platform here.
- Never shell out to `security authorize...` or anything that can raise a
  Keychain/authorization prompt.

### Linux

Headless-first rules apply: servers without a display manager simply report
`unknown` for the two screen-lock checks. No polkit, no sudo, no prompts;
checks that need root (LUKS header parse on an unmounted slot, some
distro-specific firewall states) are only run when the agent is already
root (Linux root daemon) — otherwise `unknown`.

| Check id | What it reads | Command / API | Privileges | N/A rule |
|---|---|---|---|---|
| `login_password_set` | Logging-in user's account has a password hash (not blank, not auto-login) | Determine the active graphical/logind session UID first (see Linux notes below). If a human user UID is found, use separate parsers per source: **`passwd -S "$target_user"`** (user agent) outputs status codes in field 2: `P` = password set, `NP` = no password, `L` = locked. **`getent shadow "$target_user"`** (root daemon) outputs colon-separated fields where field 2 is the hash: empty = no password set, `!` or `*` = locked, `$...` (e.g. `$6$`, `$y$`) = password set. If no human user can be identified, return `unknown`. | `passwd -S` on own/target account: none; root daemon: `getent shadow` | `unknown` if no human user identified or if neither readable |
| `screen_lock_idle_secs` | Desktop idle lock timeout (GNOME/KDE) | GNOME: `gsettings get org.gnome.desktop.session idle-delay` (seconds; `0` means idle activation is disabled and must fail any positive timeout policy) + `gsettings get org.gnome.desktop.screensaver lock-enabled` + `gsettings get org.gnome.desktop.screensaver lock-delay` (seconds) → effective timeout is `idle-delay + lock-delay` when `lock-enabled == true` and `idle-delay > 0` (else fail); KDE: `kreadconfig6 --file kscreenlockerrc --group Daemon` → `Timeout` (**minutes — multiply by 60 to convert to seconds**), `Autolock`, `Lock`, and `RequirePassword` (bool) → effective timeout is `Timeout * 60` when `Autolock == true`, `Lock == true`, and `RequirePassword != false` (else fail) | none (user session bus / user config) | `unknown` when no display manager / headless / non-GNOME-KDE (report `unknown`, never `fail`) |
| `password_on_wake` | Lock on resume | GNOME: `gsettings get org.gnome.desktop.screensaver lock-enabled` == true; KDE: `kscreenlockerrc` `Lock=true` | none | same N/A as above |
| `full_disk_encryption` | LUKS on the root (or home) block device | find root source: `findmnt -no SOURCE /` → `/dev/mapper/<name>` alone does NOT prove encryption (an unencrypted LVM logical volume also lives there). Require a crypt layer in the backing chain: `lsblk -no TYPE,MOUNTPOINT` on the root device must show a `crypt` entry above the mounted block device, or `/sys/block/dm-*/dm/uuid` must start with `CRYPT-LUKS`. Only report `pass` when a crypt layer is proven; otherwise `unknown` (never assume encryption). | unprivileged: `findmnt` + `lsblk` (world-readable); `cryptsetup status <dev>` when already root (LUKS2 header read) | `unknown` if no crypt layer found in the backing chain, or if root is on zfs/btrfs-subvolume-only or `lsblk` lacks FSTYPE info |
| `host_firewall_enabled` | Active host firewall (nftables/ufw/firewalld) | Probe in privilege order: unprivileged first — `firewall-cmd --state` → `running` (no root needed); `ufw status` requires root (unprivileged returns "ERROR is admin required"); `nft list ruleset` requires CAP_NET_ADMIN (root only). When root: `nft list ruleset` non-empty with a `filter` family = on | `firewall-cmd --state`: none; `ufw status`: root; `nft list ruleset`: root | report `pass` if ANY backend reports active; `fail` only if the agent is root AND every backend reports inactive; `unknown` when unprivileged and all unprivileged probes error |
| `os_updates_current` | Unattended/auto security updates enabled + last update age | `systemctl is-enabled unattended-upgrades` (Debian/Ubuntu) or `systemctl is-enabled dnf-automatic.timer` (RPM); `systemctl is-active` for current state; last-update age: mtime of `/var/lib/dpkg/status` (Debian) or `/var/lib/rpm` (RPM) in days vs policy max | `systemctl is-enabled/is-active`: none (unit state is world-readable); mtime reads: none | `unknown` if no recognized package manager or unit absent (custom images) |
| `platform_tamper_resistance` | Secure Boot on + auto-updates + (distro hardening signals) | Secure Boot: `mokutil --sb-state` → "SecureBoot enabled" (unprivileged); sub-check `UEFISecureBoot` false on BIOS machines → that sub-check `unknown` but composite still evaluates the rest; auto-updates reuse `os_updates_current` probe | none | composite `pass` only when Secure Boot `enabled` AND auto-updates enabled AND no provable failure; `unknown` when SecureBoot probe errors |

Linux notes:

- Headless rule is strict: no `loginctl`, no display-server IPC, no
  `login` session probing for the two screen-lock checks on a box with no
  graphical session. `unknown`, not `fail` — a server with no GUI is not a
  posture violation.
- The `login_password_set` check must resolve the **active human desktop
  user**, not `$USER` (which is root when the agent runs as a root daemon).
  Resolve the target user via the active logind session UID: query
  `loginctl list-sessions` (unprivileged) or inspect `/run/systemd/seats` /
  the display manager's active session to find the UID of the user running a
  graphical session. If exactly one human user (UID >= 1000, not `nobody`,
  not a service account) is found, that is the target. If zero or multiple
  human users are found, return `unknown` — do not guess. The per-user agent
  runs under the logged-in user's UID directly and may use that UID without
  session probing; the root daemon must resolve the session UID explicitly.
- The root daemon (systemd unit, `linux_daemon.rs`) may run the
  root-only probes; the user agent (per-user plan parity) reports
  `unknown` for those same checks. The report carries a `privilege`
  field (§3) so consumers know which tier answered.

## 3. JSON schema

### 3.1 `ztlp agent posture --json` (CLI, one-shot)

The CLI asks the running daemon (control socket, §3.3) for the cached
report, or runs the checks itself when no daemon is up. Output is a single
JSON object, pretty-printed for humans, stable key order:

```json
{
  "schema_version": 1,
  "checked_at": "2026-12-29T09:00:00Z",
  "node_id": "9f2c…32-hex…",
  "platform": "windows",
  "os_version": "10.0.22631",
  "agent_version": "0.41.0",
  "privilege": "user",
  "mode": "audit",
  "checks": {
    "login_password_set":        { "status": "pass",    "detail": "account has password" },
    "screen_lock_idle_secs":     { "status": "fail",    "detail": "idle timeout 1800s > policy max 900s", "value": 1800, "policy_max": 900 },
    "password_on_wake":          { "status": "pass",    "detail": "askForPassword=1 delay=0" },
    "full_disk_encryption":      { "status": "pass",    "detail": "BitLocker protection on (C:)" },
    "host_firewall_enabled":     { "status": "pass",    "detail": "domain+private+public: ON" },
    "os_updates_current":        { "status": "unknown", "detail": "WSUS-managed; local read inconclusive" },
    "platform_tamper_resistance":{ "status": "fail",    "detail": "Secure Boot probe failed (BIOS boot)" }
  },
  "summary": { "pass": 4, "fail": 2, "unknown": 1 },
  "policy": { "source": "zone", "name": "default" }
}
```

Rules:

- `status` is exactly one of `"pass" | "fail" | "unknown"`.
- `detail` is a short human string, **never** contains usernames beyond the
  agent's own account label if the OS forces it, and never contains secret
  material, key paths with tokens, or full hostnames of other machines.
- `value`/`policy_max` appear only on threshold checks (`screen_lock_idle_secs`,
  optionally `os_updates_current` as `days_since_update` vs `max_update_age_days`).
- `summary` counts are derived; consumers must not recompute a score.
- `privilege` is `"user" | "elevated"` — which tier produced this report.

### 3.2 Agent IPC (control socket)

Add one command to the existing JSON-line protocol
(`proto/src/agent/control.rs`):

```json
→ {"cmd": "posture", "token": "***"}
← {"ok": true, "data": { …the §3.1 object… }}
```

The daemon answers from its cached last report (refreshed on start and every
`posture_interval_secs`); it never blocks the CLI on a live re-scan. A
`posture_refresh` command forces a rescan for debugging. This matches the
existing `status`/`tunnels`/`dns_cache` command surface and its bearer-token
gate.

### 3.3 Signed check-in payload

Extend the ADM-3A fleet check-in body (`proto/src/agent/fleet_checkin.rs`
+ `admin/app/controllers/api/v1/device_checkins_controller.rb`) with a
`posture` object **inside `health`**, so the existing Ed25519 signature
covers it byte-for-byte with zero protocol change:

```json
{
  "agent_version": "0.41.0",
  "platform": "macos",
  "health": {
    "tunnels": 2,
    "dns_healthy": true,
    "posture": {
      "schema_version": 1,
      "posture_epoch": 1,
      "posture_seq": 42,
      "checked_at": "2026-12-29T09:00:00Z",
      "privilege": "user",
      "checks": {
        "login_password_set": "pass",
        "screen_lock_idle_secs": "fail",
        "password_on_wake": "pass",
        "full_disk_encryption": "pass",
        "host_firewall_enabled": "pass",
        "os_updates_current": "unknown",
        "platform_tamper_resistance": "pass"
      },
      "flags": ["screen_lock_idle_secs", "os_updates_current"]
    }
  }
}
```

The wire `health.posture.checks` map is **name → status string only**
(the dashboard/panel does not need `detail` on every check-in; details stay
local and on-demand). `flags` lists the check names that are not `pass`
(fails first, then unknowns), bounded to the check vocabulary.

Admin panel changes (POS-4):

- `DeviceCheckinsController::HEALTH_KEYS` stays as-is; `posture` rides
  inside the already-validated `health` hash (bounded by `MAX_HEALTH_BYTES`
  = 2048 — the compact posture object fits comfortably; the controller's
  `health_blob` slices known keys, so `posture` must be added to the slice
  list or it will be dropped — POS-4 must verify this).
- New bounded column `devices.posture_json` (TEXT, same advisory posture as
  `health_json`) + `devices.posture_checked_at` (datetime), written in the
  same single conditional UPDATE as the rest of the check-in (keep the
  ADM-3A R2 CAS pattern).
- The `policy` (which checks, thresholds, audit vs enforce) is served to
  agents through the existing signed zone-policy pull
  (`admin/app/controllers/api/device_policies_controller.rb`,
  `proto/src/agent/policy_pull.rs`): add a `posture` section to `build_policy`
  and bump `POLICY_VERSION` handling on the agent side (agent refuses
  unknown versions today — it must instead ignore an unknown `posture`
  section gracefully, or the version bump must be coordinated; POS-2 picks
  the compatible path: additive optional section, no version bump).

### 3.4 Privacy rule

The posture payload must never leak:

- local usernames beyond what the OS check inherently needs (and even then,
  only in the local CLI `detail`, never in check-in or headers);
- hostnames, MAC addresses, IP addresses, disk serials, volume GUIDs;
- file paths containing user directories (`/Users/<name>/…` → redact to
  `/Users/<redacted>/…` or omit);
- key material of any kind.

CI check: a golden-vector test in `fleet_checkin.rs` asserts the serialized
posture blob contains no `$USER`-derived substring and no `/Users/` or
`C:\Users\` path fragments when fixtures use synthetic names.

## 4. Gateway HTTP header contract

### 4.1 Headers

Four new headers, injected by the gateway **after** `X-ZTLP-Signature` and
only when `--inject-posture-headers` is set (D-9):

| Header | Value | Example |
|---|---|---|
| `X-ZTLP-Posture` | Compact verdict, evaluated in this exact precedence order: `stale` (report older than `posture_max_age_secs`, default 86400) — checked first, regardless of check results; then `fail` (≥1 `fail` check); then `unknown` (no report, all checks `unknown`, **or any mix of `pass` and `unknown` with zero `fail`**); then `pass` (all checks `pass`). A report with 6 `pass` + 1 `unknown` is therefore `unknown`, not `pass` — unknown never counts as pass. | `fail` |
| `X-ZTLP-Posture-Flags` | Comma-separated failed-then-unknown check names, max 256 bytes, sanitized (no CR/LF/NUL, ASCII only) | `screen_lock_idle_secs,os_updates_current` |
| `X-ZTLP-Posture-Failed` | Count of `fail` checks only (decimal string) | `2` |
| `X-ZTLP-Posture-Checked-At` | ISO-8601 UTC of the agent's `checked_at`, echoed so backends can enforce their own freshness | `2026-12-29T09:00:00Z` |

`X-ZTLP-Posture-Flags` is the only header an app should parse for
remediation UIs; `X-ZTLP-Posture` is the single-token gate value.

### 4.2 Signing: strip-and-sign integration

The posture headers are **NOT** added to the 8-field `SIGNED_FIELDS` set
(`x-ztlp-authenticated`, `x-ztlp-admin-email`, `x-ztlp-device-name`,
`x-ztlp-zone`, `x-ztlp-group`, `x-ztlp-assurance`, `x-ztlp-audience`,
`x-ztlp-timestamp`). This is deliberate and matches the existing
`X-ZTLP-Crypto-Suite` precedent:

- The Elixir gateway's `HeaderSigner.canonical_string/2` signs *all*
  `x-ztlp-*` headers except `x-ztlp-signature` — if posture headers were
  injected on a gateway whose backends verify with the Rust 8-field contract
  (or vice versa), the canonical strings would diverge and verification
  would fail. Keeping posture out of the signed set preserves **each
  gateway's existing signing behavior** without forcing a contract change
  on this card. (Note: the Elixir and Rust gateways already differ in their
  signed-field sets — Elixir signs `X-ZTLP-Node-ID` and `X-ZTLP-Nonce` which
  Rust's 8-field set omits. That pre-existing divergence is out of scope here;
  cross-gateway verifier compatibility is a separate concern.)
- Consequence (accepted, documented): posture headers are
  **authenticated-adjacent, not authenticated**. A backend that wants
  tamper-proof posture must verify `X-ZTLP-Signature` first (proving the
  identity headers are gateway-minted) and then treat posture headers as
  advisory annotations on that verified identity. The gateway strips all
  incoming `X-ZTLP-*` headers from clients before injecting, so a client
  cannot spoof posture onto the wire — the trust boundary is "the gateway
  saw this device's latest signed check-in", which is exactly the threat
  model in §1.
- **Transport security is required when posture is used for risk decisions.**
  Because posture headers ride outside the HMAC signature, they are NOT
  tamper-protected by `X-ZTLP-Signature`. An attacker who can modify
  gateway-to-backend traffic in flight could alter posture values while
  leaving the identity signature intact. Deployments that use posture
  headers for risk weighting must run the gateway-to-backend hop over a
  loopback interface or TLS-encrypted channel. If the hop is untrusted, the
  backend must either (a) verify `X-ZTLP-Posture-Signature` (a separate
  HMAC over posture headers, proposed as a v2 signature in a future card),
  or (b) treat posture as advisory-only and never gate sensitive flows on
  it. Plaintext-TCP backends today (e.g. the current Elixir gateway on port
  8443) must restrict gateway connections to localhost or add transport
  encryption before posture headers are trusted.
- If a future deployment wants posture inside the HMAC, that is a
  coordinated contract change (both verifiers + PoC app), not a gateway
  flag. Out of scope here.

### 4.3 Injection point and codebase fit

Rust gateway path (`proto/src/http_injector.rs`,
`inject_headers`/`RequestInjector`): posture values come from the tunnel's
device record — the gateway already resolves `IdentityBundle` fields from
NS by pubkey (`owner_email`, `device_name`, `zone`, `group`, `assurance`).
POS-3 adds `posture` to that resolution (NS stores the latest check-in's
posture blob per device; gateway reads it with the same NS lookup it uses
for the other bundle fields). **Replay protection:** NS enforces monotonic
ordering using the signed per-device `posture_seq` counter (`posture_seq >
stored_seq`) rather than comparing `checked_at` timestamps, while still
rejecting future-dated reports (`checked_at > server_now + 300s`) to bound
clock skew. Without this guard, a captured healthy report replayed after a
newer failed report would silently overwrite the failure with stale `pass`
data for up to `posture_max_age_secs` (default 24h).

**Clock-skew recovery & freshness:** because ordering relies strictly on
`posture_seq` (a monotonically increasing `u64` persisted in the agent's
state file `~/.ztlp/posture_seq` across restarts, never `checked_at` or
`server_received_at`), a device correcting a fast clock continues submitting
newer reports seamlessly (`posture_seq` still advances), while a replayed
older healthy report is always rejected (`posture_seq <= stored_seq`).
Freshness bounds **both** scan age (`server_now - checked_at <= posture_max_age_secs`)
and receipt age (`server_now - server_received_at <= posture_max_age_secs`)
so an old scan arriving late cannot be marked fresh for another 24h.
On an admin posture reset (if an agent's local counter is wiped), **NS is the
single authoritative epoch source**: the admin panel sends an idempotent
`reset_posture(device_id, target_epoch)` call to NS (or queries NS for
`next_epoch = ns_stored_epoch + 1`). Both NS and the admin panel apply the
reset strictly monotonically: **only when `target_epoch > stored_epoch`** do
they advance `stored_epoch = target_epoch` and reset `stored_seq = 0`; if
`stored_epoch >= target_epoch` already, the call is a no-op that preserves
`stored_seq` (so retrying a partial failure reconciles both stores to the exact
same `target_epoch` without ever reopening old reports under that epoch). The
new `posture_epoch` is delivered **exclusively** through a
device-bound, nonce-fresh signed policy-pull response (POS-3 includes wiring
the `policy_pull` HTTPS fetch caller in `proto/src`, binding the signed
envelope to `device_id`, `request_nonce`, and `issued_at` freshness, never via
unauthenticated UDP check-in replies). Both NS and the admin panel persist
`stored_epoch` and `stored_seq` on the device record, preserve them across
posture-less renewals, and enforce the same CAS rule on every posture write:
`payload.posture_epoch == stored_epoch && payload.posture_seq > stored_seq`.
Because pre-reset signed reports carry an older `posture_epoch`, they are
cryptographically rejected on both NS and the panel regardless of clock skew,
while a wiped agent restarting at `posture_seq = 1` under the new signed epoch
succeeds cleanly. POS-3 must add a golden test
that submits healthy (`seq=1`) → failed (`seq=2`) → replayed-healthy (`seq=1`)
and asserts the stored posture stays failed. Sanitization reuses the existing
`sanitize_header_value` (CR/LF/NUL rejection) that `X-ZTLP-Crypto-Suite`
already passes through.

Elixir gateway path (`gateway/lib/ztlp_gateway/header_signer.ex` +
listener): same rule — posture headers injected only under the flag,
excluded from `canonical_string/2` (which today would sweep them in because
it signs every `x-ztlp-*` header; POS-3 must add an explicit exclusion list
for the four posture headers **only when the flag is off they do not
exist**, and when the flag is on they must be excluded from signing —
simplest correct implementation: exclude `x-ztlp-posture*` from
`canonical_string/2` unconditionally, since they are never signed in any
mode).

`--inject-posture-headers` CLI flag (Rust `ztlp-cli.rs`, next to
`--http-inject-headers`):

```rust
/// Inject X-ZTLP-Posture-* headers from the device's latest signed
/// check-in. Audit mode: headers are advisory annotations; the 8-field
/// HMAC contract is unchanged. Requires --http-inject-headers.
#[arg(long, default_value_t = false, requires = "http_inject_headers")]
inject_posture_headers: bool,
```

### 4.4 Rollout compatibility (D-9)

1. Ship checks + check-in + panel storage with injection **off**. Apps see
   nothing new; `HeaderVerifier` fixed lists are untouched.
2. Operators opt in per gateway with `--inject-posture-headers`. The PoC
   app (`examples/gateway-auth-poc/app.py`) learns to render the four
   headers when present and keeps its `SIGNED_FIELDS` verification
   unchanged — it must NOT add posture headers to its signed set.
3. Only after a fleet-wide soak does a future card consider enforce mode
   (posture-gating at the listener policy layer), and that is a policy
   decision per zone, never a global default.

## 5. Phase 2 remediation safety rails

When posture moves from audit to remediation guidance (POS-6+), these rails
are hard requirements:

1. **Never auto-enable a lock-screen password on an account with no
   password.** Enabling "require password on wake" for a blank-password
   account locks the user out of the session with no way back in. The
   remediation action for `password_on_wake` when
   `login_password_set == fail` is: *tell the user to set a password
   first*, link to the OS settings pane, and do nothing else.
2. **Never auto-enable FDE mid-encryption without user consent.** BitLocker
   / FileVault enablement is a multi-hour encrypted rewrite; the agent may
   *recommend* it and show status, never initiate it silently.
3. **Never disable a third-party firewall to "fix" `host_firewall_enabled`.**
   `fail` on a corporate-EPP box is a config conversation, not a script.
4. **Remediation is always user-visible and user-initiated.** The desktop
   app may surface a remediation card ("Screen lock timeout is 30 minutes;
   policy allows 15 — open Settings"), each action deep-links to the OS
   pane, and ZTLP itself changes nothing about the OS configuration.
5. **`unknown` is never remediated.** An unreadable check produces advice
   ("we couldn't read your firewall state"), never an action.

## 6. File map and acceptance criteria (POS-2..POS-6)

| Card | Scope | Files | Acceptance criteria |
|---|---|---|---|
| **POS-2** | Agent posture engine (Windows + macOS + Linux check implementations, result model, caching, privilege tiers) | new `proto/src/agent/posture.rs` (+ per-OS submodules or `cfg` blocks); wire into `daemon.rs` startup + interval; `control.rs` `posture`/`posture_refresh` commands; `ztlp-cli.rs` `ztlp agent posture --json` | Every catalog check (§2) implemented for its OS with the exact command/API listed; zero prompts in a test run (CI grep for `sudo`/`runas`/`pkexec`/`security authorize` in posture code = 0); `unknown` returned (not `fail`) on headless Linux for both screen-lock checks; golden JSON matches §3.1 shape; `cargo test` green incl. Linux-CI-runnable pure planners |
| **POS-3** | Check-in + NS/panel storage | `fleet_checkin.rs` (posture in `health`), `ns_checkin.rs`/NS record extension to store latest posture per device, `admin` migration `posture_json` + `posture_checked_at`, `device_checkins_controller.rb` (slice + CAS write), `device.rb` accessors | Signed check-in carries compact posture (§3.3); panel stores it in the same conditional UPDATE; privacy golden test (§3.4) passes; `MAX_HEALTH_BYTES` headroom verified with a full 7-check payload; NS rejects posture writes with stale `posture_seq` (`posture_seq <= stored_seq`) or future/stale `checked_at` (golden test: healthy `seq=1` → failed `seq=2` → replayed-healthy `seq=1` stays failed) |
| **POS-4** | Zone policy for posture | `admin/app/controllers/api/device_policies_controller.rb` `build_policy` + `proto/src/agent/policy_pull.rs` additive `posture` section (thresholds, interval, enabled checks) | Old agents ignore the new section without error (no version bump required); policy signature still verifies over canonical JSON; threshold changes propagate on next pull |
| **POS-5** | Gateway header injection | `proto/src/http_injector.rs` (`IdentityBundle` + inject path + `sanitize_header_value` reuse), `proto/src/bin/ztlp-cli.rs` (`--inject-posture-headers` flag), `gateway/lib/ztlp_gateway/header_signer.ex` (exclude posture headers from `canonical_string/2`), `examples/gateway-auth-poc/app.py` (render, do not sign) | Flag off = byte-identical wire output to today (golden test); flag on = four headers present, sanitized, `X-ZTLP-Signature` verification unchanged in PoC app; Elixir `HeaderSigner.verify` passes with posture headers present; stale reports (>24h) emit `X-ZTLP-Posture: stale` |
| **POS-6** | Desktop remediation UI + audit-mode dashboards | `desktop/src-tauri` posture panel, admin panel device page posture column | Remediation cards follow §5 rails (no silent OS changes, no action when `login_password_set == fail`); dashboard shows pass/fail/unknown per device, never a numeric score; audit-mode logging records every posture transition |

Cross-cutting acceptance for all cards:

- Secret scan clean on every added line (no real IPs/domains/names/keys;
  examples use `example.ztlp` / `example.com`).
- No new prompts of any kind on any platform (the hard rule of §2).
- Posture never appears in `SIGNED_FIELDS`; `X-ZTLP-Assurance` values
  unchanged by any posture code path.

## 7. Open questions (for the conductor, not blocking POS-1)

1. Should `os_updates_current` be `unknown` or `fail` on WSUS/MDM-managed
   servers where the local read cannot see the managed state? Current plan:
   `unknown` (we cannot see it, we do not accuse the device).
2. Does the NS store posture per device record (one latest blob) or keep a
   small history? Plan assumes latest-only; history belongs to the audit
   system (`docs/plans/unified-audit-logging.md`) if ever needed.
3. iOS/tvOS agents: posture catalog is desktop-only for now; mobile checks
   (passcode, OS version) are a separate future card and must not reuse the
   desktop check ids.