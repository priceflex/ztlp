# Run your own ZTLP name server and admin panel

This guide takes you from a fresh Linux server to signing in to your own ZTLP admin panel
(`http://admin.<your zone>`) from your Mac. One script does the server side; a few commands
do your Mac.

What you end up with:

- A **name server** (NS) that is the authority for your zone (for example `example.ztlp`).
- A **relay** that carries traffic for devices that cannot reach each other directly.
- The **admin panel**, reachable only through ZTLP at `http://admin.example.ztlp`.
- Your Mac enrolled in the zone, signed in to the panel as its first administrator.

Throughout, replace `example.ztlp` with your zone and `203.0.113.10` with your server's
public IP.

---

## Part 1: the server

### 1.1 What you need

- A Linux server with a public IP. Ubuntu 24.04 is tested. 2 vCPU and 4 GB of RAM are enough.
- SSH access with `sudo`.
- The two files that go on the server:
  - `ztlp-bootstrap` (this repo: `scripts/ztlp-bootstrap`)
  - `ztlp-server-images-<tag>.tar`: the server images (name server, relay, admin panel,
    gateway, database). Build it from this repo on any x86_64 Linux machine with Docker:

    ```bash
    git clone https://github.com/priceflex/ztlp && cd ztlp
    scripts/build-server-images.sh
    ```

### 1.2 Open the firewall

In your cloud provider's firewall (AWS security group, Lightsail networking tab, and so on),
allow these from anywhere:

| Port | Protocol | What uses it |
|---|---|---|
| 22 | TCP | SSH (you) |
| 23095 | UDP | relay |
| 23096 | UDP | name server |

Nothing else needs to be open. The admin panel is never exposed directly; it is reached
through the relay.

### 1.3 Copy the files and run the installer

From your computer:

```bash
scp ztlp-bootstrap ztlp-server-images-<version>.tar ubuntu@203.0.113.10:~
ssh ubuntu@203.0.113.10
```

On the server:

```bash
chmod +x ztlp-bootstrap
./ztlp-bootstrap --load-from ztlp-server-images-<version>.tar
```

It asks a few questions. Press Enter to accept the value in brackets:

| Question | What to answer |
|---|---|
| Zone name this server is the authority for | your zone, for example `example.ztlp` |
| Public IP or DNS name devices use to reach this box | detected for you; check it is the public IP |
| Also install the admin panel? | `Y` |
| Your panel username | the username you want, for example `alice` |
| Your full name | as the panel should show it |
| Name for the computer you will manage it from | a name for your Mac, for example `alice-mac` |
| Docker is not installed. Install it now? | `Y` (only asked on a fresh server) |

It then runs seven steps and prints `[ ok ]` for each:

1. **Docker**: installs Docker and compose if missing.
2. **Images**: loads the server images.
3. **Name server + relay**: generates all secrets and starts both.
4. **Zone authority**: creates the key that signs your zone's users, devices and groups, and
   anchors your zone to it on the name server.
5. **Admin panel**: starts the panel and connects it to the name server and relay.
6. **Admin gateway**: publishes `admin.example.ztlp` so enrolled devices can reach the panel.
7. **Your computer**: writes a backup, prints a one-time **enrollment token** for your Mac,
   then waits (up to an hour) for your Mac to enroll.

Leave the installer running and do Part 2 on your Mac. As soon as your Mac enrolls, the
installer makes you the panel's administrator, lists the Mac as your device, and lets it
sign in without a password:

```
[ ok ] alice-mac.example.ztlp enrolled
[ ok ] panel claimed: alice is the first administrator (super admin)
[ ok ] alice-mac listed in the panel as alice's device
[ ok ] alice-mac now signs in to http://admin.example.ztlp as alice, no password
Done. Open http://admin.example.ztlp on alice-mac: you are signed in as alice.
```

### 1.4 Copy the backup off the server

The installer ends with an `scp` line for its backup (`~/ztlp-backup-<time>.tar.gz`). Run
it from your computer:

```bash
scp ubuntu@203.0.113.10:~/ztlp-backup-*.tar.gz .
```

It holds the zone authority key and every secret. Without it, a lost server means
re-enrolling every device. Keep it somewhere safe, such as a password manager or an
encrypted drive.

---

## Part 2: your Mac

### 2.1 Install the ztlp command

In Terminal:

```bash
ARCH=$(uname -m)                      # arm64 = Apple Silicon, x86_64 = Intel
[ "$ARCH" = arm64 ] && T=aarch64-apple-darwin || T=x86_64-apple-darwin
cd ~/Downloads
curl -LO "https://github.com/priceflex/ztlp/releases/download/v0.37.2/ztlp-v0.37.2-$T.tar.gz"
tar xzf "ztlp-v0.37.2-$T.tar.gz"
sudo mkdir -p /usr/local/bin
sudo install -m 755 "ztlp-v0.37.2-$T/ztlp" /usr/local/bin/ztlp
ztlp --version                        # should print: ztlp 0.37.2
```

### 2.2 Start from a clean ZTLP folder

Your identity and settings live in `~/.ztlp`. If this Mac was ever enrolled anywhere else,
old files there (identity, `ns_trust.toml`, `quic_pins/`) stop the new zone from working.
Move them aside first:

```bash
[ -d ~/.ztlp ] && mv ~/.ztlp ~/.ztlp.old-$(date +%Y%m%d)
```

Moving it aside means this Mac leaves whatever zone it was in. If you still need that zone,
use another Mac or another macOS user account.

### 2.3 Join your zone

Paste the enrollment token the installer printed. Use exactly the computer name you gave
the installer:

```bash
ztlp setup --token 'ztlp://enroll/PASTE-THE-TOKEN-HERE' --name alice-mac --yes
```

Look for these lines:

```
✓ Enrolled as alice-mac.example.ztlp
✓ name server verified against the token's key
✓ relay secret taken from the enrollment token
```

`setup` ends with a "Paste this public key on your zone's claim page" message. Ignore it:
the installer already did that for you. Within a few seconds the installer window on the
server says `Done`.

### 2.4 Start the agent and open the panel

Start the ZTLP agent (the ZTLP app, or `ztlp agent start`), then open
**http://admin.example.ztlp** in your browser. The top of the page shows
`alice · Super admin · via ZTLP alice-mac.example.ztlp`. No password, no code.

---

## Part 3: after setup

| Task | Command (on the server) |
|---|---|
| Token for another device | `sudo ./ztlp-bootstrap --mint-token --device-name bob-laptop` |
| Another computer signs in as an administrator | `sudo ./ztlp-bootstrap --admin-device <its static_public_key>=alice` (see 3.1) |
| Add an administrator (another person) | Admins → New in the panel, then map their computer (see 3.1) |
| Fresh backup | `sudo ./ztlp-bootstrap --backup` |
| Stop a device signing in by itself | `sudo ./ztlp-bootstrap --unlink alice-laptop` |
| Add a service (gateway) | Panel: Services → Add, then run the install script it shows on the gateway box. It reserves the name itself (see 3.2) |
| Reserve a gateway name by hand (backup) | `sudo ./ztlp-bootstrap --allow-gateway files=<its ed25519_public_key>` |
| Re-run the installer (keeps everything) | `sudo ./ztlp-bootstrap` |

### 3.2 Adding a service: gateway names

On this server only the zone authority, or something holding a one-time token, can create a
name. A new gateway therefore needs its name reserved before it can publish itself.

**Normal way (gateway image v0.38.0 or newer):** Services → Add in the panel, then *Show install
script* and run it as root on the gateway box. The script carries a one-time install token
bound to that one name (valid 24 hours, single use). It creates the gateway's key on the box,
runs `ztlp gateway enroll`, and the name server reserves the name permanently for that key.
Only then does the script start the gateway; if the reservation fails, nothing is started and
the message says what to do. Running the script again on the same box is safe: it sees the name
is already yours and spends nothing. If the token expired, press *Regenerate* and run the new
script.

**Backup way:** older gateway images, or a name server that does not know install tokens yet.
The install script then prints the gateway's key and the exact command, for example:

```
sudo ./ztlp-bootstrap --allow-gateway files.example.ztlp=<64-hex key>
```

Run it in the directory holding `ztlp-bootstrap` on this server, then press *Check now* on
the service page. You can also paste the key into *Name reservation* on the service page; the
panel shows the same command filled in, and warns if the name is reserved for a different key.

### 3.1 Administrators and the computers they sign in from

The panel lets a computer in without a password when two things are true: the admin gateway
lets that computer through, and the gateway maps the computer's key to an administrator.
Both are set on the server. One administrator can have as many computers as you like.

**Find the computer's name and key.** Enroll the computer first (token from the panel or
`--mint-token`). Then:

- Its **name** is what the panel shows under Devices (and what `ztlp setup` printed:
  "Enrolled as ..."). It is often not the name typed into the token: the Mac and Windows apps
  add the computer's user name, e.g. `alice-laptop-alice-smith`.
- Its **key** is `static_public_key` in `~/.ztlp/identity.json` on that computer:

  ```bash
  python3 -c 'import json,os;print(json.load(open(os.path.expanduser("~/.ztlp/identity.json")))["static_public_key"])'
  ```

**Another computer for an existing administrator** (on the server):

1. Map it: `sudo ./ztlp-bootstrap --admin-device <its static_public_key>=alice`
   (`alice` = the panel username). This restarts the admin gateway for a few seconds.
2. If the admin gateway is locked to named computers (below, recommended), add the
   computer's full name to the `allow` list and restart the gateway:

   ```bash
   sudo nano /opt/ztlp/admin-gateway/data/policy.toml
   cd /opt/ztlp/admin-gateway && sudo docker compose up -d --force-recreate
   ```

3. Reconnect ZTLP on that computer (or quit and reopen the app) and open
   `http://admin.example.ztlp`. The header shows "via ZTLP <its name>".

**A new administrator (another person):**

1. On their computer, make their sign-in key once: `ztlp keygen -o ~/ztlp-admin-key.json`.
   Keep this file private; it is also how they sign in by challenge and signature if their
   computer is not mapped.
2. A super administrator opens **Admins → New** in the panel, enters their username, role,
   and the `ed25519_public_key` value from that file.
3. Enroll their computer and map it to that username as above (steps 1-3).

**Lock the admin gateway to the administrators' computers (recommended).** The installer
writes `allow = ["*"]`, which lets any ZTLP key that reaches the gateway see the sign-in page
(nobody can sign in without an administrator's key, but there is no reason to show it).
List the computers instead, by their exact names:

```toml
# /opt/ztlp/admin-gateway/data/policy.toml
default = "deny"

[[services]]
name = "admin"
allow = ["alice-mac.example.ztlp", "alice-laptop-alice-smith.example.ztlp"]
```

Restart the gateway after editing (command above). Re-running the full installer writes
`allow = ["*"]` again, so re-apply the list afterwards.

**Remove a computer:** `sudo ./ztlp-bootstrap --unlink <its name or key>`, take its name out
of the `allow` list and restart the gateway, then revoke the device in the panel.
**Remove a person:** disable them under Admins, then remove each of their computers.

**A re-enrolled computer gets a new key and often a new name**: map and list it again.

Where things live on the server:

| Path | What |
|---|---|
| `/opt/ztlp/` | name server + relay (`docker-compose.yml`, `.env` secrets, `ns-data/`) |
| `/opt/ztlp/admin/` | admin panel, database, zone authority key (`authority/`) |
| `/opt/ztlp/admin-gateway/` | the gateway that publishes `admin.<zone>` |
| `/opt/ztlp-backups/` | backups (also copied to your home folder) |

---

## Troubleshooting

**`curl http://admin.example.ztlp/up` hangs or fails on the Mac.**
Check the agent: `sudo HOME="/Library/Application Support/ZTLP" ztlp agent status`. Check
that the server's firewall allows UDP 23095 and 23096 (step 1.2). On the server,
`sudo docker logs ztlp-relay | grep CLIENT_ROUTE | tail` shows your Mac's connection
attempts and why any were refused.

**The panel says "Connect through ZTLP".**
The request reached the panel without going through the ZTLP gateway. Use
`http://admin.example.ztlp`, not the server's IP address.

**The installer stopped waiting before the Mac enrolled** (or you pressed Ctrl-C).
Enroll the Mac (2.3), then on the server:
`sudo ./ztlp-bootstrap --link-admin --device-name alice-mac`.

**The panel asks you to request a challenge and paste a signature.**
This device is not mapped to an administrator. On the server:
`sudo ./ztlp-bootstrap --admin-device <its static_public_key>=<username>`, add its name to
the admin gateway's `allow` list if you locked it, then reconnect ZTLP on that device (3.1).
If the gateway refuses the device outright ("ztlp policy denied"), its name is not in the list.

**The enrollment token expired or was used.**
Mint a new one: `sudo ./ztlp-bootstrap --mint-token --device-name alice-mac`.

## How the pieces fit (for the curious)

- **Who can create names.** The installer runs the name server in closed-registration
  mode with your zone's authority key pinned (`ZTLP_NS_CLOSED_REGISTRATION=true`,
  `ZTLP_NS_ZONE_AUTHORITY`). Only that authority (the admin panel) or a device using a
  one-time enrollment token can create a name in your zone, and nobody can claim the
  zone itself. Devices and gateways can still refresh their own names. A gateway you add
  later needs its name reserved first: the panel's install script does that with a
  one-time install token (3.2), or by hand with `--allow-gateway`; its key is
  `ed25519_public_key` in the gateway's `identity.json`.
- **Linking your computer.** The installer links only a device that enrolled with your
  token, as recorded by the name server. A name that merely exists proves nothing.

- The name server signs every answer with its own key. The enrollment token carries that
  key, so your Mac trusts only answers from your name server.
- The **zone authority** is a separate key. The name server's anchor record for your zone
  says "this key speaks for `example.ztlp`", and the panel signs users, devices and groups
  with it. The installer creates it on the server; it leaves the server only inside your
  backup.
- The admin panel listens only on the server's loopback address. The admin gateway accepts
  ZTLP connections for `admin.example.ztlp` (through the relay), forwards them to the
  panel, and stamps each request with signed identity headers. The panel refuses any
  request without them.
- Devices send their relay traffic signed with the relay registration secret, which the
  enrollment token carries. Gateways register with the relay using the zone's own secret.
