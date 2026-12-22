# ZTLP.net Multi-Tenant Control Plane — Operations Guide

Complete reference for the hosted per-tenant ZTLP infrastructure on AWS EC2.

## Architecture Overview

Each tenant gets an isolated Docker Compose stack with 8 services:

1. **ztlp-ns** — Name Server (Erlang/Mnesia) — DNS + device registration authority
2. **ztlp-relay** — Relay server (Rust/QUIC) — packet forwarding
3. **ztlp-admin-db** — MariaDB 11.4.7 — admin panel database
4. **ztlp-admin-web** — Rails admin panel — tenant management UI
5. **ztlp-admin-jobs** — Sidekiq worker — background jobs
6. **ztlp-admin-gw** — Gateway (Rust) — admin.e2e-smoke.ztlp ingress
7. **ztlp-whoami** — Whoami identity demo (Python)
8. **ztlp-whoami-gw** — Gateway (Rust) — whoami.e2e-smoke.ztlp ingress

**Host:** EC2 `c6a.large` @ `203.0.113.10` (us-west-2b)  
**Image:** `ztlp-net-launch:hosted-v1` (Python WSGI + per-tenant orchestrator)  
**Storage:** `/opt/ztlp-net/launch/instances/<slug>/` (bind-mounted volumes)

---

## Signup Flow

### 1. Public Signup

**URL:** `http://203.0.113.10:8080/start`

Form fields:
- Organization name
- Admin name
- Admin email
- Zone (auto-generated slug + `.ztlp`)

**Result:** Creates `onboarding_requests` row in SQLite + generates claim token.

### 2. Claim & Provision

User clicks claim link from email → launches `ztlp setup` CLI with enrollment URI.

**Backend flow:**
1. Launch app validates claim token (HMAC digest, TTL)
2. Generates per-tenant secrets:
   - NS zone authority secret (48-char hex)
   - Relay HMAC secret (48-char alnum)
   - MariaDB root password (32-char)
   - Gateway QUIC cert (auto-generated on first boot)
3. Writes `/opt/ztlp-net/launch/instances/<slug>/`:
   - `instance.env` — slug, zone, ports, org name
   - `secrets.env` — secrets (chmod 600)
   - `docker-compose.yml` — 8-service stack with `${VAR}` interpolation
4. Runs `docker compose up -d` in tenant directory
5. Health check: waits for NS, relay, admin-web, whoami to become healthy

**Port allocation:** UDP 24000-24999 (SQLite `tenant_ports` table prevents collisions)

### 3. Device Enrollment

After claim, user runs:
```bash
ztlp setup --token 'ztlp-ns://?host=203.0.113.10&port=24000&...' --yes
```

The enrollment URI is provided during the claim flow and contains the signed authorization required by the tenant NS. Do not pass `--ns-server` or `--relay` manually; `ztlp setup` has no such options.

CLI:
1. Generates device keypair (Ed25519)
2. Enrolls with NS via QUIC (port 24000)
3. Registers with relay via QUIC gateway API (port 24001)
4. Binds admin pubkey via `/api/admin-pubkey` (first-bind lock prevents races)

---

## Database Schema

### Launch App (`launch.sqlite3`)

**Table: `onboarding_requests`**
```sql
CREATE TABLE onboarding_requests (
  id INTEGER PRIMARY KEY,
  organization_name TEXT NOT NULL,
  admin_name TEXT NOT NULL,
  admin_email TEXT NOT NULL,
  zone TEXT NOT NULL,                    -- e2e-smoke.ztlp
  status TEXT NOT NULL,                  -- pending | claimed | enrolled
  claim_token_digest TEXT NOT NULL UNIQUE,
  claim_expires_at TEXT NOT NULL,
  claimed_at TEXT,
  enrollment_token_uri TEXT,
  enrollment_expires_at TEXT,
  enrollment_status TEXT,                -- pending | redeemed | failed
  bootstrap_service_name TEXT,
  ns_server TEXT,                        -- 203.0.113.10:24000
  bootstrap_listener_addr TEXT,
  referral_code TEXT,
  enrollment_redeemed_at TEXT,
  enrollment_redeemed_node_id TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
```

**Query all tenants:**
```bash
ssh ubuntu@203.0.113.10 'sudo docker exec ztlp-net-launch python3 -c "
import sqlite3
conn = sqlite3.connect(\"/opt/ztlp-net/launch/data/launch.sqlite3\")
conn.row_factory = sqlite3.Row
for row in conn.execute(\"SELECT id, zone, status, created_at FROM onboarding_requests ORDER BY created_at DESC\"):
    print(dict(row))
"'
```

### Per-Tenant MariaDB (`/opt/ztlp-net/launch/instances/<slug>/db/`)

**Database: `ztlp_admin`**

Tables:
- `users` — admin panel users
- `devices` — enrolled devices (node_id, pubkey, zone, last_seen)
- `zones` — zone registry
- `audit_logs` — admin actions

**Connect:**
```bash
ssh ubuntu@203.0.113.10 'cd /opt/ztlp-net/launch/instances/e2e-smoke && sudo docker compose exec db sh -c '\''mariadb -uroot -p"$MARIADB_ROOT_PASSWORD" ztlp_admin'\'''
```

---

## Backup & Restore

### Backup Tool

**Location:** `/opt/ztlp-net/ztlp-net-backup`

**Backup one tenant:**
```bash
ssh ubuntu@203.0.113.10 'sudo /opt/ztlp-net/ztlp-net-backup --slug e2e-smoke --dest /opt/ztlp-net/backups'
```

**Backup all tenants:**
```bash
ssh ubuntu@203.0.113.10 'sudo /opt/ztlp-net/ztlp-net-backup --all --dest /opt/ztlp-net/backups'
```

**Output structure:**
```
/opt/ztlp-net/backups/e2e-smoke/20261217-171010/
├── backup-meta.json          # Metadata (slug, timestamp, contents)
├── db.sql.gz                 # MariaDB logical dump
├── ns-data.tar.gz            # NS Mnesia (DNS records, registrations)
├── secrets.env               # Per-tenant secrets (chmod 600)
├── instance.env              # Config (slug, zone, ports)
└── docker-compose.yml        # Stack definition
```

**Restore MariaDB:**
```bash
ssh ubuntu@203.0.113.10 'cd /opt/ztlp-net/launch/instances/e2e-smoke && sudo gunzip -c /opt/ztlp-net/backups/e2e-smoke/20261217-171010/db.sql.gz | sudo docker compose exec -T db sh -c '\''mariadb -uroot -p"$MARIADB_ROOT_PASSWORD"'\'''
```

**Restore NS Mnesia:**
```bash
ssh ubuntu@203.0.113.10 'cd /opt/ztlp-net/launch/instances/e2e-smoke && \
  sudo tar -xzf /opt/ztlp-net/backups/e2e-smoke/20261217-171010/ns-data.tar.gz -C /tmp/ && \
  sudo cp -r /tmp/ns-data/* ns-data/ && \
  sudo chown -R 999:999 ns-data && \
  sudo docker compose restart ns'
```

---

## Rolling Updates

### Update Tool

**Location:** `/opt/ztlp-net/launch_app/updater.py`

**Update all tenants:**
```bash
ssh ubuntu@203.0.113.10 'cd /opt/ztlp-net && \
  sudo python3 launch_app/updater.py --set GATEWAY_IMAGE=ztlp-gateway:v0.38.0'
```

**Update one tenant:**
```bash
ssh ubuntu@203.0.113.10 'cd /opt/ztlp-net && \
  sudo python3 launch_app/updater.py --tenant e2e-smoke --set GATEWAY_IMAGE=ztlp-gateway:v0.38.0'
```

**Dry run:**
```bash
ssh ubuntu@203.0.113.10 'cd /opt/ztlp-net && \
  sudo python3 launch_app/updater.py --dry-run --set GATEWAY_IMAGE=ztlp-gateway:v0.38.0'
```

**What it does:**
1. Writes new image tags to `/opt/ztlp-net/releases.env`
2. For each tenant:
   - Backs up config + Mnesia + MariaDB
   - Runs `docker compose up -d --no-deps` for each service (ns, relay, admin-web, admin-jobs, admin-gateway, whoami, whoami-gateway)
   - Health check: curl admin-web `/up`, wget whoami `/up`
   - If health check fails → auto-rollback to previous image tags
3. Preserves `secrets.env` + QUIC certs (never rotates)

**Rollback manually:**
```bash
# Option 1: Restart with current Compose file (restarts services, does not roll back images)
ssh ubuntu@203.0.113.10 'cd /opt/ztlp-net/launch/instances/e2e-smoke && \
  sudo docker compose down && \
  sudo docker compose up -d'

# Option 2: Roll back to previous release by restoring the release manifest
ssh ubuntu@203.0.113.10 'cp /opt/ztlp-net/releases.env.previous /opt/ztlp-net/releases.env && \
  cd /opt/ztlp-net/launch/instances/e2e-smoke && \
  sudo docker compose down && \
  sudo docker compose up -d'
```

`docker compose down && up -d` alone restarts the stack with whatever images the current `docker-compose.yml` selects; it does not restore the tenant's previous release. To roll back a tenant to its prior images, restore the release manifest (e.g., `/opt/ztlp-net/releases.env.previous`) before running Compose, or update the image tags explicitly with `updater.py --tenant e2e-smoke --set GATEWAY_IMAGE=...` using the previous version.

---

## Container Management

### List All Tenants

```bash
ssh ubuntu@203.0.113.10 'sudo docker ps --filter "label=com.docker.compose.project" --format "table {{.Names}}\t{{.Status}}"'
```

### Filter by Tenant

```bash
ssh ubuntu@203.0.113.10 'sudo docker ps --filter "name=e2e-smoke" --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"'
```

### View Logs

```bash
# All logs for tenant
ssh ubuntu@203.0.113.10 'cd /opt/ztlp-net/launch/instances/e2e-smoke && sudo docker compose logs --tail=100'

# Specific service
ssh ubuntu@203.0.113.10 'sudo docker logs ztlp-admin-gw-e2e-smoke --tail 50'

# Follow logs
ssh ubuntu@203.0.113.10 'sudo docker logs -f ztlp-ns-e2e-smoke'
```

### Restart Services

```bash
# Restart one service
ssh ubuntu@203.0.113.10 'cd /opt/ztlp-net/launch/instances/e2e-smoke && sudo docker compose restart ns'

# Restart all
ssh ubuntu@203.0.113.10 'cd /opt/ztlp-net/launch/instances/e2e-smoke && sudo docker compose restart'

# Recreate (pull new images)
ssh ubuntu@203.0.113.10 'cd /opt/ztlp-net/launch/instances/e2e-smoke && sudo docker compose up -d'
```

### Stop & Remove

```bash
# Stop (keep data)
ssh ubuntu@203.0.113.10 'cd /opt/ztlp-net/launch/instances/e2e-smoke && sudo docker compose down'

# Stop + remove volumes (DESTRUCTIVE)
ssh ubuntu@203.0.113.10 'cd /opt/ztlp-net/launch/instances/e2e-smoke && sudo docker compose down -v'
```

---

## Troubleshooting

### Container Crash Loop

**Check logs:**
```bash
ssh ubuntu@203.0.113.10 'sudo docker logs ztlp-ns-e2e-smoke --tail 50'
```

**Common issues:**

1. **NS EACCES on Mnesia:**
   ```bash
   ssh ubuntu@203.0.113.10 'cd /opt/ztlp-net/launch/instances/e2e-smoke && \
     sudo chown -R 999:999 ns-data && \
     sudo docker compose restart ns'
   ```

2. **Gateway "invalid address" error:**
   - Root cause: `--relay relay:23095` or `--forward admin-web:3000` needs DNS resolution
   - Fix: Use `ztlp-gateway:v0.37.2-fixed` image (includes DNS resolver for hostname:port)
   - Check: `sudo docker inspect ztlp-admin-gw-e2e-smoke | grep Image`

3. **MariaDB "Access denied":**
   - Check `secrets.env` has `MARIADB_ROOT_PASSWORD` (not `DB_ROOT_PASSWORD`)
   - Verify compose YAML inlines secrets: `grep MARIADB_ROOT_PASSWORD docker-compose.yml`

### Health Check Failures

**Manual health checks:**
```bash
# Admin web (check inside the container — port 3000 is not published to host)
ssh ubuntu@203.0.113.10 'cd /opt/ztlp-net/launch/instances/e2e-smoke && \
  sudo docker compose exec -T admin-web curl -sf http://127.0.0.1:3000/up'

# Whoami (check inside the container — port 8080 on host reaches Launch, not Whoami)
ssh ubuntu@203.0.113.10 'cd /opt/ztlp-net/launch/instances/e2e-smoke && \
  sudo docker compose exec -T whoami wget -qO- http://127.0.0.1:8080/up'

# NS metrics (check inside the container — port 9103 is not published)
ssh ubuntu@203.0.113.10 'cd /opt/ztlp-net/launch/instances/e2e-smoke && \
  sudo docker compose exec -T ns curl -sf http://127.0.0.1:9103/metrics'
```

### Port Conflicts

**Check allocated ports:**
```bash
ssh ubuntu@203.0.113.10 'sudo docker exec ztlp-net-launch python3 -c "
import sqlite3
conn = sqlite3.connect(\"/opt/ztlp-net/launch/data/launch.sqlite3\")
for row in conn.execute(\"SELECT slug, ns_port, relay_port FROM tenant_ports ORDER BY ns_port\"):
    print(row)
"'
```

**Release stuck ports:**
```bash
ssh ubuntu@203.0.113.10 'sudo docker exec ztlp-net-launch python3 -c "
import sqlite3
conn = sqlite3.connect(\"/opt/ztlp-net/launch/data/launch.sqlite3\")
conn.execute(\"DELETE FROM tenant_ports WHERE slug = ?\", (\"stale-slug\",))
conn.commit()
"'
```

---

## Security Notes

### Secrets

- **Never commit `secrets.env`** — generated per-tenant at provision time
- **Location:** `/opt/ztlp-net/launch/instances/<slug>/secrets.env` (chmod 600)
- **Contents:**
  - `NS_ZONE_AUTHORITY_SECRET` — 48-char hex
  - `RELAY_HMAC_SECRET` — 48-char alnum
  - `MARIADB_ROOT_PASSWORD` — 32-char
  - `LAUNCH_TOKEN_SECRET` — 64-char hex

### QUIC Certificates

- **Auto-generated** on first gateway boot
- **Persisted** in `admin-gw-data/quic-cert/` + `whoami-gw-data/quic-cert/`
- **Never rotate** during updates (preserves device registrations)

### TLS / Ingress

- **Current:** Direct IP `203.0.113.10:8080` (HTTP only)
- **Future:** ngrok authtoken pending (Q-1 on Blitz #2930)
- **Plan:** `www.ztlp.net` CNAME → ngrok → EC2 port 8080

---

## Development

### Local Testing

```bash
cd /home/trs/ztlp-wt-ztlpnet/ztlp.net

# Run tests
python3 -m unittest tests.test_tenant_stack tests.test_hosted_per_tenant_flow tests.test_updater -v

# Start launch app locally
python3 launch_app/app.py

# Build Docker image
docker build -t ztlp-net-launch:test .
```

### Git Workflow

**Branch:** `feat/ztlp-net-hosted-tenants` (based on `origin/main`)

**Key commits:**
- `f46678ca` — Add backup tool + --tenant flag
- `68179a66` — Fix policy.toml syntax + volume ownership
- `16f643ca` — F-1: per-tenant stack generator
- `f9729f57` — F-2: Launch signup/claim/enrollment wiring
- `a87de36b` — F-3: rolling updater

**Push:**
```bash
cd /home/trs/ztlp-wt-ztlpnet
git push origin feat/ztlp-net-hosted-tenants
```

---

## Blitz Board Reference

**Item:** #2930 — "ZTLP.net: Multi-Tenant Control Plane"  
**Board:** `/home/trs/ztlp`  
**Slug:** `cb-2930-0554`

**Cards:**
- `T-1` [done] — AWS Lightsail host `ztlp-net` @ `44.230.7.100` (legacy)
- `F-1` [done] — Per-tenant Docker stack generator
- `F-2` [done] — Launch signup/claim/enrollment
- `F-3` [done] — Rolling update manager
- `T-4` [done] — EC2 provisioned `c6a.large` @ `203.0.113.10`
- `T-2` [doing] — Ship images, E2E signup test (95% complete)
- `T-3` [blocked] — Public ingress (ngrok) — waiting on Q-1 authtoken

**Commands:**
```bash
cd /home/trs/ztlp
sf --item 2930 status          # View board
sf --item 2930 sync            # Pull latest
sf --item 2930 ask "question"  # Ask Steven
```

---

## AWS Resources

**EC2 Instance:**
- ID: `i-0cf873feeb178cedd`
- Type: `c6a.large` (2 vCPU, 4 GiB RAM)
- AMI: `ami-07c8d811e6ed3823c` (Ubuntu 24.04)
- Region: `us-west-2b`
- EIP: `203.0.113.10` (`eipalloc-044ecd7a7c247ba14`)

**Security Group:** `sg-0653f81d5648027c1`
- Ingress: 22 (SSH), 80 (HTTP), 443 (HTTPS), 8080 (Launch), 24000-24999/udp (ZTLP NS/relay)

**VPC:** `vpc-0a75cf84bf898bdb4`  
**Subnet:** `subnet-0ba2762350bdfac47`

**SSH:**
```bash
ssh -i ~/.ssh/ztlp-host.pem ubuntu@203.0.113.10
```

**Lightsail (legacy):**
- `ztlp-net` @ `44.230.7.100` (static IP `WCDCMPIP`)
- Still running, not used by new EC2 stack

---

## Cost Estimate

**EC2 c6a.large:**
- Compute: $0.0425/hr × 730 hrs = $31.03/mo
- EBS gp3 100 GiB: $8.00/mo
- EIP (in-use): $0.00/mo
- **Total:** ~$39/mo + data transfer

**Comparison:**
- AWS Lightsail Medium: $20/mo (shared CPU, 4 GiB RAM)
- EC2 c6a.large: $39/mo (dedicated CPU, better performance)
- EC2 c6a.xlarge: $92/mo (4 vCPU, 8 GiB RAM)

---

## Next Steps

1. **Complete T-2:** Run fresh E2E signup test (signup → claim → provision → enroll)
2. **Wire ngrok (T-3):** Add authtoken to `ngrok` container, update DNS CNAME
3. **Add TLS:** Let's Encrypt cert for `www.ztlp.net` via ngrok or direct
4. **Monitor:** Add CloudWatch alarms for CPU, memory, disk
5. **Automate backups:** Cron job → `ztlp-net-backup --all` nightly
6. **Document rollback:** Test restore from backup on fresh tenant

---

**Last updated:** 2026-12-17  
**Branch:** `feat/ztlp-net-hosted-tenants`  
**Host:** `203.0.113.10` (EC2 `c6a.large`)  
**Blitz:** #2930