# ZTLP.net Hosted Per-Tenant Control Plane — Plan Review & Implementation Plan

Date: 2026-12-16
Blitz item: `#2930` (`ZTLP.NET NS / Relay`)
Worktree: `/home/trs/ztlp-wt-ztlpnet` (branch `feat/ztlp-net-hosted-tenants`, based on `origin/main` `fae546f6`)
Current AWS host: `ztlp-net` (`44.230.7.100`, Lightsail `medium_3_0`, static IP `WCDCMPIP`) — migrating to dedicated-CPU EC2 per D-1.

## Locked Decisions (Steven, 2026-12-16 on Blitz #2930)

- **D-1 = `ec2_now`:** Move to a dedicated-CPU EC2 instance now (`c7i-flex.large` or `c6a.xlarge`) rather than staying on burstable Lightsail.
- **D-2 = `per_tenant_mariadb`:** Dedicated MariaDB 11.4.7 container per tenant for strict process/filesystem DB isolation.
- **D-3 = `wire_ngrok_now`:** Wire ngrok to `:8080` with `--url=https://www.ztlp.net` once Steven provides a dedicated agent ngrok authtoken (`www.ztlp.net` CNAME is already green on domain ID `rd_3DjqGATspoiKDqtQjP3IjQUwuPO`).

## Goal

When someone registers on `ztlp.net`, Launch builds, deploys, and manages an isolated Docker stack for their zone containing:
1. Their own **ZTLP Name Server** (`ztlp-ns`)
2. Their own **ZTLP Relay** (`ztlp-relay`)
3. Their own **ZTLP Admin Panel** (`ztlp-admin` web + jobs + DB) behind its own ZTLP gateway (`admin.<zone>`)
4. Their own **Whoami** identity demo service (`ztlp-whoami`) behind its own ZTLP gateway (`whoami.<zone>`)
5. **Automated updates** across all hosted tenant stacks when new ZTLP releases ship, without losing Mnesia/DB state or rotating secrets/QUIC certs.

## Plan Review — Changes Needed vs Initial Draft

1. **Compute sizing & CPU type (host mismatch):**
   - Requested: dedicated-CPU EC2 that is not too expensive.
   - Currently deployed: Lightsail Medium (`medium_3_0`, 2 burstable vCPU, 3.7 GiB RAM, $24/mo).
   - Live container memory measured on `ztlp-primary-ns-2`:
     - `ztlp-ns`: ~104 MiB
     - `ztlp-relay`: ~98 MiB
     - `ztlp-admin-db` (MariaDB): ~169 MiB
     - `ztlp-admin-web` (Rails): ~105 MiB
     - `ztlp-admin-jobs` (SolidQueue): ~321 MiB
     - `ztlp-admin-gateway` (Rust): ~3 MiB
     - `ztlp-whoami` + gateway: ~25 MiB
     - **Total per tenant: ~820 MiB RAM** (so 3.7 GiB Lightsail fits ~3 tenants max, and burstable CPU credits can exhaust under load).
   - Change: Track host migration to dedicated-CPU EC2 (e.g., `c7i-flex.large` or `c6a.xlarge`) as a decision (`D-1`), and evaluate shared MariaDB (one isolated DB + user per tenant, saves ~170 MiB/tenant) as a decision (`D-2`).

2. **Per-tenant Docker bridge networking & collision-free UDP port pool:**
   - The previous plan did not address port collisions on `network_mode: host`. Multiple tenants on one host cannot all bind `9101`, `9103`, `3000`, `8080`, `3306` on host loopback.
   - Change: Each tenant runs on its own Docker bridge network (`ztlp_tenant_<slug>`). Only the tenant's public UDP ports publish to the host:
     - `<ns_udp_port>:23096/udp`
     - `<relay_udp_port>:23095/udp`
   - Gateways use `--no-punch` and reach their tenant's relay/NS over the tenant bridge (and advertise the tenant's public `IP:RELAY_PORT` / `IP:NS_PORT` to clients).
   - Replace `hash % 900` port picking with a SQLite-backed `tenant_ports` table allocating sequential blocks from a configurable UDP pool (default `24000-24999/udp`), and open that UDP range on the cloud firewall.

3. **Adopt canonical `scripts/ztlp-bootstrap` security posture (not legacy `bootstrap` Rails):**
   - `origin/main` already ships `scripts/ztlp-bootstrap` (v0.39.0) with the production security baseline:
     - `ZTLP_NS_REQUIRE_REGISTRATION_AUTH=true` + `ZTLP_NS_CLOSED_REGISTRATION=true` + `ZTLP_NS_ZONE_AUTHORITY`
     - Non-hex `alnum48` relay zone secret (spec F20: relay hex-decodes hex secrets, Rust gateway uses ASCII bytes)
     - `ztlp-admin` (`2026.12.08`+) with `ZTLP_REQUIRE_GATEWAY=1`, `ZTLP_GATEWAY_HEADER_SECRET`, `ZTLP_GATEWAY_AUDIENCE=admin`
     - `ztlp-gateway:v0.39.0` (with H1 fail-closed header injection from PR #151, and persistent `ZTLP_QUIC_CERT_DIR=/data/quic-cert` so upgrades do not break client cert pins)
     - `ztlp-whoami:0.1.0` (`examples/whoami`) with its own `ZTLP_GATEWAY_HEADER_SECRET`, `ZTLP_GATEWAY_AUDIENCE=whoami`, and gateway forwarding `whoami.<zone>`
   - Enrollment flow: After tenant containers are healthy, Launch mints a one-time enrollment token from the tenant's own `ztlp-admin` carrying `PUBLIC_IP:<ns_port>`, `PUBLIC_IP:<relay_port>`, the tenant NS's `NS registration public key`, and the tenant's relay secret. First enrolled device is auto-linked as the tenant's `admin` SSO device so `http://admin.<zone>` and `http://whoami.<zone>` work immediately.

4. **Add an automated rolling update manager (missing from previous plan):**
   - Tenant compose files reference image tags via a shared platform release manifest (`/opt/ztlp-net/releases.env`: `NS_IMAGE`, `RELAY_IMAGE`, `ADMIN_IMAGE`, `GATEWAY_IMAGE`, `WHOAMI_IMAGE`) rather than hardcoded tags.
   - `ztlp-net-updater` CLI/cron pulls/loads updated images, updates `releases.env`, and rolls tenants one by one:
     1. Backup MariaDB dump + NS Mnesia data
     2. `docker compose --env-file /opt/ztlp-net/releases.env up -d --no-deps ns relay admin-web admin-jobs admin-gateway whoami whoami-gateway`
     3. Verify NS `/metrics`, admin `/up`, whoami `/up`, and gateway registration
     4. Roll back that tenant to the previous tag on health-check failure and stop the rollout.

5. **Retire the unused shared open-registration NS/relay on `44.230.7.100`:**
   - Currently `ztlp-net-ns` (`regauth=false`, `closed_registration=false`) and `ztlp-net-relay` are running on `23096/23095` on `44.230.7.100`. Since each tenant gets its own NS/relay, the shared open-registration pair is unnecessary attack surface and wastes ~200 MiB RAM.

6. **Git worktree hygiene:**
   - `/home/trs/ztlp` is shared with Blitz item `#2197` and sits on an old branch (`43e01382`). All `#2930` code changes happen in `/home/trs/ztlp-wt-ztlpnet` (`feat/ztlp-net-hosted-tenants` off `origin/main`).

## Implementation Slices

- **T-1 (in review):** Base AWS box stood up (`44.230.7.100`, Docker, base images, current launch app serving `/health`, `/start`, `/downloads`).
- **F-1 (doing):** Per-tenant Docker stack generator + SQLite port-pool allocator + `ztlp-bootstrap` security wiring (`ns`, `relay`, `admin`, `admin-gateway`, `whoami`, `whoami-gateway`) with unit + compose-config tests.
- **F-2 (ready):** Wire `launch_app/app.py` provision + claim/enrollment flow to the new per-tenant stack, minting enrollment tokens against the tenant's own NS/relay and linking the first enrolled device as admin SSO.
- **F-3 (ready):** Automated rolling update manager (`ztlp-net-updater`) + shared `releases.env` manifest + backup/health-check/rollback tests.
- **T-2 (ready):** Build & ship `ztlp-whoami:0.1.0` and `ztlp-gateway:v0.39.0` to host, open UDP tenant port pool (`24000-24999/udp`), retire shared open-reg NS/relay, run full E2E signup -> enroll -> `admin.<zone>` + `whoami.<zone>` test.
- **T-3 (backlog):** Public ingress (ngrok or TLS reverse proxy + GoDaddy DNS cutover for `ztlp.net` / `www.ztlp.net`) & email claim-link delivery.
