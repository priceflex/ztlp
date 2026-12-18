"""Per-tenant ZTLP Docker stack generator and UDP port-pool allocator.

Each tenant signup on ztlp.net gets an isolated Docker Compose stack on its own
Docker bridge network containing:
  - ns             (ztlp-ns, closed registration + zone authority + disk Mnesia)
  - relay          (ztlp-relay, prod HMAC mode with non-hex alnum48 zone secret)
  - db             (dedicated mariadb:11.4.7 per tenant, D-2)
  - admin-web      (ztlp-admin Rails web, ZTLP_REQUIRE_GATEWAY=1)
  - admin-jobs     (ztlp-admin SolidQueue worker)
  - admin-gateway  (ztlp-gateway forwarding admin.<zone> -> admin-web:3000)
  - whoami         (ztlp-whoami identity demo app)
  - whoami-gateway (ztlp-gateway forwarding whoami.<zone> -> whoami:8080)

Only the tenant's allocated NS and Relay UDP ports are published on the host.
All internal ports (NS :9103, Relay :9101, MariaDB :3306, Admin :3000,
Whoami :8080) stay private on the tenant's Docker bridge network.

Image tags are parameterized via environment variables (loaded from a shared
platform releases.env) so the rolling updater can upgrade all tenants without
rewriting secrets or rotating QUIC certificates.
"""

from __future__ import annotations

import datetime as dt
import os
import re
import secrets
import sqlite3
import string
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Tuple


DEFAULT_UDP_POOL_START = 24000
DEFAULT_UDP_POOL_END = 24999

DEFAULT_NS_IMAGE = "ztlp-ns:2026.12.08"
DEFAULT_RELAY_IMAGE = "ztlp-relay:2026.12.08"
DEFAULT_ADMIN_IMAGE = "ztlp-admin:2026.12.08"
DEFAULT_GATEWAY_IMAGE = "ztlp-gateway:v0.39.0"
DEFAULT_WHOAMI_IMAGE = "ztlp-whoami:0.1.0"
DEFAULT_DB_IMAGE = "mariadb:11.4.7"

_ALNUM = string.ascii_letters + string.digits


@dataclass(frozen=True)
class TenantPorts:
    slug: str
    ns_port: int
    relay_port: int


@dataclass(frozen=True)
class TenantStackResult:
    slug: str
    zone: str
    instance_dir: str
    compose_path: str
    secrets_path: str
    env_path: str
    ports: TenantPorts


def zone_env_slug(zone: str) -> str:
    """Convert a zone name like 'acme.ztlp' to 'ACME_ZTLP' for ZTLP_HMAC_SECRET_*."""
    cleaned = re.sub(r"[^A-Z0-9]+", "_", zone.strip().upper()).strip("_")
    if not cleaned:
        raise ValueError(f"invalid zone for env slug: {zone!r}")
    return cleaned


def generate_non_hex_alnum48() -> str:
    """Generate a 48-char alphanumeric secret guaranteed to contain a non-hex char.

    Spec F20: the Elixir relay hex-decodes 64-hex secrets while the Rust gateway
    uses raw ASCII bytes. Guaranteeing at least one [g-zG-Z] character forces
    both sides to use the exact same raw bytes.
    """
    while True:
        candidate = "".join(secrets.choice(_ALNUM) for _ in range(48))
        if re.search(r"[g-zG-Z]", candidate):
            return candidate


def ensure_port_pool_schema(conn: sqlite3.Connection) -> None:
    """Create the collision-free tenant_ports table if absent."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS tenant_ports (
            slug TEXT PRIMARY KEY,
            ns_port INTEGER NOT NULL UNIQUE,
            relay_port INTEGER NOT NULL UNIQUE,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.commit()


def allocate_tenant_ports(
    conn: sqlite3.Connection,
    slug: str,
    pool_start: int = DEFAULT_UDP_POOL_START,
    pool_end: int = DEFAULT_UDP_POOL_END,
) -> TenantPorts:
    """Allocate (or return existing) sequential (ns_port, relay_port) UDP pair."""
    if not slug or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", slug):
        raise ValueError(f"invalid tenant slug: {slug!r}")
    if pool_end - pool_start < 1:
        raise ValueError(f"invalid UDP port pool: {pool_start}-{pool_end}")

    ensure_port_pool_schema(conn)

    row = conn.execute(
        "SELECT ns_port, relay_port FROM tenant_ports WHERE slug = ?",
        (slug,),
    ).fetchone()
    if row is not None:
        return TenantPorts(slug=slug, ns_port=int(row[0]), relay_port=int(row[1]))

    used = set()
    for ns_p, rel_p in conn.execute("SELECT ns_port, relay_port FROM tenant_ports"):
        used.add(int(ns_p))
        used.add(int(rel_p))

    chosen: Optional[Tuple[int, int]] = None
    port = pool_start
    while port + 1 <= pool_end:
        if port not in used and (port + 1) not in used:
            chosen = (port, port + 1)
            break
        port += 2

    if chosen is None:
        raise RuntimeError(
            f"UDP port pool exhausted ({pool_start}-{pool_end}); cannot allocate for {slug}"
        )

    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()
    conn.execute(
        "INSERT INTO tenant_ports (slug, ns_port, relay_port, created_at) VALUES (?, ?, ?, ?)",
        (slug, chosen[0], chosen[1], now),
    )
    conn.commit()
    return TenantPorts(slug=slug, ns_port=chosen[0], relay_port=chosen[1])


def _parse_env_file(path: str) -> Dict[str, str]:
    parsed: Dict[str, str] = {}
    if not os.path.exists(path):
        return parsed
    with open(path, "r", encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            parsed[k.strip()] = v.strip()
    return parsed


def _chown_recursive(path: str, uid: int, gid: int) -> None:
    """Best-effort chown for Docker volume host dirs (no-op if already root or insufficient perms)."""
    try:
        import subprocess

        subprocess.run(["chown", "-R", f"{uid}:{gid}", path], check=False, capture_output=True)
    except (OSError, subprocess.SubprocessError):
        # Non-fatal: container user may not exist yet or we lack perms; compose will fail with clear logs.
        pass


def ensure_tenant_secrets(instance_dir: str, zone: str) -> str:
    """Create or preserve per-tenant secrets in <instance_dir>/secrets.env (chmod 600).

    Never rotates existing secrets on re-provision; only back-fills missing keys.
    """
    os.makedirs(instance_dir, exist_ok=True)
    secrets_path = os.path.join(instance_dir, "secrets.env")
    existing = _parse_env_file(secrets_path)
    zslug = zone_env_slug(zone)
    hmac_key = f"ZTLP_HMAC_SECRET_{zslug}"

    desired_generators = [
        ("ZTLP_ENROLLMENT_SECRET", lambda: secrets.token_hex(32)),
        ("ZTLP_NS_ADMIN_API_SECRET", lambda: secrets.token_hex(32)),
        ("RELAY_REGISTRATION_SECRET", lambda: secrets.token_hex(32)),
        (hmac_key, generate_non_hex_alnum48),
        ("DB_PASSWORD", generate_non_hex_alnum48),
        ("DB_ROOT_PASSWORD", generate_non_hex_alnum48),
        ("ADMIN_GATEWAY_HEADER_SECRET", lambda: secrets.token_hex(32)),
        ("WHOAMI_GATEWAY_HEADER_SECRET", lambda: secrets.token_hex(32)),
        ("SECRET_KEY_BASE", lambda: secrets.token_hex(64)),
        ("ACTIVE_RECORD_ENCRYPTION_PRIMARY_KEY", lambda: secrets.token_hex(16)),
        ("ACTIVE_RECORD_ENCRYPTION_DETERMINISTIC_KEY", lambda: secrets.token_hex(16)),
        ("ACTIVE_RECORD_ENCRYPTION_KEY_DERIVATION_SALT", lambda: secrets.token_hex(16)),
    ]

    changed = not os.path.exists(secrets_path)
    merged = dict(existing)
    for key, gen in desired_generators:
        if not merged.get(key):
            merged[key] = gen()
            changed = True

    if changed:
        lines = [f"{k}={v}" for k, v in merged.items()]
        with open(secrets_path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        try:
            os.chmod(secrets_path, 0o600)
        except OSError:
            pass

    return merged


def _yaml_quote(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def render_tenant_compose(
    *,
    slug: str,
    zone: str,
    public_ip: str,
    ports: TenantPorts,
    zone_authority_pubkey: str = "",
    admin_devices: Optional[Iterable[str]] = None,
) -> str:
    """Render the per-tenant Docker Compose YAML (NS + Relay + Admin + Whoami + Gateways)."""
    zslug = zone_env_slug(zone)
    hmac_var = f"ZTLP_HMAC_SECRET_{zslug}"
    admin_fqdn = f"admin.{zone}"
    whoami_fqdn = f"whoami.{zone}"

    admin_device_lines = ""
    for mapping in admin_devices or []:
        m = mapping.strip()
        if m:
            admin_device_lines += (
                '      - "--admin-pubkey-email"\n'
                f"      - {_yaml_quote(m)}\n"
            )

    ns_authority_line = ""
    if zone_authority_pubkey.strip():
        ns_authority_line = (
            f'      ZTLP_NS_ZONE_AUTHORITY: {_yaml_quote(f"{zone}={zone_authority_pubkey.strip()}")}\n'
        )
    else:
        ns_authority_line = (
            '      ZTLP_NS_ZONE_AUTHORITY: "${ZTLP_NS_ZONE_AUTHORITY:-}"\n'
        )

    return f"""# Auto-generated per-tenant ZTLP stack for {zone} (slug: {slug})
# Secrets live in secrets.env; image tags can be overridden via platform releases.env.
services:
  ns:
    image: "${{NS_IMAGE:-{DEFAULT_NS_IMAGE}}}"
    container_name: "ztlp-ns-{slug}"
    hostname: "ztlp-ns-{slug}"
    restart: unless-stopped
    ports:
      - "{ports.ns_port}:23096/udp"
    volumes:
      - "./ns-data:/app/data"
    env_file:
      - secrets.env
      - instance.env
    environment:
      ZTLP_NS_PORT: "23096"
      ZTLP_NS_METRICS_BIND: "0.0.0.0"
      ZTLP_NS_METRICS_PORT: "9103"
      ZTLP_NS_STORAGE_MODE: "disk"
      ZTLP_NS_REQUIRE_REGISTRATION_AUTH: "true"
      ZTLP_NS_CLOSED_REGISTRATION: "true"
{ns_authority_line}      ZTLP_LOG_FORMAT: "json"
      ZTLP_ENROLLMENT_SECRET: "${{ZTLP_ENROLLMENT_SECRET}}"
      ZTLP_NS_ADMIN_API_SECRET: "${{ZTLP_NS_ADMIN_API_SECRET}}"
    networks:
      - tenant

  relay:
    image: "${{RELAY_IMAGE:-{DEFAULT_RELAY_IMAGE}}}"
    container_name: "ztlp-relay-{slug}"
    hostname: "ztlp-relay-{slug}"
    restart: unless-stopped
    depends_on:
      - ns
    ports:
      - "{ports.relay_port}:23095/udp"
    env_file:
      - secrets.env
    environment:
      ZTLP_RELAY_PORT: "23095"
      ZTLP_RELAY_HMAC_MODE: "prod"
      ZTLP_RELAY_REGISTRATION_SECRET: "${{RELAY_REGISTRATION_SECRET}}"
      {hmac_var}: "${{{hmac_var}}}"
    networks:
      - tenant

  db:
    image: "${{DB_IMAGE:-{DEFAULT_DB_IMAGE}}}"
    container_name: "ztlp-admin-db-{slug}"
    restart: unless-stopped
    command: --character-set-server=utf8mb4 --collation-server=utf8mb4_unicode_ci
    env_file:
      - secrets.env
    environment:
      MARIADB_DATABASE: ztlp_admin
      MARIADB_USER: ztlp_admin
      MARIADB_PASSWORD: "${{DB_PASSWORD}}"
      MARIADB_ROOT_PASSWORD: "${{DB_ROOT_PASSWORD}}"
    volumes:
      - "./db:/var/lib/mysql"
    healthcheck:
      test: ["CMD", "healthcheck.sh", "--connect", "--innodb_initialized"]
      interval: 5s
      timeout: 5s
      retries: 30
    networks:
      - tenant

  admin-web:
    image: "${{ADMIN_IMAGE:-{DEFAULT_ADMIN_IMAGE}}}"
    container_name: "ztlp-admin-web-{slug}"
    restart: unless-stopped
    depends_on:
      db:
        condition: service_healthy
      ns:
        condition: service_started
    env_file:
      - secrets.env
    environment: &admin_env
      DATABASE_URL: "mysql2://ztlp_admin:${{DB_PASSWORD}}@db/ztlp_admin"
      RAILS_ENV: "production"
      RAILS_LOG_TO_STDOUT: "1"
      FORCE_SSL: "false"
      ADMIN_ALLOWED_HOSTS: "{admin_fqdn},127.0.0.1,admin-web"
      ZTLP_ZONE: "{zone}"
      ZTLP_NS_ADDR: "{public_ip}:{ports.ns_port}"
      ZTLP_NS_PUBLISH_ADDR: "ns:23096"
      ZTLP_NS_ADMIN_BASE_URL: "http://ns:9103"
      ZTLP_REQUIRE_GATEWAY: "1"
      ZTLP_GATEWAY_HEADER_SECRET: "${{ADMIN_GATEWAY_HEADER_SECRET}}"
      ZTLP_GATEWAY_AUDIENCE: "admin"
    volumes:
      - "./admin-data:/data"
    networks:
      - tenant

  admin-jobs:
    image: "${{ADMIN_IMAGE:-{DEFAULT_ADMIN_IMAGE}}}"
    container_name: "ztlp-admin-jobs-{slug}"
    restart: unless-stopped
    command: ["bin/jobs"]
    depends_on:
      - admin-web
    env_file:
      - secrets.env
    environment: *admin_env
    volumes:
      - "./admin-data:/data"
    networks:
      - tenant

  admin-gateway:
    image: "${{GATEWAY_IMAGE:-{DEFAULT_GATEWAY_IMAGE}}}"
    container_name: "ztlp-admin-gw-{slug}"
    restart: unless-stopped
    user: "1000:1000"
    depends_on:
      - ns
      - relay
      - admin-web
    env_file:
      - secrets.env
    environment:
      ZTLP_QUIC_CERT_DIR: "/data/quic-cert"
      {hmac_var}: "${{{hmac_var}}}"
      RUST_LOG: "info"
    volumes:
      - "./admin-gw-data:/data"
    command:
      - "listen"
      - "--gateway"
      - "--bind"
      - "0.0.0.0:23097"
      - "--key"
      - "/data/identity.json"
      - "--forward"
      - "admin:admin-web:3000"
      - "--ns-server"
      - "ns:23096"
      - "--relay"
      - "relay:23095"
      - "--service-name"
      - "admin"
      - "--zone"
      - "{zone}"
      - "--ns-register-name"
      - "{admin_fqdn}"
      - "--max-sessions"
      - "100"
      - "--policy"
      - "/data/policy.toml"
      - "--no-punch"
      - "--http-inject-headers"
      - "--header-hmac-secret"
      - "${{ADMIN_GATEWAY_HEADER_SECRET}}"
{admin_device_lines}    networks:
      - tenant

  whoami:
    image: "${{WHOAMI_IMAGE:-{DEFAULT_WHOAMI_IMAGE}}}"
    container_name: "ztlp-whoami-{slug}"
    restart: unless-stopped
    env_file:
      - secrets.env
    environment:
      PORT: "8080"
      BIND: "0.0.0.0"
      ZTLP_GATEWAY_HEADER_SECRET: "${{WHOAMI_GATEWAY_HEADER_SECRET}}"
      ZTLP_GATEWAY_AUDIENCE: "whoami"
    networks:
      - tenant

  whoami-gateway:
    image: "${{GATEWAY_IMAGE:-{DEFAULT_GATEWAY_IMAGE}}}"
    container_name: "ztlp-whoami-gw-{slug}"
    restart: unless-stopped
    user: "1000:1000"
    depends_on:
      - ns
      - relay
      - whoami
    env_file:
      - secrets.env
    environment:
      ZTLP_QUIC_CERT_DIR: "/data/quic-cert"
      {hmac_var}: "${{{hmac_var}}}"
      RUST_LOG: "info"
    volumes:
      - "./whoami-gw-data:/data"
    command:
      - "listen"
      - "--gateway"
      - "--bind"
      - "0.0.0.0:23098"
      - "--key"
      - "/data/identity.json"
      - "--forward"
      - "whoami:whoami:8080"
      - "--ns-server"
      - "ns:23096"
      - "--relay"
      - "relay:23095"
      - "--service-name"
      - "whoami"
      - "--zone"
      - "{zone}"
      - "--ns-register-name"
      - "{whoami_fqdn}"
      - "--max-sessions"
      - "100"
      - "--policy"
      - "/data/policy.toml"
      - "--no-punch"
      - "--http-inject-headers"
      - "--header-hmac-secret"
      - "${{WHOAMI_GATEWAY_HEADER_SECRET}}"
    networks:
      - tenant

networks:
  tenant:
    name: "ztlp_tenant_{slug}"
    driver: bridge
"""


def write_tenant_stack(
    *,
    conn: sqlite3.Connection,
    instance_root: str,
    slug: str,
    zone: str,
    org_name: str,
    admin_email: str,
    public_ip: str,
    pool_start: int = DEFAULT_UDP_POOL_START,
    pool_end: int = DEFAULT_UDP_POOL_END,
    zone_authority_pubkey: str = "",
    admin_devices: Optional[List[str]] = None,
) -> TenantStackResult:
    """Allocate ports, ensure secrets, create data dirs, and write tenant compose files."""
    ports = allocate_tenant_ports(conn, slug, pool_start=pool_start, pool_end=pool_end)
    instance_dir = os.path.join(instance_root, slug)
    os.makedirs(instance_dir, exist_ok=True)

    for sub in ("ns-data", "db", "admin-data", "admin-gw-data", "whoami-gw-data"):
        sub_path = os.path.join(instance_dir, sub)
        os.makedirs(sub_path, exist_ok=True)
        # Host-side chown is best-effort; Docker will bind-mount these dirs into containers
        # running as UID 999 (NS/Erlang, MariaDB) or 1000 (gateways). If chown fails (non-root),
        # containers will log clear permission errors and ops will fix on-host.
        if sub in ("ns-data", "db"):
            _chown_recursive(sub_path, 999, 999)
        elif sub in ("admin-gw-data", "whoami-gw-data"):
            _chown_recursive(sub_path, 1000, 1000)

    # Default fail-open-within-zone policy files for initial gateway boot until admin panel pushes updates
    for gw_sub, svc_name in (("admin-gw-data", "admin"), ("whoami-gw-data", "whoami")):
        policy_path = os.path.join(instance_dir, gw_sub, "policy.toml")
        if not os.path.exists(policy_path):
            with open(policy_path, "w", encoding="utf-8") as fh:
                fh.write(
                    f'default = "allow"\n\n'
                    f'[[services]]\n'
                    f'name = "{svc_name}"\n'
                    f'allow = ["*"]\n'
                )

    ensure_tenant_secrets(instance_dir, zone)

    created_at = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()
    env_path = os.path.join(instance_dir, "instance.env")
    existing_env = _parse_env_file(env_path)
    zauth = zone_authority_pubkey.strip() or existing_env.get("ZTLP_NS_ZONE_AUTHORITY", "")
    if zauth and "=" not in zauth:
        zauth = f"{zone}={zauth}"

    env_lines = [
        f"ZTLP_INSTANCE_SLUG={slug}",
        f"ZTLP_ORG_NAME={org_name}",
        f"ZTLP_ADMIN_EMAIL={admin_email}",
        f"ZTLP_ZONE={zone}",
        f"ZTLP_PUBLIC_IP={public_ip}",
        f"ZTLP_NS_PORT={ports.ns_port}",
        f"ZTLP_RELAY_PORT={ports.relay_port}",
        f"ZTLP_NS_ZONE_AUTHORITY={zauth}",
        f"ZTLP_CREATED_AT={existing_env.get('ZTLP_CREATED_AT') or created_at}",
    ]
    with open(env_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(env_lines) + "\n")

    compose_path = os.path.join(instance_dir, "docker-compose.yml")
    compose_yaml = render_tenant_compose(
        slug=slug,
        zone=zone,
        public_ip=public_ip,
        ports=ports,
        zone_authority_pubkey=zone_authority_pubkey,
        admin_devices=admin_devices,
    )

    # Resolve secrets.env variables inline into compose YAML to avoid docker compose interpolation warnings
    # Pattern: ${{VAR}} in Python f-string -> ${VAR} in rendered YAML -> need to substitute before docker compose sees it
    secrets_path = os.path.join(instance_dir, "secrets.env")
    if os.path.exists(secrets_path):
        secrets = _parse_env_file(secrets_path)
        import re

        def replace_var(match):
            var_name = match.group(1)
            return secrets.get(var_name, "")

        # Docker compose uses ${VAR} syntax after Python .format() turns ${{ }} into ${}
        compose_yaml = re.sub(r"\$\{(\w+)\}", replace_var, compose_yaml)

    with open(compose_path, "w", encoding="utf-8") as fh:
        fh.write(compose_yaml)

    return TenantStackResult(
        slug=slug,
        zone=zone,
        instance_dir=instance_dir,
        compose_path=compose_path,
        secrets_path=os.path.join(instance_dir, "secrets.env"),
        env_path=env_path,
        ports=ports,
    )
