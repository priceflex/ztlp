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

import base64
import contextlib
import datetime as dt
import hashlib
import json
import os
import re
import secrets
import sqlite3
import string
import subprocess
import tempfile
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Tuple


def _openssl_genpkey(algorithm: str) -> Tuple[bytes, bytes]:
    """Generate a raw 32-byte (public_key, private_key) pair via openssl Popen (isolated from subprocess.run mocks)."""
    # RFC 8410: Ed25519/X25519 PKCS#8 DER ends with the 32-byte private key; SPKI DER ends with the 32-byte pubkey.
    p1 = subprocess.Popen(
        ["openssl", "genpkey", "-algorithm", algorithm, "-outform", "DER"],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    priv_der, _ = p1.communicate(timeout=15)
    if p1.returncode != 0 or len(priv_der) < 32:
        raise RuntimeError(f"openssl genpkey {algorithm} failed (rc={p1.returncode})")

    p2 = subprocess.Popen(
        ["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    pub_der, _ = p2.communicate(input=priv_der, timeout=15)
    if p2.returncode != 0 or len(pub_der) < 32:
        raise RuntimeError(f"openssl pkey -pubout {algorithm} failed (rc={p2.returncode})")

    return pub_der[-32:], priv_der[-32:]


def _gen_ed25519_keypair() -> Tuple[bytes, bytes]:
    """Generate a raw 32-byte (public_key, private_seed) Ed25519 pair without external Python deps."""
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

        sk = Ed25519PrivateKey.generate()
        pub = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        seed = sk.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        return pub, seed
    except ImportError:
        return _openssl_genpkey("ED25519")


def _gen_x25519_keypair() -> Tuple[bytes, bytes]:
    """Generate a raw 32-byte (public_key, private_key) X25519 pair without external Python deps."""
    try:
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

        sk = X25519PrivateKey.generate()
        pub = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        priv = sk.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        return pub, priv
    except ImportError:
        return _openssl_genpkey("X25519")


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


def generate_zone_authority_keypair() -> Tuple[str, str]:
    """Generate an Ed25519 keypair for tenant zone authority.

    Returns (public_key_hex, private_seed_hex) for NS zone authority configuration.
    The NS expects a 64-character lowercase hex public key (Ed25519 verifying key).
    The private seed is 32 bytes (64 hex chars); the public key is derived from it.
    """
    pub, seed = _gen_ed25519_keypair()
    return pub.hex(), seed.hex()


def ensure_zone_authority(instance_dir: str, zone: str) -> str:
    """Create or preserve tenant zone authority keypair and return the public key hex.

    Each tenant needs a persistent zone authority to govern tenant NAME registration
    in closed-registration mode. If missing, generate a new keypair and persist it.
    Returns the 64-char lowercase hex Ed25519 public key that NS pins for the zone.
    """
    auth_priv_path = os.path.join(instance_dir, "zone-authority-priv.txt")
    auth_pub_path = os.path.join(instance_dir, "zone-authority-pub.txt")

    if os.path.exists(auth_priv_path) and os.path.exists(auth_pub_path):
        # Preserve existing authority
        with open(auth_pub_path, "r", encoding="utf-8") as fh:
            return fh.read().strip()

    # Generate new Ed25519 authority keypair
    pk_hex, sk_hex = generate_zone_authority_keypair()

    # Persist both keys (private key for signing, public key for NS configuration)
    # Create private key file with mode 0600 BEFORE writing content to avoid umask exposure.
    priv_fd = os.open(auth_priv_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(priv_fd, 0o600)
    with os.fdopen(priv_fd, "w", encoding="utf-8") as fh:
        fh.write(sk_hex + "\n")

    pub_fd = os.open(auth_pub_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(pub_fd, 0o600)
    with os.fdopen(pub_fd, "w", encoding="utf-8") as fh:
        fh.write(pk_hex + "\n")

    return pk_hex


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


def _decode_dotenv_double_quoted(inner: str) -> str:
    """Decode escape sequences emitted by _quote_dotenv_literal (app.py).

    The writer escapes backslash -> double-backslash,
    double-quote -> backslash-quote, and
    ``$`` -> ``$$`` inside double quotes.  Compose's env_file parser
    decodes those back; our _parse_env_file must do the same so callers
    get the original value, not the encoded one.  Unquoted and
    single-quoted values are taken verbatim (no interpolation).
    """
    out: list[str] = []
    i = 0
    while i < len(inner):
        ch = inner[i]
        if ch == "\\" and i + 1 < len(inner):
            nxt = inner[i + 1]
            if nxt == "\\":
                out.append("\\")
            elif nxt == '"':
                out.append('"')
            else:
                out.append(ch)
                out.append(nxt)
            i += 2
            continue
        if ch == "$" and i + 1 < len(inner) and inner[i + 1] == "$":
            out.append("$")
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _encode_dotenv_double_quoted(value: str) -> str:
    """Encode a value into a Compose-compatible double-quoted dotenv literal.

    Inverse of _decode_dotenv_double_quoted: escapes backslash -> double
    backslash, double-quote -> backslash-quote, and ``$`` -> ``$$`` (Compose
    interpolation escape). Surrounding double quotes are preserved for both
    Compose env_file parsing and _parse_env_file round-trip.
    """
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("$", "$$")
    return f'"{escaped}"'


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
            v = v.strip()
            # Strip surrounding quotes (dotenv convention): both single and
            # double-quoted values are common. Compose env_file and
            # python-dotenv both honour this; our writer (_quote_dotenv_literal)
            # emits double-quoted values for user-supplied strings.
            # Double-quoted values also decode the escape sequences the
            # writer emits (CodeRabbit PR #198: doubled dollar -> dollar,
            # doubled backslash -> backslash, backslash-quote -> quote) so
            # callers receive the original value, not the encoded one.
            # Single-quoted and unquoted values are literal.
            if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
                v = _decode_dotenv_double_quoted(v[1:-1])
            elif len(v) >= 2 and v[0] == "'" and v[-1] == "'":
                v = v[1:-1]
            parsed[k.strip()] = v
    return parsed


def _chown_recursive(path: str, uid: int, gid: int) -> None:
    """Best-effort chown for Docker volume host dirs (no-op if already root or insufficient perms)."""
    try:
        import subprocess

        subprocess.run(["chown", "-R", f"{uid}:{gid}", path], check=False, capture_output=True)
    except (OSError, subprocess.SubprocessError):
        # Non-fatal: container user may not exist yet or we lack perms; compose will fail with clear logs.
        pass


def ensure_tenant_secrets(instance_dir: str, zone: str) -> Dict[str, str]:
    """Create or preserve per-tenant secrets in <instance_dir>/secrets.env (chmod 600).

    Never rotates existing secrets on re-provision; only back-fills missing keys.

    Existing serialized lines are preserved VERBATIM during backfill so a
    quoted value like ``"Alice$$Bob"`` keeps its quoting/escaping (CodeRabbit
    PR #198). Re-serializing decoded values as bare ``KEY=value`` would expose
    ``$`` to Compose interpolation on the next start and strip surrounding-space
    protection. Newly back-filled keys are encoded with
    _encode_dotenv_double_quoted so they match the parser and Compose.
    """
    os.makedirs(instance_dir, exist_ok=True)
    secrets_path = os.path.join(instance_dir, "secrets.env")

    # Preserve exact on-disk serialization for every existing KEY=value line,
    # while also building the decoded lookup dict via the shared parser.
    existing: Dict[str, str] = _parse_env_file(secrets_path)
    existing_lines_by_key: Dict[str, str] = {}
    if os.path.exists(secrets_path):
        with open(secrets_path, "r", encoding="utf-8") as fh:
            for raw in fh:
                line = raw.rstrip("\n")
                stripped = line.strip()
                if not stripped or stripped.startswith("#") or "=" not in line:
                    continue
                key = line.split("=", 1)[0].strip()
                # Match _parse_env_file last-wins semantics for duplicate keys.
                existing_lines_by_key[key] = line
    existing_lines: List[str] = list(existing_lines_by_key.values())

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
    # Newly-generated keys, in generator order, encoded for write-back.
    new_lines: List[str] = []
    for key, gen in desired_generators:
        if not merged.get(key):
            value = gen()
            merged[key] = value
            new_lines.append(f"{key}={_encode_dotenv_double_quoted(value)}")
            changed = True

    if changed:
        # Keep every existing line byte-for-byte; only append back-filled keys.
        lines = existing_lines + new_lines
        payload = "\n".join(lines) + "\n"
        fd = os.open(secrets_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        # fdopen takes ownership of fd on success (the file object's
        # context manager closes it); if fdopen itself raises, we still
        # own the raw fd and must close it. NEVER close the raw fd after
        # fdopen succeeded — a write/close error there finds the
        # descriptor already closed, and another thread may have reused
        # that fd number in between.
        with contextlib.ExitStack() as stack:
            try:
                fh = os.fdopen(fd, "w", encoding="utf-8")
            except Exception:
                # fdopen failed — fd still open, we own it.
                with contextlib.suppress(OSError):
                    os.close(fd)
                raise
            stack.enter_context(fh)
            fh.write(payload)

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
        # Fail-closed: a fresh tenant stack must carry a pinned zone authority pubkey.
        # An empty authority leaves tenant names ungoverned on a fresh closed NS.
        raise ValueError(
            "zone_authority_pubkey is required: render_tenant_compose must not fall back "
            "to an unpinned or empty ZTLP_NS_ZONE_AUTHORITY (tenant_zone_authority must be generated first)"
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
      - "--zone-hmac-secret-env"
      - "{hmac_var}"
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
      # [14] Pass the exact generated HMAC env var name so relay and gateways
      # agree on the variable name even for zones with double hyphens.
      - "--zone-hmac-secret-env"
      - "{hmac_var}"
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

    # [13] MAJOR SECURITY: Initialize and pin the tenant zone authority pubkey.
    # Generate a persistent authority keypair if not provided, so closed NS
    # registration is properly governed from day one (not left unpinned).
    if not zone_authority_pubkey.strip():
        zone_authority_pubkey = ensure_zone_authority(instance_dir, zone)

    # [15] MAJOR STABILITY: Create both gateway identities before starting Compose.
    # Gateways need identity.json files in their data dirs; generate if missing.
    for gw_sub in ("admin-gw-data", "whoami-gw-data"):
        gw_path = os.path.join(instance_dir, gw_sub)
        identity_path = os.path.join(gw_path, "identity.json")
        if not os.path.exists(identity_path):
            # Generate a fresh NodeIdentity matching proto/src/identity.rs:
            # node_id (16 bytes hex), X25519 static keypair (Noise handshake),
            # and Ed25519 signing key seed (NS registration signatures).
            x_pk, x_sk = _gen_x25519_keypair()
            signing_pub, signing_seed = _gen_ed25519_keypair()
            node_id = hashlib.sha256(signing_pub).digest()[:16]

            identity = {
                "node_id": node_id.hex(),
                "static_private_key": x_sk.hex(),
                "static_public_key": x_pk.hex(),
                "signing_key_seed": signing_seed.hex(),
            }

            # Create identity file with mode 0600 BEFORE writing content to avoid umask exposure.
            id_fd = os.open(identity_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            os.fchmod(id_fd, 0o600)
            with os.fdopen(id_fd, "w", encoding="utf-8") as fh:
                json.dump(identity, fh, indent=2)
            _chown_recursive(gw_path, 1000, 1000)

    # [16] MAJOR SECURITY: Replace wildcard allow=["*"] with explicit per-gateway FQDN
    # and zone-scoped wildcard for enrolled devices.
    # Raw fallback keys (pubkey hex when NS has no name) must NOT match wildcards,
    # but legitimate enrolled devices within the tenant zone are allowed.
    admin_fqdn = f"admin.{zone}"
    whoami_fqdn = f"whoami.{zone}"
    zone_wildcard = f"*.{zone}"
    policy_templates = {
        "admin-gw-data": (
            f'default = "deny"\n\n'
            f'[[services]]\n'
            f'name = "admin"\n'
            f'allow = ["{admin_fqdn}", "{zone_wildcard}"]\n'
        ),
        "whoami-gw-data": (
            f'default = "deny"\n\n'
            f'[[services]]\n'
            f'name = "whoami"\n'
            f'allow = ["{whoami_fqdn}", "{zone_wildcard}"]\n'
        ),
    }
    for gw_sub, policy_text in policy_templates.items():
        policy_path = os.path.join(instance_dir, gw_sub, "policy.toml")
        if not os.path.exists(policy_path):
            with open(policy_path, "w", encoding="utf-8") as fh:
                fh.write(policy_text)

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

    # [17] MAJOR SECURITY: Restrict permissions on the generated docker-compose.yml
    # that contains tenant secrets (HMAC keys, DB passwords, enrollment tokens).
    # With umask 022, ordinary file creation produces mode 0644 (world-readable).
    # Create with mode 0600 atomically via os.open/os.chmod before writing secrets.
    secrets_path = os.path.join(instance_dir, "secrets.env")
    if os.path.exists(secrets_path):
        secrets = _parse_env_file(secrets_path)

        def replace_var(match):
            var_name = match.group(1)
            return secrets.get(var_name, "")

        # Docker compose uses ${VAR} syntax after Python .format() turns ${{ }} into ${}
        compose_yaml = re.sub(r"\$\{(\w+)\}", replace_var, compose_yaml)

    # Write compose file with restrictive permissions (0600) atomically
    import tempfile

    fd = tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        dir=instance_dir,
        prefix=".docker-compose-",
        suffix=".tmp",
        delete=False,
    )
    try:
        fd.write(compose_yaml)
        fd.flush()
        os.fsync(fd.fileno())
        fd.close()
        os.chmod(fd.name, 0o600)
        os.replace(fd.name, compose_path)
    except Exception:
        fd.close()
        try:
            os.unlink(fd.name)
        except OSError:
            pass
        raise

    return TenantStackResult(
        slug=slug,
        zone=zone,
        instance_dir=instance_dir,
        compose_path=compose_path,
        secrets_path=os.path.join(instance_dir, "secrets.env"),
        env_path=env_path,
        ports=ports,
    )
