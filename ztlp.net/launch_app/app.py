#!/usr/bin/env python3
"""Minimal public-safe ZTLP Launch web app.

Stdlib-only WSGI app for local/dev preview. It accepts onboarding requests,
stores only HMAC digests of claim tokens, and renders public-safe claim/status
and download pages. It intentionally never exposes private Bootstrap admin URLs.
"""

from __future__ import annotations

import datetime as dt
import hmac
import hashlib
import html
import json
import os
import re
import secrets
import sqlite3
import urllib.parse
from http import HTTPStatus
from typing import Callable, Dict, Iterable, Optional, Tuple
from urllib.parse import parse_qs
from wsgiref.simple_server import make_server, WSGIRequestHandler

# SEC-224/225 fix: trusted proxy configuration. When the app runs behind a
# reverse proxy (nginx, Cloudflare, ALB, etc.), the proxy sets
# X-Forwarded-Proto and X-Forwarded-For headers that should be trusted to
# reflect the real client connection. Without this configuration, any peer
# can spoof these headers to bypass HTTPS enforcement or onboarding quotas.
#
# Configuration: Set LAUNCH_TRUSTED_PROXIES to a comma-separated list of
# CIDR blocks (e.g. "127.0.0.1/32,10.0.0.0/8"). When REMOTE_ADDR matches
# one of these, the app trusts forwarded headers. When it doesn't match,
# the app ignores forwarded headers and uses only direct connection values.
#
# Default: empty (no trusted proxies), meaning forwarded headers are never
# trusted. This is the safe default — deployments behind a reverse proxy
# must explicitly configure the proxy's IP range.
LAUNCH_TRUSTED_PROXIES = os.environ.get("LAUNCH_TRUSTED_PROXIES", "").strip()

DEFAULT_DB_PATH = os.environ.get(
    "LAUNCH_DB_PATH",
    os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data", "launch.sqlite3")),
)
DEFAULT_TOKEN_SECRET = os.environ.get("LAUNCH_TOKEN_SECRET") or os.environ.get("SECRET_KEY") or "ztlp-launch-dev-secret-change-me"
DEFAULT_HOST = os.environ.get("LAUNCH_PUBLIC_HOST", "localhost:8080")
TOKEN_TTL_DAYS = int(os.environ.get("LAUNCH_CLAIM_TOKEN_TTL_DAYS", "7"))
DEFAULT_ENVIRONMENT = os.environ.get("LAUNCH_ENV", os.environ.get("APP_ENV", "development")).lower()
DEV_TOKEN_SECRET = "ztlp-launch-dev-secret-change-me"
MAX_FORM_BYTES = int(os.environ.get("LAUNCH_MAX_FORM_BYTES", "65536"))
# SEC-119 review: deadline for reading a declared Content-Length body. The
# shipped server is single-worker and synchronous, so a client that declares
# a positive Content-Length but sends fewer bytes (and keeps the socket
# open) would otherwise block wsgi.input.read(length) forever and stall
# every other request, including /health.
REQUEST_BODY_TIMEOUT_SECONDS = float(os.environ.get("LAUNCH_REQUEST_BODY_TIMEOUT_SECONDS", "10"))
RELEASE_TAG = os.environ.get("ZTLP_RELEASE_TAG", "v-before-nebula-collapse")
RELEASE_BASE_URL = os.environ.get("ZTLP_RELEASE_BASE_URL", f"https://github.com/priceflex/ztlp/releases/download/{RELEASE_TAG}")
RELEASE_PAGE_URL = os.environ.get("ZTLP_RELEASE_PAGE_URL", f"https://github.com/priceflex/ztlp/releases/tag/{RELEASE_TAG}")
LAUNCH_NS_SERVER = os.environ.get("ZTLP_NS_SERVER") or "44.230.7.100:23096"
# The per-tenant gateway + register_ns sidecars run the Rust `ztlp` CLI
# (ztlp keygen / listen / ns register) under a `sh -c` one-liner, so this
# MUST be an image that ships the Rust binary at /usr/local/bin/ztlp AND a
# shell — i.e. the proto image (proto/Dockerfile), NOT the Elixir node
# image (stevenprice/ztlp-node, which is an OTP release with no `sh`/`ztlp`
# and fails with `ERROR: Unknown command sh`). Override per-deploy via
# LAUNCH_GATEWAY_IMAGE; default is the public proto mirror.
LAUNCH_GATEWAY_IMAGE = os.environ.get("LAUNCH_GATEWAY_IMAGE") or "stevenprice/ztlp-proto:v0.35.1"
# Per-tenant NS admin-API secret wiring. When the tenant Bootstrap needs to
# read NS records (device reconciliation), it authenticates to the NS HTTP
# admin API (/admin/records, /admin/audit on :9103) with a per-tenant
# HMAC secret. Launch generates that secret at provision time, hands it to
# the Bootstrap via secrets.env (ZTLP_NS_ADMIN_API_SECRET), and emits the
# matching NS-side env triplet (SECRET/ZONE_GLOB/CIDRS) into a per-tenant
# file under LAUNCH_NS_ADMIN_TENANTS_DIR for an operator to paste into the
# NS container env. The NS bridge name tenants must join to reach ns:9103.
LAUNCH_NS_BRIDGE = os.environ.get("LAUNCH_NS_BRIDGE") or "ztlp_default"
LAUNCH_NS_ADMIN_TENANTS_DIR = os.environ.get("LAUNCH_NS_ADMIN_TENANTS_DIR") or "/app/data/ns-admin-tenants"
# CIDR allowlist a provisioned tenant's Bootstrap presents from when it
# calls the NS admin API. Default covers the shared NS bridge (where
# tenants are attached) + loopback (host-local verification).
LAUNCH_NS_ADMIN_DEFAULT_CIDRS = os.environ.get("LAUNCH_NS_ADMIN_DEFAULT_CIDRS") or "172.18.0.0/16,127.0.0.0/8"
# Legacy: this was a module-level cache of the signing secret with a
# byte-counting placeholder default ("000102…1e1f"). The placeholder
# leaked into the production .env and made signed-enrollment a no-op:
# tokens were "signed" with a publicly-known key. v0.30.10 reads the
# env var lazily inside generate_enrollment_token_uri() and refuses to
# mint signed tokens against the placeholder. The module-level read is
# kept for the (now-unused) secret_hex= legacy argument so callers that
# pass it explicitly don't break, but the default is now an empty
# string — when the env is unset, Launch emits LEGACY UNSIGNED URIs and
# NS must run with REGISTRATION_AUTH=false.
LAUNCH_ENROLLMENT_SECRET_HEX = os.environ.get("ZTLP_ENROLLMENT_SECRET", "")
LAUNCH_ENROLLMENT_TTL_SECONDS = int(os.environ.get("ZTLP_ENROLLMENT_TTL_SECONDS", "86400"))
LAUNCH_RELAY_ADDR = os.environ.get("ZTLP_RELAY_ADDR", "")
LAUNCH_GATEWAY_ADDR = os.environ.get("ZTLP_GATEWAY_ADDR", "")
BOOTSTRAP_LISTENER_ADDR = os.environ.get("ZTLP_BOOTSTRAP_LISTENER_ADDR") or "34.218.240.106:23095"
LAUNCH_RATE_LIMIT_EMAIL_PER_HOUR = int(os.environ.get("LAUNCH_RATE_LIMIT_EMAIL_PER_HOUR", "5"))
LAUNCH_RATE_LIMIT_IP_PER_HOUR = int(os.environ.get("LAUNCH_RATE_LIMIT_IP_PER_HOUR", "20"))
# v0.30.13: per-token_id rate limit on POST /api/enrollment/confirm. Tracks
# issue #55 — the v0.30.12 autobind path runs `docker compose up -d
# --force-recreate` server-side, so the endpoint is no longer a cheap
# status-flip. 10 confirms/minute/token_id is the documented threshold;
# legit `ztlp setup` issues exactly 1, so the cap doesn't squeeze the
# happy path. Set to 0 to disable.
LAUNCH_CONFIRM_RATE_LIMIT_PER_MINUTE = int(os.environ.get("LAUNCH_CONFIRM_RATE_LIMIT_PER_MINUTE", "10"))
LAUNCH_POW_DIFFICULTY_BITS = int(os.environ.get("LAUNCH_POW_DIFFICULTY_BITS", "20"))
LAUNCH_POW_TTL_SECONDS = int(os.environ.get("LAUNCH_POW_TTL_SECONDS", "600"))
LAUNCH_REQUIRE_POW_DEFAULT = os.environ.get("LAUNCH_REQUIRE_POW", "1") not in ("0", "false", "False", "no", "off")

# Pre-shared referral codes. By default a valid referral code is REQUIRED to
# onboard — flip LAUNCH_REFERRAL_REQUIRED=0 to fall back to the older
# "optional code, POW + rate limit gate the rest" behaviour (only used in
# dev/test). Codes are stored as uppercase; submitted codes are uppercased
# before comparison. Comma-separated list. Operators can rotate codes by
# editing the env var on the Launch container — no rebuild required.
LAUNCH_REFERRAL_CODES = set(
    c.strip().upper() for c in os.environ.get("LAUNCH_REFERRAL_CODES", "").split(",") if c.strip()
)
LAUNCH_REFERRAL_REQUIRED_DEFAULT = os.environ.get("LAUNCH_REFERRAL_REQUIRED", "1") not in (
    "0", "false", "False", "no", "off",
)

DOWNLOAD_ASSETS = [
    {
        "key": "windows",
        "label": "Windows CLI bundle",
        "platform": "Windows x64",
        "filename": f"ztlp-{RELEASE_TAG}-x86_64-pc-windows-msvc.zip",
        "description": "ZIP containing ztlp.exe and related command-line tools.",
        "install": "Download, unzip, then run ztlp.exe from PowerShell or add the folder to PATH.",
        "primary": True,
    },
    {
        "key": "linux",
        "label": "Linux CLI bundle",
        "platform": "Linux x86_64",
        "filename": f"ztlp-{RELEASE_TAG}-x86_64-unknown-linux-gnu.tar.gz",
        "description": "Tarball containing ztlp and related command-line tools for standard 64-bit Linux.",
        "install": "tar xzf the archive, then run ./ztlp or copy it into /usr/local/bin.",
        "primary": True,
    },
    {
        "key": "macos-apple-silicon",
        "label": "macOS CLI bundle",
        "platform": "macOS Apple Silicon",
        "filename": f"ztlp-{RELEASE_TAG}-aarch64-apple-darwin.tar.gz",
        "description": "Tarball containing ztlp for Apple Silicon Macs.",
        "install": "tar xzf the archive, then run ./ztlp from Terminal.",
        "primary": True,
    },
    {
        "key": "macos-intel",
        "label": "macOS CLI bundle",
        "platform": "macOS Intel",
        "filename": f"ztlp-{RELEASE_TAG}-x86_64-apple-darwin.tar.gz",
        "description": "Tarball containing ztlp for Intel Macs.",
        "install": "tar xzf the archive, then run ./ztlp from Terminal.",
        "primary": False,
    },
    {
        "key": "linux-arm64",
        "label": "Linux CLI bundle",
        "platform": "Linux ARM64",
        "filename": f"ztlp-{RELEASE_TAG}-aarch64-unknown-linux-gnu.tar.gz",
        "description": "Tarball containing ztlp for ARM64 Linux hosts.",
        "install": "tar xzf the archive, then run ./ztlp or copy it into /usr/local/bin.",
        "primary": False,
    },
    {
        "key": "windows-installer",
        "label": "Windows desktop installer",
        "platform": "Windows x64",
        "filename": "ZTLP_1.0.0_x64-setup.exe",
        "description": "Experimental desktop installer from the current release assets.",
        "install": "Use only for desktop-app testing; CLI ZIP is the safer first download path.",
        "primary": False,
    },
]
ASSET_BY_KEY = {asset["key"]: asset for asset in DOWNLOAD_ASSETS}
CHECKSUM_ASSET = "SHA256SUMS.txt"
ZONE_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?$")


def validate_zone(zone: str) -> list[str]:
    """RFC 1035 zone validation.

    Total length 1..253. At least one label (dot-separated). Each label 1..63 chars,
    matches LDH (letters/digits/hyphen) but cannot start or end with a hyphen.
    Assumes the caller has already lower-cased + stripped trailing dot; uppercase
    inputs and double-dots are rejected as invalid.
    """
    errors: list[str] = []
    if not zone:
        errors.append("Zone is required.")
        return errors
    if len(zone) > 253:
        errors.append("Zone is too long (must be 253 characters or fewer).")
    if ".." in zone:
        errors.append("Zone cannot contain empty labels (consecutive dots).")
    labels = zone.split(".")
    if not labels or any(label == "" for label in labels):
        errors.append("Zone cannot contain empty labels.")
    for label in labels:
        if not label:
            continue
        if len(label) > 63:
            errors.append(f"Zone label '{label[:16]}…' is longer than 63 characters.")
            continue
        if not ZONE_LABEL_RE.match(label):
            errors.append(f"Zone label '{label}' must be lowercase letters, digits, or hyphens (and may not start or end with a hyphen).")
    # de-dup while preserving order
    seen: set[str] = set()
    unique: list[str] = []
    for e in errors:
        if e not in seen:
            unique.append(e)
            seen.add(e)
    return unique


def has_leading_zero_bits(digest: bytes, bits: int) -> bool:
    """True when the first `bits` bits of `digest` (MSB-first) are all zero."""
    if bits <= 0:
        return True
    full_bytes, rem = divmod(bits, 8)
    if full_bytes > len(digest):
        return False
    if any(b != 0 for b in digest[:full_bytes]):
        return False
    if rem == 0:
        return True
    if full_bytes >= len(digest):
        return False
    return (digest[full_bytes] >> (8 - rem)) == 0


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def parse_iso(value: str) -> dt.datetime:
    return dt.datetime.fromisoformat(value)


class RequestTooLarge(ValueError):
    pass


class LaunchApp:
    def __init__(
        self,
        db_path: str = DEFAULT_DB_PATH,
        token_secret: str = DEFAULT_TOKEN_SECRET,
        now: Callable[[], dt.datetime] = utcnow,
        public_host: str = DEFAULT_HOST,
        environment: str = DEFAULT_ENVIRONMENT,
        email_rate_limit_per_hour: int = LAUNCH_RATE_LIMIT_EMAIL_PER_HOUR,
        ip_rate_limit_per_hour: int = LAUNCH_RATE_LIMIT_IP_PER_HOUR,
        confirm_rate_limit_per_minute: int = LAUNCH_CONFIRM_RATE_LIMIT_PER_MINUTE,
        pow_difficulty_bits: int = LAUNCH_POW_DIFFICULTY_BITS,
        pow_ttl_seconds: int = LAUNCH_POW_TTL_SECONDS,
        require_pow: bool = LAUNCH_REQUIRE_POW_DEFAULT,
        referral_codes: Optional[Iterable[str]] = None,
        referrals_required: bool = LAUNCH_REFERRAL_REQUIRED_DEFAULT,
        trusted_proxies: Optional[str] = None,
    ) -> None:
        self.db_path = db_path
        self.environment = (environment or "development").lower()
        if token_secret == DEV_TOKEN_SECRET and self.environment not in {"development", "test"}:
            raise ValueError("LAUNCH_TOKEN_SECRET must be set to a non-default value outside development/test.")
        self.token_secret = token_secret.encode("utf-8")
        self.now = now
        self.public_host = public_host
        self.email_rate_limit_per_hour = int(email_rate_limit_per_hour)
        self.ip_rate_limit_per_hour = int(ip_rate_limit_per_hour)
        self.confirm_rate_limit_per_minute = int(confirm_rate_limit_per_minute)
        self.pow_difficulty_bits = int(pow_difficulty_bits)
        self.pow_ttl_seconds = int(pow_ttl_seconds)
        self.require_pow = bool(require_pow)
        # Referral gating. Codes are stored uppercase. None == fall back to the
        # module-level LAUNCH_REFERRAL_CODES env-derived set so production
        # behaviour stays env-driven; tests pass an explicit iterable.
        if referral_codes is None:
            self.referral_codes = set(LAUNCH_REFERRAL_CODES)
        else:
            self.referral_codes = {c.strip().upper() for c in referral_codes if c and c.strip()}
        self.referrals_required = bool(referrals_required)
        
        # SEC-224/225 fix: trusted proxy configuration. When set, the app
        # only trusts X-Forwarded-Proto and X-Forwarded-For headers from
        # peers whose REMOTE_ADDR matches one of the configured CIDR blocks.
        # None = fall back to module-level LAUNCH_TRUSTED_PROXIES env var.
        if trusted_proxies is None:
            self.trusted_proxies = self._parse_trusted_proxies(LAUNCH_TRUSTED_PROXIES)
        else:
            self.trusted_proxies = self._parse_trusted_proxies(trusted_proxies)
        
        self.ensure_schema()

    def _parse_trusted_proxies(self, config: str) -> list:
        """Parse trusted proxy configuration into a list of (network, prefix) tuples.

        SEC-224/225 fix: The configuration is a comma-separated list of IP
        addresses or CIDR blocks (e.g. "127.0.0.1,10.0.0.0/8"). Returns a
        list of tuples suitable for ipaddress.ip_network().
        """
        import ipaddress
        result = []
        if not config or not config.strip():
            return result
        
        for item in config.split(","):
            item = item.strip()
            if not item:
                continue
            try:
                # Try as CIDR first
                if "/" in item:
                    net = ipaddress.ip_network(item, strict=False)
                    result.append(net)
                else:
                    # Single IP, convert to /32 or /128
                    ip = ipaddress.ip_address(item)
                    if ip.version == 4:
                        net = ipaddress.ip_network(f"{item}/32", strict=False)
                    else:
                        net = ipaddress.ip_network(f"{item}/128", strict=False)
                    result.append(net)
            except ValueError:
                # Invalid CIDR or IP, skip
                continue
        
        return result

    def _is_trusted_proxy(self, remote_addr: str) -> bool:
        """Check if REMOTE_ADDR is from a trusted proxy.

        SEC-224/225 fix: Returns True if the peer's IP address falls within
        any of the configured trusted proxy CIDR blocks. When no trusted
        proxies are configured, always returns False (safe default).
        """
        if not self.trusted_proxies:
            return False
        
        if not remote_addr or not remote_addr.strip():
            return False
        
        import ipaddress
        try:
            ip = ipaddress.ip_address(remote_addr.strip())
        except ValueError:
            return False
        
        # Check if the IP falls within any trusted proxy network
        for net in self.trusted_proxies:
            if ip.version == net.version and ip in net:
                return True
        
        return False

    def __call__(self, environ: dict, start_response: Callable) -> Iterable[bytes]:
        # Strict HTTPS Enforce
        # SEC-224 fix: Only trust X-Forwarded-Proto when the peer is a trusted proxy.
        # Without this check, an attacker on a plaintext connection can spoof
        # X-Forwarded-Proto: https to bypass the HTTPS redirect.
        remote_addr = environ.get("REMOTE_ADDR", "")
        is_trusted = self._is_trusted_proxy(remote_addr)
        
        if is_trusted:
            # Peer is a trusted proxy — accept its forwarded protocol claim.
            forwarded_proto = environ.get("HTTP_X_FORWARDED_PROTO", "").split(",")[0].strip().lower()
            scheme = forwarded_proto or environ.get("wsgi.url_scheme", "http").lower()
        else:
            # Peer is NOT trusted — ignore forwarded headers, use actual connection scheme.
            forwarded_proto = ""
            scheme = environ.get("wsgi.url_scheme", "http").lower()
        
        # [CWE-295 ooa-bhoa] Was `["production", "staging" "launch"]` --
        # missing comma between "staging" and "launch" caused Python's
        # adjacent-string-literal concatenation to silently collapse
        # them into a single "staginglaunch" entry, so the resulting
        # list was actually ["production", "staginglaunch"]. HTTPS
        # enforcement therefore only ever fired for self.environment ==
        # "production" -- deployments set to "staging" or "launch"
        # transmitted enrollment URIs, claim tokens, and admin pubkey
        # binding requests over plaintext HTTP with no HTTPS redirect at
        # all.
        if self.environment in ["production", "staging", "launch"] and scheme != "https":
            host = environ.get("HTTP_X_FORWARDED_HOST", "").split(",")[0].strip() or environ.get("HTTP_HOST") or self.public_host
            path = environ.get("PATH_INFO", "/") or "/"
            query = environ.get("QUERY_STRING", "")
            url = f"https://{host}{path}"
            if query:
                url += f"?{query}"
            
            body = f"<p>Redirecting to secure connection: <a href=\"{esc(url)}\">{esc(url)}</a>.</p>"
            headers = [
                ("Content-Type", "text/html; charset=utf-8"),
                ("Location", url),
                ("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
            ]
            start_response("301 Moved Permanently", headers)
            return [body.encode("utf-8")]

        # HSTS Header enforcement for HTTPS connections
        extra_hsts = [("Strict-Transport-Security", "max-age=31536000; includeSubDomains")] if scheme == "https" else []

        method = environ.get("REQUEST_METHOD", "GET").upper()
        path = environ.get("PATH_INFO", "/") or "/"
        try:
            if method == "GET" and path == "/":
                response = self.render_landing()
            elif method == "GET" and path == "/start":
                response = self.render_start_form()
            elif method == "POST" and path == "/start":
                response = self.handle_start(environ)
            elif method == "GET" and path == "/claim":
                response = self.handle_claim(environ)
            elif method == "POST" and path == "/claim/launch":
                response = self.handle_claim_launch(environ)
            elif method == "POST" and path == "/api/admin-pubkey":
                response = self.handle_admin_pubkey(environ)
            elif method == "POST" and path == "/api/enrollment/confirm":
                # v0.30.9 Phase B (Launch side): the CLI's confirm_enrollment
                # curls back here with token_id+node_id+name after a successful
                # `ztlp setup`. We flip the onboarding row's
                # enrollment_status to 'redeemed' so the dashboard reflects the
                # device pickup instead of waiting on TokenReconciler.
                response = self.handle_enrollment_confirm(environ)
            elif method == "GET" and path.startswith("/api/audit/"):
                # v0.30.13 (issue #55): expose the autobind audit log per
                # token_id so the legit admin / dashboard can detect a
                # URI-race attempt. No auth — the token_id is itself a
                # secret (32-hex), so knowing it implies you held the URI.
                # The rows only carry a 16-char pubkey prefix, source IP,
                # and result — enough to spot foreign bind attempts but
                # not enough to recover the attacker's key material.
                response = self.handle_audit_query(path)
            elif method == "GET" and path == "/downloads":
                response = self.render_downloads(environ)
            elif method == "GET" and path == "/downloads/manifest.json":
                response = self.render_download_manifest(environ)
            elif method == "GET" and path.startswith("/downloads/"):
                response = self.handle_download_redirect(path)
            elif method == "GET" and path == "/api/zone-available":
                response = self.handle_zone_available(environ)
            elif method in ["GET", "HEAD"] and path == "/health":
                response = (HTTPStatus.OK, "text/plain; charset=utf-8", "ok\n")
            else:
                response = self.not_found("The requested Launch page was not found.")
        except RequestTooLarge as exc:
            response = (HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "text/html; charset=utf-8", self.page("Request too large", f"<p>{esc(str(exc))}</p>"))
        except ValueError as exc:
            response = (HTTPStatus.BAD_REQUEST, "text/html; charset=utf-8", self.page("Invalid request", f"<p>{esc(str(exc))}</p>"))
        except Exception:
            # Keep production responses boring; tests and container logs will have stack traces
            # only if callers run with their own WSGI middleware.
            response = (
                HTTPStatus.INTERNAL_SERVER_ERROR,
                "text/html; charset=utf-8",
                self.page("Launch error", "<p>ZTLP Launch could not complete that request.</p>"),
            )
        if len(response) == 4:
            status, content_type, body, extra_headers = response
        else:
            status, content_type, body = response
            extra_headers = []
        
        extra_headers.extend(extra_hsts)

        body_bytes = body.encode("utf-8")
        headers = [
            ("Content-Type", content_type),
            ("Content-Length", str(len(body_bytes))),
            ("Cache-Control", "no-store" if path.startswith("/claim") or path == "/start" else "no-cache"),
        ]
        headers.extend(extra_headers)
        start_response(f"{status.value} {status.phrase}", headers)
        return [body_bytes]

    def connect(self) -> sqlite3.Connection:
        os.makedirs(os.path.dirname(os.path.abspath(self.db_path)), exist_ok=True)
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def ensure_schema(self) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS onboarding_requests (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    organization_name TEXT NOT NULL,
                    admin_name TEXT NOT NULL,
                    admin_email TEXT NOT NULL,
                    zone TEXT NOT NULL,
                    status TEXT NOT NULL,
                    claim_token_digest TEXT NOT NULL UNIQUE,
                    claim_expires_at TEXT NOT NULL,
                    claimed_at TEXT,
                    enrollment_token_uri TEXT,
                    enrollment_expires_at TEXT,
                    enrollment_status TEXT,
                    bootstrap_service_name TEXT,
                    ns_server TEXT,
                    bootstrap_listener_addr TEXT,
                    referral_code TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_onboarding_requests_zone ON onboarding_requests(zone)")
            existing = {row[1] for row in conn.execute("PRAGMA table_info(onboarding_requests)")}
            for column, ddl in {
                "enrollment_token_uri": "TEXT",
                "enrollment_expires_at": "TEXT",
                "enrollment_status": "TEXT",
                "bootstrap_service_name": "TEXT",
                "ns_server": "TEXT",
                "bootstrap_listener_addr": "TEXT",
                # v0.30.9 Phase B: track when the CLI calls back to confirm
                # token redemption. These were added in the Launch-side
                # Phase B patch — see handle_enrollment_confirm() and the
                # PhaseBCallbackTest suite for the spec.
                "enrollment_redeemed_at": "TEXT",
                "enrollment_redeemed_node_id": "TEXT",
            }.items():
                if column not in existing:
                    conn.execute(f"ALTER TABLE onboarding_requests ADD COLUMN {column} {ddl}")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS rate_limit_attempts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scope TEXT NOT NULL,
                    key TEXT NOT NULL,
                    occurred_at TEXT NOT NULL
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_rate_limit_scope_key_time ON rate_limit_attempts(scope, key, occurred_at)")
            # v0.30.14: DB-level first-bind lock for /api/enrollment/confirm.
            # Fixes the TOCTOU race in _apply_admin_pubkey where instance.env
            # reads + writes could interleave under concurrent requests. The
            # onboarding_requests.enrollment_pubkey_bound column acts as a
            # single-writer flag: the first confirm-callback to arrive with a
            # valid pubkey_hex wins atomically (INSERT OR IGNORE), and all
            # subsequent attempts with a different pubkey are rejected before
            # touching instance.env. This closes finding aqo-rhed.
            existing = {row[1] for row in conn.execute("PRAGMA table_info(onboarding_requests)")}
            if "enrollment_pubkey_bound" not in existing:
                conn.execute("ALTER TABLE onboarding_requests ADD COLUMN enrollment_pubkey_bound TEXT")
            # SEC-117 (CWE-863): persist the COMPLETE winning pubkey so a
            # losing enrollment key can never replace the recorded winner.
            # enrollment_pubkey_bound stores only the first 16 chars; two
            # keys sharing that prefix are indistinguishable, so the
            # race-refused branch could hand the loser's key to the file
            # updater. The full key is the authoritative winner record used
            # by every downstream binding decision.
            if "enrollment_pubkey_full" not in existing:
                conn.execute("ALTER TABLE onboarding_requests ADD COLUMN enrollment_pubkey_full TEXT")
            # v0.30.13: audit trail for every admin-pubkey bind attempt.
            # Tracks issue #55. Written by _apply_admin_pubkey on every
            # call — applied, refused-by-first-bind, error, anything.
            # Lets the legit admin see if a foreign pubkey was bound
            # to their gateway first (i.e. an attacker won the
            # URI-race). Exposed via GET /api/audit/<token_id>.
            #
            # pubkey_hex_short: first 16 chars of the requested pubkey,
            # plenty to confirm identity without storing the full key
            # in plaintext audit. Source IP for forensic correlation.
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS autobind_audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    token_id TEXT NOT NULL,
                    pubkey_hex_short TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    result TEXT NOT NULL,
                    detail TEXT NOT NULL DEFAULT '',
                    occurred_at TEXT NOT NULL
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_autobind_audit_token_time ON autobind_audit(token_id, occurred_at)")
            # SEC-18 (CWE-863): immutable tenant ownership binding. Maps a
            # tenant slug to the single onboarding_requests row that owns the
            # instance directory, its keys, and its stack. Written exactly
            # once per slug (INSERT OR IGNORE) so a later onboarding row whose
            # org name normalizes to the same slug can NEVER take over an
            # existing tenant's resources — collisions are disambiguated at
            # slug-derivation time instead (see _slug_for_row).
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS tenant_ownership (
                    slug TEXT PRIMARY KEY,
                    onboarding_id INTEGER NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )

    def render_landing(self) -> Tuple[HTTPStatus, str, str]:
        body = """
        <p class="eyebrow">ztlp.net public launcher</p>
        <h1>ZTLP Launch</h1>
        <p>Request a public-safe ZTLP onboarding flow without exposing Bootstrap admin to the public internet.</p>
        <div class="actions"><a class="button" href="/start">Start onboarding</a><a href="/downloads">Downloads</a></div>
        <section class="cards">
          <article><strong>Public-safe</strong><span>Marketing, onboarding, downloads, claim status, and provisioning state only.</span></article>
          <article><strong>Private admin stays private</strong><span>Bootstrap admin access is reserved for ZTLP-native service identity.</span></article>
          <article><strong>Service name</strong><span>Claimed requests receive a bootstrap.&lt;zone&gt; service name, not an admin URL.</span></article>
        </section>
        """
        return (HTTPStatus.OK, "text/html; charset=utf-8", self.page("ZTLP Launch", body))

    def render_start_form(self, errors: Optional[list[str]] = None, values: Optional[dict] = None) -> Tuple[HTTPStatus, str, str]:
        values = values or {}
        error_html = ""
        if errors:
            error_html = "<div class='error'><strong>Please fix:</strong><ul>" + "".join(f"<li>{esc(e)}</li>" for e in errors) + "</ul></div>"
        pow_html = ""
        pow_script = ""
        noscript_html = ""
        if self.require_pow:
            pow_fields = self.issue_pow_challenge()
            pow_html = (
                f'<input type="hidden" name="pow_challenge" value="{esc(pow_fields["pow_challenge"])}">'
                f'<input type="hidden" name="pow_difficulty" value="{esc(pow_fields["pow_difficulty"])}">'
                f'<input type="hidden" name="pow_issued_at" value="{esc(pow_fields["pow_issued_at"])}">'
                f'<input type="hidden" name="pow_signature" value="{esc(pow_fields["pow_signature"])}">'
                f'<input type="hidden" name="math_question" value="{esc(pow_fields["math_question"])}">'
                f'<input type="hidden" name="math_signature" value="{esc(pow_fields["math_signature"])}">'
                f'<input type="hidden" name="pow_nonce" value="">'
            )
            # The math captcha is hidden by default and only shown when JS is off.
            noscript_html = (
                f'<noscript><label>Verification (no JavaScript): what is '
                f'{esc(pow_fields["math_question"].replace("+", " + "))}?'
                f' <input name="math_answer" inputmode="numeric" pattern="[0-9]+" required>'
                f'</label></noscript>'
            )
            pow_script = """
<script>
(function(){
  function hexToBytes(h){var a=new Uint8Array(h.length/2);for(var i=0;i<a.length;i++)a[i]=parseInt(h.substr(i*2,2),16);return a;}
  function leadingZeroBits(buf,bits){var full=Math.floor(bits/8),rem=bits%8;for(var i=0;i<full;i++)if(buf[i]!==0)return false;if(rem===0)return true;return (buf[full]>>(8-rem))===0;}
  async function solve(challengeHex,bits){var c=hexToBytes(challengeHex);var enc=new TextEncoder();var n=0;while(true){var nonce=n.toString(16);var data=new Uint8Array(c.length+nonce.length);data.set(c,0);data.set(enc.encode(nonce),c.length);var hash=new Uint8Array(await crypto.subtle.digest('SHA-256',data));if(leadingZeroBits(hash,bits))return nonce;n++;if(n>5000000)return null;}}
  document.addEventListener('DOMContentLoaded',function(){
    var form=document.querySelector('form[action="/start"]');if(!form)return;
    var challenge=form.querySelector('input[name=pow_challenge]');
    var diff=form.querySelector('input[name=pow_difficulty]');
    var nonceField=form.querySelector('input[name=pow_nonce]');
    if(!challenge||!diff||!nonceField||!crypto||!crypto.subtle)return;
    form.addEventListener('submit',function(ev){
      if(nonceField.value)return; // already computed
      ev.preventDefault();
      solve(challenge.value,parseInt(diff.value,10)).then(function(nonce){nonceField.value=nonce||'';form.submit();});
    });
  });
})();
</script>
"""
        body = f"""
        <p class="eyebrow">Request onboarding</p>
        <h1>Start ZTLP onboarding</h1>
        <p>Submit organization details to create a local/dev claim token. Email delivery is not wired yet, so the claim link is shown once after submission.</p>
        {error_html}
        <form method="post" action="/start">
          <label>Organization name <input name="organization_name" required maxlength="200" value="{esc(values.get('organization_name', ''))}"></label>
          <label>Admin name <input name="admin_name" required maxlength="200" value="{esc(values.get('admin_name', ''))}"></label>
          <label>Admin email <input type="email" name="admin_email" required maxlength="320" value="{esc(values.get('admin_email', ''))}"></label>
          <label>Zone <input name="zone" required maxlength="253" placeholder="acme.ztlp" value="{esc(values.get('zone', ''))}"></label>
          <label>Referral code (required — ask Steve for a code) <input name="referral_code" maxlength="64" required placeholder="e.g. ZTLP-BETA-2026" value="{esc(values.get('referral_code', ''))}"></label>
          {pow_html}
          {noscript_html}
          <button type="submit">Create onboarding request</button>
        </form>
        {pow_script}
        """
        status = HTTPStatus.BAD_REQUEST if errors else HTTPStatus.OK
        return (status, "text/html; charset=utf-8", self.page("Request onboarding", body))

    def handle_start(self, environ: dict) -> Tuple[HTTPStatus, str, str]:
        form = self.read_form(environ)
        
        # Enforce strict input sanitization: drop characters that could be used for XSS.
        # XSS defense lives at the output boundary: every render site funnels
        # user values through `esc()` (= html.escape(..., quote=True)). Stripping
        # angle brackets here on the way in silently mutates legitimate values
        # (e.g. an admin name like "Alice <Admin>") AND defeats the unit test
        # that proves output-side escaping is wired up — because by the time
        # `esc()` runs there are no `<`/`>` left to escape. Keep only the
        # whitespace-collapsing `clean()` here.
        def sanitize(text: str) -> str:
            return clean(text)

        values = {key: sanitize(form.get(key, [""])[0]) for key in ["organization_name", "admin_name", "admin_email", "zone", "referral_code"]}
        values["zone"] = normalize_zone(values["zone"])
        errors = validate_start(values)
        if errors:
            return self.render_start_form(errors, values)

        referral_code = values.get("referral_code", "").strip().upper()
        has_valid_referral = bool(self.referral_codes and referral_code in self.referral_codes)

        # Referral gate: when referrals are required, reject the request before
        # any POW/rate-limit work happens so abusers can't fish for valid
        # codes by side-channel timing. Two distinct error messages so the
        # operator can tell "user forgot the code" apart from "user typed a
        # wrong / revoked code" in support tickets.
        if self.referrals_required and not has_valid_referral:
            if not referral_code:
                err = "Referral code is required. Ask Steve for a code."
            else:
                err = "That referral code is not recognized. Ask Steve for a current code."
            return self.render_start_form([err], values)

        # Skip POW and rate limiting when a valid referral code is provided
        if not has_valid_referral:
            if self.require_pow:
                pow_error = self.verify_pow(form)
                if pow_error is not None:
                    return self.render_start_form([pow_error], values)

            email_key = values["admin_email"].lower()
            ip_key = self.client_ip(environ)
            now_dt = self.now().replace(microsecond=0)
            # Always record the attempt — denying does not give bots a freebie.
            self.record_rate_attempt("email", email_key, now_dt)
            self.record_rate_attempt("ip", ip_key, now_dt)
            if self.rate_limit_exceeded("email", email_key, now_dt, self.email_rate_limit_per_hour):
                return self.rate_limited_response("email")
            if self.rate_limit_exceeded("ip", ip_key, now_dt, self.ip_rate_limit_per_hour):
                return self.rate_limited_response("ip")
            now = now_dt
        else:
            now = self.now().replace(microsecond=0)

        token = secrets.token_urlsafe(32)
        digest = self.token_digest(token)
        expires = now + dt.timedelta(days=TOKEN_TTL_DAYS)
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO onboarding_requests
                (organization_name, admin_name, admin_email, zone, status, claim_token_digest, claim_expires_at, referral_code, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    values["organization_name"],
                    values["admin_name"],
                    values["admin_email"],
                    values["zone"],
                    "requested",
                    digest,
                    expires.isoformat(),
                    referral_code if has_valid_referral else None,
                    now.isoformat(),
                    now.isoformat(),
                ),
            )
        claim_url = self.absolute_url(environ, f"/claim?token={token}")
        claim_text = claim_url  # Show the full URL when referral code used
        if has_valid_referral:
            body = f"""
        <p class="eyebrow">Onboarding request created (referral code accepted)</p>
        <h1>Claim link</h1>
        <p>Use the link below to claim your zone and download the ZTLP client. The token is also shown in plain text for copy-paste.</p>
        <p><a class="claim-link" href="{esc(claim_url)}">{esc(claim_text)}</a></p>
        <p><code>{esc(token)}</code></p>
        <dl>
          <dt>Organization</dt><dd>{esc(values['organization_name'])}</dd>
          <dt>Zone</dt><dd>{esc(values['zone'])}</dd>
          <dt>Status</dt><dd>requested</dd>
          <dt>Claim token</dt><dd><code>{esc(token)}</code></dd>
          <dt>Expires</dt><dd>{esc(expires.isoformat())}</dd>
        </dl>
        """
        else:
            body = f"""
        <p class="eyebrow">Onboarding request created</p>
        <h1>Claim link</h1>
        <p>The claim token is shown once for local/dev preview because email delivery is not wired yet. The database stores only the token digest.</p>
        <p><a class="claim-link" href="{esc(claim_url)}">{esc(claim_text)}</a></p>
        <dl>
          <dt>Organization</dt><dd>{esc(values['organization_name'])}</dd>
          <dt>Zone</dt><dd>{esc(values['zone'])}</dd>
          <dt>Status</dt><dd>requested</dd>
          <dt>Expires</dt><dd>{esc(expires.isoformat())}</dd>
        </dl>
        """
        return (HTTPStatus.CREATED, "text/html; charset=utf-8", self.page("Claim link", body))

    def handle_claim(self, environ: dict) -> Tuple[HTTPStatus, str, str]:
        token = self.query_param(environ, "token")
        if not token:
            return self.invalid_token()
        row = self.find_by_token(token)
        if not row:
            return self.invalid_token()
        if parse_iso(row["claim_expires_at"]) < self.now():
            return self.invalid_token("That claim token has expired or was revoked.")

        # First visit (token not yet claimed): render a confirmation form
        # asking the user to optionally paste their ztlp pubkey BEFORE we
        # spin up the docker stack. This lets us bake the admin pubkey
        # into ZTLP_ADMIN_PUBKEY_HEX on first start and skip the
        # post-provision /api/admin-pubkey + force-recreate dance.
        #
        # Subsequent visits (already claimed) just render the status view
        # — same behavior as before so users can revisit the page to
        # copy commands.
        if not row["claimed_at"]:
            return (HTTPStatus.OK, "text/html; charset=utf-8", self.render_claim_confirm(row, token, environ=environ))

        row = self.ensure_enrollment_metadata(row, environ)
        return (HTTPStatus.OK, "text/html; charset=utf-8", self.render_claim_page(row, token=token))

    def handle_claim_launch(self, environ: dict) -> Tuple[HTTPStatus, str, str]:
        form = self.read_form(environ)
        token = form.get("token", [""])[0].strip()
        # Optional admin pubkey paste — see /api/admin-pubkey for the same
        # validation rule. Empty is allowed (user opts out of passwordless,
        # falls back to Rails password form).
        pubkey_hex = form.get("pubkey_hex", [""])[0].strip().lower()

        row = self.find_by_token(token) if token else None
        if not row:
            return self.invalid_token()
        if parse_iso(row["claim_expires_at"]) < self.now():
            return self.invalid_token("That claim token has expired or was revoked.")

        # SEC-116 review (P1): the claim token is bearer-auth; the admin_email
        # stored in the onboarding row was NOT necessarily re-validated by the
        # current validate_email() rules (rows saved before the upgrade, or via
        # a path that bypassed validate_start). Re-check the SAVED value before
        # provisioning. A stored value like
        #   "admin@example.com --forward extra:127.0.0.1:22"
        # would otherwise flow into the gateway's unquoted command substitution
        # and inject extra listener arguments.
        stored_admin_email = (row["admin_email"] or "").strip()
        stored_email_error = validate_email(stored_admin_email)
        if stored_email_error:
            return (
                HTTPStatus.BAD_REQUEST,
                "text/html; charset=utf-8",
                self.page(
                    "Claim rejected",
                    "<p>That claim cannot be completed: the stored admin email "
                    "is no longer valid. Please contact support.</p>",
                ),
            )

        if pubkey_hex and not re.fullmatch(r"[0-9a-f]{64}", pubkey_hex):
            # Re-render the confirm form with an error so the user can fix
            # their paste instead of being thrown to an empty 400 page.
            return (
                HTTPStatus.BAD_REQUEST,
                "text/html; charset=utf-8",
                self.render_claim_confirm(
                    row, token,
                    error="Public key must be exactly 64 lowercase hex characters (32-byte X25519 key).",
                    submitted_pubkey=pubkey_hex,
                    environ=environ,
                ),
            )

        now = self.now().replace(microsecond=0).isoformat()
        if _is_per_tenant_mode():
            import sys
            try:
                self._provision_per_tenant_stack(row, pubkey_hex=pubkey_hex, environ=environ)
            except Exception as e:
                print(f"Error executing per-tenant provision: {e}", file=sys.stderr)
            row = self.find_by_token(token)
            if not row:
                return self.invalid_token()
            note = (
                "Per-tenant NS, Relay, Admin Panel, and Whoami stack is provisioning. "
                "A fresh tenant has no passwords: sign in runs through ZTLP-native "
                "passwordless gateway auth once your device pubkey is bound. Run the "
                "setup command below with the tenant enrollment token shown on this "
                "page, then bind your device pubkey via /api/admin-pubkey (or paste "
                "it in the claim form) to enable passwordless sign-in on this device."
                if pubkey_hex
                else "Per-tenant NS, Relay, Admin Panel, and Whoami stack is provisioning. "
                "A fresh tenant has no passwords yet: sign-in is ZTLP-native passwordless "
                "gateway auth. Run the setup command below with the tenant enrollment "
                "token shown on this page, then bind your device pubkey via "
                "/api/admin-pubkey to enable passwordless sign-in on this device."
            )
            return (HTTPStatus.OK, "text/html; charset=utf-8", self.render_claim_page(row, token=token, note=note))

        service = row["bootstrap_service_name"] or f"bootstrap.{row['zone']}"
        with self.connect() as conn:
            conn.execute(
                """
                UPDATE onboarding_requests
                SET status = ?, claimed_at = COALESCE(claimed_at, ?),
                    bootstrap_service_name = COALESCE(bootstrap_service_name, ?),
                    ns_server = COALESCE(ns_server, ?),
                    bootstrap_listener_addr = COALESCE(bootstrap_listener_addr, ?),
                    updated_at = ?
                WHERE id = ?
                """,
                ("launch_requested", now, service, LAUNCH_NS_SERVER, BOOTSTRAP_LISTENER_ADDR, now, row["id"]),
            )
        row = self.find_by_token(token)
        if not row:
            return self.invalid_token()
        row = self.ensure_enrollment_metadata(row, environ)

        import sys
        try:
            self._provision_zone_dockers(row, pubkey_hex=pubkey_hex)
        except Exception as e:
            print(f"Error executing provision: {e}", file=sys.stderr)

        note = (
            "Bootstrap is provisioning. Passwordless sign-in is enabled for the device whose public key you pasted."
            if pubkey_hex
            else "Bootstrap is provisioning. Passwordless sign-in is OFF — sign in with the email/password the admin sets on first launch, or POST your device pubkey to /api/admin-pubkey later."
        )
        return (HTTPStatus.OK, "text/html; charset=utf-8", self.render_claim_page(row, token=token, note=note))

    def _emit_ns_admin_tenant(self, slug: str, zone: str, secret_hex: str) -> Optional[str]:
        """Write the NS-side admin tenant triplet for a provisioned tenant.

        NS enforces per-tenant admin-API isolation from three env vars read at
        boot by ZtlpNs.AdminApi.TenantRegistry:

            ZTLP_NS_ADMIN_API_TENANT_<SLUG>_SECRET
            ZTLP_NS_ADMIN_API_TENANT_<SLUG>_ZONE_GLOB
            ZTLP_NS_ADMIN_API_TENANT_<SLUG>_CIDRS

        Launch and NS are independent compose projects, and NS holds every
        tenant's records — Launch must NOT restart it. Instead we drop a
        per-tenant dotenv fragment under LAUNCH_NS_ADMIN_TENANTS_DIR that an
        operator concatenates into the NS container env on the next NS
        recreate. Writing it is idempotent (overwritten every provision) so
        the triplet always matches the tenant's secrets.env.

        The env-var SLUG segment is the zone slug upper-cased with every
        non-alphanumeric char turned into `_` (so `acme-corp` -> `ACME_CORP`),
        matching the TenantRegistry parser which splits on the fixed
        ZTLP_NS_ADMIN_API_TENANT_ prefix and the _SECRET/_ZONE_GLOB/_CIDRS
        suffixes.

        Returns the path written, or None on failure.
        """
        import re
        import sys
        env_slug = re.sub(r"[^A-Za-z0-9]", "_", slug).upper()
        # zone is e.g. "acme.trs.ztlp"; the tenant should see its whole zone
        # subtree, so the glob is "*.<zone>". Exact-zone records (the bare
        # "acme.trs.ztlp" SVC, if any) are covered separately by the NS
        # operator if needed; the leading-"*." form is what TenantRegistry
        # validates and is correct for per-device records under the zone.
        zone_glob = f"*.{zone}" if zone else "*"
        cidrs = LAUNCH_NS_ADMIN_DEFAULT_CIDRS

        os.makedirs(LAUNCH_NS_ADMIN_TENANTS_DIR, exist_ok=True)
        out_path = os.path.join(LAUNCH_NS_ADMIN_TENANTS_DIR, f"{slug}.env")
        body = (
            f"# ZTLP NS admin tenant — generated by Launch for zone {zone}\n"
            f"# Concatenate into the NS container environment and recreate ns.\n"
            f"ZTLP_NS_ADMIN_API_TENANT_{env_slug}_SECRET={secret_hex}\n"
            f"ZTLP_NS_ADMIN_API_TENANT_{env_slug}_ZONE_GLOB={zone_glob}\n"
            f"ZTLP_NS_ADMIN_API_TENANT_{env_slug}_CIDRS={cidrs}\n"
        )
        with open(out_path, "w", encoding="utf-8") as fh:
            fh.write(body)
        try:
            os.chmod(out_path, 0o600)
        except OSError:
            pass
        print(f"_emit_ns_admin_tenant: wrote {out_path} (tenant {env_slug}, glob {zone_glob})", file=sys.stderr)
        return out_path

    def _provision_per_tenant_stack(
        self,
        row: sqlite3.Row,
        pubkey_hex: str = "",
        environ: Optional[dict] = None,
    ) -> Optional[dict]:
        """Provision an isolated per-tenant NS + Relay + Admin + Whoami Docker stack."""
        import subprocess
        import sys
        from launch_app.tenant_stack import (
            _parse_env_file,
            write_tenant_stack,
        )

        slug = self._slug_for_row(row)
        if not slug:
            print("_provision_per_tenant_stack: empty slug, skipping", file=sys.stderr)
            return None

        # SEC-18 (CWE-863): bind this slug to the authenticated onboarding row
        # BEFORE provisioning. If the slug is already owned by a different row
        # (a collision the disambiguation above somehow missed, or a direct
        # takeover attempt), refuse to provision into another tenant's dir.
        if not self._claim_slug_ownership(slug, row["id"]):
            print(
                f"_provision_per_tenant_stack: slug {slug!r} is owned by another "
                f"onboarding request; refusing tenant key takeover",
                file=sys.stderr,
            )
            return None

        zone = row["zone"] or ""
        org_name = row["organization_name"] or ""
        admin_email = row["admin_email"] or ""
        admin_user = _admin_username_from_email(admin_email)
        public_ip = _hosted_public_ip()
        pool_start, pool_end = _udp_pool_bounds()
        instance_dir = self._instance_dir_for_slug(slug)
        instance_root = os.path.dirname(instance_dir)
        os.makedirs(instance_dir, exist_ok=True)

        admin_devices = _read_admin_devices(instance_dir)
        if pubkey_hex:
            mapping = f"{pubkey_hex.lower()}={admin_user}"
            if mapping not in admin_devices:
                admin_devices.append(mapping)
            _write_admin_devices(instance_dir, admin_devices)

        with self.connect() as conn:
            stack = write_tenant_stack(
                conn=conn,
                instance_root=instance_root,
                slug=slug,
                zone=zone,
                org_name=org_name,
                admin_email=admin_email,
                public_ip=public_ip,
                pool_start=pool_start,
                pool_end=pool_end,
                admin_devices=admin_devices,
            )

        # Persist ZTLP_ADMIN_PUBKEY_HEX in instance.env for first-bind gate compatibility
        if pubkey_hex:
            with open(stack.env_path, "a", encoding="utf-8") as fh:
                fh.write(f"ZTLP_ADMIN_PUBKEY_HEX={pubkey_hex.lower()}\n")

        tenant_secrets = _parse_env_file(stack.secrets_path)
        tenant_enroll_secret = tenant_secrets.get("ZTLP_ENROLLMENT_SECRET", "")
        tenant_relay_secret = tenant_secrets.get("RELAY_REGISTRATION_SECRET", "")

        now = self.now().replace(microsecond=0)
        expires = now + dt.timedelta(seconds=LAUNCH_ENROLLMENT_TTL_SECONDS)
        ns_addr = f"{public_ip}:{stack.ports.ns_port}"
        relay_addr = f"{public_ip}:{stack.ports.relay_port}"
        service = f"admin.{zone}"
        public_url = self._public_url(environ)
        callback_url = f"{public_url}/api/enrollment/confirm" if public_url else ""

        token_uri = generate_enrollment_token_uri(
            zone=zone,
            ns_server=ns_addr,
            expires_at=expires,
            secret_hex="",
            enrollment_secret_hex=tenant_enroll_secret,
            relay_addr=relay_addr,
            relay_secret=tenant_relay_secret,
            callback_url=callback_url,
        )

        with self.connect() as conn:
            conn.execute(
                """
                UPDATE onboarding_requests
                SET status = ?,
                    claimed_at = COALESCE(claimed_at, ?),
                    bootstrap_service_name = ?,
                    ns_server = ?,
                    bootstrap_listener_addr = ?,
                    enrollment_token_uri = ?,
                    enrollment_expires_at = ?,
                    enrollment_status = COALESCE(enrollment_status, ?),
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    "launch_requested",
                    now.isoformat(),
                    service,
                    ns_addr,
                    relay_addr,
                    token_uri,
                    expires.isoformat(),
                    "ready",
                    now.isoformat(),
                    row["id"],
                ),
            )

        cmd = ["docker", "compose"]
        releases_env = os.environ.get("LAUNCH_RELEASES_ENV", "").strip()
        if releases_env and os.path.exists(releases_env):
            cmd.extend(["--env-file", releases_env])
        cmd.extend(["up", "-d"])

        result = subprocess.run(
            cmd,
            cwd=stack.instance_dir,
            capture_output=True,
            text=True,
            check=False,
            env=_compose_restricted_env(),
        )
        print(f"docker compose up stdout for {slug}: {result.stdout}", file=sys.stderr)
        print(f"docker compose up stderr for {slug}: {result.stderr}", file=sys.stderr)
        if result.returncode != 0:
            print(
                f"_provision_per_tenant_stack: docker compose up failed for {slug} (rc={result.returncode})",
                file=sys.stderr,
            )
            return None

        return {
            "slug": slug,
            "ns_port": stack.ports.ns_port,
            "relay_port": stack.ports.relay_port,
            "instance_dir": stack.instance_dir,
        }

    def _provision_zone_dockers(self, row: sqlite3.Row, pubkey_hex: str = "") -> Optional[dict]:
        """Provision the docker compose scaffold for a zone's bootstrap container.

        Pure-Python rewrite of the old bin/launch bash wrapper: writes
        instance.env and docker-compose.yml under LAUNCH_INSTANCE_ROOT/<slug>/
        and then runs ``docker compose up -d`` directly. Any failure is logged
        to stderr but never raised (the caller is a daemon-style thread).

        If ``pubkey_hex`` is a non-empty 64-char lowercase hex string, it is
        written into ``ZTLP_ADMIN_PUBKEY_HEX`` so the gateway emits an
        ``--admin-pubkey-email`` flag on first start and passwordless
        Bootstrap sign-in is live immediately — no separate
        ``/api/admin-pubkey`` call + recreate is needed.

        Returns {slug, port, instance_dir} on success or None on failure.
        """
        import subprocess
        import sys
        import traceback
        try:
            org_name = row["organization_name"] or ""
            slug = self._slug_for_row(row)
            if not slug:
                print("_provision_zone_dockers: empty slug, skipping", file=sys.stderr)
                return None

            # SEC-18 (CWE-863): bind this slug to the authenticated onboarding
            # row before provisioning. Refuse to provision into a directory
            # owned by a different onboarding request (tenant key takeover).
            if not self._claim_slug_ownership(slug, row["id"]):
                print(
                    f"_provision_zone_dockers: slug {slug!r} is owned by another "
                    f"onboarding request; refusing tenant key takeover",
                    file=sys.stderr,
                )
                return None

            base_port = int(os.environ.get("LAUNCH_INSTANCE_BASE_PORT", "39000"))
            digest_prefix = hashlib.sha256(slug.encode("utf-8")).hexdigest()[:6]
            port = base_port + (int(digest_prefix, 16) % 900)
            gw_port = base_port + (int(digest_prefix, 16) % 900) + 1000

            instance_dir = self._instance_dir_for_slug(slug)
            os.makedirs(instance_dir, exist_ok=True)

            image = os.environ.get("LAUNCH_BOOTSTRAP_IMAGE", "priceflex/ztlp-bootstrap:latest")
            zone = row["zone"] or ""
            admin_email = row["admin_email"] or ""
            admin_name = row["admin_name"] or "Admin"
            created_at = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()

            # SEC-115 (CWE-74): escape dollar signs in user-supplied values
            # before writing them into the compose file's `environment:` block.
            # Docker Compose interpolates $VAR and ${VAR} in the compose YAML
            # from the launcher's environment; without escaping, a name like
            # "$LAUNCH_TOKEN_SECRET" would leak the launcher's private value
            # into the tenant's container. instance.env / secrets.env are
            # loaded via env_file: and ARE subject to dotenv parsing, so they
            # use _quote_dotenv_literal() instead (single-quoted literal).

            # Each bootstrap instance gets a stable, randomly-generated set of
            # Rails secrets so sessions survive container restarts and ActiveRecord
            # encrypted columns can be decrypted across restarts. We store them
            # in instance.env (chmod 600) and reference them from docker-compose.yml
            # so the same values get rehydrated every recreate. Generated once per
            # instance and never re-emitted to the user.
            secrets_env_path = os.path.join(instance_dir, "secrets.env")
            # Per-tenant NS admin-API HMAC secret. Generated ONCE (64-hex =
            # 32 raw bytes, the shape ZtlpNs.AdminApi.TenantRegistry expects)
            # and persisted in secrets.env as ZTLP_NS_ADMIN_API_SECRET so the
            # Bootstrap signs /admin/records + /admin/audit calls with it.
            # The NS side must carry the MATCHING tenant triplet (see the
            # ns-admin-tenants emission below). We read-back the existing
            # secret on re-provision so the NS triplet stays in sync and we
            # never rotate a live tenant's key.
            ns_admin_secret = ""
            if os.path.exists(secrets_env_path):
                # Reuse existing secrets — never rotate on re-provision.
                try:
                    with open(secrets_env_path, "r", encoding="utf-8") as fh:
                        for line in fh:
                            if line.startswith("ZTLP_NS_ADMIN_API_SECRET="):
                                ns_admin_secret = line.split("=", 1)[1].strip()
                                break
                except OSError:
                    pass
                # Back-fill the admin secret for instances provisioned before
                # this field existed, so existing tenants gain admin access on
                # their next re-provision without a full teardown.
                if not ns_admin_secret:
                    ns_admin_secret = secrets.token_hex(32)
                    try:
                        with open(secrets_env_path, "a", encoding="utf-8") as fh:
                            fh.write(f"ZTLP_NS_ADMIN_API_SECRET={ns_admin_secret}\n")
                    except OSError:
                        pass
            else:
                ns_admin_secret = secrets.token_hex(32)
                with open(secrets_env_path, "w", encoding="utf-8") as fh:
                    fh.write(
                        f"SECRET_KEY_BASE={secrets.token_hex(64)}\n"
                        f"ACTIVE_RECORD_ENCRYPTION_PRIMARY_KEY={secrets.token_hex(16)}\n"
                        f"ACTIVE_RECORD_ENCRYPTION_DETERMINISTIC_KEY={secrets.token_hex(16)}\n"
                        f"ACTIVE_RECORD_ENCRYPTION_KEY_DERIVATION_SALT={secrets.token_hex(16)}\n"
                        # Per-zone HMAC secret shared between the ZTLP gateway
                        # (which signs X-ZTLP-* headers) and the bootstrap Rails app
                        # (which verifies them via Ztlp::HeaderVerifier). Forged
                        # headers from any other source are rejected.
                        f"ZTLP_GATEWAY_HEADER_SECRET={secrets.token_hex(32)}\n"
                        # Per-tenant NS admin-API HMAC secret. The Bootstrap
                        # signs admin reads against NS (/admin/records,
                        # /admin/audit on :9103) with this. NS identifies the
                        # tenant by matching this secret in its TenantRegistry
                        # and scopes the response to the tenant's zone glob.
                        f"ZTLP_NS_ADMIN_API_SECRET={ns_admin_secret}\n"
                    )
                # Best-effort chmod — fine if we're already non-root.
                try:
                    os.chmod(secrets_env_path, 0o600)
                except OSError:
                    pass

            # ── Security add-on: emit the NS-side tenant triplet ──────────
            # NS enforces per-tenant admin isolation from three env vars it
            # reads at boot:
            #   ZTLP_NS_ADMIN_API_TENANT_<SLUG>_SECRET     (== ns_admin_secret)
            #   ZTLP_NS_ADMIN_API_TENANT_<SLUG>_ZONE_GLOB  (*.{zone})
            #   ZTLP_NS_ADMIN_API_TENANT_<SLUG>_CIDRS      (bridge + loopback)
            # Launch can't restart the NS container itself (separate compose
            # project, and NS holds every tenant's records), so we WRITE the
            # triplet to a per-tenant dotenv file the operator pastes into the
            # NS env on the next NS recreate. Idempotent — overwritten each
            # provision so the secret/glob/cidrs always match secrets.env.
            try:
                self._emit_ns_admin_tenant(slug, zone, ns_admin_secret)
            except Exception as exc:  # never let this block provisioning
                print(f"_emit_ns_admin_tenant failed for {slug}: {exc}", file=sys.stderr)

            # instance.env holds only tenant-safe values: no launcher secrets.
            # Write user-supplied values in a literal single-quoted dotenv
            # shape so dotenv consumers (Compose env_file, python-dotenv) take
            # them verbatim — no interpolation, no escape expansion.
            #
            # SEC-116 review: build the gateway's admin-pubkey listener
            # arguments WITHOUT shell command substitution. The old shape ran
            # `$(... echo "--admin-pubkey-email $PUBKEY=$EMAIL")` inside the
            # container shell; any whitespace/metacharacter in the stored
            # email split into extra `ztlp listen` arguments (repeated
            # `--forward` destinations). Instead, embed the literal flag only
            # when the stored pubkey is a strict 64-hex key AND the stored
            # email passes validate_email(); both are then single-token safe
            # and no command substitution is needed at runtime.
            pubkey_arg_fragment = ""
            if re.fullmatch(r"[0-9a-f]{64}", pubkey_hex or ""):
                if validate_email(admin_email):
                    print(
                        f"_provision_zone_dockers: stored admin_email for {slug} "
                        "failed validation; omitting --admin-pubkey-email",
                        file=sys.stderr,
                    )
                else:
                    # EMAIL_SHAPE_RE already excludes whitespace, quotes, $,
                    # and shell metacharacters, so the literal interpolation
                    # below cannot split into extra listener arguments.
                    pubkey_arg_fragment = (
                        f"--admin-pubkey-email {pubkey_hex}={admin_email}"
                    )

            env_lines = [
                f"ZTLP_INSTANCE_SLUG={slug}",
                f"ZTLP_ORG_NAME={_quote_dotenv_literal(org_name)}",
                f"ZTLP_ADMIN_EMAIL={_quote_dotenv_literal(admin_email)}",
                f"ZTLP_ZONE={zone}",
                f"ZTLP_PRIVATE_PORT={port}",
                f"ZTLP_CREATED_AT={created_at}",
                # ZTLP_ADMIN_PUBKEY_HEX: the admin's Noise static public key
                # (hex). When set at provision time (from the claim
                # confirmation form), the gateway compose command emits
                # `--admin-pubkey-email HEX=EMAIL` on first start, so
                # passwordless sign-in is live the moment the bootstrap
                # container is healthy — no recreate needed. When left
                # blank, the gateway accepts traffic but injects no admin
                # headers and Rails falls back to the password form.
                #
                # To bind a pubkey AFTER provisioning (e.g. when an admin
                # enrolls a second device), POST to /api/admin-pubkey with
                # token=<claim_token>&pubkey_hex=<64hex> — the handler
                # rewrites this line and runs
                # `docker compose up -d --force-recreate gateway`.
                f"ZTLP_ADMIN_PUBKEY_HEX={pubkey_hex}",
            ]
            with open(os.path.join(instance_dir, "instance.env"), "w", encoding="utf-8") as fh:
                fh.write("\n".join(env_lines) + "\n")

            import sys, subprocess
            service = row["bootstrap_service_name"] or f"bootstrap.{zone}"
            os.makedirs(os.path.join(instance_dir, "gateway_keys"), exist_ok=True)
            # Generate a temporary identity for the gateway if one doesn't exist
            key_path = os.path.join(instance_dir, "gateway_keys", "identity.json")
            if not os.path.exists(key_path):
                import json
                with open(key_path, "w") as kf:
                    # Write an empty marker so the container `sh -c` initialization loop works correctly, 
                    # even if Python doesn't have the binary installed to actually build the key keys
                    json.dump({"node_id":"", "static_private_key":"", "static_public_key":""}, kf)

            ns_server_docker_host = LAUNCH_NS_SERVER.split(":")[0]
            # For dev, assume NS is on the same machine on docker bridge or host IP. 
            # Because NS is on the host we can just use 172.17.0.1 or the public IP
            if ns_server_docker_host in ["localhost", "127.0.0.1", "0.0.0.0"]:
                ns_server_docker_host = "172.17.0.1" 
            
            compose_yaml = (
                "services:\n"
                "  bootstrap:\n"
                f"    image: \"{image}\"\n"
                f"    container_name: \"ztlp-bootstrap-{slug}\"\n"
                "    ports:\n"
                f"      - \"127.0.0.1:{port}:3000\"\n"
                "    volumes:\n"
                f"      - bootstrap_{slug}_data:/data\n"
                "    env_file:\n"
                "      # Stable per-instance Rails secrets (SECRET_KEY_BASE and the\n"
                "      # ActiveRecord encryption triplet). Generated once on first\n"
                "      # provision and re-read on every recreate.\n"
                "      - secrets.env\n"
                "    environment:\n"
                "      RAILS_ENV: \"production\"\n"
                "      DATABASE_PATH: \"/data/production.sqlite3\"\n"
                f"      ZTLP_INSTANCE_SLUG: \"{slug}\"\n"
                f"      ORG_NAME: \"{_escape_compose_dollars(org_name)}\"\n"
                f"      ADMIN_EMAIL: \"{_escape_compose_dollars(admin_email)}\"\n"
                f"      ADMIN_NAME: \"{_escape_compose_dollars(admin_name)}\"\n"
                f"      ZONE: \"{_escape_compose_dollars(zone)}\"\n"
                # BS-PR-4: tell the bootstrap container where to find
                # the NS so its boot-time UDP reachability diagnostic
                # logs a useful status line. The bootstrap container
                # uses LAUNCH_NS_SERVER (the address the launch app
                # itself uses to register tenants); this is the same
                # endpoint the tenant gateway is configured against.
                f"      ZTLP_NS_SERVER: \"{LAUNCH_NS_SERVER}\"\n"
                # v0.30.2: shared production NS+Relay addresses the bootstrap
                # uses to auto-seed Machine rows on first boot, so token-mint
                # works on the operator's first dashboard click. Bootstrap's
                # Ztlp::EnsureSharedMachines service falls back to ZTLP_NS_SERVER
                # if ZTLP_SHARED_NS_ADDR is missing — these are belt-and-
                # suspenders so the env shape is explicit.
                f"      ZTLP_SHARED_NS_ADDR: \"{LAUNCH_NS_SERVER}\"\n"
                f"      ZTLP_SHARED_RELAY_ADDR: \"{BOOTSTRAP_LISTENER_ADDR}\"\n"
                # Security add-on: the Bootstrap reconciler authenticates to the
                # NS gated admin HTTP API (/admin/records, /admin/audit) using
                # ZTLP_NS_ADMIN_API_SECRET (supplied via secrets.env above). It
                # needs the base URL too. NS publishes :9103 on the same host as
                # the resolver (LAUNCH_NS_SERVER host part); the bootstrap reaches
                # it through the docker bridge gateway -> host-published port.
                f"      ZTLP_NS_ADMIN_BASE_URL: \"http://{LAUNCH_NS_SERVER.split(':')[0]}:9103\"\n"
                # BS-PR-4 NOTE: ORG_NAME is emitted above (line ~747); it is
                # consumed by Bootstrap's auto-created Network row to produce
                # a human-readable display name (e.g. "Acme Inc" instead of
                # "Network acme.ztlp"). Do NOT duplicate it here — docker
                # compose rejects compose files with duplicate mapping keys.
                "      # The bootstrap entrypoint reads ZTLP_BOOTSTRAP_ADMIN_EMAIL\n"
                "      # to auto-promote the registering admin to super_admin on\n"
                "      # first start. The matching ZTLP_BOOTSTRAP_ADMIN_PASSWORD is\n"
                "      # NOT set here — admin sets it during ZTLP-native enrollment.\n"
                "      ZTLP_BOOTSTRAP_ADMIN_EMAIL: \"" + _escape_compose_dollars(admin_email) + "\"\n"
                f"      ZTLP_BOOTSTRAP_ADMIN_NAME: \"{_escape_compose_dollars(admin_name)}\"\n"
                "      # Trust X-ZTLP-Authenticated + X-ZTLP-Admin-Email headers\n"
                "      # injected by an upstream ZTLP gateway, so users authenticate\n"
                "      # via their ZTLP identity instead of passwords. The variable\n"
                "      # name MUST be ZTLP_TRUST_GATEWAY_AUTH (not TRUST_GATEWAY_AUTH)\n"
                "      # — application_controller.rb reads ENV['ZTLP_TRUST_GATEWAY_AUTH'].\n"
                "      ZTLP_TRUST_GATEWAY_AUTH: \"true\"\n"
                "      FORCE_SSL: \"false\"\n"
                "      RAILS_LOG_TO_STDOUT: \"1\"\n"
                "      RAILS_SERVE_STATIC_FILES: \"true\"\n"
                "    restart: unless-stopped\n"
                "\n"
                "  gateway:\n"
                f"    image: {LAUNCH_GATEWAY_IMAGE}\n"
                f"    container_name: \"ztlp-gateway-{slug}\"\n"
                "    network_mode: host\n"
                "    volumes:\n"
                "      - ./gateway_keys:/data/keys\n"
                # Read the per-instance HMAC secret + (optional) admin pubkey
                # hex from secrets.env / instance.env so the same value used by
                # Rails (ZTLP_GATEWAY_HEADER_SECRET) is what the gateway uses to
                # sign X-ZTLP-* headers. Without this, signatures would be
                # generated under a different key than Rails verifies and every
                # request would 401.
                #
                # File-permissions note: secrets.env is chmod 600 and owned by
                # the Launch process user. That's compatible with this env_file
                # mount because docker-compose v2 reads env_file from disk in
                # the CLI process (run by the same user that wrote it) and
                # injects the parsed KEY=VALUE pairs into the container env at
                # start time — the container itself never sees the file. So the
                # gateway container does NOT need read perms on secrets.env;
                # only the user invoking `docker compose up` does.
                "    env_file:\n"
                "      - secrets.env\n"
                "      - instance.env\n"
                # If key doesn't exist, this shell command writes it first.
                # `ztlp listen` v0.26 CLI: --service-name (NOT --service) is the
                # short label registered with the relay (max 16 bytes, padded).
                # We deliberately use a short slug-derived name to stay under
                # the 16-byte cap; the user-facing SVC record (bootstrap.<zone>)
                # is registered separately by the register_ns sidecar below.
                #
                # **Marker file detection (subtle):** Python's `json.dump` emits
                # `"node_id": ""` (with a space after the colon) using default
                # `separators=(', ', ': ')`. The shell grep MUST tolerate that
                # whitespace or it will always think the marker has real keys
                # and skip keygen — see the live triage 2026-05-20 where
                # --force-recreate of an existing gateway crash-looped with
                # `error: json error: expected 16 bytes for NodeId, got 0`.
                # Use an extended regex with optional whitespace around the
                # colon AND look for ANY of the three empty values so partial
                # corruption (e.g. a half-written file) still triggers keygen.
                # HTTP header injection: when ZTLP_GATEWAY_HEADER_SECRET is set
                # (always true under Launch — see secrets.env above) the gateway
                # strips inbound X-ZTLP-* spoofing attempts and injects
                # authoritative `X-ZTLP-Authenticated/Admin-Email/Timestamp/
                # Signature` headers on the first HTTP request of every TCP
                # connection. Rails (`Ztlp::HeaderVerifier`) verifies the
                # signature with the same secret. When ZTLP_ADMIN_PUBKEY_HEX is
                # empty (default until an admin enrolls a device through ZTLP),
                # no `--admin-pubkey-email` flag is rendered and the gateway
                # passes traffic through unmodified — Rails then falls back to
                # the password login form. Operators set this var in
                # instance.env after the admin's device is enrolled to flip on
                # passwordless auth without rebuilding the image.
                #
                # **`--forward 127.0.0.1:{port}` (unnamed default service):**
                # We deliberately use the unnamed/default forward form instead
                # of `--forward http:127.0.0.1:{port}`. Reason: the on-wire
                # `dst_svc_hash` (Option C) is one field that the relay uses
                # to pick which gateway to forward HELLO to AND the gateway
                # uses to pick which backend to bridge into. With a per-tenant
                # `--service-name gw-{slug}`, the CLI client sets
                # `dst_svc_hash = SHA256("gw-{slug}")` so the relay routes to
                # the right tenant — but then the same hash has to resolve to
                # a backend name on the gateway side, which a NAMED forward
                # like `http:...` can't satisfy. The single-default-service
                # fallback in ServiceRegistry::resolve (see tunnel.rs) routes
                # any unrecognized hash to the sole DEFAULT_SERVICE entry,
                # so the gateway accepts the tenant-routed HELLO and bridges
                # to Bootstrap. Verified end-to-end with `ztlp connect` +
                # passwordless autologin on 2026-05-21.
                f"    command: [\"sh\", \"-c\", \"[ -s /data/keys/identity.json ] && ! grep -Eq '\\\"node_id\\\"[[:space:]]*:[[:space:]]*\\\"\\\"' /data/keys/identity.json || ztlp keygen --output /data/keys/identity.json; set -- ztlp listen --bind 0.0.0.0:{gw_port} --forward 127.0.0.1:{port} --key /data/keys/identity.json --gateway --ns-server {LAUNCH_NS_SERVER} --relay {BOOTSTRAP_LISTENER_ADDR} --service-name gw-{slug[:11]} --zone {zone} --ns-register-name {service} --http-inject-headers --quic --header-hmac-secret \\\"$$ZTLP_GATEWAY_HEADER_SECRET\\\"; if [ -n \\\"$$ZTLP_ADMIN_PUBKEY_HEX\\\" ]; then set -- \\\"$$@\\\" --admin-pubkey-email \\\"$$ZTLP_ADMIN_PUBKEY_HEX=$$ZTLP_ADMIN_EMAIL\\\"; fi; exec \\\"$$@\\\"\"]\n"
                "    restart: unless-stopped\n"
                "\n"
                # NOTE: the legacy `register_ns` sidecar (which ran
                # `ztlp ns register`, the v1 unauthenticated KEY path) was
                # removed in v0.35.1. NS now requires authenticated (v2)
                # registration by default (ZTLP_NS_REQUIRE_REGISTRATION_AUTH
                # defaults true), so the v1 path failed with "rejected:
                # missing pubkey" and the sidecar crash-exited every boot.
                # The gateway above now self-publishes its KEY+SVC records
                # via `--ns-register-name {service}` (authenticated v2
                # heartbeat at boot + every 8h), which is the correct path
                # and makes the separate sidecar redundant.
                "volumes:\n"
                f"  bootstrap_{slug}_data:\n"
                f"    name: \"ztlp_bootstrap_{slug}_data\"\n"
            )
            with open(os.path.join(instance_dir, "docker-compose.yml"), "w", encoding="utf-8") as fh:
                fh.write(compose_yaml)

            result = subprocess.run(
                ["docker", "compose", "up", "-d"],
                cwd=instance_dir,
                capture_output=True,
                text=True,
                check=False,
                env=_compose_restricted_env(),
            )
            print(f"docker compose up stdout for {slug}: {result.stdout}", file=sys.stderr)
            print(f"docker compose up stderr for {slug}: {result.stderr}", file=sys.stderr)
            sys.stderr.flush()
            if result.returncode != 0:
                print(
                    f"_provision_zone_dockers: docker compose up failed for {slug} (rc={result.returncode})",
                    file=sys.stderr,
                )
                return None
            return {"slug": slug, "port": port, "instance_dir": instance_dir}
        except Exception as exc:  # pragma: no cover - defensive
            print(f"_provision_zone_dockers failed: {exc}", file=sys.stderr)
            traceback.print_exc(file=sys.stderr)
            sys.stderr.flush()
            return None

    def render_claim_confirm(
        self,
        row: sqlite3.Row,
        token: str,
        error: str = "",
        submitted_pubkey: str = "",
        environ: Optional[dict] = None,
    ) -> str:
        """Pre-provision confirmation page.

        Shown on the FIRST visit to /claim?token=... before any docker
        containers are spun up. Asks the user to optionally paste their
        ztlp device public key (printed at the end of ``ztlp setup``) so
        the gateway can bake passwordless sign-in into ZTLP_ADMIN_PUBKEY_HEX
        on first start.

        ``error`` and ``submitted_pubkey`` are populated when handle_claim_launch
        re-renders this page after rejecting a malformed pubkey paste, so
        the user doesn't lose their input.
        """
        row = self.ensure_enrollment_metadata(row, environ)
        enrollment_token = row["enrollment_token_uri"] or ""
        enrollment_command = (
            f"ztlp setup --token \"{enrollment_token}\" -y"
            if enrollment_token
            else "Claim this request to generate enrollment instructions."
        )
        error_html = (
            f"<p class='notice' style='color:#c00'>{esc(error)}</p>" if error else ""
        )
        body = f"""
        <p class="eyebrow">Confirm your claim</p>
        <h1>{esc(row['organization_name'])}</h1>
        <p>You're about to provision a private Bootstrap admin panel for
        zone <code>{esc(row['zone'])}</code>. This step spins up the
        per-tenant docker stack on the ZTLP host.</p>

        <h2 style="margin-top:1.5em">Step 1 — Enroll a device (recommended)</h2>
        <p>Run the setup command on the machine you want to use to
        administer this zone. <code>ztlp setup</code> will print your
        device's public key at the end — copy it into the box below to
        enable passwordless Bootstrap sign-in from that device.</p>
        <pre><code>{esc(enrollment_command)}</code></pre>

        <h2 style="margin-top:1.5em">Step 2 — Bind your device (optional)</h2>
        <p>Paste the 64-character hex public key from the end of the
        <code>ztlp setup</code> output. Leave blank to use the classic
        email + password sign-in on the Bootstrap UI.</p>
        {error_html}
        <form method="post" action="/claim/launch">
          <input type="hidden" name="token" value="{esc(token)}">
          <p>
            <label for="pubkey_hex">Device public key (hex, 64 chars):</label><br>
            <input type="text" name="pubkey_hex" id="pubkey_hex"
                   value="{esc(submitted_pubkey)}"
                   pattern="[0-9a-fA-F]{{64}}"
                   placeholder="a1b2c3...  (or leave blank)"
                   style="width:100%;font-family:monospace;font-size:0.9em">
          </p>
          <p>
            <button type="submit" class="button">Provision Bootstrap</button>
          </p>
        </form>
        <p class="small">Only the public half of your ztlp identity is
        sent to ztlp.net. The private key stays in <code>~/.ztlp/identity.json</code>
        on the machine that ran <code>ztlp setup</code>.</p>
        """
        return self.page("Confirm claim", body)

    def render_claim_page(self, row: sqlite3.Row, token: str = "", note: str = "") -> str:
        service = row["bootstrap_service_name"] or f"bootstrap.{row['zone']}"
        ns_server = row["ns_server"] or LAUNCH_NS_SERVER
        # The displayed Connect command uses the V2 routing key `gw:<zone>`
        # so clients land on the right tenant's gateway even when V1 slug
        # truncation would collide (e.g. "Tech Rockstars" vs "Tech
        # Rockstars Test" — both V1-truncate to gw-tech-rockst). The
        # gateway also emits V1 frames for back-compat; if a client still
        # uses the V1 slug, the relay's V1 routing path catches it.
        # See docs/plans/2026-05-24-zone-keyed-gateway-register-IMPL.md.
        zone = row["zone"] or ""
        slug = self._slug_for_row(row)
        gw_service = f"gw:{zone}" if zone else (f"gw-{slug[:11]}" if slug else "gw-bootstrap")
        # v0.32.3: `--multi-candidate` is required (for now) to force the QUIC
        # routing path through the relay. Without it, v0.32.x clients drop into
        # the broken legacy --punch path when --ns-server is set and fail with
        # "Invalid argument (os error 22)" before sending HELLO. The CLI's own
        # default-flip is happening in the same release (proto/src/bin/ztlp-cli.rs)
        # but we still emit the flag explicitly here so the copy-pasted command
        # works against ANY client built since v0.32.0 — including the ones
        # already in users' hands on Macs / Windows boxes from the v0.32.2
        # download. Once v0.32.4+ are uniformly deployed in the wild we can
        # drop the explicit flag from the rendered command.
        connect_command = (
            f"ztlp connect {service} --ns-server {ns_server} "
            f"--multi-candidate "
            f"--service {gw_service} -L 18080:127.0.0.1:3000"
        )
        note_html = f"<p class='notice'>{esc(note)}</p>" if note else ""
        # [5] Show the tenant's own setup command. Before provisioning the
        # stored enrollment_token_uri is the shared-NS placeholder minted by
        # ensure_enrollment_metadata; only after _provision_per_tenant_stack
        # replaces it does this row's URI carry the tenant's NS/relay/secret.
        # Render the setup command whenever a token exists — on subsequent
        # authenticated claim visits the stored URI IS the tenant token.
        enrollment_token = row["enrollment_token_uri"] or ""
        setup_html = ""
        if enrollment_token:
            setup_command = f'ztlp setup --token "{enrollment_token}" -y'
            setup_html = (
                "\n          <dt>Setup command</dt><dd><code>"
                + esc(setup_command)
                + "</code></dd>"
            )
        whoami_row = ""
        if _is_per_tenant_mode() or service.startswith("admin."):
            relay_addr = row["bootstrap_listener_addr"] or ""
            whoami_row = (
                f"\n          <dt>Relay server</dt><dd><code>{esc(relay_addr)}</code></dd>"
                f"\n          <dt>Whoami service</dt><dd><code>whoami.{esc(zone)}</code></dd>"
            )
        body = f"""
        <p class="eyebrow">Claim status</p>
        <h1>{esc(row['organization_name'])}</h1>
        {note_html}
        <dl>
          <dt>Status</dt><dd>Status: {esc(row['status'])}</dd>
          <dt>Admin</dt><dd>{esc(row['admin_name'])} &lt;{esc(row['admin_email'])}&gt;</dd>
          <dt>Zone</dt><dd>{esc(row['zone'])}</dd>
          <dt>NS server</dt><dd><code>{esc(ns_server)}</code></dd>
          <dt>Enrollment status</dt><dd>{esc(row['enrollment_status'] or 'pending')}</dd>
          <dt>Enrollment expires</dt><dd>{esc(row['enrollment_expires_at'] or '')}</dd>
          <dt>ZTLP service</dt><dd><code>{esc(service)}</code></dd>{whoami_row}{setup_html}
          <dt>Connect command</dt><dd><code>{esc(connect_command)}</code></dd>
        </dl>
        <form method="post" action="/claim/launch">
          <input type="hidden" name="token" value="{esc(token)}">
          <p class="small">Already provisioned — to bind a different
          device pubkey, POST to <code>/api/admin-pubkey</code> with
          your token and the new pubkey hex.</p>
        </form>
        <p>Provisioning exposes the Bootstrap service through ZTLP-native identity only. No private admin URL is published here.</p>
        <p><a class="button" href="/downloads">Download ZTLP</a></p>
        """
        return self.page("Claim status", body)

    def _public_url(self, environ: Optional[dict]) -> str:
        """Derive this Launch's externally-reachable base URL from the WSGI environ.

        v0.30.9 Phase B (Launch side): mirrors the Rails-side fix shipped in
        v0.30.8 (Bootstrap), where ``request.base_url`` was used to derive
        the callback URL embedded in minted enrollment tokens. We pull
        ``HTTP_HOST`` + ``wsgi.url_scheme`` from the inbound request — both
        are populated by every WSGI server (gunicorn, the std-lib
        ``wsgiref`` runner used in tests, etc.). The advantage over a
        static ``LAUNCH_PUBLIC_URL`` env var is that the same code path
        works in dev (``http://localhost:8080``), behind ngrok
        (``https://<random>.ngrok-free.app``), and in prod
        (``https://www.ztlp.net``) without any config changes.

        Returns ``""`` (empty) if either the scheme or the host header is
        missing — callers treat that as "no callback URL" and omit
        ``&callback=`` from the minted URI (legacy v0.30.8 behaviour).
        """
        if not environ:
            return ""
        # Honour X-Forwarded-Proto first — ngrok / Cloudflare / ALB terminate
        # TLS upstream and forward plain HTTP to the container, so the bare
        # ``wsgi.url_scheme`` is wrong in those topologies. The forwarded
        # header reflects what the *client* spoke. Fall back to the WSGI
        # scheme (correct for direct connections, dev, and tests).
        scheme = (
            environ.get("HTTP_X_FORWARDED_PROTO")
            or environ.get("wsgi.url_scheme")
            or "https"
        ).split(",")[0].strip().lower()
        host = environ.get("HTTP_HOST") or ""
        if not host:
            return ""
        return f"{scheme}://{host}"

    def ensure_enrollment_metadata(
        self,
        row: sqlite3.Row,
        environ: Optional[dict] = None,
    ) -> sqlite3.Row:
        if row["enrollment_token_uri"] and row["bootstrap_service_name"] and row["ns_server"]:
            return row
        now = self.now().replace(microsecond=0)
        expires = now + dt.timedelta(seconds=LAUNCH_ENROLLMENT_TTL_SECONDS)
        service = f"bootstrap.{row['zone']}"
        # v0.30.9 Phase B: derive the callback URL from the inbound request
        # so the minted token URI carries `&callback=<public_url>/api/enrollment/confirm`.
        # The CLI's confirm_enrollment() will POST there after a successful
        # `ztlp setup`, flipping the row's enrollment_status to 'redeemed'.
        public_url = self._public_url(environ)
        callback_url = f"{public_url}/api/enrollment/confirm" if public_url else ""
        token_uri = generate_enrollment_token_uri(
            zone=row["zone"],
            ns_server=LAUNCH_NS_SERVER,
            expires_at=expires,
            secret_hex=LAUNCH_ENROLLMENT_SECRET_HEX,
            relay_addr=LAUNCH_RELAY_ADDR,
            gateway_addr=LAUNCH_GATEWAY_ADDR,
            callback_url=callback_url,
        )
        with self.connect() as conn:
            conn.execute(
                """
                UPDATE onboarding_requests
                SET enrollment_token_uri = COALESCE(enrollment_token_uri, ?),
                    enrollment_expires_at = COALESCE(enrollment_expires_at, ?),
                    enrollment_status = COALESCE(enrollment_status, ?),
                    bootstrap_service_name = COALESCE(bootstrap_service_name, ?),
                    ns_server = COALESCE(ns_server, ?),
                    bootstrap_listener_addr = COALESCE(bootstrap_listener_addr, ?),
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    token_uri,
                    expires.isoformat(),
                    "ready",
                    service,
                    LAUNCH_NS_SERVER,
                    BOOTSTRAP_LISTENER_ADDR,
                    now.isoformat(),
                    row["id"],
                ),
            )
        with self.connect() as conn:
            return conn.execute("SELECT * FROM onboarding_requests WHERE id = ?", (row["id"],)).fetchone()

    def handle_enrollment_confirm(self, environ: dict) -> Tuple[HTTPStatus, str, str]:
        """v0.30.9 Phase B — record CLI confirmation of admin enrollment.

        Called by ``ztlp setup`` (via ``confirm_enrollment`` in proto/src/bin/
        ztlp-cli.rs) after the CLI successfully enrolls the device against NS.
        The CLI POSTs ``token_id``, ``node_id``, and ``name`` as an
        ``application/x-www-form-urlencoded`` body.

        Side effects on a known token_id:
          1. Stamps ``enrollment_redeemed_at`` with current UTC time.
          2. Stamps ``enrollment_redeemed_node_id`` with the device's NodeId.
          3. Flips ``enrollment_status`` from ``ready`` (or anything else) to
             ``redeemed``. This is what the dashboard / operator views read.

        Idempotency: a repeat call for the same ``token_id`` updates the
        timestamp + node_id (so a re-enroll attempt is observable) but
        leaves the status as ``redeemed``. Always returns 200 — the CLI
        treats anything ≥ 400 as a loud warning, so we reserve those for
        true errors (unknown token, malformed body).

        Why this exists: the URI that Launch mints embeds
        ``&callback=<launch_public_url>/api/enrollment/confirm`` so the
        CLI can call back here. Pre-v0.30.9 this URL was hard-coded to
        empty, and the CLI silently skipped the callback. See
        PhaseBCallbackTest for the spec, and the v0.30.8 commit 464cd61
        for the analogous Rails-side fix in Bootstrap.

        Auth: none. The CLI doesn't have a session here — it just curls
        with the token_id. We do NOT trust the body for anything more
        than book-keeping; we only flip a status flag. The actual
        enrollment authorization happens at NS, not here. Worst case
        an attacker scrapes the URI from the claim page (already a
        one-shot, gated by referral code) and POSTs a false confirm —
        the result is a row that reads "redeemed" without a real device
        behind it. Not a privilege escalation; just a noisy status row.
        """
        form = self.read_form(environ)
        token_id = (form.get("token_id") or [""])[0].strip()
        node_id = (form.get("node_id") or [""])[0].strip()
        name = (form.get("name") or [""])[0].strip()
        # v0.30.12: optional auto-bind of the admin's Noise static pubkey.
        # When present and valid, we run the same env-rewrite +
        # docker-compose-recreate dance as /api/admin-pubkey — but gated by
        # `first_bind_only` so an attacker who scrapes the URI after a
        # legitimate enrollment cannot rebind the admin pubkey to their own
        # device. The first call (legit admin) binds; all subsequent calls
        # for the same row are no-ops (or silently ignored if the pubkey
        # differs).
        pubkey_hex = (form.get("pubkey_hex") or [""])[0].strip().lower()

        if not token_id:
            return (
                HTTPStatus.BAD_REQUEST,
                "text/plain; charset=utf-8",
                "missing token_id\n",
            )

        # [SAST: hzc-amny fix] Validate token_id shape before it ever
        # reaches the SQL LIKE query below. The legit caller (`ztlp setup`
        # -> confirm_enrollment in proto/src/bin/ztlp-cli.rs) always sends
        # exactly 32 lowercase hex chars, so this is a no-op on the happy
        # path. Rejecting anything else closes the `%`-wildcard attack
        # that let an unauthenticated caller match an arbitrary onboarding
        # row and bind their own pubkey_hex as that tenant's admin.
        import re as _re_token_id
        if not _re_token_id.fullmatch(r"[0-9a-f]{32}", token_id):
            return (
                HTTPStatus.BAD_REQUEST,
                "text/plain; charset=utf-8",
                "invalid token_id format\n",
            )

        # v0.30.13: per-token_id rate limit (issue #55). The legit `ztlp
        # setup` issues exactly one confirm; anyone hammering the same
        # token_id is either a buggy retry loop or an attacker trying to
        # force-recreate the gateway repeatedly. Returns 429 + Retry-After
        # without recording an autobind audit row — the rate-limit table
        # is enough forensic signal. The CLI handles 429 gracefully (does
        # not fail the enrollment).
        #
        # Order matches handle_start: record FIRST, then check. With
        # limit=N, that means calls 1..N pass and call N+1 trips the gate
        # — even though the helper uses ``count > limit``, the always-
        # record-first pattern shifts the trigger up by 1. See
        # ``test_rate_limit_blocks_after_email_threshold`` for the same
        # idiom.
        now_dt = self.now()
        source_ip = self.client_ip(environ)
        self.record_rate_attempt("enrollment_confirm", token_id, now_dt)
        if self.rate_limit_exceeded(
            "enrollment_confirm",
            token_id,
            now_dt,
            self.confirm_rate_limit_per_minute,
            window=dt.timedelta(minutes=1),
        ):
            import json as _json_rl
            return (
                HTTPStatus.TOO_MANY_REQUESTS,
                "application/json; charset=utf-8",
                _json_rl.dumps({
                    "error": "rate_limited",
                    "scope": "enrollment_confirm",
                    "retry_after_seconds": 60,
                }) + "\n",
            )

        # Look up by the token_id that the URI's `&token=` param embeds.
        # We persist the full URI in enrollment_token_uri, so we match by
        # substring. The URI shape is canonical (see _build_token_uri),
        # so this is unambiguous in practice — but we still LIMIT 1 to
        # keep behaviour deterministic if two rows ever collide.
        needle = f"token={token_id}"
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM onboarding_requests "
                "WHERE enrollment_token_uri LIKE ? LIMIT 1",
                (f"%{needle}%",),
            ).fetchone()
            if not row:
                return (
                    HTTPStatus.NOT_FOUND,
                    "text/plain; charset=utf-8",
                    "no onboarding row matches that token_id\n",
                )
            now_iso = self.now().replace(microsecond=0).isoformat()

            # SEC-17 (CWE-287): Enforce enrollment expiry BEFORE any status
            # mutation or admin-pubkey binding. An expired enrollment ID is a
            # revoked credential and must NOT authorize admin bindings.
            # Fail-closed: a missing or unparseable expiry is treated as
            # expired, so a corrupt row can never grant binding authority.
            enrollment_expires_raw = row["enrollment_expires_at"] if "enrollment_expires_at" in row.keys() else None
            if not enrollment_expires_raw:
                return (
                    HTTPStatus.FORBIDDEN,
                    "text/plain; charset=utf-8",
                    "enrollment token has expired (no expiry recorded)\n",
                )
            try:
                enrollment_expires = parse_iso(enrollment_expires_raw)
            except ValueError:
                return (
                    HTTPStatus.FORBIDDEN,
                    "text/plain; charset=utf-8",
                    "enrollment token has expired (invalid expiry field)\n",
                )
            if enrollment_expires.tzinfo is None:
                enrollment_expires = enrollment_expires.replace(tzinfo=dt.timezone.utc)
            now_cmp = self.now()
            if now_cmp.tzinfo is None:
                now_cmp = now_cmp.replace(tzinfo=dt.timezone.utc)
            if enrollment_expires < now_cmp:
                # Expired — reject with 403 Forbidden. Do NOT flip status,
                # reserve a binding, or touch instance.env / gateway config.
                return (
                    HTTPStatus.FORBIDDEN,
                    "text/plain; charset=utf-8",
                    "enrollment token has expired\n",
                )

            conn.execute(
                """
                UPDATE onboarding_requests
                SET enrollment_status = 'redeemed',
                    enrollment_redeemed_at = ?,
                    enrollment_redeemed_node_id = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (now_iso, node_id, now_iso, row["id"]),
            )

        # v0.30.12 auto-bind: if the CLI sent a valid pubkey_hex, treat
        # this confirm call as an implicit first-bind of the admin's Noise
        # static pubkey. Errors are logged but do NOT fail the confirm —
        # the device IS enrolled at NS regardless, and the admin can still
        # POST to /api/admin-pubkey explicitly with the claim_token.
        #
        # v0.30.14 (finding aqo-rhed): the first-bind race is closed by a
        # DB-level lock. Before touching instance.env we atomically claim
        # ``enrollment_pubkey_bound`` on the onboarding row. SQLite serialises
        # writes, so only ONE request can win the INSERT. All subsequent
        # requests see the flag and skip the file-system path entirely — no
        # TOCTOU window between reading instance.env and writing it.
        import re as _re
        autobind_status = "skipped"  # skipped | applied | already_bound | invalid | provisioning_incomplete | error | race_refused | not_owner
        autobind_detail = ""
        if pubkey_hex:
            if not _re.fullmatch(r"[0-9a-f]{64}", pubkey_hex):
                autobind_status = "invalid"
                autobind_detail = "pubkey_hex must be 64 lowercase hex chars"
            else:
                # SEC-18 CRITICAL [1]: before ANY admin-key binding (both
                # branches below), verify the derived slug's ownership row
                # belongs to THIS onboarding row. A third request repeating
                # another tenant's org+zone could otherwise re-derive that
                # tenant's slug and bind its own pubkey into the other
                # tenant's directory when that directory is unbound. Fail
                # closed: no ownership row (legacy/unclaimed) or a row owned
                # by a different onboarding id refuses the bind. The
                # enrollment status flip above already happened — that is
                # book-keeping only; no filesystem/stack mutation occurs on
                # the refused paths.
                _slug_for_bind = self._slug_for_row(row)
                _owner_id = self._slug_owner_id(_slug_for_bind) if _slug_for_bind else None
                if not _slug_for_bind:
                    autobind_status = "error"
                    autobind_detail = "tenant has no derivable slug"
                elif _owner_id is None:
                    autobind_status = "not_owner"
                    autobind_detail = "slug has no ownership row; refusing admin bind"
                elif _owner_id != int(row["id"]):
                    autobind_status = "not_owner"
                    autobind_detail = "slug owned by a different onboarding request; refusing admin bind"

            if autobind_status not in ("invalid", "error", "not_owner"):
                # DB-level atomic first-bind lock. We try to write the
                # pubkey into enrollment_pubkey_bound ONLY if it's still
                # NULL. SQLite enforces serialisation, so exactly one
                # concurrent request wins.
                pubkey_short = pubkey_hex[:16]
                bound_before = row["enrollment_pubkey_bound"] if "enrollment_pubkey_bound" in row.keys() else None
                # SEC-117 (CWE-863): read the FULL winner key so the
                # race-refused branch can enforce it instead of handing the
                # loser's key to the file updater.
                full_before = row["enrollment_pubkey_full"] if "enrollment_pubkey_full" in row.keys() else None
                if bound_before is None:
                    # Try to atomically claim the first-bind slot.
                    # If the UPDATE touches 0 rows, someone beat us.
                    with self.connect() as conn:
                        cur = conn.execute(
                            "UPDATE onboarding_requests "
                            "SET enrollment_pubkey_bound = ?, enrollment_pubkey_full = ?, updated_at = ? "
                            "WHERE id = ? AND enrollment_pubkey_bound IS NULL",
                            (pubkey_short, pubkey_hex, now_iso, row["id"]),
                        )
                        conn.commit()
                        won_race = cur.rowcount > 0
                else:
                    won_race = False

                if not won_race:
                    # Someone else already claimed the first-bind.
                    # This is the race-refused path — attacker lost, or
                    # the legit admin retried with the same pubkey.
                    if (full_before and full_before == pubkey_hex) or (
                        not full_before and bound_before and bound_before == pubkey_short
                    ):
                        autobind_status = "applied"
                        autobind_detail = "already bound (idempotent retry)"
                    else:
                        autobind_status = "already_bound"
                        autobind_detail = f"first-bind won by pubkey {bound_before or '(unknown)'}"
                    # SEC-117 (CWE-863): enforce the RECORDED WINNER, never
                    # the loser's key. A losing key must NEVER reach the
                    # file updater. The only file mutation permitted on
                    # this path is re-asserting the recorded winner when
                    # provisioning left the file binding EMPTY (delayed
                    # provisioning) — that repair is idempotent and skips
                    # the gateway recreate when the file already matches.
                    # If the full winner key is unknown (legacy row bound
                    # before the enrollment_pubkey_full column existed),
                    # refuse the file mutation entirely rather than risk
                    # installing the loser's key.
                    winner_key = full_before
                    if winner_key:
                        slug = self._slug_for_row(row)
                        if slug:
                            instance_dir = self._instance_dir_for_slug(slug)
                            instance_env_path = os.path.join(instance_dir, "instance.env")
                            if os.path.isfile(instance_env_path):
                                try:
                                    with open(instance_env_path, "r", encoding="utf-8") as fh:
                                        _current_key = ""
                                        for _line in fh:
                                            if _line.startswith("ZTLP_ADMIN_PUBKEY_HEX="):
                                                _current_key = _line.split("=", 1)[1].strip()
                                                break
                                except OSError:
                                    _current_key = ""
                                if _current_key and _current_key.lower() != winner_key.lower():
                                    # File already carries a DIFFERENT key:
                                    # refuse. Never let this loser (or any
                                    # other confirmed key) replace it here.
                                    autobind_status = "already_bound"
                                    autobind_detail = (
                                        f"first-bind won by pubkey {bound_before or '(unknown)'}; "
                                        "instance.env already carries a different key"
                                    )
                                elif not _current_key:
                                    # File binding is empty (delayed
                                    # provisioning): repair with the
                                    # recorded winner.
                                    _, detail = self._apply_admin_pubkey(
                                        instance_dir=instance_dir,
                                        pubkey_hex=winner_key,
                                        first_bind_only=True,
                                    )
                                    if autobind_status == "applied" and detail:
                                        autobind_detail = detail
                else:
                    # We won the DB-level race — proceed with the file bind.
                    slug = self._slug_for_row(row)
                    if not slug:
                        autobind_status = "error"
                        autobind_detail = "tenant has no derivable slug"
                    else:
                        instance_dir = self._instance_dir_for_slug(slug)
                        if not os.path.isfile(os.path.join(instance_dir, "instance.env")):
                            autobind_status = "provisioning_incomplete"
                            autobind_detail = "instance.env not found"
                        else:
                            applied, detail = self._apply_admin_pubkey(
                                instance_dir=instance_dir,
                                pubkey_hex=pubkey_hex,
                                first_bind_only=True,
                            )
                            if applied:
                                autobind_status = "applied"
                            elif detail.startswith("admin pubkey already bound"):
                                autobind_status = "already_bound"
                                autobind_detail = detail
                            else:
                                autobind_status = "error"
                                autobind_detail = detail

        # v0.30.13: write an audit row for every confirm with a non-empty
        # pubkey_hex — applied, refused, error, anything. Lets the legit
        # admin detect URI-race attempts via GET /api/audit/<token_id>.
        # (issue #55). We deliberately do NOT audit empty-pubkey confirms
        # because the original Phase B contract is "this is best-effort
        # status book-keeping" — non-autobind confirms aren't security
        # events.
        if pubkey_hex:
            self.record_autobind_audit(
                token_id=token_id,
                pubkey_hex=pubkey_hex,
                source_ip=source_ip,
                result=autobind_status,
                detail=autobind_detail,
                occurred_at=now_dt,
            )

        # Tiny JSON-ish ack so curl users see what happened.
        import json as _json
        return (
            HTTPStatus.OK,
            "application/json; charset=utf-8",
            _json.dumps({
                "status": "redeemed",
                "name": name,
                "autobind": autobind_status,
                **({"autobind_detail": autobind_detail} if autobind_detail else {}),
            }) + "\n",
        )

    def handle_admin_pubkey(self, environ: dict) -> Tuple[HTTPStatus, str, str]:
        """Bind (or rebind) the admin's Noise static pubkey for passwordless gateway auth.

        Auth: holder of the original claim_token. The token was issued at /start
        time, shown once to the admin who provisioned the tenant, and stored in
        the DB only as an HMAC digest. Anyone with the raw token already has
        full control of this tenant (they used it to claim it), so re-using it
        as the auth credential for this endpoint does not widen the trust
        boundary.

        Side effects on success:
          1. Rewrites the ZTLP_ADMIN_PUBKEY_HEX line in <instance_dir>/instance.env.
          2. Runs `docker compose up -d --force-recreate gateway` in the
             instance dir so the new env var is picked up — without this the
             running gateway keeps using whatever it loaded at last start.

        Body (application/x-www-form-urlencoded):
          token=<claim_token>&pubkey_hex=<64 hex chars>

        Returns JSON:
          200 {"status":"ok","slug":"...","applied":true}
          400 {"error":"<reason>"}
          401 {"error":"invalid or expired token"}
          404 {"error":"instance not provisioned yet"}
          500 {"error":"docker recreate failed","detail":"..."}
        """
        import json
        import re
        import sys
        import subprocess

        def err(status: HTTPStatus, msg: str, **extra) -> Tuple[HTTPStatus, str, str]:
            payload = {"error": msg, **extra}
            return (status, "application/json; charset=utf-8", json.dumps(payload))

        form = self.read_form(environ)
        token = form.get("token", [""])[0].strip()
        pubkey_hex = form.get("pubkey_hex", [""])[0].strip().lower()

        if not token:
            return err(HTTPStatus.UNAUTHORIZED, "invalid or expired token")
        # Mirror the Rust gateway's --admin-pubkey-email validation: must be
        # exactly 64 lowercase hex chars (32-byte X25519 public key). Reject
        # early so the admin gets a clear error instead of a silent "gateway
        # still asks for a password" after the recreate.
        if not re.fullmatch(r"[0-9a-f]{64}", pubkey_hex):
            return err(
                HTTPStatus.BAD_REQUEST,
                "pubkey_hex must be exactly 64 lowercase hex characters (32-byte X25519 public key)",
            )

        row = self.find_by_token(token)
        if not row:
            return err(HTTPStatus.UNAUTHORIZED, "invalid or expired token")
        if parse_iso(row["claim_expires_at"]) < self.now():
            # Reject all expired tokens — both unclaimed and claimed.
            # Once claimed, the admin should be using the tenant's own
            # UI, not Launch endpoints, to manage state.
            return err(HTTPStatus.UNAUTHORIZED, "invalid or expired token")

        slug = self._slug_for_row(row)
        if not slug:
            return err(HTTPStatus.BAD_REQUEST, "tenant has no derivable slug (empty organization name)")

        instance_dir = self._instance_dir_for_slug(slug)
        instance_env_path = os.path.join(instance_dir, "instance.env")
        if not os.path.isfile(instance_env_path):
            return err(
                HTTPStatus.NOT_FOUND,
                "instance not provisioned yet — visit the claim link first",
            )

        # SEC-18 CRITICAL [1]: verify the FINAL slug's ownership row belongs
        # to THIS onboarding row BEFORE any admin-key binding. Without this
        # check, a third request repeating another tenant's org+zone could
        # re-derive that tenant's (zone-suffixed) slug and use its own valid
        # claim token to rewrite the other tenant's ZTLP_ADMIN_PUBKEY_HEX and
        # force-recreate its gateway (_apply_admin_pubkey with
        # first_bind_only=False). Fail closed on three distinct states:
        #   * no ownership row at all (legacy/unprovisioned slug),
        #   * ownership row belonging to a DIFFERENT onboarding id,
        #   * slug derived for a row that never claimed it.
        # The instance.env existence check above runs first and mutates
        # nothing, so a legitimately provisioned tenant keeps the 404
        # semantics for the not-yet-provisioned case.
        owner_id = self._slug_owner_id(slug)
        if owner_id is None:
            return err(
                HTTPStatus.FORBIDDEN,
                "slug is not owned by this onboarding request — claim the tenant first",
            )
        if owner_id != int(row["id"]):
            return err(
                HTTPStatus.CONFLICT,
                "slug is owned by a different onboarding request; refusing to bind another tenant's admin key",
            )

        # Delegate the actual env-rewrite + force-recreate to the shared
        # helper so this endpoint and the confirm-callback path can't drift.
        # Explicit endpoint, so first_bind_only=False — operators can rebind
        # via this endpoint even after a prior bind (token still gates it).
        applied, detail = self._apply_admin_pubkey(
            instance_dir=instance_dir,
            pubkey_hex=pubkey_hex,
            first_bind_only=False,
        )
        if not applied:
            return err(HTTPStatus.INTERNAL_SERVER_ERROR, "could not bind admin pubkey", detail=detail)

        return (
            HTTPStatus.OK,
            "application/json; charset=utf-8",
            json.dumps({"status": "ok", "slug": slug, "applied": True}),
        )

    # ------------------------------------------------------------------
    # _apply_admin_pubkey: shared helper for the two endpoints that can
    # bind/rebind the admin's Noise static pubkey.
    #
    # Called by:
    #   1. handle_admin_pubkey            — explicit, claim_token-authed
    #   2. handle_enrollment_confirm      — implicit, piggybacks on the
    #                                        CLI's post-enrollment callback
    #
    # The confirm-callback path passes first_bind_only=True so an attacker
    # who scrapes the URI cannot rebind the admin pubkey after the legit
    # admin has already enrolled. The explicit /api/admin-pubkey path
    # bypasses the first-bind gate because the claim_token in the body is
    # already a stronger auth signal than the unauthenticated callback.
    #
    # Returns (applied: bool, detail: str). detail is empty on success and
    # a human-readable reason on failure ("already bound", "docker recreate
    # failed: ...", "could not update instance.env: ...", etc.).
    # ------------------------------------------------------------------
    def handle_audit_query(self, path: str) -> Tuple[HTTPStatus, str, str]:
        """GET /api/audit/<token_id> — return autobind audit rows as JSON.

        v0.30.13 (issue #55). Lets the holder of an enrollment URI (the
        legit admin or their dashboard) check whether any other party
        attempted to bind a different pubkey to this tenant's gateway.

        Auth: none. The token_id is a 32-char hex secret already; holding
        it implies you also held the URI. Rows expose only:
          * pubkey_hex_short (first 16 chars — enough to confirm "is this
            MY key?", not enough to recover the attacker's key)
          * source_ip
          * result + detail
          * occurred_at

        Returns JSON:
          200 {"token_id":"...","rows":[{...}, ...]}
          400 {"error":"missing token_id"}
        """
        import json as _json_aq
        token_id = path[len("/api/audit/"):].strip()
        if not token_id:
            return (
                HTTPStatus.BAD_REQUEST,
                "application/json; charset=utf-8",
                _json_aq.dumps({"error": "missing token_id"}) + "\n",
            )
        rows = self.fetch_autobind_audit(token_id)
        return (
            HTTPStatus.OK,
            "application/json; charset=utf-8",
            _json_aq.dumps({"token_id": token_id, "rows": rows}) + "\n",
        )

    def _apply_admin_pubkey(
        self,
        instance_dir: str,
        pubkey_hex: str,
        first_bind_only: bool,
    ) -> Tuple[bool, str]:
        import subprocess
        import sys

        instance_env_path = os.path.join(instance_dir, "instance.env")
        try:
            with open(instance_env_path, "r", encoding="utf-8") as fh:
                lines = fh.readlines()
        except OSError as exc:
            return (False, f"could not read instance.env: {exc}")

        # First-bind gate: if a non-empty ZTLP_ADMIN_PUBKEY_HEX is already
        # present, refuse to overwrite it from the confirm-callback path.
        # This is the trust mitigation Steve signed off on — the URI is a
        # one-shot bind credential; subsequent confirms (e.g. an attacker
        # who scraped it) must not be able to rebind to their own pubkey.
        if first_bind_only:
            current = ""
            for line in lines:
                if line.startswith("ZTLP_ADMIN_PUBKEY_HEX="):
                    current = line.split("=", 1)[1].strip()
                    break
            if current:
                # Idempotency: if the caller is binding the SAME pubkey,
                # treat as a no-op success so a CLI retry doesn't print a
                # scary warning.
                if current.lower() == pubkey_hex.lower():
                    return (True, "")
                return (False, "admin pubkey already bound (first-bind gate)")

        # Per-tenant hosted stack: update admin-devices.txt, re-render compose,
        # and recreate admin-gateway (not the legacy 'gateway' service).
        is_per_tenant = _is_per_tenant_mode() or os.path.isdir(
            os.path.join(instance_dir, "admin-gw-data")
        )
        if is_per_tenant:
            from launch_app.tenant_stack import (
                TenantPorts,
                _parse_env_file,
                render_tenant_compose,
            )

            env_map = _parse_env_file(instance_env_path)
            slug = env_map.get("ZTLP_INSTANCE_SLUG") or os.path.basename(instance_dir)
            zone = env_map.get("ZTLP_ZONE", "")
            public_ip = env_map.get("ZTLP_PUBLIC_IP") or _hosted_public_ip()
            ns_port = int(env_map.get("ZTLP_NS_PORT", "24000"))
            relay_port = int(env_map.get("ZTLP_RELAY_PORT", "24001"))
            admin_user = _admin_username_from_email(env_map.get("ZTLP_ADMIN_EMAIL", ""))
            zauth = env_map.get("ZTLP_NS_ZONE_AUTHORITY", "")
            if "=" in zauth:
                zauth = zauth.split("=", 1)[1].strip()

            admin_devices = _read_admin_devices(instance_dir)
            mapping = f"{pubkey_hex.lower()}={admin_user}"
            if mapping not in admin_devices:
                admin_devices.append(mapping)

            # Resolve and validate zone authority, then render compose BEFORE
            # persisting ZTLP_ADMIN_PUBKEY_HEX to instance.env. The renderer is
            # fail-closed: if it raises ValueError, we abort before any write.
            try:
                compose_yaml = render_tenant_compose(
                    slug=slug,
                    zone=zone,
                    public_ip=public_ip,
                    ports=TenantPorts(slug=slug, ns_port=ns_port, relay_port=relay_port),
                    zone_authority_pubkey=zauth,
                    admin_devices=admin_devices,
                )
            except ValueError as e:
                return (False, f"render_tenant_compose failed: {e}")

            # [9] render_tenant_compose emits ${VAR} placeholders that Docker
            # Compose would resolve from shell/.env/--env-file — none of which
            # this path supplies. Materialize the tenant's secrets.env values
            # into the YAML before writing, exactly like write_tenant_stack
            # does at provision time, so the rewritten compose never carries
            # blank DB_PASSWORD / header-HMAC / enrollment secrets.
            compose_yaml = _resolve_tenant_secret_placeholders(instance_dir, compose_yaml)
            with open(os.path.join(instance_dir, "docker-compose.yml"), "w", encoding="utf-8") as fh:
                fh.write(compose_yaml)

            target_service = "admin-gateway"
        else:
            target_service = "gateway"

        # NOW persist ZTLP_ADMIN_PUBKEY_HEX to instance.env AFTER render_tenant_compose succeeds.
        new_lines = []
        saw_key = False
        for line in lines:
            if line.startswith("ZTLP_ADMIN_PUBKEY_HEX="):
                new_lines.append(f"ZTLP_ADMIN_PUBKEY_HEX={pubkey_hex}\n")
                saw_key = True
            else:
                new_lines.append(line)
        if not saw_key:
            # Older instances provisioned before this key existed — append.
            if new_lines and not new_lines[-1].endswith("\n"):
                new_lines[-1] += "\n"
            new_lines.append(f"ZTLP_ADMIN_PUBKEY_HEX={pubkey_hex}\n")
        try:
            with open(instance_env_path, "w", encoding="utf-8") as fh:
                fh.writelines(new_lines)
        except OSError as exc:
            return (False, f"could not update instance.env: {exc}")

        if is_per_tenant:
            # Write admin-devices.txt only after instance.env succeeds.
            # admin_devices is guaranteed bound here because is_per_tenant was True
            # and the block above set it; the guard satisfies static analysis.
            _write_admin_devices(instance_dir, admin_devices)  # type: ignore[possibly-undefined]

        # Re-create the gateway container so the new env var / mapping is picked up.
        # --force-recreate is required: `up -d` alone is a no-op when the
        # image+config hash is unchanged and a new env_file value alone does
        # not bust that hash for already-running containers.
        #
        # [10] Pass the same release manifest (LAUNCH_RELEASES_ENV) the
        # provisioning path uses, so binding a device does not recreate the
        # gateway with the Compose-file default image tag when the tenant has
        # selected a newer release. The compose rewrite above preserves the
        # ${GATEWAY_IMAGE:-...} placeholder, so the manifest must travel with
        # the command or the tag silently reverts to the default.
        cmd = ["docker", "compose"]
        releases_env = os.environ.get("LAUNCH_RELEASES_ENV", "").strip()
        if releases_env and os.path.exists(releases_env):
            cmd.extend(["--env-file", releases_env])
        if is_per_tenant:
            cmd.extend(["up", "-d", "--no-deps", "--force-recreate", target_service])
        else:
            cmd.extend(["up", "-d", "--force-recreate", target_service])
        try:
            result = subprocess.run(
                cmd,
                cwd=instance_dir,
                capture_output=True,
                text=True,
                check=False,
                timeout=60,
                env=_compose_restricted_env(),
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return (False, f"docker recreate failed: {exc}")

        if result.returncode != 0:
            print(
                f"_apply_admin_pubkey: docker compose up failed for "
                f"{instance_dir} (rc={result.returncode}) stderr={result.stderr!r}",
                file=sys.stderr,
            )
            return (False, result.stderr.strip() or f"exit code {result.returncode}")

        return (True, "")

    def render_downloads(self, environ: dict) -> Tuple[HTTPStatus, str, str]:
        cards = []
        for asset in DOWNLOAD_ASSETS:
            badge = "Primary" if asset["primary"] else "Optional"
            cards.append(
                f"""
                <article>
                  <strong>{esc(asset['label'])}</strong>
                  <span>{esc(asset['platform'])} · {esc(badge)}</span>
                  <p>{esc(asset['description'])}</p>
                  <p class="small">{esc(asset['install'])}</p>
                  <p><a class="button" href="/downloads/{esc(asset['key'])}">Download</a></p>
                  <p class="small"><code>{esc(asset['filename'])}</code></p>
                </article>
                """
            )
        body = f"""
        <p class="eyebrow">Downloads</p>
        <h1>Download ZTLP</h1>
        <p>Start with the command-line binary bundles. They match the current public release assets and are enough for enrollment/setup testing while the full desktop installers mature.</p>
        <p class="notice">Windows prerequisite: install the Microsoft Visual C++ Redistributable x64 if <code>ztlp.exe</code> exits immediately with missing runtime DLL errors.</p>
        <div class="actions">
          <a class="button" href="/downloads/windows">Windows ZIP</a>
          <a class="button" href="/downloads/linux">Linux tar.gz</a>
          <a class="button" href="/downloads/macos-apple-silicon">Mac Apple Silicon</a>
          <a href="/downloads/manifest.json">Manifest JSON</a>
        </div>
        <section class="cards">{''.join(cards)}</section>
        <h2>Verify downloads</h2>
        <p>Release: <a href="{esc(RELEASE_PAGE_URL)}">{esc(RELEASE_TAG)}</a></p>
        <p><a href="/downloads/checksums">SHA256 checksums</a></p>
        <p class="small">Archives include <code>ztlp</code>/<code>ztlp.exe</code>, <code>ztlp-node</code>, <code>ztlp-inspect</code>, <code>ztlp-load</code>, <code>ztlp-fuzz</code>, and <code>ztlp-bench</code>. Desktop installers are present in GitHub releases, but the CLI bundles are the cleanest first path for Launch onboarding.</p>
        <p><a href="/start">Request onboarding</a></p>
        """
        return (HTTPStatus.OK, "text/html; charset=utf-8", self.page("Download ZTLP", body))

    def render_download_manifest(self, environ: dict) -> Tuple[HTTPStatus, str, str]:
        payload = {
            "release": RELEASE_TAG,
            "release_url": RELEASE_PAGE_URL,
            "checksums_url": self.download_url(CHECKSUM_ASSET),
            "downloads": [
                {
                    "key": asset["key"],
                    "label": asset["label"],
                    "platform": asset["platform"],
                    "filename": asset["filename"],
                    "url": self.download_url(asset["filename"]),
                    "launch_url": self.absolute_url(environ, f"/downloads/{asset['key']}"),
                    "description": asset["description"],
                    "install": asset["install"],
                    "primary": asset["primary"],
                }
                for asset in DOWNLOAD_ASSETS
            ],
        }
        return (HTTPStatus.OK, "application/json; charset=utf-8", json.dumps(payload, indent=2) + "\n")

    def handle_download_redirect(self, path: str) -> Tuple[HTTPStatus, str, str, list[tuple[str, str]]]:
        key = path.rsplit("/", 1)[-1]
        if key == "checksums":
            return self.redirect(self.download_url(CHECKSUM_ASSET))
        asset = ASSET_BY_KEY.get(key)
        if not asset:
            status, content_type, body = self.not_found("That ZTLP download was not found.")
            return (status, content_type, body, [])
        return self.redirect(self.download_url(asset["filename"]))

    def handle_zone_available(self, environ: dict) -> Tuple[HTTPStatus, str, str]:
        raw = self.query_param(environ, "zone")
        zone = normalize_zone(raw)
        errors = validate_zone(zone)
        if errors:
            payload = {"zone": zone, "available": False, "reason": "invalid"}
            return (HTTPStatus.OK, "application/json; charset=utf-8", json.dumps(payload) + "\n")
        with self.connect() as conn:
            # We track uniqueness by zone, not company name, because zone translates directly
            # to the DNS routing required. Company name is superficial.
            existing = conn.execute(
                "SELECT 1 FROM onboarding_requests WHERE zone = ? LIMIT 1", (zone,)
            ).fetchone()
        if existing:
            payload = {"zone": zone, "available": False, "reason": "taken_locally"}
            return (HTTPStatus.OK, "application/json; charset=utf-8", json.dumps(payload) + "\n")
        # TODO: also consult the upstream ZtlpRelay/NS lookup to detect zones
        # taken on the public ztlp.net mesh; until then "taken_upstream" is reserved
        # in the response schema for that future check.
        payload = {"zone": zone, "available": True, "reason": "ok"}
        return (HTTPStatus.OK, "application/json; charset=utf-8", json.dumps(payload) + "\n")

    def redirect(self, url: str) -> Tuple[HTTPStatus, str, str, list[tuple[str, str]]]:
        body = f"<p>Redirecting to <a href=\"{esc(url)}\">{esc(url)}</a>.</p>"
        return (HTTPStatus.FOUND, "text/html; charset=utf-8", self.page("Download redirect", body), [("Location", url)])

    def download_url(self, filename: str) -> str:
        return f"{RELEASE_BASE_URL.rstrip('/')}/{filename}"

    def _parse_forwarded_hop(self, value: str) -> str:
        """Parse one X-Forwarded-For hop into a bare IP string, or "" on failure.

        Trusted proxies are not uniform about the hop shape they emit. Plain
        nginx/HAProxy usually emit a bare IP, but load balancers that preserve
        client source ports emit ``IP:port`` (and some emit bracketed IPv6
        ``[IP]:port``). Accept those forms before checking whether the hop is a
        trusted proxy. Returns "" when the hop cannot be parsed into an IP — the
        caller must then STOP traversal rather than crossing a malformed hop.
        """
        if not value:
            return ""
        hop = value.strip()
        if not hop:
            return ""
        import ipaddress
        # Bracketed IPv6 with optional port: [2001:db8::1]:443 or [2001:db8::1]
        if hop.startswith("["):
            end = hop.find("]")
            if end != -1:
                try:
                    return str(ipaddress.ip_address(hop[1:end]))
                except ValueError:
                    return ""
        # Bare IPv4/IPv6, or IPv4:port. Try the literal first (a bare IPv6 has
        # many colons, so an rsplit would corrupt it), then the port form.
        candidates = [hop]
        if hop.count(":") == 1:
            candidates.append(hop.rsplit(":", 1)[0])
        for candidate in candidates:
            try:
                return str(ipaddress.ip_address(candidate.strip()))
            except ValueError:
                continue
        return ""

    def client_ip(self, environ: dict) -> str:
        """Resolve the client IP, preferring X-Forwarded-For when behind a trusted reverse proxy.

        SEC-225 fix: Only trust HTTP_X_FORWARDED_FOR when REMOTE_ADDR is from
        a trusted proxy. Without this check, an attacker can spoof X-Forwarded-For
        to bypass onboarding IP quotas or pollute audit logs with forged IPs.

        SEC-225 review (P1): Walk X-Forwarded-For from right to left, skipping
        only trusted proxies, to find the first untrusted client address. This
        prevents attackers from forging the first XFF value to bypass quotas.

        Hops may carry an ``IP:port`` (or bracketed ``[IP]:port``) shape emitted
        by proxies that preserve the client source port; those are normalized to
        the bare IP before the trust check. A hop that still cannot be parsed is
        a HARD STOP — traversal halts and falls back to REMOTE_ADDR rather than
        continuing to an earlier, attacker-influenceable entry. REMOTE_ADDR is
        the conservative fallback: affected clients share the proxy's quota
        bucket instead of a spoofable per-request key.

        Production runs behind a reverse proxy that sets HTTP_X_FORWARDED_FOR.
        The rightmost untrusted value in the list is the original client. Fall
        back to REMOTE_ADDR for direct connections or untrusted peers, then to
        'unknown'.
        """
        remote_addr = environ.get("REMOTE_ADDR", "").strip()
        is_trusted = self._is_trusted_proxy(remote_addr)
        
        if is_trusted:
            # Peer is a trusted proxy — walk XFF from right to left, skipping
            # trusted proxies, to find the first untrusted client address.
            xff = environ.get("HTTP_X_FORWARDED_FOR", "")
            if xff:
                # Split into individual hops and walk from right to left.
                raw_hops = [addr.strip() for addr in xff.split(",")]
                
                # Walk backwards through the chain
                for raw_hop in reversed(raw_hops):
                    if not raw_hop:
                        # Empty hop (e.g. trailing comma) carries no claim; skip.
                        continue
                    
                    # Normalize the hop (strip a proxy's optional port suffix)
                    # BEFORE the trust check so a trusted LB's ``IP:port`` form
                    # is not misread as an untrusted hop.
                    addr = self._parse_forwarded_hop(raw_hop)
                    
                    # A hop we could not parse is a hard stop: returning an
                    # earlier entry would honor an attacker-controlled value.
                    # Fall through to REMOTE_ADDR instead.
                    if not addr:
                        break
                    
                    # Check if this address is a trusted proxy
                    if self._is_trusted_proxy(addr):
                        # Trusted proxy in the chain — keep walking leftward.
                        continue
                    
                    # This is the first untrusted address — it's the real client.
                    # _parse_forwarded_hop already guarantees a bare IP here (or
                    # we would have broken out above), so it is safe to return.
                    return addr
                    
                # All addresses in XFF were trusted proxies — fall through to
                # REMOTE_ADDR (no untrusted client to attribute the request to).
        
        # Peer is NOT trusted, or no XFF header — use direct connection address.
        return remote_addr or "unknown"

    def record_rate_attempt(self, scope: str, key: str, occurred_at: dt.datetime) -> None:
        with self.connect() as conn:
            conn.execute(
                "INSERT INTO rate_limit_attempts (scope, key, occurred_at) VALUES (?, ?, ?)",
                (scope, key, occurred_at.isoformat()),
            )

    def rate_limit_exceeded(
        self,
        scope: str,
        key: str,
        now_dt: dt.datetime,
        limit: int,
        window: dt.timedelta = dt.timedelta(hours=1),
    ) -> bool:
        """Check whether ``(scope, key)`` has exceeded ``limit`` attempts in ``window``.

        The original signature was a fixed 1-hour window for onboarding
        anti-abuse. v0.30.13 generalises it so the confirm-callback
        endpoint can apply a tighter per-minute window without
        duplicating the SQL.
        """
        if limit <= 0:
            return False
        window_start = (now_dt - window).isoformat()
        with self.connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) FROM rate_limit_attempts WHERE scope = ? AND key = ? AND occurred_at >= ?",
                (scope, key, window_start),
            ).fetchone()
        count = row[0] if row else 0
        return count > limit

    # v0.30.13: audit log helpers for the autobind flow (issue #55).
    # Every call into _apply_admin_pubkey records a row here regardless of
    # outcome — that's the visibility tool that lets a legit admin detect
    # an attacker who tried to win the URI-race. Read back by tenant via
    # GET /api/audit/<token_id>.
    def record_autobind_audit(
        self,
        token_id: str,
        pubkey_hex: str,
        source_ip: str,
        result: str,
        detail: str,
        occurred_at: dt.datetime,
    ) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO autobind_audit
                  (token_id, pubkey_hex_short, source_ip, result, detail, occurred_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    token_id,
                    (pubkey_hex or "")[:16],
                    source_ip or "unknown",
                    result,
                    detail or "",
                    occurred_at.isoformat(),
                ),
            )

    def fetch_autobind_audit(self, token_id: str, limit: int = 50) -> list[dict]:
        """Return the most-recent ``limit`` audit rows for ``token_id``."""
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT id, pubkey_hex_short, source_ip, result, detail, occurred_at
                FROM autobind_audit
                WHERE token_id = ?
                ORDER BY occurred_at DESC
                LIMIT ?
                """,
                (token_id, int(limit)),
            ).fetchall()
        return [
            {
                "id": r["id"],
                "pubkey_hex_short": r["pubkey_hex_short"],
                "source_ip": r["source_ip"],
                "result": r["result"],
                "detail": r["detail"],
                "occurred_at": r["occurred_at"],
            }
            for r in rows
        ]

    def rate_limited_response(self, scope: str) -> Tuple[HTTPStatus, str, str]:
        body = f"""
        <p class=\"eyebrow\">Slow down</p>
        <h1>Rate limit reached</h1>
        <p>Too many onboarding attempts in the last hour for this {esc(scope)}. Please wait a bit and try again — this protects ztlp.net from abuse.</p>
        <p><a href=\"/\">Back to home</a></p>
        """
        return (HTTPStatus.TOO_MANY_REQUESTS, "text/html; charset=utf-8", self.page("Rate limit reached", body))

    def issue_pow_challenge(self) -> Dict[str, str]:
        challenge = secrets.token_hex(16)  # 16 bytes = 32 hex chars
        difficulty = self.pow_difficulty_bits
        issued_at = int(self.now().timestamp())
        signature = self.sign_pow(challenge, difficulty, issued_at)
        # Noscript math captcha — small 1..9 + 1..9 problem, signed identically.
        a = secrets.randbelow(9) + 1
        b = secrets.randbelow(9) + 1
        math_question = f"{a}+{b}"
        math_signature = self.sign_pow(math_question, 0, issued_at)
        return {
            "pow_challenge": challenge,
            "pow_difficulty": str(difficulty),
            "pow_issued_at": str(issued_at),
            "pow_signature": signature,
            "math_question": math_question,
            "math_signature": math_signature,
            "math_expected": str(a + b),
        }

    def sign_pow(self, challenge: str, difficulty: int, issued_at: int) -> str:
        msg = f"{challenge}|{int(difficulty)}|{int(issued_at)}".encode("ascii")
        return hmac.new(self.token_secret, msg, hashlib.sha256).hexdigest()

    def verify_pow(self, form: Dict[str, list[str]]) -> Optional[str]:
        """Verify proof-of-work fields from a POST form.

        Accepts either the JS PoW (challenge/nonce) or the noscript math captcha
        (math_question/math_signature/math_answer). Returns None on success, or
        a string describing the failure reason for re-rendering with an error.
        """
        # Noscript math captcha fallback path
        math_question = form.get("math_question", [""])[0]
        math_answer = form.get("math_answer", [""])[0]
        math_signature = form.get("math_signature", [""])[0]
        math_issued_at = form.get("pow_issued_at", [""])[0]
        if math_question and math_answer and math_signature:
            try:
                issued_at = int(math_issued_at)
            except ValueError:
                return "Browser verification failed: malformed math captcha."
            expected_sig = self.sign_pow(math_question, 0, issued_at)
            if not hmac.compare_digest(expected_sig, math_signature):
                return "Browser verification failed: math captcha signature mismatch."
            now_unix = int(self.now().timestamp())
            if (now_unix - issued_at) > self.pow_ttl_seconds:
                return "Browser verification expired: please reload and try again."
            try:
                a_str, b_str = math_question.split("+", 1)
                expected = int(a_str) + int(b_str)
            except (ValueError, TypeError):
                return "Browser verification failed: malformed math captcha."
            try:
                if int(math_answer.strip()) != expected:
                    return "Browser verification failed: incorrect math captcha answer."
            except ValueError:
                return "Browser verification failed: math captcha answer must be a number."
            return None

        # JS proof-of-work path
        try:
            challenge = form.get("pow_challenge", [""])[0]
            difficulty_raw = form.get("pow_difficulty", [""])[0]
            issued_at_raw = form.get("pow_issued_at", [""])[0]
            signature = form.get("pow_signature", [""])[0]
            nonce = form.get("pow_nonce", [""])[0]
        except Exception:
            return "Browser verification failed: missing PoW fields."
        if not (challenge and difficulty_raw and issued_at_raw and signature and nonce):
            return "Browser verification failed: missing PoW fields."
        try:
            difficulty = int(difficulty_raw)
            issued_at = int(issued_at_raw)
        except ValueError:
            return "Browser verification failed: malformed PoW fields."
        # length check on challenge: 16 bytes hex = 32 chars
        if len(challenge) != 32:
            return "Browser verification failed: invalid challenge."
        try:
            challenge_bytes = bytes.fromhex(challenge)
        except ValueError:
            return "Browser verification failed: invalid challenge."
        expected_sig = self.sign_pow(challenge, difficulty, issued_at)
        if not hmac.compare_digest(expected_sig, signature):
            return "Browser verification failed: signature mismatch."
        now_unix = int(self.now().timestamp())
        if issued_at > now_unix + 60:
            return "Browser verification failed: future timestamp."
        if (now_unix - issued_at) > self.pow_ttl_seconds:
            return "Browser verification expired: please reload and try again."
        if difficulty < 1 or difficulty > 32:
            return "Browser verification failed: invalid difficulty."
        digest = hashlib.sha256(challenge_bytes + nonce.encode("ascii")).digest()
        if not has_leading_zero_bits(digest, difficulty):
            return "Browser verification failed: nonce does not satisfy the difficulty target."
        return None

    def read_form(self, environ: dict) -> Dict[str, list[str]]:
        try:
            length = int(environ.get("CONTENT_LENGTH") or "0")
        except ValueError as exc:
            raise ValueError("Invalid content length.") from exc
        # SEC-119 (CWE-400): reject negative content lengths BEFORE reading.
        # A negative length makes wsgi.input.read(-1) block until EOF; on the
        # shipped single-worker synchronous server an unauthenticated
        # incomplete request could occupy the only worker indefinitely.
        if length < 0:
            raise ValueError("Invalid content length.")
        if length > MAX_FORM_BYTES:
            raise RequestTooLarge("The request body is too large.")
        # SEC-119 review (P1): a declared POSITIVE Content-Length whose body
        # never fully arrives also stalls the single worker: read(length)
        # blocks until the client sends everything or closes. Bound the read
        # with a socket deadline so an incomplete request times out instead
        # of hanging the server (and /health) forever.
        stream = environ["wsgi.input"]
        if length > 0:
            raw = self._read_body_with_deadline(stream, length)
        else:
            raw = b""
        return parse_qs(raw.decode("utf-8"), keep_blank_values=True)

    @staticmethod
    def _read_body_with_deadline(stream, length: int) -> bytes:
        """Read exactly ``length`` bytes from a WSGI input stream under a deadline.

        The shipped wsgiref server exposes the raw socket via the underlying
        ``makefile``; when available we set a socket timeout so a stalled
        body raises ``socket.timeout`` instead of blocking forever. Streams
        without an accessible socket fall back to a bounded chunked read that
        gives up after ``REQUEST_BODY_TIMEOUT_SECONDS`` total wait.
        """
        import socket
        import time

        deadline = time.monotonic() + REQUEST_BODY_TIMEOUT_SECONDS

        # Fast path: the whole body is already buffered (tests, BytesIO).
        try:
            available = stream.peek(1) if hasattr(stream, "peek") else b""
        except (OSError, ValueError):
            available = b""
        if available:
            # peek() returns at most a chunk; still need the full read, but a
            # socket timeout can be applied below.
            pass

        # Set a socket-level timeout when we can reach the underlying socket.
        sock = None
        for attr in ("_sock", "_socket", "raw", "_buffer"):
            candidate = getattr(stream, attr, None)
            if candidate is None:
                continue
            inner = getattr(candidate, "_sock", None) or candidate
            if isinstance(inner, socket.socket):
                sock = inner
                break
        if sock is not None:
            try:
                sock.settimeout(REQUEST_BODY_TIMEOUT_SECONDS)
            except (OSError, ValueError):
                sock = None

        chunks = []
        received = 0
        try:
            while received < length:
                now = time.monotonic()
                if now >= deadline:
                    raise TimeoutError("Request body read timed out.")
                # Re-arm the socket timeout to the remaining deadline before
                # each read so a slow client cannot exceed the total budget:
                # the previous timeout was set once before the loop, but each
                # individual read can legitimately take up to that long, so
                # the total could be N * timeout for N chunks.
                remaining = deadline - now
                if sock is not None:
                    try:
                        sock.settimeout(max(remaining, 0.001))
                    except (OSError, ValueError):
                        pass
                try:
                    # Prefer read1() over read(): read1 returns after a single
                    # underlying recv, so the socket timeout actually bounds
                    # the wait. A buffered read() can loop over many receives
                    # internally, letting a client drip one byte every few
                    # seconds hold the call far past the deadline (SEC-119
                    # review / CodeRabbit: slow-loris on single-threaded server).
                    if hasattr(stream, "read1"):
                        chunk = stream.read1(min(length - received, 65536))
                    else:
                        chunk = stream.read(min(length - received, 65536))
                except socket.timeout:
                    raise TimeoutError("Request body read timed out.")
                if not chunk:
                    # EOF before the declared length — client stalled/closed.
                    break
                chunks.append(chunk)
                received += len(chunk)
        finally:
            if sock is not None:
                try:
                    sock.settimeout(None)
                except (OSError, ValueError):
                    pass
        if received < length:
            raise TimeoutError(
                f"Incomplete request body: got {received} of {length} bytes."
            )
        return b"".join(chunks)

    def query_param(self, environ: dict, name: str) -> str:
        return parse_qs(environ.get("QUERY_STRING", ""), keep_blank_values=True).get(name, [""])[0]

    def token_digest(self, token: str) -> str:
        return hmac.new(self.token_secret, token.encode("utf-8"), hashlib.sha256).hexdigest()

    def _slug_for_row(self, row: sqlite3.Row) -> str:
        """Derive the deterministic instance slug from a request row.

        Same algorithm as _provision_zone_dockers — extracted into a helper so
        post-claim endpoints (e.g. POST /api/admin-pubkey) can locate the
        instance directory without re-implementing the rules.

        [6] The result must satisfy ``allocate_tenant_ports``'s slug contract
        (``[a-z0-9][a-z0-9-]{0,62}``): lowercase ASCII, 1-63 chars, no leading
        or trailing hyphen, no doubled hyphens. Org names up to 200 chars and
        non-ASCII names (``isalnum()`` is True for e.g. 'é', which the
        allocator would reject) used to produce over-long or invalid slugs.
        Truncate on ASCII alphanumerics only, keep the slug deterministic for
        a given name, and append a short stable hash suffix when truncation
        collapses distinct names onto the same prefix.

        SEC-18 (CWE-863): collision-aware disambiguation. The org name alone
        is NOT a safe authority for selecting a tenant's instance directory:
        two distinct onboarding rows whose names normalize to the same slug
        (e.g. "Acme Corp" and "Acme-Corp") used to share one directory, so
        the second caller could overwrite the first tenant's keys/stack.
        The slug stays stable for the first owner of a base slug; a later row
        whose base slug is already bound to a DIFFERENT onboarding request is
        disambiguated with a short deterministic suffix derived from the row's
        (unique) zone. Ownership is recorded in the immutable
        ``tenant_ownership`` table (see _claim_slug_ownership).
        """
        org_name = row["organization_name"] or ""
        zone = (row["zone"] or "").strip()
        # [6] Keep only ASCII alphanumerics; every other character (including
        # non-ASCII letters that pass Python's isalnum()) becomes a hyphen.
        ascii_raw = "".join(
            c if ("a" <= c <= "z" or "0" <= c <= "9") else "-"
            for c in org_name.lower()
        )
        while "--" in ascii_raw:
            ascii_raw = ascii_raw.replace("--", "-")
        base = ascii_raw.strip("-")
        # Hard cap: the allocator accepts at most 63 chars total. Reserve 7
        # chars ("-<6hex>") for the disambiguation suffix when we truncate.
        # Preserve existing valid slugs <= 63 chars (e.g., 57 chars).
        if len(base) > 63:
            max_base = 56
            digest = hashlib.sha256(base.encode("utf-8")).hexdigest()[:6]
            base = base[:max_base].rstrip("-")
            if not base:
                base = "tenant"
            base = f"{base}-{digest}"
        if not base:
            return ""

        # SEC-18: collision-aware disambiguation. Keep the plain org slug for
        # the first owner of a base slug (stable for existing tenants); when
        # the base slug is already bound to a DIFFERENT onboarding request,
        # append a deterministic short suffix derived from this row's zone so
        # the two tenants get distinct instance directories instead of sharing
        # (and potentially overwriting each other's) keys/stack.
        #
        # SEC-18 CRITICAL [1] (third-request collision): check ownership of
        # the FINAL suffixed slug too. If the zone-suffixed slug is ALREADY
        # owned by a different onboarding row (e.g. a third request repeating
        # org+zone would otherwise re-derive the SAME suffixed slug), extend
        # the suffix with an onboarding-id-derived component until the final
        # slug is free — so every onboarding row gets a stable, distinct slug
        # and can NEVER collide onto another tenant's directory.
        row_id = row["id"] if "id" in row.keys() else None
        if row_id is not None:
            def _slug_owner(slug: str) -> Optional[int]:
                try:
                    with self.connect() as conn:
                        owner_row = conn.execute(
                            "SELECT onboarding_id FROM tenant_ownership WHERE slug = ?",
                            (slug,),
                        ).fetchone()
                except sqlite3.Error:
                    # DB unavailable — fall through with the plain slug rather
                    # than failing provisioning entirely.
                    return None
                return None if owner_row is None else int(owner_row[0])

            def _fit_base(prefix: str, suffix: str) -> str:
                # Reserve "-<6hex>" components for disambiguation suffixes within the 63-char DNS label cap.
                max_len = 63
                budget = max(1, max_len - len(suffix) - 1)
                trimmed = prefix[:budget].rstrip("-")
                return trimmed or "tenant"[:budget]

            # Iteration 1: base slug vs. its owner. When taken by another row,
            # derive a stable zone-based suffix (unique per onboarding request
            # in practice) — or a row-id-derived suffix when the zone is empty.
            owner_id = _slug_owner(base)
            if owner_id is not None and owner_id != int(row_id):
                seed = zone if zone else f"row-{row_id}"
                suffix = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:6]
                base = f"{_fit_base(base, suffix)}-{suffix}"
                # Iteration 2+: the suffixed slug itself may be owned by a
                # DIFFERENT onboarding row (a third request repeating this
                # org+zone would deterministically re-derive the same suffix).
                # Extend with an onboarding-id-derived component until the
                # final slug is unclaimed or owned by THIS row. The id-derived
                # component is unique per row, so this loop terminates on the
                # first unclaimed slug and retries by the same row stay stable.
                seen: set = {base}
                while True:
                    owner_id = _slug_owner(base)
                    if owner_id is None or owner_id == int(row_id):
                        break
                    suffix = hashlib.sha256(
                        f"{zone}|row-{row_id}".encode("utf-8")
                    ).hexdigest()[:6]
                    base = f"{_fit_base(base, suffix)}-{suffix}"
                    if base in seen:
                        # Should be unreachable (the id-derived suffix is
                        # unique per row); fail closed rather than reuse a
                        # slug owned by another row.
                        break
                    seen.add(base)
        return base

    def _claim_slug_ownership(self, slug: str, row_id: int) -> bool:
        """SEC-18 (CWE-863): bind a tenant slug to its owning onboarding row.

        Records the immutable slug -> onboarding_requests.id ownership in the
        ``tenant_ownership`` table. INSERT OR IGNORE means the FIRST caller to
        claim a slug owns it; a later row whose derived slug differs (because
        _slug_for_row disambiguated the collision) claims its own
        disambiguated slug instead. Returns True when this row owns ``slug``
        (either it just claimed it, or it already owned it).

        This is the durable ownership binding the SEC-18 recommendation asks
        for: instance directories, keys, and stack resources are selected from
        an immutable tenant identifier rather than a user-controlled display
        name that any later caller could re-supply.

        SEC-18 CRITICAL [2] (unowned on-disk tenant dirs): ``ensure_schema``
        creates ``tenant_ownership`` without backfilling rows for tenants
        provisioned before the table existed. For such a legacy slug this
        method used to INSERT a fresh ownership row and return True, and
        provisioning would then reuse the pre-existing instance directory
        (``os.makedirs(..., exist_ok=True)``) and rewrite its ``instance.env``
        — handing the legacy tenant's directory (and its admin binding) to
        whoever holds a claim token for a colliding org name. Fail closed:
        when ``instances/<slug>`` already exists on disk and no ownership row
        exists for it, refuse to claim (return False, insert NOTHING). The
        check runs BEFORE the INSERT so no row is ever committed for a slug
        whose directory we did not create. Legacy directories stay unclaimed
        until an operator runs an explicit backfill that records the true
        owner of each legacy directory — automatic matching is unsafe because
        ``instance.env`` stores the zone/admin email but
        ``onboarding_requests.zone`` is not unique, so a guess can select the
        wrong row.
        """
        if not slug:
            return False
        now_iso = self.now().replace(microsecond=0).isoformat()
        try:
            with self.connect() as conn:
                # SEC-18 CRITICAL [2]: check the directory BEFORE the INSERT.
                # An existing on-disk instance dir with no ownership row is a
                # pre-existing/migrated (legacy) tenant. Claiming it would let
                # a new onboarding row overwrite that tenant's instance.env and
                # admin binding, so refuse without inserting a row.
                existing_owner = conn.execute(
                    "SELECT onboarding_id FROM tenant_ownership WHERE slug = ?",
                    (slug,),
                ).fetchone()
                if existing_owner is None and os.path.isdir(self._instance_dir_for_slug(slug)):
                    return False
                cur = conn.execute(
                    "INSERT OR IGNORE INTO tenant_ownership (slug, onboarding_id, created_at) "
                    "VALUES (?, ?, ?)",
                    (slug, int(row_id), now_iso),
                )
                conn.commit()
                if cur.rowcount > 0:
                    return True
                # Slug already exists — verify it belongs to THIS row.
                owner = conn.execute(
                    "SELECT onboarding_id FROM tenant_ownership WHERE slug = ?",
                    (slug,),
                ).fetchone()
                return owner is not None and int(owner[0]) == int(row_id)
        except sqlite3.Error:
            # Fail closed: without a usable ownership table we cannot prove
            # this row owns the slug, so provisioning must not proceed.
            return False

    def _slug_owner_id(self, slug: str) -> Optional[int]:
        """Return the onboarding row id that owns ``slug``, or None.

        None means "no ownership row" — which covers both a never-claimed
        slug AND a legacy tenant directory predating the ownership table.
        Callers must treat None as NOT owned (fail closed).
        """
        if not slug:
            return None
        try:
            with self.connect() as conn:
                owner_row = conn.execute(
                    "SELECT onboarding_id FROM tenant_ownership WHERE slug = ?",
                    (slug,),
                ).fetchone()
        except sqlite3.Error:
            return None
        return None if owner_row is None else int(owner_row[0])

    def _instance_dir_for_slug(self, slug: str) -> str:
        instance_root = os.environ.get(
            "LAUNCH_INSTANCE_ROOT",
            os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data", "instances")),
        )
        return os.path.join(instance_root, slug)

    def find_by_token(self, token: str) -> Optional[sqlite3.Row]:
        digest = self.token_digest(token)
        with self.connect() as conn:
            return conn.execute("SELECT * FROM onboarding_requests WHERE claim_token_digest = ?", (digest,)).fetchone()

    def absolute_url(self, environ: dict, path: str) -> str:
        # Honour reverse-proxy forwarded headers (ngrok / load balancers etc.).
        # Both may be comma-separated; take the first entry, stripped.
        def _first(header_value: Optional[str]) -> Optional[str]:
            if not header_value:
                return None
            first = header_value.split(",")[0].strip()
            return first or None

        forwarded_host = _first(environ.get("HTTP_X_FORWARDED_HOST"))
        host = forwarded_host or environ.get("HTTP_HOST")
        if not host:
            server_name = environ.get("SERVER_NAME")
            server_port = environ.get("SERVER_PORT")
            if server_name and server_port in ("80", "443", None, ""):
                host = server_name
            elif server_name and server_port:
                host = f"{server_name}:{server_port}"
            else:
                host = self.public_host
        forwarded_proto = _first(environ.get("HTTP_X_FORWARDED_PROTO"))
        scheme = forwarded_proto or environ.get("wsgi.url_scheme", "http")
        return f"{scheme}://{host}{path}"

    def invalid_token(self, message: str = "That claim token was not found.") -> Tuple[HTTPStatus, str, str]:
        return (HTTPStatus.NOT_FOUND, "text/html; charset=utf-8", self.page("Claim token not found", f"<p>{esc(message)}</p><p><a href='/start'>Start a new request</a></p>"))

    def not_found(self, message: str) -> Tuple[HTTPStatus, str, str]:
        return (HTTPStatus.NOT_FOUND, "text/html; charset=utf-8", self.page("Not found", f"<p>{esc(message)}</p>"))

    def page(self, title: str, body: str) -> str:
        return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{esc(title)} — ZTLP Launch</title>
  <style>
    :root {{ color-scheme: dark; font-family: Inter, system-ui, -apple-system, Segoe UI, sans-serif; }}
    body {{ margin: 0; min-height: 100vh; background: radial-gradient(circle at top left, #2142ff33, transparent 34%), #080b14; color: #eef3ff; }}
    main {{ width: min(920px, calc(100vw - 48px)); margin: 48px auto; padding: 42px; border: 1px solid #24314d; border-radius: 28px; background: #101827cc; box-shadow: 0 24px 80px #0008; }}
    a {{ color: #8be9ff; }}
    .button, button {{ display: inline-block; border: 0; border-radius: 999px; padding: 12px 18px; background: #73e6ff; color: #07111d; font-weight: 800; text-decoration: none; cursor: pointer; }}
    .actions {{ display: flex; gap: 16px; align-items: center; margin: 24px 0; }}
    .eyebrow {{ color: #73e6ff; text-transform: uppercase; letter-spacing: .18em; font-size: 12px; font-weight: 700; }}
    h1 {{ font-size: clamp(38px, 7vw, 72px); line-height: .94; margin: 14px 0; }}
    p, li, dd, label {{ color: #bdc9e7; font-size: 18px; line-height: 1.55; }}
    form {{ display: grid; gap: 16px; margin-top: 26px; }}
    label {{ display: grid; gap: 8px; }}
    input {{ width: min(620px, 100%); box-sizing: border-box; border: 1px solid #2a3a5d; border-radius: 12px; padding: 12px 14px; background: #080b14; color: #fff; font: inherit; }}
    dl {{ display: grid; grid-template-columns: minmax(130px, max-content) 1fr; gap: 10px 18px; padding: 20px; border: 1px solid #2a3a5d; border-radius: 16px; background: #0d1424; }}
    dt {{ color: #73e6ff; font-weight: 700; }}
    dd {{ margin: 0; }}
    code {{ color: #fff; background: #080b14; padding: 3px 6px; border-radius: 6px; }}
    .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 16px; margin-top: 34px; }}
    article {{ padding: 20px; border-radius: 18px; background: #172238; border: 1px solid #2a3a5d; }}
    article strong {{ display: block; color: #fff; margin-bottom: 8px; }}
    article span {{ color: #9fb0d5; }}
    .error {{ border: 1px solid #ff9b9b; background: #35191f; border-radius: 16px; padding: 16px; }}
    .notice {{ border: 1px solid #73e6ff; border-radius: 16px; padding: 14px; background: #0d2530; }}
    .small {{ font-size: 14px; color: #93a4c9; }}
    h2 {{ margin-top: 32px; }}
  </style>
</head>
<body><main>{body}</main></body>
</html>
"""


def esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def clean(value: str) -> str:
    return " ".join((value or "").strip().split())


def _escape_compose_dollars(value: str) -> str:
    """SEC-115 (CWE-74): escape dollar signs for Docker Compose interpolation.

    Docker Compose performs variable substitution on ``$VAR`` and ``${VAR}``
    expressions found in the compose file. If a user-supplied value (admin
    name, org name) contains ``$LAUNCH_TOKEN_SECRET`` or ``${SECRET_KEY}``,
    Compose substitutes the launcher's environment value, and the tenant
    receives it. Doubling every ``$`` makes Compose treat the value as
    literal text: ``Alice$Bob`` → ``Alice$$Bob`` renders as ``Alice$Bob``.
    """
    return value.replace("$", "$$")


def _quote_dotenv_literal(value: str) -> str:
    """SEC-115 review: render a user-supplied value as a literal dotenv value.

    Docker Compose env_file parsing honors two quoting modes:

    * **Double quotes** (``"..."``): the content is processed for Compose
      variable interpolation (``$VAR`` / ``${VAR}``) and backslash escape
      sequences.  Doubling ``$`` to ``$$`` produces a literal ``$``.
      Backslash-escaped characters (``\\"``, ``\\\\``) are recognised.

    * **Single quotes** (``'...'``): the content is taken completely
      literally — no interpolation, no escape processing.  However
      compose-go v2.0+ does **not** support doubled apostrophes (``''``)
      inside single-quoted strings; an embedded ``'`` terminates the value
      and the rest becomes a parse error (CodeRabbit PR #198 review).

    Because user-supplied values (org names like ``O'Brien``) may contain
    apostrophes, we use double quotes and escape the three characters that
    have special meaning inside them: ``\\`` → ``\\\\``, ``"`` → ``\\"``,
    ``$`` → ``$$`` (Compose interpolation escape).  This is round-trip safe
    for all printable characters and matches what compose-go parses back.

    Example: ``O'Brien`` → ``"O'Brien"`` (no escaping needed).
    Example: ``Alice$Bob`` → ``"Alice$$Bob"`` (renders as ``Alice$Bob``).
    """
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("$", "$$")
    return f'"' + escaped + '"'

def _compose_restricted_env() -> Dict[str, str]:
    """SEC-115 review: explicit, restricted environment for docker compose.

    The compose subprocess must NOT inherit the launcher's full environment.
    A tenant name containing ``${LAUNCH_TOKEN_SECRET}`` or ``${SMTP_PASSWORD}``
    would interpolate the launcher's private value into the tenant's container
    if Compose sees those vars in its own environment. Instead of relying on
    escaping alone, pass Compose an explicit minimal env that excludes every
    launcher secret and credential.

    Docker Compose itself needs only a handful of vars to run (PATH, HOME,
    DOCKER_* context, etc.); everything else is tenant-safe or comes from
    the per-instance env_file / secrets.env files it reads from disk.
    """
    # Allowlist: only pass through vars Compose itself needs.
    allowed_prefixes = (
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "SHELL",
        "TMPDIR",
        "LANG",
        "LC_",
        "TERM",
        "DOCKER_",
        "COMPOSE_",
        "XDG_",
    )
    restricted: Dict[str, str] = {}
    for key, val in os.environ.items():
        if any(key.startswith(prefix) for prefix in allowed_prefixes):
            restricted[key] = val
    return restricted


def normalize_zone(value: str) -> str:
    return clean(value).lower().strip(".")


EMAIL_SHAPE_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")


def validate_email(value: str) -> Optional[str]:
    """SEC-116 (CWE-88): strict admin-email validation.

    The email flows into the generated docker-compose gateway command via
    ``--admin-pubkey-email HEX=$$ZTLP_ADMIN_EMAIL``. Internal spaces or
    shell metacharacters would split the mapping into separate listener
    arguments at the container shell boundary, letting a tenant creator add
    forwarding destinations outside their allocated Bootstrap backend.
    Require a conservative single-token shape: no whitespace, no shell
    metacharacters, no quotes, no control characters, no ``$`` (which would
    also be a Compose interpolation vector).
    """
    if not value:
        return "A valid admin email is required."
    if len(value) > 320:
        return "Admin email is too long (must be 320 characters or fewer)."
    if not EMAIL_SHAPE_RE.match(value):
        return (
            "Admin email must be a simple address (letters, digits, and . _ % + - only) "
            "with no spaces or special characters."
        )
    return None


def validate_start(values: dict) -> list[str]:
    errors = []
    if not values["organization_name"]:
        errors.append("Organization name is required.")
    if not values["admin_name"]:
        errors.append("Admin name is required.")
    email_error = validate_email(values["admin_email"])
    if email_error:
        errors.append(email_error)
    zone = values["zone"]
    zone_errors = validate_zone(zone)
    if zone_errors:
        # Surface a friendly summary; keep the detail for logging via the list.
        errors.append("Zone must be a valid DNS name (RFC 1035): " + zone_errors[0])
    return errors


def _is_per_tenant_mode() -> bool:
    return os.environ.get("LAUNCH_HOSTED_MODE", "").strip().lower() == "per_tenant"


def _hosted_public_ip() -> str:
    explicit = os.environ.get("LAUNCH_PUBLIC_IP", "").strip()
    if explicit:
        return explicit
    return LAUNCH_NS_SERVER.split(":")[0]


def _udp_pool_bounds() -> Tuple[int, int]:
    start = int(os.environ.get("LAUNCH_UDP_POOL_START", "24000"))
    end = int(os.environ.get("LAUNCH_UDP_POOL_END", "24999"))
    return (start, end)


def _admin_username_from_email(email: str) -> str:
    local = (email or "").split("@", 1)[0].strip().lower()
    cleaned = re.sub(r"[^a-z0-9._-]", "", local)
    return cleaned or "admin"


def _read_admin_devices(instance_dir: str) -> list[str]:
    path = os.path.join(instance_dir, "admin-devices.txt")
    if not os.path.exists(path):
        return []
    with open(path, "r", encoding="utf-8") as fh:
        return [line.strip() for line in fh if line.strip() and not line.strip().startswith("#")]


def _write_admin_devices(instance_dir: str, devices: list[str]) -> None:
    path = os.path.join(instance_dir, "admin-devices.txt")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(devices) + ("\n" if devices else ""))


def _resolve_tenant_secret_placeholders(instance_dir: str, compose_yaml: str) -> str:
    """Substitute ``${VAR}`` placeholders in rendered tenant Compose YAML.

    ``render_tenant_compose`` emits ``${ADMIN_GATEWAY_HEADER_SECRET}``,
    ``${DB_PASSWORD}``-style placeholders that only Docker Compose resolves
    from the shell, a project ``.env``, or ``--env-file``. Launch passes none
    of those, so without this substitution the written compose file carries
    empty strings and a recreate starts e.g. admin-gateway with an empty
    ``--header-hmac-secret`` while admin-web keeps its original secret.

    This is the secret-materialization step: read the instance's
    ``secrets.env`` (the same file ``write_tenant_stack`` materializes into
    the initial compose) and inline every ``${VAR}`` occurrence. Placeholders
    with no matching key are left untouched rather than silently blanked.
    """
    from launch_app.tenant_stack import _parse_env_file

    secrets_map = _parse_env_file(os.path.join(instance_dir, "secrets.env"))
    if not secrets_map:
        return compose_yaml

    def _replace(match: "re.Match[str]") -> str:
        var_name = match.group(1)
        if var_name in secrets_map:
            return secrets_map[var_name]
        return match.group(0)

    return re.sub(r"\$\{(\w+)\}", _replace, compose_yaml)


def generate_enrollment_token_uri(
    *,
    zone: str,
    ns_server: str,
    expires_at: dt.datetime,
    secret_hex: str,
    enrollment_secret_hex: str = "",
    relay_addr: str = "",
    relay_secret: str = "",
    gateway_addr: str = "",
    callback_url: str = "",
) -> str:
    """Generate a ztlp://enroll/ URI in the canonical query-param format.

    The canonical URI shape is:
      ztlp://enroll/?zone=<zone>&ns=<host:port>&token=<hex>&expires=<unix>
                    [&relay=<addr>][&gateway=<addr>][&callback=<url>]
                    [&nonce=<32hex>&mac=<64hex>]

    The trailing ``nonce`` + ``mac`` are present iff the environment variable
    ``ZTLP_ENROLLMENT_SECRET`` is set to a 64-hex-char value (32 bytes).
    When present, the MAC is HMAC-BLAKE2s over the canonical *binary*
    serialization of the token (matching ``serialize_without_mac()`` in
    ``proto/src/enrollment.rs``), so the Rust CLI and Elixir NS can verify
    using their existing binary-token paths with zero new verify logic.

    Without the secret, URIs are emitted in the legacy unsigned form
    (no ``nonce`` or ``mac``). This keeps existing deployments working
    while operators migrate. NS must be configured with
    ``ZTLP_NS_REQUIRE_REGISTRATION_AUTH=false`` to accept unsigned URIs.

    Args:
        zone: DNS zone for the enrolled device (e.g. ``acme.ztlp``).
        ns_server: NS UDP listener as ``host:port``.
        expires_at: Token expiry (UTC).
        secret_hex: **Legacy unused parameter**, kept for callsite API
            stability. The actual HMAC key comes from
            ``ZTLP_ENROLLMENT_SECRET`` env when present. Future PRs may
            remove this argument once all callers stop passing it.
        relay_addr: Optional relay address as ``host:port``.
        relay_secret: Optional relay registration credential (ZT-01) the
            device must sign ``CLIENT_ROUTE`` frames with. When the tenant
            relay runs ``ZTLP_RELAY_HMAC_MODE=prod`` a token without it
            leaves the enrolled client with no ``relay_secret`` in
            ``agent.toml`` and every relayed route is rejected. It is
            covered by the MAC (flag 0x08 in the binary wire format) so a
            MITM cannot swap in an attacker-chosen secret.
        gateway_addr: Optional gateway address as ``host:port``. When set,
            the canonical-form flag byte is 0x01 and the gateway string
            is part of the MAC input.
        callback_url: Optional callback URL for redemption confirmation
            (Phase B). Not part of the MAC (callback is delivery metadata,
            not auth-critical token content).

    Returns:
        A canonical ``ztlp://enroll/?…`` URI string.

    Raises:
        ValueError: If ``ZTLP_ENROLLMENT_SECRET`` is set but is the
            well-known sequential-byte placeholder ``000102…1e1f``. Fails
            loud rather than minting tokens with a publicly-known key.
    """
    # Generate token_id and nonce. The token_id is the URI-level
    # identifier used by the Phase B callback to look up the row; the
    # nonce is the 16-byte replay-prevention field embedded in the
    # binary token's serialized form.
    expires_unix = int(expires_at.timestamp())
    token_hex = secrets.token_hex(16)

    # Resolve the shared (or explicit per-tenant) signing secret. When set, the
    # placeholder check below guards against accidentally shipping a publicly-known key.
    raw_secret = (enrollment_secret_hex or os.environ.get("ZTLP_ENROLLMENT_SECRET", "")).strip()
    signing_key: bytes | None = None
    if raw_secret:
        # Reject the well-known byte-counting placeholder
        # ``000102…1e1f`` (32 sequential bytes) that appears in the
        # ``.env.example`` doc. Operators must generate a real secret
        # with e.g. ``openssl rand -hex 32``. We compare on the canonical
        # lowercase-hex form to catch case-mismatch variants.
        placeholder_hex = bytes(range(32)).hex()
        if raw_secret.lower() == placeholder_hex:
            raise ValueError(
                "ZTLP_ENROLLMENT_SECRET is set to the byte-counting "
                "placeholder value (00010203…1e1f). Generate a real "
                "32-byte secret with `openssl rand -hex 32` and store "
                "it in the .env file. Refusing to mint a token signed "
                "with a publicly-known key."
            )
        try:
            signing_key = bytes.fromhex(raw_secret)
        except ValueError as exc:
            raise ValueError(
                "ZTLP_ENROLLMENT_SECRET must be 64 hex chars (32 bytes); "
                f"got invalid hex: {exc}"
            ) from exc
        if len(signing_key) != 32:
            raise ValueError(
                "ZTLP_ENROLLMENT_SECRET must decode to exactly 32 bytes; "
                f"got {len(signing_key)} bytes."
            )

    # Build query string manually to avoid over-encoding colons in host:port values.
    qs_parts = [
        f"zone={urllib.parse.quote(zone)}",
        f"ns={ns_server}",
        f"token={token_hex}",
        f"expires={expires_unix}",
    ]
    qs = "&".join(qs_parts)

    if relay_addr:
        qs += f"&relay={relay_addr}"
    if relay_secret:
        # Percent-encode so a secret containing & or = cannot corrupt the
        # query string; the CLI/NS percent-decode this param.
        qs += f"&relay_secret={urllib.parse.quote(relay_secret)}"
    if gateway_addr:
        qs += f"&gateway={gateway_addr}"
    if callback_url:
        qs += f"&callback={urllib.parse.quote(callback_url)}"

    # If a signing secret is configured, append &nonce=<hex>&mac=<hex>.
    # The MAC covers the binary serialization of the token (NOT the URI
    # string), so NS can reuse its existing HMAC-BLAKE2s verify path.
    if signing_key is not None:
        nonce = secrets.token_bytes(16)
        canonical = _serialize_enrollment_token_for_signing(
            zone=zone,
            ns_addr=ns_server,
            relay_addrs=[relay_addr] if relay_addr else [],
            gateway_addr=gateway_addr or None,
            max_uses=1,
            expires_at=expires_unix,
            nonce=nonce,
            relay_secret=relay_secret or None,
        )
        mac = hmac.new(signing_key, canonical, hashlib.blake2s).digest()
        qs += f"&nonce={nonce.hex()}&mac={mac.hex()}"

    return f"ztlp://enroll/?{qs}"


def _serialize_enrollment_token_for_signing(
    *,
    zone: str,
    ns_addr: str,
    relay_addrs: list[str],
    gateway_addr: str | None,
    max_uses: int,
    expires_at: int,
    nonce: bytes,
    relay_secret: str | None = None,
) -> bytes:
    """Byte-for-byte port of ``serialize_without_mac()`` from
    ``proto/src/enrollment.rs``.

    Must produce identical bytes to the Rust implementation so the Rust CLI
    can parse the URI, reconstruct the binary token, and the NS can verify
    the MAC using its existing HMAC-BLAKE2s code path.

    Wire format (big-endian):

        version u8     = 0x01
        flags u8       = 0x01 if gateway_addr else 0x00
                            | 0x02 if callback_url else 0x00
                            | 0x08 if relay_secret else 0x00
        zone           : u16 length + UTF-8 bytes
        ns_addr        : u16 length + UTF-8 bytes
        relay_count u8
        relay_addr[]   : (u16 length + UTF-8 bytes) * relay_count
        gateway_addr   : u16 length + UTF-8 bytes  [ONLY when flags & 0x01]
        callback_url   : u16 length + UTF-8 bytes  [ONLY when flags & 0x02]
        relay_secret   : u16 length + UTF-8 bytes  [ONLY when flags & 0x08]
        max_uses u16
        expires_at u64
        nonce          : 16 raw bytes

    The MAC field (32 bytes) is NOT included here — that's the whole point
    of "without_mac"; it's the input over which the MAC is computed.
    """
    buf = bytearray()
    buf.append(0x01)  # version
    flags = 0
    if gateway_addr:
        flags |= 0x01
    if relay_secret:
        flags |= 0x08
    buf.append(flags)

    def _write_len_prefixed(s: str) -> None:
        s_bytes = s.encode("utf-8")
        buf.extend(len(s_bytes).to_bytes(2, "big"))
        buf.extend(s_bytes)

    _write_len_prefixed(zone)
    _write_len_prefixed(ns_addr)

    buf.append(len(relay_addrs))
    for addr in relay_addrs:
        _write_len_prefixed(addr)

    if gateway_addr:
        _write_len_prefixed(gateway_addr)

    # Relay registration secret (flag 0x08, ZT-01) — written after the
    # gateway address and before max_uses, matching enrollment.rs.
    if relay_secret:
        _write_len_prefixed(relay_secret)

    buf.extend(max_uses.to_bytes(2, "big"))
    buf.extend(expires_at.to_bytes(8, "big"))
    if len(nonce) != 16:
        raise ValueError(f"nonce must be exactly 16 bytes, got {len(nonce)}")
    buf.extend(nonce)

    return bytes(buf)


application = LaunchApp()


def main() -> None:
    host = os.environ.get("LAUNCH_BIND_HOST", "0.0.0.0")
    port = int(os.environ.get("LAUNCH_BIND_PORT", "8080"))
    print(f"ZTLP Launch listening on {host}:{port}; db={application.db_path}", flush=True)

    # SEC-119 review (P1): bound every accepted connection with a request
    # deadline so a client that opens a socket and stalls (or declares a
    # positive Content-Length and sends fewer bytes) cannot occupy the
    # single-worker synchronous server forever — /health and all other
    # endpoints would otherwise stall behind it.
    class _TimeoutRequestHandler(WSGIRequestHandler):
        def handle(self) -> None:
            try:
                self.connection.settimeout(REQUEST_BODY_TIMEOUT_SECONDS)
            except (OSError, ValueError):
                pass
            try:
                super().handle()
            finally:
                try:
                    self.connection.settimeout(None)
                except (OSError, ValueError):
                    pass

    with make_server(
        host, port, application,
        handler_class=_TimeoutRequestHandler,
    ) as httpd:
        httpd.serve_forever()


if __name__ == "__main__":
    main()

