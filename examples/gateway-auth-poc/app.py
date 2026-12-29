#!/usr/bin/env python3
"""
ZTLP Gateway-Auth Proof-of-Concept dashboard.

A deliberately tiny webpage that renders the X-ZTLP-* headers the ZTLP gateway
injects (via `ztlp listen --http-inject-headers`), and verifies the
X-ZTLP-Signature HMAC-SHA256 to prove the headers came from the real gateway
(and not a faked request). This is the "dashboard access" proof: the client's
ztlp connect tunnel lands here, the gateway signs the identity headers, and
this page shows them + the signature check result.

The ZTLP gateway (proto/src/http_injector.rs::inject_headers) injects, on
EVERY HTTP request on the tunnel (not just the first — see RequestInjector):
    X-ZTLP-Authenticated: 1
    X-ZTLP-Admin-Email:   <owner email, NS-resolved by tunnel pubkey>
    X-ZTLP-Device-Name:   <NS DEVICE record name>
    X-ZTLP-Zone:          <ZTLP zone>
    X-ZTLP-Group:         <policy group: rule that authorized this request>
    X-ZTLP-Assurance:     hardware | software | unknown
    X-ZTLP-Audience:      <target service name — binds sig to THIS service>
    X-ZTLP-Timestamp:     <iso8601, UTC, refreshed every request>
    X-ZTLP-Signature:     <hex hmac-sha256>

Optional (display-only, NOT part of the signed contract):
    X-ZTLP-Crypto-Suite:  <hex suite id, e.g. 0x0002 = X25519+ML-KEM-768
                          hybrid post-quantum, 0x0001 = classic X25519>

Signature scheme (must match the gateway + the shared --header-hmac-secret):
    canonical = sorted lowercased "name:value" pairs of the EIGHT signed
                fields above, joined by "\n", NO trailing newline
    signature = hex( HMAC-SHA256( secret, canonical ) )
    X-ZTLP-Crypto-Suite is intentionally NOT in SIGNED_FIELDS: the 8-field
    HMAC contract stays byte-identical to the gateway's, and the suite badge
    is display-only.

Replay protections (both enforced here, not just by the gateway):
  - Audience binding: a signature only verifies if X-ZTLP-Audience matches
    what THIS app expects — a signature minted for another service can't be
    replayed here even with a shared secret.
  - Timestamp freshness: a signature older than MAX_TIMESTAMP_AGE_SECONDS is
    rejected even if the HMAC is otherwise valid — bounds how long a
    captured header set stays replayable.

4-Level Assurance Gates (HW-7):
    parse_assurance_level() maps the raw X-ZTLP-Assurance header (both the
    gateway's string forms and numeric level forms) to a 0–4 assurance level.
    The gate endpoints serve content only when the request is BOTH
    signature-verified (when an HMAC secret is configured) AND carries an
    assurance level >= the gate's threshold. An unverified/spoofed
    X-ZTLP-Assurance header NEVER grants access:

      GET /level/1  General Access           — verified + level >= 1, else 403
      GET /level/2  Admin Page               — verified + level >= 2 (hardware
                                               key required), else 403
      GET /level/3  Sensitive Action         — verified + level >= 3 (Touch ID /
                                               Windows Hello / YubiKey tap
                                               presence required); below 3
                                               returns HTTP 428 Precondition
                                               Required + X-ZTLP-Presence-
                                               Required header
      GET /level/4  High-Assurance Vault     — verified + level >= 4 (manufacturer-
                                               attested hardware), else 403

    Security rule: when ZTLP_HEADER_HMAC_SECRET is configured, every
    /level/{1..4} request must present a valid signature FIRST; a forged or
    missing signature is 403 even if the request spoofs
    X-ZTLP-Assurance: 4. Headers are only trusted after verification.

JSON support:
    All of `/` and `/level/{1,2,3,4}` answer with JSON (instead of HTML) when
    the request explicitly carries `Accept: application/json` or
    `?format=json`, so automated tests and CLI tools can inspect responses
    cleanly. HTML stays the default for `Accept: */*` and browser Accept
    headers.

Run:  python3 app.py        (listens on 0.0.0.0:$PORT, default 8080)
Env:  PORT (default 8080), ZTLP_HEADER_HMAC_SECRET (shared HMAC secret),
      ZTLP_EXPECTED_AUDIENCE (this service's name as the gateway sees it;
      defaults to unset = audience check skipped, for local testing),
      ZTLP_MAX_TIMESTAMP_AGE (seconds, default 30)
"""
import hashlib
import hmac
import html
import json
import os
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

PORT = int(os.environ.get("PORT", "8080"))
# Shared HMAC secret the gateway signs with. Empty = verification disabled
# (headers shown but signature check reported as "no secret configured").
HMAC_SECRET = os.environ.get("ZTLP_HEADER_HMAC_SECRET", "").encode("utf-8")
# The audience this deployment expects to see in X-ZTLP-Audience. Empty
# string means "don't check" (useful for ad-hoc local testing only — a
# production deployment should always set this).
EXPECTED_AUDIENCE = os.environ.get("ZTLP_EXPECTED_AUDIENCE", "")
MAX_TIMESTAMP_AGE_SECONDS = int(os.environ.get("ZTLP_MAX_TIMESTAMP_AGE", "30"))

# The headers the gateway signs (lowercased, sorted, per http_injector.rs
# IdentityBundle — 8 fields total). NOTE: X-ZTLP-Crypto-Suite is deliberately
# NOT here — the 8-field HMAC contract must stay byte-identical to the
# gateway's; the suite header is display-only.
SIGNED_FIELDS = [
    "x-ztlp-authenticated",
    "x-ztlp-admin-email",
    "x-ztlp-device-name",
    "x-ztlp-zone",
    "x-ztlp-group",
    "x-ztlp-assurance",
    "x-ztlp-audience",
    "x-ztlp-timestamp",
]

# ── HW-7: 4-Level Assurance model ──────────────────────────────────────────
# Level → (badge label, human description). Level 0 is the fallback for
# anything unrecognized/absent.
ASSURANCE_LEVELS = {
    0: ("Level 0 — Unknown / Unverified",
        "No hardware or software assurance header present"),
    1: ("Level 1 — Software Key",
        "Software-backed identity (encrypted at rest)"),
    2: ("Level 2 — Hardware Key",
        "Non-exportable hardware key (macOS Secure Enclave / Windows TPM 2.0)"),
    3: ("Level 3 — Hardware + User Presence",
        "Hardware key with verified Touch ID / Windows Hello / YubiKey tap"),
    4: ("Level 4 — Attested Hardware",
        "Manufacturer-attested hardware key (YubiKey PIV / TPM EK / Secure Enclave attestation)"),
}

# Alias table: every raw X-ZTLP-Assurance value we accept → level number.
# Accepts both the gateway's string forms and the numeric "l4"/"4" forms.
_ASSURANCE_ALIASES = {
    # Level 4 — manufacturer-attested hardware
    "4": 4,
    "hardware-attested": 4,
    "attested": 4,
    "level4": 4,
    "l4": 4,
    # Level 3 — hardware + verified user presence
    "3": 3,
    "hardware-presence": 3,
    "device-bound-presence": 3,  # see _WIRE_DESCRIPTIONS
    "presence": 3,
    "level3": 3,
    "l3": 3,
    # Level 2 — non-exportable hardware key
    "2": 2,
    "hardware": 2,
    "hardware_key": 2,  # KeyAssurance::as_wire_str canonical spelling
    "device-bound": 2,  # admin Ztlp::Assurance wire for level 3 (capped to 2 in gateway)
    "yubikey": 2,       # KeyAssurance::as_wire_str canonical spelling
    "fido2": 2,         # KeyAssurance::as_wire_str canonical spelling
    "tpm": 2,
    "secure-enclave": 2,
    "secure_enclave": 2,  # gateway's canonical spelling (KeyAssurance wire)
    "level2": 2,
    "l2": 2,
    # Level 1 — software-backed identity
    "1": 1,
    "software": 1,
    "level1": 1,
    "l1": 1,
    # Anything else / "unknown" / "" falls through to level 0.
}


# Values whose guarantee differs from their level's usual description.
_WIRE_DESCRIPTIONS = {
    # Gateway run with --accept-unattested-presence.
    "device-bound-presence": (
        "Level 3 — Claimed User Presence, Unattested Hardware",
        "Request signed by the enrolled presence key. That the key is in hardware "
        "and needs a touch is the device's claim, accepted by the operator, not proven"),
}


def parse_assurance_level(raw):
    """Map a raw X-ZTLP-Assurance value to (level, badge, description).

    Accepts BOTH the gateway's string forms ("software", "tpm",
    "secure_enclave", ...) and numeric level forms ("4", "level4", "l4").
    Unknown / empty / "unknown" values map to level 0 (unverified).

    Returns (level: int, label: str, description: str).
    """
    key = (raw or "").strip().lower()
    level = _ASSURANCE_ALIASES.get(key, 0)
    label, description = _WIRE_DESCRIPTIONS.get(key, ASSURANCE_LEVELS[level])
    return level, label, description


def parse_crypto_suite(raw):
    """Map a raw X-ZTLP-Crypto-Suite value to (raw_display, badge).

    Display-only — never part of the signed contract. Returns a tuple of
    strings so callers can interpolate them straight into HTML/JSON.
    """
    raw = (raw or "").strip()
    if not raw:
        return "", "Not reported by gateway"
    key = raw.lower().replace(" ", "")
    names = {
        "0x0002": "0x0002 (X25519+ML-KEM-768 Hybrid PQ)",
        "2": "0x0002 (X25519+ML-KEM-768 Hybrid PQ)",
        "hybrid-pq": "0x0002 (X25519+ML-KEM-768 Hybrid PQ)",
        "0x0001": "0x0001 (Classic X25519)",
        "1": "0x0001 (Classic X25519)",
        "classic": "0x0001 (Classic X25519)",
    }
    return raw, names.get(key, f"0x{int(raw, 16):04X} (unrecognized suite)"
                        if _looks_hex(raw) else f"{raw} (unrecognized suite)")


def _looks_hex(raw):
    try:
        int(raw, 16)
        return True
    except (TypeError, ValueError):
        return False


# The 4-level gate table: path suffix → (min_level, gate name, what it is).
GATES = {
    "1": (1, "General Access", "Basic verified identity"),
    "2": (2, "Admin Page", "Hardware key (Mac Secure Enclave / Windows TPM 2.0) required"),
    "3": (3, "Sensitive Action", "User presence required (Touch ID / Windows Hello / YubiKey), proven or operator-accepted"),
    "4": (4, "High-Assurance Vault", "Manufacturer-attested hardware key required"),
}


def _parse_iso8601_utc(ts):
    """Parse the gateway's '%Y-%m-%dT%H:%M:%SZ' timestamp to a UTC epoch."""
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=timezone.utc
    ).timestamp()


def _get_header(headers, name, default=""):
    """Single case-insensitive header lookup helper.

    EVERY consumer (verification, authorization, rendering) must read header
    values through this helper so that e.g. `x-ztlp-assurance` (lowercase,
    as some HTTP/1.1 clients send) resolves identically to `X-ZTLP-Assurance`.
    Returns the first matching value, or `default` when absent.
    """
    name_l = name.lower()
    for k, v in headers.items():
        if k.lower() == name_l:
            return v
    return default


def verify_signature(headers):
    """Recompute the HMAC-SHA256 the way the gateway does + compare, with
    audience-binding and timestamp-freshness checks on top of the raw HMAC.

    Returns (ok: bool, detail: str). `detail` always explains WHY, so a
    failed check is debuggable without extra tooling. SECURITY: the computed
    `expected` MAC is NEVER included in `detail` — returning it would hand
    callers a signature oracle for arbitrary header sets.
    """
    if not HMAC_SECRET:
        return False, "no HMAC secret configured (set ZTLP_HEADER_HMAC_SECRET)"
    provided = _get_header(headers, "X-ZTLP-Signature")
    if not provided:
        return False, "missing X-ZTLP-Signature header"

    pairs = []
    for name in SIGNED_FIELDS:
        val = _get_header(headers, name)
        pairs.append(f"{name}:{val}")
    pairs.sort()
    canonical = "\n".join(pairs)
    expected = hmac.new(HMAC_SECRET, canonical.encode("utf-8"), hashlib.sha256).hexdigest()
    hmac_ok = hmac.compare_digest(expected.lower(), provided.lower())

    if not hmac_ok:
        # Generic message only — never leak the computed digest.
        return False, "HMAC mismatch — signature does not match canonical headers"

    # Audience binding: even with a valid HMAC, reject if this request's
    # signed audience doesn't match what THIS deployment expects. This is
    # what stops a signature minted for a different service (sharing the
    # same --header-hmac-secret) from being replayed here.
    if EXPECTED_AUDIENCE:
        audience = _get_header(headers, "X-ZTLP-Audience")
        if audience != EXPECTED_AUDIENCE:
            return False, (
                f"audience mismatch — signed for '{audience}', "
                f"this deployment expects '{EXPECTED_AUDIENCE}' "
                f"(cross-service replay rejected)"
            )

    # Timestamp freshness: reject a signature (even a valid one) if it's
    # older than the allowed window. Bounds how long a captured header set
    # is replayable, independent of the gateway's own tunnel lifetime.
    ts_raw = _get_header(headers, "X-ZTLP-Timestamp")
    try:
        ts_epoch = _parse_iso8601_utc(ts_raw)
    except (ValueError, TypeError):
        return False, f"unparseable X-ZTLP-Timestamp: '{ts_raw}'"
    age = time.time() - ts_epoch
    if age > MAX_TIMESTAMP_AGE_SECONDS:
        return False, (
            f"stale timestamp — signed {age:.1f}s ago, "
            f"max allowed is {MAX_TIMESTAMP_AGE_SECONDS}s (replay rejected)"
        )
    if age < -5:
        # Small negative slack for clock skew between gateway and backend;
        # anything further in the future is suspicious.
        return False, f"timestamp is {(-age):.1f}s in the future — clock skew or forged"

    return True, f"signature valid (age={age:.2f}s, max {MAX_TIMESTAMP_AGE_SECONDS}s)"


def _header(headers, name):
    """Case-insensitive header lookup for display, '(absent)' when missing."""
    return _get_header(headers, name, "(absent)")


# ── HTML rendering ─────────────────────────────────────────────────────────

_CSS = """
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body {
    margin: 0; padding: 32px; background: #0d1117; color: #e6edf3;
    font-family: -apple-system, "Segoe UI", Roboto, monospace, sans-serif;
  }
  .wrap { max-width: 780px; margin: 0 auto; }
  h1 { font-size: 22px; margin: 0 0 4px; }
  .sub { color: #8b949e; font-size: 13px; margin-bottom: 24px; }
  .banner {
    border: 2px solid __STATUS_COLOR__; border-radius: 10px; padding: 18px 22px;
    margin-bottom: 24px; background: #161b22;
  }
  .banner .status { font-size: 18px; font-weight: 700; color: __STATUS_COLOR__; letter-spacing: .5px; }
  .banner .who { margin-top: 6px; color: #e6edf3; font-size: 15px; }
  .card { background: #161b22; border: 1px solid #30363d; border-radius: 10px; padding: 16px 18px; margin-bottom: 18px; }
  .card h2 { font-size: 14px; text-transform: uppercase; letter-spacing: 1px; color: #8b949e; margin: 0 0 12px; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  td.k { color: #8b949e; padding: 5px 10px 5px 0; white-space: nowrap; vertical-align: top; width: 220px; }
  td.v { color: #e6edf3; padding: 5px 0; word-break: break-all; font-family: ui-monospace, monospace; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; color: #c9d1d9; }
  .ok { color: #3fb950; } .bad { color: #f85149; }
  .foot { color: #6e7681; font-size: 12px; margin-top: 24px; line-height: 1.6; }
  .badges { display: flex; gap: 12px; flex-wrap: wrap; margin-bottom: 24px; }
  .badge {
    display: inline-flex; align-items: center; gap: 8px;
    border-radius: 999px; padding: 8px 16px; font-size: 13px; font-weight: 600;
    border: 1px solid #30363d; background: #161b22;
  }
  .badge .dot { width: 10px; height: 10px; border-radius: 50%; display: inline-block; }
  .badge.l0 { border-color: #6e7681; } .badge.l0 .dot { background: #6e7681; }
  .badge.l1 { border-color: #d29922; } .badge.l1 .dot { background: #d29922; }
  .badge.l2 { border-color: #58a6ff; } .badge.l2 .dot { background: #58a6ff; }
  .badge.l3 { border-color: #bc8cff; } .badge.l3 .dot { background: #bc8cff; }
  .badge.l4 { border-color: #3fb950; } .badge.l4 .dot { background: #3fb950; }
  .badge.pq { border-color: #39d2c0; } .badge.pq .dot { background: #39d2c0; }
  .badge.classic { border-color: #8b949e; } .badge.classic .dot { background: #8b949e; }
  .badge.unrep { border-color: #6e7681; } .badge.unrep .dot { background: #6e7681; }
  .gate { display: flex; align-items: center; gap: 12px; padding: 10px 12px; border: 1px solid #30363d; border-radius: 8px; margin-bottom: 8px; background: #0d1117; }
  .gate .ind { width: 12px; height: 12px; border-radius: 50%; flex: none; }
  .gate.pass .ind { background: #3fb950; box-shadow: 0 0 6px #3fb950; }
  .gate.fail .ind { background: #f85149; }
  .gate.presence .ind { background: #d29922; box-shadow: 0 0 6px #d29922; }
  .gate .meta { flex: 1; min-width: 0; }
  .gate .name { font-size: 14px; font-weight: 600; }
  .gate .req { font-size: 12px; color: #8b949e; }
  .gate .verdict { font-size: 12px; font-family: ui-monospace, monospace; }
  .gate.pass .verdict { color: #3fb950; }
  .gate.fail .verdict { color: #f85149; }
  .gate.presence .verdict { color: #d29922; }
  .gate a.btn {
    text-decoration: none; font-size: 12px; font-weight: 600; color: #e6edf3;
    border: 1px solid #30363d; border-radius: 6px; padding: 5px 12px; background: #161b22;
    white-space: nowrap;
  }
  .gate a.btn:hover { border-color: #58a6ff; color: #58a6ff; }
"""

_LEVEL_COLORS = {0: "#6e7681", 1: "#d29922", 2: "#58a6ff", 3: "#bc8cff", 4: "#3fb950"}


def _gate_rows_html(headers, level, sig_ok):
    """HTML rows for the 4-Level Gate Test Panel: live indicator + link."""
    out = []
    for gnum in ("1", "2", "3", "4"):
        min_level, gate_name, gate_req = GATES[gnum]
        if not sig_ok:
            verdict, cls = "blocked (signature unverified)", "fail"
        elif level >= min_level:
            verdict, cls = f"pass (level {level} &ge; {min_level})", "pass"
        elif min_level == 3:
            verdict, cls = "428 presence required", "presence"
        else:
            verdict, cls = f"denied (level {level} &lt; {min_level})", "fail"
        out.append(
            f"""    <div class="gate {cls}">
      <span class="ind"></span>
      <div class="meta">
        <div class="name">{gate_name} &mdash; <span class="mono">/level/{gnum}</span> (Level {min_level}+)</div>
        <div class="req">{gate_req}</div>
      </div>
      <span class="verdict">{verdict}</span>
      <a class="btn" href="/level/{gnum}">Test</a>
    </div>"""
        )
    return "\n".join(out)


def render(headers):
    sig_ok, sig_detail = verify_signature(headers)
    status_color = "#0f0" if sig_ok else "#f44"
    status_text = "GATEWAY-AUTHENTICATED" if sig_ok else "NOT VERIFIED"

    raw_assurance = _get_header(headers, "X-ZTLP-Assurance")
    level, level_label, level_desc = parse_assurance_level(raw_assurance)
    raw_suite = _get_header(headers, "X-ZTLP-Crypto-Suite")
    suite_raw, suite_badge = parse_crypto_suite(raw_suite)

    def h(name):
        return _header(headers, name)

    # Build the human-readable header table (HTML-escape all values)
    rows = []
    interesting = [
        "X-ZTLP-Authenticated",
        "X-ZTLP-Admin-Email",
        "X-ZTLP-Device-Name",
        "X-ZTLP-Zone",
        "X-ZTLP-Group",
        "X-ZTLP-Assurance",
        "X-ZTLP-Crypto-Suite",
        "X-ZTLP-Audience",
        "X-ZTLP-Timestamp",
        "X-ZTLP-Signature",
        "Host",
        "User-Agent",
        "X-Forwarded-For",
    ]
    for name in interesting:
        val = h(name)
        # B-7: clarify empty X-ZTLP-Group in table without altering wire signature
        if name == "X-ZTLP-Group" and val == "":
            rows.append(f"<tr><td class='k'>{html.escape(name)}</td>"
                        f"<td class='v'>(empty — matched direct/wildcard rule)</td></tr>")
        else:
            rows.append(f"<tr><td class='k'>{html.escape(name)}</td>"
                        f"<td class='v'>{html.escape(val)}</td></tr>")

    detail_escaped = html.escape(sig_detail).replace("\n", "<br>")

    if level == 0:
        badge_level = f'<span class="badge l0"><span class="dot"></span>{html.escape(level_label)}</span>'
    else:
        badge_level = (f'<span class="badge l{level}"><span class="dot"></span>'
                       f'{html.escape(level_label)} &mdash; {html.escape(level_desc)}</span>')
    if not suite_raw:
        badge_suite = ('<span class="badge unrep"><span class="dot"></span>'
                       'Post-Quantum Crypto Suite: Not reported by gateway</span>')
    elif "Hybrid PQ" in suite_badge:
        badge_suite = ('<span class="badge pq"><span class="dot"></span>'
                       f'Post-Quantum Crypto Suite: {html.escape(suite_badge)}</span>')
    else:
        badge_suite = ('<span class="badge classic"><span class="dot"></span>'
                       f'Post-Quantum Crypto Suite: {html.escape(suite_badge)}</span>')

    gate_rows = _gate_rows_html(headers, level, sig_ok)

    css = _CSS.replace("__STATUS_COLOR__", status_color)

    return f"""<!doctype html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ZTLP Gateway-Auth PoC</title>
<style>{css}</style>
</head>
<body>
<div class="wrap">
  <h1>ZTLP Gateway-Auth &mdash; Proof of Concept</h1>
  <div class="sub">This page is reachable only through a ZTLP tunnel. The gateway
  rewrites EVERY HTTP request on the connection (keep-alive included) to inject
  signed <code>X-ZTLP-*</code> identity headers, NS-resolved from the tunnel's
  authenticated pubkey; this page renders them and re-checks the HMAC signature,
  audience binding, and timestamp freshness.</div>

  <div class="banner">
    <div class="status">{status_text}</div>
    <div class="who">Authenticated as <b>{html.escape(h('X-ZTLP-Admin-Email'))}</b>
      &middot; device: <b>{html.escape(h('X-ZTLP-Device-Name'))}</b>
      &middot; zone: <b>{html.escape(h('X-ZTLP-Zone'))}</b>
      &middot; group: <b>{html.escape(h('X-ZTLP-Group')) if h('X-ZTLP-Group') else '(none — direct/wildcard rule)'}</b>
      &middot; assurance: <b>{html.escape(h('X-ZTLP-Assurance'))}</b></div>
  </div>

  <div class="badges">
    {badge_level}
    {badge_suite}
  </div>

  <div class="card">
    <h2>4-Level Gate Test Panel</h2>
{gate_rows}
    <div class="req" style="margin-top:10px">Level 3 returns <span class="mono">HTTP 428 Precondition Required</span>
    (Touch ID / Windows Hello / YubiKey tap needed) when below threshold. Gates require a valid signature first
    &mdash; spoofed assurance headers are rejected.</div>
  </div>

  <div class="card">
    <h2>Injected ZTLP headers</h2>
    <table>{''.join(rows)}</table>
  </div>

  <div class="card">
    <h2>Signature verification</h2>
    <div class="{'ok' if sig_ok else 'bad'}">{'&check; signature VALID' if sig_ok else '&times; signature INVALID'}</div>
    <pre class="mono" style="margin-top:10px">{detail_escaped}</pre>
  </div>

  <div class="foot">
    Scheme: <span class="mono">HMAC-SHA256</span> over the sorted, lowercased
    <span class="mono">name:value</span> pairs of the eight signed fields, joined by
    <span class="mono">\\n</span> (no trailing newline), keyed with the shared
    <span class="mono">--header-hmac-secret</span>. Matches
    <span class="mono">proto/src/http_injector.rs::inject_headers</span>.
    Audience-bound (rejects cross-service replay) and timestamp-bounded
    (max age {MAX_TIMESTAMP_AGE_SECONDS}s, rejects stale replay).
    <span class="mono">X-ZTLP-Crypto-Suite</span> is display-only (not signed).
    <br><br>
    Flow: <span class="mono">client (ZTLP-enrolled) &rarr; ztlp connect &rarr; [NS + relay] &rarr;
    ztlp listen (gateway, per-request header injection via RequestInjector) &rarr; this page</span>.
  </div>
</div>
</body>
</html>
"""


# ── JSON rendering (Accept: application/json or ?format=json) ──────────────

def render_json(headers):
    """JSON mirror of the HTML dashboard — for automated tests and CLI tools."""
    sig_ok, sig_detail = verify_signature(headers)
    raw_assurance = _get_header(headers, "X-ZTLP-Assurance")
    level, level_label, level_desc = parse_assurance_level(raw_assurance)
    raw_suite = _get_header(headers, "X-ZTLP-Crypto-Suite")
    suite_raw, suite_badge = parse_crypto_suite(raw_suite)

    gates = []
    for gnum in ("1", "2", "3", "4"):
        min_level, gate_name, gate_req = GATES[gnum]
        if not sig_ok:
            status, http_status = "blocked_signature_unverified", 403
        elif level >= min_level:
            status, http_status = "pass", 200
        elif min_level == 3:
            status, http_status = "presence_required", 428
        else:
            status, http_status = "denied", 403
        gates.append({
            "gate": f"/level/{gnum}",
            "name": gate_name,
            "min_level": min_level,
            "status": status,
            "http_status": http_status,
        })

    return {
        "page": "dashboard",
        "authenticated": sig_ok,
        "status_text": "GATEWAY-AUTHENTICATED" if sig_ok else "NOT VERIFIED",
        "identity": {
            "authenticated": _get_header(headers, "X-ZTLP-Authenticated"),
            "admin_email": _get_header(headers, "X-ZTLP-Admin-Email"),
            "device_name": _get_header(headers, "X-ZTLP-Device-Name"),
            "zone": _get_header(headers, "X-ZTLP-Zone"),
            "group": _get_header(headers, "X-ZTLP-Group"),
            "audience": _get_header(headers, "X-ZTLP-Audience"),
            "timestamp": _get_header(headers, "X-ZTLP-Timestamp"),
        },
        "assurance": {
            "raw": raw_assurance,
            "level": level,
            "label": level_label,
            "description": level_desc,
        },
        "crypto_suite": {
            "raw": raw_suite,
            "badge": suite_badge,
            "reported": bool(suite_raw),
        },
        "signature": {
            "valid": sig_ok,
            "detail": sig_detail,
            "provided": _get_header(headers, "X-ZTLP-Signature"),
        },
        "gates": gates,
    }


def render_level_html(gate_num, min_level, gate_name, gate_req, level, level_label,
                      level_desc, sig_ok, sig_detail, gate_status=""):
    """HTML body for a /level/{1..4} gate response.

    `gate_status` is the single gate decision computed by the handler
    (granted / granted_unverified_sig / denied / presence_required); the
    verdict text mirrors it so the body can never contradict the HTTP status.
    """
    color = _LEVEL_COLORS[level]
    if gate_status == "granted":
        verdict = "GRANTED"
        vclass = "ok"
    elif gate_status == "granted_unverified_sig":
        verdict = ("GRANTED (assurance level met) — WARNING: signature was "
                   "NOT verified (no HMAC secret configured)")
        vclass = "ok"
    elif gate_status == "presence_required":
        verdict = "PRECONDITION REQUIRED — user-presence attestation needed (HTTP 428)"
        vclass = "bad"
    elif not sig_ok:
        verdict = "DENIED — request signature not verified (spoofed headers never grant access)"
        vclass = "bad"
    else:
        verdict = "DENIED — assurance level below required minimum"
        vclass = "bad"

    extra = ""
    if gate_status == "presence_required":
        extra = """
  <div class="card">
    <h2>What to do</h2>
    <div>This action requires <b>verified user presence</b> on a hardware key:
    Touch ID, Windows Hello, or a YubiKey tap. Re-authenticate with a
    presence-attested key (Level 3+) and retry.</div>
  </div>"""
    elif gate_status == "denied" and sig_ok and level < min_level:
        extra = f"""
  <div class="card">
    <h2>What to do</h2>
    <div>This gate requires <b>{html.escape(gate_req)}</b>. Your request presents
    {html.escape(level_label.lower())}. Re-authenticate with a qualifying key and retry.</div>
  </div>"""

    css = _CSS.replace("__STATUS_COLOR__", "#0f0" if sig_ok or gate_status == "granted_unverified_sig" else "#f44")
    return f"""<!doctype html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(gate_name)} — Level {min_level}+ Gate</title>
<style>{css}</style>
</head>
<body>
<div class="wrap">
  <h1>{html.escape(gate_name)} &mdash; <span class="mono">/level/{gate_num}</span> (Level {min_level}+)</h1>
  <div class="sub">{html.escape(gate_req)}</div>
  <div class="banner">
    <div class="status {vclass}">{html.escape(verdict)}</div>
    <div class="who">Presented assurance: <b style="color:{color}">{html.escape(level_label)}</b> &mdash; {html.escape(level_desc)}</div>
  </div>
{extra}
  <div class="card">
    <h2>Signature verification</h2>
    <div class="{'ok' if sig_ok else 'bad'}">{'&check; signature VALID' if sig_ok else '&times; signature INVALID'}</div>
    <pre class="mono" style="margin-top:10px">{html.escape(sig_detail).replace(chr(10), '<br>')}</pre>
  </div>
  <div class="foot"><a href="/">&larr; Back to dashboard</a></div>
</div>
</body>
</html>
"""


def render_level_json(gate_num, min_level, gate_name, gate_req, headers,
                      level, level_label, level_desc, sig_ok, sig_detail,
                      gate_status=""):
    """JSON body for a /level/{1..4} gate response.

    `gate_status` is the single gate decision computed by the handler; the
    body's `status` field mirrors it exactly so body and HTTP status agree.
    """
    if not gate_status:
        if not sig_ok:
            gate_status, http_status = "denied_signature_unverified", 403
        elif level >= min_level:
            gate_status, http_status = "granted", 200
        elif min_level == 3:
            gate_status, http_status = "presence_required", 428
        else:
            gate_status, http_status = "denied", 403
    body = {
        "gate": f"/level/{gate_num}",
        "name": gate_name,
        "min_level": min_level,
        "requirement": gate_req,
        "status": gate_status,
        "assurance": {
            "raw": _get_header(headers, "X-ZTLP-Assurance"),
            "level": level,
            "label": level_label,
            "description": level_desc,
        },
        "signature_valid": sig_ok,
        "signature_detail": sig_detail,
    }
    if gate_status == "presence_required":
        body["presence_required"] = {
            "reason": "presence_required",
            "min_level": min_level,
            "methods": ["touchid", "windows_hello", "yubikey_tap"],
        }
    return body


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"  # keep-alive; the gateway now signs EVERY
                                   # request on the tunnel (RequestInjector),
                                   # so keep-alive works normally again — no
                                   # need to force "Connection: close".

    def log_message(self, fmt, *args):
        # SEC-151: Compact stderr log (one line per request) — useful for the PoC.
        # Escape control characters in the request target to prevent terminal injection.
        safe_msg = repr(fmt % args)
        print(f"[ztlp-poc] {self.client_address[0]} {safe_msg}", flush=True)

    def _respond(self, status, body, content_type="text/html; charset=utf-8",
                 extra_headers=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, indent=2)
            content_type = "application/json"
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-ZTLP-PoC", "gateway-auth")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _wants_json(self, query):
        """JSON mode: `?format=json` query param, or an explicit
        `Accept: application/json` header. HTML stays the default for
        `Accept: */*` and browser Accept headers — only callers that ask
        for JSON specifically get the JSON mirror."""
        if parse_qs(query).get("format", [""])[0].lower() == "json":
            return True
        accept = self.headers.get("Accept", "")
        for part in accept.split(","):
            media = part.split(";")[0].strip().lower()
            if not media:
                continue
            return media == "application/json"
        return False

    def do_GET(self):
        # Strip the path — the PoC is a single page + the 4-level gates.
        headers = {k: v for k, v in self.headers.items()}
        split = urlsplit(self.path)
        path = split.path.rstrip("/")
        query = split.query
        want_json = self._wants_json(query)

        if path in ("", "/"):
            if want_json:
                self._respond(200, render_json(headers))
            else:
                self._respond(200, render(headers))
        elif path == "/up":
            # Health endpoint (plain text, no ZTLP required).
            self._respond(200, "ok\n", "text/plain")
        elif path.startswith("/level/"):
            self._handle_level(path[len("/level/"):], headers, want_json)
        else:
            # Any other path: still render the auth page (so tunnel probes work).
            if want_json:
                self._respond(200, render_json(headers))
            else:
                self._respond(200, render(headers))

    def _handle_level(self, gnum, headers, want_json):
        """4-Level Assurance Gate (HW-7).

        One gate decision, used consistently for BOTH the HTTP status and the
        body (HTML and JSON):
          - With ZTLP_HEADER_HMAC_SECRET configured: a VALID signature is
            required FIRST — a request that spoofs X-ZTLP-Assurance: 4
            without one is 403. Never trust unverified headers!
          - Without the secret (verification disabled): the gate still
            requires the assurance level, but the response honestly reports
            that the signature was not verified ("granted_unverified_sig",
            signature_valid: false). Status and body always agree.

        Header values are read through _get_header (case-insensitive) so a
        lowercase `x-ztlp-assurance` resolves exactly like the Title-Case
        form that verification used.
        """
        gnum = gnum.strip("/")
        if gnum not in GATES:
            self._respond(404, "not found\n", "text/plain")
            return
        min_level, gate_name, gate_req = GATES[gnum]

        sig_ok, sig_detail = verify_signature(headers)
        if HMAC_SECRET and not sig_ok:
            # Signature first, assurance second — spoofed headers never pass.
            if want_json:
                self._respond(403, {
                    "gate": f"/level/{gnum}",
                    "name": gate_name,
                    "min_level": min_level,
                    "requirement": gate_req,
                    "status": "denied_signature_unverified",
                    "signature_valid": False,
                    "signature_detail": sig_detail,
                    "error": "signature verification failed — spoofed headers are never trusted",
                })
            else:
                self._respond(403, render_level_html(
                    gnum, min_level, gate_name, gate_req,
                    parse_assurance_level(
                        _get_header(headers, "X-ZTLP-Assurance"))[0],
                    *parse_assurance_level(
                        _get_header(headers, "X-ZTLP-Assurance"))[1:],
                    sig_ok=False, sig_detail=sig_detail))
            return

        # Same header value verification used, through the same helper.
        raw_assurance = _get_header(headers, "X-ZTLP-Assurance")
        level, level_label, level_desc = parse_assurance_level(raw_assurance)

        # Single gate decision: status code AND body are derived from this.
        if sig_ok:
            if level >= min_level:
                status, g_status = 200, "granted"
            elif min_level == 3:
                # HW-7: presence challenge — HTTP 428 with the required header.
                status, g_status = 428, "presence_required"
            else:
                status, g_status = 403, "denied"
        else:
            # No secret configured (or verification disabled): pass through
            # on the assurance level, but the body says so — the signature
            # was NOT verified. Status and body always agree.
            if level >= min_level:
                status, g_status = 200, "granted_unverified_sig"
            elif min_level == 3:
                status, g_status = 428, "presence_required"
            else:
                status, g_status = 403, "denied"

        extra = {}
        if status == 428:
            extra["X-ZTLP-Presence-Required"] = "level=3; reason=presence_required"

        if want_json:
            body = render_level_json(gnum, min_level, gate_name, gate_req, headers,
                                     level, level_label, level_desc,
                                     sig_ok, sig_detail, gate_status=g_status)
            self._respond(status, body, extra_headers=extra)
        else:
            self._respond(status, render_level_html(
                gnum, min_level, gate_name, gate_req,
                level, level_label, level_desc, sig_ok, sig_detail,
                gate_status=g_status),
                extra_headers=extra)

    do_HEAD = do_GET  # keep it simple


def main():
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print(f"[ztlp-poc] ZTLP gateway-auth PoC listening on 0.0.0.0:{PORT}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()