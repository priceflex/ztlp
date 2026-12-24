#!/usr/bin/env python3
"""End-to-end verification for the ZTLP gateway-auth PoC (app.py).

Self-contained: starts app.py's server in-process on a free loopback port
with the HMAC secret configured, then forges X-ZTLP-* header sets (valid +
malicious) and checks every response. No container or tunnel required.

Scenario groups:
  A. Signature contract (the original 4 checks, kept for backwards compat)
     1. valid-fresh        -> 200 GATEWAY-AUTHENTICATED + signature VALID
     2. cross-audience     -> rejected (NOT VERIFIED)
     3. stale-timestamp    -> rejected
     4. forged-secret      -> rejected
  B. 4-Level Assurance Gates (HW-7) — valid signature per level:
     Level 1 ("software")           -> /level/1=200, /level/2=403,
                                       /level/3=428+X-ZTLP-Presence-Required,
                                       /level/4=403
     Level 2 ("hardware")           -> 200, 200, 428, 403
     Level 3 ("hardware-presence")  -> 200, 200, 200, 403
     Level 4 ("hardware-attested")  -> 200, 200, 200, 200
  C. Spoof rejection: FORGED/invalid HMAC carrying X-ZTLP-Assurance: 4
     is rejected (403) on ALL of /level/1..4 — unverified headers never
     grant access, no matter what level they claim.
  D. PQC badge: X-ZTLP-Crypto-Suite: 0x0002 renders the Hybrid PQ ML-KEM-768
     badge on / (HTML + JSON); absence renders "Not reported by gateway".
  F. PR #194 review regressions: lowercase x-ztlp-assurance / lowercase
     x-ztlp-crypto-suite headers resolve like Title-Case; canonical
     KeyAssurance wire values (yubikey / fido2) map to the hardware tier;
     Accept: */* keeps the HTML default; an XSS probe in
     X-ZTLP-Crypto-Suite is HTML-escaped; and HMAC-mismatch responses never
     leak the computed expected digest (no signature oracle).

The 8-field HMAC canonical form is identical to the gateway's
(proto/src/http_injector.rs): sorted lowercased "name:value" pairs joined by
"\n", no trailing newline. X-ZTLP-Crypto-Suite is deliberately NOT signed.
"""
import hashlib
import hmac
import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

# Demo-only secret (the real deployment shares the gateway's --header-hmac-secret).
SECRET = "995908ad45fb48ea7f30da7ef7f34a81c55a19612e0373f8f398b8c89cab4b6f"
AUDIENCE = "web"
HERE = os.path.dirname(os.path.abspath(__file__))

results = []


def check(name, ok, detail=""):
    mark = "PASS" if ok else "FAIL"
    results.append(ok)
    print(f"[{mark}] {name}" + (f" — {detail}" if detail else ""))
    return ok


def iso(ts):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def sign(fields, secret):
    """Gateway-compatible canonical HMAC: sorted lowercased "name:value"
    lines (values VERBATIM), \n-joined, no trailing newline."""
    lines = sorted(f"{k.lower()}:{v}" for k, v in fields.items())
    msg = "\n".join(lines)
    return hmac.new(secret.encode(), msg.encode(), hashlib.sha256).hexdigest()


def base_fields(audience=AUDIENCE, ts=None, assurance=""):
    return {
        "X-ZTLP-Authenticated": "1",
        "X-ZTLP-Admin-Email": "demo-user@example.ztlp",
        "X-ZTLP-Device-Name": "poc-test-device",
        "X-ZTLP-Zone": "poc-zone",
        "X-ZTLP-Group": "poc-group",
        "X-ZTLP-Assurance": assurance,
        "X-ZTLP-Audience": audience,
        "X-ZTLP-Timestamp": ts or iso(time.time()),
    }


def build_request(path, fields, secret=SECRET, sig_override=None,
                  accept_json=False, extra_headers=()):
    """Assemble a raw HTTP/1.1 request with the forged header set."""
    sig = sig_override if sig_override is not None else sign(fields, secret)
    lines = [f"GET {path} HTTP/1.1", "Host: 127.0.0.1"]
    for k, v in fields.items():
        lines.append(f"{k}: {v}")
    lines.append(f"X-ZTLP-Signature: {sig}")
    if accept_json:
        lines.append("Accept: application/json")
    for k, v in extra_headers:
        lines.append(f"{k}: {v}")
    lines.append("Connection: close")
    lines.append("")
    lines.append("")
    return "\r\n".join(lines)


def raw_request(raw):
    """Send a raw request over a socket, return (status_code, headers, body).

    Uses a raw socket (not urllib) so we can forge arbitrary headers and see
    non-2xx statuses without urllib raising.
    """
    s = socket.create_connection(("127.0.0.1", PORT), timeout=10)
    try:
        s.sendall(raw.encode())
        s.settimeout(5)
        chunks = []
        while True:
            try:
                chunk = s.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            chunks.append(chunk)
    finally:
        s.close()
    data = b"".join(chunks).decode(errors="replace")
    head, _, body = data.partition("\r\n\r\n")
    status = 0
    resp_headers = {}
    lines = head.split("\r\n")
    if lines and lines[0].startswith("HTTP/"):
        try:
            status = int(lines[0].split()[1])
        except (IndexError, ValueError):
            status = 0
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            resp_headers[k.strip().lower()] = v.strip()
    return status, resp_headers, body


def hit(path, fields, secret=SECRET, sig_override=None, accept_json=False,
        extra_headers=()):
    raw = build_request(path, fields, secret, sig_override, accept_json,
                        extra_headers)
    return raw_request(raw)


# ── Server lifecycle ────────────────────────────────────────────────────────

def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def start_server():
    """Spawn app.py as a subprocess with the test env; wait for /up."""
    global PORT
    PORT = free_port()
    env = dict(os.environ)
    env.update({
        "PORT": str(PORT),
        "ZTLP_HEADER_HMAC_SECRET": SECRET,
        "ZTLP_EXPECTED_AUDIENCE": AUDIENCE,
        "ZTLP_MAX_TIMESTAMP_AGE": "30",
    })
    proc = subprocess.Popen(
        [sys.executable, os.path.join(HERE, "app.py")],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    deadline = time.time() + 15
    while time.time() < deadline:
        try:
            s = socket.create_connection(("127.0.0.1", PORT), timeout=1)
            s.close()
            return proc
        except OSError:
            time.sleep(0.2)
    proc.kill()
    raise RuntimeError("app.py did not start listening in time")


# ── Scenario groups ─────────────────────────────────────────────────────────

def scenario_a_signature_contract():
    print("\n── A. Signature contract (8-field HMAC, backwards compat) ──")
    now = int(time.time())
    ts = iso(now)

    status, hdrs, body = hit("/", base_fields(ts=ts))
    check("A1 valid-fresh -> 200 GATEWAY-AUTHENTICATED",
          status == 200 and "GATEWAY-AUTHENTICATED" in body
          and "signature VALID" in body, f"HTTP {status}")

    status, hdrs, body = hit("/", base_fields(audience="other-service", ts=ts))
    check("A2 cross-audience -> rejected",
          status == 200 and "NOT VERIFIED" in body and "audience mismatch" in body,
          f"HTTP {status}")

    status, hdrs, body = hit("/", base_fields(ts=iso(now - 300)))
    check("A3 stale-timestamp(-300s) -> rejected",
          status == 200 and "NOT VERIFIED" in body and "stale" in body,
          f"HTTP {status}")

    status, hdrs, body = hit("/", base_fields(ts=ts), secret="0" * 64)
    check("A4 forged-secret -> rejected",
          status == 200 and "NOT VERIFIED" in body and "HMAC mismatch" in body,
          f"HTTP {status}")

    # JSON mirror of the dashboard still works (Accept: application/json).
    status, hdrs, body = hit("/", base_fields(ts=ts), accept_json=True)
    try:
        payload = json.loads(body)
        ok = (status == 200 and payload["authenticated"] is True
              and payload["status_text"] == "GATEWAY-AUTHENTICATED"
              and payload["signature"]["valid"] is True)
    except (json.JSONDecodeError, KeyError):
        ok = False
    check("A5 dashboard JSON mirror (?Accept: application/json)", ok,
          f"HTTP {status}")

    # Unknown path still renders the auth page (tunnel probes keep working).
    status, hdrs, body = hit("/whatever", base_fields(ts=ts))
    check("A6 unknown path -> auth page (200)", status == 200
          and "GATEWAY-AUTHENTICATED" in body, f"HTTP {status}")


def scenario_b_levels():
    print("\n── B. 4-Level Assurance Gates (valid signature per level) ──")
    ts = iso(time.time())
    levels = [
        ("software", "L1", [200, 403, 428, 403]),
        ("hardware", "L2", [200, 200, 428, 403]),
        ("hardware-presence", "L3", [200, 200, 200, 403]),
        ("hardware-attested", "L4", [200, 200, 200, 200]),
    ]
    for assurance, label, expected in levels:
        fields = base_fields(ts=ts, assurance=assurance)
        for i, gate in enumerate(("1", "2", "3", "4")):
            status, hdrs, body = hit(f"/level/{gate}", fields)
            want = expected[i]
            detail = f"HTTP {status} (want {want})"
            ok = status == want
            if want == 428:
                pr = hdrs.get("x-ztlp-presence-required", "")
                ok = ok and pr == "level=3; reason=presence_required"
                detail += f" X-ZTLP-Presence-Required={pr!r}"
                ok = ok and ("Touch ID" in body or "presence" in body.lower())
            elif want == 403 and i in (1, 3):
                # Clear denial messaging for the hardware/vault gates.
                ok = ok and ("DENIED" in body or "denied" in body.lower()
                             or "required" in body.lower())
            check(f"B {label} /level/{gate} -> {want}", ok, detail)

    # Numeric + alias assurance forms map to the same levels.
    for raw, want in (("4", 200), ("l3", 200), ("level2", 200), ("tpm", 200),
                      ("secure-enclave", 200), ("secure_enclave", 200)):
        fields = base_fields(ts=ts, assurance=raw)
        status, _, _ = hit("/level/2", fields)
        # level>=2 aliases must pass /level/2; presence alias l3 too.
        expect = 200 if raw in ("4", "l3", "level2", "tpm", "secure-enclave",
                                "secure_enclave") else 403
        check(f"B alias {raw!r} /level/2 -> {expect}", status == expect,
              f"HTTP {status}")

    # Level 0 / unknown / empty assurance is denied everywhere, even with a
    # valid signature (assurance must actually be present).
    for raw in ("", "unknown", "banana"):
        fields = base_fields(ts=ts, assurance=raw)
        status, _, _ = hit("/level/1", fields)
        check(f"B assurance {raw!r} /level/1 -> 403", status == 403,
              f"HTTP {status}")


    # ?format=json also works (documented in the README).
    fields = base_fields(ts=ts, assurance="hardware")
    status, hdrs, body = hit("/level/2?format=json", fields)
    check("B ?format=json on /level/2 (no Accept header) -> JSON",
          status == 200 and _json_ok(body), f"HTTP {status}")

    # A browser-style Accept header must NOT flip the dashboard to JSON.
    status, hdrs, body = hit("/", fields,
                             extra_headers=[("Accept",
                                             "text/html,application/xhtml+xml,"
                                             "application/xml;q=0.9,*/*;q=0.8")])
    check("B browser Accept -> HTML (not JSON)",
          status == 200 and "<!doctype html>" in body.lower()
          and "GATEWAY-AUTHENTICATED" in body, f"HTTP {status}")


def _json_ok(body):
    try:
        json.loads(body)
        return True
    except json.JSONDecodeError:
        return False


def scenario_c_spoof_rejected():
    print("\n── C. Spoof rejection (invalid HMAC + Assurance: 4) ──")
    ts = iso(time.time())
    fields = base_fields(ts=ts, assurance="4")  # claims the top level
    for gate in ("1", "2", "3", "4"):
        # Forged secret -> HMAC mismatch.
        status, hdrs, body = hit(f"/level/{gate}", fields, secret="0" * 64)
        ok = (status == 403 and "DENIED" in body
              and "signature not verified" in body)
        check(f"C forged-secret /level/{gate} -> 403 (spoof never trusted)",
              ok, f"HTTP {status}")
        # Missing signature entirely.
        fields_nosig = dict(fields)
        status, hdrs, body = hit(f"/level/{gate}", fields_nosig,
                                 sig_override="")
        ok = (status == 403 and "DENIED" in body
              and "signature not verified" in body)
        check(f"C missing-signature /level/{gate} -> 403", ok, f"HTTP {status}")
        # Truncated/garbage signature.
        status, hdrs, body = hit(f"/level/{gate}", fields, sig_override="deadbeef")
        ok = (status == 403 and "DENIED" in body
              and "signature not verified" in body)
        check(f"C garbage-signature /level/{gate} -> 403", ok, f"HTTP {status}")

    # JSON mode mirrors the same rejection.
    status, hdrs, body = hit("/level/4", fields, secret="0" * 64,
                             accept_json=True)
    try:
        payload = json.loads(body)
        ok = (status == 403
              and payload["status"] == "denied_signature_unverified"
              and payload["signature_valid"] is False)
    except (json.JSONDecodeError, KeyError):
        ok = False
    check("C forged-secret /level/4 JSON -> 403 denied_signature_unverified",
          ok, f"HTTP {status}")


def scenario_d_crypto_badge():
    print("\n── D. Post-Quantum crypto suite badge ──")
    ts = iso(time.time())

    # 0x0002 -> Hybrid PQ badge on the HTML dashboard.
    fields = base_fields(ts=ts, assurance="hardware")
    status, _, body = hit("/", fields,
                          extra_headers=[("X-ZTLP-Crypto-Suite", "0x0002")])
    check("D1 0x0002 -> Hybrid PQ ML-KEM-768 badge (HTML)",
          status == 200 and "X25519+ML-KEM-768 Hybrid PQ" in body,
          f"HTTP {status}")

    # JSON dashboard reports the suite badge too.
    status, _, body = hit("/", fields, accept_json=True,
                          extra_headers=[("X-ZTLP-Crypto-Suite", "0x0002")])
    try:
        payload = json.loads(body)
        ok = (payload["crypto_suite"]["raw"] == "0x0002"
              and "X25519+ML-KEM-768 Hybrid PQ" in payload["crypto_suite"]["badge"]
              and payload["crypto_suite"]["reported"] is True)
    except (json.JSONDecodeError, KeyError):
        ok = False
    check("D2 0x0002 -> badge in JSON crypto_suite", ok, f"HTTP {status}")

    # 0x0001 -> classic badge.
    status, _, body = hit("/", fields,
                          extra_headers=[("X-ZTLP-Crypto-Suite", "0x0001")])
    check("D3 0x0001 -> Classic X25519 badge",
          status == 200 and "0x0001 (Classic X25519)" in body, f"HTTP {status}")

    # Absent -> "Not reported by gateway".
    status, _, body = hit("/", fields)
    check("D4 absent suite -> 'Not reported by gateway'",
          status == 200 and "Not reported by gateway" in body, f"HTTP {status}")

    # The suite header is NOT signed: adding it must not break the 8-field
    # HMAC (a request signed WITHOUT the suite still verifies when the suite
    # is present, and vice versa).
    fields_nosuite = base_fields(ts=ts, assurance="hardware")
    status, _, body = hit("/", fields_nosuite,
                          extra_headers=[("X-ZTLP-Crypto-Suite", "0x0002")])
    check("D5 suite header unsigned — valid sig still verifies",
          status == 200 and "signature VALID" in body and "GATEWAY-AUTHENTICATED" in body,
          f"HTTP {status}")


def scenario_e_presence_challenge():
    print("\n── E. HTTP 428 presence challenge shape ──")
    ts = iso(time.time())
    fields = base_fields(ts=ts, assurance="hardware")  # level 2 < 3
    status, hdrs, body = hit("/level/3", fields)
    pr = hdrs.get("x-ztlp-presence-required", "")
    ok = (status == 428
          and pr == "level=3; reason=presence_required"
          and "PRECONDITION REQUIRED" in body
          and "Touch ID" in body and "Windows Hello" in body)
    check("E1 /level/3 at level 2 -> 428 + presence header + guidance body",
          ok, f"HTTP {status} header={pr!r}")

    # JSON 428 carries the structured presence_required block.
    status, hdrs, body = hit("/level/3", fields, accept_json=True)
    try:
        payload = json.loads(body)
        ok = (status == 428
              and payload["status"] == "presence_required"
              and payload["presence_required"]["reason"] == "presence_required"
              and set(payload["presence_required"]["methods"]) ==
                  {"touchid", "windows_hello", "yubikey_tap"})
    except (json.JSONDecodeError, KeyError):
        ok = False
    check("E2 /level/3 JSON 428 presence_required block", ok, f"HTTP {status}")


def scenario_f_regressions():
    """Regression tests for the PR #194 review fixes (case-insensitive
    header handling, canonical KeyAssurance wire values, Accept: */* -> HTML,
    HTML-escaped crypto-suite header, no signature-oracle leak)."""
    print("\n── F. PR #194 review regressions ──")
    ts = iso(time.time())

    # F1: lowercase x-ztlp-assurance resolves exactly like Title-Case
    # (both in the /level gate AND on the dashboard badge).
    fields = base_fields(ts=ts, assurance="hardware")
    lines = [f"GET /level/2 HTTP/1.1", "Host: 127.0.0.1"]
    for k, v in fields.items():
        lines.append(f"{k}: {v}")
    lines.append(f"X-ZTLP-Signature: {sign(fields, SECRET)}")
    lines.append("x-ztlp-assurance: hardware")  # duplicate, lowercase
    lines.append("x-ztlp-crypto-suite: 0x0002")
    lines.append("Connection: close")
    lines.append("")
    lines.append("")
    status, hdrs, body = raw_request("\r\n".join(lines))
    check("F1 lowercase x-ztlp-assurance /level/2 -> 200", status == 200,
          f"HTTP {status}")

    # F2: canonical KeyAssurance::as_wire_str values yubikey / fido2 map to
    # the hardware tier (level 2): /level/1 and /level/2 pass.
    for assurance, label in (("yubikey", "yubikey"), ("fido2", "fido2")):
        fields = base_fields(ts=ts, assurance=assurance)
        status, _, _ = hit("/level/2", fields)
        check(f"F2 canonical {label} maps to hardware tier -> /level/2 = 200",
              status == 200, f"HTTP {status}")
        status, _, _ = hit("/level/3", fields)
        check(f"F2 canonical {label} is NOT presence-attested -> /level/3 = 428",
              status == 428, f"HTTP {status}")

    # F3: Accept: */* keeps the HTML default (only explicit
    # application/json or ?format=json flips to JSON).
    fields = base_fields(ts=ts, assurance="hardware")
    status, hdrs, body = hit("/", fields,
                             extra_headers=[("Accept", "*/*")])
    check("F3 Accept: */* -> HTML (not JSON)",
          status == 200 and hdrs.get("content-type", "").startswith("text/html")
          and "<!doctype html>" in body.lower(),
          f"HTTP {status} ct={hdrs.get('content-type', '')!r}")

    # F4: an XSS probe in X-ZTLP-Crypto-Suite is HTML-escaped everywhere —
    # raw <script> never appears; the escaped entity does.
    xss = "<script>alert(1)</script>"
    fields = base_fields(ts=ts, assurance="hardware")
    status, _, body = hit("/", fields,
                          extra_headers=[("X-ZTLP-Crypto-Suite", xss)])
    check("F4 <script> in X-ZTLP-Crypto-Suite is HTML-escaped (dashboard)",
          status == 200 and "<script>alert(1)</script>" not in body
          and "&lt;script&gt;" in body,
          f"HTTP {status}")
    # ... and an XSS probe in X-ZTLP-Assurance is escaped in the dashboard
    # header table + banner too.
    xss_assurance = "<img src=x onerror=alert(1)>"
    status, _, body = hit("/", base_fields(ts=ts, assurance=xss_assurance))
    check("F4 <img onerror> in X-ZTLP-Assurance is HTML-escaped (dashboard)",
          status == 200 and xss_assurance not in body
          and "&lt;img" in body,
          f"HTTP {status}")

    # F5: an HMAC mismatch must NOT leak the computed expected digest —
    # no signature-oracle in either the HTML or the JSON failure response.
    fields = base_fields(ts=ts, assurance="4")
    status, _, body = hit("/level/1", fields, secret="0" * 64)
    check("F5 HMAC mismatch HTML -> no expected=<hex> leak",
          status == 403 and "HMAC mismatch" in body
          and "expected=" not in body,
          f"HTTP {status}")
    status, _, body = hit("/level/1", fields, secret="0" * 64,
                          accept_json=True)
    check("F5 HMAC mismatch JSON -> no expected=<hex> leak",
          status == 403 and "expected=" not in body,
          f"HTTP {status}")
    # Dashboard path: same rule (detail is generic, no computed MAC).
    status, _, body = hit("/", fields, secret="0" * 64)
    check("F5 HMAC mismatch dashboard -> no expected=<hex> leak",
          status == 200 and "expected=" not in body
          and "HMAC mismatch" in body,
          f"HTTP {status}")


def main():
    proc = start_server()
    try:
        print(f"[verify] app.py listening on 127.0.0.1:{PORT} "
              f"(secret + audience configured)")
        scenario_a_signature_contract()
        scenario_b_levels()
        scenario_c_spoof_rejected()
        scenario_d_crypto_badge()
        scenario_e_presence_challenge()
        scenario_f_regressions()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()

    passed = sum(results)
    total = len(results)
    print(f"\n{passed}/{total} checks passed")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())