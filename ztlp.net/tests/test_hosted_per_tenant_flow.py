"""Acceptance tests for F-2: Launch signup/claim/provision wired to per-tenant NS+Relay+Admin+Whoami."""

from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest
from unittest import mock
from urllib.parse import parse_qs, urlencode, urlparse

from launch_app.app import LaunchApp, generate_enrollment_token_uri


def _wsgi_environ(
    method: str,
    path: str,
    *,
    query: str = "",
    body: bytes = b"",
    host: str = "www.ztlp.net",
    proto: str = "https",
) -> dict:
    import io

    return {
        "REQUEST_METHOD": method,
        "PATH_INFO": path,
        "QUERY_STRING": query,
        "HTTP_HOST": host,
        "HTTP_X_FORWARDED_PROTO": proto,
        "wsgi.url_scheme": "http",
        "CONTENT_TYPE": "application/x-www-form-urlencoded",
        "CONTENT_LENGTH": str(len(body)),
        "wsgi.input": io.BytesIO(body),
        "REMOTE_ADDR": "198.51.100.10",
    }


class HostedPerTenantFlowTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "launch.sqlite3")
        self.instance_root = os.path.join(self.tmpdir.name, "instances")
        os.makedirs(self.instance_root, exist_ok=True)
        self.env_patch = mock.patch.dict(
            os.environ,
            {
                "LAUNCH_DB_PATH": self.db_path,
                "LAUNCH_INSTANCE_ROOT": self.instance_root,
                "LAUNCH_HOSTED_MODE": "per_tenant",
                "LAUNCH_PUBLIC_IP": "44.230.7.100",
                "LAUNCH_UDP_POOL_START": "24100",
                "LAUNCH_UDP_POOL_END": "24199",
                "LAUNCH_REFERRAL_REQUIRED": "0",
                "LAUNCH_REQUIRE_POW": "0",
                "LAUNCH_TOKEN_SECRET": "test-launch-secret-f2",  # gitleaks:allow
            },
            clear=False,
        )
        self.env_patch.start()
        self.app = LaunchApp(
            db_path=self.db_path,
            token_secret="test-launch-secret-f2",  # gitleaks:allow
            require_pow=False,
            referrals_required=False,
        )

    def tearDown(self) -> None:
        self.env_patch.stop()
        self.tmpdir.cleanup()

    def _create_onboarding_and_token(self, org: str, zone: str, email: str) -> str:
        # Submit /start with POW + referral disabled to get a real claim token
        body = urlencode(
            {
                "organization_name": org,
                "admin_name": "Alice Admin",
                "admin_email": email,
                "zone": zone,
            }
        ).encode("utf-8")
        status, _ctype, html = self.app.handle_start(_wsgi_environ("POST", "/start", body=body))
        self.assertIn(status.value, (200, 201), html[:400])
        import re

        m = re.search(r"/claim\?token=([A-Za-z0-9_-]+)", html)
        assert m is not None, f"claim token not found in /start response: {html[:500]}"
        return m.group(1)

    def test_claim_launch_provisions_isolated_per_tenant_stack_with_unique_ports_and_signed_token(self) -> None:
        tok1 = self._create_onboarding_and_token("Acme Corp", "acme.ztlp", "alice@acme.example")
        tok2 = self._create_onboarding_and_token("Bravo LLC", "bravo.ztlp", "bob@bravo.example")

        compose_calls = []

        def fake_run(cmd, cwd=None, **kwargs):
            compose_calls.append((list(cmd), cwd))
            return mock.Mock(returncode=0, stdout="ok", stderr="")

        pubkey1 = "a" * 64
        with mock.patch("subprocess.run", side_effect=fake_run):
            st1, _, html1 = self.app.handle_claim_launch(
                _wsgi_environ(
                    "POST",
                    "/claim/launch",
                    body=urlencode({"token": tok1, "pubkey_hex": pubkey1}).encode("utf-8"),
                )
            )
            st2, _, html2 = self.app.handle_claim_launch(
                _wsgi_environ(
                    "POST",
                    "/claim/launch",
                    body=urlencode({"token": tok2, "pubkey_hex": ""}).encode("utf-8"),
                )
            )

        self.assertEqual(st1.value, 200)
        self.assertEqual(st2.value, 200)

        # Two distinct docker compose up -d calls in two distinct tenant dirs
        self.assertGreaterEqual(len(compose_calls), 2)
        dir1 = os.path.join(self.instance_root, "acme-corp")
        dir2 = os.path.join(self.instance_root, "bravo-llc")
        self.assertTrue(os.path.exists(os.path.join(dir1, "docker-compose.yml")))
        self.assertTrue(os.path.exists(os.path.join(dir2, "docker-compose.yml")))

        # Verify tenant 1 compose has all 8 services + admin pubkey SSO mapping + allocated ports 24100/24101
        compose1 = open(os.path.join(dir1, "docker-compose.yml"), encoding="utf-8").read()
        for svc in ("ns:", "relay:", "db:", "admin-web:", "admin-jobs:", "admin-gateway:", "whoami:", "whoami-gateway:"):
            self.assertIn(f"  {svc}", compose1)
        self.assertIn('"24100:23096/udp"', compose1)
        self.assertIn('"24101:23095/udp"', compose1)
        self.assertIn(f"{pubkey1}=alice", compose1)

        # Verify tenant 2 got the NEXT non-overlapping port pair 24102/24103
        compose2 = open(os.path.join(dir2, "docker-compose.yml"), encoding="utf-8").read()
        self.assertIn('"24102:23096/udp"', compose2)
        self.assertIn('"24103:23095/udp"', compose2)

        # Verify onboarding_requests DB rows point at EACH tenant's OWN NS + Relay + admin.<zone>
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        r1 = conn.execute("SELECT * FROM onboarding_requests WHERE zone = 'acme.ztlp'").fetchone()
        r2 = conn.execute("SELECT * FROM onboarding_requests WHERE zone = 'bravo.ztlp'").fetchone()
        conn.close()

        self.assertEqual(r1["bootstrap_service_name"], "admin.acme.ztlp")
        self.assertEqual(r1["ns_server"], "44.230.7.100:24100")
        self.assertEqual(r1["bootstrap_listener_addr"], "44.230.7.100:24101")

        self.assertEqual(r2["bootstrap_service_name"], "admin.bravo.ztlp")
        self.assertEqual(r2["ns_server"], "44.230.7.100:24102")
        self.assertEqual(r2["bootstrap_listener_addr"], "44.230.7.100:24103")

        # Enrollment token URI must embed tenant's own NS + Relay AND be HMAC-signed (nonce + mac present)
        parsed1 = urlparse(r1["enrollment_token_uri"])
        q1 = parse_qs(parsed1.query)
        self.assertEqual(q1.get("zone"), ["acme.ztlp"])
        self.assertEqual(q1.get("ns"), ["44.230.7.100:24100"])
        self.assertEqual(q1.get("relay"), ["44.230.7.100:24101"])
        self.assertIn("nonce", q1)
        self.assertIn("mac", q1)

        # Claim page must show BOTH admin.acme.ztlp and whoami.acme.ztlp
        self.assertIn("admin.acme.ztlp", html1)
        self.assertIn("whoami.acme.ztlp", html1)
        self.assertIn("44.230.7.100:24100", html1)

    def test_generate_enrollment_token_uri_accepts_explicit_per_tenant_secret(self) -> None:
        import datetime as dt

        secret_hex = "11" * 32
        with mock.patch.dict(os.environ, {"ZTLP_ENROLLMENT_SECRET": ""}, clear=False):
            uri = generate_enrollment_token_uri(
                zone="acme.ztlp",
                ns_server="44.230.7.100:24100",
                expires_at=dt.datetime(2026, 12, 17, 0, 0, 0, tzinfo=dt.timezone.utc),
                secret_hex="",
                enrollment_secret_hex=secret_hex,
                relay_addr="44.230.7.100:24101",
            )
        q = parse_qs(urlparse(uri).query)
        self.assertIn("nonce", q)
        self.assertIn("mac", q)
        self.assertEqual(len(q["mac"][0]), 64)

    def test_post_provision_admin_pubkey_bind_updates_tenant_compose_and_restarts_admin_gateway(self) -> None:
        tok = self._create_onboarding_and_token("Gamma Inc", "gamma.ztlp", "carol@gamma.example")
        compose_calls = []

        def fake_run(cmd, cwd=None, **kwargs):
            compose_calls.append((list(cmd), cwd))
            return mock.Mock(returncode=0, stdout="ok", stderr="")

        with mock.patch("subprocess.run", side_effect=fake_run):
            self.app.handle_claim_launch(
                _wsgi_environ(
                    "POST",
                    "/claim/launch",
                    body=urlencode({"token": tok, "pubkey_hex": ""}).encode("utf-8"),
                )
            )
            new_pub = "b" * 64
            st, _ct, body = self.app.handle_admin_pubkey(
                _wsgi_environ(
                    "POST",
                    "/api/admin-pubkey",
                    body=urlencode({"token": tok, "pubkey_hex": new_pub}).encode("utf-8"),
                )
            )

        self.assertEqual(st.value, 200, body)
        compose_path = os.path.join(self.instance_root, "gamma-inc", "docker-compose.yml")
        compose_text = open(compose_path, encoding="utf-8").read()
        self.assertIn(f"{new_pub}=carol", compose_text)
        # Must have recreated admin-gateway (not legacy 'gateway')
        recreate_cmds = [cmd for cmd, _cwd in compose_calls if "admin-gateway" in cmd]
        self.assertTrue(recreate_cmds, f"expected admin-gateway recreate call, got: {compose_calls}")


if __name__ == "__main__":
    unittest.main()
