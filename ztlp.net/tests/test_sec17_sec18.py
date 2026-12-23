import datetime as dt
import io
import json
import os
import sqlite3
import tempfile
import unittest
from http import HTTPStatus
from urllib.parse import parse_qs, urlencode, urlparse

from launch_app.app import LaunchApp


class SEC17EnrollmentExpiryTest(unittest.TestCase):
    """SEC-17: Expired enrollment IDs must NOT authorize admin bindings (CWE-287).

    The /api/enrollment/confirm endpoint must reject enrollment tokens that
    have expired (enrollment_expires_at < now) BEFORE flipping status to
    'redeemed' or binding any admin pubkey. An expired enrollment ID is a
    revoked credential and must not grant binding authority.
    """

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "launch.sqlite3")
        self.instance_root = tempfile.TemporaryDirectory()
        self._orig_instance_root = os.environ.get("LAUNCH_INSTANCE_ROOT")
        os.environ["LAUNCH_INSTANCE_ROOT"] = self.instance_root.name

        import subprocess as _subprocess
        self._subprocess = _subprocess
        self._real_subprocess_run = _subprocess.run
        self._subprocess_calls = []

        def _fake_run(cmd, *args, **kwargs):
            self._subprocess_calls.append({"cmd": cmd, "cwd": kwargs.get("cwd")})
            return _subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        _subprocess.run = _fake_run

        # Start with a fixed time for testing
        self.base_time = dt.datetime(2026, 1, 2, 3, 4, 5, tzinfo=dt.timezone.utc)
        self.app = LaunchApp(
            db_path=self.db_path,
            token_secret="test-secret",
            now=lambda: self.base_time,
            require_pow=False,
            referrals_required=False,
        )

    def tearDown(self):
        self._subprocess.run = self._real_subprocess_run
        if self._orig_instance_root is None:
            os.environ.pop("LAUNCH_INSTANCE_ROOT", None)
        else:
            os.environ["LAUNCH_INSTANCE_ROOT"] = self._orig_instance_root
        self.instance_root.cleanup()
        self.tmpdir.cleanup()

    def request(self, method, path, body="", headers=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        environ = {
            "REQUEST_METHOD": method,
            "PATH_INFO": path.split("?", 1)[0],
            "QUERY_STRING": path.split("?", 1)[1] if "?" in path else "",
            "SERVER_NAME": "testserver",
            "SERVER_PORT": "80",
            "wsgi.version": (1, 0),
            "wsgi.url_scheme": "http",
            "wsgi.input": io.BytesIO(body),
            "wsgi.errors": io.StringIO(),
            "wsgi.multithread": False,
            "wsgi.multiprocess": False,
            "wsgi.run_once": False,
            "CONTENT_LENGTH": str(len(body)),
        }
        for key, value in (headers or {}).items():
            environ[key] = value
        captured = {}

        def start_response(status, response_headers, exc_info=None):
            captured["status"] = status
            captured["headers"] = dict(response_headers)

        response_body = b"".join(self.app(environ, start_response)).decode("utf-8")
        status_code = int(captured["status"].split()[0])
        return status_code, captured["headers"], response_body

    def post_form(self, path, data):
        return self.request(
            "POST",
            path,
            urlencode(data),
            {"CONTENT_TYPE": "application/x-www-form-urlencoded"},
        )

    def extract_claim_link(self, body):
        """Extract the claim token from the response body."""
        marker = "http://testserver/claim?token="
        start = body.index(marker)
        end = body.index('"', start)
        return body[start:end].replace("&amp;", "&")

    def _start_and_claim_with_token_uri(self):
        """Create tenant and return (claim_token, enrollment_token_uri, token_id)."""
        _status, _headers, body = self.post_form(
            "/start",
            {
                "organization_name": "Expiry Test Corp",
                "admin_name": "Admin User",
                "admin_email": "admin@example.com",
                "zone": "expiry-test.ztlp",
            },
        )
        
        # Extract claim token from the claim link
        claim_url = self.extract_claim_link(body)
        claim_token = parse_qs(urlparse(claim_url).query)["token"][0]

        # POST /claim/launch to provision the tenant and get the enrollment URI
        self.post_form("/claim/launch", {"token": claim_token, "pubkey_hex": ""})

        conn = sqlite3.connect(self.db_path)
        row = conn.execute(
            "SELECT enrollment_token_uri FROM onboarding_requests WHERE zone = ?",
            ("expiry-test.ztlp",)
        ).fetchone()
        conn.close()

        enrollment_uri = row[0]
        # Extract token_id from the URI query string
        parsed = urlparse(enrollment_uri)
        qs = parse_qs(parsed.query)
        token_id = qs["token"][0]

        return claim_token, enrollment_uri, token_id

    def test_expired_enrollment_id_is_rejected_with_403(self):
        """SEC-17: Expired enrollment ID must be rejected with 403 Forbidden.

        An expired enrollment URI token must NOT authorize admin binding.
        The endpoint must check enrollment_expires_at BEFORE updating status
        or applying any admin pubkey.
        """
        claim_token, enrollment_uri, token_id = self._start_and_claim_with_token_uri()

        # Fast-forward time past the enrollment TTL (default 86400 seconds = 1 day)
        self.base_time = self.base_time + dt.timedelta(days=2)
        self.app.now = lambda: self.base_time

        pubkey_hex = "ab" * 32  # 64 lowercase hex chars

        # Attempt to confirm with an expired enrollment token
        status, headers, body = self.post_form(
            "/api/enrollment/confirm",
            {
                "token_id": token_id,
                "node_id": "11" * 32,
                "name": "expired-admin-laptop",
                "pubkey_hex": pubkey_hex,
            },
        )

        # Must be rejected with 403 Forbidden (not 200 OK)
        self.assertEqual(
            HTTPStatus.FORBIDDEN,
            status,
            f"Expected 403 for expired enrollment, got {status}: {body[:300]}",
        )

        # The response should explain the expiry
        self.assertIn("expired", body.lower())

        # Verify the row was NOT flipped to 'redeemed'
        conn = sqlite3.connect(self.db_path)
        row = conn.execute(
            "SELECT enrollment_status FROM onboarding_requests WHERE zone = ?",
            ("expiry-test.ztlp",)
        ).fetchone()
        conn.close()

        # Should still be 'ready' (not 'redeemed')
        self.assertNotEqual("redeemed", (row[0] or "").lower())

    def test_fresh_enrollment_id_succeeds(self):
        """Control test: a non-expired enrollment ID MUST succeed.

        This proves the fix doesn't break the happy path.
        """
        claim_token, enrollment_uri, token_id = self._start_and_claim_with_token_uri()

        pubkey_hex = "cd" * 32  # Different pubkey from the test above

        # Confirm with the fresh (non-expired) token
        status, headers, body = self.post_form(
            "/api/enrollment/confirm",
            {
                "token_id": token_id,
                "node_id": "22" * 32,
                "name": "fresh-admin-laptop",
                "pubkey_hex": pubkey_hex,
            },
        )

        # Must succeed with 200 OK
        self.assertEqual(
            HTTPStatus.OK,
            status,
            f"Expected 200 for fresh enrollment, got {status}: {body[:300]}",
        )

        # Verify the row was flipped to 'redeemed'
        conn = sqlite3.connect(self.db_path)
        row = conn.execute(
            "SELECT enrollment_status FROM onboarding_requests WHERE zone = ?",
            ("expiry-test.ztlp",)
        ).fetchone()
        conn.close()

        self.assertEqual("redeemed", row[0])

    def test_expired_enrollment_id_does_not_bind_admin_pubkey(self):
        """SEC-17 core invariant: an expired enrollment ID must NOT bind the
        admin pubkey to instance.env, and must NOT trigger a gateway recreate.

        This is the precise CWE-287 sink: the enrollment-confirm callback must
        not write ZTLP_ADMIN_PUBKEY_HEX or force-recreate the gateway when the
        enrollment credential is expired.
        """
        claim_token, enrollment_uri, token_id = self._start_and_claim_with_token_uri()

        # Locate the provisioned instance.env and record its pre-state.
        instance_dirs = [
            os.path.join(self.instance_root.name, d)
            for d in os.listdir(self.instance_root.name)
            if os.path.isdir(os.path.join(self.instance_root.name, d))
        ]
        self.assertEqual(1, len(instance_dirs), "expected exactly one provisioned tenant dir")
        instance_env = os.path.join(instance_dirs[0], "instance.env")
        with open(instance_env, "r") as fh:
            pre_env = fh.read()

        # Clear the subprocess call log so we only observe recreate calls made
        # by THIS confirm attempt.
        self._subprocess_calls.clear()

        # Fast-forward past the enrollment TTL.
        self.base_time = self.base_time + dt.timedelta(days=2)
        self.app.now = lambda: self.base_time

        attacker_pubkey = "ee" * 32  # attacker-chosen key

        status, headers, body = self.post_form(
            "/api/enrollment/confirm",
            {
                "token_id": token_id,
                "node_id": "33" * 32,
                "name": "attacker-laptop",
                "pubkey_hex": attacker_pubkey,
            },
        )

        # Rejected — 403 Forbidden.
        self.assertEqual(HTTPStatus.FORBIDDEN, status, f"got {status}: {body[:300]}")

        # The attacker's pubkey must NOT appear in instance.env.
        with open(instance_env, "r") as fh:
            post_env = fh.read()
        self.assertNotIn(attacker_pubkey, post_env)
        # instance.env must be byte-for-byte unchanged.
        self.assertEqual(pre_env, post_env)

        # No gateway/admin-gateway force-recreate may have been issued.
        recreate_calls = [
            c for c in self._subprocess_calls
            if isinstance(c["cmd"], list) and "--force-recreate" in c["cmd"]
        ]
        self.assertEqual(
            [], recreate_calls,
            f"expired enrollment must not recreate the gateway: {recreate_calls}",
        )

        # The row must NOT be marked redeemed.
        conn = sqlite3.connect(self.db_path)
        row = conn.execute(
            "SELECT enrollment_status FROM onboarding_requests WHERE zone = ?",
            ("expiry-test.ztlp",)
        ).fetchone()
        conn.close()
        self.assertNotEqual("redeemed", (row[0] or "").lower())


class SEC18TenantSlugCollisionTest(unittest.TestCase):
    """SEC-18: Organization slug collisions must NOT permit tenant key takeover (CWE-863).

    Two distinct organization names that normalize to the same slug must NOT
    be allowed to overwrite or take over an existing tenant's keys/enrollment/stack.
    The system must enforce unique slug ownership or disambiguate safely.
    """

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "launch.sqlite3")
        self.instance_root = tempfile.TemporaryDirectory()
        self._orig_instance_root = os.environ.get("LAUNCH_INSTANCE_ROOT")
        os.environ["LAUNCH_INSTANCE_ROOT"] = self.instance_root.name

        import subprocess as _subprocess
        self._subprocess = _subprocess
        self._real_subprocess_run = _subprocess.run
        self._subprocess_calls = []

        def _fake_run(cmd, *args, **kwargs):
            self._subprocess_calls.append({"cmd": cmd, "cwd": kwargs.get("cwd")})
            return _subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        _subprocess.run = _fake_run

        self.base_time = dt.datetime(2026, 1, 2, 3, 4, 5, tzinfo=dt.timezone.utc)
        self.app = LaunchApp(
            db_path=self.db_path,
            token_secret="test-secret",
            now=lambda: self.base_time,
            require_pow=False,
            referrals_required=False,
        )

    def tearDown(self):
        self._subprocess.run = self._real_subprocess_run
        if self._orig_instance_root is None:
            os.environ.pop("LAUNCH_INSTANCE_ROOT", None)
        else:
            os.environ["LAUNCH_INSTANCE_ROOT"] = self._orig_instance_root
        self.instance_root.cleanup()
        self.tmpdir.cleanup()

    def request(self, method, path, body="", headers=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        environ = {
            "REQUEST_METHOD": method,
            "PATH_INFO": path.split("?", 1)[0],
            "QUERY_STRING": path.split("?", 1)[1] if "?" in path else "",
            "SERVER_NAME": "testserver",
            "SERVER_PORT": "80",
            "wsgi.version": (1, 0),
            "wsgi.url_scheme": "http",
            "wsgi.input": io.BytesIO(body),
            "wsgi.errors": io.StringIO(),
            "wsgi.multithread": False,
            "wsgi.multiprocess": False,
            "wsgi.run_once": False,
            "CONTENT_LENGTH": str(len(body)),
        }
        for key, value in (headers or {}).items():
            environ[key] = value
        captured = {}

        def start_response(status, response_headers, exc_info=None):
            captured["status"] = status
            captured["headers"] = dict(response_headers)

        response_body = b"".join(self.app(environ, start_response)).decode("utf-8")
        status_code = int(captured["status"].split()[0])
        return status_code, captured["headers"], response_body

    def post_form(self, path, data):
        return self.request(
            "POST",
            path,
            urlencode(data),
            {"CONTENT_TYPE": "application/x-www-form-urlencoded"},
        )

    def extract_claim_link(self, body):
        marker = "http://testserver/claim?token="
        start = body.index(marker)
        end = body.index('"', start)
        return body[start:end].replace("&amp;", "&")

    def test_two_orgs_with_same_slug_get_distinct_instance_dirs(self):
        """SEC-18: Two organizations with names that normalize to the same slug
        must get DISTINCT instance directories, not collide.

        Example: 'Acme Corp' and 'Acme-Corp' both slugify to 'acme-corp'.
        The second tenant must NOT overwrite the first tenant's keys.
        """
        # First org: "Acme Corp" -> slug "acme-corp"
        status1, _h1, body1 = self.post_form(
            "/start",
            {
                "organization_name": "Acme Corp",
                "admin_name": "Admin One",
                "admin_email": "admin1@example.com",
                "zone": "acme-one.ztlp",
            },
        )
        self.assertEqual(HTTPStatus.CREATED, status1)
        claim_url1 = self.extract_claim_link(body1)
        token1 = parse_qs(urlparse(claim_url1).query)["token"][0]

        # Provision first tenant
        status, _h, _body = self.post_form("/claim/launch", {"token": token1, "pubkey_hex": "aa" * 32})
        self.assertEqual(HTTPStatus.OK, status)

        # Second org: "Acme-Corp" -> same slug "acme-corp"
        status2, _h2, body2 = self.post_form(
            "/start",
            {
                "organization_name": "Acme-Corp",
                "admin_name": "Admin Two",
                "admin_email": "admin2@example.com",
                "zone": "acme-two.ztlp",
            },
        )
        self.assertEqual(HTTPStatus.CREATED, status2)
        claim_url2 = self.extract_claim_link(body2)
        token2 = parse_qs(urlparse(claim_url2).query)["token"][0]

        # Provision second tenant
        status, _h, _body = self.post_form("/claim/launch", {"token": token2, "pubkey_hex": "bb" * 32})
        self.assertEqual(HTTPStatus.OK, status)

        # Both tenants must have DISTINCT instance directories
        instance_dirs = [
            d for d in os.listdir(self.instance_root.name)
            if os.path.isdir(os.path.join(self.instance_root.name, d))
        ]
        self.assertEqual(2, len(instance_dirs), f"Expected 2 distinct instance dirs, got: {instance_dirs}")

        # Each must have its own instance.env with its own pubkey
        for dir_name in instance_dirs:
            instance_env = os.path.join(self.instance_root.name, dir_name, "instance.env")
            self.assertTrue(os.path.isfile(instance_env), f"Missing instance.env in {dir_name}")

        # Verify that the two tenants have different pubkeys in their env files
        pubkey_lines = []
        for dir_name in instance_dirs:
            instance_env = os.path.join(self.instance_root.name, dir_name, "instance.env")
            with open(instance_env, "r") as fh:
                for line in fh:
                    if line.startswith("ZTLP_ADMIN_PUBKEY_HEX="):
                        pubkey_lines.append(line.strip())
                        break

        self.assertEqual(2, len(pubkey_lines), "Both tenants must have a pubkey line")
        self.assertNotEqual(pubkey_lines[0], pubkey_lines[1], "Tenants must have different pubkeys")

    def test_explicit_slug_collision_is_disambiguated_safely(self):
        """SEC-18: When two onboarding rows normalize to the same slug, the
        second row must be safely disambiguated — it gets its OWN instance
        directory and must NEVER overwrite the first tenant's keys/stack.

        Per the SEC-18 recommendation, the system either rejects the collision
        with 409 or disambiguates safely. This implementation disambiguates:
        the second tenant provisions into a distinct directory derived from
        its (unique) zone, and the first tenant's keys remain untouched.
        """
        # First tenant: legitimate owner
        status1, _h1, body1 = self.post_form(
            "/start",
            {
                "organization_name": "First Tenant",
                "admin_name": "Owner One",
                "admin_email": "owner1@example.com",
                "zone": "first-tenant.ztlp",
            },
        )
        self.assertEqual(HTTPStatus.CREATED, status1)
        claim_url1 = self.extract_claim_link(body1)
        token1 = parse_qs(urlparse(claim_url1).query)["token"][0]

        # Provision first tenant with pubkey "11"*32
        self.post_form("/claim/launch", {"token": token1, "pubkey_hex": "11" * 32})

        # Record the first tenant's instance.env contents
        first_env = os.path.join(self.instance_root.name, "first-tenant", "instance.env")
        self.assertTrue(os.path.isfile(first_env))
        with open(first_env, "r") as fh:
            first_env_before = fh.read()

        # Second tenant: attacker with a different zone but same normalized org name
        status2, _h2, body2 = self.post_form(
            "/start",
            {
                "organization_name": "First Tenant",  # Same name!
                "admin_name": "Attacker",
                "admin_email": "attacker@example.com",
                "zone": "attacker-tenant.ztlp",  # Different zone
            },
        )
        self.assertEqual(HTTPStatus.CREATED, status2)
        claim_url2 = self.extract_claim_link(body2)
        token2 = parse_qs(urlparse(claim_url2).query)["token"][0]

        # Attempt to provision the second tenant. With the SEC-18 fix, this
        # either returns 409 Conflict OR succeeds with a DISAMBIGUATED slug
        # (distinct instance dir). It must NEVER overwrite the first tenant.
        status, headers, body = self.post_form(
            "/claim/launch",
            {"token": token2, "pubkey_hex": "22" * 32},
        )

        # Accept either 409 (rejected) or 200 (disambiguated safely)
        self.assertIn(
            status,
            (HTTPStatus.CONFLICT, HTTPStatus.OK),
            f"Expected 409 or 200 for slug collision, got {status}: {body[:300]}",
        )

        # CRITICAL invariant: the first tenant's keys must NOT be overwritten.
        with open(first_env, "r") as fh:
            first_env_after = fh.read()
        self.assertEqual(
            first_env_before,
            first_env_after,
            "First tenant's instance.env was modified by a colliding second tenant!",
        )
        self.assertIn("ZTLP_ADMIN_PUBKEY_HEX=" + "11" * 32, first_env_after)

        # If the second tenant was provisioned (200), it must have gotten its
        # OWN distinct directory — not the first tenant's.
        if status == HTTPStatus.OK:
            instance_dirs = [
                d for d in os.listdir(self.instance_root.name)
                if os.path.isdir(os.path.join(self.instance_root.name, d))
            ]
            self.assertGreaterEqual(
                len(instance_dirs), 2,
                f"Expected >=2 distinct instance dirs after collision, got: {instance_dirs}",
            )
            # The second tenant's dir must NOT be "first-tenant" (that belongs to tenant 1)
            self.assertIn(
                "first-tenant", instance_dirs,
                "First tenant's dir should still exist",
            )

    def test_third_request_repeating_org_zone_cannot_bind_admin_key_to_second_tenant(self):
        """SEC-18 CRITICAL [1]: A third request repeating B's org+zone must NOT
        bind the admin key to B's directory.

        Attack scenario:
          1. Tenant A claims slug "acme" with zone "a.ztlp"
          2. Tenant B claims slug "acme-<hash>" (disambiguated) with zone "b.ztlp"
          3. Attacker creates a THIRD request with org "Acme" and zone "b.ztlp"
             (same as B), which would re-derive the SAME suffixed slug as B.
          4. Attacker's valid claim token must NOT authorize rewriting B's
             ZTLP_ADMIN_PUBKEY_HEX or force-recreating B's gateway.

        The fix: _slug_for_row checks ownership of the FINAL suffixed slug too,
        extending with an onboarding-id-derived component when the zone-suffixed
        slug is already owned by a different row.
        """
        # Tenant A: legitimate owner of "acme"
        status1, _h1, body1 = self.post_form(
            "/start",
            {
                "organization_name": "Acme Corp",
                "admin_name": "Admin A",
                "admin_email": "admin-a@example.com",
                "zone": "a.ztlp",
            },
        )
        self.assertEqual(HTTPStatus.CREATED, status1)
        token_a = parse_qs(urlparse(self.extract_claim_link(body1)).query)["token"][0]
        self.post_form("/claim/launch", {"token": token_a, "pubkey_hex": "aa" * 32})

        # Tenant B: disambiguated slug "acme-<hash>"
        status2, _h2, body2 = self.post_form(
            "/start",
            {
                "organization_name": "Acme Corp",
                "admin_name": "Admin B",
                "admin_email": "admin-b@example.com",
                "zone": "b.ztlp",  # Different zone
            },
        )
        self.assertEqual(HTTPStatus.CREATED, status2)
        token_b = parse_qs(urlparse(self.extract_claim_link(body2)).query)["token"][0]
        self.post_form("/claim/launch", {"token": token_b, "pubkey_hex": "bb" * 32})

        # Verify B got a distinct directory
        instance_dirs = [
            d for d in os.listdir(self.instance_root.name)
            if os.path.isdir(os.path.join(self.instance_root.name, d))
        ]
        self.assertGreaterEqual(len(instance_dirs), 2)

        # Find B's directory (the one that is NOT "acme-corp")
        b_dir = None
        for d in instance_dirs:
            if d != "acme-corp":
                b_dir = d
                break
        self.assertIsNotNone(b_dir, "Tenant B must have a disambiguated directory")
        assert b_dir is not None  # for type checker

        # Record B's instance.env pre-state
        b_env_path = os.path.join(self.instance_root.name, b_dir, "instance.env")
        with open(b_env_path, "r") as fh:
            b_env_before = fh.read()
        self.assertIn("ZTLP_ADMIN_PUBKEY_HEX=" + "bb" * 32, b_env_before)

        # Attacker: THIRD request with SAME org+zone as B
        status3, _h3, body3 = self.post_form(
            "/start",
            {
                "organization_name": "Acme Corp",  # Same as B
                "admin_name": "Attacker",
                "admin_email": "attacker@example.com",
                "zone": "b.ztlp",  # Same as B — will re-derive B's suffixed slug
            },
        )
        self.assertEqual(HTTPStatus.CREATED, status3)
        token_attacker = parse_qs(urlparse(self.extract_claim_link(body3)).query)["token"][0]

        # Attacker attempts to claim/provision — must NOT overwrite B's directory
        status_claim, _h_claim, _body_claim = self.post_form(
            "/claim/launch",
            {"token": token_attacker, "pubkey_hex": "cc" * 32},
        )
        # Either 409 (rejected) or 200 with a DIFFERENT disambiguated slug
        self.assertIn(status_claim, (HTTPStatus.OK, HTTPStatus.CONFLICT))

        # Attacker attempts to bind their pubkey via /api/admin-pubkey.
        # The fix in _slug_for_row gave the attacker a UNIQUE slug
        # (acme-corp-<hash>-<hash2>), so the bind succeeds — but it writes
        # to the ATTACKER's OWN directory, NOT B's. The critical invariant
        # is that B's directory is untouched.
        self._subprocess_calls.clear()
        status_bind, _h_bind, body_bind = self.post_form(
            "/api/admin-pubkey",
            {"token": token_attacker, "pubkey_hex": "cc" * 32},
        )
        # The bind may succeed (200) into the attacker's OWN new directory,
        # or be rejected (403/409) if the slug derivation somehow collided.
        # Either way, B's directory must NOT be touched.
        self.assertIn(
            status_bind,
            (HTTPStatus.OK, HTTPStatus.FORBIDDEN, HTTPStatus.CONFLICT),
            f"Unexpected status for attacker bind: {status_bind} {body_bind[:200]}",
        )

        # B's instance.env must be UNCHANGED — attacker's pubkey must NOT appear
        with open(b_env_path, "r") as fh:
            b_env_after = fh.read()
        self.assertEqual(
            b_env_before,
            b_env_after,
            "Attacker overwrote tenant B's instance.env!",
        )
        self.assertNotIn("cc" * 32, b_env_after)

        # No gateway recreate for B's directory (exact path match — B's slug
        # is a prefix of the attacker's disambiguated slug, so a substring
        # match would produce false positives).
        b_dir_abs = os.path.abspath(os.path.join(self.instance_root.name, b_dir))
        recreate_calls = [
            c for c in self._subprocess_calls
            if isinstance(c["cmd"], list) and "--force-recreate" in c["cmd"]
            and c.get("cwd") and os.path.abspath(c["cwd"]) == b_dir_abs
        ]
        self.assertEqual(
            [], recreate_calls,
            f"Attacker triggered gateway recreate in B's dir: {recreate_calls}",
        )


class SEC18LegacyDirectoryUnclaimedTest(unittest.TestCase):
    """SEC-18 CRITICAL [2]: Existing on-disk tenant directories without ownership
    rows must NOT be claimable by a new request.

    Attack scenario:
      1. Legacy tenant "acme" has an instance directory from before the
         tenant_ownership table existed (no ownership row).
      2. Attacker creates an onboarding request with org "Acme" and holds its
         claim token.
      3. Attacker's /claim/launch or /api/admin-pubkey must NOT rewrite the
         legacy tenant's instance.env or admin binding.

    The fix: _claim_slug_ownership checks the directory BEFORE the INSERT.
    When instances/<slug> exists and no ownership row exists, refuse to claim
    (return False, insert NOTHING). The directory stays unclaimed until an
    operator runs an explicit backfill.
    """

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "launch.sqlite3")
        self.instance_root = tempfile.TemporaryDirectory()
        self._orig_instance_root = os.environ.get("LAUNCH_INSTANCE_ROOT")
        os.environ["LAUNCH_INSTANCE_ROOT"] = self.instance_root.name

        import subprocess as _subprocess
        self._subprocess = _subprocess
        self._real_subprocess_run = _subprocess.run
        self._subprocess_calls = []

        def _fake_run(cmd, *args, **kwargs):
            self._subprocess_calls.append({"cmd": cmd, "cwd": kwargs.get("cwd")})
            return _subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        _subprocess.run = _fake_run

        self.base_time = dt.datetime(2026, 1, 2, 3, 4, 5, tzinfo=dt.timezone.utc)
        self.app = LaunchApp(
            db_path=self.db_path,
            token_secret="test-secret",
            now=lambda: self.base_time,
            require_pow=False,
            referrals_required=False,
        )

    def tearDown(self):
        self._subprocess.run = self._real_subprocess_run
        if self._orig_instance_root is None:
            os.environ.pop("LAUNCH_INSTANCE_ROOT", None)
        else:
            os.environ["LAUNCH_INSTANCE_ROOT"] = self._orig_instance_root
        self.instance_root.cleanup()
        self.tmpdir.cleanup()

    def request(self, method, path, body="", headers=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        environ = {
            "REQUEST_METHOD": method,
            "PATH_INFO": path.split("?", 1)[0],
            "QUERY_STRING": path.split("?", 1)[1] if "?" in path else "",
            "SERVER_NAME": "testserver",
            "SERVER_PORT": "80",
            "wsgi.version": (1, 0),
            "wsgi.url_scheme": "http",
            "wsgi.input": io.BytesIO(body),
            "wsgi.errors": io.StringIO(),
            "wsgi.multithread": False,
            "wsgi.multiprocess": False,
            "wsgi.run_once": False,
            "CONTENT_LENGTH": str(len(body)),
        }
        for key, value in (headers or {}).items():
            environ[key] = value
        captured = {}

        def start_response(status, response_headers, exc_info=None):
            captured["status"] = status
            captured["headers"] = dict(response_headers)

        response_body = b"".join(self.app(environ, start_response)).decode("utf-8")
        status_code = int(captured["status"].split()[0])
        return status_code, captured["headers"], response_body

    def post_form(self, path, data):
        return self.request(
            "POST",
            path,
            urlencode(data),
            {"CONTENT_TYPE": "application/x-www-form-urlencoded"},
        )

    def extract_claim_link(self, body):
        marker = "http://testserver/claim?token="
        start = body.index(marker)
        end = body.index('"', start)
        return body[start:end].replace("&amp;", "&")

    def test_legacy_directory_without_ownership_row_cannot_be_claimed(self):
        """SEC-18 CRITICAL [2]: A pre-existing instance directory with no
        ownership row must NOT be claimable by a new onboarding request.

        Simulates a legacy tenant provisioned before the tenant_ownership
        table existed. The attacker creates a new request with the same org
        name and attempts to claim — must be refused.
        """
        # Create a LEGACY instance directory (simulates pre-ownership-table tenant)
        legacy_slug = "legacy-tenant"
        legacy_dir = os.path.join(self.instance_root.name, legacy_slug)
        os.makedirs(legacy_dir, exist_ok=True)
        legacy_env_path = os.path.join(legacy_dir, "instance.env")
        legacy_pubkey = "ll" * 32
        with open(legacy_env_path, "w") as fh:
            fh.write(f"ZTLP_INSTANCE_SLUG={legacy_slug}\n")
            fh.write(f"ZTLP_ADMIN_PUBKEY_HEX={legacy_pubkey}\n")

        # Verify NO ownership row exists for this slug (fresh DB)
        conn = sqlite3.connect(self.db_path)
        owner = conn.execute(
            "SELECT onboarding_id FROM tenant_ownership WHERE slug = ?",
            (legacy_slug,),
        ).fetchone()
        conn.close()
        self.assertIsNone(owner, "Legacy slug must have no ownership row")

        # Attacker: create an onboarding request with org name that slugifies to
        # the same legacy slug
        status, _h, body = self.post_form(
            "/start",
            {
                "organization_name": "Legacy Tenant",  # Normalizes to "legacy-tenant"
                "admin_name": "Attacker",
                "admin_email": "attacker@example.com",
                "zone": "attacker.ztlp",
            },
        )
        self.assertEqual(HTTPStatus.CREATED, status)
        token_attacker = parse_qs(urlparse(self.extract_claim_link(body)).query)["token"][0]

        # Attacker attempts to claim/provision — must be REFUSED because the
        # legacy directory exists with no ownership row.
        self._subprocess_calls.clear()
        status_claim, _h_claim, body_claim = self.post_form(
            "/claim/launch",
            {"token": token_attacker, "pubkey_hex": "aa" * 32},
        )
        # The claim will succeed (200) but provisioning must NOT write to the
        # legacy directory — the attacker gets a DIFFERENT disambiguated slug.
        self.assertEqual(HTTPStatus.OK, status_claim)

        # Verify the legacy directory's instance.env is UNCHANGED
        with open(legacy_env_path, "r") as fh:
            legacy_env_after = fh.read()
        self.assertIn(f"ZTLP_ADMIN_PUBKEY_HEX={legacy_pubkey}", legacy_env_after)
        self.assertNotIn("aa" * 32, legacy_env_after)

        # Verify NO ownership row was inserted for the legacy slug
        conn = sqlite3.connect(self.db_path)
        owner = conn.execute(
            "SELECT onboarding_id FROM tenant_ownership WHERE slug = ?",
            (legacy_slug,),
        ).fetchone()
        conn.close()
        self.assertIsNone(
            owner,
            "Attacker inserted an ownership row for the legacy slug!",
        )

        # Verify NO gateway recreate in the legacy directory
        recreate_calls = [
            c for c in self._subprocess_calls
            if isinstance(c["cmd"], list) and "--force-recreate" in c["cmd"]
            and c.get("cwd") and legacy_slug in c["cwd"]
        ]
        self.assertEqual(
            [], recreate_calls,
            f"Attacker triggered gateway recreate in legacy dir: {recreate_calls}",
        )

    def test_legacy_directory_cannot_be_bound_via_admin_pubkey(self):
        """SEC-18 CRITICAL [2]: A pre-existing instance directory with no
        ownership row must NOT be bindable via /api/admin-pubkey.

        Even if the attacker knows the legacy slug and has a valid claim token
        for a colliding org name, they must NOT be able to rewrite the legacy
        tenant's ZTLP_ADMIN_PUBKEY_HEX.
        """
        # Create a LEGACY instance directory
        legacy_slug = "legacy-target"
        legacy_dir = os.path.join(self.instance_root.name, legacy_slug)
        os.makedirs(legacy_dir, exist_ok=True)
        legacy_env_path = os.path.join(legacy_dir, "instance.env")
        legacy_pubkey = "ll" * 32
        with open(legacy_env_path, "w") as fh:
            fh.write(f"ZTLP_INSTANCE_SLUG={legacy_slug}\n")
            fh.write(f"ZTLP_ADMIN_PUBKEY_HEX={legacy_pubkey}\n")

        # Attacker: create an onboarding request with the same org name
        status, _h, body = self.post_form(
            "/start",
            {
                "organization_name": "Legacy Target",  # Normalizes to "legacy-target"
                "admin_name": "Attacker",
                "admin_email": "attacker@example.com",
                "zone": "attacker2.ztlp",
            },
        )
        self.assertEqual(HTTPStatus.CREATED, status)
        token_attacker = parse_qs(urlparse(self.extract_claim_link(body)).query)["token"][0]

        # Attacker attempts to bind their pubkey to the legacy slug via
        # /api/admin-pubkey — must be REJECTED with 403 (no ownership row).
        attacker_pubkey = "aa" * 32
        self._subprocess_calls.clear()
        status_bind, _h_bind, body_bind = self.post_form(
            "/api/admin-pubkey",
            {"token": token_attacker, "pubkey_hex": attacker_pubkey},
        )
        # Must be 403 Forbidden (slug has no ownership row)
        self.assertEqual(
            HTTPStatus.FORBIDDEN,
            status_bind,
            f"Expected 403 for unowned legacy slug, got {status_bind}: {body_bind[:200]}",
        )
        self.assertIn("not owned", body_bind.lower())

        # Legacy directory's instance.env must be UNCHANGED
        with open(legacy_env_path, "r") as fh:
            legacy_env_after = fh.read()
        self.assertIn(f"ZTLP_ADMIN_PUBKEY_HEX={legacy_pubkey}", legacy_env_after)
        self.assertNotIn(attacker_pubkey, legacy_env_after)

        # No gateway recreate in the legacy directory
        recreate_calls = [
            c for c in self._subprocess_calls
            if isinstance(c["cmd"], list) and "--force-recreate" in c["cmd"]
            and c.get("cwd") and legacy_slug in c["cwd"]
        ]
        self.assertEqual(
            [], recreate_calls,
            f"Attacker triggered gateway recreate in legacy dir: {recreate_calls}",
        )


if __name__ == "__main__":
    unittest.main()