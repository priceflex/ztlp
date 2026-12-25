"""SEC-118: Organization collisions must not permit tenant admin takeover.

This is already addressed by SEC-18 (tenant_ownership table + slug
disambiguation).  The existing tests in test_sec17_sec18.py cover the
attack scenarios.  This file adds a regression test that verifies the
ownership table is populated and that a second org with a colliding slug
gets a distinct directory.
"""

import datetime as dt
import io
import os
import re
import sqlite3
import tempfile
import unittest
from http import HTTPStatus
from urllib.parse import urlencode

from launch_app.app import LaunchApp


class SEC118OwnershipTablePopulatedTest(unittest.TestCase):
    """After provisioning, the tenant_ownership table must have a row."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "launch.sqlite3")
        self.instance_root = tempfile.TemporaryDirectory()
        self._orig_instance_root = os.environ.get("LAUNCH_INSTANCE_ROOT")
        os.environ["LAUNCH_INSTANCE_ROOT"] = self.instance_root.name

        import subprocess as _sp
        self._sp = _sp
        self._real_run = _sp.run

        def _fake_run(cmd, *a, **kw):
            return _sp.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        _sp.run = _fake_run

        self.base_time = dt.datetime(2026, 1, 2, 3, 4, 5, tzinfo=dt.timezone.utc)
        self.app = LaunchApp(
            db_path=self.db_path,
            token_secret="test-secret",
            now=lambda: self.base_time,
            require_pow=False,
            referrals_required=False,
        )

    def tearDown(self):
        self._sp.run = self._real_run
        if self._orig_instance_root is None:
            os.environ.pop("LAUNCH_INSTANCE_ROOT", None)
        else:
            os.environ["LAUNCH_INSTANCE_ROOT"] = self._orig_instance_root
        self.instance_root.cleanup()
        self.tmpdir.cleanup()

    def _post_form(self, path, data):
        body = urlencode(data).encode("utf-8")
        environ = {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": path,
            "QUERY_STRING": "",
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
            "CONTENT_TYPE": "application/x-www-form-urlencoded",
        }
        captured = {}
        def start_response(status, headers, exc_info=None):
            captured["status"] = status
            captured["headers"] = dict(headers)
        resp_body = b"".join(self.app(environ, start_response)).decode("utf-8")
        return int(captured["status"].split()[0]), captured["headers"], resp_body

    def test_ownership_row_created_on_provision(self):
        """After POST /claim/launch, tenant_ownership must have a row
        binding the slug to the onboarding_requests.id."""
        status, _h, body = self._post_form("/start", {
            "organization_name": "Owner Corp",
            "admin_name": "Admin",
            "admin_email": "admin@example.com",
            "zone": "owner.ztlp",
        })
        self.assertEqual(HTTPStatus.CREATED, status)
        m = re.search(r"token=([A-Za-z0-9_\-]+)", body)
        self.assertIsNotNone(m)
        token = m.group(1)

        self._post_form("/claim/launch", {"token": token, "pubkey_hex": ""})

        conn = sqlite3.connect(self.db_path)
        owner = conn.execute(
            "SELECT slug, onboarding_id FROM tenant_ownership WHERE slug = ?",
            ("owner-corp",)
        ).fetchone()
        row_id = conn.execute(
            "SELECT id FROM onboarding_requests WHERE zone = ?", ("owner.ztlp",)
        ).fetchone()[0]
        conn.close()

        self.assertIsNotNone(owner, "tenant_ownership row not created!")
        self.assertEqual(row_id, owner[1])

    def test_colliding_org_gets_distinct_slug_and_dir(self):
        """A second org whose name normalizes to the same slug must get a
        different instance directory (disambiguation suffix)."""
        # First org
        self._post_form("/start", {
            "organization_name": "Same Name",
            "admin_name": "A1",
            "admin_email": "a1@example.com",
            "zone": "same1.ztlp",
        })
        conn = sqlite3.connect(self.db_path)
        tok1 = conn.execute(
            "SELECT claim_token_digest FROM onboarding_requests ORDER BY id LIMIT 1"
        ).fetchone()[0]
        conn.close()
        # We need the raw token; re-POST
        body = urlencode({
            "organization_name": "Same Name",
            "admin_name": "A1",
            "admin_email": "a1@example.com",
            "zone": "same1.ztlp",
        }).encode()
        environ = {
            "REQUEST_METHOD": "POST", "PATH_INFO": "/start", "QUERY_STRING": "",
            "SERVER_NAME": "testserver", "SERVER_PORT": "80",
            "wsgi.version": (1, 0), "wsgi.url_scheme": "http",
            "wsgi.input": io.BytesIO(body), "wsgi.errors": io.StringIO(),
            "wsgi.multithread": False, "wsgi.multiprocess": False, "wsgi.run_once": False,
            "CONTENT_LENGTH": str(len(body)),
            "CONTENT_TYPE": "application/x-www-form-urlencoded",
        }
        captured = {}
        def sr(status, headers, exc_info=None):
            captured["status"] = status
        resp = b"".join(self.app(environ, sr)).decode()
        m = re.search(r"token=([A-Za-z0-9_\-]+)", resp)
        self.assertIsNotNone(m)
        tok1 = m.group(1)
        self._post_form("/claim/launch", {"token": tok1, "pubkey_hex": ""})

        # Second org with same name
        body2 = urlencode({
            "organization_name": "Same Name",
            "admin_name": "A2",
            "admin_email": "a2@example.com",
            "zone": "same2.ztlp",
        }).encode()
        environ2 = dict(environ)
        environ2["wsgi.input"] = io.BytesIO(body2)
        environ2["CONTENT_LENGTH"] = str(len(body2))
        captured2 = {}
        def sr2(status, headers, exc_info=None):
            captured2["status"] = status
        resp2 = b"".join(self.app(environ2, sr2)).decode()
        m2 = re.search(r"token=([A-Za-z0-9_\-]+)", resp2)
        self.assertIsNotNone(m2)
        tok2 = m2.group(1)
        self._post_form("/claim/launch", {"token": tok2, "pubkey_hex": ""})

        dirs = [
            d for d in os.listdir(self.instance_root.name)
            if os.path.isdir(os.path.join(self.instance_root.name, d))
        ]
        self.assertGreaterEqual(len(dirs), 2,
                               f"Expected >=2 dirs after collision, got {dirs}")


if __name__ == "__main__":
    unittest.main()