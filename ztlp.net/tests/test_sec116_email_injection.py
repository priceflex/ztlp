"""SEC-116: Email argument injection must not add gateway forwards.

The finding: admin_email flows into the generated docker-compose gateway
command via ``--admin-pubkey-email $$ZTLP_ADMIN_PUBKEY_HEX=$$ZTLP_ADMIN_EMAIL``.
If the email contains spaces or shell metacharacters, the unquoted shell
substitution splits into separate listener arguments — letting a tenant
creator add forwarding destinations outside their allocated Bootstrap
backend.

Fix: validate email syntax strictly (no spaces, no shell metacharacters,
no newlines) BEFORE provisioning, and quote the value when written into
the compose command so it remains one argument at the final shell boundary.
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


class SEC116EmailArgumentInjectionTest(unittest.TestCase):
    """Admin email must not be able to inject gateway listener arguments."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "launch.sqlite3")
        self.instance_root = tempfile.TemporaryDirectory()
        self._orig_instance_root = os.environ.get("LAUNCH_INSTANCE_ROOT")
        os.environ["LAUNCH_INSTANCE_ROOT"] = self.instance_root.name

        import subprocess as _sp
        self._sp = _sp
        self._real_run = _sp.run
        self._subprocess_calls = []

        def _fake_run(cmd, *a, **kw):
            self._subprocess_calls.append({"cmd": cmd, "cwd": kw.get("cwd")})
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

    def _get_compose(self, zone):
        dirs = [
            os.path.join(self.instance_root.name, d)
            for d in os.listdir(self.instance_root.name)
            if os.path.isdir(os.path.join(self.instance_root.name, d))
        ]
        for d in dirs:
            compose = os.path.join(d, "docker-compose.yml")
            if os.path.isfile(compose):
                with open(compose) as fh:
                    return fh.read()
        return ""

    def test_email_with_spaces_is_rejected_at_start(self):
        """An admin_email containing spaces must be rejected with 400."""
        status, _h, body = self._post_form("/start", {
            "organization_name": "Inject Corp",
            "admin_name": "Admin",
            "admin_email": "admin@example.com --forward evil:1234",
            "zone": "inject.ztlp",
        })
        # SEC-116 fix: strict email validation rejects spaces/metacharacters.
        self.assertEqual(
            HTTPStatus.BAD_REQUEST, status,
            f"Email with spaces must be rejected with 400, got {status}: {body[:300]}"
        )
        self.assertIn("email", body.lower())

    def test_email_with_shell_metacharacters_is_rejected(self):
        """An admin_email containing shell metacharacters (;|&$`\\n) must be
        rejected at /start so it can never reach the compose command."""
        malicious_emails = [
            "admin@example.com; rm -rf /",
            "admin@example.com|evil",
            "admin@example.com&&curl evil",
            "admin@example.com`id`",
            "admin@example.com\n--forward evil:1234",
            "admin@example.com$(whoami)",
        ]
        for i, email in enumerate(malicious_emails):
            with self.subTest(email=email):
                zone = f"inject-{i}.ztlp"
                status, _h, body = self._post_form("/start", {
                    "organization_name": f"Inject{i}",
                    "admin_name": "Admin",
                    "admin_email": email,
                    "zone": zone,
                })
                self.assertEqual(
                    HTTPStatus.BAD_REQUEST, status,
                    f"Malicious email must be rejected with 400, got {status}: {body[:200]}",
                )

    def test_valid_email_reaches_compose_quoted(self):
        """A valid email must appear in the compose/env files without
        breaking the command structure."""
        status, _h, body = self._post_form("/start", {
            "organization_name": "Valid Email Corp",
            "admin_name": "Admin",
            "admin_email": "admin@example.com",
            "zone": "valid-email.ztlp",
        })
        self.assertEqual(HTTPStatus.CREATED, status)
        m = re.search(r"token=([A-Za-z0-9_\-]+)", body)
        self.assertIsNotNone(m)
        token = m.group(1)
        self._post_form("/claim/launch", {"token": token, "pubkey_hex": ""})

        compose = self._get_compose("valid-email.ztlp")
        self.assertIn("admin@example.com", compose)
        # Exactly one --forward (the legitimate one).
        cmd_lines = [l for l in compose.splitlines() if "command:" in l]
        if cmd_lines:
            self.assertEqual(1, cmd_lines[0].count("--forward"))


if __name__ == "__main__":
    unittest.main()