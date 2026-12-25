"""SEC-115: Compose interpolation must not leak launcher secrets.

The finding: admin_name and organization_name flow into generated
docker-compose.yml values (ZTLP_BOOTSTRAP_ADMIN_NAME, ORG_NAME, etc.).
Docker Compose performs variable interpolation on $VAR and ${VAR}
expressions found in the compose file — if an attacker supplies a name
like "$LAUNCH_TOKEN_SECRET" or "${SECRET_KEY}", Compose substitutes the
launcher's environment value, and the tenant receives it.

Fix: escape all dollar signs in user-supplied values before writing them
into the compose file.  A value of "Alice$Bob" becomes "Alice$$Bob" which
Compose renders as the literal "Alice$Bob".

Additionally, the subprocess.run invocation for docker compose should
receive a minimal explicit environment that excludes launcher credentials.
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

from launch_app.app import LaunchApp, _escape_compose_dollars


class SEC115ComposeDollarEscapeTest(unittest.TestCase):
    """Compose interpolation must escape user-supplied dollar signs."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "launch.sqlite3")
        self.instance_root = tempfile.TemporaryDirectory()
        self._orig_instance_root = os.environ.get("LAUNCH_INSTANCE_ROOT")
        os.environ["LAUNCH_INSTANCE_ROOT"] = self.instance_root.name

        # Pin a launcher secret into the environment so we can verify it
        # never appears in the generated compose file.
        self._orig_secret = os.environ.get("LAUNCH_TOKEN_SECRET")
        os.environ["LAUNCH_TOKEN_SECRET"] = "super-secret-launcher-value-abc123"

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
        if self._orig_secret is None:
            os.environ.pop("LAUNCH_TOKEN_SECRET", None)
        else:
            os.environ["LAUNCH_TOKEN_SECRET"] = self._orig_secret
        self.instance_root.cleanup()
        self.tmpdir.cleanup()

    def _post_start(self, org_name, admin_name, admin_email, zone):
        body = urlencode({
            "organization_name": org_name,
            "admin_name": admin_name,
            "admin_email": admin_email,
            "zone": zone,
        }).encode("utf-8")
        environ = {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": "/start",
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
        self.app(environ, start_response)
        return captured["status"]

    def _claim_and_provision(self):
        """POST /start then POST /claim/launch, return the claim token."""
        self._post_start(
            org_name="Dollar Corp",
            admin_name="Admin $LAUNCH_TOKEN_SECRET",
            admin_email="admin@example.com",
            zone="dollar.ztlp",
        )
        # Extract token from the DB
        conn = sqlite3.connect(self.db_path)
        row = conn.execute("SELECT claim_token_digest FROM onboarding_requests LIMIT 1").fetchone()
        conn.close()
        # We need the raw token; re-do /start and capture the body
        body = urlencode({
            "organization_name": "Dollar Corp",
            "admin_name": "Admin $LAUNCH_TOKEN_SECRET",
            "admin_email": "admin2@example.com",
            "zone": "dollar2.ztlp",
        }).encode("utf-8")
        environ = {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": "/start",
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
        resp_body = b"".join(self.app(environ, start_response)).decode()
        m = re.search(r"token=([A-Za-z0-9_\-]+)", resp_body)
        self.assertIsNotNone(m, f"no token in body: {resp_body[:300]}")
        token = m.group(1)

        # POST /claim/launch
        claim_body = urlencode({"token": token, "pubkey_hex": ""}).encode()
        environ["wsgi.input"] = io.BytesIO(claim_body)
        environ["CONTENT_LENGTH"] = str(len(claim_body))
        environ["PATH_INFO"] = "/claim/launch"
        captured2 = {}
        def start_response2(status, headers, exc_info=None):
            captured2["status"] = status
        self.app(environ, start_response2)
        return token

    def test_admin_name_with_dollar_sign_is_escaped_in_compose(self):
        """Admin name containing $VAR must not leak the launcher env value."""
        self._claim_and_provision()

        instance_dirs = [
            d for d in os.listdir(self.instance_root.name)
            if os.path.isdir(os.path.join(self.instance_root.name, d))
        ]
        self.assertTrue(len(instance_dirs) >= 1, "expected at least one instance dir")

        for d in instance_dirs:
            compose_path = os.path.join(self.instance_root.name, d, "docker-compose.yml")
            if not os.path.isfile(compose_path):
                continue
            with open(compose_path) as fh:
                compose_text = fh.read()

            # The raw launcher secret must NOT appear in the compose file.
            self.assertNotIn(
                "super-secret-launcher-value-abc123",
                compose_text,
                f"Launcher secret leaked into compose for dir {d}! "
                "Admin name dollar signs must be escaped before compose interpolation.",
            )
            # The admin name should appear with escaped dollars ($$)
            # or the literal text without the secret substituted.
            # Check that the literal text "Admin $LAUNCH_TOKEN_SECRET"
            # is NOT present unescaped (it would be "Admin $$LAUNCH_TOKEN_SECRET"
            # after escaping, or the secret value if not escaped).
            if "ZTLP_BOOTSTRAP_ADMIN_NAME" in compose_text:
                # Extract the line
                for line in compose_text.splitlines():
                    if "ZTLP_BOOTSTRAP_ADMIN_NAME" in line:
                        # The value must not contain the raw secret
                        self.assertNotIn(
                            "super-secret-launcher-value-abc123",
                            line,
                            f"Raw secret in ADMIN_NAME line: {line!r}",
                        )

    def test_org_name_with_dollar_sign_is_escaped_in_compose(self):
        """Organization name containing ${VAR} must not leak env values."""
        # Create a request with a dollar-sign org name
        self._post_start(
            org_name="Corp ${SECRET_KEY} Inc",
            admin_name="Admin",
            admin_email="admin3@example.com",
            zone="dollar-org.ztlp",
        )
        conn = sqlite3.connect(self.db_path)
        rows = conn.execute("SELECT claim_token_digest FROM onboarding_requests").fetchall()
        conn.close()

        # Get the raw token by re-doing with a fresh zone
        body = urlencode({
            "organization_name": "Corp ${SECRET_KEY} Inc",
            "admin_name": "Admin",
            "admin_email": "admin4@example.com",
            "zone": "dollar-org2.ztlp",
        }).encode("utf-8")
        environ = {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": "/start",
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
        resp_body = b"".join(self.app(environ, start_response)).decode()
        m = re.search(r"token=([A-Za-z0-9_\-]+)", resp_body)
        self.assertIsNotNone(m)
        token = m.group(1)

        claim_body = urlencode({"token": token, "pubkey_hex": ""}).encode()
        environ["wsgi.input"] = io.BytesIO(claim_body)
        environ["CONTENT_LENGTH"] = str(len(claim_body))
        environ["PATH_INFO"] = "/claim/launch"
        captured2 = {}
        def start_response2(status, headers, exc_info=None):
            captured2["status"] = status
        self.app(environ, start_response2)

        instance_dirs = [
            d for d in os.listdir(self.instance_root.name)
            if os.path.isdir(os.path.join(self.instance_root.name, d))
        ]
        for d in instance_dirs:
            compose_path = os.path.join(self.instance_root.name, d, "docker-compose.yml")
            if not os.path.isfile(compose_path):
                continue
            with open(compose_path) as fh:
                compose_text = fh.read()
            self.assertNotIn(
                "super-secret-launcher-value-abc123",
                compose_text,
                f"Launcher secret leaked into compose via org name for dir {d}",
            )

    def test_escape_compose_dollars_helper_doubles_dollars(self):
        """The helper function must double every $ sign."""
        self.assertEqual("Alice$$Bob", _escape_compose_dollars("Alice$Bob"))
        self.assertEqual("$$VAR", _escape_compose_dollars("$VAR"))
        self.assertEqual("$${VAR}", _escape_compose_dollars("${VAR}"))
        self.assertEqual("no dollars", _escape_compose_dollars("no dollars"))
        self.assertEqual("$$$$", _escape_compose_dollars("$$"))

    def test_generated_compose_file_contains_exact_escaped_values(self):
        """SEC-115 review (P2): assert the EXACT escaped values in the
        generated compose file, not just the absence of the secret. A
        regression that drops escaping (or writes the raw value) must fail
        here even though the raw secret happens to be absent from the file.
        """
        self._claim_and_provision()

        instance_dirs = [
            d for d in os.listdir(self.instance_root.name)
            if os.path.isdir(os.path.join(self.instance_root.name, d))
        ]
        self.assertGreaterEqual(len(instance_dirs), 1)

        found_admin_name_line = False
        for d in instance_dirs:
            compose_path = os.path.join(self.instance_root.name, d, "docker-compose.yml")
            if not os.path.isfile(compose_path):
                continue
            with open(compose_path) as fh:
                compose_text = fh.read()

            # Exact escaped value: input "Admin $LAUNCH_TOKEN_SECRET" must
            # appear as "Admin $$LAUNCH_TOKEN_SECRET" (Compose renders $$
            # back to a single literal $ at container start).
            expected = _escape_compose_dollars("Admin $LAUNCH_TOKEN_SECRET")
            self.assertEqual("Admin $$LAUNCH_TOKEN_SECRET", expected)
            if f"ZTLP_BOOTSTRAP_ADMIN_NAME: \"{expected}\"" in compose_text:
                found_admin_name_line = True
            # The raw (unescaped) form must never appear.
            self.assertNotIn(
                'ZTLP_BOOTSTRAP_ADMIN_NAME: "Admin $LAUNCH_TOKEN_SECRET"',
                compose_text,
                f"Unescaped admin name in compose for dir {d}",
            )

        self.assertTrue(
            found_admin_name_line,
            "No generated compose file carried the exact escaped "
            "ZTLP_BOOTSTRAP_ADMIN_NAME value",
        )

    def test_generated_instance_env_contains_double_quoted_literal_values(self):
        """SEC-115 review (P2): instance.env user values must be written in
        the literal double-quoted dotenv shape so no consumer can expand
        them. Exact-match assertions, not just absence-of-secret checks.
        """
        self._claim_and_provision()

        instance_dirs = [
            d for d in os.listdir(self.instance_root.name)
            if os.path.isdir(os.path.join(self.instance_root.name, d))
        ]
        self.assertGreaterEqual(len(instance_dirs), 1)

        for d in instance_dirs:
            env_path = os.path.join(self.instance_root.name, d, "instance.env")
            if not os.path.isfile(env_path):
                continue
            with open(env_path) as fh:
                env_text = fh.read()

            # Org name "Dollar Corp" must be double-quoted literal.
            self.assertIn('ZTLP_ORG_NAME="Dollar Corp"', env_text)
            # Zone likewise.
            self.assertIn("ZTLP_ZONE=", env_text)
            # No raw unquoted org name line (regression: raw write-back).
            self.assertNotIn("\nZTLP_ORG_NAME=Dollar Corp\n", env_text)


class SEC115DotenvRoundTripTest(unittest.TestCase):
    """CodeRabbit PR #198: _quote_dotenv_literal must round-trip through
    Compose-compatible parsing for apostrophes, trailing backslashes, and
    dollar signs alongside the plain-name case.
    """

    def _parse_compose_dotenv_line(self, line: str) -> str:
        """Simulate compose-go dotenv parsing of a single KEY=VALUE line.

        Compose-go v2 rules:
        - Double-quoted: process ``$$`` → ``$``, ``\\\\` → ``\\``, ``\\"`` → ``"``
        - Single-quoted: literal (but compose-go does NOT support '' escaping)
        - Unquoted: take as-is, no interpolation
        """
        if "=" not in line:
            return line
        _, v = line.split("=", 1)
        v = v.strip()
        if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
            # Double-quoted: process escape sequences
            inner = v[1:-1]
            result = []
            i = 0
            while i < len(inner):
                if inner[i] == "\\" and i + 1 < len(inner):
                    next_c = inner[i + 1]
                    if next_c == "\\":
                        result.append("\\")
                        i += 2
                        continue
                    elif next_c == '"':
                        result.append('"')
                        i += 2
                        continue
                if inner[i] == "$" and i + 1 < len(inner) and inner[i + 1] == "$":
                    result.append("$")
                    i += 2
                    continue
                result.append(inner[i])
                i += 1
            return "".join(result)
        elif len(v) >= 2 and v[0] == "'" and v[-1] == "'":
            # Single-quoted: literal (no escape processing)
            return v[1:-1]
        return v

    def test_plain_name_roundtrip(self):
        from launch_app.app import _quote_dotenv_literal
        quoted = _quote_dotenv_literal("Acme Corp")
        self.assertEqual(quoted, '"Acme Corp"')
        parsed = self._parse_compose_dotenv_line(f"ZTLP_ORG_NAME={quoted}")
        self.assertEqual(parsed, "Acme Corp")

    def test_apostrophe_roundtrip(self):
        from launch_app.app import _quote_dotenv_literal
        quoted = _quote_dotenv_literal("O'Brien")
        self.assertEqual(quoted, '"O\'Brien"')
        parsed = self._parse_compose_dotenv_line(f"ZTLP_ORG_NAME={quoted}")
        self.assertEqual(parsed, "O'Brien")

    def test_trailing_backslash_roundtrip(self):
        from launch_app.app import _quote_dotenv_literal
        quoted = _quote_dotenv_literal("path\\")
        self.assertEqual(quoted, '"path\\\\"')
        parsed = self._parse_compose_dotenv_line(f"ZTLP_ORG_NAME={quoted}")
        self.assertEqual(parsed, "path\\")

    def test_dollar_sign_roundtrip(self):
        from launch_app.app import _quote_dotenv_literal
        quoted = _quote_dotenv_literal("Alice$Bob")
        self.assertEqual(quoted, '"Alice$$Bob"')
        parsed = self._parse_compose_dotenv_line(f"ZTLP_ORG_NAME={quoted}")
        self.assertEqual(parsed, "Alice$Bob")

    def test_double_quote_roundtrip(self):
        from launch_app.app import _quote_dotenv_literal
        quoted = _quote_dotenv_literal('say "hi"')
        self.assertEqual(quoted, '"say \\"hi\\""')
        parsed = self._parse_compose_dotenv_line(f"ZTLP_ORG_NAME={quoted}")
        self.assertEqual(parsed, 'say "hi"')

    def test_all_special_chars_combined(self):
        from launch_app.app import _quote_dotenv_literal
        value = "O'Brien $50 \\back quote\""
        quoted = _quote_dotenv_literal(value)
        parsed = self._parse_compose_dotenv_line(f"ZTLP_ORG_NAME={quoted}")
        self.assertEqual(parsed, value)


class SEC115ParseEnvFileDecodeTest(unittest.TestCase):
    """CodeRabbit PR #198: _parse_env_file must decode the escape
    sequences emitted by _quote_dotenv_literal for double-quoted values
    so callers receive the original value, not the encoded one.
    Unquoted and single-quoted values stay verbatim (no interpolation).
    """

    def _write_env(self, tmp, name, value, quote_style="double"):
        """Write a single KEY=value line using the given quoting style."""
        from launch_app.app import _quote_dotenv_literal
        path = os.path.join(tmp, name)
        if quote_style == "double":
            line = f"TEST_KEY={_quote_dotenv_literal(value)}"
        elif quote_style == "single":
            line = f"TEST_KEY='{value}'"
        else:
            line = f"TEST_KEY={value}"
        with open(path, "w") as fh:
            fh.write(line + "\n")
        return path

    def test_dollar_sign_roundtrip(self):
        from launch_app.tenant_stack import _parse_env_file
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write_env(tmp, "secrets.env", "Alice$Bob")
            result = _parse_env_file(path)
            self.assertEqual(result["TEST_KEY"], "Alice$Bob")

    def test_backslash_roundtrip(self):
        from launch_app.tenant_stack import _parse_env_file
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write_env(tmp, "secrets.env", "path\\")
            result = _parse_env_file(path)
            self.assertEqual(result["TEST_KEY"], "path\\")

    def test_double_quote_roundtrip(self):
        from launch_app.tenant_stack import _parse_env_file
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write_env(tmp, "secrets.env", 'say "hi"')
            result = _parse_env_file(path)
            self.assertEqual(result["TEST_KEY"], 'say "hi"')

    def test_combined_special_chars(self):
        from launch_app.tenant_stack import _parse_env_file
        with tempfile.TemporaryDirectory() as tmp:
            value = "O'Brien $50 \\back quote\""
            path = self._write_env(tmp, "secrets.env", value)
            result = _parse_env_file(path)
            self.assertEqual(result["TEST_KEY"], value)

    def test_single_quoted_is_literal(self):
        from launch_app.tenant_stack import _parse_env_file
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write_env(tmp, "secrets.env", "literal\\value", quote_style="single")
            result = _parse_env_file(path)
            self.assertEqual(result["TEST_KEY"], "literal\\value")

    def test_unquoted_is_literal_no_env_expansion(self):
        from launch_app.tenant_stack import _parse_env_file
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write_env(tmp, "secrets.env", "$LAUNCH_TOKEN_SECRET", quote_style="plain")
            result = _parse_env_file(path)
            self.assertEqual(result["TEST_KEY"], "$LAUNCH_TOKEN_SECRET")


if __name__ == "__main__":
    unittest.main()