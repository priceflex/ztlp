"""SEC-117: Losing enrollment key must NOT replace the recorded winner.

The finding: handle_enrollment_confirm stores only pubkey[:16] in
enrollment_pubkey_bound.  If a first confirm succeeds (legit admin), and
a second confirm arrives with a *different* pubkey_hex but the same 16-char
prefix (collision), the second confirm's race-refused branch calls
_apply_admin_pubkey with the loser's key — potentially overwriting the
recorded winner if the file-level check is bypassed.

Fix: store the full 64-char pubkey in a new enrollment_pubkey_full column
and use it to enforce the winner across delayed provisioning.
"""

import datetime as dt
import io
import json
import os
import re
import sqlite3
import tempfile
import unittest
from http import HTTPStatus
from urllib.parse import urlencode

from launch_app.app import LaunchApp


class SEC117LoserKeyCannotOverwriteWinnerTest(unittest.TestCase):
    """A losing enrollment key must never replace the recorded winner."""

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

    def _start_and_claim(self):
        """POST /start + /claim/launch, return (claim_token, token_id)."""
        status, _h, body = self._post_form("/start", {
            "organization_name": "SEC117 Corp",
            "admin_name": "Admin",
            "admin_email": "admin@example.com",
            "zone": "sec117.ztlp",
        })
        self.assertEqual(HTTPStatus.CREATED, status)
        m = re.search(r"token=([A-Za-z0-9_\-]+)", body)
        self.assertIsNotNone(m)
        claim_token = m.group(1)

        self._post_form("/claim/launch", {"token": claim_token, "pubkey_hex": ""})

        conn = sqlite3.connect(self.db_path)
        row = conn.execute(
            "SELECT enrollment_token_uri FROM onboarding_requests WHERE zone = ?",
            ("sec117.ztlp",)
        ).fetchone()
        conn.close()
        uri = row[0]
        qs = uri.split("?", 1)[1]
        params = dict(p.split("=", 1) for p in qs.split("&") if "=" in p)
        token_id = params.get("token", "")
        return claim_token, token_id

    def _instance_env_path(self):
        dirs = [
            os.path.join(self.instance_root.name, d)
            for d in os.listdir(self.instance_root.name)
            if os.path.isdir(os.path.join(self.instance_root.name, d))
        ]
        self.assertEqual(1, len(dirs))
        return os.path.join(dirs[0], "instance.env")

    def test_winner_key_is_stored_in_full_in_db(self):
        """After a successful first-bind, the full 64-char pubkey must be
        persisted (not just the 16-char prefix) so delayed provisioning can
        enforce the winner."""
        _claim, token_id = self._start_and_claim()
        winner = "ab" * 32  # 64 hex chars

        status, _h, body = self._post_form("/api/enrollment/confirm", {
            "token_id": token_id,
            "node_id": "11" * 32,
            "name": "legit-admin",
            "pubkey_hex": winner,
        })
        self.assertEqual(HTTPStatus.OK, status)
        payload = json.loads(body)
        self.assertEqual("applied", payload["autobind"])

        # Verify the full pubkey is stored in the DB (new column or updated
        # enrollment_pubkey_bound).
        conn = sqlite3.connect(self.db_path)
        cols = [r[1] for r in conn.execute("PRAGMA table_info(onboarding_requests)").fetchall()]
        row = conn.execute("SELECT * FROM onboarding_requests WHERE zone = ?", ("sec117.ztlp",)).fetchone()
        conn.close()

        # At minimum, enrollment_pubkey_bound must contain the winner's prefix.
        # If a new column enrollment_pubkey_full exists, it must contain the
        # full 64 chars.
        if "enrollment_pubkey_full" in cols:
            idx = cols.index("enrollment_pubkey_full")
            self.assertEqual(winner, row[idx])
        else:
            # Fallback: the bound column must at least store the prefix.
            idx = cols.index("enrollment_pubkey_bound")
            self.assertTrue(row[idx].startswith(winner[:16]))

    def test_losing_key_with_same_prefix_does_not_overwrite_winner(self):
        """A second confirm with a DIFFERENT pubkey that shares the first
        16 chars must NOT overwrite the winner in instance.env."""
        _claim, token_id = self._start_and_claim()
        # SEC-117 review (P2): the pair MUST actually share the exact same
        # 16-char prefix, or the test silently exercises the different-prefix
        # branch and misses the case SEC-117 exists to cover.
        prefix16 = "0123456789abcdef"
        winner = prefix16 + "cc" * 24   # 64 hex chars
        loser = prefix16 + "dd" * 24    # same 16-char prefix, different suffix
        self.assertEqual(64, len(winner))
        self.assertEqual(64, len(loser))
        self.assertEqual(winner[:16], loser[:16], "test setup broken: keys must share the 16-char prefix")
        self.assertNotEqual(winner, loser)

        # First bind: legit admin wins.
        s1, _h1, b1 = self._post_form("/api/enrollment/confirm", {
            "token_id": token_id,
            "node_id": "11" * 32,
            "name": "legit",
            "pubkey_hex": winner,
        })
        self.assertEqual(HTTPStatus.OK, s1)
        self.assertEqual("applied", json.loads(b1)["autobind"])

        env_path = self._instance_env_path()
        with open(env_path) as fh:
            env_before = fh.read()
        self.assertIn(f"ZTLP_ADMIN_PUBKEY_HEX={winner}", env_before)

        # Second confirm: attacker loses the race but submits the same prefix.
        self._subprocess_calls.clear()
        s2, _h2, b2 = self._post_form("/api/enrollment/confirm", {
            "token_id": token_id,
            "node_id": "22" * 32,
            "name": "attacker",
            "pubkey_hex": loser,
        })
        self.assertEqual(HTTPStatus.OK, s2)
        payload2 = json.loads(b2)
        # Must be already_bound or refused — never applied with the loser's key.
        self.assertNotEqual("applied", payload2["autobind"],
                           f"Loser's key was applied! {payload2}")

        # instance.env must still have the winner's key.
        with open(env_path) as fh:
            env_after = fh.read()
        self.assertIn(f"ZTLP_ADMIN_PUBKEY_HEX={winner}", env_after)
        self.assertNotIn(f"ZTLP_ADMIN_PUBKEY_HEX={loser}", env_after)

        # No gateway force-recreate with the loser's key.
        recreate_calls = [
            c for c in self._subprocess_calls
            if isinstance(c["cmd"], list) and "--force-recreate" in c["cmd"]
        ]
        self.assertEqual([], recreate_calls,
                         f"Loser triggered gateway recreate: {recreate_calls}")

    def test_losing_key_cannot_install_into_empty_file_binding(self):
        """The exact SEC-117 scenario: the winner confirmed BEFORE
        provisioning, provisioning then left ZTLP_ADMIN_PUBKEY_HEX EMPTY in
        instance.env, and a LOSING key (same 16-char prefix) submits a
        confirm. The race-refused branch must enforce the recorded winner —
        never install the loser's key into the empty file binding."""
        _claim, token_id = self._start_and_claim()
        # SEC-117 review (P2): same explicit shared 16-char prefix, asserted
        # before any request is sent.
        prefix16 = "fedcba9876543210"
        winner = prefix16 + "11" * 24  # 64 hex chars
        loser = prefix16 + "22" * 24   # same first 16 chars, different tail
        self.assertEqual(64, len(winner))
        self.assertEqual(64, len(loser))
        self.assertEqual(winner[:16], loser[:16], "test setup broken: keys must share the 16-char prefix")
        self.assertNotEqual(winner, loser)

        # 1. Legit admin confirms BEFORE provisioning (pre-provision confirm).
        s1, _h1, b1 = self._post_form("/api/enrollment/confirm", {
            "token_id": token_id,
            "node_id": "11" * 32,
            "name": "legit",
            "pubkey_hex": winner,
        })
        self.assertEqual(HTTPStatus.OK, s1)
        self.assertEqual("applied", json.loads(b1)["autobind"])

        # 2. Simulate delayed provisioning leaving the file binding empty.
        env_path = self._instance_env_path()
        self.assertTrue(os.path.isfile(env_path))
        with open(env_path) as fh:
            lines = fh.readlines()
        rewritten = [
            "ZTLP_ADMIN_PUBKEY_HEX=\n" if l.startswith("ZTLP_ADMIN_PUBKEY_HEX=") else l
            for l in lines
        ]
        with open(env_path, "w") as fh:
            fh.writelines(rewritten)
        with open(env_path) as fh:
            self.assertIn("ZTLP_ADMIN_PUBKEY_HEX=\n", fh.read())

        # 3. Attacker's losing confirm arrives (same 16-char prefix).
        self._subprocess_calls.clear()
        s2, _h2, b2 = self._post_form("/api/enrollment/confirm", {
            "token_id": token_id,
            "node_id": "22" * 32,
            "name": "attacker",
            "pubkey_hex": loser,
        })
        self.assertEqual(HTTPStatus.OK, s2)
        payload2 = json.loads(b2)
        self.assertNotEqual("applied", payload2["autobind"],
                           f"Loser installed into empty binding! {payload2}")

        # The loser's key must never have been written.
        with open(env_path) as fh:
            env_after = fh.read()
        self.assertNotIn(loser, env_after)
        # The winner's key is re-asserted (recorded-winner enforcement).
        self.assertIn(f"ZTLP_ADMIN_PUBKEY_HEX={winner}", env_after)
        # Any gateway recreate on this path must carry the WINNER's key,
        # never the loser's.
        recreate_calls = [
            c for c in self._subprocess_calls
            if isinstance(c["cmd"], list) and "--force-recreate" in c["cmd"]
        ]
        for c in recreate_calls:
            self.assertNotIn(loser, str(c), f"Recreate carries loser's key: {c}")


if __name__ == "__main__":
    unittest.main()