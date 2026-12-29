import hashlib
import hmac
import os
import sys
import unittest
from datetime import datetime, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import app  # noqa: E402


def _signed_headers(secret: str, group: str = "", zone: str = "example.ztlp"):
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    fields = {
        "X-ZTLP-Authenticated": "1",
        "X-ZTLP-Admin-Email": "alice.users.example.ztlp",
        "X-ZTLP-Device-Name": "alice-laptop-1234.example.ztlp",
        "X-ZTLP-Zone": zone,
        "X-ZTLP-Group": group,
        "X-ZTLP-Assurance": "device-bound",
        "X-ZTLP-Audience": "whoami",
        "X-ZTLP-Timestamp": ts,
    }
    canonical = "\n".join(
        f"{k.lower()}:{v}" for k, v in sorted(fields.items(), key=lambda kv: kv[0].lower())
    )
    sig = hmac.new(secret.encode(), canonical.encode(), hashlib.sha256).hexdigest()
    fields["X-ZTLP-Signature"] = sig
    return fields


class TestB7WhoamiGroupDisplay(unittest.TestCase):
    def test_empty_group_renders_wildcard_note_and_signature_stays_valid(self):
        secret = "test-hmac-secret-b7"
        headers = _signed_headers(secret, group="", zone="example.ztlp")
        with mock.patch.object(app, "HMAC_SECRET", secret.encode()), mock.patch.object(
            app, "EXPECTED_AUDIENCE", "whoami"
        ):
            ok, _detail = app.verify_signature(headers)
            self.assertTrue(ok, "signature must verify with empty X-ZTLP-Group on the wire")
            html_out = app.render(headers)
        self.assertIn("example.ztlp", html_out)
        self.assertIn("matched direct/wildcard rule", html_out)

    def test_nonempty_group_renders_group_name_without_wildcard_note(self):
        secret = "test-hmac-secret-b7"
        headers = _signed_headers(secret, group="admins", zone="example.ztlp")
        with mock.patch.object(app, "HMAC_SECRET", secret.encode()), mock.patch.object(
            app, "EXPECTED_AUDIENCE", "whoami"
        ):
            ok, _detail = app.verify_signature(headers)
            self.assertTrue(ok)
            html_out = app.render(headers)
        self.assertIn("admins", html_out)
        self.assertNotIn("matched direct/wildcard rule", html_out)


if __name__ == "__main__":
    unittest.main()
