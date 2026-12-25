"""SEC-119: Negative Content-Length must not stall the launcher's worker.

The finding: read_form passes a negative CONTENT_LENGTH to
wsgi.input.read(length), which blocks until EOF. The synchronous stdlib
server has no request-read deadline, so a small incomplete request can
occupy its only worker indefinitely.

Fix: reject negative Content-Length values BEFORE calling read().
"""

import datetime as dt
import io
import os
import tempfile
import unittest
from http import HTTPStatus

from launch_app.app import LaunchApp, RequestTooLarge


class SEC119NegativeContentLengthTest(unittest.TestCase):
    """Negative Content-Length must be rejected, not passed to read()."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "launch.sqlite3")
        self.instance_root = tempfile.TemporaryDirectory()
        self._orig_instance_root = os.environ.get("LAUNCH_INSTANCE_ROOT")
        os.environ["LAUNCH_INSTANCE_ROOT"] = self.instance_root.name

        self.base_time = dt.datetime(2026, 1, 2, 3, 4, 5, tzinfo=dt.timezone.utc)
        self.app = LaunchApp(
            db_path=self.db_path,
            token_secret="test-secret",
            now=lambda: self.base_time,
            require_pow=False,
            referrals_required=False,
        )

    def tearDown(self):
        if self._orig_instance_root is None:
            os.environ.pop("LAUNCH_INSTANCE_ROOT", None)
        else:
            os.environ["LAUNCH_INSTANCE_ROOT"] = self._orig_instance_root
        self.instance_root.cleanup()
        self.tmpdir.cleanup()

    def test_negative_content_length_is_rejected_with_400(self):
        """A POST with Content-Length: -1 must return 400, not block."""
        # Simulate a request with negative Content-Length.
        body = b"organization_name=Test"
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
            "CONTENT_LENGTH": "-1",  # Negative — must be rejected
            "CONTENT_TYPE": "application/x-www-form-urlencoded",
        }
        captured = {}
        def start_response(status, headers, exc_info=None):
            captured["status"] = status
            captured["headers"] = dict(headers)

        # The call must NOT block — it should return quickly with 400.
        resp_body = b"".join(self.app(environ, start_response)).decode("utf-8")
        status_code = int(captured["status"].split()[0])
        self.assertEqual(HTTPStatus.BAD_REQUEST, status_code,
                        f"Negative Content-Length must return 400, got {status_code}: {resp_body[:200]}")
        self.assertIn("content length", resp_body.lower())

    def test_zero_content_length_is_accepted(self):
        """Content-Length: 0 must be accepted (empty form)."""
        environ = {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": "/start",
            "QUERY_STRING": "",
            "SERVER_NAME": "testserver",
            "SERVER_PORT": "80",
            "wsgi.version": (1, 0),
            "wsgi.url_scheme": "http",
            "wsgi.input": io.BytesIO(b""),
            "wsgi.errors": io.StringIO(),
            "wsgi.multithread": False,
            "wsgi.multiprocess": False,
            "wsgi.run_once": False,
            "CONTENT_LENGTH": "0",
            "CONTENT_TYPE": "application/x-www-form-urlencoded",
        }
        captured = {}
        def start_response(status, headers, exc_info=None):
            captured["status"] = status

        resp_body = b"".join(self.app(environ, start_response)).decode("utf-8")
        status_code = int(captured["status"].split()[0])
        # Should be 400 (missing required fields) but NOT a hang or 500.
        self.assertIn(status_code, (HTTPStatus.BAD_REQUEST, HTTPStatus.CREATED))

    def test_missing_content_length_defaults_to_zero(self):
        """Missing Content-Length header must default to 0 (no body)."""
        environ = {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": "/start",
            "QUERY_STRING": "",
            "SERVER_NAME": "testserver",
            "SERVER_PORT": "80",
            "wsgi.version": (1, 0),
            "wsgi.url_scheme": "http",
            "wsgi.input": io.BytesIO(b""),
            "wsgi.errors": io.StringIO(),
            "wsgi.multithread": False,
            "wsgi.multiprocess": False,
            "wsgi.run_once": False,
            # No CONTENT_LENGTH key at all
            "CONTENT_TYPE": "application/x-www-form-urlencoded",
        }
        captured = {}
        def start_response(status, headers, exc_info=None):
            captured["status"] = status

        resp_body = b"".join(self.app(environ, start_response)).decode("utf-8")
        status_code = int(captured["status"].split()[0])
        # Must not hang or 500.
        self.assertIn(status_code, (HTTPStatus.BAD_REQUEST, HTTPStatus.CREATED))

    def test_oversized_content_length_still_rejected(self):
        """Content-Length > MAX_FORM_BYTES must still return 413."""
        huge_body = b"x" * (70 * 1024)  # 70KB > 64KB default limit
        environ = {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": "/start",
            "QUERY_STRING": "",
            "SERVER_NAME": "testserver",
            "SERVER_PORT": "80",
            "wsgi.version": (1, 0),
            "wsgi.url_scheme": "http",
            "wsgi.input": io.BytesIO(huge_body),
            "wsgi.errors": io.StringIO(),
            "wsgi.multithread": False,
            "wsgi.multiprocess": False,
            "wsgi.run_once": False,
            "CONTENT_LENGTH": str(len(huge_body)),
            "CONTENT_TYPE": "application/x-www-form-urlencoded",
        }
        captured = {}
        def start_response(status, headers, exc_info=None):
            captured["status"] = status

        resp_body = b"".join(self.app(environ, start_response)).decode("utf-8")
        status_code = int(captured["status"].split()[0])
        self.assertEqual(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, status_code)


if __name__ == "__main__":
    unittest.main()