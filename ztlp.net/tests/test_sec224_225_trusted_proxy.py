#!/usr/bin/env python3
"""Regression tests for SEC-224 and SEC-225 LOW security findings.

SEC-224: Untrusted proxy headers bypass HTTPS enforcement.
Location: ztlp.net/launch_app/app.py:271-283 (approximate, HTTPS redirect logic)
Finding: The HTTPS decision trusts X-Forwarded-Proto from every peer without trusted-proxy check.

SEC-225: Untrusted forwarded addresses bypass onboarding quotas.
Location: ztlp.net/launch_app/app.py:1945-1949 (approximate, client_ip function)
Finding: The client-address helper accepts X-Forwarded-For from any peer, allowing quota bypass.
"""

import unittest
import datetime as dt
import os
import tempfile
import sqlite3
from urllib.parse import urlencode

# Import the app module
import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'launch_app'))
import app as launch_app


class TestSEC224TrustedProxyHTTPS(unittest.TestCase):
    """SEC-224: Verify HTTPS enforcement respects trusted proxy configuration."""

    def setUp(self):
        """Create a temporary database and app instance for testing."""
        self.db_fd, self.db_path = tempfile.mkstemp(suffix='.db')
        os.close(self.db_fd)
        
        # Create app in production mode to enable HTTPS enforcement
        # Configure 127.0.0.1 as a trusted proxy for the trusted-proxy test
        self.app = launch_app.LaunchApp(
            db_path=self.db_path,
            token_secret="***",
            environment="production",
            public_host="example.ztlp",
            trusted_proxies="127.0.0.1/32",
        )

    def tearDown(self):
        """Clean up temporary database."""
        if os.path.exists(self.db_path):
            os.unlink(self.db_path)

    def test_https_enforcement_with_untrusted_forwarded_proto(self):
        """
        SEC-224 regression: When a request arrives with X-Forwarded-Proto: https
        but comes from an untrusted source (REMOTE_ADDR not in trusted list),
        the app must NOT skip HTTPS redirect.
        
        Before fix: The app trusted HTTP_X_FORWARDED_PROTO from any peer.
        After fix: The app only trusts forwarded headers from configured proxies.
        """
        # Simulate a plaintext HTTP request with spoofed X-Forwarded-Proto
        environ = {
            'REQUEST_METHOD': 'GET',
            'PATH_INFO': '/start',
            'QUERY_STRING': '',
            'REMOTE_ADDR': '203.0.113.42',  # Untrusted peer (example TEST-NET-3)
            'HTTP_X_FORWARDED_PROTO': 'https',  # Spoofed by attacker
            'HTTP_HOST': 'example.ztlp',
            'wsgi.url_scheme': 'http',  # Actual connection is plaintext
        }
        
        captured_response = {}
        def start_response(status, headers):
            captured_response['status'] = status
            captured_response['headers'] = dict(headers)
        
        # Call the app
        body = self.app(environ, start_response)
        
        # Verify the response is a redirect (301/302), not a direct response
        self.assertIn(captured_response['status'], ['301 Moved Permanently', '302 Found'])
        
        # Verify redirect Location is HTTPS
        location = captured_response['headers'].get('Location', '')
        self.assertTrue(location.startswith('https://'), 
                       f"Expected HTTPS redirect, got: {location}")

    def test_https_enforcement_with_trusted_forwarded_proto(self):
        """
        SEC-224: When a request arrives with X-Forwarded-Proto: https from a
        trusted proxy, the app should accept it and not redirect.
        
        This test verifies the trusted-proxy path still works after the fix.
        """
        # Simulate a request from a trusted proxy (loopback in test)
        environ = {
            'REQUEST_METHOD': 'GET',
            'PATH_INFO': '/start',
            'QUERY_STRING': '',
            'REMOTE_ADDR': '127.0.0.1',  # Trusted proxy (loopback)
            'HTTP_X_FORWARDED_PROTO': 'https',  # Set by trusted proxy
            'HTTP_HOST': 'example.ztlp',
            'wsgi.url_scheme': 'http',  # Proxy forwards as plaintext
        }
        
        captured_response = {}
        def start_response(status, headers):
            captured_response['status'] = status
            captured_response['headers'] = dict(headers)
        
        # Call the app
        body = self.app(environ, start_response)
        
        # Verify the response is NOT a redirect (should be 200 OK)
        self.assertEqual(captured_response['status'], '200 OK',
                        f"Expected 200 OK from trusted proxy, got: {captured_response['status']}")

    def test_https_enforcement_direct_connection(self):
        """
        SEC-224: Direct HTTPS connections (no X-Forwarded-Proto) should work
        without redirect.
        """
        environ = {
            'REQUEST_METHOD': 'GET',
            'PATH_INFO': '/start',
            'QUERY_STRING': '',
            'REMOTE_ADDR': '203.0.113.42',
            'HTTP_HOST': 'example.ztlp',
            'wsgi.url_scheme': 'https',  # Direct HTTPS connection
        }
        
        captured_response = {}
        def start_response(status, headers):
            captured_response['status'] = status
            captured_response['headers'] = dict(headers)
        
        body = self.app(environ, start_response)
        
        # Should return 200 OK, not redirect
        self.assertEqual(captured_response['status'], '200 OK')


class TestSEC225TrustedProxyClientIP(unittest.TestCase):
    """SEC-225: Verify client IP resolution respects trusted proxy configuration."""

    def setUp(self):
        """Create a temporary database and app instance for testing."""
        self.db_fd, self.db_path = tempfile.mkstemp(suffix='.db')
        os.close(self.db_fd)
        
        # Configure 127.0.0.1 as a trusted proxy for the trusted-proxy test
        self.app = launch_app.LaunchApp(
            db_path=self.db_path,
            token_secret="***",
            environment="test",
            public_host="example.ztlp",
            trusted_proxies="127.0.0.1/32",
        )

    def tearDown(self):
        """Clean up temporary database."""
        if os.path.exists(self.db_path):
            os.unlink(self.db_path)

    def test_client_ip_ignores_untrusted_xff(self):
        """
        SEC-225 regression: When a request has X-Forwarded-For but comes from
        an untrusted peer (REMOTE_ADDR not in trusted list), the app must use
        REMOTE_ADDR, not the spoofed X-Forwarded-For.
        
        Before fix: The app trusted X-Forwarded-For from any peer.
        After fix: The app only trusts X-Forwarded-For from configured proxies.
        """
        environ = {
            'REMOTE_ADDR': '203.0.113.42',  # Untrusted peer (example TEST-NET-3)
            'HTTP_X_FORWARDED_FOR': '198.51.100.99',  # Spoofed by attacker
        }
        
        client_ip = self.app.client_ip(environ)
        
        # Should use REMOTE_ADDR, not X-Forwarded-For
        self.assertEqual(client_ip, '203.0.113.42',
                        f"Expected REMOTE_ADDR for untrusted peer, got: {client_ip}")

    def test_client_ip_accepts_trusted_xff(self):
        """
        SEC-225: When a request has X-Forwarded-For from a trusted proxy,
        the app should use the forwarded IP.
        
        This test verifies the trusted-proxy path still works after the fix.
        """
        environ = {
            'REMOTE_ADDR': '127.0.0.1',  # Trusted proxy (loopback)
            'HTTP_X_FORWARDED_FOR': '198.51.100.99',  # Set by trusted proxy
        }
        
        client_ip = self.app.client_ip(environ)
        
        # Should use X-Forwarded-For from trusted proxy
        self.assertEqual(client_ip, '198.51.100.99',
                        f"Expected X-Forwarded-For from trusted proxy, got: {client_ip}")

    def test_client_ip_fallback_to_remote_addr(self):
        """
        SEC-225: When there's no X-Forwarded-For, fall back to REMOTE_ADDR.
        """
        environ = {
            'REMOTE_ADDR': '203.0.113.42',
        }
        
        client_ip = self.app.client_ip(environ)
        
        self.assertEqual(client_ip, '203.0.113.42')

    def test_client_ip_rate_limit_quota_enforcement(self):
        """
        SEC-225: Verify that rate limiting uses the correct client IP,
        preventing quota bypass via X-Forwarded-For spoofing.
        """
        now = dt.datetime.now(dt.timezone.utc)

        # Simulate multiple requests from the same actual IP but different
        # spoofed X-Forwarded-For values
        for i in range(25):  # Exceed typical IP rate limit (20/hour)
            environ = {
                'REMOTE_ADDR': '203.0.113.42',  # Same actual attacker
                'HTTP_X_FORWARDED_FOR': f'198.51.100.{i}',  # Different spoofed IPs
            }

            client_ip = self.app.client_ip(environ)
            self.app.record_rate_attempt("ip", client_ip, now)

        # Check if the attacker's real IP is rate limited
        test_environ = {
            'REMOTE_ADDR': '203.0.113.42',
        }
        test_ip = self.app.client_ip(test_environ)

        is_limited = self.app.rate_limit_exceeded(
            "ip", test_ip, now, limit=20, window=dt.timedelta(hours=1)
        )

        # Should be rate limited because all attempts map to the same real IP
        self.assertTrue(is_limited,
                       "Rate limit should catch quota bypass via X-Forwarded-For spoofing")

    def test_client_ip_stops_at_unparseable_hop(self):
        """
        SEC-225 (CodeRabbit PR #207): an unparseable hop must STOP the XFF walk,
        not be skipped. A trusted LB that preserves source ports emits hops like
        ``198.51.100.99, 203.0.113.42:54321``. Before the fix the rightmost hop
        failed ``ip_address()`` and was ``continue``d, returning the attacker-
        supplied earlier entry (198.51.100.99) as the onboarding quota key —
        letting callers rotate that key. The walk must now halt at the
        unparseable hop and fall back to REMOTE_ADDR.
        """
        environ = {
            'REMOTE_ADDR': '127.0.0.1',  # trusted proxy
            'HTTP_X_FORWARDED_FOR': '198.51.100.99, not-an-ip:54321',
        }
        client_ip = self.app.client_ip(environ)
        # Hard stop at the unparseable hop -> REMOTE_ADDR, never the earlier entry.
        self.assertEqual(client_ip, '127.0.0.1',
                         f"Expected hard stop at unparseable hop -> REMOTE_ADDR, got: {client_ip}")

    def test_client_ip_accepts_ip_with_port(self):
        """
        SEC-225: a trusted LB that preserves the client source port emits
        ``IP:port`` hops. Those must be normalized to the bare IP and honored as
        the client address (rightmost untrusted hop wins).
        """
        environ = {
            'REMOTE_ADDR': '127.0.0.1',  # trusted proxy
            'HTTP_X_FORWARDED_FOR': '198.51.100.99:54321, 203.0.113.7:41234',
        }
        client_ip = self.app.client_ip(environ)
        # Rightmost hop is the real client; its port is stripped.
        self.assertEqual(client_ip, '203.0.113.7',
                         f"Expected port-stripped client IP, got: {client_ip}")

    def test_client_ip_skips_trusted_proxy_with_port(self):
        """
        SEC-225: an intermediate TRUSTED proxy emitted as ``IP:port`` must be
        recognized (port stripped) and skipped, so the walk continues to the
        untrusted client to its left.
        """
        # Trust the intermediate LB 10.0.0.5 in addition to loopback.
        app = launch_app.LaunchApp(
            db_path=self.db_path,
            token_secret="***",
            environment="test",
            public_host="example.ztlp",
            trusted_proxies="127.0.0.1/32,10.0.0.5/32",
        )
        environ = {
            'REMOTE_ADDR': '127.0.0.1',  # trusted proxy
            'HTTP_X_FORWARDED_FOR': '198.51.100.99, 10.0.0.5:8080',
        }
        client_ip = app.client_ip(environ)
        # 10.0.0.5:8080 normalizes to trusted 10.0.0.5 and is skipped.
        self.assertEqual(client_ip, '198.51.100.99',
                         f"Expected trusted-with-port hop skipped, got: {client_ip}")


if __name__ == '__main__':
    unittest.main()