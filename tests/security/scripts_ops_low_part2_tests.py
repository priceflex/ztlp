#!/usr/bin/env python3
"""Regression tests for 13 LOW security fixes (LOW_ops2.txt).

Tests verify:
- SEC-129: bench/debug_fullstack_single_stream.sh uses mktemp -d for private dir
- SEC-130: bench/run_fullstack_multistream.py uses private per-run directory
- SEC-131: bench/run_multistream.sh uses private per-run directory
- SEC-150: examples/gateway-auth-poc/app.py does not leak computed authenticators
- SEC-151: examples/gateway-auth-poc/app.py escapes control chars in logs
- SEC-152: examples/whoami/app.py escapes control chars in path logs
- SEC-145: demo/ship-cloud-demo.sh restricts credential directory permissions
- SEC-146: demo/ssh-tunnel-demo.sh uses private directory for results
- SEC-147: deploy/http-echo.py escapes control chars in request logs
- SEC-148: docs/plans/ztlp-net-scaffolding/provision_tenant.sh validates discovery
- SEC-149: ebpf/ztlp_xdp.c handles full map gracefully
- SEC-153: fullstack/server-entrypoint.sh does not dump private identity
- SEC-163: interop/handshake_server.exs escapes peer plaintext in logs
"""

import os
import re
import sys
import unittest
from pathlib import Path


class TestLowOpsPart2Security(unittest.TestCase):
    """Test all 13 LOW security fixes."""

    def setUp(self):
        self.wt = Path(__file__).resolve().parents[2]

    def test_sec129_predictable_benchmark_dir_fixed(self):
        """SEC-129: bench/debug_fullstack_single_stream.sh uses mktemp -d."""
        path = self.wt / 'bench' / 'debug_fullstack_single_stream.sh'
        self.assertTrue(path.exists(), f"File not found: {path}")
        
        content = path.read_text()
        # Verify mktemp -d is used for WORK_ROOT
        self.assertIn('mktemp -d', content, "SEC-129: Should use mktemp -d for private directory")
        # Verify chmod 700 is applied
        self.assertIn('chmod 700', content, "SEC-129: Should restrict directory to owner")
        # Verify no predictable /tmp/ztlp-fullstack-debug without XXXXXX
        self.assertNotIn('/tmp/ztlp-fullstack-debug"', content, 
                         "SEC-129: Should not use predictable directory name")

    def test_sec130_predictable_temp_file_fixed(self):
        """SEC-130: bench/run_fullstack_multistream.py uses private directory."""
        path = self.wt / 'bench' / 'run_fullstack_multistream.py'
        self.assertTrue(path.exists(), f"File not found: {path}")
        
        content = path.read_text()
        # Verify --outdir argument exists
        self.assertIn('--outdir', content, "SEC-130: Should support --outdir for private logs")
        # Verify RESULT.write_text is NOT in the global scope without protection
        # The fix should use LOG_DIR (which can be private) for results
        self.assertIn('LOG_DIR', content, "SEC-130: Should use configurable LOG_DIR")
        
    def test_sec131_benchmark_output_symlinks_fixed(self):
        """SEC-131: bench/run_multistream.sh uses private directory."""
        path = self.wt / 'bench' / 'run_multistream.sh'
        self.assertTrue(path.exists(), f"File not found: {path}")
        
        content = path.read_text()
        # Should NOT use predictable /tmp/ztlp-multistream
        self.assertNotIn('LOG_DIR="/tmp/ztlp-multistream"', content,
                         "SEC-131: Should not use predictable /tmp directory")
        # Should use mktemp -d for private directory
        self.assertIn('mktemp -d', content, "SEC-131: Should use mktemp -d for private directory")

    def test_sec150_verification_errors_no_authenticator_disclosure(self):
        """SEC-150: examples/gateway-auth-poc/app.py does not leak computed authenticators."""
        path = self.wt / 'examples' / 'gateway-auth-poc' / 'app.py'
        self.assertTrue(path.exists(), f"File not found: {path}")
        
        content = path.read_text()
        # Verify the verify_signature function exists
        self.assertIn('def verify_signature', content, "SEC-150: verify_signature should exist")
        # Verify detail does NOT include 'expected' MAC in error messages
        # Look for the HMAC mismatch return
        self.assertIn('HMAC mismatch', content, "SEC-150: Should have HMAC mismatch error")
        # Verify it's a generic message (no actual digest leaked)
        mismatch_section = content[content.find('if not hmac_ok'):content.find('return False, "HMAC mismatch')]
        self.assertNotIn('expected', mismatch_section, 
                         "SEC-150: Should not leak computed authenticator in error detail")

    def test_sec151_unescaped_request_targets_fixed(self):
        """SEC-151: examples/gateway-auth-poc/app.py escapes control chars in logs."""
        path = self.wt / 'examples' / 'gateway-auth-poc' / 'app.py'
        self.assertTrue(path.exists(), f"File not found: {path}")
        
        content = path.read_text()
        # Find the log_message method
        self.assertIn('def log_message', content, "SEC-151: log_message should exist")
        # Verify it actually escapes/sanitizes — look for safe_msg = repr(...)
        method_start = content.find('def log_message')
        rest = content[method_start:]
        next_def = re.search(r'\n    def |\nclass ', rest[20:])
        method_body = rest[:next_def.start() + 20] if next_def else rest[:800]
        self.assertTrue(
            re.search(r'safe_msg\s*=\s*repr\(fmt\s*%\s*args\)', method_body),
            "SEC-151: log_message should call repr() on fmt % args")
        self.assertTrue(
            'print(' in method_body and 'safe_msg' in method_body,
            "SEC-151: log_message should use safe_msg in print output")

    def test_sec152_unescaped_paths_fixed(self):
        """SEC-152: examples/whoami/app.py escapes control chars in path logs."""
        path = self.wt / 'examples' / 'whoami' / 'app.py'
        self.assertTrue(path.exists(), f"File not found: {path}")
        
        content = path.read_text()
        # Find the stderr.write that logs the path
        self.assertIn('sys.stderr.write', content, "SEC-152: Should have stderr logging")
        # Verify path is escaped — the write call must use a safe variable that was escaped with repr()
        path_log_section = content[content.find('sys.stderr.write'):content.find('sys.stderr.write')+400]
        # Check for the pattern: safe_path = repr(path) followed by stderr.write using safe_path
        self.assertTrue(
            re.search(r'safe_path\s*=\s*repr\(path\)', content),
            "SEC-152: Should call repr(path) to create safe_path")
        self.assertTrue(
            re.search(r'sys\.stderr\.write\([^)]*safe_path', path_log_section),
            "SEC-152: sys.stderr.write should use safe_path (escaped with repr)")

    def test_sec145_writable_storage_fixed(self):
        """SEC-145: demo/ship-cloud-demo.sh restricts credential directory permissions."""
        path = self.wt / 'demo' / 'ship-cloud-demo.sh'
        self.assertTrue(path.exists(), f"File not found: {path}")
        
        content = path.read_text()
        # Should NOT use chmod 777 for credential directories
        self.assertNotIn('chmod 777 /var/lib/ztlp', content,
                         "SEC-145: Should not use 777 permissions for credentials")
        # Should use restrictive permissions (700 or 750)
        has_restrictive = ('chmod 700' in content or 
                          'chmod 750' in content or
                          'chmod 0700' in content or
                          'chmod 0750' in content)
        self.assertTrue(has_restrictive,
                       "SEC-145: Should use restrictive permissions (700/750) for credentials")

    def test_sec146_predictable_temp_file_fixed(self):
        """SEC-146: demo/ssh-tunnel-demo.sh uses private directory for results."""
        path = self.wt / 'demo' / 'ssh-tunnel-demo.sh'
        self.assertTrue(path.exists(), f"File not found: {path}")
        
        content = path.read_text()
        # Verify DEMO_DIR uses mktemp -d
        self.assertIn('DEMO_DIR=$(mktemp -d)', content,
                     "SEC-146: Should use mktemp -d for DEMO_DIR")
        # Verify flood-result is inside DEMO_DIR (not /tmp/ztlp-flood-result)
        self.assertNotIn('/tmp/ztlp-flood-result', content,
                        "SEC-146: Should not use predictable /tmp/ztlp-flood-result")
        # flood-result should be in $DEMO_DIR
        self.assertIn('$DEMO_DIR/flood-result', content,
                     "SEC-146: flood-result should be in private DEMO_DIR")

    def test_sec147_unescaped_request_lines_fixed(self):
        """SEC-147: deploy/http-echo.py escapes control chars in request logs."""
        path = self.wt / 'deploy' / 'http-echo.py'
        self.assertTrue(path.exists(), f"File not found: {path}")
        
        content = path.read_text()
        # Find log_message method
        self.assertIn('def log_message', content, "SEC-147: log_message should exist")
        # Verify escaping is actually called in the method body — look for safe_msg = repr(...)
        method_start = content.find('def log_message')
        rest = content[method_start:]
        next_def = re.search(r'\n    def |\nclass ', rest[20:])
        method_body = rest[:next_def.start() + 20] if next_def else rest[:800]
        self.assertTrue(
            re.search(r'safe_msg\s*=\s*repr\(format\s*%\s*args\)', method_body),
            "SEC-147: log_message should call repr() on format % args")
        self.assertTrue(
            'sys.stdout.write' in method_body and 'safe_msg' in method_body,
            "SEC-147: log_message should use safe_msg in stdout.write")

    def test_sec148_http_discovery_validated(self):
        """SEC-148: provision_tenant.sh validates discovery responses."""
        path = self.wt / 'docs' / 'plans' / 'ztlp-net-scaffolding' / 'provision_tenant.sh'
        self.assertTrue(path.exists(), f"File not found: {path}")
        
        content = path.read_text()
        # Every curl discovery command must use an https:// URL regardless of flags,
        # and no curl invocation may target a plaintext http:// URL.
        self.assertRegex(
            content,
            r'curl\b[^\n]*\bhttps://',
            "SEC-148: Discovery curl command must use an https:// URL",
        )
        self.assertNotRegex(
            content,
            r'curl\b[^\n]*\bhttp://',
            "SEC-148: Must not invoke curl against a plaintext http:// URL",
        )
        # Should validate the IP format with a regex
        self.assertIn('=~ ^[0-9]+', content,
                     "SEC-148: Should validate IP address format")

    def test_sec149_hello_buckets_map_full_fixed(self):
        """SEC-149: ebpf/ztlp_xdp.c handles full map gracefully."""
        path = self.wt / 'ebpf' / 'ztlp_xdp.c'
        self.assertTrue(path.exists(), f"File not found: {path}")
        
        content = path.read_text()
        # Verify the map insertion failure is handled
        self.assertIn('bpf_map_update_elem', content, "SEC-149: Should have map update")
        # Should check return value and handle failure
        self.assertIn('STAT_HELLO_MAP_FULL_DROPS', content,
                     "SEC-149: Should have stat for map full drops")
        # Should NOT just return XDP_PASS on failure (should fail closed or have fallback)
        failure_section = content[content.find('if (bpf_map_update_elem'):
                                 content.find('if (bpf_map_update_elem')+500]
        # Should have XDP_DROP or other protective action
        self.assertIn('XDP_DROP', failure_section,
                     "SEC-149: Should fail closed when map is full")

    def test_sec153_private_identity_not_dumped(self):
        """SEC-153: fullstack/server-entrypoint.sh does not dump private identity."""
        path = self.wt / 'fullstack' / 'server-entrypoint.sh'
        self.assertTrue(path.exists(), f"File not found: {path}")
        
        content = path.read_text()
        # Should NOT cat the entire identity file
        # Look for patterns like: cat "${KEY_FILE}" | head -5
        self.assertNotIn('cat "${KEY_FILE}"', content,
                        "SEC-153: Should not cat entire identity file")
        # Should either not log it at all, or only log public fields
        # Check if there's any identity logging
        if 'KEY_FILE' in content and 'cat' in content:
            # If it does log something, verify it's selective (jq, grep, etc.)
            identity_log = content[content.find('cat'):content.find('cat')+200]
            has_filtering = ('jq' in identity_log or 
                           'grep' in identity_log or
                           'python' in identity_log)
            self.assertTrue(has_filtering,
                           "SEC-153: Should only log public fields, not entire file")

    def test_sec163_peer_plaintext_escaped(self):
        """SEC-163: interop/handshake_server.exs escapes peer plaintext in logs."""
        path = self.wt / 'interop' / 'handshake_server.exs'
        self.assertTrue(path.exists(), f"File not found: {path}")
        
        content = path.read_text()
        # Find IO.puts with plaintext
        self.assertIn('IO.puts', content, "SEC-163: Should have IO.puts for logging")
        # Verify inspect() or similar escaping is used BEFORE the Decrypted log line
        # Look for the pattern: safe_text = inspect(plaintext, ...) then IO.puts with safe_text
        decrypted_pos = content.find('Decrypted')
        # Check 300 chars before 'Decrypted' to find the inspect call
        pre_section = content[max(0, decrypted_pos-300):decrypted_pos]
        has_escaping = ('inspect(' in pre_section or
                       'String.escape' in pre_section or
                       'Base.encode' in pre_section)
        self.assertTrue(has_escaping,
                       "SEC-163: Should escape/inspect peer plaintext in logs")


if __name__ == '__main__':
    unittest.main(verbosity=2)