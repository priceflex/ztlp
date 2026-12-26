#!/usr/bin/env python3
"""Security regression tests for the scripts/ops/stress surface (cards
SEC-210..SEC-223).

Each test is written so it FAILS on the pre-fix code and passes only after
the fix lands. Run: python3 -m unittest tests/security/scripts_ops_low_part1_tests.py -v
"""
import os
import re
import subprocess
import tempfile
import unittest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


def repo_path(*parts):
    return os.path.join(REPO, *parts)


def read(*parts):
    with open(repo_path(*parts), encoding="utf-8") as f:
        return f.read()


def bash_n(*parts):
    return subprocess.run(["bash", "-n", repo_path(*parts)], capture_output=True, text=True)


# --------------------------------------------------------------------------
# SEC-210/211: scripts/deploy/capture-env.sh — private umask + no stderr leak
# --------------------------------------------------------------------------
class Sec210_211CaptureEnv(unittest.TestCase):
    SRC = ("scripts", "deploy", "capture-env.sh")

    def test_bash_syntax_ok(self):
        r = bash_n(*self.SRC)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_umask_077_before_output(self):
        src = read(*self.SRC)
        # SEC-210: establish private permissions before ANY credential-bearing output.
        self.assertIn("umask 077", src,
                      "must set umask 077 before writing any credential files")
        # The umask must come before the first bundle file write (exec-env.txt
        # redirection inside the docker exec step).
        umask_pos = src.find("umask 077")
        exec_env_write_pos = src.find('$bundle/exec-env.txt')
        self.assertGreater(exec_env_write_pos, 0,
                           "could not locate exec-env.txt write site")
        self.assertLess(umask_pos, exec_env_write_pos,
                        "umask must be set before first credential-bearing file write")

    def test_bundle_dir_private_on_creation(self):
        src = read(*self.SRC)
        # SEC-210: fresh bundle dir must be mode 700 and reject unsafe existing dirs.
        self.assertRegex(src, r"chmod\s+700.*\$bundle|chmod.*bundle",
                         "bundle directory must be chmod 700 on creation")
        self.assertRegex(src, r"stat.*%u|stat.*owner|id -u",
                         "must check bundle dir ownership before reusing")
        self.assertRegex(src, r"stat.*%a|stat.*perms",
                         "must check bundle dir permissions before reusing")

    def test_no_stderr_leak_on_failure(self):
        src = read(*self.SRC)
        # SEC-211: failure handler must NOT cat the captured env to stderr.
        self.assertNotRegex(src, r'cat\s+"\$bundle/exec-env\.txt"\s*>&2',
                            "failure handler must not expose captured env values on stderr")
        # Instead it must print fixed message + exit code + bundle location.
        self.assertRegex(src, r'exit_code=\$\?|exit.*code.*\$bundle',
                         "failure must report exit code and bundle location, not values")


# --------------------------------------------------------------------------
# SEC-212: scripts/ios-syslog-capture.sh — mutable PID file DoS
# --------------------------------------------------------------------------
class Sec212IosSyslogPid(unittest.TestCase):
    SRC = ("scripts", "ios-syslog-capture.sh")

    def test_bash_syntax_ok(self):
        r = bash_n(*self.SRC)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_private_remote_temp_dir(self):
        src = read(*self.SRC)
        # SEC-212: must create a fresh private remote dir with mktemp -d.
        self.assertIn("mktemp -d", src,
                      "must create private remote working directory with mktemp -d")
        self.assertRegex(src, r"chmod\s+700.*REMOTE_TMP|chmod.*700.*tmp",
                         "remote temp dir must be mode 700")
        self.assertRegex(src, r"trap.*rm.*REMOTE_TMP.*EXIT",
                         "remote temp dir must be removed via exit trap")

    def test_no_predictable_pid_file_readback(self):
        src = read(*self.SRC)
        # SEC-212: collector PID must be captured from shell state ($!), not
        # recovered from a mutable file in shared storage.
        self.assertNotRegex(src, r'cat.*REMOTE_PID|kill.*cat.*pid',
                            "must not recover signal target from mutable PID file")
        # Instead, capture PID directly into shell variable (in the remote
        # heredoc the $ is escaped as \$, so match COLLECTOR_PID=\$! / =\$!).
        self.assertRegex(src, r'COLLECTOR_PID=\\?\$!|PID=\\?\$!',
                         "must capture collector PID directly from backgrounding shell")


# --------------------------------------------------------------------------
# SEC-213..221: scripts/ztlp-server-preflight.sh — predictable temp files
# --------------------------------------------------------------------------
class Sec213to221PreflightTempFiles(unittest.TestCase):
    SRC = ("scripts", "ztlp-server-preflight.sh")

    def test_bash_syntax_ok(self):
        r = bash_n(*self.SRC)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_no_predictable_tmp_paths(self):
        src = read(*self.SRC)
        # SEC-213..221: all check output must live in private mktemp -d dir.
        for bad in ("/tmp/ztlp_ns_status.txt", "/tmp/ztlp_ns_err.txt",
                    "/tmp/ztlp_ns_env.txt", "/tmp/ztlp_ns_logs.txt",
                    "/tmp/ztlp_relay_status.txt", "/tmp/ztlp_relay_err.txt",
                    "/tmp/ztlp_relay_logs.txt", "/tmp/ztlp_gw_status.txt",
                    "/tmp/ztlp_gw_err.txt", "/tmp/ztlp_gw_net.txt",
                    "/tmp/ztlp_gw_ns_rpc.txt", "/tmp/ztlp_gw_ports.txt",
                    "/tmp/ztlp_gw_logs.txt", "/tmp/ztlp_ns_query.txt",
                    "/tmp/ztlp_bench_api.json", "/tmp/ztlp_bench_api.err"):
            self.assertNotIn(bad, src,
                             f"predictable shared-tmp path {bad} must live inside "
                             "a private mktemp -d directory")

    def test_private_dir_and_cleanup_trap(self):
        src = read(*self.SRC)
        # SEC-213..221: must create private dir and clean up on exit.
        self.assertIn("mktemp -d", src,
                      "preflight must create a private working directory")
        self.assertRegex(src, r"trap[^\\n]*(cleanup|rm -rf)[^\\n]*EXIT|trap[^\\n]*EXIT",
                         "temporary directory must be removed via an exit trap")
        self.assertRegex(src, r"chmod\s+700.*WORK_DIR|chmod.*WORK_DIR.*700",
                         "working directory must be mode 700")


# --------------------------------------------------------------------------
# SEC-222: scripts/ztlp-server-preflight.sh — HTTP benchmark API credential
# --------------------------------------------------------------------------
class Sec222BootstrapApiHttps(unittest.TestCase):
    SRC = ("scripts", "ztlp-server-preflight.sh")

    def test_https_default(self):
        src = read(*self.SRC)
        # SEC-222: default endpoint must be HTTPS, not HTTP.
        self.assertRegex(src, r'BOOTSTRAP_API.*https://',
                         "BOOTSTRAP_API default must use HTTPS")

    def test_reject_non_https(self):
        src = read(*self.SRC)
        # SEC-222: must reject non-HTTPS endpoints before sending credential.
        self.assertRegex(src, r'if.*BOOTSTRAP_API.*!=.*https|elif.*!=.*https',
                         "must check for HTTPS scheme before sending bearer token")
        self.assertRegex(src, r'fail.*HTTPS.*plaintext|fail.*must.*HTTPS',
                         "must fail when endpoint is not HTTPS")

    def test_curl_proto_https_only(self):
        src = read(*self.SRC)
        # SEC-222: curl must be restricted to HTTPS protocol.
        self.assertIn("--proto '=https'", src,
                      "curl must use --proto '=https' to enforce encrypted transport")


# --------------------------------------------------------------------------
# SEC-223: stress/impairment-proxy.py — persistent UDP state amplification
# --------------------------------------------------------------------------
class Sec223ImpairmentProxyState(unittest.TestCase):
    SRC = ("stress", "impairment-proxy.py")

    def test_py_syntax_ok(self):
        r = subprocess.run(["python3", "-m", "py_compile", repo_path(*self.SRC)],
                          capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_no_unbounded_client_addr_dict(self):
        src = read(*self.SRC)
        # SEC-223: must not keep unbounded dict of all observed client addrs.
        self.assertNotRegex(src, r'self\._client_addrs\s*:\s*dict|self\._client_addrs\s*=\s*{}',
                            "must not keep unbounded dict of client addresses")
        self.assertNotRegex(src, r'self\._client_addrs\[addr\]',
                            "must not store every observed client address")

    def test_latest_client_only(self):
        src = read(*self.SRC)
        # SEC-223: must track only the most recent client address.
        self.assertRegex(src, r'self\._latest_client_addr.*Optional|self\._latest_client_addr.*None',
                         "must track latest client address as Optional")
        self.assertRegex(src, r'self\._latest_client_addr\s*=\s*addr',
                         "must update latest client address on each upstream packet")

    def test_no_linear_search_on_reply(self):
        src = read(*self.SRC)
        # SEC-223: reply selection must be O(1), not linear search over history.
        self.assertNotRegex(src, r'max\(self\._client_addrs|for.*in.*self\._client_addrs',
                            "must not linear-search over historical client addresses")
        # Instead, use the single latest client directly.
        self.assertRegex(src, r'if.*self\._latest_client_addr.*is.*not.*None',
                         "must check latest client is set before using it")


if __name__ == "__main__":
    unittest.main(verbosity=2)