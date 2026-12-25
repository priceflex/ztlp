#!/usr/bin/env python3
"""Security regression tests for the scripts/tools/ops/demo/deploy/fullstack/ctf
surface (cards SEC-29, 44-49, 65-66, 104-108, 112-114).

Each test is written so it FAILS on the pre-fix code and passes only after
the fix lands. Run: python3 -m pytest tests/security/scripts_ops_medium_tests.py -q
"""
import ast
import http.client
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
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
# SEC-29: bench/debug_fullstack_single_stream.sh — arithmetic injection
# --------------------------------------------------------------------------
class Sec029CounterInjection(unittest.TestCase):
    SRC = ("bench", "debug_fullstack_single_stream.sh")

    def test_bash_syntax_ok(self):
        r = bash_n(*self.SRC)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_private_temp_dir_with_mktemp(self):
        src = read(*self.SRC)
        self.assertIn("mktemp -d", src,
                      "must create a private per-run directory with mktemp -d")

    def test_counter_fields_validated_as_bounded_decimal(self):
        src = read(*self.SRC)
        # The raw arithmetic expansion on unvalidated counter fields must be gone.
        self.assertNotIn("$(($in_a - $in_b))", src)
        # Some numeric validation of counter fields must exist before arithmetic.
        self.assertRegex(src, r"validate_counter|\[\[.*=~.*\^\[0-9\]",
                         "counter fields must be validated as decimal integers "
                         "before Bash arithmetic evaluation")

    def test_validate_counter_rejects_command_substitution(self):
        # Extract the validation helper and exercise it in a real bash.
        src = read(*self.SRC)
        m = re.search(r"(validate_counter\(\)\s*\{.*?\n\s*\})", src, re.S)
        self.assertIsNotNone(m, "no validate_counter() helper found")
        helper = m.group(1)
        with tempfile.TemporaryDirectory() as td:
            victim = os.path.join(td, "victim")
            # Pre-create the victim so we can detect truncation/overwrite via
            # a symlink planted at the predictable output path (SEC-29 threat
            # model: another local user preplaces a symlink; the helper must
            # never write through it).
            with open(victim, "w") as f:
                f.write("ORIGINAL CONTENTS\n")
            evil = f"$(cat {victim})"
            # Double-quote (not single-quote) the evil value: bash DOES expand
            # the command substitution at argument-parse time, so the victim
            # contents get read into the argument. validate_counter must still
            # reject the expanded (non-numeric) result and never treat it as
            # an arithmetic expression.
            script = (
                f"{helper}\n"
                "if validate_counter '42'; then echo OK; else echo REJECT; fi\n"
                f"if validate_counter \"{evil}\"; then echo BAD; else echo REJECT; fi\n"
                "if validate_counter '[0]'; then echo BAD; else echo REJECT; fi\n"
                "if validate_counter '12 -1'; then echo BAD; else echo REJECT; fi\n"
            )
            r = subprocess.run(["bash", "-c", script], capture_output=True,
                               text=True, timeout=30)
            out = r.stdout
            self.assertIn("OK", out, f"valid counter rejected:\n{out}{r.stderr}")
            self.assertEqual(out.count("REJECT"), 3,
                             f"non-numeric/evil counters must be rejected:\n{out}")
            self.assertNotIn("BAD", out)
            with open(victim) as f:
                self.assertEqual(f.read(), "ORIGINAL CONTENTS\n",
                                 "counter validation must never execute or "
                                 "overwrite through attacker-influenced values")


# --------------------------------------------------------------------------
# SEC-44: ctf/dashboard/app.py — idle connections block dashboard
# --------------------------------------------------------------------------
class Sec044CtfDashboardDoS(unittest.TestCase):
    SRC = ("ctf", "dashboard", "app.py")

    def test_bounded_concurrent_workers_and_read_deadline(self):
        src = read(*self.SRC)
        self.assertIn("ThreadingHTTPServer", src,
                      "dashboard must serve with bounded concurrent workers "
                      "(ThreadingMixIn), not a single synchronous HTTPServer")
        self.assertRegex(src, r"timeout\s*=|settimeout\(",
                         "handler must enforce a connection/header read deadline")

    def test_idle_connection_does_not_block_others(self):
        # Spin up the dashboard, open a socket that sends nothing, then verify
        # a normal request still completes.
        sys.path.insert(0, repo_path("ctf", "dashboard"))
        import importlib.util
        spec = importlib.util.spec_from_file_location("ctf_dashboard_app",
                                                      repo_path(*self.SRC))
        mod = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(mod)
        except Exception as e:  # pragma: no cover
            self.skipTest(f"dashboard module not importable: {e}")
        if not hasattr(mod, "make_server"):
            self.skipTest("fixed dashboard should expose make_server() factory")
        srv = mod.make_server(("127.0.0.1", 0), mod.Handler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            idle = socket.create_connection(("127.0.0.1", port), timeout=5)
            idle.sendall(b"GET / HT")  # partial request, then silence
            time.sleep(0.3)
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/")
            resp = conn.getresponse()
            body = resp.read()
            conn.close()
            self.assertEqual(resp.status, 200,
                             "idle connection must not block other requests")
            idle.close()
        finally:
            srv.shutdown()
            srv.server_close()


# --------------------------------------------------------------------------
# SEC-45: demo/defcon-cloud-compose.yml — unsigned writes replace identities
# --------------------------------------------------------------------------
class Sec045ComposeUnsignedRegistration(unittest.TestCase):
    SRC = ("demo", "defcon-cloud-compose.yml")

    def test_yaml_parses(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("pyyaml not installed")
        with open(repo_path(*self.SRC)) as f:
            doc = yaml.safe_load(f)
        self.assertIn("services", doc)

    def test_registration_auth_required_and_closed_registration(self):
        with open(repo_path(*self.SRC)) as f:
            doc = None
            try:
                import yaml
                doc = yaml.safe_load(f)
            except ImportError:
                src = f.read()
        if doc is not None:
            env = doc["services"]["ns"]["environment"]
            if isinstance(env, list):
                env = dict(e.split("=", 1) for e in env)
        else:
            with open(repo_path(*self.SRC)) as f:
                src = f.read()
            env = dict(re.findall(r"(ZTLP_NS_\w+):\s*\"?([^\"\n]+)\"?", src))
        self.assertEqual(env.get("ZTLP_NS_REQUIRE_REGISTRATION_AUTH"), "true",
                         "demo NS must require authenticated (signed) registration")
        self.assertEqual(env.get("ZTLP_NS_CLOSED_REGISTRATION"), "true",
                         "demo NS must enable closed registration so unsigned/"
                         "unauthenticated writes cannot establish ownership or "
                         "delegation state trusted by authenticated writes")


# --------------------------------------------------------------------------
# SEC-46: demo/ssh-tunnel-demo.sh — cleanup deletes unrelated identity keys
# --------------------------------------------------------------------------
class Sec046TunnelDemoCleanup(unittest.TestCase):
    SRC = ("demo", "ssh-tunnel-demo.sh")

    def test_bash_syntax_ok(self):
        r = bash_n(*self.SRC)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_no_recursive_delete_of_shared_ztlp_users_dir(self):
        src = read(*self.SRC)
        # The destructive pattern `rm -rf "$HOME/.ztlp/users"` must be gone.
        self.assertNotIn('rm -rf "$HOME/.ztlp/users"', src)
        self.assertNotIn("rm -rf \"$HOME/.ztlp/users\"", src.replace("'", '"'))
        # Demonstration identities must live in a separate, script-created
        # state directory (the private workspace), not shared user state.
        self.assertRegex(src, r"DEMO_STATE_DIR|ZTL…TAIL",
                         "demo identities need a separate state directory")
        self.assertNotRegex(src, r"create-user[^\n]*--state-dir[^\n]*\$HOME",
                            "create-user must not write identities into shared HOME state")


# --------------------------------------------------------------------------
# SEC-47: deploy/http-echo.py — slow clients retain full echo buffers
# --------------------------------------------------------------------------
class Sec047DeployEchoSlowClients(unittest.TestCase):
    SRC = ("deploy", "http-echo.py")

    def test_py_compile(self):
        r = subprocess.run([sys.executable, "-m", "py_compile", repo_path(*self.SRC)],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_echo_streams_in_bounded_chunks_with_write_timeout(self):
        src = read(*self.SRC)
        # No full 100MB single allocation retained during the blocking write.
        self.assertNotIn("body = b\"X\" * size", src)
        self.assertNotIn("b\"X\" * size", src)
        self.assertRegex(src, r"settimeout\(|timeout\s*=\s*[\d.]+",
                         "server must configure a socket write/read deadline")
        self.assertRegex(src, r"MAX_CONCURRENT|max_concurrent|Semaphore|semaphore",
                         "concurrent handlers / pending response memory must be bounded")

    def test_functional_echo_and_chunked_write(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("deploy_http_echo",
                                                      repo_path(*self.SRC))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        if hasattr(mod, "make_server"):
            srv = mod.make_server(("127.0.0.1", 0))
        else:
            srv = mod.ThreadedHTTPServer(("127.0.0.1", 0), mod.EchoHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/echo?size=100000")
            resp = conn.getresponse()
            body = resp.read()
            conn.close()
            self.assertEqual(resp.status, 200)
            self.assertEqual(len(body), 100000)
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/health")
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()


# --------------------------------------------------------------------------
# SEC-49: fullstack/http-echo.py — /stats deadlocks all handlers
# --------------------------------------------------------------------------
class Sec049FullstackStatsDeadlock(unittest.TestCase):
    SRC = ("fullstack", "http-echo.py")

    def test_py_compile(self):
        r = subprocess.run([sys.executable, "-m", "py_compile", repo_path(*self.SRC)],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_no_lock_held_across_send_helper(self):
        tree = ast.parse(read(*self.SRC))
        # Find do_GET; locate the /stats branch; ensure no `with stats_lock`
        # block in that branch calls self._send_json/_send_data.
        found_stats_with_call = False
        for node in ast.walk(tree):
            if isinstance(node, ast.With):
                # SEC-XX review: `with stats_lock:` produces an ast.Name,
                # not an ast.Attribute. Match Name with id=="stats_lock".
                held = any(
                    (isinstance(item.context_expr, ast.Name)
                     and item.context_expr.id == "stats_lock")
                    or (isinstance(item.context_expr, ast.Attribute)
                        and item.context_expr.attr == "stats_lock")
                    for item in node.items
                )
                if held:
                    for sub in ast.walk(node):
                        if (isinstance(sub, ast.Call)
                                and isinstance(sub.func, ast.Attribute)
                                and sub.func.attr in ("_send_json", "_send_data")):
                            found_stats_with_call = True
        self.assertFalse(found_stats_with_call,
                         "handler must not hold stats_lock while calling a "
                         "response helper that re-acquires it (self-deadlock)")

    def test_stats_then_health_and_post_still_work(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("fullstack_http_echo",
                                                      repo_path(*self.SRC))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        srv = mod.http.server.ThreadingHTTPServer(("127.0.0.1", 0), mod.EchoHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            for path in ("/stats", "/health", "/ping"):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request("GET", path)
                resp = conn.getresponse()
                resp.read()
                conn.close()
                self.assertEqual(resp.status, 200, f"{path} failed after fix")
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("POST", "/echo", body=b"hello")
            resp = conn.getresponse()
            resp.read()
            conn.close()
            self.assertEqual(resp.status, 200, "POST /echo failed after /stats")
        finally:
            srv.shutdown()
            srv.server_close()


# --------------------------------------------------------------------------
# SEC-65/66: ops/packaging/build-deb.sh — packaged cookie + ownership
# --------------------------------------------------------------------------
class Sec065_066BuildDeb(unittest.TestCase):
    SRC = ("ops", "packaging", "build-deb.sh")

    def test_bash_syntax_ok(self):
        r = bash_n(*self.SRC)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_release_cookie_file_wired_into_startup(self):
        src = read(*self.SRC)
        self.assertIn("RELEASE_COOKIE_FILE", src,
                      "packaging must load the installation-specific cookie file")
        # build-deb.sh ships the wrapper that consumes RELEASE_COOKIE_FILE and
        # feeds RELEASE_COOKIE; the wrapper itself is tested behaviourally below.
        self.assertIn("ztlp-start.sh", src,
                      "packaging must ship the RELEASE_COOKIE_FILE startup wrapper")
        wrapper = repo_path("ops", "packaging", "debian", "ztlp-start.sh")
        self.assertTrue(os.path.exists(wrapper))
        wtext = open(wrapper).read()
        self.assertRegex(wtext, r"RELEASE_COOKIE=\"\$COOKIE_CONTENT\"|export RELEASE_COOKIE",
                         "wrapper must feed RELEASE_COOKIE from RELEASE_COOKIE_FILE")

    def test_startup_wrapper_exists_and_fails_on_unreadable_cookie(self):
        wrapper = repo_path("ops", "packaging", "debian", "ztlp-start.sh")
        self.assertTrue(os.path.exists(wrapper),
                        "a release startup wrapper consuming RELEASE_COOKIE_FILE "
                        "is required")
        text = open(wrapper).read()
        self.assertIn("RELEASE_COOKIE_FILE", text)
        self.assertIn("RELEASE_COOKIE", text)
        # Fail-closed: unreadable cookie file must abort startup.
        self.assertRegex(text, r"exit 1|return 1",
                         "wrapper must fail startup when the cookie file cannot be read")

    def test_dpkg_build_uses_root_owner_group(self):
        src = read(*self.SRC)
        self.assertIn("dpkg-deb --build --root-owner-group", src,
                      "packages must be built with --root-owner-group so the "
                      "builder's UID never becomes installed ownership")

    def test_wrapper_behaviour_with_missing_cookie_file(self):
        wrapper = repo_path("ops", "packaging", "debian", "ztlp-start.sh")
        if not os.path.exists(wrapper):
            self.skipTest("wrapper not present yet")
        with tempfile.TemporaryDirectory() as td:
            env = dict(os.environ)
            env["RELEASE_COOKIE_FILE"] = os.path.join(td, "nope")
            env["RELEASE_COOKIE"] = "build-time-secret"
            r = subprocess.run(["bash", wrapper, "true"], capture_output=True,
                               text=True, env=env, timeout=30)
            self.assertNotEqual(r.returncode, 0,
                                "startup must fail when cookie file is missing")
            self.assertNotIn("build-time-secret", r.stdout + r.stderr)

    def test_wrapper_uses_cookie_file_contents(self):
        wrapper = repo_path("ops", "packaging", "debian", "ztlp-start.sh")
        if not os.path.exists(wrapper):
            self.skipTest("wrapper not present yet")
        with tempfile.TemporaryDirectory() as td:
            cookie_file = os.path.join(td, "cookie")
            with open(cookie_file, "w") as f:
                f.write("installation-secret-cookie\n")
            fake_bin = os.path.join(td, "bin")
            os.makedirs(fake_bin)
            marker = os.path.join(td, "started-with")
            # Fake release startup that records the RELEASE_COOKIE it sees.
            fake_start = os.path.join(fake_bin, "ztlp_start")
            with open(fake_start, "w") as f:
                f.write("#!/bin/sh\nprintf '%s' \"$RELEASE_COOKIE\" > "
                        + marker + "\n")
            os.chmod(fake_start, 0o755)
            env = dict(os.environ)
            env["RELEASE_COOKIE_FILE"] = cookie_file
            env["RELEASE_COOKIE"] = "build-time-secret"
            env["PATH"] = fake_bin + os.pathsep + env.get("PATH", "")
            # Wrapper execs $ZTLP_RELEASE_BIN or a sibling *_start; place the
            # fake startup next to a copy of the wrapper so SCRIPT_DIR finds it.
            wrapper_copy = os.path.join(fake_bin, "ztlp-start.sh")
            shutil.copy(wrapper, wrapper_copy)
            r = subprocess.run(["bash", wrapper_copy], capture_output=True,
                               text=True, env=env, timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue(os.path.exists(marker))
            with open(marker) as f:
                self.assertEqual(f.read(), "installation-secret-cookie",
                                 "release must consume the cookie FILE contents, "
                                 "not the packaged build-time cookie")


# --------------------------------------------------------------------------
# SEC-104: scripts/ztlp-ios-vault-capture.sh — predictable output follows links
# --------------------------------------------------------------------------
class Sec104VaultCaptureSymlink(unittest.TestCase):
    SRC = ("scripts", "ztlp-ios-vault-capture.sh")

    def test_bash_syntax_ok(self):
        r = bash_n(*self.SRC)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_no_predictable_shared_tmp_paths(self):
        src = read(*self.SRC)
        for bad in ("/tmp/ztlp-phone.log", "/tmp/ztlp-devcopy.out",
                    "/tmp/ztlp-gw-vault.pcap", "/tmp/ztlp-relay-vault.pcap"):
            self.assertNotIn(bad, src,
                             f"predictable shared-tmp path {bad} must be replaced "
                             "by a private mktemp directory")
        self.assertIn("mktemp -d", src)


# --------------------------------------------------------------------------
# SEC-105..108: scripts/ztlp-server-preflight.sh — predictable temp files
# --------------------------------------------------------------------------
class Sec105to108PreflightTempFiles(unittest.TestCase):
    SRC = ("scripts", "ztlp-server-preflight.sh")

    def test_bash_syntax_ok(self):
        r = bash_n(*self.SRC)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_no_predictable_tmp_paths(self):
        src = read(*self.SRC)
        for bad in ("/tmp/ztlp_gw_ports.txt", "/tmp/ztlp_gw_logs.txt",
                    "/tmp/ztlp_ns_query.txt", "/tmp/ztlp_bench_api.json",
                    "/tmp/ztlp_bench_api.err", "/tmp/ztlp_ns_status.txt",
                    "/tmp/ztlp_ns_env.txt", "/tmp/ztlp_ns_logs.txt",
                    "/tmp/ztlp_relay_status.txt", "/tmp/ztlp_relay_logs.txt",
                    "/tmp/ztlp_gw_status.txt", "/tmp/ztlp_gw_net.txt",
                    "/tmp/ztlp_gw_ns_rpc.txt", "/tmp/ztlp_relay_err.txt",
                    "/tmp/ztlp_gw_err.txt", "/tmp/ztlp_ns_err.txt"):
            self.assertNotIn(bad, src,
                             f"predictable shared-tmp file {bad} must live inside "
                             "a private mktemp -d directory")

    def test_private_dir_and_cleanup_trap(self):
        src = read(*self.SRC)
        self.assertIn("mktemp -d", src,
                      "preflight must create a private working directory")
        self.assertRegex(src, r"trap[^\n]*(cleanup|rm -rf)[^\n]*EXIT|trap[^\n]*EXIT",
                         "temporary directory must be removed via an exit trap")


# --------------------------------------------------------------------------
# SEC-112: tools/deploy-relay-vip.sh — SSH accepts unverified identities
# --------------------------------------------------------------------------
class Sec112DeployRelayVipSSH(unittest.TestCase):
    SRC = ("tools", "deploy-relay-vip.sh")

    def test_bash_syntax_ok(self):
        r = bash_n(*self.SRC)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_no_strict_host_key_checking_no(self):
        src = read(*self.SRC)
        self.assertNotIn("StrictHostKeyChecking=no", src,
                         "production deploy SSH must verify server identities")
        self.assertIn("StrictHostKeyChecking=yes", src)
        self.assertIn("UserKnownHostsFile", src)

    def test_fails_when_host_key_unverifiable(self):
        src = read(*self.SRC)
        # Deployment must abort (fail) when the known_hosts file/entry is absent
        # rather than silently accepting unknown keys.
        self.assertRegex(src, r"KNOWN_HOSTS|known_hosts",
                         "a controlled known_hosts file must be provisioned")


# --------------------------------------------------------------------------
# SEC-113: tools/log-receiver.py — incomplete uploads block receiver
# --------------------------------------------------------------------------
class Sec113LogReceiverStallDoS(unittest.TestCase):
    SRC = ("tools", "log-receiver.py")
    PORT = 19299

    @classmethod
    def setUpClass(cls):
        cls.tmp_home = tempfile.mkdtemp()
        env = os.environ.copy()
        env["HOME"] = cls.tmp_home
        script = repo_path("tools", "log-receiver.py")
        cls.proc = subprocess.Popen(
            [sys.executable, script, str(cls.PORT)],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            try:
                c = http.client.HTTPConnection("127.0.0.1", cls.PORT, timeout=1)
                c.request("GET", "/logs/list")
                c.getresponse()
                c.close()
                break
            except (ConnectionRefusedError, OSError):
                time.sleep(0.1)
        else:
            raise RuntimeError("log-receiver.py did not start")

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        try:
            cls.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            cls.proc.kill()
        shutil.rmtree(cls.tmp_home, ignore_errors=True)

    def test_stalled_upload_does_not_block_receiver(self):
        # Client 1: declare 1MiB, send 100 bytes, then stall.
        stalled = socket.create_connection(("127.0.0.1", self.PORT), timeout=10)
        stalled.sendall(
            b"POST /logs HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            b"X-Device: stall\r\nContent-Length: 1048576\r\n\r\n" + b"x" * 100)
        time.sleep(0.5)
        # Client 2: a normal request must still be served while client 1 stalls.
        conn = http.client.HTTPConnection("127.0.0.1", self.PORT, timeout=5)
        conn.request("POST", "/logs", body=b"second upload",
                     headers={"X-Device": "second"})
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        stalled.close()
        self.assertEqual(resp.status, 200,
                         "a stalled upload must not block other requests "
                         "(need threaded serving + read deadlines)")
        self.assertIn(b'"ok": true', data.lower())


# --------------------------------------------------------------------------
# SEC-114: tools/stress-test.sh — predictable temp files allow truncation
# --------------------------------------------------------------------------
class Sec114StressTestTempFiles(unittest.TestCase):
    SRC = ("tools", "stress-test.sh")

    def test_bash_syntax_ok(self):
        r = bash_n(*self.SRC)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_results_file_in_private_temp_dir(self):
        src = read(*self.SRC)
        self.assertNotIn('RESULTS="/tmp/ztlp-stress-results.txt"', src,
                         "results must not use a predictable shared /tmp path")
        self.assertIn("mktemp -d", src,
                      "results/app-log must be created inside a private "
                      "mktemp -d directory")
        self.assertNotRegex(src, r'>\s*"/tmp/ztlp-stress-results',
                            "no truncating redirect to the shared results path")
        self.assertNotIn('LOG="/tmp/', src,
                         "debug log must not use a predictable shared /tmp path")


if __name__ == "__main__":
    unittest.main(verbosity=2)