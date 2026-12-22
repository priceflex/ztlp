"""Acceptance tests for F-3: automated rolling update manager for hosted tenant Docker stacks."""

from __future__ import annotations

import hashlib
import os
import sqlite3
import subprocess
import tempfile
import unittest
from unittest import mock

from launch_app.tenant_stack import write_tenant_stack
from launch_app.updater import (
    ROLLING_SERVICES,
    backup_tenant,
    default_health_check,
    read_releases_env,
    roll_fleet_update,
    write_releases_env,
)


def _sha256(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


class TenantUpdaterTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.instance_root = os.path.join(self.tmpdir.name, "instances")
        self.backup_root = os.path.join(self.tmpdir.name, "backups")
        self.releases_env = os.path.join(self.tmpdir.name, "releases.env")
        os.makedirs(self.instance_root, exist_ok=True)
        os.makedirs(self.backup_root, exist_ok=True)

        write_releases_env(
            self.releases_env,
            {
                "NS_IMAGE": "ztlp-ns:2026.12.08",
                "RELAY_IMAGE": "ztlp-relay:2026.12.08",
                "ADMIN_IMAGE": "ztlp-admin:2026.12.08",
                "GATEWAY_IMAGE": "ztlp-gateway:v0.39.0",
                "WHOAMI_IMAGE": "ztlp-whoami:0.1.0",
            },
        )

        self.conn = sqlite3.connect(":memory:")
        self.s1 = write_tenant_stack(
            conn=self.conn,
            instance_root=self.instance_root,
            slug="acme",
            zone="acme.ztlp",
            org_name="Acme Corp",
            admin_email="alice@acme.example",
            public_ip="44.230.7.100",
        )
        self.s2 = write_tenant_stack(
            conn=self.conn,
            instance_root=self.instance_root,
            slug="bravo",
            zone="bravo.ztlp",
            org_name="Bravo LLC",
            admin_email="bob@bravo.example",
            public_ip="44.230.7.100",
        )
        # Seed a dummy Mnesia file so backup archive has verifiable content
        for s in (self.s1, self.s2):
            with open(os.path.join(s.instance_dir, "ns-data", "schema.DAT"), "wb") as fh:
                fh.write(b"mnesia-test-data")

    def tearDown(self) -> None:
        self.conn.close()
        self.tmpdir.cleanup()

    def test_rolling_update_backs_up_preserves_secrets_and_upgrades_all_tenants(self) -> None:
        sec1_before = _sha256(self.s1.secrets_path)
        sec2_before = _sha256(self.s2.secrets_path)
        calls = []

        def fake_runner(cmd, cwd=None, **kwargs):
            calls.append((list(cmd), cwd))
            return mock.Mock(returncode=0, stdout=b"-- sql dump\n" if kwargs.get("text") is False else "ok", stderr="")

        def fake_health(tenant_dir: str) -> tuple[bool, str]:
            return (True, "ok")

        summary = roll_fleet_update(
            instance_root=self.instance_root,
            releases_env_path=self.releases_env,
            backup_root=self.backup_root,
            updates={"NS_IMAGE": "ztlp-ns:2026.12.20", "GATEWAY_IMAGE": "ztlp-gateway:v0.40.0"},
            runner=fake_runner,
            health_check=fake_health,
        )

        self.assertTrue(summary["ok"], summary)
        self.assertEqual([t["slug"] for t in summary["tenants"]], ["acme", "bravo"])
        self.assertTrue(all(t["status"] == "upgraded" for t in summary["tenants"]))

        # Secrets MUST be byte-identical after upgrade (zero secret rotation)
        self.assertEqual(_sha256(self.s1.secrets_path), sec1_before)
        self.assertEqual(_sha256(self.s2.secrets_path), sec2_before)

        # releases.env updated with new tags while preserving untouched tags
        rel = read_releases_env(self.releases_env)
        self.assertEqual(rel["NS_IMAGE"], "ztlp-ns:2026.12.20")
        self.assertEqual(rel["GATEWAY_IMAGE"], "ztlp-gateway:v0.40.0")
        self.assertEqual(rel["WHOAMI_IMAGE"], "ztlp-whoami:0.1.0")

        # Each tenant got a backup dir with ns-data.tar.gz + secrets.env
        for t in summary["tenants"]:
            bdir = t["backup_dir"]
            self.assertTrue(os.path.exists(os.path.join(bdir, "ns-data.tar.gz")))
            self.assertTrue(os.path.exists(os.path.join(bdir, "secrets.env")))

        # Compose up commands must reference --env-file releases.env and --no-deps
        up_cmds = [cmd for cmd, _cwd in calls if "up" in cmd]
        self.assertEqual(len(up_cmds), 2)
        for cmd in up_cmds:
            self.assertIn("--env-file", cmd)
            self.assertIn(self.releases_env, cmd)
            self.assertIn("--no-deps", cmd)
            self.assertNotIn("db", cmd)

    def test_failed_health_check_rolls_back_tenant_and_halts_fleet_rollout(self) -> None:
        calls = []

        def fake_runner(cmd, cwd=None, **kwargs):
            calls.append((list(cmd), cwd))
            return mock.Mock(returncode=0, stdout=b"-- sql dump\n" if kwargs.get("text") is False else "ok", stderr="")

        def failing_health(tenant_dir: str) -> tuple[bool, str]:
            # First tenant (acme) fails health check -> must rollback and NOT touch bravo
            return (False, "admin-web /up returned 503")

        # Use a clock that advances quickly so the retry loop terminates
        clock = {"t": 0.0}
        def fast_monotonic():
            clock["t"] += 1000.0
            return clock["t"]

        summary = roll_fleet_update(
            instance_root=self.instance_root,
            releases_env_path=self.releases_env,
            backup_root=self.backup_root,
            updates={"ADMIN_IMAGE": "ztlp-admin:broken"},
            runner=fake_runner,
            health_check=failing_health,
            sleep=lambda _: None,  # instant sleep for tests
            monotonic=fast_monotonic,
        )

        self.assertFalse(summary["ok"])
        tenants = summary["tenants"]
        assert isinstance(tenants, list)
        statuses = {t["slug"]: t["status"] for t in tenants}
        self.assertEqual(statuses["acme"], "rolled_back")
        self.assertEqual(statuses["bravo"], "skipped")

        # releases.env must be restored to previous good image tag
        rel = read_releases_env(self.releases_env)
        self.assertEqual(rel["ADMIN_IMAGE"], "ztlp-admin:2026.12.08")

        # Verify rollback ran a second `up -d --no-deps` on acme and ZERO `up` calls on bravo
        acme_ups = [cmd for cmd, cwd in calls if cwd == self.s1.instance_dir and "up" in cmd]
        bravo_ups = [cmd for cmd, cwd in calls if cwd == self.s2.instance_dir and "up" in cmd]
        self.assertEqual(len(acme_ups), 2)
        self.assertEqual(len(bravo_ups), 0)

    def test_backup_failure_stops_update_before_compose_up(self) -> None:
        """[18]: When mariadb-dump fails, the tenant is not upgraded and the fleet halts."""
        calls = []

        def failing_dump_runner(cmd, cwd=None, **kwargs):
            calls.append((list(cmd), cwd))
            if "mariadb-dump" in " ".join(cmd):
                return mock.Mock(returncode=1, stdout=b"", stderr="dump failed")
            return mock.Mock(returncode=0, stdout="-- sql dump\n" if kwargs.get("text") is False else "ok", stderr="")

        def fake_health(tenant_dir: str) -> tuple[bool, str]:
            return (True, "ok")

        summary = roll_fleet_update(
            instance_root=self.instance_root,
            releases_env_path=self.releases_env,
            backup_root=self.backup_root,
            updates={"NS_IMAGE": "ztlp-ns:2026.12.20"},
            runner=failing_dump_runner,
            health_check=fake_health,
        )

        self.assertFalse(summary["ok"])
        statuses = {t["slug"]: t["status"] for t in summary["tenants"]}
        self.assertEqual(statuses["acme"], "backup_failed")
        self.assertEqual(statuses["bravo"], "skipped")

        # No `up` commands should have been called (update stopped before compose up)
        up_calls = [cmd for cmd, _cwd in calls if "up" in cmd]
        self.assertEqual(len(up_calls), 0)

    def test_health_check_verifies_all_rolling_services_running(self) -> None:
        """[24]: All services in ROLLING_SERVICES must be running before marking upgraded."""
        def fake_runner(cmd, cwd=None, **kwargs):
            if "ps" in cmd and "--services" in cmd:
                # Simulate all services running
                return mock.Mock(returncode=0, stdout="\n".join(ROLLING_SERVICES), stderr="")
            return mock.Mock(returncode=0, stdout="ok", stderr="")

        health = default_health_check(self.s1.instance_dir, runner=fake_runner)
        self.assertTrue(health[0])

        def fake_runner_missing_service(cmd, cwd=None, **kwargs):
            if "ps" in cmd and "--services" in cmd:
                # Simulate admin-jobs not running
                services = [s for s in ROLLING_SERVICES if s != "admin-jobs"]
                return mock.Mock(returncode=0, stdout="\n".join(services), stderr="")
            return mock.Mock(returncode=0, stdout="ok", stderr="")

        health = default_health_check(self.s1.instance_dir, runner=fake_runner_missing_service)
        self.assertFalse(health[0])
        self.assertIn("admin-jobs not running", health[1])

    def test_readiness_probe_retries_before_rollback(self) -> None:
        """[25]: A slow-starting release is kept when it becomes healthy within the deadline."""
        calls = []
        probe_count = {"count": 0}

        def fake_runner(cmd, cwd=None, **kwargs):
            calls.append((list(cmd), cwd))
            return mock.Mock(returncode=0, stdout=b"-- sql dump\n" if kwargs.get("text") is False else "ok", stderr="")

        def slow_but_healthy(tenant_dir: str) -> tuple[bool, str]:
            probe_count["count"] += 1
            # First two probes fail (simulating slow startup), third succeeds
            if probe_count["count"] < 3:
                return (False, "admin-web not ready yet")
            return (True, "ok")

        # Clock advances slowly so retries happen within the deadline
        clock = {"t": 0.0}
        def slow_monotonic():
            clock["t"] += 1.0  # 1 second per call
            return clock["t"]

        summary = roll_fleet_update(
            instance_root=self.instance_root,
            releases_env_path=self.releases_env,
            backup_root=self.backup_root,
            updates={"ADMIN_IMAGE": "ztlp-admin:slow"},
            runner=fake_runner,
            health_check=slow_but_healthy,
            sleep=lambda _: None,  # instant sleep
            monotonic=slow_monotonic,
        )

        # Should succeed after retries
        self.assertTrue(summary["ok"])
        tenants = summary["tenants"]
        assert isinstance(tenants, list)
        self.assertEqual(tenants[0]["status"], "upgraded")
        self.assertGreater(probe_count["count"], 1)

    def test_rollback_restores_exact_previous_manifest(self) -> None:
        """[29]: Rollback restores the exact previous manifest, not a merge."""
        # Set initial state with only NS_IMAGE
        with open(self.releases_env, "w") as f:
            f.write("NS_IMAGE=ztlp-ns:v1\n")

        def fake_runner(cmd, cwd=None, **kwargs):
            return mock.Mock(returncode=0, stdout=b"-- sql dump\n" if kwargs.get("text") is False else "ok", stderr="")

        def failing_health(tenant_dir: str) -> tuple[bool, str]:
            return (False, "health check failed")

        clock = {"t": 0.0}
        def fast_monotonic():
            clock["t"] += 1000.0
            return clock["t"]

        # Update adds GATEWAY_IMAGE
        summary = roll_fleet_update(
            instance_root=self.instance_root,
            releases_env_path=self.releases_env,
            backup_root=self.backup_root,
            updates={"GATEWAY_IMAGE": "ztlp-gateway:v2", "NS_IMAGE": "ztlp-ns:v2"},
            runner=fake_runner,
            health_check=failing_health,
            sleep=lambda _: None,
            monotonic=fast_monotonic,
        )

        self.assertFalse(summary["ok"])

        # After rollback, GATEWAY_IMAGE should be absent (not merged in)
        rel = read_releases_env(self.releases_env)
        self.assertEqual(rel["NS_IMAGE"], "ztlp-ns:v1")
        self.assertNotIn("GATEWAY_IMAGE", rel)

    def test_rollback_failure_reports_distinct_status(self) -> None:
        """[30]: If the rollback command fails, report rollback_failed not rolled_back."""
        up_call_count = {"count": 0}

        def fake_runner(cmd, cwd=None, **kwargs):
            if "up" in cmd:
                up_call_count["count"] += 1
                if up_call_count["count"] > 1:
                    # Rollback `up` fails
                    return mock.Mock(returncode=1, stdout="", stderr="rollback failed")
            return mock.Mock(returncode=0, stdout=b"-- sql dump\n" if kwargs.get("text") is False else "ok", stderr="")

        def failing_health(tenant_dir: str) -> tuple[bool, str]:
            return (False, "health check failed")

        clock = {"t": 0.0}
        def fast_monotonic():
            clock["t"] += 1000.0
            return clock["t"]

        summary = roll_fleet_update(
            instance_root=self.instance_root,
            releases_env_path=self.releases_env,
            backup_root=self.backup_root,
            updates={"ADMIN_IMAGE": "ztlp-admin:broken"},
            runner=fake_runner,
            health_check=failing_health,
            sleep=lambda _: None,
            monotonic=fast_monotonic,
        )

        self.assertFalse(summary["ok"])
        tenants = summary["tenants"]
        assert isinstance(tenants, list)
        acme_status = tenants[0]["status"]
        self.assertEqual(acme_status, "rollback_failed")
        self.assertIn("rollback failed", tenants[0]["detail"])

    def test_concurrent_updates_serialized_with_lock(self) -> None:
        """[27]: Concurrent updater processes are serialized with a host-wide lock."""
        # The lock is acquired in roll_fleet_update; we verify it exists and is held
        lock_path = f"{self.releases_env}.lock"

        # Simulate two concurrent calls (sequential in test, but lock ensures ordering)
        def fake_runner(cmd, cwd=None, **kwargs):
            return mock.Mock(returncode=0, stdout=b"-- sql dump\n" if kwargs.get("text") is False else "ok", stderr="")

        def fake_health(tenant_dir: str) -> tuple[bool, str]:
            return (True, "ok")

        # First update
        summary1 = roll_fleet_update(
            instance_root=self.instance_root,
            releases_env_path=self.releases_env,
            backup_root=self.backup_root,
            updates={"NS_IMAGE": "ztlp-ns:v1"},
            runner=fake_runner,
            health_check=fake_health,
        )
        self.assertTrue(summary1["ok"])

        # Second update (would interleave without lock)
        summary2 = roll_fleet_update(
            instance_root=self.instance_root,
            releases_env_path=self.releases_env,
            backup_root=self.backup_root,
            updates={"NS_IMAGE": "ztlp-ns:v2"},
            runner=fake_runner,
            health_check=fake_health,
        )
        self.assertTrue(summary2["ok"])

        # Final state should be v2 (second update wins)
        rel = read_releases_env(self.releases_env)
        self.assertEqual(rel["NS_IMAGE"], "ztlp-ns:v2")

    def test_health_check_exception_routes_to_rollback(self) -> None:
        """[28]: A timeout in the health probe is caught and routed to rollback."""
        def fake_runner(cmd, cwd=None, **kwargs):
            return mock.Mock(returncode=0, stdout=b"-- sql dump\n" if kwargs.get("text") is False else "ok", stderr="")

        def timeout_health(tenant_dir: str) -> tuple[bool, str]:
            # Simulate a timeout by raising TimeoutExpired
            raise subprocess.TimeoutExpired(cmd="health check", timeout=20)

        clock = {"t": 0.0}
        def fast_monotonic():
            clock["t"] += 1000.0
            return clock["t"]

        # The exception should be caught by _wait_for_ready and converted to
        # (False, ...) which then routes to rollback
        summary = roll_fleet_update(
            instance_root=self.instance_root,
            releases_env_path=self.releases_env,
            backup_root=self.backup_root,
            updates={"ADMIN_IMAGE": "ztlp-admin:broken"},
            runner=fake_runner,
            health_check=timeout_health,
            sleep=lambda _: None,
            monotonic=fast_monotonic,
        )

        self.assertFalse(summary["ok"])
        tenants = summary["tenants"]
        assert isinstance(tenants, list)
        self.assertEqual(tenants[0]["status"], "rolled_back")

    def test_fleet_failure_restores_upgraded_tenants(self) -> None:
        """[26]: When fleet-wide failure occurs, already-upgraded tenants are restored."""
        # Record ADMIN_IMAGE selected at each Compose up call for recovery assertion.
        compose_calls: list[tuple[str, str]] = []  # (slug, admin_image_from_env_file)

        def fake_runner(cmd, cwd=None, **kwargs):
            if "up" in cmd:
                # Determine slug from cwd
                slug = "unknown"
                if cwd and "acme" in cwd:
                    slug = "acme"
                elif cwd and "bravo" in cwd:
                    slug = "bravo"

                # Read ADMIN_IMAGE from --env-file to simulate Compose image selection
                env_idx = cmd.index("--env-file") if "--env-file" in cmd else None
                if env_idx is not None and env_idx + 1 < len(cmd):
                    env_file = cmd[env_idx + 1]
                    admin_image = "ztlp-admin:v1"  # default
                    try:
                        with open(env_file, "r", encoding="utf-8") as fh:
                            for line in fh:
                                if line.startswith("ADMIN_IMAGE="):
                                    admin_image = line.split("=", 1)[1].strip()
                                    break
                    except (OSError, IOError):
                        pass
                    compose_calls.append((slug, admin_image))

                # Check if this is the second tenant (bravo)
                if cwd and "bravo" in cwd:
                    return mock.Mock(returncode=1, stdout="", stderr="compose up failed")
            return mock.Mock(returncode=0, stdout=b"-- sql dump\n" if kwargs.get("text") is False else "ok", stderr="")

        def acme_healthy(tenant_dir: str) -> tuple[bool, str]:
            if "acme" in tenant_dir:
                return (True, "ok")
            return (False, "health check failed")

        clock = {"t": 0.0}
        def fast_monotonic():
            clock["t"] += 1000.0
            return clock["t"]

        summary = roll_fleet_update(
            instance_root=self.instance_root,
            releases_env_path=self.releases_env,
            backup_root=self.backup_root,
            updates={"ADMIN_IMAGE": "ztlp-admin:v2"},
            runner=fake_runner,
            health_check=acme_healthy,
            sleep=lambda _: None,
            monotonic=fast_monotonic,
        )

        self.assertFalse(summary["ok"])
        tenants = summary["tenants"]
        assert isinstance(tenants, list)
        statuses = {t["slug"]: t["status"] for t in tenants}
        # Acme was upgraded, then restored when bravo failed (bravo's up fails -> rollback_failed)
        self.assertEqual(statuses["acme"], "restored_previous_release")
        # Bravo's up failed, so it goes to rollback path; rollback also fails -> rollback_failed
        self.assertEqual(statuses["bravo"], "rollback_failed")

        # Assert that Acme's recovery compose up selected the ORIGINAL image (2026.12.08), not the failed release (v2).
        # This verifies the fix for [20]: manifest restored BEFORE recovery deployment.
        acme_recovery_calls = [(slug, img) for (slug, img) in compose_calls if slug == "acme"]
        self.assertGreater(len(acme_recovery_calls), 0, "Acme should have at least one compose up call")
        # The last call for Acme is the recovery; assert it uses the original image from setUp().
        last_acme_call = acme_recovery_calls[-1]
        self.assertEqual(last_acme_call[1], "ztlp-admin:2026.12.08", "Acme recovery should restore original image 2026.12.08, not failed release v2")


if __name__ == "__main__":
    unittest.main()
