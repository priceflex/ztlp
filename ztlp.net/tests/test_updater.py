"""Acceptance tests for F-3: automated rolling update manager for hosted tenant Docker stacks."""

from __future__ import annotations

import hashlib
import os
import sqlite3
import tempfile
import unittest
from unittest import mock

from launch_app.tenant_stack import write_tenant_stack
from launch_app.updater import (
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

        summary = roll_fleet_update(
            instance_root=self.instance_root,
            releases_env_path=self.releases_env,
            backup_root=self.backup_root,
            updates={"ADMIN_IMAGE": "ztlp-admin:broken"},
            runner=fake_runner,
            health_check=failing_health,
        )

        self.assertFalse(summary["ok"])
        statuses = {t["slug"]: t["status"] for t in summary["tenants"]}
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


if __name__ == "__main__":
    unittest.main()
