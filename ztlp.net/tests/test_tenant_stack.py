"""Unit and docker-compose-config tests for per-tenant ZTLP stack generation."""

from __future__ import annotations

import os
import re
import shutil
import sqlite3
import subprocess
import tempfile
import unittest

from launch_app.tenant_stack import (
    allocate_tenant_ports,
    ensure_tenant_secrets,
    ensure_zone_authority,
    generate_non_hex_alnum48,
    generate_zone_authority_keypair,
    write_tenant_stack,
    zone_env_slug,
)


class TenantPortPoolTest(unittest.TestCase):
    def setUp(self) -> None:
        self.conn = sqlite3.connect(":memory:")

    def tearDown(self) -> None:
        self.conn.close()

    def test_allocates_sequential_non_overlapping_pairs(self) -> None:
        p1 = allocate_tenant_ports(self.conn, "acme", pool_start=24000, pool_end=24009)
        p2 = allocate_tenant_ports(self.conn, "beta", pool_start=24000, pool_end=24009)
        self.assertEqual((p1.ns_port, p1.relay_port), (24000, 24001))
        self.assertEqual((p2.ns_port, p2.relay_port), (24002, 24003))

    def test_allocation_is_idempotent_for_existing_slug(self) -> None:
        first = allocate_tenant_ports(self.conn, "acme", pool_start=24000, pool_end=24009)
        second = allocate_tenant_ports(self.conn, "acme", pool_start=24000, pool_end=24009)
        self.assertEqual(first, second)

    def test_pool_exhaustion_raises(self) -> None:
        allocate_tenant_ports(self.conn, "t1", pool_start=24000, pool_end=24003)
        allocate_tenant_ports(self.conn, "t2", pool_start=24000, pool_end=24003)
        with self.assertRaises(RuntimeError):
            allocate_tenant_ports(self.conn, "t3", pool_start=24000, pool_end=24003)


class TenantSecretsTest(unittest.TestCase):
    def test_non_hex_alnum48_always_contains_non_hex_char(self) -> None:
        for _ in range(50):
            s = generate_non_hex_alnum48()
            self.assertEqual(len(s), 48)
            self.assertTrue(s.isalnum())
            self.assertIsNotNone(re.search(r"[g-zG-Z]", s))

    def test_secrets_are_persisted_and_never_rotated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            first = ensure_tenant_secrets(tmp, "acme.ztlp")
            second = ensure_tenant_secrets(tmp, "acme.ztlp")
            self.assertEqual(first, second)
            self.assertEqual(len(first["ZTLP_ENROLLMENT_SECRET"]), 64)
            self.assertEqual(len(first["ZTLP_NS_ADMIN_API_SECRET"]), 64)
            self.assertEqual(len(first["ADMIN_GATEWAY_HEADER_SECRET"]), 64)
            self.assertEqual(len(first["WHOAMI_GATEWAY_HEADER_SECRET"]), 64)
            self.assertNotEqual(
                first["ADMIN_GATEWAY_HEADER_SECRET"],
                first["WHOAMI_GATEWAY_HEADER_SECRET"],
            )
            self.assertIn("ZTLP_HMAC_SECRET_ACME_ZTLP", first)
            self.assertIsNotNone(re.search(r"[g-zG-Z]", first["ZTLP_HMAC_SECRET_ACME_ZTLP"]))
            mode = os.stat(os.path.join(tmp, "secrets.env")).st_mode & 0o777
            self.assertEqual(mode, 0o600)


class TenantZoneAuthorityTest(unittest.TestCase):
    """Tests for [13] tenant zone authority initialization."""

    def test_generate_keypair_returns_hex_format(self) -> None:
        """Keypair generation returns 64-char hex public key and 64-char hex private seed."""
        pk_hex, sk_hex = generate_zone_authority_keypair()
        self.assertEqual(len(pk_hex), 64)
        self.assertEqual(len(sk_hex), 64)
        self.assertTrue(all(c in "0123456789abcdef" for c in pk_hex))
        self.assertTrue(all(c in "0123456789abcdef" for c in sk_hex))
        # Public and private must differ
        self.assertNotEqual(pk_hex, sk_hex)

    def test_ensure_zone_authority_creates_files(self) -> None:
        """ensure_zone_authority creates persistent key files with 0600 permissions."""
        with tempfile.TemporaryDirectory() as tmp:
            pk_hex = ensure_zone_authority(tmp, "test.example")
            
            # Verify files exist
            priv_path = os.path.join(tmp, "zone-authority-priv.txt")
            pub_path = os.path.join(tmp, "zone-authority-pub.txt")
            self.assertTrue(os.path.exists(priv_path))
            self.assertTrue(os.path.exists(pub_path))
            
            # Verify permissions are restrictive
            self.assertEqual(os.stat(priv_path).st_mode & 0o777, 0o600)
            self.assertEqual(os.stat(pub_path).st_mode & 0o777, 0o600)
            
            # Verify returned pubkey matches file content
            with open(pub_path, "r") as f:
                self.assertEqual(f.read().strip(), pk_hex)

    def test_ensure_zone_authority_is_idempotent(self) -> None:
        """Repeated calls preserve the same authority keypair."""
        with tempfile.TemporaryDirectory() as tmp:
            pk1 = ensure_zone_authority(tmp, "test.example")
            pk2 = ensure_zone_authority(tmp, "test.example")
            self.assertEqual(pk1, pk2)


class TenantStackComposeTest(unittest.TestCase):
    def test_zone_env_slug(self) -> None:
        self.assertEqual(zone_env_slug("acme-corp.ztlp"), "ACME_CORP_ZTLP")

    def test_write_tenant_stack_creates_full_8_service_compose_and_validates(self) -> None:
        conn = sqlite3.connect(":memory:")
        try:
            with tempfile.TemporaryDirectory() as tmp:
                res = write_tenant_stack(
                    conn=conn,
                    instance_root=tmp,
                    slug="acme",
                    zone="acme.ztlp",
                    org_name="Acme Corp",
                    admin_email="alice@acme.example",
                    public_ip="44.230.7.100",
                    admin_devices=["a" * 64 + "=alice"],
                )
                self.assertEqual((res.ports.ns_port, res.ports.relay_port), (24000, 24001))
                with open(res.compose_path, "r", encoding="utf-8") as fh:
                    content = fh.read()

                for service in (
                    "ns:",
                    "relay:",
                    "db:",
                    "admin-web:",
                    "admin-jobs:",
                    "admin-gateway:",
                    "whoami:",
                    "whoami-gateway:",
                ):
                    self.assertIn(f"  {service}", content)

                # Security invariants from scripts/ztlp-bootstrap
                self.assertIn('ZTLP_NS_REQUIRE_REGISTRATION_AUTH: "true"', content)
                self.assertIn('ZTLP_NS_CLOSED_REGISTRATION: "true"', content)
                self.assertIn('ZTLP_NS_METRICS_BIND: "0.0.0.0"', content)
                self.assertIn('ZTLP_REQUIRE_GATEWAY: "1"', content)
                self.assertIn('ZTLP_QUIC_CERT_DIR: "/data/quic-cert"', content)
                self.assertIn('"24000:23096/udp"', content)
                self.assertIn('"24001:23095/udp"', content)
                self.assertIn('name: "ztlp_tenant_acme"', content)
                self.assertIn('ZTLP_NS_ADDR: "44.230.7.100:24000"', content)
                self.assertIn('ZTLP_NS_PUBLISH_ADDR: "ns:23096"', content)
                self.assertIn('ZTLP_NS_ADMIN_BASE_URL: "http://ns:9103"', content)
                self.assertIn('ZTLP_GATEWAY_AUDIENCE: "whoami"', content)

                # [13] Verify zone authority is pinned (not empty fallback)
                self.assertIn("ZTLP_NS_ZONE_AUTHORITY:", content)
                self.assertNotIn('ZTLP_NS_ZONE_AUTHORITY: ""', content)
                self.assertNotIn('ZTLP_NS_ZONE_AUTHORITY: "${', content)

                # [14] Verify both gateways pass explicit HMAC env var name
                self.assertIn('"--zone-hmac-secret-env"', content)
                self.assertIn('"ZTLP_HMAC_SECRET_ACME_ZTLP"', content)

                # [15] Verify gateway identities are created before Compose starts
                admin_gw_data = os.path.join(res.instance_dir, "admin-gw-data")
                whoami_gw_data = os.path.join(res.instance_dir, "whoami-gw-data")
                self.assertTrue(os.path.exists(os.path.join(admin_gw_data, "identity.json")))
                self.assertTrue(os.path.exists(os.path.join(whoami_gw_data, "identity.json")))

                # [16] Verify policy.toml uses explicit FQDN + zone wildcard, not "*"
                admin_policy = os.path.join(admin_gw_data, "policy.toml")
                whoami_policy = os.path.join(whoami_gw_data, "policy.toml")
                self.assertTrue(os.path.exists(admin_policy))
                self.assertTrue(os.path.exists(whoami_policy))
                with open(admin_policy, "r") as f:
                    admin_content = f.read()
                self.assertIn('default = "deny"', admin_content)
                self.assertIn('"admin.acme.ztlp"', admin_content)
                self.assertIn('"*.acme.ztlp"', admin_content)
                self.assertNotIn('"*"', admin_content)

                # [17] Verify docker-compose.yml has restrictive permissions
                compose_mode = os.stat(res.compose_path).st_mode & 0o777
                self.assertEqual(compose_mode, 0o600)

                # Validate with real `docker compose config` when docker is available
                if shutil.which("docker"):
                    proc = subprocess.run(
                        [
                            "docker",
                            "compose",
                            "--env-file",
                            res.secrets_path,
                            "-f",
                            res.compose_path,
                            "config",
                            "-q",
                        ],
                        cwd=res.instance_dir,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(
                        proc.returncode,
                        0,
                        f"docker compose config failed:\nSTDOUT:{proc.stdout}\nSTDERR:{proc.stderr}",
                    )
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
