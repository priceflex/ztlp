"""Tests for the standalone backup tool."""

import json
import os
import stat
import tempfile
import unittest
from unittest.mock import patch, MagicMock

from launch_app import backup_tool


class BackupToolTest(unittest.TestCase):
    def test_discover_tenants_finds_provisioned_stacks(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            # Create a valid tenant
            tenant_dir = os.path.join(tmpdir, "test-tenant")
            os.makedirs(tenant_dir)
            with open(os.path.join(tenant_dir, "docker-compose.yml"), "w") as f:
                f.write("version: '3'\n")
            with open(os.path.join(tenant_dir, "secrets.env"), "w") as f:
                f.write("SECRET=test\n")
            
            # Create an incomplete directory (should be skipped)
            incomplete = os.path.join(tmpdir, "incomplete")
            os.makedirs(incomplete)
            
            tenants = backup_tool.discover_tenants(tmpdir)
            self.assertEqual(len(tenants), 1)
            self.assertEqual(tenants[0][0], "test-tenant")

    def test_backup_tenant_creates_expected_structure(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tenant_dir = os.path.join(tmpdir, "test-tenant")
            os.makedirs(tenant_dir)
            
            # Create config files
            with open(os.path.join(tenant_dir, "secrets.env"), "w") as f:
                f.write("SECRET=test\n")
            with open(os.path.join(tenant_dir, "instance.env"), "w") as f:
                f.write("SLUG=test-tenant\n")
            with open(os.path.join(tenant_dir, "docker-compose.yml"), "w") as f:
                f.write("version: '3'\n")
            
            # Create ns-data
            ns_dir = os.path.join(tenant_dir, "ns-data")
            os.makedirs(ns_dir)
            with open(os.path.join(ns_dir, "test.txt"), "w") as f:
                f.write("mnesia data\n")
            
            backup_root = os.path.join(tmpdir, "backups")
            
            # Mock subprocess to avoid docker calls
            with patch("subprocess.run") as mock_run:
                mock_run.return_value = MagicMock(returncode=0, stdout=b"SQL DUMP")
                
                result = backup_tool.backup_tenant(
                    "test-tenant",
                    tenant_dir,
                    backup_root,
                    include_rails_uploads=False,
                )
            
            self.assertEqual(result["config"], "ok")
            self.assertEqual(result["ns_mnesia"], "ok")
            self.assertEqual(result["mariadb"], "ok")
            
            # Check backup directory was created
            backup_dir = result["backup_dir"]
            self.assertTrue(os.path.isdir(backup_dir))
            self.assertTrue(os.path.exists(os.path.join(backup_dir, "secrets.env")))
            self.assertTrue(os.path.exists(os.path.join(backup_dir, "ns-data.tar.gz")))
            self.assertTrue(os.path.exists(os.path.join(backup_dir, "db.sql.gz")))
            self.assertTrue(os.path.exists(os.path.join(backup_dir, "backup-meta.json")))

    def test_backup_includes_gateway_volumes(self):
        """[12]: Both admin-gw-data and whoami-gw-data are included in the backup."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tenant_dir = os.path.join(tmpdir, "test-tenant")
            os.makedirs(tenant_dir)
            
            # Create config files
            with open(os.path.join(tenant_dir, "secrets.env"), "w") as f:
                f.write("SECRET=test\n")
            
            # Create gateway data directories
            admin_gw_dir = os.path.join(tenant_dir, "admin-gw-data")
            os.makedirs(admin_gw_dir)
            with open(os.path.join(admin_gw_dir, "identity.json"), "w") as f:
                f.write('{"key": "test"}\n')
            
            whoami_gw_dir = os.path.join(tenant_dir, "whoami-gw-data")
            os.makedirs(whoami_gw_dir)
            with open(os.path.join(whoami_gw_dir, "identity.json"), "w") as f:
                f.write('{"key": "test2"}\n')
            
            backup_root = os.path.join(tmpdir, "backups")
            
            with patch("subprocess.run") as mock_run:
                mock_run.return_value = MagicMock(returncode=0, stdout=b"SQL DUMP")
                
                result = backup_tool.backup_tenant(
                    "test-tenant",
                    tenant_dir,
                    backup_root,
                    include_rails_uploads=False,
                )
            
            self.assertEqual(result["admin_gw"], "ok")
            self.assertEqual(result["whoami_gw"], "ok")
            
            backup_dir = result["backup_dir"]
            self.assertTrue(os.path.exists(os.path.join(backup_dir, "admin-gw-data.tar.gz")))
            self.assertTrue(os.path.exists(os.path.join(backup_dir, "whoami-gw-data.tar.gz")))

    def test_backup_directory_has_private_permissions(self):
        """[11]: Backup directory is created with 0700 permissions."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tenant_dir = os.path.join(tmpdir, "test-tenant")
            os.makedirs(tenant_dir)
            
            with open(os.path.join(tenant_dir, "secrets.env"), "w") as f:
                f.write("SECRET=test\n")
            
            backup_root = os.path.join(tmpdir, "backups")
            
            with patch("subprocess.run") as mock_run:
                mock_run.return_value = MagicMock(returncode=0, stdout=b"SQL DUMP")
                
                result = backup_tool.backup_tenant(
                    "test-tenant",
                    tenant_dir,
                    backup_root,
                    include_rails_uploads=False,
                )
            
            backup_dir = result["backup_dir"]
            dir_mode = stat.S_IMODE(os.stat(backup_dir).st_mode)
            self.assertEqual(dir_mode, 0o700)
            
            # Credential-bearing files should be 0600
            secrets_path = os.path.join(backup_dir, "secrets.env")
            if os.path.exists(secrets_path):
                file_mode = stat.S_IMODE(os.stat(secrets_path).st_mode)
                self.assertEqual(file_mode, 0o600)

    def test_backup_directories_are_unique(self):
        """[3]: Two backups in the same second get different directories."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tenant_dir = os.path.join(tmpdir, "test-tenant")
            os.makedirs(tenant_dir)
            
            with open(os.path.join(tenant_dir, "secrets.env"), "w") as f:
                f.write("SECRET=test\n")
            
            backup_root = os.path.join(tmpdir, "backups")
            
            with patch("subprocess.run") as mock_run:
                mock_run.return_value = MagicMock(returncode=0, stdout=b"SQL DUMP")
                
                result1 = backup_tool.backup_tenant(
                    "test-tenant",
                    tenant_dir,
                    backup_root,
                    include_rails_uploads=False,
                )
                result2 = backup_tool.backup_tenant(
                    "test-tenant",
                    tenant_dir,
                    backup_root,
                    include_rails_uploads=False,
                )
            
            # Both should succeed with different directories
            self.assertNotEqual(result1["backup_dir"], result2["backup_dir"])
            self.assertTrue(os.path.isdir(result1["backup_dir"]))
            self.assertTrue(os.path.isdir(result2["backup_dir"]))

    def test_main_slug_mode(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            instance_root = os.path.join(tmpdir, "instances")
            os.makedirs(instance_root)
            tenant_dir = os.path.join(instance_root, "e2e-smoke")
            os.makedirs(tenant_dir)
            with open(os.path.join(tenant_dir, "docker-compose.yml"), "w") as f:
                f.write("version: '3'\n")
            with open(os.path.join(tenant_dir, "secrets.env"), "w") as f:
                f.write("SECRET=test\n")
            
            backup_root = os.path.join(tmpdir, "backups")
            
            with patch("subprocess.run") as mock_run:
                mock_run.return_value = MagicMock(returncode=0, stdout=b"SQL")
                
                with patch("sys.argv", ["backup", "--slug", "e2e-smoke", 
                                        "--instance-root", instance_root,
                                        "--dest", backup_root,
                                        "--no-rails-uploads"]):
                    result = backup_tool.main()
            
            self.assertEqual(result, 0)

    def test_main_all_mode(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            instance_root = os.path.join(tmpdir, "instances")
            os.makedirs(instance_root)
            
            # Create two tenants
            for slug in ["tenant-a", "tenant-b"]:
                tenant_dir = os.path.join(instance_root, slug)
                os.makedirs(tenant_dir)
                with open(os.path.join(tenant_dir, "docker-compose.yml"), "w") as f:
                    f.write("version: '3'\n")
                with open(os.path.join(tenant_dir, "secrets.env"), "w") as f:
                    f.write("SECRET=test\n")
            
            backup_root = os.path.join(tmpdir, "backups")
            
            with patch("subprocess.run") as mock_run:
                mock_run.return_value = MagicMock(returncode=0, stdout=b"SQL")
                
                with patch("sys.argv", ["backup", "--all",
                                        "--instance-root", instance_root,
                                        "--dest", backup_root,
                                        "--no-rails-uploads"]):
                    result = backup_tool.main()
            
            self.assertEqual(result, 0)

    def test_main_propagates_mariadb_failure(self):
        """[4]: MariaDB dump failure propagates to ok=False and non-zero exit."""
        with tempfile.TemporaryDirectory() as tmpdir:
            instance_root = os.path.join(tmpdir, "instances")
            os.makedirs(instance_root)
            tenant_dir = os.path.join(instance_root, "e2e-smoke")
            os.makedirs(tenant_dir)
            with open(os.path.join(tenant_dir, "docker-compose.yml"), "w") as f:
                f.write("version: '3'\n")
            with open(os.path.join(tenant_dir, "secrets.env"), "w") as f:
                f.write("SECRET=test\n")
            
            backup_root = os.path.join(tmpdir, "backups")
            
            with patch("subprocess.run") as mock_run:
                # Simulate mariadb-dump failure
                mock_run.return_value = MagicMock(returncode=1, stdout=b"")
                
                with patch("sys.argv", ["backup", "--slug", "e2e-smoke",
                                        "--instance-root", instance_root,
                                        "--dest", backup_root,
                                        "--no-rails-uploads"]):
                    result = backup_tool.main()
            
            # Should return non-zero because mariadb failed
            self.assertEqual(result, 1)


if __name__ == "__main__":
    unittest.main()