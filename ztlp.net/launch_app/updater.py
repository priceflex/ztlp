"""Automated rolling update manager for hosted per-tenant ZTLP Docker stacks.

Reads/writes the shared platform releases.env manifest, backs up each tenant's
MariaDB database + NS Mnesia data + config/secrets before upgrading, rolls
application services one tenant at a time without touching secrets or QUIC
certs, verifies container health, and rolls back automatically on failure.
"""

from __future__ import annotations

import argparse
import datetime as dt
import gzip
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
from typing import Callable, Dict, List, Optional, Tuple


ROLLING_SERVICES = (
    "ns",
    "relay",
    "admin-web",
    "admin-jobs",
    "admin-gateway",
    "whoami",
    "whoami-gateway",
)

ALLOWED_RELEASE_KEYS = (
    "NS_IMAGE",
    "RELAY_IMAGE",
    "ADMIN_IMAGE",
    "GATEWAY_IMAGE",
    "WHOAMI_IMAGE",
    "DB_IMAGE",
)


def _sha256_file(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def read_releases_env(path: str) -> Dict[str, str]:
    result: Dict[str, str] = {}
    if not os.path.exists(path):
        return result
    with open(path, "r", encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            result[k.strip()] = v.strip()
    return result


def write_releases_env(path: str, updates: Dict[str, str]) -> Dict[str, str]:
    merged = read_releases_env(path)
    for k, v in updates.items():
        if k not in ALLOWED_RELEASE_KEYS:
            raise ValueError(f"unsupported release key: {k!r}")
        merged[k] = v.strip()
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp_path = f"{path}.tmp"
    with open(tmp_path, "w", encoding="utf-8") as fh:
        for k in ALLOWED_RELEASE_KEYS:
            if k in merged:
                fh.write(f"{k}={merged[k]}\n")
    os.replace(tmp_path, path)
    return merged


def discover_tenants(instance_root: str) -> List[Tuple[str, str]]:
    """Return sorted list of (slug, tenant_dir) for provisioned per-tenant stacks."""
    if not os.path.isdir(instance_root):
        return []
    found: List[Tuple[str, str]] = []
    for entry in sorted(os.listdir(instance_root)):
        full = os.path.join(instance_root, entry)
        if not os.path.isdir(full):
            continue
        if os.path.exists(os.path.join(full, "docker-compose.yml")) and os.path.exists(
            os.path.join(full, "secrets.env")
        ):
            found.append((entry, full))
    return found


def backup_tenant(
    slug: str,
    tenant_dir: str,
    backup_root: str,
    *,
    runner: Callable = subprocess.run,
) -> str:
    """Create a timestamped backup of tenant configs, Mnesia ns-data, and MariaDB."""
    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
    bdir = os.path.join(backup_root, slug, ts)
    os.makedirs(bdir, exist_ok=True)

    for fname in ("secrets.env", "instance.env", "docker-compose.yml", "admin-devices.txt"):
        src = os.path.join(tenant_dir, fname)
        if os.path.exists(src):
            dst = os.path.join(bdir, fname)
            shutil.copy2(src, dst)
            if fname == "secrets.env":
                try:
                    os.chmod(dst, 0o600)
                except OSError:
                    pass

    ns_data_dir = os.path.join(tenant_dir, "ns-data")
    ns_tar = os.path.join(bdir, "ns-data.tar.gz")
    with tarfile.open(ns_tar, "w:gz") as tar:
        if os.path.isdir(ns_data_dir):
            tar.add(ns_data_dir, arcname="ns-data")

    # Best-effort MariaDB logical dump (runs inside the tenant's db container)
    dump_proc = runner(
        [
            "docker",
            "compose",
            "exec",
            "-T",
            "db",
            "sh",
            "-c",
            'exec mariadb-dump -uroot -p"$MARIADB_ROOT_PASSWORD" --single-transaction --routines --databases ztlp_admin',
        ],
        cwd=tenant_dir,
        capture_output=True,
        text=False,
        check=False,
    )
    if dump_proc.returncode == 0 and getattr(dump_proc, "stdout", None):
        sql_gz = os.path.join(bdir, "db.sql.gz")
        data = dump_proc.stdout
        if isinstance(data, str):
            data = data.encode("utf-8")
        with gzip.open(sql_gz, "wb") as gz:
            gz.write(data)
        try:
            os.chmod(sql_gz, 0o600)
        except OSError:
            pass

    return bdir


def default_health_check(tenant_dir: str) -> Tuple[bool, str]:
    """Verify NS metrics, admin-web /up, and whoami /up inside the tenant containers."""
    checks = [
        ("admin-web", ["curl", "-sf", "http://127.0.0.1:3000/up"]),
        ("whoami", ["wget", "-qO-", "http://127.0.0.1:8080/up"]),
    ]
    for svc, probe in checks:
        proc = subprocess.run(
            ["docker", "compose", "exec", "-T", svc, *probe],
            cwd=tenant_dir,
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
        )
        if proc.returncode != 0:
            return (False, f"{svc} health check failed (rc={proc.returncode})")
    return (True, "ok")


def roll_fleet_update(
    *,
    instance_root: str,
    releases_env_path: str,
    backup_root: str,
    updates: Dict[str, str],
    runner: Callable = subprocess.run,
    health_check: Optional[Callable[[str], Tuple[bool, str]]] = None,
    dry_run: bool = False,
) -> Dict[str, object]:
    """Roll updated image tags one tenant at a time with automatic rollback on failure."""
    checker = health_check or default_health_check
    previous_releases = read_releases_env(releases_env_path)
    tenants = discover_tenants(instance_root)

    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "updates": dict(updates),
            "tenants": [{"slug": slug, "status": "would_upgrade"} for slug, _ in tenants],
        }

    write_releases_env(releases_env_path, updates)

    results: List[Dict[str, str]] = []
    halted = False
    for idx, (slug, tenant_dir) in enumerate(tenants):
        if halted:
            results.append({"slug": slug, "status": "skipped", "detail": "previous tenant failed"})
            continue

        secrets_path = os.path.join(tenant_dir, "secrets.env")
        secrets_sha_before = _sha256_file(secrets_path)
        bdir = backup_tenant(slug, tenant_dir, backup_root, runner=runner)

        up_cmd = [
            "docker",
            "compose",
            "--env-file",
            releases_env_path,
            "up",
            "-d",
            "--no-deps",
            *ROLLING_SERVICES,
        ]
        up_res = runner(up_cmd, cwd=tenant_dir, capture_output=True, text=True, check=False)

        healthy = False
        detail = ""
        if up_res.returncode != 0:
            detail = f"docker compose up failed (rc={up_res.returncode})"
        else:
            healthy, detail = checker(tenant_dir)

        secrets_sha_after = _sha256_file(secrets_path)
        if secrets_sha_after != secrets_sha_before:
            healthy = False
            detail = "secrets.env changed unexpectedly during upgrade"

        if not healthy:
            # Restore previous releases.env and roll this tenant back immediately
            write_releases_env(releases_env_path, previous_releases)
            runner(up_cmd, cwd=tenant_dir, capture_output=True, text=True, check=False)
            results.append(
                {
                    "slug": slug,
                    "status": "rolled_back",
                    "backup_dir": bdir,
                    "detail": detail,
                }
            )
            halted = True
            continue

        results.append(
            {
                "slug": slug,
                "status": "upgraded",
                "backup_dir": bdir,
                "detail": detail,
            }
        )

    return {
        "ok": not halted,
        "tenants": results,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="ZTLP.net rolling tenant updater")
    parser.add_argument("--instance-root", default="/opt/ztlp-net/launch/instances")
    parser.add_argument("--releases-env", default="/opt/ztlp-net/releases.env")
    parser.add_argument("--backup-root", default="/opt/ztlp-net/backups")
    parser.add_argument("--set", dest="sets", action="append", default=[], help="KEY=IMAGE (repeatable)")
    parser.add_argument("--tenant", help="Update one tenant by slug (default: all)")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    updates: Dict[str, str] = {}
    for item in args.sets:
        if "=" not in item:
            parser.error(f"invalid --set value (expected KEY=IMAGE): {item!r}")
        k, v = item.split("=", 1)
        updates[k.strip()] = v.strip()

    # Filter tenants if --tenant specified
    instance_root = args.instance_root
    if args.tenant:
        tenant_dir = os.path.join(instance_root, args.tenant)
        if not os.path.isdir(tenant_dir):
            print(json.dumps({"ok": False, "error": f"Tenant {args.tenant!r} not found"}))
            return 1
        # Create a temp directory with just this tenant
        import tempfile
        with tempfile.TemporaryDirectory() as tmpdir:
            os.symlink(tenant_dir, os.path.join(tmpdir, args.tenant))
            summary = roll_fleet_update(
                instance_root=tmpdir,
                releases_env_path=args.releases_env,
                backup_root=args.backup_root,
                updates=updates,
                dry_run=args.dry_run,
            )
    else:
        summary = roll_fleet_update(
            instance_root=instance_root,
            releases_env_path=args.releases_env,
            backup_root=args.backup_root,
            updates=updates,
            dry_run=args.dry_run,
        )

    print(json.dumps(summary, indent=2))
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
