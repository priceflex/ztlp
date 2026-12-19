#!/usr/bin/env python3
"""Standalone backup tool for ZTLP.net per-tenant stacks.

Backs up all persistent tenant data:
- MariaDB (logical dump of ztlp_admin database)
- NS Mnesia (DNS records, registrations, audit)
- Configuration (secrets.env, instance.env, docker-compose.yml)
- Admin Rails uploads (if any)

Usage:
    ./ztlp-net-backup --slug e2e-smoke
    ./ztlp-net-backup --all
    ./ztlp-net-backup --slug e2e-smoke --dest /opt/ztlp-net/backups
"""

from __future__ import annotations

import argparse
import datetime as dt
import gzip
import json
import os
import shutil
import subprocess
import sys
import tarfile
from typing import Dict, List, Optional, Tuple


def discover_tenants(instance_root: str) -> List[Tuple[str, str]]:
    """Return sorted list of (slug, tenant_dir) for provisioned stacks."""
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
    include_rails_uploads: bool = True,
) -> Dict[str, str]:
    """Create timestamped backup of all persistent tenant data."""
    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
    bdir = os.path.join(backup_root, slug, ts)
    os.makedirs(bdir, exist_ok=True)

    results: Dict[str, str] = {"backup_dir": bdir}

    # 1. Config files
    for fname in ("secrets.env", "instance.env", "docker-compose.yml", "admin-devices.txt", ".env"):
        src = os.path.join(tenant_dir, fname)
        if os.path.exists(src):
            dst = os.path.join(bdir, fname)
            shutil.copy2(src, dst)
            if fname == "secrets.env":
                try:
                    os.chmod(dst, 0o600)
                except OSError:
                    pass
    results["config"] = "ok"

    # 2. NS Mnesia (DNS records, registrations)
    ns_data_dir = os.path.join(tenant_dir, "ns-data")
    ns_tar = os.path.join(bdir, "ns-data.tar.gz")
    if os.path.isdir(ns_data_dir):
        with tarfile.open(ns_tar, "w:gz") as tar:
            tar.add(ns_data_dir, arcname="ns-data")
        results["ns_mnesia"] = "ok"
    else:
        results["ns_mnesia"] = "empty"

    # 3. MariaDB logical dump
    dump_cmd = [
        "docker",
        "compose",
        "-f",
        os.path.join(tenant_dir, "docker-compose.yml"),
        "exec",
        "-T",
        "db",
        "sh",
        "-c",
        'exec mariadb-dump -uroot -p"$MARIADB_ROOT_PASSWORD" --single-transaction --routines --databases ztlp_admin',
    ]
    dump_proc = subprocess.run(dump_cmd, capture_output=True, text=False, check=False, timeout=120)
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
        results["mariadb"] = "ok"
    else:
        results["mariadb"] = f"failed (rc={dump_proc.returncode})"

    # 4. Admin Rails uploads (if directory exists and has content)
    if include_rails_uploads:
        rails_data = os.path.join(tenant_dir, "admin-data")
        if os.path.isdir(rails_data):
            # Check if there's anything in it
            has_files = any(os.scandir(rails_data))
            if has_files:
                rails_tar = os.path.join(bdir, "admin-data.tar.gz")
                with tarfile.open(rails_tar, "w:gz") as tar:
                    tar.add(rails_data, arcname="admin-data")
                results["rails_uploads"] = "ok"
            else:
                results["rails_uploads"] = "empty"

    # 5. Write metadata
    meta = {
        "slug": slug,
        "timestamp": ts,
        "tenant_dir": tenant_dir,
        "backup_contents": results,
    }
    with open(os.path.join(bdir, "backup-meta.json"), "w", encoding="utf-8") as fh:
        json.dump(meta, fh, indent=2)

    return results


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="ZTLP.net tenant backup tool")
    parser.add_argument("--instance-root", default="/opt/ztlp-net/launch/instances")
    parser.add_argument("--dest", default="/opt/ztlp-net/backups", help="Backup destination root")
    parser.add_argument("--slug", help="Backup one tenant by slug")
    parser.add_argument("--all", action="store_true", help="Backup all tenants")
    parser.add_argument("--no-rails-uploads", action="store_true", help="Skip admin-data/ backup")
    args = parser.parse_args(argv)

    if not args.slug and not args.all:
        parser.error("Specify --slug <name> or --all")

    tenants = discover_tenants(args.instance_root)
    if not tenants:
        print(json.dumps({"ok": False, "error": f"No tenants found in {args.instance_root}"}))
        return 1

    if args.slug:
        # Filter to one tenant
        tenants = [(slug, path) for slug, path in tenants if slug == args.slug]
        if not tenants:
            print(json.dumps({"ok": False, "error": f"Tenant {args.slug!r} not found"}))
            return 1

    results = []
    for slug, tenant_dir in tenants:
        print(f"Backing up {slug}...", file=sys.stderr)
        try:
            backup_result = backup_tenant(
                slug,
                tenant_dir,
                args.dest,
                include_rails_uploads=not args.no_rails_uploads,
            )
            results.append({"slug": slug, "ok": True, **backup_result})
        except Exception as e:
            results.append({"slug": slug, "ok": False, "error": str(e)})

    summary = {
        "ok": all(r["ok"] for r in results),
        "backups": results,
    }
    print(json.dumps(summary, indent=2))
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())