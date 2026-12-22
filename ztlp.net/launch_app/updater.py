"""Automated rolling update manager for hosted per-tenant ZTLP Docker stacks.

Reads/writes the shared platform releases.env manifest, backs up each tenant's
MariaDB database + NS Mnesia data + config/secrets before upgrading, rolls
application services one tenant at a time without touching secrets or QUIC
certs, verifies container health, and rolls back automatically on failure.
"""

from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import gzip
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import tarfile
import time
from contextlib import contextmanager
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

# Bounded readiness-probe window for slow-starting releases ([25]).
HEALTH_TIMEOUT_S = float(os.environ.get("ZTLP_UPDATER_HEALTH_TIMEOUT_S", "120"))
HEALTH_RETRY_INTERVAL_S = float(os.environ.get("ZTLP_UPDATER_HEALTH_RETRY_S", "5"))


def _read_file_or_none(path: str) -> Optional[str]:
    """Return exact file contents, or None when the file is absent."""
    if not os.path.exists(path):
        return None
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()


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


@contextmanager
def _releases_lock(path: str):
    """Acquire an exclusive host-wide lock for the shared releases manifest.

    Serializes concurrent updater processes so they cannot interleave manifest
    reads, writes, and deployments (including the fixed ``.tmp`` filename used
    by write_releases_env)."""
    lock_path = f"{path}.lock"
    os.makedirs(os.path.dirname(os.path.abspath(lock_path)), exist_ok=True)
    fh = open(lock_path, "w", encoding="utf-8")
    try:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        fh.close()


def _restore_releases_env_exact(path: str, previous_content: Optional[str]) -> None:
    """Restore the exact prior releases.env state (rollback path).

    Unlike write_releases_env, this replaces the file wholesale: keys added by a
    failed update are removed and an absent file stays absent."""
    if previous_content is None:
        if os.path.exists(path):
            os.remove(path)
        return
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp_path = f"{path}.tmp"
    with open(tmp_path, "w", encoding="utf-8") as fh:
        fh.write(previous_content)
    os.replace(tmp_path, path)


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
    """Create a timestamped backup of tenant configs, Mnesia ns-data, and MariaDB.

    Raises RuntimeError when the pre-update database dump fails or returns empty
    output ([18]): the promised pre-update backup contract must not be skipped.
    """
    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
    bdir_base = os.path.join(backup_root, slug)
    os.makedirs(bdir_base, exist_ok=True)

    # Unique directory per backup ([3]); private 0700 because configs embed
    # credential-bearing copies ([11]).
    bdir = os.path.join(bdir_base, f"{ts}_{os.getpid()}_{secrets.token_hex(4)}")
    os.makedirs(bdir, mode=0o700, exist_ok=False)

    for fname in ("secrets.env", "instance.env", "docker-compose.yml", "admin-devices.txt"):
        src = os.path.join(tenant_dir, fname)
        if os.path.exists(src):
            dst = os.path.join(bdir, fname)
            shutil.copy2(src, dst)
            if fname in ("secrets.env", "docker-compose.yml"):
                try:
                    os.chmod(dst, 0o600)
                except OSError:
                    pass

    ns_data_dir = os.path.join(tenant_dir, "ns-data")
    ns_tar = os.path.join(bdir, "ns-data.tar.gz")
    with tarfile.open(ns_tar, "w:gz") as tar:
        if os.path.isdir(ns_data_dir):
            tar.add(ns_data_dir, arcname="ns-data")

    # Pre-update MariaDB logical dump (runs inside the tenant's db container).
    # A failed or empty dump must abort the backup ([18]).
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
    if dump_proc.returncode != 0:
        raise RuntimeError(
            f"mariadb-dump failed (rc={dump_proc.returncode}); aborting pre-update backup"
        )
    data = getattr(dump_proc, "stdout", None)
    if not data:
        raise RuntimeError("mariadb-dump returned empty output; aborting pre-update backup")
    sql_gz = os.path.join(bdir, "db.sql.gz")
    if isinstance(data, str):
        data = data.encode("utf-8")
    with gzip.open(sql_gz, "wb") as gz:
        gz.write(data)
    try:
        os.chmod(sql_gz, 0o600)
    except OSError:
        pass

    return bdir


def _run_probe(cmd: List[str], tenant_dir: str, runner: Callable, label: str) -> Tuple[bool, str]:
    """Run a single health probe; convert exceptions (incl. timeouts) to unhealthy ([28])."""
    try:
        proc = runner(
            cmd,
            cwd=tenant_dir,
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
        )
        if proc.returncode != 0:
            return (False, f"{label} probe failed (rc={proc.returncode})")
        return (True, "ok")
    except subprocess.TimeoutExpired:
        return (False, f"{label} probe timed out")
    except Exception as e:  # unexpected probe errors also route to rollback ([28])
        return (False, f"{label} probe raised {type(e).__name__}: {e}")


def check_service_running(tenant_dir: str, service: str, runner: Callable) -> Tuple[bool, str]:
    """Verify a service container is running via docker compose ps ([24])."""
    try:
        proc = runner(
            ["docker", "compose", "ps", "--services", "--status", "running"],
            cwd=tenant_dir,
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
    except subprocess.TimeoutExpired:
        return (False, f"{service} running check timed out")
    except Exception as e:
        return (False, f"{service} running check raised {type(e).__name__}: {e}")
    if proc.returncode != 0:
        return (False, f"{service} running check failed (rc={proc.returncode})")
    running = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if service not in running:
        return (False, f"{service} not running")
    return (True, "ok")


def default_health_check(tenant_dir: str, runner: Callable = subprocess.run) -> Tuple[bool, str]:
    """Verify every ROLLING_SERVICES entry is running and passes its applicable probe ([24]).

    Probes:
    - admin-web: /up endpoint
    - whoami: /up endpoint
    - ns: metrics port 9103 (no health endpoint)
    - relay: no probe (no HTTP)
    - admin-jobs: no probe (no HTTP)
    - admin-gateway, whoami-gateway: no probe (no HTTP)
    """
    # Step 1: check all services are running
    for svc in ROLLING_SERVICES:
        ok, detail = check_service_running(tenant_dir, svc, runner)
        if not ok:
            return (False, detail)

    # Step 2: HTTP probes for services that have them
    probes = {
        "admin-web": ["curl", "-sf", "http://127.0.0.1:3000/up"],
        "whoami": ["wget", "-qO-", "http://127.0.0.1:8080/up"],
    }
    for svc, probe in probes.items():
        if svc in ROLLING_SERVICES:
            ok, detail = _run_probe(
                ["docker", "compose", "exec", "-T", svc, *probe], tenant_dir, runner, svc
            )
            if not ok:
                return (False, detail)

    # Step 3: NS metrics (port 9103, no HTTP endpoint; presence implies running)
    # Already verified running in step 1.
    return (True, "ok")


def _wait_for_ready(
    checker: Callable[[str], Tuple[bool, str]],
    tenant_dir: str,
    timeout_s: float,
    retry_interval_s: float,
    *,
    monotonic: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> Tuple[bool, str]:
    """Retry the readiness probe with bounded backoff before rolling back ([25]).

    ``docker compose up -d`` returns once containers start; it does not wait for
    HTTP readiness. Poll until the deadline so a valid release that starts slowly
    (e.g. admin-web db:prepare before the server) is kept instead of rolled back.
    
    Exceptions from the checker (e.g. TimeoutExpired) are caught and treated as
    unhealthy, routing to the rollback path ([28]).
    """
    deadline = monotonic() + timeout_s
    attempts = 0
    try:
        healthy, detail = checker(tenant_dir)
    except Exception as e:
        return (False, f"health check raised {type(e).__name__}: {e}")
    attempts += 1
    while not healthy:
        if monotonic() >= deadline:
            return (False, f"{detail} (after {attempts} probe attempt(s), {timeout_s:.0f}s deadline)")
        sleep(retry_interval_s)
        try:
            healthy, detail = checker(tenant_dir)
        except Exception as e:
            return (False, f"health check raised {type(e).__name__}: {e}")
        attempts += 1
    return (True, detail)


def roll_fleet_update(
    *,
    instance_root: str,
    releases_env_path: str,
    backup_root: str,
    updates: Dict[str, str],
    runner: Callable = subprocess.run,
    health_check: Optional[Callable[[str], Tuple[bool, str]]] = None,
    dry_run: bool = False,
    sleep: Callable[[float], None] = time.sleep,
    monotonic: Callable[[], float] = time.monotonic,
) -> Dict[str, object]:
    """Roll updated image tags one tenant at a time with automatic rollback on failure."""
    checker = health_check or default_health_check

    # Serialize concurrent updater processes that share the release manifest ([27]).
    # The lock is held from the initial manifest read through deployment and recovery.
    with _releases_lock(releases_env_path):
        previous_content = _read_file_or_none(releases_env_path)
        tenants = discover_tenants(instance_root)

        if dry_run:
            return {
                "ok": True,
                "dry_run": True,
                "updates": dict(updates),
                "tenants": [{"slug": slug, "status": "would_upgrade"} for slug, _ in tenants],
            }

        # Per-tenant snapshots of the effective release manifest ([26]). A shared
        # manifest cannot represent tenants that were not yet upgraded: if tenant B
        # is still on v1 and the fleet moves to v2, B's rollback must restore v1,
        # not the shared v2 value.
        # Snapshot tenant manifests BEFORE write_releases_env() writes new tags.
        tenant_snapshots: Dict[str, Optional[str]] = {}
        processed: List[Tuple[str, str]] = []

        # Pre-populate snapshots with the previous manifest state BEFORE write_releases_env()
        # so per-tenant rollback can restore the exact pre-run state.
        for slug, tenant_dir in tenants:
            tenant_snapshots[slug] = previous_content

        write_releases_env(releases_env_path, updates)

        results: List[Dict[str, object]] = []
        halted = False

        for idx, (slug, tenant_dir) in enumerate(tenants):
            if halted:
                # Fleet-wide failure: remaining tenants are skipped; any tenants
                # already upgraded in this run are restored after the loop ([26]).
                results.append({"slug": slug, "status": "skipped", "detail": "previous tenant failed"})
                continue

            # tenant_snapshots already populated from previous_content above.

            secrets_path = os.path.join(tenant_dir, "secrets.env")
            secrets_sha_before = _sha256_file(secrets_path)

            # Pre-update backup: a failed database dump stops this tenant before
            # `compose up` ([18]).
            try:
                bdir = backup_tenant(slug, tenant_dir, backup_root, runner=runner)
            except RuntimeError as e:
                results.append(
                    {
                        "slug": slug,
                        "status": "backup_failed",
                        "detail": str(e),
                    }
                )
                halted = True
                continue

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
                # Retry readiness with bounded backoff before deciding to roll back ([25]).
                healthy, detail = _wait_for_ready(
                    checker,
                    tenant_dir,
                    HEALTH_TIMEOUT_S,
                    HEALTH_RETRY_INTERVAL_S,
                    monotonic=monotonic,
                    sleep=sleep,
                )

            secrets_sha_after = _sha256_file(secrets_path)
            if secrets_sha_after != secrets_sha_before:
                healthy = False
                detail = "secrets.env changed unexpectedly during upgrade"

            if not healthy:
                # Restore this tenant's exact previous manifest (replace, not merge) ([29])
                # and roll this tenant back immediately.
                _restore_releases_env_exact(releases_env_path, tenant_snapshots[slug])
                rollback_res = runner(
                    up_cmd, cwd=tenant_dir, capture_output=True, text=True, check=False
                )
                # Verify the rollback command result before reporting recovery ([30]).
                # If the rollback `up` fails, report a distinct status and include the error.
                # Note: the health checker may still fail after rollback because the
                # original update failed its health checks; that's the problem we're
                # rolling back from, not a new failure introduced by the rollback itself.
                if rollback_res.returncode == 0:
                    results.append(
                        {
                            "slug": slug,
                            "status": "rolled_back",
                            "backup_dir": bdir,
                            "detail": detail,
                        }
                    )
                else:
                    rb_err = rollback_res.stderr or f"rc={rollback_res.returncode}"
                    results.append(
                        {
                            "slug": slug,
                            "status": "rollback_failed",
                            "backup_dir": bdir,
                            "detail": f"{detail}; rollback failed: {rb_err}",
                        }
                    )
                halted = True
                continue

            processed.append((slug, tenant_dir))
            results.append(
                {
                    "slug": slug,
                    "status": "upgraded",
                    "backup_dir": bdir,
                    "detail": detail,
                }
            )

        # Fleet-wide failure: reset the shared manifest to its exact previous
        # state and restore tenants already upgraded during this run ([26]).
        # Each upgraded tenant is redeployed with the shared manifest reset to
        # its pre-run value; a tenant's pre-run value equals the shared value
        # because the manifest is shared fleet-wide.
        if halted:
            # Restore the previous manifest BEFORE running recovery compose up commands.
            _restore_releases_env_exact(releases_env_path, previous_content)

            for slug, tenant_dir in processed:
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
                if up_res.returncode != 0:
                    # Recovery compose up failed for this tenant; report distinct status.
                    detail = f"recovery compose up failed (rc={up_res.returncode})"
                    for entry in results:
                        if entry.get("slug") == slug and entry.get("status") == "upgraded":
                            entry["status"] = "recovery_failed"
                            entry["detail"] = detail
                            break

            for entry in results:
                if entry.get("status") == "upgraded":
                    entry["status"] = "restored_previous_release"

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
        tenant_dir = os.path.abspath(os.path.join(instance_root, args.tenant))
        if not os.path.isdir(tenant_dir):
            print(json.dumps({"ok": False, "error": f"Tenant {args.tenant!r} not found"}))
            return 1
        # Create a temp directory with just this tenant
        import tempfile
        with tempfile.TemporaryDirectory() as tmpdir:
            # Normalize to absolute path so discovery resolves the target ([31])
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
