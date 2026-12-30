"""PR-4 / Mission 6 storage backup, restore and retention CLI.

Usage:
    python tools/backup.py backup [--data-dir PATH] [--format encrypted-v2|legacy]
                                  [--keep N] [--owner OWNER]
    python tools/backup.py restore <snapshot> [--data-dir PATH] [--secrets-file PATH]
    python tools/backup.py cleanup [--data-dir PATH] --owner OWNER --confirm
    python tools/backup.py diagnostics [--data-dir PATH]

The supported backup format is the AES-256-GCM authenticated encrypted v2 bundle.
Legacy ABE1 writing is refused; legacy v1 snapshots are read-only and require an
explicit development opt-in. The plaintext directory format exists only for isolated
development compatibility and is refused whenever encryption is required. Diagnostics
print protection status, key ids and versions only; raw key material is never displayed.
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config import settings  # noqa: E402
from aegis import secrets as secrets_store  # noqa: E402
from aegis.observability import audit  # noqa: E402
from aegis.security import crypto  # noqa: E402
from aegis.storage import WriterLockError  # noqa: E402
from aegis.storage.backup import (  # noqa: E402
    backup, restore, cleanup_backups, retention_policy,
    BACKUP_FORMAT_VERSION,
)


def main(argv=None):
    p = argparse.ArgumentParser(prog="backup.py", description="AEGIS encrypted storage backup")
    sub = p.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("backup", help="snapshot the data root")
    b.add_argument("--data-dir", default=None, help="data root (default: settings.DATA_DIR)")
    b.add_argument("--format", default=None, choices=("encrypted-v2", "legacy"),
                   help="snapshot format (default: configured AEGIS_BACKUP_FORMAT)")
    b.add_argument("--keep", type=int, default=5, help="retention guidance (default: 5)")
    b.add_argument("--owner", default=None, help="operator owner recorded in the snapshot")
    r = sub.add_parser("restore", help="restore the data root from a snapshot")
    r.add_argument("snapshot", help="path to a backup snapshot")
    r.add_argument("--data-dir", default=None, help="data root (default: settings.DATA_DIR)")
    r.add_argument("--secrets-file", default=None,
                   help="read-only secrets file used for restore tenancy preflight")
    c = sub.add_parser("cleanup", help="explicit retention cleanup of old snapshots")
    c.add_argument("--data-dir", default=None, help="data root (default: settings.DATA_DIR)")
    c.add_argument("--owner", required=True, help="explicit cleanup owner")
    c.add_argument("--confirm", action="store_true", help="required confirmation")
    d = sub.add_parser("diagnostics", help="operator-safe protection/retention status")
    d.add_argument("--data-dir", default=None, help="data root (default: settings.DATA_DIR)")
    args = p.parse_args(argv)
    try:
        if args.cmd == "backup":
            if args.format:
                settings.BACKUP_FORMAT = args.format
            snap = backup(args.data_dir, keep=args.keep, owner=args.owner)
            print(f"[+] backup: {snap}")
        elif args.cmd == "restore":
            # Read only the fingerprint -> role map. This must not apply a secrets
            # snapshot, emit audit events or advance the external anchor between
            # backup creation and restore verification.
            roles = secrets_store.read_roles_readonly(args.secrets_file)
            restore(args.snapshot, args.data_dir, secrets_roles=roles)
        elif args.cmd == "cleanup":
            result = cleanup_backups(args.data_dir, owner=args.owner, confirm=args.confirm)
            print(json.dumps({"deleted": result["deleted"],
                              "kept": result["kept"]}, sort_keys=True))
        else:
            print(json.dumps({
                "crypto": crypto.crypto_status(),
                "keystore": crypto.Keystore().status(),
                "audit_anchor": audit.anchor_authenticity_status(),
                "backup_format": getattr(settings, "BACKUP_FORMAT", "legacy"),
                "backup_format_version": BACKUP_FORMAT_VERSION,
                "retention": retention_policy(),
            }, indent=2, sort_keys=True))
    except (WriterLockError, crypto.CryptoProtectionError, ValueError) as exc:
        sys.stderr.write(f"[x] {exc}\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
