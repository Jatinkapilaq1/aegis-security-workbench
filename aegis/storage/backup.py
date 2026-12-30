"""PR-4 storage contract v1 (docs/specs/storage_contract_v1.md, SR-5): backup and restore
for the AEGIS data root.

Backup copies sessions/artifacts/reports/audit and tenancy.db (plus the SR-1 lock file,
if present) into {DATA_DIR}/backups/backup-<UTC-timestamp> and prunes to the newest `keep`
snapshots (default 5). Restore validates the snapshot, refuses to run while a live writer
holds the data dir, swaps the stores from the snapshot (moving the current stores aside to
a pre-restore rollback snapshot first), and drops the stale lock so the next writer
acquires freshly (a lock belongs to a process, never to a backup).

The external audit anchor is deliberately NOT backed up or restored: it is retained
outside DATA_DIR so a restore cannot silently replace the independent continuity proof.
After restoring a ledger, verify it against the external anchor before accepting it. The
same rule applies to the tenancy lifecycle anchor. When a restored tenancy DB is present,
its schema, bootstrap admin and role consistency are validated before the restore is
accepted; a failed check rolls the previous stores back.
"""
import base64
import hashlib
import io
import json
import os
import secrets
import shutil
import sqlite3
import tarfile
import tempfile
import time
from pathlib import Path

from config import settings
from aegis import ui
from aegis.observability import audit
from aegis.observability.redact import redactor
from aegis.security import crypto
from aegis.storage import WriterLockError, live_owner

BACKUP_FORMAT_ID = "aegis-encrypted-backup"
# v2 is the AES-256-GCM format. v1 (ABE1 HMAC composition) is read-only legacy.
BACKUP_FORMAT_VERSION = 2
LEGACY_BACKUP_FORMAT_VERSION = 1
_MANIFEST_NAME = "manifest.json"
_PAYLOAD_NAME = "payload.enc"
_STORE_NAMES = ("sessions", "artifacts", "reports", "audit", "tenancy.db", ".writer")
_ENVELOPE_LABEL = "aegis-backup-envelope-v2"
_LEGACY_ENVELOPE_LABEL = "aegis-backup-envelope-v1"
_JOURNAL_NAME = "restore-journal.json"
_AAD_DOMAIN = b"aegis-backup-manifest-v2\x00"


def snapshot_dir(data_root):
    return Path(data_root) / "backups"


def backup(data_root=None, keep=5, owner=None):
    """Snapshot the data root to {DATA_DIR}/backups/backup-<UTC>. Returns the snapshot path.

    The supported format is the AES-256-GCM authenticated encrypted v2 bundle.
    A plaintext directory snapshot remains only as an explicitly configured
    development compatibility path. Legacy ABE1 writing is refused outright.
    """
    _recover_before_operation(data_root)
    fmt = str(getattr(settings, "BACKUP_FORMAT", "legacy") or "legacy").strip().lower()
    if fmt == "encrypted-v2":
        return encrypted_backup(data_root, keep=keep, owner=owner)
    if fmt == "encrypted-v1":
        raise ValueError(
            "legacy ABE1 backup writing is refused; use "
            "AEGIS_BACKUP_FORMAT=encrypted-v2 (legacy v1 is read-only)")
    if getattr(settings, "BACKUP_REQUIRE_ENCRYPTION", False):
        raise ValueError(
            "legacy plaintext backup is refused by encryption policy; set "
            "AEGIS_BACKUP_FORMAT=encrypted-v2")
    root = Path(data_root) if data_root else settings.DATA_DIR
    root = root.resolve()
    owner = live_owner(root)
    if owner:
        raise WriterLockError(
            f"cannot back up {root}: live writer {owner.get('pid')} is running; "
            f"stop the server first (SR-5).")
    root.mkdir(parents=True, exist_ok=True)
    snap = snapshot_dir(root) / f"backup-{time.strftime('%Y%m%d-%H%M%S')}"
    snap.mkdir(parents=True, exist_ok=True)
    names = ["sessions", "artifacts", "reports", "audit", "tenancy.db"]
    if (root / ".writer").exists():
        names.append(".writer")
    for name in names:
        src = root / name
        if src.exists():
            shutil.copytree(src, snap / name) if src.is_dir() \
                else shutil.copy2(src, snap / name)
    _prune_snapshots(snapshot_dir(root), keep)
    ui.ok(f"storage backup written to {snap}")
    return snap


def restore(snapshot, data_root=None, *, secrets_roles=None):
    """Restore the data root from a snapshot. Validates the snapshot, refuses a live
    writer, swaps sessions/artifacts/reports/audit/tenancy.db, verifies the restored
    ledger and tenancy posture, and drops the stale lock. Returns the root. External
    audit and tenancy anchors are intentionally left untouched (see module docs)."""
    root = Path(data_root) if data_root else settings.DATA_DIR
    root = root.resolve()
    _recover_before_operation(root)
    snap = Path(snapshot).resolve()
    if (snap / _MANIFEST_NAME).is_file():
        try:
            manifest = json.loads((snap / _MANIFEST_NAME).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            raise ValueError(f"{snap} has an unreadable backup manifest") from exc
        if not isinstance(manifest, dict) or manifest.get("format") != BACKUP_FORMAT_ID:
            raise ValueError(f"{snap} uses an unsupported backup format")
        if manifest.get("version") not in (BACKUP_FORMAT_VERSION, LEGACY_BACKUP_FORMAT_VERSION):
            raise ValueError(f"{snap} uses an unsupported encrypted backup version")
        return restore_encrypted(snapshot, data_root=data_root,
                                 secrets_roles=secrets_roles)
    if not (snap / "sessions").is_dir() or not (snap / "artifacts").is_dir():
        raise ValueError(f"{snap} is not a valid AEGIS backup (missing sessions/artifacts).")
    owner = live_owner(root)
    if owner:
        raise WriterLockError(
            f"cannot restore into {root}: live writer {owner.get('pid')} is running; "
            f"stop the server first (SR-5).")
    root.mkdir(parents=True, exist_ok=True)
    rollback = snapshot_dir(root) / f"pre-restore-{time.strftime('%Y%m%d-%H%M%S')}"
    rollback.mkdir(parents=True, exist_ok=True)
    names = ("sessions", "artifacts", "reports", "audit", "tenancy.db")
    for name in names:
        dst = root / name
        if dst.exists():
            os.replace(dst, rollback / name)
        src = snap / name
        if src.exists():
            shutil.copytree(src, dst) if src.is_dir() else shutil.copy2(src, dst)

    # SR-5: a restored ledger is only accepted after its chain AND its still-external
    # anchor agree. The anchor is never restored from the snapshot. A divergent or
    # truncated snapshot is rolled back rather than silently becoming the new history.
    audit.reset_cache()
    ledger = root / "audit" / "audit.jsonl"
    status = audit.verify_ledger(path=ledger, anchor=audit.anchor_path_for(root))
    if not status["ok"] and status["reason"] != "no_anchor":
        _rollback_stores(names, root, rollback)
        audit.reset_cache()
        raise ValueError(
            f"restored audit ledger failed verification ({status['reason']}); "
            f"the previous stores were restored from {rollback}")

    # Tenancy is validated after the ledger (and against the CURRENT secrets file,
    # which is intentionally not restored). Old snapshots without tenancy.db remain
    # restorable; production startup preflight will refuse an unbootstrapped root.
    if (root / "tenancy.db").is_file():
        from aegis.tenancy import preflight as tenancy_preflight
        tenancy_problems = tenancy_preflight.validate_tenancy(
            root, secrets_roles=secrets_roles)
        if tenancy_problems:
            rules = [rule for rule, _ in tenancy_problems]
            _rollback_stores(names, root, rollback)
            audit.reset_cache()
            raise ValueError(
                f"restored tenancy database failed preflight: {', '.join(rules)}; "
                f"the previous stores were restored from {rollback}")

    # SR-1/SR-5: re-check immediately before dropping the file. A writer may have
    # acquired the data dir while the snapshot swap and ledger verification ran;
    # its lock is not restore debris and must survive.
    if live_owner(root) is None:
        try:
            (root / ".writer").unlink()
        except OSError:
            pass
    audit.reset_cache()
    ui.ok(f"storage restored from {snap} into {root} (rollback kept at {rollback})")
    return root


def _rollback_stores(names, root, rollback):
    """Restore the pre-restore copies for both directories and single files."""
    for name in reversed(names):
        dst = root / name
        saved = rollback / name
        if dst.is_dir():
            shutil.rmtree(dst, ignore_errors=True)
        elif dst.exists() or dst.is_symlink():
            dst.unlink()
        if saved.exists():
            os.replace(saved, dst)


def _copy_live_stores(root, target):
    """Copy (do not move) the current stores into a complete rollback image."""
    target.mkdir(parents=True, exist_ok=True)
    for name in _STORE_NAMES:
        src = root / name
        if not (src.exists() or src.is_symlink()):
            continue
        dst = target / name
        if src.is_dir() and not src.is_symlink():
            shutil.copytree(src, dst, dirs_exist_ok=True)
        else:
            shutil.copy2(src, dst)


def _write_journal(root, payload):
    """Atomically publish the restore journal before any live-store mutation."""
    backups = snapshot_dir(root)
    backups.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".restore-journal-", suffix=".tmp",
                               dir=str(backups))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, backups / _JOURNAL_NAME)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def _clean_stale_staging(root):
    """Remove incomplete backup/restore stage directories left by a killed process."""
    backups = snapshot_dir(root)
    if not backups.is_dir():
        return 0
    removed = 0
    for path in sorted(backups.iterdir()):
        if path.is_dir() and path.name.startswith((".stage-", ".final-",
                                                    ".restore-stage-", ".swapped-")):
            shutil.rmtree(path, ignore_errors=True)
            removed += 1
    return removed


def recover_interrupted_restore(data_root=None):
    """Roll back a restore interrupted by an uncatchable process termination.

    Safe to call on every process start and before backup/restore operations. With
    no journal it only sweeps stale staging directories. With a journal it restores
    the complete pre-restore image and removes the journal after success.
    """
    root = Path(data_root) if data_root else settings.DATA_DIR
    root = root.resolve()
    journal = snapshot_dir(root) / _JOURNAL_NAME
    stale = _clean_stale_staging(root)
    if not journal.is_file():
        return {"recovered": False, "stale_stages_removed": stale}
    try:
        record = json.loads(journal.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError("restore journal is unreadable; manual intervention required") from exc
    if (not isinstance(record, dict) or record.get("schema") != 1
            or record.get("root") != str(root)):
        raise ValueError("restore journal does not match this data root")
    rollback_name = str(record.get("rollback") or "")
    if not rollback_name or Path(rollback_name).name != rollback_name or \
            rollback_name.startswith("."):
        raise ValueError("restore journal contains an invalid rollback path")
    rollback = snapshot_dir(root) / rollback_name
    if not rollback.is_dir():
        raise ValueError("pre-restore rollback image is missing; manual intervention required")
    names = tuple(record.get("stores") or _STORE_NAMES)
    quarantine = snapshot_dir(root) / f".quarantine-{secrets.token_hex(8)}"
    quarantine.mkdir(parents=True, exist_ok=False)
    for name in names:
        dst = root / name
        if dst.exists() or dst.is_symlink():
            os.replace(dst, quarantine / name)
    _rollback_stores(names, root, rollback)
    journal.unlink(missing_ok=True)
    audit.reset_cache()
    audit.append("backup.restore.recovered_after_crash", actor="recovery",
                  outcome="allowed", fields={"rollback": rollback.name,
                                             "quarantine": quarantine.name,
                                             "stores": list(names)})
    return {"recovered": True, "rollback": rollback.name,
            "quarantine": quarantine.name, "stale_stages_removed": stale}


def _recover_before_operation(data_root=None):
    """Fail-closed guard: never back up or restore on top of a torn restore."""
    result = recover_interrupted_restore(data_root)
    if result["recovered"]:
        ui.ok(f"recovered interrupted restore from {result['rollback']}")


def _prune_snapshots(backup_root, keep):
    snaps = sorted((p for p in backup_root.iterdir()
                    if p.is_dir() and p.name.startswith("backup-")), key=lambda p: p.name)
    stale = snaps[:-keep] if keep and keep > 0 else snaps
    for p in stale:
        shutil.rmtree(p, ignore_errors=True)


# ---------------------------------------------------------------------------
# Mission 6.1: AES-256-GCM authenticated encrypted backup format v2.
#
# On-disk layout (one directory per snapshot):
#   manifest.json   plaintext index: format/version/key id+version, protection
#                   status, item list, digests and tenancy context. No key material.
#   payload.enc     AGM1 envelope: canonical JSON carrying the manifest digest and
#                   a base64 tar of sessions/artifacts/reports/audit/tenancy.db.
#                   Sealed with AES-256-GCM using the canonical manifest as AAD.
#
# The data key is generated per keystore purpose, wrapped by the configured
# KeyProtectionProvider (DPAPI on Windows) and never written in raw form. Old key
# versions stay in the keystore so older backups remain verifiable after rotation.
# Legacy ABE1 v1 snapshots are read-only and require explicit opt-in.
# ---------------------------------------------------------------------------

class RestoreInterrupted(RuntimeError):
    """Test/injection boundary: an interrupted restore was rolled back."""


def _canon(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _backup_keystore() -> crypto.Keystore:
    return crypto.Keystore()


def _tenancy_counts(db_path: Path):
    """Read-only tenant/org counts for backup labeling (no schema creation)."""
    if not db_path.is_file():
        return 0, 0
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5)
        try:
            counts = []
            for table in ("organizations", "tenants"):
                try:
                    counts.append(int(conn.execute(
                        f"SELECT COUNT(*) FROM {table}").fetchone()[0]))
                except sqlite3.Error:
                    counts.append(0)
            return counts[0], counts[1]
        finally:
            conn.close()
    except sqlite3.Error:
        return 0, 0


def _assert_no_registered_secrets(stage: Path) -> None:
    """Refuse to seal a backup that contains a registered plaintext secret."""
    for path in stage.rglob("*"):
        if not path.is_file():
            continue
        try:
            text = path.read_bytes().decode("utf-8", errors="ignore")
        except OSError:
            continue
        if redactor.contains_registered_secret(text):
            raise ValueError(
                f"refusing backup: a registered plaintext secret was found in "
                f"{path.relative_to(stage)}")


def _stage_snapshot(root: Path, stage: Path):
    """Copy durable stores into an isolated staging directory (no live writer)."""
    stage.mkdir(parents=True, exist_ok=False)
    items = []
    for name in _STORE_NAMES:
        src = root / name
        if not src.exists():
            continue
        dst = stage / name
        if src.is_dir():
            shutil.copytree(src, dst)
            items.append({"name": name, "kind": "dir"})
        else:
            shutil.copy2(src, dst)
            items.append({"name": name, "kind": "file"})
    _assert_no_registered_secrets(stage)
    tenancy_db = stage / "tenancy.db"
    tenancy_sha = _sha256(tenancy_db.read_bytes()) if tenancy_db.is_file() else None
    org_count, tenant_count = _tenancy_counts(tenancy_db)
    return items, tenancy_sha, org_count, tenant_count


def _tar_stage(stage: Path) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for item in sorted(stage.iterdir(), key=lambda p: p.name):
            archive.add(item, arcname=item.name, recursive=True)
    return buffer.getvalue()


def _write_backup_files(stage_dir: Path, manifest: dict, sealed: bytes) -> None:
    """Write both snapshot files into an existing staging directory."""
    for name, payload in ((_MANIFEST_NAME, (_canon(manifest) + "\n").encode("utf-8")),
                          (_PAYLOAD_NAME, sealed)):
        fd, tmp = tempfile.mkstemp(prefix=name + ".", suffix=".tmp",
                                   dir=str(stage_dir))
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload)
            os.replace(tmp, stage_dir / name)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise


def _legacy_v1_read_allowed() -> bool:
    """Legacy ABE1 snapshots are read-only, opt-in development compatibility."""
    if getattr(settings, "AEGIS_ENV", "") == "production":
        return False
    return bool(getattr(settings, "BACKUP_ALLOW_LEGACY_V1", False))


def _read_backup_manifest(snap: Path) -> dict:
    try:
        manifest = json.loads((snap / _MANIFEST_NAME).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"{snap} has an unreadable backup manifest") from exc
    if not isinstance(manifest, dict) or manifest.get("format") != BACKUP_FORMAT_ID:
        raise ValueError(f"{snap} is not a supported encrypted AEGIS backup")
    version = manifest.get("version")
    if version == BACKUP_FORMAT_VERSION:
        return manifest
    if version == LEGACY_BACKUP_FORMAT_VERSION and _legacy_v1_read_allowed():
        return manifest
    if version == LEGACY_BACKUP_FORMAT_VERSION:
        raise ValueError(
            "legacy ABE1 backup is refused; set BACKUP_ALLOW_LEGACY_V1 in an "
            "isolated development environment only")
    raise ValueError(f"{snap} uses an unsupported encrypted backup version")


def _manifest_aad(manifest: dict) -> bytes:
    """Bind the complete manifest (including metadata) to the AEAD ciphertext."""
    return _AAD_DOMAIN + _canon(manifest).encode("utf-8")


def encrypted_backup(data_root=None, keep=None, owner=None, *, pause_at=None):
    """Create an AES-256-GCM authenticated snapshot. Returns the snapshot path.

    The copy is staged in a hidden directory and renamed into place atomically, so a
    crash or validation failure cannot leave a partial backup that looks restorable.
    ``pause_at='before_publish'`` is an explicit crash-injection seam used by the
    recovery harness; normal callers never pass it.
    """
    crypto.require_aesgcm()
    root = Path(data_root) if data_root else settings.DATA_DIR
    root = root.resolve()
    _recover_before_operation(root)
    owner_text = str(owner or getattr(settings, "RETENTION_OWNER", "") or "unspecified")
    lock_owner = live_owner(root)
    if lock_owner:
        raise WriterLockError(
            f"cannot back up {root}: live writer {lock_owner.get('pid')} is running; "
            f"stop the server first (SR-5).")
    root.mkdir(parents=True, exist_ok=True)
    snapshot_root = snapshot_dir(root)
    snapshot_root.mkdir(parents=True, exist_ok=True)

    purpose = str(getattr(settings, "BACKUP_KEY_PURPOSE", "backup"))
    store = _backup_keystore()
    key_id = store.active_key_id(purpose)
    if key_id is None:
        key_id = store.generate_key(purpose)
    info = store.key_info(key_id, purpose)
    if info is None:
        raise ValueError("backup key metadata is missing; refusing to create backup")
    try:
        raw = store.get_raw(key_id, purpose)
    except crypto.CryptoProtectionError as exc:
        raise ValueError("backup key is unavailable or corrupt") from exc

    # Audit BEFORE staging: the snapshot must include the record and its refreshed
    # anchor, otherwise restoring it would look tail-truncated against the external
    # anchor (which is deliberately never restored from the snapshot).
    protection = crypto.crypto_status()
    audit.append("backup.encrypted.created", actor=owner_text, outcome="allowed",
                 fields={"key_id": key_id, "key_version": info.get("version"),
                         "source_root": str(root),
                         "backend": protection.get("backend")})

    token = secrets.token_hex(8)
    staging = snapshot_root / f".stage-{token}"
    final_stage = snapshot_root / f".final-{token}"
    final_dir = snapshot_root / f"backup-{time.strftime('%Y%m%d-%H%M%S')}-{token}"
    try:
        items, tenancy_sha, org_count, tenant_count = _stage_snapshot(root, staging)
        archive = _tar_stage(staging)
        manifest = {
            "format": BACKUP_FORMAT_ID,
            "version": BACKUP_FORMAT_VERSION,
            "key_id": key_id,
            "key_version": int(info.get("version", 0)),
            "key_purpose": purpose,
            "algorithm": protection.get("algorithm"),
            "key_protection": {
                "backend": protection.get("backend"),
                "protected": bool(protection.get("protected", False)),
                "hardware_backed": False,
                "kms_hsm": False,
            },
            "created_at": time.time(),
            "owner": owner_text,
            "source_root": str(root),
            "items": items,
            "payload_bytes": len(archive),
            "payload_sha256": _sha256(archive),
            "tenancy_sha256": tenancy_sha,
            "org_count": org_count,
            "tenant_count": tenant_count,
        }
        envelope = {
            "format": _ENVELOPE_LABEL,
            "version": BACKUP_FORMAT_VERSION,
            "key_id": key_id,
            "manifest_sha256": _sha256(_manifest_aad(manifest)),
            "algorithm": protection.get("algorithm"),
            "archive": base64.b64encode(archive).decode("ascii"),
        }
        sealed = crypto.encrypt_aesgcm(
            raw, _canon(envelope).encode("utf-8"), aad=_manifest_aad(manifest))
        final_stage.mkdir(parents=True, exist_ok=False)
        _write_backup_files(final_stage, manifest, sealed)
        if pause_at == "before_publish":
            # Crash window: complete staging files exist but are not yet visible.
            time.sleep(300)
        # Atomic visibility: the restorable directory appears only once both files
        # are complete, so a crash can never expose a partial snapshot.
        os.replace(final_stage, final_dir)
    finally:
        raw = b"\x00" * len(raw)
        shutil.rmtree(staging, ignore_errors=True)
        shutil.rmtree(final_stage, ignore_errors=True)

    ui.ok(f"encrypted storage backup written to {final_dir}")
    return final_dir


def _extract_staged(snap: Path, stage: Path, envelope: dict) -> None:
    archive_bytes = base64.b64decode(envelope["archive"])
    stage.mkdir(parents=True, exist_ok=False)
    with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r") as archive:
        for member in archive.getmembers():
            member_path = (stage / member.name).resolve()
            try:
                member_path.relative_to(stage.resolve())
            except ValueError as exc:
                raise ValueError("backup archive contains an unsafe path") from exc
        archive.extractall(stage, filter="data")


def _verify_post_restore_consistency(root: Path) -> list:
    """Sessions parse and recorded artifact payloads still match their hashes."""
    problems = []
    from aegis.artifacts import _artifact_file, _content_hash

    registry_path = root / "artifacts" / "registry.json"
    if registry_path.is_file():
        try:
            registry = json.loads(registry_path.read_text(encoding="utf-8"))
            records = registry.get("artifacts", {}) if isinstance(registry, dict) else {}
            if not isinstance(records, dict):
                raise ValueError("artifact registry section is invalid")
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            problems.append(f"artifact registry unreadable: {exc}")
        else:
            for aid, record in records.items():
                if not isinstance(record, dict) or record.get("reference"):
                    continue
                expected = record.get("content_hash")
                if not expected:
                    continue  # unrecorded legacy payload, never treated as verified
                try:
                    payload_path = _artifact_file(root / "artifacts", record)
                    payload = json.loads(payload_path.read_text(encoding="utf-8"))
                except (OSError, ValueError, json.JSONDecodeError) as exc:
                    problems.append(f"artifact {aid} payload unavailable: {exc}")
                    continue
                if _content_hash(payload) != expected:
                    problems.append(f"artifact {aid} payload hash mismatch")
    for session_path in sorted((root / "sessions").glob("*.json")):
        try:
            json.loads(session_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            problems.append(f"session {session_path.name} unreadable: {exc}")
    return problems


def restore_encrypted(snapshot, data_root=None, *, expected_key_id=None,
                      interrupt_at=None, pause_at=None, secrets_roles=None):
    """Restore an encrypted snapshot with fail-closed verification and recovery.

    ``interrupt_at`` is an in-process rollback seam (``after_swap``, ``after_audit``,
    ``after_tenancy``, ``after_consistency``). ``pause_at`` is a real process-kill
    seam (``during_swap``, ``after_swap``); an on-disk journal guarantees the next
    process restores the pre-restore state after an uncatchable termination.
    ``secrets_roles`` may carry an explicitly loaded, read-only role map for
    tenancy preflight; no caller needs hidden in-process state.
    """
    crypto.require_aesgcm()
    root = Path(data_root) if data_root else settings.DATA_DIR
    root = root.resolve()
    _recover_before_operation(root)
    snap = Path(snapshot).resolve()
    manifest = _read_backup_manifest(snap)
    legacy = manifest.get("version") == LEGACY_BACKUP_FORMAT_VERSION
    key_id = str(manifest.get("key_id") or "")
    if expected_key_id and key_id != expected_key_id:
        raise ValueError("backup key id does not match the expected key")
    purpose = str(manifest.get("key_purpose") or
                  getattr(settings, "BACKUP_KEY_PURPOSE", "backup"))
    store = _backup_keystore()
    try:
        raw = store.get_raw(key_id, purpose)
    except crypto.CryptoProtectionError as exc:
        raise ValueError(
            f"backup key {key_id} is missing or unreadable; restore refused") from exc
    try:
        payload_path = snap / _PAYLOAD_NAME
        if not payload_path.is_file():
            raise ValueError("backup payload is missing")
        payload = payload_path.read_bytes()
        if legacy:
            envelope_bytes = crypto.decrypt(raw, payload)
        else:
            envelope_bytes = crypto.decrypt_aesgcm(
                raw, payload, aad=_manifest_aad(manifest))
    except crypto.CryptoProtectionError as exc:
        raise ValueError(
            f"backup failed authenticated integrity verification ({exc}); "
            f"wrong key or corruption") from exc
    finally:
        raw = b"\x00" * len(raw)

    try:
        envelope = json.loads(envelope_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError("backup envelope is unreadable") from exc
    expected_label = _LEGACY_ENVELOPE_LABEL if legacy else _ENVELOPE_LABEL
    expected_version = LEGACY_BACKUP_FORMAT_VERSION if legacy else BACKUP_FORMAT_VERSION
    expected_digest = _sha256(_canon(manifest).encode("utf-8") if legacy
                              else _manifest_aad(manifest))
    if (not isinstance(envelope, dict)
            or envelope.get("format") != expected_label
            or envelope.get("version") != expected_version
            or envelope.get("key_id") != key_id
            or envelope.get("manifest_sha256") != expected_digest):
        raise ValueError("backup manifest and sealed envelope disagree")
    try:
        archive_bytes = base64.b64decode(envelope["archive"])
    except (KeyError, ValueError, TypeError) as exc:
        raise ValueError("backup archive is malformed") from exc
    if _sha256(archive_bytes) != manifest.get("payload_sha256"):
        raise ValueError("backup payload digest mismatch")

    lock_owner = live_owner(root)
    if lock_owner:
        raise WriterLockError(
            f"cannot restore into {root}: live writer {lock_owner.get('pid')} is running; "
            f"stop the server first (SR-5).")
    root.mkdir(parents=True, exist_ok=True)
    token = secrets.token_hex(8)
    stage = snapshot_dir(root) / f".restore-stage-{token}"
    try:
        _extract_staged(snap, stage, envelope)
    except Exception:
        shutil.rmtree(stage, ignore_errors=True)
        raise
    staged_tenancy = stage / "tenancy.db"
    if manifest.get("tenancy_sha256"):
        if not staged_tenancy.is_file():
            shutil.rmtree(stage, ignore_errors=True)
            raise ValueError("backup tenancy database is missing")
        if _sha256(staged_tenancy.read_bytes()) != manifest.get("tenancy_sha256"):
            shutil.rmtree(stage, ignore_errors=True)
            raise ValueError("backup tenancy database digest mismatch")
        org_count, tenant_count = _tenancy_counts(staged_tenancy)
        if (org_count, tenant_count) != (manifest.get("org_count"),
                                         manifest.get("tenant_count")):
            shutil.rmtree(stage, ignore_errors=True)
            raise ValueError("backup tenancy context mismatch")

    # Re-check the lock after decryption/extraction before touching live stores.
    lock_owner = live_owner(root)
    if lock_owner:
        shutil.rmtree(stage, ignore_errors=True)
        raise WriterLockError(
            f"a live writer ({lock_owner.get('pid')}) acquired {root} during restore; "
            f"no stores were changed")

    rollback = snapshot_dir(root) / f"pre-restore-{time.strftime('%Y%m%d-%H%M%S')}-{token}"
    swapped = snapshot_dir(root) / f".swapped-{token}"
    journal = snapshot_dir(root) / _JOURNAL_NAME
    try:
        rollback.mkdir(parents=True, exist_ok=False)
        # Complete pre-restore copies are made BEFORE the journal exists. A kill
        # during this copy leaves live stores untouched; a kill after the journal
        # always finds a complete rollback image.
        _copy_live_stores(root, rollback)
        _write_journal(root, {
            "schema": 1,
            "root": str(root),
            "snapshot": str(snap),
            "rollback": rollback.name,
            "stores": list(_STORE_NAMES),
            "created_at": time.time(),
        })
        swapped.mkdir(parents=True, exist_ok=False)
        for index, name in enumerate(_STORE_NAMES):
            dst = root / name
            if dst.exists() or dst.is_symlink():
                os.replace(dst, swapped / name)
            src = stage / name
            if src.exists():
                shutil.copytree(src, dst) if src.is_dir() else shutil.copy2(src, dst)
            if pause_at == "during_swap" and index == 0:
                time.sleep(300)  # real process-kill window, journal is durable
        if pause_at == "after_swap":
            time.sleep(300)
        if interrupt_at == "after_swap":
            raise RestoreInterrupted("restore interrupted after store swap")

        audit.reset_cache()
        ledger = root / "audit" / "audit.jsonl"
        status = audit.verify_ledger(path=ledger, anchor=audit.anchor_path_for(root))
        require_auth = getattr(settings, "AUDIT_ANCHOR_REQUIRE_AUTHENTICITY", False)
        if require_auth:
            acceptable = status["ok"]
        else:
            acceptable = status["ok"] or status["reason"] == "no_anchor"
        if not acceptable:
            raise ValueError(
                f"restored audit ledger failed verification ({status['reason']})")
        if interrupt_at == "after_audit":
            raise RestoreInterrupted("restore interrupted after audit verification")

        if staged_tenancy.is_file():
            from aegis.tenancy import preflight as tenancy_preflight
            problems = tenancy_preflight.validate_tenancy(
                root, secrets_roles=secrets_roles)
            if problems:
                rules = [rule for rule, _ in problems]
                raise ValueError(
                    f"restored tenancy database failed preflight: {', '.join(rules)}")
        if interrupt_at == "after_tenancy":
            raise RestoreInterrupted("restore interrupted after tenancy preflight")

        consistency = _verify_post_restore_consistency(root)
        if consistency:
            raise ValueError(
                "restored session/artifact consistency failed: " + "; ".join(consistency))
        if interrupt_at == "after_consistency":
            raise RestoreInterrupted("restore interrupted after consistency checks")
    except Exception:
        # Roll back ALL restored store names, not only those that existed before:
        # a restore may have created a store (e.g. tenancy.db) that did not exist
        # in the live root, and that new copy must be removed on failure too.
        _rollback_stores(_STORE_NAMES, root, rollback)
        journal.unlink(missing_ok=True)
        shutil.rmtree(swapped, ignore_errors=True)
        audit.reset_cache()
        shutil.rmtree(stage, ignore_errors=True)
        raise

    if live_owner(root) is None:
        try:
            (root / ".writer").unlink()
        except OSError:
            pass
    journal.unlink(missing_ok=True)
    shutil.rmtree(swapped, ignore_errors=True)
    shutil.rmtree(stage, ignore_errors=True)
    audit.reset_cache()
    audit.append("backup.encrypted.restored", actor=str(manifest.get("owner") or "operator"),
                 outcome="allowed", fields={"snapshot": snap.name, "key_id": key_id,
                                            "rollback": rollback.name})
    ui.ok(f"encrypted storage restored from {snap} into {root} "
          f"(rollback kept at {rollback})")
    return root


def retention_policy():
    """Operator-visible retention envelope: no automatic user-data deletion."""
    owner = str(getattr(settings, "RETENTION_OWNER", "") or "")
    return {
        "cleanup_enabled": bool(getattr(settings, "RETENTION_CLEANUP_ENABLED", False)),
        "owner": owner,
        "keep": int(getattr(settings, "RETENTION_BACKUP_KEEP", 5)),
        "max_age_days": float(getattr(settings, "RETENTION_BACKUP_MAX_AGE_DAYS", 30.0)),
        "frozen_evidence_path": str(getattr(settings, "FROZEN_EVIDENCE_PATH", "") or ""),
        "scope": "backup-* snapshot directories under DATA_DIR/backups only",
        "never_deletes": ["pre-restore-* rollback snapshots", "sessions",
                          "artifacts", "reports", "frozen evidence"],
        "user_data_deletion": False,
    }


def cleanup_backups(data_root=None, *, owner=None, confirm=False, now=None):
    """Explicit, audited retention cleanup of old backup snapshots only.

    Requires an explicit owner and ``confirm=True``. Rollback snapshots, frozen
    evidence and all live user stores are out of scope. Every deletion is logged to
    the audit ledger before it happens, and a completion event follows.
    """
    policy = retention_policy()
    if not policy["cleanup_enabled"]:
        raise ValueError("retention cleanup is disabled by policy")
    owner_text = str(owner or policy["owner"] or "")
    if not owner_text:
        raise ValueError("retention cleanup requires an explicit owner")
    if not confirm:
        raise ValueError("retention cleanup requires confirm=True")
    root = Path(data_root) if data_root else settings.DATA_DIR
    root = root.resolve()
    _recover_before_operation(root)
    backups = snapshot_dir(root)
    if not backups.is_dir():
        return {"deleted": [], "kept": [], "policy": policy}
    frozen = policy["frozen_evidence_path"]
    frozen_path = Path(frozen).resolve() if frozen else None
    current = float(now if now is not None else time.time())
    max_age = policy["max_age_days"] * 86400.0
    candidates = sorted((p for p in backups.iterdir()
                         if p.is_dir() and p.name.startswith("backup-")),
                        key=lambda p: p.name)
    keep = max(1, policy["keep"])
    delete, kept = [], []
    for index, path in enumerate(candidates):
        if frozen_path:
            try:
                path.resolve().relative_to(frozen_path)
                kept.append(path.name)
                continue
            except ValueError:
                pass
        if (path / ".frozen").exists():
            kept.append(path.name)
            continue
        age = current - path.stat().st_mtime
        reason = "beyond_keep" if index < len(candidates) - keep else (
            "expired" if age > max_age else None)
        if reason:
            delete.append((path, reason, age))
        else:
            kept.append(path.name)
    if delete:
        audit.append("retention.backup.cleanup_intent", actor=owner_text,
                     outcome="allowed", fields={
                         "owner": owner_text,
                         "snapshots": [{"name": p.name, "reason": r, "age_s": round(a, 1)}
                                       for p, r, a in delete]})
    removed = []
    for path, reason, age in delete:
        shutil.rmtree(path, ignore_errors=True)
        if not path.exists():
            removed.append({"name": path.name, "reason": reason})
    if removed:
        audit.append("retention.backup.cleanup_completed", actor=owner_text,
                     outcome="allowed", fields={"owner": owner_text,
                                                "deleted": [r["name"] for r in removed]})
    return {"deleted": removed, "kept": kept, "policy": policy}
