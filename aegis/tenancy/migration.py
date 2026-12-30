"""Governed legacy tenancy migration tooling (P0-E).

This module is deliberately non-destructive. It operates only on caller-supplied
synthetic/copied paths, never on ``J:\\AEGIS\\data\\tenancy.db`` or the live product
stores. It provides schema-tolerant inspection, a dry-run report, backup, quarantine
and an approval-gated *copy* of verified mappings. It never deletes or overwrites an
original record and never auto-assowns legacy ownership.
"""
import hashlib
import json
import shutil
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from aegis.web.auth import normalize_org_id

MIGRATION_SCHEMA_VERSION = 1
APPROVAL_REQUIRED = True


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def inspect_session_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Classify one session payload without modifying or enriching it."""
    if not isinstance(payload, dict) or not payload.get("sid") or not payload.get("target"):
        return {"classification": "malformed", "readable": False,
                "sid": payload.get("sid") if isinstance(payload, dict) else None}
    org_id = normalize_org_id(payload.get("org_id"))
    owner = str(payload.get("owner") or "").strip()
    classification = "current"
    if not org_id:
        classification = "legacy_unknown_org"
    elif not owner or owner == "anonymous":
        classification = "legacy_unowned"
    return {
        "sid": payload["sid"],
        "target": payload["target"],
        "org_id": org_id,
        "owner": owner or None,
        "classification": classification,
        "readable": True,
        "schema_features": {
            "has_owner": "owner" in payload,
            "has_org_id": "org_id" in payload,
            "has_execution": "execution" in payload,
            "legacy_stop_requested": "stop_requested" in payload and "execution" not in payload,
        },
    }


def scan_synthetic_sessions(source_dir: Path) -> List[Dict[str, Any]]:
    """Read session JSON files from an explicitly supplied directory only."""
    source = Path(source_dir)
    if not source.is_dir():
        raise ValueError("source_dir must be an existing directory")
    records = []
    for path in sorted(source.glob("*.json")):
        record: Dict[str, Any] = {"file": path.name, "sha256": _sha256_file(path)}
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            record.update(inspect_session_payload(payload))
        except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            record.update({"classification": "unreadable", "readable": False,
                           "error": type(exc).__name__})
        records.append(record)
    return records


def build_dry_run_report(records: Iterable[Dict[str, Any]],
                         verified_mapping: Optional[Dict[str, Dict[str, str]]] = None
                         ) -> Dict[str, Any]:
    """Build a deterministic report. No records are changed by a dry run."""
    records = list(records)
    mapping = verified_mapping or {}
    counts: Dict[str, int] = {}
    proposals = []
    unmapped = []
    for record in records:
        kind = record.get("classification", "unknown")
        counts[kind] = counts.get(kind, 0) + 1
        if kind in ("legacy_unknown_org", "legacy_unowned"):
            sid = record.get("sid")
            verified = mapping.get(sid) if sid else None
            if verified and verified.get("org_id") and verified.get("owner"):
                proposals.append({
                    "sid": sid,
                    "from": {"org_id": record.get("org_id"), "owner": record.get("owner")},
                    "to": {"org_id": normalize_org_id(verified["org_id"]),
                           "owner": verified["owner"]},
                    "source": verified.get("mapping_source"),
                })
            else:
                unmapped.append({"sid": sid, "file": record.get("file"),
                                 "reason": "no verified mapping"})
    return {
        "schema_version": MIGRATION_SCHEMA_VERSION,
        "dry_run": True,
        "approval_required": APPROVAL_REQUIRED,
        "counts": counts,
        "proposals": proposals,
        "quarantine_candidates": unmapped,
        "destructive_actions": 0,
        "deletions": 0,
        "auto_assignments": 0,
        "generated_at": round(time.time(), 3),
    }


def backup_session_files(source_dir: Path, backup_dir: Path) -> Dict[str, Any]:
    """Copy source files to a backup directory without changing the source."""
    source, backup = Path(source_dir), Path(backup_dir)
    backup.mkdir(parents=True, exist_ok=False)
    copied = []
    for path in sorted(source.glob("*.json")):
        destination = backup / path.name
        shutil.copy2(path, destination)
        copied.append({"file": path.name, "sha256": _sha256_file(destination)})
    return {"backup_dir": str(backup), "files": copied, "source_modified": False}


def _append_audit(audit_path: Optional[Path], event: str, detail: Dict[str, Any]) -> None:
    if audit_path is None:
        return
    path = Path(audit_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps({"ts": round(time.time(), 3), "event": event,
                                 "detail": detail}, ensure_ascii=False) + "\n")


def apply_verified_migration(source_dir: Path, output_dir: Path,
                             verified_mapping: Dict[str, Dict[str, str]],
                             approval: Dict[str, Any],
                             audit_path: Optional[Path] = None) -> Dict[str, Any]:
    """Write mapped copies only after explicit approval.

    ``approval`` must contain a non-empty ``token`` and ``scope`` matching this source.
    The original files are never changed, renamed or deleted. Unmapped legacy records
    are not written to the output directory; use ``quarantine_unmapped`` for those.
    """
    if not APPROVAL_REQUIRED:
        raise RuntimeError("approval gate is disabled")
    if not isinstance(approval, dict) or not str(approval.get("token") or "").strip():
        raise PermissionError("explicit migration approval token required")
    if approval.get("scope") != str(source_dir):
        raise PermissionError("approval scope does not match source directory")
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)
    source = Path(source_dir)
    written = []
    for sid, mapping in (verified_mapping or {}).items():
        org_id = normalize_org_id(mapping.get("org_id"))
        owner = str(mapping.get("owner") or "").strip()
        if not org_id or not owner or owner == "anonymous":
            raise ValueError(f"verified mapping for {sid} is incomplete")
        source_path = source / f"{sid}.json"
        if not source_path.is_file():
            raise FileNotFoundError(f"source record missing for {sid}")
        payload = json.loads(source_path.read_text(encoding="utf-8"))
        if payload.get("sid") != sid:
            raise ValueError(f"record id mismatch for {sid}")
        payload["org_id"] = org_id
        payload["owner"] = owner
        payload["migration"] = {
            "schema_version": MIGRATION_SCHEMA_VERSION,
            "approval_token_hash": hashlib.sha256(
                str(approval["token"]).encode("utf-8")).hexdigest()[:16],
            "mapping_source": mapping.get("mapping_source"),
            "migrated_at": round(time.time(), 3),
        }
        destination = output / source_path.name
        destination.write_text(json.dumps(payload, ensure_ascii=False, indent=2),
                               encoding="utf-8")
        written.append({"sid": sid, "output": destination.name})
    result = {"migrated": written, "source_modified": False, "deletions": 0,
              "approval_token_hash": hashlib.sha256(
                  str(approval["token"]).encode("utf-8")).hexdigest()[:16]}
    _append_audit(audit_path, "tenancy.migration.applied", result)
    return result


def quarantine_unmapped(records: Iterable[Dict[str, Any]], source_dir: Path,
                        quarantine_dir: Path,
                        audit_path: Optional[Path] = None) -> Dict[str, Any]:
    """Copy unmapped records into quarantine; never delete or rename the originals."""
    source, quarantine = Path(source_dir), Path(quarantine_dir)
    quarantine.mkdir(parents=True, exist_ok=True)
    files = []
    for record in records:
        if record.get("classification") not in ("legacy_unknown_org", "legacy_unowned",
                                                 "unreadable", "malformed"):
            continue
        name = record.get("file")
        if not name:
            continue
        source_path = source / name
        if not source_path.is_file():
            continue
        destination = quarantine / name
        shutil.copy2(source_path, destination)
        files.append({"file": name, "sha256": _sha256_file(destination)})
    result = {"quarantine_dir": str(quarantine), "files": files,
              "source_modified": False, "deletions": 0}
    _append_audit(audit_path, "tenancy.migration.quarantined", result)
    return result
