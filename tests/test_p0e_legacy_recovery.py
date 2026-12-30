"""P0-E governed legacy handling and restart/recovery (synthetic fixtures only)."""
import json

import pytest

from aegis.tenancy import migration
from aegis.web import driver
from config import settings


def _write(path, payload):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")


@pytest.fixture
def synthetic_sessions(tmp_path):
    source = tmp_path / "legacy_sessions"
    source.mkdir()
    _write(source / "legacy-no-org.json", {
        "sid": "legacy-no-org", "target": "http://old.example", "state": "done",
        "owner": "old-owner", "data": {}, "events": [], "stop_requested": False,
    })
    _write(source / "current.json", {
        "sid": "current", "target": "http://new.example", "state": "done",
        "owner": "new-owner", "org_id": "org-current", "data": {}, "events": [],
        "execution": {"state": "done", "metadata": {}},
    })
    _write(source / "torn.json", {"sid": "torn"})
    return source


def test_schema_tolerant_reader_accepts_missing_org_and_execution():
    legacy = driver.Session.from_dict({
        "sid": "legacy", "target": "http://old.example", "state": "done",
        "owner": "old-owner", "data": {}, "events": [],
        "stop_requested": True,
    })
    assert legacy.org_id is None
    assert legacy.owner == "old-owner"
    assert legacy.execution.state == "canceled"


def test_dry_run_is_read_only_and_never_auto_assigns(synthetic_sessions, tmp_path):
    before = {p.name: p.read_bytes() for p in synthetic_sessions.glob("*.json")}
    records = migration.scan_synthetic_sessions(synthetic_sessions)
    kinds = {r["sid"]: r["classification"] for r in records if r.get("sid")}
    assert kinds["legacy-no-org"] == "legacy_unknown_org"
    assert kinds["current"] == "current"
    assert kinds["torn"] == "malformed"

    report = migration.build_dry_run_report(records)
    assert report["dry_run"] is True
    assert report["approval_required"] is True
    assert report["counts"]["legacy_unknown_org"] == 1
    assert report["counts"]["malformed"] == 1
    assert report["auto_assignments"] == 0
    assert report["deletions"] == 0
    assert report["proposals"] == []
    assert {p.name: p.read_bytes() for p in synthetic_sessions.glob("*.json")} == before


def test_backup_quarantine_and_approval_gated_copy(synthetic_sessions, tmp_path):
    backup = migration.backup_session_files(
        synthetic_sessions, tmp_path / "backup")
    assert backup["source_modified"] is False
    assert len(backup["files"]) == 3

    records = migration.scan_synthetic_sessions(synthetic_sessions)
    quarantine = migration.quarantine_unmapped(
        records, synthetic_sessions, tmp_path / "quarantine",
        audit_path=tmp_path / "audit.jsonl")
    assert quarantine["source_modified"] is False
    assert sorted(f["file"] for f in quarantine["files"]) == [
        "legacy-no-org.json", "torn.json"]
    assert (tmp_path / "audit.jsonl").exists()

    mapping = {"legacy-no-org": {
        "org_id": "org-verified", "owner": "verified-owner",
        "mapping_source": "synthetic-verified-source"}}
    output = tmp_path / "migrated"
    with pytest.raises(PermissionError):
        migration.apply_verified_migration(
            synthetic_sessions, output, mapping, {"token": "", "scope": str(synthetic_sessions)})
    with pytest.raises(PermissionError):
        migration.apply_verified_migration(
            synthetic_sessions, output, mapping,
            {"token": "t", "scope": str(tmp_path / "other")})

    result = migration.apply_verified_migration(
        synthetic_sessions, output, mapping,
        {"token": "approved-synthetic-token", "scope": str(synthetic_sessions)},
        audit_path=tmp_path / "audit.jsonl")
    assert result["source_modified"] is False
    assert result["deletions"] == 0
    migrated = json.loads((output / "legacy-no-org.json").read_text(encoding="utf-8"))
    assert migrated["org_id"] == "org-verified"
    assert migrated["owner"] == "verified-owner"
    assert migrated["migration"]["mapping_source"] == "synthetic-verified-source"
    assert not (output / "torn.json").exists()
    assert json.loads((synthetic_sessions / "legacy-no-org.json").read_text(
        encoding="utf-8")).get("org_id") is None


def test_restart_restores_org_ownership_from_temp_store(monkeypatch, tmp_path):
    sessions_dir = tmp_path / "sessions"
    sessions_dir.mkdir()
    monkeypatch.setitem(settings.PATHS, "sessions", sessions_dir)

    original = driver.Registry()
    original.sessions = {}
    sid, _ = original.create("http://restart.example", owner="restart-owner",
                             org_id="org-restart")
    original.sessions[sid].data["evidence"] = [{"id": "ev-1"}]
    assert driver.persist(original.sessions[sid]) is True

    restored = driver.Registry()
    session = restored.get(sid)
    assert session is not None
    assert session.org_id == "org-restart"
    assert session.owner == "restart-owner"
    assert session.data["evidence"] == [{"id": "ev-1"}]

    legacy = session.to_dict()
    legacy.pop("org_id")
    legacy_sid, _ = original.create("http://legacy.example", owner="legacy-owner")
    original.sessions[legacy_sid].org_id = None
    assert driver.persist(original.sessions[legacy_sid]) is True
    legacy_payload = json.loads(
        (sessions_dir / f"{legacy_sid}.json").read_text(encoding="utf-8"))
    legacy_payload.pop("org_id", None)
    (sessions_dir / f"{legacy_sid}.json").write_text(
        json.dumps(legacy_payload), encoding="utf-8")
    final = driver.Registry()
    assert final.get(legacy_sid).org_id is None
