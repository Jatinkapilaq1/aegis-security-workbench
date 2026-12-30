"""Tenancy deployment preflight and backup/recovery validation.

Every data root, snapshot and secrets snapshot is synthetic/temporary. The product
tenancy DB and accepted evidence are never opened or modified.
"""
import sqlite3

import pytest

from aegis import secrets as secrets_store
from aegis.observability import audit
from aegis.storage import backup as backup_mod
from aegis.tenancy import preflight as tenancy_preflight
from aegis.tenancy import store as tenancy_store
from aegis.tenancy.service import TenancyLifecycle
from aegis.web import auth as auth_mod
from config import settings


KEY = "preflight-synthetic-admin-key-1234567890"
FP = auth_mod.fingerprint(KEY)


def _seed(root, role="admin"):
    root = root if isinstance(root, __import__("pathlib").Path) else root
    store = tenancy_store.TenancyStore(db_path=root / "tenancy.db")
    org = store.create_organization("Preflight Org")
    membership = store.create_membership(org["org_id"], FP, role=role)
    return store, org, membership


def _secrets(monkeypatch, role="admin"):
    monkeypatch.setattr(secrets_store, "_configured", True)
    monkeypatch.setattr(
        secrets_store, "_current",
        secrets_store.Snapshot(api_keys=(KEY,), roles={FP: role}),
    )


def _data_root(tmp_path):
    root = tmp_path / "data"
    for name in ("sessions", "artifacts", "audit"):
        (root / name).mkdir(parents=True)
    return root


def _audit_envelope(monkeypatch, root, secrets_role="admin"):
    """Wire audit settings and append one anchored tenancy audit event."""
    monkeypatch.setattr(settings, "DATA_DIR", root)
    monkeypatch.setattr(settings, "AUDIT_ANCHOR_PATH", "")
    _secrets(monkeypatch, secrets_role)
    audit.reset_cache()
    lifecycle = TenancyLifecycle(root / "tenancy.db", actor=FP)
    lifecycle.check_role_consistency(secrets_store.roles())
    return lifecycle


def test_preflight_clean_root_and_production_enforcement(tmp_path, monkeypatch):
    root = _data_root(tmp_path)
    _seed(root)
    _secrets(monkeypatch)

    assert tenancy_preflight.validate_tenancy(root) == []
    monkeypatch.setattr(settings, "AEGIS_ENV", "production")
    assert tenancy_preflight.validate_and_enforce(root) == []


def test_preflight_rejects_missing_db_bootstrap_and_role_mismatch(tmp_path, monkeypatch):
    missing = tenancy_preflight.validate_tenancy(tmp_path / "empty")
    assert {rule for rule, _ in missing} == {"tenancy_db_missing"}

    root = _data_root(tmp_path)
    _seed(root)
    _secrets(monkeypatch, "viewer")  # tenancy says admin; secrets says viewer
    problems = dict(tenancy_preflight.validate_tenancy(root))
    assert "tenancy_secrets_admin_missing" in problems
    assert "tenancy_role_mismatch" in problems

    monkeypatch.setattr(settings, "AEGIS_ENV", "production")
    with pytest.raises(tenancy_preflight.TenancyPreflightError):
        tenancy_preflight.validate_and_enforce(root)


def test_development_preflight_enforcement_is_noop(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "AEGIS_ENV", "development")
    assert tenancy_preflight.validate_and_enforce(tmp_path / "empty") == []


def test_web_check_tenancy_command_blocks_on_bad_posture(tmp_path, monkeypatch, capsys):
    import web

    root = _data_root(tmp_path)
    monkeypatch.setattr(settings, "DATA_DIR", root)
    _seed(root)
    _secrets(monkeypatch)

    assert web.tenancy_check() == 0
    assert "consistent" in capsys.readouterr().out

    _secrets(monkeypatch, "viewer")
    assert web.tenancy_check() == 1
    out = capsys.readouterr().out
    assert "tenancy_role_mismatch" in out
    assert KEY not in out


def test_backup_restore_includes_tenancy_db_and_keeps_anchor_external(
        tmp_path, monkeypatch):
    root = _data_root(tmp_path)
    _seed(root)
    lifecycle = _audit_envelope(monkeypatch, root)

    snap = backup_mod.backup(root)
    assert (snap / "tenancy.db").is_file()
    assert not (snap / "audit_anchor.json").exists()
    original_db = (root / "tenancy.db").read_bytes()

    (root / "tenancy.db").unlink()
    backup_mod.restore(snap, root)

    assert (root / "tenancy.db").read_bytes() == original_db
    assert tenancy_preflight.validate_tenancy(root) == []
    status = audit.verify_against_anchor(
        lifecycle.audit_ledger, anchor=lifecycle._anchor_path())
    assert status["ok"] is True


def test_restore_rejects_inconsistent_tenancy_snapshot_and_rolls_back(
        tmp_path, monkeypatch):
    root = _data_root(tmp_path)
    _seed(root)
    _audit_envelope(monkeypatch, root)

    snap = backup_mod.backup(root)
    membership_id = tenancy_store.TenancyStore(
        db_path=root / "tenancy.db").list_memberships()[0]["membership_id"]
    original_db = (root / "tenancy.db").read_bytes()

    # Tamper only the snapshot: the tenancy role no longer matches the current
    # secrets file, so restore must refuse and put the live DB back.
    conn = sqlite3.connect(str(snap / "tenancy.db"))
    try:
        conn.execute("UPDATE memberships SET role='viewer' WHERE membership_id=?",
                     (membership_id,))
        conn.commit()
    finally:
        conn.close()

    with pytest.raises(ValueError, match="tenancy database failed preflight"):
        backup_mod.restore(snap, root)

    assert (root / "tenancy.db").read_bytes() == original_db
    assert tenancy_preflight.validate_tenancy(root) == []


def test_old_snapshot_without_tenancy_db_still_restores(tmp_path, monkeypatch):
    root = _data_root(tmp_path)
    snap = tmp_path / "legacy-snapshot"
    (snap / "sessions").mkdir(parents=True)
    (snap / "artifacts").mkdir(parents=True)
    monkeypatch.setattr(settings, "DATA_DIR", root)
    monkeypatch.setattr(settings, "AUDIT_ANCHOR_PATH", "")

    backup_mod.restore(snap, root)
    assert (root / "sessions").is_dir()
    assert not (root / "tenancy.db").exists()
