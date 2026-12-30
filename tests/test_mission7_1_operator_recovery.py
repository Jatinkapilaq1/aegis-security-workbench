"""Mission 7.1: standalone restore must use a read-only secrets role loader.

All fixtures are synthetic and isolated under pytest's tmp_path. These tests never
touch the product data directory or the live secrets store.
"""
from __future__ import annotations

import hashlib
import json

from aegis import secrets as secrets_store
from aegis.tenancy import preflight
from aegis.tenancy.store import TenancyStore

KEY = "mission7-1-synthetic-key-0123456789"
FINGERPRINT = hashlib.sha256(KEY.encode("utf-8")).hexdigest()[:16]


def _secrets_file(tmp_path):
    path = tmp_path / "secrets.json"
    path.write_text(json.dumps({
        "api_keys": [KEY],
        "llm_api_key": "synthetic-llm-key",
        "roles": {FINGERPRINT: "admin"},
    }, sort_keys=True) + "\n", encoding="utf-8")
    return path


def test_read_roles_readonly_is_pure_and_emits_no_audit(tmp_path, monkeypatch):
    path = _secrets_file(tmp_path)
    monkeypatch.setattr(secrets_store, "_configured", False)
    monkeypatch.setattr(secrets_store, "_current", None)
    monkeypatch.setattr(secrets_store, "_applied_hash", None)
    emitted = []
    monkeypatch.setattr(secrets_store, "_audit_event",
                        lambda *args, **kwargs: emitted.append((args, kwargs)))

    roles = secrets_store.read_roles_readonly(path)

    assert roles == {FINGERPRINT: "admin"}
    assert emitted == []
    assert secrets_store._configured is False
    assert secrets_store._current is None
    assert secrets_store._applied_hash is None
    assert secrets_store.roles() == {}
    assert KEY not in repr(roles)


def test_read_roles_readonly_without_configured_file_returns_empty(tmp_path, monkeypatch):
    monkeypatch.setattr(secrets_store, "SECRETS_FILE", None, raising=False)
    if hasattr(secrets_store, "settings"):
        monkeypatch.setattr(secrets_store.settings, "SECRETS_FILE", None)
    assert secrets_store.read_roles_readonly() == {}


def test_preflight_uses_explicit_roles_and_fails_closed(tmp_path, monkeypatch):
    data = tmp_path / "data"
    data.mkdir()
    store = TenancyStore(db_path=data / "tenancy.db")
    org = store.create_organization("Mission 7.1 Synthetic Org")
    store.create_membership(org["org_id"], FINGERPRINT, role="admin")
    monkeypatch.setattr(secrets_store, "_configured", False)
    monkeypatch.setattr(secrets_store, "_current", None)

    live_rules = [rule for rule, _ in preflight.validate_tenancy(data)]
    empty_rules = [rule for rule, _ in preflight.validate_tenancy(data, secrets_roles={})]
    explicit = preflight.validate_tenancy(data, secrets_roles={FINGERPRINT: "admin"})

    assert "tenancy_secrets_admin_missing" in live_rules
    assert "tenancy_secrets_admin_missing" in empty_rules
    assert explicit == []


def test_restore_cli_passes_readonly_roles_to_restore(tmp_path, monkeypatch):
    from tools import backup as backup_cli

    path = _secrets_file(tmp_path)
    captured = {}

    def fake_restore(snapshot, data_dir, *, secrets_roles=None):
        captured.update(snapshot=snapshot, data_dir=data_dir,
                        secrets_roles=secrets_roles)
        return data_dir

    monkeypatch.setattr(backup_cli, "restore", fake_restore)
    rc = backup_cli.main([
        "restore", "backup-snapshot", "--data-dir", str(tmp_path / "data"),
        "--secrets-file", str(path),
    ])

    assert rc == 0
    assert captured["snapshot"] == "backup-snapshot"
    assert captured["data_dir"] == str(tmp_path / "data")
    assert captured["secrets_roles"] == {FINGERPRINT: "admin"}
