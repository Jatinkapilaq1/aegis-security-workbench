"""Focused regression tests for canonical tenancy roles and audited lifecycle.

All stores, ledgers and anchors are under pytest ``tmp_path``. The product
tenancy DB is never opened.
"""
import json

import pytest

from aegis.tenancy import roles as role_mod
from aegis.tenancy.service import TenancyLifecycle
from aegis.tenancy.store import TenancyStore
from tools import tenancy_admin


FP_A = "a" * 16
FP_B = "b" * 16


def _write_secrets(path, mapping):
    payload = {
        "api_keys": ["synthetic-key-not-a-real-credential"],
        "roles": mapping,
    }
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def test_role_vocabulary_accepts_legacy_member_and_rejects_unknown():
    assert role_mod.canonical_role("member") == "viewer"
    assert role_mod.canonical_role(" Admin ") == "admin"
    assert role_mod.validate_role("member") == "member"
    assert role_mod.is_valid_role("operator")
    with pytest.raises(ValueError):
        role_mod.validate_role("superuser")


def test_store_lifecycle_methods(tmp_path):
    store = TenancyStore(db_path=tmp_path / "tenancy.db")
    org = store.create_organization("Lab")
    member = store.create_membership(org["org_id"], FP_A, role="viewer")

    assert store.list_organizations()[0]["org_id"] == org["org_id"]
    assert store.list_memberships(org_id=org["org_id"])[0]["membership_id"] == member["membership_id"]

    changed = store.update_membership_role(member["membership_id"], "operator")
    assert changed["role"] == "operator"

    disabled = store.disable_membership(member["membership_id"])
    assert disabled["status"] == "disabled"
    assert store.active_memberships() == []

    disabled_org = store.disable_organization(org["org_id"])
    assert disabled_org["status"] == "disabled"
    assert store.list_organizations("disabled")[0]["org_id"] == org["org_id"]

    with pytest.raises(ValueError, match="not found"):
        store.disable_membership("missing")


def test_role_consistency_detects_mismatch_and_legacy_alias(tmp_path):
    store = TenancyStore(db_path=tmp_path / "tenancy.db")
    org = store.create_organization("Lab")
    store.create_membership(org["org_id"], FP_A, role="admin")
    store.create_membership(org["org_id"], FP_B, role="member")

    clean = role_mod.check_role_consistency(
        store.active_memberships(), {FP_A: "admin", FP_B: "viewer"})
    assert clean == []

    problems = role_mod.check_role_consistency(
        store.active_memberships(), {FP_A: "viewer", FP_B: "admin"})
    assert {p["reason"] for p in problems} == {"role_mismatch"}

    missing = role_mod.check_role_consistency(store.active_memberships(), {})
    assert {p["reason"] for p in missing} == {"missing_secrets_role"}


def test_lifecycle_writes_anchored_audit_events(tmp_path):
    from aegis.observability import audit

    svc = TenancyLifecycle(tmp_path / "tenancy.db", actor="test-actor")
    org = svc.create_organization("Audited Org")
    member = svc.create_membership(org["org_id"], FP_A, role="operator")
    svc.disable_membership(member["membership_id"])

    events = [entry["event"] for entry in svc.audit_events()]
    assert events == [
        "tenancy.org_create",
        "tenancy.member_add",
        "tenancy.member_disable",
    ]
    assert audit.verify_chain(path=svc.audit_ledger) is True
    status = audit.verify_against_anchor(
        svc.audit_ledger, anchor=svc._anchor_path())
    assert status["ok"] is True


def test_cli_role_check_and_member_role(tmp_path, capsys):
    db = tmp_path / "tenancy.db"
    secrets_file = _write_secrets(tmp_path / "secrets.json", {FP_A: "admin"})

    assert tenancy_admin.main(["--db", str(db), "org-create", "--name", "CLI Org"]) == 0
    org = json.loads(capsys.readouterr().out)

    assert tenancy_admin.main([
        "--db", str(db), "member-add", "--org-id", org["org_id"],
        "--fingerprint", FP_A, "--role", "admin",
    ]) == 0
    membership = json.loads(capsys.readouterr().out)

    # Consistent secrets file passes; no raw key is echoed.
    assert tenancy_admin.main([
        "--db", str(db), "role-check", "--secrets-file", str(secrets_file),
    ]) == 0
    out = capsys.readouterr().out
    assert json.loads(out)["ok"] is True
    assert "synthetic-key-not-a-real-credential" not in out

    # Downgrade the tenancy role: the check must now fail closed.
    assert tenancy_admin.main([
        "--db", str(db), "member-role",
        "--membership-id", membership["membership_id"], "--role", "viewer",
    ]) == 0
    capsys.readouterr()

    assert tenancy_admin.main([
        "--db", str(db), "role-check", "--secrets-file", str(secrets_file),
    ]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["ok"] is False
    assert report["problems"][0]["reason"] == "role_mismatch"
