"""Operator tenancy provisioning CLI (tools/tenancy_admin.py).

All tests use an isolated temporary database. The real product database is never
opened: the CLI's ``--db`` is always an explicit ``tmp_path`` here.
"""
import json

import pytest

from aegis.tenancy.store import TenancyStore
from aegis.web import auth as auth_mod
from tools import tenancy_admin


KEY = "synthetic-operator-key-for-cli-tests"


@pytest.fixture
def db(tmp_path):
    return tmp_path / "tenancy.db"


def _run(monkeypatch, db, *argv):
    monkeypatch.setenv("AEGIS_TEST_KEY", KEY)
    return tenancy_admin.main(["--db", str(db), *argv])


def test_fingerprint_command_matches_auth_fingerprint(monkeypatch, db, capsys):
    code = _run(monkeypatch, db, "fingerprint", "--key-env", "AEGIS_TEST_KEY")
    assert code == 0
    assert capsys.readouterr().out.strip() == auth_mod.fingerprint(KEY)


def test_org_create_and_member_add_round_trip(monkeypatch, db, capsys):
    assert _run(monkeypatch, db, "org-create", "--name", "Acme Security") == 0
    org = json.loads(capsys.readouterr().out)
    assert org["display_name"] == "Acme Security"

    assert _run(monkeypatch, db, "member-add", "--org-id", org["org_id"],
                "--key-env", "AEGIS_TEST_KEY", "--role", "admin") == 0
    out = capsys.readouterr().out
    membership = json.loads(out)
    assert membership["role"] == "admin"
    assert membership["identity_fingerprint"] == auth_mod.fingerprint(KEY)
    assert KEY not in out

    store = TenancyStore(db_path=db)
    members = store.get_memberships_for_identity(auth_mod.fingerprint(KEY))
    assert len(members) == 1
    assert members[0]["org_id"] == org["org_id"]
    assert members[0]["role"] == "admin"
    assert members[0]["org_status"] == "active"


def test_second_active_membership_is_refused(monkeypatch, db, capsys):
    assert _run(monkeypatch, db, "org-create", "--name", "Org A") == 0
    org_a = json.loads(capsys.readouterr().out)
    assert _run(monkeypatch, db, "org-create", "--name", "Org B") == 0
    org_b = json.loads(capsys.readouterr().out)

    assert _run(monkeypatch, db, "member-add", "--org-id", org_a["org_id"],
                "--key-env", "AEGIS_TEST_KEY", "--role", "admin") == 0
    capsys.readouterr()

    with pytest.raises(SystemExit) as exc:
        _run(monkeypatch, db, "member-add", "--org-id", org_b["org_id"],
             "--key-env", "AEGIS_TEST_KEY", "--role", "admin")
    assert "already has an active membership" in str(exc.value)


def test_show_never_prints_the_api_key(monkeypatch, db, capsys):
    assert _run(monkeypatch, db, "org-create", "--name", "Org A") == 0
    org = json.loads(capsys.readouterr().out)
    assert _run(monkeypatch, db, "member-add", "--org-id", org["org_id"],
                "--key-env", "AEGIS_TEST_KEY", "--role", "operator") == 0
    capsys.readouterr()

    assert _run(monkeypatch, db, "show") == 0
    out = capsys.readouterr().out
    assert auth_mod.fingerprint(KEY) in out
    assert KEY not in out
    assert "operator" in out


def test_disable_membership_and_org(monkeypatch, db, capsys):
    assert _run(monkeypatch, db, "org-create", "--name", "Org A") == 0
    org = json.loads(capsys.readouterr().out)
    assert _run(monkeypatch, db, "member-add", "--org-id", org["org_id"],
                "--key-env", "AEGIS_TEST_KEY", "--role", "admin") == 0
    membership = json.loads(capsys.readouterr().out)

    assert _run(monkeypatch, db, "member-disable",
                "--membership-id", membership["membership_id"]) == 0
    store = TenancyStore(db_path=db)
    assert store.get_membership(membership["membership_id"])["status"] == "disabled"

    assert _run(monkeypatch, db, "org-disable", "--org-id", org["org_id"]) == 0
    assert store.get_organization(org["org_id"])["status"] == "disabled"


def test_unknown_membership_is_an_error(monkeypatch, db):
    with pytest.raises(SystemExit) as exc:
        _run(monkeypatch, db, "member-disable", "--membership-id", "missing")
    assert "not found" in str(exc.value)
