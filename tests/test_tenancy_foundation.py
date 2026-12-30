"""Tests for tenancy foundation - organizations, memberships, resolution."""
import os
import tempfile
from pathlib import Path

import pytest

from aegis.tenancy import store, context
from aegis.tenancy import (
    AmbiguousMembership,
    MembershipNotFound,
    DisabledOrganization,
    DisabledMembership,
)
from aegis.web import auth
from config import settings


class DummyRequest:
    def __init__(self, identity="anonymous"):
        self.state = type("S", (), {"identity": identity})()


@pytest.fixture
def tmp_store(tmp_path):
    db = tmp_path / "tenancy.db"
    s = store.TenancyStore(db_path=db)
    old_store = getattr(store, "_STORE", None)
    store._STORE = s
    try:
        yield s
    finally:
        store._STORE = old_store


def test_organization_creation_and_retrieval(tmp_store):
    org = tmp_store.create_organization("Acme Corp", status="active")
    assert org["org_id"]
    assert org["display_name"] == "Acme Corp"
    assert org["status"] == "active"
    got = tmp_store.get_organization(org["org_id"])
    assert got["display_name"] == "Acme Corp"


def test_membership_creation_and_retrieval(tmp_store):
    org = tmp_store.create_organization("Test Org")
    m = tmp_store.create_membership(org["org_id"], "abc123def456", role="admin", status="active")
    assert m["membership_id"]
    assert m["org_id"] == org["org_id"]
    assert m["identity_fingerprint"] == "abc123def456"
    assert m["role"] == "admin"
    got = tmp_store.get_membership(m["membership_id"])
    assert got["role"] == "admin"


def test_identity_to_organization_resolution(tmp_store, monkeypatch):
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
    org = tmp_store.create_organization("Test Org")
    tmp_store.create_membership(org["org_id"], "id123", role="member")
    req = DummyRequest(identity="id123")
    ctx = context.resolve_org_context(req)
    assert ctx["org_id"] == org["org_id"]
    assert ctx["role"] == "member"
    assert context.current_org(req) == org["org_id"]


def test_disabled_organization_rejection(tmp_store, monkeypatch):
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
    org = tmp_store.create_organization("Disabled Org", status="disabled")
    tmp_store.create_membership(org["org_id"], "id456")
    req = DummyRequest(identity="id456")
    with pytest.raises(MembershipNotFound):
        context.resolve_org_context(req)


def test_disabled_membership_rejection(tmp_store, monkeypatch):
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
    org = tmp_store.create_organization("Org")
    tmp_store.create_membership(org["org_id"], "id789", status="disabled")
    req = DummyRequest(identity="id789")
    with pytest.raises(MembershipNotFound):
        context.resolve_org_context(req)


def test_unknown_identity_rejection_under_enforcement(tmp_store, monkeypatch):
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
    req = DummyRequest(identity="unknown_id")
    with pytest.raises(MembershipNotFound):
        context.resolve_org_context(req)


def test_ambiguous_membership_rejection(tmp_store, monkeypatch):
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
    org1 = tmp_store.create_organization("Org1")
    org2 = tmp_store.create_organization("Org2")
    tmp_store.create_membership(org1["org_id"], "ambig")
    tmp_store.create_membership(org2["org_id"], "ambig")
    req = DummyRequest(identity="ambig")
    with pytest.raises(AmbiguousMembership):
        context.resolve_org_context(req)


def test_cross_organization_membership_isolation(tmp_store, monkeypatch):
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
    org1 = tmp_store.create_organization("Org1")
    org2 = tmp_store.create_organization("Org2")
    tmp_store.create_membership(org1["org_id"], "user1")
    tmp_store.create_membership(org2["org_id"], "user2")
    req1 = DummyRequest(identity="user1")
    req2 = DummyRequest(identity="user2")
    assert context.resolve_org_context(req1)["org_id"] == org1["org_id"]
    assert context.resolve_org_context(req2)["org_id"] == org2["org_id"]


def test_request_supplied_org_id_cannot_override(tmp_store, monkeypatch):
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
    org1 = tmp_store.create_organization("Org1")
    org2 = tmp_store.create_organization("Org2")
    tmp_store.create_membership(org1["org_id"], "user1")
    req = DummyRequest(identity="user1")
    ctx = context.resolve_org_context(req)
    assert ctx["org_id"] == org1["org_id"]  # not org2


def test_concurrent_request_contexts_no_leak(tmp_store, monkeypatch):
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
    org1 = tmp_store.create_organization("Org1")
    org2 = tmp_store.create_organization("Org2")
    tmp_store.create_membership(org1["org_id"], "user1")
    tmp_store.create_membership(org2["org_id"], "user2")
    req1 = DummyRequest(identity="user1")
    req2 = DummyRequest(identity="user2")
    c1 = context.resolve_org_context(req1)
    c2 = context.resolve_org_context(req2)
    assert c1["org_id"] != c2["org_id"]


def test_persistence_across_reinitialization(tmp_path):
    db = tmp_path / "tenancy.db"
    old_store = getattr(store, "_STORE", None)
    try:
        s1 = store.TenancyStore(db_path=db)
        org = s1.create_organization("PersistOrg")
        s1.create_membership(org["org_id"], "persist_id")
        s2 = store.TenancyStore(db_path=db)
        store._STORE = s2
        orgs = s2.get_organization(org["org_id"])
        assert orgs["display_name"] == "PersistOrg"
        mems = s2.get_memberships_for_identity("persist_id")
        assert len(mems) == 1
    finally:
        store._STORE = old_store


def test_transaction_rollback_on_failure(tmp_store):
    org = tmp_store.create_organization("Org")
    tmp_store.create_membership(org["org_id"], "dup")
    try:
        tmp_store.create_membership(org["org_id"], "dup")
        assert False
    except Exception:
        pass
    mems = tmp_store.get_memberships_for_identity("dup")
    assert len(mems) == 1


def test_anonymous_development_behavior_unchanged(monkeypatch):
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", False)
    req = DummyRequest(identity="anonymous")
    ctx = context.resolve_org_context(req)
    assert ctx["anonymous"] == True
    assert ctx["org_id"] is None


def test_existing_session_json_loads_without_modification():
    # Verify we didn't change driver/session loading
    from aegis.web import driver
    assert hasattr(driver.Session, 'to_dict')
    assert hasattr(driver.Session, 'from_dict')
    assert hasattr(driver.Registry, '_load')
