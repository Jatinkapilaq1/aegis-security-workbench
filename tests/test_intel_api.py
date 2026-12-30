"""Intelligence HTTP surface: cache-only provenance, ownership and honest states.

Synthetic feed caches, organizations, sessions and findings only. No network call is
made by search/detail/session routes; the refresh test stubs the retrieval functions.
"""
import json
import os
import time

import pytest
from fastapi.testclient import TestClient

from config import settings
from aegis.intel import api as intel_api
from aegis.intel import feeds
from aegis.tenancy import store as tenancy_store
from aegis.web import auth as auth_mod
from aegis.web import driver
from aegis.web import server

KEY_ADMIN_A = "intel-key-admin-a"
KEY_A = "intel-key-a"
KEY_ADMIN_B = "intel-key-admin-b"
ID_ADMIN_A = auth_mod.fingerprint(KEY_ADMIN_A)
ID_A = auth_mod.fingerprint(KEY_A)
ID_ADMIN_B = auth_mod.fingerprint(KEY_ADMIN_B)


def _auth(key):
    return {"Authorization": f"Bearer {key}"}


@pytest.fixture
def feeds_cache(monkeypatch, tmp_path):
    cache = tmp_path / "feeds"
    cache.mkdir(parents=True, exist_ok=True)
    monkeypatch.setitem(settings.PATHS, "feeds_cache", cache)
    (cache / "kev.json").write_text(json.dumps([
        {"id": "CVE-2024-1111", "vendor": "Acme", "product": "Widget",
         "name": "Widget remote code execution", "date": "2024-01-01",
         "source": "CISA-KEV"},
    ]), encoding="utf-8")
    (cache / "nvd_widget_1.0.json").write_text(json.dumps([
        {"id": "CVE-2024-1111", "published": "2024-01-02",
         "description": "Widget RCE", "cvss_score": 9.8, "source": "NVD"},
        {"id": "CVE-2023-2222", "published": "2023-02-02",
         "description": "Widget information disclosure", "cvss_score": 5.3,
         "source": "NVD"},
    ]), encoding="utf-8")
    return cache


@pytest.fixture
def two_orgs(monkeypatch, tmp_path):
    store = tenancy_store.TenancyStore(db_path=tmp_path / "tenancy.db")
    old_store = getattr(tenancy_store, "_STORE", None)
    tenancy_store._STORE = store
    org_a = store.create_organization("Intel Org A", status="active")
    org_b = store.create_organization("Intel Org B", status="active")
    store.create_membership(org_a["org_id"], ID_ADMIN_A, role="admin", status="active")
    store.create_membership(org_a["org_id"], ID_A, role="operator", status="active")
    store.create_membership(org_b["org_id"], ID_ADMIN_B, role="admin", status="active")

    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "API_KEYS", [KEY_ADMIN_A, KEY_A, KEY_ADMIN_B])
    monkeypatch.setattr(settings, "FEATURE_CTI", True)
    try:
        yield store, org_a, org_b
    finally:
        tenancy_store._STORE = old_store


@pytest.fixture
def registry(monkeypatch):
    reg = driver.Registry()
    reg.sessions = {}
    monkeypatch.setattr(server, "REGISTRY", reg)
    monkeypatch.setattr(server._resolver, "_registry", reg)
    monkeypatch.setattr(server._worker, "_registry", reg)
    monkeypatch.setattr(server._router, "registry", reg)
    monkeypatch.setattr(server._router.services, "registry", reg)
    monkeypatch.setattr(driver.Session, "start", lambda self, on_finish=None: None)
    return reg


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(server.target_auth, "validate_target", lambda *a, **k: {
        "allowed": True, "verdict": "allow", "enforced": True, "reason": "",
        "host_normalized": "example.com", "port": 80, "resolved_ips": ["93.184.216.34"],
        "policy_version": "1", "checked_at": "2026-11-17T00:00:00.000Z"})
    with TestClient(server.app) as c:
        yield c


def _session(client, key, target="http://example.com"):
    r = client.post("/api/sessions", headers=_auth(key), json={"target": target})
    assert r.status_code == 200, r.text
    return r.json()["sid"]


def test_intel_search_is_org_scoped_and_cache_only(client, two_orgs, feeds_cache,
                                                   monkeypatch):
    # Search must never fetch: make any retrieval attempt explode.
    monkeypatch.setattr(feeds, "known_exploited_vulnerabilities",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("egress")))
    monkeypatch.setattr(feeds, "nvd_cves_for_product",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("egress")))

    r = client.get("/api/intel/search", headers=_auth(KEY_A))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["source"] == "cache"
    assert body["never_a_finding"] is True
    assert body["state"] == "confirmed-source"
    ids = [i["indicator"] for i in body["indicators"]]
    assert ids == ["CVE-2023-2222", "CVE-2024-1111"]
    kev = next(i for i in body["indicators"] if i["indicator"] == "CVE-2024-1111")
    assert kev["known_exploited"] is True
    assert set(kev["sources"]) == {"CISA-KEV", "NVD"}
    assert 0.0 < kev["confidence"] <= 0.95

    filtered = client.get("/api/intel/search?q=CVE-2024-1111",
                          headers=_auth(KEY_A)).json()
    assert [i["indicator"] for i in filtered["indicators"]] == ["CVE-2024-1111"]
    assert filtered["total"] == 1

    # No credential is rejected by the middleware.
    assert client.get("/api/intel/search").status_code == 401


def test_intel_surface_is_unavailable_when_feature_off(client, two_orgs, feeds_cache,
                                                       monkeypatch):
    monkeypatch.setattr(settings, "FEATURE_CTI", False)
    assert client.get("/api/intel/search", headers=_auth(KEY_A)).status_code == 404
    assert client.post("/api/intel/refresh", headers=_auth(KEY_ADMIN_A),
                       json={}).status_code == 404


def test_stale_cache_is_reported_as_stale(client, two_orgs, feeds_cache):
    old = time.time() - (settings.FEED_CACHE_TTL + 600)
    for name in ("kev.json", "nvd_widget_1.0.json"):
        os.utime(feeds_cache / name, (old, old))
    body = client.get("/api/intel/search", headers=_auth(KEY_A)).json()
    assert body["state"] == "stale"
    assert body["stale"] is True
    assert body["feeds"]["kev"]["stale"] is True


def test_indicator_detail_rejects_foreign_session_and_bad_cve(
        client, two_orgs, registry, feeds_cache):
    sid = _session(client, KEY_A)
    ok = client.get(f"/api/intel/indicators/CVE-2024-1111?sid={sid}",
                    headers=_auth(KEY_A))
    assert ok.status_code == 200, ok.text
    assert ok.json()["found"] is True
    assert ok.json()["indicator"]["indicator"] == "CVE-2024-1111"

    missing = client.get("/api/intel/indicators/CVE-2099-9999",
                         headers=_auth(KEY_A))
    assert missing.status_code == 200
    assert missing.json()["found"] is False
    assert missing.json()["indicator"] is None

    assert client.get("/api/intel/indicators/not-a-cve",
                      headers=_auth(KEY_A)).status_code == 400

    # A session id in the query is still ownership-checked; no existence oracle.
    cross = client.get(f"/api/intel/indicators/CVE-2024-1111?sid={sid}",
                       headers=_auth(KEY_ADMIN_B))
    assert cross.status_code == 404


def test_session_intel_is_owned_and_never_mutates_findings(
        client, two_orgs, registry, feeds_cache):
    sid = _session(client, KEY_A)
    session = registry.get(sid)
    findings = [{"name": "Widget RCE", "evidence": "CVE-2024-1111",
                 "finding_ref": "finding:0"}]
    session.data["findings"] = findings

    r = client.get(f"/api/sessions/{sid}/intel", headers=_auth(KEY_A))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["findings"] == findings
    assert session.data["findings"] == findings
    assert body["never_a_finding"] is True
    assert body["summary"]["correlation_count"] >= 1
    assert any(c["indicator"] == "CVE-2024-1111"
               for c in body["by_finding"]["finding:0"])

    assert client.get(f"/api/sessions/{sid}/intel",
                      headers=_auth(KEY_ADMIN_B)).status_code == 404


def test_refresh_requires_admin_and_reports_honest_result(
        client, two_orgs, feeds_cache, monkeypatch):
    assert client.post("/api/intel/refresh", headers=_auth(KEY_A),
                       json={}).status_code == 403

    calls = {}

    def fake_kev(force=False):
        calls["kev_force"] = force
        feeds._cache_write("kev", [{"id": "CVE-2024-1111", "source": "CISA-KEV"}])
        return [{"id": "CVE-2024-1111", "source": "CISA-KEV"}]

    def fake_nvd(product, version=None, max_results=50, force=False):
        calls["nvd_force"] = force
        feeds._cache_write(f"nvd_{product}_{version or 'any'}",
                           [{"id": "CVE-2024-1111", "source": "NVD"}])
        return [{"id": "CVE-2024-1111", "source": "NVD"}]

    monkeypatch.setattr(feeds, "known_exploited_vulnerabilities", fake_kev)
    monkeypatch.setattr(feeds, "nvd_cves_for_product", fake_nvd)

    r = client.post("/api/intel/refresh", headers=_auth(KEY_ADMIN_A),
                    json={"products": [{"product": "widget", "version": "1.0"}]})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["source"] == "live-fetch"
    assert body["retrieved"] is True
    assert body["kev"]["retrieved"] is True
    assert body["nvd"][0]["retrieved"] is True
    assert calls == {"kev_force": True, "nvd_force": True}
    assert body["never_a_finding"] is True


def test_search_is_empty_and_unavailable_without_cache(client, two_orgs, monkeypatch,
                                                       tmp_path):
    empty = tmp_path / "empty-feeds"
    empty.mkdir()
    monkeypatch.setitem(settings.PATHS, "feeds_cache", empty)
    body = client.get("/api/intel/search", headers=_auth(KEY_A)).json()
    assert body["indicators"] == []
    assert body["state"] == "unavailable"
    assert body["total"] == 0
    assert body["never_a_finding"] is True
