"""P0-C linked-resource isolation.

Covers direct, indirect, stream, download, context/routing and background paths with
two synthetic organizations. Uses isolated temp tenancy/product stores; never touches
the runtime tenancy database.
"""
import pytest
from fastapi.testclient import TestClient

from config import settings
from aegis.tenancy import store as tenancy_store
from aegis.web import auth as auth_mod
from aegis.web import driver
from aegis.web import server

KEY_A = "p0c-key-a"
KEY_B = "p0c-key-b"
ID_A = auth_mod.fingerprint(KEY_A)
ID_B = auth_mod.fingerprint(KEY_B)


def _auth(key):
    return {"Authorization": f"Bearer {key}"}


@pytest.fixture
def two_orgs(monkeypatch, tmp_path):
    store = tenancy_store.TenancyStore(db_path=tmp_path / "tenancy.db")
    old_store = getattr(tenancy_store, "_STORE", None)
    tenancy_store._STORE = store
    org_a = store.create_organization("P0C Org A", status="active")
    org_b = store.create_organization("P0C Org B", status="active")
    store.create_membership(org_a["org_id"], ID_A, role="operator", status="active")
    store.create_membership(org_b["org_id"], ID_B, role="operator", status="active")

    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "API_KEYS", [KEY_A, KEY_B])
    for flag in ("FEATURE_INVESTIGATE", "FEATURE_PROOF", "FEATURE_VISUAL",
                 "FEATURE_CASES", "FEATURE_ENGAGEMENT", "FEATURE_REPORT_COMPOSITION",
                 "FEATURE_REPORT_RENDERER", "FEATURE_PLAN", "FEATURE_AGENTS",
                 "FEATURE_SSE", "E2E_CONTROL"):
        monkeypatch.setattr(settings, flag, True)
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    monkeypatch.setitem(settings.PATHS, "reports", reports_dir)

    try:
        yield org_a, org_b, reports_dir
    finally:
        tenancy_store._STORE = old_store


@pytest.fixture
def registry(monkeypatch):
    reg = driver.Registry()
    reg.sessions = {}
    monkeypatch.setattr(server, "REGISTRY", reg)
    # The module-level router/worker/resolver captured the original registry at import.
    # Keep every component on the same isolated registry under test.
    monkeypatch.setattr(server._resolver, "_registry", reg)
    monkeypatch.setattr(server._worker, "_registry", reg)
    monkeypatch.setattr(server._router, "registry", reg)
    monkeypatch.setattr(server._router.services, "registry", reg)
    monkeypatch.setattr(driver.Session, "start", lambda self, on_finish=None: None)
    return reg


@pytest.fixture
def client():
    with TestClient(server.app) as c:
        yield c


def _session(sid, owner, org_id, target, report=None):
    s = driver.Session(sid, target, restored=True, owner=owner, org_id=org_id)
    s.state = "done"
    s.report = report
    s.data = {"findings": [], "risk": {}, "report": {"path": report} if report else None}
    return s


@pytest.fixture
def sessions(registry, two_orgs):
    org_a, org_b, reports_dir = two_orgs
    report_a = reports_dir / "AEGIS_audit_p0c_a.pdf"
    report_b = reports_dir / "AEGIS_audit_p0c_b.pdf"
    report_a.write_bytes(b"org a report")
    report_b.write_bytes(b"org b report")
    a = _session("p0c-a", ID_A, org_a["org_id"], "http://shared.example/", str(report_a))
    b = _session("p0c-b", ID_B, org_b["org_id"], "http://shared.example/", str(report_b))
    a.data["plan"] = {"plan_id": "plan-a", "steps": []}
    b.data["plan"] = {"plan_id": "plan-b", "steps": []}
    registry.sessions = {"p0c-a": a, "p0c-b": b}
    return a, b, report_a, report_b


class _FakeArtifacts:
    PAYLOAD = {"engine": "completed", "results": [
        {"template_id": "t1", "outcome": "verified", "evidence": "synthetic"}]}

    def __init__(self, sid_a, sid_b, path):
        from aegis.artifacts import content_hash
        digest = content_hash(self.PAYLOAD)
        self.records = {
            "art-a": {"id": "art-a", "sid": sid_a, "type": "verification_certificate",
                      "status": "ready", "references": [], "content_hash": digest},
            "art-b": {"id": "art-b", "sid": sid_b, "type": "verification_certificate",
                      "status": "ready", "references": [], "content_hash": digest},
        }
        self.path = path

    def manifests(self, sids=None):
        recs = list(self.records.values())
        if sids is not None:
            recs = [r for r in recs if r["sid"] in set(sids)]
        return [dict(r) for r in recs]

    def get(self, aid):
        rec = self.records.get(aid)
        return dict(rec) if rec else None

    def serve_path(self, aid):
        return self.path if aid in self.records else None

    def payload_integrity(self, aid):
        # Mirror aegis.artifacts.ArtifactRegistry.payload_integrity, including the
        # real canonical hash. A missing or altered payload must stay rejected.
        from aegis.artifacts import content_hash
        rec = self.records.get(aid)
        if not rec or not rec.get("content_hash"):
            return "unrecorded"
        payload = self.load_payload(aid)
        if payload is None:
            return "unavailable"
        return "ok" if content_hash(payload) == rec["content_hash"] else "invalid"

    def resolve_ref(self, sid, ref):
        if ref.startswith("artifact:"):
            return self.get(ref.split(":", 1)[1])
        return None

    def load_payload(self, aid):
        return dict(self.PAYLOAD) if aid in self.records else None


def test_direct_linked_routes_deny_cross_org(client, sessions, monkeypatch, tmp_path):
    a, b, _, _ = sessions
    sid = b.sid
    requests = [
        ("GET", f"/api/sessions/{sid}/events", None),
        ("GET", f"/api/sessions/{sid}/events/stream", None),
        ("POST", f"/api/sessions/{sid}/answer", {"answer": "yes"}),
        ("POST", "/stop", {"session_id": sid}),
        ("POST", "/turn", {"session_id": sid, "message": "hello"}),
        ("POST", f"/api/sessions/{sid}/packs/assessment",
         {"pack_id": "p", "pack_name": "p", "member_capability_ids": []}),
        ("GET", f"/api/sessions/{sid}/plan", None),
        ("GET", "/api/plans/plan-b", None),
        ("POST", "/api/plans/plan-b/decision", {"decision": "approve"}),
        ("POST", "/api/plans/plan-b/steps/0/decision", {"decision": "approve"}),
        ("POST", "/api/plans/plan-b/restart", None),
        ("GET", f"/api/sessions/{sid}/evidence", None),
        ("GET", f"/api/sessions/{sid}/graph", None),
        ("POST", f"/api/sessions/{sid}/graph/rederive", None),
        ("GET", f"/api/sessions/{sid}/investigations", None),
        ("GET", f"/api/sessions/{sid}/proof", None),
        ("GET", "/api/sessions/p0c-b/proof/proof-b", None),
        ("GET", f"/api/sessions/{sid}/visuals", None),
        ("GET", f"/api/sessions/{sid}/visuals/visual-b", None),
        ("GET", f"/api/sessions/{sid}/visuals/visual-b/image", None),
        ("GET", f"/api/sessions/{sid}/cases", None),
        ("GET", f"/api/sessions/{sid}/cases/case-b", None),
        ("GET", f"/api/sessions/{sid}/engagement", None),
        ("GET", f"/api/sessions/{sid}/report-composition", None),
        ("GET", f"/api/sessions/{sid}/report.pdf", None),
        ("POST", f"/api/sessions/{sid}/report", None),
        ("POST", f"/api/sessions/{sid}/chat", {"message": "hello"}),
        ("POST", f"/api/sessions/{sid}/_debug_emit", {"kind": "findings", "payload": []}),
    ]
    for method, path, body in requests:
        response = client.request(method, path, headers=_auth(KEY_A), json=body)
        assert response.status_code == 404, (method, path, response.status_code, response.text)
        assert response.json() == {"detail": "Session not found"} or \
            response.json().get("detail") in ("Plan not found", "Report not found")

    # Owner+org path remains reachable for representative routes.
    assert client.get(f"/api/sessions/{a.sid}/events", headers=_auth(KEY_A)).status_code == 200
    assert client.get(f"/api/sessions/{a.sid}/evidence", headers=_auth(KEY_A)).status_code == 200


def test_artifact_indirect_refs_are_org_scoped(client, sessions, monkeypatch, tmp_path):
    a, b, _, _ = sessions
    payload = tmp_path / "artifact.json"
    payload.write_text("{}", encoding="utf-8")
    fake = _FakeArtifacts(a.sid, b.sid, payload)
    monkeypatch.setattr(server, "artifact_registry", fake)

    assert [r["id"] for r in client.get("/api/artifacts",
                                        headers=_auth(KEY_A)).json()] == ["art-a"]
    scoped = client.get(f"/api/artifacts?sid={b.sid}", headers=_auth(KEY_A))
    assert scoped.status_code == 404
    assert client.get("/api/artifacts/art-b", headers=_auth(KEY_A)).status_code == 404
    assert client.get("/api/artifacts/art-a", headers=_auth(KEY_A)).status_code == 200

    # A raw artifact id in case data is not authorization to read another org's payload.
    from aegis.intel import casefile as casefile_mod
    monkeypatch.setattr(casefile_mod, "artifact_registry", fake)
    assert casefile_mod._load_cert(a, "artifact:art-b") is None
    assert casefile_mod._load_cert(a, "art-b") is None
    assert casefile_mod._load_cert(a, "artifact:art-a") is not None


def test_reports_and_downloads_are_org_scoped(client, sessions):
    _, _, report_a, report_b = sessions
    names = [r["name"] for r in client.get("/api/reports",
                                           headers=_auth(KEY_A)).json()]
    assert names == [report_a.name]
    assert client.get(f"/api/reports/{report_b.name}",
                      headers=_auth(KEY_A)).status_code == 404
    assert client.get(f"/api/reports/{report_a.name}",
                      headers=_auth(KEY_A)).status_code == 200


def test_context_and_routing_never_bind_foreign_sessions(client, sessions):
    a, b, _, _ = sessions
    ctx = client.get("/api/context", headers=_auth(KEY_A)).json()
    assert ctx["context"]["session_id"] == a.sid
    assert b.sid not in str(ctx)

    # Even when a foreign session is the most recent match for the asset, a scan turn
    # without an explicit sid creates a new session in the caller's org.
    response = client.post("/api/intent",
                           json={"message": "/scan http://p0c-new.example/"},
                           headers=_auth(KEY_A))
    assert response.status_code == 200
    created = [s for s in client.get("/api/sessions", headers=_auth(KEY_A)).json()
               if s["target"] == "http://p0c-new.example/"]
    assert len(created) == 1
    assert created[0]["org_id"] == a.org_id

    # Explicit foreign sid remains denied on the routing surface.
    r = client.post("/api/intent",
                    json={"message": "hello", "session_id": b.sid},
                    headers=_auth(KEY_A))
    assert r.status_code == 404
    assert r.json() == {"detail": "Session not found"}


def test_public_metrics_do_not_expose_session_ids(client):
    r = client.post("/api/metrics/client",
                    json={"session_id": "victim-sid", "fallback": 1})
    assert r.status_code == 200
    data = client.get("/api/metrics").json()
    assert "fallback_by_session" not in data
    assert data["fallback_count"] >= 1
    assert "victim-sid" not in str(data)
