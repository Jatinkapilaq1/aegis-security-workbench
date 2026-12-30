"""Gate A: the real report endpoints must render recorded session state.

These tests exercise the actual FastAPI report route and the bound-action report
handler against synthetic sessions in the isolated pytest store.  No tenancy
module, database, external target, or protected path is involved.
"""
import uuid
import zipfile
from pathlib import Path
from types import SimpleNamespace

import fitz
import pytest
from fastapi.testclient import TestClient

from config import settings
from aegis import execution, secrets as secrets_store
from aegis.commands import handlers
from aegis.reporting import session_state
from aegis.security import ratelimit as rate_mod
from aegis.web.driver import REGISTRY
from aegis.web.server import app


@pytest.fixture(autouse=True)
def _report_rate_isolated():
    """Each report API test gets a fresh report budget with a generous test ceiling."""
    was = settings.RL_REPORT_RATE
    settings.RL_REPORT_RATE = "1000/60"
    rate_mod.limiter.reset_for_tests()
    yield
    settings.RL_REPORT_RATE = was
    rate_mod.limiter.reset_for_tests()


def _token(prefix):
    return f"{prefix}{uuid.uuid4().hex[:10].upper()}"


def _ready_session(target, **data):
    sid, _ = REGISTRY.create(target, owner="anonymous")
    session = REGISTRY.get(sid)
    session.state = "done"
    session.execution.state = execution.DONE
    session.data.update({
        "findings": [{
            "name": "Synthetic recorded observation",
            "severity": "low",
            "verification_status": "unverified",
            "source": "AEGIS Passive",
            "evidence": "synthetic fixture evidence",
        }],
        "attack": {},
        "risk": {"score": 1, "level": "low"},
    })
    session.data.update(data)
    return sid, session


def _pdf_text(path):
    doc = fitz.open(path)
    try:
        return "\n".join(page.get_text() for page in doc)
    finally:
        doc.close()


def _state_payload(token):
    return {
        "fingerprint": {
            "final_url": f"http://{token}.test/recorded-final",
            "title": f"Title{token}",
            "products": [{
                "product": f"Product{token}",
                "version": "1.0",
                "evidence": "recorded synthetic banner",
            }],
        },
        "observations": [f"Observation{token}"],
        "engines": {"httpx": "completed"},
        "engine_availability": {"nuclei": False},
        "engine_details": {"httpx": f"Detail{token}"},
        "enrichment": {"nvd": "not-consulted"},
        "browser_execution": {"state": "not-tested"},
        "assessment_scope": {"kind": "authorized-loopback-fixture"},
    }


def test_session_state_helper_never_invents_scan_results():
    target = f"http://{_token('state-')}.test"
    sid, _ = REGISTRY.create(target, owner="anonymous")
    session = REGISTRY.get(sid)

    fingerprint = session_state.recorded_fingerprint(session)
    assert fingerprint == {"final_url": target}
    assert "title" not in fingerprint
    assert "products" not in fingerprint

    provenance = session_state.report_provenance(session)
    assert set(provenance) == set(session_state.PROVENANCE_KEYS)
    assert provenance["observations"] == []
    assert all(provenance[key] is None for key in session_state.PROVENANCE_KEYS
               if key != "observations")


def test_report_endpoint_uses_recorded_state_and_isolates_sessions():
    alpha = _token("alpha")
    beta = _token("beta")
    sid_a, _ = _ready_session(f"http://{alpha}.test", **_state_payload(alpha))
    sid_b, _ = _ready_session(f"http://{beta}.test", **_state_payload(beta))

    with TestClient(app) as client:
        response_a = client.post(f"/api/sessions/{sid_a}/report?fmt=pdf")
        response_b = client.post(f"/api/sessions/{sid_b}/report?fmt=pdf")

    assert response_a.status_code == 200, response_a.text
    assert response_b.status_code == 200, response_b.text
    body_a, body_b = response_a.json(), response_b.json()
    assert body_a["name"] != body_b["name"]
    assert body_a["sid"] == sid_a
    assert body_b["sid"] == sid_b
    assert body_a["path"] == body_a["name"]
    assert body_a["download_url"] == f"/api/reports/{body_a['name']}"
    assert not Path(body_a["path"]).is_absolute()

    reports_dir = Path(settings.PATHS["reports"])
    text_a = _pdf_text(reports_dir / body_a["name"])
    text_b = _pdf_text(reports_dir / body_b["name"])
    for token in (alpha,):
        assert f"Title{token}" in text_a
        assert f"Product{token}" in text_a
        assert f"Observation{token}" in text_a
        assert f"Detail{token}" in text_a
        assert f"Title{beta}" not in text_a
        assert f"Observation{beta}" not in text_a
    assert f"Title{beta}" in text_b
    assert f"Title{alpha}" not in text_b
    assert f"Observation{alpha}" not in text_b


def test_report_endpoint_generates_docx_and_excel_formats():
    for fmt, suffix in (("docx", ".docx"), ("excel", ".xlsx")):
        sid, _ = _ready_session(f"http://{_token(fmt)}.test")
        with TestClient(app) as client:
            response = client.post(f"/api/sessions/{sid}/report?fmt={fmt}")
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["fmt"] == fmt
        assert body["name"].endswith(suffix)
        path = Path(settings.PATHS["reports"]) / body["name"]
        assert path.is_file() and path.stat().st_size > 0
        with zipfile.ZipFile(path) as archive:
            assert archive.testzip() is None


def test_report_endpoint_error_paths_are_predictable():
    with TestClient(app) as client:
        missing = client.post("/api/sessions/no-such-session/report?fmt=pdf")
        assert missing.status_code == 404
        assert "detail" in missing.json()

    sid, session = _ready_session(f"http://{_token('running')}.test")
    session.state = "running"
    session.execution.state = execution.RUNNING
    with TestClient(app) as client:
        running = client.post(f"/api/sessions/{sid}/report?fmt=pdf")
    assert running.status_code == 400
    assert "detail" in running.json()

    sid, _ = _ready_session(f"http://{_token('format')}.test")
    with TestClient(app) as client:
        invalid = client.post(f"/api/sessions/{sid}/report?fmt=exe")
    assert invalid.status_code == 400
    assert invalid.json()["detail"] == "fmt must be pdf, docx or excel"


def test_bound_action_report_uses_recorded_state():
    token = _token("bound")
    sid, session = _ready_session(f"http://{token}.test", **_state_payload(token))
    context = SimpleNamespace(session=session, defaults={"format": "pdf"},
                              author="synthetic-test")
    services = handlers.Services(registry=REGISTRY, artifacts=None)

    result = handlers.handle_report({}, context, services)
    assert result["type"] == "action"
    payload = result["result"]
    assert payload.get("ok") is not False
    assert payload["sid"] == sid
    text = _pdf_text(payload["path"])
    assert f"Title{token}" in text
    assert f"Product{token}" in text
    assert f"Observation{token}" in text


def _enable_report_renderer(monkeypatch):
    for flag in ("FEATURE_REPORT_COMPOSITION", "FEATURE_REPORT_RENDERER",
                 "FEATURE_ENGAGEMENT", "FEATURE_CASES", "FEATURE_INVESTIGATE"):
        monkeypatch.setattr(settings, flag, True)
    monkeypatch.setattr(settings, "RBAC_ENFORCEMENT", True)


def test_report_read_paths_require_report_permission(monkeypatch):
    _enable_report_renderer(monkeypatch)
    # Anonymous-mode ownership is open in this suite, so drive RBAC through the
    # middleware's anonymous identity rather than importing the tenancy layer.
    monkeypatch.setattr(secrets_store, "roles", lambda: {"anonymous": "viewer"})
    sid, _ = _ready_session(f"http://{_token('read-deny')}.test")

    with TestClient(app) as client:
        composition = client.get(f"/api/sessions/{sid}/report-composition")
        rendered = client.get(f"/api/sessions/{sid}/report.pdf")

    assert composition.status_code == 403
    assert rendered.status_code == 403
    assert "report" in composition.json()["detail"]
    assert "report" in rendered.json()["detail"]


def test_report_composition_is_reachable_with_report_permission(monkeypatch):
    _enable_report_renderer(monkeypatch)
    monkeypatch.setattr(secrets_store, "roles", lambda: {"anonymous": "operator"})
    sid, _ = _ready_session(f"http://{_token('read-allow')}.test")

    with TestClient(app) as client:
        composition = client.get(f"/api/sessions/{sid}/report-composition")

    # PDF success is covered by the dedicated renderer contract suite with its rich
    # profile fixtures; this lightweight integration fixture is deliberately sparse.
    assert composition.status_code == 200, composition.text


def test_report_read_paths_consume_the_shared_report_budget(monkeypatch):
    _enable_report_renderer(monkeypatch)
    monkeypatch.setattr(secrets_store, "roles", lambda: {"anonymous": "operator"})
    monkeypatch.setattr(settings, "RATE_LIMIT_ENFORCEMENT", True)
    settings.RL_REPORT_RATE = "1/60"
    rate_mod.limiter.reset_for_tests()
    sid, _ = _ready_session(f"http://{_token('read-rate')}.test")

    with TestClient(app) as client:
        first = client.get(f"/api/sessions/{sid}/report-composition")
        second = client.get(f"/api/sessions/{sid}/report-composition")

    assert first.status_code == 200
    assert second.status_code == 429
