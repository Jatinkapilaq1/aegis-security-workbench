"""WP-10 - frontend/backend contract regression tests.

F1-25: connected state must follow the real `/api/health` payload (`ok`), not a
non-existent `status` field.
F1-26: the dead GET report wrapper must not exist; reports are POST-created and
downloaded from the report inventory.
F1-31: `SessionTransport` (SSE) must be gated on `features.sse`; a REST polling
fallback must remain available, and the legacy index.html transport is preserved.

The checks are static contract assertions (the repository's established pattern for
frontend contracts) plus a live health-payload check through TestClient.
"""
import pathlib

from fastapi.testclient import TestClient

from aegis.web.server import app

REPO = pathlib.Path(__file__).resolve().parent.parent
STATIC = REPO / "aegis" / "web" / "static"
MAIN = STATIC / "js" / "main.js"
API = STATIC / "js" / "api.js"
TRANSPORT = STATIC / "js" / "transport.js"
INDEX = STATIC / "index.html"


def _main():
    return MAIN.read_text(encoding="utf-8")


def _api():
    return API.read_text(encoding="utf-8")


class TestF125HealthContract:
    def test_health_payload_exposes_ok_and_features(self):
        with TestClient(app) as client:
            r = client.get("/api/health")
        assert r.status_code == 200
        data = r.json()
        assert data["ok"] is True
        assert "status" not in data
        assert isinstance(data["features"], dict)
        assert "sse" in data["features"]

    def test_frontend_reads_ok_not_status(self):
        js = _main()
        assert "health.ok === true" in js
        assert "health.status" not in js

    def test_connected_state_assignment_uses_boolean_ok(self):
        js = _main()
        assert "store.set('transport.connected', !!(health && health.ok === true));" in js


class TestF126NoDeadReportWrapper:
    def test_get_report_wrapper_removed(self):
        api_js = _api()
        assert "report: (sid" not in api_js
        assert "generateReport:" in api_js
        assert "reportDownload:" in api_js

    def test_no_caller_of_removed_wrapper(self):
        callers = []
        for p in STATIC.rglob("*.js"):
            text = p.read_text(encoding="utf-8")
            if "api.report(" in text:
                callers.append(p.name)
        assert callers == []


class TestF131SseGateAndPollingFallback:
    def test_sse_flag_is_read_from_health_features(self):
        js = _main()
        assert "health.features.sse" in js
        assert "const sseEnabled" in js
        assert "sse: sseEnabled," in js

    def test_session_transport_is_gated(self):
        js = _main()
        assert "transport = sseEnabled" in js
        assert "? new SessionTransport(sid, applyEnvelope, onError, onConn)" in js
        assert ": new PollingTransport(sid, applyEnvelope, onError, onConn);" in js

    def test_polling_fallback_uses_rest_events(self):
        js = _main()
        assert "class PollingTransport" in js
        assert "class PollingTransport" not in _api()  # lives in main.js, not the API wrapper
        assert "api.events(this.sid, this.since)" in js
        assert "setInterval(() => this._tick(), 1500)" in js
        assert "clearInterval(this._timer)" in js

    def test_transport_propagates_mode(self):
        assert "this.sse = true;" in TRANSPORT.read_text(encoding="utf-8")

    def test_legacy_transport_preserved(self):
        legacy = INDEX.read_text(encoding="utf-8")
        assert "/events/stream" in legacy
        assert "EventSource" in legacy
        assert "healthFeatures" in legacy
