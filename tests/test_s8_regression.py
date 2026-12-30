"""S8 hermetic regressions for Critical/High remediations.

Every test uses synthetic data and offline stubs. No external network call, real
engine, production server, protected data path, or host-policy change is used.
The same file is run against a pristine S7 prefix copy to prove pre-fix failure.
"""
import inspect
import logging
import queue
from urllib.parse import urlsplit

import pytest
from fastapi.testclient import TestClient

from config import settings
from aegis.fabric import web_reflection as wr
from aegis.intel import feeds
from aegis.observability import alert as alert_mod
from aegis.observability import log as log_mod
from aegis.reasoning import llm
from aegis.security import deployment, execution as exec_mod
from aegis.security.runtime_policy import AuthorizationDenied
from aegis.web import server
from aegis.web.driver import REGISTRY


def _clear_network(monkeypatch):
    for key in ("AEGIS_S5_ALLOW_NETWORK", "AEGIS_S5_ALLOWED_NET_TARGETS"):
        monkeypatch.delenv(key, raising=False)


def _allow(monkeypatch, target):
    monkeypatch.setenv("AEGIS_S5_ALLOW_NETWORK", "1")
    monkeypatch.setenv("AEGIS_S5_ALLOWED_NET_TARGETS", target)


class _FakeResponse:
    status = 200
    status_code = 200
    headers = {"content-type": "text/html"}

    def __init__(self, body=b"<html><body>synthetic</body></html>"):
        self._body = body

    def read(self, size=-1):
        return self._body[:size] if size >= 0 else self._body

    def iter_content(self, chunk_size=8192):
        yield self._body

    def close(self):
        return None

    def raise_for_status(self):
        return None

    def json(self):
        return {"choices": [{"message": {"content": "synthetic"}}]}


# ---- S7-B01: feed egress ----


def test_s8_feed_egress_denied_without_authorization(monkeypatch):
    _clear_network(monkeypatch)
    called = []

    def forbidden(*args, **kwargs):
        called.append((args, kwargs))
        raise AssertionError("raw requests.get was used without authorization")

    monkeypatch.setattr(feeds.requests, "get", forbidden)
    assert feeds.nvd_cves_for_product("synthetic", force=True) == []
    assert called == []


def test_s8_feed_session_ignores_ambient_proxy(monkeypatch):
    _allow(monkeypatch, "feeds.example.test:443")

    class FakeSession:
        last = None

        def __init__(self):
            self.trust_env = True
            self.closed = False
            FakeSession.last = self

        def get(self, url, **kwargs):
            return _FakeResponse()

        def close(self):
            self.closed = True

    monkeypatch.setattr(feeds.requests, "Session", FakeSession)
    resp = feeds._authorized_get("https://feeds.example.test/feed", timeout=1)
    assert isinstance(resp, _FakeResponse)
    assert FakeSession.last.trust_env is False
    assert FakeSession.last.closed is True


# ---- S7-B02: LLM egress ----


def test_s8_llm_chat_denies_unauthorized_provider(monkeypatch):
    _clear_network(monkeypatch)
    monkeypatch.setattr(settings, "LLM_PROVIDER", "openai")
    monkeypatch.setattr(llm.secrets_store, "llm_key", lambda: "synthetic-key")
    monkeypatch.setattr(llm, "_should_emit_fallback_notice", lambda: False)
    called = []

    def forbidden(*args, **kwargs):
        called.append((args, kwargs))
        raise AssertionError("secret-bearing POST was sent without authorization")

    monkeypatch.setattr(llm.requests, "post", forbidden)
    obj = llm.LLM()
    assert obj.enabled is True
    reply = obj.chat("system", "user")
    assert llm.FALLBACK_NOTICE in reply
    assert obj.last_response_source == "blocked"
    assert called == []


def test_s8_llm_probe_denies_unauthorized_provider(monkeypatch):
    _clear_network(monkeypatch)
    monkeypatch.setattr(settings, "LLM_PROVIDER", "ollama")
    called = []

    def forbidden(*args, **kwargs):
        called.append((args, kwargs))
        raise AssertionError("probe GET was sent without authorization")

    monkeypatch.setattr(llm.requests, "get", forbidden)
    assert llm._server_reachable("http://127.0.0.1:9", "synthetic-model") is False
    assert called == []


# ---- S7-B03: pinned web reflection ----


def test_s8_web_reflection_uses_pinned_transport_without_redirects(monkeypatch):
    _allow(monkeypatch, "example.test:80")
    calls = []

    def fake_pinned(method, url, **kwargs):
        calls.append((method, url, kwargs))
        return _FakeResponse()

    monkeypatch.setattr(wr, "pinned_request", fake_pinned, raising=False)

    def forbidden_opener(*args, **kwargs):
        raise AssertionError("unpinned urllib opener was used")

    monkeypatch.setattr(wr._OPENER, "open", forbidden_opener)
    status, body, truncated, _headers = wr.fetch_response(
        "http://example.test/p?q=1", timeout_s=1, max_bytes=128,
        user_agent="s8-synthetic")
    assert status == 200 and body and truncated is False
    assert calls and calls[0][0] == "GET"
    assert calls[0][2].get("enforced") is True
    assert calls[0][2].get("allow_redirects") is False
    assert calls[0][2].get("stream") is True
    assert urlsplit(calls[0][1]).hostname == "example.test"


def test_s8_web_reflection_blocks_rebinding_to_private_ip(monkeypatch):
    _allow(monkeypatch, "example.test:80")

    def forbidden_session(*args, **kwargs):
        raise AssertionError("transport opened despite private-IP resolution")

    monkeypatch.setattr(exec_mod, "_make_pinned_session", forbidden_session)
    monkeypatch.setattr(wr._OPENER, "open",
                        lambda *a, **k: _FakeResponse(), raising=False)

    kwargs = dict(timeout_s=1, max_bytes=128, user_agent="s8-synthetic")
    if "resolver" in inspect.signature(wr.fetch_response).parameters:
        kwargs["resolver"] = lambda host: ["127.0.0.1"]
    with pytest.raises(AuthorizationDenied):
        wr.fetch_response("http://example.test/p?q=1", **kwargs)


# ---- S7-B06: confined writes ----


def test_s8_confined_write_denies_outside_root(tmp_path):
    from aegis.storage.confined import write_text_confined

    root = tmp_path / "allowed"
    outside = tmp_path / "escape.txt"
    with pytest.raises(AuthorizationDenied):
        write_text_confined(outside, "x", roots=(root,))
    assert not outside.exists()


def test_s8_feed_cache_write_is_confined(tmp_path, monkeypatch):
    outside = tmp_path / "feed-escape.json"
    monkeypatch.setattr(feeds, "_cache_path", lambda name: outside)
    with pytest.raises(AuthorizationDenied):
        feeds._cache_write("synthetic", [])
    assert not outside.exists()


# ---- F-C5-01: assistant endpoint ----


def test_s8_assistant_endpoint_has_rate_limit_and_audit(monkeypatch):
    rates, audits = [], []
    monkeypatch.setattr(server.rate_mod.limiter, "check_rate",
                        lambda *a, **k: rates.append((a, k)))
    monkeypatch.setattr(server.audit_mod, "append",
                        lambda *a, **k: audits.append((a, k)))
    monkeypatch.setattr(server._router.builder, "greeting",
                        lambda message: {"reply": "synthetic"})
    with TestClient(server.app) as client:
        response = client.get("/api/assistant", params={"message": "hi"})
    assert response.status_code == 200
    assert response.json()["reply"] == "synthetic"
    assert any(call[0] and call[0][0] == "assistant" for call in rates)
    assert any(call[0] and call[0][0] == "assistant.request" for call in audits)


def test_s8_assistant_endpoint_rejects_oversized_message():
    with TestClient(server.app) as client:
        response = client.get("/api/assistant",
                              params={"message": "x" * 2001})
    assert response.status_code == 400


# ---- F-C6-04: client intent injection ----


def test_s8_turn_rejects_client_supplied_intent_and_slots():
    sid, _ = REGISTRY.create("http://s8-turn.test")
    with TestClient(server.app) as client:
        response = client.post("/turn", json={
            "session_id": sid,
            "message": "hello",
            "intent": "scan",
            "slots": {"target": "http://127.0.0.1:9"},
        })
    assert response.status_code == 400
    assert "server-derived" in response.json()["detail"]


# ---- S7-O04: visible log/alert failures ----


def test_s8_log_sink_failure_is_visible(monkeypatch, capsys):
    class BadFormatter:
        def format(self, record):
            raise RuntimeError("sink failed")

    class Sink:
        def write(self, text):
            return len(text)

        def flush(self):
            return None

    monkeypatch.setattr(log_mod, "_alert_feed", lambda record: None)
    log_mod._gate.set()
    q = queue.Queue()
    q.put(log_mod._Record("s8.test", logging.INFO, "msg", "event", {}, "r", "s"))
    q.put(None)
    log_mod._worker_loop(BadFormatter(), Sink(), q)
    assert "AEGIS_LOG_WRITE_FAILURE" in capsys.readouterr().err


def test_s8_alert_sink_failure_is_visible(monkeypatch):
    class BadStderr:
        def write(self, text):
            raise RuntimeError("stderr failed")

        def flush(self):
            raise RuntimeError("stderr failed")

    import aegis.observability.log as log_module
    monkeypatch.setattr(log_module, "emit", lambda *a, **k: None)
    monkeypatch.setattr(alert_mod.sys, "stderr", BadStderr())
    router = alert_mod.AlertRouter()
    router.configure("console", 0)
    router._fire("engine.failed", "s8|key", 1, {}, "s", "r")
    assert router._delivery_failures >= 1
    assert len(router._recent) == 1


# ---- S7-O05: non-production posture is no longer silent ----


def test_s8_nonproduction_posture_warning(monkeypatch):
    monkeypatch.setattr(settings, "AEGIS_ENV", "development")
    seen = []
    monkeypatch.setattr(deployment._log, "warning",
                        lambda event, msg, fields=None: seen.append((event, fields)))
    assert deployment.validate_deployment() == []
    assert any(event == "deployment.development_posture" for event, _ in seen)
