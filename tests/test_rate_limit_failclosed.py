"""WP-05 failure semantics, slot cleanup, and trusted-proxy peer validation.

Critical authfail/auth, scan and report paths fail closed with a generic 503 when the
limiter backend fails. Genuine quota/concurrency exhaustion returns 429 with
Retry-After and no side effects. Noncritical fail-open is explicit and narrow.
All tenancy fixtures are temporary; no protected tenancy database is accessed.
"""
import hashlib

import pytest
from fastapi.testclient import TestClient

from config import settings
from aegis.security import ratelimit as r
from aegis.security.ratelimit import AbuseDenied
from aegis.web import auth as auth_mod
from aegis.web.driver import REGISTRY
from aegis.web.server import app

KEY_A = "wp05-key-a"
T0 = 1_000_000.0


@pytest.fixture(autouse=True)
def _reset(monkeypatch):
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", False)
    monkeypatch.setattr(settings, "API_KEYS", [])
    monkeypatch.setattr(settings, "RATE_LIMIT_ENFORCEMENT", False)
    monkeypatch.setattr(settings, "RBAC_ENFORCEMENT", False)
    monkeypatch.setattr(settings, "TRUST_PROXY_HEADERS", False)
    monkeypatch.setattr(settings, "TRUST_PROXY_PEERS", ())
    monkeypatch.setattr(settings, "TARGET_ENFORCEMENT", False)
    monkeypatch.setattr(settings, "FEATURE_SSE", False)
    r.limiter.reset_for_tests()
    yield
    r.limiter.reset_for_tests()


@pytest.fixture
def auth_on(monkeypatch, tenancy_memberships):
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "API_KEYS", [KEY_A])
    tenancy_memberships.seed(KEY_A)
    return tenancy_memberships.org["org_id"]


class _Session:
    def __init__(self, sid, target, owner, org_id):
        self.sid = sid
        self.target = target
        self.owner = owner
        self.org_id = org_id
        self.state = "done"
        self.data = {"findings": [], "report": None}
        self.report = None
        self.created_at = 0.0
        self.finished_at = T0
        self.execution = type("E", (), {
            "cancel": lambda self, **kw: None,
            "state": "done", "execution_id": "eid",
            "active_stage": None, "metadata": {},
        })()
        self._on_finish = None

    def start(self, on_finish=None):
        self._on_finish = on_finish

    def snapshot(self, since=0):
        return {"state": self.state, "events": [], "report": self.report}

    def emit_data(self, kind, payload=None):
        pass

    def post_answer(self, answer):
        pass


class _Registry:
    def __init__(self):
        self.sessions = {}

    def create(self, target, owner="anonymous", org_id=None):
        import secrets
        sid = secrets.token_hex(8)
        self.sessions[sid] = _Session(sid, target, owner, org_id)
        return sid, False

    def get(self, sid):
        return self.sessions.get(sid)

    def list(self):
        return list(self.sessions.values())

    def persist(self, sid):
        return sid in self.sessions


@pytest.fixture
def registry(monkeypatch):
    reg = _Registry()
    monkeypatch.setattr("aegis.web.server.REGISTRY", reg)
    return reg


def _auth(key):
    return {"Authorization": f"Bearer {key}"}


def _scope(client=("203.0.113.7", 5555), headers=None):
    return {"client": client, "method": "GET", "path": "/api/sessions",
            "headers": list(headers or [])}


def _boom(*args, **kwargs):
    raise RuntimeError("super-secret-backend-detail")


# ---- critical rate failures: generic 503, no internal detail ----
def test_critical_rate_backend_failure_is_generic_503(monkeypatch):
    monkeypatch.setattr(settings, "RATE_LIMIT_ENFORCEMENT", True)
    monkeypatch.setattr(r.limiter, "_consume", _boom)

    for action in ("scan", "report"):
        with pytest.raises(AbuseDenied) as exc:
            r.limiter.check_rate(action, "identity", "source", critical=True)
        assert exc.value.status == 503
        assert exc.value.reason == "limiter_unavailable"
        assert exc.value.payload == {"detail": "Service Unavailable"}
        assert "super-secret" not in str(exc.value.payload)
        assert exc.value.headers["Retry-After"].isdigit()

    # Noncritical coarse failure remains the narrowly documented fail-open path.
    assert r.limiter.check_rate("read", "identity", "source") is None


def test_authfail_backend_failure_fails_closed(monkeypatch):
    monkeypatch.setattr(settings, "RATE_LIMIT_ENFORCEMENT", True)
    monkeypatch.setattr(r.limiter, "_consume", _boom)
    with pytest.raises(AbuseDenied) as exc:
        r.limiter.check_authfail("source")
    assert exc.value.status == 503
    assert exc.value.payload == {"detail": "Service Unavailable"}
    assert "super-secret" not in str(exc.value.payload)


# ---- genuine exhaustion: 429, Retry-After, no capacity leak ----
def test_concurrency_exhaustion_429_retry_after_and_no_capacity_leak(monkeypatch):
    monkeypatch.setattr(settings, "RATE_LIMIT_ENFORCEMENT", True)
    r.limiter.reset_for_tests()
    r.limiter._caps["scan_global"] = 1
    held = r.limiter.scan_slot("iA", "sA")
    before = dict(r.limiter._concurrent)

    with pytest.raises(AbuseDenied) as exc:
        r.limiter.scan_slot("iB", "sB")

    assert exc.value.status == 429
    assert exc.value.reason == "concurrency"
    assert exc.value.action == "scan"
    assert exc.value.headers["Retry-After"].isdigit()
    assert int(exc.value.headers["Retry-After"]) >= 1
    assert r.limiter._concurrent == before

    held.release()
    recovered = r.limiter.scan_slot("iB", "sB")
    assert recovered is not None
    recovered.release()


class _FlakyDict(dict):
    """Raise once on a selected key so partial acquisition must roll back."""

    def __init__(self, fail_key):
        super().__init__()
        self.fail_key = fail_key

    def get(self, key, default=None):
        if key == self.fail_key:
            self.fail_key = None
            raise RuntimeError("super-secret-backend-detail")
        return super().get(key, default)


def test_critical_acquire_failure_503_and_partial_release(monkeypatch):
    monkeypatch.setattr(settings, "RATE_LIMIT_ENFORCEMENT", True)
    r.limiter.reset_for_tests()
    r.limiter._concurrent = _FlakyDict("scan|identity|ifail")
    with pytest.raises(AbuseDenied) as exc:
        r.limiter.scan_slot("ifail", "s")
    assert exc.value.status == 503
    assert exc.value.payload == {"detail": "Service Unavailable"}
    assert "super-secret" not in str(exc.value.payload)
    assert r.limiter._concurrent.get("scan|global", 0) == 0
    assert "scan|identity|ifail" not in r.limiter._concurrent


def test_noncritical_acquire_failure_is_narrow_fail_open_without_leak(monkeypatch):
    monkeypatch.setattr(settings, "RATE_LIMIT_ENFORCEMENT", True)
    r.limiter.reset_for_tests()
    r.limiter._concurrent = _FlakyDict("stream|identity|ifail")
    slot = r.limiter.stream_slot("ifail")
    assert slot is not None
    assert r.limiter._concurrent.get("stream|global", 0) == 0
    assert "stream|identity|ifail" not in r.limiter._concurrent
    slot.release()


# ---- reliable cleanup: exception, cancellation, normal completion ----
def test_slot_cleanup_on_exception_and_generator_close(monkeypatch):
    monkeypatch.setattr(settings, "RATE_LIMIT_ENFORCEMENT", True)
    r.limiter.reset_for_tests()
    with pytest.raises(RuntimeError):
        with r.limiter.stream_slot("iA"):
            raise RuntimeError("handler failed")
    assert r.limiter._concurrent.get("stream|global", 0) == 0

    def _stream():
        with r.limiter.stream_slot("iB"):
            yield "connected"

    gen = _stream()
    assert next(gen) == "connected"
    gen.close()  # cancellation / disconnect
    assert r.limiter._concurrent.get("stream|global", 0) == 0

    with r.limiter.stream_slot("iC"):
        pass
    assert r.limiter._concurrent.get("stream|global", 0) == 0


# ---- trusted proxy peer validation (F1-05) ----
def test_xff_honored_only_from_allowlisted_peer(monkeypatch):
    monkeypatch.setattr(settings, "TRUST_PROXY_HEADERS", True)
    monkeypatch.setattr(settings, "TRUST_PROXY_PEERS", ("203.0.113.7",))
    scope = _scope(headers=[(b"x-forwarded-for", b"198.51.100.9")])
    assert r.source_key(scope) == hashlib.sha256(b"198.51.100.9").hexdigest()[:16]
    assert r.source_display(scope) == "198.51.100.x"


def test_xff_ignored_from_untrusted_peer(monkeypatch):
    monkeypatch.setattr(settings, "TRUST_PROXY_HEADERS", True)
    monkeypatch.setattr(settings, "TRUST_PROXY_PEERS", ("203.0.113.7",))
    scope = _scope(client=("192.0.2.44", 1),
                   headers=[(b"x-forwarded-for", b"198.51.100.9")])
    assert r.source_key(scope) == hashlib.sha256(b"192.0.2.44").hexdigest()[:16]
    assert r.source_display(scope) == "192.0.2.x"


def test_xff_ignored_when_allowlist_empty(monkeypatch):
    monkeypatch.setattr(settings, "TRUST_PROXY_HEADERS", True)
    monkeypatch.setattr(settings, "TRUST_PROXY_PEERS", ())
    scope = _scope(headers=[(b"x-forwarded-for", b"198.51.100.9")])
    assert r.source_key(scope) == hashlib.sha256(b"203.0.113.7").hexdigest()[:16]


def test_xff_honored_from_cidr_allowlisted_peer(monkeypatch):
    monkeypatch.setattr(settings, "TRUST_PROXY_HEADERS", True)
    monkeypatch.setattr(settings, "TRUST_PROXY_PEERS", ("203.0.113.0/24",))
    scope = _scope(headers=[(b"x-forwarded-for", b"198.51.100.9")])
    assert r.source_key(scope) == hashlib.sha256(b"198.51.100.9").hexdigest()[:16]


# ---- API-level no-side-effect denials ----
def test_scan_exhaustion_429_no_session(auth_on, registry, monkeypatch):
    monkeypatch.setattr(settings, "RATE_LIMIT_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "RL_CONCURRENT_SCANS", 1)
    r.limiter.reset_for_tests()
    held = r.limiter.scan_slot("held", "held")
    try:
        with TestClient(app) as client:
            response = client.post("/api/sessions", json={"target": "http://a.test"},
                                   headers=_auth(KEY_A))
        assert response.status_code == 429
        assert response.json()["reason"] == "concurrency"
        assert int(response.headers["Retry-After"]) >= 1
        assert registry.sessions == {}
    finally:
        held.release()


class _BoomLock:
    def __enter__(self):
        raise RuntimeError("super-secret-backend-detail")

    def __exit__(self, *exc):
        return False


def test_scan_limiter_failure_503_generic_no_session(auth_on, registry, monkeypatch):
    monkeypatch.setattr(settings, "RATE_LIMIT_ENFORCEMENT", True)
    r.limiter.reset_for_tests()
    with monkeypatch.context() as m:
        m.setattr(r.limiter, "_lock", _BoomLock())
        with TestClient(app) as client:
            response = client.post("/api/sessions", json={"target": "http://a.test"},
                                   headers=_auth(KEY_A))
    assert response.status_code == 503
    assert response.json() == {"detail": "Service Unavailable"}
    assert "super-secret" not in response.text
    assert registry.sessions == {}


def test_authfail_limiter_failure_503_generic(auth_on, monkeypatch):
    monkeypatch.setattr(settings, "RATE_LIMIT_ENFORCEMENT", True)
    r.limiter.reset_for_tests()
    with monkeypatch.context() as m:
        m.setattr(r.limiter, "_consume", _boom)
        with TestClient(app) as client:
            response = client.get("/api/sessions", headers=_auth("wrong-key"))
    assert response.status_code == 503
    assert response.json() == {"detail": "Service Unavailable"}
    assert "super-secret" not in response.text


def test_report_limiter_failure_503_generic_no_report(auth_on, registry, monkeypatch):
    monkeypatch.setattr(settings, "RATE_LIMIT_ENFORCEMENT", True)
    r.limiter.reset_for_tests()
    sid, _ = registry.create("http://report.test", owner=auth_mod.fingerprint(KEY_A),
                             org_id=auth_on)
    session = registry.get(sid)
    session.data["findings"] = [{"title": "x", "severity": "high",
                                 "category": "generic", "detail": "d"}]
    monkeypatch.setattr("aegis.reporting.report.build",
                        lambda *a, **k: pytest.fail("report build ran after limiter failure"))
    with monkeypatch.context() as m:
        m.setattr(r.limiter, "_consume", _boom)
        with TestClient(app) as client:
            response = client.post(f"/api/sessions/{sid}/report?fmt=pdf",
                                   headers=_auth(KEY_A))
    assert response.status_code == 503
    assert response.json() == {"detail": "Service Unavailable"}
    assert "super-secret" not in response.text
    assert session.report is None
    assert "report" not in session.data or session.data["report"] is None
