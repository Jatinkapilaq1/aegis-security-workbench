"""D-gate auth hardening regressions (safe, non-tenancy unit surface).

These tests exercise AuthMiddleware, the shared authfail/exempt-route helpers, browser
session verification and the deferred local-agent store without starting the FastAPI
lifespan, importing a tenancy module, or opening a product database.
"""
import asyncio
import json

import pytest

from config import settings
from aegis import secrets as secrets_store
from aegis.local_agent.lazy import LazyStore
from aegis.security import ratelimit as rate_mod
from aegis.web import auth, browser_auth


@pytest.fixture(autouse=True)
def _reset_controls(monkeypatch):
    monkeypatch.setattr(settings, "RATE_LIMIT_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
    rate_mod.limiter.reset_for_tests()
    yield
    rate_mod.limiter.reset_for_tests()


def _scope(path="/api/auth/session", method="POST"):
    return {
        "type": "http",
        "path": path,
        "method": method,
        "client": ("203.0.113.7", 5555),
        "headers": [],
        "state": {},
    }


def _run(scope, app):
    sent = []
    called = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    async def wrapped_app(s, r, w):
        called.append(s)
        await app(s, r, w)

    asyncio.run(auth.AuthMiddleware(wrapped_app)(scope, receive, send))
    return called, sent


# ---- handler-level authfail accounting -------------------------------------
def test_authfail_denial_throttles_repeated_handler_credential_failures(monkeypatch):
    monkeypatch.setattr(settings, "RL_AUTHFAIL_RATE", "1/60")
    rate_mod.limiter.reset_for_tests()
    scope = _scope()

    assert auth.authfail_denial(scope) is None
    denial = auth.authfail_denial(scope)
    assert isinstance(denial, rate_mod.AbuseDenied)
    assert denial.status == 429
    assert denial.reason == "authfail"
    assert denial.action == "authfail"
    assert denial.keyed_by == "source"
    assert denial.headers["Retry-After"].isdigit()


def test_authfail_denial_fails_closed_on_limiter_backend_error(monkeypatch):
    def boom(source):
        raise rate_mod.AbuseDenied(
            503, "limiter_unavailable", "authfail", "source", source, 1, generic=True)

    monkeypatch.setattr(rate_mod.limiter, "check_authfail", boom)
    with pytest.raises(rate_mod.AbuseDenied) as exc:
        auth.authfail_denial(_scope())
    assert exc.value.status == 503
    assert exc.value.generic is True
    assert exc.value.payload == {"detail": "Service Unavailable"}


def test_exempt_route_limit_applies_source_budget(monkeypatch):
    monkeypatch.setattr(settings, "RL_DEFAULT_RATE", "1/60")
    rate_mod.limiter.reset_for_tests()
    scope = _scope(path="/api/local-agent/jobs", method="GET")

    auth.enforce_exempt_route_limit(scope)
    with pytest.raises(rate_mod.AbuseDenied) as exc:
        auth.enforce_exempt_route_limit(scope)
    assert exc.value.status == 429
    assert exc.value.action == "default"
    assert exc.value.keyed_by == "source"


# ---- non-HTTP ASGI scope policy ---------------------------------------------
def test_websocket_scope_is_denied_under_enforcement():
    scope = {"type": "websocket", "path": "/ws", "headers": [],
             "client": ("203.0.113.7", 5555), "state": {}}
    called, sent = _run(scope, lambda s, r, w: asyncio.sleep(0))
    assert called == []
    assert sent == [{"type": "websocket.close", "code": 1008,
                     "reason": "authentication required"}]


def test_non_http_scope_passes_when_enforcement_is_off(monkeypatch):
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", False)
    scope = {"type": "websocket", "path": "/ws", "headers": [],
             "client": ("203.0.113.7", 5555), "state": {}}
    called, sent = _run(scope, lambda s, r, w: asyncio.sleep(0))
    assert len(called) == 1
    assert sent == []


def test_lifespan_scope_is_never_auth_denied():
    """The ASGI lifespan runs deployment guards; it is not a client surface."""
    scope = {"type": "lifespan", "state": {}}
    called, sent = _run(scope, lambda s, r, w: asyncio.sleep(0))
    assert len(called) == 1
    assert sent == []


# ---- malformed browser session payload -------------------------------------
@pytest.fixture
def browser_keys(monkeypatch):
    old_current, old_configured = secrets_store._current, secrets_store._configured
    monkeypatch.setattr(settings, "API_KEYS", ["browser-hardening-key"])
    monkeypatch.setattr(settings, "BROWSER_SESSION_SECRET", "browser-hardening-secret")
    secrets_store._current, secrets_store._configured = None, False
    yield
    secrets_store._current, secrets_store._configured = old_current, old_configured


def test_valid_browser_token_still_verifies(browser_keys):
    issued = browser_auth.issue("browser-hardening-key")
    assert issued is not None
    assert browser_auth.verify(issued["token"]) is not None


def test_signed_token_with_malformed_expiry_is_denied(browser_keys):
    payload = {
        "v": 1,
        "sub": auth.fingerprint("browser-hardening-key"),
        "iat": browser_auth._now(),
        "exp": "not-a-number",
        "jti": "malformed-exp-jti",
        "rot": browser_auth._rotation_version(),
    }
    encoded = browser_auth._b64e(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    unsigned = f"v1.{encoded}"
    token = f"{unsigned}.{browser_auth._sign(unsigned)}"

    assert browser_auth.verify(token) is None


# ---- deferred local-agent store --------------------------------------------
def test_lazy_store_defers_and_reuses_construction():
    constructed = []

    class FakeStore:
        def ping(self):
            return "pong"

    def factory():
        constructed.append(1)
        return FakeStore()

    store = LazyStore(factory)
    assert constructed == []
    assert store.ping() == "pong"
    assert len(constructed) == 1
    assert store.initialize() is store.get()
    assert len(constructed) == 1
