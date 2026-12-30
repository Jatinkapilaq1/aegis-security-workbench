"""ASGI boundary tests for tenancy enforcement."""
import threading

import pytest
from fastapi import Request
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient

from config import settings
from aegis.web import server
from aegis.tenancy import store
from aegis import secrets
from aegis.web import auth


@pytest.fixture
def tmp_tenancy_db(tmp_path, monkeypatch):
    db = tmp_path / "tenancy.db"
    s = store.TenancyStore(db_path=db)
    old_store = getattr(store, "_STORE", None)
    store._STORE = s
    yield s
    store._STORE = old_store


@pytest.fixture
def client():
    return TestClient(server.app)


@pytest.fixture(autouse=True)
def reset_secrets():
    old_current = getattr(secrets, "_current", None)
    old_configured = getattr(secrets, "_configured", False)
    secrets._current = None
    secrets._configured = False
    yield
    secrets._current = old_current
    secrets._configured = old_configured


def _add_route(path, func, methods=None):
    from starlette.routing import Route
    server.app.router.routes.insert(0, Route(path, func, methods=methods or ["GET"]))


def _remove_route(path):
    try:
        server.app.router.routes = [r for r in server.app.router.routes if getattr(r, "path", None) != path]
    except Exception:
        pass


def test_valid_member_reaches_protected_route_with_context(tmp_tenancy_db, client, monkeypatch):
    old_auth = settings.AUTH_ENFORCEMENT
    old_keys = getattr(settings, "API_KEYS", None)
    try:
        monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
        monkeypatch.setattr(settings, "API_KEYS", ["testkey123456789"])
        secrets._current = None
        secrets._configured = False
        org = tmp_tenancy_db.create_organization("Org1")
        fp = auth.fingerprint("testkey123456789")
        tmp_tenancy_db.create_membership(org["org_id"], fp, role="admin")
        
        executed = {"called": False}
        
        async def _test_protected_ctx(request: Request):
            executed["called"] = True
            from aegis.web import auth as auth_mod
            return JSONResponse({
                "identity": auth_mod.current_identity(request),
                "org_id": getattr(request.state, "org_id", None),
                "membership_id": getattr(request.state, "membership_id", None),
                "role": getattr(request.state, "org_role", None),
            })
        
        _add_route("/api/_test_protected_ctx", _test_protected_ctx)
        try:
            resp = client.get("/api/_test_protected_ctx", headers={"X-AEGIS-Key": "testkey123456789"})
            assert resp.status_code == 200
            data = resp.json()
            assert data["org_id"] == org["org_id"]
            assert data["role"] == "admin"
            assert executed["called"] is True
        finally:
            _remove_route("/api/_test_protected_ctx")
    finally:
        settings.AUTH_ENFORCEMENT = old_auth
        if old_keys is not None:
            settings.API_KEYS = old_keys


def test_no_membership_rejected_before_handler(tmp_tenancy_db, client, monkeypatch):
    old_auth = settings.AUTH_ENFORCEMENT
    old_keys = getattr(settings, "API_KEYS", None)
    try:
        monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
        monkeypatch.setattr(settings, "API_KEYS", ["testkey222222222"])
        secrets._current = None
        secrets._configured = False
        executed = {"called": False}
        
        async def _test_protected_nm(request: Request):
            executed["called"] = True
            return JSONResponse({"ok": True})
        
        _add_route("/api/_test_protected_nm", _test_protected_nm)
        try:
            resp = client.get("/api/_test_protected_nm", headers={"X-AEGIS-Key": "testkey222222222"})
            assert resp.status_code == 403
            assert executed["called"] is False
        finally:
            _remove_route("/api/_test_protected_nm")
    finally:
        settings.AUTH_ENFORCEMENT = old_auth
        if old_keys is not None:
            settings.API_KEYS = old_keys


def test_disabled_membership_rejected(tmp_tenancy_db, client, monkeypatch):
    old_auth = settings.AUTH_ENFORCEMENT
    old_keys = getattr(settings, "API_KEYS", None)
    try:
        monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
        monkeypatch.setattr(settings, "API_KEYS", ["testkey333333333"])
        secrets._current = None
        secrets._configured = False
        org = tmp_tenancy_db.create_organization("Org2")
        fp = auth.fingerprint("testkey333333333")
        tmp_tenancy_db.create_membership(org["org_id"], fp, status="disabled")
        executed = {"called": False}
        
        async def _test_protected_dm(request: Request):
            executed["called"] = True
            return JSONResponse({"ok": True})
        
        _add_route("/api/_test_protected_dm", _test_protected_dm)
        try:
            resp = client.get("/api/_test_protected_dm", headers={"X-AEGIS-Key": "testkey333333333"})
            assert resp.status_code == 403
            assert executed["called"] is False
        finally:
            _remove_route("/api/_test_protected_dm")
    finally:
        settings.AUTH_ENFORCEMENT = old_auth
        if old_keys is not None:
            settings.API_KEYS = old_keys


def test_disabled_org_rejected(tmp_tenancy_db, client, monkeypatch):
    old_auth = settings.AUTH_ENFORCEMENT
    old_keys = getattr(settings, "API_KEYS", None)
    try:
        monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
        monkeypatch.setattr(settings, "API_KEYS", ["testkey444444444"])
        secrets._current = None
        secrets._configured = False
        org = tmp_tenancy_db.create_organization("Org3", status="disabled")
        fp = auth.fingerprint("testkey444444444")
        tmp_tenancy_db.create_membership(org["org_id"], fp)
        executed = {"called": False}
        
        async def _test_protected_do(request: Request):
            executed["called"] = True
            return JSONResponse({"ok": True})
        
        _add_route("/api/_test_protected_do", _test_protected_do)
        try:
            resp = client.get("/api/_test_protected_do", headers={"X-AEGIS-Key": "testkey444444444"})
            assert resp.status_code == 403
            assert executed["called"] is False
        finally:
            _remove_route("/api/_test_protected_do")
    finally:
        settings.AUTH_ENFORCEMENT = old_auth
        if old_keys is not None:
            settings.API_KEYS = old_keys


def test_ambiguous_memberships_rejected(tmp_tenancy_db, client, monkeypatch):
    old_auth = settings.AUTH_ENFORCEMENT
    old_keys = getattr(settings, "API_KEYS", None)
    try:
        monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
        monkeypatch.setattr(settings, "API_KEYS", ["testkey555555555"])
        secrets._current = None
        secrets._configured = False
        org1 = tmp_tenancy_db.create_organization("Org4")
        org2 = tmp_tenancy_db.create_organization("Org5")
        fp = auth.fingerprint("testkey555555555")
        tmp_tenancy_db.create_membership(org1["org_id"], fp)
        tmp_tenancy_db.create_membership(org2["org_id"], fp)
        executed = {"called": False}
        
        async def _test_protected_am(request: Request):
            executed["called"] = True
            return JSONResponse({"ok": True})
        
        _add_route("/api/_test_protected_am", _test_protected_am)
        try:
            resp = client.get("/api/_test_protected_am", headers={"X-AEGIS-Key": "testkey555555555"})
            assert resp.status_code == 403
            assert executed["called"] is False
        finally:
            _remove_route("/api/_test_protected_am")
    finally:
        settings.AUTH_ENFORCEMENT = old_auth
        if old_keys is not None:
            settings.API_KEYS = old_keys


def test_client_supplied_org_cannot_override(tmp_tenancy_db, client, monkeypatch):
    old_auth = settings.AUTH_ENFORCEMENT
    old_keys = getattr(settings, "API_KEYS", None)
    try:
        monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
        monkeypatch.setattr(settings, "API_KEYS", ["testkey666666666"])
        secrets._current = None
        secrets._configured = False
        org1 = tmp_tenancy_db.create_organization("Org6")
        fp = auth.fingerprint("testkey666666666")
        tmp_tenancy_db.create_membership(org1["org_id"], fp)
        executed = {"called": False}
        
        async def _test_protected_override(request: Request):
            executed["called"] = True
            return JSONResponse({"org_id": getattr(request.state, "org_id", None)})
        
        _add_route("/api/_test_protected_override", _test_protected_override)
        try:
            resp = client.get("/api/_test_protected_override", 
                             headers={"X-AEGIS-Key": "testkey666666666", "X-Org-ID": "fakeorg"},
                             params={"org_id": "fakeorg2"})
            assert resp.status_code == 200
            assert resp.json()["org_id"] == org1["org_id"]
            assert executed["called"] is True
        finally:
            _remove_route("/api/_test_protected_override")
    finally:
        settings.AUTH_ENFORCEMENT = old_auth
        if old_keys is not None:
            settings.API_KEYS = old_keys


def test_missing_or_invalid_api_credentials_retains_auth_behavior(tmp_tenancy_db, client, monkeypatch):
    old_auth = settings.AUTH_ENFORCEMENT
    old_keys = getattr(settings, "API_KEYS", None)
    try:
        monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
        monkeypatch.setattr(settings, "API_KEYS", ["validkey1234567"])
        secrets._current = None
        secrets._configured = False
        executed = {"called": False}
        
        async def _test_protected_cred(request: Request):
            executed["called"] = True
            return JSONResponse({"ok": True})
        
        _add_route("/api/_test_protected_cred", _test_protected_cred)
        try:
            resp = client.get("/api/_test_protected_cred")
            assert resp.status_code == 401
            assert executed["called"] is False
            resp2 = client.get("/api/_test_protected_cred", headers={"X-AEGIS-Key": "badkey"})
            assert resp2.status_code == 401
            assert executed["called"] is False
        finally:
            _remove_route("/api/_test_protected_cred")
    finally:
        settings.AUTH_ENFORCEMENT = old_auth
        if old_keys is not None:
            settings.API_KEYS = old_keys


def test_health_exempt_still_accessible(tmp_tenancy_db, client, monkeypatch):
    old_auth = settings.AUTH_ENFORCEMENT
    try:
        monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
        resp = client.get("/api/health")
        assert resp.status_code == 200
    finally:
        settings.AUTH_ENFORCEMENT = old_auth


def test_anonymous_development_requests_retains_behavior(tmp_tenancy_db, client, monkeypatch):
    old_auth = settings.AUTH_ENFORCEMENT
    try:
        monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", False)
        resp = client.get("/api/health")
        assert resp.status_code == 200
    finally:
        settings.AUTH_ENFORCEMENT = old_auth


def test_concurrent_different_orgs_no_leak(tmp_tenancy_db, client, monkeypatch):
    old_auth = settings.AUTH_ENFORCEMENT
    old_keys = getattr(settings, "API_KEYS", None)
    try:
        monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
        monkeypatch.setattr(settings, "API_KEYS", ["key111111111111", "key222222222222"])
        secrets._current = None
        secrets._configured = False
        org1 = tmp_tenancy_db.create_organization("OrgA")
        org2 = tmp_tenancy_db.create_organization("OrgB")
        tmp_tenancy_db.create_membership(org1["org_id"], auth.fingerprint("key111111111111"))
        tmp_tenancy_db.create_membership(org2["org_id"], auth.fingerprint("key222222222222"))
        
        results = {}
        lock = threading.Lock()
        
        async def _ctx_a(request: Request):
            return JSONResponse({"org_id": getattr(request.state, "org_id", None)})
        
        async def _ctx_b(request: Request):
            return JSONResponse({"org_id": getattr(request.state, "org_id", None)})
        
        _add_route("/api/_test_ctx_a", _ctx_a)
        _add_route("/api/_test_ctx_b", _ctx_b)
        try:
            def make_req_a():
                resp = client.get("/api/_test_ctx_a", headers={"X-AEGIS-Key": "key111111111111"})
                with lock:
                    results["a"] = resp.json().get("org_id")
            
            def make_req_b():
                resp = client.get("/api/_test_ctx_b", headers={"X-AEGIS-Key": "key222222222222"})
                with lock:
                    results["b"] = resp.json().get("org_id")
            
            t1 = threading.Thread(target=make_req_a)
            t2 = threading.Thread(target=make_req_b)
            t1.start()
            t2.start()
            t1.join()
            t2.join()
            assert results.get("a") == org1["org_id"]
            assert results.get("b") == org2["org_id"]
            assert results.get("a") != results.get("b")
        finally:
            _remove_route("/api/_test_ctx_a")
            _remove_route("/api/_test_ctx_b")
    finally:
        settings.AUTH_ENFORCEMENT = old_auth
        if old_keys is not None:
            settings.API_KEYS = old_keys


def test_production_route_api_sessions_no_membership_rejected(tmp_tenancy_db, client, monkeypatch):
    old_auth = settings.AUTH_ENFORCEMENT
    old_keys = getattr(settings, "API_KEYS", None)
    routes_before = list(server.app.router.routes)
    try:
        monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
        monkeypatch.setattr(settings, "API_KEYS", ["testkey777777777"])
        secrets._current = None
        secrets._configured = False
        executed = {"called": False}
        
        # Add a handler for /api/sessions
        from fastapi import Request
        from fastapi.responses import JSONResponse
        async def _sessions_handler(request: Request):
            executed["called"] = True
            return JSONResponse({"sessions": []})
        from starlette.routing import Route
        route = Route("/api/sessions", _sessions_handler, methods=["GET"])
        server.app.router.routes.insert(0, route)
        try:
            resp = client.get("/api/sessions", headers={"X-AEGIS-Key": "testkey777777777"})
            assert resp.status_code == 403
            assert executed["called"] is False
        finally:
            # Remove only this exact route object
            try:
                server.app.router.routes.remove(route)
            except ValueError:
                server.app.router.routes = [r for r in server.app.router.routes if r is not route]
            # Preserve original route list
            assert server.app.router.routes == routes_before
    finally:
        settings.AUTH_ENFORCEMENT = old_auth
        if old_keys is not None:
            settings.API_KEYS = old_keys


def test_production_route_api_sessions_with_membership_succeeds(tmp_tenancy_db, client, monkeypatch):
    old_auth = settings.AUTH_ENFORCEMENT
    old_keys = getattr(settings, "API_KEYS", None)
    routes_before = list(server.app.router.routes)
    try:
        monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
        monkeypatch.setattr(settings, "API_KEYS", ["testkey888888888"])
        secrets._current = None
        secrets._configured = False
        org = tmp_tenancy_db.create_organization("OrgProd")
        fp = auth.fingerprint("testkey888888888")
        tmp_tenancy_db.create_membership(org["org_id"], fp, role="member")
        executed = {"called": False}
        
        from fastapi import Request
        from fastapi.responses import JSONResponse
        from aegis.web import auth as auth_mod
        async def _sessions_handler(request: Request):
            executed["called"] = True
            return JSONResponse({
                "sessions": [],
                "org_id": getattr(request.state, "org_id", None),
                "membership_id": getattr(request.state, "membership_id", None),
                "role": getattr(request.state, "org_role", None),
            })
        from starlette.routing import Route
        route = Route("/api/sessions", _sessions_handler, methods=["GET"])
        server.app.router.routes.insert(0, route)
        try:
            resp = client.get("/api/sessions", headers={"X-AEGIS-Key": "testkey888888888"})
            assert resp.status_code == 200
            data = resp.json()
            assert data["org_id"] == org["org_id"]
            assert data["role"] == "member"
            assert executed["called"] is True
        finally:
            try:
                server.app.router.routes.remove(route)
            except ValueError:
                server.app.router.routes = [r for r in server.app.router.routes if r is not route]
            assert routes_before == server.app.router.routes
    finally:
        settings.AUTH_ENFORCEMENT = old_auth
        if old_keys is not None:
            settings.API_KEYS = old_keys


def test_unexpected_resolver_exception_returns_500(tmp_tenancy_db, client, monkeypatch):
    old_auth = settings.AUTH_ENFORCEMENT
    old_keys = getattr(settings, "API_KEYS", None)
    try:
        monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
        monkeypatch.setattr(settings, "API_KEYS", ["testkey999999999"])
        secrets._current = None
        secrets._configured = False
        # Create membership so it goes through resolution path
        org = tmp_tenancy_db.create_organization("OrgBad")
        fp = auth.fingerprint("testkey999999999")
        tmp_tenancy_db.create_membership(org["org_id"], fp)
        executed = {"called": False}
        
        from fastapi import Request
        from fastapi.responses import JSONResponse
        async def _bad_handler(request: Request):
            executed["called"] = True
            return JSONResponse({"ok": True})
        _add_route("/api/_test_bad_resolver", _bad_handler)
        try:
            # Monkeypatch resolve to raise unexpected error
            import aegis.tenancy.context as tenancy_context
            def bad_resolve(req):
                raise RuntimeError("unexpected")
            monkeypatch.setattr(tenancy_context, "resolve_org_context", bad_resolve)
            resp = client.get("/api/_test_bad_resolver", headers={"X-AEGIS-Key": "testkey999999999"})
            assert resp.status_code == 500
            assert executed["called"] is False
        finally:
            _remove_route("/api/_test_bad_resolver")
    finally:
        settings.AUTH_ENFORCEMENT = old_auth
        if old_keys is not None:
            settings.API_KEYS = old_keys


def test_resolver_import_failure_returns_500_no_handler(tmp_tenancy_db, client, monkeypatch):
    old_auth = settings.AUTH_ENFORCEMENT
    old_keys = getattr(settings, "API_KEYS", None)
    try:
        monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
        monkeypatch.setattr(settings, "API_KEYS", ["testkeyimpfail123"])
        secrets._current = None
        secrets._configured = False
        executed = {"called": False}
        
        async def _imp_handler(request: Request):
            executed["called"] = True
            return JSONResponse({"ok": True})
        _add_route("/api/_test_impfail", _imp_handler)
        try:
            import sys
            # Make import fail
            import builtins
            real_import = builtins.__import__
            def fake_import(name, *args, **kwargs):
                if name == 'aegis.tenancy.context' or name.startswith('aegis.tenancy.context'):
                    raise ImportError("No module named 'aegis.tenancy.context'")
                return real_import(name, *args, **kwargs)
            monkeypatch.setattr(builtins, '__import__', fake_import)
            resp = client.get("/api/_test_impfail", headers={"X-AEGIS-Key": "testkeyimpfail123"})
            assert resp.status_code == 500
            assert executed["called"] is False
            assert "traceback" not in resp.text.lower()
        finally:
            _remove_route("/api/_test_impfail")
    finally:
        settings.AUTH_ENFORCEMENT = old_auth
        if old_keys is not None:
            settings.API_KEYS = old_keys


def test_tenancy_store_failure_during_resolution_returns_500_no_handler(tmp_tenancy_db, client, monkeypatch):
    old_auth = settings.AUTH_ENFORCEMENT
    old_keys = getattr(settings, "API_KEYS", None)
    try:
        monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
        monkeypatch.setattr(settings, "API_KEYS", ["testkeystorefail1"])
        secrets._current = None
        secrets._configured = False
        executed = {"called": False}
        
        async def _store_handler(request: Request):
            executed["called"] = True
            return JSONResponse({"ok": True})
        _add_route("/api/_test_storefail", _store_handler)
        try:
            # Make store fail
            import aegis.tenancy.context as tenancy_context
            def bad_resolve(req):
                raise OSError("database unavailable")
            monkeypatch.setattr(tenancy_context, "resolve_org_context", bad_resolve)
            resp = client.get("/api/_test_storefail", headers={"X-AEGIS-Key": "testkeystorefail1"})
            assert resp.status_code == 500
            assert executed["called"] is False
            assert "traceback" not in resp.text.lower()
            assert "database" not in resp.text.lower() or resp.json().get("detail") == "Internal Server Error"
        finally:
            _remove_route("/api/_test_storefail")
    finally:
        settings.AUTH_ENFORCEMENT = old_auth
        if old_keys is not None:
            settings.API_KEYS = old_keys
