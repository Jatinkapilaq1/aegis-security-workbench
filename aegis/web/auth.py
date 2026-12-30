"""PR-SEC-02 authentication + session ownership (docs/specs/auth_session_ownership_contract_v1.md).

Identity is derived exclusively from the presented credential (constant-time verified
API key); never from client-supplied identity/owner fields or the session id. Access to
a session is granted by `authenticated identity` AND `ownership match` — session-id
entropy is defense-in-depth only, never an authorization mechanism.

The AuthMiddleware (pure-ASGI, like RequestContextMiddleware) gates every protected
route with 401 when enforcement is on and records the resolved identity into
`scope["state"]["identity"]`; handlers read it via `current_identity(request)`. When
enforcement is off (the development default), every request is identity "anonymous"
and behavior is byte-identical to pre-PR-SEC-02.
"""
import hashlib
import json
import secrets

from config import settings
from aegis import secrets as secrets_store
from aegis.observability import log as log_mod
from aegis.observability import audit as audit_mod
from aegis.security import ratelimit as rate_mod
from aegis.web import browser_auth

ANONYMOUS = "anonymous"
_LOGIN_PATH = "/api/auth/session"

# Exact-path exemptions only. A prefix exemption would automatically make future
# sensitive health/metrics subpaths public (F1-03). `/api/metrics/client` is intentionally
# public-by-design: it increments an aggregate counter and ignores client session ids.
# `/api/local-agent/results` and `/api/local-agent/jobs` use a separate enrolled-agent
# HMAC credential in the route handler; no broad /api/local-agent/* or /api/agents/*
# prefix is exempt. `/api/auth/session` is the browser login/logout endpoint itself: it
# must be reachable without a credential (login) and it verifies/revokes the cookie it is
# given (logout), so it cannot require the cookie gate it implements.
_EXEMPT_EXACT = frozenset({
    "/api/health",
    "/api/health/dependencies",
    "/api/ready",
    "/api/metrics",
    "/api/metrics/client",
    "/api/local-agent/results",
    "/api/local-agent/jobs",
    "/api/auth/session",
})
_PROTECTED_EXACT = ("/turn", "/stop")
# RFC 7235 challenge on every 401 response, including handler-level credential failures.
UNAUTHORIZED_HEADERS = {"WWW-Authenticate": 'Bearer realm="aegis"'}


def fingerprint(key):
    """Deterministic identity id for a key: first 16 hex chars of sha256(key).

    Used in records/audits/ownership; the raw key is never stored or logged."""
    return hashlib.sha256((key or "").encode("utf-8")).hexdigest()[:16]


def effective_owner(session):
    """The session's effective owner; ownerless (legacy) sessions resolve to
    "anonymous". In anonymous mode every identity is "anonymous" so all sessions match;
    under enforcement no keyed identity equals "anonymous", so unowned sessions are
    unreachable (fail-closed)."""
    return getattr(session, "owner", None) or ANONYMOUS


_UNKNOWN_ORG_VALUES = frozenset({"", "none", "null", "unknown", "anonymous"})


def normalize_org_id(value):
    """Server-side org id normalization. Missing/empty/sentinel values mean UNKNOWN.

    Kept local to avoid a driver/auth import cycle; the vocabulary matches
    `aegis.web.driver.normalize_org_id`.
    """
    if value is None:
        return None
    text = str(value).strip()
    return None if text.lower() in _UNKNOWN_ORG_VALUES else text


def effective_org(session):
    """The session's persisted organization id, or None for legacy/unknown ownership.

    None is never auto-assigned to a current organization; organization-scoped
    authorization requires an exact, server-resolved match.
    """
    if session is None:
        return None
    return normalize_org_id(getattr(session, "org_id", None))


def is_protected(path):
    """Protected surface (§4.4): every /api/* route except the exact documented
    exemptions, plus /turn and /stop. Everything else is static frontend."""
    path = (path or "").split("?", 1)[0]
    if path in _EXEMPT_EXACT:
        return False
    if path in _PROTECTED_EXACT:
        return True
    return path.startswith("/api/")


def presented_key_from_scope(scope):
    """Read the presented credential from the ASGI headers: `Authorization: Bearer <key>`
    or `X-AEGIS-Key: <key>`. Returns "" when absent or malformed."""
    for name, value in scope.get("headers", []):
        name = name.lower()
        if name == b"authorization":
            raw = value.decode("latin-1").strip()
            if raw.lower().startswith("bearer "):
                return raw[7:].strip()
        elif name == b"x-aegis-key":
            return value.decode("latin-1").strip()
    return ""


def cookie_token_from_scope(scope):
    """The browser-session token from the Cookie header, or "" when absent."""
    for name, value in scope.get("headers", []):
        if name.lower() == b"cookie":
            return browser_auth.token_from_cookie_header(value.decode("latin-1"))
    return ""


def resolve_credential(scope):
    """Resolve `(identity, source)` from the presented credential.

    `source` is one of:
    - ``"header"``: a verified `Authorization: Bearer` / `X-AEGIS-Key` API key.
    - ``"cookie"``: a verified browser-session cookie (P3-01); unsafe methods require a
      matching CSRF token (enforced by the middleware).
    - ``"anonymous"``: enforcement is off (development default).
    - ``None``: enforcement is on and no valid credential was presented.

    Identity is always the server-derived key fingerprint, never a client claim.
    """
    if not settings.AUTH_ENFORCEMENT:
        return ANONYMOUS, "anonymous"
    presented = presented_key_from_scope(scope)
    if presented:
        for key in secrets_store.api_keys():
            if secrets.compare_digest(presented.encode("utf-8"), key.encode("utf-8")):
                return fingerprint(key), "header"
        return None, None
    token = cookie_token_from_scope(scope)
    if token:
        payload = browser_auth.verify(token)
        if payload is not None:
            return payload.get("sub"), "cookie"
    return None, None


def identity_from_scope(scope):
    """Server-side identity resolution from the credential. Returns the verified identity,
    or None when enforcement is on and no valid credential was presented. When
    enforcement is off, always returns "anonymous"."""
    return resolve_credential(scope)[0]


def csrf_valid_from_scope(scope):
    """True when a cookie-authenticated unsafe request carries the matching CSRF token."""
    presented = ""
    for name, value in scope.get("headers", []):
        if name.lower() == b"x-aegis-csrf":
            presented = value.decode("latin-1").strip()
            break
    return browser_auth.csrf_valid(cookie_token_from_scope(scope), presented)


def current_identity(request):
    """Identity recorded for the current request by AuthMiddleware. Defaults to
    "anonymous" (also the value in anonymous mode)."""
    try:
        return getattr(request.state, "identity", None) or ANONYMOUS
    except Exception:
        return ANONYMOUS


def current_auth_source(request):
    """How the current request authenticated: "header", "cookie", "anonymous" or None."""
    try:
        return getattr(request.state, "auth_source", "anonymous")
    except Exception:
        return "anonymous"


def authfail_denial(scope):
    """Return an AbuseDenied for a handler-level credential failure, or None.

    AuthMiddleware already applies this bucket to middleware denials. Handlers that
    authenticate with a different credential (browser login API key, enrolled local
    agent HMAC key) must feed the same bucket, otherwise repeated invalid credentials
    never escalate from 401 to 429. A limiter backend failure is re-raised as the
    documented generic 503 so callers fail closed.
    """
    if not rate_mod.limiter.active:
        return None
    source = rate_mod.source_key(scope)
    retry = rate_mod.limiter.check_authfail(source)
    if retry is None:
        return None
    audit_mod.append("auth.authfail_throttled", outcome="denied",
                     fields={"path": scope.get("path", ""), "action": "authfail"})
    return rate_mod.AbuseDenied(
        429, "authfail", "authfail", "source", source, retry)


def enforce_exempt_route_limit(scope, action="default"):
    """Apply coarse abuse control to exact middleware-exempt routes.

    `/api/auth/session` still receives coarse middleware limiting; the local-agent
    result/job paths are exempt from AuthMiddleware because they use enrolled-agent
    HMAC credentials, so they must apply the same source-keyed default budget in-handler.
    """
    if not rate_mod.limiter.active:
        return
    rate_mod.limiter.check_rate(
        action, ANONYMOUS, rate_mod.source_key(scope), keyed_by="source")


class AuthMiddleware:
    """Pure-ASGI authn gate (§4.4) + identity recording (§5).

    Runs inside RequestContextMiddleware (registered first, so it is inner): request_id
    is already set when a denial is audited, and request.completed observes the 401.

    Deliberately NOT BaseHTTPMiddleware — never buffers or consumes the SSE
    StreamingResponse body. Only inspects scope headers and writes the identity into
    scope state; ownership decisions stay in the route handlers (§5.3).
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            # Internal ASGI lifecycle, not a client surface. The lifespan itself runs
            # the deployment/secrets/storage guards; it must never be auth-gated.
            await self.app(scope, receive, send)
            return
        if scope["type"] != "http":
            # Fail closed for future client-capable non-HTTP ASGI surfaces (e.g.
            # WebSocket). There are no such routes today, so this is defensive only:
            # an unauthenticated upgrade must never reach the application merely
            # because it is not HTTP.
            if settings.AUTH_ENFORCEMENT:
                await self._deny_non_http(scope, send)
            else:
                await self.app(scope, receive, send)
            return
        secrets_store.maybe_reload()
        identity = ANONYMOUS
        auth_source = "anonymous"
        path = scope.get("path", "")
        method = str(scope.get("method", "GET")).upper()
        is_login = path == _LOGIN_PATH
        protected = is_protected(path)
        if settings.AUTH_ENFORCEMENT and (protected or is_login):
            # The login/logout endpoint is exempt from the credential requirement, but a
            # cookie presented to it is still resolved (so GET can report session state and
            # DELETE can revoke). A missing/invalid credential is only fatal off that path.
            identity, auth_source = resolve_credential(scope)
            if identity is None:
                if is_login:
                    identity, auth_source = ANONYMOUS, "anonymous"
                else:
                    await self._deny(scope, send)
                    return
            # P3-01: a cookie credential is ambient, so unsafe methods additionally require
            # the CSRF token issued with the cookie. Header-key clients are unaffected, and
            # login itself (POST with the key in the body) does not rely on the cookie.
            if auth_source == "cookie" and browser_auth.unsafe_method(method) \
                    and not (is_login and method == "POST") \
                    and not csrf_valid_from_scope(scope):
                await self._deny_csrf(scope, send, identity)
                return
        scope.setdefault("state", {})["identity"] = identity
        scope.setdefault("state", {})["auth_source"] = auth_source
        # Tenancy resolution from authenticated identity (server-side only). Login POST is
        # about establishing the credential, so org resolution runs for protected routes and
        # for the session-state GET only.
        if getattr(settings, "AUTH_ENFORCEMENT", False) and identity != ANONYMOUS \
                and (protected or (is_login and method == "GET")):
            try:
                from starlette.requests import Request as StarletteRequest
                req = StarletteRequest(scope)
                try:
                    try:
                        from aegis.tenancy.context import resolve_org_context as _resolve_org_context
                    except Exception:
                        raise
                    org_ctx = _resolve_org_context(req)
                    scope["state"]["org_id"] = org_ctx.get("org_id")
                    scope["state"]["membership_id"] = org_ctx.get("membership_id")
                    scope["state"]["org_role"] = org_ctx.get("role")
                    scope["state"]["org_anonymous"] = bool(org_ctx.get("anonymous", False))

                    # Runtime tenancy/RBAC consistency (production default, explicit
                    # opt-in elsewhere). This is authorization, not authentication:
                    # identity was already verified above, so a disagreement is a
                    # generic 403 before any handler runs. No raw key is logged.
                    from aegis.tenancy import runtime as _tenancy_runtime
                    if _tenancy_runtime.enabled():
                        problem = _tenancy_runtime.check_request_role(
                            identity, org_ctx.get("role"),
                            membership_id=org_ctx.get("membership_id"),
                            org_id=org_ctx.get("org_id"),
                        )
                        if problem:
                            try:
                                _tenancy_runtime.record_denial(
                                    problem, path=path, identity=identity,
                                    org_id=org_ctx.get("org_id"))
                            except Exception:
                                log_mod.emit(
                                    "aegis.web.auth",
                                    "tenancy.role_consistency.audit_failed",
                                    "tenancy consistency denial could not be audited",
                                    fields={"path": path, "identity": identity})
                                body = b'{"detail": "Internal Server Error"}'
                                await AuthMiddleware._send_json(send, 500, body)
                                return
                            log_mod.emit(
                                "aegis.web.auth",
                                "tenancy.role_consistency.denied",
                                "tenancy and secrets roles disagree",
                                fields={"path": path, "identity": identity,
                                        "reason": problem.get("reason")})
                            body = b'{"detail": "Forbidden"}'
                            await AuthMiddleware._send_json(send, 403, body)
                            return
                except Exception as e:
                    from aegis.tenancy import AmbiguousMembership, MembershipNotFound, DisabledOrganization, DisabledMembership, TenancyError
                    if isinstance(e, (AmbiguousMembership, MembershipNotFound, DisabledOrganization, DisabledMembership)):
                        body = b'{"detail": "Forbidden"}'
                        await AuthMiddleware._send_json(send, 403, body)
                        return
                    elif isinstance(e, TenancyError):
                        body = b'{"detail": "Forbidden"}'
                        await AuthMiddleware._send_json(send, 403, body)
                        return
                    else:
                        log_mod.emit("aegis.web.auth", "tenancy.resolution.failed", "tenancy resolution failed",
                                     fields={"path": path})
                        body = b'{"detail": "Internal Server Error"}'
                        await AuthMiddleware._send_json(send, 500, body)
                        return
            except Exception:
                log_mod.emit("aegis.web.auth", "tenancy.resolution.failed", "tenancy resolution failed",
                             fields={"path": path})
                body = b'{"detail": "Internal Server Error"}'
                await AuthMiddleware._send_json(send, 500, body)
                return
        # PR-SEC-04 coarse limiting (§4.5.1): auth precedes rate limiting, so this runs
        # only after a successful authn gate; identity is resolved before any budget
        # consumption. Expensive classes are checked in-handler after ownership.
        if rate_mod.limiter.active:
            try:
                rate_mod.limiter.evaluate_coarse(scope, identity)
            except rate_mod.AbuseDenied as exc:
                await AuthMiddleware._send_json(send, exc.status, exc.payload, exc.headers)
                return
        await self.app(scope, receive, send)

    @staticmethod
    def _safe_denial_audit(event, *, actor=None, fields=None):
        """S7-A02: emit denial audit without overriding deterministic 401/403 status."""
        try:
            audit_mod.append(event, actor=actor, outcome="denied", fields=fields or {})
        except Exception as exc:
            log_mod.emit("aegis.web.auth", "audit.append_failed",
                         "audit append failed during auth denial",
                         fields={"event": event, "error": type(exc).__name__})

    @staticmethod
    async def _deny(scope, send):
        log_mod.emit("aegis.web.auth", "auth.denied", "authentication denied",
                     fields={"identity": None, "path": scope.get("path", ""),
                             "reason": "missing or invalid credential"})
        AuthMiddleware._safe_denial_audit(
            "auth.denied",
            fields={"path": scope.get("path", ""),
                    "reason": "missing or invalid credential"},
        )
        # PR-SEC-04 authfail bucket: an ordinary miss stays 401; a source flooding
        # authn failures is throttled to 429 once its authfail budget is exhausted.
        try:
            denial = authfail_denial(scope)
        except rate_mod.AbuseDenied as exc:
            # Critical path: limiter backend failure fails closed with a generic 503.
            await AuthMiddleware._send_json(send, exc.status, exc.payload, exc.headers)
            return
        if denial is not None:
            log_mod.emit("aegis.security.ratelimit", "abuse.authfail",
                         "authentication failure flood throttled",
                         fields={"source": rate_mod.source_display(scope),
                                 "retry_after": denial.retry_after})
            await AuthMiddleware._send_json(
                send, denial.status, denial.payload, denial.headers)
            return
        body = b'{"detail": "Unauthorized"}'
        await AuthMiddleware._send_json(send, 401, body, UNAUTHORIZED_HEADERS)

    @staticmethod
    async def _deny_non_http(scope, send):
        """Deny non-HTTP ASGI scopes under enforcement without touching the app."""
        log_mod.emit("aegis.web.auth", "auth.denied", "non-HTTP scope denied",
                     fields={"identity": None, "scope_type": scope.get("type"),
                             "path": scope.get("path", ""),
                             "reason": "non-HTTP scope requires explicit authentication"})
        AuthMiddleware._safe_denial_audit(
            "auth.denied",
            fields={"path": scope.get("path", ""),
                    "scope_type": scope.get("type"),
                    "reason": "non-HTTP scope requires explicit authentication"},
        )
        if scope.get("type") == "websocket":
            await send({"type": "websocket.close", "code": 1008,
                        "reason": "authentication required"})

    @staticmethod
    async def _deny_csrf(scope, send, identity):
        log_mod.emit("aegis.web.auth", "csrf.denied", "csrf token missing or invalid",
                     fields={"identity": identity, "path": scope.get("path", ""),
                             "method": scope.get("method", "")})
        AuthMiddleware._safe_denial_audit(
            "auth.csrf_denied",
            actor=identity,
            fields={"path": scope.get("path", ""),
                    "method": scope.get("method", "")},
        )
        body = b'{"detail": "CSRF token missing or invalid"}'
        await AuthMiddleware._send_json(send, 403, body)

    @staticmethod
    async def _send_json(send, status, payload, headers=None):
        if isinstance(payload, dict):
            payload = json.dumps(payload).encode("utf-8")
        response_headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(payload)).encode("ascii")),
        ]
        for name, value in (headers or {}).items():
            response_headers.append((name.lower().encode("ascii"), value.encode("ascii")))
        await send({
            "type": "http.response.start",
            "status": status,
            "headers": response_headers,
        })
        await send({"type": "http.response.body", "body": payload})
