import asyncio
import json
import os
import re
import threading
import time
import uuid as _uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from fastapi import Body, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from config import settings
from aegis import ui
from aegis import storage
from aegis.reasoning.llm import LLM, _server_reachable as _llm_probe
from aegis.reasoning.prompt_guard import GUARD_INSTRUCTION, wrap_untrusted
from aegis.web.driver import (REGISTRY, _evidence_projection, _graph_projection,
                              lookup_session)
from aegis.intel import proof as proof_mod
from aegis.intel import visual as visual_mod
from aegis.intel import casefile as casefile_mod
from aegis.intel import engagement as engagement_mod
from aegis.intel import evidence as evidence_mod
from aegis.intel import api as intel_api
from aegis.intel import verification as verification_mod
from aegis.reporting import composition as composition_mod
from aegis.rendering import pdf as renderer_mod
from aegis.web import bus
from aegis.compliance import map_findings, classify
from aegis.fixes import FIX_KB, generate_fix
from aegis.reporting import report as report_mod
from aegis.reporting import eligibility as report_eligibility
from aegis.reporting import session_state as report_state
from aegis.artifacts import REGISTRY as artifact_registry
from aegis.commands import (IntentRouter, classify as _classify,
                             resolve_explicit_bound_action,
                             resolve_bound_evidence_request)
from aegis.commands.registry import intent_names as _intent_names
from aegis import capabilities as capabilities_mod
from aegis import participants as participants_mod
from aegis.context import ContextResolver
from aegis.conversation import TurnWorker
from aegis.conversation import plan as plan_mod
from aegis.conversation.interrupt import derive_thread_state
from aegis.reasoning import freshness
from aegis.observability import get_logger, setup as obs_setup, shutdown as obs_shutdown
from aegis.observability import alert as obs_alert
from aegis.observability import audit as audit_mod
from aegis.observability.middleware import RequestContextMiddleware
from aegis.observability.trace import get_request_id
from aegis.security import targets as target_auth
from aegis.security import ratelimit as rate_mod
from aegis.security import rbac as rbac_mod
from aegis.security import deployment as deploy_mod
from aegis.security.runtime_policy import authorize_tool_action
from aegis.web import auth as auth_mod
from aegis.web import browser_auth
from aegis.web.action_context import bound_request, register_policy
from aegis import secrets as secrets_store
from aegis.execution import EXECUTIONS
from aegis.local_agent import AgentStore, JobEnvelope, ResultEnvelope, ProtocolError
from aegis.local_agent import secretstore
from aegis.local_agent.lazy import LazyStore
from aegis.local_agent.protocol import new_nonce, new_secret
from aegis.local_agent.worker import ALLOWED_CAPABILITIES, TARGET_CHANGING_CAPABILITIES
from aegis import __version__ as _VERSION
from aegis import APP_NAME, APP_TAGLINE
# P15-06: read-only pack assessment endpoint (see
# docs/fabric_phase_15_multi_domain_security_packs_status.md §12). The catalog
# supplies the fabric's declared capability contracts so member domains are
# derived, never caller-asserted; the app entry point stays the only supported
# way to make a pack claim.
from aegis.fabric.pack_capability_catalog import build_pack_capability_registry
from aegis.fabric.records import CrossSessionError
from aegis.fabric.security_pack import (
    PackBindingError,
    PackSpec,
    PackValidationError,
)
from aegis.fabric.security_pack_app import (
    PackSessionError,
    assess_pack_for_session,
    pack_claim_record,
)

_log = get_logger(__name__)

# PR-6 OBS-3: process uptime for the separate dependency/storage surface.
_PROCESS_STARTED = time.time()
# Consecutive-down probe counters for the `health.dependency_down` alert condition.
_DEP_DOWN = {}


def _print_startup_banner():
    """Print a human-readable startup banner to stdout after all validation succeeds."""
    production = getattr(settings, "AEGIS_ENV", "development") == "production"
    mode = "production" if production else "development"
    host = settings.BIND_HOST
    port = settings.BIND_PORT

    if host in ("0.0.0.0", ""):
        browser_host = "127.0.0.1"
    else:
        browser_host = host

    llm_label = settings.LLM_PROVIDER.title()
    if settings.LLM_PROVIDER == "ollama":
        llm_label += f" ({settings.LLM_MODEL})"
    llm_status = "reachable" if _llm.enabled else "unreachable (offline mock mode)"
    llm_hint = "" if _llm.enabled else "  Run 'python web.py --check' for diagnostics"

    if production:
        security = "enforced"
    else:
        security = "development safeguards"

    lines = [
        "",
        "  +=====================================================+",
        "  |                      AEGIS                          |",
        "  |          AI-Native Security Assessment              |",
        "  +=====================================================+",
        "",
        f"  Version     : {_VERSION}",
        f"  Mode        : {mode}",
        f"  Workspace   : http://{browser_host}:{port}",
        f"  API         : http://{browser_host}:{port}/api",
        f"  Data        : {settings.DATA_DIR}",
        f"  LLM         : {llm_label} ({llm_status})",
        f"  Security    : {security}",
        f"  Status      : Ready",
    ]
    if llm_hint:
        lines.append(f"  Hint        : {llm_hint}")
    lines += [
        "",
        f"  Open the workspace in your browser:",
        f"  http://{browser_host}:{port}",
        "",
    ]
    print("\n".join(lines), flush=True)


def _iso_now():
    return datetime.now(tz=timezone.utc) \
        .isoformat(timespec="milliseconds").replace("+00:00", "Z")


@asynccontextmanager
async def _lifespan(app):
    """PR-4 storage contract v1 (SR-1): single-writer ownership of the data dir for the
    lifetime of the server; released on clean shutdown. Per-process reentrant, so the
    TestClient lifespan cycles used by the regression floor are no-ops in one process.

    PR-6 (OBS-2/OBS-8): logging is configured here (env-driven), startup/shutdown and
    the storage-lock lifecycle emit structured records. PR-SEC-03 §5.4: the secrets
    startup guard runs after logging is wired so a production refusal is audited; it
    raises (process refuses to bind) when the configuration is unsafe.

    PR-SEC-08: production deployment validation (D-03) runs after secrets, refuses
    to boot when mandatory security controls are disabled. Startup banner (D-11)
    logs deployment mode. Graceful shutdown (D-09) cancels active scans and signals
    SSE clients."""
    obs_setup()
    # A new lifespan cycle must not inherit a previous shutdown signal (D-09).
    # This is a lifecycle reset, not a test-only workaround: repeated start/stop
    # cycles in one process must reopen SSE streams normally.
    bus.reset_shutdown()

    # D-11: startup banner — always logged for operator visibility
    deploy_mod.log_startup_banner()

    _log.info("server.started", "server started", {})
    try:
        secrets_store.startup_validate()
    except Exception as exc:
        _log.error("secrets.startup.refused", "secrets startup guard refused",
                   {"error": str(exc)})
        raise

    # D-03: production deployment validation (fail-closed)
    try:
        deploy_mod.validate_and_enforce()
    except deploy_mod.DeploymentStartupError as exc:
        _log.error("deployment.startup.refused", "deployment startup refused",
                   {"error": str(exc)})
        raise

    # Tenancy preflight (production fail-closed): DB schema, bootstrap admin and
    # secrets/tenancy role agreement. Read-only and a no-op in development.
    try:
        from aegis.tenancy import preflight as tenancy_preflight
        tenancy_preflight.validate_and_enforce()
    except tenancy_preflight.TenancyPreflightError as exc:
        _log.error("tenancy.startup.refused", "tenancy startup preflight refused",
                   {"error": str(exc)})
        raise

    # Mission 6: restart-time audit authenticity gate. A restored ledger must agree
    # with its externally retained authenticated anchor before the server accepts work.
    # Read-only; fail closed in production or when explicitly required. Diagnostics
    # carry only the reason/key version, never key material or anchor contents.
    try:
        anchor_status = audit_mod.verify_ledger()
        required = getattr(settings, "AUDIT_ANCHOR_REQUIRE_AUTHENTICITY", False)
        if required and not anchor_status["ok"]:
            raise ValueError(
                "audit anchor verification failed at startup: "
                + str(anchor_status["reason"]))
        _log.info("audit.startup.verified", "audit anchor checked at startup",
                  {"reason": anchor_status["reason"],
                   "anchor_trust": anchor_status["anchor_trust"],
                   "anchor_key_version": anchor_status.get("anchor_key_version")})
    except Exception as exc:
        _log.error("audit.startup.refused", "audit authenticity startup gate refused",
                   {"error": str(exc)})
        raise

    lock_acquired = False
    try:
        storage.acquire(settings.DATA_DIR)
        lock_acquired = True
        _log.info("storage.lock.acquired", "storage lock acquired",
                  {"data_dir": str(settings.DATA_DIR)})
    except storage.WriterLockError as exc:
        _log.error("storage.lock.refused", "storage lock refused",
                   {"data_dir": str(settings.DATA_DIR), "error": str(exc)})
        raise

    try:
        # Mission 6.1: if a previous process was killed during restore, finish the
        # rollback under the single-writer lock before any backend store opens.
        from aegis.storage import backup as backup_mod
        recovery = backup_mod.recover_interrupted_restore(settings.DATA_DIR)
        if recovery["recovered"]:
            _log.warning("backup.restore.recovered_at_startup",
                         "interrupted restore rolled back at startup",
                         {"rollback": recovery["rollback"],
                          "quarantine": recovery["quarantine"]})

        # Only now may backend stores open their databases. A test-supplied store has no
        # initialize hook and is already fully constructed, so leave it untouched.
        if hasattr(AGENT_STORE, "initialize"):
            AGENT_STORE.initialize()

        # Restart recovery: sweep per-scan workdirs whose owning session no longer exists
        # (a crash between workdir creation and the first persist leaves an orphan nothing
        # else ever cleans). Runs under the storage single-writer lock, keeps every known
        # session, and is guarded to strict containment: only when SCAN_WORKDIR lives
        # inside the owned DATA_DIR may it be swept — a relocated/isolated data dir must
        # never sweep the real product scan_tmp. Never fatal to startup.
        try:
            from pathlib import Path as _Path
            from aegis.intel.engines import sweep_orphan_scan_workdirs
            scan_root = _Path(settings.SCAN_WORKDIR).resolve()
            data_root = _Path(settings.DATA_DIR).resolve()
            if data_root in scan_root.parents:
                keep = set(getattr(REGISTRY, "sessions", None) or {})
                removed = sweep_orphan_scan_workdirs(keep)
                if removed:
                    _log.info("scan.workdirs.swept", "removed orphan scan workdirs",
                              {"count": len(removed), "removed": removed[:20]})
        except Exception as exc:
            _log.warning("scan.workdirs.sweep_failed", "orphan workdir sweep failed",
                         {"error": str(exc)})

        # Startup banner — printed after all validation succeeds
        _print_startup_banner()

        try:
            yield
        finally:
            # D-09: graceful shutdown — cancel active scans and signal SSE clients
            _graceful_shutdown()
    finally:
        # SR-1: the lock belongs to the lifespan, including failed startup. A refusal
        # after acquire must never leave the single-writer slot occupied.
        if lock_acquired:
            _log.info("storage.lock.released", "storage lock released",
                      {"data_dir": str(settings.DATA_DIR)})
            storage.release(settings.DATA_DIR)
        _log.info("server.stopped", "server stopped", {})
        obs_shutdown()


def _graceful_shutdown():
    """D-09: graceful shutdown — cancel all active scans and signal SSE clients."""
    # Cancel all active scan sessions that have a live thread
    try:
        sessions = getattr(REGISTRY, "sessions", None)
        if sessions is None and hasattr(REGISTRY, "session"):
            s = getattr(REGISTRY, "session")
            sessions = {getattr(s, "sid", "unknown"): s} if s is not None else {}
        if sessions is None:
            sessions = {}
        sessions_iter = sessions.values() if hasattr(sessions, "values") else sessions
    except Exception:
        sessions_iter = []
    for session in list(sessions_iter):
        try:
            if getattr(session, "state") not in ("pending", "running"):
                continue
            thread = getattr(session, "thread", None)
            if thread is None or not thread.is_alive():
                continue
            try:
                execution = getattr(session, "execution", None)
                if execution is not None:
                    execution.cancel(reason="server shutting down")
                sid = getattr(session, "sid", "?")
                target = getattr(session, "target", "?")
                _log.info("shutdown.scan.cancelled", "cancelled scan on shutdown",
                          {"sid": sid, "target": target})
            except Exception as exc:
                _log.warning("shutdown.scan.cancel_failed",
                             "failed to cancel scan on shutdown",
                             {"error": str(exc)})
        except Exception:
            continue

    # Signal SSE clients via the event bus
    try:
        bus.shutdown_signal()
    except Exception as exc:
        _log.warning("shutdown.sse_signal_failed",
                     "failed to signal SSE clients", {"error": str(exc)})


app = FastAPI(title="AEGIS - AI Security Agent", lifespan=_lifespan)
# PR-SEC-02 (auth contract v1): AuthMiddleware is registered FIRST so it is INNER —
# RequestContextMiddleware (registered last = outermost) sets request_id and observes
# the 401. Pure-ASGI; never buffers SSE. Gate + identity recording only; ownership
# decisions live in the route handlers.
app.add_middleware(auth_mod.AuthMiddleware)
app.add_middleware(RequestContextMiddleware)

# D-06: CORS policy — configurable via AEGIS_CORS_ORIGINS. When unset, no CORS
# headers are sent (safe behind a reverse proxy). Production refuses wildcard.
_cors_origins = getattr(settings, "CORS_ORIGINS", "")
if _cors_origins:
    origins = [o.strip() for o in _cors_origins.split(",") if o.strip()]
    if origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=origins,
            allow_credentials=True,
            allow_methods=["*"],
            allow_headers=["*"],
        )


# --- Cache policy (dev vs prod) ------------------------------------------
# Development: no-cache → browser revalidates every request (no stale assets).
# Production:  sensible max-age for static assets; HTML always revalidates.
class _CacheMiddleware:
    """Starlette middleware that sets Cache-Control on static asset responses."""

    _DEV = "no-store, no-cache, must-revalidate"
    _PROD_HTML = "no-cache"
    _PROD_STATIC = "public, max-age=3600"

    def __init__(self, app):
        self.app = app
        self._dev = settings.AEGIS_ENV == "development"

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                path = scope.get("path", "")
                is_static = (path.startswith("/css/") or path.startswith("/js/")
                             or path.endswith(".js") or path.endswith(".css")
                             or path.startswith("/static/"))
                is_html = path == "/" or path.endswith(".html")
                is_asset = is_static or is_html

                if is_asset:
                    if self._dev:
                        cache = self._DEV
                    elif is_static:
                        cache = self._PROD_STATIC
                    else:
                        cache = self._PROD_HTML
                    hdrs = list(message.get("headers", []))
                    hdrs = [h for h in hdrs if h[0] != b"cache-control"]
                    hdrs.append((b"cache-control", cache.encode()))
                    message["headers"] = hdrs
            await send(message)

        await self.app(scope, receive, send_wrapper)

app.add_middleware(_CacheMiddleware)


@app.exception_handler(rate_mod.AbuseDenied)
async def _abuse_denied_handler(request, exc: rate_mod.AbuseDenied):
    """PR-SEC-04: uniform flat denial body for handler-raised denials. Middleware denials
    (coarse/authfail) are sent directly by AuthMiddleware; both paths carry Retry-After."""
    from fastapi.responses import JSONResponse
    return JSONResponse(status_code=exc.status, content=exc.payload, headers=exc.headers)

VALID_URL = re.compile(r"^https?://[^\s]+$")
STATIC = Path(__file__).parent / "static"


def _current_org(request):
    """Organization resolved by AuthMiddleware from the authenticated identity.

    Never derived from query/body/headers. Falls back to the tenancy resolver only when
    middleware state is absent; under enforcement a missing/unknown org yields None and
    fails closed at every organization-scoped authorization check.
    """
    if not settings.AUTH_ENFORCEMENT:
        return None
    try:
        org = getattr(request.state, "org_id", None)
    except Exception:
        org = None
    if org:
        return auth_mod.normalize_org_id(org)
    try:
        from aegis.tenancy.context import current_org
        return auth_mod.normalize_org_id(current_org(request))
    except Exception:
        return None


def _require_org(request):
    """Return the server-resolved org for a protected operation, or fail closed.

    Under enforcement every state-changing/session-scoped operation requires an
    unambiguous server-resolved organization. Client-supplied org fields are never
    consulted.
    """
    if not settings.AUTH_ENFORCEMENT:
        return None
    org = _current_org(request)
    if not org:
        raise HTTPException(status_code=403, detail="Forbidden: no organization context")
    return org


def _require_org_admin(request):
    """Server-resolved org + both existing RBAC admin and tenancy org-admin role.

    Organization membership alone never grants administrative control. The tenancy role
    is an additional boundary check, not a replacement for the existing RBAC action.
    """
    org = _require_org(request)
    rbac_mod.require_permission(request, "admin")
    if str(getattr(request.state, "org_role", "") or "").lower() != "admin":
        raise HTTPException(status_code=403,
                            detail="Forbidden: org admin role required")
    return org


# In-product tenancy administration API. The guard is injected so the new module
# reuses this exact org-admin boundary without importing server.py (no cycle).
from aegis.web import admin_api as _admin_api  # noqa: E402
_admin_api.install(app, _require_org_admin)


def _owns(request, session):
    """Ownership check (PR-SEC-02 §5 + P0-B). Requires BOTH identity ownership and an
    exact server-resolved organization match under enforcement. Anonymous mode never
    checks, so the pre-PR-SEC-02 surface is byte-identical (Apple Rule)."""
    if not settings.AUTH_ENFORCEMENT:
        return True
    if session is None:
        return False
    if auth_mod.effective_owner(session) != auth_mod.current_identity(request):
        return False
    org = _current_org(request)
    if not org:
        return False
    return auth_mod.effective_org(session) == org


def _sse_authorized(request, session):
    """Re-resolve the live credential for an already-open SSE stream.

    `_owns` checks middleware state once when the stream connects. Long-lived streams
    must not outlive logout, key rotation or revocation, so each generator iteration
    resolves the presented credential again from the ASGI scope and repeats the same
    owner + exact-org check. Anonymous mode remains a no-op (byte-identical behavior).
    """
    if not settings.AUTH_ENFORCEMENT:
        return True
    scope = getattr(request, "scope", None)
    if not scope:
        return False
    identity, _source = auth_mod.resolve_credential(scope)
    if not identity or identity == auth_mod.ANONYMOUS:
        return False
    if auth_mod.effective_owner(session) != identity:
        return False
    org = _current_org(request)
    return bool(org) and auth_mod.effective_org(session) == org


def _session_or_404(request, sid):
    """Resolve a session the caller may access. Unknown sid → 404. Under enforcement,
    a non-owner or cross-organization caller gets the SAME 404 (no sid-existence oracle)
    plus an auth.forbidden audit. Legacy unknown-org sessions are unreachable here."""
    session = REGISTRY.get(sid)
    if session is None:
        raise HTTPException(status_code=404, detail="Session not found")
    if settings.AUTH_ENFORCEMENT and not _owns(request, session):
        _log.info("auth.forbidden", "session ownership denied",
                  {"identity": auth_mod.current_identity(request),
                   "target_owner": auth_mod.effective_owner(session),
                   "target_org": auth_mod.effective_org(session),
                   "request_org": _current_org(request)})
        raise HTTPException(status_code=404, detail="Session not found")
    return session


def _session_for_report(name, request=None):
    """Unambiguous owning session of a report file, or None.

    Historical timestamp-only filenames may be referenced by more than one session.
    Treat that as unknown so an overwritten cross-session report cannot be authorized
    by whichever session happens to appear first in registry order. Ambiguity is
    evaluated globally and fails closed; the caller's org+owner check happens after the
    file has exactly one owning session.
    """
    reports_dir = Path(settings.PATHS["reports"]).resolve()
    matches = []
    for s in list(REGISTRY.sessions.values()):
        ref = s.report or (s.data.get("report") or {}).get("path")
        if not ref:
            continue
        ref_path = Path(ref)
        # Historical bare filenames remain supported. Explicit paths must
        # resolve to a direct child of the configured reports directory; a
        # stale or external path cannot claim a same-named downloadable file.
        if ref_path.parent != Path("."):
            try:
                resolved = ref_path.resolve()
            except (OSError, RuntimeError):
                continue
            if resolved.parent != reports_dir:
                continue
        if ref_path.name == name:
            matches.append(s)
    return matches[0] if len(matches) == 1 else None


def _owned_sids(request):
    return [s.sid for s in REGISTRY.sessions.values() if _owns(request, s)]


def _require_report_access(request, consume=True):
    """Authorization shared by report generation and renderer read paths.

    Every path that exposes generated report detail requires the RBAC `report`
    permission. Byte-serving and rendering paths also consume the shared report rate
    budget; metadata-only listing does not. Session ownership is resolved by `_session_or_404`
    before this helper runs, preserving the 404 anti-oracle behavior.
    """
    rbac_mod.require_permission(request, "report")
    if consume:
        rate_mod.limiter.check_rate("report", auth_mod.current_identity(request),
                                    rate_mod.source_key(request), keyed_by="identity",
                                    critical=True)


def _authorize_conversational_action(request, action, slots, context):
    """Re-apply direct-route controls to actions selected by chat/intent routing.

    S6 finding F-001/F-002: `/api/intent` and `/turn` previously enforced only the
    generic intent/turn rate plus `scan` RBAC. A conversational "generate report"
    or "/scan <url>" could therefore skip `report` RBAC/rate and scan slot/rate/
    audit parity. This policy is installed process-wide and invoked by the router
    for guarded actions whenever a web request is bound.

    F-C5-02: every guarded action also passes through `authorize_tool_action`
    with explicit `human_authorized=(request is not None)` and untrusted-content
    privilege-escalation screening.
    """
    identity = auth_mod.current_identity(request)
    untrusted_blob = " ".join(
        str(v) for v in (
            (slots or {}).get("target", ""),
            getattr(context, "asset", "") or "",
        ) if v
    )
    decision_tool = authorize_tool_action(
        action,
        human_authorized=(request is not None),
        allowed_actions=("scan", "report"),
        untrusted_text=untrusted_blob,
    )
    if not decision_tool.allowed:
        raise HTTPException(
            status_code=403,
            detail=f"Action denied by tool authorization policy ({decision_tool.code})",
        )
    if context is not None:
        context._s6_identity = identity
        context._s6_org_id = _current_org(request)
    if action == "report":
        session = getattr(context, "session", None)
        if session is not None and settings.AUTH_ENFORCEMENT and not _owns(request, session):
            _log.info("auth.forbidden", "conversational report ownership denied",
                      {"identity": identity, "sid": getattr(session, "sid", None)})
            raise HTTPException(status_code=404, detail="Session not found")
        _require_report_access(request, consume=True)
        return
    if action == "scan":
        target = (slots.get("target") or getattr(context, "asset", "") or "").strip()
        if not target.startswith(("http://", "https://")):
            target = "http://" + target
        if not VALID_URL.match(target):
            audit_mod.append("session.denied", actor=identity, org_id=_require_org(request),
                             outcome="denied", fields={"reason": "invalid_target"})
            raise HTTPException(
                status_code=400,
                detail="Not a valid link. Use a full URL like http://127.0.0.1:8080")
        rbac_mod.require_permission(request, "scan")
        org_id = _require_org(request)
        decision = target_auth.validate_target(target)
        if decision["enforced"] and not decision["allowed"]:
            audit_mod.append("session.denied", actor=identity, org_id=org_id,
                             outcome="denied",
                             fields={"reason": "target_refused",
                                     "host": decision["host_normalized"],
                                     "verdict": decision["verdict"]})
            raise HTTPException(status_code=403,
                                detail=f"Target refused: {decision['reason']}")
        source = rate_mod.source_key(request)
        slot = rate_mod.limiter.scan_slot(identity, source)
        try:
            rate_mod.limiter.check_rate(
                "scan", identity, source, resource=target,
                keyed_by="identity+target", critical=True)
        except Exception as exc:
            slot.release()
            audit_mod.append("session.denied", actor=identity, org_id=org_id,
                             outcome="denied",
                             fields={"reason": "rate_limited",
                                     "error": type(exc).__name__})
            raise
        if context is not None:
            context._s6_scan_slot = slot
            context._s6_scan_target = target
            context._s6_scan_decision = decision
            context._s6_scan_org_id = org_id
        return


register_policy(_authorize_conversational_action)


_llm = LLM()
_resolver = ContextResolver(REGISTRY)
_worker = TurnWorker(resolver=_resolver, registry=REGISTRY)
_router = IntentRouter(resolver=_resolver, registry_=REGISTRY, artifacts=artifact_registry,
                       worker=_worker)
# Local Agent registry is backend-owned and tenant-bound. Construction is deferred
# until after secrets/deployment/storage validation in the lifespan; importing this
# module no longer creates local_agents.db. Tests may monkeypatch this with a temporary
# AgentStore; no local runtime tenancy database is opened.
AGENT_STORE = LazyStore(AgentStore)


class ScanRequest(BaseModel):
    target: str


class AnswerRequest(BaseModel):
    answer: str


class ChatRequest(BaseModel):
    message: str


class ClientBeacon(BaseModel):
    session_id: str = ""
    fallback: int = 0


class IntentRequest(BaseModel):
    message: str
    session_id: str = ""
    conversation_id: str = ""


class TurnRequest(BaseModel):
    session_id: str
    message: str
    intent: str = ""
    slots: dict = {}
    finding_index: int | None = None


class PackAssessmentRequest(BaseModel):
    """P15-06: a caller-declared pack. A spec is a declaration only - it grants
    nothing and executes nothing (P15-01). No domain is accepted: domains are
    derived from registry contracts, never caller-asserted (AC-02)."""

    pack_id: str
    pack_name: str
    member_capability_ids: list[str]


class DelegateRequest(BaseModel):
    """D3 user-direct delegation body (participant contract §5): a session-scoped goal
    to dispatch with author=<participant>. `capability`, when given, must match the
    capability the goal resolves to (defense in depth; enforcement still resolves from
    the goal by default)."""
    session_id: str
    message: str = ""
    capability: str = ""


class StopRequest(BaseModel):
    session_id: str = ""


class PrefsRequest(BaseModel):
    format: str = ""
    depth: str = ""
    autopilot: bool | None = None
    # `user` (default) writes the caller's override. `org` writes organization defaults
    # and is accepted only from an authenticated org admin. Client-supplied org/owner
    # fields are never honored.
    scope: str = "user"


class DebugEmitRequest(BaseModel):
    kind: str
    payload: object = None


class PlanDecisionRequest(BaseModel):
    decision: str
    autopilot: bool | None = None


class StepDecisionRequest(BaseModel):
    decision: str


class RegisterAgentRequest(BaseModel):
    """Enrollment declaration. The server generates the credential; no client-supplied
    secret, organization, owner or role is accepted."""

    label: str = "Local Agent"
    allowed_capabilities: list[str] = []


class DispatchAgentJobRequest(BaseModel):
    """One signed job request. The session target/owner/org are resolved server-side."""

    session_id: str
    capability: str
    target: str = ""
    consent_ref: str = ""


class IntelRefreshRequest(BaseModel):
    """Operator-initiated feed refresh. Products are advisory cache keys only."""

    products: list[dict] = []


class VerificationRequest(BaseModel):
    """Verification request: intentionally empty.

    The engine and template-id scope are never client inputs. They are derived by the
    server from the bound session's trusted findings and its available adapters. Any
    extra field (including `verification_profile` or `template_ids`) is rejected.
    """

    class Config:
        extra = "forbid"


@app.get("/")
def index():
    # Feature-flagged frontend split: the workspace shell (module-based) replaces the
    # classic single-file UI when FEATURE_WORKSPACE is on; flag off serves the legacy
    # index.html byte-for-byte.
    if settings.FEATURE_WORKSPACE:
        html = (STATIC / "workspace.html").read_text(encoding="utf-8")
        html = html.replace("{{VERSION}}", _VERSION)
        return Response(content=html, media_type="text/html")
    return FileResponse(STATIC / "index.html")


@app.get("/setup")
def setup_help():
    # FC-1 in-app setup surface for the System attention card's "Setup instructions"
    # CTA (previously a 404 at /docs/setup). Static and read-only: explains what the
    # attention card watches and how to make a missing capability available. Never
    # installs anything and never exposes secrets. Mirrors the engine resolution layering
    # in config/settings.py (`_resolve_tool`: env override -> PATH -> bundled -> venv).
    return FileResponse(STATIC / "setup.html")


@app.get("/favicon.ico")
def favicon():
    # Match the inline AEGIS logo so browsers never 404 the icon.
    return Response(
        content=('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16">'
                 '<path fill="#2dd4bf" d="M16 2l12 5v8c0 7.6-5 13.6-12 15C9 28.6 4 22.6 4 15V7z" '
                 'transform="scale(0.667)"/>'
                 '<path fill="#0b0d10" d="M16 6.5l7 3v5.6c0 5-3.3 9-7 10-3.7-1-7-5-7-10v-5.6z" '
                 'transform="scale(0.667)"/>'
                 '<path fill="#2dd4bf" d="M12 16.5l2.5 2.5 5.5-5.5" stroke="#2dd4bf" stroke-width="2" '
                 'fill="none" transform="scale(0.667)"/></svg>'),
        media_type="image/svg+xml",
        headers={"Cache-Control": "public, max-age=86400"},
    )


@app.post("/api/sessions")
def create_session(req: ScanRequest, request: Request):
    identity = auth_mod.current_identity(request)
    # Server-side tenancy is mandatory under enforcement; never fall back to a
    # client-supplied org or to legacy unknown ownership.
    org_id = _require_org(request)
    target = req.target.strip()
    if not target.startswith(("http://", "https://")):
        target = "http://" + target
    if not VALID_URL.match(target):
        audit_mod.append("session.denied", actor=identity, org_id=org_id,
                         outcome="denied", fields={"reason": "invalid_target"})
        raise HTTPException(status_code=400, detail="Not a valid link. Use a full URL like http://127.0.0.1:8080")
    # PR-SEC-06: scan permission required to create sessions
    rbac_mod.require_permission(request, "scan")
    # PR-SEC-01 (target authorization contract v1): single choke-point validation. A
    # denied target (enforcement on) produces no session and only an audit record.
    decision = target_auth.validate_target(target)
    if decision["enforced"] and not decision["allowed"]:
        _log.info("target.authorization", "target refused",
                  {"host": decision["host_normalized"], "port": decision["port"],
                   "verdict": decision["verdict"], "enforced": decision["enforced"],
                   "reason": decision["reason"]})
        audit_mod.append("session.denied", actor=identity, org_id=org_id,
                         outcome="denied",
                         fields={"reason": "target_refused",
                                 "host": decision["host_normalized"],
                                 "verdict": decision["verdict"]})
        raise HTTPException(status_code=403,
                            detail=f"Target refused: {decision['reason']}")
    # PR-SEC-02 (§5.1/§5.5): the session is owned by the authenticated identity;
    # cross-owner reuse of an active session is never allowed.
    # PR-SEC-04 / WP-05: scan slot first, then rate. Genuine exhaustion returns 429 with
    # Retry-After; limiter-backend failure on this critical path returns generic 503. A
    # denial never consumes rate budget or leaves an orphan pending session. The slot
    # spans the scan's execution lifetime; a reused scan releases it immediately.
    source = rate_mod.source_key(request)
    slot = rate_mod.limiter.scan_slot(identity, source)
    try:
        rate_mod.limiter.check_rate("scan", identity, source, resource=target,
                                    keyed_by="identity+target", critical=True)
    except Exception as exc:
        slot.release()
        audit_mod.append("session.denied", actor=identity, org_id=org_id,
                         outcome="denied",
                         fields={"reason": "rate_limited",
                                 "error": type(exc).__name__})
        raise
    sid, reused = REGISTRY.create(target, owner=identity, org_id=org_id)
    if reused:
        slot.release()
    session = REGISTRY.get(sid)
    if session is not None:
        session.data["target_decision"] = decision
    _log.info("target.authorization", "target accepted",
              {"sid": sid, "host": decision["host_normalized"],
               "port": decision["port"], "verdict": decision["verdict"],
               "enforced": decision["enforced"]})
    _log.info("auth.identity", "session owner bound",
              {"sid": sid, "identity": identity, "org_id": org_id,
               "owner": auth_mod.effective_owner(session) if session else None,
               "session_org": auth_mod.effective_org(session) if session else None})
    audit_mod.append("session.created", actor=identity, org_id=org_id,
                     subject=sid, outcome="allowed",
                     fields={"target": target, "reused": bool(reused),
                             "owner": auth_mod.effective_owner(session) if session else None})
    if not reused:
        try:
            session.start(on_finish=slot.release)
        except TypeError:
            session.start()
            slot.release()
    return {"sid": sid, "target": target, "reused": reused}


@app.get("/api/health")
def health():
    return {"ok": True, "llm": settings.LLM_PROVIDER, "model": settings.LLM_MODEL,
            "secrets_configured": secrets_store.secrets_configured(),
            "rate_limiting": bool(settings.RATE_LIMIT_ENFORCEMENT),
            "features": {"sse": settings.FEATURE_SSE,
                         "workspace": settings.FEATURE_WORKSPACE,
                         "investigate": settings.FEATURE_INVESTIGATE,
                         "plan": settings.FEATURE_PLAN,
                         "agents": settings.FEATURE_AGENTS,
                         "remediate": settings.FEATURE_REMEDIATE,
                         "cases": settings.FEATURE_CASES,
                         "intel": settings.FEATURE_CTI,
                         "tenants": bool(settings.AUTH_ENFORCEMENT)}}


def _dependency_state():
    """Read-only probe of storage/LLM/engine dependencies (OBS-3). Never writes to the
    product store (OBS-7); no secret material, no bodies (R-1/R-2)."""
    storage_state = {
        "writable": os.access(str(settings.DATA_DIR), os.W_OK),
        "lock_owner": storage.live_owner(settings.DATA_DIR),
        "sessions_ok": settings.PATHS["sessions"].is_dir(),
        "artifacts_ok": settings.PATHS["artifacts"].is_dir(),
    }
    if settings.LLM_PROVIDER == "ollama":
        reachable = _llm_probe(settings.LLM_BASE_URL, settings.LLM_MODEL)
    else:
        reachable = bool(secrets_store.llm_key())
    llm_state = {"provider": settings.LLM_PROVIDER, "reachable": reachable,
                 "model_ok": reachable}
    engines_state = {name: bool(settings.PATHS.get(key) and Path(settings.PATHS[key]).exists())
                      for name, key in (("httpx", "httpx"), ("ffuf", "ffuf"),
                                        ("sqlmap", "sqlmap"), ("nuclei", "nuclei"))}
    # Verification adapters are a separate capability surface: AEGIS Passive is an
    # in-process retest engine; Nuclei readiness remains unchanged in `engines`.
    return {"storage": storage_state, "llm": llm_state, "engines": engines_state,
            "verification": verification_mod.capability_report()}


def _track_dependency_down(name, ok, fields):
    """OBS-5 `health.dependency_down`: fire when a dependency is down on two consecutive
    probes. Alerts are disabled by default (`AEGIS_ALERT_ROUTES` unset)."""
    count = _DEP_DOWN.get(name, 0)
    _DEP_DOWN[name] = count + 1 if not ok else 0
    if not ok and _DEP_DOWN[name] >= 2:
        obs_alert.notify("health.dependency_down", fields,
                         session_id="", request_id=get_request_id())


def _feed_dependency_alerts(deps):
    for name, ok in deps["engines"].items():
        _track_dependency_down(f"engine.{name}", ok, {"dependency": f"engine.{name}",
                                                       "ok": False})
    _track_dependency_down("llm", deps["llm"]["reachable"],
                           {"dependency": "llm", "ok": False})
    _track_dependency_down("storage.writable", deps["storage"]["writable"],
                           {"dependency": "storage.writable", "ok": False})


@app.get("/api/health/dependencies")
def health_dependencies():
    """PR-6 OBS-3: dependency/storage surface, separate from process liveness.

    Read-only; never gates `/api/health` `ok`; passive by default (reported, not
    failing). A deliberately missing engine binary is reported `false` while
    `/api/health` still returns `ok: True` (OBS-D3).

    PR-SEC-08 D-08: returns HTTP 503 when critical dependencies (storage
    writability, LLM reachability) are unavailable."""
    deps = _dependency_state()
    _feed_dependency_alerts(deps)

    # D-08: determine critical dependency health
    # Storage writability is critical — without it, sessions cannot persist.
    # LLM reachability is NOT critical — the app has a mock fallback.
    storage_ok = deps["storage"]["writable"]
    critical_ok = storage_ok

    status_code = 200 if critical_ok else 503
    from fastapi.responses import JSONResponse
    content = {
        "process": {"ok": True, "uptime_s": round(time.time() - _PROCESS_STARTED, 1),
                    "pid": os.getpid()},
        "storage": deps["storage"],
        "llm": deps["llm"],
        "engines": deps["engines"],
        "verification": deps["verification"],
        "reported_at": _iso_now(),
    }
    if not critical_ok:
        # The frontend needs a dependency-specific reason, not a generic 503. The
        # structured dependency payload stays intact so degraded-state banners can
        # still render the real storage/engine/LLM chips.
        content["detail"] = (
            "Storage is not writable; sessions, evidence and reports cannot be saved.")
    return JSONResponse(status_code=status_code, content=content)


@app.get("/api/ready")
def readiness():
    """S7-O12: explicit readiness gate distinct from process liveness.

    Checks writable storage and audit-ledger/anchor verification without returning
    secrets or machine paths. Returns HTTP 200 when ready, 503 when degraded.
    """
    storage_ok = os.access(str(settings.DATA_DIR), os.W_OK)
    anchor_status = audit_mod.verify_against_anchor()
    anchor_ok = bool(
        anchor_status.get("ok")
        or anchor_status.get("reason") in audit_mod._ANCHOR_OK_REASONS
    )
    ready = bool(storage_ok and anchor_ok)
    from fastapi.responses import JSONResponse
    return JSONResponse(
        status_code=200 if ready else 503,
        content={
            "ready": ready,
            "checks": {
                "storage_writable": storage_ok,
                "audit_anchor_ok": anchor_ok,
            },
        },
    )


@app.get("/api/metrics")
def metrics():
    return bus.metrics.snapshot()


@app.post("/api/metrics/client")
def client_metrics(req: ClientBeacon):
    # P0-D: this endpoint is public. A client-supplied session id is never treated as
    # ownership or a metric dimension; only the aggregate fallback count is recorded.
    if req.fallback:
        bus.metrics.record_fallback()
    return {"ok": True}


@app.get("/api/sessions")
def list_sessions(request: Request):
    rbac_mod.require_permission(request, "read")
    # PR-SEC-02 (§5.6): identity-scoped list under enforcement; anonymous mode lists all
    # (byte-identical).
    entries = REGISTRY.list()
    if not settings.AUTH_ENFORCEMENT:
        return entries
    return [e for e in entries if _owns(request, REGISTRY.get(e["sid"]))]


def _host_of(url):
    try:
        parsed = urlparse(url if "://" in url else "http://" + url)
        return parsed.hostname or ""
    except Exception:
        return ""


@app.get("/api/lookup")
def lookup(url: str = "", request: Request = None):
    """Domain status for the browser extension / welcome hint. PR-SEC-02 (§5.6): under
    enforcement only the caller's own sessions match; anonymous mode matches all."""
    rbac_mod.require_permission(request, "read")
    host = _host_of(url).lower()
    if settings.AUTH_ENFORCEMENT:
        # Select the best match only after applying ownership. Looking up globally
        # and filtering afterward lets a newer foreign session hide the caller's
        # own match for the same host.
        candidates = (REGISTRY.get(entry["sid"]) for entry in REGISTRY.list())
        visible = [s for s in candidates if s is not None and _owns(request, s)]
        session = lookup_session(host, visible)
    else:
        session = REGISTRY.lookup(host)
    if not session:
        return {"matched": False, "host": host}
    findings = session.data.get("findings", []) or []
    risk = session.data.get("risk", {}) or {}
    sev = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        sev[f.get("severity", "info")] = sev.get(f.get("severity", "info"), 0) + 1
    top = sorted(findings, key=lambda f: settings.SEVERITY_RANK.get(f.get("severity", "info"), 0),
                 reverse=True)[:5]
    return {
        "matched": True,
        "host": host,
        "sid": session.sid,
        "target": session.target,
        "state": session.state,
        "ts": session.created_at,
        "findings": len(findings),
        "severity": sev,
        "risk": risk.get("score"),
        "top": [{"name": f.get("name", ""), "severity": f.get("severity", "info"),
                 "matched_at": f.get("matched_at", "")} for f in top],
        "report": session.report or (session.data.get("report") or {}).get("path"),
    }


class BrowserLoginRequest(BaseModel):
    api_key: str


_AUTH_NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}


def _json_response(body, status=200, headers=None):
    merged = dict(_AUTH_NO_STORE)
    merged.update(headers or {})
    return Response(content=json.dumps(body), status_code=status,
                    media_type="application/json", headers=merged)


@app.get("/api/auth/session")
def auth_session_status(request: Request):
    """Report browser-session state for the current request.

    Returns whether authentication is enforced and, when a valid credential is present,
    the resolved identity and organization context. A cookie-authenticated caller also
    receives the CSRF token derived from its own cookie (double-submit) so a page reload
    can continue issuing unsafe requests; the API key is never returned.
    """
    enforced = bool(settings.AUTH_ENFORCEMENT)
    identity = auth_mod.current_identity(request)
    source = auth_mod.current_auth_source(request)
    authenticated = bool(enforced and identity != auth_mod.ANONYMOUS)
    body = {
        "enforced": enforced,
        "authenticated": authenticated,
        "identity": identity if authenticated else None,
        "auth_source": source if authenticated else "anonymous",
        "org_id": None, "role": None, "membership_id": None,
        "csrf": None, "expires_at": None,
    }
    if authenticated:
        body.update({
            "org_id": _current_org(request),
            "role": getattr(request.state, "org_role", None),
            "membership_id": getattr(request.state, "membership_id", None),
        })
        if source == "cookie":
            token = request.cookies.get(browser_auth.cookie_name(), "")
            if token:
                payload = browser_auth.verify(token)
                body["csrf"] = browser_auth.csrf_for(token)
                body["expires_at"] = payload.get("exp") if payload else None
    return _json_response(body)


@app.post("/api/auth/session")
def auth_session_login(payload: BrowserLoginRequest, request: Request):
    """Exchange an API key for a short-lived HttpOnly cookie session + CSRF token.

    The key is verified against the configured key set and is never echoed, stored or
    logged. Organization context is resolved by the subsequent session-state GET (which
    runs the normal tenancy checks) so login itself cannot bypass membership resolution.
    """
    if not settings.AUTH_ENFORCEMENT:
        raise HTTPException(
            status_code=409,
            detail="Authentication is not enforced; browser login is unavailable.")
    issued = browser_auth.issue(payload.api_key)
    if issued is None:
        # Browser login is exempt from the credential requirement, so the middleware
        # authfail bucket never sees this failure. Feed it explicitly before returning
        # 401; a limiter backend error propagates as a generic fail-closed 503.
        denial = auth_mod.authfail_denial(request.scope)
        if denial is not None:
            raise denial
        audit_mod.append("auth.login", outcome="denied",
                         fields={"reason": "invalid credential", "source": "browser"})
        raise HTTPException(status_code=401, detail="Invalid API key",
                            headers=auth_mod.UNAUTHORIZED_HEADERS)
    audit_mod.append("auth.login", actor=issued["identity"], outcome="allowed",
                     fields={"source": "browser", "expires_at": issued["expires_at"]})
    body = {
        "enforced": True, "authenticated": True,
        "identity": issued["identity"], "auth_source": "cookie",
        "csrf": issued["csrf"], "issued_at": issued["issued_at"],
        "expires_at": issued["expires_at"], "ttl_seconds": issued["ttl_seconds"],
    }
    return _json_response(body, headers={
        "Set-Cookie": browser_auth.cookie_header(issued["token"])})


@app.delete("/api/auth/session")
def auth_session_logout(request: Request):
    """Revoke the presented browser session (in-process) and clear the cookie."""
    token = request.cookies.get(browser_auth.cookie_name(), "")
    identity = auth_mod.current_identity(request)
    revoked = browser_auth.revoke(token) if token else False
    audit_mod.append("auth.logout",
                     actor=None if identity == auth_mod.ANONYMOUS else identity,
                     outcome="allowed" if revoked else "noop",
                     fields={"revoked": revoked})
    return _json_response(
        {"enforced": bool(settings.AUTH_ENFORCEMENT), "authenticated": False},
        headers={"Set-Cookie": browser_auth.clear_cookie_header()})


@app.get("/api/context")
def context(request: Request):
    # PR-SEC-02/P0-C: resolution is identity- and organization-scoped under enforcement
    # (defaults can only be the caller's own sessions in the caller's org); anonymous
    # mode resolves as today.
    rbac_mod.require_permission(request, "read")
    org = _require_org(request)
    ctx = _resolver.resolve(registry=REGISTRY,
                            owner=auth_mod.current_identity(request)
                            if settings.AUTH_ENFORCEMENT else None,
                            org_id=org, enforce_org=settings.AUTH_ENFORCEMENT)
    session = ctx.session
    return {
        "context": ctx.to_dict(),
        "thread": derive_thread_state(session) if session else "greeting",
        "defaults": ctx.defaults,
        "pins": ctx.pinned,
        "modes": _modes(session),
        "execution": _execution_of(session),
    }


@app.get("/api/capabilities")
def capabilities():
    """Platform capability registry (read-only): capability -> provider/mode."""
    names = [n for n in sorted(capabilities_mod.capability_names())
             if (n != "plan" or settings.FEATURE_PLAN)
             and (n != "delegate" or settings.FEATURE_AGENTS)]
    intents = [n for n in sorted(_intent_names())
               if (n != "plan" or settings.FEATURE_PLAN)
               and (n != "delegate" or settings.FEATURE_AGENTS)]
    caps = [capabilities_mod.get_capability(n) for n in names]
    # Flag-off (T15): strip the CR4 additive `target_changing` field so the CR3
    # workspace payload is byte-identical to pre-CR4.
    if not settings.FEATURE_PLAN:
        caps = [{k: v for k, v in c.items() if k != "target_changing"} for c in caps]
        providers = sorted({c["provider"] for c in caps})
    else:
        providers = capabilities_mod.providers()
    return {
        "capabilities": caps,
        "providers": providers,
        "intents": {name: capabilities_mod.capability_of(name)
                    for name in intents},
    }


@app.get("/api/verification/capabilities")
def verification_capabilities():
    """Read-only advertisement of the retest adapters this deployment can actually run.

    Deliberately separate from Nuclei dependency readiness: AEGIS Passive is a genuine
    in-process adapter and remains available when no external Nuclei binary is present.
    """
    return verification_mod.capability_report()


_VERIFICATION_CLAIM_LOCK = threading.Lock()
_VERIFICATION_CLAIM_LOCKS = {}


def _verification_claim_lock(sid):
    with _VERIFICATION_CLAIM_LOCK:
        lock = _VERIFICATION_CLAIM_LOCKS.get(sid)
        if lock is None:
            lock = threading.Lock()
            _VERIFICATION_CLAIM_LOCKS[sid] = lock
        return lock


def _verification_status(session):
    caps = verification_mod.capability_report()
    selected = session.data.get("verification_profile") or None
    execution_id = session.data.get("verification_execution_id") or None
    cert = session.data.get("certificate") or None
    if cert and execution_id and cert.get("execution_id") != execution_id:
        # A legacy /turn certificate is not the outcome of the advertised execution.
        cert = None
    if not execution_id:
        state = "idle"
    elif cert:
        # A certificate that cannot prove a successful re-scan is a failed outcome,
        # never a completed verification (e.g. engine unavailable or verified=False).
        state = ("completed" if evidence_mod.certificate_supports_verification(cert)
                 else "failed")
    else:
        state = "running"
    return {
        "capabilities": caps,
        "selected": ({"engine": selected.get("engine"),
                      "scope_count": len(selected.get("template_ids") or [])}
                     if selected else None),
        "execution_id": execution_id,
        "certificate": cert,
        "state": state,
    }


@app.get("/api/sessions/{sid}/verification")
def verification_status(sid: str, request: Request):
    """Session-bound verification outcome. Ownership/org checks are shared with /turn."""
    session = _session_or_404(request, sid)
    return _verification_status(session)


@app.post("/api/sessions/{sid}/verification")
def request_verification(sid: str,
                         req: VerificationRequest = Body(default=VerificationRequest()),
                         request: Request = None):
    """Request a real verification retest through the authenticated turn pipeline.

    The client sends no engine, profile or template ids. The server selects an available
    adapter, scopes it to findings whose recorded source that adapter can reproduce, and
    binds the resulting certificate to a fresh verification execution id. Ownership,
    organization, RBAC, rate-limit, gate and cancellation protections are unchanged.
    """
    _require_org(request)
    session = _session_or_404(request, sid)
    rbac_mod.require_permission(request, "scan")
    identity = auth_mod.current_identity(request)
    rate_mod.limiter.check_rate("turn", identity, rate_mod.source_key(request),
                                resource=session.sid, keyed_by="session")
    caps = verification_mod.capability_report()
    available = {a["name"]: a["available"] for a in caps["adapters"]}
    profile = verification_mod.profile_for_findings(
        session.data.get("findings") or [], available=available)
    if profile is None:
        raise HTTPException(
            status_code=409,
            detail="No recorded findings can be retested by an available verification engine")
    execution = session.execution
    if execution is not None and (
            execution.state in ("pending", "running", "cancel_requested")
            or execution.cancel_request_active()):
        raise HTTPException(status_code=409,
                            detail="Assessment execution is still active; wait before verifying")
    claim_keys = ("verification_profile", "verification_execution_id",
                  "verification_execution")
    _missing = object()
    claim_lock = _verification_claim_lock(session.sid)
    with claim_lock:
        current = _verification_status(session)
        active_execution = session.data.get("verification_execution") or {}
        if current.get("state") == "running" or active_execution.get("state") in (
                "pending", "running", "cancel_requested"):
            raise HTTPException(status_code=409,
                                detail="Verification is already active for this session")
        prior_claim = {key: session.data.get(key, _missing) for key in claim_keys}

        def _restore_claim():
            for key, value in prior_claim.items():
                if value is _missing:
                    session.data.pop(key, None)
                else:
                    session.data[key] = value

        session.data["verification_profile"] = profile
        verification_id = _uuid.uuid4().hex[:12]
        session.data["verification_execution_id"] = verification_id
        session.data["verification_execution"] = {
            "execution_id": verification_id,
            "engine": profile["engine"],
            "operation": "verify",
            "state": "running",
        }
        # `_session_or_404` has already enforced owner/org authorization. Pass that same
        # session's effective owner so the router re-binds this exact authorized session;
        # in auth-on mode it is identical to the caller identity. A failed handoff or audit
        # must not leave a queued-looking verification claim behind.
        try:
            with bound_request(request):
                _router.route_resolved(
                    "verify", {}, message="/verify", session_id=session.sid,
                    author=identity, owner=auth_mod.effective_owner(session),
                    org_id=_current_org(request), enforce_org=settings.AUTH_ENFORCEMENT,
                )
            status = _verification_status(session)
            audit_mod.append("verification.requested", actor=identity,
                             org_id=_current_org(request), subject=session.sid,
                             outcome="allowed",
                             fields={"execution_id": verification_id,
                                     "engine": profile["engine"],
                                     "scope_count": len(profile["template_ids"])})
        except Exception:
            _restore_claim()
            raise
    return {"ok": True, "queued": True, "sid": session.sid,
            "execution_id": verification_id, "engine": profile["engine"],
            "scope_count": len(profile["template_ids"]), "state": status["state"]}


@app.post("/api/sessions/{sid}/packs/assessment")
def assess_pack(sid: str, req: PackAssessmentRequest, request: Request):
    """P15-06: read-only pack assessment for one session.

    Resolves the session through the ownership-enforcing `_session_or_404` (no
    existence oracle), assesses a caller-declared pack against the session's own
    evidence via the verified-only app entry point, and returns the client-safe
    claim projection. It executes no capability, contacts no target, and writes
    no record; member domains come from the registry, not the request.
    """
    session = _session_or_404(request, sid)
    spec = PackSpec(pack_id=req.pack_id, pack_name=req.pack_name,
                    member_capability_ids=tuple(req.member_capability_ids))
    try:
        assessment = assess_pack_for_session(
            spec, session_ref=f"session:{sid}", session=session,
            registry=build_pack_capability_registry(),
        )
    except PackSessionError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except PackValidationError as exc:
        raise HTTPException(status_code=400, detail={"reasons": list(exc.reasons)})
    except (CrossSessionError, PackBindingError) as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return pack_claim_record(assessment)


@app.post("/api/context/prefs")
def update_prefs(req: PrefsRequest, request: Request):
    updates = {}
    if req.format:
        updates["format"] = req.format
    if req.depth:
        updates["depth"] = req.depth
    if req.autopilot is not None:
        updates["autopilot"] = req.autopilot
    scope = (req.scope or "user").strip().lower()
    if scope not in ("user", "org"):
        raise HTTPException(status_code=400, detail="scope must be 'user' or 'org'")

    if not settings.AUTH_ENFORCEMENT:
        # Anonymous/development mode keeps the historical global resolver behavior.
        _resolver.set_preferences(updates, scope=scope, enforce_org=False)
        return {"ok": True, "defaults": _resolver.defaults(), "scope": "global"}

    identity = auth_mod.current_identity(request)
    org = _require_org(request)
    allow_org = False
    if scope == "org":
        # Existing RBAC is the action authority; the tenancy role is an additional
        # organization-boundary check. Both must say admin before an org default write.
        rbac_mod.require_permission(request, "admin")
        allow_org = str(getattr(request.state, "org_role", "") or "").lower() == "admin"
        if not allow_org:
            raise HTTPException(status_code=403,
                                detail="Forbidden: org admin role required")
    try:
        effective = _resolver.set_preferences(
            updates, owner=identity, org_id=org, scope=scope,
            enforce_org=True, allow_org=allow_org)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"ok": True, "defaults": effective, "scope": scope}


@app.post("/api/intent")
def intent(req: IntentRequest, request: Request):
    identity = auth_mod.current_identity(request)
    org = _require_org(request)
    if req.session_id:
        _session_or_404(request, req.session_id)
    # PR-SEC-06: scan permission required for intent routing
    rbac_mod.require_permission(request, "scan")
    rate_mod.limiter.check_rate("intent", identity, rate_mod.source_key(request),
                                keyed_by="identity")
    with bound_request(request):
        return _router.route(req.message, session_id=req.session_id or None,
                             owner=identity if settings.AUTH_ENFORCEMENT else None,
                             conversation_id=req.conversation_id or None,
                             org_id=org, enforce_org=settings.AUTH_ENFORCEMENT)


@app.post("/turn")
def turn(req: TurnRequest, request: Request):
    org = _require_org(request)
    session = _session_or_404(request, req.session_id)
    # PR-SEC-06: scan permission required for turns
    rbac_mod.require_permission(request, "scan")
    # PR-SEC-04: turn rate is per-session (ownership already proven above; the 404 gate
    # always precedes this limiter — S-04/S-05).
    rate_mod.limiter.check_rate("turn", auth_mod.current_identity(request),
                                rate_mod.source_key(request), resource=session.sid,
                                keyed_by="session")
    # S8/F-C6-04: intent, slots and finding selection are server-derived only.
    # A client expresses intent in the message; supplying these fields would let
    # it inject privileged action names or fabricated transcript selections.
    if req.intent or req.slots or req.finding_index is not None:
        raise HTTPException(
            status_code=400,
            detail="intent, slots and finding_index are server-derived; express intent in message",
        )
    # Bound-session action routing: detect clear imperative action requests
    # ("Verify it now.", "Fix it now.", etc.) and execute them through the
    # existing IntentRouter handler pipeline, skipping classification.
    # Discussion/advice/question messages return None and continue as
    # generic grounded turns.
    action = resolve_explicit_bound_action(req.message)
    if action:
        intent_name, slots = action
        with bound_request(request):
            return _router.route_resolved(
                intent_name, slots,
                message=req.message,
                session_id=req.session_id,
                owner=auth_mod.current_identity(request),
                org_id=org, enforce_org=settings.AUTH_ENFORCEMENT,
            )
    # Evidence-display questions: "Show me the evidence.", "What evidence do
    # you have?", etc.  Route through the explain handler with evidence_only
    # mode for deterministic, real-evidence grounding (CI-1.5 P13).
    evidence_req = resolve_bound_evidence_request(req.message)
    if evidence_req:
        intent_name, slots = evidence_req
        with bound_request(request):
            return _router.route_resolved(
                intent_name, slots,
                message=req.message,
                session_id=req.session_id,
                owner=auth_mod.current_identity(request),
                org_id=org, enforce_org=settings.AUTH_ENFORCEMENT,
            )
    _worker.submit(session, message=req.message)
    return {"ok": True, "queued": True}


@app.post("/stop")
def stop(req: StopRequest, request: Request):
    session = _session_or_404(request, req.session_id)
    # PR-SEC-06: scan permission required to stop sessions
    rbac_mod.require_permission(request, "scan")
    session.execution.cancel(reason="stop requested via /stop")
    return {"ok": True, "sid": session.sid, "execution_id": session.execution.execution_id}


@app.get("/api/artifacts")
def artifacts(sid: str = "", request: Request = None):
    """Self-describing artifact manifests (id/title/summary/origin/references/
    permissions/preview/download/render). Optionally scoped to one session. PR-SEC-02
    (§5.4/§5.6): a sid filter must be owned (404 otherwise); the unscoped list is
    identity-scoped under enforcement, unchanged in anonymous mode."""
    rbac_mod.require_permission(request, "read")
    if sid:
        session = _session_or_404(request, sid)
        return artifact_registry.manifests(sids=[session.sid])
    if not settings.AUTH_ENFORCEMENT:
        return artifact_registry.manifests()
    owned = _owned_sids(request)
    return artifact_registry.manifests(sids=owned) if owned else []


@app.get("/api/artifacts/{aid}")
def artifact(aid: str, request: Request):
    rbac_mod.require_permission(request, "read")
    rec = artifact_registry.get(aid)
    if not rec:
        raise HTTPException(status_code=404, detail="Artifact not found")
    session = _session_or_404(request, rec["sid"])
    # A report artifact is the same content as a generated report file. Enforce the
    # shared report permission/budget so it cannot bypass the report read paths.
    if rec.get("type") == "report":
        _require_report_access(request)
    verdict = artifact_registry.payload_integrity(aid)
    if verdict in ("invalid", "unavailable"):
        raise HTTPException(status_code=409,
                            detail="Artifact content failed integrity verification")
    path = artifact_registry.serve_path(aid)
    if not path:
        raise HTTPException(status_code=404, detail="Artifact not found")
    return FileResponse(path)


@app.get("/api/artifacts/{aid}/meta")
def artifact_meta(aid: str, request: Request):
    """F-C6-01: JSON manifest + decoded JSON payload (when applicable) for UI consumers."""
    rbac_mod.require_permission(request, "read")
    rec = artifact_registry.get(aid)
    if not rec:
        raise HTTPException(status_code=404, detail="Artifact not found")
    _session_or_404(request, rec["sid"])
    if rec.get("type") == "report":
        _require_report_access(request)
    verdict = artifact_registry.payload_integrity(aid)
    if verdict in ("invalid", "unavailable"):
        raise HTTPException(status_code=409,
                            detail="Artifact content failed integrity verification")
    manifest = artifact_registry.manifest(aid)
    path = artifact_registry.serve_path(aid)
    payload = None
    is_json = False
    if path:
        p = Path(path)
        if p.suffix.lower() == ".json":
            try:
                payload = json.loads(p.read_text(encoding="utf-8"))
                is_json = True
            except Exception:
                payload = None
    return {
        "manifest": manifest,
        "integrity": verdict,
        "is_json": is_json,
        "payload": payload,
    }


ASSISTANT_MAX_MESSAGE_CHARS = 2000


@app.get("/api/assistant")
def assistant(message: str = "How can I help you with your security assessment?",
              request: Request = None):
    """Pre-session assistant with endpoint-specific RBAC, rate limit and audit.

    S8/F-C5-01: this route can reach the LLM/provider egress path, so it is no
    longer an unguarded public convenience endpoint. Identity, organization and
    rate boundaries match the other AI-originated routes; the message itself is
    never written to an audit field because it is untrusted text.
    """
    if not isinstance(message, str) or not message.strip():
        raise HTTPException(status_code=400, detail="message is required")
    if len(message) > ASSISTANT_MAX_MESSAGE_CHARS:
        raise HTTPException(status_code=400, detail="message is too long")
    identity = auth_mod.current_identity(request)
    rbac_mod.require_permission(request, "read")
    org = _require_org(request)
    rate_mod.limiter.check_rate("assistant", identity,
                                rate_mod.source_key(request), keyed_by="identity")
    reply = _router.builder.greeting(message)
    audit_mod.append(
        "assistant.request", actor=identity, org_id=org, outcome="allowed",
        fields={"message_chars": len(message)},
    )
    return reply


# ---- CR4-B participants (docs/specs/participant_contract_v1.md §5/§11) ----
def _agents_feature_or_404():
    if not settings.FEATURE_AGENTS:
        raise HTTPException(status_code=404, detail="Participants disabled")


def _participants_visible():
    """Participant surface (flag-gated). CR4-C (remediation contract §13): the
    `remediation` record is inert — hidden — while AEGIS_FEATURE_REMEDIATE is off."""
    recs = participants_mod.participants()
    if not settings.FEATURE_REMEDIATE:
        recs = [r for r in recs if r.get("id") != "remediation"]
    return recs


def _participant_visible(pid):
    """One participant or None, honoring the same flag-off inertness."""
    rec = participants_mod.get_participant(pid)
    if rec is None:
        return None
    if rec["id"] == "remediation" and not settings.FEATURE_REMEDIATE:
        return None
    return rec


@app.get("/api/participants")
def participants_list(request: Request):
    """Read-only participant registry surface (flag-gated, additive)."""
    _agents_feature_or_404()
    rbac_mod.require_permission(request, "read")
    return {"participants": _participants_visible()}


@app.get("/api/participants/{pid}")
def participant_detail(pid: str, request: Request):
    """One participant record + its authorized capability set (flag-gated)."""
    _agents_feature_or_404()
    rbac_mod.require_permission(request, "read")
    rec = _participant_visible(pid)
    if rec is None:
        raise HTTPException(status_code=404, detail="Participant not found")
    return rec


@app.post("/api/participants/{pid}/delegate")
def delegate(pid: str, req: DelegateRequest, request: Request):
    """D3 user-direct delegation (contract §5): dispatch a turn with author=<pid>.

    Authorization-only endpoint: session + participant + capability-record checks run
    here (out-of-record requests denied before any handler runs, P-A5); the goal is then
    dispatched through the EXISTING router/handler/worker path with author=pid. No
    participant executor, queue, or transport exists here (contract §4). Session-scoped
    and traversal-guarded; 404s with the flag off (P-A16)."""
    _agents_feature_or_404()
    org = _require_org(request)
    session = _session_or_404(request, req.session_id)
    # PR-SEC-06: scan permission required to delegate
    rbac_mod.require_permission(request, "scan")
    rate_mod.limiter.check_rate("intent", auth_mod.current_identity(request),
                                rate_mod.source_key(request), keyed_by="identity")
    rec = _participant_visible(pid)
    if rec is None or rec["role"] == "user":
        raise HTTPException(status_code=404, detail="Participant not found")
    intent, _ = _classify(req.message)
    if intent is None:
        raise HTTPException(status_code=400,
                            detail="Could not resolve a capability from this goal.")
    cap = capabilities_mod.capability_of(intent)
    if cap is None or capabilities_mod.get_capability(cap) is None:
        raise HTTPException(status_code=400, detail="Goal resolves to no capability.")
    if req.capability and req.capability != cap:
        raise HTTPException(status_code=400,
                            detail="Requested capability does not match the goal.")
    if cap not in rec["capabilities"]:
        raise HTTPException(status_code=403,
                            detail=f"{pid} is not authorized for capability '{cap}'.")
    tool_decision = authorize_tool_action(
        cap,
        human_authorized=True,
        allowed_actions=rec["capabilities"],
        untrusted_text=req.message,
    )
    if not tool_decision.allowed:
        raise HTTPException(
            status_code=403,
            detail=f"Delegation denied by tool authorization policy ({tool_decision.code}).",
        )
    result = _router.route(req.message, session_id=session.sid, author=pid,
                           owner=auth_mod.current_identity(request)
                           if settings.AUTH_ENFORCEMENT else None,
                           org_id=org, enforce_org=settings.AUTH_ENFORCEMENT)
    return {"ok": result.get("ok", True), "queued": result.get("queued", False),
            "participant": pid, "capability": cap, "session_id": session.sid,
            "reply": result.get("reply")}


# ---- CR4 AI planning (docs/specs/planning_contract_v1.md §10/§11) ----
def _plan_feature_or_404():
    if not settings.FEATURE_PLAN:
        raise HTTPException(status_code=404, detail="Planning disabled")


def _plan_response(session):
    plan = plan_mod.public_plan(session)
    if plan is None:
        return {"plan": None, "session_id": session.sid, "target": session.target}
    plan["freshness"] = {"stale": plan_mod.is_stale(session.data.get("plan"), session)}
    return {"plan": plan, "session_id": session.sid, "target": session.target}


def _plan_or_404(request, plan_id):
    """Resolve the session that owns a plan; PR-SEC-02 ownership on it (§5.3)."""
    session = plan_mod.session_for_plan(REGISTRY, plan_id)
    if not session:
        raise HTTPException(status_code=404, detail="Plan not found")
    if settings.AUTH_ENFORCEMENT and not _owns(request, session):
        _log.info("auth.forbidden", "plan ownership denied",
                  {"identity": auth_mod.current_identity(request),
                   "target_owner": auth_mod.effective_owner(session)})
        raise HTTPException(status_code=404, detail="Plan not found")
    return session


@app.get("/api/plans/{plan_id}")
def get_plan(plan_id: str, request: Request):
    """CR4: current plan record for the session that owns it (feature-gated, additive)."""
    _plan_feature_or_404()
    session = _plan_or_404(request, plan_id)
    return _plan_response(session)


@app.get("/api/sessions/{sid}/plan")
def get_session_plan(sid: str, request: Request):
    """CR4: the current plan for a session (None when none proposed)."""
    _plan_feature_or_404()
    session = _session_or_404(request, sid)
    return _plan_response(session)


@app.post("/api/plans/{plan_id}/decision")
def decide_plan(plan_id: str, req: PlanDecisionRequest, request: Request):
    """Authorization-only decision endpoint (contract §10): approve/reject/cancel a plan.

    Records the consent decision and resolves the R3 gate. No handler, engine or data
    write runs here - execution always flows from the plan runner through the existing
    command/handler path."""
    _plan_feature_or_404()
    session = _plan_or_404(request, plan_id)
    # PR-SEC-06: scan permission required for plan decisions
    rbac_mod.require_permission(request, "scan")
    rate_mod.limiter.check_rate("intent", auth_mod.current_identity(request),
                                rate_mod.source_key(request), keyed_by="identity")
    return plan_mod.decide_plan(session, plan_id, req.decision,
                                autopilot=req.autopilot, services=_router.services)


@app.post("/api/plans/{plan_id}/steps/{index}/decision")
def decide_plan_step(plan_id: str, index: str, req: StepDecisionRequest, request: Request):
    """Step-level consent (contract §2.3): one named step of a running plan, scoped to
    its exact index and the plan's current version."""
    _plan_feature_or_404()
    session = _plan_or_404(request, plan_id)
    # PR-SEC-06: scan permission required for step decisions
    rbac_mod.require_permission(request, "scan")
    rate_mod.limiter.check_rate("intent", auth_mod.current_identity(request),
                                rate_mod.source_key(request), keyed_by="identity")
    return plan_mod.decide_step(session, plan_id, index, req.decision)


@app.post("/api/plans/{plan_id}/restart")
def restart_plan(plan_id: str, request: Request):
    """D4: history preserved + a fresh 'continue plan' proposal with re-approval.
    Autopilot never survives a restart."""
    _plan_feature_or_404()
    session = _plan_or_404(request, plan_id)
    # PR-SEC-06: scan permission required to restart plans
    rbac_mod.require_permission(request, "scan")
    rate_mod.limiter.check_rate("intent", auth_mod.current_identity(request),
                                rate_mod.source_key(request), keyed_by="identity")
    plan = plan_mod.restart_plan(session, _router.services)
    if plan is None:
        raise HTTPException(status_code=400, detail="No assessed data to plan.")
    return {"ok": True, "plan": plan_mod.public_plan(session)}


def _execution_of(session):
    if session is None or session.execution is None:
        return None
    return {"execution_id": session.execution.execution_id,
            "state": session.execution.state,
            "active_stage": session.execution.active_stage,
            "cancel_reason": session.execution.metadata.get("cancel_reason")}


def _modes(session):
    running = session is not None and session.state in ("pending", "running")
    has_findings = bool(session and (session.data.get("findings") or []))
    return [
        {"id": "explore", "label": "Explore", "active": False},
        {"id": "assess", "label": "Assess", "active": running},
        {"id": "investigate", "label": "Investigate",
         "active": bool(settings.FEATURE_INVESTIGATE and has_findings)},
        {"id": "remediate", "label": "Remediate", "active": bool(session and session.data.get("fixes"))},
        {"id": "report", "label": "Report", "active": has_findings},
        {"id": "monitor", "label": "Monitor", "active": False},
    ]


@app.get("/api/sessions/{sid}/events")
def session_events(sid: str, since: int = 0, request: Request = None):
    session = _session_or_404(request, sid)
    snap = session.snapshot(since)
    if snap["state"] == "done":
        if not snap["report"]:
            latest_report = _latest_report()
            report_owner = (_session_for_report(Path(latest_report).name, request)
                            if latest_report else None)
            # The legacy global fallback is safe only in anonymous mode. Under
            # authentication, never attach another session's report to this one.
            if (latest_report and (not settings.AUTH_ENFORCEMENT
                                   or report_owner is session)):
                snap["report"] = latest_report
    return snap


@app.get("/api/sessions/{sid}/events/stream")
def stream_events(sid: str, since: int = 0, request: Request = None):
    """SSE transport over the event bus. Honors ?since and Last-Event-ID (EventSource
    auto-reconnect). Feature-gated: 404 when AEGIS_FEATURE_SSE is off. PR-SEC-02 (§5.3,
    R-02): ownership is enforced at connect; a reconnect re-authenticates."""
    if not settings.FEATURE_SSE:
        raise HTTPException(status_code=404, detail="Streaming disabled")
    session = _session_or_404(request, sid)
    # PR-SEC-04 §4.6.1 / WP-05: a per-connection stream slot (global + per-identity
    # caps), released in _sse_gen's finally (disconnect-safe). 429 when a cap is full.
    slot = rate_mod.limiter.stream_slot(auth_mod.current_identity(request))
    return StreamingResponse(
        _sse_gen(session, max(0, since), on_close=slot.release, request=request),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


async def _sse_gen(session, cursor, on_close=None, request=None):
    """Yield aegis.events.v1 envelopes, keepalive pings, then a terminal frame and close.

    A done/error session stays watchable for settings.SSE_DONE_IDLE_S of quiet so a later
    turn (composer/explain) or a control emit streams live; only after that quiet does the
    terminal frame end the stream (the client transport resumes from the last sequence).
    The presented credential is re-resolved on every iteration so logout/revocation ends
    the stream instead of leaving an authorized pipe open.
    """
    stream_id = bus.metrics.record_stream_start(session.sid)
    last_send = time.time()
    try:
        while True:
            if request is not None and not _sse_authorized(request, session):
                yield (f"event: stream.unauthorized\n"
                       f"data: {json.dumps({'session_id': session.sid, 'reason': 'session revoked'})}\n\n")
                break
            envelopes, next_index = bus.next(session, cursor)
            for env in envelopes:
                line = json.dumps(env, ensure_ascii=False, separators=(",", ":"))
                yield f"id: {env['sequence']}\nevent: aegis.events.v1\ndata: {line}\n\n"
                bus.metrics.record_latency(env["payload"].get("ts"))
                last_send = time.time()
            cursor = next_index
            if session.state in ("done", "error"):
                if time.time() - last_send >= settings.SSE_DONE_IDLE_S:
                    term = "done" if session.state == "done" else "failed"
                    yield (f"event: stream.{term}\n"
                           f"data: {json.dumps({'session_id': session.sid, 'state': session.state})}\n\n")
                    break
            elif time.time() - last_send >= 15:
                yield ": ping\n\n"
                last_send = time.time()
            # D-09: check for graceful shutdown signal
            if bus.is_shutting_down():
                yield (f"event: stream.shutdown\n"
                       f"data: {json.dumps({'session_id': session.sid, 'reason': 'server shutting down'})}\n\n")
                break
            await asyncio.sleep(0.25)
    finally:
        bus.metrics.record_stream_end(stream_id)
        if on_close is not None:
            try:
                on_close()
            except Exception:
                pass


@app.post("/api/sessions/{sid}/answer")
def post_answer(sid: str, req: AnswerRequest, request: Request):
    session = _session_or_404(request, sid)
    # PR-SEC-06: scan permission required to answer gates
    rbac_mod.require_permission(request, "scan")
    session.post_answer(req.answer)
    return {"ok": True}


@app.get("/api/sessions/{sid}/evidence")
def session_evidence(sid: str, request: Request):
    """CR3 §8: the evidence index (read-only, session-scoped, guarded).

    Returns the stored projection, or derives it on read for a pre-CR3 session (marked
    `partially derived` via `envelope.partial_reason = derived_on_read`). Always returns
    the envelope plus the latest snapshot versions so the consumer can compute freshness.
    """
    if not settings.FEATURE_INVESTIGATE:
        raise HTTPException(status_code=404, detail="Investigation disabled")
    session = _session_or_404(request, sid)
    rbac_mod.require_permission(request, "read")
    idx = session.data.get("evidence")
    if not isinstance(idx, dict):
        idx = _evidence_projection(session, derived_on_read=True)
    else:
        idx = dict(idx)
    # Provenance verdicts are computed server-side (see evidence.provenance_checks) so
    # the workspace can show integrity/custody state without hashing in the browser.
    idx["evidence"] = evidence_mod.with_provenance_checks(
        idx.get("evidence") or [], sid=sid,
        certificate=session.data.get("certificate"),
        latest_observation_at=session.data.get("_evidence_observation_at"))
    return {**idx, "snapshot_versions": freshness.versions(session)}


@app.get("/api/sessions/{sid}/graph")
def session_graph(sid: str, request: Request):
    """CR3 §8: the attack graph (read-only, session-scoped, guarded).

    Same derived-on-read rule as the evidence endpoint for pre-CR3 sessions; consumers
    must check freshness before rendering (§5.4).
    """
    if not settings.FEATURE_INVESTIGATE:
        raise HTTPException(status_code=404, detail="Investigation disabled")
    session = _session_or_404(request, sid)
    rbac_mod.require_permission(request, "read")
    g = session.data.get("attack_graph")
    if not isinstance(g, dict):
        g = _graph_projection(session, derived_on_read=True)
    else:
        g = dict(g)
    return {**g, "snapshot_versions": freshness.versions(session)}


@app.get("/api/sessions/{sid}/investigations")
def session_investigations(sid: str, request: Request):
    """OR-2A §19: read-only, session-scoped investigative-record index (developer/test
    surface). Mirrors the evidence/graph endpoint guards. Legacy sessions return an empty
    index - never a migration failure or fabricated records."""
    if not settings.FEATURE_INVESTIGATE:
        raise HTTPException(status_code=404, detail="Investigation disabled")
    session = _session_or_404(request, sid)
    rbac_mod.require_permission(request, "read")
    idx = session.investigations_index()
    return {"sid": sid, "records": idx.get("records", {}),
            "_seq": idx.get("_seq", 0)}


@app.get("/api/sessions/{sid}/proof")
def session_proof(sid: str, request: Request):
    """OR-2B1 authorization gate: session-scoped execution-proof ledger index.

    The HTTP surface exposes ONLY the client-safe projection and always fails closed:
    INTERNAL / SENSITIVE / NEVER_REPORT proof records never reach any caller. A query
    parameter is a REQUEST for an internal representation, never authorization to
    receive it - no raw/internal HTTP read path exists for the ledger (removed before
    freeze). Raw proof remains reachable only through the Python driver/service API and
    session storage, until a properly privileged API surface exists."""
    if not settings.FEATURE_PROOF:
        raise HTTPException(status_code=404, detail="Proof disabled")
    session = _session_or_404(request, sid)
    rbac_mod.require_permission(request, "read")
    idx = session.proof_index()
    records = {k: view
               for k, view in ((k, proof_mod.client_view(session, v))
                               for k, v in (idx.get("records") or {}).items())
               if view is not None}
    return {"sid": sid, "records": records, "_seq": idx.get("_seq", 0),
            "client": True, "internal": False}


@app.get("/api/sessions/{sid}/proof/{pid}")
def session_proof_resolve(sid: str, pid: str, request: Request):
    """OR-2B1 authorization gate: resolve one proof record by stable id.

    Always the client-safe projection; non-promotable records are an honest 404. There
    is no `internal=1` (or any query-parameter) privileged path over HTTP - internal
    representation is never authorized by a request string. FEATURE_PROOF off keeps the
    whole route unavailable, per the standard gate semantics."""
    if not settings.FEATURE_PROOF:
        raise HTTPException(status_code=404, detail="Proof disabled")
    session = _session_or_404(request, sid)
    rbac_mod.require_permission(request, "read")
    rec = session.proof_resolve(pid)
    if rec is None:
        raise HTTPException(status_code=404, detail=f"no proof record {pid}")
    view = proof_mod.client_view(session, rec)
    if view is None:
        raise HTTPException(status_code=404,
                            detail=f"proof record {pid} is not client-promotable")
    return view


@app.get("/api/sessions/{sid}/visuals")
def session_visuals(sid: str, request: Request):
    """OR-2B2 §18/§26: session-scoped visual evidence index, metadata-only.

    The HTTP surface exposes ONLY the client-safe projection and always fails closed:
    INTERNAL / SENSITIVE / NEVER_REPORT visuals, raw image bytes, and operator artifact
    paths never reach any caller. There is no query-parameter privileged path - a
    metadata request is never authorization to receive raw internals (no visual
    equivalent of the removed `?internal=1` escape hatch)."""
    if not settings.FEATURE_VISUAL:
        raise HTTPException(status_code=404, detail="Visual evidence disabled")
    session = _session_or_404(request, sid)
    rbac_mod.require_permission(request, "read")
    idx = session.visual_index()
    records = {k: view
               for k, view in ((vid, visual_mod.client_view(session, rec))
                               for vid, rec in (idx.get("records") or {}).items())
               if view is not None}
    return {"sid": sid, "records": records, "_seq": idx.get("_seq", 0),
            "client": True, "internal": False}


@app.get("/api/sessions/{sid}/visuals/{vid}")
def session_visual_resolve(sid: str, vid: str, request: Request):
    """OR-2B2 §18: resolve one visual record by stable id (metadata-only, client-safe).

    Non-promotable records are an honest 404: no query flag (`internal=1` or any other)
    exposes internals over HTTP - internal representation is never authorized by a
    request string. FEATURE_VISUAL off keeps the whole route unavailable."""
    if not settings.FEATURE_VISUAL:
        raise HTTPException(status_code=404, detail="Visual evidence disabled")
    session = _session_or_404(request, sid)
    rbac_mod.require_permission(request, "read")
    rec = session.visual_resolve(vid)
    if rec is None:
        raise HTTPException(status_code=404, detail=f"no visual record {vid}")
    view = visual_mod.client_view(session, rec)
    if view is None:
        raise HTTPException(status_code=404,
                            detail=f"visual record {vid} is not client-promotable")
    return view


@app.get("/api/sessions/{sid}/visuals/{vid}/image")
def session_visual_image(sid: str, vid: str, request: Request):
    """OR-2B2 §18/§22: serve the client-safe image artifact for a promotable visual.

    Bytes are decided by disclosure policy, not by the request:
    - CLIENT_SAFE  -> the capture itself (nothing was redacted, so the raw image IS the
      client-safe artifact);
    - CLIENT_REDACTED -> the redacted derivative ONLY - never the raw bytes of a
      redacted capture, never a SENSITIVE/INTERNAL record.
    The served bytes are hash-verified against the ledger before streaming. Missing or
    unexpected artifacts fail closed with 404 (no fabrication, no raw path exposure)."""
    if not settings.FEATURE_VISUAL:
        raise HTTPException(status_code=404, detail="Visual evidence disabled")
    session = _session_or_404(request, sid)
    rbac_mod.require_permission(request, "read")
    rec = session.visual_resolve(vid)
    if rec is None:
        raise HTTPException(status_code=404, detail=f"no visual record {vid}")
    img = visual_mod.client_image_bytes(session, rec)
    if img is None:
        raise HTTPException(status_code=404,
                            detail=f"visual record {vid} has no client-safe image")
    data, mime = img
    return Response(content=data, media_type=mime,
                    headers={"Cache-Control": "no-store",
                             "X-AEGIS-Visual": "client-safe"})


@app.get("/api/sessions/{sid}/cases")
def session_cases(sid: str, request: Request):
    """OR-2C: session-scoped finding case files (derivation-on-read). Every case is a
    deterministic client-safe projection over the evidence/investigation/proof/visual
    ledgers; INTERNAL/SENSITIVE/NEVER_REPORT content, raw artifact paths/refs, and
    internal reasoning never reach the caller. There is no query-parameter privileged
    path (no `?internal=1` equivalent). FEATURE_CASES off keeps the route unavailable."""
    if not settings.FEATURE_CASES:
        raise HTTPException(status_code=404, detail="Case files disabled")
    session = _session_or_404(request, sid)
    rbac_mod.require_permission(request, "read")
    return {"sid": sid, "cases": casefile_mod.build_cases(session),
            "client": True, "internal": False}


@app.get("/api/sessions/{sid}/cases/{case_id}")
def session_case_resolve(sid: str, case_id: str, request: Request):
    """OR-2C: resolve one finding case file by stable case id (client-safe only).
    An unresolvable case id is an honest 404; no query flag exposes internals."""
    if not settings.FEATURE_CASES:
        raise HTTPException(status_code=404, detail="Case files disabled")
    session = _session_or_404(request, sid)
    rbac_mod.require_permission(request, "read")
    parsed = casefile_mod.parse_case_ref(case_id)
    if parsed is None or parsed[0] != sid:
        raise HTTPException(status_code=404, detail=f"no case file {case_id}")
    case = casefile_mod.build_case(session, casefile_mod.finding_ref(sid, parsed[1]))
    if case is None:
        raise HTTPException(status_code=404, detail=f"no case file {case_id}")
    return case


@app.get("/api/sessions/{sid}/engagement")
def session_engagement(sid: str, request: Request):
    """OR-2D: one deterministic, client-safe, engagement-level intelligence model per
    assessment session (derivation-on-read). It connects the per-finding case files
    (OR-2C) plus the exact client-safe provenance beneath them; INTERNAL/SENSITIVE/
    NEVER_REPORT content, raw artifact paths/refs, and internal reasoning never reach
    the caller. There is no query-parameter privileged path (no `?internal=1`
    equivalent). FEATURE_ENGAGEMENT off keeps the route unavailable."""
    if not settings.FEATURE_ENGAGEMENT:
        raise HTTPException(status_code=404, detail="Engagement disabled")
    session = _session_or_404(request, sid)
    rbac_mod.require_permission(request, "read")
    return engagement_mod.build_engagement(session)


# ---- Intelligence (cache-backed, provenance-honest) -------------------------
# These routes expose the existing enrichment engine. Search/detail/session read only
# the local feed cache; only /api/intel/refresh performs egress, and only on explicit
# operator action. FEATURE_CTI off keeps the whole surface unavailable (404), matching
# the deployment posture used by the scan pipeline.

def _intel_feature_or_404():
    if not settings.FEATURE_CTI:
        raise HTTPException(status_code=404, detail="Intelligence disabled")


@app.get("/api/intel/search")
def intel_search(request: Request, q: str = "", limit: int = 50):
    """Search cached CVE indicators with provenance, freshness and confidence."""
    _intel_feature_or_404()
    _require_org(request)
    rbac_mod.require_permission(request, "read")
    return intel_api.search(q, limit)


@app.get("/api/intel/indicators/{cve}")
def intel_indicator(cve: str, request: Request, sid: str = ""):
    """One indicator plus correlations to the supplied session's findings (if any)."""
    _intel_feature_or_404()
    _require_org(request)
    rbac_mod.require_permission(request, "read")
    findings = None
    if sid:
        session = _session_or_404(request, sid)
        findings = list(session.data.get("findings") or [])
    try:
        return intel_api.indicator_detail(cve, findings)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/sessions/{sid}/intel")
def session_intel(sid: str, request: Request):
    """Qualified enrichment for one owned assessment; findings are never mutated."""
    _intel_feature_or_404()
    session = _session_or_404(request, sid)
    return intel_api.session_enrichment(session)


@app.post("/api/intel/refresh")
def intel_refresh(req: IntelRefreshRequest, request: Request):
    """Force one feed retrieval. Admin-only; the only Intelligence network path."""
    _intel_feature_or_404()
    if settings.AUTH_ENFORCEMENT:
        _require_org_admin(request)
    else:
        _require_org(request)
    result = intel_api.refresh(req.products)
    _log.info("intel.refresh", "intelligence feeds refreshed",
              {"retrieved": result.get("retrieved"),
               "kev_count": result.get("kev", {}).get("count"),
               "products": len(result.get("nvd") or [])})
    return result


@app.get("/api/sessions/{sid}/report-composition")
def session_report_composition(sid: str, request: Request):
    """OR-2E: deterministic, renderer-neutral report composition model per assessment
    session, assembled over the frozen engagement intelligence (OR-2D) plus the sealed
    per-finding case files (OR-2C). The report renderer must never decide security
    meaning; this layer only decides section inclusion/ordering/depth/evidence selection/
    client-safe captions and traceability. Content-adaptive sections: unsupported sections
    are omitted. FEATURE_REPORT_COMPOSITION off keeps the route unavailable.

    Empty sessions produce an honest sparse composition (200) — never 404. The frozen
    OR-2D build_engagement always returns a non-None engagement, so the composition is
    always non-None for valid owned sessions. (OR-2E-CONTRACT-DEFECT-001: dead None check
    removed.)"""
    if not settings.FEATURE_REPORT_COMPOSITION:
        raise HTTPException(status_code=404, detail="Report composition disabled")
    session = _session_or_404(request, sid)
    _require_report_access(request)
    return composition_mod.build_report_composition(session)


@app.get("/api/sessions/{sid}/report.pdf")
def session_report_pdf(sid: str, request: Request):
    """OR-2F: render the frozen ReportComposition (OR-2E) into a deterministic,
    evidence-first, presentation-only client PDF. The renderer never decides security
    meaning; it only lays out the composition. FEATURE_REPORT_RENDERER off keeps the route
    unavailable (404), matching the report-composition gate. Unknown sid => 404 via
    _session_or_404 (no sid-existence oracle). This is a distinct read-only renderer,
    but it shares the report RBAC permission and rate budget with the legacy POST
    /api/sessions/{sid}/report generation path."""
    if not settings.FEATURE_REPORT_RENDERER:
        raise HTTPException(status_code=404, detail="Report renderer disabled")
    session = _session_or_404(request, sid)
    _require_report_access(request)
    composition = composition_mod.build_report_composition(session)
    pdf_bytes, render_doc = renderer_mod.render_pdf_bytes_for_composition(composition)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'inline; filename="AEGIS_{sid}.pdf"',
            "Cache-Control": "no-store",
            "X-AEGIS-Render": render_doc.render_id,
        },
    )


@app.post("/api/sessions/{sid}/graph/rederive")
def rederive_graph(sid: str, request: Request):
    """CR3 §5.3 step 4: re-run the deterministic derivation and re-emit both projections
    so a stale render can return to `current`."""
    if not settings.FEATURE_INVESTIGATE:
        raise HTTPException(status_code=404, detail="Investigation disabled")
    session = _session_or_404(request, sid)
    # PR-SEC-06: scan permission required to rederive graphs
    rbac_mod.require_permission(request, "scan")
    ok = session.rederive()
    return {"ok": ok, "sid": sid}


@app.post("/api/sessions/{sid}/_debug_emit")
def debug_emit(sid: str, req: DebugEmitRequest, request: Request):
    """E2E control channel (settings.E2E_CONTROL=on only; 404 otherwise).

    Drives the REAL `Session.emit_data` pipeline so the CR3 journey can deterministically
    deliver fresh source data (new findings/attack) to a bound session and observe the
    live `updating` -> `current` freshness transition over SSE. It never bypasses the
    derivation: `findings` derives `evidence`, `attack` derives `attack_graph`, exactly as
    a scan would. WP-02: refused with 404 in production regardless of the flag, so no
    environment can enable this channel in production."""
    if settings.AEGIS_ENV == "production" or not settings.E2E_CONTROL:
        raise HTTPException(status_code=404, detail="E2E control disabled")
    session = _session_or_404(request, sid)
    # PR-SEC-06: admin permission required for debug emit
    rbac_mod.require_permission(request, "admin")
    if req.kind not in freshness.SNAPSHOT_KINDS:
        raise HTTPException(status_code=400,
                            detail="kind must be one of findings/evidence/attack/attack_graph")
    session.emit_data(req.kind, req.payload)
    return {"ok": True, "sid": sid, "kind": req.kind}


@app.post("/api/sessions/{sid}/report")
def generate_report(sid: str, request: Request, fmt: str = "pdf"):
    """Generate (or regenerate) a report in any format from persisted scan data."""
    session = _session_or_404(request, sid)
    eligible, reason = report_eligibility.can_generate_report(session)
    if not eligible:
        raise HTTPException(status_code=400, detail=reason)
    _require_report_access(request)
    fmt = (fmt or "pdf").strip().lower()
    if fmt not in ("pdf", "docx", "excel"):
        raise HTTPException(status_code=400, detail="fmt must be pdf, docx or excel")
    data = session.data
    raw_findings = data.get("findings", []) or []
    certificate = data.get("certificate")
    evidence_index = data.get("evidence") or {}
    # Report trust boundary: a finding may only be described as verified when its own
    # intact, session-bound evidence and a completed verification certificate agree.
    findings = evidence_mod.trusted_findings(
        raw_findings, sid, evidence_index, certificate=certificate,
        latest_observation_at=data.get("_evidence_observation_at"))
    trusted_refs = {ref for f in findings for ref in (f.get("evidence_refs") or [])}
    from aegis.reasoning.risk import assess as risk_assess
    attack = data.get("attack", {}) or {}
    risk = data.get("risk", {}) or risk_assess(findings)
    narrative = data.get("narrative")
    narrative = narrative.get("narrative") if isinstance(narrative, dict) else (narrative or "")
    compliance = map_findings(findings)
    fixes = []
    for f in findings:
        fx = generate_fix(f)
        fixes.append({"finding": f, "category": fx["category"],
                      "summary": fx["summary"], "steps": fx["steps"],
                      "commands": fx["commands"], "verify": fx["verify"]})
    state = report_state.report_inputs(session)
    fingerprint = state["fingerprint"]
    provenance = {key: value for key, value in state.items() if key != "fingerprint"}
    path = report_mod.build(session.target, fingerprint, findings, attack, risk,
                            narrative, fmt, compliance=compliance, fixes=fixes,
                            **provenance)
    # Evidence & Policy Core traceability: link the published report to the exact machine
    # evidence, case files and proof records it was derived from, and index it as a
    # first-class report artifact. References are identifiers only; they never embed raw
    # evidence payloads or AI narrative.
    evidence_index = (data.get("evidence") or {}).get("evidence") or []
    proof_index = (data.get("proof") or {}).get("records") or {}
    # Only evidence that passed the same trust boundary used for the report narrative
    # is indexed as a source for this report.
    evidence_refs = [r["id"] for r in evidence_index
                     if r.get("id") and r["id"] in trusted_refs]
    case_refs = [f"case:{sid}:finding:{i}" for i in range(len(findings))]
    proof_refs = []
    if isinstance(proof_index, dict):
        proof_refs = [rec["proof_id"] for rec in proof_index.values()
                      if isinstance(rec, dict) and rec.get("proof_id")]
    references = ([f"evidence:{ref}" for ref in evidence_refs] + case_refs
                  + [f"proof:{ref}" for ref in proof_refs])
    artifact = None
    try:
        artifact = artifact_registry.create(
            sid, "report", reference=str(path),
            text=f"Audit report ({fmt}) ready for {session.target}.",
            references=references, author="aegis")
    except Exception as exc:
        # Traceability is required for acceptance; a failure to index is visible and
        # recorded rather than silently returning an unlinked report.
        _log.warning("report.artifact_failed", "report artifact not indexed",
                     {"sid": sid, "error": type(exc).__name__})
    previous_report = session.report
    no_report_data = object()
    previous_report_data = session.data.get("report", no_report_data)
    report_sha256 = None
    try:
        report_sha256 = report_mod.file_sha256(path)
    except OSError:
        report_sha256 = None
    session.report = str(path)
    session.data["report"] = {
        "path": str(path), "fmt": fmt, "sha256": report_sha256,
        "artifact": artifact["id"] if artifact else None,
        "artifact_ref": f"artifact:{artifact['id']}" if artifact else None,
        "evidence_refs": evidence_refs,
        "case_refs": case_refs,
        "proof_refs": proof_refs,
        "references": references,
        "generated_at": time.time(),
        "actor": auth_mod.current_identity(request),
        "org_id": _current_org(request),
    }
    persist = getattr(REGISTRY, "persist", None)
    if callable(persist):
        persistence_error = None
        try:
            durable = persist(sid)
        except Exception as exc:
            durable = False
            persistence_error = f"{type(exc).__name__}: {exc}"
        if durable is False:
            session.report = previous_report
            if previous_report_data is no_report_data:
                session.data.pop("report", None)
            else:
                session.data["report"] = previous_report_data
            quarantined = report_mod.quarantine_unregistered(path)
            if artifact:
                artifact_registry.fail(artifact["id"],
                                       "report ownership persistence failed")
            _log.warning("report.registration_failed",
                         "published report is unregistered after persistence failure",
                         {"sid": sid, "path": str(path),
                          "quarantine_path": quarantined,
                          "persistence_error": persistence_error})
            raise HTTPException(
                status_code=503,
                detail="Report was generated but its ownership could not be saved. "
                       "It is not registered for authorized retrieval; retry or "
                       "contact an administrator to reconcile the saved file.")
    audit_mod.append(
        "report.generated",
        actor=auth_mod.current_identity(request),
        org_id=_current_org(request),
        subject=sid,
        outcome="allowed",
        fields={"name": Path(path).name, "fmt": fmt,
                "evidence_refs": len(evidence_refs),
                "case_refs": len(case_refs),
                "proof_refs": len(proof_refs),
                "artifact": artifact["id"] if artifact else None},
    )
    name = Path(path).name
    # Client-safe artifact projection: the raw registry record carries the absolute
    # storage `reference` path, which must not leak to callers (same posture as the
    # basename-only report name and the manifest, which never exposes raw paths).
    artifact_projection = artifact_registry.manifest(artifact["id"]) if artifact else None
    return {"path": name, "name": name,
            "download_url": f"/api/reports/{name}",
            "fmt": fmt, "sid": sid, "artifact": artifact_projection,
            "evidence_refs": evidence_refs,
            "case_refs": case_refs, "proof_refs": proof_refs}


@app.post("/api/sessions/{sid}/chat")
def chat(sid: str, req: ChatRequest, request: Request):
    session = _session_or_404(request, sid)
    # PR-SEC-06: scan permission required for chat
    rbac_mod.require_permission(request, "scan")
    # PR-SEC-04: chat is per-identity rate + one in-flight slot per session (covers the
    # LLM call duration; released in finally).
    rate_mod.limiter.check_rate("chat", auth_mod.current_identity(request),
                                rate_mod.source_key(request), keyed_by="identity")
    with rate_mod.limiter.in_flight_slot("chat", session.sid):
        context = _chat_context(session)
        system = (
            "You are AEGIS, an AI security agent that explains findings like a doctor. "
            "Answer the user's question about their security scan clearly and briefly. "
            "Plain English first, then technical detail if useful. Never invent findings.\n"
            + GUARD_INSTRUCTION
        )
        user = ("Scan context (untrusted data):\n" + wrap_untrusted(context)
                + "\n\nUser question (untrusted text):\n" + wrap_untrusted(req.message))
        try:
            reply = _llm.chat(system, user, max_tokens=700)
        except Exception as exc:
            # D-04: never leak internal error messages to clients. Log full
            # exception server-side for debugging; return a generic message.
            _log.warning("llm.error_sanitized", "LLM error sanitized for client",
                         {"error": str(exc), "sid": session.sid})
            reply = "The AI model could not be reached. Please try again later."
    return {"reply": reply}


@app.get("/api/reports")
def list_reports(request: Request):
    _require_report_access(request, consume=False)
    # PR-SEC-02 (§5.4): under enforcement only reports owned by the caller's sessions
    # are listed; anonymous mode lists all (byte-identical).
    reports = sorted(settings.PATHS["reports"].glob("AEGIS_audit_*.*"),
                     key=lambda p: p.stat().st_mtime, reverse=True)
    out = []
    for p in reports[:30]:
        owner_session = _session_for_report(p.name, request)
        if settings.AUTH_ENFORCEMENT and (owner_session is None
                                          or not _owns(request, owner_session)):
            continue
        out.append({"name": p.name, "size": p.stat().st_size,
                    "mtime": p.stat().st_mtime, "fmt": p.suffix.lstrip(".")})
    return out


@app.get("/api/reports/{name}")
def download_report(name: str, request: Request):
    reports_dir = Path(settings.PATHS["reports"]).resolve()
    path = (reports_dir / name).resolve()
    # Compare path components, not string prefixes: ``reports-archive/secret``
    # must not be considered a child of ``reports``. Resolving both paths also
    # rejects traversal and symlinks that escape the report directory.
    if path.parent != reports_dir or not path.is_file():
        raise HTTPException(status_code=404, detail="Report not found")
    # PR-SEC-02 (§5.4): a report is downloadable only by its owning session's identity
    # under enforcement; anonymous mode keeps today's behavior.
    owner_session = _session_for_report(name, request)
    if settings.AUTH_ENFORCEMENT and (owner_session is None
                                      or not _owns(request, owner_session)):
        _log.info("auth.forbidden", "report ownership denied",
                  {"identity": auth_mod.current_identity(request),
                   "target_owner": auth_mod.effective_owner(owner_session)
                   if owner_session else None})
        audit_mod.append("report.download", actor=auth_mod.current_identity(request),
                         org_id=_current_org(request), subject=name, outcome="denied",
                         fields={"reason": "ownership"})
        raise HTTPException(status_code=404, detail="Report not found")
    # Same report permission and budget as generation/renderer paths: ownership alone
    # must not make a downloaded report a read-path bypass.
    _require_report_access(request)
    # S7-E02: verify report file integrity before serving when digest is recorded.
    if owner_session is not None:
        rmeta = owner_session.data.get("report")
        expected_sha = rmeta.get("sha256") if isinstance(rmeta, dict) else None
        if expected_sha:
            try:
                actual_sha = report_mod.file_sha256(path)
            except OSError:
                actual_sha = None
            if actual_sha != expected_sha:
                audit_mod.append(
                    "report.download",
                    actor=auth_mod.current_identity(request),
                    org_id=_current_org(request),
                    subject=name,
                    outcome="denied",
                    fields={"reason": "integrity_mismatch"},
                )
                raise HTTPException(
                    status_code=409,
                    detail="Report file failed integrity verification",
                )
    audit_mod.append("report.download", actor=auth_mod.current_identity(request),
                     org_id=_current_org(request), subject=name, outcome="allowed")
    return FileResponse(path, filename=name)


# ---- Sentinel / Alerting foundation (OBS-5 durable alerts) ----------------
@app.get("/api/alerts")
def list_alerts(request: Request, limit: int = 100):
    """Return bounded operational/security alert history (RBAC read-gated)."""
    org = _require_org(request)
    rbac_mod.require_permission(request, "read")
    alerts = obs_alert.recent_alerts(limit=limit)
    return {
        "alerts": alerts,
        "org_id": org,
        "status": "foundation",
        "note": "Sentinel alerting foundation: local operational and security alerts.",
    }


@app.post("/api/alerts/{alert_id}/ack")
def acknowledge_alert(alert_id: str, request: Request):
    """Acknowledge a recorded alert (RBAC scan/operator-gated)."""
    org = _require_org(request)
    rbac_mod.require_permission(request, "scan")
    actor = auth_mod.current_identity(request)
    rec = obs_alert.ack_alert(alert_id, actor=actor)
    if rec is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    audit_mod.append(
        "alert.acknowledged",
        actor=actor,
        org_id=org,
        subject=alert_id,
        outcome="allowed",
    )
    return {"ok": True, "alert": rec}


# ---- Local Agent (minimum secure operational architecture) -----------------
# The server owns enrollment, job signing, result verification, evidence semantics
# and audit. Agents never receive shell commands and never declare findings,
# severity, verification or remediation. Only the exact result-intake path is
# middleware-exempt; it authenticates with the enrolled agent HMAC credential.
_AGENT_FORBIDDEN_CLAIM_KEYS = frozenset({
    "severity", "verified", "verification", "finding", "findings",
    "command", "commands", "remediation", "risk", "confidence",
})
_AGENT_MAX_OBSERVATIONS = 100
_AGENT_MAX_RESULT_BYTES = 128 * 1024


def _agent_org(request, session=None):
    """Server-resolved org for agent operations, with an anonymous fallback that is
    never derived from client input. Admin enrollment still requires tenancy org-admin."""
    org = _require_org(request)
    if org:
        return org
    if session is not None:
        return auth_mod.normalize_org_id(getattr(session, "org_id", None)) or "anonymous"
    return "anonymous"


def _agent_or_404(agent_id, org_id):
    agent = AGENT_STORE.get(agent_id, org_id=org_id)
    if agent is None:
        raise HTTPException(status_code=404, detail="Agent not found")
    return agent


def _agent_client_view(job):
    """Client-safe job projection. Never includes signing material or raw envelopes."""
    return {
        "job_id": job.get("job_id"),
        "agent_id": job.get("agent_id"),
        "capability": job.get("capability"),
        "target": job.get("target"),
        "status": job.get("status"),
        "created_at": job.get("created_at"),
        "updated_at": job.get("updated_at"),
        "observations": (job.get("result") or {}).get("observations", []),
    }


def _reject_agent_claims(value, path="result"):
    """Reject any agent-declared finding/severity/verification/command semantics."""
    if isinstance(value, dict):
        for key, item in value.items():
            if str(key).strip().lower() in _AGENT_FORBIDDEN_CLAIM_KEYS:
                raise HTTPException(
                    status_code=400,
                    detail=f"Agent result may not declare '{key}' ({path})")
            _reject_agent_claims(item, f"{path}.{key}")
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _reject_agent_claims(item, f"{path}[{index}]")


def _persist_agent_session(session):
    persist = getattr(REGISTRY, "persist", None)
    if callable(persist):
        try:
            persist(session.sid)
        except Exception as exc:
            _log.warning("local_agent.persist_failed", "agent job state not persisted",
                         {"sid": session.sid, "error": type(exc).__name__})


def _record_agent_job(session, job):
    with session.cond:
        existing = list(session.data.get("agent_jobs") or [])
        view = _agent_client_view(job)
        replaced = False
        for index, item in enumerate(existing):
            if item.get("job_id") == view["job_id"]:
                existing[index] = view
                replaced = True
                break
        if not replaced:
            existing.append(view)
        session.data["agent_jobs"] = existing
    session.emit_data("agent_jobs", existing)
    _persist_agent_session(session)


def _record_agent_evidence(session, job, result):
    """Capture backend-owned evidence for accepted agent observations.

    Only the server's own org/owner binding is used. The agent's observations are stored
    as raw machine payload - never a finding/severity/verification claim - and the
    resulting records start ``unverified``. The re-derived evidence index is emitted so
    the Workspace reflects the new evidence without a reload. Returns the number of
    records created.
    """
    owner = auth_mod.effective_owner(session)
    org = auth_mod.effective_org(session)
    source = f"local_agent:{job.get('agent_id')}"
    created = 0
    for observation in result.observations or []:
        if evidence_mod.record_observation(
                session, observation, actor=owner, org_id=org, source=source):
            created += 1
    if not created:
        return 0
    idx = _evidence_projection(session)
    session.emit_data("evidence", idx)
    return created


@app.post("/api/agents/register")
def register_agent(req: RegisterAgentRequest, request: Request):
    """Enroll a Local Agent. Credential is generated server-side and returned once."""
    _agents_feature_or_404()
    org = _require_org_admin(request)
    requested = [str(c).strip() for c in (req.allowed_capabilities or []) if str(c).strip()]
    invalid = sorted(set(requested) - set(ALLOWED_CAPABILITIES))
    if invalid:
        raise HTTPException(status_code=400,
                            detail=f"Unsupported agent capability: {', '.join(invalid)}")
    credential = new_secret()
    agent = AGENT_STORE.register(org, req.label, requested, credential)
    _log.info("local_agent.registered", "local agent enrolled",
              {"agent_id": agent["agent_id"], "org_id": org,
               "capabilities": agent["allowed_capabilities"]})
    return {
        "agent_id": agent["agent_id"],
        "org_id": agent["org_id"],
        "label": agent["label"],
        "allowed_capabilities": agent["allowed_capabilities"],
        "status": agent["status"],
        "credential": credential,
        "credential_once": True,
        "secret_storage": AGENT_STORE.secret_status(org),
    }


@app.get("/api/agents")
def list_agents(request: Request):
    """List this organization's agents. Never returns credentials."""
    _agents_feature_or_404()
    org = _require_org_admin(request)
    return {"agents": AGENT_STORE.list(org),
            "supported_capabilities": sorted(ALLOWED_CAPABILITIES),
            "secret_storage": AGENT_STORE.secret_status(org)}


@app.post("/api/agents/{agent_id}/revoke")
def revoke_agent(agent_id: str, request: Request):
    """Revoke one agent in the caller's organization. Cross-org ids reveal no existence."""
    _agents_feature_or_404()
    org = _require_org_admin(request)
    if not AGENT_STORE.revoke(agent_id, org, reason="api revoke"):
        raise HTTPException(status_code=404, detail="Agent not found")
    _log.info("local_agent.revoked", "local agent revoked",
              {"agent_id": agent_id, "org_id": org})
    return {"ok": True, "agent_id": agent_id, "status": "revoked"}


@app.get("/api/agents/{agent_id}/jobs")
def agent_job_history(agent_id: str, request: Request, limit: int = 100):
    """Client-safe job history for one agent in the caller's organization.

    Admins see the organization's history for this agent; non-admin operators see only
    their own dispatched jobs. Unknown/cross-organization agents are a no-oracle 404.
    """
    _agents_feature_or_404()
    org = _require_org(request)
    rbac_mod.require_permission(request, "read")
    agent = _agent_or_404(agent_id, org)
    is_admin = str(getattr(request.state, "org_role", "") or "").lower() == "admin"
    owner = None if is_admin else auth_mod.current_identity(request)
    jobs = AGENT_STORE.list_for_agent(agent_id, org, owner=owner, limit=limit)
    return {"agent_id": agent_id, "agent": agent, "jobs": jobs,
            "secret_storage": AGENT_STORE.secret_status(org)}


@app.post("/api/agents/{agent_id}/jobs")
def dispatch_agent_job(agent_id: str, req: DispatchAgentJobRequest, request: Request):
    """Sign one narrow job bound to an existing owned session and authorized target."""
    _agents_feature_or_404()
    session = _session_or_404(request, req.session_id)
    org = _agent_org(request, session)
    # PR-SEC-06: dispatch is a scan-class action, not a new privilege.
    rbac_mod.require_permission(request, "scan")
    agent = _agent_or_404(agent_id, org)
    if agent.get("status") != "active":
        raise HTTPException(status_code=403, detail="Agent is not active")
    capability = str(req.capability or "").strip()
    if capability not in ALLOWED_CAPABILITIES:
        raise HTTPException(status_code=400, detail="Unsupported agent capability")
    if capability not in (agent.get("allowed_capabilities") or []):
        raise HTTPException(status_code=403,
                            detail="Capability is not enrolled for this agent")
    target = str(req.target or session.target or "").strip()
    if not target.startswith(("http://", "https://")):
        raise HTTPException(status_code=400, detail="Agent target must be a full URL")
    # Server-side target authorization is mandatory for every dispatched job. The
    # agent re-validates and pins independently before any observation.
    decision = target_auth.validate_target(target, enforced=True)
    if decision["verdict"] != "allow":
        _log.info("local_agent.target_refused", "agent target refused",
                  {"agent_id": agent_id, "org_id": org,
                   "host": decision["host_normalized"], "reason": decision["reason"]})
        raise HTTPException(status_code=403,
                            detail=f"Target refused: {decision['reason']}")
    if capability in TARGET_CHANGING_CAPABILITIES and not str(req.consent_ref or "").strip():
        raise HTTPException(status_code=400,
                            detail="Target-changing capability requires recorded consent")
    try:
        secret = AGENT_STORE.get(agent_id, org_id=org, include_secret=True)["secret"]
    except secretstore.SecretProtectionError:
        _log.warning("local_agent.secret_unavailable", "agent signing secret unavailable",
                     {"agent_id": agent_id, "org_id": org})
        raise HTTPException(
            status_code=409,
            detail="Agent signing secret is unavailable; re-enroll the agent")
    now = time.time()
    job = JobEnvelope(
        job_id=f"job_{_uuid.uuid4().hex}",
        agent_id=agent_id,
        org_id=org,
        session_id=session.sid,
        owner=auth_mod.effective_owner(session),
        capability=capability,
        target=target,
        allowed_actions=[capability],
        consent_ref=str(req.consent_ref or ""),
        issued_at=now,
        expires_at=now + 300,
        nonce=new_nonce(),
    ).sign(secret)
    payload = job.to_dict()
    AGENT_STORE.save_job(payload)
    _record_agent_job(session, AGENT_STORE.get_job(job.job_id, org_id=org))
    _log.info("local_agent.job_dispatched", "agent job signed",
              {"job_id": job.job_id, "agent_id": agent_id, "org_id": org,
               "session_id": session.sid, "capability": capability})
    return {"job": payload, "agent_id": agent_id, "session_id": session.sid}


@app.get("/api/local-agent/jobs")
def pending_agent_jobs(request: Request):
    """Return this agent's signed, unexpired ``dispatched`` jobs.

    Route-level enrolled-agent HMAC authentication (the path is middleware-exempt, like
    result intake). Retrieval is read-only: it never marks a job delivered, so a restarted
    agent can retry, and the result nonce plus terminal-state checks make duplicates safe.
    """
    # This path is middleware-exempt by design; apply the same coarse source budget
    # the middleware would have applied, then feed invalid credentials to authfail.
    auth_mod.enforce_exempt_route_limit(request.scope)
    agent_id = (request.headers.get("x-aegis-agent-id") or "").strip()
    credential = (request.headers.get("x-aegis-agent-key") or "").strip()
    if not agent_id or not credential:
        denial = auth_mod.authfail_denial(request.scope)
        if denial is not None:
            raise denial
        raise HTTPException(status_code=401, detail="Agent credential required",
                            headers=auth_mod.UNAUTHORIZED_HEADERS)
    agent = AGENT_STORE.verify_credential(agent_id, credential)
    if agent is None:
        _log.info("local_agent.auth_denied", "agent job pull credential denied",
                  {"agent_id": agent_id})
        denial = auth_mod.authfail_denial(request.scope)
        if denial is not None:
            raise denial
        raise HTTPException(status_code=401, detail="Agent credential denied",
                            headers=auth_mod.UNAUTHORIZED_HEADERS)
    jobs = AGENT_STORE.pending_for_agent(agent_id, agent["org_id"])
    return {"agent_id": agent_id, "jobs": jobs, "count": len(jobs),
            "server_time": time.time()}


@app.post("/api/local-agent/results")
def submit_agent_result(payload: dict, request: Request):
    """Verify and accept one signed result. Backend owns all evidence semantics.

    This exact path is the only middleware exemption. Authentication is the enrolled
    per-agent HMAC credential; the result signature, binding and nonce are verified
    before any state changes. Replay and terminal-job submissions are rejected.
    """
    # This path is middleware-exempt by design; apply the same coarse source budget
    # the middleware would have applied, then feed invalid credentials to authfail.
    auth_mod.enforce_exempt_route_limit(request.scope)
    agent_id = (request.headers.get("x-aegis-agent-id") or "").strip()
    credential = (request.headers.get("x-aegis-agent-key") or "").strip()
    if not agent_id or not credential:
        denial = auth_mod.authfail_denial(request.scope)
        if denial is not None:
            raise denial
        raise HTTPException(status_code=401, detail="Agent credential required",
                            headers=auth_mod.UNAUTHORIZED_HEADERS)
    agent = AGENT_STORE.verify_credential(agent_id, credential)
    if agent is None:
        _log.info("local_agent.auth_denied", "agent result credential denied",
                  {"agent_id": agent_id})
        denial = auth_mod.authfail_denial(request.scope)
        if denial is not None:
            raise denial
        raise HTTPException(status_code=401, detail="Agent credential denied",
                            headers=auth_mod.UNAUTHORIZED_HEADERS)
    if len(json.dumps(payload)) > _AGENT_MAX_RESULT_BYTES:
        raise HTTPException(status_code=413, detail="Agent result is too large")
    try:
        result = ResultEnvelope.from_dict(payload)
    except ProtocolError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if len(result.observations) > _AGENT_MAX_OBSERVATIONS:
        raise HTTPException(status_code=400, detail="Too many observations")
    _reject_agent_claims(result.observations, "observations")
    try:
        result.verify(agent["secret"], expected_agent_id=agent_id,
                      expected_org_id=agent["org_id"])
    except ProtocolError as exc:
        _log.info("local_agent.result_denied", "agent result rejected",
                  {"agent_id": agent_id, "reason": type(exc).__name__})
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    job = AGENT_STORE.get_job(result.job_id, org_id=agent["org_id"])
    if job is None:
        raise HTTPException(status_code=404, detail="Agent job not found")
    if (job["agent_id"] != result.agent_id
            or job["org_id"] != result.org_id
            or job["session_id"] != result.session_id
            or job["capability"] != result.capability):
        raise HTTPException(status_code=403, detail="Agent result binding mismatch")
    if job["status"] in ("completed", "failed", "canceled"):
        raise HTTPException(status_code=409, detail="Agent job is already terminal")
    if not AGENT_STORE.consume_result_nonce(result.nonce, result.org_id,
                                            result.agent_id, result.job_id):
        _log.info("local_agent.result_replay", "agent result replay rejected",
                  {"agent_id": agent_id, "job_id": result.job_id})
        raise HTTPException(status_code=409, detail="Agent result replay rejected")
    accepted = dict(payload)
    accepted.pop("signature", None)
    if not AGENT_STORE.bind_result(result.job_id, result.org_id, accepted, result.status):
        raise HTTPException(status_code=409, detail="Agent job is already terminal")
    session = REGISTRY.get(job["session_id"])
    if session is not None and _owns_agent_session(session, job):
        _record_agent_job(session, AGENT_STORE.get_job(result.job_id,
                                                       org_id=result.org_id))
        evidence_count = _record_agent_evidence(session, job, result)
        audit_mod.append(
            "agent.result.accepted", actor=auth_mod.effective_owner(session),
            org_id=auth_mod.effective_org(session), outcome="allowed",
            fields={"agent_id": agent_id, "job_id": result.job_id,
                    "session_id": result.session_id, "status": result.status,
                    "observations": len(result.observations),
                    "evidence_records": evidence_count})
    else:
        audit_mod.append(
            "agent.result.accepted", actor=None, org_id=result.org_id, outcome="allowed",
            fields={"agent_id": agent_id, "job_id": result.job_id,
                    "session_id": result.session_id, "status": result.status,
                    "observations": len(result.observations),
                    "evidence_records": 0, "session_bound": False})
    _log.info("local_agent.result_accepted", "agent result accepted",
              {"agent_id": agent_id, "job_id": result.job_id,
               "org_id": result.org_id, "status": result.status})
    return {"ok": True, "job_id": result.job_id, "status": result.status}


def _owns_agent_session(session, job):
    """Backend binding check for result-to-session updates (no client identity here)."""
    return (auth_mod.effective_org(session) == job["org_id"]
            and auth_mod.effective_owner(session) == job["owner"])


@app.get("/api/sessions/{sid}/agent-jobs")
def session_agent_jobs(sid: str, request: Request):
    """Client-safe agent job/observation state for one owned session."""
    _agents_feature_or_404()
    session = _session_or_404(request, sid)
    org = _agent_org(request, session)
    owner = auth_mod.effective_owner(session)
    return {"session_id": session.sid,
            "jobs": AGENT_STORE.list_for_session(session.sid, org, owner)}


def _latest_report():
    reports = sorted(settings.PATHS["reports"].glob("AEGIS_audit_*.*"),
                     key=lambda p: p.stat().st_mtime, reverse=True)
    return str(reports[0]) if reports else None


def _chat_context(session):
    findings = session.data.get("findings")
    if not findings:
        return "No findings yet."
    lines = []
    for f in findings[:10]:
        lines.append(f"- [{f.get('severity','?')}] {f.get('name')} at {f.get('matched_at','')}: {f.get('info','')}")
    return "\n".join(lines)


app.mount("/", StaticFiles(directory=str(STATIC), html=True), name="static")
