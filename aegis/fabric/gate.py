"""Capability Fabric production boundary gate (Phase 02, acceptance).

Thin adapter between the frozen ``FabricPipeline`` runtime and the existing
Phase-01 application seam (``agent._stage_scan``). The gate:

- builds a **fresh, per-attempt** ``FabricEnvironment`` (no mutable singleton
  evidence or authorization state; the singleton may hold config only)
- snapshots the ceiling/ownership each request (config changes affect
  subsequent requests only)
- preserves every effective mode exactly (LEGACY, SHADOW_PLAN, SHADOW_IMPORT,
  AUTHORITATIVE_FABRIC, INVALID_SHADOW_ON/denied)
- passes the authenticated principal, session identity, and cancellation token
  through to the pipeline (authz is already enforced at the session admission
  edge; the gate mirrors it for the fabric probe)
- projects the run outcome into an honest legacy-shaped probe so the existing
  Phase-01 assessment pipeline is untouched
- emits the truthful engine and fabric status for the session data surface

Additive only, frozen dataclasses, vocabulary constants, fail-closed, no inline
``#`` comments, no ``enum.Enum``.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Optional
from uuid import uuid4

from config import settings

from aegis import ui
from aegis.execution import EXECUTIONS
from aegis.fabric import orchestration as orch
from aegis.fabric.adapter import make_httpx_probe_compat_adapter
from aegis.fabric.events import EventRegistry
from aegis.fabric.records import EvidenceStore, RecordStore
from aegis.fabric.registry import CapabilityRegistry
from aegis.fabric.resolve import (
    CEILING_ON,
    effective_execution_mode,
    MODE_AUTHORITATIVE_FABRIC,
    MODE_INVALID_SHADOW_ON,
    MODE_SHADOW_IMPORT,
    MODE_SHADOW_PLAN,
)
from aegis.fabric.standin_provider import STANDIN_VERSION
from aegis.fabric.truth import OwnershipCutover
from aegis.observability.trace import get_session_id

_CAP_ID = orch.CAPABILITY_ID
_OP_ID = orch.OPERATION_ID

# ---------------------------------------------------------------------------
# 1. Probe states (additive to the Phase-01 vocabulary)
# ---------------------------------------------------------------------------

PROBE_OBSERVED = "OBSERVED"
PROBE_NONE = "NONE"
PROBE_DENIED = "DENIED"
PROBE_UNAVAILABLE = "UNAVAILABLE"
PROBE_NOT_RUN = "NOT_RUN"
PROBE_FAILED = "FAILED"
PROBE_INTERRUPTED = "INTERRUPTED"

PROBE_STATES = frozenset({
    PROBE_OBSERVED,
    PROBE_NONE,
    PROBE_DENIED,
    PROBE_UNAVAILABLE,
    PROBE_NOT_RUN,
    PROBE_FAILED,
    PROBE_INTERRUPTED,
})


# ---------------------------------------------------------------------------
# 2. Engine status labels (additive to the Phase-01 engine status vocabulary)
# ---------------------------------------------------------------------------

STATUS_COMPLETED = "completed"
STATUS_UNAVAILABLE = "unavailable"
STATUS_FAILED = "failed"
STATUS_INTERRUPTED = "interrupted"
STATUS_DENIED = "denied"
STATUS_WITHHELD = "withheld"

_NON_LEGACY_ENGINE_STATUSES = frozenset({
    STATUS_COMPLETED,
    STATUS_UNAVAILABLE,
    STATUS_FAILED,
    STATUS_INTERRUPTED,
    STATUS_DENIED,
    STATUS_WITHHELD,
})


# ---------------------------------------------------------------------------
# 3. Result dataclass (frozen)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class FingerprintProbeResult:
    """Honest, legacy-shaped projection of the Fabric probe run.

    ``probe`` is a legacy-compatible dict when ``probe_status`` is ``OBSERVED``,
    ``None`` otherwise — exactly what ``agent._stage_scan`` consumed before the
    Fabric boundary existed.
    """

    probe_status: str
    probe: Optional[dict[str, Any]]
    execution_ref: str
    execution_attempt_id: str
    execution_mode: str
    terminal_state: str
    completion_extent: str
    provider_started: bool
    provider_interacted_with_target: bool
    denied: bool
    event_count: int
    finished_event_delivered: bool
    record_count: int
    record_refs: tuple[str, ...]
    rollback_decision: str
    engine_status: Optional[str]
    status_message: Optional[str]
    policy_fact_reason: Optional[str] = None
    fabric_disabled_by_ceiling: bool = False
    parity_hold: Optional[bool] = None
    source_artifact_ref: Optional[str] = None
    record_provenance_unavailable: tuple[str, ...] = field(default_factory=tuple)
    record_provenance_not_wired: tuple[str, ...] = field(default_factory=tuple)
    stage_timings: tuple[tuple[str, float], ...] = field(default_factory=tuple)


def _record_provenance_message(
    refs: tuple[str, ...],
) -> Optional[str]:
    """User-visible diagnostic for runtime records that failed to persist.

    An ``FabricEnvironment.provenance_unavailable_refs`` list alone is not
    exposure; this turns it into a message carried on the application result so
    a failed OBS-006 write can never read as a successful recording.
    """
    if not refs:
        return None
    return (
        f"Fabric provenance incomplete: {len(refs)} runtime record(s) could "
        f"not be persisted; the scope/execution evidence for this attempt is "
        f"unavailable."
    )


def _expose_record_provenance(
    result: "FingerprintProbeResult",
    env: orch.FabricEnvironment,
) -> "FingerprintProbeResult":
    """Expose configured-store failures and no-store mode separately.

    A failed configured-store write is exposed as
    ``record_provenance_unavailable``. An absent store is exposed as
    ``record_provenance_not_wired`` with an in-memory-only message. These are
    distinct outcomes; neither is inferred from the other.
    """
    unavailable = tuple(getattr(env, "provenance_unavailable_refs", ()) or ())
    not_wired = tuple(getattr(env, "provenance_not_wired_refs", ()) or ())
    if not unavailable and not not_wired:
        return result
    messages = []
    unavailable_message = _record_provenance_message(unavailable)
    if unavailable_message:
        messages.append(unavailable_message)
    if not_wired:
        messages.append(
            f"Runtime provenance persistence is not configured for "
            f"{len(not_wired)} record(s); those records are available in memory only."
        )
    message = " ".join(messages)
    if result.status_message:
        message = f"{result.status_message} {message}"
    return replace(
        result,
        record_provenance_unavailable=unavailable,
        record_provenance_not_wired=not_wired,
        status_message=message,
    )



# ---------------------------------------------------------------------------
# 4. Cancel-token proxy for the Fabric pre-run checkpoint
# ---------------------------------------------------------------------------

class _GateCancelProxy:
    """Adapter: exposes the app's ``CancellationToken.is_canceled`` to the
    Fabric pipeline's ``getattr(token, "cancelled", False)`` pre-check.

    The Phase-02 ``run_provider_exe`` watcher loop (the mid-provider watcher)
    uses the same ``cancelled`` attribute but has a separate gap; this proxy
    fixes the pipeline-level pre-run interrupt only, which is sufficient for
    honest pre-launch cancellation (INTERRUPTED before any subprocess)."""

    __slots__ = ("_token",)

    def __init__(self, token):
        self._token = token

    @property
    def cancelled(self) -> bool:
        return self._token.is_canceled()


# ---------------------------------------------------------------------------
# 5. Fabric environment builder (stateless helper)
# ---------------------------------------------------------------------------

def _build_env(
    *,
    exe: str,
    workspace_base: str,
    session_ref: str,
    boot_id: str,
    principal: str,
    provider_version: str,
    known_versions: frozenset[str],
    ceiling: str,
    ownership: str,
) -> orch.FabricEnvironment:
    adapter = make_httpx_probe_compat_adapter(
        known_provider_versions=frozenset(known_versions),
        unsupported_provider_versions=frozenset(),
    )
    import sys as _sys
    from aegis.fabric.capability_app import _session_store_path

    def _record_store_factory() -> RecordStore:
        return RecordStore(
            session_ref=session_ref,
            store_path=_session_store_path(session_ref),
        )

    env = orch.FabricEnvironment(
        registry=CapabilityRegistry(),
        adapter=adapter,
        ownership=OwnershipCutover(),
        event_registry=EventRegistry(),
        evidence_store=EvidenceStore(),
        httpx_executable=exe,
        provider_version=provider_version,
        known_provider_versions=frozenset(known_versions),
        unsupported_provider_versions=frozenset(),
        workspace_base=workspace_base,
        session_ref=session_ref,
        boot_id=boot_id,
        principal=principal,
        ceiling=ceiling,
        record_store_factory=_record_store_factory,
    )
    env.ownership.set_ownership(_CAP_ID, _OP_ID, ownership)
    return env


# ---------------------------------------------------------------------------
# 6. Projection helpers
# ---------------------------------------------------------------------------

def _project_probe_from_records(outcome: orch.RunOutcome) -> tuple[str, Optional[dict], Optional[str]]:
    """Map Fabric observation records into a legacy-shaped probe and state.

    Returns (probe_status, probe_dict_or_None, engine_status).
    """
    terminal = outcome.terminal_state
    obs = outcome.records

    target_obs = [r for r in obs
                  if r.record_class == orch.CLASS_TARGET_OBSERVATION]
    if target_obs:
        payload = target_obs[0].semantic_payload
        probe = {
            "url": payload.get("url"),
            "status": payload.get("status_code"),
            "title": payload.get("title"),
            "server": payload.get("server"),
            "tech": payload.get("tech") or [],
        }
        return PROBE_OBSERVED, probe, STATUS_COMPLETED

    if terminal == "COMPLETED":
        return PROBE_NONE, None, STATUS_COMPLETED
    if terminal == "INTERRUPTED":
        return PROBE_INTERRUPTED, None, STATUS_INTERRUPTED
    if terminal in ("TIMED_OUT", "FAILED"):
        return PROBE_FAILED, None, STATUS_FAILED
    if terminal == "DENIED":
        return PROBE_DENIED, None, STATUS_DENIED
    return PROBE_UNAVAILABLE, None, STATUS_UNAVAILABLE


def _rollback_projection(decision: Any) -> Any:
    """Client-facing rollback label: the ownership-change decision, not the
    internal decision object's repr."""
    if decision is None:
        return None
    change = getattr(decision, "ownership_change", None)
    if change is not None:
        return str(change)
    value = getattr(decision, "value", None)
    return str(value if value is not None else decision)


def _status_message(
    probe_status: str,
    execution_mode: str,
    policy_fact_reason: Optional[str] = None,
) -> Optional[str]:
    if probe_status in (PROBE_OBSERVED, PROBE_NONE):
        return None
    messages = {
        PROBE_DENIED: "Fabric execution denied: target or configuration "
                      "rejected; no provider action performed.",
        PROBE_UNAVAILABLE: (
            "httpx provider unavailable: fabric probe not performed."
        ),
        PROBE_NOT_RUN: (
            "Fabric plan-only mode: provider execution withheld."
        ),
        PROBE_FAILED: (
            "httpx provider failed during the fabric probe."
        ),
        PROBE_INTERRUPTED: (
            "Fabric probe interrupted before completion."
        ),
    }
    msg = messages.get(probe_status)
    if (probe_status == PROBE_DENIED and
            policy_fact_reason == orch.POLICY_REASON_FABRIC_DISABLED_BY_CEILING):
        return ("Fabric execution denied (INVALID_SHADOW_ON): mode not "
                "allowed; no provider action performed.")
    if execution_mode == MODE_SHADOW_IMPORT and probe_status == PROBE_UNAVAILABLE:
        return ("Fabric held the shadow import: no authoritative legacy "
                "artifacts were provided, so the provider was not executed.")
    return msg


# ---------------------------------------------------------------------------
# 7. FabricGate singleton
# ---------------------------------------------------------------------------

class FabricGate:
    """Stateless config-resolver and environment builder.

    The gate never owns mutable per-session evidence or authorization. Every
    probe call builds a fresh ``FabricEnvironment`` and delegates to
    ``FabricPipeline``; config (ceiling/ownership) is read from settings at
    call time so that a config change affects subsequent requests only.
    """

    def probe(
        self,
        target: str,
        *,
        principal: Optional[str] = None,
        client_request_ref: Optional[str] = None,
        cancel_token: Any = None,
        workspace_base: Optional[str] = None,
    ) -> FingerprintProbeResult:
        t_stage: list[tuple[str, float]] = []

        def _mark(name: str) -> None:
            t_stage.append((name, time.perf_counter()))

        _mark("start")
        ceiling = settings.FABRIC_CEILING
        ownership = settings.FABRIC_OWNERSHIP
        sid = get_session_id() or ""
        session_ref = f"session:{sid}" if sid else f"session:anon"
        boot_id = f"boot:{uuid4().hex[:8]}"
        principal = principal or "anonymous"
        if client_request_ref is None:
            client_request_ref = f"exec:{sid}" if sid else f"exec:{uuid4().hex}"

        cancel_token_proxy = None
        if cancel_token is None and sid:
            ctx = EXECUTIONS.for_session(sid)
            if ctx is not None and ctx.cancellation_token is not None:
                cancel_token = ctx.cancellation_token
        if cancel_token is not None and getattr(cancel_token, "cancelled", False) is False:
            cancel_token_proxy = _GateCancelProxy(cancel_token)
        elif cancel_token is not None:
            cancel_token_proxy = cancel_token

        exe = settings.PATHS.get("httpx") or ""
        exe_exists = bool(exe and Path(exe).exists())

        _mark("config_snapshot")

        try:
            eff_mode = effective_execution_mode(ceiling, ownership)
        except Exception:
            eff_mode = MODE_INVALID_SHADOW_ON

        if eff_mode == MODE_INVALID_SHADOW_ON:
            return self._config_denied(
                target=target,
                principal=principal,
                session_ref=session_ref,
                boot_id=boot_id,
                exe=exe or "",
                workspace_base=workspace_base or settings.SCAN_WORKDIR,
                client_request_ref=client_request_ref,
                cancel_token=cancel_token_proxy,
                timings=t_stage,
                _mark=_mark,
            )

        if eff_mode == MODE_AUTHORITATIVE_FABRIC:
            if not exe_exists:
                return self._provider_unavailable(
                    target=target,
                    principal=principal,
                    session_ref=session_ref,
                    boot_id=boot_id,
                    exe=exe or "",
                    workspace_base=workspace_base or settings.SCAN_WORKDIR,
                    client_request_ref=client_request_ref,
                    cancel_token=cancel_token_proxy,
                    timings=t_stage,
                    _mark=_mark,
                    reason="httpx provider binary not found on disk; fabric "
                           "probe not performed.",
                )
            return self._fabric_run(
                target=target,
                principal=principal,
                session_ref=session_ref,
                boot_id=boot_id,
                exe=exe,
                workspace_base=workspace_base or settings.SCAN_WORKDIR,
                client_request_ref=client_request_ref,
                cancel_token=cancel_token_proxy,
                eff_mode=eff_mode,
                timings=t_stage,
                _mark=_mark,
            )

        if eff_mode == MODE_SHADOW_PLAN:
            return self._shadow_plan_run(
                target=target,
                principal=principal,
                session_ref=session_ref,
                boot_id=boot_id,
                exe=exe or "",
                workspace_base=workspace_base or settings.SCAN_WORKDIR,
                client_request_ref=client_request_ref,
                cancel_token=cancel_token_proxy,
                timings=t_stage,
                _mark=_mark,
            )

        if eff_mode == MODE_SHADOW_IMPORT:
            return self._shadow_import_run(
                target=target,
                principal=principal,
                session_ref=session_ref,
                boot_id=boot_id,
                exe=exe or "",
                workspace_base=workspace_base or settings.SCAN_WORKDIR,
                client_request_ref=client_request_ref,
                cancel_token=cancel_token_proxy,
                timings=t_stage,
                _mark=_mark,
            )

        # LEGACY (the frozen default: scope-fact envelope + delegated probe)
        return self._legacy_run(
            target=target,
            principal=principal,
            session_ref=session_ref,
            boot_id=boot_id,
            exe=exe or "",
            workspace_base=workspace_base or settings.SCAN_WORKDIR,
            client_request_ref=client_request_ref,
            cancel_token=cancel_token_proxy,
            timings=t_stage,
            _mark=_mark,
        )

    # ------------------------------------------------------------------
    # Branch implementations
    # ------------------------------------------------------------------

    def _legacy_run(self, *, target, principal, session_ref, boot_id, exe,
                    workspace_base, client_request_ref, cancel_token,
                    timings, _mark):
        _mark("env_build")
        env = _build_env(
            exe=exe,
            workspace_base=workspace_base,
            session_ref=session_ref,
            boot_id=boot_id,
            principal=principal,
            provider_version=STANDIN_VERSION,
            known_versions=frozenset({STANDIN_VERSION}),
            ceiling=settings.FABRIC_CEILING,
            ownership=settings.FABRIC_OWNERSHIP,
        )
        pipeline = orch.FabricPipeline(env)
        _mark("pipeline_run")
        outcome = pipeline.run(
            target,
            enforced=settings.TARGET_ENFORCEMENT,
            client_request_ref=client_request_ref,
            cancel_token=cancel_token,
        )
        _mark("pipeline_done")

        from aegis.intel import engines
        probe = engines.probe_tech_only(target)
        _mark("delegate_done")

        self._capture_legacy_artifacts(
            target=target,
            principal=principal,
            session_ref=session_ref,
            probe=probe,
            env=env,
            outcome=outcome,
        )

        probe_status = PROBE_OBSERVED if probe else PROBE_NONE
        engine_status = None

        self._emit_session_data(
            execution_ref=outcome.execution_ref,
            outcome=outcome,
            event_registry=env.event_registry,
            probe_status=probe_status,
            engine_status=engine_status,
            probe=probe,
            record_provenance_unavailable=tuple(
                getattr(env, "provenance_unavailable_refs", ()) or ()
            ),
            record_provenance_not_wired=tuple(
                getattr(env, "provenance_not_wired_refs", ()) or ()
            ),
        )

        _mark("done")
        return _expose_record_provenance(FingerprintProbeResult(
            probe_status=probe_status,
            probe=probe,
            execution_ref=outcome.execution_ref,
            execution_attempt_id=outcome.execution_attempt_id,
            execution_mode=outcome.execution_mode,
            terminal_state=outcome.terminal_state,
            completion_extent=outcome.completion_extent,
            provider_started=outcome.provider_started,
            provider_interacted_with_target=outcome.provider_interacted_with_target,
            denied=outcome.denied_by_authorization,
            event_count=outcome.event_count,
            finished_event_delivered=outcome.finished_event_delivered,
            record_count=outcome.record_count,
            record_refs=outcome.record_refs,
            rollback_decision=_rollback_projection(outcome.rollback_decision),
            engine_status=engine_status,
            status_message=None,
            stage_timings=tuple(timings),
        ), env)

    def _capture_legacy_artifacts(self, *, target, principal, session_ref,
                                  probe, env, outcome):
        """Register the authoritative legacy raw artifacts for SHADOW_IMPORT.

        Only a SUCCESSFUL legacy probe produces artifacts (FX-020); a failed
        or cancelled legacy attempt never overwrites the last good source.
        The entry is bound to THIS request's principal and session so target
        equality alone never authorizes reuse — import requires the same
        authorizing principal. Capture failure is non-fatal for the
        already-completed legacy probe, but is surfaced through the UI rather
        than silently dropped.
        """
        if probe is None:
            return
        from aegis.intel import engines
        raw = engines.last_probe_raw_bytes(target)
        if not raw:
            return
        try:
            import hashlib

            from aegis.fabric.authority import (
                AuthorityEntry,
                register_legacy_artifact,
            )
            from aegis.fabric.resolve import MODE_AUTHORITATIVE_LEGACY
            from aegis.fabric.shadow import RawArtifactRef

            try:
                provider_version = orch.resolve_provider_version(
                    env.httpx_executable
                )
            except Exception:
                provider_version = STANDIN_VERSION

            authoritative_records = orch.build_observation_records(
                normalized_payloads=orch.parse_httpx_ndjson(raw),
                target_url=target,
                execution_mode=MODE_AUTHORITATIVE_LEGACY,
                capability_id=orch.CAPABILITY_ID,
                operation_id=orch.OPERATION_ID,
                execution_ref=outcome.execution_ref,
                execution_attempt_id=outcome.execution_attempt_id,
                session_ref=env.session_ref,
                process_boot_id=env.boot_id,
                provider_id=orch.PROVIDER_ID,
                provider_version=provider_version,
                adapter_id=orch.ADAPTER_ID,
                adapter_version=env.adapter.adapter.adapter_version,
                normalizer_schema_version=(
                    env.adapter.adapter.normalizer_schema_version or "1.0.0"
                ),
                commitment=orch.RECORD_COMMITMENT_DURABLE,
            )
            artifact = RawArtifactRef(
                artifact_ref=(
                    f"artifact:legacy:"
                    f"{hashlib.sha256(raw).hexdigest()[:16]}"
                ),
                source_digest=hashlib.sha256(raw).hexdigest(),
                bytes_len=len(raw),
                from_authoritative_legacy=True,
            )
            register_legacy_artifact(AuthorityEntry(
                target=target,
                principal=principal,
                session_ref=session_ref,
                artifact_ref=artifact,
                raw_bytes=raw,
                authoritative_records=authoritative_records,
                execution_ref=outcome.execution_ref,
                provider_version=provider_version,
            ))
        except Exception as exc:
            ui.warn(
                f"authoritative legacy artifact capture skipped: "
                f"{type(exc).__name__}: {exc}"
            )

    def _fabric_run(self, *, target, principal, session_ref, boot_id, exe,
                    workspace_base, client_request_ref, cancel_token,
                    eff_mode, timings, _mark):
        from aegis.fabric.orchestration import resolve_provider_version

        _mark("version_resolve")
        try:
            provider_version = resolve_provider_version(exe)
        except Exception as exc:
            _mark("version_failed")
            msg = str(exc) or type(exc).__name__
            return self._provider_unavailable(
                target=target,
                principal=principal,
                session_ref=session_ref,
                boot_id=boot_id,
                exe=exe,
                workspace_base=workspace_base,
                client_request_ref=client_request_ref,
                cancel_token=cancel_token,
                timings=timings,
                _mark=_mark,
                reason=f"httpx provider unavailable: {msg}",
            )

        _mark("env_build")
        env = _build_env(
            exe=exe,
            workspace_base=workspace_base,
            session_ref=session_ref,
            boot_id=boot_id,
            principal=principal,
            provider_version=provider_version,
            known_versions=frozenset({provider_version, STANDIN_VERSION}),
            ceiling=CEILING_ON,
            ownership="FABRIC",
        )
        pipeline = orch.FabricPipeline(env)
        _mark("pipeline_run")
        outcome = pipeline.run(
            target,
            enforced=settings.TARGET_ENFORCEMENT,
            client_request_ref=client_request_ref,
            cancel_token=cancel_token,
        )
        _mark("pipeline_done")

        probe_status, probe, engine_status = _project_probe_from_records(outcome)

        self._emit_session_data(
            execution_ref=outcome.execution_ref,
            outcome=outcome,
            event_registry=env.event_registry,
            probe_status=probe_status,
            engine_status=engine_status,
            probe=probe,
            record_provenance_unavailable=tuple(
                getattr(env, "provenance_unavailable_refs", ()) or ()
            ),
            record_provenance_not_wired=tuple(
                getattr(env, "provenance_not_wired_refs", ()) or ()
            ),
        )

        _mark("done")
        return _expose_record_provenance(FingerprintProbeResult(
            probe_status=probe_status,
            probe=probe,
            execution_ref=outcome.execution_ref,
            execution_attempt_id=outcome.execution_attempt_id,
            execution_mode=outcome.execution_mode,
            terminal_state=outcome.terminal_state,
            completion_extent=outcome.completion_extent,
            provider_started=outcome.provider_started,
            provider_interacted_with_target=outcome.provider_interacted_with_target,
            denied=outcome.denied_by_authorization,
            event_count=outcome.event_count,
            finished_event_delivered=outcome.finished_event_delivered,
            record_count=outcome.record_count,
            record_refs=outcome.record_refs,
            rollback_decision=_rollback_projection(outcome.rollback_decision),
            engine_status=engine_status,
            status_message=_status_message(probe_status, outcome.execution_mode),
            stage_timings=tuple(timings),
        ), env)

    def _shadow_plan_run(self, *, target, principal, session_ref, boot_id, exe,
                         workspace_base, client_request_ref, cancel_token,
                         timings, _mark):
        _mark("env_build")
        env = _build_env(
            exe=exe,
            workspace_base=workspace_base,
            session_ref=session_ref,
            boot_id=boot_id,
            principal=principal,
            provider_version=STANDIN_VERSION,
            known_versions=frozenset({STANDIN_VERSION}),
            ceiling=settings.FABRIC_CEILING,
            ownership=settings.FABRIC_OWNERSHIP,
        )
        pipeline = orch.FabricPipeline(env)
        _mark("pipeline_run")
        outcome = pipeline.run(
            target,
            enforced=settings.TARGET_ENFORCEMENT,
            client_request_ref=client_request_ref,
            cancel_token=cancel_token,
        )
        _mark("pipeline_done")

        engine_status = STATUS_WITHHELD
        self._emit_session_data(
            execution_ref=outcome.execution_ref,
            outcome=outcome,
            event_registry=env.event_registry,
            probe_status=PROBE_NOT_RUN,
            engine_status=engine_status,
            record_provenance_unavailable=tuple(
                getattr(env, "provenance_unavailable_refs", ()) or ()
            ),
            record_provenance_not_wired=tuple(
                getattr(env, "provenance_not_wired_refs", ()) or ()
            ),
        )

        _mark("done")
        return _expose_record_provenance(FingerprintProbeResult(
            probe_status=PROBE_NOT_RUN,
            probe=None,
            execution_ref=outcome.execution_ref,
            execution_attempt_id=outcome.execution_attempt_id,
            execution_mode=outcome.execution_mode,
            terminal_state=outcome.terminal_state,
            completion_extent=outcome.completion_extent,
            provider_started=outcome.provider_started,
            provider_interacted_with_target=outcome.provider_interacted_with_target,
            denied=outcome.denied_by_authorization,
            event_count=outcome.event_count,
            finished_event_delivered=outcome.finished_event_delivered,
            record_count=outcome.record_count,
            record_refs=outcome.record_refs,
            rollback_decision=_rollback_projection(outcome.rollback_decision),
            engine_status=engine_status,
            status_message=_status_message(PROBE_NOT_RUN, outcome.execution_mode),
            stage_timings=tuple(timings),
        ), env)

    def _shadow_import_run(self, *, target, principal, session_ref, boot_id, exe,
                           workspace_base, client_request_ref, cancel_token,
                           timings, _mark):
        _mark("env_build")
        env = _build_env(
            exe=exe,
            workspace_base=workspace_base,
            session_ref=session_ref,
            boot_id=boot_id,
            principal=principal,
            provider_version=STANDIN_VERSION,
            known_versions=frozenset({STANDIN_VERSION}),
            ceiling=settings.FABRIC_CEILING,
            ownership=settings.FABRIC_OWNERSHIP,
        )
        pipeline = orch.FabricPipeline(env)
        _mark("pipeline_run")

        from aegis.fabric.authority import lookup_legacy_artifact

        entry = lookup_legacy_artifact(target, principal=principal)
        if entry is not None:
            outcome = pipeline.run(
                target,
                enforced=settings.TARGET_ENFORCEMENT,
                client_request_ref=client_request_ref,
                cancel_token=cancel_token,
                legacy_artifact_refs=(entry.artifact_ref,),
                legacy_raw_artifacts={
                    entry.artifact_ref.artifact_ref: entry.raw_bytes,
                },
                legacy_authoritative_records=entry.authoritative_records,
            )
        else:
            outcome = pipeline.run(
                target,
                enforced=settings.TARGET_ENFORCEMENT,
                client_request_ref=client_request_ref,
                cancel_token=cancel_token,
            )
        _mark("pipeline_done")

        engine_status = STATUS_WITHHELD
        source_ref = entry.artifact_ref.artifact_ref if entry else None
        if entry is not None:
            probe_status, probe, _ = _project_probe_from_records(outcome)
        else:
            probe_status, probe = PROBE_UNAVAILABLE, None

        self._emit_session_data(
            execution_ref=outcome.execution_ref,
            outcome=outcome,
            event_registry=env.event_registry,
            probe_status=probe_status,
            engine_status=engine_status,
            probe=probe,
            parity_hold=outcome.shadow_import_parity_hold,
            source_artifact_ref=source_ref,
            record_provenance_unavailable=tuple(
                getattr(env, "provenance_unavailable_refs", ()) or ()
            ),
            record_provenance_not_wired=tuple(
                getattr(env, "provenance_not_wired_refs", ()) or ()
            ),
            fabric_disabled_by_ceiling=outcome.fabric_disabled_by_ceiling,
        )

        _mark("done")
        return _expose_record_provenance(FingerprintProbeResult(
            probe_status=probe_status,
            probe=probe,
            execution_ref=outcome.execution_ref,
            execution_attempt_id=outcome.execution_attempt_id,
            execution_mode=outcome.execution_mode,
            terminal_state=outcome.terminal_state,
            completion_extent=outcome.completion_extent,
            provider_started=outcome.provider_started,
            provider_interacted_with_target=outcome.provider_interacted_with_target,
            denied=outcome.denied_by_authorization,
            event_count=outcome.event_count,
            finished_event_delivered=outcome.finished_event_delivered,
            record_count=outcome.record_count,
            record_refs=outcome.record_refs,
            rollback_decision=_rollback_projection(outcome.rollback_decision),
            engine_status=engine_status,
            status_message=_status_message(
                probe_status, outcome.execution_mode,
                outcome.policy_fact_reason,
            ),
            parity_hold=outcome.shadow_import_parity_hold,
            source_artifact_ref=source_ref,
            stage_timings=tuple(timings),
        ), env)

    def _config_denied(self, *, target, principal, session_ref, boot_id, exe,
                       workspace_base, client_request_ref, cancel_token,
                       timings, _mark):
        _mark("env_build")
        env = _build_env(
            exe=exe,
            workspace_base=workspace_base,
            session_ref=session_ref,
            boot_id=boot_id,
            principal=principal,
            provider_version=STANDIN_VERSION,
            known_versions=frozenset({STANDIN_VERSION}),
            ceiling=CEILING_ON,
            ownership="SHADOW",
        )
        pipeline = orch.FabricPipeline(env)
        _mark("pipeline_run")
        outcome = pipeline.run(
            target,
            enforced=settings.TARGET_ENFORCEMENT,
            client_request_ref=client_request_ref,
            cancel_token=cancel_token,
        )
        _mark("pipeline_done")

        engine_status = STATUS_DENIED
        self._emit_session_data(
            execution_ref=outcome.execution_ref,
            outcome=outcome,
            event_registry=env.event_registry,
            probe_status=PROBE_DENIED,
            engine_status=engine_status,
            policy_fact_reason=outcome.policy_fact_reason,
            fabric_disabled_by_ceiling=outcome.fabric_disabled_by_ceiling,
            record_provenance_unavailable=tuple(
                getattr(env, "provenance_unavailable_refs", ()) or ()
            ),
            record_provenance_not_wired=tuple(
                getattr(env, "provenance_not_wired_refs", ()) or ()
            ),
        )

        _mark("done")
        return _expose_record_provenance(FingerprintProbeResult(
            probe_status=PROBE_DENIED,
            probe=None,
            execution_ref=outcome.execution_ref,
            execution_attempt_id=outcome.execution_attempt_id,
            execution_mode=outcome.execution_mode,
            terminal_state=outcome.terminal_state,
            completion_extent=outcome.completion_extent,
            provider_started=outcome.provider_started,
            provider_interacted_with_target=outcome.provider_interacted_with_target,
            denied=True,
            event_count=outcome.event_count,
            finished_event_delivered=outcome.finished_event_delivered,
            record_count=outcome.record_count,
            record_refs=outcome.record_refs,
            rollback_decision=_rollback_projection(outcome.rollback_decision),
            engine_status=engine_status,
            status_message=_status_message(
                PROBE_DENIED,
                outcome.execution_mode,
                outcome.policy_fact_reason,
            ),
            policy_fact_reason=outcome.policy_fact_reason,
            fabric_disabled_by_ceiling=outcome.fabric_disabled_by_ceiling,
            stage_timings=tuple(timings),
        ), env)

    def _provider_unavailable(self, *, target, principal, session_ref, boot_id,
                              exe, workspace_base, client_request_ref,
                              cancel_token, timings, _mark, reason):
        _mark("env_build")
        env = _build_env(
            exe=exe,
            workspace_base=workspace_base,
            session_ref=session_ref,
            boot_id=boot_id,
            principal=principal,
            provider_version=STANDIN_VERSION,
            known_versions=frozenset({STANDIN_VERSION}),
            ceiling=CEILING_ON,
            ownership="FABRIC",
        )
        pipeline = orch.FabricPipeline(env)
        _mark("pipeline_run")
        outcome = pipeline.run(
            target,
            enforced=settings.TARGET_ENFORCEMENT,
            client_request_ref=client_request_ref,
            cancel_token=cancel_token,
        )
        _mark("pipeline_done")

        engine_status = STATUS_UNAVAILABLE
        self._emit_session_data(
            execution_ref=outcome.execution_ref,
            outcome=outcome,
            event_registry=env.event_registry,
            probe_status=PROBE_UNAVAILABLE,
            engine_status=engine_status,
            record_provenance_unavailable=tuple(
                getattr(env, "provenance_unavailable_refs", ()) or ()
            ),
            record_provenance_not_wired=tuple(
                getattr(env, "provenance_not_wired_refs", ()) or ()
            ),
        )

        _mark("done")
        return _expose_record_provenance(FingerprintProbeResult(
            probe_status=PROBE_UNAVAILABLE,
            probe=None,
            execution_ref=outcome.execution_ref,
            execution_attempt_id=outcome.execution_attempt_id,
            execution_mode=outcome.execution_mode,
            terminal_state=outcome.terminal_state,
            completion_extent=outcome.completion_extent,
            provider_started=outcome.provider_started,
            provider_interacted_with_target=outcome.provider_interacted_with_target,
            denied=outcome.denied_by_authorization,
            event_count=outcome.event_count,
            finished_event_delivered=outcome.finished_event_delivered,
            record_count=outcome.record_count,
            record_refs=outcome.record_refs,
            rollback_decision=_rollback_projection(outcome.rollback_decision),
            engine_status=engine_status,
            status_message=reason,
            stage_timings=tuple(timings),
        ), env)

    # ------------------------------------------------------------------
    # Session data emission
    # ------------------------------------------------------------------

    def _emit_session_data(
        self,
        *,
        execution_ref: str,
        outcome: orch.RunOutcome,
        event_registry: EventRegistry,
        probe_status: str,
        engine_status: Optional[str],
        probe: Optional[dict] = None,
        policy_fact_reason: Optional[str] = None,
        fabric_disabled_by_ceiling: bool = False,
        parity_hold: Optional[bool] = None,
        source_artifact_ref: Optional[str] = None,
        record_provenance_unavailable: tuple[str, ...] = (),
        record_provenance_not_wired: tuple[str, ...] = (),
    ) -> None:
        if engine_status is not None:
            ui.emit_data("engines", {"httpx": engine_status})
        finished = event_registry.emitted("fabric.execution.finished")
        finished_payload = finished[0]["payload"] if finished else {}
        ui.emit_data("fabric", {
            execution_ref: {
                "mode": outcome.execution_mode,
                "terminal_state": outcome.terminal_state,
                "completion_extent": outcome.completion_extent,
                "probe_status": probe_status,
                "probe": probe,
                "provider_started": outcome.provider_started,
                "provider_interacted_with_target": outcome.provider_interacted_with_target,
                "record_count": outcome.record_count,
                "event_count": outcome.event_count,
                'rollback_decision': _rollback_projection(outcome.rollback_decision),
                "policy_fact_reason": policy_fact_reason,
                "fabric_disabled_by_ceiling": fabric_disabled_by_ceiling,
                "parity_hold": parity_hold,
                "source_artifact_ref": source_artifact_ref,
                "record_provenance_unavailable": list(record_provenance_unavailable),
                "record_provenance_message": _record_provenance_message(
                    record_provenance_unavailable
                ),
                "record_provenance_not_wired": list(record_provenance_not_wired),
                "record_provenance_not_wired_message": (
                    f"Runtime provenance persistence is not configured for "
                    f"{len(record_provenance_not_wired)} record(s); those records "
                    f"are available in memory only."
                    if record_provenance_not_wired else None
                ),
                "denied": outcome.denied_by_authorization or
                          outcome.fabric_disabled_by_ceiling,
                "finished_event_payload": finished_payload,
            }
        })


# ------------------------------------------------------------------
    # Capability-operation conduit (Phase 03: slices P3-01 / P3-02)
    # ------------------------------------------------------------------

    def run_capability(
        self,
        operation_id: str,
        target: str,
        *,
        principal: Optional[str] = None,
        workspace_base: Optional[str] = None,
        in_scope_roots: Optional[tuple[str, ...]] = None,
        authorized_roots: Optional[tuple[str, ...]] = None,
        exe: Optional[str] = None,
        redact: bool = True,
        port: Optional[int] = None,
        connect_host: Optional[str] = None,
    ):
        """Run a registered capability operation through the app data surfaces.

        Additive conduit (P3-02/P3-03): delegates to ``aegis.fabric.capability_app``
        so a capability operation is driven with the same session-data
        emission machinery the httpx probe branch uses, while leaving the probe
        pipeline untouched. Unknown operations fail closed with ``ValueError``.
        """
        from aegis.fabric.capability_app import run_capability as _run_capability

        return _run_capability(
            operation_id,
            target,
            principal=principal,
            workspace_base=workspace_base,
            in_scope_roots=in_scope_roots,
            authorized_roots=authorized_roots,
            exe=exe,
            redact=redact,
            port=port,
            connect_host=connect_host,
        )


# ---------------------------------------------------------------------------
# 8. Module-level singleton
# ---------------------------------------------------------------------------

_gate: Optional[FabricGate] = None


def probe_fingerprint(
    target: str,
    *,
    principal: Optional[str] = None,
    client_request_ref: Optional[str] = None,
    cancel_token: Any = None,
    workspace_base: Optional[str] = None,
) -> FingerprintProbeResult:
    """Convenience entry point used by ``agent._stage_scan``.

    Builds the singleton gate on first call and delegates. The singleton is
    stateless (only holds frozen class methods); per-session evidence is
    isolated to the ``FingerprintProbeResult``.
    """
    global _gate
    if _gate is None:
        _gate = FabricGate()
    return _gate.probe(
        target,
        principal=principal,
        client_request_ref=client_request_ref,
        cancel_token=cancel_token,
        workspace_base=workspace_base,
    )


def run_capability(
    operation_id: str,
    target: str,
    **ka,
):
    """Convenience entry point mirroring :func:`probe_fingerprint`.

    Delegates to the additive capability-operation conduit through the same
    FabricGate surface the application uses, so capability demonstrations run
    through the real application path without touching the probe pipeline.
    """
    global _gate
    if _gate is None:
        _gate = FabricGate()
    return _gate.run_capability(operation_id, target, **ka)
