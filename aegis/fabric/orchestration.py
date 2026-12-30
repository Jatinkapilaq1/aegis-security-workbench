"""Capability Fabric integrated request orchestrator (Phase 02, acceptance).

Wires the full Fabric runtime into the actual application request path:

- OP-FINGERPRINT-HTTP-PROBE through authorization, scope, ownership, ceiling
- Provider execution via httpx subprocess (PROV-WEB-HTTPX)
- Adapter normalization + canonical evidence capture
- Durable record store + registered events (exactly one finished event)
- Secret redaction, mandatory provenance, factual terminal states
- P1 EXECUTION_PARITY, P2 OBSERVATION_PARITY, P3 CUSTOMER_TRUTH_PARITY
- Policy denial, cancellation honesty, rollback (no same-request failover)

Additive: never modifies Phase-01 code. Frozen dataclasses, no enum.Enum,
vocabulary constants, fail-closed defaults.
"""

from __future__ import annotations

import os
import subprocess
import threading
import time as _time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Optional
from urllib.parse import urlsplit

from aegis.fabric.adapter import (
    AdapterIdentity,
    BoundedOutput,
    CancellationToken as _AdapterCancellationToken,
    CompatAdapter,
    HEADPING_IDENTITY,
    MachineProvenance,
    OutputParserBoundary,
    assert_no_credential_in,
    httpx_probe_argv,
    make_httpx_probe_compat_adapter,
    redact_secrets,
    require_machine_provenance,
    write_with_quota,
)
from aegis.fabric.process_tree import (
    IS_WINDOWS,
    ContainmentFailure,
    create_contained_process,
    terminate_process_tree,
)
from aegis.fabric.certification import CertificationSubject
from aegis.fabric.events import EventRegistry
from aegis.fabric.execution import (
    AttemptState,
    DuplicateFinishedEventError,
    FinishedEventDoor,
    FinishedPayload,
    RollbackDecision,
    SameRequestLegacyFallbackError,
    build_finished_payload,
    rollback_decision,
)
from aegis.fabric.providers import (
    ELIGIBILITY_ELIGIBLE,
    READINESS_READY,
    VERSION_SUPPORTED,
    classify_provider_version,
    version_allows_invocation,
)
from aegis.fabric.records import (
    CLASS_COVERAGE_FACT,
    CLASS_POLICY_FACT,
    CLASS_TARGET_OBSERVATION,
    EXECUTION_EVIDENCE_DERIVATION_RULE_ID,
    KIND_CANCELLED,
    KIND_COULD_NOT_TEST,
    KIND_DENIED,
    KIND_INCONCLUSIVE,
    KIND_POSITIVE,
    MODE_AUTHORITATIVE_FABRIC,
    MODE_AUTHORITATIVE_LEGACY,
    MODE_SHADOW_IMPORT,
    MODE_SHADOW_PLAN,
    RECORD_COMMITMENT_DURABLE,
    EvidenceStore,
    ObservationRecord,
    derive_observation_id,
)
from aegis.fabric.registry import (
    ActionProfile,
    CapabilityContract,
    CapabilityRegistry,
    Operation,
    validate_capability,
)
from aegis.fabric.resolve import (
    CEILING_ON,
    CEILING_OFF,
    CEILING_SHADOW_IMPORT,
    CEILING_SHADOW_PLAN,
    MODE_INVALID_SHADOW_ON,
    OWNERSHIP_FABRIC,
    OWNERSHIP_LEGACY,
    OWNERSHIP_SHADOW,
    ClientRefBinding,
    ProviderCandidate,
    ProviderSelection,
    classify_fabric_block,
    effective_execution_mode,
    parse_execution_intent,
    select_provider,
)
from aegis.fabric.shadow import (
    RawArtifactRef,
    ShadowImport,
    assert_comparison_record,
    require_observation_parity,
)
from aegis.fabric.truth import CustomerTruthFact, OwnershipCutover, require_cutover_parity

# ---------------------------------------------------------------------------
# 1. Constants
# ---------------------------------------------------------------------------

CAPABILITY_ID = "CAP-WEB-FINGERPRINT"
CAPABILITY_NAME = "Web Fingerprint"
CAPABILITY_DOMAIN = "WLS"
OPERATION_ID = "OP-FINGERPRINT-HTTP-PROBE"
PROVIDER_ID = "PROV-WEB-HTTPX"
ADAPTER_ID = "ADP-WEB-HTTPX-PROBE"
POLICY_REASON_TARGET_DENIED_AUTHORIZATION = "TARGET_DENIED_AUTHORIZATION"
POLICY_REASON_FABRIC_DISABLED_BY_CEILING = "FABRIC_DISABLED_BY_CEILING"
DEFAULT_MAX_OUTPUT_BYTES = 2 * 1024 * 1024
DEFAULT_PROVIDER_TIMEOUT_S = 90


# ---------------------------------------------------------------------------
# 2. Capability contract
# ---------------------------------------------------------------------------

def fingerprint_capability_contract() -> CapabilityContract:
    """Registered contract for CAP-WEB-FINGERPRINT / OP-FINGERPRINT-HTTP-PROBE."""

    action_profile = ActionProfile(
        interaction_mode="OBSERVE",
        target_mutation="NONE",
        side_effect_risk="LOW",
        authorization_requirement="A1",
        autonomy_mode="NONE",
        credential_requirement="NONE",
        execution_privilege="NETWORK_ONLY",
        environment_sensitivity="REMOTE",
    )

    op = Operation(
        operation_id=OPERATION_ID,
        input_contract=("TARGET_URL",),
        action_profile=action_profile,
        resource_intensity="LOW",
        resource_budget_default={"timeout_s": 20, "retries": 1},
        egress_policy="EGRESS",
        data_sensitivity="LOW",
        verification_op_class="REPROBE",
    )

    return CapabilityContract(
        capability_id=CAPABILITY_ID,
        capability_name=CAPABILITY_NAME,
        domain=CAPABILITY_DOMAIN,
        answers_sq=("SECURITY_QUESTION_WEB_FINGERPRINT",),
        operations=(op,),
    )


# ---------------------------------------------------------------------------
# 3. Provider version resolution
# ---------------------------------------------------------------------------

_VERSION_CACHE: dict[str, tuple[tuple[int, int, int], str]] = {}


def _exe_identity(path: str) -> tuple[int, int, int]:
    """Immutable-binary fingerprint: (size, mtime_ns, ino).

    A path alone does not establish binary identity — the executable at a
    given path can be replaced, so the version cache is keyed on the file's
    observed identity, not just the path (stale-version guard).
    """
    st = os.stat(path)
    return (st.st_size, st.st_mtime_ns, st.st_ino)


def resolve_provider_version(exe: str) -> str:
    """Resolve the installed httpx version string via ``httpx -version``.

    The real ProjectDiscovery binary writes its ANSI-colored banner and version
    line to stderr with an empty stdout, while the stand-in prints
    ``httpx 1.6.10`` on stdout. Both streams are parsed by the shared
    ``config.settings.extract_httpx_version`` parser, so the resolved version is
    correct for whichever binary is wired in.

    The result is cached per executable identity: the binary's version is
    immutable within a process while the file at ``exe`` is unchanged, and a
    SHADOW_IMPORT must not launch the provider binary (FX-020) — reusing the
    version resolved by the authoritative capture keeps the shadow attempt
    provider-launch-free. If the executable file itself changes (size/mtime),
    the cache is invalidated and the version is re-resolved from the new file.
    """
    try:
        identity = _exe_identity(exe)
    except OSError as exc:
        raise RuntimeError(f"cannot resolve httpx version: {exc}") from exc
    cached = _VERSION_CACHE.get(exe)
    if cached is not None and cached[0] == identity:
        return cached[1]
    from config.settings import extract_httpx_version
    from aegis.fabric.contained_exec import run_contained
    from aegis.security import execution as exec_control

    cmd = [exe, "-version"]
    try:
        exe_path = Path(exe).resolve()
        exec_control.validate_engine_argv(cmd, "httpx", exe_path)
        cwd = exec_control.safe_subprocess_cwd(exe_path.parent, root=exe_path.parent)
        proc = run_contained(cmd, timeout=15, cwd=cwd)
    except Exception as exc:
        raise RuntimeError(f"cannot resolve httpx version: {exc}") from exc
    if proc is None:
        raise RuntimeError("cannot resolve httpx version: contained launch failed/timeout")
    if proc.returncode != 0:
        raise RuntimeError(f"cannot resolve httpx version: exit code {proc.returncode}")
    version = extract_httpx_version(proc.stdout, proc.stderr)
    if not version:
        raise RuntimeError(
            "cannot resolve httpx version: 'httpx -version' produced no "
            "recognized version string"
        )
    _VERSION_CACHE[exe] = (identity, version)
    return version


# ---------------------------------------------------------------------------
# 4. Provider subprocess execution
# ---------------------------------------------------------------------------

def run_provider_exe(
    exe: str,
    argv: tuple[str, ...],
    *,
    timeout_s: float,
    max_output_bytes: int,
    cancel_token: Any,
    supervisor: Any,
    group_ref: str = "provider",
) -> tuple[int, bytes, bool, bool, str]:
    """Run the provider executable as a subprocess with bounded output.

    Returns (returncode, raw_bytes, provider_started, provider_interacted_with_target,
    terminal_state_or_none).
    """

    bounded = BoundedOutput(max_output_bytes)
    contained = None
    # Contained launch only (fail-closed). No uncontained fallback.
    try:
        from aegis.security import execution as exec_control
        from aegis.security.launch_env import build_engine_env, validate_engine_env
        exe_path = Path(exe).resolve()
        exec_control.validate_engine_argv(list(argv), exe_path.stem.lower(), exe_path)
        safe_cwd = exec_control.safe_subprocess_cwd(exe_path.parent, root=exe_path.parent)
        child_env = build_engine_env(parent=os.environ, extra=None, proxy=None)
        validate_engine_env(child_env)
    except Exception:
        return -1, b"", False, False, "FAILED"
    try:
        contained = create_contained_process(
            list(argv), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            env=child_env, cwd=safe_cwd)
    except ContainmentFailure:
        return -1, b"", False, False, "FAILED"
    except Exception:
        return -1, b"", False, False, "FAILED"
    proc = contained.proc

    try:
        if supervisor is not None:
            supervisor.register_child(
                proc.pid, group_ref,
                guard=contained.guard if contained is not None else None,
            )
    except Exception:
        # Never leave a live provider unregistered/uncontained: reap it before returning.
        if contained is not None:
            try:
                contained.guard.close()
            except Exception:
                pass
        try:
            terminate_process_tree(proc.pid)
            proc.wait(timeout=5)
        except Exception:
            pass
        return -1, b"", False, False, "FAILED"
    provider_started = True
    state = {"interacted": False}
    _termination_done = False  # guard against double termination across threads/paths

    def _terminate_tree() -> None:
        """F1-15: reap the whole provider tree, not only the root PID.

        Idempotent: cancel watcher, timeout and output-limit paths can race, but the tree
        is terminated at most once. The Job Object handle is closed on every exit path by
        the caller's ``finally`` block.
        """
        nonlocal _termination_done
        if _termination_done:
            return
        _termination_done = True
        try:
            if supervisor is not None and hasattr(supervisor, "terminate_all"):
                supervisor.terminate_all()
            else:
                terminate_process_tree(proc.pid)
        except Exception:
            try:
                proc.kill()
            except OSError:
                pass
        finally:
            # F1-15: always wait for the root to exit (bounded) after termination.
            try:
                proc.wait(timeout=10)
            except (subprocess.TimeoutExpired, OSError):
                pass

    raw_chunks: list[bytes] = []
    output_error: Optional[str] = None

    def _pump() -> None:
        nonlocal output_error
        try:
            while True:
                chunk = proc.stdout.read(4096)
                if not chunk:
                    break
                state["interacted"] = True
                raw_chunks.append(chunk)
                try:
                    bounded.read([chunk])
                except Exception:
                    output_error = "OUTPUT_LIMIT_EXCEEDED"
                    _terminate_tree()
                    return
        except Exception:
            output_error = "READ_ERROR"
            _terminate_tree()

    pump = threading.Thread(target=_pump, daemon=True)
    pump.start()

    cancelled = False
    timed_out = False

    def _watcher() -> None:
        nonlocal cancelled
        while True:
            if cancel_token is not None and getattr(
                cancel_token, "cancelled", False
            ):
                cancelled = True
                _terminate_tree()
                return
            if proc.poll() is not None:
                return
            _time.sleep(0.05)

    watcher = threading.Thread(target=_watcher, daemon=True)
    watcher.start()

    try:
        try:
            proc.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            timed_out = True
            _terminate_tree()

        pump.join(timeout=5)
        watcher.join(timeout=1)
        if pump.is_alive() or watcher.is_alive():
            _terminate_tree()

        raw = b"".join(raw_chunks)
        interacted = bool(state["interacted"])

        if cancelled:
            return proc.returncode, raw, provider_started, interacted, "INTERRUPTED"
        if timed_out:
            return proc.returncode, raw, provider_started, interacted, "TIMED_OUT"
        if output_error == "OUTPUT_LIMIT_EXCEEDED":
            return proc.returncode, raw, provider_started, interacted, "FAILED"
        if proc.returncode != 0:
            return proc.returncode, raw, provider_started, interacted, "FAILED"
        return proc.returncode, raw, provider_started, interacted, None
    finally:
        # F1-15: close the Job Object on EVERY exit path (normal completion included),
        # so no handle or job survives the provider run. KILL_ON_JOB_CLOSE reaps any
        # descendant that might still be alive on abnormal paths.
        # A normally exited root needs no tree termination (avoids PID-reuse risk);
        # abnormal exception paths with a live root are still reaped here.
        if not _termination_done and proc.poll() is None:
            _terminate_tree()
        close = getattr(supervisor, "close", None) if supervisor is not None else None
        if close is not None:
            try:
                close()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# 5. httpx NDJSON parser
# ---------------------------------------------------------------------------

def parse_httpx_ndjson(raw: bytes) -> list[dict[str, Any]]:
    """Parse httpx NDJSON output into normalized payload dicts (FX-010 boundary)."""

    import json

    parser = OutputParserBoundary()
    results: list[dict[str, Any]] = []

    for line in raw.split(b"\n"):
        line = line.strip()
        if not line:
            continue
        parsed = parser.parse(line, json.loads)
        if not parsed.ok:
            continue
        payload = parser.normalize(parsed, httpx_normalizer)
        results.append(payload)

    return results


def httpx_normalizer(raw: dict[str, Any]) -> dict[str, Any]:
    """Adapter-level normalizer: httpx raw payload -> canonical observation shape.

    Mirrors engines.probe_urls normalization (engines.py:169-179).
    """

    return {
        "url": raw.get("url") or raw.get("input"),
        "status_code": raw.get("status_code"),
        "title": raw.get("title"),
        "server": raw.get("webserver"),
        "tech": raw.get("tech") or [],
        "content_length": raw.get("content_length"),
        "location": raw.get("location"),
        "ip": raw.get("host"),
        "cdn": raw.get("cdn"),
    }


# ---------------------------------------------------------------------------
# 6. Observation record builder (FX-052 provenance mandatory)
# ---------------------------------------------------------------------------

def build_observation_records(
    *,
    normalized_payloads: list[dict[str, Any]],
    target_url: str,
    execution_mode: str,
    capability_id: str,
    operation_id: str,
    execution_ref: str,
    execution_attempt_id: str,
    session_ref: str,
    process_boot_id: str,
    provider_id: str,
    provider_version: str,
    adapter_id: str,
    adapter_version: str,
    normalizer_schema_version: str,
    commitment: str = RECORD_COMMITMENT_DURABLE,
    evidence_refs: tuple[str, ...] = (),
    raw_artifact_refs: tuple[str, ...] = (),
) -> tuple[ObservationRecord, ...]:
    """Build ObservationRecords from normalized provider output with provenance."""

    now = datetime.now(timezone.utc)

    records: list[ObservationRecord] = []
    for idx, payload in enumerate(normalized_payloads):
        status = payload.get("status_code")
        if status is None:
            kind = KIND_INCONCLUSIVE
        else:
            kind = KIND_POSITIVE

        local_key = f"obs:{idx}:url:{payload.get('url', '')}"

        observation_id = derive_observation_id(
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            record_class=CLASS_TARGET_OBSERVATION,
            record_kind=kind,
            producer_id=provider_id,
            producer_version=provider_version,
            local_record_key=local_key,
        )

        record = ObservationRecord(
            observation_id=observation_id,
            record_class=CLASS_TARGET_OBSERVATION,
            record_kind=kind,
            observed_at_utc=now,
            execution_mode=execution_mode,
            capability_id=capability_id,
            operation_id=operation_id,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            session_ref=session_ref,
            commitment=commitment,
            process_boot_id=process_boot_id,
            provider_id=provider_id,
            adapter_id=adapter_id,
            provider_version=provider_version,
            adapter_version=adapter_version,
            normalizer_schema_version=normalizer_schema_version,
            target_refs=(target_url,),
            evidence_refs=evidence_refs,
            raw_artifact_refs=raw_artifact_refs,
            polarity="POSITIVE" if kind == KIND_POSITIVE else None,
            semantic_payload=payload,
        )
        records.append(record)

    return tuple(records)


# ---------------------------------------------------------------------------
# 7. Fabric environment (immutable per-process context)
# ---------------------------------------------------------------------------

@dataclass(frozen=False)
class FabricEnvironment:
    """Per-process Fabric runtime state for CAP-WEB-FINGERPRINT."""

    registry: CapabilityRegistry
    adapter: CompatAdapter
    ownership: OwnershipCutover
    event_registry: EventRegistry
    evidence_store: EvidenceStore
    httpx_executable: str
    provider_version: str
    known_provider_versions: frozenset[str]
    unsupported_provider_versions: frozenset[str]
    workspace_base: str
    session_ref: str
    boot_id: str
    principal: str
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES
    timeout_s: float = DEFAULT_PROVIDER_TIMEOUT_S
    ceiling: str = CEILING_SHADOW_IMPORT
    secrets: dict[str, str] = field(default_factory=dict)
    record_store: Optional[Any] = None
    record_store_factory: Optional[Callable[[], Any]] = None
    provenance_unavailable_refs: list[str] = field(default_factory=list)
    provenance_not_wired_refs: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        from aegis.fabric.types import ALL_STATES
        from aegis.fabric.events import FABRIC_EVENT_TYPES

        contract = fingerprint_capability_contract()
        reasons = validate_capability(contract)
        if reasons:
            raise ValueError(f"invalid capability contract: {reasons}")
        self.registry.register(contract)

        for event_type in FABRIC_EVENT_TYPES:
            if not self.event_registry.is_registered(event_type):
                self.event_registry.register(event_type)

        self._attempt_counter = 0

    def next_attempt_ordinal(self) -> int:
        self._attempt_counter += 1
        return self._attempt_counter

    def new_execution_ref(self) -> str:
        return f"exec-ref:{uuid.uuid4().hex[:16]}"

    def new_execution_attempt_id(
        self, execution_ref: str, ordinal: int
    ) -> str:
        from aegis.fabric.types import new_attempt_id
        return new_attempt_id(
            execution_ref=execution_ref,
            attempt_ordinal=ordinal,
            server_nonce=uuid.uuid4().hex[:8],
            creator_identity=self.principal,
            created_at_utc=datetime.now(timezone.utc),
        )


# ---------------------------------------------------------------------------
# 8. Run outcome
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class RunOutcome:
    """Result of a single FabricPipeline.run() invocation."""

    execution_attempt_id: str
    execution_ref: str
    execution_mode: str
    terminal_state: str
    completion_extent: str
    record_count: int
    record_refs: tuple[str, ...]
    rollback_decision: RollbackDecision
    provider_started: bool
    provider_interacted_with_target: bool
    records: tuple[ObservationRecord, ...] = ()
    event_count: int = 0
    finished_event_delivered: bool = False
    policy_fact_reason: Optional[str] = None
    denied_by_authorization: bool = False
    fabric_disabled_by_ceiling: bool = False
    shadow_import_parity_hold: bool = False
    parity_violation_message: Optional[str] = None


# ---------------------------------------------------------------------------
# 8.1 OBS-006 runtime evidence (per-attempt scope decision + execution evidence)
# ---------------------------------------------------------------------------
# The runtime boundary: ONE attempt is exactly one (execution_ref,
# execution_attempt_id). The applicable scope decision (validate_target, evaluated
# BEFORE any provider launch) and the actual provider interaction (run_provider_exe,
# AFTER) are captured here, keyed to that attempt, and persisted when the caller
# supplies a record store. A start is NEVER recorded as an interaction, and a later
# attempt's decision can never reinterpret an earlier attempt's execution.


def _serialize_scope_decision(decision: dict) -> dict:
    """The recorded shape of a TargetDecision (the fields that name the decision)."""
    return {
        "verdict": decision.get("verdict"),
        "allowed": decision.get("allowed"),
        "enforced": decision.get("enforced"),
        "reason": decision.get("reason"),
        "host_normalized": decision.get("host_normalized"),
        "port": decision.get("port"),
        "policy_version": decision.get("policy_version"),
    }


def _build_authorization_decision_record(
    *,
    env: FabricEnvironment,
    execution_ref: str,
    attempt_id: str,
    decision: dict,
    executed: bool,
) -> ObservationRecord:
    """The per-attempt applicable scope decision (POLICY_FACT / KIND_DENIED).

    ``executed`` records whether the attempt proceeded to provider execution after
    the denial (record-only mode) or was stopped at authorization. It is a
    *positive* fact: it lets a reader distinguish a proven blocked attempt
    (``executed is False``) from an attempt that ran and merely lacks linked
    execution evidence - never an inference from a missing record.
    """
    obs_id = derive_observation_id(
        session_ref=env.session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=attempt_id,
        record_class=CLASS_POLICY_FACT,
        record_kind=KIND_DENIED,
        producer_id="SYSTEM",
        producer_version="1.0.0",
        local_record_key=f"deny:authz:{attempt_id}",
    )
    return ObservationRecord(
        observation_id=obs_id,
        record_class=CLASS_POLICY_FACT,
        record_kind=KIND_DENIED,
        observed_at_utc=datetime.now(timezone.utc),
        execution_mode=MODE_AUTHORITATIVE_LEGACY,
        capability_id=CAPABILITY_ID,
        operation_id=OPERATION_ID,
        execution_ref=execution_ref,
        execution_attempt_id=attempt_id,
        session_ref=env.session_ref,
        semantic_payload={
            "reason": POLICY_REASON_TARGET_DENIED_AUTHORIZATION,
            "decision": _serialize_scope_decision(decision),
            "executed": bool(executed),
        },
    )


def _target_host_port(url: Any) -> Optional[tuple[str, int]]:
    """(host, port) of a URL, or None when it carries no usable host.

    Default port follows the scheme (443 for https, else 80), so a URL written
    with and without an explicit default port compare equal.
    """
    if not isinstance(url, str):
        return None
    try:
        parsed = urlsplit(url.strip())
    except ValueError:
        return None
    host = (parsed.hostname or "").lower()
    if not host:
        return None
    if parsed.port is not None:
        port = parsed.port
    else:
        port = 443 if parsed.scheme.lower() == "https" else 80
    return host, port


def _provider_contacts_target(
    normalized_payloads: list[dict[str, Any]],
    target_url: str,
) -> bool:
    """Positive evidence the provider actually interacted with the requested target.

    True only when at least one normalized provider result records an HTTP
    response (a numeric ``status_code``) whose URL is bound to the requested
    target's ``(host, port)``. A launched process and emitted stdout are NOT
    contact - a provider may print banners or diagnostics without ever reaching
    the target - so neither is accepted here. A response for a *different*
    endpoint (e.g. a redirect the provider reports instead of the requested host)
    does not count either: the runtime under-claims rather than over-claims.
    """
    wanted = _target_host_port(target_url)
    if wanted is None:
        return False
    for payload in normalized_payloads:
        if not isinstance(payload, Mapping):
            continue
        status = payload.get("status_code")
        if isinstance(status, bool) or not isinstance(status, int):
            continue
        if _target_host_port(payload.get("url")) == wanted:
            return True
    return False


def _build_execution_evidence_record(
    *,
    env: FabricEnvironment,
    execution_ref: str,
    attempt_id: str,
    provider_started: bool,
    provider_emitted_output: bool,
    provider_target_contact: bool,
    provider_version: str,
    evidence_ref: str,
) -> ObservationRecord:
    """The per-attempt execution evidence (derived TARGET_OBSERVATION).

    Precise semantics, not overclaiming:

    - ``provider_started`` is true when a provider process was launched.
    - ``provider_emitted_output`` is true when the provider produced at least one
      output chunk. **Emitted output is NOT proof of contact with the requested
      target**: a provider may emit diagnostics, banners or cached output without
      ever reaching the target.
    - ``provider_target_contact`` is true only when the provider received an HTTP
      response from the requested target's ``(host, port)`` - the one positive,
      target-bound interaction signal the runtime can observe without egress of
      its own. Start and emitted output make no such claim.
    """
    adapter = env.adapter.adapter
    obs_id = derive_observation_id(
        session_ref=env.session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=attempt_id,
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=KIND_POSITIVE,
        producer_id=PROVIDER_ID,
        producer_version=provider_version,
        local_record_key=f"execution-evidence:{attempt_id}",
    )
    return ObservationRecord(
        observation_id=obs_id,
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=KIND_POSITIVE,
        observed_at_utc=datetime.now(timezone.utc),
        execution_mode=MODE_AUTHORITATIVE_FABRIC,
        capability_id=CAPABILITY_ID,
        operation_id=OPERATION_ID,
        execution_ref=execution_ref,
        execution_attempt_id=attempt_id,
        session_ref=env.session_ref,
        commitment=RECORD_COMMITMENT_DURABLE,
        process_boot_id=env.boot_id,
        provider_id=PROVIDER_ID,
        adapter_id=ADAPTER_ID,
        provider_version=provider_version,
        adapter_version=adapter.adapter_version,
        normalizer_schema_version=adapter.normalizer_schema_version or "1.0.0",
        evidence_refs=(evidence_ref,),
        truth_authority_ceiling="derived",
        derivation_rule_id=EXECUTION_EVIDENCE_DERIVATION_RULE_ID,
        input_refs=(attempt_id,),
        semantic_payload={
            "provider_started": bool(provider_started),
            "provider_emitted_output": bool(provider_emitted_output),
            "provider_target_contact": bool(provider_target_contact),
        },
    )


PERSIST_WRITTEN = "written"
PERSIST_UNAVAILABLE = "provenance_unavailable"
PERSIST_NOT_WIRED = "provenance_not_wired"


def _persist_runtime_record(env: FabricEnvironment, record: ObservationRecord) -> str:
    """Persist a runtime-boundary fact and retain the outcome by category.

    Persistence is best-effort and does not change the execution result.
    Configured-store failures are tracked in ``provenance_unavailable_refs``;
    an explicitly absent store is tracked separately in
    ``provenance_not_wired_refs``. In that no-store mode, the record is not
    durable; its reference remains available on the environment for the caller.
    """
    store = getattr(env, "record_store", None)
    if store is None:
        factory = getattr(env, "record_store_factory", None)
        if factory is not None:
            try:
                store = factory()
            except Exception:
                refs = getattr(env, "provenance_unavailable_refs", None)
                if isinstance(refs, list):
                    refs.append(record.observation_id)
                return PERSIST_UNAVAILABLE
            env.record_store = store
    if store is None:
        refs = getattr(env, "provenance_not_wired_refs", None)
        if isinstance(refs, list):
            refs.append(record.observation_id)
        return PERSIST_NOT_WIRED
    try:
        status = store.put(record)
    except Exception:
        refs = getattr(env, "provenance_unavailable_refs", None)
        if isinstance(refs, list):
            refs.append(record.observation_id)
        return PERSIST_UNAVAILABLE
    return status or PERSIST_WRITTEN


# ---------------------------------------------------------------------------
# 9. Fabric pipeline
# ---------------------------------------------------------------------------

class FabricPipeline:
    """Integrated request path for OP-FINGERPRINT-HTTP-PROBE (acceptance)."""

    def __init__(self, env: FabricEnvironment) -> None:
        self.env = env
        self._door = FinishedEventDoor()
        self._client_bindings = ClientRefBinding()

    def _to_running(self, attempt: AttemptState) -> None:
        """Walk the legal READY→STARTING→RUNNING chain (EM §8.1)."""

        attempt.transition("READY")
        attempt.transition("STARTING")
        attempt.transition("RUNNING")

    def _new_coverage_fact(
        self,
        *,
        env: FabricEnvironment,
        attempt_id: str,
        execution_ref: str,
        eff_mode: str,
        reason: str,
        kind: str,
        provider_started: bool,
        detail: Optional[str] = None,
    ) -> ObservationRecord:
        """Build a COVERAGE_FACT record for an abnormal (non-COMPLETED) run."""

        obs_id = derive_observation_id(
            session_ref=env.session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=attempt_id,
            record_class=CLASS_COVERAGE_FACT,
            record_kind=kind,
            producer_id="SYSTEM",
            producer_version="1.0.0",
            local_record_key=f"coverage:{reason}:{attempt_id}",
        )
        payload: dict[str, Any] = {
            "reason": reason,
            "provider_started": provider_started,
        }
        if detail is not None:
            payload["detail"] = detail
        return ObservationRecord(
            observation_id=obs_id,
            record_class=CLASS_COVERAGE_FACT,
            record_kind=kind,
            observed_at_utc=datetime.now(timezone.utc),
            execution_mode=eff_mode,
            capability_id=CAPABILITY_ID,
            operation_id=OPERATION_ID,
            execution_ref=execution_ref,
            execution_attempt_id=attempt_id,
            session_ref=env.session_ref,
            semantic_payload=payload,
        )

    def _unavailable_outcome(
        self,
        *,
        env: FabricEnvironment,
        attempt: AttemptState,
        attempt_id: str,
        execution_ref: str,
        target_url: str,
        eff_mode: str,
        reason: str,
        detail: str,
        client_request_ref: Optional[str],
    ) -> RunOutcome:
        """Route an unresolvable/uninvocable provider to an honest UNAVAILABLE."""

        from aegis.fabric.types import EXTENT_NONE

        coverage = self._new_coverage_fact(
            env=env,
            attempt_id=attempt_id,
            execution_ref=execution_ref,
            eff_mode=eff_mode,
            reason=reason,
            kind=KIND_COULD_NOT_TEST,
            provider_started=False,
            detail=detail,
        )
        attempt.transition("UNAVAILABLE")
        fb = build_finished_payload(
            execution_attempt_id=attempt_id,
            execution_ref=execution_ref,
            execution_mode=eff_mode,
            terminal_state="UNAVAILABLE",
            completion_extent=EXTENT_NONE,
            records=((coverage.observation_id, coverage.record_class,
                       coverage.record_kind),),
        )
        self._door.deliver(fb, env.event_registry)
        rb = rollback_decision("UNAVAILABLE")
        return RunOutcome(
            execution_attempt_id=attempt_id,
            execution_ref=execution_ref,
            execution_mode=eff_mode,
            terminal_state="UNAVAILABLE",
            completion_extent=EXTENT_NONE,
            record_count=1,
            record_refs=(coverage.observation_id,),
            rollback_decision=rb,
            provider_started=False,
            provider_interacted_with_target=False,
            records=(coverage,),
            event_count=1,
            finished_event_delivered=True,
            policy_fact_reason=None,
        )

    def run(
        self,
        target_url: str,
        *,
        enforced: bool = True,
        client_request_ref: Optional[str] = None,
        cancel_token: Optional[Any] = None,
        legacy_reference_argv: Optional[tuple[str, ...]] = None,
        legacy_artifact_refs: Optional[tuple[RawArtifactRef, ...]] = None,
        legacy_raw_artifacts: Optional[dict[str, bytes]] = None,
        legacy_authoritative_records: Optional[tuple[ObservationRecord, ...]] = None,
    ) -> RunOutcome:
        """Execute OP-FINGERPRINT-HTTP-PROBE through the full Fabric pipeline."""

        from aegis.security.targets import validate_target

        env = self.env
        execution_ref = env.new_execution_ref()
        ordinal = env.next_attempt_ordinal()
        attempt_id = env.new_execution_attempt_id(execution_ref, ordinal)

        if client_request_ref is not None:
            self._client_bindings.bind(client_request_ref, execution_ref)

        attempt = AttemptState(attempt_id)
        all_records: list[ObservationRecord] = []
        all_record_refs: list[str] = []
        committed_record_tuples: list[tuple[str, str, str]] = []

        # ── policy_checking ──
        attempt.transition("POLICY_CHECKING")

        if cancel_token is not None and getattr(cancel_token, "cancelled", False):
            from aegis.fabric.types import (
                EXTENT_NONE,
                CLASS_COVERAGE_FACT,
                KIND_CANCELLED,
            )
            obs_id = derive_observation_id(
                session_ref=env.session_ref,
                execution_ref=execution_ref,
                execution_attempt_id=attempt_id,
                record_class=CLASS_COVERAGE_FACT,
                record_kind=KIND_CANCELLED,
                producer_id="SYSTEM",
                producer_version="1.0.0",
                local_record_key=f"cancel:pre:{attempt_id}",
            )
            cancel_record = ObservationRecord(
                observation_id=obs_id,
                record_class=CLASS_COVERAGE_FACT,
                record_kind=KIND_CANCELLED,
                observed_at_utc=datetime.now(timezone.utc),
                execution_mode=MODE_AUTHORITATIVE_LEGACY,
                capability_id=CAPABILITY_ID,
                operation_id=OPERATION_ID,
                execution_ref=execution_ref,
                execution_attempt_id=attempt_id,
                session_ref=env.session_ref,
            )
            all_records.append(cancel_record)
            committed_record_tuples.append(
                (obs_id, CLASS_COVERAGE_FACT, KIND_CANCELLED)
            )
            all_record_refs.append(obs_id)
            attempt.transition("INTERRUPTED")

            fb = build_finished_payload(
                execution_attempt_id=attempt_id,
                execution_ref=execution_ref,
                execution_mode=MODE_AUTHORITATIVE_LEGACY,
                terminal_state="INTERRUPTED",
                completion_extent=EXTENT_NONE,
                records=tuple(committed_record_tuples),
            )
            self._door.deliver(fb, env.event_registry)

            rb = rollback_decision("INTERRUPTED")
            return RunOutcome(
                execution_attempt_id=attempt_id,
                execution_ref=execution_ref,
                execution_mode=MODE_AUTHORITATIVE_LEGACY,
                terminal_state="INTERRUPTED",
                completion_extent=EXTENT_NONE,
                record_count=len(all_records),
                record_refs=tuple(all_record_refs),
                rollback_decision=rb,
                provider_started=False,
                provider_interacted_with_target=False,
                records=tuple(all_records),
                event_count=1,
                finished_event_delivered=True,
            )

        # ── target authorization ──
        authz_decision = validate_target(target_url, enforced=enforced)
        authz_denied = not authz_decision["allowed"]

        if authz_denied:
            from aegis.fabric.types import EXTENT_NONE
            policy_record = _build_authorization_decision_record(
                env=env,
                execution_ref=execution_ref,
                attempt_id=attempt_id,
                decision=authz_decision,
                executed=False,
            )
            obs_id = policy_record.observation_id
            all_records.append(policy_record)
            committed_record_tuples.append(
                (obs_id, policy_record.record_class, policy_record.record_kind)
            )
            all_record_refs.append(obs_id)
            _persist_runtime_record(env, policy_record)
            attempt.transition("DENIED")

            fb = build_finished_payload(
                execution_attempt_id=attempt_id,
                execution_ref=execution_ref,
                execution_mode=MODE_AUTHORITATIVE_LEGACY,
                terminal_state="DENIED",
                completion_extent=EXTENT_NONE,
                records=tuple(committed_record_tuples),
            )
            self._door.deliver(fb, env.event_registry)

            rb = rollback_decision("DENIED")
            return RunOutcome(
                execution_attempt_id=attempt_id,
                execution_ref=execution_ref,
                execution_mode=MODE_AUTHORITATIVE_LEGACY,
                terminal_state="DENIED",
                completion_extent=EXTENT_NONE,
                record_count=len(all_records),
                record_refs=tuple(all_record_refs),
                rollback_decision=rb,
                provider_started=False,
                provider_interacted_with_target=False,
                records=tuple(all_records),
                event_count=1,
                finished_event_delivered=True,
                policy_fact_reason=POLICY_REASON_TARGET_DENIED_AUTHORIZATION,
                denied_by_authorization=True,
            )

        if authz_decision.get("verdict") == "deny":
            # Record-only mode: the policy DENIED this target, but enforcement is
            # off, so the run proceeds. The applicable per-attempt scope decision is
            # recorded to the store keyed to this exact attempt (NOT to outcome.records,
            # to keep the RunOutcome surface and the effective-run budgets unchanged).
            policy_record = _build_authorization_decision_record(
                env=env,
                execution_ref=execution_ref,
                attempt_id=attempt_id,
                decision=authz_decision,
                executed=True,
            )
            _persist_runtime_record(env, policy_record)

        # ── resolve effective mode ──
        current_ownership = env.ownership.ownership(CAPABILITY_ID, OPERATION_ID)
        ceiling = env.ceiling

        try:
            eff_mode = effective_execution_mode(ceiling, current_ownership)
        except Exception:
            eff_mode = MODE_AUTHORITATIVE_LEGACY

        if eff_mode == MODE_INVALID_SHADOW_ON:
            from aegis.fabric.types import EXTENT_NONE, CLASS_POLICY_FACT, KIND_DENIED
            obs_id = derive_observation_id(
                session_ref=env.session_ref,
                execution_ref=execution_ref,
                execution_attempt_id=attempt_id,
                record_class=CLASS_POLICY_FACT,
                record_kind=KIND_DENIED,
                producer_id="SYSTEM",
                producer_version="1.0.0",
                local_record_key=f"deny:config:{attempt_id}",
            )
            config_record = ObservationRecord(
                observation_id=obs_id,
                record_class=CLASS_POLICY_FACT,
                record_kind=KIND_DENIED,
                observed_at_utc=datetime.now(timezone.utc),
                execution_mode=MODE_AUTHORITATIVE_LEGACY,
                capability_id=CAPABILITY_ID,
                operation_id=OPERATION_ID,
                execution_ref=execution_ref,
                execution_attempt_id=attempt_id,
                session_ref=env.session_ref,
                semantic_payload={"reason": "INVALID_SHADOW_ON_CONFIGURATION"},
            )
            all_records.append(config_record)
            committed_record_tuples.append(
                (obs_id, CLASS_POLICY_FACT, KIND_DENIED)
            )
            all_record_refs.append(obs_id)
            attempt.transition("DENIED")

            fb = build_finished_payload(
                execution_attempt_id=attempt_id,
                execution_ref=execution_ref,
                execution_mode=MODE_AUTHORITATIVE_LEGACY,
                terminal_state="DENIED",
                completion_extent=EXTENT_NONE,
                records=tuple(committed_record_tuples),
            )
            self._door.deliver(fb, env.event_registry)
            rb = rollback_decision("DENIED")
            return RunOutcome(
                execution_attempt_id=attempt_id,
                execution_ref=execution_ref,
                execution_mode=MODE_AUTHORITATIVE_LEGACY,
                terminal_state="DENIED",
                completion_extent=EXTENT_NONE,
                record_count=len(all_records),
                record_refs=tuple(all_record_refs),
                rollback_decision=rb,
                provider_started=False,
                provider_interacted_with_target=False,
                records=tuple(all_records),
                event_count=1,
                finished_event_delivered=True,
                fabric_disabled_by_ceiling=True,
                policy_fact_reason=POLICY_REASON_FABRIC_DISABLED_BY_CEILING,
            )

        # ── legacy mode: no provider run ──
        if eff_mode == MODE_AUTHORITATIVE_LEGACY:
            from aegis.fabric.types import (
                EXTENT_FULL,
                CLASS_POLICY_FACT,
                KIND_RELEVANT_OUT_OF_SCOPE,
            )
            obs_id = derive_observation_id(
                session_ref=env.session_ref,
                execution_ref=execution_ref,
                execution_attempt_id=attempt_id,
                record_class=CLASS_POLICY_FACT,
                record_kind=KIND_RELEVANT_OUT_OF_SCOPE,
                producer_id="SYSTEM",
                producer_version="1.0.0",
                local_record_key=f"scope:legacy:{attempt_id}",
            )
            scope_record = ObservationRecord(
                observation_id=obs_id,
                record_class=CLASS_POLICY_FACT,
                record_kind=KIND_RELEVANT_OUT_OF_SCOPE,
                observed_at_utc=datetime.now(timezone.utc),
                execution_mode=MODE_AUTHORITATIVE_LEGACY,
                capability_id=CAPABILITY_ID,
                operation_id=OPERATION_ID,
                execution_ref=execution_ref,
                execution_attempt_id=attempt_id,
                session_ref=env.session_ref,
                semantic_payload={
                    "reason": "LEGACY_AUTHORITATIVE_EXECUTION",
                    "fabric_ran_provider": False,
                },
            )
            all_records.append(scope_record)
            committed_record_tuples.append(
                (obs_id, CLASS_POLICY_FACT, KIND_RELEVANT_OUT_OF_SCOPE)
            )
            all_record_refs.append(obs_id)
            self._to_running(attempt)
            attempt.transition("COMPLETED")

            fb = build_finished_payload(
                execution_attempt_id=attempt_id,
                execution_ref=execution_ref,
                execution_mode=MODE_AUTHORITATIVE_LEGACY,
                terminal_state="COMPLETED",
                completion_extent=EXTENT_FULL,
                records=tuple(committed_record_tuples),
            )
            self._door.deliver(fb, env.event_registry)
            rb = rollback_decision("COMPLETED")
            return RunOutcome(
                execution_attempt_id=attempt_id,
                execution_ref=execution_ref,
                execution_mode=MODE_AUTHORITATIVE_LEGACY,
                terminal_state="COMPLETED",
                completion_extent=EXTENT_FULL,
                record_count=len(all_records),
                record_refs=tuple(all_record_refs),
                rollback_decision=rb,
                provider_started=False,
                provider_interacted_with_target=False,
                records=tuple(all_records),
                event_count=1,
                finished_event_delivered=True,
            )

        # ── SHADOW_PLAN: no provider execution ──
        if eff_mode == MODE_SHADOW_PLAN:
            from aegis.fabric.types import (
                EXTENT_FULL,
                CLASS_POLICY_FACT,
                KIND_RELEVANT_OUT_OF_SCOPE,
            )
            obs_id = derive_observation_id(
                session_ref=env.session_ref,
                execution_ref=execution_ref,
                execution_attempt_id=attempt_id,
                record_class=CLASS_POLICY_FACT,
                record_kind=KIND_RELEVANT_OUT_OF_SCOPE,
                producer_id="SYSTEM",
                producer_version="1.0.0",
                local_record_key=f"scope:shadow-plan:{attempt_id}",
            )
            shadow_record = ObservationRecord(
                observation_id=obs_id,
                record_class=CLASS_POLICY_FACT,
                record_kind=KIND_RELEVANT_OUT_OF_SCOPE,
                observed_at_utc=datetime.now(timezone.utc),
                execution_mode=MODE_SHADOW_PLAN,
                capability_id=CAPABILITY_ID,
                operation_id=OPERATION_ID,
                execution_ref=execution_ref,
                execution_attempt_id=attempt_id,
                session_ref=env.session_ref,
                semantic_payload={
                    "reason": "SHADOW_PLAN_COMPARISON_ONLY",
                    "fabric_ran_provider": False,
                },
            )
            all_records.append(shadow_record)
            committed_record_tuples.append(
                (obs_id, CLASS_POLICY_FACT, KIND_RELEVANT_OUT_OF_SCOPE)
            )
            all_record_refs.append(obs_id)
            self._to_running(attempt)
            attempt.transition("COMPLETED")

            fb = build_finished_payload(
                execution_attempt_id=attempt_id,
                execution_ref=execution_ref,
                execution_mode=MODE_SHADOW_PLAN,
                terminal_state="COMPLETED",
                completion_extent=EXTENT_FULL,
                records=tuple(committed_record_tuples),
            )
            self._door.deliver(fb, env.event_registry)
            rb = rollback_decision("COMPLETED")
            return RunOutcome(
                execution_attempt_id=attempt_id,
                execution_ref=execution_ref,
                execution_mode=MODE_SHADOW_PLAN,
                terminal_state="COMPLETED",
                completion_extent=EXTENT_FULL,
                record_count=len(all_records),
                record_refs=tuple(all_record_refs),
                rollback_decision=rb,
                provider_started=False,
                provider_interacted_with_target=False,
                records=tuple(all_records),
                event_count=1,
                finished_event_delivered=True,
            )

        # ── SHADOW_IMPORT: consume existing legacy artifacts ──
        if eff_mode == MODE_SHADOW_IMPORT:
            from aegis.fabric.types import (
                EXTENT_NONE,
                CLASS_COVERAGE_FACT,
            )

            if legacy_artifact_refs is None or not legacy_artifact_refs:
                obs_id = derive_observation_id(
                    session_ref=env.session_ref,
                    execution_ref=execution_ref,
                    execution_attempt_id=attempt_id,
                    record_class=CLASS_COVERAGE_FACT,
                    record_kind=KIND_COULD_NOT_TEST,
                    producer_id="SYSTEM",
                    producer_version="1.0.0",
                    local_record_key=f"shadow:import:no-source:{attempt_id}",
                )
                no_source_record = ObservationRecord(
                    observation_id=obs_id,
                    record_class=CLASS_COVERAGE_FACT,
                    record_kind=KIND_COULD_NOT_TEST,
                    observed_at_utc=datetime.now(timezone.utc),
                    execution_mode=MODE_SHADOW_IMPORT,
                    capability_id=CAPABILITY_ID,
                    operation_id=OPERATION_ID,
                    execution_ref=execution_ref,
                    execution_attempt_id=attempt_id,
                    session_ref=env.session_ref,
                    semantic_payload={"reason": "LEGACY_SOURCE_UNAVAILABLE"},
                )
                all_records.append(no_source_record)
                committed_record_tuples.append(
                    (obs_id, CLASS_COVERAGE_FACT, KIND_COULD_NOT_TEST)
                )
                all_record_refs.append(obs_id)
                attempt.transition("UNAVAILABLE")

                fb = build_finished_payload(
                    execution_attempt_id=attempt_id,
                    execution_ref=execution_ref,
                    execution_mode=MODE_SHADOW_IMPORT,
                    terminal_state="UNAVAILABLE",
                    completion_extent=EXTENT_NONE,
                    records=tuple(committed_record_tuples),
                )
                self._door.deliver(fb, env.event_registry)
                rb = rollback_decision("UNAVAILABLE")
                return RunOutcome(
                    execution_attempt_id=attempt_id,
                    execution_ref=execution_ref,
                    execution_mode=MODE_SHADOW_IMPORT,
                    terminal_state="UNAVAILABLE",
                    completion_extent=EXTENT_NONE,
                    record_count=len(all_records),
                    record_refs=tuple(all_record_refs),
                    rollback_decision=rb,
                    provider_started=False,
                    provider_interacted_with_target=False,
                    records=tuple(all_records),
                    event_count=1,
                    finished_event_delivered=True,
                )

            # SHADOW_IMPORT consumes the SAME legacy raw artifacts (FX-020):
            # no provider re-execution, no second target interaction.
            shadow = ShadowImport(
                execution_ref=execution_ref,
                artifact_refs=legacy_artifact_refs,
            )
            shadow.assert_no_provider_reexecution()

            legacy_ref = legacy_artifact_refs[0].artifact_ref
            raw_bytes = None
            if legacy_raw_artifacts is not None:
                raw_bytes = legacy_raw_artifacts.get(legacy_ref)
            if raw_bytes is None:
                from aegis.fabric.types import EXTENT_NONE
                obs_id = derive_observation_id(
                    session_ref=env.session_ref,
                    execution_ref=execution_ref,
                    execution_attempt_id=attempt_id,
                    record_class=CLASS_COVERAGE_FACT,
                    record_kind=KIND_COULD_NOT_TEST,
                    producer_id="SYSTEM",
                    producer_version="1.0.0",
                    local_record_key=f"shadow:import:missing-bytes:{attempt_id}",
                )
                missing_record = ObservationRecord(
                    observation_id=obs_id,
                    record_class=CLASS_COVERAGE_FACT,
                    record_kind=KIND_COULD_NOT_TEST,
                    observed_at_utc=datetime.now(timezone.utc),
                    execution_mode=MODE_SHADOW_IMPORT,
                    capability_id=CAPABILITY_ID,
                    operation_id=OPERATION_ID,
                    execution_ref=execution_ref,
                    execution_attempt_id=attempt_id,
                    session_ref=env.session_ref,
                    semantic_payload={"reason": "LEGACY_SOURCE_UNAVAILABLE"},
                )
                all_records.append(missing_record)
                committed_record_tuples.append(
                    (obs_id, CLASS_COVERAGE_FACT, KIND_COULD_NOT_TEST)
                )
                all_record_refs.append(obs_id)
                attempt.transition("UNAVAILABLE")

                fb = build_finished_payload(
                    execution_attempt_id=attempt_id,
                    execution_ref=execution_ref,
                    execution_mode=MODE_SHADOW_IMPORT,
                    terminal_state="UNAVAILABLE",
                    completion_extent=EXTENT_NONE,
                    records=tuple(committed_record_tuples),
                )
                self._door.deliver(fb, env.event_registry)
                rb = rollback_decision("UNAVAILABLE")
                return RunOutcome(
                    execution_attempt_id=attempt_id,
                    execution_ref=execution_ref,
                    execution_mode=MODE_SHADOW_IMPORT,
                    terminal_state="UNAVAILABLE",
                    completion_extent=EXTENT_NONE,
                    record_count=len(all_records),
                    record_refs=tuple(all_record_refs),
                    rollback_decision=rb,
                    provider_started=False,
                    provider_interacted_with_target=False,
                    records=tuple(all_records),
                    event_count=1,
                    finished_event_delivered=True,
                )

            # Re-normalize the SAME bytes through the Fabric adapter.
            shadow_provider_version = resolve_provider_version(env.httpx_executable)
            normalized = parse_httpx_ndjson(raw_bytes)
            shadow_records = build_observation_records(
                normalized_payloads=normalized,
                target_url=target_url,
                execution_mode=MODE_SHADOW_IMPORT,
                capability_id=CAPABILITY_ID,
                operation_id=OPERATION_ID,
                execution_ref=execution_ref,
                execution_attempt_id=attempt_id,
                session_ref=env.session_ref,
                process_boot_id=env.boot_id,
                provider_id=PROVIDER_ID,
                provider_version=shadow_provider_version,
                adapter_id=ADAPTER_ID,
                adapter_version=env.adapter.adapter.adapter_version,
                normalizer_schema_version=(
                    env.adapter.adapter.normalizer_schema_version or "1.0.0"
                ),
                commitment=RECORD_COMMITMENT_DURABLE,
                evidence_refs=(legacy_ref,),
                raw_artifact_refs=(legacy_ref,),
            )
            for shadow_rec in shadow_records:
                assert_comparison_record(shadow_rec)

            parity_ok = True
            parity_message: Optional[str] = None
            if legacy_authoritative_records:
                try:
                    require_observation_parity(
                        legacy_authoritative_records, shadow_records
                    )
                except Exception as exc:
                    parity_ok = False
                    parity_message = str(exc)

            for shadow_rec in shadow_records:
                all_records.append(shadow_rec)
                committed_record_tuples.append(
                    (shadow_rec.observation_id, shadow_rec.record_class,
                     shadow_rec.record_kind)
                )
                all_record_refs.append(shadow_rec.observation_id)

            if not parity_ok:
                from aegis.fabric.types import (
                    EXTENT_PARTIAL,
                    CLASS_COVERAGE_FACT,
                )
                obs_id = derive_observation_id(
                    session_ref=env.session_ref,
                    execution_ref=execution_ref,
                    execution_attempt_id=attempt_id,
                    record_class=CLASS_COVERAGE_FACT,
                    record_kind=KIND_COULD_NOT_TEST,
                    producer_id="SYSTEM",
                    producer_version="1.0.0",
                    local_record_key=f"shadow:parity:broken:{attempt_id}",
                )
                parity_record = ObservationRecord(
                    observation_id=obs_id,
                    record_class=CLASS_COVERAGE_FACT,
                    record_kind=KIND_COULD_NOT_TEST,
                    observed_at_utc=datetime.now(timezone.utc),
                    execution_mode=MODE_SHADOW_IMPORT,
                    capability_id=CAPABILITY_ID,
                    operation_id=OPERATION_ID,
                    execution_ref=execution_ref,
                    execution_attempt_id=attempt_id,
                    session_ref=env.session_ref,
                    semantic_payload={
                        "reason": "OBSERVATION_PARITY_BROKEN",
                        "parity_message": parity_message,
                    },
                )
                all_records.append(parity_record)
                committed_record_tuples.append(
                    (obs_id, CLASS_COVERAGE_FACT, KIND_COULD_NOT_TEST)
                )
                all_record_refs.append(obs_id)

                self._to_running(attempt)
                attempt.transition("FAILED")
                fb = build_finished_payload(
                    execution_attempt_id=attempt_id,
                    execution_ref=execution_ref,
                    execution_mode=MODE_SHADOW_IMPORT,
                    terminal_state="FAILED",
                    completion_extent=EXTENT_PARTIAL,
                    records=tuple(committed_record_tuples),
                )
                self._door.deliver(fb, env.event_registry)
                rb = rollback_decision("FAILED", parity_problem=True)
                return RunOutcome(
                    execution_attempt_id=attempt_id,
                    execution_ref=execution_ref,
                    execution_mode=MODE_SHADOW_IMPORT,
                    terminal_state="FAILED",
                    completion_extent=EXTENT_PARTIAL,
                    record_count=len(all_records),
                    record_refs=tuple(all_record_refs),
                    rollback_decision=rb,
                    provider_started=False,
                    provider_interacted_with_target=False,
                    records=tuple(all_records),
                    event_count=1,
                    finished_event_delivered=True,
                    shadow_import_parity_hold=False,
                    parity_violation_message=parity_message,
                )

            from aegis.fabric.types import EXTENT_FULL
            self._to_running(attempt)
            attempt.transition("COMPLETED")
            fb = build_finished_payload(
                execution_attempt_id=attempt_id,
                execution_ref=execution_ref,
                execution_mode=MODE_SHADOW_IMPORT,
                terminal_state="COMPLETED",
                completion_extent=EXTENT_FULL,
                records=tuple(committed_record_tuples),
            )
            self._door.deliver(fb, env.event_registry)
            rb = rollback_decision("COMPLETED")
            return RunOutcome(
                execution_attempt_id=attempt_id,
                execution_ref=execution_ref,
                execution_mode=MODE_SHADOW_IMPORT,
                terminal_state="COMPLETED",
                completion_extent=EXTENT_FULL,
                record_count=len(all_records),
                record_refs=tuple(all_record_refs),
                rollback_decision=rb,
                provider_started=False,
                provider_interacted_with_target=False,
                records=tuple(all_records),
                event_count=1,
                finished_event_delivered=True,
                shadow_import_parity_hold=True,
            )

        if eff_mode != MODE_AUTHORITATIVE_FABRIC:
            raise RuntimeError(f"unhandled effective execution mode: {eff_mode}")

        # ── AUTHORITATIVE_FABRIC: run provider ──

        # P1 EXECUTION_PARITY (FX-042): assert argv matches legacy reference
        if legacy_reference_argv is not None:
            fabric_argv = env.adapter.build_argv(
                exe=env.httpx_executable,
                targets_file="<targets>",
            )
            env.adapter.assert_parity(fabric_argv, legacy_reference_argv)

        # resolve provider version + build argv (unavailable provider is
        # an honest UNAVAILABLE from POLICY_CHECKING, never an exception
        # leaking to the caller)
        try:
            provider_version = resolve_provider_version(env.httpx_executable)
            env.adapter.allow_invocation(provider_version)
        except Exception as exc:
            message = str(exc) or type(exc).__name__
            return self._unavailable_outcome(
                env=env,
                attempt=attempt,
                attempt_id=attempt_id,
                execution_ref=execution_ref,
                target_url=target_url,
                eff_mode=MODE_AUTHORITATIVE_FABRIC,
                reason="PROVIDER_UNAVAILABLE",
                detail=message,
                client_request_ref=client_request_ref,
            )

        self._to_running(attempt)

        os.makedirs(env.workspace_base, exist_ok=True)
        targets_file_path = f"{env.workspace_base}/httpx_targets_{attempt_id}.txt"
        Path(targets_file_path).write_text(target_url + "\n", encoding="utf-8")
        argv = env.adapter.build_argv(
            exe=env.httpx_executable,
            targets_file=targets_file_path,
        )

        ct = _AdapterCancellationToken()
        from aegis.fabric.adapter import ProcessSupervisor
        supervisor = ProcessSupervisor()

        returncode, raw, provider_started, provider_interacted, terminal = run_provider_exe(
            env.httpx_executable,
            argv,
            timeout_s=env.timeout_s,
            max_output_bytes=env.max_output_bytes,
            cancel_token=ct,
            supervisor=supervisor,
        )

        # capture evidence
        evidence_ref = f"evidence:{attempt_id}"
        if raw:
            env.evidence_store.capture(
                evidence_ref=evidence_ref,
                source_bytes=raw,
                redact_secrets=env.secrets,
                max_bytes=env.max_output_bytes,
            )

        # OBS-006: record what actually happened at this attempt's provider boundary
        # (bound to execution_ref + attempt). Emitted stdout is persisted under its
        # actual meaning (provider_emitted_output) - it is NOT proof of target
        # contact. The one positive target-bound signal the runtime observes is a
        # response received from the requested endpoint (provider_target_contact).
        # Store-only: the RunOutcome surface and effective-run budgets are unchanged.
        normalized = parse_httpx_ndjson(raw)
        provider_target_contact = _provider_contacts_target(normalized, target_url)

        execution_evidence = _build_execution_evidence_record(
            env=env,
            execution_ref=execution_ref,
            attempt_id=attempt_id,
            provider_started=provider_started,
            provider_emitted_output=provider_interacted,
            provider_target_contact=provider_target_contact,
            provider_version=provider_version,
            evidence_ref=evidence_ref,
        )
        _persist_runtime_record(env, execution_evidence)

        # build observation records (TARGET_OBSERVATION with provenance)
        obs_records = build_observation_records(
            normalized_payloads=normalized,
            target_url=target_url,
            execution_mode=MODE_AUTHORITATIVE_FABRIC,
            capability_id=CAPABILITY_ID,
            operation_id=OPERATION_ID,
            execution_ref=execution_ref,
            execution_attempt_id=attempt_id,
            session_ref=env.session_ref,
            process_boot_id=env.boot_id,
            provider_id=PROVIDER_ID,
            provider_version=provider_version,
            adapter_id=ADAPTER_ID,
            adapter_version=env.adapter.adapter.adapter_version,
            normalizer_schema_version=env.adapter.adapter.normalizer_schema_version or "1.0.0",
            evidence_refs=(evidence_ref,),
        )

        for obs in obs_records:
            require_machine_provenance(
                obs.record_class,
                MachineProvenance(
                    provider_id=PROVIDER_ID,
                    provider_version=provider_version,
                    adapter_id=ADAPTER_ID,
                    adapter_version=env.adapter.adapter.adapter_version,
                    normalizer_schema_version=env.adapter.adapter.normalizer_schema_version,
                    execution_attempt_id=attempt_id,
                ),
            )
            all_records.append(obs)
            committed_record_tuples.append(
                (obs.observation_id, obs.record_class, obs.record_kind)
            )
            all_record_refs.append(obs.observation_id)

        # terminal state (factual, honest even when the provider dies)
        if terminal is not None:
            attempt.transition(terminal)
            completion_extent = "PARTIAL" if obs_records else "NONE"
            if terminal == "INTERRUPTED":
                reason = "CANCELLED_BY_REQUEST"
                kind = KIND_CANCELLED
            elif terminal == "TIMED_OUT":
                reason = "PROVIDER_TIMEOUT"
                kind = KIND_COULD_NOT_TEST
            else:
                reason = "PROVIDER_FAILURE"
                kind = KIND_COULD_NOT_TEST
            if not obs_records:
                coverage = self._new_coverage_fact(
                    env=env,
                    attempt_id=attempt_id,
                    execution_ref=execution_ref,
                    eff_mode=MODE_AUTHORITATIVE_FABRIC,
                    reason=reason,
                    kind=kind,
                    provider_started=provider_started,
                )
                all_records.append(coverage)
                committed_record_tuples.append(
                    (coverage.observation_id, coverage.record_class,
                     coverage.record_kind)
                )
                all_record_refs.append(coverage.observation_id)
        else:
            attempt.transition("COMPLETED")
            completion_extent = "FULL"

        fb = build_finished_payload(
            execution_attempt_id=attempt_id,
            execution_ref=execution_ref,
            execution_mode=MODE_AUTHORITATIVE_FABRIC,
            terminal_state=attempt.current,
            completion_extent=completion_extent,
            records=tuple(committed_record_tuples),
        )
        self._door.deliver(fb, env.event_registry)
        env.event_registry.emit("fabric.observation.created", {
            "execution_attempt_id": attempt_id,
            "observation_count": len(obs_records),
        })

        rb = rollback_decision(
            attempt.current,
            parity_problem=False,
        )

        return RunOutcome(
            execution_attempt_id=attempt_id,
            execution_ref=execution_ref,
            execution_mode=MODE_AUTHORITATIVE_FABRIC,
            terminal_state=attempt.current,
            completion_extent=completion_extent,
            record_count=len(all_records),
            record_refs=tuple(all_record_refs),
            rollback_decision=rb,
            provider_started=provider_started,
            provider_interacted_with_target=provider_interacted,
            records=tuple(all_records),
            event_count=2,
            finished_event_delivered=True,
        )
