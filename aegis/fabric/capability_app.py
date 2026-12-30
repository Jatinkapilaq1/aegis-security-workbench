"""Capability-operation conduit (Phase 03, slices P3-01 / P3-02 / P3-03).

Runs a registered fabric capability operation through the same session-data
surfaces the application already uses for the httpx probe — the UI data bag
(``engines`` merge + a dedicated ``capability_runs`` key) and a fabric event
envelope — without touching the httpx probe machinery in ``gate.py``.

The conduit is strictly additive:
- It never mutates or intercepts ``FabricGate.probe`` / the httpx pipeline.
- It never replaces the ``fabric`` data-bag key (which remains the httpx
  probe's project slot); capability runs land under a NEW additive key
  ``capability_runs`` keyed by ``execution_ref``, so a probe entry and a
  capability entry can coexist.
- Per-attempt outcomes land under a further NEW additive key
  ``capability_attempts`` keyed by ``execution_attempt_id`` (P15-04), so
  repeated attempts of one capability no longer overwrite each other.
- Unknown operations fail closed (no runner registered -> error before any
  launch or emission).
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
import types
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence
from uuid import uuid4

from aegis.fabric.types import new_attempt_id

import aegis.ui as ui
from aegis.observability.trace import get_session_id

from aegis.fabric import api_surface
from aegis.fabric import asset_memory
from aegis.fabric import attack_mapping
from aegis.fabric import business_logic_security
from aegis.fabric import cert_inventory
from aegis.fabric import continuous_intelligence_engine
from aegis.fabric import correlation
from aegis.fabric import epistemic_engine
from aegis.fabric import gitleaks_scan
from aegis.fabric import investigation_engine
from aegis.fabric import net_dns
from aegis.fabric import next_best_test_engine
from aegis.fabric import osv_scanner
from aegis.fabric import proof_engine
from aegis.fabric import providers
from aegis.fabric import resolve
from aegis.fabric import risk_rank
from aegis.fabric import san_harvest
from aegis.fabric import scope_ledger
from aegis.fabric import security_twin
from aegis.fabric import truth_ledger
from aegis.fabric import truth_state
from aegis.fabric import visual_engine
from aegis.fabric import web_reflection
from aegis.intel import proof as _intel_proof
from aegis.intel import investigation
from aegis.intel import visual as _intel_visual
from aegis.fabric.events import EventRegistry
# P14-07: the consent resolver re-derives plan staleness from the bag's recorded
# freshness state using the CANONICAL rule (`plan_module.is_stale`) and the
# CANONICAL state key (`freshness.SNAPSHOT_KEY`) rather than restating either.
from aegis.conversation import plan as plan_module
from aegis.reasoning import freshness
from aegis.fabric.records import (
    EvidenceStore,
    MODE_AUTHORITATIVE_FABRIC,
    RecordStore,
    record_to_finding_dict,
    source_finding,
)
from aegis.fabric.types import EXTENT_NONE
from config import settings

# Reuse the exact engine-status labels from the fabric gate vocabulary so the
# data bag stays consistent across engines (additive: same strings, no import
# cycle with gate.py).
STATUS_COMPLETED = "completed"
STATUS_UNAVAILABLE = "unavailable"
STATUS_FAILED = "failed"
STATUS_DENIED = "denied"

ENGINE_KEYS: dict[str, str] = {
    san_harvest.OPERATION_ID: "as_discover",
    gitleaks_scan.OPERATION_ID: "sca_gitleaks",
    osv_scanner.OPERATION_ID: "sup_sbom",
    web_reflection.OPERATION_ID: "web_xss",
    cert_inventory.OPERATION_ID: "crp_pki",
    net_dns.OPERATION_ID: "net_expose",
    scope_ledger.OPERATION_ID: "as_scope_guard",
    scope_ledger.GOVERNANCE_SCOPE_OPERATION_ID: "as_scope_guard",
    scope_ledger.SCOPE_ALERT_OPERATION_ID: "as_scope_guard",
    scope_ledger.CDN_CLASSIFICATION_OPERATION_ID: "as_scope_guard",
    scope_ledger.BOUNDARY_EVENT_OPERATION_ID: "as_scope_guard",
api_surface.OPERATION_ID: "api_surface",
    asset_memory.OPERATION_ID: "organization_memory",
    security_twin.OPERATION_ID: "security_twin",
    security_twin.CTX_TWIN_OPERATION_ID: "security_twin",
    risk_rank.OPERATION_ID: "risk_rank",
    correlation.OPERATION_ID: "evidence_correlate",
    truth_state.OPERATION_ID: "truth_state",
    truth_ledger.OPERATION_ID: "truth_ledger",
    truth_ledger.COMPLIANCE_VIEW_OPERATION_ID: "truth_ledger",
    investigation_engine.OPERATION_ID: "investigation_engine",
    proof_engine.OPERATION_ID: "proof_engine",
    visual_engine.OPERATION_ID: "visual_engine",
    epistemic_engine.OPERATION_ID: "epistemic_graph",
    next_best_test_engine.OPERATION_ID: "next_best_test",
    continuous_intelligence_engine.OPERATION_ID: "continuous_intelligence",
    attack_mapping.OPERATION_ID: "attack_mapping",
    business_logic_security.OPERATION_ID: "business_logic_security",
}

_CAPABILITY_BY_OP = {
    san_harvest.OPERATION_ID: san_harvest.CAPABILITY_ID,
    gitleaks_scan.OPERATION_ID: gitleaks_scan.CAPABILITY_ID,
    osv_scanner.OPERATION_ID: osv_scanner.CAPABILITY_ID,
    web_reflection.OPERATION_ID: web_reflection.CAPABILITY_ID,
    cert_inventory.OPERATION_ID: cert_inventory.CAPABILITY_ID,
    net_dns.OPERATION_ID: net_dns.CAPABILITY_ID,
    scope_ledger.OPERATION_ID: scope_ledger.CAPABILITY_ID,
    scope_ledger.GOVERNANCE_SCOPE_OPERATION_ID: scope_ledger.GOVERNANCE_SCOPE_CAPABILITY_ID,
    scope_ledger.SCOPE_ALERT_OPERATION_ID: scope_ledger.GOVERNANCE_SCOPE_CAPABILITY_ID,
    scope_ledger.CDN_CLASSIFICATION_OPERATION_ID: scope_ledger.GOVERNANCE_SCOPE_CAPABILITY_ID,
    scope_ledger.BOUNDARY_EVENT_OPERATION_ID: scope_ledger.GOVERNANCE_SCOPE_CAPABILITY_ID,
    api_surface.OPERATION_ID: api_surface.CAPABILITY_ID,
    asset_memory.OPERATION_ID: asset_memory.CAPABILITY_ID,
    security_twin.OPERATION_ID: security_twin.CAPABILITY_ID,
    security_twin.CTX_TWIN_OPERATION_ID: security_twin.CTX_TWIN_CAPABILITY_ID,
    risk_rank.OPERATION_ID: risk_rank.CAPABILITY_ID,
    correlation.OPERATION_ID: correlation.CAPABILITY_ID,
    truth_state.OPERATION_ID: truth_state.CAPABILITY_ID,
    truth_ledger.OPERATION_ID: truth_ledger.CAPABILITY_ID,
    truth_ledger.COMPLIANCE_VIEW_OPERATION_ID: truth_ledger.COMPLIANCE_VIEW_CAPABILITY_ID,
    investigation_engine.OPERATION_ID: investigation_engine.CAPABILITY_ID,
    proof_engine.OPERATION_ID: proof_engine.CAPABILITY_ID,
    visual_engine.OPERATION_ID: visual_engine.CAPABILITY_ID,
    epistemic_engine.OPERATION_ID: epistemic_engine.CAPABILITY_ID,
    next_best_test_engine.OPERATION_ID: next_best_test_engine.CAPABILITY_ID,
    continuous_intelligence_engine.OPERATION_ID: continuous_intelligence_engine.CAPABILITY_ID,
    attack_mapping.OPERATION_ID: attack_mapping.CAPABILITY_ID,
    business_logic_security.OPERATION_ID: business_logic_security.CAPABILITY_ID,
}

_PROVIDER_BY_OP = {
    san_harvest.OPERATION_ID: san_harvest.PROVIDER_ID,
    gitleaks_scan.OPERATION_ID: gitleaks_scan.PROVIDER_ID,
    osv_scanner.OPERATION_ID: osv_scanner.PROVIDER_ID,
    web_reflection.OPERATION_ID: web_reflection.PROVIDER_ID,
    cert_inventory.OPERATION_ID: cert_inventory.PROVIDER_ID,
    net_dns.OPERATION_ID: net_dns.PROVIDER_ID,
    scope_ledger.OPERATION_ID: scope_ledger.PROVIDER_ID,
    scope_ledger.GOVERNANCE_SCOPE_OPERATION_ID: scope_ledger.PROVIDER_ID,
    scope_ledger.SCOPE_ALERT_OPERATION_ID: scope_ledger.PROVIDER_ID,
    scope_ledger.CDN_CLASSIFICATION_OPERATION_ID: scope_ledger.PROVIDER_ID,
    scope_ledger.BOUNDARY_EVENT_OPERATION_ID: scope_ledger.PROVIDER_ID,
    api_surface.OPERATION_ID: api_surface.PROVIDER_ID,
    asset_memory.OPERATION_ID: asset_memory.PROVIDER_ID,
    security_twin.OPERATION_ID: security_twin.PROVIDER_ID,
    security_twin.CTX_TWIN_OPERATION_ID: security_twin.PROVIDER_ID,
    risk_rank.OPERATION_ID: risk_rank.PROVIDER_ID,
    correlation.OPERATION_ID: correlation.PROVIDER_ID,
    truth_state.OPERATION_ID: truth_state.PROVIDER_ID,
    truth_ledger.OPERATION_ID: truth_ledger.PROVIDER_ID,
    truth_ledger.COMPLIANCE_VIEW_OPERATION_ID: truth_ledger.PROVIDER_ID,
    investigation_engine.OPERATION_ID: investigation_engine.PROVIDER_ID,
    proof_engine.OPERATION_ID: proof_engine.PROVIDER_ID,
    visual_engine.OPERATION_ID: visual_engine.PROVIDER_ID,
    epistemic_engine.OPERATION_ID: epistemic_engine.PROVIDER_ID,
    next_best_test_engine.OPERATION_ID: next_best_test_engine.PROVIDER_ID,
    continuous_intelligence_engine.OPERATION_ID: continuous_intelligence_engine.PROVIDER_ID,
    attack_mapping.OPERATION_ID: attack_mapping.PROVIDER_ID,
    business_logic_security.OPERATION_ID: business_logic_security.PROVIDER_ID,
}


# ---------------------------------------------------------------------------
# Result shape emitted into the session data bag
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CapabilityRunResult:
    """Projection of one capability operation run (kept secret-safe)."""

    operation_id: str
    capability_id: str
    provider_id: str
    engine_key: str
    execution_ref: str
    execution_attempt_id: str
    mode: str
    terminal_state: str
    completion_extent: str
    provider_started: bool
    provider_interacted_with_target: bool
    record_count: int
    record_refs: tuple[str, ...]
    event_count: int
    engine_status: str
    status_message: Optional[str] = None
    finding_count: int = 0
    clean: bool = False
    report_shape: Optional[str] = None
    provider_version: Optional[str] = None
    finished_event_payload: dict[str, Any] = field(default_factory=dict)
    # P17-05 (12.3): the truth-ledger run's compliance view, projected into
    # the session data bag. ``None`` for every operation that produces no view,
    # which is why ``session_data_entry`` omits the key rather than writing
    # ``None``: the other 21 entries keep the exact shape they had.
    compliance_view: Optional[dict[str, Any]] = None

    def session_data_entry(self) -> dict[str, Any]:
        entry = {
            "mode": self.mode,
            "operation_id": self.operation_id,
            "capability_id": self.capability_id,
            "provider_id": self.provider_id,
            "engine_key": self.engine_key,
            "terminal_state": self.terminal_state,
            "completion_extent": self.completion_extent,
            "provider_started": self.provider_started,
            "provider_interacted_with_target": self.provider_interacted_with_target,
            "record_count": self.record_count,
            "record_refs": list(self.record_refs),
            "event_count": self.event_count,
            "engine_status": self.engine_status,
            "status_message": self.status_message,
            "finding_count": self.finding_count,
            "clean": self.clean,
            "report_shape": self.report_shape,
            "provider_version": self.provider_version,
            "finished_event_payload": self.finished_event_payload,
        }
        # P17-05 ��12.3: present only when this operation produced a view, so the
        # other 21 operations' entries keep the exact shape they had before.
        if self.compliance_view is not None:
            entry["compliance_view"] = self.compliance_view
        return entry


def _compliance_view_entry(outcome: Any) -> Optional[dict[str, Any]]:
    """Project an outcome's compliance view into the session data bag (P17-05).

    Returns ``None`` for every operation that produced no view, so the caller
    cannot write an empty shell of one: either the run carries the truth-ledger
    view it computed or it carries no ``compliance_view`` key at all.

    The payload is deliberately small - ``kind``, ``is_attestation``,
    ``frameworks``, ``row_count``, ``gap_control_ids`` and one entry per row of
    ``{framework, control_id, status, tested_label}``. Record ids already travel
    in ``record_refs``, and no key here may match the export's ranking-fragment
    set, because this payload is a compliance surface too (��12.3).
    """
    view = getattr(outcome, "compliance_view_result", None)
    if view is None:
        return None
    return {
        "kind": view.kind,
        "is_attestation": view.is_attestation,
        "frameworks": list(view.frameworks),
        "row_count": len(view.rows),
        "gap_control_ids": list(view.gaps),
        "rows": [
            {
                "framework": row.framework,
                "control_id": row.control_id,
                "status": row.status,
                "tested_label": row.tested_label,
            }
            for row in view.rows
        ],
    }


def _engine_status_for(terminal_state: str) -> str:
    if terminal_state == "COMPLETED":
        return STATUS_COMPLETED
    if terminal_state == "UNAVAILABLE":
        return STATUS_UNAVAILABLE
    if terminal_state == "DENIED":
        return STATUS_DENIED
    return STATUS_FAILED


#: Session data-bag keys this conduit owns. The attempt key is both written and
#: read back (for the ordinal floor), so it is defined once here rather than
#: spelled in two places that could drift apart.
CAPABILITY_RUNS_KEY = "capability_runs"
CAPABILITY_ATTEMPTS_KEY = "capability_attempts"

#: Attempt ordinals per ``execution_ref``, monotonically increasing as the frozen
#: execution model §3.2 requires ("attempt ordinal | monotonically increasing per
#: execution_ref"). Capability runs are issued from session worker threads, so the
#: counter is guarded.
_ATTEMPT_ORDINALS: dict[str, int] = {}
_ATTEMPT_ORDINALS_LOCK = threading.Lock()


def _durable_attempt_ordinal_floor(execution_ref: str) -> int:
    """Highest attempt ordinal already recorded for this execution, or 0.

    Recovered from the session's own attempt bag, which is durable: ``persist()``
    writes it and ``Registry._load()`` restores it, while ``_ATTEMPT_ORDINALS``
    dies with the process. Without this floor a retry after a restart is numbered
    1, and ``max(attempt_ordinal)`` selection then prefers an older attempt -
    silently reporting a stale outcome as the current one.
    """
    floor = 0
    for entry in ui.session_data(CAPABILITY_ATTEMPTS_KEY).values():
        if not isinstance(entry, dict):
            continue
        if entry.get("execution_ref") != execution_ref:
            continue
        ordinal = entry.get("attempt_ordinal")
        if isinstance(ordinal, int) and not isinstance(ordinal, bool):
            floor = max(floor, ordinal)
    return floor


def _next_attempt_ordinal(execution_ref: str) -> int:
    """Allocate the next attempt ordinal for ``execution_ref``.

    The contract requires ordinals to increase monotonically per ``execution_ref``.
    The in-memory counter cannot honour that across a restart, so the durable
    session bag supplies the floor and the counter remains a fast path.
    """
    floor = _durable_attempt_ordinal_floor(execution_ref)
    with _ATTEMPT_ORDINALS_LOCK:
        nxt = max(_ATTEMPT_ORDINALS.get(execution_ref, 0), floor) + 1
        _ATTEMPT_ORDINALS[execution_ref] = nxt
        return nxt


def _normalize_target_identity(target: str) -> str:
    """Normalized target identity for the execution discrimination domain.

    Deliberately conservative: lowercase, surrounding whitespace removed, one
    trailing slash dropped. It must not be lossy enough to merge two genuinely
    different targets, and must not carry query secrets into the identity.
    """
    normalized = (target or "").strip().lower()
    return normalized[:-1] if normalized.endswith("/") else normalized


def _execution_ref_for(
    *,
    capability_id: str,
    operation_id: str,
    target: str,
    in_scope_roots: Optional[Sequence[str]],
    principal: str,
    session_ref: str,
) -> str:
    """Derive ``execution_ref`` from the frozen execution model's domain.

    ``docs/specs/capability_execution_model_v1.md`` §3.1 (GATE 02A FROZEN) defines
    an Execution as the immutable logical requested security operation, discriminated
    by exactly six fields, with two properties that pull against each other:

    * changed capability / operation / target / inputs / principal / session
      -> NEW ``execution_ref``; and
    * retry with the same semantic request -> SAME ``execution_ref`` -> NEW attempt.

    A random per-call ref would satisfy the first and destroy the second, so replay
    and anything bound to the identity would break. A session-scoped ref (the
    previous behaviour, ``exec:{sid}``) satisfies the second while violating the
    first: it merged every distinct execution in a session into one identity.
    Content derivation satisfies both.

    Authorization is deliberately excluded. The same section forbids putting
    mutable authorization/scope snapshots in the execution identity because they
    are resolved per attempt. ``in_scope_roots`` is the caller's *requested* scope
    and is part of the request; ``authorized_roots`` is a server-resolved
    authorization binding and is therefore not an input here at all.
    """
    basis = json.dumps(
        {
            "capability_id": capability_id,
            "in_scope_roots": sorted(_normalize_target_identity(r)
                                     for r in (in_scope_roots or ())),
            "operation_id": operation_id,
            "principal": principal or "anonymous",
            "session_ref": session_ref,
            "target": _normalize_target_identity(target),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    digest = hashlib.sha256(basis.encode("utf-8")).hexdigest()
    return f"fabric-execution:{digest}"


def _fabric_refs(
    *,
    capability_id: str,
    operation_id: str,
    target: str,
    in_scope_roots: Optional[Sequence[str]],
    principal: str,
) -> tuple[str, str, str, int]:
    """Server-assigned execution identity plus this traversal's attempt identity.

    Returns ``(session_ref, execution_ref, execution_attempt_id, attempt_ordinal)``.

    Attempt identity is delegated to the frozen ``types.new_attempt_id`` primitive,
    which already implements the §3.2 basis (execution_ref + ordinal + server nonce
    + creator identity + creation time) rather than inventing a second scheme here.
    """
    sid = get_session_id() or ""
    session_ref = f"session:{sid}" if sid else "session:anon"
    execution_ref = _execution_ref_for(
        capability_id=capability_id,
        operation_id=operation_id,
        target=target,
        in_scope_roots=in_scope_roots,
        principal=principal,
        session_ref=session_ref,
    )
    attempt_ordinal = _next_attempt_ordinal(execution_ref)
    execution_attempt_id = new_attempt_id(
        execution_ref=execution_ref,
        attempt_ordinal=attempt_ordinal,
        server_nonce=uuid4().hex[:8],
        creator_identity=principal or "anonymous",
        created_at_utc=datetime.now(timezone.utc),
    )
    return session_ref, execution_ref, execution_attempt_id, attempt_ordinal


def _session_store_path(session_ref: str) -> Path:
    """Filesystem path of the session's durable fabric record store (P3-09).

    The store lives under the sessions data dir in a dedicated ``fabric``
    subdirectory so it is relocated by the same ``AEGIS_DATA_DIR`` override
    (storage contract SR-2) and isolated from the ``{sid}.json`` session bag.
    """
    root = settings.PATHS["sessions"] / "fabric"
    root.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", session_ref)
    return root / f"{safe}.json"


def _memory_store_path(org_boundary: str,
                       principal: Optional[str] = None) -> Path:
    """Filesystem path of the org's durable organization-memory store (P12-02,
    P12-06).

    One persistent memory store PER (org boundary, owner) (DT-008): anonymous
    memory keeps the legacy ``session:orgmem:<org>`` path; a keyed identity
    gets the OWNER-SCOPED ``session:orgmem:<org>:<owner>`` path. The path
    depends ONLY on (org, owner), so every session of the same owner within the
    same org shares the store across runs AND restarts — the canonical identity
    chain + change ledger survive fresh-process recovery — while a different
    owner (or organization) can NEVER share, mix, or read another twin (the
    file itself is separated by the scoped session ref; a shared asset NAME
    never grants cross-org access because the canonical key is org-bound).
    """
    root = settings.PATHS["sessions"] / "fabric"
    root.mkdir(parents=True, exist_ok=True)
    safe = re.sub(
        r"[^A-Za-z0-9._-]", "_",
        asset_memory.memory_session_ref(org_boundary, principal),
    )
    return root / f"{safe}.json"


def _load_session_findings(session_ref: str) -> tuple[dict[str, Any], ...]:
    """Load the session's source findings from its durable record store.

    Returns the records that are rankable source findings (TARGET_OBSERVATION
    under a truth-eligible mode, excluding ranking-derived artifacts) converted
    to the finding-dict shape :func:`risk_rank.rank_findings` consumes. This is
    the app-path bridge the conduit previously stubbed with empty findings.
    """
    store_path = _session_store_path(session_ref)
    if not store_path.exists():
        return ()
    store = RecordStore(session_ref=session_ref, store_path=store_path)
    return tuple(
        record_to_finding_dict(record)
        for record in store.records()
        if source_finding(record)
    )


def _load_session_source_records(
    session_ref: str,
) -> "tuple[records.ObservationRecord, ...]":
    """Load the session's source observations (not finding dicts).

    Correlation consumes strongly-typed ``ObservationRecord`` instances so it
    can build deterministic canonical identities without re-parsing.  Only
    finding-source records are returned; the correlation engine itself also
    excludes its own derived output from re-correlation.
    """
    store_path = _session_store_path(session_ref)
    if not store_path.exists():
        return ()
    store = RecordStore(session_ref=session_ref, store_path=store_path)
    return tuple(
        record for record in store.records()
        if source_finding(record)
    )


def _session_sid(session_ref: str) -> Optional[str]:
    """The bare session id inside a ``session:{sid}`` ref (None for anon)."""
    prefix = "session:"
    if session_ref.startswith(prefix):
        sid = session_ref[len(prefix):]
        return sid or None
    return session_ref if session_ref else None


def _load_session_investigation(
    session_ref: str,
) -> "tuple[dict[str, Any], ...]":
    """Load the session's investigation records (CR3 intel index, additive).

    The canonical investigation state lives in the session bag
    (``{sid}.json`` → ``data.investigations.records``, ``aegis.intel.investigation``).
    This engine CLASSIFIES it and creates no parallel investigation store; a
    session without records yields an empty tuple (never fabricated).

    SESSION BINDING (P14-04 AC-34): a record is evidence ONLY for the session
    that owns it. The CR3 record schema stamps ``session_id`` (OR-2A §3), so a
    record whose ``session_id`` disagrees with this session's sid is FOREIGN
    and is excluded. Downstream adjudication (``completed_positive_tests``) is a
    pure shape-matcher, so origin -- not shape -- is what makes a record
    evidence; without this filter a cross-session (or stale/migrated) positive
    result could ground a demonstration in the wrong session.
    """
    sid = _session_sid(session_ref)
    if not sid:
        return ()
    path = settings.PATHS["sessions"] / f"{sid}.json"
    if not path.exists():
        return ()
    try:
        bag = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return ()
    store = ((bag.get("data") or {}).get("investigations") or {}).get("records")
    if not isinstance(store, dict):
        return ()
    records: list[dict[str, Any]] = []
    own_prefix = f"inv:{sid}:"
    for record_id, record in store.items():
        if not isinstance(record, dict):
            continue
        # A record id stamped with ANOTHER session is foreign by construction.
        # This only rejects ids that clearly belong elsewhere; an unfamiliar key
        # scheme is not treated as foreign (the record's own ``session_id``
        # below is the authoritative stamp).
        if isinstance(record_id, str) and record_id.startswith("inv:"):
            if not record_id.startswith(own_prefix):
                continue
        record_sid = record.get("session_id")
        if isinstance(record_sid, str) and record_sid and record_sid != sid:
            continue
        records.append(record)
    return tuple(records)


def _load_session_evidence_bindings(
    session_ref: str,
) -> "dict[str, Any]":
    """Load the session's business-logic EVIDENCE BINDINGS (P14-04).

    A binding declares WHICH completed test concerns WHICH declared weakness.
    It is provenance, never evidence: a binding can only point at a test id that
    resolves in the session's own (session-bound) investigation index, so a
    fabricated binding cannot promote anything on its own.

    Bindings live INSIDE the authorized CR3 index
    (``data.investigations.business_logic_bindings``) rather than in the declared
    ``data.business_logic`` context, so records AND bindings both resolve from
    the authorized session store. A binding supplied in the declared context is
    ignored.
    """
    sid = _session_sid(session_ref)
    if not sid:
        return {}
    path = settings.PATHS["sessions"] / f"{sid}.json"
    if not path.exists():
        return {}
    try:
        bag = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return {}
    index = (bag.get("data") or {}).get("investigations")
    if not isinstance(index, dict):
        return {}
    bindings = index.get("business_logic_bindings")
    if not isinstance(bindings, dict):
        return {}
    return bindings


def _load_session_plan(session_ref: str) -> Optional[dict[str, Any]]:
    """Load the session's CR4 plan consent state (``data.plan``), if any.

    Only the plan's ``steps`` are consumed by the boundary adjudication; the
    plan record itself never establishes execution authority.
    """
    sid = _session_sid(session_ref)
    if not sid:
        return None
    path = settings.PATHS["sessions"] / f"{sid}.json"
    if not path.exists():
        return None
    try:
        bag = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return None
    plan = (bag.get("data") or {}).get("plan")
    return plan if isinstance(plan, dict) else None


def _load_session_authorization(
    session_ref: str,
) -> "dict[str, Any]":
    """Load the session's server-resolved authorization state, if any.

    ``data.authorization`` carries the EXISTING authorization mechanism inputs
    consumed by the P6-02 effective authorization adjudication: the frozen
    FX-015 authorization snapshot, the FX-016 operator-consent snapshot, the
    authenticated principal, the current-scope result, the current operation
    policy version, and the revoked ref set. A session without this state
    yields ``{}`` — the adjudication then FAILS CLOSED (approved consent alone
    is not effective authorization).
    """
    sid = _session_sid(session_ref)
    if not sid:
        return {}
    path = settings.PATHS["sessions"] / f"{sid}.json"
    if not path.exists():
        return {}
    try:
        bag = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return {}
    auth = (bag.get("data") or {}).get("authorization")
    return auth if isinstance(auth, dict) else {}


def _load_session_proof_context(
    session_ref: str,
) -> "Optional[types.SimpleNamespace]":
    """Load the session's OR-2B1 proof ledger context as an in-session view.

    Reconstructs a session-like object bound to the ORIGINATING sid that
    exposes the exact keys the intel proof ledger resolves through
    (``proof`` index, ``investigations`` index, ``evidence`` matrix), so
    projection stays bound to the originating session and keeps the existing
    evidence-visibility checks (``_proof_grounding_ok`` / ``effective_visibility``
    / ``client_view``). A session without these surfaces yields ``None`` — the
    engine then FAILS CLOSED (no proof records, no fabricated projections).
    """
    sid = _session_sid(session_ref)
    if not sid:
        return None
    path = settings.PATHS["sessions"] / f"{sid}.json"
    if not path.exists():
        return None
    try:
        bag = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return None
    data = bag.get("data") or {}
    if not isinstance(data, dict):
        return None
    proof_store = data.get("proof")
    investigations = data.get("investigations")
    evidence_matrix = data.get("evidence")
    if not isinstance(proof_store, dict) or not isinstance(investigations, dict):
        return None
    ctx_data = {
        _intel_proof.INDEX_KEY: proof_store,
        "investigations": investigations,
    }
    if isinstance(evidence_matrix, dict):
        ctx_data["evidence"] = evidence_matrix
    return types.SimpleNamespace(sid=sid, data=ctx_data)


def _load_session_visual_context(
    session_ref: str,
) -> "Optional[types.SimpleNamespace]":
    """Load the session's OR-2B2 visual ledger context as an in-session view.

    Reconstructs a session-like object bound to the ORIGINATING sid that
    exposes the exact keys the intel visual ledger resolves through
    (``visuals`` index, ``investigations`` index, ``evidence`` matrix), so
    projection stays bound to the originating session and keeps the existing
    provenance-closure + visibility + disclosure checks (``visual_grounding_ok``
    / ``effective_visibility`` / ``client_view`` / ``client_image_bytes``). A
    session without these surfaces yields ``None`` — the engine then FAILS
    CLOSED (no visual records, no fabricated projections).
    """
    sid = _session_sid(session_ref)
    if not sid:
        return None
    path = settings.PATHS["sessions"] / f"{sid}.json"
    if not path.exists():
        return None
    try:
        bag = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return None
    data = bag.get("data") or {}
    if not isinstance(data, dict):
        return None
    visuals = data.get("visuals")
    investigations = data.get("investigations")
    evidence_matrix = data.get("evidence")
    if not isinstance(visuals, dict) or not isinstance(investigations, dict):
        return None
    ctx_data = {
        _intel_visual.INDEX_KEY: visuals,
        "investigations": investigations,
    }
    if isinstance(evidence_matrix, dict):
        ctx_data["evidence"] = evidence_matrix
    return types.SimpleNamespace(sid=sid, data=ctx_data)


def _load_session_epistemic_context(
    session_ref: str,
) -> "Optional[types.SimpleNamespace]":
    """Load the session's epistemic attack-graph context as an in-session view.

    Reconstructs a session-like object bound to the ORIGINATING sid that exposes
    the keys the deterministic attack graph + the intel casefile EXPLOITABILITY
    closure resolve through: ``findings`` list, ``attack`` artifact, ``evidence``
    matrix, plus the ``investigations``/``proof``/``visuals`` indexes when the
    session has them (so an EXPLOITABLE claim can only ever come from the intel
    closure). The graph shape stays the CR3 projection's own; this engine only
    classifies it. A session without a usable data bag yields ``None`` — the
    engine then FAILS CLOSED (no projection, no fabricated classification).
    """
    sid = _session_sid(session_ref)
    if not sid:
        return None
    path = settings.PATHS["sessions"] / f"{sid}.json"
    if not path.exists():
        return None
    try:
        bag = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return None
    data = bag.get("data") or {}
    if not isinstance(data, dict):
        return None
    ctx_data: dict[str, Any] = {
        "findings": data.get("findings") or [],
        "attack": data.get("attack") or {},
    }
    if isinstance(data.get("evidence"), dict):
        ctx_data["evidence"] = data["evidence"]
    for key in ("investigations", "proof", "visuals"):
        if isinstance(data.get(key), dict):
            ctx_data[key] = data[key]
    return types.SimpleNamespace(sid=sid, data=ctx_data)


def _load_session_next_best_context(
    session_ref: str,
) -> "Optional[types.SimpleNamespace]":
    """Load the session's next-best-test context as an in-session view.

    Reconstructs a session-like object bound to the ORIGINATING sid that exposes
    the keys the deterministic attack graph resolves through: ``findings`` list,
    ``attack`` artifact and ``evidence`` matrix (the isolated hypothesis-step
    detection, investigation_contract_v1 §4.4). A session without a usable data
    bag yields ``None`` — OP-EXV-NBT then FAILS CLOSED (no projection, no
    fabricated recommendation). This engine NEVER selects an operation — its
    recommendations never escalate into resolution or execution
    (capability_contract_v1 §5 / capability_execution_model_v1 §2).
    """
    sid = _session_sid(session_ref)
    if not sid:
        return None
    path = settings.PATHS["sessions"] / f"{sid}.json"
    if not path.exists():
        return None
    try:
        bag = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return None
    data = bag.get("data") or {}
    if not isinstance(data, dict):
        return None
    ctx_data: dict[str, Any] = {
        "findings": data.get("findings") or [],
        "attack": data.get("attack") or {},
    }
    if isinstance(data.get("evidence"), dict):
        ctx_data["evidence"] = data["evidence"]
    return types.SimpleNamespace(sid=sid, data=ctx_data)


def _load_session_continuous_intelligence_context(
    session_ref: str,
) -> "Optional[types.SimpleNamespace]":
    """Load the session's continuous-intelligence context as an in-session view.

    Reconstructs a session-like object bound to the ORIGINATING sid that exposes
    ``products`` (the fingerprinted local observations — the provenance anchor
    external intelligence is matched against) and the DECLARED ``feed_document``
    (the cache-backed NVD/CISA-KEV context built under operator opt-in by
    ``aegis.intel.feeds.feed_context``). The surface is gated: ``AEGIS_FEATURE_CTI``
    off (default, RISK-016) or a session without a usable data bag yields ``None``
    — OP-EXV-CTI then FAILS CLOSED (no hypotheses, no fabricated intelligence, no
    feed fetch: RISK-011 no-auto-fetch). This engine NEVER auto-promotes external
    intelligence into a finding (TRUTH-3, XDOM-011).
    """
    if not settings.FEATURE_CTI:
        return None
    sid = _session_sid(session_ref)
    if not sid:
        return None
    path = settings.PATHS["sessions"] / f"{sid}.json"
    if not path.exists():
        return None
    try:
        bag = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return None
    data = bag.get("data") or {}
    if not isinstance(data, dict):
        return None
    ctx_data: dict[str, Any] = {
        "products": list(data.get("products") or []),
        "feed_document": data.get("feed_document"),
    }
    return types.SimpleNamespace(sid=sid, data=ctx_data)


def _load_session_asset_memory_context(
    session_ref: str,
) -> "Optional[types.SimpleNamespace]":
    """Load the session's organization-memory context as an in-session view.

    Reconstructs a session-like object bound to the ORIGINATING sid that exposes
    the DECLARED memory context: ``org_id`` (the organization/scope boundary that
    anchors every canonical asset identity) and ``observations`` (the DECLARED
    observation documents carrying each asset's tested cells + explicit
    observed-at epochs + source references). The surface fails closed: a session
    without a usable data bag, or without a declared ``asset_memory`` context,
    yields ``None`` — OP-EXV-OSM then fails closed (nothing fabricated, nothing
    persisted; cross-session drift REQUIRES the canonical identity + org boundary
    to refer to the same authorized asset, 09 §2 rule 1 / P0-06).
    """
    sid = _session_sid(session_ref)
    if not sid:
        return None
    path = settings.PATHS["sessions"] / f"{sid}.json"
    if not path.exists():
        return None
    try:
        bag = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return None
    data = bag.get("data") or {}
    if not isinstance(data, dict):
        return None
    memory = data.get("asset_memory")
    if not isinstance(memory, dict):
        return None
    ctx_data: dict[str, Any] = {
        "org_id": memory.get("org_id"),
        "observations": list(memory.get("observations") or []),
    }
    return types.SimpleNamespace(sid=sid, data=ctx_data)


def _load_session_security_twin_context(
    session_ref: str,
) -> "Optional[types.SimpleNamespace]":
    """Load the session's security-digital-twin context as an in-session view.

    Reconstructs a session-like object exposing the DECLARED twin context:
    ``org_id`` (the organization/scope boundary the twin projects over) and
    ``questions`` (the question set the twin should answer over the durable
    org-memory store — each question names the exact change-ledger cells that
    answer it). Fails closed (``None``) when the session has no usable data bag
    or no declared ``security_twin`` context — OP-EXV-TWIN then projects
    nothing. The project pass NEVER reads this bag for facts about the target:
    it reads ONLY the durable org-memory store (P13-01, DT-005/DT-011).
    """
    sid = _session_sid(session_ref)
    if not sid:
        return None
    path = settings.PATHS["sessions"] / f"{sid}.json"
    if not path.exists():
        return None
    try:
        bag = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return None
    data = bag.get("data") or {}
    if not isinstance(data, dict):
        return None
    twin_ctx = data.get("security_twin")
    if not isinstance(twin_ctx, dict):
        return None
    ctx_data: dict[str, Any] = {
        "org_id": twin_ctx.get("org_id"),
        "questions": twin_ctx.get("questions"),
    }
    return types.SimpleNamespace(sid=sid, data=ctx_data)


def _load_session_twin_advisory_context(
    session_ref: str,
) -> "Optional[types.SimpleNamespace]":
    """Load the session's OBS-005 out-of-scope dependency context (P18-03).

    Reconstructs a session-like object exposing the DECLARED advisory context:
    ``org_id`` (the boundary the advisory is scoped to) and
    ``out_of_scope_dependencies`` (the operator's OWN declared out-of-scope
    dependency names, with optional reasons). Fails closed (``None``) when the
    session has no usable data bag or no declared ``security_twin_advisory``
    context — OP-CTX-TWIN-ADVISORY then serves no advisory (nothing fabricated).
    The advisory reads ONLY the durable org-memory store via the client-safe twin
    roll-up; this bag never supplies target facts.
    """
    sid = _session_sid(session_ref)
    if not sid:
        return None
    path = settings.PATHS["sessions"] / f"{sid}.json"
    if not path.exists():
        return None
    try:
        bag = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return None
    data = bag.get("data") or {}
    if not isinstance(data, dict):
        return None
    advisory_ctx = data.get("security_twin_advisory")
    if not isinstance(advisory_ctx, dict):
        return None
    ctx_data: dict[str, Any] = {
        "org_id": advisory_ctx.get("org_id"),
        "out_of_scope_dependencies": list(
            advisory_ctx.get("out_of_scope_dependencies") or []
        ),
    }
    return types.SimpleNamespace(sid=sid, data=ctx_data)


def _load_session_business_logic_context(
    session_ref: str,
) -> "Optional[types.SimpleNamespace]":
    """Load the session's DECLARED business-logic context as an in-session view.

    Reconstructs a session-like object exposing the declared context: the
    business-rule model (``standard_rules`` — per-operation state-changing
    flag + authorization boundary), the ``weakness_classes`` taxonomy, the
    ``weaknesses`` assertions, the declared ``observations`` (completed test
    outcomes per weakness). ``approved_operations`` is DELIBERATELY dropped
    (P14-05): it is no longer a consent source, so the consent prerequisite
    resolves only from the validated plan-step mechanism
    (``_load_session_validated_step_consent``). Fails closed (``None``) when the
    session has no usable data bag or no declared ``business_logic`` context —
    OP-EXV-BUSLOGIC then classifies NOTHING. The classification pass NEVER reads
    this bag for facts about a live target: it reads ONLY the declared model +
    the supplied
    server-resolved authorization state (P14-01, zero egress / zero launch).
    """
    sid = _session_sid(session_ref)
    if not sid:
        return None
    path = settings.PATHS["sessions"] / f"{sid}.json"
    if not path.exists():
        return None
    try:
        bag = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return None
    data = bag.get("data") or {}
    if not isinstance(data, dict):
        return None
    bl_ctx = data.get("business_logic")
    if not isinstance(bl_ctx, dict):
        return None
    ctx_data: dict[str, Any] = {
        "standard_rules": bl_ctx.get("standard_rules"),
        "weakness_classes": bl_ctx.get("weakness_classes"),
        "weaknesses": bl_ctx.get("weaknesses"),
        "observations": bl_ctx.get("observations"),
        # P14-05 AC-40: ``approved_operations`` is NO LONGER a consent source and
        # is deliberately NOT forwarded. It lives in caller-writable
        # ``data.business_logic`` and could satisfy the engine's
        # AUTHORIZATION_VALIDATED_STEP_CONSENT prerequisite by assertion alone.
        # Consent now resolves ONLY from the validated step-scoped mechanism via
        # ``_load_session_validated_step_consent`` below.
        "approved_operations": None,
        # ORIGIN, NOT SHAPE (P14-04 AC-32/AC-33): demonstration evidence is
        # NEVER read from the DECLARED context. A caller-supplied
        # ``investigation_records``/``evidence_bindings`` pair would let any
        # caller hand-craft a test+result pair that merely SHAPE-matches
        # ``completed_positive_tests`` and promote a weakness
        # (investigation_contract_v1 §3.1: evidence exists only at the capture
        # boundary). The engine reads the AUTHORIZED session index instead --
        # see ``_load_session_investigation`` below.
    }
    return types.SimpleNamespace(sid=sid, data=ctx_data)


# P14-06: the plan states in which a step consent can still be in scope. Taken
# from the planning_contract_v1 §6 state table: `proposed`/`approved`/`running`
# are the states a step may be awaiting or carry consent in. `stale` is excluded
# on purpose — §2.3 item 2: "any supersession invalidates all step approvals" —
# and so are the terminal states `completed`/`aborted`/`rejected` and any state
# this build does not recognise, because an unknown status is never evidence that
# the envelope is still current. A fail-CLOSED allowlist, not a deny-list.
_LIVE_PLAN_STATUSES = frozenset({"proposed", "approved", "running"})


def _load_session_snapshot_versions(
    session_ref: str,
) -> "Optional[dict[str, int]]":
    """The session's recorded freshness versions, or ``None`` when absent.

    P14-07. ``aegis.reasoning.freshness`` bumps ``session.data[SNAPSHOT_KEY]`` in
    the SAME durable store as the data it versions, so the authoritative
    "what has this session's ground truth moved to" state is already in the bag
    next to the plan. That is what lets the consent resolver re-derive staleness
    instead of trusting a status the plan module has not rewritten yet.

    ``None`` (no recorded state at all) is NOT treated as "nothing has moved" —
    an absent freshness record is an absent basis for the claim, and is failed
    closed by the caller.
    """
    sid = _session_sid(session_ref)
    if not sid:
        return None
    path = settings.PATHS["sessions"] / f"{sid}.json"
    if not path.exists():
        return None
    try:
        bag = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return None
    recorded = (bag.get("data") or {}).get(freshness.SNAPSHOT_KEY)
    if not isinstance(recorded, Mapping) or not recorded:
        return None
    return recorded


def _plan_envelope_is_current(
    plan: Mapping[str, Any], session_ref: str,
) -> bool:
    """Is this plan's ground-truth envelope still the one the session has?

    P14-07. Two independent facts must hold, and both are re-derived here rather
    than read from a cached conclusion:

    1. The plan must actually carry the envelope the plan module recorded at
       composition. This is required EXPLICITLY because the canonical
       ``is_stale`` is fail-OPEN on a plan with no envelope — it reads an empty
       snapshot, finds nothing superseded, and returns ``False``. "Not stale"
       and "never had an envelope" must not be confused.
    2. The envelope must not be superseded by the session's own recorded
       freshness versions.

    The comparison itself is NOT reimplemented: ``aegis.conversation.plan.is_stale``
    is the canonical rule the plan module itself consults, and it is handed a
    probe carrying only the bag's recorded versions, so a drift between this
    check and the module's own notion of staleness is impossible.
    """
    envelope = plan.get("envelope")
    snapshot = envelope.get("snapshot") if isinstance(envelope, Mapping) else None
    if not isinstance(snapshot, Mapping) or not snapshot:
        return False
    current = _load_session_snapshot_versions(session_ref)
    if current is None:
        return False
    probe = types.SimpleNamespace(data={freshness.SNAPSHOT_KEY: dict(current)})
    return not plan_module.is_stale(plan, probe)


def _live_session_epoch(session_ref: str) -> "Optional[str]":
    """The epoch of the session live in THIS process, or ``None`` if there is none.

    P14-08. `planning_contract_v1` §2.3 item 3 requires that a step approval did
    not survive a restart, and §10 makes restart mean re-consent. A persisted bag
    cannot answer that question: it is restored verbatim, so a bag written by the
    previous process looks exactly like one written by this one. The LIVE session
    can answer it, because each `Session` instance carries an epoch generated at
    construction and a restored session is a new instance.

    ``None`` is therefore a real answer, not a missing lookup: a bag whose session
    is not live in this process has, by definition, not carried its approval into
    this process. The caller fails closed on it.

    Only an import/attribute failure is absorbed here, and it is absorbed as a
    refusal to credit. Anything else would be a genuine defect, and silently
    turning a defect into a consent decision would hide it.
    """
    sid = _session_sid(session_ref)
    if not sid:
        return None
    try:
        from aegis.web.driver import REGISTRY
        live = REGISTRY.get(sid)
    except (ImportError, AttributeError):
        return None
    if live is None:
        return None
    return getattr(live, "epoch", None)


def _consent_scope_is_established(
    step: Mapping[str, Any], session_ref: str,
) -> bool:
    """Are the two §2.3 scope conditions this slice owns actually established?

    P14-08/P14-10. §2.3 item 4 requires the step's definition to be UNCHANGED
    since approval, §2.3 item 3 requires the approval not to have survived a
    restart, and §2.3 item 1 requires the approval to name the exact step AND the
    exact plan version at the moment of approval. All three are re-derived here
    from what the approval captured, and all FAIL CLOSED:

    * **item 1, the literal field.** ``data["plan"].version`` at the moment of
      approval is recorded as ``plan_version`` and compared against the plan's
      version now. This is the contract's own field, satisfied as written - it
      became sound when ``plan_module._update_plan`` was corrected to bump that
      counter only on a definition mutation (P14-10), instead of on every write.
    * **item 4, the definition.** The per-step definition digest is re-computed
      from the step as it is now and compared to the one recorded at approval,
      and the plan-wide definition digest is re-computed from the whole step set
      and compared likewise. These are NOT redundant with the version above: a
      redefinition that arrives in place without going through the plan module
      leaves the counter untouched, and the digests are recomputed from the
      current content so they still catch it. A missing, empty or mismatched
      digest means the scope was never captured, so there is nothing to validate
      against.
    * the recorded session epoch must match the live session's epoch. A restored
      bag, or any bag whose session is not live here, cannot satisfy it.

    Returning ``False`` does not delete the approval or rewrite the plan. It means
    the engine declines to CLAIM current consent, which is a different and much
    smaller act.
    """
    consent = step.get("consent")
    if not isinstance(consent, Mapping):
      return False
    plan = _load_session_plan(session_ref)
    if not isinstance(plan, Mapping):
      return False
    # §2.3 item 1, the literal field. An approval that did not capture the
    # version credits nothing: there is no basis for the claim.
    recorded_version = consent.get("plan_version")
    if not isinstance(recorded_version, int) or isinstance(recorded_version, bool):
      return False
    if recorded_version != plan.get("version"):
      return False
    recorded = consent.get("definition_digest")
    if not isinstance(recorded, str) or not recorded:
      return False
    if recorded != plan_module.step_definition_digest(step):
      return False
    recorded_plan = consent.get("plan_definition_digest")
    if not isinstance(recorded_plan, str) or not recorded_plan:
      return False
    if recorded_plan != plan_module.plan_definition_digest(plan):
      return False
    if not consent.get("session_epoch"):
      return False
    live_epoch = _live_session_epoch(session_ref)
    if live_epoch is None or live_epoch != consent.get("session_epoch"):
      return False
    return True


def _consented_plan_steps(session_ref: str) -> "tuple[dict[str, Any], ...]":
    """Plan steps whose validated step-scoped consent approved execution.

    These are the EXISTING consent entries — counted by the proof engine so a
    distinction is recorded: an approved consent can NEVER become proof of
    execution. Never used to mark anything as executed.
    """
    plan = _load_session_plan(session_ref)
    steps = tuple((plan or {}).get("steps") or ())
    return tuple(
        step for step in steps
        if isinstance(step, dict)
        and ((step.get("consent") or {}).get("decision")) == "approved"
    )


def _load_session_validated_step_consent(
    session_ref: str,
    weaknesses: Sequence[Mapping[str, Any]],
) -> "dict[str, str]":
    """Resolve validated step-scoped consent per business-logic weakness (P14-05).

    Returns ``{weakness_id: consent_source}`` built from the EXISTING validated
    consent mechanism only: ``_load_session_plan`` supplies ``data.plan.steps[]``
    and ``_consented_plan_steps`` supplies the entries whose step-scoped consent
    is ``approved``. Autopilot consent semantics are delegated to the canonical
    ``investigation._step_consent_source`` (planning_contract_v1 §3.2: autopilot
    covers ONLY non-target-changing steps, never target-changing).

    A consented step credits a weakness ONLY when the step EXPLICITLY references
    that weakness (``business_logic_weakness_ref`` on the step or in its
    ``slots``). The step's ``intent`` must also equal the weakness's
    ``referenced_operation`` (defence in depth), but operation-name equality
    ALONE credits nothing: an unrelated step that merely shares the operation is
    not the consent-bearing step for this weakness and must not satisfy its
    prerequisite. With no such explicit reference the result is empty, so no
    consent is credited — fail closed, not guessed.

    CONSENT EXPIRY (P14-06): a step approval is in scope only while its plan's
    envelope is not stale — "any supersession invalidates all step approvals"
    (planning_contract_v1 §2.3 item 2). ``mark_stale`` and ``_supersede`` set
    ``plan["status"] = "stale"`` and abort the steps in place but do NOT clear the
    stored ``step["consent"]``, so a bag persisted before the mark still carries
    a byte-identical approval. This resolver therefore re-reads the plan through
    the EXISTING ``_load_session_plan`` loader and credits NOTHING once the plan
    is stale — and, failing closed, when the plan carries no recognised
    ``status`` at all, since an unknown state is never evidence of currency.
    The approval itself is left untouched: this is a use-time gate on the claim,
    not a rewrite of the plan record.

    SCOPE OF THE APPROVAL (P14-08): §2.3 makes a step approval in scope only when
    ALL FOUR conditions hold. This resolver re-derives each one it can and credits
    nothing when any is unestablished: item 1's exact-``step_id`` half via the
    explicit weakness reference above, item 2 via the plan status and the P14-07
    envelope re-derivation, item 4 (definition unchanged since approval) and item
    3 (the approval did not survive a restart) via
    ``_consent_scope_is_established``, which also enforces item 1's exact
    ``version`` half against the plan as it stands (P14-10).

    SCOPE OF THE APPROVAL (P14-10): all four §2.3 conditions are now re-derived,
    including item 1's literal ``data["plan"].version``. This still remains a
    narrowed claim rather than a certification: the mutation detector it relies on
    covers the definition identity, and the repository's own scanner for
    ``aegis/**`` mutation paths is recorded as PARTIAL coverage, so a redefinition
    arriving entirely outside this module is bounded by the recomputed digests and
    by that disclosure, not by a proof.
    """
    by_id = {
        w.get("weakness_id"): w
        for w in (weaknesses or ())
        if isinstance(w, Mapping) and isinstance(w.get("weakness_id"), str)
    }
    if not by_id:
        return {}
    # P14-06: the plan's own status is the durable, server-resolved marker the
    # plan module writes for "envelope superseded" (§5, §6 state table). A stale
    # or unrecognised plan credits no consent at all.
    plan = _load_session_plan(session_ref)
    if not isinstance(plan, Mapping):
        return {}
    if plan.get("status") not in _LIVE_PLAN_STATUSES:
        return {}
    # P14-07: that status is written only when a plan boundary runs
    # (`decide_step` / `decide_plan` / the runner's `_check_stale`), so between a
    # data change and the next boundary it is still "running" while the plan is
    # stale BY DEFINITION. The claim must not be answered from a conclusion the
    # plan module has not caught up with, so the envelope is re-derived here
    # against the bag's own recorded freshness state: immediately after a
    # relevant data change this credits nothing, with no new write and no
    # dependency on a later event. `mark_stale` still does its own job; this is
    # the claim catching up with it, not replacing it.
    if not _plan_envelope_is_current(plan, session_ref):
        return {}
    resolved: dict[str, str] = {}
    for step in _consented_plan_steps(session_ref):
        # P14-08: §2.3 says a step approval is in scope only when ALL FOUR
        # conditions hold, so a step whose remaining scope conditions cannot be
        # established credits nothing here. Items 2 and 4 (non-stale envelope,
        # definition unchanged), item 3 (did not survive a restart) and item 1
        # (exact step_id AND exact plan version) are re-derived per step. Before
        # P14-10 item 1's exact-version half was genuinely unresolved, which is
        # why this could not be an "all conditions verified" claim; it is now
        # enforced on the contract's own literal field, so the claim below is
        # scoped rather than partial.
        if not _consent_scope_is_established(step, session_ref):
            continue
        slots = step.get("slots")
        slots = slots if isinstance(slots, Mapping) else {}
        ref = step.get("business_logic_weakness_ref")
        if ref is None:
            ref = slots.get("business_logic_weakness_ref")
        if not isinstance(ref, str) or ref not in by_id:
            continue
        if step.get("intent") != by_id[ref].get("referenced_operation"):
            continue
        source = investigation._step_consent_source(step)
        if source is not None:
            resolved[ref] = source
    return resolved


def _parse_authorization_snapshot(raw: Mapping[str, Any]):
    """Parse the session's FX-015 authorization snapshot (existing mechanism)."""
    if not raw:
        return None
    try:
        return resolve.AuthorizationSnapshot(
            snapshot_ref=raw["snapshot_ref"],
            issued_at_utc=datetime.fromisoformat(raw["issued_at_utc"]),
            valid_until_utc=datetime.fromisoformat(raw["valid_until_utc"]),
            principal=raw["principal"],
            scope_ref=raw["scope_ref"],
            policy_version=raw["policy_version"],
        )
    except (KeyError, TypeError, ValueError):
        return None


def _parse_consent_snapshot(raw: Mapping[str, Any]):
    """Parse the session's FX-016 operator-consent snapshot (existing mechanism)."""
    if not raw:
        return None
    try:
        return resolve.OperatorConsentSnapshot(
            consent_ref=raw["consent_ref"],
            execution_ref=raw["execution_ref"],
            operation_id=raw["operation_id"],
            operator=raw["operator"],
            granted_at_utc=datetime.fromisoformat(raw["granted_at_utc"]),
            valid_until_utc=datetime.fromisoformat(raw["valid_until_utc"]),
        )
    except (KeyError, TypeError, ValueError):
        return None


# ---------------------------------------------------------------------------
# Runners (operation -> engine) with the shared record/evidence machinery
# ---------------------------------------------------------------------------


def _run_san_harvest(
    *,
    target: str,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    in_scope_roots: tuple[str, ...],
    port: Optional[int] = None,
    connect_host: Optional[str] = None,
) -> "tuple[san_harvest.SanHarvestOutcome, RecordStore, EvidenceStore]":
    store = RecordStore(
        session_ref=session_ref,
        store_path=_session_store_path(session_ref),
    )
    evidence = EvidenceStore()
    outcome = san_harvest.discover_hosts(
        target,
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        in_scope_roots=in_scope_roots,
        port=port,
        connect_host=connect_host,
        record_store=store,
        evidence_store=evidence,
    )
    return outcome, store, evidence


def _run_sca_secret(
    *,
    target: str,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    authorized_roots: tuple[str, ...],
    exe: Optional[str],
    redact: bool,
) -> "tuple[gitleaks_scan.GitleaksScanOutcome, RecordStore, EvidenceStore]":
    store = RecordStore(
        session_ref=session_ref,
        store_path=_session_store_path(session_ref),
    )
    evidence = EvidenceStore()
    outcome = gitleaks_scan.scan_authorized_source(
        target,
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        authorized_roots=authorized_roots,
        exe=exe,
        redact=redact,
        record_store=store,
        evidence_store=evidence,
    )
    return outcome, store, evidence


def _run_sbom(
    *,
    target: str,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    authorized_roots: tuple[str, ...],
    exe: Optional[str],
) -> "tuple[osv_scanner.OsvScanOutcome, RecordStore, EvidenceStore]":
    store = RecordStore(
        session_ref=session_ref,
        store_path=_session_store_path(session_ref),
    )
    evidence = EvidenceStore()
    outcome = osv_scanner.scan_authorized_source(
        target,
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        authorized_roots=authorized_roots,
        exe=exe,
        record_store=store,
        evidence_store=evidence,
    )
    return outcome, store, evidence


def _run_web_reflection(
    *,
    target: str,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    authorized_roots: tuple[str, ...],
) -> "tuple[web_reflection.ReflectionScanOutcome, RecordStore, EvidenceStore]":
    store = RecordStore(
        session_ref=session_ref,
        store_path=_session_store_path(session_ref),
    )
    evidence = EvidenceStore()
    outcome = web_reflection.detect_reflections(
        target,
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        authorized_roots=authorized_roots,
        record_store=store,
        evidence_store=evidence,
    )
    return outcome, store, evidence


def _run_cert_inventory(
    *,
    target: str,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    in_scope_roots: tuple[str, ...],
    port: Optional[int] = None,
    connect_host: Optional[str] = None,
) -> "tuple[cert_inventory.CertInventoryOutcome, RecordStore, EvidenceStore]":
    store = RecordStore(
        session_ref=session_ref,
        store_path=_session_store_path(session_ref),
    )
    evidence = EvidenceStore()
    outcome = cert_inventory.inventory_certificates(
        target,
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        in_scope_roots=in_scope_roots,
        port=port,
        connect_host=connect_host,
        record_store=store,
        evidence_store=evidence,
    )
    return outcome, store, evidence


def _run_net_dns(
    *,
    target: str,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    in_scope_roots: tuple[str, ...],
    exe: Optional[str] = None,
) -> "tuple[net_dns.NetDnsOutcome, RecordStore, EvidenceStore]":
    store = RecordStore(
        session_ref=session_ref,
        store_path=_session_store_path(session_ref),
    )
    evidence = EvidenceStore()
    outcome = net_dns.read_dns_records(
        target,
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        in_scope_roots=in_scope_roots,
        exe=exe,
        record_store=store,
        evidence_store=evidence,
    )
    return outcome, store, evidence


def _run_scope_ledger(
    *,
    target: str,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    in_scope_roots: tuple[str, ...],
    discovered_items: tuple[scope_ledger.DiscoveredItem, ...] = (),
) -> "tuple[scope_ledger.ScopeLedgerOutcome, RecordStore, EvidenceStore]":
    store = RecordStore(
        session_ref=session_ref,
        store_path=_session_store_path(session_ref),
    )
    evidence = EvidenceStore()
    outcome = scope_ledger.generate_scope_ledger(
        discovered_items=discovered_items,
        in_scope_roots=in_scope_roots,
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_store=store,
        evidence_store=evidence,
    )
    return outcome, store, evidence


def _run_api_surface(
    *,
    target: str,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    in_scope_roots: tuple[str, ...],
    exe: Optional[str] = None,
) -> "tuple[api_surface.ApiSurfaceOutcome, RecordStore, EvidenceStore]":
    store = RecordStore(
        session_ref=session_ref,
        store_path=_session_store_path(session_ref),
    )
    evidence = EvidenceStore()
    outcome = api_surface.crawl_api_surface(
        target,
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        in_scope_roots=in_scope_roots,
        exe=exe,
        record_store=store,
        evidence_store=evidence,
    )
    return outcome, store, evidence


def _run_risk_rank(
    *,
    target: str,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    in_scope_roots: tuple[str, ...],
    findings: tuple[Mapping[str, Any], ...] = (),
    business_context: Mapping[str, Any] = None,
) -> "tuple[risk_rank.RiskRankOutcome, RecordStore, EvidenceStore]":
    # App-path bridge: when no findings are passed explicitly, source them from
    # the session's durable record store (records accumulated by prior engine
    # runs and loaded back on this fresh process boot).
    if not findings:
        findings = _load_session_findings(session_ref)
    store = RecordStore(
        session_ref=session_ref,
        store_path=_session_store_path(session_ref),
    )
    evidence = EvidenceStore()
    outcome = risk_rank.rank_findings(
        findings=findings,
        business_context=business_context,
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_store=store,
        evidence_store=evidence,
    )
    return outcome, store, evidence


def _run_evidence_correlation(
    *,
    target: str,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    in_scope_roots: tuple[str, ...],
) -> "tuple[correlation.EvidenceCorrelationOutcome, RecordStore, EvidenceStore]":
    # App-path bridge: source the session's source observations from its
    # durable record store (records accumulated by prior engine runs and
    # loaded back on this fresh process boot).
    source_records = _load_session_source_records(session_ref)
    store = RecordStore(
        session_ref=session_ref,
        store_path=_session_store_path(session_ref),
    )
    evidence = EvidenceStore()
    outcome = correlation.correlate_findings(
        findings=tuple(source_records),
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_store=store,
    )
    return outcome, store, evidence


def _run_truth_state(
    *,
    target: str,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    in_scope_roots: tuple[str, ...],
) -> "tuple[truth_state.TruthStateOutcome, RecordStore, EvidenceStore]":
    # App-path bridge: source the session's source observations from its
    # durable record store; evaluate their output-boundary claims without
    # rewriting any source record.
    source_records = _load_session_source_records(session_ref)
    store = RecordStore(
        session_ref=session_ref,
        store_path=_session_store_path(session_ref),
    )
    evidence = EvidenceStore()
    outcome = truth_state.run_truth_state(
        records=tuple(source_records),
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_store=store,
    )
    return outcome, store, evidence


def _live_session_for(session_ref: str) -> Optional[Any]:
    """The session live in THIS process under this ref, or ``None`` if there is none.

    P17-05 [12.2]. The compliance projection the truth-ledger run carries has to
    answer "what did THIS engagement put in scope?", and that answer lives in the
    session bag, not in the record store. The bag is read through the live
    ``Session`` the same way ``_live_session_epoch`` already resolves one:
    ``from aegis.web.driver import REGISTRY; REGISTRY.get(sid)``, failing closed
    on an import or attribute failure, on an unknown sid and on a missing
    session.

    ``None`` is a real answer rather than a missing lookup: no live session means
    no engagement scope record to derive from, and the caller reports zero rows.
    Reconstructing a session-like object from ``{sid}.json`` instead would need a
    hand-written ``snapshot`` to satisfy ``engagement_scope_inputs``, which is the
    second implementation of the snapshot contract the HTTP layer serves.
    """
    sid = _session_sid(session_ref)
    if not sid:
        return None
    try:
        from aegis.web.driver import REGISTRY
        return REGISTRY.get(sid)
    except (ImportError, AttributeError):
        return None


def _run_truth_ledger(
    *,
    target: str,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    in_scope_roots: tuple[str, ...],
) -> "tuple[truth_ledger.TruthLedgerOutcome, RecordStore, EvidenceStore]":
    # App-path bridge: source the session's source observations from its
    # durable record store; classify absence/scope/hypothesis/confirm evidence
    # and persist only NEW bounded-negative decision records.
    source_records = _load_session_source_records(session_ref)
    store = RecordStore(
        session_ref=session_ref,
        store_path=_session_store_path(session_ref),
    )
    evidence = EvidenceStore()

    # P17-05 [12.2]: the view's evidence-shaping inputs are DERIVED from this
    # session, never accepted as arguments. ``engagement_scope_inputs`` is the
    # derivation ``/compliance scope`` and ``/compliance export`` already go
    # through, so this run sees one map rather than a second copy of it that
    # would drift; the attempt history comes from the same session through the
    # pair ``compliance_view_for_session`` uses, which is what makes ``TESTED``
    # reachable at all. No live session for this ref means no recorded scope:
    # empty inputs, and 12.2's zero rows rather than whatever controls the
    # stored records happen to name.
    session = _live_session_for(session_ref)
    control_map: Mapping[str, Sequence[str]] = {}
    framework_of_control: Mapping[str, str] = {}
    control_inventory: Mapping[str, Sequence[str]] = {}
    attempt_commits = None
    if session is not None:
        from .compliance_app import (
            _session_attempt_history,
            engagement_scope_inputs,
        )
        inputs = engagement_scope_inputs(session)
        control_map = inputs.control_map
        framework_of_control = inputs.framework_of_control
        control_inventory = inputs.control_inventory
        attempt_commits = truth_ledger.attempt_commits_from_session_history(
            _session_attempt_history(session)
        )

    outcome = truth_ledger.run_truth_ledger(
        records=tuple(source_records),
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_store=store,
        authorized_roots=in_scope_roots,
        control_map=control_map,
        framework_of_control=framework_of_control,
        control_inventory=control_inventory,
        attempt_commits=attempt_commits,
    )
    return outcome, store, evidence


def _run_investigation_engine(
    *,
    target: str,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
) -> "tuple[investigation_engine.InvestigationEngineOutcome, RecordStore, EvidenceStore]":
    # App-path bridge: source the session's CR3 investigation records + CR4 plan
    # consent state + the session's server-resolved authorization state (FX-015/
    # FX-016 + scope + policy); classify hypotheses and planned tests (planning
    # only) and persist only NEW derived discipline decisions. Never launches a
    # provider and never makes a target request; would_execute_here is always
    # False. Without session authorization state the effective authorization
    # adjudication fails closed: approved consent alone is not effective.
    investigation_records = _load_session_investigation(session_ref)
    plan = _load_session_plan(session_ref)
    plan_steps = tuple((plan or {}).get("steps") or ())
    auth = _load_session_authorization(session_ref)
    store = RecordStore(
        session_ref=session_ref,
        store_path=_session_store_path(session_ref),
    )
    evidence = EvidenceStore()
    outcome = investigation_engine.run_investigation_engine(
        investigation_records=investigation_records,
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_store=store,
        plan_steps=plan_steps,
        authorization=_parse_authorization_snapshot(auth.get("authorization_snapshot")),
        consent_snapshot=_parse_consent_snapshot(auth.get("consent_snapshot")),
        current_operator=auth.get("principal"),
        in_scope=bool(auth.get("in_scope", False)),
        current_policy_version=auth.get("policy_version"),
        revoked_snapshot_refs=tuple(auth.get("revoked_snapshot_refs") or ()),
    )
    return outcome, store, evidence


def _run_business_logic_security_engine(
    *,
    target: str,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
) -> "tuple[business_logic_security.BusinessLogicEngineOutcome, RecordStore, EvidenceStore]":
    # App-path bridge: source the session's DECLARED business-logic context
    # (standard_rules + weakness taxonomy + weakness assertions + observations)
    # + the session's server-resolved authorization state
    # (FX-015/FX-016 + scope + policy); classify every weakness (suspected vs
    # demonstrated, planning only) and persist only NEW derived
    # EXV-BUSINESS-LOGIC-1.0 classification records. Never launches a provider
    # and never makes a target request; would_execute_here is always False.
    # Without session authorization state the effective authorization
    # adjudication fails closed: approved consent alone is not effective.
    session_view = _load_session_business_logic_context(session_ref)
    auth = _load_session_authorization(session_ref)
    store = RecordStore(
        session_ref=session_ref,
        store_path=_session_store_path(session_ref),
    )
    evidence = EvidenceStore()
    if session_view is None:
        outcome = business_logic_security.run_business_logic_security_engine(
            context=None,
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            record_store=store,
        )
        return outcome, store, evidence
    outcome = business_logic_security.run_business_logic_security_engine(
        context=session_view.data,
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_store=store,
        # P14-04: demonstration evidence comes from the AUTHORIZED session
        # index only (session-bound; foreign-session records already excluded
        # by the loader), NEVER from the declared context. The declared
        # context may still supply the test->weakness BINDING, which is
        # provenance and cannot forge evidence on its own.
        investigation_records=_load_session_investigation(session_ref),
        evidence_bindings=_load_session_evidence_bindings(session_ref),
        evidence_source=(
            business_logic_security.EVIDENCE_SOURCE_AUTHORIZED_SESSION_STORE
        ),
        evidence_source_session=session_view.sid,
        # P14-05 AC-40/AC-41/AC-43: consent is resolved from the VALIDATED
        # step-scoped mechanism in ``data.plan.steps[]`` and bound to the exact
        # step referencing each weakness. The declared
        # ``data.business_logic.approved_operations`` list is not a consent
        # source, so a caller cannot satisfy AUTHORIZATION_VALIDATED_STEP_CONSENT
        # by writing JSON.
        validated_step_consent=_load_session_validated_step_consent(
            session_ref,
            ((session_view.data or {}).get("weaknesses") or ()),
        ),
        authorization=_parse_authorization_snapshot(auth.get("authorization_snapshot")),
        consent_snapshot=_parse_consent_snapshot(auth.get("consent_snapshot")),
        current_operator=auth.get("principal"),
        in_scope=bool(auth.get("in_scope", False)),
        current_policy_version=auth.get("policy_version"),
        revoked_snapshot_refs=tuple(auth.get("revoked_snapshot_refs") or ()),
    )
    return outcome, store, evidence


def _run_proof_engine(
    *,
    target: str,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
) -> "tuple[proof_engine.ProofEngineOutcome, RecordStore, EvidenceStore]":
    # App-path bridge: source the session's OR-2B1 proof ledger context (bound
    # to the originating sid, preserving the existing evidence-visibility
    # checks) + the validated consent plan steps; classify every proof record
    # (executed-truth + provenance closure + effective visibility) and persist
    # ONLY new derived EXV-PROOF-LEDGER-1.0 adjudication records. Never launches
    # a provider and never makes a target request; approved consent can NEVER
    # become proof of execution.
    session_view = _load_session_proof_context(session_ref)
    store = RecordStore(
        session_ref=session_ref,
        store_path=_session_store_path(session_ref),
    )
    evidence = EvidenceStore()
    outcome = proof_engine.run_proof_engine(
        session=session_view,
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_store=store,
        approved_plan_steps=_consented_plan_steps(session_ref),
    )
    return outcome, store, evidence


def _run_visual_engine(
    *,
    target: str,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
) -> "tuple[visual_engine.VisualEngineOutcome, RecordStore, EvidenceStore]":
    # App-path bridge: source the session's OR-2B2 visual ledger context (bound
    # to the originating sid, preserving the existing provenance-closure +
    # visibility + disclosure checks); adjudicate every visual record
    # (capture-truth + materiality + provenance closure + artifact integrity +
    # effective visibility + disclosure) and persist ONLY new derived
    # EXV-VISUAL-EVIDENCE-1.0 adjudication records. Never launches a browser,
    # never captures, and never makes a target request.
    session_view = _load_session_visual_context(session_ref)
    store = RecordStore(
        session_ref=session_ref,
        store_path=_session_store_path(session_ref),
    )
    evidence = EvidenceStore()
    outcome = visual_engine.run_visual_engine(
        session=session_view,
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_store=store,
    )
    return outcome, store, evidence


def _run_epistemic_engine(
    *,
    target: str,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
) -> "tuple[epistemic_engine.EpistemicGraphOutcome, RecordStore, EvidenceStore]":
    # App-path bridge: source the session's attack graph context (bound to the
    # originating sid, exposing findings + attack + evidence + the intel closure
    # indexes); REBUILD the CR3 deterministic attack graph (same source of
    # record) and adjudicate every node/edge's epistemic status (observed /
    # derived / hypothesis, provenance preserved) with per-finding exploitation
    # claims from the intel casefile EXPLOITABILITY closure ONLY; persist ONLY
    # new derived EXV-EPISTEMIC-GRAPH-1.0 adjudication records. Never launches a
    # provider, never probes a target, never scans, never executes. A possible
    # attack path is NEVER treated as proven exploitation.
    session_view = _load_session_epistemic_context(session_ref)
    store = RecordStore(
        session_ref=session_ref,
        store_path=_session_store_path(session_ref),
    )
    evidence = EvidenceStore()
    outcome = epistemic_engine.run_epistemic_engine(
        session=session_view,
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_store=store,
        entry=target,
    )
    return outcome, store, evidence


def _run_next_best_test_engine(
    *,
    target: str,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
) -> "tuple[next_best_test_engine.NextBestTestOutcome, RecordStore, EvidenceStore]":
    # App-path bridge: source the session's attack graph context (bound to the
    # originating sid, exposing findings + attack + evidence); REBUILD the CR3
    # deterministic attack graph (same source of record) and recommend the next
    # test for each isolated hypothesis step (zero evidence match,
    # investigation_contract_v1 §4.4) as hypothesis-tier recommendations ranked
    # by attack-path order; persist ONLY new derived EXV-NEXT-BEST-TEST-1.0
    # recommendation records. Never launches a provider, never probes a target,
    # never scans, never executes, and NEVER selects an operation/action profile
    # (capability_contract_v1 §5 / capability_execution_model_v1 §2: the Fabric
    # is NOT Next-Best-Test).
    session_view = _load_session_next_best_context(session_ref)
    store = RecordStore(
        session_ref=session_ref,
        store_path=_session_store_path(session_ref),
    )
    evidence = EvidenceStore()
    outcome = next_best_test_engine.run_next_best_test_engine(
        session=session_view,
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_store=store,
        entry=target,
    )
    return outcome, store, evidence


class _IntelProducerSession:
    """P11-02 app-path bridge: a live-session-backed producer view.

    Exposes the disk-backed CTI context view's ``data`` (products + declared
    ``feed_document`` — exactly what the engine reads) while delegating the event-log
    surface (``_append`` / ``cond`` / ``events`` / ``sid``) to the LIVE web ``Session``
    registered for the current sid. That is the wiring that closes the application-path
    gap: the normal ``run_capability`` conduit now routes the intel producer onto the
    session event log the event bus projects and the SSE transport streams to the actual
    client — instead of failing closed on a ``SimpleNamespace`` view. Never mutates the
    live session's data bag.
    """

    def __init__(self, view, live):
        self._view = view
        self._live = live
        self.sid = live.sid
        self.data = (view.data if view is not None and getattr(view, "data", None) else {})

    @property
    def cond(self):
        return self._live.cond

    @property
    def events(self):
        return self._live.events

    def _append(self, event):
        self._live._append(event)


def _resolve_intel_producer_session(session_view, session_ref):
    """Promote the CTI context view to the LIVE web Session when one is attached.

    ``emit_intel_feed_events`` appends the intel kinds via ``session._append`` (the
    existing session event hook driving bus + SSE transport -> client). The app-path
    conduit's disk-backed ``SimpleNamespace`` context view cannot stream — unit/demo
    contexts must fail closed (nothing faked). Under the real web driver the live
    ``Session`` for the current sid lives in ``aegis.web.driver.REGISTRY``; when present,
    the conduit returns a thin adapter so the producer's events land in the session event
    log the SSE transport streams. Import is lazy (module import cycle); any failure
    resolves back to the bare view (fail-closed).
    """
    sid = _session_sid(session_ref)
    if not sid:
        return session_view
    try:
        from aegis.web.driver import REGISTRY
    except Exception:
        return session_view
    live = REGISTRY.get(sid)
    if live is None or not hasattr(live, "_append"):
        return session_view
    return _IntelProducerSession(session_view, live)


def _run_continuous_intelligence_engine(
    *,
    target: str,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
) -> "tuple[continuous_intelligence_engine.ContinuousIntelligenceOutcome, RecordStore, EvidenceStore]":
    # App-path bridge: source the session's continuous-intelligence context
    # (bound to the originating sid, exposing the fingerprinted products and the
    # DECLARED cache-backed NVD/CISA-KEV feed document, gated by FEATURE_CTI) and
    # render each (product, feed CVE) association as a durable CTI-namespace
    # relevance hypothesis carrying provenance + freshness + trust; persist ONLY
    # new derived EXV-CONTINUOUS-INTELLIGENCE-1.0 records. Zero egress: the
    # engine reads only the injected feed document and never fetches feed
    # endpoints (RISK-011 no-auto-fetch). External intelligence NEVER auto-promotes
    # into a locally confirmed finding (TRUTH-3, XDOM-011): no provider launch,
    # no probe, no scan, no execution, no operation/action-profile selection.
    session_view = _load_session_continuous_intelligence_context(session_ref)
    feed_document = (
        (session_view.data or {}).get("feed_document")
        if session_view is not None else None
    )
    # P11-02 (integration follow-up): route the intel producer onto the LIVE web Session
    # (REGISTRY[sid]) when one is attached, so the normal conduit streams the intel kinds
    # over bus -> SSE transport -> client instead of fail-closing on the SimpleNamespace
    # view. The adapter keeps the engine's data reads on the disk-backed context view.
    producer_session = _resolve_intel_producer_session(session_view, session_ref)
    store = RecordStore(
        session_ref=session_ref,
        store_path=_session_store_path(session_ref),
    )
    evidence = EvidenceStore()
    outcome = continuous_intelligence_engine.run_continuous_intelligence_engine(
        session=producer_session,
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_store=store,
        feed_document=feed_document,
        entry=target,
    )
    return outcome, store, evidence


def _run_asset_memory_engine(
    *,
    target: str,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    principal: Optional[str] = None,
) -> "tuple[asset_memory.AssetMemoryOutcome, RecordStore, EvidenceStore]":
    # App-path bridge: source the session's DECLARED organization-memory context
    # (org boundary + observations, fail-closed when absent) and persist ONLY new
    # durable EXV-ASSET-IDENTITY-1.0 / EXV-CHANGE-LEDGER-1.0 / EXV-FINDING-LINEAGE-1.0
    # memory projections in the PERSISTENT per-(org, owner) memory store (path depends
    # only on org boundary + principal -> cross-session drift chains + fresh-process
    # restart recovery; every run reopens the same durable store for that owner).
    # Zero egress: the engine reads only the injected DECLARED observations + the
    # org memory store; no provider launch, no probe, no scan, no execution, no
    # target request. Drift never crosses a canonical asset identity or org boundary
    # (09 §2 rule 1 / P0-06); REMOVED requires an explicit TESTED absence — missing/
    # untested data is never evidence of remediation. The T2 cross-session
    # correlation join pass (P12-01) reads ONLY this org's durable memory store —
    # org/scope access is enforced BEFORE joining, so a cross-org/cross-tenant
    # observation can never contribute a join; each derived EXV-T2-JOIN-1.0 record
    # preserves BOTH source session ids + observation refs + explicit observed-at
    # epochs, states how they were joined, inherits the WEAKEST source authority
    # (never observed), and ships a freshness envelope (expired -> stale, never
    # current). The finding-lineage pass (P12-04, DT-004) walks the SAME org store
    # and emits one EXV-FINDING-LINEAGE-1.0 record per (canonical asset, condition)
    # per TESTED round in the tested scope — untested coverage-gap rounds emit
    # NOTHING (never resolution); each record references the proving session/
    # observation refs + durable observation id, chains through time, and carries
    # the running WEAKEST authority (a recurrence never inflates confidence; never
    # observed, never a finding). P12-06 (DT-008/DT-009/DT-010): the store is
    # OWNER-SCOPED (anonymous -> legacy shared-org ref; keyed identity ->
    # session:orgmem:<org>:<owner>, and the engine FAILS CLOSED unless handed that
    # owner's store); observations are REDACTED before derivation (no raw
    # credentials in twin records or projections); retention via the engine's
    # retention_policy is honored by the caller when configured.
    session_view = _load_session_asset_memory_context(session_ref)
    org_id = (
        (session_view.data or {}).get("org_id")
        if session_view is not None else None
    )
    observations = (
        (session_view.data or {}).get("observations")
        if session_view is not None else None
    )
    boundary = org_id if org_id is not None else "default"
    store = RecordStore(
        session_ref=asset_memory.memory_session_ref(boundary, principal),
        store_path=_memory_store_path(boundary, principal),
    )
    evidence = EvidenceStore()
    outcome = asset_memory.run_asset_memory_engine(
        session=session_view,
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_store=store,
        org_boundary=boundary,
        observations=observations,
        entry=target,
        owner=principal,
    )
    return outcome, store, evidence


def _run_security_twin_engine(
    *,
    target: str,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    principal: Optional[str] = None,
) -> "tuple[security_twin.TwinProjectionOutcome, RecordStore, EvidenceStore]":
    # App-path bridge: source the session's DECLARED security-digital-twin
    # context (org boundary + question set, fail-closed when absent) and derive
    # ONLY durable EXV-TWIN-TRUTH-CELL-1.0 / EXV-TWIN-COVERAGE-1.0 projections
    # in the SAME PERSISTENT per-(org, owner) memory store the organization-memory
    # engine writes (path depends only on org boundary + principal -> cross-session
    # durability + fresh-process restart recovery). The twin is Phase 13's living
    # security model (roadmap 06 line 46): it reads ONLY the durable org-memory
    # store — no raw observation documents, no provider launch, no probe, no scan,
    # no execution, no egress, no mutation of the real estate. Every projection
    # ships a provenance certificate (DT-013), a freshness envelope FROZEN at
    # derivation (freshness from the SOURCE epoch — a stale source renders the
    # cell stale even when computed this instant), the weakest-source authority
    # envelope (never above derived, never observed), and
    # execution_authorization="none" + fresh_testing=False: a projected model
    # NEVER implies fresh testing or execution authorization (10 §1 TAX-A5).
    # Tenancy (DT-008, P12-06 carry-forward): the SAME owner-scoped gate as
    # OP-EXV-OSM — a keyed principal projects ONLY its own store.
    session_view = _load_session_security_twin_context(session_ref)
    org_id = (
        (session_view.data or {}).get("org_id")
        if session_view is not None else None
    )
    questions = (
        (session_view.data or {}).get("questions")
        if session_view is not None else None
    )
    boundary = org_id if org_id is not None else "default"
    store = RecordStore(
        session_ref=asset_memory.memory_session_ref(boundary, principal),
        store_path=_memory_store_path(boundary, principal),
    )
    evidence = EvidenceStore()
    outcome = security_twin.run_twin_projection(
        session=session_view,
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_store=store,
        org_boundary=boundary,
        questions=questions,
        entry=target,
        owner=principal,
    )
    return outcome, store, evidence


def _run_twin_advisory(
    *,
    target: str,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    principal: Optional[str] = None,
) -> "tuple[security_twin.TwinProjectionOutcome, RecordStore, EvidenceStore]":
    # App-path bridge (P18-03, OBS-005): source the session's DECLARED
    # out-of-scope dependency context (org boundary + dependency names, fail
    # closed when absent) and serve the hypothesis-tier advisory over the SAME
    # PERSISTENT per-(org, owner) memory store the twin projects from. The
    # advisory reads ONLY the client-safe, tenant-gated twin roll-up
    # (twin_estate, DT-008/DT-009/DT-012) and grants NOTHING: no execution, no
    # fresh testing, no permission, no scope expansion, never a finding. Zero
    # launch, zero target, zero egress (RISK-014 is the ceiling, not a source).
    session_view = _load_session_twin_advisory_context(session_ref)
    org_id = (
        (session_view.data or {}).get("org_id")
        if session_view is not None else None
    )
    dependencies = (
        (session_view.data or {}).get("out_of_scope_dependencies")
        if session_view is not None else None
    )
    boundary = org_id if org_id is not None else "default"
    store = RecordStore(
        session_ref=asset_memory.memory_session_ref(boundary, principal),
        store_path=_memory_store_path(boundary, principal),
    )
    evidence = EvidenceStore()
    outcome = security_twin.run_twin_advisory(
        record_store=store,
        org_boundary=boundary,
        out_of_scope_dependencies=dependencies,
        principal=principal,
        entry=target,
    )
    return outcome, store, evidence


def _run_scope_blocked_attempt_alert(
    *,
    target: str,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
) -> "tuple[scope_ledger.ScopeBlockedAttemptAlertOutcome, RecordStore, EvidenceStore]":
    # App-path bridge (P18-04, OBS-006): project the session's RECORDED blocked attempts
    # (KIND_DENIED target-authorization denials) into scope-owned blocked-attempt alerts
    # and deliver them over the EXISTING user-visible session event path (aegis.web.bus ->
    # SSE) via _resolve_intel_producer_session's live-session promotion. AUTH O: reads
    # recorded facts only. The alert claims a blocked attempt, never a scope-boundary
    # breach; it grants no execution authority, expands no scope, and OBS-006 stays
    # uncredited. Zero launch, zero target, zero egress.
    store = RecordStore(
        session_ref=session_ref,
        store_path=_session_store_path(session_ref),
    )
    evidence = EvidenceStore()
    producer_session = _resolve_intel_producer_session(None, session_ref)
    outcome = scope_ledger.generate_scope_blocked_attempt_alerts(
        record_store=store,
        session_ref=session_ref,
        session=producer_session,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
    )
    return outcome, store, evidence


def _run_cdn_classification(
    *,
    target: str,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
) -> "tuple[scope_ledger.CdnClassificationOutcome, RecordStore, EvidenceStore]":
    # App-path bridge (P18-05, OBS-007): surface the session's RECORDED producer CDN
    # classifications as scope-owned INCONCLUSIVE observations. AUTH O: reads recorded
    # facts only -- no probing, no target contact, no egress. It asserts nothing about any
    # third-party component (identity / pass-through role / testing status are UNKNOWN),
    # is never a finding, grants no execution authority, expands no scope, and does NOT
    # answer OBS-007. Zero launch, zero target.
    store = RecordStore(
        session_ref=session_ref,
        store_path=_session_store_path(session_ref),
    )
    evidence = EvidenceStore()
    outcome = scope_ledger.generate_cdn_classification(
        record_store=store,
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
    )
    return outcome, store, evidence


def _run_scope_boundary_event(
    *,
    target: str,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
) -> "tuple[scope_ledger.ScopeBoundaryEventOutcome, RecordStore, EvidenceStore]":
    # App-path bridge (P18-06, OBS-006): classify recorded scope-boundary activity from the
    # LINKED per-attempt facts the runtime now records -- the applicable per-attempt scope
    # decision AND the execution evidence (provider interaction). Reads recorded facts only
    # (AUTH O). A recording whose attempt was denied AND whose runtime evidence proves the
    # provider INTERACTED with the target is an ``observed_boundary_crossing``; a denial with
    # no interaction is ``blocked_attempt``; everything else is ``unknown`` (the projector
    # refuses to infer "no breach" from missing records). Crossings are delivered over the
    # EXISTING scope-owned alert path. Never a finding, grants nothing; OBS-006 stays
    # uncredited. Zero launch, zero target, zero egress.
    store = RecordStore(
        session_ref=session_ref,
        store_path=_session_store_path(session_ref),
    )
    evidence = EvidenceStore()
    outcome = scope_ledger.classify_scope_boundary_events(
        record_store=store,
        session_ref=session_ref,
    )
    producer_session = _resolve_intel_producer_session(None, session_ref)
    scope_ledger.deliver_scope_boundary_crossings(
        record_store=store,
        outcome=outcome,
        session_ref=session_ref,
        session=producer_session,
        execution_ref=execution_ref,
    )
    return outcome, store, evidence



def _run_attack_mapping_engine(
    *,
    target: str,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
) -> "tuple[attack_mapping.AttackMappingOutcome, RecordStore, EvidenceStore]":
    # App-path bridge: source the session's continuous-intelligence context (products +
    # the DECLARED feed document, gated by FEATURE_CTI) and map every observed product
    # with a feed CVE association through the declared, in-house ATT&CK catalog as a
    # durable ATTACK-namespace contextual hypothesis (EXV-ATTACK-MAPPING-1.0). Zero
    # egress: never fetches ATT&CK data, never launches a provider, never probes or
    # executes; a technique mapping is contextual association only, never proof of
    # exploitation or a real attack path (TRUTH-3, XDOM-011, SQ-CTI-005/006).
    session_view = _load_session_continuous_intelligence_context(session_ref)
    feed_document = (
        (session_view.data or {}).get("feed_document")
        if session_view is not None else None
    )
    store = RecordStore(
        session_ref=session_ref,
        store_path=_session_store_path(session_ref),
    )
    evidence = EvidenceStore()
    outcome = attack_mapping.run_attack_mapping_engine(
        session=session_view,
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_store=store,
        feed_document=feed_document,
        entry=target,
    )
    return outcome, store, evidence


# ---------------------------------------------------------------------------
# Conduit entry point
# ---------------------------------------------------------------------------


def run_capability(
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
) -> CapabilityRunResult:
    """Run a registered capability operation through the app data surfaces.

    Only operations in :data:`ENGINE_KEYS` are accepted (fail-closed). The
    session/execution refs are derived from the current app context per the frozen
    execution model, and the attempt identity comes from the frozen
    ``new_attempt_id`` primitive. ``ui.emit_data`` no-ops when no UI session is
    attached, so the same call works in a unit context and under the real web
    driver.
    """
    if operation_id not in ENGINE_KEYS:
        raise ValueError(
            f"no registered capability operation: {operation_id!r}"
        )
    principal = principal or "anonymous"
    capability_id = _CAPABILITY_BY_OP[operation_id]
    session_ref, execution_ref, execution_attempt_id, attempt_ordinal = _fabric_refs(
        capability_id=capability_id,
        operation_id=operation_id,
        target=target,
        in_scope_roots=in_scope_roots,
        principal=principal,
    )

    finish_payload: dict[str, Any] = {}
    event_count = 0
    if operation_id == san_harvest.OPERATION_ID:
        outcome, _store, _evidence = _run_san_harvest(
            target=target,
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            in_scope_roots=tuple(in_scope_roots or (target,)),
            port=port,
            connect_host=connect_host,
        )
        finding_count = getattr(outcome, "san_count", 0)
        provider_version = san_harvest.PROVIDER_VERSION
        report_shape = None
    elif operation_id == gitleaks_scan.OPERATION_ID:
        if not authorized_roots:
            outcome = gitleaks_scan.GitleaksScanOutcome(
                terminal_state="DENIED",
                completion_extent="NONE",
                provider_started=False,
                provider_interacted_with_target=False,
                source_root=str(target),
                availability="UNAVAILABLE",
                status_message="no authorized roots provided; scan scope denied",
            )
        else:
            outcome, _store, _evidence = _run_sca_secret(
                target=target,
                session_ref=session_ref,
                execution_ref=execution_ref,
                execution_attempt_id=execution_attempt_id,
                authorized_roots=tuple(authorized_roots),
                exe=exe,
                redact=redact,
            )
        finding_count = getattr(outcome, "finding_count", 0)
        provider_version = getattr(outcome, "provider_version", None)
        report_shape = getattr(outcome, "report_shape", None)
    elif operation_id == osv_scanner.OPERATION_ID:
        if not authorized_roots:
            outcome = osv_scanner.OsvScanOutcome(
                terminal_state="DENIED",
                completion_extent="NONE",
                provider_started=False,
                provider_interacted_with_target=False,
                source_root=str(target),
                availability="UNAVAILABLE",
                status_message="no authorized roots provided; scan scope denied",
            )
        else:
            outcome, _store, _evidence = _run_sbom(
                target=target,
                session_ref=session_ref,
                execution_ref=execution_ref,
                execution_attempt_id=execution_attempt_id,
                authorized_roots=tuple(authorized_roots),
                exe=exe,
            )
        finding_count = getattr(outcome, "vulnerability_count", 0)
        provider_version = getattr(outcome, "provider_version", None)
        report_shape = getattr(outcome, "report_shape", None)
    elif operation_id == web_reflection.OPERATION_ID:
        if not authorized_roots:
            outcome = web_reflection.ReflectionScanOutcome(
                terminal_state="DENIED",
                completion_extent="NONE",
                provider_started=False,
                provider_interacted_with_target=False,
                target=str(target),
                availability="AVAILABLE",
                status_message="no authorized roots provided; target scope denied",
            )
        else:
            outcome, _store, _evidence = _run_web_reflection(
                target=target,
                session_ref=session_ref,
                execution_ref=execution_ref,
                execution_attempt_id=execution_attempt_id,
                authorized_roots=tuple(authorized_roots),
            )
        finding_count = getattr(outcome, "raw_reflection_count", 0)
        provider_version = web_reflection.PROVIDER_VERSION
        report_shape = None
    elif operation_id == cert_inventory.OPERATION_ID:
        outcome, _store, _evidence = _run_cert_inventory(
            target=target,
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            in_scope_roots=tuple(in_scope_roots or (target,)),
            port=port,
            connect_host=connect_host,
        )
        finding_count = 0
        provider_version = cert_inventory.PROVIDER_VERSION
        report_shape = None
    elif operation_id == net_dns.OPERATION_ID:
        outcome, _store, _evidence = _run_net_dns(
            target=target,
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            in_scope_roots=tuple(in_scope_roots or (target,)),
            exe=exe,
        )
        finding_count = getattr(outcome, "posture_gap_count", 0)
        provider_version = getattr(outcome, "provider_version", None)
        report_shape = None
    elif operation_id in (
        scope_ledger.OPERATION_ID, scope_ledger.GOVERNANCE_SCOPE_OPERATION_ID,
    ):
        # scope_ledger uses target as a logical name; discovered_items would be
        # passed via a separate parameter in a real integration; for the conduit
        # we generate an empty ledger (demonstrates the engine contract).
        # OP-GOV-SCOPE-LEDGER is the CAP-GOV-SCOPE identity (P18-01) routed to the
        # same engine: one engine, two operation ids, each owned by one capability.
        roots = in_scope_roots if in_scope_roots is not None else (target,)
        outcome, _store, _evidence = _run_scope_ledger(
            target=target,
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            in_scope_roots=tuple(roots),
            discovered_items=(),
        )
        finding_count = 0
        provider_version = scope_ledger.PROVIDER_VERSION
        report_shape = None
    elif operation_id == scope_ledger.SCOPE_ALERT_OPERATION_ID:
        # P18-04 (OBS-006): scope-owned blocked-attempt alerts. Reads the session's
        # recorded KIND_DENIED target-authorization denials, delivers one alert per
        # blocked attempt over the existing user-visible event path (bus -> SSE), and
        # claims no breach. AUTH O; grants nothing.
        outcome, _store, _evidence = _run_scope_blocked_attempt_alert(
            target=target,
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
        )
        finding_count = getattr(outcome, "delivered_count", 0)
        provider_version = getattr(outcome, "provider_version", None)
        report_shape = None
    elif operation_id == scope_ledger.CDN_CLASSIFICATION_OPERATION_ID:
        # P18-05 (OBS-007): surface the session's recorded producer CDN classifications as
        # INCONCLUSIVE observations. Asserts nothing about any third-party component
        # (identity / pass-through role / testing status are UNKNOWN); AUTH O; never a
        # finding (finding_count is 0); grants nothing. Does not answer OBS-007.
        outcome, _store, _evidence = _run_cdn_classification(
            target=target,
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
        )
        finding_count = 0
        provider_version = getattr(outcome, "provider_version", None)
        report_shape = None
    elif operation_id == scope_ledger.BOUNDARY_EVENT_OPERATION_ID:
        # P18-06 (OBS-006): classify recorded scope-boundary activity. A recorded denial is a
        # blocked attempt; a recorded executed action is UNKNOWN (no per-attempt decision and
        # no execution evidence are recorded), so the projector refuses to assert "no breach"
        # and delivers nothing. AUTH O; never a finding (finding_count is 0); grants nothing;
        # does not credit OBS-006.
        outcome, _store, _evidence = _run_scope_boundary_event(
            target=target,
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
        )
        finding_count = 0
        provider_version = getattr(outcome, "provider_version", None)
        report_shape = None
    elif operation_id == api_surface.OPERATION_ID:
        outcome, _store, _evidence = _run_api_surface(
            target=target,
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            in_scope_roots=tuple(in_scope_roots or (target,)),
            exe=exe,
        )
        finding_count = getattr(outcome, "endpoint_count", 0)
        provider_version = getattr(outcome, "provider_version", None)
        report_shape = getattr(outcome, "report_shape", None)
    elif operation_id == risk_rank.OPERATION_ID:
        # risk_rank uses target as a logical name; findings and business_context
        # would be passed via separate parameters in a real integration; for the
        # conduit we demonstrate the engine contract with empty findings
        outcome, _store, _evidence = _run_risk_rank(
            target=target,
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            in_scope_roots=tuple(in_scope_roots or (target,)),
            findings=(),
            business_context={},
        )
        finding_count = getattr(outcome, "ranked_count", 0)
        provider_version = risk_rank.PROVIDER_VERSION
        report_shape = None
    elif operation_id == correlation.OPERATION_ID:
        # correlation uses target as a logical name; source observations come
        # from the session's durable record store (grouping, never replay).
        outcome, _store, _evidence = _run_evidence_correlation(
            target=target,
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            in_scope_roots=tuple(in_scope_roots or (target,)),
        )
        finding_count = getattr(outcome, "record_count", 0)
        provider_version = correlation.PROVIDER_VERSION
        report_shape = None
    elif operation_id == truth_state.OPERATION_ID:
        # truth_state reads the session's source observations and evaluates
        # their output-boundary claims; sources are never mutated.
        outcome, _store, _evidence = _run_truth_state(
            target=target,
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            in_scope_roots=tuple(in_scope_roots or (target,)),
        )
        finding_count = getattr(outcome, "record_count", 0)
        provider_version = truth_state.PROVIDER_VERSION
        report_shape = None
    elif operation_id in (
        truth_ledger.OPERATION_ID, truth_ledger.COMPLIANCE_VIEW_OPERATION_ID,
    ):
        # truth_ledger classifies absence/scope/hypothesis/confirm evidence and
        # persists only bounded-negative decision records; sources never
        # mutate and no confirmation is ever executed here. OP-COM-VIEW is the
        # CAP-COM-VIEW identity (P17-06) routed to the same bridge: one engine,
        # two operation ids, each owned by exactly one capability.
        outcome, _store, _evidence = _run_truth_ledger(
            target=target,
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            in_scope_roots=tuple(in_scope_roots or (target,)),
        )
        finding_count = 0
        provider_version = truth_ledger.PROVIDER_VERSION
        report_shape = None
    elif operation_id == investigation_engine.OPERATION_ID:
        # investigation_engine classifies the session's CR3 investigation
        # records (hypothesis discipline + test execution boundary) and persists
        # only derived DISCIPLINE decisions; planning never launches a provider
        # and no target request is made.
        outcome, _store, _evidence = _run_investigation_engine(
            target=target,
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
        )
        finding_count = 0
        provider_version = investigation_engine.PROVIDER_VERSION
        report_shape = None
    elif operation_id == proof_engine.OPERATION_ID:
        # proof_engine adjudicates the session's OR-2B1 proof ledger records
        # (executed-truth + provenance closure + effective visibility) and
        # persists only derived EXV-PROOF-LEDGER-1.0 adjudication records;
        # it never launches a provider and no target request is made. Approved
        # consent can never become proof of execution.
        outcome, _store, _evidence = _run_proof_engine(
            target=target,
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
        )
        finding_count = 0
        provider_version = proof_engine.PROVIDER_VERSION
        report_shape = None
    elif operation_id == visual_engine.OPERATION_ID:
        # visual_engine adjudicates the session's OR-2B2 visual ledger records
        # (capture-truth + materiality + provenance closure + artifact integrity
        # + effective visibility + disclosure) and persists only derived
        # EXV-VISUAL-EVIDENCE-1.0 adjudication records; it never launches a
        # browser, never captures, and no target request is made.
        outcome, _store, _evidence = _run_visual_engine(
            target=target,
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
        )
        finding_count = 0
        provider_version = visual_engine.PROVIDER_VERSION
        report_shape = None
    elif operation_id == epistemic_engine.OPERATION_ID:
        # epistemic_engine rebuilds the CR3 deterministic attack graph for the
        # session and adjudicates every node/edge's epistemic status (observed /
        # derived / hypothesis, provenance preserved) with per-finding
        # exploitation claims from the intel casefile EXPLOITABILITY closure
        # ONLY; it persists only derived EXV-EPISTEMIC-GRAPH-1.0 adjudication
        # records; it never launches a provider and no target request is made. A
        # possible attack path (hypothesis chain) is never proven exploitation.
        outcome, _store, _evidence = _run_epistemic_engine(
            target=target,
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
        )
        finding_count = 0
        provider_version = epistemic_engine.PROVIDER_VERSION
        report_shape = None
    elif operation_id == next_best_test_engine.OPERATION_ID:
        # next_best_test_engine rebuilds the CR3 deterministic attack graph for
        # the session and recommends the next test for every isolated hypothesis
        # step (zero deterministic evidence match, investigation_contract_v1 §4.4)
        # as hypothesis-tier recommendations ranked by attack-path order; it
        # persists only derived EXV-NEXT-BEST-TEST-1.0 recommendation records; it
        # NEVER selects an operation/action profile, never launches a provider,
        # and no target request is ever made (capability_contract_v1 §5 /
        # capability_execution_model_v1 §2: the Fabric is NOT Next-Best-Test).
        outcome, _store, _evidence = _run_next_best_test_engine(
            target=target,
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
        )
        finding_count = 0
        provider_version = next_best_test_engine.PROVIDER_VERSION
        report_shape = None
    elif operation_id == continuous_intelligence_engine.OPERATION_ID:
        # continuous_intelligence_engine renders the session's DECLARED
        # cache-backed feed document (NVD/CISA-KEV, operator-opted-in via
        # AEGIS_FEATURE_CTI) against the fingerprinted local products as durable
        # CTI-namespace relevance hypotheses carrying provenance + freshness +
        # trust (EXV-CONTINUOUS-INTELLIGENCE-1.0). External intelligence NEVER
        # auto-promotes into a locally confirmed finding (TRUTH-3, XDOM-011):
        # zero egress (no feed fetch), no provider launch, no operation/action-
        # profile selection, and no target request is ever made.
        outcome, _store, _evidence = _run_continuous_intelligence_engine(
            target=target,
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
        )
        finding_count = 0
        provider_version = continuous_intelligence_engine.PROVIDER_VERSION
        report_shape = None
    elif operation_id == attack_mapping.OPERATION_ID:
        # attack_mapping deterministically maps the session's observed behaviors +
        # DECLARED feed CVE associations through the declared, in-house ATT&CK catalog
        # as durable ATTACK-namespace contextual hypotheses (EXV-ATTACK-MAPPING-1.0,
        # CAP-CTI-MAPPING / PROV-CTI-ATTACKMAP). A technique mapping is contextual
        # association only — never proof of exploitation, never a real attack path,
        # never a finding (TRUTH-3, XDOM-011): zero egress, no provider launch, no
        # operation/action-profile selection, no target request.
        outcome, _store, _evidence = _run_attack_mapping_engine(
            target=target,
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
        )
        finding_count = 0
        provider_version = attack_mapping.PROVIDER_VERSION
        report_shape = None
    elif operation_id == asset_memory.OPERATION_ID:
        # organization_memory anchors each authorized asset's canonical identity
        # (P12-02, DT-001) under the org boundary and persists the durable
        # change/drift ledger (P12-03, DT-003) over source lineage with explicit
        # observed-at epochs, all in the PERSISTENT per-org memory store
        # (cross-session + fresh-process recovery). Drift NEVER crosses canonical
        # asset identities or org boundaries (cross-tenant DENY by default, P0-06),
        # and REMOVED requires an explicit TESTED absence — missing/untested data is
        # never evidence of remediation. Zero egress: no provider launch, no probe,
        # no scan, no execution, no target request, no operation/action-profile
        # selection; memory never becomes a finding.
        outcome, _store, _evidence = _run_asset_memory_engine(
            target=target,
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            principal=principal,
        )
        finding_count = 0
        provider_version = asset_memory.PROVIDER_VERSION
        report_shape = None
    elif operation_id == security_twin.OPERATION_ID:
        # security_twin (OP-EXV-TWIN, CAP-EXV-TWIN, P13-01) materializes the
        # living security model / security digital twin first slice over the SAME
        # durable per-(org, owner) organization-memory store: per canonical asset,
        # per question, ONE durable EXV-TWIN-TRUTH-CELL-1.0 truth cell (DT-005) +
        # ONE durable EXV-TWIN-COVERAGE-1.0 coverage entry (DT-006), each shipping
        # a DT-013 provenance certificate + a freshness envelope frozen at
        # derivation + the weakest-source authority envelope (never observed) and
        # carrying execution_authorization="none" + fresh_testing=False — a
        # projected model never implies fresh testing or execution authorization.
        # Zero egress: the twin reads ONLY the durable org-memory store, never
        # launches a provider/probe/scan/execution, never touches the network.
        outcome, _store, _evidence = _run_security_twin_engine(
            target=target,
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            principal=principal,
        )
        finding_count = 0
        provider_version = security_twin.PROVIDER_VERSION
        report_shape = None
    elif operation_id == security_twin.CTX_TWIN_OPERATION_ID:
        # security_twin advisory (OP-CTX-TWIN-ADVISORY, CAP-CTX-TWIN, P18-03)
        # answers SQ-OBS-005: an out-of-scope dependency risk ADVISORY served
        # over the SAME durable per-(org, owner) memory store the twin projects
        # from, consuming ONLY the client-safe, tenant-gated twin roll-up
        # (twin_estate, DT-008/DT-009/DT-012). Hypothesis-tier and NEVER
        # actionable: no execution, no fresh testing, no permission, no scope
        # expansion, never a finding. Zero egress, zero records written.
        outcome, _store, _evidence = _run_twin_advisory(
            target=target,
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            principal=principal,
        )
        finding_count = 0
        provider_version = security_twin.PROVIDER_VERSION
        report_shape = None
    elif operation_id == business_logic_security.OPERATION_ID:
        # business_logic_security (OP-EXV-BUSLOGIC, CAP-EXV-BUSLOGIC, P14-01)
        # classifies the session's DECLARED business-logic weakness assertions
        # on the planning/classification plane: suspected vs demonstrated
        # (demonstrated only via a completed positive test with resolving
        # evidence; suspected weaknesses stay distinct from demonstrated
        # violations), TRUTH-6 absence semantics, and a state-changing-test
        # authorization posture computed ONLY by the existing
        # effective_execution_authorization chain (P6-02 — no parallel grant;
        # approved consent alone stays effective=False). It persists only
        # derived EXV-BUSINESS-LOGIC-1.0 classification records; planning and
        # inferred attack paths NEVER authorize a state-changing test and
        # would_execute_here is always False. Zero launch, zero target, zero
        # egress.
        outcome, _store, _evidence = _run_business_logic_security_engine(
            target=target,
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
        )
        finding_count = 0
        provider_version = business_logic_security.PROVIDER_VERSION
        report_shape = None
    else:  # pragma: no cover - guarded above
        raise ValueError(f"no registered capability operation: {operation_id!r}")

    record_refs = tuple(getattr(outcome, "record_refs", ()))
    terminal_state = outcome.terminal_state
    engine_status = _engine_status_for(terminal_state)

    registry = EventRegistry()
    registry.register("fabric.execution.finished")
    finish_payload = {
        "execution_ref": execution_ref,
        "execution_attempt_id": execution_attempt_id,
        "attempt_ordinal": attempt_ordinal,
        "mode": MODE_AUTHORITATIVE_FABRIC,
        "operation_id": operation_id,
        "capability_id": _CAPABILITY_BY_OP[operation_id],
        "provider_id": _PROVIDER_BY_OP[operation_id],
        "terminal_state": terminal_state,
        "completion_extent": outcome.completion_extent,
        "record_count": len(record_refs),
        "engine_status": engine_status,
        "finding_count": finding_count,
        "clean": bool(getattr(outcome, "clean", False)),
        "report_shape": report_shape,
        "provider_version": provider_version,
    }
    registry.emit("fabric.execution.finished", finish_payload)
    event_count = 1

    result = CapabilityRunResult(
        operation_id=operation_id,
        capability_id=_CAPABILITY_BY_OP[operation_id],
        provider_id=_PROVIDER_BY_OP[operation_id],
        engine_key=ENGINE_KEYS[operation_id],
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        mode=MODE_AUTHORITATIVE_FABRIC,
        terminal_state=terminal_state,
        completion_extent=(
            outcome.completion_extent if terminal_state == "COMPLETED" else EXTENT_NONE
        ),
        provider_started=outcome.provider_started,
        provider_interacted_with_target=outcome.provider_interacted_with_target,
        record_count=len(record_refs),
        record_refs=record_refs,
        event_count=event_count,
        engine_status=engine_status,
        status_message=getattr(outcome, "status_message", None),
        finding_count=finding_count,
        clean=bool(getattr(outcome, "clean", False)),
        report_shape=report_shape,
        provider_version=provider_version,
        finished_event_payload=finish_payload,
        compliance_view=_compliance_view_entry(outcome),
    )

    ui.emit_data("engines", {result.engine_key: result.engine_status})
    ui.emit_data(CAPABILITY_RUNS_KEY, {result.execution_ref: result.session_data_entry()})
    # Additive attempt history (P15-04). ``capability_runs`` above is keyed by
    # execution_ref, so repeated attempts of one capability share a key and the
    # payload-wins merge in ``Session.emit_data`` retains only the newest attempt
    # of that execution. Keying the full entry by attempt identity keeps every
    # attempt's terminal outcome readable, and carries execution_ref +
    # attempt_ordinal so downstream selection can be explicit and ordered
    # instead of depending on read order.
    attempt_entry = dict(result.session_data_entry())
    attempt_entry["execution_ref"] = result.execution_ref
    attempt_entry["execution_attempt_id"] = result.execution_attempt_id
    attempt_entry["attempt_ordinal"] = attempt_ordinal
    ui.emit_data(CAPABILITY_ATTEMPTS_KEY, {result.execution_attempt_id: attempt_entry})
    return result
