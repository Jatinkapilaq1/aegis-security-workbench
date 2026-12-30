"""CAP-EXV-TWIN — SECURITY DIGITAL TWIN projection engine (Phase 13, P13-01).

The living security model (roadmap ``06`` line 46; WAVE-4 §7 lines 188-190)
materializes the SECURITY DIGITAL TWIN first slice over the EXISTING
organization-memory infrastructure (``aegis/fabric/asset_memory.py``, CAP-EXV-OSM):
per authorized asset, over the durable source-referenced change-ledger records,
this engine derives the twin's

- **TRUTH CELLS** (DT-005): per (canonical asset, question) truth state +
  authority envelope, derived ONLY from the WEAKEST source cell of the asset's
  LATEST change-ledger record (never above ``derived``, never ``observed``);
- **COVERAGE MAP** (DT-006): per (canonical asset, question) answered / current /
  stale / never, derived from the observation history;
- **PROVENANCE CERTIFICATES** (DT-013): every projection embeds version /
  freshness / provenance exactly like the current envelopes;

all shipping the derivation-only persistence invariants (DT-011 / P0-07): every
twin record is a materialized-DERIVED, source-referenced, rebuildable,
invalidatable, freshness-aware, tenant-scoped, retention-aware projection with
``source_ledger_digests`` provenance audited by
:func:`asset_memory.verify_derivation_sources` (whole-store) and
:func:`verify_twin_sources` (twin-scoped).

Phase-13 carry-forward doctrine (the phase directive):

- **Tenant isolation (carried from P12-06, DT-008):** the twin engine reads ONLY
  the caller's OWN owner-scoped org-memory store — the write-side gate FAILS
  CLOSED on any other owner's / the shared store, and ``twin_snapshot`` returns
  exactly ``None`` (404-no-oracle) for anyone who cannot address their own twin.
  A shared asset NAME never grants cross-org access (canonical key is org-bound,
  reusing ``asset_memory.canonical_asset_key``).
- **Evidence provenance (carried from P12-05/P12-06, DT-011):** twin cells
  persist ONLY as source-referenced derived projections — each carries the
  digests of the change-ledger records it was derived from, is rebuildable from
  them, is invalidated/superseded when a source cell changes (older cells stay
  durable and render superseded/stale on read), ships a freshness envelope
  FROZEN at derivation, is tenant-scoped, and obeys the SAME retention cascades
  (``evict_expired_memory`` already traces ``source_ledger_digests``, so a twin
  record whose source ledger is evicted is evicted WITH its source).
- **A projected model NEVER implies fresh testing or execution authorization
  (10 §1 TAX-A5):** every twin record carries ``execution_authorization="none"``
  and ``fresh_testing=False``. The engine reads ONLY the durable store — it never
  launches a provider, never probes/scans/executes, never touches the network,
  never consents to a real change — and freshness is about the SOURCE observation
  epoch, never the computation instant: a freshly-computed projection of an OLD
  source renders stale even when computed this second. A ``current`` truth cell
  is a statement about a PAST observation, not a license for a new one.

P0-07 finding discipline: twin records NEVER render as security findings, NEVER
rank, NEVER re-correlate (```EXV-TWIN-TRUTH-CELL-1.0`` / ``EXV-TWIN-COVERAGE-1.0``,
read-time distinguishable by ``derivation_rule_id``, excluded from correlation
and ranking). The twin is NOT a source of truth, NOT a raw store, NOT an LLM
workbook, NOT a compliance attestation store, and NOT a mutation channel (10 §1).
"""

from __future__ import annotations

import hashlib
import inspect
import json
import time
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Any, Mapping, Optional, Sequence

from aegis.fabric import asset_memory as _memory
from aegis.fabric.certification import (
    CERTIFICATION_UNBOUND,
    CertificationRecord,
    CertificationSubject,
)
from aegis.fabric import truth_state as _truth
from aegis.fabric.records import (
    CHANGE_LEDGER_DERIVATION_RULE_ID,
    TWIN_COVERAGE_DERIVATION_RULE_ID,
    TWIN_TRUTH_CELL_DERIVATION_RULE_ID,
    CLASS_TARGET_OBSERVATION,
    KIND_POSITIVE,
    MODE_AUTHORITATIVE_FABRIC,
    RECORD_COMMITMENT_DURABLE,
    ObservationRecord,
    canonical_payload_digest,
    derive_observation_id,
    reconcile_derived_record,
)
from aegis.fabric.types import EXTENT_FULL, EXTENT_NONE
from aegis.fabric.registry import ActionProfile, CapabilityContract, Operation

# Capability/operation identity (conduit registration convention).
OPERATION_ID = "OP-EXV-TWIN"
CAPABILITY_ID = "CAP-EXV-TWIN"
PROVIDER_ID = "PROV-EXV-TWIN"
ADAPTER_ID = "ADP-EXV-TWIN"
PROVIDER_VERSION = "1.0.0"
ADAPTER_VERSION = "1.0.0"
DOMAIN = "GEN"

# P18-03 OBS-005 identity registration. The frozen records bind
# SQ-OBS-005 ("which out-of-scope dependency risks are advised to the
# operator?") to CAP-CTX-TWIN (doc 02 :185; records :776). That id is not
# implemented; the existing security_twin engine is. Registering CAP-CTX-TWIN
# binds the NEW advisory behaviour below to that engine key, bound ONLY to
# OBS-005 — estate projection remains CAP-EXV-TWIN / OP-EXV-TWIN. OBS-006 and
# OBS-007 stay MISSING and uncredited (doc 18 §7.2).
CTX_TWIN_CAPABILITY_ID = "CAP-CTX-TWIN"
CTX_TWIN_CAPABILITY_NAME = "Digital twin feed"
CTX_TWIN_OPERATION_ID = "OP-CTX-TWIN-ADVISORY"
CTX_TWIN_ANSWERS_SQ = (
    "SQ-OBS-005",  # OOS dependency risk advisory (hypothesis-tier, body-local)
)

# The advisory is hypothesis-tier (taxonomy :777 AUTH H) and NEVER actionable
# (records :776 why). No scope expansion, no permission, never a finding.
ADVISORY_AUTHORITY = "hypothesis"

# Record-type payload markers.
MEMORY_RECORD_TYPE_TWIN_TRUTH_CELL = "SECURITY_DIGITAL_TWIN_TRUTH_CELL"
MEMORY_RECORD_TYPE_TWIN_COVERAGE = "SECURITY_DIGITAL_TWIN_COVERAGE"

# ---------------------------------------------------------------------------
# Steel-cut vocabulary.
# ---------------------------------------------------------------------------

# Per-question truth states of a twin truth cell (DT-005). A question is
# ``present`` only when EVERY mapped cell is present in the source round, and
# ``absent`` only when EVERY mapped cell was explicitly TESTED absent (the memory
# NO-synthesis path, TRUTH-7); anything else is honestly ``unobserved``.
TRUTH_STATE_PRESENT = "present"
TRUTH_STATE_ABSENT = "absent"
TRUTH_STATE_UNOBSERVED = "unobserved"
TRUTH_STATES = frozenset({
    TRUTH_STATE_PRESENT, TRUTH_STATE_ABSENT, TRUTH_STATE_UNOBSERVED,
})

# Per-question coverage states (DT-006): answered / current / stale / never.
COVERAGE_NEVER = "never"
COVERAGE_ANSWERED = "answered"
COVERAGE_CURRENT = "current"
COVERAGE_STALE = "stale"
COVERAGE_STATES = frozenset({
    COVERAGE_NEVER, COVERAGE_ANSWERED, COVERAGE_CURRENT, COVERAGE_STALE,
})

# Read-side per-record status of a twin truth cell (DT-011 invalidation).
TWIN_CELL_CURRENT = "current"
TWIN_CELL_SUPERSEDED = "superseded"
TWIN_CELL_STALE = "stale"
TWIN_CELL_STATUSES = frozenset({
    TWIN_CELL_CURRENT, TWIN_CELL_SUPERSEDED, TWIN_CELL_STALE,
})

# Default freshness-envelope size for twin projections (DT-011/DT-013): the
# envelope is FROZEN at derivation and its freshness is measured from the SOURCE
# observation epoch — a stale source renders the cell stale even when computed
# this instant. Overridable per engine run for tests.
TWIN_TRUTH_CELL_TTL_DEFAULT_EPOCHS = 30 * 86400

# Deterministic per-run cap on the number of canonical assets projected (mirrors
# the memory engine's ``DEFAULT_MAX_OBSERVATIONS`` determinism discipline).
DEFAULT_MAX_ASSETS = 500

# The twin NEVER carries an execution/testing authorization (10 §1 TAX-A5): a
# projected model must never imply fresh testing or execution authorization.
EXECUTION_AUTHORIZATION_NONE = "none"

# Read allow-list per twin rule id (DT-009: client-safe projections only;
# internal fabric fields — durable ids, digests, session/execution refs,
# internal linkage ids — never reach a client surface).
_READ_ALLOWED_FIELDS: dict[str, frozenset[str]] = {
    TWIN_TRUTH_CELL_DERIVATION_RULE_ID: frozenset({
        "org_boundary", "asset_type", "asset_name", "canonical_asset_name",
        "question_id", "cells", "truth_state", "value", "tested",
        "authority_envelope", "projection_authority", "source_authorities",
        "observed_at_epoch", "coverage_from_epoch", "coverage_to_epoch",
        "expired", "stale", "execution_authorization", "fresh_testing",
        "never_a_finding", "auto_promoted", "possible_attack_path",
        "execution_selection", "would_execute_here", "note",
    }),
    TWIN_COVERAGE_DERIVATION_RULE_ID: frozenset({
        "org_boundary", "asset_type", "asset_name", "canonical_asset_name",
        "question_id", "state", "answered", "truth_cell_count",
        "observed_at_epoch", "coverage_from_epoch", "coverage_to_epoch",
        "expired", "stale", "projection_authority", "source_authorities",
        "execution_authorization", "fresh_testing", "never_a_finding",
        "auto_promoted", "possible_attack_path", "execution_selection",
        "would_execute_here", "note",
    }),
}

# Provenance-certificate keys exposed on the client surface (DT-013): the
# certificate is meant to be PRESENTED, so version/freshness/provenance facts
# are public — but never the raw source digests.
_CERTIFICATE_PUBLIC_KEYS = (
    "version", "rule_id", "schema_version", "projection_authority",
    "source_authorities", "source_count", "observed_at_epoch",
    "coverage_to_epoch", "expired", "stale", "execution_authorization",
    "fresh_testing",
)


@dataclass(frozen=True)
class TwinQuestion:
    """One question the twin can answer truthfully over an asset (DT-005).

    ``cells`` names the exact change-ledger cells that answer the question; the
    twin derives its truth state from those cells ONLY (never invents cell
    inputs). ``note`` is free-form annotation, never a fact.
    """

    question_id: str
    cells: tuple[str, ...]
    note: str = ""


def normalize_questions(questions: Any) -> tuple[TwinQuestion, ...]:
    """Normalize a question mapping/list into a stable ``TwinQuestion`` tuple.

    Accepts ``{question_id: (cell, ...)}``, a mapping of ``TwinQuestion`` by id,
    or an iterable of ``TwinQuestion``. Order and ids are made deterministic so a
    replay projects byte-identical questions.
    """
    if questions is None:
        return ()
    if isinstance(questions, Mapping):
        items = []
        for key, value in questions.items():
            if isinstance(value, TwinQuestion):
                q = value
            else:
                cells = tuple(str(c) for c in value)
                q = TwinQuestion(question_id=str(key), cells=cells)
            items.append(q)
        return tuple(sorted(items, key=lambda q: q.question_id))
    items = []
    for raw in questions:
        if isinstance(raw, TwinQuestion):
            items.append(raw)
        else:
            mapping = dict(raw)
            items.append(TwinQuestion(
                question_id=str(mapping["question_id"]),
                cells=tuple(str(c) for c in mapping["cells"]),
                note=str(mapping.get("note") or ""),
            ))
    return tuple(sorted(items, key=lambda q: q.question_id))


def _weakest_authority(authorities: Sequence[str]) -> str:
    """Weakest source authority (TRUTH-8 / 09 §2 rule 4), defaulting to
    hypothesis-tier when the source carried no explicit authority."""
    values = tuple(str(a) for a in authorities)
    if not values:
        return _memory.SOURCE_AUTHORITY_DEFAULT
    return _truth.weakest_authority(*values)


# ---------------------------------------------------------------------------
# Decisions.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TwinTruthCellDecision:
    """The semantic inputs of ONE derived twin truth cell (P13-01, DT-005)."""

    canonical_asset_key: str
    org_boundary: str
    asset_type: str
    asset_name: str
    canonical_asset_name: str
    question: TwinQuestion
    truth_state: str
    value: Mapping[str, Any]
    tested: bool
    authority_envelope: str
    projection_authority: str
    source_authorities: tuple[str, ...]
    observed_at_epoch: int
    evaluated_at_epoch: int
    ttl_epochs: int
    expired: bool
    stale: bool
    source_observation_id: str
    source_ledger_digests: Mapping[str, str]
    supersedes_observation_id: Optional[str]


@dataclass(frozen=True)
class TwinCoverageDecision:
    """The semantic inputs of ONE derived twin coverage entry (P13-01, DT-006)."""

    canonical_asset_key: str
    org_boundary: str
    asset_type: str
    asset_name: str
    canonical_asset_name: str
    question: TwinQuestion
    state: str
    answered: bool
    truth_cell_count: int
    observed_at_epoch: int
    evaluated_at_epoch: int
    ttl_epochs: int
    expired: bool
    stale: bool
    latest_truth_cell_id: Optional[str]
    source_ledger_digests: Mapping[str, str]
    projection_authority: str
    source_authorities: tuple[str, ...]


@dataclass
class TwinProjectionOutcome:
    """App-path outcome for OP-EXV-TWIN (conduit convention)."""

    terminal_state: str
    completion_extent: str
    provider_started: bool
    provider_interacted_with_target: bool
    record_count: int
    record_refs: tuple[str, ...]
    assets_projected: int
    truth_cells_written: int
    truth_cells_reconciled: int
    coverage_written: int
    coverage_reconciled: int
    questions_covered: int
    superseded_cells: int
    org_boundary: str
    twin_store_session_ref: str
    clean: bool
    owner_identity: str = "anonymous"          # DT-008 owning identity of this run
    evicted_records: tuple[str, ...] = ()      # DT-010 evidence-eviction cascade
    status_message: Optional[str] = None


# ---------------------------------------------------------------------------
# Provenance certificate (DT-013).
# ---------------------------------------------------------------------------


def compute_twin_provenance_certificate(
    *,
    rule_id: str,
    projection_authority: str,
    source_authorities: Sequence[str],
    source_count: int,
    observed_at_epoch: int,
    evaluated_at_epoch: int,
    ttl_epochs: int,
    expired: bool,
    stale: bool,
) -> dict[str, Any]:
    """Build ONE deterministic provenance certificate (DT-013).

    Every twin projection embeds version / freshness / provenance exactly like
    the current envelopes: rule id + schema version, the projection authority
    (never above ``derived``), the weakest-exposed source authorities, the source
    count, the observed-at + evaluated-at epochs, the frozen freshness envelope,
    and the standing ``execution_authorization="none"`` + ``fresh_testing=False``
    facts — a projected model must never imply fresh testing or execution
    authorization.
    """
    return {
        "version": "1.0",
        "rule_id": rule_id,
        "schema_version": "1.0",
        "projection_authority": projection_authority,
        "source_authorities": sorted(str(a) for a in source_authorities),
        "source_count": int(source_count),
        "observed_at_epoch": int(observed_at_epoch),
        "evaluated_at_epoch": int(evaluated_at_epoch),
        "ttl_epochs": int(ttl_epochs),
        "expired": bool(expired),
        "stale": bool(stale),
        "execution_authorization": EXECUTION_AUTHORIZATION_NONE,
        "fresh_testing": False,
    }


# ---------------------------------------------------------------------------
# Record builders.
# ---------------------------------------------------------------------------


def build_twin_truth_cell_record(
    *,
    record_store_session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    provider_id: str,
    adapter_id: str,
    provider_version: str,
    adapter_version: str,
    normalizer_schema_version: str,
    decision: TwinTruthCellDecision,
) -> ObservationRecord:
    """Build a durable EXV-TWIN-TRUTH-CELL-1.0 truth cell (P13-01, DT-005).

    Identity is the canonical asset key + question id + the durable SOURCE
    change-ledger observation id, so the EXACT same source round replays to 0
    written while a newer source round derives a DISTINCT durable cell (the old
    one stays durable, append-only, and renders superseded on read). Authority is
    the weakest source cell (never above ``derived``, never ``observed``); the
    envelope is frozen at derivation from the SOURCE epoch — a stale source
    renders the cell stale even when freshly computed. Every record carries the
    DT-013 provenance certificate and ``execution_authorization="none"``.
    """
    question = decision.question
    observation_id = derive_observation_id(
        session_ref=record_store_session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=KIND_POSITIVE,
        producer_id=provider_id,
        producer_version=provider_version,
        local_record_key=(
            f"twin-truth-cell:{decision.canonical_asset_key}:"
            f"{question.question_id}:{decision.source_observation_id}"
        ),
    )
    certificate = compute_twin_provenance_certificate(
        rule_id=TWIN_TRUTH_CELL_DERIVATION_RULE_ID,
        projection_authority=decision.projection_authority,
        source_authorities=decision.source_authorities,
        source_count=len(decision.source_ledger_digests),
        observed_at_epoch=decision.observed_at_epoch,
        evaluated_at_epoch=decision.evaluated_at_epoch,
        ttl_epochs=decision.ttl_epochs,
        expired=decision.expired,
        stale=decision.stale,
    )
    payload: dict[str, Any] = {
        "record_type": MEMORY_RECORD_TYPE_TWIN_TRUTH_CELL,
        "canonical_asset_key": decision.canonical_asset_key,
        "org_boundary": decision.org_boundary,
        "asset_type": decision.asset_type,
        "asset_name": decision.asset_name,
        "canonical_asset_name": decision.canonical_asset_name,
        "question_id": question.question_id,
        "cells": sorted(question.cells),
        "truth_state": decision.truth_state,
        "value": dict(decision.value),
        "tested": decision.tested,
        "authority_envelope": decision.authority_envelope,
        "projection_authority": decision.projection_authority,
        "source_authorities": sorted(decision.source_authorities),
        "observed_at_epoch": decision.observed_at_epoch,
        "memory_evaluated_at_epoch": decision.evaluated_at_epoch,
        "coverage_from_epoch": decision.observed_at_epoch,
        "coverage_to_epoch": decision.observed_at_epoch + decision.ttl_epochs,
        "ttl_epochs": decision.ttl_epochs,
        "expired": decision.expired,
        "stale": decision.stale,
        "source_observation_id": decision.source_observation_id,
        "supersedes_observation_id": decision.supersedes_observation_id,
        "source_ledger_digests": dict(decision.source_ledger_digests),
        "provenance_certificate": certificate,
        "execution_authorization": EXECUTION_AUTHORIZATION_NONE,
        "fresh_testing": False,
        "never_a_finding": True,
        "auto_promoted": False,
        "possible_attack_path": False,
        "execution_selection": False,
        "would_execute_here": False,
        "note": question.note,
    }
    return ObservationRecord(
        observation_id=observation_id,
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=KIND_POSITIVE,
        observed_at_utc=datetime.fromtimestamp(
            int(decision.observed_at_epoch), tz=timezone.utc,
        ),
        execution_mode=MODE_AUTHORITATIVE_FABRIC,
        capability_id=CAPABILITY_ID,
        operation_id=OPERATION_ID,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        session_ref=record_store_session_ref,
        commitment=RECORD_COMMITMENT_DURABLE,
        provider_id=provider_id,
        adapter_id=adapter_id,
        provider_version=provider_version,
        adapter_version=adapter_version,
        normalizer_schema_version=normalizer_schema_version,
        input_refs=(decision.source_observation_id,),
        evidence_refs=(decision.source_observation_id,),
        truth_authority_ceiling=decision.projection_authority,
        derivation_rule_id=TWIN_TRUTH_CELL_DERIVATION_RULE_ID,
        semantic_payload=payload,
    )


def build_twin_coverage_record(
    *,
    record_store_session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    provider_id: str,
    adapter_id: str,
    provider_version: str,
    adapter_version: str,
    normalizer_schema_version: str,
    decision: TwinCoverageDecision,
) -> ObservationRecord:
    """Build a durable EXV-TWIN-COVERAGE-1.0 coverage entry (P13-01, DT-006).

    Identity is the canonical asset key + question id (ONE durable entry per
    covered question — replays reconcile to 0 written; the entry is superseded
    in-place by re-derivation of a NEWER coverage entry of the same identity only
    through the P12-05 reconciliation discipline, which preserves the FIRST
    captured state). The state (answered / current / stale) is frozen at
    derivation; the live status is always recomputable on read
    (:func:`twin_coverage`, derivation-on-read, DT-012).
    """
    question = decision.question
    observation_id = derive_observation_id(
        session_ref=record_store_session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=KIND_POSITIVE,
        producer_id=provider_id,
        producer_version=provider_version,
        local_record_key=(
            f"twin-coverage:{decision.canonical_asset_key}:{question.question_id}"
        ),
    )
    certificate = compute_twin_provenance_certificate(
        rule_id=TWIN_COVERAGE_DERIVATION_RULE_ID,
        projection_authority=decision.projection_authority,
        source_authorities=decision.source_authorities,
        source_count=len(decision.source_ledger_digests),
        observed_at_epoch=decision.observed_at_epoch,
        evaluated_at_epoch=decision.evaluated_at_epoch,
        ttl_epochs=decision.ttl_epochs,
        expired=decision.expired,
        stale=decision.stale,
    )
    payload: dict[str, Any] = {
        "record_type": MEMORY_RECORD_TYPE_TWIN_COVERAGE,
        "canonical_asset_key": decision.canonical_asset_key,
        "org_boundary": decision.org_boundary,
        "asset_type": decision.asset_type,
        "asset_name": decision.asset_name,
        "canonical_asset_name": decision.canonical_asset_name,
        "question_id": question.question_id,
        "state": decision.state,
        "answered": decision.answered,
        "truth_cell_count": decision.truth_cell_count,
        "observed_at_epoch": decision.observed_at_epoch,
        "memory_evaluated_at_epoch": decision.evaluated_at_epoch,
        "coverage_from_epoch": decision.observed_at_epoch,
        "coverage_to_epoch": decision.observed_at_epoch + decision.ttl_epochs,
        "ttl_epochs": decision.ttl_epochs,
        "expired": decision.expired,
        "stale": decision.stale,
        "latest_truth_cell_id": decision.latest_truth_cell_id,
        "source_ledger_digests": dict(decision.source_ledger_digests),
        "provenance_certificate": certificate,
        "projection_authority": decision.projection_authority,
        "source_authorities": sorted(decision.source_authorities),
        "execution_authorization": EXECUTION_AUTHORIZATION_NONE,
        "fresh_testing": False,
        "never_a_finding": True,
        "auto_promoted": False,
        "possible_attack_path": False,
        "execution_selection": False,
        "would_execute_here": False,
        "note": question.note,
    }
    return ObservationRecord(
        observation_id=observation_id,
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=KIND_POSITIVE,
        observed_at_utc=datetime.fromtimestamp(
            int(decision.observed_at_epoch), tz=timezone.utc,
        ),
        execution_mode=MODE_AUTHORITATIVE_FABRIC,
        capability_id=CAPABILITY_ID,
        operation_id=OPERATION_ID,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        session_ref=record_store_session_ref,
        commitment=RECORD_COMMITMENT_DURABLE,
        provider_id=provider_id,
        adapter_id=adapter_id,
        provider_version=provider_version,
        adapter_version=adapter_version,
        normalizer_schema_version=normalizer_schema_version,
        input_refs=tuple(
            (decision.latest_truth_cell_id,)
            if decision.latest_truth_cell_id else ()
        ),
        evidence_refs=tuple(
            (decision.latest_truth_cell_id,)
            if decision.latest_truth_cell_id else ()
        ),
        truth_authority_ceiling=decision.projection_authority,
        derivation_rule_id=TWIN_COVERAGE_DERIVATION_RULE_ID,
        semantic_payload=payload,
    )


# ---------------------------------------------------------------------------
# Pure cell/state derivation.
# ---------------------------------------------------------------------------


def derive_twin_truth_cell(
    *,
    source: Mapping[str, Any],
    canonical_key: str,
    org_boundary: str,
    asset_type: str,
    asset_name: str,
    canonical_asset_name: str,
    question: TwinQuestion,
    evaluated_at_epoch: int,
    ttl_epochs: int,
) -> TwinTruthCellDecision:
    """Derive the semantic truth-cell inputs from ONE change-ledger source.

    ``source`` is the semantic payload of the asset's LATEST change-ledger
    record (the twin reads ONLY the durable org-memory store — never raw
    observation documents). The weakest source authority becomes the
    ``authority_envelope``; ``projection_authority`` follows the P0-07 envelope
    (never above ``derived``, never ``observed``). Present/absent only when the
    round TESTED the question's cells; anything else is honestly ``unobserved``
    (no synthesis path, TRUTH-7).
    """
    cells_state = dict(source.get("cells_state") or {})
    tested_cells = tuple(source.get("tested_cells") or ())
    tested = bool(source.get("tested"))
    present = [c for c in question.cells if c in cells_state]
    absent = [c for c in question.cells
              if c not in cells_state and c in tested_cells]
    untested = [c for c in question.cells
                if c not in present and c not in absent]
    if tested and present and not absent and not untested:
        truth_state = TRUTH_STATE_PRESENT
    elif tested and absent and not present and not untested:
        truth_state = TRUTH_STATE_ABSENT
    else:
        truth_state = TRUTH_STATE_UNOBSERVED
    value = {c: cells_state[c] for c in present}
    source_authorities = tuple(source.get("source_authorities") or ())
    projection_authority = _truth.derived_projection_authority(
        source_authorities
    )
    authority_envelope = _weakest_authority(source_authorities)
    observed_at = int(source.get("observed_at_epoch") or 0)
    expired = observed_at + int(ttl_epochs) < int(evaluated_at_epoch)
    return TwinTruthCellDecision(
        canonical_asset_key=canonical_key,
        org_boundary=org_boundary,
        asset_type=asset_type,
        asset_name=asset_name,
        canonical_asset_name=canonical_asset_name,
        question=question,
        truth_state=truth_state,
        value=value,
        tested=tested,
        authority_envelope=authority_envelope,
        projection_authority=projection_authority,
        source_authorities=source_authorities,
        observed_at_epoch=observed_at,
        evaluated_at_epoch=int(evaluated_at_epoch),
        ttl_epochs=int(ttl_epochs),
        expired=expired,
        stale=expired,
        source_observation_id=str(source.get("_source_observation_id") or ""),
        source_ledger_digests=dict(
            source.get("source_ledger_digests") or {}
        ),
        supersedes_observation_id=None,
    )


def _envelope_expired_at(
    payload: Optional[Mapping[str, Any]], now_epoch: Optional[int],
) -> bool:
    """Live freshness of one truth cell AT A READ/EVALUATION INSTANT (DT-012).

    Honest if the envelope passed at that instant — the frozen capture flags
    (``stale``/``expired``) OR the source-epoch arithmetic
    (``observed_at_epoch + ttl_epochs`` vs ``now_epoch``) — so a cell captured
    FRESH at derivation reads stale once ``now`` passes its envelope even though
    the persisted certificate is still frozen at the fresh capture. Never
    fabricates freshness the source epoch does not support.
    """
    if payload is None:
        return True
    if bool(payload.get("stale") or payload.get("expired")):
        return True
    observed_at = int(payload.get("observed_at_epoch") or 0)
    ttl = int(payload.get("ttl_epochs") or 0)
    if not observed_at or not ttl:
        return False
    now = int(now_epoch if now_epoch is not None else time.time())
    return observed_at + ttl < now


def _coverage_state(
    cell_payload: Optional[Mapping[str, Any]],
    cell_source_is_newest: bool,
    now_epoch: Optional[int] = None,
) -> str:
    """Per-question coverage state from the LATEST truth cell (DT-006/DT-012).

    ``current`` — the latest cell was TESTED against the asset's NEWEST source
    round and its envelope has not expired AT THE GIVEN INSTANT; ``answered`` —
    a durable answer exists but the latest observation did NOT test the
    question; ``stale`` — the envelope expired (frozen flags OR live source-
    epoch arithmetic vs ``now_epoch``) OR a NEWER source round exists that
    superseded the cell; ``never`` — no cell at all.
    """
    if cell_payload is None:
        return COVERAGE_NEVER
    if _envelope_expired_at(cell_payload, now_epoch):
        return COVERAGE_STALE
    if not cell_source_is_newest:
        return COVERAGE_STALE
    if bool(cell_payload.get("tested")):
        return COVERAGE_CURRENT
    return COVERAGE_ANSWERED


# ---------------------------------------------------------------------------
# Read surface: status, coverage, client-safe projections, tenant gate.
# ---------------------------------------------------------------------------


def _newest_ledger_for(store, canonical_key: str) -> Optional[ObservationRecord]:
    """The LATEST durable change-ledger record for ONE canonical asset.

    Read-only. Twin coverage/status is keyed on this so a newer source round (an
    answered/untested round, or a round whose cells changed) INVALIDATES the
    older cell until a fresh projection pass re-derives it (DT-011).
    """
    best: Optional[ObservationRecord] = None
    best_epoch = -1
    for rec in store.records():
        if rec.derivation_rule_id != CHANGE_LEDGER_DERIVATION_RULE_ID:
            continue
        payload = rec.semantic_payload or {}
        if payload.get("canonical_asset_key") != canonical_key:
            continue
        epoch = int(payload.get("observed_at_epoch") or 0)
        if epoch > best_epoch:
            best, best_epoch = rec, epoch
    return best


def twin_cell_status(
    store: Any, record: ObservationRecord, *, now_epoch: Optional[int] = None,
) -> str:
    """Live per-record status of ONE twin truth cell (DT-011 invalidation).

    ``superseded`` when a NEWER truth cell for the same (canonical asset,
    question) derives from a LATER source round — of which this record is not
    the newest (the newest cell itself is never superseded); ``current`` when
    its source is still the asset's newest change-ledger record AND its envelope
    is fresh AT READ TIME (DT-012 derivation-on-read: expiry is recomputed from
    the SOURCE epoch vs ``now_epoch``, never trusted to the possibly-fresh
    flags frozen at capture — a cell captured fresh last week reads STALE once
    its envelope passes, without any reprojection); otherwise ``stale``. Never
    returns a status that implies an action: a cell that is current is a
    statement about a PAST observation only.
    """
    payload = record.semantic_payload or {}
    canonical_key = payload.get("canonical_asset_key")
    question_id = payload.get("question_id")
    source_id = payload.get("source_observation_id") or record.observation_id
    newest_cell = None
    newest_epoch = -1
    for other in store.records():
        if other.derivation_rule_id != TWIN_TRUTH_CELL_DERIVATION_RULE_ID:
            continue
        other_payload = other.semantic_payload or {}
        if other_payload.get("canonical_asset_key") != canonical_key:
            continue
        if other_payload.get("question_id") != question_id:
            continue
        other_epoch = int(other_payload.get("observed_at_epoch") or 0)
        if other_epoch > newest_epoch or (
            other_epoch == newest_epoch
            and newest_cell is not None
            and other.observation_id > newest_cell.observation_id
        ):
            newest_cell, newest_epoch = other, other_epoch
    if newest_cell is not None and \
            newest_cell.observation_id != record.observation_id:
        return TWIN_CELL_SUPERSEDED
    newest = _newest_ledger_for(store, canonical_key)
    if newest is None or newest.observation_id != source_id:
        return TWIN_CELL_STALE
    if _envelope_expired_at(payload, now_epoch):
        return TWIN_CELL_STALE
    return TWIN_CELL_CURRENT


def twin_coverage(
    store: Any, *, org_boundary: str, principal: Any = None,
    questions: Optional[Any] = None, now_epoch: Optional[int] = None,
) -> Optional[tuple[dict[str, Any], ...]]:
    """Read-side, derivation-on-read coverage map (DT-006/DT-012).

    Returns one client-safe entry per (canonical asset, question): ``state`` in
    answered / current / stale / never plus the live cell status and the public
    freshness facts — ALL computed from the current durable store at read time
    (never from a possibly-stale materialization). Returns ``None`` when the
    store is NOT the caller's own tenant/owner store (DT-008 404-no-oracle).
    """
    org = str(org_boundary) if org_boundary else "default"
    if store.session_ref != _memory.memory_session_ref(org, principal):
        return None
    qs = normalize_questions(questions)
    now = int(now_epoch if now_epoch is not None else time.time())
    entries: list[dict[str, Any]] = []
    cells = tuple(
        sorted(
            (r for r in store.records()
             if r.derivation_rule_id == TWIN_TRUTH_CELL_DERIVATION_RULE_ID),
            key=lambda r: r.semantic_payload.get("observed_at_epoch", 0),
        )
    )
    by_key_question: dict[tuple[str, str], list[ObservationRecord]] = {}
    for rec in cells:
        p = rec.semantic_payload or {}
        key = (p.get("canonical_asset_key"), p.get("question_id"))
        by_key_question.setdefault(key, []).append(rec)
    for (canonical_key, question_id), recs in sorted(by_key_question.items()):
        question = next(
            (q for q in qs if q.question_id == question_id), None
        )
        if question is None:
            continue
        latest = recs[-1]
        lp = latest.semantic_payload or {}
        newest = _newest_ledger_for(store, canonical_key)
        cell_status = twin_cell_status(store, latest,
                                       now_epoch=now)
        state = _coverage_state(
            lp,
            cell_source_is_newest=(
                newest is not None
                and lp.get("source_observation_id") == newest.observation_id
            ),
            now_epoch=now,
        )
        observed_at = int(lp.get("observed_at_epoch") or 0)
        ttl_epochs = int(lp.get("ttl_epochs") or 0)
        entries.append({
            "canonical_asset_key": canonical_key,
            "org_boundary": lp.get("org_boundary") or org,
            "asset_type": lp.get("asset_type"),
            "asset_name": lp.get("asset_name"),
            "question_id": question_id,
            "state": state,
            "answered": bool(lp.get("tested")) or bool(lp.get("truth_state")),
            "truth_state": lp.get("truth_state"),
            "cell_status": cell_status,
            "truth_cell_count": len(recs),
            "observed_at_epoch": observed_at,
            "remaining_ttl_epochs": max(
                observed_at + ttl_epochs - now, 0
            ),
            "expired": bool(
                lp.get("expired") or lp.get("stale") or state == COVERAGE_STALE
            ),
            "execution_authorization": EXECUTION_AUTHORIZATION_NONE,
            "fresh_testing": False,
        })
    return tuple(entries)


def client_twin_projection(record: ObservationRecord) -> dict[str, Any]:
    """Client-safe projection of ONE twin record (DT-009 read redaction).

    Allows ONLY public twin facts (the per-rule read allow-list): org/asset type
    + name, question, truth state + authority envelope, coverage, public
    freshness facts (expired/stale only — never the raw TTL config), and the
    never-hint flags. Everything a client does not own is omitted: session/
    execution refs, provider ids, durable observation ids, canonical asset KEYS,
    source refs + digests, internal linkage ids, ``memory_evaluated_at_epoch``
    and the full raw certificate (its PUBLIC facts are re-projected without the
    digests). Secret-shaped text was already masked at the memory write.
    """
    p = record.semantic_payload or {}
    allowed = _READ_ALLOWED_FIELDS.get(record.derivation_rule_id, frozenset())
    projection = dict(
        (key, value) for key, value in p.items() if key in allowed
    )
    certificate = p.get("provenance_certificate")
    if isinstance(certificate, dict):
        projection["provenance_certificate"] = dict(
            (key, certificate[key])
            for key in _CERTIFICATE_PUBLIC_KEYS
            if key in certificate
        )
    return projection


def twin_snapshot(
    store: Any, *, org_boundary: str, principal: Any = None,
) -> Optional[tuple[dict[str, Any], ...]]:
    """Read-side TENANT + ownership gate for the twin (DT-008).

    Returns the client-safe projection of EVERY twin record in the caller's own
    owner-scoped store, or ``None`` when the store is NOT the caller's own
    tenant/owner ref — a non-owner sees EXACTLY what an org with no twin shows
    (404-no-oracle; a shared asset name never grants access across orgs).
    """
    org = str(org_boundary) if org_boundary else "default"
    if store.session_ref != _memory.memory_session_ref(org, principal):
        return None
    return tuple(
        client_twin_projection(r) for r in store.records()
        if r.derivation_rule_id in (
            TWIN_TRUTH_CELL_DERIVATION_RULE_ID,
            TWIN_COVERAGE_DERIVATION_RULE_ID,
        )
    )


def twin_estate(
    store: Any, *, org_boundary: str, principal: Any = None,
    questions: Optional[Any] = None, now_epoch: Optional[int] = None,
    max_assets: Optional[int] = None,
) -> Optional[dict[str, Any]]:
    """Estate-wide twin query surface — derivation-on-read (P13-02, DT-012).

    A client-safe, tenant/owner-gated roll-up of the WHOLE organization's twin:
    per (canonical asset, question) coverage buckets + a drift/supersession map,
    ALL recomputed at READ time from the durable P13-01 truth cells (never from
    a materialized/stale roll-up, and never requiring a fresh projection pass).
    The roll-up aggregates per-cell facts only: the reported
    ``weakest_projection_authority`` is the weakest of the durable cells (the
    aggregate is not a new cell), every freshness fact is re-derived from the
    SOURCE epoch vs ``now_epoch``, and the whole-estate object denies execution/
    testing exactly like every cell (10 §1 TAX-A5) — a roll-up NEVER implies
    fresh testing or execution authorization, never renders as a finding.

    Returns ``None`` when the store is NOT the caller's own tenant/owner ref
    (DT-008 404-no-oracle). Internal keys / durable ids / digests never reach a
    client; asset rows are identified by canonical asset NAME (DT-009).
    """
    org = str(org_boundary) if org_boundary else "default"
    if store.session_ref != _memory.memory_session_ref(org, principal):
        return None
    now = int(now_epoch if now_epoch is not None else time.time())
    qs = normalize_questions(questions)
    defined_ids = {q.question_id for q in qs} if qs else None

    cells = [
        r for r in store.records()
        if r.derivation_rule_id == TWIN_TRUTH_CELL_DERIVATION_RULE_ID
    ]
    by_key: dict[str, list[ObservationRecord]] = {}
    for rec in cells:
        key = (rec.semantic_payload or {}).get("canonical_asset_key")
        if key:
            by_key.setdefault(key, []).append(rec)
    asset_keys = sorted(by_key)
    if max_assets is not None and max_assets > 0:
        asset_keys = asset_keys[: max_assets]

    asset_rows: list[dict[str, Any]] = []
    totals = {COVERAGE_ANSWERED: 0, COVERAGE_CURRENT: 0,
              COVERAGE_STALE: 0, COVERAGE_NEVER: 0}
    cell_buckets = {"current": 0, "stale": 0, "superseded": 0}
    assets_current = assets_with_stale = assets_covered = 0
    weakest_authority: Optional[str] = None

    for key in asset_keys:
        recs = by_key[key]
        payload = recs[0].semantic_payload or {}
        latest_by_question: dict[str, ObservationRecord] = {}
        for rec in recs:
            qid = (rec.semantic_payload or {}).get("question_id")
            newest = latest_by_question.get(qid)
            if newest is None or (
                int(rec.semantic_payload.get("observed_at_epoch")
                    or 0) > int(newest.semantic_payload.get(
                        "observed_at_epoch") or 0)
            ):
                latest_by_question[qid] = rec
        # Drift/status buckets span EVERY durable cell for the asset (an older
        # superseded cell is still a FACT about the estate) — coverage, below,
        # uses only the NEWEST cell per question (DT-006).
        asset_stale = asset_superseded = asset_current = 0
        for rec in recs:
            status = twin_cell_status(store, rec, now_epoch=now)
            if status == TWIN_CELL_SUPERSEDED:
                cell_buckets["superseded"] += 1
                asset_superseded += 1
            elif status == TWIN_CELL_STALE:
                cell_buckets["stale"] += 1
                asset_stale += 1
            else:
                cell_buckets["current"] += 1
                asset_current += 1
        qids = (set(latest_by_question) if defined_ids is None
                else (set(latest_by_question) & defined_ids)
                | (defined_ids - set(latest_by_question)))
        qids = sorted(qids)
        per_question: list[dict[str, Any]] = []
        asset_never = asset_answered = 0
        newest_observed = 0
        for qid in qids:
            rec = latest_by_question.get(qid)
            if rec is None:
                totals[COVERAGE_NEVER] += 1
                asset_never += 1
                per_question.append({
                    "question_id": qid, "state": COVERAGE_NEVER,
                    "answered": False,
                })
                continue
            rp = rec.semantic_payload or {}
            status = twin_cell_status(store, rec, now_epoch=now)
            newest_source = _newest_ledger_for(store, key)
            state = _coverage_state(
                rp,
                cell_source_is_newest=bool(
                    newest_source is not None
                    and rp.get("source_observation_id")
                    == newest_source.observation_id
                ),
                now_epoch=now,
            )
            per_question.append({
                "question_id": qid,
                "state": state,
                "cell_status": status,
                "answered": bool(rp.get("tested") or rp.get("truth_state")),
                "truth_state": rp.get("truth_state"),
                "projection_authority": rp.get("projection_authority"),
                "observed_at_epoch": int(rp.get("observed_at_epoch") or 0),
            })
            totals[state] += 1
            if state == COVERAGE_ANSWERED:
                asset_answered += 1
            auth = rp.get("projection_authority")
            if auth and (
                weakest_authority is None
                or _authority_rank(auth) > _authority_rank(weakest_authority)
            ):
                weakest_authority = auth
            newest_observed = max(
                newest_observed, int(rp.get("observed_at_epoch") or 0))
        if qids:
            assets_covered += 1
        if asset_current and not (asset_stale or asset_superseded
                                  or asset_never):
            assets_current += 1
        if asset_stale or asset_superseded:
            assets_with_stale += 1
        asset_rows.append({
            "asset_name": payload.get("asset_name"),
            "asset_type": payload.get("asset_type"),
            "canonical_asset_name": payload.get("canonical_asset_name"),
            "questions_projected": len(per_question),
            "cells": {"current": asset_current, "stale": asset_stale,
                      "superseded": asset_superseded},
            "coverage": {"answered": asset_answered,
                         "current": sum(
                             1 for q in per_question
                             if q["state"] == COVERAGE_CURRENT),
                         "stale": sum(
                             1 for q in per_question
                             if q["state"] == COVERAGE_STALE),
                         "never": asset_never},
            "newest_observed_at_epoch": newest_observed,
            "questions": tuple(per_question),
        })

    return {
        "org_boundary": org,
        "as_of_epoch": now,
        "assets_projected": len(asset_rows),
        "assets_covered": assets_covered,
        "questions_defined": (
            len(defined_ids) if defined_ids is not None
            else (len(set((r.semantic_payload or {}).get("question_id")
                          for r in cells))),
        ),
        "coverage_buckets": dict(totals),
        "cell_status_buckets": dict(cell_buckets),
        "assets_current": assets_current,
        "assets_with_stale_or_superseded": assets_with_stale,
        "weakest_projection_authority": weakest_authority,
        "execution_authorization": EXECUTION_AUTHORIZATION_NONE,
        "fresh_testing": False,
        "assets": tuple(asset_rows),
    }


def twin_estate_asset(
    store: Any, *, org_boundary: str, canonical_asset_name: str,
    principal: Any = None, questions: Optional[Any] = None,
    now_epoch: Optional[int] = None,
) -> Optional[dict[str, Any]]:
    """Per-asset twin dossier — derivation-on-read (P13-02, DT-012).

    One asset's whole twin: every durable truth cell re-projected client-safe
    (allow-list only + public certificate facts), each with live status +
    freshness recomputed from the SOURCE epoch vs ``now_epoch``, plus the asset's
    coverage + drift counts. Tenant/owner gate returns ``None`` for a non-owner
    (DT-008 404-no-oracle); an unknown asset in the caller's OWN store returns a
    measured dossier with zero cells (fail-closed, never fabricated).
    ``canonical_asset_name`` is the PUBLIC asset identity (DT-009 — internal
    canonical KEYS, durable ids, and digests never reach a client).
    """
    org = str(org_boundary) if org_boundary else "default"
    if store.session_ref != _memory.memory_session_ref(org, principal):
        return None
    now = int(now_epoch if now_epoch is not None else time.time())
    qs = normalize_questions(questions)
    name = str(canonical_asset_name or "")
    cells = [
        r for r in store.records()
        if r.derivation_rule_id == TWIN_TRUTH_CELL_DERIVATION_RULE_ID
        and (r.semantic_payload or {}).get("canonical_asset_name") == name
    ]
    key = (cells[0].semantic_payload or {}).get(
        "canonical_asset_key") if cells else None
    by_question: dict[str, ObservationRecord] = {}
    for rec in cells:
        qid = (rec.semantic_payload or {}).get("question_id")
        if qid is None:
            continue
        by_question.setdefault(qid, []).append(rec)
    # Drift/status buckets span EVERY durable cell for the asset; the dossier's
    # own twin_cells are the client-safe NEWEST cell per question (DT-006).
    superseded = stale = current = 0
    for rec in cells:
        status = twin_cell_status(store, rec, now_epoch=now)
        if status == TWIN_CELL_SUPERSEDED:
            superseded += 1
        elif status == TWIN_CELL_STALE:
            stale += 1
        else:
            current += 1
    dur_rows: list[dict[str, Any]] = []
    for qid in sorted(by_question):
        recs = sorted(
            by_question[qid],
            key=lambda r: (int((r.semantic_payload or {}).get(
                "observed_at_epoch") or 0), r.observation_id),
        )
        rec = recs[-1]
        status = twin_cell_status(store, rec, now_epoch=now)
        row = client_twin_projection(rec)
        row["cell_status"] = status
        row["cell_revisions"] = len(recs)
        dur_rows.append(row)
    # Never-uncovered questions (defined but with no durable cell at all).
    uncovered: list[str] = []
    if qs:
        uncovered = sorted(
            q.question_id for q in qs
            if q.question_id not in by_question
        )
    coverage = {
        "covered_with_cells": len(dur_rows),
        "never_uncovered": len(uncovered),
    }
    return {
        "org_boundary": org,
        "asset_name": (cells[0].semantic_payload or {}).get("asset_name")
        if cells else None,
        "asset_type": (cells[0].semantic_payload or {}).get("asset_type")
        if cells else None,
        "canonical_asset_name": name,
        "as_of_epoch": now,
        "cells_total": len(cells),
        "cells": {"current": current, "stale": stale, "superseded": superseded},
        "coverage": coverage,
        "weakest_projection_authority": _weakest_cell_authority(dur_rows),
        "execution_authorization": EXECUTION_AUTHORIZATION_NONE,
        "fresh_testing": False,
        "questions_never_uncovered": tuple(uncovered),
        "twin_cells": tuple(dur_rows),
    }


def normalize_out_of_scope_dependencies(
    dependencies: Any,
) -> tuple[dict[str, str], ...]:
    """Normalize declared out-of-scope dependency descriptors (P18-03).

    Accepts a sequence of strings or mappings ``{name, reason}`` and returns a
    deterministic, de-duplicated tuple of ``{"name", "reason"}``. A blank name is
    dropped (nothing fabricated). These are the operator's OWN declared
    dependencies — public names only, never raw evidence.
    """
    if dependencies is None:
        return ()
    normalized: dict[str, str] = {}
    for dep in dependencies:
        if isinstance(dep, str):
            name = dep.strip()
            reason = ""
        elif isinstance(dep, Mapping):
            name = str(dep.get("name") or dep.get("dependency") or "").strip()
            reason = str(dep.get("reason") or "")
        else:
            continue
        if not name:
            continue
        normalized.setdefault(name, reason)
    return tuple(
        {"name": name, "reason": normalized[name]}
        for name in sorted(normalized)
    )


def _advisory_id(org: str, name: str) -> str:
    digest = hashlib.sha256(f"{org}\x00{name}".encode("utf-8")).hexdigest()
    return f"OOS-ADVISORY-{digest[:16]}"


def out_of_scope_dependency_advisories(
    store: Any, *, org_boundary: str, out_of_scope_dependencies: Any,
    principal: Any = None, questions: Optional[Any] = None,
    now_epoch: Optional[int] = None,
) -> Optional[dict[str, Any]]:
    """OBS-005 out-of-scope dependency risk ADVISORY — derivation-on-read (P18-03).

    Consumes ONLY the client-safe, tenant-gated twin roll-up (:func:`twin_estate`,
    DT-008/DT-009/DT-012) plus the operator's declared out-of-scope dependency
    descriptors. Every advisory is hypothesis-tier (taxonomy ``:777`` AUTH H) and
    grants nothing — no execution, no fresh testing, no permission, no scope
    expansion, never a finding (records ``:776`` why). A dependency whose name
    coincides with a covered asset is STILL out-of-scope and STILL not tested
    here: the twin is a read of past derivations, never a consent to test.
    ``RISK-014`` is the ceiling, not a source — raw cross-session evidence is
    never read. Returns ``None`` for a non-owner store (404-no-oracle, DT-008).
    """
    org = str(org_boundary) if org_boundary else "default"
    if store.session_ref != _memory.memory_session_ref(org, principal):
        return None
    now = int(now_epoch if now_epoch is not None else time.time())
    estate = twin_estate(
        store, org_boundary=org, principal=principal,
        questions=questions, now_epoch=now,
    )
    if estate is None:  # unreachable behind the gate above; fail closed anyway
        return None
    known: dict[str, dict[str, Any]] = {}
    for row in estate["assets"]:
        for candidate in (row.get("canonical_asset_name"), row.get("asset_name")):
            if candidate:
                known.setdefault(str(candidate), row)

    advisories: list[dict[str, Any]] = []
    for dep in normalize_out_of_scope_dependencies(out_of_scope_dependencies):
        row = known.get(dep["name"])
        coverage = (
            dict(row.get("coverage") or {}) if row is not None else
            {"answered": 0, "current": 0, "stale": 0, "never": 0}
        )
        advisories.append({
            "advisory_id": _advisory_id(org, dep["name"]),
            "out_of_scope": True,
            "dependency_name": dep["name"],
            "reason": dep["reason"],
            "known_in_twin": row is not None,
            "twin_coverage": coverage,
            "tested_here": False,
            "authority": ADVISORY_AUTHORITY,
            "advisory_only": True,
            "grants_permission": False,
            "expands_scope": False,
            "execution_authorization": EXECUTION_AUTHORIZATION_NONE,
            "fresh_testing": False,
            "never_a_finding": True,
            "possible_attack_path": False,
            "would_execute_here": False,
        })
    return {
        "org_boundary": org,
        "as_of_epoch": now,
        "advisory_kind": "out_of_scope_dependency",
        "advisory_count": len(advisories),
        "out_of_scope": True,
        "authority": ADVISORY_AUTHORITY,
        "grants_permission": False,
        "execution_authorization": EXECUTION_AUTHORIZATION_NONE,
        "fresh_testing": False,
        "advisories": tuple(advisories),
    }


def ctx_twin_capability_contract() -> CapabilityContract:
    """Registered contract for CAP-CTX-TWIN / OP-CTX-TWIN-ADVISORY (P18-03).

    Binds the P18-03 out-of-scope dependency advisory to the ``CAP-CTX-TWIN`` id
    the frozen records require for ``SQ-OBS-005`` (doc 02 ``:185``; records
    ``:776``) over the existing ``security_twin`` engine key. ``answers_sq`` is
    exactly the one demonstrated question; ``OBS-006``/``OBS-007`` stay missing
    and uncredited (doc 18 §7.2). The operation is A0/OBSERVE/NEITHER, mirroring
    every twin projection guarantee (DT-011).
    """
    action_profile = ActionProfile(
        interaction_mode="OBSERVE",
        target_mutation="NONE",
        side_effect_risk="LOW",
        authorization_requirement="A0",
        autonomy_mode="NONE",
        credential_requirement="NONE",
        execution_privilege="PROCESS",
        environment_sensitivity="ISOLATED",
    )
    operation = Operation(
        operation_id=CTX_TWIN_OPERATION_ID,
        input_contract=("TWIN_CONTEXT", "OUT_OF_SCOPE_DEPENDENCIES"),
        action_profile=action_profile,
        resource_intensity="LOW",
        resource_budget_default={"timeout_s": 10.0},
        egress_policy="NEITHER",
        data_sensitivity="LOW",
        verification_op_class="REOBSERVE",
    )
    return CapabilityContract(
        capability_id=CTX_TWIN_CAPABILITY_ID,
        capability_name=CTX_TWIN_CAPABILITY_NAME,
        domain=DOMAIN,
        answers_sq=CTX_TWIN_ANSWERS_SQ,
        operations=(operation,),
    )


def run_twin_advisory(
    *,
    record_store: Any,
    org_boundary: str,
    out_of_scope_dependencies: Any,
    principal: Any = None,
    questions: Optional[Any] = None,
    now_epoch: Optional[int] = None,
    entry: Optional[str] = None,
) -> TwinProjectionOutcome:
    """Conduit adapter: OBS-005 advisory read as a ``TwinProjectionOutcome``.

    Read-only, zero egress, zero records written (``record_count=0``); the
    advisory count is carried in ``status_message``. Returns the FAIL-CLOSED
    denied outcome for a non-owner store (DT-008), exactly like the projection
    engine.
    """
    org = str(org_boundary) if org_boundary else "default"
    owner = _memory.memory_owner_identity(principal)
    result = out_of_scope_dependency_advisories(
        record_store, org_boundary=org,
        out_of_scope_dependencies=out_of_scope_dependencies,
        principal=principal, questions=questions, now_epoch=now_epoch,
    )
    if result is None:
        return _denied_outcome(
            org_boundary=org,
            session_ref=record_store.session_ref,
            reason=(
                "ownership/tenant scoping DENIES store "
                f"{record_store.session_ref!r} for owner {owner!r}; no advisory served"
            ),
            owner=owner,
        )
    count = int(result["advisory_count"])
    return TwinProjectionOutcome(
        terminal_state="COMPLETED",
        completion_extent=EXTENT_FULL if count else EXTENT_NONE,
        provider_started=False,
        provider_interacted_with_target=False,
        record_count=0,
        record_refs=(),
        assets_projected=0,
        truth_cells_written=0,
        truth_cells_reconciled=0,
        coverage_written=0,
        coverage_reconciled=0,
        questions_covered=0,
        superseded_cells=0,
        org_boundary=org,
        twin_store_session_ref=record_store.session_ref,
        clean=True,
        owner_identity=owner,
        evicted_records=(),
        status_message=(
            f"{count} out-of-scope dependency advisory(ies) served "
            "(hypothesis-tier, advisory only, no permission)"
        ),
    )


def _authority_rank(authority: Optional[str]) -> int:
    """Conservative-first rank for a projection-authority aggregate (P0-07).

    ``observed`` (index 0) is the STRONGEST authority and ``hypothesis`` the
    weakest; the estate's ``weakest_projection_authority`` is therefore the cell
    with the HIGHEST rank (never a promotion — the aggregate reports the most
    conservative durable cell, it is not a new cell).
    """
    order = ("observed", "derived", "hypothesis")
    if authority in order:
        return order.index(authority)
    return len(order)


def _weakest_cell_authority(rows: Sequence[dict[str, Any]]) -> Optional[str]:
    weakest: Optional[str] = None
    for row in rows:
        auth = row.get("projection_authority")
        if auth and (weakest is None
                     or _authority_rank(auth) > _authority_rank(weakest)):
            weakest = auth
    return weakest


def twin_audit_export(
    store: Any, *, org_boundary: str, principal: Any = None,
    questions: Optional[Any] = None, now_epoch: Optional[int] = None,
) -> Optional[dict[str, Any]]:
    """Admin export (audit) — the fourth DT-012 surface, derivation-on-read.

    The operator/tenant-owner-proof surface for the twin: a deterministic,
    owner/tenant-gated export of EVERY durable twin projection (truth cells AND
    coverage entries) — each row is the already-client-safe public projection
    (``client_twin_projection`` allow-list: no internal keys, no session/exec
    refs, no raw content) PLUS the audit-specific rebuild evidence: the
    derivation rule id/version, the canonical asset NAME, question_id,
    observed_at_epoch, a LIVE status/coverage state recomputed at the READ
    instant (DT-012), and ``source_ledger_digests`` — the hash values that
    bind each projection to its durable sources (DT-011 rebuildability proof).
    ``source_ledger_digests`` are cryptographic digests, not content or
    session references: this surface is the ADMIN/AUDIT channel of DT-012 (the
    rebuildable-from-sources declaration), deliberately distinct from the
    digests-withheld client surfaces (DT-009).

    The whole export carries ``verification`` = the twin-scoped whole-store
    audit (:func:`verify_twin_sources`): ``violations == ()`` means every
    row's source digests resolve to matching durable sources — the export is
    rebuildable and consistent, and the operator can reproduce it EXACTLY from
    the durable store alone. Export order is deterministic; ``max_*`` bounds
    deliberately absent (an audit is complete, never truncated).

    Read-only. ``None`` for a non-owner / other org (DT-008 404-no-oracle);
    an empty store exports an honest ZERO-row audit object, never ``None``,
    never fabricated. The audit object denies execution + fresh testing
    exactly like every cell (TAX-A5) — an audit export is a replay of PAST
    derivations, never a consent or a finding.
    """
    org = str(org_boundary) if org_boundary else "default"
    if store.session_ref != _memory.memory_session_ref(org, principal):
        return None
    now = int(now_epoch if now_epoch is not None else time.time())
    qs = normalize_questions(questions)
    defined_ids = {q.question_id for q in qs} if qs else None

    ordered = sorted(
        store.records(),
        key=lambda r: (
            int((r.semantic_payload or {}).get("observed_at_epoch") or 0),
            r.observation_id,
        ),
    )
    rows: list[dict[str, Any]] = []
    cell_status_buckets = {"current": 0, "stale": 0, "superseded": 0}
    coverage_buckets = {COVERAGE_ANSWERED: 0, COVERAGE_CURRENT: 0,
                        COVERAGE_STALE: 0, COVERAGE_NEVER: 0}
    by_kind = {"truth_cell": 0, "coverage": 0}
    # newest truth cell per (canonical key, question) — the coverage live state
    # must mirror ``twin_coverage`` exactly (derived from the LATEST truth cell,
    # never from a stale durable coverage record's own frozen facts).
    newest_truth: dict[tuple[str, str], ObservationRecord] = {}
    for rec in store.records():
        if rec.derivation_rule_id != TWIN_TRUTH_CELL_DERIVATION_RULE_ID:
            continue
        p = rec.semantic_payload or {}
        tk = (p.get("canonical_asset_key"), p.get("question_id"))
        current = newest_truth.get(tk)
        if current is None or (
            int(p.get("observed_at_epoch") or 0) > int(
                (current.semantic_payload or {}).get("observed_at_epoch") or 0)
        ):
            newest_truth[tk] = rec
    for rec in ordered:
        if rec.derivation_rule_id == TWIN_TRUTH_CELL_DERIVATION_RULE_ID:
            kind = "truth_cell"
        elif rec.derivation_rule_id == TWIN_COVERAGE_DERIVATION_RULE_ID:
            kind = "coverage"
        else:
            continue
        payload = rec.semantic_payload or {}
        qid = payload.get("question_id")
        if defined_ids is not None and qid not in defined_ids:
            continue
        row = client_twin_projection(rec)
        cert = payload.get("provenance_certificate")
        row["record_rule_id"] = rec.derivation_rule_id
        row["rule_version"] = (cert or {}).get("version")
        row["record_kind"] = kind
        row["canonical_asset_name"] = payload.get("canonical_asset_name")
        row["question_id"] = qid
        row["observed_at_epoch"] = int(payload.get("observed_at_epoch") or 0)
        if kind == "truth_cell":
            row["live_cell_status"] = twin_cell_status(
                store, rec, now_epoch=now)
            cell_status_buckets[row["live_cell_status"]] += 1
        else:
            latest = newest_truth.get(
                (payload.get("canonical_asset_key"), qid))
            latest_payload = (
                latest.semantic_payload if latest is not None else None)
            newest = _newest_ledger_for(
                store, (latest_payload or {}).get("canonical_asset_key"))
            row["live_coverage_state"] = _coverage_state(
                latest_payload,
                cell_source_is_newest=bool(
                    latest_payload is not None and newest is not None
                    and latest_payload.get("source_observation_id")
                    == newest.observation_id
                ),
                now_epoch=now,
            )
            coverage_buckets[row["live_coverage_state"]] += 1
        digests = payload.get("source_ledger_digests")
        if isinstance(digests, Mapping):
            digest_values = tuple(sorted(str(d) for d in digests.values()))
            source_count = len(digest_values)
        elif isinstance(digests, Sequence):
            digest_values = tuple(sorted(str(d) for d in digests))
            source_count = len(digest_values)
        else:
            digest_values = ()
            source_count = 0
        row["rebuild_evidence"] = {
            "source_count": source_count,
            "source_ledger_digests": digest_values,
        }
        by_kind[kind] += 1
        rows.append(row)
    rows.sort(key=lambda r: (
        r["canonical_asset_name"] or "",
        r["observed_at_epoch"],
        r["question_id"] or "",
        r["record_kind"],
    ))
    violations = verify_twin_sources(store)
    return {
        "org_boundary": org,
        "export_kind": "audit",
        "surface": "DT-012 admin export (audit) — derivation-on-read",
        "as_of_epoch": now,
        "rows_total": len(rows),
        "by_record_kind": dict(by_kind),
        "live_cell_status_buckets": dict(cell_status_buckets),
        "live_coverage_buckets": dict(coverage_buckets),
        "verification": {
            "sources_clean": not violations,
            "violations": tuple(violations),
        },
        "execution_authorization": EXECUTION_AUTHORIZATION_NONE,
        "fresh_testing": False,
        "rows": tuple(rows),
    }


def verify_twin_sources(store: Any) -> tuple[str, ...]:
    """Twin-scoped source-reference provenance audit (DT-011).

    Delegates to the whole-store auditor (:func:`asset_memory.verify_derivation_
    sources`) and reports every violation touching a twin record: a truth cell or
    coverage entry whose ``source_ledger_digests`` do not resolve to on-disk
    change-ledger records with MATCHING canonical digests (missing/orphan ref or
    a tampered source). An empty result means every twin projection is
    rebuildable from — and consistent with — its durable sources. Read-only.
    """
    violations = _memory.verify_derivation_sources(store)
    return tuple(
        v for v in violations
        if TWIN_TRUTH_CELL_DERIVATION_RULE_ID in v
        or TWIN_COVERAGE_DERIVATION_RULE_ID in v
    )


def _denied_outcome(*, org_boundary: str, session_ref: str, reason: str,
                    owner: str) -> TwinProjectionOutcome:
    """The FAIL-CLOSED outcome for a denied tenant/owner run (DT-008)."""
    return TwinProjectionOutcome(
        terminal_state="COMPLETED",
        completion_extent=EXTENT_NONE,
        provider_started=False,
        provider_interacted_with_target=False,
        record_count=0,
        record_refs=(),
        assets_projected=0,
        truth_cells_written=0,
        truth_cells_reconciled=0,
        coverage_written=0,
        coverage_reconciled=0,
        questions_covered=0,
        superseded_cells=0,
        org_boundary=str(org_boundary) if org_boundary else "default",
        twin_store_session_ref=session_ref,
        clean=True,
        owner_identity=owner,
        evicted_records=(),
        status_message=reason,
    )


# ---------------------------------------------------------------------------
# Engine.
# ---------------------------------------------------------------------------


def run_twin_projection(
    *,
    session: Any = None,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    record_store: Any,
    org_boundary: str,
    questions: Optional[Any],
    now_epoch: Optional[int] = None,
    entry: Optional[str] = None,
    max_assets: int = DEFAULT_MAX_ASSETS,
    owner: Optional[Any] = None,
    retention_policy: Optional[_memory.MemoryRetentionPolicy] = None,
    truth_cell_ttl_epochs: int = TWIN_TRUTH_CELL_TTL_DEFAULT_EPOCHS,
) -> TwinProjectionOutcome:
    """Run the security-digital-twin projection pass (Phase 13, P13-01).

    The twin reads ONLY the injected durable org-memory store (the caller's own
    owner-scoped store). For every canonical asset with change-ledger records it
    derives, per question, ONE durable truth cell (DT-005) from the asset's
    LATEST source-referenced change-ledger record + ONE durable coverage entry
    (DT-006). No raw observation documents are consumed, no provider launches, no
    probe/scan/execution, no egress, no mutation of the real estate. A
    ``None``/empty context, a cross-owner/cross-org store, or empty questions
    fails closed (``EXTENT_NONE``, nothing written). Replays reconcile (0
    written); a re-derivation of the SAME durable id with changed semantics
    raises ``IntegrityConflictError`` (P12-05 discipline preserved).

    Tenancy (DT-008, P12-06 carry-forward): a keyed ``owner`` may ONLY run
    against that owner's own store — otherwise the engine FAILS CLOSED. Retention
    (DT-010): when ``retention_policy`` is given, expired change-ledger evidence
    is evicted BEFORE this pass derives (with its whole citing closure — twin
    records citing evicted sources are evicted WITH them); identity anchors are
    never evicted.
    """
    evaluated_at = int(now_epoch if now_epoch is not None else time.time())
    org = str(org_boundary) if org_boundary else "default"
    mem_sess_ref = record_store.session_ref
    owner = _memory.memory_owner_identity(owner)

    # DT-008 write-side tenant/ownership gate (fail closed).
    expected_owner_ref = _memory.memory_session_ref(
        org, None if owner == "anonymous" else owner
    )
    if mem_sess_ref != expected_owner_ref:
        denied = (
            "ownership/tenant scoping DENIES store "
            f"{mem_sess_ref!r} for owner {owner!r} (dropped to "
            f"{expected_owner_ref!r}); nothing projected"
        )
        return _denied_outcome(
            org_boundary=org, session_ref=mem_sess_ref,
            reason=denied, owner=owner,
        )

    # DT-010 write-side retention: evict expired evidence (with its citing
    # closure — including twin records that reference evicted sources) BEFORE
    # this pass derives. Identity anchors are never evicted.
    evicted_records: tuple[str, ...] = ()
    if retention_policy is not None:
        evicted_records = _memory.evict_expired_memory(
            record_store, now_epoch=evaluated_at, policy=retention_policy,
        )

    qs = normalize_questions(questions)
    keys = sorted({
        (r.semantic_payload or {}).get("canonical_asset_key")
        for r in record_store.records()
        if r.derivation_rule_id == CHANGE_LEDGER_DERIVATION_RULE_ID
        and (r.semantic_payload or {}).get("canonical_asset_key")
    })
    if max_assets is not None and max_assets > 0:
        keys = keys[: max_assets]

    written_refs: list[str] = []
    truth_cells_written = truth_cells_reconciled = 0
    coverage_written = coverage_reconciled = 0
    superseded_cells = 0
    questions_covered = 0

    for canonical_key in keys:
        state = _memory.latest_known_state(record_store, canonical_key)
        if state is None:
            continue
        source_record = record_store.get(state.prior_observation_id)
        if source_record is None:
            continue
        source_payload = source_record.semantic_payload or {}
        source_digest = canonical_payload_digest(source_record)
        source_auths = tuple(source_payload.get("source_authorities") or ())
        projection_authority = _truth.derived_projection_authority(
            source_auths
        )
        for question in qs:
            decision = derive_twin_truth_cell(
                source=dict(source_payload, _source_observation_id=
                            source_record.observation_id),
                canonical_key=canonical_key,
                org_boundary=org,
                asset_type=str(state.asset_type or ""),
                asset_name=str(state.asset_name or ""),
                canonical_asset_name=str(state.canonical_asset_name or ""),
                question=question,
                evaluated_at_epoch=evaluated_at,
                ttl_epochs=truth_cell_ttl_epochs,
            )
            # Invalidation (DT-011): find the prior durable truth cell for the
            # same (asset, question) from a DIFFERENT source round; the new cell
            # supersedes it and the old one renders superseded on read.
            supersedes = _prior_truth_cell(
                record_store, canonical_key, question.question_id,
                source_record.observation_id,
            )
            decision = replace(
                decision,
                supersedes_observation_id=supersedes,
                source_ledger_digests={
                    source_record.observation_id: source_digest,
                },
            )
            if supersedes is not None:
                superseded_cells += 1
            record = build_twin_truth_cell_record(
                record_store_session_ref=record_store.session_ref,
                execution_ref=execution_ref,
                execution_attempt_id=execution_attempt_id,
                provider_id=PROVIDER_ID,
                adapter_id=ADAPTER_ID,
                provider_version=PROVIDER_VERSION,
                adapter_version=ADAPTER_VERSION,
                normalizer_schema_version="1.0",
                decision=decision,
            )
            if reconcile_derived_record(record_store, record):
                truth_cells_written += 1
                written_refs.append(record.observation_id)
            else:
                truth_cells_reconciled += 1
            questions_covered += 1

            # Durable coverage entry for this (asset, question).
            coverage_decision = _build_coverage_decision(
                record_store=record_store,
                state=state,
                question=question,
                evaluated_at_epoch=evaluated_at,
                ttl_epochs=truth_cell_ttl_epochs,
                projection_authority=projection_authority,
                source_authorities=source_auths,
                latest_truth_cell_id=record.observation_id,
                source_ledger_digests={
                    source_record.observation_id: source_digest,
                },
            )
            coverage = build_twin_coverage_record(
                record_store_session_ref=record_store.session_ref,
                execution_ref=execution_ref,
                execution_attempt_id=execution_attempt_id,
                provider_id=PROVIDER_ID,
                adapter_id=ADAPTER_ID,
                provider_version=PROVIDER_VERSION,
                adapter_version=ADAPTER_VERSION,
                normalizer_schema_version="1.0",
                decision=coverage_decision,
            )
            if reconcile_derived_record(record_store, coverage):
                coverage_written += 1
                written_refs.append(coverage.observation_id)
            else:
                coverage_reconciled += 1

    return TwinProjectionOutcome(
        terminal_state="COMPLETED",
        completion_extent=(
            EXTENT_FULL if questions_covered else EXTENT_NONE
        ),
        provider_started=False,
        provider_interacted_with_target=False,
        record_count=len(written_refs),
        record_refs=tuple(written_refs),
        assets_projected=len(keys),
        truth_cells_written=truth_cells_written,
        truth_cells_reconciled=truth_cells_reconciled,
        coverage_written=coverage_written,
        coverage_reconciled=coverage_reconciled,
        questions_covered=questions_covered,
        superseded_cells=superseded_cells,
        org_boundary=org,
        twin_store_session_ref=mem_sess_ref,
        clean=True,
        owner_identity=owner,
        evicted_records=evicted_records,
        status_message=(
            None if questions_covered else
            "no canonical assets with change-ledger memory under this org"
        ),
    )


def _prior_truth_cell(
    store: Any, canonical_key: str, question_id: str, source_observation_id: str,
) -> Optional[str]:
    """The durable id of the previous truth cell for the same (asset, question)
    when it derived from a DIFFERENT source round (DT-011 invalidation basis)."""
    for rec in store.records():
        if rec.derivation_rule_id != TWIN_TRUTH_CELL_DERIVATION_RULE_ID:
            continue
        p = rec.semantic_payload or {}
        if p.get("canonical_asset_key") != canonical_key:
            continue
        if p.get("question_id") != question_id:
            continue
        if p.get("source_observation_id") != source_observation_id:
            return rec.observation_id
    return None


def _build_coverage_decision(
    *,
    record_store: Any,
    state: Any,
    question: TwinQuestion,
    evaluated_at_epoch: int,
    ttl_epochs: int,
    projection_authority: str,
    source_authorities: tuple[str, ...],
    latest_truth_cell_id: Optional[str],
    source_ledger_digests: Mapping[str, str],
) -> TwinCoverageDecision:
    """Compose the durable coverage entry inputs from the just-derived cell."""
    ttl = int(ttl_epochs)
    observed_at = int(state.observed_at_epoch or 0)
    expired = observed_at + ttl < int(evaluated_at_epoch)
    cell_count = _truth_cell_count(
        record_store, state.canonical_asset_key, question.question_id,
    )
    # Durable state computed with the SAME decision the read surface uses.
    cell_source_is_newest = True  # this pass derives from the asset's newest
    # durable change-ledger record.
    live_answered = bool(latest_truth_cell_id)
    state_value = _coverage_state(
        {
            "stale": expired,
            "expired": expired,
            "tested": bool(state.tested),
        },
        cell_source_is_newest=cell_source_is_newest,
    ) if latest_truth_cell_id else COVERAGE_NEVER
    return TwinCoverageDecision(
        canonical_asset_key=state.canonical_asset_key,
        org_boundary=state.org_boundary,
        asset_type=state.asset_type,
        asset_name=state.asset_name,
        canonical_asset_name=state.canonical_asset_name,
        question=question,
        state=state_value,
        answered=live_answered,
        truth_cell_count=cell_count,
        observed_at_epoch=observed_at,
        evaluated_at_epoch=int(evaluated_at_epoch),
        ttl_epochs=ttl,
        expired=expired,
        stale=expired,
        latest_truth_cell_id=latest_truth_cell_id,
        source_ledger_digests=dict(source_ledger_digests),
        projection_authority=projection_authority,
        source_authorities=source_authorities,
    )


def _truth_cell_count(store: Any, canonical_key: str, question_id: str,
                      ) -> int:
    return sum(
        1
        for rec in store.records()
        if rec.derivation_rule_id == TWIN_TRUTH_CELL_DERIVATION_RULE_ID
        and (rec.semantic_payload or {}).get("canonical_asset_key")
        == canonical_key
        and (rec.semantic_payload or {}).get("question_id") == question_id
    )


# ---------------------------------------------------------------------------
# Certification subject (doc 07 §5) — subject only, certifies nothing.
# ---------------------------------------------------------------------------


def twin_certification_subject() -> dict[str, Any]:
    """Certification SUBJECT DECLARATION for CAP-EXV-TWIN (doc 07 §5).

    A plain DESCRIPTIVE dict (operations + authority envelope + conditions +
    exclusions) that certifies NOTHING: it binds no ledger record, carries no
    status, and never claims CERT. ONLY
    :func:`phase_13_certification.issue_phase_13_certification` may create a
    CERTIFIED record in the append-only certification ledger — the VAL -> CERT
    promotion gate (doc 07 §4): canonical validation against the P13 canonical
    matrix + an APPROVED INDEPENDENT review + an accountable operator sign-off.
    """
    return {
        "capability_id": CAPABILITY_ID,
        "provider_id": PROVIDER_ID,
        "adapter_id": ADAPTER_ID,
        "provider_version": PROVIDER_VERSION,
        "adapter_version": ADAPTER_VERSION,
        "normalizer_schema_version": "1.0.0",
        "operations": [OPERATION_ID],
        "authority_envelope": "derived-security-digital-twin-projection",
        "conditions": [
            "Derivation-only feed & persistence invariant (P13-01, P0-07 / DT-011 / RISK-014): twin records persist ONLY as materialized-DERIVED, source-referenced projections of the P12 organization-memory change-ledger; every truth cell / coverage entry carries source_ledger_digests binding it to its durable change-ledger sources, is rebuildable from them (verify_derivation_sources / verify_twin_sources audit clean), ships a freshness envelope FROZEN at derivation, and never materializes a raw session observation",
            "TRUTH CELLS (DT-005): per (canonical asset, question) truth state + value derived ONLY from the WEAKEST source cell of the asset's LATEST change-ledger record; present/absent/unobserved honest about what was TESTED (TRUTH-7), never synthesized from a coverage gap",
            "Authority envelope (P0-07 / TRUTH-8): projection_authority inherits the WEAKEST source authority and never exceeds 'derived', never 'observed'; estate/dossier/audit aggregates report the most CONSERVATIVE durable cell authority, never a promotion",
            "Freshness from the SOURCE epoch, never the computation instant (DT-012): a projection computed today of an OLD observation renders STALE; a newer source round SUPERSEDES the old durable cell (append-only, read-time invalidation); the READ surface recomputes status/coverage from the latest truth cell + freshest source ledger at the READ instant (derivation-on-read)",
            "Tenant/ownership scoping + client-safe read surface (DT-008/009 carry-forward): the twin engine reads ONLY the caller's OWN owner-scoped org-memory store and FAILS CLOSED otherwise; twin_snapshot/twin_estate/twin_estate_asset/twin_audit_export return exactly None (404-no-oracle) for non-owners / other orgs; a shared asset NAME never grants cross-org access; client projections expose ONLY the per-rule public allow-list — internal canonical keys, durable ids, source digests, session/execution refs are withheld",
            "Estate-wide + admin export (DT-012): twin_estate / twin_estate_asset (whole-org roll-up + per-asset dossier) and twin_audit_export (the admin export/audit of EVERY durable twin projection with LIVE status/coverage at the READ instant + rebuild evidence + an embedded verify_twin_sources verification) — all derivation-on-read, deterministic and complete",
            "TAX-A5 denial (10 §1): every twin record and query-surface object carries execution_authorization='none' and fresh_testing=False — a projected model NEVER implies fresh testing or execution authorization; the engine reads ONLY the durable store: zero provider launch, zero probe/scan/execute, zero network, zero per-session ledger mutation",
            "Never a security finding (10 §1 / P0-07): twin records NEVER render as security findings, never rank, never re-correlate; distinguishable at read time by derivation_rule_id (EXV-TWIN-TRUTH-CELL-1.0 / EXV-TWIN-COVERAGE-1.0)",
        ],
        "exclusions": [
            "Never converts absence into presence, clean, or remediation (TRUTH-7 / NO-synthesis): an untested gap projects the honest unobserved / never state only, and REMOVED/clean requires an explicit TESTED absence",
            "Never raises projection_authority above the weakest source cell and never to 'observed'; estate/dossier/audit aggregates never promote a durable cell authority",
            "Never joins across canonical asset identities or org boundaries (P0-06 cross-tenant DENY); never reads another owner's or another org's store; never returns a projection for a non-owner (404-no-oracle)",
            "Never materializes a raw session observation as a twin cell; never certifies a cell whose source_ledger_digests fail to resolve to matching durable change-ledger records; never accepts a same-id re-derivation with changed semantic inputs (IntegrityConflictError)",
            "Never issues execution authorization or implies fresh testing from any twin record; never renders a twin record as a security finding; never certifies individual organizations, assets, conditions, or findings — only capability/operation + envelope",
        ],
    }


def twin_certification_binding(
        evidence_bundle_digest: Optional[str] = None,
        ) -> CertificationSubject:
    """Frozen certification-subject BINDING for the phase-13 ledger (doc 07 §5).

    Deliberately SEPARATE from :func:`twin_certification_subject` — that is the
    plain DESCRIPTIVE DECLARATION (certifies nothing); this binding is the
    record-level subject that an issued CERT record actually binds to.
    ``adapter_implementation_digest`` is the SHA-256 of the twin implementation
    SOURCE (this module, ``security_twin.py``) COMBINED with the
    demonstrated-conformance evidence bundle digest when issuance supplies one
    (P13-05): a changed twin implementation source OR a changed conformance-
    evidence bundle changes the binding -> ``certification.revalidate`` ->
    INVALIDATED (FX-028) — an old twin CERT claim can never silently outlive
    the implementation content + canonical acceptance evidence it was bound to.
    """
    source = _twin_implementation_source_digest() or ""
    combined = source.encode("utf-8")
    if evidence_bundle_digest:
        combined = combined + b"/" + evidence_bundle_digest.encode("utf-8")
    return CertificationSubject(
        capability_id=CAPABILITY_ID,
        provider_id=PROVIDER_ID,
        provider_version=PROVIDER_VERSION,
        adapter_id=ADAPTER_ID,
        adapter_version=ADAPTER_VERSION,
        operation_contract_digest=_twin_operation_contract_digest(),
        action_profile_digest=_twin_action_profile_digest(),
        truth_ceiling_digest=_twin_truth_ceiling_digest(),
        capability_contract_schema_version="1.0.0",
        adapter_implementation_digest=hashlib.sha256(combined).hexdigest(),
        normalizer_schema_version="1.0.0",
    )


def twin_certification_int_record(
        cert_id: str,
        subject: Optional[CertificationSubject] = None,
        ) -> CertificationRecord:
    """Appendable INT-bound record for the ledger (status UNBOUND, not yet CERT)."""
    return CertificationRecord(
        cert_id=cert_id,
        subject=subject or twin_certification_binding(),
        status=CERTIFICATION_UNBOUND,
    )


def _twin_implementation_source_digest() -> Optional[str]:
    """SHA-256 of this module's own source (the twin implementation a CERT binds).

    The binding is CONTENT-based, so a genuine twin implementation edit —
    COMMITTED or uncommitted in the working tree — changes the source input and
    INVALIDATES; a documentation-only (tracker) commit changes neither
    ``security_twin.py``'s source nor the evidence bundle and never invalidates.
    """
    try:
        source = inspect.getsource(
            inspect.getmodule(_twin_implementation_source_digest))
    except (OSError, TypeError):
        return None
    return hashlib.sha256(source.encode("utf-8")).hexdigest()


def _twin_operation_contract_digest() -> str:
    """Digest over the whole declaration (operations + envelope + ALL invariants).

    The conditions + exclusions ARE the semantic contract of the twin layer, so
    a change to any P13-01..05 invariant changes the operation-contract digest
    (FX-028 detects it even when identity versions are untouched).
    """
    payload = json.dumps(
        twin_certification_subject(), sort_keys=True,
        separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _twin_action_profile_digest() -> str:
    subject = twin_certification_subject()
    payload = json.dumps(
        {"operations": subject["operations"],
         "authority_envelope": subject["authority_envelope"]},
        sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _twin_truth_ceiling_digest() -> str:
    """Digest over the invariants (conditions + exclusions = the truth ceiling)."""
    subject = twin_certification_subject()
    payload = json.dumps(
        {"conditions": subject["conditions"], "exclusions": subject["exclusions"]},
        sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()