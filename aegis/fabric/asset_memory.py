"""CAP-EXV-OSM — Organization security memory, cross-session change ledger (Phase 12).

Phase 12 (canonical roadmap ``12 — ORGANIZATION SECURITY MEMORY``, frozen name) is the
durable, cross-session organization memory: for every authorized asset within the
organization/tenant boundary, a derived projection of what is known, what was observed,
what changed, and what is STILL unknown, accumulated across assessments.

This slice (P12-01 + P12-02 + P12-03 + P12-04 + P12-05 + P12-06 + P12-07) establishes:

- **P12-04 — finding lineage across sessions** (``10_SECURITY_DIGITAL_TWIN_
  REQUIREMENTS.md`` DT-004, SQ-VER-001..010 / SQ-REM-012): the durable
  ``EXV-FINDING-LINEAGE-1.0`` record per (canonical asset identity, condition)
  per TESTED round in which the condition is in that round's tested scope. A
  condition persists with states ``current`` / ``remediated`` / ``regressed`` /
  ``retested`` referencing the PROVING session IDs + observation refs + durable
  observation id of the proving round. Untested coverage gaps emit NO record and
  NEVER imply resolution (REMEDIATED ONLY from an explicit TESTED absence); a
  recurrence never inflates confidence (running WEAKEST authority accumulation,
  cap ``derived``, never ``observed``); the historical freshness envelope is
  frozen at derivation (expired -> stale, never current — 09 §2 rule 3).

- **P12-01 — T2 cross-session correlation join projection**
  (``09_CROSS_DOMAIN_REQUIREMENTS.md`` §2 T2, DT-011): the durable derived correlation
  EDGE between two source sessions over the SAME canonical asset identity under the SAME
  organization/scope boundary. The ``EXV-T2-JOIN-1.0`` record references BOTH source session
  ids + observation refs + explicit observed-at epochs, states HOW they were joined
  (T2 bootstrap conditions), orders them in time on the source-referenced change ledger,
  and ships a freshness envelope (``expired`` -> ``stale``, never current — §2 rule 3).
  Cross-tenant correlation is DENIED by default (§2 rule 1, P0-06): the join pass reads
  ONLY this org's memory store. Per-cell facing statuses: ``STABLE`` / ``CHANGED`` /
  ``INTRODUCED`` / ``RETIRED`` (RETIRED ONLY on the later ledger record's explicit TESTED-
  absence REMOVED) / ``COVERAGE_GAP`` (missing/untested coverage — never remediation, §2
  rule 4; TRUTH-7). The projection inherits the WEAKEST source authority (never above
  ``derived``, never ``observed``).
- **P12-02 — minimum canonical asset identity + organization/scope boundary**
  (``10_SECURITY_DIGITAL_TWIN_REQUIREMENTS.md`` DT-001, P0): a deterministic, secret-safe
  ``canonical_asset_key`` = f(org boundary, asset type, canonical asset name). Every drift
  comparison REQUIRES the SAME canonical asset key — i.e. the same authorized asset under
  the same organization/scope boundary. A same-named asset in a different org boundary is a
  DISTINCT identity and is never joined (``09_CROSS_DOMAIN_REQUIREMENTS.md`` §2 rule 1:
  cross-tenant correlation DENIED by default; P0-06).
- **P12-03 — change/drift ledger with source lineage + explicit observation times**
  (``10`` DT-003 / DT-011, ``09`` §2 T2): per-asset before/after cell deltas that carry the
  source lineage (the deriving source session/observation refs on BOTH sides and HOW they
  were joined — T2: same canonical asset identity + same org boundary) and the EXPLICIT
  observed-at epoch for each side. A delta is:
  ``UNCHANGED`` / ``MODIFIED`` (before/after) / ``INTRODUCED`` / ``REMOVED`` / ``UNOBSERVED``.
- **P12-04 — finding lineage across sessions** (``10`` DT-004): a condition persists with
  states ``current`` / ``remediated`` / ``regressed`` / ``retested`` referencing the PROVING
  session IDs + observation refs (SQ-VER-001..010, SQ-REM-012). Every tested round emits one
  ``EXV-FINDING-LINEAGE-1.0`` record chaining ``prior_lineage_id`` + accumulated
  ``lineage_sessions``; a recurrence never lifts authority (running WEAKEST source, cap
  ``derived``, never ``observed``); coverage gaps emit NO record and are never resolution;
  the freshness envelope is frozen at derivation (expired -> stale, never current).
- **P12-05 — derivation-only feed & persistence invariant** (``10`` DT-011, P0-07; ``09``
  XDOM-014 / RISK-014): twin cells persist ONLY as source-referenced derived projections.
  Every change-ledger / T2-join / finding-lineage record carries ``source_ledger_digests``
  (the durable ids + canonical digests of its source change-ledger entries) — auditable via
  ``verify_derivation_sources`` — is rebuildable from those sources, ships its freshness
  envelope, stays tenant-scoped, and NEVER materializes a raw session copy. Reconciliation
  preserves the FIRST-captured evaluation time and NEVER silently accepts changed semantic
  inputs under the same durable id: re-deriving the same id with different semantics raises
  ``IntegrityConflictError`` (``records.reconcile_derived_record``) — changed inputs produce
  a distinct identity (content-bearing derivation keys) or that integrity conflict, never a
  silent acceptance. Out-of-order ingestion of a NEW EARLIER round (a backfill) is
  legitimate and SUPPORTED: it derives its OWN distinct revision while previously-established
  lineage records whose chain it would re-baseline are PRESERVED (frozen at their FIRST
  derivation, never rewritten) — ``IntegrityConflictError`` stays reserved for incompatible
  payloads claiming the SAME existing durable identity. Remediation is grounded in a
  PREVIOUSLY-ESTABLISHED finding:
  ``remediation_conditions`` names exactly the conditions proven absent by an explicit
  TESTED retest that removed them (``remediation_grounded``) — the mere ABSENCE of a
  generic/unestablished asset cell is never remediation.
- **P12-06 — tenant/ownership scoping + redaction + retention** (``10`` DT-008/DT-009/
  DT-010/DT-011, RISK-014/XDOM-014): (1) the org-memory store is OWNER-SCOPED
  (DT-008) — anonymous memory keeps the legacy shared ``session:orgmem:<org>`` ref;
  a keyed identity resolves to ``session:orgmem:<org>:<owner>`` and the engine
  FAILS CLOSED unless it is handed that owner's store (never the shared/anonymous
  store), so a non-owner structurally CANNOT address or observe another tenant's
  twin (404-no-oracle; access identity-scoped EXACTLY like session ownership).
  (2) Redaction at write AND read (DT-009) — every declared observation is
  deterministically REDACTED before derivation: secret-like cell KEYS
  (``api_key``-family) and secret-shaped cell VALUES / note text are replaced by
  the ``***`` mask, so the twin never stores a raw credential; the read surface
  is ``client_memory_projection``, which never exposes internal fabric fields
  (session/execution refs, provider/mesh ids, source observation refs + durable
  ids, digests, internal linkage ids), with ``owner_memory_snapshot`` returning
  exactly ``None`` for anyone who cannot address their own store (no oracle).
  (3) Retention (DT-010) — ``MemoryRetentionPolicy`` + explicit
  ``evict_expired_memory`` evict expired change-ledger evidence TOGETHER WITH its
  transitive citing closure (T2 joins + finding lineage + later ledgers), so the
  twin never holds orphan data and identity anchors are never evicted; the engine
  honors ``retention_policy`` as the configurable expiry hook.
- **P12-07 — certification of the correlation + memory layer** (doc ``07_CAPABILITY_
  CERTIFICATION_MODEL.md`` §2/§4/§5, WAVE-4 §7 "Certify"): the SUBJECT DECLARATION
  (``asset_memory_certification_subject``) is a plain dict that certifies NOTHING;
  the record-level binding is separate (``asset_memory_certification_binding``), and a
  CERT record exists ONLY through ``phase_12_certification.issue_phase_12_certification``,
  which REQUIRES canonical validation of demonstrated conformance evidence (bound to the
  ACTUAL TESTED CODE revision + evidence bundle) + an APPROVED independent review by
  someone other than the implementer + operator sign-off before the append-only ledger
  is touched. A changed implementation source (committed OR uncommitted) OR changed
  conformance evidence changes the binding digest -> ``revalidate`` -> INVALIDATED
  (FX-028); a documentation-only tracker commit changes neither input and never
  invalidates. Certifications issued with fixture reviewer/sign-off identities are
  DEMONSTRATION-ONLY — production certification of the layer remains PENDING.
  Phase-closure obligations are verified too: retention MAY remove NEWER dependent
  records (the citing closure goes with the expired evidence) and retained identity
  anchors carry NO content the retention policy requires deleting
  (``identity_anchors_retention_clean``).
- **Absence is NEVER evidence of remediation**: a cell is classified ``REMOVED`` ONLY when
  the current observation is ``tested`` AND the cell is explicitly in its ``tested_cells``
  AND the cell is absent from its observed cells. Missing or untested data — a round that
  did not test, a cell not in ``tested_cells``, a field the radar never probed — ALWAYS
  yields ``UNOBSERVED`` and NEVER ``REMOVED`` (``10`` §4 "no synthesis path": the memory
  contains no algorithm that converts absence into a finding, and absence is not
  remediation; TRUTH-7). ``remediation_evidence`` is True ONLY when at least one REMOVED
  delta was derived from an explicit TESTED absence.

Truth/authority doctrine (P0-07, DT-011):
- Records persist ONLY as **materialized-DERIVED, source-referenced projections**:
  ``projection_authority`` is ``truth_state.derived_projection_authority(...)`` — never above
  ``derived``, never ``observed``; inferred from the WEAKEST source cell (TRUTH-8 /
  ``09`` §2 rule 4). Declared observation documents default to hypothesis-tier authority.
- Durable, deterministic, replay-idempotent derived records; NEVER security findings; NEVER
  rankable/re-correlatable input; distinguishable at read time by ``derivation_rule_id``
  (``EXV-ASSET-IDENTITY-1.0`` / ``EXV-CHANGE-LEDGER-1.0`` / ``EXV-T2-JOIN-1.0`` /
  ``EXV-FINDING-LINEAGE-1.0``).
- The engine reads ONLY the injected, DECLARED observation documents + the org memory
  store. Zero egress, no provider launch, no probe, no scan, no execution, no mutation of
  the per-session ledgers (in per-session ledgers stay append-only, ``09`` §2 rule 2). A
  session without a declared memory context, or with an empty/invalid context, fails
  closed (``EXTENT_NONE``, nothing persisted).
"""

from __future__ import annotations

import hashlib
import inspect
import json
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping, Optional

from aegis.fabric.records import (
    CHANGE_LEDGER_DERIVATION_RULE_ID,
    ASSET_IDENTITY_DERIVATION_RULE_ID,
    T2_JOIN_DERIVATION_RULE_ID,
    FINDING_LINEAGE_DERIVATION_RULE_ID,
    TWIN_TRUTH_CELL_DERIVATION_RULE_ID,
    TWIN_COVERAGE_DERIVATION_RULE_ID,
    CLASS_TARGET_OBSERVATION,
    KIND_POSITIVE,
    MODE_AUTHORITATIVE_FABRIC,
    RECORD_COMMITMENT_DURABLE,
    ObservationRecord,
    canonical_payload_digest,
    derive_observation_id,
    reconcile_derived_record,
)
from aegis.fabric import truth_state as _truth_state
from aegis.fabric.certification import (
    CERTIFICATION_UNBOUND,
    CertificationRecord,
    CertificationSubject,
)
from aegis.fabric.types import EXTENT_FULL, EXTENT_NONE

# Capability/operation identity (conduit registration convention).
OPERATION_ID = "OP-EXV-OSM"
CAPABILITY_ID = "CAP-EXV-OSM"
PROVIDER_ID = "PROV-EXV-OSM"
ADAPTER_ID = "ADP-EXV-OSM"
PROVIDER_VERSION = "1.0.0"
ADAPTER_VERSION = "1.0.0"

# Record-type payload markers.
MEMORY_RECORD_TYPE_IDENTITY = "ORGANIZATION_MEMORY_ASSET_IDENTITY"
MEMORY_RECORD_TYPE_LEDGER = "ORGANIZATION_MEMORY_CHANGE_LEDGER"
MEMORY_RECORD_TYPE_T2_JOIN = "ORGANIZATION_MEMORY_T2_JOIN"
MEMORY_RECORD_TYPE_FINDING_LINEAGE = "ORGANIZATION_MEMORY_FINDING_LINEAGE"

# ---------------------------------------------------------------------------
# Steel-cut vocabulary.
# ---------------------------------------------------------------------------
DELTA_UNCHANGED = "UNCHANGED"
DELTA_MODIFIED = "MODIFIED"
DELTA_INTRODUCED = "INTRODUCED"
DELTA_REMOVED = "REMOVED"
DELTA_UNOBSERVED = "UNOBSERVED"
DELTA_KINDS = frozenset({
    DELTA_UNCHANGED, DELTA_MODIFIED, DELTA_INTRODUCED,
    DELTA_REMOVED, DELTA_UNOBSERVED,
})

# Finding-lineage persistence states (DT-004 / SQ-VER-001..010 / SQ-REM-012):
# a condition persists with exactly these states, and every state references
# the PROVING session id + observation ref + durable observation id of the
# round that proved it.
CONDITION_STATE_CURRENT = "current"
CONDITION_STATE_RETESTED = "retested"
CONDITION_STATE_REMEDIATED = "remediated"
CONDITION_STATE_REGRESSED = "regressed"
CONDITION_STATES = frozenset({
    CONDITION_STATE_CURRENT, CONDITION_STATE_RETESTED,
    CONDITION_STATE_REMEDIATED, CONDITION_STATE_REGRESSED,
})

# Authority defaults for DECLARED observation documents (conservative; never
# ``observed`` by default — a declared document is a hypothesis-tier feed until
# the owning session establishes observed truth).
SOURCE_AUTHORITY_DEFAULT = "hypothesis"

# Canonical join basis (09 §2 rule T2).
JOIN_BASIS_T2 = (
    "T2 (09 ss2): same canonical asset identity + same org boundary; "
    "provenance intact both sides; freshness within the projection envelope; "
    "temporal reasoning explicit (before/after on the source-referenced change ledger)"
)

# Explicit T2 join-basis text for the cross-session join projection (P12-01).
JOIN_BASIS_T2_CROSS_SESSION = (
    "T2 (09 ss2): joined ONLY because the SAME canonical asset identity "
    "(DT-001) exists AND both observations share the same tenant/org boundary; "
    "provenance intact on BOTH sides (both source session/observation refs + "
    "explicit observed-at epochs preserved); temporal reasoning explicit "
    "(before/after on the source-referenced change ledger, DT-003); freshness "
    "within the projection envelope; a different org or a missing canonical "
    "identity NEVER joins (cross-tenant DENIED by default, rule 1, P0-06)"
)

# Cross-session per-cell facing statuses in a T2 join projection (P12-01).
JOIN_CELL_STABLE = "STABLE"
JOIN_CELL_CHANGED = "CHANGED"
JOIN_CELL_INTRODUCED = "INTRODUCED"
JOIN_CELL_RETIRED = "RETIRED"
JOIN_CELL_COVERAGE_GAP = "COVERAGE_GAP"
JOIN_CELL_KINDS = frozenset({
    JOIN_CELL_STABLE, JOIN_CELL_CHANGED, JOIN_CELL_INTRODUCED,
    JOIN_CELL_RETIRED, JOIN_CELL_COVERAGE_GAP,
})

# Default freshness-envelope size for T2 join projections (DT-011: a projection
# ships a freshness envelope; an expired envelope renders the projection stale,
# never current — 09 §2 rule 3). Overridable per engine run for tests.
T2_JOIN_TTL_DEFAULT_EPOCHS = 30 * 86400

# Default freshness-envelope size for finding-lineage records (DT-004): the
# envelope is FROZEN at derivation — a replay can reconcile the record but can
# never resurrect an expired/stale envelope. Overridable per engine run.
FINDING_LINEAGE_TTL_DEFAULT_EPOCHS = 30 * 86400

DEFAULT_MAX_OBSERVATIONS = 200

# Default change-ledger retention window (DT-010): a change-ledger record whose
# ``observed_at_epoch + ledger_ttl`` has passed is ELIGIBLE for evidence
# eviction (with its whole citing closure). Identity anchors are NEVER evicted.
# Overridable per call via MemoryRetentionPolicy.
MEMORY_LEDGER_TTL_DEFAULT_EPOCHS = 365 * 86400

# Write-side redaction mask (DT-009): the twin never stores a raw credential —
# secret-like cell KEYS and secret-shaped cell VALUES / note text are replaced
# by this deterministic mask BEFORE derivation, so replays reconcile and the
# read surface cannot yield a secret.
MEMORY_REDACTION_MASK = "***"

# Secret-like cell KEYS (substring match on the lower-cased key).
_MEMORY_SECRET_KEYS = (
    "api_key", "api_token", "access_key", "access_token", "secret", "secret_key",
    "client_secret", "password", "passwd", "credential", "authorization",
    "private_key", "session_key", "session_token", "cookie", "bearer",
)

# Secret-shaped VALUES: known credential prefixes, JWT triples, or long
# high-entropy runs. A value that matches is a likely secret, never a twin cell.
_MEMORY_SECRET_VALUE_RE = re.compile(
    r"(?i)(?:(?:sk|pk|rk)-[a-z0-9]{16,}|gh[pousr]_[a-z0-9]{16,}|"
    r"xox[baprs]-[a-z0-9-]{16,}|AKIA[0-9A-Z]{16}|"
    r"eyJ[A-Za-z0-9_]{8,}\.[A-Za-z0-9_]{8,}\.[A-Za-z0-9_-]+)"
    r"|[A-Za-z0-9+/=_.-]{40,}"
)


def canonical_asset_name(value: Any) -> str:
    """Deterministic canonical form of an asset name (DT-001 normalized name).

    Lower-cased, whitespace-collapsed. Used ONLY inside the identity digest —
    the original declared name is preserved verbatim in the payload.
    """
    text = re.sub(r"\s+", " ", str(value or "")).strip().lower()
    return text


def canonical_asset_key(*, org_boundary: str, asset_type: str,
                        asset_name: Any) -> str:
    """Deterministic, secret-safe canonical asset identity (DT-001/P12-02).

    The canonical identity is bound to (organization/scope boundary, asset type,
    canonical asset name). A same-named asset under a different org boundary is a
    DISTINCT canonical identity and can never be joined into the same drift
    comparison (cross-tenant DENY by default, ``09`` §2 rule 1, P0-06).
    """
    basis = json.dumps(
        {
            "org_boundary": str(org_boundary) if org_boundary is not None else "",
            "asset_type": str(asset_type or "").strip().lower(),
            "asset_name": canonical_asset_name(asset_name),
        },
        sort_keys=True,
    )
    digest = hashlib.sha256(basis.encode("utf-8")).hexdigest()
    return f"asset:{digest[:24]}"


def _observation_identity_digest(*, org_boundary: str,
                                 asset_type: str, asset_name: Any,
                                 observed_at_epoch: int, tested: bool,
                                 tested_cells: tuple[str, ...],
                                 cells: Mapping[str, Any],
                                 source_session_ref: Optional[str],
                                 source_observation_ref: Optional[str],
                                 note: Optional[str]) -> str:
    """Deterministic digest of the persisted drift carriers (P12-03).

    Identity-bearing: any persisted change — a later observed-at epoch, a changed
    post-round known state (a different cell value this round tested, a TESTED
    absence that dropped a cell, a different prior), a different tested set, a
    different source ref — derives a DISTINCT durable change-ledger identity; an
    exact replay against the same memory store derives the SAME identity and
    reconciles (0 written, prior payload preserved byte-identical). Canonical-json
    ordered; never leaks secrets. ``cells`` is the POST-ROUND known state, so a
    replay is deterministic (the prior derivation is itself deterministic) while
    any real drift outcome is always observable as a distinct record.
    """
    basis = json.dumps(
        {
            "canonical_asset_key": canonical_asset_key(
                org_boundary=org_boundary, asset_type=asset_type,
                asset_name=asset_name,
            ),
            "observed_at_epoch": int(observed_at_epoch),
            "tested": bool(tested),
            "tested_cells": sorted(tested_cells),
            "cells": dict(cells),
            "source_session_ref": source_session_ref,
            "source_observation_ref": source_observation_ref,
            "note": note,
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(basis.encode("utf-8")).hexdigest()[:24]


# ---------------------------------------------------------------------------
# Decisions.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CellDelta:
    """One per-cell drift claim between the prior known state and the current
    observation (P12-03). ``observed`` is True only when the current round
    actually tested the cell."""

    cell: str
    kind: str
    before: Any = None
    after: Any = None
    observed: bool = False


@dataclass(frozen=True)
class AssetIdentityDecision:
    """The canonical identity anchored for ONE asset (P12-02, DT-001).

    Immutable once durable: written on first-seen only, replay reconciles it,
    and the identity itself never changes (the observed-at epochs of later rounds
    live on the change-ledger records, never here).
    """

    canonical_asset_key: str
    org_boundary: str
    asset_type: str
    asset_name: str
    canonical_asset_name: str
    first_observed_at_epoch: int
    source_observation_ref: Optional[str]
    source_session_ref: Optional[str]
    input_refs: tuple[str, ...]
    note: str


@dataclass(frozen=True)
class ChangeLedgerDecision:
    """The drift adjudication for ONE observation of ONE authorized asset
    (P12-03): per-cell deltas over source lineage with explicit observed-at
    epochs on both sides."""

    canonical_asset_key: str
    org_boundary: str
    asset_type: str
    asset_name: str
    canonical_asset_name: str
    observed_at_epoch: int
    memory_evaluated_at_epoch: int
    tested: bool
    tested_cells: tuple[str, ...]
    cells_state: Mapping[str, Any]
    deltas: tuple[CellDelta, ...]
    remediation_evidence: bool
    projection_authority: str
    source_authorities: tuple[str, ...]
    prior_observation_id: Optional[str]
    prior_observed_at_epoch: Optional[int]
    source_session_ref: Optional[str]
    source_observation_ref: Optional[str]
    input_refs: tuple[str, ...]
    note: str
    source_ledger_digests: tuple[tuple[str, str], ...] = ()
    remediation_conditions: tuple[str, ...] = ()
    remediation_grounded: bool = False


@dataclass(frozen=True)
class T2JoinDecision:
    """One durable T2 cross-session correlation join projection (P12-01, DT-011).

    Derives the correlation EDGE between two source sessions over the SAME
    canonical asset identity under the SAME organization/scope boundary: the
    record references BOTH source session ids + observation refs + explicit
    observed-at epochs, states HOW they were joined (T2 bootstrap conditions),
    orders them in time (before/after on the source-referenced change ledger),
    and ships a freshness envelope. The projection inherits the WEAKEST source
    authority (never above ``derived``, never ``observed``); missing/untested
    coverage is NEVER remediation (COVERAGE_GAP, RETIRED only on an explicit
    TESTED absence already evidenced by the later change-ledger record).
    """

    canonical_asset_key: str
    org_boundary: str
    asset_type: str
    asset_name: str
    canonical_asset_name: str
    earlier_observation_id: str
    earlier_source_session_ref: str
    earlier_source_observation_ref: Optional[str]
    earlier_observed_at_epoch: int
    later_observation_id: str
    later_source_session_ref: str
    later_source_observation_ref: Optional[str]
    later_observed_at_epoch: int
    cells: tuple[tuple[str, str, Any, Any], ...]   # (cell, status, earlier, later)
    coverage_from_epoch: int
    coverage_to_epoch: int
    evaluated_at_epoch: int
    ttl_epochs: int
    expired: bool
    projection_authority: str
    source_authorities: tuple[str, ...]
    input_refs: tuple[str, ...]
    source_ledger_digests: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class FindingLineageDecision:
    """One durable finding-lineage claim for a condition of an authorized asset
    (P12-04, DT-004 / SQ-VER-001..010 / SQ-REM-012).

    One record per (canonical asset identity, condition) per TESTED round in
    which the condition is in that round's tested scope: the condition persists
    with an explicit state (``current`` / ``remediated`` / ``regressed`` /
    ``retested``) and the record references the PROVING session id + observation
    ref + durable observation id of THIS proving round, walks the chain through
    time (``prior_lineage_key`` -> ``prior_lineage_id``, accumulated
    ``lineage_sessions``), and carries the running WEAKEST projection authority
    (a recurrence never lifts it — cap ``derived``, never ``observed``) over the
    accumulated source authorities. An untested coverage gap emits NO record and
    never implies resolution (REMEDIATED ONLY from an explicit TESTED absence).
    The freshness envelope is frozen at derivation (``expired`` -> ``stale``,
    never current).
    """

    canonical_asset_key: str
    org_boundary: str
    asset_type: str
    asset_name: str
    canonical_asset_name: str
    condition: str
    state: str
    proving_session_ref: Optional[str]
    proving_observation_ref: Optional[str]
    proving_observation_id: str
    prior_lineage_key: Optional[str]
    prior_state: Optional[str]
    observed_at_epoch: int
    coverage_from_epoch: int
    coverage_to_epoch: int
    evaluated_at_epoch: int
    ttl_epochs: int
    expired: bool
    recurring: bool
    lineage_sessions: tuple[str, ...]
    projection_authority: str
    source_authorities: tuple[str, ...]
    input_refs: tuple[str, ...]
    source_ledger_digests: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class AssetMemoryOutcome:
    """App-path outcome for OP-EXV-OSM (conduit convention)."""

    terminal_state: str
    completion_extent: str
    provider_started: bool
    provider_interacted_with_target: bool
    record_count: int
    record_refs: tuple[str, ...]
    assets_evaluated: int
    identity_written: int
    identity_reconciled: int
    ledger_written: int
    ledger_reconciled: int
    skipped_observations: int
    delta_counts: Mapping[str, int]
    unobserved_cells: int
    remediation_evidence: bool
    org_boundary: str
    memory_store_session_ref: str
    can_identify_same_asset_only: bool     # always True: drift requires same canonical identity
    clean: bool
    t2_join_written: int = 0
    t2_join_reconciled: int = 0
    finding_lineage_written: int = 0
    finding_lineage_reconciled: int = 0
    owner_identity: str = "anonymous"          # DT-008 owning identity of this run
    evicted_records: tuple[str, ...] = ()      # DT-010 evidence-eviction cascade
    status_message: Optional[str] = None


# ---------------------------------------------------------------------------
# Pure cell-delta classification.
# ---------------------------------------------------------------------------


def classify_cell_delta(
    cell: str,
    prior_value: Any,
    *,
    prior_present: bool,
    current_tested: bool,
    current_cells: Mapping[str, Any],
    current_tested_cells: tuple[str, ...],
) -> CellDelta:
    """Deterministic per-cell drift claim (P12-03 absence discipline).

    ``REMOVED`` is possible ONLY when the current round actually tested the cell
    (``current_tested`` and the cell in ``tested_cells``) and the cell is absent
    from the current observed cells — an explicit TESTED absence. Everything else
    — a round that did not test, a cell not in ``tested_cells``, an untested gap —
    is ``UNOBSERVED`` and is NEVER ``REMOVED``: missing or untested data can
    never be evidence of remediation.
    """
    if not current_tested or cell not in set(current_tested_cells):
        return CellDelta(cell=cell, kind=DELTA_UNOBSERVED, observed=False)
    present_now = cell in current_cells
    value_now = current_cells.get(cell)
    if not present_now:
        if prior_present:
            return CellDelta(
                cell=cell, kind=DELTA_REMOVED, before=prior_value,
                after=None, observed=True,
            )
        return CellDelta(cell=cell, kind=DELTA_UNCHANGED, observed=True)
    if not prior_present:
        return CellDelta(
            cell=cell, kind=DELTA_INTRODUCED, before=None, after=value_now,
            observed=True,
        )
    if prior_value == value_now:
        return CellDelta(
            cell=cell, kind=DELTA_UNCHANGED, before=prior_value,
            after=value_now, observed=True,
        )
    return CellDelta(
        cell=cell, kind=DELTA_MODIFIED, before=prior_value,
        after=value_now, observed=True,
    )


def compute_deltas(
    *,
    prior_cells_state: Mapping[str, Any],
    current_tested: bool,
    current_cells: Mapping[str, Any],
    current_tested_cells: tuple[str, ...],
) -> tuple[tuple[CellDelta, ...], Mapping[str, Any], int]:
    """Compute the ordered per-cell deltas + the post-round known state.

    Returns (deltas, cells_state_after, unobserved_count). The post-round known
    state keeps every prior known cell (unobserved cells stay KNOWN — memory is
    never lost by not re-testing) except cells this round TESTED as absent
    (``REMOVED``); current tested-present cells overwrite the known value.
    Untested current cells are NEVER added to the known state.
    """
    tested_set = frozenset(current_tested_cells) if current_tested else frozenset()
    ordered = sorted(set(prior_cells_state) | tested_set)
    deltas: list[CellDelta] = []
    removed: set[str] = set()
    for cell in ordered:
        prior_present = cell in prior_cells_state
        delta = classify_cell_delta(
            cell,
            prior_cells_state.get(cell),
            prior_present=prior_present,
            current_tested=current_tested,
            current_cells=current_cells,
            current_tested_cells=current_tested_cells,
        )
        if delta.kind == DELTA_REMOVED:
            removed.add(cell)
        deltas.append(delta)
    cells_state_after: dict[str, Any] = {
        cell: value
        for cell, value in prior_cells_state.items()
        if cell not in removed
    }
    for cell in sorted(tested_set):
        if cell in current_cells:
            cells_state_after[cell] = current_cells[cell]
    unobserved = sum(1 for d in deltas if d.kind == DELTA_UNOBSERVED)
    return tuple(deltas), cells_state_after, unobserved


# ---------------------------------------------------------------------------
# Record builders.
# ---------------------------------------------------------------------------


def build_asset_identity_record(
    *,
    record_store_session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    provider_id: str,
    adapter_id: str,
    provider_version: str,
    adapter_version: str,
    normalizer_schema_version: str,
    decision: AssetIdentityDecision,
) -> ObservationRecord:
    """Build a durable EXV-ASSET-IDENTITY-1.0 canonical-identity record (P12-02).

    Identity is the canonical asset key itself (plus the identity anchor), so the
    SAME authorized asset reconciles to ONE immutable identity record; the
    per-round observation times live on the change-ledger records, never here.
    The record is a materialized-DERIVED projection (authority ``derived``) that
    never renders as a security finding.
    """
    observation_id = derive_observation_id(
        session_ref=record_store_session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=KIND_POSITIVE,
        producer_id=provider_id,
        producer_version=provider_version,
        local_record_key=(
            f"asset-identity:{decision.canonical_asset_key}:identity-anchor"
        ),
    )
    payload: dict[str, Any] = {
        "record_type": MEMORY_RECORD_TYPE_IDENTITY,
        "canonical_asset_key": decision.canonical_asset_key,
        "org_boundary": decision.org_boundary,
        "asset_type": decision.asset_type,
        "asset_name": decision.asset_name,
        "canonical_asset_name": decision.canonical_asset_name,
        "first_observed_in_memory_at_epoch": decision.first_observed_at_epoch,
        "memory_store_session_ref": record_store_session_ref,
        "projection_authority": "derived",
        "source_authorities": [SOURCE_AUTHORITY_DEFAULT],
        "never_a_finding": True,
        "auto_promoted": False,
        "possible_attack_path": False,
        "execution_selection": False,
        "would_execute_here": False,
        "note": decision.note,
    }
    return ObservationRecord(
        observation_id=observation_id,
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=KIND_POSITIVE,
        observed_at_utc=datetime.fromtimestamp(
            max(int(decision.first_observed_at_epoch), 0),
            tz=timezone.utc,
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
        input_refs=decision.input_refs,
        evidence_refs=decision.input_refs or (decision.canonical_asset_key,),
        truth_authority_ceiling="derived",
        derivation_rule_id=ASSET_IDENTITY_DERIVATION_RULE_ID,
        semantic_payload=payload,
    )


def build_change_ledger_record(
    *,
    record_store_session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    provider_id: str,
    adapter_id: str,
    provider_version: str,
    adapter_version: str,
    normalizer_schema_version: str,
    decision: ChangeLedgerDecision,
) -> ObservationRecord:
    """Build a durable EXV-CHANGE-LEDGER-1.0 drift record (P12-03).

    Identity is the canonical asset key + the digest of EVERY declared
    observation carrier, so an exact replay reconciles (0 written), a later
    observation of the same asset (new observed-at epoch / changed cells /
    changed source ref) derives a DISTINCT durable record, and a different
    canonical asset can NEVER share an id — drift always refers to the same
    authorized asset under the same org boundary. Authority is the weakest
    source projection authority (never above ``derived``); the record never
    renders as a security finding.
    """
    observation_id = derive_observation_id(
        session_ref=record_store_session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=KIND_POSITIVE,
        producer_id=provider_id,
        producer_version=provider_version,
        local_record_key=(
            f"change-ledger:{decision.canonical_asset_key}:"
            f"{_observation_identity_digest(
                org_boundary=decision.org_boundary,
                asset_type=decision.asset_type,
                asset_name=decision.asset_name,
                observed_at_epoch=decision.observed_at_epoch,
                tested=decision.tested,
                tested_cells=decision.tested_cells,
                cells=decision.cells_state,
                source_session_ref=decision.source_session_ref,
                source_observation_ref=decision.source_observation_ref,
                note=decision.note,
            )}"
        ),
    )
    delta_payload = [
        {
            "cell": d.cell,
            "kind": d.kind,
            "before": d.before,
            "after": d.after,
            "observed": d.observed,
        }
        for d in decision.deltas
    ]
    delta_counts: dict[str, int] = {kind: 0 for kind in DELTA_KINDS}
    for d in decision.deltas:
        delta_counts[d.kind] += 1
    payload: dict[str, Any] = {
        "record_type": MEMORY_RECORD_TYPE_LEDGER,
        "canonical_asset_key": decision.canonical_asset_key,
        "org_boundary": decision.org_boundary,
        "asset_type": decision.asset_type,
        "asset_name": decision.asset_name,
        "canonical_asset_name": decision.canonical_asset_name,
        "observed_at_epoch": decision.observed_at_epoch,
        "memory_evaluated_at_epoch": decision.memory_evaluated_at_epoch,
        "tested": decision.tested,
        "tested_cells": sorted(decision.tested_cells),
        "cells_state": dict(decision.cells_state),
        "deltas": delta_payload,
        "delta_counts": delta_counts,
        "remediation_evidence": decision.remediation_evidence,
        "remediation_conditions": sorted(decision.remediation_conditions),
        "remediation_grounded": decision.remediation_grounded,
        "source_ledger_digests": dict(decision.source_ledger_digests),
        "no_remediation_inference_from_absence": True,
        "projection_authority": decision.projection_authority,
        "source_authorities": sorted(decision.source_authorities),
        "source_lineage": {
            "join_basis": JOIN_BASIS_T2,
            "prior_observation_id": decision.prior_observation_id,
            "prior_observed_at_epoch": decision.prior_observed_at_epoch,
            "current_source_session_ref": decision.source_session_ref,
            "current_source_observation_ref": decision.source_observation_ref,
        },
        "never_a_finding": True,
        "auto_promoted": False,
        "possible_attack_path": False,
        "execution_selection": False,
        "would_execute_here": False,
        "note": decision.note,
    }
    return ObservationRecord(
        observation_id=observation_id,
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=KIND_POSITIVE,
        observed_at_utc=datetime.fromtimestamp(
            int(decision.observed_at_epoch),
            tz=timezone.utc,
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
        input_refs=decision.input_refs,
        evidence_refs=decision.input_refs or (decision.canonical_asset_key,),
        truth_authority_ceiling=decision.projection_authority,
        derivation_rule_id=CHANGE_LEDGER_DERIVATION_RULE_ID,
        semantic_payload=payload,
    )


# ---------------------------------------------------------------------------
# Memory-store helpers.
# ---------------------------------------------------------------------------


def memory_owner_identity(principal: Any) -> str:
    """Normalize a caller identity for owner-scoped memory (DT-008).

    ``None`` or an empty/whitespace identity is the shared ``anonymous`` owner.
    ``anonymous`` deliberately retains the LEGACY shared-org store so earlier
    phases and tests stay byte-compatible; every other value is a keyed identity
    whose twin data is OWNER-SCOPED and cannot be addressed by anyone else.
    """
    if principal is None:
        return "anonymous"
    text = str(principal).strip()
    return "anonymous" if not text else text


def memory_session_ref(org_boundary: str,
                       principal: Optional[Any] = None) -> str:
    """The org memory store's session ref (DT-008 tenant/ownership scoping).

    Anonymous memory (no keyed principal) keeps the LEGACY shared-org ref
    ``session:orgmem:<org>`` for byte compatibility with earlier phases. A
    keyed identity resolves to an OWNER-SCOPED ref ``session:orgmem:<org>:<owner>``
    so a different owner structurally CANNOT address — let alone read or write —
    another tenant's twin (no cross-owner oracle; the 404-no-oracle ownership
    scoping lives in the ref space itself, and a shared asset NAME never grants
    access across organizations because the canonical identity is bound to the
    org boundary, DT-001).
    """
    safe = canonical_asset_name(org_boundary) or "default"
    owner = memory_owner_identity(principal)
    if owner == "anonymous":
        return f"session:orgmem:{safe}"
    return f"session:orgmem:{safe}:{owner}"


def redact_memory_observation(obs: Mapping[str, Any]) -> dict[str, Any]:
    """Write-side redactor (DT-009): scrub secrets from ONE declared observation.

    Returns a NEW document; never mutates the caller's dict. Secret-like cell
    KEYS and secret-shaped VALUES (cells and ``note``) are replaced by the
    deterministic ``MEMORY_REDACTION_MASK`` BEFORE derivation, so a raw
    credential cannot enter identity / change-ledger / T2-join /
    finding-lineage records or their projections. ``redacted=True`` marks any
    document that was actually masked. Deterministic and replay-idempotent.
    """
    out = dict(obs)
    masked = False
    cells = out.get("cells")
    if isinstance(cells, dict) and cells:
        new_cells = dict(cells)
        for key, value in list(new_cells.items()):
            lowered = str(key).lower()
            secret_shaped = bool(
                any(pat in lowered for pat in _MEMORY_SECRET_KEYS)
                or _MEMORY_SECRET_VALUE_RE.search(str(value))
            )
            if secret_shaped:
                new_cells[key] = MEMORY_REDACTION_MASK
                masked = True
        out["cells"] = new_cells
    note = out.get("note")
    if isinstance(note, str) and _MEMORY_SECRET_VALUE_RE.search(note):
        out["note"] = MEMORY_REDACTION_MASK
        masked = True
    if masked:
        out["redacted"] = True
    return out


# Read-side allowed fields per derivation rule (DT-009 read redaction): PUBLIC
# memory facts only — internal fabric fields (session/execution refs,
# provider/mesh ids, source observation refs + durable ids, canonical digests,
# internal linkage ids) NEVER reach a client surface.
_READ_ALLOWED_FIELDS: dict[str, frozenset[str]] = {
    ASSET_IDENTITY_DERIVATION_RULE_ID: frozenset({
        "org_boundary", "asset_type", "asset_name", "canonical_asset_name",
        "first_observed_in_memory_at_epoch", "projection_authority",
        "source_authorities", "never_a_finding", "note",
    }),
    CHANGE_LEDGER_DERIVATION_RULE_ID: frozenset({
        "org_boundary", "asset_type", "asset_name", "canonical_asset_name",
        "observed_at_epoch", "tested", "tested_cells", "cells_state", "deltas",
        "delta_counts", "remediation_evidence", "remediation_conditions",
        "remediation_grounded", "projection_authority", "source_authorities",
        "source_lineage", "no_remediation_inference_from_absence",
        "never_a_finding", "note",
    }),
    T2_JOIN_DERIVATION_RULE_ID: frozenset({
        "org_boundary", "asset_type", "asset_name", "canonical_asset_name",
        "coverage_from_epoch", "coverage_to_epoch", "expired", "stale",
        "projection_authority", "source_authorities", "cells",
        "remediation_evidence", "no_remediation_inference_from_absence",
        "never_a_finding",
    }),
    FINDING_LINEAGE_DERIVATION_RULE_ID: frozenset({
        "org_boundary", "asset_type", "asset_name", "canonical_asset_name",
        "condition", "state", "observed_at_epoch", "coverage_from_epoch",
        "coverage_to_epoch", "expired", "stale", "projection_authority",
        "source_authorities", "recurring", "prior_state", "remediation_evidence",
        "no_remediation_inference_from_absence", "never_a_finding",
    }),
}


def client_memory_projection(record: Any) -> dict[str, Any]:
    """Client-safe projection of ONE twin record (DT-009 read redaction).

    Allows ONLY public memory facts (the per-rule read allow-list). Everything
    a client does not own is omitted: session/execution refs, execution attempt
    ids, provider/mesh/adapter ids + versions, normalizer schema, durable
    observation ids, canonical asset KEYS + digests, source observation/session
    refs, proving/prior/join linkage ids, and the raw expiry configuration
    (freshness is exposed only as the ``expired``/``stale`` envelope facts).
    Secret-shaped text was already masked on the write side, so the projection
    cannot yield a credential either.
    """
    p = record.semantic_payload or {}
    allowed = _READ_ALLOWED_FIELDS.get(record.derivation_rule_id, frozenset())
    projection = dict(
        (key, value) for key, value in p.items() if key in allowed
    )
    # The change-ledger record's source_lineage block is stripped to its PUBLIC
    # facts only (how + when it was joined) — never the source observation /
    # session refs or the internal prior durable id.
    raw_lineage = p.get("source_lineage")
    if record.derivation_rule_id == CHANGE_LEDGER_DERIVATION_RULE_ID \
            and isinstance(raw_lineage, dict):
        projection["source_lineage"] = dict(
            (key, raw_lineage[key])
            for key in ("join_basis", "prior_observed_at_epoch")
            if key in raw_lineage
        )
    return projection


def owner_memory_snapshot(store: Any, *, org_boundary: str,
                          principal: Any = None,
                          ) -> Optional[tuple[dict[str, Any], ...]]:
    """Read-side tenant + ownership gate for the org-memory twin (DT-008).

    Returns the client-safe projection of EVERY record in the caller's own
    owner-scoped store, or ``None`` when the store is NOT the caller's own
    tenant/owner ref (e.g. the store belongs to another organization or a
    different owner) — a non-owner sees EXACTLY what an org with no memory
    shows (404-no-oracle; a shared asset name never grants access across
    organizations because the expected ref is bound to org + owner).
    """
    org = str(org_boundary) if org_boundary else "default"
    if store.session_ref != memory_session_ref(org, principal):
        return None
    return tuple(client_memory_projection(r) for r in store.records())


@dataclass(frozen=True)
class MemoryRetentionPolicy:
    """Configurable evidence-expiry policy for the org-memory twin (DT-010).

    ``ledger_ttl_epochs`` is the retention window for change-ledger evidence;
    expired evidence is evicted together with its entire transitive citing
    closure (T2 joins + finding lineage + later ledgers), so the twin never
    holds orphan data and a retained lineage can never expose removed source
    content. Identity anchors are never evicted. The default policy IS the
    canonical policy used by the application path and restart recovery.
    """

    ledger_ttl_epochs: int = MEMORY_LEDGER_TTL_DEFAULT_EPOCHS
    t2_join_ttl_epochs: int = T2_JOIN_TTL_DEFAULT_EPOCHS
    finding_lineage_ttl_epochs: int = FINDING_LINEAGE_TTL_DEFAULT_EPOCHS


def evict_expired_memory(store: Any, *, now_epoch: Optional[int] = None,
                         policy: Optional[MemoryRetentionPolicy] = None,
                         ) -> tuple[str, ...]:
    """DT-010 retention: dependency-ordered evidence-eviction cascade.

    Evicts every change-ledger record whose evidence age
    (``observed_at_epoch + policy.ledger_ttl_epochs``) is past, together with
    its TRANSITIVE citing closure — T2 joins and finding-lineage records that
    reference the evicted ledgers, later change-ledger records chaining them,
    and follow-on lineage/join records — so the store NEVER keeps an orphan
    reference AND a retained derived record/projection can never expose removed
    source content (the citing closure goes with the evidence). Identity
    anchors are never evicted (they anchor the twin). Deterministic order
    (sorted ids). Returns the evicted observation ids. Read + write through the
    same tenant/owner store the engine used, so a cascade never crosses an org.
    """
    now = int(now_epoch if now_epoch is not None else time.time())
    pol = policy if policy is not None else MemoryRetentionPolicy()
    records = list(store.records())
    by_id = {r.observation_id: r for r in records}
    referenced_by: dict[str, set[str]] = {
        r.observation_id: set() for r in records
    }
    for rec in records:
        p = rec.semantic_payload or {}
        refs: set[str] = set()
        source_lineage = p.get("source_lineage") or {}
        for key in ("prior_observation_id", "earlier_observation_id",
                    "later_observation_id"):
            rid = source_lineage.get(key)
            if rid:
                refs.add(rid)
        # Derived projections reference their proving source ledger directly.
        proving = p.get("proving_observation_id")
        if proving:
            refs.add(proving)
        prior_lineage = p.get("prior_lineage_id")
        if prior_lineage:
            refs.add(prior_lineage)
        refs.update(
            (dict(p.get("source_ledger_digests") or {})).keys()
        )
        for rid in refs:
            if rid in by_id and rid != rec.observation_id:
                referenced_by[rid].add(rec.observation_id)

    expired_ledgers = [
        r.observation_id for r in records
        if r.derivation_rule_id == CHANGE_LEDGER_DERIVATION_RULE_ID
        and int((r.semantic_payload or {}).get("observed_at_epoch") or 0)
        + int(pol.ledger_ttl_epochs) < now
    ]

    closure: set[str] = set()
    stack = list(expired_ledgers)
    while stack:
        rid = stack.pop()
        if rid in closure:
            continue
        closure.add(rid)
        for citing in sorted(referenced_by.get(rid, ())):
            if citing not in closure:
                stack.append(citing)

    evicted = sorted(
        rid for rid in closure
        if by_id[rid].derivation_rule_id != ASSET_IDENTITY_DERIVATION_RULE_ID
    )
    for rid in evicted:
        store.drop(rid)
    return tuple(evicted)


def latest_known_state(
    store: Any, canonical_key: str, *, before_epoch: Optional[int] = None,
) -> Optional[ChangeLedgerDecision]:
    """Read the most recent durable change-ledger state for ONE canonical asset.

    Only records of the SAME canonical asset key are considered — drift is only
    ever computed within one authorized asset under one org boundary. When
    ``before_epoch`` is given, only records whose observed-at epoch is strictly
    earlier qualify (used to chain multiple observations of one asset inside a
    single evaluation).
    """
    best: Optional[ObservationRecord] = None
    best_epoch: Optional[int] = None
    for rec in store.records():
        if rec.derivation_rule_id != CHANGE_LEDGER_DERIVATION_RULE_ID:
            continue
        payload = rec.semantic_payload
        if payload.get("canonical_asset_key") != canonical_key:
            continue
        epoch = int(payload.get("observed_at_epoch") or 0)
        if before_epoch is not None and epoch >= before_epoch:
            continue
        if best_epoch is None or epoch > best_epoch:
            best, best_epoch = rec, epoch
    if best is None:
        return None
    p = best.semantic_payload
    return ChangeLedgerDecision(
        canonical_asset_key=canonical_key,
        org_boundary=str(p.get("org_boundary") or ""),
        asset_type=str(p.get("asset_type") or ""),
        asset_name=str(p.get("asset_name") or ""),
        canonical_asset_name=str(p.get("canonical_asset_name") or ""),
        observed_at_epoch=int(p.get("observed_at_epoch") or 0),
        memory_evaluated_at_epoch=int(p.get("memory_evaluated_at_epoch") or 0),
        tested=bool(p.get("tested")),
        tested_cells=tuple(p.get("tested_cells") or ()),
        cells_state=dict(p.get("cells_state") or {}),
        deltas=(),
        remediation_evidence=bool(p.get("remediation_evidence")),
        projection_authority=str(p.get("projection_authority") or "derived"),
        source_authorities=tuple(p.get("source_authorities") or ()),
        prior_observation_id=best.observation_id,
        prior_observed_at_epoch=p.get("source_lineage", {}).get(
            "prior_observed_at_epoch"
        ),
        source_session_ref=p.get("source_lineage", {}).get(
            "current_source_session_ref"
        ),
        source_observation_ref=p.get("source_lineage", {}).get(
            "current_source_observation_ref"
        ),
        input_refs=best.input_refs,
        note=str(p.get("note") or ""),
    )


def _normalize_tested(obs: Mapping[str, Any]) -> tuple[bool, tuple[str, ...]]:
    """Determine (tested, tested_cells) from a declared observation.

    ``tested`` True + an explicit ``tested_cells`` list uses exactly those cells;
    ``tested`` True + no list treats every declared cell as tested; ``tested``
    False means NOTHING was tested this round (all prior cells -> UNOBSERVED).
    """
    tested = bool(obs.get("tested"))
    if not tested:
        return False, ()
    listed = obs.get("tested_cells")
    if listed:
        return True, tuple(str(c) for c in listed)
    return True, tuple(str(c) for c in (obs.get("cells") or {}).keys())


# ---------------------------------------------------------------------------
# T2 cross-session correlation join projection (P12-01, DT-001/DT-011, 09 §2).
# ---------------------------------------------------------------------------


def compute_t2_joins(
    *,
    store: Any,
    canonical_key: str,
    org_boundary: str,
    asset_type: str,
    asset_name: str,
    canonical_asset_name: str,
    evaluated_at_epoch: int,
    ttl_epochs: int,
) -> tuple[T2JoinDecision, ...]:
    """Derive the durable T2 correlation edges for ONE authorized asset (P12-01).

    Reads ONLY the org-bound memory store (the engine's own store — scope is
    enforced BEFORE any join: cross-tenant/cross-org joining is impossible by
    construction and DENIED, 09 §2 rule 1 / P0-06). Every unordered pair of
    DISTINCT source sessions that holds a durable change-ledger observation of
    this asset contributes ONE join using each side's LATEST observation: the
    record preserves BOTH source session ids + observation refs + explicit
    observed-at epochs, states HOW they were joined, orders them in time on the
    source-referenced change ledger, and ships the freshness envelope. The
    projection authority is the WEAKEST of the two sides (never above
    ``derived``, never ``observed``). Missing/untested coverage on either side is
    ``COVERAGE_GAP`` — never ``RETIRED`` (RETIRED requires the later ledger
    record's explicit TESTED-absence REMOVED) and never remediation evidence.
    Deterministic + replay-idempotent: rebuilt from the durable sources, so the
    exact same store state derives the exact same join ids.
    """
    # Scope/identity gate BEFORE joining: only durable change-ledger records of
    # the SAME canonical asset key + SAME org boundary qualify.
    latest: dict[str, ObservationRecord] = {}
    for rec in store.records():
        if rec.derivation_rule_id != CHANGE_LEDGER_DERIVATION_RULE_ID:
            continue
        p = rec.semantic_payload
        if p.get("canonical_asset_key") != canonical_key:
            continue
        if p.get("org_boundary") != org_boundary:
            continue
        sess = p.get("source_lineage", {}).get("current_source_session_ref")
        if not sess:
            continue
        epoch = int(p.get("observed_at_epoch") or 0)
        cur = latest.get(sess)
        cur_epoch = int(cur.semantic_payload.get("observed_at_epoch") or 0) \
            if cur is not None else -1
        if cur is None or (epoch, rec.observation_id) > (
            cur_epoch, cur.observation_id,
        ):
            latest[sess] = rec

    sessions = sorted(latest)
    joins: list[T2JoinDecision] = []
    for i in range(len(sessions)):
        for j in range(i + 1, len(sessions)):
            rec_s = latest[sessions[i]]
            rec_l = latest[sessions[j]]
            sess_s = sessions[i]
            sess_l = sessions[j]
            ep_s = int(rec_s.semantic_payload.get("observed_at_epoch") or 0)
            ep_l = int(rec_l.semantic_payload.get("observed_at_epoch") or 0)
            if (ep_s, sess_s) < (ep_l, sess_l):
                earlier_rec, earlier_sess, earlier_ep = (rec_s, sess_s, ep_s)
                later_rec, later_sess, later_ep = (rec_l, sess_l, ep_l)
            else:
                earlier_rec, earlier_sess, earlier_ep = (rec_l, sess_l, ep_l)
                later_rec, later_sess, later_ep = (rec_s, sess_s, ep_s)

            ep = earlier_rec.semantic_payload
            lp = later_rec.semantic_payload
            earlier_cells = dict(ep.get("cells_state") or {})
            later_cells = dict(lp.get("cells_state") or {})
            later_removed = frozenset(
                d.get("cell") for d in (lp.get("deltas") or ())
                if d.get("kind") == DELTA_REMOVED
            )
            cells: list[tuple[str, str, Any, Any]] = []
            for cell in sorted(set(earlier_cells) | set(later_cells)):
                earlier_present = cell in earlier_cells
                later_present = cell in later_cells
                earlier_value = earlier_cells.get(cell)
                later_value = later_cells.get(cell)
                if later_present and earlier_present:
                    status = (
                        JOIN_CELL_STABLE if earlier_value == later_value
                        else JOIN_CELL_CHANGED
                    )
                elif later_present:
                    status = JOIN_CELL_INTRODUCED
                    earlier_value = None
                elif earlier_present:
                    # A cell absent on the LATER side is RETIRED ONLY when the
                    # later change-ledger record explicitly TESTED it absent
                    # (REMOVED); otherwise the projection declares the coverage
                    # GAP and never infers remediation from it.
                    status = (
                        JOIN_CELL_RETIRED if cell in later_removed
                        else JOIN_CELL_COVERAGE_GAP
                    )
                    later_value = None
                else:  # pragma: no cover - union above guarantees membership
                    continue
                cells.append((cell, status, earlier_value, later_value))

            coverage_from = min(earlier_ep, later_ep)
            coverage_to = max(earlier_ep, later_ep)
            source_authorities = tuple(
                sorted(
                    set(ep.get("source_authorities") or ()) |
                    set(lp.get("source_authorities") or ()),
                )
            )
            projection_authority = _truth_state.derived_projection_authority(
                (ep.get("projection_authority") or "derived",
                 lp.get("projection_authority") or "derived"),
            )
            joins.append(T2JoinDecision(
                canonical_asset_key=canonical_key,
                org_boundary=org_boundary,
                asset_type=asset_type,
                asset_name=asset_name,
                canonical_asset_name=canonical_asset_name,
                earlier_observation_id=earlier_rec.observation_id,
                earlier_source_session_ref=earlier_sess,
                earlier_source_observation_ref=ep.get("source_lineage", {}).get(
                    "current_source_observation_ref",
                ),
                earlier_observed_at_epoch=earlier_ep,
                later_observation_id=later_rec.observation_id,
                later_source_session_ref=later_sess,
                later_source_observation_ref=lp.get("source_lineage", {}).get(
                    "current_source_observation_ref",
                ),
                later_observed_at_epoch=later_ep,
                cells=tuple(cells),
                coverage_from_epoch=coverage_from,
                coverage_to_epoch=coverage_to,
                evaluated_at_epoch=int(evaluated_at_epoch),
                ttl_epochs=int(ttl_epochs),
                expired=(int(evaluated_at_epoch) - coverage_to) > int(ttl_epochs),
                projection_authority=projection_authority,
                source_authorities=source_authorities,
                input_refs=(earlier_rec.observation_id, later_rec.observation_id),
                source_ledger_digests=(
                    (earlier_rec.observation_id,
                     canonical_payload_digest(earlier_rec)),
                    (later_rec.observation_id,
                     canonical_payload_digest(later_rec)),
                ),
            ))
    return tuple(sorted(joins, key=lambda j: sorted(
        (j.earlier_source_session_ref, j.later_source_session_ref),
    )))


def build_t2_join_record(
    *,
    record_store_session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    provider_id: str,
    adapter_id: str,
    provider_version: str,
    adapter_version: str,
    normalizer_schema_version: str,
    decision: T2JoinDecision,
) -> ObservationRecord:
    """Build a durable EXV-T2-JOIN-1.0 cross-session join projection (P12-01).

    Identity is the canonical asset key + the two joined source observation ids
    (order-independent), so the exact same pair of durable observations
    re-derives the SAME projection (reconciles, 0 written) while a newer
    observation from either session derives a DISTINCT projection for the edge.
    The record is a materialized-DERIVED projection referencing BOTH source
    session ids + explicit observed-at epochs and stating how they were joined;
    it never renders as a security finding.
    """
    joined_side_ids = sorted((decision.earlier_observation_id,
                              decision.later_observation_id))
    observation_id = derive_observation_id(
        session_ref=record_store_session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=KIND_POSITIVE,
        producer_id=provider_id,
        producer_version=provider_version,
        local_record_key=(
            f"t2-join:{decision.canonical_asset_key}:"
            f"{joined_side_ids[0]}:{joined_side_ids[1]}"
        ),
    )
    delta_epochs = decision.later_observed_at_epoch - decision.earlier_observed_at_epoch
    cells_payload = [
        {
            "cell": cell,
            "status": status,
            "earlier": earlier,
            "later": later,
        }
        for cell, status, earlier, later in decision.cells
    ]
    payload: dict[str, Any] = {
        "record_type": MEMORY_RECORD_TYPE_T2_JOIN,
        "canonical_asset_key": decision.canonical_asset_key,
        "org_boundary": decision.org_boundary,
        "asset_type": decision.asset_type,
        "asset_name": decision.asset_name,
        "canonical_asset_name": decision.canonical_asset_name,
        "coverage_from_epoch": decision.coverage_from_epoch,
        "coverage_to_epoch": decision.coverage_to_epoch,
        "memory_evaluated_at_epoch": decision.evaluated_at_epoch,
        "ttl_epochs": decision.ttl_epochs,
        "expired": decision.expired,
        "stale": decision.expired,
        "projection_authority": decision.projection_authority,
        "source_authorities": sorted(decision.source_authorities),
        "cells": cells_payload,
        "remediation_evidence": False,
        "no_remediation_inference_from_absence": True,
        "source_ledger_digests": dict(decision.source_ledger_digests),
        "source_lineage": {
            "join_basis": JOIN_BASIS_T2_CROSS_SESSION,
            "join_key": decision.canonical_asset_key,
            "earlier_source_session_ref": decision.earlier_source_session_ref,
            "earlier_source_observation_ref": decision.earlier_source_observation_ref,
            "earlier_observation_id": decision.earlier_observation_id,
            "earlier_observed_at_epoch": decision.earlier_observed_at_epoch,
            "later_source_session_ref": decision.later_source_session_ref,
            "later_source_observation_ref": decision.later_source_observation_ref,
            "later_observation_id": decision.later_observation_id,
            "later_observed_at_epoch": decision.later_observed_at_epoch,
            "temporal_reasoning": {
                "ordering": (
                    "before" if delta_epochs != 0 else "same-epoch"
                ),
                "earlier_observed_at": decision.earlier_observed_at_epoch,
                "later_observed_at": decision.later_observed_at_epoch,
                "observed_delta_epochs": delta_epochs,
            },
        },
        "never_a_finding": True,
        "auto_promoted": False,
        "possible_attack_path": False,
        "execution_selection": False,
        "would_execute_here": False,
        "note": "",
    }
    return ObservationRecord(
        observation_id=observation_id,
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=KIND_POSITIVE,
        observed_at_utc=datetime.fromtimestamp(
            int(decision.coverage_to_epoch), tz=timezone.utc,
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
        input_refs=decision.input_refs,
        evidence_refs=decision.input_refs or (decision.canonical_asset_key,),
        truth_authority_ceiling=decision.projection_authority,
        derivation_rule_id=T2_JOIN_DERIVATION_RULE_ID,
        semantic_payload=payload,
    )


# ---------------------------------------------------------------------------
# Finding lineage across sessions (P12-04, DT-004 / SQ-VER-001..010 /
# SQ-REM-012).
# ---------------------------------------------------------------------------


def _condition_next_state(prior_state: Optional[str], *,
                          tested_present: bool) -> Optional[str]:
    """Next finding-lineage state for a tested round of a condition.

    ``tested_present`` is whether the round OBSERVED the condition present (an
    ``INTRODUCED``/``MODIFIED``/``UNCHANGED`` delta carrying a value) or proved
    it ABSENT (``REMOVED``, or an ``UNCHANGED`` delta with no value — an explicit
    TESTED absence with a prior that had already been dropped). The four DT-004
    states are then:

    - tested-absent + never present -> ``None`` (NO record: a condition that was
      never present does not persist, so there is nothing to remediate and no
      remediation is invented);
    - tested-absent + any prior -> ``remediated`` (explicit TESTED absence; a
      prior ``remediated`` stays ``remediated`` with a new PROVING session);
    - tested-present + no prior -> ``current`` (first proof);
    - tested-present + prior ``remediated`` -> ``regressed`` (returned);
    - tested-present + prior present-state -> ``retested`` (re-proven).
    """
    if not tested_present:
        if prior_state is None:
            return None
        return CONDITION_STATE_REMEDIATED
    if prior_state is None:
        return CONDITION_STATE_CURRENT
    if prior_state == CONDITION_STATE_REMEDIATED:
        return CONDITION_STATE_REGRESSED
    return CONDITION_STATE_RETESTED


def compute_finding_lineage(
    *,
    store: Any,
    canonical_key: str,
    org_boundary: str,
    asset_type: str,
    asset_name: str,
    canonical_asset_name: str,
    evaluated_at_epoch: int,
    ttl_epochs: int,
) -> tuple[FindingLineageDecision, ...]:
    """Derive the finding-lineage chain for ONE authorized asset (P12-04, DT-004).

    Reads ONLY the org-bound memory store (scope is enforced BEFORE any lineage
    derivation: this walk never crosses a canonical asset identity or org
    boundary — cross-tenant correlation remains DENIED by default, P0-06). The
    walk replays the durable change-ledger records in deterministic order
    (``observed_at_epoch``, observation id) and emits one decision per condition
    per TESTED round in which the condition is in that round's tested scope:
    ``UNOBSERVED``/untested rounds emit NOTHING (a coverage gap never resolves a
    condition — REMEDIATED ONLY from an explicit TESTED absence). Each decision
    carries the proving session/observation refs + the durable proving
    observation id, chains through time (``prior_lineage_key`` +
    accumulated ``lineage_sessions``), and inherits the running WEAKEST source
    authority (a recurrence NEVER lifts it — cap ``derived``, never ``observed``).
    Deterministic + replay-idempotent: rebuilt from the durable sources, so the
    exact same store state derives the exact same lineage ids.

    Backfill support (P12-05): a NEW EARLIER round ingested AFTER later state
    (out-of-order ingestion) derives its OWN distinct revision — a distinct
    durable proving id — while previously-established lineage records whose
    chain the backfill would re-baseline are PRESERVED (they are frozen at their
    FIRST derivation and never rewritten). The walk only emits decisions for
    provings whose durable semantic content still holds, so the engine's
    ``reconcile_derived_record`` never meets a same-id changed record from a
    backfill (``IntegrityConflictError`` stays reserved for incompatible payloads
    claiming the SAME existing identity, e.g. a tampered same-id re-derivation).
    """
    ledger_rounds = [
        rec for rec in store.records()
        if rec.derivation_rule_id == CHANGE_LEDGER_DERIVATION_RULE_ID
        and rec.semantic_payload.get("canonical_asset_key") == canonical_key
        and rec.semantic_payload.get("org_boundary") == org_boundary
    ]
    ledger_rounds.sort(key=lambda rec: (
        int(rec.semantic_payload.get("observed_at_epoch") or 0),
        rec.observation_id,
    ))

    # Durable finding-lineage records already persisted for this asset: used to
    # PRESERVE established lineage when an out-of-order EARLIER round (a backfill)
    # re-baselines the chain — existing records are frozen at their FIRST
    # derivation and never rewritten (the backfill derives its OWN distinct
    # revision instead; see the preserve guard below).
    durable_lineage: dict[tuple[str, str], ObservationRecord] = {}
    durable_prior_proving: dict[str, Optional[str]] = {}
    for rec in store.records():
        if rec.derivation_rule_id != FINDING_LINEAGE_DERIVATION_RULE_ID:
            continue
        p = rec.semantic_payload
        if (p.get("canonical_asset_key") != canonical_key
                or p.get("org_boundary") != org_boundary):
            continue
        durable_lineage[(p.get("condition"), p.get("proving_observation_id"))] = rec
        durable_prior_proving[rec.observation_id] = p.get("proving_observation_id")

    # Per-condition chain state (walked deterministically across ALL rounds).
    chain: dict[str, dict[str, Any]] = {}
    decisions: list[FindingLineageDecision] = []
    for rec in ledger_rounds:
        payload = rec.semantic_payload
        observed_at = int(payload.get("observed_at_epoch") or 0)
        deltas = {d.get("cell"): d for d in (payload.get("deltas") or ())}
        source_lineage = payload.get("source_lineage") or {}
        session_ref = source_lineage.get("current_source_session_ref")
        observation_ref = source_lineage.get("current_source_observation_ref")
        own_authorities = tuple(payload.get("source_authorities") or ("derived",))
        for condition in sorted(deltas):
            delta = deltas[condition]
            kind = delta.get("kind")
            if kind == DELTA_UNOBSERVED:
                continue
            # A tested round proves the condition EITHER present (a value was
            # observed this round) OR absent (REMOVED, or an UNCHANGED delta with
            # no value — the explicit TESTED absence of a previously-dropped
            # cell). The delta kind alone cannot discriminate, so presence is the
            # discriminator.
            tested_present = (
                delta.get("kind") in (DELTA_INTRODUCED, DELTA_MODIFIED)
                or (
                    delta.get("kind") == DELTA_UNCHANGED
                    and delta.get("after") is not None
                )
            )
            c = chain.setdefault(condition, {
                "prior_state": None,
                "prior_lineage_key": None,
                "prior_proving": None,
                "coverage_from_epoch": None,
                "present_seen": False,
                "authorities": set(),
                "sessions": set(),
                "last_contributed_epoch": None,
            })
            next_state = _condition_next_state(
                c["prior_state"], tested_present=tested_present,
            )
            # Duplicate-snapshot guard (P12-05): ROUNDS are observed-at epochs.
            # When a SAME-epoch record sorts after an already-contributed record
            # of the same condition, it is a duplicate snapshot of that round —
            # it must NOT re-baseline the chain (which would re-derive the
            # earlier round's durable record with CHANGED semantics under the
            # SAME id). The walk stays rebuildable from the durable sources:
            # the deterministic sort-first record of each epoch proves the round,
            # later same-epoch snapshots emit NO record and do not advance state.
            if (c.get("last_contributed_epoch")
                    == observed_at and next_state is not None):
                continue
            coverage_from = (
                c["coverage_from_epoch"]
                if c["coverage_from_epoch"] is not None else observed_at
            )
            c["authorities"].update(own_authorities)
            if session_ref:
                c["sessions"].add(session_ref)
            # A never-present condition proven absent adds NO persistence claim —
            # the chain does not advance and no record is emitted.
            if next_state is None:
                continue
            recurring = (
                bool(c["present_seen"])
                if next_state != CONDITION_STATE_REMEDIATED else False
            )
            if next_state in (CONDITION_STATE_CURRENT,
                              CONDITION_STATE_RETESTED,
                              CONDITION_STATE_REGRESSED):
                c["present_seen"] = True
            projection_authority = _truth_state.derived_projection_authority(
                tuple(sorted(c["authorities"]))
            )
            # Preserve guard (backfill support, P12-05): when the derived
            # decision for a proving round that ALREADY has a durable lineage
            # record carries DIFFERENT SEMANTIC content than the durable record,
            # the chain gained an EARLIER round that re-baselines established
            # history. That existing record is FROZEN at its FIRST derivation and
            # is never rewritten — out-of-order ingestion derives its OWN
            # distinct revision instead (a NEW proving round gets a NEW durable
            # id). The walk only ever emits decisions for provings whose durable
            # semantics still hold, so the engine NEVER re-derives a same-id
            # changed record (IntegrityConflictError stays reserved for
            # incompatible payloads claiming the SAME identity — there is never a
            # silent replace of preserved history).
            durable = durable_lineage.get((condition, rec.observation_id))
            prior_proving = None
            if durable is not None:
                prior_id = durable.semantic_payload.get("prior_lineage_id")
                prior_proving = (
                    durable_prior_proving.get(prior_id) if prior_id else None
                )
            durable_match = (
                durable is None
                or (
                    prior_proving == c["prior_proving"]
                    and durable.semantic_payload.get("state") == next_state
                    and durable.semantic_payload.get("prior_state")
                    == c["prior_state"]
                    and durable.semantic_payload.get("observed_at_epoch")
                    == observed_at
                    and durable.semantic_payload.get("coverage_from_epoch")
                    == coverage_from
                    and durable.semantic_payload.get("proving_session_ref")
                    == _opt_str(session_ref)
                    and durable.semantic_payload.get("proving_observation_ref")
                    == _opt_str(observation_ref)
                    and durable.semantic_payload.get("projection_authority")
                    == projection_authority
                    and durable.semantic_payload.get("recurring") == bool(recurring)
                    and sorted(
                        durable.semantic_payload.get("source_authorities", ())
                    ) == sorted(c["authorities"])
                    and sorted(
                        durable.semantic_payload.get("lineage_sessions", ())
                    ) == sorted(c["sessions"])
                )
            )
            if not durable_match:
                # Re-baselined by a backfilled earlier round: PRESERVE the
                # established durable record (it stays byte-identical) and just
                # advance the chain registry so any LATER new round chains from
                # this round's slot.
                c["prior_state"] = next_state
                c["prior_lineage_key"] = (
                    f"finding-lineage:{canonical_key}:{condition}:{rec.observation_id}"
                )
                c["prior_proving"] = rec.observation_id
                c["coverage_from_epoch"] = coverage_from
                c["last_contributed_epoch"] = observed_at
                continue
            decisions.append(FindingLineageDecision(
                canonical_asset_key=canonical_key,
                org_boundary=org_boundary,
                asset_type=asset_type,
                asset_name=asset_name,
                canonical_asset_name=canonical_asset_name,
                condition=condition,
                state=next_state,
                proving_session_ref=_opt_str(session_ref),
                proving_observation_ref=_opt_str(observation_ref),
                proving_observation_id=rec.observation_id,
                prior_lineage_key=c["prior_lineage_key"],
                prior_state=c["prior_state"],
                observed_at_epoch=observed_at,
                coverage_from_epoch=coverage_from,
                coverage_to_epoch=observed_at,
                evaluated_at_epoch=int(evaluated_at_epoch),
                ttl_epochs=int(ttl_epochs),
                expired=(int(evaluated_at_epoch) - observed_at) > int(ttl_epochs),
                recurring=bool(recurring),
                lineage_sessions=tuple(sorted(c["sessions"])),
                projection_authority=projection_authority,
                source_authorities=tuple(sorted(c["authorities"])),
                input_refs=(rec.observation_id,),
                source_ledger_digests=(
                    (rec.observation_id, canonical_payload_digest(rec)),
                ),
            ))
            c["prior_state"] = next_state
            c["prior_lineage_key"] = (
                f"finding-lineage:{canonical_key}:{condition}:{rec.observation_id}"
            )
            c["prior_proving"] = rec.observation_id
            c["coverage_from_epoch"] = coverage_from
            c["last_contributed_epoch"] = observed_at
    return tuple(decisions)


def build_finding_lineage_record(
    *,
    record_store_session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    provider_id: str,
    adapter_id: str,
    provider_version: str,
    adapter_version: str,
    normalizer_schema_version: str,
    decision: FindingLineageDecision,
) -> ObservationRecord:
    """Build a durable EXV-FINDING-LINEAGE-1.0 persistence claim (P12-04).

    Identity is the canonical asset key + condition + the durable proving
    observation id of THIS round, so the same (asset, condition, round) re-derives
    the SAME record (reconciled, 0 written) while a newer proving round derives a
    DISTINCT durable record. ``prior_lineage_id`` chains through time to the
    deterministic durable id of the prior lineage record for this condition
    (computed from the same derivation basis; ``None`` for the head of the chain).
    The record preserves the proving session/observation refs + durable id of the
    ON-DISK source ledger observation, walks the accumulated lineage sessions and
    running WEAKEST authority (never above ``derived``, never ``observed``), and
    ships a freshness envelope frozen at derivation (expired -> stale, never
    current). It never renders as a security finding.
    """
    observation_id = derive_observation_id(
        session_ref=record_store_session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=KIND_POSITIVE,
        producer_id=provider_id,
        producer_version=provider_version,
        local_record_key=(
            f"finding-lineage:{decision.canonical_asset_key}:"
            f"{decision.condition}:{decision.proving_observation_id}"
        ),
    )
    prior_lineage_id: Optional[str] = None
    if decision.prior_lineage_key:
        prior_lineage_id = derive_observation_id(
            session_ref=record_store_session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            record_class=CLASS_TARGET_OBSERVATION,
            record_kind=KIND_POSITIVE,
            producer_id=provider_id,
            producer_version=provider_version,
            local_record_key=decision.prior_lineage_key,
        )
    payload: dict[str, Any] = {
        "record_type": MEMORY_RECORD_TYPE_FINDING_LINEAGE,
        "canonical_asset_key": decision.canonical_asset_key,
        "org_boundary": decision.org_boundary,
        "asset_type": decision.asset_type,
        "asset_name": decision.asset_name,
        "canonical_asset_name": decision.canonical_asset_name,
        "condition": decision.condition,
        "state": decision.state,
        "observed_at_epoch": decision.observed_at_epoch,
        "coverage_from_epoch": decision.coverage_from_epoch,
        "coverage_to_epoch": decision.coverage_to_epoch,
        "memory_evaluated_at_epoch": decision.evaluated_at_epoch,
        "ttl_epochs": decision.ttl_epochs,
        "expired": decision.expired,
        "stale": decision.expired,
        "projection_authority": decision.projection_authority,
        "source_authorities": sorted(decision.source_authorities),
        "recurring": decision.recurring,
        "lineage_sessions": sorted(decision.lineage_sessions),
        "proving_session_ref": decision.proving_session_ref,
        "proving_observation_ref": decision.proving_observation_ref,
        "proving_observation_id": decision.proving_observation_id,
        "prior_lineage_id": prior_lineage_id,
        "prior_state": decision.prior_state,
        "remediation_evidence": False,
        "no_remediation_inference_from_absence": True,
        "source_ledger_digests": dict(decision.source_ledger_digests),
        "never_a_finding": True,
        "auto_promoted": False,
        "possible_attack_path": False,
        "execution_selection": False,
        "would_execute_here": False,
        "note": "",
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
        input_refs=decision.input_refs,
        evidence_refs=decision.input_refs or (decision.canonical_asset_key,),
        truth_authority_ceiling=decision.projection_authority,
        derivation_rule_id=FINDING_LINEAGE_DERIVATION_RULE_ID,
        semantic_payload=payload,
    )


# ---------------------------------------------------------------------------
# Engine.
# ---------------------------------------------------------------------------


def run_asset_memory_engine(
    *,
    session: Any,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    record_store: Any,
    org_boundary: str,
    observations: Optional[Any],
    now_epoch: Optional[int] = None,
    entry: Optional[str] = None,
    max_observations: int = DEFAULT_MAX_OBSERVATIONS,
    owner: Optional[Any] = None,
    retention_policy: Optional[MemoryRetentionPolicy] = None,
    t2_join_ttl_epochs: int = T2_JOIN_TTL_DEFAULT_EPOCHS,
    finding_lineage_ttl_epochs: int = FINDING_LINEAGE_TTL_DEFAULT_EPOCHS,
) -> AssetMemoryOutcome:
    """Run the organization-memory change-ledger engine (P12-02/P12-03, P12-01, P12-04).

    The engine reads ONLY the injected DECLARED observation documents and the org
    memory store. For every observation of an authorized asset under the org
    boundary it persists (a) the immutable canonical identity record (first-seen)
    and (b) a change-ledger record carrying per-cell drift over the explicit
    source lineage + observed-at epochs. ``REMOVED`` requires an explicit TESTED
    absence; missing/untested data is always ``UNOBSERVED`` and NEVER evidence of
    remediation. A ``None``/empty context, a cross-org observation, or a
    malformed observation fails closed for that input (nothing fabricated, no
    egress, no provider launch, no target request). Replays reconcile with the
    FIRST-captured evaluation time preserved; a same-id re-derivation with
    changed semantics raises (P12-05, never silently accepted). Out-of-order
    ingestion of a NEW EARLIER round (a backfill) is SUPPORTED: it derives its
    OWN distinct revision while established lineage records whose chain it would
    re-baseline are PRESERVED (frozen at first derivation, never rewritten) —
    ``IntegrityConflictError`` stays reserved for incompatible payloads claiming
    the SAME existing durable identity.

    P12-06 security doctrine:
    - Ownership scoping (DT-008): a keyed ``owner`` may ONLY run against that
      owner's own store — ``record_store.session_ref`` must equal the
      owner-scoped ref, otherwise the engine FAILS CLOSED (nothing written, no
      cross-owner/cross-tenant writes; anonymous keeps the legacy shared-org
      ref for byte compatibility). A shared asset NAME never grants access
      across organizations: ``canonical_asset_key`` is bound to the org
      boundary and every pass reads only the SAME org's store.
    - Redaction (DT-009): every declared observation is deterministically
      REDACTED before derivation (secret-like cell keys/values + secret-shaped
      note text -> ``***``), so identity/change-ledger/T2-join/finding-lineage
      records and their projections never store a raw credential.
    - Retention (DT-010): when ``retention_policy`` is given, expired
      change-ledger evidence is evicted (with its whole citing closure) BEFORE
      this round derives — retained lineage/joins can never expose removed
      source content; identity anchors are never evicted.
    """
    evaluated_at = int(now_epoch if now_epoch is not None else time.time())
    org = str(org_boundary) if org_boundary else "default"
    mem_sess_ref = record_store.session_ref
    owner = memory_owner_identity(owner)
    delta_counts: dict[str, int] = {kind: 0 for kind in DELTA_KINDS}

    # DT-008 write-side tenant/ownership gate (fail closed). A keyed identity
    # can ONLY run the engine against its OWN owner-scoped store — never the
    # shared/anonymous store or another owner's ref. Anonymous callers keep the
    # legacy shared-org ref (byte compatibility with earlier phases).
    expected_owner_ref = memory_session_ref(
        org, None if owner == "anonymous" else owner
    )
    if mem_sess_ref != expected_owner_ref:
        denied = (
            "ownership/tenant scoping DENIES store "
            f"{mem_sess_ref!r} for owner {owner!r} (dropped to "
            f"{expected_owner_ref!r}); nothing written"
        )
        return AssetMemoryOutcome(
            terminal_state="COMPLETED",
            completion_extent=EXTENT_NONE,
            provider_started=False,
            provider_interacted_with_target=False,
            record_count=0,
            record_refs=(),
            assets_evaluated=0,
            identity_written=0,
            identity_reconciled=0,
            ledger_written=0,
            ledger_reconciled=0,
            skipped_observations=0,
            delta_counts=delta_counts,
            unobserved_cells=0,
            remediation_evidence=False,
            org_boundary=org,
            memory_store_session_ref=mem_sess_ref,
            can_identify_same_asset_only=True,
            clean=True,
            owner_identity=owner,
            evicted_records=(),
            status_message=denied,
        )

    # DT-010 write-side retention: evict expired evidence (with its citing
    # closure) BEFORE this round derives, under the canonical policy or an
    # explicit one. Identity anchors are never evicted.
    evicted_records: tuple[str, ...] = ()
    if retention_policy is not None:
        evicted_records = evict_expired_memory(
            record_store, now_epoch=evaluated_at, policy=retention_policy,
        )

    # DT-009 write-side redaction: scrub secrets from every declared
    # observation BEFORE derivation (never mutates the caller's documents).
    obs_list = [
        redact_memory_observation(o) if isinstance(o, dict) else o
        for o in (observations if observations is not None else ())
    ]

    written_refs: list[str] = []
    identity_written = identity_reconciled = 0
    ledger_written = ledger_reconciled = 0
    t2_join_written = t2_join_reconciled = 0
    finding_lineage_written = finding_lineage_reconciled = 0
    skipped = 0
    assets_evaluated = 0
    unobserved_cells = 0
    remediation_seen = False
    evaluated_assets: dict[str, tuple[str, str]] = {}

    status_parts = [
        f"org boundary {org!r}, memory store {mem_sess_ref!r}, owner {owner!r}, "
        f"{len(obs_list)} declared observation(s) at evaluation instant "
        f"{evaluated_at}",
        "drift never crosses canonical asset identity or org boundary "
        "(cross-tenant DENY by default, 09 ss2 P0-06)",
        "REMOVED requires an explicit TESTED absence; missing/untested data is "
        "always UNOBSERVED and never evidence of remediation (TRUTH-7/8, no "
        "synthesis path)",
    ]

    if not obs_list:
        status_parts.append(
            "no declared observations -> nothing persisted (fail closed)"
        )
        status = ", ".join(status_parts)
        return AssetMemoryOutcome(
            terminal_state="COMPLETED",
            completion_extent=EXTENT_NONE,
            provider_started=False,
            provider_interacted_with_target=False,
            record_count=0,
            record_refs=(),
            assets_evaluated=0,
            identity_written=0,
            identity_reconciled=0,
            ledger_written=0,
            ledger_reconciled=0,
            skipped_observations=0,
            delta_counts=delta_counts,
            unobserved_cells=0,
            remediation_evidence=False,
            org_boundary=org,
            memory_store_session_ref=mem_sess_ref,
            can_identify_same_asset_only=True,
            clean=True,
            owner_identity=owner,
            evicted_records=evicted_records,
            status_message=status,
        )

    # Deterministic processing order: canonical asset key, then observed-at epoch.
    ordered = sorted(
        ((o, i) for i, o in enumerate(obs_list) if isinstance(o, dict)),
        key=lambda pair: (
            canonical_asset_key(
                org_boundary=_declared_org(pair[0], org),
                asset_type=_declared_type(pair[0]),
                asset_name=_declared_name(pair[0]),
            ),
            int(pair[0].get("observed_at_epoch") or 0),
            pair[1],
        ),
    )
    cap = max(0, int(max_observations))
    truncated = len(ordered) > cap

    for obs, _index in ordered[:cap]:
        # Organization/scope boundary: a declared org that differs from the
        # memory context NEVER joins this org's memory (fail closed per obs).
        declared_org = _declared_org(obs, org)
        if declared_org != org:
            skipped += 1
            continue
        asset_type = _declared_type(obs)
        asset_name = _declared_name(obs)
        if not asset_name:
            skipped += 1
            continue
        try:
            observed_at = int(obs.get("observed_at_epoch") or 0)
        except (TypeError, ValueError):
            observed_at = 0
        if observed_at <= 0:
            skipped += 1      # explicit observation time is REQUIRED (P12-03)
            continue
        tested, tested_cells = _normalize_tested(obs)
        cells = dict(obs.get("cells") or {})
        source_session_ref = _opt_str(obs.get("source_session_ref"))
        source_observation_ref = _opt_str(obs.get("source_observation_ref"))
        source_authority = _opt_str(obs.get("source_authority")) or SOURCE_AUTHORITY_DEFAULT
        note = _opt_str(obs.get("note")) or ""
        canonical_key = canonical_asset_key(
            org_boundary=org, asset_type=asset_type, asset_name=asset_name,
        )

        source_input_refs = tuple(
            r for r in (source_observation_ref,) if r
        )

        # (a) Immutable canonical identity record (P12-02) — first-seen only.
        identity_decision = AssetIdentityDecision(
            canonical_asset_key=canonical_key,
            org_boundary=org,
            asset_type=asset_type,
            asset_name=str(asset_name),
            canonical_asset_name=canonical_asset_name(asset_name),
            first_observed_at_epoch=observed_at,
            source_observation_ref=source_observation_ref,
            source_session_ref=source_session_ref,
            input_refs=source_input_refs,
            note=note,
        )
        identity_record = build_asset_identity_record(
            record_store_session_ref=mem_sess_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            provider_id=PROVIDER_ID,
            adapter_id=ADAPTER_ID,
            provider_version=PROVIDER_VERSION,
            adapter_version=ADAPTER_VERSION,
            normalizer_schema_version="1.0.0",
            decision=identity_decision,
        )
        # (a) Immutable canonical identity record (P12-02) — anchored ONCE on
        # first-seen: a later round derives a DIFFERENT first_observed_at epoch
        # under the SAME anchor id, so this path reconciles BY PRESENCE and never
        # rewrites — the durable anchor and its captured time win (P12-05).
        if record_store.get(identity_record.observation_id) is not None:
            identity_reconciled += 1
        else:
            record_store.put(identity_record)
            identity_written += 1
            written_refs.append(identity_record.observation_id)

        # (b) Change-ledger drift over the SAME canonical asset (P12-03).
        prior = latest_known_state(record_store, canonical_key,
                                   before_epoch=observed_at)
        prior_cells_state = dict(prior.cells_state) if prior is not None else {}
        deltas, cells_state_after, unobs = compute_deltas(
            prior_cells_state=prior_cells_state,
            current_tested=tested,
            current_cells=cells,
            current_tested_cells=tested_cells,
        )
        source_authorities = tuple(
            sorted({(prior.projection_authority if prior else "derived"),
                    source_authority})
        )
        projection_authority = _truth_state.derived_projection_authority(
            source_authorities
        )
        # REMOVED requires an explicit TESTED absence; that IS remediation
        # evidence — nothing else counts. Remediation is additionally GROUNDED in
        # the previously-established state: every REMOVED cell was present in the
        # prior known state (a prior condition proven out of existence), and the
        # condition-specific retest list (remediation_conditions) proves it. The
        # bare ABSENCE of a generic/unestablished cell is never remediation.
        remediation = any(d.kind == DELTA_REMOVED for d in deltas)
        remediation_seen = remediation_seen or remediation
        removed_cells = tuple(sorted(
            d.cell for d in deltas if d.kind == DELTA_REMOVED
        ))
        remediation_grounded = bool(removed_cells)
        # Source-reference provenance (P12-05 / DT-011): the durable id +
        # canonical digest of the source change-ledger entry this record is
        # derived from (the prior ledger record when one exists), so the
        # projection is rebuildable from its sources and auditable.
        source_ledger_digests: tuple[tuple[str, str], ...] = ()
        if prior is not None:
            prior_record = record_store.get(prior.prior_observation_id)
            if prior_record is not None:
                source_ledger_digests = (
                    (prior_record.observation_id,
                     canonical_payload_digest(prior_record)),
                )

        ledger_decision = ChangeLedgerDecision(
            canonical_asset_key=canonical_key,
            org_boundary=org,
            asset_type=asset_type,
            asset_name=str(asset_name),
            canonical_asset_name=canonical_asset_name(asset_name),
            observed_at_epoch=observed_at,
            memory_evaluated_at_epoch=evaluated_at,
            tested=tested,
            tested_cells=tested_cells,
            cells_state=cells_state_after,
            deltas=deltas,
            remediation_evidence=remediation,
            projection_authority=projection_authority,
            source_authorities=source_authorities,
            prior_observation_id=(
                prior.prior_observation_id if prior is not None else None
            ),
            prior_observed_at_epoch=(
                prior.observed_at_epoch if prior is not None else None
            ),
            source_session_ref=source_session_ref,
            source_observation_ref=source_observation_ref,
            input_refs=source_input_refs or (),
            note=note,
            source_ledger_digests=source_ledger_digests,
            remediation_conditions=removed_cells,
            remediation_grounded=remediation_grounded,
        )
        ledger_record = build_change_ledger_record(
            record_store_session_ref=mem_sess_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            provider_id=PROVIDER_ID,
            adapter_id=ADAPTER_ID,
            provider_version=PROVIDER_VERSION,
            adapter_version=ADAPTER_VERSION,
            normalizer_schema_version="1.0.0",
            decision=ledger_decision,
        )
        if reconcile_derived_record(record_store, ledger_record):
            ledger_written += 1
            written_refs.append(ledger_record.observation_id)
        else:
            ledger_reconciled += 1

        assets_evaluated += 1
        evaluated_assets[canonical_key] = (asset_type, str(asset_name))
        for d in deltas:
            delta_counts[d.kind] += 1
        unobserved_cells += unobs

    # (c) T2 cross-session correlation join projections (P12-01, 09 ss2).
    # Scope is already enforced: this pass reads ONLY this org's store — a
    # cross-org/cross-tenant identity can never reach the join (DENY by default).
    for canonical_key in sorted(evaluated_assets):
        asset_type, asset_name = evaluated_assets[canonical_key]
        join_decisions = compute_t2_joins(
            store=record_store,
            canonical_key=canonical_key,
            org_boundary=org,
            asset_type=asset_type,
            asset_name=asset_name,
            canonical_asset_name=canonical_asset_name(asset_name),
            evaluated_at_epoch=evaluated_at,
            ttl_epochs=int(t2_join_ttl_epochs),
        )
        for decision in join_decisions:
            join_record = build_t2_join_record(
                record_store_session_ref=mem_sess_ref,
                execution_ref=execution_ref,
                execution_attempt_id=execution_attempt_id,
                provider_id=PROVIDER_ID,
                adapter_id=ADAPTER_ID,
                provider_version=PROVIDER_VERSION,
                adapter_version=ADAPTER_VERSION,
                normalizer_schema_version="1.0.0",
                decision=decision,
            )
            if reconcile_derived_record(record_store, join_record):
                t2_join_written += 1
                written_refs.append(join_record.observation_id)
            else:
                t2_join_reconciled += 1

    # (d) Finding-lineage persistence records (P12-04, DT-004 / SQ-VER-001..010
    # / SQ-REM-012). Again scope is already enforced: the walk reads ONLY this
    # org's store and ONLY the SAME canonical asset identity — a cross-org/cross-
    # tenant condition can never reach a lineage record (DENY by default). One
    # record per (asset, condition) per TESTED round in the tested scope;
    # untested/coverage-gap rounds emit NOTHING (never resolution).
    for canonical_key in sorted(evaluated_assets):
        asset_type, asset_name = evaluated_assets[canonical_key]
        lineage_decisions = compute_finding_lineage(
            store=record_store,
            canonical_key=canonical_key,
            org_boundary=org,
            asset_type=asset_type,
            asset_name=asset_name,
            canonical_asset_name=canonical_asset_name(asset_name),
            evaluated_at_epoch=evaluated_at,
            ttl_epochs=int(finding_lineage_ttl_epochs),
        )
        for decision in lineage_decisions:
            lineage_record = build_finding_lineage_record(
                record_store_session_ref=mem_sess_ref,
                execution_ref=execution_ref,
                execution_attempt_id=execution_attempt_id,
                provider_id=PROVIDER_ID,
                adapter_id=ADAPTER_ID,
                provider_version=PROVIDER_VERSION,
                adapter_version=ADAPTER_VERSION,
                normalizer_schema_version="1.0.0",
                decision=decision,
            )
            if reconcile_derived_record(record_store, lineage_record):
                finding_lineage_written += 1
                written_refs.append(lineage_record.observation_id)
            else:
                finding_lineage_reconciled += 1

    if skipped:
        status_parts.append(
            f"{skipped} observation(s) skipped (fail closed): cross-org boundary, "
            f"missing asset name, or missing/invalid explicit observed-at epoch"
        )
    status_parts.append(
        f"wrote {identity_written + ledger_written} (identity {identity_written}, "
        f"change-ledger {ledger_written}), reconciled "
        f"{identity_reconciled + ledger_reconciled}"
    )
    status_parts.append(
        f"T2 cross-session joins wrote {t2_join_written}, "
        f"reconciled {t2_join_reconciled}"
    )
    status_parts.append(
        f"finding lineage wrote {finding_lineage_written}, "
        f"reconciled {finding_lineage_reconciled}"
    )
    status_parts.append(
        "reconciliation preserves the FIRST-captured evaluation time, never "
        "silently accepts changed semantic inputs under the same durable id, and "
        "supports out-of-order backfills by preserving established lineage while "
        "deriving a distinct revision for the backfilled round (P12-05)"
    )
    if evicted_records:
        status_parts.append(
            f"retention evicted {len(evicted_records)} expired evidence "
            f"record(s) with their citing closure (DT-010: no orphan data, "
            f"retained projections never expose removed source content)"
        )
    if not remediation_seen:
        status_parts.append(
            "NO remediation evidence: no explicit TESTED absence observed"
        )
    else:
        status_parts.append(
            "remediation evidence present ONLY from explicit TESTED absences"
        )
    if truncated:
        status_parts.append(f"observations truncated by cap {cap}")

    return AssetMemoryOutcome(
        terminal_state="COMPLETED",
        completion_extent=EXTENT_FULL if assets_evaluated else EXTENT_NONE,
        provider_started=bool(assets_evaluated),
        provider_interacted_with_target=False,
        record_count=len(written_refs),
        record_refs=tuple(written_refs),
        assets_evaluated=assets_evaluated,
        identity_written=identity_written,
        identity_reconciled=identity_reconciled,
        ledger_written=ledger_written,
        ledger_reconciled=ledger_reconciled,
        t2_join_written=t2_join_written,
        t2_join_reconciled=t2_join_reconciled,
        finding_lineage_written=finding_lineage_written,
        finding_lineage_reconciled=finding_lineage_reconciled,
        skipped_observations=skipped,
        delta_counts=delta_counts,
        unobserved_cells=unobserved_cells,
        remediation_evidence=remediation_seen,
        org_boundary=org,
        memory_store_session_ref=mem_sess_ref,
        can_identify_same_asset_only=True,
        clean=True,
        owner_identity=owner,
        evicted_records=evicted_records,
        status_message=", ".join(status_parts),
    )


def verify_derivation_sources(store: Any) -> tuple[str, ...]:
    """Audit source-reference provenance of every derived projection (P12-05).

    DT-011 derivation-only persistence: every change-ledger / T2-join /
    finding-lineage / security-digital-twin truth-cell / coverage projection
    carries ``source_ledger_digests`` — the durable ids + canonical digests of
    the change-ledger entries it was derived from.
    This audit re-reads the store and reports a violation for every reference
    that does not resolve to an on-disk change-ledger record with a MATCHING
    canonical digest (a missing/orphan reference, or a tampered source cell
    whose digest no longer matches what the projection recorded). An empty
    result means every projection is rebuildable from — and consistent with —
    its durable sources. Read-only: never mutates the store.
    """
    ledgers: dict[str, ObservationRecord] = {}
    for rec in store.records():
        if rec.derivation_rule_id == CHANGE_LEDGER_DERIVATION_RULE_ID:
            ledgers[rec.observation_id] = rec
    violations: list[str] = []
    for rec in store.records():
        if rec.derivation_rule_id not in (
            CHANGE_LEDGER_DERIVATION_RULE_ID,
            T2_JOIN_DERIVATION_RULE_ID,
            FINDING_LINEAGE_DERIVATION_RULE_ID,
            TWIN_TRUTH_CELL_DERIVATION_RULE_ID,
            TWIN_COVERAGE_DERIVATION_RULE_ID,
        ):
            continue
        references = dict(rec.semantic_payload.get("source_ledger_digests") or {})
        for source_id, recorded_digest in sorted(references.items()):
            source = ledgers.get(source_id)
            if source is None:
                violations.append(
                    f"{rec.derivation_rule_id} {rec.observation_id} references "
                    f"missing change-ledger source {source_id}"
                )
            elif canonical_payload_digest(source) != recorded_digest:
                violations.append(
                    f"{rec.derivation_rule_id} {rec.observation_id} source "
                    f"{source_id} digest mismatch (source changed or tampered)"
                )
    return tuple(violations)


def _opt_str(value: Any) -> Optional[str]:
    return None if value is None else str(value)


def _declared_org(obs: Mapping[str, Any], fallback: str) -> str:
    declared = obs.get("org_id")
    return str(declared) if declared is not None else fallback


def _declared_type(obs: Mapping[str, Any]) -> str:
    asset = obs.get("asset") if isinstance(obs.get("asset"), dict) else {}
    return str(asset.get("type") or "host").strip().lower()


def _declared_name(obs: Mapping[str, Any]) -> str:
    asset = obs.get("asset") if isinstance(obs.get("asset"), dict) else {}
    return str(asset.get("name") or "").strip()


# ---------------------------------------------------------------------------
# Certification subject (doc 07 §5) — subject only, certifies nothing.
# ---------------------------------------------------------------------------


def asset_memory_certification_subject() -> dict[str, Any]:
    """Certification subject for OP-EXV-OSM (doc 07 §5)."""
    return {
        "capability_id": CAPABILITY_ID,
        "provider_id": PROVIDER_ID,
        "adapter_id": ADAPTER_ID,
        "provider_version": PROVIDER_VERSION,
        "adapter_version": ADAPTER_VERSION,
        "normalizer_schema_version": "1.0.0",
        "operations": [OPERATION_ID],
        "authority_envelope": "derived-organization-memory-projection",
        "conditions": [
            "Canonical asset identity (P12-02, DT-001): every drift comparison REQUIRES the SAME canonical asset key = f(org boundary, asset type, canonical asset name); same-named assets in different org boundaries are DISTINCT identities and are never joined (cross-tenant DENY by default, 09 ss2 rule 1, P0-06)",
            "Change/drift ledger (P12-03, DT-003/DT-011, 09 ss2 T2): per-cell before/after deltas carry the source lineage on BOTH sides (prior memory record + current source session/observation refs) and HOW they were joined (T2 join basis), plus EXPLICIT observed-at epochs for each side",
            "Absence is NEVER evidence of remediation: REMOVED requires an explicit TESTED absence (current round tested AND the cell in tested_cells AND absent from observed cells); missing or untested data is always UNOBSERVED and never becomes REMOVED, clean, or remediated (no synthesis path, 10 ss4; TRUTH-7)",
            "Projection persistence invariant (P0-07, DT-011): cells persist ONLY as materialized-DERIVED, source-referenced projections; projection_authority is the WEAKEST source authority and never exceeds 'derived' and never becomes 'observed' (TRUTH-8, 09 ss2 rule 4); declared observation documents default to hypothesis-tier authority",
            "T2 cross-session join projection (P12-01, 09 ss2 T2, DT-011): derived ONLY for the SAME canonical asset key + SAME org boundary, referencing BOTH source session ids + observation refs + explicit observed-at epochs and stating HOW they were joined; freshness envelope must accompany the projection — an expired envelope renders it stale, never current; the projection authority is the WEAKEST of both sides (never above 'derived', never 'observed'); missing/untested coverage on a side is COVERAGE_GAP — RETIRED requires an explicit TESTED absence on the LATER side and is never inferred from absence (no synthesis path)",
            "Finding lineage across sessions (P12-04, DT-004 / SQ-VER-001..010 / SQ-REM-012): one EXV-FINDING-LINEAGE-1.0 record per (canonical asset, condition) per TESTED round in which the condition is in that round's tested scope; a condition persists with states current/remediated/regressed/retested each referencing the PROVING session id + observation ref + durable observation id; records chain through time (prior_lineage_id, accumulated lineage_sessions) and carry the running WEAKEST projection authority — a recurrence NEVER inflates confidence (cap 'derived', never 'observed', never auto-promoted); an untested/coverage-gap round emits NO record and NEVER implies resolution (REMEDIATED ONLY from an explicit TESTED absence, TRUTH-7); the freshness envelope is FROZEN at derivation (expired -> stale, never current)",
            "Derivation-only feed & persistence invariant (P12-05, DT-011 / P0-07 / XDOM-014 / RISK-014): cells persist ONLY as source-referenced derived projections — every change-ledger / T2-join / finding-lineage record carries source_ledger_digests (durable ids + canonical digests of its source change-ledger entries), is rebuildable from those sources (verify_derivation_sources), ships its freshness envelope, is tenant-scoped, and NEVER materializes a raw session copy (projection_authority never exceeds 'derived'); reconciliation preserves the FIRST-captured evaluation time and NEVER silently accepts CHANGED semantic inputs under the SAME durable id — re-deriving the same id with different semantics raises IntegrityConflictError (changed inputs produce a distinct identity or that conflict); out-of-order ingestion of a NEW EARLIER round (a backfill) is SUPPORTED and derives its OWN distinct revision while established lineage records are PRESERVED (never rewritten, never silently replaced) — IntegrityConflictError stays reserved for incompatible payloads claiming the SAME existing identity; remediation is grounded in a PREVIOUSLY-ESTABLISHED finding (remediation_conditions = exactly the conditions an explicit TESTED retest proved absent, remediation_grounded) — the bare ABSENCE of a generic/unestablished asset cell is never remediation",
            "Durable EXV-ASSET-IDENTITY-1.0 (immutable once written) + EXV-CHANGE-LEDGER-1.0 + EXV-T2-JOIN-1.0 + EXV-FINDING-LINEAGE-1.0 records with deterministic ids; replay-idempotent; distinguishable at read time by derivation_rule_id; never security findings, never rankable/re-correlatable input",
            "Zero egress: the engine reads ONLY the injected DECLARED observation documents + the org memory store; no provider launch, no probe, no scan, no execution, no target request, no per-session ledger mutation (per-session ledgers stay append-only, 09 ss2 rule 2); the T2 join pass reads ONLY this org's store (cross-tenant/cross-org joining is structurally impossible and DENIED)",
            "Tenant/ownership scoping + redaction + retention (P12-06, DT-008/DT-009/DT-010, RISK-014/XDOM-014): memory is owner-scoped at BOTH read and write (anonymous keeps the legacy 'session:orgmem:<org>' ref; a keyed identity resolves to 'session:orgmem:<org>:<owner>', the engine FAILS CLOSED unless handed that owner's store, and owner_memory_snapshot returns the VOID for any non-owner or other-org caller — 404-no-oracle, a shared asset name never grants access across organizations); declared observations are deterministically REDACTED before derivation (secret-like cell KEYS / secret-shaped VALUES + note text -> ***, replays reconcile) and the client-safe read projection never exposes an internal fabric field (source refs, durable ids, digests, linkage ids); MemoryRetentionPolicy + evict_expired_memory evict expired change-ledger evidence together with its transitive citing closure (T2 joins + finding lineage + later ledgers) so the twin never holds orphan data and retained lineage can never expose removed source content — identity anchors are never evicted and the eviction is durable across restarts",
        ],
        "exclusions": [
            "Never converts absence into a finding or into remediation proof without an explicit TESTED absence; never auto-promotes memory to observed or to a security finding",
            "Never joins across canonical asset identities or org boundaries (cross-tenant DENY); a projection without join+provenance+freshness is not a projection; a T2 join never raises a source session's authority and never turns a COVERAGE_GAP into remediation or a finding",
            "Never infers resolution from a coverage gap: an untested round emits NO finding-lineage record and leaves the prior state standing; a recurrence never lifts the running WEAKEST authority and never turns a lineage record into a finding, into rankable source input, or into re-correlatable input",
            "Never materializes a raw session observation as a twin cell; never certifies a cell that fails source-reference provenance (source_ledger_digests that do not resolve to matching durable change-ledger records); never accepts a same-id re-derivation with changed semantic inputs (IntegrityConflictError — capture time is preserved from the FIRST derivation); never rewrites established lineage when a backfilled earlier round re-baselines the chain (the backfill derives its own distinct revision and prior records stay frozen)",
            "Never stores a raw credential (write-side redaction masks secret-like cells/notes BEFORE derivation so no derived record or projection can hold one); the read surface exposes ONLY public memory facts — never session/execution refs, provider/mesh ids, source observation/session refs, durable ids or digests, or internal linkage ids; never retains orphaned/expired evidence (retention eviction removes the whole citing closure; identity anchors are never evicted); never exposes another owner's or another org's twin (read: owner_memory_snapshot returns the VOID; write: the engine fails closed)",
            "Never certifies individual organizations, assets, conditions, or findings — only capability/operation + envelope",
        ],
    }


def asset_memory_certification_binding(
        evidence_bundle_digest: Optional[str] = None,
        ) -> CertificationSubject:
    """Frozen certification-subject BINDING for the phase-12 ledger (doc 07 §5).

    Deliberately SEPARATE from :func:`asset_memory_certification_subject` — that
    function is the plain DESCRIPTIVE DECLARATION (certifies nothing); this binding
    is the record-level subject that an issued CERT record actually binds to.
    ``adapter_implementation_digest`` is the SHA-256 of the phase-12 implementation
    SOURCE, COMBINED with the demonstrated-conformance evidence bundle digest when
    issuance supplies one (P12-07): a changed implementation source OR a changed
    conformance-evidence bundle changes the binding -> ``revalidate`` ->
    INVALIDATED (FX-028), so an old CERT claim can never silently outlive the
    revision + evidence it was bound to.
    """
    source = _memory_implementation_source_digest() or ""
    combined = source.encode("utf-8")
    if evidence_bundle_digest:
        combined = combined + b"/" + evidence_bundle_digest.encode("utf-8")
    return CertificationSubject(
        capability_id=CAPABILITY_ID,
        provider_id=PROVIDER_ID,
        provider_version=PROVIDER_VERSION,
        adapter_id=ADAPTER_ID,
        adapter_version=ADAPTER_VERSION,
        operation_contract_digest=_memory_operation_contract_digest(),
        action_profile_digest=_memory_action_profile_digest(),
        truth_ceiling_digest=_memory_truth_ceiling_digest(),
        capability_contract_schema_version="1.0.0",
        adapter_implementation_digest=hashlib.sha256(combined).hexdigest(),
        normalizer_schema_version="1.0.0",
    )


def asset_memory_certification_int_record(
        cert_id: str,
        subject: Optional[CertificationSubject] = None,
        ) -> CertificationRecord:
    """Appendable INT-bound record for the ledger (status UNBOUND, not yet CERT)."""
    return CertificationRecord(
        cert_id=cert_id,
        subject=subject or asset_memory_certification_binding(),
        status=CERTIFICATION_UNBOUND,
    )


def _memory_implementation_source_digest() -> Optional[str]:
    """SHA-256 of this module's own source (the implementation the CERT binds)."""
    try:
        source = inspect.getsource(inspect.getmodule(_memory_implementation_source_digest))
    except (OSError, TypeError):
        return None
    return hashlib.sha256(source.encode("utf-8")).hexdigest()


def _memory_operation_contract_digest() -> str:
    """Digest over the whole declaration: operations + envelope + ALL invariants.

    The conditions + exclusions ARE the semantic contract of the memory layer, so a
    change to any P12-01..06 invariant changes the operation-contract digest
    (FX-028 detects it even when identity versions are untouched).
    """
    payload = json.dumps(
        asset_memory_certification_subject(), sort_keys=True,
        separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _memory_action_profile_digest() -> str:
    subject = asset_memory_certification_subject()
    payload = json.dumps(
        {"operations": subject["operations"],
         "authority_envelope": subject["authority_envelope"]},
        sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _memory_truth_ceiling_digest() -> str:
    """Digest over the invariants (conditions + exclusions = the truth ceiling)."""
    subject = asset_memory_certification_subject()
    payload = json.dumps(
        {"conditions": subject["conditions"], "exclusions": subject["exclusions"]},
        sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def identity_anchors_retention_clean(
        store: Any, *, now_epoch: Optional[int] = None,
        policy: Optional[MemoryRetentionPolicy] = None,
        ) -> dict[str, Any]:
    """P12-07 phase-closure confirmation: retained identity anchors carry NO
    content the retention policy requires deleting.

    Computes the retention eviction closure exactly like :func:`evict_expired_memory`
    WITHOUT mutating the store, then confirms every surviving EXV-ASSET-IDENTITY-1.0
    anchor (1) is never itself in the eviction closure, (2) carries no
    ``observed_at_epoch`` evidence field (the ONLY content the policy time-expires),
    and (3) references no evicted ledger id through any reference/evidence field.
    Also documents that the policy MAY remove NEWER dependent records: the citing
    closure (T2 joins + finding lineage + later ledgers chaining an expired prior) is
    evicted with the expired evidence. Returns a report dict with ``clean`` plus the
    offending observation ids when any check fails.
    """
    now = int(now_epoch if now_epoch is not None else time.time())
    pol = policy if policy is not None else MemoryRetentionPolicy()
    records = list(store.records())
    by_id = {r.observation_id: r for r in records}
    anchors = [
        r for r in records
        if r.derivation_rule_id == ASSET_IDENTITY_DERIVATION_RULE_ID
    ]

    referenced_by: dict[str, set[str]] = {
        r.observation_id: set() for r in records
    }
    for rec in records:
        p = rec.semantic_payload or {}
        refs: set[str] = set()
        source_lineage = p.get("source_lineage") or {}
        for key in ("prior_observation_id", "earlier_observation_id",
                    "later_observation_id"):
            rid = source_lineage.get(key)
            if rid:
                refs.add(rid)
        proving = p.get("proving_observation_id")
        if proving:
            refs.add(proving)
        prior_lineage = p.get("prior_lineage_id")
        if prior_lineage:
            refs.add(prior_lineage)
        refs.update((dict(p.get("source_ledger_digests") or {})).keys())
        for rid in refs:
            if rid in by_id and rid != rec.observation_id:
                referenced_by[rid].add(rec.observation_id)

    expired = [
        r.observation_id for r in records
        if r.derivation_rule_id == CHANGE_LEDGER_DERIVATION_RULE_ID
        and int((r.semantic_payload or {}).get("observed_at_epoch") or 0)
        + int(pol.ledger_ttl_epochs) < now
    ]
    expired_set = set(expired)
    closure: set[str] = set()
    stack = list(expired)
    while stack:
        rid = stack.pop()
        if rid in closure:
            continue
        closure.add(rid)
        for citing in sorted(referenced_by.get(rid, ())):
            if citing not in closure:
                stack.append(citing)
    evicted = sorted(
        rid for rid in closure
        if by_id[rid].derivation_rule_id != ASSET_IDENTITY_DERIVATION_RULE_ID
    )
    evicted_set = set(evicted)
    newer_dependents = sorted(rid for rid in evicted if rid not in expired_set)

    in_closure = [a.observation_id for a in anchors if a.observation_id in evicted_set]
    with_expired_content = [
        a.observation_id for a in anchors
        if (a.semantic_payload or {}).get("observed_at_epoch") is not None
    ]
    referencing_evicted = []
    for a in anchors:
        p = a.semantic_payload or {}
        refs = set()
        refs.update((dict(p.get("source_ledger_digests") or {})).keys())
        for key in ("input_refs", "evidence_refs", "source_observation_refs"):
            value = p.get(key)
            if isinstance(value, (tuple, list)):
                refs.update(value)
            elif isinstance(value, str):
                refs.add(value)
        if refs & evicted_set:
            referencing_evicted.append(a.observation_id)

    clean = not (in_closure or with_expired_content or referencing_evicted)
    return {
        "anchors": len(anchors),
        "expired": tuple(expired),
        "newer_dependent_records_removed": tuple(newer_dependents),
        "evicted": tuple(evicted),
        "anchors_in_eviction_closure": tuple(in_closure),
        "anchors_with_retention_expired_content": tuple(with_expired_content),
        "anchors_referencing_evicted_ids": tuple(referencing_evicted),
        "clean": clean,
    }