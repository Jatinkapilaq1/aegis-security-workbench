"""FabricRecord four-class normalized record store (Phase 02, slice 02E).

Owns the normalized observation store: class-aware record envelope, collision-safe
(and secret-safe) observation IDs with an idempotent corruption guard, the
evidence boundary, UNTESTED coverage-obligation gate (FX-018), negative_meaning
discipline (FX-027), truth quarantine (FX-043), dt/session/restart isolation
(FX-023/FX-024/FX-040) and cause-specific UNAVAILABLE terminalization (FX-051).

Additive: `aegis/capabilities/` remains the live data source and nothing in
Phase-01 imports this module.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Optional

from aegis.fabric import adapter as _adapter
from aegis.fabric import types as _types

# ---------------------------------------------------------------------------
# 1. Record classes / kinds / modes (canonical source: types.py)
# ---------------------------------------------------------------------------

CLASS_TARGET_OBSERVATION = _types.CLASS_TARGET_OBSERVATION
CLASS_COVERAGE_FACT = _types.CLASS_COVERAGE_FACT
CLASS_POLICY_FACT = _types.CLASS_POLICY_FACT
CLASS_REVIEW_FACT = _types.CLASS_REVIEW_FACT

KIND_POSITIVE = _types.KIND_POSITIVE
KIND_NEGATIVE = _types.KIND_NEGATIVE
KIND_INCONCLUSIVE = _types.KIND_INCONCLUSIVE
KIND_NOT_APPLICABLE = _types.KIND_NOT_APPLICABLE
KIND_PARTIAL_OBSERVATION = _types.KIND_PARTIAL_OBSERVATION
KIND_UNTESTED = _types.KIND_UNTESTED
KIND_COULD_NOT_TEST = _types.KIND_COULD_NOT_TEST
KIND_PROVIDER_UNAVAILABLE = _types.KIND_PROVIDER_UNAVAILABLE
KIND_UNSUPPORTED = _types.KIND_UNSUPPORTED
KIND_CANCELLED = _types.KIND_CANCELLED
KIND_DENIED = _types.KIND_DENIED
KIND_HUMAN_REVIEW_REQUIRED = _types.KIND_HUMAN_REVIEW_REQUIRED
KIND_HUMAN_REVIEW_ATTESTATION = _types.KIND_HUMAN_REVIEW_ATTESTATION

MODE_AUTHORITATIVE_LEGACY = _types.MODE_AUTHORITATIVE_LEGACY
MODE_AUTHORITATIVE_FABRIC = _types.MODE_AUTHORITATIVE_FABRIC
MODE_SHADOW_PLAN = _types.MODE_SHADOW_PLAN
MODE_SHADOW_IMPORT = _types.MODE_SHADOW_IMPORT
MODE_DUAL_RUN_DIAGNOSTIC = _types.MODE_DUAL_RUN_DIAGNOSTIC

TRUTH_ELIGIBLE_MODES = frozenset({
    MODE_AUTHORITATIVE_LEGACY,
    MODE_AUTHORITATIVE_FABRIC,
})

COMPARISON_MODES = frozenset({
    MODE_SHADOW_PLAN,
    MODE_SHADOW_IMPORT,
    MODE_DUAL_RUN_DIAGNOSTIC,
})

# Ranking-derived records are never security findings (P3-09 semantics).
# Classification is deterministic from a record's `derivation_rule_id` at read
# time: the rule id is a module constant here, so a fresh process that imports
# only the record reader (a correlation/recovery path that never touches the
# producer engine) still excludes ranking records. No import-time registration
# by the producer is required.
RANKING_DERIVATION_RULE_ID = "EXV-AEGIS-PRIORITIZATION-1.0"
RANKING_DERIVATION_IDS: frozenset[str] = frozenset({RANKING_DERIVATION_RULE_ID})

# Correlation-derived merged findings (P4-01, XDOM-009). They ARE findings, so
# they still render as security findings and stay rankable, but a correlation
# pass never re-correlates its own output (deterministic read-time guard, like
# the ranking guard above — no producer import required).
FINDING_DEDUP_DERIVATION_RULE_ID = "EXV-FINDING-DEDUP-1.0"
FINDING_DEDUP_DERIVATION_IDS: frozenset[str] = frozenset(
    {FINDING_DEDUP_DERIVATION_RULE_ID}
)

# Correlation dedupe DECISION records (P4-02, XDOM-009). These are the written
# merge-decision records that bind dedupe_key + canonical normalization +
# per-source evidence refs + merge decision + provenance (P1-08). They are
# ledger records about the merge — never security findings themselves and never
# rankable source input (deterministic read-time guard; no producer import).
DEDUPE_DECISION_DERIVATION_RULE_ID = "EXV-FINDING-DEDUP-DECISION-1.0"
DEDUPE_DECISION_DERIVATION_IDS: frozenset[str] = frozenset(
    {DEDUPE_DECISION_DERIVATION_RULE_ID}
)

# Truth-state decision records (P5-01, TRUTH-1..11). These are the written
# authority-envelope claims about a source observation (restriction / bounded
# negative meaning). They are epistemically about OTHER records, never security
# findings themselves and never rankable/re-correlatable source input
# (deterministic read-time guard; no producer import).
TRUTH_CLAIM_DERIVATION_RULE_ID = "EXV-TRUTH-CLAIM-1.0"
TRUTH_CLAIM_DERIVATION_IDS: frozenset[str] = frozenset(
    {TRUTH_CLAIM_DERIVATION_RULE_ID}
)

# Bounded-negative DECISION records (P5-03, TRUTH-6 / REQ-CAP-044 / §6). These
# are the written tested-absence decisions about a NEGATIVE source observation:
# tested-not-observed under an explicit bounded negative_meaning with source
# evidence and tested-condition limits. They are epistemically about other
# records — never security findings, never rankable/re-correlatable input
# (deterministic read-time guard; no producer import).
NEGATIVE_MEANING_DERIVATION_RULE_ID = "EXV-NEGATIVE-MEANING-1.0"
NEGATIVE_MEANING_DERIVATION_IDS: frozenset[str] = frozenset(
    {NEGATIVE_MEANING_DERIVATION_RULE_ID}
)

# Relevance-hypothesis markers (P5-03, TRUTH-3/4, XDOM-011). CTI/ATT&CK and AI
# hypotheses (payload ``hypothesis_namespace``) live in a SEPARATE namespace and
# are never auto-promoted to findings, rankable source input, or re-correlatable
# input (deterministic read-time guard reading the payload; no producer import).
RELEVANCE_HYPOTHESIS_PAYLOAD_KEY = "hypothesis_namespace"
RELEVANCE_HYPOTHESIS_DERIVATION_RULE_ID = "EXV-RELEVANCE-HYPOTHESIS-1.0"
RELEVANCE_HYPOTHESIS_DERIVATION_IDS: frozenset[str] = frozenset(
    {RELEVANCE_HYPOTHESIS_DERIVATION_RULE_ID}
)
RELEVANCE_HYPOTHESIS_NAMESPACES: frozenset[str] = frozenset(
    {"CTI", "ATTACK", "AI"}
)

# Investigation DISCIPLINE DECISION records (Phase 06, P6-01). The durable
# derived adjudications of the investigation layer's hypotheses and planned
# tests (aegis/intel/investigation.py, CR3) — hypothesis-until-evidence and
# planning-never-executes. They reuse the ESTABLISHED derived-artifact
# representation (TARGET_OBSERVATION + KIND_POSITIVE + derivation_rule_id, like
# EXV-TRUTH-CLAIM / EXV-NEGATIVE-MEANING-1.0): epistemically about other records,
# never security findings, never rankable re-correlatable input. Deterministic
# read-time distinction by ``derivation_rule_id`` (no producer import).
INVESTIGATION_DISCIPLINE_DERIVATION_RULE_ID = "EXV-INVESTIGATION-DISCIPLINE-1.0"
INVESTIGATION_DISCIPLINE_DERIVATION_IDS: frozenset[str] = frozenset(
    {INVESTIGATION_DISCIPLINE_DERIVATION_RULE_ID}
)

# Execution-PROOF ledger ADJUDICATION records (Phase 07, P7-01). The durable
# derived classifications of the OR-2B1 execution-proof ledger records
# (aegis/intel/proof.py): executed-truth + provenance closure + effective
# visibility for one proof record that ACTUALLY ran through the ledger. These
# are the fabric truth plane about the proof records — they reuse the
# ESTABLISHED derived-artifact representation (TARGET_OBSERVATION + KIND_POSITIVE
# + derivation_rule_id, like EXV-TRUTH-CLAIM / EXV-INVESTIGATION-DISCIPLINE).
# Epistemically about other records; never security findings, never rankable
# source input, never re-correlatable (deterministic read-time distinction by
# ``derivation_rule_id``; no producer import required).
PROOF_ADJUDICATION_DERIVATION_RULE_ID = "EXV-PROOF-LEDGER-1.0"
PROOF_ADJUDICATION_DERIVATION_IDS: frozenset[str] = frozenset(
    {PROOF_ADJUDICATION_DERIVATION_RULE_ID}
)

# VISUAL-evidence ADJUDICATION records (Phase 08, P8-01). The durable derived
# classifications of the OR-2B2 visual ledger records (aegis/intel/visual.py):
# capture-truth + materiality + provenance closure + artifact integrity +
# effective visibility/disclosure for one visual record. They reuse the
# ESTABLISHED derived-artifact representation (TARGET_OBSERVATION + KIND_POSITIVE
# + derivation_rule_id, like EXV-PROOF-LEDGER-1.0 / EXV-INVESTIGATION-DISCIPLINE).
# Epistemically about other records; never security findings, never rankable
# source input, never re-correlatable (deterministic read-time distinction by
# ``derivation_rule_id``; no producer import required).
VISUAL_ADJUDICATION_DERIVATION_RULE_ID = "EXV-VISUAL-EVIDENCE-1.0"
VISUAL_ADJUDICATION_DERIVATION_IDS: frozenset[str] = frozenset(
    {VISUAL_ADJUDICATION_DERIVATION_RULE_ID}
)

# EPISTEMIC-attack-graph ADJUDICATION records (Phase 09). The durable derived
# classifications of the CR3 deterministic attack graph (aegis/reasoning/graph.py,
# docs/specs/investigation_contract_v1.md §4): every graph node/edge is labeled
# with its provenance tier (observed/derived/hypothesis) and, for finding nodes
# only, an exploitation claim that derives EXCLUSIVELY from the intel casefile
# EXPLOITABILITY closure (aegis/intel/casefile.py) — never from a hypothesis
# attack path. A possible attack path (hypothesis chain) is never presented as
# proven exploitation. These reuse the ESTABLISHED derived-artifact representation
# (TARGET_OBSERVATION + KIND_POSITIVE + derivation_rule_id, like EXV-VISUAL-
# EVIDENCE-1.0 / EXV-PROOF-LEDGER-1.0). Epistemically about the graph elements;
# never security findings, never rankable source input, never re-correlatable
# (deterministic read-time distinction by ``derivation_rule_id``; no producer
# import required).
EPISTEMIC_GRAPH_ADJUDICATION_DERIVATION_RULE_ID = "EXV-EPISTEMIC-GRAPH-1.0"
EPISTEMIC_GRAPH_ADJUDICATION_DERIVATION_IDS: frozenset[str] = frozenset(
    {EPISTEMIC_GRAPH_ADJUDICATION_DERIVATION_RULE_ID}
)

# EXECUTION-EVIDENCE ledger records (Phase 18, OBS-006 runtime-evidence work). The
# durable per-attempt fact of what actually happened at the provider boundary of ONE
# (execution_ref, execution_attempt_id): whether a provider was LAUNCHED
# (``provider_started``) and whether it actually EXCHANGED with the target
# (``provider_interacted_with_target``). These are the runtime's own testimony about
# an attempt — a start is never recorded as an interaction — and they reuse the
# ESTABLISHED derived-artifact representation (TARGET_OBSERVATION + KIND_POSITIVE +
# derivation_rule_id, like EXV-PROOF-LEDGER-1.0 / EXV-VISUAL-EVIDENCE-1.0). They are
# epistemically about the attempt, never security findings, never rankable source
# input, never re-correlatable (deterministic read-time distinction by
# ``derivation_rule_id``; no producer import required).
EXECUTION_EVIDENCE_DERIVATION_RULE_ID = "EXV-EXECUTION-EVIDENCE-1.0"
EXECUTION_EVIDENCE_DERIVATION_IDS: frozenset[str] = frozenset(
    {EXECUTION_EVIDENCE_DERIVATION_RULE_ID}
)

# NEXT-BEST-TEST ADJUDICATION records (Phase 10, ADV-NBT). The durable derived
# recommendations of "what to test next" computed from the CR3 deterministic attack
# graph (aegis/reasoning/graph.py, docs/specs/investigation_contract_v1.md §4): an
# isolated hypothesis step (zero evidence-match edges, §4.4.3/§4.4.4) IS the testable
# evidence gap; the recommendation is a hypothesis-tier claim (never observed/derived,
# never upgrades evidence) that NEVER selects an operation/action-profile and NEVER
# escalates into resolution or execution (docs/specs/capability_contract_v1.md §5:
# "The Fabric ... is NOT Next-Best-Test"; docs/specs/capability_execution_model_v1.md §2:
# "Fabric is NOT Next-Best-Test"). Chain/impact hypotheses are unverifiable by derivation
# (§4) and are never recommended. These reuse the ESTABLISHED derived-artifact
# representation (TARGET_OBSERVATION + KIND_POSITIVE + derivation_rule_id, like
# EXV-EPISTEMIC-GRAPH-1.0). Epistemically recommendations; never security findings,
# never rankable source input, never re-correlatable (deterministic read-time
# distinction by ``derivation_rule_id``; no producer import required).
NEXT_BEST_TEST_DERIVATION_RULE_ID = "EXV-NEXT-BEST-TEST-1.0"
NEXT_BEST_TEST_DERIVATION_IDS: frozenset[str] = frozenset(
    {NEXT_BEST_TEST_DERIVATION_RULE_ID}
)

# CONTINUOUS-INTELLIGENCE relevance-hypothesis records (Phase 11, P11-01). The
# durable derived relevance hypotheses a DECLARED external feed document (NVD /
# CISA-KEV) contributes for fingerprinted local products (TRUTH-3, XDOM-011,
# Atlas §5 truth-authority source matrix, WAVE-4 -> Phase 11 derived-observation
# feeds): each carries the feed's provenance, freshness, trust rating, and the
# CTI ``hypothesis_namespace`` payload marker — authority stays ``hypothesis``,
# ``auto_promoted`` stays False, and the record NEVER renders as a security
# finding or feeds rank/correlation (deterministic read-time distinction by
# ``derivation_rule_id``; no producer import required). This is the read-time
# counterpart of the legacy feed enrichment's doctrine fix (external intel is
# never auto-promoted into a locally confirmed finding).
CONTINUOUS_INTELLIGENCE_DERIVATION_RULE_ID = "EXV-CONTINUOUS-INTELLIGENCE-1.0"
CONTINUOUS_INTELLIGENCE_DERIVATION_IDS: frozenset[str] = frozenset(
    {CONTINUOUS_INTELLIGENCE_DERIVATION_RULE_ID}
)

# ATTACK-MAPPING contextual hypothesis records (Phase 11, P11-05; CAP-CTI-MAPPING /
# PROV-CTI-ATTACKMAP, tool-matrix A0). The durable derived ATT&CK-context hypothesis is
# a deterministic mapping over observed behaviors (local products + the DECLARED feed
# association) contributes (SQ-CTI-005/006): each names the observed product ref, mapped
# MITRE ATT&CK technique ids, the basis rule, and the ATTACK ``hypothesis_namespace``
# payload marker (XDOM-011) — authority stays ``hypothesis``, ``auto_promoted`` stays
# False, ``possible_attack_path`` stays False (a technique mapping is contextual
# association, never proof of exploitation or of a real attack path), and the record
# NEVER renders as a security finding or feeds rank/correlation. Read-time distinction
# by ``derivation_rule_id`` (no producer import required).
ATTACK_MAPPING_DERIVATION_RULE_ID = "EXV-ATTACK-MAPPING-1.0"
ATTACK_MAPPING_DERIVATION_IDS: frozenset[str] = frozenset(
    {ATTACK_MAPPING_DERIVATION_RULE_ID}
)

# ASSET-IDENTITY organization-memory records (Phase 12, P12-02; CAP-EXV-OSM,
# DT-001). The durable canonical asset identity for an authorized asset under an
# organization/scope boundary — a deterministic, secret-safe canonical key f(org
# boundary, asset type, canonical asset name) — anchored ONCE per asset (immutable
# once durable). It is a materialized-DERIVED memory projection: authority never
# above ``derived``, never a security finding, never rankable source input, never
# re-correlatable (P0-07, DT-011); distinguishable at read time by
# ``derivation_rule_id`` (no producer import required).
ASSET_IDENTITY_DERIVATION_RULE_ID = "EXV-ASSET-IDENTITY-1.0"
ASSET_IDENTITY_DERIVATION_IDS: frozenset[str] = frozenset(
    {ASSET_IDENTITY_DERIVATION_RULE_ID}
)

# CHANGE-LEDGER organization-memory records (Phase 12, P12-03; CAP-EXV-OSM,
# DT-003/DT-011). The durable per-asset before/after drift claim over source
# lineage with explicit observed-at epochs: a delta is UNCHANGED / MODIFIED /
# INTRODUCED / REMOVED / UNOBSERVED, and REMOVED requires an explicit TESTED
# absence — missing or untested data is never evidence of remediation. Authority
# is the WEAKEST source projection authority (never above ``derived``, never
# ``observed``); never a security finding, never rankable source input, never
# re-correlatable; distinguishable at read time by ``derivation_rule_id``.
CHANGE_LEDGER_DERIVATION_RULE_ID = "EXV-CHANGE-LEDGER-1.0"
CHANGE_LEDGER_DERIVATION_IDS: frozenset[str] = frozenset(
    {CHANGE_LEDGER_DERIVATION_RULE_ID}
)

# T2 cross-session correlation join projections (Phase 12, P12-01; CAP-EXV-OSM,
# DT-001/DT-011, 09 §2). The durable derived record that references BOTH source
# session ids + observation refs + explicit observed-at epochs, states HOW they
# were joined (T2: same canonical asset identity + same org boundary), carries a
# freshness envelope (expired -> stale, never current), and inherits the WEAKEST
# source authority (never above ``derived``, never ``observed``). Cross-tenant
# correlation is DENIED by default (09 §2 rule 1, P0-06) — the join only ever
# reads within the org-bound memory store, and missing/untested coverage is
# COVERAGE_GAP (never remediation). Never a security finding, never rankable
# source input, never re-correlatable; distinguishable at read time by
# ``derivation_rule_id``.
T2_JOIN_DERIVATION_RULE_ID = "EXV-T2-JOIN-1.0"
T2_JOIN_DERIVATION_IDS: frozenset[str] = frozenset(
    {T2_JOIN_DERIVATION_RULE_ID}
)

# FINDING-LINEAGE organization-memory records (Phase 12, P12-04; CAP-EXV-OSM,
# DT-004 / SQ-VER-001..010 / SQ-REM-012). The durable per-
# (canonical asset identity, condition) record that tracks whether a condition
# persists — with states (current / remediated / regressed / retested) that
# reference the PROVING session IDs + observation refs + durable observation id
# of the round that proved them. One record per condition per TESTED round in
# which the condition is in that round's tested scope: each walks the chain
# through time (``prior_lineage_id``, accumulated ``lineage_sessions``), a
# recurrence never inflates confidence (running WEAKEST authority accumulation,
# cap ``derived``, never ``observed``, never auto-promoted), and missing/
# untested coverage emits NO record and never implies resolution (REMEDIATED
# ONLY from an explicit TESTED absence; TRUTH-7). The freshness envelope is
# frozen at derivation (expired -> stale, never current; 09 §2 rule 3). Never a
# security finding, never rankable source input, never re-correlatable;
# distinguishable at read time by ``derivation_rule_id``.
FINDING_LINEAGE_DERIVATION_RULE_ID = "EXV-FINDING-LINEAGE-1.0"
FINDING_LINEAGE_DERIVATION_IDS: frozenset[str] = frozenset(
    {FINDING_LINEAGE_DERIVATION_RULE_ID}
)

# SECURITY-DIGITAL-TWIN truth-cell projections (Phase 13, P13-01; CAP-EXV-TWIN,
# DT-005/DT-011/DT-012/DT-013, 10 §1/§2). The durable materialized-DERIVED truth
# cell for one canonical asset under one org: per-question truth state +
# authority envelope derived from the WEAKEST source cell of the LATEST
# source-referenced change-ledger record. It ships a provenance certificate
# (DT-013) + a freshness envelope FROZEN at derivation (freshness is about the
# SOURCE epoch, never the computation instant — a stale source renders the cell
# stale even when freshly computed), is invalidatable/superseded on read when a
# newer source round changes the answer, and carries
# ``execution_authorization="none"`` + ``fresh_testing=False``: a projected model
# NEVER implies fresh testing or execution authorization (its only input is the
# durable org-memory store — it reads NO target, launches NO provider, and can
# never consent to a real change, 10 §1 TAX-A5). Never a security finding, never
# rankable source input, never re-correlatable; distinguishable at read time by
# ``derivation_rule_id`` (no producer import required).
TWIN_TRUTH_CELL_DERIVATION_RULE_ID = "EXV-TWIN-TRUTH-CELL-1.0"
TWIN_TRUTH_CELL_DERIVATION_IDS: frozenset[str] = frozenset(
    {TWIN_TRUTH_CELL_DERIVATION_RULE_ID}
)

# SECURITY-DIGITAL-TWIN coverage-map projections (Phase 13, P13-01; CAP-EXV-TWIN,
# DT-006). The durable per-(canonical asset, question) coverage entry derived
# from the observation history (answered / current / stale / never), carrying the
# same provenance certificate + frozen freshness envelope and the same
# execution_authorization="none" invariant. Never a security finding, never
# rankable source input, never re-correlatable; distinguishable at read time by
# ``derivation_rule_id`` (no producer import required).
TWIN_COVERAGE_DERIVATION_RULE_ID = "EXV-TWIN-COVERAGE-1.0"
TWIN_COVERAGE_DERIVATION_IDS: frozenset[str] = frozenset(
    {TWIN_COVERAGE_DERIVATION_RULE_ID}
)

# BUSINESS-LOGIC SECURITY classification records (Phase 14, P14-01; CAP-EXV-BUSLOGIC,
# roadmap ``06`` line 47 "BUSINESS-LOGIC SECURITY ENGINE"). The durable derived
# classifications of DECLARED business-logic weakness assertions as
# ``suspected`` vs ``demonstrated`` (suspected weaknesses stay distinct from
# demonstrated violations; a demonstration requires a completed positive test
# with resolving evidence, CR3 / investigation_contract_v1 §1/§2), carrying
# TRUTH-6 absence semantics (``untested`` vs ``tested_not_observed``) and the
# state-changing-test authorization posture computed ONLY by reusing the
# existing ``effective_execution_authorization`` machinery (P6-02, planning_
# contract_v1 §2/§2.3) — the ENGINE never authorizes and never executes
# (``would_execute_here`` always False; planning and inferred attack paths never
# upgrade and never authorize a state-changing test, TAX-A5). The record reuses
# the ESTABLISHED derived-artifact representation (TARGET_OBSERVATION +
# KIND_POSITIVE + derivation_rule_id, like EXV-TWIN-TRUTH-CELL-1.0 /
# EXV-INVESTIGATION-DISCIPLINE-1.0). Never a security finding, never rankable
# source input, never re-correlatable; distinguishable at read time by
# ``derivation_rule_id`` (no producer import required).
BUSINESS_LOGIC_DERIVATION_RULE_ID = "EXV-BUSINESS-LOGIC-1.0"
BUSINESS_LOGIC_DERIVATION_IDS: frozenset[str] = frozenset(
    {BUSINESS_LOGIC_DERIVATION_RULE_ID}
)

# SECURITY-PACK ASSESSMENT records (Phase 15, P15-05; CAP-EXV-SECURITY-PACK). The
# durable derived composition over a verified multi-domain security pack: one
# TARGET_OBSERVATION summarising each member's terminal state / extent / evidence with
# the members' real P15-04 execution/attempt identities named in ``input_refs``. It is
# a materialized composition, not a capability execution of its own and not a new
# finding: it reuses the ESTABLISHED derived-artifact representation
# (TARGET_OBSERVATION + KIND_POSITIVE + derivation_rule_id, like
# EXV-INVESTIGATION-DISCIPLINE-1.0 / EXV-BUSINESS-LOGIC-1.0). Never a security finding,
# never rankable source input, never re-correlatable; distinguishable at read time by
# ``derivation_rule_id`` (no producer import required).
SECURITY_PACK_ASSESSMENT_DERIVATION_RULE_ID = "EXV-SECURITY-PACK-ASSESSMENT-1.0"
SECURITY_PACK_ASSESSMENT_DERIVATION_IDS: frozenset[str] = frozenset(
    {SECURITY_PACK_ASSESSMENT_DERIVATION_RULE_ID}
)

# Cross-domain T3 MAPPING records (Phase 16, P16-01, E11a; CAP-EXV-XDOM,
# 09_CROSS_DOMAIN_REQUIREMENTS.md section 2 T3 row, P0-06). The durable derived edge
# between two genuinely distinct-domain sources that carry a DECLARED shared
# identifier under the same organization boundary. T3 is "a MAPPING, not a merge" and
# "a mapping never merges session data into a finding lineage" - which is exactly why
# this rule id MUST be registered here: an unregistered derived TARGET_OBSERVATION
# would render as a security finding. Never a security finding, never rankable source
# input, never re-correlatable; distinguishable at read time by
# ``derivation_rule_id`` (no producer import required).
CROSS_DOMAIN_MAPPING_DERIVATION_RULE_ID = "EXV-CROSS-DOMAIN-MAPPING-1.0"
CROSS_DOMAIN_MAPPING_DERIVATION_IDS: frozenset[str] = frozenset(
    {CROSS_DOMAIN_MAPPING_DERIVATION_RULE_ID}
)

# ---------------------------------------------------------------------------
# 2. Envelope + record
# ---------------------------------------------------------------------------

RECORD_COMMITMENT_DURABLE = "DURABLE"
RECORD_COMMITMENT_EPHEMERAL = "EPHEMERAL"

WRITE_STATUS_WRITTEN = "WRITTEN"
WRITE_STATUS_IDEMPOTENT_NOOP = "IDEMPOTENT_NOOP"


@dataclass(frozen=True)
class ObservationRecord:
    """Canonical normalized FabricRecord (normalized_observation §3)."""

    observation_id: str
    record_class: str
    record_kind: str
    observed_at_utc: datetime
    execution_mode: str
    capability_id: str
    operation_id: str
    execution_ref: str
    execution_attempt_id: str
    session_ref: str
    commitment: str = RECORD_COMMITMENT_DURABLE
    process_boot_id: Optional[str] = None
    monotonic_ns: Optional[int] = None
    provider_id: Optional[str] = None
    adapter_id: Optional[str] = None
    provider_version: Optional[str] = None
    adapter_version: Optional[str] = None
    normalizer_schema_version: Optional[str] = None
    target_refs: tuple[str, ...] = ()
    authorization_refs: tuple[str, ...] = ()
    scope_refs: tuple[str, ...] = ()
    evidence_refs: tuple[str, ...] = ()
    raw_artifact_refs: tuple[str, ...] = ()
    polarity: Optional[str] = None
    confidence_ceiling: Optional[float] = None
    truth_authority_ceiling: Optional[str] = None
    negative_meaning: Optional[str] = None
    partial_flag: bool = False
    limitations: tuple[str, ...] = ()
    correlation_keys: tuple[str, ...] = ()
    derivation_rule_id: Optional[str] = None
    input_refs: tuple[str, ...] = ()
    reviewer_ref: Optional[str] = None
    human_review_identity: Optional[str] = None
    semantic_payload: Mapping[str, Any] = field(default_factory=dict)


class EnvelopeViolation(ValueError):
    """A record violates its class-aware provenance envelope."""


class NegativeMeaningViolation(ValueError):
    """negative_meaning is missing, unbounded, or asserts a safety claim."""


class IntegrityConflictError(ValueError):
    """Same observation_id replayed with a different canonical payload."""


class CrossSessionError(ValueError):
    """A record or projection crossed a session boundary."""


class EvidenceBoundaryViolation(ValueError):
    """Raw provider output breached the evidence boundary."""


class TruthQuarantineViolation(ValueError):
    """A shadow/diagnostic record was routed toward customer truth."""


class UnknownCoverageObligation(ValueError):
    """UNTESTED was requested without an explicit coverage obligation."""


class UnknownUnavailableCause(ValueError):
    """UNAVAILABLE terminalization with an unrecognised cause."""


class DuplicateEvidenceRef(ValueError):
    """Evidence record already exists in the store."""


# ---------------------------------------------------------------------------
# 3. Observation ID derivation (FX-037, FRZ5-P0-03)
# ---------------------------------------------------------------------------


def derive_observation_id(*, session_ref: str, execution_ref: str,
                          execution_attempt_id: str, record_class: str,
                          record_kind: str, producer_id: str,
                          producer_version: str,
                          local_record_key: str) -> str:
    """Deterministic, collision-safe, secret-safe observation id (FX-037).

    The derivation basis is the fixed input set named by the spec: session/
    engagement + execution_ref + execution_attempt_id + class/kind + producer
    identity/schema/version + stable local record key. Raw secrets are never
    part of the basis. Replay of the same inputs yields the identical id.
    """
    basis = "|".join((
        session_ref,
        execution_ref,
        execution_attempt_id,
        record_class,
        record_kind,
        producer_id,
        producer_version,
        local_record_key,
    ))
    digest = hashlib.sha256(basis.encode("utf-8")).hexdigest()
    return f"fabric-observation:{digest}"


def canonical_payload_digest(record: ObservationRecord) -> str:
    """Canonical secret-safe digest of the semantic payload (P1-06)."""
    body = json.dumps(
        dict(record.semantic_payload),
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


# Capture-time fields on a durable derived projection are FROZEN at the FIRST
# derivation and are therefore EXCLUDED from reconciliation-equivalence checks
# (P12-05 / DT-011 phase 12): an exact-content replay under the same durable id
# must reconcile WITHOUT disturbing the captured evaluation instant or its frozen
# envelope flags. These fields are run-time provenance, not semantic inputs, and
# live EXACTLY at the two documented paths below — the payload TOP LEVEL (every
# flat P12-05 record) and the twin's nested DT-013 ``provenance_certificate``
# (phase 13). Reconciliation equivalence NEVER masks by field NAME at arbitrary
# depth: a genuine semantic cell/note value named ``expired``/``stale`` stays
# digest-bearing, so a content change under the same durable id surfaces as a
# distinct identity or an IntegrityConflictError — never a silent acceptance.
DERIVATION_CAPTURE_TIME_FIELDS = frozenset({
    "memory_evaluated_at_epoch",
    "evaluated_at_epoch",
    "expired",
    "stale",
})

# The run-time freshness facts repeated INSIDE the twin's nested DT-013
# provenance certificate. The container is produced EXCLUSIVELY by
# ``security_twin.compute_twin_provenance_certificate`` (no user content), so
# masking these three keys in that container cannot hide a semantic change.
CERTIFICATE_CAPTURE_TIME_FIELDS = frozenset({
    "evaluated_at_epoch",
    "expired",
    "stale",
})

_DOCUMENTED_CAPTURE_CONTAINER = "provenance_certificate"

# Phase-14 EXV-BUSINESS-LOGIC-1.0 frozen authorization-posture container. The
# BL classification engine captures the run-time authorization posture
# (execution_authorized / effective_execution_authorized / chain_would_authorize /
# authorization_failures / posture note) at the FIRST derivation of an
# assessment and FREEZES it there (``docs/fabric_phase_14_business_logic_security_engine_status.md``
# P14-02 AC-19): a later run with DIFFERENT authorization state must reconcile
# as equivalent (0 written) and NEVER rewrite a historical assessment — so the
# whole container is masked from reconciliation-equivalence. It is produced
# EXCLUSIVELY by ``business_logic_security.build_business_logic_classification_record``
# (verified via grep: no other producer writes a top-level ``authorization_posture``),
# so masking that one documented container cannot hide a semantic change.
POSTURE_CAPTURE_CONTAINER = "authorization_posture"


def _mask_reconciliation_fields(value):
    """Drop P12-05 capture-time fields ONLY at their documented paths.

    (1) the payload TOP LEVEL (the four flat P12-05 fields); (2) inside a
    TOP-LEVEL ``provenance_certificate`` (the twin's nested DT-013 envelope
    facts); and (3) an entire TOP-LEVEL ``authorization_posture`` container
    (the phase-14 EXV-BUSINESS-LOGIC-1.0 frozen authorization posture, see
    :data:`POSTURE_CAPTURE_CONTAINER`). No name-based masking at arbitrary
    depth — a semantic field named like a capture-time field (for example a
    cell value whose key is literally ``stale``) is preserved, so an exact-
    content replay reconciles while a changed semantic input under the SAME
    durable id still raises ``IntegrityConflictError``. Pre-phase-13 payloads
    carry the four fields only at the top level, so this scoped mask is
    digest-identical to the historical behavior for them; pre-phase-14 payloads
    never carry ``authorization_posture``.
    """
    if not isinstance(value, dict):
        return value
    return {
        key: _mask_certificate_capture_fields(item)
        if key == _DOCUMENTED_CAPTURE_CONTAINER else item
        for key, item in value.items()
        if key not in DERIVATION_CAPTURE_TIME_FIELDS
        and key != POSTURE_CAPTURE_CONTAINER
    }


def _mask_certificate_capture_fields(certificate):
    if not isinstance(certificate, dict):
        return certificate
    return {
        key: item for key, item in certificate.items()
        if key not in CERTIFICATE_CAPTURE_TIME_FIELDS
    }


def persistence_equivalence_digest(record: ObservationRecord) -> str:
    """Semantic-content digest with capture-time fields masked (P12-05).

    Two derived records are reconciliation-equivalent when they derive the SAME
    durable id and this digest matches after masking the four P12-05 capture-time
    fields at the payload TOP LEVEL, inside a top-level ``provenance_certificate``,
    and the whole top-level ``authorization_posture`` container (an exact replay
    across a wall-clock boundary reconciles; a phase-14 re-run with DIFFERENT
    authorization posture FREEZES the first-captured posture and reconciles).
    A semantic value that merely SHARES one of those NAMES (for example a cell
    key ``stale``) is never masked — the durable FIRST capture is preserved and
    the existing record is never rewritten.
    """
    body = _mask_reconciliation_fields(dict(record.semantic_payload))
    encoded = json.dumps(
        body,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def reconcile_derived_record(
    record_store: RecordStore,
    derived_record: ObservationRecord,
) -> bool:
    """Persist-or-reconcile a derived projection under the P12-05 invariant.

    Returns ``True`` when ``derived_record`` was WRITTEN and ``False`` when it
    reconciled against an existing durable record whose semantic content is
    EQUIVALENT (capture-time fields masked): the FIRST-captured evaluation time
    and the existing record's digest are preserved. Re-deriving the SAME durable
    id with DIFFERENT semantic inputs raises ``IntegrityConflictError`` — changed
    inputs must produce a distinct identity (content-bearing derivation keys) or
    this integrity conflict, never a silent acceptance under an unchanged id.
    """
    existing = record_store.get(derived_record.observation_id)
    if existing is None:
        record_store.put(derived_record)
        return True
    if persistence_equivalence_digest(derived_record) == (
        persistence_equivalence_digest(existing)
    ):
        return False
    raise IntegrityConflictError(
        f"observation {derived_record.observation_id} re-derived with CHANGED "
        f"semantic inputs under the same durable id (capture time is preserved "
        f"from the FIRST derivation); changed inputs must produce a distinct "
        f"identity or this integrity conflict"
    )


# ---------------------------------------------------------------------------
# 4. Class-aware envelope enforcement (P0-02, FRZ5-P1-02)
# ---------------------------------------------------------------------------


def validate_record_envelope(record: ObservationRecord) -> None:
    """Enforce the class-aware provenance envelope before commit (FX-052/FX-031)."""
    if record.execution_mode not in _types.EXECUTION_MODES:
        raise EnvelopeViolation(
            f"unknown execution_mode {record.execution_mode!r}"
        )
    if record.record_class not in _types.RECORD_CLASSES:
        raise EnvelopeViolation(
            f"unknown record_class {record.record_class!r}"
        )
    if record.record_kind not in _types.ALL_RECORD_KINDS:
        raise EnvelopeViolation(
            f"unknown record_kind {record.record_kind!r}"
        )
    if _types.record_kind_class(record.record_kind) != record.record_class:
        raise EnvelopeViolation(
            f"record_kind {record.record_kind!r} does not belong to "
            f"{record.record_class!r}"
        )
    if record.record_class == CLASS_REVIEW_FACT:
        if _types.record_kind_class(record.record_kind) != CLASS_REVIEW_FACT:
            raise EnvelopeViolation("review fact with non-review kind")
        return
    if record.record_class == CLASS_TARGET_OBSERVATION:
        if record.adapter_id == _adapter.ADAPTER_NOT_APPLICABLE:
            if not record.reviewer_ref:
                raise EnvelopeViolation(
                    "dedicated HUMAN_REVIEW TARGET_OBSERVATION requires "
                    "reviewer provenance"
                )
            return
        missing = [name for name, value in (
            ("provider_id", record.provider_id),
            ("adapter_id", record.adapter_id),
            ("provider_version", record.provider_version),
            ("adapter_version", record.adapter_version),
            ("normalizer_schema_version", record.normalizer_schema_version),
        ) if not value]
        if missing:
            raise EnvelopeViolation(
                f"machine TARGET_OBSERVATION missing adapter provenance: "
                f"{', '.join(missing)}"
            )
        if not record.evidence_refs:
            raise EnvelopeViolation(
                "machine TARGET_OBSERVATION requires evidence_refs"
            )
    elif record.record_class == CLASS_COVERAGE_FACT:
        if record.derivation_rule_id is not None:
            raise EnvelopeViolation(
                "derivation input_refs/derivation_rule_id only on DERIVED "
                "TARGET_OBSERVATION"
            )
        if record.negative_meaning is not None:
            raise EnvelopeViolation(
                "negative_meaning only on TARGET_OBSERVATION"
            )
    elif record.record_class == CLASS_POLICY_FACT:
        if record.negative_meaning is not None:
            raise EnvelopeViolation(
                "negative_meaning only on TARGET_OBSERVATION"
            )


# ---------------------------------------------------------------------------
# 5. Record store (FX-023/024/037/040)
# ---------------------------------------------------------------------------

#: One in-process (non-reentrant) lock per resolved store path. Independent
#: ``RecordStore`` instances over the same durable file (two capability conduits
#: in one server process) share the SAME lock, so the complete
#: read-validate-merge-write of ``put``/``drop`` is coordinated. This is the
#: repository's in-process mechanism (``threading.Lock``, as used by
#: ``capability_app._ATTEMPT_ORDINALS_LOCK`` and the artifact stores); it
#: serializes THREADS, not processes.
#:
#: Cross-process safety is NOT a property of this store: it is the single-writer
#: data-dir model, and its enforcement lives at the process entry point, not here.
#: ``aegis/web/server.py`` (the lifespan) is the supported writer and calls
#: ``aegis.storage.acquire(settings.DATA_DIR)`` before any store is opened,
#: holding the ``.writer`` lock for the process lifetime; ``aegis.storage.backup``
#: / ``restore`` refuse while a live owner holds it. A process that opens a store
#: without going through the server does not acquire the lock, so cross-process
#: safety holds only for deployments that route all writes through the server
#: lifespan (the single-writer model; concurrent writers are the contract's H1
#: violation, not something the store detects).
_STORE_PATH_LOCKS: dict[str, threading.Lock] = {}
_STORE_PATH_LOCKS_GUARD = threading.Lock()


def shared_store_path_lock(store_path: Optional[Path]) -> threading.Lock:
    """The in-process lock coordinating writers of ``store_path``.

    Two stores constructed with the same on-disk path share one lock, so their
    read-validate-merge-write cycles serialize and one cannot overwrite the
    other's just-persisted records. A store without a path (in-memory only)
    gets a private lock, since it shares no file. The registry is guarded by a
    module lock so two threads racing to first-open the same path share one
    lock rather than each minting its own.
    """
    if store_path is None:
        return threading.Lock()
    key = os.path.realpath(os.fspath(store_path))
    with _STORE_PATH_LOCKS_GUARD:
        lock = _STORE_PATH_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _STORE_PATH_LOCKS[key] = lock
        return lock


class RecordStore:
    """Per-session, per-boot normalized record store.

    Durable records survive restart; ephemeral records are rebuilt and never
    cross a session or project into another session's store (FX-024/FX-040).
    """

    def __init__(self, *, session_ref: str,
                 process_boot_id: Optional[str] = None,
                 store_path: Optional[Path] = None) -> None:
        self._session_ref = session_ref
        self._process_boot_id = process_boot_id
        self._records: dict[str, ObservationRecord] = {}
        self._digests: dict[str, str] = {}
        self._conflicts: list[tuple[str, str]] = []
        self._store_path = store_path
        self._path_lock = shared_store_path_lock(store_path)
        if store_path is not None:
            self._load_from_disk()

    @property
    def session_ref(self) -> str:
        return self._session_ref

    @property
    def process_boot_id(self) -> Optional[str]:
        return self._process_boot_id

    def put(self, record: ObservationRecord) -> str:
        """Idempotent write with the P1-06 corruption guard (FX-037).

        Same id + same canonical payload → IDEMPOTENT_NOOP. Same id + different
        canonical payload → IntegrityConflictError (never overwrite, never
        silent no-op, never last-write-wins, existing record never mutated).

        The whole read-validate-merge-write runs under the per-path lock and
        re-reads durable records written by any other store of the same file
        first, so a concurrent writer's just-persisted records are merged rather
        than overwritten (a lock on the final write alone would still lose them).
        """
        if record.session_ref != self._session_ref:
            raise CrossSessionError(
                f"record session {record.session_ref!r} != store session "
                f"{self._session_ref!r}"
            )
        validate_record_envelope(record)
        digest = canonical_payload_digest(record)
        with self._path_lock:
            self._reload_durable_records()
            existing = self._records.get(record.observation_id)
            if existing is None:
                self._records[record.observation_id] = record
                self._digests[record.observation_id] = digest
                if record.commitment == RECORD_COMMITMENT_DURABLE:
                    self._persist_to_disk()
                return WRITE_STATUS_WRITTEN
            if self._digests.get(record.observation_id) == digest:
                return WRITE_STATUS_IDEMPOTENT_NOOP
            self._conflicts.append(
                (record.observation_id, record.execution_attempt_id)
            )
            self._persist_to_disk()
            raise IntegrityConflictError(
                f"observation {record.observation_id} replayed with a different "
                f"canonical payload"
            )

    def get(self, observation_id: str) -> Optional[ObservationRecord]:
        return self._records.get(observation_id)

    def recorded_digest(self, observation_id: str) -> Optional[str]:
        """The digest recorded for a record at append time, if any.

        Read-side counterpart to ``canonical_payload_digest``. A loader that
        needs to prove a record was not altered since it was committed can
        compare the two (see ``verify_integrity``).
        """
        return self._digests.get(observation_id)

    def verify_integrity(self) -> tuple[str, ...]:
        """Re-verify every stored record against its recorded digest.

        ``put`` compares digests only when a record is (re)written, and
        ``_load_from_disk`` trusts the digests it reads back. A store loaded
        from disk therefore never re-hashes its contents, so a tampered payload
        would go unnoticed. This recomputes ``canonical_payload_digest`` for
        every record and returns the ids whose payload no longer matches what
        was committed; an empty tuple means the whole store verifies.

        Also reports any record whose ``session_ref`` no longer matches the
        store's session, which would be a cross-session leak rather than a
        payload edit.
        """
        mismatched: list[str] = []
        for record in self.records():
            if record.session_ref != self._session_ref:
                mismatched.append(record.observation_id)
                continue
            recorded = self._digests.get(record.observation_id)
            if recorded is None:
                mismatched.append(record.observation_id)
                continue
            if canonical_payload_digest(record) != recorded:
                mismatched.append(record.observation_id)
        return tuple(sorted(mismatched))

    def is_integrity_verified(self) -> bool:
        """True when every stored record still matches its committed digest."""
        return not self.verify_integrity()

    def drop(self, observation_id: str) -> bool:
        """Remove one durable record by id (retention eviction, DT-010).

        Used exclusively by the org-memory retention cascade
        (``aegis.fabric.asset_memory.evict_expired_memory``): the cascade drops
        the WHOLE citing closure of expired evidence, so the store never holds
        an orphan reference. Returns True when a record was actually removed
        and immediately persists the durable store when one is attached (an
        eviction survives restart). Never raises for an unknown id.
        """
        with self._path_lock:
            self._reload_durable_records()
            if observation_id not in self._records:
                return False
            del self._records[observation_id]
            self._digests.pop(observation_id, None)
            if self._store_path is not None:
                self._persist_to_disk()
            return True

    def records(self) -> tuple[ObservationRecord, ...]:
        return tuple(sorted(
            self._records.values(), key=lambda r: r.observation_id
        ))

    def durable_records(self) -> tuple[ObservationRecord, ...]:
        return tuple(
            r for r in self.records()
            if r.commitment == RECORD_COMMITMENT_DURABLE
        )

    def record_count(self) -> int:
        return len(self._records)

    def integrity_conflicts(self) -> tuple[tuple[str, str], ...]:
        return tuple(self._conflicts)

    def projection_basis(self) -> tuple[str, Optional[str]]:
        """DT/projection isolation basis (FX-023): (session, boot)."""
        return (self._session_ref, self._process_boot_id)

    def rebase_after_restart(self, new_boot_id: str) -> "RecordStore":
        """Return a fresh store for a new process boot (FX-023/FX-040).

        Durable records survive; ephemeral records are dropped and must be
        rebuilt. The projection basis (:attr:`projection_basis`) changes with
        the boot id so a restart never re-targets the previous projection.
        When the store is durable, the fresh store loads its durable records
        from disk (fresh-process recovery), never from an in-memory copy.
        """
        if self._store_path is not None:
            return RecordStore(
                session_ref=self._session_ref,
                process_boot_id=new_boot_id,
                store_path=self._store_path,
            )
        store = RecordStore(
            session_ref=self._session_ref,
            process_boot_id=new_boot_id,
        )
        for record in self.durable_records():
            store.put(record)
        return store

    def _load_from_disk(self) -> None:
        """Load durable records and metadata from disk (fresh-process recovery).

        A missing, corrupt, or wrong-session file is treated as an empty
        store (start fresh) — never a crash or a silent cross-session load.
        """
        if self._store_path is None or not self._store_path.exists():
            return
        try:
            with open(self._store_path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (json.JSONDecodeError, OSError):
            return
        if data.get("session_ref") != self._session_ref:
            return
        for oid, rec_data in data.get("records", {}).items():
            self._records[oid] = _deserialize_observation(rec_data)
        self._digests.update(data.get("digests", {}))
        self._conflicts.extend(tuple(c) for c in data.get("conflicts", ()))

    def _reload_durable_records(self) -> None:
        """Reconcile this in-memory view with the durable file other writers share.

        Called under :attr:`_path_lock` at the START of the put/drop critical
        section, so the subsequent persist writes the reconciled set rather than
        clobbering another writer's records (the lost-update fix).

        Reconciliation is two-sided:

        * **Additions.** A durable record another store persisted after this
          instance loaded is folded in, so it is not lost.
        * **Deletions.** A *durable* record this instance still holds but the file
          no longer does was removed by another writer (``drop``); it is removed
          here too, so persisting this instance's cached copy cannot resurrect a
          record that was deliberately evicted (adding records and never
          subtracting them would undo deletion).

        Ephemeral records are never durable and are left untouched (they have no
        durable counterpart to reconcile against). Session isolation, missing-file,
        and corrupt-file behavior match :meth:`_load_from_disk` (a foreign-session
        file is ignored).
        """
        if self._store_path is None or not self._store_path.exists():
            return
        try:
            with open(self._store_path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (json.JSONDecodeError, OSError):
            return
        if data.get("session_ref") != self._session_ref:
            return
        durable_on_disk = data.get("records", {})
        for oid in tuple(self._records):
            record = self._records[oid]
            if record.commitment != RECORD_COMMITMENT_DURABLE:
                continue
            if oid not in durable_on_disk:
                del self._records[oid]
                self._digests.pop(oid, None)
        for oid, rec_data in durable_on_disk.items():
            if oid in self._records:
                continue
            self._records[oid] = _deserialize_observation(rec_data)
        for oid, digest in data.get("digests", {}).items():
            if oid not in self._digests:
                self._digests[oid] = digest
        for pair in data.get("conflicts", ()):
            entry = tuple(pair)
            if entry not in self._conflicts:
                self._conflicts.append(entry)

    def _persist_to_disk(self) -> None:
        """Atomically persist the durable store state (SR-4).

        Ephemeral records are never persisted (FX-040); they are rebuilt on
        restart. Integrity conflicts are persisted for audit.
        """
        if self._store_path is None:
            return
        durable_ids = {
            oid for oid, rec in self._records.items()
            if rec.commitment == RECORD_COMMITMENT_DURABLE
        }
        payload = {
            "session_ref": self._session_ref,
            "process_boot_id": self._process_boot_id,
            "records": {
                oid: _serialize_observation(rec)
                for oid, rec in self._records.items()
                if oid in durable_ids
            },
            "digests": {
                oid: digest
                for oid, digest in self._digests.items()
                if oid in durable_ids
            },
            "conflicts": [list(c) for c in self._conflicts],
        }
        _atomic_write_json(self._store_path, payload)


# ---------------------------------------------------------------------------
# 6. Evidence boundary (FX-022, normalized_observation §4)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class EvidenceRecord:
    """Sanitized, bounded evidence retained at the trusted ingest boundary."""

    evidence_ref: str
    source_digest: str
    stored_evidence_digest: str
    transformation_provenance: tuple[str, ...] = ()
    stored_size_bytes: int = 0
    raw_provider_chars: int = 0
    captured_at_utc: datetime = field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    archival_only: bool = False


def capture_evidence(*, evidence_ref: str, source_bytes: bytes,
                     redact_secrets: Mapping[str, str],
                     max_bytes: int) -> EvidenceRecord:
    """Ingest raw provider output at the evidence boundary (FX-022/FX-038).

    Computes source_digest BEFORE any transformation/redaction, bounds the
    retained size, records transformation provenance, and never returns raw
    text that could flow into a report.
    """
    source_digest = hashlib.sha256(source_bytes).hexdigest()
    raw_chars = len(source_bytes)
    sanitized = _adapter.redact_secrets(
        source_bytes.decode("utf-8", errors="replace"),
        dict(redact_secrets),
    ).encode("utf-8")
    if len(sanitized) > max_bytes:
        sanitized = sanitized[:max_bytes]
    stored_digest = hashlib.sha256(sanitized).hexdigest()
    provenance = ("REDACTION", "BOUNDED")
    if len(source_bytes) > max_bytes:
        provenance = provenance + ("TRUNCATED",)
    return EvidenceRecord(
        evidence_ref=evidence_ref,
        source_digest=source_digest,
        stored_evidence_digest=stored_digest,
        transformation_provenance=provenance,
        stored_size_bytes=len(sanitized),
        raw_provider_chars=raw_chars,
        archival_only=False,
    )


class EvidenceStore:
    def __init__(self, *, store_path: Optional[Path] = None) -> None:
        self._evidence: dict[str, EvidenceRecord] = {}
        self._store_path = store_path
        if store_path is not None:
            self._load_from_disk()

    def capture(self, *, evidence_ref: str, source_bytes: bytes,
                redact_secrets: Mapping[str, str],
                max_bytes: int) -> EvidenceRecord:
        if evidence_ref in self._evidence:
            raise DuplicateEvidenceRef(evidence_ref)
        evidence = capture_evidence(
            evidence_ref=evidence_ref,
            source_bytes=source_bytes,
            redact_secrets=redact_secrets,
            max_bytes=max_bytes,
        )
        self._evidence[evidence_ref] = evidence
        self._persist_to_disk()
        return evidence

    def get(self, evidence_ref: str) -> Optional[EvidenceRecord]:
        return self._evidence.get(evidence_ref)

    def evidence_refs(self) -> tuple[str, ...]:
        return tuple(sorted(self._evidence))

    def _load_from_disk(self) -> None:
        """Load evidence metadata from disk (fresh-process recovery)."""
        if self._store_path is None or not self._store_path.exists():
            return
        try:
            with open(self._store_path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (json.JSONDecodeError, OSError):
            return
        for ref, ev_data in data.get("evidence", {}).items():
            self._evidence[ref] = _deserialize_evidence(ev_data)

    def _persist_to_disk(self) -> None:
        """Atomically persist evidence metadata (SR-4)."""
        if self._store_path is None:
            return
        payload = {
            "evidence": {
                ref: _serialize_evidence(rec)
                for ref, rec in self._evidence.items()
            }
        }
        _atomic_write_json(self._store_path, payload)


def truth_quarantine_allows(record: ObservationRecord) -> bool:
    """Shadow/diagnostic records never enter customer truth (FX-043)."""
    return record.execution_mode in TRUTH_ELIGIBLE_MODES


def assert_truth_eligible(record: ObservationRecord) -> None:
    """Fail closed when a comparison record targets customer truth (FX-043)."""
    if not truth_quarantine_allows(record):
        raise TruthQuarantineViolation(
            f"comparison record ({record.execution_mode}) cannot reach "
            f"customer truth"
        )


# ---------------------------------------------------------------------------
# 7. Finding / evidence semantics (FX-018, FX-031)
# ---------------------------------------------------------------------------


def finding_eligible(record: ObservationRecord) -> bool:
    """Only TARGET_OBSERVATION under truth-eligible modes feeds findings."""
    return (
        record.record_class == CLASS_TARGET_OBSERVATION
        and truth_quarantine_allows(record)
    )


def is_ranking_derived(record: ObservationRecord) -> bool:
    """Whether `record` is a ranking-derived artifact (P3-09 double-count guard).

    Deterministic from the record's ``derivation_rule_id``; no dependency on
    the producing engine module being imported.
    """
    return record.derivation_rule_id in RANKING_DERIVATION_IDS


def is_finding_dedup_derived(record: ObservationRecord) -> bool:
    """Whether `record` is a correlation/dedup-derived merged finding (P4-01).

    Correlation output is never re-correlated input; deterministic from the
    record's ``derivation_rule_id`` at read time.
    """
    return record.derivation_rule_id in FINDING_DEDUP_DERIVATION_IDS


def is_dedupe_decision_derived(record: ObservationRecord) -> bool:
    """Whether `record` is a correlation dedupe DECISION record (P4-02).

    Decision records are the written merge-decision ledger (XDOM-009) and are
    never security findings nor rankable source input; deterministic from the
    record's ``derivation_rule_id`` at read time.
    """
    return record.derivation_rule_id in DEDUPE_DECISION_DERIVATION_IDS


def is_truth_claim_derived(record: ObservationRecord) -> bool:
    """Whether `record` is a truth-state decision record (P5-01).

    Truth-decision records are the written authority-envelope claims about a
    source observation (restriction / bounded-negative meaning, EXV-TRUTH-CLAIM).
    They are epistemically about other records and are never security findings,
    never rankable source input, and never re-correlatable input; deterministic
    from the record's ``derivation_rule_id`` at read time.
    """
    return record.derivation_rule_id in TRUTH_CLAIM_DERIVATION_IDS


def is_negative_decision_derived(record: ObservationRecord) -> bool:
    """Whether `record` is a bounded-negative DECISION record (P5-03).

    The written tested-absence decision about a NEGATIVE source observation
    (EXV-NEGATIVE-MEANING-1.0) is epistemically about another record — never a
    security finding itself and never rankable/re-correlatable input;
    deterministic from ``derivation_rule_id`` at read time.
    """
    return record.derivation_rule_id in NEGATIVE_MEANING_DERIVATION_IDS


def is_relevance_hypothesis(record: ObservationRecord) -> bool:
    """Whether `record` lives in the relevance-hypothesis namespace (P5-03).

    CTI/ATT&CK and AI hypotheses (TRUTH-3/4, XDOM-011) are separate from
    findings. A record is recognized either by its derived namespace rule or by
    the immutable ``hypothesis_namespace`` payload marker at read time — never
    auto-promoted by any consuming pass.
    """
    if record.derivation_rule_id in RELEVANCE_HYPOTHESIS_DERIVATION_IDS:
        return True
    ns = record.semantic_payload.get(RELEVANCE_HYPOTHESIS_PAYLOAD_KEY)
    return (
        isinstance(ns, str)
        and ns.upper() in RELEVANCE_HYPOTHESIS_NAMESPACES
    )


def is_investigation_decision_derived(record: ObservationRecord) -> bool:
    """Whether `record` is an investigation DISCIPLINE decision (Phase 06).

    The durable derived adjudication about an investigation hypothesis or
    planned test (EXV-INVESTIGATION-DISCIPLINE-1.0) — hypothesis-until-evidence
    and planning-never-executes. Epistemic about another record; never a
    security finding, never rankable source input, never re-correlatable;
    deterministic from ``derivation_rule_id`` at read time.
    """
    return record.derivation_rule_id in INVESTIGATION_DISCIPLINE_DERIVATION_IDS


def is_proof_adjudication_derived(record: ObservationRecord) -> bool:
    """Whether `record` is an execution-PROOF ledger adjudication (Phase 07).

    The durable derived classification of one OR-2B1 executed proof record
    (EXV-PROOF-LEDGER-1.0): executed-truth + provenance closure + effective
    visibility. It is epistemically about a proof record — never a security
    finding itself, never rankable source input, never re-correlatable;
    deterministic from ``derivation_rule_id`` at read time.
    """
    return record.derivation_rule_id in PROOF_ADJUDICATION_DERIVATION_IDS


def is_visual_adjudication_derived(record: ObservationRecord) -> bool:
    """Whether `record` is a VISUAL-evidence adjudication (Phase 08, P8-01).

    The durable derived classification of one OR-2B2 visual record
    (EXV-VISUAL-EVIDENCE-1.0): capture-truth + materiality + provenance closure
    + artifact integrity + effective visibility/disclosure. It is epistemically
    about a visual record — never a security finding itself, never rankable
    source input, never re-correlatable; deterministic from
    ``derivation_rule_id`` at read time.
    """
    return record.derivation_rule_id in VISUAL_ADJUDICATION_DERIVATION_IDS


def is_epistemic_graph_derived(record: ObservationRecord) -> bool:
    """Whether `record` is an EPISTEMIC-attack-graph adjudication (Phase 09).

    The durable derived classification of a CR3 deterministic attack graph
    element (EXV-EPISTEMIC-GRAPH-1.0): provenance tier (observed/derived/
    hypothesis) per node/edge plus an exploitation claim on finding nodes that
    derives ONLY from the intel casefile EXPLOITABILITY closure — a possible
    attack path (hypothesis chain) never becomes proven exploitation. It is
    epistemically about a graph element — never a security finding itself, never
    rankable source input, never re-correlatable; deterministic from
    ``derivation_rule_id`` at read time.
    """
    return record.derivation_rule_id in EPISTEMIC_GRAPH_ADJUDICATION_DERIVATION_IDS


def is_next_best_test_derived(record: ObservationRecord) -> bool:
    """Whether `record` is a NEXT-BEST-TEST recommendation (Phase 10, ADV-NBT).

    The durable derived recommendation of a testable evidence gap
    (EXV-NEXT-BEST-TEST-1.0): an isolated hypothesis step with zero deterministic
    evidence match (investigation_contract_v1 §4.4). It is a hypothesis-tier
    recommendation — never observed/derived, never upgrades evidence, never
    selects an operation/action-profile and never escalates into resolution or
    execution (capability_contract_v1 §5 / capability_execution_model_v1 §2: the
    Fabric is NOT Next-Best-Test). It is epistemically a recommendation — never a
    security finding itself, never rankable source input, never re-correlatable;
    deterministic from ``derivation_rule_id`` at read time.
    """
    return record.derivation_rule_id in NEXT_BEST_TEST_DERIVATION_IDS


def is_continuous_intelligence_derived(record: ObservationRecord) -> bool:
    """Whether `record` is a continuous-intelligence relevance hypothesis (Phase 11).

    The durable derived relevance hypothesis a DECLARED external feed document
    (NVD/CISA-KEV) contributes for a fingerprinted local product
    (EXV-CONTINUOUS-INTELLIGENCE-1.0, TRUTH-3, XDOM-011, Atlas §5): authority
    stays ``hypothesis``, ``auto_promoted`` stays False, provenance + freshness
    + trust are preserved verbatim, and it is NEVER a security finding, never
    rankable source input, never re-correlatable; deterministic from
    ``derivation_rule_id`` at read time.
    """
    return record.derivation_rule_id in CONTINUOUS_INTELLIGENCE_DERIVATION_IDS


def is_attack_mapping_derived(record: ObservationRecord) -> bool:
    """Whether `record` is a contextual ATT&CK-mapping hypothesis (Phase 11, P11-05).

    The durable derived ATT&CK-context hypothesis is a deterministic mapping over
    observed behaviors (local products + the DECLARED feed association)
    contributes (EXV-ATTACK-MAPPING-1.0, CAP-CTI-MAPPING / PROV-CTI-ATTACKMAP,
    SQ-CTI-005/006, XDOM-011): authority stays ``hypothesis``, ``auto_promoted``
    stays False, ``possible_attack_path`` stays False (contextual association,
    never proof of exploitation or of a real attack path), and it is NEVER a
    security finding, never rankable source input, never re-correlatable;
    deterministic from ``derivation_rule_id`` at read time.
    """
    return record.derivation_rule_id in ATTACK_MAPPING_DERIVATION_IDS


def is_asset_identity_derived(record: ObservationRecord) -> bool:
    """Whether `record` is an organization-memory canonical asset identity (Phase 12).

    The durable derived canonical asset identity (EXV-ASSET-IDENTITY-1.0,
    CAP-EXV-OSM, DT-001): a materialized-DERIVED memory projection anchored once
    per authorized asset under one organization/scope boundary. It is never a
    security finding, never rankable source input, never re-correlatable;
    deterministic from ``derivation_rule_id`` at read time.
    """
    return record.derivation_rule_id in ASSET_IDENTITY_DERIVATION_IDS


def is_change_ledger_derived(record: ObservationRecord) -> bool:
    """Whether `record` is an organization-memory change/drift ledger claim (Phase 12).

    The durable derived per-asset before/after drift claim
    (EXV-CHANGE-LEDGER-1.0, CAP-EXV-OSM, DT-003/DT-011) with source lineage and
    explicit observed-at epochs. REMOVED requires an explicit TESTED absence —
    missing or untested data is never evidence of remediation. It is never a
    security finding, never rankable source input, never re-correlatable;
    deterministic from ``derivation_rule_id`` at read time.
    """
    return record.derivation_rule_id in CHANGE_LEDGER_DERIVATION_IDS


def is_t2_join_derived(record: ObservationRecord) -> bool:
    """Whether `record` is an organization-memory T2 cross-session join projection (Phase 12).

    The durable derived cross-session correlation projection
    (EXV-T2-JOIN-1.0, CAP-EXV-OSM, DT-001/DT-011, 09 §2) referencing BOTH source
    session ids + observation refs + explicit observed-at epochs and stating how
    they were joined (same canonical asset identity + same org boundary).
    Cross-tenant correlation is DENIED by default; the projection inherits the
    WEAKEST source authority (never above ``derived``, never ``observed``); an
    expired freshness envelope renders it stale, never current; missing/untested
    coverage is COVERAGE_GAP (never remediation). Never a security finding, never
    rankable source input, never re-correlatable; deterministic from
    ``derivation_rule_id`` at read time.
    """
    return record.derivation_rule_id in T2_JOIN_DERIVATION_IDS


def is_finding_lineage_derived(record: ObservationRecord) -> bool:
    """Whether `record` is an organization-memory finding lineage claim (Phase 12).

    The durable derived per-(canonical asset, condition) persistence claim
    (EXV-FINDING-LINEAGE-1.0, CAP-EXV-OSM, DT-004) with states (current /
    remediated / regressed / retested) referencing the PROVING session IDs +
    observation refs + the durable observation id of the proving round, walking
    the chain through time (``prior_lineage_id``, accumulated ``lineage_sessions``
    and weakest running authority). A recurrence never inflates confidence;
    REMEDIATED requires an explicit TESTED absence; the freshness envelope is
    frozen at derivation (expired -> stale, never current). It is never a
    security finding, never rankable source input, never re-correlatable;
    deterministic from ``derivation_rule_id`` at read time.
    """
    return record.derivation_rule_id in FINDING_LINEAGE_DERIVATION_IDS


def is_twin_truth_cell_derived(record: ObservationRecord) -> bool:
    """Whether `record` is a security-digital-twin truth-cell projection (Phase 13).

    The durable materialized-DERIVED truth cell (EXV-TWIN-TRUTH-CELL-1.0,
    CAP-EXV-TWIN, DT-005): per-question truth state + authority envelope over the
    WEAKEST source cell of the LATEST source-referenced change-ledger record,
    shipping a DT-013 provenance certificate + a freshness envelope frozen at
    derivation, invalidatable/superseded on read, and carrying
    ``execution_authorization="none"`` (a projected model NEVER implies fresh
    testing or execution authorization). It is never a security finding, never
    rankable source input, never re-correlatable; deterministic from
    ``derivation_rule_id`` at read time.
    """
    return record.derivation_rule_id in TWIN_TRUTH_CELL_DERIVATION_IDS


def is_twin_coverage_derived(record: ObservationRecord) -> bool:
    """Whether `record` is a security-digital-twin coverage-map entry (Phase 13).

    The durable derived per-(canonical asset, question) coverage entry
    (EXV-TWIN-COVERAGE-1.0, CAP-EXV-TWIN, DT-006): answered / current / stale /
    never, with the same provenance certificate + frozen freshness envelope and
    the same ``execution_authorization="none"`` invariant. It is never a security
    finding, never rankable source input, never re-correlatable; deterministic
    from ``derivation_rule_id`` at read time.
    """
    return record.derivation_rule_id in TWIN_COVERAGE_DERIVATION_IDS


def is_business_logic_derived(record: ObservationRecord) -> bool:
    """Whether `record` is a business-logic security classification (Phase 14).

    The durable derived classification of a DECLARED business-logic weakness
    assertion (EXV-BUSINESS-LOGIC-1.0, CAP-EXV-BUSLOGIC, roadmap ``06`` line 47):
    ``suspected`` vs ``demonstrated`` with TRUTH-6 absence semantics and a
    state-changing-test authorization posture computed ONLY by reusing the
    existing ``effective_execution_authorization`` machinery — the engine never
    authorizes and never executes (``would_execute_here`` always False). It is
    never a security finding, never rankable source input, never
    re-correlatable; deterministic from ``derivation_rule_id`` at read time.
    """
    return record.derivation_rule_id in BUSINESS_LOGIC_DERIVATION_IDS


def is_security_pack_assessment_derived(record: ObservationRecord) -> bool:
    """Whether `record` is a multi-domain security-pack ASSESSMENT (Phase 15, P15-05).

    The durable derived composition over a verified security pack
    (EXV-SECURITY-PACK-ASSESSMENT-1.0, CAP-EXV-SECURITY-PACK): one record summarising
    each member's terminal state / extent / evidence with the members' real P15-04
    execution/attempt identities named in ``input_refs``. It is epistemically about
    the member executions — never a security finding itself, never rankable source
    input, never re-correlatable; deterministic from ``derivation_rule_id`` at read
    time.
    """
    return record.derivation_rule_id in SECURITY_PACK_ASSESSMENT_DERIVATION_IDS


def is_cross_domain_mapping_derived(record: ObservationRecord) -> bool:
    """Whether `record` is a cross-domain T3 MAPPING (Phase 16, P16-01, E11a).

    The durable derived cross-domain mapping edge
    (EXV-CROSS-DOMAIN-MAPPING-1.0, CAP-EXV-XDOM, ``09`` section 2 T3 row) between two
    genuinely distinct-domain source records that carry a DECLARED shared identifier
    under the same organization boundary. T3 is "a MAPPING, not a merge": it is
    labeled as a mapping, it names its mapping basis, and it structurally never merges
    session data into a finding lineage. Cross-tenant correlation is DENIED by default
    (P0-06); the mapping inherits the WEAKEST source authority (never ``observed``); an
    expired freshness envelope renders it stale, never current. Never a security
    finding, never rankable source input, never re-correlatable; deterministic from
    ``derivation_rule_id`` at read time.
    """
    return record.derivation_rule_id in CROSS_DOMAIN_MAPPING_DERIVATION_IDS


def is_execution_evidence_derived(record: ObservationRecord) -> bool:
    """A per-attempt execution-evidence ledger record (Phase 18, OBS-006).

    The runtime's own testimony about ONE ``(execution_ref,
    execution_attempt_id)``: whether a provider was launched and whether it
    actually exchanged with the target. Epistemically about the attempt, never a
    security finding, never rankable/correlatable source input; deterministic
    from ``derivation_rule_id`` at read time.
    """
    return record.derivation_rule_id in EXECUTION_EVIDENCE_DERIVATION_IDS


def is_fabric_decision_record(record: ObservationRecord) -> bool:
    """A ranking/decision/epistemic record about OTHER records (P3-09/P4-02/P5-P8).

    Union of the read-time-distinguishable derived artifacts that never render
    as security findings and never feed ranking or correlation as source input.
    """
    return (
        is_ranking_derived(record)
        or is_execution_evidence_derived(record)
        or is_dedupe_decision_derived(record)
        or is_truth_claim_derived(record)
        or is_negative_decision_derived(record)
        or is_relevance_hypothesis(record)
        or is_investigation_decision_derived(record)
        or is_proof_adjudication_derived(record)
        or is_visual_adjudication_derived(record)
        or is_epistemic_graph_derived(record)
        or is_next_best_test_derived(record)
        or is_continuous_intelligence_derived(record)
        or is_attack_mapping_derived(record)
        or is_asset_identity_derived(record)
        or is_change_ledger_derived(record)
        or is_t2_join_derived(record)
        or is_finding_lineage_derived(record)
        or is_twin_truth_cell_derived(record)
        or is_twin_coverage_derived(record)
        or is_business_logic_derived(record)
        or is_security_pack_assessment_derived(record)
        or is_cross_domain_mapping_derived(record)
    )


def render_as_security_finding(record: ObservationRecord) -> bool:
    """COVERAGE_FACT/POLICY_FACT/REVIEW_FACT are never security findings.

    TARGET_OBSERVATION becomes a finding only through explicit later
    derivation (derivation_rule_id + input_refs), never by class alone.
    Ranking-derived records (P3-09) never render as new security findings,
    so a prioritization/ranking pass can never double-count its own output.
    Correlation dedupe DECISION records (P4-02) and truth-state claim /
    bounded-negative decision records (P5-01/P5-03) are ledger records about
    other observations and never render as security findings. Relevance
    hypotheses (XDOM-011) are a separate namespace and never auto-promote.
    All stay distinguishable by ``derivation_rule_id``/payload at read time.
    """
    if not finding_eligible(record):
        return False
    if record.derivation_rule_id is None:
        return False
    if is_fabric_decision_record(record):
        return False
    return True


def source_finding(record: ObservationRecord) -> bool:
    """A source observation eligible as risk-ranking input.

    Like :func:`finding_eligible` but excludes ranking-derived artifacts so a
    ranking pass never feeds on its own output (P3-09 double-count guard) and
    excludes correlation dedupe DECISION records (P4-02) so a decision ledger
    never ranks or re-correlates its own product. Truth claim / bounded-negative
    decision records (P5-01/P5-03) and relevance hypotheses (XDOM-011) are
    likewise excluded: an epistemic claim or hypothesis never becomes source
    input to another ranking/correlation pass.
    """
    if not finding_eligible(record):
        return False
    if is_fabric_decision_record(record):
        return False
    return True


def render_as_automated_evidence(record: ObservationRecord) -> bool:
    """REVIEW_FACT is never rendered as automated evidence (FX-031)."""
    if record.record_class == CLASS_REVIEW_FACT:
        return False
    if record.record_kind == KIND_HUMAN_REVIEW_REQUIRED:
        return False
    return truth_quarantine_allows(record)


# ---------------------------------------------------------------------------
# 8. UNTESTED coverage-obligation gate (FX-018, P1-04)
# ---------------------------------------------------------------------------

COVERAGE_OBLIGATION_EXPLICITLY_REQUESTED = "EXPLICITLY_REQUESTED_OPERATION"
COVERAGE_OBLIGATION_ASSESSMENT_PLAN = "ASSESSMENT_PLAN_ITEM"
COVERAGE_OBLIGATION_DECLARED_REQUIRED = "DECLARED_REQUIRED_COVERAGE"
COVERAGE_OBLIGATION_SCHEDULED_RETEST = "SCHEDULED_RETEST_OBLIGATION"

COVERAGE_OBLIGATIONS = frozenset({
    COVERAGE_OBLIGATION_EXPLICITLY_REQUESTED,
    COVERAGE_OBLIGATION_ASSESSMENT_PLAN,
    COVERAGE_OBLIGATION_DECLARED_REQUIRED,
    COVERAGE_OBLIGATION_SCHEDULED_RETEST,
})


def may_commit_untested(*, obligation: str,
                        unselected_resolution_candidate: bool = False) -> bool:
    """UNTESTED is committed ONLY under an explicit coverage obligation.

    A resolution candidate that was merely not selected is resolution
    metadata, never a coverage failure (FX-018, P1-04).
    """
    if unselected_resolution_candidate:
        return False
    return obligation in COVERAGE_OBLIGATIONS


def require_untested_obligation(*, obligation: str,
                                unselected_resolution_candidate: bool = False
                                ) -> None:
    """Fail closed when UNTESTED lacks an explicit coverage obligation."""
    if not may_commit_untested(
        obligation=obligation,
        unselected_resolution_candidate=unselected_resolution_candidate,
    ):
        raise UnknownCoverageObligation(
            f"UNTESTED requires an explicit coverage obligation; got "
            f"{obligation!r}"
        )


# ---------------------------------------------------------------------------
# 9. negative_meaning discipline (FX-027, P1-03)
# ---------------------------------------------------------------------------

FORBIDDEN_NEGATIVE_MEANINGS = frozenset({
    "SAFE",
    "NOT_VULNERABLE",
    "NO_RISK",
})

VULNERABILITY_ASSERTING_MEANINGS = frozenset({
    "VULNERABLE",
    "EXPLOITABLE",
})


def validate_negative_meaning(meaning: str, *,
                              independently_certified: bool = False) -> None:
    """A NEGATIVE observation always carries a bounded meaning (FX-027).

    negative_meaning asserts SAFE/NOT_VULNERABLE/NO_RISK only when a future
    capability is independently certified; Phase-02 never assumes it.
    """
    if not meaning:
        raise NegativeMeaningViolation("NEGATIVE requires negative_meaning")
    if meaning in FORBIDDEN_NEGATIVE_MEANINGS and not independently_certified:
        raise NegativeMeaningViolation(
            f"negative_meaning {meaning!r} asserts a safety claim without "
            f"independent certification"
        )


def require_negative_meaning(record: ObservationRecord) -> None:
    """Evaluate the negative_meaning discipline for a NEGATIVE record."""
    if record.record_kind == KIND_NEGATIVE:
        validate_negative_meaning(
            record.negative_meaning or "",
            independently_certified=False,
        )


# ---------------------------------------------------------------------------
# 10. Cause-specific UNAVAILABLE terminalization (FX-051, P0-04)
# ---------------------------------------------------------------------------

UNAVAILABLE_CAUSE_PROVIDER_READINESS = "PROVIDER_READINESS"
UNAVAILABLE_CAUSE_LEGACY_SOURCE_UNAVAILABLE = "LEGACY_SOURCE_UNAVAILABLE"
UNAVAILABLE_CAUSES = frozenset({
    UNAVAILABLE_CAUSE_PROVIDER_READINESS,
    UNAVAILABLE_CAUSE_LEGACY_SOURCE_UNAVAILABLE,
})


def unavailable_record_kind(*, cause: str,
                            execution_mode: str) -> str:
    """Map terminal state UNAVAILABLE to a record kind by cause (FX-051).

    provider-readiness cause → COVERAGE_FACT: PROVIDER_UNAVAILABLE.
    missing-legacy-source (SHADOW_IMPORT) cause → COVERAGE_FACT:
    COULD_NOT_TEST with reason LEGACY_SOURCE_UNAVAILABLE. Never a blind
    UNAVAILABLE→PROVIDER_UNAVAILABLE mapping.
    """
    if cause == UNAVAILABLE_CAUSE_PROVIDER_READINESS:
        return KIND_PROVIDER_UNAVAILABLE
    if cause == UNAVAILABLE_CAUSE_LEGACY_SOURCE_UNAVAILABLE:
        if execution_mode != MODE_SHADOW_IMPORT:
            raise UnknownUnavailableCause(
                f"LEGACY_SOURCE_UNAVAILABLE requires SHADOW_IMPORT; got "
                f"{execution_mode!r}"
            )
        return KIND_COULD_NOT_TEST
    raise UnknownUnavailableCause(f"unrecognised UNAVAILABLE cause {cause!r}")


def unavailable_coverage_fact(*, cause: str,
                             execution_mode: str,
                             reason: Optional[str] = None
                             ) -> tuple[str, str, Optional[str]]:
    """Return (record_class, record_kind, reason) for an UNAVAILABLE terminal."""
    kind = unavailable_record_kind(cause=cause, execution_mode=execution_mode)
    if cause == UNAVAILABLE_CAUSE_LEGACY_SOURCE_UNAVAILABLE:
        reason = reason or UNAVAILABLE_CAUSE_LEGACY_SOURCE_UNAVAILABLE
    return (CLASS_COVERAGE_FACT, kind, reason)


# ---------------------------------------------------------------------------
# 11. Durable store serialization (SR-4) + record→finding conversion (P3-09)
# ---------------------------------------------------------------------------


def _atomic_write_json(path: Path, payload: dict) -> None:
    """Atomically write JSON to `path` (SR-4: write-tmp + fsync + replace)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(payload, f, sort_keys=True, separators=(",", ":"),
                      default=str)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _serialize_observation(record: ObservationRecord) -> dict:
    """Serialize an ObservationRecord to a JSON-compatible dict."""
    d: dict[str, Any] = {
        "observation_id": record.observation_id,
        "record_class": record.record_class,
        "record_kind": record.record_kind,
        "observed_at_utc": record.observed_at_utc.isoformat(),
        "execution_mode": record.execution_mode,
        "capability_id": record.capability_id,
        "operation_id": record.operation_id,
        "execution_ref": record.execution_ref,
        "execution_attempt_id": record.execution_attempt_id,
        "session_ref": record.session_ref,
        "commitment": record.commitment,
    }
    for field_name in (
        "process_boot_id", "monotonic_ns", "provider_id", "adapter_id",
        "provider_version", "adapter_version", "normalizer_schema_version",
        "polarity", "confidence_ceiling", "truth_authority_ceiling",
        "negative_meaning", "derivation_rule_id", "reviewer_ref",
        "human_review_identity",
    ):
        val = getattr(record, field_name)
        if val is not None:
            d[field_name] = val
    for field_name in (
        "target_refs", "authorization_refs", "scope_refs", "evidence_refs",
        "raw_artifact_refs", "limitations", "correlation_keys", "input_refs",
    ):
        val = getattr(record, field_name)
        if val:
            d[field_name] = list(val)
    if record.partial_flag:
        d["partial_flag"] = True
    if record.semantic_payload:
        d["semantic_payload"] = dict(record.semantic_payload)
    return d


_TUPLE_FIELDS = (
    "target_refs", "authorization_refs", "scope_refs", "evidence_refs",
    "raw_artifact_refs", "limitations", "correlation_keys", "input_refs",
)


def _deserialize_observation(data: dict) -> ObservationRecord:
    """Deserialize a dict back into an ObservationRecord."""
    kwargs: dict[str, Any] = {
        "observation_id": data["observation_id"],
        "record_class": data["record_class"],
        "record_kind": data["record_kind"],
        "observed_at_utc": datetime.fromisoformat(data["observed_at_utc"]),
        "execution_mode": data["execution_mode"],
        "capability_id": data["capability_id"],
        "operation_id": data["operation_id"],
        "execution_ref": data["execution_ref"],
        "execution_attempt_id": data["execution_attempt_id"],
        "session_ref": data["session_ref"],
        "commitment": data.get("commitment", RECORD_COMMITMENT_DURABLE),
    }
    for field_name in (
        "process_boot_id", "monotonic_ns", "provider_id", "adapter_id",
        "provider_version", "adapter_version", "normalizer_schema_version",
        "polarity", "confidence_ceiling", "truth_authority_ceiling",
        "negative_meaning", "derivation_rule_id", "reviewer_ref",
        "human_review_identity",
    ):
        if field_name in data:
            kwargs[field_name] = data[field_name]
    for field_name in _TUPLE_FIELDS:
        if field_name in data:
            kwargs[field_name] = tuple(data[field_name])
    kwargs["partial_flag"] = data.get("partial_flag", False)
    kwargs["semantic_payload"] = data.get("semantic_payload", {})
    return ObservationRecord(**kwargs)


def _serialize_evidence(record: EvidenceRecord) -> dict:
    """Serialize an EvidenceRecord to a JSON-compatible dict."""
    d: dict[str, Any] = {
        "evidence_ref": record.evidence_ref,
        "source_digest": record.source_digest,
        "stored_evidence_digest": record.stored_evidence_digest,
        "stored_size_bytes": record.stored_size_bytes,
        "raw_provider_chars": record.raw_provider_chars,
        "captured_at_utc": record.captured_at_utc.isoformat(),
        "archival_only": record.archival_only,
    }
    if record.transformation_provenance:
        d["transformation_provenance"] = list(record.transformation_provenance)
    return d


def _deserialize_evidence(data: dict) -> EvidenceRecord:
    """Deserialize a dict back into an EvidenceRecord."""
    return EvidenceRecord(
        evidence_ref=data["evidence_ref"],
        source_digest=data["source_digest"],
        stored_evidence_digest=data["stored_evidence_digest"],
        transformation_provenance=tuple(
            data.get("transformation_provenance", ())
        ),
        stored_size_bytes=data.get("stored_size_bytes", 0),
        raw_provider_chars=data.get("raw_provider_chars", 0),
        captured_at_utc=datetime.fromisoformat(data["captured_at_utc"]),
        archival_only=data.get("archival_only", False),
    )


def record_to_finding_dict(record: ObservationRecord) -> dict:
    """Convert an ObservationRecord to the finding dict expected by risk_rank.

    Maps engine-specific ``semantic_payload`` keys to the standard finding
    dict keys that :func:`risk_rank.rank_findings` reads (severity,
    confidence, cvss_vector, cwe, tags, name). Missing keys are omitted;
    risk_rank treats absent values as UNASSESSED.
    """
    payload = dict(record.semantic_payload)
    name = (
        payload.get("name")
        or payload.get("finding_name")
        or payload.get("description")
        or payload.get("vulnerability_id")
        or payload.get("host")
        or payload.get("url")
        or record.capability_id
    )
    d: dict[str, Any] = {
        "observation_id": record.observation_id,
        "capability_id": record.capability_id,
        "operation_id": record.operation_id,
        "record_class": record.record_class,
        "record_kind": record.record_kind,
        "truth_authority_ceiling": record.truth_authority_ceiling or "RECORD",
        "name": name,
        "evidence_refs": record.evidence_refs,
    }
    severity = payload.get("severity")
    if isinstance(severity, str):
        d["severity"] = severity
    confidence = payload.get("confidence")
    if isinstance(confidence, str):
        d["confidence"] = confidence
    cvss_vector = payload.get("cvss_vector")
    cvss_score = payload.get("cvss_score")
    if not cvss_vector and not cvss_score:
        for sev_entry in (payload.get("severity") or ()):
            if isinstance(sev_entry, dict):
                sev_type = str(sev_entry.get("type", ""))
                if "CVSS" in sev_type.upper():
                    cvss_vector = sev_entry.get("score")
                    break
    if cvss_vector is not None:
        d["cvss_vector"] = cvss_vector
    if cvss_score is not None:
        d["cvss_score"] = cvss_score
    cwe = payload.get("cwe")
    if cwe is not None:
        d["cwe"] = cwe
    tags = payload.get("tags") or payload.get("attack_techniques") or []
    if not tags and payload.get("aliases"):
        tags = list(payload["aliases"])
    if tags:
        d["tags"] = tags
    return d