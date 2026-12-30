"""CAP-TRUTH-STATE — Truth-State Engine 2.0 (Phase 05, slice 1).

Authority-envelope enforcement at the OUTPUT BOUNDARY, grounded in the
canonical files already present in this repository:

- ``REQ-CAP-004`` / ``XDOM-002`` — every capability declares one authority
  envelope (``observed``/``derived``/``hypothesis``) per output kind; NOTHING
  renders above it. The envelope is a property of the declared operation, NOT
  of the capability's maturity tier.
- ``TRUTH-4`` (atlas 01 §4.2) — LLM output establishes no deterministic truth
  state; every LLM-derived claim is ``hypothesis``.
- ``TRUTH-11`` / ``REQ-CAP-014`` — a ``HUMAN_REVIEW`` assertion never
  auto-promotes to ``observed`` authority.
- ``TRUTH-8`` / ``09`` §2 rule 4 / ``REQ-CAP-041`` — a derived projection
  inherits the authority envelope of its WEAKEST source cell and never becomes
  ``observed``.
- ``REQ-CAP-043`` / ``XDOM-018`` — report surfaces consume evidence from ANY
  maturity tier (``EXP``/``INT``/``VAL``/``CERT``); a lower tier never RAISES
  another source's truth authority; ONLY claims labeled ``CERTIFIED`` require a
  valid scoped CERT record; unavailable/unexecuted/incomplete capabilities
  render explicit coverage holes, never silence.
- ``REQ-CAP-044`` / ``normalized_observation_v1`` §6 — failed bounded
  confirmation establishes ONLY ``EXPLOITABILITY_NOT_DEMONSTRATED_UNDER_TESTED_
  CONDITIONS``; NEGATIVE carries a bounded ``negative_meaning`` and never claims
  ``SAFE``/``NOT_VULNERABLE`` by itself.

Maturity tiers and evidence semantics are SEPARATE dimensions. Maturity never
relabels evidence: a producer's DECLARED envelope governs its output claims, not
its maturity tier. Source records are immutable here — every restriction is
recorded as a provenance-carrying derived decision record, never as a rewrite
of historical evidence. The authority precedence (``hypothesis`` < ``derived``
< ``observed``) is applied ONLY where the canonical contract defines it: a
declared-envelope cap (``nothing renders above it``) and weakest-source
combination for derived projections (TRUTH-8 / REQ-CAP-041).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping, Optional, Sequence

from aegis.fabric.records import (
    CLASS_TARGET_OBSERVATION,
    KIND_NEGATIVE,
    KIND_POSITIVE,
    MODE_AUTHORITATIVE_FABRIC,
    NEGATIVE_MEANING_DERIVATION_RULE_ID,
    ObservationRecord,
    RECORD_COMMITMENT_DURABLE,
    derive_observation_id,
)
from aegis.fabric.types import EXTENT_FULL, EXTENT_NONE

# ---------------------------------------------------------------------------
# Canonical vocabulary
# ---------------------------------------------------------------------------

MATURITY_TIERS = ("EXP", "INT", "VAL", "CERT")

# Evidence semantics describe HOW evidence was obtained — never the weakest-/
# strongest-to-strongest ladder on its own. The precedence below is used ONLY
# where the canonical contract defines it: envelope caps (REQ-CAP-004
# "nothing renders above it") and weakest-source combination for derived
# projections (TRUTH-8 / 09 §2 rule 4).
AUTHORITY_ENVELOPES = ("observed", "derived", "hypothesis")
AUTHORITY_ORDER: dict[str, int] = {"hypothesis": 0, "derived": 1, "observed": 2}

# Canonical bases for each restriction kind (exact citation, no invented rule).
BASIS_REQ_CAP_004_ENVELOPE = "REQ-CAP-004"
BASIS_TRUTH_4_MODEL = "TRUTH-4"
BASIS_TRUTH_11_HUMAN_REVIEW = "TRUTH-11"
BASIS_TRUTH_8_WEAKEST_SOURCE = "TRUTH-8"

# Producer kinds (`capability_contract_requirements_v1.md` REQ-CAP-014).
PROVIDER_KIND_TOOL = "TOOL"
PROVIDER_KIND_SERVICE = "SERVICE"
PROVIDER_KIND_MODEL = "MODEL"
PROVIDER_KIND_HUMAN_REVIEW = "HUMAN_REVIEW"

# Category of an output surface (REQ-CAP-043 / XDOM-018 report flow).
CLIENT_VISIBILITYS = ("PUBLIC", "RESTRICTED", "INTERNAL")
COMPLETIONS = ("COMPLETED", "PARTIAL", "FAILED")
COVERAGES = ("FULL", "PARTIAL", "MINIMAL")

# Canonical derivation rule for claim-projection decision records.
TRUTH_CLAIM_DERIVATION_RULE_ID = "EXV-TRUTH-CLAIM-1.0"
# Bounded-negative decision rule (shared canonical id, defined in records.py and
# re-exported here for the engine and its consumers).

# Capability/operation identity (conduit registration convention).
OPERATION_ID = "OP-TRUTH-STATE"
CAPABILITY_ID = "CAP-TRUTH-STATE"
PROVIDER_ID = "PROV-EXV-TRUTHSTATE"
PROVIDER_VERSION = "1.0.0"

# Declared authority envelope per fabric operation (per output kind) — the
# per-operation declaration required by REQ-CAP-004. The fabric captures
# direct provider output as OBSERVED records (adapter_contract §5 example: a
# "TCP/443 responded" claim stays an observed fact); ranking (TRUTH-5) and
# correlated/projected outputs (XDOM-008 / REQ-CAP-041) are DERIVED.
DECLARED_AUTHORITY_ENVELOPES: dict[str, str] = {
    "OP-AS-SAN-HARVEST": "observed",
    "OP-WEB-XSS-REFLECTION": "observed",
    "OP-API-SURFACE-CRAWL": "observed",
    "OP-NET-DNS-RECORDS": "observed",
    "OP-SCA-GITLEAKS": "observed",
    "OP-SUP-SBOM": "observed",
    "OP-CRP-PKI": "observed",
    "OP-AS-SCOPE-GUARD": "observed",
    "OP-WEB-CONFIRM-RENDER": "observed",
    "OP-WEB-CONFIRM-INJECTION": "observed",
    "OP-RISK-RANK": "derived",
    "OP-EVIDENCE-CORRELATE": "derived",
    "OP-TRUTH-STATE": "derived",
    "OP-TRUTH-LEDGER": "derived",
    "OP-EXV-INVESTIGATE": "hypothesis",
}

# ---------------------------------------------------------------------------
# 1. Capability maturity (separate dimension: never relabels evidence)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CapabilityMaturity:
    """Capability maturity binding (doc 07 §2) — independent of finding truth.

    EXP/INT/VAL/CERT describe capability assurance. This record does NOT
    influence a producer's authority envelope: a discovery capability with INT
    maturity still produces OBSERVED claims for the evidence it directly
    captured (REQ-CAP-004 declares the envelope per operation, not per tier).
    """

    capability_id: str
    maturity: str                 # EXP | INT | VAL | CERT
    lifecycle: str                # CANDIDATE | ACTIVE | DEPRECATED | RETIRED | REVOKED
    runtime_availability: str     # AVAILABLE | UNAVAILABLE | DEGRADED | NOT_APPLICABLE
    deployment_activation: str    # ENABLED | DISABLED_BY_CONFIG | DISABLED_BY_POLICY | NOT_APPLICABLE

    def execution_possible(self) -> bool:
        """Whether a provider-bound path exists and is enabled (REQ-CAP-002)."""
        return (
            self.lifecycle in ("ACTIVE", "DEPRECATED")
            and self.runtime_availability == "AVAILABLE"
            and self.deployment_activation == "ENABLED"
        )


# ---------------------------------------------------------------------------
# 2. Authority helpers (ordering only where canonically defined)
# ---------------------------------------------------------------------------


def supported_authority(value: Optional[str]) -> bool:
    return str(value).lower() in AUTHORITY_ENVELOPES


def _authority_rank(value: str) -> int:
    return AUTHORITY_ORDER.get(str(value).lower(), -1)


def weakest_authority(*authorities: str) -> str:
    """Weakest source cell authority (TRUTH-8 / 09 §2 rule 4 / REQ-CAP-041).

    Used ONLY for derived projections combining multiple sources.
    """
    ranked = [(a, _authority_rank(a)) for a in authorities]
    return min(ranked, key=lambda t: t[1])[0]


def at_most(value: str, ceiling: str) -> bool:
    """Whether ``value`` is at or below ``ceiling`` (REQ-CAP-004 cap)."""
    return _authority_rank(value) <= _authority_rank(ceiling)


# ---------------------------------------------------------------------------
# 3. Output-boundary claim evaluation (restrictions, immutable sources)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ClaimEvaluation:
    """Evaluated output claim for one source observation (never a rewrite)."""

    record_id: str
    source_authority: str        # the record's capture ceiling (how evidence was obtained)
    declared_envelope: str       # operation's declared envelope (REQ-CAP-004)
    claim_authority: str         # maximum authority allowed at the output boundary
    restricted: bool
    restriction_basis: Optional[str]   # canonical citation when restricted
    producer_restriction: bool


def evaluate_claim(
    *,
    record_id: str,
    source_authority: str,
    declared_envelope: str,
    producer_kind: Optional[str] = None,
) -> ClaimEvaluation:
    """Evaluate the maximum claim authority for one observation.

    Restriction order (each is a declared canonical rule; no rule invents a
    maturity→envelope mapping):

    1. Declared envelope (REQ-CAP-004): the claim never renders above the
       operation's declared envelope.
    2. Producer-kind restrictions: MODEL → ``hypothesis`` (TRUTH-4);
       ``HUMAN_REVIEW`` → never ``observed`` (TRUTH-11 / REQ-CAP-014).
    """
    claim = source_authority
    basis: Optional[str] = None
    if not at_most(claim, declared_envelope):
        claim = declared_envelope
        basis = BASIS_REQ_CAP_004_ENVELOPE

    producer_restricted = False
    if producer_kind == PROVIDER_KIND_MODEL and not at_most(claim, "hypothesis"):
        claim = "hypothesis"
        basis = BASIS_TRUTH_4_MODEL
        producer_restricted = True
    if producer_kind == PROVIDER_KIND_HUMAN_REVIEW and claim == "observed":
        claim = "derived"
        basis = BASIS_TRUTH_11_HUMAN_REVIEW
        producer_restricted = True

    return ClaimEvaluation(
        record_id=record_id,
        source_authority=source_authority,
        declared_envelope=declared_envelope,
        claim_authority=claim,
        restricted=basis is not None,
        restriction_basis=basis,
        producer_restriction=producer_restricted,
    )


def derived_projection_authority(source_authorities: Sequence[str]) -> str:
    """Authority of a derived projection over source cells (TRUTH-8 / REQ-CAP-041).

    Inherits the WEAKEST source cell and never exceeds ``derived``; a
    projection never becomes ``observed``.
    """
    weakest = weakest_authority(*source_authorities)
    if _authority_rank(weakest) >= _authority_rank("derived"):
        return "derived"
    return weakest


def mixed_source_projection(
    record_id: str,
    source_authorities: Sequence[str],
    source_record_ids: Sequence[str],
) -> ClaimEvaluation:
    """Evaluate a derived projection over mixed-source cells.

    The projection's claim never exceeds the weakest source cell AND never
    becomes ``observed`` (TRUTH-8 / 09 §2 rule 4 / REQ-CAP-041).
    """
    claim = derived_projection_authority(source_authorities)
    restricted = claim != max(source_authorities, key=_authority_rank)
    return ClaimEvaluation(
        record_id=record_id,
        source_authority=max(source_authorities, key=_authority_rank),
        declared_envelope="derived",
        claim_authority=claim,
        restricted=restricted,
        restriction_basis=BASIS_TRUTH_8_WEAKEST_SOURCE if restricted else None,
        producer_restriction=False,
    )


# ---------------------------------------------------------------------------
# 4. CERTIFIED claim label (never certifies a finding)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CertConstraint:
    """A valid, scoped certification bound for a capability/operation (doc 07 §5).

    The certification binds the CAPABILITY/OPERATION and its declared authority
    envelope. It never certifies an individual target finding.
    """

    capability_id: str
    operation_id: str
    present: bool = False
    authority_envelope: Optional[str] = None

    def certified_envelope_ok(self, claim_authority: str) -> bool:
        if not self.present or not self.authority_envelope:
            return False
        if not supported_authority(self.authority_envelope):
            return False
        return at_most(claim_authority, self.authority_envelope)


def can_claim_certified(constraint: CertConstraint, claim_authority: str) -> bool:
    """Whether a report may label this capability/operation claim CERTIFIED.

    REQ-CAP-043 / XDOM-018: ONLY claims labeled ``CERTIFIED`` require a valid
    scoped CERT record. The label refers to the certified capability/operation
    and its bound authority envelope — it NEVER implies the target finding is
    itself certified.
    """
    ok = constraint.certified_envelope_ok(claim_authority)
    if not ok and constraint.present and constraint.authority_envelope is None:
        return False
    return ok


# ---------------------------------------------------------------------------
# 5. Report truth flow (REQ-CAP-043 / XDOM-018)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ReportContext:
    """Report-surface context for a claim (REQ-CAP-043 / XDOM-018)."""

    client_visibility: str = "INTERNAL"
    completion: str = "COMPLETED"
    coverage: str = "FULL"


def report_claim_ceiling(evaluation: ClaimEvaluation, context: ReportContext) -> str:
    """Maximum claim surfaced in a report for this observation.

    A lower tier never raises another source's truth authority; unavailable,
    unexecuted, or incomplete capabilities render as explicit coverage holes
    (`unassessed`), never as silence.
    """
    if context.completion != "COMPLETED":
        return "unassessed"
    if context.coverage == "MINIMAL":
        return "unassessed"
    return evaluation.claim_authority


def render_coverage_hole(capability_id: str, reason: str) -> dict[str, Any]:
    """Explicit coverage hole (never silence)."""
    return {
        "capability_id": capability_id,
        "status": "coverage_hole",
        "reason": reason,
        "truth_authority": "unassessed",
    }


# ---------------------------------------------------------------------------
# 5b. Assured report claims (TRUTH-10, REQ-CAP-043 assurance consumption)
# ---------------------------------------------------------------------------

# Scripted labels a report surface may emit. ``HYPOTHESIS`` answers MUST carry an
# explicit ``H-`` hypothesis marker (TRUTH-10) — never a fabricated grounding.
SCRIPTED_LABEL_OBSERVED = "OBSERVED"
SCRIPTED_LABEL_DERIVED = "DERIVED"
SCRIPTED_LABEL_HYPOTHESIS = "HYPOTHESIS"
SCRIPTED_LABEL_UNASSESSED = "UNASSESSED"
SCRIPTED_LABEL_UNANSWERED = "UNANSWERED"
HYPOTHESIS_NO_GROUNDING = "H-NO-GROUNDING"


@dataclass(frozen=True)
class ReportTruthDecision:
    """A report-surface truth decision for one observation (assurance-aware).

    ``source_assurance`` (EXP/INT/VAL/CERT, doc 07 §2) is CARRIED for
    transparency — it never raises ``claim_authority``. A lower tier never
    raises another source's truth authority (REQ-CAP-043 / XDOM-018).
    """

    record_id: str
    grounded: bool
    claim_authority: str
    surface_authority: str
    scripted_label: str
    hypothesis_label: Optional[str]
    source_assurance: Optional[str]
    certified: bool
    refused: bool
    note: Optional[str]


def answer_grounded(record: ObservationRecord) -> bool:
    """Whether an answer is grounded (TRUTH-10).

    A POSITIVE target observation is grounded only when it names durable
    evidence refs; a NEGATIVE record is grounded only under a bounded, validated
    ``negative_meaning`` (REQ-CAP-044). No record shape alone is grounding.
    """
    if record.record_kind == KIND_NEGATIVE:
        return validate_negative_meaning(
            record.semantic_payload.get("negative_meaning")
        )
    return record.record_class == CLASS_TARGET_OBSERVATION and bool(record.evidence_refs)


def report_truth_claim(
    record: ObservationRecord,
    evaluation: ClaimEvaluation,
    context: ReportContext = ReportContext(),
    maturity: Optional[CapabilityMaturity] = None,
    cert: Optional[CertConstraint] = None,
) -> ReportTruthDecision:
    """Resolve the assured report decision for one observation (TRUTH-10).

    Order: coverage gates (REQ-CAP-043) → grounding (TRUTH-10) → claim label.
    An un-grounded answer is NEVER silently upgraded: it is surfaced with an
    explicit ``H-`` hypothesis marker, and its ``claim_authority`` is capped at
    ``hypothesis``. ``CERTIFIED`` label requires a valid scoped cert record for
    the capability/operation bound to a compatible envelope (REQ-CAP-043).
    """
    if report_claim_ceiling(evaluation, context) == "unassessed":
        return ReportTruthDecision(
            record_id=record.observation_id,
            grounded=False,
            claim_authority=evaluation.claim_authority,
            surface_authority="unassessed",
            scripted_label=SCRIPTED_LABEL_UNASSESSED,
            hypothesis_label=None,
            source_assurance=maturity.maturity if maturity else None,
            certified=False,
            refused=False,
            note="Coverage hole rendered explicitly, never silence (REQ-CAP-043).",
        )

    if not answer_grounded(record):
        return ReportTruthDecision(
            record_id=record.observation_id,
            grounded=False,
            claim_authority="hypothesis",
            surface_authority="hypothesis",
            scripted_label=SCRIPTED_LABEL_HYPOTHESIS,
            hypothesis_label=HYPOTHESIS_NO_GROUNDING,
            source_assurance=maturity.maturity if maturity else None,
            certified=False,
            refused=False,
            note="Un-grounded answer carries an explicit H- hypothesis label "
                 "(TRUTH-10); no fabricated grounding.",
        )

    labels = {
        "observed": SCRIPTED_LABEL_OBSERVED,
        "derived": SCRIPTED_LABEL_DERIVED,
        "hypothesis": SCRIPTED_LABEL_HYPOTHESIS,
    }
    certified = can_claim_certified(cert, evaluation.claim_authority) if cert else False
    return ReportTruthDecision(
        record_id=record.observation_id,
        grounded=True,
        claim_authority=evaluation.claim_authority,
        surface_authority=evaluation.claim_authority,
        scripted_label=labels[evaluation.claim_authority],
        hypothesis_label=None,
        source_assurance=maturity.maturity if maturity else None,
        certified=certified,
        refused=False,
        note=None,
    )


def evaluate_report_truth(
    records: Sequence[ObservationRecord],
    evaluations: Sequence[ClaimEvaluation],
    *,
    context: ReportContext = ReportContext(),
    maturity_bindings: Mapping[str, CapabilityMaturity] = {},
    cert_constraints: Mapping[str, CertConstraint] = {},
) -> dict[str, ReportTruthDecision]:
    """Assured report decisions for all evaluated observations (REQ-CAP-043).

    The source's assurance tier is carried as metadata alongside the claim and
    never promotes it; a claim below the tier stays below it.
    """
    by_id = {r.observation_id: r for r in records}
    decisions: dict[str, ReportTruthDecision] = {}
    for evaluation in evaluations:
        record = by_id.get(evaluation.record_id)
        if record is None:
            continue
        decisions[evaluation.record_id] = report_truth_claim(
            record,
            evaluation,
            context,
            maturity=maturity_bindings.get(record.capability_id),
            cert=cert_constraints.get(record.operation_id),
        )
    return decisions


# ---------------------------------------------------------------------------
# 6. Confirm-negative bounded semantics (REQ-CAP-044 / §6)
# ---------------------------------------------------------------------------

NEGATIVE_SAFE_CLAIMS = frozenset({"SAFE", "NOT_VULNERABLE", "NO_RISK", "SECURE", "NOT_EXPLOITABLE", "FALSE_POSITIVE"})


def validate_negative_meaning(meaning: Optional[str]) -> bool:
    """A NEGATIVE record always carries an explicit bounded ``negative_meaning``.

    §6: it MUST NOT assert SAFE / NOT_VULNERABLE / NO_RISK unless a future
    capability is independently certified to establish that proposition.
    REQ-CAP-044: a failed bounded confirmation is never FALSE_POSITIVE /
    NOT_VULNERABLE / SAFE / NOT_EXPLOITABLE by itself.
    """
    if meaning is None:
        return False
    if str(meaning).upper() in NEGATIVE_SAFE_CLAIMS:
        return False
    return meaning.endswith("_UNDER_TESTED_CONDITIONS")


def negative_record_truth(
    record: ObservationRecord,
    evaluation: ClaimEvaluation,
    context: ReportContext,
) -> dict[str, Any]:
    """Bounded negative truth (REQ-CAP-044) — never safety by itself."""
    if record.record_kind != KIND_NEGATIVE:
        return {"error": "not a negative record"}

    meaning = record.semantic_payload.get("negative_meaning")
    if not validate_negative_meaning(meaning):
        return {
            "truth_claim": "invalid_negative",
            "error": f"negative_meaning missing or unbounded: {meaning!r}",
        }

    return {
        "truth_claim": "exploitability_not_demonstrated",
        "negative_meaning": meaning,
        "truth_authority_ceiling": _authority_rank(
            report_claim_ceiling(evaluation, context)
        ),
        "surface_authority": report_claim_ceiling(evaluation, context),
        "note": "Absence of proof is not proof of safety (REQ-CAP-044).",
    }


# ---------------------------------------------------------------------------
# 7. Restriction decision records (durable, provenance-carrying, immutable)
# ---------------------------------------------------------------------------


def build_restriction_record(
    *,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    capability_id: str,
    operation_id: str,
    provider_id: str,
    adapter_id: str,
    provider_version: str,
    adapter_version: str,
    normalizer_schema_version: str,
    target_refs: Sequence[str],
    evidence_refs: Sequence[str],
    subject_record_id: str,
    evaluation: ClaimEvaluation,
) -> ObservationRecord:
    """Build a TRUTH_CLAIM derived decision record with paper-thin provenance.

    The source record is NEVER mutated; the decision is a NEW derived record
    that names its rule (``derivation_rule_id``) and its inputs (``input_refs``)
    so a replay/audit can re-derive it (P1-08 paper-thin provenance).
    """
    subject = subject_record_id
    observation_id = derive_observation_id(
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=KIND_POSITIVE,
        producer_id=provider_id,
        producer_version=provider_version,
        local_record_key=f"truth-claim:{subject}:{evaluation.claim_authority}",
    )

    payload = {
        "record_type": "TRUTH_CLAIM_RESTRICTION",
        "subject_record_id": subject_record_id,
        "source_authority": evaluation.source_authority,
        "declared_envelope": evaluation.declared_envelope,
        "claim_authority": evaluation.claim_authority,
        "restricted": evaluation.restricted,
        "restriction_basis": evaluation.restriction_basis,
        "producer_restriction": evaluation.producer_restriction,
        "note": (
            "Output-boundary claim projection; source record untouched. "
            "Maturity never relabels evidence; envelope/producer rules "
            "(REQ-CAP-004, TRUTH-4/8/11, REQ-CAP-041) restrict claims only."
        ),
    }

    return ObservationRecord(
        observation_id=observation_id,
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=KIND_POSITIVE,
        observed_at_utc=datetime.now(timezone.utc),
        execution_mode=MODE_AUTHORITATIVE_FABRIC,
        capability_id=capability_id,
        operation_id=operation_id,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        session_ref=session_ref,
        commitment=RECORD_COMMITMENT_DURABLE,
        provider_id=provider_id,
        adapter_id=adapter_id,
        provider_version=provider_version,
        adapter_version=adapter_version,
        normalizer_schema_version=normalizer_schema_version,
        target_refs=tuple(target_refs),
        evidence_refs=tuple(evidence_refs),
        truth_authority_ceiling="derived",
        derivation_rule_id=TRUTH_CLAIM_DERIVATION_RULE_ID,
        input_refs=(subject_record_id,),
        semantic_payload=payload,
    )


# ---------------------------------------------------------------------------
# 8. Engine entry point
# ---------------------------------------------------------------------------


@dataclass
class TruthStateResult:
    """Result of one truth-state pass (immutable source records preserved)."""

    evaluations: list[ClaimEvaluation]
    restriction_records: list[ObservationRecord]
    coverage_holes: list[dict[str, Any]]
    report_claims: dict[str, str]      # record_id -> max claim surfaced
    report_decisions: dict[str, ReportTruthDecision] = field(default_factory=dict)


@dataclass(frozen=True)
class TruthStateOutcome:
    """App-path outcome for CAP-TRUTH-STATE (conduit convention)."""

    terminal_state: str
    completion_extent: str
    provider_started: bool
    provider_interacted_with_target: bool
    record_count: int
    record_refs: tuple[str, ...]
    restricted_count: int
    coverage_hole_count: int
    evaluated_count: int
    clean: bool
    report_decisions: Optional[tuple[ReportTruthDecision, ...]] = None
    status_message: Optional[str] = None


def run_truth_state(
    records: Sequence[ObservationRecord],
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    record_store,
    *,
    maturity_bindings: Mapping[str, CapabilityMaturity] = {},
    producer_kinds: Mapping[str, str] = {},
    cert_constraints: Mapping[str, CertConstraint] = {},
    declared_envelopes: Mapping[str, str] = DECLARED_AUTHORITY_ENVELOPES,
    context: ReportContext = ReportContext(),
) -> TruthStateOutcome:
    """Run CAP-TRUTH-STATE through the shared record-store machinery.

    Persists only NEW derived claim-restriction decision records; source
    records are never mutated. Replay is idempotent (same derived
    observation_id + digest is a store no-op).
    """
    result = evaluate_truth_state(
        records,
        maturity_bindings,
        session_ref,
        execution_ref,
        execution_attempt_id,
        producer_kinds=producer_kinds,
        cert_constraints=cert_constraints,
        declared_envelopes=declared_envelopes,
        context=context,
        assurance_reporting=True,
    )

    record_refs: list[str] = []
    for record in result.restriction_records:
        record_store.put(record)
        record_refs.append(record.observation_id)

    restricted = sum(1 for e in result.evaluations if e.restricted)
    return TruthStateOutcome(
        terminal_state="COMPLETED",
        completion_extent=EXTENT_FULL if records else EXTENT_NONE,
        provider_started=bool(records),
        provider_interacted_with_target=False,
        record_count=len(record_refs),
        record_refs=tuple(record_refs),
        restricted_count=restricted,
        coverage_hole_count=len(result.coverage_holes),
        evaluated_count=len(result.evaluations),
        clean=not result.coverage_holes,
        report_decisions=(
            tuple(result.report_decisions.values())
            if result.report_decisions else None
        ),
        status_message=(
            f"{restricted} restricted, {len(record_refs)} decision "
            f"record(s), {len(result.coverage_holes)} coverage hole(s)"
        ),
    )


def evaluate_truth_state(
    records: Sequence[ObservationRecord],
    maturity_bindings: Mapping[str, CapabilityMaturity],
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    *,
    producer_kinds: Mapping[str, str] = {},
    cert_constraints: Mapping[str, CertConstraint] = {},
    declared_envelopes: Mapping[str, str] = DECLARED_AUTHORITY_ENVELOPES,
    context: ReportContext = ReportContext(),
    assurance_reporting: bool = False,
) -> TruthStateResult:
    """Evaluate claims for a batch of observations at the output boundary.

    - Maturity bindings gate EXECUTION/coverage holes (REQ-CAP-043) only;
      they never determine a claim's authority envelope.
    - Each record keeps its capture ceiling; restrictions become NEW derived
      decision records (never a rewrite of the source).
    - ``assurance_reporting`` additionally resolves assured report decisions
      (TRUTH-10 grounding labels; coverage holes render as ``UNASSESSED``).
    """
    evaluations: list[ClaimEvaluation] = []
    restrictions: list[ObservationRecord] = []
    holes: list[dict[str, Any]] = []
    claims: dict[str, str] = {}
    coverage_gated: list[ObservationRecord] = []

    for record in records:
        cap_id = record.capability_id
        maturity = maturity_bindings.get(cap_id)
        if maturity is not None and not maturity.execution_possible():
            holes.append(render_coverage_hole(
                cap_id,
                f"capability not executable "
                f"({maturity.runtime_availability}/{maturity.deployment_activation})",
            ))
            claims[record.observation_id] = "unassessed"
            coverage_gated.append(record)
            continue

        envelope = declared_envelopes.get(
            record.operation_id, declared_envelopes.get("OP-TRUTH-STATE", "derived")
        )
        source_authority = str(record.truth_authority_ceiling or "hypothesis").lower()
        if source_authority not in AUTHORITY_ENVELOPES:
            source_authority = "hypothesis"

        evaluation = evaluate_claim(
            record_id=record.observation_id,
            source_authority=source_authority,
            declared_envelope=envelope,
            producer_kind=producer_kinds.get(record.operation_id),
        )
        evaluations.append(evaluation)

        if evaluation.restricted:
            restrictions.append(build_restriction_record(
                session_ref=session_ref,
                execution_ref=execution_ref,
                execution_attempt_id=execution_attempt_id,
                capability_id=cap_id,
                operation_id=record.operation_id,
                provider_id=record.provider_id or "PROV-TRUTH-STATE",
                adapter_id=record.adapter_id or "ADP-TRUTH-STATE",
                provider_version=record.provider_version or "1.0.0",
                adapter_version=record.adapter_version or "1.0.0",
                normalizer_schema_version=record.normalizer_schema_version or "1.0.0",
                target_refs=record.target_refs,
                evidence_refs=record.evidence_refs,
                subject_record_id=record.observation_id,
                evaluation=evaluation,
            ))

        claims[record.observation_id] = report_claim_ceiling(evaluation, context)

    report_decisions: dict[str, ReportTruthDecision] = {}
    if assurance_reporting:
        report_decisions = evaluate_report_truth(
            records,
            evaluations,
            context=context,
            maturity_bindings=maturity_bindings,
            cert_constraints=cert_constraints,
        )
        for record in coverage_gated:
            report_decisions[record.observation_id] = ReportTruthDecision(
                record_id=record.observation_id,
                grounded=False,
                claim_authority="unassessed",
                surface_authority="unassessed",
                scripted_label=SCRIPTED_LABEL_UNASSESSED,
                hypothesis_label=None,
                source_assurance=(
                    maturity_bindings.get(record.capability_id).maturity
                    if maturity_bindings.get(record.capability_id) else None
                ),
                certified=False,
                refused=False,
                note="Coverage hole rendered explicitly, never silence (REQ-CAP-043).",
            )

    return TruthStateResult(
        evaluations=evaluations,
        restriction_records=restrictions,
        coverage_holes=holes,
        report_claims=claims,
        report_decisions=report_decisions,
    )


# ---------------------------------------------------------------------------
# 9. Capability contract / certification subject (doc 07 §5)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TruthStateContract:
    """Contract metadata for CAP-TRUTH-STATE (its own declared envelope)."""

    capability_id: str = "CAP-TRUTH-STATE"
    operation_id: str = "OP-TRUTH-STATE"
    provider_id: str = "PROV-TRUTH-STATE"
    adapter_id: str = "ADP-TRUTH-STATE"
    provider_version: str = "1.0.0"
    adapter_version: str = "1.0.0"
    normalizer_schema_version: str = "1.0.0"
    provider_kind: str = PROVIDER_KIND_TOOL
    declared_envelope: str = "derived"

    def evaluate(self, record: ObservationRecord, *,
                 producer_kind: Optional[str] = None) -> ClaimEvaluation:
        return evaluate_claim(
            record_id=record.observation_id,
            source_authority=str(record.truth_authority_ceiling or "hypothesis").lower(),
            declared_envelope=self.declared_envelope,
            producer_kind=producer_kind or self.provider_kind,
        )


def truth_state_certification_subject() -> dict[str, Any]:
    """Certification subject for CAP-TRUTH-STATE (doc 07 §5).

    The subject is the CAPABILITY/OPERATION and its declared authority envelope;
    it never certifies individual findings.
    """
    return {
        "capability_id": "CAP-TRUTH-STATE",
        "provider_id": "PROV-TRUTH-STATE",
        "adapter_id": "ADP-TRUTH-STATE",
        "provider_version": "1.0.0",
        "adapter_version": "1.0.0",
        "normalizer_schema_version": "1.0.0",
        "operations": ["OP-TRUTH-STATE"],
        "authority_envelope": "derived",
        "conditions": [
            "Declared operation envelope enforced per output kind (REQ-CAP-004)",
            "Producer-kind restrictions: MODEL→hypothesis (TRUTH-4), HUMAN_REVIEW never observed (TRUTH-11)",
            "Weakest-source derived projections, never observed (TRUTH-8 / REQ-CAP-041)",
            "Report flow: lower tier never raises another source's authority; coverage holes explicit (REQ-CAP-043)",
            "Un-grounded answers carry explicit H- hypothesis markers, never fabricated groundings (TRUTH-10)",
            "Confirm-negative bounded semantics (REQ-CAP-044)",
            "Maturity tiers never relabel evidence; CERT capability maturity never confirms findings",
            "Truth-decision records stay distinguishable from findings at read time",
        ],
        "exclusions": [
            "Never certifies individual findings — only capability/operation + envelope",
            "Never mutates source records — derives claim-restriction records only",
        ],
    }