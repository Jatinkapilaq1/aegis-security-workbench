"""CAP-EXV-BUSLOGIC — Business-logic security engine, planning/classification plane
(Phase 14; slices P14-01 classification, P14-02 assessment identity, P14-03
evidence provenance).

Phase 14 is the canonical roadmap layer ``06`` line 47 ("14 �?" BUSINESS-LOGIC SECURITY
ENGINE"; WAVE-2 line 73 feeds). Per ``docs/proposals/PHASE_02_UNIVERSAL_CAPABILITY_FABRIC.md``
lines 130/133 a Business Logic Engine is a capability the Fabric ENABLES — it "does not
prematurely implement them" — so this engine builds ON the existing infrastructure and never
becomes a parallel everything. There is no dedicated business-logic requirements document yet;
the first slice is bounded to this engine's own recorded acceptance checklist (tracker
``docs/fabric_phase_14_business_logic_security_engine_status.md``, P14-01) grounded verbatim in
the roadmap title + the FROZEN fabric negations:

Canonical rules carried (no invented mappings):
- investigation_contract_v1 §1/§2 + TRUTH-3/4: a DECLARED business-logic weakness assertion is a
  CLAIM. It classifies ``suspected`` UNLESS a completed positive test with resolving evidence
  qualifies it ``demonstrated``; a ``demonstrated`` status is never asserted by the declaration
  alone. A planned/inferred attack path proves nothing (an isolated hypothesis is never
  evidence).
- planning_contract_v1 §2/§2.3 (consent invariant) + P6-02 + 10 §1 TAX-A5 (projected/planned
  model NEVER implies fresh testing or execution authorization): the engine CLASSIFIES and
  reports authorization posture ONLY. ``would_execute_here`` is always False. A state-changing
  test is NEVER authorized here; planning and inferred attack paths NEVER upgrade a weakness and
  NEVER yield ``effective_execution_authorized=True``.
- P6-02 authorization REUSE, no parallel grant: the ONLY authorization computation this engine
  performs is the existing ``investigation_engine.effective_execution_authorization`` composed
  verdict (resolve FX-015 authorization snapshot freshness, FX-016 operator-consent snapshot
  freshness/binding, current scope + principal + operation-policy boundaries, revocation, and
  the FX-005 ``providers.eligibility_status`` fold). Approved consent ALONE stays
  ``effective=False``. A chain that would authorize is reported as ``chain_would_authorize`` for
  audit only — the decision's ``effective_execution_authorized`` stays False when the weakness
  is inferred or refused, and the ENGINE never executes.
- TRUTH-6: absence is ``tested_not_observed`` (honest, from a completed negative observation)
  vs ``untested``; absence lives on every suspected classification.
- Evidence PROVENANCE (P14-03): a ``demonstrated`` classification is grounded ONLY in the EXISTING
  runtime investigation truth plane. ``investigation_contract_v1`` §3.1 fixes the capture boundary
  ("Evidence records are created only at the engine-result normalization boundary … The AI never
  creates, edits, or summarizes an evidence record") and §3.2 fixes the runtime transition ("tests
  cannot appear completed without runtime transition", OR-2A §25). The engine therefore REUSES
  ``aegis.intel.investigation.completed_positive_tests`` (test ``status == "completed"`` whose
  ``result_ref`` RESOLVES to a ``result`` record with ``outcome == "positive"``) and the honest
  ``tested_not_observed`` results of that same plane, rather than re-implementing a local test over
  caller-supplied dicts. A caller-ASSERTED observation dict claiming ``test_status: "completed"`` /
  ``result: "positive"`` with no backing runtime transition can NEVER promote a weakness, and an
  ungrounded promotion candidate NEVER collapses absence to ``n/a`` (P14-03 AC-23..AC-27). The
  evidence is REUSED, not re-derived: the fabric enables the deferred investigation engine and is
  never a parallel evidence authority (PHASE_02 line 133).
- No invented models: ``state_changing`` and the weakness-class taxonomy derive ONLY from the
  DECLARED business-rule model in the context; an unknown referenced operation/class is REFUSED,
  never guessed.
- Assessment identity (stable weakness, distinct assessments): the durable key is
  ``business-logic-assessment:{weakness_id}:{assessment_epoch}`` — the ``weakness_id`` is the
  STABLE identity of the subject; the assessment epoch is a content-bearing derivation key over
  the assessment-shaping EPISTEMIC inputs (basis, qualifying evidence_refs, absence,
  weakness_class, referenced_operation, state_changing). LATER evidence that changes an
  assessment derives a DISTINCT epoch ⇒ a NEW append-only assessment record while the EARLIER
  assessment and its evidence stay durable byte-identical. ``IntegrityConflictError`` is
  RESERVED for incompatible payloads claiming the SAME assessment identity (P14-02 AC-15/AC-18).
- Authorization posture FREEZES at FIRST derivation: the record's run-time authorization posture
  (execution_authorized / effective_execution_authorized / chain_would_authorize /
  authorization_failures / posture note) lives in a documented top-level ``authorization_posture``
  capture container that is masked from reconciliation-equivalence
  (``records.POSTURE_CAPTURE_CONTAINER``), so CURRENT authorization changes NEVER rewrite
  historical assessments — a re-run reconciles with 0 writes and the frozen posture is preserved
  (P14-02 AC-17/AC-19).

Carried-forward (explicit, never re-enabled here): zero provider launch, zero target request,
zero egress, zero execution; certification stays the document-07 §5 subject-only pipeline (this
operation records its certification subject; it certifies nothing).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import json
import re
import subprocess
from typing import Any, Mapping, Optional, Sequence

from aegis.fabric import providers
from aegis.fabric import resolve
from aegis.fabric.investigation_engine import effective_execution_authorization
from aegis.fabric.records import (
    BUSINESS_LOGIC_DERIVATION_RULE_ID,
    KIND_POSITIVE,
    MODE_AUTHORITATIVE_FABRIC,
    ObservationRecord,
    POSTURE_CAPTURE_CONTAINER,
    RECORD_COMMITMENT_DURABLE,
    derive_observation_id,
    reconcile_derived_record,
)
from aegis.fabric.types import EXTENT_FULL, EXTENT_NONE
from aegis.intel import investigation as _investigation

# Capability/operation identity (conduit registration convention).
OPERATION_ID = "OP-EXV-BUSLOGIC"
CAPABILITY_ID = "CAP-EXV-BUSLOGIC"
PROVIDER_ID = "PROV-EXV-BUSLOGIC"
PROVIDER_VERSION = "1.0.0"
ADAPTER_ID = "ADP-EXV-BUSLOGIC"

# Classification record payload marker.
CLASSIFICATION_RECORD_TYPE = "BUSINESS_LOGIC_WEAKNESS_CLASSIFICATION"

# Weakness tier vocabulary (suspected vs demonstrated — never blurred).
WEAKNESS_SUSPECTED = "suspected"
WEAKNESS_DEMONSTRATED = "demonstrated"

# Declared basis vocabulary.
BASIS_DECLARED = "declared"
BASIS_INFERRED = "inferred"
BASIS_DEMONSTRATED = "demonstrated"

# Absence semantics (TRUTH-6): honest about what was tested.
ABSENCE_UNTESTED = "untested"
ABSENCE_TESTED_NOT_OBSERVED = "tested_not_observed"
ABSENCE_NOT_APPLICABLE = "n/a"

# Runtime result outcomes the investigation truth plane treats as RESOLVED
# (OR-2A §7). `positive` grounds a demonstration; `tested_not_observed` is an
# honest absence and NEVER a promotion ground.
_OUTCOME_POSITIVE = "positive"
_OUTCOME_TESTED_NOT_OBSERVED = "tested_not_observed"
_RESOLVED_RUNTIME_OUTCOMES = frozenset({_OUTCOME_POSITIVE, _OUTCOME_TESTED_NOT_OBSERVED})

# Where a demonstration's evidence was grounded. The provenance marker must
# name the source ACTUALLY consulted (P14-04 AC-36) — never a stronger claim
# than the run can support.
EVIDENCE_SOURCE_DIRECT_RECORD_PLANE = "direct-record-plane"
EVIDENCE_SOURCE_AUTHORIZED_SESSION_STORE = "authorized-session-store"

# Stable, deterministic refusal reasons.
REFUSAL_NO_QUALIFYING_EVIDENCE = (
    "no completed positive test with resolving evidence "
    "(investigation_contract_v1 §1/§2; a demonstrated violation is a CLAIM until supported)"
)
REFUSAL_INFERRED_PATH = (
    "planned/inferred attack path cannot upgrade a weakness or authorize any "
    "state-changing test (planning_contract_v1 §2/§2.3; TAX-A5)"
)
REFUSAL_UNKNOWN_OPERATION = (
    "referenced operation not in the declared business-rule model; "
    "withheld from classification/enforcement (no invented mappings)"
)
REFUSAL_UNKNOWN_CLASS = (
    "weakness class not in the declared taxonomy; "
    "withheld from classification/enforcement (no invented mappings)"
)
REFUSAL_UNGROUNDED_ASSERTION = (
    "asserted evidence is not grounded in the runtime investigation record plane "
    "(no completed test whose result_ref resolves to a positive result); a caller-authored "
    "record is a synthesized evidence record and never promotes a weakness "
    "(investigation_contract_v1 §3.1 capture boundary; §3.2 runtime transition)"
)


# ---------------------------------------------------------------------------
# 1. Decisions + outcome
# ---------------------------------------------------------------------------


def _assessment_epoch(
    *,
    basis: str,
    evidence_refs: Sequence[str],
    absence: str,
    weakness_class: str,
    referenced_operation: str,
    state_changing: bool,
) -> str:
    """Content-bearing assessment-epoch derivation key (P14-02 AC-14).

    The epoch is a deterministic digest ONLY over the ASSESSMENT-SHAPING
    EPISTEMIC inputs — the semantic facts that FIX what an assessment claims.
    A weakness keeps its STABLE identity (``weakness_id`` is the key stem) while
    later evidence or a changed declaration derives a NEW epoch ⇒ a DISTINCT,
    append-only assessment record; the EARLIER assessment and its evidence stay
    byte-identical. The authorization posture is deliberately NOT part of the
    epoch (it freezes at first derivation, P14-02 AC-19), and the pattern
    matches ``records.reconcile_derived_record``: changed epistemic inputs must
    produce a distinct identity or an ``IntegrityConflictError`` — never a
    silent acceptance.
    """
    body = json.dumps(
        {
            "basis": basis,
            "evidence_refs": sorted(evidence_refs),
            "absence": absence,
            "weakness_class": weakness_class,
            "referenced_operation": referenced_operation,
            "state_changing": bool(state_changing),
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(body.encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class BusinessLogicWeaknessDecision:
    """The durable classification decision for ONE declared weakness.

    ``classification`` is ``suspected`` unless a completed positive test with
    resolving evidence qualifies it ``demonstrated``. ``effective_execution_
    authorized`` is an INFORMATIONAL posture computed ONLY by the existing
    ``effective_execution_authorization`` chain (P6-02) — even a passing chain
    never means anything runs here (``would_execute_here`` always False) and an
    inferred/planned or refused weakness can never surface True.

    ``note`` is the EPISTEMIC note (a pure function of the assessment identity);
    ``authorization_note`` is the run-time POSTURE note and FREEZES, with the
    whole ``authorization_posture`` container, at the FIRST derivation (P14-02
    AC-19) — it never participates in reconciliation.
    """

    weakness_id: str
    weakness_class: str
    referenced_operation: str
    state_changing: bool
    basis: str
    inferred_path: bool
    classification: str
    evidence_qualifies: bool
    evidence_refs: tuple[str, ...]
    absence: str
    promotion_attempt: bool
    refusal_reason: Optional[str]
    never_upgrades_evidence: bool
    execution_authorized: bool
    effective_execution_authorized: bool
    chain_would_authorize: bool
    authorization_failures: tuple[str, ...]
    would_execute_here: bool = False
    note: str = ""
    authorization_note: str = ""
    # P14-03 provenance: caller-ASSERTED observation ids that were offered as
    # evidence but are NOT grounded in the runtime investigation plane. They are
    # recorded for audit and can never ground a demonstration.
    asserted_evidence_refs: tuple[str, ...] = ()
    evidence_grounding: str = EVIDENCE_SOURCE_DIRECT_RECORD_PLANE
    # P14-04 AC-36: the store identity the caller CLAIMED the plane came from.
    # This is recorded so the provenance is FALSIFIABLE, not because a claim
    # confers trust: neither this string nor ``evidence_grounding`` can promote a
    # weakness. Grounding is decided solely by the adjudicated record plane.
    evidence_source_session: Optional[str] = None
    # P14-05 AC-47: the consent SOURCE resolved from the validated step-scoped
    # mechanism for THIS weakness's exact step (e.g. ``explicit_step_consent``),
    # or None. Recorded so the record shows consent was RESOLVED rather than
    # asserted by a declared operation list. It reports what the caller resolved;
    # it is not an authority in itself.
    validated_step_consent_source: Optional[str] = None


@dataclass(frozen=True)
class BusinessLogicEngineOutcome:
    """Projection of one CAP-EXV-BUSLOGIC classification pass."""

    terminal_state: str
    completion_extent: str
    provider_started: bool
    provider_interacted_with_target: bool
    weakness_count: int
    classified_suspected: int
    classified_demonstrated: int
    state_changing_count: int
    state_changing_suspected: int
    state_changing_inferred: int
    promotions_refused: int
    # P14-03 provenance counters: caller-ASSERTED evidence that was refused
    # because no runtime transition backs it, and the count of GROUNDED
    # evidence refs (runtime test record ids) that can support a demonstration.
    ungrounded_assertions_refused: int
    evidence_grounded_refs: int
    consent_authorized_weaknesses: int
    effective_execution_authorized_weaknesses: int
    chain_would_authorize_count: int
    execution_would_happen_here: int
    record_count: int
    assessment_reconciles: int
    record_refs: tuple[str, ...]
    clean: bool
    status_message: str


# ---------------------------------------------------------------------------
# 2. Classification (pure; no side effects)
# ---------------------------------------------------------------------------


def _state_changing_of(standard_rules: Mapping[str, Any], operation: str) -> Optional[bool]:
    """Whether the DECLARED model marks ``operation`` as state-changing.

    ``None`` when the operation is not in the declared model (refused, never
    guessed — canonical: no invented mappings)."""
    rule = standard_rules.get(operation)
    if not isinstance(rule, Mapping) or not operation:
        return None
    return bool(rule.get("state_changing"))


def _observation_map(observations: Sequence[Mapping[str, Any]]) -> dict[str, list[Mapping[str, Any]]]:
    """Caller-ASSERTED observations grouped by weakness.

    Retained only as a CLAIM surface: since P14-03 these dicts can no longer
    ground a demonstration (AC-24). They are read solely to report an
    ungrounded assertion as an explicit refusal."""
    by_weakness: dict[str, list[Mapping[str, Any]]] = {}
    for obs in observations:
        if not isinstance(obs, Mapping):
            continue
        wid = obs.get("weakness_id")
        if wid:
            by_weakness.setdefault(str(wid), []).append(obs)
    return by_weakness


def _grounded_evidence_index(
    investigation_records: Sequence[Mapping[str, Any]],
    asserted_observations: Sequence[Mapping[str, Any]] = (),
    declared_bindings: Optional[Mapping[str, Any]] = None,
) -> dict[str, Any]:
    """Index the RUNTIME investigation truth plane (P14-03).

    P14-03 reuses the EXISTING canonical adjudication
    (``aegis.intel.investigation.completed_positive_tests``) rather than
    re-implementing a local "is this evidence real" test: a test grounds a
    demonstration ONLY when it is ``status == "completed"`` AND its
    ``result_ref`` RESOLVES to a ``result`` record whose ``outcome`` is
    ``positive`` (the positive subset of that canonical helper). A
    ``planned``/``authorized`` test with a positive result wired to it is NOT
    grounded — completion requires the runtime transition
    (``investigation.complete_test``, OR-2A §25).

    Tests bind to a weakness through an EXPLICIT binding: either a
    ``weakness_id``-bearing field the record schema carries, or the declared
    ``evidence_bindings`` map in the context (test record id → weakness ids).
    Operation equality is deliberately NOT a promotion ground — a business-logic
    weakness is a specific claim, and a positive test on a shared operation does
    not demonstrate THIS weakness. A binding is provenance, never evidence: the
    evidence itself is still adjudicated by the runtime record plane above.

    Caller-ASSERTED observation dicts are collected as CLAIMS only. They can
    never add evidence, and are reported so an ungrounded assertion becomes an
    explicit refusal rather than a silent pass (AC-24).
    """
    records = [r for r in (investigation_records or ()) if isinstance(r, Mapping)]

    resolved_outcome: dict[str, str] = {}
    for rec in records:
        if rec.get("record_type") != "result":
            continue
        outcome = str(rec.get("outcome") or "")
        if outcome in _RESOLVED_RUNTIME_OUTCOMES:
            resolved_outcome[str(rec.get("record_id"))] = outcome

    # The canonical runtime truth plane (reused, never re-implemented).
    completed_positive = _investigation.completed_positive_tests(records)

    verdict: dict[str, str] = {}
    bindings: dict[str, set[str]] = {}
    for rec in records:
        if rec.get("record_type") != "test":
            continue
        test_id = str(rec.get("record_id") or "")
        if not test_id:
            continue
        if test_id in completed_positive:
            verdict[test_id] = _OUTCOME_POSITIVE
        elif resolved_outcome.get(str(rec.get("result_ref") or "")) == _OUTCOME_TESTED_NOT_OBSERVED:
            verdict[test_id] = _OUTCOME_TESTED_NOT_OBSERVED
        for weakness_id in _explicit_weakness_bindings(rec):
            bindings.setdefault(weakness_id, set()).add(test_id)

    # Declared test→weakness bindings from the context.
    for raw_test_id, raw_weakness_ids in (declared_bindings or {}).items():
        test_id = str(raw_test_id or "").strip()
        if not test_id:
            continue
        if isinstance(raw_weakness_ids, str):
            weakness_ids: Sequence[Any] = [raw_weakness_ids]
        elif isinstance(raw_weakness_ids, Sequence):
            weakness_ids = raw_weakness_ids
        else:
            continue
        for raw in weakness_ids:
            weakness_id = str(raw or "").strip()
            if weakness_id:
                bindings.setdefault(weakness_id, set()).add(test_id)

    claims: dict[str, set[str]] = {}
    for obs in asserted_observations or ():
        if not isinstance(obs, Mapping):
            continue
        weakness_id = str(obs.get("weakness_id") or "").strip()
        claimed_id = str(obs.get("observation_id") or "").strip()
        if weakness_id and claimed_id:
            claims.setdefault(weakness_id, set()).add(claimed_id)

    return {
        "verdict": verdict,
        "bindings": bindings,
        "claims": claims,
    }


def _explicit_weakness_bindings(test_record: Mapping[str, Any]) -> tuple[str, ...]:
    """Weakness ids a test record names EXPLICITLY, if the schema carries them."""
    bound: list[str] = []
    for field in ("weakness_id", "weakness_ids", "weakness_refs", "business_logic_refs"):
        value = test_record.get(field)
        if isinstance(value, str) and value.strip():
            bound.append(value.strip())
        elif isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
            bound.extend(str(v).strip() for v in value if str(v).strip())
    return tuple(sorted(set(bound)))


def _grounded_evidence_for(
    weakness_id: str,
    index: Mapping[str, Any],
) -> tuple[tuple[str, ...], bool, tuple[str, ...]]:
    """(grounded positive test ids, honest-absence flag, asserted claim ids)."""
    test_ids = set(index["bindings"].get(weakness_id, ()))
    verdict = index["verdict"]
    positive = tuple(sorted(t for t in test_ids if verdict.get(t) == _OUTCOME_POSITIVE))
    not_observed = any(
        verdict.get(t) == _OUTCOME_TESTED_NOT_OBSERVED for t in test_ids
    )
    claimed = tuple(sorted(index["claims"].get(weakness_id, ())))
    return positive, not_observed, claimed


def classify_business_logic_weaknesses(
    *,
    standard_rules: Mapping[str, Any],
    weakness_classes: Sequence[str],
    weaknesses: Sequence[Mapping[str, Any]],
    observations: Sequence[Mapping[str, Any]] = (),
    investigation_records: Sequence[Mapping[str, Any]] = (),
    evidence_bindings: Optional[Mapping[str, Any]] = None,
    evidence_source: str = EVIDENCE_SOURCE_DIRECT_RECORD_PLANE,
    evidence_source_session: Optional[str] = None,
    approved_operations: Sequence[str] = (),
    validated_step_consent: Optional[Mapping[str, str]] = None,
    authorization: Optional[resolve.AuthorizationSnapshot] = None,
    consent_snapshot: Optional[resolve.OperatorConsentSnapshot] = None,
    execution_ref: Optional[str] = None,
    current_operator: Optional[str] = None,
    in_scope: bool = False,
    current_policy_version: Optional[str] = None,
    revoked_snapshot_refs: Sequence[str] = (),
    target_credential_ok: bool = True,
    budget_ok: bool = True,
    operation_compatible: bool = True,
    readiness: str = providers.READINESS_READY,
    now_utc: Optional[datetime] = None,
) -> tuple[list[BusinessLogicWeaknessDecision], dict[str, int]]:
    """Classify every declared business-logic weakness assertion.

    Pure classification (persistence happens in the runner). A weakness is
    ``suspected`` unless qualifying evidence demonstrates it. For a state-
    changing weakness the existing ``effective_execution_authorization`` chain
    is reused to compute the informational posture ONLY; nothing is ever
    authorized to run (``would_execute_here`` always False) and an inferred or
    refused weakness can never surface ``effective_execution_authorized=True``.

    Demonstration requires GROUNDED evidence (P14-03/P14-04):
    ``investigation_records`` is adjudicated by the canonical
    ``completed_positive_tests`` helper; ``evidence_bindings`` declares which
    test record concerns which weakness. ``observations`` is a caller-ASSERTED
    claim surface that can no longer promote anything — an ungrounded assertion
    is reported as an explicit refusal (AC-24).

    ``evidence_source``/``evidence_source_session`` RECORD where the records came
    from so a record can never claim a provenance it did not receive
    (P14-04 AC-36). They are an auditable CLAIM, not a grant: neither string can
    promote a weakness -- grounding is decided solely by adjudicating the record
    plane against the canonical runtime truth plane.
    """
    grounded = _grounded_evidence_index(
        investigation_records, observations, evidence_bindings
    )
    known_classes = set(weakness_classes)
    # P14-05: the consent prerequisite is NO LONGER a declared operation list.
    # ``validated_step_consent`` maps weakness_id -> the consent source that the
    # caller RESOLVED from the validated step-scoped consent mechanism
    # (``data.plan.steps[]`` with ``consent.decision == "approved"``), bound to
    # the EXACT step that references that weakness. A declared
    # ``approved_operations`` list can no longer satisfy the chain's
    # ``AUTHORIZATION_VALIDATED_STEP_CONSENT`` prerequisite.
    step_consent = dict(validated_step_consent or {})

    decisions: list[BusinessLogicWeaknessDecision] = []
    summary: dict[str, int] = {
        "suspected": 0,
        "demonstrated": 0,
        "state_changing": 0,
        "state_changing_suspected": 0,
        "state_changing_inferred": 0,
        "promotions_refused": 0,
        "ungrounded_assertions_refused": 0,
        "evidence_grounded": 0,
        "consent_authorized": 0,
        "effective_authorized": 0,
        "chain_would_authorize": 0,
    }

    for weakness in weaknesses:
        if not isinstance(weakness, Mapping):
            continue
        weakness_id = str(weakness.get("weakness_id") or "").strip()
        if not weakness_id:
            continue
        weakness_class = str(weakness.get("weakness_class") or "").strip()
        operation = str(weakness.get("referenced_operation") or "").strip()
        basis = str(weakness.get("basis") or BASIS_DECLARED).strip()
        inferred_path = basis == BASIS_INFERRED or bool(weakness.get("inferred_path"))

        # GROUNDED evidence only: a COMPLETED test whose result_ref RESOLVES to
        # a positive result in the runtime investigation plane (P14-03 AC-23).
        # A caller-ASSERTED dict can never land in evidence_refs.
        evidence_refs, tested_not_observed, asserted_refs = _grounded_evidence_for(
            weakness_id, grounded
        )
        # An assertion offered as evidence with no grounded backing is an
        # explicit refusal, never a silent pass (AC-24/AC-25).
        ungrounded_claim = bool(asserted_refs) and not evidence_refs
        state_changing = _state_changing_of(standard_rules, operation)

        note_parts: list[str] = []
        authorization_note_parts: list[str] = []
        refusals: list[str] = []
        if state_changing is None:
            refusals.append(REFUSAL_UNKNOWN_OPERATION)
        if weakness_class and weakness_class not in known_classes:
            refusals.append(REFUSAL_UNKNOWN_CLASS)

        if refusals:
            classification = WEAKNESS_SUSPECTED
            promotion_attempt = True
            never_upgrades = True
            absent = ABSENCE_UNTESTED
            evidence_qualifies = False
            effective = False
            chain_would = False
            authorization_failures: tuple[str, ...] = ()
            consent_view = False
            # P14-05: a refused weakness has no consent-bearing step, so the
            # resolved consent source is None (never guessed).
            consent_source = None
            refusal_reason = refusals[0]
            state_changing = False
        else:
            qualifies = bool(evidence_refs)
            evidence_qualifies = qualifies
            if basis == BASIS_DEMONSTRATED and not qualifies:
                classification = WEAKNESS_SUSPECTED
                promotion_attempt = True
                never_upgrades = True
                # An asserted-but-ungrounded claim is refused SPECIFICALLY: the
                # caller offered evidence that does not exist in the runtime
                # record plane (P14-03 AC-24), which is a stronger refusal than
                # a merely absent demonstration.
                refusal_reason = (
                    REFUSAL_UNGROUNDED_ASSERTION
                    if ungrounded_claim
                    else REFUSAL_NO_QUALIFYING_EVIDENCE
                )
            elif basis == BASIS_INFERRED:
                classification = WEAKNESS_SUSPECTED
                promotion_attempt = True
                never_upgrades = True
                refusal_reason = REFUSAL_INFERRED_PATH
            elif basis == BASIS_DEMONSTRATED and qualifies:
                classification = WEAKNESS_DEMONSTRATED
                promotion_attempt = False
                never_upgrades = False
                refusal_reason = None
            else:
                classification = WEAKNESS_SUSPECTED
                promotion_attempt = False
                never_upgrades = True
                refusal_reason = None

            if classification == WEAKNESS_DEMONSTRATED:
                absent = ABSENCE_NOT_APPLICABLE
            else:
                absent = (
                    ABSENCE_TESTED_NOT_OBSERVED if tested_not_observed
                    else ABSENCE_UNTESTED
                )

            if not state_changing:
                consent_view = False
                consent_source = None
                effective = False
                chain_would = False
                authorization_failures = ()
                note_parts.append(
                    "observational (non-state-changing) operation; no state-changing "
                    "test exists to authorize"
                )
            else:
                # P14-05 AC-40: consent comes from the validated step-scoped
                # mechanism, bound to the EXACT step referencing this weakness.
                # Operation-name equality is NOT sufficient, so an unrelated step
                # that merely shares the operation credits nothing.
                consent_view = weakness_id in step_consent
                consent_source = step_consent.get(weakness_id)
                chain = effective_execution_authorization(
                    consent_approved=consent_view,
                    authorization=authorization,
                    consent_snapshot=consent_snapshot,
                    execution_ref=execution_ref,
                    current_operator=current_operator,
                    in_scope=in_scope,
                    current_policy_version=current_policy_version,
                    revoked_snapshot_refs=revoked_snapshot_refs,
                    target_credential_ok=target_credential_ok,
                    budget_ok=budget_ok,
                    operation_compatible=operation_compatible,
                    readiness=readiness,
                    now_utc=now_utc,
                )
                authorization_failures = chain.failed_checks
                chain_would = chain.execution_authorized
                effective = chain_would and not inferred_path
                if inferred_path:
                    note_parts.append(
                        "state-changing chain computed for audit; an inferred/planned "
                        "attack path can NEVER authorize a state-changing test here "
                    )
                if chain_would and not effective:
                    authorization_note_parts.append(
                        "authorization chain would pass but is withheld (P6-02/TAX-A5: "
                        "posture reported, nothing executed)"
                    )

            if refusal_reason:
                note_parts.append(refusal_reason)

        decisions.append(
            BusinessLogicWeaknessDecision(
                weakness_id=weakness_id,
                weakness_class=weakness_class,
                referenced_operation=operation,
                state_changing=state_changing if state_changing is not None else False,
                basis=basis,
                inferred_path=inferred_path,
                classification=classification,
                evidence_qualifies=evidence_qualifies,
                evidence_refs=evidence_refs,
                absence=absent,
                promotion_attempt=promotion_attempt,
                refusal_reason=refusal_reason,
                never_upgrades_evidence=never_upgrades,
                execution_authorized=consent_view,
                validated_step_consent_source=consent_source,
                effective_execution_authorized=effective,
                chain_would_authorize=chain_would,
                authorization_failures=authorization_failures,
                would_execute_here=False,
                note="; ".join(note_parts),
                authorization_note="; ".join(authorization_note_parts),
                asserted_evidence_refs=asserted_refs,
                evidence_grounding=evidence_source,
                evidence_source_session=evidence_source_session,
            )
        )

    for decision in decisions:
        summary["demonstrated" if decision.classification == WEAKNESS_DEMONSTRATED
                else "suspected"] += 1
        summary["state_changing"] += int(decision.state_changing)
        summary["state_changing_suspected"] += int(
            decision.state_changing and decision.classification == WEAKNESS_SUSPECTED
        )
        summary["state_changing_inferred"] += int(
            decision.state_changing and decision.inferred_path
        )
        summary["promotions_refused"] += int(decision.promotion_attempt)
        summary["ungrounded_assertions_refused"] += int(
            bool(decision.asserted_evidence_refs) and decision.refusal_reason
            == REFUSAL_UNGROUNDED_ASSERTION
        )
        summary["evidence_grounded"] += int(bool(decision.evidence_refs))
        summary["consent_authorized"] += int(decision.execution_authorized)
        summary["effective_authorized"] += int(decision.effective_execution_authorized)
        summary["chain_would_authorize"] += int(decision.chain_would_authorize)

    return decisions, summary


# ---------------------------------------------------------------------------
# 3. Durable record (established derived-artifact representation)
# ---------------------------------------------------------------------------


def build_business_logic_classification_record(
    *,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    provider_id: str,
    adapter_id: str,
    provider_version: str,
    adapter_version: str,
    normalizer_schema_version: str,
    weakness: Mapping[str, Any],
    decision: BusinessLogicWeaknessDecision,
    now_utc: Optional[datetime] = None,
) -> ObservationRecord:
    """Build a durable EXV-BUSINESS-LOGIC-1.0 classification record.

    Reuses the established derived-artifact representation (TARGET_OBSERVATION
    + KIND_POSITIVE + derivation_rule_id + input_refs, like EXV-INVESTIGATION-
    DISCIPLINE-1.0 / EXV-TWIN-TRUTH-CELL-1.0). The declared weakness is never
    mutated; the record names its rule, its input, and the decision.

    Assessment identity (P14-02 AC-14): the durable key is
    ``business-logic-assessment:{weakness_id}:{assessment_epoch}``. The
    ``weakness_id`` stays a STABLE identity for the subject; the epoch is a
    content-bearing derivation key over the epistemic assessment inputs — later
    evidence derives a DISTINCT epoch ⇒ a DISTINCT append-only assessment record
    (the earlier assessment + its evidence stay byte-identical), while
    ``IntegrityConflictError`` stays reserved for incompatible payloads claiming
    the SAME assessment identity.

    The authorization posture FREEZES at FIRST derivation: it is persisted inside
    a documented top-level ``authorization_posture`` capture container, masked
    from reconciliation-equivalence (``records.POSTURE_CAPTURE_CONTAINER``), so
    a re-run with CURRENT authorization changes reconciles with 0 writes and is
    preserved verbatim (P14-02 AC-19).
    """
    epoch = _assessment_epoch(
        basis=decision.basis,
        evidence_refs=decision.evidence_refs,
        absence=decision.absence,
        weakness_class=decision.weakness_class,
        referenced_operation=decision.referenced_operation,
        state_changing=decision.state_changing,
    )
    observation_id = derive_observation_id(
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_class="TARGET_OBSERVATION",
        record_kind=KIND_POSITIVE,
        producer_id=provider_id,
        producer_version=provider_version,
        local_record_key=(
            f"business-logic-assessment:{decision.weakness_id}:{epoch}"
        ),
    )
    payload: dict[str, Any] = {
        "execution_authorization": "none",
        "record_type": CLASSIFICATION_RECORD_TYPE,
        "assessment_epoch": epoch,
        "weakness_id": decision.weakness_id,
        "weakness_class": decision.weakness_class,
        "referenced_operation": decision.referenced_operation,
        "state_changing": decision.state_changing,
        "basis": decision.basis,
        "inferred_path": decision.inferred_path,
        "classification": decision.classification,
        "evidence_qualifies": decision.evidence_qualifies,
        "evidence_refs": list(decision.evidence_refs),
        "absence": decision.absence,
        "promotion_attempt": decision.promotion_attempt,
        "refusal_reason": decision.refusal_reason,
        "never_upgrades_evidence": decision.never_upgrades_evidence,
        "would_execute_here": decision.would_execute_here,
        "note": decision.note,
        # P14-03 provenance: where the evidence was grounded, the GROUNDED
        # evidence refs (runtime test record ids), and any caller-ASSERTED refs
        # that were offered as evidence but refused because they are not backed
        # by a runtime transition (investigation_contract_v1 §3.1/§3.2).
        "evidence_grounding": decision.evidence_grounding,
        "evidence_source_session": decision.evidence_source_session,
        "asserted_evidence_refs": list(decision.asserted_evidence_refs),
        POSTURE_CAPTURE_CONTAINER: {
            # The posture FREEZES at first derivation and is a capture-time
            # snapshot ONLY. These two markers are the explicit boundary: a
            # preserved/replayed posture must NEVER be served as CURRENT
            # execution permission (P14-02 AC-19) — the live decision always
            # recomputes the posture from the CURRENT authorization state via
            # the existing effective_execution_authorization chain.
            "frozen_at_first_derivation": True,
            "current_execution_permission": False,
            "execution_authorized": decision.execution_authorized,
            "effective_execution_authorized": decision.effective_execution_authorized,
            "chain_would_authorize": decision.chain_would_authorize,
            "authorization_failures": list(decision.authorization_failures),
            # P14-05 AC-47: the consent SOURCE resolved from the validated
            # step-scoped mechanism for this weakness's EXACT step, or None.
            # It belongs INSIDE the frozen posture container because it is
            # authorization-claim state, exactly like the flags above: consent
            # changing is a reconcile (0 writes), never a rewrite of the
            # historical assessment. It reports what was RESOLVED from the
            # validated mechanism, never what a caller ASSERTED, and it grants
            # nothing on its own.
            "validated_step_consent_source": (
                decision.validated_step_consent_source
            ),
            "note": decision.authorization_note,
        },
    }
    evidence = decision.evidence_refs
    # TARGET_OBSERVATION requires evidence refs; a decision about a weakness
    # without qualifying evidence carries the weakness id as the resolvable
    # witness (the decision is ABOUT that declared assertion), mirroring the
    # investigation-discipline record.
    envelope_evidence = evidence or (decision.weakness_id,)
    input_refs = (decision.weakness_id,) + evidence
    return ObservationRecord(
        observation_id=observation_id,
        record_class="TARGET_OBSERVATION",
        record_kind=KIND_POSITIVE,
        observed_at_utc=now_utc if now_utc is not None else datetime.now(timezone.utc),
        execution_mode=MODE_AUTHORITATIVE_FABRIC,
        capability_id=CAPABILITY_ID,
        operation_id=OPERATION_ID,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        session_ref=session_ref,
        commitment=RECORD_COMMITMENT_DURABLE,
        provider_id=provider_id,
        adapter_id=adapter_id,
        provider_version=provider_version,
        adapter_version=adapter_version,
        normalizer_schema_version=normalizer_schema_version,
        target_refs=tuple(weakness.get("target_refs") or ()),
        evidence_refs=envelope_evidence,
        truth_authority_ceiling="derived",
        derivation_rule_id=BUSINESS_LOGIC_DERIVATION_RULE_ID,
        input_refs=input_refs,
        semantic_payload=payload,
    )


# ---------------------------------------------------------------------------
# 4. Runner (persists only new classification records)
# ---------------------------------------------------------------------------


def run_business_logic_security_engine(
    context: Optional[Mapping[str, Any]],
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    record_store,
    *,
    authorization: Optional[resolve.AuthorizationSnapshot] = None,
    consent_snapshot: Optional[resolve.OperatorConsentSnapshot] = None,
    current_operator: Optional[str] = None,
    in_scope: bool = False,
    current_policy_version: Optional[str] = None,
    revoked_snapshot_refs: Sequence[str] = (),
    target_credential_ok: bool = True,
    budget_ok: bool = True,
    operation_compatible: bool = True,
    readiness: str = providers.READINESS_READY,
    provider_id: str = PROVIDER_ID,
    adapter_id: str = ADAPTER_ID,
    provider_version: str = PROVIDER_VERSION,
    adapter_version: str = "1.0.0",
    normalizer_schema_version: str = "1.0.0",
    investigation_records: Optional[Sequence[Mapping[str, Any]]] = None,
    evidence_bindings: Optional[Mapping[str, Any]] = None,
    evidence_source: str = EVIDENCE_SOURCE_DIRECT_RECORD_PLANE,
    evidence_source_session: Optional[str] = None,
    validated_step_consent: Optional[Mapping[str, str]] = None,
    now_utc: Optional[datetime] = None,
) -> BusinessLogicEngineOutcome:
    """Classify the session's DECLARED business-logic weaknesses and persist
    ONLY new derived ``EXV-BUSINESS-LOGIC-1.0`` classification records
    (idempotent replay). Never executes anything: no provider is launched, no
    target request is made, and ``would_execute_here`` is always False.

    Fail-closed: absent/empty ``context`` (no declared business-rule model or no
    declared weaknesses) classifies NOTHING (``EXTENT_NONE``, zero records).

    Evidence ORIGIN (P14-04): demonstration evidence is an EXPLICIT parameter and
    is deliberately NOT read from ``context``, so a caller cannot hand the engine
    a record plane. The application path supplies the session's own session-bound
    investigation index (``EVIDENCE_SOURCE_AUTHORIZED_SESSION_STORE``).
    ``evidence_bindings`` is a declared RELATIONSHIP (provenance, never evidence):
    it can only point at test ids that actually resolve in the supplied record
    plane, so it cannot forge a demonstration. ``evidence_source`` /
    ``evidence_source_session`` are recorded CLAIMS about origin (auditable, and
    never a grant); only the adjudicated record plane can promote.
    """
    standard_rules = (context or {}).get("standard_rules")
    weaknesses = (context or {}).get("weaknesses")
    if not isinstance(standard_rules, Mapping) or not isinstance(weaknesses, Sequence):
        return BusinessLogicEngineOutcome(
            terminal_state="COMPLETED",
            completion_extent=EXTENT_NONE,
            provider_started=False,
            provider_interacted_with_target=False,
            weakness_count=0,
            classified_suspected=0,
            classified_demonstrated=0,
            state_changing_count=0,
            state_changing_suspected=0,
            state_changing_inferred=0,
            promotions_refused=0,
            ungrounded_assertions_refused=0,
            evidence_grounded_refs=0,
            consent_authorized_weaknesses=0,
            effective_execution_authorized_weaknesses=0,
            chain_would_authorize_count=0,
            execution_would_happen_here=0,
            record_count=0,
            assessment_reconciles=0,
            record_refs=(),
            clean=True,
            status_message="no declared business-logic context; failed closed",
        )

    decisions, summary = classify_business_logic_weaknesses(
        standard_rules=standard_rules,
        weakness_classes=list((context or {}).get("weakness_classes") or ()),
        weaknesses=weaknesses,
        observations=list((context or {}).get("observations") or ()),
        # P14-04: the record plane is an EXPLICIT parameter, NEVER read from the
        # declared context — a caller cannot hand the engine a record plane.
        investigation_records=tuple(investigation_records or ()),
        evidence_bindings=evidence_bindings,
        evidence_source=evidence_source,
        evidence_source_session=evidence_source_session,
        # P14-05 AC-40/AC-42: the declared context's ``approved_operations`` is NO
        # LONGER read for consent. Consent is an EXPLICIT parameter resolved by the
        # caller from the validated step-scoped mechanism, bound to the exact step
        # for each weakness. Absent that resolution, no consent is credited.
        approved_operations=(),
        validated_step_consent=validated_step_consent,
        authorization=authorization,
        consent_snapshot=consent_snapshot,
        execution_ref=execution_ref,
        current_operator=current_operator,
        in_scope=in_scope,
        current_policy_version=current_policy_version,
        revoked_snapshot_refs=revoked_snapshot_refs,
        target_credential_ok=target_credential_ok,
        budget_ok=budget_ok,
        operation_compatible=operation_compatible,
        readiness=readiness,
        now_utc=now_utc,
    )

    by_id = {str(weakness.get("weakness_id") or ""): weakness
             for weakness in weaknesses if isinstance(weakness, Mapping)}
    record_refs: list[str] = []
    written = 0
    reconciled = 0
    for decision in decisions:
        weakness = by_id.get(decision.weakness_id, {})
        record = build_business_logic_classification_record(
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            provider_id=provider_id,
            adapter_id=adapter_id,
            provider_version=provider_version,
            adapter_version=adapter_version,
            normalizer_schema_version=normalizer_schema_version,
            weakness=weakness,
            decision=decision,
            now_utc=now_utc,
        )
        # Persist-or-reconcile under the P12-05 invariant: a re-derivation whose
        # EPISTEMIC content is EQUIVALENT (capture-time masked — including the
        # frozen authorization_posture container) reconciles with 0 writes, so
        # current authorization changes never rewrite a historical assessment;
        # a DISTINCT epoch (later evidence / changed declaration) writes a NEW
        # append-only assessment; an incompatible payload claiming the SAME
        # assessment identity raises IntegrityConflictError (reserved, AC-18).
        if reconcile_derived_record(record_store, record):
            written += 1
        else:
            reconciled += 1
        record_refs.append(record.observation_id)

    suspected = summary["suspected"]
    demonstrated = summary["demonstrated"]
    status_parts = [
        f"{len(decisions)} weaknesses "
        f"({suspected} suspected, {demonstrated} demonstrated, "
        f"{summary['promotions_refused']} promotions refused, "
        f"{summary['ungrounded_assertions_refused']} ungrounded assertions refused)",
        f"{written} EXV-BUSINESS-LOGIC-1.0 records written, "
        f"{reconciled} reconciled (epistemic-equivalent, preserved byte-identical)",
        f"demonstrations grounded only in the runtime investigation record plane "
        f"({summary['evidence_grounded']} grounded evidence refs)",
        f"state-changing tests never authorized (would_execute_here always False)",
    ]
    return BusinessLogicEngineOutcome(
        terminal_state="COMPLETED",
        completion_extent=EXTENT_FULL if decisions else EXTENT_NONE,
        provider_started=False,
        provider_interacted_with_target=False,
        weakness_count=len(decisions),
        classified_suspected=suspected,
        classified_demonstrated=demonstrated,
        state_changing_count=summary["state_changing"],
        state_changing_suspected=summary["state_changing_suspected"],
        state_changing_inferred=summary["state_changing_inferred"],
        promotions_refused=summary["promotions_refused"],
        ungrounded_assertions_refused=summary["ungrounded_assertions_refused"],
        evidence_grounded_refs=summary["evidence_grounded"],
        consent_authorized_weaknesses=summary["consent_authorized"],
        effective_execution_authorized_weaknesses=summary["effective_authorized"],
        chain_would_authorize_count=summary["chain_would_authorize"],
        execution_would_happen_here=0,
        record_count=written,
        assessment_reconciles=reconciled,
        record_refs=tuple(record_refs),
        clean=True,
        status_message=", ".join(status_parts),
    )


# ---------------------------------------------------------------------------
# 5. Certification subject (doc 07 §5) — subject only; certifies nothing
# ---------------------------------------------------------------------------


def business_logic_certification_subject() -> dict[str, Any]:
    """Certification subject for OP-EXV-BUSLOGIC (doc 07 §5)."""
    return {
        "capability_id": CAPABILITY_ID,
        "provider_id": PROVIDER_ID,
        "adapter_id": ADAPTER_ID,
        "provider_version": PROVIDER_VERSION,
        "adapter_version": "1.0.0",
        "normalizer_schema_version": "1.0.0",
        "operations": [OPERATION_ID],
        "authority_envelope": "hypothesis",
        "conditions": [
            "Declared business-logic weakness assertions classify suspected UNLESS a completed positive test with resolving evidence qualifies them demonstrated (investigation_contract_v1 §1/§2, TRUTH-3/4)",
            "A planned/inferred attack path NEVER upgrades a weakness and NEVER authorizes any state-changing test (planning_contract_v1 §2/§2.3, TAX-A5)",
            "The ONLY authorization computation is the existing effective_execution_authorization chain (FX-015/FX-016 + scope + principal + operation-policy + revocation + FX-005 eligibility); approved consent alone is never effective (P6-02) — no parallel grant mechanism",
            "This engine classifies and persists derived EXV-BUSINESS-LOGIC-1.0 records only; it never launches a provider, never makes a target request, and never executes (would_execute_here always False)",
            "state_changing and the weakness-class taxonomy derive ONLY from the declared business-rule model; unknown references are refused, never guessed",
            "Assessment identity: stable weakness_id with content-bearing assessment_epoch over epistemic inputs; later evidence yields a DISTINCT append-only assessment record (earlier preserved byte-identical); IntegrityConflictError reserved for incompatible payloads claiming the SAME assessment identity (P14-02)",
            "Authorization posture freezes at FIRST derivation in a documented top-level authorization_posture container (masked from reconciliation-equivalence) so current authorization changes never rewrite historical assessments (P14-02)",
            "Evidence provenance: a demonstrated classification is grounded ONLY in evidence the engine was given as an EXPLICIT record plane, adjudicated by the existing runtime investigation truth plane (reused completed_positive_tests: a completed test whose result_ref resolves to a positive result); a caller-ASSERTED observation dict claiming completed/positive with no backing runtime transition NEVER promotes a weakness and never suppresses honest absence (investigation_contract_v1 §3.1 capture boundary, §3.2 runtime transition; P14-03)",
            "Origin, not shape: the application path sources evidence ONLY from the session's own session-bound investigation index (capability_app._load_session_investigation); the record plane is never read from the declared context, so a caller cannot hand the engine records that merely shape-match a completion, and a FOREIGN-session record is not this session's evidence (P14-04)",
        ],
        "exclusions": [
            "Never certifies individual weaknesses — only capability/operation + envelope",
            "Never executes, never completes tests, never runs a confirmation executor, never touches a target",
            "Never establishes, renews, or revokes authorization — it only classifies against the existing snapshots/eligibility state",
            "Never renders a security finding and never feeds ranking or correlation (is_fabric_decision_record)",
            "Never creates, edits, or synthesizes an evidence record — evidence is only READ from the authorized session index (investigation_contract_v1 §3.1, P14-03/P14-04)",
        ],
    }


# ---------------------------------------------------------------------------
# 6. Tested-code revision (identifies the code the evidence was produced at)
# ---------------------------------------------------------------------------

_PROJECT_ROOT = Path(__file__).resolve().parents[2]

# The phase-14 implementation + verified test files ONLY (a tracker/documentation commit does
# not touch any of these, so it must never move the revision the evidence binds to; the
# analysis/demo/test files are the tested code — the tracker is recorded separately).
_PHASE_14_REVISION_TRACKED_PATHS = (
    "aegis/fabric/business_logic_security.py",
    "aegis/fabric/records.py",
    "aegis/fabric/capability_app.py",
    "aegis/fabric/phase_14_demo.py",
    # P14-03: the engine's promotion ground is the REUSED runtime investigation
    # truth plane, so that module is part of the phase's implementation surface.
    "aegis/intel/investigation.py",
    "tests/test_fabric_phase_14_business_logic_security.py",
)


def current_revision() -> str:
    """The ACTUAL TESTED CODE revision, or ``""`` when git is unavailable.

    Returns the short sha of the last git commit that TOUCHED the phase-14
    implementation + verified test files (:data:`_PHASE_14_REVISION_TRACKED_PATHS`).
    Deliberately NOT bare ``HEAD``: an uncommitted implementation edit must not
    be misidentified as the previous commit, and the tracker commit that records
    the slice advances HEAD WITHOUT touching implementation (documentation-only
    moves must never look like changes to the tested code).
    """
    try:
        from aegis.fabric.contained_exec import run_contained
        proc = run_contained(
            ["git", "log", "-1", "--format=%H", "--", *_PHASE_14_REVISION_TRACKED_PATHS],
            timeout=5, cwd=str(_PROJECT_ROOT),
        )
        if proc is not None and proc.returncode == 0:
            sha = (proc.stdout or b"")
            if isinstance(sha, bytes):
                sha = sha.decode("utf-8", errors="replace")
            sha = sha.strip()
            if re.fullmatch(r"[0-9a-f]{40}", sha):
                return sha[:12]
    except Exception:
        pass
    return ""