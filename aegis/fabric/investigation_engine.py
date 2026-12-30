"""CAP-EXV-STATE — Adversarial investigation engine, planning plane (Phase 06).

Phase 06 EVOLVES the existing investigation model (``aegis/intel/investigation.py``,
CR3 contract) INTO the capability fabric instead of building a competing engine.
The intel layer stays the authoring authority for the question→hypothesis→
test→result loop and its records stay the durable investigation state; this
engine adds the FABRIC truth plane: read-time discipline adjudication
(planning & classification only) and the durable derived DECISION records.

Canonical rules carried (no invented mappings):
- investigation_contract_v1 §2 golden invariant + TRUTH-3/4 + XDOM-011: an
  investigation hypothesis stays ``hypothesis`` until a completed positive test
  with resolving evidence supports it; a ``supported``/``confirmed_as_finding``
  status is a CLAIM, never evidence. The adjudication holds the claim at
  ``hypothesis`` and records a refusal when a promotion is claimed without
  grounding.
- planning_contract_v1 §2 / §2.3 (consent invariant): execution authority for a
  planned test derives ONLY from the existing validated step-scoped consent
  mechanism (``decide_step`` → ``step.consent.decision == approved``; autopilot
  covering only non-target-changing steps). A plan record, plan-level notice,
  or caller-provided boolean NEVER establishes authority.
- P6-02 (consent vs effective authorization): approved step consent is ONE
  prerequisite, never a substitute. ``effective_execution_authorization`` REUSES
  the existing authorization machinery — ``resolve`` FX-015 authorization
  snapshot freshness, ``resolve`` FX-016 operator-consent snapshot freshness/
  binding, the current-scope + principal + operation-policy boundaries, and the
  FX-005 ``providers.eligibility_status`` fold — instead of inventing a parallel
  grant. An approved consent entry ALONE (no live snapshot, out of scope,
  principal mismatch, stale/mismatched consent binding, policy-version drift, or
  a revoked snapshot/scope ref) stays ``effective_execution_authorized=False``.
  This engine only classifies; ``would_execute_here`` is always False even for a
  step whose every effective-authorization prerequisite passes.
- investigation_contract_v1 §25: tests can only complete through the runtime
  transition (``complete_test`` with a result); a planned test cannot be
  author-completed.
- TRUTH-6: absence is ``tested_not_observed`` (honest) vs ``untested``; a
  negative result never promotes a hypothesis.
- Sources immutable: only NEW derived DISCIPLINE decision records persist
  (idempotent replay, established TARGET_OBSERVATION + KIND_POSITIVE +
  ``derivation_rule_id`` representation, read-time distinguishable).

Carried-forward (explicit, never re-enabled here):
- live-confirmation EXECUTOR stays PENDING_WAVE3_EXECUTOR (A3 confirmation is a
  later execution capability; fixtures only).
- Certification stays the document-07 subject pipeline (this operation records
  its certification subject; it certifies nothing).
- katana/parameter-discovery and A3-certificate/confirm surfaces remain
  recon-observation boundaries; active validation stays A3 consent / A4
  default-deny, deferred (WAVE-3/WAVE-7) — Phase 06 authorizes none of them.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping, Optional, Sequence

from aegis.fabric.records import (
    KIND_POSITIVE,
    MODE_AUTHORITATIVE_FABRIC,
    INVESTIGATION_DISCIPLINE_DERIVATION_RULE_ID,
    ObservationRecord,
    RECORD_COMMITMENT_DURABLE,
    derive_observation_id,
)
from aegis.fabric import providers
from aegis.fabric import resolve
from aegis.fabric.types import EXTENT_FULL, EXTENT_NONE
from aegis.intel import investigation as _investigation

# Capability/operation identity (conduit registration convention).
OPERATION_ID = "OP-EXV-INVESTIGATE"
CAPABILITY_ID = "CAP-EXV-STATE"
PROVIDER_ID = "PROV-EXV-INVESTIGATION"
PROVIDER_VERSION = "1.0.0"

# Discipline decision payload marker.
DISCIPLINE_RECORD_TYPE_HYPOTHESIS = "INVESTIGATION_HYPOTHESIS_DISCIPLINE_DECISION"
DISCIPLINE_RECORD_TYPE_TEST = "INVESTIGATION_TEST_BOUNDARY_DECISION"

# Carried-forward executor integration (see module docstring): never executed here.
LIVE_INTEGRATION_STATUS_PENDING = "PENDING_WAVE3_EXECUTOR"


# ---------------------------------------------------------------------------
# P6-02. Effective execution authorization (approved consent is ONE prerequisite)
# ---------------------------------------------------------------------------

# Stable, deterministic per-check labels. ORDER IS FROZEN: passed/failed check
# tuples always appear in this order (never dict/hash ordering).
AUTHZ_CONSENT = "AUTHORIZATION_VALIDATED_STEP_CONSENT"
AUTHZ_SNAPSHOT_CURRENT = "AUTHORIZATION_SNAPSHOT_CURRENT"
AUTHZ_CONSENT_CURRENT = "AUTHORIZATION_CONSENT_CURRENT"
AUTHZ_SCOPE = "AUTHORIZATION_CURRENT_SCOPE"
AUTHZ_PRINCIPAL = "AUTHORIZATION_PRINCIPAL_MATCH"
AUTHZ_POLICY = "AUTHORIZATION_OPERATION_POLICY"
AUTHZ_REVOCATION = "AUTHORIZATION_NO_REVOCATION"
AUTHZ_CREDENTIAL = "AUTHORIZATION_TARGET_CREDENTIAL"
AUTHZ_BUDGET = "AUTHORIZATION_BUDGET"
AUTHZ_OPERATION_COMPAT = "AUTHORIZATION_OPERATION_COMPATIBLE"
AUTHZ_READINESS = "AUTHORIZATION_PROVIDER_READY"

_AUTHORIZATION_CHECKS = (
    AUTHZ_CONSENT,
    AUTHZ_SNAPSHOT_CURRENT,
    AUTHZ_CONSENT_CURRENT,
    AUTHZ_SCOPE,
    AUTHZ_PRINCIPAL,
    AUTHZ_POLICY,
    AUTHZ_REVOCATION,
    AUTHZ_CREDENTIAL,
    AUTHZ_BUDGET,
    AUTHZ_OPERATION_COMPAT,
    AUTHZ_READINESS,
)

_READY_READINESS = frozenset({providers.READINESS_READY, providers.READINESS_DEGRADED})


@dataclass(frozen=True)
class EffectiveExecutionAuthorization:
    """The composed effective-execution-authorization verdict for one test.

    ``execution_authorized`` is True ONLY when every prerequisite passes:
    approved validated step consent AND a current FX-015 authorization snapshot,
    a fresh/bound FX-016 operator-consent snapshot, current scope + principal +
    operation-policy boundaries, no revocation, and the FX-005 eligibility fold.
    Approved consent ALONE (missing live snapshots, out of scope, principal or
    policy mismatch, stale/mismatched/revoked grants, provider not ready) is
    NOT effective authorization — it is one prerequisite out of many.
    """

    required_checks: tuple[str, ...]
    passed_checks: tuple[str, ...]
    failed_checks: tuple[str, ...]
    eligibility: str
    snapshot_failure_reason: Optional[str] = None
    consent_snapshot_failure_reason: Optional[str] = None

    @property
    def execution_authorized(self) -> bool:
        return not self.failed_checks

    @property
    def consent_approved(self) -> bool:
        return AUTHZ_CONSENT in self.passed_checks

    @property
    def status_notes(self) -> tuple[str, ...]:
        """Deterministic one-line notes per failing prerequisite (audit + payload)."""
        notes: list[str] = []
        if AUTHZ_CONSENT not in self.passed_checks:
            notes.append("no validated step-scoped consent (planning_contract_v1 §2)")
        if AUTHZ_SNAPSHOT_CURRENT not in self.passed_checks:
            notes.append(
                self.snapshot_failure_reason
                or "no current FX-015 authorization snapshot (expired or unresolved)"
            )
        if AUTHZ_CONSENT_CURRENT not in self.passed_checks:
            notes.append(
                self.consent_snapshot_failure_reason
                or "no current/bound FX-016 operator-consent snapshot"
            )
        if AUTHZ_SCOPE not in self.passed_checks:
            notes.append("target outside the current resolved operation scope")
        if AUTHZ_PRINCIPAL not in self.passed_checks:
            notes.append("snapshot/consent principal mismatch")
        if AUTHZ_POLICY not in self.passed_checks:
            notes.append("operation policy version drift (snapshot not current policy)")
        if AUTHZ_REVOCATION not in self.passed_checks:
            notes.append("authorization/scope ref revoked")
        if AUTHZ_CREDENTIAL not in self.passed_checks:
            notes.append("target credential unavailable")
        if AUTHZ_BUDGET not in self.passed_checks:
            notes.append("budget blocked")
        if AUTHZ_OPERATION_COMPAT not in self.passed_checks:
            notes.append("operation semantically incompatible")
        if AUTHZ_READINESS not in self.passed_checks:
            notes.append("provider not ready for traffic")
        return tuple(notes)


def _within(granted_at_utc, valid_until_utc, now_utc) -> bool:
    return granted_at_utc <= now_utc <= valid_until_utc


def effective_execution_authorization(
    *,
    consent_approved: bool,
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
) -> EffectiveExecutionAuthorization:
    """Compose the effective execution authorization for one planned test.

    REUSES the existing authorization machinery — no new grant mechanism:
    - ``authorization``  the server-resolved FX-015 authorization snapshot
      (``resolve.AuthorizationSnapshot``). Absent ⇒ the prerequisite fails;
      present but past ``valid_until_utc`` ⇒ fails with ``snapshot_failure_reason``
      ``resolve.REASON_EXPIRED_AUTHORIZATION``.
    - ``consent_snapshot``  the FX-016 operator-consent snapshot bound to
      ``execution_ref``. Absent ⇒ fails; bound to another execution ⇒ fails with
      ``resolve.REASON_CONSENT_MISMATCH``; stale/expired ⇒ fails with
      ``resolve.REASON_CONSENT_STALE``.
    - ``current_operator``  the authenticated principal; it can NEVER be
      overridden by a hint (``resolve.effective_operator_identity`` semantics).
      The consent snapshot operator AND the authorization principal must equal
      it; a conflict fails with ``resolve.REASON_OPERATOR_IDENTITY_FORGERY``.
    - ``in_scope``         the existing current-scope boundary result (for the
      resolved operation scope, e.g. the scope ledger); False by default.
    - ``current_policy_version``  the operation's current policy version; the
      snapshot must have been issued under exactly it (policy drift fails).
    - ``revoked_snapshot_refs``  revoked authorization/consent/scope refs; a
      revoked ref fails regardless of freshness.
    - remaining inputs fold through the existing FX-005
      ``providers.eligibility_status`` mechanism.

    Fail-closed: absent server state is treated as NOT established, so an
    approved consent entry alone never passes. The verdict NEVER authorizes the
    engine to execute (this engine only classifies).
    """
    now = now_utc if now_utc is not None else resolve.utc_now()

    passed: list[str] = []
    failed: list[str] = []

    if consent_approved:
        passed.append(AUTHZ_CONSENT)
    else:
        failed.append(AUTHZ_CONSENT)

    snapshot_reason: Optional[str] = None
    if authorization is not None and authorization.is_current(now):
        passed.append(AUTHZ_SNAPSHOT_CURRENT)
    else:
        snapshot_reason = (
            resolve.REASON_EXPIRED_AUTHORIZATION
            if authorization is not None else None
        )
        failed.append(AUTHZ_SNAPSHOT_CURRENT)

    consent_reason: Optional[str] = None
    if consent_snapshot is not None:
        if consent_snapshot.execution_ref != (execution_ref or ""):
            consent_reason = resolve.REASON_CONSENT_MISMATCH
            failed.append(AUTHZ_CONSENT_CURRENT)
        elif _within(consent_snapshot.granted_at_utc,
                     consent_snapshot.valid_until_utc, now):
            passed.append(AUTHZ_CONSENT_CURRENT)
        else:
            consent_reason = resolve.REASON_CONSENT_STALE
            failed.append(AUTHZ_CONSENT_CURRENT)
    else:
        failed.append(AUTHZ_CONSENT_CURRENT)

    if authorization is not None and in_scope:
        passed.append(AUTHZ_SCOPE)
    else:
        failed.append(AUTHZ_SCOPE)

    principal_ok = (
        authorization is not None
        and consent_snapshot is not None
        and authorization.principal == consent_snapshot.operator
        and (current_operator is None or current_operator == consent_snapshot.operator)
    )
    if principal_ok:
        passed.append(AUTHZ_PRINCIPAL)
    else:
        if current_operator is not None and consent_snapshot is not None \
                and current_operator != consent_snapshot.operator:
            snapshot_reason = resolve.REASON_OPERATOR_IDENTITY_FORGERY
        failed.append(AUTHZ_PRINCIPAL)

    policy_ok = (
        authorization is not None
        and current_policy_version is not None
        and authorization.policy_version == current_policy_version
    )
    if policy_ok:
        passed.append(AUTHZ_POLICY)
    else:
        failed.append(AUTHZ_POLICY)

    if _not_revoked(authorization, consent_snapshot, revoked_snapshot_refs):
        passed.append(AUTHZ_REVOCATION)
    else:
        failed.append(AUTHZ_REVOCATION)

    if target_credential_ok:
        passed.append(AUTHZ_CREDENTIAL)
    else:
        failed.append(AUTHZ_CREDENTIAL)

    if budget_ok:
        passed.append(AUTHZ_BUDGET)
    else:
        failed.append(AUTHZ_BUDGET)

    if operation_compatible:
        passed.append(AUTHZ_OPERATION_COMPAT)
    else:
        failed.append(AUTHZ_OPERATION_COMPAT)

    if readiness in _READY_READINESS:
        passed.append(AUTHZ_READINESS)
    else:
        failed.append(AUTHZ_READINESS)

    eligibility = providers.eligibility_status(
        readiness=readiness,
        scope_ok=AUTHZ_SCOPE in passed,
        authorized=AUTHZ_PRINCIPAL in passed and AUTHZ_POLICY in passed,
        target_credential_ok=target_credential_ok,
        policy_ok=policy_ok,
        budget_ok=budget_ok,
        operation_compatible=operation_compatible,
    )

    return EffectiveExecutionAuthorization(
        required_checks=_AUTHORIZATION_CHECKS,
        passed_checks=tuple(p for p in _AUTHORIZATION_CHECKS if p in passed),
        failed_checks=tuple(p for p in _AUTHORIZATION_CHECKS if p in failed),
        eligibility=eligibility,
        snapshot_failure_reason=snapshot_reason,
        consent_snapshot_failure_reason=consent_reason,
    )


def _not_revoked(authorization, consent_snapshot, revoked_snapshot_refs) -> bool:
    """Reuse the existing revocation/deny state: any revoked snapshot/scope ref
    refuses effective authorization regardless of expiry."""
    revoked = set(revoked_snapshot_refs or ())
    if authorization is not None:
        if authorization.snapshot_ref in revoked:
            return False
        if authorization.scope_ref in revoked:
            return False
    if consent_snapshot is not None and consent_snapshot.consent_ref in revoked:
        return False
    return True


# A single discipline decision outcome for one investigation record.
@dataclass(frozen=True)
class DisciplineDecision:
    """Durable conclusion about one hypothesis or planned test (never executes)."""

    subject_record_id: str
    record_type: str               # HYPOTHESIS | TEST boundary adjudication
    classified_authority: str      # hypothesis | derived (hypotheses only)
    needs_evidence: bool
    promotion_attempt: bool
    refusal_reason: Optional[str]
    execution_authorized: bool     # tests only; always False for hypotheses
    consent_source: str
    would_execute_here: bool       # always False
    note: str
    effective_execution_authorized: bool = False  # P6-02: consent is ONE prerequisite
    authorization_failures: tuple[str, ...] = ()


@dataclass(frozen=True)
class InvestigationEngineOutcome:
    """App-path outcome for OP-EXV-INVESTIGATE (conduit convention)."""

    terminal_state: str
    completion_extent: str
    provider_started: bool
    provider_interacted_with_target: bool
    record_count: int
    record_refs: tuple[str, ...]
    hypotheses_investigated: int
    kept_hypothesis: int
    promoted_to_derived: int
    promotions_refused: int
    tests_adjudicated: int
    execution_authorized_steps: int
    effective_execution_authorized_steps: int    # P6-02: consent is not enough
    execution_would_happen_here: int    # always 0
    plan_notice_only_steps: int
    carried_forward_executor: str
    clean: bool
    status_message: Optional[str] = None


# ---------------------------------------------------------------------------
# 1. Hypothesis discipline (classification only)
# ---------------------------------------------------------------------------

def adjudicate_hypothesis(records, hypothesis) -> DisciplineDecision:
    """Adjudicate one investigation hypothesis at the authority boundary."""
    d = _investigation.hypothesis_authority(records, hypothesis)
    return DisciplineDecision(
        subject_record_id=d["record_id"],
        record_type=DISCIPLINE_RECORD_TYPE_HYPOTHESIS,
        classified_authority=d["classified_authority"],
        needs_evidence=d["needs_evidence"],
        promotion_attempt=d["promotion_attempt"],
        refusal_reason=d["refusal_reason"],
        execution_authorized=False,
        consent_source="none",
        would_execute_here=False,
        note=(
            d["refusal_reason"] or _investigation.HYPOTHESIS_NEEDS_EVIDENCE_NOTE
        ),
    )


def adjudicate_test(records, test, *, plan_steps=(), matched_step_id=None,
                    authorization=None, consent_snapshot=None,
                    execution_ref=None, current_operator=None,
                    in_scope=False, current_policy_version=None,
                    revoked_snapshot_refs=(),
                    target_credential_ok=True, budget_ok=True,
                    operation_compatible=True,
                    readiness=providers.READINESS_READY,
                    now_utc=None) -> DisciplineDecision:
    """Adjudicate one planned test / CR4 step at the execution boundary.

    ``execution_authorized`` (consent-only view, P6-01) records whether the
    existing validated step-scoped consent mechanism approved the step.
    ``effective_execution_authorized`` (P6-02) additionally requires the
    FULL existing authorization chain — current FX-015 snapshot, fresh/bound
    FX-016 consent snapshot, current scope, principal match, operation policy
    current, no revocation, FX-005 eligibility fold. Approved consent alone is
    one prerequisite, never effective authorization.
    """
    d = _investigation.test_execution_boundary(
        test, records=records, plan_steps=plan_steps,
        matched_step_id=matched_step_id,
    )
    effective = effective_execution_authorization(
        consent_approved=d["execution_authorized"],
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
    if effective.execution_authorized:
        note = (
            "consent approved and every effective-authorization prerequisite "
            "passes (FX-015/FX-016, scope, principal, policy, revocation, "
            f"eligibility={effective.eligibility}); this engine still never executes"
        )
    elif d["execution_authorized"]:
        note = (
            "approved step consent is ONE prerequisite only: effective execution "
            f"authorization pending ({'; '.join(effective.status_notes) or 'n/a'})"
        )
    else:
        note = d["refusal_reason"] or _investigation.CONSENT_INVARIANT_NOTE
    return DisciplineDecision(
        subject_record_id=d["test_id"],
        record_type=DISCIPLINE_RECORD_TYPE_TEST,
        classified_authority="hypothesis",
        needs_evidence=d["requires_step_consent"],
        promotion_attempt=False,
        refusal_reason=d["refusal_reason"],
        execution_authorized=d["execution_authorized"],
        consent_source=d["consent_source"],
        effective_execution_authorized=effective.execution_authorized,
        authorization_failures=effective.failed_checks,
        would_execute_here=d["would_execute_here"],
        note=note,
    )


# ---------------------------------------------------------------------------
# 2. Discipline DECISION records (established derived-artifact representation)
# ---------------------------------------------------------------------------


def _subject_evidence_refs(subject: Mapping[str, Any]) -> tuple[str, ...]:
    """Evidence refs of the adjudicated subject; witness fallback to the subject
    id when the subject carries none (decision is ABOUT that subject)."""
    refs = tuple(subject.get("evidence_refs") or ())
    if refs:
        return refs
    return (subject.get("record_id") or subject.get("hypothesis_id")
            or subject.get("test_id") or "")


def build_discipline_record(
    *,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    provider_id: str,
    adapter_id: str,
    provider_version: str,
    adapter_version: str,
    normalizer_schema_version: str,
    subject: Mapping[str, Any],
    decision: DisciplineDecision,
) -> ObservationRecord:
    """Build a durable EXV-INVESTIGATION-DISCIPLINE-1.0 decision record.

    Reuses the established derived-artifact representation: TARGET_OBSERVATION
    + KIND_POSITIVE + derivation_rule_id + input_refs (like EXV-TRUTH-CLAIM /
    EXV-NEGATIVE-MEANING-1.0). The subject (an intel investigation record) is
    never mutated; the decision names its rule, its input, and carries the
    subject's evidence when present (or the subject id as resolvable witness).
    Deterministic id makes replay a store no-op.
    """
    subject_id = decision.subject_record_id
    observation_id = derive_observation_id(
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_class="TARGET_OBSERVATION",
        record_kind=KIND_POSITIVE,
        producer_id=provider_id,
        producer_version=provider_version,
        local_record_key=(
            f"investigation-discipline:{subject_id}:"
            f"{decision.classified_authority}:{decision.execution_authorized}"
        ),
    )
    evidence = _subject_evidence_refs(subject)
    payload: dict[str, Any] = {
        "record_type": decision.record_type,
        "subject_record_id": subject_id,
        "classified_authority": decision.classified_authority,
        "needs_evidence": decision.needs_evidence,
        "promotion_attempt": decision.promotion_attempt,
        "refusal_reason": decision.refusal_reason,
        "execution_authorized": decision.execution_authorized,
        "consent_source": decision.consent_source,
        "effective_execution_authorized": decision.effective_execution_authorized,
        "authorization_failures": list(decision.authorization_failures),
        "would_execute_here": decision.would_execute_here,
        "note": decision.note,
    }
    return ObservationRecord(
        observation_id=observation_id,
        record_class="TARGET_OBSERVATION",
        record_kind=KIND_POSITIVE,
        observed_at_utc=datetime.now(timezone.utc),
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
        target_refs=tuple(subject.get("target_refs") or ()),
        evidence_refs=evidence,
        truth_authority_ceiling="derived",
        derivation_rule_id=INVESTIGATION_DISCIPLINE_DERIVATION_RULE_ID,
        input_refs=(subject_id,),
        semantic_payload=payload,
    )


# ---------------------------------------------------------------------------
# 3. Planning & classification runner (app path; persists decisions only)
# ---------------------------------------------------------------------------


def run_investigation_engine(
    investigation_records: Sequence[Mapping[str, Any]],
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    record_store,
    *,
    plan_steps: Sequence[Mapping[str, Any]] = (),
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
    adapter_id: str = "ADP-EXV-INVESTIGATION",
    provider_version: str = PROVIDER_VERSION,
    adapter_version: str = "1.0.0",
    normalizer_schema_version: str = "1.0.0",
) -> InvestigationEngineOutcome:
    """Classify the session's investigation records and persist ONLY new
    derived discipline decisions (idempotent replay). Never executes anything:
    no provider is launched, no target request is made.

    P6-02: ``execution_authorized`` records the validated step-consent view;
    ``effective_execution_authorized`` additionally requires the FULL existing
    authorization chain (FX-015/FX-016 snapshots, current scope, principal,
    operation policy, revocation, FX-005 eligibility). Approved consent alone
    stays effective=False. A fully effective-authorized step still never
    executes here (``would_execute_here`` always False)."""
    decisions: list[DisciplineDecision] = []
    hypotheses = 0
    kept = 0
    promoted = 0
    refused = 0
    tests = 0
    authorized_steps = 0
    effective_authorized_steps = 0
    plan_notice_only = 0

    for record in investigation_records:
        if not isinstance(record, dict):
            continue
        rtype = record.get("record_type")
        if rtype == "hypothesis":
            hypotheses += 1
            decision = adjudicate_hypothesis(investigation_records, record)
            decisions.append(decision)
            if decision.classified_authority == "hypothesis":
                kept += 1
            else:
                promoted += 1
            if decision.promotion_attempt and decision.refusal_reason:
                refused += 1
        elif rtype == "test":
            tests += 1
            decision = adjudicate_test(
                investigation_records, record, plan_steps=plan_steps,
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
            )
            decisions.append(decision)
            if decision.execution_authorized:
                authorized_steps += 1
            else:
                plan_notice_only += 1
            if decision.effective_execution_authorized:
                effective_authorized_steps += 1
            if decision.refusal_reason:
                refused += 1

    record_refs: list[str] = []
    written = 0
    by_id = {r.get("record_id"): r for r in investigation_records if isinstance(r, dict)}
    for decision in decisions:
        subject = by_id.get(decision.subject_record_id) or {}
        record = build_discipline_record(
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            provider_id=provider_id,
            adapter_id=adapter_id,
            provider_version=provider_version,
            adapter_version=adapter_version,
            normalizer_schema_version=normalizer_schema_version,
            subject=subject,
            decision=decision,
        )
        status = record_store.put(record)
        record_refs.append(record.observation_id)
        if status == "WRITTEN":
            written += 1

    status_parts = [
        f"{hypotheses} hypotheses ({kept} held, {promoted} grounded, {refused} refused)",
        f"{tests} tests ({authorized_steps} consent-authorized, "
        f"{effective_authorized_steps} effective-authorized)",
        f"{written} discipline decisions written",
        f"executor {LIVE_INTEGRATION_STATUS_PENDING}",
    ]
    return InvestigationEngineOutcome(
        terminal_state="COMPLETED",
        completion_extent=EXTENT_FULL if hypotheses or tests else EXTENT_NONE,
        provider_started=bool(hypotheses or tests),
        provider_interacted_with_target=False,
        record_count=written,
        record_refs=tuple(record_refs),
        hypotheses_investigated=hypotheses,
        kept_hypothesis=kept,
        promoted_to_derived=promoted,
        promotions_refused=refused,
        tests_adjudicated=tests,
        execution_authorized_steps=authorized_steps,
        effective_execution_authorized_steps=effective_authorized_steps,
        execution_would_happen_here=0,
        plan_notice_only_steps=plan_notice_only,
        carried_forward_executor=LIVE_INTEGRATION_STATUS_PENDING,
        clean=True,
        status_message=", ".join(status_parts),
    )


# ---------------------------------------------------------------------------
# 4. Certification subject (doc 07 §5) — subject only; certifies nothing
# ---------------------------------------------------------------------------


def investigation_certification_subject() -> dict[str, Any]:
    """Certification subject for OP-EXV-INVESTIGATE (doc 07 §5)."""
    return {
        "capability_id": CAPABILITY_ID,
        "provider_id": PROVIDER_ID,
        "adapter_id": "ADP-EXV-INVESTIGATION",
        "provider_version": PROVIDER_VERSION,
        "adapter_version": "1.0.0",
        "normalizer_schema_version": "1.0.0",
        "operations": [OPERATION_ID],
        "authority_envelope": "hypothesis",
        "conditions": [
            "Hypotheses stay hypothesis until a completed positive test with resolving evidence supports them (CR3 §2, TRUTH-3/4, XDOM-011)",
            "A planned test has execution authority ONLY from the validated step-scoped consent mechanism (planning_contract_v1 §2/§2.3); plan records, plan-level notices, and caller booleans never establish it",
            "Approved step consent is ONE prerequisite, never effective authorization: effective_execution_authorized additionally requires the existing FX-015/FX-016 snapshot freshness/binding, current scope, principal match, operation policy currency, no revocation, and the FX-005 eligibility fold (no parallel grant mechanism)",
            "This engine classifies and persists discipline decisions only; it never launches a provider or makes a target request (would_execute_here always False, even for a fully effective-authorized step)",
            "Sources immutable; only new derived decision records persist under EXV-INVESTIGATION-DISCIPLINE-1.0 (idempotent replay)",
            "Live-confirmation execution stays PENDING_WAVE3_EXECUTOR; this phase re-enables no deferred capability",
        ],
        "exclusions": [
            "Never certifies individual hypotheses or tests — only capability/operation + envelope",
            "Never executes, never completes tests (runtime complete_test is the only completion path), never runs a confirmation executor",
            "Never establishes, renews, or revokes authorization — it only adjudicates against the existing snapshots/eligibility state",
        ],
    }