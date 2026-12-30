"""CAP-EXV-PROOF — Execution-proof ledger adjudication, fabric truth plane (Phase 07).

Phase 07 EVOLVES the existing OR-2B1 execution-proof ledger
(``aegis/intel/proof.py``) INTO the capability fabric instead of building a
competing engine. The intel layer stays the CAPTURE authority: its capture
builders run only at actual-execution boundaries (hermetic adapters; templates/
recommendations/reproductions are ``executed=False``; ``ai-proposed`` can never
claim runtime execution) and its records stay the durable proof state. This
engine adds the FABRIC truth plane: read-time adjudication of the session's
proof ledger records (executed-truth, provenance closure, effective visibility)
and durable derived EXV-PROOF-LEDGER-1.0 decision records.

Canonical rules carried (proof_contract_v1 / brief §5, §7-§8, §14-§19):
- A plan record or an approved consent NEVER becomes proof of execution: proof
  truth derives ONLY from an actually-executed intel capture
  (``executed=True`` + ``execution_class='executed'`` + ``source`` in the
  deterministic/engine-derived set). Approved step consent, a plan-level
  notice, a caller boolean, or an authorization snapshot never mark anything as
  executed. ``plan_or_consent_cannot_become_proof`` is recorded per decision.
- executed-truth consistency (aegis/intel/proof.py ``_execution_gate``): a
  claim that something ran must be an actually-executed capture; the AI can
  never claim runtime execution. The fabric plane classifies (never re-authors)
  and REJECTS records that would claim execution without that truth.
- PROVENANCE CLOSURE (brief §14-§17): a client-visible executed proof must
  resolve proof -> TestRecord -> ResultRecord -> evidence in the SAME session,
  or honestly discharge via a ``tested_not_observed`` ResultRecord. This engine
  reuses ``aegis.intel.proof``'s own grounding + visibility rules — no separate
  graph and no borrowed records. Projection stays bound to the originating
  session and keeps the existing evidence-visibility checks.
- ``proof_does_not_imply_exploit_success``: a proof entry records what ran; it
  NEVER by itself implies exploit success or a confirmed vulnerability.
- Sources immutable: only NEW derived EXV-PROOF-LEDGER-1.0 decision records
  persist (idempotent replay, established TARGET_OBSERVATION + KIND_POSITIVE +
  ``derivation_rule_id`` representation, read-time distinguishable).
- This engine classifies and persists adjudication records only; it never
  launches a provider and never makes a target request (``would_execute_here``
  is always False).

Carried-forward (explicit, never re-enabled here):
- live-confirmation EXECUTOR stays PENDING_WAVE3_EXECUTOR (proof of live
  confirmation is a later execution capability; fixtures only).
- Certification stays the document-07 subject pipeline (subject only; this
  operation certifies nothing).
- katana/parameter-discovery and A3-certificate/confirm surfaces remain
  recon-observation boundaries (WAVE-3/WAVE-7).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping, Optional, Sequence

from aegis.fabric.records import (
    KIND_POSITIVE,
    MODE_AUTHORITATIVE_FABRIC,
    PROOF_ADJUDICATION_DERIVATION_RULE_ID,
    ObservationRecord,
    RECORD_COMMITMENT_DURABLE,
    derive_observation_id,
)
from aegis.fabric.types import EXTENT_FULL, EXTENT_NONE
from aegis.intel import proof as _proof

# Capability/operation identity (conduit registration convention).
OPERATION_ID = "OP-EXV-PROOF"
CAPABILITY_ID = "CAP-EXV-PROOF"
PROVIDER_ID = "PROV-EXV-PROOF"
PROVIDER_VERSION = "1.0.0"

# Adjudication payload marker.
ADJUDICATION_RECORD_TYPE = "EXECUTION_PROOF_LEDGER_ADJUDICATION"

# Provenance-projection classification labels.
CLOSURE_GROUNDED = "GROUNDED"              # executed proof -> test -> result -> evidence
CLOSURE_NEGATIVE_DISCHARGE = "NEGATIVE_DISCHARGE"  # tested_not_observed honest absence
CLOSURE_UNGROUNDED = "UNGROUNDED"          # executed but no resolving discharge
CLOSURE_NOT_APPLICABLE = "NOT_APPLICABLE"  # not an executed capture (template etc.)

# Carried-forward executor integration (see module docstring): never executed here.
LIVE_INTEGRATION_STATUS_PENDING = "PENDING_WAVE3_EXECUTOR"

_PROOF_SOURCES_THAT_EXECUTE = frozenset({"deterministic", "engine-derived"})


@dataclass(frozen=True)
class ProofLedgerDecision:
    """Durable conclusion about ONE executed-proof ledger record (never executes)."""

    subject_proof_id: str
    proof_type: str
    executed: bool                       # the capture's own executed flag
    execution_class: str
    source: str
    executed_truth: bool                 # adjudicated: actually-executed capture
    provenance_closure: str
    effective_visibility: str
    client_viewable: bool
    plan_or_consent_cannot_become_proof: bool  # always True (consent is not execution)
    proof_does_not_imply_exploit_success: bool  # always True
    would_execute_here: bool             # always False
    note: str


@dataclass(frozen=True)
class ProofEngineOutcome:
    """App-path outcome for OP-EXV-PROOF (conduit convention)."""

    terminal_state: str
    completion_extent: str
    provider_started: bool
    provider_interacted_with_target: bool
    record_count: int
    record_refs: tuple[str, ...]
    proof_records_in_ledger: int
    executed_truth_records: int
    non_executed_records: int
    grounded_projection: int
    negative_discharge_projection: int
    ungrounded_projection: int
    consent_approved_but_unexecuted: int    # approved consent that is NOT proof
    plan_or_consent_cannot_become_proof: int  # always == consent_approved_but_unexecuted
    execution_would_happen_here: int        # always 0
    carried_forward_executor: str
    clean: bool
    status_message: Optional[str] = None


def _execution_truth(record: Mapping[str, Any]) -> bool:
    """Adjudicated executed-truth for one proof record (intel gate semantics).

    Reuses the OR-2B1 executed-truth rule ``aegis.intel.proof._execution_gate``:
    a record claims execution ONLY as an actually-executed capture
    (``executed=True`` + ``execution_class='executed'``) from a source that can
    attest runtime execution (deterministic/engine-derived; ``ai-proposed`` can
    never claim execution). A template/recommended/reproduction record and any
    ``ai-proposed`` record are NOT executed truth, whatever the caller wants.
    """
    executed = bool(record.get("executed", False))
    cls = record.get("execution_class")
    if cls is None:
        cls = "executed" if executed else "template"
    if cls != "executed":
        return False
    if not executed:
        return False
    if record.get("source") not in _PROOF_SOURCES_THAT_EXECUTE:
        return False
    return True


def adjudicate_proof_record(
    session,
    record: Mapping[str, Any],
) -> ProofLedgerDecision:
    """Classify ONE proof-ledger record at the fabric truth plane.

    Reuses the intel proof ledger's OWN projection rules bound to the originating
    session: ``effective_visibility`` (DISCLOSURE_RESTRICTED demotes to INTERNAL
    without positive closure) and ``client_view`` (CLIENT_SAFE/CLIENT_REDACTED
    with positive closure only). The session object passed here must be the
    originating session (same sid + its proof/investigation/evidence data) so
    resolution can never borrow records from elsewhere.
    """
    executed_truth = _execution_truth(record)
    if executed_truth:
        if _proof._result_discharges_negative(session, record):
            closure = CLOSURE_NEGATIVE_DISCHARGE
        elif _proof._proof_grounding_ok(session, record):
            closure = CLOSURE_GROUNDED
        else:
            closure = CLOSURE_UNGROUNDED
    else:
        closure = CLOSURE_NOT_APPLICABLE

    effective = _proof.effective_visibility(session, record)
    client_viewable = _proof.client_view(session, record) is not None
    note = (
        "executed truth required for client-visible projection"
        if executed_truth and closure == CLOSURE_UNGROUNDED
        else (
            "honest tested_not_observed discharge grounds this executed proof"
            if closure == CLOSURE_NEGATIVE_DISCHARGE
            else (
                "executed proof closed to test -> result -> evidence in-session"
                if closure == CLOSURE_GROUNDED
                else (
                    "non-executed capture (template/recommended/reproduction or "
                    "ai-proposed) is never execution truth"
                )
            )
        )
    )
    return ProofLedgerDecision(
        subject_proof_id=record.get("proof_id") or record.get("record_id") or "",
        proof_type=record.get("proof_type") or record.get("record_type") or "",
        executed=bool(record.get("executed", False)),
        execution_class=record.get("execution_class") or "template",
        source=record.get("source") or "deterministic",
        executed_truth=executed_truth,
        provenance_closure=closure,
        effective_visibility=effective,
        client_viewable=client_viewable,
        plan_or_consent_cannot_become_proof=True,
        proof_does_not_imply_exploit_success=True,
        would_execute_here=False,
        note=note,
    )


def build_proof_adjudication_record(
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
    decision: ProofLedgerDecision,
) -> ObservationRecord:
    """Build a durable EXV-PROOF-LEDGER-1.0 adjudication record.

    Reuses the established derived-artifact representation: TARGET_OBSERVATION
    + KIND_POSITIVE + derivation_rule_id + input_refs (like EXV-TRUTH-CLAIM /
    EXV-INVESTIGATION-DISCIPLINE-1.0). The subject proof record is never
    mutated; the decision names its rule, its input, and preserves the subject's
    evidence refs. Deterministic id makes replay a store no-op.
    """
    subject_id = decision.subject_proof_id
    observation_id = derive_observation_id(
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_class="TARGET_OBSERVATION",
        record_kind=KIND_POSITIVE,
        producer_id=provider_id,
        producer_version=provider_version,
        local_record_key=(
            f"proof-ledger:{subject_id}:{decision.executed_truth}:"
            f"{decision.provenance_closure}"
        ),
    )
    evidence = tuple(subject.get("evidence_refs") or ())
    payload: dict[str, Any] = {
        "record_type": ADJUDICATION_RECORD_TYPE,
        "subject_proof_id": subject_id,
        "proof_type": decision.proof_type,
        "executed": decision.executed,
        "execution_class": decision.execution_class,
        "source": decision.source,
        "executed_truth": decision.executed_truth,
        "provenance_closure": decision.provenance_closure,
        "effective_visibility": decision.effective_visibility,
        "client_viewable": decision.client_viewable,
        "plan_or_consent_cannot_become_proof": (
            decision.plan_or_consent_cannot_become_proof
        ),
        "proof_does_not_imply_exploit_success": (
            decision.proof_does_not_imply_exploit_success
        ),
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
        evidence_refs=evidence or (subject_id,),
        truth_authority_ceiling="derived",
        derivation_rule_id=PROOF_ADJUDICATION_DERIVATION_RULE_ID,
        input_refs=(subject_id,),
        semantic_payload=payload,
    )


def run_proof_engine(
    session,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    record_store,
    *,
    approved_plan_steps: Sequence[Mapping[str, Any]] = (),
    provider_id: str = PROVIDER_ID,
    adapter_id: str = "ADP-EXV-PROOF",
    provider_version: str = PROVIDER_VERSION,
    adapter_version: str = "1.0.0",
    normalizer_schema_version: str = "1.0.0",
) -> ProofEngineOutcome:
    """Adjudicate the session's OR-2B1 proof ledger and persist ONLY new derived
    EXV-PROOF-LEDGER-1.0 decision records (idempotent replay). Never executes
    anything: no provider is launched, no target request is made.

    ``approved_plan_steps`` carries the existing validated step-scoped consent
    entries (only steps whose consent decision is ``approved`` are counted —
    the engine filters defensively, never trusting the caller's label). They
    NEVER become proof of execution: the adjudication counts them as
    ``consent_approved_but_unexecuted`` and records
    ``plan_or_consent_cannot_become_proof`` — approved consent is one input, it
    can never mark anything as executed. A ``None`` session (no proof context)
    fails closed with an EMPTY ledger and no fabricated projections.
    """
    approved = tuple(
        step for step in approved_plan_steps
        if isinstance(step, Mapping)
        and ((step.get("consent") or {}).get("decision")) == "approved"
    )
    if session is None:
        consent_but_unexecuted = len(approved)
        status_parts = [
            "0 proof records (no session proof context; fails closed)",
            f"approved consent NEVER becomes proof "
            f"({consent_but_unexecuted} consented steps counted, not executed)",
            f"executor {LIVE_INTEGRATION_STATUS_PENDING}",
        ]
        return ProofEngineOutcome(
            terminal_state="COMPLETED",
            completion_extent=EXTENT_NONE,
            provider_started=False,
            provider_interacted_with_target=False,
            record_count=0,
            record_refs=(),
            proof_records_in_ledger=0,
            executed_truth_records=0,
            non_executed_records=0,
            grounded_projection=0,
            negative_discharge_projection=0,
            ungrounded_projection=0,
            consent_approved_but_unexecuted=consent_but_unexecuted,
            plan_or_consent_cannot_become_proof=consent_but_unexecuted,
            execution_would_happen_here=0,
            carried_forward_executor=LIVE_INTEGRATION_STATUS_PENDING,
            clean=True,
            status_message=", ".join(status_parts),
        )
    proof_records = [
        r for r in _proof.list_by_session(session) if isinstance(r, dict)
    ]
    decisions: list[tuple[Mapping[str, Any], ProofLedgerDecision]] = []
    executed_truth = 0
    grounded = 0
    negative_discharge = 0
    ungrounded = 0

    for record in proof_records:
        decision = adjudicate_proof_record(session, record)
        decisions.append((record, decision))
        if decision.executed_truth:
            executed_truth += 1
        if decision.provenance_closure == CLOSURE_GROUNDED:
            grounded += 1
        elif decision.provenance_closure == CLOSURE_NEGATIVE_DISCHARGE:
            negative_discharge += 1
        elif decision.provenance_closure == CLOSURE_UNGROUNDED:
            ungrounded += 1

    non_executed = len(proof_records) - executed_truth
    consent_but_unexecuted = len(approved)

    record_refs: list[str] = []
    written = 0
    for record, decision in decisions:
        built = build_proof_adjudication_record(
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            provider_id=provider_id,
            adapter_id=adapter_id,
            provider_version=provider_version,
            adapter_version=adapter_version,
            normalizer_schema_version=normalizer_schema_version,
            subject=record,
            decision=decision,
        )
        status = record_store.put(built)
        record_refs.append(built.observation_id)
        if status == "WRITTEN":
            written += 1

    status_parts = [
        f"{len(proof_records)} proof records "
        f"({executed_truth} executed-truth, {non_executed} non-executed)",
        f"{grounded} grounded, {negative_discharge} negative-discharge, "
        f"{ungrounded} ungrounded projections",
        f"approved consent NEVER becomes proof "
        f"({consent_but_unexecuted} consented steps counted, not executed)",
        f"{written} adjudication records written",
        f"executor {LIVE_INTEGRATION_STATUS_PENDING}",
    ]
    return ProofEngineOutcome(
        terminal_state="COMPLETED",
        completion_extent=EXTENT_FULL if proof_records else EXTENT_NONE,
        provider_started=bool(proof_records),
        provider_interacted_with_target=False,
        record_count=written,
        record_refs=tuple(record_refs),
        proof_records_in_ledger=len(proof_records),
        executed_truth_records=executed_truth,
        non_executed_records=non_executed,
        grounded_projection=grounded,
        negative_discharge_projection=negative_discharge,
        ungrounded_projection=ungrounded,
        consent_approved_but_unexecuted=consent_but_unexecuted,
        plan_or_consent_cannot_become_proof=consent_but_unexecuted,
        execution_would_happen_here=0,
        carried_forward_executor=LIVE_INTEGRATION_STATUS_PENDING,
        clean=True,
        status_message=", ".join(status_parts),
    )


def proof_certification_subject() -> dict[str, Any]:
    """Certification subject for OP-EXV-PROOF (doc 07 §5)."""
    return {
        "capability_id": CAPABILITY_ID,
        "provider_id": PROVIDER_ID,
        "adapter_id": "ADP-EXV-PROOF",
        "provider_version": PROVIDER_VERSION,
        "adapter_version": "1.0.0",
        "normalizer_schema_version": "1.0.0",
        "operations": [OPERATION_ID],
        "authority_envelope": "executed-capture",
        "conditions": [
            "Proof of execution derives ONLY from an actually-executed intel capture (executed=True + execution_class='executed' + deterministic/engine-derived source); approved consent, plan records, plan notices, and caller booleans NEVER become proof of execution",
            "executed-truth is consistent with aegis/intel/proof.py _execution_gate: ai-proposed can never claim runtime execution, and a template/recommended/reproduction record never claims execution",
            "Provenance closure reuses the OR-2B1 grounding + visibility rules bound to the originating session (proof -> TestRecord -> ResultRecord -> evidence, or an honest tested_not_observed discharge); no borrowed records",
            "A proof entry records what ran; it never by itself implies exploit success or a confirmed vulnerability",
            "This engine classifies and persists EXV-PROOF-LEDGER-1.0 adjudication records only; it never launches a provider or makes a target request (would_execute_here always False)",
            "Sources immutable; only new derived decision records persist (idempotent replay)",
            "Live-confirmation execution stays PENDING_WAVE3_EXECUTOR; this phase re-enables no deferred capability",
        ],
        "exclusions": [
            "Never certifies individual proof records — only capability/operation + envelope",
            "Never executes, never captures, never confirms a live exploit, never runs a confirmation executor",
            "Never establishes, renews, or revokes execution consent — it only classifies against the captured ledger",
        ],
    }