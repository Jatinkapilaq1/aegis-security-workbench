"""CAP-TRUTH-STATE — Truth ledger slice (Phase 05, slice 3).

Implements the dependency-ready Phase-05 truth-ledger semantics ON TOP of the
authority-envelope engine (``truth_state``), every one grounded in a canonical
rule — no invented mappings:

- ``TRUTH-6`` — absence is recorded as honest ``tested_not_observed`` (bounded
  negative under its tested-condition limit) or ``untested``; NEVER as safety.
- ``REQ-CAP-044`` / ``normalized_observation_v1`` §6 — a bounded-negative
  DECISION record persists with the source's evidence refs and the tested-
  condition limits that bound it (``EXV-NEGATIVE-MEANING-1.0``), read-time
  distinguishable from findings (never rendered, ranked, or re-correlated).
- ``TRUTH-9`` — an in-scope response may OBSERVE an out-of-scope reference; the
  observation keeps its authority, the dependency's security state is
  ``NOT TESTED``, and an out-of-scope label NEVER grants execution authority.
- ``TRUTH-3`` / ``TRUTH-4`` / ``XDOM-011`` — CTI/ATT&CK and AI hypotheses live
  in a SEPARATE namespace and are never auto-promoted to findings.
- ``TRUTH-7`` — compliance is a VIEW over truth; AEGIS never manufactures a
  compliance finding; a control with no verified observation is an explicit
  ``EVIDENCE_GAP`` (``NOT_TESTED``), never "compliant by silence".
- ``TRUTH-5`` / ``TRUTH-11`` — controlled-confirmation EVIDENCE is classified by
  this engine (a successful controlled exploit attempt is ``observed``; a human
  assertion never auto-observes). The engine never executes a confirm — the A3
  executor is a later execution capability (WAVE-3 / atlas ``confirm_render``,
  ``confirm_injection``); fixtures are explicitly labeled and live integration
  is recorded as ``PENDING_WAVE3_EXECUTOR``.

Source records are NEVER mutated. Only NEW derived decision records persist
(idempotent replay through the shared record store). Views (compliance,
hypothesis ledger) are computed and never persisted.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping, Optional, Sequence

from aegis.fabric.execution import FinishedEventDoor
from aegis.fabric.records import (
    CLASS_TARGET_OBSERVATION,
    KIND_CANCELLED,
    KIND_COULD_NOT_TEST,
    KIND_DENIED,
    KIND_NEGATIVE,
    KIND_NOT_APPLICABLE,
    KIND_PROVIDER_UNAVAILABLE,
    KIND_UNTESTED,
    KIND_UNSUPPORTED,
    MODE_AUTHORITATIVE_FABRIC,
    NEGATIVE_MEANING_DERIVATION_RULE_ID,
ObservationRecord,
    RECORD_COMMITMENT_DURABLE,
    RecordStore,
    RELEVANCE_HYPOTHESIS_PAYLOAD_KEY,
    TRUTH_ELIGIBLE_MODES,
    derive_observation_id,
)
from aegis.fabric.registry import (
    ActionProfile,
    CapabilityContract,
    Operation,
)
from aegis.fabric.truth_state import PROVIDER_KIND_HUMAN_REVIEW, validate_negative_meaning
from aegis.fabric.types import EXTENT_FULL, EXTENT_NONE

# Capability/operation identity (conduit registration convention).
OPERATION_ID = "OP-TRUTH-LEDGER"
CAPABILITY_ID = "CAP-TRUTH-STATE"
CAPABILITY_NAME = "Truth State & Compliance View"
PROVIDER_ID = "PROV-EXV-TRUTHLEDGER"
PROVIDER_VERSION = "1.0.0"
DOMAIN = "GEN"

# P17-06 identity registration: the nine SQ-COM records name CAP-COM-VIEW (doc 12
# §12.10). The registry supports giving that identity to the EXISTING truth-ledger
# implementation by declaring a second capability whose own operation dispatches to
# the same engine - reuse, not a second engine, and no edit to frozen sources.
COMPLIANCE_VIEW_CAPABILITY_ID = "CAP-COM-VIEW"
COMPLIANCE_VIEW_CAPABILITY_NAME = "Compliance view"
COMPLIANCE_VIEW_OPERATION_ID = "OP-COM-VIEW"
COMPLIANCE_VIEW_ANSWERS_SQ = (
    "SQ-COM-001", "SQ-COM-002", "SQ-COM-003", "SQ-COM-004", "SQ-COM-005",
    "SQ-COM-006", "SQ-COM-007", "SQ-COM-009", "SQ-COM-010",
)

# ---------------------------------------------------------------------------
# 1. Absence semantics (TRUTH-6)
# ---------------------------------------------------------------------------

ABSENCE_TESTED_NOT_OBSERVED = "tested_not_observed"
ABSENCE_UNTESTED = "untested"

BOUNDED_NEGATIVE_RECORD_TYPE = "BOUNDED_NEGATIVE_DECISION"
NEVER_SAFETY_NOTE = (
    "Absence of proof is not proof of safety (TRUTH-6 / REQ-CAP-044)."
)


@dataclass(frozen=True)
class AbsenceDecision:
    """Honest absence state for one observation (TRUTH-6)."""

    record_id: str
    state: str            # tested_not_observed | untested
    tested_condition: Optional[str]   # the bounded negative_meaning that limits it
    never_safety: bool


def classify_absence(record: ObservationRecord) -> AbsenceDecision:
    """TRUTH-6 absence: tested-not-observed vs untested, never safety.

    A NEGATIVE record is ``tested_not_observed`` ONLY under a validated bounded
    ``negative_meaning`` (the tested-condition limit, REQ-CAP-044); an invalid
    or unbounded negative is ``untested`` (no evidential value). ``UNTESTED``
    records and everything never tested are ``untested``.
    """
    if record.record_kind == KIND_NEGATIVE:
        meaning = record.negative_meaning or record.semantic_payload.get(
            "negative_meaning"
        )
        if validate_negative_meaning(meaning):
            return AbsenceDecision(
                record.observation_id,
                ABSENCE_TESTED_NOT_OBSERVED,
                meaning,
                True,
            )
        return AbsenceDecision(
            record.observation_id, ABSENCE_UNTESTED, None, True
        )
    if record.record_kind == KIND_UNTESTED:
        return AbsenceDecision(
            record.observation_id, ABSENCE_UNTESTED, None, True
        )
    return AbsenceDecision(
        record.observation_id, ABSENCE_UNTESTED, None, True
    )


# ---------------------------------------------------------------------------
# 2. Bounded-negative DECISION records (persist, provenance, immutable)
# ---------------------------------------------------------------------------


def build_bounded_negative_record(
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
    subject_record_id: str,
    target_refs: Sequence[str],
    evidence_refs: Sequence[str],
    tested_condition: str,
    limits: Sequence[str] = (),
) -> ObservationRecord:
    """Build a durable EXV-NEGATIVE-MEANING-1.0 decision record.

    The source NEGATIVE record is never mutated; the decision names its rule,
    its input (``input_refs``), the source's evidence refs, and the tested-
    condition limits that bound it (REQ-CAP-044 / §6). Deterministic id makes
    replay a store no-op.
    """
    subject = subject_record_id
    observation_id = derive_observation_id(
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_class="TARGET_OBSERVATION",
        record_kind=KIND_NEGATIVE,
        producer_id=provider_id,
        producer_version=provider_version,
        local_record_key=f"neg-decision:{subject}:{tested_condition}",
    )
    payload: dict[str, Any] = {
        "record_type": BOUNDED_NEGATIVE_RECORD_TYPE,
        "subject_record_id": subject_record_id,
        "tested_condition": tested_condition,
        "limits": tuple(limits),
        "never_safety": True,
        "note": NEVER_SAFETY_NOTE,
    }
    return ObservationRecord(
        observation_id=observation_id,
        record_class="TARGET_OBSERVATION",
        record_kind=KIND_NEGATIVE,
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
        negative_meaning=tested_condition,
        truth_authority_ceiling="derived",
        derivation_rule_id=NEGATIVE_MEANING_DERIVATION_RULE_ID,
        input_refs=(subject_record_id,),
        semantic_payload=payload,
    )


# ---------------------------------------------------------------------------
# 3. Out-of-scope reach (TRUTH-9)
# ---------------------------------------------------------------------------

OUT_OF_SCOPE_PAYLOAD_KEY = "out_of_scope_reference"
SCOPE_LABEL_IN_SCOPE = "IN_SCOPE"
SCOPE_LABEL_OUT_OF_SCOPE_REFERENCE = "OUT_OF_SCOPE_REFERENCE"
SCOPE_LABEL_NOT_TESTED_OUT_OF_SCOPE = "NOT_TESTED_OUT_OF_SCOPE"


@dataclass(frozen=True)
class ScopeReachDecision:
    """TRUTH-9 scope decision for one observation."""

    record_id: str
    label: str                    # IN_SCOPE | OUT_OF_SCOPE_REFERENCE
    observation_authority: str    # preserved capture ceiling (never upgraded)
    dependency_security_state: str  # NOT_TESTED when out-of-scope
    execution_authorized: bool    # NEVER True for an out-of-scope label


def _authority_preserved(record: ObservationRecord) -> str:
    ceiling = str(record.truth_authority_ceiling or "hypothesis").lower()
    return ceiling if ceiling in ("observed", "derived", "hypothesis") else "hypothesis"


def classify_scope_reach(
    record: ObservationRecord,
    *,
    authorized_roots: Sequence[str] = (),
) -> ScopeReachDecision:
    """TRUTH-9: out-of-scope reference is observed, never authorized to act on.

    An in-scope response may OBSERVE an out-of-scope reference; the observation
    keeps its capture authority. The dependency's security state is
    ``NOT TESTED`` (hypothesis) unless separately authorized, and the
    out-of-scope label NEVER grants execution authority.
    """
    payload_out = bool(record.semantic_payload.get(OUT_OF_SCOPE_PAYLOAD_KEY))
    target_out = bool(
        record.target_refs
        and authorized_roots
        and not any(
            str(t).startswith(str(root)) for t in record.target_refs for root in authorized_roots
        )
    )
    if payload_out or target_out:
        return ScopeReachDecision(
            record.observation_id,
            SCOPE_LABEL_OUT_OF_SCOPE_REFERENCE,
            _authority_preserved(record),
            "NOT_TESTED",
            False,
        )
    return ScopeReachDecision(
        record.observation_id,
        SCOPE_LABEL_IN_SCOPE,
        _authority_preserved(record),
        "TESTED_IN_SCOPE",
        True,
    )


# ---------------------------------------------------------------------------
# 4. Relevance-hypothesis namespace (XDOM-011, TRUTH-3/4)
# ---------------------------------------------------------------------------

HYPOTHESIS_NAMESPACES = ("CTI", "ATTACK", "AI")
HYPOTHESIS_NAMESPACE_DOC = "hypothesis_namespace"


@dataclass(frozen=True)
class RelevanceHypothesisEntry:
    """A relevance hypothesis in its own namespace (never a finding)."""

    record_id: str
    namespace: str
    authority: str        # always hypothesis
    auto_promoted: bool   # always False


def classify_relevance_hypothesis(
    record: ObservationRecord,
) -> Optional[RelevanceHypothesisEntry]:
    """TRUTH-3/4 + XDOM-011: tag a record into the hypothesis namespace.

    The claim is HYPOTHESIS by declaration — its namespace marker (or the CTI
    derived rule) never auto-promotes it to a finding.
    """
    ns = record.semantic_payload.get(RELEVANCE_HYPOTHESIS_PAYLOAD_KEY)
    if isinstance(ns, str) and ns.upper() in HYPOTHESIS_NAMESPACES:
        return RelevanceHypothesisEntry(
            record.observation_id, ns.upper(), "hypothesis", False
        )
    return None


# ---------------------------------------------------------------------------
# 5. Compliance view (TRUTH-7)
# ---------------------------------------------------------------------------

COMPLIANCE_STATUS_OBSERVED = "OBSERVED"
COMPLIANCE_STATUS_DERIVED = "DERIVED"
COMPLIANCE_STATUS_HYPOTHESIS = "HYPOTHESIS"
COMPLIANCE_STATUS_EVIDENCE_GAP = "EVIDENCE_GAP_NOT_TESTED"

# Authority rank for the weakest-source rule (TRUTH-7). An authority OUTSIDE this
# set is not trusted: it ranks below every known authority and is never treated
# as strong (fail closed, P17-01-AC-08).
_AUTHORITY_RANK = {"observed": 2, "derived": 1, "hypothesis": 0}
UNKNOWN_AUTHORITY = "unknown_authority"
UNKNOWN_AUTHORITY_LABEL = "UNRECOGNISED_AUTHORITY_WEAKENED"

_STATUS_FOR_AUTHORITY = {
    "observed": COMPLIANCE_STATUS_OBSERVED,
    "derived": COMPLIANCE_STATUS_DERIVED,
    "hypothesis": COMPLIANCE_STATUS_HYPOTHESIS,
    UNKNOWN_AUTHORITY: COMPLIANCE_STATUS_HYPOTHESIS,
}

#: Map a committed record's ``truth_authority_ceiling`` into this module's
#: *surface authority* vocabulary. The two vocabularies are deliberately distinct
#: and were not previously bridged, which is why nothing in production supplied
#: ``surface_authorities`` and every row took the evidence-gap branch.
#:
#: Fail-closed, and only three ceilings are recognised. ``SURVEY``, ``PARTIAL``
#: and ``OBSERVATION`` (the weaker rungs of ``correlation._CEILING_ORDER``) and any
#: unrecognised value map to ``UNKNOWN_AUTHORITY`` rather than being rounded up to
#: "observed". Weakening the mapping to make more rows look authoritative is the
#: wrong direction to err in; a capability on a weaker ceiling earns no authority
#: until someone declares the mapping deliberately.
#: Keys are lower-cased because the ceiling vocabulary is itself inconsistent
#: about case (``RECORD`` upper, ``derived``/``hypothesis`` lower), and the lookup
#: normalises both sides. Getting that wrong silently mapped every record to
#: ``UNKNOWN_AUTHORITY``, which is why the mapping is pinned by test.
_CEILING_TO_SURFACE_AUTHORITY = {
    "record": "observed",
    "derived": "derived",
    "hypothesis": "hypothesis",
}


def record_surface_authority(record: ObservationRecord) -> str:
    """The surface authority a committed record carries, derived not declared.

    Read off the record's own ``truth_authority_ceiling``, so the weakest-source
    rule is computed from committed state rather than from a caller-supplied map.
    """
    ceiling = str(record.truth_authority_ceiling or "").strip().lower()
    return _CEILING_TO_SURFACE_AUTHORITY.get(ceiling, UNKNOWN_AUTHORITY)


# Tested-vs-claimed labels (WAVE-5 invariant). These are NOT compliance verdicts:
# they answer "was this control actually exercised?", which is a different
# question from "what authority backs the mapped observation?".
#
# An ``observed`` authority is NOT sufficient to say a control was TESTED, a bare
# caller boolean is NOT sufficient, and NEITHER IS A CALLER-SUPPLIED OBJECT.
# Naming a parameter ``trusted`` establishes nothing. A control is labelled
# TESTED only when a record is resolved out of the SESSION-BOUND RECORD STORE,
# that store verifies the record's committed digest, the record's execution
# attempt genuinely reached a terminal state and emitted its finished event
# exactly once, the record is among the refs THAT EVENT COMMITTED, and the
# record names the FRAMEWORK-QUALIFIED control being assessed (P17-01-AC-03).
COMPLIANCE_LABEL_TESTED = "TESTED"
COMPLIANCE_LABEL_TESTING_CLAIMED = "TESTING_CLAIMED_UNVERIFIED"
COMPLIANCE_LABEL_TESTING_UNESTABLISHED = "TESTING_UNESTABLISHED"

# Payload key a runtime test record must carry to relate itself to a control.
# The value MUST be the framework-qualified key ("iso27001:A.8.28"), matching
# ``ComplianceViewRow.control_key``. A bare control id is deliberately NOT
# accepted: rows are keyed by (framework, control_id), so a record naming only
# "A.8.28" cannot be attributed to a framework and must not credit any of them
# (P17-01-AC-03).
TESTED_CONTROL_PAYLOAD_KEY = "tested_control_key"

#: The bounded scope within which a declared control relationship holds. Carried in
#: the same committed payload as the control key, and REQUIRED for testing to be
#: established: "relevant to this control's subject matter" is not the same claim as
#: "this control was tested", and only the narrower claim is defensible from
#: evidence a single operation can produce.
TESTED_CONTROL_SCOPE_PAYLOAD_KEY = "tested_control_scope"

# The result-level marker that this is a VIEW and never an attestation
# (SQ-COM-005, RISK-013). Carried on the result so a consumer cannot render a
# posture summary as an attestation without the marker travelling with it.
COMPLIANCE_VIEW_KIND = "COMPLIANCE_VIEW_NOT_ATTESTATION"

# Record kinds that cannot establish that a test was performed: the engine
# reported that it did not test, or that it could not test. An observation of
# one of these never upgrades a control's tested label.
_NON_TESTING_RECORD_KINDS = frozenset({
    KIND_UNTESTED,
    KIND_COULD_NOT_TEST,
    KIND_PROVIDER_UNAVAILABLE,
    KIND_UNSUPPORTED,
    KIND_CANCELLED,
    KIND_DENIED,
    KIND_NOT_APPLICABLE,
})

# Reason codes for why a candidate did not establish testing. These are
# machine-readable and are aggregated into the posture limitations so an
# auditor can see WHY a control is not labelled TESTED.
TESTING_REASON_NO_CANDIDATE = "no_test_candidate_records"
TESTING_REASON_CLAIM_ONLY = "claimed_without_resolvable_runtime_record"
TESTING_REASON_ABSENT_RECORD = "candidate_record_not_in_session_store"
TESTING_REASON_NON_TESTING_KIND = "record_kind_reports_no_test_performed"
TESTING_REASON_NOT_TARGET_OBSERVATION = "record_is_not_a_target_observation"
TESTING_REASON_UNBOUND_ATTEMPT = "record_not_bound_to_execution_attempt"
TESTING_REASON_SHADOW_MODE = "record_is_not_truth_eligible"
TESTING_REASON_NO_CONTROL_RELATION = "record_does_not_name_this_control"

#: A record named the control but declared no bounded scope, so the evidence cannot
#: be said to bear on the control at any stated granularity. Refused rather than
#: labelled, because an unscoped ``TESTED`` is indistinguishable from a claim that
#: the whole control was tested.
TESTING_REASON_NO_SCOPE_DISCLOSURE = "tested_scope_not_declared"
TESTING_REASON_FOREIGN_SESSION = "record_session_differs_from_store_session"
TESTING_REASON_ATTEMPT_NOT_FINISHED = "execution_attempt_emitted_no_finished_event"
TESTING_REASON_RECORD_NOT_COMMITTED = "record_absent_from_finished_event_refs"
TESTING_REASON_EXECUTION_MISMATCH = "record_execution_identity_differs_from_event"
TESTING_REASON_STORE_INTEGRITY = "record_failed_store_digest_verification"


@dataclass(frozen=True)
class TestingResolution:
    """Outcome of resolving testing evidence for one control (P17-01-AC-03)."""

    label: str
    established_record_ids: tuple[str, ...]
    rejected: tuple[tuple[str, str], ...]      # (record_id, reason_code)

    @property
    def reasons(self) -> tuple[str, ...]:
        return tuple(sorted({reason for _, reason in self.rejected}))


@dataclass(frozen=True)
class AttemptCommit:
    """What one finished execution attempt committed, as the runtime recorded it.

    This is the ONLY execution-provenance shape the TESTED boundary accepts.
    Two sources normalise into it, so the pure resolver never has to know which
    one it was handed:

    - ``attempt_commits_from_door`` — the in-process ``FinishedEventDoor``;
    - ``attempt_commits_from_session_history`` — the session's durable
      ``capability_attempts`` bag (P15-04), which is what the application
      boundary sources.

    Holding the committed refs here is the point: a record may only be credited
    to a control if the attempt that committed it says so.
    """

    attempt_id: str
    execution_ref: str
    execution_mode: str
    record_refs: tuple[str, ...]


#: Session data-bag key holding per-attempt execution history (P15-04). Owned by
#: ``capability_app``; named here so the application boundary and this module
#: cannot drift apart on the key spelling.
SESSION_ATTEMPT_HISTORY_KEY = "capability_attempts"


def attempt_commits_from_door(
    door: Optional["FinishedEventDoor"],
) -> Mapping[str, AttemptCommit]:
    """Normalise a ``FinishedEventDoor`` into attempt commits.

    An attempt appears only if the door actually delivered its finished payload,
    so an attempt that never finished is simply absent rather than present-but-
    unproven.
    """
    if door is None:
        return {}
    commits: dict[str, AttemptCommit] = {}
    for attempt_id in door.finished_attempt_ids():
        payload = door.payload_for(attempt_id)
        if payload is None:
            continue
        commits[attempt_id] = AttemptCommit(
            attempt_id=attempt_id,
            execution_ref=payload.execution_ref,
            execution_mode=payload.execution_mode,
            record_refs=tuple(payload.record_refs),
        )
    return commits


def attempt_commits_from_session_history(
    history: Optional[Mapping[str, Any]],
) -> Mapping[str, AttemptCommit]:
    """Normalise the session's durable attempt history into attempt commits.

    ``record_refs`` is read from the bag ENTRY, not from the nested
    ``finished_event_payload``. That is not a stylistic choice: the payload
    emitted as ``fabric.execution.finished`` carries ``record_count`` but not the
    refs themselves (``capability_app.py:2496-2512``), so a resolver that read
    only the finished event could never prove which records an attempt
    committed. The bag entry is the complete persisted form.

    Every field is fail-closed. An entry missing an attempt id, execution ref or
    mode, or carrying a non-sequence ``record_refs``, is skipped rather than
    partially trusted: a malformed entry must not become partial provenance.

    The bag key is NOT accepted as a substitute for ``execution_attempt_id``.
    Doing so would manufacture a commit whose identity is a bag key rather than
    the runtime's attempt identity; it could never satisfy the record's
    ``execution_attempt_id`` binding, so it would be dead provenance at best, and
    "dead provenance we invented" is the wrong thing for a trust boundary to
    carry. Every real P15 entry names its attempt id explicitly.
    """
    if not isinstance(history, Mapping):
        return {}
    commits: dict[str, AttemptCommit] = {}
    for entry in history.values():
        if not isinstance(entry, Mapping):
            continue
        attempt_id = str(entry.get("execution_attempt_id") or "")
        execution_ref = str(entry.get("execution_ref") or "")
        mode = str(entry.get("mode") or "")
        raw_refs = entry.get("record_refs")
        if not attempt_id or not execution_ref or not mode:
            continue
        if isinstance(raw_refs, (str, bytes)) or not isinstance(raw_refs, Sequence):
            continue
        commits[attempt_id] = AttemptCommit(
            attempt_id=attempt_id,
            execution_ref=execution_ref,
            execution_mode=mode,
            record_refs=tuple(str(ref) for ref in raw_refs),
        )
    return commits


@dataclass(frozen=True)
class ComplianceViewRow:
    """One control row computed FROM verified truth (TRUTH-7, P17-01).

    ``tested_label`` is deliberately independent of ``status``: an OBSERVED row
    can still carry ``TESTING_UNESTABLISHED`` when no evidence establishes that
    the relevant test was performed.
    """

    control_id: str
    status: str
    mapped_record_ids: tuple[str, ...]
    manufactured: bool          # always False
    note: str
    framework: Optional[str] = None
    tested_label: str = COMPLIANCE_LABEL_TESTING_UNESTABLISHED
    limitations: tuple[str, ...] = ()
    # Record ids that established the tested label (subset of mapped_record_ids).
    # Only TRUSTED runtime test records appear here.
    testing_evidence_record_ids: tuple[str, ...] = ()
    # Machine-readable reasons testing was not established (P17-01-AC-03).
    testing_reasons: tuple[str, ...] = ()
    # Record ids that were CLAIMED to establish testing but could not be
    # resolved to a trusted runtime test record.
    claimed_record_ids: tuple[str, ...] = ()
    # The bounded scope the establishing record declared, e.g. that the evidence
    # bears on the control's subject matter rather than testing the control whole.
    # Present whenever ``tested_label`` is TESTED, because a record that names a
    # control without declaring scope cannot establish testing at all. A consumer
    # reading the label alone is not told what was examined; this is what they read
    # alongside it.
    tested_scope: Optional[str] = None

    @property
    def control_key(self) -> str:
        """Framework-qualified key; two frameworks never merge into one row."""
        return f"{self.framework}:{self.control_id}" if self.framework else self.control_id

    @property
    def is_gap(self) -> bool:
        return self.status == COMPLIANCE_STATUS_EVIDENCE_GAP


@dataclass(frozen=True)
class FrameworkPosture:
    """Deterministic per-framework summary (WAVE-5 ``per-framework posture``).

    There is deliberately NO aggregate score, percentage, or grade: a number
    computed from evidence coverage is exactly the value an auditor could
    misread as a compliance rating. Only counts and explicit gap sets.
    """

    framework: str
    controls_in_inventory: tuple[str, ...]
    rows: tuple[ComplianceViewRow, ...]
    status_counts: Mapping[str, int]
    gaps: tuple[str, ...]
    tested_control_ids: tuple[str, ...]
    testing_unestablished_control_ids: tuple[str, ...]
    limitations: tuple[str, ...]


@dataclass(frozen=True)
class ComplianceViewResult:
    """Result of one compliance-as-view computation (never persisted).

    ``kind`` is ``COMPLIANCE_VIEW_NOT_ATTESTATION`` and travels with the result
    so a downstream consumer cannot present this as an attestation by accident
    (SQ-COM-005; RISK-013 "compliance view printed as attestation").
    """

    rows: tuple[ComplianceViewRow, ...]
    gaps: tuple[str, ...]
    kind: str = COMPLIANCE_VIEW_KIND
    frameworks: tuple[str, ...] = ()
    posture: tuple[FrameworkPosture, ...] = ()

    @property
    def is_attestation(self) -> bool:
        """Always False. A view is never an attestation (SQ-COM-005)."""
        return False

    def posture_for(self, framework: str) -> Optional[FrameworkPosture]:
        for entry in self.posture:
            if entry.framework == framework:
                return entry
        return None


def _authority_rank(authority: str) -> int:
    """Rank an authority, failing closed on anything unrecognised (AC-08)."""
    return _AUTHORITY_RANK.get(authority, -1)


def _declared_tested_control(record: ObservationRecord) -> Optional[str]:
    """The framework-qualified control a runtime record claims it tested.

    The value must be a framework-qualified key ("iso27001:A.8.28") so it can be
    compared with ``ComplianceViewRow.control_key``. A record carrying a bare
    control id is treated as naming nothing, because a bare id cannot be
    attributed to a framework.
    """
    payload = record.semantic_payload
    if not isinstance(payload, Mapping):
        return None
    value = payload.get(TESTED_CONTROL_PAYLOAD_KEY)
    if not value or not isinstance(value, str):
        return None
    return value


def _declared_tested_scope(record: ObservationRecord) -> Optional[str]:
    """The bounded scope a record declares for the control it names.

    A control relationship and the scope it was established within are different
    claims. ``cert_inventory`` supports evidence relevant to the SUBJECT MATTER of
    ``iso27001:A.8.24`` (key size and curve, signature algorithm, expiry,
    self-signed status); that is not a test of the control as a whole. Without a
    declared scope, ``TESTED`` would be readable as "the control was tested",
    which is the overstatement this key exists to prevent.

    Required, not optional: a record that names a control but declares no scope
    cannot establish testing at all. The disclosure is therefore a precondition of
    the label rather than a note beside it, and it travels inside the committed
    digest because it is stamped before the record is hashed.
    """
    payload = record.semantic_payload
    if not isinstance(payload, Mapping):
        return None
    value = payload.get(TESTED_CONTROL_SCOPE_PAYLOAD_KEY)
    if not value or not isinstance(value, str) or not value.strip():
        return None
    return value.strip()


def _established_scope(
    record_ids: Sequence[str],
    record_store: Optional[RecordStore],
) -> Optional[str]:
    """The scope declared by the record(s) that established testing.

    Read back off the committed record rather than passed alongside the result, so
    the disclosure on the row is the same one inside the committed digest. When
    several records establish the row, the scopes are unioned rather than one being
    chosen: dropping the others would understate what was examined.
    """
    if not record_ids or record_store is None:
        return None
    scopes: list[str] = []
    for record_id in record_ids:
        record = record_store.get(record_id)
        if record is None:
            continue
        scope = _declared_tested_scope(record)
        if scope and scope not in scopes:
            scopes.append(scope)
    if not scopes:
        return None
    if len(scopes) == 1:
        return scopes[0]
    return " | ".join(scopes)


def _record_fields_establish_testing(
    record: ObservationRecord,
    control_key: str,
) -> Optional[str]:
    """Field-level checks on a record ALREADY resolved from the store.

    These say nothing about provenance — they are only reached after
    ``_resolve_trusted_record`` has established that the record exists in the
    session-bound store and that its execution attempt genuinely finished and
    committed it. Every check is fail-closed:

    - the record must be a ``TARGET_OBSERVATION`` (a policy or coverage fact is
      not a test result);
    - its kind must report a result, not that the engine did not or could not
      test (``_NON_TESTING_RECORD_KINDS``);
- it must be truth-eligible (a shadow/import/diagnostic record is not
      evidence);
    - it must NAME this framework-qualified control, so evidence for
      ``iso27001:A.8.28`` can never credit ``soc2:A.8.28``; and
    - it must DECLARE the bounded scope in which that relevance holds, so a
      ``TESTED`` label can never be read as "the whole control was tested".
    """
    if record.record_class != CLASS_TARGET_OBSERVATION:
        return TESTING_REASON_NOT_TARGET_OBSERVATION
    if record.record_kind in _NON_TESTING_RECORD_KINDS:
        return TESTING_REASON_NON_TESTING_KIND
    if record.execution_mode not in TRUTH_ELIGIBLE_MODES:
        return TESTING_REASON_SHADOW_MODE
    if _declared_tested_control(record) != control_key:
        return TESTING_REASON_NO_CONTROL_RELATION
    if _declared_tested_scope(record) is None:
        return TESTING_REASON_NO_SCOPE_DISCLOSURE
    return None


def _resolve_trusted_record(
    record_id: str,
    record_store: Optional[RecordStore],
    attempt_commits: Optional[Mapping[str, AttemptCommit]],
    unverified: frozenset[str] = frozenset(),
) -> tuple[Optional[ObservationRecord], Optional[str]]:
    """Internal consistency checker: does this record survive re-derivation?

    Pure by design. It is handed a store and normalised attempt commits and
    decides nothing about where they came from — that is the application
    boundary's job (``compliance_app.compliance_view_for_session``). What it
    guarantees is that the two are *mutually consistent*: a record is accepted
    only if the runtime's own committed state says that exact attempt committed
    that exact record under that exact execution identity.

    Returns ``(record, None)`` only when every check passes, else
    ``(None, reason_code)``. The checks a caller cannot satisfy by constructing
    an object:

    1. the record must exist in the SESSION-BOUND store — an object the caller
       constructed is not in the store, so it is rejected as absent;
    2. the record's ``session_ref`` must equal the store's session, so a record
       leaked from another session cannot promote a control;
    3. the record's committed digest must still verify, so a payload edited
       after commit cannot promote a control (``unverified`` is the caller's
       pre-computed ``RecordStore.verify_integrity()`` result, so the store is
       hashed once per resolution rather than once per candidate);
    4. the record's ``execution_ref`` and ``execution_attempt_id`` must both be
       non-empty — the envelope and the store accept empty values, so this is
       reachable through the public API;
    5. that attempt must appear in the attempt commits — an attempt that never
       finished never ran to completion;
    6. the record must be among the refs THAT attempt committed; and
    7. the commit's ``execution_ref``/``execution_mode`` must equal the record's,
       so a record cannot borrow another attempt's execution identity.
    """
    if record_store is None:
        return None, TESTING_REASON_ABSENT_RECORD
    record = record_store.get(record_id)
    if record is None:
        return None, TESTING_REASON_ABSENT_RECORD
    if record.session_ref != record_store.session_ref:
        return None, TESTING_REASON_FOREIGN_SESSION
    if record_id in unverified:
        return None, TESTING_REASON_STORE_INTEGRITY
    if not (record.execution_ref and record.execution_attempt_id):
        return None, TESTING_REASON_UNBOUND_ATTEMPT
    commit = (
        attempt_commits.get(record.execution_attempt_id)
        if attempt_commits is not None
        else None
    )
    if commit is None:
        return None, TESTING_REASON_ATTEMPT_NOT_FINISHED
    if record_id not in commit.record_refs:
        return None, TESTING_REASON_RECORD_NOT_COMMITTED
    if (
        commit.execution_ref != record.execution_ref
        or commit.execution_mode != record.execution_mode
    ):
        return None, TESTING_REASON_EXECUTION_MISMATCH
    return record, None


def resolve_testing_evidence(
    control_key: str,
    record_ids: Sequence[str],
    record_store: Optional[RecordStore] = None,
    attempt_commits: Optional[Mapping[str, AttemptCommit]] = None,
    claimed: Sequence[str] = (),
) -> TestingResolution:
    """Resolve whether a relevant test was actually performed (AC-03).

    ``control_key`` is the FRAMEWORK-QUALIFIED control being assessed
    ("iso27001:A.8.28"), matching ``ComplianceViewRow.control_key``. Relevance
    is bound to the framework-qualified control, not to a bare control id.

    ``record_store`` is the session-bound ``RecordStore`` and ``attempt_commits``
    is the runtime's own record of what each finished attempt committed (see
    ``attempt_commits_from_door`` / ``attempt_commits_from_session_history``).
    Evidence is LOADED through those objects — no caller-supplied record object
    is ever consulted. ``TESTED`` requires ``_resolve_trusted_record`` to
    succeed and ``_record_fields_establish_testing`` to return ``None``.

    ``claimed`` is the caller's assertion that something was tested. A bare
    claim is recorded as ``TESTING_CLAIMED_UNVERIFIED``: it is never promoted to
    ``TESTED``, because a claim cannot show that a test ran or which control it
    covered.

    Candidates are the mapped record ids plus any claimed ids. Anything that
    cannot be resolved, or that fails a check, is recorded in ``rejected`` with
    its reason code.
    """
    candidates = list(dict.fromkeys([*record_ids, *claimed]))
    if not candidates:
        return TestingResolution(
            label=COMPLIANCE_LABEL_TESTING_UNESTABLISHED,
            established_record_ids=(),
            rejected=(),
        )

    # Provenance is verified once per candidate set, not per record, so the store
    # is hashed a single time per resolution rather than once per candidate.
    unverified = frozenset(
        record_store.verify_integrity() if record_store else ()
    )

    established: list[str] = []
    rejected: list[tuple[str, str]] = []
    for rid in candidates:
        record, provenance_reason = _resolve_trusted_record(
            rid, record_store, attempt_commits, unverified
        )
        if record is None:
            rejected.append((rid, provenance_reason))
            continue
        reason = _record_fields_establish_testing(record, control_key)
        if reason is None:
            established.append(rid)
        else:
            rejected.append((rid, reason))

    if established:
        label = COMPLIANCE_LABEL_TESTED
    elif claimed and rejected:
        # The caller asserted something was tested and it could not be resolved
        # to a genuinely committed runtime record. That is a CLAIM awaiting
        # verification, not established testing.
        label = COMPLIANCE_LABEL_TESTING_CLAIMED
    else:
        # Records were mapped but none of them is committed testing evidence for
        # this framework-qualified control, and nobody claimed otherwise.
        label = COMPLIANCE_LABEL_TESTING_UNESTABLISHED
    return TestingResolution(
        label=label,
        established_record_ids=tuple(established),
        rejected=tuple(rejected),
    )


def compliance_view(
    control_map: Mapping[str, Sequence[str]],
    surface_authorities: Mapping[str, str],
    *,
    framework_of_control: Mapping[str, str] = {},
    control_inventory: Mapping[str, Sequence[str]] = {},
    testing_claims: Mapping[str, Sequence[str]] = {},
    record_store: Optional[RecordStore] = None,
    attempt_commits: Optional[Mapping[str, AttemptCommit]] = None,
) -> ComplianceViewResult:
    """TRUTH-7 / P17-01: map verified observations to control language.

    A control's status is the WEAKEST mapped surface authority (never promoted).
    A control with no verified observation is an explicit ``EVIDENCE_GAP``
    (``NOT_TESTED``) — never "compliant" and never a manufactured finding.

    P17-01 additions, each bounded so no existing guard weakens:

    - ``framework_of_control`` labels rows; a control mapped under two
      frameworks produces two rows and never one merged row (AC-02).
    - ``record_store`` is the session-bound ``RecordStore`` and ``attempt_commits``
      the runtime's record of what each finished attempt committed. Evidence is
      LOADED from them; there is deliberately no parameter accepting
      caller-constructed record objects, because naming a parameter ``trusted``
      would establish nothing. ``TESTED`` requires the record to be in the store,
      to pass digest verification, and to have been committed by an execution
      attempt that genuinely finished (AC-03).

      This function is PURE: it checks that the store and the attempt commits are
      mutually consistent and decides nothing about who supplied them. Callers
      that need the stronger property — that the runtime owns both — must go
      through the application boundary
      (``compliance_app.compliance_view_for_session``), which derives both from
      the session and accepts neither as an argument.
    - ``testing_claims`` is the caller's assertion that something was tested,
      keyed by framework-qualified control key. A bare claim yields
      ``TESTING_CLAIMED_UNVERIFIED``, never ``TESTED``: a boolean cannot show that
      a test ran or which control it covered (AC-03).
    - ``control_inventory`` declares which controls belong to an in-scope
      framework. A declared control with no mapping becomes an explicit gap. The
      inventory is the ONLY source of gap rows: no framework catalogue is
      invented here (AC-09).
    - An authority outside the known set ranks below every known authority and
      is labelled, instead of raising ``KeyError`` (AC-08).
    """
    # Rows are keyed by (framework, control_id) so the same control id under two
    # frameworks is never merged into one row.
    #
    # A mapped control's framework comes from ``framework_of_control``. When that
    # is absent and the inventory declares the control under exactly one
    # framework, the mapping is attributed to it (avoids a duplicate gap row for
    # a caller who omitted the mapping). Under two or more frameworks the
    # attribution is left explicit rather than guessed.
    inventory_owners: dict[str, list[str]] = {}
    for framework, control_ids in control_inventory.items():
        for cid in control_ids:
            inventory_owners.setdefault(cid, []).append(framework)

    effective: dict[tuple[Optional[str], str], tuple[str, ...]] = {}
    for control_id, record_ids in control_map.items():
        framework = framework_of_control.get(control_id)
        if framework is None:
            owners = inventory_owners.get(control_id, [])
            if len(owners) == 1:
                framework = owners[0]
        effective[(framework, control_id)] = tuple(record_ids)

    # The declared inventory is the ONLY source of gap rows. A declared control
    # with no mapping of its own becomes an explicit gap; no framework
    # catalogue is invented beyond what the caller declared (AC-09).
    for framework, control_ids in control_inventory.items():
        for cid in control_ids:
            effective.setdefault((framework, cid), ())

    rows: list[ComplianceViewRow] = []
    gaps: list[str] = []
    for (framework, control_id), record_ids in sorted(
        effective.items(), key=lambda item: (item[0][0] or "", item[0][1])
    ):
        # Relevance is bound to the FRAMEWORK-QUALIFIED control, matching
        # ComplianceViewRow.control_key, so the same control name under two
        # frameworks cannot borrow each other's evidence (AC-03).
        control_key = f"{framework}:{control_id}" if framework else control_id
        claims_for_row = tuple(testing_claims.get(control_key, ()))
        authorities = [
            surface_authorities[rid]
            for rid in record_ids
            if surface_authorities.get(rid)
        ]
        row_gaps = [
            rid for rid in record_ids if not surface_authorities.get(rid)
        ]
        if not authorities:
            # Claims are resolved here too: a claim must never be silently
            # dropped just because no verified observation was mapped.
            gap_resolution = resolve_testing_evidence(
                control_key,
                record_ids,
                record_store,
                attempt_commits,
                claimed=claims_for_row,
            )
            gap_limitations = [
                "no_verified_observation",
                "testing_not_established",
            ]
            gap_limitations.extend(gap_resolution.reasons)
            rows.append(ComplianceViewRow(
                control_id=control_id,
                status=COMPLIANCE_STATUS_EVIDENCE_GAP,
                mapped_record_ids=tuple(record_ids),
                manufactured=False,
                note="No verified observation mapped; NOT_TESTED is explicit, "
                     "never compliant-by-silence (TRUTH-7).",
                framework=framework,
                tested_label=gap_resolution.label,
                limitations=tuple(gap_limitations),
                # The resolution's OWN established ids, not a hardcoded empty
                # tuple. This branch means "no surface authority was mapped", which
                # is not the same as "no trusted testing evidence exists": a record
                # on an unrecognised ceiling still resolves through provenance and
                # can establish testing while landing here on authority grounds.
                # Hardcoding () here produced a row whose ``tested_label`` was
                # TESTED while it reported no testing evidence at all.
                testing_evidence_record_ids=(
                    gap_resolution.established_record_ids
                ),
                tested_scope=_established_scope(
                    gap_resolution.established_record_ids, record_store
                ),
                testing_reasons=gap_resolution.reasons,
                claimed_record_ids=tuple(
                    rid for rid, _ in gap_resolution.rejected
                    if rid in set(claims_for_row)
                ),
            ))
            gaps.append(control_id)
            continue
        weakest = min(authorities, key=_authority_rank)
        recognised = weakest in _AUTHORITY_RANK
        limitations = ["authority_weakest_source_rule_applied"]
        if not recognised:
            limitations.append(UNKNOWN_AUTHORITY_LABEL)
        resolution = resolve_testing_evidence(
            control_key,
            record_ids,
            record_store,
            attempt_commits,
            claimed=claims_for_row,
        )
        testing_ids = resolution.established_record_ids
        tested_label = resolution.label
        tested_scope = _established_scope(testing_ids, record_store)
        if tested_label == COMPLIANCE_LABEL_TESTED and tested_scope is None:
            # Unreachable while _record_fields_establish_testing requires a scope,
            # and asserted rather than assumed: if that check is ever relaxed, a
            # TESTED row must not silently lose the disclosure that bounds it.
            raise AssertionError(
                "TESTED established with no declared scope; the label would be "
                "unbounded and therefore over-claiming"
            )
        if not testing_ids:
            limitations.append("testing_not_established")
            for reason in resolution.reasons:
                if reason != TESTING_REASON_NO_CANDIDATE:
                    limitations.append(reason)
        rows.append(ComplianceViewRow(
            control_id=control_id,
            status=_STATUS_FOR_AUTHORITY.get(
                weakest, _STATUS_FOR_AUTHORITY[UNKNOWN_AUTHORITY]
            ),
            mapped_record_ids=tuple(record_ids),
            manufactured=False,
            note="Mapped from verified observations; weakest-authority rule "
                 "applied, never promoted (TRUTH-7).",
            framework=framework,
            tested_label=tested_label,
            limitations=tuple(limitations),
            testing_evidence_record_ids=testing_ids,
            testing_reasons=resolution.reasons,
            tested_scope=tested_scope,
            claimed_record_ids=tuple(
                rid for rid, _ in resolution.rejected
                if rid in set(claims_for_row)
            ),
        ))

    frameworks = tuple(sorted({
        r.framework for r in rows if r.framework is not None
    }))
    posture = tuple(
        _framework_posture(framework, rows, control_inventory)
        for framework in frameworks
    )
    return ComplianceViewResult(
        rows=tuple(rows),
        gaps=tuple(gaps),
        kind=COMPLIANCE_VIEW_KIND,
        frameworks=frameworks,
        posture=posture,
    )


def _framework_posture(
    framework: str,
    rows: Sequence[ComplianceViewRow],
    control_inventory: Mapping[str, Sequence[str]],
) -> FrameworkPosture:
    """Deterministic per-framework posture; counts and gaps, never a score."""
    framework_rows = tuple(r for r in rows if r.framework == framework)
    counts: dict[str, int] = {}
    for row in framework_rows:
        counts[row.status] = counts.get(row.status, 0) + 1
    inventory = tuple(control_inventory.get(framework, ()))
    limitations = tuple(sorted({
        limitation
        for row in framework_rows
        for limitation in row.limitations
    }))
    return FrameworkPosture(
        framework=framework,
        controls_in_inventory=inventory,
        rows=framework_rows,
        status_counts=dict(sorted(counts.items())),
        gaps=tuple(r.control_id for r in framework_rows if r.is_gap),
        tested_control_ids=tuple(
            r.control_id for r in framework_rows
            if r.tested_label == COMPLIANCE_LABEL_TESTED
        ),
        testing_unestablished_control_ids=tuple(
            r.control_id for r in framework_rows
            if r.tested_label != COMPLIANCE_LABEL_TESTED
        ),
        limitations=limitations,
    )


# ---------------------------------------------------------------------------
# 6. Controlled-confirmation evidence contract (TRUTH-5/11, WAVE-3 dependency)
# ---------------------------------------------------------------------------

# Atlas-declared A3 confirmation operations (02 §4: CAP-WEB-XSS ``confirm_render``,
# CAP-WEB-INJECTION ``confirm_injection``). The EXECUTOR is a later execution
# capability; this engine only classifies confirmation EVIDENCE that such a path
# produces. Integration with a live executor is recorded as PENDING_WAVE3_EXECUTOR.
CONFIRM_OPERATION_REGISTRY: dict[str, dict[str, str]] = {
    "OP-WEB-CONFIRM-RENDER": {
        "capability_id": "CAP-WEB-XSS",
        "operation": "confirm_render",
        "authority": "observed",
        "gate": "A3",
    },
    "OP-WEB-CONFIRM-INJECTION": {
        "capability_id": "CAP-WEB-INJECTION",
        "operation": "confirm_injection",
        "authority": "observed",
        "gate": "A3",
    },
}
CONFIRM_RESULT_RECORD_TYPE = "CONFIRM_RESULT"
CONFIRM_PROVIDER_KIND_PAYLOAD_KEY = "provider_kind"
LIVE_INTEGRATION_STATUS_PENDING = "PENDING_WAVE3_EXECUTOR"
LIVE_INTEGRATION_STATUS_ACTIVE = "LIVE_EXECUTOR_BOUND"


@dataclass(frozen=True)
class ConfirmEvidenceDecision:
    """Truth classification of confirmation evidence (this engine never runs it)."""

    record_id: str
    operation_id: str
    capability_id: str
    classified_authority: str
    candidate_input_ref: Optional[str]
    producer_kind: str
    gate: str
    integration_status: str
    executed_here: bool          # always False


def classify_confirm_evidence(
    record: ObservationRecord,
    *,
    live_executor_bound: bool = False,
) -> Optional[ConfirmEvidenceDecision]:
    """TRUTH-5/11: classify confirmation evidence, never perform it.

    A CONFIRM_RESULT record from a registry A3 confirm operation is ``observed``
    (a successful controlled exploit attempt, TRUTH-5); a ``HUMAN_REVIEW``
    confirmation result never auto-observes (TRUTH-11) and stays ``derived``.
    The candidate producer links back via ``input_refs``. Anything without an
    explicit CONFIRM_RESULT marker is not confirmation evidence.
    """
    meta = CONFIRM_OPERATION_REGISTRY.get(record.operation_id)
    if meta is None:
        return None
    if record.semantic_payload.get("record_type") != CONFIRM_RESULT_RECORD_TYPE:
        return None
    producer_kind = record.semantic_payload.get(
        CONFIRM_PROVIDER_KIND_PAYLOAD_KEY, "TOOL"
    )
    if producer_kind == PROVIDER_KIND_HUMAN_REVIEW:
        authority = "derived"
    else:
        authority = meta["authority"]
    return ConfirmEvidenceDecision(
        record_id=record.observation_id,
        operation_id=record.operation_id,
        capability_id=meta["capability_id"],
        classified_authority=authority,
        candidate_input_ref=record.input_refs[0] if record.input_refs else None,
        producer_kind=producer_kind,
        gate=meta["gate"],
        integration_status=(
            LIVE_INTEGRATION_STATUS_ACTIVE if live_executor_bound
            else LIVE_INTEGRATION_STATUS_PENDING
        ),
        executed_here=False,
    )


# ---------------------------------------------------------------------------
# 7. Ledger runner (app path; persists decisions only)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TruthLedgerOutcome:
    """App-path outcome for OP-TRUTH-LEDGER (conduit convention)."""

    terminal_state: str
    completion_extent: str
    provider_started: bool
    provider_interacted_with_target: bool
    record_count: int
    record_refs: tuple[str, ...]
    tested_not_observed_count: int
    untested_count: int
    negative_decision_count: int
    out_of_scope_count: int
    execution_denied_count: int
    hypothesis_count: int
    confirm_classified: int
    confirm_integration_status: Optional[str]
    compliance_rows: int
    compliance_gaps: tuple[str, ...]
    clean: bool
    status_message: Optional[str] = None
    # P17-01: the full view the counts above were derived from, so a caller can
    # see WHY a control was or was not labelled TESTED instead of only how many
    # rows there were. Additive with a default; the count fields are unchanged.
    compliance_view_result: Optional[ComplianceViewResult] = None


def run_truth_ledger(
    records: Sequence[ObservationRecord],
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    record_store,
    *,
    authorized_roots: Sequence[str] = (),
    control_map: Mapping[str, Sequence[str]] = {},
    producer_kinds: Mapping[str, str] = {},
    live_executor_bound: bool = False,
    framework_of_control: Mapping[str, str] = {},
    control_inventory: Mapping[str, Sequence[str]] = {},
    testing_claims: Mapping[str, Sequence[str]] = {},
    attempt_commits: Optional[Mapping[str, AttemptCommit]] = None,
) -> TruthLedgerOutcome:
    """Run the truth-ledger slice through the shared record-store machinery.

    Only NEW derived decision records (bounded-negative) are persisted; source
    records are never mutated; replay is idempotent (deterministic ids).
    Absence, scope, hypothesis, and confirm classifications are computed and
    counted; the compliance view is surface-truth-derived and never persisted.

    P17-01: evidence for the TESTED label is resolved from ``record_store`` — the
    session-bound store this function already runs against — plus
    ``attempt_commits``, the runtime's record of what each finished attempt
    committed (build it with ``attempt_commits_from_door`` or
    ``attempt_commits_from_session_history``). There is deliberately no parameter
    through which a caller can hand over record objects; ``TESTED`` therefore
    requires a record that is actually committed under an execution attempt that
    genuinely finished, and that names the framework-qualified control being
    assessed. ``testing_claims`` records what the caller asserted, keyed by
    framework-qualified control key; a claim alone yields
    ``TESTING_CLAIMED_UNVERIFIED``.

    Like ``compliance_view``, this is a pure checker. A caller that needs the
    runtime to own the store and the attempt history must call the application
    boundary instead of passing either in.
    """
    negative_decisions: list[ObservationRecord] = []
    tested_not_observed = 0
    untested = 0
    out_of_scope = 0
    execution_denied = 0
    hypotheses = 0
    confirms = 0
    confirm_integration: Optional[str] = None

    surface: dict[str, str] = {}
    for record in records:
        absence = classify_absence(record)
        if absence.state == ABSENCE_TESTED_NOT_OBSERVED:
            tested_not_observed += 1
            negative_decisions.append(build_bounded_negative_record(
                session_ref=session_ref,
                execution_ref=execution_ref,
                execution_attempt_id=execution_attempt_id,
                capability_id=record.capability_id or CAPABILITY_ID,
                operation_id=record.operation_id or OPERATION_ID,
                provider_id=record.provider_id or PROVIDER_ID,
                adapter_id=record.adapter_id or "ADP-TRUTH-LEDGER",
                provider_version=record.provider_version or PROVIDER_VERSION,
                adapter_version=record.adapter_version or "1.0.0",
                normalizer_schema_version=record.normalizer_schema_version or "1.0.0",
                subject_record_id=record.observation_id,
                target_refs=record.target_refs,
                evidence_refs=record.evidence_refs,
                tested_condition=str(absence.tested_condition),
                limits=tuple(record.limitations or ()),
            ))
        else:
            untested += 1

        scope = classify_scope_reach(record, authorized_roots=authorized_roots)
        if scope.label == SCOPE_LABEL_OUT_OF_SCOPE_REFERENCE:
            out_of_scope += 1
            if scope.execution_authorized:
                execution_denied += 1   # never True by construction; guard is explicit

        hypothesis = classify_relevance_hypothesis(record)
        if hypothesis is not None:
            hypotheses += 1

        confirm = classify_confirm_evidence(
            record, live_executor_bound=live_executor_bound
        )
        if confirm is not None:
            confirms += 1
            confirm_integration = confirm.integration_status

        surface[record.observation_id] = _surface_authority(
            record, producer_kinds
        )

    record_refs: list[str] = []
    written = 0
    for decision in negative_decisions:
        status = record_store.put(decision)
        record_refs.append(decision.observation_id)
        if status == "WRITTEN":
            written += 1

    view = compliance_view(
        control_map,
        surface,
        framework_of_control=framework_of_control,
        control_inventory=control_inventory,
        testing_claims=testing_claims,
        attempt_commits=attempt_commits,
        record_store=record_store,
    )
    holes: list[str] = []
    status_parts = [
        f"{tested_not_observed} tested-not-observed",
        f"{untested} untested",
        f"{out_of_scope} out-of-scope",
        f"{hypotheses} hypothesis-flagged",
        f"{confirms} confirm-evidence classified",
    ]
    return TruthLedgerOutcome(
        terminal_state="COMPLETED",
        completion_extent=EXTENT_FULL if records else EXTENT_NONE,
        provider_started=bool(records),
        provider_interacted_with_target=False,
        record_count=written,
        record_refs=tuple(record_refs),
        tested_not_observed_count=tested_not_observed,
        untested_count=untested,
        negative_decision_count=written,
        out_of_scope_count=out_of_scope,
        execution_denied_count=execution_denied,
        hypothesis_count=hypotheses,
        confirm_classified=confirms,
        confirm_integration_status=confirm_integration,
        compliance_rows=len(view.rows),
        compliance_gaps=view.gaps,
        clean=not holes,
        status_message=", ".join(status_parts),
        compliance_view_result=view,
    )


def _surface_authority(
    record: ObservationRecord,
    producer_kinds: Mapping[str, str],
) -> str:
    """Surface claim ceiling for one source record (envelope + producer rules)."""
    from aegis.fabric.truth_state import (
        DECLARED_AUTHORITY_ENVELOPES,
        evaluate_claim,
    )

    envelope = DECLARED_AUTHORITY_ENVELOPES.get(
        record.operation_id, DECLARED_AUTHORITY_ENVELOPES.get(
            OPERATION_ID, "derived"
        )
    )
    source_authority = str(record.truth_authority_ceiling or "hypothesis").lower()
    if source_authority not in ("observed", "derived", "hypothesis"):
        source_authority = "hypothesis"
    return evaluate_claim(
        record_id=record.observation_id,
        source_authority=source_authority,
        declared_envelope=envelope,
        producer_kind=producer_kinds.get(record.operation_id),
    ).claim_authority


# ---------------------------------------------------------------------------
# 8. Certification subject (doc 07 §5)
# ---------------------------------------------------------------------------


def truth_ledger_certification_subject() -> dict[str, Any]:
    """Certification subject for OP-TRUTH-LEDGER (doc 07 §5)."""
    return {
        "capability_id": "CAP-TRUTH-STATE",
        "provider_id": "PROV-EXV-TRUTHLEDGER",
        "adapter_id": "ADP-TRUTH-LEDGER",
        "provider_version": "1.0.0",
        "adapter_version": "1.0.0",
        "normalizer_schema_version": "1.0.0",
        "operations": ["OP-TRUTH-LEDGER"],
        "authority_envelope": "derived",
        "conditions": [
            "Absence recorded as tested_not_observed under a bounded tested-condition limit, never as safety (TRUTH-6)",
            "Bounded-negative decisions persist with source evidence and tested-condition limits (REQ-CAP-044 / §6)",
            "Out-of-scope references keep captured authority; security state stays NOT_TESTED; never grant execution (TRUTH-9)",
            "Relevance hypotheses stay in a separate namespace, never auto-promoted to findings (TRUTH-3/4 XDOM-011)",
            "Compliance is a view over truth; EVIDENCE_GAP is explicit, never a manufactured finding (TRUTH-7)",
            "Confirmation evidence classified (TRUTH-5/11) by contract; the engine never executes confirm; live executor integration pending WAVE-3",
            "Sources immutable; only derived decision records persist (idempotent replay)",
        ],
        "exclusions": [
            "Never certifies individual findings — only capability/operation + envelope",
            "Never performs confirmation execution; no exploitation scope pulled into this phase",
        ],
    }


# ---------------------------------------------------------------------------
# 9. Registered capability contract (P17-05 §12.4)
# ---------------------------------------------------------------------------


def truth_ledger_capability_contract() -> CapabilityContract:
    """Registered contract for CAP-TRUTH-STATE / OP-TRUTH-LEDGER.

    One contract, declared under the capability id the conduit already dispatches
    to (§12.5): ``_CAPABILITY_BY_OP[OP-TRUTH-LEDGER]`` is ``CAP-TRUTH-STATE``, and
    the catalog is keyed by capability id, so a second identity for the same
    operation would be a duplicate registration rather than a second record.

    The profile states what this operation does and nothing more: it recomputes
    from stored session data (``A0``, ``OBSERVE``, zero egress), reads the
    session's source observations and its engagement scope record, and writes
    derived decision records - which is why ``data_sensitivity`` is ``MED`` and
    ``verification_op_class`` is ``REOBSERVE``: the condition is
    observation-derived and nothing is re-probed.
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
        operation_id=OPERATION_ID,
        input_contract=("SESSION_SOURCE_OBSERVATIONS", "ENGAGEMENT_SCOPE_RECORD"),
        action_profile=action_profile,
        resource_intensity="LOW",
        resource_budget_default={"timeout_s": 10.0},
        egress_policy="NEITHER",
        data_sensitivity="MED",
        verification_op_class="REOBSERVE",
    )
    return CapabilityContract(
        capability_id=CAPABILITY_ID,
        capability_name=CAPABILITY_NAME,
        domain=DOMAIN,
        answers_sq=(
            "SQ-COM-001",
            "SQ-COM-002",
            "SQ-COM-003",
            "SQ-COM-004",
            "SQ-COM-005",
            "SQ-COM-006",
            "SQ-COM-007",
            "SQ-COM-009",
            "SQ-COM-010",
        ),
        operations=(operation,),
    )


def compliance_view_capability_contract() -> CapabilityContract:
    """Registered contract for CAP-COM-VIEW / OP-COM-VIEW (P17-06).

    The atlas names the compliance view ``CAP-COM-VIEW``
    (``02_SECURITY_CAPABILITY_ATLAS.md:194``) and the nine ``SQ-COM-*`` records
    resolve to that id (``security_question_records_v1.yaml:760-769``). This
    contract gives the required identity to the *existing* implementation: the
    operation profile is the truth-ledger operation's (A0, OBSERVE, zero egress),
    and ``OP-COM-VIEW`` is dispatched by the conduit to the same
    ``_run_truth_ledger`` bridge (``capability_app.py``), so no engine is
    duplicated and ``OP-TRUTH-LEDGER`` keeps resolving to ``CAP-TRUTH-STATE``.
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
        operation_id=COMPLIANCE_VIEW_OPERATION_ID,
        input_contract=("SESSION_SOURCE_OBSERVATIONS", "ENGAGEMENT_SCOPE_RECORD"),
        action_profile=action_profile,
        resource_intensity="LOW",
        resource_budget_default={"timeout_s": 10.0},
        egress_policy="NEITHER",
        data_sensitivity="MED",
        verification_op_class="REOBSERVE",
    )
    return CapabilityContract(
        capability_id=COMPLIANCE_VIEW_CAPABILITY_ID,
        capability_name=COMPLIANCE_VIEW_CAPABILITY_NAME,
        domain=DOMAIN,
        answers_sq=COMPLIANCE_VIEW_ANSWERS_SQ,
        operations=(operation,),
    )
