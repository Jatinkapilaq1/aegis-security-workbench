"""CAP-AS-SCOPE-GUARD — Scope & coverage ledger engine (P3-07).

In-house, provider-contract-faithful passive engine (A0; stdlib-only) that
accounts for every discovered item against the authorized scope roots and emits
a coverage ledger with scanned/allowed/excluded ratios per scope. The ledger is
a POLICY_FACT record (governance/policy domain) that answers SQ-AS-010
(coverage ratio of discovered-vs-scanned surface per asset) and GAP-AS-002.

Operations (from atlas):
- audit_scope_ledger: produce the coverage ledger
- label_out_of_scope: tag items outside authorized roots
- report_coverage: emit the scanned/allowed/excluded ratio

Honest limitations:
- The engine does not discover items; it accounts for items provided by other
  engines (e.g., san_harvest discovered hosts, web_reflection discovered URLs).
- Scope labels are authoritative only within the fabric session; they do not
  confer authorization outside the fabric.
- A0 maturity: always AVAILABLE, no external binary or license exposure.
"""

from __future__ import annotations

import hashlib
import inspect
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping, Optional

from aegis.fabric.adapter import AdapterIdentity
from aegis.fabric.certification import (
    CERTIFICATION_UNBOUND,
    CertificationRecord,
    CertificationSubject,
)
from aegis.fabric.records import (
    CLASS_COVERAGE_FACT,
    CLASS_POLICY_FACT,
    CLASS_TARGET_OBSERVATION,
    EXECUTION_EVIDENCE_DERIVATION_RULE_ID,
    KIND_COULD_NOT_TEST,
    KIND_INCONCLUSIVE,
    KIND_POSITIVE,
    KIND_NEGATIVE,
    KIND_NOT_APPLICABLE,
    KIND_DENIED,
    MODE_AUTHORITATIVE_FABRIC,
    RECORD_COMMITMENT_DURABLE,
    EvidenceStore,
    ObservationRecord,
    RecordStore,
    derive_observation_id,
)
from aegis.fabric.types import KIND_RELEVANT_OUT_OF_SCOPE
from aegis.fabric.registry import (
    ActionProfile,
    CapabilityContract,
    Operation,
)
from aegis.fabric.types import EXTENT_FULL, EXTENT_NONE
from aegis.fabric.san_harvest import classify_scope, normalize_host

# ---------------------------------------------------------------------------
# 1. Constants
# ---------------------------------------------------------------------------

CAPABILITY_ID = "CAP-AS-SCOPE-GUARD"
CAPABILITY_NAME = "Scope & Coverage Guard"
OPERATION_ID = "OP-AS-SCOPE-LEDGER"
PROVIDER_ID = "PROV-AS-LEDGER"
ADAPTER_ID = "ADP-AS-LEDGER"
ADAPTER_VERSION = "1.0.0"
ADAPTER_SCHEMA_VERSION = "1.0.0"
NORMALIZER_SCHEMA_VERSION = "1.0.0"
PROVIDER_VERSION = "1.0.0"
DOMAIN = "GEN"

# P18-01 identity registration. The frozen records bind the OBS out-of-scope
# questions to CAP-GOV-SCOPE (doc 02 :202). That id is not implemented; the
# existing scope-ledger engine is. Registering CAP-GOV-SCOPE over the SAME engine
# reuses behaviour rather than duplicating it. answers_sq lists only the questions
# whose behaviour is demonstrated by an existing proving test (doc 18 §5.1);
# OBS-006/OBS-007 are recorded missing and deliberately excluded.
GOVERNANCE_SCOPE_CAPABILITY_ID = "CAP-GOV-SCOPE"
GOVERNANCE_SCOPE_CAPABILITY_NAME = "Scope & boundary governance"
GOVERNANCE_SCOPE_OPERATION_ID = "OP-GOV-SCOPE-LEDGER"
GOVERNANCE_SCOPE_ANSWERS_SQ = (
    "SQ-OBS-001",  # scope_ledger classify/label (test_out_of_scope_item)
    "SQ-OBS-002",  # AS_OUT_OF_SCOPE_LABEL / KIND_RELEVANT_OUT_OF_SCOPE records
    "SQ-OBS-003",  # truth_ledger.classify_scope_reach: NOT_TESTED (TRUTH-9)
    "SQ-OBS-004",  # execution_authorized never True; KIND_DENIED labels
    "SQ-OBS-008",  # P17-04 per-engagement scope record
)

RECORD_TYPE_SCOPE_LEDGER = "AS_SCOPE_LEDGER"
RECORD_TYPE_OUT_OF_SCOPE = "AS_OUT_OF_SCOPE_LABEL"
DETECTION_METHOD_STATIC = "STATIC_ANALYSIS"

TRUTH_CEILING_DOC = (
    "CAP-AS-SCOPE-GUARD truth ceiling (P3-07): POLICY_FACT records represent the "
    "scope coverage ledger derived from the authoritative scope configuration and "
    "discovered items; they are governance records, not target observations. "
    "Scope labels (in/out) are authoritative within the fabric session only."
)

# Scope label constants
SCOPE_LABEL_IN = "IN_SCOPE"
SCOPE_LABEL_OUT = "OUT_OF_SCOPE"
SCOPE_LABEL_DENIED = "DENIED"

# --- P18-04 (OBS-006): scope-owned blocked-attempt alerts -------------------
#
# The runtime never executes an out-of-scope action: truth_ledger.classify_scope_reach
# sets execution_authorized=False, and orchestration.py:779-842 blocks the run at
# target authorization. What it does establish, and record, is a BLOCKED ATTEMPT: a
# KIND_DENIED policy record whose reason is POLICY_REASON_TARGET_DENIED_AUTHORIZATION.
# An out-of-scope reference or a denied attempt does NOT, by itself, prove a
# scope-boundary breach. This slice therefore delivers a blocked-attempt ALERT (never a
# breach claim) over the EXISTING user-visible session event path (aegis.web.bus -> SSE);
# the operational alert router (aegis/observability/alert.py) is untouched, and OBS-006
# stays UNCREDITED.
SCOPE_ALERT_OPERATION_ID = "OP-GOV-SCOPE-BLOCKED-ATTEMPT-ALERT"
SCOPE_ALERT_EVENT_KIND = "scope:blocked_attempt"
SCOPE_ALERT_EVENT_CLASS = "blocked_attempt"
SCOPE_ALERT_AUTHORITY = "observed"  # AUTH O: observed, recorded facts only
SCOPE_ALERT_TITLE = "scope blocked-attempt alert"

# Delivery states (recorded vs delivered are tracked separately; failures are honest).
SCOPE_ALERT_DELIVERY_DELIVERED = "delivered"
SCOPE_ALERT_DELIVERY_NO_CONSUMER = "no_consumer"
SCOPE_ALERT_DELIVERY_REPLAY_SUPPRESSED = "replay_suppressed"

# The exact reason the runtime records on a blocked (target-authorization) attempt
# (orchestration.py:806). Resolved lazily to avoid an import-time cycle.
_TARGET_DENIED_AUTHORIZATION_FALLBACK = "TARGET_DENIED_AUTHORIZATION"

# --- P18-05 (OBS-007): CDN classification — third-party testing status unknown -----
#
# EXPLICIT DISTINCTION (do not soften): this operation is a CONDITIONAL CLASSIFICATION
# PROJECTION, not a working discovery feature. It (a) does NOT satisfy OBS-007, and (b) has
# NO populated input in a genuine run — the current producer disables the very field it
# reads, so a real run is honest-empty. It exists only to surface a recorded producer
# classification faithfully *if one ever appears*; it must never be presented as answering
# "which third-party components were pass-through proxied, not tested". The grounding pass
# in docs/fabric_phase_18_out_of_scope_dependency_status.md §16 records the producers this
# question actually requires.
#
# INSPECTION RESULT (recorded before the correction): the runtime does NOT establish the
# pass-through/proxied fact OBS-007 asks about. The httpx probe disables CDN lookup
# outright — ``-cdn=false`` (aegis/intel/engines.py:165 and the canonical adapter
# aegis/fabric/adapter.py:455), asserted by tests/test_engines.py and test_fabric_compat.py —
# so in a genuine run the JSON `cdn` key is never populated (every canonical/stand-in
# payload sets it to None: demo.py:143, standin_provider.py:81). Even if it were populated,
# a truthy `cdn` only carries the *producer's CDN classification*: it does NOT establish
# which third-party component carried the request, that the request only passed through it,
# or that the component was (or was not) tested.
#
# So this slice does NOT deliver a pass-through/coverage disclaimer and does NOT credit
# OBS-007. It only surfaces the recorded classification HONESTLY, as an INCONCLUSIVE
# observation: "a CDN classification was recorded; the third-party component's identity,
# pass-through role, and test status are all UNKNOWN". It asserts no test/coverage state
# (deliberately NOT COULD_NOT_TEST, which means AEGIS attempted and could not test — a
# real execution outcome — and NOT "not tested"; see normalized_observation §2 and
# engagement_contract §M).
CDN_CLASSIFICATION_OPERATION_ID = "OP-GOV-SCOPE-CDN-CLASSIFICATION"
RECORD_TYPE_CDN_CLASSIFICATION = "AS_CDN_CLASSIFICATION_OBSERVATION"
CDN_CLASSIFICATION_DERIVATION_RULE_ID = "GOV-CDN-CLASSIFICATION-1.0"
CDN_PAYLOAD_KEY = "cdn"
CDN_STATUS_UNKNOWN = "unknown"
CDN_COVERAGE_NOT_TESTED = "not_tested"
CDN_CLASSIFICATION_AUTHORITY = "observed"  # AUTH O: observed, recorded facts only

# --- P18-06 (OBS-006): scope-boundary event classification ---------------------
#
# P18-04 alerts BLOCKED ATTEMPTS (a recorded denial with no execution). This operation
# adds the previously-missing OTHER half and the explicit DISTINCTION the OBS-006 question
# needs: a blocked attempt vs an OBSERVED BOUNDARY CROSSING -- an action that actually
# executed against a target the applicable scope decision had denied. That can happen only
# in record-only mode, where a denied target still proceeds (targets.py:200). The classifier
# reads a per-attempt (execution_ref, execution_attempt_id) decision record persisted by
# orchestration.py (never the session's latest decision, handlers.py:81). A crossing requires
# POSITIVE evidence of TARGET-BOUND interaction; emitted stdout (provider_emitted_output) is
# never accepted as contact - only a response received from the requested endpoint
# (provider_target_contact) classifies a crossing. "Blocked" likewise requires a POSITIVE
# decision fact (executed is False), never an inference from a missing record. Anything else
# is UNKNOWN and REFUSES to assert "no breach" (TRUTH-6: absence of proof is not proof of
# safety). AUTH O (recorded facts only); never a finding; grants nothing; OBS-006 stays
# UNCREDITED.
BOUNDARY_EVENT_OPERATION_ID = "OP-GOV-SCOPE-BOUNDARY-EVENT"
BOUNDARY_EVENT_KIND = "scope:boundary_event"
BOUNDARY_EVENT_CLASS_BLOCKED = SCOPE_ALERT_EVENT_CLASS          # "blocked_attempt"
BOUNDARY_EVENT_CLASS_CROSSING = "observed_boundary_crossing"
BOUNDARY_EVENT_CLASS_UNKNOWN = "unknown"
BOUNDARY_EVENT_AUTHORITY = "observed"  # AUTH O: observed, recorded facts only
BOUNDARY_EVENT_TITLE = "scope boundary event"


# ---------------------------------------------------------------------------
# 2. Availability
# ---------------------------------------------------------------------------


def scope_ledger_availability() -> str:
    """Runtime availability of the in-house engine.

    The engine is stdlib-only, so availability is AVAILABLE whenever this
    module imports. The honest UNAVAILABLE path is exercised when input
    validation fails (yielding DENIED coverage facts).
    """
    return "AVAILABLE"


# ---------------------------------------------------------------------------
# 3. Provider + adapter identity and the registered capability contract
# ---------------------------------------------------------------------------


def provider_identity():
    """Provider identity binding (provider_contract §2) for PROV-AS-LEDGER."""
    from aegis.fabric.providers import (
        PROVIDER_KIND_TOOL,
        PROVIDER_TYPE_NATIVE,
        ProviderIdentity,
    )

    return ProviderIdentity(
        provider_id=PROVIDER_ID,
        provider_kind=PROVIDER_KIND_TOOL,
        provider_type=PROVIDER_TYPE_NATIVE,
        supported_operations=frozenset({OPERATION_ID}),
        capability_bindings=(CAPABILITY_ID,),
    )


# ---------------------------------------------------------------------------
# 3b. In-house engine: no external license posture (native)
# ---------------------------------------------------------------------------


def scope_ledger_adapter() -> AdapterIdentity:
    """Versioned adapter identity bound into the certification subject (FX-041)."""
    return AdapterIdentity(
        adapter_id=ADAPTER_ID,
        adapter_version=ADAPTER_VERSION,
        adapter_schema_version=ADAPTER_SCHEMA_VERSION,
        normalizer_schema_version=NORMALIZER_SCHEMA_VERSION,
        provider_bindings=(PROVIDER_ID,),
    )


def scope_guard_capability_contract() -> CapabilityContract:
    """Registered contract for CAP-AS-SCOPE-GUARD / OP-AS-SCOPE-LEDGER."""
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
        input_contract=("SCOPE_CONFIG", "DISCOVERED_ITEMS"),
        action_profile=action_profile,
        resource_intensity="LOW",
        resource_budget_default={"timeout_s": 10.0},
        egress_policy="NEITHER",
        data_sensitivity="LOW",
        verification_op_class="REPROBE",
    )
    return CapabilityContract(
        capability_id=CAPABILITY_ID,
        capability_name=CAPABILITY_NAME,
        domain=DOMAIN,
        answers_sq=("SQ-AS-010", "GAP-AS-002"),
        operations=(operation,),
    )


def governance_scope_capability_contract() -> CapabilityContract:
    """Registered contract for CAP-GOV-SCOPE / OP-GOV-SCOPE-LEDGER (P18-01).

    The atlas names ``CAP-GOV-SCOPE`` (``02_SECURITY_CAPABILITY_ATLAS.md:202``) and
    the out-of-scope records bind ``SQ-OBS-001..004,006..008`` to it
    (``security_question_records_v1.yaml:772-779``). This contract gives that id to
    the *existing* scope-ledger engine: ``OP-GOV-SCOPE-LEDGER`` is dispatched by the
    conduit to the same ``_run_scope_ledger`` bridge as ``OP-AS-SCOPE-LEDGER``, so no
    engine is duplicated and ``CAP-AS-SCOPE-GUARD`` keeps its binding.

    ``answers_sq`` is limited to the questions whose behaviour is demonstrated by an
    existing proving test (doc 18 §5.1). ``OBS-005`` (advisory) is bound to
    ``CAP-CTX-TWIN`` (P18-03). ``OBS-006`` (boundary breach) stays **UNCREDITED**:
    P18-04 adds ``OP-GOV-SCOPE-BLOCKED-ATTEMPT-ALERT`` and P18-06 adds
    ``OP-GOV-SCOPE-BOUNDARY-EVENT``, which distinguishes a *blocked attempt* from an
    executed *boundary crossing* and carries the applicable scope decision; but a breach
    conclusion also needs an authoritative definition of what counts as a breach and a
    recorded decision at action time, so the question is not answered. ``OBS-007``
    (pass-through proxied) stays **UNCREDITED**: P18-05 adds
    ``OP-GOV-SCOPE-CDN-CLASSIFICATION``, but that is only a **conditional
    classification projection**, not a discovery feature — it surfaces the producer's
    recorded CDN *classification* as an **inconclusive** observation (the third-party
    identity and pass-through role are unknown, and testing coverage is ``unknown`` unless
    coverage is complete for the engagement), and the current producer does not even
    populate its input, so a genuine run is honest-empty. It does not, and cannot,
    establish which third-party component was pass-through proxied and not tested.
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
        operation_id=GOVERNANCE_SCOPE_OPERATION_ID,
        input_contract=("SCOPE_CONFIG", "DISCOVERED_ITEMS"),
        action_profile=action_profile,
        resource_intensity="LOW",
        resource_budget_default={"timeout_s": 10.0},
        egress_policy="NEITHER",
        data_sensitivity="LOW",
        verification_op_class="REPROBE",
    )
    # P18-04 (OBS-006): a second operation on the SAME engine key delivers scope-owned
    # blocked-attempt alerts. It reads only recorded facts (AUTH O) and grants nothing;
    # OBS-006 (boundary breach) stays uncredited because a blocked attempt is not a breach.
    alert_operation = Operation(
        operation_id=SCOPE_ALERT_OPERATION_ID,
        input_contract=("SESSION_RECORDS",),
        action_profile=action_profile,
        resource_intensity="LOW",
        resource_budget_default={"timeout_s": 10.0},
        egress_policy="NEITHER",
        data_sensitivity="LOW",
        verification_op_class="REPROBE",
    )
    # P18-05 (OBS-007): a third operation on the SAME engine key is a CONDITIONAL
    # CLASSIFICATION PROJECTION, not a discovery feature. It surfaces the producer's recorded
    # CDN classification as an INCONCLUSIVE observation, reads only recorded observations
    # (AUTH O), asserts nothing about any third-party component, is never a finding, and
    # grants nothing; OBS-007 stays uncredited. Its input is not populated by the current
    # producer, so a genuine run is honest-empty (see §16 of the Phase-18 status document).
    cdn_operation = Operation(
        operation_id=CDN_CLASSIFICATION_OPERATION_ID,
        input_contract=("TARGET_OBSERVATIONS",),
        action_profile=action_profile,
        resource_intensity="LOW",
        resource_budget_default={"timeout_s": 10.0},
        egress_policy="NEITHER",
        data_sensitivity="LOW",
        verification_op_class="REPROBE",
    )
    # P18-06 (OBS-006): a fourth operation on the SAME engine key DISTINGUISHES a recorded
    # blocked attempt from an executed scope-boundary crossing. It reads only recorded facts
    # (AUTH O), labels a crossing ONLY when a recorded applicable scope decision denied the
    # executed target, returns UNKNOWN and refuses to assert "no breach" otherwise, is never
    # a finding, and grants nothing; OBS-006 stays uncredited.
    boundary_event_operation = Operation(
        operation_id=BOUNDARY_EVENT_OPERATION_ID,
        input_contract=("SESSION_RECORDS", "TARGET_OBSERVATIONS"),
        action_profile=action_profile,
        resource_intensity="LOW",
        resource_budget_default={"timeout_s": 10.0},
        egress_policy="NEITHER",
        data_sensitivity="LOW",
        verification_op_class="REPROBE",
    )
    return CapabilityContract(
        capability_id=GOVERNANCE_SCOPE_CAPABILITY_ID,
        capability_name=GOVERNANCE_SCOPE_CAPABILITY_NAME,
        domain=DOMAIN,
        answers_sq=GOVERNANCE_SCOPE_ANSWERS_SQ,
        operations=(operation, alert_operation, cdn_operation, boundary_event_operation),
    )


def _source_digest() -> Optional[str]:
    try:
        source = inspect.getsource(inspect.getmodule(_source_digest))
    except (OSError, TypeError):
        return None
    return hashlib.sha256(source.encode("utf-8")).hexdigest()


def _operation_contract_digest(contract: CapabilityContract) -> str:
    payload = json.dumps(
        contract.operations[0].to_dict(), sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _action_profile_digest(contract: CapabilityContract) -> str:
    payload = json.dumps(
        contract.operations[0].action_profile.to_dict(),
        sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _truth_ceiling_digest() -> str:
    return hashlib.sha256(TRUTH_CEILING_DOC.encode("utf-8")).hexdigest()


def scope_guard_certification_subject(
    contract: Optional[CapabilityContract] = None,
) -> CertificationSubject:
    """Frozen certification subject for CAP-AS-SCOPE-GUARD (doc 07 §5, FX-041/028)."""
    contract = contract or scope_guard_capability_contract()
    return CertificationSubject(
        capability_id=CAPABILITY_ID,
        provider_id=PROVIDER_ID,
        provider_version=PROVIDER_VERSION,
        adapter_id=ADAPTER_ID,
        adapter_version=ADAPTER_VERSION,
        operation_contract_digest=_operation_contract_digest(contract),
        action_profile_digest=_action_profile_digest(contract),
        truth_ceiling_digest=_truth_ceiling_digest(),
        capability_contract_schema_version="1.0.0",
        adapter_implementation_digest=_source_digest(),
        normalizer_schema_version=NORMALIZER_SCHEMA_VERSION,
    )


def scope_guard_int_record(
    cert_id: str,
    subject: Optional[CertificationSubject] = None,
) -> CertificationRecord:
    """Appendable INT-bound record for the ledger (status UNBOUND = not yet CERT)."""
    return CertificationRecord(
        cert_id=cert_id,
        subject=subject or scope_guard_certification_subject(),
        status=CERTIFICATION_UNBOUND,
    )


# ---------------------------------------------------------------------------
# 4. Scope accounting + record builders
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ScopeConfig:
    """Authorized scope configuration for the ledger."""
    in_scope_roots: tuple[str, ...]
    session_ref: str
    execution_ref: str
    execution_attempt_id: str
    process_boot_id: Optional[str] = None


@dataclass(frozen=True)
class DiscoveredItem:
    """A discovered item to be accounted against the scope."""
    item_id: str
    item_type: str
    target_ref: str
    metadata: Mapping[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            object.__setattr__(self, "metadata", {})


@dataclass(frozen=True)
class ScopeLedgerEntry:
    """A single entry in the scope ledger."""
    item_id: str
    item_type: str
    target_ref: str
    scope_label: str
    matched_root: Optional[str]
    metadata: Mapping[str, Any]


@dataclass(frozen=True)
class ScopeLedgerSummary:
    """Aggregate summary of the scope ledger."""
    total_items: int
    in_scope_count: int
    out_of_scope_count: int
    denied_count: int
    coverage_ratio: float


def _classify_item(item: DiscoveredItem, scope_config: ScopeConfig) -> ScopeLedgerEntry:
    """Classify a single discovered item against the authorized scope roots."""
    normalized = normalize_host(item.target_ref)
    in_scope, scope_root = classify_scope(normalized, scope_config.in_scope_roots)

    if not scope_config.in_scope_roots:
        scope_label = SCOPE_LABEL_DENIED
        matched_root = None
    elif in_scope:
        scope_label = SCOPE_LABEL_IN
        matched_root = scope_root
    else:
        scope_label = SCOPE_LABEL_OUT
        matched_root = scope_root

    return ScopeLedgerEntry(
        item_id=item.item_id,
        item_type=item.item_type,
        target_ref=normalized,
        scope_label=scope_label,
        matched_root=matched_root,
        metadata=item.metadata,
    )


def build_scope_ledger(
    discovered_items: tuple[DiscoveredItem, ...],
    scope_config: ScopeConfig,
) -> tuple[tuple[ScopeLedgerEntry, ...], ScopeLedgerSummary]:
    """Build the complete scope ledger and summary."""
    entries = tuple(_classify_item(item, scope_config) for item in discovered_items)

    total = len(entries)
    in_scope = sum(1 for e in entries if e.scope_label == SCOPE_LABEL_IN)
    out_of_scope = sum(1 for e in entries if e.scope_label == SCOPE_LABEL_OUT)
    denied = sum(1 for e in entries if e.scope_label == SCOPE_LABEL_DENIED)

    coverage_ratio = (in_scope / total) if total > 0 else 0.0

    summary = ScopeLedgerSummary(
        total_items=total,
        in_scope_count=in_scope,
        out_of_scope_count=out_of_scope,
        denied_count=denied,
        coverage_ratio=coverage_ratio,
    )

    return entries, summary


def _make_policy_fact_record(
    *,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    process_boot_id: Optional[str],
    capability_id: str,
    operation_id: str,
    provider_id: str,
    adapter_id: str,
    provider_version: str,
    adapter_version: str,
    normalizer_schema_version: str,
    semantic_payload: Mapping[str, Any],
    record_type: str,
    local_record_key: str,
    target_refs: tuple[str, ...] = (),
    scope_refs: tuple[str, ...] = (),
    record_kind: str = KIND_RELEVANT_OUT_OF_SCOPE,
) -> ObservationRecord:
    """Build a POLICY_FACT record with full provenance envelope."""
    observation_id = derive_observation_id(
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_class=CLASS_POLICY_FACT,
        record_kind=record_kind,
        producer_id=provider_id,
        producer_version=provider_version,
        local_record_key=local_record_key,
    )
    return ObservationRecord(
        observation_id=observation_id,
        record_class=CLASS_POLICY_FACT,
        record_kind=record_kind,
        observed_at_utc=datetime.now(timezone.utc),
        execution_mode=MODE_AUTHORITATIVE_FABRIC,
        capability_id=capability_id,
        operation_id=operation_id,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        session_ref=session_ref,
        commitment=RECORD_COMMITMENT_DURABLE,
        process_boot_id=process_boot_id,
        provider_id=provider_id,
        adapter_id=adapter_id,
        provider_version=provider_version,
        adapter_version=adapter_version,
        normalizer_schema_version=normalizer_schema_version,
        target_refs=target_refs,
        scope_refs=scope_refs,
        evidence_refs=(),
        polarity="POSITIVE",
        truth_authority_ceiling="RECORD",
        limitations=(
            "Scope labels are authoritative within the fabric session only; "
            "they do not confer authorization outside the fabric. "
            "The ledger accounts for provided items only; it does not discover."
        ),
        semantic_payload=dict(semantic_payload),
    )


def _make_coverage_fact_record(
    *,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    process_boot_id: Optional[str],
    capability_id: str,
    operation_id: str,
    provider_id: str,
    adapter_id: str,
    provider_version: str,
    adapter_version: str,
    normalizer_schema_version: str,
    reason: str,
    detail: str,
    local_record_key: str,
    target_refs: tuple[str, ...] = (),
    scope_refs: tuple[str, ...] = (),
) -> ObservationRecord:
    """Build a COVERAGE_FACT record for DENIED/COULD_NOT_TEST cases."""
    observation_id = derive_observation_id(
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_class=CLASS_COVERAGE_FACT,
        record_kind=KIND_COULD_NOT_TEST,
        producer_id=provider_id,
        producer_version=provider_version,
        local_record_key=local_record_key,
    )
    return ObservationRecord(
        observation_id=observation_id,
        record_class=CLASS_COVERAGE_FACT,
        record_kind=KIND_COULD_NOT_TEST,
        observed_at_utc=datetime.now(timezone.utc),
        execution_mode=MODE_AUTHORITATIVE_FABRIC,
        capability_id=capability_id,
        operation_id=operation_id,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        session_ref=session_ref,
        commitment=RECORD_COMMITMENT_DURABLE,
        process_boot_id=process_boot_id,
        provider_id=provider_id,
        adapter_id=adapter_id,
        provider_version=provider_version,
        adapter_version=adapter_version,
        normalizer_schema_version=normalizer_schema_version,
        target_refs=target_refs,
        scope_refs=scope_refs,
        evidence_refs=(),
        polarity="POSITIVE",
        truth_authority_ceiling="RECORD",
        limitations=(
            "This is a coverage fact; the operation could not produce a ledger "
            "due to the stated reason."
        ),
        semantic_payload={"reason": reason, "detail": detail},
    )


# ---------------------------------------------------------------------------
# 5. Outcome + engine entry point
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ScopeLedgerOutcome:
    """Result of one scope ledger generation attempt."""

    terminal_state: str
    completion_extent: str
    provider_started: bool
    provider_interacted_with_target: bool
    target: str
    availability: str
    provider_version: Optional[str] = None
    record_count: int = 0
    scope_label: Optional[str] = None
    records: tuple[ObservationRecord, ...] = ()
    record_refs: tuple[str, ...] = ()
    evidence_ref: Optional[str] = None
    status_message: Optional[str] = None


def generate_scope_ledger(
    *,
    discovered_items: tuple[DiscoveredItem, ...],
    in_scope_roots: tuple[str, ...] = (),
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    process_boot_id: Optional[str] = None,
    record_store: Optional[RecordStore] = None,
    evidence_store: Optional[EvidenceStore] = None,
) -> ScopeLedgerOutcome:
    """Execute OP-AS-SCOPE-LEDGER for a set of discovered items.

    Builds a scope coverage ledger accounting for every discovered item against
    the authorized scope roots. Produces:
    - One POLICY_FACT record of type AS_SCOPE_LEDGER with the full ledger
    - Optional POLICY_FACT records of type AS_OUT_OF_SCOPE_LABEL for items
      classified as OUT_OF_SCOPE
    - COVERAGE_FACT records for DENIED cases (no scope roots configured)
    """
    if not in_scope_roots:
        coverage = _make_coverage_fact_record(
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            process_boot_id=process_boot_id,
            capability_id=CAPABILITY_ID,
            operation_id=OPERATION_ID,
            provider_id=PROVIDER_ID,
            adapter_id=ADAPTER_ID,
            provider_version=PROVIDER_VERSION,
            adapter_version=ADAPTER_VERSION,
            normalizer_schema_version=NORMALIZER_SCHEMA_VERSION,
            reason="no-scope-roots",
            detail="no authorized scope roots provided; scope accounting cannot proceed",
            local_record_key=f"coverage:no-scope-roots:{execution_attempt_id}",
        )
        if record_store is not None:
            record_store.put(coverage)
        return ScopeLedgerOutcome(
            terminal_state="DENIED",
            completion_extent=EXTENT_NONE,
            provider_started=False,
            provider_interacted_with_target=False,
            target="scope-ledger",
            availability=scope_ledger_availability(),
            status_message="no authorized scope roots provided",
            records=(coverage,),
            record_refs=(coverage.observation_id,),
        )

    scope_config = ScopeConfig(
        in_scope_roots=in_scope_roots,
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        process_boot_id=process_boot_id,
    )

    entries, summary = build_scope_ledger(discovered_items, scope_config)

    # Build the main ledger POLICY_FACT record
    ledger_payload: dict[str, Any] = {
        "record_type": RECORD_TYPE_SCOPE_LEDGER,
        "summary": {
            "total_items": summary.total_items,
            "in_scope_count": summary.in_scope_count,
            "out_of_scope_count": summary.out_of_scope_count,
            "denied_count": summary.denied_count,
            "coverage_ratio": summary.coverage_ratio,
        },
        "entries": [
            {
                "item_id": e.item_id,
                "item_type": e.item_type,
                "target_ref": e.target_ref,
                "scope_label": e.scope_label,
                "matched_root": e.matched_root,
                "metadata": dict(e.metadata),
            }
            for e in entries
        ],
        "in_scope_roots": list(in_scope_roots),
        "detection_method": DETECTION_METHOD_STATIC,
    }

    ledger_record = _make_policy_fact_record(
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        process_boot_id=process_boot_id,
        capability_id=CAPABILITY_ID,
        operation_id=OPERATION_ID,
        provider_id=PROVIDER_ID,
        adapter_id=ADAPTER_ID,
        provider_version=PROVIDER_VERSION,
        adapter_version=ADAPTER_VERSION,
        normalizer_schema_version=NORMALIZER_SCHEMA_VERSION,
        semantic_payload=ledger_payload,
        record_type=RECORD_TYPE_SCOPE_LEDGER,
        local_record_key=f"scope-ledger:{execution_attempt_id}",
        scope_refs=in_scope_roots,
    )

    records = [ledger_record]
    record_refs = [ledger_record.observation_id]

    # Add OUT_OF_SCOPE label records for items classified as such
    for entry in entries:
        if entry.scope_label == SCOPE_LABEL_OUT:
            oos_payload: dict[str, Any] = {
                "record_type": RECORD_TYPE_OUT_OF_SCOPE,
                "item_id": entry.item_id,
                "item_type": entry.item_type,
                "target_ref": entry.target_ref,
                "scope_label": entry.scope_label,
                "matched_root": entry.matched_root,
                "metadata": dict(entry.metadata),
            }
            oos_record = _make_policy_fact_record(
                session_ref=session_ref,
                execution_ref=execution_ref,
                execution_attempt_id=execution_attempt_id,
                process_boot_id=process_boot_id,
                capability_id=CAPABILITY_ID,
                operation_id=OPERATION_ID,
                provider_id=PROVIDER_ID,
                adapter_id=ADAPTER_ID,
                provider_version=PROVIDER_VERSION,
                adapter_version=ADAPTER_VERSION,
                normalizer_schema_version=NORMALIZER_SCHEMA_VERSION,
                semantic_payload=oos_payload,
                record_type=RECORD_TYPE_OUT_OF_SCOPE,
                local_record_key=f"oos:{entry.item_id}:{execution_attempt_id}",
                target_refs=(entry.target_ref,),
                scope_refs=in_scope_roots,
                record_kind=KIND_DENIED,
            )
            records.append(oos_record)
            record_refs.append(oos_record.observation_id)

    if record_store is not None:
        for record in records:
            record_store.put(record)

    return ScopeLedgerOutcome(
        terminal_state="COMPLETED",
        completion_extent=EXTENT_FULL,
        provider_started=True,
        provider_interacted_with_target=True,
        target="scope-ledger",
        availability=scope_ledger_availability(),
        provider_version=PROVIDER_VERSION,
        record_count=len(records),
        records=tuple(records),
        record_refs=tuple(record_refs),
        evidence_ref=None,
    )


# ---------------------------------------------------------------------------
# 6. Scope-owned blocked-attempt alerts (P18-04, OBS-006)
# ---------------------------------------------------------------------------


def _target_denied_authorization_reason() -> str:
    """The reason the runtime records on a blocked target-authorization attempt.

    Resolved from ``orchestration`` lazily (import-cycle safety) with a literal
    fallback so this module never fails to import.
    """
    try:
        from aegis.fabric.orchestration import (
            POLICY_REASON_TARGET_DENIED_AUTHORIZATION,
        )
        return POLICY_REASON_TARGET_DENIED_AUTHORIZATION
    except Exception:
        return _TARGET_DENIED_AUTHORIZATION_FALLBACK


def scope_blocked_attempt_alert_id(session_ref: str, source_record_ref: str) -> str:
    """Deterministic alert id: replaying the same blocked attempt yields the same id."""
    digest = hashlib.sha256(
        f"{session_ref}|{source_record_ref}".encode("utf-8")
    ).hexdigest()
    return f"scope-alert:{digest[:32]}"


@dataclass(frozen=True)
class ScopeBlockedAttemptAlert:
    """One scope-owned blocked-attempt alert (P18-04, OBS-006, AUTH O).

    An out-of-scope reference or a denied attempt does not, by itself, prove a
    scope-boundary breach — the runtime records a BLOCKED ATTEMPT only. This alert
    therefore asserts a blocked attempt, never a breach, and grants nothing:
    ``grants_permission``/``expands_scope`` are false and ``execution_authorization``
    is ``"none"``. ``recorded`` and ``delivered`` are independent and honest: an alert
    with no live consumer is recorded but not delivered.
    """

    alert_id: str
    source_record_ref: str
    session_ref: str
    event_class: str
    authority: str
    recorded: bool
    delivered: bool
    delivery_status: str
    reason: str
    message: str
    grants_permission: bool = False
    expands_scope: bool = False
    execution_authorization: str = "none"


@dataclass(frozen=True)
class ScopeBlockedAttemptAlertOutcome:
    """Result of one blocked-attempt alert projection (a read: nothing written)."""

    terminal_state: str
    completion_extent: str
    provider_started: bool
    provider_interacted_with_target: bool
    target: str
    availability: str
    provider_version: Optional[str] = None
    record_count: int = 0
    record_refs: tuple[str, ...] = ()
    alerts: tuple[ScopeBlockedAttemptAlert, ...] = ()
    delivered_count: int = 0
    suppressed_count: int = 0
    undelivered_count: int = 0
    status_message: Optional[str] = None


def _blocked_attempt_alert_message(session_ref: str, record_ref: str) -> str:
    return (
        f"{SCOPE_ALERT_TITLE}: a blocked attempt was recorded for session "
        f"{session_ref} (source record {record_ref}); the run was BLOCKED by target "
        f"authorization. This is a blocked attempt, NOT a proven scope-boundary "
        f"breach; it grants no execution authority and expands no scope."
    )


def _scope_alert_event(
    *,
    alert_id: str,
    record: ObservationRecord,
    session_ref: str,
    execution_ref: str,
    reason: str,
    message: str,
    delivery_status: str,
    event_class: str = SCOPE_ALERT_EVENT_CLASS,
) -> dict[str, Any]:
    return {
        "kind": SCOPE_ALERT_EVENT_KIND,
        "text": message,
        "ts": datetime.now(timezone.utc).timestamp(),
        "alert_id": alert_id,
        "source_record_ref": record.observation_id,
        "session_ref": session_ref,
        "event_class": event_class,
        "authority": SCOPE_ALERT_AUTHORITY,
        "recorded": True,
        "delivered": delivery_status == SCOPE_ALERT_DELIVERY_DELIVERED,
        "delivery_status": delivery_status,
        "grants_permission": False,
        "expands_scope": False,
        "execution_authorization": "none",
        "reason": reason,
        "message": message,
        "execution_ref": execution_ref,
    }


def generate_scope_blocked_attempt_alerts(
    *,
    record_store: Optional[RecordStore],
    session_ref: str,
    session: Any = None,
    execution_ref: str = "",
    execution_attempt_id: str = "",
) -> ScopeBlockedAttemptAlertOutcome:
    """Project recorded blocked attempts into scope-owned, user-visible alerts.

    Reads ONLY the recorded blocked attempts (``KIND_DENIED`` policy records whose
    ``reason`` is ``POLICY_REASON_TARGET_DENIED_AUTHORIZATION``) from ``record_store``
    — AUTH O, observed facts only, no probing and no new target contact. One alert is
    built per blocked attempt (deterministic ``alert_id``), deduped against the session
    events already streamed (a replay adds no duplicate), and delivered through the
    EXISTING session event hook (``session._append``) the bus projects. With no live
    consumer the alert is still recorded but honestly ``delivered=False``. The alert
    claims a blocked attempt, never a breach, and grants no authority.
    """
    reason_value = _target_denied_authorization_reason()
    records = record_store.records() if record_store is not None else ()
    blocked = sorted(
        (
            r for r in records
            if getattr(r, "record_kind", None) == KIND_DENIED
            and isinstance(getattr(r, "semantic_payload", None), Mapping)
            and r.semantic_payload.get("reason") == reason_value
        ),
        key=lambda r: r.observation_id,
    )

    already: set[str] = set()
    if session is not None:
        try:
            for ev in getattr(session, "events", ()) or ():
                if ev.get("kind") == SCOPE_ALERT_EVENT_KIND and ev.get("alert_id"):
                    already.add(ev["alert_id"])
        except Exception:
            already = set()

    can_deliver = session is not None and hasattr(session, "_append")
    alerts: list[ScopeBlockedAttemptAlert] = []
    delivered = suppressed = undelivered = 0

    for record in blocked:
        alert_id = scope_blocked_attempt_alert_id(session_ref, record.observation_id)
        message = _blocked_attempt_alert_message(session_ref, record.observation_id)

        if alert_id in already:
            alerts.append(ScopeBlockedAttemptAlert(
                alert_id=alert_id,
                source_record_ref=record.observation_id,
                session_ref=session_ref,
                event_class=SCOPE_ALERT_EVENT_CLASS,
                authority=SCOPE_ALERT_AUTHORITY,
                recorded=True,
                delivered=False,
                delivery_status=SCOPE_ALERT_DELIVERY_REPLAY_SUPPRESSED,
                reason=reason_value,
                message=message,
            ))
            suppressed += 1
            continue

        delivered_ok = False
        status = SCOPE_ALERT_DELIVERY_NO_CONSUMER
        if can_deliver:
            try:
                session._append(_scope_alert_event(
                    alert_id=alert_id,
                    record=record,
                    session_ref=session_ref,
                    execution_ref=execution_ref,
                    reason=reason_value,
                    message=message,
                    delivery_status=SCOPE_ALERT_DELIVERY_DELIVERED,
                ))
                delivered_ok = True
                status = SCOPE_ALERT_DELIVERY_DELIVERED
                already.add(alert_id)
            except Exception:
                delivered_ok = False
                status = SCOPE_ALERT_DELIVERY_NO_CONSUMER

        if delivered_ok:
            delivered += 1
        else:
            undelivered += 1
        alerts.append(ScopeBlockedAttemptAlert(
            alert_id=alert_id,
            source_record_ref=record.observation_id,
            session_ref=session_ref,
            event_class=SCOPE_ALERT_EVENT_CLASS,
            authority=SCOPE_ALERT_AUTHORITY,
            recorded=True,
            delivered=delivered_ok,
            delivery_status=status,
            reason=reason_value,
            message=message,
        ))

    return ScopeBlockedAttemptAlertOutcome(
        terminal_state="COMPLETED",
        completion_extent=EXTENT_FULL,
        provider_started=False,
        provider_interacted_with_target=False,
        target="scope-alert",
        availability=scope_ledger_availability(),
        provider_version=PROVIDER_VERSION,
        record_count=len(blocked),
        record_refs=(),
        alerts=tuple(alerts),
        delivered_count=delivered,
        suppressed_count=suppressed,
        undelivered_count=undelivered,
        status_message=None if blocked else "no blocked attempts recorded",
    )


# ---------------------------------------------------------------------------
# 7. CDN classification — third-party testing status unknown (P18-05, OBS-007)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CdnClassification:
    """A producer ``cdn`` classification recorded for one observed target.

    This is the producer's classification ONLY. It does NOT establish which third-party
    component carried the request, that the component was only passed through, or that
    the component was tested / not tested. Those are all UNKNOWN. Never a finding.

    ROLE vs COVERAGE (independent claims). ``intermediary_role`` / ``pass_through_only``
    name the intermediary's role; ``testing_coverage`` names its test coverage. Today both
    are UNKNOWN: no role/identity producer exists, and ``not_tested`` is NOT derivable.
    ``testing_coverage`` may be ``not_tested`` ONLY when BOTH hold: (a) bounded runtime
    coverage is complete for the stated engagement — ``coverage_complete_for_engagement``,
    which originates from the runtime's recorded coverage (never a caller boolean), and
    (b) the IDENTIFIED component's own test history shows it was not tested. Complete
    coverage alone is insufficient, so the field stays UNKNOWN. It is never a finding.
    """
    target_ref: str               # observed host the classification was recorded for
    source_record_ref: str        # the observation id that recorded the classification
    cdn_signal: Any               # the recorded (raw) producer classification value
    third_party_identity: str = CDN_STATUS_UNKNOWN
    pass_through_only: str = CDN_STATUS_UNKNOWN
    intermediary_role: str = CDN_STATUS_UNKNOWN
    testing_coverage: str = CDN_STATUS_UNKNOWN
    coverage_complete_for_engagement: bool = False
    authority: str = CDN_CLASSIFICATION_AUTHORITY
    never_a_finding: bool = True
    grants_permission: bool = False
    expands_scope: bool = False
    execution_authorization: str = "none"


@dataclass(frozen=True)
class CdnClassificationOutcome:
    """Outcome of the CDN-classification read (a read + inconclusive observations)."""
    terminal_state: str
    completion_extent: str
    provider_started: bool
    provider_interacted_with_target: bool
    target: str
    availability: str
    provider_version: Optional[str] = None
    classification_count: int = 0
    classifications: tuple[CdnClassification, ...] = ()
    record_refs: tuple[str, ...] = ()
    status_message: Optional[str] = None


def _cdn_classification_signal(payload: Any) -> Optional[Any]:
    """The recorded producer ``cdn`` classification value, or None.

    A truthy value (``True`` or a name string) is the producer's CDN classification;
    ``None``/``False``/empty/``"false"`` mark none. A classification is NOT evidence of a
    third-party component, its pass-through role, or its testing status.
    """
    if not isinstance(payload, Mapping):
        return None
    value = payload.get(CDN_PAYLOAD_KEY)
    if value is None or value is False:
        return None
    if isinstance(value, str) and value.strip().lower() in ("", "false", "none", "null"):
        return None
    return value


def _observed_target_ref(record: ObservationRecord) -> str:
    refs = getattr(record, "target_refs", ()) or ()
    if refs:
        return str(refs[0])
    payload = getattr(record, "semantic_payload", None)
    if isinstance(payload, Mapping):
        for key in ("url", "input", "target_ref"):
            value = payload.get(key)
            if value:
                return str(value)
    return ""


def _engagement_coverage_is_complete(records: Any) -> bool:
    """Whether the runtime recorded bounded coverage COMPLETE for the engagement.

    ``coverage_complete_for_engagement`` MUST originate from the runtime's recorded,
    bounded per-engagement coverage — never a caller-supplied boolean (that would recreate
    a boolean-trust defect). The runtime records no per-engagement coverage completeness
    (no producer), so this is always ``False`` today; the bounded-coverage producer is the
    gap recorded in §16.2 of the Phase-18 status document.
    """
    return False


def _cdn_testing_coverage(
    *, coverage_complete: bool, component_tested: Optional[bool]
) -> str:
    """The testing-coverage state; ``not_tested`` needs BOTH conditions, else ``unknown``.

    ``not_tested`` requires (a) bounded runtime coverage COMPLETE for the stated engagement
    AND (b) the IDENTIFIED component's recorded test history showing it was NOT tested.
    Neither producer exists, so this is always ``unknown`` today. Complete coverage ALONE
    can never license ``not_tested`` — a missing test record is not a test result.
    """
    if coverage_complete and component_tested is False:
        return CDN_COVERAGE_NOT_TESTED
    return CDN_STATUS_UNKNOWN


def _make_cdn_classification_record(
    *,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    process_boot_id: Optional[str],
    source: ObservationRecord,
    classification: CdnClassification,
    local_record_key: str,
    target_refs: tuple[str, ...] = (),
    evidence_refs: tuple[str, ...] = (),
) -> ObservationRecord:
    """Build an INCONCLUSIVE CDN-classification observation derived from ``source``.

    Deliberately NOT a COVERAGE_FACT: the record asserts no coverage/test state. It is an
    inconclusive target observation that only names the recorded classification and marks
    the third-party identity / pass-through role / testing status UNKNOWN.
    """
    observation_id = derive_observation_id(
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=KIND_INCONCLUSIVE,
        producer_id=PROVIDER_ID,
        producer_version=PROVIDER_VERSION,
        local_record_key=local_record_key,
    )
    return ObservationRecord(
        observation_id=observation_id,
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=KIND_INCONCLUSIVE,
        observed_at_utc=datetime.now(timezone.utc),
        execution_mode=MODE_AUTHORITATIVE_FABRIC,
        capability_id=CAPABILITY_ID,
        operation_id=CDN_CLASSIFICATION_OPERATION_ID,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        session_ref=session_ref,
        commitment=RECORD_COMMITMENT_DURABLE,
        process_boot_id=process_boot_id,
        provider_id=PROVIDER_ID,
        adapter_id=ADAPTER_ID,
        provider_version=PROVIDER_VERSION,
        adapter_version=ADAPTER_VERSION,
        normalizer_schema_version=NORMALIZER_SCHEMA_VERSION,
        target_refs=target_refs,
        evidence_refs=evidence_refs,
        derivation_rule_id=CDN_CLASSIFICATION_DERIVATION_RULE_ID,
        input_refs=(source.observation_id,),
        truth_authority_ceiling="RECORD",
        limitations=(
            "Inconclusive CDN-classification observation: the producer recorded a CDN "
            "classification for this target. That classification does NOT establish which "
            "third-party component carried the request, that the component was only passed "
            "through, or whether it was tested. The third-party identity, pass-through "
            "role, and testing coverage are UNKNOWN. ``not_tested`` is never licensed: it "
            "would need bounded coverage complete for the stated engagement AND the "
            "identified component's test history showing no test — neither is produced. "
            "Never a finding; grants nothing."
        ),
        semantic_payload={
            "record_type": RECORD_TYPE_CDN_CLASSIFICATION,
            "asserts": "cdn_classification_detected_third_party_status_unknown",
            "cdn_classification": classification.cdn_signal,
            "third_party_identity": classification.third_party_identity,
            "pass_through_only": classification.pass_through_only,
            "intermediary_role": classification.intermediary_role,
            "testing_coverage": classification.testing_coverage,
            "coverage_complete_for_engagement": classification.coverage_complete_for_engagement,
            "source_record_ref": source.observation_id,
            "never_a_finding": True,
            "grants_permission": False,
            "expands_scope": False,
            "execution_authorization": "none",
        },
    )


def generate_cdn_classification(
    *,
    record_store: Optional[RecordStore],
    session_ref: str,
    execution_ref: str = "",
    execution_attempt_id: str = "",
    process_boot_id: Optional[str] = None,
) -> CdnClassificationOutcome:
    """Conditional classification projection — NOT a working discovery feature.

    This does NOT answer ``OBS-007``. It is a conditional projection: it surfaces a recorded
    producer classification *if and only if one is present*, and the current producer does
    not populate its input (the httpx probe runs ``-cdn=false``; see the block above). In a
    genuine run it is therefore honest-empty. Do not describe it as discovering third-party
    intermediaries — §16 of the Phase-18 status document records the producers that would
    actually be required.

    Reads ONLY the recorded ``CLASS_TARGET_OBSERVATION`` records whose payload carries a
    truthy producer ``cdn`` classification (AUTH O -- recorded facts only, no probing, no
    target contact). For each, it emits one INCONCLUSIVE derived observation that names the
    recorded classification and marks the third-party identity, pass-through role, and
    testing coverage UNKNOWN.

    ROLE vs COVERAGE (the separation §16.2 records): the intermediary's role and its testing
    coverage are independent claims. ``testing_coverage`` is ``not_tested`` ONLY when (a)
    bounded coverage is COMPLETE for the stated engagement — derived from the runtime's
    records, never a caller boolean — AND (b) the IDENTIFIED component's test history shows
    it was not tested. Neither producer exists, so it stays ``unknown``: complete coverage
    ALONE can never license ``not_tested``, and a missing test record is not a test result.
    It asserts no coverage/test state, is never a finding, and grants nothing. With nothing
    recorded it is honest-empty.
    """
    records = record_store.records() if record_store is not None else ()
    observations = sorted(
        (r for r in records if getattr(r, "record_class", None) == CLASS_TARGET_OBSERVATION),
        key=lambda r: r.observation_id,
    )

    coverage_complete = _engagement_coverage_is_complete(records)
    testing_coverage = _cdn_testing_coverage(
        coverage_complete=coverage_complete, component_tested=None
    )
    classifications: list[CdnClassification] = []
    emitted: list[ObservationRecord] = []
    for record in observations:
        signal = _cdn_classification_signal(getattr(record, "semantic_payload", None))
        if signal is None:
            continue
        classification = CdnClassification(
            target_ref=_observed_target_ref(record),
            source_record_ref=record.observation_id,
            cdn_signal=signal,
            intermediary_role=CDN_STATUS_UNKNOWN,
            testing_coverage=testing_coverage,
            coverage_complete_for_engagement=coverage_complete,
        )
        classifications.append(classification)
        emitted.append(_make_cdn_classification_record(
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            process_boot_id=process_boot_id,
            source=record,
            classification=classification,
            local_record_key=f"cdn-classification:{record.observation_id}",
            target_refs=tuple(getattr(record, "target_refs", ()) or ()),
            evidence_refs=tuple(getattr(record, "evidence_refs", ()) or ()),
        ))

    if record_store is not None:
        for record in emitted:
            record_store.put(record)

    return CdnClassificationOutcome(
        terminal_state="COMPLETED",
        completion_extent=EXTENT_FULL,
        provider_started=True,
        provider_interacted_with_target=False,
        target="cdn-classification",
        availability=scope_ledger_availability(),
        provider_version=PROVIDER_VERSION,
        classification_count=len(classifications),
        classifications=tuple(classifications),
        record_refs=tuple(r.observation_id for r in emitted),
        status_message=(
            None if classifications else "no cdn classification recorded"
        ),
    )


# ---------------------------------------------------------------------------
# 8. Scope-boundary event classification (P18-06, OBS-006)
# ---------------------------------------------------------------------------


# 8. Scope-boundary classification (P18-06, OBS-006)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ScopeBoundaryEvent:
    """One classified scope-boundary record (P18-06, OBS-006, AUTH O).

    ``event_class`` is exactly one of ``blocked_attempt`` (a recorded denial with NO
    execution -- supported), ``observed_boundary_crossing`` (a recorded denial that
    proceeded to execution AND positive ``provider_target_contact`` for the same
    attempt -- the reserved crossing, now reachable from the runtime's own facts), or
    ``unknown`` (an executed action present, but neither the per-attempt applicable
    scope decision nor runtime execution evidence is recorded, so no breach can be
    established). Never a finding; grants nothing. ``applicable_scope_decision`` is the
    recorded per-attempt governing decision when one exists, else None.
    """

    event_class: str
    source_record_ref: str
    session_ref: str
    target_ref: str
    applicable_scope_decision: Optional[str]
    authority: str = BOUNDARY_EVENT_AUTHORITY
    recorded: bool = True
    message: str = ""
    never_a_finding: bool = True
    grants_permission: bool = False
    expands_scope: bool = False
    execution_authorization: str = "none"


@dataclass(frozen=True)
class ScopeBoundaryEventOutcome:
    """Result of one boundary classification (a read; nothing is delivered)."""

    terminal_state: str
    completion_extent: str
    provider_started: bool
    provider_interacted_with_target: bool
    target: str
    availability: str
    provider_version: Optional[str] = None
    blocked_attempt_count: int = 0
    crossing_count: int = 0  # recorded deny-then-contact crossings (reserved class, now reachable)
    unknown_count: int = 0
    events: tuple[ScopeBoundaryEvent, ...] = ()
    refused_assertion: bool = False
    status_message: Optional[str] = None


def _boundary_event_message(event_class: str, session_ref: str, record_ref: str) -> str:
    if event_class == BOUNDARY_EVENT_CLASS_BLOCKED:
        return (
            f"{BOUNDARY_EVENT_TITLE}: a denial was recorded for session {session_ref} "
            f"(source record {record_ref}); the run was BLOCKED and did not execute. This "
            f"is a blocked attempt, not a crossing; never a finding, grants nothing."
        )
    if event_class == BOUNDARY_EVENT_CLASS_CROSSING:
        return (
            f"{BOUNDARY_EVENT_TITLE}: an executed action was recorded for session "
            f"{session_ref} (source record {record_ref}) whose applicable per-attempt scope "
            f"decision DENIED that target and whose runtime evidence positively records "
            f"TARGET-BOUND interaction. This is a recorded boundary crossing; "
            f"never a finding, grants nothing."
        )
    return (
        f"{BOUNDARY_EVENT_TITLE}: an executed action was recorded for session {session_ref} "
        f"(source record {record_ref}), but no linked per-attempt scope decision and runtime "
        f"execution evidence establish a crossing. Classified unknown; never a finding, "
        f"grants nothing."
    )


def _attempt_key(record: ObservationRecord) -> tuple[str, str]:
    return (
        getattr(record, "execution_ref", "") or "",
        getattr(record, "execution_attempt_id", "") or "",
    )


def _evidence_target_bound_interaction(record: ObservationRecord) -> bool:
    """True only when the evidence POSITIVELY records target-bound interaction.

    The runtime producer (``orchestration._build_execution_evidence_record``) sets
    ``provider_target_contact`` true **only** when the provider received an HTTP
    response from the requested target's ``(host, port)``. Emitted stdout
    (``provider_emitted_output``) and a launched process are never contact, so
    this reads the one positive, target-bound fact and nothing weaker.
    """
    payload = getattr(record, "semantic_payload", None)
    if not isinstance(payload, Mapping):
        return False
    return bool(payload.get("provider_target_contact"))


def _decision_executed(record: ObservationRecord) -> bool:
    """Whether the per-attempt decision POSITIVELY records that it proceeded to
    execution (record-only mode). Absent/False means it was stopped at
    authorization - a proven blocked attempt, never an inference from absence."""
    payload = getattr(record, "semantic_payload", None)
    if isinstance(payload, Mapping):
        return bool(payload.get("executed"))
    return False


def deliver_scope_boundary_crossings(
    *,
    record_store: Optional[RecordStore],
    outcome: "ScopeBoundaryEventOutcome",
    session_ref: str,
    session: Any = None,
    execution_ref: str = "",
) -> tuple["ScopeBoundaryEvent", ...]:
    """Deliver recorded CROSSINGS through the EXISTING scope-owned alert path (P18-06).

    Reuses the P18-04 scope-owned alert event (``_scope_alert_event`` / the
    registered ``scope:blocked_attempt`` session kind → bus → SSE) rather than a
    new event type. Only ``observed_boundary_crossing`` events are delivered;
    blocked attempts and unknowns are never delivered here. With no live consumer
    nothing is delivered (honest). Never a finding; grants nothing; AUTH O.
    """
    crossings = tuple(
        ev for ev in outcome.events
        if ev.event_class == BOUNDARY_EVENT_CLASS_CROSSING
    )
    if not crossings or session is None or not hasattr(session, "_append"):
        return crossings
    by_id = {}
    if record_store is not None:
        by_id = {r.observation_id: r for r in record_store.records()}
    already: set[str] = set()
    try:
        for ev in getattr(session, "events", ()) or ():
            if ev.get("kind") == SCOPE_ALERT_EVENT_KIND and ev.get("alert_id"):
                already.add(ev["alert_id"])
    except Exception:
        already = set()
    for ev in crossings:
        record = by_id.get(ev.source_record_ref)
        if record is None:
            continue
        alert_id = scope_blocked_attempt_alert_id(session_ref, record.observation_id)
        if alert_id in already:
            continue
        message = _boundary_event_message(
            BOUNDARY_EVENT_CLASS_CROSSING, session_ref, record.observation_id
        )
        try:
            session._append(_scope_alert_event(
                alert_id=alert_id,
                record=record,
                session_ref=session_ref,
                execution_ref=execution_ref,
                reason=_target_denied_authorization_reason(),
                message=message,
                delivery_status=SCOPE_ALERT_DELIVERY_DELIVERED,
                event_class=BOUNDARY_EVENT_CLASS_CROSSING,
            ))
            already.add(alert_id)
        except Exception:
            continue
    return crossings


def classify_scope_boundary_events(
    *,
    record_store: Optional[RecordStore],
    session_ref: str,
) -> ScopeBoundaryEventOutcome:
    """Classify recorded scope-boundary activity (P18-06, OBS-006).

    AUTH O: reads recorded facts only (no probing, no target contact, no egress). It is
    never a finding and grants nothing.

    - An executed action is ``observed_boundary_crossing`` ONLY when, for the SAME
      ``(execution_ref, execution_attempt_id)``, BOTH the runtime evidence POSITIVELY
      records target-bound interaction (``provider_target_contact``: the provider
      received a response from the requested endpoint) AND a per-attempt scope decision
      DENIED that target after proceeding to execution. Emitted stdout is not target
      contact, so a provider that merely printed output does not reach this class.
    - A ``KIND_DENIED`` decision that records ``executed is False`` (stopped at
      authorization) is a ``blocked_attempt``. That is a **positive** fact, never
      inferred from a missing record.
    - Everything else is ``unknown``: an executed attempt whose target-bound contact
      is not proven; a denial that proceeded to execution whose companion evidence is
      missing (a write may be unavailable - it must NOT read as a blocked attempt);
      a contradiction (denied, not executed, yet evidence exists). Provenance is keyed
      to the exact attempt, so a later decision cannot reinterpret an earlier execution.

    ``refused_assertion`` is set when any ``unknown`` is present — the classifier never
    infers "no breach" from missing records (TRUTH-6). Never a finding; grants nothing;
    OBS-006 stays UNCREDITED.
    """
    records = record_store.records() if record_store is not None else ()
    reason_value = _target_denied_authorization_reason()

    deny_records = sorted(
        (
            r for r in records
            if getattr(r, "record_kind", None) == KIND_DENIED
            and isinstance(getattr(r, "semantic_payload", None), Mapping)
            and r.semantic_payload.get("reason") == reason_value
        ),
        key=lambda r: r.observation_id,
    )
    evidence_by_attempt = {
        _attempt_key(r): r
        for r in records
        if getattr(r, "derivation_rule_id", None) == EXECUTION_EVIDENCE_DERIVATION_RULE_ID
    }
    decisions_by_attempt = {_attempt_key(r): r for r in deny_records}
    executed = sorted(
        (
            r for r in records
            if getattr(r, "record_class", None) == CLASS_TARGET_OBSERVATION
            and not getattr(r, "derivation_rule_id", None)
        ),
        key=lambda r: r.observation_id,
    )

    executed_by_attempt: dict[tuple[str, str], list[ObservationRecord]] = {}
    for record in executed:
        executed_by_attempt.setdefault(_attempt_key(record), []).append(record)

    events: list[ScopeBoundaryEvent] = []
    crossing_keys: set[tuple[str, str]] = set()
    blocked_keys: set[tuple[str, str]] = set()
    unknown_keys: set[tuple[str, str]] = set()

    def _decision_payload(record: ObservationRecord) -> Optional[Mapping]:
        payload = getattr(record, "semantic_payload", None)
        if isinstance(payload, Mapping):
            decision = payload.get("decision")
            if isinstance(decision, Mapping):
                return decision
        return None

    def _emit(event_class: str, record: ObservationRecord) -> None:
        events.append(ScopeBoundaryEvent(
            event_class=event_class,
            source_record_ref=record.observation_id,
            session_ref=session_ref,
            target_ref=_observed_target_ref(record),
            applicable_scope_decision=_decision_payload(record),
            message=_boundary_event_message(
                event_class, session_ref, record.observation_id
            ),
        ))

    all_keys = set(evidence_by_attempt) | set(decisions_by_attempt) | set(executed_by_attempt)
    for key in sorted(all_keys):
        evidence = evidence_by_attempt.get(key)
        decision = decisions_by_attempt.get(key)
        obs_list = executed_by_attempt.get(key, [])

        denied = decision is not None
        executed = denied and _decision_executed(decision)
        target_contact = (
            evidence is not None and _evidence_target_bound_interaction(evidence)
        )

        if denied and executed and target_contact:
            # Reserved: a denial whose attempt PROVABLY contacted the target.
            # Unreachable today - no producer records target-bound contact.
            crossing_keys.add(key)
            if obs_list:
                _emit(BOUNDARY_EVENT_CLASS_CROSSING, obs_list[0])
            else:
                _emit(BOUNDARY_EVENT_CLASS_CROSSING, evidence)
        elif denied and not executed and evidence is None and not obs_list:
            # Proven blocked attempt: the decision POSITIVELY records that the
            # attempt did not proceed to execution. Never inferred from absence.
            blocked_keys.add(key)
            _emit(BOUNDARY_EVENT_CLASS_BLOCKED, decision)
        else:
            # Unclassifiable. Covers: an executed attempt whose target-bound contact
            # is not proven (emitted output is not contact); a denial that proceeded
            # to execution but whose companion evidence is missing or unavailable
            # (must NOT read as a blocked attempt); a contradiction (denied, not
            # executed, yet evidence exists).
            unknown_keys.add(key)
            if obs_list:
                for record in obs_list:
                    _emit(BOUNDARY_EVENT_CLASS_UNKNOWN, record)
            elif evidence is not None:
                _emit(BOUNDARY_EVENT_CLASS_UNKNOWN, evidence)
            else:
                _emit(BOUNDARY_EVENT_CLASS_UNKNOWN, decision)

    blocked_attempt_count = len(blocked_keys)
    crossing_count = len(crossing_keys)
    unknown_count = len(unknown_keys)
    events.sort(key=lambda ev: (ev.event_class, ev.source_record_ref))
    refused_assertion = bool(unknown_count)
    if crossing_count:
        status = (
            "recorded boundary crossing(s): an executed action was linked to a DENYING "
            "per-attempt decision and positively recorded target-bound interaction"
        )
    elif refused_assertion:
        status = (
            "executed action(s) present but no linked per-attempt recorded scope decision "
            "and target-bound interaction evidence; no-breach assertion refused"
        )
    elif blocked_attempt_count:
        status = "blocked attempt(s) recorded; no executed boundary crossing observed"
    else:
        status = "no scope-boundary activity recorded"

    return ScopeBoundaryEventOutcome(
        terminal_state="COMPLETED",
        completion_extent=EXTENT_FULL,
        provider_started=False,
        provider_interacted_with_target=False,
        target="scope-boundary-event",
        availability=scope_ledger_availability(),
        provider_version=PROVIDER_VERSION,
        blocked_attempt_count=blocked_attempt_count,
        crossing_count=crossing_count,
        unknown_count=unknown_count,
        events=tuple(events),
        refused_assertion=refused_assertion,
        status_message=status,
    )


def new_execution_ref() -> str:
    import uuid
    return f"exec-ref:{uuid.uuid4().hex[:16]}"