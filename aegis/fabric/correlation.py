"""CAP-EVIDENCE-CORRELATE — Evidence correlation & dedup engine (P4-01).

XDOM-008, XDOM-009, REQ-CAP-041, §2 three-tier model.

Same-session (T1) evidence correlation: one condition observed by multiple
sources in the same attempt lineage merges into ONE finding with per-source
evidence preserved.  Deduplication of the _store (replay, observation_id +
digest) is a separate, earlier concern handled by the RecordStore; this
module performs grouping of *related observations*, never replay dedup.

Invariants enforced:
  - Immutable source records: correlation never mutates input records.
  - Per-source evidence_refs are union-preserved on the derived merged finding.
  - Confidence / truth_authority_ceiling never promoted (TRUTH-4/8, §6);
    duplicated evidence does NOT raise authority.
  - Cross-session records are refused (fail-closed); principal isolation is
    enforced by the app layer through per-session stores.
  - Shadow / diagnostic / ranking / correlation-derived records excluded.
  - Distinct execution_attempt_id / execution_ref never merged (§3 IDs).
  - Contradictory evidence (different polarity / negative_meaning) never merged,
    retained and reported as traceable.
  - Canonical identity matching requires shared asset + condition identity;
    raw host / name alone is never sufficient (XDOM-008 anti-coincidence).
"""

from __future__ import annotations

import hashlib
import inspect
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping, Optional

from aegis.fabric.certification import (
    CERTIFICATION_UNBOUND,
    CertificationRecord,
    CertificationSubject,
)
from aegis.fabric.records import (
    CLASS_TARGET_OBSERVATION,
    DEDUPE_DECISION_DERIVATION_RULE_ID,
    FINDING_DEDUP_DERIVATION_RULE_ID,
    MODE_AUTHORITATIVE_FABRIC,
    RECORD_COMMITMENT_DURABLE,
    CrossSessionError,
    ObservationRecord,
    RecordStore,
    derive_observation_id,
    finding_eligible,
    is_dedupe_decision_derived,
    is_finding_dedup_derived,
    is_investigation_decision_derived,
    is_negative_decision_derived,
    is_proof_adjudication_derived,
    is_ranking_derived,
    is_relevance_hypothesis,
    is_continuous_intelligence_derived,
    is_attack_mapping_derived,
    is_asset_identity_derived,
    is_change_ledger_derived,
    is_t2_join_derived,
    is_finding_lineage_derived,
    is_truth_claim_derived,
    is_visual_adjudication_derived,
    is_cross_domain_mapping_derived,
    is_epistemic_graph_derived,
    is_next_best_test_derived,
    is_security_pack_assessment_derived,
    source_finding,
)
from aegis.fabric.types import EXTENT_FULL

# ---------------------------------------------------------------------------
# 1. Constants
# ---------------------------------------------------------------------------

CAPABILITY_ID = "CAP-EVIDENCE-CORRELATE"
CAPABILITY_NAME = "Evidence Correlation & Deduplication"
OPERATION_ID = "OP-EVIDENCE-CORRELATE"
PROVIDER_ID = "PROV-EXV-CORRELATE"
ADAPTER_ID = "ADP-EVIDENCE-CORRELATE"
ADAPTER_VERSION = "1.0.0"
ADAPTER_SCHEMA_VERSION = "1.0.0"
NORMALIZER_SCHEMA_VERSION = "1.0.0"
PROVIDER_VERSION = "1.0.0"
DOMAIN = "GEN"

# Canonical derivation-rule id (deterministic read-time guard, P4-01).
DERIVATION_RULE_ID = FINDING_DEDUP_DERIVATION_RULE_ID
# Written merge-decision ledger rule (XDOM-009 dedupe record, P4-02).
DEDUPE_DECISION_RULE_ID = DEDUPE_DECISION_DERIVATION_RULE_ID

TRUTH_CEILING_DOC = (
    "Truth authority is never promoted (TRUTH-4/8, §6).  A merged finding's "
    "truth_authority_ceiling is the weakest source ceiling; duplicated "
    "evidence does not raise authority."
)

# Canonical identity keys (§5 payload keys).
_ASSET_PAYLOAD_KEYS = ("host", "url")          # where the finding lives
_CONDITION_PAYLOAD_KEYS = ("parameter", "protocol", "vulnerability_id")


# ---------------------------------------------------------------------------
# 2. Canonical identity + dedupe key (XDOM-008 anti-coincidence)
# ---------------------------------------------------------------------------

def _canonical_identity(
    record: ObservationRecord,
) -> tuple[frozenset[str], frozenset[str]]:
    """Deterministic (asset, condition) identity from the record payload.

    Name / description fields are deliberately excluded (anti-coincidence):
    two findings may only correlate on a canonical identity, never on the
    raw scanner name or host alone.
    """
    payload: Mapping[str, Any] = record.semantic_payload
    asset = frozenset(
        str(payload[k]).lower() for k in _ASSET_PAYLOAD_KEYS
        if payload.get(k)
    )
    condition = frozenset(
        str(payload[k]).lower() for k in _CONDITION_PAYLOAD_KEYS
        if payload.get(k)
    )
    if record.correlation_keys:
        condition = condition.union(k.lower() for k in record.correlation_keys)
    return asset, condition


def _dedupe_key(
    asset: frozenset[str],
    condition: frozenset[str],
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    polarity: str,
    negative_meaning: Optional[str],
) -> str:
    """Stable dedupe key for one correlated group (P4-01).

    Scoped to one lineage + polarity + canonical identity; provider identity
    and evidence are deliberately excluded so duplicated evidence from
    different sources yields the same key.
    """
    basis = (
        ("session", session_ref),
        ("exec", execution_ref),
        ("attempt", execution_attempt_id),
        ("polarity", polarity),
        ("neg_mean", negative_meaning or ""),
        ("asset", tuple(sorted(asset))),
        ("condition", tuple(sorted(condition))),
    )
    blob = json.dumps(basis, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(blob).hexdigest()


# ---------------------------------------------------------------------------
# 3. Truth-ceiling ordering (never promote — §6)
# ---------------------------------------------------------------------------

_CEILING_ORDER: dict[str, int] = {
    "SURVEY": 0,
    "PARTIAL": 1,
    "OBSERVATION": 2,
    "RECORD": 3,
}


def _weakest_ceiling(records: tuple[ObservationRecord, ...]) -> str:
    best_rank = 999
    best_name = "SURVEY"
    for rec in records:
        r = _CEILING_ORDER.get(str(rec.truth_authority_ceiling or "SURVEY").upper(), 0)
        if r < best_rank:
            best_rank = r
            best_name = str(rec.truth_authority_ceiling or "SURVEY")
    return best_name


# ---------------------------------------------------------------------------
# 4. Eligibility (exclusions per XDOM-008/009, §2, §3, §6, P3-09/04-01)
# ---------------------------------------------------------------------------

def _correlation_eligible(
    record: ObservationRecord,
    session_ref: str,
) -> tuple[bool, str]:
    """Return (eligible, exclusion_reason) — cross-session raises."""
    if record.session_ref != session_ref:
        raise CrossSessionError(
            f"correlation input {record.observation_id} belongs to "
            f"{record.session_ref!r}, not {session_ref!r}"
        )
    if not finding_eligible(record):
        return False, "non_finding"
    if is_ranking_derived(record):
        return False, "ranking_derived"
    if is_finding_dedup_derived(record):
        return False, "dedup_derived"
    if is_dedupe_decision_derived(record):
        return False, "dedupe_decision"
    if is_truth_claim_derived(record):
        return False, "truth_claim_derived"
    if is_negative_decision_derived(record):
        return False, "negative_decision"
    if is_continuous_intelligence_derived(record):
        return False, "continuous_intelligence"
    if is_attack_mapping_derived(record):
        return False, "attack_mapping"
    if is_asset_identity_derived(record):
        return False, "organization_memory_identity"
    if is_change_ledger_derived(record):
        return False, "organization_memory_change_ledger"
    if is_t2_join_derived(record):
        return False, "organization_memory_t2_join"
    if is_finding_lineage_derived(record):
        return False, "organization_memory_finding_lineage"
    if is_relevance_hypothesis(record):
        return False, "relevance_hypothesis"
    if is_investigation_decision_derived(record):
        return False, "investigation_decision"
    if is_proof_adjudication_derived(record):
        return False, "proof_adjudication"
    if is_visual_adjudication_derived(record):
        return False, "visual_adjudication"
    if is_epistemic_graph_derived(record):
        return False, "epistemic_graph"
    if is_next_best_test_derived(record):
        return False, "next_best_test"
    if is_security_pack_assessment_derived(record):
        return False, "security_pack_assessment"
    if is_cross_domain_mapping_derived(record):
        # E11b: correlation's exclusion is a per-predicate list, not the
        # is_fabric_decision_record union (E9b established this). A T3 mapping is
        # never re-correlatable: it maps, it never merges (09 section 2 T3 row).
        return False, "cross_domain_mapping"
    asset, condition = _canonical_identity(record)
    if not asset or not condition:
        return False, "no_canonical_identity"
    return True, ""


# ---------------------------------------------------------------------------
# 5. Outcome + grouping engine
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class CorrelationGroup:
    """One correlated group of source observations sharing canonical identity."""

    dedupe_key: str
    session_ref: str
    execution_ref: str
    execution_attempt_id: str
    polarity: str
    negative_meaning: Optional[str]
    source_refs: tuple[str, ...]
    evidence_refs: tuple[str, ...]
    merged_finding: ObservationRecord


@dataclass(frozen=True)
class EvidenceCorrelationOutcome:
    """Outcome of one evidence-correlation pass (kept secret-safe)."""

    terminal_state: str
    completion_extent: str
    provider_started: bool
    provider_interacted_with_target: bool
    record_count: int
    record_refs: tuple[str, ...]
    decision_count: int
    decision_refs: tuple[str, ...]
    grouped_sets: int
    standalone_refs: tuple[str, ...]
    contradictions: tuple[tuple[str, ...], ...]
    excluded: dict[str, int] = field(default_factory=dict)


def _build_merged_finding(
    *,
    group_records: tuple[ObservationRecord, ...],
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    dedupe_key: str,
    polarity: str,
    negative_meaning: Optional[str],
    derivation_rule_id: str,
) -> ObservationRecord:
    """Build the canonical DERIVED merged finding (P4-01, XDOM-009).

    - Never mutates source records.
    - Per-source evidence_refs are union-preserved.
    - truth_authority_ceiling = weakest source (TRUTH-4/8, §6).
    - Paper-thin provenance: derivation_rule_id + input_refs.
    - Sources are sorted by observation_id before building so the merged
      record's canonical digest is stable regardless of input ordering
      (replay after a store reload must produce an identical digest).
    """
    # Deterministic source order (input/load order must never change the
    # digest of the derived record).
    ordered = tuple(sorted(group_records, key=lambda r: r.observation_id))

    evidence_refs: list[str] = []
    input_refs: list[str] = []
    seen_evidence: set[str] = set()
    seen_inputs: set[str] = set()
    for rec in ordered:
        if rec.observation_id not in seen_inputs:
            input_refs.append(rec.observation_id)
            seen_inputs.add(rec.observation_id)
        for e in rec.evidence_refs:
            if e not in seen_evidence:
                evidence_refs.append(e)
                seen_evidence.add(e)

    ceiling = _weakest_ceiling(ordered)
    now = datetime.now(timezone.utc)
    source_payload = ordered[0].semantic_payload
    merged_payload: dict[str, Any] = {
        "record_type": "CORRELATED_FINDING",
        "dedupe_key": dedupe_key,
        "correlated_sources": [
            {
                "observation_id": rec.observation_id,
                "capability_id": rec.capability_id,
                "provider_id": rec.provider_id,
                "truth_authority_ceiling": str(
                    rec.truth_authority_ceiling or "SURVEY"
                ),
                "evidence_refs": list(rec.evidence_refs),
            }
            for rec in ordered
        ],
        "source_count": len(ordered),
        "confidence_inflation_note": (
            "Duplicated evidence does not raise confidence or truth "
            "authority.  Per-source ceilings are preserved."
        ),
    }
    for k in _ASSET_PAYLOAD_KEYS + _CONDITION_PAYLOAD_KEYS:
        if source_payload.get(k):
            merged_payload[k] = source_payload[k]
    if negative_meaning:
        merged_payload["negative_meaning"] = negative_meaning

    observation_id = derive_observation_id(
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=polarity,
        producer_id=PROVIDER_ID,
        producer_version=PROVIDER_VERSION,
        local_record_key=f"correlated:{dedupe_key[:12]}",
    )

    return ObservationRecord(
        observation_id=observation_id,
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=polarity,
        observed_at_utc=now,
        execution_mode=MODE_AUTHORITATIVE_FABRIC,
        capability_id=CAPABILITY_ID,
        operation_id=OPERATION_ID,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        session_ref=session_ref,
        commitment=RECORD_COMMITMENT_DURABLE,
        provider_id=PROVIDER_ID,
        adapter_id=ADAPTER_ID,
        provider_version=PROVIDER_VERSION,
        adapter_version=ADAPTER_VERSION,
        normalizer_schema_version=NORMALIZER_SCHEMA_VERSION,
        target_refs=group_records[0].target_refs,
        evidence_refs=tuple(evidence_refs),
        truth_authority_ceiling=ceiling,
        derivation_rule_id=derivation_rule_id,
        input_refs=tuple(input_refs),
        semantic_payload=merged_payload,
    )


def _build_dedupe_decision_record(
    *,
    group_records: tuple[ObservationRecord, ...],
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    dedupe_key: str,
    polarity: str,
    negative_meaning: Optional[str],
    merged_finding: ObservationRecord,
) -> ObservationRecord:
    """Build the XDOM-009 dedupe DECISION record (P4-02).

    A written ledger record binding every element XDOM-009 requires:
      - ``dedupe_key``
      - canonical normalization (the identity sets + the keys consulted;
        exact-equality only, no name coincidence)
      - per-source evidence refs
      - the merge decision + its provenance (derivation_rule_id + input_refs,
        P1-08 paper-thin provenance)

    The decision record is a DERIVED TARGET_OBSERVATION but NEVER renders as a
    security finding and is never rankable/re-correlatable input (its rule id
    lives in ``DEDUPE_DECISION_DERIVATION_IDS``).
    """
    ordered = tuple(sorted(group_records, key=lambda r: r.observation_id))
    asset, condition = _canonical_identity(ordered[0])
    evidence_refs: list[str] = []
    for rec in ordered:
        for e in rec.evidence_refs:
            if e not in evidence_refs:
                evidence_refs.append(e)

    now = datetime.now(timezone.utc)
    source_payload = ordered[0].semantic_payload
    decision_payload: dict[str, Any] = {
        "record_type": "DEDUPE_RECORD",
        "dedupe_key": dedupe_key,
        "canonical_normalization": {
            "asset_keys": list(_ASSET_PAYLOAD_KEYS),
            "condition_keys": list(_CONDITION_PAYLOAD_KEYS),
            "correlation_keys_consulted": bool(ordered[0].correlation_keys),
            "asset_identity": sorted(asset),
            "condition_identity": sorted(condition),
            "match_policy": (
                "exact canonical identity equality; name/description and "
                "host-alone never correlate (XDOM-008 anti-coincidence)"
            ),
        },
        "per_source_evidence_refs": [
            {
                "observation_id": rec.observation_id,
                "capability_id": rec.capability_id,
                "provider_id": rec.provider_id,
                "evidence_refs": list(rec.evidence_refs),
            }
            for rec in ordered
        ],
        "merge_decision": {
            "decision": "MERGED",
            "basis": (
                "duplicate evidence: >=2 source observations with the exact "
                "same canonical identity in the same attempt lineage"
            ),
            "source_count": len(ordered),
            "merged_finding": merged_finding.observation_id,
            "truth_authority_ceiling": merged_finding.truth_authority_ceiling,
            "confidence_inflation_note": (
                "The merge decision itself never creates evidence and never "
                "raises truth authority beyond the weakest source ceiling."
            ),
        },
    }
    for k in _ASSET_PAYLOAD_KEYS + _CONDITION_PAYLOAD_KEYS:
        if source_payload.get(k):
            decision_payload[k] = source_payload[k]
    if negative_meaning:
        decision_payload["negative_meaning"] = negative_meaning

    observation_id = derive_observation_id(
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=polarity,
        producer_id=PROVIDER_ID,
        producer_version=PROVIDER_VERSION,
        local_record_key=f"dedup-decision:{dedupe_key[:18]}",
    )
    return ObservationRecord(
        observation_id=observation_id,
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=polarity,
        observed_at_utc=now,
        execution_mode=MODE_AUTHORITATIVE_FABRIC,
        capability_id=CAPABILITY_ID,
        operation_id=OPERATION_ID,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        session_ref=session_ref,
        commitment=RECORD_COMMITMENT_DURABLE,
        provider_id=PROVIDER_ID,
        adapter_id=ADAPTER_ID,
        provider_version=PROVIDER_VERSION,
        adapter_version=ADAPTER_VERSION,
        normalizer_schema_version=NORMALIZER_SCHEMA_VERSION,
        target_refs=ordered[0].target_refs,
        evidence_refs=tuple(evidence_refs),
        truth_authority_ceiling=merged_finding.truth_authority_ceiling,
        derivation_rule_id=DEDUPE_DECISION_RULE_ID,
        input_refs=tuple(merged_finding.input_refs),
        semantic_payload=decision_payload,
    )


def correlate_findings(
    *,
    findings: tuple[ObservationRecord, ...],
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    record_store: RecordStore,
    derivation_rule_id: str = FINDING_DEDUP_DERIVATION_RULE_ID,
) -> EvidenceCorrelationOutcome:
    """Core T1 evidence correlation & dedup (XDOM-009, REQ-CAP-041).

    Groups source observations sharing a canonical identity (asset +
    condition; no name coincidence) within the same attempt lineage and
    polarity, merging duplicates into one DERIVED TARGET_OBSERVATION with
    per-source evidence preserved and truth ceiling = weakest source.

    - Replay dedup is a RecordStore concern; this function groups related
      observations and never rewrites/mutates the source records.
    - Cross-session inputs raise ``CrossSessionError`` (fail-closed).
    - Distinct attempts and contradictory evidence are retained and reported.
    """
    excluded: dict[str, int] = {}
    eligible: list[ObservationRecord] = []

    for rec in findings:
        ok, reason = _correlation_eligible(rec, session_ref)
        if ok:
            eligible.append(rec)
        else:
            excluded[reason] = excluded.get(reason, 0) + 1

    if not eligible:
        return EvidenceCorrelationOutcome(
            terminal_state="COMPLETED",
            completion_extent=EXTENT_FULL,
            provider_started=True,
            provider_interacted_with_target=False,
            record_count=0,
            record_refs=(),
            decision_count=0,
            decision_refs=(),
            grouped_sets=0,
            standalone_refs=(),
            contradictions=(),
            excluded=excluded,
        )

    # Bucket: (execution_ref, execution_attempt_id, polarity, negative_meaning)
    # then group on exact canonical-identity equality.
    lineage_buckets: dict[
        tuple[str, str, str, Optional[str]],
        dict[tuple[frozenset[str], frozenset[str]], list[ObservationRecord]],
    ] = {}

    for rec in eligible:
        lineage_key = (
            rec.execution_ref,
            rec.execution_attempt_id,
            rec.record_kind,
            rec.negative_meaning,
        )
        lineage_buckets.setdefault(lineage_key, {}).setdefault(
            (_canonical_identity(rec)), []
        ).append(rec)

    merged_records: list[ObservationRecord] = []
    decision_records: list[ObservationRecord] = []
    standalone: list[str] = []
    contradictions: list[tuple[str, ...]] = []

    for lineage_key, groups in lineage_buckets.items():
        exec_ref, attempt_id, polarity, neg_mean = lineage_key
        for identity_key, recs in groups.items():
            if len(recs) == 1:
                standalone.append(recs[0].observation_id)
                continue
            key = _dedupe_key(
                asset=identity_key[0],
                condition=identity_key[1],
                session_ref=session_ref,
                execution_ref=exec_ref,
                execution_attempt_id=attempt_id,
                polarity=polarity,
                negative_meaning=neg_mean,
            )
            merged = _build_merged_finding(
                group_records=tuple(recs),
                session_ref=session_ref,
                execution_ref=exec_ref,
                execution_attempt_id=attempt_id,
                dedupe_key=key,
                polarity=polarity,
                negative_meaning=neg_mean,
                derivation_rule_id=derivation_rule_id,
            )
            merged_records.append(merged)
            # XDOM-009: a WRITTEN merge-decision record binds dedupe_key +
            # canonical normalization + per-source evidence refs + decision +
            # provenance.  Only emitted for actual merges (never a decision
            # about a standalone/single source).
            decision_records.append(_build_dedupe_decision_record(
                group_records=tuple(recs),
                session_ref=session_ref,
                execution_ref=exec_ref,
                execution_attempt_id=attempt_id,
                dedupe_key=key,
                polarity=polarity,
                negative_meaning=neg_mean,
                merged_finding=merged,
            ))

    # Contradiction detection: same canonical identity within the same
    # session but across polarities (or across attempts with differing
    # polarity) — conflicting evidence is retained, never merged, and
    # reported so it stays traceable.
    identity_polarities: dict[tuple[frozenset[str], frozenset[str]], dict] = {}
    for lineage_key, groups in lineage_buckets.items():
        _exec_ref, _attempt_id, polarity, _neg = lineage_key
        for identity_key, _recs in groups.items():
            identity_polarities.setdefault(identity_key, {})[polarity] = True
    for identity_key, polars in identity_polarities.items():
        if len(polars) > 1:
            refs: list[str] = []
            for lineage_key, groups in lineage_buckets.items():
                if identity_key in groups:
                    refs.extend(r.observation_id for r in groups[identity_key])
            if refs:
                contradictions.append(tuple(sorted(refs)))

    record_refs = tuple(m.observation_id for m in merged_records)
    decision_refs = tuple(d.observation_id for d in decision_records)

    # Persist merged records + their dedupe decision records (durable,
    # session-scoped).  Source records are never mutated.  Replay of the
    # correlation pass is idempotent (same derived observation_id + digest is
    # a store no-op).
    for merged, decision in zip(merged_records, decision_records):
        record_store.put(merged)
        record_store.put(decision)

    return EvidenceCorrelationOutcome(
        terminal_state="COMPLETED",
        completion_extent=EXTENT_FULL,
        provider_started=True,
        provider_interacted_with_target=False,
        record_count=len(record_refs),
        record_refs=record_refs,
        decision_count=len(decision_refs),
        decision_refs=decision_refs,
        grouped_sets=len(merged_records),
        standalone_refs=tuple(standalone),
        contradictions=tuple(contradictions),
        excluded=excluded,
    )


# ---------------------------------------------------------------------------
# 6. Engine identity + contract + certification (doc 07 §5)
# ---------------------------------------------------------------------------

def correlation_adapter():
    """Versioned adapter identity bound into the certification subject."""
    from aegis.fabric.adapter import AdapterIdentity
    return AdapterIdentity(
        adapter_id=ADAPTER_ID,
        adapter_version=ADAPTER_VERSION,
        adapter_schema_version=ADAPTER_SCHEMA_VERSION,
        normalizer_schema_version=NORMALIZER_SCHEMA_VERSION,
        provider_bindings=(PROVIDER_ID,),
    )


def correlation_capability_contract():
    """Registered contract for CAP-EVIDENCE-CORRELATE / OP-EVIDENCE-CORRELATE."""
    from aegis.fabric.registry import (
        ActionProfile,
        CapabilityContract,
        Operation,
    )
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
        input_contract=("FABRIC_FINDINGS",),
        action_profile=action_profile,
        resource_intensity="LOW",
        resource_budget_default={"timeout_s": 30.0},
        egress_policy="NEITHER",
        data_sensitivity="LOW",
        verification_op_class="REPROBE",
    )
    return CapabilityContract(
        capability_id=CAPABILITY_ID,
        capability_name=CAPABILITY_NAME,
        domain=DOMAIN,
        answers_sq=("SQ-CORR-001", "SQ-CORR-002"),
        operations=(operation,),
    )


def _source_digest() -> Optional[str]:
    try:
        source = inspect.getsource(inspect.getmodule(_source_digest))
    except (OSError, TypeError):
        return None
    return hashlib.sha256(source.encode("utf-8")).hexdigest()


def _operation_contract_digest(contract) -> str:
    payload = json.dumps(
        contract.operations[0].to_dict(), sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _action_profile_digest(contract) -> str:
    payload = json.dumps(
        contract.operations[0].action_profile.to_dict(),
        sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _truth_ceiling_digest() -> str:
    return hashlib.sha256(TRUTH_CEILING_DOC.encode("utf-8")).hexdigest()


def correlation_certification_subject(
    contract=None,
) -> CertificationSubject:
    """Frozen certification subject for CAP-EVIDENCE-CORRELATE (doc 07 §5)."""
    contract = contract or correlation_capability_contract()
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


def correlation_int_record(
    cert_id: str,
    subject: Optional[CertificationSubject] = None,
) -> CertificationRecord:
    """Appendable INT-bound record for the ledger (UNBOUND, not yet CERT)."""
    return CertificationRecord(
        cert_id=cert_id,
        subject=subject or correlation_certification_subject(),
        status=CERTIFICATION_UNBOUND,
    )