"""CAP-RISK-RANK — Evidence-linked risk prioritization (P3-09).

In-house, provider-contract-faithful passive engine (A0; stdlib-only) that
consumes verified fabric findings and produces a deterministic, evidence-linked
risk ranking. The engine answers **SQ-EXV-008** (CVSS-bearing impact per
confirmed path) and **SQ-CTI-005** (MITRE ATT&CK technique mappings for
observed behaviors).

Design principles:
- **Derived-artifact representation**: ranking facts are DERIVED
  TARGET_OBSERVATION records (record_kind POSITIVE) carrying paper-thin
  provenance (normalized_observation §5): every ranking record sets
  `derivation_rule_id` plus `input_refs` to the source observation(s) it was
  computed from, and carries the source evidence refs. Ranking is NOT an
  authorization or scope decision — no POLICY_FACT DENIED /
  RELEVANT_OUT_OF_SCOPE / EXPANDED_AUTHORIZATION_REQUIRED record is ever
  produced (no fabricated authorization or scope facts).
- **Scoring provenance**: each ranking record carries the scoring rule id, the
  AEGIS prioritization score, its factor breakdown, and the source observation
  identity it was computed from.
- **Source identity preservation**: every ranked item carries its original
  observation_id, capability_id, operation_id, and truth_authority_ceiling.
- **Truth state separation**: severity, confidence, and business context are
  distinct dimensions; never conflated.
- **ATT&CK mappings as context**: technique IDs are contextual associations
  derived from observed behavior tags; never treated as proof of exploitation.
- **Custom scoring**: output is an "AEGIS prioritization score" (0-100),
  explicitly NOT a CVSS score. CVSS basis is reported separately when
  available from findings.
- **Missing inputs explicit**: absent severity/confidence/CVSS/CWE/ATT&CK
  are recorded as "UNASSESSED", never invented.
- **Deterministic ranking**: same inputs → same score + factor breakdown.
- **No promotion**: hypotheses (REVIEW_FACT), coverage facts (COULD_NOT_TEST),
  and unconfirmed observations never become "confirmed vulnerabilities".

Distribution posture: native in-house (stdlib); always AVAILABLE.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import re
from dataclasses import dataclass, field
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
    CLASS_REVIEW_FACT,
    CLASS_TARGET_OBSERVATION,
    KIND_COULD_NOT_TEST,
    KIND_NEGATIVE,
    KIND_POSITIVE,
    KIND_INCONCLUSIVE,
    KIND_UNTESTED,
    KIND_HUMAN_REVIEW_REQUIRED,
    KIND_PROVIDER_UNAVAILABLE,
    KIND_UNSUPPORTED,
    KIND_CANCELLED,
    KIND_DENIED,
    KIND_NOT_APPLICABLE,
    KIND_PARTIAL_OBSERVATION,
    MODE_AUTHORITATIVE_FABRIC,
    RANKING_DERIVATION_RULE_ID,
    RECORD_COMMITMENT_DURABLE,
    EvidenceStore,
    ObservationRecord,
    RecordStore,
    derive_observation_id,
)
from aegis.fabric.registry import (
    ActionProfile,
    CapabilityContract,
    Operation,
)
from aegis.fabric.types import EXTENT_FULL, EXTENT_NONE
from config import settings

# ---------------------------------------------------------------------------
# 1. Constants
# ---------------------------------------------------------------------------

CAPABILITY_ID = "CAP-RISK-RANK"
CAPABILITY_NAME = "Risk & Impact Adjudication"
OPERATION_ID = "OP-RISK-RANK"
PROVIDER_ID = "PROV-EXV-RISKRANK"
ADAPTER_ID = "ADP-RISK-RANK"
ADAPTER_VERSION = "1.0.0"
ADAPTER_SCHEMA_VERSION = "1.0.0"
NORMALIZER_SCHEMA_VERSION = "1.0.0"
PROVIDER_VERSION = "1.0.0"
DOMAIN = "GEN"

RECORD_TYPE_RISK_RANKING = "EXV_RISK_RANKING"
RECORD_TYPE_RISK_FACTOR = "EXV_RISK_FACTOR"
DETECTION_METHOD_EVIDENCE_LINKED = "EVIDENCE_LINKED_ADJUDICATION"

# Scoring rule identity (paper-thin provenance, normalized_observation §5).
# A ranking record's `derivation_rule_id` names this rule; `input_refs` name the
# source observation(s) it was computed from. The rule id is declared in
# records.py so a process that reads persisted records without importing this
# engine classifies ranking-derived records deterministically at read time
# (P3-09 double-count guard — no import-order dependency).
DERIVATION_RULE_ID = RANKING_DERIVATION_RULE_ID
DERIVATION_RULE_DOC = (
    "Deterministic AEGIS prioritization score (0-100): weighted sum of "
    "severity (0.35), confidence (0.20), CVSS basis (0.20), business impact "
    "(0.15), exploitability (0.10), plus an ATT&CK-technique-context bonus "
    "(max 0.05). NOT a CVSS score. Missing inputs contribute 0 (explicitly "
    "recorded as UNASSESSED)."
)

UNASSESSED = "UNASSESSED"

# Default CVSS v3.1 base metric weights (for contextual reference only)
_CVSS_BASE_METRICS = (
    "AV", "AC", "PR", "UI", "S", "C", "I", "A"
)

# Severity rank from settings (info=0, low=1, medium=2, high=3, critical=4)
_SEVERITY_RANK = settings.SEVERITY_RANK

TRUTH_CEILING_DOC = (
    "CAP-RISK-RANK truth ceiling (P3-09): ranking facts are DERIVED "
    "TARGET_OBSERVATION records carrying derivation_rule_id "
    "(" + DERIVATION_RULE_ID + ") and input_refs to the source observations "
    "they were computed from. Source observation identities and truth states "
    "are preserved; the derived record never promotes the source ceiling. "
    "ATT&CK technique mappings are contextual associations only. The AEGIS "
    "prioritization score (0-100) is NOT a CVSS score. No hypothesis, coverage "
    "fact, or unconfirmed observation is promoted to a confirmed vulnerability. "
    "Ranking produces NO fabricated authorization or scope facts: no POLICY_FACT "
    "record with kind DENIED / RELEVANT_OUT_OF_SCOPE / "
    "EXPANDED_AUTHORIZATION_REQUIRED is ever produced."
)


# ---------------------------------------------------------------------------
# 2. Availability (always available — stdlib)
# ---------------------------------------------------------------------------


def risk_rank_availability() -> str:
    """Runtime availability of the in-house engine."""
    return "AVAILABLE"


# ---------------------------------------------------------------------------
# 3. Provider + adapter identity and the registered capability contract
# ---------------------------------------------------------------------------


def provider_identity():
    """Provider identity binding (provider_contract §2) for PROV-EXV-RISKRANK."""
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


def bundling_gate_passes(posture=None) -> bool:
    from aegis.fabric.providers import bundling_gate_passes as _gate_passes
    # Native in-house engine passes bundling gate trivially
    return True


def risk_rank_adapter() -> AdapterIdentity:
    """Versioned adapter identity bound into the certification subject (FX-041)."""
    return AdapterIdentity(
        adapter_id=ADAPTER_ID,
        adapter_version=ADAPTER_VERSION,
        adapter_schema_version=ADAPTER_SCHEMA_VERSION,
        normalizer_schema_version=NORMALIZER_SCHEMA_VERSION,
        provider_bindings=(PROVIDER_ID,),
    )


def risk_rank_capability_contract() -> CapabilityContract:
    """Registered contract for CAP-RISK-RANK / OP-RISK-RANK."""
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
        input_contract=("FABRIC_FINDINGS", "BUSINESS_CONTEXT"),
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
        answers_sq=("SQ-EXV-008", "SQ-CTI-005"),
        operations=(operation,),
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


def risk_rank_certification_subject(
    contract: Optional[CapabilityContract] = None,
) -> CertificationSubject:
    """Frozen certification subject for CAP-RISK-RANK (doc 07 §5, FX-041/028)."""
    contract = contract or risk_rank_capability_contract()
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


def risk_rank_int_record(
    cert_id: str,
    subject: Optional[CertificationSubject] = None,
) -> CertificationRecord:
    """Appendable INT-bound record for the ledger (status UNBOUND = not yet CERT)."""
    return CertificationRecord(
        cert_id=cert_id,
        subject=subject or risk_rank_certification_subject(),
        status=CERTIFICATION_UNBOUND,
    )


# ---------------------------------------------------------------------------
# 4. Input finding normalization + ATT&CK mapping
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RankedFinding:
    """A finding with its evidence-linked risk factors and computed score."""

    observation_id: str
    capability_id: str
    operation_id: str
    truth_ceiling: str
    finding_name: str
    finding_severity: str
    finding_confidence: str
    cvss_vector: Optional[str]
    cvss_base_score: Optional[float]
    cwe_id: Optional[str]
    attack_techniques: tuple[str, ...]
    business_context: Mapping[str, Any]
    aegis_score: int
    factor_breakdown: Mapping[str, float]
    limitations: tuple[str, ...]
    evidence_refs: tuple[str, ...] = ()


# Truth-authority ceilings, ordered weakest → strongest. SURVEY is the
# unconfirmed source-observed ceiling; REVIEW_FACT-derived inputs enter below
# RECORD. Derived records preserve the source ceiling and never promote it.
_CEILING_ORDER = ("SURVEY", "PARTIAL", "OBSERVATION", "RECORD")


def _max_truth_ceiling(ceilings) -> str:
    """Return the strongest ceiling among the inputs (never promoted above them).

    Unknown ceiling strings are treated as SURVEY (the weakest), so an
    unexpected ceiling can never be promoted above a known-strong one.
    """
    order = {c: i for i, c in enumerate(_CEILING_ORDER)}
    strongest = "SURVEY"
    strongest_rank = -1
    for ceiling in ceilings:
        rank = order.get(str(ceiling), order["SURVEY"])
        if rank > strongest_rank:
            strongest_rank = rank
            strongest = str(ceiling)
    return strongest


def _finding_evidence_refs(ranked: RankedFinding) -> tuple[str, ...]:
    """Return the evidence refs carried by the ranked finding (sorted, deduped)."""
    return tuple(sorted(set(ranked.evidence_refs)))


def _normalize_severity(raw: Any) -> str:
    """Normalize severity to canonical values or UNASSESSED."""
    if raw is None:
        return UNASSESSED
    s = str(raw).strip().lower()
    if s in ("critical", "high", "medium", "low", "info"):
        return s
    return UNASSESSED


def _normalize_confidence(raw: Any) -> str:
    """Normalize confidence to canonical values or UNASSESSED."""
    if raw is None:
        return UNASSESSED
    s = str(raw).strip().lower()
    if s in ("high", "medium", "low"):
        return s
    return UNASSESSED


def _extract_cvss(finding: Mapping[str, Any]) -> tuple[Optional[str], Optional[float]]:
    """Extract CVSS vector and base score if present."""
    vector = finding.get("cvss_vector")
    score = finding.get("cvss_score")
    if isinstance(vector, str) and vector.strip():
        return vector.strip(), None
    if isinstance(score, (int, float)):
        return None, float(score)
    return None, None


def _extract_cwe(finding: Mapping[str, Any]) -> Optional[str]:
    """Extract CWE ID if present."""
    cwe = finding.get("cwe")
    if isinstance(cwe, str) and cwe.strip().upper().startswith("CWE-"):
        return cwe.strip().upper()
    return None


_ATTACK_TAG_PREFIX = "attack."
_ATTACK_TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")


def _extract_attack_techniques(finding: Mapping[str, Any]) -> tuple[str, ...]:
    """Extract MITRE ATT&CK technique IDs from finding tags/metadata.

    Tags prefixed with 'attack.' or 'technique.' are treated as technique IDs.
    Only valid T#### or T####.### formats are accepted.
    """
    techniques: set[str] = set()
    tags = finding.get("tags") or finding.get("attack_techniques") or []
    if isinstance(tags, str):
        tags = [tags]
    for tag in tags:
        if not isinstance(tag, str):
            continue
        t = tag.strip()
        if t.lower().startswith(_ATTACK_TAG_PREFIX):
            t = t[len(_ATTACK_TAG_PREFIX):]
        if _ATTACK_TECHNIQUE_RE.match(t.upper()):
            techniques.add(t.upper())
    return tuple(sorted(techniques))


def _compute_aegis_score(
    severity: str,
    confidence: str,
    cvss_score: Optional[float],
    business_impact: Optional[float],
    exploitability: Optional[float],
    attack_techniques: tuple[str, ...],
) -> tuple[int, Mapping[str, float]]:
    """Compute deterministic AEGIS prioritization score (0-100) with factor breakdown.

    Factors (weights sum to 1.0):
    - severity_weight: 0.35
    - confidence_weight: 0.20
    - cvss_weight: 0.20
    - business_impact_weight: 0.15
    - exploitability_weight: 0.10

    Each factor normalized to 0-1, then weighted sum * 100 → score.
    Missing inputs contribute 0 to their factor (explicitly not assumed).
    """
    # Severity factor (0-1)
    severity_val = _SEVERITY_RANK.get(severity, 0) / 4.0  # critical=1.0

    # Confidence factor (0-1)
    conf_map = {"high": 1.0, "medium": 0.6, "low": 0.3, UNASSESSED: 0.0}
    confidence_val = conf_map.get(confidence, 0.0)

    # CVSS factor (0-1)
    cvss_val = (cvss_score / 10.0) if cvss_score is not None else 0.0

    # Business impact factor (0-1) — expected 0-10 scale, normalized
    biz_val = min(1.0, (business_impact or 0.0) / 10.0) if business_impact is not None else 0.0

    # Exploitability factor (0-1) — expected 0-10 scale
    expl_val = min(1.0, (exploitability or 0.0) / 10.0) if exploitability is not None else 0.0

    # Attack technique context (small bonus for technique mapping presence, max 0.05)
    technique_bonus = min(0.05, len(attack_techniques) * 0.01)

    factors = {
        "severity": severity_val,
        "confidence": confidence_val,
        "cvss_basis": cvss_val,
        "business_impact": biz_val,
        "exploitability": expl_val,
        "attack_technique_context": technique_bonus,
    }

    weights = {
        "severity": 0.35,
        "confidence": 0.20,
        "cvss_basis": 0.20,
        "business_impact": 0.15,
        "exploitability": 0.10,
        "attack_technique_context": 0.0,  # bonus handled separately
    }

    weighted_sum = sum(factors[k] * weights.get(k, 0) for k in factors)
    score = int(round(min(100.0, max(0.0, (weighted_sum + technique_bonus) * 100))))

    return score, factors


def _build_limitations(
    severity: str,
    confidence: str,
    cvss_score: Optional[float],
    cwe_id: Optional[str],
    attack_techniques: tuple[str, ...],
) -> tuple[str, ...]:
    """Build honest limitations list for the ranked finding."""
    lims: list[str] = []
    if severity == UNASSESSED:
        lims.append("severity unassessed")
    if confidence == UNASSESSED:
        lims.append("confidence unassessed")
    if cvss_score is None:
        lims.append("CVSS basis unavailable")
    if cwe_id is None:
        lims.append("CWE classification unavailable")
    if not attack_techniques:
        lims.append("no ATT&CK technique mapping")
    lims.append("AEGIS prioritization score is NOT a CVSS score")
    lims.append("ATT&CK technique mappings are contextual associations, not proof of exploitation")
    lims.append("ranking does not promote hypotheses or coverage facts to confirmed vulnerabilities")
    return tuple(lims)


# ---------------------------------------------------------------------------
# 5. Outcome + engine entry point
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RiskRankOutcome:
    """Result of one risk ranking attempt."""

    terminal_state: str
    completion_extent: str
    provider_started: bool
    provider_interacted_with_target: bool
    target: str
    availability: str
    provider_version: Optional[str] = None
    record_count: int = 0
    ranked_count: int = 0
    records: tuple[ObservationRecord, ...] = ()
    record_refs: tuple[str, ...] = ()
    evidence_ref: Optional[str] = None
    status_message: Optional[str] = None


def _coverage_fact(*, session_ref: str, execution_ref: str,
                   execution_attempt_id: str, reason: str, detail: str,
                   process_boot_id: Optional[str],
                   target: Optional[str] = None) -> ObservationRecord:
    observation_id = derive_observation_id(
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_class=CLASS_COVERAGE_FACT,
        record_kind=KIND_COULD_NOT_TEST,
        producer_id=PROVIDER_ID,
        producer_version=PROVIDER_VERSION,
        local_record_key=f"coverage:{reason}:{target or '-'}:{execution_attempt_id}",
    )
    return ObservationRecord(
        observation_id=observation_id,
        record_class=CLASS_COVERAGE_FACT,
        record_kind=KIND_COULD_NOT_TEST,
        observed_at_utc=datetime.now(timezone.utc),
        execution_mode=MODE_AUTHORITATIVE_FABRIC,
        capability_id=CAPABILITY_ID,
        operation_id=OPERATION_ID,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        session_ref=session_ref,
        commitment=RECORD_COMMITMENT_DURABLE,
        process_boot_id=process_boot_id,
        provider_id=PROVIDER_ID,
        adapter_id=ADAPTER_ID,
        target_refs=(target,) if target else (),
        semantic_payload={"reason": reason, "detail": detail},
    )


def _make_derived_record(
    *,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    process_boot_id: Optional[str],
    semantic_payload: Mapping[str, Any],
    record_type: str,
    local_record_key: str,
    input_refs: tuple[str, ...],
    evidence_refs: tuple[str, ...],
    source_truth_ceiling: str = "RECORD",
    record_kind: str = KIND_POSITIVE,
    target_refs: tuple[str, ...] = (),
) -> ObservationRecord:
    """Build a DERIVED TARGET_OBSERVATION record with paper-thin provenance.

    Derived-artifact representation (normalized_observation §5): the record is
    a TARGET_OBSERVATION (kind POSITIVE) that carries ``derivation_rule_id``
    naming the scoring rule and ``input_refs`` naming the source observation(s)
    it was computed from, plus the source evidence refs. It never masquerades
    as an authorization or scope decision (no POLICY_FACT record is produced).
    The truth-authority ceiling is preserved from the source, never promoted.
    """
    observation_id = derive_observation_id(
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=record_kind,
        producer_id=PROVIDER_ID,
        producer_version=PROVIDER_VERSION,
        local_record_key=local_record_key,
    )
    return ObservationRecord(
        observation_id=observation_id,
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=record_kind,
        observed_at_utc=datetime.now(timezone.utc),
        execution_mode=MODE_AUTHORITATIVE_FABRIC,
        capability_id=CAPABILITY_ID,
        operation_id=OPERATION_ID,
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
        scope_refs=(),
        evidence_refs=evidence_refs,
        polarity="POSITIVE",
        truth_authority_ceiling=source_truth_ceiling,
        correlation_keys=(),
        derivation_rule_id=DERIVATION_RULE_ID,
        input_refs=tuple(input_refs),
        limitations=(
            "AEGIS prioritization score is NOT a CVSS score. "
            "ATT&CK technique mappings are contextual associations only. "
            "No hypothesis or coverage fact is promoted to confirmed vulnerability."
        ),
        semantic_payload=dict(semantic_payload),
    )


def rank_findings(
    *,
    findings: tuple[Mapping[str, Any], ...],
    business_context: Mapping[str, Any] = None,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    process_boot_id: Optional[str] = None,
    record_store: Optional[RecordStore] = None,
    evidence_store: Optional[EvidenceStore] = None,
) -> RiskRankOutcome:
    """Execute OP-RISK-RANK for a set of fabric findings.

    Produces:
    - POLICY_FACT record of type EXV_RISK_RANKING with the full ranked list
    - POLICY_FACT records of type EXV_RISK_FACTOR for each ranked finding
    - COVERAGE_FACT if no rankable findings (terminal UNAVAILABLE)
    """
    if business_context is None:
        business_context = {}

    if not findings:
        coverage = _coverage_fact(
            session_ref=session_ref, execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            reason="no-findings",
            detail="no findings provided for risk ranking",
            process_boot_id=process_boot_id,
        )
        if record_store is not None:
            record_store.put(coverage)
        return RiskRankOutcome(
            terminal_state="UNAVAILABLE",
            completion_extent=EXTENT_NONE,
            provider_started=False,
            provider_interacted_with_target=False,
            target="risk-rank",
            availability=risk_rank_availability(),
            status_message="no findings provided",
            records=(coverage,),
            record_refs=(coverage.observation_id,),
        )

    # Filter: only TARGET_OBSERVATION with POSITIVE kind are rankable
    rankable: list[Mapping[str, Any]] = []
    for f in findings:
        record_class = f.get("record_class")
        record_kind = f.get("record_kind")
        if record_class == CLASS_TARGET_OBSERVATION and record_kind == KIND_POSITIVE:
            rankable.append(f)
        elif record_class == CLASS_REVIEW_FACT or record_kind in (
            KIND_HUMAN_REVIEW_REQUIRED, KIND_INCONCLUSIVE, KIND_UNTESTED,
            KIND_COULD_NOT_TEST, KIND_PROVIDER_UNAVAILABLE, KIND_UNSUPPORTED,
            KIND_CANCELLED, KIND_DENIED, KIND_NOT_APPLICABLE, KIND_NEGATIVE,
            KIND_PARTIAL_OBSERVATION
        ):
            # Explicitly skip: hypotheses, coverage facts, unconfirmed observations
            continue

    if not rankable:
        coverage = _coverage_fact(
            session_ref=session_ref, execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            reason="no-rankable-findings",
            detail="no TARGET_OBSERVATION POSITIVE findings available for ranking",
            process_boot_id=process_boot_id,
        )
        if record_store is not None:
            record_store.put(coverage)
        return RiskRankOutcome(
            terminal_state="UNAVAILABLE",
            completion_extent=EXTENT_NONE,
            provider_started=False,
            provider_interacted_with_target=False,
            target="risk-rank",
            availability=risk_rank_availability(),
            status_message="no rankable findings",
            records=(coverage,),
            record_refs=(coverage.observation_id,),
        )

    ranked_findings: list[RankedFinding] = []
    records: list[ObservationRecord] = []
    record_refs: list[str] = []

    for finding in rankable:
        severity = _normalize_severity(finding.get("severity") or finding.get("finding_severity"))
        confidence = _normalize_confidence(finding.get("confidence") or finding.get("finding_confidence"))
        cvss_vector, cvss_score = _extract_cvss(finding)
        cwe_id = _extract_cwe(finding)
        attack_techniques = _extract_attack_techniques(finding)

        # Business context for this finding (from global context + finding-specific)
        biz_ctx = dict(business_context)
        biz_ctx.update(finding.get("business_context", {}))

        business_impact = biz_ctx.get("business_impact")
        exploitability = biz_ctx.get("exploitability")

        aegis_score, factors = _compute_aegis_score(
            severity, confidence, cvss_score,
            business_impact, exploitability,
            attack_techniques,
        )

        limitations = _build_limitations(
            severity, confidence, cvss_score, cwe_id, attack_techniques
        )

        ranked = RankedFinding(
            observation_id=finding.get("observation_id", ""),
            capability_id=finding.get("capability_id", ""),
            operation_id=finding.get("operation_id", ""),
            truth_ceiling=finding.get("truth_authority_ceiling", "RECORD"),
            finding_name=finding.get("name") or finding.get("finding_name") or "unknown",
            finding_severity=severity,
            finding_confidence=confidence,
            cvss_vector=cvss_vector,
            cvss_base_score=cvss_score,
            cwe_id=cwe_id,
            attack_techniques=attack_techniques,
            business_context=biz_ctx,
            aegis_score=aegis_score,
            factor_breakdown=factors,
            limitations=limitations,
            evidence_refs=tuple(sorted(finding.get("evidence_refs") or ())),
        )
        ranked_findings.append(ranked)

        # Per-finding risk factor record (DERIVED TARGET_OBSERVATION)
        source_evidence = _finding_evidence_refs(ranked)
        factor_payload: dict[str, Any] = {
            "record_type": RECORD_TYPE_RISK_FACTOR,
            "derivation_rule_id": DERIVATION_RULE_ID,
            "source_observation_id": ranked.observation_id,
            "source_capability_id": ranked.capability_id,
            "source_operation_id": ranked.operation_id,
            "source_truth_ceiling": ranked.truth_ceiling,
            "finding_name": ranked.finding_name,
            "finding_severity": ranked.finding_severity,
            "finding_confidence": ranked.finding_confidence,
            "cvss_vector": ranked.cvss_vector,
            "cvss_base_score": ranked.cvss_base_score,
            "cwe_id": ranked.cwe_id,
            "attack_techniques": list(ranked.attack_techniques),
            "aegis_prioritization_score": ranked.aegis_score,
            "factor_breakdown": dict(ranked.factor_breakdown),
            "limitations": list(ranked.limitations),
        }
        factor_record = _make_derived_record(
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            process_boot_id=process_boot_id,
            semantic_payload=factor_payload,
            record_type=RECORD_TYPE_RISK_FACTOR,
            local_record_key=f"risk-factor:{ranked.observation_id}:{execution_attempt_id}",
            input_refs=(ranked.observation_id,) if ranked.observation_id else (),
            evidence_refs=source_evidence,
            source_truth_ceiling=ranked.truth_ceiling,
            record_kind=KIND_POSITIVE,
            target_refs=(),
        )
        records.append(factor_record)
        record_refs.append(factor_record.observation_id)

    # Sort by score descending for summary
    ranked_findings.sort(key=lambda r: r.aegis_score, reverse=True)

    # Summary ranking record
    summary_payload: dict[str, Any] = {
        "record_type": RECORD_TYPE_RISK_RANKING,
        "total_findings_input": len(findings),
        "rankable_findings": len(ranked_findings),
        "ranked_findings": [
            {
                "source_observation_id": r.observation_id,
                "source_capability_id": r.capability_id,
                "source_operation_id": r.operation_id,
                "source_truth_ceiling": r.truth_ceiling,
                "finding_name": r.finding_name,
                "finding_severity": r.finding_severity,
                "finding_confidence": r.finding_confidence,
                "cvss_vector": r.cvss_vector,
                "cvss_base_score": r.cvss_base_score,
                "cwe_id": r.cwe_id,
                "attack_techniques": list(r.attack_techniques),
                "aegis_prioritization_score": r.aegis_score,
                "factor_breakdown": dict(r.factor_breakdown),
            }
            for r in ranked_findings
        ],
    }
    # Summary ranking record (DERIVED TARGET_OBSERVATION) — input_refs name the
    # source observations it was computed from; never a scope/authorization
    # decision.
    summary_input_refs = tuple(sorted(
        r.observation_id for r in ranked_findings if r.observation_id
    ))
    summary_evidence = tuple(sorted({
        ev for r in ranked_findings for ev in _finding_evidence_refs(r)
    }))
    summary_ceiling = _max_truth_ceiling(r.truth_ceiling for r in ranked_findings)
    summary_record = _make_derived_record(
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        process_boot_id=process_boot_id,
        semantic_payload=summary_payload,
        record_type=RECORD_TYPE_RISK_RANKING,
        local_record_key=f"risk-ranking:{execution_attempt_id}",
        input_refs=summary_input_refs,
        evidence_refs=summary_evidence,
        source_truth_ceiling=summary_ceiling,
        record_kind=KIND_POSITIVE,
    )
    records.append(summary_record)
    record_refs.append(summary_record.observation_id)

    if record_store is not None:
        for record in records:
            record_store.put(record)

    return RiskRankOutcome(
        terminal_state="COMPLETED",
        completion_extent=EXTENT_FULL,
        provider_started=True,
        provider_interacted_with_target=True,
        target="risk-rank",
        availability=risk_rank_availability(),
        provider_version=PROVIDER_VERSION,
        record_count=len(records),
        ranked_count=len(ranked_findings),
        records=tuple(records),
        record_refs=tuple(record_refs),
        evidence_ref=None,
    )


def new_execution_ref() -> str:
    import uuid
    return f"exec-ref:{uuid.uuid4().hex[:16]}"