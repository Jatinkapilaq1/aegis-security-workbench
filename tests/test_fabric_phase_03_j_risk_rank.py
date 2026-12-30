"""Tests for P3-09 CAP-RISK-RANK / OP-RISK-RANK (in-house risk prioritization).

Covers the slice acceptance pattern: registered contract + certification subject,
provider identity + license posture, evidence-linked ranking with source identity
preservation, severity/confidence/business context separation, ATT&CK mappings
as contextual associations, AEGIS prioritization score (NOT CVSS), missing
inputs as UNASSESSED, deterministic ranking with factor breakdown, and no
promotion of hypotheses/coverage facts to confirmed vulnerabilities.
"""
from __future__ import annotations

import pytest

from aegis.fabric.registry import validate_capability
from aegis.fabric import risk_rank as rr
from aegis.fabric.records import (
    CLASS_COVERAGE_FACT,
    CLASS_POLICY_FACT,
    CLASS_REVIEW_FACT,
    CLASS_TARGET_OBSERVATION,
    KIND_COULD_NOT_TEST,
    KIND_POSITIVE,
    KIND_HUMAN_REVIEW_REQUIRED,
    KIND_INCONCLUSIVE,
    EvidenceStore,
    RecordStore,
)


# ---------------------------------------------------------------------------
# 1. Identity, posture, contract, certification subject
# ---------------------------------------------------------------------------

class TestIdentityAndContract:
    def test_ids(self):
        assert rr.CAPABILITY_ID == "CAP-RISK-RANK"
        assert rr.OPERATION_ID == "OP-RISK-RANK"
        assert rr.PROVIDER_ID == "PROV-EXV-RISKRANK"
        assert rr.ADAPTER_ID == "ADP-RISK-RANK"
        assert rr.DOMAIN == "GEN"

    def test_provider_identity(self):
        ident = rr.provider_identity()
        assert ident.provider_id == rr.PROVIDER_ID
        assert ident.provider_type == "NATIVE"
        assert ident.provider_kind == "TOOL"
        assert ident.supported_operations == frozenset({rr.OPERATION_ID})
        assert rr.CAPABILITY_ID in ident.capability_bindings

    def test_contract_validates_and_answers(self):
        contract = rr.risk_rank_capability_contract()
        assert validate_capability(contract) == []
        assert set(contract.answers_sq) == {"SQ-EXV-008", "SQ-CTI-005"}
        op = contract.operations[0]
        assert op.action_profile.authorization_requirement == "A0"
        assert op.action_profile.execution_privilege == "PROCESS"
        assert op.egress_policy == "NEITHER"
        assert op.action_profile.interaction_mode == "OBSERVE"

    def test_subject_and_int_record_unbound(self):
        subject = rr.risk_rank_certification_subject()
        assert subject.capability_id == rr.CAPABILITY_ID
        assert subject.provider_id == rr.PROVIDER_ID
        assert subject.provider_version == rr.PROVIDER_VERSION
        assert subject.operation_contract_digest
        record = rr.risk_rank_int_record("cert:p3-09")
        assert record.status == "UNBOUND"


# ---------------------------------------------------------------------------
# 2. Input normalization + ATT&CK extraction
# ---------------------------------------------------------------------------

class TestInputNormalization:
    def test_normalize_severity_canonical(self):
        assert rr._normalize_severity("critical") == "critical"
        assert rr._normalize_severity("HIGH") == "high"
        assert rr._normalize_severity("Medium") == "medium"

    def test_normalize_severity_unassessed(self):
        assert rr._normalize_severity(None) == rr.UNASSESSED
        assert rr._normalize_severity("unknown") == rr.UNASSESSED
        assert rr._normalize_severity("") == rr.UNASSESSED

    def test_normalize_confidence_canonical(self):
        assert rr._normalize_confidence("high") == "high"
        assert rr._normalize_confidence("MEDIUM") == "medium"
        assert rr._normalize_confidence("Low") == "low"

    def test_normalize_confidence_unassessed(self):
        assert rr._normalize_confidence(None) == rr.UNASSESSED
        assert rr._normalize_confidence("unknown") == rr.UNASSESSED

    def test_extract_cvss(self):
        vector, score = rr._extract_cvss({"cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"})
        assert vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        assert score is None

        vector, score = rr._extract_cvss({"cvss_score": 9.8})
        assert vector is None
        assert score == 9.8

        vector, score = rr._extract_cvss({})
        assert vector is None
        assert score is None

    def test_extract_cwe(self):
        assert rr._extract_cwe({"cwe": "CWE-79"}) == "CWE-79"
        assert rr._extract_cwe({"cwe": "cwe-89"}) == "CWE-89"
        assert rr._extract_cwe({"cwe": "not-a-cwe"}) is None
        assert rr._extract_cwe({}) is None

    def test_extract_attack_techniques(self):
        finding = {"tags": ["attack.T1190", "attack.T1505.003", "other-tag"]}
        techs = rr._extract_attack_techniques(finding)
        assert "T1190" in techs
        assert "T1505.003" in techs
        assert len(techs) == 2

    def test_extract_attack_techniques_invalid_ignored(self):
        finding = {"tags": ["attack.INVALID", "attack.T99999", "attack.T123"]}
        techs = rr._extract_attack_techniques(finding)
        assert len(techs) == 0

    def test_extract_attack_techniques_alternate_keys(self):
        finding = {"attack_techniques": ["T1059", "T1059.001"]}
        techs = rr._extract_attack_techniques(finding)
        assert set(techs) == {"T1059", "T1059.001"}


# ---------------------------------------------------------------------------
# 3. AEGIS score computation
# ---------------------------------------------------------------------------

class TestAegisScore:
    def test_score_all_inputs_present(self):
        score, factors = rr._compute_aegis_score(
            severity="critical",
            confidence="high",
            cvss_score=9.8,
            business_impact=8.0,
            exploitability=7.0,
            attack_techniques=("T1190",),
        )
        assert 0 <= score <= 100
        assert "severity" in factors
        assert "confidence" in factors
        assert "cvss_basis" in factors
        assert "business_impact" in factors
        assert "exploitability" in factors
        assert "attack_technique_context" in factors

    def test_score_missing_inputs_zero_contribution(self):
        score, factors = rr._compute_aegis_score(
            severity=rr.UNASSESSED,
            confidence=rr.UNASSESSED,
            cvss_score=None,
            business_impact=None,
            exploitability=None,
            attack_techniques=(),
        )
        # All factors zero except technique context (also zero)
        assert factors["severity"] == 0.0
        assert factors["confidence"] == 0.0
        assert factors["cvss_basis"] == 0.0
        assert factors["business_impact"] == 0.0
        assert factors["exploitability"] == 0.0
        assert score == 0

    def test_score_deterministic(self):
        s1, f1 = rr._compute_aegis_score("high", "medium", 7.5, 5.0, 6.0, ("T1190",))
        s2, f2 = rr._compute_aegis_score("high", "medium", 7.5, 5.0, 6.0, ("T1190",))
        assert s1 == s2
        assert f1 == f2

    def test_score_bounded(self):
        score, _ = rr._compute_aegis_score("critical", "high", 10.0, 10.0, 10.0, tuple("T" + str(i) for i in range(20)))
        assert score <= 100


# ---------------------------------------------------------------------------
# 4. Engine: evidence-linked ranking + no promotion
# ---------------------------------------------------------------------------

def _make_finding(**kwargs) -> dict:
    base = {
        "observation_id": "fabric-observation:test",
        "capability_id": "CAP-AS-DISCOVER",
        "operation_id": "OP-AS-SAN-HARVEST",
        "record_class": "TARGET_OBSERVATION",
        "record_kind": "POSITIVE",
        "truth_authority_ceiling": "RECORD",
        "name": "Test Finding",
        "severity": "high",
        "confidence": "high",
        "evidence_refs": ("evidence:test-1",),
    }
    base.update(kwargs)
    return base


class TestEngine:
    def test_positive_ranking_preserves_source_identity(self):
        findings = (_make_finding(name="SQLi", severity="critical", confidence="high",
                                  cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                  cwe="CWE-89", tags=["attack.T1190"]),)
        store = RecordStore(session_ref="session:p3-09")
        evidence = EvidenceStore()
        outcome = rr.rank_findings(
            findings=findings,
            business_context={"business_impact": 8.0, "exploitability": 7.0},
            session_ref="session:p3-09",
            execution_ref="exec:p3-09",
            execution_attempt_id="at:p3-09",
            record_store=store,
            evidence_store=evidence,
        )

        assert outcome.terminal_state == "COMPLETED"
        assert outcome.completion_extent == "FULL"
        assert outcome.ranked_count == 1

        # Summary record - DERIVED TARGET_OBSERVATION (paper-thin provenance)
        summary = next(r for r in outcome.records if r.semantic_payload["record_type"] == "EXV_RISK_RANKING")
        assert summary.record_class == "TARGET_OBSERVATION"
        assert summary.record_kind == "POSITIVE"
        assert summary.derivation_rule_id == rr.DERIVATION_RULE_ID
        assert summary.input_refs == ("fabric-observation:test",)
        assert summary.evidence_refs == ("evidence:test-1",)
        ranked = summary.semantic_payload["ranked_findings"]
        assert len(ranked) == 1
        r = ranked[0]
        assert r["source_observation_id"] == "fabric-observation:test"
        assert r["source_capability_id"] == "CAP-AS-DISCOVER"
        assert r["source_operation_id"] == "OP-AS-SAN-HARVEST"
        assert r["source_truth_ceiling"] == "RECORD"
        assert r["finding_severity"] == "critical"
        assert r["finding_confidence"] == "high"
        assert r["cvss_vector"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        assert r["cwe_id"] == "CWE-89"
        assert r["attack_techniques"] == ["T1190"]
        assert "aegis_prioritization_score" in r
        assert "factor_breakdown" in r

        # Factor record - DERIVED TARGET_OBSERVATION
        factor = next(r for r in outcome.records if r.semantic_payload["record_type"] == "EXV_RISK_FACTOR")
        assert factor.record_class == "TARGET_OBSERVATION"
        assert factor.record_kind == "POSITIVE"
        assert factor.derivation_rule_id == rr.DERIVATION_RULE_ID
        assert factor.input_refs == ("fabric-observation:test",)
        assert factor.evidence_refs == ("evidence:test-1",)
        assert factor.semantic_payload["aegis_prioritization_score"] > 0
        assert "factor_breakdown" in factor.semantic_payload
        assert "limitations" in factor.semantic_payload
        assert "AEGIS prioritization score is NOT a CVSS score" in factor.semantic_payload["limitations"]

        # No fabricated policy facts anywhere in outcome records
        for rec in outcome.records:
            assert rec.record_class != "POLICY_FACT"
            assert rec.record_kind not in ("DENIED", "RELEVANT_OUT_OF_SCOPE", "EXPANDED_AUTHORIZATION_REQUIRED")

    def test_no_findings_is_unavailable(self):
        store = RecordStore(session_ref="session:p3-09")
        evidence = EvidenceStore()
        outcome = rr.rank_findings(
            findings=(),
            session_ref="session:p3-09",
            execution_ref="exec:p3-09",
            execution_attempt_id="at:p3-09",
            record_store=store,
            evidence_store=evidence,
        )
        assert outcome.terminal_state == "UNAVAILABLE"
        assert outcome.records[0].record_class == "COVERAGE_FACT"
        assert outcome.records[0].semantic_payload["reason"] == "no-findings"

    def test_no_rankable_findings_is_unavailable(self):
        """Hypotheses, coverage facts, and negative observations are not ranked."""
        findings = (
            {"record_class": "REVIEW_FACT", "record_kind": "HUMAN_REVIEW_REQUIRED", "name": "hypothesis"},
            {"record_class": "COVERAGE_FACT", "record_kind": "COULD_NOT_TEST", "name": "coverage"},
            {"record_class": "TARGET_OBSERVATION", "record_kind": "NEGATIVE", "name": "negative"},
            {"record_class": "TARGET_OBSERVATION", "record_kind": "INCONCLUSIVE", "name": "inconclusive"},
            {"record_class": "TARGET_OBSERVATION", "record_kind": "UNTESTED", "name": "untested"},
        )
        store = RecordStore(session_ref="session:p3-09")
        evidence = EvidenceStore()
        outcome = rr.rank_findings(
            findings=findings,
            session_ref="session:p3-09",
            execution_ref="exec:p3-09",
            execution_attempt_id="at:p3-09",
            record_store=store,
            evidence_store=evidence,
        )
        assert outcome.terminal_state == "UNAVAILABLE"
        assert outcome.records[0].semantic_payload["reason"] == "no-rankable-findings"

    def test_missing_inputs_recorded_as_unassessed(self):
        findings = (_make_finding(
            name="NoMeta",
            severity=None,
            confidence=None,
            cvss_vector=None,
            cwe=None,
            tags=[],
        ),)
        store = RecordStore(session_ref="session:p3-09")
        evidence = EvidenceStore()
        outcome = rr.rank_findings(
            findings=findings,
            session_ref="session:p3-09",
            execution_ref="exec:p3-09",
            execution_attempt_id="at:p3-09",
            record_store=store,
            evidence_store=evidence,
        )
        assert outcome.terminal_state == "COMPLETED"
        factor = next(r for r in outcome.records if r.semantic_payload["record_type"] == "EXV_RISK_FACTOR")
        payload = factor.semantic_payload
        assert payload["finding_severity"] == rr.UNASSESSED
        assert payload["finding_confidence"] == rr.UNASSESSED
        assert payload["cvss_vector"] is None
        assert payload["cvss_base_score"] is None
        assert payload["cwe_id"] is None
        assert payload["attack_techniques"] == []
        assert "severity unassessed" in payload["limitations"]
        assert "confidence unassessed" in payload["limitations"]
        assert "CVSS basis unavailable" in payload["limitations"]

    def test_aegis_score_not_cvss(self):
        findings = (_make_finding(severity="critical", confidence="high", cvss_score=10.0),)
        store = RecordStore(session_ref="session:p3-09")
        evidence = EvidenceStore()
        outcome = rr.rank_findings(
            findings=findings,
            session_ref="session:p3-09",
            execution_ref="exec:p3-09",
            execution_attempt_id="at:p3-09",
            record_store=store,
            evidence_store=evidence,
        )
        factor = next(r for r in outcome.records if r.semantic_payload["record_type"] == "EXV_RISK_FACTOR")
        blob = repr(factor.semantic_payload).upper()
        assert "AEGIS PRIORITIZATION SCORE IS NOT A CVSS SCORE" in blob
        assert factor.semantic_payload["aegis_prioritization_score"] != 100  # Not CVSS

    def test_attack_techniques_contextual_not_proof(self):
        findings = (_make_finding(tags=["attack.T1190", "attack.T1505"]),)
        store = RecordStore(session_ref="session:p3-09")
        evidence = EvidenceStore()
        outcome = rr.rank_findings(
            findings=findings,
            session_ref="session:p3-09",
            execution_ref="exec:p3-09",
            execution_attempt_id="at:p3-09",
            record_store=store,
            evidence_store=evidence,
        )
        factor = next(r for r in outcome.records if r.semantic_payload["record_type"] == "EXV_RISK_FACTOR")
        blob = repr(factor.semantic_payload).upper()
        assert "ATT&CK TECHNIQUE MAPPINGS ARE CONTEXTUAL ASSOCIATIONS, NOT PROOF OF EXPLOITATION" in blob

    def test_ranking_records_never_render_as_new_findings(self):
        """Ranking-derived DERIVED records are not new security findings."""
        from aegis.fabric.records import render_as_security_finding
        from aegis.fabric.records import source_finding
        findings = (_make_finding(name="SQLi", severity="critical",
                                  confidence="high"),)
        store = RecordStore(session_ref="session:p3-09")
        evidence = EvidenceStore()
        outcome = rr.rank_findings(
            findings=findings,
            session_ref="session:p3-09",
            execution_ref="exec:p3-09",
            execution_attempt_id="at:p3-09",
            record_store=store,
            evidence_store=evidence,
        )
        assert outcome.terminal_state == "COMPLETED"
        assert outcome.records, "expected derived ranking records"
        for rec in outcome.records:
            assert rec.derivation_rule_id == rr.DERIVATION_RULE_ID
            assert render_as_security_finding(rec) is False
            assert source_finding(rec) is False


# ---------------------------------------------------------------------------
# 5. Integration with capability_app
# ---------------------------------------------------------------------------

class TestCapabilityAppIntegration:
    def test_engine_key_registered(self):
        from aegis.fabric import capability_app
        assert "OP-RISK-RANK" in capability_app.ENGINE_KEYS
        assert capability_app.ENGINE_KEYS["OP-RISK-RANK"] == "risk_rank"
        assert capability_app._CAPABILITY_BY_OP["OP-RISK-RANK"] == "CAP-RISK-RANK"
        assert capability_app._PROVIDER_BY_OP["OP-RISK-RANK"] == "PROV-EXV-RISKRANK"

    def test_unknown_operation_fails_closed(self):
        from aegis.fabric import gate as fabric_gate
        with pytest.raises(ValueError):
            fabric_gate.run_capability("OP-NOT-REGISTERED", "example.com")