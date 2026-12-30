# tests/test_fabric_phase_04_correlation.py
#
# Phase 04 — EVIDENCE CORRELATION & DEDUPLICATION ENGINE (P4-01, first slice).
#
# Verifies CAP-EVIDENCE-CORRELATE / OP-EVIDENCE-CORRELATE:
#   - canonical non-coincidence identity (asset ^ condition, never names/hosts)
#   - grouping repeated source evidence into ONE derived merged finding with
#     per-source evidence preserved + weakest-source truth ceiling
#   - grouping is distinct from replay deduplication (store no-op, id+digest)
#   - distinct attempts and contradictory evidence are never merged, always
#     retained and traceable (contradictions reported)
#   - no confidence/truth-ceiling inflation from duplicated evidence
#   - shadow/diagnostic/ranking/correlation-derived records excluded, and own
#     output is never re-correlated (read-time deterministic guard)
#   - session isolation (fail-closed CrossSessionError)
#   - durable merged findings survive a real separate-process restart
#   - engine contract + certification subject registered (honest UNAVAILABLE
#     on empty input — no fabricated correlation from nothing)
#   - application-path demonstration through the gate with the session data
#     surfaces, mirroring the P3 risk-rank acceptance pattern.
from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timezone
from typing import Any, Mapping, Optional

import pytest

from aegis.fabric import correlation as cor
from aegis.fabric import gate as fabric_gate
from aegis.fabric.capability_app import _session_store_path
from aegis.fabric.records import (
    CLASS_COVERAGE_FACT,
    CLASS_TARGET_OBSERVATION,
    DEDUPE_DECISION_DERIVATION_RULE_ID,
    FINDING_DEDUP_DERIVATION_RULE_ID,
    KIND_COULD_NOT_TEST,
    KIND_NEGATIVE,
    KIND_POSITIVE,
    MODE_AUTHORITATIVE_FABRIC,
    ObservationRecord,
    RECORD_COMMITMENT_DURABLE,
    RANKING_DERIVATION_RULE_ID,
    RecordStore,
    derive_observation_id,
    is_dedupe_decision_derived,
    is_finding_dedup_derived,
    render_as_security_finding,
    source_finding,
)
from aegis.fabric.registry import validate_capability
from aegis.fabric.types import EXTENT_FULL

SESSION = "session:p4-01"
EXEC = "exec:p4-01"


# ---------------------------------------------------------------------------
# Record builders
# ---------------------------------------------------------------------------

def _src(
    *,
    local_key: str,
    host: str = "app.example.com",
    vulnerability_id: str = "CVE-2026-0001",
    evidence: str = "evidence:givens",
    ceiling: str = "RECORD",
    capability: str = "CAP-AS-DISCOVER",
    provider: str = "PROV-SEED-A",
    attempt: str = "at:seed",
    kind: str = KIND_POSITIVE,
    negative_meaning: Optional[str] = None,
    correlation_keys: tuple[str, ...] = (),
    extra_payload: Optional[Mapping[str, Any]] = None,
) -> ObservationRecord:
    """A truth-eligible source finding (valid envelope: machine provenance)."""
    payload: dict[str, Any] = {
        "host": host,
        "vulnerability_id": vulnerability_id,
    }
    if negative_meaning:
        payload["negative_meaning"] = negative_meaning
    if extra_payload:
        payload.update(dict(extra_payload))
    return ObservationRecord(
        observation_id=derive_observation_id(
            session_ref=SESSION,
            execution_ref=EXEC,
            execution_attempt_id=attempt,
            record_class=CLASS_TARGET_OBSERVATION,
            record_kind=kind,
            producer_id=provider,
            producer_version="1.0.0",
            local_record_key=local_key,
        ),
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=kind,
        observed_at_utc=datetime.now(timezone.utc),
        execution_mode=MODE_AUTHORITATIVE_FABRIC,
        capability_id=capability,
        operation_id="OP-AS-SAN-HARVEST",
        execution_ref=EXEC,
        execution_attempt_id=attempt,
        session_ref=SESSION,
        commitment=RECORD_COMMITMENT_DURABLE,
        provider_id=provider,
        adapter_id="ADP-SEED",
        provider_version="1.0.0",
        adapter_version="1.0.0",
        normalizer_schema_version="1.0.0",
        target_refs=(host,),
        evidence_refs=(evidence,),
        truth_authority_ceiling=ceiling,
        negative_meaning=negative_meaning,
        correlation_keys=correlation_keys,
        semantic_payload=payload,
    )


def _run(
    records: tuple[ObservationRecord, ...],
    store: RecordStore,
    *,
    attempt: str = "at:correlate",
) -> cor.EvidenceCorrelationOutcome:
    return cor.correlate_findings(
        findings=records,
        session_ref=SESSION,
        execution_ref=EXEC,
        execution_attempt_id=attempt,
        record_store=store,
    )


# ---------------------------------------------------------------------------
# 1. Identity, contract, certification subject
# ---------------------------------------------------------------------------

class TestIdentityAndContract:
    def test_ids(self):
        assert cor.CAPABILITY_ID == "CAP-EVIDENCE-CORRELATE"
        assert cor.OPERATION_ID == "OP-EVIDENCE-CORRELATE"
        assert cor.PROVIDER_ID == "PROV-EXV-CORRELATE"
        assert cor.ADAPTER_ID == "ADP-EVIDENCE-CORRELATE"
        assert cor.DERIVATION_RULE_ID == FINDING_DEDUP_DERIVATION_RULE_ID
        assert cor.DOMAIN == "GEN"

    def test_contract_validates(self):
        contract = cor.correlation_capability_contract()
        assert validate_capability(contract) == []
        op = contract.operations[0]
        assert op.action_profile.authorization_requirement == "A0"
        assert op.action_profile.interaction_mode == "OBSERVE"
        assert op.egress_policy == "NEITHER"
        assert op.input_contract == ("FABRIC_FINDINGS",)

    def test_subject_and_int_record_unbound(self):
        subject = cor.correlation_certification_subject()
        assert subject.capability_id == cor.CAPABILITY_ID
        assert subject.provider_id == cor.PROVIDER_ID
        assert subject.truth_ceiling_digest
        assert subject.adapter_implementation_digest
        record = cor.correlation_int_record("cert:p4-01")
        assert record.status == "UNBOUND"
        assert record.subject.adapter_id == cor.ADAPTER_ID


# ---------------------------------------------------------------------------
# 2. Canonical identity + dedupe key (anti-coincidence)
# ---------------------------------------------------------------------------

class TestCanonicalIdentity:
    def test_identity_uses_asset_and_condition(self):
        rec = _src(local_key="a", host="App.Example.COM", vulnerability_id="cve-2026-0001")
        asset, condition = cor._canonical_identity(rec)
        assert asset == frozenset({"app.example.com"})
        assert condition == frozenset({"cve-2026-0001"})

    def test_host_alone_never_an_identity(self):
        rec = _src(local_key="a", vulnerability_id="")
        asset, condition = cor._canonical_identity(rec)
        assert asset  # host present...
        assert not condition  # ...but condition empty -> never grouped

    def test_correlation_keys_enrich_condition(self):
        rec = _src(local_key="a", vulnerability_id="",
                   correlation_keys=("svc:orders/api",))
        asset, condition = cor._canonical_identity(rec)
        assert "svc:orders/api" in condition

    def test_dedupe_key_stable_and_scoped(self):
        k1 = cor._dedupe_key(
            asset=frozenset({"app.example.com"}),
            condition=frozenset({"cve-2026-0001"}),
            session_ref=SESSION, execution_ref=EXEC,
            execution_attempt_id="at:correlate",
            polarity=KIND_POSITIVE, negative_meaning=None,
        )
        assert cor._dedupe_key(
            asset=frozenset({"app.example.com"}),
            condition=frozenset({"cve-2026-0001"}),
            session_ref=SESSION, execution_ref=EXEC,
            execution_attempt_id="at:correlate",
            polarity=KIND_POSITIVE, negative_meaning=None,
        ) == k1
        assert cor._dedupe_key(
            asset=frozenset({"app.example.com"}),
            condition=frozenset({"cve-2026-0001"}),
            session_ref=SESSION, execution_ref=EXEC,
            execution_attempt_id="at:other",
            polarity=KIND_POSITIVE, negative_meaning=None,
        ) != k1


# ---------------------------------------------------------------------------
# 3. Core engine invariants
# ---------------------------------------------------------------------------

class TestCorrelationEngine:
    def test_repeated_evidence_groups_into_one_merged_finding(self):
        r1 = _src(local_key="a", evidence="evidence:e1", ceiling="RECORD",
                  capability="CAP-AS-DISCOVER", provider="PROV-SEED-A")
        r2 = _src(local_key="b", evidence="evidence:e2", ceiling="PARTIAL",
                  capability="CAP-OSV-SCAN", provider="PROV-SEED-B")
        store = RecordStore(session_ref=SESSION, store_path=None)
        store.put(r1)
        store.put(r2)
        outcome = _run((r1, r2), store)

        assert outcome.terminal_state == "COMPLETED"
        assert outcome.completion_extent == EXTENT_FULL
        assert outcome.grouped_sets == 1
        assert len(outcome.record_refs) == 1
        assert outcome.standalone_refs == ()

        merged = store.get(outcome.record_refs[0])
        assert merged is not None
        # XDOM-009: one condition from multiple sources -> ONE finding
        assert merged.record_class == CLASS_TARGET_OBSERVATION
        assert merged.derivation_rule_id == FINDING_DEDUP_DERIVATION_RULE_ID
        assert set(merged.input_refs) == {r1.observation_id, r2.observation_id}
        # per-source evidence union preserved
        assert set(merged.evidence_refs) == {"evidence:e1", "evidence:e2"}
        payload = merged.semantic_payload
        assert payload["source_count"] == 2
        assert payload["record_type"] == "CORRELATED_FINDING"
        assert len(payload["correlated_sources"]) == 2
        by_cap = {s["capability_id"]: s for s in payload["correlated_sources"]}
        assert by_cap["CAP-AS-DISCOVER"]["evidence_refs"] == ["evidence:e1"]
        assert by_cap["CAP-OSV-SCAN"]["evidence_refs"] == ["evidence:e2"]
        assert merged.truth_authority_ceiling == "PARTIAL"  # weakest, no inflation
        assert "confidence_inflation_note" in payload

        # XDOM-009 (P4-02): the merge ALSO writes a dedupe DECISION record
        # binding dedupe_key + canonical normalization + per-source evidence
        # refs + merge decision + provenance — exactly one per merged set.
        assert outcome.decision_count == 1
        assert len(outcome.decision_refs) == 1
        decision = store.get(outcome.decision_refs[0])
        assert decision is not None
        assert decision.derivation_rule_id == DEDUPE_DECISION_DERIVATION_RULE_ID
        assert decision.record_class == CLASS_TARGET_OBSERVATION
        assert decision.commitment == RECORD_COMMITMENT_DURABLE
        assert decision.truth_authority_ceiling == "PARTIAL"

        # source records are immutable — the store holds the two originals
        # plus one derived finding and one decision record, none mutated
        assert store.record_count() == 4
        assert store.get(r1.observation_id) == r1
        assert store.get(r2.observation_id) == r2

    def test_grouping_is_distinct_from_replay_dedup(self):
        # Replay dedup: same observation_id + same digest -> store no-op.
        # Correlation grouping: two *distinct* records with the same canonical
        # identity -> one merged finding.  These are different concerns.
        store = RecordStore(session_ref=SESSION, store_path=None)
        record = _src(local_key="a")
        assert store.put(record) == "WRITTEN"
        assert store.put(record) == "IDEMPOTENT_NOOP"
        assert store.record_count() == 1

        outcome = _run((record,), store)
        assert outcome.grouped_sets == 0       # single source = standalone
        assert outcome.standalone_refs == (record.observation_id,)

    def test_distinct_attempts_never_merged(self):
        a1 = _src(local_key="a", attempt="at:1")
        a2 = _src(local_key="b", attempt="at:2")  # same identity, later attempt
        store = RecordStore(session_ref=SESSION, store_path=None)
        store.put(a1)
        store.put(a2)
        outcome = _run((a1, a2), store)
        assert outcome.grouped_sets == 0
        assert set(outcome.standalone_refs) == {
            a1.observation_id, a2.observation_id
        }
        assert outcome.contradictions == ()
        assert store.record_count() == 2          # both retained, no mutation

    def test_contradictions_never_merged_and_traceable(self):
        pos = _src(local_key="pos", kind=KIND_POSITIVE, attempt="at:1")
        neg = _src(local_key="neg", kind=KIND_NEGATIVE, attempt="at:1",
                   negative_meaning="NOT_PRESENT")
        store = RecordStore(session_ref=SESSION, store_path=None)
        store.put(pos)
        store.put(neg)
        outcome = _run((pos, neg), store)

        assert outcome.grouped_sets == 0       # opposites never merged
        assert set(outcome.standalone_refs) == {
            pos.observation_id, neg.observation_id
        }
        assert len(outcome.contradictions) == 1
        assert set(outcome.contradictions[0]) == {
            pos.observation_id, neg.observation_id
        }
        assert store.record_count() == 2       # both retained, traceable

    def test_no_ceiling_inflation_with_many_duplicates(self):
        records = tuple(
            _src(local_key=f"dup{cap}", ceiling="PARTIAL",
                 capability=f"CAP-SRC-{cap}")
            for cap in ("A", "B", "C", "D", "E")
        )
        store = RecordStore(session_ref=SESSION, store_path=None)
        for rec in records:
            store.put(rec)
        outcome = _run(records, store)
        assert outcome.grouped_sets == 1
        assert outcome.decision_count == 1
        merged = store.get(outcome.record_refs[0])
        assert merged.truth_authority_ceiling == "PARTIAL"  # 5 copies, still weakest

    def test_exclusions_are_never_grouped(self):
        coverage = ObservationRecord(
            observation_id="fabric-observation:coverage",
            record_class=CLASS_COVERAGE_FACT,
            record_kind=KIND_COULD_NOT_TEST,
            observed_at_utc=datetime.now(timezone.utc),
            execution_mode=MODE_AUTHORITATIVE_FABRIC,
            capability_id="CAP-AS-DISCOVER",
            operation_id="OP-AS-SAN-HARVEST",
            execution_ref=EXEC,
            execution_attempt_id="at:1",
            session_ref=SESSION,
            commitment=RECORD_COMMITMENT_DURABLE,
            target_refs=("app.example.com",),
            semantic_payload={"host": "app.example.com", "reason": "unreachable"},
        )
        ranking_derived = ObservationRecord(**{
            **_src(local_key="rank", attempt="at:1").__dict__,
            "derivation_rule_id": RANKING_DERIVATION_RULE_ID,
            "input_refs": ("fabric-observation:seed",),
        })
        dedup_derived = ObservationRecord(**{
            **_src(local_key="ded", attempt="at:1").__dict__,
            "derivation_rule_id": FINDING_DEDUP_DERIVATION_RULE_ID,
            "input_refs": ("fabric-observation:seed",),
        })
        no_identity = _src(local_key="noid", attempt="at:1",
                           vulnerability_id="",
                           extra_payload={"role": "unknown-condition"})
        g1 = _src(local_key="g1", attempt="at:1")
        g2 = _src(local_key="g2", attempt="at:1", provider="PROV-SEED-B")

        store = RecordStore(session_ref=SESSION, store_path=None)
        outcome = _run((coverage, ranking_derived, dedup_derived,
                        no_identity, g1, g2), store)

        assert outcome.grouped_sets == 1           # only the two valid sources
        assert outcome.excluded["non_finding"] == 1
        assert outcome.excluded["ranking_derived"] == 1
        assert outcome.excluded["dedup_derived"] == 1
        assert outcome.excluded["no_canonical_identity"] == 1
        assert store.record_count() == 2   # merged finding + its decision record

    def test_missing_identity_records_are_excluded(self):
        rec = _src(local_key="solo", vulnerability_id="",
                   extra_payload={"role": "headless-output"})
        store = RecordStore(session_ref=SESSION, store_path=None)
        outcome = _run((rec,), store)
        assert outcome.grouped_sets == 0
        assert outcome.standalone_refs == ()
        assert outcome.excluded["no_canonical_identity"] == 1
        assert store.record_count() == 0            # nothing derived, nothing stored

    def test_cross_session_input_fails_closed(self):
        rec = _src(local_key="xss", attempt="at:1")
        foreign = ObservationRecord(**{
            **rec.__dict__, "session_ref": "session:other-principal",
            "observation_id": "fabric-observation:foreign",
        })
        store = RecordStore(session_ref=SESSION, store_path=None)
        with pytest.raises(Exception) as ei:
            _run((rec, foreign), store)
        assert "belongs to" in str(ei.value)
        assert "session:other-principal" in str(ei.value)
        assert store.record_count() == 0

    def test_derived_output_renders_but_is_never_recorrelatable(self):
        r1 = _src(local_key="a", attempt="at:1")
        r2 = _src(local_key="b", attempt="at:1", provider="PROV-SEED-B")
        store = RecordStore(session_ref=SESSION, store_path=None)
        store.put(r1)
        store.put(r2)
        outcome = _run((r1, r2), store)
        merged = store.get(outcome.record_refs[0])
        assert merged is not None
        # It IS a rendered security finding (derived, not ranking)...
        assert render_as_security_finding(merged) is True
        assert is_finding_dedup_derived(merged) is True
        # ...while its dedupe DECISION record is ledger: never a finding,
        # never rankable source input.
        decision = store.get(outcome.decision_refs[0])
        assert decision is not None
        assert is_dedupe_decision_derived(decision) is True
        assert render_as_security_finding(decision) is False
        assert source_finding(decision) is False
        # ...but correlation of the full store is idempotent: the derived
        # record is excluded from input and the same merged record is rebuilt
        # with the identical observation_id + digest (store no-op).
        replay = _run(tuple(store.records()), store)
        assert replay.grouped_sets == 1
        assert replay.record_refs == outcome.record_refs
        assert replay.decision_refs == outcome.decision_refs
        assert store.record_count() == 4     # no growth on replay

    def test_dedup_rule_guard_is_deterministic_read_time(self):
        assert FINDING_DEDUP_DERIVATION_RULE_ID == "EXV-FINDING-DEDUP-1.0"
        assert DEDUPE_DECISION_DERIVATION_RULE_ID == "EXV-FINDING-DEDUP-DECISION-1.0"
        rec = ObservationRecord(**{
            **_src(local_key="d", attempt="at:1").__dict__,
            "derivation_rule_id": "EXV-FINDING-DEDUP-1.0",
        })
        assert is_finding_dedup_derived(rec) is True
        assert cor.is_finding_dedup_derived(rec) is True
        dec = ObservationRecord(**{
            **_src(local_key="d", attempt="at:1").__dict__,
            "derivation_rule_id": "EXV-FINDING-DEDUP-DECISION-1.0",
        })
        assert is_dedupe_decision_derived(dec) is True
        assert cor.is_dedupe_decision_derived(dec) is True
        assert render_as_security_finding(dec) is False
        assert source_finding(dec) is False


# ---------------------------------------------------------------------------
# 4. Durable merged findings + true fresh-process recovery
# ---------------------------------------------------------------------------

class TestDurableCorrelation:
    def test_merged_finding_persists_to_disk(self, tmp_path):
        store_path = tmp_path / "session-p4-01.json"
        r1 = _src(local_key="a", attempt="at:1")
        r2 = _src(local_key="b", attempt="at:1", provider="PROV-SEED-B")
        store = RecordStore(session_ref=SESSION, store_path=store_path)
        store.put(r1)
        store.put(r2)
        outcome = _run((r1, r2), store)
        merged_id = outcome.record_refs[0]

        # Fresh reader (new store instance over the same file): the merged
        # finding survives because it is DURABLE.
        fresh = RecordStore(session_ref=SESSION, store_path=store_path)
        assert fresh.get(merged_id) is not None
        decision = fresh.get(outcome.decision_refs[0])
        assert decision is not None
        assert decision.derivation_rule_id == DEDUPE_DECISION_DERIVATION_RULE_ID
        assert fresh.record_count() == 4


_FRESH_PROCESS_SCRIPT = r"""
import sys
import json
from datetime import datetime, timezone
from pathlib import Path

# Intentionally import ONLY the record machinery + the correlation engine:
# recovery must not depend on any other fabric module (mirrors the P3-09
# import-order fix).  Build a durable session store, correlate repeated
# evidence, and persist the merged finding.
import aegis.fabric.correlation as cor
from aegis.fabric.records import (
    CLASS_TARGET_OBSERVATION,
    MODE_AUTHORITATIVE_FABRIC,
    ObservationRecord,
    RECORD_COMMITMENT_DURABLE,
    RecordStore,
    derive_observation_id,
)
from aegis.fabric.types import KIND_POSITIVE

session_ref = sys.argv[1]
store_path = Path(sys.argv[2])

def src(local_key, provider):
    return ObservationRecord(
        observation_id=derive_observation_id(
            session_ref=session_ref,
            execution_ref="exec:fp",
            execution_attempt_id="at:1",
            record_class=CLASS_TARGET_OBSERVATION,
            record_kind=KIND_POSITIVE,
            producer_id=provider,
            producer_version="1.0.0",
            local_record_key=local_key,
        ),
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=KIND_POSITIVE,
        observed_at_utc=datetime.now(timezone.utc),
        execution_mode=MODE_AUTHORITATIVE_FABRIC,
        capability_id="CAP-AS-DISCOVER",
        operation_id="OP-AS-SAN-HARVEST",
        execution_ref="exec:fp",
        execution_attempt_id="at:1",
        session_ref=session_ref,
        commitment=RECORD_COMMITMENT_DURABLE,
        provider_id=provider,
        adapter_id="ADP-FP",
        provider_version="1.0.0",
        adapter_version="1.0.0",
        normalizer_schema_version="1.0.0",
        target_refs=("app.example.com",),
        evidence_refs=(f"evidence:{local_key}",),
        truth_authority_ceiling="RECORD",
        semantic_payload={
            "host": "app.example.com",
            "vulnerability_id": "CVE-2026-0001",
        },
    )

store = RecordStore(session_ref=session_ref, store_path=store_path)
r1 = src("fp-a", "PROV-FP-A")
r2 = src("fp-b", "PROV-FP-B")
store.put(r1)
store.put(r2)
outcome = cor.correlate_findings(
    findings=(r1, r2),
    session_ref=session_ref,
    execution_ref="exec:fp",
    execution_attempt_id="at:correlate",
    record_store=store,
)
assert outcome.grouped_sets == 1, "expected one grouped set in child process"
assert outcome.decision_count == 1, "expected one dedupe decision in child process"
merged = store.get(outcome.record_refs[0])
assert merged is not None
assert merged.derivation_rule_id == "EXV-FINDING-DEDUP-1.0"
decision = store.get(outcome.decision_refs[0])
assert decision is not None
assert decision.derivation_rule_id == "EXV-FINDING-DEDUP-DECISION-1.0"
print("MERGE_RESULT:" + json.dumps({
    "merged": outcome.record_refs[0],
    "decision": outcome.decision_refs[0],
    "count": store.record_count(),
}))
"""


class TestFreshProcessRecovery:
    def test_correlated_merged_finding_recovers_in_a_foreign_process(self, tmp_path):
        import os
        from pathlib import Path
        root = Path(__file__).resolve().parents[1]
        env = {**os.environ, "PYTHONPATH": str(root)}
        store_path = tmp_path / "session-p4-01.json"

        proc = subprocess.run(
            [sys.executable, "-c", _FRESH_PROCESS_SCRIPT, SESSION, str(store_path)],
            capture_output=True, text=True, env=env, cwd=str(root),
        )
        assert proc.returncode == 0, proc.stderr
        line = next(l for l in proc.stdout.splitlines() if l.startswith("MERGE_RESULT:"))
        import json
        payload = json.loads(line.split("MERGE_RESULT:", 1)[1])
        merged_id = payload["merged"]
        decision_id = payload["decision"]
        assert payload["count"] == 4

        # A SECOND, entirely separate process re-opens the store and proves:
        #  1) the derived merged finding is present (fresh-process recovery);
        #  2) the deterministic read-time guard marks it dedup-derived;
        #  3) the dedupe DECISION record also survives;
        #  4) decision records are never findings, never rankable;
        #  5) correlating the recovered store is idempotent (no growth, own
        #     output is never re-correlated input).
        verify = r"""
import sys
from pathlib import Path
from aegis.fabric import correlation as cor
from aegis.fabric.records import (
    RecordStore, is_dedupe_decision_derived, is_finding_dedup_derived,
    render_as_security_finding,
)
session_ref = sys.argv[1]
store_path = Path(sys.argv[2])
merged_id = sys.argv[3]
decision_id = sys.argv[4]
store = RecordStore(session_ref=session_ref, store_path=store_path)
merged = store.get(merged_id)
assert merged is not None, "merged finding did not survive restart"
assert merged.commitment == "DURABLE"
assert is_finding_dedup_derived(merged) is True
assert render_as_security_finding(merged) is True
decision = store.get(decision_id)
assert decision is not None, "dedupe decision record did not survive restart"
assert decision.commitment == "DURABLE"
assert is_dedupe_decision_derived(decision) is True
assert render_as_security_finding(decision) is False
outcome = cor.correlate_findings(
    findings=tuple(store.records()),
    session_ref=session_ref,
    execution_ref="exec:fp",
    execution_attempt_id="at:correlate",
    record_store=store,
)
assert outcome.record_refs == (merged_id,), "replayed correlation diverged"
assert outcome.decision_refs == (decision_id,), "replayed decision diverged"
assert store.record_count() == 4, "re-correlation grew the store"
print("VERIFY_OK")
"""
        proc2 = subprocess.run(
            [sys.executable, "-c", verify, SESSION, str(store_path), merged_id, decision_id],
            capture_output=True, text=True, env=env, cwd=str(root),
        )
        assert proc2.returncode == 0, proc2.stderr
        assert "VERIFY_OK" in proc2.stdout


# ---------------------------------------------------------------------------
# 5. Application-path demonstration (gate -> conduit -> session data surfaces)
# ---------------------------------------------------------------------------

def _seed_correlation_finding(sid, local_key, provider, ceiling, *,
                              capability="CAP-AS-DISCOVER",
                              evidence="evidence:corr", attempt="at:seed",
                              kind=KIND_POSITIVE,
                              negative_meaning=None):
    session_ref = f"session:{sid}"
    observation_id = derive_observation_id(
        session_ref=session_ref,
        execution_ref="exec:seed",
        execution_attempt_id=attempt,
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=kind,
        producer_id=provider,
        producer_version="1.0.0",
        local_record_key=local_key,
    )
    payload: dict[str, Any] = {
        "host": "app.example.com",
        "vulnerability_id": "CVE-2026-0001",
    }
    if negative_meaning:
        payload["negative_meaning"] = negative_meaning
    return ObservationRecord(
        observation_id=observation_id,
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=kind,
        observed_at_utc=datetime.now(timezone.utc),
        execution_mode=MODE_AUTHORITATIVE_FABRIC,
        capability_id=capability,
        operation_id="OP-AS-SAN-HARVEST",
        execution_ref="exec:seed",
        execution_attempt_id=attempt,
        session_ref=session_ref,
        commitment=RECORD_COMMITMENT_DURABLE,
        process_boot_id="boot:seed",
        provider_id=provider,
        adapter_id="ADP-SEED",
        provider_version="1.0.0",
        adapter_version="1.0.0",
        normalizer_schema_version="1.0.0",
        target_refs=("app.example.com",),
        evidence_refs=(evidence,),
        truth_authority_ceiling=ceiling,
        negative_meaning=negative_meaning,
        semantic_payload=payload,
    )


def test_evidence_correlation_through_app_path(harness, loopback, monkeypatch):
    from config import settings

    url, port, _srv = loopback
    monkeypatch.setattr(settings, "ALLOWED_TARGETS", [f"127.0.0.1:{port}"])
    sid = _create_session(harness, url, port)

    # Seed ONE canonical identity (host ^ vulnerability) observed by FOUR
    # distinct sources within the same attempt, a later re-observation on a
    # distinct attempt, and a NEGATIVE contradiction on another attempt.
    store_path = _session_store_path(f"session:{sid}")
    store = RecordStore(session_ref=f"session:{sid}", store_path=store_path)
    sources = (
        _seed_correlation_finding(sid, "corr-a", "PROV-SEED-A", "RECORD",
                                  capability="CAP-AS-DISCOVER", evidence="evidence:a"),
        _seed_correlation_finding(sid, "corr-b", "PROV-SEED-B", "RECORD",
                                  capability="CAP-OSV-SCAN", evidence="evidence:b"),
        _seed_correlation_finding(sid, "corr-c", "PROV-SEED-C", "RECORD",
                                  capability="CAP-SRC-C", evidence="evidence:c"),
        _seed_correlation_finding(sid, "corr-d", "PROV-SEED-D", "RECORD",
                                  capability="CAP-SRC-D", evidence="evidence:d"),
        _seed_correlation_finding(sid, "corr-later", "PROV-SEED-LATER", "RECORD",
                                  capability="CAP-SRC-LATER", attempt="at:seed-2"),
        _seed_correlation_finding(sid, "corr-neg", "PROV-SEED-NEG", "RECORD",
                                  capability="CAP-SRC-NEG", attempt="at:seed-3",
                                  kind=KIND_NEGATIVE,
                                  negative_meaning="NOT_PRESENT"),
    )
    for rec in sources:
        assert store.put(rec) == "WRITTEN"

    result = _during_session(
        harness, sid,
        lambda: fabric_gate.run_capability(
            cor.OPERATION_ID, "evidence-correlate",
            in_scope_roots=("app.example.com",)))

    assert result.terminal_state == "COMPLETED"
    assert result.completion_extent == "FULL"
    assert result.engine_key == "evidence_correlate"
    assert result.provider_id == cor.PROVIDER_ID
    assert result.capability_id == cor.CAPABILITY_ID
    # Only the four same-attempt duplicates merge (ONE derived finding); the
    # later attempt and the negative contradiction are retained, never merged.
    assert result.finding_count == 1
    assert result.record_count == 1

    snap = _snapshot(harness.client, sid,
                     lambda s: (s.get("data") or {}).get("capability_runs"),
                     label="capability_runs")
    entry = snap["data"]["capability_runs"][result.execution_ref]
    assert entry["terminal_state"] == "COMPLETED"
    assert entry["record_count"] == 1
    assert entry["finding_count"] == 1
    assert snap["data"]["engines"]["evidence_correlate"] == "completed"
    assert entry["record_refs"] == list(result.record_refs)
    blob = json.dumps(entry, default=str)
    assert "CONFIRMED" not in blob
    assert "EXPLOITABLE" not in blob
    assert "CERTIFIED" not in blob

    # The durable store retains all six source observations untouched plus the
    # single merged derived finding AND its dedupe decision record (8 records
    # on disk).  The merged record carries the full correlation payload
    # (per-source evidence + dedupe_key + provenance) and is referenced by
    # the conduit projection.  The decision record is ledger-only: it binds
    # the same dedupe_key + canonical normalization + per-source evidence refs
    # + merge decision + provenance, but NEVER renders as a finding and NEVER
    # appears as rankable/correlatable source input.
    store_after = RecordStore(session_ref=f"session:{sid}", store_path=store_path)
    assert store_after.record_count() == 8
    merged = store_after.get(result.record_refs[0])
    assert merged is not None
    assert merged.derivation_rule_id == FINDING_DEDUP_DERIVATION_RULE_ID
    assert merged.record_class == CLASS_TARGET_OBSERVATION
    payload = merged.semantic_payload
    assert payload["record_type"] == "CORRELATED_FINDING"
    assert payload["source_count"] == 4          # the same-attempt duplicates
    assert payload["dedupe_key"]
    assert len(payload["correlated_sources"]) == 4
    assert payload["host"] == "app.example.com"
    assert payload["vulnerability_id"] == "CVE-2026-0001"
    # Per-source evidence is preserved (union, no loss).
    assert set(merged.evidence_refs) == {
        "evidence:a", "evidence:b", "evidence:c", "evidence:d"
    }
    # The later attempt and the negative contradiction were NOT pulled in.
    assert set(merged.input_refs) == {r.observation_id for r in sources[:4]}

    # XDOM-009 through the application path: the conduit run wrote ONE dedupe
    # DECISION record binding the 4-source merge. It is ledger, not a finding:
    # it must not render as a security finding and must not appear as a
    # rankable/correlatable source.
    decisions = [r for r in store_after.records()
                 if is_dedupe_decision_derived(r)]
    assert len(decisions) == 1          # exactly one merge -> exactly one decision
    decision = decisions[0]
    assert decision.record_class == CLASS_TARGET_OBSERVATION
    assert decision.commitment == RECORD_COMMITMENT_DURABLE
    dpayload = decision.semantic_payload
    assert dpayload["record_type"] == "DEDUPE_RECORD"
    assert dpayload["dedupe_key"] == payload["dedupe_key"]
    assert dpayload["dedupe_key"]
    assert len(dpayload["per_source_evidence_refs"]) == 4
    assert dpayload["merge_decision"]["decision"] == "MERGED"
    assert dpayload["merge_decision"]["source_count"] == 4
    assert dpayload["merge_decision"]["merged_finding"] == merged.observation_id
    assert decision.truth_authority_ceiling == merged.truth_authority_ceiling
    assert set(decision.input_refs) == {r.observation_id for r in sources[:4]}
    assert render_as_security_finding(decision) is False
    assert source_finding(decision) is False
    # Decision records never feed later ranking or re-correlation.
    decision_outcome = cor.correlate_findings(
        findings=tuple(store_after.records()),
        session_ref=f"session:{sid}",
        execution_ref="exec:seed",
        execution_attempt_id="at:seed",
        record_store=store_after,
    )
    assert decision_outcome.excluded["dedupe_decision"] == 1
    _wait_stopped(harness.client, sid)


# ---------------------------------------------------------------------------
# 6. Dedupe DECISION records (P4-02, XDOM-009)
# ---------------------------------------------------------------------------

class TestDedupeDecisionRecord:
    def test_decision_binds_every_xdom009_element(self):
        r1 = _src(local_key="a", evidence="evidence:e1", ceiling="RECORD",
                  capability="CAP-AS-DISCOVER", provider="PROV-SEED-A")
        r2 = _src(local_key="b", evidence="evidence:e2", ceiling="PARTIAL",
                  capability="CAP-OSV-SCAN", provider="PROV-SEED-B")
        store = RecordStore(session_ref=SESSION, store_path=None)
        store.put(r1)
        store.put(r2)
        outcome = _run((r1, r2), store)
        decision = store.get(outcome.decision_refs[0])
        assert decision is not None
        p = decision.semantic_payload
        assert p["record_type"] == "DEDUPE_RECORD"
        # dedupe_key bound
        merged = store.get(outcome.record_refs[0])
        assert p["dedupe_key"] == merged.semantic_payload["dedupe_key"]
        # canonical normalization + per-source refs + merge decision
        for k in ("asset_keys", "condition_keys", "asset_identity",
                  "condition_identity", "match_policy"):
            assert k in p["canonical_normalization"]
        assert len(p["per_source_evidence_refs"]) == 2
        by_oid = {s["observation_id"]: s for s in p["per_source_evidence_refs"]}
        assert by_oid[r1.observation_id]["evidence_refs"] == ["evidence:e1"]
        assert by_oid[r2.observation_id]["evidence_refs"] == ["evidence:e2"]
        md = p["merge_decision"]
        assert md["decision"] == "MERGED"
        assert md["source_count"] == 2
        assert md["merged_finding"] == merged.observation_id
        assert md["truth_authority_ceiling"] == "PARTIAL"
        # provenance (P1-08): deterministic derivation rule + input refs
        assert decision.derivation_rule_id == DEDUPE_DECISION_DERIVATION_RULE_ID
        assert set(decision.input_refs) == {r1.observation_id, r2.observation_id}
        assert decision.evidence_refs == merged.evidence_refs

    def test_decision_never_renders_and_is_never_source_input(self):
        r1 = _src(local_key="a", attempt="at:1")
        r2 = _src(local_key="b", attempt="at:1", provider="PROV-SEED-B")
        store = RecordStore(session_ref=SESSION, store_path=None)
        store.put(r1)
        store.put(r2)
        outcome = _run((r1, r2), store)
        decision = store.get(outcome.decision_refs[0])
        assert render_as_security_finding(decision) is False
        assert source_finding(decision) is False
        assert is_dedupe_decision_derived(decision) is True
        replay = _run(tuple(store.records()), store)
        assert replay.excluded["dedupe_decision"] == 1
        assert replay.record_refs == outcome.record_refs
        assert replay.decision_refs == outcome.decision_refs
        assert store.record_count() == 4

    def test_no_decision_for_single_source(self):
        rec = _src(local_key="solo", attempt="at:1")
        store = RecordStore(session_ref=SESSION, store_path=None)
        store.put(rec)
        outcome = _run((rec,), store)
        assert outcome.grouped_sets == 0
        assert outcome.decision_count == 0
        assert outcome.decision_refs == ()
        assert store.record_count() == 1

    def test_decision_rebuild_is_deterministic(self):
        from aegis.fabric.records import canonical_payload_digest
        r1 = _src(local_key="a", attempt="at:1")
        r2 = _src(local_key="b", attempt="at:1", provider="PROV-SEED-B")
        store = RecordStore(session_ref=SESSION, store_path=None)
        store.put(r1)
        store.put(r2)
        o1 = _run((r1, r2), store)
        d1 = store.get(o1.decision_refs[0])
        # rebuild in a fresh store from the same sources -> same id + digest
        store2 = RecordStore(session_ref=SESSION, store_path=None)
        o2 = _run((r1, r2), store2)
        d2 = store2.get(o2.decision_refs[0])
        assert d1.observation_id == d2.observation_id
        assert canonical_payload_digest(d1) == canonical_payload_digest(d2)


# ---------------------------------------------------------------------------
# Fixtures (delegated to the P3 app-path harness so both share one driver)
# ---------------------------------------------------------------------------

from tests.test_fabric_phase_03_c_app_path import (  # noqa: E402
    _create_session,
    _during_session,
    _neutralize_agent,
    _snapshot,
    _wait_stopped,
)


@pytest.fixture
def loopback():
    import socket
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class _ProbeHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"<html><head><title>p4</title></head></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _ProbeHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    try:
        yield f"http://127.0.0.1:{port}/", port, srv
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.fixture
def harness(monkeypatch, tmp_path):
    import threading
    from types import SimpleNamespace
    from starlette.testclient import TestClient

    from aegis.web.server import app
    from config import settings

    sdir = tmp_path / "sessions"
    sdir.mkdir()
    wdir = tmp_path / "scan"
    wdir.mkdir()
    pathed = dict(settings.PATHS)
    pathed["sessions"] = sdir
    monkeypatch.setattr(settings, "PATHS", pathed)
    monkeypatch.setattr(settings, "SCAN_WORKDIR", wdir)
    monkeypatch.setattr(settings, "TARGET_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "FABRIC_CEILING", "SHADOW_IMPORT")
    monkeypatch.setattr(settings, "FABRIC_OWNERSHIP", "FABRIC")

    from aegis.web.driver import Registry
    monkeypatch.setattr("aegis.web.server.REGISTRY", Registry())

    from aegis.fabric import authority as authority_mod
    from aegis.fabric.authority import LegacyAuthorityIndex
    monkeypatch.setattr(authority_mod, "_index", LegacyAuthorityIndex())

    target_box = {"url": None}
    scan_entered = threading.Event()
    release = threading.Event()
    _neutralize_agent(monkeypatch, target_box, scan_entered, release)

    client = TestClient(app)
    yield SimpleNamespace(client=client, box=target_box,
                          scan_entered=scan_entered, release=release)
    release.set()