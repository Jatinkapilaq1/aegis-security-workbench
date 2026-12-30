"""Tests for P3-07 CAP-AS-SCOPE-GUARD / OP-AS-SCOPE-LEDGER (in-house scope ledger).

Covers the slice acceptance pattern: registered contract + certification subject,
provider identity + license posture, scope classification (IN/OUT/DENIED),
ledger summary with coverage ratio, OUT_OF_SCOPE label records, and honest
DENIED coverage when no scope roots are provided. The provider is in-house
(A0; stdlib-only) so availability is always AVAILABLE.
"""
from __future__ import annotations

import pytest

from aegis.fabric.registry import validate_capability
from aegis.fabric import scope_ledger as sl
from aegis.fabric.records import (
    CLASS_COVERAGE_FACT,
    CLASS_POLICY_FACT,
    KIND_COULD_NOT_TEST,
    KIND_POSITIVE,
    EvidenceStore,
    RecordStore,
)


# ---------------------------------------------------------------------------
# 1. Identity, posture, contract, certification subject
# ---------------------------------------------------------------------------

class TestIdentityAndContract:
    def test_ids(self):
        assert sl.CAPABILITY_ID == "CAP-AS-SCOPE-GUARD"
        assert sl.OPERATION_ID == "OP-AS-SCOPE-LEDGER"
        assert sl.PROVIDER_ID == "PROV-AS-LEDGER"
        assert sl.ADAPTER_ID == "ADP-AS-LEDGER"
        assert sl.DOMAIN == "GEN"

    def test_provider_identity(self):
        ident = sl.provider_identity()
        assert ident.provider_id == sl.PROVIDER_ID
        assert ident.provider_type == "NATIVE"
        assert ident.provider_kind == "TOOL"
        assert ident.supported_operations == frozenset({sl.OPERATION_ID})
        assert sl.CAPABILITY_ID in ident.capability_bindings

    def test_contract_validates_and_answers(self):
        contract = sl.scope_guard_capability_contract()
        assert validate_capability(contract) == []
        assert set(contract.answers_sq) == {"SQ-AS-010", "GAP-AS-002"}
        op = contract.operations[0]
        assert op.action_profile.authorization_requirement == "A0"
        assert op.action_profile.execution_privilege == "PROCESS"
        assert op.egress_policy == "NEITHER"
        assert op.action_profile.interaction_mode == "OBSERVE"

    def test_subject_and_int_record_unbound(self):
        subject = sl.scope_guard_certification_subject()
        assert subject.capability_id == sl.CAPABILITY_ID
        assert subject.provider_id == sl.PROVIDER_ID
        assert subject.provider_version == sl.PROVIDER_VERSION
        assert subject.operation_contract_digest
        record = sl.scope_guard_int_record("cert:p3-07")
        assert record.status == "UNBOUND"


# ---------------------------------------------------------------------------
# 2. Scope classification + ledger building
# ---------------------------------------------------------------------------

class TestScopeClassification:
    def test_in_scope_item(self):
        item = sl.DiscoveredItem(
            item_id="host-1",
            item_type="HOST",
            target_ref="api.example.com",
        )
        config = sl.ScopeConfig(
            in_scope_roots=("example.com",),
            session_ref="s",
            execution_ref="e",
            execution_attempt_id="a",
        )
        entry = sl._classify_item(item, config)
        assert entry.scope_label == sl.SCOPE_LABEL_IN
        assert entry.matched_root == "example.com"

    def test_out_of_scope_item(self):
        item = sl.DiscoveredItem(
            item_id="host-2",
            item_type="HOST",
            target_ref="evil.test",
        )
        config = sl.ScopeConfig(
            in_scope_roots=("example.com",),
            session_ref="s",
            execution_ref="e",
            execution_attempt_id="a",
        )
        entry = sl._classify_item(item, config)
        assert entry.scope_label == sl.SCOPE_LABEL_OUT
        assert entry.matched_root is None

    def test_denied_when_no_roots(self):
        item = sl.DiscoveredItem(
            item_id="host-3",
            item_type="HOST",
            target_ref="example.com",
        )
        config = sl.ScopeConfig(
            in_scope_roots=(),
            session_ref="s",
            execution_ref="e",
            execution_attempt_id="a",
        )
        entry = sl._classify_item(item, config)
        assert entry.scope_label == sl.SCOPE_LABEL_DENIED
        assert entry.matched_root is None

    def test_build_ledger_summary(self):
        items = (
            sl.DiscoveredItem(item_id="1", item_type="HOST", target_ref="a.example.com"),
            sl.DiscoveredItem(item_id="2", item_type="HOST", target_ref="b.example.com"),
            sl.DiscoveredItem(item_id="3", item_type="URL", target_ref="evil.test"),
        )
        config = sl.ScopeConfig(
            in_scope_roots=("example.com",),
            session_ref="s",
            execution_ref="e",
            execution_attempt_id="a",
        )
        entries, summary = sl.build_scope_ledger(items, config)
        assert len(entries) == 3
        assert summary.total_items == 3
        assert summary.in_scope_count == 2
        assert summary.out_of_scope_count == 1
        assert summary.denied_count == 0
        assert summary.coverage_ratio == 2 / 3

    def test_empty_ledger(self):
        items = ()
        config = sl.ScopeConfig(
            in_scope_roots=("example.com",),
            session_ref="s",
            execution_ref="e",
            execution_attempt_id="a",
        )
        entries, summary = sl.build_scope_ledger(items, config)
        assert len(entries) == 0
        assert summary.total_items == 0
        assert summary.coverage_ratio == 0.0


# ---------------------------------------------------------------------------
# 3. Engine: positive ledger + DENIED when no scope roots
# ---------------------------------------------------------------------------

class TestEngine:
    def test_positive_ledger_record(self):
        items = (
            sl.DiscoveredItem(item_id="1", item_type="HOST", target_ref="api.example.com"),
            sl.DiscoveredItem(item_id="2", item_type="HOST", target_ref="evil.test"),
        )
        store = RecordStore(session_ref="session:p3-07")
        evidence = EvidenceStore()
        outcome = sl.generate_scope_ledger(
            discovered_items=items,
            in_scope_roots=("example.com",),
            session_ref="session:p3-07",
            execution_ref="exec:p3-07",
            execution_attempt_id="at:p3-07",
            record_store=store,
            evidence_store=evidence,
        )

        assert outcome.terminal_state == "COMPLETED"
        assert outcome.completion_extent == "FULL"
        assert outcome.provider_started is True
        assert outcome.provider_version == "1.0.0"
        assert outcome.record_count >= 1

        # Main ledger record
        ledger_rec = next(r for r in outcome.records if r.semantic_payload["record_type"] == "AS_SCOPE_LEDGER")
        assert ledger_rec.record_class == CLASS_POLICY_FACT
        assert ledger_rec.record_kind == "RELEVANT_OUT_OF_SCOPE"
        payload = ledger_rec.semantic_payload
        assert payload["summary"]["total_items"] == 2
        assert payload["summary"]["in_scope_count"] == 1
        assert payload["summary"]["out_of_scope_count"] == 1
        assert payload["summary"]["coverage_ratio"] == 0.5

        # OUT_OF_SCOPE label record
        oos_recs = [r for r in outcome.records if r.semantic_payload["record_type"] == "AS_OUT_OF_SCOPE_LABEL"]
        assert len(oos_recs) == 1
        assert oos_recs[0].semantic_payload["item_id"] == "2"
        assert oos_recs[0].semantic_payload["scope_label"] == "OUT_OF_SCOPE"

        assert store.get(ledger_rec.observation_id) is not None

    def test_no_scope_roots_is_denied(self):
        store = RecordStore(session_ref="session:p3-07")
        evidence = EvidenceStore()
        outcome = sl.generate_scope_ledger(
            discovered_items=(
                sl.DiscoveredItem(item_id="1", item_type="HOST", target_ref="example.com"),
            ),
            in_scope_roots=(),
            session_ref="session:p3-07",
            execution_ref="exec:p3-07",
            execution_attempt_id="at:p3-07",
            record_store=store,
            evidence_store=evidence,
        )

        assert outcome.terminal_state == "DENIED"
        assert outcome.completion_extent == "NONE"
        assert outcome.provider_started is False
        (record,) = outcome.records
        assert record.record_class == CLASS_COVERAGE_FACT
        assert record.record_kind == KIND_COULD_NOT_TEST
        assert record.semantic_payload["reason"] == "no-scope-roots"

    def test_no_positive_claims(self):
        items = (sl.DiscoveredItem(item_id="1", item_type="HOST", target_ref="api.example.com"),)
        store = RecordStore(session_ref="session:p3-07")
        evidence = EvidenceStore()
        outcome = sl.generate_scope_ledger(
            discovered_items=items,
            in_scope_roots=("example.com",),
            session_ref="session:p3-07",
            execution_ref="exec:p3-07",
            execution_attempt_id="at:p3-07",
            record_store=store,
            evidence_store=evidence,
        )
        blob = repr(outcome.records[0].semantic_payload).upper()
        assert "CONFIRMED" not in blob
        assert "EXPLOITABLE" not in blob
        assert "CERTIFIED" not in blob
        assert outcome.records[0].truth_authority_ceiling == "RECORD"


# ---------------------------------------------------------------------------
# 4. Integration with capability_app
# ---------------------------------------------------------------------------

class TestCapabilityAppIntegration:
    def test_engine_key_registered(self):
        from aegis.fabric import capability_app
        assert "OP-AS-SCOPE-LEDGER" in capability_app.ENGINE_KEYS
        assert capability_app.ENGINE_KEYS["OP-AS-SCOPE-LEDGER"] == "as_scope_guard"
        assert capability_app._CAPABILITY_BY_OP["OP-AS-SCOPE-LEDGER"] == "CAP-AS-SCOPE-GUARD"
        assert capability_app._PROVIDER_BY_OP["OP-AS-SCOPE-LEDGER"] == "PROV-AS-LEDGER"

    def test_unknown_operation_fails_closed(self):
        from aegis.fabric import gate as fabric_gate
        with pytest.raises(ValueError):
            fabric_gate.run_capability("OP-NOT-REGISTERED", "example.com")