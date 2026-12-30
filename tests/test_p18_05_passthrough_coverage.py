"""P18-05 (OBS-007): CDN classification — third-party testing status unknown.

Correction to the previous P18-05: the producer's `cdn` field is **not** evidence that
the question is answerable. Reasons recorded in §13/§14 correction:

- The canonical httpx invocation disables CDN lookup: `-cdn=false` in
  `aegis/intel/engines.py:165` and `aegis/fabric/adapter.py:455`; tests
  `test_engines.py` and `test_fabric_compat.py` enforce this. In a genuine run,
  nothing populates the `cdn` field (canonical/stand-in payloads set it to None).
- Even if a `cdn` classification were recorded, it only names the producer's
  classification. It does **not** establish which third-party component carried the
  request, that the component was only passed through, or that the component was (or
  was not) tested. `KIND_COULD_NOT_TEST` would also be unjustified (could-not-test is
  an actual execution coverage outcome, not "testing status unknown"). The correct,
  honest artifact is an **INCONCLUSIVE** observation that records the classification
  but marks the third-party identity, pass-through role, and testing status **UNKNOWN**.

This test suite replaces the previous "coverage disclaimer" test suite. It proves:

- The CDN classification is surfaced honestly as an INCONCLUSIVE observation when
  a truthy `cdn` is recorded in the session's observed records (AUTH O).
- We do **NOT** assert pass-through, component identity, or "not tested". The record
  explicitly marks third-party identity / pass-through-only / testing status as
  **UNKNOWN** and derives from the source observation.
- The operation is never a finding (finding_count == 0); it grants nothing, makes no
  scope expansion, no execution authorization claim; producer-disabled evidence means
  a genuine run produces nothing — the rule surfaces it only if it exists.
- `OBS-007` remains **UNCREDITED** (this surfaces what is recorded, not an answer
  to "which third-party components were pass-through proxied, not tested?"). `OBS-006`
  remains uncredited. The registry/identity remain consistent.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from aegis.fabric import capability_app as app
from aegis.fabric import pack_capability_catalog as catalog_mod
from aegis.fabric import records, scope_ledger as sl

REPO = Path(__file__).resolve().parents[1]


def _observation(session_ref, *, attempt, payload, target_ref="http://host.example",
                 execution_ref="exec-ref:test"):
    obs_id = records.derive_observation_id(
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=attempt,
        record_class=records.CLASS_TARGET_OBSERVATION,
        record_kind=records.KIND_POSITIVE,
        producer_id="PROV-WEB-HTTPX",
        producer_version="1.0.0",
        local_record_key=f"http:{attempt}",
    )
    return records.ObservationRecord(
        observation_id=obs_id,
        record_class=records.CLASS_TARGET_OBSERVATION,
        record_kind=records.KIND_POSITIVE,
        observed_at_utc=datetime.now(timezone.utc),
        execution_mode=records.MODE_AUTHORITATIVE_FABRIC,
        capability_id="CAP-WEB-FINGERPRINT",
        operation_id="OP-WEB-HTTPX",
        execution_ref="exec-ref:test",
        execution_attempt_id=attempt,
        session_ref=session_ref,
        provider_id="PROV-WEB-HTTPX",
        adapter_id="ADP-WEB-HTTPX-PROBE",
        provider_version="1.0.0",
        adapter_version="1.0.0",
        normalizer_schema_version="1.0.0",
        target_refs=(f"target:{attempt}",),
        evidence_refs=(f"evidence:{attempt}",),
        semantic_payload=dict(payload),
    )


def _store(session_ref, *record_list, store_path=None):
    store = records.RecordStore(session_ref=session_ref, store_path=store_path)
    for record in record_list:
        store.put(record)
    return store


# ---------------------------------------------------------------------------
# The headline: recorded cdn classification becomes an INCONCLUSIVE observation
# ---------------------------------------------------------------------------


def test_recorded_cdn_classification_becomes_inconclusive_observation():
    session_ref = "session:p18-05-a"
    observation = _observation(
        session_ref, attempt="a", payload={"url": "https://x.test", "cdn": "cloudflare"},
    )
    store = _store(session_ref, observation)

    outcome = sl.generate_cdn_classification(
        record_store=store, session_ref=session_ref,
        execution_ref="exec:p18-05", execution_attempt_id="at:p18-05",
    )

    assert outcome.terminal_state == "COMPLETED"
    assert outcome.provider_started is True
    assert outcome.provider_interacted_with_target is False
    assert outcome.classification_count == 1

    c = outcome.classifications[0]
    assert c.target_ref == "target:a"
    assert c.source_record_ref == observation.observation_id
    assert c.cdn_signal == "cloudflare"
    assert c.third_party_identity == sl.CDN_STATUS_UNKNOWN
    assert c.pass_through_only == sl.CDN_STATUS_UNKNOWN
    assert c.intermediary_role == sl.CDN_STATUS_UNKNOWN
    assert c.testing_coverage == sl.CDN_STATUS_UNKNOWN
    assert c.coverage_complete_for_engagement is False
    assert c.never_a_finding is True
    assert c.grants_permission is False
    assert c.expands_scope is False
    assert c.execution_authorization == "none"

    assert len(outcome.record_refs) == 1
    record = store.get(outcome.record_refs[0])
    assert record is not None
    assert record.record_class == records.CLASS_TARGET_OBSERVATION
    assert record.record_kind == records.KIND_INCONCLUSIVE
    assert record.operation_id == sl.CDN_CLASSIFICATION_OPERATION_ID
    assert record.capability_id == sl.CAPABILITY_ID
    assert record.derivation_rule_id == sl.CDN_CLASSIFICATION_DERIVATION_RULE_ID
    assert record.input_refs == (observation.observation_id,)
    assert record.evidence_refs == observation.evidence_refs
    assert record.semantic_payload["cdn_classification"] == "cloudflare"
    assert record.semantic_payload["third_party_identity"] == sl.CDN_STATUS_UNKNOWN
    assert record.semantic_payload["pass_through_only"] == sl.CDN_STATUS_UNKNOWN
    assert record.semantic_payload["intermediary_role"] == sl.CDN_STATUS_UNKNOWN
    assert record.semantic_payload["testing_coverage"] == sl.CDN_STATUS_UNKNOWN
    assert record.semantic_payload["coverage_complete_for_engagement"] is False
    assert "UNKNOWN" in record.limitations
# ---------------------------------------------------------------------------
# Distinction: only truthy cdn classifications are surfaced
# ---------------------------------------------------------------------------


def test_only_truthy_cdn_classifications_are_surfaced():
    session_ref = "session:p18-05-c"
    store = _store(
        session_ref,
        _observation(session_ref, attempt="none", payload={"url": "https://a.test"}),
        _observation(session_ref, attempt="false", payload={"cdn": False}),
        _observation(session_ref, attempt="empty", payload={"cdn": ""}),
        _observation(session_ref, attempt="cdn", payload={"cdn": "akamai"}),
    )
    outcome = sl.generate_cdn_classification(record_store=store, session_ref=session_ref)
    assert outcome.classification_count == 1
    assert outcome.classifications[0].cdn_signal == "akamai"
    assert len(outcome.record_refs) == 1


def test_no_recorded_classification_is_honest_empty():
    session_ref = "session:p18-05-d"
    store = records.RecordStore(session_ref=session_ref)
    outcome = sl.generate_cdn_classification(record_store=store, session_ref=session_ref)
    assert outcome.classification_count == 0
    assert outcome.classifications == ()
    assert outcome.record_refs == ()
    assert outcome.status_message == "no cdn classification recorded"


# ---------------------------------------------------------------------------
# Role vs coverage: "not tested" needs complete engagement coverage, not a gap
# ---------------------------------------------------------------------------


def test_testing_coverage_needs_runtime_completeness_and_component_history():
    session_ref = "session:p18-05-rc"
    observation = _observation(
        session_ref, attempt="rc",
        payload={"url": "https://x.test", "cdn": "cloudflare"},
    )
    store = _store(session_ref, observation)
    c = sl.generate_cdn_classification(
        record_store=store, session_ref=session_ref,
    ).classifications[0]
    # Neither bounded engagement coverage-completeness NOR the identified component's test
    # history is produced, so "not tested" is not licensed: coverage stays UNKNOWN and the
    # role stays a SEPARATE, still-unestablished claim.
    assert c.testing_coverage == sl.CDN_STATUS_UNKNOWN
    assert c.intermediary_role == sl.CDN_STATUS_UNKNOWN
    assert c.coverage_complete_for_engagement is False
    assert c.third_party_identity == sl.CDN_STATUS_UNKNOWN


def test_forged_completeness_flag_does_not_license_not_tested():
    import inspect

    # 1) The caller CANNOT supply completeness (no caller-supplied boolean parameter).
    params = inspect.signature(sl.generate_cdn_classification).parameters
    assert "coverage_complete_for_engagement" not in params

    # 2) A forged completeness flag smuggled into a record payload is IGNORED: it does not
    #    make coverage complete, and complete coverage ALONE could not license not_tested
    #    anyway (the identified component's test history is also required).
    session_ref = "session:p18-05-forged"
    observation = _observation(
        session_ref, attempt="forged",
        payload={
            "url": "https://x.test", "cdn": "cloudflare",
            "coverage_complete_for_engagement": True,
        },
    )
    store = _store(session_ref, observation)
    c = sl.generate_cdn_classification(
        record_store=store, session_ref=session_ref,
    ).classifications[0]
    assert c.coverage_complete_for_engagement is False
    assert c.testing_coverage == sl.CDN_STATUS_UNKNOWN


# ---------------------------------------------------------------------------
# Identity: operation exists but OBS-007/OBS-006 not credited; producer-disabled
# ---------------------------------------------------------------------------


def test_identity_and_crediting():
    assert app.ENGINE_KEYS[sl.CDN_CLASSIFICATION_OPERATION_ID] == "as_scope_guard"
    assert app._CAPABILITY_BY_OP[sl.CDN_CLASSIFICATION_OPERATION_ID] == "CAP-GOV-SCOPE"
    assert app._PROVIDER_BY_OP[sl.CDN_CLASSIFICATION_OPERATION_ID] == sl.PROVIDER_ID

    registry = catalog_mod.build_pack_capability_registry()
    contract = registry.get("CAP-GOV-SCOPE")
    assert contract is not None
    op_ids = [o.operation_id for o in contract.operations]
    assert sl.CDN_CLASSIFICATION_OPERATION_ID in op_ids
    assert contract.answers_sq == ("SQ-OBS-001", "SQ-OBS-002", "SQ-OBS-003", "SQ-OBS-004",
                                    "SQ-OBS-008")

    credited = set()
    for capability_id in registry.all_ids():
        credited |= set(registry.get(capability_id).answers_sq)
    assert "SQ-OBS-007" not in credited  # not answered — we surface classification only
    assert "SQ-OBS-006" not in credited  # blocked attempt not a breach


def test_producer_disables_cdn_lookup():
    src_engines = (REPO / "aegis" / "intel" / "engines.py").read_text(encoding="utf-8")
    src_adapter = (REPO / "aegis" / "fabric" / "adapter.py").read_text(encoding="utf-8")
    assert '-cdn=false' in src_engines
    assert '-cdn=false' in src_adapter


# ---------------------------------------------------------------------------
# Application path
# ---------------------------------------------------------------------------


def test_conduit_screens_classification(tmp_path, monkeypatch):
    sid = "p18-05-conduit"
    session_ref = f"session:{sid}"
    store_path = tmp_path / "fabric" / f"{sid}.json"

    monkeypatch.setattr(app, "_session_store_path", lambda sref: store_path)
    monkeypatch.setattr(app, "_fabric_refs", lambda **_: (session_ref, "exec:p18-05", "at:p18-05", 1))

    _store(
        session_ref,
        _observation(session_ref, attempt="plain", payload={"url": "https://p.test"}),
        _observation(session_ref, attempt="proxied", payload={"cdn": "fastly"}),
        store_path=store_path,
    )

    result = app.run_capability(sl.CDN_CLASSIFICATION_OPERATION_ID, "cdn-classification")
    assert result.capability_id == "CAP-GOV-SCOPE"
    assert result.provider_id == sl.PROVIDER_ID
    assert result.engine_key == "as_scope_guard"
    assert result.terminal_state == "COMPLETED"
    assert result.finding_count == 0  # not a finding
    assert result.provider_interacted_with_target is False
