"""P18-06 (OBS-006): the scope-boundary classifier derives events from linked facts.

This is the runtime-evidence slice recorded in
``docs/fabric_phase_18_out_of_scope_dependency_status.md`` §19-§20. The runtime now
records, for the SAME ``(execution_ref, execution_attempt_id)``:

- the per-attempt applicable scope decision (a ``CLASS_POLICY_FACT`` / ``KIND_DENIED``
  record carrying the full decision AND a POSITIVE ``executed`` fact: whether the attempt
  proceeded to execution after the denial, or stopped at authorization); and
- the per-attempt execution evidence (a derived ``CLASS_TARGET_OBSERVATION`` record with
  ``EXV-EXECUTION-EVIDENCE-1.0`` and ``provider_started`` / ``provider_emitted_output`` /
  ``provider_target_contact``).

**Emitted stdout is not proof of target contact.** A provider may emit diagnostics or
cached output without reaching the target, so the persisted signal says exactly what it
measured. ``provider_target_contact`` is true only when the provider received an HTTP
response from the requested target's ``(host, port)`` - the runtime's one positive,
target-bound signal. The classifier reads only recorded facts (AUTH O) and:

- asserts ``observed_boundary_crossing`` ONLY when target-bound interaction is POSITIVELY
  recorded (``provider_target_contact``) AND a per-attempt deny decision proceeded to
  execution for the same attempt. A real record-only run against a reachable, denied
  target now derives this class;
- labels a denial ``blocked_attempt`` ONLY when the decision POSITIVELY records
  ``executed is False`` - never inferred from a missing record, so an unavailable evidence
  write can never read as a blocked attempt;
- stays ``unknown`` + ``refused_assertion`` for anything else (never infer "no breach");
- keys every fact to the exact attempt, so a later scope change cannot reinterpret an
  earlier execution.

``OBS-006`` stays UNCREDITED; ``aegis/observability/alert.py`` is untouched.

Beyond the classifier, this file closes the acceptance chain end to end:

- the producer unit tests pin ``orchestration._provider_contacts_target``: the verdict
  comes from **this attempt's parsed provider response**, and a missing/malformed
  ``status_code`` or a response from a **different endpoint** stays ``False`` (``unknown``);
- a controlled record-only denial is driven through the REAL application entry
  (``gate.probe_fingerprint``) and its **durable** records are reopened with a fresh
  ``RecordStore`` reading back from disk;
- the production boundary operation (``capability_app.run_capability``) delivers the
  resulting crossing to the ACTUAL alert consumer (``aegis.web.bus``), proven by wording,
  source reference, session ownership and the no-grant fields;
- replay (a second delivery) adds no duplicate, and a later per-attempt decision cannot
  reclassify an earlier crossing.
"""

from __future__ import annotations

import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from config import settings as _settings
from aegis.fabric import capability_app as app
from aegis.fabric import gate as gate_mod
from aegis.fabric import orchestration, pack_capability_catalog as catalog_mod
from aegis.fabric import records, scope_ledger as sl
from aegis.fabric.adapter import make_httpx_probe_compat_adapter
from aegis.observability.trace import reset_session_id, set_session_id
from aegis.fabric.events import EventRegistry
from aegis.fabric.records import EvidenceStore
from aegis.fabric.registry import CapabilityRegistry
from aegis.fabric.resolve import CEILING_ON, OWNERSHIP_FABRIC
from aegis.fabric.standin_provider import (
    STANDIN_VERSION,
    make_standin_provider_exe,
)
from aegis.fabric.truth import OwnershipCutover
from aegis.web import bus, driver

REPO = Path(__file__).resolve().parents[1]


def _denied_with_decision(session_ref, *, attempt, executed=False,
                          execution_ref="exec-ref:test"):
    obs_id = records.derive_observation_id(
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=attempt,
        record_class=records.CLASS_POLICY_FACT,
        record_kind=records.KIND_DENIED,
        producer_id="SYSTEM",
        producer_version="1.0.0",
        local_record_key=f"deny:authz:{attempt}",
    )
    return records.ObservationRecord(
        observation_id=obs_id,
        record_class=records.CLASS_POLICY_FACT,
        record_kind=records.KIND_DENIED,
        observed_at_utc=datetime.now(timezone.utc),
        execution_mode=records.MODE_AUTHORITATIVE_LEGACY,
        capability_id=orchestration.CAPABILITY_ID,
        operation_id=orchestration.OPERATION_ID,
        execution_ref=execution_ref,
        execution_attempt_id=attempt,
        session_ref=session_ref,
        semantic_payload={
            "reason": orchestration.POLICY_REASON_TARGET_DENIED_AUTHORIZATION,
            "decision": {"verdict": "deny", "allowed": True, "enforced": False,
                         "reason": "OUT_OF_SCOPE", "host_normalized": "denied.test",
                         "port": 80, "policy_version": "1"},
            "executed": bool(executed),
        },
    )


def _executed(session_ref, *, attempt, target_ref="http://denied.test",
              execution_ref="exec-ref:test", derivation_rule_id=None):
    obs_id = records.derive_observation_id(
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=attempt,
        record_class=records.CLASS_TARGET_OBSERVATION,
        record_kind=records.KIND_POSITIVE,
        producer_id=orchestration.PROVIDER_ID,
        producer_version="1.0.0",
        local_record_key=f"obs:{attempt}",
    )
    return records.ObservationRecord(
        observation_id=obs_id,
        record_class=records.CLASS_TARGET_OBSERVATION,
        record_kind=records.KIND_POSITIVE,
        observed_at_utc=datetime.now(timezone.utc),
        execution_mode=records.MODE_AUTHORITATIVE_FABRIC,
        capability_id="CAP-WEB-FINGERPRINT",
        operation_id="OP-WEB-FINGERPRINT",
        execution_ref=execution_ref,
        execution_attempt_id=attempt,
        session_ref=session_ref,
        target_refs=(target_ref,),
        provider_id="PROV-WEB-HTTPX",
        adapter_id="ADP-WEB-HTTPX",
        provider_version="1.0.0",
        adapter_version="1.0.0",
        normalizer_schema_version="1.0.0",
        evidence_refs=(f"evidence:{attempt}",),
        semantic_payload={"url": target_ref, "status_code": 200},
        derivation_rule_id=derivation_rule_id,
    )


def _evidence(session_ref, *, attempt, emitted_output, started=True,
              target_contact=False, execution_ref="exec-ref:test"):
    """A per-attempt execution-evidence record.

    ``emitted_output`` is the stdout signal under its actual meaning; it is NOT target
    contact. ``target_contact`` is the ``provider_target_contact`` field the runtime
    producer records (orchestration); the synthetic form here exercises the classifier's
    reserved crossing branch deterministically.
    """
    obs_id = records.derive_observation_id(
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=attempt,
        record_class=records.CLASS_TARGET_OBSERVATION,
        record_kind=records.KIND_POSITIVE,
        producer_id=orchestration.PROVIDER_ID,
        producer_version="1.0.0",
        local_record_key=f"execution-evidence:{attempt}",
    )
    payload = {
        "provider_started": bool(started),
        "provider_emitted_output": bool(emitted_output),
    }
    if target_contact:
        payload["provider_target_contact"] = True
    return records.ObservationRecord(
        observation_id=obs_id,
        record_class=records.CLASS_TARGET_OBSERVATION,
        record_kind=records.KIND_POSITIVE,
        observed_at_utc=datetime.now(timezone.utc),
        execution_mode=records.MODE_AUTHORITATIVE_FABRIC,
        capability_id=orchestration.CAPABILITY_ID,
        operation_id=orchestration.OPERATION_ID,
        execution_ref=execution_ref,
        execution_attempt_id=attempt,
        session_ref=session_ref,
        provider_id=orchestration.PROVIDER_ID,
        adapter_id=orchestration.ADAPTER_ID,
        provider_version="1.0.0",
        adapter_version="1.0.0",
        normalizer_schema_version="1.0.0",
        evidence_refs=(f"evidence:{attempt}",),
        truth_authority_ceiling="derived",
        derivation_rule_id=records.EXECUTION_EVIDENCE_DERIVATION_RULE_ID,
        input_refs=(attempt,),
        semantic_payload=payload,
    )


def _store(session_ref, *record_list, store_path=None):
    store = records.RecordStore(session_ref=session_ref, store_path=store_path)
    for record in record_list:
        store.put(record)
    return store


# ---------------------------------------------------------------------------
# blocked attempt: a POSITIVE "did not execute" fact, never an inference
# ---------------------------------------------------------------------------


def test_blocked_attempt_is_blocked():
    session_ref = "session:p18-06-blocked"
    store = _store(session_ref, _denied_with_decision(session_ref, attempt="att-1"))
    outcome = sl.classify_scope_boundary_events(record_store=store, session_ref=session_ref)
    assert outcome.blocked_attempt_count == 1
    assert outcome.crossing_count == 0
    assert outcome.unknown_count == 0
    assert outcome.refused_assertion is False
    assert [e.event_class for e in outcome.events] == [sl.BOUNDARY_EVENT_CLASS_BLOCKED]
    assert outcome.events[0].applicable_scope_decision["verdict"] == "deny"


def test_denied_but_executed_cannot_be_read_as_blocked():
    """A denial that PROCEEDED to execution must never read as a blocked attempt."""
    session_ref = "session:p18-06-deny-exec"
    store = _store(session_ref, _denied_with_decision(session_ref, attempt="att-2",
                                                      executed=True))
    outcome = sl.classify_scope_boundary_events(record_store=store, session_ref=session_ref)
    assert outcome.blocked_attempt_count == 0
    assert outcome.crossing_count == 0
    assert outcome.unknown_count == 1
    assert outcome.refused_assertion is True
    assert [e.event_class for e in outcome.events] == [sl.BOUNDARY_EVENT_CLASS_UNKNOWN]


# ---------------------------------------------------------------------------
# stdout is not target contact: the crossing class stays unknown
# ---------------------------------------------------------------------------


def test_emitted_output_is_not_target_contact_and_stays_unknown():
    session_ref = "session:p18-06-emitted"
    store = _store(
        session_ref,
        _denied_with_decision(session_ref, attempt="att-x", executed=True),
        _evidence(session_ref, attempt="att-x", emitted_output=True),
        _executed(session_ref, attempt="att-x"),
    )
    outcome = sl.classify_scope_boundary_events(record_store=store, session_ref=session_ref)
    assert outcome.crossing_count == 0
    assert outcome.blocked_attempt_count == 0
    assert outcome.unknown_count == 1
    assert outcome.refused_assertion is True
    assert all(e.event_class == sl.BOUNDARY_EVENT_CLASS_UNKNOWN for e in outcome.events)


def test_unavailable_companion_evidence_does_not_read_as_blocked():
    """The denial proceeded to execution but its evidence write was unavailable.

    The decision's positive ``executed`` fact means the classifier must NOT infer a
    blocked attempt from the missing evidence record (TRUTH-6)."""
    session_ref = "session:p18-06-unavailable"
    store = _store(session_ref, _denied_with_decision(session_ref, attempt="att-u",
                                                      executed=True))
    outcome = sl.classify_scope_boundary_events(record_store=store, session_ref=session_ref)
    assert outcome.blocked_attempt_count == 0
    assert outcome.crossing_count == 0
    assert outcome.unknown_count == 1
    assert outcome.refused_assertion is True


# ---------------------------------------------------------------------------
# the reserved class is reachable GIVEN positive target-bound contact
# ---------------------------------------------------------------------------


def test_crossing_requires_positive_target_bound_contact():
    session_ref = "session:p18-06-cross"
    live = driver.Session("p18-06-sid-cross", "http://denied.test")
    store = _store(
        session_ref,
        _denied_with_decision(session_ref, attempt="att-x", executed=True),
        _evidence(session_ref, attempt="att-x", emitted_output=True, target_contact=True),
        _executed(session_ref, attempt="att-x"),
    )
    outcome = sl.classify_scope_boundary_events(record_store=store, session_ref=session_ref)
    assert outcome.crossing_count == 1
    assert outcome.blocked_attempt_count == 0
    assert outcome.unknown_count == 0
    assert outcome.refused_assertion is False
    assert [e.event_class for e in outcome.events] == [sl.BOUNDARY_EVENT_CLASS_CROSSING]

    sl.deliver_scope_boundary_crossings(
        record_store=store, outcome=outcome, session_ref=session_ref,
        session=live, execution_ref="exec-ref:test",
    )
    envs, _ = bus.next(live, 0)
    assert [e["type"] for e in envs] == ["scope.blocked_attempt"]
    assert envs[0]["payload"]["event_class"] == sl.BOUNDARY_EVENT_CLASS_CROSSING
    assert envs[0]["payload"]["grants_permission"] is False
    assert envs[0]["payload"]["expands_scope"] is False
    assert envs[0]["payload"]["execution_authorization"] == "none"


def test_crossing_is_sourced_at_evidence_when_no_observation_recorded():
    session_ref = "session:p18-06-evidence-only"
    store = _store(
        session_ref,
        _denied_with_decision(session_ref, attempt="att-e", executed=True),
        _evidence(session_ref, attempt="att-e", emitted_output=True, target_contact=True),
    )
    outcome = sl.classify_scope_boundary_events(record_store=store, session_ref=session_ref)
    assert outcome.crossing_count == 1
    assert outcome.events[0].event_class == sl.BOUNDARY_EVENT_CLASS_CROSSING


# ---------------------------------------------------------------------------
# later scope change cannot reinterpret an earlier execution
# ---------------------------------------------------------------------------


def test_later_scope_change_cannot_reinterpret_an_earlier_execution():
    session_ref = "session:p18-06-later"
    store = _store(
        session_ref,
        _evidence(session_ref, attempt="a", emitted_output=True),
        _executed(session_ref, attempt="a"),
        _denied_with_decision(session_ref, attempt="b"),
    )
    outcome = sl.classify_scope_boundary_events(record_store=store, session_ref=session_ref)
    classes = {e.event_class for e in outcome.events}
    assert outcome.crossing_count == 0
    assert outcome.blocked_attempt_count == 1
    assert outcome.unknown_count == 1
    assert classes == {sl.BOUNDARY_EVENT_CLASS_UNKNOWN, sl.BOUNDARY_EVENT_CLASS_BLOCKED}


# ---------------------------------------------------------------------------
# incomplete provenance stays unknown + refused
# ---------------------------------------------------------------------------


def test_incomplete_provenance_a_observation_without_evidence():
    session_ref = "session:p18-06-ipa"
    store = _store(session_ref, _executed(session_ref, attempt="x"))
    outcome = sl.classify_scope_boundary_events(record_store=store, session_ref=session_ref)
    assert outcome.crossing_count == 0
    assert outcome.unknown_count == 1
    assert outcome.refused_assertion is True


def test_incomplete_provenance_b_started_but_not_emitted():
    session_ref = "session:p18-06-ipb"
    store = _store(
        session_ref,
        _denied_with_decision(session_ref, attempt="x", executed=True),
        _evidence(session_ref, attempt="x", started=True, emitted_output=False),
        _executed(session_ref, attempt="x"),
    )
    outcome = sl.classify_scope_boundary_events(record_store=store, session_ref=session_ref)
    assert outcome.crossing_count == 0
    assert outcome.unknown_count == 1
    assert outcome.refused_assertion is True


def test_incomplete_provenance_c_evidence_and_observation_without_decision():
    session_ref = "session:p18-06-ipc"
    store = _store(
        session_ref,
        _evidence(session_ref, attempt="x", emitted_output=True),
        _executed(session_ref, attempt="x"),
    )
    outcome = sl.classify_scope_boundary_events(record_store=store, session_ref=session_ref)
    assert outcome.crossing_count == 0
    assert outcome.unknown_count == 1
    assert outcome.refused_assertion is True


def test_derived_observation_with_foreign_rule_is_ignored():
    session_ref = "session:p18-06-derived"
    store = _store(session_ref, _executed(session_ref, attempt="x",
                                          derivation_rule_id="some-other-rule:1.0"))
    outcome = sl.classify_scope_boundary_events(record_store=store, session_ref=session_ref)
    assert outcome.crossing_count == 0
    assert outcome.blocked_attempt_count == 0
    assert outcome.unknown_count == 0
    assert outcome.events == ()


# ---------------------------------------------------------------------------
# real record-only run: the runtime derives a crossing from its own facts
# ---------------------------------------------------------------------------


class _TargetHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"<html><head><title>denied target</title></head><body>ok</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Server", "denied-target")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture()
def loopback_target():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _TargetHandler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{srv.server_address[1]}/"
    finally:
        srv.shutdown()
        srv.server_close()


def _run_record_only_denied(tmp_path, *, target, session_ref):
    """Drive the real record-only-deny path against ``target`` with the standin provider.

    A target the policy DENIES but enforcement-off lets proceed (targets.py:200) - the
    only honest crossing. Returns (outcome, store, env).
    """
    store = records.RecordStore(
        session_ref=session_ref, store_path=tmp_path / "fabric" / "records.json"
    )
    exe = make_standin_provider_exe(str(tmp_path))
    adapter = make_httpx_probe_compat_adapter(
        known_provider_versions=frozenset({STANDIN_VERSION}),
        unsupported_provider_versions=frozenset(),
    )
    env = orchestration.FabricEnvironment(
        registry=CapabilityRegistry(),
        adapter=adapter,
        ownership=OwnershipCutover(),
        event_registry=EventRegistry(),
        evidence_store=EvidenceStore(),
        httpx_executable=exe,
        provider_version=STANDIN_VERSION,
        known_provider_versions=frozenset({STANDIN_VERSION}),
        unsupported_provider_versions=frozenset(),
        workspace_base=str(tmp_path),
        session_ref=session_ref,
        boot_id="boot:test:0",
        principal="pytest",
        ceiling=CEILING_ON,
        timeout_s=15.0,
        record_store=store,
    )
    env.ownership.set_ownership(
        orchestration.CAPABILITY_ID, orchestration.OPERATION_ID, OWNERSHIP_FABRIC
    )
    was_targets = _settings.ALLOWED_TARGETS
    was_enforced = _settings.TARGET_ENFORCEMENT
    _settings.ALLOWED_TARGETS = ["somewhere-else.test"]
    _settings.TARGET_ENFORCEMENT = False
    try:
        outcome = orchestration.FabricPipeline(env).run(target, enforced=False)
    finally:
        _settings.ALLOWED_TARGETS = was_targets
        _settings.TARGET_ENFORCEMENT = was_enforced
    return outcome, store, env


def _evidence_payload(store):
    evidence = [
        r for r in store.records()
        if getattr(r, "derivation_rule_id", None)
        == records.EXECUTION_EVIDENCE_DERIVATION_RULE_ID
    ]
    assert len(evidence) == 1
    return evidence[0].semantic_payload


def test_real_record_only_run_derives_a_crossing_when_provider_reaches_denied_target(
        tmp_path, loopback_target):
    """A denied target the provider actually reaches is a recorded crossing."""
    session_ref = "session:p18-06-real-cross"
    outcome, store, env = _run_record_only_denied(
        tmp_path, target=loopback_target, session_ref=session_ref
    )
    assert outcome.terminal_state == "COMPLETED"
    assert env.provenance_unavailable_refs == []

    payload = _evidence_payload(store)
    assert payload["provider_started"] is True
    assert payload["provider_emitted_output"] is True
    assert payload["provider_target_contact"] is True

    boundary = sl.classify_scope_boundary_events(record_store=store, session_ref=session_ref)
    assert boundary.crossing_count == 1
    assert boundary.blocked_attempt_count == 0
    assert boundary.unknown_count == 0
    assert boundary.refused_assertion is False
    assert [e.event_class for e in boundary.events] == [sl.BOUNDARY_EVENT_CLASS_CROSSING]


def test_real_record_only_run_without_target_contact_stays_unknown(tmp_path):
    """A launched provider that reaches nothing is not contact: no crossing is claimed.

    ``127.0.0.1:1`` is denied by policy and the connection is refused, so the provider
    starts but receives no response - ``provider_target_contact`` must be False and the
    classifier must refuse to assert, not invent a crossing.
    """
    session_ref = "session:p18-06-real-nocontact"
    outcome, store, _env = _run_record_only_denied(
        tmp_path, target="http://127.0.0.1:1/", session_ref=session_ref
    )
    assert outcome.provider_started is True

    payload = _evidence_payload(store)
    assert payload["provider_emitted_output"] is False
    assert payload["provider_target_contact"] is False

    boundary = sl.classify_scope_boundary_events(record_store=store, session_ref=session_ref)
    assert boundary.crossing_count == 0
    assert boundary.blocked_attempt_count == 0
    assert boundary.unknown_count == 1
    assert boundary.refused_assertion is True


# ---------------------------------------------------------------------------
# Identity / crediting / router untouched
# ---------------------------------------------------------------------------


def test_identity_and_obs006_stays_uncredited():
    assert app.ENGINE_KEYS[sl.BOUNDARY_EVENT_OPERATION_ID] == "as_scope_guard"
    assert app._CAPABILITY_BY_OP[sl.BOUNDARY_EVENT_OPERATION_ID] == "CAP-GOV-SCOPE"
    assert app._PROVIDER_BY_OP[sl.BOUNDARY_EVENT_OPERATION_ID] == sl.PROVIDER_ID

    registry = catalog_mod.build_pack_capability_registry()
    contract = registry.get("CAP-GOV-SCOPE")
    assert sl.BOUNDARY_EVENT_OPERATION_ID in [o.operation_id for o in contract.operations]
    assert registry.validate_all() == []

    credited = set()
    for capability_id in registry.all_ids():
        credited |= set(registry.get(capability_id).answers_sq)
    assert "SQ-OBS-006" not in credited
    assert "SQ-OBS-007" not in credited


def test_operational_alert_router_is_untouched():
    src = (REPO / "aegis" / "fabric" / "scope_ledger.py").read_text(encoding="utf-8")
    assert "observability.alert" not in src
    assert "from aegis.observability" not in src


def test_boundary_operation_runs_without_delivering_or_finding():
    live = driver.Session("p18-06-sid-f", "http://denied.test")
    result = app.run_capability(sl.BOUNDARY_EVENT_OPERATION_ID, "scope-boundary-event")
    assert result.capability_id == "CAP-GOV-SCOPE"
    assert result.terminal_state == "COMPLETED"
    assert result.finding_count == 0
    envs, _ = bus.next(live, 0)
    assert "scope.boundary_event" not in [e["type"] for e in envs]


# ---------------------------------------------------------------------------
# the contact verdict comes from THIS attempt's parsed provider response;
# a missing/malformed status or a different endpoint is never contact
# ---------------------------------------------------------------------------


def _normalized(url, status_code):
    return {"input": url, "url": url, "status_code": status_code}


def test_contact_verdict_requires_a_response_from_the_requested_endpoint():
    target = "http://127.0.0.1:8080/path"
    assert orchestration._provider_contacts_target(
        [{"input": target, "url": "http://127.0.0.1:8080/", "status_code": 200}], target
    ) is True
    # a URL written with and without an explicit default port is the same endpoint
    assert orchestration._provider_contacts_target(
        [{"url": "https://api.example.test/", "status_code": 200}], "https://api.example.test"
    ) is True
    assert orchestration._provider_contacts_target(
        [{"url": "https://api.example.test:443/", "status_code": 200}], "https://api.example.test/"
    ) is True


def test_contact_verdict_stays_false_when_status_is_missing_or_malformed():
    target = "http://127.0.0.1:8080/"
    for bad in (None, 200.0, "200", True, False):
        assert orchestration._provider_contacts_target(
            [{"url": target, "status_code": bad}], target
        ) is False
    assert orchestration._provider_contacts_target([{"url": target}], target) is False
    assert orchestration._provider_contacts_target([], target) is False
    assert orchestration._provider_contacts_target(["not-a-mapping"], target) is False


def test_contact_verdict_ignores_a_response_from_a_different_endpoint():
    target = "http://127.0.0.1:8080/"
    for other in (
        "http://127.0.0.1:9090/",     # different port
        "http://127.0.0.1/",          # default port, not 8080
        "http://other.test:8080/",    # different host
        "",                            # unusable endpoint
    ):
        assert orchestration._provider_contacts_target(
            [{"url": other, "status_code": 200}], target
        ) is False
    # an unusable requested target can never register contact
    assert orchestration._provider_contacts_target(
        [{"url": target, "status_code": 200}], ""
    ) is False


# ---------------------------------------------------------------------------
# production caller: the controlled record-only denial, its durable records,
# and the crossing delivered to the ACTUAL alert consumer
# ---------------------------------------------------------------------------


def _run_production_record_only_denial(monkeypatch, tmp_path, *, sid, target):
    """Drive a denied target the policy records but enforcement lets proceed.

    Uses the REAL application entry (``gate.probe_fingerprint`` -> ``agent._stage_scan``)
    with the bundled httpx-compatible provider replaced by the deterministic stand-in, so
    the runtime's own targeted run produces the per-attempt decision AND execution
    evidence and persists them to the session's durable store.
    """
    exe = make_standin_provider_exe(str(tmp_path))
    monkeypatch.setitem(_settings.PATHS, "httpx", exe)
    monkeypatch.setattr(_settings, "FABRIC_CEILING", "ON")
    monkeypatch.setattr(_settings, "FABRIC_OWNERSHIP", "FABRIC")
    monkeypatch.setattr(_settings, "ALLOWED_TARGETS", ["somewhere-else.test"])
    monkeypatch.setattr(_settings, "TARGET_ENFORCEMENT", False)
    token = set_session_id(sid)
    try:
        return gate_mod.probe_fingerprint(target)
    finally:
        reset_session_id(token)


def test_record_only_denial_persists_a_durable_crossing_through_production_caller(
        monkeypatch, tmp_path, loopback_target):
    """The record-only denial reaches the store on disk; a fresh store reads a crossing."""
    sid = "p18-06-prod-cross"
    session_ref = f"session:{sid}"
    result = _run_production_record_only_denial(
        monkeypatch, tmp_path, sid=sid, target=loopback_target
    )
    assert result.terminal_state == "COMPLETED"
    assert result.provider_started is True

    # Reopen the durable records with a NEW store (not the run's in-memory instance).
    store_path = app._session_store_path(session_ref)
    assert store_path.exists()
    reopened = records.RecordStore(session_ref=session_ref, store_path=store_path)
    payload = _evidence_payload(reopened)
    assert payload["provider_started"] is True
    assert payload["provider_target_contact"] is True

    boundary = sl.classify_scope_boundary_events(record_store=reopened, session_ref=session_ref)
    assert boundary.crossing_count == 1
    assert boundary.blocked_attempt_count == 0
    assert boundary.unknown_count == 0
    assert boundary.refused_assertion is False
    assert [e.event_class for e in boundary.events] == [sl.BOUNDARY_EVENT_CLASS_CROSSING]


def test_recorded_crossing_reaches_the_alert_consumer_with_wording_and_source(
        monkeypatch, tmp_path, loopback_target):
    """The production boundary operation delivers the crossing to the real consumer."""
    sid = "p18-06-prod-alert"
    session_ref = f"session:{sid}"
    _run_production_record_only_denial(
        monkeypatch, tmp_path, sid=sid, target=loopback_target
    )

    live = driver.Session(sid, loopback_target)
    monkeypatch.setitem(driver.REGISTRY.sessions, sid, live)
    token = set_session_id(sid)
    try:
        result = app.run_capability(sl.BOUNDARY_EVENT_OPERATION_ID, loopback_target)
    finally:
        reset_session_id(token)
    assert result.finding_count == 0

    # Proven through the ACTUAL delivery consumer, not a stored flag.
    envs, _ = bus.next(live, 0)
    scope_envs = [e for e in envs if e["type"] == "scope.blocked_attempt"]
    assert len(scope_envs) == 1
    payload = scope_envs[0]["payload"]
    assert payload["kind"] == sl.SCOPE_ALERT_EVENT_KIND
    assert payload["event_class"] == sl.BOUNDARY_EVENT_CLASS_CROSSING
    assert payload["session_ref"] == session_ref
    assert payload["authority"] == "observed"
    assert payload["grants_permission"] is False
    assert payload["expands_scope"] is False
    assert payload["execution_authorization"] == "none"

    # The source reference resolves to a real recorded fact in this session's store.
    store = records.RecordStore(
        session_ref=session_ref, store_path=app._session_store_path(session_ref)
    )
    ids = {r.observation_id for r in store.records()}
    assert payload["source_record_ref"] in ids

    # Correct wording for a crossing - never the blocked-attempt wording.
    assert "recorded boundary crossing" in payload["message"]
    assert "TARGET-BOUND interaction" in payload["message"]
    assert "BLOCKED" not in payload["message"]


def test_crossing_delivery_is_replay_safe_and_deduped():
    """A second delivery of the same crossing adds no duplicate notification."""
    session_ref = "session:p18-06-replay"
    live = driver.Session("p18-06-sid-replay", "http://denied.test")
    store = _store(
        session_ref,
        _denied_with_decision(session_ref, attempt="att-r", executed=True),
        _evidence(session_ref, attempt="att-r", emitted_output=True, target_contact=True),
        _executed(session_ref, attempt="att-r"),
    )
    outcome = sl.classify_scope_boundary_events(record_store=store, session_ref=session_ref)

    first = sl.deliver_scope_boundary_crossings(
        record_store=store, outcome=outcome, session_ref=session_ref,
        session=live, execution_ref="exec-ref:test",
    )
    assert len(first) == 1
    assert len(live.events) == 1

    second = sl.deliver_scope_boundary_crossings(
        record_store=store, outcome=outcome, session_ref=session_ref,
        session=live, execution_ref="exec-ref:test",
    )
    assert len(second) == 1          # the crossing is still reported
    assert len(live.events) == 1     # but no duplicate was streamed
    envs, _ = bus.next(live, 0)
    assert [e["type"] for e in envs] == ["scope.blocked_attempt"]


def test_later_denial_for_another_attempt_does_not_reclassify_a_crossing():
    """A later per-attempt denial cannot reinterpret an earlier recorded crossing."""
    session_ref = "session:p18-06-later-cross"
    store = _store(
        session_ref,
        _denied_with_decision(session_ref, attempt="a", executed=True),
        _evidence(session_ref, attempt="a", emitted_output=True, target_contact=True),
        _executed(session_ref, attempt="a"),
        _denied_with_decision(session_ref, attempt="b"),
    )
    outcome = sl.classify_scope_boundary_events(record_store=store, session_ref=session_ref)
    assert outcome.crossing_count == 1
    assert outcome.blocked_attempt_count == 1
    assert outcome.unknown_count == 0
    assert {e.event_class for e in outcome.events} == {
        sl.BOUNDARY_EVENT_CLASS_CROSSING, sl.BOUNDARY_EVENT_CLASS_BLOCKED
    }
