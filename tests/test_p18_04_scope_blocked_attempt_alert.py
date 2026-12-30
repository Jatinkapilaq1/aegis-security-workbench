"""P18-04 (OBS-006): the scope-owned blocked-attempt alert.

Proves the bounded slice recorded in
``docs/fabric_phase_18_out_of_scope_dependency_status.md`` §11 (option B):

- the runtime never executes an out-of-scope action — it records a **blocked attempt**
  (a ``KIND_DENIED`` target-authorization denial). An out-of-scope reference or a denied
  attempt does **not**, by itself, prove a scope-boundary breach;
- the scope engine projects each recorded blocked attempt into a **blocked-attempt
  alert** delivered over the EXISTING user-visible event path (``aegis.web.bus`` → SSE),
  proven through the actual delivery consumer ``bus.next(session)`` — a stored flag alone
  would not satisfy this;
- the alert carries a **source record reference** and **session ownership**, separates
  **recorded** from **delivered** with an honest failure state, dedups on replay, grants
  no execution authority, and expands no scope;
- ``OBS-006`` stays **UNCREDITED** (a blocked attempt is not a breach) and the
  operational router ``aegis/observability/alert.py`` is untouched.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from aegis.fabric import capability_app as app
from aegis.fabric import orchestration, pack_capability_catalog as catalog_mod
from aegis.fabric import records, scope_ledger as sl
from aegis.web import bus, driver

REPO = Path(__file__).resolve().parents[1]


def _denied(session_ref, *, attempt, payload, execution_ref="exec-ref:test"):
    """A KIND_DENIED POLICY_FACT record shaped exactly as orchestration.py:795-807."""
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
        semantic_payload=dict(payload),
    )


def _blocked(session_ref, *, attempt="att-1", execution_ref="exec-ref:test"):
    return _denied(
        session_ref,
        attempt=attempt,
        execution_ref=execution_ref,
        payload={"reason": orchestration.POLICY_REASON_TARGET_DENIED_AUTHORIZATION},
    )


def _store(session_ref, *record_list, store_path=None):
    store = records.RecordStore(session_ref=session_ref, store_path=store_path)
    for record in record_list:
        store.put(record)
    return store


# ---------------------------------------------------------------------------
# The headline: a real delivery through the actual consumer
# ---------------------------------------------------------------------------


def test_blocked_attempt_alert_is_delivered_to_the_bus_consumer():
    session_ref = "session:p18-" + "a"
    live = driver.Session("p18-sid-a", "http://example.test")
    blocked = _blocked(session_ref)
    store = _store(session_ref, blocked)

    outcome = sl.generate_scope_blocked_attempt_alerts(
        record_store=store, session_ref=session_ref, session=live,
        execution_ref="exec-ref:test", execution_attempt_id="att-1",
    )
    assert outcome.terminal_state == "COMPLETED"
    assert outcome.record_count == 1
    assert outcome.delivered_count == 1
    assert outcome.undelivered_count == 0

    alert = outcome.alerts[0]
    assert alert.source_record_ref == blocked.observation_id  # source record reference
    assert alert.session_ref == session_ref                   # session ownership
    assert alert.event_class == "blocked_attempt"
    assert alert.authority == "observed"
    assert alert.recorded is True and alert.delivered is True
    assert alert.delivery_status == sl.SCOPE_ALERT_DELIVERY_DELIVERED
    assert alert.grants_permission is False
    assert alert.expands_scope is False
    assert alert.execution_authorization == "none"
    assert "BLOCKED" in alert.message and "NOT a proven" in alert.message

    # The positive path is proven through the ACTUAL delivery consumer.
    envs, next_index = bus.next(live, 0)
    assert next_index == 1
    assert [e["type"] for e in envs] == ["scope.blocked_attempt"]
    payload = envs[0]["payload"]
    assert payload["kind"] == "scope:blocked_attempt"
    assert payload["alert_id"] == alert.alert_id
    assert payload["source_record_ref"] == blocked.observation_id
    assert payload["session_ref"] == session_ref
    assert payload["event_class"] == "blocked_attempt"
    assert payload["authority"] == "observed"
    assert payload["recorded"] is True
    assert payload["delivered"] is True
    assert payload["delivery_status"] == "delivered"
    assert payload["grants_permission"] is False
    assert payload["expands_scope"] is False
    assert payload["execution_authorization"] == "none"


def test_replay_adds_no_duplicate_notification():
    session_ref = "session:p18-b"
    live = driver.Session("p18-sid-b", "http://example.test")
    store = _store(session_ref, _blocked(session_ref))

    first = sl.generate_scope_blocked_attempt_alerts(
        record_store=store, session_ref=session_ref, session=live)
    assert first.delivered_count == 1
    assert len(live.events) == 1

    second = sl.generate_scope_blocked_attempt_alerts(
        record_store=store, session_ref=session_ref, session=live)
    assert second.delivered_count == 0
    assert second.suppressed_count == 1
    assert second.alerts[0].delivered is False
    assert second.alerts[0].delivery_status == sl.SCOPE_ALERT_DELIVERY_REPLAY_SUPPRESSED

    # No duplicate event was appended.
    assert len(live.events) == 1
    envs, _ = bus.next(live, 0)
    assert [e["type"] for e in envs] == ["scope.blocked_attempt"]


def test_no_consumer_reports_delivery_failure_honestly():
    session_ref = "session:p18-c"
    store = _store(session_ref, _blocked(session_ref))
    outcome = sl.generate_scope_blocked_attempt_alerts(
        record_store=store, session_ref=session_ref, session=None)
    assert outcome.record_count == 1
    assert outcome.delivered_count == 0
    assert outcome.undelivered_count == 1
    alert = outcome.alerts[0]
    assert alert.recorded is True
    assert alert.delivered is False
    assert alert.delivery_status == sl.SCOPE_ALERT_DELIVERY_NO_CONSUMER


# ---------------------------------------------------------------------------
# The distinction: only an actual blocked attempt is alerted
# ---------------------------------------------------------------------------


def test_only_target_authorization_denials_are_alerted():
    session_ref = "session:p18-d"
    store = _store(
        session_ref,
        # an OOS label: also KIND_DENIED but carries no target-authorization reason
        _denied(session_ref, attempt="oos",
                payload={"record_type": sl.RECORD_TYPE_OUT_OF_SCOPE,
                         "scope_label": sl.SCOPE_LABEL_OUT}),
        # a denial for a different reason
        _denied(session_ref, attempt="other", payload={"reason": "SOME_OTHER_REASON"}),
        # the actual blocked attempt
        _blocked(session_ref, attempt="blocked"),
    )
    outcome = sl.generate_scope_blocked_attempt_alerts(
        record_store=store, session_ref=session_ref, session=None)
    assert outcome.record_count == 1
    assert outcome.alerts[0].reason == orchestration.POLICY_REASON_TARGET_DENIED_AUTHORIZATION


def test_no_blocked_attempts_yields_no_alerts():
    session_ref = "session:p18-e"
    store = records.RecordStore(session_ref=session_ref)
    outcome = sl.generate_scope_blocked_attempt_alerts(
        record_store=store, session_ref=session_ref)
    assert outcome.record_count == 0
    assert outcome.alerts == ()
    assert outcome.status_message == "no blocked attempts recorded"
    assert outcome.record_refs == ()  # a read: nothing written


# ---------------------------------------------------------------------------
# Identity: the operation routes to CAP-GOV-SCOPE and OBS-006 stays uncredited
# ---------------------------------------------------------------------------


def test_operation_identity_and_obs_006_uncredited():
    assert app.ENGINE_KEYS[sl.SCOPE_ALERT_OPERATION_ID] == "as_scope_guard"
    assert app._CAPABILITY_BY_OP[sl.SCOPE_ALERT_OPERATION_ID] == "CAP-GOV-SCOPE"
    assert app._PROVIDER_BY_OP[sl.SCOPE_ALERT_OPERATION_ID] == sl.PROVIDER_ID

    registry = catalog_mod.build_pack_capability_registry()
    contract = registry.get("CAP-GOV-SCOPE")
    assert contract is not None
    assert contract.operations[0].operation_id == sl.GOVERNANCE_SCOPE_OPERATION_ID
    assert sl.SCOPE_ALERT_OPERATION_ID in [o.operation_id for o in contract.operations]
    assert registry.validate_all() == []

    credited = set()
    for capability_id in registry.all_ids():
        credited |= set(registry.get(capability_id).answers_sq)
    assert "SQ-OBS-006" not in credited   # a blocked attempt is not a breach
    assert "SQ-OBS-007" not in credited   # P18-05 leaves OBS-007 uncredited (cdn classification only)


def test_operational_alert_router_is_not_on_the_scope_alert_path():
    src = (REPO / "aegis" / "fabric" / "scope_ledger.py").read_text(encoding="utf-8")
    assert "observability.alert" not in src
    assert "from aegis.observability" not in src


# ---------------------------------------------------------------------------
# Application path: the operation through the real conduit
# ---------------------------------------------------------------------------


def test_the_conduit_delivers_the_alert(tmp_path, monkeypatch):
    sid = "p18-conduit"
    session_ref = f"session:{sid}"
    store_path = tmp_path / "fabric" / f"{sid}.json"

    monkeypatch.setattr(app, "_session_store_path", lambda sref: store_path)
    monkeypatch.setattr(
        app, "_fabric_refs",
        lambda **_: (session_ref, "exec:p18", "at:p18", 1))

    live = driver.Session(sid, "http://example.test")
    monkeypatch.setitem(driver.REGISTRY.sessions, sid, live)

    # record one blocked attempt in the session's durable store
    _store(session_ref, _blocked(session_ref, attempt="blocked"), store_path=store_path)

    result = app.run_capability(sl.SCOPE_ALERT_OPERATION_ID, "scope-alert")
    assert result.capability_id == "CAP-GOV-SCOPE"
    assert result.provider_id == sl.PROVIDER_ID
    assert result.engine_key == "as_scope_guard"
    assert result.terminal_state == "COMPLETED"
    assert result.finding_count == 1          # one delivered alert

    envs, _ = bus.next(live, 0)
    assert "scope.blocked_attempt" in [e["type"] for e in envs]
