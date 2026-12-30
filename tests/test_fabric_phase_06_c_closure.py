"""Phase-06 consolidation tests (closure): authority trust boundary + flag clarity.

Proves at the APPLICATION boundary that parsing a correctly shaped session
authorization snapshot does NOT itself grant authority: authority only flows
through the existing FX-015/FX-016 + scope/principal/policy/revocation checks
against server-resolved execution identity. Also proves the consent-only
``execution_authorized`` flag and ``effective_execution_authorized`` stay
distinct ledger classifications and that NEITHER dispatches execution in this
planning engine.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from aegis.fabric import investigation_engine
from aegis.fabric.records import (
    RecordStore,
    is_investigation_decision_derived,
)
from aegis.intel import investigation as _inv


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _authorized_test(sid: str = "s1", seq: int = 5) -> dict:
    t = _inv.test_record(
        sid, seq, status="planned", operation="OP-WEB-XSS-REFLECTION",
        engine_or_tool="web_reflection",
    )
    t["status"] = "authorized"
    return t


_CONSENT_PLAN = {
    "status": "running",
    "autopilot": False,
    "steps": [
        {"step_id": "0:scan", "intent": "OP-WEB-XSS-REFLECTION",
         "target_changing": True, "state": "running",
         "consent": {"decision": "approved", "by": "user", "ts": 1.0}},
    ],
}


def _well_formed_bag(*, execution_ref: str, principal: str = "principal:opal",
                     consent_ref: str = "consent:1", auth_ref: str = "auth:1",
                     policy_version: str = "policy:1.0",
                     revoked: tuple = ()) -> dict:
    """A CORRECTLY SHAPED session authorization bag (parses cleanly)."""
    now = utcnow()
    return {
        "authorization_snapshot": {
            "snapshot_ref": auth_ref,
            "issued_at_utc": (now - timedelta(minutes=1)).isoformat(),
            "valid_until_utc": (now + timedelta(hours=1)).isoformat(),
            "principal": principal,
            "scope_ref": "scope:exv-web",
            "policy_version": policy_version,
        },
        "consent_snapshot": {
            "consent_ref": consent_ref,
            "execution_ref": execution_ref,
            "operation_id": "OP-EXV-INVESTIGATE",
            "operator": principal,
            "granted_at_utc": (now - timedelta(minutes=1)).isoformat(),
            "valid_until_utc": (now + timedelta(hours=1)).isoformat(),
        },
        "principal": principal,
        "in_scope": True,
        "policy_version": policy_version,
        "revoked_snapshot_refs": list(revoked),
    }


def _run_app_with(t, bag, tmp_path, monkeypatch):
    import aegis.fabric.capability_app as app

    def fake_store_path(session_ref: str):
        return tmp_path / "fabric_closure" / f"{session_ref.replace(':', '_')}.json"

    monkeypatch.setattr(app, "_session_store_path", fake_store_path)
    monkeypatch.setattr(app, "_fabric_refs", lambda **_: (
        "session:s1", "exec:closure", "at:closure", 1,))
    monkeypatch.setattr(app, "_load_session_investigation", lambda sref: (t,))
    monkeypatch.setattr(app, "_load_session_plan", lambda sref: _CONSENT_PLAN)
    monkeypatch.setattr(app, "_load_session_authorization", lambda sref: bag)

    result = app.run_capability(investigation_engine.OPERATION_ID, "target-1")
    store = RecordStore(session_ref="session:s1",
                        store_path=app._session_store_path("session:s1"))
    decision = [r for r in store.records()
                if is_investigation_decision_derived(r)][0]
    return result, decision.semantic_payload


def test_parse_never_grants_and_run_denies(tmp_path, monkeypatch):
    import aegis.fabric.capability_app as app

    forged = _well_formed_bag(execution_ref="exec:foreign")  # correctly shaped, foreign bound
    parsed_auth = app._parse_authorization_snapshot(forged["authorization_snapshot"])
    parsed_consent = app._parse_consent_snapshot(forged["consent_snapshot"])
    assert parsed_auth is not None and parsed_auth.is_current()
    assert parsed_consent is not None
    assert parsed_auth.principal == "principal:opal"

    t = _authorized_test()
    result, payload = _run_app_with(t, forged, tmp_path, monkeypatch)
    assert payload["execution_authorized"] is True          # consent view
    assert payload["effective_execution_authorized"] is False  # binding forged
    assert result.provider_interacted_with_target is False
    assert payload["would_execute_here"] is False


def test_bare_authorization_without_consent_snapshot_never_grants(tmp_path, monkeypatch):
    import aegis.fabric.capability_app as app

    bag = _well_formed_bag(execution_ref="exec:closure")
    del bag["consent_snapshot"]       # authorization snapshot alone, no consent
    parsed_auth = app._parse_authorization_snapshot(bag["authorization_snapshot"])
    assert parsed_auth is not None
    t = _authorized_test()
    result, payload = _run_app_with(t, bag, tmp_path, monkeypatch)
    assert payload["execution_authorized"] is True
    assert payload["effective_execution_authorized"] is False
    assert result.provider_interacted_with_target is False


def test_malformed_session_authorization_fails_closed(tmp_path, monkeypatch):
    import aegis.fabric.capability_app as app

    assert app._parse_authorization_snapshot(
        {"snapshot_ref": "auth:1", "issued_at_utc": "not-a-datetime"}
    ) is None
    assert app._parse_consent_snapshot({"execution_ref": "exec:closure"}) is None
    t = _authorized_test()
    result, payload = _run_app_with(t, {}, tmp_path, monkeypatch)
    assert payload["effective_execution_authorized"] is False
    assert investigation_engine.AUTHZ_SNAPSHOT_CURRENT in payload["authorization_failures"]
    assert result.provider_interacted_with_target is False


def test_revoked_well_formed_snapshot_never_grants(tmp_path, monkeypatch):
    bag = _well_formed_bag(execution_ref="exec:closure", revoked=("auth:1",))
    t = _authorized_test()
    result, payload = _run_app_with(t, bag, tmp_path, monkeypatch)
    assert payload["execution_authorized"] is True
    assert payload["effective_execution_authorized"] is False
    assert investigation_engine.AUTHZ_REVOCATION in payload["authorization_failures"]
    assert result.provider_interacted_with_target is False


def test_neither_flag_dispatching_planning_engine(tmp_path, monkeypatch):
    # Both flags True for a fully authorized step; the planning engine still
    # refuses to dispatch: classification is not execution.
    bag = _well_formed_bag(execution_ref="exec:closure")
    t = _authorized_test()
    result, payload = _run_app_with(t, bag, tmp_path, monkeypatch)
    assert payload["execution_authorized"] is True
    assert payload["effective_execution_authorized"] is True
    assert payload["would_execute_here"] is False
    assert result.provider_interacted_with_target is False
    assert result.provider_started is True       # classifier ran


def test_payload_keeps_flags_distinct_across_both_runs():
    # Consent-only session: execution_authorized=True but effective=False.
    # The two ledger fields are never conflated on the durable record.
    t = _authorized_test(sid="s1b")
    import tempfile
    from pathlib import Path
    store = RecordStore(
        session_ref="session:s1b",
        store_path=Path(tempfile.mkdtemp()) / "store.json",
    )
    outcome = investigation_engine.run_investigation_engine(
        investigation_records=(t,),
        session_ref="session:s1b",
        execution_ref="exec:test",
        execution_attempt_id="at:test",
        record_store=store,
        plan_steps=_CONSENT_PLAN["steps"],
    )
    assert outcome.execution_authorized_steps == 1
    assert outcome.effective_execution_authorized_steps == 0
    payload = store.records()[0].semantic_payload
    assert payload["execution_authorized"] is True
    assert payload["effective_execution_authorized"] is False
    assert payload["authorization_failures"] != []
