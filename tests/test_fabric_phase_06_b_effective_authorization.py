"""Focused tests for CAP-EXV-STATE P6-02: consent-step integration.

Distinguishes step consent from EFFECTIVE execution authorization. An approved
consent entry alone must NOT bypass the existing scope/principal/operation-
policy/expiry/revocation checks: ``effective_execution_authorization`` REUSES
the existing FX-015 authorization snapshot (``resolve.AuthorizationSnapshot``),
FX-016 operator-consent snapshot (``resolve.OperatorConsentSnapshot``), the
current-scope/principal/policy boundaries, and the FX-005
``providers.eligibility_status`` fold — no parallel grant mechanism. Planning
stays non-executing even when every effective-authorization prerequisite passes.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from aegis.fabric import investigation_engine
from aegis.fabric import providers
from aegis.fabric import resolve
from aegis.fabric.records import (
    INVESTIGATION_DISCIPLINE_DERIVATION_RULE_ID,
    RecordStore,
    is_investigation_decision_derived,
    render_as_security_finding,
)
from aegis.intel import investigation as _inv


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


# ---------------------------------------------------------------------------
# Fixtures (same intel shapes + plan consent as P6-01, plus FX-015/FX-016)
# ---------------------------------------------------------------------------


def authorized_test() -> dict:
    t = _inv.test_record(
        "s1", 2, status="planned", operation="OP-WEB-XSS-REFLECTION",
        engine_or_tool="web_reflection",
    )
    t["status"] = "authorized"
    return t


CONSENT_PLAN = {
    "status": "running",
    "autopilot": False,
    "steps": [
        {"step_id": "0:scan", "intent": "OP-WEB-XSS-REFLECTION",
         "target_changing": True, "state": "running",
         "consent": {"decision": "approved", "by": "user", "ts": 1.0}},
    ],
}


def operator_snapshot(*, principal="principal:opal",
                      scope_ref="scope:exv-web",
                      policy_version="policy:1.0",
                      ref="auth:1", now=None,
                      valid_until=None) -> resolve.AuthorizationSnapshot:
    now = now or utcnow()
    return resolve.AuthorizationSnapshot(
        snapshot_ref=ref,
        issued_at_utc=now - timedelta(minutes=1),
        valid_until_utc=valid_until or (now + timedelta(hours=1)),
        principal=principal,
        scope_ref=scope_ref,
        policy_version=policy_version,
    )


def consent_snapshot(*, operator="principal:opal", execution_ref="exec:test",
                     ref="consent:1", now=None,
                     valid_until=None) -> resolve.OperatorConsentSnapshot:
    now = now or utcnow()
    return resolve.OperatorConsentSnapshot(
        consent_ref=ref,
        execution_ref=execution_ref,
        operation_id="OP-EXV-INVESTIGATE",
        operator=operator,
        granted_at_utc=now - timedelta(minutes=1),
        valid_until_utc=valid_until or (now + timedelta(hours=1)),
    )


def full_auth(*, execution_ref="exec:test", now=None) -> dict:
    now = now or utcnow()
    return {
        "execution_ref": execution_ref,
        "authorization": operator_snapshot(now=now),
        "consent_snapshot": consent_snapshot(execution_ref=execution_ref, now=now),
        "current_operator": "principal:opal",
        "in_scope": True,
        "current_policy_version": "policy:1.0",
    }


def adjudicate(**kwargs):
    t = authorized_test()
    return investigation_engine.adjudicate_test(
        (t,), t, plan_steps=CONSENT_PLAN["steps"], **kwargs,
    )


def rstore(session_ref: str = "session:s1") -> RecordStore:
    import tempfile
    from pathlib import Path
    return RecordStore(
        session_ref=session_ref,
        store_path=Path(tempfile.mkdtemp()) / "store.json",
    )


# ---------------------------------------------------------------------------
# A. Approved consent is ONE prerequisite, never effective authorization
# ---------------------------------------------------------------------------


def test_approved_consent_alone_is_not_effective_authorization():
    d = adjudicate()
    assert d.execution_authorized is True            # consent view (P6-01)
    assert d.consent_source == "explicit_step_consent"
    assert d.refusal_reason is None                  # consent refusal untouched
    assert d.effective_execution_authorized is False  # P6-02
    for check in (
        investigation_engine.AUTHZ_SNAPSHOT_CURRENT,
        investigation_engine.AUTHZ_CONSENT_CURRENT,
        investigation_engine.AUTHZ_SCOPE,
        investigation_engine.AUTHZ_PRINCIPAL,
        investigation_engine.AUTHZ_POLICY,
    ):
        assert check in d.authorization_failures


def test_approved_consent_with_all_prerequisites_is_effective():
    d = adjudicate(**full_auth())
    assert d.execution_authorized is True
    assert d.effective_execution_authorized is True
    assert d.authorization_failures == ()
    assert d.would_execute_here is False


def test_no_call_boolean_seat_just_for_effective_authorization():
    # An approved consent PLUS a caller-supplied self-assertion still fails when
    # the server-resolved prerequisites are absent — booleans cannot bypass.
    eff = investigation_engine.effective_execution_authorization(
        consent_approved=True,
        in_scope=True,                      # caller-asserted scope
        target_credential_ok=True, budget_ok=True,
        operation_compatible=True,
        readiness=providers.READINESS_READY,
    )
    assert eff.execution_authorized is False
    for check in (
        investigation_engine.AUTHZ_SNAPSHOT_CURRENT,
        investigation_engine.AUTHZ_CONSENT_CURRENT,
        investigation_engine.AUTHZ_PRINCIPAL,
        investigation_engine.AUTHZ_POLICY,
    ):
        assert check in eff.failed_checks
    assert eff.eligibility == providers.ELIGIBILITY_DENIED_BY_SCOPE


# ---------------------------------------------------------------------------
# B. Expiry / freshness / binding (reuse FX-015 / FX-016)
# ---------------------------------------------------------------------------


def test_expired_authorization_snapshot_denies():
    past = utcnow() - timedelta(minutes=5)
    d = adjudicate(**{
        "execution_ref": "exec:test",
        "authorization": operator_snapshot(valid_until=past),
        "consent_snapshot": consent_snapshot(),
        "current_operator": "principal:opal",
        "in_scope": True,
        "current_policy_version": "policy:1.0",
    })
    assert d.effective_execution_authorized is False
    assert investigation_engine.AUTHZ_SNAPSHOT_CURRENT in d.authorization_failures
    eff = investigation_engine.effective_execution_authorization(
        consent_approved=True,
        authorization=operator_snapshot(valid_until=past),
        consent_snapshot=consent_snapshot(),
        execution_ref="exec:test",
        current_operator="principal:opal",
        in_scope=True,
        current_policy_version="policy:1.0",
    )
    assert eff.snapshot_failure_reason == resolve.REASON_EXPIRED_AUTHORIZATION


def test_stale_consent_snapshot_denies():
    stale_valid_until = utcnow() - timedelta(minutes=5)
    d = adjudicate(**{
        "execution_ref": "exec:test",
        "authorization": operator_snapshot(),
        "consent_snapshot": consent_snapshot(valid_until=stale_valid_until),
        "current_operator": "principal:opal",
        "in_scope": True,
        "current_policy_version": "policy:1.0",
    })
    assert d.effective_execution_authorized is False
    assert investigation_engine.AUTHZ_CONSENT_CURRENT in d.authorization_failures
    eff = investigation_engine.effective_execution_authorization(
        consent_approved=True,
        authorization=operator_snapshot(),
        consent_snapshot=consent_snapshot(valid_until=stale_valid_until),
        execution_ref="exec:test",
        current_operator="principal:opal",
        in_scope=True,
        current_policy_version="policy:1.0",
    )
    assert eff.consent_snapshot_failure_reason == resolve.REASON_CONSENT_STALE


def test_consent_snapshot_bound_to_other_execution_denies():
    now = utcnow()
    d = adjudicate(**{
        "authorization": operator_snapshot(now=now),
        "consent_snapshot": consent_snapshot(execution_ref="exec:OTHER", now=now),
        "execution_ref": "exec:test",
        "current_operator": "principal:opal",
        "in_scope": True,
        "current_policy_version": "policy:1.0",
    })
    assert d.effective_execution_authorized is False
    assert investigation_engine.AUTHZ_CONSENT_CURRENT in d.authorization_failures
    eff = investigation_engine.effective_execution_authorization(
        consent_approved=True,
        authorization=operator_snapshot(now=now),
        consent_snapshot=consent_snapshot(execution_ref="exec:OTHER", now=now),
        execution_ref="exec:test",
        current_operator="principal:opal",
        in_scope=True,
        current_policy_version="policy:1.0",
    )
    assert eff.consent_snapshot_failure_reason == resolve.REASON_CONSENT_MISMATCH


# ---------------------------------------------------------------------------
# C. Scope, principal, operation policy, revocation (existing boundaries)
# ---------------------------------------------------------------------------


def test_out_of_scope_target_denies():
    a = full_auth()
    a["in_scope"] = False
    d = adjudicate(**a)
    assert d.execution_authorized is True
    assert d.effective_execution_authorized is False
    assert investigation_engine.AUTHZ_SCOPE in d.authorization_failures
    eff = investigation_engine.effective_execution_authorization(**{
        **a, "consent_approved": True,
    })
    assert eff.eligibility == providers.ELIGIBILITY_DENIED_BY_SCOPE


def test_principal_mismatch_denies():
    a = full_auth()
    a["authorization"] = operator_snapshot(principal="principal:intruder")
    d = adjudicate(**a)
    assert d.effective_execution_authorized is False
    assert investigation_engine.AUTHZ_PRINCIPAL in d.authorization_failures


def test_operator_hint_cannot_override_principal():
    eff = investigation_engine.effective_execution_authorization(
        consent_approved=True,
        authorization=operator_snapshot(),
        consent_snapshot=consent_snapshot(),
        current_operator="principal:intruder",   # conflicts with snapshot/consent
        in_scope=True,
        current_policy_version="policy:1.0",
    )
    assert eff.execution_authorized is False
    assert eff.snapshot_failure_reason == resolve.REASON_OPERATOR_IDENTITY_FORGERY


def test_policy_version_drift_denies():
    a = full_auth()
    a["authorization"] = operator_snapshot(policy_version="policy:0.9")
    a["current_policy_version"] = "policy:1.0"
    d = adjudicate(**a)
    assert d.effective_execution_authorized is False
    assert investigation_engine.AUTHZ_POLICY in d.authorization_failures


def test_revoked_snapshot_ref_denies():
    a = full_auth()
    a["revoked_snapshot_refs"] = ("auth:1",)
    d = adjudicate(**a)
    assert d.effective_execution_authorized is False
    assert investigation_engine.AUTHZ_REVOCATION in d.authorization_failures


# ---------------------------------------------------------------------------
# D. Discipline records + runner + app path carry the distinction
# ---------------------------------------------------------------------------


def test_decision_record_payload_distinguishes_consent_from_effective():
    t = authorized_test()
    store = rstore()
    outcome = investigation_engine.run_investigation_engine(
        investigation_records=(t,),
        session_ref="session:s1",
        execution_ref="exec:test",
        execution_attempt_id="at:test",
        record_store=store,
        plan_steps=CONSENT_PLAN["steps"],
        authorization=operator_snapshot(),
        consent_snapshot=consent_snapshot(execution_ref="exec:test"),
        current_operator="principal:opal",
        in_scope=True,
        current_policy_version="policy:1.0",
    )
    assert outcome.execution_authorized_steps == 1
    assert outcome.effective_execution_authorized_steps == 1
    assert outcome.execution_would_happen_here == 0
    assert outcome.provider_interacted_with_target is False
    decision = [r for r in store.records() if is_investigation_decision_derived(r)][0]
    payload = decision.semantic_payload
    assert payload["execution_authorized"] is True
    assert payload["effective_execution_authorized"] is True
    assert payload["authorization_failures"] == []
    assert payload["would_execute_here"] is False
    assert not render_as_security_finding(decision)


def test_runner_consent_only_records_effective_false_but_never_executes():
    t = authorized_test()
    store = rstore()
    outcome = investigation_engine.run_investigation_engine(
        investigation_records=(t,),
        session_ref="session:s1",
        execution_ref="exec:test",
        execution_attempt_id="at:test",
        record_store=store,
        plan_steps=CONSENT_PLAN["steps"],
        # no authorization state at all — fail closed
    )
    assert outcome.execution_authorized_steps == 1
    assert outcome.effective_execution_authorized_steps == 0
    assert outcome.provider_interacted_with_target is False
    decision = [r for r in store.records() if is_investigation_decision_derived(r)][0]
    payload = decision.semantic_payload
    assert payload["execution_authorized"] is True
    assert payload["effective_execution_authorized"] is False
    assert payload["authorization_failures"] != []


def test_app_path_without_session_authorization_fails_closed(tmp_path, monkeypatch):
    import aegis.fabric.capability_app as app

    t = authorized_test()
    plan = CONSENT_PLAN

    def fake_store_path(session_ref: str):
        return tmp_path / "fabric_b" / f"{session_ref.replace(':', '_')}.json"

    monkeypatch.setattr(app, "_session_store_path", fake_store_path)
    monkeypatch.setattr(app, "_fabric_refs", lambda **_: (
        "session:s1", "exec:inetest", "at:inetest", 1,))
    monkeypatch.setattr(app, "_load_session_investigation", lambda sref: (t,))
    monkeypatch.setattr(app, "_load_session_plan", lambda sref: plan)
    monkeypatch.setattr(app, "_load_session_authorization", lambda sref: {})

    result = app.run_capability(investigation_engine.OPERATION_ID, "target-1")
    assert result.terminal_state == "COMPLETED"
    assert result.record_count == 1
    assert result.provider_interacted_with_target is False
    store = RecordStore(session_ref="session:s1",
                        store_path=app._session_store_path("session:s1"))
    decision = [r for r in store.records()
                if is_investigation_decision_derived(r)][0]
    assert decision.semantic_payload["execution_authorized"] is True
    assert decision.semantic_payload["effective_execution_authorized"] is False


def test_app_path_with_session_authorization_still_never_executes(tmp_path, monkeypatch):
    import aegis.fabric.capability_app as app

    t = authorized_test()
    plan = CONSENT_PLAN
    now = utcnow()
    authz = operator_snapshot(now=now)
    consent = consent_snapshot(execution_ref="exec:inetest", now=now)
    session_auth = {
        "authorization_snapshot": {
            "snapshot_ref": authz.snapshot_ref,
            "issued_at_utc": authz.issued_at_utc.isoformat(),
            "valid_until_utc": authz.valid_until_utc.isoformat(),
            "principal": authz.principal,
            "scope_ref": authz.scope_ref,
            "policy_version": authz.policy_version,
        },
        "consent_snapshot": {
            "consent_ref": consent.consent_ref,
            "execution_ref": consent.execution_ref,
            "operation_id": consent.operation_id,
            "operator": consent.operator,
            "granted_at_utc": consent.granted_at_utc.isoformat(),
            "valid_until_utc": consent.valid_until_utc.isoformat(),
        },
        "principal": "principal:opal",
        "in_scope": True,
        "policy_version": "policy:1.0",
    }

    def fake_store_path(session_ref: str):
        return tmp_path / "fabric_c" / f"{session_ref.replace(':', '_')}.json"

    monkeypatch.setattr(app, "_session_store_path", fake_store_path)
    monkeypatch.setattr(app, "_fabric_refs", lambda **_: (
        "session:s1", "exec:inetest", "at:inetest", 1,))
    monkeypatch.setattr(app, "_load_session_investigation", lambda sref: (t,))
    monkeypatch.setattr(app, "_load_session_plan", lambda sref: plan)
    monkeypatch.setattr(app, "_load_session_authorization", lambda sref: session_auth)

    result = app.run_capability(investigation_engine.OPERATION_ID, "target-1")
    assert result.terminal_state == "COMPLETED"
    assert result.record_count == 1
    # Even with EVERY effective-authorization prerequisite passing, planning does
    # not execute: consent+authorization authorize the ledger, not this engine.
    assert result.provider_interacted_with_target is False
    store = RecordStore(session_ref="session:s1",
                        store_path=app._session_store_path("session:s1"))
    decision = [r for r in store.records()
                if is_investigation_decision_derived(r)][0]
    assert decision.semantic_payload["execution_authorized"] is True
    assert decision.semantic_payload["effective_execution_authorized"] is True
    assert decision.semantic_payload["would_execute_here"] is False