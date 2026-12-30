"""Runnable Phase-06 Adversarial Investigation Engine demonstration.

``python -m aegis.fabric.phase_06_demo`` drives CAP-EXV-STATE (OP-EXV-INVESTIGATE)
through the REAL conduit application path over throwaway session stores, then
prints a plain-text transcript. Local-only; no real network egress, no
confirmation execution.

Tracks demonstrated:
- P6-01 hypothesis discipline (CR3 §2 golden invariant, TRUTH-3/4, XDOM-011):
  a hypothesis stays ``hypothesis`` until a completed positive test with
  resolving evidence supports it; ``supported`` without grounding is refused.
- P6-01 planning-never-executes consent invariant (planning_contract_v1 §2/
  §2.3): execution authority derives ONLY from the validated step-scoped
  consent mechanism; a plan record / plan notice / caller boolean never
  establishes it. ``would_execute_here`` is always False.
- P6-02 consent vs effective authorization: an approved consent entry is ONE
  prerequisite. ``effective_execution_authorized`` additionally reuses the
  existing FX-015/FX-016 snapshot freshness/binding and the scope/principal/
  policy/revocation + FX-005 eligibility boundaries. A consented step without
  live authorization state stays ``effective_execution_authorized=False``; a
  step with EVERY prerequisite passing is still NEVER executed here.
- Discipline decision records stay distinguishable downstream (derived rule
  EXV-INVESTIGATION-DISCIPLINE-1.0, excluded from findings/correlation) and
  freeze the verdict at classification time (replay never rewrites).

Carried-forward (preserved): live-confirm EXECUTOR stays
PENDING_WAVE3_EXECUTOR; certification is subject-only; katana/parameter-
discovery and A3-confirm surfaces remain recon boundaries (WAVE-3/WAVE-7) —
this phase authorizes none of them.
"""

from __future__ import annotations

import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from aegis.fabric import capability_app as app
from aegis.fabric import correlation
from aegis.fabric import investigation_engine
from aegis.fabric import resolve
from aegis.fabric.records import (
    RecordStore,
    is_fabric_decision_record,
    is_investigation_decision_derived,
    render_as_security_finding,
)
from aegis.intel import investigation as _inv

PROV = "PROV-P6-DEMO"
ADP = "ADP-P6-DEMO"
OPERATOR = "principal:opal"

SESSION_CONSENT = "session:phase06:consent-only"
EXEC_CONSENT = "exec:phase06:consent"
AT_CONSENT = "at:phase06:consent"

SESSION_FULL = "session:phase06:authorized"
EXEC_FULL = "exec:phase06:full"
AT_FULL = "at:phase06:full"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _consented_test(sid: str, seq: int = 5) -> dict:
    t = _inv.test_record(
        sid, seq, status="planned", operation="OP-WEB-XSS-REFLECTION",
        engine_or_tool="web_reflection",
    )
    t["status"] = "authorized"
    return t


def _consent_plan(test: dict) -> dict:
    return {
        "status": "running",
        "autopilot": False,
        "steps": [
            {"step_id": test["record_id"], "intent": "OP-WEB-XSS-REFLECTION",
             "target_changing": True, "state": "running",
             "consent": {"decision": "approved", "by": "user", "ts": 1.0}},
        ],
    }


def _session_fixtures(sid: str) -> tuple[tuple[dict, ...], dict]:
    """Intel-authored CR3 investigation records + a CR4 plan (consent step)."""
    h_open = _inv.hypothesis_record(sid, 1, statement="candidate XSS flow")
    h_claim = _inv.hypothesis_record(
        sid, 2, statement="unescaped parameter",
        status="supported", test_refs=[], supporting_refs=[],
    )
    t, r = None, None
    t_probe = _inv.test_record(
        sid, 3, status="planned", operation="OP-WEB-CONFIRM-RENDER",
        engine_or_tool="browser",
    )
    t_run = _inv.test_record(
        sid, 4, status="planned", operation="OP-WEB-XSS-REFLECTION",
        engine_or_tool="web_reflection",
    )
    result = _inv.result_record(sid, 10, test_ref=t_run["record_id"], outcome="positive")
    t_run["status"] = "completed"
    t_run["result_ref"] = result["record_id"]
    t_run["transitions"].append(
        {"to": "completed", "ts": _now().timestamp(),
         "reason": "test completed", "by": "engine-derived"}
    )
    t_consented = _consented_test(sid)
    plan = _consent_plan(t_consented)
    records = (h_open, h_claim, t_probe, t_run, result, t_consented)
    return records, plan


def _authorization_bag(*, execution_ref: str) -> dict:
    """The session's server-resolved authorization state (FX-015/FX-016 + scope)."""
    now = _now()
    auth = resolve.AuthorizationSnapshot(
        snapshot_ref="auth:phase06:1",
        issued_at_utc=now - timedelta(minutes=1),
        valid_until_utc=now + timedelta(hours=1),
        principal=OPERATOR,
        scope_ref="scope:exv-web",
        policy_version="policy:1.0",
    )
    consent = resolve.OperatorConsentSnapshot(
        consent_ref="consent:phase06:1",
        execution_ref=execution_ref,
        operation_id="OP-EXV-INVESTIGATE",
        operator=OPERATOR,
        granted_at_utc=now - timedelta(minutes=1),
        valid_until_utc=now + timedelta(hours=1),
    )
    return {
        "authorization_snapshot": {
            "snapshot_ref": auth.snapshot_ref,
            "issued_at_utc": auth.issued_at_utc.isoformat(),
            "valid_until_utc": auth.valid_until_utc.isoformat(),
            "principal": auth.principal,
            "scope_ref": auth.scope_ref,
            "policy_version": auth.policy_version,
        },
        "consent_snapshot": {
            "consent_ref": consent.consent_ref,
            "execution_ref": consent.execution_ref,
            "operation_id": consent.operation_id,
            "operator": consent.operator,
            "granted_at_utc": consent.granted_at_utc.isoformat(),
            "valid_until_utc": consent.valid_until_utc.isoformat(),
        },
        "principal": OPERATOR,
        "in_scope": True,
        "policy_version": "policy:1.0",
        "revoked_snapshot_refs": [],
    }


def _wire(tmp: Path, *, session: str, execution: str,
          attempt: str, records: tuple, plan: dict, authorization: dict):
    def store_path(session_ref: str):
        return tmp / "fabric" / f"{session_ref.replace(':', '_')}.json"

    app._session_store_path = store_path                        # noqa: SLF001
    app._fabric_refs = lambda: (session, execution, attempt)     # noqa: SLF001
    app._load_session_investigation = lambda sref: records       # noqa: SLF001
    app._load_session_plan = lambda sref: plan                   # noqa: SLF001
    app._load_session_authorization = lambda sref: authorization # noqa: SLF001
    return store_path(session)


def _show(outcome, title: str, decision_records) -> None:
    print(f"\n--- {title} ---")
    print(f"  terminal_state={outcome.terminal_state} "
          f"provider_started={outcome.provider_started} "
          f"provider_interacted_with_target={outcome.provider_interacted_with_target}")
    print(f"  hypotheses={outcome.hypotheses_investigated} "
          f"(kept={outcome.kept_hypothesis}, "
          f"promoted={outcome.promoted_to_derived}, "
          f"refused={outcome.promotions_refused})")
    print(f"  tests={outcome.tests_adjudicated} "
          f"consent_authorized_steps={outcome.execution_authorized_steps} "
          f"effective_authorized_steps={outcome.effective_execution_authorized_steps}")
    print(f"  execution_would_happen_here={outcome.execution_would_happen_here} "
          f"(always 0) executor={outcome.carried_forward_executor}")
    for rec in decision_records:
        p = rec.semantic_payload
        label = "TEST " if p["record_type"] == "INVESTIGATION_TEST_BOUNDARY_DECISION" else "HYPO"
        print(
            f"  [{label}] subject={p['subject_record_id']}"
            f" consent_authorized={p['execution_authorized']}"
            f" effective={p['effective_execution_authorized']}"
            f" would_execute_here={p['would_execute_here']}"
            f" failures={p['authorization_failures']}"
        )


def _run(*, session: str, execution: str, attempt: str):
    """App-path bridge outcome (same call run_capability issues internally)."""
    return app._run_investigation_engine(  # noqa: SLF001
        target="target-1", session_ref=session,
        execution_ref=execution, execution_attempt_id=attempt,
    )


def main() -> int:
    print(__doc__)
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)

        # ---- Session A: approved consent WITHOUT live authorization state ----
        records_a, plan_a = _session_fixtures(SESSION_CONSENT)
        _wire(
            tmp, session=SESSION_CONSENT, execution=EXEC_CONSENT,
            attempt=AT_CONSENT, records=records_a, plan=plan_a, authorization={},
        )
        print("\n=== Run A: approved step consent, NO session authorization state ===")
        outcome_a, store_a, _ = _run(
            session=SESSION_CONSENT, execution=EXEC_CONSENT, attempt=AT_CONSENT,
        )
        decisions_a = [r for r in store_a.records()
                       if is_investigation_decision_derived(r)]
        _show(outcome_a, "OP-EXV-INVESTIGATE (consent-only session)", decisions_a)
        conduit_a = app.run_capability(investigation_engine.OPERATION_ID, "target-1")
        print("  conduit surface: "
              f"op={conduit_a.operation_id} engine_key={conduit_a.engine_key} "
              f"record_count={conduit_a.record_count}")

        # ---- Session B: approved consent + full server-resolved state ----
        records_b, plan_b = _session_fixtures(SESSION_FULL)
        _wire(
            tmp, session=SESSION_FULL, execution=EXEC_FULL,
            attempt=AT_FULL, records=records_b, plan=plan_b,
            authorization=_authorization_bag(execution_ref=EXEC_FULL),
        )
        print("\n=== Run B: approved consent + FX-015/FX-016/scope/policy current ===")
        outcome_b, store_b, _ = _run(
            session=SESSION_FULL, execution=EXEC_FULL, attempt=AT_FULL,
        )
        decisions_b = [r for r in store_b.records()
                       if is_investigation_decision_derived(r)]
        _show(outcome_b, "OP-EXV-INVESTIGATE (effective-authorized session)", decisions_b)

        # ---- The explicit distinction ----
        print("\n--- P6-02: approved consent is ONE prerequisite, never execution ---")
        def _consented(decisions):
            for r in decisions:
                if r.semantic_payload["execution_authorized"] is True:
                    return r
            return None

        consent_only = _consented(decisions_a)
        effective = _consented(decisions_b)
        if consent_only is not None and effective is not None:
            pa, pb = consent_only.semantic_payload, effective.semantic_payload
            print(f"  consent step (Run A): consent_authorized={pa['execution_authorized']} "
                  f"effective={pa['effective_execution_authorized']} "
                  f"-> approved consent ALONE stays not-effective")
            print(f"    failing prerequisites: {pa['authorization_failures']}")
            print(f"  consent step (Run B): consent_authorized={pb['execution_authorized']} "
                  f"effective={pb['effective_execution_authorized']} -> only with "
                  f"every existing authz prerequisite passing")
            print(f"  both runs: provider_interacted_with_target=False, "
                  f"would_execute_here=False (planning never executes)")

        # ---- Read-time distinguishability ----
        print("\n--- downstream: decision records distinguishable, never findings ---")
        all_records = store_b.records()
        print(f"  session B records: {len(all_records)} "
              f"investigation_decisions={sum(is_investigation_decision_derived(r) for r in all_records)} "
              f"fabric_decisions={sum(is_fabric_decision_record(r) for r in all_records)} "
              f"security_findings={sum(render_as_security_finding(r) for r in all_records)}")
        if decisions_b:
            ok, reason = correlation._correlation_eligible(  # noqa: SLF001
                decisions_b[0], session_ref=SESSION_FULL,
            )
            print(f"  decision excluded from correlation: eligible={ok} reason='{reason}'")
        print("  decision records freeze the verdict at classification time; "
              "idempotent replay never rewrites them")

        print("\n--- certification subject (doc07 §5): subject only, certifies nothing ---")
        subject = investigation_engine.investigation_certification_subject()
        print(f"  {subject['capability_id']}/{subject['provider_id']} "
              f"envelope={subject['authority_envelope']}")
        print(f"  conditions={len(subject['conditions'])} "
              f"exclusions={len(subject['exclusions'])}")

        print("\nSynthetic phase-06 demonstration complete. Live-confirm execution "
              "stays PENDING_WAVE3_EXECUTOR; katana/parameter-discovery and "
              "A3-confirm remain recon-observation boundaries (WAVE-3/WAVE-7); "
              "certification is subject-only. No real network egress, no execution.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())