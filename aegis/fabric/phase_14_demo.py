"""Runnable Phase-14 BUSINESS-LOGIC SECURITY ENGINE demonstration
(P14-01 classification, P14-02 assessment identity, P14-03 evidence provenance,
P14-05 validated step consent).

``python -m aegis.fabric.phase_14_demo`` drives CAP-EXV-BUSLOGIC (OP-EXV-BUSLOGIC)
through the REAL conduit application path on throwaway stores, plus pinned-time
engine passes, and prints a plain-text transcript. Local-only: the engine reads
ONLY the session's DECLARED business-logic context + the server-resolved
authorization state — it never launches a provider, never probes, never
executes, and never touches the network.

Business-logic security engine (roadmap ``06`` line 47). Tracks
demonstrated:

- SUSPECTED vs DEMONSTRATED: a declared business-logic weakness assertion is a
  CLAIM; it classifies ``suspected`` UNLESS a completed positive test with
  resolving evidence qualifies it ``demonstrated`` (investigation_contract_v1
  §1/§2, TRUTH-3/4). Suspected weaknesses stay distinct from demonstrated
  violations.
- EVIDENCE PROVENANCE (P14-03): a ``demonstrated`` classification is grounded
  ONLY in the EXISTING runtime investigation record plane — a COMPLETED test
  whose ``result_ref`` RESOLVES to a positive result, adjudicated by the reused
  canonical ``aegis.intel.investigation.completed_positive_tests``. A
  caller-ASSERTED observation dict claiming ``completed``/``positive`` can NEVER
  promote a weakness and never suppresses honest absence
  (investigation_contract_v1 §3.1 capture boundary, §3.2 runtime transition).
  The engine never creates an evidence record.
- ABSENCE HONESTY (TRUTH-6): every suspected classification distinguishes
  ``untested`` from ``tested_not_observed``, and absence derives from a REAL
  resolved result record rather than a caller dict flag.
- INFERENCE NEVER AUTHORIZES: a planned/inferred attack path (``basis=inferred``)
  never upgrades the tier and never yields ``effective_execution_authorized=True``
  even when the full authorization chain would pass (planning_contract_v1
  §2/§2.3, TAX-A5).
- AUTHORIZATION REUSE, NO PARALLEL GRANT (P6-02): the ONLY authorization
  computation is the existing ``effective_execution_authorization`` chain
  (FX-015/FX-016 + scope + principal + operation-policy + revocation + FX-005
  eligibility). Approved consent ALONE stays effective=False.
- NEVER EXECUTES: every record carries ``execution_authorization="none"`` and
  ``would_execute_here=False``; a passing chain is an informational
  classification flag, never a license. Zero launch, zero target, zero egress.
- DURABLE DERIVED RECORDS (EXV-BUSINESS-LOGIC-1.0): assessment records keyed by a
  STABLE weakness identity plus a content-bearing assessment epoch; later evidence
  derives a DISTINCT append-only record and the earlier assessment (with its
  evidence) is preserved byte-identical; never render as security findings and never
  feed ranking or correlation.
- FROZEN POSTURE IS NEVER PERMISSION: the authorization posture is captured once per
  assessment and preserved on replay (0 written), but it is a capture-time snapshot
  (``current_execution_permission=False``) — the live decision always recomputes
  authorization from current state; ``IntegrityConflictError`` stays reserved for
  incompatible payloads claiming the SAME assessment identity.
- UNKNOWN REFERENCES REFUSED, NEVER GUESSED: an operation outside the declared
  model or a class outside the declared taxonomy is refused, not invented.
- FAIL-CLOSED HONESTY: absent declared context + absent rules classifies
  NOTHING (``EXTENT_NONE``) — the engine cannot fabricate from an empty model.
"""

from __future__ import annotations

import json
import re
import tempfile
import types
from dataclasses import replace as dataclass_replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

from config import settings
from aegis.fabric import business_logic_security as bl
from aegis.fabric import capability_app as app
from aegis.fabric import resolve
from aegis.intel import investigation as _inv
from aegis.fabric.records import (
    BUSINESS_LOGIC_DERIVATION_RULE_ID,
    IntegrityConflictError,
    RecordStore,
    canonical_payload_digest,
    is_fabric_decision_record,
    render_as_security_finding,
)
from aegis.fabric.types import EXTENT_NONE

STANDARD_RULES = {
    "op:order.submit": {"state_changing": True},
    "op:order.status": {"state_changing": False},
    "op:order.approve": {"state_changing": True},
}
WEAKNESS_CLASSES = ["duplicate-workflow", "exhaustion", "authz-boundary"]

WEAKNESSES = [
    {
        "weakness_id": "BL-1",
        "weakness_class": "duplicate-workflow",
        "referenced_operation": "op:order.submit",
        "basis": "declared",
    },
    {
        "weakness_id": "BL-2",
        "weakness_class": "authz-boundary",
        "referenced_operation": "op:order.submit",
        "basis": "inferred",
    },
    {
        "weakness_id": "BL-3",
        "weakness_class": "exhaustion",
        "referenced_operation": "op:order.submit",
        "basis": "demonstrated",
    },
    {
        "weakness_id": "BL-4",
        "weakness_class": "authz-boundary",
        "referenced_operation": "op:order.status",
        "basis": "declared",
    },
]

def _demo_envelope() -> dict:
    """A freshness envelope over the tracked snapshot kinds (P14-07).

    A real ``compose_plan`` records the versions it read, and the session records
    those versions durably beside the plan. The demo bags carry both halves, so
    a demo plan is CURRENT for the same reason a real one is rather than
    current-by-omission."""
    return {
        "derived_at": 0.0,
        "snapshot": {
            "findings": 1, "evidence": 1, "attack": 1, "attack_graph": 1,
        },
    }


def grounded_investigation_records(
    *, sid: str = "phase14demo", seq: int = 2, result_seq: int = 3,
) -> tuple[list[dict], dict[str, str]]:
    """Exactly the runtime ``complete_test`` shape (P14-03).

    Demonstration evidence is GROUNDED in the existing runtime investigation
    record plane: a COMPLETED test whose ``result_ref`` RESOLVES to a positive
    result (investigation_contract_v1 §3.1 capture boundary, §3.2 runtime
    transition). The engine only READS these records; it never creates them.
    """
    test = _inv.test_record(
        sid, seq, status="planned", operation="op:order.submit",
        engine_or_tool="order_replay",
    )
    result = _inv.result_record(
        sid, result_seq, test_ref=test["record_id"], outcome="positive",
        source="engine-derived", summary="duplicate order accepted",
    )
    test["status"] = "completed"
    test["result_ref"] = result["record_id"]
    test["transitions"].append(
        {"to": "completed", "ts": datetime.now(timezone.utc).timestamp(),
         "reason": "test completed", "by": "engine-derived"}
    )
    return [test, result], {test["record_id"]: "BL-3"}


INVESTIGATION_RECORDS, EVIDENCE_BINDINGS = grounded_investigation_records()

# A caller-ASSERTED observation dict: it CLAIMS a completed/positive test that
# does not exist in the runtime plane. Since P14-03 this can never promote.
ASSERTED_OBSERVATIONS = [
    {
        "observation_id": "obs:BL-3-asserted",
        "weakness_id": "BL-3",
        "test_status": "completed",
        "result": "positive",
    },
]

# P14-05: a declared operation list is no longer a consent source. The demo
# supplies the RESOLVED consent mapping that the application bridge builds from
# ``data.plan.steps[]`` -- bound to the exact step referencing each weakness.
# The declared weakness set referencing ``op:order.submit`` is BL-1/BL-2/BL-3.
VALIDATED_STEP_CONSENT = {
    "BL-1": "explicit_step_consent",
    "BL-2": "explicit_step_consent",
    "BL-3": "explicit_step_consent",
}


def bl_context() -> dict:
    return {
        "standard_rules": STANDARD_RULES,
        "weakness_classes": WEAKNESS_CLASSES,
        "weaknesses": WEAKNESSES,
        "investigation_records": list(INVESTIGATION_RECORDS),
        "evidence_bindings": dict(EVIDENCE_BINDINGS),
    }


def authorization_bag(now_utc) -> dict:
    return {
        "authorization_snapshot": {
            "snapshot_ref": "fxs015:phase14-demo",
            "issued_at_utc": (now_utc - timedelta(minutes=1)).isoformat(),
            "valid_until_utc": (now_utc + timedelta(minutes=5)).isoformat(),
            "principal": "alice",
            "scope_ref": "scope:pay",
            "policy_version": "pay-v1",
        },
        "consent_snapshot": {
            "consent_ref": "fxs016:phase14-demo",
            "execution_ref": "exec:phase14:demo",
            "operation_id": "op:order.submit",
            "operator": "alice",
            "granted_at_utc": (now_utc - timedelta(minutes=1)).isoformat(),
            "valid_until_utc": (now_utc + timedelta(minutes=5)).isoformat(),
        },
        "principal": "alice",
        "in_scope": True,
        "policy_version": "pay-v1",
        "revoked_snapshot_refs": [],
    }


def full_authorization(now_utc):
    return resolve.AuthorizationSnapshot(
        snapshot_ref="fxs015:phase14-demo",
        issued_at_utc=now_utc - timedelta(minutes=1),
        valid_until_utc=now_utc + timedelta(minutes=5),
        principal="alice",
        scope_ref="scope:pay",
        policy_version="pay-v1",
    ), resolve.OperatorConsentSnapshot(
        consent_ref="fxs016:phase14-demo",
        execution_ref="exec:phase14:demo",
        operation_id="op:order.submit",
        operator="alice",
        granted_at_utc=now_utc - timedelta(minutes=1),
        valid_until_utc=now_utc + timedelta(minutes=5),
    )


def print_decision(record, *, extra="") -> None:
    p = record.semantic_payload
    post = p["authorization_posture"]
    print(f"  [{p['weakness_id']}] {p['weakness_class']} -> "
          f"classification={p['classification']} state_changing={p['state_changing']} "
          f"absence={p['absence']}")
    print(f"      op={p['referenced_operation']} basis={p['basis']} "
          f"inferred={p['inferred_path']} never_upgrades={p['never_upgrades_evidence']} "
          f"would_execute_here={p['would_execute_here']}")
    print(f"      assessment_epoch={p['assessment_epoch']} "
          f"(frozen posture: consent_view={post['execution_authorized']} "
          f"effective={post['effective_execution_authorized']} "
          f"chain_would_authorize={post['chain_would_authorize']} "
          f"current_execution_permission="
          f"{post['current_execution_permission']})")
    if p["refusal_reason"]:
        print(f"      refusal: {p['refusal_reason']}")
    if post["authorization_failures"]:
        print(f"      authz failures: {len(post['authorization_failures'])} "
              f"({post['authorization_failures'][0]})")
    if extra:
        print(f"      {extra}")


def main() -> int:
    print(__doc__)
    now_utc = datetime.now(timezone.utc)
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        session_ref = "session:phase14demo"
        execution_ref = "exec:phase14:demo"
        execution_attempt_id = "at:phase14:demo"

        def store_path(sref):
            safe = re.sub(r"[^A-Za-z0-9._-]", "_", sref)
            return tmp / "fabric" / f"{safe}.json"

        def bl_loader(sref):
            # Mirror the real loader's contract: ``sid`` is the BARE session id.
            return types.SimpleNamespace(
                sid=app._session_sid(sref), data=bl_context(),  # noqa: SLF001
            )

        # P14-04: the demonstration evidence lives in a REAL session bag, so the
        # genuine ``_load_session_investigation`` loader reads it -- the app path
        # is never handed a record plane through the declared context. The bag's
        # sid is exactly what ``_session_sid`` resolves for this session ref, so
        # the records are genuinely session-owned and pass the session binding.
        sid = "phase14demo"
        sessions_dir = tmp / "sessions"
        sessions_dir.mkdir(parents=True, exist_ok=True)
        demo_records, demo_bindings = grounded_investigation_records(sid=sid)
        bag = {
            "session_id": sid,
            "data": {
                "business_logic": bl_context(),
                "investigations": {
                    "records": {r["record_id"]: r for r in demo_records},
                    "business_logic_bindings": dict(demo_bindings),
                },
                # P14-05: the consent prerequisite resolves from the VALIDATED
                # step-scoped mechanism. Each consented step explicitly
                # references the weakness it covers, so the binding is to the
                # EXACT step and not merely to the operation name. This bag is
                # read by the genuine ``_load_session_plan`` /
                # ``_consented_plan_steps`` loaders.
                "plan": {
                    "plan_id": "plan:phase14demo",
                    "version": 1,
                    # P14-06: a consent is only in scope while its plan's envelope
                    # is not stale (planning_contract_v1 2.3 item 2), so the demo
                    # bag carries the live status a real plan always has.
                    "status": "running",
                    # P14-07: and the freshness envelope the plan was composed
                    # from. A real ``compose_plan`` always records this; without
                    # it there is no basis for the currency claim at all, and
                    # consent fails closed.
                    "envelope": _demo_envelope(),
                    "steps": [
                        {
                            "index": 0,
                            "step_id": "0:op:order.submit",
                            "intent": "op:order.submit",
                            "target_changing": True,
                            "slots": {
                                "business_logic_weakness_ref": "BL-1",
                            },
                            "state": "running",
                            "consent": {
                                "decision": "approved", "by": "user",
                                # P14-08: an approval is in scope only while the
                                # definition it authorized is unchanged
                                # (2.3 item 4) and only for the session instance
                                # it was granted in (item 3). A real decide_step
                                # records both, so the demo bag must too - the
                                # digests are computed from these very steps below.
                                "definition_digest": None,
                                "session_epoch": None,
                            },
                        },
                        {
                            "index": 1,
                            "step_id": "1:op:order.submit",
                            "intent": "op:order.submit",
                            "target_changing": True,
                            "slots": {
                                "business_logic_weakness_ref": "BL-2",
                            },
                            "state": "running",
                            "consent": {
                                "decision": "approved", "by": "user",
                                "definition_digest": None,
                                "session_epoch": None,
                            },
                        },
                        {
                            "index": 2,
                            "step_id": "2:op:order.submit",
                            "intent": "op:order.submit",
                            "target_changing": True,
                            "slots": {
                                "business_logic_weakness_ref": "BL-3",
                            },
                            "state": "running",
                            "consent": {
                                "decision": "approved", "by": "user",
                                "definition_digest": None,
                                "session_epoch": None,
                            },
                        },
                    ],
                },
            },
        }
        # P14-07: the session's own record of how far its ground truth has moved.
        # A bag carrying a plan but no such record has no basis for a currency
        # claim, so consent resolves to nothing - this is the same state a real
        # session accumulates as its data is emitted.
        from aegis.reasoning import freshness
        bag["data"][freshness.SNAPSHOT_KEY] = dict(
            _demo_envelope()["snapshot"])
        # P14-08: bind each approval to the definition it authorizes and to the
        # live session instance. The demo bag is written by THIS process, so the
        # session is live here; that is what makes these approvals current rather
        # than restored ones.
        from aegis.conversation import plan as plan_mod
        from aegis.web.driver import REGISTRY, Session
        if REGISTRY.get(sid) is None:
            REGISTRY.sessions[sid] = Session(sid, f"http://{sid}.test")
        _epoch = REGISTRY.get(sid).epoch
        _plan_digest = plan_mod.plan_definition_digest(bag["data"]["plan"])
        _plan_version = bag["data"]["plan"]["version"]
        for _step in bag["data"]["plan"]["steps"]:
            _step["consent"]["definition_digest"] = plan_mod.step_definition_digest(
                _step)
            _step["consent"]["plan_definition_digest"] = _plan_digest
            # P14-10, 2.3 item 1 (LITERAL): bind the approval to the exact
            # `data["plan"].version` too. The digests above are RETAINED - they
            # catch an in-place redefinition that never passes `_update_plan` and
            # so leaves the counter alone.
            _step["consent"]["plan_version"] = _plan_version
            _step["consent"]["session_epoch"] = _epoch
        (sessions_dir / f"{sid}.json").write_text(
            json.dumps(bag), encoding="utf-8",
        )
        settings.PATHS["sessions"] = sessions_dir

        app._fabric_refs = lambda: (session_ref, execution_ref, execution_attempt_id)  # noqa: SLF001
        app._session_store_path = store_path                             # noqa: SLF001
        app._load_session_business_logic_context = bl_loader             # noqa: SLF001
        app._load_session_authorization = lambda sref: authorization_bag(now_utc)  # noqa: SLF001

        print("\n--- OP-EXV-BUSLOGIC conduit: classifies DECLARED weaknesses "
              "over the real application path ---")
        result = app.run_capability(bl.OPERATION_ID, "https://t.test")
        store = RecordStore(session_ref=session_ref, store_path=store_path(session_ref))
        print(f"  operation={result.operation_id} capability={result.capability_id} "
              f"provider={result.provider_id} engine_key={result.engine_key}")
        print(f"  terminal={result.terminal_state} extent={result.completion_extent} "
              f"written={result.record_count} clean={result.clean}")
        print(f"  provider_started={result.provider_started} "
              f"provider_interacted_with_target={result.provider_interacted_with_target} "
              f"finding_count={result.finding_count}")
        records = sorted(
            (r for r in store.records()
             if r.derivation_rule_id == BUSINESS_LOGIC_DERIVATION_RULE_ID),
            key=lambda r: r.semantic_payload["weakness_id"],
        )
        assert result.record_count == 4 and result.finding_count == 0
        assert result.provider_started is False
        assert result.provider_interacted_with_target is False
        assert len(records) == 4
        classifications = {r.semantic_payload["classification"] for r in records}
        assert classifications == {"suspected", "demonstrated"}
        print(f"  durable derived classifications: {len(records)} "
              f"({BUSINESS_LOGIC_DERIVATION_RULE_ID}):")
        for record in records:
            print_decision(record)
        # the demonstrated violation required a COMPLETED positive test.
        p3 = next(r.semantic_payload for r in records
                  if r.semantic_payload["weakness_id"] == "BL-3")
        assert p3["classification"] == "demonstrated"
        # The demonstration is GROUNDED in a runtime test record id (P14-03),
        # never in a caller-asserted observation dict.
        assert p3["evidence_qualifies"] is True
        assert p3["evidence_refs"] == [INVESTIGATION_RECORDS[0]["record_id"]]
        # P14-04: the app path grounded this from the AUTHORIZED session store
        # (the genuine loader), and the provenance names that store + session.
        assert p3["evidence_grounding"] == (
            bl.EVIDENCE_SOURCE_AUTHORIZED_SESSION_STORE
        )
        assert p3["evidence_source_session"] == sid
        # the inferred attack path stays suspected AND withheld from the
        # effective flag even though the full chain would pass (AC-09).
        p2 = next(r.semantic_payload for r in records
                  if r.semantic_payload["weakness_id"] == "BL-2")
        assert p2["classification"] == "suspected"
        assert p2["authorization_posture"]["chain_would_authorize"] is True
        assert p2["authorization_posture"]["effective_execution_authorized"] is False
        print("\n  THE INFERENCE DISCIPLINE: BL-2 is an inferred/planned attack path "
              "-- the full")
        print("  authorization chain WOULD pass, but the effective flag is withheld "
              "(planned")
        print("  paths never authorize a state-changing test, TAX-A5).")

        print("\n--- Consent-alone FAILS closed (P6-02: approved consent is ONE "
              "prerequisite) ---")
        consent_only = RecordStore(
            session_ref="session:phase14:consent-only",
            store_path=store_path("session:phase14:consent-only"),
        )
        context = bl_context()
        consent_outcome = bl.run_business_logic_security_engine(
            context, "session:phase14:consent-only",
            "exec:phase14:consent", "at:phase14:consent", consent_only,
            validated_step_consent=VALIDATED_STEP_CONSENT,
            now_utc=now_utc,
        )
        bl1_consent = next(
            r.semantic_payload for r in consent_only.records()
            if r.derivation_rule_id == BUSINESS_LOGIC_DERIVATION_RULE_ID
            and r.semantic_payload["weakness_id"] == "BL-1")
        print("  with NO FX-015/FX-016 snapshots present, BL-1 (consent approved) "
              "classifies:")
        print(f"    consent_view={bl1_consent['authorization_posture']['execution_authorized']} "
              f"effective={bl1_consent['authorization_posture']['effective_execution_authorized']} "
              f"chain_would_authorize="
              f"{bl1_consent['authorization_posture']['chain_would_authorize']} "
              f"authz_failures="
              f"{len(bl1_consent['authorization_posture']['authorization_failures'])}")
        assert bl1_consent["authorization_posture"]["execution_authorized"] is True
        assert bl1_consent["authorization_posture"]["effective_execution_authorized"] is False
        assert consent_outcome.provider_started is False
        print("  approved consent ALONE never authorizes a state-changing test.")

        print("\n--- P14-05: consent is the VALIDATED STEP, not a declared list ---")
        # The demonstrated record's consent SOURCE is reported, and it is bound to
        # the exact step that references the weakness. BL-4 references
        # op:order.status, which NO consented step covers, so it is unresolved.
        demo_store = RecordStore(
            session_ref=session_ref, store_path=store_path(session_ref))
        demo_by_id = {
            r.semantic_payload["weakness_id"]: r.semantic_payload
            for r in demo_store.records()
            if r.derivation_rule_id == BUSINESS_LOGIC_DERIVATION_RULE_ID
        }
        print("  consent source per weakness (resolved from data.plan.steps[]):")
        for wid in sorted(demo_by_id):
            src = demo_by_id[wid]["authorization_posture"][
                "validated_step_consent_source"]
            print(f"    {wid}: {src}")
        assert demo_by_id["BL-1"]["authorization_posture"][
            "validated_step_consent_source"] == "explicit_step_consent"
        assert demo_by_id["BL-3"]["authorization_posture"][
            "validated_step_consent_source"] == "explicit_step_consent"
        # BL-4 is observational (op:order.status) -> never authorized, no consent.
        assert demo_by_id["BL-4"]["authorization_posture"][
            "validated_step_consent_source"] is None
        print("  A step that merely SHARES an operation is not the consent-bearing "
              "step:")
        # Write a session whose ONLY consented step targets op:order.submit but
        # references NO weakness, then resolve through the GENUINE plan loader.
        sameop_sid = "phase14demo-sameop"
        sameop_dir = tmp / "sessions-sameop"
        sameop_dir.mkdir(parents=True, exist_ok=True)
        (sameop_dir / f"{sameop_sid}.json").write_text(json.dumps({
            "session_id": sameop_sid,
            "data": {
                # P14-07: recorded freshness state, matching the envelope above.
                freshness.SNAPSHOT_KEY: dict(_demo_envelope()["snapshot"]),
                "plan": {
                    "plan_id": "plan:phase14demo-sameop",
                    "version": 1,
                    "status": "running",
                    "envelope": _demo_envelope(),
                    "steps": [{
                        "index": 0,
                        "step_id": "0:op:order.submit",
                        "intent": "op:order.submit",
                        "target_changing": True,
                        "slots": {},
                        "state": "running",
                        "consent": {"decision": "approved", "by": "user"},
                    }],
                },
            },
        }), encoding="utf-8")
        saved_sessions = settings.PATHS["sessions"]
        try:
            settings.PATHS["sessions"] = sameop_dir
            resolved = app._load_session_validated_step_consent(  # noqa: SLF001
                f"session:{sameop_sid}", WEAKNESSES)
        finally:
            settings.PATHS["sessions"] = saved_sessions
        print(f"  resolved consent from a same-operation-only step: {resolved}")
        assert resolved == {}
        print("  This corrects an AUTHORIZATION CLAIM in a non-executing "
              "adjudicator: the engine")
        print("  never executes anything, so this is not an execution-safety fix.")

        # ---- P14-06: CONSENT EXPIRY -------------------------------------
        # The same approved step, on a plan whose envelope has gone STALE, must
        # credit nothing: planning_contract_v1 2.3 item 2 -- a step approval is
        # in scope only while the plan is not stale, and "any supersession
        # invalidates all step approvals". The stored consent is NOT cleared by
        # the plan module (mark_stale aborts steps in place), so this is a
        # use-time gate on the claim, not a producer-side rewrite.
        print("\n--- Consent expiry on a superseded plan (P14-06) ---")
        stale_sid = "phase14demo-stale"
        stale_dir = tmp / "sessions-stale"
        stale_dir.mkdir(parents=True, exist_ok=True)
        stale_step = {
            "index": 0,
            "step_id": "0:op:order.submit",
            "intent": "op:order.submit",
            "target_changing": True,
            "slots": {"business_logic_weakness_ref": "BL-1"},
            "state": "aborted",
            "consent": {"decision": "approved", "by": "user"},
        }
        (stale_dir / f"{stale_sid}.json").write_text(json.dumps({
            "session_id": stale_sid,
            "data": {"plan": {
                "plan_id": "plan:phase14demo-stale",
                "version": 2,
                "status": "stale",
                "steps": [stale_step],
            }},
        }), encoding="utf-8")
        saved_sessions = settings.PATHS["sessions"]
        try:
            settings.PATHS["sessions"] = stale_dir
            stored = app._consented_plan_steps(  # noqa: SLF001
                f"session:{stale_sid}")
            stale_resolved = app._load_session_validated_step_consent(  # noqa: SLF001
                f"session:{stale_sid}", WEAKNESSES)
        finally:
            settings.PATHS["sessions"] = saved_sessions
        print(f"  the approval is still STORED on the stale plan "
              f"({len(stored)} approved step(s)) -- the plan module does not "
              "clear it")
        print(f"  consent credited from that stale plan: {stale_resolved}")
        assert stored  # the record survives: this is not producer-side clearing
        assert stale_resolved == {}  # ...and it credits nothing at use time
        print("  A supersession invalidates all step approvals, so an approval "
              "granted under a")
        print("  now-stale envelope can no longer satisfy the authorization "
              "claim it once did.")
        print("  The same correction class as P14-05: an authorization CLAIM, "
              "not an execution.")

        print("\n--- Absence honesty (TRUTH-6) ---")
        # Honest absence comes from a REAL resolved tested_not_observed result
        # record in the runtime plane, not from a caller dict flag (P14-03).
        absent_test = _inv.test_record(
            "phase14demo", 4, status="planned", operation="op:order.status",
            engine_or_tool="order_status_probe",
        )
        absent_result = _inv.result_record(
            "phase14demo", 5, test_ref=absent_test["record_id"],
            outcome="tested_not_observed", negative_state="TESTED_NOT_OBSERVED",
            source="engine-derived",
        )
        absent_test["status"] = "completed"
        absent_test["result_ref"] = absent_result["record_id"]
        absence_ctx = bl_context()
        absence_records = list(INVESTIGATION_RECORDS) + [absent_test, absent_result]
        absence_bindings = dict(EVIDENCE_BINDINGS)
        absence_bindings[absent_test["record_id"]] = "BL-4"
        absence_store = RecordStore(
            session_ref="session:phase14:absence",
            store_path=store_path("session:phase14:absence"),
        )
        bl.run_business_logic_security_engine(
            absence_ctx, "session:phase14:absence",
            "exec:phase14:absence", "at:phase14:absence", absence_store,
            investigation_records=tuple(absence_records),
            evidence_bindings=absence_bindings,
            now_utc=now_utc,
        )
        absence_by_id = {
            r.semantic_payload["weakness_id"]: r.semantic_payload["absence"]
            for r in absence_store.records()
            if r.derivation_rule_id == BUSINESS_LOGIC_DERIVATION_RULE_ID
        }
        print(f"  BL-1 absent evidence -> {absence_by_id['BL-1']}")
        print(f"  BL-4 completed negative -> {absence_by_id['BL-4']}")
        print(f"  BL-3 demonstrated -> {absence_by_id['BL-3']}")
        assert absence_by_id["BL-1"] == "untested"
        assert absence_by_id["BL-4"] == "tested_not_observed"
        assert absence_by_id["BL-3"] == "n/a"

        print("\n--- LATER EVIDENCE evolves the assessment through a DISTINCT record "
              "(stable weakness identity) ---")
        # Pass A: BL-3 asserts 'demonstrated' but has NO completed positive test
        # -> suspected (a demonstrated claim is a CLAIM until supported).
        evo_session = "session:phase14:evolution"
        evo_store = RecordStore(
            session_ref=evo_session, store_path=store_path(evo_session))
        no_evidence = bl_context()
        bl.run_business_logic_security_engine(
            no_evidence, evo_session, "exec:phase14:evolution",
            "at:phase14:evolution", evo_store, now_utc=now_utc,
        )
        evo_records = [
            r for r in evo_store.records()
            if r.derivation_rule_id == BUSINESS_LOGIC_DERIVATION_RULE_ID
        ]
        bl3_a = next(r for r in evo_records
                     if r.semantic_payload["weakness_id"] == "BL-3")
        assert bl3_a.semantic_payload["classification"] == "suspected"
        first_digest = canonical_payload_digest(bl3_a)
        first_epoch = bl3_a.semantic_payload["assessment_epoch"]
        print(f"  pass A: BL-3 classification="
              f"{bl3_a.semantic_payload['classification']} "
              f"epoch={first_epoch} evidence_refs="
              f"{bl3_a.semantic_payload['evidence_refs']} (claim unsupported)")

        # Pass B (SAME weakness id, SAME execution, LATER evidence): the
        # completed positive test demonstrates the weakness through a NEW,
        # DISTINCT assessment record; the earlier suspected assessment AND its
        # payload are preserved byte-identical (append-only, never rewritten).
        pass_b = bl.run_business_logic_security_engine(
            bl_context(), evo_session, "exec:phase14:evolution",
            "at:phase14:evolution", evo_store, now_utc=now_utc,
            investigation_records=tuple(INVESTIGATION_RECORDS),
            evidence_bindings=dict(EVIDENCE_BINDINGS),
        )
        evo_records = [
            r for r in evo_store.records()
            if r.derivation_rule_id == BUSINESS_LOGIC_DERIVATION_RULE_ID
        ]
        bl3_b = next(r for r in evo_records
                     if r.semantic_payload["weakness_id"] == "BL-3"
                     and r.semantic_payload["assessment_epoch"] != first_epoch)
        assert bl3_b.semantic_payload["classification"] == "demonstrated"
        assert bl3_b.semantic_payload["evidence_refs"] == [
            INVESTIGATION_RECORDS[0]["record_id"]
        ]
        assert bl3_b.observation_id != bl3_a.observation_id
        assert pass_b.record_count == 1          # exactly ONE new assessment
        assert pass_b.assessment_reconciles == 3  # the other 3 reconciled
        assert canonical_payload_digest(bl3_a) == first_digest  # EARLIER UNCHANGED
        assert bl3_a.semantic_payload["evidence_refs"] == []
        print(f"  pass B: BL-3 classification="
              f"{bl3_b.semantic_payload['classification']} "
              f"epoch={bl3_b.semantic_payload['assessment_epoch']} "
              f"evidence_refs={bl3_b.semantic_payload['evidence_refs']}")
        print(f"  pass B: written={pass_b.record_count} "
              f"reconciled={pass_b.assessment_reconciles}; the earlier suspected "
              "assessment is PRESERVED byte-identical")
        print(f"  pass B: distinct durable ids -> "
              f"{bl3_a.observation_id[:34]}... != {bl3_b.observation_id[:34]}...")

        print("\n--- A CALLER-ASSERTED observation dict can NEVER promote a weakness "
              "(evidence provenance) ---")
        # The caller hands the engine a dict claiming a completed/positive test
        # that does NOT exist in the runtime investigation record plane. Since
        # P14-03 this is refused: a caller-asserted dict is a synthesized
        # evidence record (investigation_contract_v1 §3.1), and completion
        # requires the runtime transition (§3.2 / §25).
        forge_session = "session:phase14:forged-evidence"
        forge_store = RecordStore(
            session_ref=forge_session, store_path=store_path(forge_session))
        forged_ctx = bl_context()

        forged_ctx["observations"] = list(ASSERTED_OBSERVATIONS)
        forged = bl.run_business_logic_security_engine(
            forged_ctx, forge_session, "exec:phase14:forged",
            "at:phase14:forged", forge_store, now_utc=now_utc,
        )
        forged_bl3 = next(r for r in forge_store.records()
                          if r.derivation_rule_id == BUSINESS_LOGIC_DERIVATION_RULE_ID
                          and r.semantic_payload["weakness_id"] == "BL-3")
        fp = forged_bl3.semantic_payload
        assert fp["classification"] == "suspected"
        assert fp["evidence_qualifies"] is False
        assert fp["evidence_refs"] == []
        assert fp["absence"] == "untested"          # honest absence NOT suppressed
        assert fp["refusal_reason"] == bl.REFUSAL_UNGROUNDED_ASSERTION
        assert fp["asserted_evidence_refs"] == ["obs:BL-3-asserted"]
        assert forged.classified_demonstrated == 0
        assert forged.ungrounded_assertions_refused == 1
        print(f"  asserted {fp['asserted_evidence_refs']} (completed/positive)")
        print(f"  -> classification={fp['classification']} "
              f"evidence_qualifies={fp['evidence_qualifies']} "
              f"absence={fp['absence']} (honest absence NOT suppressed)")
        print(f"  -> refusal: {fp['refusal_reason'][:78]}")
        print("  A demonstration requires a COMPLETED test whose result_ref "
              "RESOLVES to a positive result in the runtime plane.")
        print("  The engine REUSES aegis.intel.investigation.completed_positive_tests "
              "and never creates an evidence record.")

        print("\n--- Authorization CHANGES never rewrite a historical assessment ---")
        froz_session = "session:phase14:frozen-posture"
        froz_store = RecordStore(
            session_ref=froz_session, store_path=store_path(froz_session))
        auth_now, consent_now = full_authorization(now_utc)
        # NOTE: the demo consent snapshot is bound to exec:phase14:demo (FX-016),
        # so the frozen-posture pass MUST use that execution_ref or the chain
        # fails closed on the consent binding.
        bl.run_business_logic_security_engine(
            bl_context(), froz_session, "exec:phase14:demo",
            "at:phase14:frozen", froz_store,
            authorization=auth_now, consent_snapshot=consent_now,
            current_operator="alice", in_scope=True,
            current_policy_version="pay-v1",
            validated_step_consent=VALIDATED_STEP_CONSENT, now_utc=now_utc,
        )
        froz_bl1 = next(r for r in froz_store.records()
                        if r.derivation_rule_id == BUSINESS_LOGIC_DERIVATION_RULE_ID
                        and r.semantic_payload["weakness_id"] == "BL-1")
        frozen_digest = canonical_payload_digest(froz_bl1)
        frozen_posture = dict(froz_bl1.semantic_payload["authorization_posture"])
        assert frozen_posture["effective_execution_authorized"] is True
        # Consent is revoked: the LIVE posture recomputes as NOT effective.
        live = bl.run_business_logic_security_engine(
            bl_context(), froz_session, "exec:phase14:demo",
            "at:phase14:frozen", froz_store,
            current_operator="alice", in_scope=True,
            current_policy_version="pay-v1",
            validated_step_consent={}, now_utc=now_utc,
        )
        assert live.record_count == 0                 # NOT rewritten
        assert live.assessment_reconciles == 4
        assert canonical_payload_digest(froz_bl1) == frozen_digest  # byte-identical
        assert live.effective_execution_authorized_weaknesses == 0  # live, not frozen
        print(f"  consent revoked: live effective_authorized="
              f"{live.effective_execution_authorized_weaknesses} "
              f"written={live.record_count} "
              f"reconciled={live.assessment_reconciles}")
        print(f"  the historical assessment is preserved byte-identical; its posture "
              f"FREEZES (effective="
              f"{frozen_posture['effective_execution_authorized']}) with "
              f"current_execution_permission="
              f"{frozen_posture['current_execution_permission']}")
        print("  A frozen posture is a capture-time snapshot, NEVER current "
              "execution permission.")

        print("\n--- IntegrityConflictError is RESERVED for incompatible payloads "
              "claiming the SAME assessment identity ---")
        forged_payload = dict(bl3_b.semantic_payload)
        forged_payload["classification"] = "forged-incompatible-classification"
        forged = dataclass_replace(bl3_b, semantic_payload=forged_payload)
        try:
            evo_store.put(forged)
        except IntegrityConflictError as exc:
            print(f"  IntegrityConflictError: {type(exc).__name__} raised "
                  f"(same assessment id, incompatible payload) -- reserved case")
        else:
            raise AssertionError("incompatible payload under one identity must raise")

        print("\n--- Full chain is INFORMATIONAL: nothing runs (P6-02/TAX-A5) ---")
        auth, consent = full_authorization(now_utc)
        pinned_store = RecordStore(
            session_ref="session:phase14:pinned",
            store_path=store_path("session:phase14:pinned"),
        )
        out = bl.run_business_logic_security_engine(
            bl_context(), "session:phase14:pinned",
            "exec:phase14:demo", "at:phase14:demo", pinned_store,
            authorization=auth, consent_snapshot=consent,
            current_operator="alice", in_scope=True,
            current_policy_version="pay-v1",
            validated_step_consent=VALIDATED_STEP_CONSENT, now_utc=now_utc,
        )
        print(f"  effective_authorized={out.effective_execution_authorized_weaknesses} "
              f"(informational) chain_would_authorize="
              f"{out.chain_would_authorize_count} "
              f"execution_would_happen_here={out.execution_would_happen_here} "
              f"provider_started={out.provider_started}")
        assert out.effective_execution_authorized_weaknesses == 2  # BL-1, BL-3
        assert out.chain_would_authorize_count == 3                # chain for BL-2 withheld
        assert out.execution_would_happen_here == 0
        assert out.provider_started is False
        print("  A passing chain is CLASSIFICATION ONLY: nothing is executed here.")

        print("\n--- Fail-closed: absent declared context classifies NOTHING ---")
        empty_store = RecordStore(
            session_ref="session:phase14:empty",
            store_path=store_path("session:phase14:empty"),
        )
        fail_closed = bl.run_business_logic_security_engine(
            None, "session:phase14:empty",
            "exec:phase14:empty", "at:phase14:empty", empty_store,
            now_utc=now_utc,
        )
        print(f"  extent={fail_closed.completion_extent} written="
              f"{fail_closed.record_count} status='{fail_closed.status_message}'")
        assert fail_closed.completion_extent == EXTENT_NONE
        assert fail_closed.record_count == 0

        print("\n--- Derived-artifact discipline + doc-07 §5 subject-only ---")
        sample = next(r for r in store.records()
                      if r.derivation_rule_id == BUSINESS_LOGIC_DERIVATION_RULE_ID)
        print(f"  record is_fabric_decision_record="
              f"{is_fabric_decision_record(sample)} "
              f"render_as_security_finding="
              f"{render_as_security_finding(sample)} (never a finding, never ranks)")
        subject = bl.business_logic_certification_subject()
        print(f"  certification subject recorded for {subject['capability_id']} "
              f"/ {subject['provider_id']} "
              f"(subject-only; this operation certifies nothing)")

        print("\nSynthetic phase-14 demonstration complete. CAP-EXV-BUSLOGIC "
              "classifies the session's")
        print("DECLARED business-logic weaknesses on the planning/classification "
              "plane: a weakness stays")
        print("'suspected' UNLESS a completed positive test with resolving evidence "
              "demonstrates it; absence")
        print("is honestly 'untested' vs 'tested_not_observed'; an inferred/planned "
              "attack path never upgrades")
        print("and never authorizes a state-changing test. The ONLY authorization "
              "computation is the existing")
        print("effective_execution_authorization chain (P6-02: approved consent alone "
              "stays effective=False),")
        print("and 'would_execute_here' is always False. Unknown references are "
              "refused, never guessed; the")
        print("weakness identity stays stable while LATER evidence derives a DISTINCT "
              "append-only assessment")
        print("record (the earlier assessment and its evidence stay byte-identical); the "
              "frozen authorization")
        print("posture is preserved on replay and is NEVER current execution "
              "permission; IntegrityConflictError")
        print("stays reserved for incompatible payloads claiming the same assessment "
              "identity; absent context")
        print("classifies NOTHING. Every durable EXV-BUSINESS-LOGIC-1.0 record carries "
              "execution_authorization='none',")
        print("never renders as a security finding, never ranks, never re-correlates. "
              "Zero provider launch,")
        print("zero target, zero egress, zero execution.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())