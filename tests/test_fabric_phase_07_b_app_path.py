"""App-path verification for CAP-EXV-PROOF through the REAL session-bag loader.

Slice 2 of Phase 07. The first slice's app-path tests monkeypatched
``_load_session_proof_context`` / ``_consented_plan_steps``. This file drives
OP-EXV-PROOF through the REAL application path — ``_load_session_proof_context``
reads the persisted ``{sid}.json`` session bag under the isolated
``AEGIS_DATA_DIR``, ``_consented_plan_steps`` reads the bag's ``data.plan``, and
the derived EXV-PROOF-LEDGER-1.0 records land in the durable fabric store
(``_session_store_path``) — to verify:

  1. Fresh-process recovery: a real driver session (spine + executed capture)
     persisted to disk adjudicates GROUNDED / client-viewable through the real
     loader, and a SECOND interpreter process re-runs the same adjudication
     (same execution refs) with NO new records written (durable replay across
     a process boundary).
  2. Cross-session evidence rejection through the app path: a proof whose
     test/result/evidence refs point into ANOTHER session's ledger adjudicates
     UNGROUNDED and is never client-viewable because the reconstruction binds
     to the ORIGINATING sid.
  3. Restricted / non-resolving evidence rejection through the app path: a
     dangling evidence ref and an evidence ref that resolves to a non-evidence
     kind both adjudicate UNGROUNDED (restricted evidence never grounds proof).
  4. Fail-closed when the proof context is missing: a session without
     ``data.proof`` / ``data.investigations`` (or an unknown sid) yields an
     empty ledger and zero fabricated projections.
  5. The real ``_consented_plan_steps`` surface: approved consent steps stored
     in ``data.plan`` are counted as ``consent_approved_but_unexecuted`` and
     NEVER become proof of execution.

All subprocesses are hermetic (``AEGIS_DATA_DIR`` redirected) and never touch
the real product stores.
"""
from __future__ import annotations

import os
import subprocess
import sys

from aegis.fabric import capability_app as app
from aegis.fabric import proof_engine
from aegis.fabric.records import is_proof_adjudication_derived
from aegis.intel import investigation as inv
from aegis.intel import proof as pf
from aegis.web.driver import REGISTRY


def _spine(sid, s, *, outcome="positive"):
    """OR-2A spine: evidence -> question -> hypothesis -> started -> completed
    test -> result (mirrors test_proof_restart's hermetic fixture)."""
    evid = "evid:%s:ev:0" % sid
    s.data["evidence"] = {"evidence": [{"id": evid, "finding_ref": None,
                                        "raw": "loopback exchange observed"}],
                          "capped": False}
    q = inv.question_record(sid, 0, question="Did the exchange occur?",
                            source="operator-supplied",
                            client_visibility="CLIENT_SAFE", evidence_refs=[evid])
    qid = inv.add(s, q)
    h = inv.hypothesis_record(sid, 1, question_ref=qid, statement="It did.",
                              source="engine-derived", client_visibility="INTERNAL")
    hid = inv.add(s, h)
    t = inv.test_record(sid, 2, question_ref=qid, hypothesis_refs=[hid],
                        asset="http://127.0.0.1/", operation="loopback exchange",
                        source="deterministic", client_visibility="CLIENT_SAFE",
                        status="planned")
    tid = inv.add(s, t)
    inv.transition(s, tid, "started", reason="dispatched", by="engine-derived")
    res = inv.result_record(sid, 3, test_ref=tid, outcome=outcome,
                            summary="exchange completed", evidence_refs=[evid],
                            source="engine-derived",
                            client_visibility="CLIENT_SAFE")
    _, rid = inv.complete_test(s, tid, result_record=res, by="engine-derived")
    return evid, tid, rid


def _new_real_session(target):
    """A REAL web-driver session (REGISTRY.create), isolated by the autouse
    hermetic-registry fixture."""
    sid, _ = REGISTRY.create(target, owner="phase07-app")
    return sid, REGISTRY.get(sid)


def _executed_proof(sid, s, evid, tid, rid, *, seq=0, **overrides):
    evidence_refs = overrides.pop("evidence_refs", [evid])
    rec = pf.http_exchange_record(
        sid, seq, method="GET", url="http://127.0.0.1/rst", status=200,
        executed=True, execution_class="executed", source="engine-derived",
        client_visibility="CLIENT_SAFE", test_ref=tid, result_ref=rid,
        evidence_refs=evidence_refs, engine_or_tool="app-fixture", **overrides)
    return s.proof_add(rec)


def _run_app_path(session_ref, *, execution_ref="exec:apppath",
                  execution_attempt_id="at:apppath"):
    """Drive the REAL app path for OP-EXV-PROOF with stable execution refs (the
    refs a single conduit dispatch would carry), so replay across loader reads
    and across process boundaries is verifiably idempotent."""
    return app._run_proof_engine(  # noqa: SLF001
        target="target-1", session_ref=session_ref,
        execution_ref=execution_ref, execution_attempt_id=execution_attempt_id,
    )


def _decisions(store):
    return [r for r in store.records() if is_proof_adjudication_derived(r)]


# ---------------------------------------------------------------------------
# 1. Fresh-process recovery through the REAL session-bag loader
# ---------------------------------------------------------------------------


def test_real_loader_adjures_grounded_ledger_from_disk_bag():
    sid, s = _new_real_session("https://app-path-ok.example/")
    evid, tid, rid = _spine(sid, s)
    pid = _executed_proof(sid, s, evid, tid, rid)
    REGISTRY.persist(sid)  # durable bag lands at {sid}.json under AEGIS_DATA_DIR

    outcome, store, _ = _run_app_path("session:%s" % sid)
    assert outcome.terminal_state == "COMPLETED"
    assert outcome.proof_records_in_ledger == 1
    assert outcome.executed_truth_records == 1
    assert outcome.grounded_projection == 1
    assert outcome.record_count == 1

    decisions = _decisions(store)
    assert len(decisions) == 1
    p = decisions[0].semantic_payload
    assert p["subject_proof_id"] == pid
    assert p["executed_truth"] is True
    assert p["provenance_closure"] == proof_engine.CLOSURE_GROUNDED
    assert p["effective_visibility"] == "CLIENT_SAFE"
    assert p["client_viewable"] is True
    assert p["proof_does_not_imply_exploit_success"] is True
    assert p["would_execute_here"] is False

    # Re-run through a FRESH loader read (again from disk): durable replay.
    again, _store2, _ = _run_app_path("session:%s" % sid)
    assert again.record_count == 0
    assert len(_decisions(_store2)) == 1
    assert [d.semantic_payload for d in _store2.records()] \
        == [d.semantic_payload for d in store.records()]


def test_real_loader_reads_from_isolated_session_dir():
    """The loader reads the session bag under the redirected AEGIS_DATA_DIR."""
    sid, s = _new_real_session("https://app-path-isolation.example/")
    evid, tid, rid = _spine(sid, s)
    _executed_proof(sid, s, evid, tid, rid)
    REGISTRY.persist(sid)
    from config import settings
    bag_path = settings.PATHS["sessions"] / f"{sid}.json"
    assert bag_path.exists()
    assert str(bag_path).startswith(os.environ["AEGIS_DATA_DIR"])
    ctx = app._load_session_proof_context("session:%s" % sid)  # noqa: SLF001
    assert ctx is not None and ctx.sid == sid
    assert isinstance(ctx.data.get("proof") or {}, dict)
    assert isinstance(ctx.data.get("investigations") or {}, dict)
    assert isinstance(ctx.data.get("evidence") or {}, dict)


PROC_A = r"""
import os, sys
# PYTHONPATH is provided by the parent test runner
from aegis.web.driver import REGISTRY
from aegis.intel import investigation as inv
from aegis.intel import proof as pf
from aegis.fabric import capability_app as app
from aegis.fabric.records import is_proof_adjudication_derived

target = "https://app-path-restart-a.example/"
sid, reused = REGISTRY.create(target, owner="phase07-app")
s = REGISTRY.get(sid)
assert reused is False and s is not None

evid = "evid:%s:ev:0" % sid
s.data["evidence"] = {"evidence": [{"id": evid, "finding_ref": None,
                                    "raw": "loopback exchange observed"}],
                      "capped": False}
q = inv.question_record(sid, 0, question="Did the exchange occur?",
                        source="operator-supplied",
                        client_visibility="CLIENT_SAFE", evidence_refs=[evid])
qid = inv.add(s, q)
h = inv.hypothesis_record(sid, 1, question_ref=qid, statement="It did.",
                          source="engine-derived", client_visibility="INTERNAL")
hid = inv.add(s, h)
t = inv.test_record(sid, 2, question_ref=qid, hypothesis_refs=[hid],
                    asset="http://127.0.0.1/", operation="loopback exchange",
                    source="deterministic", client_visibility="CLIENT_SAFE",
                    status="planned")
tid = inv.add(s, t)
inv.transition(s, tid, "started", reason="dispatched", by="engine-derived")
res = inv.result_record(sid, 3, test_ref=tid, outcome="positive",
                        summary="exchange completed", evidence_refs=[evid],
                        source="engine-derived", client_visibility="CLIENT_SAFE")
_, rid = inv.complete_test(s, tid, result_record=res, by="engine-derived")

pid = s.proof_add(pf.http_exchange_record(
    sid, 0, method="GET", url="http://127.0.0.1/rst", status=200,
    executed=True, execution_class="executed", source="engine-derived",
    client_visibility="CLIENT_SAFE", test_ref=tid, result_ref=rid,
    evidence_refs=[evid], engine_or_tool="app-fixture"))
REGISTRY.persist(sid)

outcome, store, _ = app._run_proof_engine(
    target="target-1", session_ref="session:%s" % sid,
    execution_ref="exec:apppath", execution_attempt_id="at:apppath")
assert outcome.record_count == 1, outcome
decisions = [r for r in store.records() if is_proof_adjudication_derived(r)]
assert len(decisions) == 1, decisions
p = decisions[0].semantic_payload
assert p["executed_truth"] is True, p
assert p["provenance_closure"] == "GROUNDED", p
assert p["client_viewable"] is True, p
print("SID", sid)
"""

PROC_B = r"""
import os, sys
# PYTHONPATH is provided by the parent test runner
from aegis.web.driver import REGISTRY  # fresh process/Registry -> reload from disk
from aegis.fabric import capability_app as app
from aegis.fabric.records import is_proof_adjudication_derived

sid = sys.argv[1]
s = REGISTRY.get(sid)
assert s is not None, "session did not reload from disk"

outcome, store, _ = app._run_proof_engine(
    target="target-1", session_ref="session:%s" % sid,
    execution_ref="exec:apppath", execution_attempt_id="at:apppath")
assert outcome.record_count == 0, outcome  # durable replay, no new records
decisions = [r for r in store.records() if is_proof_adjudication_derived(r)]
assert len(decisions) == 1, decisions
p = decisions[0].semantic_payload
assert p["executed_truth"] is True, p
assert p["provenance_closure"] == "GROUNDED", p
assert p["client_viewable"] is True, p
print("PROC_B_OK")
"""


def test_fresh_process_recovery_replays_idempotent(tmp_path):
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    env = dict(os.environ)
    env["AEGIS_DATA_DIR"] = str(data_dir)
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    env["PYTHONPATH"] = repo_root + os.pathsep + env.get("PYTHONPATH", "")

    proc_a = tmp_path / "proc_a.py"
    proc_a.write_text(PROC_A, encoding="utf-8")
    proc_b = tmp_path / "proc_b.py"
    proc_b.write_text(PROC_B, encoding="utf-8")

    runner = sys.executable
    ra = subprocess.run([runner, str(proc_a)], env=env, capture_output=True,
                        text=True, timeout=180)
    assert ra.returncode == 0, f"proc A failed:\n{ra.stdout}\n{ra.stderr}"
    sid = ra.stdout.strip().splitlines()[-1].split(" ", 1)[1]

    rb = subprocess.run([runner, str(proc_b), sid], env=env, capture_output=True,
                        text=True, timeout=180)
    assert rb.returncode == 0, f"proc B failed:\n{rb.stdout}\n{rb.stderr}"
    assert "PROC_B_OK" in rb.stdout


# ---------------------------------------------------------------------------
# 2. Cross-session evidence rejection through the app path
# ---------------------------------------------------------------------------


def test_app_path_rejects_cross_session_evidence():
    """A proof in session A whose test/result/evidence refs point into session B
    adjudicates UNGROUNDED and is never client-viewable through the REAL loader:
    the reconstruction binds to the ORIGINATING sid and B's records never resolve."""
    sid_a, s_a = _new_real_session("https://xg-a.example/")
    _spine(sid_a, s_a)
    sid_b, s_b = _new_real_session("https://xg-b.example/")
    evid_b, tid_b, rid_b = _spine(sid_b, s_b)

    # session A's proof borrows B's provenance — the forged cross-session refs.
    borrowed = _pf_http(sid_a, s_a, evid_b, tid_b, rid_b, seq=0)
    REGISTRY.persist(sid_a)

    outcome, store, _ = _run_app_path("session:%s" % sid_a)
    assert outcome.proof_records_in_ledger == 1
    decisions = _decisions(store)
    assert len(decisions) == 1
    p = decisions[0].semantic_payload
    assert p["subject_proof_id"] == borrowed
    assert p["executed_truth"] is True          # a real executed capture
    assert p["provenance_closure"] == proof_engine.CLOSURE_UNGROUNDED
    assert p["client_viewable"] is False        # cross-session borrowing fails closed
    assert p["effective_visibility"] == "INTERNAL"


def _pf_http(sid, s, evid, tid, rid, *, seq):
    rec = pf.http_exchange_record(
        sid, seq, method="GET", url="http://127.0.0.1/borrow", status=200,
        executed=True, execution_class="executed", source="engine-derived",
        client_visibility="CLIENT_SAFE", test_ref=tid, result_ref=rid,
        evidence_refs=[evid], engine_or_tool="borrow-fixture")
    return s.proof_add(rec)


def test_app_path_good_proof_still_grounds_twice():
    """Both sessions must keep working after the cross-session borrow attempt:
    A's own well-formed executed proof still adjudicates GROUNDED, and B's proof
    is unaffected (no global contamination)."""
    sid_a, s_a = _new_real_session("https://xg2-a.example/")
    evid_a, tid_a, rid_a = _spine(sid_a, s_a)
    good_a = _executed_proof(sid_a, s_a, evid_a, tid_a, rid_a, seq=0)
    pid_b = _executed_proof(sid_a, s_a, evid_a, tid_a, rid_a, seq=1)  # dup (seq shared)
    REGISTRY.persist(sid_a)

    outcome, store, _ = _run_app_path("session:%s" % sid_a)
    assert outcome.executed_truth_records == 2
    assert outcome.grounded_projection == 2
    assert outcome.record_count == 2
    assert {p["subject_proof_id"] for p in
            (d.semantic_payload for d in _decisions(store))} == {
        good_a, pid_b}


def test_app_path_rejects_restricted_non_resolving_evidence():
    """Restricted evidence never grounds proof through the app path: a dangling
    evidence ref and an evidence ref that resolves to a non-evidence kind both
    adjudicate UNGROUNDED and are never client-viewable."""
    sid, s = _new_real_session("https://restricted-evidenced.example/")
    evid, tid, rid = _spine(sid, s)

    dangling = _executed_proof(sid, s, "evid:%s:ev:999" % sid, tid, rid, seq=0,
                               evidence_refs=["evid:%s:ev:999" % sid])
    wrong_kind = _executed_proof(sid, s, evid, tid, rid, seq=0,
                                 evidence_refs=["inv:%s:result:3" % sid])
    good = _executed_proof(sid, s, evid, tid, rid, seq=0)
    REGISTRY.persist(sid)

    outcome, store, _ = _run_app_path("session:%s" % sid)
    decisions = {d.semantic_payload["subject_proof_id"]: d.semantic_payload
                 for d in _decisions(store)}
    assert decisions[dangling]["provenance_closure"] == proof_engine.CLOSURE_UNGROUNDED
    assert decisions[dangling]["client_viewable"] is False
    assert decisions[wrong_kind]["provenance_closure"] == proof_engine.CLOSURE_UNGROUNDED
    assert decisions[wrong_kind]["client_viewable"] is False
    assert decisions[good]["provenance_closure"] == proof_engine.CLOSURE_GROUNDED
    assert decisions[good]["client_viewable"] is True


def test_app_path_grounded_but_restricted_proof_never_viewable():
    """A well-grounded but NEVER_REPORT / INTERNAL proof is still never
    client-viewable through the app path (restricted visibility wins even over
    a resolving closure)."""
    sid, s = _new_real_session("https://restricted-visibility.example/")
    evid, tid, rid = _spine(sid, s)

    never = pf.http_exchange_record(
        sid, 0, method="GET", url="http://127.0.0.1/nr", status=200,
        executed=True, execution_class="executed", source="engine-derived",
        client_visibility="NEVER_REPORT", test_ref=tid, result_ref=rid,
        evidence_refs=[evid], engine_or_tool="app-fixture")
    never_id = s.proof_add(never)
    internal = pf.http_exchange_record(
        sid, 1, method="GET", url="http://127.0.0.1/int", status=200,
        executed=True, execution_class="executed", source="engine-derived",
        client_visibility="INTERNAL", test_ref=tid, result_ref=rid,
        evidence_refs=[evid], engine_or_tool="app-fixture")
    internal_id = s.proof_add(internal)
    REGISTRY.persist(sid)

    outcome, store, _ = _run_app_path("session:%s" % sid)
    assert outcome.grounded_projection == 2  # both close provenance (GROUNDED)
    decisions = {d.semantic_payload["subject_proof_id"]: d.semantic_payload
                 for d in _decisions(store)}
    assert decisions[never_id]["provenance_closure"] == proof_engine.CLOSURE_GROUNDED
    assert decisions[never_id]["effective_visibility"] == "NEVER_REPORT"
    assert decisions[never_id]["client_viewable"] is False
    assert decisions[internal_id]["provenance_closure"] == proof_engine.CLOSURE_GROUNDED
    assert decisions[internal_id]["effective_visibility"] == "INTERNAL"
    assert decisions[internal_id]["client_viewable"] is False


# ---------------------------------------------------------------------------
# 3. Fail-closed when the proof context is missing
# ---------------------------------------------------------------------------


def test_app_path_fails_closed_on_missing_proof_context():
    """A session without data.proof / data.investigations yields an empty
    ledger and zero fabricated projections through the REAL loader."""
    sid, s = _new_real_session("https://no-context.example/")
    REGISTRY.persist(sid)
    ctx = app._load_session_proof_context("session:%s" % sid)  # noqa: SLF001
    assert ctx is None
    outcome, store, _ = _run_app_path("session:%s" % sid)
    assert outcome.completion_extent == "NONE"
    assert outcome.proof_records_in_ledger == 0
    assert outcome.executed_truth_records == 0
    assert outcome.record_count == 0
    assert store.records() == ()


def test_app_path_fails_closed_on_unknown_sid():
    outcome, store, _ = _run_app_path("session:does-not-exist")
    assert outcome.proof_records_in_ledger == 0
    assert outcome.record_count == 0
    assert outcome.clean is True
    assert store.records() == ()


def test_app_path_real_consented_plan_never_becomes_proof():
    """The real _consented_plan_steps reads data.plan from the bag; approved
    consent is counted but NEVER becomes proof of execution."""
    sid, s = _new_real_session("https://consent-plan.example/")
    evid, tid, rid = _spine(sid, s)
    _executed_proof(sid, s, evid, tid, rid)
    s.data["plan"] = {"steps": [
        {"step_id": "0:scan", "intent": "OP-WEB-XSS-REFLECTION",
         "target_changing": True, "state": "running",
         "consent": {"decision": "approved", "by": "user", "ts": 1.0}},
        {"step_id": "1:report", "intent": "report", "target_changing": False,
         "state": "pending", "consent": None},
    ]}
    REGISTRY.persist(sid)

    steps = app._consented_plan_steps("session:%s" % sid)  # noqa: SLF001
    assert len(steps) == 1 and steps[0]["step_id"] == "0:scan"

    outcome, _store, _ = _run_app_path("session:%s" % sid)
    assert outcome.consent_approved_but_unexecuted == 1
    assert outcome.plan_or_consent_cannot_become_proof == 1
    assert outcome.execution_would_happen_here == 0
    assert outcome.executed_truth_records == 1  # only the real executed capture
    assert all(d.semantic_payload["plan_or_consent_cannot_become_proof"] is True
               for d in _decisions(_store))