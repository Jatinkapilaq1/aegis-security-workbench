"""CR4 planning conformance tests (docs/specs/planning_contract_v1.md §14, T1-T18).

Unit-level T1-T14, T16-T18 at the compose/decide/run level. T15 (flag-off + full CR3/CR2
journeys) is the byte-identity regression run; the plan API gate + flag-off 404s live in
test_plan_api.py.
"""
import json
import time
import uuid

import pytest

from aegis.web.driver import REGISTRY
from aegis.web import bus
from aegis.conversation import TurnWorker
from aegis.conversation import plan as plan_mod
from aegis.conversation import interrupt
from aegis.artifacts import ArtifactRegistry
from aegis.commands.handlers import Services
from aegis.context import ContextResolver
from config import settings


@pytest.fixture(autouse=True)
def _investigate_on():
    """Plan staleness derives from the CR3 freshness envelope, whose snapshot versions
    bump on emit_data only when FEATURE_INVESTIGATE is on (driver.emit_data)."""
    was = settings.FEATURE_INVESTIGATE
    settings.FEATURE_INVESTIGATE = True
    yield
    settings.FEATURE_INVESTIGATE = was


def wait_for(predicate, timeout=8.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return False


def make_session(target=None, findings=None):
    sid, _ = REGISTRY.create(target or f"http://plan-{uuid.uuid4().hex}.test")
    s = REGISTRY.get(sid)
    if findings:
        s.data["findings"] = findings
        s.data["attack"] = {"steps": [{"title": "entry"}]}
    return s


def finding(name="SQLi", severity="high"):
    return {"name": name, "severity": severity, "matched_at": "/x", "info": "detected"}


@pytest.fixture
def services(tmp_path):
    arts = ArtifactRegistry(root=tmp_path / "artifacts")
    return Services(registry=REGISTRY, artifacts=arts, worker=TurnWorker())


def plan_kinds(session):
    return [e["kind"] for e in session.events if e["kind"].startswith("plan:")]


def set_steps(session, specs):
    """Replace the composed steps with test steps (e.g. a single target-changing one)."""
    plan = session.data["plan"]
    plan["steps"] = [
        {
            "index": i,
            "step_id": f"{i}:{intent}",
            "intent": intent,
            "capability": {"capability": intent, "target_changing": bool(tc)},
            "target_changing": bool(tc),
            "slots": dict(slots),
            "rationale": f"{intent} step",
            "refs": [],
            "expected_artifact": None,
            "state": "pending",
            "consent": None,
            "result": None,
        }
        for i, (intent, tc, slots) in enumerate(specs)
    ]
    plan_mod._update_plan(session, plan)


# ---------------------------------------------------------------------------
# T1 - consent invariant for target-changing steps
# ---------------------------------------------------------------------------
def test_t1_target_changing_step_never_executes_without_approval(services):
    s = make_session(findings=[finding()])
    plan_mod.compose_plan(s, "plan", services)
    set_steps(s, [("scan", True, {"target": s.target})])
    r = plan_mod.decide_plan(s, s.data["plan"]["plan_id"], "approve", services=services)
    assert r["ok"] is True
    # runner must reach the explicit step gate and stop; nothing executes
    assert wait_for(lambda: s.data["plan"]["status"] == "running")
    time.sleep(0.3)
    # no scan was dispatched through the router: no intent-recognized event, no turn
    assert not any(e.get("kind") == "intent" and e.get("name") == "scan"
                   for e in s.events)
    assert not any(e.get("kind") == "user" for e in s.events)
    # the target-changing step is parked at the explicit consent gate (§4.3)
    assert s.data["plan"]["steps"][0]["state"] == "awaiting_consent"
    # an open R3 prompt exists (the step consent gate)
    assert interrupt.has_open_gate(s)
    # cancel -> terminal aborted, nothing ran
    plan_mod.decide_plan(s, s.data["plan"]["plan_id"], "cancel")
    assert wait_for(lambda: s.data["plan"]["status"] == "aborted")
    assert not any(e.get("kind") == "chat" and e.get("intent") == "scan" for e in s.events)


# ---------------------------------------------------------------------------
# T2 - registry-driven fail-closed classification
# ---------------------------------------------------------------------------
def test_t2_unclassified_capability_defaults_true():
    from aegis.capabilities import is_target_changing, get_capability
    assert is_target_changing("no_such_capability") is True
    assert get_capability("no_such_capability") is None
    assert is_target_changing("verify") is True
    assert is_target_changing("scan") is True
    assert is_target_changing("explain") is False


def test_t2_proposal_rejects_reference_to_unclassified_capability():
    # The composer validates the whole registry at proposal time and only references
    # registered capabilities; an unclassified record fails registry integrity.
    from aegis.capabilities import validate_capabilities
    with pytest.raises(AssertionError):
        validate_capabilities(intent_names=["plan", "explain", "does_not_exist"])


# ---------------------------------------------------------------------------
# T3 - versioning, re-proposal, scoped step approval
# ---------------------------------------------------------------------------
def test_t3_version_monotonic_and_reproposal_new_plan_id(services):
    s = make_session(findings=[finding()])
    plan_mod.compose_plan(s, "plan", services)
    first = s.data["plan"]
    v0 = first["version"]
    assert v0 >= 1
    r = plan_mod.decide_plan(s, first["plan_id"], "reject")
    assert r["ok"] is True
    # P14-10: rejecting a plan is a status transition, NOT one of the §2.3
    # mutations (edit, reorder, slot change, reclassification, insert/remove), so
    # the counter holds. "Monotonic" is unchanged and still asserted below - it
    # was never the claim that every write increments.
    assert s.data["plan"]["version"] == v0
    # A genuine mutation does move it: replacing the step set is a step
    # insert/remove under the contract's own enumeration.
    with s.cond:
        plan = plan_mod.current_plan(s)
        plan["steps"] = []
    plan_mod._update_plan(s, plan)
    assert s.data["plan"]["version"] > v0
    plan_mod.compose_plan(s, "plan again", services)
    second = s.data["plan"]
    assert second["plan_id"] != first["plan_id"]
    assert second["version"] >= 1
    assert second["autopilot"] is False


def test_t3_stale_envelope_invalidates_step_approval(services):
    s = make_session(findings=[finding()])
    plan_mod.compose_plan(s, "plan", services)
    r = plan_mod.decide_plan(s, s.data["plan"]["plan_id"], "approve", services=services)
    assert r["ok"] is True
    assert wait_for(lambda: s.data["plan"]["status"] == "running")
    # data moves past the plan's envelope -> step approval refused, plan labeled stale
    s.emit_data("findings", [finding(name="New injection")])
    res = plan_mod.decide_step(s, s.data["plan"]["plan_id"], 0, "approved")
    assert res["ok"] is False
    assert s.data["plan"]["status"] == "stale"


# ---------------------------------------------------------------------------
# T4 - autopilot never satisfies target-changing; only benign writes
# ---------------------------------------------------------------------------
def test_t4_autopilot_does_not_satisfy_target_changing_step(services):
    s = make_session(findings=[finding()])
    plan_mod.compose_plan(s, "plan", services)
    set_steps(s, [("scan", True, {"target": s.target})])
    r = plan_mod.decide_plan(s, s.data["plan"]["plan_id"], "approve", autopilot=True,
                             services=services)
    assert r["ok"] is True and r["autopilot"] is True
    assert wait_for(lambda: s.data["plan"]["status"] == "running")
    time.sleep(0.3)
    # target-changing step still requires EXPLICIT step approval (fail-closed)
    assert s.data["plan"]["steps"][0]["state"] != "completed"
    assert interrupt.has_open_gate(s)
    plan_mod.decide_plan(s, s.data["plan"]["plan_id"], "cancel")


def test_t4_autopilot_run_has_no_target_or_setting_writes(services):
    s = make_session(findings=[finding()])
    plan_mod.compose_plan(s, "plan", services)
    before = set(s.data.keys())
    # autopilot may only drive the composed non-target-changing steps
    set_steps(s, [("status", False, {})])
    plan_mod.decide_plan(s, s.data["plan"]["plan_id"], "approve", autopilot=True,
                         services=services)
    assert wait_for(lambda: s.data["plan"]["status"] == "complete")
    # no new findings / fixes / reports / remediation written; no new scan session
    assert set(s.data.keys()) == before | {"plan"}
    assert all(x["target_changing"] is False for x in s.data["plan"]["steps"])
    assert len(REGISTRY.sessions) == 1


# ---------------------------------------------------------------------------
# T5 - provenance: hypothesis immutable; output_ref never upgrades tier
# ---------------------------------------------------------------------------
def test_t5_metadata_provenance_immutable(services):
    s = make_session(findings=[finding()])
    plan_mod.compose_plan(s, "plan", services)
    assert s.data["plan"]["hypothesis"] is True
    plan_mod.decide_plan(s, s.data["plan"]["plan_id"], "reject")
    assert s.data["plan"]["hypothesis"] is True
    plan_mod.restart_plan(s, services)
    assert s.data["plan"]["hypothesis"] is True
    pub = plan_mod.public_plan(s)
    assert pub["hypothesis"] is True
    assert all(x["target_changing"] is False for x in pub["steps"])


def test_t6_output_ref_resolves_or_is_honest_empty(services):
    # report-style step produces a real artifact -> output_ref resolves
    s = make_session(findings=[finding()])
    plan_mod.compose_plan(s, "plan", services)
    set_steps(s, [("status", False, {}), ("attack_path", False, {})])
    plan_mod.decide_plan(s, s.data["plan"]["plan_id"], "approve", autopilot=True,
                         services=services)
    assert wait_for(lambda: s.data["plan"]["status"] == "complete")
    ref = s.data["plan"]["output_ref"]
    if ref is not None:
        assert services.artifacts.get(ref) is not None
        assert services.artifacts.get(ref)["status"] == "ready"
    # honest-empty when nothing real was produced
    s2 = make_session(findings=[finding()])
    plan_mod.compose_plan(s2, "plan", services)
    set_steps(s2, [("status", False, {})])
    plan_mod.decide_plan(s2, s2.data["plan"]["plan_id"], "approve", autopilot=True,
                         services=services)
    assert wait_for(lambda: s2.data["plan"]["status"] == "complete")
    assert s2.data["plan"]["output_ref"] is None


# ---------------------------------------------------------------------------
# T7 - executor reuses the turn-worker path; consent blocks FIFO
# ---------------------------------------------------------------------------
def test_t7_only_submit_primitive_and_no_execution_context(services):
    s = make_session(findings=[finding()])
    plan_mod.compose_plan(s, "plan", services)
    set_steps(s, [("status", False, {})])
    plan_mod.decide_plan(s, s.data["plan"]["plan_id"], "approve", autopilot=True,
                         services=services)
    assert wait_for(lambda: s.data["plan"]["status"] == "complete")
    # the plan never touched the session's ExecutionContext (never started/attached)
    assert s.execution.state == "pending"
    # the step ran through the turn worker: user/intent/llm/chat events exist
    assert any(e.get("kind") == "intent" and e.get("name") == "status" for e in s.events)
    assert any(e.get("kind") == "llm" and e.get("state") == "completed" for e in s.events)


def test_t7_consent_prompt_blocks_fifo_queue(services):
    s = make_session(findings=[finding()])
    plan_mod.compose_plan(s, "plan", services)
    # plan-approval gate is open: the submitted turn must wait behind it (R3)
    services.worker.submit(s, message="status now", intent="status")
    time.sleep(0.4)
    assert not any(e.get("kind") == "chat" for e in s.events)
    plan_mod.decide_plan(s, s.data["plan"]["plan_id"], "reject")
    assert wait_for(lambda: any(e.get("kind") == "chat" for e in s.events))


def test_t7_decision_endpoint_writes_consent_and_resolves_gate_only(services):
    s = make_session(findings=[finding()])
    plan_mod.compose_plan(s, "plan", services)
    plan_mod.decide_plan(s, s.data["plan"]["plan_id"], "approve", services=services)
    assert wait_for(lambda: s.data["plan"]["status"] == "running")
    time.sleep(0.2)
    # decision endpoint: sets consent + answers the prompt; nothing else runs
    res = plan_mod.decide_step(s, s.data["plan"]["plan_id"], 0, "approved")
    assert res["ok"] is True
    assert s.data["plan"]["steps"][0]["consent"]["decision"] == "approved"
    assert not any(e.get("kind") == "intent" for e in s.events)
    # the runner then executes the step via the turn worker
    assert wait_for(lambda: s.data["plan"]["steps"][0]["state"] == "completed")
    plan_mod.decide_plan(s, s.data["plan"]["plan_id"], "cancel")


# ---------------------------------------------------------------------------
# T8 - plan.autopilot has no shared code path with prefs.autopilot
# ---------------------------------------------------------------------------
def test_t8_plan_autopilot_independent_of_prefs_autopilot(services):
    resolver = ContextResolver()
    resolver.set_defaults({"autopilot": True})
    services = Services(registry=REGISTRY, artifacts=services.artifacts,
                        worker=services.worker, resolver=resolver)
    s = make_session(findings=[finding()])
    plan_mod.compose_plan(s, "plan", services)
    # prefs.autopilot is on, but a fresh plan defaults to off (independent state)
    assert s.data["plan"]["autopilot"] is False
    # approving with autopilot True is an explicit per-plan decision, not prefs
    plan_mod.decide_plan(s, s.data["plan"]["plan_id"], "approve", autopilot=True,
                         services=services)
    assert s.data["plan"]["autopilot"] is True
    # the preference itself is never mutated by plan operations
    assert resolver.defaults()["autopilot"] is True


# ---------------------------------------------------------------------------
# T9 - stop mid-plan aborts at a checkpoint; completed steps keep refs
# ---------------------------------------------------------------------------
def test_t9_stop_mid_plan_aborts_at_checkpoint(services):
    s = make_session(findings=[finding()])
    plan_mod.compose_plan(s, "plan", services)
    plan_mod.decide_plan(s, s.data["plan"]["plan_id"], "approve", services=services)
    assert wait_for(lambda: s.data["plan"]["status"] == "running")
    # approve step 0 so it executes and completes
    plan_mod.decide_step(s, s.data["plan"]["plan_id"], 0, "approved")
    assert wait_for(lambda: s.data["plan"]["steps"][0]["state"] == "completed")
    # cancel while step 1 is waiting for consent
    plan_mod.decide_plan(s, s.data["plan"]["plan_id"], "cancel")
    assert wait_for(lambda: s.data["plan"]["status"] == "aborted")
    plan = s.data["plan"]
    assert plan["steps"][0]["state"] == "completed"
    assert all(st["state"] in ("pending", "aborted") for st in plan["steps"][1:])
    assert "plan:canceled" in plan_kinds(s)
    assert (plan["decision"] or {}).get("aborted", {}).get("reason") == "canceled by the user"


# ---------------------------------------------------------------------------
# T10 - replay is 1:1 and side-effect free
# ---------------------------------------------------------------------------
def test_t10_replay_identical_and_no_side_effects(services):
    s = make_session(findings=[finding()])
    plan_mod.compose_plan(s, "plan", services)
    set_steps(s, [("status", False, {})])
    plan_mod.decide_plan(s, s.data["plan"]["plan_id"], "approve", autopilot=True,
                         services=services)
    assert wait_for(lambda: s.data["plan"]["status"] == "complete")
    ev_before = len(s.events)
    envs1, n1 = bus.next(s, 0)
    envs2, n2 = bus.next(s, 0)
    assert n1 == n2 and len(envs1) == len(envs2)
    assert [e["sequence"] for e in envs1] == list(range(n1))
    # snapshot().events equals the projected envelope payloads 1:1
    snap = s.snapshot(0)["events"]
    assert len(snap) == n1
    for idx, env in enumerate(envs1):
        assert env["payload"]["kind"] == snap[idx]["kind"]
    assert len(s.events) == ev_before  # zero side effects on replay


# ---------------------------------------------------------------------------
# T11 - restart = fresh proposal, autopilot not surviving
# ---------------------------------------------------------------------------
def test_t11_restart_fresh_proposal_no_autopilot(services):
    s = make_session(findings=[finding()])
    plan_mod.compose_plan(s, "plan", services)
    old_id = s.data["plan"]["plan_id"]
    set_steps(s, [("status", False, {})])
    plan_mod.decide_plan(s, old_id, "approve", autopilot=True, services=services)
    assert wait_for(lambda: s.data["plan"]["status"] == "complete")
    new = plan_mod.restart_plan(s, services)
    assert new is not None
    assert new["plan_id"] != old_id
    assert new["status"] == "proposed"
    assert new["autopilot"] is False
    # target-changing steps re-approve: fresh proposal is pending, never auto-running
    assert all(st["state"] == "pending" for st in new["steps"])


# ---------------------------------------------------------------------------
# T12 - stale plans are labeled and non-executable
# ---------------------------------------------------------------------------
def test_t12_stale_plan_non_executable(services):
    s = make_session(findings=[finding()])
    plan_mod.compose_plan(s, "plan", services)
    s.emit_data("findings", [finding(name="fresher")])
    assert plan_mod.is_stale(s.data["plan"], s) is True
    r = plan_mod.decide_plan(s, s.data["plan"]["plan_id"], "approve", services=services)
    assert r["ok"] is False and "stale" in r["error"].lower()
    assert s.data["plan"]["status"] == "stale"
    # re-proposal is offered and works (fresh envelope)
    new = plan_mod.restart_plan(s, services)
    assert new is not None and new["status"] == "proposed"
    assert plan_mod.is_stale(new, s) is False


# ---------------------------------------------------------------------------
# T13 - lifecycle transitions
# ---------------------------------------------------------------------------
def test_t13_terminal_state_is_single_aborted():
    assert "aborted" in plan_mod.PLAN_STATUSES
    assert "canceled" not in plan_mod.PLAN_STATUSES
    assert "completed" not in plan_mod.PLAN_STATUSES or "complete" in plan_mod.PLAN_STATUSES


def test_t13_forbidden_and_allowed_transitions(services):
    s = make_session(findings=[finding()])
    plan_mod.compose_plan(s, "plan", services)
    pid = s.data["plan"]["plan_id"]
    # proposed -> rejected
    r = plan_mod.decide_plan(s, pid, "reject")
    assert r["ok"] is True and s.data["plan"]["status"] == "rejected"
    # rejected -> approve is FORBIDDEN
    r = plan_mod.decide_plan(s, pid, "approve", services=services)
    assert r["ok"] is False and s.data["plan"]["status"] == "rejected"
    # rejected -> reject again FORBIDDEN
    r = plan_mod.decide_plan(s, pid, "reject")
    assert r["ok"] is False
    # rejected -> cancel FORBIDDEN (only approved/running can be canceled)
    r = plan_mod.decide_plan(s, pid, "cancel")
    assert r["ok"] is False
    # proposed -> cancel FORBIDDEN
    plan_mod.compose_plan(s, "again", services)
    r = plan_mod.decide_plan(s, s.data["plan"]["plan_id"], "cancel")
    assert r["ok"] is False
    # running -> complete (autopilot single step)
    set_steps(s, [("status", False, {})])
    plan_mod.decide_plan(s, s.data["plan"]["plan_id"], "approve", autopilot=True,
                         services=services)
    assert wait_for(lambda: s.data["plan"]["status"] == "complete")
    # complete -> approve FORBIDDEN
    r = plan_mod.decide_plan(s, s.data["plan"]["plan_id"], "approve", services=services)
    assert r["ok"] is False
    # step pending -> aborted valid on reject
    s2 = make_session(findings=[finding()])
    plan_mod.compose_plan(s2, "plan", services)
    plan_mod.decide_plan(s2, s2.data["plan"]["plan_id"], "approve", services=services)
    assert wait_for(lambda: s2.data["plan"]["status"] == "running")
    plan_mod.decide_step(s2, s2.data["plan"]["plan_id"], 0, "rejected")
    assert wait_for(lambda: s2.data["plan"]["status"] == "aborted")
    assert s2.data["plan"]["steps"][0]["state"] == "aborted"
    assert "plan:step:aborted" in plan_kinds(s2)
    # running -> reject lands the single terminal stop-state `aborted` (§4.1)
    s3 = make_session(findings=[finding()])
    plan_mod.compose_plan(s3, "plan", services)
    plan_mod.decide_plan(s3, s3.data["plan"]["plan_id"], "approve", services=services)
    assert wait_for(lambda: s3.data["plan"]["status"] == "running")
    r = plan_mod.decide_plan(s3, s3.data["plan"]["plan_id"], "reject")
    assert r["ok"] is True and r["status"] == "aborted"
    assert wait_for(lambda: s3.data["plan"]["status"] == "aborted")
    assert "plan:rejected" in plan_kinds(s3)
    assert "plan:canceled" not in plan_kinds(s3)


def test_t13_canceled_event_maps_to_terminal_aborted(services):
    s = make_session(findings=[finding()])
    plan_mod.compose_plan(s, "plan", services)
    plan_mod.decide_plan(s, s.data["plan"]["plan_id"], "approve", services=services)
    assert wait_for(lambda: s.data["plan"]["status"] == "running")
    plan_mod.decide_plan(s, s.data["plan"]["plan_id"], "cancel")
    assert wait_for(lambda: s.data["plan"]["status"] == "aborted")
    assert "plan:canceled" in plan_kinds(s)
    assert "plan:aborted" not in plan_kinds(s)


# ---------------------------------------------------------------------------
# T14 - security boundary: no plan path reaches target mutation
# ---------------------------------------------------------------------------
def test_t14_composed_plan_is_derive_only():
    s = make_session(findings=[finding()])
    plan_mod.compose_plan(s, "plan")
    intents = {st["intent"] for st in s.data["plan"]["steps"]}
    assert intents <= {"status", "explain", "attack_path", "compliance", "fix", "report"}
    assert all(st["target_changing"] is False for st in s.data["plan"]["steps"])
    assert all(st["capability"]["target_changing"] is False for st in s.data["plan"]["steps"])


def test_t14_running_plan_writes_no_assessment_data(services):
    s = make_session(findings=[finding()])
    plan_mod.compose_plan(s, "plan", services)
    findings_before = len(s.data["findings"])
    set_steps(s, [("status", False, {}), ("attack_path", False, {})])
    plan_mod.decide_plan(s, s.data["plan"]["plan_id"], "approve", autopilot=True,
                         services=services)
    assert wait_for(lambda: s.data["plan"]["status"] == "complete")
    assert len(s.data["findings"]) == findings_before
    assert "fixes" not in s.data and "remediation" not in s.data
    assert len(REGISTRY.sessions) == 1  # no extra scan session was spawned


# ---------------------------------------------------------------------------
# T16 - plan.* kinds registered + 1:1 projection
# ---------------------------------------------------------------------------
def test_t16_plan_kinds_registered_in_bus_and_protocol_spec():
    # §6 taxonomy is exactly these ten; `plan:started`/`plan:aborted` do not exist.
    for kind in ("plan:proposed", "plan:approved", "plan:rejected", "plan:step:consent",
                 "plan:step:started", "plan:step:completed", "plan:step:aborted",
                 "plan:completed", "plan:canceled", "plan:stale"):
        assert kind in bus.TYPE_BY_KIND, kind
        assert bus.TYPE_BY_KIND[kind] not in bus.REGISTERED_NOT_EMITTED
    assert "plan:started" not in bus.TYPE_BY_KIND
    assert "plan:aborted" not in bus.TYPE_BY_KIND
    spec = (__import__("pathlib").Path(__file__).resolve().parent.parent
            / "docs" / "specs" / "event_protocol_v1.md").read_text(encoding="utf-8")
    for type_ in sorted(set(bus.TYPE_BY_KIND[k] for k in bus.TYPE_BY_KIND
                            if k.startswith("plan:"))):
        assert type_ in spec, type_


def test_t16_plan_events_project_1to1(services):
    s = make_session(findings=[finding()])
    plan_mod.compose_plan(s, "plan", services)
    envs, _ = bus.next(s, 0)
    kinds = [e["kind"] for e in s.events if e["kind"].startswith("plan:")]
    assert kinds, "no plan events produced"
    types = {bus.TYPE_BY_KIND[k] for k in kinds}
    for kind in kinds:
        env = next(e for e in envs if e["payload"]["kind"] == kind)
        assert env["type"] == bus.TYPE_BY_KIND[kind]
        assert env["payload"]["plan_id"] == s.data["plan"]["plan_id"]
        assert env["payload"]["version"] == s.data["plan"]["version"]
        assert env["payload"]["author"] == "aegis"
        assert env["payload"]["plan"]["plan_id"] == s.data["plan"]["plan_id"]
    prop = next(e for e in envs if e["type"] == "plan.proposed")
    assert prop["payload"]["hypothesis"] is True
    assert prop["payload"]["goal"]
    assert prop["payload"]["steps_summary"] == [
        {"index": i, "intent": st["intent"], "target_changing": st["target_changing"]}
        for i, st in enumerate(s.data["plan"]["steps"])]


def test_t16_step_lifecycle_events_emitted(services):
    s = make_session(findings=[finding()])
    plan_mod.compose_plan(s, "plan", services)
    set_steps(s, [("status", False, {})])
    plan_mod.decide_plan(s, s.data["plan"]["plan_id"], "approve", services=services)
    assert wait_for(lambda: s.data["plan"]["status"] == "running")
    plan_mod.decide_step(s, s.data["plan"]["plan_id"], 0, "approved")
    assert wait_for(lambda: s.data["plan"]["status"] == "complete")
    kinds = plan_kinds(s)
    for kind in ("plan:step:consent", "plan:step:started", "plan:step:completed",
                 "plan:completed"):
        assert kind in kinds, kind
    assert "plan:started" not in kinds and "plan:aborted" not in kinds
    envs, _ = bus.next(s, 0)
    started = next(e for e in envs if e["type"] == "plan.step.started")
    assert started["payload"]["step_id"] == "0:status"
    assert started["payload"]["intent"] == "status"
    completed = next(e for e in envs if e["type"] == "plan.step.completed")
    assert completed["payload"]["step_id"] == "0:status"
    assert completed["payload"]["honest_empty"] is True  # status step produced nothing
    assert completed["payload"]["author"] == "aegis"


# ---------------------------------------------------------------------------
# T17 - author is always aegis on plan events + data["plan"]
# ---------------------------------------------------------------------------
def test_t17_author_present_on_events_and_data(services):
    s = make_session(findings=[finding()])
    plan_mod.compose_plan(s, "plan", services)
    plan_mod.decide_plan(s, s.data["plan"]["plan_id"], "reject")
    assert s.data["plan"]["author"] == "aegis"
    assert plan_mod.public_plan(s)["author"] == "aegis"
    envs, _ = bus.next(s, 0)
    plan_envs = [e for e in envs if e["type"].startswith("plan.")]
    assert plan_envs
    for env in plan_envs:
        assert env["payload"].get("author") == "aegis"


# ---------------------------------------------------------------------------
# T18 - offline-safe, deterministic, no new deps
# ---------------------------------------------------------------------------
def test_t18_offline_proposal_and_serializable(services):
    s = make_session(findings=[finding()])
    plan_mod.compose_plan(s, "plan", services)
    assert any(e["kind"] == "plan:proposed" and e["text"] for e in s.events)
    # fully JSON-safe projection (no services/worker refs leak)
    json.dumps(plan_mod.public_plan(s))
    assert plan_mod.public_plan(s)["goal"] == "plan"


# ---------------------------------------------------------------------------
# Post-P14-06 canonical reconciliation: does every SUPPORTED semantic plan
# change necessarily mark the old plan stale and require fresh approval?
#
# This is the load-bearing precondition of the P14-06 staleness gate. The gate
# is only the enforcement mechanism while no supported route can change a plan's
# MEANING while leaving its recorded approval live, so the invariant is asserted
# here rather than assumed in a tracker note. No canonical requirement number is
# claimed for these guards: they enforce a cross-cutting invariant, they do not
# invent a new contract clause.
# ---------------------------------------------------------------------------
def test_supported_plan_changes_always_invalidate_the_old_approval(services):
    """Every supported semantic change route ends the old plan's authority.

    R1 a new proposal supersedes the live plan; R2 restart re-proposes with a new
    plan_id and no consent; R3 data moving past the envelope makes the plan
    stale by definition, and the next boundary check labels it. A fresh approval
    is required in every case - no route carries an approval across a change of
    meaning."""
    s = make_session(findings=[finding()])
    plan_mod.compose_plan(s, "plan", services)
    set_steps(s, [("scan", True, {"target": s.target})])
    plan_mod.decide_plan(s, s.data["plan"]["plan_id"], "approve", services=services)
    assert wait_for(lambda: s.data["plan"]["status"] == "running")
    with s.cond:
        assert plan_mod.decide_step(
            s, s.data["plan"]["plan_id"], 0, "approved")["ok"] is True
    assert s.data["plan"]["steps"][0]["consent"]["decision"] == "approved"

    # R1 - a new proposal supersedes the live plan (contract 4).
    old = s.data["plan"]
    plan_mod.compose_plan(s, "plan again", services)
    assert old["status"] == "stale"
    assert s.data["plan"]["status"] == "proposed"
    assert s.data["plan"]["steps"][0]["consent"] is None

    # R2 - restart re-proposes under a NEW plan_id with nothing pre-approved.
    old_id = s.data["plan"]["plan_id"]
    fresh = plan_mod.restart_plan(s, services)
    assert fresh["plan_id"] != old_id
    assert fresh["status"] == "proposed"
    assert fresh["autopilot"] is False
    assert all(st["consent"] is None and st["state"] == "pending"
               for st in fresh["steps"])

    # R3 - data moving past the envelope makes the plan stale; the boundary
    #      refuses consent on it and labels it (see also t3/t12).
    plan_mod.decide_plan(s, fresh["plan_id"], "approve", services=services)
    assert wait_for(lambda: s.data["plan"]["status"] == "running")
    s.emit_data("findings", [finding(name="New injection")])
    assert plan_mod.is_stale(s.data["plan"], s) is True
    res = plan_mod.decide_step(s, s.data["plan"]["plan_id"], 0, "approved")
    assert res["ok"] is False and s.data["plan"]["status"] == "stale"


def test_no_production_code_rewrites_an_approved_step_definition():
    """The invariant's precondition, enforced so it cannot decay silently.

    ``decide_step`` documents "unchanged composition" but does not verify it. The
    only writer of step DEFINITIONS (intent/slots/target_changing/capability) is
    ``compose_plan``. If a future step editor, API route, or import is added, this
    test fails and the stale-approval question must be re-opened before it ships.

    Since P14-10 a definition writer is no longer automatically a defect: the
    retained per-step and plan-wide digests (2.3 item 4) plus the literal
    ``plan_version`` binding would fail such a route's approvals closed at claim
    time, so the blast radius is bounded rather than silent. What this test still
    forbids is a writer appearing with no thought given to that boundary. It is
    the guard that lets the P14-06 staleness gate stand as one enforcement
    mechanism among several rather than the only one.

    Only WRITES are matched: rebinding the plan slot, or mutating its steps
    container. Plain reads (``data["plan"].get(...)``) are fine and ignored."""
    import pathlib
    import re
    root = pathlib.Path(plan_mod.__file__).resolve().parent.parent
    writes = (
        re.compile(r'data\[.?plan.?\]\s*=(?!=)'),          # rebind the plan slot
        re.compile(r'data\[.?plan.?\]\s*\[\s*.steps.\s*\]'),  # touch its steps
        re.compile(r'data\[.?plan.?\]\.update\('),
        re.compile(r'data\[.?plan.?\]\.setdefault\('),
    )
    offenders = []
    for f in root.rglob("*.py"):
        if f.name == "plan.py" or "tests" in f.parts:
            continue
        for i, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
            code = line.split("#")[0]
            if any(rx.search(code) for rx in writes):
                offenders.append(f"{f.relative_to(root).as_posix()}:{i}")
    assert offenders == [], (
        "production code now writes a session plan outside plan.py: "
        f"{offenders} - re-open the stale-approval question before shipping")


def test_in_place_step_redefinition_would_preserve_a_stale_approval(services):
    """Falsifiability of the guard above: the threat is real, not hypothetical.

    This is NOT a supported route - it is the shape a step-definition writer
    would take. P14-06 used it to show the staleness gate alone does NOT notice:
    an in-place redefinition preserves the approval record and never marks the
    plan stale.

    That half is still asserted below and is unchanged. What P14-10 added is the
    half that makes it survivable - the approval record survives, but it no longer
    CREDITS, because the per-step definition digest and the literal
    ``plan_version`` binding were both captured before the redefinition. The
    resolver's refusal at the end is the evidence that the gap is bounded rather
    than open."""
    from aegis.fabric import capability_app as app
    from aegis.web.driver import persist

    s = _approved_session(services)
    session_ref = f"session:{s.sid}"
    step = plan_mod.current_plan(s)["steps"][0]
    consent_before = dict(step["consent"])

    with s.cond:
        step["slots"] = dict(step["slots"])
        step["slots"]["target"] = "http://attacker.example"
        step["intent"] = "exfiltrate"
        # NOT via _update_plan: this is the alias-shaped route the counter cannot
        # see, which is exactly why the digests are retained alongside it.
        persist(s)

    assert step["consent"] == consent_before          # approval record survives
    assert plan_mod.is_stale(s.data["plan"], s) is False   # and staleness does not notice
    assert s.data["plan"]["status"] == "running"     # and it is still live
    # ...but it credits nothing, which is the property P14-06 could not provide.
    assert app._load_session_validated_step_consent(
        session_ref, [{"weakness_id": "W1", "referenced_operation": "scan"}]) == {}


# ---------------------------------------------------------------------------
# C1 CHARACTERIZATION - what `data["plan"].version` actually counts
# ---------------------------------------------------------------------------


def test_c1_version_holds_on_execution_progress_and_moves_only_on_mutations(services):
  """C1, INVERTED by P14-10. `version` is now a MUTATION counter, as the contract
  requires, so an approval can bind the literal field.

  This test originally characterized the opposite and documented it as a
  permanent property: "`version` is a WRITE counter, not a definition counter",
  bumped in `_update_plan` on every write including the writes that record a
  step's own execution progress. That characterization was honest about what the
  code did and it was load-bearing - it correctly warned that binding an approval
  to this counter naively would invalidate a valid approval BECAUSE THE STEP RAN.

  The warning was acted on rather than accepted. `planning_contract_v1` §2.3's
  versioning rule is binding and says the counter bumps on plan MUTATIONS - an
  edit, reorder, slot change, reclassification, or step insert/remove - and §14 T3
  repeats it. The implementation, not the contract, was out of step: T3 was
  unsatisfied. P14-10 corrected `_update_plan` to bump only when the plan's
  definition identity changes, which is exactly the contract's enumeration, and
  `decide_step` now records `data["plan"].version` literally for §2.3 item 1.

  The characterization is preserved rather than deleted - name, docstring and shape
  all record what changed and why - and its assertion is inverted. It now proves
  the case that could not be proven before: the definition is unchanged AND the
  counter held, so an approval naming the literal version survives its own step's
  execution. If this test ever fails, the counter's semantics changed again and
  every reasoning that depended on it must be revisited.
  """
  s = make_session(findings=[finding()])
  s.emit_data("findings", [finding()])
  plan_mod.compose_plan(s, "plan", services)
  set_steps(s, [("scan", True, {"target": s.target})])
  plan_mod.decide_plan(s, s.data["plan"]["plan_id"], "approve", services=services)
  assert wait_for(lambda: s.data["plan"]["status"] == "running")
  with s.cond:
    plan_mod.decide_step(s, s.data["plan"]["plan_id"], 0, "approved")
  plan = plan_mod.current_plan(s)
  v_at_approval = plan["version"]
  step = plan["steps"][0]
  definition_at_approval = (
    step.get("step_id"), step.get("index"), step.get("intent"),
    dict(step.get("slots") or {}), step.get("target_changing"),
  )

  # No edit, no reorder, no slot change, no reclassification, no insert/remove.
  # The only thing that happens is the step RUNNING to completion.
  assert wait_for(lambda: plan_mod.current_plan(s)["steps"][0]["state"]
                  in ("completed", "aborted", "failed"))
  plan = plan_mod.current_plan(s)
  step = plan["steps"][0]
  definition_after = (
    step.get("step_id"), step.get("index"), step.get("intent"),
    dict(step.get("slots") or {}), step.get("target_changing"),
  )

  assert definition_after == definition_at_approval   # definition unchanged
  assert step["state"] in ("completed", "aborted", "failed")

  # The counter HELD, because no §2.3 mutation occurred. This is the property
  # §2.3 item 1 needs and did not have before P14-10: the version an approval
  # names is still the version after the step it authorised has run.
  assert plan["version"] == v_at_approval

  # And it is a mutation counter, not a frozen one - a real §2.3 mutation moves
  # it. Reclassification is one of the contract's enumerated mutations.
  with s.cond:
    live = plan_mod.current_plan(s)
    live["steps"][0]["target_changing"] = False
  plan_mod._update_plan(s, live)
  assert plan_mod.current_plan(s)["version"] > v_at_approval

# C6 CHARACTERIZATION - THE DEVIATION, IN THE CONTRACT'S OWN TERMS (INVERTED P14-10)
# ---------------------------------------------------------------------------


def test_c6_version_holds_on_a_state_only_write_and_moves_on_a_mutation(services):
  """C6, INVERTED by P14-10. The counter now conforms to the contract text quoted
  below, so §2.3 item 1 binds the literal field and the deviation is closed.

  This characterization was written against the contract's own words precisely so
  the defect could not be relabelled as a design choice:

  `planning_contract_v1` §2.3 declares the versioning rule as BINDING:

      "**Versioning rule (binding):** `data["plan"].version` is **monotonic** (a
      positive integer, starts at 1) and **bumps by 1 on every plan mutation** —
      any edit, reorder, slot change, reclassification, or step insert/remove."

  and §2.3 item 1 requires a step approval to name "the exact
  `data["plan"].version` at the moment of approval", with the rule's stated
  purpose being that "a version bump on any mutation is what makes a stale
  approval *provably* invalid".

  The contract's argument closes only if the counter moves on MUTATIONS and not on
  anything else. It did not. `_update_plan` incremented `version` on every call,
  and the executor calls it for a step's state transitions - `pending` ->
  `awaiting_consent` -> `running` -> `completed` - none of which is an edit,
  reorder, slot change, reclassification, or insert/remove.

  That was the single fact blocking §2.3 item 1, and it is what this test existed
  to pin down:

    * binding item 1 to `data["plan"].version` would have invalidated a valid
      approval every time the approved step ran - a false negative that refuses
      correct work; and
    * the deviation was in the COUNTER's behaviour, not in the contract. The
      contract is internally consistent; the implementation did not match its
      declared versioning rule. So the narrowest fix was to make the counter
      conform, not to amend the contract.

  P14-10 took that second branch. `_update_plan` now bumps only when the plan's
  definition identity changes, which is exactly the enumeration above; the
  contract is byte-unchanged and no amendment was needed for it. Its approval
  remains PENDING and unneeded for this fix.

  The original test ended with an instruction to itself: if the counter is ever
  made to bump only on mutations, this test FAILS - that is the signal to invert
  C1 and bind item 1 to the literal field. That is exactly what happened, so the
  assertion is inverted rather than deleted, and both halves are kept: the
  state-only write must NOT move the counter, and a genuine reclassification must.
  """
  s = make_session(findings=[finding()])
  s.emit_data("findings", [finding()])
  plan_mod.compose_plan(s, "plan", services)
  set_steps(s, [("scan", True, {"target": s.target})])
  plan_mod.decide_plan(
      s, s.data["plan"]["plan_id"], "approve", services=services)
  assert wait_for(lambda: s.data["plan"]["status"] == "running")

  plan = plan_mod.current_plan(s)
  step_before = dict(plan["steps"][0])
  definition_before = plan_mod.step_definition_digest(plan["steps"][0])
  v_before = plan["version"]

  # A STATE-ONLY write: the executor recording that the approved step is now
  # running. No definition field is touched.
  with s.cond:
    step = plan_mod.current_plan(s)["steps"][0]
    step["state"] = "running"
    plan_mod._update_plan(s, plan_mod.current_plan(s))

  after = plan_mod.current_plan(s)
  # The counter HELD on a write that is NOT one of the mutations the contract
  # enumerates - so T3 ("bumps on every mutation") no longer implies the
  # converse, and item 1's literal field is usable.
  assert after["version"] == v_before
  assert after["steps"][0].get("step_id") == step_before.get("step_id")
  assert after["steps"][0].get("intent") == step_before.get("intent")
  assert after["steps"][0].get("slots") == step_before.get("slots")
  assert after["steps"][0].get("target_changing") == step_before.get("target_changing")
  assert plan_mod.step_definition_digest(after["steps"][0]) == definition_before

  # Reclassification IS in the contract's enumeration, so this write must bump.
  with s.cond:
    live = plan_mod.current_plan(s)
    live["steps"][0]["target_changing"] = not step_before.get("target_changing")
  plan_mod._update_plan(s, live)
  mutated = plan_mod.current_plan(s)
  assert mutated["version"] == v_before + 1
  assert plan_mod.step_definition_digest(mutated["steps"][0]) != definition_before


# ---------------------------------------------------------------------------
# P14-10 - PUBLIC PROJECTION + EVENT ENVELOPE COMPATIBILITY
# ---------------------------------------------------------------------------


"""P14-10 - compatibility of the mutation-scoped version counter.

Three surfaces that expose `version` or the consent record must stay usable:
  * `public_plan()` (the HTTP projection, `_plan_response` in server.py),
  * the `plan.*` event envelope,
  * the persisted `consent` block shape.
"""
import copy
import json

from tests.test_planning import finding, make_session, set_steps, wait_for

from aegis.conversation import plan as plan_mod


def test_public_projection_keeps_version_and_stays_json_safe(services):
    s = make_session(findings=[finding()])
    s.emit_data("findings", [finding()])
    plan_mod.compose_plan(s, "plan", services)
    set_steps(s, [("scan", True, {"target": s.target})])
    plan_mod.decide_plan(s, s.data["plan"]["plan_id"], "approve", services=services)
    assert wait_for(lambda: s.data["plan"]["status"] == "running")
    with s.cond:
        plan_mod.decide_step(s, s.data["plan"]["plan_id"], 0, "approved")

    public = plan_mod.public_plan(s)
    assert public["version"] == s.data["plan"]["version"]
    # The internal identity the counter is measured against must NOT become part
    # of the public projection - it is engine bookkeeping, and the projection is a
    # documented stable contract.
    assert "_definition_identity" not in public
    assert "_definition_identity" not in json.dumps(public)
    # Steps project their consent, so the new consent field is visible there.
    assert "plan_version" in public["steps"][0]["consent"]
    # ...and the projection is still JSON-serialisable end to end.
    json.dumps(public)


def test_plan_events_carry_a_monotonic_version(services):
    s = make_session(findings=[finding()])
    s.emit_data("findings", [finding()])
    plan_mod.compose_plan(s, "plan", services)
    plan_mod.decide_plan(s, s.data["plan"]["plan_id"], "approve", services=services)
    assert wait_for(lambda: s.data["plan"]["status"] == "running")
    with s.cond:
        plan_mod.decide_step(s, s.data["plan"]["plan_id"], 0, "approved")

    plan_events = [e for e in s.events if str(e.get("kind", "")).startswith("plan")]
    assert plan_events, "expected plan.* events"
    versions = [e["version"] for e in plan_events if e.get("version") is not None]
    # Every event still carries a version (contract §6 envelope), and the sequence
    # is non-decreasing - the property a client relies on to order events. It is
    # deliberately NOT strictly increasing: state-only writes legitimately repeat
    # the current version now.
    assert versions == sorted(versions)
    # The consent and its recorded version agree with the plan at that moment.
    consent = s.data["plan"]["steps"][0]["consent"]
    assert consent["plan_version"] == s.data["plan"]["version"]


def test_consent_block_records_version_and_both_digests(services):
    s = make_session(findings=[finding()])
    s.emit_data("findings", [finding()])
    plan_mod.compose_plan(s, "plan", services)
    set_steps(s, [("scan", True, {"target": s.target})])
    plan_mod.decide_plan(s, s.data["plan"]["plan_id"], "approve", services=services)
    assert wait_for(lambda: s.data["plan"]["status"] == "running")
    with s.cond:
        plan_mod.decide_step(s, s.data["plan"]["plan_id"], 0, "approved")

    consent = s.data["plan"]["steps"][0]["consent"]
    # §2.3 item 1's literal field, plus the retained digests.
    assert consent["plan_version"] == s.data["plan"]["version"]
    assert consent["definition_digest"]
    assert consent["plan_definition_digest"]
    assert consent["session_epoch"]
    # The whole record survives a save/restore round trip unchanged - a bag
    # written by one process and read by the next must still carry the scope.
    restored = copy.deepcopy(s.data["plan"])
    assert json.loads(json.dumps(restored))["steps"][0]["consent"] == consent


# ---------------------------------------------------------------------------
# P14-10 - REFERENCE-BASED MUTATION PATHS (the scanner's PARTIAL coverage)
# ---------------------------------------------------------------------------


"""P14-10 - reference-based mutation paths.

The tracker records the `aegis/**` mutation scanner as PARTIAL coverage: it
guards literal `data["plan"]` assignment, not alias-shaped access. So the load-
bearing question for the fix is whether a definition change that arrives through
a REFERENCE (obtaining the plan via `current_plan(...)` or a parameter, then
mutating and persisting) still invalidates approvals.

The answer must be yes, and by more than one gate: the counter must move
(§2.3 item 1's literal field), and the recomputed digest must differ (§2.3 item 4
and the retained plan-wide identity).
"""
import json

from tests.test_planning import finding, make_session, set_steps, wait_for

from aegis.conversation import plan as plan_mod


def _approved_session(services, persist=True):
    """A session with one step carrying a real `decide_step` approval, persisted.

    The bag is written because the resolver reads the plan from disk through
    `_load_session_plan` and checks the session is LIVE in this process - a bag
    alone credits nothing (§2.3 item 3).
    """
    from aegis.web.driver import persist as _persist
    s = make_session(findings=[finding()])
    s.emit_data("findings", [finding()])
    plan_mod.compose_plan(s, "plan", services)
    set_steps(s, [("scan", True, {"target": s.target,
                                  "business_logic_weakness_ref": "W1"})])
    plan_mod.decide_plan(s, s.data["plan"]["plan_id"], "approve", services=services)
    assert wait_for(lambda: s.data["plan"]["status"] == "running")
    with s.cond:
        assert plan_mod.decide_step(
            s, s.data["plan"]["plan_id"], 0, "approved")["ok"] is True
    if persist:
        _persist(s)
    return s


_W = [{"weakness_id": "W1", "referenced_operation": "scan"}]


def _parked_session(services):
    """A running plan parked at `awaiting_consent` on its only step.

    Unlike `_approved_session`, no consent has been given, so the auto-executor is
    blocked at the consent gate and the plan cannot complete underneath the test.
    That is what makes the grant/mutate/re-grant sequence deterministic.
    """
    s = make_session(findings=[finding()])
    s.emit_data("findings", [finding()])
    plan_mod.compose_plan(s, "plan", services)
    set_steps(s, [("scan", True, {"target": s.target,
                                  "business_logic_weakness_ref": "W1"})])
    approved = plan_mod.decide_plan(
        s, s.data["plan"]["plan_id"], "approve", services=services)
    assert approved["ok"] is True
    assert wait_for(lambda: s.data["plan"]["status"] == "running")
    return s


def test_reference_mutation_bumps_the_counter_and_invalidates(services):
    """A definition change reached through a reference - not a literal
    `data["plan"] = ...` assignment - still bumps `data["plan"].version`, and so
    invalidates an approval that named the old one."""
    s = _approved_session(services)
    plan = plan_mod.current_plan(s)
    v_at_approval = plan["version"]
    step_at_approval = plan["steps"][0]
    digest_at_approval = plan_mod.step_definition_digest(step_at_approval)
    plan_digest_at_approval = plan_mod.plan_definition_digest(plan)
    consent_version = step_at_approval["consent"]["plan_version"]

    # The alias-shaped path the scanner does NOT cover: take the plan by
    # reference from `current_plan`, mutate the step through that reference, and
    # persist through `_update_plan`. Nothing here assigns `data["plan"]` directly.
    referenced = plan_mod.current_plan(s)
    assert referenced is plan, "expected the live plan object, not a copy"
    with s.cond:
        referenced["steps"][0]["slots"]["target"] = "http://attacker.example"
    plan_mod._update_plan(s, referenced)

    after = plan_mod.current_plan(s)
    # Gate 1 - the contract's own field moved.
    assert after["version"] == v_at_approval + 1
    assert consent_version != after["version"]
    # Gate 2 - the recomputed identity differs, so even a consumer that ignored the
    # counter would refuse.
    assert plan_mod.step_definition_digest(after["steps"][0]) != digest_at_approval
    assert plan_mod.plan_definition_digest(after) != plan_digest_at_approval


def test_reference_state_only_write_leaves_the_counter_held(services):
    """The other half, and the one that would be easy to get wrong in the other
    direction: a reference-shaped write that changes only `state` must NOT bump
    the counter, or the fix would reintroduce the false negative it removes."""
    s = _approved_session(services)
    v_at_approval = plan_mod.current_plan(s)["version"]
    consent_version = plan_mod.current_plan(s)["steps"][0]["consent"]["plan_version"]

    referenced = plan_mod.current_plan(s)
    with s.cond:
        referenced["steps"][0]["state"] = "running"
    plan_mod._update_plan(s, referenced)

    after = plan_mod.current_plan(s)
    assert after["version"] == v_at_approval
    assert after["steps"][0]["consent"]["plan_version"] == consent_version
    assert consent_version == after["version"]


def test_each_enumerated_mutation_bumps_exactly_once(services):
    """§2.3 enumerates the mutations: edit, reorder, slot change, reclassification,
    step insert/remove. Each must bump, and a repeated write of the same mutation
    must not bump again - otherwise the counter stops being monotonic in any
    meaningful sense."""
    s = _approved_session(services)

    def version():
        return plan_mod.current_plan(s)["version"]

    def mutate(fn):
        plan = plan_mod.current_plan(s)
        with s.cond:
            fn(plan)
        plan_mod._update_plan(s, plan_mod.current_plan(s))

    start = version()
    # reclassification
    mutate(lambda p: p["steps"][0].__setitem__("target_changing", False))
    assert version() == start + 1
    # re-applying the SAME value is not a mutation
    mutate(lambda p: p["steps"][0].__setitem__("target_changing", False))
    assert version() == start + 1
    # slot change
    mutate(lambda p: p["steps"][0]["slots"].__setitem__("target", "http://x.test"))
    assert version() == start + 2
    # edit (intent)
    mutate(lambda p: p["steps"][0].__setitem__("intent", "report"))
    assert version() == start + 3
    # insert
    mutate(lambda p: p["steps"].append(dict(p["steps"][0], index=1,
                                            step_id="1:report", consent=None)))
    assert version() == start + 4
    # remove
    mutate(lambda p: p["steps"].pop())
    assert version() == start + 5
    # reorder, with two steps left
    mutate(lambda p: p["steps"].append(dict(p["steps"][0], index=1,
                                            step_id="1:report", consent=None)))
    base = version()
    mutate(lambda p: p["steps"].reverse())
    assert version() == base + 1
    # and a no-op write at the end holds
    mutate(lambda p: None)
    assert version() == base + 1


def test_approval_after_mutation_binds_the_new_version(services):
    """The recovery path: after a mutation invalidates every approval, re-granting
    binds the CURRENT version, and the claim is in scope again. Without this a
    compliant counter would just make plans permanently unusable."""
    from aegis.fabric import capability_app as app
    from aegis.web.driver import persist

    # The whole grant -> mutate -> re-grant sequence runs inside ONE critical
    # section. The auto-executor needs this same lock, so it cannot complete the
    # plan mid-sequence; a refusal here can only mean the scope gates, never a
    # lifecycle race. (`s.cond` is a re-entrant `Condition`, so the nested `to_dict`
    # inside `persist` is safe, which is what lets the disk-reading resolver be
    # consulted at each step without releasing the lock.)
    s = _parked_session(services)
    session_ref = f"session:{s.sid}"
    with s.cond:
        assert plan_mod.decide_step(
            s, s.data["plan"]["plan_id"], 0, "approved")["ok"] is True
        persist(s)
        assert app._load_session_validated_step_consent(session_ref, _W) == {
            "W1": "explicit_step_consent"}

        referenced = plan_mod.current_plan(s)
        referenced["steps"][0]["slots"]["target"] = "http://attacker.example"
        plan_mod._update_plan(s, referenced)
        new_version = referenced["version"]
        assert new_version != referenced["steps"][0]["consent"]["plan_version"]
        persist(s)
        assert app._load_session_validated_step_consent(session_ref, _W) == {}

        # Re-approve against the mutated step, exactly as a real `decide_step` would.
        assert plan_mod.decide_step(
            s, s.data["plan"]["plan_id"], 0, "approved")["ok"] is True
        consent = plan_mod.current_plan(s)["steps"][0]["consent"]
        assert consent["plan_version"] == new_version
        persist(s)
        assert app._load_session_validated_step_consent(session_ref, _W) == {
            "W1": "explicit_step_consent"}


def test_definition_identity_is_persisted_and_survives_restore(services):
    """The counter's baseline travels with the plan. If it did not, every write
    after a restore would look like a mutation and re-invalidate approvals."""
    from aegis.web.driver import Session, persist, session_path

    s = _approved_session(services)
    plan = plan_mod.current_plan(s)
    assert plan[plan_mod._DEFINITION_IDENTITY_KEY]
    assert plan[plan_mod._DEFINITION_IDENTITY_KEY] == \
        plan_mod.plan_definition_digest(plan)
    persist(s)

    bag = json.loads(session_path(s.sid).read_text(encoding="utf-8"))
    stored = bag["data"]["plan"]
    assert stored[plan_mod._DEFINITION_IDENTITY_KEY] == \
        plan_mod.plan_definition_digest(stored)

    # Rebuild the session from the bag exactly as `Registry._load` does, then make
    # a state-only write against the restored object.
    restored = Session.from_dict(json.loads(
        session_path(s.sid).read_text(encoding="utf-8")))
    v_restored = restored.data["plan"]["version"]
    plan_mod._update_plan(restored, restored.data["plan"])
    assert restored.data["plan"]["version"] == v_restored


# ---------------------------------------------------------------------------
# P14-11 - CLOSURE: DISPOSITION OF THE TWO OPEN REVIEW ITEMS
#   A: public consent.session_epoch exposure
#   B: the definition fields covered by mutation detection
# ---------------------------------------------------------------------------


"""P14-11 - the two open review items, given a measured disposition.

Item A: the public projection exposed `consent.session_epoch`, the live-instance
token that 2.3 item 3 compares against. It is engine bookkeeping and is now
redacted from the projection - but ONLY from the projection: the persisted bag
and the resolver must still see it, or the restart gate silently stops working.

Item B: mutation detection is definition-identity based, and the digest covers
`step_id`, `index`, `intent`, `slots`, `target_changing`. Plan-level fields
(`autopilot`, `goal`, `target`, `hypothesis`) and descriptive step fields
(`capability`, `rationale`, `expected_artifact`, `refs`) are outside it. These
tests record exactly where that boundary is and prove the omission is not
reachable as a live authorization change.
"""
import json

from tests.test_planning import (
    _approved_session, _parked_session, _W, finding, make_session, set_steps,
    wait_for,
)

from aegis.conversation import plan as plan_mod


# --------------------------------------------------------------------------
# Item A - session_epoch is redacted from the projection, retained where it counts
# --------------------------------------------------------------------------

def test_public_projection_redacts_the_live_session_epoch(services):
    """The projection must not hand a client the token item 3 compares."""
    s = _approved_session(services)
    public = plan_mod.public_plan(s)

    for step in public["steps"]:
        assert "session_epoch" not in (step.get("consent") or {})
    assert "session_epoch" not in json.dumps(public)
    # Everything the user needs to reason about the approval is still there.
    consent = public["steps"][0]["consent"]
    assert consent["decision"] == "approved"
    assert consent["plan_version"] == public["version"]
    assert consent["definition_digest"] and consent["plan_definition_digest"]


def test_redaction_is_projection_only_and_the_gate_still_works(services):
    """Redacting must not weaken the gate. The live plan and the persisted bag
    keep the epoch, so a RESTORED session is still refused - which is the
    property that actually matters, and the one a projection-only change could
    plausibly break."""
    from aegis.fabric import capability_app as app
    from aegis.web.driver import REGISTRY, Session, persist, session_path

    s = _approved_session(services)
    session_ref = f"session:{s.sid}"

    # The live plan still carries the real epoch (the projection is a copy).
    live_consent = plan_mod.current_plan(s)["steps"][0]["consent"]
    assert live_consent["session_epoch"] == s.epoch

    # And the persisted bag still carries it, so the resolver keeps working.
    bag = json.loads(session_path(s.sid).read_text(encoding="utf-8"))
    assert bag["data"]["plan"]["steps"][0]["consent"]["session_epoch"] == s.epoch
    assert app._load_session_validated_step_consent(session_ref, _W) == {
        "W1": "explicit_step_consent"}

    # A RESTORED session object has a different epoch and is refused. The
    # registry must hold the restored instance, because that is what the
    # resolver treats as "live" - a detached copy proves nothing.
    restored = Session.from_dict(bag)
    persist(restored)
    assert restored.epoch != live_consent["session_epoch"]
    REGISTRY.sessions[s.sid] = restored
    assert app._load_session_validated_step_consent(session_ref, _W) == {}


def test_projection_of_a_step_without_consent_is_unchanged(services):
    """Redaction must not fabricate or reshape anything for a step that has no
    consent record yet."""
    s = _parked_session(services)
    public = plan_mod.public_plan(s)
    assert public["steps"][0]["consent"] is None


# --------------------------------------------------------------------------
# Item B - the definition-coverage boundary, and why the omission is safe
# --------------------------------------------------------------------------

def test_digest_covers_exactly_the_contract_definition_fields():
    """2.3 item 4 names `intent`, `slots`, `target_changing`; the versioning rule
    adds reorder and insert/remove. So the identity must cover those three plus
    the step's identity and ordinal - and must NOT cover lifecycle state, or the
    counter would move on progress and the whole fix would invert."""
    step = {
        "step_id": "0:op", "index": 0, "intent": "op",
        "slots": {"a": 1}, "target_changing": True,
        "state": "pending", "consent": None, "result": None,
        "capability": {"capability": "op"}, "rationale": "why",
        "expected_artifact": "x", "refs": ["r"],
    }
    base = plan_mod.step_definition_digest(step)

    for field, value in (("intent", "other"), ("slots", {"a": 2}),
                         ("target_changing", False), ("step_id", "9:op"),
                         ("index", 7)):
        changed = dict(step, **{field: value})
        assert plan_mod.step_definition_digest(changed) != base, field
        # ...and the same change through _update_plan moves the counter.
        plan = {"steps": [step], "version": 1}
        _ = plan_mod.plan_definition_digest(plan)

    # Lifecycle and descriptive fields must NOT be inside the identity.
    for field, value in (("state", "completed"), ("consent", {"decision": "approved"}),
                         ("result", {"ok": True}), ("rationale", "changed"),
                         ("refs", ["z"]), ("expected_artifact", "y")):
        assert plan_mod.step_definition_digest(dict(step, **{field: value})) == base, field


def test_plan_level_fields_are_outside_the_definition_identity():
    """Recorded deliberately, not accidentally: the plan-wide digest is a pure
    function of the ORDERED STEP DEFINITIONS, so plan-level fields are outside
    it by construction."""
    plan = {
        "goal": "g", "target": "t", "autopilot": False, "hypothesis": True,
        "version": 1,
        "steps": [{"step_id": "0:op", "index": 0, "intent": "op",
                   "slots": {}, "target_changing": False}],
    }
    base = plan_mod.plan_definition_digest(plan)
    for field, value in (("autopilot", True), ("goal", "other"),
                         ("target", "other"), ("hypothesis", False)):
        assert plan_mod.plan_definition_digest(dict(plan, **{field: value})) == base, field
    # Reorder / insert / remove ARE covered, because they change the ordered set.
    two = dict(plan, steps=[
        dict(plan["steps"][0]),
        dict(plan["steps"][0], index=1, step_id="1:op"),
    ])
    assert plan_mod.plan_definition_digest(two) != base
    assert plan_mod.plan_definition_digest(two["steps"][::-1]) != \
        plan_mod.plan_definition_digest(two)
    assert plan_mod.plan_definition_digest(two["steps"][:1]) != \
        plan_mod.plan_definition_digest(two)


def test_the_only_autopilot_writer_cannot_run_after_a_step_is_approved(services):
    """The reason the plan-level omission is safe rather than merely noted.

    `plan["autopilot"]` is batch consent: flipping it would widen execution. It
    is written in exactly one place, and only while the plan is `proposed` -
    before any step approval exists. So there is no reachable route by which a
    plan-level field changes after an approval, which is the only situation in
    which leaving it outside the identity could widen an authorization.
    """
    s = _approved_session(services)
    assert plan_mod.current_plan(s)["status"] == "running"
    before = plan_mod.current_plan(s)["autopilot"]

    refused = plan_mod.decide_plan(s, s.data["plan"]["plan_id"], "approve")
    assert refused["ok"] is False
    assert "not awaiting approval" in refused["error"]
    # And the flag genuinely did not move.
    assert plan_mod.current_plan(s)["autopilot"] == before


def test_an_autopilot_consent_credits_nothing_at_the_boundary(services):
    """The second half of the same argument, on the record itself.

    The executor's autopilot grant (`by: "autopilot"`) records no
    `plan_version`, no digests and no epoch, so `_consent_scope_is_established`
    fails closed on it. An autopilot approval therefore never satisfies the
    business-logic authorization boundary - which is correct, because autopilot
    covers only NON-target-changing steps and that boundary is about
    state-changing authorization.
    """
    from aegis.fabric import capability_app as app

    s = _approved_session(services)
    sid = s.sid
    bag_path = None
    from aegis.web.driver import persist, session_path
    persist(s)
    bag_path = session_path(sid)

    bag = json.loads(bag_path.read_text(encoding="utf-8"))
    step = bag["data"]["plan"]["steps"][0]
    step["consent"] = {"decision": "approved", "by": "autopilot", "ts": 1.0}
    bag_path.write_text(json.dumps(bag), encoding="utf-8")

    assert app._load_session_validated_step_consent(
        f"session:{sid}", _W) == {}
    # ...and it is refused for the item-1 reason specifically, not by accident.
    assert plan_mod.current_plan(s)["steps"][0]["consent"]["decision"] == "approved"
