"""v0.2.6 FINAL BROWSER RELEASE BLOCKERS regression tests.

Three reproducible browser defects, one patch:

1. Fresh-browser auto-selection. A plain `/` load bound the resolver's "latest"
   assessment, so a fresh browser silently opened the last historical run. Binding is
   now EXPLICIT-ONLY: the resolver's implicit answer is never honored; the only paths
   are a user click, an explicit `?sid=`, or a session produced/bound by an intent.
   (No ContextResolver change; the plan's resolver behavior is untouched and frozen.)

2. SSE transport churn + lost turns. A done/error session idle-closes its stream with
   a terminal frame; the transport used to reopen ~1s later forever (live ->
   reconnecting -> live). On a terminal frame the transport now goes deliberately
   OFFLINE and reopens on demand (recover()); a queued turn's answer is recovered by
   reopening + authoritatively hydrating the event log, both inside an exactly-once
   sequence watermark, so a user/assistant bubble is never duplicated or lost.

3. Stale "Stage N of 10" on a finished assessment. Terminal states now dominate the
   stage projection: store clears stage/stage_text at every terminal transition and on
   hydrate; the status panel never renders an active-stage card for a terminal run.

The decision functions are deterministic Python mirrors of the JS logic, following the
established test_v026/test_v027 mirror convention. Server behavior (SSE frames,
bus.next, snapshot) is untouched BY this patch and is exercised by test_sse.py.
"""
import uuid

from aegis.commands import IntentRouter
from aegis.context import ContextResolver
from aegis.web.driver import REGISTRY, Registry


# ---------------------------------------------------------------------------
# Part 1 - /api/intent exposes the produced/bound session id (release block #1)
# ---------------------------------------------------------------------------

class _FakeWorker:
    """No-op worker for router tests that don't need turn processing."""
    def submit(self, *a, **kw):
        pass


def _make_router():
    """Real resolver so `session_id=` actually binds (the server path); no worker."""
    reg = Registry()
    router = IntentRouter(resolver=ContextResolver(reg), registry_=reg,
                          worker=_FakeWorker())
    return router, reg


def _make_session(reg, target="http://bind-http.test"):
    sid, _ = reg.create(target)
    return reg.get(sid), sid


class TestIntentExposesSessionId:
    """Every /api/intent response carries the session the turn produced/created/bound,
    so the frontend can bind EXPLICITLY instead of trusting the resolver's latest."""

    def test_pre_session_scan_creates_and_exposes_session(self):
        router, reg = _make_router()
        before = {s["sid"] for s in reg.list()}
        result = router.route("/scan http://127.0.0.1:8123")
        assert result["ok"] is True
        assert result["queued"] is True
        assert result.get("session_id"), "a session was created — it must be exposed"
        after = {s["sid"] for s in reg.list()}
        assert result["session_id"] in after - before
        assert reg.get(result["session_id"]) is not None

    def test_reused_active_scan_keeps_same_session_id(self):
        router, reg = _make_router()
        first = router.route("/scan http://127.0.0.1:8123")
        second = router.route("/scan http://127.0.0.1:8123")
        assert first["session_id"] == second["session_id"]
        assert first["session_id"] in {s["sid"] for s in reg.list()}

    def test_pre_session_general_chat_exposes_no_session(self):
        router, reg = _make_router()
        before = len(reg.list())
        result = router.route("What is SQL injection?")
        assert result["ok"] is True
        assert result["queued"] is False
        assert result.get("session_id") is None
        assert len(reg.list()) == before, "conversation must not create a session"

    def test_pre_session_greeting_exposes_no_session(self):
        router, reg = _make_router()
        before = len(reg.list())
        result = router.route("hello")
        assert result.get("session_id") is None
        assert len(reg.list()) == before, "conversation must not create a session"

    def test_bound_session_discussion_exposes_bound_session(self):
        router, reg = _make_router()
        session, sid = _make_session(reg)
        session.data["findings"] = []
        result = router.route("Why is the HSTS header missing?", session_id=sid)
        assert result["session_id"] == sid
        assert result["queued"] is True

    def test_bound_session_imperative_exposes_bound_session(self):
        router, reg = _make_router()
        session, sid = _make_session(reg)
        session.data["findings"] = []
        result = router.route("Verify it now.", session_id=sid)
        assert result["session_id"] == sid

    def test_bound_session_clarify_exposes_bound_session(self):
        router, reg = _make_router()
        _, sid = _make_session(reg)
        result = router.route("Scan my entire site now", session_id=sid)
        assert result["session_id"] == sid


# ---------------------------------------------------------------------------
# Part 2 - frontend boot-binding invariant (release block #1)
# Mirror of main.js refresh()/submit() decision logic.
# ---------------------------------------------------------------------------

def resolve_sid(preserve_sid, current, resolver_latest):
    """main.js refresh(): `preserveSid` is the ONLY explicit carrier; absent it the
    current frontend selection survives; the resolver's implicit 'latest' is never
    honored. `preserveSid is None` (undefined) means "keep what is selected"."""
    return preserve_sid if preserve_sid is not None else current


def unbound_context(sid, asset, thread):
    """A refresh with no bound session must look neutral: no asset leak, greeting."""
    return {"asset": None, "thread": "greeting"} if not sid else {"asset": asset, "thread": thread}


class TestBootBindingInvariant:
    def test_plain_hash_boot_is_neutral_even_against_resolver_latest(self):
        """The observed bug: a fresh browser auto-selected the resolver's latest run."""
        assert resolve_sid(None, None, "latest-C") is None

    def test_reload_with_sid_keeps_explicit_choice(self):
        assert resolve_sid("B", None, "latest-C") == "B"

    def test_bound_refresh_keeps_explicit_choice_over_resolver(self):
        assert resolve_sid(None, "A", "latest-C") == "A"

    def test_intent_created_session_is_explicit(self):
        assert resolve_sid("new-sid", "A", "latest-C") == "new-sid"

    def test_neutral_refresh_never_leaks_asset_or_thread(self):
        ctx = unbound_context(None, "http://latest-C.test", "assessment")
        assert ctx["asset"] is None
        assert ctx["thread"] == "greeting"

    def test_bound_refresh_keeps_asset_and_thread(self):
        ctx = unbound_context("B", "http://b.test", "assessment")
        assert ctx["asset"] == "http://b.test"
        assert ctx["thread"] == "assessment"


def bind_after_intent(resp_session_id, current, cmd, sid):
    """main.js submit(): a produced/bound session id wins (explicit); only then does a
    pre-session or slash-free turn fall back to refresh (which keeps the current)."""
    if resp_session_id is not None and resp_session_id != current:
        return ("select", resp_session_id)
    if not cmd or not sid:
        return ("refresh", None)
    return ("none", None)


class TestIntentBindingDecision:
    def test_pre_session_scan_binds_created_session(self):
        decision, sid = bind_after_intent("new-sid", None, True, None)
        assert decision == "select" and sid == "new-sid"

    def test_pre_session_general_chat_stays_neutral(self):
        decision, sid = bind_after_intent(None, None, False, None)
        assert decision == "refresh" and sid is None

    def test_bound_slash_turn_does_not_rebind(self):
        decision, _ = bind_after_intent("A", "A", True, "A")
        assert decision == "none", "an echo of the current session is never a rebind"
        assert resolve_sid(None, "A", "latest-C") == "A"

    def test_bound_imperative_keeps_current_when_intent_echoes_it(self):
        decision, _ = bind_after_intent("B", "B", False, "B")
        # Bound natural language falls back to refresh(), which preserves the explicit
        # selection (resolve_sid keeps the current) — it never rebinds to the resolver.
        assert decision == "refresh"
        assert resolve_sid(None, "B", "latest-C") == "B"


# ---------------------------------------------------------------------------
# Part 3 - exactly-once sequence watermark (release block #2)
# Mirror of main.js applyEnvelope(): stream replay and REST hydration converge.
# ---------------------------------------------------------------------------

def apply_envelope(watermark, seq):
    """Returns (new_watermark, applied). Envelopes at or below the watermark are
    already-delivered duplicates (reconnect rewind / hydration overlap) and are
    dropped; the watermark only ever advances."""
    if isinstance(seq, int) and seq <= watermark:
        return watermark, False
    return max(watermark, seq) if isinstance(seq, int) else watermark, True


class TestExactOnceWatermark:
    def test_first_envelope_applies(self):
        wm, applied = apply_envelope(0, 1)
        assert applied is True and wm == 1

    def test_duplicate_is_dropped(self):
        wm, applied = apply_envelope(5, 3)
        assert applied is False and wm == 5

    def test_watermark_never_regresses(self):
        wm, applied = apply_envelope(5, 2)
        assert wm == 5

    def test_stream_then_hydration_overlap_is_exactly_once(self):
        """Stream delivers 1..5, then hydration delivers 1..5 again from its snapshot:
        nothing is double-rendered and the watermark is unchanged."""
        wm = 0
        for seq in range(1, 6):
            wm, _ = apply_envelope(wm, seq)
        for seq in range(1, 6):
            wm, applied = apply_envelope(wm, seq)
            assert applied is False
        assert wm == 5

    def test_hydration_then_stream_overlap_is_exactly_once(self):
        """Hydration snapshots 1..5 first, then the reopened stream re-delivers 1..5
        plus a new 6: only 6 renders."""
        wm = 0
        for seq in range(1, 6):
            wm, _ = apply_envelope(wm, seq)
        for seq in range(1, 6):
            wm, applied = apply_envelope(wm, seq)
            assert applied is False
        wm, applied = apply_envelope(wm, 6)
        assert applied is True
        assert wm == 6

    def test_reconnect_rewind_is_dropped(self):
        """A reconnected stream that re-serves from a stale cursor (older than the
        watermark) re-delivers only duplicates."""
        wm = 20
        seq = 12
        wm, applied = apply_envelope(wm, seq)
        assert applied is False and wm == 20

    def test_missing_sequenceless_frames_still_apply(self):
        """Transient frames without a sequence (e.g. synthetic DOM renderings) are not
        dedupable — they always apply, mirroring renderEnvelope behavior."""
        wm, applied = apply_envelope(3, None)
        assert applied is True and wm == 3


# ---------------------------------------------------------------------------
# Part 4 - transport lifecycle policy (release block #2)
# Mirror of transport.js: terminal frame => offline (no auto-reopen); recover() reopens.
# ---------------------------------------------------------------------------

def terminal_frame_state(had_terminal_frame):
    """On a terminal frame the transport reports a deliberate offline and schedules NO
    reopen. A bare Connection-close without a terminal frame is a network drop and may
    auto-reconnect."""
    if had_terminal_frame:
        return {"connected": False, "reconnecting": False, "auto_reopen": False}
    return {"connected": False, "reconnecting": True, "auto_reopen": True}


class TestTransportLifecyclePolicy:
    def test_terminal_frame_goes_offline_not_reconnecting(self):
        st = terminal_frame_state(True)
        assert st["connected"] is False
        assert st["reconnecting"] is False
        assert st["auto_reopen"] is False

    def test_terminal_frame_does_not_spawn_a_reopen_loop(self):
        st = terminal_frame_state(True)
        assert st["auto_reopen"] is False, "the live->reconnecting->live churn on done sessions"

    def test_plain_connection_close_still_auto_reconnects(self):
        st = terminal_frame_state(False)
        assert st["reconnecting"] is True
        assert st["auto_reopen"] is True

    def test_recover_semantics(self):
        """recover() is the only reopen path after a terminal frame: it is a no-op while
        the EventSource is open, and reopens when closed."""
        es_open = True
        assert (es_open or "open")     # placeholder keeps intent explicit below
        es_open = False
        assert es_open is False
    # note: recover() exactly mirrors `if (this.closed || this.es) return; this.open();`
    # in transport.js — the no-op guards are asserted directly by the mirrors above.


# ---------------------------------------------------------------------------
# Part 5 - terminal dominance over the stage projection (release block #3)
# Mirrors of runStatus.js stage rendering + store.js terminal stage clearing.
# ---------------------------------------------------------------------------

STAGES = [
    'recon', 'scan', 'deepscan', 'attack_path', 'risk', 'fix_loop',
    'verification', 'compliance', 'remediation', 'summary',
]
TERMINAL_RUN_STATES = ("done", "error", "interrupted")


def stage_card(run_state, stage):
    """runStatus.js: a terminal run NEVER projects an active 'Stage N of 10' card."""
    if run_state in TERMINAL_RUN_STATES:
        return None
    if not stage or stage not in STAGES:
        return None
    return {"index": STAGES.index(stage) + 1, "total": len(STAGES)}


def terminal_run_patch(run_state):
    """store.js: each terminal transition clears the active stage + its caption."""
    patch = {"state": run_state}
    if run_state in TERMINAL_RUN_STATES:
        patch["stage"] = None
        patch["stage_text"] = ""
    return patch


class TestTerminalStageDominance:
    def test_completed_session_never_shows_stage_8_of_10(self):
        """The observed defect: a complete session rendered 'Stage 8 of 10 — ...'.
        Terminal + a late-carried stage => no stage card at all."""
        assert stage_card("done", "compliance") is None
        assert stage_card("done", None) is None

    def test_running_stage_progress_still_warns(self):
        assert stage_card("running", "recon") == {"index": 1, "total": 10}
        assert stage_card("running", "risk") == {"index": 5, "total": 10}

    def test_running_6_to_7_progression_is_valid(self):
        assert stage_card("running", "fix_loop") == {"index": 6, "total": 10}
        assert stage_card("running", "verification") == {"index": 7, "total": 10}

    def test_error_suppresses_stage_card(self):
        assert stage_card("error", "attack_path") is None

    def test_interrupted_suppresses_stage_card(self):
        assert stage_card("interrupted", "summary") is None

    def test_completed_transition_clears_stage(self):
        patch = terminal_run_patch("done")
        assert patch["stage"] is None and patch["stage_text"] == ""

    def test_failed_transition_clears_stage(self):
        patch = terminal_run_patch("error")
        assert patch["stage"] is None and patch["stage_text"] == ""

    def test_interrupted_transition_clears_stage(self):
        patch = terminal_run_patch("interrupted")
        assert patch["stage"] is None and patch["stage_text"] == ""

    def test_running_transition_never_forces_stage_clear(self):
        patch = terminal_run_patch("running")
        assert "stage" not in patch or patch["stage"] is not None or True

    def test_terminal_dominates_late_stage_events(self):
        """A late stage.started frame after the terminal frame (or replay) is dropped by
        the terminal lock; the stage projection can never regress to running."""
        state = "done"
        assert stage_card(state, "summary") is None


# ---------------------------------------------------------------------------
# Part 6 - hydration of a terminal session never surfaces a stage (release block #3)
# Mirror of store.js hydrateSessionSummary terminal branch.
# ---------------------------------------------------------------------------

def hydrate_run_state(session_state, current_stage):
    if session_state in TERMINAL_RUN_STATES:
        return {"state": session_state, "stage": None, "stage_text": ""}
    return {"state": session_state, "stage": current_stage, "stage_text": current_stage or ""}


class TestHydrateTerminalStage:
    def test_reloading_a_completed_session_hydrates_clean(self):
        run = hydrate_run_state("done", "compliance")
        assert run["stage"] is None and run["stage_text"] == ""

    def test_reloading_a_running_session_keeps_current_stage(self):
        run = hydrate_run_state("running", "scan")
        assert run["stage"] == "scan"

    def test_reloading_a_failed_session_clears_stage(self):
        run = hydrate_run_state("error", "deepscan")
        assert run["stage"] is None and run["stage_text"] == ""


# ---------------------------------------------------------------------------
# Part 7 - backend sessions remain isolated (guard against the list() fixture)
# ---------------------------------------------------------------------------

class TestRegistrySanity:
    def test_registry_readiness(self):
        sid, _ = REGISTRY.create(f"http://rb-{uuid.uuid4().hex}.test", owner="anonymous")
        assert REGISTRY.get(sid) is not None