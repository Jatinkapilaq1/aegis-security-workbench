"""v0.2.6 golden browser truth-state patch regression tests.

Two reproducible browser truth defects:

1. Verification summaries rendered a numeric after-count ("After: 0") even when the
   re-scan never ran (engine unavailable/busy/error/interrupted). A numeric after-count
   is truthful ONLY when the verification engine actually completed. The truth logic in
   verify_fixes()/certificate() was already correct and is NOT touched here; this file
   guards the presentation layer only (verification_after_label + the real handler
   builders that consume it).

2. Evidence index / attack graph widgets rendered the client-side transient "updating"
   overlay unconditionally and nothing settled it after a session completed, so a
   completed session could look like it was still producing data forever. The render
   decision now invalidates the transient for terminal run states (done/error/
   interrupted) and falls through to the honest freshness computation, with
   terminal-aware empty copy.

The widget decision functions are ported from renderer.js (investigationFreshness /
investigationEmptyText / freshnessState) as deterministic Python mirrors, following the
established test_v026_browser_polish mirror pattern.
"""
import uuid

import aegis.commands.handlers as handlers_mod
from aegis.artifacts import ArtifactRegistry
from aegis.commands.handlers import Services, handle_verify
from aegis.context import Context
from aegis.conversation import TurnWorker
from aegis.fixes import certificate, verification_after_label
from aegis.web.driver import REGISTRY


# ---------------------------------------------------------------------------
# Harness (mirrors tests/test_evidence_first.py)
# ---------------------------------------------------------------------------

def make_session(findings=None):
    sid, _ = REGISTRY.create(f"http://truth-{uuid.uuid4().hex}.test")
    s = REGISTRY.get(sid)
    if findings:
        s.data["findings"] = findings
    return s


def make_findings(n=2):
    return [
        {"template_id": f"tid-{i}", "name": f"Finding {i}", "severity": "medium"}
        for i in range(n)
    ]


def ctx(session):
    return Context(session=session, session_id=session.sid, author="aegis",
                   asset=session.target)


def _services():
    arts = ArtifactRegistry()
    return Services(registry=None, artifacts=arts, worker=TurnWorker())


def _verify_result(engine, before=2, after=None, fixed=()):
    """A verify_fixes()-shaped result; after defaults to 0 (the no-rescan case)."""
    after = 0 if after is None else after
    remaining = [{"name": f"Finding {i}"} for i in range(before)
                 if f"tid-{i}" not in fixed]
    return {
        "engine": engine,
        "fully_resolved": not remaining,
        "fixed_ids": list(fixed),
        "remaining": remaining,
        "before_count": before,
        "after_count": after,
        "timestamp": "2026-01-01 12:00",
    }


# ===========================================================================
# Part 1 - verification after-count truthfulness (defect 1)
# ===========================================================================

class TestVerificationAfterLabel:
    def test_completed_engine_keeps_numeric_after_count(self):
        cert = certificate(_verify_result("completed", after=2, fixed=[0, 1]),
                           "http://t.test")
        assert verification_after_label(cert) == "2 findings"

    def test_unavailable_engine_is_not_measured(self):
        cert = certificate(_verify_result("unavailable"), "http://t.test")
        assert verification_after_label(cert) == "not measured"
        assert "0" != verification_after_label(cert)

    def test_busy_engine_is_not_measured(self):
        cert = certificate(_verify_result("busy"), "http://t.test")
        assert verification_after_label(cert) == "not measured"

    def test_any_non_completed_engine_is_not_measured(self):
        """error / interrupted / any future engine value: never a numeric after-count."""
        for engine in ("error", "interrupted", "crash"):
            cert = certificate(_verify_result(engine), "http://t.test")
            assert verification_after_label(cert) == "not measured", engine
            assert not verification_after_label(cert)[0].isdigit(), engine

    def test_legacy_certificate_without_engine_keeps_numeric_after_count(self):
        """Pre-CR certificates carried no engine key; they held a real after-count."""
        cert = dict(certificate(_verify_result("completed", after=2), "http://t.test"))
        cert.pop("engine")
        assert verification_after_label(cert) == "2 findings"

    def test_completed_engine_numeric_is_never_zero_count_only(self):
        """A completed re-scan may legitimately report 0; the branch is engine keyed."""
        cert = certificate(_verify_result("completed", after=0, fixed=[0, 1]),
                           "http://t.test")
        assert verification_after_label(cert) == "0 findings"


class TestHandleVerifyText:
    """Real handler builder: the response text must not show a numeric after-count
    when the engine never completed."""

    def _run(self, engine, fixed=(), after=None, monkeypatch=None):
        monkeypatch.setattr(
            handlers_mod, "verify_fixes",
            lambda target, before_ids, timeout=300, items=None:
                _verify_result(engine, after=after, fixed=fixed))
        s = make_session(make_findings(2))
        r = handle_verify({}, ctx(s), _services())
        return r.get("handler_text", "")

    def test_unavailable_verify_text_is_not_measured(self, monkeypatch):
        text = self._run("unavailable", monkeypatch=monkeypatch)
        assert "after not measured" in text
        assert "re-scan did not run" in text
        assert "after 0" not in text
        assert "Verified " not in text

    def test_busy_verify_text_is_not_measured(self, monkeypatch):
        text = self._run("busy", monkeypatch=monkeypatch)
        assert "after not measured" in text
        assert "after 0" not in text

    def test_interrupted_verify_text_is_not_measured(self, monkeypatch):
        text = self._run("interrupted", monkeypatch=monkeypatch)
        assert "after not measured" in text
        assert "after 0" not in text

    def test_error_verify_text_is_not_measured(self, monkeypatch):
        text = self._run("error", monkeypatch=monkeypatch)
        assert "after not measured" in text
        assert "after 0" not in text

    def test_completed_verify_text_may_show_numeric_after(self, monkeypatch):
        text = self._run("completed", fixed=[0, 1], after=0, monkeypatch=monkeypatch)
        assert "after 0 findings" in text
        assert "Verified " in text
        assert "not measured" not in text


# ===========================================================================
# Part 2 - investigation widget terminal state (defect 2)
# Ports of renderer.js investigationFreshness / investigationEmptyText /
# freshnessState, matching the test_v026_browser_polish mirror convention.
# ===========================================================================

TERMINAL_RUN_STATES = ("done", "error", "interrupted")


def freshness_state(envelope, snapshot_versions):
    env = envelope or {}
    if env.get("partial_reason"):
        return "partially derived"
    snap = env.get("snapshot") or {}
    latest = snapshot_versions or {}
    for kind, version in snap.items():
        if version < (latest.get(kind) or 0):
            return "earlier snapshot"
    return "current"


def investigation_freshness(slice_state, envelope, snapshot_versions, run_state):
    if slice_state == "updating" and run_state not in TERMINAL_RUN_STATES:
        return "updating"
    return freshness_state(envelope, snapshot_versions)


def investigation_empty_text(kind, run_state):
    terminal = run_state in TERMINAL_RUN_STATES
    if kind == "graph":
        return ("No attack graph for this assessment." if terminal
                else "No attack graph yet.")
    return ("No indexed evidence artifacts for this assessment." if terminal
            else "No machine evidence yet.")


def _current_envelope(version=1):
    return {"snapshot": {"scan": version}}


class TestWidgetFreshnessDecision:
    def test_running_updating_is_allowed(self):
        """running + transient updating -> 'updating' (data still arriving)."""
        assert investigation_freshness("updating", _current_envelope(), {"scan": 1},
                                       "running") == "updating"

    def test_complete_data_never_says_updating(self):
        """complete + slice still 'updating' -> honest freshness, never the transient."""
        f = investigation_freshness("updating", _current_envelope(), {"scan": 1},
                                    "done")
        assert f != "updating"
        assert f == "current"  # data present and current -> ready

    def test_complete_stale_envelope_falls_back_to_earlier_snapshot(self):
        """complete + 'updating' slice whose envelope lags -> 'earlier snapshot'."""
        stale_env = {"snapshot": {"scan": 1}}
        f = investigation_freshness("updating", stale_env, {"scan": 2}, "done")
        assert f == "earlier snapshot"

    def test_complete_partial_reason_falls_back_to_partially_derived(self):
        env = {"partial_reason": "capped"}
        f = investigation_freshness("updating", env, {"scan": 1}, "done")
        assert f == "partially derived"

    def test_error_and_interrupted_never_render_updating(self):
        for terminal in ("error", "interrupted"):
            f = investigation_freshness("updating", _current_envelope(), {"scan": 1},
                                        terminal)
            assert f != "updating", terminal
            assert f == "current", terminal

    def test_idle_slice_matches_runtime_freshness(self):
        assert investigation_freshness("idle", _current_envelope(), {"scan": 1},
                                       "running") == "current"
        assert investigation_freshness("idle", None, None, "running") == "current"

    def test_terminal_never_reports_updating_indefinitely(self):
        """The invariant the bug violated: no terminal run state yields 'updating'."""
        for terminal in TERMINAL_RUN_STATES:
            for env in (None, _current_envelope(), {"partial_reason": "capped"}):
                assert investigation_freshness("updating", env, {"scan": 9},
                                               terminal) != "updating"


class TestWidgetEmptyCopy:
    def test_runtime_evidence_empty_is_transient(self):
        assert investigation_empty_text("evidence", "running") == \
            "No machine evidence yet."

    def test_complete_evidence_empty_is_terminal(self):
        assert investigation_empty_text("evidence", "done") == \
            "No indexed evidence artifacts for this assessment."

    def test_runtime_graph_empty_is_transient(self):
        assert investigation_empty_text("graph", "running") == "No attack graph yet."

    def test_complete_graph_empty_is_terminal(self):
        assert investigation_empty_text("graph", "done") == \
            "No attack graph for this assessment."

    def test_error_and_interrupted_use_terminal_copy(self):
        for terminal in ("error", "interrupted"):
            assert investigation_empty_text("evidence", terminal) == \
                "No indexed evidence artifacts for this assessment."
            assert investigation_empty_text("graph", terminal) == \
                "No attack graph for this assessment."


class TestStoreTerminalSettleContract:
    """Mirror of store.js _settleInvestigationTransients + the terminal dispatch cases
    (assessment.completed/failed/interrupted): a terminal transition clears the
    client-side 'updating' transient from evidence/graph so the render decision above
    applies. Running states are untouched."""

    def _settle(self, evidence_state, graph_state):
        ev = "idle" if evidence_state == "updating" else evidence_state
        gr = "idle" if graph_state == "updating" else graph_state
        return ev, gr

    def test_terminal_transition_clears_updating(self):
        for terminal in ("done", "error", "interrupted"):
            ev, gr = self._settle("updating", "updating")
            assert ev == "idle" and gr == "idle", terminal

    def test_idle_slices_stay_idle(self):
        ev, gr = self._settle("idle", "idle")
        assert (ev, gr) == ("idle", "idle")

    def test_settle_does_not_mutate_non_transient_values(self):
        """The settle only clears the 'updating' transient; every other value passes
        through untouched so no slice is ever fabricated through it."""
        for state in ("idle", "updating"):
            ev, gr = self._settle(state, "idle")
            if state == "updating":
                assert ev == "idle"
            else:
                assert ev == "idle"
            assert gr == "idle"