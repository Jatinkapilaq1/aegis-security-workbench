"""Area A (v0.2.6 FINAL PRODUCT UX): history & conversation provenance integrity.

The product history must contain genuine assessments only, and every summary surface
(workspace inventory, lookup, selected assessment) must agree with the session that
produced it.  This file locks:

1. One inventory row per session, not per chat turn (no one-assessment-row-per-turn).
2. Count consistency: a history/summary entry never shows a different findings count
   than the underlying session (the "1 finding vs 0 findings" defect class).
3. Repeated runs stay attached to their conversation/assessment; completed runs become
   distinct, genuine assessments (searchable, understandable) that do not mask the
   latest outcome.
4. Persistence survives a registry reload with truthful counts (restart consistency).
5. Provenance: pytest storage is isolated at the source (AEGIS_DATA_DIR in conftest), so
   remediation/persist flows with synthetic targets (author-*.test) write ONLY to the
   isolated store and never into the real product history.
"""
import time
import uuid

from fastapi.testclient import TestClient

from config import settings
from aegis.web.driver import Registry, REGISTRY
from aegis.web.server import app


def make_finding(tid, severity="medium", name="Finding"):
    return {"template_id": tid, "name": f"{name} {tid}", "severity": severity,
            "matched_at": "/x", "info": "detected"}


def make_session(target=None, findings=None, owner="anonymous"):
    sid, _ = REGISTRY.create(target or f"http://history-{uuid.uuid4().hex}.test",
                             owner=owner)
    s = REGISTRY.get(sid)
    if findings is not None:
        s.data["findings"] = findings
    return s


# ---------------------------------------------------------------------------
# 1. One history row per session - chat turns never spawn assessment rows
# ---------------------------------------------------------------------------

class TestOneRowPerSession:
    def test_many_turns_still_one_inventory_row(self):
        s = make_session()
        # a high-volume conversation: many chat/turn events, no new assessment
        for i in range(20):
            s.events.append({"kind": "chat", "text": f"turn {i}", "ts": time.time()})
        s.events.append({"kind": "done", "text": "", "ts": time.time()})
        rows = [r for r in REGISTRY.list() if r["sid"] == s.sid]
        assert len(rows) == 1, "turns must not multiply history rows"

    def test_server_inventory_has_one_row_per_sid(self):
        s = make_session(findings=[make_finding("t1")])
        with TestClient(app) as c:
            rows = [r for r in c.get("/api/sessions").json() if r["sid"] == s.sid]
        assert len(rows) == 1


# ---------------------------------------------------------------------------
# 2. Count consistency - summaries agree with the session (1 vs 0 findings defect)
# ---------------------------------------------------------------------------

class TestCountConsistency:
    def test_inventory_findings_equals_session_findings(self):
        findings = [make_finding("t1", "high"), make_finding("t2", "critical"),
                    make_finding("t3", "info")]
        s = make_session(findings=findings)
        s.state = "done"
        row = next(r for r in REGISTRY.list() if r["sid"] == s.sid)
        assert row["findings"] == len(findings) == 3
        assert row["severity"] == {"critical": 1, "high": 1, "medium": 0,
                                   "low": 0, "info": 1}

    def test_zero_findings_session_reports_zero_everywhere(self):
        s = make_session(findings=[])
        s.state = "done"
        with TestClient(app) as c:
            rows = c.get("/api/sessions").json()
        row = next(r for r in rows if r["sid"] == s.sid)
        assert row["findings"] == 0
        assert len(s.data.get("findings", [])) == 0

    def test_lookup_counts_match_session(self):
        s = make_session(findings=[make_finding("t1"), make_finding("t2")])
        s.state = "done"
        host = s.target.split("//")[1]
        with TestClient(app) as c:
            body = c.get("/api/lookup", params={"url": host}).json()
        assert body["matched"] is True
        assert body["sid"] == s.sid
        assert body["findings"] == len(s.data["findings"]) == 2

    def test_selected_entry_count_matches_workspace_count(self):
        """Selecting a history entry must never show a different finding count than the
        workspace inventory off the same sid."""
        findings = [make_finding(f"t{i}", "medium") for i in range(4)]
        s = make_session(findings=findings)
        s.state = "done"
        entry = next(r for r in REGISTRY.list() if r["sid"] == s.sid)
        detail = REGISTRY.get(entry["sid"])
        assert detail is s
        assert entry["findings"] == len(detail.data.get("findings", []))


# ---------------------------------------------------------------------------
# 3. Repeated runs are honest, searchable, distinct assessments
# ---------------------------------------------------------------------------

class TestRepeatedRuns:
    def test_active_session_reused_for_same_owner_and_target(self):
        target = f"http://reuse-{uuid.uuid4().hex}.test"
        sid1, _ = REGISTRY.create(target, owner="alice")
        sid2, _ = REGISTRY.create(target, owner="alice")   # active -> reused
        assert sid1 == sid2

    def test_completed_run_gets_a_distinct_new_assessment(self):
        target = f"http://reuse-{uuid.uuid4().hex}.test"
        sid1, _ = REGISTRY.create(target, owner="alice")
        s1 = REGISTRY.get(sid1)
        s1.state = "done"
        sid2, _ = REGISTRY.create(target, owner="alice")   # done -> new assessment
        assert sid2 != sid1
        rows = [r for r in REGISTRY.list() if r["target"] == target and
                (r["sid"] == sid1 or r["sid"] == sid2)]
        assert len(rows) == 1, "history shows the latest assessment after rerun"
        assert rows[0]["sid"] == sid2

    def test_different_owner_never_borrows_a_session(self):
        target = f"http://reuse-{uuid.uuid4().hex}.test"
        sid1, _ = REGISTRY.create(target, owner="alice")
        sid2, _ = REGISTRY.create(target, owner="bob")
        assert sid2 != sid1


# ---------------------------------------------------------------------------
# 4. Persistence reload keeps truthful history (restart consistency)
# ---------------------------------------------------------------------------

class TestPersistenceReload:
    def test_persisted_session_reloads_with_true_counts(self):
        findings = [make_finding(f"t{i}") for i in range(3)]
        s = make_session(findings=findings)
        s.state = "done"
        s.data["risk"] = {"score": 42}
        assert REGISTRY.persist(s.sid) is True
        reloaded = Registry()
        got = reloaded.get(s.sid)
        assert got is not None, "persisted history must survive a registry reload"
        assert len(got.data.get("findings", [])) == 3
        assert (got.data.get("risk") or {}).get("score") == 42
        row = next(r for r in reloaded.list() if r["sid"] == s.sid)
        assert row["findings"] == 3

    def test_reload_never_lists_internal_turns_as_assessments(self):
        """A reloaded store contains only assessment sessions - the events inside them
        (chat turns, internal tasks) are never surfaced as extra rows."""
        s = make_session(findings=[make_finding("t1")])
        for i in range(5):
            s.events.append({"kind": "chat", "text": f"t{i}", "ts": time.time()})
        s.state = "done"
        assert REGISTRY.persist(s.sid) is True
        reloaded = Registry()
        rows = reloaded.list()
        assert len([r for r in rows if r["sid"] == s.sid]) == 1


# ---------------------------------------------------------------------------
# 5. Provenance - synthetic test targets never reach the real product history
# ---------------------------------------------------------------------------

class TestProvenance:
    def test_remediation_persist_writes_only_to_isolated_store(self):
        """The exact flow that used to pollute the real store (REGISTRY.create with a
        synthetic target + Registry.persist, as invoked by remediation /fix) must land
        ONLY under the isolated (temp) sessions store."""
        target = f"http://author-af610e6e-{uuid.uuid4().hex}.test"
        s = make_session(target=target, findings=[make_finding("tid-sqli")])
        s.data["remediation"] = {"version": 1, "items": []}
        assert REGISTRY.persist(s.sid) is True
        isolated = settings.PATHS["sessions"]
        assert (isolated / f"{s.sid}.json").exists(), \
            "persist must write to the isolated store"
        from pathlib import Path
        real_dir = Path(settings.ROOT) / "data" / "sessions"
        assert not (real_dir / f"{s.sid}.json").exists(), \
            "no test session may reach the real product history"

    def test_real_store_contains_only_genuine_targets(self):
        """The real product history must never contain synthetic .test/example.com
        scans (test residue from pre-isolation runs is removed; none may return)."""
        from pathlib import Path
        real_dir = Path(settings.ROOT) / "data" / "sessions"
        if not real_dir.exists():
            return
        targets = []
        for f in real_dir.glob("*.json"):
            try:
                import json
                targets.append(json.loads(f.read_text(encoding="utf-8")).get("target", ""))
            except Exception:
                continue
        for t in targets:
            assert ".test" not in t and "example.com" not in t, t