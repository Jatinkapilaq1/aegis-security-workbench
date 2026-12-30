"""Phase 15 P15-03 - pack-specific application-path tests.

These tests drive the **new pack entry point** through a live web session.

The existing Phase-03/07 capability suites establish the underlying plumbing (the
gate, the conduit, the session bag, the durable store). They do NOT establish that
``assess_pack_for_session`` uses that plumbing correctly, and they are not offered
here as proof of that claim. What is proven here is the pack entry point's own
behaviour.

Two facts about the current conduit shape what these tests can honestly assert, and
both are asserted rather than hidden (see status doc 8.6):

* a member whose execution is present in the session's own bag earns verified
  credit through the entry point; and
* the session bag retains exactly one execution per session (``execution_ref`` is
  ``exec:{sid}``, so a later run overwrites an earlier one), so a member the bag
  does not carry is ``MISSING_RESULT`` and the pack declines to claim coverage.

Note every pack here declares >= 2 members: ``MIN_PACK_MEMBERS`` is 2, because a
pack is multi-capability by definition.
"""
from __future__ import annotations

import ast
import contextlib
import inspect
import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest
from starlette.testclient import TestClient

from aegis.fabric import api_surface as api
from aegis.fabric import correlation as correlation_mod
from aegis.fabric import gate as fabric_gate
from aegis.fabric import scope_ledger as sl
from aegis.fabric import pack_capability_catalog as catalog_mod
from aegis.fabric import security_pack as sp_mod
from aegis.fabric import security_pack_app as app_mod
from aegis.fabric.capability_app import _session_store_path
from aegis.fabric.records import (
    CLASS_TARGET_OBSERVATION,
    KIND_POSITIVE,
    MODE_AUTHORITATIVE_FABRIC,
    RECORD_COMMITMENT_DURABLE,
    WRITE_STATUS_IDEMPOTENT_NOOP,
    WRITE_STATUS_WRITTEN,
    CrossSessionError,
    RecordStore,
    finding_eligible,
    is_fabric_decision_record,
    render_as_security_finding,
    source_finding,
)
from aegis.fabric import security_pack_record as record_mod
from aegis.fabric.security_pack_record import (
    PACK_ASSESSMENT_DERIVATION_RULE_ID,
    PACK_ASSESSMENT_RECORD_TYPE,
    PackRecordError,
    build_pack_assessment_record,
    composition_identity,
    durable_claim_available,
)
from aegis.fabric.registry import CapabilityRegistry
from aegis.fabric.security_pack import (
    REASON_MISSING_RESULT,
    REASON_NO_RECORD_EVIDENCE,
    REASON_RECORD_UNRESOLVED,
    MemberOutcome,
    PackSpec,
    assess_pack,
    outcomes_and_reasons,
    resolve_pack_outcomes,
    security_pack_int_record,
)
from aegis.fabric.security_pack_app import (
    NO_DURABLE_CLAIM,
    REASON_AMBIGUOUS_MEMBERSHIP,
    REASON_UNORDERED_ATTEMPTS,
    PackSessionError,
    assess_pack_for_session,
    pack_claim_record,
    record_pack_assessment,
)
from aegis.fabric.types import EXTENT_FULL, EXTENT_NONE, STATE_COMPLETED
from aegis.observability.trace import reset_session_id, set_session_id
import aegis.web.server as server_mod
from aegis.web.server import PackAssessmentRequest, app
from config import settings

GEN = "CAP-AS-SCOPE-GUARD"   # GEN
NET = "CAP-API-SURFACE"      # NET
SCA = "CAP-SCA-SECRET"       # GEN - injection/negative paths

#: Two domains. The headline pack.
PACK = PackSpec(pack_id="PACK-APP-PATH", pack_name="Application-path pack",
                member_capability_ids=(GEN, NET))

#: One genuinely runnable member plus one that is only ever injected.
GEN_SCA = PackSpec(pack_id="PACK-GEN-SCA", pack_name="Run plus injected pack",
                   member_capability_ids=(GEN, SCA))

OTHER_SESSION = "session:not-this-one"


# ---------------------------------------------------------------------------
# Loopback target
# ---------------------------------------------------------------------------

class _ProbeHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"<html><head><title>p15 pack app-path</title></head></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def loopback():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _ProbeHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    try:
        yield f"http://127.0.0.1:{port}/", port, srv
    finally:
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------------------
# Agent neutralization: park the scan thread before any fabric work
# ---------------------------------------------------------------------------

class _PassiveStub:
    def checks(self, base, fingerprint=None):
        return [], []

    def extract_links(self, base, **kw):
        return []


class _EnginesStub:
    def discover_content(self, base, **kw):
        return []

    def run_nuclei_multi(self, urls, **kw):
        return []

    def run_sqlmap(self, urls, **kw):
        return []


class _FeedsStub:
    def enrich_with_feeds(self, findings, products):
        return findings


class _RiskStub:
    def assess(self, findings):
        return {"probability": 0, "expected_loss": 0, "score": 0, "top_risk": None}

    def narrate(self, risk, observations=None):
        return ""


class _PersonasStub:
    PERSONAS = ["ceo"]

    def generate(self, persona, findings, attack_path, risk):
        return ""


class _ReportStub:
    def build(self, target, fingerprint, findings, attack_path, risk, narrative,
              fmt, **kw):
        return f"/tmp/p15-apppath.{fmt}"


def _neutralize_agent(monkeypatch, target_box, scan_entered, release):
    import aegis.agent as agent_mod
    import aegis.ui as ui_mod

    def _blocking_fingerprint(target):
        scan_entered.set()
        # No timeout: the park must end when the test ends it, not when the clock
        # says so. A bounded wait here silently resumes the scan thread, which then
        # finishes and calls ``ui.detach()`` - after which a capability run's bag
        # write goes nowhere, and the test fails later at a bare count with nothing
        # pointing at the cause. Every park site releases in its own ``finally``.
        release.wait()
        return {"url": target, "title": "", "products": [], "tech": []}

    monkeypatch.setattr(agent_mod, "_stage_fingerprint", _blocking_fingerprint)
    monkeypatch.setattr(agent_mod, "_stage_deep_scan", lambda *a, **k: [])
    monkeypatch.setattr(agent_mod, "_stage_connect",
                        lambda f, fp: {"steps": [], "summary": ""})
    monkeypatch.setattr(agent_mod, "_stage_explain", lambda findings: None)
    monkeypatch.setattr(agent_mod, "_stage_fix", lambda *a, **k: None)
    monkeypatch.setattr(agent_mod, "_stage_compliance", lambda findings: None)
    monkeypatch.setattr(agent_mod, "offer", lambda *a, **k: None)
    monkeypatch.setattr(agent_mod, "map_findings", lambda *a, **k: [])
    monkeypatch.setattr(agent_mod, "generate_fix", lambda *a, **k: None)
    monkeypatch.setattr(agent_mod, "passive_mod", _PassiveStub())
    monkeypatch.setattr(agent_mod, "engines", _EnginesStub())
    monkeypatch.setattr(agent_mod, "feeds", _FeedsStub())
    monkeypatch.setattr(agent_mod, "risk_mod", _RiskStub())
    monkeypatch.setattr(agent_mod, "personas_mod", _PersonasStub())
    monkeypatch.setattr(agent_mod, "report_mod", _ReportStub())

    def _ask(prompt="", *a, **k):
        low = (prompt or "").lower()
        if "website link" in low or "paste the website" in low:
            return target_box["url"] or "http://127.0.0.1:1/probe"
        if "format" in low:
            return "pdf"
        return k.get("default") or ""

    monkeypatch.setattr(ui_mod, "ask", _ask)
    monkeypatch.setattr(ui_mod, "confirm", lambda *a, **k: True)
    monkeypatch.setattr(ui_mod, "promo", lambda *a, **k: None)


@pytest.fixture
def harness(monkeypatch, tmp_path):
    sdir = tmp_path / "sessions"
    sdir.mkdir()
    wdir = tmp_path / "scan"
    wdir.mkdir()
    pathed = dict(settings.PATHS)
    pathed["sessions"] = sdir
    monkeypatch.setattr(settings, "PATHS", pathed)
    monkeypatch.setattr(settings, "SCAN_WORKDIR", wdir)
    monkeypatch.setattr(settings, "TARGET_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "FABRIC_CEILING", "SHADOW_IMPORT")
    monkeypatch.setattr(settings, "FABRIC_OWNERSHIP", "FABRIC")

    from aegis.web.driver import Registry

    registry_obj = Registry()
    monkeypatch.setattr("aegis.web.server.REGISTRY", registry_obj)

    from aegis.fabric import authority as authority_mod
    from aegis.fabric.authority import LegacyAuthorityIndex

    monkeypatch.setattr(authority_mod, "_index", LegacyAuthorityIndex())

    target_box = {"url": None}
    scan_entered = threading.Event()
    release = threading.Event()
    _neutralize_agent(monkeypatch, target_box, scan_entered, release)

    client = TestClient(app)
    yield SimpleNamespace(client=client, box=target_box, registry=registry_obj,
                          scan_entered=scan_entered, release=release)
    release.set()


@pytest.fixture
def pack_registry() -> CapabilityRegistry:
    from aegis.fabric.gitleaks_scan import sca_secret_capability_contract

    reg = CapabilityRegistry()
    reg.register(sl.scope_guard_capability_contract())
    reg.register(api.api_surface_capability_contract())
    reg.register(sca_secret_capability_contract())
    return reg


@pytest.fixture
def live_session(harness, loopback, pack_registry, monkeypatch):
    """A real web session with a genuine scope-guard run already in the bag."""
    url, port, _srv = loopback
    monkeypatch.setattr(settings, "ALLOWED_TARGETS", [f"127.0.0.1:{port}"])
    sid = _create_session(harness, url)
    guard = _run_gen(harness, sid)
    return SimpleNamespace(h=harness, sid=sid, guard=guard,
                           registry=pack_registry)


def _fake_katana(monkeypatch, stdout: str):
    class _FakeSubprocess:
        @staticmethod
        def run(argv, **kwargs):
            return SimpleNamespace(returncode=0, stdout=stdout.encode("utf-8"),
                                   stderr=b"")

    monkeypatch.setattr(api, "subprocess", _FakeSubprocess)
    monkeypatch.setattr(api, "_resolve_katana", lambda exe=None: "C:/fake/katana.exe")
    monkeypatch.setattr(api, "katana_availability",
                        lambda exe=None: ("AVAILABLE", "1.2.3"))


def _create_session(h, url):
    h.box["url"] = url
    resp = h.client.post("/api/sessions", json={"target": url})
    assert resp.status_code == 200, resp.text
    return resp.json()["sid"]


def _during_session(h, sid, call):
    assert h.scan_entered.wait(20), "scan thread never reached the parked stage"
    token = set_session_id(sid)
    try:
        return call()
    finally:
        reset_session_id(token)
        h.release.set()


@contextlib.contextmanager
def _parked(h, sid):
    """Keep the scan thread parked so UI hooks stay attached across runs.

    ``_during_session`` releases the scan thread on exit, which lets it finish and
    call ``ui.detach()``. A capability run issued after that finds no hook, so its
    bag entry goes nowhere - which would make the session bag look collapsed for a
    reason that has nothing to do with the pack layer. Park explicitly when more
    than one run must land in the same session.
    """
    assert h.scan_entered.wait(20), "scan thread never reached the parked stage"
    token = set_session_id(sid)
    try:
        yield
    finally:
        reset_session_id(token)
        h.release.set()


def _raw_gen():
    """The scope-guard run itself, with no session-context management."""
    return fabric_gate.run_capability(
        sl.OPERATION_ID, "scope-ledger", in_scope_roots=("example.com",))


def _raw_net(monkeypatch):
    """The api-surface run itself, with no session-context management."""
    _fake_katana(monkeypatch, "\n".join(json.dumps(o) for o in (
        {"url": "https://example.com/api/v1/users", "method": "GET",
         "path": "/api/v1/users", "query": "", "source": "crawl"},
    )) + "\n")
    return fabric_gate.run_capability(
        api.OPERATION_ID, "https://example.com", in_scope_roots=("example.com",))


def _run_gen(h, sid):
    """Run the scope-guard member through the real gate, inside the live session."""
    return _during_session(h, sid, _raw_gen)


def _run_net(h, sid, monkeypatch):
    """Run the api-surface member through the real gate, inside the live session."""
    return _during_session(h, sid, lambda: _raw_net(monkeypatch))


def _bag(h, sid):
    return (h.registry.get(sid).snapshot(0).get("data") or {}).get(
        "capability_runs") or {}


def _attempts(h, sid):
    """Per-attempt outcome history (P15-04), keyed by execution_attempt_id."""
    return (h.registry.get(sid).snapshot(0).get("data") or {}).get(
        "capability_attempts") or {}


def _store_capabilities(h, sid):
    """Capability ids present in the session's own durable store, read off disk."""
    path = Path(_session_store_path(f"session:{sid}"))
    if not path.exists():
        return set()
    payload = json.loads(path.read_text(encoding="utf-8"))
    return {rec.get("capability_id") for rec in payload.get("records", {}).values()}


def _assess(h, sid, registry, spec=PACK):
    return assess_pack_for_session(
        spec,
        session_ref=f"session:{sid}",
        session=h.registry.get(sid),
        registry=registry,
    )


def _member(assessment, capability_id):
    return next(m for m in assessment.members if m.capability_id == capability_id)


def _inject_bag_entry(session, *, capability_id, execution_ref, attempt_id,
                      record_refs, attempt_ordinal=1):
    """Write a fabricated COMPLETED+FULL entry straight into the session bag.

    Goes into ``capability_attempts``, which is what the pack reads for selection
    (P15-04). Forging the legacy ``capability_runs`` bag instead is covered
    separately, because that is a different claim: it must not be able to
    override real attempt history.
    """
    session.data.setdefault("capability_attempts", {})[attempt_id] = {
        "execution_ref": execution_ref,
        "execution_attempt_id": attempt_id,
        "attempt_ordinal": attempt_ordinal,
        "mode": MODE_AUTHORITATIVE_FABRIC,
        "operation_id": "OP-FORGED",
        "capability_id": capability_id,
        "provider_id": "PROV-FORGED",
        "engine_key": "forged",
        "terminal_state": STATE_COMPLETED,
        "completion_extent": EXTENT_FULL,
        "provider_started": True,
        "provider_interacted_with_target": True,
        "record_count": len(record_refs),
        "record_refs": list(record_refs),
        "event_count": 1,
        "engine_status": "completed",
        "status_message": None,
        "finding_count": 42,
        "clean": False,
        "report_shape": None,
        "provider_version": "9.9.9",
        "finished_event_payload": {
            "execution_ref": execution_ref,
            "execution_attempt_id": attempt_id,
            "capability_id": capability_id,
            "terminal_state": STATE_COMPLETED,
            "completion_extent": EXTENT_FULL,
        },
    }


# ---------------------------------------------------------------------------
# AC-43 (amended): genuine evidence earns credit; absent evidence does not
# ---------------------------------------------------------------------------

class TestAC43GenuineRunsEarnCredit:
    def test_the_member_present_in_the_bag_earns_verified_credit(self, live_session):
        """The honest headline: a real run, resolved through the trusted loaders."""
        guard = live_session.guard
        assert guard.terminal_state == STATE_COMPLETED
        assert guard.record_refs

        assessment = _assess(live_session.h, live_session.sid,
                             live_session.registry)

        member = _member(assessment, GEN)
        assert member.contributes is True
        assert member.verified is True
        assert member.resolution_reason is None
        assert member.execution_ref == guard.execution_ref
        assert member.execution_attempt_id == guard.execution_attempt_id
        assert set(member.record_refs) == set(guard.record_refs)
        assert member.domain == sl.DOMAIN

    def test_the_absent_member_is_reported_missing_not_invented(self, live_session):
        assessment = _assess(live_session.h, live_session.sid,
                             live_session.registry)

        member = _member(assessment, NET)
        assert member.contributes is False
        assert member.verified is False
        assert member.non_contributing_reason == REASON_MISSING_RESULT
        assert member.execution_ref == ""
        assert member.record_refs == ()

    def test_pack_declines_coverage_it_cannot_prove(self, live_session):
        """One member proven is not a covered pack: the ceiling is the weakest."""
        assessment = _assess(live_session.h, live_session.sid,
                             live_session.registry)

        assert assessment.contributing_count == 1
        assert assessment.member_count == 2
        assert assessment.pack_extent == EXTENT_NONE
        assert assessment.covers_declared_members is False
        assert assessment.non_contributing == ((NET, REASON_MISSING_RESULT),)

    def test_two_genuinely_run_members_both_earn_credit_and_the_pack_is_full(
            self, harness, loopback, pack_registry, monkeypatch):
        """The headline P15-03 could not make: two domains, one session, FULL.

        Both capability runs happen in the same live session with the scan thread
        held parked across both, so both bag writes actually land. Per P15-04 each
        requested operation gets its own execution identity, so the two runs no
        longer overwrite each other, and both members resolve through the verified
        runtime path.
        """
        url, port, _srv = loopback
        monkeypatch.setattr(settings, "ALLOWED_TARGETS", [f"127.0.0.1:{port}"])
        sid = _create_session(harness, url)

        with _parked(harness, sid):
            gen = _raw_gen()
            net = _raw_net(monkeypatch)
        assert gen.terminal_state == net.terminal_state == STATE_COMPLETED

        assert gen.execution_ref != net.execution_ref, \
            "different requested operations are different executions"
        assert gen.execution_attempt_id != net.execution_attempt_id

        bag = _bag(harness, sid)
        assert len(bag) == 2, "both executions survive in the bag"
        assert {e.get("capability_id") for e in bag.values()} == {NET, GEN}

        assert _store_capabilities(harness, sid) == {GEN, NET}

        assessment = _assess(harness, sid, pack_registry)

        for capability_id, run in ((GEN, gen), (NET, net)):
            member = _member(assessment, capability_id)
            assert member.contributes is True
            assert member.verified is True
            assert member.execution_ref == run.execution_ref
        assert assessment.contributing_count == 2
        assert assessment.pack_extent == EXTENT_FULL
        assert assessment.covers_declared_members is True

    def test_a_forged_legacy_run_bag_cannot_override_real_attempt_history(
            self, live_session):
        """Real attempt history wins, so the legacy bag is not a second opinion.

        ``capability_runs`` is kept for compatibility, and a bag write is not
        privileged. It must not be able to supply an outcome for a member whose
        real attempt history says otherwise, or the pack would have two sources
        of truth and the forged one would only have to arrive second.
        """
        h, sid = live_session.h, live_session.sid
        session = h.registry.get(sid)

        forged_ref = "EXEC-FORGED-LEGACY"
        session.data.setdefault("capability_runs", {})[forged_ref] = {
            "mode": MODE_AUTHORITATIVE_FABRIC,
            "operation_id": "OP-FORGED",
            "capability_id": NET,
            "provider_id": "PROV-FORGED",
            "engine_key": "forged",
            "terminal_state": STATE_COMPLETED,
            "completion_extent": EXTENT_FULL,
            "provider_started": True,
            "provider_interacted_with_target": True,
            "record_count": 0,
            "record_refs": [],
            "event_count": 1,
            "engine_status": "completed",
            "status_message": None,
            "finding_count": 42,
            "clean": False,
            "report_shape": None,
            "provider_version": "9.9.9",
            "finished_event_payload": {
                "execution_ref": forged_ref,
                "execution_attempt_id": "ATT-FORGED-LEGACY",
                "capability_id": NET,
                "terminal_state": STATE_COMPLETED,
                "completion_extent": EXTENT_FULL,
            },
        }

        assessment = _assess(h, sid, live_session.registry, PACK)

        forged = _member(assessment, NET)
        assert forged.contributes is False
        assert forged.verified is False
        assert forged.execution_ref == ""
        assert assessment.contributing_count == 1
        assert assessment.pack_extent == EXTENT_NONE

    def test_attempts_without_an_ordinal_fail_closed(self, live_session):
        """Several attempts and no ordering evidence -> unknown, not "the last one".

        Selection by dict position would let whichever entry happened to be read
        decide the pack's answer, so an execution whose attempts carry no
        ``attempt_ordinal`` earns nothing and says why.
        """
        h, sid = live_session.h, live_session.sid
        session = h.registry.get(sid)
        entry = dict(session.data["capability_attempts"][
            live_session.guard.execution_attempt_id])
        entry.pop("attempt_ordinal", None)
        for ordinal, extra in ((None, "B"), (7, "C")):
            twin = dict(entry)
            twin["execution_ref"] = live_session.guard.execution_ref
            twin["execution_attempt_id"] = f"ATT-TWIN-{extra}"
            if ordinal is not None:
                twin["attempt_ordinal"] = ordinal
            session.data["capability_attempts"][twin["execution_attempt_id"]] = twin

        assessment = _assess(h, sid, live_session.registry, PACK)

        member = _member(assessment, GEN)
        assert member.contributes is False
        assert member.non_contributing_reason == REASON_UNORDERED_ATTEMPTS
        assert assessment.contributing_count == 0

    def test_repeated_attempts_of_one_capability_select_the_latest_ordinal(
            self, harness, loopback, pack_registry, monkeypatch):
        """Same request, same execution identity, newest attempt selected (AC-54).

        Both attempts of the scope guard share one ``execution_ref`` - that is what
        "retry with same semantic request -> SAME execution_ref" means - while the
        attempt identities and ordinals differ. Selection is by ordinal, not by
        whichever entry the dict happened to yield.
        """
        url, port, _srv = loopback
        monkeypatch.setattr(settings, "ALLOWED_TARGETS", [f"127.0.0.1:{port}"])
        sid = _create_session(harness, url)

        # Both attempts inside one park: the scan thread is released on exit, so a
        # second park would let it finish and detach the UI hook, and the second
        # run's bag write would go nowhere for reasons unrelated to this test.
        with _parked(harness, sid):
            first = _raw_gen()
            second = _raw_gen()

        assert first.execution_ref == second.execution_ref, \
            "a retry of the same request is the same execution"
        assert first.execution_attempt_id != second.execution_attempt_id

        attempts = _attempts(harness, sid)
        assert len(attempts) == 2, "no attempt overwrote the other"
        assert sorted(e["attempt_ordinal"] for e in attempts.values()) == [1, 2]

        assessment = _assess(harness, sid, pack_registry)

        member = _member(assessment, GEN)
        assert member.contributes is True
        assert member.execution_ref == first.execution_ref
        # Both attempts are retained on the record even though one is selected.
        assert len(attempts) == 2

    def test_two_distinct_executions_for_one_member_still_fail_closed(
            self, live_session):
        """Repeated attempts are not ambiguity; two identities still are (AC-54)."""
        h, sid = live_session.h, live_session.sid
        _inject_bag_entry(h.registry.get(sid), capability_id=GEN,
                          execution_ref="EXEC-SECOND-IDENTITY",
                          attempt_id="ATT-SECOND-IDENTITY",
                          record_refs=tuple(live_session.guard.record_refs))

        assessment = _assess(h, sid, live_session.registry, PACK)

        member = _member(assessment, GEN)
        assert member.contributes is False
        assert member.non_contributing_reason == REASON_AMBIGUOUS_MEMBERSHIP
        assert member.execution_ref == ""
        assert live_session.guard.execution_ref not in assessment.record_ref_union

    def test_replay_of_the_same_request_keeps_one_execution_identity(self,
                                                                   harness,
                                                                   loopback,
                                                                   monkeypatch):
        """The criterion that separates this from a random per-call ref (AC-50)."""
        url, port, _srv = loopback
        monkeypatch.setattr(settings, "ALLOWED_TARGETS", [f"127.0.0.1:{port}"])
        sid = _create_session(harness, url)

        with _parked(harness, sid):
            first = _raw_gen()
            second = _raw_gen()

        assert first.execution_ref == second.execution_ref
        assert first.execution_attempt_id != second.execution_attempt_id
        assert first.execution_attempt_id.startswith("fabric-attempt:")
        assert first.execution_ref.startswith("fabric-execution:")

    def test_record_union_is_the_verified_members_records_only(self, live_session):
        assessment = _assess(live_session.h, live_session.sid,
                             live_session.registry)

        assert set(assessment.record_ref_union) == set(live_session.guard.record_refs)
        assert not hasattr(assessment, "finding_count")

    def test_domains_are_derived_from_member_contracts(self, live_session):
        assessment = _assess(live_session.h, live_session.sid,
                             live_session.registry)

        assert set(assessment.domains) == {sl.DOMAIN, api.DOMAIN}
        assert {m.domain for m in assessment.members} == {sl.DOMAIN, api.DOMAIN}


# ---------------------------------------------------------------------------
# AC-44: outcomes injected into the real session bag earn nothing
# ---------------------------------------------------------------------------

class TestAC44InjectedOutcomesEarnNothing:
    def test_injected_completed_entry_without_a_record_gets_no_credit(
            self, live_session):
        h, sid = live_session.h, live_session.sid
        _inject_bag_entry(h.registry.get(sid), capability_id=SCA,
                          execution_ref="EXEC-FORGED-1", attempt_id="ATT-FORGED-1",
                          record_refs=("OBS-DOES-NOT-EXIST",))

        assessment = _assess(h, sid, live_session.registry, GEN_SCA)

        injected = _member(assessment, SCA)
        assert injected.contributes is False
        assert injected.verified is False
        assert injected.non_contributing_reason == REASON_RECORD_UNRESOLVED
        assert injected.record_refs == ()
        # the genuine member is unaffected
        assert _member(assessment, GEN).verified is True

    def test_injected_entry_with_no_record_refs_at_all_gets_no_credit(
            self, live_session):
        h, sid = live_session.h, live_session.sid
        _inject_bag_entry(h.registry.get(sid), capability_id=SCA,
                          execution_ref="EXEC-FORGED-2", attempt_id="ATT-FORGED-2",
                          record_refs=())

        assessment = _assess(h, sid, live_session.registry, GEN_SCA)

        assert _member(assessment, SCA).non_contributing_reason == REASON_NO_RECORD_EVIDENCE
        assert _member(assessment, SCA).contributes is False

    def test_injected_member_cannot_inflate_a_pack_alongside_a_real_member(
            self, live_session):
        h, sid = live_session.h, live_session.sid
        _inject_bag_entry(h.registry.get(sid), capability_id=SCA,
                          execution_ref="EXEC-FORGED-3", attempt_id="ATT-FORGED-3",
                          record_refs=(f"OBS-FORGED-{live_session.guard.execution_ref}",))

        assessment = _assess(h, sid, live_session.registry, GEN_SCA)

        assert _member(assessment, GEN).contributes is True
        assert _member(assessment, GEN).verified is True
        assert _member(assessment, SCA).contributes is False
        assert assessment.contributing_count == 1
        assert assessment.pack_extent == EXTENT_NONE
        assert assessment.covers_declared_members is False

    def test_injected_finding_count_is_never_summarised_into_the_pack(
            self, live_session):
        h, sid = live_session.h, live_session.sid
        _inject_bag_entry(h.registry.get(sid), capability_id=SCA,
                          execution_ref="EXEC-FORGED-4", attempt_id="ATT-FORGED-4",
                          record_refs=("OBS-NOPE",))

        assessment = _assess(h, sid, live_session.registry, GEN_SCA)

        assert set(assessment.record_ref_union) == set(live_session.guard.record_refs)
        assert not hasattr(assessment, "finding_count")
        assert not hasattr(assessment, "finding_count_total")

    def test_injection_after_the_fact_cannot_discredit_a_real_member(
            self, live_session):
        """A second candidate for a member fails closed rather than picking one."""
        h, sid = live_session.h, live_session.sid
        real_ref = live_session.guard.execution_ref
        _inject_bag_entry(h.registry.get(sid), capability_id=GEN,
                          execution_ref="EXEC-DECOY", attempt_id="ATT-DECOY",
                          record_refs=tuple(live_session.guard.record_refs))

        assessment = _assess(h, sid, live_session.registry, PACK)

        member = _member(assessment, GEN)
        assert member.contributes is False
        assert member.non_contributing_reason == REASON_AMBIGUOUS_MEMBERSHIP
        assert member.execution_ref == ""
        assert real_ref not in assessment.record_ref_union


# ---------------------------------------------------------------------------
# Restart: the durable bag outlives the process-local ordinal counter
# ---------------------------------------------------------------------------

#: Run in a *second interpreter* against an already-persisted session. Reloading
#: the registry in-process cannot stand in for this: the module-level ordinal
#: counter would still be populated from the earlier runs, so the interesting
#: property - that ordering is recovered from durable state alone - would not be
#: exercised at all. A separate process also genuinely begins with an empty
#: counter, with no clearing step standing in for the restart.
_RESTART_IN_SECOND_INTERPRETER = '''
import json, os, sys
from pathlib import Path

sessions_dir, scan_dir, sid, port = sys.argv[1:5]

from config import settings
pathed = dict(settings.PATHS)
pathed["sessions"] = Path(sessions_dir)
settings.PATHS = pathed
settings.SCAN_WORKDIR = Path(scan_dir)
settings.TARGET_ENFORCEMENT = True
settings.FABRIC_CEILING = "SHADOW_IMPORT"
settings.FABRIC_OWNERSHIP = "FABRIC"
settings.ALLOWED_TARGETS = ["127.0.0.1:" + port]

from aegis.fabric import capability_app as conduit
from aegis.fabric import scope_ledger as sl
from aegis.observability.trace import reset_session_id, set_session_id
from aegis.web.driver import Registry

registry = Registry()
session = registry.get(sid)
if session is None:
    print("@@RESULT@@" + json.dumps({"error": "session did not survive persistence"}))
    raise SystemExit(1)

key = conduit.CAPABILITY_ATTEMPTS_KEY
before = session.session_data(key)
# Nothing has run in this interpreter, so the process-local counter is empty.
# This is the whole point: ordering has to come from the bag.
counters_at_start = dict(conduit._ATTEMPT_ORDINALS)

# The supported attachment path, exactly as Session.start() uses it: it registers
# the writer (emit_data) and the reader (session_data) as one hook, so the retry
# both writes its outcome and reads the history it must continue.
session.attach_ui()
token = set_session_id(sid)
try:
    result = conduit.run_capability(
        sl.OPERATION_ID, "scope-ledger", in_scope_roots=("example.com",))
finally:
    reset_session_id(token)

after = session.session_data(key)
print("@@RESULT@@" + json.dumps({
    "pid": os.getpid(),
    "counters_at_start": counters_at_start,
    "ordinals_before": sorted(e["attempt_ordinal"] for e in before.values()),
    "ordinal": result.finished_event_payload["attempt_ordinal"],
    "attempt_id": result.execution_attempt_id,
    "execution_ref": result.execution_ref,
    "terminal_state": result.terminal_state,
    "history_after": sorted(e["attempt_ordinal"] for e in after.values()),
    "attempt_ids_after": sorted(after.keys()),
}))
'''


def _second_interpreter(payload):
    """Run the restart child, returning its parsed ``@@RESULT@@`` payload."""
    proc = subprocess.run(
        [sys.executable, "-c", _RESTART_IN_SECOND_INTERPRETER, *payload],
        capture_output=True, text=True, cwd=str(Path(__file__).resolve().parents[1]),
        timeout=600)
    assert proc.returncode == 0, (
        f"second interpreter failed\n--- stdout ---\n{proc.stdout[-3000:]}"
        f"\n--- stderr ---\n{proc.stderr[-3000:]}")
    marker = "@@RESULT@@"
    assert marker in proc.stdout, f"no result marker in:\n{proc.stdout[-3000:]}"
    line = next(ln for ln in proc.stdout.splitlines() if ln.startswith(marker))
    return json.loads(line[len(marker):])


class TestRestartKeepsOrdinalsMonotonic:
    def test_a_second_interpreter_continues_the_ordinal_sequence(
            self, harness, loopback, monkeypatch):
        """The reported defect, proven against a genuinely separate process.

        Nothing is cleared by hand here: the child interpreter has never run a
        capability, so its ordinal counter is empty because the process is new,
        and the retry can only be numbered correctly by recovering the floor from
        the persisted bag. That is the property the in-process reload cannot show.
        """
        url, port, _srv = loopback
        monkeypatch.setattr(settings, "ALLOWED_TARGETS", [f"127.0.0.1:{port}"])
        sid = _create_session(harness, url)

        with _parked(harness, sid):
            first = _raw_gen()
            second = _raw_gen()
        assert [first.finished_event_payload["attempt_ordinal"],
                second.finished_event_payload["attempt_ordinal"]] == [1, 2]
        assert harness.registry.persist(sid) is True

        got = _second_interpreter((
            str(settings.PATHS["sessions"]), str(settings.SCAN_WORKDIR),
            sid, str(port)))

        assert got.get("error") is None, got
        assert got["pid"] != os.getpid(), "must be a separate process"
        assert got["counters_at_start"] == {}, \
            "the child began with no ordinal counter, as a restart would"
        assert got["ordinals_before"] == [1, 2], "history survived persistence"

        assert got["execution_ref"] == first.execution_ref, \
            "still the same semantic execution after a restart"
        assert got["ordinal"] == 3, \
            "the ordinal continues past the history recovered from disk"
        assert got["history_after"] == [1, 2, 3], "no history entry was overwritten"
        assert len(set(got["attempt_ids_after"])) == 3
        assert got["attempt_id"] not in {first.execution_attempt_id,
                                         second.execution_attempt_id}

    def test_a_reloaded_session_recovers_the_floor_and_selects_the_retry(
            self, harness, loopback, pack_registry, monkeypatch):
        """In-process reload: history and pack selection across a reloaded bag.

        This is persistence and reload behaviour, **not** process-restart
        coverage - the same interpreter is still running, which is why the counter
        is cleared explicitly here and why the separate-interpreter case above
        exists. What it does add is the pack's view after a reload, which the child
        process does not exercise.
        """
        from aegis.fabric import capability_app as conduit
        from aegis.web.driver import Registry

        url, port, _srv = loopback
        monkeypatch.setattr(settings, "ALLOWED_TARGETS", [f"127.0.0.1:{port}"])
        sid = _create_session(harness, url)

        with _parked(harness, sid):
            first = _raw_gen()
            second = _raw_gen()
        before = harness.registry.get(sid)
        assert len(_attempts(harness, sid)) == 2

        assert harness.registry.persist(sid) is True
        restored = Registry().get(sid)
        assert restored is not None, "persisted attempt history must survive a reload"
        assert restored is not before, "a reloaded session is a new instance"
        assert len(restored.data["capability_attempts"]) == 2

        conduit._ATTEMPT_ORDINALS.clear()

        restored.attach_ui()
        token = set_session_id(sid)
        try:
            third = _raw_gen()
        finally:
            reset_session_id(token)

        assert third.execution_ref == first.execution_ref
        assert third.finished_event_payload["attempt_ordinal"] == 3

        history = restored.session_data("capability_attempts")
        assert len(history) == 3
        assert len({first.execution_attempt_id, second.execution_attempt_id,
                    third.execution_attempt_id}) == 3
        assert [e["attempt_ordinal"] for e in history.values()] == [1, 2, 3]

        assessment = assess_pack_for_session(
            PACK, session_ref=f"session:{sid}", session=restored,
            registry=pack_registry)

        member = _member(assessment, GEN)
        assert member.contributes is True
        assert member.execution_ref == third.execution_ref


    def test_the_restored_floor_is_scoped_to_one_execution(self, harness,
                                                           loopback,
                                                           monkeypatch):
        """Another execution's history must not push this execution's ordinal up.

        The ordinal is monotonic *per* ``execution_ref``, so recovering the floor
        from the whole bag rather than from one execution's attempts would inflate
        it: with the scope guard at ordinals 1-2 and api-surface at 1, a
        bag-wide floor would number the next api-surface attempt 3.
        """
        from aegis.fabric import capability_app as conduit
        from aegis.web.driver import Registry

        url, port, _srv = loopback
        monkeypatch.setattr(settings, "ALLOWED_TARGETS", [f"127.0.0.1:{port}"])
        sid = _create_session(harness, url)

        with _parked(harness, sid):
            gen_a = _raw_gen()
            gen_b = _raw_gen()
            net_a = _raw_net(monkeypatch)
        assert [gen_a.finished_event_payload["attempt_ordinal"],
                gen_b.finished_event_payload["attempt_ordinal"],
                net_a.finished_event_payload["attempt_ordinal"]] == [1, 2, 1]

        assert harness.registry.persist(sid) is True
        restored = Registry().get(sid)
        assert len(restored.data["capability_attempts"]) == 3
        conduit._ATTEMPT_ORDINALS.clear()

        restored.attach_ui()
        token = set_session_id(sid)
        try:
            net_b = _raw_net(monkeypatch)
        finally:
            reset_session_id(token)

        assert net_b.execution_ref == net_a.execution_ref
        assert net_b.finished_event_payload["attempt_ordinal"] == 2, \
            "api-surface continues its own sequence, not the scope guard's"

        history = restored.session_data("capability_attempts")
        assert len(history) == 4
        ordinals = sorted(e["attempt_ordinal"] for e in history.values()
                          if e["execution_ref"] == net_a.execution_ref)
        assert ordinals == [1, 2]

    def test_a_forked_ordinal_sequence_fails_closed(self, live_session):
        """Two attempts at one ordinal is not a tie to break (E8).

        Unreachable while the durable floor holds. It exists so that if the floor
        is ever lost, the result is an explicit refusal instead of whichever
        attempt happened to be read last.
        """
        from aegis.fabric.security_pack_app import _select_attempts
        from aegis.fabric.security_pack_app import REASON_UNORDERED_ATTEMPTS

        ref = "fabric-execution:restart"
        base = {"execution_ref": ref, "capability_id": GEN,
                "terminal_state": STATE_COMPLETED, "completion_extent": EXTENT_FULL}
        forked = {
            "ATT-A": {**base, "execution_attempt_id": "ATT-A", "attempt_ordinal": 1},
            "ATT-B": {**base, "execution_attempt_id": "ATT-B", "attempt_ordinal": 1},
        }

        selected, unordered = _select_attempts(forked)

        assert selected == {}, "a forked sequence must not resolve to one attempt"
        assert unordered[GEN] == REASON_UNORDERED_ATTEMPTS


# ---------------------------------------------------------------------------
# AC-45: another session's records earn nothing
# ---------------------------------------------------------------------------

class TestAC45ForeignSessionRecordsEarnNothing:
    def test_record_from_another_sessions_store_earns_nothing(
            self, harness, loopback, pack_registry, monkeypatch):
        url, port, _srv = loopback
        monkeypatch.setattr(settings, "ALLOWED_TARGETS", [f"127.0.0.1:{port}"])

        # A real record, genuinely produced - but it belongs to session B.
        sid_b = _create_session(harness, url)
        guard_b = _run_gen(harness, sid_b)
        assert guard_b.record_refs

        # Session A never ran anything; it merely claims B's work. It needs a
        # different target, because Registry.create reuses an active session for
        # the same target and owner - asking for the same URL here would hand
        # back B's sid and quietly turn this into a same-session test.
        sid_a = _create_session(harness, url + "second-target")
        assert sid_a != sid_b

        _inject_bag_entry(harness.registry.get(sid_a), capability_id=GEN,
                          execution_ref="EXEC-STOLEN", attempt_id="ATT-STOLEN",
                          record_refs=tuple(guard_b.record_refs))

        bag = _attempts(harness, sid_a)
        assert [e.get("capability_id") for e in bag.values()] == [GEN], (
            "the stolen-record case must have exactly one candidate")

        assessment = _assess(harness, sid_a, pack_registry, GEN_SCA)

        stolen = _member(assessment, GEN)
        assert stolen.contributes is False
        assert stolen.verified is False
        assert stolen.non_contributing_reason == REASON_RECORD_UNRESOLVED
        assert stolen.record_refs == ()
        assert assessment.contributing_count == 0
        assert assessment.pack_extent == EXTENT_NONE

    def test_foreign_record_inside_this_sessions_store_raises_cross_session_error(
            self, live_session):
        """Cross-session laundering against the trusted loader must not be readable.

        The store file claims this session; the record inside it claims another.
        """
        h, sid = live_session.h, live_session.sid
        borrowed = live_session.guard.record_refs[0]

        store_path = Path(_session_store_path(f"session:{sid}"))
        payload = json.loads(store_path.read_text(encoding="utf-8"))
        payload["records"][borrowed]["session_ref"] = OTHER_SESSION
        store_path.write_text(json.dumps(payload), encoding="utf-8")

        _inject_bag_entry(h.registry.get(sid), capability_id=GEN,
                          execution_ref=live_session.guard.execution_ref,
                          attempt_id=live_session.guard.execution_attempt_id,
                          record_refs=(borrowed,))

        with pytest.raises(CrossSessionError):
            _assess(h, sid, live_session.registry, GEN_SCA)

    def test_the_store_the_pack_reads_is_the_conduits_own_store(self, live_session):
        h, sid = live_session.h, live_session.sid
        store_path = Path(_session_store_path(f"session:{sid}"))
        assert store_path.exists(), "conduit must have written the session store"

        store = RecordStore(session_ref=f"session:{sid}", store_path=store_path)
        record = store.get(live_session.guard.record_refs[0])
        assert record is not None
        assert record.capability_id == GEN
        assert record.session_ref == f"session:{sid}"

        foreign = RecordStore(session_ref=OTHER_SESSION, store_path=store_path)
        with pytest.raises(CrossSessionError):
            foreign.put(record)


# ---------------------------------------------------------------------------
# AC-42: the session must own the identity being assessed
# ---------------------------------------------------------------------------

class TestAC42SessionIdentityIsBound:
    def test_session_may_not_assess_another_sessions_identity(self, live_session):
        with pytest.raises(PackSessionError):
            assess_pack_for_session(
                PACK,
                session_ref=OTHER_SESSION,
                session=live_session.h.registry.get(live_session.sid),
                registry=live_session.registry,
            )

    def test_a_bare_session_id_is_not_a_session_identity(self, live_session):
        sid = live_session.sid
        with pytest.raises(PackSessionError):
            assess_pack_for_session(
                PACK,
                session_ref=sid,
                session=live_session.h.registry.get(sid),
                registry=live_session.registry,
            )

    def test_a_foreign_identity_is_refused_before_any_evidence_is_read(
            self, live_session):
        """The check is on identity, not on whether the evidence happens to fit."""
        with pytest.raises(PackSessionError) as excinfo:
            assess_pack_for_session(
                PACK,
                session_ref=OTHER_SESSION,
                session=live_session.h.registry.get(live_session.sid),
                registry=live_session.registry,
            )
        assert "cannot own" in str(excinfo.value)


# ---------------------------------------------------------------------------
# AC-39 / AC-46: verification is not optional, and the modes stay separate
# ---------------------------------------------------------------------------

class TestAC39AndAC46Separation:
    def test_entry_point_signature_forbids_supplied_evidence(self):
        params = inspect.signature(assess_pack_for_session).parameters
        assert set(params) == {"spec", "session_ref", "session", "registry"}
        for forbidden in ("capability_runs", "record_store", "execution_refs",
                          "require_verified", "outcomes", "resolved"):
            assert forbidden not in params, forbidden

    def test_entry_point_cannot_be_told_to_skip_verification(self):
        params = inspect.signature(assess_pack_for_session).parameters
        assert "require_verified" not in params
        with pytest.raises(TypeError):
            assess_pack_for_session(PACK, session_ref="session:x", session=None,
                                    registry=None, require_verified=False)

    def test_verification_gate_is_defence_in_depth_here(self, live_session):
        """Honest limit of this slice's evidence, asserted rather than glossed.

        ``resolve_pack_outcomes`` returns either ``verified=True`` with an outcome
        or no outcome at all, so every outcome reaching ``assess_pack`` from this
        entry point is already verified. ``require_verified=True`` is therefore
        defence in depth, not the mechanism doing the work: flipping it to False
        changes no result in these tests. The refusals that *are* load-bearing are
        store resolution and the ambiguity rule, both covered here.
        """
        h, sid = live_session.h, live_session.sid
        store = RecordStore(session_ref=f"session:{sid}",
                            store_path=_session_store_path(f"session:{sid}"))
        resolution = resolve_pack_outcomes(
            PACK,
            session_ref=f"session:{sid}",
            execution_refs={GEN: live_session.guard.execution_ref},
            capability_runs=_bag(h, sid),
            record_store=store,
        )

        assert all(r.outcome is None or r.verified for r in resolution.values())
        outcomes, reasons = outcomes_and_reasons(resolution)
        assert set(outcomes) == {GEN}
        assert GEN not in reasons

    def test_a_genuine_run_whose_record_vanished_scores_zero_not_partial(
            self, live_session):
        """Real bag entry, absent store: the store is genuinely read, not assumed."""
        h, sid = live_session.h, live_session.sid
        assert live_session.guard.record_refs
        Path(_session_store_path(f"session:{sid}")).unlink()

        assessment = _assess(h, sid, live_session.registry, GEN_SCA)

        member = _member(assessment, GEN)
        assert member.contributes is False
        assert member.verified is False
        assert member.non_contributing_reason == REASON_RECORD_UNRESOLVED
        assert assessment.contributing_count == 0
        assert assessment.pack_extent == EXTENT_NONE

    def test_pure_module_default_is_untouched_by_the_app_boundary(self, pack_registry):
        """P15-01 semantics survive: unverified supplied outcomes still aggregate.

        This is exactly what the application boundary exists to prevent, so it
        must remain reachable in the pure module and only there.
        """
        outcomes = [
            MemberOutcome(capability_id=cap,
                          terminal_state=STATE_COMPLETED,
                          completion_extent=EXTENT_FULL,
                          record_refs=(f"OBS-UNVERIFIED-{cap}",))
            for cap in (GEN, NET)
        ]
        assessment = assess_pack(PACK, outcomes, registry=pack_registry)

        assert assessment.pack_extent == EXTENT_FULL
        assert assessment.covers_declared_members is True
        assert all(m.verified is False for m in assessment.members)

    def test_pure_module_does_not_import_the_session_or_web_layer(self):
        src = Path(sp_mod.__file__).read_text(encoding="utf-8")
        assert "aegis.web" not in src
        assert "security_pack_app" not in src
        assert "_session_store_path" not in src

    def test_app_module_reads_the_bag_through_the_filtered_snapshot(self):
        """AC-37: the filtered HTTP-facing view, never ``session.data`` directly.

        Checked on the AST, not on raw text: the module's prose legitimately
        mentions ``session.data`` when explaining why it is avoided.
        """
        tree = ast.parse(Path(app_mod.__file__).read_text(encoding="utf-8"))
        direct_reads = [n for n in ast.walk(tree)
                        if isinstance(n, ast.Attribute) and n.attr == "data"
                        and isinstance(n.value, ast.Name)
                        and n.value.id == "session"]
        assert direct_reads == []
        assert "snapshot(" in Path(app_mod.__file__).read_text(encoding="utf-8")

    def test_app_module_delegates_extent_rather_than_recomputing_it(self):
        src = Path(app_mod.__file__).read_text(encoding="utf-8")
        assert "assess_pack(" in src
        assert "pack_extent" not in src
        assert "weakest" not in src.lower()


# ---------------------------------------------------------------------------
# AC-47: the pack boundary adds no authorization surface
# ---------------------------------------------------------------------------

_AUTH_WORDS = ("authorize", "authorise", "permission", "privilege", "grant",
               "permit", "token", "credential", "secret", "consent")


class TestAC47NoAuthorizationSurface:
    def test_entry_point_exposes_no_authorization_api(self):
        public = [n for n in dir(app_mod) if not n.startswith("_")]
        offenders = [n for n in public
                     if any(w in n.lower() for w in _AUTH_WORDS)]
        assert offenders == []

    def test_session_claim_record_carries_no_authorization_fields(self, live_session):
        h, sid = live_session.h, live_session.sid

        record = pack_claim_record(_assess(h, sid, live_session.registry, GEN_SCA))

        offenders = [k for k in record if any(w in k.lower() for w in _AUTH_WORDS)]
        assert offenders == []
        assert record["claim_source"] == "SESSION"
        assert record["verified_members"] == 1
        assert record["contributing_count"] == 1

    def test_pure_projection_is_identical_apart_from_the_source_marker(
            self, live_session):
        h, sid = live_session.h, live_session.sid

        assessment = _assess(h, sid, live_session.registry, GEN_SCA)
        session_record = pack_claim_record(assessment)
        pure_record = security_pack_int_record(assessment)

        stripped = dict(session_record)
        assert stripped.pop("claim_source") == "SESSION"
        assert stripped.pop("verified_members") == 1
        assert stripped == pure_record


# ---------------------------------------------------------------------------
# P15-05: the durable pack assessment record
# ---------------------------------------------------------------------------

class TestP1505DurablePackRecord:
    """Persisting the verified assessment, reusing the P15-04 identity and the store.

    Every test goes through the real session and the real entry point; none hand-
    builds the assessment the persistence path sees.
    """

    def _store(self, sid):
        return RecordStore(
            session_ref=f"session:{sid}",
            store_path=_session_store_path(f"session:{sid}"),
        )

    def _persist(self, live_session, spec=PACK):
        return record_pack_assessment(
            spec,
            session_ref=f"session:{live_session.sid}",
            session=live_session.h.registry.get(live_session.sid),
            registry=live_session.registry,
        )

    def test_a_verified_assessment_is_persisted_durably(self, live_session):
        outcome = self._persist(live_session)

        assert outcome.write_status == WRITE_STATUS_WRITTEN
        assert outcome.observation_id.startswith("fabric-observation:")
        assert outcome.assessment.contributing_count == 1

        # Reopened from disk, not the in-memory store the write used (FX-040).
        record = self._store(live_session.sid).get(outcome.observation_id)
        assert record is not None, "the durable record must survive a reload"
        assert record.session_ref == f"session:{live_session.sid}"
        assert record.commitment == RECORD_COMMITMENT_DURABLE
        assert record.record_class == CLASS_TARGET_OBSERVATION
        assert record.record_kind == KIND_POSITIVE
        assert record.derivation_rule_id == PACK_ASSESSMENT_DERIVATION_RULE_ID
        assert record.evidence_refs, "a durable claim must cite evidence"

    def test_a_replay_is_an_idempotent_noop(self, live_session):
        first = self._persist(live_session)
        second = self._persist(live_session)

        assert first.observation_id == second.observation_id
        assert first.write_status == WRITE_STATUS_WRITTEN
        assert second.write_status == WRITE_STATUS_IDEMPOTENT_NOOP

    def test_no_evidence_no_durable_record(self, live_session):
        """A pack whose members never ran has no evidence-bearing claim to persist."""
        empty = PackSpec(pack_id="PACK-NOTHING-RAN", pack_name="Nothing ran",
                         member_capability_ids=(NET, SCA))
        outcome = record_pack_assessment(
            empty,
            session_ref=f"session:{live_session.sid}",
            session=live_session.h.registry.get(live_session.sid),
            registry=live_session.registry,
        )

        assert outcome.write_status == NO_DURABLE_CLAIM
        assert outcome.observation_id is None
        assert outcome.assessment.contributing_count == 0
        written = [r for r in self._store(live_session.sid).records()
                   if r.derivation_rule_id == PACK_ASSESSMENT_DERIVATION_RULE_ID]
        assert written == [], "nothing evidence-bearing was persisted"

    def test_the_record_cannot_cross_a_session(self, live_session):
        assessment = _assess(live_session.h, live_session.sid,
                             live_session.registry, PACK)
        foreign = build_pack_assessment_record(assessment, session_ref=OTHER_SESSION)

        with pytest.raises(CrossSessionError):
            self._store(live_session.sid).put(foreign)

    def test_the_builder_refuses_unverified_credit(self, pack_registry):
        """Defense in depth: the pure builder will not persist unverified credit."""
        fabricated = [
            MemberOutcome(capability_id=capability_id, terminal_state=STATE_COMPLETED,
                          completion_extent=EXTENT_FULL, provider_started=True,
                          provider_interacted_with_target=True,
                          record_refs=(f"made-up-{capability_id}",),
                          finding_count=99, engine_status="completed")
            for capability_id in (GEN, NET)
        ]
        assessment = assess_pack(PACK, fabricated, registry=pack_registry,
                                 require_verified=False)
        assert durable_claim_available(assessment) is True
        assert all(m.verified is False for m in assessment.members)

        with pytest.raises(PackRecordError):
            build_pack_assessment_record(assessment, session_ref="session:x")

    def test_identity_is_content_derived_and_follows_new_attempts(
            self, harness, loopback, pack_registry, monkeypatch):
        url, port, _srv = loopback
        monkeypatch.setattr(settings, "ALLOWED_TARGETS", [f"127.0.0.1:{port}"])
        sid = _create_session(harness, url)
        session = harness.registry.get(sid)

        with _parked(harness, sid):
            _raw_gen()
            after_one = assess_pack_for_session(
                PACK, session_ref=f"session:{sid}", session=session,
                registry=pack_registry)
            _raw_gen()
            after_two = assess_pack_for_session(
                PACK, session_ref=f"session:{sid}", session=session,
                registry=pack_registry)

        ref = f"session:{sid}"
        # Deterministic for the same content...
        assert composition_identity(after_one, session_ref=ref) == \
            composition_identity(after_one, session_ref=ref)
        one = build_pack_assessment_record(after_one, session_ref=ref)
        two = build_pack_assessment_record(after_two, session_ref=ref)
        # ...and a new attempt is a different composition identity, because the
        # P15-04 attempt id it is built from changed.
        assert one.observation_id != two.observation_id
        assert _member(after_one, GEN).execution_attempt_id != \
            _member(after_two, GEN).execution_attempt_id

    def test_payload_preserves_per_member_honesty(self, live_session):
        outcome = self._persist(live_session)
        record = build_pack_assessment_record(
            outcome.assessment, session_ref=f"session:{live_session.sid}")
        payload = record.semantic_payload

        assert payload["record_type"] == PACK_ASSESSMENT_RECORD_TYPE
        assert "finding_count" not in payload, "no flattened pack-level count"
        members = {m["capability_id"]: m for m in payload["members"]}
        assert members[GEN]["verified"] is True
        assert members[GEN]["contributes"] is True
        assert members[NET]["contributes"] is False
        assert {n["capability_id"]: n["reason"]
                for n in payload["non_contributing"]} == {NET: REASON_MISSING_RESULT}
        assert record.partial_flag is True
        assert any(lim.startswith(NET + ":") for lim in record.limitations)

    def test_the_durable_claim_never_renders_as_a_finding_or_rank_input(
            self, live_session):
        """The record shape is not the boundary; the read-time predicates are.

        A ``TARGET_OBSERVATION`` + ``POSITIVE`` durable record is finding-eligible
        by class, and the persistence slice adds no new finding, no rankable source
        evidence and no re-correlatable input on its own. Every consumer must
        exclude it by its derivation identity, not by an incidental absent
        canonical identity - so this asserts the exclusions by design and checks
        the evidence it carries is preserved, not stripped.
        """
        outcome = self._persist(live_session)
        record = self._store(live_session.sid).get(outcome.observation_id)
        assert record is not None

        # Class-level eligibility is exactly why the derivation guard is required.
        assert finding_eligible(record) is True
        assert is_fabric_decision_record(record) is True
        assert render_as_security_finding(record) is False, \
            "a pack assessment is a derived composition, never a new finding"
        assert source_finding(record) is False, \
            "a pack assessment must not feed risk ranking as source evidence"

        # Correlation must exclude it by derivation identity, not because its
        # payload happens to lack a canonical identity.
        eligible, reason = correlation_mod._correlation_eligible(
            record, f"session:{live_session.sid}")
        assert eligible is False
        assert reason == "security_pack_assessment", reason

        # The exclusion must not cost the member evidence it is meant to preserve.
        assert record.evidence_refs, "the members' record evidence must survive"
        assert record.input_refs, "the members' attempt identities must survive"

    def test_entry_point_adds_no_power(self):
        import inspect

        params = set(inspect.signature(record_pack_assessment).parameters)
        assert not (params & {"authorization", "authz", "grant", "consent",
                              "scope", "envelope", "store", "record_store",
                              "store_path", "path"})

        # Checked on the AST, not raw text: the module's prose legitimately names
        # ``require_verified=False`` when explaining why the application path must
        # never use it. Delegation to the pure ``assess_pack`` is expected; what must
        # never happen is reaching it with the permissive default.
        tree = ast.parse(Path(app_mod.__file__).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
                    and node.func.id == "assess_pack":
                verified = {kw.arg: kw.value for kw in node.keywords}
                assert "require_verified" in verified, \
                    "assess_pack must be called with an explicit require_verified"
                assert isinstance(verified["require_verified"], ast.Constant) \
                    and verified["require_verified"].value is True, \
                    "the application path must assess as verified"
        puts = [n for n in ast.walk(tree)
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                and n.func.attr == "put"]
        assert puts, "the durable write must call store.put"

    def test_record_module_imports_no_execution_or_authorization_primitive(self):
        tree = ast.parse(Path(record_mod.__file__).read_text(encoding="utf-8"))
        modules = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                modules.extend(a.name for a in node.names)
            elif isinstance(node, ast.ImportFrom):
                modules.append(node.module or "")
        joined = " ".join(modules)
        for forbidden in ("capability_app", "gate", "execution", "resolve",
                          "provider", "authorization", "consent", "subprocess",
                          "socket", "http", "requests"):
            assert forbidden not in joined, f"{forbidden!r} leaked into the record module"


# ---------------------------------------------------------------------------
# P15-06: the session-scoped read-only pack assessment endpoint
# ---------------------------------------------------------------------------

PACK_ROUTE = "/api/sessions/{sid}/packs/assessment"

#: The endpoint's own client-safe keys must never be authorization-bearing.
_ENDPOINT_AUTH_WORDS = ("auth", "grant", "consent", "scope", "envelope")


def _post_assessment(h, sid, *, pack_id="PACK-ENDPOINT",
                     pack_name="Endpoint pack", members=(GEN, NET),
                     headers=None):
    return h.client.post(
        PACK_ROUTE.format(sid=sid),
        json={"pack_id": pack_id, "pack_name": pack_name,
              "member_capability_ids": list(members)},
        headers=headers,
    )


def _pack_records(h, sid):
    """Durable pack-assessment records in the session's own store, read off disk."""
    path = Path(_session_store_path(f"session:{sid}"))
    if not path.exists():
        return []
    payload = json.loads(path.read_text(encoding="utf-8"))
    return [rec for rec in payload.get("records", {}).values()
            if rec.get("derivation_rule_id") == PACK_ASSESSMENT_DERIVATION_RULE_ID]


class TestP1506PackReadEndpoint:
    """The endpoint surfaces a verified claim; it does not execute or persist."""

    def test_a_verified_session_gets_an_honest_claim(self, live_session):
        h, sid = live_session.h, live_session.sid

        resp = _post_assessment(h, sid)

        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["claim_source"] == "SESSION"
        assert body["pack_id"] == "PACK-ENDPOINT"
        assert body["composition_version"] == sp_mod.PACK_COMPOSITION_VERSION
        assert body["verified_members"] == 1
        assert body["contributing_count"] == 1
        assert body["pack_extent"] == EXTENT_NONE, "the weakest member sets the ceiling"
        assert body["covers_declared_members"] is False
        assert body["non_contributing"] == [
            {"capability_id": NET, "reason": REASON_MISSING_RESULT}]

        members = {m["capability_id"]: m for m in body["members"]}
        assert members[GEN]["verified"] is True
        assert members[GEN]["domain"] == sl.DOMAIN
        assert members[GEN]["contributes"] is True
        assert members[NET]["verified"] is False
        assert members[NET]["non_contributing_reason"] == REASON_MISSING_RESULT

        offenders = [k for k in body
                     if any(w in k.lower() for w in _ENDPOINT_AUTH_WORDS)]
        assert offenders == [], "the projection carries no authorization key"

    def test_the_endpoint_executes_nothing_and_writes_nothing(self, live_session):
        h, sid = live_session.h, live_session.sid
        bag_before = dict(_bag(h, sid))
        attempts_before = dict(_attempts(h, sid))
        store_before = _store_capabilities(h, sid)
        records_before = _pack_records(h, sid)

        resp = _post_assessment(h, sid)

        assert resp.status_code == 200, resp.text
        assert dict(_bag(h, sid)) == bag_before, "no capability was run"
        assert dict(_attempts(h, sid)) == attempts_before
        assert _store_capabilities(h, sid) == store_before, "no record was written"
        assert _pack_records(h, sid) == records_before, "the P15-05 writer was not reached"

    def test_an_unknown_capability_is_a_400_with_reasons(self, live_session):
        h, sid = live_session.h, live_session.sid

        resp = _post_assessment(h, sid, members=(GEN, "CAP-DOES-NOT-EXIST"))

        assert resp.status_code == 400, resp.text
        reasons = resp.json()["detail"]["reasons"]
        assert "unknown capability: CAP-DOES-NOT-EXIST" in reasons, reasons

    def test_a_single_member_pack_is_rejected(self, live_session):
        h, sid = live_session.h, live_session.sid

        resp = _post_assessment(h, sid, members=(GEN,))

        assert resp.status_code == 400, resp.text
        reasons = resp.json()["detail"]["reasons"]
        assert any(">=2" in r for r in reasons), reasons

    def test_an_unknown_session_is_404(self, harness):
        resp = _post_assessment(harness, "no-such-session")
        assert resp.status_code == 404, resp.text

    def test_ownership_is_enforced_and_reveals_no_existence(self, harness, loopback,
                                                            monkeypatch,
                                                            tenancy_memberships):
        """The endpoint resolves the session through the ownership-enforcing path.

        Under enforcement a non-owner must get the SAME 404 a nonexistent session
        gets: the endpoint must not become a sid-existence oracle for pack claims,
        and must not resolve a session by id alone.
        """
        url, port, _srv = loopback
        monkeypatch.setattr(settings, "ALLOWED_TARGETS", [f"127.0.0.1:{port}"])
        monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
        monkeypatch.setattr(settings, "API_KEYS", ["key-a", "key-b"])
        # Both authenticated keys hold active tenancy membership; ownership still enforces 404.
        tenancy_memberships.seed("key-a", "key-b")
        owner = {"authorization": "Bearer key-a"}
        other = {"authorization": "Bearer key-b"}

        created = harness.client.post("/api/sessions", json={"target": url},
                                      headers=owner)
        assert created.status_code == 200, created.text
        sid = created.json()["sid"]

        # The owner gets a real claim, so the session demonstrably exists and is
        # readable - the 404 below is about ownership, not about a missing session.
        owned = _post_assessment(harness, sid, headers=owner)
        assert owned.status_code == 200, owned.text
        assert owned.json()["pack_id"] == "PACK-ENDPOINT"

        denied = _post_assessment(harness, sid, headers=other)
        missing = _post_assessment(harness, "0" * 32, headers=other)
        assert denied.status_code == 404, denied.text
        assert missing.status_code == 404, missing.text
        assert denied.json() == missing.json(), \
            "a foreign session must be indistinguishable from a missing one"

    def test_domains_are_registry_derived_not_request_supplied(self, live_session):
        # The request model cannot carry a domain; a member's domain is derived
        # from its registered contract (P15-01 AC-02).
        fields = set(PackAssessmentRequest.model_fields)
        assert fields == {"pack_id", "pack_name", "member_capability_ids"}
        assert "domain" not in fields

        h, sid = live_session.h, live_session.sid
        body = _post_assessment(h, sid).json()
        members = {m["capability_id"]: m for m in body["members"]}
        assert members[GEN]["domain"] == sl.DOMAIN

    def test_the_route_is_registered(self):
        route = next((r for r in server_mod.app.routes
                      if getattr(r, "path", "") == PACK_ROUTE), None)
        assert route is not None, "the pack assessment route is not registered"
        assert "POST" in route.methods

    def test_the_handler_never_reaches_the_permissive_default(self):
        source = Path(server_mod.__file__).read_text(encoding="utf-8")
        assert "require_verified" not in source, \
            "the endpoint must inherit the verified-only app entry point"
        tree = ast.parse(source)
        pure_calls = [n for n in ast.walk(tree)
                      if isinstance(n, ast.Call)
                      and isinstance(n.func, ast.Name)
                      and n.func.id == "assess_pack"]
        assert pure_calls == [], "the web layer must use assess_pack_for_session"

    def test_the_catalog_is_pure_registration(self):
        source = Path(catalog_mod.__file__).read_text(encoding="utf-8")
        tree = ast.parse(source)
        modules = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                modules.extend(a.name for a in node.names)
            elif isinstance(node, ast.ImportFrom):
                modules.append(node.module or "")
        joined = " ".join(modules)
        for forbidden in ("subprocess", "socket", "requests", "http",
                          "capability_app", "authorization", "consent"):
            assert forbidden not in joined, f"{forbidden!r} leaked into the catalog"
        run_calls = [n for n in ast.walk(tree)
                     if isinstance(n, ast.Attribute) and n.attr.startswith("run_")]
        assert run_calls == [], "the catalog must register contracts, not run engines"

        registry = catalog_mod.build_pack_capability_registry()
        assert registry.get(sl.CAPABILITY_ID).domain == sl.DOMAIN
        assert registry.get(api.CAPABILITY_ID).domain == api.DOMAIN

