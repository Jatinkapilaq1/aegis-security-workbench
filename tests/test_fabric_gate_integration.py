# tests/test_fabric_gate_integration.py
#
# Capability Fabric gate at the real application boundary (`POST /api/sessions` ->
# `Session.start` -> `agent.run` -> `_stage_scan` -> `FabricGate.probe`).
#
# The Fabric gate fires inside the live scan thread; the tests read the probe
# evidence back through the same HTTP surface the dashboard uses
# (`GET /api/sessions/{sid}/events`), then assert honest launch counts.
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from starlette.testclient import TestClient

from config import settings
from aegis.web.server import app


# ---------------------------------------------------------------------------
# Loopback target
# --------------------------------------------------------------------------

class _ProbeHandler(BaseHTTPRequestHandler):
    hits = 0

    def do_GET(self):
        type(self).hits += 1
        body = (b"<html><head><title>gate e2e probe</title></head>"
                b"<body>integration target</body></html>")
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Server", "fabric-gate-int/1.0")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def loopback():
    _ProbeHandler.hits = 0
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _ProbeHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    url = f"http://127.0.0.1:{port}/"
    try:
        yield url, port, srv
    finally:
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------------------
# Agent neutralization: the Fabric gate is the unit under test; the legacy
# engines, recon, reporting and LLM stages are isolated so a scan thread stays
# deterministic and completes without real subprocess launches or network.
# --------------------------------------------------------------------------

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
        return {"probability": 0, "expected_loss": 0, "score": 0,
                "top_risk": None}

    def narrate(self, risk, observations=None):
        return ""


class _PersonasStub:
    PERSONAS = ["ceo"]

    def generate(self, persona, findings, attack_path, risk):
        return ""


class _ReportStub:
    def build(self, target, fingerprint, findings, attack_path, risk,
              narrative, fmt, **kw):
        return f"/tmp/fabric-gate-int.{fmt}"


def _neutralize_agent(monkeypatch, target_box):
    import aegis.agent as agent_mod
    import aegis.ui as ui_mod

    monkeypatch.setattr(
        agent_mod, "_stage_fingerprint",
        lambda target: {"url": target, "title": "", "products": [], "tech": []})
    monkeypatch.setattr(agent_mod, "_stage_deep_scan", lambda *a, **k: [])
    monkeypatch.setattr(agent_mod, "_stage_connect",
                        lambda findings, fingerprint: {"steps": [], "summary": ""})
    monkeypatch.setattr(agent_mod, "_stage_explain", lambda findings: None)
    monkeypatch.setattr(agent_mod, "_stage_fix", lambda *a, **k: None)
    monkeypatch.setattr(agent_mod, "_stage_compliance", lambda *a, **k: None)
    monkeypatch.setattr(agent_mod, "gate", lambda *a, **k: True)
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
        prompt = prompt or ""
        low = prompt.lower()
        if "website link" in low or "paste the website" in low:
            return target_box["url"] or "http://127.0.0.1:1/probe"
        if "format" in low:
            return "pdf"
        return k.get("default") or ""

    monkeypatch.setattr(ui_mod, "ask", _ask)
    monkeypatch.setattr(ui_mod, "confirm", lambda *a, **k: True)
    monkeypatch.setattr(ui_mod, "promo", lambda *a, **k: None)


# ---------------------------------------------------------------------------
# Subprocess launch spy (zero/one/many launch proof)
# --------------------------------------------------------------------------

class _SubprocessSpy:
    def __init__(self, monkeypatch):
        self.calls = []
        real_run = subprocess.run
        real_popen = subprocess.Popen

        def _wrap_run(*a, **k):
            self.calls.append(("run", a))
            return real_run(*a, **k)

        def _wrap_popen(*a, **k):
            self.calls.append(("popen", a))
            return real_popen(*a, **k)

        monkeypatch.setattr(subprocess, "run", _wrap_run)
        monkeypatch.setattr(subprocess, "Popen", _wrap_popen)

    def of_binary(self, exe):
        return [c for c in self.calls
                if c[1] and _argv_exe(c[1][0]) == _argv_exe(exe)]

    def all(self):
        return list(self.calls)


def _argv_exe(arg):
    head = arg[0] if isinstance(arg, (list, tuple)) else arg
    return str(head).replace("\\", "/").lower() if head else ""


# ---------------------------------------------------------------------------
# API harness
# --------------------------------------------------------------------------

@pytest.fixture
def api(monkeypatch, tmp_path):
    sdir = tmp_path / "sessions"
    sdir.mkdir()
    wdir = tmp_path / "scan"
    wdir.mkdir()
    pathed = dict(settings.PATHS)
    pathed["sessions"] = sdir
    monkeypatch.setattr(settings, "PATHS", pathed)
    monkeypatch.setattr(settings, "SCAN_WORKDIR", wdir)
    monkeypatch.setattr(settings, "TARGET_ENFORCEMENT", True)

    from aegis.web.driver import Registry

    monkeypatch.setattr("aegis.web.server.REGISTRY", Registry())

    from aegis.fabric import authority as authority_mod
    from aegis.fabric.authority import LegacyAuthorityIndex
    monkeypatch.setattr(authority_mod, "_index", LegacyAuthorityIndex())

    target_box = {"url": None}
    _neutralize_agent(monkeypatch, target_box)
    spy = _SubprocessSpy(monkeypatch)
    client = TestClient(app)
    return client, spy, target_box


def _allow(monkeypatch, port):
    monkeypatch.setattr(settings, "ALLOWED_TARGETS", [f"127.0.0.1:{port}"])


def _create(client, url, *, box=None, expect_status=200):
    if box is not None:
        box["url"] = url
    resp = client.post("/api/sessions", json={"target": url})
    assert resp.status_code == expect_status, resp.text
    if expect_status != 200:
        return resp
    sid = resp.json()["sid"]
    assert sid
    return _Final(client, sid)


def _wait_snapshot(client, sid, pred, timeout=40.0, interval=0.05, label=""):
    import json

    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        resp = client.get(f"/api/sessions/{sid}/events?since=0")
        assert resp.status_code == 200
        last = resp.json()
        if pred(last):
            return last
        time.sleep(interval)
    try:
        preview = json.dumps(last, default=str)[:1200]
    except Exception:
        preview = last
    raise AssertionError(f"timed out waiting for {label}; last={preview}")


class _Final:
    def __init__(self, client, sid):
        self.client = client
        self.sid = sid

    def stopped(self, timeout=40.0):
        _wait_snapshot(
            self.client, self.sid,
            lambda s: s["state"] not in ("running", "pending"),
            timeout=timeout, label="terminal session state")
        return self

    def fabric_entry(self, timeout=40.0, label="fabric"):
        snap = _wait_snapshot(
            self.client, self.sid,
            lambda s: (s.get("data") or {}).get("fabric"),
            timeout=timeout, label=label)
        fabric = snap["data"]["fabric"]
        assert len(fabric) == 1, list(fabric)
        ref = next(iter(fabric))
        return snap, ref, fabric[ref]


def _engines(snap):
    return (snap.get("data") or {}).get("engines") or {}


def _assert_probe_evidence(snap):
    data = snap.get("data") or {}
    assert "fabric" in data
    assert len(data["fabric"]) == 1
    entry = next(iter(data["fabric"].values()))
    return entry


# ---------------------------------------------------------------------------
# 1. Admission denied at the real boundary: enforcement with an empty
#    allowlist rejects at POST /api/sessions with 403, creates no session,
#    performs no launches, and never manufactures a Fabric event.
# --------------------------------------------------------------------------

def test_api_target_admission_denied_no_session_no_launch(api, loopback):
    client, spy, _ = api
    url, port, srv = loopback
    resp = _create(client, url, expect_status=403)
    assert "refused" in resp.json()["detail"].lower()

    sessions_ok = True
    try:
        from aegis.web.server import REGISTRY
        sessions_ok = len(REGISTRY.sessions) == 0
    except Exception:
        pass
    assert sessions_ok
    assert spy.all() == []


# ---------------------------------------------------------------------------
# 2. Admitted attempt but the fabric configuration is invalid (CEILING ON x
#    SHADOW ownership): the gate records a DENIED terminal, zero provider
#    launches, and an honest denied engine status. The execution mode stays in
#    the frozen vocabulary (AUTHORITATIVE_LEGACY, the run that never engaged
#    Fabric); the INVALID_SHADOW_ON configuration is represented separately as
#    a policy decision/reason, and records/events/projection all agree.
# --------------------------------------------------------------------------

def test_api_invalid_level_shadow_on_denied_zero_launches(
        api, loopback, monkeypatch):
    client, spy, box = api
    url, port, srv = loopback
    _allow(monkeypatch, port)

    monkeypatch.setattr(settings, "FABRIC_CEILING", "ON")
    monkeypatch.setattr(settings, "FABRIC_OWNERSHIP", "SHADOW")

    final = _create(client, url, box=box)
    snap, ref, entry = final.fabric_entry()

    assert entry["probe_status"] == "DENIED", entry
    assert entry["terminal_state"] == "DENIED", entry
    assert entry["completion_extent"] == "NONE"
    assert entry["provider_started"] is False
    assert entry["provider_interacted_with_target"] is False
    assert entry["mode"] == "AUTHORITATIVE_LEGACY", entry
    assert entry["denied"] is True
    assert entry["policy_fact_reason"] == "FABRIC_DISABLED_BY_CEILING"
    assert entry["fabric_disabled_by_ceiling"] is True
    assert _engines(snap).get("httpx") == "denied"

    assert spy.of_binary(settings.PATHS["httpx"]) == []

    finished = (entry.get("finished_event_payload") or {})
    assert finished.get("execution_mode") == entry["mode"]
    assert finished.get("terminal_state") == "DENIED"

    final.stopped()


# ---------------------------------------------------------------------------
# 3. Authoritative fabric parity run through the full API: the real bundled
#    httpx provider executes against the target, evidence is projected into
#    the session data bag (engines + fabric), and the session completes.
# --------------------------------------------------------------------------

def test_api_authoritative_fabric_real_provider_parity(
        api, loopback, monkeypatch):
    client, spy, box = api
    url, port, srv = loopback
    _allow(monkeypatch, port)

    monkeypatch.setattr(settings, "FABRIC_CEILING", "ON")
    monkeypatch.setattr(settings, "FABRIC_OWNERSHIP", "FABRIC")

    final = _create(client, url, box=box)
    snap, ref, entry = final.fabric_entry(timeout=60.0)

    assert entry["probe_status"] == "OBSERVED", entry
    assert entry["terminal_state"] == "COMPLETED", entry
    assert entry["completion_extent"] == "FULL", entry
    assert entry["mode"] == "AUTHORITATIVE_FABRIC"
    assert entry["provider_started"] is True
    assert entry["provider_interacted_with_target"] is True
    assert entry["record_count"] >= 1
    assert entry["event_count"] >= 1
    assert entry["rollback_decision"] == "SUBSEQUENT_EXECUTION_ONLY"

    finished = (entry.get("finished_event_payload") or {})
    assert finished.get("terminal_state") == "COMPLETED"
    assert finished.get("completion_extent") == "FULL"

    assert _engines(snap).get("httpx") == "completed"

    exe = settings.PATHS["httpx"]
    launched = spy.of_binary(exe)
    assert len(launched) >= 1, launched
    assert _ProbeHandler.hits >= 1

    final.stopped()


# ---------------------------------------------------------------------------
# 4. SHADOW_IMPORT fabric ownership: the gate holds the import (no
#    authoritative legacy artifacts were supplied this attempt) -> ZERO
#    provider launches, honest withheld status, completed lifecycle.
# --------------------------------------------------------------------------

def test_api_shadow_import_held_zero_launches(api, loopback, monkeypatch):
    client, spy, box = api
    url, port, srv = loopback
    _allow(monkeypatch, port)

    monkeypatch.setattr(settings, "FABRIC_CEILING", "SHADOW_IMPORT")
    monkeypatch.setattr(settings, "FABRIC_OWNERSHIP", "FABRIC")

    final = _create(client, url, box=box)
    snap, ref, entry = final.fabric_entry()

    assert entry["probe_status"] == "UNAVAILABLE", entry
    assert entry["terminal_state"] == "UNAVAILABLE", entry
    assert entry["completion_extent"] == "NONE"
    assert entry["provider_started"] is False
    assert entry["provider_interacted_with_target"] is False
    assert entry["mode"] == "SHADOW_IMPORT"
    assert _engines(snap).get("httpx") == "withheld"

    assert spy.of_binary(settings.PATHS["httpx"]) == []

    final.stopped()


# ---------------------------------------------------------------------------
# 5. A separated, separately-authorized fabric parity run is a distinct
#    execution: distinct sid, distinct execution ref, distinct probe record,
#    rollback decision projected per attempt.
# --------------------------------------------------------------------------

def test_second_parity_run_distinct_and_sequential(api, loopback, monkeypatch):
    client, spy, box = api
    url, port, srv = loopback
    _allow(monkeypatch, port)

    monkeypatch.setattr(settings, "FABRIC_CEILING", "ON")
    monkeypatch.setattr(settings, "FABRIC_OWNERSHIP", "FABRIC")

    first = _create(client, url, box=box)
    snap1, ref1, entry1 = first.fabric_entry(timeout=60.0)
    first.stopped()

    # a new admitted session for the same target is created once the first
    # completes; the two runs must carry distinct execution refs and record
    # the same rollback decision (subsequent-execution-only, per attempt).
    second = _create(client, url, box=box)
    snap2, ref2, entry2 = second.fabric_entry(timeout=60.0)

    assert second.sid != first.sid
    assert ref2 != ref1
    assert entry2["rollback_decision"] == "SUBSEQUENT_EXECUTION_ONLY"
    assert entry2["probe_status"] == "OBSERVED"
    assert entry2["provider_started"] is True
    second.stopped()


# ---------------------------------------------------------------------------
# 6. Legacy seam: the default posture (SHADOW_IMPORT ceiling, LEGACY ownership)
#    keeps the original engine path authoritative; the gate projects an honest
#    LEGACY fabric record without inventing a fabric execution.
# --------------------------------------------------------------------------

def test_legacy_seam_default_posture(api, loopback, monkeypatch):
    client, spy, box = api
    url, port, srv = loopback
    _allow(monkeypatch, port)

    final = _create(client, url, box=box)
    snap, ref, entry = final.fabric_entry()

    assert entry["probe_status"] == "OBSERVED", entry
    assert entry["terminal_state"] == "COMPLETED", entry
    assert entry["provider_started"] is False
    assert entry["mode"] == "AUTHORITATIVE_LEGACY"

    # the authoritative legacy engine probe ran the bundled binary (P2:
    # one authoritative legacy probe produces artifacts)
    assert len(spy.of_binary(settings.PATHS["httpx"])) >= 1

    final.stopped()


# ---------------------------------------------------------------------------
# 7. Successful SHADOW_IMPORT through the application path: the artifacts of
#    one authoritative legacy probe are re-normalized by the Fabric adapter
#    with zero additional provider launches and zero target interactions, the
#    material observations match the authoritative probe, parity holds, and
#    the shadow records never become customer truth (EPHEMERAL comparison).
# --------------------------------------------------------------------------

def test_api_shadow_import_success_from_legacy_zero_launches(
        api, loopback, monkeypatch):
    client, spy, box = api
    url, port, srv = loopback
    _allow(monkeypatch, port)

    # 1. authoritative legacy probe captures the artifacts (default posture)
    legacy = _create(client, url, box=box)
    snap1, ref1, entry1 = legacy.fabric_entry(timeout=60.0)
    assert entry1["mode"] == "AUTHORITATIVE_LEGACY"
    assert entry1["probe_status"] == "OBSERVED"
    legacy.stopped()

    launches_before = len(spy.all())
    hits_before = _ProbeHandler.hits
    assert hits_before >= 1

    # 2. SHADOW_IMPORT consumes the SAME artifacts: zero launches/interactions
    monkeypatch.setattr(settings, "FABRIC_CEILING", "SHADOW_IMPORT")
    monkeypatch.setattr(settings, "FABRIC_OWNERSHIP", "FABRIC")

    imported = _create(client, url, box=box)
    snap2, ref2, entry2 = imported.fabric_entry(timeout=60.0)
    imported.stopped()

    assert entry2["mode"] == "SHADOW_IMPORT", entry2
    assert entry2["probe_status"] == "OBSERVED", entry2
    assert entry2["terminal_state"] == "COMPLETED", entry2
    assert entry2["completion_extent"] == "FULL", entry2
    assert entry2["provider_started"] is False
    assert entry2["provider_interacted_with_target"] is False
    assert entry2["parity_hold"] is True
    assert entry2["source_artifact_ref"] and \
        entry2["source_artifact_ref"].startswith("artifact:legacy:")
    assert entry2["event_count"] == 1
    assert entry2["rollback_decision"] == "SUBSEQUENT_EXECUTION_ONLY"
    assert _engines(snap2).get("httpx") == "withheld"

    # customer-visible material observations equal the authoritative probe
    p1, p2 = entry1["probe"] or {}, entry2["probe"] or {}
    assert p1.get("url") and p1.get("url") == p2.get("url"), (p1, p2)
    for key in ("status", "title", "server"):
        assert p2.get(key) == p1.get(key), (p1, p2)

    finished = (entry2.get("finished_event_payload") or {})
    assert finished.get("execution_mode") == "SHADOW_IMPORT"
    assert finished.get("terminal_state") == "COMPLETED"
    assert finished.get("completion_extent") == "FULL"
    assert finished.get("target_observation_count") >= 1
    assert finished.get("record_refs"), "shadow import must commit records"

    # P1: zero additional launches; P2 material guarantee: zero target reads
    assert len(spy.all()) == launches_before, spy.all()
    assert _ProbeHandler.hits == hits_before


# ---------------------------------------------------------------------------
# 8. Configuration change affects subsequent requests only: after a successful
#    shadow import, flipping ownership back to LEGACY makes the next request
#    take the authoritative legacy path while the prior attempt's snapshot
#    remains unchanged (frozen provenance per attempt).
# --------------------------------------------------------------------------

def test_api_config_change_subsequent_request_legacy_prior_unchanged(
        api, loopback, monkeypatch):
    client, spy, box = api
    url, port, srv = loopback
    _allow(monkeypatch, port)

    # seed the authoritative legacy artifacts
    seed = _create(client, url, box=box)
    seed.fabric_entry(timeout=60.0)
    seed.stopped()

    # shadow import under FABRIC ownership
    monkeypatch.setattr(settings, "FABRIC_CEILING", "SHADOW_IMPORT")
    monkeypatch.setattr(settings, "FABRIC_OWNERSHIP", "FABRIC")
    shadow = _create(client, url, box=box)
    snap_s, ref_s, entry_s = shadow.fabric_entry(timeout=60.0)
    shadow.stopped()
    assert entry_s["mode"] == "SHADOW_IMPORT"
    assert entry_s["parity_hold"] is True
    assert entry_s["provider_started"] is False

    # ownership change -> the NEXT request takes the authoritative legacy path
    monkeypatch.setattr(settings, "FABRIC_OWNERSHIP", "LEGACY")
    legacy = _create(client, url, box=box)
    snap_l, ref_l, entry_l = legacy.fabric_entry(timeout=60.0)
    legacy.stopped()

    assert entry_l["mode"] == "AUTHORITATIVE_LEGACY"
    assert entry_l["probe_status"] == "OBSERVED"
    assert entry_l["provider_started"] is False
    assert len(spy.of_binary(settings.PATHS["httpx"])) >= 1

    # the prior shadow attempt is unchanged by the config change
    resp = client.get(f"/api/sessions/{shadow.sid}/events?since=0")
    assert resp.status_code == 200
    snap_again = resp.json()
    entry_again = snap_again["data"]["fabric"][ref_s]
    assert entry_again == entry_s, (entry_again, entry_s)


# ---------------------------------------------------------------------------
# 9. Ownership cutover is gated by customer-truth parity and, for any
#    Fabric-only truth difference, by a HUMAN_REVIEW_ATTESTATION. Facts are
#    derived from what the application path surfaced for the same target.
# --------------------------------------------------------------------------

def test_cutover_gated_by_parity_and_human_review(
        api, loopback, monkeypatch):
    from aegis.fabric.truth import (
        CustomerTruthFact,
        OwnershipCutover,
        UnjustifiedPromotion,
        require_cutover_parity,
    )

    client, spy, box = api
    url, port, srv = loopback
    _allow(monkeypatch, port)

    # authoritative legacy observation (default posture -> engine authoritative)
    legacy = _create(client, url, box=box)
    snap_l, ref_l, entry_l = legacy.fabric_entry(timeout=60.0)
    legacy.stopped()
    assert entry_l["probe_status"] == "OBSERVED"

    # authoritative fabric observation of the same target
    monkeypatch.setattr(settings, "FABRIC_CEILING", "ON")
    monkeypatch.setattr(settings, "FABRIC_OWNERSHIP", "FABRIC")
    fabric = _create(client, url, box=box)
    snap_f, ref_f, entry_f = fabric.fabric_entry(timeout=60.0)
    fabric.stopped()
    assert entry_f["probe_status"] == "OBSERVED"

    probe_l = entry_l["probe"] or {}
    probe_f = entry_f["probe"] or {}
    assert probe_f["url"] == probe_l["url"]

    finding = f"fingerprint:{url}"
    legacy_facts = (CustomerTruthFact(
        finding_ref=finding,
        security_question="TECHNOLOGY_FINGERPRINT_OBSERVED",
        verdict=str(probe_l.get("status")),
        target_ref=url,
        execution_mode="AUTHORITATIVE_LEGACY",
    ),)
    fabric_facts = (CustomerTruthFact(
        finding_ref=finding,
        security_question="TECHNOLOGY_FINGERPRINT_OBSERVED",
        verdict=str(probe_f.get("status")),
        target_ref=url,
        execution_mode="AUTHORITATIVE_FABRIC",
    ),)

    # same material security facts -> cutover allowed without attestation
    report = require_cutover_parity(legacy_facts, fabric_facts)
    assert report.passes()

    cutover = OwnershipCutover()
    assert cutover.apply_cutover(
        "cap:web-fingerprint", "op:fingerprint-http-probe",
        legacy_facts, fabric_facts,
    ) == "FABRIC"
    assert cutover.execution_mode_after_cutover(
        "cap:web-fingerprint", "op:fingerprint-http-probe",
        "ON",
    ) == "AUTHORITATIVE_FABRIC"

    # a Fabric-only truth fact requires human review before cutover
    fabric_only = fabric_facts + (CustomerTruthFact(
        finding_ref="fabric:extra",
        security_question="FABRIC_ONLY_TRUTH",
        verdict="OBSERVED",
        target_ref=url,
        execution_mode="AUTHORITATIVE_FABRIC",
    ),)
    with pytest.raises(UnjustifiedPromotion):
        require_cutover_parity(legacy_facts, fabric_only)

    # with the HUMAN_REVIEW_ATTESTATION the intentional difference is allowed
    report_attested = require_cutover_parity(
        legacy_facts, fabric_only, attested=frozenset({"fabric:extra"}))
    assert report_attested.passes()


# ---------------------------------------------------------------------------
# 10. Cancellation through the application gate path: a pre-cancelled token
#     yields INTERRUPTED before any provider launch, exactly one finished
#     event for the attempt, and zero target interactions. This mirrors the
#     agent seam (`agent._stage_scan` calls `fabric_gate.probe_fingerprint`).
# --------------------------------------------------------------------------

class _PreCancelledToken:
    cancelled = True


def test_probe_fingerprint_precancelled_interrupted_exactly_one_finished(
        api, loopback, monkeypatch):
    from aegis.fabric import orchestration as orch
    from aegis.fabric.gate import probe_fingerprint

    client, spy, box = api
    url, port, srv = loopback
    _allow(monkeypatch, port)

    monkeypatch.setattr(settings, "FABRIC_CEILING", "ON")
    monkeypatch.setattr(settings, "FABRIC_OWNERSHIP", "FABRIC")

    exe = settings.PATHS["httpx"]
    hits_before = _ProbeHandler.hits
    orch.resolve_provider_version(exe)  # deterministic: warm version cache
    launches_before = len(spy.all())

    result = probe_fingerprint(url, cancel_token=_PreCancelledToken())

    assert result.probe_status == "INTERRUPTED"
    assert result.terminal_state == "INTERRUPTED"
    assert result.completion_extent == "NONE"
    assert result.provider_started is False
    assert result.provider_interacted_with_target is False
    assert result.execution_mode == "AUTHORITATIVE_LEGACY"
    assert result.engine_status == "interrupted"
    assert result.event_count == 1
    assert result.finished_event_delivered is True

    # no further processes launched; target never touched
    assert len(spy.all()) == launches_before, spy.all()
    assert _ProbeHandler.hits == hits_before


# ---------------------------------------------------------------------------
# 11. Shadow-import reuse is bound to the authorized source execution: the
#     authority index is principal-scoped, so an unrelated principal cannot
#     retrieve another principal's artifacts while the authorizing principal
#     still can (zero launches in both cases).
# --------------------------------------------------------------------------

def test_api_shadow_import_cross_principal_denied_same_principal_allowed(
        api, loopback, monkeypatch):
    from aegis.fabric import orchestration as orch
    from aegis.fabric.authority import authority_index
    from aegis.fabric.gate import probe_fingerprint

    client, spy, box = api
    url, port, srv = loopback
    _allow(monkeypatch, port)

    # authoritative legacy seed (default posture -> engine-path principal may
    # be unset and thus normalizes to "anonymous")
    seed = _create(client, url, box=box)
    snap1, ref1, entry1 = seed.fabric_entry(timeout=60.0)
    assert entry1["mode"] == "AUTHORITATIVE_LEGACY"
    seed.stopped()

    idx = authority_index()
    # the app canonicalizes the probe base (strips the trailing slash); use
    # that SAME canonical base for the direct calls so shadow re-normalization
    # reuses an identical target_ref for material parity.
    base = (entry1.get("probe") or {}).get("url") or url.rstrip("/")
    seed_entry = idx.lookup(base, principal="anonymous")
    assert seed_entry is not None
    assert seed_entry.execution_ref == ref1
    assert seed_entry.session_ref
    assert seed_entry.provider_version

    # target equality alone never grants an unrelated principal access
    assert idx.lookup(base, principal="unrelated") is None

    # deterministic reset point: warm the version cache before counting
    exe = settings.PATHS["httpx"]
    orch.resolve_provider_version(exe)
    launches_before = len(spy.all())
    hits_before = _ProbeHandler.hits

    monkeypatch.setattr(settings, "FABRIC_CEILING", "SHADOW_IMPORT")
    monkeypatch.setattr(settings, "FABRIC_OWNERSHIP", "FABRIC")

    # unrelated principal: held UNAVAILABLE, zero launches, no artifact source
    denied = probe_fingerprint(base, principal="unrelated")
    assert denied.execution_mode == "SHADOW_IMPORT"
    assert denied.terminal_state == "UNAVAILABLE"
    assert denied.probe_status == "UNAVAILABLE"
    assert denied.provider_started is False
    assert denied.provider_interacted_with_target is False
    assert denied.engine_status == "withheld"
    assert denied.source_artifact_ref is None
    assert idx.lookup(base, principal="anonymous") is not None  # untouched

    # authorizing principal: import succeeds from the SAME bytes, zero launches.
    allowed = probe_fingerprint(base, principal="anonymous")
    assert allowed.execution_mode == "SHADOW_IMPORT"
    assert allowed.terminal_state == "COMPLETED"
    assert allowed.completion_extent == "FULL"
    assert allowed.probe_status == "OBSERVED"
    assert allowed.parity_hold is True
    assert (allowed.source_artifact_ref or "").startswith("artifact:legacy:")
    assert allowed.provider_started is False
    assert allowed.provider_interacted_with_target is False

    assert len(spy.all()) == launches_before, spy.all()
    assert _ProbeHandler.hits == hits_before