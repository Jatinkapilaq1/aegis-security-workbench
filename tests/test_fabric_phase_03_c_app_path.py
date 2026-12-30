# tests/test_fabric_phase_03_c_app_path.py
#
# Phase 03 application-path demonstrations (slices P3-01 carry-forward + P3-02).
#
# These tests drive the additive capability conduit (`aegis.fabric.gate.
# run_capability` -> `aegis.fabric.capability_app`) inside a live web session so
# the providers' results are projected through the same session-data surfaces the
# dashboard reads (`data.capability_runs` + `data.engines`) via
# `GET /api/sessions/{sid}/events`.
#
# P3-01 carry-forward: SAN harvest is demonstrated through the application path.
# P3-02: committed-secret detection is demonstrated through the application path
# (positive + clean), and the honest UNAVAILABLE path is shown to be
# tool-availability agnostic.
from __future__ import annotations

import contextlib
import json
import socket
import ssl
import subprocess
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest
from starlette.testclient import TestClient

from aegis.fabric import gate as fabric_gate
from aegis.fabric import cert_inventory as ci
from aegis.fabric import gitleaks_scan as gl
from aegis.fabric import net_dns as nd
from aegis.fabric import risk_rank as rr
from aegis.fabric import san_harvest
from aegis.fabric import scope_ledger as sl
from aegis.fabric import api_surface as api
from aegis.fabric.capability_app import _session_store_path
from aegis.fabric.records import (
    CLASS_TARGET_OBSERVATION,
    KIND_POSITIVE,
    MODE_AUTHORITATIVE_FABRIC,
    ObservationRecord,
    RECORD_COMMITMENT_DURABLE,
    RecordStore,
    derive_observation_id,
)
from aegis.observability.trace import reset_session_id, set_session_id
from aegis.web.server import app
from config import settings

SECRET_VALUE = "SK" + "0123456789abcdef" * 2
_FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures"
_CRT = _FIXTURE_DIR / "san_harvest_fixture.crt"
_KEY = _FIXTURE_DIR / "san_harvest_fixture.key"


# ---------------------------------------------------------------------------
# Loopback target + TLS loopback (SAN-harvest presentation)
# ---------------------------------------------------------------------------

class _ProbeHandler(BaseHTTPRequestHandler):
    hits = 0

    def do_GET(self):
        type(self).hits += 1
        body = b"<html><head><title>p3 app-path</title></head></html>"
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


@contextlib.contextmanager
def _tls_loopback(crt: Path = _CRT, key: Path = _KEY):
    """Serve the fixture certificate on an ephemeral loopback port."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(crt), keyfile=str(key))
    lsock = socket.socket()
    lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lsock.bind(("127.0.0.1", 0))
    lsock.listen(10)
    port = lsock.getsockname()[1]
    closed = threading.Event()

    def _handle(conn):
        try:
            ss = ctx.wrap_socket(conn, server_side=True)
            try:
                ss.recv(256)
            finally:
                ss.close()
        except Exception:
            pass

    def _accept():
        while not closed.is_set():
            try:
                conn, _ = lsock.accept()
            except OSError:
                break
            threading.Thread(target=_handle, args=(conn,), daemon=True).start()

    t = threading.Thread(target=_accept, daemon=True)
    t.start()
    try:
        yield port
    finally:
        closed.set()
        lsock.close()
        t.join(timeout=3)


# ---------------------------------------------------------------------------
# Agent neutralization with a gate-blocking fingerprint stage: the scan thread
# parks before any fabric/legacy work so the capability conduit can emit into a
# live session, then the session is released to a clean terminal state.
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
        return f"/tmp/p3-apppath.{fmt}"


def _neutralize_agent(monkeypatch, target_box, scan_entered, release):
    import aegis.agent as agent_mod
    import aegis.ui as ui_mod

    def _blocking_fingerprint(target):
        scan_entered.set()
        release.wait(timeout=30)
        return {"url": target, "title": "", "products": [], "tech": []}

    monkeypatch.setattr(agent_mod, "_stage_fingerprint", _blocking_fingerprint)
    monkeypatch.setattr(agent_mod, "_stage_deep_scan", lambda *a, **k: [])
    monkeypatch.setattr(agent_mod, "_stage_connect",
                        lambda findings, fingerprint: {"steps": [], "summary": ""})
    monkeypatch.setattr(agent_mod, "_stage_explain", lambda findings: None)
    monkeypatch.setattr(agent_mod, "_stage_fix", lambda *a, **k: None)
    monkeypatch.setattr(agent_mod, "_stage_compliance", lambda *a, **k: None)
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

    monkeypatch.setattr("aegis.web.server.REGISTRY", Registry())

    from aegis.fabric import authority as authority_mod
    from aegis.fabric.authority import LegacyAuthorityIndex

    monkeypatch.setattr(authority_mod, "_index", LegacyAuthorityIndex())

    target_box = {"url": None}
    scan_entered = threading.Event()
    release = threading.Event()
    _neutralize_agent(monkeypatch, target_box, scan_entered, release)

    client = TestClient(app)
    yield SimpleNamespace(client=client, box=target_box,
                          scan_entered=scan_entered, release=release)
    release.set()


def _create_session(h, url, port):
    h.box["url"] = url
    resp = h.client.post("/api/sessions", json={"target": url})
    assert resp.status_code == 200, resp.text
    sid = resp.json()["sid"]
    assert sid
    return sid


def _during_session(h, sid, call):
    assert h.scan_entered.wait(20), "scan thread never reached the parked stage"
    token = set_session_id(sid)
    try:
        result = call()
    finally:
        reset_session_id(token)
        h.release.set()
    return result


def _snapshot(client, sid, pred, timeout=40.0, label=""):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        resp = client.get(f"/api/sessions/{sid}/events?since=0")
        assert resp.status_code == 200
        last = resp.json()
        if pred(last):
            return last
        time.sleep(0.05)
    raise AssertionError(
        f"timed out waiting for {label}; last={json.dumps(last, default=str)[:1000]}")


def _wait_stopped(client, sid, timeout=40.0):
    return _snapshot(client, sid,
                     lambda s: s["state"] not in ("running", "pending"),
                     timeout=timeout, label="terminal session")


def _seed_record(sid, record):
    """Persist one durable observation into the session's fabric store.

    Exercises the same durable write path the conduit uses, so the risk_rank
    gate run reads it back through fresh-process load (not in-memory copy).
    """
    session_ref = f"session:{sid}"
    store = RecordStore(session_ref=session_ref,
                        store_path=_session_store_path(session_ref))
    assert store.put(record) == "WRITTEN"


def _seed_finding(sid):
    """Build and persist a confirmed source finding for risk ranking."""
    session_ref = f"session:{sid}"
    observation_id = derive_observation_id(
        session_ref=session_ref,
        execution_ref="exec:seed",
        execution_attempt_id="at:seed",
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=KIND_POSITIVE,
        producer_id="PROV-SEED",
        producer_version="1.0.0",
        local_record_key="seed-finding",
    )
    record = ObservationRecord(
        observation_id=observation_id,
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=KIND_POSITIVE,
        observed_at_utc=datetime.now(timezone.utc),
        execution_mode=MODE_AUTHORITATIVE_FABRIC,
        capability_id="CAP-AS-DISCOVER",
        operation_id="OP-AS-SAN-HARVEST",
        execution_ref="exec:seed",
        execution_attempt_id="at:seed",
        session_ref=session_ref,
        commitment=RECORD_COMMITMENT_DURABLE,
        process_boot_id="boot:seed",
        provider_id="PROV-SEED",
        adapter_id="ADP-SEED",
        provider_version="1.0.0",
        adapter_version="1.0.0",
        normalizer_schema_version="1.0.0",
        target_refs=("example.com",),
        evidence_refs=("evidence:seed-1",),
        truth_authority_ceiling="RECORD",
        semantic_payload={
            "record_type": "AS_DISCOVERED_HOSTS",
            "host": "example.com",
            "severity": "high",
            "confidence": "medium",
        },
    )
    _seed_record(sid, record)
    return observation_id


# ---------------------------------------------------------------------------
# 1. Fail-closed dispatch: an unregistered operation is refused.
# ---------------------------------------------------------------------------

def test_unknown_operation_fails_closed(tmp_path):
    with pytest.raises(ValueError):
        fabric_gate.run_capability("OP-NOT-REGISTERED", str(tmp_path))


# ---------------------------------------------------------------------------
# 2. P3-02 committed-secret scan through the application path (positive).
# ---------------------------------------------------------------------------

def test_sca_secret_positive_through_app_path(harness, loopback, tmp_path,
                                              monkeypatch):
    availability, _version = gl.gitleaks_scan_availability()
    if availability != "AVAILABLE":
        pytest.skip("gitleaks binary not available in this environment")

    url, port, _srv = loopback
    monkeypatch.setattr(settings, "ALLOWED_TARGETS", [f"127.0.0.1:{port}"])
    sid = _create_session(harness, url, port)

    dirty = tmp_path / "dirty"
    dirty.mkdir()
    (dirty / "app.py").write_text(
        f"import os\ntwilio = '{SECRET_VALUE}'\n", encoding="utf-8")

    result = _during_session(
        harness, sid,
        lambda: fabric_gate.run_capability(
            gl.OPERATION_ID, str(dirty), authorized_roots=(str(tmp_path),)))

    assert result.terminal_state == "COMPLETED"
    assert result.finding_count >= 1
    assert result.engine_key == "sca_gitleaks"

    snap = _snapshot(
        harness.client, sid,
        lambda s: (s.get("data") or {}).get("capability_runs"),
        label="capability_runs")
    data = snap["data"]

    assert result.execution_ref in data["capability_runs"]
    entry = data["capability_runs"][result.execution_ref]
    assert entry["terminal_state"] == "COMPLETED"
    assert entry["finding_count"] >= 1
    assert entry["record_count"] >= 1
    assert data["engines"]["sca_gitleaks"] == "completed"

    blob = json.dumps(data, default=str)
    assert SECRET_VALUE not in blob

    _wait_stopped(harness.client, sid)


# ---------------------------------------------------------------------------
# 3. P3-02 clean source through the application path (bounded negative).
# ---------------------------------------------------------------------------

def test_sca_secret_clean_through_app_path(harness, loopback, tmp_path,
                                           monkeypatch):
    availability, _version = gl.gitleaks_scan_availability()
    if availability != "AVAILABLE":
        pytest.skip("gitleaks binary not available in this environment")

    url, port, _srv = loopback
    monkeypatch.setattr(settings, "ALLOWED_TARGETS", [f"127.0.0.1:{port}"])
    sid = _create_session(harness, url, port)

    clean = tmp_path / "clean"
    clean.mkdir()
    (clean / "app.py").write_text(
        "import os\ncfg = os.environ.get('API_KEY', '')\n", encoding="utf-8")

    result = _during_session(
        harness, sid,
        lambda: fabric_gate.run_capability(
            gl.OPERATION_ID, str(clean), authorized_roots=(str(tmp_path),)))

    assert result.terminal_state == "COMPLETED"
    assert result.clean is True
    assert result.finding_count == 0

    snap = _snapshot(
        harness.client, sid,
        lambda s: (s.get("data") or {}).get("capability_runs"),
        label="capability_runs")
    data = snap["data"]
    entry = data["capability_runs"][result.execution_ref]
    assert entry["terminal_state"] == "COMPLETED"
    assert entry["clean"] is True
    assert data["engines"]["sca_gitleaks"] == "completed"

    _wait_stopped(harness.client, sid)


# ---------------------------------------------------------------------------
# 4. P3-02 honest UNAVAILABLE path through the application path, independent of
#    whether a real binary is installed in the test environment.
# ---------------------------------------------------------------------------

def test_sca_secret_unavailable_through_app_path(harness, loopback, tmp_path,
                                                 monkeypatch):
    url, port, _srv = loopback
    monkeypatch.setattr(settings, "ALLOWED_TARGETS", [f"127.0.0.1:{port}"])
    monkeypatch.setattr(gl, "resolve_gitleaks", lambda exe=None: None)
    monkeypatch.setattr(gl, "gitleaks_scan_availability",
                        lambda exe=None: ("UNAVAILABLE", None))
    sid = _create_session(harness, url, port)

    root = tmp_path / "src"
    root.mkdir()
    result = _during_session(
        harness, sid,
        lambda: fabric_gate.run_capability(
            gl.OPERATION_ID, str(root), authorized_roots=(str(tmp_path),)))

    assert result.terminal_state == "UNAVAILABLE"
    assert result.engine_status == "unavailable"
    assert result.provider_started is False

    snap = _snapshot(
        harness.client, sid,
        lambda s: (s.get("data") or {}).get("capability_runs"),
        label="capability_runs")
    data = snap["data"]
    entry = data["capability_runs"][result.execution_ref]
    assert entry["terminal_state"] == "UNAVAILABLE"
    assert data["engines"]["sca_gitleaks"] == "unavailable"

    _wait_stopped(harness.client, sid)


# ---------------------------------------------------------------------------
# 5. P3-01 carry-forward: SAN harvest is demonstrated through the application
#    path (discovered names remain observations; unverified provenance is not a
#    CERT claim and grants no authorization).
# ---------------------------------------------------------------------------

def test_san_harvest_through_app_path(harness, loopback, monkeypatch):
    url, port, _srv = loopback
    monkeypatch.setattr(settings, "ALLOWED_TARGETS", [f"127.0.0.1:{port}"])
    sid = _create_session(harness, url, port)

    with _tls_loopback() as tls_port:
        result = _during_session(
            harness, sid,
            lambda: fabric_gate.run_capability(
                san_harvest.OPERATION_ID, "test.local",
                in_scope_roots=("test.local",),
                port=tls_port,
                connect_host="127.0.0.1"))

    assert result.terminal_state == "COMPLETED"
    assert result.engine_key == "as_discover"
    assert result.finding_count >= 1
    assert result.completion_extent == "FULL"
    assert result.provider_version == san_harvest.PROVIDER_VERSION

    snap = _snapshot(
        harness.client, sid,
        lambda s: (s.get("data") or {}).get("capability_runs"),
        label="capability_runs")
    data = snap["data"]
    entry = data["capability_runs"][result.execution_ref]
    assert entry["terminal_state"] == "COMPLETED"
    assert entry["finding_count"] >= 1
    assert entry["record_count"] >= 1

    # Carry-forward honesty: a harvested SAN is an observation, never a trust or
    # authorization state. The projected entry must not claim CERT/VERIFIED.
    payload_blob = json.dumps(entry, default=str)
    assert "CERT" not in payload_blob
    assert "VERIFIED" not in payload_blob
    assert "AUTHORIZED" not in payload_blob

    _wait_stopped(harness.client, sid)


# ---------------------------------------------------------------------------
# 6. P3-05: PKI certificate inventory through the application path. Collection
#    success is not a trust success; the leaf-only chain posture is recorded and
#    the emitted projection carries no CERT/trust promotion.
# ---------------------------------------------------------------------------

def test_pki_inventory_through_app_path(harness, loopback, monkeypatch):
    url, port, _srv = loopback
    monkeypatch.setattr(settings, "ALLOWED_TARGETS", [f"127.0.0.1:{port}"])
    sid = _create_session(harness, url, port)

    with _tls_loopback() as tls_port:
        result = _during_session(
            harness, sid,
            lambda: fabric_gate.run_capability(
                ci.OPERATION_ID, "test.local",
                in_scope_roots=("test.local",),
                port=tls_port,
                connect_host="127.0.0.1"))

    assert result.terminal_state == "COMPLETED"
    assert result.engine_key == "crp_pki"
    assert result.completion_extent == "FULL"
    assert result.finding_count == 0
    assert result.provider_version == ci.PROVIDER_VERSION

    snap = _snapshot(
        harness.client, sid,
        lambda s: (s.get("data") or {}).get("capability_runs"),
        label="capability_runs")
    data = snap["data"]
    entry = data["capability_runs"][result.execution_ref]
    assert entry["terminal_state"] == "COMPLETED"
    assert entry["record_count"] >= 2
    assert data["engines"]["crp_pki"] == "completed"

    # The app projection must not promote a collected leaf to a trust or CERT
    # state; the honest leaf-only posture lives in the records, not in a claim.
    blob = json.dumps(entry, default=str)
    assert "CERTIFIED" not in blob
    assert "VALIDATED" not in blob

    _wait_stopped(harness.client, sid)


# ---------------------------------------------------------------------------
# 7. P3-06: DNS-record / mail-posture read through the application path. The
#    provider is faked so the app-path contract is proven independently of a
#    locally installed dnsx; the honest UNAVAILABLE path is also demonstrated.
# ---------------------------------------------------------------------------

def _fake_dnsx(monkeypatch, stdout: str):
    class _FakeSubprocess:
        @staticmethod
        def run(argv, **kwargs):
            return SimpleNamespace(returncode=0, stdout=stdout.encode("utf-8"),
                                   stderr=b"")

    monkeypatch.setattr(nd, "subprocess", _FakeSubprocess)
    monkeypatch.setattr(nd, "resolve_dnsx", lambda exe=None: "C:/fake/dnsx.exe")
    monkeypatch.setattr(nd, "dnsx_availability",
                        lambda exe=None: ("AVAILABLE", "1.2.1"))


def test_net_dns_posture_through_app_path(harness, loopback, monkeypatch):
    url, port, _srv = loopback
    monkeypatch.setattr(settings, "ALLOWED_TARGETS", [f"127.0.0.1:{port}"])
    _fake_dnsx(monkeypatch, "\n".join(json.dumps(o) for o in (
        {"host": "example.com", "a": ["93.184.216.34"],
         "txt": ["v=spf1 -all"]},
        {"host": "_dmarc.example.com", "txt": ["v=DMARC1; p=reject"]},
    )) + "\n")
    sid = _create_session(harness, url, port)

    result = _during_session(
        harness, sid,
        lambda: fabric_gate.run_capability(
            nd.OPERATION_ID, "example.com", in_scope_roots=("example.com",)))

    assert result.terminal_state == "COMPLETED"
    assert result.engine_key == "net_expose"
    assert result.completion_extent == "FULL"
    assert result.finding_count == 0
    assert result.provider_version == "1.2.1"

    snap = _snapshot(
        harness.client, sid,
        lambda s: (s.get("data") or {}).get("capability_runs"),
        label="capability_runs")
    data = snap["data"]
    entry = data["capability_runs"][result.execution_ref]
    assert entry["terminal_state"] == "COMPLETED"
    assert entry["record_count"] >= 1
    assert data["engines"]["net_expose"] == "completed"

    # A DNS observation is not an exploitability, trust, or CERT verdict.
    blob = json.dumps(entry, default=str)
    assert "CONFIRMED" not in blob
    assert "EXPLOITABLE" not in blob
    assert "CERTIFIED" not in blob

    _wait_stopped(harness.client, sid)


def test_net_dns_unavailable_through_app_path(harness, loopback, monkeypatch):
    url, port, _srv = loopback
    monkeypatch.setattr(settings, "ALLOWED_TARGETS", [f"127.0.0.1:{port}"])
    monkeypatch.setattr(nd, "resolve_dnsx", lambda exe=None: None)
    monkeypatch.setattr(nd, "dnsx_availability",
                        lambda exe=None: ("UNAVAILABLE", None))
    sid = _create_session(harness, url, port)

    result = _during_session(
        harness, sid,
        lambda: fabric_gate.run_capability(
            nd.OPERATION_ID, "example.com", in_scope_roots=("example.com",)))

    assert result.terminal_state == "UNAVAILABLE"
    assert result.engine_status == "unavailable"
    assert result.provider_started is False

    snap = _snapshot(
        harness.client, sid,
        lambda s: (s.get("data") or {}).get("capability_runs"),
        label="capability_runs")
    data = snap["data"]
    entry = data["capability_runs"][result.execution_ref]
    assert entry["terminal_state"] == "UNAVAILABLE"
    assert data["engines"]["net_expose"] == "unavailable"

    _wait_stopped(harness.client, sid)


# ---------------------------------------------------------------------------
# 8. P3-07: Scope & coverage ledger through the application path. The
#    in-house A0 engine is always available and produces a POLICY_FACT
#    ledger record accounting for discovered items against authorized scope roots.
# ---------------------------------------------------------------------------

def test_scope_ledger_through_app_path(harness, loopback, monkeypatch):
    url, port, _srv = loopback
    monkeypatch.setattr(settings, "ALLOWED_TARGETS", [f"127.0.0.1:{port}"])
    sid = _create_session(harness, url, port)

    result = _during_session(
        harness, sid,
        lambda: fabric_gate.run_capability(
            sl.OPERATION_ID, "scope-ledger", in_scope_roots=("example.com",)))

    assert result.terminal_state == "COMPLETED"
    assert result.engine_key == "as_scope_guard"
    assert result.completion_extent == "FULL"
    assert result.finding_count == 0
    assert result.provider_version == "1.0.0"

    snap = _snapshot(
        harness.client, sid,
        lambda s: (s.get("data") or {}).get("capability_runs"),
        label="capability_runs")
    data = snap["data"]
    entry = data["capability_runs"][result.execution_ref]
    assert entry["terminal_state"] == "COMPLETED"
    assert entry["record_count"] >= 1
    assert data["engines"]["as_scope_guard"] == "completed"

    # A scope ledger is a governance record, not a target observation or CERT.
    blob = json.dumps(entry, default=str)
    assert "CONFIRMED" not in blob
    assert "EXPLOITABLE" not in blob
    assert "CERTIFIED" not in blob

    _wait_stopped(harness.client, sid)


def test_scope_ledger_no_roots_denied_through_app_path(harness, loopback, monkeypatch):
    url, port, _srv = loopback
    monkeypatch.setattr(settings, "ALLOWED_TARGETS", [f"127.0.0.1:{port}"])
    sid = _create_session(harness, url, port)

    result = _during_session(
        harness, sid,
        lambda: fabric_gate.run_capability(
            sl.OPERATION_ID, "scope-ledger", in_scope_roots=()))

    assert result.terminal_state == "DENIED"
    assert result.engine_status == "denied"
    assert result.provider_started is False

    snap = _snapshot(
        harness.client, sid,
        lambda s: (s.get("data") or {}).get("capability_runs"),
        label="capability_runs")
    data = snap["data"]
    entry = data["capability_runs"][result.execution_ref]
    assert entry["terminal_state"] == "DENIED"
    assert data["engines"]["as_scope_guard"] == "denied"

    _wait_stopped(harness.client, sid)


# ---------------------------------------------------------------------------
# 9. P3-08: API surface catalog through the application path. The
#    provider is faked so the app-path contract is proven independently of a
#    locally installed katana; the honest UNAVAILABLE path is also demonstrated.
# ---------------------------------------------------------------------------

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


def test_api_surface_through_app_path(harness, loopback, monkeypatch):
    url, port, _srv = loopback
    monkeypatch.setattr(settings, "ALLOWED_TARGETS", [f"127.0.0.1:{port}"])
    _fake_katana(monkeypatch, "\n".join(json.dumps(o) for o in (
        {"url": "https://example.com/api/v1/users", "method": "GET",
         "path": "/api/v1/users", "query": "", "source": "crawl"},
        {"url": "https://example.com/api/v1/posts", "method": "POST",
         "path": "/api/v1/posts", "query": "id=1", "source": "crawl"},
    )) + "\n")
    sid = _create_session(harness, url, port)

    result = _during_session(
        harness, sid,
        lambda: fabric_gate.run_capability(
            api.OPERATION_ID, "https://example.com", in_scope_roots=("example.com",)))

    assert result.terminal_state == "COMPLETED"
    assert result.engine_key == "api_surface"
    assert result.completion_extent == "FULL"
    assert result.finding_count == 2
    assert result.provider_version == "1.2.3"

    snap = _snapshot(
        harness.client, sid,
        lambda s: (s.get("data") or {}).get("capability_runs"),
        label="capability_runs")
    data = snap["data"]
    entry = data["capability_runs"][result.execution_ref]
    assert entry["terminal_state"] == "COMPLETED"
    assert entry["record_count"] >= 3  # 2 endpoints + 1 summary
    assert data["engines"]["api_surface"] == "completed"

    # API surface observations are not exploitability, authorization, or CERT claims.
    blob = json.dumps(entry, default=str)
    assert "CONFIRMED" not in blob
    assert "EXPLOITABLE" not in blob
    assert "CERTIFIED" not in blob
    assert "AUTHORIZED" not in blob

    _wait_stopped(harness.client, sid)


def test_api_surface_unavailable_through_app_path(harness, loopback, monkeypatch):
    url, port, _srv = loopback
    monkeypatch.setattr(settings, "ALLOWED_TARGETS", [f"127.0.0.1:{port}"])
    monkeypatch.setattr(api, "_resolve_katana", lambda exe=None: None)
    monkeypatch.setattr(api, "katana_availability",
                        lambda exe=None: ("UNAVAILABLE", None))
    sid = _create_session(harness, url, port)

    result = _during_session(
        harness, sid,
        lambda: fabric_gate.run_capability(
            api.OPERATION_ID, "https://example.com", in_scope_roots=("example.com",)))

    assert result.terminal_state == "UNAVAILABLE"
    assert result.engine_status == "unavailable"
    assert result.provider_started is False

    snap = _snapshot(
        harness.client, sid,
        lambda s: (s.get("data") or {}).get("capability_runs"),
        label="capability_runs")
    data = snap["data"]
    entry = data["capability_runs"][result.execution_ref]
    assert entry["terminal_state"] == "UNAVAILABLE"
    assert data["engines"]["api_surface"] == "unavailable"

    _wait_stopped(harness.client, sid)


# ---------------------------------------------------------------------------
# 10. P3-09: Risk & impact adjudication through the application path. The
#     in-house A0 engine is always available and produces an evidence-linked
#     risk ranking from fabric findings.
# ---------------------------------------------------------------------------

def test_risk_rank_through_app_path(harness, loopback, monkeypatch):
    url, port, _srv = loopback
    monkeypatch.setattr(settings, "ALLOWED_TARGETS", [f"127.0.0.1:{port}"])
    sid = _create_session(harness, url, port)

    # Provide mock findings through the fabric finding pipeline
    # In the real app path, findings would come from other engines
    # Here we test the conduit by directly calling the engine
    result = _during_session(
        harness, sid,
        lambda: fabric_gate.run_capability(
            rr.OPERATION_ID, "risk-rank", in_scope_roots=("example.com",)))

    # The conduit runs with empty findings, so terminal_state is UNAVAILABLE
    # (no rankable findings). This verifies the conduit wiring.
    assert result.terminal_state == "UNAVAILABLE"
    assert result.engine_status == "unavailable"
    assert result.engine_key == "risk_rank"
    assert result.provider_version == "1.0.0"

    snap = _snapshot(
        harness.client, sid,
        lambda s: (s.get("data") or {}).get("capability_runs"),
        label="capability_runs")
    data = snap["data"]
    entry = data["capability_runs"][result.execution_ref]
    assert entry["terminal_state"] == "UNAVAILABLE"
    assert data["engines"]["risk_rank"] == "unavailable"

    # Risk ranking is a governance record, not a target observation or CERT.
    blob = json.dumps(entry, default=str)
    assert "CONFIRMED" not in blob
    assert "EXPLOITABLE" not in blob
    assert "CERTIFIED" not in blob

    _wait_stopped(harness.client, sid)


def test_risk_rank_nonempty_through_app_path(harness, loopback, monkeypatch):
    url, port, _srv = loopback
    monkeypatch.setattr(settings, "ALLOWED_TARGETS", [f"127.0.0.1:{port}"])
    sid = _create_session(harness, url, port)

    # Seed the session's durable record store with a confirmed source finding,
    # then run OP-RISK-RANK through the real gate. The conduit must load the
    # finding from the store (fresh-process load, not an in-memory stub) and
    # produce a non-empty, evidence-linked ranking.
    seeded_id = _seed_finding(sid)

    result = _during_session(
        harness, sid,
        lambda: fabric_gate.run_capability(
            rr.OPERATION_ID, "risk-rank", in_scope_roots=("example.com",)))

    assert result.terminal_state == "COMPLETED"
    assert result.completion_extent == "FULL"
    assert result.engine_key == "risk_rank"
    assert result.finding_count == 1
    assert result.record_count == 2  # 1 risk factor + 1 summary ranking
    assert result.provider_version == "1.0.0"
    assert result.engine_status == "completed"

    snap = _snapshot(
        harness.client, sid,
        lambda s: (s.get("data") or {}).get("capability_runs"),
        label="capability_runs")
    data = snap["data"]
    entry = data["capability_runs"][result.execution_ref]
    assert entry["terminal_state"] == "COMPLETED"
    assert entry["record_count"] == 2
    assert entry["finding_count"] == 1
    assert data["engines"]["risk_rank"] == "completed"

    # The ranking record preserves the source identity + truth ceiling and is
    # NOT a fabricated authorization/CERT claim.
    blob = json.dumps(entry, default=str)
    assert seeded_id[:16] in blob or "fabric-observation" in blob
    assert "CONFIRMED" not in blob
    assert "EXPLOITABLE" not in blob
    assert "CERTIFIED" not in blob

    _wait_stopped(harness.client, sid)
