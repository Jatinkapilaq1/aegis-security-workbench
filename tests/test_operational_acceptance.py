"""Operational acceptance regressions: authenticity, durability and recovery.

All evidence is synthetic and all files are pytest tmp paths. No application lifespan,
tenancy module, protected data file or external target is touched.
"""
import json
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from aegis.intel import evidence
from aegis.intel import scanner
from aegis.fixes import apply_verification, certificate


FINDING = {
    "name": "SQL Injection",
    "severity": "high",
    "source": "Nuclei",
    "template_id": "sqli-1",
    "matched_at": "http://127.0.0.1:8000/?id=1",
    "evidence": "raw engine observation",
}


def _record(sid="s1", at=100.0, execution_id="exec-1"):
    # Windows' coarse clock can return the same float on back-to-back calls, so the
    # test clock is injected at the capture boundary rather than relying on wall time.
    with patch.object(evidence.time, "time", return_value=at):
        records, _, _ = evidence.capture_evidence(
            [FINDING], sid, owner="owner", org_id="org", execution_id=execution_id)
    assert records
    return records[0]


def _genuine_cert():
    return {
        "status": "PASS - all identified issues resolved",
        "engine": "completed",
        "before": 1,
        "after": 0,
        "results": [{"template_id": "sqli-1", "name": FINDING["name"],
                     "resolved": True}],
    }


# ---------------------------------------------------------------------------
# Evidence authenticity
# ---------------------------------------------------------------------------

def test_cross_session_evidence_is_never_reused():
    foreign = _record(sid="other", at=10.0)
    foreign["verification_state"] = "verified"

    records, _, _ = evidence.capture_evidence(
        [FINDING], "s1", existing=[foreign], owner="owner", org_id="org")
    assert len(records) == 1
    assert records[0]["id"].startswith("evid:s1:ev:")
    assert records[0]["verification_state"] == "unverified"
    assert evidence.record_binding_valid(records[0], "s1") is True
    assert evidence.record_binding_valid(foreign, "s1") is False


def test_altered_hash_and_status_only_claim_are_downgraded_for_reporting():
    rec = _record()
    updated, verified = evidence.mark_verification(
        [rec], rec["finding_ref"], "verified", actor="analyst",
        certificate_ref="artifact:s1:verification_certificate:v1",
        certificate=_genuine_cert(), sid="s1")
    assert verified is not None

    idx = {"evidence": updated}
    assert evidence.trusted_findings([FINDING], "s1", idx,
                                     certificate=_genuine_cert())[0][
                                         "verification_status"] == "verified"

    tampered = [{**updated[0], "raw": "attacker replacement"}]
    downgraded = evidence.trusted_findings([FINDING], "s1",
                                           {"evidence": tampered},
                                           certificate=_genuine_cert())[0]
    assert downgraded["verification_status"] == "unverified"
    assert downgraded["evidence_trust"] == "invalid_hash"

    # A bare status field with no evidence record is never a verification.
    missing = evidence.trusted_findings(
        [{**FINDING, "verification_status": "verified"}], "s1",
        {"evidence": []}, certificate=_genuine_cert())[0]
    assert missing["verification_status"] == "unverified"
    assert missing["evidence_trust"] == "missing"


def test_stale_observation_is_not_current_evidence():
    rec = _record(at=100.0)
    idx = {"evidence": [rec]}
    # A later engine emission makes this record stale even though its bytes are intact.
    stale = evidence.trusted_findings([FINDING], "s1", idx,
                                      latest_observation_at=101.0)[0]
    assert stale["verification_status"] == "unverified"
    assert stale["evidence_trust"] == "stale"
    # The same record is current relative to its own observation boundary.
    current = evidence.trusted_findings([FINDING], "s1", idx,
                                        latest_observation_at=100.0)[0]
    assert current["evidence_trust"] == "unverified"


def test_reobservation_by_new_execution_is_chained():
    clock = iter((100.0, 101.0))
    with patch.object(evidence.time, "time", side_effect=lambda: next(clock)):
        first, _, _ = evidence.capture_evidence(
            [FINDING], "s1", owner="owner", org_id="org",
            execution_id="exec-1")
        rec = first[0]
        again, _, _ = evidence.capture_evidence(
            [FINDING], "s1", existing=[rec], owner="owner", org_id="org",
            execution_id="exec-2")
    assert [e["event"] for e in again[0]["custody"]][-1] == "reobserved"
    assert again[0]["execution_id"] == "exec-2"
    assert again[0]["last_observed_at"] == 101.0
    assert again[0]["last_observed_at"] > rec["last_observed_at"]


def test_verification_rejects_non_genuine_certificate():
    rec = _record()
    with pytest.raises(ValueError, match="completed re-scan"):
        evidence.mark_verification(
            [rec], rec["finding_ref"], "verified",
            certificate_ref="artifact:s1:verification_certificate:v1",
            certificate={"engine": "unavailable", "status": "FAIL - re-scan",
                         "results": [{"resolved": True}]}, sid="s1")


def test_apply_verification_ignores_fabricated_results_without_certificate():
    items = [{"finding_ref": "finding:s1:0", "template_id": "sqli-1",
              "status": "fixed"}]
    results = [{"template_id": "sqli-1", "resolved": True}]
    assert apply_verification(items, results, "cert:1")  # legacy helper path

    items = [{"finding_ref": "finding:s1:0", "template_id": "sqli-1",
              "status": "fixed"}]
    assert apply_verification(items, results, "cert:2",
                              certificate={"engine": "busy",
                                           "status": "FAIL - re-scan could not run",
                                           "results": results}) == []
    assert items[0]["status"] == "fixed"


def test_scanner_failure_is_not_a_clean_diff():
    from aegis.intel import engines as engines_mod

    with patch.object(scanner.settings, "PATHS", {
            "nuclei": "C:/fake/nuclei.exe",
            "templates": "C:/fake/templates",
            "nuclei_cache": "C:/fake/cache"}), \
            patch.object(scanner.Path, "exists", return_value=True), \
            patch.object(scanner.exec_control, "authorize_engine_targets",
                         return_value=[SimpleNamespace(pinned_url="http://x.test")]), \
            patch.object(scanner.exec_control, "validate_engine_argv"), \
            patch.object(scanner.exec_control, "engine_dns_proxy",
                         return_value=_NullProxy()), \
            patch.object(scanner.exec_control, "safe_subprocess_env",
                         return_value={}), \
            patch.object(scanner.exec_control, "safe_subprocess_cwd",
                         return_value="C:/fake"), \
            patch.object(engines_mod, "_run", return_value=None), \
            patch.object(engines_mod, "_failure_status", return_value="timed_out"), \
            patch.object(engines_mod, "_last_run_key", return_value="nuclei"), \
            patch.dict(engines_mod._LAST_RUN, {"nuclei": {"error": "timed out"}}):
        with pytest.raises(scanner.NucleiExecutionError):
            scanner.run_nuclei("http://x.test")

    failed = {"engine": "failed", "before_count": 1, "after_count": 0,
              "fixed_ids": [], "remaining": [], "fully_resolved": False,
              "results": [{"resolved": False}], "timestamp": "now"}
    assert certificate(failed, "http://x.test")["status"].startswith("FAIL")


class _NullProxy:
    def __enter__(self):
        return {}

    def __exit__(self, *exc):
        return False


# ---------------------------------------------------------------------------
# Audit and artifact durability
# ---------------------------------------------------------------------------

def test_audit_corrupt_lines_are_surfaced(monkeypatch, tmp_path):
    from aegis.observability import audit

    monkeypatch.setattr(audit.settings, "DATA_DIR", tmp_path / "data")
    audit.reset_cache()
    ledger = audit.audit_path()
    ledger.parent.mkdir(parents=True)
    audit.append("ok", path=ledger)
    with ledger.open("a", encoding="utf-8") as handle:
        handle.write("{not json\n")

    assert audit.corrupt_lines(ledger) == [2]
    assert audit.verify_chain(ledger) is False
    assert audit.verify_against_anchor(ledger)["reason"] == "chain_invalid"
    with pytest.raises(ValueError, match="corrupt lines"):
        audit.entries(ledger, strict=True)
    audit.reset_cache()


def test_restore_rejects_divergent_audit_snapshot_and_rolls_back(
        monkeypatch, tmp_path):
    from aegis.observability import audit
    from aegis.storage import backup as backup_mod

    root = tmp_path / "data"
    for name in ("sessions", "artifacts", "audit"):
        (root / name).mkdir(parents=True)
    ledger = root / "audit" / "audit.jsonl"
    anchor = tmp_path / "external" / "anchor.json"
    anchor.parent.mkdir()
    monkeypatch.setattr(audit.settings, "DATA_DIR", root)
    monkeypatch.setattr(audit.settings, "AUDIT_ANCHOR_PATH", str(anchor))
    audit.reset_cache()

    rec = audit.append("original", path=ledger, outcome="allowed")
    audit.write_anchor(rec["hash"], rec["seq"], ledger=ledger, path=anchor)
    original = ledger.read_text(encoding="utf-8")
    snap = backup_mod.backup(root)

    # Tamper with the snapshot ledger after the anchor was written.
    (snap / "audit" / "audit.jsonl").write_text(
        original + json.dumps({"seq": 1, "at": 1.0, "event": "injected",
                               "hash": "f" * 64, "prev_hash": rec["hash"]}) + "\n",
        encoding="utf-8")

    with pytest.raises(ValueError, match="failed verification"):
        backup_mod.restore(snap, root)
    assert ledger.read_text(encoding="utf-8") == original
    audit.reset_cache()


def test_artifact_invalid_registry_shape_rebuilds_and_hash_is_verified(tmp_path):
    from aegis.artifacts import ArtifactRegistry, _content_hash

    root = tmp_path / "artifacts"
    root.mkdir()
    (root / "registry.json").write_text('["not", "a", "registry"]',
                                        encoding="utf-8")
    reg = ArtifactRegistry(root)
    assert reg._data["artifacts"] == {}

    rec = reg.create("s1", "attack_path", {"steps": [1]},
                     content_hash=_content_hash({"steps": [1]}))
    assert reg.manifest(rec["id"])["content_hash_valid"] is True
    payload_path = reg.serve_path(rec["id"])
    payload_path.write_text('{"steps":[2]}', encoding="utf-8")
    assert reg.manifest(rec["id"])["content_hash_valid"] is False
    with pytest.raises(ValueError, match="only generating/error"):
        reg.ready(rec["id"], payload={"steps": [3]})


# ---------------------------------------------------------------------------
# Concurrency / terminal state
# ---------------------------------------------------------------------------

def test_late_completion_cannot_overwrite_canceled_execution():
    from aegis.execution import CANCELED, DONE, ExecutionContext

    ctx = ExecutionContext(session_id="late")
    ctx.start()
    ctx.cancel("operator")
    ctx.mark_canceled()
    assert ctx.complete(DONE) == CANCELED
    assert ctx.state == CANCELED


def test_double_start_is_refused_without_spawning_a_second_pipeline(monkeypatch):
    from aegis.web import driver

    starts = []

    def fake_run():
        starts.append(1)

    monkeypatch.setattr(driver.agent, "run", fake_run)
    monkeypatch.setattr(driver, "persist", lambda session: True)
    session = driver.Session("concurrent", "http://127.0.0.1:9/")
    session.start()
    with pytest.raises(RuntimeError, match="already has a live execution"):
        session.start()
    session.thread.join(5)
    assert len(starts) == 1
    assert session.data["_last_execution_finished_at"] is not None


# ---------------------------------------------------------------------------
# Engine-backed verification and anchor trust
# ---------------------------------------------------------------------------

def test_explicit_adapter_verification_is_scope_bound(monkeypatch):
    from types import SimpleNamespace
    from aegis.intel import verification
    from aegis.fixes import verify_fixes, certificate

    monkeypatch.setattr("aegis.fixes.execution.resolve_and_pin",
                        lambda target: SimpleNamespace(pinned_url=target))
    monkeypatch.setattr("aegis.fixes.rate_mod.limiter.verify_slot",
                        lambda: MagicMock())

    def _empty_retest(target, *, timeout=300, scope=None, **_kw):
        # The adapter - not the caller - produced this empty observation.
        return verification.VerificationRun(engine="AEGIS Passive", findings=[],
                                            observed_count=0)

    monkeypatch.setattr(verification, "adapter_for", lambda _name: _empty_retest)
    items = [
        {"template_id": "in-scope", "name": "in"},
        {"template_id": "out-of-scope", "name": "out"},
    ]
    result = verify_fixes("http://x.test", ["in-scope", "out-of-scope"], items=items,
                          engine="AEGIS Passive", verification_scope=["in-scope"])
    assert result["engine"] == "completed"
    assert result["verification_engine"] == "AEGIS Passive"
    assert result["before_count"] == 1
    assert result["fixed_ids"] == ["in-scope"]
    assert [r["resolved"] for r in result["results"]] == [True, False]
    assert certificate(result, "http://x.test")["status"].startswith("PASS")


def test_unsupported_and_failed_adapters_never_resolve(monkeypatch):
    from types import SimpleNamespace
    from aegis.intel import verification
    from aegis.fixes import verify_fixes, certificate

    items = [{"template_id": "t1", "name": "F1"}]
    unsupported = verify_fixes("http://x.test", ["t1"], items=items,
                               engine="Synthetic Success Engine")
    assert unsupported["engine"] == "unavailable"
    assert unsupported["fixed_ids"] == []
    assert certificate(unsupported, "http://x.test")["status"].startswith("FAIL")

    monkeypatch.setattr("aegis.fixes.execution.resolve_and_pin",
                        lambda target: SimpleNamespace(pinned_url=target))
    monkeypatch.setattr("aegis.fixes.rate_mod.limiter.verify_slot",
                        lambda: MagicMock())

    def _broken(target, *, timeout=300, scope=None, **_kw):
        raise verification.VerificationEngineError("engine exited before observation")

    monkeypatch.setattr(verification, "adapter_for", lambda _name: _broken)
    failed = verify_fixes("http://x.test", ["t1"], items=items,
                          engine="AEGIS Passive")
    assert failed["engine"] == "failed"
    assert failed["fixed_ids"] == []
    assert all(not r["resolved"] for r in failed["results"])
    assert certificate(failed, "http://x.test")["status"].startswith("FAIL")


def test_passive_adapter_verifies_real_loopback_finding(monkeypatch):
    """Actual supported engine, actual loopback target, actual remediation.

    The fixture first omits HSTS, then the harness changes the HTTP response itself. The
    adapter re-runs AEGIS Passive against the same authorized URL; no certificate field
    is hand-built and no engine output is injected by the test.
    """
    import threading as _threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from config import settings as cfg
    from aegis.intel import verification
    from aegis.intel.evidence import certificate_supports_verification
    from aegis.fixes import verify_fixes, certificate

    class HeaderFixture(BaseHTTPRequestHandler):
        hardened = False

        def do_GET(self):
            body = b"<html><body>loopback verification fixture</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            if self.hardened:
                self.send_header("Strict-Transport-Security", "max-age=31536000")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), HeaderFixture)
    thread = _threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    url = f"http://127.0.0.1:{port}/"
    try:
        monkeypatch.setattr(cfg, "TARGET_ENFORCEMENT", True)
        monkeypatch.setattr(cfg, "EXECUTION_ISOLATION_ENFORCEMENT", True)
        monkeypatch.setattr(cfg, "ALLOWED_TARGETS", [f"127.0.0.1:{port}"])

        before = verification.run_passive(
            url, scope=["hd-strict-transport-security"])
        assert before.status == "completed"
        assert [f["template_id"] for f in before.findings] == [
            "hd-strict-transport-security"]

        HeaderFixture.hardened = True
        after = verification.run_passive(
            url, scope=["hd-strict-transport-security"])
        assert after.status == "completed" and after.findings == []
        assert after.observed_count > 0  # the engine really re-ran

        result = verify_fixes(
            url, ["hd-strict-transport-security"],
            items=[{"template_id": "hd-strict-transport-security",
                    "name": "Missing HSTS header"}],
            engine="AEGIS Passive")
        cert = certificate(result, url)
        assert result["engine"] == "completed"
        assert result["verification_engine"] == "AEGIS Passive"
        assert result["fixed_ids"] == ["hd-strict-transport-security"]
        assert cert["status"].startswith("PASS")
        assert certificate_supports_verification(cert) is True
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)


def test_keyed_anchor_detects_forged_self_hash(monkeypatch, tmp_path):
    from aegis.observability import audit

    root = tmp_path / "data"
    anchor = tmp_path / "external" / "anchor.json"
    anchor.parent.mkdir(parents=True)
    monkeypatch.setattr(audit.settings, "DATA_DIR", root)
    monkeypatch.setattr(audit.settings, "AUDIT_ANCHOR_PATH", str(anchor))
    monkeypatch.setattr(audit.settings, "AUDIT_ANCHOR_WITNESS_KEY", "unit-witness-key")
    audit.reset_cache()
    try:
        audit.append("keyed", outcome="allowed")
        status = audit.verify_ledger()
        assert status["ok"] is True
        assert status["anchor_trust"] == "keyed_hmac"

        doc = json.loads(anchor.read_text(encoding="utf-8"))
        doc["last_hash"] = "1" * 64
        body = {k: v for k, v in doc.items()
                if k not in ("anchor_hash", "witness", "witness_algorithm")}
        doc["anchor_hash"] = audit._hash(body)  # self-hash recomputed; witness is not
        anchor.write_text(json.dumps(doc), encoding="utf-8")
        assert audit.read_anchor() is None
        assert audit.verify_ledger()["ok"] is False
    finally:
        audit.reset_cache()


def test_keyed_anchor_survives_valid_restore(monkeypatch, tmp_path):
    from aegis.observability import audit
    from aegis.storage import backup as backup_mod

    root = tmp_path / "data"
    anchor = tmp_path / "external" / "anchor.json"
    anchor.parent.mkdir(parents=True)
    for name in ("sessions", "artifacts", "audit"):
        (root / name).mkdir(parents=True)
    monkeypatch.setattr(audit.settings, "DATA_DIR", root)
    monkeypatch.setattr(audit.settings, "AUDIT_ANCHOR_PATH", str(anchor))
    monkeypatch.setattr(audit.settings, "AUDIT_ANCHOR_WITNESS_KEY", "restore-witness")
    audit.reset_cache()
    try:
        audit.append("before-restore", outcome="allowed")
        snap = backup_mod.backup(root)
        backup_mod.restore(snap, root)
        status = audit.verify_ledger()
        assert status["ok"] is True
        assert status["anchor_trust"] == "keyed_hmac"
        assert anchor.exists()  # the witness anchor was not restored from the snapshot
    finally:
        audit.reset_cache()
