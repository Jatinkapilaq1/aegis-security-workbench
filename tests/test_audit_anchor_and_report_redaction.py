"""WP-09: external audit anchor, truncation detection and report-boundary redaction.

BASE-013: externally retained last-hash anchor outside DATA_DIR + verification procedure.
F1-23: tail truncation / tail replacement detected against the anchor (verify_chain alone
       cannot detect a truncated tail because the remaining prefix is still a valid chain).
F1-24: registered-secret redaction applied at the report boundary, on a copy only.
Preserved: chain format unchanged; audit records carry no raw evidence or credentials;
           log file remains outside DATA_DIR (OBS-7).
"""
import json
from pathlib import Path

import pytest

from config import settings
from aegis.observability import audit
from aegis.observability.redact import redactor

SECRET = "aegis-report-secret-9f3c7b"


@pytest.fixture
def anchored(monkeypatch, tmp_path):
    """Product ledger + external anchor under a temp data root, no shared state."""
    data_root = tmp_path / "data"
    data_root.mkdir()
    anchor = tmp_path / "external" / "anchor.json"
    monkeypatch.setattr(settings, "DATA_DIR", data_root)
    monkeypatch.setattr(settings, "AUDIT_ANCHOR_PATH", str(anchor))
    audit.reset_cache()
    ledger = audit.audit_path()
    yield {"ledger": ledger, "anchor": anchor, "data_root": data_root}
    audit.reset_cache()


def _append_default(n):
    records = []
    for i in range(n):
        records.append(audit.append("test.event", actor=f"fp-{i}", outcome="allowed",
                                    fields={"i": i}))
    return records


# ---------------------------------------------------------------------------
# BASE-013: external anchor and verification after restart
# ---------------------------------------------------------------------------
def test_anchor_is_outside_data_dir(anchored):
    assert audit.anchor_path() == anchored["anchor"]
    assert not str(audit.anchor_path()).startswith(str(anchored["data_root"]))


def test_anchor_refused_inside_data_dir(anchored, monkeypatch):
    inside = anchored["data_root"] / "anchor.json"
    with pytest.raises(ValueError, match="outside DATA_DIR"):
        audit.write_anchor(audit.GENESIS, 0, path=inside)
    with pytest.raises(ValueError, match="outside DATA_DIR"):
        audit.read_anchor(inside)


def test_chain_and_anchor_verify_after_restart(anchored):
    _append_default(3)
    assert audit.anchor_path().exists()
    # Simulate a process restart: drop the in-memory tail/seq caches only.
    audit.reset_cache()
    assert audit.verify_chain() is True
    status = audit.verify_against_anchor()
    assert status["ok"] is True
    assert status["reason"] == "ok"
    assert status["anchor_seq"] == status["ledger_seq"] == 2
    assert status["anchor_last_hash"] == status["ledger_last_hash"]
    # A fresh append after the restart continues the same verifiable chain.
    rec = audit.append("post.restart", outcome="allowed")
    assert rec["seq"] == 3
    assert audit.verify_chain() is True
    assert audit.verify_ledger()["ok"] is True


def test_anchor_self_integrity_detected(anchored):
    _append_default(2)
    doc = json.loads(anchored["anchor"].read_text(encoding="utf-8"))
    doc["seq"] = 999  # tamper with the external anchor itself
    anchored["anchor"].write_text(json.dumps(doc), encoding="utf-8")
    assert audit.read_anchor() is None
    assert audit.verify_against_anchor()["reason"] == "no_anchor"


# ---------------------------------------------------------------------------
# F1-23: truncation / tail replacement detection
# ---------------------------------------------------------------------------
def test_tail_truncation_detected_and_append_refused(anchored):
    _append_default(3)
    lines = anchored["ledger"].read_text(encoding="utf-8").splitlines()
    anchored["ledger"].write_text("\n".join(lines[:2]) + "\n", encoding="utf-8")
    audit.reset_cache()

    # The remaining prefix is still internally valid: verify_chain alone cannot see it.
    assert audit.verify_chain() is True
    status = audit.verify_against_anchor()
    assert status["reason"] == "tail_truncated"
    assert status["ledger_seq"] < status["anchor_seq"]
    assert status["ok"] is False

    # A compromised ledger must never silently re-anchor itself.
    with pytest.raises(ValueError, match="anchor verification"):
        audit.append("after.truncation", outcome="allowed")
    assert len(audit.entries()) == 2


def test_tail_replacement_detected_as_divergence(anchored):
    _append_default(3)
    lines = anchored["ledger"].read_text(encoding="utf-8").splitlines()
    anchored["ledger"].write_text("\n".join(lines[:2]) + "\n", encoding="utf-8")
    audit.reset_cache()
    # Build a DIFFERENT valid third record with an explicit path (no anchor refresh).
    audit.append("replaced.tail", outcome="allowed", path=anchored["ledger"])
    status = audit.verify_against_anchor()
    assert audit.verify_chain() is True
    assert status["reason"] == "divergence"
    assert status["ledger_seq"] == status["anchor_seq"]
    assert status["ledger_last_hash"] != status["anchor_last_hash"]


def test_edit_in_middle_detected_as_chain_invalid(anchored):
    _append_default(3)
    entries = audit.entries()
    entries[1]["outcome"] = "edited"
    anchored["ledger"].write_text(
        "\n".join(json.dumps(e) for e in entries) + "\n", encoding="utf-8")
    assert audit.verify_chain() is False
    assert audit.verify_against_anchor()["reason"] == "chain_invalid"


# ---------------------------------------------------------------------------
# F1-24: report-boundary redaction (copy only; session data untouched)
# ---------------------------------------------------------------------------
def test_generated_report_has_no_registered_secret_and_session_data_preserved(
        monkeypatch, tmp_path):
    from aegis.reporting import report as report_mod

    monkeypatch.setitem(settings.PATHS, "reports", tmp_path)
    captured = {}

    def fake_writer(data, path):
        captured.update(data)
        Path(path).write_bytes(b"%PDF-1.4 synthetic")

    monkeypatch.setattr(report_mod, "_to_pdf", fake_writer)
    findings = [{"name": "SQL Injection", "severity": "high", "source": "nuclei",
                 "info": f"leaked credential token={SECRET}", "matched_at": "http://x.test/",
                 "evidence": "response body"}]
    attack = {"steps": [], "narrative": f"note: {SECRET}", "fix_order": []}
    redactor.register_secrets([SECRET])
    try:
        path = report_mod.build("http://x.test", {"final_url": "http://x.test"},
                                findings, attack, {"score": 0}, f"narrative {SECRET}",
                                fmt="pdf", engines={"nuclei": "completed"})
    finally:
        redactor.clear_secrets()

    rendered = json.dumps(captured, default=str)
    assert SECRET not in rendered
    assert "***" in rendered
    # The caller's objects were NOT mutated - only the report copy was redacted.
    assert SECRET in findings[0]["info"]
    assert SECRET in attack["narrative"]
    assert Path(path).read_bytes() == b"%PDF-1.4 synthetic"


def test_report_redaction_applies_to_non_pdf_writers(monkeypatch, tmp_path):
    from aegis.reporting import report as report_mod

    monkeypatch.setitem(settings.PATHS, "reports", tmp_path)
    captured = {}

    def fake_writer(data, path):
        captured.update(data)
        Path(path).write_bytes(b"synthetic")

    monkeypatch.setattr(report_mod, "_to_docx", fake_writer)
    redactor.register_secrets([SECRET])
    try:
        report_mod.build("http://x.test", {}, [], {}, {}, f"text {SECRET}", fmt="docx")
    finally:
        redactor.clear_secrets()
    assert SECRET not in json.dumps(captured, default=str)


# ---------------------------------------------------------------------------
# INV-5 / INV-6: audit records contain no raw evidence or credentials
# ---------------------------------------------------------------------------
def test_audit_record_shape_has_no_raw_payload(anchored):
    # This is the classification-safe shape used by product callers (e.g. report.generated:
    # identifiers and counts, never evidence bodies or credential values).
    record = audit.append(
        "report.generated", actor="fp", org_id="org", subject="sid-1", outcome="allowed",
        fields={"name": "AEGIS_audit_x.pdf", "fmt": "pdf", "evidence_refs": 2,
                "case_refs": 1, "proof_refs": 0})
    serialised = json.dumps(record)
    assert SECRET not in serialised
    assert "Authorization" not in serialised
    assert "Bearer" not in serialised
    assert "raw evidence" not in serialised
    assert set(record) == {"seq", "at", "event", "actor", "org_id", "subject",
                           "outcome", "fields", "prev_hash", "hash"}
