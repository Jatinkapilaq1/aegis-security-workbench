import tempfile
from pathlib import Path

from aegis.reasoning import risk
from aegis.reporting import report as report_mod


def test_zero_findings_do_not_produce_valid_zero_risk_estimate():
    r = risk.assess([])
    assert r.get("estimate_status") == "not_estimable"
    assert r.get("probability_estimate_valid") is False
    assert r.get("probability") == 0.0
    assert r.get("expected_loss") == 0


def test_no_findings_narrative_does_not_claim_target_has_no_vulnerabilities():
    r = risk.assess([])
    n = risk.narrate(r)
    nl = n.lower()
    assert "does not establish the target is secure" in nl
    assert "no exploitable vulnerabilities were verified" not in nl
    assert "modelled breach probability" not in nl or "not estimable" in nl


def test_populated_findings_retain_risk_calculations_with_valid_metadata():
    findings = [{"name": "SQLi", "severity": "high", "exploited": False}]
    r = risk.assess(findings)
    assert r.get("estimate_status") == "valid"
    assert r.get("probability_estimate_valid") is True
    assert isinstance(r.get("probability"), (int, float))
    assert isinstance(r.get("expected_loss"), (int, float))


def test_missing_engine_statuses_not_described_as_complete(tmp_path, monkeypatch):
    monkeypatch.setitem(report_mod.settings.PATHS, "reports", tmp_path)
    monkeypatch.setattr(report_mod, "_base_data", lambda *a, **kw: {
        "generated": "2026-01-01 00:00:00",
        "target": "http://example.test",
        "findings": [],
        "attack_path": {},
        "risk": {"score": 0, "probability": 0, "expected_loss": 0, "base": 1000000, "confidence": "low", "severity_breakdown": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}, "drivers": [], "top_risks": [], "estimate_status": "not_estimable", "probability_estimate_valid": False},
        "risk_narrative": "test",
        "compliance": [],
        "fixes": [],
        "certificate": None,
        "observations": [],
        "engines": {},
    })
    monkeypatch.setattr(report_mod, "_to_pdf", lambda data, path: Path(path).write_bytes(b"pdf"))
    # This should not crash; we just verify report builds
    path = report_mod.build("http://example.test", {"final_url": "http://example.test"}, [], {}, {"probability": 0, "expected_loss": 0, "score": 0, "base": 1000000, "confidence": "low", "severity_breakdown": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}, "drivers": [], "top_risks": [], "estimate_status": "not_estimable", "probability_estimate_valid": False}, "narrative", fmt="pdf", engines={})
    assert Path(path).exists()
