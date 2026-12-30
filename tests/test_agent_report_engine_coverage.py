"""The automatic assessment report must retain the session's engine outcomes."""

from aegis import agent


def test_agent_passes_recorded_engine_statuses_to_report(monkeypatch):
    statuses = {"httpx": "completed", "ffuf": "completed", "Nuclei": "unavailable"}
    captured = {}

    monkeypatch.setattr(agent, "_intro", lambda: None)
    monkeypatch.setattr(agent, "_collect_target", lambda: "http://127.0.0.1:18180/")
    monkeypatch.setattr(agent, "_stage_fingerprint", lambda target: {
        "final_url": target, "title": "Local fixture", "products": []
    })
    monkeypatch.setattr(agent, "_stage_scan", lambda target, fingerprint: [
        {"name": "Observed header gap", "severity": "low", "source": "AEGIS Passive"}
    ])
    monkeypatch.setattr(agent, "_summarize_findings", lambda findings: None)
    monkeypatch.setattr(agent, "_stage_connect", lambda findings, fingerprint: {"steps": []})
    monkeypatch.setattr(agent.risk_mod, "assess", lambda findings: {
        "severity_breakdown": {}, "drivers": [], "top_risk": None,
        "probability": 0, "expected_loss": 0, "score": 0,
    })
    monkeypatch.setattr(agent.risk_mod, "narrate", lambda risk, observations=None: "Local test")
    monkeypatch.setattr(agent, "map_findings", lambda findings: [])
    monkeypatch.setattr(agent, "generate_fix", lambda finding: {"finding": finding})
    monkeypatch.setattr(agent, "_observations", lambda findings: [])
    monkeypatch.setattr(agent.ui, "session_data", lambda kind: statuses if kind == "engines" else {})
    monkeypatch.setattr(agent.ui, "ask", lambda prompt, default=None, prompt_type=None: default or "pdf")
    monkeypatch.setattr(agent.ui, "banner", lambda: None)
    monkeypatch.setattr(agent.ui, "header", lambda text: None)
    monkeypatch.setattr(agent.ui, "info", lambda text: None)
    monkeypatch.setattr(agent.ui, "ok", lambda text: None)
    monkeypatch.setattr(agent.ui, "warn", lambda text: None)
    monkeypatch.setattr(agent.ui, "emit_data", lambda kind, payload: None)
    monkeypatch.setattr(agent, "gate", lambda stage, message: stage in {"scan", "connect", "risk"})
    monkeypatch.setattr(agent, "offer", lambda stage, accepted: None)

    def build(*args, **kwargs):
        captured.update(kwargs)
        return "local-report.pdf"

    monkeypatch.setattr(agent.report_mod, "build", build)

    agent.run()

    assert captured["engines"] == statuses
