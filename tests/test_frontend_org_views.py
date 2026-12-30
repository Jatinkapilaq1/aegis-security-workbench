"""Frontend wiring for the organization-level Intelligence and Local Agent views.

These are static-contract tests: they assert that the workspace shell, the view
registry and the API client agree on the same destinations and endpoints. They do not
execute the browser bundle (no DOM harness is introduced), but they catch the drift that
would otherwise make a nav button a dead end or a panel call a non-existent route.
"""
import re
from pathlib import Path

STATIC = Path(__file__).resolve().parent.parent / "aegis" / "web" / "static"


def _read(*parts):
    return (STATIC.joinpath(*parts)).read_text(encoding="utf-8")


def test_workspace_shell_has_nav_and_sections_for_org_views():
    html = _read("workspace.html")
    views = set(re.findall(r'data-view="([a-z]+)"', html))
    assert {"dashboard", "assessment", "findings", "investigation", "intel",
            "agents", "remediation", "report"} <= views
    for view in ("intel", "agents"):
        assert f'id="view-{view}"' in html
        assert f'id="view-{view}-panel"' in html


def test_main_js_registers_org_views_and_their_panels():
    main = _read("js", "main.js")
    assert "from './intel.js'" in main
    assert "from './agents.js'" in main
    assert "new IntelligencePanel" in main
    assert "new LocalAgentPanel" in main
    # Both views are addressable and reachable without a bound assessment when enabled.
    assert "'intel'" in main and "'agents'" in main
    assert "orgViewEnabled" in main
    assert "setSession(" in main
    # The feature slice carries the intelligence flag from /api/health.
    assert "intel: !!(health.features && health.features.intel)" in main


def test_api_client_exposes_intel_and_agent_endpoints():
    api = _read("js", "api.js")
    for needle in (
        "/api/intel/search",
        "/api/intel/indicators/",
        "/intel`",                 # session enrichment path
        "/api/intel/refresh",
        "/api/agents",
        "/api/agents/register",
        "/revoke",
        "/jobs",
    ):
        assert needle in api, needle


def test_intel_panel_preserves_never_a_finding_doctrine():
    intel = _read("js", "intel.js")
    assert "never_a_finding" in intel
    assert "never a confirmed local finding" in intel
    assert "api.intelSearch" in intel
    assert "api.intelIndicator" in intel
    assert "api.intelRefresh" in intel
    # Honest restricted/empty states rather than fabricated indicators.
    assert "AEGIS_FEATURE_CTI" in intel
    assert "No cached intelligence feeds are present" in intel


def test_agent_panel_uses_backend_owned_enrollment_and_dispatch():
    agents = _read("js", "agents.js")
    assert "api.registerAgent" in agents
    assert "api.revokeAgent" in agents
    assert "api.agentJobs" in agents
    assert "api.dispatchAgentJob" in agents
    assert "AEGIS_FEATURE_AGENTS" in agents
    # The credential is shown once and is never persisted by the panel.
    assert "shown once" in agents
    assert "localStorage" not in agents
    assert "sessionStorage" not in agents
