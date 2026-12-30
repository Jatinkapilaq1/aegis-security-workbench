"""Version probes must not spawn subprocesses at import/resolution by default."""
from __future__ import annotations

import subprocess
from config import settings


def test_version_probes_disabled_by_default(monkeypatch):
    monkeypatch.delenv("AEGIS_PROBE_TOOL_VERSIONS_AT_IMPORT", raising=False)
    calls = []

    def boom(*a, **k):
        calls.append((a, k))
        raise AssertionError("subprocess.run must not be called when probes disabled")

    monkeypatch.setattr(settings.subprocess, "run", boom)
    assert settings._probe_httpx_version("httpx") == "unprobed"
    assert settings._probe_gitleaks_version("gitleaks") == "unprobed"
    assert settings._probe_osv_scanner_version("osv-scanner") == "unprobed"
    assert settings._probe_dnsx_version("dnsx") == "unprobed"
    assert calls == []


def test_version_probes_explicit_opt_in_uses_contained_probe(monkeypatch):
    monkeypatch.setenv("AEGIS_PROBE_TOOL_VERSIONS_AT_IMPORT", "1")
    seen = {}

    class R:
        stdout = "httpx v1.2.3\n"
        stderr = ""
        returncode = 0

    def fake_probe(cmd, *, timeout=20, cwd=None):
        seen["cmd"] = cmd
        seen["timeout"] = timeout
        seen["cwd"] = cwd
        return R()

    # Must use contained probe path, not direct subprocess.run.
    monkeypatch.setattr(settings, "_contained_probe", fake_probe)
    monkeypatch.setattr(settings.subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(AssertionError("direct subprocess.run forbidden")))
    out = settings._probe_httpx_version("C:/tools/httpx.exe")
    assert out == "1.2.3"
    assert seen["cmd"] == ["C:/tools/httpx.exe", "-version"]
    assert seen["timeout"] == 20
    assert "httpx.exe" in str(seen["cwd"]).lower() or seen["cwd"] is not None
