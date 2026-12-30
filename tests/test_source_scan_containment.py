"""Source-scan clone must use the contained launcher (no direct subprocess)."""
from __future__ import annotations

import ast
from pathlib import Path
from types import SimpleNamespace

from config import settings
from aegis.intel import engines, source_scan


def test_source_scan_has_no_direct_subprocess_spawn():
    source = Path(source_scan.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    forbidden = {"run", "Popen", "call", "check_output", "check_call", "system"}
    hits = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            hits += [a.name for a in node.names if a.name == "subprocess"]
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr in forbidden:
                hits.append(node.func.attr)
    assert hits == []


def test_scan_repo_clone_uses_contained_runner_and_safe_env(monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "PATHS", {**settings.PATHS,
                                           "source_scans": tmp_path / "srcscans"})
    monkeypatch.setattr(source_scan.ui, "info", lambda *a, **k: None)
    monkeypatch.setattr(source_scan.ui, "warn", lambda *a, **k: None)
    monkeypatch.setattr(engines, "_LAST_RUN", {})

    captured = {}

    def fake_run(cmd, *, timeout, env, cwd):
        captured["cmd"] = list(cmd)
        captured["timeout"] = timeout
        captured["env"] = dict(env)
        captured["cwd"] = cwd
        # create a fake cloned file so scan continues safely
        repo_dir = Path(cmd[-1])
        repo_dir.mkdir(parents=True, exist_ok=True)
        (repo_dir / "README.md").write_text("ok", encoding="utf-8")
        return SimpleNamespace(stdout="", stderr="", returncode=0)

    monkeypatch.setattr(engines, "_run", fake_run)
    monkeypatch.setattr(source_scan.exec_control, "safe_subprocess_env",
                        lambda extra=None, proxy=None: {"PATH": "C:\\Windows\\System32"})
    monkeypatch.setattr(source_scan.exec_control, "safe_subprocess_cwd",
                        lambda workdir, root=None: str(workdir))

    findings = source_scan.scan_repo("https://github.com/example/demo")

    assert findings == []
    assert captured["cmd"][:4] == ["git", "clone", "--depth", "1"]
    assert captured["cmd"][4] == "--quiet"
    assert captured["cmd"][5].endswith("github.com/example/demo")
    assert captured["timeout"] == 300
    assert captured["env"] == {"PATH": "C:\\Windows\\System32"}
    assert "HOME" not in captured["env"]
    assert "USERPROFILE" not in captured["env"]


def test_scan_repo_clone_failure_is_not_a_success(monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "PATHS", {**settings.PATHS,
                                           "source_scans": tmp_path / "srcscans"})
    monkeypatch.setattr(source_scan.ui, "info", lambda *a, **k: None)
    monkeypatch.setattr(source_scan.ui, "warn", lambda *a, **k: None)
    monkeypatch.setattr(engines, "_LAST_RUN", {})
    monkeypatch.setattr(source_scan.exec_control, "safe_subprocess_env",
                        lambda extra=None, proxy=None: {"PATH": "x"})
    monkeypatch.setattr(source_scan.exec_control, "safe_subprocess_cwd",
                        lambda workdir, root=None: str(workdir))
    monkeypatch.setattr(engines, "_run", lambda *a, **k: None)
    monkeypatch.setattr(engines, "_failure_status", lambda name: "containment_failed")
    assert source_scan.scan_repo("https://github.com/example/demo") == []
