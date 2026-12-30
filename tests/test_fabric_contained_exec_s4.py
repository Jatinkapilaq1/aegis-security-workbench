"""S4: fabric execution sites routed through contained launcher (synthetic, no real binaries)."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from aegis.fabric import contained_exec


class FakeGuard:
    def __init__(self):
        self.closed = False
        self.terminated = False
    def terminate_all(self):
        self.terminated = True
    def close(self):
        self.closed = True


class FakeProc:
    def __init__(self, stdout=b"", stderr=b"", returncode=0, timeout_on=None):
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode
        self.pid = 12345
        self._timeout_on = timeout_on
        self.killed = False
    def communicate(self, input=None, timeout=None):
        if self._timeout_on and timeout is not None and timeout <= self._timeout_on:
            raise subprocess.TimeoutExpired(cmd="x", timeout=timeout)
        return self.stdout, self.stderr
    def kill(self):
        self.killed = True


def _fake_contained(monkeypatch, *, proc=None, raise_exc=None, seen=None):
    proc = proc or FakeProc()
    guard = FakeGuard()
    def fake_create(cmd, **kw):
        if seen is not None:
            seen['cmd'] = cmd
            seen['kw'] = kw
        if raise_exc:
            raise raise_exc
        return type('C', (), {'proc': proc, 'guard': guard})()
    monkeypatch.setattr(contained_exec.pt, 'create_contained_process', fake_create)
    return proc, guard


def test_run_contained_passes_sanitized_env_and_cwd(monkeypatch, tmp_path):
    seen = {}
    exe = tmp_path / "tool.exe"
    exe.write_text("x")
    _fake_contained(monkeypatch, seen=seen)
    monkeypatch.setenv('OPENAI_API_KEY', 'SECRET')
    r = contained_exec.run_contained([str(exe), '-version'], timeout=5)
    assert r is not None
    assert seen['cmd'] == [str(exe), '-version']
    env = seen['kw']['env']
    assert 'OPENAI_API_KEY' not in env
    assert seen['kw']['cwd'] == str(tmp_path)


def test_run_contained_invalid_env_fails_closed(monkeypatch, tmp_path):
    monkeypatch.setattr(contained_exec, 'build_engine_env', lambda **k: (_ for _ in ()).throw(RuntimeError('bad')))
    called = {}
    monkeypatch.setattr(contained_exec.pt, 'create_contained_process', lambda *a, **k: called.setdefault('x',1))
    assert contained_exec.run_contained(['x']) is None
    assert called == {}


def test_run_contained_containment_failure_no_fallback(monkeypatch, tmp_path):
    seen = {'popen': 0}
    def boom(*a, **k):
        raise RuntimeError('containment failed')
    monkeypatch.setattr(contained_exec.pt, 'create_contained_process', boom)
    # ensure no direct subprocess.run/Popen fallback
    monkeypatch.setattr(contained_exec.subprocess, 'run', lambda *a, **k: (_ for _ in ()).throw(AssertionError('fallback')))
    monkeypatch.setattr(contained_exec.subprocess, 'Popen', lambda *a, **k: (_ for _ in ()).throw(AssertionError('fallback')))
    assert contained_exec.run_contained(['tool', '--v'], timeout=1) is None


def test_run_contained_timeout_returns_none_and_terminates(monkeypatch):
    proc = FakeProc(timeout_on=999)
    proc2, guard = _fake_contained(monkeypatch, proc=proc)
    # force timeout
    def comm(input=None, timeout=None):
        raise subprocess.TimeoutExpired(cmd='x', timeout=timeout)
    proc.communicate = comm
    assert contained_exec.run_contained(['tool'], timeout=0.01) is None
    assert guard.terminated is True
    assert guard.closed is True


def test_run_contained_nonzero_exit_returned(monkeypatch):
    proc = FakeProc(stdout=b'out', stderr=b'err', returncode=2)
    _fake_contained(monkeypatch, proc=proc)
    r = contained_exec.run_contained(['tool'])
    assert r is not None
    assert r.returncode == 2
    assert r.stdout == b'out'
    assert r.stderr == b'err'


def test_run_contained_missing_exe_fails_closed(monkeypatch):
    monkeypatch.setattr(contained_exec.pt, 'create_contained_process', lambda *a, **k: (_ for _ in ()).throw(OSError('nope')))
    assert contained_exec.run_contained(['nope.exe']) is None


# ---- per-site smoke/behavior checks (synthetic) ----

def test_probe_katana_version_uses_contained(monkeypatch, tmp_path):
    from aegis.fabric import api_surface
    exe = str(tmp_path / 'katana.exe')
    seen = {}
    def fake(cmd, **kw):
        seen['cmd']=cmd; seen['kw']=kw
        return subprocess.CompletedProcess(cmd, 0, b'katana version 1.2.3\n', b'')
    monkeypatch.setattr('aegis.fabric.contained_exec.run_contained', fake)
    assert api_surface._probe_katana_version(exe) == '1.2.3'
    assert seen['cmd'][1] == '-version'


def test_probe_katana_version_containment_failure_none(monkeypatch):
    from aegis.fabric import api_surface
    monkeypatch.setattr('aegis.fabric.contained_exec.run_contained', lambda *a, **k: None)
    assert api_surface._probe_katana_version('katana') is None


def test_gitleaks_probe_uses_contained(monkeypatch):
    from aegis.fabric import gitleaks_scan
    seen = {}
    def fake(cmd, **kw):
        seen['cmd']=cmd
        return subprocess.CompletedProcess(cmd, 0, b'v8.21.0\n', b'')
    monkeypatch.setattr('aegis.fabric.contained_exec.run_contained', fake)
    assert gitleaks_scan.probe_gitleaks_version('gitleaks') == '8.21.0'


def test_dnsx_probe_uses_contained(monkeypatch):
    from aegis.fabric import net_dns
    monkeypatch.setattr('aegis.fabric.contained_exec.run_contained', lambda cmd, **kw: subprocess.CompletedProcess(cmd,0,b'Name: dnsx\nVersion: 1.2.1\n',b''))
    assert net_dns.probe_dnsx_version('dnsx') == '1.2.1'


def test_osv_probe_uses_contained(monkeypatch):
    from aegis.fabric import osv_scanner
    monkeypatch.setattr('aegis.fabric.contained_exec.run_contained', lambda cmd, **kw: subprocess.CompletedProcess(cmd,0,b'osv-scanner version: 1.7.0\n',b''))
    assert osv_scanner.probe_osv_scanner_version('osv') == '1.7.0'


def test_current_revision_contained_fail_closed(monkeypatch):
    from aegis.fabric import business_logic_security as bls
    monkeypatch.setattr('aegis.fabric.contained_exec.run_contained', lambda *a, **k: None)
    assert bls.current_revision() == ''


def test_current_revision_parses_sha(monkeypatch):
    from aegis.fabric import phase_12_certification as p12
    sha = 'a' * 40
    monkeypatch.setattr('aegis.fabric.contained_exec.run_contained', lambda *a, **k: subprocess.CompletedProcess(['git'],0, (sha+'\n').encode(), b''))
    assert p12.current_revision() == sha[:12]


def test_phase13_current_revision_parses_sha(monkeypatch):
    from aegis.fabric import phase_13_certification as p13
    sha = 'b' * 40
    monkeypatch.setattr('aegis.fabric.contained_exec.run_contained', lambda *a, **k: subprocess.CompletedProcess(['git'],0, (sha+'\n').encode(), b''))
    assert p13.current_revision() == sha[:12]


def test_resolve_provider_version_uses_contained(monkeypatch, tmp_path):
    from aegis.fabric import orchestration as orch
    exe = tmp_path / 'httpx.exe'
    exe.write_text('x')
    # clear cache
    orch._VERSION_CACHE.clear()
    seen = {}
    def fake(cmd, **kw):
        seen['cmd']=cmd
        return subprocess.CompletedProcess(cmd,0,b'httpx v1.2.3\n',b'')
    monkeypatch.setattr('aegis.fabric.contained_exec.run_contained', fake)
    v = orch.resolve_provider_version(str(exe))
    assert v == '1.2.3'
    assert seen['cmd'][1] == '-version'


def test_resolve_provider_version_containment_failure(monkeypatch, tmp_path):
    from aegis.fabric import orchestration as orch
    exe = tmp_path / 'httpx.exe'
    exe.write_text('x')
    orch._VERSION_CACHE.clear()
    monkeypatch.setattr('aegis.fabric.contained_exec.run_contained', lambda *a, **k: None)
    with pytest.raises(RuntimeError):
        orch.resolve_provider_version(str(exe))


def test_run_provider_exe_no_uncontained_fallback(monkeypatch):
    from aegis.fabric import orchestration as orch
    # force create_contained_process failure
    monkeypatch.setattr(orch, 'create_contained_process', lambda *a, **k: (_ for _ in ()).throw(RuntimeError('boom')))
    # ensure no Popen fallback
    monkeypatch.setattr(orch.subprocess, 'Popen', lambda *a, **k: (_ for _ in ()).throw(AssertionError('fallback')))
    rc, raw, started, interacted, state = orch.run_provider_exe('x', ('x',), timeout_s=1, max_output_bytes=1000, cancel_token=None, supervisor=None)
    assert started is False
    assert state == 'FAILED'


def test_settings_contained_probe_passes_env_cwd(monkeypatch, tmp_path):
    # regression for S3 latent bug: create_contained_process now accepts env/cwd
    from config import settings
    from aegis.fabric import process_tree as pt
    seen = {}
    def fake_create(cmd, **kw):
        seen['kw']=kw
        proc = FakeProc(stdout=b'httpx v9.9.9\n')
        return type('C', (), {'proc': proc, 'guard': FakeGuard()})()
    monkeypatch.setattr(pt, 'create_contained_process', fake_create)
    monkeypatch.setenv('AEGIS_PROBE_TOOL_VERSIONS_AT_IMPORT', '1')
    monkeypatch.setenv('OPENAI_API_KEY','SECRET')
    r = settings._contained_probe([str(tmp_path/'httpx.exe'), '-version'], timeout=1, cwd=str(tmp_path))
    assert r is not None
    assert r.returncode == 0
    assert seen['kw']['cwd'] == str(tmp_path)
    assert 'OPENAI_API_KEY' not in (seen['kw'].get('env') or {})


# ---- S4 hardening: nonzero exits must never become false success ----

def test_katana_probe_nonzero_returns_none(monkeypatch):
    from aegis.fabric import api_surface
    monkeypatch.setattr('aegis.fabric.contained_exec.run_contained',
                        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 9, b'katana version 1.2.3\n', b''))
    assert api_surface._probe_katana_version('katana') is None


def test_gitleaks_probe_nonzero_returns_none(monkeypatch):
    from aegis.fabric import gitleaks_scan
    monkeypatch.setattr('aegis.fabric.contained_exec.run_contained',
                        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 9, b'v8.21.0\n', b''))
    assert gitleaks_scan.probe_gitleaks_version('gitleaks') is None


def test_dnsx_probe_nonzero_returns_none(monkeypatch):
    from aegis.fabric import net_dns
    monkeypatch.setattr('aegis.fabric.contained_exec.run_contained',
                        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 9, b'dnsx version 1.2.1\n', b''))
    assert net_dns.probe_dnsx_version('dnsx') is None


def test_osv_probe_nonzero_returns_none(monkeypatch):
    from aegis.fabric import osv_scanner
    monkeypatch.setattr('aegis.fabric.contained_exec.run_contained',
                        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 9, b'osv-scanner version: 1.7.0\n', b''))
    assert osv_scanner.probe_osv_scanner_version('osv') is None


def test_provider_version_nonzero_raises(monkeypatch, tmp_path):
    from aegis.fabric import orchestration as orch
    exe = tmp_path / 'httpx.exe'
    exe.write_text('x')
    orch._VERSION_CACHE.clear()
    monkeypatch.setattr('aegis.fabric.contained_exec.run_contained',
                        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 3, b'httpx v1.2.3\n', b''))
    with pytest.raises(RuntimeError):
        orch.resolve_provider_version(str(exe))


def test_api_surface_scan_nonzero_is_not_success(monkeypatch, tmp_path):
    from aegis.fabric import api_surface
    exe = str(tmp_path / 'katana.exe')
    monkeypatch.setattr(api_surface, '_resolve_katana', lambda exe=None: exe)
    monkeypatch.setattr(api_surface, 'katana_availability', lambda exe=None: ('AVAILABLE', '1.2.3'))
    monkeypatch.setattr('aegis.fabric.contained_exec.run_contained',
                        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 9, b'', b'failed'))
    out = api_surface.crawl_api_surface(
        'https://example.test', session_ref='s', execution_ref='e',
        execution_attempt_id='a', in_scope_roots=('example.test',), exe=exe)
    assert out.terminal_state == 'UNAVAILABLE'
    assert out.provider_started is True
    assert 'exit' in out.status_message.lower()


def test_dns_records_scan_nonzero_is_not_success(monkeypatch, tmp_path):
    from aegis.fabric import net_dns
    exe = str(tmp_path / 'dnsx.exe')
    monkeypatch.setattr(net_dns, 'resolve_dnsx', lambda exe=None: exe)
    monkeypatch.setattr(net_dns, 'dnsx_availability', lambda exe=None: ('AVAILABLE', '1.2.1'))
    monkeypatch.setattr('aegis.fabric.contained_exec.run_contained',
                        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 9, b'', b'failed'))
    out = net_dns.read_dns_records(
        'example.test', session_ref='s', execution_ref='e',
        execution_attempt_id='a', in_scope_roots=('example.test',), exe=exe)
    assert out.terminal_state == 'UNAVAILABLE'
    assert out.provider_started is True
    assert 'exit' in out.status_message.lower()
