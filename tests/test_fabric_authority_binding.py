# tests/test_fabric_authority_binding.py
#
# Bounded check: the target-keyed authority index and raw-artifact stash must
# not authorize reuse across principals or targets. Target equality alone
# never grants access — imports are bound to the explicit authorized source
# execution (authorizing principal + preserved provenance), and the engine
# raw stash is per-target so one request can never consume another target's
# authoritative bytes.
#
# Reuses the frozen contract classes (RawArtifactRef / shadow import seams);
# no real provider subprocess is launched here.
import types
from pathlib import Path

import pytest

from aegis.fabric.authority import (
    AuthorityEntry,
    LegacyAuthorityIndex,
    lookup_legacy_artifact,
    register_legacy_artifact,
    target_key,
)
from aegis.fabric.shadow import RawArtifactRef
from aegis.intel import engines


def _entry(target, principal, *, session_ref="s1", execution_ref="exec:1"):
    raw = b'{"url": "http://example.test/", "status_code": 200}\n'
    return AuthorityEntry(
        target=target,
        principal=principal,
        session_ref=session_ref,
        artifact_ref=RawArtifactRef(
            artifact_ref="artifact:legacy:test",
            source_digest="a" * 64,
            bytes_len=len(raw),
            from_authoritative_legacy=True,
        ),
        raw_bytes=raw,
        authoritative_records=(),
        execution_ref=execution_ref,
        provider_version="1.6.10",
    )


# ---------------------------------------------------------------------------
# authority index: principal-bound, provenance-preserving, fail-closed
# ---------------------------------------------------------------------------


def test_lookup_requires_authorizing_principal():
    index = LegacyAuthorityIndex()
    index.register(_entry("http://example.test/", "alice"))
    assert index.lookup("http://example.test/") is None
    assert index.lookup("http://example.test/", principal="bob") is None
    assert index.lookup("http://example.test/", principal=None) is None
    entry = index.lookup("http://example.test/", principal="alice")
    assert entry is not None and entry.principal == "alice"


def test_unrelated_principal_cannot_retrieve_artifacts():
    index = LegacyAuthorityIndex()
    index.register(_entry("http://a.test/", "alice"))
    index.register(_entry("http://b.test/", "bob"))
    # cross-principal and cross-target denial, both directions
    assert index.lookup("http://a.test/", principal="bob") is None
    assert index.lookup("http://b.test/", principal="alice") is None
    assert index.lookup("http://b.test/", principal="bob").execution_ref == "exec:1"


def test_same_target_replaced_source_binds_new_principal():
    index = LegacyAuthorityIndex()
    index.register(_entry("http://x.test/", "alice", execution_ref="exec:alice"))
    index.register(_entry("http://x.test/", "bob", execution_ref="exec:bob"))
    # the artifact set now belongs to bob's authorized source execution
    assert index.lookup("http://x.test/", principal="alice") is None
    assert index.lookup("http://x.test/", principal="bob").execution_ref == "exec:bob"


def test_provenance_preserved_on_retrieval():
    index = LegacyAuthorityIndex()
    index.register(_entry("http://prov.test/", "alice", session_ref="s9",
                          execution_ref="exec:prov"))
    entry = index.lookup("http://prov.test/", principal="alice")
    assert entry.session_ref == "s9"
    assert entry.execution_ref == "exec:prov"
    assert entry.provider_version == "1.6.10"
    assert entry.artifact_ref.artifact_ref.startswith("artifact:legacy:")
    assert entry.artifact_ref.from_authoritative_legacy is True


def test_lookup_is_target_key_normalized():
    index = LegacyAuthorityIndex()
    index.register(_entry("http://slash.test/path/", "alice"))
    assert index.lookup("http://slash.test/path", principal="alice") is not None
    assert target_key("http://slash.test/path/") == target_key("http://slash.test/path")


def test_module_lookup_fail_closed_without_principal(monkeypatch):
    monkeypatch.setattr(
        "aegis.fabric.authority._index", LegacyAuthorityIndex())
    register_legacy_artifact(_entry("http://mod.test/", "carol"))
    assert lookup_legacy_artifact("http://mod.test/") is None
    assert lookup_legacy_artifact("http://mod.test/", principal="carol") is not None


# ---------------------------------------------------------------------------
# engine raw stash: per-target keying (no cross-target consumption)
# ---------------------------------------------------------------------------


class _FakeProc:
    def __init__(self, stdout: str):
        self.stdout = stdout


@pytest.fixture
def stash_env(monkeypatch, tmp_path):
    engines._LAST_PROBE_RAW_BYTES.clear()
    exe = tmp_path / "httpx_stub.bat"
    exe.write_text("@echo off", encoding="utf-8")
    monkeypatch.setattr(engines, "_tool", lambda key: exe)
    monkeypatch.setattr(engines, "make_scan_workdir", lambda sid: Path(tmp_path))
    LAST_STDOUT = [""]

    def set_stdout(text):
        LAST_STDOUT[0] = text

    def fake_run(cmd, timeout, env=None, cwd=None):
        return _FakeProc(LAST_STDOUT[0])

    monkeypatch.setattr(engines, "_run", fake_run)
    return set_stdout


def test_raw_stash_is_per_target(stash_env):
    set_stdout = stash_env
    line_a = '{"url": "http://a.test/", "status_code": 200}\n'
    line_b = '{"url": "http://b.test/", "status_code": 404}\n'
    set_stdout(line_a)
    engines.probe_urls(["http://a.test/"], sid="auth-test")
    set_stdout(line_b)
    engines.probe_urls(["http://b.test/"], sid="auth-test")

    assert engines.last_probe_raw_bytes("http://a.test/") == line_a.encode()
    assert engines.last_probe_raw_bytes("http://b.test/") == line_b.encode()
    # trailing slash normalization matches the probe target
    assert engines.last_probe_raw_bytes("http://a.test") == line_a.encode()
    # unrelated target never resolves another target's authoritative bytes
    assert engines.last_probe_raw_bytes("http://c.test/") is None


def test_raw_stash_multi_url_probe_never_binds(stash_env):
    set_stdout = stash_env
    set_stdout('{"url": "http://a.test/"}\n{"url": "http://b.test/"}\n')
    engines.probe_urls(["http://a.test/", "http://b.test/"], sid="auth-test")
    assert engines.last_probe_raw_bytes("http://a.test/") is None
    assert engines.last_probe_raw_bytes("http://b.test/") is None