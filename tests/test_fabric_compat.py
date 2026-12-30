"""Tests for aegis.fabric.adapter compatibility layer (02F slice).

Covers FX-042 (P1 EXECUTION_PARITY): the Fabric adapter reproduces the same
provider invocation semantics on the migrated capability (OP-FINGERPRINT-
HTTP-PROBE over httpx). Offline-safe flags, argv-array construction, and
provider version gating before invocation are all part of the parity proof.
"""

from __future__ import annotations

import pytest

from aegis.fabric.adapter import (
    CompatAdapter,
    InvocationParityViolation,
    ProviderVersionBlocked,
    httpx_probe_argv,
    make_httpx_probe_compat_adapter,
)


def make_adapter() -> CompatAdapter:
    return make_httpx_probe_compat_adapter(
        known_provider_versions=frozenset({"1.10.0"}),
        unsupported_provider_versions=frozenset({"1.9.0"}),
    )


class TestFX042ExecutionParity:
    """Same provider invocation semantics on the migrated capability."""

    def test_built_argv_matches_legacy_reference(self) -> None:
        adapter = make_adapter()
        exe = "C:/tools/httpx/httpx.exe"
        targets = "C:/scan/httpx_targets.txt"
        fabric_argv = adapter.build_argv(exe=exe, targets_file=targets)
        legacy_argv = httpx_probe_argv(exe, targets)
        assert fabric_argv == legacy_argv
        adapter.assert_parity(fabric_argv, legacy_argv)

    def test_offline_safety_flags_present(self) -> None:
        argv = httpx_probe_argv("httpx.exe", "targets.txt")
        assert "-duc" in argv
        assert "-auth=false" in argv
        assert "-cdn=false" in argv
        assert "-cdn" not in argv

    def test_invocation_is_argv_array(self) -> None:
        argv = httpx_probe_argv("httpx.exe", "targets.txt")
        assert isinstance(argv, tuple)
        assert all(isinstance(x, str) for x in argv)

    def test_missing_offline_flag_breaks_parity(self) -> None:
        adapter = make_adapter()
        legacy_argv = httpx_probe_argv("httpx.exe", "targets.txt")
        fabric_argv = tuple(a for a in legacy_argv if a != "-duc")
        with pytest.raises(InvocationParityViolation):
            adapter.assert_parity(fabric_argv, legacy_argv)

    def test_reordered_flags_break_parity(self) -> None:
        adapter = make_adapter()
        legacy_argv = httpx_probe_argv("httpx.exe", "targets.txt")
        mutated = list(legacy_argv)
        mutated[6], mutated[7] = mutated[7], mutated[6]
        with pytest.raises(InvocationParityViolation):
            adapter.assert_parity(tuple(mutated), legacy_argv)

    def test_same_inputs_same_invocation(self) -> None:
        argv_a = httpx_probe_argv("httpx.exe", "targets.txt")
        argv_b = httpx_probe_argv("httpx.exe", "targets.txt")
        assert argv_a == argv_b

    def test_supported_version_allowed(self) -> None:
        adapter = make_adapter()
        adapter.allow_invocation("1.10.0")

    def test_unsupported_version_blocked(self) -> None:
        adapter = make_adapter()
        with pytest.raises(ProviderVersionBlocked):
            adapter.allow_invocation("1.9.0")

    def test_unknown_version_blocked(self) -> None:
        adapter = make_adapter()
        with pytest.raises(ProviderVersionBlocked):
            adapter.allow_invocation("99.0.0")

    def test_compat_adapter_carries_versioned_identity(self) -> None:
        adapter = make_adapter()
        assert adapter.adapter.adapter_id == "ADP-WEB-HTTPX-PROBE"
        assert adapter.adapter.adapter_version == "1.0.0"
        assert adapter.provider_id == "PROV-WEB-HTTPX"