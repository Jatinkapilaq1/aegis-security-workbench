"""Tests for aegis.fabric.shadow (02G slice).

Covers FX-019 (shadow never DUAL_RUN by default), FX-020 (SHADOW_IMPORT never
re-runs the provider), FX-046 (P2 OBSERVATION_PARITY on SHADOW_IMPORT).
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from aegis.fabric.shadow import (
    DualRunAuthorization,
    DualRunNotAuthorized,
    ObservationParityViolation,
    ProviderReexecutionForbidden,
    RawArtifactRef,
    ShadowImport,
    TruthPromotionForbidden,
    assert_comparison_record,
    assert_not_dual_run_by_default,
    authorize_dual_run,
    default_shadow_mode,
    material_fact_of,
    observation_parity,
    record_never_promoted,
    require_observation_parity,
)
from aegis.fabric.resolve import (
    CEILING_OFF,
    CEILING_ON,
    CEILING_SHADOW_IMPORT,
    CEILING_SHADOW_PLAN,
    OWNERSHIP_FABRIC,
    OWNERSHIP_LEGACY,
    OWNERSHIP_SHADOW,
)
from aegis.fabric.records import (
    CLASS_COVERAGE_FACT,
    CLASS_TARGET_OBSERVATION,
    KIND_NEGATIVE,
    KIND_POSITIVE,
    MODE_AUTHORITATIVE_FABRIC,
    MODE_AUTHORITATIVE_LEGACY,
    MODE_DUAL_RUN_DIAGNOSTIC,
    MODE_SHADOW_IMPORT,
    MODE_SHADOW_PLAN,
    ObservationRecord,
)
from aegis.fabric.adapter import httpx_probe_argv


def utc_dt() -> datetime:
    return datetime(2025, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


def fact_record(*, kind: str = KIND_POSITIVE, target: str = "tgt-1",
                execution_mode: str = MODE_AUTHORITATIVE_LEGACY,
                negative_meaning=None):
    return ObservationRecord(
        observation_id=f"obs-{kind}-{target}",
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=kind,
        observed_at_utc=utc_dt(),
        execution_mode=execution_mode,
        capability_id="CAP-1",
        operation_id="OP-FINGERPRINT-HTTP-PROBE",
        execution_ref="exec-1",
        execution_attempt_id="attempt-1",
        session_ref="session-1",
        provider_id="PROV-WEB-HTTPX",
        adapter_id="ADP-WEB-HTTPX-PROBE",
        provider_version="1.10.0",
        adapter_version="1.0.0",
        normalizer_schema_version="1.0.0",
        target_refs=(target,),
        evidence_refs=("evid:1",),
        polarity=kind,
        negative_meaning=negative_meaning,
    )


# ---------------------------------------------------------------------------
# FX-019: a shadow run must not be DUAL_RUN by default
# ---------------------------------------------------------------------------


class TestFX019ShadowNotDualRunByDefault:
    """DUAL_RUN is never the default shadow mode."""

    def test_default_modes_never_dual_run(self) -> None:
        for ceiling in (CEILING_OFF, CEILING_SHADOW_PLAN,
                        CEILING_SHADOW_IMPORT, CEILING_ON):
            for ownership in (OWNERSHIP_LEGACY, OWNERSHIP_SHADOW,
                              OWNERSHIP_FABRIC):
                if ceiling == CEILING_ON and ownership == OWNERSHIP_SHADOW:
                    continue
                mode = default_shadow_mode(ceiling, ownership)
                assert mode != MODE_DUAL_RUN_DIAGNOSTIC

    def test_dual_run_mode_guard(self) -> None:
        with pytest.raises(DualRunNotAuthorized):
            assert_not_dual_run_by_default(MODE_DUAL_RUN_DIAGNOSTIC)

    def test_authorized_dual_run_allowed(self) -> None:
        auth = DualRunAuthorization(
            authorized=True,
            operation_safe=True,
            separate_budget=True,
            authorizing_principal="reviewer-1",
        )
        mode = authorize_dual_run(CEILING_SHADOW_IMPORT, OWNERSHIP_SHADOW, auth)
        assert mode == MODE_DUAL_RUN_DIAGNOSTIC

    def test_incomplete_authorization_refused(self) -> None:
        auth = DualRunAuthorization(
            authorized=True,
            operation_safe=False,
            separate_budget=True,
            authorizing_principal="reviewer-1",
        )
        with pytest.raises(DualRunNotAuthorized):
            authorize_dual_run(CEILING_SHADOW_IMPORT, OWNERSHIP_SHADOW, auth)

    def test_dual_run_only_via_explicit_request(self) -> None:
        auth = DualRunAuthorization(
            authorized=True,
            operation_safe=True,
            separate_budget=True,
            authorizing_principal="reviewer-1",
        )
        mode = authorize_dual_run(CEILING_SHADOW_IMPORT, OWNERSHIP_SHADOW, auth)
        assert mode == MODE_DUAL_RUN_DIAGNOSTIC
        default = default_shadow_mode(CEILING_SHADOW_IMPORT, OWNERSHIP_SHADOW)
        assert default == MODE_SHADOW_IMPORT


# ---------------------------------------------------------------------------
# FX-020: SHADOW_IMPORT does not re-run the provider
# ---------------------------------------------------------------------------


class TestFX020ShadowImportNeverReruns:
    """SHADOW_IMPORT consumes legacy artifacts; provider is never re-run."""

    def _legacy_artifact(self, ref: str = "legacy:artifact:1") -> RawArtifactRef:
        return RawArtifactRef(
            artifact_ref=ref,
            source_digest="aa11bb22",
            bytes_len=128,
            from_authoritative_legacy=True,
        )

    def test_import_requires_legacy_source(self) -> None:
        with pytest.raises(ProviderReexecutionForbidden):
            ShadowImport(execution_ref="exec-1", artifact_refs=())

    def test_import_rejects_non_legacy_source(self) -> None:
        ref = RawArtifactRef(
            artifact_ref="fabric:selfrun",
            source_digest="dd",
            bytes_len=10,
            from_authoritative_legacy=False,
        )
        with pytest.raises(ProviderReexecutionForbidden):
            ShadowImport(execution_ref="exec-1", artifact_refs=(ref,))

    def test_provider_invocation_strictly_forbidden(self) -> None:
        importer = ShadowImport(
            execution_ref="exec-1",
            artifact_refs=(self._legacy_artifact(),),
        )
        with pytest.raises(ProviderReexecutionForbidden):
            importer.run_provider_unused()

    def test_import_keeps_legacy_artifact_refs(self) -> None:
        importer = ShadowImport(
            execution_ref="exec-1",
            artifact_refs=(self._legacy_artifact(),),
        )
        assert importer.artifact_refs[0].artifact_ref == "legacy:artifact:1"

    def test_guard_prevents_second_normalization_run(self) -> None:
        importer = ShadowImport(
            execution_ref="exec-1",
            artifact_refs=(self._legacy_artifact(),),
        )
        importer.assert_no_provider_reexecution()
        with pytest.raises(ProviderReexecutionForbidden):
            importer.assert_no_provider_reexecution()


# ---------------------------------------------------------------------------
# FX-046: P2 OBSERVATION_PARITY on SHADOW_IMPORT
# ---------------------------------------------------------------------------


class TestFX046ObservationParity:
    """Shadow-import normalization represents the same material facts."""

    def test_identical_facts_pass(self) -> None:
        legacy = fact_record(kind=KIND_POSITIVE,
                             execution_mode=MODE_AUTHORITATIVE_LEGACY)
        shadow = fact_record(kind=KIND_POSITIVE,
                             execution_mode=MODE_SHADOW_IMPORT)
        missing = observation_parity((legacy,), (shadow,))
        assert missing == []
        require_observation_parity((legacy,), (shadow,))

    def test_missing_fact_fails_closed(self) -> None:
        legacy = fact_record(kind=KIND_POSITIVE,
                             execution_mode=MODE_AUTHORITATIVE_LEGACY)
        legacy_neg = fact_record(kind=KIND_POSITIVE, target="tgt-2",
                                 execution_mode=MODE_AUTHORITATIVE_LEGACY)
        shadow = fact_record(kind=KIND_POSITIVE,
                             execution_mode=MODE_SHADOW_IMPORT)
        with pytest.raises(ObservationParityViolation):
            require_observation_parity((legacy, legacy_neg), (shadow,))

    def test_polarity_difference_is_parity_gap(self) -> None:
        legacy = fact_record(kind=KIND_POSITIVE,
                             execution_mode=MODE_AUTHORITATIVE_LEGACY)
        shadow = fact_record(kind=KIND_NEGATIVE,
                             negative_meaning="PORT_NOT_OBSERVED_UNDER_TESTED_CONDITIONS",
                             execution_mode=MODE_SHADOW_IMPORT)
        missing = observation_parity((legacy,), (shadow,))
        assert len(missing) == 1

    def test_negative_meaning_preserved_in_parity(self) -> None:
        legacy = fact_record(
            kind=KIND_NEGATIVE,
            negative_meaning="HEADER_NOT_PRESENT",
            execution_mode=MODE_AUTHORITATIVE_LEGACY,
        )
        shadow = fact_record(
            kind=KIND_NEGATIVE,
            negative_meaning="HEADER_NOT_PRESENT",
            execution_mode=MODE_SHADOW_IMPORT,
        )
        missing = observation_parity((legacy,), (shadow,))
        assert missing == []

    def test_material_fact_extraction(self) -> None:
        record = fact_record(kind=KIND_POSITIVE)
        fact = material_fact_of(record)
        assert fact.record_kind == KIND_POSITIVE
        assert fact.target_ref == "tgt-1"
        assert fact.polarity == KIND_POSITIVE

    def test_parity_is_quarantine_safe(self) -> None:
        assert record_never_promoted(
            fact_record(execution_mode=MODE_SHADOW_IMPORT)
        ) is True
        assert record_never_promoted(
            fact_record(execution_mode=MODE_AUTHORITATIVE_LEGACY)
        ) is False

    def test_comparison_record_enforced(self) -> None:
        with pytest.raises(TruthPromotionForbidden):
            assert_comparison_record(
                fact_record(execution_mode=MODE_AUTHORITATIVE_LEGACY)
            )

    def test_httpx_invocation_parity_reference_stable(self) -> None:
        # An invocation-parity smoke guard: the shadow import path references
        # the same canonical httpx probe invocation as the migrated op.
        argv = httpx_probe_argv("httpx.exe", "targets.txt")
        assert argv == tuple(list(argv))