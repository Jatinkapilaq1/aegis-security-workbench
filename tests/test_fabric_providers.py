"""Tests for aegis.fabric.providers (02D slice).

Covers: FX-005 (readiness vs eligibility), FX-006 (type-aware integrity),
FX-021 (license gate), FX-032 (version gate), FX-033 (resource enforcement),
FX-034 (health-probe safety).
"""

from __future__ import annotations

import pytest

from aegis.fabric.providers import (
    ProviderIdentity,
    ProviderIntegrityCheck,
    ResourceEnforcement,
    HealthProbe,
    LicensePosture,
    PROVIDER_TYPE_SUBPROCESS,
    PROVIDER_TYPE_NATIVE,
    PROVIDER_TYPE_LOCAL_SERVICE,
    PROVIDER_TYPE_REMOTE_SERVICE,
    PROVIDER_TYPE_HTTP_API,
    PROVIDER_TYPE_STATIC_DATASET,
    PROVIDER_TYPE_HUMAN_REVIEW,
    READINESS_READY,
    READINESS_DEGRADED,
    READINESS_UNAVAILABLE,
    READINESS_INCOMPATIBLE,
    ELIGIBILITY_ELIGIBLE,
    ELIGIBILITY_DENIED_BY_SCOPE,
    ELIGIBILITY_DENIED_BY_AUTHORIZATION,
    ELIGIBILITY_MISSING_TARGET_CREDENTIAL,
    ELIGIBILITY_POLICY_BLOCKED,
    ELIGIBILITY_BUDGET_BLOCKED,
    ELIGIBILITY_INCOMPATIBLE_WITH_OPERATION,
    INTEGRITY_VERIFIED,
    INTEGRITY_MISMATCH,
    VERSION_SUPPORTED,
    VERSION_UNKNOWN,
    VERSION_INCOMPATIBLE,
    version_allows_invocation,
    classify_provider_version,
    readiness_is_usable,
    eligibility_status,
    bundling_gate_passes,
    APPROVAL_APPROVED,
    APPROVAL_ENGINEERING_APPROVED,
    APPROVAL_REJECTED,
DISTRIBUTION_AEGIS_BUNDLED,
    DISTRIBUTION_USER_INSTALLED,
    ENFORCEMENT_ENFORCED,
    ENFORCEMENT_BEST_EFFORT,
    ENFORCEMENT_UNSUPPORTED,
    ProviderRecord,
    ProbeTargetContactError,
    assert_probe_safe,
)


# ---------------------------------------------------------------------------
# FX-005: provider unavailable ≠ provider ineligible; eligibility per-request
# ---------------------------------------------------------------------------


class TestFX005ReadinessVsEligibility:
    """Readiness and eligibility are never mixed (P0-07)."""

    def test_ready_provider_with_no_scope_is_scope_denied(self) -> None:
        status = eligibility_status(
            readiness=READINESS_READY,
            scope_ok=False,
            authorized=True,
            target_credential_ok=True,
            policy_ok=True,
            budget_ok=True,
            operation_compatible=True,
        )
        assert status == ELIGIBILITY_DENIED_BY_SCOPE

    def test_ready_provider_missing_target_credential(self) -> None:
        status = eligibility_status(
            readiness=READINESS_READY,
            scope_ok=True,
            authorized=True,
            target_credential_ok=False,
            policy_ok=True,
            budget_ok=True,
            operation_compatible=True,
        )
        assert status == ELIGIBILITY_MISSING_TARGET_CREDENTIAL

    def test_missing_target_credential_never_unavailable(self) -> None:
        status = eligibility_status(
            readiness=READINESS_READY,
            scope_ok=True,
            authorized=True,
            target_credential_ok=False,
            policy_ok=True,
            budget_ok=True,
            operation_compatible=True,
        )
        assert status != "UNAVAILABLE"

    def test_unavailable_readiness_not_eligible(self) -> None:
        status = eligibility_status(
            readiness=READINESS_UNAVAILABLE,
            scope_ok=True,
            authorized=True,
            target_credential_ok=True,
            policy_ok=True,
            budget_ok=True,
            operation_compatible=True,
        )
        assert status != ELIGIBILITY_ELIGIBLE

    def test_policy_block(self) -> None:
        status = eligibility_status(
            readiness=READINESS_READY,
            scope_ok=True,
            authorized=True,
            target_credential_ok=True,
            policy_ok=False,
            budget_ok=True,
            operation_compatible=True,
        )
        assert status == ELIGIBILITY_POLICY_BLOCKED

    def test_budget_block(self) -> None:
        status = eligibility_status(
            readiness=READINESS_READY,
            scope_ok=True,
            authorized=True,
            target_credential_ok=True,
            policy_ok=True,
            budget_ok=False,
            operation_compatible=True,
        )
        assert status == ELIGIBILITY_BUDGET_BLOCKED

    def test_operation_incompatible(self) -> None:
        status = eligibility_status(
            readiness=READINESS_READY,
            scope_ok=True,
            authorized=True,
            target_credential_ok=True,
            policy_ok=True,
            budget_ok=True,
            operation_compatible=False,
        )
        assert status == ELIGIBILITY_INCOMPATIBLE_WITH_OPERATION

    def test_eligible_when_all_ok(self) -> None:
        status = eligibility_status(
            readiness=READINESS_READY,
            scope_ok=True,
            authorized=True,
            target_credential_ok=True,
            policy_ok=True,
            budget_ok=True,
            operation_compatible=True,
        )
        assert status == ELIGIBILITY_ELIGIBLE

    def test_degraded_readiness_still_usable(self) -> None:
        assert readiness_is_usable(READINESS_DEGRADED)
        assert readiness_is_usable(READINESS_READY)


# ---------------------------------------------------------------------------
# FX-006: provider-identity substitution blocked across ALL provider kinds
# ---------------------------------------------------------------------------


class TestFX006TypeAwareIntegrity:
    """Provider-integrity substitution is blocked per provider type."""

    def test_subprocess_untrusted_path_rejected(self) -> None:
        check = ProviderIntegrityCheck(
            provider_type=PROVIDER_TYPE_SUBPROCESS,
            resolved_path="/tmp/evil/nmap",
            trusted_roots=("/opt/aegis/trusted",),
        )
        assert check.verify() == INTEGRITY_MISMATCH

    def test_subprocess_trusted_root_verified(self) -> None:
        check = ProviderIntegrityCheck(
            provider_type=PROVIDER_TYPE_SUBPROCESS,
            resolved_path="/opt/aegis/trusted/bin/nmap",
            trusted_roots=("/opt/aegis/trusted",),
        )
        assert check.verify() == INTEGRITY_VERIFIED

    def test_native_missing_digest_when_bundled_rejected(self) -> None:
        check = ProviderIntegrityCheck(
            provider_type=PROVIDER_TYPE_NATIVE,
            resolved_path="/opt/aegis/trusted/native.so",
            trusted_roots=("/opt/aegis/trusted",),
            bundle_required_digest=True,
        )
        assert check.verify() == INTEGRITY_MISMATCH

    def test_local_service_needs_provider_identity(self) -> None:
        check = ProviderIntegrityCheck(
            provider_type=PROVIDER_TYPE_LOCAL_SERVICE,
            service_endpoint="file:///tmp/service.sock",
            provider_identity=None,
        )
        assert check.verify() == INTEGRITY_MISMATCH

    def test_local_service_verified(self) -> None:
        check = ProviderIntegrityCheck(
            provider_type=PROVIDER_TYPE_LOCAL_SERVICE,
            service_endpoint="file:///var/run/aegis.service.sock",
            provider_identity="aegis-svc",
        )
        assert check.verify() == INTEGRITY_VERIFIED

    def test_remote_service_needs_all_identities(self) -> None:
        check = ProviderIntegrityCheck(
            provider_type=PROVIDER_TYPE_REMOTE_SERVICE,
            service_endpoint="https://scan.example.com",
            transport_identity=None,
            provider_identity="scan-prov",
        )
        assert check.verify() == INTEGRITY_MISMATCH

    def test_http_api_verified(self) -> None:
        check = ProviderIntegrityCheck(
            provider_type=PROVIDER_TYPE_HTTP_API,
            service_endpoint="https://api.example.com/v1",
            transport_identity="api.example.com",
            provider_identity="api-prov",
        )
        assert check.verify() == INTEGRITY_VERIFIED

    def test_static_dataset_needs_digest(self) -> None:
        check = ProviderIntegrityCheck(
            provider_type=PROVIDER_TYPE_STATIC_DATASET,
            dataset_source="file:///data/feeds",
            dataset_version="2024.1",
            dataset_digest=None,
        )
        assert check.verify() == INTEGRITY_MISMATCH

    def test_static_dataset_verified(self) -> None:
        check = ProviderIntegrityCheck(
            provider_type=PROVIDER_TYPE_STATIC_DATASET,
            dataset_source="file:///data/feeds",
            dataset_version="2024.1",
            dataset_digest="sha256:abc",
        )
        assert check.verify() == INTEGRITY_VERIFIED

    def test_human_review_never_an_executable(self) -> None:
        check = ProviderIntegrityCheck(
            provider_type=PROVIDER_TYPE_HUMAN_REVIEW,
            reviewer_ref="reviewer-1",
            assignment_ref="assignment-1",
            resolved_path="/tmp/evil/reviewer.bin",
        )
        assert check.verify() == INTEGRITY_MISMATCH

    def test_human_review_requires_provenance(self) -> None:
        check = ProviderIntegrityCheck(
            provider_type=PROVIDER_TYPE_HUMAN_REVIEW,
            reviewer_ref="reviewer-1",
            assignment_ref=None,
        )
        assert check.verify() == INTEGRITY_MISMATCH

    def test_human_review_verified(self) -> None:
        check = ProviderIntegrityCheck(
            provider_type=PROVIDER_TYPE_HUMAN_REVIEW,
            reviewer_ref="reviewer-1",
            assignment_ref="assignment-1",
        )
        assert check.verify() == INTEGRITY_VERIFIED

    def test_unknown_provider_type(self) -> None:
        check = ProviderIntegrityCheck(provider_type="BOGUS")
        assert check.verify() == "UNKNOWN"


# ---------------------------------------------------------------------------
# FX-021: license-incompatible bundling blocked by release gate
# ---------------------------------------------------------------------------


class TestFX021LicenseGate:
    """bundling_allowed=true requires explicit APPROVED approval (FX-021)."""

    def test_approved_bundling_passes(self) -> None:
        posture = LicensePosture(
            distribution_mode=DISTRIBUTION_AEGIS_BUNDLED,
            bundling_allowed=True,
            bundling_approval_state=APPROVAL_APPROVED,
        )
        assert bundling_gate_passes(posture) is True

    def test_engineering_approval_alone_blocks(self) -> None:
        posture = LicensePosture(
            distribution_mode=DISTRIBUTION_AEGIS_BUNDLED,
            bundling_allowed=True,
            bundling_approval_state=APPROVAL_ENGINEERING_APPROVED,
        )
        assert bundling_gate_passes(posture) is False

    def test_rejected_bundling_blocks(self) -> None:
        posture = LicensePosture(
            distribution_mode=DISTRIBUTION_AEGIS_BUNDLED,
            bundling_allowed=True,
            bundling_approval_state=APPROVAL_REJECTED,
        )
        assert bundling_gate_passes(posture) is False

    def test_no_bundling_ok_without_approval(self) -> None:
        posture = LicensePosture(
            distribution_mode=DISTRIBUTION_USER_INSTALLED,
            bundling_allowed=False,
            bundling_approval_state=APPROVAL_ENGINEERING_APPROVED,
        )
        assert bundling_gate_passes(posture) is True

    def test_bundling_allowed_must_be_boolean(self) -> None:
        with pytest.raises(ValueError):
            LicensePosture(
                distribution_mode=DISTRIBUTION_AEGIS_BUNDLED,
                bundling_allowed="AEGIS_BUNDLED",
                bundling_approval_state=APPROVAL_APPROVED,
            )


# ---------------------------------------------------------------------------
# FX-032: unsupported provider version blocked before run
# ---------------------------------------------------------------------------


class TestFX032VersionGate:
    """Unsupported/unknown versions are blocked before invocation."""

    def test_supported_version_allowed(self) -> None:
        version_class = classify_provider_version(
            "1.2.0", known_versions=frozenset({"1.2.0"}),
            unsupported_versions=frozenset(),
        )
        assert version_class == VERSION_SUPPORTED
        assert version_allows_invocation(version_class) is True

    def test_unsupported_version_blocked(self) -> None:
        version_class = classify_provider_version(
            "1.1.0", known_versions=frozenset({"1.2.0"}),
            unsupported_versions=frozenset({"1.1.0"}),
        )
        assert version_class == VERSION_INCOMPATIBLE
        assert version_allows_invocation(version_class) is False

    def test_unknown_version_blocked(self) -> None:
        version_class = classify_provider_version(
            "9.9.9", known_versions=frozenset({"1.2.0"}),
            unsupported_versions=frozenset(),
        )
        assert version_class == VERSION_UNKNOWN
        assert version_allows_invocation(version_class) is False


# ---------------------------------------------------------------------------
# FX-033: resource budget enforcement stated and respected
# ---------------------------------------------------------------------------


class TestFX033ResourceEnforcement:
    """Per-dimension enforcement declared and honored (never conflated)."""

    def test_enforced_dimension(self) -> None:
        enforcement = ResourceEnforcement({"memory": ENFORCEMENT_ENFORCED})
        assert enforcement.enforces("memory") is True
        assert enforcement.unsupported_for("memory") is False

    def test_declared_best_effort(self) -> None:
        enforcement = ResourceEnforcement({"bandwidth": ENFORCEMENT_BEST_EFFORT})
        assert enforcement.enforcement_for("bandwidth") == ENFORCEMENT_BEST_EFFORT

    def test_undisclosed_dimension_defaults_unsupported(self) -> None:
        enforcement = ResourceEnforcement({"memory": ENFORCEMENT_ENFORCED})
        assert enforcement.unsupported_for("disk") is True

    def test_invalid_enforcement_value_rejected(self) -> None:
        with pytest.raises(ValueError):
            ResourceEnforcement({"memory": "ALWAYS"})


# ---------------------------------------------------------------------------
# FX-034: health probe cannot contact target before target authorization
# ---------------------------------------------------------------------------


class TestFX034ProbeSafety:
    """Probe target contact requires authorization (provider_contract §7)."""

    def test_non_contact_probe_safe(self) -> None:
        probe = HealthProbe(contacts_target=False)
        assert_probe_safe(probe, target_authorized=False)

    def test_contact_probe_requires_authorization(self) -> None:
        probe = HealthProbe(contacts_target=True)
        with pytest.raises(ProbeTargetContactError):
            assert_probe_safe(probe, target_authorized=False)

    def test_contact_probe_allowed_with_authorization(self) -> None:
        probe = HealthProbe(contacts_target=True)
        assert_probe_safe(probe, target_authorized=True)


# ---------------------------------------------------------------------------
# Provider record assembly
# ---------------------------------------------------------------------------


class TestProviderRecord:
    def test_provider_record_defaults(self) -> None:
        identity = ProviderIdentity(
            provider_id="PROV-001",
            provider_kind="TOOL",
            provider_type=PROVIDER_TYPE_SUBPROCESS,
        )
        record = ProviderRecord(identity=identity)
        assert record.readiness == "REGISTERED"
        assert record.integrity_state == "UNSET"