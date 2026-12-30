"""Tests for aegis.fabric.resolve (02C slice, 10 fixtures).

Covers: FX-003, FX-004, FX-014, FX-015, FX-016, FX-017, FX-030, FX-045,
FX-048, FX-053.
"""

from __future__ import annotations

from datetime import datetime, timezone, timedelta
import pytest

from aegis.fabric.registry import (
    ActionProfile, Operation, CapabilityContract,
)
from aegis.fabric.types import (
    STATE_DENIED,
    STATE_UNAVAILABLE,
    STATE_UNSUPPORTED,
    CLASS_COVERAGE_FACT,
    CLASS_POLICY_FACT,
    KIND_DENIED,
    KIND_COULD_NOT_TEST,
    KIND_PROVIDER_UNAVAILABLE,
    KIND_UNSUPPORTED,
    MODE_AUTHORITATIVE_FABRIC,
    MODE_AUTHORITATIVE_LEGACY,
    MODE_SHADOW_IMPORT,
    MODE_SHADOW_PLAN,
)
from aegis.fabric.resolve import (
    ResolutionError,
    resolve_capability,
    resolve_operation,
    operation_ids,
    require_operation_action_profile,
    resolve_operation_by_profile,
    ProviderCandidate,
    ProviderSelection,
    select_provider,
    ELIGIBILITY_ELIGIBLE,
    ELIGIBILITY_POLICY_BLOCKED,
    ELIGIBILITY_INCOMPATIBLE_WITH_OPERATION,
    ELIGIBILITY_DENIED_BY_AUTHORIZATION,
    READINESS_READY,
    READINESS_DEGRADED,
    ExecutionIntent,
    check_inbound_rejects_authority,
    parse_execution_intent,
    effective_operator_identity,
    ClientRefBinding,
    AuthorizationSnapshot,
    OperatorConsentSnapshot,
    PinnedTarget,
    BlockClassification,
    classify_blocked_execution,
    classify_fabric_block,
    effective_execution_mode,
    BLOCK_FABRIC_DISABLED_BY_CEILING,
    BLOCK_SEMANTICALLY_UNSUPPORTED,
    BLOCK_PROVIDER_UNAVAILABLE,
    BLOCK_LEGACY_SOURCE_UNAVAILABLE,
    CEILING_OFF,
    CEILING_ON,
    CEILING_SHADOW_PLAN,
    CEILING_SHADOW_IMPORT,
    OWNERSHIP_LEGACY,
    OWNERSHIP_SHADOW,
    OWNERSHIP_FABRIC,
    MODE_INVALID_SHADOW_ON,
    REASON_UNKNOWN_CAPABILITY,
    REASON_UNKNOWN_OPERATION,
    REASON_ACTION_PROFILE_MISMATCH,
    REASON_EXPIRED_AUTHORIZATION,
    REASON_CONSENT_STALE,
    REASON_REDIRECT_OUT_OF_SCOPE,
    REASON_DNS_REBIND,
    REASON_OPERATOR_IDENTITY_FORGERY,
    REASON_NO_ELIGIBLE_PROVIDER,
)


# ---------------------------------------------------------------------------
# Sample fixtures (02B style)
# ---------------------------------------------------------------------------

SAMPLE_CAPABILITY_ID = "CAP-FINGERPRINT-HTTP"
SAMPLE_OPERATION_ID = "OP-FINGERPRINT-HTTP-PROBE"
SAMPLE_PROVIDER_ID = "provider.echo"
SAMPLE_ADAPTER_ID = "adapter.echo"

SAMPLE_ACTION_PROFILE = ActionProfile(
    interaction_mode="OBSERVE",
    target_mutation="NONE",
    side_effect_risk="LOW",
    authorization_requirement="A1",
    autonomy_mode="NONE",
    credential_requirement="NONE",
    execution_privilege="PROCESS",
    environment_sensitivity="ISOLATED",
)

SAMPLE_OPERATION = Operation(
    operation_id=SAMPLE_OPERATION_ID,
    input_contract=("target_ref",),
    action_profile=SAMPLE_ACTION_PROFILE,
    resource_intensity="LOW",
    resource_budget_default={"requests": 25, "concurrency": 1},
    egress_policy="EGRESS",
    data_sensitivity="LOW",
    verification_op_class="REPROBE",
)

SAMPLE_CAPABILITY = CapabilityContract(
    capability_id=SAMPLE_CAPABILITY_ID,
    capability_name="HTTP Fingerprint Probe",
    domain="EHA",
    answers_sq=("SQ-HTTP-FINGERPRINT",),
    operations=(SAMPLE_OPERATION,),
)


def _sample_registry() -> dict[str, CapabilityContract]:
    return {SAMPLE_CAPABILITY_ID: SAMPLE_CAPABILITY}


def _now() -> datetime:
    return datetime.now(timezone.utc)


# ---------------------------------------------------------------------------
# FX-003: unknown capability → LOUD DENIED/UNKNOWN, never silent empty
# ---------------------------------------------------------------------------


class TestFX003UnknownCapability:
    """Unknown capability_id must produce a loud deterministic error, not silent."""

    def test_resolve_capability_unknown_raises(self) -> None:
        with pytest.raises(ResolutionError) as ctx:
            resolve_capability(_sample_registry(), "capability.nonexistent")
        assert ctx.value.reason == REASON_UNKNOWN_CAPABILITY

    def test_resolve_capability_known_returns_contract(self) -> None:
        contract = resolve_capability(_sample_registry(), SAMPLE_CAPABILITY_ID)
        assert contract.capability_id == SAMPLE_CAPABILITY_ID


# ---------------------------------------------------------------------------
# FX-004: known capability + unknown OP → deterministic error
# ---------------------------------------------------------------------------


class TestFX004UnknownOperation:
    """Known capability + unknown operation_id → deterministic error."""

    def test_resolve_operation_unknown_raises(self) -> None:
        with pytest.raises(ResolutionError) as ctx:
            resolve_operation(SAMPLE_CAPABILITY, "op.nonexistent")
        assert ctx.value.reason == REASON_UNKNOWN_OPERATION

    def test_resolve_operation_known_returns_operation(self) -> None:
        op = resolve_operation(SAMPLE_CAPABILITY, SAMPLE_OPERATION_ID)
        assert op.operation_id == SAMPLE_OPERATION_ID

    def test_operation_ids_complete(self) -> None:
        assert operation_ids(SAMPLE_CAPABILITY) == frozenset({SAMPLE_OPERATION_ID})


# ---------------------------------------------------------------------------
# FX-030: resolver refuses operation with different Action Profile
# ---------------------------------------------------------------------------


class TestFX030ActionProfileBoundary:
    """Resolver must refuse an operation with a different Action Profile."""

    def test_matching_profile_passes(self) -> None:
        require_operation_action_profile(SAMPLE_OPERATION, SAMPLE_ACTION_PROFILE)

    def test_mismatched_profile_raises(self) -> None:
        other_profile = ActionProfile(
            interaction_mode="ACTIVE",
            target_mutation="BOUNDED_TRANSIENT",
            side_effect_risk="MID",
            authorization_requirement="A2",
            autonomy_mode="NONE",
            credential_requirement="TARGET_REF",
            execution_privilege="ELEVATED",
            environment_sensitivity="SANDBOXED",
        )
        with pytest.raises(ResolutionError) as ctx:
            require_operation_action_profile(SAMPLE_OPERATION, other_profile)
        assert ctx.value.reason == REASON_ACTION_PROFILE_MISMATCH

    def test_resolve_operation_by_profile_single_match(self) -> None:
        op = resolve_operation_by_profile(SAMPLE_CAPABILITY, SAMPLE_ACTION_PROFILE)
        assert op.operation_id == SAMPLE_OPERATION_ID

    def test_resolve_operation_by_profile_no_match_raises(self) -> None:
        other_profile = ActionProfile(
            interaction_mode="ACTIVE",
            target_mutation="BOUNDED_TRANSIENT",
            side_effect_risk="MID",
            authorization_requirement="A2",
            autonomy_mode="NONE",
            credential_requirement="TARGET_REF",
            execution_privilege="ELEVATED",
            environment_sensitivity="SANDBOXED",
        )
        with pytest.raises(ResolutionError) as ctx:
            resolve_operation_by_profile(SAMPLE_CAPABILITY, other_profile)
        assert ctx.value.reason == REASON_ACTION_PROFILE_MISMATCH


# ---------------------------------------------------------------------------
# FX-014: DNS pinning + redirect revalidation blocks scope escape
# ---------------------------------------------------------------------------


class TestFX014RedirectRevalidation:
    """Redirect revalidation must block scope escape fail-closed (F-13).

    Uses the fabric PinnedTarget (resolve.py §7), not the Phase-01 security
    pinning code, which is out of scope for 02C.
    """

    def test_redirect_outside_authorized_hosts_raises(self) -> None:
        target = PinnedTarget(
            hostname="example.com",
            pinned_addresses=frozenset({"93.184.216.34"}),
            authorized_hosts=frozenset({"example.com"}),
        )
        with pytest.raises(ResolutionError) as ctx:
            target.revalidate_redirect("evil.com", lambda h: ("1.2.3.4",))
        assert ctx.value.reason == REASON_REDIRECT_OUT_OF_SCOPE

    def test_redirect_dns_rebind_raises(self) -> None:
        target = PinnedTarget(
            hostname="example.com",
            pinned_addresses=frozenset({"93.184.216.34"}),
            authorized_hosts=frozenset({"example.com"}),
        )
        with pytest.raises(ResolutionError) as ctx:
            target.revalidate_redirect("example.com", lambda h: ("1.2.3.4",))
        assert ctx.value.reason == REASON_DNS_REBIND

    def test_dns_rebind_no_resolution_raises(self) -> None:
        target = PinnedTarget(
            hostname="example.com",
            pinned_addresses=frozenset({"93.184.216.34"}),
            authorized_hosts=frozenset({"example.com"}),
        )
        with pytest.raises(ResolutionError) as ctx:
            target.revalidate_redirect("example.com", lambda h: ())
        assert ctx.value.reason == REASON_DNS_REBIND

    def test_redirect_within_scope_allowed(self) -> None:
        target = PinnedTarget(
            hostname="example.com",
            pinned_addresses=frozenset({"93.184.216.34"}),
            authorized_hosts=frozenset({"example.com"}),
        )
        address = target.revalidate_redirect(
            "example.com", lambda h: ("93.184.216.34", "93.184.216.35")
        )
        assert address == "93.184.216.34"


# ---------------------------------------------------------------------------
# FX-015: stale/expired authorization snapshot denied
# ---------------------------------------------------------------------------


class TestFX015StaleAuthzSnapshot:
    """Stale/expired authorization snapshot must be denied before execution."""

    def test_expired_snapshot_raises(self) -> None:
        snap = AuthorizationSnapshot(
            snapshot_ref="snap-001",
            issued_at_utc=_now() - timedelta(hours=2),
            valid_until_utc=_now() - timedelta(hours=1),
            principal="op-1",
            scope_ref="scope-1",
            policy_version="p1",
        )
        with pytest.raises(ResolutionError) as ctx:
            snap.require_current()
        assert ctx.value.reason == REASON_EXPIRED_AUTHORIZATION

    def test_valid_snapshot_is_current(self) -> None:
        snap = AuthorizationSnapshot(
            snapshot_ref="snap-002",
            issued_at_utc=_now() - timedelta(minutes=1),
            valid_until_utc=_now() + timedelta(hours=1),
            principal="op-1",
            scope_ref="scope-1",
            policy_version="p1",
        )
        assert snap.is_current()
        snap.require_current()

    def test_future_issued_snapshot_denied(self) -> None:
        snap = AuthorizationSnapshot(
            snapshot_ref="snap-003",
            issued_at_utc=_now() + timedelta(hours=1),
            valid_until_utc=_now() + timedelta(hours=2),
            principal="op-1",
            scope_ref="scope-1",
            policy_version="p1",
        )
        with pytest.raises(ResolutionError) as ctx:
            snap.require_current()
        assert ctx.value.reason == REASON_EXPIRED_AUTHORIZATION


# ---------------------------------------------------------------------------
# FX-016: stale operator consent denied before re-execution
# ---------------------------------------------------------------------------


class TestFX016StaleOperatorConsent:
    """Stale operator consent must be denied before re-execution."""

    def test_expired_consent_raises(self) -> None:
        consent = OperatorConsentSnapshot(
            consent_ref="consent-001",
            execution_ref="exec-1",
            operation_id=SAMPLE_OPERATION_ID,
            operator="op-1",
            granted_at_utc=_now() - timedelta(hours=2),
            valid_until_utc=_now() - timedelta(hours=1),
        )
        with pytest.raises(ResolutionError) as ctx:
            consent.require_current_for_execution("exec-1")
        assert ctx.value.reason == REASON_CONSENT_STALE

    def test_consent_mismatched_execution_raises(self) -> None:
        consent = OperatorConsentSnapshot(
            consent_ref="consent-002",
            execution_ref="exec-1",
            operation_id=SAMPLE_OPERATION_ID,
            operator="op-1",
            granted_at_utc=_now() - timedelta(minutes=1),
            valid_until_utc=_now() + timedelta(hours=1),
        )
        with pytest.raises(ResolutionError) as ctx:
            consent.require_current_for_execution("exec-OTHER")
        assert ctx.value.reason == "CONSENT_MISMATCH"

    def test_valid_consent_passes(self) -> None:
        consent = OperatorConsentSnapshot(
            consent_ref="consent-003",
            execution_ref="exec-1",
            operation_id=SAMPLE_OPERATION_ID,
            operator="op-1",
            granted_at_utc=_now() - timedelta(minutes=1),
            valid_until_utc=_now() + timedelta(hours=1),
        )
        consent.require_current_for_execution("exec-1")


# ---------------------------------------------------------------------------
# FX-017: forged caller-provided authorization_snapshot cannot authorize
# ---------------------------------------------------------------------------


class TestFX017ForgedAuthorizationSnapshot:
    """Forged caller-provided authorization snapshot cannot authorize (P0-06)."""

    def test_inbound_with_resolved_authorization_snapshot_rejected(self) -> None:
        inbound = {
            "capability_id": SAMPLE_CAPABILITY_ID,
            "operation_id": SAMPLE_OPERATION_ID,
            "target_refs": ("https://example.com",),
            "resolved_authorization_snapshot": {"snapshot_ref": "forged"},
        }
        with pytest.raises(ResolutionError, match="RESOLVED_SNAPSHOT"):
            parse_execution_intent(inbound)

    def test_inbound_with_execution_ref_rejected(self) -> None:
        inbound = {
            "capability_id": SAMPLE_CAPABILITY_ID,
            "operation_id": SAMPLE_OPERATION_ID,
            "target_refs": ("https://example.com",),
            "execution_ref": "forged-exec",
        }
        with pytest.raises(ResolutionError, match="execution_ref"):
            check_inbound_rejects_authority(inbound)

    def test_check_inbound_rejects_authority_fields(self) -> None:
        inbound = {"resolved_authorization_snapshot": {"snapshot_ref": "forged"}}
        with pytest.raises(ResolutionError):
            check_inbound_rejects_authority(inbound)

    def test_clean_intent_parses(self) -> None:
        intent = parse_execution_intent({
            "capability_id": SAMPLE_CAPABILITY_ID,
            "operation_id": SAMPLE_OPERATION_ID,
            "target_refs": ("https://example.com",),
            "client_request_ref": "client-1",
        })
        assert intent.capability_id == SAMPLE_CAPABILITY_ID
        assert intent.operation_id == SAMPLE_OPERATION_ID
        assert intent.target_refs == ("https://example.com",)


# ---------------------------------------------------------------------------
# FX-045: inbound object cannot inject authority or forge identity
# ---------------------------------------------------------------------------


class TestFX045InboundAuthorityInjection:
    """Inbound object cannot inject authority or forge identity (F-48)."""

    def test_execution_intent_is_refs_only(self) -> None:
        intent = ExecutionIntent(
            capability_id=SAMPLE_CAPABILITY_ID,
            operation_id=SAMPLE_OPERATION_ID,
            target_refs=("https://example.com",),
        )
        assert intent.capability_id == SAMPLE_CAPABILITY_ID
        assert intent.operation_id == SAMPLE_OPERATION_ID
        assert len(intent.target_refs) == 1

    def test_operator_identity_server_bound(self) -> None:
        identity = effective_operator_identity("principal-a")
        assert identity == "principal-a"

    def test_operator_hint_matching_principal_allowed(self) -> None:
        identity = effective_operator_identity("principal-a", "principal-a")
        assert identity == "principal-a"

    def test_operator_hint_forgery_rejected(self) -> None:
        with pytest.raises(ResolutionError) as ctx:
            effective_operator_identity("principal-a", "hacker")
        assert ctx.value.reason == REASON_OPERATOR_IDENTITY_FORGERY

    def test_client_ref_binding_no_hijack(self) -> None:
        binder = ClientRefBinding()
        binder.bind("client-1", "exec-1")
        assert binder.execution_ref_for("client-1") == "exec-1"

    def test_client_ref_hijack_rejected(self) -> None:
        binder = ClientRefBinding()
        binder.bind("client-1", "exec-1")
        with pytest.raises(ResolutionError, match="CLIENT_REF_HIJACK"):
            binder.bind("client-1", "exec-OTHER")


# ---------------------------------------------------------------------------
# FX-048: deterministic provider selection, frozen ranking
# ---------------------------------------------------------------------------


def _candidate(provider_id: str, adapter_id: str = "a1", **kw) -> ProviderCandidate:
    defaults = dict(
        eligibility=ELIGIBILITY_ELIGIBLE,
        readiness=READINESS_READY,
        certification_status="UNBOUND",
        maturity=0,
        readiness_quality=0,
        configured_preference=0,
        cost_locality=0,
        semantic_compatible=True,
        version_compatible=True,
        integrity_verified=True,
        scope_fit=True,
        authorized=True,
        credential_available=True,
        resource_fit=True,
    )
    defaults.update(kw)
    return ProviderCandidate(provider_id=provider_id, adapter_id=adapter_id, **defaults)


class TestFX048ProviderSelection:
    """Deterministic provider selection among eligible, frozen 7-step ranking."""

    def test_policy_blocked_candidate_filtered_out(self) -> None:
        eligible = _candidate("p1")
        blocked = _candidate("p2", eligibility=ELIGIBILITY_POLICY_BLOCKED)
        selection = select_provider([blocked, eligible])
        assert selection.eligible_count == 1
        assert selection.selected.provider_id == "p1"

    def test_unsupported_candidate_filtered_out(self) -> None:
        supported = _candidate("p1")
        incompatible = _candidate("p2", eligibility=ELIGIBILITY_INCOMPATIBLE_WITH_OPERATION)
        selection = select_provider([incompatible, supported])
        assert selection.eligible_count == 1
        assert selection.selected.provider_id == "p1"

    def test_no_eligible_provider_selected_raises(self) -> None:
        blocked = _candidate("p1", eligibility=ELIGIBILITY_DENIED_BY_AUTHORIZATION)
        selection = select_provider([blocked])
        assert selection.chosen is None
        with pytest.raises(ResolutionError) as ctx:
            selection.selected
        assert ctx.value.reason == REASON_NO_ELIGIBLE_PROVIDER

    def test_empty_candidates_raises_on_selected(self) -> None:
        selection = select_provider([])
        assert selection.chosen is None
        with pytest.raises(ResolutionError):
            selection.selected

    def test_certification_promotes_provider(self) -> None:
        certified = _candidate("p-cert", certification_status="CERT")
        experimental = _candidate("p-exp", certification_status="EXP")
        selection = select_provider([experimental, certified])
        assert selection.selected.provider_id == "p-cert"

    def test_degraded_only_when_accepted(self) -> None:
        degraded = _candidate("p-deg", readiness=READINESS_DEGRADED)
        ready = _candidate("p-ready")
        selection = select_provider([degraded, ready], accept_degraded=False)
        assert selection.selected.provider_id == "p-ready"
        selection2 = select_provider([degraded], accept_degraded=True)
        assert selection2.selected.provider_id == "p-deg"

    def test_deterministic_full_ordering(self) -> None:
        candidates = [_candidate("p1"), _candidate("p2"), _candidate("p3")]
        r1 = select_provider(candidates)
        r2 = select_provider(list(reversed(candidates)))
        assert r1.eligible_count == 3
        assert tuple(c.provider_id for c in r1.ranked) == (
            tuple(c.provider_id for c in r2.ranked)
        )

    def test_provider_selection_is_frozen_dataclass(self) -> None:
        selection = select_provider([_candidate("p1")])
        assert isinstance(selection, ProviderSelection)
        assert selection.eligible_count == 1


# ---------------------------------------------------------------------------
# FX-053: policy-disable ≠ unsupported ≠ unavailable
# ---------------------------------------------------------------------------


class TestFX053PolicyDisableClassification:
    """FABRIC_DISABLED_BY_CEILING → DENIED/POLICY_FACT; never UNSUPPORTED/UNAVAILABLE."""

    def test_disabled_by_ceiling_classified_as_denied(self) -> None:
        block = classify_fabric_block(
            fabric_implemented=True,
            semantically_supported=True,
            policy_blocked=True,
            required_source="FABRIC_SOURCE",
        )
        assert block.terminal_state == STATE_DENIED
        assert block.record_class == CLASS_POLICY_FACT
        assert block.record_kind == KIND_DENIED
        assert block.cause == BLOCK_FABRIC_DISABLED_BY_CEILING

    def test_disabled_by_ceiling_not_unsupported(self) -> None:
        block = classify_fabric_block(
            fabric_implemented=True,
            semantically_supported=True,
            policy_blocked=True,
            required_source="FABRIC_SOURCE",
        )
        assert block.terminal_state != STATE_UNSUPPORTED
        assert block.terminal_state != STATE_UNAVAILABLE

    def test_semantically_unsupported_classified_unsupported(self) -> None:
        block = classify_blocked_execution(BLOCK_SEMANTICALLY_UNSUPPORTED)
        assert block.terminal_state == STATE_UNSUPPORTED
        assert block.record_class == CLASS_COVERAGE_FACT
        assert block.record_kind == KIND_UNSUPPORTED
        assert block.eligibility == ELIGIBILITY_INCOMPATIBLE_WITH_OPERATION

    def test_provider_unavailable_classified_unavailable(self) -> None:
        block = classify_blocked_execution(BLOCK_PROVIDER_UNAVAILABLE)
        assert block.terminal_state == STATE_UNAVAILABLE
        assert block.record_class == CLASS_COVERAGE_FACT
        assert block.record_kind == KIND_PROVIDER_UNAVAILABLE

    def test_legacy_source_unavailable_stays_unavailable(self) -> None:
        block = classify_blocked_execution(BLOCK_LEGACY_SOURCE_UNAVAILABLE)
        assert block.terminal_state == STATE_UNAVAILABLE
        assert block.record_class == CLASS_COVERAGE_FACT
        assert block.record_kind == KIND_COULD_NOT_TEST

    def test_policy_blocked_requires_fabric_implemented(self) -> None:
        with pytest.raises(ResolutionError):
            classify_fabric_block(
                fabric_implemented=False,
                semantically_supported=True,
                policy_blocked=True,
                required_source="FABRIC_SOURCE",
            )

    def test_policy_blocked_requires_semantic_support(self) -> None:
        with pytest.raises(ResolutionError):
            classify_fabric_block(
                fabric_implemented=True,
                semantically_supported=False,
                policy_blocked=True,
                required_source="FABRIC_SOURCE",
            )

    def test_unknown_cause_raises(self) -> None:
        with pytest.raises(ResolutionError):
            classify_blocked_execution("BOGUS_CAUSE")


# ---------------------------------------------------------------------------
# effective_execution_mode (doc13 §2 truth table)
# ---------------------------------------------------------------------------


class TestEffectiveExecutionMode:
    """Truth table: ceiling × ownership → effective next-request mode."""

    def test_ceiling_off_always_legacy(self) -> None:
        assert effective_execution_mode(CEILING_OFF, OWNERSHIP_LEGACY) == MODE_AUTHORITATIVE_LEGACY
        assert effective_execution_mode(CEILING_OFF, OWNERSHIP_SHADOW) == MODE_AUTHORITATIVE_LEGACY
        assert effective_execution_mode(CEILING_OFF, OWNERSHIP_FABRIC) == MODE_AUTHORITATIVE_LEGACY

    def test_shadow_plan_keeps_legacy_for_legacy_ownership(self) -> None:
        assert effective_execution_mode(CEILING_SHADOW_PLAN, OWNERSHIP_LEGACY) == MODE_AUTHORITATIVE_LEGACY
        assert effective_execution_mode(CEILING_SHADOW_PLAN, OWNERSHIP_SHADOW) == MODE_SHADOW_PLAN
        assert effective_execution_mode(CEILING_SHADOW_PLAN, OWNERSHIP_FABRIC) == MODE_SHADOW_PLAN

    def test_shadow_import_keeps_legacy_for_legacy_ownership(self) -> None:
        assert effective_execution_mode(CEILING_SHADOW_IMPORT, OWNERSHIP_LEGACY) == MODE_AUTHORITATIVE_LEGACY
        assert effective_execution_mode(CEILING_SHADOW_IMPORT, OWNERSHIP_SHADOW) == MODE_SHADOW_IMPORT
        assert effective_execution_mode(CEILING_SHADOW_IMPORT, OWNERSHIP_FABRIC) == MODE_SHADOW_IMPORT

    def test_ceiling_on(self) -> None:
        assert effective_execution_mode(CEILING_ON, OWNERSHIP_FABRIC) == MODE_AUTHORITATIVE_FABRIC
        assert effective_execution_mode(CEILING_ON, OWNERSHIP_LEGACY) == MODE_AUTHORITATIVE_LEGACY
        assert effective_execution_mode(CEILING_ON, OWNERSHIP_SHADOW) == MODE_INVALID_SHADOW_ON

    def test_invalid_pair_raises(self) -> None:
        with pytest.raises(ResolutionError):
            effective_execution_mode("BOGUS_CEILING", OWNERSHIP_FABRIC)