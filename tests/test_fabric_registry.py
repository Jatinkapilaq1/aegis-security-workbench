"""FX-001 / FX-002: Capability contract round-trip and validation (02B)."""

from aegis.fabric.registry import (
    ActionProfile, Operation, CapabilityContract,
    validate_action_profile, validate_operation, validate_capability,
    CapabilityRegistry, ValidationError,
)


# ---------------------------------------------------------------------------
# Canonical sample profile (OP-FINGERPRINT-HTTP-PROBE class, doc13 §6)
# ---------------------------------------------------------------------------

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
    operation_id="OP-FINGERPRINT-HTTP-PROBE",
    input_contract=("target_ref",),
    action_profile=SAMPLE_ACTION_PROFILE,
    resource_intensity="LOW",
    resource_budget_default={"requests": 25, "concurrency": 1},
    egress_policy="EGRESS",
    data_sensitivity="LOW",
    verification_op_class="REPROBE",
)

SAMPLE_CAPABILITY = CapabilityContract(
    capability_id="CAP-FINGERPRINT-HTTP",
    capability_name="HTTP Fingerprint Probe",
    domain="EHA",
    answers_sq=("SQ-HTTP-FINGERPRINT",),
    operations=(SAMPLE_OPERATION,),
)


# ---------------------------------------------------------------------------
# FX-001: valid capability contract (all 8 Action Profile dims) round-trips
# ---------------------------------------------------------------------------

class TestFX001RoundTrip:
    def test_action_profile_to_dict_from_dict(self):
        d = SAMPLE_ACTION_PROFILE.to_dict()
        assert len(d) == 8
        restored = ActionProfile.from_dict(d)
        assert restored == SAMPLE_ACTION_PROFILE

    def test_operation_to_dict_from_dict(self):
        d = SAMPLE_OPERATION.to_dict()
        restored = Operation.from_dict(d)
        assert restored == SAMPLE_OPERATION
        assert restored.target_mutation == "NONE"
        assert restored.changes_target_state is False

    def test_capability_to_dict_from_dict(self):
        d = SAMPLE_CAPABILITY.to_dict()
        restored = CapabilityContract.from_dict(d)
        assert restored == SAMPLE_CAPABILITY
        assert restored.max_action_envelope["interaction_mode"] == "OBSERVE"
        assert restored.max_action_envelope["side_effect_risk"] == "LOW"
        assert len(restored.max_action_envelope["declared_profiles"]) == 1

    def test_registry_round_trip_json(self):
        reg = CapabilityRegistry()
        reg.register(SAMPLE_CAPABILITY)
        reg.round_trip_json("CAP-FINGERPRINT-HTTP")

    def test_validate_valid_contract(self):
        reasons = validate_capability(SAMPLE_CAPABILITY)
        assert reasons == []

    def test_multi_operation_envelope(self):
        op2 = Operation(
            operation_id="OP-API-SURFACE-DIFF",
            input_contract=("target_ref",),
            action_profile=ActionProfile(
                interaction_mode="ACTIVE",
                target_mutation="BOUNDED_TRANSIENT",
                side_effect_risk="MID",
                authorization_requirement="A2",
                autonomy_mode="NONE",
                credential_requirement="TARGET_REF",
                execution_privilege="ELEVATED",
                environment_sensitivity="SANDBOXED",
            ),
            resource_intensity="MID",
            resource_budget_default={},
            egress_policy="EGRESS",
            data_sensitivity="MED",
            verification_op_class="REOBSERVE",
        )
        cap = CapabilityContract(
            capability_id="CAP-MULTI-OP",
            capability_name="Multi Op",
            domain="SRV",
            answers_sq=("SQ-A",),
            operations=(SAMPLE_OPERATION, op2),
        )
        env = cap.max_action_envelope
        assert env["interaction_mode"] == "ACTIVE"
        assert env["side_effect_risk"] == "MID"
        assert env["target_mutation"] == "BOUNDED_TRANSIENT"
        assert len(env["declared_profiles"]) == 2


# ---------------------------------------------------------------------------
# FX-002: invalid capability contract fails validation with deterministic reason
# ---------------------------------------------------------------------------

class TestFX002Validation:
    def test_empty_operations_fails(self):
        cap = CapabilityContract(
            capability_id="CAP-EMPTY-OPS",
            capability_name="Empty Ops",
            domain="EHA",
            answers_sq=("SQ-A",),
            operations=(),
        )
        reasons = validate_capability(cap)
        assert any("operations empty" in r for r in reasons)
        assert len(reasons) >= 1

    def test_invalid_action_profile_dim(self):
        bad_profile = ActionProfile(
            interaction_mode="BANANA",
            target_mutation="NONE",
            side_effect_risk="LOW",
            authorization_requirement="A0",
            autonomy_mode="NONE",
            credential_requirement="NONE",
            execution_privilege="PROCESS",
            environment_sensitivity="ISOLATED",
        )
        reasons = validate_action_profile(bad_profile)
        assert len(reasons) == 1
        assert "interaction_mode" in reasons[0]
        assert "invalid" in reasons[0]

    def test_invalid_operation_fields(self):
        op = Operation(
            operation_id="",
            input_contract=(),
            action_profile=SAMPLE_ACTION_PROFILE,
            resource_intensity="INVALID",
            resource_budget_default={},
            egress_policy="INVALID",
            data_sensitivity="INVALID",
            verification_op_class="INVALID",
        )
        reasons = validate_operation(op)
        ids = [r.split(".")[-1].split(" ")[0] for r in reasons]
        assert "operation_id" in ids
        assert "resource_intensity" in ids
        assert "egress_policy" in ids
        assert "data_sensitivity" in ids
        assert "verification_op_class" in ids

    def test_invalid_domain(self):
        cap = CapabilityContract(
            capability_id="CAP-X",
            capability_name="X",
            domain="INVALID",
            answers_sq=("SQ-A",),
            operations=(SAMPLE_OPERATION,),
        )
        reasons = validate_capability(cap)
        assert any("domain" in r for r in reasons)

    def test_empty_answers_sq(self):
        cap = CapabilityContract(
            capability_id="CAP-X",
            capability_name="X",
            domain="EHA",
            answers_sq=(),
            operations=(SAMPLE_OPERATION,),
        )
        reasons = validate_capability(cap)
        assert any("answers_sq" in r for r in reasons)

    def test_deterministic_sorted_reasons(self):
        cap = CapabilityContract(
            capability_id="",
            capability_name="",
            domain="NOPE",
            answers_sq=(),
            operations=(),
        )
        r1 = validate_capability(cap)
        r2 = validate_capability(cap)
        assert r1 == r2
        assert r1 == sorted(r1)

    def test_registry_rejects_invalid(self):
        reg = CapabilityRegistry()
        cap = CapabilityContract(
            capability_id="CAP-BAD",
            capability_name="Bad",
            domain="EHA",
            answers_sq=("SQ-A",),
            operations=(SAMPLE_OPERATION,),
        )
        reasons = validate_capability(cap)
        assert len(reasons) == 0
        reg.register(cap)
        bad = CapabilityContract(
            capability_id="CAP-BAD",
            capability_name="Bad",
            domain="NOPE",
            answers_sq=(),
            operations=(),
        )
        try:
            reg.register(bad)
            assert False, "should have raised"
        except ValidationError as exc:
            assert len(exc.reasons) >= 1
