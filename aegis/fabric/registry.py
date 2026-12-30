"""Capability Fabric contract store (02B, FX-001/FX-002).

Frozen record types for the Capability Contract (spec capability_contract_v1.md),
Action Profile (spec §4, exactly eight dimensions), and Operation (spec §3).
Validation produces deterministic, stable failure reason lists. Round-trip
(to_dict ↔ from_dict) preserves identity and values exactly (FX-001).

Convention: frozen dataclasses (repo idiom), no enum.Enum, pure functions.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional


# ---------------------------------------------------------------------------
# 1. Allowed values per Action Profile dimension (capability_contract §4)
# ---------------------------------------------------------------------------

ACTION_INTERACTION_MODES = frozenset({
    "OBSERVE", "ACTIVE", "CONFIRM", "CHANGE_EXECUTION", "REVIEW",
})
ACTION_TARGET_MUTATIONS = frozenset({
    "NONE", "BOUNDED_TRANSIENT", "PERSISTENT", "ENVIRONMENT_CHANGE",
})
ACTION_SIDE_EFFECT_RISKS = frozenset({"LOW", "MID", "HIGH", "CRITICAL"})
ACTION_AUTHORIZATION_LEVELS = frozenset({"A0", "A1", "A2", "A3", "A4", "A5"})
ACTION_AUTONOMY_MODES = frozenset({"NONE", "OPERATOR_ACK", "OPERATOR_CONFIRM"})
ACTION_CREDENTIAL_REQUIREMENTS = frozenset({"NONE", "TARGET_REF", "OTHER_REF"})
ACTION_EXECUTION_PRIVILEGES = frozenset({"PROCESS", "ELEVATED", "HOST", "NETWORK_ONLY"})
ACTION_ENV_SENSITIVITIES = frozenset({"ISOLATED", "SANDBOXED", "NATIVE", "REMOTE"})

_RESOURCE_INTENSITIES = frozenset({"LOW", "MID", "HIGH", "CRITICAL"})
_EGRESS_POLICIES     = frozenset({"NEITHER", "EGRESS"})
_DATA_SENSITIVITIES   = frozenset({"LOW", "MED", "HIGH"})
_VERIFICATION_CLASSES = frozenset({"REPROBE", "REOBSERVE", "RECONFIRM"})
_DOMAINS              = frozenset({"EHA", "WLS", "IOT", "MLS", "SRV", "CLD", "NET", "GEN"})

_ACTION_DIMENSIONS = (
    ("interaction_mode",       ACTION_INTERACTION_MODES),
    ("target_mutation",        ACTION_TARGET_MUTATIONS),
    ("side_effect_risk",       ACTION_SIDE_EFFECT_RISKS),
    ("authorization_requirement", ACTION_AUTHORIZATION_LEVELS),
    ("autonomy_mode",          ACTION_AUTONOMY_MODES),
    ("credential_requirement", ACTION_CREDENTIAL_REQUIREMENTS),
    ("execution_privilege",    ACTION_EXECUTION_PRIVILEGES),
    ("environment_sensitivity", ACTION_ENV_SENSITIVITIES),
)

_ORDINAL_RANKING: dict[str, tuple[str, ...]] = {
    "interaction_mode": ("OBSERVE", "ACTIVE", "CONFIRM", "CHANGE_EXECUTION", "REVIEW"),
    "side_effect_risk": ("LOW", "MID", "HIGH", "CRITICAL"),
    "target_mutation":  ("NONE", "BOUNDED_TRANSIENT", "PERSISTENT", "ENVIRONMENT_CHANGE"),
}


# ---------------------------------------------------------------------------
# 2. Action Profile — exactly eight dimensions (capability_contract §4)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ActionProfile:
    interaction_mode: str
    target_mutation: str
    side_effect_risk: str
    authorization_requirement: str
    autonomy_mode: str
    credential_requirement: str
    execution_privilege: str
    environment_sensitivity: str

    def to_dict(self) -> dict[str, str]:
        return {
            "interaction_mode": self.interaction_mode,
            "target_mutation": self.target_mutation,
            "side_effect_risk": self.side_effect_risk,
            "authorization_requirement": self.authorization_requirement,
            "autonomy_mode": self.autonomy_mode,
            "credential_requirement": self.credential_requirement,
            "execution_privilege": self.execution_privilege,
            "environment_sensitivity": self.environment_sensitivity,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> ActionProfile:
        return cls(
            interaction_mode=d["interaction_mode"],
            target_mutation=d["target_mutation"],
            side_effect_risk=d["side_effect_risk"],
            authorization_requirement=d["authorization_requirement"],
            autonomy_mode=d["autonomy_mode"],
            credential_requirement=d["credential_requirement"],
            execution_privilege=d["execution_privilege"],
            environment_sensitivity=d["environment_sensitivity"],
        )


def validate_action_profile(profile: ActionProfile, path: str = "action_profile") -> list[str]:
    """Deterministic validation of an ActionProfile (exactly eight dims).

    Returns a sorted list of human-readable reason codes. An empty list
    means valid.  Missing / disallowed values produce deterministic strings
    like ``<path>.<dim> invalid: <value>`` or ``<path>.<dim> missing``.
    """
    reasons: list[str] = []
    for dim_name, allowed in _ACTION_DIMENSIONS:
        val = getattr(profile, dim_name, None)
        if val is None:
            reasons.append(f"{path}.{dim_name} missing")
        elif val not in allowed:
            reasons.append(f"{path}.{dim_name} invalid: {val!r}")
    return sorted(reasons)


# ---------------------------------------------------------------------------
# 3. Operation (capability_contract §3)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Operation:
    operation_id: str
    input_contract: tuple[str, ...]
    action_profile: ActionProfile
    resource_intensity: str
    resource_budget_default: dict[str, Any]
    egress_policy: str
    data_sensitivity: str
    verification_op_class: str

    @property
    def target_mutation(self) -> str:
        """Derived-only from action_profile.target_mutation (FRZ-P1-04)."""
        return self.action_profile.target_mutation

    @property
    def changes_target_state(self) -> bool:
        return self.target_mutation != "NONE"

    def to_dict(self) -> dict[str, Any]:
        return {
            "operation_id": self.operation_id,
            "input_contract": list(self.input_contract),
            "action_profile": self.action_profile.to_dict(),
            "resource_intensity": self.resource_intensity,
            "resource_budget_default": self.resource_budget_default,
            "egress_policy": self.egress_policy,
            "data_sensitivity": self.data_sensitivity,
            "verification_op_class": self.verification_op_class,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Operation:
        return cls(
            operation_id=d["operation_id"],
            input_contract=tuple(d["input_contract"]),
            action_profile=ActionProfile.from_dict(d["action_profile"]),
            resource_intensity=d["resource_intensity"],
            resource_budget_default=d["resource_budget_default"],
            egress_policy=d["egress_policy"],
            data_sensitivity=d["data_sensitivity"],
            verification_op_class=d["verification_op_class"],
        )


def validate_operation(op: Operation, path: str | None = None) -> list[str]:
    """Deterministic validation of an Operation record."""
    prefix = path or f"operation({op.operation_id!r})"
    reasons: list[str] = []
    if not op.operation_id or not isinstance(op.operation_id, str):
        reasons.append(f"{prefix}.operation_id invalid: {op.operation_id!r}")
    reasons.extend(validate_action_profile(op.action_profile, path=f"{prefix}.action_profile"))
    if op.resource_intensity not in _RESOURCE_INTENSITIES:
        reasons.append(f"{prefix}.resource_intensity invalid: {op.resource_intensity!r}")
    if op.egress_policy not in _EGRESS_POLICIES:
        reasons.append(f"{prefix}.egress_policy invalid: {op.egress_policy!r}")
    if op.data_sensitivity not in _DATA_SENSITIVITIES:
        reasons.append(f"{prefix}.data_sensitivity invalid: {op.data_sensitivity!r}")
    if op.verification_op_class not in _VERIFICATION_CLASSES:
        reasons.append(f"{prefix}.verification_op_class invalid: {op.verification_op_class!r}")
    return sorted(reasons)


# ---------------------------------------------------------------------------
# 4. Capability Contract (capability_contract §2)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class CapabilityContract:
    capability_id: str
    capability_name: str
    domain: str
    answers_sq: tuple[str, ...]
    operations: tuple[Operation, ...]

    # --- derived (max_action_envelope per-dimension summary) ---

    @property
    def max_action_envelope(self) -> dict[str, Any]:
        """Per-dimension worst-case summary across declared operations.

        For each ordinal dimension we pick the most restrictive value; for
        the declared operation profiles we return the deduplicated set.
        Per FRZ4-P1-06 this never authorises and never exceeds any
        individual operation's profile.
        """
        if not self.operations:
            return {"declared_profiles": []}
        worst: dict[str, str] = {}
        for dim_name, ranking in _ORDINAL_RANKING.items():
            worst[dim_name] = max(
                (getattr(op.action_profile, dim_name) for op in self.operations),
                key=lambda v: ranking.index(v) if v in ranking else -1,
            )
        worst["declared_profiles"] = [
            op.action_profile.to_dict() for op in sorted(self.operations, key=lambda o: o.operation_id)
        ]
        return worst

    def to_dict(self) -> dict[str, Any]:
        return {
            "capability_id": self.capability_id,
            "capability_name": self.capability_name,
            "domain": self.domain,
            "answers_sq": list(self.answers_sq),
            "operations": [op.to_dict() for op in self.operations],
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> CapabilityContract:
        return cls(
            capability_id=d["capability_id"],
            capability_name=d["capability_name"],
            domain=d["domain"],
            answers_sq=tuple(d["answers_sq"]),
            operations=tuple(Operation.from_dict(op) for op in d["operations"]),
        )


def validate_capability(contract: CapabilityContract) -> list[str]:
    """Deterministic, sorted validation of a CapabilityContract (FX-002).

    Returns a list of human-readable reason strings. Empty = valid.
    """
    reasons: list[str] = []
    if not contract.capability_id or not isinstance(contract.capability_id, str):
        reasons.append(f"capability_id invalid: {contract.capability_id!r}")
    if not contract.capability_name or not isinstance(contract.capability_name, str):
        reasons.append(f"capability_name invalid: {contract.capability_name!r}")
    if contract.domain not in _DOMAINS:
        reasons.append(f"domain invalid: {contract.domain!r}")
    if not contract.answers_sq:
        reasons.append("answers_sq empty (must resolve to ≥1 SQ)")
    for op in contract.operations:
        reasons.extend(validate_operation(op))
    if not contract.operations:
        reasons.append("operations empty (must declare ≥1 operation)")
    return sorted(reasons)


# ---------------------------------------------------------------------------
# 5. Capability Registry (in-memory store)
# ---------------------------------------------------------------------------

class ValidationError(Exception):
    """Raised on deterministic validation failure (FX-002)."""
    def __init__(self, reasons: list[str]):
        self.reasons = tuple(reasons)
        super().__init__(f"validation failed ({len(self.reasons)} reasons)")


class CapabilityRegistry:
    """In-memory capability contract store.

    register() validates the contract (FX-002) and raises
    ValidationError with deterministic reason codes on failure.
    get() returns None for unknown ids (fail-closed default).
    """

    def __init__(self) -> None:
        self._contracts: dict[str, CapabilityContract] = {}

    def register(self, contract: CapabilityContract) -> None:
        reasons = validate_capability(contract)
        if reasons:
            raise ValidationError(reasons)
        self._contracts[contract.capability_id] = contract

    def get(self, capability_id: str) -> Optional[CapabilityContract]:
        return self._contracts.get(capability_id)

    def all_ids(self) -> frozenset[str]:
        return frozenset(self._contracts)

    def validate_all(self) -> list[str]:
        all_reasons: list[str] = []
        for cid in sorted(self._contracts):
            all_reasons.extend(validate_capability(self._contracts[cid]))
        return all_reasons

    def round_trip_json(self, capability_id: str) -> str:
        """Serialize → parse → re-serialize round-trip (FX-001).

        Returns the re-serialized JSON string for the given capability.
        Raises KeyError if not found.
        """
        import json
        contract = self._contracts[capability_id]
        text_1 = json.dumps(contract.to_dict(), sort_keys=True)
        d = json.loads(text_1)
        round_tripped = CapabilityContract.from_dict(d)
        text_2 = json.dumps(round_tripped.to_dict(), sort_keys=True)
        assert text_1 == text_2, f"round-trip mismatch for {capability_id!r}"
        return text_2
