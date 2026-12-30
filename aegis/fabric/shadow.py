"""Shadow-mode + P2 observation-parity layer (Phase 02, slice 02G).

Implements the corrected shadow freeze model (doc 11 §9 / doc 13 §3):

- FX-019: a shadow run NEVER defaults to DUAL_RUN_DIAGNOSTIC. The shadow
  freeze ceiling is OFF | SHADOW_PLAN | SHADOW_IMPORT | ON and DUAL_RUN is an
  explicit, authorized, operation-safe, separately-budgeted diagnostic only.
- FX-020: SHADOW_IMPORT consumes the SAME raw artifacts already produced by
  the authoritative legacy run and never re-runs the provider (no second
  target interaction).
- FX-046: P2 OBSERVATION_PARITY — the normalized shadow records represent the
  same material security facts as the authoritative legacy records. Exact
  finding count is diagnostic; an intentional truth difference requires
  human review (REVIEW_FACT).

Shadow/diagnostic records are ALWAYS comparison records (FRZ5-P0-07): they
never promote to customer truth and never re-classify.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from aegis.fabric.records import (
    ObservationRecord,
    MODE_AUTHORITATIVE_LEGACY,
    MODE_DUAL_RUN_DIAGNOSTIC,
    MODE_SHADOW_IMPORT,
    MODE_SHADOW_PLAN,
    TRUTH_ELIGIBLE_MODES,
)
from aegis.fabric import resolve as _resolve


class DualRunNotAuthorized(Exception):
    """DUAL_RUN_DIAGNOSTIC requires explicit authorization (FX-019)."""


class ProviderReexecutionForbidden(Exception):
    """SHADOW_IMPORT never re-runs the provider (FX-020)."""


class TruthPromotionForbidden(Exception):
    """A shadow/diagnostic comparison record is never truth-promoted."""


class ObservationParityViolation(Exception):
    """Material security facts differ between legacy and shadow records."""


# ---------------------------------------------------------------------------
# 1. Shadow freeze — DUAL_RUN is never the default (FX-019)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DualRunAuthorization:
    """Explicit authorization for a DUAL_RUN_DIAGNOSTIC (doc13 §3)."""

    authorized: bool = False
    operation_safe: bool = False
    separate_budget: bool = False
    authorizing_principal: Optional[str] = None

    def passes(self) -> bool:
        return (
            self.authorized
            and self.operation_safe
            and self.separate_budget
            and bool(self.authorizing_principal)
        )


def default_shadow_mode(ceiling: str, ownership: str) -> str:
    """Resolve the shadow/default execution mode — never DUAL_RUN (FX-019).

    The shadow freeze ceiling is OFF | SHADOW_PLAN | SHADOW_IMPORT | ON.
    DUAL_RUN_DIAGNOSTIC is NEVER produced by default resolution; it can only
    be requested and authorized explicitly.
    """
    mode = _resolve.effective_execution_mode(ceiling, ownership)
    if mode == _resolve.MODE_INVALID_SHADOW_ON:
        raise _resolve.ResolutionError(
            _resolve.REASON_INCONSISTENT_BLOCK_INPUT,
            f"invalid ceiling/ownership pair {ceiling!r}/{ownership!r}",
        )
    return mode


def assert_not_dual_run_by_default(mode: str) -> None:
    """A shadow run never starts as DUAL_RUN without explicit authorization."""
    if mode == MODE_DUAL_RUN_DIAGNOSTIC:
        raise DualRunNotAuthorized(
            "DUAL_RUN_DIAGNOSTIC is never the default shadow mode (FX-019)"
        )


def authorize_dual_run(ceiling: str, ownership: str,
                       authorization: DualRunAuthorization) -> str:
    """Request a DUAL_RUN_DIAGNOSTIC with explicit authorization (FX-019).

    Refuses unless the default-mode resolution is a shadow/legacy context and
    the authorization is complete (authorized + operation-safe + separate
    budget + named principal). Raises DualRunNotAuthorized otherwise.
    """
    default_mode = default_shadow_mode(ceiling, ownership)
    assert_not_dual_run_by_default(default_mode)
    if not authorization.passes():
        raise DualRunNotAuthorized(
            "DUAL_RUN_DIAGNOSTIC requires explicit operation-safe "
            "authorization with a separate budget (FX-019)"
        )
    return MODE_DUAL_RUN_DIAGNOSTIC


# ---------------------------------------------------------------------------
# 2. SHADOW_IMPORT — same artifacts, no second target interaction (FX-020)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RawArtifactRef:
    """Reference to an already-produced authoritative legacy artifact."""

    artifact_ref: str
    source_digest: str
    bytes_len: int
    from_authoritative_legacy: bool


class ShadowImport:
    """Consumes the SAME legacy raw artifacts; NEVER executes a provider.

    Instantiated with the artifact refs produced by the authoritative legacy
    run. Any attempt to invoke the provider raises ProviderReexecutionForbidden
    (FX-020 / F-20 / F-44).
    """

    def __init__(self, *,
                 execution_ref: str,
                 artifact_refs: tuple[RawArtifactRef, ...]) -> None:
        if not artifact_refs:
            raise ProviderReexecutionForbidden(
                "SHADOW_IMPORT requires a real authoritative legacy source "
                "(FX-020)"
            )
        for ref in artifact_refs:
            if not ref.from_authoritative_legacy:
                raise ProviderReexecutionForbidden(
                    "SHADOW_IMPORT source must be an authoritative legacy "
                    "artifact (FX-020)"
                )
        self._execution_ref = execution_ref
        self._artifact_refs = tuple(artifact_refs)
        self._run_once = False

    @property
    def execution_ref(self) -> str:
        return self._execution_ref

    @property
    def artifact_refs(self) -> tuple[RawArtifactRef, ...]:
        return self._artifact_refs

    def assert_no_provider_reexecution(self) -> None:
        """Guard used before ANY normalization step (FX-020)."""
        if self._run_once:
            raise ProviderReexecutionForbidden(
                "SHADOW_IMPORT never re-runs the provider (FX-020)"
            )
        self._run_once = True

    def run_provider_unused(self) -> None:
        """Dead end documenting the prohibition: provider invocation is not
        part of SHADOW_IMPORT, ever (FX-020)."""
        raise ProviderReexecutionForbidden(
            "SHADOW_IMPORT consumes existing artifacts; provider "
            "re-execution is forbidden (FX-020)"
        )


# ---------------------------------------------------------------------------
# 3. P2 OBSERVATION_PARITY — same material security facts (FX-046)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class MaterialSecurityFact:
    """Canonical comparison key for one material security fact (FX-046).

    Exact finding-count differences are diagnostic only; the material fact
    (record class + kind + target + polarity + negative meaning) is what must
    be represented identically by legacy and shadow normalization.
    """

    record_class: str
    record_kind: str
    target_ref: str
    polarity: Optional[str] = None
    negative_meaning: Optional[str] = None

    def __lt__(self, other: "MaterialSecurityFact") -> bool:
        return self.as_tuple() < other.as_tuple()

    def as_tuple(self) -> tuple:
        return (
            self.record_class,
            self.record_kind,
            self.target_ref,
            self.polarity,
            self.negative_meaning,
        )


def material_fact_of(record: ObservationRecord) -> MaterialSecurityFact:
    """Extract the canonical material security fact from a record (FX-046)."""
    if not record.target_refs:
        raise ObservationParityViolation(
            f"record {record.observation_id} carries no target_ref; cannot "
            f"participate in observation parity"
        )
    return MaterialSecurityFact(
        record_class=record.record_class,
        record_kind=record.record_kind,
        target_ref=sorted(record.target_refs)[0],
        polarity=record.polarity,
        negative_meaning=record.negative_meaning,
    )


def observation_parity(
    authoritative_records: tuple[ObservationRecord, ...],
    shadow_records: tuple[ObservationRecord, ...],
) -> list[MaterialSecurityFact]:
    """Return authoritative material facts that shadow records fail to
    represent identically (FX-046, P2 OBSERVATION_PARITY).

    Shadow normalization must represent the SAME material security facts as
    the authoritative legacy run. Facts missing from the shadow side (or
    differing in polarity/meaning) produce an ObservationParityViolation when
    non-empty.
    """
    authoritative_facts = {
        material_fact_of(r).as_tuple() for r in authoritative_records
    }
    shadow_facts = {
        material_fact_of(r).as_tuple() for r in shadow_records
    }
    missing = [
        MaterialSecurityFact(*f)
        for f in sorted(authoritative_facts - shadow_facts)
    ]
    return missing


def require_observation_parity(
    authoritative_records: tuple[ObservationRecord, ...],
    shadow_records: tuple[ObservationRecord, ...],
) -> None:
    """Fail closed when P2 OBSERVATION_PARITY does not hold (FX-046)."""
    missing = observation_parity(authoritative_records, shadow_records)
    if missing:
        raise ObservationParityViolation(
            "SHADOW_IMPORT does not represent the same material security "
            f"facts; {len(missing)} fact(s) differ/missing: {missing}"
        )


def assert_comparison_record(record: ObservationRecord) -> None:
    """Shadow/diagnostic records are comparison records only (doc13 §3)."""
    if record.execution_mode in TRUTH_ELIGIBLE_MODES:
        raise TruthPromotionForbidden(
            "comparison records must carry a shadow/diagnostic execution "
            "mode (FX-020)"
        )


def record_never_promoted(record: ObservationRecord) -> bool:
    """A comparison record is never re-classified to truth (FX-020/046)."""
    return record.execution_mode not in TRUTH_ELIGIBLE_MODES