"""P3 CUSTOMER_TRUTH_PARITY at Fabric ownership cutover (Phase 02, slice 02H).

FX-047: at the ownership cutover, customer-visible truth is neither lost nor
unjustifiably promoted. Legacy and Fabric must represent the same material
security facts; any intentional truth difference requires human review
(HUMAN_REVIEW_ATTESTATION) before the ownership flip. The flip applies to
FUTURE executions only — never retroactively, never a same-request failover
(FRZ-P0-04), and always reversible at the flag level (rollback ≠ failover).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from aegis.fabric.records import (
    KIND_HUMAN_REVIEW_ATTESTATION,
    MODE_AUTHORITATIVE_FABRIC,
    MODE_AUTHORITATIVE_LEGACY,
    TRUTH_ELIGIBLE_MODES,
)
from aegis.fabric.resolve import (
    OWNERSHIP_FABRIC,
    OWNERSHIP_LEGACY,
    OWNERSHIPS,
)


class CutoverParityViolation(Exception):
    """Customer-visible truth differs at the ownership cutover (FX-047)."""


class UnjustifiedPromotion(Exception):
    """A Fabric-only customer truth fact lacks a human-review attestation."""


class SameRequestFailoverForbidden(Exception):
    """Ownership flip never cascades into the current request."""


@dataclass(frozen=True)
class CustomerTruthFact:
    """One customer-visible security truth fact (FX-047).

    `finding_ref` is the stable customer-visible identity; the semantic pair
    (security_question, verdict) is what must survive Fabric ownership cutover
    unchanged — no loss, no unjustified promotion.
    """

    finding_ref: str
    security_question: str
    verdict: str
    target_ref: str
    execution_mode: str

    def __lt__(self, other: "CustomerTruthFact") -> bool:
        return self.as_tuple() < other.as_tuple()

    def as_tuple(self) -> tuple:
        return (
            self.finding_ref,
            self.security_question,
            self.verdict,
            self.target_ref,
        )


def customer_truth_facts(facts: tuple[CustomerTruthFact, ...]) -> frozenset:
    """The semantic facts (ignoring provenance) that customers see."""
    return frozenset(f.as_tuple() for f in facts)


@dataclass(frozen=True)
class CutoverParityReport:
    """Legacy↔Fabric customer-truth comparison (FX-047)."""

    missing: tuple[CustomerTruthFact, ...] = ()
    justified_promotions: tuple[CustomerTruthFact, ...] = ()
    unjustified_promotions: tuple[CustomerTruthFact, ...] = ()
    legacy_count: int = 0
    fabric_count: int = 0

    def passes(self) -> bool:
        return not self.missing and not self.unjustified_promotions


def cutover_parity_report(
    legacy_facts: tuple[CustomerTruthFact, ...],
    fabric_facts: tuple[CustomerTruthFact, ...],
    attested: frozenset[str] = frozenset(),
) -> CutoverParityReport:
    """Compare customer-visible truth at the cutover (FX-047).

    Facts present under legacy and absent under Fabric = LOSS (missing).
    Facts present only under Fabric = PROMOTION: justified when covered by a
    HUMAN_REVIEW_ATTESTATION (`attested` finding refs), unjustified otherwise.
    """
    legacy_semantic = customer_truth_facts(legacy_facts)
    fabric_semantic = customer_truth_facts(fabric_facts)

    missing = tuple(
        f for f in legacy_facts if f.as_tuple() in (legacy_semantic - fabric_semantic)
    )
    promoted = tuple(
        f for f in fabric_facts if f.as_tuple() in (fabric_semantic - legacy_semantic)
    )
    justified = tuple(f for f in promoted if f.finding_ref in attested)
    unjustified = tuple(f for f in promoted if f.finding_ref not in attested)
    return CutoverParityReport(
        missing=missing,
        justified_promotions=justified,
        unjustified_promotions=unjustified,
        legacy_count=len(legacy_semantic),
        fabric_count=len(fabric_semantic),
    )


def require_cutover_parity(
    legacy_facts: tuple[CustomerTruthFact, ...],
    fabric_facts: tuple[CustomerTruthFact, ...],
    attested: frozenset[str] = frozenset(),
) -> CutoverParityReport:
    """Fail closed unless customer truth survives the cutover (FX-047).

    Raises CutoverParityViolation on any loss, and UnjustifiedPromotion when a
    Fabric-only fact lacks a human-review attestation.
    """
    report = cutover_parity_report(legacy_facts, fabric_facts, attested)
    if report.missing:
        raise CutoverParityViolation(
            f"customer truth lost at cutover: {len(report.missing)} missing "
            f"fact(s)"
        )
    if report.unjustified_promotions:
        raise UnjustifiedPromotion(
            f"{len(report.unjustified_promotions)} Fabric-only fact(s) lack "
            f"a HUMAN_REVIEW_ATTESTATION"
        )
    return report


@dataclass
class OwnershipCutover:
    """Operation-scoped ownership flip with customer-truth parity gate.

    Tracks per-operation ownership (doc13 §2) and applies cutovers for FUTURE
    executions only. Rollback flips the flag back; it never re-runs anything
    and never attempts a same-request fallback (FRZ-P0-04).
    """

    _ownership: dict[tuple[str, str], str] = field(default_factory=dict)

    def ownership(self, capability_id: str, operation_id: str) -> str:
        return self._ownership.get((capability_id, operation_id), OWNERSHIP_LEGACY)

    def set_ownership(self, capability_id: str, operation_id: str,
                      ownership: str) -> None:
        if ownership not in OWNERSHIPS:
            raise CutoverParityViolation(f"unknown ownership {ownership!r}")
        self._ownership[(capability_id, operation_id)] = ownership

    def apply_cutover(self, capability_id: str, operation_id: str,
                      legacy_facts: tuple[CustomerTruthFact, ...],
                      fabric_facts: tuple[CustomerTruthFact, ...],
                      attested: frozenset[str] = frozenset()) -> str:
        """Flip an operation to FABRIC ownership, gated by truth parity.

        Returns the NEW ownership. The flip is recorded but only affects
        FUTURE executions; the current request is never re-run and no legacy
        fallback is injected (FX-047 + FRZ-P0-04).
        """
        require_cutover_parity(legacy_facts, fabric_facts, attested)
        self._ownership[(capability_id, operation_id)] = OWNERSHIP_FABRIC
        return OWNERSHIP_FABRIC

    def rollback(self, capability_id: str, operation_id: str) -> str:
        """Reversible flag flip back to LEGACY ownership (doc13 §7).

        Rollback is NOT same-request failover: nothing is re-executed, and
        the change applies to subsequent requests only.
        """
        self._ownership[(capability_id, operation_id)] = OWNERSHIP_LEGACY
        return OWNERSHIP_LEGACY

    def execution_mode_after_cutover(
        self, capability_id: str, operation_id: str, ceiling: str,
    ) -> str:
        """The NEXT-request execution mode for an owned operation.

        Only reached after the cutover parity gate passes; the current request
        is never switched mid-flight (FX-047, FRZ-P0-04).
        """
        ownership = self.ownership(capability_id, operation_id)
        from aegis.fabric.resolve import effective_execution_mode
        mode = effective_execution_mode(ceiling, ownership)
        if mode == "INVALID_SHADOW_ON":
            raise CutoverParityViolation(
                "CEILING_ON with SHADOW ownership is invalid (FX-047)"
            )
        if ownership == OWNERSHIP_FABRIC:
            assert mode == MODE_AUTHORITATIVE_FABRIC
        return mode


def human_review_attestation_ref(attestation) -> Optional[str]:
    """Extract the finding ref covered by a HUMAN_REVIEW_ATTESTATION.

    REVIEW_FACT attestations authorize an intentional truth difference before
    the cutover (FX-047 / normalized_observation §6).
    """
    if getattr(attestation, "record_kind", None) != KIND_HUMAN_REVIEW_ATTESTATION:
        return None
    ref = getattr(attestation, "correlation_keys", None)
    if not ref:
        return None
    return ref[0]


def truth_eligible_mode_fact(fact: CustomerTruthFact) -> bool:
    """Customer-visible facts must come from a truth-eligible mode."""
    return fact.execution_mode in TRUTH_ELIGIBLE_MODES