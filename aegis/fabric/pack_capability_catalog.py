"""Phase 15 P15-06 - the declared capability-contract catalog for packs.

A pack assessment needs a live ``CapabilityRegistry`` so that
``security_pack.validate_pack_spec`` can reject an unknown capability and
``assess_pack`` can derive each member's ``domain`` from its contract (P15-01
AC-02: a pack author never hands-asserts a domain). No shared or canonical
registry exists - ``gate.py`` builds a fresh ``CapabilityRegistry()`` per run -
so this module is the single, explicit source of the fabric's declared
capability contracts for read-only pack assessment.

Pure registration, never power
------------------------------
This module calls only ``*_capability_contract()`` constructors and
``CapabilityRegistry.register``. It never calls an engine ``run_*``, never
spawns a subprocess, never contacts a target or provider, and imports no
authorization, grant, scope or consent primitive. Assessment is read-only by
construction; this catalog only tells the assessment which capabilities exist.

The constructors are imported **lazily inside the function** so importing this
module cannot introduce an import-time cycle (many engine modules import the
registry and record substrate this package shares).
"""

from __future__ import annotations

from typing import Callable

from .registry import CapabilityContract, CapabilityRegistry


def _contract_constructors() -> tuple[Callable[[], CapabilityContract], ...]:
    """The fabric's declared capability contracts, imported lazily.

    One entry per declared capability contract. A module may expose more than
    one (``truth_ledger`` declares both the ``CAP-TRUTH-STATE`` contract and the
    ``CAP-COM-VIEW`` identity; ``scope_ledger`` declares ``CAP-AS-SCOPE-GUARD`` and
    the ``CAP-GOV-SCOPE`` identity; ``security_twin`` declares ``CAP-CTX-TWIN`` over
    the twin advisory operation). Kept explicit rather than discovered dynamically
    so the catalog is auditable and a module that stops exporting a contract
    fails loudly here instead of silently shrinking the pack vocabulary.
    """
    from . import (
        api_surface,
        cert_inventory,
        correlation,
        gitleaks_scan,
        net_dns,
        orchestration,
        osv_scanner,
        risk_rank,
        san_harvest,
        scope_ledger,
        security_twin,
        truth_ledger,
        web_reflection,
    )

    return (
        scope_ledger.scope_guard_capability_contract,
        scope_ledger.governance_scope_capability_contract,
        api_surface.api_surface_capability_contract,
        gitleaks_scan.sca_secret_capability_contract,
        net_dns.net_expose_capability_contract,
        osv_scanner.sbom_capability_contract,
        web_reflection.web_xss_capability_contract,
        cert_inventory.pki_capability_contract,
        san_harvest.as_discover_capability_contract,
        risk_rank.risk_rank_capability_contract,
        correlation.correlation_capability_contract,
        orchestration.fingerprint_capability_contract,
        truth_ledger.truth_ledger_capability_contract,
        truth_ledger.compliance_view_capability_contract,
        security_twin.ctx_twin_capability_contract,
    )


def build_pack_capability_registry() -> CapabilityRegistry:
    """A fresh registry containing every declared fabric capability contract.

    Returns a new registry on each call: a request cannot mutate a shared
    registry, and no caller can observe another request's registration.
    """
    registry = CapabilityRegistry()
    for constructor in _contract_constructors():
        registry.register(constructor())
    return registry
