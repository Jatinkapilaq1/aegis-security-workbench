"""CAP-CTI-MAPPING — contextual ATT&CK technique mapping, fabric hypothesis plane (Phase 11).

P11-05 implements the remaining canonical CTI surface (``CAP-CTI-MAPPING`` /
``PROV-CTI-ATTACKMAP``, tool-matrix A0, operator option ``map_attack_techniques``):
a DETERMINISTIC mapping over OBSERVED BEHAVIORS — the session's fingerprinted local
products and their DECLARED feed CVE associations — to MITRE ATT&CK technique IDs from
a declared, deterministic in-house catalog (no network, no mirror sync, no external
runtime dependency). It answers ``SQ-CTI-005`` ("which observed behaviors match MITRE
ATT&CK technique mappings?") as `ATTACK`-namespace relevance HYPOTHESES.

Doctrine (frozen, mirrors the CTI engine):
- **TRUTH-3 / XDOM-011 (ATTACK namespace)**: a technique mapping is CONTEXTUAL
  ASSOCIATION, never proof of exploitation and never proof of a real attack path.
  Every hypothesis is ``tier=hypothesis``, ``hypothesis_namespace=ATTACK``,
  ``auto_promoted=False``, ``never_a_finding=True``, ``possible_attack_path=False``,
  ``execution_selection=False``, ``would_execute_here=False`` — it NEVER renders as a
  security finding and NEVER feeds rank/correlation (``is_attack_mapping_derived`` /
  ``is_relevance_hypothesis`` exclude it at read time).
- **Zero egress**: reads ONLY the injected declared feed document + local products;
  never fetches ATT&CK data, never launches a provider, never probes, never executes.
- Durable, deterministic, replay-idempotent ``EXV-ATTACK-MAPPING-1.0`` derived records
  (identity = product + sorted technique ids + declared content digest, verdict-free —
  the mapping has no freshness verdict; replay of identical declared content
  reconciles and preserves the payload byte-identical).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping, Optional

from aegis.fabric.records import (
    ATTACK_MAPPING_DERIVATION_RULE_ID,
    KIND_POSITIVE,
    MODE_AUTHORITATIVE_FABRIC,
    RECORD_COMMITMENT_DURABLE,
    ObservationRecord,
    derive_observation_id,
)
from aegis.fabric.types import EXTENT_FULL, EXTENT_NONE

# Capability/operation identity (conduit registration convention). The capability +
# provider ids follow the canonical tool matrix / Atlas naming (CAP-CTI-MAPPING,
# PROV-CTI-ATTACKMAP); the operation id follows the fabric EXV convention.
OPERATION_ID = "OP-EXV-ATTACKMAP"
CAPABILITY_ID = "CAP-CTI-MAPPING"
PROVIDER_ID = "PROV-CTI-ATTACKMAP"
ADAPTER_ID = "ADP-CTI-ATTACKMAP"
PROVIDER_VERSION = "1.0.0"
ADAPTER_VERSION = "1.0.0"

HYPOTHESIS_TIER = "hypothesis"
HYPOTHESIS_NAMESPACE = "ATTACK"     # XDOM-011: separate CTI/ATT&CK namespace
DEFAULT_MAX_MAPPINGS = 25

# Declared, deterministic in-house ATT&CK mapping catalog: CVE -> MITRE ATT&CK
# technique IDs. Swappable via the ``catalog`` argument / test injection. This is a
# curated starter catalog, NOT a live ATT&CK mirror — the engine never syncs it.
DEFAULT_ATTACK_MAPPING_CATALOG: dict[str, tuple[str, ...]] = {
    "CVE-2021-44228": ("T1190", "T1059"),  # Log4Shell: public-facing exploit + code exec
    "CVE-2021-41773": ("T1190", "T1505"),  # Apache path traversal RCE
}


@dataclass(frozen=True)
class AttackMappingDecision:
    """Durable conclusion about ONE observed-behavior -> ATT&CK technique mapping.

    The subject is a (local product observation, feed CVE association) in the
    declared feed document; the conclusion is the set of MITRE ATT&CK technique
    ids the declared catalog deterministically maps onto it. Contextual only —
    never proof of exploitation, never a path, never a finding.
    """

    subject_product_ref: str
    cve_id: str
    product: str
    product_version: Optional[str]
    techniques: tuple[str, ...]          # sorted MITRE ATT&CK technique ids
    basis_rule: str
    tier: str
    namespace: str                       # always "ATTACK"
    auto_promoted: bool                  # always False
    never_a_finding: bool                # always True
    possible_attack_path: bool           # always False
    execution_selection: bool            # always False
    would_execute_here: bool             # always False
    input_refs: tuple[str, ...]
    note: str


@dataclass(frozen=True)
class AttackMappingOutcome:
    """App-path outcome for OP-EXV-ATTACKMAP (conduit convention)."""

    terminal_state: str
    completion_extent: str
    provider_started: bool
    provider_interacted_with_target: bool
    record_count: int
    record_refs: tuple[str, ...]
    product_count: int
    mapping_candidates: int              # observed-behavior candidates before the cap
    mapping_count: int                   # durable EXV-ATTACK-MAPPING-1.0 hypotheses
    reconcile_count: int
    max_mappings: int
    truncated: bool
    would_execute_here: int              # always 0
    execution_selections_made: int       # always 0
    clean: bool
    status_message: Optional[str] = None


def _product_ref(index: int, product: Mapping[str, Any]) -> str:
    return f"product:{index}:{str(product.get('product') or '')}"


def _catalog_techniques(
    cve_id: str,
    catalog: Mapping[str, tuple[str, ...]],
) -> tuple[str, ...]:
    ids = tuple(sorted(set(catalog.get(cve_id, ()))))
    return ids


def _content_digest(decision: Mapping[str, Any]) -> str:
    """Deterministic digest of a mapping's DECLARED carriers (identity basis)."""
    basis = json.dumps(
        {
            "cve_id": decision.cve_id,
            "product": decision.product,
            "product_version": decision.product_version,
            "techniques": sorted(decision.techniques),
        },
        sort_keys=True,
    )
    return hashlib.sha256(basis.encode("utf-8")).hexdigest()[:16]


def attack_mappings(
    products: list[Mapping[str, Any]],
    feed_document: Mapping[str, Any],
    *,
    catalog: Optional[Mapping[str, tuple[str, ...]]] = None,
) -> tuple[tuple[AttackMappingDecision, ...], int]:
    """Deterministically map observed behaviors (local products + DECLARED feed CVE
    associations) to MITRE ATT&CK techniques from the declared catalog.

    Returns ``(decisions, product_count)``. For each fingerprinted local product with a
    DECLARED feed CVE association (NVD bundle + direct KEV matches), the technique ids
    from ``catalog`` (default ``DEFAULT_ATTACK_MAPPING_CATALOG``) are mapped; a CVE with
    NO catalog entry maps to nothing (no fabricated techniques). Order: session product
    order, then cve id ascending, technique ids sorted. Zero egress — reads only the
    injected document.
    """
    catalog = catalog if catalog is not None else DEFAULT_ATTACK_MAPPING_CATALOG
    kev_ids = set(feed_document.get("kev_set") or [])
    nvd = dict(feed_document.get("nvd") or {})

    raw: list[tuple[str, str, AttackMappingDecision]] = []
    seen: set[tuple[str, str]] = set()
    nvd_products = 0
    for index, product in enumerate(products):
        name = str(product.get("product") or "")
        if not name:
            continue
        version = product.get("version")
        product_ref = _product_ref(index, product)
        bundle = nvd.get(f"nvd_{name}_{version or 'any'}") or {}
        items = list(bundle.get("items") or [])
        if items:
            nvd_products += 1
        for item in items:
            cve_id = str(item.get("id") or "")
            if not cve_id:
                continue
            key = (product_ref, cve_id)
            if key in seen:
                continue
            seen.add(key)
            techniques = _catalog_techniques(cve_id, catalog)
            if not techniques:
                continue
            raw.append((product_ref, cve_id, AttackMappingDecision(
                subject_product_ref=product_ref,
                cve_id=cve_id,
                product=name,
                product_version=version,
                techniques=techniques,
                basis_rule=(
                    "deterministic declared ATT&CK catalog: observed product "
                    f"{name!r} associates {cve_id} -> "
                    f"{', '.join(techniques)}"
                ),
                tier=HYPOTHESIS_TIER,
                namespace=HYPOTHESIS_NAMESPACE,
                auto_promoted=False,
                never_a_finding=True,
                possible_attack_path=False,
                execution_selection=False,
                would_execute_here=False,
                input_refs=(product_ref,),
                note=(
                    f"{name!r} + {cve_id} deterministically maps to ATT&CK "
                    f"({', '.join(techniques)}) in the ATTACK namespace: contextual "
                    f"association only, never proof of exploitation or a real attack "
                    f"path (TRUTH-3, XDOM-011, SQ-CTI-005/006)"
                ),
            )))
    raw.sort(key=lambda triple: (triple[0], triple[1]))
    return (
        tuple(d for _, _, d in raw),
        nvd_products,
    )


def build_attack_mapping_record(
    *,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    provider_id: str,
    adapter_id: str,
    provider_version: str,
    adapter_version: str,
    normalizer_schema_version: str,
    decision: AttackMappingDecision,
) -> ObservationRecord:
    """Build a durable EXV-ATTACK-MAPPING-1.0 contextual hypothesis record.

    Derivation-rule-id distinguished; ``hypothesis_namespace=ATTACK`` so the generic
    relevance-hypothesis readers also recognize it at read time. Identity is
    content-qualified (product + cve + techniques), so replay of identical declared
    content reconciles under one id; there is no freshness verdict to qualify here.
    """
    observation_id = derive_observation_id(
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_class="TARGET_OBSERVATION",
        record_kind=KIND_POSITIVE,
        producer_id=provider_id,
        producer_version=provider_version,
        local_record_key=(
            f"attack-mapping:{decision.cve_id}:"
            f"{decision.product}:{decision.product_version or 'any'}:"
            f"{_content_digest(decision)}"
        ),
    )
    payload: dict[str, Any] = {
        "record_type": "ATTACK_MAPPING_ADJUDICATION",
        "hypothesis_namespace": decision.namespace,
        "subject_product_ref": decision.subject_product_ref,
        "cve_id": decision.cve_id,
        "product": decision.product,
        "product_version": decision.product_version,
        "attack_techniques": list(decision.techniques),
        "mapping_basis": decision.basis_rule,
        "tier": decision.tier,
        "auto_promoted": decision.auto_promoted,
        "never_a_finding": decision.never_a_finding,
        "possible_attack_path": decision.possible_attack_path,
        "execution_selection": decision.execution_selection,
        "would_execute_here": decision.would_execute_here,
        "note": decision.note,
    }
    return ObservationRecord(
        observation_id=observation_id,
        record_class="TARGET_OBSERVATION",
        record_kind=KIND_POSITIVE,
        observed_at_utc=datetime.now(timezone.utc),
        execution_mode=MODE_AUTHORITATIVE_FABRIC,
        capability_id=CAPABILITY_ID,
        operation_id=OPERATION_ID,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        session_ref=session_ref,
        commitment=RECORD_COMMITMENT_DURABLE,
        provider_id=provider_id,
        adapter_id=adapter_id,
        provider_version=provider_version,
        adapter_version=adapter_version,
        normalizer_schema_version=normalizer_schema_version,
        target_refs=(),
        evidence_refs=decision.input_refs or (decision.subject_product_ref,),
        truth_authority_ceiling=HYPOTHESIS_TIER,
        derivation_rule_id=ATTACK_MAPPING_DERIVATION_RULE_ID,
        input_refs=decision.input_refs,
        semantic_payload=payload,
    )


def run_attack_mapping_engine(
    session,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    record_store,
    *,
    feed_document: Optional[Mapping[str, Any]] = None,
    catalog: Optional[Mapping[str, tuple[str, ...]]] = None,
    entry: Optional[str] = None,
    max_mappings: int = DEFAULT_MAX_MAPPINGS,
    provider_id: str = PROVIDER_ID,
    adapter_id: str = ADAPTER_ID,
    provider_version: str = PROVIDER_VERSION,
    adapter_version: str = ADAPTER_VERSION,
    normalizer_schema_version: str = "1.0.0",
) -> AttackMappingOutcome:
    """Render the session's observed behaviors + DECLARED feed associations as ATT&CK
    contextual hypotheses: one EXV-ATTACK-MAPPING-1.0 record per (local product, feed
    CVE) with at least one mapped technique in the declared catalog, capped at
    ``max_mappings``; ONLY new records persist (idempotent replay). Zero egress — reads
    ONLY the injected declared feed document, never fetches ATT&CK data, never launches
    a provider, never probes/executes, and no hypothesis ever renders as a security
    finding or feeds rank/correlation (TRUTH-3, XDOM-011).

    A ``None`` session, absent feed document, or absent local products fails closed with
    an empty projection and no fabricated hypothesis.
    """
    if session is None or feed_document is None or not hasattr(session, "data"):
        return AttackMappingOutcome(
            terminal_state="COMPLETED",
            completion_extent=EXTENT_NONE,
            provider_started=False,
            provider_interacted_with_target=False,
            record_count=0,
            record_refs=(),
            product_count=0,
            mapping_candidates=0,
            mapping_count=0,
            reconcile_count=0,
            max_mappings=max_mappings,
            truncated=False,
            would_execute_here=0,
            execution_selections_made=0,
            clean=True,
            status_message=(
                "0 ATT&CK contextual hypotheses (no session context or no declared "
                "feed document; fails closed)"
            ),
        )

    products = [p for p in (session.data.get("products") or []) if p]
    if not products:
        return AttackMappingOutcome(
            terminal_state="COMPLETED",
            completion_extent=EXTENT_NONE,
            provider_started=False,
            provider_interacted_with_target=False,
            record_count=0,
            record_refs=(),
            product_count=0,
            mapping_candidates=0,
            mapping_count=0,
            reconcile_count=0,
            max_mappings=max_mappings,
            truncated=False,
            would_execute_here=0,
            execution_selections_made=0,
            clean=True,
            status_message=(
                "0 ATT&CK contextual hypotheses (no fingerprinted local products; "
                "fails closed)"
            ),
        )

    all_mappings, nvd_products = attack_mappings(
        products, feed_document, catalog=catalog,
    )
    capped = all_mappings[: max(max_mappings, 0)]
    truncated = len(all_mappings) > len(capped)

    record_refs: list[str] = []
    written = 0
    reconciled = 0
    for d in capped:
        built = build_attack_mapping_record(
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            provider_id=provider_id,
            adapter_id=adapter_id,
            provider_version=provider_version,
            adapter_version=adapter_version,
            normalizer_schema_version=normalizer_schema_version,
            decision=d,
        )
        existing = record_store.get(built.observation_id)
        if existing is not None:
            reconciled += 1
            continue
        status = record_store.put(built)
        if status == "WRITTEN":
            written += 1
            record_refs.append(built.observation_id)
        else:
            reconciled += 1

    status_parts = [
        f"{len(products)} local product(s), {nvd_products} NVD-labeled bundle(s) "
        f"mapped through the declared ATT&CK catalog",
        f"{len(all_mappings)} contextual mapping candidate(s), {written} written, "
        f"{reconciled} reconciled (product order, cve ascending, cap {max_mappings})",
        "ATT&CK mappings stay ATTACK-namespace hypothesis-tier, possible_attack_path "
        "False, never a confirmed finding and never a rank/correlation input "
        "(TRUTH-3, XDOM-011, SQ-CTI-005/006)",
    ]
    if truncated:
        status_parts.append("mappings truncated by deterministic cap")

    return AttackMappingOutcome(
        terminal_state="COMPLETED",
        completion_extent=EXTENT_FULL if capped else EXTENT_NONE,
        provider_started=bool(capped),
        provider_interacted_with_target=False,
        record_count=written,
        record_refs=tuple(record_refs),
        product_count=len(products),
        mapping_candidates=len(all_mappings),
        mapping_count=written,
        reconcile_count=reconciled,
        max_mappings=max_mappings,
        truncated=truncated,
        would_execute_here=0,
        execution_selections_made=0,
        clean=True,
        status_message=", ".join(status_parts),
    )


def attack_mapping_certification_subject() -> dict[str, Any]:
    """Certification subject for OP-EXV-ATTACKMAP (doc 07 §5)."""
    return {
        "capability_id": CAPABILITY_ID,
        "provider_id": PROVIDER_ID,
        "adapter_id": ADAPTER_ID,
        "provider_version": PROVIDER_VERSION,
        "adapter_version": ADAPTER_VERSION,
        "normalizer_schema_version": "1.0.0",
        "operations": [OPERATION_ID],
        "authority_envelope": "deterministic-attack-mapping-hypothesis",
        "conditions": [
            "Observed behaviors (local products + DECLARED feed CVE associations) are mapped deterministically through a DECLARED, in-house ATT&CK catalog (CAP-CTI-MAPPING/PROV-CTI-ATTACKMAP, SQ-CTI-005/006)",
            "Every mapping is an ATTACK-namespace relevance HYPOTHESIS (TRUTH-3/XDOM-011): tier hypothesis, hypothesis_namespace ATTACK, auto_promoted False, never_a_finding True, possible_attack_path False — contextual association only, never proof of exploitation or a real attack path",
            "Authority ceiling is hypothesis (Atlas §5): a technique mapping can never prove a target is compromised, attribute local artifacts, or confirm a local finding",
            "Durable derived EXV-ATTACK-MAPPING-1.0 records with deterministic content-qualified ids, replay-idempotent, distinguishable at read time by derivation_rule_id, excluded from correlation (correlation._correlation_eligible) and ranking (source_finding)",
            "Zero egress: reads ONLY the injected declared feed document + local products; never fetches ATT&CK data, never syncs a mirror, never launches a provider, never probes, never executes (would_execute_here always False)",
            "No operation/action-profile is ever selected and no ExecutionRequest is ever produced (execution_selection always False)",
        ],
        "exclusions": [
            "Never renders as a security finding; never feeds rank or correlation as source input",
            "Never proves exploitation, target compromise, or a real attack path; a catalog mapping is a declared contextual association, not evidence",
            "Never certifies individual findings — only capability/operation + envelope",
        ],
    }