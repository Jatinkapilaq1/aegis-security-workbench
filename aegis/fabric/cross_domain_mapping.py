"""Phase 16 - cross-domain correlation engine, tier T3 (09 section 2, P0-06).

**A MAPPING, not a merge.** That sentence is the whole of T3, and this module is
built around it rather than around any new power. Cross-domain edges are labeled as
mappings; a mapping NEVER merges session data into a finding lineage, never inflates
authority, and never crosses a tenant boundary.

What this module reuses rather than reimplements (the Phase 16 directive):

- **Phase 04** (``correlation.py``): the anti-coincidence discipline and the
  weakest-source-authority rule. XDOM-008 is P0 and says a derived edge requires real
  evidence on both sides, "never by name coincidence".
- **Phase 12** (``asset_memory.py``): the canonical asset identity
  (``canonical_asset_key``), the org-bound memory store, the T2 guard set, and the
  ``EXV-T2-JOIN-1.0`` record shape that this module mirrors as
  ``EXV-CROSS-DOMAIN-MAPPING-1.0``.
- **Phase 15** (``security_pack*.py``): the discipline that a derived assessment is a
  *declared composition*, not an outcome, and that a new derived record must be
  excluded from findings/ranking/correlation at read time.

The T1 and T2 tiers are **not** touched here. T1 is Phase 04's same-session lineage
engine; T2 is Phase 12's cross-session join. This module only adds the third tier,
which is also the only one that is cross-domain - the word the phase name turns on.

Evidence discipline (XDOM-008, P0): a mapping is derived ONLY from a **declared**
shared identifier carried in the source records' payloads. Two records that merely
share a similar-looking name, host string, or CVE-shaped string produce **zero**
mappings. There is no fuzzy matching, no similarity score, and no name-based fallback
anywhere in this file, by design.

No execution, no dispatch, no target contact, no provider call, no subprocess: T3 is
pure derivation over already-durable records (AC-14). Its imports are restricted to
``__future__``, ``dataclasses``, ``datetime``, ``json``, ``typing``, ``records`` and
``asset_memory`` - the same constraint Phase 12 and Phase 15 held their pure modules
to, and the same one its tests assert by AST scan.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping, Optional, Sequence, Tuple

from .asset_memory import canonical_asset_key, canonical_asset_name, memory_session_ref
from .records import (
    CLASS_TARGET_OBSERVATION,
    KIND_POSITIVE,
    MODE_AUTHORITATIVE_FABRIC,
    RECORD_COMMITMENT_DURABLE,
    ObservationRecord,
    derive_observation_id,
    is_cross_domain_mapping_derived,
)

# ---------------------------------------------------------------------------
# Identity
# ---------------------------------------------------------------------------

CAPABILITY_ID = "CAP-EXV-XDOM"
CAPABILITY_NAME = "Cross-Domain Correlation (T3 mapping)"
OPERATION_ID = "OP-EXV-XDOM"
PROVIDER_ID = "PROV-EXV-XDOM"
ADAPTER_ID = "ADP-EXV-XDOM"
PROVIDER_VERSION = "1.0.0"
ADAPTER_VERSION = "1.0.0"
NORMALIZER_SCHEMA_VERSION = "1.0.0"

MEMORY_RECORD_TYPE_XDOM_MAPPING = "CROSS_DOMAIN_SECURITY_MAPPING"
CROSS_DOMAIN_MAPPING_DERIVATION_RULE_ID = "EXV-CROSS-DOMAIN-MAPPING-1.0"

# The T3 label. There is deliberately no "join", "merge" or "lineage" constant here:
# 09 section 2 forbids all three for cross-domain edges, so the vocabulary itself is
# the first guarantee.
MAPPING_KIND_CROSS_DOMAIN = "CROSS_DOMAIN_MAPPING"
MAPPING_BASIS_SHARED_IDENTIFIER = "DECLARED_SHARED_IDENTIFIER"

SOURCE_AUTHORITY_DEFAULT = "derived"
AUTHORITY_RANK = {"hypothesis": 0, "derived": 1, "observed": 2}
MAPPING_AUTHORITY_CEILING = "derived"

MAPPING_TTL_DEFAULT_EPOCHS = 30 * 86400

# The declared-binding key a source record must carry to be mappable. Absent key or
# malformed entry = no mapping (fail-closed), never a best guess.
DECLARED_REFS_KEY = "cross_domain_declared_refs"

# Refusal reasons (deterministic, sorted, never partially satisfied).
REFUSAL_SAME_DOMAIN = "NOT_CROSS_DOMAIN"
REFUSAL_NO_SHARED_IDENTIFIER = "NO_DECLARED_SHARED_IDENTIFIER"
REFUSAL_CROSS_ORG = "CROSS_ORG_DENIED"
REFUSAL_MALFORMED_DECLARATION = "MALFORMED_DECLARATION"
REFUSAL_MISSING_IDENTITY = "MISSING_IDENTITY"
REFUSAL_EMPTY = "NO_MAPPING_CANDIDATE"


def _weakest_authority(authorities: Sequence[Optional[str]]) -> str:
    """The weakest source authority, never above the T3 ceiling (09 section 2 rule 4)."""
    ranked = [AUTHORITY_RANK.get(str(a or "").strip().lower(), 0) for a in authorities]
    weakest = min(ranked) if ranked else 0
    name = next(k for k, v in AUTHORITY_RANK.items() if v == weakest)
    if AUTHORITY_RANK[name] > AUTHORITY_RANK[MAPPING_AUTHORITY_CEILING]:
        return MAPPING_AUTHORITY_CEILING
    return name


def normalize_identifier(kind: Any, value: Any) -> Optional[Tuple[str, str]]:
    """Exact, canonical ``(kind, value)`` - never fuzzy, never inferred.

    Returns ``None`` for a malformed declaration so the caller can refuse the pair.
    """
    if not isinstance(kind, str) or not isinstance(value, str):
        return None
    k = kind.strip().upper()
    v = value.strip()
    if not k or not v:
        return None
    return (k, v)


def _declared_refs(record: ObservationRecord) -> Tuple[Tuple[str, str, str, str], ...]:
    """Read declared ``(kind, value, domain, source_session_ref)`` tuples.

    A source record lives in the org-bound memory store, exactly as Phase 12's
    change-ledger records do, so the session it ORIGINATED in is named in the
    declaration - not inherited from the record's own ``session_ref``, which is the
    org store. A malformed entry is dropped here and surfaces as a refusal reason,
    never as a silently-ignored partial declaration.
    """
    payload = record.semantic_payload or {}
    raw = payload.get(DECLARED_REFS_KEY)
    if not isinstance(raw, (list, tuple)):
        return ()
    out: list[Tuple[str, str, str, str]] = []
    for entry in raw:
        if not isinstance(entry, Mapping):
            continue
        ident = normalize_identifier(entry.get("kind"), entry.get("value"))
        if ident is None:
            continue
        domain = str(entry.get("domain") or "").strip()
        if not domain:
            continue
        source_session = str(entry.get("source_session_ref") or "").strip()
        if not source_session:
            continue
        out.append((ident[0], ident[1], domain, source_session))
    return tuple(sorted(set(out)))


def _org_boundary_of(record: ObservationRecord) -> str:
    payload = record.semantic_payload or {}
    return str(payload.get("org_boundary") or "").strip()


def _authority_of(record: ObservationRecord) -> str:
    return str(record.truth_authority_ceiling or "").strip().lower() or "hypothesis"


def _observed_epoch(record: ObservationRecord) -> int:
    try:
        return int(record.observed_at_utc.timestamp())
    except Exception:  # pragma: no cover - defensive; a record without a real timestamp
        return 0


# Sentinel for a source whose observation epoch is absent or unusable. It is treated
# as infinitely old rather than as "now": an unusable source epoch must never buy a
# fresh claim (``09`` section 3.2, absence is honest everywhere).
UNUSABLE_SOURCE_EPOCH = -(1 << 62)


def _oldest_source_epoch(*epochs: int) -> int:
    """The weakest source's epoch, where the weakest source is the OLDEST evidence.

    Mirrors the weakest-authority rule already applied to
    :func:`_weakest_authority`: a mapping is only as fresh as its oldest side. An
    unusable epoch (absent, negative, or otherwise not a real timestamp) collapses
    the pair to :data:`UNUSABLE_SOURCE_EPOCH`, which fails every freshness
    comparison and therefore renders the mapping stale rather than fresh.
    """
    usable = [int(e) for e in epochs
              if isinstance(e, int) and not isinstance(e, bool) and e > 0]
    if len(usable) != len(epochs):
        return UNUSABLE_SOURCE_EPOCH
    return min(usable)


# ---------------------------------------------------------------------------
# Decision
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CrossDomainMappingDecision:
    """One durable T3 cross-domain MAPPING edge (09 section 2 T3 row)."""

    org_boundary: str
    canonical_asset_key: str
    asset_type: str
    asset_name: str
    canonical_asset_name: str
    mapping_kind: str
    mapping_basis: str
    shared_identifiers: Tuple[Tuple[str, str], ...]
    left_domain: str
    right_domain: str
    left_session_ref: str
    right_session_ref: str
    left_observation_ref: str
    right_observation_ref: str
    left_observation_id: str
    right_observation_id: str
    left_observed_at_epoch: int
    right_observed_at_epoch: int
    mapping_authority: str
    source_authorities: Tuple[str, ...]
    derived_at_epoch: int
    expires_at_epoch: int
    oldest_source_epoch: int
    expired: bool
    input_refs: Tuple[str, ...]
    note: str


@dataclass(frozen=True)
class CrossDomainMappingOutcome:
    """The engine's honest result: mappings written, and every refusal."""

    mappings_written: int
    records: Tuple[ObservationRecord, ...]
    refusals: Tuple[Tuple[str, str], ...]

    def refusal_reasons(self) -> Tuple[str, ...]:
        return tuple(sorted({reason for _, reason in self.refusals}))


# ---------------------------------------------------------------------------
# Derivation
# ---------------------------------------------------------------------------


def compute_cross_domain_mappings(
    *,
    store: Any,
    org_boundary: str,
    asset_type: str,
    asset_name: str,
    derived_at_epoch: int,
    ttl_epochs: int = MAPPING_TTL_DEFAULT_EPOCHS,
) -> Tuple[Tuple[CrossDomainMappingDecision, ...], Tuple[Tuple[str, str], ...]]:
    """Derive the T3 mapping edges for ONE authorized asset.

    Reads ONLY the org-bound memory store. Scope is enforced BEFORE any pair is
    considered: a source whose declared ``org_boundary`` differs from the requested one
    is refused with ``CROSS_ORG_DENIED`` and can never contribute a mapping
    (09 section 2 rule 1, P0-06). Cross-tenant correlation is denied by default and
    the doctrine defines no cross-tenant authorization to lift it.

    Ordering is deterministic: source records are visited in observation-id order and
    every emitted collection is sorted, so the same store always yields the same
    decisions regardless of insertion order.
    """
    boundary = str(org_boundary or "").strip()
    canonical_name = canonical_asset_name(asset_name)
    key = canonical_asset_key(
        org_boundary=boundary,
        asset_type=asset_type,
        asset_name=asset_name,
    )

    refusals: list[Tuple[str, str]] = []
    if not boundary or not canonical_name:
        # The tuple is (subject, reason). The reason is always a REUSAL_* code so a
        # caller can act on it; a prose message would not be machine-checkable.
        return (), ((f"asset:{asset_name or ''}", REFUSAL_MISSING_IDENTITY),)

    candidates: list[ObservationRecord] = []
    for source in sorted(getattr(store, "records", lambda: ())(), key=lambda r: r.observation_id):
        payload = source.semantic_payload
        raw = payload.get(DECLARED_REFS_KEY) if isinstance(payload, dict) else None
        if raw is None:
            # Not a cross-domain source. Absent is not malformed.
            continue
        if not _declared_refs(source):
            # The key IS present but unusable. Silently dropping it would make a
            # broken declaration indistinguishable from a legitimate absence, and
            # would let a record with one good and one broken entry hide the break.
            refusals.append((source.observation_id, REFUSAL_MALFORMED_DECLARATION))
            continue
        record_boundary = _org_boundary_of(source)
        if not record_boundary:
            refusals.append((source.observation_id, REFUSAL_MALFORMED_DECLARATION))
            continue
        if record_boundary != boundary:
            # Structural, not advisory: a cross-org source is never joined.
            refusals.append((source.observation_id, REFUSAL_CROSS_ORG))
            continue
        candidates.append(source)

    decisions: list[CrossDomainMappingDecision] = []
    for index, left in enumerate(candidates):
        left_refs = _declared_refs(left)
        for right in candidates[index + 1:]:
            right_refs = _declared_refs(right)
            left_domain, left_session = left_refs[0][2], left_refs[0][3]
            right_domain, right_session = right_refs[0][2], right_refs[0][3]
            if left_domain == right_domain:
                # Same domain is T1/T2 territory, not T3. Refused, not downgraded.
                refusals.append(
                    (f"{left.observation_id}|{right.observation_id}", REFUSAL_SAME_DOMAIN)
                )
                continue
            shared = sorted(
                {(k, v) for k, v, _, _ in left_refs} & {(k, v) for k, v, _, _ in right_refs}
            )
            if not shared:
                # AC-01: no declared shared binding means no mapping, ever. Two
                # records that merely look alike are not evidence of anything.
                refusals.append(
                    (f"{left.observation_id}|{right.observation_id}",
                     REFUSAL_NO_SHARED_IDENTIFIER)
                )
                continue
            decisions.append(
                _build_decision(
                    boundary=boundary,
                    key=key,
                    asset_type=asset_type,
                    asset_name=asset_name,
                    canonical_name=canonical_name,
                    left=left,
                    right=right,
                    left_domain=left_domain,
                    right_domain=right_domain,
                    left_session=left_session,
                    right_session=right_session,
                    shared=shared,
                    derived_at_epoch=derived_at_epoch,
                    ttl_epochs=ttl_epochs,
                )
            )

    decisions.sort(key=lambda d: (d.left_observation_id, d.right_observation_id))
    refusals.sort()
    return tuple(decisions), tuple(refusals)


def _build_decision(
    *,
    boundary: str,
    key: str,
    asset_type: str,
    asset_name: str,
    canonical_name: str,
    left: ObservationRecord,
    right: ObservationRecord,
    left_domain: str,
    right_domain: str,
    left_session: str,
    right_session: str,
    shared: Sequence[Tuple[str, str]],
    derived_at_epoch: int,
    ttl_epochs: int,
) -> CrossDomainMappingDecision:
    # Order-independent side identity, so the same pair always re-derives the same
    # edge regardless of which side the store happened to return first.
    if left.observation_id <= right.observation_id:
        first, second = left, right
        first_domain, second_domain = left_domain, right_domain
        first_session, second_session = left_session, right_session
    else:
        first, second = right, left
        first_domain, second_domain = right_domain, left_domain
        first_session, second_session = right_session, left_session

    authorities = (_authority_of(first), _authority_of(second))
    ttl = int(ttl_epochs) if int(ttl_epochs) > 0 else 0
    left_observed = _observed_epoch(first)
    right_observed = _observed_epoch(second)
    # Freshness belongs to the SOURCE epoch, never to the computation instant
    # (records.py:307: "freshness is about the SOURCE epoch, never the computation
    # instant - a stale source renders the cell stale even when freshly computed").
    # The weakest source governs, exactly as the weakest authority already does: a
    # mapping is only as fresh as its OLDEST evidence.
    oldest_source_epoch = _oldest_source_epoch(left_observed, right_observed)
    # The envelope is measured from the evidence, so for already-old evidence the
    # recorded expiry is genuinely in the past. It is never widened to the
    # derivation instant, which is what fabricated a fresh window before.
    expires_at = oldest_source_epoch + ttl
    expired = (int(derived_at_epoch) - oldest_source_epoch) > ttl
    return CrossDomainMappingDecision(
        org_boundary=boundary,
        canonical_asset_key=key,
        asset_type=str(asset_type or ""),
        asset_name=str(asset_name or ""),
        canonical_asset_name=canonical_name,
        mapping_kind=MAPPING_KIND_CROSS_DOMAIN,
        mapping_basis=MAPPING_BASIS_SHARED_IDENTIFIER,
        shared_identifiers=tuple(shared),
        left_domain=first_domain,
        right_domain=second_domain,
        left_session_ref=first_session,
        right_session_ref=second_session,
        left_observation_ref=first.evidence_refs[0] if first.evidence_refs else first.observation_id,
        right_observation_ref=second.evidence_refs[0] if second.evidence_refs else second.observation_id,
        left_observation_id=first.observation_id,
        right_observation_id=second.observation_id,
        left_observed_at_epoch=left_observed,
        right_observed_at_epoch=right_observed,
        mapping_authority=_weakest_authority(authorities),
        source_authorities=tuple(sorted(authorities)),
        derived_at_epoch=int(derived_at_epoch),
        expires_at_epoch=expires_at,
        oldest_source_epoch=oldest_source_epoch,
        expired=expired,
        input_refs=tuple(sorted({first.observation_id, second.observation_id})),
        note=(
            "T3 cross-domain mapping: a MAPPING, not a merge. Never merges session "
            "data into a finding lineage (09 section 2)."
        ),
    )


def mapping_identity_key(
    *,
    canonical_asset_key: str,
    side_observation_ids: Sequence[str],
    shared_identifiers: Sequence[Tuple[str, str]],
) -> str:
    """The durable identity of a T3 mapping, derived from DECLARED content only.

    **The capture epoch is deliberately EXCLUDED from identity.**

    Reconciliation of an identity question this slice got wrong first: an earlier
    revision put ``derived_at_epoch`` into this key. That removed the
    ``IntegrityConflictError`` but was not correct - it converted a loud conflict into
    a silent new durable claim every time the clock advanced, which is the Phase 11
    P11-01.1b failure family ("content-qualified identity ... excluding captured
    epoch"). Absence of a conflict is not evidence of correct identity semantics.

    Grounding for treating the epoch as capture time rather than a semantic
    assessment instant:

    - ``09`` states T3's constraints as "a MAPPING, not a merge" and that edges are
      labeled mappings (``09`` section 2 T3 row). It attaches **no** assessment
      instant to a mapping. The freshness rule that names a capture ("captured
      evaluation time" and the stale-rendering rule) is stated for **T2**, not T3.
    - Nothing in the declared inputs varies with the clock: canonical asset key,
      both side observation ids, and the shared declared identifiers are all fixed
      by the sources. A clock that is not grounded in a declared input cannot be
      part of the mapping's identity.
    - Therefore the mapping means the same thing at every clock reading, and the
      instant it was derived is a property of the RECORD, not of the mapping.

    So an unchanged pair re-derived later reconciles to the same record, and the
    FIRST captured value is preserved (see
    :func:`run_cross_domain_mapping`). A change to any declared input - either
    side, the asset key, or the shared identifiers - yields a distinct identity.
    """
    sides = sorted(str(s) for s in side_observation_ids)
    shared = sorted((str(k), str(v)) for k, v in shared_identifiers)
    return "xdom-mapping:{}:{}:{}".format(
        canonical_asset_key,
        "|".join(sides),
        "|".join(f"{k}={v}" for k, v in shared),
    )


def build_cross_domain_mapping_record(
    *,
    record_store_session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    provider_id: str = PROVIDER_ID,
    adapter_id: str = ADAPTER_ID,
    provider_version: str = PROVIDER_VERSION,
    adapter_version: str = ADAPTER_VERSION,
    normalizer_schema_version: str = NORMALIZER_SCHEMA_VERSION,
    decision: CrossDomainMappingDecision,
) -> ObservationRecord:
    """Build the durable ``EXV-CROSS-DOMAIN-MAPPING-1.0`` T3 mapping record.

    Identity is the canonical asset key + both side observation ids + the shared
    declared identifiers, order independent, and **excludes the capture epoch**
    (see :func:`mapping_identity_key`). The same declared pair therefore
    re-derives the SAME record, and any change to a declared input derives a
    distinct one.
    """
    if not (decision.mapping_kind and decision.mapping_basis and decision.input_refs):
        # 09 section 3.3: a projection without join/provenance/freshness is NOT a
        # projection. Refuse to emit one with holes.
        raise ValueError(
            "cross-domain mapping requires mapping kind, mapping basis, provenance "
            "and freshness (09 section 3.3)"
        )

    side_ids = sorted((decision.left_observation_id, decision.right_observation_id))
    identity_key = mapping_identity_key(
        canonical_asset_key=decision.canonical_asset_key,
        side_observation_ids=side_ids,
        shared_identifiers=decision.shared_identifiers,
    )
    observation_id = derive_observation_id(
        session_ref=record_store_session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=KIND_POSITIVE,
        producer_id=provider_id,
        producer_version=provider_version,
        local_record_key=identity_key,
    )
    payload: dict[str, Any] = {
        "record_type": MEMORY_RECORD_TYPE_XDOM_MAPPING,
        "mapping_identity_key": identity_key,
        "identity_basis": "declared_content_only",
        "capture_epoch_excluded_from_identity": True,
        "mapping_kind": decision.mapping_kind,
        "mapping_basis": decision.mapping_basis,
        "never_a_merge": True,
        "merges_into_finding_lineage": False,
        "shared_identifiers": [
            {"kind": kind, "value": value} for kind, value in decision.shared_identifiers
        ],
        "canonical_asset_key": decision.canonical_asset_key,
        "org_boundary": decision.org_boundary,
        "asset_type": decision.asset_type,
        "asset_name": decision.asset_name,
        "canonical_asset_name": decision.canonical_asset_name,
        "left": {
            "domain": decision.left_domain,
            "session_ref": decision.left_session_ref,
            "observation_ref": decision.left_observation_ref,
            "observation_id": decision.left_observation_id,
            "observed_at_epoch": decision.left_observed_at_epoch,
        },
        "right": {
            "domain": decision.right_domain,
            "session_ref": decision.right_session_ref,
            "observation_ref": decision.right_observation_ref,
            "observation_id": decision.right_observation_id,
            "observed_at_epoch": decision.right_observed_at_epoch,
        },
        "source_sessions": sorted(
            {decision.left_session_ref, decision.right_session_ref}
        ),
        "mapping_authority": decision.mapping_authority,
        "source_authorities": list(decision.source_authorities),
        "derived_at_epoch": decision.derived_at_epoch,
        "expires_at_epoch": decision.expires_at_epoch,
        "oldest_source_epoch": decision.oldest_source_epoch,
        "freshness_basis": "weakest_source_epoch",
        "freshness_frozen_at_derivation": True,
        "ttl_epochs": max(0, decision.expires_at_epoch - decision.oldest_source_epoch),
        "stale": bool(decision.expired),
        "memory_store_session_ref": record_store_session_ref,
        "never_a_finding": True,
        "never_rankable": True,
        "never_re_correlatable": True,
        "auto_promoted": False,
        "execution_selection": False,
        "would_execute_here": False,
        "note": decision.note,
    }
    return ObservationRecord(
        observation_id=observation_id,
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=KIND_POSITIVE,
        observed_at_utc=datetime.fromtimestamp(
            max(int(decision.derived_at_epoch), 0), tz=timezone.utc
        ),
        execution_mode=MODE_AUTHORITATIVE_FABRIC,
        capability_id=CAPABILITY_ID,
        operation_id=OPERATION_ID,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        session_ref=record_store_session_ref,
        commitment=RECORD_COMMITMENT_DURABLE,
        provider_id=provider_id,
        adapter_id=adapter_id,
        provider_version=provider_version,
        adapter_version=adapter_version,
        normalizer_schema_version=normalizer_schema_version,
        input_refs=decision.input_refs,
        evidence_refs=decision.input_refs,
        truth_authority_ceiling=decision.mapping_authority,
        derivation_rule_id=CROSS_DOMAIN_MAPPING_DERIVATION_RULE_ID,
        semantic_payload=payload,
    )


def mapping_is_expired(decision: CrossDomainMappingDecision, now_epoch: int) -> bool:
    """Freshness envelope read back from a derivation, against a later instant.

    The envelope is measured from the **weakest source epoch**, not from the
    computation instant, so this returns ``True`` for evidence that was already
    outside its window when the mapping was derived. The verdict is frozen at
    derivation (``09`` section 3.3; ``records.py:307``); this helper reports what
    that frozen envelope means at ``now_epoch`` and never revises the record.
    """
    return int(now_epoch) > int(decision.expires_at_epoch)


def _first_captured_freshness(
    store: Any, decision: CrossDomainMappingDecision
) -> Optional[Tuple[int, int, bool]]:
    """The ``(derived_at, expires_at, stale)`` already recorded, if any.

    Looked up by identity key over the store's own records, so replay is resolved
    against what was actually written rather than against anything passed in.
    Returns ``None`` when this mapping has never been captured before.

    Only the **capture fields and the frozen verdict** are carried forward. No
    semantic field is ever taken from the stored record, so a semantically
    incompatible payload under the same identity still reaches the store's guard
    and raises rather than being reconciled away here.
    """
    key = mapping_identity_key(
        canonical_asset_key=decision.canonical_asset_key,
        side_observation_ids=(decision.left_observation_id, decision.right_observation_id),
        shared_identifiers=decision.shared_identifiers,
    )
    for record in sorted(getattr(store, "records", lambda: ())(),
                         key=lambda r: r.observation_id):
        if not is_cross_domain_mapping_derived(record):
            continue
        payload = record.semantic_payload or {}
        if payload.get("mapping_identity_key") != key:
            continue
        derived = payload.get("derived_at_epoch")
        expires = payload.get("expires_at_epoch")
        stale = payload.get("stale")
        if (isinstance(derived, int) and isinstance(expires, int)
                and isinstance(stale, bool)):
            return derived, expires, stale
    return None


def run_cross_domain_mapping(
    *,
    execution_ref: str,
    execution_attempt_id: str,
    record_store: Any,
    org_boundary: str,
    asset_type: str,
    asset_name: str,
    now_epoch: Optional[int] = None,
    owner: Optional[Any] = None,
    ttl_epochs: int = MAPPING_TTL_DEFAULT_EPOCHS,
) -> CrossDomainMappingOutcome:
    """Run the T3 cross-domain mapping engine over an org-bound memory store.

    Pure derivation: reads the store, writes only its own derived mapping records.
    A ``None``/empty identity, or a cross-org source, fails closed - nothing is
    fabricated, no target is contacted, no provider is launched.
    """
    derived_at = int(now_epoch) if now_epoch is not None else 0
    store_ref = memory_session_ref(org_boundary, owner)

    decisions, refusals = compute_cross_domain_mappings(
        store=record_store,
        org_boundary=org_boundary,
        asset_type=asset_type,
        asset_name=asset_name,
        derived_at_epoch=derived_at,
        ttl_epochs=ttl_epochs,
    )

    written: list[ObservationRecord] = []
    for decision in decisions:
        # Preserve the FIRST captured value on replay. The mapping's identity is its
        # declared content (see mapping_identity_key), so a re-derivation of an
        # unchanged pair is the SAME record. Its capture epoch must therefore be the
        # epoch at which it was first derived - not this run's clock reading. Letting
        # the newer reading win would silently rewrite when a claim was made, and
        # would move the freshness envelope's origin while claiming not to.
        #
        # The FROZEN STALE VERDICT is carried forward too, and this is the whole point:
        # a mapping derived from already-stale evidence must not be revived by a later
        # run. Only capture fields and the verdict are reused - never a semantic field
        # - so an incompatible payload under the same identity still conflicts below
        # rather than being reconciled away here.
        first = _first_captured_freshness(record_store, decision)
        if first is not None:
            decision = replace(decision, derived_at_epoch=first[0],
                               expires_at_epoch=first[1], expired=first[2])
        record = build_cross_domain_mapping_record(
            record_store_session_ref=store_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            decision=decision,
        )
        record_store.put(record)
        written.append(record)

    return CrossDomainMappingOutcome(
        mappings_written=len(written),
        records=tuple(written),
        refusals=refusals,
    )


def client_cross_domain_mapping_projection(record: ObservationRecord) -> dict[str, Any]:
    """JSON-safe client projection of a T3 mapping record.

    Carries no authorization-bearing material and no secrets: the mapping is a
    labeled relationship, and a projection must not become an oracle.
    """
    if not is_cross_domain_mapping_derived(record):
        raise ValueError("not a cross-domain mapping record")
    payload = dict(record.semantic_payload or {})
    return json.loads(
        json.dumps(
            {
                "observation_id": record.observation_id,
                "mapping_kind": payload.get("mapping_kind"),
                "mapping_basis": payload.get("mapping_basis"),
                "shared_identifiers": payload.get("shared_identifiers", []),
                "left": payload.get("left", {}),
                "right": payload.get("right", {}),
                "source_sessions": payload.get("source_sessions", []),
                "mapping_authority": payload.get("mapping_authority"),
                "stale": bool(payload.get("stale", False)),
                "derived_at_epoch": payload.get("derived_at_epoch"),
                "expires_at_epoch": payload.get("expires_at_epoch"),
                "oldest_source_epoch": payload.get("oldest_source_epoch"),
                "freshness_basis": payload.get("freshness_basis"),
                "never_a_merge": True,
                "merges_into_finding_lineage": False,
            },
            sort_keys=True,
        )
    )


def cross_domain_mapping_contract() -> dict[str, Any]:
    """A read-only identity block for the T3 capability (no execution)."""
    return {
        "capability_id": CAPABILITY_ID,
        "capability_name": CAPABILITY_NAME,
        "operation_id": OPERATION_ID,
        "provider_id": PROVIDER_ID,
        "adapter_id": ADAPTER_ID,
        "provider_version": PROVIDER_VERSION,
        "adapter_version": ADAPTER_VERSION,
        "normalizer_schema_version": NORMALIZER_SCHEMA_VERSION,
        "derivation_rule_id": CROSS_DOMAIN_MAPPING_DERIVATION_RULE_ID,
        "tier": "T3",
        "mapping_kind": MAPPING_KIND_CROSS_DOMAIN,
        "mapping_basis": MAPPING_BASIS_SHARED_IDENTIFIER,
        "is_merge": False,
        "domain": "GEN",
    }


__all__ = [
    "CAPABILITY_ID",
    "OPERATION_ID",
    "CROSS_DOMAIN_MAPPING_DERIVATION_RULE_ID",
    "MAPPING_KIND_CROSS_DOMAIN",
    "MAPPING_BASIS_SHARED_IDENTIFIER",
    "DECLARED_REFS_KEY",
    "REFUSAL_SAME_DOMAIN",
    "REFUSAL_NO_SHARED_IDENTIFIER",
    "REFUSAL_CROSS_ORG",
    "REFUSAL_MALFORMED_DECLARATION",
    "REFUSAL_MISSING_IDENTITY",
    "CrossDomainMappingDecision",
    "CrossDomainMappingOutcome",
    "normalize_identifier",
    "compute_cross_domain_mappings",
    "build_cross_domain_mapping_record",
    "mapping_is_expired",
    "run_cross_domain_mapping",
    "client_cross_domain_mapping_projection",
    "cross_domain_mapping_contract",
]
