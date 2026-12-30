"""CAP-EXV-CTI — Continuous security intelligence, fabric hypothesis plane (Phase 11).

Phase 11 (canonical roadmap ``11 — CONTINUOUS SECURITY INTELLIGENCE``, frozen name) is the
relevance-hypothesis surface for DECLARED external intelligence: it consumes a declared,
cache-backed feed document (NVD / CISA-KEV) plus the session's fingerprinted local products
and deterministically answers "what does external intelligence say about what I already
observed" — as RELEVANCE HYPOTHESES, bounded by the frozen truth doctrine:

- **TRUTH-3** (``docs/product/01_SECURITY_QUESTION_TAXONOMY.md``): "Threat intelligence
  creates a relevance HYPOTHESIS, never an automatic finding."
- **XDOM-011** (``docs/product/09_CROSS_DOMAIN_REQUIREMENTS.md``): CTI/ATT&CK and AI
  hypotheses live in a separate namespace, never auto-promoted to findings.
- **Atlas truth-authority source matrix** (``docs/product/02_SECURITY_CAPABILITY_ATLAS.md``
  §5): a threat-intelligence feed CAN prove "indicator/campaign context exists, with
  freshness/trust rating (TRUTH-3)"; it CANNOT prove "a target is compromised" or
  "attribution of local artifacts". Authority tier **H** (hypothesis).
- **WAVE-4 → Phase 11** (``docs/product/06_CAPABILITY_PRIORITY_WAVES.md``): trustworthy,
  derived-observation feeds — never raw stores.
- **Feed-trust registry (P11-03, PROV-CTI-FEEDREG)**: the engine consults the per-feed
  TRUST registry (``aegis/fabric/feed_trust_registry.py``) for admission + trust. A bundle
  whose declared ``source`` is NOT ADMITTED contributes NO hypotheses — the engine FAILS
  CLOSED for that feed instead of fabricating intelligence from an unadmitted source.
  Trust rating is read from the registry (never hardcoded, never fabricated for an unknown
  source). **Trust stays separate from truth authority**: an admitted HIGH/STANDARD feed
  still renders ONLY hypothesis-tier records (``truth_authority_ceiling="hypothesis"``,
  ``auto_promoted=False``, ``never_a_finding=True``) — an admitted feed NEVER automatically
  confirms a local finding (TRUTH-3).

so every hypothesis NEVER renders as a security finding, NEVER feeds rank/correlation
input, and the legacy feed enrichment's KEV-CVE auto-promotion (the inverse of TRUTH-3) is
removed — external intelligence never automatically becomes a locally confirmed finding.

Rules carried:
- Candidates = one relevance hypothesis per (local product, feed CVE) association in the
  declared feed document (NVD bundle + direct KEV product matches), carrying provenance
  (feed source, cve id, matched local product ref), freshness (feed fetch time, fresh/stale
  vs TTL), and trust rating via the feed-trust registry (NVD standard / CISA-KEV high by
  default) — authority stays ``hypothesis``, ``auto_promoted`` stays ``False``.
- Deterministic order: session product order, then cve id ascending; capped at
  ``max_hypotheses``. Honest label; never a severity or exploitation score.
- Every hypothesis is ``tier="hypothesis"``, ``never_a_finding=True``,
  ``execution_selection=False``, ``would_execute_here=False``.
- Durable, deterministic, replay-idempotent EXV-CONTINUOUS-INTELLIGENCE-1.0 derived records;
  never security findings, distinguishable at read time by ``derivation_rule_id``, excluded
  from correlation (``continuous_intelligence``) and ranking.
- EVERY assessment is a **freshness evaluation event**: the run evaluates the declared
  feed context at a single captured evaluation instant ``feed_evaluated_at_epoch``
  (injectable, deterministic; defaults to the clock) and stores the verdict
  (``feed_verdict`` = ``"fresh"``/``"stale"``, a pure function of the feed bundle's
  ``cache_mtime_epoch`` + ``ttl_seconds`` vs the evaluation instant) in the payload.
- Time/identity semantics (established P11-01.1): the durable identity is
  **verdict-qualified** — ``observation_id`` is derived over ``(cve, product, version,
  feed_verdict)``. Replaying the SAME evaluation (same evaluation instant → same verdict)
  reconstitutes the same identity and RECONCILES against the durable record: nothing new
  is written and the record's captured evaluation time + byte-identical payload are
  preserved (never clobbered). A LATER freshness evaluation whose verdict CHANGED
  (fresh→stale) gets a DISTINCT observation id and is durably persisted as the transition —
  so changed freshness is always observable, while unchanged verdicts never fabricate
  duplicate re-confirmation records. Same verdict at a later instant is a re-confirmation
  (reconcile no-op), because the assessment content (association + verdict) unchanged that
  was already durable. The ``RecordStore`` IntegrityConflictError guard stays intact: the
  engine never re-puts under an existing id, so identical id always implies identical
  canonical payload by construction.
- Zero egress: the engine reads ONLY the injected feed document (never fetches); no
  provider launch, no probe, no scan, no target request, no execution. A ``None`` session
  or absent feed document fails closed (``EXTENT_NONE``, zero hypotheses).
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping, Optional

from aegis.fabric import feed_trust_registry as _feed_trust_registry
from aegis.fabric.feed_cadence import decide_feed_refresh as _decide_feed_refresh
from aegis.fabric.records import (
    CONTINUOUS_INTELLIGENCE_DERIVATION_RULE_ID,
    KIND_POSITIVE,
    MODE_AUTHORITATIVE_FABRIC,
    RECORD_COMMITMENT_DURABLE,
    ObservationRecord,
    derive_observation_id,
)
from aegis.fabric.types import EXTENT_FULL, EXTENT_NONE

# Capability/operation identity (conduit registration convention).
OPERATION_ID = "OP-EXV-CTI"
CAPABILITY_ID = "CAP-EXV-CTI"
PROVIDER_ID = "PROV-EXV-CTI"
ADAPTER_ID = "ADP-EXV-CTI"
PROVIDER_VERSION = "1.0.0"
ADAPTER_VERSION = "1.0.0"

# Adjudication payload marker.
ADJUDICATION_RECORD_TYPE = "CONTINUOUS_INTELLIGENCE_ADJUDICATION"

# ---------------------------------------------------------------------------
# Relevance-hypothesis vocabulary (TRUTH-3, XDOM-011, Atlas §5).
# ---------------------------------------------------------------------------
HYPOTHESIS_TIER = "hypothesis"      # intelligence never upgrades evidence (TRUTH-3)
HYPOTHESIS_NAMESPACE = "CTI"        # separate namespace, never auto-promoted (XDOM-011)
DEFAULT_MAX_HYPOTHESES = 25

# Trust rating source of truth: the feed-trust REGISTRY (P11-03, PROV-CTI-FEEDREG).
# Kept as a compatibility alias for readers that referenced the old hardcoded map;
# the engine now reads trust from ``feed_trust_registry.rate_feed_trust`` and fails
# closed for any source not ADMITTED there.
TRUST_RATINGS: dict[str, str] = {
    src: entry.trust_rating
    for src, entry in _feed_trust_registry.DEFAULT_FEED_TRUST_REGISTRY.items()
}

MATCH_ORDER_RULE = (
    "deterministic: session product order, then feed cve id ascending; "
    "not a severity or exploitation score"
)


@dataclass(frozen=True)
class ContinuousIntelligenceDecision:
    """Durable conclusion about ONE feed-context relevance hypothesis.

    The subject is a (local product observation, feed CVE) association in a
    declared feed document. The decision preserves provenance, freshness, and
    trust as HYPOTHESIS-tier context — it never upgrades evidence, never
    becomes a security finding, and never selects an operation.
    """

    subject_product_ref: str           # local fingerprinted-product provenance anchor
    cve_id: str
    feed_source: str                   # "NVD" or "CISA-KEV"
    in_kev: bool
    product: str
    product_version: Optional[str]
    published: Optional[str]           # NVD published / KEV dateAdded (feed freshness ref)
    cvss_score: Optional[float]
    trust_rating: str                  # TRUST_RATINGS by feed source (Atlas §5)
    feed_fetched_at_utc: Optional[str]
    feed_fresh: bool
    feed_stale: bool
    feed_verdict: str                     # "fresh" / "stale": identity-bearing freshness verdict
    feed_ttl_seconds: int
    feed_refresh_state: str              # feed_cadence state (FRESH/DUE/DEFERRED/ABANDONED)
    tier: str                          # always HYPOTHESIS_TIER
    namespace: str                     # always HYPOTHESIS_NAMESPACE
    auto_promoted: bool                # always False (XDOM-011)
    never_a_finding: bool              # always True (TRUTH-3)
    possible_attack_path: bool         # always False: feed context proves no path
    execution_selection: bool          # always False: never selects an operation
    would_execute_here: bool           # always False
    input_refs: tuple[str, ...]
    note: str


@dataclass(frozen=True)
class ContinuousIntelligenceOutcome:
    """App-path outcome for OP-EXV-CTI (conduit convention)."""

    terminal_state: str
    completion_extent: str
    provider_started: bool
    provider_interacted_with_target: bool
    record_count: int
    record_refs: tuple[str, ...]
    product_count: int
    kev_items: int
    nvd_products: int
    hypothesis_matches: int            # candidates before the cap
    hypothesis_count: int              # written (durable, idempotent)
    reconcile_count: int               # verdict-qualified identities already durable (reconciled)
    feed_evaluated_at_epoch: int       # captured evaluation instant for this run
    max_hypotheses: int
    truncated: bool
    feed_fresh_count: int
    feed_stale_count: int
    would_execute_here: int            # always 0
    execution_selections_made: int     # always 0: intelligence never picks an operation
    clean: bool
    feed_refresh_states: Mapping[str, str] = field(default_factory=dict)
    feed_abandoned_count: int = 0
    feed_due_count: int = 0
    admitted_feed_sources: tuple[str, ...] = ()
    non_admitted_feed_sources: tuple[str, ...] = ()
    feed_trust_report: Mapping[str, str] = field(default_factory=dict)
    status_message: Optional[str] = None


def _product_ref(index: int, product: Mapping[str, Any]) -> str:
    return f"product:{index}:{str(product.get('product') or '')}"


def _bundle_freshness(bundle: Mapping[str, Any], now_epoch: int) -> tuple[bool, bool]:
    """Fresh/stale for one feed bundle against the evaluation instant (deterministic)."""
    mtime = bundle.get("cache_mtime_epoch")
    ttl = int(bundle.get("ttl_seconds") or 0)
    if mtime is None:
        return bool(bundle.get("fresh")), bool(bundle.get("stale"))
    fresh = (now_epoch - int(mtime)) <= ttl
    return fresh, not fresh


def _bundle_refresh_state(
    bundle: Mapping[str, Any], now_epoch: int, fallback_source: str,
) -> str:
    """Deterministic feed-cadence refresh state for one bundle (P11-04).

    Reads the DECLARED carriers (mtime + ttl vs the captured evaluation instant)
    plus the DECLARED bounded re-fetch ledger state (``refetch_attempts_in_window`` /
    ``last_refetch_attempt_epoch`` — optional; default 0 = no attempts yet) and
    classifies FRESH / DUE / DEFERRED / ABANDONED under the deterministic cadence
    policy. Never fetches (authorization-respecting, abuse-capped — WAVE-4).
    """
    mtime = bundle.get("cache_mtime_epoch")
    if mtime is None:
        # No cache timestamp: treat as stale/evaluable (must not fabricate freshness).
        mtime = 0
    return _decide_feed_refresh(
        source=str(bundle.get("source") or fallback_source),
        mtime_epoch=int(mtime),
        ttl_seconds=int(bundle.get("ttl_seconds") or 0),
        now_epoch=now_epoch,
        attempts_in_window=int(bundle.get("refetch_attempts_in_window") or 0),
        last_refetch_attempt_epoch=int(
            bundle.get("last_refetch_attempt_epoch") or 0
        ),
    ).refresh_state


def _now_epoch(now_epoch: Optional[int]) -> int:
    """Captured evaluation instant for a run (injectable + deterministic; default clock)."""
    return int(now_epoch if now_epoch is not None else time.time())


def _feed_verdict(fresh: bool, stale: bool) -> str:
    """Identity-bearing freshness verdict; ``stale`` wins on an ambiguous bundle."""
    return "fresh" if fresh and not stale else "stale"


def _declared_content_digest(decision: Mapping[str, Any]) -> str:
    """Deterministic verdict- and epoch-neutral digest of a decision's DECLARED feed
    content carriers.

    Identity qualification (P11-01.1b): identity derives from WHAT the feed declares,
    so changed feed document content under an UNCHANGED freshness verdict yields a
    DISTINCT durable observation id, while replay of the same declared content at the
    same verdict reconstitutes the identical id (reconcile, 0 written, prior payload
    preserved byte-identical). The carriers are the decision's DECLARED carriers only
    (cve id, product/version, feed source, published, cvss, KEV flag) — deliberately
    EXCLUDING ``feed_verdict`` (verdict change stays the distinct-identity transition
    pin) and ``feed_evaluated_at_epoch`` (captured evaluation instant stays
    payload-only per P11-01.1). Canonical-json ordered; never leaks secrets.

    Deeper qualification (P11-03/04/05): the payload-bearing DECISION inputs that are
    NOT already pinned by (declared content, verdict) are folded into the identity so
    they can never be SILENTLY REUSED from an older durable record of the same
    content+verdict: the registry admission decision + trust rating (P11-03) and the
    feed-cadence refresh posture (P11-04) are included as coarse decision labels
    (``trust_rating``/``feed_source_admitted``/``feed_refresh_state`` — not raw
    epochs). A changed registry decision or a changed refresh state therefore derives
    a DISTINCT durable observation id (old record preserved as prior state, new record
    observable), never a same-id/different-payload integrity conflict, never a silent
    reuse — while replaying the SAME evaluation (same content + verdict + registry
    decision + cadence posture) still reconciles 0 byte-identical.
    """
    basis = json.dumps(
        {
            "cve_id": decision.cve_id,
            "product": decision.product,
            "product_version": decision.product_version,
            "feed_source": decision.feed_source,
            "feed_source_admitted": bool(
                _feed_trust_registry.is_feed_admitted(decision.feed_source)
            ),
            "trust_rating": decision.trust_rating,
            "in_kev": decision.in_kev,
            "published": decision.published,
            "cvss_score": decision.cvss_score,
            "feed_refresh_state": decision.feed_refresh_state,
        },
        sort_keys=True,
    )
    return hashlib.sha256(basis.encode("utf-8")).hexdigest()[:16]


def _nvd_bundle_key(product: Mapping[str, Any]) -> str:
    return f"nvd_{product.get('product')}_{product.get('version') or 'any'}"


# ---------------------------------------------------------------------------
# Event-bus streaming surface (P11-02, canonical `10` §6d-2).
# ---------------------------------------------------------------------------
# Producer kinds appended to the session event log by evaluation runs (registered in
# docs/specs/event_protocol_v1.md §3.1 + aegis/web/bus.py TYPE_BY_KIND BEFORE emission):
INTEL_FEED_OBSERVED_KIND = "intel:feed:observed"   # -> intel.feed_observed
INTEL_FEED_STALE_KIND = "intel:feed:stale"         # -> intel.feed_stale


def declared_feed_revision(feed_document: Optional[Mapping[str, Any]]) -> str:
    """Deterministic FEED-REVISION identity for a DECLARED feed document (P11-02).

    The authoritative identity basis carried in every streamed intel event: a sha256
    over the canonical JSON of the DECLARED, cacheable feed content — the kev set and,
    per bundle (kev + each nvd product bundle), the source, fetched-at instant, cache
    mtime, ttl, and the sorted declared item carriers. DELIBERATELY EXCLUDES the
    evaluation-time verdict (``fresh``/``stale``) and the captured evaluation epoch,
    so the same declared content always yields the same revision id no matter when it
    is evaluated — and a changed feed document derives a DISTINCT revision. Mirrors
    ``_declared_content_digest`` (P11-01.1b) at the whole-document level; deterministic
    across dict ordering; never leaks secrets.
    """
    if feed_document is None:
        return ""
    kev_set = [str(i) for i in (feed_document.get("kev_set") or [])]

    def _items(bundle: Mapping[str, Any]) -> list[str]:
        return sorted(
            json.dumps(item, sort_keys=True, ensure_ascii=False, default=str)
            for item in (list(bundle.get("items") or []) if isinstance(bundle, dict) else [])
        )

    def _bundle(bundle: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "source": bundle.get("source"),
            "fetched_at_utc": bundle.get("fetched_at_utc"),
            "cache_mtime_epoch": bundle.get("cache_mtime_epoch"),
            "ttl_seconds": bundle.get("ttl_seconds"),
            "items": _items(bundle),
        }

    nvd = dict(feed_document.get("nvd") or {})
    bundles = [("kev", _bundle(feed_document.get("kev") or {}))]
    bundles += [(name, _bundle(nvd[name])) for name in sorted(nvd)]
    basis = json.dumps(
        {"kev_set": sorted(kev_set), "bundles": bundles},
        sort_keys=True,
        ensure_ascii=False,
    )
    return hashlib.sha256(basis.encode("utf-8")).hexdigest()[:16]


def emit_intel_feed_events(
    session,
    outcome: ContinuousIntelligenceOutcome,
    feed_document: Optional[Mapping[str, Any]],
    *,
    session_ref: str,
    execution_ref: str,
) -> None:
    """P11-02 producer: append the intel feed kinds into the session event log.

    The REAL producer of ``intel:feed:observed`` / ``intel:feed:stale``: appends the
    events carrying the feed-REVISION identity and the hypothesis-only meaning to any
    session that exposes ``_append`` (the live web ``Session`` driving the bus +
    SSE transport->client chain). A ``SimpleNamespace`` session view or ``None`` fails
    closed — nothing streams when no UI session is attached (the same unit/web dual-
    mode contract documented for ``ui.emit_data``; never fakes).

    ``intel.feed_observed`` is emitted for every real evaluation of the declared feed
    revision against local products (including a replay/reconcile run — the revision
    was genuinely evaluated); ``intel.feed_stale`` is additionally emitted when any
    bundle is stale against its TTL. Both carry identical revision identity + counts +
    hypothesis-only markers (TRUTH-3 / XDOM-011).
    """
    if session is None or feed_document is None or not hasattr(session, "_append"):
        return
    revision = declared_feed_revision(feed_document)
    common: dict[str, Any] = {
        "feed_revision": revision,
        "feed_evaluated_at_epoch": outcome.feed_evaluated_at_epoch,
        "feed_fresh_count": outcome.feed_fresh_count,
        "feed_stale_count": outcome.feed_stale_count,
        "feed_refresh_states": dict(outcome.feed_refresh_states),
        "feed_abandoned_count": outcome.feed_abandoned_count,
        "feed_due_count": outcome.feed_due_count,
        "product_count": outcome.product_count,
        "kev_items": outcome.kev_items,
        "nvd_products": outcome.nvd_products,
        "hypothesis_matches": outcome.hypothesis_matches,
        "hypothesis_count": outcome.hypothesis_count,
        "reconcile_count": outcome.reconcile_count,
        "truncated": outcome.truncated,
        "record_count": outcome.record_count,
        "record_refs": list(outcome.record_refs),
        "session_ref": session_ref,
        "execution_ref": execution_ref,
        "hypothesis_namespace": HYPOTHESIS_NAMESPACE,
        "tier": HYPOTHESIS_TIER,
        "auto_promoted": False,
        "never_a_finding": True,
    }
    observed = {
        "kind": INTEL_FEED_OBSERVED_KIND,
        "text": (
            f"declared feed revision {revision[:8]} evaluated at "
            f"{outcome.feed_evaluated_at_epoch}: {outcome.product_count} local "
            f"product(s), {outcome.kev_items} KEV / {outcome.nvd_products} NVD "
            f"bundle(s), {outcome.hypothesis_count} CTI-namespace relevance "
            f"hypothesis/hypotheses (never a finding; TRUTH-3/XDOM-011)"
        ),
        "ts": time.time(),
        **common,
    }
    with session.cond:
        session._append(observed)
    if outcome.feed_stale_count > 0:
        stale = {
            "kind": INTEL_FEED_STALE_KIND,
            "text": (
                f"declared feed revision {revision[:8]} is STALE: "
                f"{outcome.feed_stale_count} bundle(s) past TTL at "
                f"{outcome.feed_evaluated_at_epoch}"
            ),
            "ts": time.time(),
            **common,
        }
        with session.cond:
            session._append(stale)


def relevance_hypotheses(
    products: list[Mapping[str, Any]],
    feed_document: Mapping[str, Any],
    *,
    now_epoch: Optional[int] = None,
) -> tuple[tuple[ContinuousIntelligenceDecision, ...], int, int, int, bool, tuple[str, ...]]:
    """Deterministically associate declared feed CVEs with local products.

    Returns
    ``(decisions, kev_items, nvd_products, fresh_count, truncated, non_admitted_sources)``.
    Order: session product order, then cve id ascending (MATCH_ORDER_RULE). NVD
    bundle associations carry an ``in_kev`` flag; direct KEV product matches not
    already present are added as CISA-KEV hypotheses (the "KEV-listed product,
    NVD-missed" case). Never fetches — reads only the injected document.

    Feed-trust registry admission (P11-03, PROV-CTI-FEEDREG): a bundle whose
    declared ``source`` is NOT ADMITTED by the feed-trust registry contributes
    NO hypotheses — the engine FAILS CLOSED for that feed (``non_admitted_sources``
    reports it) instead of fabricating intelligence from an unadmitted source.
    Trust rating comes from the registry; an unrated/unknown source is never
    invented. An admitted feed still renders hypothesis-tier records only.
    """
    now_epoch = _now_epoch(now_epoch)
    kev_items = len(feed_document.get("kev_set") or [])
    nvd = dict(feed_document.get("nvd") or {})
    fresh_count = sum(
        1 for bundle in [feed_document.get("kev") or {}, *nvd.values()]
        if _bundle_freshness(bundle, now_epoch)[0]
    )
    kev_ids = set(feed_document.get("kev_set") or [])
    non_admitted: list[str] = []

    # Admission gate is per declared bundle SOURCE (registry-driven, RISK-011).
    def _admitted(bundle: Mapping[str, Any], fallback: str) -> str:
        source = str(bundle.get("source") or fallback)
        if not _feed_trust_registry.is_feed_admitted(source):
            non_admitted.append(source)
        return source

    raw: list[tuple[str, str, ContinuousIntelligenceDecision]] = []
    seen_keys: set[tuple[str, str]] = set()
    nvd_products = 0
    for index, product in enumerate(products):
        name = str(product.get("product") or "")
        if not name:
            continue
        version = product.get("version")
        product_ref = _product_ref(index, product)
        bundle = nvd.get(_nvd_bundle_key(product)) or {}
        source = _admitted(bundle, "NVD")
        fresh, stale = _bundle_freshness(bundle, now_epoch)
        items = list(bundle.get("items") or [])
        if items:
            nvd_products += 1
        if _feed_trust_registry.is_feed_admitted(source):
            # Only ADMITTED feeds contribute NVD hypotheses (fail-closed, P11-03).
            for item in items:
                cve_id = str(item.get("id") or "")
                if not cve_id:
                    continue
                key = (product_ref, cve_id)
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                raw.append((product_ref, cve_id, ContinuousIntelligenceDecision(
                    subject_product_ref=product_ref,
                    cve_id=cve_id,
                    feed_source=source,
                    in_kev=cve_id in kev_ids,
                    product=name,
                    product_version=version,
                    published=item.get("published"),
                    cvss_score=item.get("cvss_score"),
                    trust_rating=_feed_trust_registry.rate_feed_trust(source),
                    feed_fetched_at_utc=bundle.get("fetched_at_utc"),
                    feed_fresh=fresh,
                    feed_stale=stale,
                    feed_verdict=_feed_verdict(fresh, stale),
                    feed_ttl_seconds=int(bundle.get("ttl_seconds") or 0),
                    feed_refresh_state=_bundle_refresh_state(
                        bundle, now_epoch, "NVD"),
                    tier=HYPOTHESIS_TIER,
                    namespace=HYPOTHESIS_NAMESPACE,
                    auto_promoted=False,
                    never_a_finding=True,
                    possible_attack_path=False,
                    execution_selection=False,
                    would_execute_here=False,
                    input_refs=(product_ref,),
                    note=(
                        f"declared feed {source} associates "
                        f"{cve_id} with observed product {name!r} (trust "
                        f"{_feed_trust_registry.rate_feed_trust(source)}, "
                        f"{'fresh' if fresh else 'stale'} feed context, "
                        f"cadence {_bundle_refresh_state(bundle, now_epoch, source)}) -> "
                        f"relevance hypothesis {HYPOTHESIS_TIER}-tier only "
                        f"({HYPOTHESIS_NAMESPACE} namespace, auto_promoted=False); "
                        f"never a confirmed local finding (TRUTH-3, XDOM-011)"
                    ),
                )))
        # Direct KEV product matches (source CISA-KEV) not already associated above.
        kev_bundle = feed_document.get("kev") or {}
        kev_source = _admitted(kev_bundle, "CISA-KEV")
        kfresh, kstale = _bundle_freshness(kev_bundle, now_epoch)
        if not _feed_trust_registry.is_feed_admitted(kev_source):
            # Fail closed for the KEV feed too: never fabricate from an unadmitted source.
            continue
        for item in list(kev_bundle.get("items") or []):
            if str(item.get("product") or "").lower() != name.lower():
                continue
            cve_id = str(item.get("id") or "")
            if not cve_id:
                continue
            key = (product_ref, cve_id)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            raw.append((product_ref, cve_id, ContinuousIntelligenceDecision(
                subject_product_ref=product_ref,
                cve_id=cve_id,
                feed_source=kev_source,
                in_kev=True,
                product=name,
                product_version=version,
                published=item.get("date"),
                cvss_score=None,
                trust_rating=_feed_trust_registry.rate_feed_trust(kev_source),
                feed_fetched_at_utc=kev_bundle.get("fetched_at_utc"),
                feed_fresh=kfresh,
                feed_stale=kstale,
                feed_verdict=_feed_verdict(kfresh, kstale),
                feed_ttl_seconds=int(kev_bundle.get("ttl_seconds") or 0),
                feed_refresh_state=_bundle_refresh_state(
                    kev_bundle, now_epoch, "CISA-KEV"),
                tier=HYPOTHESIS_TIER,
                namespace=HYPOTHESIS_NAMESPACE,
                auto_promoted=False,
                never_a_finding=True,
                possible_attack_path=False,
                execution_selection=False,
                would_execute_here=False,
                input_refs=(product_ref,),
                note=(
                    f"{kev_source} catalog entry {cve_id} names observed product "
                    f"{name!r} (trust "
                    f"{_feed_trust_registry.rate_feed_trust(kev_source)}, "
                    f"{'fresh' if kfresh else 'stale'} feed context, "
                    f"cadence {_bundle_refresh_state(kev_bundle, now_epoch, kev_source)}) -> "
                    f"relevance hypothesis {HYPOTHESIS_TIER}-tier only "
                    f"({HYPOTHESIS_NAMESPACE} namespace, auto_promoted=False); "
                    f"never a confirmed local finding (TRUTH-3, XDOM-011)"
                ),
            )))

    raw.sort(key=lambda triple: (triple[0], triple[1]))
    return (
        tuple(decision for _, _, decision in raw),
        kev_items,
        nvd_products,
        fresh_count,
        False,
        tuple(sorted(set(non_admitted))),
    )


def build_continuous_intelligence_record(
    *,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    provider_id: str,
    adapter_id: str,
    provider_version: str,
    adapter_version: str,
    normalizer_schema_version: str,
    decision: ContinuousIntelligenceDecision,
    feed_evaluated_at_epoch: int,
) -> ObservationRecord:
    """Build a durable EXV-CONTINUOUS-INTELLIGENCE-1.0 relevance-hypothesis record.

    Reuses the established derived-artifact representation: TARGET_OBSERVATION +
    KIND_POSITIVE + derivation_rule_id + input_refs. The hypothesis names its
    rule, its subject feed CVE, its matched local product ref, its provenance
    (feed source, published), freshness (fetch time, verdict, ttl, captured
    evaluation instant), trust rating, and the CTI ``hypothesis_namespace``
    payload marker (XDOM-011) so ``is_relevance_hypothesis`` also recognizes it
    at read time. Authority ceiling is ``hypothesis``.

    Time/identity semantics (P11-01.1): the deterministic identity is
    verdict-qualified — ``local_record_key`` includes ``feed_verdict``, so the
    same (cve, product, version) association at the same verdict shares one
    durable identity across evaluations, while a verdict CHANGE (fresh→stale)
    yields a distinct observation id. The captured evaluation instant
    ``feed_evaluated_at_epoch`` is stored in the payload but is NOT
    identity-bearing; a re-run that reconstitutes an already-durable candidate
    must reconcile (never re-put), preserving the captured evaluation time and
    byte-identical payload — the engine's write loop enforces that, so the
    ``RecordStore`` integrity guard is never spuriously triggered. The identity
    is ALSO decision-qualified (P11-03/04): the registry admission + trust
    rating and the feed-cadence refresh posture are folded into the digest, so
    a changed registry decision or refresh state at the SAME content+verdict
    derives a DISTINCT durable id (observable transition, never a silent reuse
    of an older payload, never a same-id integrity conflict).
    """
    feed_verdict = decision.feed_verdict
    observation_id = derive_observation_id(
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_class="TARGET_OBSERVATION",
        record_kind=KIND_POSITIVE,
        producer_id=provider_id,
        producer_version=provider_version,
        local_record_key=(
            f"continuous-intelligence:{decision.cve_id}:"
            f"{decision.product}:{decision.product_version or 'any'}:"
            f"{feed_verdict}:{_declared_content_digest(decision)}"
        ),
    )
    payload: dict[str, Any] = {
        "record_type": ADJUDICATION_RECORD_TYPE,
        "hypothesis_namespace": decision.namespace,
        "subject_product_ref": decision.subject_product_ref,
        "cve_id": decision.cve_id,
        "feed_source": decision.feed_source,
        "feed_source_admitted": _feed_trust_registry.is_feed_admitted(
            decision.feed_source
        ),
        "in_kev": decision.in_kev,
        "product": decision.product,
        "product_version": decision.product_version,
        "published": decision.published,
        "cvss_score": decision.cvss_score,
        "trust_rating": decision.trust_rating,
        "feed_fetched_at_utc": decision.feed_fetched_at_utc,
        "feed_fresh": decision.feed_fresh,
        "feed_stale": decision.feed_stale,
        "feed_verdict": feed_verdict,
        "feed_evaluated_at_epoch": int(feed_evaluated_at_epoch),
        "feed_ttl_seconds": decision.feed_ttl_seconds,
        "feed_refresh_state": decision.feed_refresh_state,
        "tier": decision.tier,
        "auto_promoted": decision.auto_promoted,
        "never_a_finding": decision.never_a_finding,
        "possible_attack_path": decision.possible_attack_path,
        "execution_selection": decision.execution_selection,
        "would_execute_here": decision.would_execute_here,
        "match_order_rule": MATCH_ORDER_RULE,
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
        derivation_rule_id=CONTINUOUS_INTELLIGENCE_DERIVATION_RULE_ID,
        input_refs=decision.input_refs,
        semantic_payload=payload,
    )


def run_continuous_intelligence_engine(
    session,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    record_store,
    *,
    feed_document: Optional[Mapping[str, Any]] = None,
    entry: Optional[str] = None,
    max_hypotheses: int = DEFAULT_MAX_HYPOTHESES,
    now_epoch: Optional[int] = None,
    provider_id: str = PROVIDER_ID,
    adapter_id: str = ADAPTER_ID,
    provider_version: str = PROVIDER_VERSION,
    adapter_version: str = ADAPTER_VERSION,
    normalizer_schema_version: str = "1.0.0",
) -> ContinuousIntelligenceOutcome:
    """Render a declared feed document as CTI relevance hypotheses for the session's
    fingerprinted local products: each (product, feed CVE) association becomes a
    hypothesis-tier relevance record with provenance + freshness + trust, capped at
    ``max_hypotheses``; ONLY new derived EXV-CONTINUOUS-INTELLIGENCE-1.0 records persist
    (idempotent replay). Zero egress — reads ONLY the injected ``feed_document`` (never
    fetches), never launches a provider, never probes, never executes, and no hypothesis
    ever renders as a security finding or feeds rank/correlation (TRUTH-3, XDOM-011).

    A ``None`` session, absent feed document, or absent local products fails closed with
    an empty projection and no fabricated hypothesis.
    """
    if session is None or feed_document is None:
        return ContinuousIntelligenceOutcome(
            terminal_state="COMPLETED",
            completion_extent=EXTENT_NONE,
            provider_started=False,
            provider_interacted_with_target=False,
            record_count=0,
            record_refs=(),
            product_count=0,
            kev_items=len((feed_document or {}).get("kev_set") or []),
            nvd_products=0,
            hypothesis_matches=0,
            hypothesis_count=0,
            reconcile_count=0,
            feed_evaluated_at_epoch=_now_epoch(now_epoch),
            max_hypotheses=max_hypotheses,
            truncated=False,
            feed_fresh_count=0,
            feed_stale_count=0,
            would_execute_here=0,
            execution_selections_made=0,
            clean=True,
            status_message=(
                "0 relevance hypotheses (no session context or no declared "
                "feed document; fails closed)"
            ),
        )

    products = [p for p in (session.data.get("products") or []) if p]
    if not products:
        return ContinuousIntelligenceOutcome(
            terminal_state="COMPLETED",
            completion_extent=EXTENT_NONE,
            provider_started=False,
            provider_interacted_with_target=False,
            record_count=0,
            record_refs=(),
            product_count=0,
            kev_items=len(feed_document.get("kev_set") or []),
            nvd_products=0,
            hypothesis_matches=0,
            hypothesis_count=0,
            reconcile_count=0,
            feed_evaluated_at_epoch=_now_epoch(now_epoch),
            max_hypotheses=max_hypotheses,
            truncated=False,
            feed_fresh_count=0,
            feed_stale_count=0,
            would_execute_here=0,
            execution_selections_made=0,
            clean=True,
            status_message=(
                "0 relevance hypotheses (no fingerprinted local products; "
                "fails closed)"
            ),
        )

    evaluated_at = _now_epoch(now_epoch)
    all_matches, kev_items, nvd_products, fresh_count, _, non_admitted = (
        relevance_hypotheses(products, feed_document, now_epoch=evaluated_at)
    )
    bundles = [feed_document.get("kev") or {},
               *feed_document.get("nvd", {}).values()]
    stale_count = len(bundles) - fresh_count
    refresh_states: dict[str, str] = {}
    abandoned = 0
    due = 0
    for bundle in bundles:
        if not bundle or not bundle.get("source"):
            continue
        src = str(bundle["source"])
        state = _bundle_refresh_state(bundle, evaluated_at, src)
        refresh_states[src] = state
        if state == "ABANDONED":
            abandoned += 1
        if state == "DUE":
            due += 1
    capped = all_matches[: max(max_hypotheses, 0)]
    truncated = len(all_matches) > len(capped)

    record_refs: list[str] = []
    written = 0
    reconciled = 0
    for d in capped:
        built = build_continuous_intelligence_record(
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            provider_id=provider_id,
            adapter_id=adapter_id,
            provider_version=provider_version,
            adapter_version=adapter_version,
            normalizer_schema_version=normalizer_schema_version,
            decision=d,
            feed_evaluated_at_epoch=evaluated_at,
        )
        # Verdict-qualified identity already durable? Replay/re-confirmation of the
        # SAME verdict must preserve the captured evaluation time + byte-identical
        # payload (P11-01.1): reconcile the existing observation_id (never re-put, so
        # the IntegrityConflictError guard is never spuriously triggered). A verdict
        # CHANGE (fresh->stale) derives a DISTINCT identity and is durably written as
        # the transition. record_refs carry ONLY newly-written records, exactly like
        # the other EXV engines: a pure replay yields an empty refs/record_count.
        existing = record_store.get(built.observation_id)
        if existing is not None:
            reconciled += 1
            continue
        status = record_store.put(built)
        if status == "WRITTEN":
            written += 1
            record_refs.append(built.observation_id)
        else:  # IDEMPOTENT_NOOP race guard: treat as already durable
            reconciled += 1

    status_parts = [
        f"{len(products)} local product(s) x declared feed "
        f"({kev_items} KEV items, {nvd_products} NVD product bundle(s), "
        f"{fresh_count} fresh) at evaluation instant {evaluated_at}",
        f"{len(all_matches)} relevance-hypothesis match(es), {written} written, "
        f"{reconciled} reconciled (cve ascending, cap {max_hypotheses})",
        "verdict-qualified identity: same verdict replay preserves captured "
        "evaluation time + payload; a changed verdict is a distinct durable record "
        "(fresh->stale transition)",
        "intelligence stays CTI-namespace hypothesis-tier, never a confirmed "
        "local finding (TRUTH-3, XDOM-011)",
    ]
    admitted_sources = tuple(
        sorted({d.feed_source for d in all_matches})
    )
    feed_trust = {
        src: _feed_trust_registry.rate_feed_trust(src) for src in admitted_sources
    }
    if non_admitted:
        status_parts.append(
            f"non-admitted feed source(s) skipped (fail closed, RISK-011): "
            f"{', '.join(non_admitted)}"
        )
    if refresh_states:
        status_parts.append(
            f"feed refresh cadence (P11-04): "
            + "; ".join(f"{src}={state}" for src, state in sorted(refresh_states.items()))
            + f" ({due} due, {abandoned} abandoned — never auto-fetched, bounded budget)"
        )
    if truncated:
        status_parts.append("hypotheses truncated by deterministic cap")

    outcome = ContinuousIntelligenceOutcome(
        terminal_state="COMPLETED",
        completion_extent=EXTENT_FULL if capped else EXTENT_NONE,
        provider_started=bool(capped),
        provider_interacted_with_target=False,
        record_count=written,
        record_refs=tuple(record_refs),
        product_count=len(products),
        kev_items=kev_items,
        nvd_products=nvd_products,
        hypothesis_matches=len(all_matches),
        hypothesis_count=written,
        reconcile_count=reconciled,
        feed_evaluated_at_epoch=evaluated_at,
        max_hypotheses=max_hypotheses,
        truncated=truncated,
        feed_fresh_count=fresh_count,
        feed_stale_count=stale_count,
        feed_refresh_states=refresh_states,
        feed_abandoned_count=abandoned,
        feed_due_count=due,
        would_execute_here=0,
        execution_selections_made=0,
        clean=True,
        admitted_feed_sources=admitted_sources,
        non_admitted_feed_sources=tuple(sorted(set(non_admitted))),
        feed_trust_report=feed_trust,
        status_message=", ".join(status_parts),
    )
    # P11-02: the evaluation IS the event producer — append the intel kinds to a live
    # web Session (if one is attached) carrying the feed-revision identity + the
    # hypothesis-only meaning. SimpleNamespace session views fail closed (no stream).
    emit_intel_feed_events(
        session, outcome, feed_document,
        session_ref=session_ref, execution_ref=execution_ref,
    )
    return outcome


def continuous_intelligence_certification_subject() -> dict[str, Any]:
    """Certification subject for OP-EXV-CTI (doc 07 §5)."""
    return {
        "capability_id": CAPABILITY_ID,
        "provider_id": PROVIDER_ID,
        "adapter_id": ADAPTER_ID,
        "provider_version": PROVIDER_VERSION,
        "adapter_version": ADAPTER_VERSION,
        "normalizer_schema_version": "1.0.0",
        "operations": [OPERATION_ID],
        "authority_envelope": "deterministic-cti-relevance-hypothesis",
        "conditions": [
            "External intelligence (NVD/CISA-KEV) is rendered ONLY as a relevance HYPOTHESIS in the CTI namespace (TRUTH-3: threat intelligence creates a relevance hypothesis, never an automatic finding; XDOM-011: never auto-promoted)",
            "Authority ceiling is hypothesis (Atlas §5 truth-authority source matrix): the feed can prove indicator/campaign context with freshness/trust rating; it can never prove a target is compromised or attribute local artifacts",
            "Feed-trust REGISTRY admission (P11-03, PROV-CTI-FEEDREG): trust rating is read from the per-feed trust registry, never hardcoded or fabricated for an unknown source; a bundle whose declared source is NOT admitted contributes NO hypotheses (fail closed, RISK-011); an admitted feed's trust rating accompanies the intelligence but NEVER raises the authority ceiling (trust separate from truth authority)",
            "Provenance and freshness are preserved on every hypothesis: feed source, feed source admission marker, cve id, matched local product ref, published/date, feed fetch time, fresh/stale vs TTL, trust rating (registry-driven: NVD standard / CISA-KEV high by default)",
            "Derived-observation feed, never a raw store: durable EXV-CONTINUOUS-INTELLIGENCE-1.0 records with deterministic ids, replay-idempotent, distinguishable at read time by derivation_rule_id, excluded from correlation (continuous_intelligence) and ranking",
            "Time semantics (P11-01.1): every hypothesis is a freshness evaluation event captured at an injectable, deterministic evaluation instant (feed_evaluated_at_epoch) with a verdict-qualified identity (cve:product:version:verdict) — replay of the same evaluation preserves the captured evaluation time + byte-identical payload (reconciled, never re-put), and a later evaluation whose verdict CHANGED (fresh->stale) gets a distinct durable observation id, so changed freshness is always observable without fabricating duplicate re-confirmation records",
            "Zero egress: the engine reads ONLY the injected declared feed document and never fetches feed endpoints; the legacy scan does not fetch feeds when AEGIS_FEATURE_CTI is off (RISK-011 no-auto-fetch, RISK-016 default-off)",
            "Feed freshness cadence + bounded re-fetch abandon (P11-04, SQ-CTI-010): each bundle is classified FRESH / DUE / DEFERRED / ABANDONED deterministically from its declared mtime + ttl vs the captured evaluation instant and the DECLARED bounded re-fetch ledger (attempts in window, last attempt); DUE never auto-fetches (RISK-011 operator opt-in), DEFERRED honors cadence spacing, and ABANDONED (budget exhausted) never fabricates a fresh verdict — stale/abandoned intel stays down-weighted",
            "This engine never launches a provider, never probes a target, never scans, never executes, and never makes a target request (would_execute_here always False)",
            "No operation/action-profile is ever selected and no ExecutionRequest is ever produced (execution_selection always False)",
        ],
        "exclusions": [
            "Never auto-promotes external intelligence into a locally confirmed finding; never renders as a security finding or feeds rank/correlation input",
            "Never proves target compromise or local-artifact attribution from feed context alone (Atlas §5); provenance/freshness never substitute for a local evidence match",
            "An unadmitted or unknown feed source NEVER contributes hypotheses (fail closed); a high-trust rating NEVER upgrades an admitted feed beyond hypothesis tier (trust separate from truth authority)",
            "Never certifies individual findings — only capability/operation + envelope",
        ],
    }
