"""Feed-trust registry — Phase 11 (PROV-CTI-FEEDREG, CAP-CTI-CONTEXT).

The per-feed TRUST registry (in-house, deterministic, A0) declares WHICH external
intelligence sources are ADMITTED to contribute CTI relevance hypotheses, with
their trust rating, licensing/redistribution constraint (SQ-CTI-007), scope
exclusion notes (SQ-CTI-012), and per-feed freshness policy override. It is the
authoritative answer to ``SQ-CTI-002`` ("Which threat feeds are configured and
what is their freshness/trust?") and ``SQ-CTI-010`` ("Which intel is stale or
unrated by trust and so down-weighted?").

Doctrine (FROZEN):
- **Trust is SEPARATE from truth authority.** ``rate_feed_trust`` returns a
  rating that accompanies intelligence context (Atlas §5 truth-authority source
  matrix: a feed CAN prove "indicator/campaign context exists, with
  freshness/trust rating"); it NEVER raises the authority ceiling. An admitted
  HIGHLY-trusted feed still produces hypothesis-tier records only
  (``truth_authority_ceiling="hypothesis"``, ``auto_promoted=False``,
  ``never_a_finding=True``) — an admitted feed NEVER automatically confirms a
  local finding (TRUTH-3, XDOM-011).
- **Admission gate (RISK-011).** A feed document whose source is NOT admitted
  contributes NO hypotheses — the engine FAILS CLOSED for that source instead
  of fabricating intelligence from an unadmitted feed. Unknown sources are
  never auto-rated; an unknown/unrated source is not admitted.
- Deterministic: the registry is a module-level, operator-declared mapping; no
  network, no clock, no imported runtime state.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping, Optional


@dataclass(frozen=True)
class FeedTrustEntry:
    """One feed's admission + trust + freshness + licensing posture.

    ``admitted`` is the operator admission gate: only ADMITTED feeds may
    contribute relevance hypotheses. ``trust_rating`` is metadata that
    accompanies the intelligence and NEVER raises ``hypothesis`` authority.
    """

    source: str
    display_name: str
    trust_rating: str                 # "high" / "standard" / "unrated" / "revoked"
    admitted: bool
    licensing: str                    # SQ-CTI-007 redistribution constraint
    freshness_ttl_seconds: Optional[int]
    operator_opt_in_egress: bool      # RISK-011: no auto-fetch without operator opt-in
    scope_notes: tuple[str, ...]      # SQ-CTI-012 exclusion/scope notes
    note: str


# The deterministic, operator-declared default registry. NVD + CISA-KEV are the
# cache-backed declared feeds the CTI runtime evaluates; both are admitted with
# the Atlas §5 trust ratings. Unknown/unadmitted sources (MISP/OpenCTI stubs,
# ad-hoc endpoints) are NOT admitted by default (RISK-011 operator opt-in).
DEFAULT_FEED_TRUST_REGISTRY: Mapping[str, FeedTrustEntry] = {
    "NVD": FeedTrustEntry(
        source="NVD",
        display_name="NVD (National Vulnerability Database)",
        trust_rating="standard",
        admitted=True,
        licensing="NVD public API terms; redistribution requires attribution",
        freshness_ttl_seconds=None,     # inherits the cache TTL policy
        operator_opt_in_egress=True,
        scope_notes=(),
        note="Declared, cache-backed NVD feed rendered as CTI relevance "
             "hypotheses (never findings).",
    ),
    "CISA-KEV": FeedTrustEntry(
        source="CISA-KEV",
        display_name="CISA Known Exploited Vulnerabilities",
        trust_rating="high",
        admitted=True,
        licensing="CISA KEV public catalog; US government publication",
        freshness_ttl_seconds=None,
        operator_opt_in_egress=True,
        scope_notes=(),
        note="Declared, cache-backed CISA-KEV feed rendered as CTI relevance "
             "hypotheses (never findings).",
    ),
}

# An unknown source is never admitted; it must be rated to be trusted.
_UNKNOWN_RATING = "unrated"


def feed_trust_registry() -> Mapping[str, FeedTrustEntry]:
    """Return the authoritative feed-trust registry (deterministic).

    Tests may monkeypatch this module's ``DEFAULT_FEED_TRUST_REGISTRY`` or swap
    the registry via ``_registry`` to exercise admission-rejection paths.
    """
    if _registry is not None:
        return _registry
    return DEFAULT_FEED_TRUST_REGISTRY


_registry: Optional[Mapping[str, FeedTrustEntry]] = None


def set_feed_trust_registry(registry: Optional[Mapping[str, FeedTrustEntry]]) -> None:
    """Test-only injection point for the registry (composable, swappable)."""
    global _registry
    _registry = registry


def rate_feed_trust(source: str) -> str:
    """Trust rating for a feed source (SQ-CTI-002/010).

    Returns ``FeedTrustEntry.trust_rating`` for a KNOWN source; an UNKNOWN
    source is ``unrated`` — the engine then treats it as not admitted (never
    fabricates a rating). The rating NEVER raises the authority ceiling.
    """
    entry = feed_trust_registry().get(source)
    if entry is None:
        return _UNKNOWN_RATING
    return entry.trust_rating


def is_feed_admitted(source: str) -> bool:
    """Admission gate (RISK-011): only ADMITTED feeds contribute hypotheses.

    An unknown source is never admitted; a revoked/unadmitted entry is never
    trusted enough to fabricate intelligence from.
    """
    entry = feed_trust_registry().get(source)
    return bool(entry is not None and entry.admitted)


def feed_licensing(source: str) -> Optional[str]:
    """Licensing / redistribution constraint for a feed (SQ-CTI-007)."""
    entry = feed_trust_registry().get(source)
    return entry.licensing if entry is not None else None


def admitted_feeds() -> tuple[FeedTrustEntry, ...]:
    """All ADMITTED feeds in display order (SQ-CTI-002 answer)."""
    return tuple(e for e in feed_trust_registry().values() if e.admitted)


def feed_status_report() -> dict:
    """SQ-CTI-002/007/010/012 answer: configured feeds + freshness/trust state.

    Deterministic; freshness policy per feed (TTL override or inherited), trust
    rating, admission state, licensing, and scope notes.
    """
    return {
        "feeds": [
            {
                "source": e.source,
                "display_name": e.display_name,
                "trust_rating": e.trust_rating,
                "admitted": e.admitted,
                "freshness_ttl_seconds": e.freshness_ttl_seconds,
                "operator_opt_in_egress": e.operator_opt_in_egress,
                "licensing": e.licensing,
                "scope_notes": list(e.scope_notes),
                "note": e.note,
            }
            for e in feed_trust_registry().values()
        ],
        "admitted_sources": [e.source for e in admitted_feeds()],
        "unrated_sources": [
            src for src, e in feed_trust_registry().items()
            if e.trust_rating in ("unrated", "revoked")
        ],
    }