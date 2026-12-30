"""AEGIS Intelligence: qualified enrichment, indicator resolution and correlation.

Doctrine (TRUTH-3 / XDOM-011): external intelligence is **context**, never a local
confirmed finding. This module therefore never mutates the findings list and never
returns an object that could be mistaken for a finding:

- ``resolve_indicators`` normalizes and merges feed indicators (CVE/KEV) across sources,
  preserving source attribution, collection timestamps, freshness and confidence.
- ``correlate`` links indicators to existing findings by exact CVE reference
  (``correlated``) or by product/version match (``inference``). It never promotes an
  indicator into a finding.
- ``enrich_findings`` returns the original findings unchanged plus a separate,
  explicitly-qualified enrichment envelope (``never_a_finding=True``).

Feature flags and deployment posture stay in the callers: this module is pure and makes
no network calls. ``aegis.intel.feeds.feed_context`` supplies the cache-backed data.
"""
import re
from typing import Any, Dict, Iterable, List, Optional

INDICATOR_KIND = "cve"
NEVER_A_FINDING = True

_CVE_RE = re.compile(r"\bCVE-(\d{4})-(\d{4,7})\b", re.IGNORECASE)

# Qualification vocabulary used by the Intelligence pillar.
CONFIRMED_SOURCE = "confirmed-source"
CORRELATED = "correlated"
INFERENCE = "inference"
UNVERIFIED = "unverified"
STALE = "stale"
UNAVAILABLE = "unavailable"

QUALIFICATIONS = frozenset({
    CONFIRMED_SOURCE, CORRELATED, INFERENCE, UNVERIFIED, STALE, UNAVAILABLE,
})


def normalize_cve(value) -> Optional[str]:
    """Canonical ``CVE-YYYY-NNNN`` id, or None when the value is not a CVE id."""
    if value is None:
        return None
    match = _CVE_RE.search(str(value))
    if not match:
        return None
    return f"CVE-{match.group(1)}-{match.group(2)}"


def cves_in_text(*values) -> List[str]:
    """All distinct CVE ids mentioned in the supplied strings, order-preserving."""
    out = []
    seen = set()
    for value in values:
        if value is None:
            continue
        for match in _CVE_RE.finditer(str(value)):
            cve = normalize_cve(match.group(0))
            if cve and cve not in seen:
                seen.add(cve)
                out.append(cve)
    return out


def _bundle_state(bundle: Dict[str, Any]) -> str:
    if not bundle or not bundle.get("items"):
        return UNAVAILABLE
    if bundle.get("stale") or bundle.get("fresh") is False:
        return STALE
    return CONFIRMED_SOURCE


def _confidence(sources: Iterable[str], state: str) -> float:
    sources = set(sources)
    score = 0.5
    if "CISA-KEV" in sources:
        score += 0.25
    if "NVD" in sources:
        score += 0.1
    if len(sources) > 1:
        score += 0.1
    if state == STALE:
        score -= 0.3
    if state == UNAVAILABLE:
        return 0.0
    return round(max(0.0, min(0.95, score)), 3)


def _merge(target: Dict[str, Any], indicator: str, item: Dict[str, Any],
           bundle: Dict[str, Any], state: str):
    rec = target.get(indicator)
    if rec is None:
        rec = {
            "indicator": indicator,
            "kind": INDICATOR_KIND,
            "sources": [],
            "known_exploited": False,
            "cvss_score": None,
            "descriptions": [],
            "first_seen": None,
            "last_seen": None,
            "freshness": state,
            "qualification": state,
            "confidence": 0.0,
            "never_a_finding": NEVER_A_FINDING,
        }
        target[indicator] = rec
    source = bundle.get("source") or item.get("source")
    if source and source not in rec["sources"]:
        rec["sources"].append(source)
    fetched = bundle.get("fetched_at_utc")
    if fetched:
        rec["first_seen"] = rec["first_seen"] or fetched
        rec["last_seen"] = fetched
    if source == "CISA-KEV":
        rec["known_exploited"] = True
    if item.get("cvss_score") is not None:
        rec["cvss_score"] = item["cvss_score"]
    description = item.get("description") or item.get("name")
    if description and description not in rec["descriptions"]:
        rec["descriptions"].append(str(description)[:400])
    # A single stale source does not make a multi-source indicator stale.
    if state == CONFIRMED_SOURCE:
        rec["freshness"] = CONFIRMED_SOURCE
        rec["qualification"] = CONFIRMED_SOURCE
    elif rec["freshness"] != CONFIRMED_SOURCE and state == STALE:
        rec["freshness"] = STALE
        rec["qualification"] = STALE
    return rec


def resolve_indicators(feed_context: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Normalize, merge and qualify every indicator in a feed context.

    Missing/empty bundles yield an empty list (honest unavailable state) - never a
    fabricated indicator.
    """
    ctx = feed_context or {}
    merged: Dict[str, Dict[str, Any]] = {}

    kev = ctx.get("kev") or {}
    kev_state = _bundle_state(kev)
    for item in kev.get("items") or []:
        indicator = normalize_cve(item.get("id") or item.get("cveID"))
        if indicator:
            _merge(merged, indicator, item, kev, kev_state)

    nvd = ctx.get("nvd") or {}
    for bundle in nvd.values() if isinstance(nvd, dict) else []:
        state = _bundle_state(bundle)
        for item in (bundle or {}).get("items") or []:
            indicator = normalize_cve(item.get("id"))
            if indicator:
                _merge(merged, indicator, item, bundle, state)

    out = []
    for rec in merged.values():
        rec["confidence"] = _confidence(rec["sources"], rec["freshness"])
        out.append(rec)
    out.sort(key=lambda r: r["indicator"])
    return out


def _finding_text(finding: Dict[str, Any]) -> str:
    return " ".join(str(finding.get(k) or "") for k in
                    ("name", "evidence", "matched_at", "info", "description"))


def _product_match(finding: Dict[str, Any], products: Iterable[Dict[str, Any]]) -> bool:
    haystack = _finding_text(finding).lower()
    if not haystack:
        return False
    for product in products or []:
        name = str((product or {}).get("product") or "").strip().lower()
        if name and name in haystack:
            return True
    return False


def correlate(feed_context: Optional[Dict[str, Any]],
              findings: Optional[List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    """Link resolved indicators to existing findings without promoting them.

    - Exact CVE mentioned in a finding: ``relationship="cve-in-finding"``,
      qualification ``correlated``.
    - Product/version match only: ``relationship="product-match"``, qualification
      ``inference`` (never evidence that the product is vulnerable).
    """
    ctx = feed_context or {}
    indicators = {rec["indicator"]: rec for rec in resolve_indicators(ctx)}
    products = ctx.get("products") or []
    out = []
    for index, finding in enumerate(findings or []):
        finding_ref = finding.get("finding_ref") or f"finding:{index}"
        for cve in cves_in_text(_finding_text(finding)):
            rec = indicators.get(cve)
            if rec is None:
                continue
            out.append({
                "finding_ref": finding_ref,
                "indicator": cve,
                "relationship": "cve-in-finding",
                "qualification": CORRELATED,
                "confidence": rec["confidence"],
                "sources": list(rec["sources"]),
                "freshness": rec["freshness"],
                "never_a_finding": NEVER_A_FINDING,
            })
        if _product_match(finding, products):
            for rec in indicators.values():
                out.append({
                    "finding_ref": finding_ref,
                    "indicator": rec["indicator"],
                    "relationship": "product-match",
                    "qualification": INFERENCE,
                    "confidence": round(rec["confidence"] * 0.6, 3),
                    "sources": list(rec["sources"]),
                    "freshness": rec["freshness"],
                    "never_a_finding": NEVER_A_FINDING,
                })
    # Deduplicate identical (finding, indicator, relationship) tuples.
    seen = set()
    deduped = []
    for rec in out:
        key = (rec["finding_ref"], rec["indicator"], rec["relationship"])
        if key not in seen:
            seen.add(key)
            deduped.append(rec)
    return deduped


def enrich_findings(findings: Optional[List[Dict[str, Any]]],
                    feed_context: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Return findings UNCHANGED plus a separate qualified intelligence envelope."""
    original = list(findings or [])
    indicators = resolve_indicators(feed_context)
    correlations = correlate(feed_context, original)
    by_finding: Dict[str, List[Dict[str, Any]]] = {}
    for rec in correlations:
        by_finding.setdefault(rec["finding_ref"], []).append(rec)
    if indicators:
        state = CONFIRMED_SOURCE if any(
            i["freshness"] == CONFIRMED_SOURCE for i in indicators) else STALE
    else:
        state = UNAVAILABLE
    return {
        # Same objects/order as the input: the findings list is never mutated.
        "findings": original,
        "indicators": indicators,
        "correlations": correlations,
        "by_finding": by_finding,
        "summary": {
            "indicator_count": len(indicators),
            "correlation_count": len(correlations),
            "state": state,
            "never_a_finding": NEVER_A_FINDING,
        },
    }
