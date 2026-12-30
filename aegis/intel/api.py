"""Cache-backed Intelligence API helpers (no fabricated records, no implicit egress).

The HTTP layer uses these functions to expose the existing enrichment engine:

* :func:`search` and :func:`indicator_detail` read ONLY the local feed cache written by
  :mod:`aegis.intel.feeds`. They never fetch the network, so an offline installation
  reports an honest ``unavailable`` state instead of inventing data.
* :func:`session_enrichment` applies the same qualified envelope used by the agent
  pipeline (findings unchanged; indicators/correlations separate, ``never_a_finding``).
* :func:`refresh` is the only network path and is explicitly operator-initiated.

Every record carries its source, freshness and confidence. Nothing here promotes an
indicator to a local finding, and nothing claims a feed was retrieved when it was not.
"""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from config import settings
from aegis.intel import enrichment, feeds

MAX_SEARCH_LIMIT = 100
MAX_REFRESH_PRODUCTS = 10


def _iso_utc(epoch: Optional[float]) -> Optional[str]:
    if not epoch:
        return None
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat()


def _read_items(path: Path) -> Optional[List[Dict[str, Any]]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, list):
        return None
    return [item for item in data if isinstance(item, dict)]


def _bundle(name: str, source: str, *, now: Optional[float] = None
            ) -> Dict[str, Any]:
    """A feed bundle built from the local cache, with honest freshness metadata."""
    now = time.time() if now is None else now
    path = feeds._cache_path(name)
    if not path.exists():
        return {"source": source, "fetched_at_utc": None, "fresh": False,
                "stale": False, "ttl_seconds": settings.FEED_CACHE_TTL,
                "cache_mtime_epoch": None, "items": [], "present": False}
    items = _read_items(path)
    mtime = path.stat().st_mtime
    fresh = (now - mtime) <= settings.FEED_CACHE_TTL
    return {
        "source": source,
        "fetched_at_utc": _iso_utc(mtime),
        "fresh": bool(fresh and items is not None),
        "stale": bool(items is not None and not fresh),
        "ttl_seconds": settings.FEED_CACHE_TTL,
        "cache_mtime_epoch": int(mtime),
        "items": items or [],
        "present": items is not None,
    }


def cached_feed_context(*, now: Optional[float] = None) -> Dict[str, Any]:
    """The same feed-context shape the pipeline uses, sourced only from disk."""
    cache_dir = Path(settings.PATHS["feeds_cache"])
    kev = _bundle("kev", "CISA-KEV", now=now)
    nvd: Dict[str, Dict[str, Any]] = {}
    if cache_dir.is_dir():
        for path in sorted(cache_dir.glob("nvd_*.json")):
            nvd[path.stem] = _bundle(path.stem, "NVD", now=now)
    return {
        "products": [],
        "kev": kev,
        "nvd": nvd,
        "kev_set": sorted(enrichment.cves_in_text(*(
            str(item.get("id") or item.get("cveID") or "") for item in kev["items"]))),
    }


def _state(indicators: List[Dict[str, Any]]) -> str:
    if not indicators:
        return enrichment.UNAVAILABLE
    if any(i.get("freshness") == enrichment.CONFIRMED_SOURCE for i in indicators):
        return enrichment.CONFIRMED_SOURCE
    return enrichment.STALE


def _feed_summary(ctx: Dict[str, Any]) -> Dict[str, Any]:
    kev = ctx.get("kev") or {}
    nvd = ctx.get("nvd") or {}
    return {
        "kev": {
            "source": kev.get("source"),
            "present": bool(kev.get("present")),
            "fresh": bool(kev.get("fresh")),
            "stale": bool(kev.get("stale")),
            "fetched_at_utc": kev.get("fetched_at_utc"),
            "items": len(kev.get("items") or []),
        },
        "nvd": [{
            "cache": key,
            "source": bundle.get("source"),
            "present": bool(bundle.get("present")),
            "fresh": bool(bundle.get("fresh")),
            "stale": bool(bundle.get("stale")),
            "fetched_at_utc": bundle.get("fetched_at_utc"),
            "items": len(bundle.get("items") or []),
        } for key, bundle in sorted(nvd.items())],
    }


def search(query: str = "", limit: int = 50, *, now: Optional[float] = None
           ) -> Dict[str, Any]:
    """Search cached indicators by CVE id, description, product or source."""
    ctx = cached_feed_context(now=now)
    indicators = enrichment.resolve_indicators(ctx)
    needle = str(query or "").strip().lower()
    normalized = enrichment.normalize_cve(needle)
    if normalized:
        needle = normalized.lower()
    if needle:
        def matches(rec: Dict[str, Any]) -> bool:
            haystack = " ".join([
                str(rec.get("indicator") or ""),
                " ".join(str(s) for s in rec.get("sources") or []),
                " ".join(str(d) for d in rec.get("descriptions") or []),
            ]).lower()
            return needle in haystack
        indicators = [rec for rec in indicators if matches(rec)]
    total = len(indicators)
    capped = max(1, min(int(limit or 50), MAX_SEARCH_LIMIT))
    rows = indicators[:capped]
    state = _state(indicators)
    return {
        "query": str(query or "").strip(),
        "count": len(rows),
        "total": total,
        "limit": capped,
        "indicators": rows,
        "state": state,
        "source": "cache",
        "stale": state == enrichment.STALE,
        "never_a_finding": enrichment.NEVER_A_FINDING,
        "feeds": _feed_summary(ctx),
        "generated_at_utc": _iso_utc(now or time.time()),
    }


def indicator_detail(cve: str, findings: Optional[List[Dict[str, Any]]] = None,
                     *, now: Optional[float] = None) -> Dict[str, Any]:
    """One indicator with provenance plus any correlations to supplied findings."""
    normalized = enrichment.normalize_cve(cve)
    if not normalized:
        raise ValueError("not a CVE identifier")
    ctx = cached_feed_context(now=now)
    indicators = enrichment.resolve_indicators(ctx)
    record = next((r for r in indicators if r["indicator"] == normalized), None)
    correlations = [c for c in enrichment.correlate(ctx, findings or [])
                    if c.get("indicator") == normalized]
    return {
        "indicator": record,
        "found": record is not None,
        "correlations": correlations,
        "state": _state(indicators),
        "source": "cache",
        "never_a_finding": enrichment.NEVER_A_FINDING,
        "feeds": _feed_summary(ctx),
        "generated_at_utc": _iso_utc(now or time.time()),
    }


def session_enrichment(session, *, now: Optional[float] = None) -> Dict[str, Any]:
    """Qualified enrichment envelope for one session's current findings."""
    findings = list(getattr(session, "data", {}).get("findings") or [])
    ctx = cached_feed_context(now=now)
    envelope = enrichment.enrich_findings(findings, ctx)
    envelope.update({
        "source": "cache",
        "session_id": getattr(session, "sid", None),
        "never_a_finding": enrichment.NEVER_A_FINDING,
        "feeds": _feed_summary(ctx),
        "generated_at_utc": _iso_utc(now or time.time()),
    })
    return envelope


def _cache_mtime(name: str) -> Optional[int]:
    path = feeds._cache_path(name)
    try:
        return int(path.stat().st_mtime)
    except OSError:
        return None


def _cache_stamp(name: str):
    """Cheap change detector for a cache file: (mtime_ns, size), or None.

    Second-resolution mtimes are too coarse to prove that a refresh actually wrote a
    file, so the nanosecond mtime plus size is used instead.
    """
    path = feeds._cache_path(name)
    try:
        stat = path.stat()
    except OSError:
        return None
    return (stat.st_mtime_ns, stat.st_size)


def refresh(products: Optional[List[Dict[str, Any]]] = None, *,
            now: Optional[float] = None) -> Dict[str, Any]:
    """Force a feed retrieval (the only network path). Reports what actually changed.

    ``feeds`` swallows transport errors and returns an empty list, so ``retrieved`` is
    derived from the cache mtime: it is only true when a new cache file was written.
    """
    now = time.time() if now is None else now
    products = [p for p in (products or [])
                if isinstance(p, dict) and str(p.get("product") or "").strip()][
                    :MAX_REFRESH_PRODUCTS]

    kev_before = _cache_stamp("kev")
    kev_items = feeds.known_exploited_vulnerabilities(force=True)
    kev_after = _cache_stamp("kev")
    kev_mtime = _cache_mtime("kev")

    nvd_out = []
    for product in products:
        name = f"nvd_{product.get('product')}_{product.get('version') or 'any'}"
        before = _cache_stamp(name)
        items = feeds.nvd_cves_for_product(product.get("product"),
                                           product.get("version"), force=True)
        after = _cache_stamp(name)
        nvd_out.append({
            "product": str(product.get("product")),
            "version": product.get("version"),
            "count": len(items),
            "retrieved": after is not None and after != before,
            "cached_at_utc": _iso_utc(_cache_mtime(name)),
        })

    kev_retrieved = kev_after is not None and kev_after != kev_before
    any_retrieved = kev_retrieved or any(x["retrieved"] for x in nvd_out)
    return {
        "ok": True,
        "source": "live-fetch",
        "kev": {"count": len(kev_items), "retrieved": kev_retrieved,
                "cached_at_utc": _iso_utc(kev_mtime)},
        "nvd": nvd_out,
        "state": enrichment.CONFIRMED_SOURCE if any_retrieved else enrichment.UNAVAILABLE,
        "retrieved": any_retrieved,
        "never_a_finding": enrichment.NEVER_A_FINDING,
        "generated_at_utc": _iso_utc(now),
    }
