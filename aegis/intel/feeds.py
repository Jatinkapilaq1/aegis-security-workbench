import json
import re
import time
from datetime import datetime, timezone

import requests

from config import settings
from aegis.security.runtime_policy import AuthorizationDenied, authorize_network
from aegis.storage.confined import write_text_confined
from aegis.observability import get_logger

_log = get_logger(__name__)


class FeedFetchError(RuntimeError):
    """Explicit feed fetch failure (never silent)."""


def _authorized_get(url, *, timeout=30, params=None):
    """S8/S7-B01: deny-by-default outbound fetch for feed endpoints.

    - requires runtime network authorization (authorize_network)
    - ignores ambient proxy environment (trust_env=False)
    - raises FeedFetchError on denial/failure (caller records explicit status)
    """
    try:
        authorize_network(url)
    except AuthorizationDenied as exc:
        _log.warning("feed.denied", "feed egress denied by policy",
                     {"url": url, "reason": str(exc)})
        raise FeedFetchError(f"denied:{exc}") from exc
    session = requests.Session()
    session.trust_env = False
    try:
        resp = session.get(url, params=params, timeout=timeout)
        resp.raise_for_status()
        return resp
    except requests.RequestException as exc:
        _log.warning("feed.fetch_failed", "feed fetch failed",
                     {"url": url, "error_class": type(exc).__name__})
        raise FeedFetchError(type(exc).__name__) from exc
    finally:
        session.close()


def _cache_path(name):
    """S7-B08: feed cache keys are derived from fingerprint input.

    Reduce the key to a flat slug before joining it to the cache directory so a
    crafted product/version cannot introduce path separators or dot segments.
    """
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", str(name)).strip("._")[:128]
    if not safe or safe in (".", ".."):
        safe = "unnamed"
    return settings.PATHS["feeds_cache"] / f"{safe}.json"


def _cache_valid(name):
    path = _cache_path(name)
    if not path.exists():
        return None
    age = time.time() - path.stat().st_mtime
    if age > settings.FEED_CACHE_TTL:
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None


def _cache_write(name, data):
    # S8/S7-B06: feed cache writes go through the confined product-write boundary.
    write_text_confined(
        _cache_path(name), json.dumps(data, indent=2),
        roots=(settings.PATHS["feeds_cache"].resolve(strict=False),),
    )


def nvd_cves_for_product(product, version=None, max_results=50, force=False):
    cached = None if force else _cache_valid(f"nvd_{product}_{version or 'any'}")
    if cached is not None:
        return cached

    params = {"keywordSearch": product, "resultsPerPage": max_results}
    if version:
        params["keywordSearch"] = f"{product} {version}"
    params["keywordExactMatch"] = True

    out = []
    try:
        resp = _authorized_get(settings.NVD_API, timeout=30, params=params)
        data = resp.json()
        for vuln in data.get("vulnerabilities", []):
            cve = vuln.get("cve", {})
            descriptions = cve.get("descriptions", [])
            desc = next((d["value"] for d in descriptions if d.get("lang") == "en"), "")
            metrics = cve.get("metrics", {})
            score = _extract_cvss(metrics)
            out.append({
                "id": cve.get("id"),
                "published": cve.get("published"),
                "description": desc[:400],
                "cvss_score": score,
                "source": "NVD",
            })
        _cache_write(f"nvd_{product}_{version or 'any'}", out)
    except (FeedFetchError, ValueError, KeyError, json.JSONDecodeError) as exc:
        _log.warning("feed.nvd_unavailable", "NVD feed unavailable",
                     {"product": product, "version": version or "any",
                      "error_class": type(exc).__name__})
    return out


def _extract_cvss(metrics):
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            node = metrics[key][0]
            return node.get("cvssData", {}).get("baseScore")
    return None


def known_exploited_vulnerabilities(force=False):
    cached = None if force else _cache_valid("kev")
    if cached is not None:
        return cached

    vulns = []
    try:
        resp = _authorized_get(settings.KEV_URL, timeout=30)
        for item in resp.json().get("vulnerabilities", []):
            vulns.append({
                "id": item.get("cveID"),
                "vendor": item.get("vendorProject"),
                "product": item.get("product"),
                "name": item.get("vulnerabilityName"),
                "date": item.get("dateAdded"),
                "source": "CISA-KEV",
            })
        _cache_write("kev", vulns)
    except (FeedFetchError, ValueError, KeyError, json.JSONDecodeError) as exc:
        _log.warning("feed.kev_unavailable", "KEV feed unavailable",
                     {"error_class": type(exc).__name__})
    return vulns


def _feed_bundle(name, items, source, now=None):
    """A cache-backed feed observation: provenance + freshness (+ trust caller-side)."""
    now_epoch = int(now or time.time())
    path = _cache_path(name)
    mtime = path.stat().st_mtime if path.exists() else None
    fresh = mtime is not None and (now_epoch - int(mtime)) <= settings.FEED_CACHE_TTL
    return {
        "source": source,
        "fetched_at_utc": _iso_utc(mtime),
        "fresh": fresh,
        "stale": mtime is not None and not fresh,
        "ttl_seconds": settings.FEED_CACHE_TTL,
        "cache_mtime_epoch": int(mtime) if mtime is not None else None,
        "items": items,
    }


def _iso_utc(epoch):
    if not epoch:
        return None
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat()


def feed_context(products, *, now=None):
    """Deterministic, cache-backed external-intelligence context for a session.

    Phase 11 (TRUTH-3, XDOM-011, Atlas §5): external feeds are CONTEXT that
    carries provenance + freshness + trust — they are never injected into the
    findings list. ``enrich_with_feeds`` renders this same data only through the
    CAP-EXV-CTI hypothesis surface (see below).
    """
    kev = {v["id"] for v in known_exploited_vulnerabilities()}
    nvd = {}
    for prod in products or []:
        key = f"nvd_{prod.get('product')}_{prod.get('version') or 'any'}"
        nvd[key] = _feed_bundle(
            key,
            nvd_cves_for_product(prod.get("product"), prod.get("version")),
            "NVD",
            now=now,
        )
    return {
        "products": list(products or []),
        "kev": _feed_bundle("kev", list(kev), "CISA-KEV", now=now),
        "nvd": nvd,
        "kev_set": sorted(kev),
    }


def enrich_with_feeds(findings, products):
    """Legacy adapter — DOCTRINE, Phase 11 (TRUTH-3, XDOM-011).

    External intelligence NEVER auto-promotes into a local confirmed finding.
    Feed context (NVD/CISA-KEV) is rendered only by the CAP-EXV-CTI
    continuous-intelligence surface as CTI-namespace relevance hypotheses with
    provenance + freshness + trust; the legacy findings list is returned
    UNCHANGED (no KEV CVE injection based on product fingerprint alone).
    """
    return list(findings)


def enrichment_with_feeds(findings, products, *, now=None):
    """Qualified enrichment for the Intelligence pillar (additive).

    Returns the findings list unchanged plus resolved indicators and
    correlated/inferred relationships. Nothing here is promoted to a finding;
    every relationship carries source attribution, freshness and confidence.
    """
    from aegis.intel import enrichment
    return enrichment.enrich_findings(findings, feed_context(products, now=now))

