"""P4 AEGIS Intelligence: provenance, freshness, qualification and correlation.

Pure synthetic feed context; no network calls and no product store access.
"""
from aegis.intel import enrichment
from aegis.intel import feeds


def _ctx(*, fresh=True, nvd_items=None, kev_items=None, products=None):
    return {
        "products": products or [{"product": "nginx", "version": "1.2"}],
        "kev": {
            "source": "CISA-KEV", "fresh": fresh, "stale": not fresh,
            "fetched_at_utc": "2026-11-17T00:00:00+00:00",
            "items": kev_items if kev_items is not None else [
                {"id": "CVE-2026-1111", "vendor": "Acme", "product": "nginx",
                 "name": "Known exploited nginx flaw", "source": "CISA-KEV"},
            ],
        },
        "nvd": {
            "nvd_nginx_1.2": {
                "source": "NVD", "fresh": fresh, "stale": not fresh,
                "fetched_at_utc": "2026-11-17T00:00:00+00:00",
                "items": nvd_items if nvd_items is not None else [
                    {"id": "CVE-2026-1111", "description": "nginx issue",
                     "cvss_score": 8.1, "source": "NVD"},
                    {"id": "CVE-2026-2222", "description": "other nginx issue",
                     "cvss_score": 5.0, "source": "NVD"},
                ],
            },
        },
    }


def test_indicator_resolution_merges_sources_with_provenance():
    indicators = {i["indicator"]: i for i in enrichment.resolve_indicators(_ctx())}

    merged = indicators["CVE-2026-1111"]
    assert merged["sources"] == ["CISA-KEV", "NVD"]
    assert merged["known_exploited"] is True
    assert merged["cvss_score"] == 8.1
    assert merged["freshness"] == "confirmed-source"
    assert merged["qualification"] == "confirmed-source"
    assert merged["confidence"] > 0.5
    assert merged["first_seen"] and merged["last_seen"]
    assert merged["never_a_finding"] is True
    # A single-source NVD indicator is still a confirmed source record, not a finding.
    assert indicators["CVE-2026-2222"]["known_exploited"] is False
    assert indicators["CVE-2026-2222"]["never_a_finding"] is True


def test_stale_intelligence_is_qualified_and_discounted():
    fresh = {i["indicator"]: i for i in enrichment.resolve_indicators(_ctx(fresh=True))}
    stale = {i["indicator"]: i for i in enrichment.resolve_indicators(_ctx(fresh=False))}

    assert stale["CVE-2026-1111"]["freshness"] == "stale"
    assert stale["CVE-2026-1111"]["qualification"] == "stale"
    assert stale["CVE-2026-1111"]["confidence"] < fresh["CVE-2026-1111"]["confidence"]


def test_missing_intelligence_is_honestly_unavailable():
    assert enrichment.resolve_indicators({}) == []
    result = enrichment.enrich_findings([], {})
    assert result["indicators"] == [] and result["correlations"] == []
    assert result["summary"]["state"] == "unavailable"
    assert result["summary"]["never_a_finding"] is True


def test_correlation_is_correlated_or_inference_never_a_finding():
    findings = [
        {"name": "Known issue", "evidence": "observed CVE-2026-1111 banner",
         "matched_at": "http://t.test", "finding_ref": "finding:s1:0"},
        {"name": "nginx exposed", "evidence": "server header nginx/1.2",
         "matched_at": "http://t.test", "finding_ref": "finding:s1:1"},
    ]
    result = enrichment.enrich_findings(findings, _ctx())

    # Findings are returned unchanged - nothing is injected or promoted.
    assert result["findings"] == findings
    assert all("never_a_finding" not in f for f in result["findings"])

    exact = [c for c in result["correlations"]
             if c["finding_ref"] == "finding:s1:0"
             and c["relationship"] == "cve-in-finding"]
    assert exact and exact[0]["qualification"] == "correlated"
    assert exact[0]["indicator"] == "CVE-2026-1111"

    inferred = [c for c in result["correlations"]
                if c["finding_ref"] == "finding:s1:1"
                and c["relationship"] == "product-match"]
    assert inferred and all(c["qualification"] == "inference" for c in inferred)
    assert all(c["never_a_finding"] is True for c in result["correlations"])
    assert set(result["by_finding"]) == {"finding:s1:0", "finding:s1:1"}


def test_cve_normalization_and_deduplication():
    assert enrichment.normalize_cve("cve-2026-1111") == "CVE-2026-1111"
    assert enrichment.normalize_cve("not-a-cve") is None
    assert enrichment.cves_in_text(
        "CVE-2026-1111 and cve-2026-1111", "CVE-2026-2222") == [
        "CVE-2026-1111", "CVE-2026-2222"]


def test_legacy_adapter_never_promotes_feed_data():
    findings = [{"name": "local finding", "evidence": "observed"}]
    out = feeds.enrich_with_feeds(findings, [{"product": "nginx", "version": "1.2"}])
    assert out == findings
    assert len(out) == len(findings)
