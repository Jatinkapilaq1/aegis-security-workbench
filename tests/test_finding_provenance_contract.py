import json
from types import SimpleNamespace

from aegis.intel.deepscan import _finding, _response_evidence
from aegis.intel.engines import normalize_finding


def test_deepscan_evidence_is_derived_from_response_and_unverified():
    response = SimpleNamespace(
        status_code=200,
        url="http://127.0.0.1/probe?id=1",
        text="<p>admin first name</p>",
    )
    evidence = _response_evidence(response, ("admin", "sql syntax"))
    finding = _finding("test", "Test", "high", "observation", response.url,
                       ["test"], evidence=evidence)
    assert "HTTP 200" in finding["evidence"]
    assert "matched_indicators=['admin']" in finding["evidence"]
    assert "response_excerpt='<p>admin first name</p>'" in finding["evidence"]
    assert finding["verification_status"] == "unverified"
    assert finding["exploited"] is False


def test_nuclei_url_is_metadata_not_the_entire_evidence_record():
    normalized = normalize_finding({
        "template-id": "fixture-check",
        "matched-at": "http://127.0.0.1/",
        "matcher-name": "fixture-marker",
        "type": "http",
        "info": {"name": "Fixture marker", "severity": "info"},
    })
    evidence = json.loads(normalized["evidence"])
    assert evidence["matcher-name"] == "fixture-marker"
    assert evidence["template-id"] == "fixture-check"
    assert normalized["verification_status"] == "unverified"
