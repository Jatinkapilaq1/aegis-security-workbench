"""Tests for Final Ascent passive assessment expansion & reporting CWE/confidence/FP notes."""
from aegis.intel import passive
from aegis.reporting import report as report_mod


class _FakeResp:
    def __init__(self, status_code=200, headers=None, body=b"", url="https://example.test/"):
        self.status_code = status_code
        self.headers = headers or {"Content-Type": "text/html"}
        self.content = body
        self.text = body.decode("utf-8", errors="replace")
        self.url = url


def test_passive_cors_csp_cookie_prefix_cache_html_and_api_exposure(monkeypatch):
    root_html = (
        b"<html><head>"
        b'<script src="http://cdn.insecure.example/app.js"></script>'
        b'<script src="https://cdn.thirdparty.example/lib.js"></script>'
        b"</head><body>ok</body></html>"
    )
    root = _FakeResp(
        status_code=200,
        headers={
            "Content-Type": "text/html",
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Credentials": "true",
            "Content-Security-Policy": "default-src 'self' 'unsafe-inline'",
            "Set-Cookie": "__Host-sid=secretval123; Domain=example.test; Path=/app",
        },
        body=root_html,
    )
    openapi = _FakeResp(
        status_code=200,
        headers={"Content-Type": "application/json"},
        body=b'{"openapi": "3.0.3", "paths": {}}',
    )
    actuator_env = _FakeResp(
        status_code=200,
        headers={"Content-Type": "application/json"},
        body=b'{"propertySources": []}',
    )
    metrics = _FakeResp(
        status_code=200,
        headers={"Content-Type": "text/plain"},
        body=b"# HELP process_cpu_seconds_total CPU usage\n",
    )

    def fake_fetch(url):
        if url == "https://example.test/":
            return root
        if url == "https://example.test/openapi.json":
            return openapi
        if url == "https://example.test/actuator/env":
            return actuator_env
        if url == "https://example.test/metrics":
            return metrics
        return _FakeResp(status_code=404)

    monkeypatch.setattr(passive, "_fetch", fake_fetch)
    monkeypatch.setattr(passive.ui, "emit_data", lambda *a, **kw: None)

    findings, _ = passive.checks("https://example.test/")
    by_id = {f["template_id"]: f for f in findings}

    assert "cors-wildcard-creds" in by_id
    assert by_id["cors-wildcard-creds"]["cwe"] == "CWE-942"
    assert by_id["cors-wildcard-creds"]["confidence"] == "high"
    assert by_id["cors-wildcard-creds"]["false_positive_notes"]

    assert "csp-unsafe-directives" in by_id
    assert "csp-missing-frame-ancestors" in by_id
    assert "cc-cookie-cacheable" in by_id
    assert "ck-__Host-sid-host-prefix" in by_id
    assert "secretval123" not in by_id["ck-__Host-sid-host-prefix"]["evidence"]
    assert "cookie_value=withheld" in by_id["ck-__Host-sid-host-prefix"]["evidence"]

    assert "html-mixed-script" in by_id
    assert "html-missing-sri" in by_id
    assert "exp-openapi" in by_id
    assert "exp-actuator-env" in by_id
    assert "exp-metrics" in by_id

    for item in findings:
        assert item["exploited"] is False
        assert item.get("cwe")
        assert item.get("owasp")
        assert item.get("confidence")


def test_report_cwe_helper_honors_explicit_taxonomy():
    cwe, label = report_mod._cwe({
        "template_id": "cors-wildcard-creds",
        "name": "CORS wildcard combined with credentials",
        "cwe": "CWE-942",
        "tags": ["cors"],
    })
    assert cwe == "CWE-942"
    assert "Cross-domain" in label
