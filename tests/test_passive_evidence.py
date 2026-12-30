from datetime import datetime

from aegis.intel import passive


class _Response:
    def __init__(self, status_code=200, headers=None, body=b""):
        self.status_code = status_code
        self.headers = headers or {"Content-Type": "text/html", "Server": "fixture"}
        self.content = body
        self.text = body.decode("utf-8", errors="replace")
        self.url = "http://127.0.0.1:18180/"


def test_passive_header_and_http_observations_have_unverified_evidence(monkeypatch):
    root = _Response()
    missing = _Response(status_code=404)
    statuses = []
    monkeypatch.setattr(
        passive, "_fetch", lambda url: root if url.endswith("/") and "." not in url.rsplit("/", 1)[-1]
        else missing)
    monkeypatch.setattr(passive.ui, "emit_data", lambda kind, payload: statuses.append((kind, payload)))

    findings, _observations = passive.checks("http://127.0.0.1:18180/")

    assert len(findings) == 7
    for finding in findings:
        raw = finding["evidence"]
        assert raw.startswith("evidence_kind=parsed_http_response_metadata")
        assert "source=AEGIS Passive" in raw
        assert "collected_at=" in raw
        assert "verification_state=unverified" in raw
        assert "response_status=200" in raw
        datetime.fromisoformat(raw.split("collected_at=", 1)[1].splitlines()[0].replace("Z", "+00:00"))
    assert any("header=strict-transport-security; present=false" in f["evidence"]
               for f in findings)
    http = next(f for f in findings if f["template_id"] == "tls-absent")
    assert http["name"] == "Plain HTTP endpoint observed (HTTPS not tested)"
    assert any(kind == "engines" and payload == {"AEGIS Passive": "completed"}
               for kind, payload in statuses)


def test_passive_cookie_evidence_redacts_cookie_value(monkeypatch):
    root = _Response(headers={
        "content-type": "text/html",
        "set-cookie": "session_id=supersecret-cookie-value; HttpOnly",
    })
    monkeypatch.setattr(
        passive, "_fetch", lambda url: root if url.endswith("/") else _Response(404))
    monkeypatch.setattr(passive.ui, "emit_data", lambda *_args: None)

    findings, _ = passive.checks("http://127.0.0.1:18180/")
    cookie_findings = [f for f in findings if f["template_id"].startswith("ck-")]

    assert cookie_findings
    assert all("supersecret-cookie-value" not in f["evidence"] for f in cookie_findings)
    assert all("cookie_value=withheld" in f["evidence"] for f in cookie_findings)
