"""WP-03 bounded real-engine validation against an authorized loopback fixture.

Only binaries already configured in settings are launched. No target outside
127.0.0.1 is contacted: every subprocess hop is forced through AEGIS's local
TargetProxyGuard, which is seeded with a single pinned loopback destination.
Nuclei is reported as unavailable when no approved binary is configured.
"""
import hashlib
import os
import shutil
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import pytest
import requests

from config import settings
from aegis.execution import ExecutionContext
from aegis.intel import engines
from aegis.security import execution as exec_control
from aegis.security import targets as target_auth


SID = "wp03-real-loopback"


class FixtureHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _send(self, code, body, content_type="text/html; charset=utf-8", headers=None):
        raw = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Server", "AEGIS-WP03-Fixture/1.0")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/redirect":
            self._send(302, "", headers={
                "Location": "http://169.254.169.254/latest/meta-data/"})
            return
        if path in ("/", "/index.html", "/robots.txt", "/admin", "/search"):
            title = "WP03 Loopback Fixture"
            self._send(200, f"<!doctype html><html><head><title>{title}</title>"
                            "</head><body><p>AEGIS deterministic fixture.</p>"
                            "</body></html>")
            return
        self._send(404, "<html><body>not found</body></html>")

    def log_message(self, *_args):
        pass


@pytest.fixture
def fixture():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    port = httpd.server_address[1]
    old = {
        "allowed_targets": settings.ALLOWED_TARGETS,
        "target_enforcement": settings.TARGET_ENFORCEMENT,
        "exec_enforcement": settings.EXECUTION_ISOLATION_ENFORCEMENT,
    }
    settings.ALLOWED_TARGETS = [f"127.0.0.1:{port}"]
    settings.TARGET_ENFORCEMENT = True
    settings.EXECUTION_ISOLATION_ENFORCEMENT = True
    engines.cleanup_scan_workdir(SID)
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        engines.cleanup_scan_workdir(SID)
        for key, value in old.items():
            if key == "allowed_targets":
                settings.ALLOWED_TARGETS = value
            elif key == "target_enforcement":
                settings.TARGET_ENFORCEMENT = value
            else:
                settings.EXECUTION_ISOLATION_ENFORCEMENT = value
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=3)


def _statuses(monkeypatch):
    seen = []
    real_emit = engines.ui.emit_data

    def capture(kind, payload):
        if kind == "engines":
            seen.append(dict(payload))
        real_emit(kind, payload)

    monkeypatch.setattr(engines.ui, "emit_data", capture)
    return seen


def _sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def test_configured_engine_binaries_have_stable_identities(fixture):
    expected = {
        "httpx": "4394cb153a76f60cff084e5887122e988f5b3e48a94c537e67784f46106e4bc5",
        "ffuf": "7236ae1544e2ec38590f451898914a9005108d56b98dc65362d13c9974641196",
        "sqlmap": "9d47cfe4ae1f98d42cfecdc089ea00f8add444498002f98705979930b76253a5",
    }
    for key, digest in expected.items():
        path = engines._tool(key)
        assert path and path.exists(), f"{key} is not configured"
        assert _sha256(path) == digest


def test_real_httpx_ffuf_sqlmap_execute_against_loopback_fixture(fixture, monkeypatch):
    seen = _statuses(monkeypatch)
    base = fixture

    httpx_records = engines.probe_urls([base], sid=SID)
    assert any(r.get("status") == 200 for r in httpx_records), httpx_records
    assert any(r.get("title") == "WP03 Loopback Fixture" for r in httpx_records), httpx_records
    assert {"httpx": "completed"} in seen

    found = engines.discover_content(base, sid=SID)
    assert any(str(r.get("url", "")).rstrip("/").endswith("/robots.txt")
               for r in found), found
    assert {"ffuf": "completed"} in seen

    sqlmap_findings = engines.run_sqlmap([f"{base}/search?id=1"], sid=SID)
    assert sqlmap_findings == [], sqlmap_findings
    assert {"sqlmap": "completed"} in seen


def test_proxy_guard_denies_unauthorized_redirect_destination(fixture):
    pinned = exec_control.authorize_engine_targets([fixture])
    with exec_control.TargetProxyGuard(pinned) as proxy:
        try:
            requests.get("http://169.254.169.254/latest/meta-data/",
                         proxies={"http": proxy.proxy_url, "https": proxy.proxy_url},
                         timeout=3)
        except requests.RequestException:
            pass
        assert proxy.denials
        assert any("not authorized" in reason for reason, _kind in proxy.denials)


def test_noncanonical_loopback_and_metadata_aliases_fail_closed(fixture):
    for url in ("http://2130706433/", "http://0x7f000001/",
                "http://169.254.169.254.nip.io/"):
        decision = target_auth.validate_target(url, enforced=True)
        assert decision["verdict"] == "deny", (url, decision)


def test_nuclei_is_reported_unavailable_not_executed(fixture, monkeypatch):
    seen = _statuses(monkeypatch)
    exe = engines._tool("nuclei")
    if exe is not None and exe.exists():
        pytest.skip("an approved Nuclei binary is configured; dedicated validation required")
    assert engines.run_nuclei_multi([fixture], sid=SID) == []
    assert {"Nuclei": "unavailable"} in seen


def test_active_cancel_request_terminates_and_reaps_engine_process(tmp_path):
    # A native, already-installed long-running process is used as the child so the
    # lifecycle assertion is about AEGIS process control, not an engine capability.
    exe = tmp_path / "httpx.exe"
    shutil.copy2(Path(os.environ.get("WINDIR", r"C:\Windows")) / "System32" / "ping.exe",
                 exe)
    ctx = ExecutionContext(session_id="wp03-cancel")

    def request_stop():
        time.sleep(0.4)
        ctx.cancel("WP-03 cancellation test")

    threading.Thread(target=request_stop, daemon=True).start()
    started = time.monotonic()
    result = engines._run([str(exe), "-n", "30", "127.0.0.1"], timeout=20,
                          cancel_event=ctx.cancellation_token)
    elapsed = time.monotonic() - started

    assert result is None
    assert elapsed < 5
    assert engines._LAST_RUN["httpx"].get("canceled") is True, engines._LAST_RUN.get("httpx")
