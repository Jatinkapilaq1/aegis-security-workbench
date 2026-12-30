"""Opt-in actual-binary WP-03 checks using loopback fixtures only.

Run with AEGIS_RUN_LOCAL_ENGINE_ASSURANCE=1. No public target, external DNS name,
cloud service, or system hosts-file modification is used. The resolver-divergence
case pins `localhost` to 127.0.0.2 while the OS's normal localhost route is 127.0.0.1.
"""
import os
import json
import socket
import socketserver
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from config import settings
from aegis.intel import engines
from aegis.security import execution as exec_control


def _require_opt_in():
    if os.getenv("AEGIS_RUN_LOCAL_ENGINE_ASSURANCE") != "1":
        pytest.skip("set AEGIS_RUN_LOCAL_ENGINE_ASSURANCE=1 for actual local binaries")
    missing = [name for name in ("httpx", "ffuf", "sqlmap")
               if not settings.PATHS.get(name) or not Path(settings.PATHS[name]).exists()]
    if missing:
        pytest.skip("local binaries unavailable: " + ", ".join(missing))


class _FixtureHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = urlsplit(self.path).path
        self.server.hits.append((path, self.headers.get("Host")))
        if path == "/redirect":
            self.send_response(302)
            self.send_header("Location", self.server.redirect_to)
            self.end_headers()
            return
        body = b"constant inert AEGIS fixture"
        status = 200 if path in ("/", "/probe", "/known") else 404
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


def _server(ip, port=0):
    server = ThreadingHTTPServer((ip, port), _FixtureHandler)
    server.hits = []
    server.redirect_to = ""
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _close(*servers):
    for server in servers:
        server.shutdown()
        server.server_close()


class _DnsHandler(socketserver.BaseRequestHandler):
    def handle(self):
        packet, sock = self.request
        if len(packet) < 17:
            return
        offset = 12
        while offset < len(packet) and packet[offset] != 0:
            offset += packet[offset] + 1
        question_end = offset + 5
        if question_end > len(packet):
            return
        qtype = int.from_bytes(packet[offset + 1:offset + 3], "big")
        self.server.qtypes.append(qtype)
        # Answer only A queries. AAAA receives a well-formed empty response.
        flags = b"\x81\x80"
        answer_count = b"\x00\x01" if qtype == 1 else b"\x00\x00"
        header = packet[:2] + flags + b"\x00\x01" + answer_count + b"\x00\x00\x00\x00"
        question = packet[12:question_end]
        answer = b""
        if qtype == 1:
            answer = (b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04"
                      + bytes(map(int, self.server.answer_ip.split("."))))
        sock.sendto(header + question + answer, self.client_address)


def _dns_server(answer_ip):
    server = socketserver.ThreadingUDPServer(("127.0.0.1", 0), _DnsHandler)
    server.answer_ip = answer_ip
    server.qtypes = []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _trace_proxy(monkeypatch):
    original = exec_control.TargetProxyGuard
    telemetry = []

    class TracedProxy:
        def __init__(self, *args, **kwargs):
            self.real = original(*args, **kwargs)

        def __enter__(self):
            self.real.__enter__()
            return self

        def __exit__(self, *args):
            try:
                return self.real.__exit__(*args)
            finally:
                telemetry.append({"allowed": self.real.allowed_destinations,
                                  "denials": self.real.denials})

        @property
        def proxy_url(self):
            return self.real.proxy_url

        def env(self):
            return self.real.env()

    monkeypatch.setattr(exec_control, "TargetProxyGuard", TracedProxy)
    return telemetry


def _trace_process(monkeypatch):
    """Capture actual child exit/stdout/stderr when opt-in diagnostics are requested."""
    original = subprocess.run
    records = []

    def traced_run(cmd, *args, **kwargs):
        entry = {
            "argv": [str(item) for item in cmd],
            "cwd": str(kwargs.get("cwd")),
            "proxy_env": {key: value for key, value in (kwargs.get("env") or {}).items()
                          if "proxy" in key.lower()},
            "started_at_epoch": time.time(),
        }
        try:
            result = original(cmd, *args, **kwargs)
            entry.update({"exit_code": result.returncode,
                          "stdout": (result.stdout or "")[:4000],
                          "stderr": (result.stderr or "")[:4000]})
            return result
        except Exception as exc:
            entry["exception"] = f"{type(exc).__name__}: {exc}"
            raise
        finally:
            records.append(entry)

    monkeypatch.setattr(engines.subprocess, "run", traced_run)
    return records


def _save_diagnostic(case, *, processes, telemetry, servers, result=None,
                     engine_snapshots=None, error=None):
    output_dir = os.getenv("AEGIS_WP03_DIAG_DIR")
    if not output_dir:
        return
    try:
        os.makedirs(output_dir, exist_ok=True)
        resolver = socket.getaddrinfo("localhost", None, type=socket.SOCK_STREAM)
        os_result = sorted({item[4][0] for item in resolver})
    except Exception as exc:
        os_result = [f"{type(exc).__name__}: {exc}"]
    record = {
        "case": case,
        "captured_at_epoch": time.time(),
        "os_localhost_resolution": os_result,
        "processes": processes,
        "proxy": telemetry,
        "fixture_requests": [server.hits for server in servers],
        "engine_snapshots": engine_snapshots or {},
        "engine_result": result,
        "test_error": error,
    }
    safe_name = case.replace("/", "_").replace(" ", "_")
    with open(os.path.join(output_dir, safe_name + ".json"), "w", encoding="utf-8") as handle:
        json.dump(record, handle, indent=2, sort_keys=True)


def _configure(monkeypatch, tmp_path, target_allowlist):
    monkeypatch.setattr(settings, "ALLOWED_TARGETS", [target_allowlist])
    monkeypatch.setattr(settings, "EXECUTION_ISOLATION_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "SCAN_WORKDIR", tmp_path / "scan")
    wordlists = tmp_path / "wordlists"
    wordlists.mkdir()
    (wordlists / "webcommon.txt").write_text("known\n", encoding="utf-8")
    monkeypatch.setitem(settings.PATHS, "wordlists", wordlists)


def test_actual_engines_use_the_pinned_ip_after_resolver_divergence(
        monkeypatch, tmp_path):
    _require_opt_in()
    pinned_server = _server("127.0.0.2")
    decoy_server = _server("127.0.0.1", pinned_server.server_address[1])
    port = pinned_server.server_address[1]
    _configure(monkeypatch, tmp_path, f"localhost:{port}")
    telemetry = _trace_proxy(monkeypatch)
    processes = _trace_process(monkeypatch)
    real_authorize = exec_control.authorize_engine_targets

    def authorize_with_changed_resolver(urls):
        # This is AEGIS's authorization-time DNS answer. Ordinary OS resolution for
        # localhost continues to point at the decoy; the child must use the proxy pin.
        return real_authorize(
            urls, enforced=True, resolver=lambda _host: ["127.0.0.2"])

    monkeypatch.setattr(exec_control, "authorize_engine_targets",
                        authorize_with_changed_resolver)
    result = {}
    snapshots = {}
    error = None
    try:
        httpx = engines.probe_urls(
            [f"http://localhost:{port}/probe"], sid="wp03-divergence-httpx")
        result["httpx"] = httpx
        snapshots["httpx"] = {"proxy": telemetry[-1],
                               "fixture_requests": [list(pinned_server.hits),
                                                    list(decoy_server.hits)]}
        httpx_ok = bool(httpx and pinned_server.hits and not decoy_server.hits
                        and telemetry[-1]["allowed"]
                        and all(item[2] == "127.0.0.2"
                                for item in telemetry[-1]["allowed"]))

        telemetry.clear()
        pinned_server.hits.clear()
        ffuf = engines.discover_content(
            f"http://localhost:{port}", sid="wp03-divergence-ffuf")
        result["ffuf"] = ffuf
        snapshots["ffuf"] = {"proxy": telemetry[-1],
                              "fixture_requests": [list(pinned_server.hits),
                                                   list(decoy_server.hits)]}
        ffuf_ok = bool(any(row["url"].endswith("/known") for row in ffuf)
                       and pinned_server.hits and not decoy_server.hits
                       and telemetry[-1]["allowed"]
                       and all(item[2] == "127.0.0.2"
                               for item in telemetry[-1]["allowed"]))

        telemetry.clear()
        pinned_server.hits.clear()
        sqlmap = engines.run_sqlmap(
            [f"http://localhost:{port}/?id=1"], sid="wp03-divergence-sqlmap")
        result["sqlmap"] = sqlmap
        snapshots["sqlmap"] = {"proxy": telemetry[-1],
                                "fixture_requests": [list(pinned_server.hits),
                                                     list(decoy_server.hits)]}
        sqlmap_ok = bool(sqlmap == [] and pinned_server.hits and not decoy_server.hits
                         and telemetry[-1]["allowed"]
                         and all(item[2] == "127.0.0.2"
                                 for item in telemetry[-1]["allowed"])
                         and telemetry[-1]["denials"] == ())
        assert {"httpx": httpx_ok, "ffuf": ffuf_ok, "sqlmap": sqlmap_ok} == {
            "httpx": True, "ffuf": True, "sqlmap": True}
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"
        raise
    finally:
        _save_diagnostic("resolver_divergence", processes=processes,
                         telemetry=telemetry,
                         servers=[pinned_server, decoy_server], result=result,
                         engine_snapshots=snapshots, error=error)
        _close(pinned_server, decoy_server)


def test_actual_engines_do_not_reach_an_unauthorized_redirect_target(
        monkeypatch, tmp_path):
    _require_opt_in()
    primary = _server("127.0.0.1")
    unauthorized = _server("127.0.0.2")
    primary.redirect_to = (
        f"http://127.0.0.2:{unauthorized.server_address[1]}/unauthorized")
    port = primary.server_address[1]
    _configure(monkeypatch, tmp_path, f"localhost:{port}")
    (settings.PATHS["wordlists"] / "webcommon.txt").write_text(
        "redirect\n", encoding="utf-8")
    telemetry = _trace_proxy(monkeypatch)
    processes = _trace_process(monkeypatch)
    real_authorize = exec_control.authorize_engine_targets
    monkeypatch.setattr(
        exec_control, "authorize_engine_targets",
        lambda urls: real_authorize(
            urls, enforced=True, resolver=lambda _host: ["127.0.0.1"]))
    result = {}
    snapshots = {}
    error = None
    try:
        httpx = engines.probe_urls(
            [f"http://localhost:{port}/redirect"], sid="wp03-redirect-httpx")
        result["httpx"] = httpx
        snapshots["httpx"] = {"proxy": telemetry[-1],
                               "fixture_requests": [list(primary.hits),
                                                    list(unauthorized.hits)]}
        httpx_ok = bool(httpx and httpx[0]["status"] == 302
                        and not unauthorized.hits and telemetry[-1]["denials"] == ())

        telemetry.clear()
        primary.hits.clear()
        ffuf = engines.discover_content(
            f"http://localhost:{port}", sid="wp03-redirect-ffuf")
        result["ffuf"] = ffuf
        snapshots["ffuf"] = {"proxy": telemetry[-1],
                              "fixture_requests": [list(primary.hits),
                                                   list(unauthorized.hits)]}
        ffuf_ok = bool(any(row["status"] == 302 for row in ffuf)
                       and not unauthorized.hits and telemetry[-1]["denials"] == ())

        telemetry.clear()
        primary.hits.clear()
        sqlmap = engines.run_sqlmap(
            [f"http://localhost:{port}/redirect?id=1"], sid="wp03-redirect-sqlmap")
        result["sqlmap"] = sqlmap
        snapshots["sqlmap"] = {"proxy": telemetry[-1],
                                "fixture_requests": [list(primary.hits),
                                                     list(unauthorized.hits)]}
        sqlmap_ok = bool(sqlmap == [] and not unauthorized.hits and telemetry[-1]["denials"]
                         and all(item[0] == "destination is not authorized"
                                 for item in telemetry[-1]["denials"]))
        assert {"httpx": httpx_ok, "ffuf": ffuf_ok, "sqlmap": sqlmap_ok} == {
            "httpx": True, "ffuf": True, "sqlmap": True}
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"
        raise
    finally:
        _save_diagnostic("unauthorized_redirect", processes=processes,
                         telemetry=telemetry, servers=[primary, unauthorized],
                         result=result, engine_snapshots=snapshots, error=error)
        _close(primary, unauthorized)


def test_actual_httpx_binary_with_explicit_controlled_resolver(
        monkeypatch, tmp_path):
    """Diagnostic: determine whether -resolvers bypasses the Windows startup failure."""
    _require_opt_in()
    pinned_server = _server("127.0.0.2")
    decoy_server = _server("127.0.0.1", pinned_server.server_address[1])
    dns = _dns_server("127.0.0.2")
    port = pinned_server.server_address[1]
    _configure(monkeypatch, tmp_path, f"localhost:{port}")
    telemetry = _trace_proxy(monkeypatch)
    processes = _trace_process(monkeypatch)
    real_authorize = exec_control.authorize_engine_targets
    monkeypatch.setattr(
        exec_control, "authorize_engine_targets",
        lambda urls: real_authorize(
            urls, enforced=True, resolver=lambda _host: ["127.0.0.2"]))
    real_run = engines._run

    def run_with_explicit_resolver(cmd, *args, **kwargs):
        if Path(cmd[0]).name.lower() == "httpx.exe":
            cmd = list(cmd) + ["-resolvers", f"{dns.server_address[0]}:{dns.server_address[1]}"]
        return real_run(cmd, *args, **kwargs)

    monkeypatch.setattr(engines, "_run", run_with_explicit_resolver)
    result = {}
    snapshots = {}
    error = None
    try:
        result["httpx"] = engines.probe_urls(
            [f"http://localhost:{port}/probe"], sid="wp03-explicit-dns-httpx")
        snapshots["httpx"] = {"proxy": telemetry[-1],
                               "fixture_requests": [list(pinned_server.hits),
                                                    list(decoy_server.hits)]}
        assert result["httpx"] and pinned_server.hits and not decoy_server.hits
        assert telemetry[-1]["allowed"]
        assert all(item[2] == "127.0.0.2" for item in telemetry[-1]["allowed"])
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"
        raise
    finally:
        _save_diagnostic("httpx_explicit_resolver", processes=processes,
                         telemetry=telemetry, servers=[pinned_server, decoy_server],
                         result={**result, "dns_query_types": dns.qtypes},
                         engine_snapshots=snapshots, error=error)
        _close(pinned_server, decoy_server, dns)
