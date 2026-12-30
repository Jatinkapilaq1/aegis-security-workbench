"""WP-03 DNS residual closure - local loopback pinned proxy verification.

These tests use only 127.0.0.1 sockets and injected authorizers. No external target,
live scan, or real engine binary is used. They prove that the proxy connects to the
authorized IP rather than re-resolving the hostname, preserves the original Host in an
absolute-form request, and denies destinations that were not authorized.
"""
import socket
import threading

import pytest

from config import settings
from aegis.security import execution as ec


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def _echo_server():
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    listener.settimeout(0.25)
    port = listener.getsockname()[1]
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            conn.settimeout(2.0)
            try:
                while not stop.is_set():
                    data = conn.recv(4096)
                    if not data:
                        break
                    conn.sendall(data)
            except OSError:
                pass
            finally:
                conn.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    return port, stop, listener, thread


class _Echo:
    def __init__(self):
        self.port, self.stop, self.listener, self.thread = _echo_server()

    def close(self):
        self.stop.set()
        try:
            self.listener.close()
        except OSError:
            pass
        self.thread.join(timeout=2)


def _connect(proxy):
    client = socket.create_connection((proxy.host, proxy.port), timeout=5)
    client.settimeout(5)
    return client


def _read_headers(client):
    data = bytearray()
    while b"\r\n\r\n" not in data:
        chunk = client.recv(4096)
        if not chunk:
            break
        data.extend(chunk)
    return bytes(data)


def _safe_settings(monkeypatch, *allowed):
    monkeypatch.setattr(settings, "TARGET_PROXY", None)
    monkeypatch.setattr(settings, "TARGET_TLS_INSECURE_EXPLICIT", False)
    monkeypatch.setattr(settings, "TARGET_CA_BUNDLE", None)
    monkeypatch.setattr(settings, "EXECUTION_ISOLATION_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "ALLOWED_TARGETS", list(allowed))


def test_proxy_env_is_loopback_only():
    with ec.TargetProxyGuard() as proxy:
        env = proxy.env()
        assert proxy.proxy_url.startswith("http://127.0.0.1:")
        for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
                    "http_proxy", "https_proxy", "all_proxy"):
            assert env[key] == proxy.proxy_url
        assert env["NO_PROXY"] == ""
        assert env["no_proxy"] == ""


def test_connect_is_pinned_to_authorized_ip(monkeypatch):
    _safe_settings(monkeypatch)
    echo = _Echo()
    try:
        url = f"http://127.0.0.1:{echo.port}/"
        monkeypatch.setattr(settings, "ALLOWED_TARGETS", [f"127.0.0.1:{echo.port}"])
        pinned = ec.resolve_and_pin(url, enforced=True)
        assert pinned.resolved_ip == "127.0.0.1"

        with ec.TargetProxyGuard([pinned], enforced=True) as proxy:
            client = _connect(proxy)
            try:
                client.sendall(
                    f"CONNECT 127.0.0.1:{echo.port} HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{echo.port}\r\n\r\n".encode("ascii"))
                response = _read_headers(client)
                assert response.startswith(b"HTTP/1.1 200 ")
                client.sendall(b"PINNED-PAYLOAD")
                assert client.recv(4096) == b"PINNED-PAYLOAD"
                assert proxy.allowed_destinations == (
                    ("127.0.0.1", echo.port, "127.0.0.1"),)
                assert proxy.denials == ()
            finally:
                client.close()
    finally:
        echo.close()


def test_unauthorized_connect_is_denied(monkeypatch):
    _safe_settings(monkeypatch)
    echo = _Echo()
    try:
        monkeypatch.setattr(settings, "ALLOWED_TARGETS", [])
        with ec.TargetProxyGuard(enforced=True) as proxy:
            client = _connect(proxy)
            try:
                client.sendall(
                    f"CONNECT 127.0.0.1:{echo.port} HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{echo.port}\r\n\r\n".encode("ascii"))
                response = _read_headers(client)
                assert response.startswith(b"HTTP/1.1 403 ")
                assert proxy.denials
            finally:
                client.close()
    finally:
        echo.close()


def test_injected_authorizer_prevents_dns_rebinding():
    echo = _Echo()
    try:
        # The proxy is never given a resolver for this host. The only IP it can use
        # is the pre-authorized one, so a later DNS change cannot redirect the hop.
        with ec.TargetProxyGuard(
                authorizer=lambda host, port, scheme: "127.0.0.1") as proxy:
            client = _connect(proxy)
            try:
                client.sendall(
                    f"CONNECT rebind.example:{echo.port} HTTP/1.1\r\n"
                    f"Host: rebind.example:{echo.port}\r\n\r\n".encode("ascii"))
                assert _read_headers(client).startswith(b"HTTP/1.1 200 ")
                client.sendall(b"NO-REBIND")
                assert client.recv(4096) == b"NO-REBIND"
                assert proxy.allowed_destinations == (
                    ("rebind.example", echo.port, "127.0.0.1"),)
            finally:
                client.close()
    finally:
        echo.close()


def test_absolute_http_request_preserves_original_host(monkeypatch):
    _safe_settings(monkeypatch)
    echo = _Echo()
    try:
        monkeypatch.setattr(settings, "ALLOWED_TARGETS", [f"127.0.0.1:{echo.port}"])
        pinned = ec.resolve_and_pin(f"http://127.0.0.1:{echo.port}/", enforced=True)
        with ec.TargetProxyGuard([pinned], enforced=True) as proxy:
            client = _connect(proxy)
            try:
                request = (
                    f"GET http://127.0.0.1:{echo.port}/probe HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{echo.port}\r\n"
                    "Connection: close\r\n\r\n").encode("ascii")
                client.sendall(request)
                response = client.recv(4096)
                assert b"GET http://127.0.0.1:" in response
                assert b"/probe HTTP/1.1" in response
                assert b"Host: 127.0.0.1:" in response
            finally:
                client.close()
    finally:
        echo.close()


def test_dynamic_authorization_covers_new_redirect_destination(monkeypatch):
    _safe_settings(monkeypatch)
    first, second = _Echo(), _Echo()
    try:
        monkeypatch.setattr(settings, "ALLOWED_TARGETS", [
            f"127.0.0.1:{first.port}", f"127.0.0.1:{second.port}"])
        pinned = ec.resolve_and_pin(
            f"http://127.0.0.1:{first.port}/", enforced=True)
        with ec.TargetProxyGuard([pinned], enforced=True) as proxy:
            client = _connect(proxy)
            try:
                # This destination was not in the seeded set: the proxy must authorize
                # it through resolve_and_pin before connecting.
                client.sendall(
                    f"CONNECT 127.0.0.1:{second.port} HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{second.port}\r\n\r\n".encode("ascii"))
                assert _read_headers(client).startswith(b"HTTP/1.1 200 ")
                client.sendall(b"REDIRECT-HOP")
                assert client.recv(4096) == b"REDIRECT-HOP"
                assert ("127.0.0.1", second.port, "127.0.0.1") in \
                    proxy.allowed_destinations
            finally:
                client.close()
    finally:
        first.close()
        second.close()


def test_proxy_listener_is_closed_on_context_exit():
    with ec.TargetProxyGuard() as proxy:
        host, port = proxy.host, proxy.port
    with pytest.raises(OSError):
        socket.create_connection((host, port), timeout=1)
