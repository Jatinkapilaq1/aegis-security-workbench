"""PR-SEC-05 Execution Isolation / TOCTOU Closure + WP-03 hardening.

docs/specs/execution_isolation_contract_v1.md. Wraps every engine invocation and every
Python HTTP call to ensure that the authorized IP is the connected IP. DNS is resolved
once at the gate via validate_target(); the engine connects to that validated IP, never
re-resolving the hostname.

WP-03 additions:
- TLS verification is on by default and cannot be disabled in production or in an
  enforced execution profile. A development-only opt-out is explicit and observable.
- A configured-but-unimplemented AEGIS_TARGET_PROXY is a fail-closed misconfiguration;
  an unset proxy remains the supported direct-connect posture.
- Redirects are followed only through per-hop reauthorization; implicit requests
  redirects are never allowed on the pinned path.
- Subprocess helpers validate list argv, allowlisted engine identity, minimal env and
  a cwd confined to the scan workdir.

Apple Rule: with EXECUTION_ISOLATION_ENFORCEMENT off (development default),
resolve_and_pin() proceeds for all targets (allowed=True). The code path runs but never
blocks; demo behavior is preserved. Hard fail-closed checks are reserved for actual
misconfiguration (TLS disabled in enforced/production, configured proxy, invalid argv).
"""
import contextlib
import ipaddress
import os
import socket
import threading
import warnings
from pathlib import Path
from urllib.parse import urljoin, urlsplit, urlunparse

import requests
import requests.adapters
import urllib3

from config import settings
from aegis.security.targets import TargetDenied, validate_target

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class ExecutionIsolationError(RuntimeError):
    """Fail-closed execution-configuration or process-launch error (WP-03)."""


_TRUTHY = ("1", "true", "yes", "on")
_PROXY_ENV_KEYS = frozenset({
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
    "http_proxy", "https_proxy", "all_proxy", "no_proxy",
    "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
})
_SECRET_ENV_MARKERS = ("KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "AUTH", "COOKIE")
# Legacy constant (unused since safe_subprocess_env delegates to build_engine_env).
# Kept aligned with the engine allowlist; HOME/USERPROFILE are excluded.
_SUBPROCESS_ENV_ALLOWLIST = (
    "PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "TEMP", "TMP",
    "LANG", "LC_ALL", "TZ",
)
_warned_insecure_tls = False


class PinnedTarget:
    """Resolved and authorized target with connection-pinning metadata."""
    __slots__ = ("resolved_ip", "hostname", "port", "scheme", "pinned_url",
                 "host_header", "decision")

    def __init__(self, resolved_ip, hostname, port, scheme, pinned_url,
                 host_header, decision):
        self.resolved_ip = resolved_ip
        self.hostname = hostname
        self.port = port
        self.scheme = scheme
        self.pinned_url = pinned_url
        self.host_header = host_header
        self.decision = decision


def _effective_enforced(enforced=None):
    return (settings.EXECUTION_ISOLATION_ENFORCEMENT
            if enforced is None else enforced)


def _is_production():
    return str(getattr(settings, "AEGIS_ENV", "")).strip().lower() == "production"


def _literal_ip(value):
    """Return a canonical IP literal string, or None for anything else."""
    try:
        return str(ipaddress.ip_address(str(value).strip().strip("[]")))
    except (ValueError, TypeError):
        return None


def _resolver_ip_strings(hostname, port, resolver=None):
    """Collect IP strings from a test resolver or the platform resolver.

    WP-03/DNS closure: authorization must happen once, before launch. The local
    proxy never re-resolves a hostname; it connects only to an IP produced here.
    """
    if resolver is not None:
        values = resolver(hostname)
        if values and isinstance(values[0], (tuple, list)) and len(values[0]) >= 5:
            return [str(item[4][0]) for item in values]
        return [str(value) for value in values]
    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except OSError:
        # Record-only demos may use synthetic hostnames that cannot be resolved.
        # Do not escape with socket.gaierror: resolve_and_pin() will retain the
        # pre-WP03 hostname-valued fallback. Enforced targets are still rejected
        # below when no authorized IP is available.
        return []
    return [str(info[4][0]) for info in infos]


def validate_execution_config():
    """Fail closed on WP-03 misconfiguration. Returns the effective verify value.

    Direct-connect (no AEGIS_TARGET_PROXY) is valid. TLS verification is True unless a
    development-only explicit opt-out is active. A custom CA bundle is accepted as a
    verified posture; a missing bundle is a misconfiguration.
    """
    global _warned_insecure_tls

    if getattr(settings, "TARGET_PROXY", None):
        raise ExecutionIsolationError(
            "AEGIS_TARGET_PROXY is configured but target-proxy support is not "
            "implemented; leave it unset for supported direct-connect operation")

    if (_is_production()
            and getattr(settings, "DEEPSCAN_UNPINNED_FALLBACK_CONFIGURED", False)):
        raise ExecutionIsolationError(
            "AEGIS_ALLOW_UNPINNED_DEEPSCAN is not permitted in production")

    insecure = bool(getattr(settings, "TARGET_TLS_INSECURE_EXPLICIT", False))
    ca_bundle = getattr(settings, "TARGET_CA_BUNDLE", None)
    if insecure and _effective_enforced(None):
        raise ExecutionIsolationError(
            "AEGIS_TARGET_TLS_VERIFY=false cannot be combined with enforced "
            "execution isolation")
    if insecure:
        if _is_production():
            raise ExecutionIsolationError(
                "AEGIS_TARGET_TLS_VERIFY=false is not permitted in production")
        if ca_bundle:
            raise ExecutionIsolationError(
                "AEGIS_TARGET_TLS_VERIFY=false and AEGIS_TARGET_CA_BUNDLE are "
                "mutually exclusive")
        if not _warned_insecure_tls:
            warnings.warn(
                "AEGIS_TARGET_TLS_VERIFY=false: development-only TLS verification "
                "is disabled; this posture is not production-valid",
                RuntimeWarning, stacklevel=2)
            _warned_insecure_tls = True
        return False

    if ca_bundle:
        if not (os.path.isfile(ca_bundle) or os.path.isdir(ca_bundle)):
            raise ExecutionIsolationError(
                "AEGIS_TARGET_CA_BUNDLE does not exist or is not readable")
        return ca_bundle
    return True


def _tls_verify_value():
    return validate_execution_config()


def resolve_and_pin(target_url, *, enforced=None, resolver=None):
    """Resolve DNS once, classify against blocklist, return PinnedTarget.

    The PinnedTarget contains a rewritten URL using the resolved IP and the original
    hostname for the Host header. Callers connect to the IP, never re-resolving.

    Raises TargetDenied when the target is blocked under enforcement.
    """
    enforced = _effective_enforced(enforced)
    decision = validate_target(target_url, enforced=enforced, resolver=resolver)

    u = urlsplit(target_url)
    hostname = (u.hostname or "").lower()
    scheme = u.scheme.lower()
    try:
        port = u.port
    except ValueError:
        port = None
    if port is None:
        port = 443 if scheme == "https" else 80

    if not decision["allowed"] and enforced:
        raise TargetDenied(decision["reason"])

    resolved_ips = decision.get("resolved_ips", [])
    if not resolved_ips and hostname:
        # Allowlisted targets are authorized without a policy DNS check. Resolve them
        # here so the subprocess proxy can pin to an IP instead of letting the Go
        # binary resolve the hostname again (WP-03 DNS residual closure).
        resolved_ips = [ip for ip in (
            _literal_ip(value)
            for value in _resolver_ip_strings(hostname, port, resolver)) if ip]
    if not resolved_ips:
        if enforced:
            raise TargetDenied("no resolved IPs available for target")
        # Record-only: proceed but log the decision.
        return PinnedTarget(
            resolved_ip=hostname, hostname=hostname, port=port,
            scheme=scheme, pinned_url=target_url, host_header=hostname,
            decision=decision,
        )

    resolved_ip = resolved_ips[0]
    netloc = f"[{resolved_ip}]" if ":" in resolved_ip else resolved_ip
    if (scheme == "https" and port != 443) or (scheme == "http" and port != 80):
        netloc = f"{netloc}:{port}"
    pinned_url = urlunparse((scheme, netloc, u.path or "/", "", u.query, u.fragment))

    return PinnedTarget(
        resolved_ip=resolved_ip, hostname=hostname, port=port,
        scheme=scheme, pinned_url=pinned_url, host_header=hostname,
        decision=decision,
    )


class _PinnedAdapter(requests.adapters.HTTPAdapter):
    """HTTPAdapter that forces TCP connections to a pinned IP address.

    DNS is never resolved at connect time: the prepared URL already carries the
    validated IP and the pool key is forced to that IP. For HTTPS, SNI and hostname
    assertion use the original hostname, so certificate verification still protects
    the intended identity rather than the literal IP.
    """

    def __init__(self, pinned_ip, host_header, **kwargs):
        self._pinned_ip = pinned_ip
        self._host_header = host_header
        super().__init__(**kwargs)

    def build_connection_pool_key_attributes(self, request, verify, cert=None):
        """Pin the urllib3 pool to the validated IP; keep TLS identity on hostname."""
        host_params, pool_kwargs = super().build_connection_pool_key_attributes(
            request, verify, cert)
        host_params["host"] = self._pinned_ip
        if str(host_params.get("scheme", "")).lower() == "https":
            pool_kwargs["server_hostname"] = self._host_header
            pool_kwargs["assert_hostname"] = self._host_header
        return host_params, pool_kwargs

    def send(self, request, *args, proxies=None, **kwargs):
        if proxies:
            raise ExecutionIsolationError(
                "proxies are not permitted on a pinned execution session")
        request.headers["Host"] = self._host_header
        return super().send(request, *args, proxies=proxies, **kwargs)

    def proxy_manager_for(self, proxy, **proxy_kwargs):
        raise ExecutionIsolationError(
            "proxy routing is not implemented; use direct-connect with IP pinning")


def _make_pinned_session(pinned, verify=None):
    """Create a requests.Session that connects to the pinned IP only."""
    verify = _tls_verify_value() if verify is None else verify
    session = requests.Session()
    session.trust_env = False
    session.proxies = {}
    session.verify = verify
    adapter = _PinnedAdapter(pinned.resolved_ip, pinned.host_header)
    prefix = f"{pinned.scheme}://"
    session.mount(prefix, adapter)
    return session


def pinned_request(method, url, *, enforced=None, resolver=None,
                   follow_redirects=False, max_redirects=None, **kwargs):
    """Make an HTTP request pinned to the authorized IP.

    Resolves DNS once via resolve_and_pin(), then connects to the validated IP.
    Returns a requests.Response. Redirects are followed manually with independent
    authorization per hop only when follow_redirects=True; implicit redirects are
    always disabled on this path.
    """
    max_redirects = (max_redirects if max_redirects is not None
                     else getattr(settings, "REDIRECT_MAX_HOPS", 10))
    verify = _tls_verify_value()
    if kwargs.get("proxies"):
        raise ExecutionIsolationError(
            "explicit proxies are not permitted on pinned requests")
    kwargs.pop("proxies", None)
    if kwargs.get("allow_redirects"):
        if _effective_enforced(enforced):
            raise ExecutionIsolationError(
                "implicit redirects are not permitted; use follow_redirects=True")
    kwargs["allow_redirects"] = False

    pinned = resolve_and_pin(url, enforced=enforced, resolver=resolver)
    session = _make_pinned_session(pinned, verify=verify)
    kwargs.setdefault("timeout", 15)

    resp = session.request(method, pinned.pinned_url, verify=verify, **kwargs)

    if follow_redirects:
        resp = _follow_redirects(
            session, resp, original_url=url, enforced=enforced,
            resolver=resolver, max_redirects=max_redirects, verify=verify)

    return resp


def pinned_session(target_url, *, enforced=None, resolver=None, pinned=None):
    """Create a requests.Session pinned to the authorized IP.

    For engines that need persistent connections (e.g., DeepScanner).
    The caller receives the pinned target on the session as ``_aegis_pinned`` so it
    can build subsequent URLs from the validated IP without re-resolving.
    """
    _tls_verify_value()
    effective = pinned if pinned is not None else resolve_and_pin(
        target_url, enforced=enforced, resolver=resolver)
    session = _make_pinned_session(effective)
    session.headers["Host"] = effective.host_header
    session._aegis_pinned = effective
    return session


def _follow_redirects(session, resp, *, enforced, resolver, max_redirects,
                      original_url=None, verify=None):
    """Manually follow redirects with independent authorization per hop.

    Each redirect destination is resolved, authorized, and pinned before following.
    Scheme/authority changes that violate target policy raise TargetDenied under
    enforcement. Relative locations are resolved against the original target, not
    the pinned-IP URL, so the hostname remains part of each authorization decision.
    """
    effective_enforced = _effective_enforced(enforced)
    verify = _tls_verify_value() if verify is None else verify
    current_url = original_url or resp.url
    seen = set()
    hops = 0

    while hops < max_redirects:
        if resp.status_code not in (301, 302, 303, 307, 308):
            break
        location = resp.headers.get("Location", "")
        if not location:
            break
        location_url = urljoin(current_url, location)
        if not location_url.lower().startswith(("http://", "https://")):
            resp._redirect_blocked = True
            if effective_enforced:
                raise TargetDenied("redirect destination has an unsupported scheme")
            break
        if location_url in seen:
            resp._redirect_cycle = True
            if effective_enforced:
                raise TargetDenied("redirect cycle detected")
            break
        seen.add(location_url)

        try:
            hop_pinned = resolve_and_pin(location_url, enforced=enforced,
                                         resolver=resolver)
        except TargetDenied:
            resp._redirect_blocked = True
            if effective_enforced:
                raise
            break

        new_session = _make_pinned_session(hop_pinned, verify=verify)
        request_kwargs = {"timeout": 15, "allow_redirects": False}
        method = "GET" if resp.status_code == 303 else resp.request.method
        resp = new_session.request(
            method, hop_pinned.pinned_url, verify=verify, **request_kwargs)
        current_url = location_url
        hops += 1

    if hops >= max_redirects and resp.status_code in (301, 302, 303, 307, 308):
        resp._redirect_limit_exceeded = True
        if effective_enforced:
            raise TargetDenied("redirect hop limit exceeded")
    return resp


class _ProxyDenied(Exception):
    """Internal, redaction-safe denial used by the local target proxy."""


class TargetProxyGuard:
    """Loopback-only HTTP/CONNECT proxy that pins every subprocess hop to an IP.

    Go engines otherwise resolve hostnames themselves and may rebind between
    authorization and connect. This proxy is given the already-pinned IP for each
    seeded target. For any new destination (for example a redirect) it authorizes
    the host through the same :func:`resolve_and_pin` path and connects only to the
    resulting IP. The original hostname remains in the HTTP Host header and in the
    TLS SNI, so certificate identity is preserved.

    The listener is bound to 127.0.0.1 on an ephemeral port, accepts no external
    connections, and is closed when the launch context exits.
    """

    _READ_LIMIT = 65536
    _SOCKET_TIMEOUT = 5.0

    def __init__(self, pinned_targets=(), *, enforced=None, resolver=None,
                 authorizer=None):
        validate_execution_config()
        self._enforced = enforced
        self._resolver = resolver
        self._authorizer = authorizer
        self._pinned = {}
        for target in pinned_targets or ():
            ip = _literal_ip(getattr(target, "resolved_ip", None))
            host = str(getattr(target, "hostname", "") or "").lower().rstrip(".")
            port = int(getattr(target, "port", 0) or 0)
            if ip and host and port:
                self._pinned[(host, port)] = ip

        self._lock = threading.Lock()
        self._sockets = set()
        self._threads = set()
        self._denials = []
        self._allowed = []
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(32)
        self._sock.settimeout(0.25)
        self.host, self.port = self._sock.getsockname()
        self._server = threading.Thread(
            target=self._serve, name="aegis-target-proxy", daemon=True)
        self._server.start()

    @property
    def proxy_url(self):
        return f"http://{self.host}:{self.port}"

    def env(self):
        """Engine environment that forces all HTTP(S) traffic through this proxy."""
        url = self.proxy_url
        return {
            "HTTP_PROXY": url,
            "HTTPS_PROXY": url,
            "ALL_PROXY": url,
            "NO_PROXY": "",
            "http_proxy": url,
            "https_proxy": url,
            "all_proxy": url,
            "no_proxy": "",
        }

    @property
    def denials(self):
        with self._lock:
            return tuple(self._denials)

    @property
    def allowed_destinations(self):
        with self._lock:
            return tuple(self._allowed)

    def _authorize(self, host, port, scheme):
        host = host.lower().rstrip(".")
        key = (host, int(port))
        pinned_ip = self._pinned.get(key)
        if pinned_ip is None:
            if self._authorizer is not None:
                pinned_ip = _literal_ip(self._authorizer(host, port, scheme))
            else:
                url = f"{scheme}://{host}:{port}/"
                try:
                    pinned = resolve_and_pin(
                        url, enforced=self._enforced, resolver=self._resolver)
                except TargetDenied as exc:
                    raise _ProxyDenied("destination is not authorized") from exc
                if not pinned.decision.get("allowed", False) and _effective_enforced(
                        self._enforced):
                    raise _ProxyDenied("redirect destination is not authorized")
                pinned_ip = _literal_ip(pinned.resolved_ip)
            if not pinned_ip:
                raise _ProxyDenied("destination has no pinned IP")
            self._pinned[key] = pinned_ip
        with self._lock:
            self._allowed.append((host, int(port), pinned_ip))
        return pinned_ip

    def _track(self, sock):
        with self._lock:
            self._sockets.add(sock)

    def _untrack(self, sock):
        with self._lock:
            self._sockets.discard(sock)

    def _serve(self):
        while not self._stop.is_set():
            try:
                conn, _addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            conn.settimeout(self._SOCKET_TIMEOUT)
            self._track(conn)
            worker = threading.Thread(
                target=self._handle, args=(conn,), daemon=True)
            with self._lock:
                self._threads.add(worker)
            worker.start()

    def _read_head(self, conn):
        data = bytearray()
        while b"\r\n\r\n" not in data and len(data) < self._READ_LIMIT:
            if self._stop.is_set():
                raise _ProxyDenied("proxy shutting down")
            try:
                chunk = conn.recv(4096)
            except socket.timeout:
                continue
            if not chunk:
                break
            data.extend(chunk)
        head = bytes(data)
        if b"\r\n\r\n" not in head:
            raise _ProxyDenied("incomplete proxy request")
        before, tail = head.split(b"\r\n\r\n", 1)
        request_line = before.split(b"\r\n", 1)[0].decode("ascii", "strict")
        return request_line, before + b"\r\n\r\n", tail

    @staticmethod
    def _parse_request(line):
        parts = line.split()
        if len(parts) < 2:
            raise _ProxyDenied("malformed proxy request")
        method, target = parts[0].upper(), parts[1]
        if method == "CONNECT":
            authority = target
            if authority.startswith("["):
                host, sep, port_text = authority[1:].partition("]:")
                if not sep:
                    raise _ProxyDenied("malformed CONNECT authority")
            else:
                host, sep, port_text = authority.rpartition(":")
                if not sep:
                    raise _ProxyDenied("malformed CONNECT authority")
            try:
                port = int(port_text)
            except ValueError:
                raise _ProxyDenied("invalid CONNECT port")
            return method, host, port, "https"
        parsed = urlsplit(target)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise _ProxyDenied("proxy request must use an absolute URL")
        try:
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError:
            raise _ProxyDenied("invalid request port")
        return method, parsed.hostname, port, parsed.scheme

    def _connect_upstream(self, ip, port):
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        upstream = socket.socket(family, socket.SOCK_STREAM)
        upstream.settimeout(self._SOCKET_TIMEOUT)
        upstream.connect((ip, int(port)))
        self._track(upstream)
        return upstream

    @staticmethod
    def _send_error(conn, status, reason):
        body = b""
        conn.sendall(
            (f"HTTP/1.1 {status} {reason}\r\n"
             f"Content-Length: {len(body)}\r\n"
             "Connection: close\r\n\r\n").encode("ascii") + body)

    def _pump(self, src, dst):
        while not self._stop.is_set():
            try:
                data = src.recv(65536)
            except socket.timeout:
                continue
            except OSError:
                break
            if not data:
                break
            try:
                dst.sendall(data)
            except OSError:
                break
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def _relay(self, client, upstream):
        to_upstream = threading.Thread(
            target=self._pump, args=(client, upstream), daemon=True)
        to_client = threading.Thread(
            target=self._pump, args=(upstream, client), daemon=True)
        to_upstream.start()
        to_client.start()
        to_upstream.join(timeout=self._SOCKET_TIMEOUT + 2)
        to_client.join(timeout=self._SOCKET_TIMEOUT + 2)
        for sock in (client, upstream):
            try:
                sock.close()
            except OSError:
                pass
            finally:
                self._untrack(sock)

    def _handle(self, client):
        upstream = None
        try:
            request_line, head, tail = self._read_head(client)
            method, host, port, scheme = self._parse_request(request_line)
            pinned_ip = self._authorize(host, port, scheme)
            upstream = self._connect_upstream(pinned_ip, port)
            if method == "CONNECT":
                client.sendall(
                    b"HTTP/1.1 200 Connection Established\r\n\r\n")
            else:
                upstream.sendall(head + tail)
            self._relay(client, upstream)
        except _ProxyDenied as exc:
            with self._lock:
                self._denials.append((str(exc), "proxy-denial"))
            try:
                self._send_error(client, 403, "Forbidden")
            except OSError:
                pass
        except Exception:
            # Never leak exception text: it may include the destination or headers.
            with self._lock:
                self._denials.append(("proxy connection failed", "proxy-error"))
            try:
                self._send_error(client, 502, "Bad Gateway")
            except OSError:
                pass
        finally:
            for sock in (client, upstream):
                if sock is None:
                    continue
                try:
                    sock.close()
                except OSError:
                    pass
                self._untrack(sock)

    def close(self):
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._server.join(timeout=2)
        with self._lock:
            sockets = tuple(self._sockets)
            threads = tuple(self._threads)
        for sock in sockets:
            try:
                sock.close()
            except OSError:
                pass
        for thread in threads:
            if thread is not self._server:
                thread.join(timeout=2)

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()


@contextlib.contextmanager
def engine_dns_proxy(pinned_targets=(), **kwargs):
    """Yield an engine environment whose Go DNS resolution is intercepted.

    The proxy is seeded with already-authorized PinnedTarget records. It is always
    closed, even when the engine launch fails, so no listener is left behind.
    """
    proxy = TargetProxyGuard(pinned_targets, **kwargs)
    try:
        yield proxy.env()
    finally:
        proxy.close()


def pin_subprocess_target(target_url, *, enforced=None, resolver=None):
    """Resolve and pin a target for subprocess engine invocation.

    Returns a PinnedTarget for engines that can accept IP+Host metadata. The Python
    layer reauthorizes before launch; engine-side redirect behavior is additionally
    constrained by explicit no-redirect flags where the engine documents them.

    Raises TargetDenied when the target is blocked under enforcement, and
    ExecutionIsolationError when execution configuration is misconfigured.
    """
    validate_execution_config()
    return resolve_and_pin(target_url, enforced=enforced, resolver=resolver)


def authorize_engine_targets(urls, *, enforced=None, resolver=None):
    """Authorize every engine target before any process is launched.

    Returns the list of PinnedTarget decisions. No external resolution is forced by
    this helper beyond the standard validate_target() resolver.
    """
    validate_execution_config()
    return [resolve_and_pin(url, enforced=enforced, resolver=resolver)
            for url in urls]


def validate_engine_argv(cmd, expected_name, expected_path=None):
    """Require a non-empty list argv for the allowlisted engine binary.

    When ``expected_path`` is supplied it is the trusted configured engine path and
    argv[0] must resolve to that exact file. This is stronger than a basename check
    (it prevents PATH substitution) and still permits explicit local test doubles.
    Without it, the legacy basename check is used.
    """
    if not isinstance(cmd, (list, tuple)) or not cmd:
        raise ExecutionIsolationError("engine argv must be a non-empty list")
    exe = Path(str(cmd[0]))
    if expected_path is not None:
        configured = Path(expected_path)
        if not configured.is_absolute():
            raise ExecutionIsolationError("configured engine path must be absolute")
        if exe.resolve() != configured.resolve():
            raise ExecutionIsolationError(
                f"engine executable {exe} does not match configured allowlisted path "
                f"{configured}")
    elif exe.name.lower().removesuffix(".exe") != expected_name.lower():
        raise ExecutionIsolationError(
            f"unexpected engine executable: {exe.name!r} (expected {expected_name})")
    if not exe.is_absolute():
        raise ExecutionIsolationError("engine executable must be an absolute path")
    for arg in cmd:
        text = str(arg)
        if "\x00" in text or "\r" in text or "\n" in text:
            raise ExecutionIsolationError("engine argv contains a control character")
    return list(cmd)


def safe_subprocess_env(extra=None, *, proxy=None):
    """Build a minimal environment with proxies and secret-like values removed.

    Phase 2E W1 integration: delegates to the single launch-env constructor so
    engine child environments are constructed from an empty mapping (OS
    allowlist only) rather than inherited ad hoc. Ambient proxy/provider/
    credential/PYTHON* values are never copied. Explicit proxy vars may only be
    supplied via ``proxy=`` (the TargetProxyGuard contract).
    """
    from aegis.security.launch_env import LaunchEnvError, build_engine_env
    try:
        return build_engine_env(parent=os.environ, extra=extra, proxy=proxy)
    except LaunchEnvError as exc:
        raise ExecutionIsolationError(str(exc)) from exc


def safe_subprocess_cwd(workdir, root=None):
    """Confine an engine working directory to its trusted scan-workdir root.

    ``root`` defaults to settings.SCAN_WORKDIR. Engine launch helpers pass the
    per-scan workdir returned by make_scan_workdir (or its parent for engine
    subdirectories), so mocked workdir factories remain usable while production
    still rejects any cwd outside the authorized scan directory.
    """
    boundary = Path(root) if root is not None else Path(settings.SCAN_WORKDIR)
    boundary = boundary.resolve()
    cwd = Path(workdir).resolve()
    if cwd != boundary and boundary not in cwd.parents:
        raise ExecutionIsolationError(
            f"engine cwd escapes authorized scan workdir: {cwd} (root {boundary})")
    return str(cwd)


def validate_no_shell(kwargs):
    """Reject shell=True or executable overrides on process launches."""
    if kwargs.get("shell"):
        raise ExecutionIsolationError("shell=True is not permitted for engine launches")
    if kwargs.get("executable"):
        raise ExecutionIsolationError("explicit executable override is not permitted")
