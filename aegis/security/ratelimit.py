"""PR-SEC-04 abuse controls / rate limiting.

Contract: docs/specs/abuse_rate_limit_contract_v1.md (PROPOSED, frozen).

Design invariants
-----------------
- Fixed-window counters (not token buckets) for rates; integer-capacity concurrency
  slots for expensive resources. In-memory and single-process, which matches today's
  single-process/single-writer deployment (multi-worker shared state is PR-SEC-08).
- Apple Rule: when limiting is inactive every method is a no-op and the request path is
  byte-identical to pre-PR-SEC-04; the only observable difference anywhere is the
  `rate_limiting` boolean on /api/health.
- Key privacy: identity buckets key on the SEC-02 fingerprint; source buckets key on
  sha256(normalized_source)[:16], held in memory only and never logged. The `keyed_by`
  declaration is authoritative: identity/session limits ignore source, source limits
  ignore identity, and only the composite default includes both. Audit records carry
  masked display prefixes (IPv4 first 3 octets, IPv6 /64), never raw addresses.
- Failure semantics: genuine quota or concurrency exhaustion returns 429 with
  `Retry-After` and no side effects. Limiter-backend failure on the critical
  authfail/auth, scan and report paths fails closed with a generic 503 and no internal
  detail. Only documented noncritical classes (coarse read/default, intent/turn/chat,
  stream and verify) remain narrowly fail-open, with `abuse.limiter_down` logged once per
  alert window. Authentication stays independently fail-closed.
- Rejected requests never consume rate budget; slots are released in `finally` or an
  equivalent context manager; abandoned or disconnected work must not permanently
  consume slots. Acquisition is non-blocking, so no wait is unbounded.
- X-Forwarded-For is authoritative only when `AEGIS_TRUST_PROXY_HEADERS` is enabled and
  the immediate peer is listed in `AEGIS_TRUST_PROXY_PEERS` (exact IP/CIDR). Otherwise
  the actual peer address is used and client-supplied forwarding headers are ignored.
"""

import hashlib
import ipaddress
import math
import threading
import time

from config import settings
from aegis.observability import log as log_mod

_LOG = "aegis.security.ratelimit"
_ANONYMOUS = "anonymous"

# Evaluation precedence (spec §4.5.1): auth precedes rate limiting; ownership precedes
# any session-specific limiter. The middleware performs COARSE enforcement only for the
# cheap (read/default) classes; expensive classes are checked in-handler, after the
# ownership/404 gate, so an unowned session stays byte-identical 404 (S-04/S-05).
COARSE_ACTIONS = ("read", "default")


class AbuseDenied(Exception):
    """Raised when a request is denied by an abuse control.

    `generic=True` is reserved for limiter-backend failures on critical paths: the
    response body carries no reason/action/internal detail.
    """

    def __init__(self, status, reason, action, keyed_by, key, retry_after,
                 generic=False):
        super().__init__(reason)
        self.status = status
        self.reason = reason
        self.action = action
        self.keyed_by = keyed_by
        self.key = key
        self.retry_after = int(max(1, retry_after))
        self.generic = bool(generic)

    @property
    def payload(self):
        if self.generic:
            return {"detail": "Service Unavailable"}
        return {
            "detail": "Too Many Requests" if self.status == 429 else "Unavailable",
            "reason": self.reason,
            "action": self.action,
        }

    @property
    def headers(self):
        return {"Retry-After": str(self.retry_after)}


class _Full(Exception):
    pass


def _limiter_unavailable(action, keyed_by, key):
    """Generic 503 for backend failure on a critical enforcement path."""
    return AbuseDenied(503, "limiter_unavailable", action, keyed_by, key,
                       settings.RL_CONCURRENCY_RETRY_AFTER, generic=True)


def parse_rate(raw):
    """Parse "count/window_s" -> (count:int, window:float). Raises ValueError."""
    try:
        count, _, window = str(raw).strip().partition("/")
        if not count or not window:
            raise ValueError
        count = int(count)
        window = float(window)
        if count < 0 or window <= 0:
            raise ValueError
        return count, window
    except ValueError as exc:
        raise ValueError(f"invalid rate budget {raw!r} (expected 'count/window_s')") from exc


def classify(method, path):
    """Action class for a request (spec §4.2). Unknown /api paths fall to `default`,
    non-/api GETs are `read`; expensive classes are exact-path matches."""
    if path.startswith("/api/health"):
        return "health"
    if method == "POST" and path == "/api/sessions":
        return "scan"
    if path == "/turn":
        return "turn"
    if path == "/api/intent":
        return "intent"
    if path.startswith("/api/participants/") and path.endswith("/delegate"):
        return "intent"
    if path.startswith("/api/plans/"):
        if path.rsplit("/", 1)[-1] in ("decision", "restart", "resume", "advance", "plan"):
            return "intent"
    if method == "GET" and path == "/api/stream":
        return "stream"
    if method == "GET" and path.endswith("/events/stream"):
        return "stream"
    if method == "POST" and path.endswith("/chat"):
        return "chat"
    if method == "POST" and path.endswith("/report"):
        return "report"
    if method == "GET":
        return "read"
    return "default"


def _scope_of(obj):
    """Normalise a Request/ASGI scope/dict into a scope mapping.

    Internal callers may have no HTTP request at all (for example a direct
    `download_report(name, request=None)` invocation). Treat that as an empty
    scope rather than raising: the source bucket becomes "unknown", so the call
    is still accounted for and no client-supplied value is trusted.
    """
    if obj is None:
        return {}
    if hasattr(obj, "scope"):
        scope = obj.scope
        return scope if isinstance(scope, dict) else {}
    return obj if isinstance(obj, dict) else {}


def _peer_from_scope(scope):
    client = scope.get("client")
    if isinstance(client, tuple) and client:
        return str(client[0])
    return "unknown"


def _xff_from_scope(scope):
    """PR-SEC-08 D-07: extract the original client IP from X-Forwarded-For using the
    configured hop count (AEGIS_TRUST_PROXY_COUNT). The rightmost N values in the
    XFF chain are stripped (added by N trusted proxies); the remaining leftmost value
    is the original client. Falls back to rightmost (single-proxy legacy behavior)
    when TRUST_PROXY_COUNT is 1."""
    for name, value in scope.get("headers", []):
        if name.lower() == b"x-forwarded-for":
            parts = [p.strip() for p in value.decode("latin-1").split(",") if p.strip()]
            if not parts:
                break
            # D-07: strip rightmost TRUST_PROXY_COUNT entries (trusted proxy hops)
            hop_count = getattr(settings, "TRUST_PROXY_COUNT", 1)
            hop_count = max(1, hop_count)
            if len(parts) > hop_count:
                # Return the leftmost untrusted value (original client)
                return parts[0]
            # Fewer entries than hops: return rightmost (all are proxy hops,
            # but we must return something — rightmost preserves legacy behavior)
            return parts[-1]
    return None


def _configured_proxy_peers():
    raw = getattr(settings, "TRUST_PROXY_PEERS", ()) or ()
    if isinstance(raw, str):
        return tuple(p.strip() for p in raw.split(",") if p.strip())
    return tuple(str(p).strip() for p in raw if str(p).strip())


def _peer_is_trusted(peer):
    """Immediate-peer allowlist (F1-05). Supports exact IPs and CIDR networks."""
    for candidate in _configured_proxy_peers():
        try:
            if ipaddress.ip_address(peer) in ipaddress.ip_network(candidate, strict=False):
                return True
        except ValueError:
            if peer == candidate:
                return True
    return False


def _effective_source(scope):
    """XFF is consulted only when proxy headers are enabled AND the immediate peer is
    allowlisted. Otherwise the client-supplied forwarding chain is ignored entirely."""
    peer = _peer_from_scope(scope)
    if settings.TRUST_PROXY_HEADERS and _peer_is_trusted(peer):
        forwarded = _xff_from_scope(scope)
        if forwarded:
            return forwarded
    return peer


def _normalized_source(scope):
    """Enforcement source: allowlisted-trusted XFF when configured, else the actual
    peer. IPv4 kept verbatim (single address); IPv6 collapsed to the /64 network."""
    raw = _effective_source(scope)
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return raw
    if addr.version == 4:
        return raw
    groups = addr.exploded.split(":")
    return ":".join(groups[:4]) + "::"


def source_key(request):
    """Memory-only key: sha256(normalized_source)[:16]. Never logged."""
    return hashlib.sha256(_normalized_source(_scope_of(request)).encode("utf-8")).hexdigest()[:16]


def source_display(request):
    """Masked display prefix for audit records (IPv4 first 3 octets, IPv6 /64)."""
    scope = _scope_of(request)
    raw = _effective_source(scope)
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return raw
    if addr.version == 4:
        return ".".join(raw.split(".")[:3]) + ".x"
    groups = addr.exploded.split(":")
    return ":".join(groups[:4]) + "::"


class Slot:
    """Idempotent concurrency slot; releasing twice is safe and always frees the budget."""

    __slots__ = ("_release", "_released")

    def __init__(self, release):
        self._release = release
        self._released = False

    def release(self):
        if not self._released:
            self._released = True
            self._release()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.release()


class Limiter:
    """Rate + concurrency state. One instance per process (module singleton).

    Thread-safety: a single threading.Lock guards every mutation. Reads of settings are
    dynamic, so tests may monkeypatch budgets and call reset_for_tests() to re-read them.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._rate = {}
        self._order = []
        self._concurrent = {}
        self._down_at = 0.0
        self._budgets = {}
        self._caps = {}
        self._bucket_cap = 4096
        self.configure()

    # -- lifecycle --------------------------------------------------------
    def configure(self):
        with self._lock:
            self._budgets = {
                "authfail": parse_rate(settings.RL_AUTHFAIL_RATE),
                "scan": parse_rate(settings.RL_SCAN_RATE),
                "turn": parse_rate(settings.RL_TURN_RATE),
                "chat": parse_rate(settings.RL_CHAT_RATE),
                "report": parse_rate(settings.RL_REPORT_RATE),
                "intent": parse_rate(settings.RL_INTENT_RATE),
                "read": parse_rate(settings.RL_READ_RATE),
                "default": parse_rate(settings.RL_DEFAULT_RATE),
            }
            self._caps = {
                "scan_global": max(0, settings.RL_CONCURRENT_SCANS),
                "scan_identity": 1,
                "stream_global": max(0, settings.RL_CONCURRENT_STREAMS),
                "stream_identity": max(0, settings.RL_CONCURRENT_STREAMS_PER_IDENTITY),
                "inflight": 1,
            }
            self._bucket_cap = max(1, settings.RL_BUCKET_CAP)

    def reset_for_tests(self):
        with self._lock:
            self._rate.clear()
            self._order.clear()
            self._concurrent.clear()
            self._down_at = 0.0
        self.configure()

    @property
    def active(self):
        return bool(settings.RATE_LIMIT_ENFORCEMENT)

    # -- internal ---------------------------------------------------------
    def _limiter_down(self, *, fail_closed=False, action=""):
        now = time.time()
        try:
            with self._lock:
                if now - self._down_at < settings.ALERT_WINDOW_S:
                    return
                self._down_at = now
        except Exception:
            # The same broken backend must not mask the caller's 503/allow decision.
            pass
        log_mod.emit(
            _LOG,
            "abuse.limiter_unavailable" if fail_closed else "abuse.limiter_down",
            "limiter state unavailable; failing closed" if fail_closed
            else "limiter state unavailable; failing open",
            fields={"window_s": settings.ALERT_WINDOW_S, "action": action},
        )

    def _consume(self, key, budget, now):
        """Returns None when allowed, else the integer Retry-After in seconds."""
        count, window = budget
        with self._lock:
            entry = self._rate.get(key)
            if entry is None:
                if len(self._rate) >= self._bucket_cap:
                    oldest = self._order.pop(0)
                    self._rate.pop(oldest, None)
                    log_mod.emit(_LOG, "abuse.eviction", "limiter bucket table evicted",
                                 fields={"evicted_bucket": oldest, "cap": self._bucket_cap})
                self._rate[key] = {"count": 1, "start": now, "window": window}
                self._order.append(key)
                return None
            self._order.remove(key)
            self._order.append(key)
            if now - entry["start"] >= entry["window"]:
                entry["count"] = 1
                entry["start"] = now
                entry["window"] = window
                return None
            if entry["count"] < count:
                entry["count"] += 1
                return None
            return int(max(1, min(entry["window"],
                                  math.ceil(entry["start"] + entry["window"] - now))))

    # -- rate enforcement -------------------------------------------------
    def check_rate(self, action, identity, source, resource=None,
                   keyed_by="identity+source", now=None, critical=False):
        if not self.active:
            return
        budget = self._budgets.get(action)
        if budget is None:
            return
        ident = identity or _ANONYMOUS
        if keyed_by == "identity":
            key = f"{action}|identity|{ident}"
        elif keyed_by == "session":
            key = f"{action}|session|{resource or '-'}"
        elif keyed_by == "source":
            key = f"{action}|source|{source}"
        elif keyed_by == "identity+target":
            key = f"{action}|identity|{ident}|target|{resource or '-'}"
        else:
            key = f"{action}|{ident}|{source}|{resource or '-'}"
        ts = time.time() if now is None else now
        try:
            retry = self._consume(key, budget, ts)
        except Exception:
            self._limiter_down(fail_closed=critical, action=action)
            if critical:
                raise _limiter_unavailable(action, keyed_by, key)
            return
        if retry is not None:
            log_mod.emit(_LOG, "abuse.throttled", "request throttled",
                         fields={"reason": "rate", "action": action, "keyed_by": keyed_by,
                                 "key": key, "retry_after": retry})
            raise AbuseDenied(429, "rate", action, keyed_by, key, retry)

    def check_authfail(self, source, now=None):
        """Returns None (allow a 401) or integer Retry-After (send a 429)."""
        if not self.active:
            return None
        key = f"authfail|{source}"
        ts = time.time() if now is None else now
        try:
            return self._consume(key, self._budgets["authfail"], ts)
        except Exception:
            self._limiter_down(fail_closed=True, action="authfail")
            raise _limiter_unavailable("authfail", "source", key)

    def evaluate_coarse(self, scope, identity):
        """Middleware coarse enforcement for cheap classes only (spec §4.5.1)."""
        if not self.active:
            return
        path = scope.get("path", "")
        if not path.startswith("/api/"):
            return
        action = classify(scope.get("method", "GET"), path)
        if action not in COARSE_ACTIONS:
            return
        self.check_rate(action, identity or _ANONYMOUS, source_key(scope),
                        keyed_by="identity+source")

    # -- concurrency ------------------------------------------------------
    def acquire(self, kind, keys, critical=False):
        """Non-blocking, all-or-nothing concurrency acquisition.

        Genuine exhaustion returns 429 with Retry-After. A backend exception rolls back
        every partial increment; the caller may choose fail-closed 503 (`critical=True`)
        or the documented noncritical fail-open no-op slot.
        """
        if not self.active:
            return Slot(lambda: None)
        acquired = []
        try:
            with self._lock:
                for key, limit in keys:
                    if limit <= 0:
                        continue
                    if self._concurrent.get(key, 0) >= limit:
                        raise _Full(key)
                    self._concurrent[key] = self._concurrent.get(key, 0) + 1
                    acquired.append(key)
        except _Full as exc:
            self._rollback(acquired)
            composite = "|".join(k for k, _ in keys)
            log_mod.emit(_LOG, "abuse.throttled", "request throttled",
                         fields={"reason": "concurrency", "action": kind,
                                 "keyed_by": "resource", "key": composite,
                                 "retry_after": settings.RL_CONCURRENCY_RETRY_AFTER})
            raise AbuseDenied(429, "concurrency", kind, "resource", composite,
                              settings.RL_CONCURRENCY_RETRY_AFTER) from exc
        except Exception:
            self._rollback(acquired)
            self._limiter_down(fail_closed=critical, action=kind)
            if critical:
                raise _limiter_unavailable(kind, "resource",
                                           "|".join(k for k, _ in keys))
            return Slot(lambda: None)

        return Slot(lambda: self._rollback(acquired))

    def _rollback(self, acquired):
        """Idempotent counter release; clamped so a backend anomaly cannot go negative."""
        if not acquired:
            return
        with self._lock:
            for key in acquired:
                remaining = self._concurrent.get(key, 0) - 1
                self._concurrent[key] = max(0, remaining)

    def try_acquire(self, kind, keys, critical=False):
        """Like acquire but returns None on genuine exhaustion. A critical backend
        failure is re-raised as generic 503 rather than being treated as exhaustion."""
        try:
            return self.acquire(kind, keys, critical=critical)
        except AbuseDenied as exc:
            if exc.status == 503:
                raise
            return None

    # -- typed slots ------------------------------------------------------
    def scan_slot(self, identity, source):
        return self.acquire("scan", [
            ("scan|global", self._caps["scan_global"]),
            (f"scan|identity|{identity or _ANONYMOUS}", self._caps["scan_identity"]),
        ], critical=True)

    def verify_slot(self):
        """Verification re-scan shares the scan|global counter (never the per-identity
        dimension, per spec §4.6.1). Non-raising on exhaustion; callers degrade to
        engine='busy'. Backend failure is noncritical and documented as fail-open."""
        return self.try_acquire("verify", [("scan|global", self._caps["scan_global"])])

    def stream_slot(self, identity):
        return self.acquire("stream", [
            ("stream|global", self._caps["stream_global"]),
            (f"stream|identity|{identity or _ANONYMOUS}", self._caps["stream_identity"]),
        ])

    def in_flight_slot(self, kind, sid):
        return self.acquire(f"inflight:{kind}",
                            [(f"inflight|{kind}|{sid}", self._caps["inflight"])],
                            critical=kind == "report")


limiter = Limiter()
