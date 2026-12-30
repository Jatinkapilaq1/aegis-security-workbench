"""PR-6 observability contract v1 (OBS-5): alert routing, dedup, rate-limit.

Alert conditions (closed set): `engine.failed`, `turn.error`,
`storage.lock.refused`, `health.dependency_down`. The evaluator observes the
structured log stream on the log worker thread (never a second execution path) and
deduplicates by `condition|session_id|engine` into rate-limit window buckets
(`AEGIS_ALERT_WINDOW_S`, default 60): occurrences inside a window increment `count`
and are **not** re-fired; the window's alert fires — with the accumulated `count` —
when the window elapses (on the first occurrence after the window, or via
`flush()`). Window `0` disables the window (every occurrence fires).

Alerting is **disabled unless configured**: `AEGIS_ALERT_ROUTES` unset means no
alerts fire. Fired alerts are emitted as `alert.fired` log records and written to the
configured sinks (`console` always available); sinks never echo payloads or secret
material (R-1/R-2).
"""
import json
import logging
import sys
import time
import uuid
from pathlib import Path

from datetime import datetime, timezone

from config import settings
from aegis.observability.redact import redactor
from aegis.storage.confined import authorize_product_write

CONDITIONS = frozenset({
    "engine.failed", "turn.error", "storage.lock.refused", "health.dependency_down",
})

_KNOWN_SINKS = frozenset({"console"})
# Dedup state is keyed by session/engine. A long-lived process can see far more unique
# session ids than alert windows; cap retained buckets instead of growing without bound.
_MAX_STATE = 4096


def _iso(ts):
    return datetime.fromtimestamp(ts, tz=timezone.utc) \
        .isoformat(timespec="milliseconds").replace("+00:00", "Z")


class AlertRouter:
    def __init__(self):
        self._enabled = False
        self._window_s = 60.0
        self._sinks = ()
        self._state = {}            # dedup_key -> {"started", "count", "fields", ...}
        self._delivery_failures = 0
        self._delivered = 0
        self._recent = []           # bounded in-memory delivery record (best-effort)
        self._acked = {}            # alert_id -> ack metadata

    def _store_path(self):
        try:
            root = Path(settings.DATA_DIR)
            return authorize_product_write(root / "alerts.jsonl", roots=(root,))
        except Exception:
            return None

    def _persist_record(self, entry):
        path = self._store_path()
        if path is None:
            return
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except Exception as exc:
            self._delivery_failures += 1
            try:
                sys.stderr.write(f"[AEGIS_ALERT_DELIVERY_FAILURE] persist {type(exc).__name__}\n")
                sys.stderr.flush()
            except Exception:
                pass

    def recent_alerts(self, limit=100):
        """Return bounded recent alerts merged with durable JSONL store if present."""
        items = {a["alert_id"]: dict(a) for a in self._recent if a.get("alert_id")}
        path = self._store_path()
        if path is not None and path.is_file():
            try:
                for line in path.read_text(encoding="utf-8").splitlines()[-500:]:
                    if not line.strip():
                        continue
                    rec = json.loads(line)
                    aid = rec.get("alert_id")
                    if aid:
                        items[aid] = rec
            except Exception:
                pass
        for aid, ack in self._acked.items():
            if aid in items:
                items[aid]["status"] = "acknowledged"
                items[aid]["acknowledged_by"] = ack.get("actor")
                items[aid]["acknowledged_at"] = ack.get("at")
        ordered = sorted(items.values(), key=lambda x: x.get("ts", ""), reverse=True)
        return ordered[: max(1, min(int(limit or 100), 200))]

    def ack_alert(self, alert_id, actor="operator"):
        """Mark an alert acknowledged in memory and durable alert ledger."""
        now_iso = _iso(time.time())
        ack = {"actor": actor or "operator", "at": now_iso}
        self._acked[alert_id] = ack
        found = None
        for rec in self._recent:
            if rec.get("alert_id") == alert_id:
                rec["status"] = "acknowledged"
                rec["acknowledged_by"] = ack["actor"]
                rec["acknowledged_at"] = now_iso
                found = dict(rec)
                break
        if found is None:
            for rec in self.recent_alerts(200):
                if rec.get("alert_id") == alert_id:
                    found = dict(rec)
                    found["status"] = "acknowledged"
                    found["acknowledged_by"] = ack["actor"]
                    found["acknowledged_at"] = now_iso
                    break
        if found is None:
            return None
        self._persist_record(found)
        return found

    def configure(self, routes, window_s):
        routes = (routes or "").strip()
        self._enabled = bool(routes)
        try:
            window = float(window_s) if window_s is not None else 60.0
        except (TypeError, ValueError):
            window = 60.0
        self._window_s = window if window >= 0 else 60.0
        sinks = []
        for name in (n.strip() for n in routes.split(",") if n.strip()):
            if name in _KNOWN_SINKS:
                sinks.append(name)
            else:
                from aegis.observability import log as log_mod
                log_mod.emit("aegis.observability.alert", "config.invalid",
                             "invalid configuration value", logging.WARNING,
                             {"var": "AEGIS_ALERT_ROUTES", "value": name})
        self._sinks = tuple(sinks)
        self._state.clear()

    # ---- observers ----
    def feed(self, record):
        """Observe a structured log record (called on the log worker thread)."""
        event = getattr(record, "event", None)
        if not self._enabled or event not in CONDITIONS:
            return
        fields = getattr(record, "fields", None) or {}
        engine = fields.get("engine") if isinstance(fields, dict) else None
        self._observe(event, fields,
                      session_id=getattr(record, "session_id", "") or "",
                      request_id=getattr(record, "request_id", "") or "",
                      engine=engine)

    def notify(self, condition, fields=None, session_id="", request_id="", engine=None):
        """Direct observation (e.g. `health.dependency_down` from the health surface)."""
        if not self._enabled or condition not in CONDITIONS:
            return
        self._observe(condition, fields or {},
                      session_id=session_id or "", request_id=request_id or "",
                      engine=engine)

    # ---- window buckets + fire ----
    def _observe(self, condition, fields, session_id, request_id, engine):
        segments = [condition, session_id, str(engine or "")]
        key = "|".join(s for s in segments if s)
        if self._window_s == 0:
            self._fire(condition, key, 1, fields, session_id, request_id)
            return
        now = time.time()
        st = self._state.get(key)
        if st is None or now - st["started"] >= self._window_s:
            if st is not None:
                self._fire(st["condition"], key, st["count"], st["fields"],
                           st["session_id"], st["request_id"])
                del self._state[key]
            if len(self._state) >= _MAX_STATE:
                oldest_key = next(iter(self._state))
                oldest = self._state.pop(oldest_key)
                self._fire(oldest["condition"], oldest_key, oldest["count"],
                           oldest["fields"], oldest["session_id"],
                           oldest["request_id"])
            self._state[key] = {"started": now, "count": 1, "condition": condition,
                                "fields": fields, "session_id": session_id,
                                "request_id": request_id}
        else:
            st["count"] += 1
            st["fields"] = fields
            st["session_id"] = session_id
            st["request_id"] = request_id

    def flush(self):
        """Materialize every window whose duration has elapsed (test/operator hook;
        production also fires on the first occurrence after a window)."""
        if not self._enabled or self._window_s == 0:
            return
        now = time.time()
        for key in list(self._state):
            st = self._state[key]
            if now - st["started"] >= self._window_s:
                self._fire(st["condition"], key, st["count"], st["fields"],
                           st["session_id"], st["request_id"])
                del self._state[key]

    def _fire(self, condition, key, count, fields, session_id, request_id):
        from aegis.observability import log as log_mod
        record = {
            "ts": _iso(time.time()),
            "alert": condition,
            "dedup_key": key,
            "count": count,
            "window_s": self._window_s,
            "session_id": session_id,
            "request_id": request_id,
            "fields": redactor.redact(fields or {}),
        }
        try:
            log_mod.emit("aegis.observability.alert", "alert.fired", "alert fired",
                         logging.WARNING, record)
        except Exception as exc:
            self._delivery_failures += 1
            try:
                sys.stderr.write(f"[AEGIS_ALERT_DELIVERY_FAILURE] emit {type(exc).__name__}\n")
                sys.stderr.flush()
            except Exception:
                pass
        delivered_any = False
        for sink in self._sinks:
            try:
                if sink == "console":
                    print(f"[ALERT] {condition} dedup_key={key} count={count} "
                          f"window_s={self._window_s} session_id={session_id} "
                          f"request_id={request_id}",
                          file=sys.stderr)
                    delivered_any = True
            except Exception as exc:
                self._delivery_failures += 1
                try:
                    sys.stderr.write(f"[AEGIS_ALERT_DELIVERY_FAILURE] sink={sink} {type(exc).__name__}\n")
                    sys.stderr.flush()
                except Exception:
                    pass
        if delivered_any:
            self._delivered += 1
        entry = {
            "alert_id": f"alt-{uuid.uuid4().hex[:12]}",
            "ts": record["ts"],
            "alert": condition,
            "dedup_key": key,
            "count": count,
            "session_id": session_id,
            "request_id": request_id,
            "delivered": delivered_any,
            "status": "open",
            "severity": "high" if condition in ("engine.failed", "storage.lock.refused") else "medium",
            "fields": record["fields"],
        }
        self._recent.append(entry)
        if len(self._recent) > 200:
            del self._recent[:-200]
        self._persist_record(entry)


router = AlertRouter()


def configure(routes, window_s=None):
    router.configure(routes, window_s)


def feed(record):
    router.feed(record)


def notify(condition, fields=None, session_id="", request_id="", engine=None):
    router.notify(condition, fields, session_id, request_id, engine)


def flush():
    router.flush()


def recent_alerts(limit=100):
    return router.recent_alerts(limit)


def ack_alert(alert_id, actor="operator"):
    return router.ack_alert(alert_id, actor=actor)
