"""PR-6 observability contract v1 (OBS-1/OBS-6): structured, non-blocking logging.

Every record flows through a `logging.handlers.QueueHandler` (enqueue-only at the call
site; OBS-6) to a dedicated worker thread that formats — redaction (R-1) happens here,
at the formatter boundary — and writes to stderr (default) or `AEGIS_LOG_FILE`. Alert
evaluation (OBS-5) also runs on the worker thread so sinks never block the hot path.

The `logger` field is the `__name__` of the emitting module; `msg` is a static template;
all dynamic values live in `fields` (OBS-1 discipline). No records are produced until
`setup()` is called (the wiring files call it in the server lifespan; the CLI is
byte-identical because it never configures logging).
"""
import json
import logging
import logging.handlers
import queue
import sys
import threading
import time
from pathlib import Path

from datetime import datetime, timezone

from config import settings
from aegis.observability.redact import redactor
from aegis.observability.trace import get_request_id, get_session_id

LOG_NAME = "aegis"

_LEVELS = {
    "DEBUG": logging.DEBUG,
    "INFO": logging.INFO,
    "WARNING": logging.WARNING,
    "ERROR": logging.ERROR,
    "CRITICAL": logging.CRITICAL,
}
_LEVELNAMES = {v: k for k, v in _LEVELS.items()}

_configured = False
_level = logging.INFO
_format = "text"
_queue = None
_stream = sys.stderr
_owned_stream = False
_handler = None
_worker = None
_gate = threading.Event()            # cleared => worker suspended (test-only)
_last_activity = 0.0                # worker-side timestamp of the last record written
_state_lock = threading.Lock()
_logger = None                      # cached aegis logger (hot path: no per-call manager lookup)


class _Record:
    """Minimal record for the hot path (OBS-6).

    The stdlib `logging.LogRecord.__init__` does pathname/thread/process bookkeeping
    (~µs/record on Windows) that the aegis formatters never read. This carries exactly
    the fields OBS-1 needs (`created`, `levelname`, `name`, `msg`, the schema keys), so
    enqueue stays a few-hundred-ns operation while records still flow through the
    `QueueHandler`."""

    __slots__ = ("created", "levelno", "levelname", "name", "msg", "args",
                 "event", "fields", "request_id", "session_id")

    def __init__(self, name, level, msg, event, fields, request_id, session_id):
        self.created = time.time()
        self.levelno = level
        self.levelname = _LEVELNAMES.get(level, logging.getLevelName(level))
        self.name = name
        self.msg = msg
        self.args = ()
        self.event = event
        self.fields = fields
        self.request_id = request_id
        self.session_id = session_id

    def getMessage(self):
        return self.msg


class _QueueHandler(logging.handlers.QueueHandler):
    """QueueHandler that skips the per-record `copy.copy` in `prepare`.

    OBS-6: records are immutable after construction (msg is a static template, args
    empty), so the defensive shallow-copy the stdlib does before enqueue is pure
    overhead on the hot path. Still a `logging.handlers.QueueHandler` (contract OBS-1);
    the worker formats them after the enqueue."""

    def prepare(self, record):
        return record


def _iso(ts):
    return datetime.fromtimestamp(ts, tz=timezone.utc) \
        .isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _safe_fields_json(fields):
    """Serialize redacted fields, degrading safely instead of dropping a record."""
    try:
        return json.dumps(fields, ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError, OverflowError):
        return json.dumps({"_unserializable": True}, ensure_ascii=False,
                          separators=(",", ":"))


def _redacted(record):
    msg = redactor.redact_text(record.msg)
    fields = redactor.redact(record.fields or {})
    return msg, fields


class _JsonFormatter(logging.Formatter):
    """OBS-1: one JSON object per line; every schema key present on every record."""

    def format(self, record):
        msg, fields = _redacted(record)
        payload = {
            "ts": _iso(record.created),
            "level": record.levelname,
            "logger": record.name,
            "msg": msg,
            "request_id": record.request_id,
            "session_id": record.session_id,
            "event": record.event,
            "fields": fields,
        }
        payload["fields"] = json.loads(_safe_fields_json(fields))
        return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


class _TextFormatter(logging.Formatter):
    """OBS-8 default (`text`): the same fields as a flat, parseable key=value line."""

    def format(self, record):
        msg, fields = _redacted(record)
        return (
            f"{_iso(record.created)} {record.levelname} {record.name} {msg} "
            f"request_id={record.request_id} session_id={record.session_id} "
            f"event={record.event} "
            f"fields={_safe_fields_json(fields)}"
        )


class _RotatingFileStream:
    """Size-bounded diagnostic sink used only when AEGIS_LOG_FILE is configured.

    Rotation happens on the log worker thread, never on the hot path. The active file
    and its numbered backups stay under the configured byte ceiling; a single oversized
    record is still written intact rather than truncated, so evidence is not silently
    rewritten.
    """

    def __init__(self, path, max_bytes, backup_count):
        self._path = Path(path)
        self._max_bytes = max(1, int(max_bytes))
        self._backup_count = max(0, int(backup_count))
        self._file = self._path.open("a", encoding="utf-8")

    def _rotate(self):
        self._file.close()
        if self._backup_count == 0:
            self._file = self._path.open("w", encoding="utf-8")
            return
        for index in range(self._backup_count, 1, -1):
            source = Path(f"{self._path}.{index - 1}")
            target = Path(f"{self._path}.{index}")
            if source.exists():
                target.unlink(missing_ok=True)
                source.replace(target)
        newest = Path(f"{self._path}.1")
        newest.unlink(missing_ok=True)
        self._path.replace(newest)
        self._file = self._path.open("a", encoding="utf-8")

    def write(self, text):
        projected = self._file.tell() + len(text.encode("utf-8"))
        if projected > self._max_bytes:
            self._rotate()
        return self._file.write(text)

    def flush(self):
        return self._file.flush()

    def close(self):
        return self._file.close()


def _alert_feed(record):
    from aegis.observability import alert as alert_mod
    alert_mod.feed(record)


_LOG_WRITE_FAILURES = 0


def _record_write_failure(exc):
    """S8/S7-O04: never silently drop a log sink failure."""
    global _LOG_WRITE_FAILURES
    _LOG_WRITE_FAILURES += 1
    try:
        sys.stderr.write(f"[AEGIS_LOG_WRITE_FAILURE] {type(exc).__name__}\n")
        sys.stderr.flush()
    except Exception:
        pass


def _worker_loop(formatter, stream, q):
    global _last_activity
    while True:
        _gate.wait()
        record = q.get()
        if record is None:
            break
        try:
            stream.write(formatter.format(record) + "\n")
            stream.flush()
        except Exception as exc:
            _record_write_failure(exc)
        try:
            _alert_feed(record)
        except Exception as exc:
            _record_write_failure(exc)
        _last_activity = time.time()


def emit(module_name, event, msg, level=logging.INFO, fields=None):
    """Enqueue one OBS-1 record. No-op until `setup()` (CLI byte-identical).

    Hot path (OBS-6): the cached aegis logger is consulted for level filtering and
    `QueueHandler.enqueue` is a lock-free `put_nowait`; no formatting, file I/O or
    blocking work happens here."""
    if not _configured or _logger is None or not _logger.isEnabledFor(level):
        return
    record = _Record(module_name, level, msg, event, fields or {},
                     get_request_id(), get_session_id())
    try:
        _handler.enqueue(record)
    except Exception as exc:
        _record_write_failure(exc)


class _Logger:
    """Bound logger facade: `logger` field = the emitting module's `__name__`."""

    def __init__(self, name):
        self._name = name

    def emit(self, event, msg, level=logging.INFO, fields=None):
        emit(self._name, event, msg, level, fields)

    def debug(self, event, msg, fields=None):
        self.emit(event, msg, logging.DEBUG, fields)

    def info(self, event, msg, fields=None):
        self.emit(event, msg, logging.INFO, fields)

    def warning(self, event, msg, fields=None):
        self.emit(event, msg, logging.WARNING, fields)

    def error(self, event, msg, fields=None):
        self.emit(event, msg, logging.ERROR, fields)

    def critical(self, event, msg, fields=None):
        self.emit(event, msg, logging.CRITICAL, fields)


def get_logger(name):
    return _Logger(name)


def _emit_invalid(name, raw):
    emit("config.settings", "config.invalid", "invalid configuration value",
         logging.WARNING, {"var": name, "value": raw})


def _shutdown_locked():
    global _handler, _worker, _queue, _configured, _owned_stream, _stream, _logger
    _gate.set()
    if _handler is not None and _queue is not None:
        try:
            _handler.queue.put(None)
        except Exception:
            pass
    if _worker is not None and _worker.is_alive():
        _worker.join(timeout=2.0)
    logger = logging.getLogger(LOG_NAME)
    if _handler is not None:
        logger.removeHandler(_handler)
    if _owned_stream and _stream not in (None, sys.stderr):
        try:
            _stream.close()
        except Exception:
            pass
    _handler = None
    _worker = None
    _queue = None
    _stream = sys.stderr
    _owned_stream = False
    _configured = False
    _logger = None


def setup(level=None, fmt=None, file_path=None, routes=None, alert_window=None):
    """Configure the aegis logger once per process (idempotent; re-setup is safe).

    Values come from `config.settings` (OBS-8 env surface) unless overridden here
    (drills use overrides for determinism). Invalid config is leniently handled:
    `config.invalid` records + safe defaults; the process still starts.
    """
    global _level, _format, _queue, _stream, _handler, _worker, _configured, _owned_stream
    global _logger
    with _state_lock:
        _shutdown_locked()

        cfg_level = (level or settings.LOG_LEVEL).strip().upper()
        _level = _LEVELS.get(cfg_level, logging.INFO)
        cfg_fmt = (fmt or settings.LOG_FORMAT).strip().lower()
        _format = cfg_fmt if cfg_fmt in ("text", "json") else "text"

        path = file_path or settings.LOG_FILE
        path_problem = None
        if path:
            try:
                candidate = Path(str(path)).expanduser()
                if not candidate.is_absolute():
                    candidate = settings.ROOT / candidate
                if candidate.exists() and not candidate.is_file():
                    raise OSError("log path is not a file")
                candidate.parent.mkdir(parents=True, exist_ok=True)
                _stream = _RotatingFileStream(
                    candidate, settings.LOG_MAX_BYTES, settings.LOG_BACKUP_COUNT)
                _owned_stream = True
            except (OSError, TypeError, ValueError) as exc:
                # Invalid operator config must not prevent startup. Fall back to the
                # diagnostic default and emit one redacted config.invalid record.
                path_problem = type(exc).__name__
                _stream = sys.stderr
                _owned_stream = False
        else:
            _stream = sys.stderr
            _owned_stream = False

        logger = logging.getLogger(LOG_NAME)
        logger.setLevel(_level)
        logger.propagate = False
        _queue = queue.SimpleQueue()
        _handler = _QueueHandler(_queue)
        logger.addHandler(_handler)
        _logger = logger

        formatter = _JsonFormatter() if _format == "json" else _TextFormatter()
        _configured = True
        if path_problem is not None:
            _emit_invalid("LOG_FILE", path_problem)
        _gate.set()
        _worker = threading.Thread(
            target=_worker_loop, args=(formatter, _stream, _queue), daemon=True)
        _worker.start()

        for var, raw in settings.PR6_INVALID:
            _emit_invalid(var, raw)

        from aegis.observability import alert as alert_mod
        alert_mod.configure(
            routes if routes is not None else settings.ALERT_ROUTES,
            alert_window if alert_window is not None else settings.ALERT_WINDOW_S)


def suspend():
    """Suspend the sink worker so the hot path can be measured in isolation (OBS-D6)."""
    _gate.clear()


def resume():
    _gate.set()


def sync(timeout=5.0):
    """Block until the worker has drained the queue (test helper)."""
    resume()
    deadline = time.time() + timeout
    last = -1.0
    while time.time() < deadline:
        q = _queue
        if q is not None and q.empty():
            if _last_activity == last and last >= 0:
                return
            last = _last_activity
        time.sleep(0.01)


def shutdown():
    with _state_lock:
        _shutdown_locked()
