"""Multi-engine live scanning stack: httpx, ffuf, sqlmap, nuclei.

Each engine wraps an external binary and normalizes results into the
common finding schema used across AEGIS.

PR-SEC-08 D-05: per-scan temp isolation. Every scan gets a unique temp
directory under data/scan_tmp/{sid}/. Engine input/output files are written
per-scan, eliminating file clobbering between concurrent scans.

Phase 2E W2: engine subprocess launches are fail-closed. A child is only
started through the contained launcher (suspended -> Job Object -> resume on
Windows); on any containment failure no child is started and the run records
``containment_failed``. The legacy plain-Popen / subprocess.run fallbacks were
removed.
"""
import json
import ipaddress
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from config import settings
from aegis import ui
from aegis.execution import EXECUTIONS
from aegis.observability import get_logger
from aegis.observability.trace import get_execution_id, get_session_id
from aegis.security import execution as exec_control

_log = get_logger(__name__)


class EngineContainmentError(RuntimeError):
    """A scan-engine child could not be placed under containment.

    This is a hard stop: callers must not fall back to an uncontained launch.
    """

# Most recent `_run` timing/exit for the completed-record seam (`_emit_completed` runs
# at the existing `_record_status(engine, "completed")` point, where the findings count
# is known). Keys are RUN-scoped - (session_id, execution_id, engine) when a session
# execution is current, bare engine name otherwise - so overlapping runs (a re-run, or
# two sessions) can never read or clobber another invocation's outcome.
_LAST_RUN = {}
_PROBE_RAW_CACHE_CAP = 256
# Engine stdout/stderr are untrusted and can be enormous. Persist the stream to a
# bounded spool and expose only a bounded prefix to parsers.
MAX_ENGINE_OUTPUT_BYTES = 2 * 1024 * 1024


def _clip_engine_output(text):
    if text is None:
        return ""
    if len(text) <= MAX_ENGINE_OUTPUT_BYTES:
        return text
    return text[:MAX_ENGINE_OUTPUT_BYTES]


# Phase 2E W2: the legacy `subprocess.run` capture helper was removed. Every
# engine child now goes through the contained launcher below; there is no
# uncontained path.


def _validate_scan_id(sid):
    sid_text = str(sid)
    if (not sid_text or sid_text in (".", "..") or "/" in sid_text
            or "\\" in sid_text or "\x00" in sid_text):
        raise exec_control.ExecutionIsolationError(
            f"invalid scan workdir id: {sid_text!r}")
    return sid_text


def make_scan_workdir(sid):
    """D-05: create a per-scan temp directory under SCAN_WORKDIR/{sid}/.

    Returns the Path to the scan-specific workdir. Each scan gets its own
    isolated directory so concurrent scans never clobber each other's
    temp files (httpx_targets.txt, ffuf_out.json, etc.).
    """
    workdir = settings.SCAN_WORKDIR / _validate_scan_id(sid)
    workdir.mkdir(parents=True, exist_ok=True)
    return workdir


def cleanup_scan_workdir(sid):
    """D-05: remove a scan's temp directory after completion.

    Called from session lifecycle cleanup. Safe to call multiple times;
    no-op if the directory doesn't exist. The same id validation as creation
    prevents a crafted session id from deleting a directory outside SCAN_WORKDIR.
    """
    workdir = settings.SCAN_WORKDIR / _validate_scan_id(sid)
    if workdir.exists():
        try:
            shutil.rmtree(workdir, ignore_errors=True)
        except Exception:
            pass


def sweep_orphan_scan_workdirs(keep_sids):
    """Restart recovery: remove per-scan workdirs whose session no longer exists.

    A crash between workdir creation and the first persist leaves a temp directory
    with no owning session record; nothing else ever cleans it. Only direct child
    DIRECTORIES of SCAN_WORKDIR are considered, each name passes the same validation
    as creation/cleanup, and known session ids are kept. Stray files are never
    touched. Returns the removed directory names. Call only under the storage
    single-writer lock (server lifespan), never at import time."""
    keep = {str(s) for s in (keep_sids or ())}
    removed = []
    try:
        entries = list(settings.SCAN_WORKDIR.iterdir())
    except OSError:
        return removed
    for entry in entries:
        try:
            if not entry.is_dir() or entry.name in keep:
                continue
            _validate_scan_id(entry.name)
            shutil.rmtree(entry, ignore_errors=True)
            removed.append(entry.name)
        except (exec_control.ExecutionIsolationError, OSError):
            continue
    return removed


def _engine_name(cmd):
    base = Path(cmd[0]).name.lower()
    for suffix in (".exe", ".bat", ".cmd", ".py"):
        base = base.removesuffix(suffix)
    return "Nuclei" if base == "nuclei" else base


def _run_scope():
    """Resolve (scope_prefix, cancellation_token) for the calling run.

    The execution_id contextvar binds this code to the EXACT execution it belongs
    to; only without it do we fall back to the session's latest execution. That
    fallback is the legacy seam (request-thread probes with a session_id set); a
    scan thread always carries its own execution_id, so a newer run attaching a
    newer execution can never redirect an older run's cancellation polling."""
    eid = get_execution_id()
    if eid:
        ctx = EXECUTIONS.get(eid)
        if ctx is not None:
            return (ctx.session_id or "", ctx.execution_id), ctx.cancellation_token
    sid = get_session_id()
    if not sid:
        return (), None
    ctx = EXECUTIONS.for_session(sid)
    if ctx is not None:
        return (sid, ctx.execution_id), ctx.cancellation_token
    return (sid,), None


def _last_run_key(engine):
    """Run-scoped `_LAST_RUN` key; bare engine name when no session context exists."""
    scope, _token = _run_scope()
    return scope + (engine,) if scope else engine


def _current_cancel_event():
    """Cancellation token of the execution this code belongs to (run-scoped)."""
    _scope, token = _run_scope()
    return token


def _clear_run(engine):
    """Discard the previous invocation's outcome before a new engine launch."""
    _LAST_RUN.pop(_last_run_key(engine), None)


def _failure_status(engine):
    """Distinguish a containment stop, an operator stop, and a timeout from a
    genuine engine failure."""
    info = _LAST_RUN.get(_last_run_key(engine)) or {}
    if info.get("containment_failed"):
        return "containment_failed"
    if info.get("canceled"):
        return "canceled"
    if info.get("timed_out"):
        return "timed_out"
    return "failed"


def _clip(text):
    text = (text or "").strip()
    return text[:500] if len(text) > 500 else text


def _terminate_engine_tree(proc, guard=None):
    """Terminate the engine's WHOLE process tree, then drain output with a bound.

    Killing only the root PID leaves grandchildren running, and a grandchild that
    inherited the output pipes keeps ``communicate()`` blocked even after the root
    exits. When a Job Object guard exists it is authoritative: TerminateJobObject
    reaps every member regardless of parent-PID linkage (launcher stubs can exit
    early and break the chain ``taskkill /T`` walks). The argv-based tree terminator
    remains the fallback. Every drain step is bounded so a pipe holder that cannot
    be reached can never hang the scan thread indefinitely."""
    from aegis.fabric.process_tree import terminate_process_tree
    if guard is not None:
        try:
            guard.terminate_all()
        except Exception:
            pass
    root_already_dead = proc.poll() is not None
    try:
        terminate_process_tree(proc.pid, root_already_dead=root_already_dead)
    except Exception:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.communicate(timeout=5)
        return
    except subprocess.TimeoutExpired:
        pass
    except (OSError, ValueError):
        return
    # A descendant still holds the pipes after tree termination: kill the root
    # again and give the drain one last bounded chance.
    try:
        proc.kill()
    except OSError:
        pass
    try:
        proc.communicate(timeout=5)
        return
    except (subprocess.TimeoutExpired, OSError, ValueError):
        pass
    # Pipes are STILL held by a descendant the tree kill could not reach. Never
    # close() the buffered streams here: their daemon reader threads block in
    # read() while holding the buffer lock, and close() waits on that lock for as
    # long as the orphan lives (observed: a full orphan-lifetime scan-thread
    # stall). Reap the exit code non-blockingly and leave the streams to the
    # reader threads, which unblock and close them when the orphan exits.
    try:
        proc.poll()
    except (OSError, ValueError):
        pass


def _spawn_engine_proc(cmd, env, cwd):
    """Spawn an engine run that is contained BEFORE it executes.

    On Windows the engine is launched suspended, assigned to a breakaway-locked
    Job Object (KILL_ON_JOB_CLOSE) and only then resumed, so cancel/timeout can
    reap the whole tree even when launcher stubs exit early and break the
    parent-PID chain.

    Fail-closed (Phase 2E W2/W1 integration): the child environment must be an
    explicit, validated mapping constructed by the launch-env builder. ``None``
    (which would inherit the parent environment) is refused. If containment or
    env validation cannot be established this raises
    :class:`EngineContainmentError` and no child is left running. There is no
    plain-Popen fallback. Returns ``(proc, guard)``.
    """
    from aegis.fabric import process_tree as pt
    from aegis.security.launch_env import LaunchEnvError, validate_engine_env
    if env is None:
        raise EngineContainmentError(
            "engine launch refused: child environment is missing (env=None would "
            "inherit the parent environment)")
    try:
        validate_engine_env(env)
    except LaunchEnvError as exc:
        raise EngineContainmentError(
            f"engine launch refused: invalid child environment: {exc}") from exc
    if not pt.IS_WINDOWS:
        raise EngineContainmentError(
            "engine launch refused: contained launch requires Windows "
            "(Job Object containment is unavailable on this platform)")

    def factory(argv, *, stdout, stderr, creationflags):
        return subprocess.Popen(
            argv, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
            text=True, errors="replace", env=env, cwd=cwd,
            creationflags=creationflags)

    try:
        contained = pt.create_contained_process(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            popen_factory=factory)
        return contained.proc, contained.guard
    except pt.ContainmentFailure as exc:
        raise EngineContainmentError(
            f"engine containment failed at {exc.stage}") from exc
    except Exception as exc:  # noqa: BLE001 - normalize to a single hard stop
        raise EngineContainmentError(f"engine containment failed: {exc}") from exc


def _run(cmd, timeout, env=None, cwd=None, cancel_event=None):
    """Run an engine to completion, timeout, or an active cancellation request.

    Every engine child is started through :func:`_spawn_engine_proc`, which is
    contained before execution and fail-closed: if containment cannot be
    established the run records ``containment_failed`` and returns ``None``.
    The child environment must be an explicit mapping (never ``None``).
    A pollable loop lets a stop request or the deadline terminate and reap the
    whole child tree instead of trusting the root exit alone.
    Outcome records are keyed by the calling run, never by engine name alone.
    """
    if env is None:
        engine = _engine_name(cmd)
        run_key = _last_run_key(engine)
        started = time.time()
        _LAST_RUN[run_key] = {"started": started, "exit_code": None,
                              "containment_failed": True}
        _log.error("engine.failed", "engine failed",
                   {"engine": engine, "exit_code": None,
                    "duration_ms": round((time.time() - started) * 1000.0, 1),
                    "error": "containment_failed: missing child environment (env=None)"})
        ui.warn(f"Engine {Path(cmd[0]).name} could not be contained and was not run.")
        return None
    engine = _engine_name(cmd)
    run_key = _last_run_key(engine)
    if cancel_event is None:
        cancel_event = _current_cancel_event()
    _log.info("engine.started", "engine started",
              {"engine": engine, "cmd": Path(cmd[0]).name})
    started = time.time()

    try:
        proc, guard = _spawn_engine_proc(cmd, env, cwd)
    except EngineContainmentError as exc:
        _LAST_RUN[run_key] = {"started": started, "exit_code": None,
                              "containment_failed": True}
        _log.error("engine.failed", "engine failed",
                   {"engine": engine, "exit_code": None,
                    "duration_ms": round((time.time() - started) * 1000.0, 1),
                    "error": _clip(f"containment_failed: {exc}")})
        ui.warn(f"Engine {Path(cmd[0]).name} could not be contained and was not run.")
        return None
    except OSError as exc:
        _LAST_RUN[run_key] = {"started": started, "exit_code": None}
        _log.error("engine.failed", "engine failed",
                   {"engine": engine, "exit_code": None,
                    "duration_ms": round((time.time() - started) * 1000.0, 1),
                    "error": _clip(str(exc))})
        ui.warn(f"Engine {cmd[0]} failed: {exc}")
        return None

    try:
        deadline = time.monotonic() + float(timeout)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _terminate_engine_tree(proc, guard)
                _LAST_RUN[run_key] = {"started": started, "exit_code": None,
                                      "timed_out": True}
                _log.error("engine.failed", "engine timed out",
                           {"engine": engine, "exit_code": None,
                            "duration_ms": round((time.time() - started) * 1000.0, 1)})
                ui.warn(f"Engine {Path(cmd[0]).name} timed out and was terminated.")
                return None
            if cancel_event is not None and bool(cancel_event.is_canceled()):
                _terminate_engine_tree(proc, guard)
                _LAST_RUN[run_key] = {"started": started, "exit_code": None,
                                      "canceled": True}
                _log.warning("engine.canceled", "engine stopped by operator request",
                             {"engine": engine, "exit_code": None,
                              "duration_ms": round((time.time() - started) * 1000.0, 1)})
                ui.warn(f"Engine {Path(cmd[0]).name} stopped by operator request.")
                return None
            try:
                stdout, stderr = proc.communicate(timeout=min(0.25, remaining))
                break
            except subprocess.TimeoutExpired:
                # Includes the root-exited-but-pipes-held case: a descendant still
                # holding the pipes is not a completed run; the deadline branch
                # terminates the whole tree instead of trusting the root exit alone.
                continue

        if proc.returncode != 0:
            detail = _clip((stderr or stdout or "")[:400])
            _LAST_RUN[run_key] = {"started": started, "exit_code": proc.returncode,
                                  "error": detail}
            _log.warning("engine.failed", "engine failed",
                         {"engine": engine, "exit_code": proc.returncode,
                          "duration_ms": round((time.time() - started) * 1000.0, 1),
                          "error": detail})
            return None
        _LAST_RUN[run_key] = {"started": started, "exit_code": proc.returncode}
        return subprocess.CompletedProcess(
            cmd, proc.returncode, _clip_engine_output(stdout),
            _clip_engine_output(stderr))
    finally:
        # Close the job on EVERY exit path: KILL_ON_JOB_CLOSE reaps any descendant
        # that outlived the engine (breakaway is locked, so nothing legitimately
        # escapes), and the handle never leaks. On normal completion the engine
        # has already exited and the job is empty.
        if guard is not None:
            try:
                guard.close()
            except Exception:
                pass


def _emit_completed(engine, findings_count):
    """OBS-4 completed record: emitted at the existing "completed" outcome seam, where
    the findings count is known. Skipped when the invocation already recorded a failure
    (exception or non-zero exit) so each invocation yields exactly one outcome record."""
    info = _LAST_RUN.get(_last_run_key(engine))
    if info is None or info["exit_code"] != 0:
        return
    _log.info("engine.completed", "engine completed",
              {"engine": engine, "exit_code": 0,
               "duration_ms": round((time.time() - info["started"]) * 1000.0, 1),
               "findings": findings_count})


def _tool(key):
    value = settings.PATHS.get(key)
    if not value:
        return None
    return Path(value)


# Non-mutating local executable checks used by deployment diagnostics. These never run
# a scan and never resolve a target; they only ask an already-installed binary to print
# its version. Results are cached for one hour so repeated health/check calls cannot
# spawn repeated child processes.
_ENGINE_KEYS = (("httpx", "httpx"), ("ffuf", "ffuf"),
                ("sqlmap", "sqlmap"), ("nuclei", "nuclei"))
_ENGINE_VERSION_FLAGS = {"httpx": "-version", "ffuf": "-V",
                         "sqlmap": "--version", "nuclei": "-version"}
_ENGINE_VERSION_TTL_S = 3600.0
_ENGINE_VERSION_TIMEOUT_S = 10.0
_ENGINE_VERSION_CACHE = {}
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*m")
_VERSION_RE = re.compile(
    r"\bv?(\d+\.\d+(?:\.\d+)?(?:[+#-][A-Za-z0-9_.-]+)?)\b")


def _parse_engine_version(name, stdout, stderr):
    if name == "httpx":
        return settings.extract_httpx_version(stdout, stderr)
    text = _ANSI_ESCAPE_RE.sub("", f"{stdout or ''}\n{stderr or ''}")
    candidates = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        lowered = stripped.lower()
        if name in lowered or "version" in lowered:
            candidates.insert(0, stripped)
        else:
            candidates.append(stripped)
    for line in candidates:
        match = _VERSION_RE.search(line)
        if match:
            return match.group(1)
    return None


def _probe_engine_version(name, executable):
    """Ask an installed engine to print its version, contained.

    Phase 2E W2: the probe is a child process like any other, so it goes through
    the contained launcher and fails closed. A containment failure means the
    version cannot be verified (``None``) — it is never conflated with a missing
    binary, and no uncontained fallback is attempted.
    """
    env = exec_control.safe_subprocess_env()
    try:
        proc, guard = _spawn_engine_proc(
            [str(executable), _ENGINE_VERSION_FLAGS[name]], env, None)
    except (EngineContainmentError, OSError):
        return None
    try:
        try:
            stdout, stderr = proc.communicate(timeout=_ENGINE_VERSION_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            _terminate_engine_tree(proc, guard)
            return None
        return _parse_engine_version(name, stdout, stderr)
    finally:
        if guard is not None:
            try:
                guard.close()
            except Exception:
                pass


def engine_status(refresh=False, include_path=False):
    """Report executable availability and cached version verification per engine.

    `available` means the configured path resolves to a file. `verified` additionally
    requires a parseable version string. A missing binary is never conflated with a
    present-but-unverifiable one.
    """
    now = time.time()
    status = {}
    for name, key in _ENGINE_KEYS:
        tool = _tool(key)
        available = bool(tool and tool.is_file())
        entry = {"available": available, "version": None, "verified": False}
        if include_path and tool is not None:
            entry["path"] = str(tool)
        if not available:
            status[name] = entry
            continue
        cached = _ENGINE_VERSION_CACHE.get(name)
        if (not refresh and cached and cached.get("path") == str(tool)
                and now - cached.get("checked", 0.0) < _ENGINE_VERSION_TTL_S):
            version = cached.get("version")
        else:
            version = _probe_engine_version(name, tool)
            _ENGINE_VERSION_CACHE[name] = {
                "path": str(tool), "checked": now, "version": version}
        entry["version"] = version
        entry["verified"] = bool(version)
        status[name] = entry
    return status


def _httpx_allow_entries(pinned_targets):
    """Build HTTPX's prefilter from AEGIS pins without weakening proxy scope.

    HTTPX resolves the input hostname before it applies `-allow`, even when
    `-proxy` is set. A loopback-only CIDR lets an explicitly authorized local
    hostname survive resolver divergence; TargetProxyGuard still connects only
    to the single IP pinned by AEGIS. Non-loopback pins remain exact addresses.
    """
    allowed = set()
    for target in pinned_targets:
        try:
            ip = ipaddress.ip_address(str(target.resolved_ip))
        except (ValueError, TypeError):
            continue
        if ip.is_loopback:
            allowed.add("127.0.0.0/8" if ip.version == 4 else "::1/128")
        else:
            allowed.add(str(ip))
    return sorted(allowed)


def _record_status(engine, status):
    """Record a per-engine outcome on the session (ENGINE_UNAVAILABLE/COMPLETED/...).

    Stored under session.data["engines"] as a merged map, so a missing engine is
    never conflated with a completed one downstream (honesty matrix row C6).
    """
    ui.emit_data("engines", {engine: status})


# ---------------------------------------------------------------------------
# httpx — URL / technology probe
# ---------------------------------------------------------------------------
_LAST_PROBE_RAW_BYTES: dict[str, bytes] = {}


def last_probe_raw_bytes(target):
    """The httpx NDJSON stdout of the most recent successful single-URL probe.

    The stash is keyed by the probed target so one request can never consume
    another target's authoritative bytes (cross-session / cross-principal
    isolation). Capability Fabric shadow import re-normalizes the SAME
    authoritative legacy bytes through the Fabric adapter (FX-020).
    """
    return _LAST_PROBE_RAW_BYTES.get((target or "").rstrip("/"))


def stash_probe_raw_bytes(target, raw):
    """Bounded authoritative-byte stash; oldest target is evicted at the cap."""
    key = (target or "").rstrip("/")
    if key in _LAST_PROBE_RAW_BYTES:
        del _LAST_PROBE_RAW_BYTES[key]
    _LAST_PROBE_RAW_BYTES[key] = raw
    while len(_LAST_PROBE_RAW_BYTES) > _PROBE_RAW_CACHE_CAP:
        _LAST_PROBE_RAW_BYTES.pop(next(iter(_LAST_PROBE_RAW_BYTES)))


def probe_urls(urls, sid=None):
    """Probe a list of URLs with httpx (status, tech, title, server, ip).

    Returns normalized response records.

    PR-SEC-08 D-05: when `sid` is provided, uses a per-scan temp directory
    instead of the shared SCAN_WORKDIR, eliminating file clobbering.
    """
    exe = _tool("httpx")
    if not exe or not exe.exists():
        ui.warn("httpx engine not found — skipping URL probing.")
        _record_status("httpx", "unavailable")
        return []

    workdir = make_scan_workdir(sid or get_session_id()) if (sid or get_session_id()) else settings.SCAN_WORKDIR
    workdir.mkdir(parents=True, exist_ok=True)
    url_file = workdir / "httpx_targets.txt"
    url_file.write_text("\n".join(urls), encoding="utf-8")

    # WP-03: authorize every destination before launch. httpx follows redirects only
    # with -fr/-fhr; those flags are deliberately absent. -location (display-only)
    # is removed so an redirect Location header is not copied into findings.
    pinned = exec_control.authorize_engine_targets(urls)
    # The bundled ProjectDiscovery build can ignore HTTP_PROXY on Windows and
    # connect directly. Pass its documented -proxy flag explicitly. `-allow`
    # contains only IPs authorized and pinned above; this also permits an
    # explicitly allowlisted loopback fixture without widening the target gate.
    allowed_ips = _httpx_allow_entries(pinned)
    with exec_control.TargetProxyGuard(pinned) as proxy:
        cmd = [
            str(exe), "-list", str(url_file),
            "-json", "-silent", "-no-color",
            # offline probes: no auto-update, no projectdiscovery cloud auth, no CDN lookup -
            # the default network calls can stall the scan for the full engine timeout.
            "-duc", "-auth=false", "-cdn=false",
            "-timeout", "20", "-retries", "1",
            "-status-code", "-title", "-tech-detect", "-web-server",
            "-content-length", "-ip",
            "-proxy", proxy.proxy_url,
        ]
        if allowed_ips:
            cmd.extend(["-allow", ",".join(allowed_ips)])
        exec_control.validate_engine_argv(cmd, "httpx", exe)
        env = exec_control.safe_subprocess_env(proxy=proxy.env())
        _clear_run("httpx")
        proc = _run(cmd, timeout=180, env=env,
                    cwd=exec_control.safe_subprocess_cwd(workdir, root=workdir))
    if proc is None:
        _record_status("httpx", _failure_status("httpx"))
        return []

    records = []
    for line in proc.stdout.splitlines():
        if not line.strip():
            continue
        try:
            raw = json.loads(line)
        except json.JSONDecodeError:
            continue
        records.append({
            "url": raw.get("url") or raw.get("input"),
            "status": raw.get("status_code"),
            "title": raw.get("title"),
            "server": raw.get("webserver"),
            "tech": raw.get("tech") or [],
            "content_length": raw.get("content_length"),
            "location": raw.get("location"),
            "ip": raw.get("host"),
            "cdn": raw.get("cdn"),
        })
    _emit_completed("httpx", len(records))
    _record_status("httpx", "completed")
    if len(urls) == 1:
        # single-URL probes (the fingerprint seam) leave authoritative legacy
        # bytes keyed by their target; a successful single-URL probe of the
        # same target later overwrites the entry with fresh bytes.
        stash_probe_raw_bytes(urls[0], proc.stdout.encode("utf-8"))
    else:
        # multi-URL probes share one stdout blob and never bind to a single
        # target's shadow import — evict stale entries so a later request can
        # never consume another execution's bytes for these targets.
        for _u in urls:
            _LAST_PROBE_RAW_BYTES.pop((_u or "").rstrip("/"), None)
    return records


def probe_tech_only(url):
    """Probe a single URL and return its tech/server record (for fingerprint)."""
    records = probe_urls([url])
    return records[0] if records else None


# ---------------------------------------------------------------------------
# ffuf — content discovery
# ---------------------------------------------------------------------------
def discover_content(target, sid=None):
    """Brute-force common paths with ffuf.

    Returns a list of discovered URLs with status + size.

    PR-SEC-08 D-05: when `sid` is provided, uses a per-scan temp directory.
    """
    exe = _tool("ffuf")
    wordlist = settings.PATHS["wordlists"] / "webcommon.txt"
    if not exe or not exe.exists() or not wordlist.exists():
        ui.warn("ffuf / wordlist missing — skipping content discovery.")
        _record_status("ffuf", "unavailable")
        return []

    base = target.rstrip("/")
    _scan_sid = sid or get_session_id()
    workdir = make_scan_workdir(_scan_sid) if _scan_sid else settings.SCAN_WORKDIR
    workdir.mkdir(parents=True, exist_ok=True)
    out_file = workdir / "ffuf_out.json"
    if out_file.exists():
        out_file.unlink()

    pinned = exec_control.authorize_engine_targets([base])
    cmd = [
        str(exe),
        "-u", f"{base}/FUZZ",
        "-w", str(wordlist),
        "-mc", "200,204,301,302,307,308,401,403,500",
        "-ac", "-t", "20", "-timeout", "15",
        "-s", "-of", "json", "-o", str(out_file),
    ]
    with exec_control.TargetProxyGuard(pinned) as proxy:
        # The bundled Go binary can ignore HTTP_PROXY; use ffuf's explicit
        # proxy flag so every request reaches the per-hop target guard.
        cmd.extend(["-x", proxy.proxy_url])
        exec_control.validate_engine_argv(cmd, "ffuf", exe)
        env = exec_control.safe_subprocess_env(proxy=proxy.env())
        _clear_run("ffuf")
        proc = _run(cmd, timeout=240, env=env,
                    cwd=exec_control.safe_subprocess_cwd(workdir, root=workdir))
    found = []
    if proc is None:
        _record_status("ffuf", _failure_status("ffuf"))
    if out_file.exists():
        try:
            payload = json.loads(out_file.read_text(encoding="utf-8"))
            for r in payload.get("results", []):
                found.append({
                    "url": r.get("url", "").rstrip("/"),
                    "status": r.get("status"),
                    "length": r.get("length"),
                })
        except (json.JSONDecodeError, OSError) as exc:
            ui.warn(f"ffuf output unreadable: {exc}")
    # fallback: parse silent stdout lines (they contain the matched URLs)
    if not found and proc is not None:
        for line in proc.stdout.splitlines():
            line = line.strip()
            if line.startswith("http"):
                found.append({"url": line.rstrip("/"), "status": None, "length": None})
    if proc is not None:
        _emit_completed("ffuf", len(found))
        _record_status("ffuf", "completed")
    return found


# ---------------------------------------------------------------------------
# sqlmap — SQL injection detection
# ---------------------------------------------------------------------------
def run_sqlmap(urls, sid=None):
    """Detect SQL injection on parameterized GET URLs using sqlmap.

    Runs in batch/smart mode; capped for time. Returns findings.

    PR-SEC-08 D-05: when `sid` is provided, uses a per-scan temp directory.
    """
    exe = _tool("sqlmap")
    if not exe or not exe.exists():
        ui.warn("sqlmap engine not found — skipping SQLi detection.")
        _record_status("sqlmap", "unavailable")
        return []

    candidates = [u for u in urls if "?" in u][:6]
    if not candidates:
        _record_status("sqlmap", "not-applicable")
        return []
    pinned = exec_control.authorize_engine_targets(candidates)

    findings = []
    _scan_sid = sid or get_session_id()
    workdir = (make_scan_workdir(_scan_sid) if _scan_sid else settings.SCAN_WORKDIR) / "sqlmap"
    workdir.mkdir(parents=True, exist_ok=True)
    ran = False
    canceled = False
    timed_out = False

    with exec_control.TargetProxyGuard(pinned) as proxy:
        env = exec_control.safe_subprocess_env(proxy=proxy.env())
        for url in candidates:
            try:
                out_dir = tempfile.mkdtemp(prefix="sqlmap_", dir=str(workdir))
            except OSError:
                out_dir = str(workdir)
            cmd = [
                str(exe), "-u", url,
                "--batch", "--smart", "--level=1", "--risk=1",
                "--timeout=15", "--retries=1", "--threads=2",
                "--flush-session", "--output-dir", out_dir,
                "--proxy", proxy.proxy_url,
            ]
            exec_control.validate_engine_argv(cmd, "sqlmap", exe)
            ui.info(f"sqlmap probing {url}")
            _clear_run("sqlmap")
            proc = _run(cmd, timeout=120, env=env,
                        cwd=exec_control.safe_subprocess_cwd(workdir, root=workdir.parent))
            if proc is None:
                failure = _failure_status("sqlmap")
                if failure == "canceled":
                    canceled = True
                    break
                if failure == "timed_out":
                    timed_out = True
                continue
            ran = True
            text = (proc.stdout or "") + (proc.stderr or "")
            low = text.lower()
            evidence_excerpt = _sqlmap_confirmation_excerpt(text)
            if evidence_excerpt:
                param = _sqlmap_param(text)
                findings.append({
                    "template_id": f"sqlmap-{param or 'param'}",
                    "name": "Potential SQL Injection (SQLMap; unverified)",
                    "severity": "high",
                    "info": (f"SQLMap emitted an injection-point confirmation for "
                             f"parameter {param or 'unknown'}. This tool observation is "
                             "unverified and requires independent reproduction."),
                    "matched_at": url,
                    "tags": ["sqli", "sqlmap", "injection"],
                    "source": "sqlmap",
                    "exploited": False,
                    "evidence": evidence_excerpt,
                    "reference": ["https://sqlmap.org"],
                })
    if ran:
        _emit_completed("sqlmap", len(findings))
    if canceled:
        _record_status("sqlmap", "canceled")
    elif ran:
        _record_status("sqlmap", "completed")
    elif timed_out:
        # No candidate ran to completion and at least one hit its deadline: a
        # timeout is not a genuine engine failure and never a completed run.
        _record_status("sqlmap", "timed_out")
    else:
        _record_status("sqlmap", "failed")
    return findings


def _sqlmap_param(text):
    for line in text.splitlines():
        m = "parameter:"
        low = line.lower()
        if m in low and "(get)" in low or "(post)" in low:
            return line.split(":")[-1].strip().split(" ")[0].strip("'\"")
    return None


def _sqlmap_confirmation_excerpt(text):
    """Keep only SQLMap's actual injection-point marker and parameter line.

    Heuristic words such as "might be vulnerable" can describe reflected input or
    an XSS heuristic, so they are not sufficient to create an SQLi finding.
    """
    lines = (text or "").splitlines()
    marker = next((line for line in lines
                   if "identified the following injection point" in line.lower()), None)
    if marker is None:
        return None
    parameter = next((line for line in lines
                      if line.strip().lower().startswith("parameter:")), None)
    selected = [marker]
    if parameter:
        selected.append(parameter)
    return "\n".join(selected)[:1000]


# ---------------------------------------------------------------------------
# nuclei — template-driven vulnerability scanning (all URLs)
# ---------------------------------------------------------------------------
def run_nuclei_multi(urls, tags=None, severity=None, timeout=420, sid=None):
    exe = _tool("nuclei")
    if not exe or not exe.exists():
        ui.warn("Nuclei engine not found — skipping active scan.")
        _record_status("Nuclei", "unavailable")
        return []

    _scan_sid = sid or get_session_id()
    workdir = make_scan_workdir(_scan_sid) if _scan_sid else settings.SCAN_WORKDIR
    workdir.mkdir(parents=True, exist_ok=True)
    url_file = workdir / "nuclei_targets.txt"
    url_file.write_text("\n".join(sorted(set(urls))), encoding="utf-8")

    pinned = exec_control.authorize_engine_targets(urls)
    cmd = [
        str(exe), "-list", str(url_file),
        "-ud", str(settings.PATHS["templates"]),
        "-jsonl", "-no-color", "-silent", "-nc", "-duc",
        # WP-03: documented Nuclei controls (-dr disable redirects, -lna restrict
        # local networks, -ni disable OAST, -auth=false disable cloud auth).
        "-dr", "-lna", "-ni", "-auth=false",
        "-rl", "150", "-c", "25", "-timeout", "20", "-retries", "1",
    ]
    if tags:
        cmd += ["-tags", ",".join(tags)]
    if severity:
        cmd += ["-severity", ",".join(severity)]

    exec_control.validate_engine_argv(cmd, "nuclei", exe)
    with exec_control.TargetProxyGuard(pinned) as proxy:
        env = exec_control.safe_subprocess_env({
            "NUCLEI_CONFIG_DIR": str(settings.PATHS["nuclei_cache"]),
            "NUCLEI_CACHE_DIR": str(settings.PATHS["nuclei_cache"]),
            "NUCLEI_TEMPLATES": str(settings.PATHS["templates"]),
        }, proxy=proxy.env())
        cmd.extend(["-proxy", proxy.proxy_url])
        exec_control.validate_engine_argv(cmd, "nuclei", exe)
        ui.info("Launching Nuclei engine across all discovered URLs (this is the live probe phase)...")
        _clear_run("Nuclei")
        proc = _run(cmd, timeout=timeout, env=env,
                    cwd=exec_control.safe_subprocess_cwd(workdir, root=workdir))
    if proc is None:
        _record_status("Nuclei", _failure_status("Nuclei"))
        return []

    findings = []
    for line in proc.stdout.splitlines():
        if not line.strip():
            continue
        try:
            raw = json.loads(line)
        except json.JSONDecodeError:
            continue
        f = normalize_finding(raw)
        if f:
            findings.append(f)
    _emit_completed("Nuclei", len(findings))
    _record_status("Nuclei", "completed")
    return findings


def normalize_finding(raw):
    info = raw.get("info", {})
    return {
        "template_id": raw.get("template-id"),
        "name": info.get("name"),
        "severity": info.get("severity", "info"),
        "matched_at": raw.get("matched-at"),
        "info": info.get("description", ""),
        "tags": info.get("tags", []),
        "source": "Nuclei",
        "exploited": False,
        "reference": info.get("reference", [])[:3],
        # Preserve actual scanner output metadata; a URL alone is not evidence.
        # Nuclei's match record is still an observation until independently verified.
        "evidence": json.dumps({
            key: raw[key] for key in (
                "template-id", "matcher-name", "type", "host", "matched-at", "timestamp"
            ) if key in raw
        }, sort_keys=True),
        "verification_status": "unverified",
    }
