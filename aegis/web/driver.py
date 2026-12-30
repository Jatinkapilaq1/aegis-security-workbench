import copy
import hashlib
import json
import os
import queue
import re
import secrets
import threading
import time
from uuid import uuid4

from config import settings
from aegis import ui
from aegis import agent
from aegis.execution import ExecutionContext, ExecutionController, EXECUTIONS
from aegis.intel import evidence
from aegis.intel import investigation as investigation_mod
from aegis.intel import proof as proof_mod
from aegis.intel import visual as visual_mod
from aegis.intel.engines import cleanup_scan_workdir
from aegis.reasoning import freshness, graph as graph_mod
from aegis.observability.trace import (set_session_id, reset_session_id,
                                       set_execution_id, reset_execution_id)
from aegis.storage.confined import authorize_product_write


class StopRequested(BaseException):
    """Control-flow interrupt (CR2 R5): cooperative stop at the next stage boundary.

    Deliberately a BaseException (like KeyboardInterrupt) so ui._emit's `except Exception`
    swallow-guard cannot hide it - it must reach the Session._run checkpoint handler."""


# A prompt gate must remain bounded, but a stop request must not wait for the old
# 600-second timeout. Poll often enough to wake promptly; the deadline is unchanged.
PROMPT_WAIT_SECONDS = 600
ANSWER_POLL_SECONDS = 0.2

# P0-B: an absent/empty/sentinel organization is UNKNOWN, never "the current org".
# Unknown-org records are preserved on disk but cannot satisfy an organization-scoped
# authorization check. No routine code path assigns one.
_UNKNOWN_ORG_VALUES = frozenset({"", "none", "null", "unknown", "anonymous"})


def normalize_org_id(value):
    """Normalize a persisted or request-resolved organization id.

    Returns None for missing/empty/unknown sentinels. A non-empty org id is treated as
    an opaque server-side identifier; validity/membership is resolved elsewhere.
    """
    if value is None:
        return None
    text = str(value).strip()
    if text.lower() in _UNKNOWN_ORG_VALUES:
        return None
    return text


class Session:
    def __init__(self, sid, target, restored=False, owner="anonymous", org_id=None):
        self.sid = sid
        self.target = target
        self.owner = owner
        self.org_id = normalize_org_id(org_id)
        # P14-08: the instance identity of THIS live session object. It is
        # generated fresh per construction, so a session rebuilt from disk on a
        # later process carries a different epoch than the one that wrote its
        # bag. `planning_contract_v1` §2.3 item 3 requires that a step approval
        # "did not survive a restart" (§10: restart = history + re-consent), and
        # a persisted bag alone cannot say which process wrote it - only a live
        # session can. It is deliberately NOT persisted: persisting it would let a
        # restored bag present the previous process's identity as its own.
        self.epoch = "epoch:" + secrets.token_hex(8)
        self.events = []
        self.data = {}
        self.state = "pending"          # pending | starting | running | done | error
        self.report = None
        self.error = None
        self.cond = threading.Condition()
        self.answers = queue.Queue()
        self.thread = None
        self.created_at = time.time()
        self.finished_at = None
        # Architectural Correction #1: one execution per run of this session's pipeline.
        # Cancellation flows through the execution context's token, not a session flag.
        self.execution = ExecutionContext(session_id=sid)
        if not restored:
            self.attach_ui()

    # ---- ui hooks ----
    def emit(self, kind, text):
        if kind == "header" and self.execution.checkpoint("header"):
            # R5: cooperative stop at a header boundary - append the boundary + an
            # honest interrupted marker, keep partials, then abort the pipeline.
            self.data["interrupted"] = True
            self.execution.mark_canceled()
            self._append({"kind": "header", "text": text, "ts": time.time()})
            self._append({"kind": "interrupted",
                          "text": "Assessment interrupted at a checkpoint - partial "
                                  "results preserved.",
                          "ts": time.time()})
            raise StopRequested()
        self._append({"kind": kind, "text": text, "ts": time.time()})

    def emit_data(self, kind, payload):
        """Store one structured data snapshot and bump its durable snapshot version.

        CR3 (feature-gated): `data:findings` and `data:attack` are the normalization
        boundary where the evidence index and attack graph are deterministically derived
        and emitted in order (`data:findings` -> `data:evidence` ->
        `data:attack` -> `data:attack_graph`). Derivation runs **after** the source
        payload is stored, so projections always reflect the data they were derived from.
        The agent is untouched; the projection is additive and reversed when
        AEGIS_FEATURE_INVESTIGATE is off.
        """
        derived_kind = None
        derived_payload = None
        if settings.FEATURE_INVESTIGATE and kind in freshness.SNAPSHOT_KINDS:
            freshness.bump(self, kind)
        with self.cond:
            if kind in ("engines", "capability_runs", "capability_attempts") \
                    and isinstance(self.data.get(kind), dict) \
                    and isinstance(payload, dict):
                self.data[kind] = {**self.data[kind], **payload}
            else:
                self.data[kind] = payload
            if settings.FEATURE_INVESTIGATE and kind == "findings":
                # The findings emission IS the latest engine observation boundary.
                # Evidence captured from it is current; evidence captured before a
                # later emission is stale and must not be presented as fresh.
                self.data["_evidence_observation_at"] = time.time()
                derived_kind, derived_payload = "evidence", _evidence_projection(self)
            elif settings.FEATURE_INVESTIGATE and kind == "attack":
                derived_kind, derived_payload = "attack_graph", _graph_projection(self)
            if derived_kind:
                self.data[derived_kind] = derived_payload
                freshness.bump(self, derived_kind)
                _publish_artifacts(self, derived_kind, derived_payload)
        self._append({"kind": f"data:{kind}", "text": kind, "ts": time.time()})
        if derived_kind:
            self._append({"kind": f"data:{derived_kind}", "text": derived_kind,
                          "ts": time.time()})

    def rederive(self):
        """Re-run the deterministic derivation from the latest session data (§5.3 step 4).

        Same algorithm as the emission-time derivation; re-emits `data:evidence` and
        `data:attack_graph` in order so the bus projects `evidence.updated` then
        `attack_graph.updated` and the render returns to `current`. No-op when the
        feature is off. Reuses emit_data so snapshot versions bump exactly as they do on
        the live path, and the graph envelope records the re-derived evidence version.
        """
        if not settings.FEATURE_INVESTIGATE:
            return False
        idx = _evidence_projection(self)
        self.emit_data("evidence", idx)
        _publish_artifacts(self, "evidence", idx)
        g = _graph_projection(self)
        self.emit_data("attack_graph", g)
        _publish_artifacts(self, "attack_graph", g)
        return True

    # ---- OR-2A investigative records (additive, session-scoped, persisted) ----
    def _emit_investigations(self):
        """Emit the `data:investigations` notification (bus -> `investigation.updated`).
        This is a notification surface only; canonical persistence is the session index
        (docs/specs/event_protocol_v1.md §3)."""
        self._append({"kind": "data:investigations", "text": "investigations",
                      "ts": time.time()})

    def investigation_add(self, record):
        """Append an investigative record (question/hypothesis/test/result/pivot/surprise/
        relationship) to the session's durable index. Additive; works whether or not
        AEGIS_FEATURE_INVESTIGATE is enabled (OR-2A §12/§13). Returns the stable record_id.
        """
        rid = investigation_mod.add(self, record)
        persist(self)
        self._emit_investigations()
        return rid

    def investigation_transition(self, rid, to, reason=None, by="aegis"):
        rec = investigation_mod.transition(self, rid, to, reason=reason, by=by)
        persist(self)
        self._emit_investigations()
        return rec

    def investigation_complete_test(self, rid, result_record=None, by="engine-derived"):
        rec, result_id = investigation_mod.complete_test(self, rid,
                                                         result_record=result_record,
                                                         by=by)
        persist(self)
        self._emit_investigations()
        return rec, result_id

    def investigation_records(self, record_type=None):
        return investigation_mod.list_by_session(self, record_type=record_type)

    def investigation_resolve(self, rid):
        return investigation_mod.resolve(self, rid)

    def investigations_index(self):
        """The durable session index; legacy sessions yield an empty store, never an
        exception (OR-2A §13)."""
        return investigation_mod._store(self)

    # ---- OR-2B1 execution-proof ledger (additive, session-scoped, persisted) ----
    def _emit_proof(self):
        """Emit the `data:proof` notification (bus -> `proof.updated`). Notification
        surface only; canonical persistence is the session index
        (docs/specs/proof_contract_v1.md §4)."""
        self._append({"kind": "data:proof", "text": "proof",
                      "ts": time.time()})

    def proof_add(self, record):
        """Append an execution-proof record (http_exchange / command_execution /
        output_excerpt / redaction / proof_artifact) to the session's durable ledger.
        Additive; works whether or not AEGIS_FEATURE_PROOF is enabled (OR-2B1 §18).
        Returns the stable proof_id."""
        pid = proof_mod.add(self, record)
        persist(self)
        self._emit_proof()
        return pid

    def proof_records(self, proof_type=None):
        return proof_mod.list_by_session(self, proof_type=proof_type)

    def proof_resolve(self, pid):
        return proof_mod.resolve(self, pid)

    def proof_client_view(self, pid):
        rec = proof_mod.resolve(self, pid)
        return proof_mod.client_view(self, rec) if rec is not None else None

    def proof_index(self):
        """The durable session ledger; legacy sessions yield an empty store, never an
        exception (OR-2B1 §18)."""
        return proof_mod._store(self)

    # ---- OR-2B2 visual evidence (additive, session-scoped, persisted) ----
    def _emit_visuals(self):
        """Emit the `data:visuals` notification (bus -> `visual.updated`). Notification
        surface only; canonical persistence is the session index
        (docs/specs/visual_evidence_contract_v1.md §4)."""
        self._append({"kind": "data:visuals", "text": "visuals",
                      "ts": time.time()})

    def visual_add(self, record, raw_bytes=None):
        """Append a visual evidence record (+ its image artifacts) to the session's
        durable store. Additive; works whether or not AEGIS_FEATURE_VISUAL is enabled
        (OR-2B2 §26). Returns the stable visual_id."""
        vid = visual_mod.add(self, record, raw_bytes=raw_bytes)
        persist(self)
        self._emit_visuals()
        return vid

    def visual_records(self):
        return visual_mod.list_by_session(self)

    def visual_resolve(self, vid):
        return visual_mod.resolve(self, vid)

    def visual_client_view(self, vid):
        rec = visual_mod.resolve(self, vid)
        return visual_mod.client_view(self, rec) if rec is not None else None

    def visual_index(self):
        """The durable session store; legacy sessions yield an empty store, never an
        exception (OR-2B2 §26)."""
        return visual_mod._store(self)

    def ask(self, prompt, default=None, prompt_type=None):
        if "website link" in prompt.lower():
            return self.target          # target is set at session creation
        self._append({"kind": "prompt", "text": prompt, "default": default,
                      "prompt_type": prompt_type, "ts": time.time()})
        deadline = time.monotonic() + PROMPT_WAIT_SECONDS
        while True:
            # A stop request is a first-class wakeup, not a 600-second wait. Check it
            # before and after each bounded queue get so cancel wins even if an answer
            # is racing in. The timeout path keeps its original honest message.
            if self.execution.cancel_request_active():
                self._append({"kind": "error",
                              "text": f"Stopped waiting for an answer to: {prompt}",
                              "canceled": True, "ts": time.time()})
                return default or ""
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._append({"kind": "error",
                              "text": f"Timed out waiting for an answer to: {prompt}",
                              "ts": time.time()})
                return default or ""
            try:
                answer = self.answers.get(timeout=min(ANSWER_POLL_SECONDS, remaining))
            except queue.Empty:
                continue
            if self.execution.cancel_request_active():
                self._append({"kind": "error",
                              "text": f"Stopped waiting for an answer to: {prompt}",
                              "canceled": True, "ts": time.time()})
                return default or ""
            return answer

    def attach_ui(self):
        ui.attach(self.sid, self.emit, self.ask, self.emit_data, self.session_data)

    def session_data(self, kind):
        """Read one of this session's data bags back (P15-04, E7b).

        The reader half of the hook registered in ``attach_ui``. ``emit_data``
        merges, so a producer needs to know what the bag already holds before it
        appends - a process-local counter cannot answer that after a restart,
        because the bag outlives the process. Returns ``{}`` rather than raising,
        so an unreadable bag looks empty to the caller.
        """
        with self.cond:
            value = self.data.get(kind)
        return dict(value) if isinstance(value, dict) else {}

    # ---- lifecycle ----
    def start(self, on_finish=None):
        """Start the scan thread. `on_finish` (PR-SEC-04 concurrency slot release) is
        invoked once after _run returns — after persist, so the slot covers the scan's
        entire execution lifetime.

        One execution per RUN: a re-run gets a fresh context and token, never the
        previous run's state — an old stop request or terminal outcome must not leak
        into the new run. Starting while the previous scan thread is still alive is
        refused: two live pipelines on one session would clobber each other's data."""
        def _run_and_finish():
            try:
                self._run()
            finally:
                if on_finish is not None:
                    try:
                        on_finish()
                    except Exception:
                        pass

        # Check-and-arm is one critical section. Two concurrent /scan requests could
        # otherwise both pass the live-thread check and start two pipelines that write
        # the same session data bag. `starting` is the transient armed state; a failed
        # launch rolls all of it back before another request can observe a live run.
        with self.cond:
            if self.thread is not None and self.thread.is_alive():
                raise RuntimeError(f"session {self.sid} already has a live execution")
            previous_state = self.state
            previous_execution = self.execution
            ctx = ExecutionContext(session_id=self.sid)
            self.execution = ctx
            self.state = "starting"
            ctx.start()
            EXECUTIONS.attach(self)
            thread = threading.Thread(target=_run_and_finish, daemon=True)
            self.thread = thread
            # Publish `running` BEFORE the thread can execute. The worker finishes and
            # sets `done` very quickly in tests and in cheap runs; publishing after
            # start() would race that completion and leave a finished run looking live.
            self.state = "running"
            try:
                thread.start()
            except BaseException:
                self.execution = previous_execution
                self.thread = None
                self.state = previous_state
                EXECUTIONS.detach(self, ctx)
                raise

    def _run(self):
        # PR-SEC-08 D-05: set session_id context var so engine functions
        # can create per-scan temp directories under scan_tmp/{sid}/.
        token = set_session_id(self.sid)
        # Bind engine work to THIS run's execution (not the session's latest):
        # cancellation polling and outcome records stay with the exact execution
        # even if a newer run attaches a newer context mid-flight.
        exec_token = set_execution_id(self.execution.execution_id)
        try:
            agent.run()
            self.state = "done"
            self.execution.complete("done")
            self._append({"kind": "done", "text": "Scan complete.", "ts": time.time()})
        except StopRequested:
            self.state = "done"
            self.execution.complete("canceled")
            self._append({"kind": "done",
                          "text": "Scan interrupted - partial results preserved.",
                          "ts": time.time()})
        except Exception as exc:
            self.state = "error"
            self.error = str(exc)
            self.execution.complete("error", error=exc)
            self._append({"kind": "error", "text": f"Scan failed: {exc}", "ts": time.time()})
        finally:
            reset_execution_id(exec_token)
            reset_session_id(token)
            self.finished_at = time.time()
            with self.cond:
                self.data["_last_execution_finished_at"] = self.finished_at
            ui.detach(self.sid)
            with self.cond:
                self.cond.notify_all()
            persist(self)
            # D-05: clean up per-scan temp directory after persist
            cleanup_scan_workdir(self.sid)

    def post_answer(self, answer):
        with self.cond:
            for ev in reversed(self.events):
                if ev.get("kind") == "prompt" and not ev.get("answered"):
                    ev["answered"] = answer
                    break
        self.answers.put(answer or "")

    def fail(self, message):
        self._append({"kind": "error", "text": message, "ts": time.time()})

    def _append(self, event):
        with self.cond:
            self.events.append(event)
            if len(self.events) > 4000:
                self.events = self.events[-2000:]
            self.cond.notify_all()

    def snapshot(self, since=0):
        with self.cond:
            return {
                "state": self.state,
                "error": self.error,
                "report": self.report,
                # OR-2B1 authorization gate: the raw execution-proof ledger is never part
                # of the HTTP-facing data bag (client callers receive the client-safe
                # `proof.updated` event projection instead, never INTERNAL/SENSITIVE/
                # NEVER_REPORT records or raw artifact paths).
                # OR-2B2: the raw visual ledger (artifact refs + internal paths) is
                # likewise excluded from the HTTP-facing data bag; visuals surface only
                # through the client-safe `visual.updated` projection and the gated
                # metadata/image endpoints.
                "data": {k: v for k, v in self.data.items()
                         if k not in ("findings_raw", "proof", "visuals")},
                "events": self.events[since:],
                "next": len(self.events),
                "execution": {"execution_id": self.execution.execution_id,
                              "state": self.execution.state,
                              "active_stage": self.execution.active_stage,
                              "cancel_reason": self.execution.metadata.get("cancel_reason")},
            }

    # ---- persistence ----
    def to_dict(self):
        with self.cond:
            # Snapshot under the lock. Returning live references let a concurrent
            # engine/UI mutation continue while json.dumps serialized the session,
            # producing a torn record with mixed generations.
            return {
                "sid": self.sid,
                "target": self.target,
                "owner": self.owner,
                "org_id": self.org_id,
                "events": copy.deepcopy(self.events),
                "data": copy.deepcopy(self.data),
                "state": self.state,
                "report": copy.deepcopy(self.report),
                "error": self.error,
                "created_at": self.created_at,
                "finished_at": self.finished_at,
                "execution": self.execution.to_dict(),
            }

    @classmethod
    def from_dict(cls, payload):
        if not isinstance(payload, dict):
            raise ValueError("session record is not an object")
        sid = payload.get("sid")
        target = payload.get("target")
        if not isinstance(sid, str) or not sid or not isinstance(target, str):
            raise ValueError("session record has invalid sid/target")
        _validate_session_id(sid)
        if not isinstance(payload.get("data", {}), dict) \
                or not isinstance(payload.get("events", []), list):
            raise ValueError("session record has invalid data/events shape")
        s = cls(payload["sid"], payload["target"], restored=True,
                owner=payload.get("owner") or "anonymous",
                org_id=payload.get("org_id"))
        s.events = payload.get("events", [])
        s.data = payload.get("data", {})
        s.state = payload.get("state", "done")
        s.report = payload.get("report")
        s.error = payload.get("error")
        s.created_at = payload.get("created_at", time.time())
        s.finished_at = payload.get("finished_at")
        exec_payload = payload.get("execution")
        if exec_payload is None:
            # legacy persisted sessions carried a bare stop_requested flag
            exec_payload = {"state": "canceled" if payload.get("stop_requested") else "done",
                            "metadata": {"cancel_reason": "stop requested before restart"
                                         if payload.get("stop_requested") else None}}
        s.execution = ExecutionContext.from_dict(exec_payload, session_id=s.sid)
        return s


def _validate_session_id(sid):
    """S7-B07: session ids are filenames; never let them carry path syntax.

    Generated ids are hex tokens, but restored/imported records can supply sid.
    Reject separators, absolute paths, NUL and dot segments before any path is
    built. Legacy ids used by tests and existing stores (alphanumeric, '-', '_')
    remain valid.
    """
    if not isinstance(sid, str) or not sid:
        raise ValueError("session record has invalid sid")
    if "\x00" in sid or "/" in sid or "\\" in sid or os.path.isabs(sid):
        raise ValueError("session record has invalid sid")
    if sid in (".", ".."):
        raise ValueError("session record has invalid sid")
    return sid


def session_path(sid):
    return settings.PATHS["sessions"] / f"{_validate_session_id(sid)}.json"


_PERSIST_LOCK = threading.RLock()


def persist(session):
    """Persist a finished session to disk so it survives restarts (PR-4 SR-4: atomic).

    Writes to a unique temporary sibling then atomically replaces the target.
    Concurrent in-process writes are serialized, so a failed write leaves the previous
    complete file and a torn file never lands in the store."""
    with _PERSIST_LOCK:
        tmp = None
        try:
            path = session_path(session.sid)
            # Unique staging names avoid collisions across threads/processes;
            # the in-process lock also preserves write order for this worker.
            tmp = path.with_name(f"{path.name}.{uuid4().hex}.tmp")
            # S8/S7-B06: both endpoints must stay inside the product sessions root.
            tmp = authorize_product_write(
                tmp, roots=(settings.PATHS["sessions"].resolve(strict=False),))
            path = authorize_product_write(
                path, roots=(settings.PATHS["sessions"].resolve(strict=False),))
            tmp.write_text(json.dumps(session.to_dict(), ensure_ascii=False),
                           encoding="utf-8")
            os.replace(tmp, path)
            return True
        except Exception as exc:
            ui.warn(f"Could not persist session {session.sid}: {exc}")
            if tmp is not None:
                try:
                    tmp.unlink(missing_ok=True)
                except OSError:
                    pass
            return False


class Registry:
    def __init__(self):
        self.sessions = {}
        self.lock = threading.Lock()
        self._load()

    def _load(self):
        try:
            for path in settings.PATHS["sessions"].glob("*.json"):
                try:
                    payload = json.loads(path.read_text(encoding="utf-8"))
                    s = Session.from_dict(payload)
                    if s.state in ("starting", "running", "pending"):
                        # Restart recovery: the process died before this run finished.
                        # `starting` is the armed-but-not-yet-running state; it is just
                        # as stale after a crash. Normalize the record honestly
                        # (marker + event; from_dict already resolved the execution to
                        # canceled-by-restart).
                        s.state = "done"
                        s.data["interrupted"] = True
                        s.execution.metadata.setdefault(
                            "cancel_reason", "interrupted by restart")
                        s._append({"kind": "interrupted",
                                   "text": "Assessment interrupted by restart - partial "
                                           "results preserved.",
                                   "ts": time.time()})
                        if payload.get("state") in ("starting", "running"):
                            # A crashed STARTING/MID-RUN record must never claim a live
                            # run again: persist the repair durably. Idempotent - the
                            # persisted state is now done, so a reload is a no-op.
                            persist(s)
                        # A never-started "pending" record is normalized in memory
                        # ONLY: loading must not rewrite a record that never ran
                        # (pinned atomic-replace contract, test_report_path_security
                        # ::test_registry_persist_reports_atomic_replace_failure).
                        # The normalization reaches disk on the session's next
                        # legitimate persist.
                    self.sessions[s.sid] = s
                except (json.JSONDecodeError, OSError, KeyError, ValueError,
                        TypeError) as exc:
                    ui.warn(f"skipping torn session file {path.name}: {exc} (SR-4)")
        except OSError:
            pass

    def create(self, target, owner="anonymous", org_id=None):
        """Create a session, reusing an active session for the same org/owner/target.

        PR-SEC-02 (§5.5): reuse is same-owner-only. P0-B extends that key to the
        server-resolved organization: `(org_id, owner, target)`. Same owner and target in
        different organizations MUST NOT share a session, and an unknown-org legacy
        session is never reused by an organization-scoped request. Session ids are
        128-bit secrets (defense-in-depth only; ownership, not id strength, is the
        authorization control)."""
        target = target.strip()
        org_id = normalize_org_id(org_id)
        with self.lock:
            active = [s for s in self.sessions.values()
                      if s.state in ("starting", "pending", "running")
                      and s.target == target
                      and (getattr(s, "owner", None) or "anonymous") == owner
                      and normalize_org_id(getattr(s, "org_id", None)) == org_id]
            if active:
                return active[0].sid, True
            sid = secrets.token_hex(16)
            self.sessions[sid] = Session(sid, target, owner=owner, org_id=org_id)
            self._prune()
            return sid, False

    def get(self, sid):
        with self.lock:
            return self.sessions.get(sid)

    def list(self):
        """Deduplicated session list: one entry per (org_id, target, owner).

        PR-SEC-02 (§5.5/§5.6): the dedup key includes owner so one identity's scan of a
        target can never mask another identity's session for that target. P0-B adds the
        server-resolved organization so two organizations' sessions are never collapsed.
        In anonymous mode org_id is None and owner is "anonymous", so the key collapses
        to target and remains byte-identical to the pre-PR-SEC-02 behavior."""
        with self.lock:
            sessions = list(self.sessions.values())
        by_target = {}
        for s in sessions:
            key = (normalize_org_id(getattr(s, "org_id", None)),
                   s.target, getattr(s, "owner", None) or "anonymous")
            prev = by_target.get(key)
            if prev is None or s.created_at >= prev.created_at:
                by_target[key] = s
        ordered = sorted(by_target.values(), key=lambda s: s.created_at, reverse=True)
        result = []
        for s in ordered:
            findings = s.data.get("findings", []) or []
            sev = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
            for f in findings:
                sev[f.get("severity", "info")] = sev.get(f.get("severity", "info"), 0) + 1
            # Additive inventory fields (Slice 3): the session inventory describes each
            # session's outcome - risk score, finish time, and the report it produced.
            # None of these change existing fields; the dashboard/report-history journeys
            # read them without any new endpoint.
            risk = (s.data.get("risk") or {}).get("score")
            report = s.report or (s.data.get("report") or {}).get("path")
            if report:
                report = report.replace("\\", "/").rsplit("/", 1)[-1]
            result.append({
                "sid": s.sid, "target": s.target, "state": s.state,
                "org_id": normalize_org_id(getattr(s, "org_id", None)),
                "findings": len(findings),
                "severity": sev,
                "risk": risk,
                "ts": s.created_at,
                "finished_at": s.finished_at,
                "report": report or None,
            })
        return result

    def persist(self, sid):
        """Durably write one session to data/sessions/{sid}.json (remediation contract
        §12: the additive `remediation` slice rides the session JSON). Safe to call on a
        live session; a no-op if the sid is unknown."""
        with self.lock:
            s = self.sessions.get(sid)
        if s is not None:
            return persist(s)
        return False

    def lookup(self, host, org_id=None):
        """Best matching finished session for a hostname (exact then subdomain).

        When ``org_id`` is supplied, candidates are restricted to that organization;
        unknown-org legacy sessions never match an organization-scoped lookup.
        """
        with self.lock:
            sessions = list(self.sessions.values())
        if org_id is not None:
            wanted = normalize_org_id(org_id)
            sessions = [s for s in sessions
                        if normalize_org_id(getattr(s, "org_id", None)) == wanted]
        return lookup_session(host, sessions)


    def _prune(self):
        # keep at most 12 distinct sessions; drop oldest finished ones
        if len(self.sessions) <= 12:
            return
        finished = [s for s in self.sessions.values() if s.state in ("done", "error")]
        # max(0, ...): with fewer than 6 finished sessions a negative slice would
        # otherwise drop the NEWEST finished records instead of nothing.
        for s in sorted(finished, key=lambda s: s.created_at)[:max(0, len(finished) - 6)]:
            del self.sessions[s.sid]
            # Durable pruning: the on-disk record and the per-scan workdir go with
            # the session, otherwise a restart resurrects pruned history and orphan
            # temp dirs accumulate forever.
            try:
                session_path(s.sid).unlink(missing_ok=True)
            except OSError:
                pass
            try:
                cleanup_scan_workdir(s.sid)
            except Exception:
                pass


def lookup_session(host, sessions):
    """Return the most recent exact/subdomain match from the supplied sessions."""
    host = (host or "").strip().lower().rstrip(".").split(":")[0]
    if not host:
        return None
    exact, sub = [], []
    for s in sessions:
        try:
            thost = re.sub(r"^https?://", "", s.target).split("/")[0]
            thost = thost.split(":")[0].lower().rstrip(".")
        except Exception:
            continue
        if thost == host:
            exact.append(s)
        elif host.endswith("." + thost) or thost.endswith("." + host):
            sub.append(s)
    pool = exact or sub
    if not pool:
        return None
    return max(pool, key=lambda s: s.created_at)


REGISTRY = Registry()


def _graph_for_session(session):
    """Deterministic attack graph from the latest session data (no LLM)."""
    findings = session.data.get("findings") or []
    attack = session.data.get("attack") or {}
    evidence_index = (session.data.get("evidence") or {}) or {}
    attack_version = freshness.versions(session).get("attack", 0)
    return graph_mod.build_attack_graph(
        findings, attack, session.sid,
        evidence=evidence_index.get("evidence") or [],
        entry=session.target, attack_version=attack_version)


def _evidence_projection(session, derived_on_read=False):
    """Build the evidence index and attach its freshness envelope."""
    idx = evidence.evidence_for_session(session)
    freshness.attach(session, idx, "evidence", freshness.EVIDENCE_INPUTS,
                     partial_reason=(freshness.REASON_DERIVED_ON_READ
                                     if derived_on_read else None))
    return idx


def _graph_projection(session, derived_on_read=False):
    """Build the attack graph and attach its freshness envelope."""
    g = _graph_for_session(session)
    freshness.attach(session, g, "attack_graph", freshness.GRAPH_INPUTS,
                     partial_reason=(freshness.REASON_DERIVED_ON_READ
                                     if derived_on_read else None))
    return g


def _projection_fingerprint(payload):
    """Content fingerprint of a projection, excluding the derivation timestamp.

    Two derivations of unchanged inputs differ only in ``envelope.derived_at``;
    that difference is not new content and must not mint a new artifact version.
    Returns None when the payload cannot be canonically serialized."""
    try:
        clone = json.loads(json.dumps(payload, ensure_ascii=False))
    except (TypeError, ValueError):
        return None
    if isinstance(clone, dict):
        envelope = clone.get("envelope")
        if isinstance(envelope, dict):
            envelope.pop("derived_at", None)
    try:
        canonical = json.dumps(clone, ensure_ascii=False, sort_keys=True,
                               separators=(",", ":"))
    except (TypeError, ValueError):
        return None
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _publish_artifacts(session, kind, payload):
    """Versioned/append-only artifacts for the investigation projections (§4.1).

    A re-derivation whose content is unchanged (only ``envelope.derived_at`` moved)
    reuses the latest ready artifact instead of minting a duplicate version; any
    real content change still produces a new version."""
    try:
        from aegis.artifacts import REGISTRY as artifact_registry
        atype = {"evidence": "evidence_index",
                 "attack_graph": "attack_graph"}.get(kind)
        if atype is None:
            return
        fingerprint = _projection_fingerprint(payload)
        latest = artifact_registry.latest(session.sid, atype)
        if (fingerprint is not None and latest is not None
                and latest.get("status") == "ready"
                and latest.get("content_hash") == fingerprint):
            return
        artifact_registry.create(session.sid, atype, payload=payload,
                                 content_hash=fingerprint)
    except Exception as exc:
        ui.warn(f"Could not publish {kind} artifact for {session.sid}: {exc}")
