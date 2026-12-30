"""AEGIS event bus: projects the session event log into aegis.events.v1 envelopes.

The transport-agnostic middle layer of Event Producer -> Event Bus -> Transport ->
Client. Reads only Session/Registry (never mutates them); SSE (and future WebSocket,
extension, desktop, CLI) subscribe via next(). Taxonomy and stage vocabulary are bound
by docs/specs/event_protocol_v1.md.
"""
import json
import threading
import time
import uuid
from datetime import datetime, timezone

PROTOCOL = "aegis.events.v1"

# Event taxonomy registry (spec §3). Exact mapping from the legacy producer kinds to
# protocol event types. Headers are resolved separately (stage.started/stage.completed).
# CR2 conversation/artifact/intent producers (conversation contract §2) map here too.
TYPE_BY_KIND = {
    "banner": "assessment.started",
    "done": "assessment.completed",
    "error": "assessment.failed",
    "info": "stage.progress",
    "ok": "stage.progress",
    "warn": "stage.progress",
    "fail": "stage.progress",
    "promo": "stage.progress",
    "data:findings": "finding.discovered",
    "data:attack": "artifact.updated",
    "data:risk": "artifact.updated",
    "data:narrative": "artifact.updated",
    "data:report": "report.completed",
    "data:evidence": "evidence.updated",
    "data:attack_graph": "attack_graph.updated",
    "data:investigations": "investigation.updated",
    "data:proof": "proof.updated",
    "data:visuals": "visual.updated",
    "user": "user.message",
    "intent": "intent.recognized",
    "chat": "ai.response",
    "artifact": "artifact.created",
    "compacted": "memory.compacted",
    "resumed": "session.resumed",
    "closed": "session.closed",
    "interrupted": "assessment.interrupted",
    "plan:proposed": "plan.proposed",
    "plan:approved": "plan.approved",
    "plan:rejected": "plan.rejected",
    "plan:step:consent": "plan.step.consent",
    "plan:step:started": "plan.step.started",
    "plan:step:completed": "plan.step.completed",
    "plan:step:aborted": "plan.step.aborted",
    "plan:completed": "plan.completed",
    "plan:canceled": "plan.canceled",
    "plan:stale": "plan.stale",
    # P11-02: canonical continuous-intelligence feed kinds (spec §3.1). Declared here
    # and in event_protocol_v1.md BEFORE the CTI runtime emits them (10 §6d-2).
    "intel:feed:observed": "intel.feed_observed",
    "intel:feed:stale": "intel.feed_stale",
    # P18-04 (OBS-006): scope-owned blocked-attempt alert (spec §3.1). Declared here and
    # in event_protocol_v1.md BEFORE the scope engine emits it.
    "scope:blocked_attempt": "scope.blocked_attempt",
}

# Registered types that must NOT be emitted (spec §3.2) until a real producer exists.
# `llm.*` and the conversation lifecycle types gained real producers in CR2 and moved to
# TYPE_BY_KIND; token-level `thinking.*` streaming stays reserved.
REGISTERED_NOT_EMITTED = frozenset({
    "fingerprint.started", "fingerprint.progress", "fingerprint.completed",
    "passive.started", "passive.progress", "passive.completed",
    "nuclei.started", "nuclei.progress", "nuclei.completed",
    "report.started", "report.failed",
    "thinking.started", "thinking.progress", "thinking.completed",
    # OR-2A: granular per-record investigation notifications are registered as
    # reserved-not-emitted; the canonical persistence is session.data["investigations"].
    # Only `investigation.updated` (a self-contained snapshot via `data:investigations`)
    # is emitted today. These names ride the same event protocol §3.2 rule: a real
    # producer must exist before they are emitted.
    "investigation.question.created", "investigation.hypothesis.created",
    "investigation.test.started", "investigation.test.completed",
    "investigation.result.recorded", "investigation.pivot.created",
    "investigation.surprise.created", "investigation.relationship.created",
    # OR-2B1: granular per-proof notifications are registered as reserved-not-emitted;
    # canonical persistence is session.data["proof"], and only `proof.updated` (a
    # self-contained snapshot via `data:proof`) is emitted today. Same event-protocol
    # §3.2 rule: a real producer must exist before these are emitted.
    "proof.http.exchange.recorded", "proof.command.recorded",
    "proof.excerpt.recorded", "proof.redaction.recorded",
    "proof.artifact.recorded",
    # OR-2B2: granular per-visual notifications are registered as reserved-not-emitted;
    # canonical persistence is session.data["visuals"], and only `visual.updated` (a
    # self-contained client-safe snapshot via `data:visuals`) is emitted today. Same
    # event-protocol §3.2 rule: a real producer must exist before these are emitted.
    "visual.captured", "visual.redaction.applied", "visual.artifact.recorded",
})

# Stage vocabulary + deterministic header -> stage assignment (spec §3.3/§3.4).
# Exact match only; unknown headers leave the current stage unchanged.
STAGE_TABLE = {
    "Stage 1 - Reconnaissance & fingerprinting": "recon",
    "Stage 2 - Live multi-engine scan": "scan",
    "Stage 2b - Deep authentication scan (AEGIS DeepScan)": "deepscan",
    "Stage 3 - Attack path reasoning": "attack_path",
    "Risk assessment": "risk",
    "Fix-it loop: 'fix it, then prove it'": "fix_loop",
    "Verification certificate": "verification",
    "Verification re-scan": "verification",
    "Candidate control mapping (unverified)": "compliance",
    "Compliance & remediation prepared": "remediation",
}

# Terminal header: closes the last stage and resets the current stage to null.
TERMINAL_HEADERS = frozenset({"Scan complete"})

STAGE_NAMES = frozenset({"recon", "scan", "deepscan", "attack_path", "risk", "fix_loop",
                         "verification", "compliance", "remediation", "summary"})


def _iso(ts):
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="milliseconds") \
        .replace("+00:00", "Z")


class Metrics:
    """Developer observability for the bus (amendment 4). Cheap, in-memory, additive."""

    def __init__(self):
        self._lock = threading.Lock()
        self._start = time.time()
        self._streams = {}          # stream_id -> {"sid", "started"}
        self._stream_times = []     # completed stream durations (seconds)
        self._stream_count = 0
        # P0-D: only the aggregate is retained/public. Client-reported session ids are
        # never trusted or exposed through the public metrics surface.
        self._fallback_count = 0
        self._latency = []          # (emit_ts, serve_ts) samples
        self.events_projected = 0
        self.projected_bytes = 0
        self.sequence_gaps = 0
        self.turns_started = 0
        self.turns_completed = 0
        self.turns_errored = 0
        self.turn_latency = []      # completed turn durations (seconds)
        self.compactions = 0

    def record_projection(self, count, size_bytes):
        with self._lock:
            self.events_projected += count
            self.projected_bytes += size_bytes

    def record_gap(self):
        with self._lock:
            self.sequence_gaps += 1

    def record_latency(self, emit_ts):
        if not emit_ts:
            return
        with self._lock:
            self._latency.append((emit_ts, time.time()))
            if len(self._latency) > 5000:
                self._latency = self._latency[-5000:]

    def record_fallback(self, sid=None):
        """Record a client-reported SSE fallback as an aggregate count only.

        ``sid`` is accepted for backward compatibility but deliberately ignored: the
        public metrics endpoint is unauthenticated, so a client-supplied session id is
        never proof of ownership or a valid metric dimension.
        """
        with self._lock:
            self._fallback_count += 1

    def record_stream_start(self, sid):
        stream_id = uuid.uuid4().hex
        with self._lock:
            self._streams[stream_id] = {"sid": sid, "started": time.time()}
            self._stream_count += 1
        return stream_id

    def record_stream_end(self, stream_id):
        with self._lock:
            entry = self._streams.pop(stream_id, None)
            if entry:
                self._stream_times.append(time.time() - entry["started"])
                if len(self._stream_times) > 5000:
                    self._stream_times = self._stream_times[-5000:]

    def record_turn_start(self, sid):
        with self._lock:
            self.turns_started += 1

    def record_turn(self, sid, seconds):
        with self._lock:
            self.turns_completed += 1
            self.turn_latency.append(seconds)
            if len(self.turn_latency) > 5000:
                self.turn_latency = self.turn_latency[-5000:]

    def record_turn_error(self, sid):
        with self._lock:
            self.turns_errored += 1

    def record_compaction(self):
        with self._lock:
            self.compactions += 1

    def snapshot(self):
        with self._lock:
            now = time.time()
            durations = list(self._stream_times)
            durations += [now - s["started"] for s in self._streams.values()]
            lat_ms = sorted((serve - emit) * 1000.0 for emit, serve in self._latency)
            total = self.events_projected
            return {
                "uptime_s": round(now - self._start, 1),
                "events_projected": total,
                "projected_bytes": self.projected_bytes,
                "avg_event_size_bytes": round(self.projected_bytes / total, 1) if total else 0,
                "sequence_gaps": self.sequence_gaps,
                "active_streams": len(self._streams),
                "total_streams": self._stream_count,
                "avg_stream_duration_s": round(sum(durations) / len(durations), 2) if durations else 0,
                "fallback_count": self._fallback_count,
                "latency_ms": {
                    "count": len(lat_ms),
                    "p50": round(_percentile(lat_ms, 0.50), 1) if lat_ms else 0,
                    "p95": round(_percentile(lat_ms, 0.95), 1) if lat_ms else 0,
                },
                "turns_started": self.turns_started,
                "turns_completed": self.turns_completed,
                "turns_errored": self.turns_errored,
                "compactions": self.compactions,
                "avg_turn_latency_ms": round(
                    sum(self.turn_latency) / len(self.turn_latency) * 1000.0, 1)
                if self.turn_latency else 0,
            }


def _percentile(sorted_values, q):
    if not sorted_values:
        return 0
    k = (len(sorted_values) - 1) * q
    lo = int(k)
    hi = min(lo + 1, len(sorted_values) - 1)
    return sorted_values[lo] + (sorted_values[hi] - sorted_values[lo]) * (k - lo)


metrics = Metrics()

# PR-SEC-08 D-09: shutdown signal flag. Set by shutdown_signal() during graceful
# shutdown; checked by SSE generators to emit stream.shutdown before closing.
_SHUTDOWN = threading.Event()


def shutdown_signal():
    """D-09: signal all active SSE streams that the server is shutting down.

    Sets a module-level event that SSE generators check on each iteration.
    When set, generators emit `event: stream.shutdown` and close the connection.
    Called from the lifespan's graceful shutdown sequence.
    """
    _SHUTDOWN.set()


def is_shutting_down():
    """Return True if the server is in graceful shutdown."""
    return _SHUTDOWN.is_set()


def reset_shutdown():
    """Lifecycle reset: clear the shutdown signal at the start of a lifespan."""
    _SHUTDOWN.clear()


def _build(session, index, event, etype, stage):
    """Wrap one legacy event dict into a self-contained aegis.events.v1 envelope."""
    kind = event.get("kind", "")
    payload = {"kind": kind, "text": event.get("text", ""), "ts": event.get("ts", time.time())}
    if kind.startswith("plan:"):
        # CR4: plan lifecycle events carry the contract §6 per-kind fields and the
        # additive data["plan"] projection (never the services/worker refs).
        for key in ("plan_id", "author", "version", "goal", "steps_summary",
                    "hypothesis", "approved_at", "rejected_at", "reason",
                    "superseded_by", "step_id", "intent", "requires_approval",
                    "execution_id", "output_ref", "refs", "honest_empty",
                    "output_refs"):
            if event.get(key) is not None:
                payload[key] = event.get(key)
        plan = session.data.get("plan")
        if isinstance(plan, dict):
            payload["plan"] = {k: v for k, v in plan.items()
                               if k not in ("plan",) }
    elif kind.startswith("intel:"):
        # P11-02: continuous-intelligence feed events carry the feed-REVISION identity
        # (deterministic digest of the DECLARED feed document, verdict/epoch-neutral),
        # the freshness evaluation outcome, provenance refs, and the hypothesis-only
        # meaning (hypothesis_namespace/tier/auto_promoted/never_a_finding) 1:1 from
        # the producer (continuous_intelligence_engine.emit_intel_feed_events).
        for key in ("feed_revision", "feed_evaluated_at_epoch", "feed_fresh_count",
                    "feed_stale_count", "product_count", "kev_items", "nvd_products",
                    "hypothesis_matches", "hypothesis_count", "reconcile_count",
                    "truncated", "record_count", "record_refs", "session_ref",
                    "execution_ref", "hypothesis_namespace", "tier", "auto_promoted",
                    "never_a_finding"):
            if event.get(key) is not None:
                payload[key] = event.get(key)
    elif kind.startswith("scope:"):
        # P18-04 (OBS-006): scope-owned blocked-attempt alerts carry their identity and
        # honest recorded/delivery state 1:1 from the producer
        # (scope_ledger.generate_scope_blocked_attempt_alerts). The wording asserts a
        # BLOCKED ATTEMPT, never a proven scope-boundary crossing.
        for key in ("alert_id", "source_record_ref", "session_ref", "event_class",
                    "authority", "recorded", "delivered", "delivery_status",
                    "grants_permission", "expands_scope", "execution_authorization",
                    "reason", "message", "execution_ref"):
            if event.get(key) is not None:
                payload[key] = event.get(key)
    elif kind.startswith("data:"):
        key = kind[len("data:"):]
        if key == "proof":
            # OR-2B1 acceptance §1/§2: the proof.updated notification carries only the
            # client-safe projection of the ledger (INTERNAL/SENSITIVE/NEVER_REPORT and
            # operator-internal artifact paths are never embedded in an event payload).
            from aegis.intel import proof as _proof
            store = session.data.get("proof")
            if isinstance(store, dict):
                payload["data"] = {
                    k: v for k, v in ((pid, _proof.client_view(session, rec))
                                      for pid, rec in (store.get("records") or {}).items())
                    if v is not None}
                payload["data_seq"] = store.get("_seq", 0)
            else:
                payload["data"] = None
        elif key == "visuals":
            # OR-2B2 §19: the visual.updated notification carries only the client-safe
            # projection of the visual store - never image bytes, never SENSITIVE/
            # INTERNAL records, never raw artifact refs or internal paths.
            from aegis.intel import visual as _visual
            store = session.data.get("visuals")
            if isinstance(store, dict):
                payload["data"] = {
                    k: v for k, v in ((vid, _visual.client_view(session, rec))
                                      for vid, rec in (store.get("records") or {}).items())
                    if v is not None}
                payload["data_seq"] = store.get("_seq", 0)
            else:
                payload["data"] = None
        else:
            payload["data"] = session.data.get(key)
    elif kind == "prompt":
        payload["default"] = event.get("default")
        payload["answered"] = bool(event.get("answered"))
        if event.get("prompt_type"):
            payload["prompt_type"] = event.get("prompt_type")
        if event.get("answered"):
            payload["answer"] = event.get("answered")
    elif kind == "intent":
        payload["intent"] = event.get("name")
        payload["slots"] = event.get("slots") or {}
        if event.get("capability"):
            payload["capability"] = event.get("capability")
    elif kind == "llm":
        payload["state"] = event.get("state")
        if event.get("error"):
            payload["error"] = event.get("error")
    elif kind == "chat":
        for key in ("layers", "artifacts", "hypothesis", "intent", "offline"):
            if event.get(key) is not None:
                payload[key] = event.get(key)
    elif kind == "compacted":
        payload["compacted_until"] = event.get("compacted_until")
    # CR4-B (participant contract §3): conversation/artifact events carry `author`,
    # projected 1:1 from the producer. Additive only — an event without the key keeps
    # its exact CR4 serialized shape (never synthesizes "author").
    if kind in ("user", "intent", "chat", "artifact") and event.get("author") is not None:
        payload["author"] = event.get("author")
    return {
        "protocol": PROTOCOL,
        "event_id": f"{session.sid}:{index}",
        "session_id": session.sid,
        "timestamp": _iso(payload["ts"]),
        "sequence": index,
        "type": etype,
        "stage": stage,
        "payload": payload,
    }


def next(session, after_index=0):
    """Project session.events[after_index:] into envelopes.

    Returns (envelopes, next_index). Stateless: recomputes the current stage by walking
    the log from index 0 each call (n <= 2000, cheap). Invariants (spec §5): 1:1
    projection, sequence == index, contiguous, content identical to snapshot().events.
    """
    with session.cond:
        events = session.events
        next_index = len(events)
        start = max(0, min(after_index, next_index))
        if start != after_index:
            metrics.record_gap()
        envelopes = []
        stage = None
        for i, ev in enumerate(events):
            kind = ev.get("kind", "")
            if kind == "header":
                text = ev.get("text", "")
                if text in TERMINAL_HEADERS:
                    etype, ev_stage, stage = "stage.completed", stage, None
                elif text.endswith(" summary"):
                    etype, ev_stage, stage = "stage.started", "summary", "summary"
                else:
                    new_stage = STAGE_TABLE.get(text, stage)
                    etype, ev_stage, stage = "stage.started", new_stage, new_stage
            elif kind == "prompt":
                etype = "prompt.answered" if ev.get("answered") else "prompt.asked"
                ev_stage = stage
            elif kind == "llm":
                state = ev.get("state")
                etype = f"llm.{state}" if state in ("started", "completed", "error") \
                    else "stage.progress"
                ev_stage = stage
            else:
                etype = TYPE_BY_KIND.get(kind) or "stage.progress"
                ev_stage = stage
            if i >= start:
                envelopes.append(_build(session, i, ev, etype, ev_stage))
        if envelopes:
            metrics.record_projection(
                len(envelopes),
                sum(len(json.dumps(e, ensure_ascii=False)) for e in envelopes))
        return envelopes, next_index
