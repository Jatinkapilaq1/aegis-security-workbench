// transport.js - SSE transport over the event bus (aegis.events.v1 envelopes).
//
// One EventSource per session. Envelopes are handed to a sink callback as they
// arrive; keepalive pings and terminal frames (stream.done / stream.failed) are
// handled here. The transport never renders anything - it only forwards structure.
//
// Release block #2: a done/error session is still interactive (composer/explain
// turns, control emits), so a freshly opened stream on a terminal session replays its
// log and STAYS OPEN for `SSE_DONE_IDLE_S` of quiet - the server then sends a terminal
// frame and closes. The transport treats that terminal frame as a deliberate offline:
// it does NOT reopen in a loop (that was the live->reconnecting->live churn on finished
// sessions). The stream is reopened on demand via recover() - the next explicit
// interaction, or returning to the tab (which also hydrates the authoritative log).
// A stream that closes WITHOUT a terminal frame (a real network drop) still
// auto-reconnects from the last sequence.
//
// Connection state is reported through `onConn` so the shell can tell the truth about
// the live stream: connected, reconnecting (an automatic retry is in flight), or
// offline (the stream is closed for good). The transport never claims a state the
// underlying EventSource did not confirm.

export class SessionTransport {
  constructor(sid, onEnvelope, onError, onConn) {
    this.sid = sid;
    // WP-10 F1-31: advertised transport mode so the shell can switch to the REST
    // polling fallback when AEGIS_FEATURE_SSE is off without reopening every refresh.
    this.sse = true;
    this.since = 0;
    this.es = null;
    this.closed = false;
    // Stale-event guard: each transport instance gets a unique generation token.
    // The envelope callback checks this token so events from a closed transport
    // (already queued in the browser event loop) never mutate the new session's
    // store projections.
    this._generation = SessionTransport._nextGeneration++;
    this._onEnvelope = onEnvelope || (() => {});
    this._onError = onError || (() => {});
    this._onConn = onConn || (() => {});
    // Revocation terminal: assigned by the shell so an authorized pipe cannot survive
    // logout/key rotation. It is deliberately not a constructor argument: the existing
    // four-argument transport contract stays source-compatible with legacy callers.
    this.onUnauthorized = null;
    this._bad = 0;
    this._retryId = null;
  }

  open() {
    if (this.closed || this.es) return;
    const gen = this._generation;
    this.es = new EventSource(`/api/sessions/${encodeURIComponent(this.sid)}/events/stream?since=${this.since}`);
    this.es.addEventListener('open', () => this._conn({ connected: true, reconnecting: false }));
    this.es.addEventListener('aegis.events.v1', (msg) => {
      // Stale-event guard: ignore events whose generation no longer matches. This
      // happens when the browser's event loop delivers a queued callback from a
      // transport that was closed during a session switch. The old transport's
      // EventSource close() is synchronous but the event was already in-flight.
      if (this._generation !== gen) return;
      let env;
      try { env = JSON.parse(msg.data); } catch (e) {
        // A malformed frame is honest error surface, not a silent swallow. Report it
        // once per burst so a single bad frame toasts once, not once per frame.
        if (this._bad === 0) this._onError('Event stream delivered a malformed frame');
        this._bad++;
        return;
      }
      this._bad = 0;
      this.since = env.sequence + 1;
      this._onEnvelope(env);
    });
    this.es.addEventListener('stream.done', () => this._onTerminal());
    this.es.addEventListener('stream.failed', () => { this._onError('Event stream failed'); this._onTerminal(); });
    this.es.addEventListener('stream.unauthorized', (msg) => this._onUnauthorized(msg));
    this.es.onerror = () => {
      // A stream.failed/_onTerminal path has already closed `this.es`; the close
      // triggers a trailing onerror that must not double-report a second disconnect.
      if (this.closed || !this.es) return;
      if (this.es.readyState === EventSource.CLOSED) {
        // The underlying stream closed. For a healthy (even idle) session this is
        // usually a server-side idle close, not a real outage — report it as an
        // automatic reconnect instead of a permanent offline, and schedule a reopen.
        // A genuine permanent failure is surfaced by `stream.failed` from the server.
        this._conn({ connected: false, reconnecting: true });
        this.es.close();
        this.es = null;
        if (!this.closed) {
          this._retryId = setTimeout(() => { if (!this.closed) this.open(); }, 1000);
        }
      } else {
        // CONNECTING: the browser is retrying on its own — say so, don't hide it.
        this._conn({ connected: false, reconnecting: true });
      }
    };
  }

  _conn(patch) {
    if (this.closed) return;
    // NOTE: the store's exact-once watermark (`transport.since`) is owned exclusively by
    // the envelope boundary (main.js applyEnvelope), never by connection-state patches —
    // a cursor-style value here could regress the watermark and re-deliver a duplicate.
    this._onConn(patch);
  }

  _onTerminal() {
    if (this.closed || !this.es) return;
    // Terminal frame = deliberate close, not an outage. Report offline and do NOT
    // reopen on a timer (that produced the perpetual live->reconnecting->live churn on
    // finished sessions). recover() reopens on the next explicit interaction.
    if (this._retryId) { clearTimeout(this._retryId); this._retryId = null; }
    this._conn({ connected: false, reconnecting: false });
    this.es.close();
    this.es = null;
  }

  // Revocation is a stronger terminal than stream.done: close the pipe, never auto-reopen,
  // never allow recover(), report the reason, and let the shell flip into unauthorized.
  _onUnauthorized(msg) {
    if (this.closed) return;
    let detail = 'Session is no longer authorized';
    try {
      const payload = JSON.parse((msg && msg.data) || '{}');
      if (payload && payload.reason === 'session revoked') {
        detail = 'Session revoked. Sign in again to continue.';
      } else if (payload && payload.reason) {
        detail = `Session unauthorized: ${payload.reason}`;
      }
    } catch (e) { /* an unframed revocation is still an unauthorized terminal */ }
    if (this._retryId) { clearTimeout(this._retryId); this._retryId = null; }
    this._onConn({ connected: false, reconnecting: false });
    if (this.es) { this.es.close(); this.es = null; }
    this.closed = true;
    this._onError(detail);
    if (typeof this.onUnauthorized === 'function') this.onUnauthorized(detail);
  }

  // Reopen a closed stream on demand (a queued turn / the user returning to the tab).
  // If the EventSource is already open or auto-reconnecting, this is a no-op.
  recover() {
    if (this.closed || this.es) return;
    if (this._retryId) { clearTimeout(this._retryId); this._retryId = null; }
    this.open();
  }

  close() {
    this.closed = true;
    if (this._retryId) { clearTimeout(this._retryId); this._retryId = null; }
    if (this.es) { this.es.close(); this.es = null; }
  }
}

// Monotonic generation counter for the stale-event guard. Each new transport gets
// the next value; stale callbacks check against their captured generation.
SessionTransport._nextGeneration = 1;
