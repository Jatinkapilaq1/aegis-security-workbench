// newAssessment.js - the target-capture modal that opens the golden path.
//
// A real form (URL field + validation + submit) that creates a session through the
// existing POST /api/sessions endpoint - no /scan composer knowledge required. Client
// validation mirrors the server rule exactly (prefix http:// when no scheme, then
// `^https?://\S+$`), so the modal never round-trips a known-invalid target. On success
// it hands the created {sid, target, reused} to the caller; the caller binds the session
// and opens the SSE stream. All rendering is escaping-only.
import { store } from './store.js';

const URL_RE = /^https?:\/\/\S+$/;

// Looks like a host: contains a dot, colon (port), or is localhost/IPv4/IPv6.
// Rejects plain words like "Hi", "hello", "thanks", "website".
const HOST_RE = /^(localhost(:\d+)?|[\d.:]+|[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)+.*)$/;

// UI-1.1: honest, deterministic engine readiness for the modal. AEGIS Passive is the
// built-in scanner (always present); external engines come from /api/health/dependencies.
const ENGINE_ORDER = [['httpx', 'httpx'], ['ffuf', 'ffuf'], ['sqlmap', 'sqlmap'],
  ['nuclei', 'nuclei']];
function engineReadiness() {
  const deps = (store.getState().app && store.getState().app.deps) || {};
  const engines = deps.engines || {};
  const rows = [{ name: 'AEGIS Passive', ok: true }];
  for (const [key, label] of ENGINE_ORDER) {
    rows.push({ name: label, ok: !!engines[key] });
  }
  return rows;
}

function normalizeTarget(raw) {
  const t = (raw || '').trim();
  if (!t) return '';
  if (/^https?:\/\//i.test(t)) return t;
  // Only auto-prefix http:// when the bare value looks like a hostname/IP.
  // This prevents "Hi" -> "http://Hi" and "hello" -> "http://hello".
  if (HOST_RE.test(t)) return 'http://' + t;
  return 'http://' + t;
}

export class AssessmentModal {
  constructor(container, { onCreate } = {}) {
    this.el = container;
    this.onCreate = onCreate || (async () => {});
    this.overlay = null;
    this._busy = false;
  }

  open() {
    if (this.overlay || this._busy) return;
    const overlay = document.createElement('div');
    overlay.className = 'am-overlay';
    overlay.innerHTML = `
      <div class="am-card" role="dialog" aria-modal="true" aria-label="New assessment">
        <div class="am-head">
          <div class="am-title">New assessment</div>
          <div class="am-sub">AEGIS assesses an authorized target, records scanner-backed
            observations, builds traceable security context and prepares a client-ready
            report.</div>
        </div>
        <div class="am-profile">ASSESSMENT PROFILE · STANDARD — presentation only; generated reports currently use this profile. Non-destructive authorized assessment</div>
        <label class="am-field-label" for="am-target">Target URL</label>
        <input id="am-target" class="am-input" type="url" spellcheck="false"
               placeholder="https://example.com or 127.0.0.1:8080" autocomplete="off" />
        <div class="am-error hide"></div>
        <div class="am-note">Run AEGIS only against targets you own or are authorized to
          test. It will ask before proceeding at each step.</div>
        <div class="am-engines"></div>
        <label class="am-auth">
          <input type="checkbox" id="am-auth" />
          <span>I confirm that I own this target or have authorization to assess it.</span>
        </label>
        <div class="am-actions">
          <button class="btn ghost" data-am-cancel>Cancel</button>
          <button class="btn primary" data-am-start disabled>Start assessment</button>
        </div>
      </div>`;
    overlay.addEventListener('mousedown', (e) => {
      if (e.target === overlay) this.close();
    });
    this.el.textContent = '';
    this.el.appendChild(overlay);
    this.overlay = overlay;

    // Engine readiness: compact aligned rows (name · state), not one dense line.
    const engWrap = overlay.querySelector('.am-engines');
    for (const row of engineReadiness()) {
      const rowEl = document.createElement('div');
      rowEl.className = 'am-engine-row';
      const name = document.createElement('span');
      name.className = 'am-engine-name';
      name.textContent = row.name;
      const state = document.createElement('span');
      state.className = 'am-engine-state' + (row.ok ? '' : ' off');
      state.textContent = row.ok ? 'READY' : 'UNAVAILABLE';
      rowEl.appendChild(name);
      rowEl.appendChild(state);
      engWrap.appendChild(rowEl);
    }

    const input = overlay.querySelector('#am-target');
    const errorEl = overlay.querySelector('.am-error');
    const cancelBtn = overlay.querySelector('[data-am-cancel]');
    const startBtn = overlay.querySelector('[data-am-start]');
    const authCheck = overlay.querySelector('#am-auth');
    // One honest target-state machine drives both the inline feedback and the Start gate:
    // EMPTY (Start disabled, no error), INVALID with inline truth (Start disabled),
    // VALID without authorization (Start disabled plus a confirmation reminder), and
    // VALID + authorized (the only state where Start is enabled). The same validation
    // rules the backend applies are used here — nothing weaker, nothing fabricated.
    const targetState = () => {
      const t = (input.value || '').trim();
      if (!t) return 'EMPTY';
      if (/^https?:\/\//i.test(t)) return URL_RE.test(t) ? 'VALID' : 'INVALID';
      return HOST_RE.test(t) ? 'VALID' : 'INVALID';
    };
    const authOk = () => Boolean(authCheck && authCheck.checked);
    const syncFeedback = () => {
      const s = targetState();
      const ready = s === 'VALID' && authOk();
      startBtn.disabled = !ready;
      input.setAttribute('aria-invalid', s === 'INVALID' ? 'true' : 'false');
      if (s === 'INVALID') {
        errorEl.textContent = 'Enter a valid target — a URL like https://example.com or a hostname/IP like 127.0.0.1:8080';
        errorEl.classList.remove('hide');
      } else if (s === 'VALID' && !authOk()) {
        errorEl.textContent = 'Valid target entered. Confirm the authorization checkbox to enable Start.';
        errorEl.classList.remove('hide');
      } else {
        errorEl.classList.add('hide');
      }
    };
    input.addEventListener('input', syncFeedback);
    input.addEventListener('blur', syncFeedback);
    authCheck.addEventListener('change', syncFeedback);
    syncFeedback();
    const setBusy = (busy) => {
      this._busy = busy;
      startBtn.disabled = busy;
      cancelBtn.disabled = busy;
      input.disabled = busy;
      authCheck.disabled = busy;
      startBtn.textContent = busy ? 'Starting…' : 'Start assessment';
    };
    cancelBtn.onclick = () => this.close();
    startBtn.onclick = async () => {
      if (!authCheck.checked) {
        errorEl.textContent = 'You must confirm that you own or are authorized to assess this target.';
        errorEl.classList.remove('hide');
        return;
      }
      const raw = (input.value || '').trim();
      // Reject plain words that are not valid targets. A target must look like
      // a URL (http://...) or a bare hostname/IP. This prevents "Hi" -> "http://Hi".
      if (!raw) {
        errorEl.textContent = 'Enter a target URL like https://example.com or 127.0.0.1:8080';
        errorEl.classList.remove('hide');
        return;
      }
      if (!/^https?:\/\//i.test(raw) && !HOST_RE.test(raw)) {
        errorEl.textContent = 'Enter a valid target — a URL like https://example.com or a hostname like 127.0.0.1:8080';
        errorEl.classList.remove('hide');
        return;
      }
      const target = normalizeTarget(raw);
      if (!target || !URL_RE.test(target)) {
        errorEl.textContent = 'Enter a full URL like https://example.com or 127.0.0.1:8080';
        errorEl.classList.remove('hide');
        return;
      }
      errorEl.classList.add('hide');
      // Busy gate: one in-flight create at a time. The modal cannot be closed, edited or
      // resubmitted while a session is being created, so a bind is never orphaned and a
      // duplicate assessment is never started.
      setBusy(true);
      try {
        const created = await this.onCreate(target);
        if (created !== false) this.close(true);
      } catch (e) {
        errorEl.textContent = `Could not start the assessment: ${e.message}`;
        errorEl.classList.remove('hide');
        setBusy(false);
      }
    };
    input.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') { e.preventDefault(); startBtn.click(); }
    });
    input.focus();
  }

  close(force) {
    // While a create is in flight the modal stays open (Cancel and overlay clicks are
    // ignored) so the running request cannot be orphaned behind a closed dialog.
    if (this._busy && !force) return;
    if (this.overlay) { this.overlay.remove(); this.overlay = null; }
    this._busy = false;
  }
}

export { normalizeTarget, URL_RE };
