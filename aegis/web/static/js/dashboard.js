// dashboard.js - Conversational landing surface (ChatGPT-style).
//
// The dashboard is the main column surface when no session is bound or the user
// navigates to "Home". It shows:
//   1. Centered welcome with suggested prompts
//   2. Quick-start target input
//   3. Previous assessments list
//   4. System status strip
// All rendering is escaping-only; no new endpoints.
import { store } from './store.js';
import { esc, STATE_LABELS } from './renderer.js';
import { api } from './api.js';

function hostname(url) {
  try { return new URL(url).hostname || url; } catch { return url; }
}

function hostLabel(url) {
  try {
    const u = new URL(url);
    const def = u.protocol === 'https:' ? 443 : 80;
    return u.port && u.port !== String(def) ? `${u.hostname}:${u.port}` : u.hostname || url;
  } catch { return url; }
}

const ENGINE_LABEL = {
  httpx: 'HTTP client', ffuf: 'fuzzer', sqlmap: 'sqlmap', nuclei: 'nuclei',
};

const SUGGESTED_PROMPTS = [
  // Scan prompts are intentionally absent. A suggested scan command would submit a target
  // straight to the command router, bypassing the explicit authorization checkbox and
  // target-confirmation flow in the new-assessment modal.
  { label: 'Prepare an authorized assessment', icon: 'SCOPE', prompt: 'Help me define an authorized assessment scope before scanning anything.' },
  { label: 'Explain security risks in plain language', icon: 'RISK', prompt: 'Explain the security risks for my application in plain language.' },
  { label: 'How does AEGIS work?', icon: 'GUIDE', prompt: 'How does AEGIS work? Walk me through the assessment process.' },
];

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function timeAgo(ts) {
  if (!ts) return '';
  const s = Math.max(0, Math.floor((Date.now() - ts * 1000) / 1000));
  if (s < 60) return 'just now';
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}

function absTime(ts) {
  if (!ts) return '';
  const d = new Date(Number(ts) * 1000);
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export class Dashboard {
  constructor(container, { onNew, onSelectSession, onRetry, onSuggest } = {}) {
    this.el = container;
    this.onNew = onNew || (() => {});
    this.onSelectSession = onSelectSession || (() => {});
    this.onRetry = onRetry || (() => {});
    this.onSuggest = onSuggest || (() => {});
    this._alerts = null;
    this._alertsStatus = 'idle';
    store.subscribe((s) => this._render(s));
    this._render(store.getState());
    this._loadAlerts();
  }

  async _loadAlerts() {
    if (this._alertsStatus === 'loading') return;
    this._alertsStatus = 'loading';
    try {
      const res = await api.alerts(6);
      this._alerts = Array.isArray(res && res.alerts) ? res.alerts : [];
      this._alertsStatus = 'ready';
    } catch {
      this._alerts = null;
      this._alertsStatus = 'unavailable';
    }
    this._render(store.getState());
  }

  async _ackAlert(alertId) {
    try {
      await api.ackAlert(alertId);
      await this._loadAlerts();
    } catch {
      // Viewer / unauthenticated roles cannot ack; keep honest server state.
    }
  }

  _render(state) {
    const host = document.createElement('div');
    host.className = 'dash';
    const app = state.app || {};
    const sessions = state.sessions || [];

    if (state.context && state.context.session_error) {
      const err = banner('warn', state.context.session_error);
      err.classList.add('dash-session-error');
      host.appendChild(err);
    }

    const current = this._currentSession(state, sessions);
    if (current) host.appendChild(current);

    if (app.status === 'unauthorized') {
      host.appendChild(banner('warn',
        'This workspace could not be authorized. Requests are being rejected (401/403) — '
        + 'the server may require configuration or a trusted connection.'));
    } else if (app.status === 'not-configured') {
      host.appendChild(this._configBanner(state));
    } else if (app.status === 'backend') {
      host.appendChild(this._backendBanner());
    }

    if (app.status === 'loading') {
      host.appendChild(this._loadingSkeleton());
    } else if (!current && app.status !== 'backend') {
      host.appendChild(this._welcome(state));
      host.appendChild(this._depsStrip(state));
      host.appendChild(this._sentinelStrip());
    } else {
      host.appendChild(this._depsStrip(state));
      host.appendChild(this._sentinelStrip());
    }

    if (!current && app.status !== 'backend') {
      host.appendChild(this._sessions(state, sessions));
    }

    this.el.textContent = '';
    this.el.appendChild(host);
  }

  _welcome(state) {
    const wrap = el('div', 'dash-welcome');

    const mark = el('div', 'dash-mark', 'AEGIS');
    mark.classList.add('dash-mark-word');
    wrap.appendChild(mark);

    wrap.appendChild(el('div', 'dash-welcome-eyebrow', 'SECURITY INTELLIGENCE WORKSPACE'));
    wrap.appendChild(el('div', 'dash-welcome-title', 'Evidence first. Acted upon with intent.'));
    wrap.appendChild(el('div', 'dash-welcome-desc',
      'AEGIS assesses a target you own, turns scanner output into verified security ' +
      'evidence, and reports it in plain, honest language — no invented scores.'));

    const cta = el('button', 'btn primary dash-cta', 'Start an assessment');
    cta.onclick = () => this.onNew();
    wrap.appendChild(cta);

    // What AEGIS does for a target, in three pillars. The roadmap line is the honest
    // restraint: investigation, remediation workflow and automated verification are
    // expanding during Alpha — nothing here overpromises a gated capability.
    const pillars = [
      ['ASSESS', 'Scanner-backed observations'],
      ['UNDERSTAND', 'Evidence-grounded security explanation'],
      ['REPORT', 'Adaptive client-ready intelligence'],
    ];
    const pillarRow = el('div', 'dash-pillars');
    for (const [name, desc] of pillars) {
      const card = el('div', 'dash-pillar');
      card.innerHTML = `<span class="dash-pillar-name">${esc(name)}</span>
        <span class="dash-pillar-desc">${esc(desc)}</span>`;
      pillarRow.appendChild(card);
    }
    wrap.appendChild(pillarRow);
    wrap.appendChild(el('div', 'dash-roadmap',
      'Investigation, remediation workflow and automated verification are expanding during Alpha.'));

    wrap.appendChild(el('div', 'dash-welcome-foot',
      'Run AEGIS only against targets you own or are authorized to test.'));

    return wrap;
  }

  _loadingSkeleton() {
    const sk = el('div', 'dash-skeleton');
    for (let i = 0; i < 4; i++) sk.appendChild(el('div', 'dash-skeleton-row'));
    return sk;
  }

  _currentSession(state, sessions) {
    const sid = state.context && state.context.session_id;
    if (!sid) return null;
    const s = (sessions || []).find((x) => x.sid === sid);
    const box = el('div', 'dash-current');
    box.appendChild(el('div', 'dash-section-title', 'Current assessment'));
    const card = el('div', 'dash-current-card');
    if (!s) {
      card.appendChild(el('div', 'dash-empty-text', 'This session is not in the inventory. Open it from the sidebar.'));
      box.appendChild(card);
      return box;
    }
    const left = el('div', 'dash-current-main');
    left.appendChild(el('span', `dot ${esc(s.state)}`));
    const mid = el('div', 'dash-current-text');
    mid.appendChild(el('div', 'dash-current-url', hostLabel(s.target)));
    const parts = [`${STATE_LABELS[s.state] || s.state}`];
    parts.push(`${s.findings} findings`);
    mid.appendChild(el('div', 'dash-current-meta', parts.join(' · ')));
    left.appendChild(mid);
    card.appendChild(left);
    const posture = el('div', 'dash-current-posture',
      this._postureText(s));
    card.appendChild(posture);
    const actions = el('div', 'dash-current-actions');
    if (s.report) {
      const r = el('a', 'btn small', 'View report');
      r.href = api.reportDownload(s.report);
      r.target = '_blank';
      r.rel = 'noopener';
      actions.appendChild(r);
    }
    const open = el('button', 'btn primary small', 'Open assessment');
    open.onclick = () => this.onSelectSession(s.sid);
    actions.appendChild(open);
    card.appendChild(actions);
    box.appendChild(card);
    return box;
  }

  // Real evidence posture, straight from the inventory's severity breakdown. We never
  // invent a numeric security score — this is the honest finding count by severity.
  _postureText(s) {
    const sev = s.severity || {};
    const parts = [];
    for (const k of ['critical', 'high', 'medium', 'low', 'info']) {
      if (sev[k]) parts.push(`${sev[k]} ${k}`);
    }
    return parts.length
      ? `Evidence: ${s.findings} finding${s.findings === 1 ? '' : 's'} — ${parts.join(' · ')}`
      : `Evidence: ${s.findings} finding${s.findings === 1 ? '' : 's'} recorded`;
  }

  _configBanner(state) {
    const deps = (state.app && state.app.deps) || {};
    const problems = [];
    const storageProblem = deps.storage && deps.storage.writable === false;
    const storageErrorDetail = deps.detail || (deps.storage && deps.storage.detail) || '';
    const llmProblem = deps.llm && deps.llm.reachable === false;
    const enginesProblem = deps.engines && !Object.values(deps.engines).some(Boolean);
    if (storageProblem) {
      problems.push(storageErrorDetail
        ? `storage is not writable — ${storageErrorDetail}`
        : 'storage is not writable');
    }
    if (llmProblem) problems.push(`AI reasoning is temporarily unavailable (${deps.llm.provider || 'provider'} unreachable)`);
    if (enginesProblem) problems.push('no scan engines detected');

    if (llmProblem && !storageProblem && !enginesProblem) {
      // Provider-degraded state: AI reasoning down, every deterministic operation
      // remains. Honest, deliberate — not a fake alarm.
      const b = banner('warn', 'AI reasoning is temporarily unavailable. Deterministic operations remain available.');
      const list = el('div', 'dash-config-note',
        'You can still start and run assessments, capture evidence, review findings, and ' +
        'generate reports. Natural-language analysis will resume when the provider is reachable.');
      b.appendChild(list);
      const fix = el('div', 'dash-config-note', `Provider: ${esc(deps.llm.provider || 'unknown')}. ` +
        'Check the provider key and connectivity, then reload.');
      b.appendChild(fix);
      return b;
    }

    const b = banner('warn', 'AEGIS is missing something before it can do its best work:');
    const list = el('ul', 'dash-config-list');
    for (const p of problems) list.appendChild(el('li', '', p));
    b.appendChild(list);
    if (storageProblem) {
      b.appendChild(el('div', 'dash-config-note',
        'Sessions, evidence and reports cannot be saved. Fix storage access, then reload.'));
    } else {
      b.appendChild(el('div', 'dash-config-note',
        'Assessment may still be limited. Fix the dependency, then reload.'));
    }
    return b;
  }

  _backendBanner() {
    const b = banner('warn', 'AEGIS could not reach its backend. The workspace failed to load '
      + '— the server may be down or misconfigured.');
    const retry = el('button', 'btn small', 'Retry');
    retry.onclick = () => this.onRetry();
    b.appendChild(retry);
    return b;
  }

  _depsStrip(state) {
    const deps = (state.app && state.app.deps) || {};
    const strip = el('div', 'deps-strip');
    strip.appendChild(el('div', 'deps-title', 'System status'));
    const wrap = el('div', 'deps-chips');

    const engineNames = deps.engines ? Object.keys(deps.engines) : [];
    if (engineNames.length) {
      for (const name of engineNames) {
        const ok = !!deps.engines[name];
        wrap.appendChild(el('span', `chip deps-${ok ? 'ok' : 'fail'}`,
          `${ENGINE_LABEL[name] || name} ${ok ? 'ready' : 'missing'}`));
      }
    } else {
      wrap.appendChild(el('span', 'chip deps-muted', 'engines not probed'));
    }

    const llmOk = !!(deps.llm && deps.llm.reachable);
    const llmLabel = deps.llm ? `${deps.llm.provider || 'llm'} ${llmOk ? 'ready' : 'unreachable'}` : 'llm not probed';
    wrap.appendChild(el('span', `chip deps-${llmOk ? 'ok' : 'fail'}`, llmLabel));

    const storageOk = !!(deps.storage && deps.storage.writable);
    wrap.appendChild(el('span', `chip deps-${storageOk ? 'ok' : 'fail'}`, storageOk ? 'storage writable' : 'storage not writable'));

    strip.appendChild(wrap);
    return strip;
  }

  _sessions(state, sessions) {
    const box = el('div', 'dash-sessions');
    const head = el('div', 'dash-section-head');
    head.appendChild(el('span', 'dash-section-title', 'Previous assessments'));
    box.appendChild(head);

    if (!sessions.length) {
      return box;
    }

    const sevTotals = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const s of sessions) {
      const sev = s.severity || {};
      for (const k of Object.keys(sevTotals)) sevTotals[k] += sev[k] || 0;
    }
    const totalCount = Object.values(sevTotals).reduce((a, b) => a + b, 0);
    const overview = el('div', 'dash-sev');
    const sevHead = el('div', 'dash-sev-head');
    sevHead.appendChild(el('span', 'dash-sev-title', 'Severity across your targets'));
    sevHead.appendChild(el('span', 'dash-sev-total tabular-nums', `${totalCount} total`));
    overview.appendChild(sevHead);

    if (totalCount > 0) {
      const meter = el('div', 'dash-sev-meter');
      const segPalette = {
        critical: '#EF4444',
        high: '#F97316',
        medium: '#F59E0B',
        low: '#38BDF8',
        info: '#64748B',
      };
      for (const k of ['critical', 'high', 'medium', 'low', 'info']) {
        const count = sevTotals[k];
        if (!count) continue;
        const pct = Math.max(2, (count / totalCount) * 100);
        const trackSeg = document.createElement('span');
        trackSeg.className = `dash-sev-fill sev-${k}`;
        trackSeg.style.width = `${pct.toFixed(1)}%`;
        trackSeg.style.background = segPalette[k];
        trackSeg.title = `${k}: ${count}`;
        meter.appendChild(trackSeg);
      }
      overview.appendChild(meter);
    }

    const bar = el('div', 'dash-sev-bar');
    for (const k of ['critical', 'high', 'medium', 'low', 'info']) {
      const count = sevTotals[k];
      if (!count) continue;
      const seg = el('span', `dash-sev-seg sev-${k}`, `${count} ${k}`);
      bar.appendChild(seg);
    }
    if (!totalCount) {
      bar.appendChild(el('span', 'dash-sev-empty', 'No findings recorded across active sessions yet.'));
    }
    overview.appendChild(bar);
    box.appendChild(overview);

    const list = el('div', 'dash-session-list');
    for (const s of sessions.slice(0, 8)) {
      const row = el('button', 'dash-session');
      const stateText = esc(STATE_LABELS[s.state] || s.state);
      const dateText = absTime(s.ts);
      const relText = timeAgo(s.ts);
      row.innerHTML = `
        <span class="dot ${esc(s.state)}"></span>
        <span class="ds-main">
          <span class="ds-url">${esc(hostLabel(s.target))}</span>
          <span class="ds-meta">${stateText} · ${esc(s.findings)} findings</span>
          <span class="ds-time">${esc(dateText)}${relText ? ` (${esc(relText)})` : ''}</span>
          ${s.report ? `<span class="ds-report">report: <span class="ds-report-name">${esc(s.report)}</span></span>` : ''}
        </span>
        <span class="ds-sev">${sevChips(s.severity)}</span>
        <span class="ds-open">open</span>`;
      row.onclick = () => this.onSelectSession(s.sid);
      list.appendChild(row);
    }
    box.appendChild(list);
    return box;
  }
  _sentinelStrip() {
    const card = el('div', 'sentinel-strip');
    const head = el('div', 'sentinel-head');
    head.appendChild(el('span', 'sentinel-title', 'Sentinel & operational alerts'));
    const refreshBtn = el('button', 'btn small ghost', 'Refresh');
    refreshBtn.onclick = () => this._loadAlerts();
    head.appendChild(refreshBtn);
    card.appendChild(head);

    if (this._alertsStatus === 'loading' && !this._alerts) {
      card.appendChild(el('div', 'sentinel-empty', 'Checking local alert ledger…'));
      return card;
    }
    if (this._alertsStatus === 'unavailable' || this._alerts === null) {
      card.appendChild(el('div', 'sentinel-empty',
        'Sentinel alert history requires an active session credential or org context.'));
      return card;
    }
    if (!this._alerts.length) {
      card.appendChild(el('div', 'sentinel-empty',
        'No Sentinel alerts recorded. Security engine and storage checks are quiet.'));
      return card;
    }
    const list = el('div', 'sentinel-list');
    for (const a of this._alerts.slice(0, 5)) {
      const row = el('div', 'sentinel-row');
      const info = el('div', 'sentinel-row-info');
      info.appendChild(el('span', `chip sentinel-sev sev-${esc(a.severity || 'info')}`,
        String(a.severity || 'info').toUpperCase()));
      info.appendChild(el('span', 'sentinel-name', a.alert || 'alert'));
      info.appendChild(el('span', 'sentinel-meta tabular-nums',
        `${a.status || 'open'} · count ${Number(a.count || 1)} · ${a.ts || ''}`));
      row.appendChild(info);
      if ((a.status || 'open') !== 'acknowledged' && a.alert_id) {
        const ackBtn = el('button', 'btn small', 'Acknowledge');
        ackBtn.onclick = () => this._ackAlert(a.alert_id);
        row.appendChild(ackBtn);
      }
      list.appendChild(row);
    }
    card.appendChild(list);
    return card;
  }
}

function sevChips(sev) {
  if (!sev) return '';
  const parts = [];
  for (const k of ['critical', 'high', 'medium', 'low']) {
    if (sev[k]) parts.push(`<span class="sev-chip sev-${k}">${esc(sev[k])}${k[0]}</span>`);
  }
  return parts.join('');
}

function banner(kind, text) {
  const b = el('div', `dash-banner ${kind}`);
  b.appendChild(el('span', 'dash-banner-label', kind === 'warn' ? 'configuration' : 'notice'));
  b.appendChild(el('div', 'dash-banner-text', text));
  return b;
}
