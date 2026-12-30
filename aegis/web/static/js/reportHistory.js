// reportHistory.js - ReportHistoryPanel.
// Slice 3 report-history journey: lists the /api/reports directory inventory (name,
// format, size, generation time) and, via the session inventory's additive `report`
// field, associates each report with the target/session that produced it. View and
// download reuse the existing /api/reports/{name} endpoint (api.reportDownload).
// Pure subscriber of the store; no component owns truth.
import { store } from './store.js';
import { esc } from './renderer.js';
import { api } from './api.js';

function fmtTime(epochSeconds) {
  if (!epochSeconds) return '—';
  const d = new Date(Number(epochSeconds) * 1000);
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ` +
    `${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function fmtSize(bytes) {
  if (bytes == null) return '—';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export class ReportHistoryPanel {
  constructor(container, { onOpenSession } = {}) {
    this.el = container;
    this.onOpenSession = onOpenSession || (() => {});
    this._showAll = false;
    store.subscribe((s) => { this._lastState = s; this._render(s); });
  }

  _render(state) {
    const reports = state.reports || [];
    const sessions = state.sessions || [];
    const selectedSid = (state.context || {}).session_id || null;
    // Association map: report filename -> owning session target. Sessions expose the
    // additive `report` inventory field (name of the report they produced), so we can
    // tie a file on disk back to the assessment that generated it without guessing.
    const ownerByReport = new Map();
    for (const s of sessions) {
      if (s.report) ownerByReport.set(s.report, s);
    }

    this.el.textContent = '';
    const head = document.createElement('div');
    head.className = 'inv-head';
    head.appendChild(el('span', 'inv-title', 'Report'));
    const meta = document.createElement('span');
    meta.className = 'inv-meta';
    meta.textContent = `${reports.length} generated artifact${reports.length === 1 ? '' : 's'}`;
    head.appendChild(meta);
    this.el.appendChild(head);

    // Adaptive report profiles: how AEGIS adapts the same assessment truth to an
    // audience. Presentation only — never changes what was found, verified, or reported.
    this.el.appendChild(this._profiles());

    if (!reports.length) {
      this.el.appendChild(empty('No report artifacts yet. Generate one from a completed assessment.'));
      return;
    }

    const list = document.createElement('div');
    list.className = 'report-history';
    const shown = this._showAll ? reports : reports.slice(0, 5);
    for (const r of shown) {
      const owner = ownerByReport.get(r.name);
      const row = document.createElement('div');
      row.className = 'rh-row' + ((owner && owner.sid === selectedSid) ? ' current' : '');
      const main = document.createElement('div');
      main.className = 'rh-main';
      const name = document.createElement('div');
      name.className = 'rh-name';
      name.appendChild(el('span', `rh-fmt badge ${esc(r.fmt)}`, String(r.fmt || 'file').toUpperCase()));
      name.appendChild(document.createTextNode(r.name));
      main.appendChild(name);
      const sub = document.createElement('div');
      sub.className = 'rh-sub';
      sub.textContent = owner
        ? `from ${owner.target} · ${fmtTime(r.mtime)} · ${fmtSize(r.size)}`
        : `${fmtTime(r.mtime)} · ${fmtSize(r.size)}`;
      main.appendChild(sub);
      row.appendChild(main);
      const actions = document.createElement('div');
      actions.className = 'rh-actions';
      if (owner) {
        const open = document.createElement('button');
        open.className = 'btn small ghost';
        open.textContent = 'Open assessment';
        open.onclick = () => this.onOpenSession(owner.sid);
        actions.appendChild(open);
      }
      const view = document.createElement('a');
      view.className = 'btn small';
      view.href = api.reportDownload(r.name);
      view.target = '_blank';
      view.rel = 'noopener';
      view.textContent = 'View';
      const dl = document.createElement('a');
      dl.className = 'btn small ghost';
      dl.href = api.reportDownload(r.name);
      dl.download = r.name;
      dl.textContent = 'Download';
      actions.appendChild(view);
      actions.appendChild(dl);
      row.appendChild(actions);
      list.appendChild(row);
    }
    this.el.appendChild(list);
    if (reports.length > 5) {
      const toggle = document.createElement('button');
      toggle.className = 'rh-toggle btn small ghost';
      toggle.textContent = this._showAll
        ? 'Show fewer'
        : `View all ${reports.length} →`;
      toggle.onclick = () => { this._showAll = !this._showAll; this._render(this._lastState || store.getState()); };
      this.el.appendChild(toggle);
    }
  }

  // Adaptive report profiles — the audience choice AEGIS makes from real assessment
  // truth. These are presentations of the same findings, never different findings.
  _profiles() {
    const profiles = [
      {
        key: 'executive',
        label: 'Executive',
        tagline: 'Decision-first leadership brief',
        depth: 'Concise',
        evidence: 'Appendix',
      },
      {
        key: 'standard',
        label: 'Standard',
        tagline: 'Balanced client security intelligence report',
        depth: 'Balanced',
        evidence: 'Inline summary',
      },
      {
        key: 'engineering',
        label: 'Engineering',
        tagline: 'Implementation and validation deep dive',
        depth: 'Expert',
        evidence: 'Full evidence ledger',
      },
    ];
    const wrap = document.createElement('div');
    wrap.className = 'rp-profiles';
    const intro = document.createElement('div');
    intro.className = 'rp-intro';
    intro.appendChild(el('div', 'rp-intro-title', 'Adaptive report profiles'));
    intro.appendChild(el('div', 'rp-intro-sub',
      'The same assessment truth, adapted to its reader. ' +
      'Reporting preferences change communication, never security truth. ' +
      'These cards are a presentation-only preview: generated reports currently use ' +
      'the standard report profile, and selecting a card does not change output.'));
    wrap.appendChild(intro);

    const grid = document.createElement('div');
    grid.className = 'rp-profile-grid';
    for (const p of profiles) {
      const card = document.createElement('div');
      // Standard is the active dossier/profile target for this deployment.
      const selected = p.key === 'standard';
      card.className = `rp-profile-card rp-${p.key}${selected ? ' selected' : ''}`;
      const h = document.createElement('div');
      h.className = 'rp-profile-head';
      const label = document.createElement('div');
      label.className = 'rp-profile-label';
      label.textContent = p.label;
      h.appendChild(label);
      if (selected) h.appendChild(el('span', 'rp-profile-badge', 'DEFAULT PREVIEW'));
      h.appendChild(el('span', 'rp-profile-tag', p.tagline));
      card.appendChild(h);
      const rows = document.createElement('div');
      rows.className = 'rp-profile-rows';
      rows.appendChild(profileRow('Technical depth', p.depth));
      rows.appendChild(profileRow('Evidence placement', p.evidence));
      card.appendChild(rows);
      grid.appendChild(card);
    }
    wrap.appendChild(grid);
    return wrap;
  }
}

function empty(text) {
  const d = document.createElement('div');
  d.className = 'panel-empty';
  d.textContent = text;
  return d;
}

function profileRow(label, value) {
  const row = document.createElement('div');
  row.className = 'rp-profile-row';
  row.appendChild(el('span', 'rp-profile-row-label', label));
  row.appendChild(el('span', 'rp-profile-row-value', value));
  return row;
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}
