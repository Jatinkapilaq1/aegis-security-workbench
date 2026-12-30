// intel.js - IntelligencePanel: cache-backed CVE indicators with provenance.
//
// Doctrine: external intelligence is context, never a local confirmed finding. This
// panel therefore renders the qualified enrichment envelope exactly as the backend
// returns it - source attribution, freshness, confidence and `never_a_finding` - and
// never presents an indicator as a finding. Search/detail read only the local feed
// cache; the refresh button is the single explicit egress action and reports truthfully
// whether anything was actually retrieved.
import { api } from './api.js';
import { esc } from './renderer.js';

const STATE_LABEL = {
  'confirmed-source': 'Confirmed source',
  stale: 'Stale cache',
  unavailable: 'Unavailable',
};

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function empty(text) {
  return el('div', 'panel-empty', text);
}

function fmtTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ` +
    `${pad(d.getHours())}:${pad(d.getMinutes())} UTC`;
}

function stateChip(state) {
  const chip = el('span', `intel-state intel-state-${state || 'unavailable'}`,
    STATE_LABEL[state] || String(state || 'unknown'));
  return chip;
}

export class IntelligencePanel {
  constructor(container) {
    this.el = container;
    this.sessionId = null;
    this.query = '';
    this.data = null;
    this.detail = null;
    this.error = null;
    this.notice = null;
    this.loading = false;
    this._render();
  }

  // The bound session supplies finding correlations in the detail view. It is not
  // required for search: cached indicators are organization-independent public data.
  setSession(sid) {
    if (sid === this.sessionId) return;
    this.sessionId = sid || null;
    this.detail = null;
  }

  async refresh() {
    this.loading = true;
    this.error = null;
    this._render();
    try {
      this.data = await api.intelSearch(this.query);
    } catch (e) {
      this.data = null;
      this.error = e;
    } finally {
      this.loading = false;
      this._render();
    }
  }

  async _search(value) {
    this.query = String(value || '').trim();
    this.detail = null;
    this.notice = null;
    await this.refresh();
  }

  async _inspect(cve) {
    this.detail = { loading: true, indicator: { indicator: cve } };
    this._render();
    try {
      this.detail = await api.intelIndicator(cve, this.sessionId || '');
    } catch (e) {
      this.detail = { error: e.message, indicator: { indicator: cve } };
    }
    this._render();
  }

  async _refreshFeeds() {
    this.notice = { kind: 'info', text: 'Requesting feed retrieval…' };
    this._render();
    try {
      const result = await api.intelRefresh([]);
      this.notice = {
        kind: result.retrieved ? 'ok' : 'warn',
        text: result.retrieved
          ? `Feed retrieval completed: CISA-KEV ${result.kev.count} item(s)` +
            `${result.nvd.length ? `, ${result.nvd.length} product cache(s)` : ''}.`
          : 'Refresh ran but no new feed data was written. The network may be ' +
            'unavailable or the feeds are unchanged; cached data was not replaced.',
      };
      await this.refresh();
    } catch (e) {
      this.notice = e.status === 403
        ? { kind: 'warn', text: 'Feed refresh requires organization administrator rights.' }
        : { kind: 'error', text: `Feed refresh failed: ${e.message}` };
      this._render();
    }
  }

  _render() {
    this.el.textContent = '';
    const head = el('div', 'inv-head');
    head.appendChild(el('span', 'inv-title', 'Intelligence'));
    const meta = el('span', 'inv-meta');
    meta.textContent = 'CVE indicators · cache-backed · qualified context';
    head.appendChild(meta);
    this.el.appendChild(head);

    this.el.appendChild(el('div', 'intel-disclaimer',
      'External intelligence is context, never a confirmed local finding. Indicators ' +
      'are shown with their source, freshness and confidence; AEGIS never promotes one ' +
      'into a finding. Only an explicit refresh performs network egress.'));

    if (this.error) {
      this.el.appendChild(this._errorState());
      return;
    }

    this.el.appendChild(this._toolbar());
    if (this.notice) {
      this.el.appendChild(el('div', `intel-notice intel-notice-${this.notice.kind}`,
        this.notice.text));
    }
    if (this.loading && !this.data) {
      this.el.appendChild(empty('Loading cached intelligence…'));
      return;
    }
    if (!this.data) return;

    this.el.appendChild(this._feedSummary(this.data.feeds || {}));
    this._renderList();
    if (this.detail) this._renderDetail();
  }

  _errorState() {
    const e = this.error;
    const wrap = el('div', 'view-gate');
    if (e && e.status === 404) {
      wrap.appendChild(el('div', 'view-gate-title',
        'Intelligence is not enabled on this deployment'));
      wrap.appendChild(el('div', 'view-gate-desc',
        'The intelligence surface is gated off (AEGIS_FEATURE_CTI). No feed data is ' +
        'read and no network egress occurs while it is disabled.'));
    } else if (e && e.status === 403) {
      wrap.appendChild(el('div', 'view-gate-title',
        'Intelligence requires an authorized operator'));
      wrap.appendChild(el('div', 'view-gate-desc',
        'Your identity does not carry the read permission required for this surface.'));
    } else {
      wrap.appendChild(el('div', 'view-gate-title', 'Intelligence is unavailable'));
      wrap.appendChild(el('div', 'view-gate-desc',
        `The intelligence service could not be reached: ${e.message}`));
    }
    return wrap;
  }

  _toolbar() {
    const bar = el('div', 'intel-toolbar');
    const input = document.createElement('input');
    input.type = 'text';
    input.className = 'intel-search';
    input.placeholder = 'Search CVE id, product or description…';
    input.value = this.query;
    input.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter') this._search(input.value);
    });
    const search = el('button', 'btn small', 'Search');
    search.onclick = () => this._search(input.value);
    const clear = el('button', 'btn small ghost', 'Clear');
    clear.onclick = () => { input.value = ''; this._search(''); };
    const refresh = el('button', 'btn small ghost', 'Refresh feeds');
    refresh.title = 'Explicit network retrieval (organization admin)';
    refresh.onclick = () => this._refreshFeeds();
    bar.appendChild(input);
    bar.appendChild(search);
    bar.appendChild(clear);
    bar.appendChild(refresh);
    return bar;
  }

  _feedSummary(feeds) {
    const wrap = el('div', 'intel-feeds');
    const kev = feeds.kev || {};
    const kevState = !kev.present ? 'not cached' : kev.fresh ? 'fresh' : 'stale';
    wrap.appendChild(el('span', 'intel-feed',
      `CISA-KEV: ${kev.present ? `${kev.items} item(s) · ${kevState}` : 'not cached'}`));
    const nvd = feeds.nvd || [];
    const nvdItems = nvd.reduce((sum, b) => sum + (b.items || 0), 0);
    wrap.appendChild(el('span', 'intel-feed',
      `NVD: ${nvd.length} cache(s) · ${nvdItems} item(s)`));
    if (kev.fetched_at_utc) {
      wrap.appendChild(el('span', 'intel-feed-muted',
        `KEV fetched ${fmtTime(kev.fetched_at_utc)}`));
    }
    return wrap;
  }

  _renderList() {
    const d = this.data;
    const bar = el('div', 'intel-result-head');
    bar.appendChild(stateChip(d.state));
    bar.appendChild(el('span', 'inv-meta',
      `${d.count} of ${d.total} indicator(s)` +
      (d.query ? ` matching "${d.query}"` : '')));
    this.el.appendChild(bar);

    if (d.state === 'unavailable') {
      this.el.appendChild(empty(
        'No cached intelligence feeds are present. Run an explicit feed refresh ' +
        '(organization administrator) to retrieve CISA-KEV/NVD data. Nothing is ' +
        'fabricated while the cache is empty.'));
      return;
    }
    if (!d.indicators.length) {
      this.el.appendChild(empty('No cached indicators match this search.'));
      return;
    }

    const table = el('table', 'intel-table');
    const thead = document.createElement('thead');
    const hr = document.createElement('tr');
    for (const label of ['Indicator', 'Sources', 'CVSS', 'Exploited', 'Confidence', 'Freshness', '']) {
      hr.appendChild(el('th', '', label));
    }
    thead.appendChild(hr);
    table.appendChild(thead);
    const tbody = document.createElement('tbody');
    for (const rec of d.indicators) {
      const tr = document.createElement('tr');
      tr.className = 'intel-row';
      const idCell = el('td', 'intel-cve', rec.indicator);
      tr.appendChild(idCell);
      tr.appendChild(el('td', '', (rec.sources || []).join(', ') || '—'));
      tr.appendChild(el('td', '', rec.cvss_score == null ? '—' : String(rec.cvss_score)));
      const exploited = el('td', '');
      exploited.appendChild(el('span', `badge ${rec.known_exploited ? 'exploited' : 'info'}`,
        rec.known_exploited ? 'KEV' : 'no'));
      tr.appendChild(exploited);
      tr.appendChild(el('td', '', Number(rec.confidence || 0).toFixed(2)));
      tr.appendChild(el('td', '', rec.freshness || '—'));
      const act = el('td', '');
      const inspect = el('button', 'btn small ghost', 'Inspect');
      inspect.onclick = () => this._inspect(rec.indicator);
      act.appendChild(inspect);
      tr.appendChild(act);
      tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    this.el.appendChild(table);
    this.el.appendChild(el('div', 'inv-note',
      'Confidence is a qualified source/quality score, not a probability of ' +
      'exploitation. "KEV" means the indicator appears in CISA Known Exploited ' +
      'Vulnerabilities; it still does not confirm that this target is affected.'));
  }

  _renderDetail() {
    const detail = this.detail;
    const rec = detail.indicator || {};
    const card = el('div', 'intel-detail');
    const head = el('div', 'intel-detail-head');
    head.appendChild(el('div', 'intel-detail-title', rec.indicator || 'Indicator'));
    if (detail.error) {
      head.appendChild(el('span', 'badge high', 'detail unavailable'));
    } else if (detail.found === false) {
      head.appendChild(el('span', 'badge info', 'not in cache'));
    }
    card.appendChild(head);

    if (detail.loading) {
      card.appendChild(empty('Loading indicator detail…'));
      this.el.appendChild(card);
      return;
    }
    if (detail.error) {
      card.appendChild(el('div', 'intel-detail-error', detail.error));
      this.el.appendChild(card);
      return;
    }
    if (detail.found === false) {
      card.appendChild(empty(
        'This CVE id is not present in the cached feeds. Absence of an indicator is ' +
        'not evidence that the vulnerability does not exist.'));
      this.el.appendChild(card);
      return;
    }

    const rows = el('div', 'intel-detail-rows');
    const row = (label, value) => {
      const r = el('div', 'intel-detail-row');
      r.appendChild(el('span', 'intel-detail-label', label));
      r.appendChild(el('span', 'intel-detail-value', value == null || value === '' ? '—' : String(value)));
      rows.appendChild(r);
    };
    row('Qualification', rec.qualification || rec.freshness);
    row('Sources', (rec.sources || []).join(', '));
    row('Known exploited', rec.known_exploited ? 'yes (CISA-KEV)' : 'no');
    row('CVSS', rec.cvss_score);
    row('Confidence', Number(rec.confidence || 0).toFixed(2));
    row('First seen', fmtTime(rec.first_seen));
    row('Last seen', fmtTime(rec.last_seen));
    card.appendChild(rows);

    if ((rec.descriptions || []).length) {
      const desc = el('div', 'intel-detail-desc');
      desc.appendChild(el('div', 'intel-detail-label', 'Description'));
      for (const text of rec.descriptions) desc.appendChild(el('p', '', text));
      card.appendChild(desc);
    }

    const correlations = detail.correlations || [];
    const corr = el('div', 'intel-detail-corr');
    corr.appendChild(el('div', 'intel-detail-label',
      this.sessionId ? 'Correlations to this assessment' : 'Correlations'));
    if (!this.sessionId) {
      corr.appendChild(empty('Bind an assessment to see how this indicator relates to its findings.'));
    } else if (!correlations.length) {
      corr.appendChild(empty('No finding in this assessment references this indicator.'));
    } else {
      for (const c of correlations) {
        const line = el('div', 'intel-corr-line');
        line.appendChild(el('span', `badge ${c.qualification === 'correlated' ? 'inv-current' : 'inv-partially'}`,
          c.qualification || 'related'));
        line.appendChild(el('span', 'intel-corr-ref', c.finding_ref || '—'));
        if (c.reason) line.appendChild(el('span', 'intel-corr-reason', c.reason));
        corr.appendChild(line);
      }
    }
    corr.appendChild(el('div', 'inv-note',
      'Correlation is context about an existing finding. It never creates, upgrades or ' +
      'verifies a finding.'));
    card.appendChild(corr);

    card.appendChild(el('div', 'intel-detail-foot',
      `never_a_finding: ${detail.never_a_finding === true ? 'true' : 'unknown'} · ` +
      `source: ${detail.source || 'cache'}`));
    this.el.appendChild(card);
  }
}
