// evidence.js - CR3 EvidencePanel: the evidence index for the bound session.
// Thin store subscriber; renders `store.evidence` (records, capped flag, freshness
// envelope) and re-renders when it changes. No component owns truth.
import { store } from './store.js';
import { esc, investigationEmptyText, investigationFreshness } from './renderer.js';

function empty(text) {
  const d = document.createElement('div');
  d.className = 'panel-empty';
  d.textContent = text;
  return d;
}

export class EvidencePanel {
  constructor(container, { onSelectRecord, onExplainRecord } = {}) {
    this.el = container;
    this.onSelectRecord = onSelectRecord || ((id) => {});
    this.onExplainRecord = onExplainRecord || ((index) => {});
    store.subscribe((s) => this._render(s));
  }

  _render(state) {
    const ev = state.evidence || { records: [], capped: false, envelope: null };
    const runState = state.run && state.run.state;
    const freshness = investigationFreshness(ev.state, ev.envelope,
      ev.snapshot_versions, runState);
    const selectedId = state.selection && state.selection.evid_id;
    const host = document.createElement('div');

    const head = document.createElement('div');
    head.className = 'inv-head';
    head.appendChild(el('span', 'inv-title', 'Evidence index'));
    const meta = el('span', 'inv-meta');
    meta.textContent = `${ev.records.length} record${ev.records.length === 1 ? '' : 's'}`;
    if (ev.capped) meta.appendChild(el('span', 'badge warn', 'capped'));
    meta.appendChild(el('span', `badge inv-${freshness}`, freshness));
    head.appendChild(meta);
    host.appendChild(head);

    const label = document.createElement('div');
    label.className = 'inv-note';
    label.textContent = 'Machine evidence captured from recorded engine output; each record '
      + 'stays unverified until an actual verification run. Parsed response metadata is '
      + 'not a wire-level packet capture.';
    host.appendChild(label);

    if (!ev.records.length) {
      host.appendChild(empty(investigationEmptyText('evidence', runState)));
      this.el.textContent = '';
      this.el.appendChild(host);
      return;
    }

    const list = document.createElement('div');
    list.className = 'evidence-list';
    for (const r of ev.records) {
      const item = document.createElement('div');
      item.className = 'evidence-item' + (r.id === selectedId ? ' selected' : '');
      item.title = r.id;
      item.onclick = () => this.onSelectRecord(r.id);

      const row = document.createElement('div');
      row.className = 'evidence-head';
      row.appendChild(el('span', 'evidence-engine', r.engine || 'engine'));
      row.appendChild(el('span', 'evidence-seq', `ev:${r.seq}`));
      if (r.matched_at) row.appendChild(el('span', 'evidence-at', r.matched_at));
      const verState = r.verification_state || 'unverified';
      row.appendChild(el('span',
        `badge ${verState === 'verified' ? 'inv-current' : verState === 'failed' ? 'high' : 'info'}`,
        verState));
      item.appendChild(row);

      const trace = el('div', 'evidence-prov');
      trace.appendChild(el('span', 'evidence-prov-item',
        `engine status ${r.engine_status || 'unrecorded'}`));
      trace.appendChild(el('span', 'evidence-prov-item',
        `captured ${fmtTime(r.captured_at)}`));
      item.appendChild(trace);

      // P6 provenance: the verdict is computed server-side (integrity digest + the
      // hash-chained custody ledger). The browser renders it verbatim and never
      // re-hashes, so a tampered record cannot be presented as intact by the client.
      const prov = r.provenance_check;
      if (prov) {
        const intact = prov.integrity_ok === true && prov.custody_ok === true;
        const strip = el('div', 'evidence-prov');
        strip.appendChild(el('span', `badge ${intact ? 'inv-current' : 'high'}`,
          intact ? 'integrity intact' : 'integrity MISMATCH'));
        strip.appendChild(el('span', 'evidence-prov-item',
          `${prov.algorithm || 'sha256'}:${String(prov.digest || '').slice(0, 12)}…`));
        strip.appendChild(el('span', 'evidence-prov-item',
          `custody ${prov.custody_entries || 0}`));
        strip.appendChild(el('span', 'evidence-prov-item',
          `chain ${prov.custody_ok === true ? 'valid' : 'broken'}`));
        if (prov.latest_event) {
          strip.appendChild(el('span', 'evidence-prov-item',
            `latest ${prov.latest_event}` +
            (prov.latest_actor ? ` by ${prov.latest_actor}` : '')));
        }
        item.appendChild(strip);
      }

      const raw = document.createElement('div');
      raw.className = 'evidence-raw mono';
      raw.textContent = r.raw || '';
      item.appendChild(raw);

      const custody = Array.isArray(r.custody) ? r.custody : [];
      if (custody.length) {
        const det = document.createElement('details');
        det.className = 'evidence-custody';
        const sum = document.createElement('summary');
        sum.textContent = `Custody ledger — ${custody.length} hash-chained ` +
          `entr${custody.length === 1 ? 'y' : 'ies'}`;
        det.appendChild(sum);
        for (const c of custody) {
          const line = el('div', 'evidence-custody-line');
          line.appendChild(el('span', 'evidence-custody-seq', `#${c.seq}`));
          line.appendChild(el('span', 'evidence-custody-event', c.event || '—'));
          line.appendChild(el('span', 'evidence-custody-actor', c.actor || 'anonymous'));
          if (c.at) line.appendChild(el('span', 'evidence-custody-at', fmtTime(c.at)));
          if (c.digest) {
            line.appendChild(el('span', 'evidence-custody-digest',
              `${String(c.digest).slice(0, 12)}…`));
          }
          det.appendChild(line);
        }
        det.appendChild(el('div', 'inv-note',
          'Each entry commits to the previous entry hash. The chain and the verbatim ' +
          'payload are re-verified server-side on every read; a mismatch is shown, ' +
          'never hidden.'));
        item.appendChild(det);
      }

      // CR3 §5.5 loop: every evidence hop is addressable. Select -> inspect the record;
      // Explain -> drive the finding's explanation into the thread (provenance preserved
      // end-to-end: the response carries the same evid/node deep-link refs).
      const foot = document.createElement('div');
      foot.className = 'evidence-foot';
      if (r.finding_ref) {
        const refs = document.createElement('span');
        refs.className = 'refs';
        refs.appendChild(el('span', 'ref-chip', r.finding_ref));
        foot.appendChild(refs);
      }
      const fm = /^finding:[^:]+:(\d+)$/.exec(r.finding_ref || '');
      const explain = el('button', 'btn small ghost evidence-explain', 'Explain');
      explain.onclick = (e) => {
        e.stopPropagation();
        if (fm) this.onExplainRecord(Number(fm[1]));
      };
      foot.appendChild(explain);
      item.appendChild(foot);
      list.appendChild(item);
    }
    host.appendChild(list);
    this.el.textContent = '';
    this.el.appendChild(host);
  }
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function fmtTime(epochSeconds) {
  if (!epochSeconds) return '—';
  const d = new Date(Number(epochSeconds) * 1000);
  if (Number.isNaN(d.getTime())) return '—';
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ` +
    `${pad(d.getHours())}:${pad(d.getMinutes())}`;
}
