// panels.js - shell view components: Sidebar, ContextPanel, ArtifactPanel,
// AssessmentPanel, Notifications. Each is a thin subscriber of the store: it renders
// a slice and re-renders when that slice changes. No component owns truth.
import { store, verificationPosture } from './store.js';
import { esc, STATE_LABELS } from './renderer.js';
import { api } from './api.js';

function empty(text) {
  const d = document.createElement('div');
  d.className = 'panel-empty';
  d.textContent = text;
  return d;
}

const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info'];
const SEV_LABELS = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };

// The artifact CTA names the ACTUAL generated artifact: the download label and the
// serve/download path must both reflect the file AEGIS produced. The panel already
// knows the artifact via the inventory/additive `report` field (extension-derived fmt)
// or the generation response's `fmt`, so the label is derived - never hardcoded.
function reportDownloadLabel(fmt) {
  const f = String(fmt || '').toLowerCase();
  if (f === 'pdf') return 'Download PDF';
  if (f === 'docx') return 'Download DOCX';
  if (f === 'excel' || f === 'xlsx') return 'Download Excel';
  return 'Download report';
}
// Exported for the mirror harness (deterministic label decision).
export { reportDownloadLabel };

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

function sevClass(sev) {
  return SEV_ORDER.includes(sev) ? sev : 'info';
}

function sevCounts(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings || []) {
    const k = sevClass(f.severity);
    counts[k] = (counts[k] || 0) + 1;
  }
  return counts;
}

// ---- Sidebar: sessions + model + auto-approve ----
export class Sidebar {
  constructor(container, { onSelect, onNew, onToggleAuto }) {
    this.el = container;
    this.onSelect = onSelect || (() => {});
    this.onNew = onNew || (() => {});
    this.onToggleAuto = onToggleAuto || (() => {});
    this.sessions = [];
    store.subscribe((s) => this._render(s));
  }

  setSessions(list) { this.sessions = list || []; }

  _render(state) {
    const list = state.sessions || [];
    const selectedSid = state.context?.session_id;
    const html = list.length
      ? list.map((s) => {
          const active = s.sid === selectedSid ? ' active' : '';
          // The backend persists a stopped scan as `done` (driver state on the
          // StopRequested path), but the SSE stream already told us `interrupted`.
          // Prefer the honest live state for the bound session so the dot never lies.
          const live = (s.sid === selectedSid && state.run && state.run.state === 'interrupted')
            ? 'interrupted' : s.state;
          return `<button class="sess${active}" data-sid="${esc(s.sid)}">
            <span class="dot ${esc(live)}"></span>
            <span class="t"><span class="url">${esc(hostLabel(s.target))}</span>
            <span class="meta">${esc(STATE_LABELS[live] || live)} · ${esc(s.findings)} findings</span></span>
            <span class="count">${esc(sevCount(s.severity))}</span></button>`;
        }).join('')
      : '<div class="panel-empty">No assessments yet</div>';
    this.el.innerHTML = html;
    this.el.querySelectorAll('.sess').forEach((b) => {
      b.onclick = () => this.onSelect(b.dataset.sid);
    });
  }
}

function sevCount(sev) {
  const out = [];
  for (const k of ['critical', 'high', 'medium', 'low']) {
    if (sev && sev[k]) out.push(`${sev[k]}${k[0]}`);
  }
  return out.join(' ');
}

// ---- ContextPanel: thread state, asset, execution, modes ----
export class ContextPanel {
  constructor(container, { onMode, onSetPrefs }) {
    this.el = container;
    this.onMode = onMode || (() => {});
    this.onSetPrefs = onSetPrefs || (() => {});
    store.subscribe((s) => this._render(s));
  }

  _render(state) {
    const ctx = state.context;
    const host = document.createElement('div');
    // P3: User-focused — Target only. Thread/execution/modes/defaults are internals.
    const asset = document.createElement('div');
    asset.className = 'panel-block';
    asset.innerHTML = `<div class="ctx-row">
      <span class="ctx-label">Target</span>
      <span class="ctx-value" title="${esc(ctx.asset || '')}">${esc(ctx.asset || 'no bound target')}</span>
    </div>`;
    host.appendChild(asset);

    const sid = ctx.session_id;
    if (sid) {
      const sessions = state.sessions || [];
      const bound = sessions.find((s) => s.sid === sid);
      if (bound) {
        const statusRow = document.createElement('div');
        statusRow.className = 'panel-block';
        statusRow.innerHTML = `<div class="ctx-row">
          <span class="ctx-label">Status</span>
          <span class="ctx-value">${esc(STATE_LABELS[bound.state] || bound.state)}</span>
        </div>`;
        host.appendChild(statusRow);

        if (typeof bound.risk === 'number' && Number.isFinite(bound.risk)) {
          // UI-1.1: the numeric risk posture is never shown as an authoritative number
          // on the launch surface. The real evidence rows below carry that truth instead.
        }

        const findingsRow = document.createElement('div');
        findingsRow.className = 'panel-block';
        findingsRow.innerHTML = `<div class="ctx-row">
          <span class="ctx-label">Findings</span>
          <span class="ctx-value">${esc(String(bound.findings || 0))}</span>
        </div>`;
        host.appendChild(findingsRow);

        // Engine coverage — real dependency truth, + AEGIS Passive (always available).
        const deps = (state.app && state.app.deps) || {};
        const engines = deps.engines || {};
        const externalOk = Object.values(engines).filter(Boolean).length;
        const enginesRow = document.createElement('div');
        enginesRow.className = 'panel-block';
        enginesRow.innerHTML = `<div class="ctx-row">
          <span class="ctx-label">Engines</span>
          <span class="ctx-value">${esc(String(externalOk + 1))} / ${esc(String(Object.keys(engines).length + 1))} available</span>
        </div>`;
        host.appendChild(enginesRow);

        // Severity counts are a summary of observed findings, not an evidence-record count.
        const sev = bound.severity || {};
        const sevParts = ['critical', 'high', 'medium', 'low', 'info']
          .filter((k) => sev[k])
          .map((k) => `${sev[k]} ${k}`);
        const postureRow = document.createElement('div');
        postureRow.className = 'panel-block';
        postureRow.innerHTML = `<div class="ctx-row">
          <span class="ctx-label">Severity</span>
          <span class="ctx-value">${esc(sevParts.join(' · ') || 'none recorded')}</span>
        </div>`;
        host.appendChild(postureRow);
      }
    }

    this.el.textContent = '';
    this.el.appendChild(host);
    this.el.querySelectorAll('.mode-chip').forEach((b) => {
      b.onclick = () => this.onMode(b.dataset.mode);
    });
  }
}

// ---- ArtifactPanel: self-describing manifests ----
export class ArtifactPanel {
  constructor(container, { onOpen }) {
    this.el = container;
    this.onOpen = onOpen || (() => {});
    store.subscribe((s) => this._render(s));
  }

  _render(state) {
    const artifacts = state.artifacts || [];
    if (!artifacts.length) { this.el.textContent = ''; this.el.appendChild(empty('No artifacts yet')); return; }
    const wrap = document.createElement('div');
    wrap.className = 'artifact-list';
    for (const a of artifacts.slice(0, 8)) {
      const card = document.createElement('button');
      card.className = 'artifact-item';
      card.innerHTML = `<span class="ai-title">${esc(a.title || a.type)}</span>
        <span class="ai-type">${esc(a.type)} · v${esc(a.version)} · details</span>
        ${a.summary ? `<span class="ai-summary">${esc(a.summary)}</span>` : ''}`;
      card.onclick = () => this.onOpen(a);
      wrap.appendChild(card);
    }
    this.el.textContent = '';
    this.el.appendChild(wrap);
  }
}

// ---- AssessmentPanel: findings + risk + finding detail + remediation actions ----
export class AssessmentPanel {
  constructor(container, { onSelectFinding, onFix, onVerify, onPlan, onExplain, onReport, onProfile } = {}) {
    this.el = container;
    this.onSelectFinding = onSelectFinding || (() => {});
    this.onFix = onFix || (() => {});
    this.onVerify = onVerify || (() => {});
    this.onPlan = onPlan || (() => {});
    this.onExplain = onExplain || (() => {});
    this.onReport = onReport || (() => {});
    this.onProfile = onProfile || (() => {});
    this._findings = [];
    this._risk = null;
    this._profile = 'standard';   // dossier profile: 'standard' | 'engineering'
    store.subscribe((s) => {
      this._findings = s.assessment.findings || [];
      this._risk = s.assessment.risk || null;
      this._selected = s.selection.finding_index;
      this._profile = (s.selection && s.selection.dossier_mode === 'engineering') ? 'engineering' : 'standard';
      this._sid = (s.context || {}).session_id || null;
      this._asset = (s.context || {}).asset || null;
      this._features = s.features || {};
      this._deps = (s.app && s.app.deps) || {};
      this._board = (s.remediation || {}).board || null;
      this._fixPlan = (s.remediation || {}).fixPlan || null;
      this._verification = verificationPosture(s);
      const run = s.run || {};
      // A stale gate flag must not block a finished run: interrupted/error/done are
      // terminal regardless of a leftover `gate_open` from a live prompt.asked.
      this._gateOpen = !!run.gate_open && !(run.state === 'interrupted' || run.state === 'error' || run.state === 'done');
      this._busy = !!(s.app || {}).busy;
      this._render();
    });
  }

  _workItem(idx) {
    const items = (this._board && this._board.items) || [];
    return items.find((it) => it.finding_ref === `finding:${this._sid}:${idx}`) || null;
  }

  _fixEntry(idx) {
    return (Array.isArray(this._fixPlan) && this._fixPlan[idx]) || null;
  }

  // Per-finding verification is read only from the server certificate's own diff. A
  // finding without a matching template result stays honestly "Not retested"; the UI
  // never infers a resolution from an aggregate count.
  _findingResult(f) {
    const cert = this._verification && this._verification.certificate;
    if (!cert || cert.engine !== 'completed' || !f || !f.template_id) return null;
    const results = Array.isArray(cert.results) ? cert.results : [];
    return results.find((r) => r && r.template_id === f.template_id) || null;
  }

  _findingVerificationLabel(f) {
    const result = this._findingResult(f);
    if (!result) return 'Not retested';
    return result.resolved === true ? 'Retested · resolved' : 'Retested · remaining';
  }

  _findingValidationText(f) {
    const result = this._findingResult(f);
    if (!result) return 'Not retested — no re-scan was executed.';
    const cert = this._verification.certificate;
    const engine = cert.verification_engine || cert.engine || 'server-selected engine';
    const execution = cert.execution_id ? ` (execution ${cert.execution_id})` : '';
    return result.resolved === true
      ? `Retested by ${engine}${execution} — resolved.`
      : `Retested by ${engine}${execution} — still present (not resolved).`;
  }

  _render() {
    this.el.textContent = '';
    if (this._findings.length) this.el.appendChild(this._postureCard());

    if (this._selected != null && this._findings[this._selected]) {
      this.el.appendChild(this._detail(this._findings[this._selected], this._selected));
      return;
    }

    const head = document.createElement('div');
    head.className = 'inv-head';
    const title = document.createElement('span');
    title.className = 'inv-title';
    title.textContent = 'Findings';
    head.appendChild(title);
    const meta = document.createElement('span');
    meta.className = 'inv-meta';
    meta.textContent = `${this._findings.length} finding${this._findings.length === 1 ? '' : 's'}`;
    head.appendChild(meta);
    this.el.appendChild(head);

    if (this._findings.length) {
      // The assessed surface is stated once, above the register — never repeated per row.
      const surface = document.createElement('div');
      surface.className = 'fd-surface';
      surface.appendChild(el('span', 'fd-surface-label', 'Assessed surface'));
      surface.appendChild(el('span', 'fd-surface-value', this._asset || 'no bound target'));
      this.el.appendChild(surface);
    }

    if (this._features.plan && this._findings.length) {
      const actions = document.createElement('div');
      actions.className = 'panel-block';
      const planBtn = document.createElement('button');
      planBtn.className = 'btn small';
      planBtn.textContent = 'Plan follow-up steps';
      planBtn.onclick = () => this.onPlan();
      actions.appendChild(planBtn);
      this.el.appendChild(actions);
    }

    if (!this._findings.length) { this.el.appendChild(empty('No findings yet.')); return; }

    const list = document.createElement('div');
    list.className = 'finding-list';
    this._findings.forEach((f, i) => {
      const cls = sevClass(f.severity);
      const row = document.createElement('button');
      row.className = `finding-item sev-${cls}` + (i === this._selected ? ' selected' : '');
      // Register columns: CASE alias · severity · finding · evidence state · verification.
      row.innerHTML = `<span class="f-case">CASE-${esc(String(i + 1).padStart(2, '0'))}</span>
        <span class="f-sev sev-${esc(cls)}"></span>
        <span class="f-main"><span class="fname">${esc(f.name)}</span></span>
        <span class="f-side"><span class="f-evidence">Observed</span>
        <span class="f-verify">${esc(this._findingVerificationLabel(f))}</span></span>`;
      row.onclick = () => this.onSelectFinding(i);
      list.appendChild(row);
    });
    this.el.appendChild(list);
  }

  // UI-1.1 · Evidence-first posture card — replaces the numeric risk theatre on the
  // launch surface. Every value is real: severity inventory, covered engines, recorded
  // verification and exploitability state, and the observational assessment depth.
  _postureCard() {
    const counts = sevCounts(this._findings);
    const total = this._findings.length;
    const sevParts = SEV_ORDER
      .filter((k) => counts[k])
      .map((k) => `${counts[k]} ${SEV_LABELS[k]}`);
    const engines = this._deps.engines || {};
    const externalOk = Object.values(engines).filter(Boolean).length;
    const exploited = this._findings.filter((f) => f.exploited).length;

    const card = document.createElement('div');
    card.className = 'ep-card';

    const head = document.createElement('div');
    head.className = 'ep-card-head';
    head.appendChild(el('span', 'ep-card-title', 'Evidence posture'));
    head.appendChild(el('span', 'ep-card-seal', 'LIMITED EVIDENCE'));
    card.appendChild(head);

    const rows = [
      ['FINDINGS', String(total)],
      ['SEVERITY', sevParts.join(' · ') || 'none recorded'],
      ['ENGINE COVERAGE', `${externalOk + 1} / ${Object.keys(engines).length + 1}`],
      ['VERIFICATION', `${this._verification.verified} / ${total} retested`],
      ['VERIFICATION ENGINE', this._verification.label],
      ['CONFIRMED EXPLOITABILITY', String(exploited)],
      ['ASSESSMENT DEPTH', 'OBSERVATIONAL'],
    ];
    for (const [label, value] of rows) {
      const row = document.createElement('div');
      row.className = 'ep-row';
      row.appendChild(el('span', 'ep-row-label', label));
      row.appendChild(el('span', 'ep-row-value', value));
      card.appendChild(row);
    }
    return card;
  }

  _detail(f, idx) {
    const host = document.createElement('div');
    const head = document.createElement('div');
    head.className = 'inv-head';
    const back = document.createElement('button');
    back.className = 'btn small ghost';
    back.textContent = '← all findings';
    back.onclick = () => this.onSelectFinding(null);
    head.appendChild(back);
    const meta = document.createElement('span');
    meta.className = 'inv-meta';
    meta.textContent = `CASE-${String(idx + 1).padStart(2, '0')}`;
    head.appendChild(meta);
    host.appendChild(head);

    const card = document.createElement('div');
    const cls = sevClass(f.severity);
    card.className = `fd-card sev-${cls}`;
    const top = document.createElement('div');
    top.className = 'fd-top';
    const title = document.createElement('div');
    title.className = 'fd-title';
    title.textContent = f.name || 'Finding';
    top.appendChild(title);
    top.appendChild(span(`badge ${esc(cls)}`, esc(SEV_LABELS[cls] || f.severity)));
    top.appendChild(el('span', 'fd-note',
      this._findingResult(f) ? 'Observed · retested' : 'Observed · not retested'));
    card.appendChild(top);

    // Dossier profile toggle: Standard = plain-language reading; Engineering = the
    // technical record. Both read the same finding object — presentation only, no
    // backend state is altered.
    const prof = document.createElement('div');
    prof.className = 'fd-profile';
    const profLabel = document.createElement('span');
    profLabel.className = 'fd-profile-label';
    profLabel.textContent = 'Report profile';
    prof.appendChild(profLabel);
    const seg = document.createElement('div');
    seg.className = 'fd-profile-seg';
    const makeBtn = (key, label) => {
      const b = document.createElement('button');
      b.className = 'fd-profile-btn' + (this._profile === key ? ' active' : '');
      b.textContent = label;
      b.onclick = () => { store.set('selection.dossier_mode', key); this.onProfile(key); };
      return b;
    };
    seg.appendChild(makeBtn('standard', 'Standard'));
    seg.appendChild(makeBtn('engineering', 'Engineering'));
    prof.appendChild(seg);
    card.appendChild(prof);

    // Adaptive dossier sections. A section renders only when real backend truth
    // exists; missing guidance collapses into one deliberate callout with its
    // action — never a wall of stacked "Not recorded" modules. Adaptive
    // presentation never invents content.
    const sec = (label) => {
      const d = document.createElement('div');
      d.className = 'fd-sec';
      d.appendChild(el('div', 'fd-sec-label', label));
      return d;
    };
    const para = (d, text) => {
      const p = document.createElement('div');
      p.className = 'fd-sec-text';
      p.textContent = text;
      d.appendChild(p);
      return p;
    };
    const gap = (d, reason) => {
      const p = document.createElement('div');
      p.className = 'fd-sec-gap';
      p.textContent = `Not recorded — ${reason}`;
      d.appendChild(p);
    };
    const stepsList = (d, steps) => {
      const ol = document.createElement('ol');
      ol.className = 'fd-steps';
      for (const st of steps) {
        const li = document.createElement('li');
        li.textContent = st;
        ol.appendChild(li);
      }
      d.appendChild(ol);
    };

    const fixEntry = this._fixEntry(idx);
    const guidance = fixEntry
      ? {
          summary: fixEntry.summary || '',
          steps: Array.isArray(fixEntry.steps) ? fixEntry.steps : [],
          commands: Array.isArray(fixEntry.commands) ? fixEntry.commands : [],
          verify: fixEntry.verify || '',
        }
      : null;
    const guidanceMissing = !guidance ||
      (!guidance.summary && !guidance.steps.length && !guidance.commands.length && !guidance.verify);
    const blocked = this._busy || this._gateOpen;

    const gapPanel = (label) => {
      const d = document.createElement('div');
      d.className = 'fd-gap';
      d.appendChild(el('div', 'fd-gap-label', label));
      d.appendChild(el('div', 'fd-gap-body',
        'Additional implementation guidance has not yet been generated for this finding.'));
      const b = document.createElement('button');
      b.className = 'btn small';
      b.textContent = 'Generate fix guidance';
      b.disabled = blocked;
      b.title = blocked ? (this._busy ? 'An action is already running' : 'Answer the gate prompt first') : '';
      b.onclick = () => this.onFix(idx);
      d.appendChild(b);
      return d;
    };

    if (this._profile === 'standard') {
      // STANDARD — a client's plain-language reading of the same record.
      const obs = sec('OBSERVATION');
      if (f.info) para(obs, f.info);
      else if (Array.isArray(f.observations) && f.observations.length) {
        for (const o of f.observations) para(obs, String(o));
      } else gap(obs, 'no observation text was recorded for this finding.');
      card.appendChild(obs);

      let whyEl = null;
      let remEl = null;
      if (!guidanceMissing) {
        whyEl = sec('WHY IT MATTERS');
        if (guidance.summary) para(whyEl, guidance.summary);
        remEl = sec('REMEDIATION');
        if (guidance.summary) para(remEl, guidance.summary);
        if (guidance.steps.length) stepsList(remEl, guidance.steps);
      }
      if (whyEl) card.appendChild(whyEl);

      const atk = sec('ATTACKER VIEW');
      para(atk, 'No attacker-path narrative is recorded for this finding — the assessment is observational.');
      card.appendChild(atk);

      const conf = sec('EVIDENCE CONFIDENCE');
      para(conf, `${f.exploited ? 'Exploited' : 'Observed — unconfirmed'} · source ${f.source || 'unknown'}`);
      card.appendChild(conf);

      if (remEl) card.appendChild(remEl);
      else card.appendChild(gapPanel('REMEDIATION GUIDANCE'));

      const val = sec('VALIDATION');
      para(val, this._findingValidationText(f));
      card.appendChild(val);
    } else {
      // ENGINEERING — the technical record: condition, mechanism, commands.
      const obs = sec('OBSERVED CONDITION');
      if (f.evidence || f.info) {
        const pre = document.createElement('div');
        pre.className = 'fd-evidence-pre';
        pre.textContent = f.evidence || f.info;
        obs.appendChild(pre);
        if (Array.isArray(f.observations) && f.observations.length) {
          for (const o of f.observations) {
            const p = document.createElement('div');
            p.className = 'fd-obs-item';
            p.textContent = String(o);
            obs.appendChild(p);
          }
        }
      } else {
        gap(obs, 'the scan recorded no raw condition text for this finding.');
      }
      card.appendChild(obs);

      if (guidanceMissing) {
        card.appendChild(gapPanel('IMPLEMENTATION GUIDANCE'));
      } else {
        if (guidance.summary) {
          const mech = sec('SECURITY MECHANISM');
          para(mech, guidance.summary);
          card.appendChild(mech);
        }
        if (guidance.steps.length) {
          const impl = sec('IMPLEMENTATION ACTION');
          stepsList(impl, guidance.steps);
          card.appendChild(impl);
        }
        if (guidance.commands.length) {
          const cmd = sec('VALIDATION COMMAND');
          const pre = document.createElement('div');
          pre.className = 'fd-evidence-pre';
          pre.textContent = guidance.commands.join('\n');
          cmd.appendChild(pre);
          card.appendChild(cmd);
        }
        if (guidance.verify) {
          const post = sec('EXPECTED POST-REMEDIATION CONDITION');
          para(post, guidance.verify);
          card.appendChild(post);
        }
      }
    }

    // Traceability — the shared record both profiles cite.
    const tr = sec('TRACEABILITY');
    const trace = document.createElement('div');
    trace.className = 'fd-rows';
    addRow(trace, 'Target', this._asset || '—');
    addRow(trace, 'Engine', f.source || '—');
    if (f.matched_at) addRow(trace, 'Matched', f.matched_at);
    if (f.template_id) addRow(trace, 'Template', f.template_id);
    if (f.exploited) addRow(trace, 'Exploited', 'yes');
    tr.appendChild(trace);
    if (Array.isArray(f.reference) && f.reference.length) {
      const refs = document.createElement('div');
      refs.className = 'refs';
      for (const r of f.reference) {
        const a = document.createElement('a');
        a.className = 'ref-chip';
        a.href = r;
        a.target = '_blank';
        a.rel = 'noopener';
        a.textContent = r;
        refs.appendChild(a);
      }
      tr.appendChild(refs);
    }
    if (Array.isArray(f.tags) && f.tags.length) {
      const tags = document.createElement('div');
      tags.className = 'f-tag-row';
      for (const t of f.tags) tags.appendChild(el('span', 'f-tag', t));
      tr.appendChild(tags);
    }
    card.appendChild(tr);

    if (this._gateOpen) {
      const gate = document.createElement('div');
      gate.className = 'run-consent';
      gate.appendChild(span('badge warn', 'consent required'));
      gate.appendChild(document.createTextNode(' Answer the gate prompt in the conversation to continue.'));
      card.appendChild(gate);
    }

    // Actions — honest capability states. Fix (guidance) and Explain are real turns;
    // Verify performs a live re-scan through whichever adapter the backend advertises.
    // Nuclei readiness is NOT the verification gate: AEGIS Passive is a separate adapter.
    const actions = document.createElement('div');
    actions.className = 'fd-actions';
    const capability = this._verification || verificationPosture(store.getState());
    const canVerify = capability.canVerify;
    const fixBtn = document.createElement('button');
    fixBtn.className = 'btn small';
    fixBtn.textContent = 'Generate fix guidance';
    fixBtn.disabled = blocked;
    fixBtn.title = blocked ? (this._busy ? 'An action is already running' : 'Answer the gate prompt first') : '';
    fixBtn.onclick = () => this.onFix(idx);
    const verifyBtn = document.createElement('button');
    verifyBtn.className = 'btn small ghost';
    verifyBtn.textContent = 'Verify';
    verifyBtn.disabled = blocked || !canVerify;
    verifyBtn.title = !canVerify
      ? 'No verification adapter is available on this deployment'
      : `Re-scan via ${capability.label}${fixBtn.title ? ' — ' + fixBtn.title : ''}`;
    verifyBtn.onclick = () => this.onVerify(idx);
    const explainBtn = document.createElement('button');
    explainBtn.className = 'btn small ghost';
    explainBtn.textContent = 'Explain';
    explainBtn.disabled = blocked;
    explainBtn.title = fixBtn.title;
    explainBtn.onclick = () => this.onExplain(idx);
    actions.appendChild(fixBtn);
    actions.appendChild(verifyBtn);
    actions.appendChild(explainBtn);
    if (!canVerify) {
      actions.appendChild(el('span', 'fd-action-note',
        'Verification requires a retest adapter; none is available on this deployment.'));
    } else if (this._busy) {
      actions.appendChild(el('span', 'run-busy-note', 'Running…'));
    } else {
      actions.appendChild(el('span', 'fd-action-note', `Available: ${capability.label}`));
      if (capability.certificate && capability.certificate.execution_id) {
        actions.appendChild(el('span', 'fd-action-note',
          `Last verification: ${capability.certificate.execution_id}`));
      }
    }
    card.appendChild(actions);

    host.appendChild(card);
    return host;
  }
}

// ---- ReportPanel: generate + view/download the session's security report ----
export class ReportPanel {
  constructor(container, { onGenerate } = {}) {
    this.el = container;
    this.onGenerate = onGenerate || (async () => {});
    this._report = null;
    this._reportSid = null;   // the report shown belongs to exactly this session
    this._format = 'pdf';     // real backend formats: pdf / docx / excel
    this._busy = false;
    this._error = null;
    store.subscribe((s) => {
      this._findings = (s.assessment && s.assessment.findings) || [];
      this._risk = (s.assessment && s.assessment.risk) || null;
      this._run = (s.run && s.run.state) || 'idle';
      this._sid = (s.context || {}).session_id || null;
      // Session-switch safety: a report (generated or inventory-derived) must never leak
      // across sessions. The inventory's additive `report` field tells us the bound
      // session already produced one, so an opened history session shows its report
      // immediately - no new endpoint, no re-generation.
      if (this._reportSid !== this._sid) {
        this._reportSid = this._sid;
        this._report = null;
        this._error = null;
        const bound = (s.sessions || []).find((x) => x.sid === this._sid);
        if (bound && bound.report) {
          const parts = String(bound.report).split('.');
          this._report = { name: bound.report, fmt: parts.length > 1 ? parts.pop() : 'pdf' };
        }
      }
      this._render();
    });
  }

  _render() {
    this.el.textContent = '';
    const head = document.createElement('div');
    head.className = 'inv-head';
    head.appendChild(el('span', 'inv-title', 'Report'));
    const meta = document.createElement('span');
    meta.className = 'inv-meta';
    meta.textContent = this._report ? 'ready' : 'not generated';
    head.appendChild(meta);
    this.el.appendChild(head);

    if (this._run === 'done') {
      const summary = document.createElement('div');
      summary.className = 'report-summary';
      const counts = sevCounts(this._findings);
      const sevParts = SEV_ORDER
        .filter((k) => counts[k])
        .map((k) => `${counts[k]} ${SEV_LABELS[k]}`);
      const parts = [`${this._findings.length} finding${this._findings.length === 1 ? '' : 's'}`];
      if (sevParts.length) parts.push(sevParts.join(' · '));
      summary.textContent = parts.join(' · ');
      this.el.appendChild(summary);
    }

    if (this._report) {
      const ok = document.createElement('div');
      ok.className = 'line ok';
      ok.textContent = `Report generated ✓ — ${this._report.name || 'report'}${this._report.fmt ? ` (${this._report.fmt.toUpperCase()})` : ''}`;
      this.el.appendChild(ok);
      const actions = document.createElement('div');
      actions.className = 'fd-actions';
      const view = document.createElement('a');
      view.className = 'btn small';
      view.href = api.reportDownload(this._report.name);
      view.target = '_blank';
      view.rel = 'noopener';
      view.textContent = 'View report';
      const dl = document.createElement('a');
      dl.className = 'btn small ghost';
      dl.href = api.reportDownload(this._report.name);
      dl.download = this._report.name;
      dl.textContent = reportDownloadLabel(this._report.fmt);
      actions.appendChild(view);
      actions.appendChild(dl);
      this.el.appendChild(actions);
    } else if (!this._findings.length) {
      this.el.appendChild(empty('A report can be generated once the assessment finds issues.'));
    } else {
      if (this._error) {
        const err = document.createElement('div');
        err.className = 'run-error';
        err.appendChild(el('span', 'badge run-error', 'failed'));
        err.appendChild(el('span', 'run-error-text', esc(this._error)));
        this.el.appendChild(err);
      }
      const formatRow = document.createElement('div');
      formatRow.className = 'report-format';
      formatRow.appendChild(el('span', 'report-format-label', 'Format'));
      const format = document.createElement('select');
      format.className = 'report-format-select';
      format.setAttribute('aria-label', 'Report format');
      for (const [value, label] of [['pdf', 'PDF'], ['docx', 'DOCX'], ['excel', 'Excel']]) {
        const option = document.createElement('option');
        option.value = value;
        option.textContent = label;
        format.appendChild(option);
      }
      format.value = this._format;
      format.onchange = () => { this._format = format.value; };
      format.disabled = this._busy;
      formatRow.appendChild(format);
      this.el.appendChild(formatRow);

      const btn = document.createElement('button');
      btn.className = 'btn block';
      btn.textContent = 'Generate security report';
      if (this._busy) { btn.disabled = true; btn.textContent = 'Generating…'; }
      btn.onclick = async () => {
        this._busy = true;
        this._error = null;
        this._render();
        try {
          const r = await this.onGenerate(this._format);
          if (r) { this._report = r; this._reportSid = this._sid; }
        } catch (e) {
          // Inline honest failure: the panel says what went wrong and keeps the button
          // enabled so the user can retry. main.js also toasts the error.
          this._error = e.message || 'Report generation failed';
        }
        this._busy = false;
        this._render();
      };
      this.el.appendChild(btn);
    }
  }
}

// ---- DepsPanel: dependency/config visibility ----
// P10: Single restrained indicator, not a wall of chips.
export class DepsPanel {
  constructor(container) {
    this.el = container;
    store.subscribe((s) => this._render(s));
    this._render(store.getState());
  }

  _render(state) {
    const deps = (state.app && state.app.deps) || null;
    this.el.textContent = '';
    if (!deps) return;

    const problems = [];
    const engines = deps.engines || {};
    for (const [name, ok] of Object.entries(engines)) {
      if (!ok) problems.push(name);
    }
    if (deps.llm && deps.llm.reachable === false) problems.push('llm');
    if (deps.storage && deps.storage.writable === false) problems.push('storage');

    if (!problems.length) return;

    const host = document.createElement('div');
    host.className = 'sys-health';
    const btn = document.createElement('button');
    btn.className = 'sys-health-btn';
    btn.innerHTML = `<span class="sys-health-dot"></span> System attention required <span class="sys-health-count">${problems.length}</span>`;
    const details = document.createElement('div');
    details.className = 'sys-health-details hide';
    for (const name of problems) {
      details.appendChild(el('div', 'sys-health-item', `${name} — needs attention`));
    }
    const setup = el('a', 'sys-health-link', 'Setup instructions');
    // FIX v0.2.6 browser CTA: /docs/setup 404'd (no such route). Same-tab navigation
    // to /setup keeps the selected assessment alive via ?sid= on browser back.
    setup.href = '/setup';
    details.appendChild(setup);
    btn.onclick = () => details.classList.toggle('hide');
    host.appendChild(btn);
    host.appendChild(details);
    this.el.appendChild(host);
  }
}

function addRow(container, label, value) {
  const row = document.createElement('div');
  row.className = 'fd-row';
  const l = document.createElement('span');
  l.className = 'fd-row-label';
  l.textContent = label;
  const v = document.createElement('span');
  v.className = 'fd-row-value';
  v.textContent = value;
  row.appendChild(l);
  row.appendChild(v);
  container.appendChild(row);
}

function span(className, text) {
  const n = document.createElement('span');
  n.className = className;
  n.textContent = text;
  return n;
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

// ---- Notifications ----
export class Notifications {
  constructor(container) {
    this.el = container;
    store.subscribe((s) => this._render(s.notifications));
  }

  _render(items) {
    this.el.textContent = '';
    for (const n of items) {
      const toast = document.createElement('div');
      toast.className = `toast ${esc(n.kind)}`;
      toast.textContent = n.message;
      this.el.appendChild(toast);
    }
  }
}
