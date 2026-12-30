// main.js - workspace bootstrap. Wires store -> transport -> renderer -> view.
// Pure frontend wiring; no app logic lives here. Runs only when FEATURE_WORKSPACE is on.
import { store, deriveStatus, verificationPosture } from './store.js';
import { api } from './api.js';
import { ensureAuthenticated } from './auth.js';
import { SessionTransport } from './transport.js';
import { renderEnvelope, isSuppressedEvent, esc } from './renderer.js';
import { resolveRef, isContextRef } from './refs.js';
import { Sidebar, ContextPanel, ArtifactPanel, AssessmentPanel, Notifications, ReportPanel, DepsPanel } from './panels.js';
import { EvidencePanel } from './evidence.js';
import { GraphPanel } from './graph.js';
import { PlanPanel } from './plan.js';
import { ParticipantsPanel } from './participants.js';
import { RemediationPanel } from './remediation.js';
import { CommandPalette } from './palette.js';
import { AssessmentModal } from './newAssessment.js';
import { LiveRunPanel } from './runStatus.js';
import { Dashboard } from './dashboard.js';
import { ReportHistoryPanel } from './reportHistory.js';
import { IntelligencePanel } from './intel.js';
import { LocalAgentPanel } from './agents.js';
import { TenantAdminPanel } from './tenants.js';

const state = store.getState();
const logEl = document.getElementById('conversation-log');
const completionEl = document.getElementById('completion-summary');
const input = document.getElementById('composer-input');

// Organization-level panels are assigned after their containers are wired; declaring
// them here keeps the view-transition subscription below free of temporal-dead-zone risk.
let intelPanel = null;
let agentsPanel = null;
let tenantAdminPanel = null;

// Stable per-browser pre-session conversation identity.  This id keys the server-side
// pre-session conversation thread (history) but is NOT a scan session and carries no
// findings/risk/evidence state.  Persisted so history survives a reload.
function conversationId() {
  const KEY = 'aegis.conversation_id';
  try {
    let cid = localStorage.getItem(KEY);
    if (!cid) {
      cid = 'c-' + Math.random().toString(36).slice(2) + Date.now().toString(36);
      localStorage.setItem(KEY, cid);
    }
    return cid;
  } catch (e) {
    return '';
  }
}

// Deterministic completion summary: renders above the conversation when a completed
// session is selected. No AI required — uses persisted inventory + hydrated assessment.
function syncCompletionSummary(s) {
  if (!completionEl) return;
  const sid = s.context && s.context.session_id;
  if (!sid) { completionEl.textContent = ''; return; }
  const sessions = s.sessions || [];
  const bound = sessions.find((x) => x.sid === sid);
  if (!bound || bound.state !== 'done') { completionEl.textContent = ''; return; }

  const findings = s.assessment && s.assessment.findings ? s.assessment.findings : [];
  const count = bound.findings || findings.length || 0;

  const wrap = document.createElement('div');

  // Header
  const head = document.createElement('div');
  head.className = 'cs-head';
  head.innerHTML = `<span class="cs-badge">✓ Complete</span><span class="cs-title">Assessment complete</span>`;
  wrap.appendChild(head);

  // Finding count
  const countEl = document.createElement('div');
  countEl.className = 'cs-count';
  countEl.textContent = count === 1 ? '1 finding discovered' : `${count} findings discovered`;
  wrap.appendChild(countEl);

  // Severity breakdown from inventory
  const sev = bound.severity || {};
  const sevOrder = ['critical', 'high', 'medium', 'low', 'info'];
  const sevLabels = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };
  const hasSev = sevOrder.some((k) => (sev[k] || 0) > 0);
  if (hasSev) {
    const sevRow = document.createElement('div');
    sevRow.className = 'cs-findings';
    for (const k of sevOrder) {
      if (!sev[k]) continue;
      const row = document.createElement('div');
      row.className = 'cs-finding';
      row.innerHTML = `<span class="sev-chip sev-${k}">${sevLabels[k]}</span><span class="cs-finding-name">${esc(sev[k])} finding${sev[k] === 1 ? '' : 's'}</span>`;
      sevRow.appendChild(row);
    }
    wrap.appendChild(sevRow);
  }

  // Evidence posture — replaces the numeric risk score on the launch surface. Every
  // value is derived from recorded truth: severity inventory, covered engines, and the
  // engagement's verification record. The engagement is observational: nothing was
  // re-scanned or exploited, so it says so.
  const sevParts = sevOrder
    .filter((k) => (sev[k] || 0) > 0)
    .map((k) => `${sev[k]} ${sevLabels[k]}`);
  const deps = (s.app && s.app.deps) || {};
  const engines = deps.engines || {};
  const externalHealthy = Object.values(engines).filter(Boolean).length;
  const engineCoverage = externalHealthy + 1; // + AEGIS Passive (always available)
  const engineTotal = Object.keys(engines).length + 1;
  const exploited = findings.filter((f) => f.exploited).length;
  const verification = verificationPosture(s);
  const postureEl = document.createElement('div');
  postureEl.className = 'cs-posture';
  postureEl.innerHTML = `<span class="cs-posture-label">Evidence posture</span>
    <span class="cs-posture-chip">LIMITED EVIDENCE</span>`;
  const postureLine = document.createElement('div');
  postureLine.className = 'cs-posture-line';
  postureLine.textContent = [
    `FINDINGS ${count}`,
    sevParts.length ? `SEVERITY ${sevParts.join(' · ')}` : '',
    `ENGINE COVERAGE ${engineCoverage} / ${engineTotal}`,
    `VERIFICATION ${verification.verified} / ${count} retested`,
    `VERIFICATION ENGINE ${verification.label}`,
    `CONFIRMED EXPLOITABILITY ${exploited}`,
    'ASSESSMENT DEPTH OBSERVATIONAL',
  ].filter(Boolean).join(' · ');
  postureEl.appendChild(postureLine);
  wrap.appendChild(postureEl);

  // Verification posture — derived from the server-returned certificate. With no
  // completed re-scan every finding honestly stands NOT RETESTED; a genuine PASS
  // reports only the findings the engine actually resolved.
  const verdictRow = document.createElement('div');
  verdictRow.className = 'cs-verdict';
  const verdict = verification.certificate && verification.certificate.engine === 'completed'
    ? `${esc(verification.verified)}/${esc(count)} findings retested and resolved — ${esc(
        verification.certificate.verification_engine || 'server-selected engine')}`
    : `${esc(count)}/${esc(count)} findings not retested — no completed re-scan recorded`;
  verdictRow.innerHTML = `<span class="cs-verdict-label">Verification</span>
    <span class="cs-verdict-value">${verdict}</span>`;
  wrap.appendChild(verdictRow);

  // Actions
  const actions = document.createElement('div');
  actions.className = 'cs-actions';
  const viewFindingsBtn = document.createElement('button');
  viewFindingsBtn.className = 'btn small';
  viewFindingsBtn.textContent = 'Review findings';
  viewFindingsBtn.onclick = () => store.set('view.id', 'findings');
  actions.appendChild(viewFindingsBtn);
  if (bound.report) {
    const reportBtn = document.createElement('button');
    reportBtn.className = 'btn small ghost';
    reportBtn.textContent = 'View report';
    reportBtn.onclick = () => store.set('view.id', 'report');
    actions.appendChild(reportBtn);
  }
  wrap.appendChild(actions);

  completionEl.textContent = '';
  completionEl.appendChild(wrap);
}
store.subscribe(syncCompletionSummary);

// Slice 3: session selection is the single hydrate path. `selectSession` validates the
// sid against the real backend (the inventory is deduped one-per-target, so a run may
// be absent from the list yet still live on disk), rebinds context, and re-runs the
// full refresh so stream + investigation + plan + remediation + reports follow the
// chosen session. It never creates a duplicate session - selection is read-only.
async function selectSession(sid, { goAssessment = true } = {}) {
  if (!sid) return;
  const st = store.getState();
  if (st.context.session_id === sid) {
    if (goAssessment) store.set('view.id', 'assessment');
    return;
  }
  store.set('context.session_error', null);
  try {
    await api.events(sid);          // existence probe; 404 -> honest empty/error state
  } catch (e) {
    if (transport) { transport.close(); transport = null; }
    store.resetSessionProjection();
    store.set('context.session_id', null);
    store.set('context.session_error',
      `Session ${sid} is no longer available — it may have been pruned from the workspace.`);
    syncUrl(null);
    syncStatus();
    return;
  }
  // Close the old transport immediately so stale events from the previous session
  // cannot mutate the new session's store projections during the switch.
  if (transport) { transport.close(); transport = null; }
  store.resetSessionProjection();
  // Clear rendered conversation DOM so the old session's messages are not visible
  // even briefly before the new session's replay begins.
  if (logEl) logEl.textContent = '';
  // Clear completion summary immediately.
  if (completionEl) completionEl.textContent = '';
  store.set('context.session_id', sid);
  if (goAssessment) store.set('view.id', 'assessment');
  syncUrl(sid);
  await refresh({ preserveSid: sid });
}

// Exported for the Slice 3 DOM-stub harness: this is the exact user path when a history
// row or sidebar session is opened, so the harness drives the real journey (validate ->
// hydrate -> URL) instead of re-implementing it. No runtime behavior change.
export { selectSession };

// ?sid= survives a refresh: the selected session is re-applied after bootstrap so a
// reload lands on the same assessment instead of silently falling back to the latest.
function syncUrl(sid) {
  try {
    const u = new URL(window.location.href);
    if (sid) u.searchParams.set('sid', sid); else u.searchParams.delete('sid');
    if (u.href !== window.location.href) window.history.replaceState({}, '', u);
  } catch (e) { /* non-browser harness: no URL host */ }
}

// ---- URL addressability (VD-DEF-003/004) ----
// One URL-state mechanism owns both refresh restore and back/forward: the address bar is
// the workspace navigation source of truth. `?sid=` binds the session, `view=` the primary
// surface, `case=` a finding dossier, `mode=` the dossier profile (standard|engineering).
// User intents push a history entry (so back/forward walks them in order); programmatic
// reconciliation (streaming renders, boot, refresh, restore) replaces the entry in place and
// never creates a duplicate. `applyUrlState` replays the address bar onto the live UI with
// safe fallbacks for stale or invalid values.
const URL_VIEWS = ['dashboard', 'assessment', 'findings', 'investigation', 'intel',
  'agents', 'tenants', 'remediation', 'report'];

function urlStateFromStore() {
  const s = store.getState();
  const p = {};
  const sid = s.context && s.context.session_id;
  if (sid) p.sid = sid;
  const view = s.view && s.view.id;
  if (view && URL_VIEWS.includes(view)) p.view = view;
  const idx = s.selection && s.selection.finding_index;
  if (Number.isInteger(idx) && idx >= 0) p['case'] = String(idx);
  const mode = s.selection && s.selection.dossier_mode;
  // `mode` is a dossier facet: it only belongs in the address bar alongside an open case.
  if (Number.isInteger(idx) && idx >= 0 && mode === 'engineering') p.mode = mode;
  return p;
}

function urlStateMatches(p) {
  const cur = new URLSearchParams(window.location.search);
  for (const k of ['sid', 'view', 'case', 'mode']) {
    if ((cur.get(k) || '') !== (p[k] || '')) return false;
  }
  return true;
}

function syncUrlFromState(userIntent) {
  if (_suppressUrlSync) return;
  const p = urlStateFromStore();
  if (urlStateMatches(p)) return;
  const q = new URLSearchParams();
  for (const k of ['sid', 'view', 'case', 'mode']) if (p[k]) q.set(k, p[k]);
  const url = window.location.pathname + (q.toString() ? '?' + q.toString() : '');
  try {
    if (userIntent) window.history.pushState({ __aegisUrlState: true }, '', url);
    else window.history.replaceState({ __aegisUrlState: true }, '', url);
  } catch (e) { /* non-browser harness: no URL host */ }
}

let _dossierRetries = 0;
// URL mirroring stays suppressed until boot() finishes restoring the address bar, so the
// wiring-time store writes (panel renders, initial subscriptions) can never strip incoming
// `?sid=...&view=...` parameters before applyUrlState reads them.
let _suppressUrlSync = true;
function restoreDossier(idx, mode) {
  const findings = store.getState().assessment.findings || [];
  if (Number.isInteger(idx) && idx >= 0 && idx < findings.length) {
    _dossierRetries = 0;
    store.set('selection.finding_index', idx);
    if (mode === 'engineering') store.set('selection.dossier_mode', mode);
    return;
  }
  // Findings stream in just after boot; retry briefly before judging a deep link stale.
  if (_dossierRetries++ < 30) {
    setTimeout(() => restoreDossier(idx, mode), 200);
    return;
  }
  _dossierRetries = 0;
  store.set('selection.finding_index', null);
  store.set('view.id', 'findings');
  store.notify({ kind: 'warn',
    message: `CASE-${String(idx + 1).padStart(2, '0')} is no longer present — showing the findings register.` });
}

async function applyUrlState() {
  _suppressUrlSync = true;
  try {
    const params = new URLSearchParams(window.location.search);
    const current = store.getState().context.session_id;
    const sid = params.get('sid');
    if (sid && sid !== current) {
      await selectSession(sid, { goAssessment: false });
    }
    const bound = !!store.getState().context.session_id;
    const wanted = params.get('view');
    const features = store.getState().features || {};
    // Intelligence and Local Agents are organization-level surfaces: they are reachable
    // without a bound assessment, but only when their deployment flag is on.
    const orgViewOk = (wanted === 'intel' && !!features.intel) ||
      (wanted === 'agents' && !!features.agents) ||
      (wanted === 'tenants' && !!features.tenants);
    const target = wanted && URL_VIEWS.includes(wanted) &&
      (bound || wanted === 'dashboard' || orgViewOk)
      ? wanted
      : (bound ? 'assessment' : 'dashboard');
    store.set('view.id', target);
    const caseParam = params.get('case');
    if (caseParam !== null && /^\d+$/.test(caseParam)) {
      restoreDossier(parseInt(caseParam, 10), params.get('mode'));
    } else {
      // A parameter-less address bar means the register: close any dossier the live state
      // is still showing so the restored surface matches the URL exactly.
      store.set('selection.finding_index', null);
    }
  } finally {
    _suppressUrlSync = false;
  }
}

window.addEventListener('popstate', () => { applyUrlState(); });
// Programmatic mirror: any store change reflects into the address bar in place; only
// explicit user intents call syncUrlFromState(true) to create a history entry. The mirror
// is deferred to a trailing task so a user intent (which mutates the store and then pushes
// synchronously in the same handler) always wins the URL race; otherwise its synchronous
// replaceState would run first and swallow the push.
store.subscribe(() => {
  setTimeout(() => syncUrlFromState(false), 0);
});

// A user opening/closing a dossier (register row or conversation reference) is an
// intentional navigation step and always produces a meaningful history entry.
function selectFinding(i) {
  store.set('selection.finding_index', (i == null) ? null : i);
  syncUrlFromState(true);
}

const assessmentModal = new AssessmentModal(document.getElementById('assessment-modal'), {
  onCreate: async (target) => {
    try {
      const created = await api.createSession(target);
      if (!created || !created.sid) throw new Error('no session was returned');
      store.resetRun();
      store.set('context.session_id', created.sid);
      store.set('context.asset', created.target || target);
      store.set('context.session_error', null);
      document.getElementById('target-chip').textContent = created.target || target;
      store.set('view.id', 'assessment');
      syncUrl(created.sid);
      // preserveSid guards against a resolver race where the brand-new session is not
      // yet the "latest" the /api/context resolver reports back.
      await refresh({ preserveSid: created.sid });
      // Honest starting phase: refresh() reset the run slice and opened the stream, but
      // if no progress envelope has landed yet the session is bound and waiting to report
      // in - say so, rather than implying nothing is happening. The first stage/assessment
      // envelope moves it to `running`; a replay that already streamed wins.
      if (!store.getState().run.state || store.getState().run.state === 'idle') {
        store.patch('run', { state: 'starting', started_at: Date.now() });
      }
      if (created.reused) {
        store.notify({ kind: 'warn', message: `An assessment for ${created.target} is already running — continuing that session.` });
      } else {
        store.notify(`Assessment started for ${created.target}.`);
      }
      syncUrlFromState(true);
      return created;
    } catch (e) {
      store.notify({ kind: 'error', message: `Could not start the assessment: ${e.message}` });
      throw e;
    }
  },
});

const sessionPanel = new Sidebar(document.getElementById('sidebar-sessions'), {
  onSelect: async (sid) => {
    await selectSession(sid, { goAssessment: false });
    syncUrlFromState(true); // a user opening a session is an intentional nav entry
  },
  onNew: () => { assessmentModal.open(); },
});

const dashboardEl = document.getElementById('dashboard');
const dashboard = dashboardEl && new Dashboard(dashboardEl, {
  onNew: () => { assessmentModal.open(); },
  onSelectSession: (sid) => { selectSession(sid).then(() => syncUrlFromState(true)); },
  onRetry: () => boot(),
  onSuggest: (prompt) => { submit(prompt); },
});

// Slice 3 view system. The nav bar owns which main-column surface is visible:
// Dashboard / Current Assessment / Findings / Remediation / Report. When no session is
// bound there is nothing to navigate between - the dashboard owns the column and the
// nav is hidden. The active button tracks `store.view.id` (clean active state); a
// refresh never resets it because the slice survives and `?sid=` re-applies the session.
const VIEW_IDS = ['dashboard', 'assessment', 'findings', 'investigation', 'intel',
  'agents', 'tenants', 'remediation', 'report'];

function setVisible(el, on) {
  if (el) el.style.display = on ? '' : 'none';
}

// Organization-level views are reachable without a bound assessment when their feature
// flag is on. They still obey the same honest gate as every other view.
function orgViewEnabled(state, id) {
  const f = state.features || {};
  if (id === 'intel') return !!f.intel;
  if (id === 'agents') return !!f.agents;
  // Mission 5: the admin surface is advertised only with authentication enforced.
  // The backend independently re-checks admin authority for every operation; the flag
  // only prevents a dead nav destination in anonymous development mode.
  if (id === 'tenants') return !!f.tenants;
  return false;
}

// One effective-view computation shared by the nav and the main column so the active
// button and the visible section can never disagree.
function effectiveView(state) {
  const id = (state.view && state.view.id) || null;
  if ((id === 'intel' || id === 'agents' || id === 'tenants') && orgViewEnabled(state, id)) return id;
  const bound = !!state.context.session_id;
  if (bound) return id || 'assessment';
  const hasLog = logEl && logEl.children.length > 0;
  return hasLog ? 'assessment' : 'dashboard';
}

function syncViewNav(state) {
  const nav = document.getElementById('view-nav');
  if (!nav) return;
  const bound = !!state.context.session_id;
  // The nav is shown via the `.visible` class (base rule is `display:none`); a plain
  // inline display toggle would revert to the hidden base. Hidden until a session binds,
  // unless an organization-level surface (Intelligence / Local Agents) is enabled.
  const showNav = state.app.booted &&
    (bound || orgViewEnabled(state, 'intel') || orgViewEnabled(state, 'agents') ||
     orgViewEnabled(state, 'tenants'));
  nav.classList.toggle('visible', showNav);
  const view = effectiveView(state);
  nav.querySelectorAll('.view-nav-btn').forEach((b) => {
    // Slice 4: a nav item for a feature whose flag is off is hidden, never a dead
    // destination - mirrors the rail panel that main.js hides off-flag.
    if (b.dataset.view === 'remediation') {
      setVisible(b, !!(state.features && state.features.remediate));
    }
    // Area B: Investigation is a real destination, only when the investigate feature
    // is on (evidence index + attack graph APIs live under that flag).
    if (b.dataset.view === 'investigation') {
      setVisible(b, !!(state.features && state.features.investigate));
    }
    if (b.dataset.view === 'intel') setVisible(b, orgViewEnabled(state, 'intel'));
    if (b.dataset.view === 'agents') setVisible(b, orgViewEnabled(state, 'agents'));
    if (b.dataset.view === 'tenants') setVisible(b, orgViewEnabled(state, 'tenants'));
    b.classList.toggle('active', b.dataset.view === view);
  });
}

function syncMainColumn(state) {
  const view = effectiveView(state);
  setVisible(document.getElementById('dashboard'), view === 'dashboard');
  setVisible(document.getElementById('conversation-section'), view === 'assessment');
  setVisible(document.getElementById('view-findings'), view === 'findings');
  setVisible(document.getElementById('view-investigation'), view === 'investigation');
  setVisible(document.getElementById('view-intel'), view === 'intel');
  setVisible(document.getElementById('view-agents'), view === 'agents');
  setVisible(document.getElementById('view-tenants'), view === 'tenants');
  setVisible(document.getElementById('view-remediation'), view === 'remediation');
  setVisible(document.getElementById('view-report'), view === 'report');
}

function refreshOrgView(view) {
  if (view === 'intel' && intelPanel) intelPanel.refresh();
  if (view === 'agents' && agentsPanel) agentsPanel.refresh();
  if (view === 'tenants' && tenantAdminPanel) tenantAdminPanel.refresh();
}

document.querySelectorAll('.view-nav-btn').forEach((b) => {
  b.onclick = () => {
    store.set('view.id', b.dataset.view);
    // Area B: selecting the Investigation view enters investigate mode (same
    // semantics the ?node=/?evid=/?finding= deep links apply).
    if (b.dataset.view === 'investigation') {
      store.set('mode.active_mode', 'investigate');
    }
    syncUrlFromState(true);
  };
});

// Honest restricted-state renderer for views whose feature gate is OFF on this
// deployment. The nav button for a gated view is hidden; if the view is reached another
// way (a deep link, or a leftover view id), the section shows a clear "not enabled"
// state instead of a dead panel. Presentation only — no backend call, no fabricated tool.
function syncViewGates(state) {
  const inv = document.getElementById('view-investigation');
  if (inv) {
    const on = !!(state.features && state.features.investigate);
    inv.classList.toggle('gated', !on);
    const existing = inv.querySelector(':scope > .view-gate');
    if (!on && !existing) {
      const g = document.createElement('div');
      g.className = 'view-gate';
      const t = document.createElement('div');
      t.className = 'view-gate-title';
      t.textContent = 'Investigation is not enabled on this deployment';
      const d = document.createElement('div');
      d.className = 'view-gate-desc';
      d.textContent = 'No investigation records have been established for this assessment. ' +
        'The evidence index and attack-graph investigation feature is gated off, so the ' +
        'Investigation view is not available. The findings register and conversation remain open.';
      g.appendChild(t);
      g.appendChild(d);
      inv.appendChild(g);
    } else if (on && existing) {
      existing.remove();
    }
  }

  const rem = document.getElementById('view-remediation');
  if (rem) {
    const on = !!(state.features && state.features.remediate);
    rem.classList.toggle('gated', !on);
    const existing = rem.querySelector(':scope > .view-gate');
    if (!on && !existing) {
      const g = document.createElement('div');
      g.className = 'view-gate';
      const t = document.createElement('div');
      t.className = 'view-gate-title';
      t.textContent = 'Remediation planning is not enabled on this deployment';
      const d = document.createElement('div');
      d.className = 'view-gate-desc';
      d.textContent = 'The dedicated remediation feature is gated off. What AEGIS found ' +
        'about each finding — including any recommendation already recorded with it — ' +
        'is available in the findings register. Remediation planning cannot be generated ' +
        'here until remediation is enabled.';
      g.appendChild(t);
      g.appendChild(d);
      rem.appendChild(g);
    } else if (on && existing) {
      existing.remove();
    }
  }

  const intel = document.getElementById('view-intel');
  if (intel) {
    const on = orgViewEnabled(state, 'intel');
    intel.classList.toggle('gated', !on);
    const existing = intel.querySelector(':scope > .view-gate');
    if (!on && !existing) {
      const g = document.createElement('div');
      g.className = 'view-gate';
      const t = document.createElement('div');
      t.className = 'view-gate-title';
      t.textContent = 'Intelligence is not enabled on this deployment';
      const d = document.createElement('div');
      d.className = 'view-gate-desc';
      d.textContent = 'The cache-backed CVE/NVD/KEV intelligence surface is gated off ' +
        '(AEGIS_FEATURE_CTI). No feed data is read and no network egress occurs while ' +
        'it is disabled. Findings and reports remain available.';
      g.appendChild(t);
      g.appendChild(d);
      intel.appendChild(g);
    } else if (on && existing) {
      existing.remove();
    }
  }

  const tenantsView = document.getElementById('view-tenants');
  if (tenantsView) {
    const on = orgViewEnabled(state, 'tenants');
    tenantsView.classList.toggle('gated', !on);
    const existing = tenantsView.querySelector(':scope > .view-gate');
    if (!on && !existing) {
      const g = document.createElement('div');
      g.className = 'view-gate';
      const t = document.createElement('div');
      t.className = 'view-gate-title';
      t.textContent = 'Tenant administration is not available on this deployment';
      const d = document.createElement('div');
      d.className = 'view-gate-desc';
      d.textContent = 'Authentication enforcement is off, so there is no authenticated ' +
        'organization administrator to authorize tenancy changes. No tenancy API is called.';
      g.appendChild(t);
      g.appendChild(d);
      tenantsView.appendChild(g);
    } else if (on && existing) {
      existing.remove();
    }
  }

  const agents = document.getElementById('view-agents');
  if (agents) {
    const on = orgViewEnabled(state, 'agents');
    agents.classList.toggle('gated', !on);
    const existing = agents.querySelector(':scope > .view-gate');
    if (!on && !existing) {
      const g = document.createElement('div');
      g.className = 'view-gate';
      const t = document.createElement('div');
      t.className = 'view-gate-title';
      t.textContent = 'Local Agents are not enabled on this deployment';
      const d = document.createElement('div');
      d.className = 'view-gate-desc';
      d.textContent = 'The Local Agent enrollment and signed-job surface is gated off ' +
        '(AEGIS_FEATURE_AGENTS). No agent registry is read while it is disabled.';
      g.appendChild(t);
      g.appendChild(d);
      agents.appendChild(g);
    } else if (on && existing) {
      existing.remove();
    }
  }
}

// The landing dashboard owns the main column until a session is bound; the nav then
// takes over. Both are children of the same flex row.
store.subscribe((s) => {
  syncViewNav(s);
  syncMainColumn(s);
  syncViewGates(s);
});

// Fetch an organization-level surface when it becomes the active view (nav click, URL
// restore or a feature-flag change). One fetch per transition; the panels keep their own
// search/detail state and render honest restricted states on failure.
let _lastOrgView = null;
store.subscribe((s) => {
  const view = effectiveView(s);
  if (view === _lastOrgView) return;
  _lastOrgView = view;
  refreshOrgView(view);
});

const depsPanel = document.getElementById('deps-panel') && new DepsPanel(
  document.getElementById('deps-panel'));

const liveRunPanel = document.getElementById('run-panel') && new LiveRunPanel(
  document.getElementById('run-panel'));

// Reports: the directory inventory is refreshed on every session refresh and after a
// generation, so the report-history panel always shows the current set.
async function refreshReports() {
  try {
    store.set('reports', (await api.reports()) || []);
  } catch (e) {
    store.notify({ kind: 'error', message: `Report history failed: ${e.message}` });
  }
}

const generateReportAction = async (fmt = 'pdf') => {
  const sid = store.getState().context.session_id;
  if (!sid) throw new Error('No assessment is bound.');
  try {
    const r = await api.generateReport(sid, fmt);
    store.notify('Security report generated.');
    refreshReports();
    return r;
  } catch (e) {
    store.notify({ kind: 'error', message: `Report generation failed: ${e.message}` });
    throw e;
  }
};

const reportPanel = document.getElementById('report-panel') && new ReportPanel(
  document.getElementById('report-panel'),
  { onGenerate: generateReportAction });

// Report view: the current session's report plus the full report history.
const reportViewPanel = document.getElementById('view-report-panel') && new ReportPanel(
  document.getElementById('view-report-panel'),
  { onGenerate: generateReportAction });

const reportHistoryPanel = document.getElementById('view-report-history') && new ReportHistoryPanel(
  document.getElementById('view-report-history'),
  { onOpenSession: (sid) => { selectSession(sid).then(() => syncUrlFromState(true)); } });

const contextPanel = new ContextPanel(document.getElementById('context-panel'), {
  onMode: (modeId) => { store.set('mode.active_mode', modeId); },
});

// Artifact cards open a SAFE detail view built from the manifest's redacted preview.
// They never fetch or render the raw JSON payload: a legacy compliance row could carry
// a stale verdict that the renderer contract intentionally withholds.
const showArtifactDetails = (manifest) => {
  if (!manifest) return;
  const parts = [manifest.title || manifest.type || 'Artifact'];
  if (manifest.version) parts.push(`v${manifest.version}`);
  if (manifest.summary) parts.push(manifest.summary);
  if (manifest.preview) parts.push(manifest.preview);
  store.notify(parts.join(' — '));
};

const artifactPanel = new ArtifactPanel(document.getElementById('artifact-panel'), {
  onOpen: showArtifactDetails,
});
// P1: Artifacts are accessed through the active assessment, not the global sidebar.
const artifactWrap = document.getElementById('sidebar-foot');
if (artifactWrap) artifactWrap.style.display = 'none';

const assessmentPanel = new AssessmentPanel(document.getElementById('assessment-panel'), {
  onSelectFinding: (i) => selectFinding(i),
  onFix: () => runCommand('/fix'),
  onVerify: () => runVerificationAction(),
  onPlan: () => runCommand('/plan'),
  onExplain: () => runCommand('/explain'),
  onProfile: (mode) => syncUrlFromState(false),
});

// Findings view (main column): a second AssessmentPanel instance renders the same store
// slice, so the rail overview and the full-page destination never disagree.
const findingsViewPanel = document.getElementById('view-findings-panel') && new AssessmentPanel(
  document.getElementById('view-findings-panel'),
  {
    onSelectFinding: (i) => selectFinding(i),
    onFix: () => runCommand('/fix'),
    onVerify: () => runVerificationAction(),
    onPlan: () => runCommand('/plan'),
    onExplain: () => runCommand('/explain'),
    onProfile: (mode) => syncUrlFromState(false),
  });

// CR4: PlanPanel is instantiated only when FEATURE_PLAN is on (main.js boot guard below),
// mirroring the investigate gate. Decisions ride the authorization-only endpoints; a
// step approve offers consent for the step the runner is actually awaiting.
const planCallbacks = {
  onDecide: async (pid, decision, autopilot) => {
    try { await api.planDecision(pid, decision, autopilot); }
    catch (e) { store.notify({ kind: 'error', message: `Plan ${decision} failed: ${e.message}` }); }
  },
  onStepDecide: async (pid, index, decision) => {
    try { await api.planStepDecision(pid, index, decision); }
    catch (e) { store.notify({ kind: 'error', message: `Step ${decision} failed: ${e.message}` }); }
  },
  onRestart: async (pid) => {
    try {
      await api.planRestart(pid);
      store.notify('Fresh plan proposed — review and re-consent.');
    } catch (e) { store.notify({ kind: 'error', message: `Re-proposal failed: ${e.message}` }); }
  },
};

// Area B: Investigation view (main column). Same rail components render off the same
// store slices - a second render surface, never a second source of truth, so switching
// views cannot create an assessment/history entry or duplicate events.
const investigationEvidencePanel = document.getElementById('view-evidence-panel') && new EvidencePanel(
  document.getElementById('view-evidence-panel'), {
    onSelectRecord: (id) => store.set('selection.evid_id', id),
    onExplainRecord: (findingIndex) => submit(`/explain ${findingIndex}`),
  });

const investigationGraphPanel = document.getElementById('view-graph-panel') && new GraphPanel(
  document.getElementById('view-graph-panel'), {
    onSelectNode: (id) => store.set('selection.node_id', id),
    onRederive: rederiveGraph,
  });

const investigationPlanPanel = document.getElementById('view-plan-panel') && new PlanPanel(
  document.getElementById('view-plan-panel'),
  planCallbacks);

const evidencePanel = new EvidencePanel(document.getElementById('evidence-panel'), {
  onSelectRecord: (id) => store.set('selection.evid_id', id),
  onExplainRecord: (findingIndex) => submit(`/explain ${findingIndex}`),
});

async function rederiveGraph() {
  const sid = store.getState().context.session_id;
  if (!sid) return;
  store.patch('graph', { state: 'updating' });
  try {
    await api.rederive(sid);
    await refreshInvestigation(sid);
    store.notify('Attack graph re-derived');
  } catch (e) {
    store.notify({ kind: 'error', message: `Re-derive failed: ${e.message}` });
  }
}

const graphPanel = new GraphPanel(document.getElementById('graph-panel'), {
  onSelectNode: (id) => store.set('selection.node_id', id),
  onRederive: rederiveGraph,
});

const planPanel = document.getElementById('plan-panel') && new PlanPanel(
  document.getElementById('plan-panel'),
  planCallbacks);

// CR4-B: ParticipantsPanel renders only when FEATURE_AGENTS is on (refresh() gates the
// container below); delegation rides the authorization-only /delegate endpoint. The panel
// re-renders only on registry/session changes, so an open delegate form is preserved.
const participantsPanel = document.getElementById('participants-panel') && new ParticipantsPanel(
  document.getElementById('participants-panel'),
  {
    onDelegate: async (pid, sid, message, capability) => {
      try {
        const r = await api.delegate(pid, sid, message, capability);
        store.notify(`Delegated to ${r.participant} — ${r.capability}${r.queued ? ' (queued)' : ''}`);
      } catch (e) { store.notify({ kind: 'error', message: `Delegation failed: ${e.message}` }); }
    },
  });

// CR4-C: RemediationPanel is render-only (contract D7) — it subscribes to the
// `store.remediation` slice that main.js derives from the `remediation_board` /
// `verification_certificate` artifacts after every fix/verify turn. It offers no
// controls and no local writes; all transitions come from the /fix and /verify turns.
const remediationPanel = document.getElementById('remediation-panel') && new RemediationPanel(
  document.getElementById('remediation-panel'));

// Remediation view (main column): render-only, same subscription model as the rail.
const remediationViewPanel = document.getElementById('view-remediation-panel') && new RemediationPanel(
  document.getElementById('view-remediation-panel'));

// Intelligence and Local Agents are organization-level surfaces. Their data is
// view-local (fetched explicitly) rather than a store slice, because it is not part of
// the assessment projection and must never be folded into findings.
intelPanel = document.getElementById('view-intel-panel') && new IntelligencePanel(
  document.getElementById('view-intel-panel'));

agentsPanel = document.getElementById('view-agents-panel') && new LocalAgentPanel(
  document.getElementById('view-agents-panel'), {
    onNotify: (message) => store.notify(message),
  });

tenantAdminPanel = document.getElementById('view-tenants-panel') && new TenantAdminPanel(
  document.getElementById('view-tenants-panel'), {
    onNotify: (message) => store.notify(message),
  });

new Notifications(document.getElementById('notifications'));

const palette = new CommandPalette({
  capabilities: state.capabilities || [],
  run: (label) => submit(label),
});

// --- transport ---
let transport = null;
// Golden browser truth-state patch #2: a terminal assessment settles the investigation
// widgets exactly once per session. We only ever fetch authoritative evidence/graph once
// at the terminal boundary (deduped by sid) so real projections render; extra runs of the
// same session are ignored, and switching sessions resets the guard.
let investigationSettledSid = null;

// New assessment opens the target-capture modal (P0); the old decorative button that
// posted with no target is gone.
document.getElementById('new-session').onclick = () => assessmentModal.open();
document.getElementById('palette-btn').onclick = () => palette.toggle();

// workspace.html binds #new-session and .view-nav-btn to __aegisBus at parse time so a
// click landing before this deferred module executes is buffered and replayed here the
// instant the real handlers exist instead of being silently dropped. When the module runs
// first, the bus dispatches nothing and these clauses are plain no-ops.
if (window.__aegisBus) {
  window.__aegisBus.registry['new-session'] = () => assessmentModal.open();
  window.__aegisBus.registry['view-nav'] = (el, view) => {
    store.set('view.id', view);
    if (view === 'investigation') store.set('mode.active_mode', 'investigate');
  };
  window.__aegisBus.setReady();
}

// Connection pill in the topbar follows the transport slice, and says the truth about
// an automatic retry: ready / live / reconnecting... / offline. Before a session is bound
// the backend is healthy but there is intentionally no SSE stream, so "ready" is shown
// (derived from the verified backend health, never from a stale transport flag). A bound
// session shows the actual transport state. Since release block #2, "offline" also means
// a session whose stream reached its terminal frame and closed for good (no perpetual
// live->reconnecting churn); the stream reopens on the next explicit interaction.
store.subscribe((s) => {
  const dot = document.getElementById('conn-dot');
  if (!dot) return;
  const t = s.transport || {};
  const sid = s.context && s.context.session_id;
  const backendOk = !!(s.app && s.app.booted && !s.app.error);
  let label, cls;
  if (!sid) {
    // No session bound: "ready" whenever the backend booted healthily — never derive a
    // no-session screen's state from a leftover SSE transport flag.
    label = backendOk ? 'ready' : 'offline';
    cls = backendOk ? 'on' : 'off';
  } else if (t.connected) {
    label = 'live';
    cls = 'on';
  } else if (t.reconnecting) {
    label = backendOk ? 'reconnecting...' : 'offline';
    cls = backendOk ? 'rec' : 'off';
  } else {
    // Not connected and not reconnecting: the stream is closed for good — the backend
    // is unreachable, or the session reached its terminal frame and the transport went
    // offline deliberately (release block #2). Reopened on the next explicit interaction
    // or when the user returns to the tab.
    label = 'offline';
    cls = 'off';
  }
  dot.textContent = label;
  dot.className = `conn ${cls}`;
});

// Composer placeholder changes based on session context and any pending gate.
store.subscribe((s) => {
  if (!input) return;
  const sid = s.context && s.context.session_id;
  const gated = sid && s.run && s.run.gate_open;
  input.placeholder = gated
    ? 'Answer the pending prompt above to continue.'
    : sid
      ? 'Ask AEGIS about this assessment...'
      : 'Ask AEGIS anything...';
});

// Composer Send is disabled while a turn/command is in flight so a busy action can
// never double-submit a duplicate turn (composer turns and Fix/Verify/Explain share
// the threaded worker through /turn). It is also disabled while a mandatory gate is
// awaiting an answer — the gate has its own answer form in the conversation.
store.subscribe((s) => {
  const btn = document.getElementById('composer-send');
  if (!btn) return;
  const busy = !!(s.app && s.app.busy);
  const gated = !!(s.context && s.context.session_id && s.run && s.run.gate_open);
  btn.disabled = busy || gated;
  btn.title = busy ? 'An action is already running'
    : gated ? 'Answer the pending assessment prompt first.'
    : '';
});

// WP-11 F1-27: Stop is only a usable control while there is a live run to interrupt.
// The button starts hidden in workspace.html; this keeps its visibility tied to the
// actual run state instead of leaving an inert control in the composer.
store.subscribe((s) => {
  const btn = document.getElementById('composer-stop');
  if (!btn) return;
  const sid = s.context && s.context.session_id;
  const state = (s.run && s.run.state) || 'idle';
  const busy = !!(s.app && s.app.busy);
  const canStop = !!sid && (state === 'running' || state === 'pending'
    || state === 'starting' || busy);
  btn.classList.toggle('hide', !canStop);
  btn.disabled = !canStop;
  btn.title = canStop ? 'Stop the current assessment' : 'No assessment is running';
});

// P1 application status: one derived status drives the shell (loading/unauthorized/
// not-configured/empty/consent-required/running/success/error/idle). Re-computed after
// every refresh and after every SSE envelope so panels and the dashboard stay in sync.
function syncStatus() {
  store.set('app.status', deriveStatus(store.getState()));
}

// WP-10 F1-31: REST event polling fallback for deployments with AEGIS_FEATURE_SSE off.
// It implements the same small interface the shell uses from SessionTransport
// (`sid`, `open`, `close`, `recover`) and hands every envelope to applyEnvelope, so the
// exact-once watermark and all projections stay identical between the two transports.
// No EventSource is constructed on this path. Legacy index.html has its own transport.
class PollingTransport {
  constructor(sid, onEnvelope, onError, onConn) {
    this.sid = sid;
    this.sse = false;
    this.since = 0;
    this.closed = false;
    this._timer = null;
    this._badReported = false;
    this._onEnvelope = onEnvelope || (() => {});
    this._onError = onError || (() => {});
    this._onConn = onConn || (() => {});
  }

  async _tick() {
    if (this.closed) return;
    let snap;
    try {
      snap = await api.events(this.sid, this.since);
    } catch (e) {
      if (this.closed) return;
      if (e && e.status === 404) return; // session no longer exists
      this._onConn({ connected: false, reconnecting: true });
      if (!this._badReported) {
        this._onError('Event poll failed: ' + (e.message || 'unknown'));
        this._badReported = true;
      }
      return;
    }
    if (this.closed || store.getState().context.session_id !== this.sid) return;
    this._badReported = false;
    for (const env of (snap && snap.events) || []) {
      if (this.closed) return;
      if (typeof env.sequence === 'number') {
        this.since = Math.max(this.since, env.sequence + 1);
      }
      this._onEnvelope(env);
    }
    this._onConn({ connected: true, reconnecting: false });
  }

  open() {
    if (this.closed || this._timer) return;
    this._tick();
    this._timer = setInterval(() => this._tick(), 1500);
  }

  recover() {
    if (this.closed) return;
    if (!this._timer) this.open();
    else this._tick();
  }

  close() {
    this.closed = true;
    if (this._timer) { clearInterval(this._timer); this._timer = null; }
    this._onConn({ connected: false, reconnecting: false });
  }
}

async function refresh({ preserveSid } = {}) {
  const [health, capabilities, context, sessions, artifacts] = await Promise.all([
    api.health(), api.capabilities(), api.context(), api.sessions(), api.artifacts(),
  ]);
  // OBS-3/D-08: a storage 503 is a dependency report, not a dead backend. Keep its
  // structured body so the dashboard can show the storage-specific banner/chips;
  // only a transport failure of every other bootstrap call is a backend outage.
  let deps = null;
  let storageFailure = null;
  try {
    deps = await api.healthDeps();
  } catch (failure) {
    storageFailure = failure;
    deps = failure.data || null;
  }
  // WP-10 F1-25: /api/health emits `ok`, never `status`. Reading `status` left the
  // connected state false on a healthy backend and let a stale flag drive the pill.
  store.set('transport.connected', !!(health && health.ok === true));
  const sseEnabled = !!(health && health.features && health.features.sse);
  store.set('features', {
    sse: sseEnabled,
    workspace: !!(health.features && health.features.workspace),
    investigate: !!(health.features && health.features.investigate),
    plan: !!(health.features && health.features.plan),
    agents: !!(health.features && health.features.agents),
    remediate: !!(health.features && health.features.remediate),
    intel: !!(health.features && health.features.intel),
    tenants: !!(health.features && health.features.tenants),
  });
  store.setApp({ deps: deps || null, booted: true, error: null });
  if (storageFailure) {
    store.notify({ kind: 'warn',
      message: storageFailure.message || 'Dependency status is temporarily unavailable' });
  }
  syncStatus();
  store.set('capabilities', capabilities);
  store.set('sessions', sessions.sessions || sessions || []);
  store.set('artifacts', artifacts.manifests || artifacts || []);
  // Reports are a global inventory; a refresh re-syncs them without blocking the rest
  // of the shell (a transient listing failure must not take the whole refresh down).
  refreshReports();
  // FRONTEND-BINDING INVARIANT (release block #1): the ONLY paths that select a
  // session are explicit user actions (history/sidebar click, dashboard row, a reload
  // restoring `?sid=`) and a freshly created/bound session returned by an intent.
  // `preserveSid` is that explicit carrier; absent it the refresh keeps whatever the
  // frontend already selected (`store.context.session_id`) and NEVER honors the
  // resolver's implicit "latest" answer. A plain `/` load therefore boots unbound —
  // the dashboard owns the column until the user (or an intent) explicitly introduces
  // a session — instead of silently auto-selecting the most recent assessment.
  const sid = preserveSid !== undefined ? preserveSid : store.getState().context.session_id;
  // Verification capability/status are server-owned and session-bound. Capability is
  // advertised separately from Nuclei readiness; status survives a refresh because it is
  // read from persisted session state, not from a transient client flag.
  let verificationCaps = (deps && deps.verification) || null;
  try { verificationCaps = await api.verificationCapabilities() || verificationCaps; }
  catch (e) { /* deps already carries the server-advertised capability */ }
  let verificationState = null;
  if (sid) {
    try { verificationState = await api.verificationStatus(sid); }
    catch (e) { /* stale/unauthorized session: keep the honest empty projection */ }
  }
  store.setVerification({ capabilities: verificationCaps, ...(verificationState || {}) });
  store.set('context', {
    asset: sid ? (context.context?.asset || null) : null,
    session_id: sid,
    thread: sid ? (context.thread || 'greeting') : 'greeting',
    defaults: context.defaults || {},
    pins: context.pins || {},
    execution: sid ? (context.execution || null) : null,
    modes: context.modes || [],
    // Honest session-selection errors survive a refresh: they describe the previously
    // requested sid, not the resolver's latest.
    session_error: store.getState().context.session_error,
  });
  store.set('mode', { modes: context.modes || [], active_mode: null });

  const bound = (store.getState().sessions || []).find((x) => x.sid === sid);
  // Prefer the inventory's canonical target for a bound session over the resolver's.
  if (bound) store.set('context.asset', bound.target);
  const asset = store.getState().context.asset || null;
  // An unbound workspace reports "no target bound" — never a leaked asset from the
  // resolver's implicit latest session.
  document.getElementById('target-chip').textContent = asset || 'no target bound';
  // WP-10 F1-31: an SSE stream is opened only when the backend advertises the flag.
  // When it is off, the REST polling transport keeps the same exact-once projection.
  const modeChanged = !!transport && !!transport.sse !== sseEnabled;
  if (sid && (!transport || transport.sid !== sid || modeChanged)) {
    if (transport) transport.close();
    store.resetRun();
    // New session (or a reload restoring `?sid=`), fresh stream from index 0: the
    // exact-once delivery watermark must reset with it, or the new session's replay
    // would be dropped as "already seen" envelopes from the previous session.
    store.patch('transport', { since: 0 });
    investigationSettledSid = null;
    // Seed transient state from persisted inventory so all panels show consistent
    // summary data immediately (finding count, status). SSE replay enriches with
    // actual finding objects, evidence, graph, etc.
    if (bound) store.hydrateSessionSummary(bound);
    const onConn = (patch) => store.set('transport', { ...store.getState().transport, ...patch });
    const onUnauthorized = () => {
      transport.close();
      store.setApp({ error: 'unauthorized' });
      syncStatus();
    };
    transport = sseEnabled
      ? new SessionTransport(sid, applyEnvelope, onError, onConn)
      : new PollingTransport(sid, applyEnvelope, onError, onConn);
    if (transport.sse) transport.onUnauthorized = onUnauthorized;
    transport.open();
  }
  if (sid && health.features?.investigate) {
    await refreshInvestigation(sid).catch((e) => {
      store.notify({ kind: 'error', message: `Investigation data failed: ${e.message}` });
    });
  }
  if (sid && health.features?.plan && planPanel) {
    await refreshPlan(sid).catch((e) => {
      store.notify({ kind: 'error', message: `Plan data failed: ${e.message}` });
    });
  }
  // CR4-B: no participant UI when FEATURE_AGENTS is off — the container is hidden and
  // the registry is never fetched (the endpoint 404s off-flag, P-A16).
  const agentsOn = !!health.features?.agents;
  const participantsWrap = document.getElementById('participants-panel-wrap');
  if (participantsWrap) participantsWrap.style.display = agentsOn ? '' : 'none';
  if (agentsOn && participantsPanel) {
    await refreshParticipants().catch((e) => {
      store.notify({ kind: 'error', message: `Participants failed: ${e.message}` });
    });
  }
  // CR4-C: no remediation UI when FEATURE_REMEDIATE is off — the container is hidden
  // and the slice is never populated (contract §13; flag-off leaves the workspace
  // byte-identical). Board + certificate are render-only derivations of the artifact
  // pipeline; no board endpoint exists (D7).
  const remediateOn = !!health.features?.remediate;
  const remediationWrap = document.getElementById('remediation-panel-wrap');
  if (remediationWrap) remediationWrap.style.display = remediateOn ? '' : 'none';
  if (remediateOn && remediationPanel && sid) {
    await refreshRemediation(sid).catch((e) => {
      store.notify({ kind: 'error', message: `Remediation board failed: ${e.message}` });
    });
  }
  // Organization-level surfaces track the bound session for correlation only. Their
  // fetch is driven by the active-view transition, so a refresh after every turn does
  // not re-request or re-render them while the operator is elsewhere.
  if (intelPanel) intelPanel.setSession(sid);
  if (agentsPanel) agentsPanel.setSession(sid, asset);
}

async function refreshInvestigation(sid) {
  const [evidence, graph] = await Promise.all([api.evidence(sid), api.graph(sid)]);
  store.setEvidence(evidence);
  store.setGraph(graph);
}

async function refreshSessionInventory() {
  const response = await api.sessions();
  store.set('sessions', response.sessions || response || []);
}

// Terminal settle (golden browser truth-state patch #2 / part A): when the assessment
// ends we re-fetch the authoritative evidence index + attack graph once so the widgets
// land on real data (if records exist) or a truthful terminal-empty state - never on a
// stale transient overlay. Deduped per sid; refresh() resets the guard on session change.
async function settleInvestigation(sid) {
  if (!sid || investigationSettledSid === sid) return;
  investigationSettledSid = sid;
  try {
    await refreshInvestigation(sid);
  } catch (e) {
    store.notify({ kind: 'error', message: `Investigation data failed: ${e.message}` });
  }
}

async function refreshPlan(sid) {
  const resp = await api.plan(sid);
  store.setPlan({ plan: resp.plan, stale: (resp.plan && resp.plan.freshness)
    ? resp.plan.freshness.stale : false });
}

async function refreshParticipants() {
  const resp = await api.participants();
  store.setParticipants(resp);
}

// CR4-C: derive the render-only remediation slice from the artifact pipeline. The
// board is the latest `remediation_board` manifest + payload for the session; the
// certificate is the latest `verification_certificate`. Manifest freshness comes from
// the REST snapshot (the same list ArtifactPanel renders), so the board and artifact
// list can never disagree about which version is current.
async function refreshRemediation(sid) {
  const arts = await api.artifacts();
  const manifests = arts.manifests || arts || [];
  store.set('artifacts', manifests);
  const sessionArts = manifests.filter((a) => a.sid === sid);
  const latest = (type) => sessionArts.filter((a) => a.type === type)[0] || null;
  const boardManifest = latest('remediation_board');
  const certManifest = latest('verification_certificate');
  const fixPlanManifest = latest('fix_plan');
  const fetchArtifactJson = async (manifest) => {
    if (!manifest) return null;
    const res = await api.artifactMeta(manifest.id);
    if (res && res.is_json) return res.payload;
    return null;
  };
  const [board, certificate, fixPlan] = await Promise.all([
    fetchArtifactJson(boardManifest),
    fetchArtifactJson(certManifest),
    fetchArtifactJson(fixPlanManifest),
  ]);
  store.setRemediation({ board, certificate });
  store.set('remediation.fixPlan', fixPlan || []);
}

// ---- exact-once envelope boundary (release block #2) ----
// Every envelope — live stream replay OR REST hydration — funnels through
// applyEnvelope. The sequence watermark (`transport.since`) makes delivery
// idempotent: a hydration snapshot that overlaps the already-consumed part of the
// stream, or a reconnect that re-delivers from a stale cursor, drops envelopes the
// local log has already seen instead of double-rendering a user/assistant bubble.
// Exactly-once across the two delivery sources is what lets a closed stream (terminal
// frame or a dropped connection) recover a queued turn's answer without duplicating it.
function applyEnvelope(env) {
  if (!env) return;
  const seq = env.sequence;
  const watermark = store.getState().transport.since || 0;
  if (typeof seq === 'number' && seq <= watermark) return;
  if (typeof seq === 'number') {
    store.patch('transport', { since: Math.max(watermark, seq) });
  }
  onEnvelope(env);
}

function onEnvelope(env) {
  store.dispatch(env);
  syncStatus();
  // Golden browser truth-state patch #2: a terminal assessment settles the investigation
  // widgets once. The store clears the transient 'updating' overlay; this re-fetch then
  // projects whatever authoritative evidence/graph genuinely exists (or none, truthfully).
  // Inert off-flag: no investigate feature -> no evidence/graph API consumers.
  if (env.type === 'assessment.completed' || env.type === 'assessment.failed'
      || env.type === 'assessment.interrupted') {
    const st = store.getState();
    // The session summary is the source for ContextPanel's finding/severity posture.
    // Refresh it at the terminal boundary so the newly completed assessment replaces
    // the pre-scan zero state without requiring a page reload or session reselection.
    refreshSessionInventory().catch((e) => {
      store.notify({ kind: 'error', message: `Session summary refresh failed: ${e.message}` });
    });
    if (st.features && st.features.investigate && st.context && st.context.session_id) {
      settleInvestigation(st.context.session_id);
    }
  }
  // CR4-C: when a fix/verify turn lands with a remediation artifact, re-derive the
  // board + certificate from the artifact pipeline so the panel tracks the turn without
  // any board endpoint (render-only derivation, D7). Inert off-flag: such artifacts only
  // exist when FEATURE_REMEDIATE is on.
  if (env.type === 'ai.response') {
    const refs = (env.payload && env.payload.artifacts) || [];
    const hit = refs.some((r) => /(remediation_board|verification_certificate|fix_plan)/.test(r || ''));
    if (hit) {
      const sid = store.getState().context.session_id;
      if (sid && remediationPanel) {
        refreshRemediation(sid).catch((e) => {
          store.notify({ kind: 'error', message: `Remediation board failed: ${e.message}` });
        });
      }
    }
  }
  // UI-1.1 · Launch-coherence filter: promotional/comedy theatre frames stay in the
  // store (data is never deleted) but are withheld from the conversation rendering.
  if (isSuppressedEvent(env)) return;

  const node = renderEnvelope(env, {
    onSelectFinding: (i) => selectFinding(i),
    onAnswer: async (value, e) => {
      // The bus projects each prompt event once from the reader's cursor; answering
      // mutates the event in place at an index the live stream has already consumed,
      // so `prompt.answered` is only visible on replay. On a successful POST the gate
      // is genuinely closed - close it locally so the live UI never sticks on
      // consent-required / disabled actions.
      try {
        await api.answer(store.getState().context.session_id, value);
        store.patch('run', { gate_open: false });
      } catch (err) {
        store.notify({ kind: 'error', message: `Gate answer failed: ${err.message}` });
      }
    },
    refInfo: (ref) => refInfo(ref),
    onSelectRef: (ref, info) => onSelectRef(ref, info),
    artifactFor: (ref) => artifactFor(ref),
    latestArtifact: () => store.getState().artifacts?.[0] || null,
    onOpenArtifact: showArtifactDetails,
  });
  if (node) logEl.appendChild(node);
  logEl.scrollTop = logEl.scrollHeight;
  if (env.type === 'session.closed' && transport) transport.close();
}

// CR3 deep-link resolution (§7): resolve a layer ref against the live store and restore
// the exact investigation context. A session/asset/artifact ref renders inert; a
// structurally valid id that no longer exists fails honestly - it is never silently
// re-routed to something else.
function refInfo(ref) {
  if (isContextRef(ref)) return null;          // valid layer ref, not a deep link
  return resolveRef(store.getState(), ref);
}

function onSelectRef(ref, info) {
  if (!info || !info.present) {
    const reason = info && info.reason ? info.reason : 'reference cannot be resolved';
    store.notify({ kind: 'warn', message: `${ref} — ${reason}` });
    return;
  }
  store.patch('selection', { ...store.getState().selection, ...info.select });
}

// CR3 §7 deep-link restore: read the winning anchor from the address bar after the
// bootstrap refresh has populated the investigation projections, then apply the exact
// selection. `?node=`/`?evid=`/`?finding=` imply Investigate mode (§7.4). A structurally
// valid id that no longer exists is reported honestly — never silently re-routed (§7.5).
function applyDeepLink() {
  const params = new URLSearchParams(window.location.search);
  const node = params.get('node');
  const evid = params.get('evid');
  const finding = params.get('finding');
  if (!(node || evid || finding)) return;
  const state = store.getState();
  const sid = state.context.session_id;
  if (!sid) return;
  const ref = node || evid || `finding:${sid}:${finding}`;
  let attempts = 0;
  const tryApply = () => {
    const current = store.getState();
    const info = resolveRef(current, ref);
    if (info && info.present) {
      store.set('mode.active_mode', 'investigate');
      store.patch('selection', { ...current.selection, ...info.select });
      return;
    }
    // A finding deep link can arrive before the SSE replay populates the findings
    // assessment (graph/evidence are REST-backed and awaited; findings stream in).
    // Retry briefly so a present ref is restored exactly, never silently re-routed.
    if (++attempts <= 40 && info && info.kind === 'finding') {
      setTimeout(tryApply, 200);
      return;
    }
    store.notify({ kind: 'warn',
      message: `${ref} — ${(info && info.reason) || 'no longer present in the latest projection'}` });
  };
  tryApply();
}

function onError(message) {
  // Distinguish connection lifecycle (expected) from actual errors. A completed
  // session reconnecting is not an error and should not produce a red toast that
  // could be confused with assessment failure.
  const isConnection = /disconnect|reconnect|Event stream disconnected/i.test(message || '');
  const kind = isConnection ? 'info' : 'error';
  store.notify({ kind, message: message || 'Event stream error' });
}

// ---- lost-turn / stream convergence (release block #2) ----
// The live stream is authoritative while it is connected; when it is closed (a
// terminal frame or a network drop) a queued turn still completes server-side. `reconcile`
// reopens the stream if needed and reconciles the local log against the authoritative
// REST snapshot of the event bus — both routed through the exact-once watermark — so a
// missing assistant turn is recovered on reconnect / returning to the tab, never fake-delayed.
async function hydrateEvents(sid) {
  if (!sid) return;
  const since = store.getState().transport.since || 0;
  let snap;
  try {
    snap = await api.events(sid, since);
  } catch (e) {
    if (e && e.status === 404) return;
    store.notify({ kind: 'error', message: `Event sync failed: ${e.message}` });
    return;
  }
  const currentSid = store.getState().context.session_id;
  if (currentSid !== sid) return; // the user switched sessions mid-hydration — drop it
  for (const env of (snap && snap.events) || []) {
    if (store.getState().context.session_id !== sid) return; // switch mid-loop — stop
    applyEnvelope(env);
  }
}

async function reconcile(sid = store.getState().context.session_id) {
  if (!sid) return;
  if (transport && transport.sid === sid) transport.recover();
  await hydrateEvents(sid);
}

// Returning to the tab (or the network coming back) after a turn was queued while the
// stream was closed replays the missing answer: reopen + authoritative hydration, both
// exactly-once. No fake delays — one reconciliation per event. With SSE off the active
// transport is the REST poller, so `recover()` is a no-op there and hydration is the path.
window.addEventListener('focus', () => { reconcile(); });
window.addEventListener('online', () => { reconcile(); });

function artifactFor(ref) {
  const m = /^artifact:([^:]+):([^:]+)(?::([^:]+))?$/.exec(ref || '');
  if (!m) return null;
  const sid = m[1], type = m[2], ver = m[3];
  const list = store.getState().artifacts || [];
  return list.find((a) => a.sid === sid && a.type === type && (!ver || a.version === ver)) || null;
}

// --- composer ---
// Single choke point, per CR2 §5.6: no bound session (greeting) or a slash command goes
// through /api/intent, which classifies and can CREATE a session (e.g. scan intent).
// A bound session with natural language goes through /turn for the threaded worker.
// After any intent that may create/bind a session, re-resolve context so the stream opens.

// GOLDEN-2: in-flight guard. One logical send must produce exactly one user/assistant
// pair. While a submit for a given composer value is in flight, the same value cannot be
// submitted again (prevents a fast double-click / Enter+click / key auto-repeat duplicating
// the exchange). The guard is keyed to the exact submitted text and cleared on completion,
// so two intentionally repeated messages (sent as separate actions) still both go through.
let _pendingText = null;
async function submit(raw) {
  const text = (raw || input.value).trim();
  if (!text) return;
  if (_pendingText !== null) {
    if (_pendingText === text) return; // live duplicate of an in-flight send
    store.notify({ kind: 'warn', message: 'Wait for the current message to finish before sending another.' });
    return;
  }
  if (store.getState().app && store.getState().app.busy) {
    store.notify({ kind: 'warn', message: 'An action is already running — wait for it to finish.' });
    return;
  }
  const sid = store.getState().context.session_id;
  const cmd = /^\//.test(text);
  // GOLDEN-4: while a mandatory assessment gate awaits an answer, ordinary (non-slash)
  // composer submissions must not silently queue — explain immediately. Slash/stop stays
  // available so the user can still cancel the gate.
  if (!cmd && sid && store.getState().run && store.getState().run.gate_open) {
    store.notify({ kind: 'warn', message: 'Answer the pending assessment prompt first to continue.' });
    return;
  }
  const route = cmd || !sid ? () => api.intent(text, sid, conversationId()) : () => api.turn(sid, text);
  _pendingText = text;
  try {
    const resp = await route();
    input.value = '';
    if (resp && resp.reply && !resp.queued) {
      renderTransientExchange(text, resp.reply);
    }
    // An intent may create or bind a session (e.g. a pre-session /scan). Bind exactly
    // that session — never the resolver's implicit "latest" — so pre-session isolation
    // holds until the user (or an intent) explicitly introduces a session.
    if (resp && resp.session_id && resp.session_id !== store.getState().context.session_id) {
      await selectSession(resp.session_id, { goAssessment: true });
      syncUrlFromState(true);
    } else if (!cmd || !sid) {
      await refresh();
    }
    // A queued turn streams asynchronously; if the stream had closed (terminal frame or
    // a dropped connection) reopen it and reconcile against the authoritative event log
    // so the answer is never silently lost. Bounded to the session the turn touched.
    if (resp && resp.queued && resp.session_id) {
      await reconcile(resp.session_id);
    } else if (transport) {
      transport.recover();
    }
  } catch (e) {
    markAuthError(e);
    store.notify({ kind: 'error', message: `Request failed: ${e.message}` });
  } finally {
    _pendingText = null;
  }
}

function renderTransientExchange(userText, replyPayload) {
  const userEnv = { type: 'user.message', payload: { text: userText } };
  const userNode = renderEnvelope(userEnv);
  if (userNode) { logEl.appendChild(userNode); }
  const aiEnv = { type: 'ai.response', payload: replyPayload };
  const aiNode = renderEnvelope(aiEnv, {
    onSelectFinding: (i) => selectFinding(i),
  });
  if (aiNode) { logEl.appendChild(aiNode); }
  logEl.scrollTop = logEl.scrollHeight;
  if (!store.getState().context.session_id) {
    store.set('view.id', 'assessment');
  }
}

async function runVerificationAction() {
  const sid = store.getState().context.session_id;
  if (!sid) { store.notify({ kind: 'error', message: 'No session is bound for verification.' }); return; }
  const posture = verificationPosture(store.getState());
  if (!posture.canVerify) {
    store.notify({ kind: 'error', message: 'No verification adapter is available on this deployment.' });
    return;
  }
  store.setApp({ busy: true });
  try {
    // The request body is empty. Engine and template scope are selected by the server
    // from trusted session findings; the browser never supplies either.
    const started = await api.requestVerification(sid);
    store.setVerification({
      capabilities: posture.capabilities || store.getState().verification.capabilities,
      selected: { engine: started.engine, scope_count: started.scope_count },
      execution_id: started.execution_id,
      certificate: null,
      state: 'running',
    });
    store.notify({ kind: 'ok', message:
      `Verification requested via ${started.engine} (execution ${started.execution_id}). Awaiting the real re-scan result.` });
    const deadline = Date.now() + 120000;
    let final = null;
    while (Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 1000));
      const status = await api.verificationStatus(sid);
      store.setVerification(status);
      if (status.certificate && status.certificate.execution_id === started.execution_id) {
        final = status;
        break;
      }
      if (status.state === 'idle' && status.execution_id !== started.execution_id) break;
    }
    if (!final) {
      store.notify({ kind: 'error', message:
        'Verification has not produced a certificate yet. The current honest state is still unverified.' });
      return;
    }
    await refresh({ preserveSid: sid });
    if (store.getState().features.remediate) {
      await refreshRemediation(sid).catch(() => {});
    }
    const cert = final.certificate;
    const completed = cert.engine === 'completed';
    store.notify({ kind: completed ? 'ok' : 'error', message:
      `Verification ${cert.status} — execution ${cert.execution_id}${cert.engine && cert.engine !== 'completed' ? ` (engine ${cert.engine})` : ''}.` });
  } catch (e) {
    markAuthError(e);
    store.notify({ kind: 'error', message: `Verification failed: ${e.message}` });
  } finally {
    store.setApp({ busy: false });
  }
}

// P0: the Fix / Verify / Plan buttons ride the threaded worker with the selected
// finding pinned via `finding_index` (additive /turn field, default null = whole-session
// review as before). After the turn, re-resolve context and re-derive the remediation
// slice from the artifact pipeline so board/certificate/fix plan track the turn.
async function runCommand(cmd) {
  const sid = store.getState().context.session_id;
  if (!sid) return;
  const finding = store.getState().selection.finding_index;
  const intent = { '/fix': 'fix', '/verify': 'verify', '/plan': 'plan', '/explain': 'explain' }[cmd] || '';
  const label = { '/fix': 'Fix', '/verify': 'Verify', '/plan': 'Plan', '/explain': 'Explain' }[cmd] || cmd;
  store.setApp({ busy: true });
  try {
    await api.turn(sid, cmd, intent, {}, Number.isInteger(finding) ? finding : null);
    // The turn is accepted and now streams asynchronously through the event bus; the
    // live assessment panel reports its real progress. Say it was requested, never
    // that it finished.
    store.notify({ kind: 'ok', message: `${label} turn requested — watch the live assessment.` });
    await refresh();
    const st = store.getState();
    if (st.context.session_id && st.features.remediate && remediationPanel) {
      await refreshRemediation(st.context.session_id).catch(() => {});
    }
    // The turn is queued; if the stream had closed since the last terminal frame,
    // reopen it now so the answer streams (release block #2 lost-turn recovery).
    if (store.getState().context.session_id) {
      await reconcile(store.getState().context.session_id);
    }
  } catch (e) {
    markAuthError(e);
    store.notify({ kind: 'error', message: `${cmd} failed: ${e.message}` });
  } finally {
    store.setApp({ busy: false });
  }
}

// 401/403 anywhere flips the shell into `unauthorized` so the UI says so instead of
// repeating per-call failures. Anything else stays a normal surfaced error.
function markAuthError(e) {
  if (e && (e.status === 401 || e.status === 403)) {
    store.setApp({ error: 'unauthorized' });
    syncStatus();
  }
}

// Composer: auto-resize textarea, shift+Enter for newline
input.addEventListener('input', () => {
  input.style.height = 'auto';
  input.style.height = Math.min(input.scrollHeight, 160) + 'px';
});

document.getElementById('composer-send').onclick = () => submit();
input.addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); submit(); }
});
document.getElementById('composer-stop').onclick = () => {
  const sid = store.getState().context.session_id;
  if (sid) api.stop(sid).catch((e) => store.notify({ kind: 'error', message: `Stop failed: ${e.message}` }));
};

// Session search filter
const sessSearch = document.getElementById('sess-search');
if (sessSearch) {
  sessSearch.addEventListener('input', () => {
    const q = sessSearch.value.toLowerCase();
    const items = document.querySelectorAll('#sidebar-sessions .sess');
    items.forEach((item) => {
      const text = (item.textContent || '').toLowerCase();
      item.style.display = text.includes(q) ? '' : 'none';
    });
  });
}

// --- global keys ---
document.addEventListener('keydown', (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); palette.toggle(); }
  if (e.key === 'Escape') palette.close();
});

// --- boot ---
// Shared by the initial load and the dashboard Retry button. A non-auth bootstrap
// failure flips the shell into the honest `backend` status (deriveStatus) instead of
// leaving the UI stuck on `loading` forever; the dashboard then offers Retry.
async function boot() {
  _suppressUrlSync = true;
  try {
    // P3-01: resolve the browser session first. Under enforcement this renders the
    // sign-in dialog and resolves only after a successful key exchange; when auth is not
    // enforced it is a no-op and the workspace boots exactly as before.
    await ensureAuthenticated();
    await refresh();
    // Slice 3 + VD-DEF-003/004 refresh resilience: the address bar is the workspace
    // navigation source of truth. applyUrlState replays `?sid=&view=&case=&mode=` onto the
    // live state — restoring the exact surface (findings view, a dossier, its profile)
    // that a reload interrupted — with honest fallbacks for stale or missing parameters.
    await applyUrlState();
    applyDeepLink();
  } catch (e) {
    if (e && (e.status === 401 || e.status === 403)) {
      store.setApp({ error: 'unauthorized' });
      syncStatus();
    } else {
      store.setApp({ booted: true, error: 'backend' });
      syncStatus();
    }
    store.notify({ kind: 'error', message: `Bootstrap failed: ${e.message}` });
  } finally {
    _suppressUrlSync = false;
  }
}

store.notify('Workspace online');
boot();
