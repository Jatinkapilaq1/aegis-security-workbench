// ConversationRenderer (Architectural Correction #1, Addition #3).
//
// The renderer is the ONLY component that turns conversation contract frames into UI.
// It is a pure function of a structured envelope (aegis.events.v1) -> an HTMLElement,
// with zero DOM state and zero global references, so the same module can back a web,
// desktop, mobile or browser-extension frontend.
//
// Streaming rule: the server streams structured frames (user.message, intent.recognized,
// ai.response with its five layers, stage.*, prompt.*, assessment.*), and rendering
// happens AFTER a frame is complete. The renderer never injects server HTML or streamed
// markdown - it renders structured payloads, escaping every string.

const ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
export const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ESC[c]);

// Slice 4: single source of truth for user-facing session state labels. Internal
// driver states are translated once, here, so the sidebar, dashboard, live-run panel,
// context panel and history rows can never disagree (e.g. `done` vs `complete`).
export const STATE_LABELS = {
  idle: 'idle', pending: 'pending', starting: 'starting', running: 'running',
  done: 'complete', error: 'failed', interrupted: 'interrupted',
};

// CR3 freshness mirror of aegis.reasoning.freshness.state_of (contract §5.4):
// computed on render against the latest snapshot versions, never stored as a claim.
// `partial_reason` on the envelope wins (capped/truncated/derived-on-read); a source
// input that has moved past the envelope's snapshot is `earlier snapshot`; else `current`.
// `updating` is a client-side transient overlay (a newer snapshot has arrived and the
// re-derived render is in flight), not a stored state.
export function freshnessState(envelope, snapshotVersions) {
  const env = envelope || {};
  if (env.partial_reason) return 'partially derived';
  const snap = env.snapshot || {};
  const latest = snapshotVersions || {};
  for (const kind of Object.keys(snap)) {
    if (snap[kind] < (latest[kind] || 0)) return 'earlier snapshot';
  }
  return 'current';
}

// Terminal run states for the session projection. Once an assessment reaches one of
// these it can never return to running (store.js terminal state lock guard).
export const TERMINAL_RUN_STATES = ['done', 'error', 'interrupted'];

// UI-1.1 · Launch-coherence event filter (presentation-only).
//
// AEGIS records every production event in session history — that data is immutable and
// never deleted. But a subset of events is promotional/comedy theatre (the run-selling
// and "Patient discharged" copy emitted through the gate orchestration), which has no
// place on a launch-grade security engagement surface. This predicate decides whether an
// envelope is *suppressed from rendering* while remaining fully visible to the store.
//
// Kept security events render normally: AUTHORIZATION, RECON/SCAN/ENGINE/FINDING,
// OPERATOR INPUT, VERIFICATION, REPORT, COMPLETE, ERROR, stage progress that is real.
const PROMO_KINDS = ['promo'];
const PROMO_TEXT = /^bonus:|^related tier:|next scan\s*(is\s*)?free|weekly\s*security\s*tip|continuous monitoring|integration module|^next: integrations|patient discharged|the vault|night watch|deep scan\+?|anatomy of a breach|risk benchmark|risk trend chart|breach probability|expected financial loss|top risk driver|risk score:?\s*\d/i;
const PROMO_STAGES = ['personas', 'integrations', 'monitor'];

export function isSuppressedEvent(env) {
  if (!env) return false;
  const type = env.type || '';
  if (PROMO_KINDS.includes(env.payload && env.payload.kind)) return true;
  // Headers whose stage id is unmapped promotional orchestration ("Next: integrations…",
  // "Final step: continuous monitoring subscription.") or whose header text is sales copy.
  if (type === 'stage.started') {
    if (PROMO_STAGES.includes(env.stage || '')) return true;
  }
  if (type === 'stage.started' || type === 'stage.completed' || type === 'stage.progress') {
    const text = (env.payload && env.payload.text) || '';
    if (PROMO_TEXT.test(text)) return true;
  }
  return false;
}

// Investigation widget truth-state (v0.2.6 golden browser patch #2): the client-side
// transient `updating` overlay is legitimate ONLY while the assessment is running. A
// terminal session must never render `updating` - it falls through to the honest
// freshness computation (`current` / `earlier snapshot` / `partially derived`) and the
// authoritative projection re-fetch in main.js settles it to data or terminal-empty.
export function investigationFreshness(sliceState, envelope, snapshotVersions, runState) {
  if (sliceState === 'updating' && !TERMINAL_RUN_STATES.includes(runState)) return 'updating';
  return freshnessState(envelope, snapshotVersions);
}

// Investigation empty-state copy is terminal-aware: a completed assessment with no
// records really has none *for this assessment* - never a runtime "yet" in progress.
export function investigationEmptyText(kind, runState) {
  const terminal = TERMINAL_RUN_STATES.includes(runState);
  if (kind === 'graph') {
    return terminal
      ? 'No attack graph for this assessment.'
      : 'No attack graph yet.';
  }
  return terminal
    ? 'No indexed evidence artifacts for this assessment.'
    : 'No machine evidence yet.';
}

// Minimal inline formatting on plain escaped text (after-the-fact rendering only).
// WP-11: text is escaped FIRST; links accept only http(s) URLs with no whitespace, and
// always carry rel=noopener noreferrer. javascript:/data:/vbscript: and attribute
// breakouts cannot reach the href from this sink.
export function inline(text) {
  return esc(text)
    .replace(/`([^`]+)`/g, '<code>$1</code>')
    .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
    .replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g,
      '<a href="$2" target="_blank" rel="noopener noreferrer">$1</a>');
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

// CR3 deep-link ref chip (§7, §2.4). `opts.refInfo(ref)` resolves a finding/evid/node
// deep link against the live store (pure, deterministic); the chip renders its tier and
// restores the exact context via `opts.onSelectRef(ref, info)`. A hypothesis tier is
// always labeled and styled as such - a clickable AI reference never launders a
// hypothesis into an authoritative finding. A missing id renders `.missing` and clicks
// honestly report "no longer present in the latest projection" instead of silently
// routing elsewhere. Session/asset/artifact refs are valid layer refs but not
// investigation deep links; they render inert.
function refChip(ref, opts) {
  const chip = el('button', 'ref-chip', ref);
  const refInfo = opts && opts.refInfo;
  const info = refInfo ? refInfo(ref) : null;
  if (info && info.present) {
    const label = info.label ? `${ref} · ${info.label}` : ref;
    chip.textContent = '';
    chip.appendChild(el('span', 'ref-text', label));
    if (info.tier === 'hypothesis') chip.appendChild(el('span', 'ref-tier hypothesis', 'hypothesis'));
    else if (info.tier) chip.appendChild(el('span', `ref-tier ${info.tier}`, info.tier));
    chip.classList.add(`ref-${info.kind || 'ref'}`);
    chip.title = `${label} — ${info.tier || 'observed'}`;
    chip.onclick = () => opts.onSelectRef(ref, info);
  } else if (info) {
    chip.classList.add('missing');
    chip.title = info.reason || 'no longer present in the latest projection';
    chip.onclick = () => opts.onSelectRef(ref, info);
  } else {
    chip.title = ref;
  }
  return chip;
}

// ---- frame builders ---------------------------------------------------------

// CR4-B (participant contract §3): conversation/artifact frames carry `payload.author`
// projected 1:1 from the producer (the bus never synthesizes it). Only non-orchestrator
// authors get a chip — author === "aegis" (or absent) renders exactly as before.
function authorChip(env) {
  const author = env && env.payload && env.payload.author;
  if (!author || author === 'aegis') return null;
  const chip = el('span', 'author-chip', author);
  chip.title = `authored by ${author}`;
  return chip;
}

function userFrame(env) {
  const m = el('div', 'msg msg-user');
  const bubble = el('div', 'bubble', env.payload?.text || '');
  m.appendChild(bubble);
  const a = authorChip(env);
  if (a) m.appendChild(a);
  return m;
}

function intentFrame(env, opts) {
  const p = env.payload || {};
  const m = el('div', 'msg msg-intent');
  const chip = el('div', 'intent-chip');
  const name = el('span', 'intent-name', `/${p.intent || '?'}`);
  chip.appendChild(name);
  if (p.capability) chip.appendChild(el('span', 'intent-cap', p.capability));
  const slots = p.slots || {};
  const parts = Object.entries(slots).filter(([, v]) => v).map(([k, v]) => `${k}: ${v}`);
  if (parts.length) chip.appendChild(el('span', 'intent-slots', parts.join(' · ')));
  m.appendChild(chip);
  if (opts && opts.onIntent) opts.onIntent(p.intent, p.slots);
  const a = authorChip(env);
  if (a) m.appendChild(a);
  return m;
}

function responseFrame(env, opts) {
  const p = env.payload || {};
  const layers = Array.isArray(p.layers) ? p.layers : [];
  const m = el('div', 'msg msg-assistant');
  const avatar = el('div', 'msg-avatar', 'A');
  m.appendChild(avatar);
  const wrap = el('div', 'msg-body');
  const card = el('div', 'resp-card');

  // P2: Natural assistant response — no technical header by default.
  // The /intent tag and hypothesis/offline badges are inside the collapsible provenance.

  if (p.text) {
    const body = el('div', 'md');
    body.innerHTML = inline(p.text);
    card.appendChild(body);
  }

  // Provenance accordion: only show when there is real evidence to inspect.
  // Hide for casual pre-session conversation where no session, refs, or artifacts exist.
  const hasRefs = layers.some((l) => Array.isArray(l.refs) && l.refs.length);
  const hasArtifacts = Array.isArray(p.artifacts) && p.artifacts.length;
  const hasSession = layers.some((l) => l.refs && l.refs.some((r) => r && r.startsWith('session:')));
  const showProvenance = hasRefs || hasArtifacts || hasSession || !p.hypothesis;

  const layerRow = el('details', 'resp-provenance');
  if (!showProvenance) layerRow.style.display = 'none';
  const summary = el('summary', 'prov-summary', 'Reasoning & provenance');
  layerRow.appendChild(summary);
  const layersInner = el('div', 'resp-layers');
  for (const layer of layers) {
    const block = el('div', `resp-layer resp-${layer.level}`);
    const label = el('div', 'layer-label', layer.level);
    block.appendChild(label);
    const textNode = el('div', 'layer-text');
    textNode.innerHTML = inline(layer.text);
    block.appendChild(textNode);
    if (Array.isArray(layer.refs) && layer.refs.length) {
      const refs = el('div', 'refs');
      for (const ref of layer.refs) refs.appendChild(refChip(ref, opts));
      block.appendChild(refs);
    }
    layersInner.appendChild(block);
  }
  layerRow.appendChild(layersInner);
  card.appendChild(layerRow);

  if (Array.isArray(p.artifacts) && p.artifacts.length && opts && opts.artifactFor) {
    const artRow = el('div', 'resp-artifacts');
    artRow.appendChild(el('div', 'layer-label', 'artifacts'));
    for (const ref of p.artifacts) {
      const manifest = opts.artifactFor(ref);
      const link = el('a', 'artifact-link', manifest ? manifest.title : ref);
      if (manifest && manifest.download) {
        link.href = manifest.download;
        link.onclick = (e) => {
          if (opts && opts.onOpenArtifact) { e.preventDefault(); opts.onOpenArtifact(manifest); }
        };
      }
      artRow.appendChild(link);
    }
    card.appendChild(artRow);
  }
  wrap.appendChild(card);
  m.appendChild(wrap);
  const a = authorChip(env);
  if (a) m.appendChild(a);
  return m;
}

function stageFrame(env, opts) {
  const type = env.type || '';
  if (type === 'stage.started') {
    const m = el('div', 'msg msg-stage');
    const line = el('div', 'stage-line');
    const tag = el('span', 'stage-tag', env.stage || 'stage');
    line.appendChild(tag);
    if (env.payload && env.payload.text) line.appendChild(el('span', 'stage-title', env.payload.text));
    m.appendChild(line);
    return m;
  }
  if (type === 'stage.completed') {
    const m = el('div', 'msg msg-stage-complete');
    const line = el('div', 'stage-line done');
    line.appendChild(el('span', 'stage-tag', 'complete'));
    if (env.payload && env.payload.text) line.appendChild(el('span', 'stage-title', env.payload.text));
    m.appendChild(line);
    return m;
  }
  if (type === 'stage.progress') {
    const m = el('div', 'msg msg-line');
    const kind = env.payload?.kind === 'warn' ? 'warn' : env.payload?.kind === 'fail' ? 'warn'
      : env.payload?.kind === 'ok' ? 'ok' : 'info';
    m.appendChild(el('div', `line ${kind}`, env.payload?.text || ''));
    return m;
  }
  return null;
}

// DEMO-1: derive one-tap quick answers from the gate's text + default so consent
// gates ("Proceed to the next step?") resolve with a single click instead of typing.
// Option lists in the prompt text ("pdf / docx / excel") and the agent's `default`
// field are the contract signals we can safely turn into chips.
function gateQuickAnswers(p) {
  const text = (p.text || '').trim();
  const def = (p.default == null ? '' : String(p.default)).trim().toLowerCase();
  const ptype = p.prompt_type || '';

  // Type-specific answer sets override text parsing.
  if (ptype === 'report_format') return ['pdf', 'docx', 'excel'];
  if (ptype === 'finding_selection') return ['skip'];
  if (ptype === 'explain_mode') return ['eli5', 'flowchart', 'command'];

  // Consent gates: text-based detection.
  if (/proceed|continue|re-?run|confirm|next step/i.test(text)) return ['y', 'n'];

  // Parenthesized option list: (pdf / docx / excel).
  let m = /\(([^()]*)\)/.exec(text);
  if (m && m[1].includes('/')) {
    return m[1].split('/').map(s => s.trim()).filter(Boolean);
  }
  // Colon-separated list: pdf / docx / excel
  m = /:\s*([a-z0-9 ]+\s*\/\s*[a-z0-9 ]+(\s*\/\s*[a-z0-9 ]+)*)/i.exec(text);
  if (m) return m[1].split('/').map(s => s.trim()).filter(Boolean);
  if (def === 'y' || def === 'n') return ['y', 'n'];
  if (def) return [def];
  return [];
}

function gateAnswerLabel(v) {
  const s = String(v || '').trim();
  if (s === 'y') return 'Yes';
  if (s === 'n') return 'No';
  if (s === 'skip') return 'Skip';
  if (s === 'eli5') return "Like I'm 5";
  return s.charAt(0).toUpperCase() + s.slice(1);
}

function promptFrame(env, opts) {
  const p = env.payload || {};
  if (p.answered) {
    const m = el('div', 'msg msg-line');
    const row = el('div', 'line info');
    row.textContent = `Gate answered: ${p.answer || ''}`;
    m.appendChild(row);
    return m;
  }
  const m = el('div', 'msg msg-prompt');
  const card = el('div', 'gate-card');
  card.appendChild(el('div', 'gate-label', 'Gate prompt'));
  card.appendChild(el('div', 'gate-text', p.text || ''));
  if (opts && opts.onAnswer) {
    const answers = gateQuickAnswers(p);
    if (answers.length) {
      const chips = el('div', 'gate-chips');
      for (const a of answers) {
        const chip = el('button', 'btn small chip', gateAnswerLabel(a));
        chip.type = 'button';
        chip.addEventListener('click', () => {
          opts.onAnswer(a, env);
          card.innerHTML = '';
          card.appendChild(el('div', 'line info', `Gate answered: ${gateAnswerLabel(a)}`));
        });
        chips.appendChild(chip);
      }
      card.appendChild(chips);
    }
    const form = el('form', 'gate-form');
    const input = document.createElement('input');
    input.type = 'text';
    input.placeholder = p.default && p.default !== 'y' && p.default !== 'n'
      ? `answer (default: ${p.default})`
      : 'answer (e.g. yes / no / a URL)';
    const btn = el('button', 'btn small', 'Answer');
    form.appendChild(input);
    form.appendChild(btn);
    form.onsubmit = (e) => {
      e.preventDefault();
      const value = input.value.trim();
      if (!value) return;
      opts.onAnswer(value, env);
      card.innerHTML = '';
      card.appendChild(el('div', 'line info', `Gate answered: ${value}`));
    };
    card.appendChild(form);
    m._gateInput = input;
  }
  m.appendChild(card);
  return m;
}

function noticeFrame(env) {
  const type = env.type || '';
  let kind = 'notice';
  let text = env.payload?.text || '';
  // P7: Compress authorization/interrupted states into one polished message
  if (type === 'assessment.interrupted') {
    kind = 'notice interrupted';
    text = text || 'Assessment interrupted — partial results were preserved.';
  } else if (type === 'assessment.failed') {
    kind = 'notice error';
    text = text || 'Assessment failed.';
  } else if (type === 'assessment.started') {
    // Check if there's an authorization requirement
    const needsAuth = env.payload && (env.payload.needs_authorization || env.payload.authorization_required);
    if (needsAuth) {
      kind = 'notice warn';
      const target = env.payload.target || '';
      text = target
        ? `Authorization required — confirm that you own or have permission to assess ${target}.`
        : 'Authorization required — confirm that you own or have permission to assess this target.';
    } else {
      kind = 'notice ok';
      text = text || 'Assessment started.';
    }
  } else if (type === 'memory.compacted') kind = 'notice faint';
  else if (type === 'session.resumed') kind = 'notice';
  else if (type === 'session.closed') kind = 'notice';
  else if (type === 'target.authorization_required') {
    kind = 'notice warn';
    text = text || 'Authorization required — confirm that you own or have permission to assess this target.';
  }
  const m = el('div', 'msg msg-assistant');
  const avatar = el('div', 'msg-avatar', 'A');
  m.appendChild(avatar);
  const wrap = el('div', 'msg-body');
  wrap.appendChild(el('div', kind, text || type));
  m.appendChild(wrap);
  return m;
}

// CR4: plan lifecycle frames render as a compact status card in the thread log (replay
// is render-only). The full interactive surface is the PlanPanel; this is the honest,
// escaping-only thread representation of `plan.*` envelopes.
function planFrame(env) {
  const p = env.payload || {};
  const plan = p.plan || {};
  const m = el('div', 'msg msg-assistant');
  const card = el('div', 'plan-card');
  const head = el('div', 'plan-card-head');
  head.appendChild(el('span', 'plan-type', env.type || 'plan'));
  if (plan.plan_id) head.appendChild(el('span', 'plan-id', plan.plan_id));
  if (p.author) head.appendChild(el('span', 'plan-author', p.author));
  card.appendChild(head);
  const text = p.text || '';
  if (text) {
    const body = el('div', 'plan-text');
    body.innerHTML = inline(text);
    card.appendChild(body);
  }
  if (Array.isArray(plan.steps) && plan.steps.length) {
    const list = el('div', 'plan-mini');
    for (const s of plan.steps) {
      const row = el('div', `plan-mini-step ${s.state || ''}`);
      row.appendChild(el('span', 'plan-mini-n', String(s.index + 1)));
      row.appendChild(el('span', 'plan-mini-intent', s.intent || ''));
      row.appendChild(el('span', 'plan-mini-state', s.state || ''));
      if (s.target_changing) row.appendChild(el('span', 'plan-mini-tc', 'target-changing'));
      list.appendChild(row);
    }
    card.appendChild(list);
  }
  m.appendChild(card);
  return m;
}

function artifactFrame(env, opts) {
  const manifest = opts && opts.latestArtifact ? opts.latestArtifact() : null;
  const m = el('div', 'msg msg-assistant');
  const card = el('div', 'artifact-card');
  card.appendChild(el('div', 'artifact-title', manifest ? manifest.title : 'Artifact'));
  if (manifest && manifest.summary) card.appendChild(el('div', 'artifact-summary', manifest.summary));
  if (manifest && manifest.origin) {
    card.appendChild(el('div', 'artifact-origin',
      `${manifest.origin.provider || ''} · ${manifest.origin.mode || ''}`));
  }
  if (manifest && manifest.download) {
    // Deliberately a button, not a raw download link: the safe detail view uses the
    // manifest preview and never prints a legacy payload verdict.
    const details = el('button', 'btn small', 'Artifact details');
    details.type = 'button';
    details.onclick = () => { if (opts && opts.onOpenArtifact) opts.onOpenArtifact(manifest); };
    card.appendChild(details);
  }
  m.appendChild(card);
  const c = authorChip(env);
  if (c) m.appendChild(c);
  return m;
}

// ---- streaming indicator ----
let _streamingEl = null;
let _streamingCard = null;

function startStreaming(text) {
  stopStreaming();
  const m = el('div', 'msg msg-assistant fade-in');
  const avatar = el('div', 'msg-avatar', 'A');
  m.appendChild(avatar);
  const wrap = el('div', 'msg-body');
  const card = el('div', 'resp-card resp-streaming');
  const body = el('div', 'md');
  body.textContent = text || '';
  card.appendChild(body);
  wrap.appendChild(card);
  m.appendChild(wrap);
  _streamingEl = m;
  _streamingCard = body;
  return m;
}

function updateStreaming(text) {
  if (_streamingCard) {
    _streamingCard.textContent = text;
  }
}

function stopStreaming() {
  _streamingEl = null;
  _streamingCard = null;
}

// ---- public API -------------------------------------------------------------

// Render one aegis.events.v1 envelope into a DOM element (or null if it should not
// create a message). opts may provide callbacks to wire interactivity:
//   onSelectFinding(index), onAnswer(value, env), artifactFor(ref)->manifest,
//   latestArtifact()->manifest, onOpenArtifact(manifest),
//   refInfo(ref)->{present, tier, label, select}, onSelectRef(ref, info).
export function renderEnvelope(env, opts = {}) {
  switch (env.type) {
    case 'user.message': return userFrame(env);
    case 'intent.recognized': return intentFrame(env, opts);
    case 'ai.response': return responseFrame(env, opts);
    case 'artifact.created': return artifactFrame(env, opts);
    case 'prompt.asked':
    case 'prompt.answered': return promptFrame(env, opts);
    case 'stage.started':
    case 'stage.completed':
    case 'stage.progress': return stageFrame(env, opts);
    case 'assessment.started':
    case 'assessment.completed':
    case 'assessment.failed':
    case 'assessment.interrupted':
    case 'memory.compacted':
    case 'session.resumed':
    case 'session.closed': return noticeFrame(env);
    case 'plan.proposed':
    case 'plan.approved':
    case 'plan.rejected':
    case 'plan.step.consent':
    case 'plan.step.started':
    case 'plan.step.completed':
    case 'plan.step.aborted':
    case 'plan.completed':
    case 'plan.canceled':
    case 'plan.stale': return planFrame(env);
    case 'llm.started':
    case 'llm.completed':
    case 'llm.error':
    case 'stage.updated':
    default: return null;   // status frames handled by the view, not the log
  }
}
