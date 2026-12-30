// agents.js - LocalAgentPanel: enrollment, job history and dispatch for Local Agents.
//
// The backend owns every security decision: enrollment generates the credential, jobs
// are signed server-side, and agents may only return observations. This panel is a
// client of those endpoints - it never invents a job, a finding or a credential, and it
// reports restricted states (feature off, non-admin, no bound session) honestly.
import { api } from './api.js';

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function empty(text) {
  return el('div', 'panel-empty', text);
}

function fmtTime(epochSeconds) {
  if (!epochSeconds) return '—';
  const d = new Date(Number(epochSeconds) * 1000);
  if (Number.isNaN(d.getTime())) return '—';
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ` +
    `${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function statusBadge(status) {
  const s = String(status || 'unknown').toLowerCase();
  const cls = s === 'active' ? 'inv-current' : s === 'revoked' ? 'inv-earlier' : 'info';
  return el('span', `badge ${cls}`, s);
}

export class LocalAgentPanel {
  constructor(container, { onNotify } = {}) {
    this.el = container;
    this.onNotify = onNotify || (() => {});
    this.sessionId = null;
    this.sessionTarget = '';
    this.data = null;
    this.error = null;
    this.loading = false;
    this.enrolled = null;
    this.jobs = {};
    this.openJobs = new Set();
    this._render();
  }

  setSession(sid, target) {
    this.sessionId = sid || null;
    this.sessionTarget = target || '';
  }

  async refresh() {
    this.loading = true;
    this.error = null;
    this._render();
    try {
      this.data = await api.agents();
    } catch (e) {
      this.data = null;
      this.error = e;
    } finally {
      this.loading = false;
      this._render();
    }
  }

  async _enroll(form) {
    const label = String(form.label.value || '').trim() || 'Local Agent';
    const caps = Array.from(form.querySelectorAll('input[type="checkbox"]:checked'))
      .map((c) => c.value);
    try {
      const result = await api.registerAgent({
        label, allowed_capabilities: caps,
      });
      this.enrolled = result;
      this.onNotify(`Local Agent enrolled: ${result.agent_id}`);
      await this.refresh();
    } catch (e) {
      this.onNotify({ kind: 'error', message: `Enrollment failed: ${e.message}` });
    }
  }

  async _revoke(agent) {
    if (!window.confirm(`Revoke agent ${agent.label} (${agent.agent_id})? ` +
      'Its credential stops working immediately.')) return;
    try {
      await api.revokeAgent(agent.agent_id);
      this.onNotify(`Agent revoked: ${agent.agent_id}`);
      this.jobs[agent.agent_id] = null;
      await this.refresh();
    } catch (e) {
      this.onNotify({ kind: 'error', message: `Revocation failed: ${e.message}` });
    }
  }

  async _toggleJobs(agent) {
    if (this.openJobs.has(agent.agent_id)) {
      this.openJobs.delete(agent.agent_id);
      this._render();
      return;
    }
    this.openJobs.add(agent.agent_id);
    this.jobs[agent.agent_id] = { loading: true };
    this._render();
    try {
      this.jobs[agent.agent_id] = await api.agentJobs(agent.agent_id);
    } catch (e) {
      this.jobs[agent.agent_id] = { error: e.message };
    }
    this._render();
  }

  async _dispatch(agent, form) {
    const capability = form.querySelector('select[name="capability"]').value;
    const target = String(form.querySelector('input[name="target"]').value || '').trim();
    try {
      const result = await api.dispatchAgentJob(agent.agent_id, {
        session_id: this.sessionId,
        capability,
        target,
      });
      this.onNotify(`Job ${result.job.job_id} dispatched to ${agent.label}. ` +
        'The agent must pull, execute and submit the signed result.');
      await this._toggleJobs(agent); // opens/refreshes the job history
    } catch (e) {
      this.onNotify({ kind: 'error', message: `Dispatch failed: ${e.message}` });
    }
  }

  _render() {
    this.el.textContent = '';
    const head = el('div', 'inv-head');
    head.appendChild(el('span', 'inv-title', 'Local Agents'));
    const meta = el('span', 'inv-meta');
    meta.textContent = 'Enrolled agents · signed jobs · observations only';
    head.appendChild(meta);
    this.el.appendChild(head);

    this.el.appendChild(el('div', 'intel-disclaimer',
      'A Local Agent receives a signed job naming one registered capability and one ' +
      'authorized target. It never receives a shell command and cannot declare a ' +
      'finding, severity, verification or remediation. Those remain backend decisions.'));

    if (this.error) {
      this.el.appendChild(this._errorState());
      return;
    }
    if (this.loading && !this.data) {
      this.el.appendChild(empty('Loading enrolled agents…'));
      return;
    }
    if (!this.data) return;

    this.el.appendChild(this._secretStorage(this.data.secret_storage || {}));
    if (this.enrolled) this.el.appendChild(this._credentialOnce(this.enrolled));

    const agents = this.data.agents || [];
    if (!agents.length) {
      this.el.appendChild(empty(
        'No Local Agents are enrolled in this organization. Enroll one below, then run ' +
        'the agent runner on the agent host to pull signed jobs.'));
    } else {
      const list = el('div', 'agent-list');
      for (const agent of agents) list.appendChild(this._agentCard(agent));
      this.el.appendChild(list);
    }

    this.el.appendChild(this._enrollForm(this.data.supported_capabilities || []));
  }

  _errorState() {
    const e = this.error;
    const wrap = el('div', 'view-gate');
    if (e && e.status === 404) {
      wrap.appendChild(el('div', 'view-gate-title',
        'Local Agents are not enabled on this deployment'));
      wrap.appendChild(el('div', 'view-gate-desc',
        'The Local Agent surface is gated off (AEGIS_FEATURE_AGENTS). No agent registry ' +
        'is read while it is disabled.'));
    } else if (e && e.status === 403) {
      wrap.appendChild(el('div', 'view-gate-title',
        'Organization administrator required'));
      wrap.appendChild(el('div', 'view-gate-desc',
        'Enrolling, listing and revoking Local Agents is restricted to organization ' +
        'administrators. Ask an administrator to manage agent enrollment.'));
    } else {
      wrap.appendChild(el('div', 'view-gate-title', 'Local Agents are unavailable'));
      wrap.appendChild(el('div', 'view-gate-desc',
        `The agent registry could not be read: ${e.message}`));
    }
    return wrap;
  }

  _secretStorage(status) {
    const wrap = el('div', 'agent-storage');
    const protectedNow = status.protected === true;
    wrap.appendChild(el('span', `badge ${protectedNow ? 'inv-current' : 'high'}`,
      protectedNow ? 'protected at rest' : 'unprotected'));
    wrap.appendChild(el('span', 'agent-storage-backend',
      `backend: ${status.backend || 'unknown'}`));
    if (status.agents_total != null) {
      wrap.appendChild(el('span', 'agent-storage-counts',
        `${status.agents_wrapped || 0}/${status.agents_total} wrapped`));
    }
    if (status.agents_legacy_plaintext > 0) {
      wrap.appendChild(el('span', 'agent-storage-warn',
        `${status.agents_legacy_plaintext} legacy plaintext row(s) will be re-wrapped ` +
        'on the next successful agent authentication.'));
    }
    if (status.detail) {
      wrap.appendChild(el('div', 'agent-storage-detail', status.detail));
    }
    return wrap;
  }

  _credentialOnce(result) {
    const wrap = el('div', 'agent-credential');
    wrap.appendChild(el('div', 'agent-credential-title',
      'Agent credential — shown once'));
    wrap.appendChild(el('div', 'agent-credential-sub',
      'Store this secret in the agent host environment (AEGIS_AGENT_SECRET). AEGIS keeps ' +
      'a protected copy to verify the agent; it will never display the secret again.'));
    const row = el('div', 'agent-credential-row');
    const code = el('code', 'agent-credential-code', result.credential || '');
    row.appendChild(code);
    const copy = el('button', 'btn small ghost', 'Copy');
    copy.onclick = async () => {
      try {
        await navigator.clipboard.writeText(result.credential || '');
        this.onNotify('Agent credential copied to the clipboard.');
      } catch (e) {
        this.onNotify({ kind: 'warn', message: 'Clipboard unavailable — select and copy the credential manually.' });
      }
    };
    row.appendChild(copy);
    wrap.appendChild(row);
    wrap.appendChild(el('div', 'agent-credential-meta',
      `agent_id: ${result.agent_id} · org: ${result.org_id} · ` +
      `capabilities: ${(result.allowed_capabilities || []).join(', ') || 'none'}`));
    const dismiss = el('button', 'btn small ghost', 'Dismiss');
    dismiss.onclick = () => { this.enrolled = null; this._render(); };
    wrap.appendChild(dismiss);
    return wrap;
  }

  _agentCard(agent) {
    const card = el('div', 'agent-card');
    const head = el('div', 'agent-card-head');
    head.appendChild(el('span', 'agent-card-label', agent.label || agent.agent_id));
    head.appendChild(statusBadge(agent.status));
    card.appendChild(head);
    card.appendChild(el('div', 'agent-card-id', agent.agent_id));
    card.appendChild(el('div', 'agent-card-meta',
      `capabilities: ${(agent.allowed_capabilities || []).join(', ') || 'none'} · ` +
      `enrolled ${fmtTime(agent.created_at)}` +
      (agent.revoked_at ? ` · revoked ${fmtTime(agent.revoked_at)}` : '')));

    const actions = el('div', 'agent-card-actions');
    const jobs = el('button', 'btn small ghost',
      this.openJobs.has(agent.agent_id) ? 'Hide jobs' : 'View jobs');
    jobs.onclick = () => this._toggleJobs(agent);
    actions.appendChild(jobs);
    if (agent.status === 'active') {
      const revoke = el('button', 'btn small ghost', 'Revoke');
      revoke.onclick = () => this._revoke(agent);
      actions.appendChild(revoke);
    }
    card.appendChild(actions);

    if (this.openJobs.has(agent.agent_id)) {
      card.appendChild(this._jobList(agent, this.jobs[agent.agent_id]));
      if (agent.status === 'active') card.appendChild(this._dispatchForm(agent));
    }
    return card;
  }

  _jobList(agent, data) {
    const wrap = el('div', 'agent-jobs');
    if (!data || data.loading) {
      wrap.appendChild(empty('Loading job history…'));
      return wrap;
    }
    if (data.error) {
      wrap.appendChild(el('div', 'agent-jobs-error', data.error));
      return wrap;
    }
    const jobs = data.jobs || [];
    if (!jobs.length) {
      wrap.appendChild(empty(
        'No jobs have been dispatched to this agent. Dispatch one below; the agent ' +
        'pulls it with GET /api/local-agent/jobs and submits a signed observation.'));
      return wrap;
    }
    const table = el('table', 'intel-table agent-job-table');
    const hr = document.createElement('tr');
    for (const label of ['Job', 'Capability', 'Target', 'Status', 'Dispatched', 'Observations']) {
      hr.appendChild(el('th', '', label));
    }
    const thead = document.createElement('thead');
    thead.appendChild(hr);
    table.appendChild(thead);
    const tbody = document.createElement('tbody');
    for (const job of jobs) {
      const tr = document.createElement('tr');
      tr.appendChild(el('td', 'intel-cve', job.job_id));
      tr.appendChild(el('td', '', job.capability));
      tr.appendChild(el('td', '', job.target));
      tr.appendChild(el('td', '', job.status));
      tr.appendChild(el('td', '', fmtTime(job.created_at)));
      tr.appendChild(el('td', '', String((job.observations || []).length)));
      tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    wrap.appendChild(table);
    return wrap;
  }

  _dispatchForm(agent) {
    const wrap = el('div', 'agent-dispatch');
    wrap.appendChild(el('div', 'agent-dispatch-title', 'Dispatch a signed job'));
    if (!this.sessionId) {
      wrap.appendChild(empty(
        'Bind an assessment first. A job is always bound to one owned session and its ' +
        'authorized target.'));
      return wrap;
    }
    const form = document.createElement('form');
    form.className = 'agent-dispatch-form';
    const caps = (agent.allowed_capabilities || []).filter(Boolean);
    const capLabel = el('label', 'agent-field');
    capLabel.appendChild(el('span', 'agent-field-label', 'Capability'));
    const select = document.createElement('select');
    select.name = 'capability';
    if (!caps.length) {
      select.appendChild(el('option', '', 'no enrolled capability'));
      select.disabled = true;
    }
    for (const cap of caps) {
      const opt = document.createElement('option');
      opt.value = cap;
      opt.textContent = cap;
      select.appendChild(opt);
    }
    capLabel.appendChild(select);
    form.appendChild(capLabel);

    const targetLabel = el('label', 'agent-field');
    targetLabel.appendChild(el('span', 'agent-field-label', 'Target'));
    const target = document.createElement('input');
    target.type = 'text';
    target.name = 'target';
    target.value = this.sessionTarget || '';
    target.placeholder = 'https://authorized-target.example';
    targetLabel.appendChild(target);
    form.appendChild(targetLabel);

    const submit = document.createElement('button');
    submit.type = 'submit';
    submit.className = 'btn small';
    submit.textContent = 'Dispatch job';
    submit.disabled = !caps.length;
    form.appendChild(submit);
    form.addEventListener('submit', (ev) => {
      ev.preventDefault();
      this._dispatch(agent, form);
    });
    wrap.appendChild(form);
    wrap.appendChild(el('div', 'inv-note',
      'The server re-validates the target and records the dispatch in the audit trail. ' +
      'Dispatch requires the scan permission and an active agent.'));
    return wrap;
  }

  _enrollForm(supported) {
    const wrap = el('div', 'agent-enroll');
    wrap.appendChild(el('div', 'agent-enroll-title', 'Enroll a Local Agent'));
    if (!supported.length) {
      wrap.appendChild(empty(
        'No agent capabilities are advertised by this deployment. Enrollment is ' +
        'unavailable until a capability is registered server-side.'));
      return wrap;
    }
    const form = document.createElement('form');
    form.className = 'agent-enroll-form';
    const label = el('label', 'agent-field');
    label.appendChild(el('span', 'agent-field-label', 'Label'));
    const input = document.createElement('input');
    input.type = 'text';
    input.name = 'label';
    input.placeholder = 'e.g. scanner-01';
    input.maxLength = 120;
    label.appendChild(input);
    form.appendChild(label);

    const caps = el('div', 'agent-field');
    caps.appendChild(el('span', 'agent-field-label', 'Allowed capabilities'));
    for (const cap of supported) {
      const row = el('label', 'agent-cap-option');
      const box = document.createElement('input');
      box.type = 'checkbox';
      box.value = cap;
      box.checked = true;
      row.appendChild(box);
      row.appendChild(el('span', '', cap));
      caps.appendChild(row);
    }
    form.appendChild(caps);

    const submit = document.createElement('button');
    submit.type = 'submit';
    submit.className = 'btn small';
    submit.textContent = 'Enroll agent';
    form.appendChild(submit);
    form.addEventListener('submit', (ev) => {
      ev.preventDefault();
      this._enroll(form);
    });
    wrap.appendChild(form);
    wrap.appendChild(el('div', 'inv-note',
      'Enrollment requires organization administrator rights. The credential is ' +
      'generated server-side and returned exactly once.'));
    return wrap;
  }
}
