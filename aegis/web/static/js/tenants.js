// tenants.js - In-product organization/tenant administration.
//
// This panel is a real client of the secured admin API. The server resolves the caller,
// organization ownership and admin authority from the authenticated identity; this module
// never submits an org id, role claim or API key. Identity provisioning is fingerprint-only.
// Denials and backend failures are rendered honestly - there are no placeholder success states.
import { api } from './api.js';

const FINGERPRINT_RE = /^[0-9a-f]{16}$/;
const ROLES = ['viewer', 'operator', 'admin'];

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function empty(text) {
  return el('div', 'panel-empty', text);
}

function badge(text, kind = 'info') {
  return el('span', `badge ${kind}`, String(text || 'unknown'));
}

function fmtTime(value) {
  const n = Number(value);
  if (!n) return '—';
  const d = new Date(n * 1000);
  if (Number.isNaN(d.getTime())) return '—';
  const pad = (v) => String(v).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ` +
    `${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export class TenantAdminPanel {
  constructor(container, { onNotify } = {}) {
    this.el = container;
    this.onNotify = onNotify || (() => {});
    this.data = null;
    this.error = null;
    this.busy = false;
    this.selectedTenant = '';
    this.accessReport = null;
    this.auditEvents = null;
    this._render();
  }

  async refresh() {
    if (this.busy) return;
    this.busy = true;
    this.error = null;
    this._render();
    try {
      this.data = await api.adminOverview(this.selectedTenant);
      this.auditEvents = (await api.adminAudit(100)).events || [];
      await this._refreshAccess();
    } catch (e) {
      this.error = e;
    } finally {
      this.busy = false;
      this._render();
    }
  }

  async _refreshAccess() {
    try {
      this.accessReport = await api.adminValidateOnboarding();
    } catch (e) {
      this.accessReport = { ok: false, problems: [{ reason: 'validation_failed', detail: e.message }] };
    }
  }

  async _act(fn, successMessage) {
    if (this.busy) return;
    this.busy = true;
    this.error = null;
    this._render();
    try {
      await fn();
    } catch (e) {
      this.error = e;
      this.busy = false;
      this._render();
      this.onNotify({ kind: 'error', message: `Administration action failed: ${e.message}` });
      return;
    }
    // Release the action guard before refreshing: refresh() owns its own busy state.
    // Keeping it set silently skipped the post-mutation reload and left a stale view.
    this.busy = false;
    await this.refresh();
    if (!this.error) this.onNotify(successMessage);
  }

  _render() {
    this.el.textContent = '';
    if (this.busy) this.el.setAttribute('aria-busy', 'true');
    else this.el.removeAttribute('aria-busy');
    const head = el('div', 'inv-head');
    head.appendChild(el('span', 'inv-title', 'Tenant Administration'));
    head.appendChild(el('span', 'inv-meta', 'server-enforced · fingerprint-only · audited'));
    this.el.appendChild(head);

    this.el.appendChild(el('div', 'intel-disclaimer',
      'Organization ownership, admin authority and role consistency are resolved by ' +
      'the server from the authenticated identity. The workspace never accepts an API ' +
      'key, organization claim or client-supplied role. Every change is appended to the ' +
      'anchored tenancy audit ledger.'));

    if (this.error) {
      this.el.appendChild(this._errorState());
      return;
    }
    if (this.busy && !this.data) {
      this.el.appendChild(empty('Loading tenancy administration…'));
      return;
    }
    if (!this.data) return;

    this.el.appendChild(this._accessCard());
    this.el.appendChild(this._onboardingForm());
    this.el.appendChild(this._tenantSection());
    this.el.appendChild(this._memberSection());
    this.el.appendChild(this._auditSection());
    if (this.busy) {
      this.el.querySelectorAll('button, input, select').forEach((node) => {
        node.disabled = true;
      });
    }
  }

  _errorState() {
    const e = this.error;
    const wrap = el('div', 'view-gate');
    const status = Number(e && e.status);
    if (status === 401) {
      wrap.appendChild(el('div', 'view-gate-title', 'Authentication required'));
      wrap.appendChild(el('div', 'view-gate-desc',
        'Sign in with a credential that has an active organization membership before ' +
        'using tenant administration.'));
    } else if (status === 403) {
      wrap.appendChild(el('div', 'view-gate-title', 'Organization administrator required'));
      wrap.appendChild(el('div', 'view-gate-desc',
        'This operation is restricted to an authenticated organization administrator. ' +
        'The denial has been recorded with your fingerprint; no changes were made.'));
    } else if (status === 404) {
      wrap.appendChild(el('div', 'view-gate-title', 'Requested resource not found'));
      wrap.appendChild(el('div', 'view-gate-desc',
        'The tenant or membership is not present in your organization. No cross-tenant ' +
        'details are exposed.'));
    } else {
      wrap.appendChild(el('div', 'view-gate-title', 'Tenant administration is unavailable'));
      wrap.appendChild(el('div', 'view-gate-desc',
        `The backend could not complete the operation: ${e.message}`));
    }
    const retry = el('button', 'btn small', 'Retry');
    retry.type = 'button';
    retry.onclick = () => this.refresh();
    wrap.appendChild(retry);
    return wrap;
  }

  _accessCard() {
    const wrap = el('div', 'tenant-access-card');
    wrap.appendChild(el('div', 'tenant-section-title', 'Access validation'));
    const report = this.accessReport || this.data.role_check || {};
    const ok = report.ok === true;
    wrap.appendChild(badge(ok ? 'consistent' : 'inconsistent', ok ? 'inv-current' : 'high'));
    wrap.appendChild(el('span', 'tenant-access-count',
      `${Number(report.active_membership_count || 0)} active memberships in this organization`));
    const problems = report.problems || [];
    if (problems.length) {
      const list = el('ul', 'tenant-problems');
      for (const p of problems) {
        list.appendChild(el('li', '', `${p.reason || 'problem'}${p.fingerprint ? ': ' + p.fingerprint : ''}`));
      }
      wrap.appendChild(list);
      wrap.appendChild(el('div', 'tenant-hint',
        'Resolve role mismatches in the canonical RBAC secrets file before onboarding ' +
        'additional identities. A mismatch is never silently repaired.'));
    } else {
      wrap.appendChild(el('div', 'tenant-hint',
        'Tenancy memberships agree with the current RBAC role snapshot.'));
    }
    const recheck = el('button', 'btn small ghost', 'Re-check access');
    recheck.type = 'button';
    recheck.onclick = () => this._act(async () => { await this._refreshAccess(); },
      'Access validation refreshed.');
    wrap.appendChild(recheck);
    return wrap;
  }

  _field(labelText, name, { type = 'text', value = '', placeholder = '', required = true } = {}) {
    const label = el('label', 'agent-field');
    label.appendChild(el('span', 'agent-field-label', labelText));
    const input = document.createElement(type === 'select' ? 'select' : 'input');
    if (type !== 'select') {
      input.type = type;
      if (placeholder) input.placeholder = placeholder;
    }
    input.name = name;
    if (value) input.value = value;
    if (required) input.required = true;
    label.appendChild(input);
    return label;
  }

  _onboardingForm() {
    const wrap = el('div', 'tenant-forms');
    const form = document.createElement('form');
    form.className = 'tenant-form';
    form.dataset.form = 'onboarding';
    form.appendChild(el('div', 'tenant-section-title', 'Onboard another organization'));
    form.appendChild(el('div', 'tenant-hint',
      'Creates one organization, one tenant and one explicit administrator membership. ' +
      'The administrator identity must already exist in the RBAC secrets role map.'));
    form.appendChild(this._field('Organization name', 'display_name',
      { placeholder: 'Acme Security' }));
    form.appendChild(this._field('First tenant name', 'tenant_display_name',
      { placeholder: 'Acme Production' }));
    form.appendChild(this._field('Administrator fingerprint (16 hex)', 'admin_fingerprint',
      { placeholder: '0123456789abcdef' }));
    form.appendChild(el('div', 'tenant-hint',
      'Calculate the fingerprint without exposing the key: ' +
      'python tools/tenancy_admin.py fingerprint --key-env VAR'));
    const submit = el('button', 'btn small', 'Onboard organization');
    submit.type = 'submit';
    submit.textContent = 'Onboard organization';
    form.appendChild(submit);
    form.onsubmit = (e) => {
      e.preventDefault();
      const fp = String(form.elements.admin_fingerprint.value || '').trim().toLowerCase();
      if (!FINGERPRINT_RE.test(fp)) {
        this.onNotify({ kind: 'error', message: 'Enter the 16-hex identity fingerprint only — never an API key.' });
        return;
      }
      const body = {
        display_name: String(form.elements.display_name.value || '').trim(),
        tenant_display_name: String(form.elements.tenant_display_name.value || '').trim(),
        admin_fingerprint: fp,
      };
      this._act(() => api.adminCreateOrganization(body),
        'Organization onboarded. Grant the matching RBAC admin role and validate access before use.')
        .then(() => { form.reset(); });
    };
    wrap.appendChild(form);
    return wrap;
  }

  _tenantSection() {
    const wrap = el('div', 'tenant-section');
    wrap.appendChild(el('div', 'tenant-section-title', 'Tenants'));
    const tenants = (this.data.tenants || []);
    if (!tenants.length) {
      wrap.appendChild(empty('No tenants exist in this organization yet.'));
    } else {
      const list = el('div', 'tenant-list');
      for (const tenant of tenants) list.appendChild(this._tenantCard(tenant));
      wrap.appendChild(list);
    }
    const form = document.createElement('form');
    form.className = 'tenant-form tenant-create-form';
    form.dataset.form = 'tenant-create';
    form.appendChild(this._field('New tenant name', 'display_name',
      { placeholder: 'Acme Staging' }));
    const submit = el('button', 'btn small', 'Create tenant');
    submit.type = 'submit';
    submit.textContent = 'Create tenant';
    form.appendChild(submit);
    form.onsubmit = (e) => {
      e.preventDefault();
      const name = String(form.elements.display_name.value || '').trim();
      if (!name) return;
      this._act(() => api.adminCreateTenant(name), `Tenant created: ${name}`)
        .then(() => { form.reset(); });
    };
    wrap.appendChild(form);
    return wrap;
  }

  _tenantCard(tenant) {
    const card = el('div', 'tenant-card');
    card.dataset.tenantId = tenant.tenant_id || '';
    const head = el('div', 'agent-card-head');
    head.appendChild(el('span', 'agent-card-label', tenant.display_name || tenant.tenant_id));
    head.appendChild(badge(tenant.status, tenant.status === 'active' ? 'inv-current' : 'high'));
    card.appendChild(head);
    card.appendChild(el('div', 'agent-card-id', tenant.tenant_id));
    card.appendChild(el('div', 'agent-card-meta', `created ${fmtTime(tenant.created_at)}`));
    const actions = el('div', 'agent-card-actions');
    const view = el('button', 'btn small ghost', 'View members');
    view.dataset.action = 'view-tenant-members';
    view.onclick = () => {
      this.selectedTenant = tenant.tenant_id;
      this.refresh();
    };
    actions.appendChild(view);
    const action = tenant.status === 'active' ? 'disable' : 'activate';
    const toggle = el('button', 'btn small ghost',
      action === 'disable' ? 'Disable tenant' : 'Activate tenant');
    toggle.dataset.action = `tenant-${action}`;
    toggle.onclick = () => {
      if (!window.confirm(`${action === 'disable' ? 'Disable' : 'Activate'} tenant ` +
        `${tenant.display_name || tenant.tenant_id}?`)) return;
      this._act(() => api.adminTenantStatus(tenant.tenant_id, action),
        `Tenant ${action === 'disable' ? 'disabled' : 'activated'}.`);
    };
    actions.appendChild(toggle);
    card.appendChild(actions);
    if (this.selectedTenant === tenant.tenant_id) {
      card.appendChild(el('div', 'tenant-hint', 'Members below are scoped to this tenant.'));
      const clear = el('button', 'btn small ghost', 'Show all members');
      clear.dataset.action = 'clear-tenant-filter';
      clear.onclick = () => { this.selectedTenant = ''; this.refresh(); };
      card.appendChild(clear);
    }
    return card;
  }

  _memberSection() {
    const wrap = el('div', 'tenant-section');
    wrap.appendChild(el('div', 'tenant-section-title', 'Memberships'));
    const members = this.data.members || [];
    if (!members.length) {
      wrap.appendChild(empty('No memberships match the selected scope.'));
    } else {
      const table = el('table', 'intel-table tenant-member-table');
      const thead = document.createElement('thead');
      const hr = document.createElement('tr');
      for (const label of ['Fingerprint', 'Role', 'Tenant', 'Status', 'Actions']) {
        hr.appendChild(el('th', '', label));
      }
      thead.appendChild(hr);
      table.appendChild(thead);
      const tbody = document.createElement('tbody');
      for (const member of members) tbody.appendChild(this._memberRow(member));
      table.appendChild(tbody);
      wrap.appendChild(table);
    }
    wrap.appendChild(this._memberForm());
    return wrap;
  }

  _memberRow(member) {
    const tr = document.createElement('tr');
    tr.dataset.membershipId = member.membership_id || '';
    tr.appendChild(el('td', 'tenant-fingerprint', member.identity_fingerprint || '—'));
    const roleCell = document.createElement('td');
    const role = document.createElement('select');
    role.dataset.action = 'change-role';
    role.setAttribute('aria-label', `Role for ${member.identity_fingerprint}`);
    for (const r of ROLES) {
      const opt = el('option', '', r);
      opt.value = r;
      if (member.role === r) opt.selected = true;
      role.appendChild(opt);
    }
    role.onchange = () => {
      if (role.value === member.role) return;
      this._act(() => api.adminChangeMemberRole(member.membership_id, role.value),
        `Role changed to ${role.value}.`);
    };
    roleCell.appendChild(role);
    tr.appendChild(roleCell);
    const tenantCell = document.createElement('td');
    const tenant = document.createElement('select');
    tenant.dataset.action = 'assign-tenant';
    tenant.setAttribute('aria-label', `Tenant for ${member.identity_fingerprint}`);
    const none = el('option', '', 'Organization-wide');
    none.value = '';
    if (!member.tenant_id) none.selected = true;
    tenant.appendChild(none);
    for (const t of (this.data.tenants || [])) {
      const opt = el('option', '', t.display_name || t.tenant_id);
      opt.value = t.tenant_id;
      if (member.tenant_id === t.tenant_id) opt.selected = true;
      tenant.appendChild(opt);
    }
    tenant.onchange = () => {
      if (tenant.value === (member.tenant_id || '')) return;
      this._act(() => api.adminAssignMemberTenant(member.membership_id, tenant.value),
        'Membership tenant scope updated.');
    };
    tenantCell.appendChild(tenant);
    tr.appendChild(tenantCell);
    const statusCell = document.createElement('td');
    statusCell.appendChild(badge(member.status, member.status === 'active' ? 'inv-current' : 'high'));
    tr.appendChild(statusCell);
    const actions = document.createElement('td');
    if (member.status === 'active') {
      const disable = el('button', 'btn small ghost', 'Disable');
      disable.dataset.action = 'disable-member';
      disable.onclick = () => {
        if (!window.confirm(`Disable membership for ${member.identity_fingerprint}?`)) return;
        this._act(() => api.adminDisableMember(member.membership_id), 'Membership disabled.');
      };
      actions.appendChild(disable);
    } else {
      const reactivate = el('button', 'btn small ghost', 'Reactivate');
      reactivate.dataset.action = 'reactivate-member';
      reactivate.onclick = () => this._act(
        () => api.adminReactivateMember(member.membership_id), 'Membership reactivated.');
      actions.appendChild(reactivate);
    }
    tr.appendChild(actions);
    return tr;
  }

  _memberForm() {
    const form = document.createElement('form');
    form.className = 'tenant-form';
    form.dataset.form = 'member-create';
    form.appendChild(el('div', 'tenant-section-title', 'Add a membership'));
    form.appendChild(el('div', 'tenant-hint',
      'Use only the 16-hex fingerprint from the supported CLI. An admin role assignment ' +
      'also requires an explicit RBAC admin role for that fingerprint.'));
    form.appendChild(this._field('Fingerprint (16 hex)', 'fingerprint',
      { placeholder: '0123456789abcdef' }));
    const roleLabel = this._field('Role', 'role', { type: 'select', value: 'viewer' });
    const roleSelect = roleLabel.querySelector('select');
    for (const r of ROLES) {
      const opt = el('option', '', r);
      opt.value = r;
      if (r === 'viewer') opt.selected = true;
      roleSelect.appendChild(opt);
    }
    form.appendChild(roleLabel);
    const tenantLabel = this._field('Tenant scope', 'tenant_id', { type: 'select', required: false });
    const tenantSelect = tenantLabel.querySelector('select');
    const none = el('option', '', 'Organization-wide');
    none.value = '';
    tenantSelect.appendChild(none);
    for (const t of (this.data.tenants || [])) {
      const opt = el('option', '', t.display_name || t.tenant_id);
      opt.value = t.tenant_id;
      tenantSelect.appendChild(opt);
    }
    form.appendChild(tenantLabel);
    const submit = el('button', 'btn small', 'Add membership');
    submit.type = 'submit';
    submit.textContent = 'Add membership';
    form.appendChild(submit);
    form.onsubmit = (e) => {
      e.preventDefault();
      const fp = String(form.elements.fingerprint.value || '').trim().toLowerCase();
      if (!FINGERPRINT_RE.test(fp)) {
        this.onNotify({ kind: 'error', message: 'Enter the 16-hex identity fingerprint only — never an API key.' });
        return;
      }
      const body = {
        fingerprint: fp,
        role: form.elements.role.value,
        tenant_id: form.elements.tenant_id.value || null,
      };
      this._act(() => api.adminCreateMember(body), `Membership added for ${fp}.`)
        .then(() => { form.reset(); });
    };
    return form;
  }

  _auditSection() {
    const wrap = el('div', 'tenant-section');
    wrap.appendChild(el('div', 'tenant-section-title', 'Tenancy audit history'));
    const events = this.auditEvents || [];
    if (!events.length) {
      wrap.appendChild(empty('No tenancy audit events are present for this organization.'));
      return wrap;
    }
    const table = el('table', 'intel-table tenant-audit-table');
    const thead = document.createElement('thead');
    const hr = document.createElement('tr');
    for (const label of ['Time', 'Event', 'Actor', 'Subject', 'Outcome']) {
      hr.appendChild(el('th', '', label));
    }
    thead.appendChild(hr);
    table.appendChild(thead);
    const tbody = document.createElement('tbody');
    for (const event of events.slice(0, 50)) {
      const tr = document.createElement('tr');
      tr.appendChild(el('td', '', fmtTime(event.at || event.ts || event.created_at || event.time)));
      tr.appendChild(el('td', 'tenant-fingerprint', event.event || '—'));
      tr.appendChild(el('td', 'tenant-fingerprint', event.actor || '—'));
      tr.appendChild(el('td', 'tenant-fingerprint', event.subject || '—'));
      tr.appendChild(el('td', '', event.outcome || '—'));
      tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    wrap.appendChild(table);
    return wrap;
  }
}
