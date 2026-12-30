// api.js - thin fetch wrappers over the AEGIS workspace API.
// All JSON, all additive; never touches the DOM. Errors surface via throw so the
// store can notify.
//
// P3-01 browser auth: requests are same-origin so the HttpOnly session cookie (when
// authentication is enforced) is sent automatically. The CSRF token is held in memory
// only - never in localStorage/sessionStorage - and attached to unsafe methods.

let _csrf = '';

export function setCsrf(token) {
  _csrf = token || '';
}

const _SAFE = new Set(['GET', 'HEAD', 'OPTIONS']);

async function _json(url, opts = {}) {
  const method = (opts.method || 'GET').toUpperCase();
  const headers = { 'Content-Type': 'application/json', ...(opts.headers || {}) };
  if (_csrf && !_SAFE.has(method)) headers['X-AEGIS-CSRF'] = _csrf;
  const res = await fetch(url, {
    credentials: 'same-origin',
    ...opts,
    headers,
  });
  if (!res.ok) {
    let detail = res.statusText;
    let payload = null;
    try { payload = await res.json(); } catch (e) { /* non-JSON error body */ }
    if (payload && typeof payload === 'object') {
      detail = payload.detail || detail;
      const err = new Error(detail);
      err.status = res.status;
      err.data = payload;
      throw err;
    }
    const err = new Error(detail);
    err.status = res.status;
    throw err;
  }
  return res.json();
}

export const api = {
  // P3-01 browser session (login exchanges an API key once; the key is never stored).
  authStatus: () => _json('/api/auth/session'),
  login: (apiKey) => _json('/api/auth/session', {
    method: 'POST', body: JSON.stringify({ api_key: apiKey }),
  }),
  logout: () => _json('/api/auth/session', { method: 'DELETE' }),
  health: () => _json('/api/health'),
  healthDeps: () => _json('/api/health/dependencies'),
  ready: () => _json('/api/ready'),
  alerts: (limit = 100) => _json(`/api/alerts?limit=${limit}`),
  ackAlert: (alertId) => _json(`/api/alerts/${encodeURIComponent(alertId)}/ack`, {
    method: 'POST', body: JSON.stringify({}),
  }),
  metrics: () => _json('/api/metrics'),
  capabilities: () => _json('/api/capabilities'),
  // Verification capability is advertised separately from Nuclei readiness.
  verificationCapabilities: () => _json('/api/verification/capabilities'),
  verificationStatus: (sid) => _json(`/api/sessions/${encodeURIComponent(sid)}/verification`),
  // Empty body by design: engine/scope are selected server-side from trusted findings.
  requestVerification: (sid) => _json(`/api/sessions/${encodeURIComponent(sid)}/verification`, {
    method: 'POST', body: JSON.stringify({}),
  }),
  sessions: () => _json('/api/sessions'),
  reports: () => _json('/api/reports'),
  context: () => _json('/api/context'),
  prefs: (body) => _json('/api/context/prefs', { method: 'POST', body: JSON.stringify(body) }),
  intent: (message, session_id = '', conversation_id = '') => {
    const body = {};
    if (session_id) body.session_id = session_id;
    if (conversation_id) body.conversation_id = conversation_id;
    body.message = message;
    return _json('/api/intent', { method: 'POST', body: JSON.stringify(body) });
  },
  turn: (session_id, message, intent = '', slots = {}, finding_index = null) =>
    _json('/turn', { method: 'POST', body: JSON.stringify({ session_id, message, intent, slots, finding_index }) }),
  stop: (session_id) =>
    _json('/stop', { method: 'POST', body: JSON.stringify({ session_id }) }),
  createSession: (target) =>
    _json('/api/sessions', { method: 'POST', body: JSON.stringify({ target }) }),
  artifacts: (sid = '') => _json(`/api/artifacts${sid ? `?sid=${encodeURIComponent(sid)}` : ''}`),
  artifact: (aid) => _json(`/api/artifacts/${encodeURIComponent(aid)}`),
  artifactMeta: (aid) => _json(`/api/artifacts/${encodeURIComponent(aid)}/meta`),
  events: (sid, since = 0) => _json(`/api/sessions/${encodeURIComponent(sid)}/events?since=${since}`),
  answer: (sid, answer) =>
    _json(`/api/sessions/${encodeURIComponent(sid)}/answer`, {
      method: 'POST', body: JSON.stringify({ answer }),
    }),
  evidence: (sid) => _json(`/api/sessions/${encodeURIComponent(sid)}/evidence`),
  graph: (sid) => _json(`/api/sessions/${encodeURIComponent(sid)}/graph`),
  plan: (sid) => _json(`/api/sessions/${encodeURIComponent(sid)}/plan`),
  planById: (pid) => _json(`/api/plans/${encodeURIComponent(pid)}`),
  planDecision: (pid, decision, autopilot) =>
    _json(`/api/plans/${encodeURIComponent(pid)}/decision`, {
      method: 'POST', body: JSON.stringify({ decision, autopilot: autopilot ?? null }),
    }),
  planStepDecision: (pid, index, decision) =>
    _json(`/api/plans/${encodeURIComponent(pid)}/steps/${index}/decision`, {
      method: 'POST', body: JSON.stringify({ decision }),
    }),
  planRestart: (pid) =>
    _json(`/api/plans/${encodeURIComponent(pid)}/restart`, { method: 'POST' }),
  rederive: (sid) =>
    _json(`/api/sessions/${encodeURIComponent(sid)}/graph/rederive`, {
      method: 'POST', body: JSON.stringify({}),
    }),
  // WP-10 F1-26: the former GET `report(sid, fmt)` wrapper was dead (no route, no
  // callers). Report creation is POST-only via generateReport; downloads use
  // reportDownload(name) against the report inventory.
  generateReport: (sid, fmt = 'pdf') =>
    _json(`/api/sessions/${encodeURIComponent(sid)}/report?fmt=${fmt}`, { method: 'POST' }),
  reportDownload: (name) => `/api/reports/${encodeURIComponent(name)}`,
  assistant: (message) =>
    _json(`/api/assistant?message=${encodeURIComponent(message)}`),
  // CR4-B participants (flag-gated server-side; 404 when FEATURE_AGENTS is off).
  participants: () => _json('/api/participants'),
  delegate: (pid, session_id, message, capability = '') =>
    _json(`/api/participants/${encodeURIComponent(pid)}/delegate`, {
      method: 'POST', body: JSON.stringify({ session_id, message, capability }),
    }),
  // Local Agents (flag-gated; /api/agents* 404 when FEATURE_AGENTS is off). Enrollment,
  // listing and revocation require organization admin. Job history is org/owner scoped.
  agents: () => _json('/api/agents'),
  registerAgent: (body) =>
    _json('/api/agents/register', { method: 'POST', body: JSON.stringify(body) }),
  revokeAgent: (agentId) =>
    _json(`/api/agents/${encodeURIComponent(agentId)}/revoke`, { method: 'POST' }),
  agentJobs: (agentId, limit = 100) =>
    _json(`/api/agents/${encodeURIComponent(agentId)}/jobs?limit=${limit}`),
  dispatchAgentJob: (agentId, body) =>
    _json(`/api/agents/${encodeURIComponent(agentId)}/jobs`, {
      method: 'POST', body: JSON.stringify(body),
    }),
  sessionAgentJobs: (sid) => _json(`/api/sessions/${encodeURIComponent(sid)}/agent-jobs`),
  // Intelligence (flag-gated; /api/intel* 404 when FEATURE_CTI is off). Search/detail/
  // session read the local feed cache only; refresh is the sole network path.
  intelSearch: (q = '', limit = 50) =>
    _json(`/api/intel/search?q=${encodeURIComponent(q)}&limit=${limit}`),
  intelIndicator: (cve, sid = '') =>
    _json(`/api/intel/indicators/${encodeURIComponent(cve)}` +
      (sid ? `?sid=${encodeURIComponent(sid)}` : '')),
  sessionIntel: (sid) => _json(`/api/sessions/${encodeURIComponent(sid)}/intel`),
  intelRefresh: (products = []) =>
    _json('/api/intel/refresh', { method: 'POST', body: JSON.stringify({ products }) }),
  // Mission 5: in-product tenancy administration. Every call is authorized by the
  // server-resolved identity/org; no client org/role claim is accepted.
  adminOverview: (tenantId = '') => _json('/api/admin/overview' +
    (tenantId ? `?tenant_id=${encodeURIComponent(tenantId)}` : '')),
  adminCreateOrganization: (body) => _json('/api/admin/organizations', {
    method: 'POST', body: JSON.stringify(body),
  }),
  adminCreateTenant: (displayName) => _json('/api/admin/tenants', {
    method: 'POST', body: JSON.stringify({ display_name: displayName }),
  }),
  adminTenantStatus: (tenantId, action) => _json(
    `/api/admin/tenants/${encodeURIComponent(tenantId)}/${action}`,
    { method: 'POST', body: JSON.stringify({}) }),
  adminTenantMembers: (tenantId) =>
    _json(`/api/admin/tenants/${encodeURIComponent(tenantId)}/members`),
  adminCreateMember: (body) => _json('/api/admin/members', {
    method: 'POST', body: JSON.stringify(body),
  }),
  adminChangeMemberRole: (membershipId, role) => _json(
    `/api/admin/members/${encodeURIComponent(membershipId)}`,
    { method: 'PATCH', body: JSON.stringify({ role }) }),
  adminDisableMember: (membershipId) => _json(
    `/api/admin/members/${encodeURIComponent(membershipId)}/disable`,
    { method: 'POST', body: JSON.stringify({}) }),
  adminReactivateMember: (membershipId) => _json(
    `/api/admin/members/${encodeURIComponent(membershipId)}/reactivate`,
    { method: 'POST', body: JSON.stringify({}) }),
  adminAssignMemberTenant: (membershipId, tenantId) => _json(
    `/api/admin/members/${encodeURIComponent(membershipId)}/tenant`,
    { method: 'POST', body: JSON.stringify({ tenant_id: tenantId || null }) }),
  adminRoleCheck: () => _json('/api/admin/role-check'),
  adminValidateOnboarding: () => _json('/api/admin/onboarding/validate'),
  adminAudit: (limit = 100) => _json(`/api/admin/audit?limit=${limit}`),
};
