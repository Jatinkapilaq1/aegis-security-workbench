// auth.js - P3-01 browser authentication bootstrap.
//
// The backend authorization model is unchanged: every API call is still authorized by the
// server-resolved identity. This module only lets the browser present that identity
// securely. The operator submits an API key once; the server verifies it and sets a
// short-lived HttpOnly SameSite cookie plus a CSRF token. The key is never written to
// localStorage/sessionStorage or retained after the exchange - only the CSRF token is
// kept, in memory (api.js).
//
// When authentication is not enforced (development default) nothing is rendered and the
// workspace behaves exactly as before.
import { api, setCsrf } from './api.js';

let _mounted = false;

function _styles() {
  if (document.getElementById('aegis-auth-style')) return;
  const style = document.createElement('style');
  style.id = 'aegis-auth-style';
  style.textContent = `
.auth-overlay{position:fixed;inset:0;background:rgba(8,12,20,.72);display:flex;
  align-items:center;justify-content:center;z-index:1000;padding:1rem}
.auth-card{background:var(--surface,#111827);color:var(--text,#e5e7eb);
  border:1px solid var(--border,#263041);border-radius:12px;max-width:26rem;width:100%;
  padding:1.5rem;box-shadow:0 18px 48px rgba(0,0,0,.45)}
.auth-card h2{margin:0 0 .35rem;font-size:1.1rem}
.auth-card p{margin:0 0 1rem;font-size:.85rem;line-height:1.4;color:var(--muted,#9ca3af)}
.auth-card label{display:block;font-size:.75rem;text-transform:uppercase;
  letter-spacing:.04em;color:var(--muted,#9ca3af);margin-bottom:.35rem}
.auth-card input{width:100%;box-sizing:border-box;padding:.6rem .7rem;border-radius:8px;
  border:1px solid var(--border,#374151);background:var(--input,#0b1220);color:inherit;
  font:inherit}
.auth-card input:focus-visible{outline:2px solid var(--accent,#38bdf8);outline-offset:1px}
.auth-card button{margin-top:.9rem;width:100%;padding:.6rem .8rem;border-radius:8px;
  border:0;background:var(--accent,#2563eb);color:#fff;font:inherit;font-weight:600;
  cursor:pointer}
.auth-card button[disabled]{opacity:.6;cursor:progress}
.auth-error{margin-top:.75rem;font-size:.82rem;color:#fca5a5}
.auth-account{display:flex;align-items:center;gap:.5rem;font-size:.78rem;
  color:var(--muted,#9ca3af)}
.auth-account button{background:transparent;border:1px solid var(--border,#374151);
  color:inherit;border-radius:6px;padding:.2rem .5rem;font:inherit;cursor:pointer}
`;
  document.head.appendChild(style);
}

function _loginOverlay() {
  _styles();
  const overlay = document.createElement('div');
  overlay.className = 'auth-overlay';
  overlay.setAttribute('role', 'dialog');
  overlay.setAttribute('aria-modal', 'true');
  overlay.setAttribute('aria-labelledby', 'auth-title');
  overlay.innerHTML = `
    <form class="auth-card" novalidate>
      <h2 id="auth-title">Sign in to AEGIS</h2>
      <p>Authentication is enforced on this deployment. Enter your API key once; it is
         exchanged for a short-lived secure session and is never stored in this browser.</p>
      <label for="auth-key">API key</label>
      <input id="auth-key" name="api_key" type="password" autocomplete="off"
             spellcheck="false" required aria-describedby="auth-error" />
      <button type="submit">Sign in</button>
      <div class="auth-error" id="auth-error" role="alert"></div>
    </form>`;
  const form = overlay.querySelector('form');
  const input = overlay.querySelector('#auth-key');
  const button = overlay.querySelector('button');
  const error = overlay.querySelector('#auth-error');
  document.body.appendChild(overlay);
  input.focus();

  return new Promise((resolve) => {
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      const key = input.value.trim();
      if (!key) { error.textContent = 'Enter your API key.'; input.focus(); return; }
      button.disabled = true;
      error.textContent = '';
      try {
        const issued = await api.login(key);
        setCsrf(issued.csrf || '');
        // Resolve organization/membership through the normal protected status route.
        const status = await api.authStatus();
        if (!status.authenticated) throw new Error('Session was not established.');
        input.value = '';
        overlay.remove();
        _mountAccount(status);
        resolve(status);
      } catch (e) {
        setCsrf('');
        try { await api.logout(); } catch (ignored) { /* best effort */ }
        error.textContent = e && e.status === 401
          ? 'That API key was not accepted.'
          : (e && e.status === 403
            ? 'Your account has no unambiguous organization membership; contact an administrator.'
            : (e && e.message) || 'Sign in failed.');
        button.disabled = false;
        input.focus();
      }
    });
  });
}

function _mountAccount(status) {
  if (_mounted) return;
  const target = document.querySelector('.topbar-right');
  if (!target) return;
  _mounted = true;
  const box = document.createElement('div');
  box.className = 'auth-account';
  const label = document.createElement('span');
  const who = status.identity ? `key ${String(status.identity).slice(0, 8)}` : 'signed in';
  const org = status.org_id ? ` · org ${status.org_id}` : '';
  const role = status.role ? ` (${status.role})` : '';
  label.textContent = `${who}${org}${role}`;
  const out = document.createElement('button');
  out.type = 'button';
  out.textContent = 'Sign out';
  out.addEventListener('click', async () => {
    out.disabled = true;
    try { await api.logout(); } catch (e) { /* clearing still happens client-side */ }
    setCsrf('');
    window.location.reload();
  });
  box.appendChild(label);
  box.appendChild(out);
  target.appendChild(box);
}

/**
 * Ensure the workspace has a usable browser session.
 *
 * Resolves to the session status. When authentication is enforced and no valid cookie is
 * present, renders the sign-in dialog and resolves only after a successful exchange.
 */
export async function ensureAuthenticated() {
  let status;
  try {
    status = await api.authStatus();
  } catch (e) {
    if (e && e.status === 403) {
      // The cookie authenticated but tenancy resolution failed (ambiguous or disabled
      // membership). Show the dialog so the operator can retry or contact an admin.
      return _loginOverlay();
    }
    throw e;
  }
  if (!status.enforced) {
    setCsrf('');
    return status;
  }
  if (status.authenticated) {
    setCsrf(status.csrf || '');
    _mountAccount(status);
    return status;
  }
  return _loginOverlay();
}
