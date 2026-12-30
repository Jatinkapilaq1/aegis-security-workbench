# AEGIS Installation Guide

**Scope:** install, configure, authenticate into, and start AEGIS on a single host.
**Validated platform:** Windows 11 with Python 3.12.10 (the project virtual environment).
Linux/macOS are expected to work but are not part of the validated matrix; external
engine binaries and the Local Agent secret backend differ per platform (see
[Security posture and limitations](#security-posture-and-limitations)).

This guide describes the product as it exists in the repository. It does not claim a
production/cloud deployment, external security certification, or hardware-backed secret
storage.

---

## 1. Prerequisites

| Requirement | Notes |
|---|---|
| Python 3.12 | The validated interpreter is `3.12.10`. Newer alpha interpreters can break native dependencies (for example `lxml`). |
| A virtual environment | Keep product dependencies out of the system interpreter. |
| `pip install -r requirements.txt` | Pinned dependency set used by the test suite. |
| Optional scanner binaries | `httpx`, `ffuf`, `sqlmap`, `gitleaks`, `nuclei`, `katana`, `dnsx`, `osv-scanner`. Missing engines are reported as unavailable; the product still starts. |
| Optional LLM endpoint | Any OpenAI-compatible `/chat/completions` provider (local Ollama by default). Without one, scanning/findings/reporting still work; AI conversation is unavailable. |

Engine binaries are resolved in this order: explicit `AEGIS_<TOOL>_BIN` override, then
`PATH`, then the project-bundled `tools/` directory, then the virtual environment.
Overrides: `AEGIS_NUCLEI_BIN`, `AEGIS_HTTPX_BIN`, `AEGIS_FFUF_BIN`,
`AEGIS_SQLMAP_BIN`, `AEGIS_GITLEAKS_BIN`, `AEGIS_KATANA_BIN`, `AEGIS_DNSX_BIN`,
`AEGIS_OSV_SCANNER_BIN`.

---

## 2. Install

```powershell
cd <AEGIS_ROOT>
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
```

Edit `.env` for your environment. The minimum useful configuration is the LLM block
(optional) and, for anything beyond a single trusted local user, the authentication
block below.

Verify the environment without starting the server:

```powershell
.\.venv\Scripts\python.exe web.py --check
```

The diagnostic reports missing Python packages, LLM reachability, and engine
availability. Exit code `0` means the server can start; warnings about a missing
optional engine or an unreachable LLM are not fatal.

---

## 3. Start

```powershell
.\.venv\Scripts\python.exe web.py
```

Defaults: `http://127.0.0.1:8000`. Override with `AEGIS_BIND_HOST` and
`AEGIS_BIND_PORT`.

Production refuses `AEGIS_WORKERS > 1` because revocation and some coordination state
are in-process. Keep one worker unless you have independently validated multi-worker
behaviour.

Health endpoints:

| Endpoint | Meaning |
|---|---|
| `GET /api/health` | Process liveness plus feature flags and LLM configuration. |
| `GET /api/health/dependencies` | Storage writability, LLM reachability, engine availability. Returns `503` only when storage is not writable. |

---

## 4. Authentication and the first organization

Authentication is off only in the development default. It is **forced on** when
`AEGIS_ENV=production`. Enable it explicitly anywhere else with `AEGIS_AUTH=true`.

```dotenv
AEGIS_ENV=production
AEGIS_API_KEYS=<long-random-key-1>,<long-random-key-2>
# Optional: operator-managed secrets file for hot rotation and RBAC roles
AEGIS_SECRETS_FILE=<AEGIS_ROOT>\secrets\aegis-secrets.json
```

Under enforcement every protected request resolves exactly one **active organization
membership** from the authenticated identity. A fresh install has none, so the first
request fails closed with "no active membership". Provision the first organization with
the operator CLI (it writes only the tenancy database you point it at):

```powershell
# 1. Create the organization (prints the org_id)
.\.venv\Scripts\python.exe tools\tenancy_admin.py org-create --name "Acme Security"

# 2. Export the operator key and add the first membership.
#    The key is read from the environment, never from the command line.
$env:AEGIS_OPERATOR_KEY = "<the same key configured in AEGIS_API_KEYS>"
.\.venv\Scripts\python.exe tools\tenancy_admin.py member-add `
  --org-id <org_id> --key-env AEGIS_OPERATOR_KEY --role admin
```

`member-add` prints the identity fingerprint. Grant the matching RBAC role in the
secrets file (RBAC defaults to *viewer* for unlisted keys):

```json
{
  "api_keys": ["<long-random-key-1>", "<long-random-key-2>"],
  "roles": {
    "<fingerprint printed by member-add>": "admin"
  }
}
```

RBAC roles are `viewer` (`read`), `operator` (`read`, `scan`, `report`), and `admin`
(all, including organization administration). Organization administration additionally
requires the tenancy membership role to be `admin`, so both must agree.

Inspect or revoke access:

```powershell
.\.venv\Scripts\python.exe tools\tenancy_admin.py show
.\.venv\Scripts\python.exe tools\tenancy_admin.py member-disable --membership-id <id>
.\.venv\Scripts\python.exe tools\tenancy_admin.py org-disable --org-id <id>
```

To rotate a key, remove it from `api_keys` (or the environment) and add the new key;
outstanding browser sessions derived from the removed key stop validating. AEGIS never
writes the secrets file and never persists raw keys.

### Browser sign-in

Open the workspace. When authentication is enforced and no valid session cookie is
present, AEGIS shows a **Sign in to AEGIS** dialog. The API key is exchanged once for a
short-lived `HttpOnly`, `SameSite` cookie plus a CSRF token held in memory. The key is
not written to `localStorage` or `sessionStorage`. Cookie-authenticated unsafe requests
must send `X-AEGIS-CSRF`; the browser client does this automatically.

---

## 5. Feature flags

Flags are read from the environment (or `.env`). Off is the safe default for every
surface that performs network egress or changes targets.

| Variable | Default | Enables |
|---|---|---|
| `AEGIS_FEATURE_SSE` | `true` | Server-sent event streaming. Off falls back to polling. |
| `AEGIS_FEATURE_WORKSPACE` | `true` | The workspace UI. Off serves the legacy dashboard. |
| `AEGIS_FEATURE_INVESTIGATE` | deployment posture (`false`) | Evidence index, attack graph, re-derive. |
| `AEGIS_FEATURE_CTI` | `false` | Intelligence search/detail and feed refresh. |
| `AEGIS_FEATURE_PLAN` | `false` | Plan proposal/decision workflow. |
| `AEGIS_FEATURE_AGENTS` | `false` | Local Agent enrollment, signed jobs, participants. |
| `AEGIS_FEATURE_REMEDIATE` | `false` | Remediation board and certificate. |
| `AEGIS_FEATURE_PROOF` | deployment posture | Proof ledger. |
| `AEGIS_FEATURE_VISUAL` | deployment posture | Visual evidence index. |
| `AEGIS_FEATURE_CASES` | deployment posture | Case-file read API. |
| `AEGIS_FEATURE_ENGAGEMENT` | deployment posture | Engagement intelligence read API. |
| `AEGIS_FEATURE_REPORT_COMPOSITION` | deployment posture | Composed report model. |
| `AEGIS_FEATURE_REPORT_RENDERER` | deployment posture | Premium PDF renderer. |
| `AEGIS_DEPLOYMENT_POSTURE` | `false` | Default for the posture-derived flags above. |

When a flag is off, its routes return `404` and its UI destination is hidden or shows
an honest "not enabled on this deployment" gate. Turning a flag off does not disable
the core assessment, findings, evidence or report path.

### Target authorization

```dotenv
AEGIS_ALLOW_AUTHORIZED_TARGETS_ONLY=true
AEGIS_ALLOWED_TARGETS=example.com,127.0.0.1
AEGIS_ALLOWED_PORTS=80,443
```

`AEGIS_ENV=production` forces target enforcement. The workspace still requires the
operator to confirm authorization before an assessment starts.

---

## 6. Data locations and backup

| Path | Contents |
|---|---|
| `<AEGIS_DATA_DIR>/sessions` | Session snapshots (findings, evidence, graph, thread). |
| `<AEGIS_DATA_DIR>/artifacts` | Versioned artifact manifests and payloads. |
| `<AEGIS_DATA_DIR>/reports` | Generated report files. |
| `<AEGIS_DATA_DIR>/tenancy.db` | Organizations, memberships, layered preferences. |
| `data/feeds_cache` | Cached CISA-KEV/NVD feed responses. |
| `data/source_scans` | Source-scan working data. |

Set `AEGIS_DATA_DIR` to relocate sessions/artifacts/reports for per-instance isolation.
Back up the whole data directory plus `tenancy.db` together; a restore that mixes
snapshots from different times can orphan evidence references. Stop the server before a
filesystem-level copy, or use `tools/backup.py`.

---

## 7. Security posture and limitations

Read this before treating an installation as production-grade.

- **Agent secrets at rest:** on Windows the Local Agent registry wraps HMAC credentials
  with per-user DPAPI (`AEGIS_AGENT_SECRET_BACKEND=dpapi`, scope `user` or `machine`).
  This is OS-backed, **not hardware-backed**: any process running as that account can
  request decryption. There is **no KMS/HSM provider** in this release; do not describe
  the backend as hardware-backed. On platforms without DPAPI the backend falls back to
  plaintext, emits a visible warning, and reports `protected: false` through
  `GET /api/agents` and the Local Agents view. The plaintext backend is **refused at
  startup in production** (`AEGIS_ENV=production`), whether requested explicitly or
  reached as a fallback; a local development install still starts.
- **Single worker:** browser-session logout revocation and several coordination
  structures are in-process. `AEGIS_WORKERS > 1` is refused in production, so there is
  no cross-host revocation claim. Browser cookies carry a key-set rotation fingerprint
  and are invalidated when API keys rotate, including when
  `AEGIS_BROWSER_SESSION_SECRET` is set explicitly.
- **Production posture is fail-closed (WP-01):** `AEGIS_ENV=production` forces
  `AEGIS_AUTH`, `AEGIS_RBAC`, `AEGIS_RATE_LIMIT`,
  `AEGIS_ALLOW_AUTHORIZED_TARGETS_ONLY` and `AEGIS_EXECUTION_ISOLATION` on, and startup
  refuses to bind when the effective profile is unsafe. `python web.py --check` exits
  non-zero for an unsafe production profile. The exact mandatory values are in
  `.env.example` ("Production posture"). Development/demo behavior is unchanged.
  Specifically:
  - `AEGIS_EXECUTION_ISOLATION=on` is asserted at startup (F1-06) — the startup banner
    alone is not enforcement.
  - A non-loopback bind (`AEGIS_BIND_HOST` other than `127.0.0.1`/`localhost`/`::1`)
    is allowed only with the complete mandatory control profile (F1-02).
  - A static API key set (`AEGIS_API_KEYS`) is required; an empty set under enforcement
    fails closed. Roles come only from the secrets file: `viewer` → `read`,
    `operator` → `read,scan,report`, `admin` → `read,scan,report,admin`. No roles or
    permissions were added by the remediation work.
  - **Direct-connect is a supported deployment.** Leave `AEGIS_TARGET_PROXY` unset;
    absence of a proxy is not a startup failure and the runtime uses native DNS pinning
    and validation. An explicitly configured proxy is refused as a misconfiguration.
- **E2E control channel is development-only (WP-02):** `AEGIS_E2E_CONTROL` is refused at
  startup in production, and `POST /api/sessions/{sid}/_debug_emit` returns `404` in
  production regardless of the flag (valid admin auth does not change this). The
  channel remains available in development for the E2E journeys; the ownership (404)
  and RBAC admin (403) boundaries are unchanged.
- **Public health/metrics endpoints (F1-09):** `/api/health`,
  `/api/health/dependencies`, `/api/metrics` and `/api/metrics/client` are
  public-by-design and contain no secrets; `/api/metrics/client` ignores any
  client-supplied `session_id`.
- **Execution control limitations (BASE-010):** pause, resume and retry are honest stubs,
  not implemented lifecycle controls. The assistant will say so explicitly rather than
  imply an assessment can be paused and resumed later. What *is* supported is a
  cooperative stop at the next stage/checkpoint: the running assessment is cancelled,
  partial findings and the conversation thread are preserved, and no remote activity is
  claimed to stop instantly. A stopped execution is retained as history only — to assess
  the target again, start a fresh `/scan` on the same session. Do not rely on AEGIS to
  suspend, resume or retry an in-flight scan across processes or hosts.
- **Provider process cleanup (F1-15):** the Job Object is created before the provider
  child is spawned, the child is assigned with kill-on-close, descendants inherit job
  membership, the handle is closed on every exit path, and termination happens on
  cancel/timeout/output-limit/exception (with a double-termination guard) followed by a
  bounded wait for the root to exit. On Windows the job is backed by `taskkill /T /F`
  as a fallback; on non-Windows platforms the documented fallback is a POSIX
  process-group signal (`killpg`). Only the Windows Job Object path is exercised by the
  captured local evidence; no cross-platform guarantee is claimed. Where the OS refuses
  the required API, cleanup is best-effort and an unconfirmed root is surfaced as an
  orphan rather than silently reported as clean.
- **No external security certification:** the route/authorization matrix and the test
  suite are engineering evidence, not a third-party audit.
- **Not a pentester replacement:** findings originate from configured engines and
  captured evidence; AEGIS preserves uncertainty rather than asserting exploitability.
- **Human review of reports:** generated reports are deterministic derivations of the
  recorded assessment, but a human must still review a report before delivery.

---

## 8. Uninstall / clean reinstall

Stop the server, then remove the virtual environment and the data directory you created
for this instance. Do **not** delete a data directory that contains assessments you
still need. AEGIS has no destructive migration step and never deletes user data
automatically.
