# AEGIS Operator Runbook

**Audience:** the person who runs AEGIS day to day — starts it, creates assessments,
reads evidence, dispatches Local Agents, produces reports, and responds when something
looks wrong.

**Companion documents:**
- `docs/operator/INSTALLATION.md` — install, first organization, feature flags, backup.
- `AEGIS_FINAL_RELEASE_STATUS_DECLARATION_20261118.md` — the official release status.
- `docs/release-hardening/RELEASE_BLOCKER_REGISTER.md` — known open items.

**Honesty contract:** every instruction below describes behaviour that exists in this
repository. Where a capability is feature-gated, the gate is named. Where a control is
OS-backed but not hardware-backed, it says so. Nothing here should be read as a
third-party security certification.

---

## 1. Start-of-day checklist

| Step | Command / action | Expected |
|---|---|---|
| 1 | `.\\.venv\\Scripts\\python.exe web.py --check` | Exit `0`; warnings about missing optional engines are fine |
| 2 | `.\\.venv\\Scripts\\python.exe web.py` | Server listening on `127.0.0.1:8000` |
| 3 | `GET /api/health` | `ok: true`, plus the feature flags you expect |
| 4 | `GET /api/health/dependencies` | `storage.writable: true`; `503` means storage is not writable — stop and fix before assessing |
| 5 | Open the workspace | Sign-in dialog if auth is enforced; dashboard if not |
| 6 | Confirm the correct organization | The workspace shows only sessions for your resolved organization |

If `/api/health/dependencies` reports an engine as unavailable, that engine's findings
will not appear. AEGIS reports the engine as unavailable rather than fabricating output.

---

## 2. The assessment lifecycle

AEGIS never starts an assessment without an explicit authorization confirmation from the
operator. The modal requires the target URL and a checked
"I confirm that I own this target or have authorization to assess it" box.

1. **Create** — `POST /api/sessions` with the target. The response is `{sid, target,
   reused}`. `reused: true` means an existing session for that target was rebound rather
   than duplicated.
2. **Bind** — the workspace binds the session; every subsequent read is session-scoped
   and owner+organization filtered.
3. **Run** — the assessment proceeds through stages. Live progress arrives on
   `GET /api/sessions/{sid}/events/stream` (SSE) or `GET /api/sessions/{sid}/events`
   (polling when `AEGIS_FEATURE_SSE=false`).
4. **Findings** — each finding carries its source engine, matched location and verbatim
   evidence. Findings are never asserted beyond what the engine observed.
5. **Evidence** — see §3.
6. **Report** — see §7.

**Gate responses.** When a stage needs a human decision, the session emits a prompt
frame and waits. An unanswered gate is "waiting on the user", not a stalled engine.

**Stop.** `POST /stop` cancels the running assessment for the bound session. It does not
delete recorded findings or evidence.

---

## 3. Reading evidence provenance

`GET /api/sessions/{sid}/evidence` returns the evidence index. Each record carries:

| Field | Meaning |
|---|---|
| `raw` | The verbatim captured payload. Never rewritten. |
| `provenance` | Source engine, session, and capture context. |
| `integrity` | `algorithm` + `digest` over `raw` (SHA-256). |
| `verification_state` | `unverified` / `verified` / `failed` / `unavailable`. Only a real completed verification run may move it. |
| `custody` | Append-only, hash-chained ledger of events (`captured`, `verification`, …). |
| `provenance_check` | **Server-computed** verdict for this read: `integrity_ok`, `custody_ok`, `custody_entries`, `latest_event/actor/at`, `algorithm`, `digest`. |

How to read it in the workspace:

- The **integrity badge** shows `integrity intact` only when the payload digest and the
  custody chain both verify on the server for this read.
- **`integrity MISMATCH`** is shown, never hidden. Treat it as an incident (§10).
- The **custody ledger** expands to show every hash-chained entry, actor and time.
- The **verification badge** shows the last real verification state. `unverified` is the
  honest default and is not an error.

The browser never re-hashes anything. If you ever suspect the UI, trust the API: the
`provenance_check` field is the authoritative verdict.

---

## 4. Intelligence (CTI) — `AEGIS_FEATURE_CTI`

Off by default. When on:

| Action | Endpoint | Notes |
|---|---|---|
| Search the local cache | `GET /api/intel/search?q=` | Reads only the local feed cache. No egress. |
| Indicator detail | `GET /api/intel/indicators/{cve}` | Cache only. |
| Enrich a session | `GET /api/sessions/{sid}/intel` | Cache only; enrichment is **not** a finding. |
| Force a feed refresh | `POST /api/intel/refresh` | **This is the only egress path.** Requires admin. |

Rules:

- Intelligence context is advisory. It is displayed with an explicit
  `never_a_finding` marker and is never folded into the findings register.
- If the cache is empty or stale, the UI says so. It does not present cached data as
  current.
- Only perform a refresh when you intend to make an outbound request to the configured
  feed sources. Record why you refreshed.

When the flag is off, `/api/intel*` returns `404` and the Intelligence destination is
hidden.

---

## 5. Local Agents — `AEGIS_FEATURE_AGENTS`

Off by default. When on, an organization admin can enroll a Local Agent and dispatch
narrow, signed jobs to it.

### 5.1 Enroll

1. Local Agents view → **Enroll agent** → give it a label and allowed capabilities.
2. The credential is shown **exactly once** (`credential_once: true`). Copy it now; it is
   never returned again.
3. Note the `secret_storage` banner:
   - `dpapi` → credentials are wrapped with Windows DPAPI (per-user or per-machine).
     **OS-backed, not hardware-backed** — any process in that account can decrypt.
   - `plaintext` → **not protected at rest.** Do not accept this on a production host;
     move to a platform with DPAPI or stop using agents.
4. Supported capabilities today: `net_probe` only. Anything else is rejected with `400`.

### 5.2 Run the agent

On the agent host:

```powershell
$env:AEGIS_AGENT_ID = "<agent_id>"
$env:AEGIS_AGENT_SECRET = "<credential shown once>"
python -m aegis.local_agent.runner --server http://<aegis-host>:8000 --interval 10
```

- `--once` polls a single time and exits (useful for a supervised test).
- The runner polls `GET /api/local-agent/jobs` with its HMAC credential, executes only
  jobs whose capability is allowed and whose target is authorized, and submits results
  to `POST /api/local-agent/results`.
- Output is one JSON object per poll. With `--once`, a credential rejection exits
  non-zero; in continuous mode the error is printed as JSON and the runner retries on the
  next interval.

### 5.3 Dispatch and inspect

1. In a bound assessment, **Dispatch job** sends one narrow job bound to that session and
   its authorized target. Requires `scan` permission.
2. Job history: `GET /api/agents/{agent_id}/jobs`. Admins see the organization's history
   for that agent; non-admin operators see only jobs they dispatched.
3. Cross-organization agent ids return `404` — existence is not disclosed.

### 5.4 Revoke

`POST /api/agents/{agent_id}/revoke` (org admin). Revoked agents can no longer poll or
submit. Revocation is in-process: with more than one worker, a revoked credential may
still be accepted by another worker until restart. Keep `AEGIS_WORKERS=1`.

---

## 6. Plan and remediation gates — `AEGIS_FEATURE_PLAN`, `AEGIS_FEATURE_REMEDIATE`

**Plans** (off by default). A plan proposes ordered steps; nothing executes until a human
decides.

| Action | Endpoint | Permission |
|---|---|---|
| Read a plan | `GET /api/plans/{plan_id}` or `GET /api/sessions/{sid}/plan` | `read` |
| Approve / reject / cancel | `POST /api/plans/{plan_id}/decision` | `scan` |
| Decide one step | `POST /api/plans/{plan_id}/steps/{index}/decision` | `scan` |
| Restart after a stop | `POST /api/plans/{plan_id}/restart` | `scan` |

- The decision endpoint records consent only. Execution always flows from the plan runner
  through the existing command path.
- Autopilot never survives a restart; a restart re-proposes and requires re-approval.
- Target-changing capabilities (`verify`, `fix`, `remediate`) are never auto-approved.

**Remediation** (off by default) hides the remediation participant entirely until the
flag is on. Verification and remediation certificates only move to a completed state on a
real verification run.

---

## 7. Reports

| Action | Endpoint |
|---|---|
| Generate | `POST /api/sessions/{sid}/report` |
| List | `GET /api/reports` |
| Download | `GET /api/reports/{name}` |
| Render PDF | `GET /api/sessions/{sid}/report.pdf` |
| Composed model | `GET /api/sessions/{sid}/report-composition` |

Reports are deterministic derivations of the recorded assessment. **A human must review
a report before delivery** — automated PDF QA proves rendering integrity, not analytical
correctness.

---

## 8. Troubleshooting

| Symptom | Meaning | Action |
|---|---|---|
| `401` | No valid credential | Sign in again (key → HttpOnly cookie). Check the key is still in `api_keys` / `AEGIS_API_KEYS`. |
| `401` with "no active membership" | Authenticated but no organization membership | Provision with `tools/tenancy_admin.py` (see INSTALLATION §4). |
| `403` | Authenticated and in an org, but missing RBAC permission or org role | Check the `roles` map in the secrets file; org admin needs both RBAC `admin` and membership role `admin`. |
| `403` CSRF | Cookie-authenticated unsafe request without `X-AEGIS-CSRF` | The browser client sends it automatically; a scripted client must send it. |
| `404` on `/api/intel*` or `/api/agents*` | The feature flag is off | Enable `AEGIS_FEATURE_CTI` / `AEGIS_FEATURE_AGENTS`. |
| `404` on a session | Not yours, wrong organization, or genuinely missing | AEGIS does not distinguish "exists but not yours" from "missing". |
| `503` on `/api/health/dependencies` | Storage not writable | Fix permissions/disk before assessing. |
| SSE stream idle | An unanswered gate, not a stall | Answer the prompt. |
| Agent gets `401` | Revoked, or wrong credential | Re-enroll; the old credential cannot be recovered. |
| Agent job never offered | Expired, or target not authorized | Dispatch again; check `AEGIS_ALLOWED_TARGETS`. |

---

## 9. Key rotation and access revocation

1. Add the new key to `api_keys` in the secrets file (or `AEGIS_API_KEYS`).
2. Remove the old key. Browser sessions derived from it stop validating at the next
   refresh; API clients fail with `401`.
3. Grant the new key's fingerprint the same RBAC role and add a membership:

```powershell
.\\.venv\\Scripts\\python.exe tools\\tenancy_admin.py fingerprint --key-env AEGIS_NEW_KEY
.\\.venv\\Scripts\\python.exe tools\\tenancy_admin.py member-add --org-id <id> --key-env AEGIS_NEW_KEY --role operator
```

4. Disable the old membership: `tools/tenancy_admin.py member-disable --membership-id <id>`.

To remove a person entirely: disable their membership **and** remove their key. Disabling
the membership alone leaves the key able to authenticate but with no organization — it
fails closed at the org-resolution step.

AEGIS never writes the secrets file and never persists raw keys. The tenancy database
stores only identity fingerprints.

---

## 10. Backup, restore, and incident response

### Backup

```powershell
.\\.venv\\Scripts\\python.exe tools\\backup.py backup --keep 5
```

Back up sessions, artifacts, reports **and** `tenancy.db` together. A restore that mixes
snapshots from different times can orphan evidence references. The single-writer lock
(`<DATA_DIR>/.writer`) refuses a backup while the server is writing; stop the server for
a filesystem-level copy.

### Restore

```powershell
.\\.venv\\Scripts\\python.exe tools\\backup.py restore <snapshot>
```

Stop the server first. AEGIS has no destructive migration and never deletes user data
automatically.

### Incident: evidence integrity mismatch

1. **Stop** treating the affected findings as reliable.
2. Capture `GET /api/sessions/{sid}/evidence` for the session — the
   `provenance_check` verdicts are the record.
3. Preserve the data directory (snapshot, do not edit) before any further action.
4. Identify the last custody entry and actor in the ledger.
5. Escalate per your organization's incident process. AEGIS does not "repair" evidence:
   a mismatch is a fact to report, not a state to reset.
6. Restore from a known-good snapshot only if you can prove the snapshot predates the
   tampering.

### Incident: suspected credential compromise

1. Revoke the affected agent (`POST /api/agents/{id}/revoke`) or disable the membership.
2. Remove the key from the secrets file.
3. Review `/api/sessions` and `/api/reports` for activity you did not authorize.
4. Re-enroll/re-provision with new credentials. Old credentials are not recoverable.

---

## 11. What AEGIS is not

- Not a third-party-audited or certified product.
- Not hardware-backed secret storage. DPAPI is OS-backed and bound to a Windows account.
- Not multi-worker safe. `AEGIS_WORKERS > 1` is refused in production.
- Not a replacement for a human reviewer of reports.
- Not a source of exploitability claims beyond what engines observed and evidence
  supports.
