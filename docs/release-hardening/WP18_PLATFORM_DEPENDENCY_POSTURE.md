# WP-18 — Platform, dependency and capability-claim posture (DOC-ONLY)

Status: **documentation pass only**. No lockfile, hash file, dependency manifest, or
provider binary was created, modified, verified, or provisioned in this stage. Those actions
are recorded as `AUTH REQUIRED` below. AEGIS remains **Alpha**, **not production-ready** and
**not world-ready**; release acceptance is a separate, incomplete process. No Campaign 2 /
R6.2 requirement is treated as implemented.

## 1. Verified platform posture

Evidence: `WP18_platform_facts.out` in the stage evidence directory (capture from the project
virtual environment).

| Fact | Verified value |
|---|---|
| OS | Windows 11 (10.0.26300), AMD64 |
| Python implementation / version | CPython **3.12.10** |
| Environment | Project-local venv (`<AEGIS_ROOT>\.venv`) |
| Interpreter | `<AEGIS_ROOT>\.venv\Scripts\python.exe` |

Supported posture statement: the validated development and test baseline for this stage is
**Windows (AMD64) with CPython 3.12.10 in the project virtual environment**. This is a
statement about the environment actually exercised — **not** a claim of universal platform compatibility, and not a claim that Linux, macOS, other CPU architectures, or other Python minor versions are supported. Deployment on any other platform requires its own verification
and its own platform-specific lock/hash artifact (§4).

## 2. Capability matrix by deployment profile

Source of truth: `config/settings.py` flags and `/api/health` (see `aegis/web/server.py`).
The health endpoint returns `ok: true` plus a `features` object; it is public by design
(F1-09 decision), as are `/api/health/dependencies` and `/api/metrics`. `/api/metrics/client`
ignores any client-supplied `session_id`.

| Capability / flag | Default in this posture | Notes |
|---|---|---|
| Auth enforcement (`AUTH_ENFORCEMENT`) | ON in production | Derived from `AUTH` or `AEGIS_ENV=production`; unsafe production posture refuses to start. |
| SSE (`AEGIS_FEATURE_SSE`) | ON | `/api/sessions/{sid}/events/stream` 404s when off; the workspace then uses the REST polling fallback. |
| Workspace UI (`AEGIS_FEATURE_WORKSPACE`) | ON | Legacy `index.html` keeps its independent transport path. |
| Investigate / proof / visual / cases / engagement / report composition / report renderer | OFF unless `AEGIS_DEPLOYMENT_POSTURE=on` | Built and validated, but deliberately inactive in the default profile. |
| CTI / intelligence (`AEGIS_FEATURE_CTI`) | OFF | Backend feed paths are optional. |
| Plan / agents / remediate | OFF | Independent flags; no UI authorization is implied. |
| E2E control (`AEGIS_E2E_CONTROL`) | OFF | Production startup refuses `E2E_CONTROL=on`; `_debug_emit` is 404 in production regardless. |

Engine availability is a separate per-deployment fact and is **never** assurance:

| Engine | Status in this environment | Presentation rule |
|---|---|---|
| `ffuf` | Present (`tools/ffuf/ffuf.exe`) | Integrated; availability still probed at runtime. |
| `httpx` | PATH / environment dependent | Reports `unavailable` honestly when absent. |
| `nuclei` | **Absent here** | Integrated path only; bundled template corpus does not make it live. |
| `sqlmap` | **Absent here** | Graceful skip; never presented as a live capability. |
| `katana` | Not provisioned here | Backend/operator-only candidate; no UI route is claimed. |
| `gitleaks`, `osv`, `dnsx` | Backend/operator-only | UI package not authorized; do not label as user-facing features. |

A path on disk is not evidence of a runnable capability. Runtime availability, assurance and
certification remain three distinct columns; the certified-capability count is 0.

## 3. Runtime vs test dependency separation (documentation only)

`requirements.txt` currently pins a single validated matrix for CPython 3.12.10. For claim
hygiene, its entries are classified here without editing the file:

- **Runtime / service dependencies:** `requests`, `python-dotenv`, `PyYAML`, `python-docx`,
  `reportlab`, `openpyxl`, `fastapi`, `uvicorn[standard]`, `pydantic`, `starlette`,
  `matplotlib`, `httpx`.
- **Test-only dependencies:** `pytest`, `httpx` (TestClient transport; already required at
  runtime by the HTTP client, so it is listed once and marked dual-use).

This separation is documentation-level only. Splitting the file, changing pins, or adding
constraints would alter installation behaviour and is therefore `AUTH REQUIRED`; no such
change was made in this stage.

## 4. Platform-aware locking and hashing strategy (proposal — AUTH REQUIRED)

No lockfile or hash artifact exists or was touched in this stage. The proposed strategy is:

1. Name artifacts by the exact validated target, e.g.
   `constraints-windows-amd64-cpython-312.txt` and
   `sha256-windows-amd64-cpython-312.txt`, instead of one universal pair.
2. Generate hashes from the resolved wheel set inside that target's clean virtual
   environment; record interpreter version, platform tag and resolution timestamp.
3. Verify hashes against the matching platform artifact only. A mismatch on another
   platform is expected and must not be overridden with a universal hash.
4. Provision provider binaries per platform under an explicit authorization record;
   absence remains an honest `unavailable` state (§2).

**AUTH REQUIRED:** creating/modifying lockfiles, generating or verifying hashes, and
provisioning binaries. None of those operations was performed. F1-33 supply-chain hardening
therefore remains **proposed, not implemented**.

## 5. Legal and distribution posture

`LEGAL_REVIEW_REQUIRED` is recorded for provider header usage and the tool-candidate matrix.
Digest provenance status is unresolved. No legal, licensing, redistribution, or third-party
entitlement claim is made here; F1-36 remains gated on human legal and release sign-off. The
21-page report artifact cited in F1-37 remains explicitly a **demonstration sample**, not a
current product output guarantee.

## 6. Claim boundaries

- No universal platform compatibility claim.
- No claim that absent engines are available because an integration path exists.
- No claim that backend-only providers have a UI.
- No "production-ready" or "world-ready" statement.
- No Campaign 2 / R6.2 requirement folded into implementation-complete status.
- Historical status documents are treated as historical; re-baselining is a separate
  authorized documentation pass (BASE-018).
