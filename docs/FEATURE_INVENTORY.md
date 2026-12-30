# AEGIS — Verified Capability & Maturity Inventory

**Snapshot Baseline:** `v0.3.0.dev0` (Public Review Candidate — Classification C / Level 1)  
**Source Verification Scope:** Inspected modules under `aegis/`, `web.py`, `tools/`, and bounded verification artifacts (`22` test suites: `1,074` collected/executed, `1,026` passed, `48` skipped on prerelease Python `3.14.0a7`).

---

## 1. Implemented and Demonstrated

| Capability Area | Verified Modules / Routes | Current Behavior |
| :--- | :--- | :--- |
| **Security Workspace & Setup UI** | `aegis/web/static/index.html`, `setup.html`, `css/brand.css`, `css/tailwind.css`, `js/dashboard.js`, `js/panels.js` | Dark obsidian/slate workspace (`#090b10`, `#0f1219`), electric blue/cyan accents (`#3b82f6`, `#22d3ee`), tabular metrics, offline `/setup` dependency transparency (`GET /api/health/dependencies`). Verified at `1440×900` and `390×844` with zero console errors. |
| **Passive HTTP & Web Posture Engine** | `aegis/intel/passive.py`, `aegis/intel/fingerprint.py` | Non-destructive inspection of security headers, TLS/HTTPS redirects, CORS `*` + credentials (`CWE-942`), weak CSP directives (`unsafe-inline`, `unsafe-eval`, missing `frame-ancestors`), cookie prefixes/flags (`__Host-`, `__Secure-`, `Secure`, `HttpOnly`, `SameSite`) with cookie value redaction, `Cache-Control`, exposed API/diagnostic endpoints (`/openapi.json`, `/swagger.json`, `/actuator*`, `/metrics`, `.well-known/security.txt`), mixed scripts, and missing SRI. |
| **Evidence & Proof Ledger** | `aegis/intel/evidence.py`, `aegis/intel/proof.py`, `aegis/fabric/truth.py`, `aegis/fabric/records.py` | Keeps unverified scanner observations separated from verified proof. Fails closed when proof prerequisites are absent. |
| **Zero-Fabrication Risk Model** | `aegis/reasoning/risk.py`, `aegis/reporting/report.py` | Withholds quantitative breach probabilities and dollar-loss estimates (`confidence: not estimable`) whenever findings remain unverified. Candidate control mappings explicitly disclaim compliance certification. |
| **Sentinel Alerting Foundation** | `aegis/observability/alert.py`, `GET /api/alerts`, `POST /api/alerts/{alert_id}/ack` | Durable JSONL alert ledger (`alerts.jsonl`), severity filtering, deduplication, and RBAC-gated operator acknowledgment. *(Foundational alerting — not a full SIEM.)* |
| **Hash-Chained Audit & Readiness** | `aegis/observability/audit.py`, `GET /api/ready`, `GET /api/health` | Append-only hash-chained audit ledger with external anchor checking (`verify_against_anchor`) and `AEGIS_DATA_DIR` writability probe. |
| **Application Auth, RBAC & Tenancy** | `aegis/web/auth.py`, `aegis/security/rbac.py`, `aegis/tenancy/`, `tools/tenancy_admin.py` | Bearer token auth, role-based access enforcement, fail-closed org/role checks when `AEGIS_AUTH_ENFORCEMENT=1`, and CLI bootstrap (`tenancy_admin.py`). |
| **Reporting (PDF & Excel)** | `aegis/reporting/report.py`, `aegis/rendering/pdf.py`, `GET /api/reports/{name}` | Deterministic **PDF** (ReportLab) and **Excel** (`.xlsx`, openpyxl) reports with SHA-256 verification on download (`HTTP 409` on mismatch), CWE/OWASP tags, coverage accounting, and false-positive notes. |
| **Local AI & Offline Fallback** | `aegis/reasoning/llm.py`, `aegis/observability/redact.py` | Pre-egress secret scrubbing (`_scrub_outbound`), configurable local Ollama (`llama3.2`), and deterministic offline fallback mode when no model is reachable. |
| **SSRF & Process Input Validation** | `aegis/security/targets.py`, `aegis/fabric/contained_exec.py`, `aegis/security/runtime_policy.py` | Application-layer target allowlisting, RFC1918 blocking rules, explicit executable resolution, cwd/argv controls, and spawn ledger accounting. |

---

## 2. Implemented but Bounded / Conditionally Available

| Capability Area | Constraint / Limitation |
| :--- | :--- |
| **External Active Scanners (`nuclei`, `sqlmap`, `ffuf`, `httpx`)** | Wrappers and path validation (`_resolve_tool`) are implemented (`aegis/intel/engines.py`), but binaries are **not bundled**. When absent, `/setup` marks them `needs attention` and active probes remain unvalidated on clean checkouts (`httpx` Python CLI was present during Gate 4 checks; `nuclei`, `sqlmap`, `ffuf` were absent). |
| **DOCX Report Export** | Optional `python-docx` path exists, but fails on prerelease Python `3.14.0a7` due to an `lxml` C-extension ABI mismatch (`etree.cp314-win_amd64.pyd`). Validated baseline is **CPython 3.12.10** (Windows 11 AMD64). |
| **OS-Level Containment (`F2` / `H1`)** | Application-layer path, target, and subprocess guards exist, **not** host/kernel sandboxing (`F2` OS egress/write confinement remains `OPEN`; `H1` AppLocker/WDAC/WFP host policy intentionally `WITHHELD`). |
| **Multi-Tenant Production Readiness** | Application-level tenancy checks are implemented, but unattended production multi-tenant deployment (`Production deployment` / `Backup and restore` rehearsal / `IND-01` independent audit) remains unverified/blocked. |
| **Test Suite Qualification** | `22` bounded suites verified (`1,026` passed, `48` skipped); full repository suite qualification is incomplete (excludes PyMuPDF/`fitz`, `python-docx` `lxml`, `PIL.ImageFont` on `3.14.0a7`, and unavailable scanner binaries). |

---

## 3. Planned / Conceptual

- **External SIEM Connectors & Webhook Sinks:** Exporting Sentinel JSONL alerts into external syslog/SIEM pipelines, Slack/PagerDuty/Jira webhooks, and federated SOC aggregators.
- **OS/VM-Enforced Execution Containment:** Isolated container/VM worker confinement and host firewall egress enforcement (`F2`/`H1` closure in a dedicated validation environment).
- **Independent Third-Party Security Review (`IND-01`):** External penetration test and cryptographic/tenancy audit prior to any production qualification claim.
- **Backup & Restore Rehearsal + Automated Scheduling:** End-to-end disaster-recovery RPO/RTO validation and unattended recurring assessment scheduling.
