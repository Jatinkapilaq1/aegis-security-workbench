<p align="center">
  <img src="assets/brand/aegis-logo.svg" alt="AEGIS — Evidence-First Security Workbench" width="280" />
</p>

<h1 align="center">Evidence first. Acted upon with intent.</h1>

<p align="center">
  <strong>Local-first cybersecurity assessment, evidence provenance, Sentinel alerting foundation, and integrity-verified reporting.</strong><br/>
  Current engineering classification: <strong>Classification C &middot; Level 1 Public Review Candidate</strong> (<code>v0.3.0.dev0</code>) &middot; License: <a href="LICENSE">Apache-2.0</a>
</p>

<p align="center">
  <a href="https://jatinkapilaq1.github.io/aegis-security-workbench/"><strong>Live Interactive Preview (Synthetic Data)</strong></a>
  &nbsp;&middot;&nbsp;
  <a href="assets/video/aegis-product-introduction.mp4"><strong>Watch 80s Product Introduction (MP4)</strong></a>
  &nbsp;&middot;&nbsp;
  <a href="docs/FEATURE_INVENTORY.md">Verified Feature Inventory</a>
  &nbsp;&middot;&nbsp;
  <a href="SECURITY.md">Security Policy</a>
</p>

---

## Product Overview

Security tools generate noisy alerts; AEGIS insists on **verifiable proof**. Scanner observations stay explicitly marked `unverified` unless an independent verification step establishes proof, quantitative risk estimates refuse to invent breach probabilities without verified findings (`confidence: not estimable`), and exported reports include coverage accounting and SHA-256 tamper checks.

- **Interactive Browser Preview (No Install):** Explore the [static GitHub Pages product showcase](https://jatinkapilaq1.github.io/aegis-security-workbench/) using clearly labelled synthetic data.
- **Proposal Video Overview:** [![Watch AEGIS Introduction Video](assets/video/aegis-product-thumbnail.png)](assets/video/aegis-product-introduction.mp4)
  *(See [video chapters & transcript](assets/video/VIDEO_DESCRIPTION.md) and synchronized [WebVTT captions](assets/video/aegis-product-introduction.vtt).)*

---

## Workspace Overview

![AEGIS Dark SOC Workspace Overview](docs/screenshots/desktop_landing_1440x900.png)

*Genuine desktop capture (`1440×900`) showing the obsidian/slate dark UI, honest offline AI reasoning notice, live readiness indicator, and fail-closed assessment starting flow.*

---

## Visual Feature Gallery

| View | Verified Capture | What It Demonstrates |
| :--- | :---: | :--- |
| **Workspace & Sentinel Alerts** | ![Workspace Sentinel View](docs/screenshots/desktop_workspace_sentinel_1440x900.png) | Lower workspace surface displaying live **System Status** pills (`HTTP client ready`, missing engine transparency, `storage writable`) alongside the **Sentinel & Operational Alerts** panel. |
| **Setup & Scanner Capabilities** | ![Setup Scanners View](docs/screenshots/desktop_setup_1440x900.png) | `/setup` reading `/api/health/dependencies` (`nuclei`, `httpx`, `ffuf`, `sqlmap`) to explain local resolution order without auto-downloading binaries. |
| **Core Runtime & Storage Cards** | ![Runtime Capabilities View](docs/screenshots/desktop_runtime_cards_1440x900.png) | `/setup` cards for local **Ollama LLM** configuration and writable **`AEGIS_DATA_DIR` persistence** without exposing secret values. |
| **Responsive Mobile Layout** | <img src="docs/screenshots/mobile_landing_390x844.png" alt="Mobile Workspace 390x844" width="220"/> <img src="docs/screenshots/mobile_setup_390x844.png" alt="Mobile Setup 390x844" width="220"/> | Mobile `390×844` responsive workspace & capability views verified with zero horizontal overflow and zero console errors. |

> **Honest Capture Note:** Populated **Findings**, **Evidence**, and **Reporting** runtime screens are not shown from a live target scan in this static showcase. Explore interactive walkthroughs of those workflows in the [Synthetic Browser Demo](https://jatinkapilaq1.github.io/aegis-security-workbench/#demo).

---

## Architecture & Workflow

```mermaid
flowchart LR
  UI["Dark SOC UI / CLI<br/>(aegis/web/static + main.py)"] --> API["FastAPI Server<br/>(web.py + aegis/web/server.py)"]
  API --> AUTH["Bearer Auth, RBAC<br/>&amp; Fail-Closed Tenancy"]
  AUTH --> GUARD["SSRF Allowlist &amp;<br/>Contained Process Guards"]
  GUARD --> ENG["Passive HTTP Posture<br/>+ Optional Scanners"]
  ENG --> LEDGER["Evidence &amp; Proof Ledger<br/>+ Hash-Chained Audit Log"]
  LEDGER --> SENTINEL["Sentinel Alert Ledger<br/>(alerts.jsonl + /api/alerts)"]
  LEDGER --> REP["PDF / Excel / Optional DOCX<br/>(SHA-256 Digest Verified)"]
  LEDGER --> LLM["Local Ollama / Offline<br/>Deterministic Fallback"]
```

Detailed source mapping lives in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`docs/FEATURE_INVENTORY.md`](docs/FEATURE_INVENTORY.md), and [`docs/security/containment_model.md`](docs/security/containment_model.md).

---

## What Is Implemented vs. Not Production-Qualified

### Implemented Today (Verified by Inspection & Bounded Tests)
- **Passive HTTP & Web Posture Engine (`aegis/intel/passive.py`):** Missing security headers, TLS/HTTPS redirects, CORS `*` + credentials (`CWE-942`), weak CSP (`unsafe-inline`, `unsafe-eval`, missing `frame-ancestors`), cookie security attributes (`__Host-`, `__Secure-`, `Secure`, `HttpOnly`, `SameSite`, redacted cookie values), `Cache-Control`, exposed API/diagnostic routes (`/openapi.json`, `/swagger.json`, `/actuator*`, `/metrics`, `.well-known/security.txt`), mixed scripts, and missing SRI.
- **Evidence & Proof Integrity (`aegis/intel/evidence.py`, `aegis/fabric/truth.py`):** Strict separation of raw observations vs verified proof; append-only hash-chained audit logs checked against external anchors (`/api/ready`).
- **Sentinel Alerting Foundation (`aegis/observability/alert.py`):** Deduplicated alert ledger (`alerts.jsonl`), `GET /api/alerts`, and RBAC-gated `POST /api/alerts/{alert_id}/ack`.
- **Reporting (`aegis/reporting/report.py`):** Generates **PDF** (ReportLab) and **Excel** (`.xlsx`) reports with SHA-256 download validation (`HTTP 409` on mismatch), coverage accounting, and false-positive notes. **Optional DOCX** (`python-docx`) is supported when runtime `lxml` ABI is healthy.
- **Application Security Controls (`aegis/security/`, `aegis/tenancy/`):** Bearer authentication, application-level RBAC, fail-closed tenancy checks (`tools/tenancy_admin.py`), RFC1918 SSRF target checks, subprocess argv/cwd validation, and pre-egress LLM secret redaction (`_scrub_outbound`).

### Not Yet Production-Qualified
- **OS-Level Confinement (`F2` OPEN, `H1` WITHHELD):** Application controls do not establish host firewall, AppLocker/WDAC, or VM kernel containment.
- **Independent Audit (`IND-01` UNVERIFIED):** No independent third-party security review has been performed.
- **External Scanners Unbundled & Unvalidated:** Clean checkouts do not bundle `nuclei`, `sqlmap`, or `ffuf`; those integrations remain unvalidated when binaries are absent.
- **Sentinel Alerting Scope:** External SIEM connectors, log shippers, and webhook sinks are not implemented yet.
- **Bounded Suite & Runtime Notes:** `22` bounded suites verified (`1,026 passed, 48 skipped, 0 failed` on prerelease Python `3.14.0a7`); full repository qualification is incomplete, and DOCX (`lxml`) / PDF raster (`fitz`) / `PIL.ImageFont` paths encounter C-extension ABI failures on prerelease `3.14.0a7`. Validated baseline runtime is **CPython 3.12.10** (Windows 11 AMD64).

---

## Technology Stack

- **Backend:** Python, FastAPI, Uvicorn, Pydantic
- **Frontend UI:** Vanilla ES Modules (`aegis/web/static/js/`), Tailwind CSS v4 (compiled locally), custom dark design tokens (`brand.css`), zero external CDNs
- **Reporting & Persistence:** ReportLab (PDF), OpenPyXL (`.xlsx`), SQLite tenancy store + append-only JSONL ledgers
- **AI Layer:** OpenAI-compatible local endpoint support (Ollama `llama3.2`) with deterministic offline fallback

---

## Installation & Developer Setup

Full step-by-step details: [`docs/operator/INSTALLATION.md`](docs/operator/INSTALLATION.md) · [`docs/operator/OPERATOR_RUNBOOK.md`](docs/operator/OPERATOR_RUNBOOK.md) · [`docs/release-hardening/WP18_PLATFORM_DEPENDENCY_POSTURE.md`](docs/release-hardening/WP18_PLATFORM_DEPENDENCY_POSTURE.md)

```bash
pip install -r requirements.txt
cp .env.example .env

# Run non-destructive diagnostics before starting
python web.py --check
python web.py --check-tenancy
python web.py --check-security

# Optional: bootstrap org tenancy before setting AEGIS_AUTH_ENFORCEMENT=1
python tools/tenancy_admin.py bootstrap --org-name "Default Org" --admin-key-env AEGIS_BOOTSTRAP_KEY

# Launch local workspace on http://127.0.0.1:8000
python web.py
```

### Key API Endpoints
- `GET /api/health` · `GET /api/ready` · `GET /api/health/dependencies`
- `GET /api/alerts` · `POST /api/alerts/{alert_id}/ack`
- `POST /api/sessions` · `GET /api/sessions/{sid}/events` · `POST /api/sessions/{sid}/report` · `GET /api/reports/{name}`

---

## Security Limitations & Responsible Testing

AEGIS is strictly for **authorized security assessment and defensive research** on systems you own or have explicit written authorization to test. See [`SECURITY.md`](SECURITY.md) for authorized-use boundaries, disclosure instructions, and threat-model constraints.

---

## Roadmap

- **Current (`v0.3.0.dev0` · Level 1):** Evidence-first passive posture, Sentinel JSONL alert foundation, PDF/Excel reports, application RBAC/tenancy, public showcase & synthetic preview.
- **Next:** Isolated VM validation for OS-level egress/write confinement (`F2`/`H1`), CPython 3.12+ full-suite CI qualification, and verified external scanner test harnesses.
- **Future:** External SIEM/webhook alert sinks, backup/restore RPO/RTO rehearsal, and independent security audit (`IND-01`).

---

## Contributing & Collaboration

Technical review, architecture critique, security boundary feedback, and PRs focused on containment, passive analyzers, or test reproducibility are welcome:
- Bug & stability reports: [.github/ISSUE_TEMPLATE/bug_report.md](.github/ISSUE_TEMPLATE/bug_report.md)
- Security & threat-model feedback: [.github/ISSUE_TEMPLATE/security_feedback.md](.github/ISSUE_TEMPLATE/security_feedback.md)
- Repository: https://github.com/Jatinkapilaq1/aegis-security-workbench

---

## License

Licensed under the [Apache License 2.0](LICENSE). Notice the legacy `Jatinkapilaq1/AEGIS` repository has been archived in favor of this canonical workbench repository.
