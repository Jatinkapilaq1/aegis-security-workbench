# AEGIS — Evidence-First AI Security Operations & Assessment Workbench

**Current Release Status:** Internal Engineering / Public Review Candidate (**Classification C · Level 1**)

AEGIS is a local-first cybersecurity operations, passive/authorized assessment, evidence investigation, Sentinel alerting, and security reporting platform. It distinguishes verified proof from unverified scanner observations and avoids fabricating findings, compliance certifications, or risk numbers.

---

## Key Capabilities

- **Evidence-First Investigation & Findings Lifecycle:** Stores deterministic finding case files, proof ledgers, visual evidence metadata, and engagement summaries (`aegis/intel/`). Never auto-promotes unverified hypotheses to verified exploits.
- **Passive HTTP & Configuration Analysis (`aegis/intel/passive.py`):** Evaluates missing security headers, TLS/HTTPS redirect posture, CORS misconfigurations, weak CSP directives, cookie security attributes (`__Host-`, `__Secure-`, `Secure`, `HttpOnly`, `SameSite`), `Cache-Control` on cookie responses, exposed diagnostic/API schema endpoints (`/openapi.json`, `/swagger.json`, `/actuator*`, `/metrics`, `.well-known/security.txt`), mixed script references, and missing SRI attributes — tagged with CWE, OWASP mapping, confidence level, and false-positive notes.
- **Constrained External Engine Adapters:** Optional integration hooks for `httpx`, `ffuf`, `nuclei`, and `sqlmap` with strict executable path, argv, cwd, timeout, and target authorization validation. Binaries are **never** auto-downloaded; missing tools are reported honestly on `/setup` and `/api/health/dependencies` (when absent, those integrations are unvalidated).
- **Sentinel Alerting Foundation (`aegis/observability/alert.py`):** Early operational alerting foundation (not a complete SIEM) with a durable JSONL alert ledger (`alerts.jsonl`), `GET /api/alerts`, and RBAC-gated `POST /api/alerts/{alert_id}/ack` acknowledgment workflow. External SIEM connectors and webhook sinks are not yet implemented.
- **Security Controls & Provenance:** Bearer authentication, application-level RBAC and fail-closed organization tenancy checks (`tools/tenancy_admin.py` — production multi-tenant isolation remains unqualified), hash-chained audit ledger with external anchor verification (`verify_against_anchor`), SHA-256 report digest verification (`409` on mismatch), and pre-egress LLM secret scrubbing (`_scrub_outbound`).
- **Reporting Engine (`aegis/reporting/`):** Multi-format export supporting **PDF (via ReportLab), Excel (`.xlsx`), and optional DOCX** (when `python-docx` and `lxml` are functional in the active runtime; DOCX export is currently unverified on prerelease Python 3.14 alpha builds) with explicit engine coverage accounting, false-positive considerations, CWE/OWASP metadata, and recorded provenance.
- **Dark SOC Workspace UI (`aegis/web/static/`):** Obsidian/charcoal dark workspace styled with Tailwind CSS v4 + Figma-inspired typography and severity hierarchy, live Sentinel alert surface, capability status page (`/setup`), and XSS-hardened DOM rendering.

---

## Quick Start

### 1. Prerequisites
- **Platform Posture:** Validated baseline target runtime is **CPython 3.12.10** on Windows 11 (AMD64), as documented in [`docs/release-hardening/WP18_PLATFORM_DEPENDENCY_POSTURE.md`](docs/release-hardening/WP18_PLATFORM_DEPENDENCY_POSTURE.md). Also compatible with Python 3.11+ (`requirements.txt`; Python 3.14 alpha compatibility guard included in `web.py`).
- Optional: [Ollama](https://ollama.com) running locally for natural-language AI explanations (`ollama serve` + `ollama pull llama3.2`). When unreachable, AEGIS runs deterministically in offline fallback mode.
- Optional external scanners (must be installed manually by the operator if desired): `httpx`, `ffuf`, `nuclei`, `sqlmap`.

### 2. Installation & Configuration
```bash
pip install -r requirements.txt
cp .env.example .env
```

Set an isolated data directory if desired:
```bash
export AEGIS_DATA_DIR=./data
```

Run startup diagnostics before launching:
```bash
python web.py --check
python web.py --check-tenancy
python web.py --check-security
```

### 3. Bootstrap Production Tenancy (Required when `AEGIS_AUTH_ENFORCEMENT=1`)
```bash
python tools/tenancy_admin.py bootstrap --org-name "Default Org" --admin-key-env AEGIS_BOOTSTRAP_KEY
```

### 4. Launch Workspace
```bash
python web.py
```
Open `http://127.0.0.1:8000` in your browser, or visit `http://127.0.0.1:8000/setup` for live capability readiness diagnostics.

---

## API & Health Endpoints

- `GET /api/health` — Process liveness and enabled feature flags.
- `GET /api/ready` — Readiness probe verifying writable storage (`AEGIS_DATA_DIR`) and audit anchor agreement (`200` / `503`).
- `GET /api/health/dependencies` — Live capability status for storage, LLM, and external scanner binaries.
- `GET /api/alerts` & `POST /api/alerts/{alert_id}/ack` — Sentinel alert history (read RBAC) and operator acknowledgment (scan RBAC).
- `POST /api/sessions`, `GET /api/sessions/{sid}/events`, `POST /api/sessions/{sid}/report`, `GET /api/reports/{name}` — Authorized session lifecycle and integrity-verified report export.

---

## Known Limitations & Security Boundaries

1. **Classification C (Engineering / Review Candidate):** AEGIS enforces SSRF pinning, path confinement, RBAC, tenant isolation, and subprocess argument validation at the application layer. OS-level confinement (host firewall egress rules, container/VM sandboxing, AppLocker/WDAC) is **not** automatically provisioned on single-host developer workstations.
2. **External Scanners Not Bundled or Validated:** Clean checkouts do not include `nuclei`, `sqlmap`, or `ffuf` binaries. Because those binaries are absent in the test environment, those external scanner integrations remain unvalidated; passive HTTP/config assessment and synthetic testing work out of the box.
3. **Prerelease Python 3.14 Alpha Limitations & Unverified Formats:** The validated baseline runtime is **CPython 3.12.10** (Windows 11 AMD64). On prerelease Python `3.14.0a7`, binary wheel/ABI incompatibilities affect `lxml` (`python-docx`), `PyMuPDF` (`fitz`), and `Pillow` FreeType (`PIL.ImageFont`): PDF visual raster tests skip/are excluded, DOCX export is unverified and raises a clean `RuntimeError` unavailability error, and `matplotlib` (optional chart/font helper) is absent; PDF (ReportLab) and Excel (`.xlsx`) generation remain operational.
4. **No Independent Third-Party Security Audit:** Not yet independently audited or certified for unattended multi-tenant production hosting.

---

## Responsible Use & Security Policy
See [`SECURITY.md`](SECURITY.md) for authorized-testing rules, threat-model boundaries, and vulnerability reporting instructions.
