/* AEGIS Static Interactive Preview (Synthetic Data Only)
 * Zero external network calls, zero eval, strict text escaping / safe DOM updates.
 */
(() => {
  "use strict";

  const DATASETS = {
    portal: {
      target: "portal.example.invalid",
      scanDate: "2026-12-30T09:30:00Z (Synthetic Fixture)",
      engines: [
        { name: "aegis-passive", state: "ready", role: "HTTP headers, CSP, CORS, cookies, exposures" },
        { name: "httpx", state: "ready", role: "HTTP probing & live surface banner" },
        { name: "ffuf", state: "unavailable", role: "Not bundled — path discovery skipped" },
        { name: "nuclei", state: "unavailable", role: "Not bundled — template checks skipped" },
        { name: "sqlmap", state: "unavailable", role: "Not bundled — SQLi checks skipped" },
        { name: "ollama", state: "fallback", role: "Offline deterministic explanation mode" },
      ],
      findings: [
        {
          id: "AEG-SYN-001",
          title: "Permissive CORS Origin Reflection with Credentials",
          severity: "high",
          verified: true,
          cwe: "CWE-942",
          owasp: "A05:2021 Security Misconfiguration",
          confidence: "Verified Proof (0.92)",
          endpoint: "https://portal.example.invalid/api/v1/profile",
          explanation: "Preflight and GET responses reflected arbitrary Origin values while returning Access-Control-Allow-Credentials: true in synthetic fixture capture.",
          falsePositive: "Verify whether sensitive authenticated state or session cookies are actually accepted on cross-origin reads.",
          remediation: "Replace dynamic origin reflection with an explicit server-side origin allowlist; avoid Access-Control-Allow-Credentials: true unless required.",
          verification: "Re-send curl -I -H 'Origin: https://untrusted.invalid' and confirm Access-Control-Allow-Origin is omitted.",
          evidenceRef: "EVD-SYN-101",
        },
        {
          id: "AEG-SYN-002",
          title: "Unauthenticated OpenAPI Specification Exposed",
          severity: "medium",
          verified: true,
          cwe: "CWE-200",
          owasp: "A01:2021 Broken Access Control",
          confidence: "Verified Proof (0.88)",
          endpoint: "https://portal.example.invalid/openapi.json",
          explanation: "Passive exposure probe observed HTTP 200 JSON schema listing internal administrative route definitions without authentication.",
          falsePositive: "Public SDK documentation portals may intentionally expose schema definitions; confirm intended audience.",
          remediation: "Restrict internal OpenAPI/Swagger routes behind operator authentication or disable schema generation outside non-production environments.",
          verification: "Request /openapi.json without credentials and verify HTTP 401/403/404 response.",
          evidenceRef: "EVD-SYN-102",
        },
        {
          id: "AEG-SYN-003",
          title: "Weak Content-Security-Policy ('unsafe-inline' & Missing frame-ancestors)",
          severity: "medium",
          verified: false,
          cwe: "CWE-693",
          owasp: "A05:2021 Security Misconfiguration",
          confidence: "Unverified Observation (0.60)",
          endpoint: "https://portal.example.invalid/",
          explanation: "Response header contains script-src 'unsafe-inline' without nonce/hash pinning and lacks clickjacking defense.",
          falsePositive: "Does not by itself prove an exploitable XSS sink exists; strengthens secondary containment once scripts are refactored.",
          remediation: "Adopt script nonces or hashes, remove 'unsafe-inline', and add frame-ancestors 'none' (or explicit allowed origins).",
          verification: "Inspect HTTP response CSP header and verify strict script-src + frame-ancestors directives.",
          evidenceRef: "EVD-SYN-103",
        },
        {
          id: "AEG-SYN-004",
          title: "Session Cookie Missing Strict SameSite / __Host- Prefix",
          severity: "low",
          verified: false,
          cwe: "CWE-614",
          owasp: "A07:2021 Identification & Authentication Failures",
          confidence: "Unverified Observation (0.55)",
          endpoint: "https://portal.example.invalid/login",
          explanation: "Set-Cookie observed with HttpOnly and Secure, but lacks __Host- prefix and explicit SameSite attribute. Raw cookie secret is masked before storage.",
          falsePositive: "Some single-sign-on flows intentionally use SameSite=Lax; evaluate CSRF token coverage independently.",
          remediation: "Prefix host-bound session cookies with __Host- and enforce SameSite=Lax or Strict.",
          verification: "Confirm Set-Cookie on /login contains __Host-session=[REDACTED]; Secure; HttpOnly; SameSite=Lax.",
          evidenceRef: "EVD-SYN-104",
        },
        {
          id: "AEG-SYN-005",
          title: "Missing Strict-Transport-Security Header on HTTPS Edge",
          severity: "low",
          verified: false,
          cwe: "CWE-319",
          owasp: "A02:2021 Cryptographic Failures",
          confidence: "Unverified Observation (0.50)",
          endpoint: "https://portal.example.invalid/",
          explanation: "TLS termination is enabled, but HTTP Strict-Transport-Security header was absent in the synthetic HTTPS response.",
          falsePositive: "If reverse proxy terminates TLS upstream, ensure HSTS is injected consistently on all 2xx/3xx responses.",
          remediation: "Add Strict-Transport-Security: max-age=31536000; includeSubDomains after validating HTTPS readiness across subdomains.",
          verification: "Confirm Strict-Transport-Security header returns over HTTPS.",
          evidenceRef: "EVD-SYN-105",
        },
      ],
      evidence: [
        {
          id: "EVD-SYN-101",
          kind: "HTTP Response Snapshot",
          source: "aegis.intel.passive",
          sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 (synthetic)",
          anchor: "chain-seq #14 · anchor match: VALID",
          payload: "HTTP/1.1 200 OK\nAccess-Control-Allow-Origin: https://untrusted.invalid\nAccess-Control-Allow-Credentials: true\nCache-Control: no-store",
        },
        {
          id: "EVD-SYN-102",
          kind: "Exposed Route Artifact",
          source: "aegis.intel.passive",
          sha256: "9b71d224bd62f3785d96d46ad3ea3d73319bfbc2890caadae2dff72519673ca7 (synthetic)",
          anchor: "chain-seq #15 · anchor match: VALID",
          payload: "GET /openapi.json -> 200 application/json (84,210 bytes sampled)\n{\"openapi\": \"3.1.0\", \"paths\": {\"/api/admin/tokens\": ...}}",
        },
        {
          id: "EVD-SYN-103",
          kind: "Header & Redacted Cookie Audit",
          source: "aegis.observability.redact",
          sha256: "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a (synthetic)",
          anchor: "chain-seq #16 · anchor match: VALID",
          payload: "Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'\nSet-Cookie: sid=[REDACTED_AT_BOUNDARY]; Path=/; Secure; HttpOnly",
        },
      ],
      alerts: [
        {
          id: "ALT-SYN-901",
          severity: "high",
          category: "Target Boundary Policy",
          summary: "Rejected unauthorized non-allowlisted target request (fail-closed SSRF guard).",
          ts: "2026-12-30T09:18:14Z",
          acked: false,
          detail: "{\"source\":\"aegis.security.targets\",\"decision\":\"DENY\",\"reason\":\"target_outside_allowlist\"}",
        },
        {
          id: "ALT-SYN-902",
          severity: "medium",
          category: "Engine Availability",
          summary: "Optional scanners unavailable (nuclei, sqlmap, ffuf missing from host PATH).",
          ts: "2026-12-30T09:20:02Z",
          acked: false,
          detail: "{\"source\":\"/api/health/dependencies\",\"missing\":[\"nuclei\",\"sqlmap\",\"ffuf\"],\"passive_ready\":true}",
        },
      ],
    },
    clean: {
      target: "clean-api.example.invalid",
      scanDate: "2026-12-30T09:30:00Z (Synthetic Fixture)",
      engines: [
        { name: "aegis-passive", state: "ready", role: "HTTP headers, CSP, CORS, cookies, exposures" },
        { name: "httpx", state: "ready", role: "HTTP probing & live surface banner" },
        { name: "ffuf", state: "unavailable", role: "Not bundled — path discovery skipped" },
        { name: "nuclei", state: "unavailable", role: "Not bundled — template checks skipped" },
        { name: "sqlmap", state: "unavailable", role: "Not bundled — SQLi checks skipped" },
        { name: "ollama", state: "fallback", role: "Offline deterministic explanation mode" },
      ],
      findings: [],
      evidence: [
        {
          id: "EVD-SYN-201",
          kind: "Clean HTTP Posture Snapshot",
          source: "aegis.intel.passive",
          sha256: "f1d2d2f924e986ac86fdf7b36c94bcdf32beec15d3d4a5d6e7f8a9b0c1d2e3f4 (synthetic)",
          anchor: "chain-seq #18 · anchor match: VALID",
          payload: "HTTP/1.1 200 OK\nStrict-Transport-Security: max-age=31536000; includeSubDomains\nContent-Security-Policy: default-src 'none'; frame-ancestors 'none'\nX-Content-Type-Options: nosniff",
        },
      ],
      alerts: [
        {
          id: "ALT-SYN-903",
          severity: "low",
          category: "Coverage Fact",
          summary: "0 passive findings on clean-api.example.invalid; active scanners unexecuted (unbundled).",
          ts: "2026-12-30T09:24:11Z",
          acked: false,
          detail: "{\"verified_findings\":0,\"risk_confidence\":\"not_estimable\"}",
        },
      ],
    },
  };

  let activeProfileKey = "portal";
  let activeTab = "overview";
  let searchQuery = "";
  let sevFilter = "all";
  let verifyFilter = "all";
  let expandedFindingId = "AEG-SYN-001";
  let selectedEvidenceIdx = 0;
  let riskMode = "verified"; // 'verified' | 'unverified_only'
  let alertFilter = "all";
  let reportView = "exec"; // 'exec' | 'tech' | 'coverage'
  let reportTamperSim = false;
  const ackedAlertIds = new Set();

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function sevPillClass(sev) {
    if (sev === "high" || sev === "critical") return sev === "critical" ? "pill-crit" : "pill-high";
    if (sev === "medium") return "pill-warn";
    if (sev === "low") return "pill-low";
    return "pill-muted";
  }

  function dataset() {
    return DATASETS[activeProfileKey];
  }

  function renderOverview(ds) {
    const verifiedCount = ds.findings.filter((f) => f.verified).length;
    const openAlerts = ds.alerts.filter((a) => !ackedAlertIds.has(a.id)).length;
    const engineRows = ds.engines
      .map((e) => {
        const cls = e.state === "ready" ? "pill-ok" : (e.state === "fallback" ? "pill-blue" : "pill-warn");
        return `<div class="row-card" style="display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px;">
          <div>
            <strong class="mono">${esc(e.name)}</strong>
            <div style="font-size:12.5px;color:var(--text-mid);">${esc(e.role)}</div>
          </div>
          <span class="pill ${cls} mono">${esc(e.state)}</span>
        </div>`;
      })
      .join("");

    return `
      <div class="demo-kpis tabular">
        <div class="kpi-card">
          <div class="kpi-label">Synthetic Findings</div>
          <div class="kpi-val">${ds.findings.length}</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Verified Proof</div>
          <div class="kpi-val" style="color:var(--sev-ok);">${verifiedCount}</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Open Sentinel Alerts</div>
          <div class="kpi-val" style="color:var(--sev-medium);">${openAlerts}</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Audit Chain Anchor</div>
          <div class="kpi-val" style="color:var(--accent-cyan);font-size:18px;margin-top:8px;">VALID (Synthetic)</div>
        </div>
      </div>
      <div class="grid-2">
        <div>
          <h3 style="margin:0 0 10px;font-size:15px;">Capability Coverage Matrix</h3>
          <div class="finding-list">${engineRows}</div>
        </div>
        <div class="card" style="background:var(--bg-obsidian);">
          <h3 style="margin:0 0 10px;font-size:15px;">Evidence-First Assessment Summary</h3>
          <p style="font-size:13.5px;margin-bottom:12px;">
            Target: <code class="mono">${esc(ds.target)}</code><br/>
            Snapshot: <span class="mono" style="font-size:12px;">${esc(ds.scanDate)}</span>
          </p>
          <p style="font-size:13.5px;margin-bottom:12px;">
            ${ds.findings.length
              ? `Passive analysis flagged <strong>${ds.findings.length}</strong> observations (${verifiedCount} marked verified in this synthetic walkthrough). Missing external scanners (<code>ffuf</code>, <code>nuclei</code>, <code>sqlmap</code>) are recorded honestly as coverage gaps.`
              : `No passive findings detected on clean baseline fixture. Missing external scanners are disclosed, and AEGIS refuses to fabricate quantitative breach estimates from zero findings.`}
          </p>
          <button type="button" class="btn btn-primary btn-sm" id="jump-to-findings">Inspect Findings &rarr;</button>
        </div>
      </div>`;
  }

  function renderFindings(ds) {
    const filtered = ds.findings.filter((f) => {
      if (sevFilter !== "all" && f.severity !== sevFilter) return false;
      if (verifyFilter === "verified" && !f.verified) return false;
      if (verifyFilter === "unverified" && f.verified) return false;
      if (searchQuery) {
        const hay = `${f.id} ${f.title} ${f.cwe} ${f.endpoint}`.toLowerCase();
        if (!hay.includes(searchQuery.toLowerCase())) return false;
      }
      return true;
    });

    const listHtml = filtered.length
      ? filtered
          .map((f) => {
            const isOpen = expandedFindingId === f.id;
            const verBadge = f.verified
              ? `<span class="pill pill-ok mono">Verified Proof</span>`
              : `<span class="pill pill-muted mono">Unverified Observation</span>`;
            const detailHtml = isOpen
              ? `<div class="row-detail">
                  <p style="margin:0 0 8px;"><strong style="color:var(--text-hi);">Technical Analysis:</strong> ${esc(f.explanation)}</p>
                  <p style="margin:0 0 8px;"><strong style="color:var(--text-hi);">Endpoint / Reference:</strong> <code>${esc(f.endpoint)}</code> &middot; ${esc(f.cwe)} (${esc(f.owasp)})</p>
                  <p style="margin:0 0 8px;"><strong style="color:var(--text-hi);">False-Positive Consideration:</strong> ${esc(f.falsePositive)}</p>
                  <p style="margin:0 0 8px;"><strong style="color:var(--text-hi);">Remediation:</strong> ${esc(f.remediation)}</p>
                  <p style="margin:0;"><strong style="color:var(--text-hi);">Verification Check:</strong> <code>${esc(f.verification)}</code> &middot; Evidence: <code>${esc(f.evidenceRef)}</code></p>
                </div>`
              : "";
            return `<div class="row-card">
              <div class="row-head">
                <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
                  <span class="pill ${sevPillClass(f.severity)} mono">${esc(f.severity.toUpperCase())}</span>
                  ${verBadge}
                  <span class="row-title">${esc(f.title)}</span>
                </div>
                <button type="button" class="btn btn-secondary btn-sm toggle-finding" data-id="${esc(f.id)}" aria-expanded="${isOpen}">
                  ${isOpen ? "Hide Details" : "Inspect Details"}
                </button>
              </div>
              <div class="mono" style="font-size:12px;color:var(--text-lo);margin-top:6px;">${esc(f.id)} &middot; ${esc(f.confidence)}</div>
              ${detailHtml}
            </div>`;
          })
          .join("")
      : `<div class="row-card"><p style="margin:0;color:var(--text-mid);">No synthetic findings match the current filter criteria.</p></div>`;

    return `
      <div class="filter-bar">
        <label for="finding-search" class="sr-only">Search findings</label>
        <input id="finding-search" class="input-dark" type="search" placeholder="Filter by title, CWE, or ID..." value="${esc(searchQuery)}" />
        <label for="sev-filter" class="sr-only">Severity filter</label>
        <select id="sev-filter" class="select-dark">
          <option value="all" ${sevFilter === "all" ? "selected" : ""}>All Severities</option>
          <option value="high" ${sevFilter === "high" ? "selected" : ""}>High</option>
          <option value="medium" ${sevFilter === "medium" ? "selected" : ""}>Medium</option>
          <option value="low" ${sevFilter === "low" ? "selected" : ""}>Low</option>
        </select>
        <label for="ver-filter" class="sr-only">Verification filter</label>
        <select id="ver-filter" class="select-dark">
          <option value="all" ${verifyFilter === "all" ? "selected" : ""}>All States</option>
          <option value="verified" ${verifyFilter === "verified" ? "selected" : ""}>Verified Proof Only</option>
          <option value="unverified" ${verifyFilter === "unverified" ? "selected" : ""}>Unverified Only</option>
        </select>
      </div>
      <div class="finding-list">${listHtml}</div>`;
  }

  function renderEvidence(ds) {
    const idx = Math.min(selectedEvidenceIdx, Math.max(0, ds.evidence.length - 1));
    const current = ds.evidence[idx];
    const buttons = ds.evidence
      .map(
        (ev, i) => `<button type="button" class="chapter-btn ev-select" data-idx="${i}" style="${i === idx ? "border-color:var(--accent-blue);background:var(--bg-elevated);" : ""}">
          <div>
            <div class="ch-t">${esc(ev.id)} &middot; ${esc(ev.kind)}</div>
            <div class="mono" style="font-size:11.5px;color:var(--text-lo);">${esc(ev.source)}</div>
          </div>
          <span class="pill pill-ok mono">SHA-256</span>
        </button>`
      )
      .join("");

    return `
      <div class="grid-2">
        <div>
          <h3 style="margin:0 0 10px;font-size:15px;">Recorded Synthetic Evidence Artifacts</h3>
          <div class="evidence-list">${buttons}</div>
        </div>
        <div class="card" style="background:var(--bg-obsidian);">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:10px;">
            <strong class="mono">${esc(current.id)}</strong>
            <span class="pill pill-blue mono">${esc(current.anchor)}</span>
          </div>
          <div class="mono" style="font-size:11.5px;color:var(--text-mid);margin-bottom:10px;word-break:break-all;">
            Digest: ${esc(current.sha256)}
          </div>
          <pre class="code-pre">${esc(current.payload)}</pre>
          <p style="font-size:12.5px;color:var(--text-lo);margin:10px 0 0;">Note: Cookie secrets &amp; tokens are scrubbed by <code>aegis/observability/redact.py</code> before durable storage.</p>
        </div>
      </div>`;
  }

  function renderRisk(ds) {
    const verifiedCount = ds.findings.filter((f) => f.verified).length;
    const unverifiedOnlyMode = riskMode === "unverified_only" || verifiedCount === 0;

    return `
      <div style="display:flex;flex-wrap:wrap;gap:10px;margin-bottom:18px;align-items:center;">
        <span style="font-size:13.5px;color:var(--text-mid);">Simulation Mode:</span>
        <button type="button" class="btn btn-sm ${!unverifiedOnlyMode ? "btn-primary" : "btn-secondary"} risk-mode-btn" data-mode="verified" ${verifiedCount === 0 ? "disabled" : ""}>
          Verified Findings Present (${verifiedCount})
        </button>
        <button type="button" class="btn btn-sm ${unverifiedOnlyMode ? "btn-primary" : "btn-secondary"} risk-mode-btn" data-mode="unverified_only">
          Unverified Only (Zero Proof Refusal)
        </button>
      </div>
      <div class="card" style="background:var(--bg-obsidian);">
        ${unverifiedOnlyMode
          ? `<span class="pill pill-warn mono" style="margin-bottom:12px;">CONFIDENCE: NOT ESTIMABLE</span>
             <h3>Quantitative Risk Refused (Fail-Closed Rule)</h3>
             <p>When zero findings hold independent proof, <code>aegis/reasoning/risk.py</code> refuses to fabricate a 12-month breach probability or dollar-loss figure. Analysts see qualitative remediation steps without synthetic security theater.</p>`
          : `<span class="pill pill-ok mono" style="margin-bottom:12px;">PROOF-BOUND PRIORITIZATION (SYNTHETIC)</span>
             <h3>Prioritized Remediation Queue (${esc(ds.target)})</h3>
             <p style="margin-bottom:14px;">Priority is derived strictly from verified finding proof plus attack-prerequisite context, keeping unverified hypotheses clearly separated below Priority 1.</p>
             <div class="finding-list">
               <div class="row-card"><strong>Priority 1:</strong> Close CORS Origin Reflection + Credentials (<code>AEG-SYN-001</code> · Verified Proof)</div>
               <div class="row-card"><strong>Priority 2:</strong> Restrict Unauthenticated <code>/openapi.json</code> Schema Exposure (<code>AEG-SYN-002</code> · Verified Proof)</div>
               <div class="row-card"><strong>Advisory (Unverified):</strong> Harden CSP &amp; Cookie <code>__Host-</code> Attributes (<code>AEG-SYN-003..005</code>)</div>
             </div>`}
      </div>`;
  }

  function renderAlerts(ds) {
    const items = ds.alerts.filter((a) => {
      const ack = ackedAlertIds.has(a.id);
      if (alertFilter === "open" && ack) return false;
      if (alertFilter === "acked" && !ack) return false;
      return true;
    });

    const list = items.length
      ? items
          .map((a) => {
            const ack = ackedAlertIds.has(a.id);
            return `<div class="row-card">
              <div class="row-head">
                <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                  <span class="pill ${sevPillClass(a.severity)} mono">${esc(a.severity.toUpperCase())}</span>
                  <span class="pill ${ack ? "pill-ok" : "pill-muted"} mono">${ack ? "ACKNOWLEDGED" : "OPEN"}</span>
                  <strong>${esc(a.category)}</strong>
                </div>
                <button type="button" class="btn btn-sm ${ack ? "btn-secondary" : "btn-primary"} ack-alert-btn" data-id="${esc(a.id)}">
                  ${ack ? "Unacknowledge (Preview)" : "Acknowledge (Synthetic)"}
                </button>
              </div>
              <p style="margin:8px 0 6px;font-size:13.5px;">${esc(a.summary)}</p>
              <pre class="code-pre">${esc(a.detail)}</pre>
            </div>`;
          })
          .join("")
      : `<div class="row-card"><p style="margin:0;color:var(--text-mid);">No Sentinel alerts in this filter state.</p></div>`;

    return `
      <div class="filter-bar" style="justify-content:space-between;">
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button type="button" class="btn btn-sm ${alertFilter === "all" ? "btn-primary" : "btn-secondary"} alert-filter-btn" data-filter="all">All Alerts</button>
          <button type="button" class="btn btn-sm ${alertFilter === "open" ? "btn-primary" : "btn-secondary"} alert-filter-btn" data-filter="open">Open</button>
          <button type="button" class="btn btn-sm ${alertFilter === "acked" ? "btn-primary" : "btn-secondary"} alert-filter-btn" data-filter="acked">Acknowledged</button>
        </div>
        <button type="button" class="btn btn-secondary btn-sm" id="reset-alerts-btn">Reset Preview Alerts</button>
      </div>
      <div class="alert-list">${list}</div>`;
  }

  function renderReport(ds) {
    const digestStatus = reportTamperSim
      ? `<span class="pill pill-crit mono">HTTP 409 CONFLICT · DISK SHA-256 MISMATCH DETECTED</span>`
      : `<span class="pill pill-ok mono">HTTP 200 OK · SHA-256 INTEGRITY VERIFIED</span>`;

    let bodyHtml = "";
    if (reportView === "exec") {
      bodyHtml = `
        <h3 style="margin:0 0 10px;">Executive Deliverable Preview (PDF / Excel)</h3>
        <p style="font-size:13.5px;margin-bottom:12px;">
          Scope: <code>${esc(ds.target)}</code> &middot; Verified Findings: <strong>${ds.findings.filter((f) => f.verified).length}</strong> &middot;
          Unverified Observations: <strong>${ds.findings.filter((f) => !f.verified).length}</strong>
        </p>
        <p style="font-size:13.5px;margin-bottom:0;">
          Coverage Limitation Statement: Active template scanning (<code>nuclei</code>) and SQLi testing (<code>sqlmap</code>) were not executed because optional binaries were unavailable. Candidate control references carry an explicit non-certification disclaimer.
        </p>`;
    } else if (reportView === "tech") {
      bodyHtml = ds.findings.length
        ? `<h3 style="margin:0 0 10px;">Technical Findings Register</h3>
           <div class="finding-list">${ds.findings
             .map(
               (f) => `<div class="row-card" style="padding:10px 14px;">
                 <div class="mono" style="font-size:12.5px;">${esc(f.id)} &middot; ${esc(f.severity.toUpperCase())} &middot; ${esc(f.cwe)} &middot; ${esc(f.verified ? "VERIFIED" : "UNVERIFIED")}</div>
                 <div style="font-weight:600;margin-top:3px;">${esc(f.title)}</div>
                 <div style="font-size:12.5px;color:var(--text-mid);margin-top:3px;">Verify: ${esc(f.verification)}</div>
               </div>`
             )
             .join("")}</div>`
        : `<h3 style="margin:0 0 8px;">Technical Findings Register</h3><p style="margin:0;color:var(--text-mid);">0 findings observed on synthetic clean target.</p>`;
    } else {
      bodyHtml = `<h3 style="margin:0 0 10px;">Engine Coverage &amp; Export Formats</h3>
        <ul style="margin:0;padding-left:20px;color:var(--text-mid);font-size:13.5px;">
          <li><strong>PDF (ReportLab):</strong> Verified operational export with embedded SHA-256 checksum tracking.</li>
          <li><strong>Excel (.xlsx):</strong> Verified multi-sheet findings register &amp; coverage summary.</li>
          <li><strong>Optional DOCX:</strong> Supported when runtime <code>lxml</code> ABI matches baseline CPython 3.12 (blocked cleanly with <code>RuntimeError</code> on Python 3.14 alpha).</li>
        </ul>`;
    }

    return `
      <div class="filter-bar" style="justify-content:space-between;">
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button type="button" class="btn btn-sm ${reportView === "exec" ? "btn-primary" : "btn-secondary"} rep-view-btn" data-view="exec">Executive Summary</button>
          <button type="button" class="btn btn-sm ${reportView === "tech" ? "btn-primary" : "btn-secondary"} rep-view-btn" data-view="tech">Technical Register</button>
          <button type="button" class="btn btn-sm ${reportView === "coverage" ? "btn-primary" : "btn-secondary"} rep-view-btn" data-view="coverage">Coverage &amp; Formats</button>
        </div>
        <button type="button" class="btn btn-secondary btn-sm" id="toggle-tamper-btn">
          ${reportTamperSim ? "Restore Valid Digest State" : "Simulate Disk Tamper (409 Check)"}
        </button>
      </div>
      <div style="margin-bottom:14px;">${digestStatus}</div>
      <div class="card" style="background:var(--bg-obsidian);">${bodyHtml}</div>`;
  }

  function renderDemo() {
    const ds = dataset();
    const badge = document.getElementById("demo-target-badge");
    if (badge) badge.textContent = `target: ${ds.target}`;

    document.querySelectorAll(".demo-tab").forEach((btn) => {
      const selected = btn.dataset.tab === activeTab;
      btn.setAttribute("aria-selected", selected ? "true" : "false");
    });

    const panel = document.getElementById("demo-panel");
    if (!panel) return;
    panel.setAttribute("aria-labelledby", `tab-${activeTab}`);

    if (activeTab === "overview") panel.innerHTML = renderOverview(ds);
    else if (activeTab === "findings") panel.innerHTML = renderFindings(ds);
    else if (activeTab === "evidence") panel.innerHTML = renderEvidence(ds);
    else if (activeTab === "risk") panel.innerHTML = renderRisk(ds);
    else if (activeTab === "alerts") panel.innerHTML = renderAlerts(ds);
    else panel.innerHTML = renderReport(ds);

    wirePanelEvents();
  }

  function wirePanelEvents() {
    const jump = document.getElementById("jump-to-findings");
    if (jump) jump.addEventListener("click", () => { activeTab = "findings"; renderDemo(); });

    const sInput = document.getElementById("finding-search");
    if (sInput) {
      sInput.addEventListener("input", (e) => {
        searchQuery = e.target.value;
        renderDemo();
        const el = document.getElementById("finding-search");
        if (el) { el.focus(); el.setSelectionRange(searchQuery.length, searchQuery.length); }
      });
    }
    const sevSel = document.getElementById("sev-filter");
    if (sevSel) sevSel.addEventListener("change", (e) => { sevFilter = e.target.value; renderDemo(); });

    const verSel = document.getElementById("ver-filter");
    if (verSel) verSel.addEventListener("change", (e) => { verifyFilter = e.target.value; renderDemo(); });

    document.querySelectorAll(".toggle-finding").forEach((b) => {
      b.addEventListener("click", () => {
        expandedFindingId = expandedFindingId === b.dataset.id ? null : b.dataset.id;
        renderDemo();
      });
    });

    document.querySelectorAll(".ev-select").forEach((b) => {
      b.addEventListener("click", () => { selectedEvidenceIdx = Number(b.dataset.idx); renderDemo(); });
    });

    document.querySelectorAll(".risk-mode-btn").forEach((b) => {
      b.addEventListener("click", () => { riskMode = b.dataset.mode; renderDemo(); });
    });

    document.querySelectorAll(".alert-filter-btn").forEach((b) => {
      b.addEventListener("click", () => { alertFilter = b.dataset.filter; renderDemo(); });
    });

    document.querySelectorAll(".ack-alert-btn").forEach((b) => {
      b.addEventListener("click", () => {
        if (ackedAlertIds.has(b.dataset.id)) ackedAlertIds.delete(b.dataset.id);
        else ackedAlertIds.add(b.dataset.id);
        renderDemo();
      });
    });

    const resetBtn = document.getElementById("reset-alerts-btn");
    if (resetBtn) resetBtn.addEventListener("click", () => { ackedAlertIds.clear(); alertFilter = "all"; renderDemo(); });

    document.querySelectorAll(".rep-view-btn").forEach((b) => {
      b.addEventListener("click", () => { reportView = b.dataset.view; renderDemo(); });
    });

    const tamperBtn = document.getElementById("toggle-tamper-btn");
    if (tamperBtn) tamperBtn.addEventListener("click", () => { reportTamperSim = !reportTamperSim; renderDemo(); });
  }

  document.addEventListener("DOMContentLoaded", () => {
    // Mobile nav toggle
    const navToggle = document.getElementById("nav-toggle");
    const navList = document.getElementById("nav-list");
    if (navToggle && navList) {
      navToggle.addEventListener("click", () => {
        const open = navList.classList.toggle("open");
        navToggle.setAttribute("aria-expanded", open ? "true" : "false");
      });
      navList.querySelectorAll("a").forEach((a) => {
        a.addEventListener("click", () => {
          navList.classList.remove("open");
          navToggle.setAttribute("aria-expanded", "false");
        });
      });
    }

    // Video chapters & captions toggle
    const video = document.getElementById("intro-video");
    const captionsBtn = document.getElementById("captions-toggle");
    const videoWinCaption = document.getElementById("video-win-caption");
    let captionsDesired = true;

    function primaryCaptionTrack() {
      if (!video || !video.textTracks || !video.textTracks.length) return null;
      const tracks = Array.from(video.textTracks);
      return tracks.find((t) => t.kind === "captions" || t.language === "en") || tracks[0];
    }

    function updateCaptionsUi(enabled) {
      if (captionsBtn) {
        captionsBtn.setAttribute("aria-pressed", enabled ? "true" : "false");
        captionsBtn.textContent = enabled ? "Captions: ON" : "Captions: OFF";
      }
      if (videoWinCaption) {
        videoWinCaption.textContent = `aegis-product-introduction.mp4 · 1080p · Captions ${enabled ? "ON" : "OFF"}`;
      }
    }

    function applyCaptionMode(enabled) {
      captionsDesired = Boolean(enabled);
      const track = primaryCaptionTrack();
      if (track) {
        track.mode = captionsDesired ? "showing" : "disabled";
      }
      updateCaptionsUi(captionsDesired);
    }

    if (video) {
      applyCaptionMode(true);
      video.addEventListener("loadedmetadata", () => {
        applyCaptionMode(captionsDesired);
      });
      if (video.textTracks && typeof video.textTracks.addEventListener === "function") {
        video.textTracks.addEventListener("change", () => {
          const track = primaryCaptionTrack();
          if (!track) return;
          const isShowing = track.mode === "showing";
          captionsDesired = isShowing;
          updateCaptionsUi(isShowing);
        });
      }
    }

    if (captionsBtn) {
      captionsBtn.addEventListener("click", () => {
        applyCaptionMode(!captionsDesired);
      });
    }

    document.querySelectorAll(".chapter-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        if (!video) return;
        const t = Number(btn.dataset.seek || 0);
        const applySeek = () => {
          video.currentTime = t;
          video.play().catch(() => {});
        };
        if (video.readyState >= 1) applySeek();
        else {
          video.addEventListener("loadedmetadata", applySeek, { once: true });
          video.load();
        }
      });
    });

    // Gallery modal lightbox
    const modal = document.getElementById("shot-modal");
    const modalImg = document.getElementById("modal-img");
    const modalTitle = document.getElementById("modal-title");
    const modalClose = document.getElementById("modal-close");
    let lastFocused = null;

    function closeModal() {
      if (!modal) return;
      modal.classList.remove("open");
      modal.hidden = true;
      if (lastFocused && typeof lastFocused.focus === "function") lastFocused.focus();
    }

    document.querySelectorAll(".shot-trigger").forEach((btn) => {
      btn.addEventListener("click", () => {
        if (!modal || !modalImg || !modalTitle) return;
        lastFocused = btn;
        modalImg.src = btn.dataset.img;
        modalImg.alt = btn.dataset.title;
        modalTitle.textContent = btn.dataset.title;
        modal.hidden = false;
        modal.classList.add("open");
        if (modalClose) modalClose.focus();
      });
    });
    if (modalClose) modalClose.addEventListener("click", closeModal);
    if (modal) modal.addEventListener("click", (e) => { if (e.target === modal) closeModal(); });
    document.addEventListener("keydown", (e) => { if (e.key === "Escape" && modal && !modal.hidden) closeModal(); });

    // Demo tabs + keyboard arrows
    const tabButtons = Array.from(document.querySelectorAll(".demo-tab"));
    tabButtons.forEach((btn, idx) => {
      btn.addEventListener("click", () => { activeTab = btn.dataset.tab; renderDemo(); });
      btn.addEventListener("keydown", (e) => {
        if (e.key === "ArrowRight") {
          const next = tabButtons[(idx + 1) % tabButtons.length];
          next.focus(); activeTab = next.dataset.tab; renderDemo();
        } else if (e.key === "ArrowLeft") {
          const prev = tabButtons[(idx - 1 + tabButtons.length) % tabButtons.length];
          prev.focus(); activeTab = prev.dataset.tab; renderDemo();
        }
      });
    });

    const profSel = document.getElementById("profile-select");
    if (profSel) {
      profSel.addEventListener("change", (e) => {
        activeProfileKey = e.target.value;
        expandedFindingId = dataset().findings[0]?.id || null;
        selectedEvidenceIdx = 0;
        renderDemo();
      });
    }

    renderDemo();
  });
})();
