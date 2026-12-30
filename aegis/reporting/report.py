"""Professional audit report generation (PDF / DOCX / Excel).

The PDF output is the "golden booklet": a dense, consultancy-grade document
with a branded cover, table of contents, executive summary with figures,
a findings register with doctor-style plain-English explanations, an
evidence-linked attack path with command demonstrations, quantified risk,
grouped compliance mapping, an annotated remediation playbook, configuration
observations and a full appendix (glossary, tools, references).

All body text uses registered TrueType fonts so Unicode (em dashes, bullets)
renders correctly in every PDF viewer instead of the mojibake produced by
reportlab's standard fonts.
"""
from datetime import datetime
import hashlib
import os
from pathlib import Path
from uuid import uuid4

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.lib.utils import ImageReader
from reportlab.platypus import (Image, KeepTogether, PageBreak, Paragraph,
                                SimpleDocTemplate, Spacer, Table, TableStyle)

from config import settings
from aegis.observability.redact import redactor
from aegis.storage.confined import authorize_product_write

# ---------------------------------------------------------------------------
#  Palette
# ---------------------------------------------------------------------------
BRAND = colors.HexColor("#0B2239")
BRAND_LIGHT = colors.HexColor("#16334F")
BRAND_SOFT = colors.HexColor("#EAF0F6")
ACCENT = colors.HexColor("#C8102E")
GOLD = colors.HexColor("#B8860B")
GREY = colors.HexColor("#5A6672")
LIGHT = colors.HexColor("#F4F7FA")
LINE = colors.HexColor("#D8DEE6")
WHITE = colors.white
DARK = colors.HexColor("#16222E")
CODE_BG = colors.HexColor("#F0F5F3")
CODE_FG = colors.HexColor("#0B3D2E")
SEV_COLORS = {
    "critical": colors.HexColor("#B00020"),
    "high": colors.HexColor("#E53935"),
    "medium": colors.HexColor("#E67E00"),
    "low": colors.HexColor("#B8860B"),
    "info": colors.HexColor("#5A6672"),
}
SEV_HEX = {
    "critical": "#B00020", "high": "#E53935", "medium": "#E67E00",
    "low": "#B8860B", "info": "#5A6672",
}
FRAMEWORK_NAMES = {
    "iso27001": "ISO/IEC 27001", "soc2": "SOC 2", "gdpr": "GDPR",
    "pcidss": "PCI DSS", "nist": "NIST CSF",
}

ENGINE_LABELS = {
    "Nuclei": "Nuclei \u2014 template-driven vulnerability scanner",
    "AEGIS Passive": "AEGIS Passive \u2014 security headers, cookies, TLS & exposure checks",
    "AEGIS DeepScan": "AEGIS DeepScan \u2014 authenticated application probes",
    "AEGIS SourceScan": "AEGIS SourceScan \u2014 static source-code analysis",
    "sqlmap": "sqlmap \u2014 automated SQL injection detection",
    "NVD/CISA": "NVD + CISA KEV feed enrichment",
}

METHODOLOGY = [
    ("httpx probe", "Reachability and HTTP fingerprinting: server software, versions, headers and redirect responses may be recorded; redirect-follow behavior depends on the engine configuration."),
    ("AEGIS Passive", "Security header presence, cookie flags, TLS posture, sensitive-path exposure and content crawling over the in-scope URLs."),
    ("Content discovery", "ffuf word-list discovery with auto-calibration plus link extraction from robots.txt, sitemap.xml and page markup."),
    ("Nuclei templates", "Community-maintained signature scans for known vulnerabilities, misconfigurations and exposures."),
    ("sqlmap", "Automated SQL injection probes on parameterized endpoints; tool output remains unverified until independently reproduced."),
    ("DeepScan", "Authenticated application-level probes against login-protected lab targets (DVWA-class applications)."),
    ("NVD + CISA KEV", "Optional contextual enrichment from recorded feed caches or explicit refreshes. Source and freshness are reported separately; feed matches do not confirm vulnerabilities."),
]

ENGINE_CATALOG = [
    ("httpx", "HTTPX", ("httpx", "httpx probe"),
     "HTTP reachability, response metadata and fingerprinting."),
    ("AEGIS Passive", "AEGIS Passive", ("aegis passive",),
     "Headers, cookies, TLS and passive exposure checks."),
    ("ffuf", "Content discovery (ffuf)", ("ffuf", "content discovery"),
     "Word-list discovery and URL inventory."),
    ("Nuclei", "Nuclei", ("nuclei", "nuclei templates"),
     "Template-based checks for known issues and exposures."),
    ("sqlmap", "SQLMap", ("sqlmap",),
     "SQL injection probes against parameterized URLs."),
    ("AEGIS DeepScan", "AEGIS DeepScan", ("aegis deepscan", "deepscan"),
     "Authenticated probes for supported lab applications."),
    ("AEGIS SourceScan", "AEGIS SourceScan", ("aegis sourcescan", "sourcescan"),
     "Static source-code pattern analysis."),
]

SEVERITY_GUIDE = [
    ("Critical", "Remotely exploitable with no credentials; impact is immediate and catastrophic (database takeover, remote code execution, full account compromise). Fix today."),
    ("High", "Exploitable by an unauthenticated attacker or with significant business impact. Prioritize within days."),
    ("Medium", "Requires partial conditions or user interaction, or leaks meaningful information. Address this sprint."),
    ("Low", "Security hygiene gaps that weaken defense in depth. Address in the normal hardening cycle."),
    ("Info", "Observational intelligence. Not a vulnerability, but useful context for the next assessment."),
]

GLOSSARY = [
    ("CVE", "Common Vulnerabilities and Exposures \u2014 a public catalog of known security flaws with a unique identifier."),
    ("CWE", "Common Weakness Enumeration \u2014 a taxonomy of software weakness classes (e.g. CWE-89 for SQL injection)."),
    ("KEV", "CISA's Known Exploited Vulnerabilities catalog \u2014 flaws attackers are actively exploiting right now."),
    ("OWASP Top 10", "The industry-standard ranking of the most critical web application security risks."),
    ("Passive scan", "Non-intrusive checks that read headers, cookies and public pages without sending attack payloads."),
    ("Active scan", "Checks that send crafted payloads to confirm a weakness (SQLi, XSS, command injection)."),
    ("SQL injection", "Injecting SQL through user input to read or change database data."),
    ("XSS", "Cross-site scripting \u2014 injecting script that runs in another user's browser."),
    ("CSRF", "Cross-site request forgery \u2014 forcing a logged-in user to perform an action they did not intend."),
    ("RCE", "Remote code execution \u2014 running commands or code on the server itself."),
    ("LFI", "Local file inclusion \u2014 reading files from the server's filesystem through a vulnerable parameter."),
    ("HSTS", "HTTP Strict Transport Security \u2014 instructs browsers to only ever use HTTPS for a domain."),
    ("CSP", "Content Security Policy \u2014 a header that controls which scripts and resources a page may load."),
    ("TLS", "Transport Layer Security \u2014 the encryption protocol behind HTTPS."),
    ("PII", "Personally Identifiable Information \u2014 data that can identify an individual; protected by GDPR."),
    ("Fuzzing", "Sending many malformed or unexpected inputs to discover weaknesses."),
]


def _base_data(target, fingerprint, findings, attack_path, risk, narrative,
               compliance=None, fixes=None, certificate=None, observations=None,
               engines=None, engine_availability=None, engine_details=None,
               enrichment=None, browser_execution=None, assessment_scope=None):
    return {
        "generated": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "target": target,
        "final_url": fingerprint.get("final_url", target),
        "title": fingerprint.get("title"),
        "products": fingerprint.get("products", []),
        "findings": findings,
        "attack_path": attack_path,
        "fix_order": attack_path.get("fix_order", []),
        "risk": risk,
        "risk_narrative": narrative,
        "compliance": compliance,
        "fixes": fixes,
        "certificate": certificate,
        "observations": observations or [],
        "engines": engines,
        "engine_availability": engine_availability or {},
        "engine_details": engine_details or {},
        "enrichment": enrichment,
        "browser_execution": browser_execution,
        "assessment_scope": assessment_scope,
    }


def _verification_state(finding):
    value = finding.get("verification_status") or finding.get("verification_state")
    return str(value or "unverified").strip().lower()


def _is_verified(finding):
    return _verification_state(finding) == "verified"


def _is_unverified_xss(finding):
    tags = {str(tag).lower() for tag in (finding.get("tags") or [])}
    name = str(finding.get("name") or "").lower()
    return not _is_verified(finding) and (
        "xss" in tags or "cross-site scripting" in name
        or "cross site scripting" in name)


def _display_finding_name(finding):
    name = str(finding.get("name") or finding.get("template_id") or "Finding")
    if _is_unverified_xss(finding):
        return "Potential Reflected Cross-Site Scripting — Unverified"
    return name


def _qualify_risk(findings, risk):
    """Exclude unverified observations from quantitative risk estimates."""
    if not findings or all(_is_verified(f) for f in findings):
        return dict(risk or {})

    from aegis.reasoning.risk import assess as assess_risk

    verified = [finding for finding in findings if _is_verified(finding)]
    estimate = assess_risk(verified)
    counts = {key: 0 for key in ("critical", "high", "medium", "low", "info")}
    for finding in findings:
        severity = str(finding.get("severity") or "info").lower()
        counts[severity if severity in counts else "info"] += 1
    estimate["severity_breakdown"] = counts
    estimate["estimate_basis"] = (
        "independently verified findings only" if verified
        else "no independently verified findings")
    estimate["recorded_observations"] = len(findings)
    estimate["unverified_observations"] = sum(not _is_verified(f) for f in findings)
    if not verified:
        estimate["confidence"] = "not estimable"
    return estimate


def _detail_text(value, default):
    """Turn optional runtime detail metadata into one safe display line."""
    if isinstance(value, str) and value.strip():
        return value.strip()
    if isinstance(value, dict):
        parts = []
        for key in sorted(value, key=str):
            item = value[key]
            if isinstance(item, (dict, list, tuple)):
                continue
            if item is None:
                continue
            parts.append(f"{key}={item}")
        return "; ".join(parts) if parts else default
    if value is not None and not isinstance(value, (list, tuple)):
        return str(value)
    return default


def _availability_unavailable(value):
    if value is False:
        return True
    if isinstance(value, str):
        return value.strip().lower() in (
            "false", "unavailable", "not-available", "not_available",
            "not-configured", "not_configured", "unsupported")
    return False


def _availability_available(value):
    if value is True:
        return True
    if isinstance(value, str):
        return value.strip().lower() in ("true", "available", "configured")
    return False


def _engine_status_rows(data):
    """Runtime-derived engine coverage rows.

    Only an exact recorded ``completed`` status is treated as execution. Source
    names in findings and capabilities in Section 3 never fabricate a run.
    """
    statuses = data.get("engines") or {}
    availability = data.get("engine_availability") or {}
    details = data.get("engine_details") or {}
    if not isinstance(statuses, dict):
        statuses = {}
    if not isinstance(availability, dict):
        availability = {}
    if not isinstance(details, dict):
        details = {}
    sources = {str(f.get("source") or "").strip().lower()
               for f in data.get("findings") or [] if isinstance(f, dict)}
    normalized = {str(k).strip().lower(): (k, v) for k, v in statuses.items()}
    rows = []
    for key, label, aliases, purpose in ENGINE_CATALOG:
        entry = next((normalized[alias] for alias in aliases if alias in normalized), None)
        source_observed = any(alias in sources for alias in aliases)
        detail = _detail_text(details.get(key) or purpose, purpose)
        if entry:
            original_key, raw_status = entry
            status = raw_status.strip().lower() if isinstance(raw_status, str) else ""
            detail = _detail_text(details.get(original_key) or details.get(key) or purpose,
                                  purpose)
            if status == "completed":
                state, classification = "Executed — completed", "executed"
            elif status == "failed":
                state, classification = "Configured — failed", "failed"
            elif status in ("unavailable", "unsupported"):
                state, classification = "Unavailable — binary not present; execution not attempted.", "unavailable"
            elif status in ("not-applicable", "not_applicable"):
                state, classification = "Not applicable — skipped", "not-applicable"
            elif status in ("skipped", "not-run", "not_run", "not-attempted",
                            "not_attempted"):
                state, classification = "Skipped — not attempted", "skipped"
            else:
                state = f"Not completed — {status or 'status unknown'}"
                classification = "not-completed"
        elif source_observed:
            state = "Finding source recorded — completion not recorded"
            classification = "source-only"
        else:
            available = availability.get(key)
            if _availability_unavailable(available):
                state, classification = "Unavailable — binary not present; execution not attempted.", "unavailable"
                detail = _detail_text(details.get(key), purpose)
            elif _availability_available(available):
                state, classification = "Available — execution not recorded", "available-not-run"
            else:
                state, classification = "Not configured/not attempted — no runtime record", "not-recorded"
        rows.append({"name": label, "status": state, "detail": detail,
                     "classification": classification})

    known = {alias for _, _, aliases, _ in ENGINE_CATALOG for alias in aliases}
    for name, raw_status in sorted(statuses.items(), key=lambda item: str(item[0])):
        if str(name).strip().lower() in known:
            continue
        status = str(raw_status).strip().lower() if not isinstance(raw_status, dict) else ""
        if status == "completed":
            state, classification = "Executed — completed", "executed"
        elif status == "failed":
            state, classification = "Configured — failed", "failed"
        elif status in ("unavailable", "unsupported"):
            state, classification = "Unavailable — binary not present; execution not attempted.", "unavailable"
        else:
            state, classification = f"Not completed — {status or 'status unknown'}", "not-completed"
        rows.append({"name": str(name), "status": state,
                     "detail": _detail_text(details.get(name), "Additional recorded engine status."),
                     "classification": classification})
    return rows


def _enrichment_status_rows(enrichment):
    rows = []
    if not isinstance(enrichment, dict):
        return [("NVD", "Not recorded; no source-use claim is made."),
                ("CISA KEV", "Not recorded; no source-use claim is made.")]
    if enrichment.get("status") in ("not-consulted", "not_consulted"):
        return [("NVD", "Not consulted in this assessment."),
                ("CISA KEV", "Not consulted in this assessment.")]

    feeds = enrichment.get("feeds") or enrichment
    kev = feeds.get("kev") if isinstance(feeds, dict) else None
    nvd = feeds.get("nvd") if isinstance(feeds, dict) else None

    def describe(source, bundle):
        if not isinstance(bundle, dict):
            return "Not recorded; no source-use claim is made."
        if enrichment.get("source") == "live-fetch":
            retrieved = bool(bundle.get("retrieved"))
            return "Retrieved by explicit refresh." if retrieved else "Refresh did not retrieve this source."
        if bundle.get("present"):
            freshness = "fresh" if bundle.get("fresh") else "stale"
            stamp = bundle.get("fetched_at_utc") or "timestamp not recorded"
            return f"Cached {source} data consulted; {freshness}; timestamp {stamp}."
        return f"{source} cache checked; no feed data was present."

    rows.append(("NVD", describe("NVD", nvd)))
    rows.append(("CISA KEV", describe("CISA KEV", kev)))
    return rows


_XSS_STATE_NOTES = (
    "Observed: supplied payload content was reflected in the HTTP response.",
    "Not established: executable browser-side context.",
    "Not tested: browser execution and resulting session impact.",
    "Verification required: controlled browser-side testing.",
)


def _normalized_name(value):
    return " ".join(str(value or "").strip().lower().split())


def _browser_execution_state(data):
    """Return 'not-tested', 'tested' or 'not-recorded' from report state."""
    browser = data.get("browser_execution")
    if isinstance(browser, dict):
        status = str(browser.get("status") or "").strip().lower().replace("_", "-")
        if (status in ("not-tested", "not-run", "not-performed", "not-executed")
                or browser.get("executed") is False or browser.get("tested") is False):
            return "not-tested"
        if (status in ("tested", "completed", "executed", "performed")
                or browser.get("executed") is True or browser.get("tested") is True):
            return "tested"
    elif isinstance(browser, str):
        status = browser.strip().lower().replace("_", "-")
        if status in ("not-tested", "not-run", "not-performed", "not-executed"):
            return "not-tested"
        if status in ("tested", "completed", "executed", "performed"):
            return "tested"

    observations = " ".join(str(o or "") for o in (data.get("observations") or []))
    if "browser execution was not tested" in observations.lower():
        return "not-tested"
    return "not-recorded"


def _is_loopback_fixture(data):
    scope = data.get("assessment_scope")
    if isinstance(scope, dict):
        kind = " ".join(str(scope.get(k) or "") for k in ("kind", "type", "scope"))
        if "loopback" in kind.lower() or "local fixture" in kind.lower():
            return True
    target = str(data.get("target") or "").lower()
    return any(token in target for token in ("127.0.0.1", "localhost", "[::1]"))


def _finding_register(data):
    """One authoritative register used by every PDF section.

    The caller's ``findings`` list is the sole source. This function only adds
    display names and verification posture; it never adds, removes or upgrades
    an observation.
    """
    register = []
    for raw in data.get("findings") or []:
        finding = raw if isinstance(raw, dict) else {"name": str(raw)}
        verified = _is_verified(finding)
        name = _display_finding_name(finding)
        notes = (["Recorded verification state: verified."] if verified else
                 ["Unverified: engine output was recorded; independent verification "
                  "is not recorded."])
        if not verified and _is_unverified_xss(finding):
            notes.extend(_XSS_STATE_NOTES)
            notes.append("If confirmed and exploited, potential impact could include "
                         "unintended script execution in the application's browser "
                         "context. No exploitation, browser execution or session "
                         "impact was demonstrated in this assessment.")
        register.append({
            "finding": finding,
            "raw_name": str(finding.get("name") or ""),
            "template_id": str(finding.get("template_id") or ""),
            "name": name,
            "severity": str(finding.get("severity") or "info").lower(),
            "verification_state": _verification_state(finding),
            "verified": verified,
            "notes": notes,
        })
    return register


def _finding_traceability(data):
    """Format-neutral traceability rows, derived from the same authoritative register.

    Every writer can render this projection, so findings, evidence references and
    verification state stay equivalent across PDF, DOCX and XLSX. No claim is
    upgraded here: the register's verification posture is copied verbatim.
    """
    out = []
    for entry in _finding_register(data):
        finding = entry["finding"]
        out.append({
            "name": entry["name"],
            "severity": entry["severity"],
            "location": str(finding.get("matched_at") or ""),
            "source": str(finding.get("source") or "AEGIS"),
            "verification_state": "Verified" if entry["verified"] else "Unverified",
            "evidence_refs": [str(ref) for ref in (finding.get("evidence_refs") or [])
                              if ref],
        })
    return out


def _provenance_facts(data):
    """Recorded engine/enrichment/scope/certificate facts as stable key/value rows."""
    rows = [("target", str(data.get("target") or ""))]
    for key in ("engines", "engine_availability", "engine_details", "enrichment",
                "browser_execution", "assessment_scope"):
        value = data.get(key)
        if value is None:
            continue
        if isinstance(value, dict):
            rows.extend((f"{key}.{k}", str(v)) for k, v in sorted(value.items()))
        else:
            rows.append((key, str(value)))
    cert = data.get("certificate")
    if isinstance(cert, dict):
        for key in ("status", "engine", "verification_engine", "execution_id"):
            if cert.get(key) is not None:
                rows.append((f"certificate.{key}", str(cert[key])))
    return rows


def _canonical_finding_name(data, raw_name):
    wanted = _normalized_name(raw_name)
    register = data.get("finding_register") or _finding_register(data)
    for entry in register:
        if wanted in {_normalized_name(entry["raw_name"]),
                      _normalized_name(entry["template_id"]),
                      _normalized_name(entry["name"])}:
            return entry["name"]
    return str(raw_name or "")


def _finding_count_phrase(data):
    register = data.get("finding_register") or _finding_register(data)
    total = len(register)
    unverified = sum(not entry["verified"] for entry in register)
    if total == 0:
        return "no findings were recorded"
    if unverified == total:
        return f"{total} unverified observation{'s' if total != 1 else ''} recorded"
    if unverified:
        return (f"{total} recorded finding{'s' if total != 1 else ''}, including "
                f"{unverified} unverified observation{'s' if unverified != 1 else ''}")
    return f"{total} verified finding{'s' if total != 1 else ''} recorded"


def _business_value_label(risk):
    base_label = "Assumed business value (illustrative)"
    risk = risk if isinstance(risk, dict) else {}
    source = str(risk.get("business_value_source") or "").strip().lower()
    if risk.get("customer_supplied") is True or (
            "customer" in source and "not" not in source and "default" not in source):
        return base_label + " — customer-supplied"
    return base_label + " — internal default; not customer-supplied"


def _verification_completed(certificate):
    """A verification claim is valid only with an explicit completed record."""
    if not isinstance(certificate, dict):
        return False
    if certificate.get("completed") is False or certificate.get("verified") is False:
        return False
    status = str(certificate.get("status") or "").strip().lower().replace("_", "-")
    engine = certificate.get("engine")
    if isinstance(engine, dict):
        engine = engine.get("status")
    engine_completed = not engine or str(engine).strip().lower() == "completed"
    recognized = status in ("completed", "verified", "success", "successful", "passed")
    legacy_pass = status.startswith("pass") and engine_completed
    if not engine_completed or not (recognized or legacy_pass):
        return False
    return True


def _limitation_notes(data):
    register = data.get("finding_register") or _finding_register(data)
    rows = data.get("engine_rows") or _engine_status_rows(data)
    notes = []

    notable_states = [row for row in rows
                      if row.get("classification") not in (None, "executed")]
    executed = [row for row in rows if row.get("classification") == "executed"]
    if executed:
        notes.append("Only the engines shown in the actual execution record ran: "
                     + ", ".join(row["name"] for row in executed) + ".")
    else:
        notes.append("Only the engines shown in the actual execution record ran; "
                     "no engine has a completed runtime record in this artifact.")

    not_configured = [row for row in notable_states
                      if row.get("classification") in ("unavailable", "not-recorded",
                                                       "available-not-run")]
    if not_configured:
        notes.append("Engines without a completed runtime record were unavailable or "
                     "had no recorded execution: "
                     + "; ".join(f"{row['name']} ({row['status']})"
                                 for row in not_configured) + ".")

    other_states = [row for row in notable_states
                    if row.get("classification") in ("failed", "skipped",
                                                     "not-applicable", "not-completed",
                                                     "source-only")]
    for row in other_states:
        notes.append(f"{row['name']}: {row['status']}. {row['detail']}")

    unverified = sum(not entry["verified"] for entry in register)
    if unverified:
        notes.append(f"{_finding_count_phrase(data)}. The {unverified} "
                     "unverified observation(s) were not independently verified; "
                     "engine completion does not establish exploitability.")

    browser_state = _browser_execution_state(data)
    if browser_state == "not-tested":
        notes.append("Browser execution was not tested; response reflection alone "
                     "does not establish executable browser-side context or session impact.")
    elif browser_state == "not-recorded" and any(
            _is_unverified_xss(entry["finding"]) for entry in register):
        notes.append("Browser execution and browser-side context were not recorded "
                     "as tested; response reflection alone establishes no browser impact.")

    if _is_loopback_fixture(data):
        notes.append("The assessment covered an authorized loopback fixture only, "
                     "not a customer system.")
        notes.append("The hosting environment and adjacent infrastructure were "
                     "outside the assessment boundary.")

    enrichment = data.get("enrichment")
    if isinstance(enrichment, dict) and str(enrichment.get("status") or "").strip().lower() in (
            "not-consulted", "not_consulted"):
        notes.append("NVD and CISA KEV enrichment was not consulted in this assessment.")
    elif not enrichment:
        notes.append("Enrichment source consultation was not recorded; no NVD or CISA "
                     "KEV use is claimed.")

    if not register:
        notes.append("No findings were recorded by the available probes; this does "
                     "not establish that the target is secure.")
    return notes


def _with_report_state(data):
    """Derive all cross-section truth once, from the single findings register."""
    state = dict(data)
    state["finding_register"] = _finding_register(state)
    state["engine_rows"] = _engine_status_rows(state)
    state["enrichment_rows"] = _enrichment_status_rows(state.get("enrichment"))
    state["limitations"] = _limitation_notes(state)
    return state


def _risk_estimate_valid(risk):
    if not risk:
        return False
    if risk.get("probability_estimate_valid") is False:
        return False
    if risk.get("estimate_status") == "not_estimable":
        return False
    return True


def _engines_all_completed(data):
    """True only when every engaged engine actually completed (WP-08 / F1-22).

    Absolute 'live engine' wording is permitted only for a fully completed engine run.
    Unrecorded, partial or failed coverage produces the honest conditional wording.
    """
    engines = data.get("engines") or {}
    if not isinstance(engines, dict) or not engines:
        return False
    return all(v == "completed" for v in engines.values())


def _finding_has_evidence_payload(finding):
    raw = finding.get("evidence")
    return isinstance(raw, str) and bool(raw.strip())


def _all_findings_have_evidence(data):
    return all(_finding_has_evidence_payload(f) for f in data.get("findings") or [])


def _cover_claim_note(data):
    """Cover-page claim about engine provenance (F1-22)."""
    unverified = sum(not _is_verified(f) for f in data.get("findings") or [])
    verb = "remains" if unverified == 1 else "remain"
    if _engines_all_completed(data) and _all_findings_have_evidence(data):
        return ("Prepared by the AEGIS AI security agent. Recorded observations are "
                "attributed to engines and include source evidence. "
                f"{unverified} {verb} unverified; engine completion does not establish "
                "that an observation is an exploitable vulnerability.")
    if _engines_all_completed(data):
        return ("Prepared by the AEGIS AI security agent. Engine execution completed, but "
                "one or more findings lack a raw evidence payload and are unverified "
                "observations. Engine completion is not independent verification.")
    return ("Prepared by the AEGIS AI security agent. The AI layer only interprets recorded "
            "evidence; engine coverage for this assessment was partial or unrecorded and any "
            "gaps are stated in the report. Findings without a raw evidence payload are "
            "unverified observations.")


def _method_claim_note(data):
    """Methodology claim about engine provenance (F1-22)."""
    if _engines_all_completed(data) and _all_findings_have_evidence(data):
        return ("AEGIS performed the recorded assessment locally. Every observation is "
                "attributed to engine output; an observation is not a confirmed vulnerability "
                "unless a separate verification run records that status.")
    if _engines_all_completed(data):
        return ("AEGIS performed the scan locally using the multi-engine pipeline below. "
                "One or more findings lack a raw evidence payload and are unverified "
                "observations; none is independently retested unless the report records a "
                "verification run.")
    return ("AEGIS performed the scan locally using the multi-engine pipeline below. Engine "
            "coverage was partial or unrecorded: findings reflect only evidence actually "
            "observed by engines that ran. Findings without a raw evidence payload are "
            "unverified observations; no claim of complete live-engine confirmation is made.")


def _report_narrative(data):
    """Deterministic, report-native executive summary built from real assessment
    state. Used instead of the interactive degraded fallback so a finished report
    never embeds provider/status language. Real values only, never fabricated."""
    findings = data.get("findings") or []
    risk = data.get("risk") or {}
    sb = risk.get("severity_breakdown") or {}
    n = len(findings)
    parts = []
    verified = [f for f in findings if _is_verified(f)]
    unverified = n - len(verified)
    if unverified:
        parts.append(
            f"AEGIS recorded {n} observation{'s' if n != 1 else ''}; "
            f"{unverified} {'remain' if unverified != 1 else 'remains'} unverified. "
            "An unverified observation is not a confirmed vulnerability.")
        if not verified:
            parts.append(
                "No vulnerability was independently verified in this assessment. "
                "Customer breach probability and financial impact are not estimated "
                "from unverified observations.")
        elif risk.get("estimate_basis"):
            parts.append("Quantitative estimates use independently verified findings only.")
    elif n:
        parts.append("AEGIS recorded %d independently verified finding%s: %s." % (
            len(verified), "" if len(verified) == 1 else "s",
            ", ".join("%d %s" % (sb.get(k, 0), k) for k in
                       ("critical", "high", "medium", "low", "info") if sb.get(k, 0))))
    else:
        parts.append("No vulnerabilities were confirmed by the available probes in this assessment. "
                     "This does not establish the target is secure; quantitative breach-probability or "
                     "expected-loss estimates are not estimable from the available evidence.")
    # Primary exposure, from the highest-weight driver / top risk (real data).
    drivers = risk.get("drivers") or []
    primary = None
    if drivers:
        primary = max(drivers, key=lambda d: (d.get("weight_pct") or 0))
        primary = primary.get("name")
    top = risk.get("top_risks") or ([risk["top_risk"]] if risk.get("top_risk") else [])
    if primary and (verified or not unverified):
        parts.append("The primary exposure is %s." % _canonical_finding_name(data, primary))
    elif top and (verified or not unverified):
        parts.append("The primary exposure is %s." % _canonical_finding_name(data, str(top[0])))
    # Engine coverage gaps are real limitations, stated without provider language.
    engines = data.get("engines") or {}
    if not engines:
        parts.append("Engine execution status is unrecorded or unknown; conclusions are limited to "
                     "evidence that was actually observed.")
    skipped = [k for k, v in engines.items() if v != "completed"]
    if skipped:
        parts.append("The following engine(s) did not execute or did not complete: %s; conclusions "
                     "exclude that coverage." % ", ".join(sorted(skipped)))
    text = " ".join(parts).rstrip()
    if not text:
        return "No assessment narrative is available yet."
    return text


def _narrative_is_fallback(raw):
    """True when the stored narrative is the interactive degraded notice, which must
    never surface in a finished report."""
    if not raw:
        return True
    return "AI reasoning is temporarily unavailable" in str(raw)


def build(target, fingerprint, findings, attack_path, risk, narrative, fmt="pdf",
          compliance=None, fixes=None, certificate=None, observations=None,
          engines=None, engine_availability=None, engine_details=None,
          enrichment=None, browser_execution=None, assessment_scope=None):
    risk = _qualify_risk(findings or [], risk)
    if any(not _is_verified(f) for f in findings or []):
        # A stored/AI narrative may have been generated from unverified severity.
        # Use deterministic wording that keeps observations separate from risk claims.
        narrative = ""
    data = _base_data(target, fingerprint, findings, attack_path, risk, narrative,
                      compliance, fixes, certificate, observations, engines,
                      engine_availability, engine_details, enrichment,
                      browser_execution, assessment_scope)
    # WP-09 (F1-24): apply registered-secret redaction at the REPORT boundary too, not
    # only at logging. `redactor.redact` builds new dict/list objects, so session data and
    # assessed content passed by the caller are never mutated - only this report copy is.
    # No raw evidence or credentials are written to the audit ledger by this change.
    data = redactor.redact(data)
    settings.PATHS["reports"].mkdir(exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    # Timestamps have only second precision. Include a random per-report suffix so
    # separate sessions (or parallel generations) cannot overwrite one another's
    # file and confuse the session-to-report ownership mapping.
    stem = settings.PATHS["reports"] / f"AEGIS_audit_{stamp}_{uuid4().hex}"

    if fmt == "pdf":
        extension, writer = ".pdf", _to_pdf
    elif fmt == "docx":
        extension, writer = ".docx", _to_docx
    elif fmt == "excel":
        extension, writer = ".xlsx", _to_excel
    else:
        raise ValueError(f"Unknown format: {fmt}")

    report_root = settings.PATHS["reports"].resolve(strict=False)
    final_path = authorize_product_write(
        f"{stem}{extension}", roots=(report_root,))
    # Build beside the final destination so os.replace is atomic on the same
    # filesystem. Keep the real extension for document writers that inspect it.
    staging_path = authorize_product_write(
        final_path.with_name(
            f".{final_path.stem}.tmp{final_path.suffix}"),
        roots=(report_root,))
    try:
        writer(data, str(staging_path))
        os.replace(staging_path, final_path)
    except Exception:
        try:
            staging_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return str(final_path)


def file_sha256(path):
    """Compute SHA-256 hex digest of a generated report file (S7-E02)."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def quarantine_unregistered(path):
    """Keep a published report recoverable without exposing it as a ready report.

    Ownership-persistence failures move the file beneath a hidden subdirectory,
    outside the direct-child contract used by the report list/download routes.
    The move stays on the reports filesystem and uses atomic replacement.
    """
    reports_dir = Path(settings.PATHS["reports"]).resolve()
    try:
        source = Path(path).resolve()
        if source.parent != reports_dir or not source.is_file():
            return None
        quarantine = reports_dir / ".unregistered"
        quarantine.mkdir(exist_ok=True)
        destination = quarantine / source.name
        if destination.exists():
            destination = quarantine / f"{source.stem}_{uuid4().hex}{source.suffix}"
        os.replace(source, destination)
        return str(destination)
    except (OSError, RuntimeError):
        return None


# ===========================================================================
#  Fonts (TrueType -> correct Unicode in every viewer)
# ===========================================================================
def _font_paths():
    import sys
    if sys.platform == "win32":
        font_dirs = [Path("C:/Windows/Fonts")]
    elif sys.platform == "darwin":
        font_dirs = [
            Path("/System/Library/Fonts"),
            Path("/Library/Fonts"),
            Path.home() / "Library" / "Fonts",
        ]
    else:
        font_dirs = [
            Path("/usr/share/fonts"),
            Path("/usr/local/share/fonts"),
            Path.home() / ".local" / "share" / "fonts",
        ]
    candidates = {
        "sans": ["arial.ttf", "DejaVuSans.ttf"],
        "sans_bold": ["arialbd.ttf", "DejaVuSans-Bold.ttf"],
        "sans_italic": ["ariali.ttf", "DejaVuSans-Italic.ttf", "DejaVuSans.ttf"],
        "sans_bolditalic": ["arialbi.ttf", "DejaVuSans-Bold.ttf"],
        "mono": ["consola.ttf", "cour.ttf", "DejaVuSansMono.ttf"],
    }
    found = {}
    for key, names in candidates.items():
        for n in names:
            for d in font_dirs:
                p = d / n
                if p.exists():
                    found[key] = str(p)
                    break
            if key in found:
                break
    if len(found) < 3:
        try:
            import matplotlib
            ttf = Path(matplotlib.get_data_path()) / "fonts" / "ttf"
            for key, n in (("sans", "DejaVuSans.ttf"),
                           ("sans_bold", "DejaVuSans-Bold.ttf"),
                           ("sans_italic", "DejaVuSans-Oblique.ttf"),
                           ("mono", "DejaVuSansMono.ttf")):
                if key not in found and (ttf / n).exists():
                    found[key] = str(ttf / n)
        except Exception:
            pass
    return found


def _styles():
    fonts = _font_paths()
    pdfmetrics.registerFont(TTFont("AXSans", fonts["sans"]))
    pdfmetrics.registerFont(TTFont("AXSans-Bold", fonts["sans_bold"]))
    pdfmetrics.registerFont(TTFont("AXSans-Italic",
                                   fonts.get("sans_italic", fonts["sans"])))
    pdfmetrics.registerFont(TTFont("AXSans-BoldItalic",
                                   fonts.get("sans_bolditalic", fonts["sans_bold"])))
    pdfmetrics.registerFont(TTFont("AXMono", fonts["mono"]))
    pdfmetrics.registerFontFamily(
        "AXSans", normal="AXSans", bold="AXSans-Bold",
        italic="AXSans-Italic", boldItalic="AXSans-BoldItalic")

    S = {}
    def add(name, **kw):
        S[name] = ParagraphStyle(name=name, **kw)

    add("AXKicker", fontName="AXSans-Bold", fontSize=9, textColor=ACCENT,
        spaceAfter=4, leading=12)
    add("AXH", fontName="AXSans-Bold", fontSize=17, textColor=BRAND,
        spaceBefore=14, spaceAfter=6, leading=21)
    add("AXH2", fontName="AXSans-Bold", fontSize=12.5, textColor=BRAND,
        spaceBefore=10, spaceAfter=4, leading=16)
    add("AXH3", fontName="AXSans-Bold", fontSize=10.5, textColor=DARK,
        spaceBefore=8, spaceAfter=3, leading=14)
    add("AXBody", fontName="AXSans", fontSize=9.5, leading=13.8, spaceAfter=4)
    add("AXBodyW", fontName="AXSans", fontSize=9.5, leading=13.8, spaceAfter=4,
        splitLongWords=1)
    add("AXSmall", fontName="AXSans", fontSize=8, textColor=GREY, leading=11.5, spaceAfter=3)
    add("AXMono", fontName="AXMono", fontSize=8, leading=11, textColor=CODE_FG,
        backColor=CODE_BG, spaceAfter=4)
    add("AXMonoWrap", fontName="AXMono", fontSize=8, leading=11, textColor=CODE_FG,
        backColor=CODE_BG, spaceAfter=4, wordWrap="CJK", splitLongWords=1)
    add("AXMonoPlain", fontName="AXMono", fontSize=8.5, leading=12.5)
    add("AXBullet", fontName="AXSans", fontSize=9.5, leading=13.8, leftIndent=10,
        bulletIndent=2, spaceAfter=3)
    add("AXTOC", fontName="AXSans", fontSize=10, leading=17, textColor=DARK)
    add("AXTOCNum", fontName="AXSans-Bold", fontSize=10, leading=17, textColor=ACCENT)
    add("AXCoverTitle", fontName="AXSans-Bold", fontSize=34, textColor=WHITE,
        alignment=TA_CENTER, leading=40)
    add("AXCoverSub", fontName="AXSans", fontSize=13, textColor=WHITE,
        alignment=TA_CENTER, leading=19)
    add("AXCoverMeta", fontName="AXSans", fontSize=10, textColor=WHITE, leading=16)
    add("AXCoverMetaK", fontName="AXSans-Bold", fontSize=10, textColor=GOLD, leading=16)
    return S


# ===========================================================================
#  Content enrichment (deterministic, no LLM needed)
# ===========================================================================
DOCTOR_KB = [
    (["hsts", "strict-transport"],
     "HSTS tells browsers: only ever connect to this site over HTTPS. When it is missing, a browser is free to retry the plain-HTTP version.",
     "An attacker on the same network silently redirects the victim to the http:// version of the site (a technique called SSL stripping) and reads or rewrites everything in transit.",
     "Passwords, session tokens and page content can be intercepted. This is a 'medium' hygiene gap because it needs a network position to exploit.",
     "a building with a secure door that quietly swings open whenever someone pulls the handle the wrong way"),
    (["content-security-policy", "csp"],
     "A Content Security Policy is a whitelist of what scripts and content a page may load. Without it, a single injected script can run unfiltered.",
     "A developer mistake or a stored-XSS payload can execute arbitrary JavaScript with the full trust of the page's origin.",
     "Account takeover, session theft, keylogging and drive-by malware. CSP is one of the strongest defenses against XSS.",
     "a nightclub that lets anyone walk in without checking a guest list"),
    (["x-content-type", "mime-sniff", "nosniff"],
     "X-Content-Type-Options: nosniff tells the browser to trust the declared Content-Type and not guess. Missing it allows MIME sniffing.",
     "An attacker uploads HTML disguised as an image; the browser sniffs it as HTML and renders script in your site's origin.",
     "Stored XSS and malware delivery without a validated file-type check.",
     "a document scanner that prints a bank check as whatever file type it decides the paper is"),
    (["x-frame-options", "clickjack", "frame-ancestors", "frame"],
     "The page can be embedded in another site's <iframe>. Without X-Frame-Options or CSP frame-ancestors, an attacker can frame your login form.",
     "The victim loads a malicious page that invisibly overlays your login on top; clicks land on your form while the attacker watches keystrokes (clickjacking).",
     "Credential theft, silent authorization of payments or permission grants.",
     "a transparent pane of glass you can reach through without being seen"),
    (["referrer-policy"],
     "Referrer-Policy controls how much of the previous URL is sent as the Referer header. Missing it leaks full URLs, including tokens and query strings.",
     "An attacker who runs an external link (analytics, ad, image) receives the full URL the victim came from \u2014 including secret parameters.",
     "Session tokens and one-time codes leaking to third parties.",
     "writing your password on a postcard that everyone who handles it can read"),
    (["permissions-policy"],
     "Permissions-Policy limits which browser features (camera, microphone, geolocation) the page and its iframes may use. Missing it is a hardening gap.",
     "A compromised embedded component can request sensitive device access the page never needed.",
     "Device-privacy abuse and expanded attack surface.",
     "leaving every door in the house unlocked 'just in case'"),
    (["cookie", "secure"],
     "The session cookie is sent over plain HTTP as well as HTTPS because it lacks the Secure flag.",
     "An attacker on the network sniffs the cookie on an http:// request and replays it to log in as the victim.",
     "Complete session hijacking and account takeover.",
     "walking around with your office badge visible on the street"),
    (["cookie", "httponly"],
     "The cookie lacks the HttpOnly flag, so JavaScript on the page can read it via document.cookie.",
     "Any single XSS bug becomes instant session theft \u2014 the attacker reads the cookie directly.",
     "Account takeover from one small script injection.",
     "leaving your house key under the mat and telling everyone where it is"),
    (["cookie", "samesite"],
     "The cookie lacks SameSite, so it is sent on cross-site requests, enabling CSRF-style abuse.",
     "A malicious page triggers a request to the target while the victim's browser automatically attaches the cookie.",
     "State-changing actions (password change, money transfer) performed without consent.",
     "an automatic gate that opens for anyone who looks like a guest"),
    (["plain http", "no tls", "http protocol", "cleartext"],
     "The service is served over plain HTTP with no TLS, so all traffic is unencrypted.",
     "Anyone on the path between user and server can read and modify every byte: credentials, tokens, content.",
     "Total interception risk for a live service.",
     "sending a confidential letter through the mail in an unsealed envelope"),
    (["sqli", "sql injection"],
     "User input is concatenated into SQL queries, so a crafted value can change the query's meaning.",
     "The attacker submits ' OR '1'='1 or a UNION payload to read the database, or stacked queries to modify it.",
     "Full database read/write \u2014 customer data, hashes, credit cards; in some cases command execution.",
     "asking a stranger to read out your bank balance from your screen, unredacted"),
    (["xss", "cross-site"],
     "User input is reflected or stored and rendered without encoding, allowing script injection.",
     "The attacker crafts a URL that echoes <script>alert(...)</script>; any user who opens it runs the attacker's code in the app's origin.",
     "Session theft, account takeover, malware drops, phishing from your own domain.",
     "letting visitors type whatever they want onto the shop's front window"),
    (["command", "rce", "execution", "command injection"],
     "User input reaches an operating-system shell, so a payload can execute commands on the server.",
     "The attacker appends ; whoami, | id or a reverse-shell payload to a parameter that ends up in a system() call.",
     "Complete server compromise, lateral movement into the internal network.",
     "giving a visitor the keys to the server room to 'look around'"),
    (["file inclusion", "lfi", "path traversal", "phpinfo"],
     "A parameter reads a file from disk without validation, so ../ traversal reaches files outside the web root.",
     "The attacker requests /vulnerabilities/fi/?page=../../../../etc/passwd or phpinfo.php to read system and configuration files.",
     "Disclosure of source code, credentials, configs and OS files.",
     "a library where you can wander into the archive and photocopy anything"),
    (["brute", "brute-force", "weak-credentials"],
     "The login endpoint has no lockout or rate limiting, so attackers can guess credentials endlessly.",
     "The attacker tries thousands of username/password combinations (dictionary attack) until one succeeds.",
     "Account compromise via weak or reused passwords.",
     "a door whose lock lets you try a million keys without stopping"),
    (["git", "exposure", "source"],
     "Sensitive files such as .git metadata, backups or config are reachable from the web root.",
     "The attacker downloads .git/config or the .git pack files and rebuilds the application's source code and secrets.",
     "Source-code theft, hardcoded secrets, a roadmap for further attacks.",
     "posting your server's blueprints on the office bulletin board"),
    (["backup", "env", "wp-config", "xmlrpc", "directory listing", "phpinfo"],
     "A sensitive path is publicly reachable: backups, environment files or directory listings.",
     "The attacker downloads backup.zip or reads .env to harvest database credentials and API keys.",
     "Credential disclosure and easy lateral movement.",
     "leaving your filing cabinet in the lobby"),
    (["security.txt", "security-contacts"],
     "A security.txt file is present, which is good practice: it tells researchers how to report flaws responsibly.",
     "This is a positive signal \u2014 it reduces the risk of uncoordinated disclosure.",
     "Improved coordination with the security community.",
     "putting a 'please knock before entering' sign on your door"),
    (["outdated", "cve", "kev", "version"],
     "A known-vulnerable version of a component is running. Patches exist.",
     "The attacker matches the version to public CVEs and uses an existing exploit kit \u2014 sometimes within minutes.",
     "Known-exploited vulnerabilities are the #1 entry point in real breaches.",
     "running old firmware on a lock that has a published master key"),
]
CMD_WHY = [
    ("grep -rniE", "Searches your entire source tree for the dangerous pattern so you can fix every call site \u2014 not just the one the scanner found."),
    ("git grep", "The same search, but git-aware: it only matches tracked files and respects .gitignore, so results are clean and reproducible."),
    ("curl -I", "Sends a HEAD request and prints only the response headers \u2014 the fastest way to see what a server publicly advertises."),
    ("curl -s -X POST", "Issues a real HTTP POST with a payload and prints the status code, so you can observe the server's behavior directly."),
    ("curl -s -o /dev/null -w", "Fetches a URL but discards the body, printing only the HTTP status code \u2014 a quick reachability check for sensitive paths."),
    ("-w '%{http_code}'", "Formats curl's output to show only the HTTP response code, making automation-friendly, unambiguous checks."),
    ("sqlmap", "An automated SQL injection tool that tests parameters, fingerprints the database and can confirm a blind or error-based injection."),
    ("nmap --script ssl-enum-ciphers", "Enumerates the TLS versions and cipher suites a server supports, exposing weak crypto configuration."),
    ("php -r", "Runs a one-line PHP script without a web request \u2014 handy for reading a live PHP setting like disable_functions."),
    ("ini_get(", "Reads a PHP runtime setting to confirm whether dangerous functions are disabled."),
    ("passwd", "Changes a user's password interactively \u2014 the direct fix for default or compromised credentials."),
    ("npm update --save", "Updates project dependencies and records the new versions, closing known-vulnerable packages."),
    ("pip install --upgrade -r", "Upgrades all Python dependencies listed in requirements.txt to current versions."),
    ("apt-get update && apt-get upgrade", "Refreshes the package index and applies all pending OS-level security patches."),
    ("echo 'see report for details'", "A placeholder \u2014 replace it with the specific command from the finding's vendor advisory."),
    ("taskkill", "Forcibly stops a Windows process \u2014 used here only to halt misconfigured services before applying a fix."),
    ("sc config", "Changes a Windows service's startup type, e.g. disabling a service that should not run."),
    ("whoami", "Prints the current user \u2014 in a real test, an attacker runs this first to confirm what privileges they gained."),
    ("reboot", "Restarts the server so configuration changes and patches take effect cleanly."),
]


def _find_doctor(finding):
    hay = " ".join([finding.get("name") or "",
                    finding.get("template_id") or "",
                    " ".join(finding.get("tags") or []),
                    finding.get("info") or ""]).lower()
    best, best_len = None, 0
    for keys, plain, attacker, impact, metaphor in DOCTOR_KB:
        if all(k in hay for k in keys):
            if len(keys) > best_len:
                best = (plain, attacker, impact, metaphor)
                best_len = len(keys)
    return best


def _finding_doctor_content(finding):
    """Plain-English explanation, gated by verification state.

    The generic XSS knowledge-base entry describes a successful injection. It is
    unsuitable for an unverified reflection observation, so that case gets a
    reflection-only explanation with conditional impact language.
    """
    doctor = _find_doctor(finding)
    if not doctor:
        return None
    if not _is_unverified_xss(finding):
        return doctor
    return (
        "The submitted payload content was observed in the HTTP response. This "
        "establishes reflection only; it does not establish that a browser executed "
        "the content or that an exploitable browser-side context was present.",
        "Controlled browser-side testing would be required to determine whether the "
        "reflected content executes in a page context. No browser execution was "
        "performed for this observation.",
        "If confirmed and exploited, potential impact could include unintended script "
        "execution in the application's browser context. No such execution, session "
        "impact or account takeover was demonstrated here.",
        "seeing your own typed words echoed on a shop window — not proof that the "
        "window can be broken",
    )


def _cwe(finding):
    explicit = str(finding.get("cwe") or "").strip()
    cwe_labels = {
        "CWE-942": "Permissive Cross-domain Policy",
        "CWE-525": "Use of Web Browser Cache Containing Sensitive Information",
        "CWE-353": "Missing Support for Integrity Check",
        "CWE-200": "Exposure of Sensitive Information to an Unauthorized Actor",
        "CWE-548": "Exposure of Information Through Directory Listing",
        "CWE-693": "Protection Mechanism Failure",
    }
    if explicit:
        return explicit, cwe_labels.get(explicit, explicit)
    hay = " ".join([finding.get("name") or "",
                    " ".join(finding.get("tags") or []),
                    finding.get("info") or ""]).lower()
    table = [
        (["sqli", "sql injection"], "CWE-89", "SQL Injection"),
        (["xss", "cross-site"], "CWE-79", "Cross-site Scripting"),
        (["unsafe-inline", "unsafe-eval", "csp"], "CWE-79", "Weak Content-Security-Policy"),
        (["cors"], "CWE-942", "Permissive Cross-domain Policy"),
        (["cache-control", "cacheable"], "CWE-525", "Cacheable Sensitive Response"),
        (["sri", "subresource integrity"], "CWE-353", "Missing Integrity Check"),
        (["openapi", "swagger", "actuator", "metrics"], "CWE-200", "Information Disclosure"),
        (["command", "rce"], "CWE-78", "OS Command Injection"),
        (["file inclusion", "lfi", "path traversal"], "CWE-98", "Improper Control of Filename"),
        (["brute"], "CWE-307", "Improper Restriction of Excessive Authentication Attempts"),
        (["cookie", "secure"], "CWE-614", "Sensitive Cookie Without Secure Flag"),
        (["cookie", "httponly"], "CWE-1004", "Sensitive Cookie Without HttpOnly"),
        (["cookie", "samesite"], "CWE-1275", "Sensitive Cookie with Improper SameSite"),
        (["hsts"], "CWE-319", "Cleartext Transmission of Sensitive Information"),
        (["frame", "clickjack"], "CWE-1021", "Improper Restriction of Rendered UI Layers"),
        (["x-content-type", "mime"], "CWE-16", "Configuration"),
        (["git", "exposure", "backup", "env", "wp-config"], "CWE-538", "Insertion of Sensitive Information"),
        (["tls", "plain http", "no tls", "mixed content"], "CWE-319", "Cleartext Transmission of Sensitive Information"),
    ]
    for keys, cwe, name in table:
        if all(k in hay for k in keys):
            return cwe, name
    return None, None


def _cmd_why(cmd):
    for frag, why in CMD_WHY:
        if frag in cmd:
            return why
    return None


def _derive_observations(data):
    obs = list(data.get("observations") or [])
    if obs:
        return obs
    seen = set()
    out = []
    for f in data.get("findings") or []:
        name = f.get("name", "")
        sev = str(f.get("severity", "")).lower()
        if sev != "info" or name in seen:
            continue
        seen.add(name)
        sig = {
            "Missing HSTS": "HSTS not advertised on plain HTTP transport",
            "Missing Content-Security-Policy": "No Content-Security-Policy header set",
            "Missing X-Content-Type-Options": "X-Content-Type-Options not set",
            "Missing X-Frame-Options": "Clickjacking protections not declared",
            "Missing Referrer-Policy": "Referrer-Policy not set",
            "Missing Permissions-Policy": "Permissions-Policy not set",
        }
        for k, v in sig.items():
            if k in name:
                out.append(v)
                break
    if not out:
        out.append("No configuration observations recorded.")
    return out[:40]


def _severity_label(sev):
    return {
        "critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM",
        "low": "LOW", "info": "INFO",
    }.get(str(sev).lower(), str(sev).upper())


def _mapping_limitation(comp):
    """The limitation carried by the compliance mappings, if any.

    Read from the data rather than restated here, so the boundary a reader sees is
    the one the mapper produced and the two cannot drift apart. Returns '' when the
    mappings carry none (hand-written fixtures, or a caller that built them another
    way), in which case the surrounding prose still states that no control was
    assessed.
    """
    for m in comp or []:
        if m.get("limitation"):
            return " " + str(m["limitation"])
    return ""


# ===========================================================================
#  PDF
# ===========================================================================
def _esc(text):
    return str(text or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _css(color):
    """Render a reportlab color as the '#RRGGBB' string Paragraph markup expects."""
    return "#%02X%02X%02X" % (int(color.red * 255), int(color.green * 255),
                              int(color.blue * 255))


def _severity_chart(data, path):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    sev = {k: 0 for k in ("critical", "high", "medium", "low", "info")}
    for f in data["findings"]:
        sev[f.get("severity", "info")] = sev.get(f.get("severity", "info"), 0) + 1
    order = ["critical", "high", "medium", "low", "info"]
    values = [sev[k] for k in order]
    cols = ["#B00020", "#E53935", "#E67E00", "#B8860B", "#90A4AE"]
    fig, ax = plt.subplots(figsize=(6.4, 2.2), dpi=170)
    bars = ax.bar(order, values, color=cols, edgecolor="white", linewidth=1.4,
                  width=0.62)
    for b, v in zip(bars, values):
        if v:
            ax.text(b.get_x() + b.get_width() / 2, b.get_height() + 0.04, str(v),
                    ha="center", fontsize=10, fontweight="bold", color="#263238")
    ax.set_ylim(0, max(max(values), 1) * 1.28)
    ax.set_ylabel("Findings", fontsize=9)
    ax.set_title("Observed findings by severity", fontsize=10.5,
                 fontweight="bold", color="#0B2239")
    ax.spines[["top", "right"]].set_visible(False)
    ax.tick_params(labelsize=9)
    fig.tight_layout()
    fig.savefig(path, format="png", transparent=True)
    plt.close(fig)


def _tstyle(bg=BRAND):
    return TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), bg),
        ("TEXTCOLOR", (0, 0), (-1, 0), WHITE),
        ("FONTNAME", (0, 0), (-1, 0), "AXSans-Bold"),
        ("GRID", (0, 0), (-1, -1), 0.4, LINE),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, LIGHT]),
        ("TOPPADDING", (0, 0), (-1, -1), 4.5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4.5),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
    ])


def _callout(elements, S, title, body, bg=CODE_BG, accent=ACCENT, title_color=DARK):
    inner = [
        [Paragraph(f"<b>{_esc(title)}</b>", ParagraphStyle(
            "cb", parent=S["AXBody"], textColor=title_color, spaceAfter=2))],
        [Paragraph(body, S["AXBody"])],
    ]
    t = Table(inner, colWidths=[A4[0] - 44 * mm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), bg),
        ("LINEBEFORE", (0, 0), (0, -1), 2.5, accent),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
    ]))
    elements.append(t)
    elements.append(Spacer(1, 4 * mm))


def _cover(canvas, doc):
    canvas.saveState()
    canvas.setFillColor(BRAND)
    canvas.rect(0, 0, A4[0], A4[1], fill=1, stroke=0)
    canvas.setFillColor(ACCENT)
    canvas.rect(0, A4[1] - 7 * mm, A4[0], 7 * mm, fill=1, stroke=0)
    canvas.setFillColor(colors.HexColor("#1C4566"))
    canvas.rect(0, 0, A4[0], 12 * mm, fill=1, stroke=0)
    canvas.restoreState()


def _header_footer(canvas, doc):
    canvas.saveState()
    canvas.setFillColor(BRAND)
    canvas.rect(0, A4[1] - 6 * mm, A4[0], 6 * mm, fill=1, stroke=0)
    canvas.setFillColor(GOLD)
    canvas.rect(0, A4[1] - 6 * mm, 40 * mm, 6 * mm, fill=1, stroke=0)
    canvas.setFont("AXSans", 7.5)
    canvas.setFillColor(WHITE)
    canvas.drawString(12 * mm, A4[1] - 4.2 * mm, "AEGIS SECURITY AUDIT")
    canvas.setFillColor(GREY)
    canvas.drawString(12 * mm, 11 * mm, "AEGIS Security Audit  |  Confidential \u2014 authorized testing only")
    canvas.drawRightString(A4[0] - 12 * mm, 11 * mm, f"Page {doc.page}")
    canvas.setStrokeColor(LINE)
    canvas.setLineWidth(0.5)
    canvas.line(12 * mm, 13.5 * mm, A4[0] - 12 * mm, 13.5 * mm)
    canvas.restoreState()


def _section(elements, S, number, title, intro=None):
    elements.append(KeepTogether([
        Paragraph(f"{number}&nbsp;&nbsp;{_esc(title)}", S["AXH"]),
        Spacer(1, 1 * mm),
    ]))
    if intro:
        elements.append(Paragraph(intro, S["AXSmall"]))
        elements.append(Spacer(1, 2 * mm))


def _toc_row(elements, S, num, title, page=None):
    # Single row, three cells: number | title | page. The dot leader is a
    # placeholder that a generated report never ships with: it appears only in
    # the pass-1 build used to measure genuine destination pages.
    page_cell = (f"<b>{page}</b>" if page else "." * 38)
    t = Table([[Paragraph(f"<font color='#C8102E'><b>{num}</b></font>", S["AXTOCNum"]),
                Paragraph(_esc(title), S["AXTOC"]),
                Paragraph(f"<font color='#5A6672'>{page_cell}</font>", S["AXSmall"])]],
              colWidths=[12 * mm, 95 * mm, 55 * mm])
    t.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "BOTTOM"),
        ("ALIGN", (0, 0), (1, 0), "LEFT"),
        ("ALIGN", (2, 0), (2, 0), "RIGHT"),
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ("RIGHTPADDING", (0, 0), (-1, -1), 0),
        ("TOPPADDING", (0, 0), (-1, -1), 0),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 1),
    ]))
    elements.append(t)


_TOC_ENTRIES = [
    ("1", "Executive summary & security assessment"),
    ("2", "Scope, authorization & asset boundary"),
    ("3", "Methodology & assessment workflow"),
    ("4", "Engine coverage, capabilities & limitations"),
    ("5", "Asset & technology profile"),
    ("6", "Risk model & scoring rationale"),
    ("7", "Findings portfolio overview"),
    ("8", "Technical finding dossiers"),
    ("9", "Attack path analysis"),
    ("10", "Risk prioritization & remediation sequencing"),
    ("11", "Remediation playbook"),
    ("12", "Verification & retest strategy"),
    ("13", "Compliance & control mapping"),
    ("14", "Security configuration & observational findings"),
    ("15", "Assessment limitations & untested areas"),
    ("16", "Appendix \u2014 evidence & assessment metadata"),
]


def _locate_section_pages(path):
    """Genuine destination pages, read back from the pass-1 PDF.

    No fabricated numbers: each section heading ('1  Executive summary' - the
    heading Paragraph uses two non-breaking spaces) is matched line-by-line and
    its 1-based page is returned. The TOC page itself never matches because its
    rows render the number and the title in separate cells/lines.
    """
    import re
    import fitz
    doc = fitz.open(path)
    pages = {}
    try:
        for num, title in _TOC_ENTRIES:
            pat = re.compile(r"^%s\s+%s$" % (re.escape(num), re.escape(title)))
            hit = None
            for i, page in enumerate(doc):
                for line in page.get_text().splitlines():
                    if pat.match(line.strip()):
                        hit = i + 1
                        break
                if hit:
                    break
            pages[title] = hit or 1
    finally:
        doc.close()
    return pages


def _genuine_attack_path(ap):
    """A Section 9 attack path may only render when the stored path carries genuine
    evidence-backed relationships/prerequisites between steps. A list of flat per-finding
    stubs (no prerequisite/relationship/edge data) is NOT a chained attack path and must
    not be presented as one."""
    if not ap:
        return False
    steps = ap.get("steps") or []
    if not steps:
        return False
    rel_fields = ("prerequisite", "prereq", "requires", "depends_on", "need",
                  "precondition", "preconditions")
    if ap.get("edges") or ap.get("relationships") or ap.get("graph"):
        return True
    for s in steps:
        for f in rel_fields:
            if s.get(f):
                return True
    return False


def _to_pdf(data, path):
    try:
        import fitz  # noqa: F401  - only needed when PDF reading is available
        tmp = str(Path(path).with_name(Path(path).name + ".pass1.pdf"))
        _pdf_build(data, tmp, toc_pages=None)
        pages = _locate_section_pages(tmp)
    except Exception:
        pages = None
    finally:
        try:
            Path(tmp).unlink(missing_ok=True)
        except Exception:
            pass
    # Second pass: the tables of contents now carry the REAL page numbers read
    # back from the first pass. Layout is identical except for the short page
    # numerals, so pagination cannot drift between passes.
    _pdf_build(data, path, toc_pages=pages)


def _pdf_build(data, path, toc_pages=None):
    data = _with_report_state(data)
    doc = SimpleDocTemplate(path, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
                            topMargin=16 * mm, bottomMargin=18 * mm,
                            title="AEGIS Security Audit", author="AEGIS AI Security Agent")
    S = _styles()
    elements = []

    chart_path = settings.SCAN_WORKDIR / "severity_chart.png"
    has_chart = False
    try:
        _severity_chart(data, chart_path)
        has_chart = chart_path.exists()
    except Exception:
        has_chart = False

    # ---------------- cover ----------------
    elements.append(Spacer(1, 52 * mm))
    elements.append(Paragraph("AEGIS", S["AXCoverTitle"]))
    elements.append(Spacer(1, 2 * mm))
    elements.append(Paragraph("AI Security Audit Report", S["AXCoverSub"]))
    elements.append(Spacer(1, 4 * mm))
    elements.append(Paragraph(
        f"<font color='#B8860B'><b>CONFIDENTIAL</b></font>  |  "
        f"<font color='#B8C4D0'>Authorized testing only</font>", S["AXCoverSub"]))
    elements.append(Spacer(1, 26 * mm))

    risk = data["risk"]
    register = data["finding_register"]
    sev_counts = {}
    for entry in register:
        sev_counts[entry["severity"]] = sev_counts.get(entry["severity"], 0) + 1
    chips = "    ".join(
        f"<font color='{SEV_HEX.get(k, '#5A6672')}'><b>{sev_counts[k]}</b></font>"
        f"<font color='#B8C4D0'> {k}</font>"
        for k in ("critical", "high", "medium", "low", "info") if sev_counts.get(k))
    count_phrase = _finding_count_phrase(data)

    estimate_valid = _risk_estimate_valid(risk)
    prob_cover = "not estimable" if not estimate_valid else f"{risk.get('probability', 0)}%"
    if estimate_valid:
        score_display = f"{risk.get('score', 0)} / 100"
        score_note = f"({prob_cover} breach prob. / 12 mo)"
    else:
        score_display = "not estimable"
        score_note = "(quantitative estimates not estimable from available evidence)"
    cover_rows = [
        [Paragraph("TARGET", S["AXCoverMetaK"]),
         Paragraph(f"<font color='white'><b>{_esc(data['target'])}</b></font>", S["AXCoverMeta"])],
        [Paragraph("ASSESSED ON", S["AXCoverMetaK"]),
         Paragraph(_esc(data["generated"]), S["AXCoverMeta"])],
        [Paragraph("FINAL URL", S["AXCoverMetaK"]),
         Paragraph(_esc(data.get("final_url") or data["target"]), S["AXCoverMeta"])],
        [Paragraph("RISK SCORE", S["AXCoverMetaK"]),
         Paragraph(f"<font color='white'><b>{score_display}</b></font>  "
                   f"<font color='#B8C4D0'>{score_note}</font>",
                   S["AXCoverMeta"])],
        [Paragraph("FINDINGS / OBSERVATIONS", S["AXCoverMetaK"]),
         Paragraph(f"<font color='#B8C4D0'>{count_phrase}; {chips}</font>",
                   S["AXCoverMeta"])],
    ]
    ct = Table(cover_rows, colWidths=[46 * mm, 110 * mm])
    ct.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#12324F")),
        ("LINEBELOW", (0, 0), (-1, -2), 0.4, colors.HexColor("#2A4E72")),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]))
    elements.append(ct)
    elements.append(Spacer(1, 10 * mm))
    elements.append(Paragraph(
        _cover_claim_note(data),
        ParagraphStyle("cf", parent=S["AXCoverMeta"], textColor=colors.HexColor("#8FA3B8"))))
    elements.append(PageBreak())

    # ---------------- table of contents ----------------
    # The \u21b3 arrow prefix rendered as a missing-glyph square in Arial (not in
    # that font's coverage) — replace with a font-safe bullet marker.
    _section(elements, S, "\u2022", "Table of contents", None)
    for num, title in _TOC_ENTRIES:
        page = (toc_pages or {}).get(title) if toc_pages else None
        _toc_row(elements, S, num, title, page=page)
    elements.append(Spacer(1, 8 * mm))
    elements.append(Paragraph(
        "<b>How to read this report.</b> Section 7 lists recorded findings and their "
        "evidence posture; an item remains unverified unless Section 12 records a real "
        "verification run. Section 8 explains each one in plain English (the doctor layer) with the "
        "evidence AEGIS collected. Section 9 sets out a chained attack path when the "
        "findings genuinely support one, Section 10 sequences remediation and Section "
        "11 gives the exact commands. Section 13 maps the findings to compliance "
        "frameworks and Section 12 confirms what a re-scan actually verified. If you "
        "only read one thing, read the executive summary on the next page.",
        S["AXSmall"]))
    elements.append(PageBreak())

    # ---------------- 1. executive summary ----------------
    _section(elements, S, "1", "Executive summary & security assessment")
    elements.append(Paragraph(
        "<b>Risk assessment summary.</b> This report summarizes recorded findings and "
        "the residual exposure for the assessed target.", S["AXSmall"]))
    estimate_valid = _risk_estimate_valid(risk)
    prob_display = "not estimable" if not estimate_valid else f"{risk.get('probability', 0)}%"
    loss_display = "not estimable" if not estimate_valid else f"${risk.get('expected_loss', 0):,}"
    if estimate_valid:
        score_display = f"{risk.get('score', 0)} / 100"
    else:
        score_display = "not estimable"
    _metric = ParagraphStyle("metric", fontName="AXSans", fontSize=8.5, leading=11.5,
                             textColor=DARK, splitLongWords=1)
    _metric_value = ParagraphStyle("metric_value", fontName="AXSans-Bold", fontSize=8.5,
                                   leading=11.5, textColor=DARK, splitLongWords=1)
    metric_rows = [
        ("Risk score (model-derived)", score_display),
        ("Breach probability (model-derived, 12 months)", prob_display),
        ("Expected financial loss (illustrative) \u2014 model assumption", loss_display),
        (_business_value_label(risk), f"${risk.get('base', 0):,}"),
        ("Observed findings / observations (verification shown separately)",
         str(len(data["finding_register"]))),
        ("Assessment confidence (model-derived)", f"{risk.get('confidence', 'n/a')}"),
    ]
    rows = [
        [Paragraph(_esc(label), _metric),
         Paragraph(f"<b>{_esc(value)}</b>", _metric_value)]
        for label, value in metric_rows
    ]
    t = Table([["Metric", "Value"]] + rows, colWidths=[80 * mm, 70 * mm])
    t.setStyle(_tstyle())
    elements.append(t)
    elements.append(Paragraph(
        "Illustrative model assumption - not client supplied. The risk score, breach "
        "probability and expected financial loss are model-derived from recorded "
        "assessment evidence, not measured outcomes. The assumed business value is an "
        "internal modelling default, not a customer-supplied value; it scales the "
        "illustrative, non-actuarial loss figure. These figures are not customer-specific "
        "predictions or independently validated actuarial results.",
        S["AXSmall"]))
    if has_chart:
        elements.append(Spacer(1, 5 * mm))
        elements.append(Image(chart_path, width=150 * mm, height=52 * mm))

    elements.append(Paragraph("1.1  Interpretation", S["AXH2"]))
    if _narrative_is_fallback(data.get("risk_narrative")):
        elements.append(Paragraph(_report_narrative(data), S["AXBody"]))
    else:
        elements.append(Paragraph(data["risk_narrative"], S["AXBody"]))

    if data["finding_register"]:
        elements.append(Paragraph("1.2  Highest-priority findings / observations", S["AXH2"]))
        top = sorted(data["finding_register"],
                     key=lambda e: {"critical": 0, "high": 1,
                                    "medium": 2, "low": 3, "info": 4}.get(e["severity"], 5))[:5]
        for entry in top:
            col = SEV_HEX.get(entry["severity"], "#5A6672")
            state = "Verified" if entry["verified"] else "Unverified observation"
            suffix = "" if entry["verified"] else (
                " (provisional engine-assigned severity; not independently confirmed)")
            elements.append(Paragraph(
                f"<bullet>&bull;</bullet>"
                f"<font color='{col}'><b>{_severity_label(entry['severity'])}</b></font>  "
                f"{_esc(entry['name'])}{_esc(suffix)} \u2014 {_esc(state)} \u2014 "
                f"<font color='#5A6672'>{_esc(entry['finding'].get('matched_at') or '')}</font>",
                ParagraphStyle("hl", parent=S["AXBody"], leftIndent=8, bulletIndent=0)))
        if (any(not entry["verified"] for entry in top)
                and _browser_execution_state(data) != "tested"):
            elements.append(Paragraph(
                "HIGH and other severities above are provisional engine-assigned "
                "classifications for recorded observations, not independently confirmed "
                "vulnerability severities. Browser execution and exploitability were not "
                "established in this assessment.", S["AXSmall"]))
    elements.append(PageBreak())

    # ---------------- 2. scope, authorization & asset boundary ----------------
    _section(elements, S, "2", "Scope, authorization & asset boundary")
    rows = [["Boundary", "Detail"]] + [
        [Paragraph(f"<b>{_esc(k)}</b>",
                   ParagraphStyle("bk", parent=S["AXBody"])),
         Paragraph(_esc(v), S["AXBodyW"])]
        for k, v in [
            ["In-scope target", data["target"]],
            ["Final URL", data.get("final_url") or data["target"]],
            ["Assessment date", data["generated"]],
            ["Authorization", "Authorized testing only \u2014 operator-supplied target"],
            ["Report class", "Confidential"],
        ]
    ]
    t = Table(rows, colWidths=[46 * mm, 110 * mm])
    t.setStyle(_tstyle())
    elements.append(t)
    elements.append(Spacer(1, 4 * mm))
    if _is_loopback_fixture(data):
        elements.append(Paragraph(
            "Authorized scope: this assessment covered the controlled loopback fixture "
            "shown above only. It was not a customer system; hosting infrastructure and "
            "adjacent services were outside the assessment boundary.", S["AXBody"]))
    if data["products"]:
        elements.append(Paragraph(
            f"The asset boundary covers the supplied target and the URLs discovered "
            f"within it. The scan confirmed {len(data['products'])} fingerprinted "
            f"product(s), detailed in Section 5.", S["AXBody"]))
    else:
        elements.append(Paragraph(
            "The asset boundary covers the supplied target and the URLs discovered "
            "within it. No specific product versions were fingerprinted.",
            S["AXBody"]))
    elements.append(Paragraph("Scope controls", S["AXH2"]))
    for note in [
        "Testing was limited to the supplied target and URLs discovered within it.",
        "DeepScan authentication probes only run against lab-class targets such as DVWA; production targets are scanned passively.",
        "This report is intended for the system owner or an authorized tester. Do not reuse it as authorization to test any other system.",
    ]:
        elements.append(Paragraph(f"<bullet>&bull;</bullet> {_esc(note)}",
                                  ParagraphStyle("sc", parent=S["AXBody"],
                                                 leftIndent=8, bulletIndent=0)))

    # ---------------- 3. methodology & assessment workflow ----------------
    _section(elements, S, "3", "Methodology & assessment workflow")
    elements.append(Paragraph("3.1  Assessment scope & methodology", S["AXH2"]))
    elements.append(Paragraph(_method_claim_note(data), S["AXBody"]))
    elements.append(Spacer(1, 2 * mm))
    elements.append(Paragraph(
        "The table below describes supported capabilities only. It is not an execution "
        "log and does not mean that every listed engine ran.", S["AXSmall"]))
    rows = [["Supported capability", "Description (not an execution record)"]] + [
        [Paragraph(f"<b>{_esc(step)}</b>",
                   ParagraphStyle("wk", parent=S["AXBody"])),
         Paragraph(_esc(desc), S["AXBodyW"])]
        for step, desc in METHODOLOGY
    ]
    t = Table(rows, colWidths=[40 * mm, 130 * mm])
    t.setStyle(_tstyle())
    elements.append(t)
    elements.append(Spacer(1, 3 * mm))
    elements.append(Paragraph(
        "Active payload phases run only when the matching engine completed; an "
        "unavailable engine leaves its phase unexecuted and no evidence from it is "
        "claimed. The exact engine execution set is stated in Section 4.",
        S["AXSmall"]))

    # ---------------- 4. engine coverage, capabilities & limitations ----------------
    _section(elements, S, "4", "Engine coverage, capabilities & limitations")
    elements.append(Paragraph(
        "An engine marked completed executed and returned evidence for this "
        "assessment. Engines that did not complete are listed so the coverage "
        "limitation is explicit. Capabilities of each engine are described in "
        "Section 3.", S["AXSmall"]))
    elements.append(Spacer(1, 2 * mm))
    engine_rows = data["engine_rows"]
    elements.append(Paragraph(
        "An engine is counted as executed only when runtime metadata records it as "
        "completed. Capability descriptions in Section 3 and finding source names never "
        "fabricate a run. Only the engines shown in the actual execution record ran.",
        S["AXSmall"]))
    elements.append(Paragraph("4.1  Runtime engine coverage", S["AXH2"]))
    ep = ParagraphStyle("ep", fontName="AXSans", fontSize=8, leading=10.8,
                        textColor=DARK, splitLongWords=1)
    mrows = [["Engine", "Runtime state", "Evidence / limitation detail"]]
    for row in engine_rows:
        mrows.append([
            Paragraph(_esc(row["name"]), ep),
            Paragraph(_esc(row["status"]), ep),
            Paragraph(_esc(row["detail"]), ep),
        ])
    mt = Table(mrows, colWidths=[38 * mm, 44 * mm, 88 * mm], repeatRows=1)
    mt.setStyle(_tstyle())
    elements.append(mt)

    not_executed = [row for row in engine_rows
                    if row["classification"] != "executed"]
    if not_executed:
        elements.append(Spacer(1, 3 * mm))
        _callout(elements, S, "Coverage not provided by executed engines",
                 "; ".join(f"{row['name']}: {row['status']}" for row in not_executed) + ".",
                 accent=ACCENT, title_color=DARK)
    elif _engines_all_completed(data):
        elements.append(Paragraph(
            "Every engine in the runtime record completed. This states execution only; "
            "it does not establish that any observation was independently verified.",
            S["AXSmall"]))
    else:
        elements.append(Paragraph(
            "Engine execution status is unrecorded or unknown; coverage cannot be confirmed.",
            S["AXSmall"]))

    nuclei_row = next((row for row in engine_rows
                       if _normalized_name(row["name"]) == "nuclei"), None)
    if nuclei_row and nuclei_row["classification"] == "unavailable":
        elements.append(Paragraph(
            "Nuclei was unavailable/unsupported for validated deployment in this "
            "environment; no Nuclei template execution was attempted or is claimed.",
            S["AXSmall"]))
    elements.append(Paragraph(
        "An engine completing means it ran and returned output; it does not mean each "
        "observation was independently reproduced. Findings remain unverified until a "
        "verification run is recorded.", S["AXSmall"]))
    elements.append(Spacer(1, 3 * mm))

    elements.append(Paragraph("4.2  Enrichment source consultation", S["AXH2"]))
    erows = [["Source", "Consultation status"]] + [
        [Paragraph(_esc(source), ep), Paragraph(_esc(status), ep)]
        for source, status in data["enrichment_rows"]
    ]
    et = Table(erows, colWidths=[45 * mm, 125 * mm], repeatRows=1)
    et.setStyle(_tstyle())
    elements.append(et)
    elements.append(Paragraph(
        "Enrichment status above is derived from runtime metadata. A supported source "
        "is never described as consulted unless that consultation was recorded.",
        S["AXSmall"]))
    elements.append(Spacer(1, 4 * mm))

    # ---------------- 5. asset & technology profile ----------------
    _section(elements, S, "5", "Asset & technology profile")
    if data["products"]:
        rows = [["Product", "Version", "Evidence"]]
        # D2: product evidence is a Paragraph cell so long evidence strings wrap.
        pp = ParagraphStyle("pp", fontName="AXSans", fontSize=8.5, leading=11.5,
                            textColor=DARK, splitLongWords=1)
        for p in data["products"]:
            rows.append([Paragraph(_esc(p["product"]), pp),
                         Paragraph(_esc(p.get("version") or "unknown"), pp),
                         Paragraph(_esc(p.get("evidence") or ""), pp)])
        t = Table(rows, colWidths=[45 * mm, 30 * mm, 95 * mm])
        t.setStyle(_tstyle())
        elements.append(t)
    else:
        elements.append(Paragraph("No specific products were fingerprinted.", S["AXBody"]))
    if data.get("title"):
        elements.append(Paragraph(
            f"Page title: <i>{_esc(data['title'])}</i>", S["AXBody"]))
    if data.get("observations"):
        elements.append(Paragraph("5.1  Server observations", S["AXH2"]))
        for o in data["observations"][:8]:
            elements.append(Paragraph(f"<bullet>&bull;</bullet> {_esc(o)}",
                                      ParagraphStyle("ob", parent=S["AXBody"],
                                                     leftIndent=8, bulletIndent=0)))

    # ---------------- 6. risk model & scoring rationale ----------------
    _section(elements, S, "6", "Risk model & scoring rationale")
    sb = risk.get("severity_breakdown") or {}
    rows = [["Severity", "Count"]]
    for k in ("critical", "high", "medium", "low", "info"):
        rows.append([k, str(sb.get(k, 0))])
    t = Table(rows, colWidths=[85 * mm, 85 * mm])
    t.setStyle(_tstyle())
    for i, k in enumerate(("critical", "high", "medium", "low", "info"), 1):
        color = SEV_COLORS.get(k, GREY)
        t.setStyle(TableStyle([("TEXTCOLOR", (0, i), (0, i), color),
                               ("FONTNAME", (0, i), (0, i), "AXSans-Bold")]))
    elements.append(t)
    elements.append(Spacer(1, 5 * mm))

    elements.append(Paragraph("6.1  How the score is derived", S["AXH2"]))
    elements.append(Paragraph(
        "AEGIS scores the finding set on three axes: likelihood (how reachable and "
        "exploitable each weakness is), impact (what an attacker gains, mapped to a "
        "monetary value for your assumed business value), and exposure (whether the "
        "weakness is internet-facing, credential-free or known-exploited). The result "
        "is normalized to a 0-100 score and a 12-month breach probability.",
        S["AXBody"]))
    elements.append(Paragraph(
        "Measured evidence consists only of the recorded responses, headers and engine "
        "observations in this report. The score, probability, loss figure and weights "
        "below are model-derived. The business-value input is an internal default unless "
        "the executive summary explicitly identifies a customer-supplied value; the "
        "loss figure is illustrative and non-actuarial.", S["AXSmall"]))

    if risk.get("drivers"):
        elements.append(Paragraph("6.2  Top risk drivers", S["AXH2"]))
        _rd = ParagraphStyle("rd", fontName="AXSans", fontSize=8.5, leading=11.5,
                             textColor=DARK, splitLongWords=1)
        rows = [["#", "Finding", "Severity", "Weight"]]
        for i, d in enumerate(risk["drivers"], 1):
            sev = str(d.get("severity", "")).lower()
            sev_col = SEV_HEX.get(sev, "#5A6672")
            rows.append([
                Paragraph(f"<b>{_esc(str(i))}</b>", _rd),
                Paragraph(_esc(_canonical_finding_name(data, d.get("name", ""))), _rd),
                Paragraph(f"<font color='{sev_col}'><b>{_esc(sev)}</b></font>", _rd),
                Paragraph(f"<b>{_esc(str(d.get('weight_pct', 0)))}%</b>", _rd),
            ])
        t = Table(rows, colWidths=[10 * mm, 96 * mm, 32 * mm, 32 * mm])
        t.setStyle(_tstyle())
        # header row stays plain; body rows are Paragraphs so severity markup renders
        # as styled text and long finding names wrap inside their own column.
        elements.append(t)

    if risk.get("top_risks"):
        elements.append(Paragraph(
            "Highest-severity findings: " + ", ".join(
                f"<font color='#0B2239'><b>{_esc(_canonical_finding_name(data, r))}</b></font>"
                for r in risk["top_risks"]),
            S["AXBody"]))
    if _narrative_is_fallback(data.get("risk_narrative")):
        _callout(elements, S, "Risk narrative", _report_narrative(data),
                 bg=BRAND_SOFT, accent=BRAND)
    elif data.get("risk_narrative"):
        _callout(elements, S, "Risk narrative", data["risk_narrative"],
                 bg=BRAND_SOFT, accent=BRAND)

    # ---------------- 7. findings portfolio overview ----------------
    _section(elements, S, "7", "Findings portfolio overview")
    if not data["finding_register"]:
        elements.append(Paragraph(
            "No findings were recorded by the available probes in this assessment. "
            "This does not establish the target is secure. Later sections therefore "
            "contain no attack path, compliance exceptions or remediation tasks.",
            S["AXBody"]))
    else:
        elements.append(Paragraph("7.1  Findings register", S["AXH2"]))
        elements.append(Paragraph(
            f"{_finding_count_phrase(data)}. This register is the authoritative set "
            "for the entire report; every section derives its count, severity and "
            "verification state from it. A recorded observation remains unverified "
            "unless a separate verification run is recorded.", S["AXSmall"]))
        elements.append(Spacer(1, 2 * mm))
        rows = [["#", "Severity", "Finding / observation", "Location", "Source", "State"]]
        # Wrap Finding/Location/Source in Paragraph cells (row auto-height, no
        # truncation): long finding titles reflow inside their own column instead
        # of drawing one unwrapped line that crosses into Location/Source.
        _fr = ParagraphStyle("fr", fontName="AXSans", fontSize=8, leading=10.5,
                             textColor=DARK, splitLongWords=1)
        _frb = ParagraphStyle("frb", fontName="AXSans-Bold", fontSize=8,
                              leading=10.5, textColor=DARK, splitLongWords=1)
        for i, entry in enumerate(data["finding_register"], 1):
            f = entry["finding"]
            state = "Verified" if entry["verified"] else "Unverified"
            rows.append([
                Paragraph(f"<b>{_esc(str(i))}</b>", _fr),
                Paragraph(f"<b>{_esc(_severity_label(entry['severity']))}</b>", _frb),
                Paragraph(_esc(entry["name"]), _fr),
                Paragraph(_esc(f.get("matched_at") or ""), _fr),
                Paragraph(_esc(f.get("source", "AEGIS")), _fr),
                Paragraph(_esc(state), _fr),
            ])
        t = Table(rows, colWidths=[8 * mm, 18 * mm, 49 * mm, 43 * mm, 27 * mm, 25 * mm],
                  repeatRows=1)
        t.setStyle(_tstyle())
        for i, entry in enumerate(data["finding_register"], 1):
            color = SEV_COLORS.get(entry["severity"], GREY)
            t.setStyle(TableStyle([("TEXTCOLOR", (1, i), (1, i), color)]))
        elements.append(t)
        elements.append(Spacer(1, 6 * mm))

        # ---------------- 8. technical finding dossiers ----------------
    _section(elements, S, "8", "Technical finding dossiers")
    if not data["finding_register"]:
        elements.append(Paragraph(
            "No findings were recorded to document in this section.", S["AXBody"]))
    for i, entry in enumerate(data["finding_register"], 1):
        f = entry["finding"]
        sev = entry["severity"]
        color = SEV_HEX.get(sev, "#5A6672")
        head = [Paragraph(f"<font color='{color}'>{_severity_label(sev)}</font>"
                          f"&nbsp;&nbsp;<b>{_esc(entry['name'])}</b>",
                          ParagraphStyle("fh", parent=S["AXH2"],
                                         spaceBefore=8, spaceAfter=3))]
        t = Table([head], colWidths=[170 * mm])
        t.setStyle(TableStyle([
            ("LINEBELOW", (0, 0), (-1, 0), 0.8, color),
            ("LEFTPADDING", (0, 0), (-1, -1), 0),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
        ]))
        elements.append(t)
        meta = f"Source: <b>{_esc(f.get('source', 'AEGIS'))}</b>"
        meta += ("  |  <b>Unverified observation</b>  |  "
                 "<font color='#5A6672'>Severity label is provisional</font>"
                 if not entry["verified"] else "  |  <b>Verified</b>")
        if f.get("exploited"):
            meta += "  |  <font color='#B00020'><b>Exploited during testing</b></font>"
        elements.append(Paragraph(meta, S["AXSmall"]))
        elements.append(Paragraph(
            f"Location: <font face='AXMono' color='#0B3D2E'>{_esc(f.get('matched_at') or 'n/a')}</font>",
            S["AXSmall"]))

        elements.append(Paragraph("What was found", S["AXH3"]))
        elements.append(Paragraph(_esc(f.get("info") or "No description provided."),
                                  S["AXBody"]))

        elements.append(Paragraph("Verification posture", S["AXH3"]))
        for note in entry["notes"]:
            elements.append(Paragraph(f"<bullet>&bull;</bullet> {_esc(note)}",
                                      ParagraphStyle("vfn", parent=S["AXBody"],
                                                     leftIndent=8, bulletIndent=0)))
        refs = [str(ref) for ref in (f.get("evidence_refs") or []) if ref]
        elements.append(Paragraph(
            "Evidence references: "
            + (_esc(", ".join(refs)) if refs else "none recorded"),
            S["AXSmall"]))

        doctor = _finding_doctor_content(f)
        if doctor:
            plain, attacker, impact, metaphor = doctor
            elements.append(Paragraph("Doctor's note \u2014 in plain English", S["AXH3"]))
            elements.append(Paragraph(plain, S["AXBody"]))
            path_title = ("Potential attacker path (conditional; not demonstrated)"
                          if not entry["verified"] else "What an attacker does with it")
            impact_title = ("Potential impact if confirmed and exploited"
                            if not entry["verified"] else "Impact if exploited")
            _callout(elements, S, path_title, attacker,
                     bg=colors.HexColor("#FDECEA"), accent=ACCENT)
            _callout(elements, S, impact_title, impact,
                     bg=BRAND_SOFT, accent=BRAND)
            elements.append(Paragraph(
                f"<i>Think of it like: {_esc(metaphor)}.</i>", S["AXSmall"]))
            elements.append(Spacer(1, 2 * mm))

        if _finding_has_evidence_payload(f):
            elements.append(Paragraph(
                "Response-derived source evidence (provenance preserved)", S["AXH3"]))
            ev = str(f["evidence"])[:700]
            elements.append(Paragraph(_esc(ev), S["AXMonoWrap"]))
        else:
            elements.append(Paragraph(
                "Evidence gap: the source supplied no raw evidence payload. Treat this "
                "as an unverified observation; no evidence record was generated.",
                S["AXSmall"]))

        if f.get("false_positive_notes"):
            elements.append(Paragraph(
                f"<b>False-positive considerations:</b> {_esc(str(f['false_positive_notes']))}",
                S["AXSmall"]))

        cwe, cwe_name = _cwe(f)
        tags = ", ".join((f.get("tags") or [])[:10])
        refs = []
        if cwe:
            refs.append(f"<a color='#0B2239'><b>{cwe}</b></a> ({_esc(cwe_name)})")
        if f.get("owasp"):
            refs.append(_esc(str(f["owasp"])))
        else:
            refs.append("OWASP Top 10")
        conf_note = f"  |  Confidence: {_esc(str(f['confidence']))}" if f.get("confidence") else ""
        elements.append(Paragraph(
            f"References: {', '.join(refs)}{conf_note}"
            + (f"  |  Tags: <font color='#5A6672'>{_esc(tags)}</font>" if tags else ""),
            S["AXSmall"]))
        elements.append(Spacer(1, 4 * mm))

    elements.append(PageBreak())

    # ---------------- 9. attack path analysis ----------------
    _section(elements, S, "9", "Attack path analysis")
    ap = data["attack_path"]
    if not _genuine_attack_path(ap):
        elements.append(Paragraph(
            "No evidence-backed multi-step attack path was derived from this "
            "assessment. The findings are reported individually in Section 7 and "
            "Section 8; remediation is sequenced in Section 10 without claiming a "
            "cross-step chain that was not observed.", S["AXBody"]))
    else:
        if ap.get("narrative"):
            elements.append(Paragraph(_esc(ap["narrative"]), S["AXBody"]))
            elements.append(Spacer(1, 3 * mm))
        steps = ap.get("steps") or []
        for i, s in enumerate(steps, 1):
            # One flat 2-column table per step: kicker + label column (25mm) and
            # title/value column (133mm). Every cell holds EXACTLY ONE flowable.
            srows = [[Paragraph(f"STEP {i}", S["AXKicker"]),
                      Paragraph(f"<b>{_esc(s.get('title') or '')}</b>",
                                ParagraphStyle("st", parent=S["AXH2"],
                                               spaceBefore=0, spaceAfter=3))]]
            for label, val in (("Attacker action", s.get("action")),
                               ("Tool / technique", s.get("tool")),
                               ("Why it works", s.get("why")),
                               ("Prerequisite", s.get("prerequisite") or s.get("prereq")),
                               ("Impact", s.get("impact")),
                               ("Remediation", s.get("fix"))):
                if val:
                    srows.append([Paragraph(f"<b>{label}</b>", S["AXSmall"]),
                                  Paragraph(_esc(val), S["AXBodyW"])])
            if s.get("example"):
                srows.append([Paragraph("Demonstration (how the attacker does it):",
                                        S["AXSmall"]),
                              Paragraph(_esc(str(s["example"])[:650]),
                                        S["AXMonoWrap"])])
            step = Table(srows, colWidths=[25 * mm, 133 * mm], repeatRows=1)
            step.setStyle(TableStyle([
                ("BOX", (0, 0), (-1, -1), 0.6, LINE),
                ("GRID", (0, 0), (-1, -1), 0.4, LINE),
                ("BACKGROUND", (0, 0), (-1, -1), WHITE),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("LEFTPADDING", (0, 0), (-1, -1), 3),
                ("RIGHTPADDING", (0, 0), (-1, -1), 3),
            ]))
            elements.append(step)
            elements.append(Spacer(1, 4 * mm))

    if any(not entry["verified"] for entry in data["finding_register"]):
        elements.append(Paragraph(
            "Where findings remain unverified, no step in this section represents "
            "demonstrated exploitation or browser-side execution.", S["AXSmall"]))

    # ---------------- 10. risk prioritization & remediation sequencing ----------------
    _section(elements, S, "10", "Risk prioritization & remediation sequencing")
    elements.append(Paragraph(
        "The order below sequences recommended remediation by exploitability and "
        "business impact; it is derived from the attack path and the recorded finding "
        "set. No remediation is recorded as applied in this artifact.",
        S["AXSmall"]))
    fix_order = data.get("fix_order")
    if fix_order:
        elements.append(Paragraph("Fix order (recommended sequence)", S["AXH2"]))
        for i, step in enumerate(fix_order, 1):
            elements.append(
                Paragraph(f"{i}. {_esc(_canonical_finding_name(data, step))}", S["AXBody"]))
    else:
        elements.append(Paragraph(
            "No custom sequencing was derived; prioritize the findings from "
            "Section 7 by severity.", S["AXBody"]))

    # ---------------- 11. remediation playbook ----------------
    _section(elements, S, "11", "Remediation playbook")
    fixes = data.get("fixes")
    if data["finding_register"] and any(
            not entry["verified"] for entry in data["finding_register"]):
        elements.append(Paragraph(
            "One or more observations remain unverified. The entries below are "
            "recommendations for review and controlled verification, not confirmation "
            "that a vulnerability exists or that remediation has been applied.",
            S["AXSmall"]))
    if fixes:
        elements.append(Paragraph(
            "Every fix below includes the exact commands to run and an explanation of "
            "what each command does, so the team never has to search elsewhere.",
            S["AXSmall"]))
        elements.append(Spacer(1, 2 * mm))
        for fx in fixes:
            fx_finding = fx.get("finding") or {}
            fname = _canonical_finding_name(
                data, fx_finding.get("name") or fx_finding.get("template_id") or "")
            cat = fx.get("category", "generic")
            elements.append(KeepTogether([
                Paragraph(f"<b>{_esc(fname)}</b>  "
                          f"<font color='#5A6672'>({_esc(cat)})</font>",
                          ParagraphStyle("fx", parent=S["AXH3"])),
            ]))
            elements.append(Paragraph(_esc(fx.get("summary", "")), S["AXBody"]))
            elements.append(Paragraph("Steps", S["AXSmall"]))
            for s in fx.get("steps", []):
                elements.append(Paragraph(f"<bullet>&bull;</bullet> {_esc(s)}",
                                          ParagraphStyle("fs", parent=S["AXBody"],
                                                         leftIndent=8, bulletIndent=0)))
            for cmd in (fx.get("commands") or [])[:5]:
                elements.append(Paragraph(_esc(cmd), S["AXMono"]))
                why = _cmd_why(cmd)
                if why:
                    elements.append(Paragraph(
                        f"<font color='#5A6672'>Why: {_esc(why)}</font>", S["AXSmall"]))
            elements.append(Paragraph(
                f"<b>Verify:</b> {_esc(fx.get('verify', 'Re-run the scanner.'))}",
                S["AXBody"]))
            elements.append(Spacer(1, 5 * mm))
    elif data["finding_register"]:
        unverified = sum(not entry["verified"] for entry in data["finding_register"])
        if unverified:
            lead = ("One unverified security observation was recorded."
                    if unverified == 1 else
                    f"{unverified} unverified security observations were recorded.")
        else:
            lead = "No vulnerability-specific remediation entries were supplied."
        elements.append(Paragraph(
            lead + " Review and controlled verification are required before confirming "
            "vulnerability status or prescribing vulnerability-specific remediation. "
            "No fix has been applied or verified by this report.", S["AXBody"]))
    else:
        elements.append(Paragraph("Nothing to remediate \u2014 no findings were recorded.",
                                  S["AXBody"]))

    # ---------------- 12. verification & retest strategy ----------------
    _section(elements, S, "12", "Verification & retest strategy")
    raw_cert = data.get("certificate")
    cert = raw_cert if isinstance(raw_cert, dict) else None
    completed_verification = _verification_completed(cert)
    if cert:
        eng = cert.get("engine")
        if isinstance(eng, dict):
            eng = eng.get("status")
        if eng and str(eng).strip().lower() != "completed":
            after_text = f"not measured \u2014 re-scan engine {_esc(str(eng))}"
        else:
            after_text = str(cert.get("after", "?"))
        shown_status = ("Completed verification record"
                        if completed_verification else
                        f"Not completed \u2014 {str(cert.get('status') or 'status missing')}")
        rows = [["Verification status", _esc(shown_status)],
                ["Before (pre-remediation)", str(cert.get("before", "?"))],
                ["After (post-remediation)", after_text],
                ["Re-scan timestamp", _esc(str(cert.get("timestamp", "n/a")))]]
        t = Table([["Step", "Result"]] + [
            [Paragraph(f"<b>{_esc(k)}</b>",
                       ParagraphStyle("vb", parent=S["AXBody"])),
             Paragraph(v, S["AXBodyW"])]
            for k, v in rows
        ], colWidths=[55 * mm, 115 * mm])
        t.setStyle(_tstyle())
        elements.append(t)
        elements.append(Spacer(1, 3 * mm))
        if completed_verification:
            elements.append(Paragraph(
                "A completed verification record is present. Only the findings listed "
                "below as still open remain unverified.", S["AXBody"]))
        else:
            _callout(elements, S, "Verification not completed",
                     "The available record does not meet the completed-verification "
                     "criteria. No fix has been verified by this assessment.",
                     bg=colors.HexColor("#FDECEA"), accent=ACCENT)
        remaining = cert.get("remaining") or []
        if remaining:
            elements.append(Paragraph("Still open after the re-scan", S["AXH2"]))
            for name in remaining:
                elements.append(Paragraph(
                    f"<bullet>&bull;</bullet> {_esc(_canonical_finding_name(data, name))}",
                    S["AXBody"]))
    else:
        elements.append(Paragraph(
            "No verification re-scan was performed for this assessment; no fix has "
            "been verified by this report.", S["AXBody"]))

    elements.append(Paragraph(
        "Retest strategy: after each remediation batch, re-run the relevant verification "
        "re-scan. Only a completed engine re-scan can certify a fix; until then, no "
        "finding is marked verified fixed.", S["AXBody"]))

    # ---------------- 13. compliance & control mapping ----------------
    _section(elements, S, "13", "Compliance & control mapping")
    comp = data.get("compliance")
    limitation = _mapping_limitation(comp)
    elements.append(Paragraph(
        "Compliance mapping below is a candidate grouping of findings against "
        "control frameworks, derived from finding text by keyword. No control was "
        "assessed, no evidence was consulted and no authority was verified, so no "
        "row states whether a control is satisfied." + limitation,
        S["AXSmall"]))
    if comp:
        groups = {}
        for m in comp:
            comp_finding = m.get("finding") or {}
            fname = _canonical_finding_name(
                data, comp_finding.get("name") or comp_finding.get("template_id") or "")
            for c in m["controls"]:
                fw = c.get("framework", "other")
                groups.setdefault(fw, []).append(
                    (fname, c.get("control_id", ""), c.get("control_name", ""),
                     c.get("status", "")))
        for fw, items in groups.items():
            label = FRAMEWORK_NAMES.get(str(fw).lower(), str(fw).upper())
            elements.append(Paragraph(f"{_esc(label)}", S["AXH2"]))
            rows = [["Control", "Affected finding", "Status"]]
            for fname, cid, cname, status in items:
                rows.append([f"{cid} \u2014 {cname}".strip(), fname, status])
            # Every cell is a Paragraph so long control/finding text reflows inside
            # its own column (rows auto-size) instead of overflowing the neighbour -
            # plain string cells draw one unwrapped line that crosses cell
            # boundaries. repeatRows=1 keeps the header on each continuation page.
            th = ParagraphStyle("cmpth", fontName="AXSans-Bold", fontSize=8,
                                leading=10.5, textColor=WHITE)
            tbody = ParagraphStyle("cmpb", fontName="AXSans", fontSize=8,
                                   leading=10.5, textColor=DARK)
            grid = []
            for i, row in enumerate(rows):
                if i == 0:
                    grid.append([Paragraph(_esc(h), th) for h in row])
                    continue
                status = str(row[2])
                st = status.lower()
                if "non" in st:
                    status_html = (f"<font color='{_css(ACCENT)}'><b>{_esc(status)}"
                                   f"</b></font>")
                elif "compli" in st:
                    status_html = (f"<font color='{_css(colors.HexColor('#1B7F3B'))}'>"
                                   f"{_esc(status)}</font>")
                else:
                    status_html = _esc(status)
                grid.append([
                    Paragraph(_esc(row[0]), tbody),
                    Paragraph(_esc(row[1]), tbody),
                    Paragraph(status_html, tbody),
                ])
            t = Table(grid, colWidths=[62 * mm, 78 * mm, 30 * mm], repeatRows=1)
            t.setStyle(_tstyle())
            elements.append(t)
            elements.append(Spacer(1, 5 * mm))
        elements.append(Paragraph(
            "Mapping is a candidate list only: no control was assessed and no "
            "evidence was examined, so a status on a row reports what the mapping "
            "could establish, which is nothing about the control itself."
            + limitation + " This is not a compliance assessment, an audit finding "
            "or a certification. Re-verify with your compliance officer before "
            "relying on any row.",
            S["AXSmall"]))
    else:
        elements.append(Paragraph("No findings mapped to compliance frameworks.",
                                  S["AXBody"]))

    # ---------------- 14. security configuration & observational findings ----------------
    _section(elements, S, "14", "Security configuration & observational findings")
    elements.append(Paragraph("14.1  Configuration observations", S["AXH2"]))
    obs = _derive_observations(data)
    if obs:
        elements.append(Paragraph(
            "Signals captured during the scan that are not confirmed vulnerabilities "
            "but should be reviewed during hardening:", S["AXSmall"]))
        elements.append(Spacer(1, 2 * mm))
        for o in obs[:40]:
            elements.append(Paragraph(f"<bullet>&bull;</bullet> {_esc(o)}",
                                      ParagraphStyle("obs", parent=S["AXBody"],
                                                     leftIndent=8, bulletIndent=0)))
    else:
        elements.append(Paragraph("No configuration observations recorded.", S["AXBody"]))

    # ---------------- 15. assessment limitations & untested areas ----------------
    _section(elements, S, "15", "Assessment limitations & untested areas")
    _lim_notes = list(data["limitations"])
    if not _lim_notes:
        _lim_notes.append("No assessment-state limitations were recorded; no broader "
                          "coverage is claimed.")
    for note in _lim_notes:
        elements.append(Paragraph(f"<bullet>&bull;</bullet> {_esc(note)}",
                                  ParagraphStyle("lim", parent=S["AXBody"],
                                                 leftIndent=8, bulletIndent=0)))
    elements.append(Paragraph(
        "Testing was limited to the supplied target and URLs discovered within it; "
        "adjacent infrastructure and the hosting environment were out of scope. "
        "Authenticated application probes were only performed where the target is a "
        "lab-class application explicitly set up for active testing.", S["AXBody"]))

    # ---------------- 16. appendix ----------------
    _section(elements, S, "16",
             "Appendix \u2014 evidence & assessment metadata")
    elements.append(Paragraph("16.1  Severity guide", S["AXH2"]))
    _sg = ParagraphStyle("sg", fontName="AXSans", fontSize=8.5, leading=11.5,
                         textColor=DARK, splitLongWords=1)
    rows = [["Severity", "Meaning"]]
    for name, desc in SEVERITY_GUIDE:
        # Paragraph cells: long meaning strings wrap inside the 145mm column
        # instead of reportlab stretching the plain-string line across the whole
        # table (which overran the right margin).
        rows.append([Paragraph(f"<b>{name}</b>", _sg), Paragraph(desc, _sg)])
    t = Table(rows, colWidths=[25 * mm, 145 * mm])
    t.setStyle(_tstyle())
    for i, (name, _) in enumerate(SEVERITY_GUIDE, 1):
        color = SEV_COLORS.get(name.lower(), GREY)
        t.setStyle(TableStyle([("TEXTCOLOR", (0, i), (0, i), color),
                               ("FONTNAME", (0, i), (0, i), "AXSans-Bold")]))
    elements.append(t)
    elements.append(Spacer(1, 5 * mm))

    elements.append(Paragraph("16.2  Glossary", S["AXH2"]))
    for term, definition in GLOSSARY:
        elements.append(Paragraph(f"<b>{_esc(term)}</b> \u2014 {_esc(definition)}",
                                  S["AXBody"]))

    elements.append(Paragraph("16.3  Tools used", S["AXH2"]))
    elements.append(Paragraph(
        "Engines are listed from the same runtime coverage record as Section 4. No tool "
        "is claimed to have run unless its recorded engine state is completed.",
        S["AXSmall"]))
    eng_state = data.get("engines") or {}
    engine_rows = data["engine_rows"]
    executed_tools = [row["name"] for row in engine_rows
                      if row["classification"] == "executed"]
    other_tools = [f"{row['name']} ({row['status']})" for row in engine_rows
                   if row["classification"] != "executed"]
    if executed_tools:
        elements.append(Paragraph(
            f"Executed: {' | '.join(executed_tools)}", S["AXBody"]))
    else:
        elements.append(Paragraph("Executed: no engines completed.", S["AXBody"]))
    if other_tools:
        elements.append(Paragraph(
            "Did not execute or not recorded: " + " | ".join(other_tools), S["AXBody"]))
    elements.append(Paragraph(
        "Enrichment status: " + "; ".join(
            f"{source} — {status}" for source, status in data["enrichment_rows"]),
        S["AXSmall"]))
    elements.append(Paragraph("Recorded provenance facts", S["AXH3"]))
    ptable = Table(
        [["Fact", "Recorded value"]] +
        [[Paragraph(_esc(key), S["AXSmall"]), Paragraph(_esc(value), S["AXSmall"])]
         for key, value in _provenance_facts(data)],
        colWidths=[52 * mm, 118 * mm], repeatRows=1)
    ptable.setStyle(_tstyle())
    elements.append(ptable)
    # Optional reasoning layer status (distinguish from scanners; never claim a
    # provider ran when the report is built from deterministic state).
    elements.append(Paragraph(
        "Optional reasoning layer: not reported in this artifact (report content is "
        "derived from recorded assessment state).", S["AXSmall"]))
    elements.append(Spacer(1, 3 * mm))

    elements.append(Paragraph("16.4  Report metadata & disclaimer", S["AXH2"]))
    meta = [
        ("Target", data["target"]),
        ("Final URL", data.get("final_url") or "n/a"),
        ("Generated", data["generated"]),
        ("Recorded findings / observations:", str(len(data['finding_register']))),
        ("Verification state", _finding_count_phrase(data)),
        ("Report class", "Confidential \u2014 authorized testing only"),
        ("Producer", "AEGIS AI Security Agent"),
    ]
    rows = [[k, v] for k, v in meta]
    t = Table(rows, colWidths=[52 * mm, 118 * mm])
    t.setStyle(_tstyle())
    elements.append(t)
    elements.append(Spacer(1, 4 * mm))
    elements.append(Paragraph(
        "This report was produced automatically by AEGIS. Findings should be "
        "independently verified by a licensed penetration tester before acting on "
        "them. Testing was performed against an authorized target. Distribution of "
        "this report is restricted to the system owner and their authorized "
        "representatives.", S["AXSmall"]))

    doc.build(elements, onFirstPage=_cover, onLaterPages=_header_footer)


# ===========================================================================
#  DOCX
# ===========================================================================
def _to_docx(data, path):
    try:
        from docx import Document
        from docx.shared import Pt
    except ImportError as exc:
        raise RuntimeError(
            "DOCX export requires python-docx and lxml in the active Python environment"
        ) from exc
    doc = Document()
    doc.add_heading("AEGIS Security Audit", 0)
    doc.add_heading(f"Target: {data['target']}", level=1)
    doc.add_paragraph(f"Scan performed: {data['generated']}")

    risk = data["risk"]
    estimate_valid = _risk_estimate_valid(risk)
    prob_d = "not estimable" if not estimate_valid else f"{risk.get('probability', 0)}%"
    loss_d = "not estimable" if not estimate_valid else f"${risk.get('expected_loss', 0):,}"
    score_d = "not estimable" if not estimate_valid else f"{risk.get('score', 0)}/100"
    doc.add_heading("1. Executive Summary", level=1)
    doc.add_paragraph(
        f"Risk score: {score_d}. Probability of a significant breach "
        f"within 12 months: {prob_d}. Expected financial impact: "
        f"{loss_d}. Findings: {len(data['findings'])} total.")
    if _narrative_is_fallback(data.get("risk_narrative")):
        doc.add_paragraph(_report_narrative(data))
    else:
        doc.add_paragraph(data["risk_narrative"])
    _docx_table(doc, ["Severity", "Count"],
                [[k, str((risk.get("severity_breakdown") or {}).get(k, 0))]
                 for k in ("critical", "high", "medium", "low", "info")])

    doc.add_heading("2. Technology Profile", level=1)
    if data["products"]:
        _docx_table(doc, ["Product", "Version"],
                    [[p["product"], p.get("version") or "unknown"]
                     for p in data["products"]])

    doc.add_heading("3. Findings Register", level=1)
    if data["findings"]:
        traceability = _finding_traceability(data)
        _docx_table(doc, ["#", "Severity", "Finding", "Location", "Source",
                          "Verification state", "Evidence refs"],
                    [[str(i), item["severity"], item["name"], item["location"],
                      item["source"], item["verification_state"],
                      ", ".join(item["evidence_refs"])]
                     for i, item in enumerate(traceability, 1)])
        for i, f in enumerate(data["findings"], 1):
            doc.add_heading(f"3.{i} {f.get('name') or f.get('template_id') or 'Finding'}",
                            level=2)
            doc.add_paragraph(
                f"Severity: {f.get('severity', 'info').upper()} | "
                f"Source: {f.get('source', 'AEGIS')}")
            doc.add_paragraph(f"Location: {f.get('matched_at') or 'n/a'}")
            doc.add_paragraph(f.get("info") or "")
            doctor = _find_doctor(f)
            if doctor:
                doc.add_paragraph("Doctor's note (in plain English):", style="Intense Quote")
                doc.add_paragraph(doctor[0])
                doc.add_paragraph(f"What an attacker does: {doctor[1]}")
                doc.add_paragraph(f"Impact if exploited: {doctor[2]}")
            if f.get("evidence"):
                doc.add_paragraph(f"Evidence: {f['evidence']}")
            refs = [str(ref) for ref in (f.get("evidence_refs") or []) if ref]
            doc.add_paragraph("Evidence references: "
                              + (", ".join(refs) if refs else "none recorded"))
    else:
        doc.add_paragraph("No vulnerabilities were confirmed by the available probes in this assessment. "
                           "This does not establish the target is secure.")

    doc.add_heading("4. Attack Path Analysis", level=1)
    ap = data["attack_path"]
    if ap.get("narrative"):
        doc.add_paragraph(ap["narrative"])
    for i, s in enumerate(ap.get("steps") or [], 1):
        doc.add_heading(f"Step {i} - {s.get('title') or ''}", level=2)
        for label, val in [("Action", s.get("action")), ("Tool", s.get("tool")),
                           ("Why", s.get("why")), ("Impact", s.get("impact")),
                           ("Fix", s.get("fix"))]:
            if val:
                doc.add_paragraph(f"{label}: {val}")
        if s.get("example"):
            p = doc.add_paragraph(f"Demonstration:\n{s['example']}")
            p.style = doc.styles["No Spacing"]
    if data.get("fix_order"):
        doc.add_heading("Fix order", level=2)
        for i, step in enumerate(data["fix_order"], 1):
            doc.add_paragraph(f"{i}. {step}")

    doc.add_heading("5. Risk Analysis", level=1)
    if risk.get("drivers"):
        _docx_table(doc, ["#", "Finding", "Severity", "Weight"],
                    [[str(i), d.get("name", ""), d.get("severity", ""),
                      f"{d.get('weight_pct', 0)}%"]
                     for i, d in enumerate(risk["drivers"], 1)])

    doc.add_heading("6. Compliance Mapping", level=1)
    if data.get("compliance"):
        doc.add_paragraph(
            _mapping_limitation(data["compliance"]).strip()
            or ("Candidate mapping derived from finding text by keyword. No "
                "control was assessed, no evidence was consulted and no authority "
                "was verified, so a status of UNVERIFIED means the control's "
                "state is unknown."))
        rows = []
        for m in data["compliance"]:
            for c in m["controls"][:3]:
                rows.append([m["finding"].get("name") or "", c["framework"],
                             f"{c['control_id']} - {c['control_name'][:40]}",
                             c["status"]])
        _docx_table(doc, ["Finding", "Framework", "Control", "Status"], rows)

    doc.add_heading("7. Remediation Playbook", level=1)
    for fx in data.get("fixes") or []:
        doc.add_heading(f"{fx['finding'].get('name')} ({fx['category']})", level=2)
        doc.add_paragraph(fx["summary"])
        for s in fx["steps"]:
            doc.add_paragraph(s, style="List Bullet")
        for cmd in fx.get("commands", [])[:4]:
            doc.add_paragraph(cmd)
            why = _cmd_why(cmd)
            if why:
                doc.add_paragraph(f"Why: {why}", style="Intense Quote")
        doc.add_paragraph(f"Verify: {fx['verify']}")

    doc.add_heading("8. Configuration Observations", level=1)
    for o in _derive_observations(data):
        doc.add_paragraph(f"- {o}")

    doc.add_heading("9. Recorded Provenance", level=1)
    _docx_table(doc, ["Fact", "Recorded value"],
                [[key, value] for key, value in _provenance_facts(data)])

    doc.add_paragraph("This report was produced automatically by AEGIS. Findings "
                      "should be independently verified by a licensed penetration "
                      "tester before acting.")
    doc.save(path)


def _docx_table(doc, headers, rows):
    table = doc.add_table(rows=1, cols=len(headers))
    table.style = "Light Shading Accent 1"
    for i, h in enumerate(headers):
        table.rows[0].cells[i].text = h
    for row in rows:
        cells = table.add_row().cells
        for i, val in enumerate(row):
            cells[i].text = str(val)


# ===========================================================================
#  EXCEL
# ===========================================================================
def _to_excel(data, path):
    wb = Workbook()
    header_fill = PatternFill("solid", fgColor="0B2239")
    header_font = Font(color="FFFFFF", bold=True)

    ws = wb.active
    ws.title = "Executive Summary"
    risk = data["risk"]
    estimate_valid = _risk_estimate_valid(risk)
    prob_d = "not estimable" if not estimate_valid else f"{risk.get('probability', 0)}%"
    loss_d = "not estimable" if not estimate_valid else risk.get("expected_loss", 0)
    score_d = "not estimable" if not estimate_valid else f"{risk.get('score', 0)}/100"
    pairs = [
        ("AEGIS Security Audit", ""),
        ("Target", data["target"]),
        ("Scan time", data["generated"]),
        ("Risk score", score_d),
        ("Breach probability", prob_d),
        ("Expected loss", loss_d),
        ("Total findings", len(data["findings"])),
    ]
    r = 1
    for k, v in pairs:
        ws.cell(row=r, column=1, value=k)
        if r == 1:
            ws.cell(row=r, column=1).fill = header_fill
            ws.cell(row=r, column=1).font = Font(size=16, bold=True, color="FFFFFF")
        else:
            ws.cell(row=r, column=2, value=v)
        r += 1
    ws.cell(row=r, column=1, value="Narrative").font = Font(bold=True)
    if _narrative_is_fallback(data.get("risk_narrative")):
        ws.cell(row=r, column=2, value=_report_narrative(data)).alignment = \
            Alignment(wrap_text=True)
    else:
        ws.cell(row=r, column=2, value=data["risk_narrative"]).alignment = \
            Alignment(wrap_text=True)
    ws.row_dimensions[r].height = 70
    ws.column_dimensions["A"].width = 22
    ws.column_dimensions["B"].width = 80

    ws2 = wb.create_sheet("Findings")
    headers = ["Severity", "Finding", "Location", "Source", "Evidence",
               "Exploited-in-wild", "Verification state", "Evidence refs"]
    ws2.append(headers)
    for cell in ws2[1]:
        cell.fill = header_fill
        cell.font = header_font
    traceability = _finding_traceability(data)
    for f, item in zip(data["findings"], traceability):
        ws2.append([f.get("severity", "info"), f.get("name") or f.get("template_id") or "",
                    f.get("matched_at") or "", f.get("source", "AEGIS"),
                    f.get("evidence") or "", "YES" if f.get("exploited") else "",
                    item["verification_state"], ", ".join(item["evidence_refs"])])
    for row in ws2.iter_rows(min_row=2):
        for cell in row:
            cell.alignment = Alignment(wrap_text=True)
    widths = {"A": 14, "B": 60, "C": 40, "D": 20, "E": 60, "F": 16, "G": 20, "H": 60}
    for col, w in widths.items():
        ws2.column_dimensions[col].width = w

    ws3 = wb.create_sheet("Risk Analysis")
    ws3.append(["Metric", "Value"])
    for cell in ws3[1]:
        cell.fill = header_fill
        cell.font = header_font
    estimate_valid = _risk_estimate_valid(risk)
    for k in ("score", "base", "top_risk", "confidence"):
        ws3.append([k.replace("_", " ").title(), risk.get(k)])
    ws3.append(["Breach probability", "not estimable" if not estimate_valid else f"{risk.get('probability', 0)}%"])
    ws3.append(["Expected loss", "not estimable" if not estimate_valid else risk.get("expected_loss", 0)])
    ws3.append(["Top risks", ", ".join(risk.get("top_risks") or [])])
    ws3.column_dimensions["A"].width = 22
    ws3.column_dimensions["B"].width = 90

    ws4 = wb.create_sheet("Attack Path")
    ap = data["attack_path"]
    ws4["A1"] = ap.get("narrative") or ""
    ws4["A1"].alignment = Alignment(wrap_text=True)
    ws4.column_dimensions["A"].width = 90
    ws4.row_dimensions[1].height = 80
    steps = ap.get("steps") or []
    if steps:
        ws4.cell(row=3, column=1, value="Steps").font = Font(bold=True)
        ws4.cell(row=4, column=1, value="Title").font = Font(bold=True)
        ws4.cell(row=4, column=2, value="Action").font = Font(bold=True)
        ws4.cell(row=4, column=3, value="Tool").font = Font(bold=True)
        ws4.cell(row=4, column=4, value="Example").font = Font(bold=True)
        ws4.cell(row=4, column=5, value="Impact").font = Font(bold=True)
        for i, s in enumerate(steps):
            row = 5 + i
            ws4.cell(row=row, column=1, value=s.get("title"))
            ws4.cell(row=row, column=2, value=s.get("action"))
            ws4.cell(row=row, column=3, value=s.get("tool"))
            ws4.cell(row=row, column=4, value=s.get("example"))
            ws4.cell(row=row, column=5, value=s.get("impact"))
            for col in range(1, 6):
                ws4.cell(row=row, column=col).alignment = Alignment(wrap_text=True)
        for col in range(1, 6):
            ws4.column_dimensions[chr(64 + col)].width = 40

    if data.get("compliance"):
        ws5 = wb.create_sheet("Compliance")
        note = _mapping_limitation(data["compliance"]).strip() or (
            "Candidate mapping derived from finding text by keyword. No control "
            "was assessed, no evidence was consulted and no authority was "
            "verified, so a status of UNVERIFIED means the control's state is "
            "unknown.")
        ws5.append([note])
        ws5.cell(row=1, column=1).alignment = Alignment(wrap_text=True,
                                                        vertical="top")
        ws5.row_dimensions[1].height = 60
        ws5.append(["Finding", "Framework", "Control", "Status"])
        for cell in ws5[2]:
            cell.fill = header_fill
            cell.font = header_font
        for m in data["compliance"]:
            for c in m["controls"]:
                ws5.append([m["finding"].get("name"), c["framework"],
                            f"{c['control_id']} - {c['control_name']}", c["status"]])
        for col in ("A", "C"):
            ws5.column_dimensions[col].width = 50
        ws5.column_dimensions["B"].width = 20
        ws5.column_dimensions["D"].width = 14

    if data.get("fixes"):
        ws6 = wb.create_sheet("Fix Playbook")
        ws6.append(["Finding", "Category", "Summary", "Steps", "Commands", "Verify"])
        for cell in ws6[1]:
            cell.fill = header_fill
            cell.font = header_font
        for fx in data["fixes"]:
            ws6.append([fx["finding"].get("name"), fx["category"], fx["summary"],
                        "\n".join(fx["steps"]), "\n".join(fx.get("commands", [])),
                        fx["verify"]])
        for col in range(1, 7):
            ws6.column_dimensions[chr(64 + col)].width = 45
        for row in ws6.iter_rows(min_row=2):
            for cell in row:
                cell.alignment = Alignment(wrap_text=True)

    ws7 = wb.create_sheet("Observations")
    ws7.append(["Observation"])
    for cell in ws7[1]:
        cell.fill = header_fill
        cell.font = header_font
    for o in _derive_observations(data):
        ws7.append([o])
    ws7.column_dimensions["A"].width = 120

    ws8 = wb.create_sheet("Provenance")
    ws8.append(["Fact", "Recorded value"])
    for cell in ws8[1]:
        cell.fill = header_fill
        cell.font = header_font
    for key, value in _provenance_facts(data):
        ws8.append([key, value])
    ws8.column_dimensions["A"].width = 34
    ws8.column_dimensions["B"].width = 110

    wb.save(path)
