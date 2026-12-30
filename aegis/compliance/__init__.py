import re

from aegis.reasoning.llm import LLM

# P17-03: this module maps findings to control *candidates*. It consults no
# evidence, opens no record store, checks no authority and cannot establish that a
# control is or is not satisfied, so it must not publish a compliance verdict. The
# single status below says the state is unknown; MAPPING_LIMITATION is the text every
# surface is required to carry beside it, so a reader of a PDF, DOCX, XLSX, artifact
# or terminal never meets the mapping without the boundary.
MAPPING_STATUS = "UNVERIFIED"
MAPPING_BASIS = "CANDIDATE_MAPPING_FROM_FINDING_TEXT"
MAPPING_LIMITATION = (
    "Candidate mapping derived from finding text by keyword. No control was "
    "assessed, no evidence was consulted, no authority was verified and no record "
    "was examined. A status of UNVERIFIED means the control's state is unknown - "
    "it is not a statement that the control is satisfied or not satisfied. This is "
    "not a compliance assessment, an audit finding or a certification."
)

CONTROL_LIBRARY = {
    "iso27001": {
        "A.8.28": "Secure coding principles applied during development",
        "A.8.8": "Management of technical vulnerabilities",
        "A.8.24": "Use of cryptography",
        "A.8.29": "Protection against security threats in use",
        "A.8.2": "Access rights management",
        "A.9.4": "Secure authentication technologies",
        "A.12.6": "Security operations procedures",
    },
    "soc2": {
        "CC6.1": "Logical and physical access control",
        "CC6.6": "Address unauthorized activity",
        "CC7.1": "Detect and identify vulnerabilities",
        "CC7.2": "Monitor system components",
        "CC7.3": "Identify and respond to anomalies",
        "CC8.1": "Change management",
    },
    "gdpr": {
        "Art 32": "Security of processing (organizational + technical measures)",
        "Art 25": "Data protection by design and by default",
        "Art 5(1)(f)": "Integrity and confidentiality principle",
    },
}

CATEGORY_CONTROLS = {
    "sql-injection":   {"iso27001": ["A.8.28"], "soc2": ["CC7.1", "CC7.3"], "gdpr": ["Art 32"]},
    "xss":             {"iso27001": ["A.8.28"], "soc2": ["CC7.1"], "gdpr": ["Art 32"]},
    "rce":             {"iso27001": ["A.8.28", "A.8.8"], "soc2": ["CC7.1", "CC7.3"], "gdpr": ["Art 32"]},
    "ssrf":            {"iso27001": ["A.8.28"], "soc2": ["CC7.1"], "gdpr": ["Art 32"]},
    "default-login":   {"iso27001": ["A.8.2", "A.9.4"], "soc2": ["CC6.1"], "gdpr": ["Art 25"]},
    "weak-credentials":{"iso27001": ["A.8.2", "A.9.4"], "soc2": ["CC6.1", "CC6.6"], "gdpr": ["Art 25"]},
    "misconfig":       {"iso27001": ["A.8.8", "A.12.6"], "soc2": ["CC7.2", "CC8.1"], "gdpr": ["Art 32"]},
    "exposure":        {"iso27001": ["A.8.8", "A.8.29"], "soc2": ["CC7.1", "CC7.2"], "gdpr": ["Art 32"]},
    "outdated":        {"iso27001": ["A.8.8"], "soc2": ["CC7.1"], "gdpr": ["Art 32"]},
    "tls":             {"iso27001": ["A.8.24"], "soc2": ["CC7.2"], "gdpr": ["Art 32"]},
    "security-header": {"iso27001": ["A.8.28", "A.12.6"], "soc2": ["CC7.2", "CC8.1"], "gdpr": ["Art 32"]},
    "no-tls":          {"iso27001": ["A.8.24"], "soc2": ["CC7.2"], "gdpr": ["Art 32"]},
    "disclosure":      {"iso27001": ["A.8.29"], "soc2": ["CC7.3"], "gdpr": ["Art 32"]},
    "redirect":        {"iso27001": ["A.8.28"], "soc2": ["CC7.1"], "gdpr": ["Art 32"]},
    "generic":         {"iso27001": ["A.8.28", "A.8.8"], "soc2": ["CC7.1"], "gdpr": ["Art 32"]},
}

CATEGORY_KEYWORDS = [
    ("rce", ["rce", "remote code execution", "command injection", "code execution", "code injection"]),
    ("sql-injection", ["sql injection", "sqli", "sql", "mysql", "postgres"]),
    ("xss", ["xss", "cross-site scripting", "cross site scripting", "reflected xss", "stored xss"]),
    ("ssrf", ["ssrf", "server-side request forgery", "server side request"]),
    ("default-login", ["default login", "default credential", "default password", "default-login", "admin/admin"]),
    ("weak-credentials", ["weak password", "brute force", "bruteforce", "rate limit", "basic auth", "no lockout", "login page"]),
    ("tls", ["tls", "ssl", "certificate", "https", "http-over", "ssl version"]),
    ("misconfig", ["misconfig", "cors", "security header", "hsts", "clickjacking", "x-frame", "cookie", "cache-control", "httponly"]),
    ("exposure", ["exposure", "exposed", "directory listing", "path traversal", "lfi", "publicly accessible", "sensitive file", "backup"]),
    ("outdated", ["cve-", "outdated", "deprecated", "vulnerable version", "old version", "end of life"]),
    ("disclosure", ["information disclosure", "version disclosure", "fingerprint", "server header", "error page", "tech-detection"]),
    ("redirect", ["open redirect", "redirect"]),
]


def _header_category(finding):
    """Route security-header / no-TLS findings to dedicated remediation categories
    BEFORE generic keyword fall-through, so header findings are never mislabeled as
    XSS (CSP), TLS weakness (plain HTTP), or lost to `generic` (nosniff / referrer /
    permissions-policy). Mirrors the finding names produced by the header engine."""
    name = (finding.get("name") or "").lower()
    tags = " ".join(finding.get("tags", []) or []).lower()
    if "plain http" in name or "no tls" in name or "not using tls" in name \
            or ("no-tls" in tags) or "plain-http" in tags:
        return "no-tls"
    if any(h in name for h in (
            "strict-transport-security", "hsts", "x-content-type-options",
            "x-frame-options", "frame-ancestors", "content-security-policy",
            "referrer-policy", "permissions-policy", "security header",
            "security headers")):
        return "security-header"
    if any(h in tags for h in ("hsts", "csp", "security-header", "headers",
                               "x-frame-options", "clickjacking", "referrer-policy",
                               "x-content-type-options", "permissions-policy")):
        return "security-header"
    return None


def classify(finding):
    header_cat = _header_category(finding)
    if header_cat:
        return header_cat
    blob = " ".join([
        (finding.get("name") or ""),
        (finding.get("info") or ""),
        " ".join(finding.get("tags", []) or []),
    ]).lower()
    for category, keywords in CATEGORY_KEYWORDS:
        for kw in keywords:
            if kw in blob:
                return category
    return "generic"


def map_findings(findings):
    """Map findings to control candidates, with no verdict.

    The mapping is a category lookup over finding text. It carries no evidence
    reference, no authority ceiling, no record id and no timestamp, so it cannot
    support a compliance verdict in either direction. Every row therefore reports
    ``MAPPING_STATUS`` and every mapping carries ``MAPPING_LIMITATION``, which the
    rendering surfaces reproduce.
    """
    mappings = []
    for f in findings:
        category = classify(f)
        controls = CATEGORY_CONTROLS.get(category, CATEGORY_CONTROLS["generic"])
        rows = []
        for framework, ids in controls.items():
            for cid in ids:
                rows.append({
                    "framework": framework,
                    "control_id": cid,
                    "control_name": CONTROL_LIBRARY[framework].get(cid, ""),
                    "status": MAPPING_STATUS,
                    "basis": MAPPING_BASIS,
                })
        mappings.append({
            "finding": f,
            "category": category,
            "controls": rows,
            "basis": MAPPING_BASIS,
            "limitation": MAPPING_LIMITATION,
        })
    return mappings


def affected_frameworks(mappings):
    touched = set()
    for m in mappings:
        for c in m["controls"]:
            touched.add(c["framework"])
    return sorted(touched)


def narrative(mappings, risk):
    """Summarise the candidate mapping without asserting a compliance position.

    The prompt forbids stating or implying that any control is compliant or
    non-compliant: the inputs are keyword matches with no evidence behind them, so
    a generated "gap" narrative would be an unsupported verdict in prose. It also
    carries ``MAPPING_LIMITATION`` so the boundary travels with the text a user
    actually reads.
    """
    llm = LLM()
    affected = affected_frameworks(mappings)
    system = (
        "You are a compliance consultant. Based on the audit findings, write a short "
        "summary (max 150 words, plain English) of which frameworks the findings are "
        "CANDIDATE-mapped to and the one first action to take. The mapping is "
        "keyword-derived: no control has been assessed and no evidence has been "
        "reviewed. Do not state or imply that any control is compliant, "
        "non-compliant, failing, passing, at risk or a gap. Say plainly that the "
        "mapping is unverified."
    )
    user = (
        f"Candidate-mapped frameworks: {', '.join(affected) or 'none'}.\n"
        f"Breach probability: {risk['probability']}%.\n"
        f"Required disclosure: {MAPPING_LIMITATION}\n"
        f"Candidate-mapped controls:\n" + "\n".join(
            f"- {c['framework'].upper()} {c['control_id']} for [{m['category']}] {m['finding'].get('name')}"
            for m in mappings for c in m["controls"][:3]
        )
    )
    return llm.chat(system, user, max_tokens=500)


def summary_counts(mappings):
    """Count candidate-mapped rows per framework.

    Counts of mappings, not of control gaps: every row it counts is
    ``MAPPING_STATUS`` and no row was assessed. Callers must label the result
    accordingly rather than as a gap or a finding.
    """
    counts = {"iso27001": 0, "soc2": 0, "gdpr": 0}
    for m in mappings:
        for c in m["controls"]:
            counts[c["framework"]] += 1
    return counts
