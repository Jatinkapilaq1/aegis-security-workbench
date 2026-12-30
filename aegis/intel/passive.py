"""Passive / semi-active checks: security headers, cookie flags, TLS,
exposed files, directory listing and in-page link extraction.

These produce low/info findings that give real-world targets substance
and feed hardening advice, without aggressive exploitation.
"""
import re
import ssl
import hashlib
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

import requests
import urllib3

from aegis import ui
from aegis.security.execution import pinned_request

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 AegisScan/0.2"
TIMEOUT = 15

HEADER_CHECKS = [
    ("strict-transport-security", "Missing HSTS header",
     "Strict-Transport-Security is not set; browsers may connect over plain HTTP.",
     "hsts", "security-header", "medium"),
    ("content-security-policy", "Missing Content-Security-Policy",
     "No CSP is set, increasing the blast radius of any XSS that slips through.",
     "csp", "security-header", "low"),
    ("x-content-type-options", "Missing X-Content-Type-Options",
     "MIME-sniffing is not prevented (nosniff missing).",
     "x-content-type-options", "security-header", "low"),
    ("x-frame-options", "Missing X-Frame-Options / CSP frame-ancestors",
     "Page does not declare clickjacking protection.",
     "x-frame-options", "clickjacking", "low"),
    ("referrer-policy", "Missing Referrer-Policy",
     "Referrer-Policy is not set; sensitive URLs may leak via the Referer header.",
     "referrer-policy", "privacy", "low"),
    ("permissions-policy", "Missing Permissions-Policy",
     "Permissions-Policy is not set; features (camera, geolocation...) remain available.",
     "permissions-policy", "privacy", "info"),
]

COOKIE_FLAGS = [
    ("secure", "Cookie without Secure flag", "cookie", "session-security", "medium"),
    ("httponly", "Cookie without HttpOnly flag", "cookie", "xss", "medium"),
    ("samesite", "Cookie without SameSite attribute", "cookie", "csrf", "low"),
]

SENSITIVE_PATHS = [
    ("/.git/config", r"\[remote|\[core", "Exposed Git repository metadata",
     "git", "source-code", "critical"),
    ("/.git/HEAD", r"ref:", "Exposed Git HEAD marker", "git", "source-code", "critical"),
    ("/.env", r"(KEY|TOKEN|PASS|SECRET)\s*=", "Exposed environment file",
     "env", "credentials", "critical"),
    ("/backup.zip", None, "Backup archive exposed", "backup", "exposure", "high"),
    ("/backup.sql", None, "Database dump exposed", "backup", "exposure", "high"),
    ("/db.sql", None, "Database dump exposed", "backup", "exposure", "high"),
    ("/config.php.bak", None, "Source/config backup exposed", "backup", "exposure", "high"),
    ("/phpinfo.php", r"phpinfo\(\)|PHP Version", "phpinfo() exposed",
     "phpinfo", "info-disclosure", "high"),
    ("/wp-config.php", r"DB_PASSWORD", "WordPress config exposed",
     "wordpress", "credentials", "critical"),
    ("/xmlrpc.php", r"XML-RPC", "XML-RPC endpoint exposed (brute-force vector)",
     "wordpress", "exposure", "low"),
    ("/openapi.json", r'"openapi"\s*:', "Exposed OpenAPI specification",
     "openapi", "api-disclosure", "low"),
    ("/swagger.json", r'"swagger"\s*:', "Exposed Swagger specification",
     "swagger", "api-disclosure", "low"),
    ("/v3/api-docs", r'"openapi"\s*:', "Exposed Springdoc OpenAPI specification",
     "openapi", "api-disclosure", "low"),
    ("/actuator", r'"_links"\s*:', "Exposed Spring Boot Actuator index",
     "actuator", "diagnostics", "medium"),
    ("/actuator/env", r'"propertySources"', "Exposed Spring Boot Actuator environment",
     "actuator-env", "credentials", "high"),
    ("/actuator/health", r'"status"\s*:', "Exposed Spring Boot Actuator health endpoint",
     "actuator-health", "diagnostics", "info"),
    ("/metrics", r"#\s*(HELP|TYPE)\s+[a-zA-Z_]", "Exposed Prometheus / application metrics",
     "metrics", "diagnostics", "low"),
    ("/security.txt", None, "security.txt present (positive)",
     "security", "disclosure", "info"),
    ("/.well-known/security.txt", r"(?im)^contact\s*:", "RFC 9116 security.txt present (positive)",
     "security", "disclosure", "info"),
]

_PASSIVE_TAXONOMY = {
    "hd-strict-transport-security": (
        "CWE-319", "OWASP A02:2021 Cryptographic Failures", "high",
        "HSTS may be terminated or injected by an upstream CDN or reverse proxy not hit on direct origin tests.",
    ),
    "hd-content-security-policy": (
        "CWE-693", "OWASP A05:2021 Security Misconfiguration", "high",
        "APIs returning only JSON/binary responses generally do not require browser CSP enforcement.",
    ),
    "hd-x-content-type-options": (
        "CWE-16", "OWASP A05:2021 Security Misconfiguration", "high",
        "Low risk if all responses emit strict Content-Type values without legacy browsers.",
    ),
    "hd-x-frame-options": (
        "CWE-1021", "OWASP A04:2021 Insecure Design", "medium",
        "Check if intentional embedding or an upstream CSP frame-ancestors policy is applied at the edge.",
    ),
    "hd-referrer-policy": (
        "CWE-200", "OWASP A01:2021 Broken Access Control", "medium",
        "Verify whether tokens or PII ever appear in query strings on this application.",
    ),
    "hd-permissions-policy": (
        "CWE-16", "OWASP A05:2021 Security Misconfiguration", "medium",
        "Informational defense-in-depth header; severity remains Info.",
    ),
    "tls-upgrade": (
        "CWE-319", "OWASP A02:2021 Cryptographic Failures", "high",
        "Confirm whether an upstream load balancer handles HTTP->HTTPS redirects.",
    ),
    "tls-absent": (
        "CWE-319", "OWASP A02:2021 Cryptographic Failures", "high",
        "Does not establish whether a separate HTTPS listener exists on port 443.",
    ),
    "dir-listing": (
        "CWE-548", "OWASP A01:2021 Broken Access Control", "high",
        "Public asset mirrors or package indexes may enable directory listings intentionally.",
    ),
}

DIRECTORY_PATHS = ["/", "/admin/", "/uploads/", "/backup/", "/logs/", "/tmp/"]


def _fetch(url):
    try:
        resp = pinned_request("GET", url, headers={"User-Agent": UA}, timeout=TIMEOUT,
                              allow_redirects=False, follow_redirects=False)
        return resp
    except Exception:
        return None


def checks(target, fingerprint=None):
    """Run passive checks. Returns (findings, observations)."""
    parsed = urlparse(target)
    scheme = parsed.scheme or "http"
    host = parsed.netloc
    base = f"{scheme}://{host}"

    findings = []
    observations = []

    resp = _fetch(base + "/")
    if resp is None:
        ui.emit_data("engines", {"AEGIS Passive": "failed"})
        return findings, observations

    headers = {k.lower(): v for k, v in resp.headers.items()}

    # ---- security headers ----
    for key, name, desc, tag1, tag2, sev in HEADER_CHECKS:
        if key not in headers:
            findings.append(_f(f"hd-{key}", name, sev,
                               f"{desc} URL: {base}/", base + "/",
                               [tag1, tag2, "headers"], source="AEGIS Passive",
                               evidence=_response_evidence(
                                   resp, base + "/",
                                   f"header={key}; present=false")))
    if "server" in headers:
        observations.append(f"Server header discloses: {headers['server']}")
    if "x-powered-by" in headers:
        observations.append(f"X-Powered-By discloses: {headers['x-powered-by']}")

    # ---- CORS posture (conditional on ACAO header presence) ----
    acao = (headers.get("access-control-allow-origin") or "").strip()
    acac = (headers.get("access-control-allow-credentials") or "").strip().lower()
    if acao:
        if acao == "*" and acac == "true":
            findings.append(_f(
                "cors-wildcard-creds",
                "CORS wildcard combined with Access-Control-Allow-Credentials",
                "high",
                f"Access-Control-Allow-Origin is '*' alongside Allow-Credentials: true at {base}/.",
                base + "/", ["cors", "access-control"], "AEGIS Passive",
                evidence=_response_evidence(
                    resp, base + "/",
                    f"acao={acao}; acac={acac}; risk=cross_origin_credential_exposure"),
                cwe="CWE-942",
                owasp="OWASP A01:2021 Broken Access Control",
                confidence="high",
                false_positive_notes="Modern browsers block '*' + credentials=true, though legacy/custom clients may honor it; validate whether an origin reflection wrapper sits behind an API gateway.",
            ))
        elif acao == "*":
            findings.append(_f(
                "cors-wildcard-origin",
                "CORS permits wildcard Access-Control-Allow-Origin (*)",
                "info",
                f"Access-Control-Allow-Origin is '*' at {base}/; any origin may read unauthenticated responses.",
                base + "/", ["cors", "configuration"], "AEGIS Passive",
                evidence=_response_evidence(
                    resp, base + "/", f"acao={acao}; acac={acac or 'absent'}"),
                cwe="CWE-942",
                owasp="OWASP A05:2021 Security Misconfiguration",
                confidence="medium",
                false_positive_notes="Expected for intentionally public static assets or public unauthenticated APIs.",
            ))

    # ---- CSP directive analysis (conditional on CSP presence) ----
    csp = headers.get("content-security-policy") or ""
    if csp:
        csp_low = csp.lower()
        weak_tokens = []
        if "'unsafe-inline'" in csp_low:
            weak_tokens.append("'unsafe-inline'")
        if "'unsafe-eval'" in csp_low:
            weak_tokens.append("'unsafe-eval'")
        if weak_tokens:
            findings.append(_f(
                "csp-unsafe-directives",
                "Weak Content-Security-Policy script execution directives",
                "medium",
                f"Content-Security-Policy allows {', '.join(weak_tokens)}, weakening XSS mitigation.",
                base + "/", ["csp", "xss"], "AEGIS Passive",
                evidence=_response_evidence(
                    resp, base + "/", f"header=content-security-policy; weak_tokens={','.join(weak_tokens)}"),
                cwe="CWE-79",
                owasp="OWASP A03:2021 Injection",
                confidence="high",
                false_positive_notes="If script-src uses strict nonces/hashes in modern browsers, 'unsafe-inline' may be ignored as a legacy fallback; verify actual directive ordering.",
            ))
        if "frame-ancestors" not in csp_low and "x-frame-options" not in headers:
            findings.append(_f(
                "csp-missing-frame-ancestors",
                "Content-Security-Policy omits frame-ancestors without X-Frame-Options",
                "low",
                "CSP is configured but omits frame-ancestors and X-Frame-Options is absent.",
                base + "/", ["csp", "clickjacking"], "AEGIS Passive",
                evidence=_response_evidence(
                    resp, base + "/", "header=content-security-policy; frame_ancestors=false; xfo=false"),
                cwe="CWE-1021",
                owasp="OWASP A04:2021 Insecure Design",
                confidence="high",
                false_positive_notes="Only applicable if the page renders sensitive state-changing actions frameable by third parties.",
            ))

    # ---- cookies ----
    set_cookie = headers.get("set-cookie", "")
    if set_cookie:
        cc = (headers.get("cache-control") or "").lower()
        if "no-store" not in cc and "private" not in cc:
            findings.append(_f(
                "cc-cookie-cacheable",
                "Response sets cookies without Cache-Control: no-store or private",
                "low",
                f"Set-Cookie emitted alongside Cache-Control '{headers.get('cache-control') or '(absent)'}'.",
                base + "/", ["cache-control", "session-security"], "AEGIS Passive",
                evidence=_response_evidence(
                    resp, base + "/", f"set_cookie=present; cache_control={headers.get('cache-control') or '(absent)'}"),
                cwe="CWE-525",
                owasp="OWASP A05:2021 Security Misconfiguration",
                confidence="medium",
                false_positive_notes="Verify whether an upstream proxy/CDN actually caches responses containing Set-Cookie.",
            ))
        for part in _split_cookies(set_cookie):
            name = part.split("=", 1)[0].strip()
            low = part.lower()
            if name.startswith("__Host-"):
                if "secure" not in low or "path=/" not in low or "domain=" in low:
                    findings.append(_f(
                        f"ck-{name}-host-prefix",
                        "Cookie uses __Host- prefix without strict scoping requirements",
                        "medium",
                        f"Cookie '{name}' violates __Host- prefix constraints (requires Secure, Path=/, no Domain).",
                        base + "/", ["cookie", "session-security"], "AEGIS Passive",
                        evidence=_cookie_evidence(resp, base + "/", name, part, "__Host-constraint"),
                        cwe="CWE-614",
                        owasp="OWASP A05:2021 Security Misconfiguration",
                        confidence="high",
                        false_positive_notes="Browsers reject non-compliant __Host- cookies, potentially breaking session binding.",
                    ))
            elif name.startswith("__Secure-") and "secure" not in low:
                findings.append(_f(
                    f"ck-{name}-secure-prefix",
                    "Cookie uses __Secure- prefix without Secure flag",
                    "medium",
                    f"Cookie '{name}' violates __Secure- prefix constraint (requires Secure).",
                    base + "/", ["cookie", "session-security"], "AEGIS Passive",
                    evidence=_cookie_evidence(resp, base + "/", name, part, "__Secure-constraint"),
                    cwe="CWE-614",
                    owasp="OWASP A05:2021 Security Misconfiguration",
                    confidence="high",
                    false_positive_notes="Non-HTTPS local development endpoints cannot set Secure cookies unless using localhost.",
                ))
            for flag, fname, tag1, tag2, sev in COOKIE_FLAGS:
                attr = "samesite" if flag == "samesite" else flag
                if flag == "samesite":
                    if "samesite" not in low:
                        findings.append(_f(f"ck-{name}-{flag}", fname, sev,
                                           f"Cookie '{name}' missing SameSite.",
                                           base + "/", [tag1, tag2, "cookie"], "AEGIS Passive",
                                           evidence=_cookie_evidence(
                                               resp, base + "/", name, part, flag)))
                elif attr + "=" not in low and attr not in low:
                    findings.append(_f(f"ck-{name}-{flag}", fname, sev,
                                       f"Cookie '{name}' missing the {flag.upper()} flag.",
                                       base + "/", [tag1, tag2, "cookie"], "AEGIS Passive",
                                       evidence=_cookie_evidence(
                                           resp, base + "/", name, part, flag)))

    # ---- HTML mixed content & third-party SRI posture (conditional on HTML body) ----
    body_text = getattr(resp, "text", "") or ""
    if body_text and "html" in (headers.get("content-type") or "").lower():
        if scheme == "https":
            mixed = re.findall(r'<script[^>]+src=["\'](http://[^"\']+)["\']', body_text, re.IGNORECASE)
            if mixed:
                findings.append(_f(
                    "html-mixed-script",
                    "Active mixed content: insecure HTTP script loaded on HTTPS page",
                    "medium",
                    f"Found {len(mixed)} plain HTTP <script> reference(s) in HTTPS response.",
                    base + "/", ["tls", "mixed-content"], "AEGIS Passive",
                    evidence=_response_evidence(
                        resp, base + "/", f"mixed_script_count={len(mixed)}; sample={mixed[0][:120]}"),
                    cwe="CWE-319",
                    owasp="OWASP A02:2021 Cryptographic Failures",
                    confidence="high",
                    false_positive_notes="Modern browsers block active mixed content automatically, though legacy clients or webviews may execute it.",
                ))
        ext_scripts = re.findall(r'<script[^>]+src=["\'](https?://[^"\']+)["\'][^>]*>', body_text, re.IGNORECASE)
        no_sri = [
            tag for tag in re.findall(r'<script[^>]+src=["\']https?://[^"\']+["\'][^>]*>', body_text, re.IGNORECASE)
            if "integrity=" not in tag.lower() and host.lower() not in tag.lower()
        ]
        if no_sri and ext_scripts:
            findings.append(_f(
                "html-missing-sri",
                "External third-party script loaded without Subresource Integrity (SRI)",
                "low",
                f"Detected {len(no_sri)} external script tag(s) lacking an integrity= attribute.",
                base + "/", ["sri", "supply-chain"], "AEGIS Passive",
                evidence=_response_evidence(
                    resp, base + "/", f"external_scripts_without_sri={len(no_sri)}"),
                cwe="CWE-353",
                owasp="OWASP A08:2021 Software and Data Integrity Failures",
                confidence="medium",
                false_positive_notes="Dynamic/versionless analytics or consent scripts intentionally omit fixed SRI hashes.",
            ))

    # ---- sensitive / known files ----
    for path, magic, name, tag1, tag2, sev in SENSITIVE_PATHS:
        url = base + path
        r = _fetch(url)
        if r is None:
            continue
        if magic:
            if re.search(magic, r.text or "", re.IGNORECASE):
                findings.append(_f(f"exp-{tag1}", name, sev,
                                   f"{path} is reachable and matches an exposure signature.",
                                   url, [tag1, tag2, "exposure"], "AEGIS Passive",
                                   evidence=_response_evidence(
                                       r, url,
                                       f"signature={magic}; matched=true; "
                                       f"body_sha256={hashlib.sha256(r.content or b'').hexdigest()}; "
                                       "sensitive body excerpt withheld")))
        else:
            # binary-ish / archive content
            ct = (r.headers.get("content-type") or "")
            if r.status_code == 200 and ("text" not in ct or len(r.content or b"") < 4000):
                findings.append(_f(f"exp-{tag1}", name, sev,
                                   f"{path} responds with HTTP {r.status_code}.",
                                   url, [tag1, tag2, "exposure"], "AEGIS Passive",
                                   evidence=_response_evidence(
                                       r, url, f"exposure_path_status={r.status_code}")))

    # ---- directory listing ----
    for path in DIRECTORY_PATHS:
        url = base + path
        r = _fetch(url)
        if r is None or r.status_code not in (200, 301, 302, 403):
            continue
        low = (r.text or "").lower()
        if "index of /" in low or "directory listing for" in low:
            findings.append(_f("dir-listing", "Directory listing enabled", "medium",
                               f"{path} exposes an auto-generated file index.",
                               url, ["directory-listing", "exposure"], "AEGIS Passive",
                               evidence=_response_evidence(
                                   r, url, "body_marker=" + (
                                       "Index of /" if "index of /" in low
                                       else "Directory listing for"))))
            break

    # ---- TLS / redirect posture ----
    if scheme == "https":
        plain = _fetch(f"http://{host}/")
        if plain is not None and plain.status_code in (200, 301, 302, 307):
            loc = (plain.headers.get("location") or "")
            if not loc.startswith("https"):
                findings.append(_f("tls-upgrade", "No forced HTTPS (HTTP to HTTPS redirect)",
                                   "low",
                                   "The site still serves content over plain HTTP instead of redirecting.",
                                   f"http://{host}/", ["tls", "config"], "AEGIS Passive",
                                   evidence=_response_evidence(
                                       plain, f"http://{host}/",
                                       f"location={loc or '(absent)'}; https_redirect=false")))
    else:
        findings.append(_f("tls-absent", "Plain HTTP endpoint observed (HTTPS not tested)",
                           "medium",
                           "The supplied endpoint responded over HTTP. This observation does not "
                           "establish whether a separate HTTPS endpoint exists.",
                           base + "/", ["tls", "encryption"], "AEGIS Passive",
                           evidence=_response_evidence(
                               resp, base + "/",
                               "requested_scheme=http; separate_https_endpoint=not_tested")))

    ui.emit_data("engines", {"AEGIS Passive": "completed"})

    return findings, observations


def verification_scan(target):
    """Run the real passive engine as a verification retest, with explicit completion.

    A verification result must distinguish "the engine ran and saw no finding" from
    "the engine never observed the target". The health probe below uses the same pinned,
    authorized HTTP boundary as the checks themselves; a failed probe raises instead of
    returning an empty finding list that could be misread as an all-clear.
    """
    url = (target or "").rstrip("/") + "/"
    probe = _fetch(url)
    if probe is None:
        ui.emit_data("engines", {"AEGIS Passive": "failed"})
        raise RuntimeError("AEGIS Passive verification probe could not observe the target")

    findings, observations = checks(target)
    return {
        "status": "completed",
        "target": target,
        "probe_status": getattr(probe, "status_code", None),
        "findings": findings,
        "observations": observations,
        "observed_count": len(findings),
    }


_EVIDENCE_HEADER_ALLOWLIST = frozenset({
    "content-type", "content-length", "date", "server",
    "strict-transport-security", "content-security-policy",
    "x-content-type-options", "x-frame-options", "referrer-policy",
    "permissions-policy", "location", "access-control-allow-origin",
    "access-control-allow-credentials", "cache-control",
})


def _response_evidence(resp, request_url, observation):
    """Render bounded parsed-response evidence without copying secret-bearing headers.

    This is not a packet capture: requests exposes parsed response metadata here. The
    explicit timestamp, response status, allowlisted headers and observation let an
    operator reproduce the check while avoiding cookie/auth header disclosure.
    """
    captured_at = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
    headers = []
    for key, value in resp.headers.items():
        normalized = str(key).lower()
        if normalized in _EVIDENCE_HEADER_ALLOWLIST:
            safe_value = str(value).replace("\r", " ").replace("\n", " ")[:240]
            headers.append((normalized, safe_value))
    headers.sort()
    lines = [
        "evidence_kind=parsed_http_response_metadata (not_wire_capture)",
        "source=AEGIS Passive",
        f"collected_at={captured_at}",
        "verification_state=unverified",
        f"request=GET {request_url}",
        f"response_status={getattr(resp, 'status_code', 'unknown')}",
        f"observation={observation}",
    ]
    lines.extend(f"response_header[{key}]={value}" for key, value in headers)
    return "\n".join(lines)[:1000]


def _cookie_evidence(resp, request_url, cookie_name, set_cookie, missing_flag):
    """Capture cookie policy attributes while redacting the actual cookie value."""
    parts = [item.strip() for item in set_cookie.split(";")]
    attrs = [item for item in parts[1:] if item]
    safe_attrs = ",".join(x.replace("\r", " ").replace("\n", " ")[:80]
                           for x in attrs)
    return _response_evidence(
        resp, request_url,
        f"cookie={cookie_name}=<redacted>; attributes={safe_attrs}; "
        f"missing={missing_flag}; cookie_value=withheld")


def extract_links(target):
    """Collect a shallow URL inventory: robots.txt, sitemap, in-page links."""
    urls = {target.rstrip("/")}
    parsed = urlparse(target)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    for path in ("/robots.txt", "/sitemap.xml"):
        r = _fetch(origin + path)
        if r is None or r.status_code != 200:
            continue
        text = r.text or ""
        for m in re.findall(r"https?://[^\s<>'\"]+", text):
            u = m.strip().rstrip(";,")
            if u.startswith(origin):
                urls.add(u)

    r = _fetch(target)
    if r is not None and r.text:
        for m in re.findall(r'href=["\']([^"\']+)["\']', r.text):
            u = urljoin(target, m)
            p = urlparse(u)
            if p.scheme in ("http", "https") and p.netloc == parsed.netloc \
                    and p.path not in (parsed.path, parsed.path + "/"):
                urls.add(u.split("#")[0])
    return sorted(u for u in urls if len(u) < 400)[:120]


def _split_cookies(set_cookie):
    # crude but robust-enough split for multiple Set-Cookie headers
    parts = re.split(r",(?=[a-zA-Z0-9_-]+=)", set_cookie)
    return [p for p in parts if "=" in p]


def _f(template_id, name, severity, info, url, tags, source, evidence=None,
       *, cwe=None, owasp=None, confidence=None, false_positive_notes=None):
    meta = _PASSIVE_TAXONOMY.get(template_id)
    if meta:
        cwe = cwe or meta[0]
        owasp = owasp or meta[1]
        confidence = confidence or meta[2]
        false_positive_notes = false_positive_notes or meta[3]
    elif template_id.startswith("exp-"):
        cwe = cwe or ("CWE-200" if "disclosure" in tags or "diagnostics" in tags else "CWE-538")
        owasp = owasp or "OWASP A05:2021 Security Misconfiguration"
        confidence = confidence or "medium"
        false_positive_notes = false_positive_notes or "Confirm endpoint content is not an intentional public schema or catch-all HTTP 200 route."
    elif template_id.startswith("ck-"):
        if template_id.endswith("-secure"):
            cwe = cwe or "CWE-614"
            false_positive_notes = false_positive_notes or "Verify whether edge TLS termination adds Secure on response rewrite."
        elif template_id.endswith("-httponly"):
            cwe = cwe or "CWE-1004"
            false_positive_notes = false_positive_notes or "Non-session UI preference cookies read by client scripts intentionally omit HttpOnly."
        elif template_id.endswith("-samesite"):
            cwe = cwe or "CWE-1275"
            false_positive_notes = false_positive_notes or "Legacy browsers or embedded OAuth flows may require explicit SameSite tuning."
        confidence = confidence or "high"
        owasp = owasp or "OWASP A05:2021 Security Misconfiguration"
    rec = {
        "template_id": template_id,
        "name": name,
        "severity": severity,
        "info": info,
        "matched_at": url,
        "tags": tags,
        "source": source,
        "exploited": False,
        "evidence": evidence,
        "passive": True,
    }
    if cwe:
        rec["cwe"] = cwe
    if owasp:
        rec["owasp"] = owasp
    if confidence:
        rec["confidence"] = confidence
    if false_positive_notes:
        rec["false_positive_notes"] = false_positive_notes
    return rec
