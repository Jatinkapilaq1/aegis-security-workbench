import re
import hashlib
import warnings

import requests
import urllib3

from config import settings
from aegis import ui
from aegis.security.execution import (
    ExecutionIsolationError, pinned_session, resolve_and_pin,
    validate_execution_config,
)

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

TOKEN_RE = re.compile(r"name=['\"]user_token['\"][^>]*value=['\"]([0-9a-f]+)['\"]")


class DeepScanner:
    def __init__(self, base_url, username="", password=""):
        self.username = (username or "").strip()
        self.password = (password or "").strip()
        self.unpinned_fallback = False
        verify = validate_execution_config()
        try:
            pinned = resolve_and_pin(base_url)
            self.session = pinned_session(base_url, pinned=pinned)
            # Build all subsequent probe URLs from the validated IP. The session
            # preserves the original hostname in the Host header and TLS identity.
            self.base = pinned.pinned_url.rstrip("/")
        except Exception as exc:
            enforced = (settings.EXECUTION_ISOLATION_ENFORCEMENT
                        or settings.AEGIS_ENV == "production")
            if enforced or not settings.DEEPSCAN_UNPINNED_DEV_FALLBACK:
                raise ExecutionIsolationError(
                    "DeepScanner pinning failed; explicit development opt-out "
                    "required for an unpinned fallback") from exc
            warnings.warn(
                "AEGIS_ALLOW_UNPINNED_DEEPSCAN: using an unpinned DeepScanner "
                "session in development; not valid for production",
                RuntimeWarning, stacklevel=2)
            try:
                from aegis.observability import audit as audit_mod
                audit_mod.append("deepscan.unpinned_fallback", outcome="allowed",
                                 fields={"target": base_url, "env": settings.AEGIS_ENV})
            except Exception:
                pass
            self.session = requests.Session()
            self.session.trust_env = False
            self.session.proxies = {}
            self.session.verify = verify
            self.base = base_url.rstrip("/")
            self.unpinned_fallback = True
        self.logged_in = False

    def login(self):
        if not self.username or not self.password:
            ui.warn("DeepScan credentials are not configured — failing closed.")
            return False
        login_url = f"{self.base}/login.php"
        r = self.session.get(login_url, timeout=15)
        token = _token(r.text)
        if not token:
            return False
        r = self.session.post(login_url, data={
            "username": self.username, "password": self.password,
            "Login": "Login", "user_token": token,
        }, timeout=15)
        check = self.session.get(f"{self.base}/index.php", timeout=15)
        self.logged_in = "logout" in check.text.lower() or "id=" in check.text.lower()
        return self.logged_in

    def scan(self):
        if not self.logged_in:
            ui.warn("Deep scan needs a valid login - skipping.")
            return []
        findings = []
        findings.extend(self._probe_sqli())
        findings.extend(self._probe_xss())
        findings.extend(self._probe_command_injection())
        findings.extend(self._probe_lfi())
        findings.extend(self._probe_bruteforce())
        return findings

    def _page(self, path):
        return self.session.get(f"{self.base}{path}", timeout=15)

    def _submit(self, path, params, method="post"):
        page = self._page(path)
        token = _token(page.text)
        if token:
            params["user_token"] = token
        if method == "post":
            return self.session.post(f"{self.base}{path}", data=params, timeout=15)
        return self.session.get(f"{self.base}{path}", params=params, timeout=15)

    def _probe_sqli(self):
        findings = []
        try:
            page = self._page("/vulnerabilities/sqli/")
            token = _token(page.text)
            payload = "1' OR '1'='1"
            r = self.session.get(f"{self.base}/vulnerabilities/sqli/",
                                 params={"id": payload, "Submit": "Submit",
                                         "user_token": token or ""}, timeout=15)
            text = r.text
            if "sql syntax" in text.lower() or "admin" in text and "first name" in text.lower():
                findings.append(_finding(
                    "dvwa-sqli", "SQL Injection (DVWA SQLi module)",
                    "critical", "String-built query returns all users with ' OR '1'='1.",
                    r.url, ["sqli", "dvwa"], evidence=_response_evidence(r, ("sql syntax", "admin", "first name"))))
        except requests.RequestException as exc:
            ui.warn(f"sqli probe failed: {exc}")
        return findings

    def _probe_xss(self):
        findings = []
        try:
            page = self._page("/vulnerabilities/xss_r/")
            token = _token(page.text)
            payload = "<script>alert(document.domain)</script>"
            r = self.session.get(f"{self.base}/vulnerabilities/xss_r/",
                                 params={"name": payload, "user_token": token or ""},
                                 timeout=15)
            if payload in r.text:
                findings.append(_finding(
                    "dvwa-xss", "Reflected Cross-Site Scripting (DVWA XSS module)",
                    "high", "User-supplied name parameter is reflected unencoded into the page.",
                    r.url, ["xss", "dvwa"], evidence=_response_evidence(r, (payload,))))
        except requests.RequestException as exc:
            ui.warn(f"xss probe failed: {exc}")
        return findings

    def _probe_command_injection(self):
        findings = []
        try:
            r = self._submit("/vulnerabilities/exec/",
                             {"ip": "127.0.0.1 | whoami", "Submit": "Submit"})
            text = r.text
            if any(k in text.lower() for k in
                   ("uid=", "www-data", "nt authority", "desktop-", "root@")) \
                    or re.search(r"[a-z0-9._-]+\\[a-z0-9._-]+", text):
                findings.append(_finding(
                    "dvwa-rce", "Command Injection (DVWA Command Execution module)",
                    "critical", "IP field passed directly to shell_exec() - command executed as the web server.",
                    r.url, ["rce", "command-injection", "dvwa"],
                    evidence=_response_evidence(
                        r, ("uid=", "www-data", "nt authority", "desktop-", "root@")))
                )
        except requests.RequestException as exc:
            ui.warn(f"rce probe failed: {exc}")
        return findings

    def _probe_lfi(self):
        findings = []
        try:
            page = self._page("/vulnerabilities/fi/?page=include.php")
            token = _token(page.text)
            target = "../../phpinfo.php"
            r = self.session.get(f"{self.base}/vulnerabilities/fi/",
                                 params={"page": target, "user_token": token or ""}, timeout=15)
            if "PHP Version" in r.text or "phpinfo()" in r.text:
                findings.append(_finding(
                    "dvwa-lfi", "Local File Inclusion (DVWA File Inclusion module)",
                    "high", "page parameter allows reading arbitrary server files via path traversal.",
                    r.url, ["lfi", "path-traversal", "dvwa"],
                    evidence=_response_evidence(r, ("PHP Version", "phpinfo()"))))
        except requests.RequestException as exc:
            ui.warn(f"lfi probe failed: {exc}")
        return findings

    def _probe_bruteforce(self):
        findings = []
        try:
            responses = []
            for i in range(5):
                page = self._page("/vulnerabilities/brute/")
                token = _token(page.text)
                r = self.session.get(f"{self.base}/vulnerabilities/brute/",
                                     params={"username": "admin", "password": f"wrong{i}",
                                             "Login": "Login", "user_token": token or ""}, timeout=15)
                responses.append(r.status_code)
            if responses and all(code == 200 for code in responses):
                findings.append(_finding(
                    "dvwa-brute", "Brute-Force Protection Missing (DVWA Brute Force module)",
                    "medium", "Login endpoint accepts unlimited attempts with no lockout or rate limiting.",
                    f"{self.base}/vulnerabilities/brute/", ["brute-force", "rate-limit", "dvwa"],
                    evidence=(f"Observed {len(responses)} login responses; "
                              f"HTTP statuses={responses}. HTTP 200 alone does not verify "
                              "absence of rate limiting or account lockout.")))
        except requests.RequestException as exc:
            ui.warn(f"brute probe failed: {exc}")
        return findings


def _token(html):
    m = TOKEN_RE.search(html)
    return m.group(1) if m else None


def _response_evidence(response, indicators=()):
    """Attach bounded evidence derived from the actual HTTP response."""
    body = response.text or ""
    lower = body.lower()
    matched = [indicator for indicator in indicators if indicator.lower() in lower]
    excerpt = " ".join(body.split())[:500]
    return (f"HTTP {response.status_code}; URL={response.url}; "
            f"body_sha256={hashlib.sha256(body.encode('utf-8', errors='replace')).hexdigest()}; "
            f"matched_indicators={matched!r}; response_excerpt={excerpt!r}")


def _finding(template_id, name, severity, info, url, tags, evidence=None):
    return {
        "template_id": template_id,
        "name": name,
        "severity": severity,
        "info": info,
        "matched_at": url,
        "tags": tags,
        "source": "AEGIS DeepScan",
        "exploited": False,
        "evidence": evidence,
        "verification_status": "unverified",
    }
