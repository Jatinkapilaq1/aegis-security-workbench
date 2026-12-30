"""AEGIS isolated synthetic tenant lab (operator tool).

Scope
-----
Provisions an AEGIS-owned, synthetic-only test environment using the supported
``tools/tenancy_admin.py`` CLI and a separate SQLite file. It never opens the
product ``data/tenancy.db``. Every subprocess gets an explicit isolated
``AEGIS_DATA_DIR`` and the CLI always receives an explicit ``--db`` path.

Commands
--------
    python tools/isolated_tenant_lab.py all
    python tools/isolated_tenant_lab.py provision [--run-dir PATH]
    python tools/isolated_tenant_lab.py validate --run-dir PATH
    python tools/isolated_tenant_lab.py teardown --run-dir PATH --confirm TEARDOWN

Evidence is written only under ``<run-dir>/evidence``. Raw keys, browser cookie
values and CSRF tokens live only in ``<run-dir>/runtime`` or process memory and
are redacted from copied logs. Teardown requires an explicit confirmation and a
lab marker inside the exact run directory, and refuses paths outside the
approved temp base.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import secrets as pysecrets
import shutil
import socket
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import tempfile
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
BASE = Path(tempfile.gettempdir()) / "aegis_isolated_tenant_lab"
PY = Path(sys.executable)
ADMIN_CLI = ROOT / "tools" / "tenancy_admin.py"
WEB = ROOT / "web.py"
MARKER = "isolated-tenant-lab-v1"

ORG_CONTROL = "AEGIS Controlled Test Control"
ORG_A = "Synthetic Tenant A"
ORG_B = "Synthetic Tenant B"

IDENTITY_LABELS = (
    "env-admin",
    "tenant-a-admin",
    "tenant-a-operator",
    "tenant-a-viewer",
    "tenant-b-admin",
    "tenant-b-operator",
    "tenant-b-viewer",
    "denied-no-membership",
    "denied-disabled-membership",
    "lab-api-member",
    "lab-ui-member",
    "lab-onboard-admin",
)

ROLE_BY_LABEL = {
    "env-admin": "admin",
    "tenant-a-admin": "admin",
    "tenant-a-operator": "operator",
    "tenant-a-viewer": "viewer",
    "tenant-b-admin": "admin",
    "tenant-b-operator": "operator",
    "tenant-b-viewer": "viewer",
    "denied-no-membership": "viewer",
    "denied-disabled-membership": "operator",
    # Mission 5: valid RBAC identities with no tenancy membership at provision time.
    # They are onboarded only through real admin API/browser operations during validation.
    "lab-api-member": "operator",
    "lab-ui-member": "operator",
    "lab-onboard-admin": "admin",
}


def utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest().upper()


def sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest().upper()


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def new_run_dir() -> Path:
    BASE.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d_%H%M%S") + "_" + pysecrets.token_hex(3)
    return BASE / stamp


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def public_env(extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """Clean AEGIS env, then apply explicit isolated settings."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("AEGIS_")}
    env["PYTHONUNBUFFERED"] = "1"
    env["PYTHONPATH"] = str(ROOT) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    if extra:
        env.update(extra)
    return env


def run_cli(db: Path, runtime_data_dir: Path, *argv: str) -> Any:
    """Run the supported tenancy CLI with an explicit isolated DB. No secrets on argv."""
    env = public_env({"AEGIS_DATA_DIR": str(runtime_data_dir), "AEGIS_ENV": "development"})
    proc = subprocess.run(
        [str(PY), str(ADMIN_CLI), "--db", str(db), *argv],
        cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=120,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"tenancy_admin {' '.join(argv)} failed ({proc.returncode}): {proc.stderr.strip()}")
    output = proc.stdout.strip()
    try:
        return json.loads(output)
    except json.JSONDecodeError:
        return {"message": output}


def fingerprint(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


def provision(run_dir: Optional[Path] = None) -> Path:
    if run_dir is None:
        run_dir = new_run_dir()
    run_dir = Path(run_dir).resolve()
    if run_dir.exists() and any(run_dir.iterdir()):
        raise SystemExit(f"refusing to reuse a non-empty run directory: {run_dir}")
    runtime = run_dir / "runtime"
    runtime_data = runtime / "data"
    evidence = run_dir / "evidence"
    for path in (runtime_data, evidence):
        path.mkdir(parents=True, exist_ok=False)

    db = runtime_data / "tenancy.db"
    keys = {label: "aegis-itlab-" + pysecrets.token_urlsafe(32) for label in IDENTITY_LABELS}
    fps = {label: fingerprint(key) for label, key in keys.items()}

    org_control = run_cli(db, runtime_data, "org-create", "--name", ORG_CONTROL)
    org_a = run_cli(db, runtime_data, "org-create", "--name", ORG_A)
    org_b = run_cli(db, runtime_data, "org-create", "--name", ORG_B)

    membership_org = {
        "env-admin": org_control["org_id"],
        "tenant-a-admin": org_a["org_id"],
        "tenant-a-operator": org_a["org_id"],
        "tenant-a-viewer": org_a["org_id"],
        "tenant-b-admin": org_b["org_id"],
        "tenant-b-operator": org_b["org_id"],
        "tenant-b-viewer": org_b["org_id"],
        "denied-disabled-membership": org_a["org_id"],
    }
    memberships: Dict[str, Dict[str, Any]] = {}
    for label, org_id in membership_org.items():
        memberships[label] = run_cli(
            db, runtime_data, "member-add", "--org-id", org_id,
            "--fingerprint", fps[label], "--role", ROLE_BY_LABEL[label],
        )
    disabled_label = "denied-disabled-membership"
    run_cli(
        db, runtime_data, "member-disable",
        "--membership-id", memberships[disabled_label]["membership_id"],
    )
    memberships[disabled_label]["status"] = "disabled"

    secrets_payload = {
        "api_keys": [keys[label] for label in IDENTITY_LABELS],
        "roles": {fps[label]: ROLE_BY_LABEL[label] for label in IDENTITY_LABELS},
    }
    secrets_path = runtime / "secrets.json"
    secrets_path.write_text(json.dumps(secrets_payload, indent=2), encoding="utf-8")
    try:
        secrets_path.chmod(stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass

    marker_path = run_dir / "LAB_MARKER.json"
    write_json(marker_path, {
        "marker": MARKER,
        "created_at": utc_now(),
        "run_dir": str(run_dir),
        "note": "Synthetic AEGIS-owned test environment. Teardown requires explicit operator confirmation.",
    })

    provisioning = {
        "schema_version": 2,
        "created_at": utc_now(),
        "marker": MARKER,
        "run_dir": str(run_dir),
        "source_revision": subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=str(ROOT), capture_output=True,
            text=True, timeout=30, check=True,
        ).stdout.strip(),
        "tenancy_db": str(db),
        "never_open_product_tenancy_db": True,
        "organizations": {
            "control": org_control,
            "tenant_a": org_a,
            "tenant_b": org_b,
        },
        "identities": {
            label: {
                "label": label,
                "fingerprint": fps[label],
                "rbac_role": ROLE_BY_LABEL[label],
                "membership": memberships.get(label),
                "org_id": membership_org.get(label),
                "note": (
                    "valid credential, no tenancy membership"
                    if label == "denied-no-membership" else
                    "valid credential, disabled tenancy membership"
                    if label == "denied-disabled-membership" else
                    "valid RBAC identity reserved for in-product admin API validation"
                    if label in ("lab-api-member", "lab-ui-member") else
                    "valid RBAC admin reserved for in-product organization onboarding"
                    if label == "lab-onboard-admin" else ""
                ),
            }
            for label in IDENTITY_LABELS
        },
        "secrets_file": str(secrets_path),
        "secret_storage_note": "Raw keys are stored only outside evidence and are never printed.",
    }
    evidence_file = evidence / "provisioning.json"
    write_json(evidence_file, provisioning)
    write_json(evidence / "provisioning.manifest.json", {
        "generated_at": utc_now(),
        "files": {evidence_file.name: sha256_file(evidence_file)},
    })
    print(f"PROVISIONED={run_dir}")
    print(f"ORG_CONTROL={org_control['org_id']}")
    print(f"ORG_TENANT_A={org_a['org_id']}")
    print(f"ORG_TENANT_B={org_b['org_id']}")
    print(f"PROVISIONING_JSON={evidence_file}")
    return run_dir


class TargetHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    hardened = False
    requests: List[str] = []

    def _send(self, code: int, body: str) -> None:
        raw = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        if self.hardened:
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            self.send_header("Content-Security-Policy", "default-src 'self'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
            self.send_header("Permissions-Policy", "camera=(), geolocation=(), microphone=()")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        path = urlsplit(self.path).path
        TargetHandler.requests.append(path)
        if path in ("/", "/index.html", "/about.html", "/robots.txt"):
            self._send(200, (
                "<!doctype html><html><head><title>AEGIS synthetic tenant target</title></head>"
                "<body><h1>Authorized synthetic tenant target</h1>"
                "<p>Loopback-only fixture owned by this AEGIS test run.</p>"
                "<a href='/about.html'>About</a></body></html>"
            ))
        else:
            self._send(404, "<!doctype html><html><body>not found</body></html>")

    def log_message(self, *_args: Any) -> None:
        return


class AegisProcess:
    def __init__(self, args: List[str], env: Dict[str, str], log_path: Path):
        self.log_path = log_path
        self.stopped = False
        self.handle = log_path.open("wb")
        self.proc = subprocess.Popen(
            args, cwd=str(ROOT), env=env, stdout=self.handle,
            stderr=subprocess.STDOUT,
        )

    def stop(self) -> int:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=15)
        self.stopped = True
        self.handle.flush()
        self.handle.close()
        return int(self.proc.returncode or 0)


def http_request(method: str, url: str, body: Any = None, headers: Optional[Dict[str, str]] = None,
                 timeout: int = 20) -> Tuple[int, Dict[str, str], bytes]:
    data = None
    hdrs = dict(headers or {})
    if body is not None:
        if isinstance(body, (dict, list)):
            data = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        elif isinstance(body, bytes):
            data = body
        else:
            data = str(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers.items()), resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers.items()), exc.read()


def json_body(raw: bytes) -> Any:
    try:
        return json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        return {"_raw": raw.decode("utf-8", "replace")[:400]}


def wait_health(port: int, proc: AegisProcess, timeout: int = 60) -> Dict[str, Any]:
    deadline = time.time() + timeout
    last: Any = None
    while time.time() < deadline:
        if proc.proc.poll() is not None:
            raise RuntimeError(f"AEGIS exited early ({proc.proc.returncode}); see {proc.log_path}")
        try:
            status, _hdrs, raw = http_request("GET", f"http://127.0.0.1:{port}/api/health", timeout=3)
            payload = json_body(raw)
            if status == 200 and payload.get("ok") is True:
                return payload
            last = (status, str(payload)[:200])
        except Exception as exc:
            last = repr(exc)
        time.sleep(0.25)
    raise RuntimeError(f"health timeout: {last}")


def answer_for(text: str) -> str:
    low = (text or "").lower()
    if "report format" in low:
        return "excel"
    if "which finding" in low:
        return "skip"
    if "explain as" in low:
        return "eli5"
    if "re-run the scan" in low:
        return "n"
    if "proceed to the next step" in low or "change your mind" in low:
        return "y"
    return ""


def pump_answers(base: str, sid: str, key: str, timeout: int = 300) -> Dict[str, Any]:
    headers = {"X-AEGIS-Key": key}
    answered = set()
    deadline = time.time() + timeout
    last_state = None
    while time.time() < deadline:
        status, _hdrs, raw = http_request(
            "GET", f"{base}/api/sessions/{sid}/events?since=0", headers=headers, timeout=15)
        if status != 200:
            raise RuntimeError(f"events GET failed: {status} {raw[:200]!r}")
        snap = json_body(raw)
        last_state = snap.get("state")
        for event in snap.get("events", []):
            if event.get("kind") != "prompt" or "answered" in event:
                continue
            token = (event.get("ts"), event.get("text"), event.get("prompt_type"))
            if token in answered:
                continue
            answer = answer_for(event.get("text", ""))
            st, _h, rb = http_request(
                "POST", f"{base}/api/sessions/{sid}/answer",
                body={"answer": answer}, headers=headers, timeout=15)
            answered.add(token)
            if st != 200:
                raise RuntimeError(f"answer POST failed: {st} {rb[:200]!r}")
            break
        if last_state in ("done", "error"):
            return snap
        time.sleep(0.2)
    raise RuntimeError(f"session {sid} did not reach terminal state; last={last_state}")


def redact_log(path: Path, secrets: List[str], destination: Path) -> None:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        text = ""
    for value in secrets:
        if value:
            text = text.replace(value, "<REDACTED-KEY>")
    text = re.sub(r"(?i)(set-cookie|cookie|x-aegis-csrf|csrf)[^,\n]*", r"\1=<REDACTED>", text)
    destination.write_text(text, encoding="utf-8")


def validate(run_dir: Path) -> int:
    run_dir = Path(run_dir).resolve()
    marker = read_json(run_dir / "LAB_MARKER.json")
    if marker.get("marker") != MARKER:
        raise SystemExit(f"not an AEGIS isolated tenant lab run: {run_dir}")
    provisioning = read_json(run_dir / "evidence" / "provisioning.json")
    secrets_payload = read_json(Path(provisioning["secrets_file"]))
    keys = {
        label: secrets_payload["api_keys"][index]
        for index, label in enumerate(IDENTITY_LABELS)
    }
    all_secret_values = list(keys.values())

    stamp = time.strftime("%Y%m%d_%H%M%S")
    evidence = run_dir / "evidence" / f"validation_{stamp}"
    runtime = run_dir / "runtime"
    logs = runtime / "logs" / stamp
    logs.mkdir(parents=True, exist_ok=False)
    cases: List[Dict[str, Any]] = []
    recorded_ids: set[str] = set()
    duplicate_ids: List[str] = []
    admin_data: Dict[str, Any] = {}
    created_tenant_ids: List[str] = []
    onboarded_tenant_id: Optional[str] = None
    ui_tenant_id: Optional[str] = None

    def record_id(test_id: str) -> bool:
        """Keep case IDs unique so evidence never shows PASS and FAIL for one ID."""
        if test_id in recorded_ids:
            duplicate_ids.append(test_id)
            print(f"[DUPLICATE] {test_id}")
            return False
        recorded_ids.add(test_id)
        return True

    def add_case(test_id: str, workflow: str, identity: str, expected: str,
                 actual: Any, ok: bool, **extra: Any) -> None:
        if not record_id(test_id):
            return
        cases.append({
            "test_id": test_id,
            "timestamp": utc_now(),
            "environment": f"isolated AEGIS process; data={runtime / 'data'}",
            "identity": identity,
            "workflow": workflow,
            "expected": expected,
            "actual": actual,
            "status": "PASS" if ok else "FAIL",
            **extra,
        })
        print(f"[{cases[-1]['status']}] {test_id}")

    def add_skip(test_id: str, reason: str) -> None:
        if not record_id(test_id):
            return
        cases.append({
            "test_id": test_id, "timestamp": utc_now(), "status": "SKIP",
            "expected": "not executed", "actual": reason,
        })
        print(f"[SKIP] {test_id}: {reason}")

    def audit_state() -> Tuple[bool, Dict[str, Any]]:
        """Verify the isolated tenancy ledger without importing product config locally."""
        ledger = runtime / "data" / "audit" / "audit.jsonl"
        anchor = runtime / "data_audit_anchor.json"
        script = (
            "import json; from pathlib import Path; "
            "from aegis.observability import audit; "
            f"ledger=Path({str(ledger)!r}); anchor=Path({str(anchor)!r}); "
            "print(json.dumps({'chain': audit.verify_chain(ledger), "
            "'anchor': audit.verify_against_anchor(ledger, anchor=anchor), "
            "'events': len(audit.entries(path=ledger))}))"
        )
        env = public_env({
            "AEGIS_DATA_DIR": str(runtime / "data"),
            "AEGIS_AUDIT_ANCHOR_PATH": str(anchor),
        })
        try:
            proc = subprocess.run(
                [str(PY), "-c", script], cwd=str(ROOT), env=env,
                capture_output=True, text=True, timeout=60,
            )
            if proc.returncode != 0:
                return False, {"error": proc.stderr.strip()[:300]}
            payload = json.loads(proc.stdout.strip().splitlines()[-1])
            ok = bool(payload.get("chain")) and bool(
                (payload.get("anchor") or {}).get("ok"))
            return ok, payload
        except Exception as exc:
            return False, {"error": f"{type(exc).__name__}: {exc}"}

    target_port = free_port()
    aegis_port = free_port()
    target = ThreadingHTTPServer(("127.0.0.1", target_port), TargetHandler)
    threading.Thread(target=target.serve_forever, daemon=True, name="aegis-lab-target").start()
    target_url = f"http://127.0.0.1:{target_port}"
    base = f"http://127.0.0.1:{aegis_port}"

    env = public_env({
        "AEGIS_DATA_DIR": str(runtime / "data"),
        # Schema v2: the tenancy lifecycle CLI and the web process must share the
        # same external anchor for the isolated tenancy/app audit ledger.
        "AEGIS_AUDIT_ANCHOR_PATH": str(runtime / "data_audit_anchor.json"),
        "AEGIS_BIND_HOST": "127.0.0.1",
        "AEGIS_BIND_PORT": str(aegis_port),
        "AEGIS_ENV": "development",
        "AEGIS_WORKERS": "1",
        "AEGIS_AUTH": "true",
        "AEGIS_RBAC": "true",
        "AEGIS_RATE_LIMIT": "false",
        "AEGIS_EXECUTION_ISOLATION": "true",
        "AEGIS_SECRETS_FILE": str(runtime / "secrets.json"),
        "AEGIS_LLM_PROVIDER": "ollama",
        "AEGIS_LLM_BASE_URL": "http://127.0.0.1:1/v1",
        "AEGIS_LLM_MODEL": "llama3.2",
        "AEGIS_ALLOW_AUTHORIZED_TARGETS_ONLY": "true",
        "AEGIS_ALLOWED_TARGETS": f"127.0.0.1:{target_port}",
        "AEGIS_ALLOWED_PORTS": str(target_port),
        "AEGIS_FEATURE_CTI": "false",
        "AEGIS_FEATURE_SSE": "true",
        "AEGIS_FEATURE_WORKSPACE": "true",
        "AEGIS_FEATURE_INVESTIGATE": "true",
        "AEGIS_E2E_CONTROL": "false",
    })

    proc: Optional[AegisProcess] = None
    browser: Any = None
    browser_context: Any = None
    context_admin: Any = None
    context_operator: Any = None
    playwright: Any = None
    results: Dict[str, Any] = {
        "schema_version": 2,
        "started_at": utc_now(),
        "run_dir": str(run_dir),
        "source_revision": provisioning.get("source_revision"),
        "target": target_url,
        "aegis_bind": f"127.0.0.1:{aegis_port}",
        "org_ids": {k: v["org_id"] for k, v in provisioning["organizations"].items()},
        "identity_fingerprints": {
            label: provisioning["identities"][label]["fingerprint"] for label in IDENTITY_LABELS
        },
        "cases": cases,
        "artifacts": {},
        "limitations": [],
    }

    try:
        proc = AegisProcess([str(PY), str(WEB)], env, logs / "aegis_1.log")
        health = wait_health(aegis_port, proc)
        add_case("ENV-001", "GET /api/health on isolated process", "none",
                 "HTTP 200 and ok=true", {"status": 200, "ok": health.get("ok"),
                                          "bind": f"127.0.0.1:{aegis_port}"}, health.get("ok") is True)

        # --- Identity and authentication -------------------------------------
        status, _h, raw = http_request("GET", base + "/api/context")
        add_case("AUTH-001", "GET /api/context without credential", "anonymous",
                 "HTTP 401", {"status": status, "detail": json_body(raw).get("detail")}, status == 401)
        status, _h, raw = http_request(
            "GET", base + "/api/context", headers={"X-AEGIS-Key": "definitely-not-a-valid-key"})
        add_case("AUTH-002", "GET /api/context with invalid credential", "invalid",
                 "HTTP 401", {"status": status, "detail": json_body(raw).get("detail")}, status == 401)

        hdr_a = {"X-AEGIS-Key": keys["tenant-a-operator"]}
        hdr_b = {"X-AEGIS-Key": keys["tenant-b-operator"]}
        hdr_ao = {"X-AEGIS-Key": keys["tenant-a-admin"]}
        hdr_bo = {"X-AEGIS-Key": keys["tenant-b-admin"]}
        hdr_av = {"X-AEGIS-Key": keys["tenant-a-viewer"]}
        hdr_bv = {"X-AEGIS-Key": keys["tenant-b-viewer"]}
        hdr_none = {"X-AEGIS-Key": keys["denied-no-membership"]}
        hdr_disabled = {"X-AEGIS-Key": keys["denied-disabled-membership"]}

        status, _h, raw = http_request("GET", base + "/api/auth/session", headers=hdr_a)
        ctx_a = json_body(raw)
        add_case("AUTH-003", "GET /api/auth/session with tenant A operator", "tenant-a-operator",
                 f"HTTP 200, org={provisioning['organizations']['tenant_a']['org_id']}, role=operator",
                 {"status": status, "org_id": ctx_a.get("org_id"), "role": ctx_a.get("role"),
                  "authenticated": ctx_a.get("authenticated")},
                 status == 200 and ctx_a.get("org_id") == provisioning["organizations"]["tenant_a"]["org_id"]
                 and ctx_a.get("role") == "operator")

        status, _h, raw = http_request("GET", base + "/api/context", headers=hdr_none)
        add_case("AUTH-004", "GET /api/context with valid key but no membership", "denied-no-membership",
                 "HTTP 403, generic detail", {"status": status, "detail": json_body(raw).get("detail")},
                 status == 403 and json_body(raw).get("detail") == "Forbidden")

        status, _h, raw = http_request("GET", base + "/api/context", headers=hdr_disabled)
        add_case("AUTH-005", "GET /api/context with disabled membership", "denied-disabled-membership",
                 "HTTP 403, generic detail", {"status": status, "detail": json_body(raw).get("detail")},
                 status == 403 and json_body(raw).get("detail") == "Forbidden")

        status, _h, raw = http_request("POST", base + "/api/sessions",
                                       body={"target": target_url}, headers=hdr_av)
        add_case("RBAC-001", "POST /api/sessions as viewer", "tenant-a-viewer",
                 "HTTP 403 (scan permission required)", {"status": status, "detail": json_body(raw).get("detail")},
                 status == 403)

        status, _h, raw = http_request("GET", base + "/api/reports", headers=hdr_av)
        add_case("RBAC-002", "GET /api/reports as viewer", "tenant-a-viewer",
                 "HTTP 403 (report permission required)", {"status": status, "detail": json_body(raw).get("detail")},
                 status == 403)

        # --- Mission 5: in-product tenant administration API -----------------
        # All identities below are synthetic. Only fingerprints are recorded in the
        # evidence; raw keys stay in runtime/secrets.json and are redacted from logs.
        org_a_id = provisioning["organizations"]["tenant_a"]["org_id"]
        admin_fp = provisioning["identities"]["tenant-a-admin"]["fingerprint"]
        api_member_fp = provisioning["identities"]["lab-api-member"]["fingerprint"]
        ui_member_fp = provisioning["identities"]["lab-ui-member"]["fingerprint"]
        onboard_fp = provisioning["identities"]["lab-onboard-admin"]["fingerprint"]
        api_tenant_name = f"Lab API Tenant {stamp}"
        onboard_org_name = f"Lab Onboarded Org {stamp}"
        onboard_tenant_name = f"Lab Onboarded Tenant {stamp}"
        hdr_onboard = {"X-AEGIS-Key": keys["lab-onboard-admin"]}
        admin_data["fingerprints_only"] = {
            "caller_admin": admin_fp,
            "api_member": api_member_fp,
            "browser_member": ui_member_fp,
            "onboarding_admin": onboard_fp,
        }

        features = health.get("features") or {}
        add_case("ADMIN-001", "Health advertises tenant admin only with auth enforced", "environment",
                 "features.tenants=true under isolated authentication enforcement",
                 {"features.tenants": features.get("tenants")}, features.get("tenants") is True)

        status, _h, raw = http_request("GET", base + "/api/admin/overview", headers=hdr_ao)
        overview = json_body(raw)
        own_membership_id = next(
            (m.get("membership_id") for m in (overview.get("members") or [])
             if m.get("identity_fingerprint") == admin_fp), None)
        add_case("ADMIN-002", "GET /api/admin/overview as organization administrator",
                 "tenant-a-admin",
                 "HTTP 200 with only the caller's organization and server-resolved role check",
                 {"status": status, "org_count": len(overview.get("organization") or []),
                  "role_check_ok": (overview.get("role_check") or {}).get("ok")},
                 status == 200 and [o.get("org_id") for o in (overview.get("organization") or [])] == [org_a_id])

        status, _h, raw = http_request(
            "POST", base + "/api/admin/tenants",
            body={"display_name": api_tenant_name}, headers=hdr_ao)
        api_tenant = json_body(raw)
        api_tenant_id = api_tenant.get("tenant_id")
        if api_tenant_id:
            created_tenant_ids.append(api_tenant_id)
        add_case("ADMIN-003", "POST /api/admin/tenants creates a real tenant", "tenant-a-admin",
                 "HTTP 201 with tenant scoped to the caller's organization",
                 {"status": status, "tenant_id": api_tenant_id,
                  "display_name": api_tenant.get("display_name")},
                 status == 201 and api_tenant.get("org_id") == org_a_id
                 and api_tenant.get("status") == "active" and bool(api_tenant_id))

        status, _h, raw = http_request(
            "POST", base + "/api/admin/tenants",
            body={"display_name": api_tenant_name}, headers=hdr_ao)
        add_case("ADMIN-004", "Duplicate tenant name is rejected without a second write", "tenant-a-admin",
                 "HTTP 409", {"status": status, "detail": json_body(raw).get("detail")}, status == 409)

        status, _h, raw = http_request(
            "POST", base + "/api/admin/members",
            body={"fingerprint": api_member_fp, "role": "viewer",
                  "tenant_id": api_tenant_id}, headers=hdr_ao)
        api_member = json_body(raw)
        api_member_id = api_member.get("membership_id")
        add_case("ADMIN-005", "POST /api/admin/members provisions a fingerprint-only tenant membership",
                 "tenant-a-admin", "HTTP 201 with explicit tenant scope and no key material",
                 {"status": status, "membership_id": api_member_id,
                  "role": api_member.get("role"), "tenant_id": api_member.get("tenant_id")},
                 status == 201 and api_member.get("tenant_id") == api_tenant_id
                 and api_member.get("identity_fingerprint") == api_member_fp)

        status, _h, raw = http_request(
            "PATCH", f"{base}/api/admin/members/{api_member_id}",
            body={"role": "operator"}, headers=hdr_ao)
        add_case("ADMIN-006", "PATCH membership role through canonical role authority",
                 "tenant-a-admin", "HTTP 200 with canonical operator role",
                 {"status": status, "role": json_body(raw).get("role")},
                 status == 200 and json_body(raw).get("role") == "operator")

        status, _h, raw = http_request(
            "GET", f"{base}/api/admin/tenants/{api_tenant_id}/members", headers=hdr_ao)
        scoped_members = (json_body(raw).get("members") or [])
        add_case("ADMIN-007", "GET tenant members returns only the requested tenant scope",
                 "tenant-a-admin", "HTTP 200 with exactly the API-provisioned member",
                 {"status": status, "member_ids": [m.get("membership_id") for m in scoped_members]},
                 status == 200 and [m.get("membership_id") for m in scoped_members] == [api_member_id])

        status, _h, raw = http_request(
            "POST", f"{base}/api/admin/tenants/{api_tenant_id}/disable", headers=hdr_ao)
        add_case("ADMIN-008", "POST tenant disable changes real lifecycle state",
                 "tenant-a-admin", "HTTP 200 with status=disabled",
                 {"status": status, "tenant_status": json_body(raw).get("status")},
                 status == 200 and json_body(raw).get("status") == "disabled")

        status, _h, raw = http_request(
            "POST", f"{base}/api/admin/tenants/{api_tenant_id}/activate", headers=hdr_ao)
        add_case("ADMIN-009", "POST tenant activate restores real lifecycle state",
                 "tenant-a-admin", "HTTP 200 with status=active",
                 {"status": status, "tenant_status": json_body(raw).get("status")},
                 status == 200 and json_body(raw).get("status") == "active")

        status, _h, raw = http_request(
            "POST", base + "/api/admin/members",
            body={"fingerprint": ui_member_fp, "role": "admin"}, headers=hdr_ao)
        add_case("ADMIN-010", "Admin escalation requires explicit RBAC admin role",
                 "tenant-a-admin", "HTTP 403 with no privileged membership created",
                 {"status": status, "detail": json_body(raw).get("detail")},
                 status == 403 and "explicit RBAC admin role" in str(json_body(raw).get("detail")))

        status, _h, raw = http_request(
            "PATCH", f"{base}/api/admin/members/{own_membership_id}",
            body={"role": "viewer"}, headers=hdr_ao)
        add_case("ADMIN-011", "Caller cannot downgrade or modify their own membership",
                 "tenant-a-admin", "HTTP 403 before any write",
                 {"status": status, "detail": json_body(raw).get("detail")}, status == 403)

        status, _h, raw = http_request(
            "POST", f"{base}/api/admin/members/{api_member_id}/disable", headers=hdr_ao)
        add_case("ADMIN-012", "POST member disable changes real membership state",
                 "tenant-a-admin", "HTTP 200 with status=disabled",
                 {"status": status, "member_status": json_body(raw).get("status")},
                 status == 200 and json_body(raw).get("status") == "disabled")

        status, _h, raw = http_request(
            "PATCH", f"{base}/api/admin/members/{api_member_id}",
            body={"role": "viewer"}, headers=hdr_ao)
        denied_disabled = status == 403
        status2, _h2, raw2 = http_request(
            "POST", f"{base}/api/admin/members/{api_member_id}/reactivate", headers=hdr_ao)
        add_case("ADMIN-013", "Disabled membership is immutable until explicitly reactivated",
                 "tenant-a-admin", "change=403 then reactivate=200 with status=active",
                 {"change_status": denied_disabled, "reactivate_status": status2,
                  "member_status": json_body(raw2).get("status")},
                 denied_disabled and status2 == 200 and json_body(raw2).get("status") == "active")

        status, _h, raw = http_request(
            "POST", base + "/api/admin/organizations",
            body={"display_name": onboard_org_name,
                  "tenant_display_name": onboard_tenant_name,
                  "admin_fingerprint": onboard_fp}, headers=hdr_ao)
        onboarding_body = json_body(raw)
        onboarding = onboarding_body.get("onboarding") or {}
        onboard_org_id = (onboarding.get("organization") or {}).get("org_id")
        onboard_tenant_id = (onboarding.get("tenant") or {}).get("tenant_id")
        admin_data["onboarded_org_id"] = onboard_org_id
        # Kept separate: the caller's admin inventory is org-scoped and must not be
        # expected to contain a tenant belonging to the newly onboarded organization.
        onboarded_tenant_id = onboard_tenant_id
        add_case("ADMIN-014", "POST /api/admin/organizations performs real in-product onboarding",
                 "tenant-a-admin",
                 "HTTP 201 with organization, first tenant and explicit admin membership",
                 {"status": status, "org_id": onboard_org_id, "tenant_id": onboard_tenant_id,
                  "admin_fingerprint": (onboarding.get("membership") or {}).get("identity_fingerprint"),
                  "role": (onboarding.get("membership") or {}).get("role")},
                 status == 201 and onboarding_body.get("status") == "provisioned"
                 and bool(onboard_org_id) and bool(onboard_tenant_id)
                 and (onboarding.get("membership") or {}).get("role") == "admin"
                 and (onboarding.get("membership") or {}).get("identity_fingerprint") == onboard_fp)

        status, _h, raw = http_request("GET", base + "/api/admin/overview", headers=hdr_onboard)
        onboarded_overview = json_body(raw)
        add_case("ADMIN-015", "Newly onboarded admin authenticates through the real backend",
                 "lab-onboard-admin",
                 "HTTP 200 scoped only to the newly created organization",
                 {"status": status, "org_ids": [o.get("org_id")
                  for o in (onboarded_overview.get("organization") or [])]},
                 status == 200 and [o.get("org_id")
                 for o in (onboarded_overview.get("organization") or [])] == [onboard_org_id])

        status, _h, raw = http_request(
            "GET", base + "/api/admin/onboarding/validate", headers=hdr_onboard)
        validation = json_body(raw)
        add_case("ADMIN-016", "Onboarding validation confirms real role consistency",
                 "lab-onboard-admin", "HTTP 200, ok=true, one active membership",
                 {"status": status, "ok": validation.get("ok"),
                  "active_membership_count": validation.get("active_membership_count")},
                 status == 200 and validation.get("ok") is True
                 and validation.get("active_membership_count") == 1)

        status, _h, raw = http_request(
            "POST", f"{base}/api/admin/tenants/{onboard_tenant_id}/disable", headers=hdr_ao)
        add_case("ADMIN-017", "Cross-organization tenant id is indistinguishable from missing",
                 "tenant-a-admin", "HTTP 404 with no cross-org existence oracle",
                 {"status": status, "detail": json_body(raw).get("detail")}, status == 404)

        status, _h, raw = http_request("GET", base + "/api/admin/overview", headers=hdr_a)
        add_case("ADMIN-018", "Non-admin tenant operator cannot read the admin surface",
                 "tenant-a-operator", "HTTP 403 and attributable denial",
                 {"status": status, "detail": json_body(raw).get("detail")}, status == 403)

        status, _h, raw = http_request(
            "GET", base + "/api/admin/audit?limit=300", headers=hdr_ao)
        audit_events = (json_body(raw).get("events") or [])
        denial_reasons = {
            (e.get("fields") or {}).get("reason") for e in audit_events
            if e.get("event") == "tenancy.admin_denied"
        }
        audit_json = json.dumps(audit_events)
        raw_key_leak = any(key in audit_json for key in keys.values())
        expected_reasons = {
            "admin_escalation_denied", "self_membership_change_denied",
            "disabled_membership_change_denied", "admin_guard_denied",
        }
        add_case("ADMIN-019", "Admin audit records attributable denials and never raw keys",
                 "tenant-a-admin", "HTTP 200; expected denial reasons; zero raw key values",
                 {"status": status, "events": len(audit_events),
                  "expected_reasons_present": expected_reasons <= denial_reasons,
                  "raw_key_leak": raw_key_leak},
                 status == 200 and expected_reasons <= denial_reasons and not raw_key_leak)

        audit_ok, audit_state_payload = audit_state()
        add_case("ADMIN-020", "Tenancy audit chain and external anchor verify after admin operations",
                 "environment", "chain=true and anchor.ok=true",
                 {"verified": audit_ok, "events": audit_state_payload.get("events"),
                  "anchor_reason": (audit_state_payload.get("anchor") or {}).get("reason")}, audit_ok)
        admin_data["audit"] = {"verified": audit_ok, "events": audit_state_payload.get("events")}

        # --- Real browser workflow (Tenant A) --------------------------------
        browser_data: Dict[str, Any] = {}
        try:
            from playwright.sync_api import sync_playwright  # noqa: WPS433 - optional at runtime
            playwright = sync_playwright().start()
            browser = playwright.chromium.launch(headless=True)
            browser_context = browser.new_context(viewport={"width": 1440, "height": 950})
            page = browser_context.new_page()
            console_errors: List[str] = []
            page.on("pageerror", lambda exc: console_errors.append(str(exc)[:300]))
            page.goto(base + "/", wait_until="domcontentloaded", timeout=30000)
            page.wait_for_selector("#auth-key", state="visible", timeout=20000)
            page.fill("#auth-key", keys["tenant-a-operator"])
            page.click(".auth-card button[type=submit]")
            page.wait_for_selector(".auth-account", state="visible", timeout=30000)
            account_text = page.locator(".auth-account").inner_text()
            expected_org = provisioning["organizations"]["tenant_a"]["org_id"]
            browser_data["account_label"] = account_text
            add_case("UI-001", "Browser sign-in through the workspace overlay", "tenant-a-operator",
                     "overlay closes; account label shows server-resolved org and operator role",
                     {"account": account_text}, expected_org in account_text and "operator" in account_text)
            page.screenshot(path=str(evidence / "browser_login_tenant_a.png"), full_page=False)

            page.click("#new-session")
            page.wait_for_selector("#am-target", state="visible", timeout=15000)
            page.fill("#am-target", target_url)
            page.check("#am-auth")
            page.click("[data-am-start]")
            page.wait_for_selector(".am-overlay", state="detached", timeout=30000)
            browser_data["assessment_modal"] = "closed after successful create"
            add_case("UI-002", "Create assessment via workspace modal", "tenant-a-operator",
                     "modal closes after successful POST /api/sessions", browser_data["assessment_modal"], True)
        except Exception as exc:
            add_case("UI-001", "Browser sign-in through the workspace overlay", "tenant-a-operator",
                     "overlay closes; account label shows server-resolved org and operator role",
                     {"error": f"{type(exc).__name__}: {exc}"}, False)
            add_skip("UI-002", "browser sign-in did not complete")

        # --- Real browser Tenant Admin workflow (Mission 5) -------------------
        ui_tenant_name = f"Lab UI Tenant {stamp}"
        page_admin: Any = None
        admin_console_errors: List[str] = []
        try:
            context_admin = browser.new_context(viewport={"width": 1440, "height": 950})
            page_admin = context_admin.new_page()
            page_admin.on("pageerror", lambda exc: admin_console_errors.append(str(exc)[:300]))
            page_admin.goto(base + "/", wait_until="domcontentloaded", timeout=30000)
            page_admin.wait_for_selector("#auth-key", state="visible", timeout=20000)
            page_admin.fill("#auth-key", keys["tenant-a-admin"])
            page_admin.click(".auth-card button[type=submit]")
            page_admin.wait_for_selector(".auth-account", state="visible", timeout=30000)
            page_admin.wait_for_selector('[data-view="tenants"]', state="visible", timeout=20000)
            page_admin.click('[data-view="tenants"]')
            page_admin.wait_for_selector("#view-tenants", state="visible", timeout=15000)
            page_admin.wait_for_selector(
                "#view-tenants-panel .tenant-access-card", state="visible", timeout=20000)
            active_class = page_admin.locator('[data-view="tenants"]').get_attribute("class") or ""
            add_case("UI-ADMIN-001", "Browser opens the real Tenant Admin panel", "tenant-a-admin",
                     "nav is advertised; panel loads server-resolved access state with no page errors",
                     {"active": "active" in active_class, "page_errors": admin_console_errors},
                     "active" in active_class and not admin_console_errors)
            page_admin.screenshot(path=str(evidence / "browser_tenant_admin.png"), full_page=False)

            page_admin.wait_for_selector(
                '#view-tenants-panel:not([aria-busy="true"]) '
                'form[data-form="tenant-create"] input[name="display_name"]',
                state="visible", timeout=20000)
            page_admin.fill(
                'form[data-form="tenant-create"] input[name="display_name"]', ui_tenant_name)
            page_admin.click('form[data-form="tenant-create"] button[type="submit"]')
            ui_card = page_admin.locator(".tenant-card", has_text=ui_tenant_name)
            ui_card.wait_for(state="visible", timeout=20000)
            ui_tenant_id = ui_card.get_attribute("data-tenant-id")
            if ui_tenant_id:
                created_tenant_ids.append(ui_tenant_id)
            status, _h, raw = http_request("GET", base + "/api/admin/tenants", headers=hdr_ao)
            listed_tenants = json_body(raw).get("tenants") or []
            add_case("UI-ADMIN-002", "Browser creates a tenant through the real admin API",
                     "tenant-a-admin",
                     "tenant card appears and the backend inventory contains the same tenant id",
                     {"status": status, "tenant_id": ui_tenant_id,
                      "persisted": any(t.get("tenant_id") == ui_tenant_id for t in listed_tenants)},
                     status == 200 and bool(ui_tenant_id)
                     and any(t.get("tenant_id") == ui_tenant_id for t in listed_tenants))

            ui_card.locator('[data-action="view-tenant-members"]').click()
            page_admin.wait_for_selector(
                '#view-tenants-panel:not([aria-busy="true"]) '
                f'form[data-form="member-create"] select[name="tenant_id"] option[value="{ui_tenant_id}"]',
                state="attached", timeout=20000)
            page_admin.fill(
                'form[data-form="member-create"] input[name="fingerprint"]', ui_member_fp)
            page_admin.select_option(
                'form[data-form="member-create"] select[name="role"]', "operator")
            page_admin.select_option(
                'form[data-form="member-create"] select[name="tenant_id"]', ui_tenant_id or "")
            page_admin.click('form[data-form="member-create"] button[type="submit"]')
            member_row = page_admin.locator("tr[data-membership-id]", has_text=ui_member_fp)
            member_row.wait_for(state="visible", timeout=20000)
            status, _h, raw = http_request(
                "GET", f"{base}/api/admin/tenants/{ui_tenant_id}/members", headers=hdr_ao)
            ui_members = json_body(raw).get("members") or []
            add_case("UI-ADMIN-003", "Browser provisions a tenant-scoped membership by fingerprint",
                     "tenant-a-admin",
                     "row renders and the real backend reports the same fingerprint in that tenant",
                     {"status": status, "fingerprint": ui_member_fp,
                      "persisted": any(m.get("identity_fingerprint") == ui_member_fp for m in ui_members)},
                     status == 200 and any(m.get("identity_fingerprint") == ui_member_fp
                                           for m in ui_members))

            audit_text = page_admin.locator(".tenant-audit-table").inner_text()
            add_case("UI-ADMIN-004", "Browser audit history reflects real backend events",
                     "tenant-a-admin", "tenant_create and member_add events are visible",
                     {"tenant_create": "tenancy.tenant_create" in audit_text,
                      "member_add": "tenancy.member_add" in audit_text},
                     "tenancy.tenant_create" in audit_text and "tenancy.member_add" in audit_text)
            admin_data["browser"] = {"tenant_id": ui_tenant_id, "member_fingerprint": ui_member_fp}
        except Exception as exc:
            diagnostics: Dict[str, Any] = {"error": f"{type(exc).__name__}: {exc}"}
            if admin_console_errors:
                diagnostics["page_errors"] = admin_console_errors
            if page_admin is not None:
                try:
                    diagnostics["panel_text"] = page_admin.locator(
                        "#view-tenants-panel").inner_text()[:1200]
                except Exception:
                    pass
            # Distinct ID: an exception after an earlier step passed must not overwrite
            # that step's result with a second PASS/FAIL under the same case ID.
            add_case("UI-ADMIN-010", "Tenant Admin browser workflow completed without exception",
                     "tenant-a-admin", "all browser steps execute without an uncaught exception",
                     diagnostics, False)
            if "UI-ADMIN-001" not in recorded_ids:
                add_case("UI-ADMIN-001", "Browser opens the real Tenant Admin panel", "tenant-a-admin",
                         "nav is advertised; panel loads server-resolved access state with no page errors",
                         diagnostics, False)
            for suffix in ("UI-ADMIN-002", "UI-ADMIN-003", "UI-ADMIN-004"):
                if suffix not in recorded_ids:
                    add_skip(suffix, "Tenant Admin browser workflow did not complete")
        finally:
            if context_admin is not None:
                try:
                    context_admin.close()
                except Exception:
                    pass
            context_admin = None

        # The same nav is visible to non-admins, but the panel must report the real
        # backend denial instead of showing a usable form or a placeholder success.
        try:
            context_operator = browser.new_context(viewport={"width": 1440, "height": 950})
            page_operator = context_operator.new_page()
            operator_console_errors: List[str] = []
            page_operator.on("pageerror", lambda exc: operator_console_errors.append(str(exc)[:300]))
            page_operator.goto(base + "/", wait_until="domcontentloaded", timeout=30000)
            page_operator.wait_for_selector("#auth-key", state="visible", timeout=20000)
            page_operator.fill("#auth-key", keys["tenant-a-operator"])
            page_operator.click(".auth-card button[type=submit]")
            page_operator.wait_for_selector(".auth-account", state="visible", timeout=30000)
            page_operator.click('[data-view="tenants"]')
            page_operator.wait_for_selector(
                "#view-tenants-panel .view-gate-title", state="visible", timeout=20000)
            denial_title = page_operator.locator(
                "#view-tenants-panel .view-gate-title").inner_text()
            form_count = page_operator.locator("#view-tenants-panel form").count()
            page_operator.screenshot(
                path=str(evidence / "browser_tenant_admin_denied.png"), full_page=False)
            add_case("UI-ADMIN-005", "Browser renders an honest non-admin denial state",
                     "tenant-a-operator",
                     "Organization administrator required; no admin forms rendered",
                     {"title": denial_title, "forms": form_count,
                      "page_errors": operator_console_errors},
                     "administrator" in denial_title.lower() and form_count == 0
                     and not operator_console_errors)
        except Exception as exc:
            add_case("UI-ADMIN-005", "Browser renders an honest non-admin denial state",
                     "tenant-a-operator",
                     "Organization administrator required; no admin forms rendered",
                     {"error": f"{type(exc).__name__}: {exc}"}, False)
        finally:
            if context_operator is not None:
                try:
                    context_operator.close()
                except Exception:
                    pass
            context_operator = None

        # --- Create Tenant B assessment via API ------------------------------
        status, _h, raw = http_request("POST", base + "/api/sessions",
                                       body={"target": target_url}, headers=hdr_b)
        sid_b = json_body(raw).get("sid") if status == 200 else None
        add_case("TENANT-001", "POST /api/sessions for Tenant B", "tenant-b-operator",
                 "HTTP 200 with generated session id", {"status": status, "sid": sid_b},
                 status == 200 and bool(sid_b))

        # --- Complete Tenant A assessment (browser-created where available) --
        status, _h, raw = http_request("GET", base + "/api/sessions", headers=hdr_a)
        owned_a = json_body(raw) if isinstance(json_body(raw), list) else []
        sid_a = next((s.get("sid") for s in owned_a if s.get("target") == target_url), None)
        if not sid_a and browser_data.get("assessment_modal"):
            status, _h, raw = http_request("POST", base + "/api/sessions",
                                           body={"target": target_url}, headers=hdr_a)
            sid_a = json_body(raw).get("sid") if status == 200 else None
        if sid_a:
            final = pump_answers(base, sid_a, keys["tenant-a-operator"])
            findings = (final.get("data") or {}).get("findings") or []
            browser_data["session_a"] = sid_a
            browser_data["findings_a"] = len(findings)
            add_case("ASSESS-001", "Complete synthetic assessment for Tenant A", "tenant-a-operator",
                     "state=done with real recorded findings", {"status": final.get("state"),
                                                                "findings": len(findings)},
                     final.get("state") == "done" and len(findings) > 0)
        else:
            add_case("ASSESS-001", "Complete synthetic assessment for Tenant A", "tenant-a-operator",
                     "state=done with real recorded findings", {"error": "no Tenant A session was created"}, False)
            add_skip("EVID-001", "no completed Tenant A session")
            for suffix in ("REPORT-001", "REPORT-002", "REPORT-003", "REPORT-004", "TENANT-002",
                           "TENANT-003", "TENANT-004", "TENANT-005", "TENANT-006", "ADV-004"):
                add_skip(suffix, "no completed Tenant A session")

        if sid_b:
            final_b = pump_answers(base, sid_b, keys["tenant-b-operator"])
            add_case("ASSESS-002", "Complete synthetic assessment for Tenant B", "tenant-b-operator",
                     "state=done", {"status": final_b.get("state"),
                                    "findings": len((final_b.get("data") or {}).get("findings") or [])},
                     final_b.get("state") == "done")

        if sid_a:
            status, _h, raw = http_request("GET", f"{base}/api/sessions/{sid_a}/evidence",
                                           headers=hdr_a, timeout=30)
            evidence_payload = json_body(raw)
            records = evidence_payload.get("evidence") or []
            integrity_ok = all(isinstance(r.get("integrity"), dict) and r.get("integrity") for r in records)
            add_case("EVID-001", "GET /api/sessions/{sid}/evidence for owning tenant", "tenant-a-operator",
                     "HTTP 200 with records carrying integrity metadata",
                     {"status": status, "records": len(records), "integrity_on_all": integrity_ok},
                     status == 200 and len(records) > 0 and integrity_ok)

            # Genuine retest: harden the actual loopback target, then request verification.
            TargetHandler.hardened = True
            probe_status, _ph, probe_raw = http_request("GET", target_url + "/", timeout=10)
            hardened_headers = {k.lower() for k in _ph}
            add_case("VERIFY-001", "Harden the real loopback fixture before retest", "environment",
                     "target returns security headers", {"status": probe_status,
                                                        "headers": sorted(hardened_headers)},
                     probe_status == 200 and "x-content-type-options" in hardened_headers)
            status, _h, raw = http_request("POST", f"{base}/api/sessions/{sid_a}/verification",
                                           body={}, headers=hdr_a, timeout=60)
            verify_queued = json_body(raw)
            add_case("VERIFY-002", "POST genuine retest for Tenant A session", "tenant-a-operator",
                     "verification request accepted (HTTP 200)", {"status": status,
                                                                  "response": verify_queued},
                     status == 200)
            time.sleep(2)
            status, _h, raw = http_request("GET", f"{base}/api/sessions/{sid_a}/verification",
                                           headers=hdr_a, timeout=20)
            verify_state = json_body(raw)
            add_case("VERIFY-003", "GET verification state after real retest", "tenant-a-operator",
                     "HTTP 200 with honest state", {"status": status, "state": verify_state.get("state"),
                                                    "engine": verify_state.get("engine")}, status == 200)

            reports: Dict[str, Dict[str, Any]] = {}
            for fmt in ("pdf", "docx", "excel"):
                if browser_context is not None:
                    try:
                        csrf = page.evaluate(
                            "async () => (await (await fetch('/api/auth/session')).json()).csrf")
                        response = page.evaluate(
                            """async ({url, csrf}) => {
                                const r = await fetch(url, {method:'POST', headers:{'X-AEGIS-CSRF': csrf}});
                                const text = await r.text();
                                return {status: r.status, body: text};
                            }""",
                            {"url": f"/api/sessions/{sid_a}/report?fmt={fmt}", "csrf": csrf or ""},
                        )
                        rstatus = int(response["status"])
                        rep = json.loads(response["body"])
                    except Exception as exc:
                        rstatus, rep = 0, {"_error": f"{type(exc).__name__}: {exc}"}
                else:
                    rstatus, _h, raw = http_request(
                        "POST", f"{base}/api/sessions/{sid_a}/report?fmt={fmt}",
                        headers=hdr_a, timeout=120)
                    rep = json_body(raw)
                report_name = rep.get("name")
                download = rep.get("download_url")
                dstatus, dh, report_bytes = (0, {}, b"")
                if report_name and download:
                    if browser_context is not None:
                        api_response = browser_context.request.get(base + download, timeout=60000)
                        dstatus = api_response.status
                        dh = dict(api_response.headers)
                        report_bytes = api_response.body()
                    else:
                        dstatus, dh, report_bytes = http_request(
                            "GET", base + download, headers=hdr_a, timeout=60)
                magic_ok = (
                    report_bytes.startswith(b"%PDF") if fmt == "pdf"
                    else report_bytes[:2] == b"PK"
                )
                if report_bytes:
                    out = evidence / f"tenant_a_report.{ 'xlsx' if fmt == 'excel' else fmt }"
                    out.write_bytes(report_bytes)
                    reports[fmt] = {
                        "name": report_name, "bytes": len(report_bytes),
                        "sha256": sha256_file(out), "file": out.name,
                        "artifact_id": (rep.get("artifact") or {}).get("id"),
                        "evidence_refs": len(rep.get("evidence_refs") or []),
                    }
                add_case(f"REPORT-{ ['pdf','docx','excel'].index(fmt) + 1:03d}",
                         f"Generate and download {fmt} report through authenticated workflow",
                         "tenant-a-operator",
                         "HTTP 200 on generate and download; correct file signature",
                         {"generate_status": rstatus, "download_status": dstatus,
                          "bytes": len(report_bytes), "magic_ok": magic_ok,
                          "artifact": bool((rep.get("artifact") or {}).get("id"))},
                         rstatus == 200 and dstatus == 200 and magic_ok)

            results["artifacts"]["reports"] = reports
            report_name = reports.get("excel", {}).get("name")

            # Cross-tenant checks on the exact A session, evidence, artifact and report.
            checks = [
                ("TENANT-002", "GET Tenant A session events as Tenant B",
                 f"{base}/api/sessions/{sid_a}/events", hdr_b,
                 "HTTP 404 with generic detail",
                 lambda st, body: st == 404 and body.get("detail") == "Session not found"),
                ("TENANT-003", "GET Tenant A evidence as Tenant B",
                 f"{base}/api/sessions/{sid_a}/evidence", hdr_b,
                 "HTTP 404", lambda st, _body: st == 404),
                ("TENANT-004", "GET Tenant A graph as Tenant B",
                 f"{base}/api/sessions/{sid_a}/graph", hdr_b,
                 "HTTP 404", lambda st, _body: st == 404),
                ("ADV-004", "Direct report artifact reference substitution as Tenant B",
                 f"{base}/api/sessions/{sid_a}/report.pdf", hdr_b,
                 "HTTP 404", lambda st, _body: st == 404),
            ]
            for test_id, workflow, url, headers, expected, predicate in checks:
                st, _h, rb = http_request("GET", url, headers=headers, timeout=30)
                add_case(test_id, workflow, "tenant-b-operator", expected,
                         {"status": st, "detail": json_body(rb).get("detail")}, predicate(st, json_body(rb)))

            if report_name:
                st, _h, rb = http_request("GET", f"{base}/api/reports/{report_name}",
                                          headers=hdr_b, timeout=30)
                add_case("TENANT-005", "Download Tenant A report by filename as Tenant B",
                         "tenant-b-operator", "HTTP 404 with generic 'Report not found'",
                         {"status": st, "detail": json_body(rb).get("detail"),
                          "leaked_bytes": len(rb)},
                         st == 404 and json_body(rb).get("detail") == "Report not found" and len(rb) < 200)
                aid = reports.get("excel", {}).get("artifact_id")
                if aid:
                    st, _h, rb = http_request("GET", f"{base}/api/artifacts/{aid}",
                                              headers=hdr_b, timeout=30)
                    add_case("TENANT-006", "Direct artifact id substitution as Tenant B",
                             "tenant-b-operator", "HTTP 404 with generic detail",
                             {"status": st, "detail": json_body(rb).get("detail")}, st == 404)
            else:
                add_skip("TENANT-005", "no report filename available")
                add_skip("TENANT-006", "no artifact id available")

            st, _h, rb = http_request("GET", base + "/api/reports", headers=hdr_b, timeout=30)
            listed = [r.get("name") for r in json_body(rb)] if isinstance(json_body(rb), list) else []
            add_case("TENANT-007", "List reports as Tenant B", "tenant-b-operator",
                     "Tenant A report name absent", {"status": st, "count": len(listed)},
                     st == 200 and bool(report_name) and report_name not in listed)

            st, _h, rb = http_request("GET", base + "/api/sessions", headers=hdr_a, timeout=30)
            sessions_a = json_body(rb) if isinstance(json_body(rb), list) else []
            st_b, _h_b, rb_b = http_request("GET", base + "/api/sessions", headers=hdr_b, timeout=30)
            sessions_b = json_body(rb_b) if isinstance(json_body(rb_b), list) else []
            add_case("TENANT-008", "Session inventory isolation", "tenant-a-operator / tenant-b-operator",
                     "each identity sees only its own session ids",
                     {"a": [s.get("sid") for s in sessions_a], "b": [s.get("sid") for s in sessions_b]},
                     st == 200 and st_b == 200 and bool(sid_a) and sid_a in [s.get("sid") for s in sessions_a]
                     and sid_a not in [s.get("sid") for s in sessions_b])

            spoof_headers = dict(hdr_b)
            spoof_headers["X-Org-ID"] = provisioning["organizations"]["tenant_a"]["org_id"]
            st, _h, rb = http_request(
                "GET", base + "/api/auth/session?org_id=" + provisioning["organizations"]["tenant_a"]["org_id"],
                headers=spoof_headers, timeout=30)
            spoof_ctx = json_body(rb)
            add_case("ADV-001", "Client-controlled org id substitution as Tenant B", "tenant-b-operator",
                     "server resolves Tenant B org despite header and query injection",
                     {"status": st, "org_id": spoof_ctx.get("org_id")},
                     st == 200 and spoof_ctx.get("org_id") == provisioning["organizations"]["tenant_b"]["org_id"])

            st, _h, rb = http_request(
                "POST", f"{base}/api/sessions/{sid_a}/verification", body={}, headers=hdr_b, timeout=30)
            add_case("ADV-002", "Cross-tenant verification attempt", "tenant-b-operator",
                     "HTTP 404 before any action", {"status": st, "detail": json_body(rb).get("detail")},
                     st == 404)
            st, _h, rb = http_request(
                "POST", f"{base}/api/sessions/{sid_a}/report?fmt=pdf", headers=hdr_b, timeout=30)
            add_case("ADV-003", "Cross-tenant report generation attempt", "tenant-b-operator",
                     "HTTP 404 before any action", {"status": st, "detail": json_body(rb).get("detail")},
                     st == 404)

            # Browser-side cross-tenant fetch with Tenant B's actual cookie. A fresh
            # browser context is required so Tenant A's cookie is not inherited.
            if browser is not None:
                context_b: Any = None
                try:
                    context_b = browser.new_context(viewport={"width": 1440, "height": 950})
                    page_b = context_b.new_page()
                    page_b.goto(base + "/", wait_until="domcontentloaded", timeout=30000)
                    page_b.wait_for_selector("#auth-key", state="visible", timeout=20000)
                    page_b.fill("#auth-key", keys["tenant-b-operator"])
                    page_b.click(".auth-card button[type=submit]")
                    page_b.wait_for_selector(".auth-account", state="visible", timeout=30000)
                    account_b = page_b.locator(".auth-account").inner_text()
                    browser_data["account_label_b"] = account_b
                    fetch_status = page_b.evaluate(
                        "async (sid) => (await fetch('/api/sessions/' + sid + '/events',"
                        " {headers:{'Accept':'application/json'}})).status", sid_a)
                    add_case("UI-003", "Browser cross-tenant session fetch as Tenant B",
                             "tenant-b-operator", "HTTP 404 and no Tenant A data rendered",
                             {"status": fetch_status, "account": account_b},
                             fetch_status == 404 and provisioning["organizations"]["tenant_b"]["org_id"] in account_b)
                    page_b.close()
                except Exception as exc:
                    add_case("UI-003", "Browser cross-tenant session fetch as Tenant B",
                             "tenant-b-operator", "HTTP 404 and no Tenant A data rendered",
                             {"error": f"{type(exc).__name__}: {exc}"}, False)
                finally:
                    if context_b is not None:
                        try:
                            context_b.close()
                        except Exception:
                            pass

            # Browser logout and revoked-cookie behavior.
            if browser_context is not None:
                try:
                    page.reload(wait_until="domcontentloaded", timeout=30000)
                    page.wait_for_selector(".auth-account", state="visible", timeout=20000)
                    page.click(".auth-account button")
                    page.wait_for_selector("#auth-key", state="visible", timeout=20000)
                    revoked = page.evaluate(
                        """async () => {
                          const protectedResponse = await fetch('/api/context',
                            {headers:{'Accept':'application/json'}});
                          const sessionResponse = await fetch('/api/auth/session',
                            {headers:{'Accept':'application/json'}});
                          const session = await sessionResponse.json();
                          return {protected_status: protectedResponse.status,
                                  authenticated: session.authenticated};
                        }""")
                    add_case("AUTH-006", "Browser sign-out and revoked-session check",
                             "tenant-a-operator", "login overlay returns; protected status is 401 and session is unauthenticated",
                             revoked, revoked.get("protected_status") == 401
                             and revoked.get("authenticated") is False)
                except Exception as exc:
                    add_case("AUTH-006", "Browser sign-out and revoked-session check",
                             "tenant-a-operator", "login overlay returns; protected status is 401",
                             {"error": f"{type(exc).__name__}: {exc}"}, False)

        # --- Restart and persistence -----------------------------------------
        if proc is not None:
            code1 = proc.stop()
            stopped = proc.stopped
            proc = None
            add_case("RESTART-001", "Stop isolated AEGIS process", "environment",
                     "process terminates on stop signal", {"exit_code": code1, "stopped": stopped}, stopped)
            proc = AegisProcess([str(PY), str(WEB)], env, logs / "aegis_2.log")
            wait_health(aegis_port, proc)
            add_case("RESTART-002", "Restart isolated AEGIS process", "environment",
                     "HTTP 200 on health after restart", {"status": 200}, True)
            if sid_a:
                st, _h, rb = http_request(
                    "GET", f"{base}/api/sessions/{sid_a}/events?since=0", headers=hdr_a, timeout=30)
                restored = json_body(rb)
                add_case("RESTART-003", "Reauthenticated read of Tenant A session after restart",
                         "tenant-a-operator", "HTTP 200 and state=done",
                         {"status": st, "state": restored.get("state")},
                         st == 200 and restored.get("state") == "done")
                st, _h, rb = http_request("GET", f"{base}/api/sessions/{sid_a}/evidence",
                                          headers=hdr_a, timeout=30)
                add_case("RESTART-004", "Evidence integrity after restart", "tenant-a-operator",
                         "HTTP 200 with preserved records", {"status": st,
                                                             "records": len(json_body(rb).get("evidence") or [])},
                         st == 200 and len(json_body(rb).get("evidence") or []) > 0)
                if report_name:
                    st, _h, rb = http_request("GET", f"{base}/api/reports/{report_name}",
                                              headers=hdr_a, timeout=60)
                    same = sha256_bytes(rb) == reports.get("excel", {}).get("sha256")
                    add_case("RESTART-005", "Report persistence and byte integrity after restart",
                             "tenant-a-operator", "HTTP 200 and byte-identical report",
                             {"status": st, "bytes": len(rb), "same_sha256": same}, st == 200 and same)
            else:
                add_skip("RESTART-003", "no Tenant A session")
                add_skip("RESTART-004", "no Tenant A session")
                add_skip("RESTART-005", "no Tenant A session")

            if created_tenant_ids:
                st, _h, rb = http_request("GET", base + "/api/admin/tenants", headers=hdr_ao)
                persisted_ids = {t.get("tenant_id") for t in (json_body(rb).get("tenants") or [])}
                missing = [tid for tid in created_tenant_ids if tid not in persisted_ids]
                add_case("RESTART-006", "Administrative tenant state survives process restart",
                         "tenant-a-admin", "all API- and browser-created tenant ids remain present",
                         {"status": st, "created": len(created_tenant_ids), "missing": missing},
                         st == 200 and not missing)
            else:
                add_skip("RESTART-006", "no administrative tenant was created")

            if onboarded_tenant_id:
                st, _h, rb = http_request("GET", base + "/api/admin/tenants", headers=hdr_onboard)
                onboarded_ids = {t.get("tenant_id") for t in (json_body(rb).get("tenants") or [])}
                add_case("RESTART-008", "Onboarded organization's tenant survives restart under its own admin",
                         "lab-onboard-admin",
                         "HTTP 200 and the onboarded tenant id remains visible only to its org",
                         {"status": st, "present": onboarded_tenant_id in onboarded_ids},
                         st == 200 and onboarded_tenant_id in onboarded_ids)
            else:
                add_skip("RESTART-008", "no onboarded tenant was created")

            audit_ok_restart, audit_state_restart = audit_state()
            add_case("RESTART-007", "Tenancy audit chain remains valid after restart", "environment",
                     "chain=true and anchor.ok=true after restart",
                     {"verified": audit_ok_restart,
                      "events": audit_state_restart.get("events"),
                      "anchor_reason": (audit_state_restart.get("anchor") or {}).get("reason")},
                     audit_ok_restart)
    except Exception as exc:
        add_case("RUN-001", "Validation run completed without orchestration error", "environment",
                 "no uncaught orchestration exception",
                 {"error": f"{type(exc).__name__}: {exc}"}, False)
    finally:
        if browser_context is not None:
            try:
                browser_context.close()
            except Exception:
                pass
        if playwright is not None:
            try:
                playwright.stop()
            except Exception:
                pass
        if proc is not None:
            try:
                proc.stop()
            except Exception:
                pass
        target.shutdown()
        target.server_close()

    # Redacted logs + manifest.
    log_hashes: Dict[str, str] = {}
    for log_file in sorted(logs.glob("*.log")):
        redacted = evidence / ("log_" + log_file.name)
        redact_log(log_file, all_secret_values, redacted)
        log_hashes[redacted.name] = sha256_file(redacted)
    scanned_files = 0
    raw_secret_files: List[str] = []
    for path in sorted(evidence.rglob("*")):
        if not path.is_file():
            continue
        scanned_files += 1
        raw = path.read_bytes()
        if any(key.encode("utf-8") in raw for key in all_secret_values):
            raw_secret_files.append(path.name)
    raw_secret_scan = {
        "files_scanned": scanned_files,
        "leaks": raw_secret_files,
    }

    results["finished_at"] = utc_now()
    results["browser_details"] = browser_data
    results["admin_api"] = admin_data
    results["raw_secret_scan"] = raw_secret_scan
    counts = {
        "PASS": sum(1 for c in cases if c.get("status") == "PASS"),
        "FAIL": sum(1 for c in cases if c.get("status") == "FAIL"),
        "SKIP": sum(1 for c in cases if c.get("status") == "SKIP"),
    }
    results["counts"] = counts
    results["duplicate_case_ids"] = duplicate_ids
    results["exit_code"] = 1 if counts["FAIL"] or raw_secret_files or duplicate_ids else 0
    evidence_file = evidence / "validation.json"
    write_json(evidence_file, results)
    manifest = {
        "generated_at": utc_now(),
        "evidence_file": evidence_file.name,
        "evidence_sha256": sha256_file(evidence_file),
        "files": {p.name: sha256_file(p) for p in sorted(evidence.iterdir()) if p.is_file()},
        "logs": log_hashes,
        "secrets_in_evidence": False,
        "raw_secret_scan": raw_secret_scan,
    }
    write_json(evidence / "validation.manifest.json", manifest)
    print(f"VALIDATION_JSON={evidence_file}")
    print(f"VALIDATION_SHA256={manifest['evidence_sha256']}")
    print(f"COUNTS=PASS:{counts['PASS']} FAIL:{counts['FAIL']} SKIP:{counts['SKIP']}")
    return int(results["exit_code"])


def teardown(run_dir: Path, confirm: str) -> int:
    if confirm != "TEARDOWN":
        raise SystemExit("teardown requires --confirm TEARDOWN")
    run = Path(run_dir).resolve()
    base = BASE.resolve()
    if not run.is_relative_to(base):
        raise SystemExit(f"refusing teardown outside approved base: {base}")
    marker = run / "LAB_MARKER.json"
    if not marker.is_file() or read_json(marker).get("marker") != MARKER:
        raise SystemExit(f"refusing teardown: lab marker missing or invalid in {run}")
    if run in (base, run.parent):
        raise SystemExit("refusing teardown of the base directory")
    shutil.rmtree(run)
    print(f"TORN_DOWN={run}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="AEGIS isolated synthetic tenant lab")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("provision", help="provision a new isolated synthetic environment")
    p.add_argument("--run-dir", type=Path)

    p = sub.add_parser("validate", help="run API and browser validation in an existing environment")
    p.add_argument("--run-dir", type=Path, required=True)

    p = sub.add_parser("all", help="provision and validate in one command")
    p.add_argument("--run-dir", type=Path)

    p = sub.add_parser("teardown", help="remove one exact lab run after explicit confirmation")
    p.add_argument("--run-dir", type=Path, required=True)
    p.add_argument("--confirm", required=True, choices=["TEARDOWN"])
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "provision":
        provision(args.run_dir)
        return 0
    if args.command == "validate":
        return validate(args.run_dir)
    if args.command == "all":
        run_dir = provision(args.run_dir)
        return validate(run_dir)
    if args.command == "teardown":
        return teardown(args.run_dir, args.confirm)
    return 2


if __name__ == "__main__":  # pragma: no cover - CLI entry point
    raise SystemExit(main())
