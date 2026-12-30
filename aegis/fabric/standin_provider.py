"""Deterministic httpx stand-in provider for integration tests and the demo.

No real ProjectDiscovery ``httpx`` binary exists on this machine (the flake
on PATH is a broken pip launcher stub), so the Fabric integration path is
exercised against a faithful stand-in that speaks the exact httpx protocol
the adapter expects:

- ``httpx -version``                                   -> ``httpx 1.6.10``
- ``httpx -list <targets.txt> -json -silent ...``      -> one NDJSON object
  per reachable URL in the same shape as real httpx output.

The stand-in is launched through the exact same ``run_provider_exe``
subprocess seam as a real provider, so subprocess plumbing, timeout,
cancellation, output boundaries, evidence capture, and normalization all
stay honest. Fail-closed and vocabulary-only, matching Phase-01 conventions.
"""

from __future__ import annotations

import json
import re
import sys

from aegis.security.execution import pinned_request
from aegis.security.runtime_policy import (
    AuthorizationContext,
    AuthorizationDenied,
    authorize_network,
)

STANDIN_VERSION = "1.6.10"
STATUS_LINE = f"httpx {STANDIN_VERSION}"
_DEFAULT_TIMEOUT_S = 20

_TITLE_RE = re.compile(
    r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL
)


def _normalize_url(value: str) -> str:
    if value.startswith(("http://", "https://")):
        return value
    return f"http://{value}"


def _probe(url: str, timeout_s: int, *,
           context: AuthorizationContext | None = None) -> dict[str, object]:
    """Probe one URL with urllib; mirrors httpx ``-status-code ... -ip``.

    S5: outbound access is application-authorized before any socket is opened.
    The gate is fail-closed; denial is returned as a non-success record.
    """

    normalized = _normalize_url(url)
    try:
        authorize_network(normalized, context=context)
    except AuthorizationDenied as exc:
        return {
            "input": url,
            "url": normalized,
            "status_code": None,
            "authorization_denied": exc.code,
        }
    try:
        resp = pinned_request(
            "GET", normalized, timeout=timeout_s,
            allow_redirects=False, follow_redirects=False, enforced=True,
        )
        status = getattr(resp, "status_code", None)
        headers = dict((getattr(resp, "headers", None) or {}).items())
        body = (getattr(resp, "content", None) or b"")[:1024]
    except Exception:
        return {"input": url, "url": normalized, "status_code": None}

    text = body.decode("utf-8", errors="replace")
    match = _TITLE_RE.search(text)
    title = match.group(1).strip() if match else ""

    webserver = headers.get("server") or headers.get("Server")
    content_length = int(headers.get("Content-Length") or 0) or len(body)

    tech: list[str] = []
    if webserver:
        tech.append(webserver)
    if "text/html" in (headers.get("content-type") or ""):
        tech.append("html")

    try:
        host = url.split("://", 1)[1].split("/", 1)[0]
    except IndexError:
        host = url

    return {
        "input": url,
        "url": normalized,
        "status_code": status,
        "title": title,
        "webserver": webserver,
        "tech": tech,
        "content_length": content_length,
        "location": None,
        "host": host,
        "cdn": None,
    }


def main(argv: list[str] | None = None) -> int:
    """Run the stand-in httpx provider; returns the process exit code."""

    args = list(sys.argv[1:] if argv is None else argv)

    if not args:
        sys.stderr.write("usage: httpx [options]\n")
        return 2

    if "-version" in args:
        sys.stdout.write(STATUS_LINE + "\n")
        sys.stdout.flush()
        return 0

    if "-list" not in args:
        sys.stderr.write("standin httpx: no -list targets file given\n")
        return 2
    list_idx = args.index("-list")
    if list_idx + 1 >= len(args):
        sys.stderr.write("standin httpx: -list requires a targets file\n")
        return 2
    targets_file = args[list_idx + 1]

    timeout_s = _DEFAULT_TIMEOUT_S
    if "-timeout" in args:
        t_idx = args.index("-timeout")
        if t_idx + 1 < len(args):
            try:
                timeout_s = int(args[t_idx + 1])
            except ValueError:
                timeout_s = _DEFAULT_TIMEOUT_S

    try:
        with open(targets_file, "r", encoding="utf-8") as fh:
            targets = [
                line.strip()
                for line in fh
                if line.strip() and not line.lstrip().startswith("#")
            ]
    except OSError:
        sys.stderr.write(f"standin httpx: cannot read {targets_file!r}\n")
        return 1

    for target in targets:
        record = _probe(target, timeout_s)
        if record.get("status_code") is None:
            continue
        sys.stdout.write(json.dumps(record, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    return 0


def make_standin_provider_exe(
    workspace_dir: str,
    *,
    python_exe: str | None = None,
) -> str:
    """Create the ``.bat`` wrapper that runs the stand-in provider.

    Returns the path to the wrapper. Callers pass this path wherever the
    Fabric environment wants the httpx executable.
    """

    from pathlib import Path

    import sys as _sys

    exe = python_exe or _sys.executable
    repo_root = Path(__file__).resolve().parents[2]
    wrapper = Path(workspace_dir) / "httpx_standin.bat"
    wrapper.write_text(
        f"@echo off\n"
        f"set \"PYTHONPATH={repo_root};%PYTHONPATH%\"\n"
        f"rem S5 synthetic-provider authorization: loopback targets only, explicit opt-in.\n"
        f"if not defined AEGIS_S5_ALLOW_NETWORK set \"AEGIS_S5_ALLOW_NETWORK=1\"\n"
        f"if not defined AEGIS_S5_ALLOWED_NET_TARGETS set \"AEGIS_S5_ALLOWED_NET_TARGETS=127.0.0.1:*\"\n"
        f"\"{exe}\" -m aegis.fabric.standin_provider %*\n",
        encoding="utf-8",
    )
    return str(wrapper)


if __name__ == "__main__":
    raise SystemExit(main())