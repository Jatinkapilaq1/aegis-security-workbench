"""Local Agent runner: pull signed jobs, execute the narrow worker, submit results.

This is the missing transport half of the Local Agent protocol. The server never sends
shell commands; the agent polls ``GET /api/local-agent/jobs`` with its enrolled
credential, re-verifies every signed envelope locally, executes only a registered
capability, and posts the signed result back.

Usage (the secret is read from the environment, never a command-line argument)::

    set AEGIS_AGENT_SECRET=...
    python -m aegis.local_agent.runner --server http://127.0.0.1:8000 \
        --agent-id agt_... --once

Environment fallbacks: ``AEGIS_SERVER``, ``AEGIS_AGENT_ID``, ``AEGIS_AGENT_SECRET``,
``AEGIS_AGENT_INTERVAL`` (seconds, default 10). Output is one JSON object per poll on
stdout; the credential is never printed.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional

from aegis.local_agent.worker import AgentDenied, LocalAgentWorker


def _post(url: str, headers: Dict[str, str], payload: Dict[str, Any]) -> Dict[str, Any]:
    data = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(url, data=data, method="POST", headers={
        **headers, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.loads(response.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = json.loads(exc.read().decode("utf-8")).get("detail", "")
        except Exception:
            detail = exc.reason
        raise RuntimeError(f"result submission failed ({exc.code}): {detail}") from exc


def _get(url: str, headers: Dict[str, str]) -> Dict[str, Any]:
    request = urllib.request.Request(url, method="GET", headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.loads(response.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = json.loads(exc.read().decode("utf-8")).get("detail", "")
        except Exception:
            detail = exc.reason
        raise RuntimeError(f"job pull failed ({exc.code}): {detail}") from exc


def poll_once(server: str, agent_id: str, secret: str,
              worker: Optional[LocalAgentWorker] = None) -> Dict[str, Any]:
    """Pull pending jobs, execute them, submit signed results. Returns a summary."""
    base = server.rstrip("/")
    headers = {"X-AEGIS-Agent-Id": agent_id, "X-AEGIS-Agent-Key": secret}
    pulled = _get(f"{base}/api/local-agent/jobs", headers)
    jobs: List[Dict[str, Any]] = list(pulled.get("jobs") or [])
    if not jobs:
        return {"agent_id": agent_id, "pulled": 0, "results": []}
    agent = worker or LocalAgentWorker(
        agent_id=agent_id, secret=secret, org_id=str(jobs[0].get("org_id") or ""))
    results = []
    for job in jobs:
        try:
            if getattr(agent, "org_id", "") != str(job.get("org_id") or ""):
                agent = LocalAgentWorker(agent_id=agent_id, secret=secret,
                                         org_id=str(job.get("org_id") or ""))
            result = agent.run(job)
        except AgentDenied as exc:
            results.append({"job_id": job.get("job_id"), "status": "denied",
                            "reason": str(exc)})
            continue
        try:
            accepted = _post(f"{base}/api/local-agent/results", headers, result)
        except RuntimeError as exc:
            results.append({"job_id": job.get("job_id"), "status": "submit_failed",
                            "reason": str(exc)})
            continue
        results.append({"job_id": result.get("job_id"),
                        "status": accepted.get("status", "accepted")})
    return {"agent_id": agent_id, "pulled": len(jobs), "results": results}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="AEGIS Local Agent runner")
    parser.add_argument("--server", default=os.getenv("AEGIS_SERVER", "http://127.0.0.1:8000"))
    parser.add_argument("--agent-id", default=os.getenv("AEGIS_AGENT_ID", ""))
    parser.add_argument("--interval", type=float,
                        default=float(os.getenv("AEGIS_AGENT_INTERVAL", "10")))
    parser.add_argument("--once", action="store_true", help="poll once and exit")
    args = parser.parse_args(argv)

    secret = os.getenv("AEGIS_AGENT_SECRET", "").strip()
    if not args.agent_id or not secret:
        parser.error("--agent-id (or AEGIS_AGENT_ID) and AEGIS_AGENT_SECRET are required")

    while True:
        try:
            summary = poll_once(args.server, args.agent_id, secret)
        except RuntimeError as exc:
            summary = {"agent_id": args.agent_id, "error": str(exc)}
        print(json.dumps(summary, sort_keys=True), flush=True)
        if args.once:
            return 0 if "error" not in summary else 1
        time.sleep(max(1.0, args.interval))


if __name__ == "__main__":  # pragma: no cover - CLI entry point
    sys.exit(main())
