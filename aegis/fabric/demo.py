"""Runnable Phase-02 Capability Fabric demo (``python -m aegis.fabric.demo``).

Boots a throwaway loopback target, then drives the integrated Fabric path:

1. AUTHORITATIVE_FABRIC run of OP-FINGERPRINT-HTTP-PROBE through the
   stand-in httpx provider (subprocess seam + adapter + evidence + records
   + exactly-one finished event).
2. LEGACY run (ceiling OFF) that produces an authoritative raw artifact.
3. SHADOW_IMPORT of the SAME artifact bytes and an OBSERVATION_PARITY hold.

Prints a plain-text transcript. Local-only; no real network egress.
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from aegis.fabric import orchestration as orch
from aegis.fabric.adapter import make_httpx_probe_compat_adapter
from aegis.fabric.events import EventRegistry
from aegis.fabric.records import EvidenceStore
from aegis.fabric.registry import CapabilityRegistry
from aegis.fabric.resolve import (
    CEILING_OFF,
    CEILING_ON,
    CEILING_SHADOW_IMPORT,
    OWNERSHIP_FABRIC,
)
from aegis.fabric.shadow import RawArtifactRef
from aegis.fabric.standin_provider import (
    STANDIN_VERSION,
    make_standin_provider_exe,
)
from aegis.fabric.truth import OwnershipCutover

CAP = orch.CAPABILITY_ID
OP = orch.OPERATION_ID


class _DemoTargetHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = (
            b"<html><head><title>aegis fabric demo</title></head>"
            b"<body>local demo target</body></html>"
        )
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Server", "demo-target")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def _ready() -> str:
    """Start a loopback target and return its URL."""

    import tempfile
    import uuid

    from config import settings as _settings

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _DemoTargetHandler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    _settings.ALLOWED_TARGETS = list(_settings.ALLOWED_TARGETS or []) + [
        f"127.0.0.1:{port}"
    ]
    _settings.TARGET_ENFORCEMENT = True
    print(f"[demo] target listening on  http://127.0.0.1:{port}/")
    return f"http://127.0.0.1:{port}/"


def _env(workspace: str, url: str) -> orch.FabricEnvironment:
    exe = make_standin_provider_exe(workspace)
    adapter = make_httpx_probe_compat_adapter(
        known_provider_versions=frozenset({STANDIN_VERSION}),
        unsupported_provider_versions=frozenset(),
    )
    env = orch.FabricEnvironment(
        registry=CapabilityRegistry(),
        adapter=adapter,
        ownership=OwnershipCutover(),
        event_registry=EventRegistry(),
        evidence_store=EvidenceStore(),
        httpx_executable=exe,
        provider_version=STANDIN_VERSION,
        known_provider_versions=frozenset({STANDIN_VERSION}),
        unsupported_provider_versions=frozenset(),
        workspace_base=workspace,
        session_ref="session:demo:0",
        boot_id="boot:demo:0",
        principal="demo",
        ceiling=CEILING_ON,
        timeout_s=15.0,
    )
    env.ownership.set_ownership(CAP, OP, OWNERSHIP_FABRIC)
    return env


def main() -> int:
    url = _ready()
    workspace = tempfile_collector()
    env = _env(workspace, url)
    pipeline = orch.FabricPipeline(env)

    print("[demo] 1/3  AUTHORITATIVE_FABRIC probe ................")
    outcome = pipeline.run(url)
    print(f"[demo]      terminal={outcome.terminal_state} "
          f"extent={outcome.completion_extent} "
          f"mode={outcome.execution_mode}")
    print(f"[demo]      provider_started={outcome.provider_started} "
          f"provider_interacted={outcome.provider_interacted_with_target}")
    print(f"[demo]      records={outcome.record_count} "
          f"finished_events={env.event_registry.emitted_count('fabric.execution.finished')}")
    for record in outcome.records:
        obs = record.semantic_payload
        print(f"[demo]      obs url={obs.get('url')} "
              f"status={obs.get('status_code')} "
              f"title={obs.get('title')!r} server={obs.get('server')!r}")

    print("[demo] 2/3  legacy run -> authoritative artifact ........")
    env.ceiling = CEILING_OFF
    legacy_outcome = pipeline.run(url)
    print(f"[demo]      mode={legacy_outcome.execution_mode} "
          f"terminal={legacy_outcome.terminal_state} "
          f"record={legacy_outcome.records[0].record_class}")

    raw = (json.dumps({
        "input": url,
        "url": url,
        "status_code": 200,
        "title": "aegis fabric demo",
        "webserver": "demo-target",
        "tech": ["demo-target", "html"],
        "content_length": 47,
        "location": None,
        "host": "127.0.0.1",
        "cdn": None,
    }) + "\n").encode("utf-8")
    import hashlib
    ref = RawArtifactRef(
        artifact_ref="artifact:demo:1",
        source_digest=hashlib.sha256(raw).hexdigest(),
        bytes_len=len(raw),
        from_authoritative_legacy=True,
    )

    print("[demo] 3/3  SHADOW_IMPORT of the SAME bytes ............")
    env.ceiling = CEILING_SHADOW_IMPORT
    shadow_record = orch.build_observation_records(
        normalized_payloads=orch.parse_httpx_ndjson(raw),
        target_url=url,
        execution_mode="SHADOW_IMPORT",
        capability_id=CAP,
        operation_id=OP,
        execution_ref="exec-ref:legacy:demo",
        execution_attempt_id="attempt:legacy:demo",
        session_ref="session:demo:0",
        process_boot_id="boot:legacy:demo",
        provider_id=orch.PROVIDER_ID,
        provider_version=STANDIN_VERSION,
        adapter_id=orch.ADAPTER_ID,
        adapter_version="1.0.0",
        normalizer_schema_version="1.0.0",
        commitment="DURABLE",
    )
    shadow_outcome = pipeline.run(
        url,
        legacy_artifact_refs=(ref,),
        legacy_raw_artifacts={ref.artifact_ref: raw},
        legacy_authoritative_records=shadow_record,
    )
    print(f"[demo]      mode={shadow_outcome.execution_mode} "
          f"terminal={shadow_outcome.terminal_state} "
          f"parity_hold={shadow_outcome.shadow_import_parity_hold}")
    print("[demo] done: integrated fabric path demonstrated "
          "(local loopback targets only).")
    return 0


def tempfile_collector() -> str:
    import tempfile
    import uuid
    return tempfile.mkdtemp(prefix=f"aegis_demo_{uuid.uuid4().hex[:8]}_")


if __name__ == "__main__":
    raise SystemExit(main())