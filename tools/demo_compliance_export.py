"""Genuine session-to-export workflow: one readable audit pack.

Runs the real capability against a loopback TLS server, builds the compliance view
through the application boundary, exports through ``audit_pack_for_session``, and
writes the resulting pack as readable JSON.

Everything is local: a scratch data directory, no network beyond 127.0.0.1, and no
transmission of the pack. What the artifact shows is what the code was able to prove
about one session's committed evidence - bounded scope and an unreviewed mapping
status, both stated in the artifact rather than in a document beside it.

Usage:  python tools/demo_compliance_export.py [output.json]
"""

from __future__ import annotations

import contextlib
import json
import os
import socket
import ssl
import sys
import tempfile
import threading
from pathlib import Path

# The data directory must be chosen before config is imported, so the session store
# the capability writes through and the store the export re-opens are the same files
# in a scratch directory - never the developer's real session data.
_SCRATCH = Path(tempfile.mkdtemp(prefix="p17-export-demo-"))
os.environ.setdefault("AEGIS_DATA_DIR", str(_SCRATCH))

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from aegis.fabric import capability_app as capp  # noqa: E402
from aegis.fabric import cert_inventory  # noqa: E402
from aegis.fabric import truth_ledger as tl  # noqa: E402
from aegis.fabric.compliance_app import audit_pack_for_session  # noqa: E402
from aegis.observability.trace import reset_session_id, set_session_id  # noqa: E402
from aegis.web.driver import Registry  # noqa: E402

_FIXTURES = ROOT / "tests" / "fixtures"
ISO = "iso27001"
DECLARED_CONTROL = "A.8.24"
#: In scope for the engagement but never mapped to any evidence. Its row is the
#: coverage honesty the pack has to show rather than a control quietly omitted.
UNTESTED_CONTROL = "A.8.28"


@contextlib.contextmanager
def _tls_loopback_server():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(
        certfile=str(_FIXTURES / "san_harvest_fixture.crt"),
        keyfile=str(_FIXTURES / "san_harvest_fixture.key"),
    )
    lsock = socket.socket()
    lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lsock.bind(("127.0.0.1", 0))
    lsock.listen(10)
    port = lsock.getsockname()[1]
    closed = threading.Event()

    def _handle(conn):
        try:
            ss = ctx.wrap_socket(conn, server_side=True)
            try:
                ss.recv(256)
            finally:
                ss.close()
        except Exception:
            pass

    def _accept_loop():
        while not closed.is_set():
            try:
                conn, _ = lsock.accept()
            except OSError:
                break
            threading.Thread(target=_handle, args=(conn,), daemon=True).start()

    thread = threading.Thread(target=_accept_loop, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        closed.set()
        lsock.close()
        thread.join(timeout=3)


def main() -> int:
    output = Path(sys.argv[1]) if len(sys.argv) > 1 else (
        ROOT / "docs" / "evidence" / "compliance_audit_pack_demo.json"
    )

    registry = Registry()
    sid, _reused = registry.create("p17-export-demo")
    session = registry.get(sid)
    session.attach_ui()

    # The genuine capability run. Nothing here names a control into a record or
    # supplies evidence: cert_inventory declares iso27001:A.8.24 itself, because
    # that is what a certificate and key inventory examines.
    with _tls_loopback_server() as port:
        token = set_session_id(sid)
        try:
            outcome = capp.run_capability(
                cert_inventory.OPERATION_ID,
                "test.local",
                in_scope_roots=("test.local",),
                connect_host="127.0.0.1",
                port=port,
            )
        finally:
            reset_session_id(token)

    if outcome.terminal_state != "COMPLETED":
        raise SystemExit(f"capability run did not complete: {outcome.terminal_state}")

    # The control map names controls, not records: the ids come from the session's
    # own store, which is the only place they exist. A.8.24 carries the genuine
    # declaring record; A.8.28 is in scope with no evidence, so it must appear as an
    # explicit gap rather than being silently omitted.
    from aegis.fabric.records import RecordStore

    store = RecordStore(
        session_ref=f"session:{sid}",
        store_path=capp._session_store_path(f"session:{sid}"),
    )
    history = session.snapshot(0)["data"][tl.SESSION_ATTEMPT_HISTORY_KEY]
    committed = {ref for entry in history.values() for ref in (entry.get("record_refs") or ())}
    declaring = [
        r.observation_id
        for r in store.records()
        if r.observation_id in committed
        and isinstance(r.semantic_payload, dict)
        and r.semantic_payload.get(tl.TESTED_CONTROL_PAYLOAD_KEY)
        == f"{ISO}:{DECLARED_CONTROL}"
    ]

    pack = audit_pack_for_session(
        {DECLARED_CONTROL: declaring, UNTESTED_CONTROL: []},
        session_ref=f"session:{sid}",
        session=session,
        framework_of_control={
            DECLARED_CONTROL: ISO,
            UNTESTED_CONTROL: ISO,
        },
        control_inventory={ISO: [DECLARED_CONTROL, UNTESTED_CONTROL]},
    )

    payload = json.dumps(pack.to_json(), sort_keys=True, indent=2, separators=(",", ": "))
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(payload + "\n", encoding="utf-8")

    _print_readable(pack)
    print(f"\nwritten: {output}")
    print(f"scratch data dir: {_SCRATCH}")
    return 0


def _print_readable(pack) -> None:
    print("=" * 78)
    print("COMPLIANCE AUDIT PACK - genuine session-to-export run")
    print("=" * 78)
    print(f"kind                     : {pack.kind}")
    print(f"schema_version           : {pack.schema_version}")
    print(f"authority_verification   : {pack.authority_verification}")
    print(f"is_attestation           : {pack.is_attestation}")
    print(f"view_kind                : {pack.view_kind}")
    print(f"frameworks               : {', '.join(pack.frameworks) or '-'}")
    print(f"gap controls             : {', '.join(pack.gap_control_ids) or '-'}")
    print("\nLIMITATIONS carried in the artifact:")
    for limitation in pack.export_limitations:
        print(f"  - {limitation}")

    print("\nMAPPING DECLARATIONS:")
    for decl in pack.declarations:
        print(f"  {decl.control_key}  (via {decl.operation_id})")
        print(f"    review_status               : {decl.review_status}")
        print(f"    substantive_validity_established: "
              f"{decl.substantive_validity_established}")
        print(f"    bounded_scope               : {decl.bounded_scope}")
        print(f"    authoritative_source        : {decl.authoritative_source}")

    print("\nROWS:")
    for row in pack.rows:
        print(f"  {row.control_key}  [{row.framework}]")
        print(f"    status              : {row.status}")
        print(f"    tested_label        : {row.tested_label}")
        print(f"    tested_scope        : {row.tested_scope}")
        print(f"    authority_verification: {row.authority_verification}")
        print(f"    limitations         : {', '.join(row.limitations) or '-'}")
        print(f"    testing_reasons     : {', '.join(row.testing_reasons) or '-'}")
        print(f"    manufactured        : {row.manufactured}")
        print(f"    evidence records    : {len(row.evidence)}")
        for ev in row.evidence:
            print(f"      {ev.record_id}")
            print(f"        ceiling={ev.truth_authority_ceiling} "
                  f"surface={ev.derived_surface_authority} "
                  f"established_testing={ev.established_testing} "
                  f"resolved={ev.resolved}")
        for decl in row.declarations:
            print(f"    declaration         : {decl.control_key} "
                  f"review_status={decl.review_status}")

    print("\nPOSTURE (counts only, never a score):")
    for entry in pack.posture:
        print(f"  {entry}")


if __name__ == "__main__":
    raise SystemExit(main())
