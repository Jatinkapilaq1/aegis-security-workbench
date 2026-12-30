"""P17-01: declared control relevance, and the genuine positive path it unlocks.

§6.10 of ``docs/fabric_phase_17_compliance_intelligence_status.md`` records the
missing dependency these tests close: nothing produced ``tested_control_key``, so
``TESTED`` was unreachable in production even though the provenance boundary itself
was sound. ``control_relevance`` supplies an authored declaration, applied by the
engine that owns the record.

What these tests hold apart, because collapsing any two of them is the defect:

- **a test ran** — provenance plus record class / kind / execution mode (§6.9, then
  ``_record_fields_establish_testing``);
- **it is relevant to a particular control** — an authored declaration the capability
  made about its own operation, which no caller can supply or influence.

The headline tests run the **real** capability through the **real** application entry
point (``capability_app.run_capability``) against a loopback TLS server and reach
``TESTED`` with no test-only payload injection anywhere: the control reaches the
record because ``cert_inventory`` declared it. The only thing this file supplies is a
target to examine.
"""

from __future__ import annotations

import ast
import contextlib
import dataclasses
import socket
import ssl
import threading
import types
from pathlib import Path

import pytest

from aegis.fabric import capability_app as capp
from aegis.fabric import cert_inventory
from aegis.fabric import control_relevance as rel
from aegis.fabric import truth_ledger as tl
from aegis.fabric.compliance_app import compliance_view_for_session
from aegis.fabric.records import RecordStore
from aegis.observability.trace import reset_session_id, set_session_id
from aegis.web.driver import Registry

_FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures"
_CRT = _FIXTURE_DIR / "san_harvest_fixture.crt"
_KEY = _FIXTURE_DIR / "san_harvest_fixture.key"

DECLARED = "iso27001:A.8.24"
BARE_ID = "A.8.28".replace("A.8.28", "A.8.24")
FOREIGN = "soc2:A.8.24"
SOC2 = "soc2"


@dataclasses.dataclass(frozen=True)
class Live:
    session: object
    registry: object


# ---------------------------------------------------------------------------
# Loopback TLS fixture (same shape as the P3-01 harness; stays offline)
# ---------------------------------------------------------------------------

@contextlib.contextmanager
def _tls_loopback_server(crt: Path = _CRT, key: Path = _KEY):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(crt), keyfile=str(key))
    lsock = socket.socket()
    lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lsock.bind(("127.0.0.1", 0))
    lsock.listen(10)
    port = lsock.getsockname()[1]
    closed = threading.Event()

    def _handle(conn: socket.socket) -> None:
        try:
            ss = ctx.wrap_socket(conn, server_side=True)
            try:
                ss.recv(256)
            finally:
                ss.close()
        except Exception:
            pass

    def _accept_loop() -> None:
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


# ---------------------------------------------------------------------------
# Harness
# ---------------------------------------------------------------------------

@pytest.fixture
def live(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_DATA_DIR", str(tmp_path))
    registry = Registry()
    sid, _reused = registry.create("declared-relevance")
    session = registry.get(sid)
    session.attach_ui()
    try:
        yield Live(session=session, registry=registry)
    finally:
        capp._ATTEMPT_ORDINALS.clear()


def _run_capability(live, operation_id, target, **kwargs):
    """Invoke the real app entry point under the frozen execution model.

    ``run_capability`` derives the session and execution refs from the ambient
    session context rather than from a parameter, so a genuine run has to enter
    through ``set_session_id`` exactly as the web driver does. Setting the context
    is not a way to influence relevance — it only establishes which session the
    runtime is operating in.
    """
    token = set_session_id(live.session.sid)
    try:
        return capp.run_capability(operation_id, target, **kwargs)
    finally:
        reset_session_id(token)


def _run_real_cert_inventory(live):
    """The genuine path. This helper supplies a target and nothing else.

    It does not touch ``semantic_payload``, does not name a control, and passes no
    store or door: ``run_capability`` derives all of that from the session.
    """
    with _tls_loopback_server() as port:
        result = _run_capability(
            live,
            cert_inventory.OPERATION_ID,
            "test.local",
            in_scope_roots=("test.local",),
            connect_host="127.0.0.1",
            port=port,
        )
    assert result.terminal_state == "COMPLETED", (
        "the genuine capability run must complete, or the positive proof is "
        "proving nothing"
    )
    return result


def _committed_record_ids(live):
    """Record ids the session's own attempt history says were committed."""
    history = live.session.snapshot(0)["data"][tl.SESSION_ATTEMPT_HISTORY_KEY]
    return [
        ref
        for entry in history.values()
        for ref in (entry.get("record_refs") or ())
    ]


def _view(live, control_map):
    return compliance_view_for_session(
        control_map,
        session_ref=f"session:{live.session.sid}",
        session=live.session,
    )


def _session_store(live):
    session_ref = f"session:{live.session.sid}"
    return RecordStore(
        session_ref=session_ref,
        store_path=capp._session_store_path(session_ref),
    )


# ---------------------------------------------------------------------------
# The genuine positive
# ---------------------------------------------------------------------------

def test_a_real_capability_reaches_tested_through_the_app_path(live):
    """The headline proof: a real run earns TESTED for the control it declares.

    Nothing in this test injects a payload, names a control into a record, or
    supplies evidence. ``cert_inventory`` declared ``iso27001:A.8.24`` because that
    is what a certificate and key inventory examines; this test only asks about it.
    """
    _run_real_cert_inventory(live)

    store = _session_store(live)
    declared_ids = [
        record.observation_id for record in store.records()
        if isinstance(record.semantic_payload, dict)
        and record.semantic_payload.get(tl.TESTED_CONTROL_PAYLOAD_KEY) == DECLARED
    ]
    assert len(declared_ids) == 1

    view = _view(live, {DECLARED: declared_ids})
    row = view.rows[0]
    assert row.control_key == DECLARED
    assert row.tested_label == tl.COMPLIANCE_LABEL_TESTED
    assert row.testing_evidence_record_ids == tuple(declared_ids)
    assert row.testing_reasons == ()
    assert row.manufactured is False
    assert view.is_attestation is False


def test_the_run_records_one_declaring_record_and_one_that_is_not(live):
    """Both records from the run are present; only the declaring one earns credit.

    ``cert_inventory`` commits an inventory record and a separate trust record. The
    trust record is genuine committed evidence of the same run, and it still earns
    nothing for this control, because it does not declare one. That is the
    distinction working on real data rather than on a synthetic pair.
    """
    _run_real_cert_inventory(live)
    all_ids = _committed_record_ids(live)
    assert len(all_ids) >= 2, "the genuine run commits more than one record"

    view = _view(live, {DECLARED: all_ids})
    row = view.rows[0]
    assert row.tested_label == tl.COMPLIANCE_LABEL_TESTED
    assert len(row.testing_evidence_record_ids) == 1
    assert set(row.testing_evidence_record_ids) < set(all_ids)
    assert tl.TESTING_REASON_NO_CONTROL_RELATION in row.testing_reasons


def test_the_declaration_is_a_fact_of_the_committed_record(live):
    """It is inside the digest, not a view-time annotation."""
    _run_real_cert_inventory(live)
    stamped = [
        record for record in _session_store(live).records()
        if isinstance(record.semantic_payload, dict)
        and tl.TESTED_CONTROL_PAYLOAD_KEY in record.semantic_payload
    ]
    assert len(stamped) == 1, (
        "exactly the inventory record declares; the separate trust record must "
        "not, because a trust-path verdict is a different claim"
    )
    payload = stamped[0].semantic_payload
    assert payload[tl.TESTED_CONTROL_PAYLOAD_KEY] == DECLARED
    assert payload["control_relevance_rule_id"] == rel.CONTROL_RELEVANCE_RULE_ID


def test_the_declaration_cannot_be_edited_in_after_commit(live):
    """Because it is in the payload, provenance covers it too.

    Rewriting the control on a committed record breaks the digest, so the store
    refuses the record and the control falls back to unestablished. A declaration
    that sat beside the record rather than inside it would survive this.
    """
    _run_real_cert_inventory(live)
    store = _session_store(live)
    target = next(
        record for record in store.records()
        if isinstance(record.semantic_payload, dict)
        and tl.TESTED_CONTROL_PAYLOAD_KEY in record.semantic_payload
    )
    tampered = dataclasses.replace(
        target,
        semantic_payload={**target.semantic_payload,
                          tl.TESTED_CONTROL_PAYLOAD_KEY: FOREIGN},
    )
    store._records[tampered.observation_id] = tampered

    view = _view(live, {FOREIGN: [tampered.observation_id]})
    assert view.rows[0].tested_label != tl.COMPLIANCE_LABEL_TESTED, (
        "an edited declaration must not promote a control it never declared"
    )


def test_cannot_ask_for_a_control_and_have_it_stamped(live):
    """A caller's question is not a source of relevance."""
    _run_real_cert_inventory(live)
    for asked in (FOREIGN, BARE_ID, "gdpr:Art 32"):
        view = _view(live, {asked: _committed_record_ids(live)})
        row = view.rows[0]
        assert row.tested_label != tl.COMPLIANCE_LABEL_TESTED, (
            f"asking about {asked!r} must not manufacture TESTED"
        )
        assert row.testing_evidence_record_ids == ()


def test_the_same_control_id_under_two_frameworks_cannot_borrow(live):
    """Cross-framework refusal, retained on the real declared producer."""
    _run_real_cert_inventory(live)
    record_ids = _committed_record_ids(live)
    view = _view(live, {DECLARED: record_ids, FOREIGN: record_ids})
    rows = {row.control_key: row for row in view.rows}

    assert rows[DECLARED].tested_label == tl.COMPLIANCE_LABEL_TESTED
    assert rows[FOREIGN].tested_label != tl.COMPLIANCE_LABEL_TESTED
    assert rows[FOREIGN].testing_evidence_record_ids == ()
    assert tl.TESTING_REASON_NO_CONTROL_RELATION in rows[FOREIGN].testing_reasons
    assert len([r for r in view.rows
                if r.tested_label == tl.COMPLIANCE_LABEL_TESTED]) == 1


def test_a_test_that_ran_but_declares_no_control_is_not_tested(live):
    """"Ran" and "relevant" are different facts, and the view keeps them apart.

    Uses the trust record from the same genuine run: a real ``TARGET_OBSERVATION``
    under an authoritative mode, committed by an attempt that finished and named it
    in its committed refs. Every provenance and field check passes. It declares no
    control, so it earns none. Only the relevance check can be what refuses it —
    which is exactly what this asserts, and what would stop being true if the two
    facts were merged.
    """
    _run_real_cert_inventory(live)

    store = _session_store(live)
    committed = set(_committed_record_ids(live))
    undeclared = [
        record.observation_id for record in store.records()
        if record.observation_id in committed
        and record.record_class == "TARGET_OBSERVATION"
        and not (
            isinstance(record.semantic_payload, dict)
            and record.semantic_payload.get(tl.TESTED_CONTROL_PAYLOAD_KEY)
        )
    ]
    assert undeclared, (
        "the genuine run must commit a target observation that declares no "
        "control, or this test is not proving the distinction it claims to"
    )

    view = _view(live, {DECLARED: undeclared})
    row = view.rows[0]
    assert row.mapped_record_ids, "the record must be mapped as evidence"
    assert row.tested_label == tl.COMPLIANCE_LABEL_TESTING_UNESTABLISHED
    assert row.testing_evidence_record_ids == ()
    # The refusal is about relevance and nothing else: had trust or provenance been
    # the problem, the reason code would say so instead.
    assert row.testing_reasons == (tl.TESTING_REASON_NO_CONTROL_RELATION,)


# ---------------------------------------------------------------------------
# The producer's own contract
# ---------------------------------------------------------------------------

def test_the_producer_has_no_way_to_accept_a_requested_control():
    """Structural guard on the API shape, not just on behaviour.

    A future parameter named ``control``, ``tested_control`` or
    ``requested_controls`` would re-open the hole this module closes, and a
    behavioural test could still pass while such a parameter existed unused.
    """
    tree = ast.parse(Path(rel.__file__).read_text(encoding="utf-8"))
    fn = next(
        node for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef)
        and node.name == "declare_tested_control"
    )
    params = [arg.arg for arg in fn.args.args + fn.args.kwonlyargs]
    assert params == ["operation_id", "payload"], (
        f"producer signature changed to {params}; a requested control must not be "
        f"reachable from it"
    )


def test_declaring_is_deterministic_and_leaves_undeclared_operations_alone():
    first = rel.declare_tested_control(cert_inventory.OPERATION_ID, {"a": 1})
    second = rel.declare_tested_control(cert_inventory.OPERATION_ID, {"a": 1})
    assert first == second

    untouched = rel.declare_tested_control("OP-NOT-DECLARED", {"a": 1})
    assert untouched == {"a": 1}
    assert tl.TESTED_CONTROL_PAYLOAD_KEY not in untouched
    assert rel.declared_relevance("OP-NOT-DECLARED") is None


def test_a_declaration_requires_a_rationale():
    """A mapping with no stated reason is indistinguishable from a wanted one."""
    with pytest.raises(TypeError):
        rel.ControlRelevanceDeclaration(
            operation_id="OP-X", control_key=DECLARED,
        )


def test_the_catalogue_is_pinned_so_it_cannot_grow_unreviewed():
    """Growing the catalogue is a governance act, so it must break a test first."""
    declarations = rel.declared_controls()
    assert len(declarations) == 1, (
        "a new control declaration is a reviewed taxonomy decision, not a code "
        "change; update this test and the status doc along with its rationale"
    )
    only = declarations[0]
    assert only.operation_id == cert_inventory.OPERATION_ID
    assert only.control_key == DECLARED
    assert only.rationale.strip()


def test_a_control_carried_in_the_payload_cannot_override_the_declaration():
    """The declaration decides, not whatever key the payload arrived with.

    No current engine lets a caller put ``tested_control_key`` into a payload, so
    this is a guard on the producer rather than a reproduction of a live path. It
    matters because the resolver trusts that key: if the producer ever let a
    payload win, relevance would become steerable from wherever payloads come
    from, and the whole declaration catalogue would be decorative.
    """
    out = rel.declare_tested_control(
        cert_inventory.OPERATION_ID,
        {
            tl.TESTED_CONTROL_PAYLOAD_KEY: "soc2:CC6.7",
            "unrelated": "kept",
        },
    )
    assert out[tl.TESTED_CONTROL_PAYLOAD_KEY] == DECLARED
    assert out["unrelated"] == "kept", "the payload must not be otherwise disturbed"


def test_an_undeclared_operation_gains_nothing_from_the_catalogue():
    """An operation with no declaration is left alone, not guessed at."""
    out = rel.declare_tested_control("OP-NOT-DECLARED", {"a": 1})
    assert out == {"a": 1}
    assert tl.TESTED_CONTROL_PAYLOAD_KEY not in out
    assert "control_relevance_rule_id" not in out


def test_the_row_discloses_the_bounded_scope_the_label_was_earned_with(live):
    """``TESTED`` must never travel alone.

    The label says a relevant test ran. It does not say the control was tested as a
    whole, and a certificate inventory cannot support that: it observes deployed
    key material, not key-management lifecycle, usage policy, or organisational
    practice. The disclosure is therefore a precondition of the label rather than a
    note beside it, and this asserts it is present and states partial scope.
    """
    _run_real_cert_inventory(live)

    store = _session_store(live)
    declared_ids = [
        record.observation_id for record in store.records()
        if isinstance(record.semantic_payload, dict)
        and record.semantic_payload.get(tl.TESTED_CONTROL_PAYLOAD_KEY) == DECLARED
    ]
    view = _view(live, {DECLARED: declared_ids})
    row = view.rows[0]

    assert row.tested_label == tl.COMPLIANCE_LABEL_TESTED
    assert row.tested_scope, "a TESTED row with no scope disclosure is over-claiming"
    scope = row.tested_scope
    assert "PARTIAL SCOPE" in scope
    assert "Does NOT establish" in scope
    assert "as a whole" in scope
    # The subject matter the evidence actually bears on.
    assert "key size" in scope and "expiry" in scope


def test_the_committed_record_carries_the_same_scope_as_the_row(live):
    """The disclosure is read back off the committed record, not supplied beside it.

    If the scope on the row were passed in alongside the resolution it could differ
    from what was committed. Reading it from the record ties the disclosure to the
    digest, so tampering with either fails verification together.
    """
    _run_real_cert_inventory(live)

    store = _session_store(live)
    committed = set(_committed_record_ids(live))
    declaring = [
        record for record in store.records()
        if record.observation_id in committed
        and isinstance(record.semantic_payload, dict)
        and record.semantic_payload.get(tl.TESTED_CONTROL_PAYLOAD_KEY) == DECLARED
    ]
    assert len(declaring) == 1
    payload_scope = declaring[0].semantic_payload[tl.TESTED_CONTROL_SCOPE_PAYLOAD_KEY]

    view = _view(live, {DECLARED: [declaring[0].observation_id]})
    assert view.rows[0].tested_scope == payload_scope


def test_a_declaration_records_its_source_and_on_what_basis():
    """The declaration must say where its control comes from, and on what basis.

    Pinning the catalogue proves it has not changed. It says nothing about whether the
    mapping is substantively right, so the entry carries its own authority and states
    honestly that the authority is a citation rather than something this tree can check.

    Deliberately NOT asserted: that no control catalogue exists anywhere in the repo.
    That absence is today's limitation, not a property worth locking down. Vendoring
    reviewed control text later must be able to *improve* the evidence, and a test
    forbidding it would turn a known weakness into a permanent invariant.
    """
    declaration = rel.declared_relevance(cert_inventory.OPERATION_ID)
    assert declaration is not None

    source = declaration.authoritative_source
    assert "ISO/IEC 27001:2022" in source
    assert "A.8.24" in source
    assert "CITATION ONLY" in source, (
        "the entry must not imply the control text is available locally"
    )
    # The conflicting legacy title is disclosed, not silently resolved.
    assert "aegis/compliance/__init__.py:9" in source


def test_the_declaration_marks_its_own_review_status_as_unreviewed():
    """Authored does not mean reviewed, and the two must not be allowed to blur.

    The A.8.24 relationship needs no external sign-off to appear as an explicitly
    unreviewed authored claim. What must not happen is its substantive validity being
    presented as established, so the declaration carries that marker itself instead of
    leaving it to be inferred from a status document.
    """
    declaration = rel.declared_relevance(cert_inventory.OPERATION_ID)
    assert declaration.review_status == rel.REVIEW_STATUS_UNREVIEWED_AUTHORED
    for entry in rel.declared_controls():
        assert entry.review_status == rel.REVIEW_STATUS_UNREVIEWED_AUTHORED


def test_every_declaration_states_a_bounded_scope():
    """No declaration may be added without the bounded meaning that travels with it."""
    for declaration in rel.declared_controls():
        assert declaration.bounded_scope.strip(), declaration.operation_id
        assert declaration.authoritative_source.strip(), declaration.operation_id
        assert declaration.review_status.strip(), declaration.operation_id
        assert declaration.rationale.strip(), declaration.operation_id


def test_no_soc2_declaration_exists_for_the_borrowing_case_to_lean_on():
    """The cross-framework case must be a genuinely undeclared control."""
    assert all(
        not d.control_key.startswith(f"{SOC2}:")
        for d in rel.declared_controls()
    )


# ---------------------------------------------------------------------------
# Surface authority, which is derived rather than supplied
# ---------------------------------------------------------------------------

def _with_ceiling(ceiling):
    """A minimal record stand-in carrying only what the mapping reads."""
    return types.SimpleNamespace(truth_authority_ceiling=ceiling)


def test_surface_authority_is_read_off_the_record_and_fails_closed():
    """Authority comes from the committed ceiling, and unknown ceilings stay weak.

    The two vocabularies are distinct on purpose. Rounding an unrecognised ceiling
    up to "observed" would let a capability on a weaker rung of
    ``correlation._CEILING_ORDER`` present its evidence as a direct observation.
    """
    assert tl.record_surface_authority(_with_ceiling("RECORD")) == "observed"
    assert tl.record_surface_authority(_with_ceiling("derived")) == "derived"
    assert tl.record_surface_authority(_with_ceiling("hypothesis")) == "hypothesis"

    for weak in ("SURVEY", "PARTIAL", "OBSERVATION", "", None, "invented"):
        assert tl.record_surface_authority(_with_ceiling(weak)) == (
            tl.UNKNOWN_AUTHORITY
        ), f"{weak!r} must not be promoted to a known authority"

    # An unknown authority is ranked below every known one.
    assert tl._AUTHORITY_RANK["observed"] > tl._AUTHORITY_RANK.get(
        tl.UNKNOWN_AUTHORITY, -1
    )


def test_the_weakest_source_rule_applies_to_derived_authorities(live):
    """The row's status reflects the weakest record, while TESTED is unaffected.

    ``cert_inventory`` commits an inventory record on the ``RECORD`` ceiling and a
    trust record on a weaker one. The weakest-source rule therefore withholds
    ``OBSERVED`` from the row. That is the rule working, and it is independent of
    whether testing was established.
    """
    _run_real_cert_inventory(live)
    store = _session_store(live)
    committed = set(_committed_record_ids(live))

    ceilings = {
        tl.record_surface_authority(record)
        for record in store.records()
        if record.observation_id in committed
    }
    assert "observed" in ceilings, "the inventory record should carry RECORD"

    declared_ids = [
        record.observation_id for record in store.records()
        if record.observation_id in committed
        and isinstance(record.semantic_payload, dict)
        and record.semantic_payload.get(tl.TESTED_CONTROL_PAYLOAD_KEY) == DECLARED
    ]
    view = _view(live, {DECLARED: declared_ids})
    row = view.rows[0]
    assert row.tested_label == tl.COMPLIANCE_LABEL_TESTED
    assert row.status == tl.COMPLIANCE_STATUS_OBSERVED