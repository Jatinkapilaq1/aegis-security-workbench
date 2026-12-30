"""Tests for P3-05 CAP-CRP-PKI / OP-CRP-CERT-INVENTORY (in-house cert inventory).

Covers the proposal §7 acceptance pattern for the PKI-inventory slice:
1. registered contract + certification subject binding (fail-closed vocabulary)
2. leaf DER inventory parsing (fixture + synthetic weak/expired certs)
3. TLS collection through the app engine against a controlled loopback fixture
4. honest LEAF_ONLY chain completeness on runtimes without presented-chain API
5. certificate collection and trust validation as separate records
6. failure cases (out-of-scope, unreachable, non-TLS) become COULD_NOT_TEST facts

No external binaries, no network beyond 127.0.0.1.
"""
from __future__ import annotations

import contextlib
import socket
import ssl
import sys
import threading
import time
from pathlib import Path
from typing import Optional

import pytest

from aegis.fabric.certification import (
    CERTIFICATION_UNBOUND,
    CertificationRecord,
    CertificationSubject,
)
from aegis.fabric.records import (
    CLASS_COVERAGE_FACT,
    CLASS_TARGET_OBSERVATION,
    KIND_COULD_NOT_TEST,
    KIND_POSITIVE,
    EvidenceStore,
    RecordStore,
)
from aegis.fabric.registry import validate_capability
from aegis.fabric.types import EXTENT_FULL, EXTENT_NONE
from aegis.fabric.cert_inventory import (
    ADAPTER_ID,
    ADAPTER_VERSION,
    CAPABILITY_ID,
    CHAIN_LEAF_ONLY,
    OPERATION_ID,
    PROVIDER_ID,
    PROVIDER_VERSION,
    RECORD_TYPE_INVENTORY,
    RECORD_TYPE_TRUST,
    TRUST_UNAVAILABLE,
    TRUST_UNTRUSTED,
    TRUST_VALIDATED,
    CertInventoryOutcome,
    CertInventoryUnavailableError,
    cert_inventory_adapter,
    cert_inventory_availability,
    chain_collection_supported,
    extract_leaf_inventory,
    inventory_certificates,
    pki_capability_contract,
    pki_certification_subject,
    pki_int_record,
    provider_identity,
    validate_trust,
)

_FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures"
_CRT = _FIXTURE_DIR / "san_harvest_fixture.crt"
_KEY = _FIXTURE_DIR / "san_harvest_fixture.key"


# ---------------------------------------------------------------------------
# Loopback TLS fixture (mirrors the P3-01 harness; tests stay offline)
# ---------------------------------------------------------------------------

@contextlib.contextmanager
def _tls_loopback_server(
    crt: Path = _CRT,
    key: Path = _KEY,
    max_accepts: Optional[int] = None,
):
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
        count = 0
        while not closed.is_set():
            try:
                conn, _ = lsock.accept()
            except OSError:
                break
            count += 1
            threading.Thread(target=_handle, args=(conn,), daemon=True).start()
            if max_accepts is not None and count >= max_accepts:
                break

    thread = threading.Thread(target=_accept_loop, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        closed.set()
        lsock.close()
        thread.join(timeout=3)


@contextlib.contextmanager
def _plain_tcp_server(payload: bytes = b"not-tls"):
    lsock = socket.socket()
    lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lsock.bind(("127.0.0.1", 0))
    lsock.listen(5)
    port = lsock.getsockname()[1]
    closed = threading.Event()

    def _accept_loop() -> None:
        while not closed.is_set():
            try:
                conn, _ = lsock.accept()
            except OSError:
                break
            try:
                conn.recv(256)
                conn.sendall(payload)
                time.sleep(0.5)
            except OSError:
                pass
            finally:
                conn.close()

    thread = threading.Thread(target=_accept_loop, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        closed.set()
        lsock.close()
        thread.join(timeout=3)


def _free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def _run_inventory(port: int, **overrides) -> CertInventoryOutcome:
    kwargs = dict(
        target="test.local",
        in_scope_roots=("test.local",),
        connect_host="127.0.0.1",
        port=port,
        session_ref="sess:p3-05",
        execution_ref="ex:p3-05",
        execution_attempt_id="att:p3-05",
        record_store=RecordStore(session_ref="sess:p3-05",
                                 process_boot_id="boot:p3-05"),
        evidence_store=EvidenceStore(),
    )
    kwargs.update(overrides)
    return inventory_certificates(**kwargs)


def _leaf_from_fixture() -> bytes:
    return ssl.PEM_cert_to_DER_cert(_CRT.read_text("ascii"))


# ---------------------------------------------------------------------------
# Minimal DER builder for synthetic (weak / expired) certificates
# ---------------------------------------------------------------------------

def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(content)) + content


def _seq(*items: bytes) -> bytes:
    return _tlv(0x30, b"".join(items))


def _set(*items: bytes) -> bytes:
    return _tlv(0x31, b"".join(items))


def _int(value: int) -> bytes:
    if value == 0:
        body = b"\x00"
    else:
        body = value.to_bytes((value.bit_length() + 7) // 8, "big")
        if body[0] & 0x80:
            body = b"\x00" + body
    return _tlv(0x02, body)


def _oid(dotted: str) -> bytes:
    parts = [int(p) for p in dotted.split(".")]
    out = bytes([40 * parts[0] + parts[1]])
    for part in parts[2:]:
        chunk: list[int] = []
        if part == 0:
            chunk = [0]
        else:
            while part > 0:
                chunk.insert(0, part & 0x7F)
                part >>= 7
            for i in range(len(chunk) - 1):
                chunk[i] |= 0x80
        out += bytes(chunk)
    return _tlv(0x06, out)


def _utf8(value: str) -> bytes:
    return _tlv(0x0C, value.encode("utf-8"))


def _utc(value: str) -> bytes:
    return _tlv(0x17, value.encode("ascii"))


def _octet(value: bytes) -> bytes:
    return _tlv(0x04, value)


def _bitstring(value: bytes) -> bytes:
    return _tlv(0x03, b"\x00" + value)


def _null() -> bytes:
    return b"\x05\x00"


def _name(cn: str) -> bytes:
    return _seq(_set(_seq(_oid("2.5.4.3"), _utf8(cn))))


def _synthetic_cert(
    *,
    cn: str = "weak.local",
    sig_oid: str = "1.2.840.113549.1.1.5",
    key_bits: int = 1024,
    not_before: str = "260101000000Z",
    not_after: str = "300101000000Z",
    include_san: bool = True,
) -> bytes:
    modulus = (1 << (key_bits - 1)) | 0x1F
    spki = _seq(
        _seq(_oid("1.2.840.113549.1.1.1"), _null()),
        _bitstring(_seq(_int(modulus), _int(65537))),
    )
    tbs_items = [
        _tlv(0xA0, _int(2)),
        _int(0x1234),
        _seq(_oid(sig_oid), _null()),
        _name(cn),
        _seq(_utc(not_before), _utc(not_after)),
        _name(cn),
        spki,
    ]
    if include_san:
        san = _seq(_oid("2.5.29.17"),
                   _octet(_seq(_tlv(0x82, cn.encode("ascii")))))
        tbs_items.append(_tlv(0xA3, _seq(san)))
    tbs = _seq(*tbs_items)
    return _seq(tbs, _seq(_oid(sig_oid), _null()), _bitstring(b"\x00" * 16))


# ---------------------------------------------------------------------------
# 1. Contract + identity + certification binding
# ---------------------------------------------------------------------------

class TestContract:
    def test_capability_contract_validates(self) -> None:
        contract = pki_capability_contract()
        assert contract.capability_id == CAPABILITY_ID
        assert validate_capability(contract) == []

    def test_operation_and_domain(self) -> None:
        contract = pki_capability_contract()
        (operation,) = contract.operations
        assert operation.operation_id == OPERATION_ID
        assert operation.action_profile.authorization_requirement == "A1"
        assert operation.action_profile.interaction_mode == "OBSERVE"
        assert operation.action_profile.target_mutation == "NONE"
        assert contract.domain == "NET"

    def test_answers_weak_key_and_expiry_questions(self) -> None:
        assert set(pki_capability_contract().answers_sq) == {
            "SQ-CRP-003", "SQ-CRP-004"}

    def test_provider_identity_binding(self) -> None:
        identity = provider_identity()
        assert identity.provider_id == PROVIDER_ID
        assert OPERATION_ID in identity.supported_operations
        assert CAPABILITY_ID in identity.capability_bindings
        assert identity.provider_type == "NATIVE"

    def test_adapter_identity_binding(self) -> None:
        adapter = cert_inventory_adapter()
        assert adapter.adapter_id == ADAPTER_ID
        assert adapter.adapter_version == ADAPTER_VERSION
        assert PROVIDER_ID in adapter.provider_bindings

    def test_certification_subject_is_bound_and_frozen(self) -> None:
        subject = pki_certification_subject()
        assert isinstance(subject, CertificationSubject)
        assert subject.capability_id == CAPABILITY_ID
        assert subject.provider_id == PROVIDER_ID
        assert subject.operation_contract_digest
        assert subject.action_profile_digest
        assert subject.truth_ceiling_digest
        assert subject == pki_certification_subject()

    def test_int_record_is_unbound_not_auto_promoted(self) -> None:
        record = pki_int_record("CERT-P3-05")
        assert isinstance(record, CertificationRecord)
        assert record.status == CERTIFICATION_UNBOUND

    def test_in_house_availability(self) -> None:
        assert cert_inventory_availability() == "AVAILABLE"


# ---------------------------------------------------------------------------
# 2. Leaf DER inventory parsing
# ---------------------------------------------------------------------------

class TestLeafInventory:
    def test_fixture_fields(self) -> None:
        inventory = extract_leaf_inventory(_leaf_from_fixture())
        assert inventory["subject_cn"] == "test.local"
        assert inventory["issuer_cn"] == "test.local"
        assert inventory["self_signed"] is True
        assert inventory["version"] == 3
        assert inventory["serial"] == "5134241053A96E3C34432A6B183E9187B7C0DAA8"

    def test_fixture_validity_window(self) -> None:
        inventory = extract_leaf_inventory(_leaf_from_fixture())
        assert inventory["not_before"] == "2026-09-16T09:25:07Z"
        assert inventory["not_after"] == "2036-09-13T09:25:07Z"

    def test_fixture_signature_and_key(self) -> None:
        inventory = extract_leaf_inventory(_leaf_from_fixture())
        assert inventory["signature_algorithm"] == "sha256WithRSAEncryption"
        assert inventory["public_key_algorithm"] == "rsaEncryption"
        assert inventory["public_key_bits"] == 2048
        assert inventory["weak_key"] is False
        assert inventory["weak_signature"] is False

    def test_fixture_sans_include_types(self) -> None:
        inventory = extract_leaf_inventory(_leaf_from_fixture())
        assert inventory["sans"] == (
            {"type": "DNS", "value": "test.local"},
            {"type": "DNS", "value": "api.test.local"},
            {"type": "DNS", "value": "*.internal.test.local"},
        )

    def test_fingerprint_matches_der(self) -> None:
        import hashlib
        der = _leaf_from_fixture()
        inventory = extract_leaf_inventory(der)
        assert inventory["fingerprint_sha256"] == hashlib.sha256(der).hexdigest()

    def test_weak_key_and_signature_flagged(self) -> None:
        inventory = extract_leaf_inventory(_synthetic_cert(
            sig_oid="1.2.840.113549.1.1.5", key_bits=1024))
        assert inventory["weak_key"] is True
        assert inventory["weak_signature"] is True
        assert inventory["public_key_bits"] == 1024

    def test_strong_synthetic_cert_not_flagged(self) -> None:
        inventory = extract_leaf_inventory(_synthetic_cert(
            sig_oid="1.2.840.113549.1.1.11", key_bits=2048))
        assert inventory["weak_key"] is False
        assert inventory["weak_signature"] is False

    def test_expired_certificate_window(self) -> None:
        inventory = extract_leaf_inventory(_synthetic_cert(
            not_before="160101000000Z", not_after="170101000000Z"))
        assert inventory["not_before"] == "2016-01-01T00:00:00Z"
        assert inventory["not_after"] == "2017-01-01T00:00:00Z"

    def test_san_types_ip_and_uri(self) -> None:
        # DNS + IP in one GeneralNames sequence exercises the type mapping.
        san = _seq(_oid("2.5.29.17"),
                   _octet(_seq(_tlv(0x82, b"host.local"),
                               _tlv(0x87, bytes([127, 0, 0, 1])))))
        tbs_items = [
            _tlv(0xA0, _int(2)), _int(1),
            _seq(_oid("1.2.840.113549.1.1.11"), _null()),
            _name("host.local"),
            _seq(_utc("260101000000Z"), _utc("300101000000Z")),
            _name("host.local"),
            _seq(_seq(_oid("1.2.840.113549.1.1.1"), _null()),
                 _bitstring(_seq(_int((1 << 2047) | 1), _int(65537)))),
            _tlv(0xA3, _seq(san)),
        ]
        cert = _seq(_seq(*tbs_items),
                    _seq(_oid("1.2.840.113549.1.1.11"), _null()),
                    _bitstring(b"\x00" * 8))
        inventory = extract_leaf_inventory(cert)
        assert {"type": "DNS", "value": "host.local"} in inventory["sans"]
        assert {"type": "IP", "value": "127.0.0.1"} in inventory["sans"]

    def test_malformed_der_raises(self) -> None:
        with pytest.raises(CertInventoryUnavailableError):
            extract_leaf_inventory(b"not-a-certificate")

    def test_truncated_der_raises(self) -> None:
        der = _leaf_from_fixture()
        with pytest.raises(CertInventoryUnavailableError):
            extract_leaf_inventory(der[: len(der) // 2])


# ---------------------------------------------------------------------------
# 3. Chain-completeness honesty
# ---------------------------------------------------------------------------

class TestChainHonesty:
    def test_chain_support_matches_runtime(self) -> None:
        expected = sys.version_info >= (3, 13)
        assert chain_collection_supported() is expected

    def test_leaf_only_on_this_runtime(self) -> None:
        if sys.version_info >= (3, 13):
            pytest.skip("runtime exposes the presented chain")
        with _tls_loopback_server() as port:
            outcome = _run_inventory(port)
        assert outcome.chain_completeness == CHAIN_LEAF_ONLY
        assert outcome.chain_collection_supported is False
        payload = outcome.records[0].semantic_payload
        assert payload["chain_completeness"] == CHAIN_LEAF_ONLY
        assert "the server-presented" in payload["collection_note"]
        assert "COMPLETE" not in str(payload["chain_completeness"])
        assert "CHAIN_INCOMPLETE" not in str(payload).upper()
        assert payload.get("chain_complete") is None


# ---------------------------------------------------------------------------
# 4. Collection vs trust separation (positive + trust failure)
# ---------------------------------------------------------------------------

class TestCollectionAndTrust:
    def test_collection_completes_and_records_leaf(self) -> None:
        with _tls_loopback_server() as port:
            outcome = _run_inventory(port)
        assert outcome.terminal_state == "COMPLETED"
        assert outcome.completion_extent == EXTENT_FULL
        assert outcome.provider_started is True
        assert outcome.provider_interacted_with_target is True
        assert outcome.in_scope is True
        assert outcome.scope_root == "test.local"

    def test_collection_and_trust_are_separate_records(self) -> None:
        with _tls_loopback_server() as port:
            outcome = _run_inventory(port)
        types = [r.semantic_payload["record_type"] for r in outcome.records]
        assert types == [RECORD_TYPE_INVENTORY, RECORD_TYPE_TRUST]
        inventory_record, trust_record = outcome.records
        assert inventory_record.record_class == CLASS_TARGET_OBSERVATION
        assert inventory_record.record_kind == KIND_POSITIVE
        assert inventory_record.semantic_payload["trust_validation"] == "SEPARATE_RECORD"

    def test_self_signed_target_reports_untrusted_not_collection_failure(self) -> None:
        with _tls_loopback_server() as port:
            outcome = _run_inventory(port)
        assert outcome.terminal_state == "COMPLETED"
        assert outcome.trust_result == TRUST_UNTRUSTED
        assert outcome.trust_detail
        trust_record = outcome.records[1]
        assert trust_record.semantic_payload["trust_result"] == TRUST_UNTRUSTED
        assert trust_record.semantic_payload["collection_record_id"] == \
            outcome.records[0].observation_id

    def test_verify_trust_false_omits_trust_record(self) -> None:
        with _tls_loopback_server() as port:
            outcome = _run_inventory(port, verify_trust=False)
        assert outcome.terminal_state == "COMPLETED"
        assert outcome.trust_result is None
        assert len(outcome.records) == 1
        assert outcome.records[0].semantic_payload["record_type"] == \
            RECORD_TYPE_INVENTORY

    def test_evidence_captured_and_bound(self) -> None:
        evidence = EvidenceStore()
        with _tls_loopback_server() as port:
            outcome = _run_inventory(port, evidence_store=evidence)
        assert outcome.evidence_ref is not None
        assert outcome.records[0].evidence_refs == (outcome.evidence_ref,)

    def test_records_persisted_in_store(self) -> None:
        store = RecordStore(session_ref="sess:p3-05", process_boot_id="boot:p3-05")
        with _tls_loopback_server() as port:
            outcome = _run_inventory(port, record_store=store)
        for ref in outcome.record_refs:
            assert store.get(ref) is not None

    def test_trust_validation_positive_branch(self, monkeypatch) -> None:
        from aegis.fabric import cert_inventory as module

        der = _leaf_from_fixture()
        monkeypatch.setattr(
            module, "_read_presented",
            lambda *a, **k: ({"subject": ()}, der),
        )
        assert validate_trust("test.local", connect_host="127.0.0.1", port=1) == \
            (TRUST_VALIDATED, None)

    def test_trust_validation_untrusted_branch(self) -> None:
        with _tls_loopback_server() as port:
            result, detail = validate_trust(
                "test.local", connect_host="127.0.0.1", port=port)
        assert result == TRUST_UNTRUSTED
        assert detail

    def test_trust_validation_unreachable_branch(self) -> None:
        result, detail = validate_trust(
            "test.local", connect_host="127.0.0.1", port=_free_port())
        assert result == TRUST_UNAVAILABLE
        assert detail


# ---------------------------------------------------------------------------
# 5. Failure cases become honest coverage facts
# ---------------------------------------------------------------------------

class TestFailureCases:
    def test_out_of_scope_is_denied_without_connecting(self) -> None:
        # Server with max_accepts=1 would block forever if a connection arrived;
        # a DENIED result must not connect at all.
        with _tls_loopback_server(max_accepts=1) as port:
            outcome = _run_inventory(
                port, in_scope_roots=("other.example",),
                record_store=None, evidence_store=None)
        assert outcome.terminal_state == "DENIED"
        assert outcome.completion_extent == EXTENT_NONE
        assert outcome.provider_started is False
        assert outcome.provider_interacted_with_target is False
        assert outcome.in_scope is False
        assert len(outcome.records) == 1
        assert outcome.records[0].record_class == CLASS_COVERAGE_FACT
        assert outcome.records[0].record_kind == KIND_COULD_NOT_TEST
        assert outcome.records[0].semantic_payload["reason"] == "out-of-scope"

    def test_unreachable_port_is_unavailable(self) -> None:
        outcome = _run_inventory(
            _free_port(), record_store=None, evidence_store=None)
        assert outcome.terminal_state == "UNAVAILABLE"
        assert outcome.provider_started is False
        assert outcome.records[0].record_class == CLASS_COVERAGE_FACT
        assert outcome.records[0].semantic_payload["reason"] == "connection-failed"

    def test_non_tls_endpoint_is_unavailable(self) -> None:
        with _plain_tcp_server() as port:
            outcome = _run_inventory(
                port, verify_trust=False,
                record_store=None, evidence_store=None)
        assert outcome.terminal_state == "UNAVAILABLE"
        assert outcome.records[0].semantic_payload["reason"] == \
            "certificate-unavailable"
        assert outcome.provider_interacted_with_target is True

    def test_no_record_or_evidence_side_effects_on_failure(self) -> None:
        store = RecordStore(session_ref="sess:p3-05", process_boot_id="boot:p3-05")
        evidence = EvidenceStore()
        outcome = _run_inventory(
            _free_port(), record_store=store, evidence_store=evidence)
        assert outcome.evidence_ref is None
        assert len(outcome.records) == 1


# ---------------------------------------------------------------------------
# 6. Doctrine guardrails
# ---------------------------------------------------------------------------

class TestDoctrine:
    def test_no_confirmation_language_in_records(self) -> None:
        with _tls_loopback_server() as port:
            outcome = _run_inventory(port)
        assert outcome.terminal_state == "COMPLETED"
        for record in outcome.records:
            blob = repr(record.semantic_payload).upper()
            assert "CONFIRMED" not in blob
            assert "EXPLOITABLE" not in blob
            assert record.truth_authority_ceiling == "RECORD"

    def test_inventory_limitations_state_leaf_only(self) -> None:
        with _tls_loopback_server() as port:
            outcome = _run_inventory(port)
        inventory_record = outcome.records[0]
        assert "LEAF_ONLY" in " ".join(inventory_record.limitations)

    def test_certification_never_auto_promotes(self) -> None:
        assert pki_int_record("CERT-P3-05").status == CERTIFICATION_UNBOUND
        assert PROVIDER_VERSION == "1.0.0"
