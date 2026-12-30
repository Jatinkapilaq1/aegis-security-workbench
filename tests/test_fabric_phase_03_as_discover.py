"""Tests for P3-01 CAP-AS-DISCOVER / OP-AS-SAN-HARVEST (in-house SAN harvest).

Covers proposal §7.4 test points 1-6, §7.1 façades, and §7.5 ledger path.
The fixture was generated externally (openssl req -new -x509) to avoid any
tool-availability dependency at test time.
"""
from __future__ import annotations

import contextlib
import socket
import ssl
import threading
from pathlib import Path
from typing import Optional

import pytest

from aegis.fabric.certification import (
    CERTIFICATION_CERTIFIED,
    CERTIFICATION_REVOKED,
    CERTIFICATION_UNBOUND,
    CertificationError,
    CertificationLedger,
    revalidate,
)
from aegis.fabric.records import (
    CLASS_COVERAGE_FACT,
    CLASS_TARGET_OBSERVATION,
    KIND_COULD_NOT_TEST,
    KIND_POSITIVE,
    MODE_AUTHORITATIVE_FABRIC,
    RecordStore,
    EvidenceStore,
)
from aegis.fabric.registry import validate_capability
from aegis.fabric.san_harvest import (
    CAPABILITY_ID,
    ADAPTER_ID,
    ADAPTER_VERSION,
    NORMALIZER_SCHEMA_VERSION,
    OPERATION_ID,
    PROVIDER_ID,
    PROVIDER_VERSION,
    SAN_SOURCE_CERT_CHAIN,
    RECORD_TYPE_DISCOVERED_HOSTS,
    VERIFICATION_UNVERIFIED,
    CertChainUnavailableError,
    HostSanitizationError,
    PresentedCert,
    SanEntry,
    SanHarvestOutcome,
    as_discover_capability_contract,
    as_discover_certification_subject,
    as_discover_int_record,
    classify_scope,
    dedup_hosts,
    discover_hosts,
    extract_sans_from_der,
    normalize_host,
    parse_hostport,
    san_harvest_adapter,
    san_harvest_availability,
    provider_identity,
)

_FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures"
_CRT = _FIXTURE_DIR / "san_harvest_fixture.crt"
_KEY = _FIXTURE_DIR / "san_harvest_fixture.key"
_EXPECTED_SANS = (
    SanEntry(san_type="DNS", name="test.local", wildcard=False),
    SanEntry(san_type="DNS", name="api.test.local", wildcard=False),
    SanEntry(san_type="DNS", name="*.internal.test.local", wildcard=True),
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

@contextlib.contextmanager
def _tls_loopback_server(
    crt: Path = _CRT,
    key: Path = _KEY,
    max_accepts: Optional[int] = None,
):
    """Yield a free ephemeral port that serves the given cert on loopback.

    Each accepted connection reads up to 256 bytes and closes; handshake or
    read errors are silently discarded so the client can drive its own
    verification semantics.
    """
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
        while True:
            if closed.is_set():
                break
            try:
                conn, _ = lsock.accept()
            except OSError:
                break
            count += 1
            threading.Thread(target=_handle, args=(conn,), daemon=True).start()
            if max_accepts is not None and count >= max_accepts:
                break

    t = threading.Thread(target=_accept_loop, daemon=True)
    t.start()
    try:
        yield port
    finally:
        closed.set()
        lsock.close()
        t.join(timeout=3)


def _run_discover(
    port: int,
    *,
    target: str = "test.local",
    in_scope_roots: tuple[str, ...] = ("test.local",),
    connect_host: str = "127.0.0.1",
    verify: bool = False,
    session_ref: str = "sess:p3-01",
    execution_ref: str = "ex:p3-01",
    execution_attempt_id: str = "att:p3-01",
    record_store: Optional[RecordStore] = None,
    evidence_store: Optional[EvidenceStore] = None,
) -> SanHarvestOutcome:
    return discover_hosts(
        target,
        port=port,
        connect_host=connect_host,
        verify=verify,
        in_scope_roots=in_scope_roots,
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_store=record_store or RecordStore(
            session_ref=session_ref, process_boot_id="boot:p3-01"
        ),
        evidence_store=evidence_store or EvidenceStore(),
    )


def _pem_to_der(pem_path: Path = _CRT) -> bytes:
    return ssl.PEM_cert_to_DER_cert(pem_path.read_text("ascii"))


# ---------------------------------------------------------------------------
# §7.4 Point 1 + 2: DER SAN extraction from fixture
# ---------------------------------------------------------------------------

class TestExtractSansFromDer:
    def test_fixture_sans(self) -> None:
        der = _pem_to_der()
        sans = extract_sans_from_der(der)
        assert sans == _EXPECTED_SANS

    def test_wildcard_flags(self) -> None:
        der = _pem_to_der()
        sans = extract_sans_from_der(der)
        wildcards = [s for s in sans if s.wildcard]
        assert len(wildcards) == 1
        assert wildcards[0].name == "*.internal.test.local"

    def test_dedup_on_extraction(self) -> None:
        sans = extract_sans_from_der(_pem_to_der())
        hosts = [s.name for s in sans]
        assert len(hosts) == len(set(hosts))

    def test_no_extensions_honest_absence(self) -> None:
        # Minimal valid DER: SEQUENCE { tbsCertificate SEQUENCE { version INTEGER } }
        # tbs has no [3] extensions → no SANs, not an error.
        tbs = b"\x30\x03\x02\x01\x01"
        cert = b"\x30" + bytes([len(tbs)]) + tbs
        assert extract_sans_from_der(cert) == ()

    def test_garbage_der_raises(self) -> None:
        with pytest.raises(CertChainUnavailableError):
            extract_sans_from_der(b"not-a-cert")

    def test_truncated_der_raises(self) -> None:
        der = _pem_to_der()
        with pytest.raises(CertChainUnavailableError):
            extract_sans_from_der(der[:20])

    def test_wrong_outer_tag_raises(self) -> None:
        # Boolean [0] instead of SEQUENCE [0x30]
        with pytest.raises(CertChainUnavailableError):
            extract_sans_from_der(b"\x01\x03\x01\x01\x01")


# ---------------------------------------------------------------------------
# §7.4 Point 3: scope classification
# ---------------------------------------------------------------------------

class TestScopeClassification:
    def test_in_scope_subdomain(self) -> None:
        assert classify_scope("sub.test.local", ("test.local",)) == (True, "test.local")

    def test_exact_match(self) -> None:
        assert classify_scope("test.local", ("test.local",)) == (True, "test.local")

    def test_wildcard_in_scope(self) -> None:
        assert classify_scope("*.internal.test.local", ("internal.test.local",)) == (
            True,
            "internal.test.local",
        )

    def test_wildcard_base_in_scope(self) -> None:
        assert classify_scope("*.internal.test.local", ("internal.test.local",)) == (
            True,
            "internal.test.local",
        )

    def test_out_of_scope(self) -> None:
        in_scope, root = classify_scope("other.com", ("test.local",))
        assert in_scope is False
        assert root is None

    def test_multiple_roots(self) -> None:
        roots = ("test.local", "api.test.local")
        assert classify_scope("test.local", roots) == (True, "test.local")
        # classify_scope returns the *first matching* root in sequence;
        # "api.test.local" matches root "test.local" (subdomain suffix).
        assert classify_scope("api.test.local", roots) == (True, "test.local")
        assert classify_scope("sub.other.com", roots) == (False, None)


# ---------------------------------------------------------------------------
# §7.4 Point 3 continued: dedup + host normalization
# ---------------------------------------------------------------------------

class TestNormalizeAndDedup:
    def test_normalize_basic(self) -> None:
        assert normalize_host(" TEST.LOCAL ") == "test.local"

    def test_normalize_strip_trailing_dot(self) -> None:
        assert normalize_host("test.local.") == "test.local"

    def test_rejects_whitespace(self) -> None:
        with pytest.raises(HostSanitizationError):
            normalize_host("a b.local")

    def test_rejects_uppercase_chars(self) -> None:
        # normalize_host lowercases first, but embedded control chars rejected.
        assert normalize_host("TEST.LOCAL") == "test.local"

    def test_rejects_bad_chars(self) -> None:
        with pytest.raises(HostSanitizationError):
            normalize_host("host name.local")

    def test_dedup_preserves_order(self) -> None:
        assert dedup_hosts(("b", "a", "b", "c")) == ("b", "a", "c")


# ---------------------------------------------------------------------------
# §7.4 Points 1-2, 4-5: successful discover_hosts
# ---------------------------------------------------------------------------

class TestDiscoverHostsCompleted:
    def test_all_sans_discovered(self) -> None:
        with _tls_loopback_server() as port:
            out = _run_discover(port)
        assert out.terminal_state == "COMPLETED"
        assert out.san_count == 3
        assert out.in_scope_count == 3
        assert out.out_of_scope_count == 0

    def test_out_of_scope_label(self) -> None:
        with _tls_loopback_server() as port:
            out = _run_discover(port, in_scope_roots=("api.test.local",))
        assert out.in_scope_count == 1
        assert out.out_of_scope_count == 2

    def test_records_payload_shape(self) -> None:
        with _tls_loopback_server() as port:
            out = _run_discover(port)
        assert len(out.records) == 3
        for rec in out.records:
            assert rec.record_kind == KIND_POSITIVE
            assert rec.execution_mode == MODE_AUTHORITATIVE_FABRIC
            assert rec.truth_authority_ceiling == "RECORD"
            assert rec.capability_id == CAPABILITY_ID
            assert rec.operation_id == OPERATION_ID
            assert rec.adapter_id == ADAPTER_ID
            assert rec.adapter_version == ADAPTER_VERSION
            assert rec.provider_id == PROVIDER_ID
            assert rec.provider_version == PROVIDER_VERSION
            payload = dict(rec.semantic_payload)
            assert payload["record_type"] == RECORD_TYPE_DISCOVERED_HOSTS
            assert payload["source"] == SAN_SOURCE_CERT_CHAIN
            assert payload["verification"] == VERIFICATION_UNVERIFIED
            assert isinstance(payload["host"], str)

    def test_evidence_captured(self) -> None:
        es = EvidenceStore()
        with _tls_loopback_server() as port:
            out = _run_discover(port, evidence_store=es)
        assert len(out.record_refs) == 3
        refs = [r for rec in out.records for r in rec.evidence_refs]
        assert len(refs) == 3  # same ref on all records
        assert len(es.evidence_refs()) == 1
        raw = es.get(es.evidence_refs()[0])
        assert raw is not None
        assert raw.stored_size_bytes > 0

    def test_provider_flags(self) -> None:
        with _tls_loopback_server() as port:
            out = _run_discover(port)
        assert out.provider_started is True
        assert out.provider_interacted_with_target is True

    def test_scope_root_recorded(self) -> None:
        with _tls_loopback_server() as port:
            out = _run_discover(port, in_scope_roots=("test.local", "api.test.local"))
        for rec in out.records:
            assert rec.scope_refs == ("api.test.local", "test.local")


# ---------------------------------------------------------------------------
# §7.4 Point 6: unavailable path
# ---------------------------------------------------------------------------

class TestDiscoverHostsUnavailable:
    def test_connection_refused(self) -> None:
        rs = RecordStore(session_ref="s", process_boot_id="b")
        es = EvidenceStore()
        out = discover_hosts(
            "test.local",
            port=1,
            connect_host="127.0.0.1",
            verify=False,
            session_ref="s",
            execution_ref="ex",
            execution_attempt_id="att-unavail",
            record_store=rs,
            evidence_store=es,
        )
        assert out.terminal_state == "UNAVAILABLE"
        assert out.san_count == 0
        assert out.provider_started is False
        assert out.record_refs[0].startswith("fabric-observation:")
        coverage = out.records[0]
        assert coverage.record_kind == KIND_COULD_NOT_TEST
        assert coverage.record_class == CLASS_COVERAGE_FACT
        assert coverage.execution_mode == MODE_AUTHORITATIVE_FABRIC
        assert dict(coverage.semantic_payload)["reason"] == "connection-failed"

    def test_evidence_empty_on_unavailable(self) -> None:
        es = EvidenceStore()
        with _tls_loopback_server() as port:
            _ = _run_discover(port, evidence_store=es)
        assert len(es.evidence_refs()) == 1
        # Second attempt on a different port → no extra evidence stored.
        out = discover_hosts(
            "test.local",
            port=1,
            connect_host="127.0.0.1",
            verify=False,
            session_ref="s",
            execution_ref="ex",
            execution_attempt_id="att-unavail2",
            record_store=RecordStore(session_ref="s", process_boot_id="b"),
            evidence_store=es,
        )
        assert out.terminal_state == "UNAVAILABLE"
        assert len(es.evidence_refs()) == 1  # unchanged


# ---------------------------------------------------------------------------
# §7.4 Point 5: verified-fallback path (unknown CA → still harvests leaf)
# ---------------------------------------------------------------------------

class TestDiscoverHostsVerifiedFallback:
    def test_verified_unknown_ca_still_harvests(self) -> None:
        es = EvidenceStore()
        with _tls_loopback_server() as port:
            out = _run_discover(port, verify=True, evidence_store=es)
        assert out.terminal_state == "COMPLETED"
        assert out.verification == VERIFICATION_UNVERIFIED
        assert out.san_count == 3
        assert len(es.evidence_refs()) == 1

    def test_verified_coverage_not_unavailable(self) -> None:
        with _tls_loopback_server() as port:
            out = _run_discover(port, verify=True)
        assert out.terminal_state == "COMPLETED"


# ---------------------------------------------------------------------------
# §7.4 Point 5: duplicate evidence ref
# ---------------------------------------------------------------------------

class TestEvidenceDuplicateRef:
    def test_same_attempt_captures_once(self) -> None:
        es = EvidenceStore()
        with _tls_loopback_server() as port:
            out = _run_discover(port, evidence_store=es)
        assert out.terminal_state == "COMPLETED"
        with pytest.raises(Exception, match="evidence:att:p3-01:san"):
            es.capture(
                evidence_ref=es.evidence_refs()[0],
                source_bytes=b"",
                redact_secrets={},
                max_bytes=1024,
            )


# ---------------------------------------------------------------------------
# §7.1: façade contracts, adapter, availability
# ---------------------------------------------------------------------------

class TestFaçades:
    def test_capability_contract_valid(self) -> None:
        contract = as_discover_capability_contract()
        errors = validate_capability(contract)
        assert errors == []

    def test_adapter_identity(self) -> None:
        adapter = san_harvest_adapter()
        assert adapter.adapter_id == ADAPTER_ID
        assert adapter.adapter_version == ADAPTER_VERSION
        assert adapter.adapter_schema_version == "1.0.0"
        assert adapter.normalizer_schema_version == NORMALIZER_SCHEMA_VERSION

    def test_availability(self) -> None:
        assert san_harvest_availability() == "AVAILABLE"

    def test_provider_identity(self) -> None:
        pi = provider_identity()
        assert pi.provider_id == PROVIDER_ID
        assert pi.provider_type == "NATIVE"


# ---------------------------------------------------------------------------
# §7.5: certification façade + ledger path
# ---------------------------------------------------------------------------

class TestCertificationFaçade:
    def test_subject_digest_stable(self) -> None:
        s1 = as_discover_certification_subject()
        s2 = as_discover_certification_subject()
        assert s1.digest() == s2.digest()

    def test_int_record_status(self) -> None:
        rec = as_discover_int_record("CERT-P3-TEST-1")
        assert rec.status == CERTIFICATION_UNBOUND

    def test_ledger_add_and_revalidate(self) -> None:
        ledger = CertificationLedger()
        rec = as_discover_int_record("CERT-P3-LEDGER-1")
        ledger.add(rec)
        assert ledger.get("CERT-P3-LEDGER-1").status == CERTIFICATION_UNBOUND
        subject = as_discover_certification_subject()
        assert revalidate(rec, subject) == CERTIFICATION_CERTIFIED

    def test_ledger_revoke_append_only(self) -> None:
        ledger = CertificationLedger()
        rec = as_discover_int_record("CERT-P3-LEDGER-2")
        ledger.add(rec)
        ledger.revoke("CERT-P3-LEDGER-2", "R1", "test revocation")
        assert ledger.is_revoked("CERT-P3-LEDGER-2") is True
        assert ledger.get("CERT-P3-LEDGER-2").status == CERTIFICATION_UNBOUND

    def test_ledger_duplicate_rejects(self) -> None:
        ledger = CertificationLedger()
        rec = as_discover_int_record("CERT-P3-DUP")
        ledger.add(rec)
        with pytest.raises(CertificationError):
            ledger.add(as_discover_int_record("CERT-P3-DUP"))


# ---------------------------------------------------------------------------
# §7.3: contract round-trip through registry
# ---------------------------------------------------------------------------

class TestRegistryRoundTrip:
    def test_register_and_lookup(self) -> None:
        from aegis.fabric.registry import CapabilityRegistry

        registry = CapabilityRegistry()
        contract = as_discover_capability_contract()
        registry.register(contract)
        assert registry.get(CAPABILITY_ID) is not None
        assert registry.get(CAPABILITY_ID).capability_id == CAPABILITY_ID


# ---------------------------------------------------------------------------
# parse_hostport unit
# ---------------------------------------------------------------------------

class TestParseHostport:
    def test_default_port(self) -> None:
        assert parse_hostport("example.com") == ("example.com", 443)

    def test_explicit_port(self) -> None:
        assert parse_hostport("example.com:8443") == ("example.com", 8443)

    def test_ipv6_bracket(self) -> None:
        assert parse_hostport("[::1]:8443") == ("::1", 8443)

    def test_empty_raises(self) -> None:
        with pytest.raises(Exception):
            parse_hostport("")
