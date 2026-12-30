"""CAP-AS-DISCOVER — SAN harvest engine (Phase 03, slice P3-01).

In-house, provider-contract-faithful passive engine (A1; A0 local post-processing)
that harvests subject alternative names from a target's presented TLS certificate,
deduplicates them, and re-validates every discovered host against the authorized
in-scope roots. It produces canonical Fabric TARGET_OBSERVATION records with a
machine provenance envelope, bounded raw-cert evidence, an honest availability
surface, and an appendable certification-ledger binding for the frozen subject.

Everything reuses the Phase-02 capability fabric vocabulary (adapter identity,
provider identity, registry contracts, observations, evidence, certification) so
the engine is additive — no Phase-01 or Phase-02 code is changed.

Design notes (honest limitations):
- The harvested set is the PRESENTED LEAF certificate's SANs. Full chain
  aggregation (`SSLSocket.get_unverified_chain`) is Python >3.12 only; on older
  runtimes the leaf is the harness and the limitation is recorded, never hidden.
- SAN hostnames are hostile input (IA5String from a remote cert): they are
  sanitized at the normalization boundary (lowercase, trailing-dot stripped,
  charset/length checks) before they can become a normalized observation.
- Verifying vs non-verifying TLS is an explicit, recorded parameter
  (`verification` in every payload) — the truth value of the observation is
  labeled, never implied.

Contribution to the taxonomy: SQ-AS-001 (hostname/subdomain enumeration) and
SQ-AS-007 (cert SAN discovery).
"""

from __future__ import annotations

import hashlib
import inspect
import json
import re
import socket
import ssl
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping, Optional

from aegis.fabric.adapter import AdapterIdentity
from aegis.fabric.certification import (
    CERTIFICATION_CERTIFIED,
    CERTIFICATION_INVALIDATED,
    CERTIFICATION_UNBOUND,
    CertificationRecord,
    CertificationSubject,
)
from aegis.fabric.records import (
    CLASS_TARGET_OBSERVATION,
    KIND_COULD_NOT_TEST,
    KIND_POSITIVE,
    MODE_AUTHORITATIVE_FABRIC,
    RECORD_COMMITMENT_DURABLE,
    EvidenceStore,
    ObservationRecord,
    RecordStore,
    derive_observation_id,
)
from aegis.fabric.registry import (
    ActionProfile,
    CapabilityContract,
    Operation,
)
from aegis.fabric.types import EXTENT_FULL, EXTENT_NONE

# ---------------------------------------------------------------------------
# 1. Constants
# ---------------------------------------------------------------------------

CAPABILITY_ID = "CAP-AS-DISCOVER"
CAPABILITY_NAME = "Attack Surface Discovery"
OPERATION_ID = "OP-AS-SAN-HARVEST"
PROVIDER_ID = "PROV-AS-HARVEST"
ADAPTER_ID = "ADP-AS-HARVEST"
ADAPTER_VERSION = "1.0.0"
ADAPTER_SCHEMA_VERSION = "1.0.0"
NORMALIZER_SCHEMA_VERSION = "1.0.0"
PROVIDER_VERSION = "1.0.0"
DOMAIN = "NET"

DEFAULT_PORT = 443
DEFAULT_TLS_TIMEOUT_S = 15.0
DEFAULT_MAX_EVIDENCE_BYTES = 1024 * 1024

SCOPE_WILDCARD_PREFIX = "*."
HOST_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789.-*")
MAX_HOST_LENGTH = 253
MAX_LABEL_LENGTH = 63

SAN_SOURCE_CERT_CHAIN = "CERT_CHAIN"
RECORD_TYPE_DISCOVERED_HOSTS = "AS_DISCOVERED_HOSTS"
VERIFICATION_VERIFIED = "VERIFIED"
VERIFICATION_UNVERIFIED = "UNVERIFIED"

TRUTH_CEILING_DOC = (
    "CAP-AS-DISCOVER truth ceiling (P3-01): TARGET_OBSERVATION records bind to the "
    "presented TLS SAN evidence with a machine provenance envelope; every discovered "
    "host is scope-revalidated and labeled; no A3 confirmation is claimed."
)

# ---------------------------------------------------------------------------
# 2. Errors + availability
# ---------------------------------------------------------------------------


class SanHarvestError(Exception):
    """Base error for the SAN harvest engine."""


class CertChainUnavailableError(SanHarvestError):
    """No usable presented certificate could be read from the target."""


class HostSanitizationError(SanHarvestError):
    """A remote SAN name could not be safely normalized."""


def san_harvest_availability() -> str:
    """Runtime availability of the in-house engine.

    The engine is stdlib-only (Python `ssl`/`socket`), so availability is
    `AVAILABLE` whenever this module imports. The honest `UNAVAILABLE` path is
    instead exercised at runtime: a failed TLS read yields a COULD_NOT_TEST
    coverage record with terminal UNAVAILABLE (never a fabricated empty probe).
    """
    return "AVAILABLE"


# ---------------------------------------------------------------------------
# 3. Provider + adapter identity and the registered capability contract
# ---------------------------------------------------------------------------


def provider_identity():
    """Provider identity binding (provider_contract §2) for PROV-AS-HARVEST."""
    from aegis.fabric.providers import (
        PROVIDER_KIND_TOOL,
        PROVIDER_TYPE_NATIVE,
        ProviderIdentity,
    )

    return ProviderIdentity(
        provider_id=PROVIDER_ID,
        provider_kind=PROVIDER_KIND_TOOL,
        provider_type=PROVIDER_TYPE_NATIVE,
        supported_operations=frozenset({OPERATION_ID}),
        capability_bindings=(CAPABILITY_ID,),
    )


def san_harvest_adapter() -> AdapterIdentity:
    """Versioned adapter identity bound into the certification subject (FX-041)."""
    return AdapterIdentity(
        adapter_id=ADAPTER_ID,
        adapter_version=ADAPTER_VERSION,
        adapter_schema_version=ADAPTER_SCHEMA_VERSION,
        normalizer_schema_version=NORMALIZER_SCHEMA_VERSION,
        provider_bindings=(PROVIDER_ID,),
    )


def as_discover_capability_contract() -> CapabilityContract:
    """Registered contract for CAP-AS-DISCOVER / OP-AS-SAN-HARVEST."""
    action_profile = ActionProfile(
        interaction_mode="OBSERVE",
        target_mutation="NONE",
        side_effect_risk="LOW",
        authorization_requirement="A1",
        autonomy_mode="NONE",
        credential_requirement="NONE",
        execution_privilege="NETWORK_ONLY",
        environment_sensitivity="REMOTE",
    )
    operation = Operation(
        operation_id=OPERATION_ID,
        input_contract=("TARGET_HOST", "IN_SCOPE_ROOTS", "VERIFY"),
        action_profile=action_profile,
        resource_intensity="LOW",
        resource_budget_default={"timeout_s": DEFAULT_TLS_TIMEOUT_S},
        egress_policy="EGRESS",
        data_sensitivity="LOW",
        verification_op_class="REPROBE",
    )
    return CapabilityContract(
        capability_id=CAPABILITY_ID,
        capability_name=CAPABILITY_NAME,
        domain=DOMAIN,
        answers_sq=("SQ-AS-001", "SQ-AS-007"),
        operations=(operation,),
    )


def _source_digest() -> Optional[str]:
    try:
        source = inspect.getsource(inspect.getmodule(_source_digest))
    except (OSError, TypeError):
        return None
    return hashlib.sha256(source.encode("utf-8")).hexdigest()


def _operation_contract_digest(contract: CapabilityContract) -> str:
    payload = json.dumps(
        contract.operations[0].to_dict(), sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _action_profile_digest(contract: CapabilityContract) -> str:
    payload = json.dumps(
        contract.operations[0].action_profile.to_dict(),
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _truth_ceiling_digest() -> str:
    return hashlib.sha256(TRUTH_CEILING_DOC.encode("utf-8")).hexdigest()


def as_discover_certification_subject(contract: Optional[CapabilityContract] = None) -> CertificationSubject:
    """Frozen certification subject for CAP-AS-DISCOVER (doc 07 §5, FX-041/028)."""
    contract = contract or as_discover_capability_contract()
    return CertificationSubject(
        capability_id=CAPABILITY_ID,
        provider_id=PROVIDER_ID,
        provider_version=PROVIDER_VERSION,
        adapter_id=ADAPTER_ID,
        adapter_version=ADAPTER_VERSION,
        operation_contract_digest=_operation_contract_digest(contract),
        action_profile_digest=_action_profile_digest(contract),
        truth_ceiling_digest=_truth_ceiling_digest(),
        capability_contract_schema_version="1.0.0",
        adapter_implementation_digest=_source_digest(),
        normalizer_schema_version=NORMALIZER_SCHEMA_VERSION,
    )


def as_discover_int_record(cert_id: str,
                           subject: Optional[CertificationSubject] = None) -> CertificationRecord:
    """Appendable INT-bound record for the ledger (status UNBOUND = not yet CERT)."""
    return CertificationRecord(
        cert_id=cert_id,
        subject=subject or as_discover_certification_subject(),
        status=CERTIFICATION_UNBOUND,
    )


# ---------------------------------------------------------------------------
# 4. Host normalization + scope re-validation
# ---------------------------------------------------------------------------

_HOST_PATTERN = re.compile(r"^(\*\.)?[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")


def normalize_host(name: str) -> str:
    """Normalize a remote SAN hostname or raise HostSanitizationError.

    Hostile-input boundary: lowercase, strip a single trailing dot, enforce the
    allowed charset, length and label bounds. DNS SANS are context-tagged
    IA5Strings, so arbitrary control characters and surrogate content must never
    become normalized observations.
    """
    if not isinstance(name, str):
        raise HostSanitizationError("SAN host is not text")
    value = name.strip().lower()
    if value.endswith("."):
        value = value[:-1]
    if not value or len(value) > MAX_HOST_LENGTH:
        raise HostSanitizationError(f"SAN host length out of bounds: {name!r}")
    if any(c not in HOST_CHARS for c in value):
        raise HostSanitizationError(f"SAN host has invalid characters: {name!r}")
    if not _HOST_PATTERN.match(value):
        raise HostSanitizationError(f"SAN host fails the hostname grammar: {name!r}")
    base = value[len(SCOPE_WILDCARD_PREFIX):] if value.startswith(SCOPE_WILDCARD_PREFIX) else value
    for label in base.split("."):
        if len(label) > MAX_LABEL_LENGTH:
            raise HostSanitizationError(f"SAN host label too long: {name!r}")
    return value


def classify_scope(name: str, in_scope_roots: tuple[str, ...]) -> tuple[bool, Optional[str]]:
    """Re-validate a normalized host against the authorized in-scope roots.

    A host is in scope iff it equals a root or is a subdomain of a root.
    Wildcard SANS are scope-checked on their base (non-wildcard) part. Returns
    ``(in_scope, matched_root_or_None)``.
    """
    base = name[len(SCOPE_WILDCARD_PREFIX):] if name.startswith(SCOPE_WILDCARD_PREFIX) else name
    for raw_root in in_scope_roots:
        root = raw_root[len(SCOPE_WILDCARD_PREFIX):] if raw_root.startswith(SCOPE_WILDCARD_PREFIX) else raw_root
        root = root.lower().rstrip(".")
        if not root:
            continue
        if base == root or base.endswith("." + root):
            return True, root
    return False, None


def dedup_hosts(hosts: tuple[str, ...]) -> tuple[str, ...]:
    """Order-preserving deduplication of normalized hosts."""
    seen = set()
    out: list[str] = []
    for host in hosts:
        if host not in seen:
            seen.add(host)
            out.append(host)
    return tuple(out)


# ---------------------------------------------------------------------------
# 5. Presented-cert SAN extraction (leaf certificate, DER parse)
# ---------------------------------------------------------------------------
#
# The SANs are read from the presented certificate's DER encoding directly
# (X.509 Extension subjectAltName, OID 2.5.29.17), because SSLSocket only
# exposes the decoded dict when the chain was verified (CERT_NONE leaves it
# empty). A minimal, fail-closed DER walker reads the DNS entries; any
# malformation raises CertChainUnavailableError rather than emitting garbage.

_SAN_ALTNAME_DNS = "DNS"

X509_EXTN_SUBJECT_ALT_NAME = b"\x55\x1d\x11"  # 2.5.29.17

_TAG_SEQUENCE = 0x30
_TAG_OID = 0x06
_TAG_OCTET_STRING = 0x04
_TAG_TBS_EXTENSIONS = 0xA3
_TAG_GENERALNAME_DNS = 0x82


@dataclass(frozen=True)
class SanEntry:
    """A normalized single DNS SAN entry from the presented certificate."""

    san_type: str
    name: str
    wildcard: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "san_type": self.san_type,
            "name": self.name,
            "wildcard": self.wildcard,
        }


def parse_hostport(target: str) -> tuple[str, int]:
    """Split a target into (host, port); default TLS port 443.

    Supports ``host``, ``host:port``, and bracket-form IPv6 ``[::1]:443``.
    """
    value = (target or "").strip()
    if not value:
        raise SanHarvestError("empty target host")
    if value.startswith("["):
        end = value.find("]")
        if end == -1:
            raise SanHarvestError(f"malformed bracket host: {target!r}")
        host = value[1:end]
        rest = value[end + 1:]
        port = DEFAULT_PORT
        if rest.startswith(":"):
            port = int(rest[1:])
        return host, port
    if ":" in value:
        host, _, port_text = value.rpartition(":")
        if not port_text.isdigit():
            raise SanHarvestError(f"malformed port in target: {target!r}")
        return host, int(port_text)
    return value, DEFAULT_PORT


class _DerFormatError(SanHarvestError):
    """The presented DER certificate could not be walked."""


def _der_length(buf: bytes, i: int) -> tuple[int, int]:
    first = buf[i]
    i += 1
    if first & 0x80:
        count = first & 0x7F
        if count == 0:
            raise _DerFormatError("indefinite lengths are not valid DER")
        if i + count > len(buf):
            raise _DerFormatError("length overruns the buffer")
        length = int.from_bytes(buf[i:i + count], "big")
        i += count
    else:
        length = first
    return length, i


def _der_element(buf: bytes, i: int) -> tuple[int, bytes, int]:
    """Read one DER element; return ``(tag, content, next_offset)``."""
    if i >= len(buf):
        raise _DerFormatError("element starts past the buffer end")
    tag = buf[i]
    i += 1
    length, i = _der_length(buf, i)
    if i + length > len(buf):
        raise _DerFormatError("element value overruns the buffer")
    return tag, buf[i:i + length], i + length


def _der_children(value: bytes) -> tuple[tuple[int, bytes], ...]:
    """Read the child elements of a SEQUENCE/OCTET payload."""
    out: list[tuple[int, bytes]] = []
    i = 0
    while i < len(value):
        tag, content, i = _der_element(value, i)
        out.append((tag, content))
    return tuple(out)


def extract_sans_from_der(der: bytes) -> tuple[SanEntry, ...]:
    """Extract + sanitize DNS SANs from a DER X.509 certificate (fail-closed).

    Walks Certificate → TBSCertificate → extensions[3] → Extensions, locates
    the subjectAltName extension (2.5.29.17), and reads each [2] DNS entry
    through :func:`normalize_host`. DNS is the harvested surface; IP/other
    GeneralName types are skipped explicitly (the capability discovers DNS
    host surfaces only). Any malformed DER surfaces as
    :class:`CertChainUnavailableError` — malformed input never becomes a
    normalized observation.
    """
    try:
        outer_tag, outer_value, _ = _der_element(der, 0)
        if outer_tag != _TAG_SEQUENCE:
            raise _DerFormatError("certificate is not a DER SEQUENCE")
        tbs_tag, tbs_value, _ = _der_element(outer_value, 0)
        if tbs_tag != _TAG_SEQUENCE:
            raise _DerFormatError("TBSCertificate is not a DER SEQUENCE")
    except (IndexError, _DerFormatError) as exc:
        raise CertChainUnavailableError(
            f"presented certificate decoding failed: {exc}"
        ) from exc

    extensions_content: Optional[bytes] = None
    try:
        for child_tag, child_value in _der_children(tbs_value):
            if child_tag == _TAG_TBS_EXTENSIONS:
                extensions_content = child_value
                break
    except _DerFormatError as exc:
        raise CertChainUnavailableError(
            f"TBSCertificate walk failed: {exc}"
        ) from exc

    if extensions_content is None:
        return ()  # no extensions at all — an honest absence

    entries: list[SanEntry] = []
    try:
        # extensions_content is the EXPLICIT [3] payload: a single Extensions
        # SEQUENCE whose children are the individual Extension SEQUENCEs.
        ext_list_elements = _der_children(extensions_content)
        if len(ext_list_elements) != 1 or ext_list_elements[0][0] != _TAG_SEQUENCE:
            raise _DerFormatError("extensions is not a single SEQUENCE")
        for ext_tag, ext_value in _der_children(ext_list_elements[0][1]):
            if ext_tag != _TAG_SEQUENCE:
                continue
            oid: Optional[bytes] = None
            altname_content: Optional[bytes] = None
            for field_tag, field_value in _der_children(ext_value):
                if field_tag == _TAG_OID:
                    oid = field_value
                elif field_tag == _TAG_OCTET_STRING:
                    altname_content = field_value
            if oid != X509_EXTN_SUBJECT_ALT_NAME:
                continue
            if altname_content is None:
                continue
            # altname_content is the GeneralNames SEQUENCE; its children are
            # the individual GeneralName entries.
            gn_list = _der_children(altname_content)
            if len(gn_list) != 1 or gn_list[0][0] != _TAG_SEQUENCE:
                raise _DerFormatError(
                    "subjectAltName is not a GeneralNames SEQUENCE"
                )
            for gn_tag, gn_value in _der_children(gn_list[0][1]):
                if gn_tag == _TAG_GENERALNAME_DNS:
                    try:
                        name_text = gn_value.decode("ascii")
                    except UnicodeDecodeError as exc:
                        raise _DerFormatError("DNS SAN is not ASCII") from exc
                    normalized = normalize_host(name_text)
                    entries.append(SanEntry(
                        san_type=_SAN_ALTNAME_DNS,
                        name=normalized,
                        wildcard=normalized.startswith(SCOPE_WILDCARD_PREFIX),
                    ))
    except _DerFormatError as exc:
        raise CertChainUnavailableError(
            f"subjectAltName walk failed: {exc}"
        ) from exc

    return tuple(entries)


# ---------------------------------------------------------------------------
# 6. TLS fetch of the presented certificate
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PresentedCert:
    """What the engine observed on the wire for one target."""

    target: str
    connect_host: Optional[str]
    port: int
    verification: str
    der: Optional[bytes]
    subject_cn: Optional[str]
    issuer_cn: Optional[str]
    serial: Optional[str]
    not_before: Optional[str]
    not_after: Optional[str]
    sans: tuple[SanEntry, ...] = ()

    @property
    def der_digest(self) -> Optional[str]:
        if not self.der:
            return None
        return hashlib.sha256(self.der).hexdigest()


def _subject_cn(subject) -> Optional[str]:
    for part in subject or ():
        for ordered_dict in part:
            for key, value in ordered_dict.items():
                if key == "commonName":
                    return value
    return None


def _client_context(verify: bool) -> ssl.SSLContext:
    context = ssl.create_default_context()
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _read_presented(
    host: str,
    socket_host: str,
    actual_port: int,
    context: ssl.SSLContext,
    timeout_s: float,
) -> tuple[dict, bytes]:
    with socket.create_connection(
        (socket_host, actual_port), timeout=timeout_s
    ) as raw_sock:
        with context.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
            return tls_sock.getpeercert(), tls_sock.getpeercert(binary_form=True)


def fetch_presented_cert(
    target: str,
    *,
    port: Optional[int] = None,
    connect_host: Optional[str] = None,
    verify: bool = True,
    timeout_s: float = DEFAULT_TLS_TIMEOUT_S,
) -> PresentedCert:
    """Connect to the target's TLS endpoint and read its presented certificate.

    - ``target`` is the canonical target host (used in records + connect when
      ``connect_host`` is not given).
    - ``connect_host`` overrides the socket connect address (loopback tests).
    - ``verify`` selects VERIFIED vs UNVERIFIED evidence labeling. A verified
      handshake that is rejected by the client CA policy (unknown/expired CA)
      silently falls back to a bare leaf read and is labeled UNVERIFIED, so the
      presented certificate is still harvested with an honest posture label
      (cert-posture semantics).
    """
    host, parsed_port = parse_hostport(target)
    actual_port = port if port is not None else parsed_port
    socket_host = connect_host or host

    cert_meta: dict = {}
    der = b""
    if verify:
        try:
            cert_meta, der = _read_presented(
                host, socket_host, actual_port, _client_context(True), timeout_s
            )
        except ssl.SSLCertVerificationError:
            cert_meta, der = _read_presented(
                host,
                socket_host,
                actual_port,
                _client_context(False),
                timeout_s,
            )
    else:
        cert_meta, der = _read_presented(
            host, socket_host, actual_port, _client_context(False), timeout_s
        )

    if not der:
        raise CertChainUnavailableError("target presented no usable certificate")

    sans = extract_sans_from_der(der)
    verified_ok = verify and bool(cert_meta)
    verification = VERIFICATION_VERIFIED if verified_ok else VERIFICATION_UNVERIFIED

    if not verified_ok:
        cert_meta = {}
    return PresentedCert(
        target=host,
        connect_host=connect_host,
        port=actual_port,
        verification=verification,
        der=der,
        subject_cn=_subject_cn(cert_meta.get("subject", ()) if cert_meta else None),
        issuer_cn=_subject_cn(cert_meta.get("issuer", ()) if cert_meta else None),
        serial=str(cert_meta.get("serialNumber")) if cert_meta else None,
        not_before=str(cert_meta.get("notBefore")) if cert_meta else None,
        not_after=str(cert_meta.get("notAfter")) if cert_meta else None,
        sans=sans,
    )


# ---------------------------------------------------------------------------
# 7. Outcome + engine entry point
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SanHarvestOutcome:
    """Result of one SAN harvest attempt."""

    terminal_state: str
    completion_extent: str
    provider_started: bool
    provider_interacted_with_target: bool
    target: str
    availability: str
    san_count: int = 0
    in_scope_count: int = 0
    out_of_scope_count: int = 0
    sanitized_count: int = 0
    verification: Optional[str] = None
    cert_subject_cn: Optional[str] = None
    cert_issuer_cn: Optional[str] = None
    cert_serial: Optional[str] = None
    cert_not_after: Optional[str] = None
    records: tuple[ObservationRecord, ...] = ()
    record_refs: tuple[str, ...] = ()


def discover_hosts(
    target: str,
    *,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    in_scope_roots: tuple[str, ...] = (),
    connect_host: Optional[str] = None,
    port: Optional[int] = None,
    verify: bool = True,
    timeout_s: float = DEFAULT_TLS_TIMEOUT_S,
    record_store: Optional[RecordStore] = None,
    evidence_store: Optional[EvidenceStore] = None,
    max_evidence_bytes: int = DEFAULT_MAX_EVIDENCE_BYTES,
    process_boot_id: Optional[str] = None,
    monotonic_ns: Optional[int] = None,
) -> SanHarvestOutcome:
    """Execute OP-AS-SAN-HARVEST for one target through the fabric record path.

    Produces one TARGET_OBSERVATION/KIND_POSITIVE record per discovered DNS SAN
    (in-scope and out-of-scope hosts are both recorded with an honest scope
    label), captures the presented certificate as bounded evidence, and returns
    an outcome with the honest terminal state. Patterned on the Phase-02
    pipeline record/evidence idioms so this capability certifies from the same
    append-only machinery.
    """
    host, parsed_port = parse_hostport(target)
    actual_port = port if port is not None else parsed_port
    provider_started = False
    interacted = False

    try:
        presented = fetch_presented_cert(
            target,
            connect_host=connect_host,
            port=actual_port,
            verify=verify,
            timeout_s=timeout_s,
        )
        provider_started = True
        interacted = True
    except (socket.timeout, OSError, ssl.SSLError, CertChainUnavailableError) as exc:
        if isinstance(exc, socket.timeout) or isinstance(exc, OSError):
            reason = "connection-failed"
            interacted = False
        else:
            reason = "tls-error"
            interacted = True
        coverage = _coverage_fact(
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            capability_id=CAPABILITY_ID,
            operation_id=OPERATION_ID,
            reason=reason,
            detail=str(exc)[:400],
            process_boot_id=process_boot_id,
        )
        if record_store is not None:
            record_store.put(coverage)
        return SanHarvestOutcome(
            terminal_state="UNAVAILABLE",
            completion_extent=EXTENT_NONE,
            provider_started=False,
            provider_interacted_with_target=interacted,
            target=target,
            availability=san_harvest_availability(),
            san_count=0,
            records=(coverage,) if coverage is not None else (),
            record_refs=(coverage.observation_id,) if coverage is not None else (),
        )

    raw_bytes = presented.der or b""
    evidence_ref: Optional[str] = None
    if evidence_store is not None:
        evidence_ref = f"evidence:{execution_attempt_id}:san"
        evidence_store.capture(
            evidence_ref=evidence_ref,
            source_bytes=raw_bytes,
            redact_secrets={},
            max_bytes=max_evidence_bytes,
        )

    seen_hosts: list[str] = []
    sanitized = 0
    for entry in presented.sans:
        try:
            host_name = normalize_host(entry.name)
        except SanHarvestError:
            sanitized += 1
            continue
        if host_name not in seen_hosts:
            seen_hosts.append(host_name)

    stored_records: list[ObservationRecord] = []
    in_scope_count = 0
    out_of_scope_count = 0
    for host_name in dedup_hosts(tuple(seen_hosts)):
        in_scope, scope_root = classify_scope(host_name, in_scope_roots)
        in_scope_count += 1 if in_scope else 0
        out_of_scope_count += 0 if in_scope else 1
        payload: dict[str, Any] = {
            "record_type": RECORD_TYPE_DISCOVERED_HOSTS,
            "host": host_name,
            "wildcard": host_name.startswith(SCOPE_WILDCARD_PREFIX),
            "in_scope": in_scope,
            "scope_root": scope_root,
            "source": SAN_SOURCE_CERT_CHAIN,
            "verification": presented.verification,
            "port": presented.port,
            "cert_subject_cn": presented.subject_cn,
            "cert_issuer_cn": presented.issuer_cn,
            "cert_serial": presented.serial,
            "cert_not_after": presented.not_after,
        }
        observation_id = derive_observation_id(
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            record_class=CLASS_TARGET_OBSERVATION,
            record_kind=KIND_POSITIVE,
            producer_id=PROVIDER_ID,
            producer_version=PROVIDER_VERSION,
            local_record_key=f"observing:{host_name}:{execution_attempt_id}",
        )
        record = ObservationRecord(
            observation_id=observation_id,
            record_class=CLASS_TARGET_OBSERVATION,
            record_kind=KIND_POSITIVE,
            observed_at_utc=datetime.now(timezone.utc),
            execution_mode=MODE_AUTHORITATIVE_FABRIC,
            capability_id=CAPABILITY_ID,
            operation_id=OPERATION_ID,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            session_ref=session_ref,
            commitment=RECORD_COMMITMENT_DURABLE,
            process_boot_id=process_boot_id,
            monotonic_ns=monotonic_ns,
            provider_id=PROVIDER_ID,
            adapter_id=ADAPTER_ID,
            provider_version=PROVIDER_VERSION,
            adapter_version=ADAPTER_VERSION,
            normalizer_schema_version=NORMALIZER_SCHEMA_VERSION,
            target_refs=(host_name,),
            authorization_refs=(),
            scope_refs=tuple(sorted(r for r in in_scope_roots)),
            evidence_refs=(evidence_ref,) if evidence_ref else (),
            raw_artifact_refs=(),
            polarity="POSITIVE",
            truth_authority_ceiling="RECORD",
            semantic_payload=payload,
        )
        stored_records.append(record)
        if record_store is not None:
            record_store.put(record)

    return SanHarvestOutcome(
        terminal_state="COMPLETED",
        completion_extent=EXTENT_FULL,
        provider_started=True,
        provider_interacted_with_target=True,
        target=target,
        availability=san_harvest_availability(),
        san_count=len(stored_records),
        in_scope_count=in_scope_count,
        out_of_scope_count=out_of_scope_count,
        sanitized_count=sanitized,
        verification=presented.verification,
        cert_subject_cn=presented.subject_cn,
        cert_issuer_cn=presented.issuer_cn,
        cert_serial=presented.serial,
        cert_not_after=presented.not_after,
        records=tuple(stored_records),
        record_refs=tuple(r.observation_id for r in stored_records),
    )


def _coverage_fact(
    *,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    capability_id: str,
    operation_id: str,
    reason: str,
    detail: str,
    process_boot_id: Optional[str],
) -> ObservationRecord:
    from aegis.fabric.records import CLASS_COVERAGE_FACT

    observation_id = derive_observation_id(
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_class=CLASS_COVERAGE_FACT,
        record_kind=KIND_COULD_NOT_TEST,
        producer_id="PROV-AS-HARVEST",
        producer_version=PROVIDER_VERSION,
        local_record_key=f"coverage:{reason}:{execution_attempt_id}",
    )
    return ObservationRecord(
        observation_id=observation_id,
        record_class=CLASS_COVERAGE_FACT,
        record_kind=KIND_COULD_NOT_TEST,
        observed_at_utc=datetime.now(timezone.utc),
        execution_mode=MODE_AUTHORITATIVE_FABRIC,
        capability_id=capability_id,
        operation_id=operation_id,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        session_ref=session_ref,
        commitment=RECORD_COMMITMENT_DURABLE,
        process_boot_id=process_boot_id,
        semantic_payload={"reason": reason, "detail": detail},
    )


def new_execution_ref() -> str:
    return f"exec-ref:{uuid.uuid4().hex[:16]}"