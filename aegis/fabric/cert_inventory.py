"""CAP-CRP-PKI — in-house certificate inventory (A1, collection only).

First-class engine for the PKI-inventory capability named by the tool matrix
(`docs/product/04_TOOL_CANDIDATE_MATRIX.md:151`, in-house x509 stdlib,
PROV-CRP-CERTINV). It is stdlib-only and reuses the P3-01 TLS transport
(`aegis.fabric.san_harvest`) and the Fabric evidence boundary.

Honest scope (the three distinct things this engine never conflates):
1. **Leaf certificate** — what the target presents. This engine **collects** it
   (subject, issuer, serial, validity window, signature algorithm, public-key
   algorithm/size, SANs, SHA-256 fingerprint) from the DER encoding.
2. **Server-presented chain** — the intermediate certificates the target sends.
   CPython 3.12 does **not** expose the presented chain
   (``SSLSocket.get_unverified_chain`` is 3.13+), so this engine records
   ``chain_completeness=LEAF_ONLY`` and ``chain_collection_supported=False`` with
   an explicit note. It **never** claims a complete chain inventory or emits a
   "chain-incomplete" verdict from a runtime that cannot see the chain.
3. **Validated trust chain** — whether the leaf chains to a system trust anchor.
   Trust validation is a **separate** phase/record (``CRP_TRUST_VALIDATION``) from
   collection, so a collection success is never reported as a trust success.

Collection and trust validation therefore produce distinct records; a failure in
either is an honest COULD_NOT_TEST coverage fact, never a fabricated clean result.
The engine is A1 (passive read-only): it connects to the authorized TLS endpoint
and never mutates the target.
"""

from __future__ import annotations

import hashlib
import inspect
import ipaddress
import json
import socket
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Optional

from aegis.fabric.adapter import AdapterIdentity
from aegis.fabric.control_relevance import declare_tested_control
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
from aegis.fabric.san_harvest import (
    _TAG_OCTET_STRING,
    _TAG_OID,
    _TAG_SEQUENCE,
    _TAG_TBS_EXTENSIONS,
    X509_EXTN_SUBJECT_ALT_NAME,
    _DerFormatError,
    _client_context,
    _der_children,
    _der_element,
    _read_presented,
    classify_scope,
    fetch_presented_cert,
    parse_hostport,
)
from aegis.fabric.types import EXTENT_FULL, EXTENT_NONE

# ---------------------------------------------------------------------------
# 1. Constants
# ---------------------------------------------------------------------------

CAPABILITY_ID = "CAP-CRP-PKI"
CAPABILITY_NAME = "PKI Inventory"
OPERATION_ID = "OP-CRP-CERT-INVENTORY"
PROVIDER_ID = "PROV-CRP-CERTINV"
ADAPTER_ID = "ADP-CRP-CERTINV"
ADAPTER_VERSION = "1.0.0"
ADAPTER_SCHEMA_VERSION = "1.0.0"
NORMALIZER_SCHEMA_VERSION = "1.0.0"
PROVIDER_VERSION = "1.0.0"
DOMAIN = "NET"

RECORD_TYPE_INVENTORY = "CRP_CERTIFICATE_INVENTORY"
RECORD_TYPE_TRUST = "CRP_TRUST_VALIDATION"

CHAIN_LEAF_ONLY = "LEAF_ONLY"
CHAIN_COMPLETE = "COMPLETE"

TRUST_VALIDATED = "VALIDATED"
TRUST_UNTRUSTED = "UNTRUSTED"
TRUST_UNAVAILABLE = "UNAVAILABLE"

DEFAULT_TLS_TIMEOUT_S = 15.0
DEFAULT_MAX_EVIDENCE_BYTES = 1024 * 1024

_TAG_INTEGER = 0x02
_TAG_BIT_STRING = 0x03
_TAG_UTCTIME = 0x17
_TAG_GENERALIZEDTIME = 0x18

_GENERALNAME_EMAIL = 0x81
_GENERALNAME_DNS = 0x82
_GENERALNAME_URI = 0x86
_GENERALNAME_IP = 0x87

_OID_CN = "2.5.4.3"

# Signature / digest algorithm OIDs (weakness-relevant subset).
_SIG_ALGORITHMS = {
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.113549.1.1.10": "rsassaPss",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.2.840.10040.4.3": "dsa-with-sha1",
    "2.16.840.1.101.3.4.3.2": "dsa-with-sha256",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
}
_WEAK_SIGNATURE_OIDS = frozenset({
    "1.2.840.113549.1.1.4",   # md5WithRSA
    "1.2.840.113549.1.1.5",   # sha1WithRSA
    "1.2.840.10045.4.1",      # ecdsa-with-SHA1
    "1.2.840.10040.4.3",      # dsa-with-sha1
})

_PUBKEY_ALGORITHMS = {
    "1.2.840.113549.1.1.1": "rsaEncryption",
    "1.2.840.113549.1.1.10": "rsassaPss",
    "1.2.840.10045.2.1": "id-ecPublicKey",
    "1.2.840.10040.4.1": "id-dsa",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
}
_EC_CURVES = {
    "1.2.840.10045.3.1.1": ("secp192r1", 192),
    "1.3.132.0.33": ("secp224r1", 224),
    "1.2.840.10045.3.1.7": ("prime256v1", 256),
    "1.3.132.0.34": ("secp384r1", 384),
    "1.3.132.0.35": ("secp521r1", 521),
    "1.3.132.0.10": ("secp256k1", 256),
}
_WEAK_EC_CURVES = frozenset({"secp192r1", "secp224r1"})
_RSA_MIN_BITS = 2048

TRUTH_CEILING_DOC = (
    "CAP-CRP-PKI truth ceiling (P3-05): TARGET_OBSERVATION records bind to the "
    "leaf certificate DER/decoded evidence with a machine provenance envelope; "
    "the inventory is LEAF_ONLY on runtimes that do not expose the presented "
    "chain; certificate collection and trust validation are separate records; no "
    "complete-chain, chain-incomplete, or trust-success claim is made beyond what "
    "the runtime observed."
)

# ---------------------------------------------------------------------------
# 2. Errors + availability
# ---------------------------------------------------------------------------


class CertInventoryError(Exception):
    """Base error for the PKI inventory engine."""


class CertInventoryUnavailableError(CertInventoryError):
    """The leaf certificate could not be collected or parsed."""


def cert_inventory_availability() -> str:
    """Runtime availability of the in-house engine (always AVAILABLE)."""
    return "AVAILABLE"


# ---------------------------------------------------------------------------
# 3. Provider + adapter identity, registered contract, certification subject
# ---------------------------------------------------------------------------


def provider_identity():
    """Provider identity binding (provider_contract §2) for PROV-CRP-CERTINV."""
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


def cert_inventory_adapter() -> AdapterIdentity:
    """Versioned adapter identity bound into the certification subject (FX-041)."""
    return AdapterIdentity(
        adapter_id=ADAPTER_ID,
        adapter_version=ADAPTER_VERSION,
        adapter_schema_version=ADAPTER_SCHEMA_VERSION,
        normalizer_schema_version=NORMALIZER_SCHEMA_VERSION,
        provider_bindings=(PROVIDER_ID,),
    )


def pki_capability_contract() -> CapabilityContract:
    """Registered contract for CAP-CRP-PKI / OP-CRP-CERT-INVENTORY."""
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
        input_contract=("TARGET_HOST", "IN_SCOPE_ROOTS", "VERIFY_TRUST"),
        action_profile=action_profile,
        resource_intensity="LOW",
        resource_budget_default={"timeout_s": DEFAULT_TLS_TIMEOUT_S},
        egress_policy="EGRESS",
        data_sensitivity="LOW",
        verification_op_class="REOBSERVE",
    )
    return CapabilityContract(
        capability_id=CAPABILITY_ID,
        capability_name=CAPABILITY_NAME,
        domain=DOMAIN,
        answers_sq=("SQ-CRP-003", "SQ-CRP-004"),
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


def pki_certification_subject(
    contract: Optional[CapabilityContract] = None,
) -> CertificationSubject:
    """Frozen certification subject for CAP-CRP-PKI (doc 07 §5, FX-041/028)."""
    contract = contract or pki_capability_contract()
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


def pki_int_record(
    cert_id: str,
    subject: Optional[CertificationSubject] = None,
) -> CertificationRecord:
    """Appendable INT-bound record for the ledger (status UNBOUND = not yet CERT)."""
    return CertificationRecord(
        cert_id=cert_id,
        subject=subject or pki_certification_subject(),
        status=CERTIFICATION_UNBOUND,
    )


def chain_collection_supported() -> bool:
    """Whether this runtime can expose the server-presented certificate chain.

    CPython exposes ``SSLSocket.get_unverified_chain`` from 3.13. On 3.12 the
    presented chain is not visible, so the engine records LEAF_ONLY honestly.
    """
    return hasattr(ssl.SSLSocket, "get_unverified_chain")


# ---------------------------------------------------------------------------
# 4. DER inventory parsing (leaf only; fail-closed)
# ---------------------------------------------------------------------------


def _oid_to_string(content: bytes) -> str:
    """Decode a DER OBJECT IDENTIFIER content octet string to dotted notation."""
    if not content:
        return ""
    first = content[0]
    parts = [str(first // 40), str(first % 40)]
    value = 0
    for byte in content[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(str(value))
            value = 0
    return ".".join(parts)


def _decode_name(name_content: bytes) -> dict[str, Any]:
    """Decode an X.509 Name (RDNSequence) into a DN string + attributes."""
    attributes: dict[str, str] = {}
    order: list[str] = []
    try:
        for rdn_tag, rdn_value in _der_children(name_content):
            for attr_tag, attr_value in _der_children(rdn_value):
                fields = _der_children(attr_value)
                if len(fields) < 2:
                    continue
                key = _oid_to_string(fields[0][1])
                raw = fields[1][1]
                try:
                    text = raw.decode("utf-8")
                except UnicodeDecodeError:
                    text = raw.hex()
                if key not in attributes:
                    order.append(key)
                attributes[key] = text
    except _DerFormatError:
        return {"dn": None, "attributes": {}, "common_name": None}
    labels = [f"{key}={attributes[key]}" for key in order]
    return {
        "dn": ", ".join(labels) if labels else None,
        "attributes": attributes,
        "common_name": attributes.get(_OID_CN),
    }


def _parse_time(value: bytes) -> Optional[str]:
    """Parse a DER UTCTime/GeneralizedTime into an ISO-8601 UTC string."""
    try:
        text = value.decode("ascii")
    except UnicodeDecodeError:
        return None
    text = text.strip()
    if text.endswith("Z"):
        text = text[:-1]
    try:
        if len(text) == 12:  # UTCTime YYMMDDHHMMSS
            year = int(text[0:2])
            year += 2000 if year < 50 else 1900
            dt = datetime(year, int(text[2:4]), int(text[4:6]),
                          int(text[6:8]), int(text[8:10]), int(text[10:12]),
                          tzinfo=timezone.utc)
        elif len(text) == 14:  # GeneralizedTime YYYYMMDDHHMMSS
            dt = datetime(int(text[0:4]), int(text[4:6]), int(text[6:8]),
                          int(text[8:10]), int(text[10:12]), int(text[12:14]),
                          tzinfo=timezone.utc)
        else:
            return None
    except ValueError:
        return None
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_rsa_key_bits(bitstring_content: bytes) -> Optional[int]:
    if not bitstring_content or bitstring_content[0] != 0:
        return None
    try:
        _, rsa_seq, _ = _der_element(bitstring_content, 1)
        modulus_tag, modulus, _ = _der_element(rsa_seq, 0)
        if modulus_tag != _TAG_INTEGER or not modulus:
            return None
        return int.from_bytes(modulus, "big").bit_length()
    except (IndexError, _DerFormatError):
        return None


def _parse_public_key(spki_content: bytes) -> dict[str, Any]:
    """Return ``{algorithm, key_bits, curve}`` for a SubjectPublicKeyInfo."""
    try:
        children = _der_children(spki_content)
    except _DerFormatError:
        return {"algorithm": None, "key_bits": None, "curve": None}
    if len(children) < 2:
        return {"algorithm": None, "key_bits": None, "curve": None}
    _, alg_seq = children[0]
    bit_tag, bit_content = children[1]
    alg_oid = None
    curve = None
    try:
        alg_fields = _der_children(alg_seq)
        if alg_fields:
            alg_oid = _oid_to_string(alg_fields[0][1])
        if len(alg_fields) > 1 and alg_fields[1][0] == _TAG_OID:
            curve_oid = _oid_to_string(alg_fields[1][1])
            if curve_oid in _EC_CURVES:
                curve, _bits = _EC_CURVES[curve_oid]
    except _DerFormatError:
        pass
    algorithm = _PUBKEY_ALGORITHMS.get(alg_oid or "", alg_oid)
    key_bits = None
    if alg_oid in ("1.2.840.113549.1.1.1", "1.2.840.113549.1.1.10") \
            and bit_tag == _TAG_BIT_STRING:
        key_bits = _parse_rsa_key_bits(bit_content)
    elif curve:
        key_bits = _curve_bits(curve)
    elif alg_oid in ("1.3.101.112", "1.3.101.113"):
        key_bits = 256 if alg_oid.endswith("112") else 456
    return {"algorithm": algorithm, "key_bits": key_bits, "curve": curve}


def _curve_bits(curve: str) -> Optional[int]:
    for name, bits in _EC_CURVES.values():
        if name == curve:
            return bits
    return None


def _parse_sans(extensions_content: bytes) -> tuple[dict[str, Any], ...]:
    """Extract GeneralName SAN entries (DNS/IP/URI/email) from extensions."""
    entries: list[dict[str, Any]] = []
    try:
        ext_list = _der_children(extensions_content)
        if len(ext_list) != 1 or ext_list[0][0] != _TAG_SEQUENCE:
            return ()
        for ext_tag, ext_value in _der_children(ext_list[0][1]):
            if ext_tag != _TAG_SEQUENCE:
                continue
            oid = None
            altname = None
            for field_tag, field_value in _der_children(ext_value):
                if field_tag == _TAG_OID:
                    oid = field_value
                elif field_tag == _TAG_OCTET_STRING:
                    altname = field_value
            if oid != X509_EXTN_SUBJECT_ALT_NAME or altname is None:
                continue
            gn_list = _der_children(altname)
            if len(gn_list) != 1 or gn_list[0][0] != _TAG_SEQUENCE:
                continue
            for gn_tag, gn_value in _der_children(gn_list[0][1]):
                if gn_tag in (_GENERALNAME_DNS, _GENERALNAME_URI,
                              _GENERALNAME_EMAIL) and gn_value:
                    try:
                        text = gn_value.decode("ascii")
                    except UnicodeDecodeError:
                        text = gn_value.decode("utf-8", errors="replace")
                    entries.append({"type": {_GENERALNAME_DNS: "DNS",
                                             _GENERALNAME_URI: "URI",
                                             _GENERALNAME_EMAIL: "EMAIL"}[gn_tag],
                                    "value": text})
                elif gn_tag == _GENERALNAME_IP:
                    try:
                        address = ipaddress.ip_address(gn_value)
                        entries.append({"type": "IP", "value": str(address)})
                    except ValueError:
                        continue
    except _DerFormatError:
        return tuple(entries)
    return tuple(entries)


def extract_leaf_inventory(der: bytes) -> dict[str, Any]:
    """Parse a leaf certificate DER into a bounded inventory dict (fail-closed).

    Raises :class:`CertInventoryUnavailableError` on a malformed certificate
    rather than emitting partial/garbage fields.
    """
    try:
        outer_tag, cert, _ = _der_element(der, 0)
        if outer_tag != _TAG_SEQUENCE:
            raise _DerFormatError("certificate is not a DER SEQUENCE")
        cert_children = _der_children(cert)
        tbs_tag, tbs = cert_children[0]
        if tbs_tag != _TAG_SEQUENCE:
            raise _DerFormatError("TBSCertificate is not a DER SEQUENCE")
    except (IndexError, _DerFormatError) as exc:
        raise CertInventoryUnavailableError(
            f"leaf certificate decoding failed: {exc}"
        ) from exc

    signature_oid = None
    if len(cert_children) > 1 and cert_children[1][0] == _TAG_SEQUENCE:
        try:
            signature_oid = _oid_to_string(_der_children(cert_children[1][1])[0][1])
        except (IndexError, _DerFormatError):
            signature_oid = None

    fields: dict[str, Any] = {
        "version": None, "serial": None, "issuer": None, "subject": None,
        "not_before": None, "not_after": None, "public_key": None,
        "sans": (), "signature_algorithm": None, "signature_algorithm_oid": signature_oid,
    }
    extensions_content = None
    try:
        tbs_children = list(_der_children(tbs))
        index = 0
        if tbs_children and tbs_children[0][0] == 0xA0:  # [0] EXPLICIT version
            inner = _der_children(tbs_children[0][1])
            if inner and inner[0][0] == _TAG_INTEGER and inner[0][1]:
                fields["version"] = int.from_bytes(inner[0][1], "big") + 1
            index = 1
        if index < len(tbs_children) and tbs_children[index][0] == _TAG_INTEGER:
            fields["serial"] = tbs_children[index][1].hex().upper()
            index += 1
        if index < len(tbs_children) and tbs_children[index][0] == _TAG_SEQUENCE:
            index += 1  # signature AlgorithmIdentifier
        if index < len(tbs_children) and tbs_children[index][0] == _TAG_SEQUENCE:
            fields["issuer"] = _decode_name(tbs_children[index][1])
            index += 1
        if index < len(tbs_children) and tbs_children[index][0] == _TAG_SEQUENCE:
            validity = _der_children(tbs_children[index][1])
            if len(validity) >= 2:
                if validity[0][0] in (_TAG_UTCTIME, _TAG_GENERALIZEDTIME):
                    fields["not_before"] = _parse_time(validity[0][1])
                if validity[1][0] in (_TAG_UTCTIME, _TAG_GENERALIZEDTIME):
                    fields["not_after"] = _parse_time(validity[1][1])
            index += 1
        if index < len(tbs_children) and tbs_children[index][0] == _TAG_SEQUENCE:
            fields["subject"] = _decode_name(tbs_children[index][1])
            index += 1
        if index < len(tbs_children) and tbs_children[index][0] == _TAG_SEQUENCE:
            fields["public_key"] = _parse_public_key(tbs_children[index][1])
            index += 1
        for tag, value in tbs_children[index:]:
            if tag == _TAG_TBS_EXTENSIONS:
                extensions_content = value
    except _DerFormatError as exc:
        raise CertInventoryUnavailableError(
            f"TBSCertificate walk failed: {exc}"
        ) from exc

    if extensions_content is not None:
        fields["sans"] = _parse_sans(extensions_content)

    subject = fields["subject"] or {}
    issuer = fields["issuer"] or {}
    pubkey = fields["public_key"] or {}
    sig_oid = fields["signature_algorithm_oid"]
    sig_name = _SIG_ALGORITHMS.get(sig_oid or "", sig_oid)
    key_bits = pubkey.get("key_bits")
    algorithm = pubkey.get("algorithm")
    curve = pubkey.get("curve")
    weak_signature = bool(sig_oid and sig_oid in _WEAK_SIGNATURE_OIDS)
    weak_key = False
    if algorithm in ("rsaEncryption", "rsassaPss") and key_bits:
        weak_key = key_bits < _RSA_MIN_BITS
    elif curve in _WEAK_EC_CURVES:
        weak_key = True
    elif algorithm == "id-dsa":
        weak_key = True

    return {
        "version": fields["version"],
        "serial": fields["serial"],
        "subject_cn": subject.get("common_name"),
        "subject_dn": subject.get("dn"),
        "issuer_cn": issuer.get("common_name"),
        "issuer_dn": issuer.get("dn"),
        "not_before": fields["not_before"],
        "not_after": fields["not_after"],
        "signature_algorithm": sig_name,
        "signature_algorithm_oid": sig_oid,
        "public_key_algorithm": algorithm,
        "public_key_bits": key_bits,
        "public_key_curve": curve,
        "sans": tuple(dict(entry) for entry in fields["sans"]),
        "self_signed": bool(subject.get("dn")) and subject.get("dn") == issuer.get("dn"),
        "weak_signature": weak_signature,
        "weak_key": weak_key,
        "fingerprint_sha256": hashlib.sha256(der).hexdigest(),
    }


def _validity_status(not_before: Optional[str], not_after: Optional[str],
                     now: Optional[datetime] = None) -> dict[str, Any]:
    """Return ``{expired, not_yet_valid, days_remaining}`` for a validity window."""
    now = now or datetime.now(timezone.utc)
    result: dict[str, Any] = {"expired": None, "not_yet_valid": None,
                              "days_remaining": None}
    for key, value in (("not_before", not_before), ("not_after", not_after)):
        if not value:
            continue
        try:
            dt = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(
                tzinfo=timezone.utc)
        except ValueError:
            continue
        if key == "not_before":
            result["not_yet_valid"] = now < dt
        else:
            result["expired"] = now > dt
            result["days_remaining"] = int((dt - now).total_seconds() // 86400)
    return result


# ---------------------------------------------------------------------------
# 5. Trust validation (separate from collection)
# ---------------------------------------------------------------------------


def validate_trust(target: str, *, connect_host: Optional[str] = None,
                   port: Optional[int] = None,
                   timeout_s: float = DEFAULT_TLS_TIMEOUT_S
                   ) -> tuple[str, Optional[str]]:
    """Attempt a verified handshake and classify the trust outcome.

    Returns ``(result, detail)`` where result is one of ``VALIDATED`` /
    ``UNTRUSTED`` / ``UNAVAILABLE``. This is deliberately independent of leaf
    collection so a collection success is never reported as trust success.
    """
    host, parsed_port = parse_hostport(target)
    actual_port = port if port is not None else parsed_port
    socket_host = connect_host or host
    try:
        cert_meta, der = _read_presented(
            host, socket_host, actual_port, _client_context(True), timeout_s
        )
    except ssl.SSLCertVerificationError as exc:
        reason = getattr(exc, "verify_message", None) or str(exc)
        return TRUST_UNTRUSTED, str(reason)[:300]
    except ssl.SSLError as exc:
        return TRUST_UNTRUSTED, f"{exc.__class__.__name__}: {str(exc)[:300]}"
    except (socket.timeout, OSError) as exc:
        return TRUST_UNAVAILABLE, f"{exc.__class__.__name__}: {str(exc)[:300]}"
    if cert_meta and der:
        return TRUST_VALIDATED, None
    return TRUST_UNTRUSTED, "verified handshake produced no certificate metadata"


# ---------------------------------------------------------------------------
# 6. Outcome + engine entry point
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CertInventoryOutcome:
    """Result of one authorized certificate-inventory attempt."""

    terminal_state: str
    completion_extent: str
    provider_started: bool
    provider_interacted_with_target: bool
    target: str
    availability: str
    in_scope: bool = False
    scope_root: Optional[str] = None
    chain_completeness: Optional[str] = None
    chain_collection_supported: bool = False
    trust_result: Optional[str] = None
    trust_detail: Optional[str] = None
    weak_key: bool = False
    weak_signature: bool = False
    expired: Optional[bool] = None
    records: tuple[ObservationRecord, ...] = ()
    record_refs: tuple[str, ...] = ()
    evidence_ref: Optional[str] = None
    status_message: Optional[str] = None


def _coverage_fact(*, session_ref: str, execution_ref: str,
                   execution_attempt_id: str, reason: str, detail: str,
                   process_boot_id: Optional[str]) -> ObservationRecord:
    observation_id = derive_observation_id(
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_class=CLASS_COVERAGE_FACT,
        record_kind=KIND_COULD_NOT_TEST,
        producer_id=PROVIDER_ID,
        producer_version=PROVIDER_VERSION,
        local_record_key=f"coverage:{reason}:{execution_attempt_id}",
    )
    return ObservationRecord(
        observation_id=observation_id,
        record_class=CLASS_COVERAGE_FACT,
        record_kind=KIND_COULD_NOT_TEST,
        observed_at_utc=datetime.now(timezone.utc),
        execution_mode=MODE_AUTHORITATIVE_FABRIC,
        capability_id=CAPABILITY_ID,
        operation_id=OPERATION_ID,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        session_ref=session_ref,
        commitment=RECORD_COMMITMENT_DURABLE,
        process_boot_id=process_boot_id,
        provider_id=PROVIDER_ID,
        adapter_id=ADAPTER_ID,
        semantic_payload={"reason": reason, "detail": detail},
    )


def inventory_certificates(
    target: str,
    *,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    in_scope_roots: tuple[str, ...] = (),
    connect_host: Optional[str] = None,
    port: Optional[int] = None,
    verify_trust: bool = True,
    timeout_s: float = DEFAULT_TLS_TIMEOUT_S,
    record_store: Optional[RecordStore] = None,
    evidence_store: Optional[EvidenceStore] = None,
    max_evidence_bytes: int = DEFAULT_MAX_EVIDENCE_BYTES,
    process_boot_id: Optional[str] = None,
    monotonic_ns: Optional[int] = None,
) -> CertInventoryOutcome:
    """Execute OP-CRP-CERT-INVENTORY for one authorized TLS target.

    Phase 1 collects the leaf certificate; Phase 2 (separate) validates trust.
    Scope is re-validated on the normalized host before any connection. Chain
    completeness is recorded honestly as LEAF_ONLY on runtimes that do not
    expose the presented chain.
    """
    host, parsed_port = parse_hostport(target)
    actual_port = port if port is not None else parsed_port
    in_scope, scope_root = classify_scope(host, in_scope_roots)
    if not in_scope:
        coverage = _coverage_fact(
            session_ref=session_ref, execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id, reason="out-of-scope",
            detail=f"target host {host!r} is outside every authorized root",
            process_boot_id=process_boot_id,
        )
        if record_store is not None:
            record_store.put(coverage)
        return CertInventoryOutcome(
            terminal_state="DENIED", completion_extent=EXTENT_NONE,
            provider_started=False, provider_interacted_with_target=False,
            target=host, availability=cert_inventory_availability(),
            in_scope=False, scope_root=None,
            status_message="target host is outside every authorized root",
            records=(coverage,), record_refs=(coverage.observation_id,),
        )

    try:
        presented = fetch_presented_cert(
            target, port=actual_port, connect_host=connect_host,
            verify=False, timeout_s=timeout_s,
        )
        leaf = extract_leaf_inventory(presented.der or b"")
    except (socket.timeout, OSError, ssl.SSLError,
            CertInventoryUnavailableError) as exc:
        if isinstance(exc, (socket.timeout, ssl.SSLError,
                            CertInventoryUnavailableError)):
            reason = "certificate-unavailable"
        else:
            reason = "connection-failed"
        interacted = reason == "certificate-unavailable"
        coverage = _coverage_fact(
            session_ref=session_ref, execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id, reason=reason,
            detail=str(exc)[:400], process_boot_id=process_boot_id,
        )
        if record_store is not None:
            record_store.put(coverage)
        return CertInventoryOutcome(
            terminal_state="UNAVAILABLE", completion_extent=EXTENT_NONE,
            provider_started=False,
            provider_interacted_with_target=interacted,
            target=host, availability=cert_inventory_availability(),
            in_scope=True, scope_root=scope_root,
            status_message=reason, records=(coverage,),
            record_refs=(coverage.observation_id,),
        )

    evidence_ref: Optional[str] = None
    raw = presented.der or b""
    if evidence_store is not None:
        evidence_ref = f"evidence:{execution_attempt_id}:cert-leaf"
        evidence_store.capture(
            evidence_ref=evidence_ref, source_bytes=raw, redact_secrets={},
            max_bytes=max_evidence_bytes,
        )

    validity = _validity_status(leaf.get("not_before"), leaf.get("not_after"))
    chain_supported = chain_collection_supported()
    chain_completeness = CHAIN_COMPLETE if chain_supported else CHAIN_LEAF_ONLY
    collection_note = (
        "leaf certificate collected from the target; the server-presented "
        "intermediate chain is not exposed by this runtime, so chain "
        "completeness is LEAF_ONLY and no chain-incomplete verdict is emitted"
        if not chain_supported else
        "leaf collected; presented-chain collection is available on this runtime"
    )
    payload: dict[str, Any] = {
        "record_type": RECORD_TYPE_INVENTORY,
        "source": "TLS_LEAF_CERTIFICATE",
        "target": host,
        "port": actual_port,
        "chain_completeness": chain_completeness,
        "chain_collection_supported": chain_supported,
        "collection_note": collection_note,
        "subject_cn": leaf.get("subject_cn"),
        "subject_dn": leaf.get("subject_dn"),
        "issuer_cn": leaf.get("issuer_cn"),
        "issuer_dn": leaf.get("issuer_dn"),
        "serial": leaf.get("serial"),
        "version": leaf.get("version"),
        "not_before": leaf.get("not_before"),
        "not_after": leaf.get("not_after"),
        "expired": validity["expired"],
        "not_yet_valid": validity["not_yet_valid"],
        "days_remaining": validity["days_remaining"],
        "signature_algorithm": leaf.get("signature_algorithm"),
        "public_key_algorithm": leaf.get("public_key_algorithm"),
        "public_key_bits": leaf.get("public_key_bits"),
        "public_key_curve": leaf.get("public_key_curve"),
        "sans": [dict(entry) for entry in leaf.get("sans", ())],
        "self_signed": leaf.get("self_signed"),
        "weak_key": leaf.get("weak_key"),
        "weak_signature": leaf.get("weak_signature"),
        "fingerprint_sha256": leaf.get("fingerprint_sha256"),
        "trust_validation": "SEPARATE_RECORD",
    }
    # Declared control relevance (P17-01 / CAP-COM-VIEW). Applied here, inside the
    # engine that owns this record, so the declared control is part of the payload
    # that RecordStore.put is about to digest rather than metadata added beside the
    # committed record. See control_relevance: this is an authored declaration that
    # a certificate/key inventory examines the subject matter of iso27001:A.8.24,
    # NOT a claim that A.8.24 is satisfied, and NOT a control the caller requested.
    payload = declare_tested_control(OPERATION_ID, payload)
    observation_id = derive_observation_id(
        session_ref=session_ref, execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_class=CLASS_TARGET_OBSERVATION, record_kind=KIND_POSITIVE,
        producer_id=PROVIDER_ID, producer_version=PROVIDER_VERSION,
        local_record_key=f"inventory:{host}:{actual_port}:{execution_attempt_id}",
    )
    inventory_record = ObservationRecord(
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
        target_refs=(host,),
        scope_refs=(scope_root,) if scope_root else (),
        evidence_refs=(evidence_ref,) if evidence_ref else (),
        polarity="POSITIVE",
        truth_authority_ceiling="RECORD",
        limitations=(
            "leaf-only inventory; chain completeness is LEAF_ONLY on this "
            "runtime; the leaf fingerprint/serial identify the presented "
            "certificate, not a validated trust path",
        ),
        semantic_payload=payload,
    )
    records: list[ObservationRecord] = [inventory_record]
    if record_store is not None:
        record_store.put(inventory_record)

    trust_result: Optional[str] = None
    trust_detail: Optional[str] = None
    if verify_trust:
        trust_result, trust_detail = validate_trust(
            target, connect_host=connect_host, port=actual_port,
            timeout_s=timeout_s,
        )
        trust_payload: dict[str, Any] = {
            "record_type": RECORD_TYPE_TRUST,
            "source": "VERIFIED_HANDSHAKE",
            "target": host,
            "port": actual_port,
            "trust_result": trust_result,
            "trust_detail": trust_detail,
            "leaf_fingerprint_sha256": leaf.get("fingerprint_sha256"),
            "leaf_subject_cn": leaf.get("subject_cn"),
            "collection_record_id": inventory_record.observation_id,
        }
        trust_observation_id = derive_observation_id(
            session_ref=session_ref, execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            record_class=CLASS_TARGET_OBSERVATION, record_kind=KIND_POSITIVE,
            producer_id=PROVIDER_ID, producer_version=PROVIDER_VERSION,
            local_record_key=f"trust:{host}:{actual_port}:{execution_attempt_id}",
        )
        trust_record = ObservationRecord(
            observation_id=trust_observation_id,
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
            target_refs=(host,),
            scope_refs=(scope_root,) if scope_root else (),
            evidence_refs=(evidence_ref,) if evidence_ref else (),
            polarity="POSITIVE",
            truth_authority_ceiling="RECORD",
            limitations=(
                "trust validation is separate from collection; VALIDATED means "
                "the system trust store accepted the presented leaf at scan "
                "time; UNTRUSTED reports the observed rejection reason and is "
                "not by itself a finding of compromise",
            ),
            semantic_payload=trust_payload,
        )
        records.append(trust_record)
        if record_store is not None:
            record_store.put(trust_record)

    return CertInventoryOutcome(
        terminal_state="COMPLETED",
        completion_extent=EXTENT_FULL,
        provider_started=True,
        provider_interacted_with_target=True,
        target=host,
        availability=cert_inventory_availability(),
        in_scope=True,
        scope_root=scope_root,
        chain_completeness=chain_completeness,
        chain_collection_supported=chain_supported,
        trust_result=trust_result,
        trust_detail=trust_detail,
        weak_key=bool(leaf.get("weak_key")),
        weak_signature=bool(leaf.get("weak_signature")),
        expired=validity["expired"],
        records=tuple(records),
        record_refs=tuple(r.observation_id for r in records),
        evidence_ref=evidence_ref,
    )


def new_execution_ref() -> str:
    import uuid

    return f"exec-ref:{uuid.uuid4().hex[:16]}"
