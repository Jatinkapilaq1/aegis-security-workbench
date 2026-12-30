"""CAP-NET-EXPOSE — DNS record / mail-posture inventory via dnsx (P3-06).

Provider-contract-faithful engine (PROV-AS-DNSX; dnsx, MIT) that reads an
**authorized domain's** DNS records through the dnsx JSON provider and normalizes
them into canonical Fabric TARGET_OBSERVATION records with a machine provenance
envelope, bounded evidence, an honest availability surface, and a distribution
posture that is explicitly **not yet bundled**
(``bundling_allowed=False`` / ``LEGAL_REVIEW_REQUIRED``).

Scope reconciliation (honest): the Phase-03 slice plan
(`docs/proposals/PHASE_03_FIRST_CLASS_TOOL_ENGINE_EXPANSION.md` P3-06) lists
SQ-EHA-001/002 + SQ-NET-012. This engine answers **SQ-EHA-001** (domains that
lack or misconfigure SPF / DKIM / DMARC) and **SQ-NET-012** (DNS records that
misconfigure the email surface). **SQ-EHA-002** (typo-squat / lookalike
candidates) is *not* answered here: that is a distinct capability operation
(`resolve_lookalike_domains`, atlas CAP-EHA-POSTURE), not a DNS-record read, so
this slice records it as an explicit coverage gap rather than claiming it.

Honest limitations:
- **DKIM is not assessed.** DKIM public keys live at
  ``<selector>._domainkey.<domain>`` and selectors are not enumerable from DNS;
  the engine records ``DKIM_SELECTOR_ENUMERATION_UNSUPPORTED`` and never reports
  "DKIM missing".
- A record set that was not observed is an **unknown**, not an absence: a domain
  with no dnsx output yields a COULD_NOT_TEST coverage fact, never a clean
  negative.
- SPF/DMARC strings are treated as hostile input: they are sanitized and bounded
  before they become record payloads.

Contribution to the taxonomy: SQ-EHA-001 and SQ-NET-012.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import os
import re
import subprocess
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Optional

from aegis.fabric.adapter import AdapterIdentity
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
from aegis.fabric.san_harvest import classify_scope, normalize_host
from aegis.fabric.types import EXTENT_FULL, EXTENT_NONE

# ---------------------------------------------------------------------------
# 1. Constants
# ---------------------------------------------------------------------------

CAPABILITY_ID = "CAP-NET-EXPOSE"
CAPABILITY_NAME = "Network Exposure Mapping"
OPERATION_ID = "OP-NET-DNS-RECORDS"
PROVIDER_ID = "PROV-AS-DNSX"
ADAPTER_ID = "ADP-NET-DNSX"
ADAPTER_VERSION = "1.0.0"
ADAPTER_SCHEMA_VERSION = "1.0.0"
NORMALIZER_SCHEMA_VERSION = "1.0.0"
DOMAIN = "NET"

# dnsx version is resolved at runtime; the certification subject is frozen
# against the contract/adapter and must be re-frozen once a version is observed.
PROVIDER_VERSION_UNRESOLVED = "0.0.0"

RECORD_TYPE_DNS_POSTURE = "NET_DNS_POSTURE"
DETECTION_METHOD_DNS_QUERY = "PROVIDER_DNS_QUERY"
REPORT_SHAPE_JSONL = "jsonl"

DKIM_NOT_ASSESSED = "DKIM_SELECTOR_ENUMERATION_UNSUPPORTED"
DMARC_HOST_TEMPLATE = "_dmarc.{domain}"

DEFAULT_TIMEOUT_S = 120.0
DEFAULT_MAX_REPORT_BYTES = 8 * 1024 * 1024
DEFAULT_MAX_TXT_CHARS = 1024
DEFAULT_MAX_RECORDS = 64

_SPF_PREFIX = "v=spf1"
_DMARC_PREFIX = "v=dmarc1"
_ALL_QUALIFIER_RE = re.compile(r"([+\-~?])all\b", re.IGNORECASE)
_DMARC_POLICY_RE = re.compile(r"\bp\s*=\s*(none|quarantine|reject)\b",
                              re.IGNORECASE)
_SAFE_TXT_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

TRUTH_CEILING_DOC = (
    "CAP-NET-EXPOSE truth ceiling (P3-06): TARGET_OBSERVATION records bind to the "
    "dnsx provider output with a machine provenance envelope; the engine reports "
    "the DNS records observed at query time and a bounded SPF/DMARC posture; DKIM "
    "is explicitly not assessed (selectors are not enumerable); an unobserved "
    "record is unknown, not absent."
)


# ---------------------------------------------------------------------------
# 2. Errors + availability
# ---------------------------------------------------------------------------


class NetDnsError(Exception):
    """Base error for the DNS-posture engine."""


class DnsxUnavailableError(NetDnsError):
    """No verifiable dnsx binary is available to run."""


class DnsRecordScopeError(NetDnsError):
    """The requested domain is outside every authorized scope root."""


class DnsxReportError(NetDnsError):
    """The provider output could not be consumed safely."""


def resolve_dnsx(exe: Optional[str] = None) -> Optional[str]:
    """Resolve a verifiable dnsx executable (override -> tools/dnsx -> PATH)."""
    candidates: list[str] = []
    if exe:
        candidates.append(str(Path(exe).expanduser()))
    configured = os.getenv("AEGIS_DNSX_BIN", "").strip()
    if configured:
        candidates.append(str(Path(configured).expanduser()))
    from config import settings

    resolved = settings.PATHS.get("dnsx")
    if resolved:
        candidates.append(str(resolved))
    import shutil

    found = shutil.which("dnsx")
    if found:
        candidates.append(found)

    seen: set[str] = set()
    for candidate in candidates:
        key = os.path.normcase(os.path.abspath(candidate))
        if not Path(candidate).exists() or key in seen:
            continue
        seen.add(key)
        if probe_dnsx_version(candidate) is not None:
            return candidate
    return None


def probe_dnsx_version(exe: str) -> Optional[str]:
    try:
        from aegis.fabric.contained_exec import run_contained
        completed = run_contained([exe, "-version"], timeout=20, cwd=str(Path(exe).parent))
    except Exception:
        return None
    if completed is None or completed.returncode != 0:
        return None
    try:
        from config.settings import extract_dnsx_version
    except Exception:  # pragma: no cover - fallback only
        return None
    return extract_dnsx_version(completed.stdout, completed.stderr)


def dnsx_availability(exe: Optional[str] = None) -> tuple[str, Optional[str]]:
    """Runtime availability + resolved provider version (honest UNAVAILABLE)."""
    resolved = resolve_dnsx(exe)
    if resolved is None:
        return "UNAVAILABLE", None
    version = probe_dnsx_version(resolved)
    if version is None:
        return "UNAVAILABLE", None
    return "AVAILABLE", version


# ---------------------------------------------------------------------------
# 3. Identity, posture, contract, certification
# ---------------------------------------------------------------------------


def provider_identity():
    """Provider identity binding (provider_contract §2) for PROV-AS-DNSX."""
    from aegis.fabric.providers import (
        PROVIDER_KIND_TOOL,
        PROVIDER_TYPE_SUBPROCESS,
        ProviderIdentity,
    )

    return ProviderIdentity(
        provider_id=PROVIDER_ID,
        provider_kind=PROVIDER_KIND_TOOL,
        provider_type=PROVIDER_TYPE_SUBPROCESS,
        supported_operations=frozenset({OPERATION_ID}),
        capability_bindings=(CAPABILITY_ID,),
    )


def dnsx_license_posture():
    """Honest distribution posture for the resolved dnsx binary (MIT)."""
    from aegis.fabric.providers import (
        APPROVAL_LEGAL_REVIEW_REQUIRED,
        DISTRIBUTION_USER_INSTALLED,
        LicensePosture,
    )

    return LicensePosture(
        distribution_mode=DISTRIBUTION_USER_INSTALLED,
        bundling_allowed=False,
        bundling_approval_state=APPROVAL_LEGAL_REVIEW_REQUIRED,
        license_id="MIT",
        legal_notes_ref=(
            "docs/product/04_TOOL_CANDIDATE_MATRIX.md CAP-NET-EXPOSE row; "
            "REQ-CAP-009 docs/specs/capability_contract_requirements_v1.md; "
            "provider_contract_v1.md:114-124 bundled digest/signature gate"
        ),
    )


def bundling_gate_passes(posture=None) -> bool:
    from aegis.fabric.providers import bundling_gate_passes as _gate_passes

    return _gate_passes(posture or dnsx_license_posture())


def dnsx_adapter() -> AdapterIdentity:
    """Versioned adapter identity bound into the certification subject (FX-041)."""
    return AdapterIdentity(
        adapter_id=ADAPTER_ID,
        adapter_version=ADAPTER_VERSION,
        adapter_schema_version=ADAPTER_SCHEMA_VERSION,
        normalizer_schema_version=NORMALIZER_SCHEMA_VERSION,
        provider_bindings=(PROVIDER_ID,),
    )


def net_expose_capability_contract() -> CapabilityContract:
    """Registered contract for CAP-NET-EXPOSE / OP-NET-DNS-RECORDS."""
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
        input_contract=("TARGET_DOMAIN", "IN_SCOPE_ROOTS", "PROVIDER"),
        action_profile=action_profile,
        resource_intensity="LOW",
        resource_budget_default={"timeout_s": DEFAULT_TIMEOUT_S},
        egress_policy="EGRESS",
        data_sensitivity="LOW",
        verification_op_class="REOBSERVE",
    )
    return CapabilityContract(
        capability_id=CAPABILITY_ID,
        capability_name=CAPABILITY_NAME,
        domain=DOMAIN,
        answers_sq=("SQ-EHA-001", "SQ-NET-012"),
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
        sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _truth_ceiling_digest() -> str:
    return hashlib.sha256(TRUTH_CEILING_DOC.encode("utf-8")).hexdigest()


def net_expose_certification_subject(
    contract: Optional[CapabilityContract] = None,
) -> CertificationSubject:
    """Frozen certification subject for CAP-NET-EXPOSE (doc 07 §5, FX-041/028).

    ``provider_version`` is the honest unresolved placeholder: the provider
    binary is resolved and versioned at runtime, and the subject must be
    re-frozen when a concrete dnsx version is observed.
    """
    contract = contract or net_expose_capability_contract()
    return CertificationSubject(
        capability_id=CAPABILITY_ID,
        provider_id=PROVIDER_ID,
        provider_version=PROVIDER_VERSION_UNRESOLVED,
        adapter_id=ADAPTER_ID,
        adapter_version=ADAPTER_VERSION,
        operation_contract_digest=_operation_contract_digest(contract),
        action_profile_digest=_action_profile_digest(contract),
        truth_ceiling_digest=_truth_ceiling_digest(),
        capability_contract_schema_version="1.0.0",
        adapter_implementation_digest=_source_digest(),
        normalizer_schema_version=NORMALIZER_SCHEMA_VERSION,
    )


def net_expose_int_record(
    cert_id: str,
    subject: Optional[CertificationSubject] = None,
) -> CertificationRecord:
    """Appendable INT-bound record for the ledger (status UNBOUND = not yet CERT)."""
    return CertificationRecord(
        cert_id=cert_id,
        subject=subject or net_expose_certification_subject(),
        status=CERTIFICATION_UNBOUND,
    )


# ---------------------------------------------------------------------------
# 4. Scope enforcement + provider report adapter
# ---------------------------------------------------------------------------


def _bounded_text(value: Any, limit: int = DEFAULT_MAX_TXT_CHARS) -> Optional[str]:
    if value is None:
        return None
    text = _SAFE_TXT_RE.sub("", str(value)).strip()
    if len(text) > limit:
        text = text[:limit]
    return text


def normalize_domain(value: str) -> str:
    """Normalize an authorized target domain (no wildcards)."""
    normalized = normalize_host(value)
    if normalized.startswith("*."):
        raise NetDnsError(f"wildcard domain is not a valid target: {value!r}")
    return normalized


def authorize_domain(domain: str, in_scope_roots: tuple[str, ...]) -> tuple[bool, Optional[str]]:
    """Fail-closed scope check for a normalized domain."""
    return classify_scope(domain, in_scope_roots)


def parse_dnsx_jsonl(text: str) -> dict[str, dict[str, Any]]:
    """Consume dnsx JSON-lines output into ``{host: record_object}``.

    Blank/non-JSON diagnostic lines are skipped; output with no valid JSON object
    raises :class:`DnsxReportError` — malformed provider output never becomes a
    record.
    """
    if text is None or not isinstance(text, str):
        raise DnsxReportError("dnsx output is not text")
    records: dict[str, dict[str, Any]] = {}
    parsed_any = False
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if not line.startswith("{"):
            continue
        try:
            payload = json.loads(line)
        except (ValueError, TypeError):
            continue
        if not isinstance(payload, dict):
            continue
        host = payload.get("host")
        if not isinstance(host, str) or not host:
            continue
        parsed_any = True
        records[host.lower()] = payload
    if not parsed_any:
        raise DnsxReportError("dnsx output contained no valid JSON records")
    return records


def _record_list(entry: Mapping[str, Any], key: str,
                 limit: int = DEFAULT_MAX_RECORDS) -> tuple[str, ...]:
    value = entry.get(key)
    values: list[str] = []
    if isinstance(value, str):
        values = [value]
    elif isinstance(value, (list, tuple)):
        values = [str(v) for v in value]
    cleaned = []
    for item in values:
        text = _bounded_text(item)
        if text:
            cleaned.append(text)
        if len(cleaned) >= limit:
            break
    return tuple(cleaned)


def _first_matching(records: tuple[str, ...], prefix: str) -> Optional[str]:
    for record in records:
        if record.lower().startswith(prefix):
            return record
    return None


def assess_mail_posture(domain: str, apex: Mapping[str, Any],
                        dmarc: Mapping[str, Any]) -> dict[str, Any]:
    """Assess SPF/DMARC from observed TXT records; DKIM is explicitly unassessed."""
    apex_txt = _record_list(apex, "txt")
    dmarc_txt = _record_list(dmarc, "txt")

    spf_record = _first_matching(apex_txt, _SPF_PREFIX)
    spf_qualifier = None
    if spf_record:
        match = _ALL_QUALIFIER_RE.search(spf_record)
        spf_qualifier = match.group(0).lower() if match else None
    spf_weak = bool(spf_record) and spf_qualifier in ("+all", "?all")

    dmarc_record = _first_matching(dmarc_txt, _DMARC_PREFIX)
    dmarc_policy = None
    if dmarc_record:
        match = _DMARC_POLICY_RE.search(dmarc_record)
        dmarc_policy = match.group(1).lower() if match else None
    dmarc_weak = bool(dmarc_record) and dmarc_policy == "none"

    gaps: list[str] = []
    if not spf_record:
        gaps.append("SPF_MISSING")
    elif spf_weak:
        gaps.append("SPF_PERMISSIVE")
    if not dmarc_record:
        gaps.append("DMARC_MISSING")
    elif dmarc_weak:
        gaps.append("DMARC_POLICY_NONE")

    return {
        "spf_present": bool(spf_record),
        "spf_record": spf_record,
        "spf_all_qualifier": spf_qualifier,
        "spf_weak": spf_weak,
        "dmarc_present": bool(dmarc_record),
        "dmarc_record": dmarc_record,
        "dmarc_policy": dmarc_policy,
        "dmarc_weak": dmarc_weak,
        "dkim_assessment": DKIM_NOT_ASSESSED,
        "dkim_present": None,
        "mail_posture_gaps": tuple(gaps),
    }


# ---------------------------------------------------------------------------
# 5. Outcome + engine entry point
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class NetDnsOutcome:
    """Result of one authorized DNS-record read attempt."""

    terminal_state: str
    completion_extent: str
    provider_started: bool
    provider_interacted_with_target: bool
    target: str
    availability: str
    provider_version: Optional[str] = None
    record_count: int = 0
    posture_gap_count: int = 0
    scope_label: Optional[str] = None
    records: tuple[ObservationRecord, ...] = ()
    record_refs: tuple[str, ...] = ()
    evidence_ref: Optional[str] = None
    status_message: Optional[str] = None


def _coverage_fact(*, session_ref: str, execution_ref: str,
                   execution_attempt_id: str, reason: str, detail: str,
                   process_boot_id: Optional[str],
                   domain: Optional[str] = None) -> ObservationRecord:
    observation_id = derive_observation_id(
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_class=CLASS_COVERAGE_FACT,
        record_kind=KIND_COULD_NOT_TEST,
        producer_id=PROVIDER_ID,
        producer_version=PROVIDER_VERSION_UNRESOLVED,
        local_record_key=f"coverage:{reason}:{domain or '-'}:{execution_attempt_id}",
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
        target_refs=(domain,) if domain else (),
        semantic_payload={"reason": reason, "detail": detail},
    )


def read_dns_records(
    domain: str,
    *,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    in_scope_roots: tuple[str, ...] = (),
    exe: Optional[str] = None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    max_report_bytes: int = DEFAULT_MAX_REPORT_BYTES,
    record_store: Optional[RecordStore] = None,
    evidence_store: Optional[EvidenceStore] = None,
    process_boot_id: Optional[str] = None,
    monotonic_ns: Optional[int] = None,
) -> NetDnsOutcome:
    """Execute OP-NET-DNS-RECORDS for one authorized domain.

    Fail-closed scope first; resolves and version-verifies dnsx; queries the
    domain apex (A/AAAA/CNAME/MX/NS/TXT) plus ``_dmarc.<domain>`` TXT; normalizes
    the observed records and SPF/DMARC posture into a TARGET_OBSERVATION record.
    An unobserved domain yields a COULD_NOT_TEST coverage fact (unknown, not
    absent); DKIM is explicitly unassessed.
    """
    normalized = normalize_domain(domain)
    in_scope, scope_root = authorize_domain(normalized, in_scope_roots)
    if not in_scope:
        coverage = _coverage_fact(
            session_ref=session_ref, execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id, reason="out-of-scope",
            detail=f"domain {normalized!r} is outside every authorized root",
            process_boot_id=process_boot_id, domain=normalized,
        )
        if record_store is not None:
            record_store.put(coverage)
        return NetDnsOutcome(
            terminal_state="DENIED", completion_extent=EXTENT_NONE,
            provider_started=False, provider_interacted_with_target=False,
            target=normalized, availability=dnsx_availability(exe)[0],
            status_message="domain is outside every authorized root",
            records=(coverage,), record_refs=(coverage.observation_id,),
        )

    availability, provider_version = dnsx_availability(exe)
    if availability != "AVAILABLE":
        coverage = _coverage_fact(
            session_ref=session_ref, execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            reason="provider-unavailable",
            detail=("dnsx binary not found (AEGIS_DNSX_BIN override, tools/dnsx, "
                    "or PATH); DNS read cannot run."),
            process_boot_id=process_boot_id, domain=normalized,
        )
        if record_store is not None:
            record_store.put(coverage)
        return NetDnsOutcome(
            terminal_state="UNAVAILABLE", completion_extent=EXTENT_NONE,
            provider_started=False, provider_interacted_with_target=False,
            target=normalized, availability=availability,
            scope_label=scope_root, status_message="dnsx provider unavailable",
            records=(coverage,), record_refs=(coverage.observation_id,),
        )

    resolved_exe = resolve_dnsx(exe)
    dmarc_host = DMARC_HOST_TEMPLATE.format(domain=normalized)
    hosts_input = f"{normalized}\n{dmarc_host}\n".encode("utf-8")
    argv = [resolved_exe, "-json", "-silent", "-a", "-aaaa", "-cname",
            "-mx", "-ns", "-txt", "-no-color"]

    provider_started = False
    try:
        from aegis.fabric.contained_exec import run_contained
        completed = run_contained(argv, timeout=timeout_s, cwd=str(Path(resolved_exe).parent), stdin_bytes=hosts_input)
    except Exception:
        completed = None
    if completed is None:
        coverage = _coverage_fact(
            session_ref=session_ref, execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            reason="subprocess-error",
            detail="contained launch/timeout/error (fail-closed)",
            process_boot_id=process_boot_id, domain=normalized,
        )
        if record_store is not None:
            record_store.put(coverage)
        return NetDnsOutcome(
            terminal_state="UNAVAILABLE", completion_extent=EXTENT_NONE,
            provider_started=False, provider_interacted_with_target=False,
            target=normalized, availability=availability,
            provider_version=provider_version, scope_label=scope_root,
            status_message="subprocess-error",
            records=(coverage,), record_refs=(coverage.observation_id,),
        )
    if completed.returncode != 0:
        coverage = _coverage_fact(
            session_ref=session_ref, execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            reason="provider-exit-error",
            detail=f"dnsx exited with code {completed.returncode}",
            process_boot_id=process_boot_id, domain=normalized,
        )
        if record_store is not None:
            record_store.put(coverage)
        return NetDnsOutcome(
            terminal_state="UNAVAILABLE", completion_extent=EXTENT_NONE,
            provider_started=True, provider_interacted_with_target=False,
            target=normalized, availability=availability,
            provider_version=provider_version, scope_label=scope_root,
            status_message="provider-exit-error",
            records=(coverage,), record_refs=(coverage.observation_id,),
        )
    provider_started = True

    raw = completed.stdout or b""
    if len(raw) > max_report_bytes:
        coverage = _coverage_fact(
            session_ref=session_ref, execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            reason="report-size-exceeded",
            detail=f"captured provider output exceeds max_report_bytes={max_report_bytes}",
            process_boot_id=process_boot_id, domain=normalized,
        )
        if record_store is not None:
            record_store.put(coverage)
        return NetDnsOutcome(
            terminal_state="UNAVAILABLE", completion_extent=EXTENT_NONE,
            provider_started=True, provider_interacted_with_target=False,
            target=normalized, availability=availability,
            provider_version=provider_version, scope_label=scope_root,
            status_message="report-size-exceeded",
            records=(coverage,), record_refs=(coverage.observation_id,),
        )

    evidence_ref: Optional[str] = None
    if evidence_store is not None:
        evidence_ref = f"evidence:{execution_attempt_id}:dnsx"
        evidence_store.capture(
            evidence_ref=evidence_ref, source_bytes=raw, redact_secrets={},
            max_bytes=max_report_bytes,
        )

    try:
        parsed = parse_dnsx_jsonl(raw.decode("utf-8", errors="replace"))
    except DnsxReportError as exc:
        coverage = _coverage_fact(
            session_ref=session_ref, execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id, reason="report-error",
            detail=str(exc)[:400], process_boot_id=process_boot_id,
            domain=normalized,
        )
        if record_store is not None:
            record_store.put(coverage)
        return NetDnsOutcome(
            terminal_state="UNAVAILABLE", completion_extent=EXTENT_NONE,
            provider_started=True, provider_interacted_with_target=True,
            target=normalized, availability=availability,
            provider_version=provider_version, scope_label=scope_root,
            status_message="report-error",
            records=(coverage,), record_refs=(coverage.observation_id,),
        )

    apex = parsed.get(normalized, {})
    dmarc = parsed.get(dmarc_host, {})
    observed = bool(apex) or bool(dmarc)
    if not observed:
        coverage = _coverage_fact(
            session_ref=session_ref, execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            reason="no-records-observed",
            detail=("dnsx returned no records for the domain or its _dmarc host; "
                    "this is an unknown, not an absence"),
            process_boot_id=process_boot_id, domain=normalized,
        )
        if record_store is not None:
            record_store.put(coverage)
        return NetDnsOutcome(
            terminal_state="UNAVAILABLE", completion_extent=EXTENT_NONE,
            provider_started=True, provider_interacted_with_target=True,
            target=normalized, availability=availability,
            provider_version=provider_version, scope_label=scope_root,
            status_message="no-records-observed",
            records=(coverage,), record_refs=(coverage.observation_id,),
            evidence_ref=evidence_ref,
        )

    posture = assess_mail_posture(normalized, apex, dmarc)
    payload: dict[str, Any] = {
        "record_type": RECORD_TYPE_DNS_POSTURE,
        "target_domain": normalized,
        "a": _record_list(apex, "a"),
        "aaaa": _record_list(apex, "aaaa"),
        "cname": _record_list(apex, "cname"),
        "mx": _record_list(apex, "mx"),
        "ns": _record_list(apex, "ns"),
        "txt": _record_list(apex, "txt"),
        "dmarc_txt": _record_list(dmarc, "txt"),
        "detection_method": DETECTION_METHOD_DNS_QUERY,
        "report_shape": REPORT_SHAPE_JSONL,
        "provider_version": provider_version,
        **posture,
        "sq_eha_002_deferred": (
            "lookalike/typo-squat resolution is a distinct operation "
            "(resolve_lookalike_domains) and is not answered by this slice"
        ),
    }
    observation_id = derive_observation_id(
        session_ref=session_ref, execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_class=CLASS_TARGET_OBSERVATION, record_kind=KIND_POSITIVE,
        producer_id=PROVIDER_ID,
        producer_version=provider_version or PROVIDER_VERSION_UNRESOLVED,
        local_record_key=f"dns-posture:{normalized}:{execution_attempt_id}",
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
        provider_version=provider_version or PROVIDER_VERSION_UNRESOLVED,
        adapter_version=ADAPTER_VERSION,
        normalizer_schema_version=NORMALIZER_SCHEMA_VERSION,
        target_refs=(normalized,),
        scope_refs=(scope_root,) if scope_root else (),
        evidence_refs=(evidence_ref,) if evidence_ref else (),
        polarity="POSITIVE",
        truth_authority_ceiling="RECORD",
        limitations=(
            "DNS records as observed at query time; SPF/DMARC posture is derived "
            "from observed TXT strings and is not a deliverability or "
            "exploitability verdict; DKIM selectors are not enumerable and are "
            "not assessed; an unobserved record is unknown, not absent",
        ),
        semantic_payload=payload,
    )
    if record_store is not None:
        record_store.put(record)

    record_count = sum(len(payload[key]) for key in
                       ("a", "aaaa", "cname", "mx", "ns", "txt", "dmarc_txt"))
    return NetDnsOutcome(
        terminal_state="COMPLETED",
        completion_extent=EXTENT_FULL,
        provider_started=provider_started,
        provider_interacted_with_target=True,
        target=normalized,
        availability=availability,
        provider_version=provider_version,
        record_count=record_count,
        posture_gap_count=len(posture["mail_posture_gaps"]),
        scope_label=scope_root,
        records=(record,),
        record_refs=(record.observation_id,),
        evidence_ref=evidence_ref,
    )


def new_execution_ref() -> str:
    return f"exec-ref:{uuid.uuid4().hex[:16]}"
