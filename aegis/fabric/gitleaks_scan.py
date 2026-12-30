"""CAP-SCA-SECRET — committed-secret detection via gitleaks (Phase 03, slice P3-02).

Provider-contract-faithful engine (PROV-SCA-GITLEAKS; gitleaks, MIT) that scans
an **authorized directory or single file** for secret-bearing matches and
normalizes the provider's report into canonical Fabric TARGET_OBSERVATION
records with a machine provenance envelope, bounded evidence, an honest
availability surface, and a distribution posture that is explicitly **not yet
bundled** (REQ-CAP-009: `bundling_allowed` stays False until a legal/engineering
approval record exists).

Secret-handling contract (adapter boundary):
- Every finding's raw ``Secret`` and ``Match`` values are consumed **only inside**
  this module. They NEVER appear in a record payload, an event payload, a data
  bag entry, or a report projection.
- The process itself is launched with ``--redact=100`` so even the transient
  captured stdout carries no raw secret bytes (defense in depth).
- The adapter boundary additionally re-replaces any remaining raw secret it
  parsed from an (unredacted, fixture) stream before evidence is captured, so
  ``EvidenceRecord`` stays sanitized. A fail-closed guard asserts the persisted
  payload of every finding contains none of the parsed secret values.

Design notes (honest limitations):
- gitleaks 8.30.1 emits a **JSON array** report; the adapter is a tolerant
  stream parser that consumes either the whole-array shape or newline-delimited
  JSON objects (NDJSON) and records which shape was consumed
  (``report_shape``). The proposal's "NDJSON protocol adapter" is therefore a
  labeled, forward-compatible general position, not a claim that gitleaks emits
  NDJSON today.
- A clean result is a bounded negative: it is scoped to the provider's rule set
  and rule coverage, never a proof that no secret exists.
- Commit-history scanning (``gitleaks git``) is deliberately NOT claimed in
  this slice; the engine scans an authorized working tree/file (``gitleaks dir``),
  answering SQ-SCA-003/004 at A0 without git-history lifting being implied.

Contribution to the taxonomy: SQ-SCA-003, SQ-SCA-004 (committed secrets /
hardcoded credentials in active source).
"""

from __future__ import annotations

import hashlib
import inspect
import json
import os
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
    KIND_NEGATIVE,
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

CAPABILITY_ID = "CAP-SCA-SECRET"
CAPABILITY_NAME = "Committed Secret Detection"
OPERATION_ID = "OP-SCA-SECRET-SCAN"
PROVIDER_ID = "PROV-SCA-GITLEAKS"
ADAPTER_ID = "ADP-SCA-GITLEAKS"
ADAPTER_VERSION = "1.0.0"
ADAPTER_SCHEMA_VERSION = "1.0.0"
NORMALIZER_SCHEMA_VERSION = "1.0.0"
DOMAIN = "GEN"

# gitleaks 8.30.1 (verified locally; see docs/product/04 row CAP-SCA-SECRET).
OBSERVED_PROVIDER_VERSION = "8.30.1"
PROVIDER_VERSION_UNRESOLVED = "0.0.0"

RECORD_TYPE_SECRET_FINDING = "SCA_SECRET_FINDING"
RECORD_TYPE_CLEAN_SCAN = "SCA_SOURCE_SCAN_CLEAN"
RECORD_TYPE_SCOPE_DECISION = "SCA_SOURCE_SCAN_SCOPE"
SCAN_SOURCE_DIR = "DIR_SCAN"
DETECTION_METHOD_UNDECLARED = "UNDECLARED_BY_PROVIDER"

REDACTED_PLACEHOLDER = "<REDACTED>"
REPORT_SHAPE_JSON_ARRAY = "json_array"
REPORT_SHAPE_NDJSON = "ndjson"

DEFAULT_TIMEOUT_S = 300.0
DEFAULT_MAX_REPORT_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_TARGET_MEGABYTES = 200
GITLEAKS_EXIT_LEAKS_FOUND = 1

TRUTH_CEILING_DOC = (
    "CAP-SCA-SECRET truth ceiling (P3-02): TARGET_OBSERVATION records bind to "
    "the gitleaks report with a machine provenance envelope; the scan is a "
    "rule-set-bounded observation over an authorized working tree; no "
    "completeness, validity, contact, or removal claim is implied."
)


# ---------------------------------------------------------------------------
# 2. Errors + availability
# ---------------------------------------------------------------------------


class GitleaksScanError(Exception):
    """Base error for the gitleaks scan engine."""


class GitleaksUnavailableError(GitleaksScanError):
    """No verifiable gitleaks binary is available to run."""


class ScopeEnforcementError(GitleaksScanError):
    """The requested source root is outside every authorized scope root."""


class GitleaksReportError(GitleaksScanError):
    """The provider's report output could not be consumed safely."""


def resolve_gitleaks(exe: Optional[str] = None) -> Optional[str]:
    """Resolve a verifiable gitleaks executable.

    Explicit ``exe`` wins when it resolves and reports a version; otherwise the
    settings-resolved path (AEGIS_GITLEAKS_BIN -> tools/gitleaks -> PATH) is
    used. Returns the executable path or ``None``.
    """
    candidates: list[str] = []
    if exe:
        candidates.append(str(Path(exe).expanduser()))
    configured = os.getenv("AEGIS_GITLEAKS_BIN", "").strip()
    if configured:
        candidates.append(str(Path(configured).expanduser()))
    from config import settings

    resolved = settings.PATHS.get("gitleaks")
    if resolved:
        candidates.append(str(resolved))
    imported = shutil_which()
    if imported:
        candidates.append(imported)

    seen: set[str] = set()
    for candidate in candidates:
        key = os.path.normcase(os.path.abspath(candidate))
        if not Path(candidate).exists() or key in seen:
            continue
        seen.add(key)
        if probe_gitleaks_version(candidate) is not None:
            return candidate
    return None


def shutil_which() -> Optional[str]:
    import shutil

    return shutil.which("gitleaks")


def probe_gitleaks_version(exe: str) -> Optional[str]:
    """Return the normalized gitleaks version for a binary, or ``None``."""
    try:
        from aegis.fabric.contained_exec import run_contained
        completed = run_contained([exe, "version"], timeout=20, cwd=str(Path(exe).parent))
    except Exception:
        return None
    if completed is None or completed.returncode != 0:
        return None
    try:
        from config.settings import extract_gitleaks_version
    except Exception:  # pragma: no cover - fallback only
        return None
    return extract_gitleaks_version(completed.stdout, completed.stderr)


def gitleaks_scan_availability(exe: Optional[str] = None) -> tuple[str, Optional[str]]:
    """Runtime availability + resolved provider version.

    Returns ``("AVAILABLE", version)`` when a verifiable gitleaks binary is
    resolvable, otherwise ``("UNAVAILABLE", None)``. The honest
    ``UNAVAILABLE`` path is additionally exercised at runtime whenever the
    scan cannot launch or its report cannot be consumed.
    """
    resolved = resolve_gitleaks(exe)
    if resolved is None:
        return "UNAVAILABLE", None
    version = probe_gitleaks_version(resolved)
    if version is None:
        return "UNAVAILABLE", None
    return "AVAILABLE", version


# ---------------------------------------------------------------------------
# 3. Provider + adapter identity, distribution posture, registered contract
# ---------------------------------------------------------------------------


def provider_identity():
    """Provider identity binding (provider_contract §2) for PROV-SCA-GITLEAKS."""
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


def gitleaks_license_posture():
    """Honest current distribution posture for the resolved gitleaks binary.

    gitleaks is MIT-licensed, but the workspace has **not** been through the
    distribution-approval workflow. ``distribution_mode`` therefore reflects
    the actual channel in use (USER_INSTALLED) and ``bundling_allowed`` stays
    False with ``bundling_approval_state=LEGAL_REVIEW_REQUIRED`` (REQ-CAP-009 in
    docs/specs/capability_contract_requirements_v1.md; provider_contract_v1.md
    :114-124 requires digest/signature provenance for any BUNDLED provider).
    """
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
            "docs/product/04_TOOL_CANDIDATE_MATRIX.md CAP-SCA-SECRET row; "
            "REQ-CAP-009 docs/specs/capability_contract_requirements_v1.md:38-39; "
            "provider_contract_v1.md:114-124 bundled digest/signature gate"
        ),
    )


def bundling_gate_passes(posture=None) -> bool:
    """Distribution release gate: bundling requires explicit approval (FX-021)."""
    from aegis.fabric.providers import bundling_gate_passes as _gate_passes

    return _gate_passes(posture or gitleaks_license_posture())


def gitleaks_adapter() -> AdapterIdentity:
    """Versioned adapter identity bound into the certification subject (FX-041)."""
    return AdapterIdentity(
        adapter_id=ADAPTER_ID,
        adapter_version=ADAPTER_VERSION,
        adapter_schema_version=ADAPTER_SCHEMA_VERSION,
        normalizer_schema_version=NORMALIZER_SCHEMA_VERSION,
        provider_bindings=(PROVIDER_ID,),
    )


def sca_secret_capability_contract() -> CapabilityContract:
    """Registered contract for CAP-SCA-SECRET / OP-SCA-SECRET-SCAN."""
    action_profile = ActionProfile(
        interaction_mode="OBSERVE",
        target_mutation="NONE",
        side_effect_risk="LOW",
        authorization_requirement="A0",
        autonomy_mode="NONE",
        credential_requirement="NONE",
        execution_privilege="PROCESS",
        environment_sensitivity="NATIVE",
    )
    operation = Operation(
        operation_id=OPERATION_ID,
        input_contract=("SOURCE_ROOT", "AUTHORIZED_ROOTS", "PROVIDER"),
        action_profile=action_profile,
        resource_intensity="LOW",
        resource_budget_default={"timeout_s": DEFAULT_TIMEOUT_S},
        egress_policy="NEITHER",
        data_sensitivity="HIGH",
        verification_op_class="REOBSERVE",
    )
    return CapabilityContract(
        capability_id=CAPABILITY_ID,
        capability_name=CAPABILITY_NAME,
        domain=DOMAIN,
        answers_sq=("SQ-SCA-003", "SQ-SCA-004"),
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


def sca_secret_certification_subject(contract: Optional[CapabilityContract] = None) -> CertificationSubject:
    """Frozen certification subject for CAP-SCA-SECRET (doc 07 §5, FX-041/028)."""
    contract = contract or sca_secret_capability_contract()
    return CertificationSubject(
        capability_id=CAPABILITY_ID,
        provider_id=PROVIDER_ID,
        provider_version=OBSERVED_PROVIDER_VERSION,
        adapter_id=ADAPTER_ID,
        adapter_version=ADAPTER_VERSION,
        operation_contract_digest=_operation_contract_digest(contract),
        action_profile_digest=_action_profile_digest(contract),
        truth_ceiling_digest=_truth_ceiling_digest(),
        capability_contract_schema_version="1.0.0",
        adapter_implementation_digest=_source_digest(),
        normalizer_schema_version=NORMALIZER_SCHEMA_VERSION,
    )


def sca_secret_int_record(cert_id: str,
                          subject: Optional[CertificationSubject] = None) -> CertificationRecord:
    """Appendable INT-bound record for the ledger (status UNBOUND = not yet CERT)."""
    return CertificationRecord(
        cert_id=cert_id,
        subject=subject or sca_secret_certification_subject(),
        status=CERTIFICATION_UNBOUND,
    )


# ---------------------------------------------------------------------------
# 4. Authorized scope enforcement
# ---------------------------------------------------------------------------


def normalize_source_root(value: str) -> str:
    """Resolve a source root to an absolute normalized path string."""
    if not value or not isinstance(value, str):
        raise GitleaksScanError("empty source root")
    resolved = Path(value).expanduser().resolve()
    if not resolved.exists():
        raise GitleaksScanError(f"source root does not exist: {value!r}")
    return str(resolved)


def authorize_scope(root: str, authorized_roots: tuple[str, ...]) -> tuple[bool, Optional[str]]:
    """Fail-closed scope check: is ``root`` inside an authorized root?

    Both sides are resolved to absolute paths and compared on common path
    prefix, so a path is in scope iff it equals an authorized root or lives
    beneath one. Returns ``(in_scope, matched_root_or_None)``.
    """
    root_abs = normalize_source_root(root)
    for raw_root in authorized_roots or ():
        if not raw_root or not isinstance(raw_root, str):
            continue
        root_candidate = str(Path(raw_root).expanduser().resolve())
        try:
            common = os.path.commonpath((root_candidate, root_abs))
        except ValueError:
            continue
        if common == root_candidate:
            return True, root_candidate
    return False, None


def assert_authorized_scope(root: str, authorized_roots: tuple[str, ...]) -> str:
    """Raise ScopeEnforcementError unless ``root`` is authorized."""
    in_scope, matched = authorize_scope(root, authorized_roots)
    if not in_scope:
        raise ScopeEnforcementError(
            f"source root {root!r} is outside every authorized scope root"
        )
    return matched


# ---------------------------------------------------------------------------
# 5. Report protocol adapter (JSON-array + NDJSON tolerant; secret boundary)
# ---------------------------------------------------------------------------


def parse_gitleaks_report(text: str) -> tuple[str, list[dict]]:
    """Consume the provider's report output into ``(shape, findings)``.

    Tolerant, fail-closed stream parsing: the whole-output JSON-array shape
    (what gitleaks emits) or newline-delimited JSON objects (NDJSON) are
    accepted; ``report_shape`` labels which was consumed. Anything else raises
    :class:`GitleaksReportError` — malformed output never becomes a record.
    """
    if text is None or not isinstance(text, str):
        raise GitleaksReportError("gitleaks report is not text")
    stripped = text.lstrip()
    if not stripped:
        raise GitleaksReportError("gitleaks report is empty")
    if stripped.startswith("["):
        try:
            payload = json.loads(text)
        except (ValueError, TypeError) as exc:
            raise GitleaksReportError(f"gitleaks JSON-array report invalid: {exc}") from exc
        if not isinstance(payload, list):
            raise GitleaksReportError("gitleaks JSON-array report is not a list")
        return REPORT_SHAPE_JSON_ARRAY, [dict(f) for f in payload if isinstance(f, dict)]

    findings: list[dict] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        if not (line.startswith("{") and line.endswith("}")):
            raise GitleaksReportError(
                f"gitleaks NDJSON line {lineno} is not a JSON object"
            )
        try:
            parsed = json.loads(line)
        except (ValueError, TypeError) as exc:
            raise GitleaksReportError(f"gitleaks NDJSON line {lineno} invalid: {exc}") from exc
        if not isinstance(parsed, dict):
            raise GitleaksReportError(f"gitleaks NDJSON line {lineno} is not an object")
        findings.append(parsed)
    return REPORT_SHAPE_NDJSON, findings


def collect_secret_values(raw_findings: list[dict]) -> tuple[str, ...]:
    """The raw secret values parsed at the adapter boundary (never persisted).

    These are used only to re-replace them inside evidence bytes and to run the
    fail-closed guard below; they never enter records, events, or projections.
    """
    found: list[str] = []
    for finding in raw_findings:
        secret = finding.get("Secret")
        if isinstance(secret, str) and secret and secret != REDACTED_PLACEHOLDER:
            found.append(secret)
        match = finding.get("Match")
        if isinstance(match, str) and match and match != REDACTED_PLACEHOLDER:
            found.append(match)
    seen: list[str] = []
    for value in found:
        if value not in seen:
            seen.append(value)
    return tuple(seen)


def assert_no_credential_text(payload_text: str, secrets: tuple[str, ...]) -> None:
    """Fail closed if any parsed secret value surfaced in a persisted payload."""
    for secret in secrets:
        if secret and secret in payload_text:
            raise GitleaksScanError(
                "secret-bearing content leaked into the persisted payload "
                "boundary (adapter guard)"
            )


def _relativize(raw_finding: Mapping[str, Any], root: str) -> Optional[str]:
    file_value = raw_finding.get("File")
    if not file_value or not isinstance(file_value, str):
        return None
    resolved = Path(file_value).resolve()
    try:
        relative = resolved.relative_to(Path(root).resolve())
    except ValueError:
        relative = Path(file_value)
    return relative.as_posix()


# ---------------------------------------------------------------------------
# 6. Outcome + engine entry point
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class GitleaksScanOutcome:
    """Result of one authorized secret scan attempt."""

    terminal_state: str
    completion_extent: str
    provider_started: bool
    provider_interacted_with_target: bool
    source_root: str
    availability: str
    finding_count: int = 0
    clean: bool = False
    provider_version: Optional[str] = None
    report_shape: Optional[str] = None
    scope_label: Optional[str] = None
    records: tuple[ObservationRecord, ...] = ()
    record_refs: tuple[str, ...] = ()
    evidence_ref: Optional[str] = None
    status_message: Optional[str] = None


def _coverage_fact(
    *,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    reason: str,
    detail: str,
    process_boot_id: Optional[str],
) -> ObservationRecord:
    observation_id = derive_observation_id(
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_class=CLASS_COVERAGE_FACT,
        record_kind=KIND_COULD_NOT_TEST,
        producer_id=PROVIDER_ID,
        producer_version=PROVIDER_VERSION_UNRESOLVED,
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


def scan_authorized_source(
    source_root: str,
    *,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    authorized_roots: tuple[str, ...] = (),
    exe: Optional[str] = None,
    redact: bool = True,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    max_report_bytes: int = DEFAULT_MAX_REPORT_BYTES,
    max_target_megabytes: int = DEFAULT_MAX_TARGET_MEGABYTES,
    record_store: Optional[RecordStore] = None,
    evidence_store: Optional[EvidenceStore] = None,
    process_boot_id: Optional[str] = None,
    monotonic_ns: Optional[int] = None,
) -> GitleaksScanOutcome:
    """Execute OP-SCA-SECRET-SCAN over one authorized source root.

    Enforces the authorized directory/file scope first (fail-closed), resolves
    and version-verifies the provider, launches ``gitleaks dir`` with a bounded
    report budget, consumes the report at the adapter boundary with raw secrets
    handled inside the module, and normalizes findings into machine
    TARGET_OBSERVATION records with sanitized, bounded evidence.

    Honest terminal states: ``UNAVAILABLE`` (no binary / launch / report
    failure), ``DENIED`` (out of scope), or ``COMPLETED`` (scan consumed, with
    ``clean`` true when zero findings were observed).
    """
    resolved_root = normalize_source_root(source_root)
    try:
        scope_root = assert_authorized_scope(resolved_root, authorized_roots)
    except ScopeEnforcementError as exc:
        scope = _coverage_fact(
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            reason="out-of-scope",
            detail=str(exc)[:400],
            process_boot_id=process_boot_id,
        )
        if record_store is not None:
            record_store.put(scope)
        return GitleaksScanOutcome(
            terminal_state="DENIED",
            completion_extent=EXTENT_NONE,
            provider_started=False,
            provider_interacted_with_target=False,
            source_root=resolved_root,
            availability="UNAVAILABLE",
            scope_label=None,
            records=(scope,),
            record_refs=(scope.observation_id,),
            status_message="source root is outside every authorized scope root",
        )

    availability, provider_version = gitleaks_scan_availability(exe)
    if availability != "AVAILABLE":
        reason = "provider-unavailable"
        detail = (
            "gitleaks binary not found (AEGIS_GITLEAKS_BIN override, "
            "tools/gitleaks, or PATH); scan cannot run."
        )
    else:
        reason = None
        detail = ""
    if reason is not None:
        coverage = _coverage_fact(
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            reason=reason,
            detail=detail,
            process_boot_id=process_boot_id,
        )
        if record_store is not None:
            record_store.put(coverage)
        return GitleaksScanOutcome(
            terminal_state="UNAVAILABLE",
            completion_extent=EXTENT_NONE,
            provider_started=False,
            provider_interacted_with_target=False,
            source_root=resolved_root,
            availability=availability,
            scope_label=scope_root,
            records=(coverage,),
            record_refs=(coverage.observation_id,),
            status_message="gitleaks provider unavailable",
        )

    resolved_exe = resolve_gitleaks(exe)
    argv: list[str] = [resolved_exe, "dir", "--no-banner", "--no-color",
                       "--log-level", "error",
                       "--report-format", "json", "--report-path", "-",
                       "--max-target-megabytes", str(max_target_megabytes),
                       "--exit-code", str(GITLEAKS_EXIT_LEAKS_FOUND)]
    if redact:
        argv.append("--redact=100")
    argv.append(resolved_root)

    provider_started = False
    try:
        from aegis.fabric.contained_exec import run_contained
        completed = run_contained(argv, timeout=timeout_s, cwd=str(Path(resolved_exe).parent))
    except Exception:
        completed = None
    if completed is None:
        return _coverage_outcome(
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            resolved_root=resolved_root,
            scope_root=scope_root,
            availability=availability,
            provider_version=provider_version,
            reason="subprocess-error",
            detail="contained launch/timeout/error (fail-closed)",
            provider_started=False,
            process_boot_id=process_boot_id,
            record_store=record_store,
        )
    provider_started = True

    if completed.returncode not in (0, GITLEAKS_EXIT_LEAKS_FOUND):
        return _coverage_outcome(
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            resolved_root=resolved_root,
            scope_root=scope_root,
            availability=availability,
            provider_version=provider_version,
            reason="subprocess-error",
            detail=f"gitleaks exited with code {completed.returncode}",
            provider_started=True,
            process_boot_id=process_boot_id,
            record_store=record_store,
        )

    raw = completed.stdout or b""
    if len(raw) > max_report_bytes:
        return _coverage_outcome(
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            resolved_root=resolved_root,
            scope_root=scope_root,
            availability=availability,
            provider_version=provider_version,
            reason="report-size-exceeded",
            detail=f"captured report exceeds max_report_bytes={max_report_bytes}",
            provider_started=True,
            process_boot_id=process_boot_id,
            record_store=record_store,
        )

    try:
        shape, raw_findings = parse_gitleaks_report(
            raw.decode("utf-8", errors="replace")
        )
    except GitleaksReportError as exc:
        return _coverage_outcome(
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            resolved_root=resolved_root,
            scope_root=scope_root,
            availability=availability,
            provider_version=provider_version,
            reason="report-error",
            detail=str(exc)[:400],
            provider_started=True,
            process_boot_id=process_boot_id,
            record_store=record_store,
        )

    secrets = collect_secret_values(raw_findings)
    evidence_ref: Optional[str] = None
    redacted_bytes = raw
    for secret in secrets:
        redacted_bytes = redacted_bytes.replace(
            secret.encode("utf-8", errors="replace"), REDACTED_PLACEHOLDER.encode("utf-8")
        )
    if evidence_store is not None:
        evidence_ref = f"evidence:{execution_attempt_id}:gitleaks"
        evidence_store.capture(
            evidence_ref=evidence_ref,
            source_bytes=redacted_bytes,
            redact_secrets=(
                {secret: REDACTED_PLACEHOLDER for secret in secrets} if secrets else {}
            ),
            max_bytes=max_report_bytes,
        )

    stored_records: list[ObservationRecord] = []
    for finding in raw_findings:
        payload = _normalized_finding_payload(
            finding, root=resolved_root, shape=shape, provider_version=provider_version
        )
        payload_text = json.dumps(payload, sort_keys=True, default=str)
        if secrets:
            assert_no_credential_text(payload_text, secrets)
        observation_id = derive_observation_id(
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            record_class=CLASS_TARGET_OBSERVATION,
            record_kind=KIND_POSITIVE,
            producer_id=PROVIDER_ID,
            producer_version=provider_version or PROVIDER_VERSION_UNRESOLVED,
            local_record_key=(
                f"secret:{payload.get('rule_id')}:{payload.get('file')}:"
                f"{payload.get('start_line')}:{execution_attempt_id}"
            ),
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
            target_refs=(payload.get("file") or resolved_root,),
            authorization_refs=(),
            scope_refs=(scope_root,) if scope_root else (),
            evidence_refs=(evidence_ref,) if evidence_ref else (),
            raw_artifact_refs=(),
            polarity="POSITIVE",
            confidence_ceiling=0.5,
            truth_authority_ceiling="RECORD",
            limitations=(
                "rule-set-bounded detection; secrets redacted at the adapter boundary",
            ),
            semantic_payload=payload,
        )
        stored_records.append(record)
        if record_store is not None:
            record_store.put(record)

    if not raw_findings:
        clean_record = _clean_scan_record(
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            resolved_root=resolved_root,
            scope_root=scope_root,
            provider_version=provider_version,
            shape=shape,
            evidence_ref=evidence_ref,
            process_boot_id=process_boot_id,
            monotonic_ns=monotonic_ns,
        )
        stored_records.append(clean_record)
        if record_store is not None:
            record_store.put(clean_record)

    return GitleaksScanOutcome(
        terminal_state="COMPLETED",
        completion_extent=EXTENT_FULL,
        provider_started=provider_started,
        provider_interacted_with_target=True,
        source_root=resolved_root,
        availability=availability,
        finding_count=len(raw_findings),
        clean=not raw_findings,
        provider_version=provider_version,
        report_shape=shape,
        scope_label=scope_root,
        records=tuple(stored_records),
        record_refs=tuple(r.observation_id for r in stored_records),
        evidence_ref=evidence_ref,
    )


def _normalized_finding_payload(
    raw: Mapping[str, Any],
    *,
    root: str,
    shape: str,
    provider_version: Optional[str],
) -> dict[str, Any]:
    secret_value = raw.get("Secret")
    secret_redacted_by_cli = not (
        isinstance(secret_value, str) and secret_value and secret_value != REDACTED_PLACEHOLDER
    )
    secret_length = None
    if not secret_redacted_by_cli and isinstance(secret_value, str):
        secret_length = len(secret_value)
    return {
        "record_type": RECORD_TYPE_SECRET_FINDING,
        "source": SCAN_SOURCE_DIR,
        "rule_id": raw.get("RuleID"),
        "description": raw.get("Description"),
        "file": _relativize(raw, root),
        "start_line": raw.get("StartLine"),
        "end_line": raw.get("EndLine"),
        "start_column": raw.get("StartColumn"),
        "end_column": raw.get("EndColumn"),
        "entropy": raw.get("Entropy"),
        "tags": tuple(raw.get("Tags") or ()),
        "commit": raw.get("Commit") or None,
        "fingerprint": raw.get("Fingerprint"),
        "secret_present": True,
        "secret_length": secret_length,
        "secret_redacted_by_cli": secret_redacted_by_cli,
        "detection_method": DETECTION_METHOD_UNDECLARED,
        "report_shape": shape,
        "provider_version": provider_version,
    }


def _clean_scan_record(
    *,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    resolved_root: str,
    scope_root: Optional[str],
    provider_version: Optional[str],
    shape: str,
    evidence_ref: Optional[str],
    process_boot_id: Optional[str],
    monotonic_ns: Optional[int],
) -> ObservationRecord:
    payload: dict[str, Any] = {
        "record_type": RECORD_TYPE_CLEAN_SCAN,
        "source": SCAN_SOURCE_DIR,
        "finding_count": 0,
        "scan_root": resolved_root,
        "report_shape": shape,
        "provider_version": provider_version,
        "bounded_meaning": (
            "clean per gitleaks rule-set coverage; absence of a signature/entropy "
            "match is not proof that no secret exists"
        ),
    }
    observation_id = derive_observation_id(
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=KIND_NEGATIVE,
        producer_id=PROVIDER_ID,
        producer_version=provider_version or PROVIDER_VERSION_UNRESOLVED,
        local_record_key=f"clean:{resolved_root}:{execution_attempt_id}",
    )
    return ObservationRecord(
        observation_id=observation_id,
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=KIND_NEGATIVE,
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
        target_refs=(resolved_root,),
        scope_refs=(scope_root,) if scope_root else (),
        evidence_refs=(evidence_ref,) if evidence_ref else (),
        polarity="NEGATIVE",
        confidence_ceiling=0.5,
        truth_authority_ceiling="RECORD",
        negative_meaning=(
            "no secrets observed within gitleaks rule-set coverage; not a "
            "completeness or validity assertion"
        ),
        semantic_payload=payload,
    )


def _coverage_outcome(
    *,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    resolved_root: str,
    scope_root: Optional[str],
    availability: str,
    provider_version: Optional[str],
    reason: str,
    detail: str,
    provider_started: bool,
    process_boot_id: Optional[str],
    record_store: Optional[RecordStore],
) -> GitleaksScanOutcome:
    coverage = _coverage_fact(
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        reason=reason,
        detail=detail,
        process_boot_id=process_boot_id,
    )
    if record_store is not None:
        record_store.put(coverage)
    return GitleaksScanOutcome(
        terminal_state="UNAVAILABLE",
        completion_extent=EXTENT_NONE,
        provider_started=provider_started,
        provider_interacted_with_target=provider_started,
        source_root=resolved_root,
        availability=availability,
        provider_version=provider_version,
        scope_label=scope_root,
        records=(coverage,),
        record_refs=(coverage.observation_id,),
        status_message=reason,
    )


def new_execution_ref() -> str:
    return f"exec-ref:{uuid.uuid4().hex[:16]}"