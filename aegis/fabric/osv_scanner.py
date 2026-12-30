"""CAP-SUP-SBOM — manifest/package vulnerability correlation via osv-scanner.

Provider-contract-faithful engine (PROV-SCA-OSVSCANNER; osv-scanner,
Apache-2.0) that scans an **authorized directory or single manifest** for
declared package versions and correlates them against the external OSV advisory
catalog, normalizing the provider's report into canonical Fabric
TARGET_OBSERVATION records with a machine provenance envelope, bounded evidence,
an honest availability surface, and a distribution posture that is explicitly
**not yet bundled** (REQ-CAP-009: ``bundling_allowed`` stays False until a
legal/engineering approval record exists, even though Apache-2.0 would permit
redistribution).

Catalog-egress note (honest): unlike the in-house PASSIVE engines, osv-scanner
consults an external advisory catalog. The operation is therefore registered
with ``authorization_requirement=A1`` and ``egress_policy=EGRESS``; the engine
never transmits target data beyond the package coordinates the provider sends to
the catalog itself. ``--offline`` / local-database operation is available in the
provider and can be wired without changing the record contract.

Design notes (honest limitations):
- Discovery uses ``osv-scanner scan source`` over an authorized working tree with
  the lockfile/manifest plugins. Transitive resolution through deps.dev is
  disabled by default (``--no-resolve``) so results are bounded to declared
  versions; a scan therefore answers "declared version has a catalog match", not
  "the deployed artifact is exploitable".
- A clean result is a bounded negative scoped to the provider's manifest
  discovery and the OSV catalog as observed at scan time; it is never a proof of
  absence, reachability, or exploitability.
- Package coordinates are inventory, not trust: a package appearing in the
  report grants no authorization and no trust state.

Contribution to the taxonomy: SQ-SUP-001, SQ-SUP-002, SQ-SUP-007, SQ-SUP-010,
SQ-SUP-011 (GAP-SUP-001 / GAP-SUP-002).
"""

from __future__ import annotations

import hashlib
import inspect
import json
import os
import subprocess
import tempfile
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

CAPABILITY_ID = "CAP-SUP-SBOM"
CAPABILITY_NAME = "SBOM & Vulnerability Correlation"
OPERATION_ID = "OP-SUP-SBOM-SCAN"
PROVIDER_ID = "PROV-SCA-OSVSCANNER"
ADAPTER_ID = "ADP-SUP-OSVSCANNER"
ADAPTER_VERSION = "1.0.0"
ADAPTER_SCHEMA_VERSION = "1.0.0"
NORMALIZER_SCHEMA_VERSION = "1.0.0"
DOMAIN = "GEN"

# osv-scanner 2.6.0 (verified locally; see docs/product/04 row CAP-SUP-SBOM).
OBSERVED_PROVIDER_VERSION = "2.6.0"
PROVIDER_VERSION_UNRESOLVED = "0.0.0"

RECORD_TYPE_VULNERABILITY = "SUP_VULN_FINDING"
RECORD_TYPE_INVENTORY = "SUP_PACKAGE_INVENTORY"
RECORD_TYPE_SCOPE_DECISION = "SUP_SOURCE_SCAN_SCOPE"
SCAN_SOURCE_DIR = "SOURCE_SCAN"
DETECTION_METHOD_OSV_MATCH = "OSV_CATALOG_MATCH"

REPORT_SHAPE_JSON = "json"

DEFAULT_TIMEOUT_S = 300.0
DEFAULT_MAX_REPORT_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_TARGET_MEGABYTES = 200
DEFAULT_MAX_INVENTORY_ENTRIES = 500
MAX_SUMMARY_CHARS = 600
MAX_ALIASES = 20
OSV_EXIT_NO_VULNS = 0
OSV_EXIT_VULNS_FOUND = 1
OSV_EXIT_NO_PACKAGES = 128

TRUTH_CEILING_DOC = (
    "CAP-SUP-SBOM truth ceiling (P3-03): TARGET_OBSERVATION records bind to the "
    "osv-scanner report with a machine provenance envelope; the scan correlates "
    "declared package versions against the OSV catalog as observed at scan time; "
    "no exploitability, reachability, completeness, or remediation claim is "
    "implied."
)


# ---------------------------------------------------------------------------
# 2. Errors + availability
# ---------------------------------------------------------------------------


class OsvScanError(Exception):
    """Base error for the osv-scanner engine."""


class OsvScannerUnavailableError(OsvScanError):
    """No verifiable osv-scanner binary is available to run."""


class ScopeEnforcementError(OsvScanError):
    """The requested source root is outside every authorized scope root."""


class OsvReportError(OsvScanError):
    """The provider's report output could not be consumed safely."""


def shutil_which() -> Optional[str]:
    import shutil

    return shutil.which("osv-scanner")


def resolve_osv_scanner(exe: Optional[str] = None) -> Optional[str]:
    """Resolve a verifiable osv-scanner executable.

    Explicit ``exe`` wins when it resolves and reports a version; otherwise the
    settings-resolved path (AEGIS_OSV_SCANNER_BIN -> tools/osv-scanner -> PATH)
    is used. Returns the executable path or ``None``.
    """
    candidates: list[str] = []
    if exe:
        candidates.append(str(Path(exe).expanduser()))
    configured = os.getenv("AEGIS_OSV_SCANNER_BIN", "").strip()
    if configured:
        candidates.append(str(Path(configured).expanduser()))
    from config import settings

    resolved = settings.PATHS.get("osv_scanner")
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
        if probe_osv_scanner_version(candidate) is not None:
            return candidate
    return None


def probe_osv_scanner_version(exe: str) -> Optional[str]:
    """Return the normalized osv-scanner version for a binary, or ``None``."""
    try:
        from aegis.fabric.contained_exec import run_contained
        completed = run_contained([exe, "--version"], timeout=20, cwd=str(Path(exe).parent))
    except Exception:
        return None
    if completed is None or completed.returncode != 0:
        return None
    try:
        from config.settings import extract_osv_scanner_version
    except Exception:  # pragma: no cover - fallback only
        return None
    return extract_osv_scanner_version(completed.stdout, completed.stderr)


def osv_scanner_availability(exe: Optional[str] = None) -> tuple[str, Optional[str]]:
    """Runtime availability + resolved provider version.

    Returns ``("AVAILABLE", version)`` when a verifiable osv-scanner binary is
    resolvable, otherwise ``("UNAVAILABLE", None)``. The honest ``UNAVAILABLE``
    path is additionally exercised at runtime whenever the scan cannot launch or
    its report cannot be consumed.
    """
    resolved = resolve_osv_scanner(exe)
    if resolved is None:
        return "UNAVAILABLE", None
    version = probe_osv_scanner_version(resolved)
    if version is None:
        return "UNAVAILABLE", None
    return "AVAILABLE", version


# ---------------------------------------------------------------------------
# 3. Provider + adapter identity, distribution posture, registered contract
# ---------------------------------------------------------------------------


def provider_identity():
    """Provider identity binding (provider_contract §2) for PROV-SCA-OSVSCANNER."""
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


def osv_scanner_license_posture():
    """Honest current distribution posture for the resolved osv-scanner binary.

    osv-scanner is Apache-2.0 (redistribution is license-permitted), but the
    workspace has **not** been through the distribution-approval workflow, so
    ``distribution_mode`` reflects the actual channel in use (USER_INSTALLED)
    and ``bundling_allowed`` stays False with
    ``bundling_approval_state=LEGAL_REVIEW_REQUIRED`` (REQ-CAP-009 in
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
        license_id="Apache-2.0",
        legal_notes_ref=(
            "docs/product/04_TOOL_CANDIDATE_MATRIX.md CAP-SUP-SBOM / "
            "PROV-SCA-OSVSCANNER rows; REQ-CAP-009 "
            "docs/specs/capability_contract_requirements_v1.md:38-39; "
            "provider_contract_v1.md:114-124 bundled digest/signature gate"
        ),
    )


def bundling_gate_passes(posture=None) -> bool:
    """Distribution release gate: bundling requires explicit approval (FX-021)."""
    from aegis.fabric.providers import bundling_gate_passes as _gate_passes

    return _gate_passes(posture or osv_scanner_license_posture())


def osv_scanner_adapter() -> AdapterIdentity:
    """Versioned adapter identity bound into the certification subject (FX-041)."""
    return AdapterIdentity(
        adapter_id=ADAPTER_ID,
        adapter_version=ADAPTER_VERSION,
        adapter_schema_version=ADAPTER_SCHEMA_VERSION,
        normalizer_schema_version=NORMALIZER_SCHEMA_VERSION,
        provider_bindings=(PROVIDER_ID,),
    )


def sbom_capability_contract() -> CapabilityContract:
    """Registered contract for CAP-SUP-SBOM / OP-SUP-SBOM-SCAN."""
    action_profile = ActionProfile(
        interaction_mode="OBSERVE",
        target_mutation="NONE",
        side_effect_risk="LOW",
        authorization_requirement="A1",
        autonomy_mode="NONE",
        credential_requirement="NONE",
        execution_privilege="PROCESS",
        environment_sensitivity="NATIVE",
    )
    operation = Operation(
        operation_id=OPERATION_ID,
        input_contract=("SOURCE_ROOT", "AUTHORIZED_ROOTS", "PROVIDER"),
        action_profile=action_profile,
        resource_intensity="MID",
        resource_budget_default={"timeout_s": DEFAULT_TIMEOUT_S},
        egress_policy="EGRESS",
        data_sensitivity="MED",
        verification_op_class="REOBSERVE",
    )
    return CapabilityContract(
        capability_id=CAPABILITY_ID,
        capability_name=CAPABILITY_NAME,
        domain=DOMAIN,
        answers_sq=("SQ-SUP-001", "SQ-SUP-002", "SQ-SUP-007", "SQ-SUP-010",
                    "SQ-SUP-011"),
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


def sbom_certification_subject(contract: Optional[CapabilityContract] = None) -> CertificationSubject:
    """Frozen certification subject for CAP-SUP-SBOM (doc 07 §5, FX-041/028)."""
    contract = contract or sbom_capability_contract()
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


def sbom_int_record(cert_id: str,
                    subject: Optional[CertificationSubject] = None) -> CertificationRecord:
    """Appendable INT-bound record for the ledger (status UNBOUND = not yet CERT)."""
    return CertificationRecord(
        cert_id=cert_id,
        subject=subject or sbom_certification_subject(),
        status=CERTIFICATION_UNBOUND,
    )


# ---------------------------------------------------------------------------
# 4. Authorized scope enforcement
# ---------------------------------------------------------------------------


def normalize_source_root(value: str) -> str:
    """Resolve a source root to an absolute normalized path string."""
    if not value or not isinstance(value, str):
        raise OsvScanError("empty source root")
    resolved = Path(value).expanduser().resolve()
    if not resolved.exists():
        raise OsvScanError(f"source root does not exist: {value!r}")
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
# 5. Report protocol adapter (JSON envelope; fail-closed)
# ---------------------------------------------------------------------------


def parse_osv_report(text: str) -> dict[str, Any]:
    """Consume the provider's JSON report into a validated envelope.

    The osv-scanner JSON envelope is an object with a ``results`` list (each
    result carrying a ``source`` and a ``packages`` list). Anything else raises
    :class:`OsvReportError` — malformed output never becomes a record.
    """
    if text is None or not isinstance(text, str):
        raise OsvReportError("osv-scanner report is not text")
    stripped = text.strip()
    if not stripped:
        raise OsvReportError("osv-scanner report is empty")
    try:
        payload = json.loads(stripped)
    except (ValueError, TypeError) as exc:
        raise OsvReportError(f"osv-scanner JSON report invalid: {exc}") from exc
    if not isinstance(payload, dict):
        raise OsvReportError("osv-scanner JSON report is not an object")
    results = payload.get("results")
    if results is None:
        results = []
    if not isinstance(results, list):
        raise OsvReportError("osv-scanner report 'results' is not a list")
    return payload


def iter_package_entries(report: Mapping[str, Any]):
    """Yield ``(manifest_path, package_entry)`` from a validated report.

    Packages are ordered as the provider reported them so records are stable.
    """
    for result in report.get("results") or ():
        if not isinstance(result, dict):
            continue
        source = result.get("source") or {}
        manifest = source.get("path") if isinstance(source, dict) else None
        for entry in result.get("packages") or ():
            if isinstance(entry, dict):
                yield manifest, entry


def _package_coordinates(entry: Mapping[str, Any]) -> dict[str, Any]:
    package = entry.get("package") or {}
    if not isinstance(package, dict):
        package = {}
    return {
        "name": package.get("name"),
        "version": package.get("version"),
        "ecosystem": package.get("ecosystem"),
        "purl": package.get("purl"),
    }


def _fixed_versions(vuln: Mapping[str, Any],
                    coordinates: Mapping[str, Any]) -> tuple[str, ...]:
    """Fixed versions for the matched package, as disclosed by the advisory."""
    name = coordinates.get("name")
    ecosystem = coordinates.get("ecosystem")
    fixed: list[str] = []
    for affected in vuln.get("affected") or ():
        if not isinstance(affected, dict):
            continue
        pkg = affected.get("package") or {}
        if name and pkg.get("name") and pkg.get("name") != name:
            continue
        if ecosystem and pkg.get("ecosystem") and pkg.get("ecosystem") != ecosystem:
            continue
        for rng in affected.get("ranges") or ():
            if not isinstance(rng, dict):
                continue
            for event in rng.get("events") or ():
                if isinstance(event, dict) and event.get("fixed"):
                    value = str(event["fixed"])
                    if value not in fixed:
                        fixed.append(value)
    return tuple(fixed[:16])


def _severity_entries(vuln: Mapping[str, Any]) -> tuple[dict[str, str], ...]:
    out: list[dict[str, str]] = []
    for item in vuln.get("severity") or ():
        if isinstance(item, dict):
            out.append({"type": str(item.get("type") or ""),
                        "score": str(item.get("score") or "")})
    db = vuln.get("database_specific") or {}
    if isinstance(db, dict) and db.get("severity"):
        out.append({"type": "DATABASE_SPECIFIC", "score": str(db["severity"])})
    return tuple(out[:8])


def _relativize_path(value: Optional[str], root: str) -> Optional[str]:
    if not value or not isinstance(value, str):
        return None
    resolved = Path(value).resolve()
    try:
        relative = resolved.relative_to(Path(root).resolve())
    except ValueError:
        relative = Path(value)
    return relative.as_posix()


# ---------------------------------------------------------------------------
# 6. Outcome + engine entry point
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class OsvScanOutcome:
    """Result of one authorized SBOM/vulnerability scan attempt."""

    terminal_state: str
    completion_extent: str
    provider_started: bool
    provider_interacted_with_target: bool
    source_root: str
    availability: str
    package_count: int = 0
    vulnerability_count: int = 0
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
    resolve_transitive: bool = False,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    max_report_bytes: int = DEFAULT_MAX_REPORT_BYTES,
    max_inventory_entries: int = DEFAULT_MAX_INVENTORY_ENTRIES,
    record_store: Optional[RecordStore] = None,
    evidence_store: Optional[EvidenceStore] = None,
    process_boot_id: Optional[str] = None,
    monotonic_ns: Optional[int] = None,
) -> OsvScanOutcome:
    """Execute OP-SUP-SBOM-SCAN over one authorized source root.

    Enforces the authorized directory/file scope first (fail-closed), resolves
    and version-verifies the provider, launches ``osv-scanner scan source`` with
    a bounded report budget written to a private temp file, consumes the report
    at the adapter boundary, and normalizes catalog matches into machine
    TARGET_OBSERVATION records with sanitized, bounded evidence.

    Honest terminal states: ``UNAVAILABLE`` (no binary / launch / report
    failure), ``DENIED`` (out of scope), or ``COMPLETED`` (report consumed, with
    ``clean`` true when zero catalog matches were observed).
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
        return OsvScanOutcome(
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

    availability, provider_version = osv_scanner_availability(exe)
    if availability != "AVAILABLE":
        coverage = _coverage_fact(
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            reason="provider-unavailable",
            detail=(
                "osv-scanner binary not found (AEGIS_OSV_SCANNER_BIN override, "
                "tools/osv-scanner, or PATH); scan cannot run."
            ),
            process_boot_id=process_boot_id,
        )
        if record_store is not None:
            record_store.put(coverage)
        return OsvScanOutcome(
            terminal_state="UNAVAILABLE",
            completion_extent=EXTENT_NONE,
            provider_started=False,
            provider_interacted_with_target=False,
            source_root=resolved_root,
            availability=availability,
            scope_label=scope_root,
            records=(coverage,),
            record_refs=(coverage.observation_id,),
            status_message="osv-scanner provider unavailable",
        )

    resolved_exe = resolve_osv_scanner(exe)
    fd, output_path = tempfile.mkstemp(prefix="aegis-osv-", suffix=".json")
    os.close(fd)
    argv: list[str] = [resolved_exe, "scan", "source", "--recursive",
                       "--all-packages", "--format", "json",
                       "--output-file", output_path, "--verbosity", "error"]
    if not resolve_transitive:
        argv.append("--no-resolve")
    argv.append(resolved_root)

    provider_started = False
    try:
        from aegis.fabric.contained_exec import run_contained
        completed = run_contained(argv, timeout=timeout_s, cwd=str(Path(resolved_exe).parent))
    except Exception:
        completed = None
    if completed is None:
        _cleanup(output_path)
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

    try:
        raw = _read_bounded(output_path, max_report_bytes)
    finally:
        _cleanup(output_path)

    if raw is None:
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

    if completed.returncode not in (OSV_EXIT_NO_VULNS, OSV_EXIT_VULNS_FOUND):
        reason = ("no-manifest-observed"
                  if completed.returncode == OSV_EXIT_NO_PACKAGES
                  else "subprocess-error")
        detail = (
            "no dependency manifest/lockfile was discovered under the authorized root"
            if reason == "no-manifest-observed"
            else f"osv-scanner exited with code {completed.returncode}"
        )
        return _coverage_outcome(
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            resolved_root=resolved_root,
            scope_root=scope_root,
            availability=availability,
            provider_version=provider_version,
            reason=reason,
            detail=detail,
            provider_started=True,
            process_boot_id=process_boot_id,
            record_store=record_store,
        )

    try:
        report = parse_osv_report(raw.decode("utf-8", errors="replace"))
    except OsvReportError as exc:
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

    entries = list(iter_package_entries(report))
    evidence_ref: Optional[str] = None
    if evidence_store is not None:
        evidence_ref = f"evidence:{execution_attempt_id}:osv-scanner"
        evidence_store.capture(
            evidence_ref=evidence_ref,
            source_bytes=raw,
            redact_secrets={},
            max_bytes=max_report_bytes,
        )

    stored_records: list[ObservationRecord] = []
    inventory: list[dict[str, Any]] = []
    vulnerability_count = 0
    for manifest, entry in entries:
        coordinates = _package_coordinates(entry)
        manifest_rel = _relativize_path(manifest, resolved_root)
        fixed_all: list[str] = []
        for vuln in entry.get("vulnerabilities") or ():
            if not isinstance(vuln, dict):
                continue
            payload = _vulnerability_payload(
                vuln, coordinates=coordinates, manifest=manifest_rel,
                provider_version=provider_version)
            vuln_id = payload.get("vulnerability_id")
            observation_id = derive_observation_id(
                session_ref=session_ref,
                execution_ref=execution_ref,
                execution_attempt_id=execution_attempt_id,
                record_class=CLASS_TARGET_OBSERVATION,
                record_kind=KIND_POSITIVE,
                producer_id=PROVIDER_ID,
                producer_version=provider_version or PROVIDER_VERSION_UNRESOLVED,
                local_record_key=(
                    f"vuln:{vuln_id}:{coordinates.get('name')}@"
                    f"{coordinates.get('version')}:{manifest_rel}:"
                    f"{execution_attempt_id}"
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
                target_refs=(manifest_rel or resolved_root,),
                authorization_refs=(),
                scope_refs=(scope_root,) if scope_root else (),
                evidence_refs=(evidence_ref,) if evidence_ref else (),
                raw_artifact_refs=(),
                polarity="POSITIVE",
                confidence_ceiling=0.6,
                truth_authority_ceiling="RECORD",
                limitations=(
                    "OSV catalog match against a declared package version; not "
                    "evidence of exploitability or reachability",
                ),
                semantic_payload=payload,
            )
            stored_records.append(record)
            vulnerability_count += 1
            if record_store is not None:
                record_store.put(record)
            for fixed in payload.get("fixed_versions") or ():
                if fixed not in fixed_all:
                    fixed_all.append(fixed)
        inventory.append({
            "name": coordinates.get("name"),
            "version": coordinates.get("version"),
            "ecosystem": coordinates.get("ecosystem"),
            "manifest": manifest_rel,
            "vulnerability_count": len([
                v for v in (entry.get("vulnerabilities") or ()) if isinstance(v, dict)
            ]),
            "fixed_versions": tuple(fixed_all[:16]),
        })

    if vulnerability_count == 0:
        clean_record = _clean_scan_record(
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            resolved_root=resolved_root,
            scope_root=scope_root,
            provider_version=provider_version,
            inventory=inventory,
            max_inventory_entries=max_inventory_entries,
            evidence_ref=evidence_ref,
            process_boot_id=process_boot_id,
            monotonic_ns=monotonic_ns,
        )
        stored_records.append(clean_record)
        if record_store is not None:
            record_store.put(clean_record)

    return OsvScanOutcome(
        terminal_state="COMPLETED",
        completion_extent=EXTENT_FULL,
        provider_started=provider_started,
        provider_interacted_with_target=True,
        source_root=resolved_root,
        availability=availability,
        package_count=len(inventory),
        vulnerability_count=vulnerability_count,
        clean=vulnerability_count == 0,
        provider_version=provider_version,
        report_shape=REPORT_SHAPE_JSON,
        scope_label=scope_root,
        records=tuple(stored_records),
        record_refs=tuple(r.observation_id for r in stored_records),
        evidence_ref=evidence_ref,
    )


def _vulnerability_payload(
    vuln: Mapping[str, Any],
    *,
    coordinates: Mapping[str, Any],
    manifest: Optional[str],
    provider_version: Optional[str],
) -> dict[str, Any]:
    summary = vuln.get("summary")
    if isinstance(summary, str) and len(summary) > MAX_SUMMARY_CHARS:
        summary = summary[:MAX_SUMMARY_CHARS]
    aliases = tuple(str(a) for a in (vuln.get("aliases") or ()))[:MAX_ALIASES]
    return {
        "record_type": RECORD_TYPE_VULNERABILITY,
        "source": SCAN_SOURCE_DIR,
        "manifest": manifest,
        "package_name": coordinates.get("name"),
        "package_version": coordinates.get("version"),
        "ecosystem": coordinates.get("ecosystem"),
        "purl": coordinates.get("purl"),
        "vulnerability_id": vuln.get("id"),
        "aliases": aliases,
        "summary": summary,
        "severity": _severity_entries(vuln),
        "fixed_versions": _fixed_versions(vuln, coordinates),
        "detection_method": DETECTION_METHOD_OSV_MATCH,
        "report_shape": REPORT_SHAPE_JSON,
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
    inventory: list[dict[str, Any]],
    max_inventory_entries: int,
    evidence_ref: Optional[str],
    process_boot_id: Optional[str],
    monotonic_ns: Optional[int],
) -> ObservationRecord:
    bounded_inventory = inventory[:max_inventory_entries]
    payload: dict[str, Any] = {
        "record_type": RECORD_TYPE_INVENTORY,
        "source": SCAN_SOURCE_DIR,
        "scan_root": resolved_root,
        "package_count": len(inventory),
        "inventory_truncated": len(inventory) > len(bounded_inventory),
        "packages": tuple(bounded_inventory),
        "vulnerability_count": 0,
        "report_shape": REPORT_SHAPE_JSON,
        "provider_version": provider_version,
        "bounded_meaning": (
            "declared package inventory per osv-scanner manifest plugins; no OSV "
            "catalog match observed at the scanned versions as of scan time — not "
            "proof of absence, reachability, or exploitability"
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
            "no OSV catalog match observed for the declared package versions; not "
            "a completeness or exploitability assertion"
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
) -> OsvScanOutcome:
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
    return OsvScanOutcome(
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


def _read_bounded(path: str, max_bytes: int) -> Optional[bytes]:
    """Read the report file up to ``max_bytes``; ``None`` when it is missing or
    larger than the budget (an honest size failure, never a truncated parse)."""
    try:
        size = os.path.getsize(path)
    except OSError:
        return b""
    if size > max_bytes:
        return None
    try:
        with open(path, "rb") as handle:
            return handle.read()
    except OSError:
        return b""


def _cleanup(path: str) -> None:
    try:
        os.remove(path)
    except OSError:
        pass


def new_execution_ref() -> str:
    return f"exec-ref:{uuid.uuid4().hex[:16]}"
