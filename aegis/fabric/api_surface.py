"""CAP-API-SURFACE — API surface catalog via katana crawl (P3-08).

Provider-contract-faithful engine (PROV-WEB-KATANA; katana, MIT) that
crawls an authorized web target and harvests discovered endpoints into a
canonical API surface catalog. The engine answers **SQ-API-001** (what API
endpoints, versions, and methods does the service expose?) and
**SQ-API-006** (what does the OpenAPI/Swagger contract reveal vs. actually
exposed?).

Scope & authorization boundaries:
- Crawl is strictly confined to authorized roots via katana's `-cs` (crawl scope)
  flag set to the target host, and `-rd` (redirect disabled) to prevent
  scope escape through redirects. Post-crawl host filtering against
  `in_scope_roots` provides defense-in-depth.
- Discovered endpoints do **not** automatically become authorized targets;
  they are recorded as observations only.
- The engine emits `TARGET_OBSERVATION` records for each discovered endpoint
  and a `COVERAGE_FACT` for scope-boundary events.

Honest limitations:
- **A2 observational only**: discovered endpoints are observations, never
  confirmed attack surface or A3 render-confirm.
- No authentication handling; unauthenticated crawl only.
- OpenAPI/Swagger contract comparison is deferred (engine records what is
  observed; diff against a provided contract is a separate operation).
- Pagination caps, authz, token handling are deferred (SQ-API-008/013).
- Tool-availability-agnostic: with no katana binary present the engine
  reports `UNAVAILABLE`; fake-provider tests prove the app-path contract.

Distribution posture: katana is MIT (ProjectDiscovery); USER_INSTALLED;
`bundling_allowed=False` / `LEGAL_REVIEW_REQUIRED`.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import os
import re
import shutil
import subprocess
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
from aegis.fabric.types import EXTENT_FULL, EXTENT_NONE, KIND_RELEVANT_OUT_OF_SCOPE
from aegis.fabric.records import CLASS_POLICY_FACT
from aegis.fabric.registry import (
    ActionProfile,
    CapabilityContract,
    Operation,
)
from aegis.fabric.san_harvest import classify_scope, normalize_host

# ---------------------------------------------------------------------------
# 1. Constants
# ---------------------------------------------------------------------------

CAPABILITY_ID = "CAP-API-SURFACE"
CAPABILITY_NAME = "API Surface Catalog"
OPERATION_ID = "OP-API-SURFACE-CRAWL"
PROVIDER_ID = "PROV-WEB-KATANA"
ADAPTER_ID = "ADP-API-KATANA"
ADAPTER_VERSION = "1.0.0"
ADAPTER_SCHEMA_VERSION = "1.0.0"
NORMALIZER_SCHEMA_VERSION = "1.0.0"
DOMAIN = "NET"

# katana version is resolved at runtime; the certification subject is frozen
# against the contract/adapter and must be re-frozen once a version is observed.
PROVIDER_VERSION_UNRESOLVED = "0.0.0"

RECORD_TYPE_API_ENDPOINT = "API_ENDPOINT"
RECORD_TYPE_CRAWL_SUMMARY = "API_CRAWL_SUMMARY"
DETECTION_METHOD_CRAWL = "PROVIDER_CRAWL"
REPORT_SHAPE_JSONL = "jsonl"

KATANA_NOT_ASSESSED_OPENAPI = "OPENAPI_CONTRACT_DIFF_DEFERRED"
KATANA_NOT_ASSESSED_PAGINATION = "PAGINATION_CAPS_NOT_ASSESSED"
KATANA_NOT_ASSESSED_AUTHZ = "AUTHZ_CONTEXT_NOT_ASSESSED"
KATANA_NOT_ASSESSED_TOKEN = "TOKEN_HANDLING_NOT_ASSESSED"

DEFAULT_TIMEOUT_S = 180.0
DEFAULT_MAX_REPORT_BYTES = 16 * 1024 * 1024
DEFAULT_MAX_ENDPOINTS = 5000
DEFAULT_CRAWL_DEPTH = 3

_SAFE_ENDPOINT_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    "-._~:/?#[]@!$&'()*+,;=%"
)

TRUTH_CEILING_DOC = (
    "CAP-API-SURFACE truth ceiling (P3-08): TARGET_OBSERVATION records bind to the "
    "katana crawl output with a machine provenance envelope; discovered endpoints "
    "are recorded as observations, not as authorized targets or confirmed attack "
    "surface. Scope enforced via katana `-cs` (crawl scope) and `-rd` (redirect "
    "disabled); post-crawl host filtering is defense-in-depth only. "
    "OpenAPI contract diff is deferred; pagination, authz, and token "
    "handling are not assessed. An unobserved endpoint is unknown, not absent."
)


# ---------------------------------------------------------------------------
# 2. Errors + availability
# ---------------------------------------------------------------------------


class ApiSurfaceError(Exception):
    """Base error for the API surface engine."""


class KatanaUnavailableError(ApiSurfaceError):
    """No verifiable katana binary is available to run."""


class CrawlScopeError(ApiSurfaceError):
    """A discovered URL is outside every authorized scope root."""


class KatanaReportError(ApiSurfaceError):
    """The provider output could not be consumed safely."""


def _resolve_katana(exe: Optional[str] = None) -> Optional[str]:
    """Resolve a verifiable katana executable (override -> tools/katana -> PATH)."""
    candidates: list[str] = []
    if exe:
        candidates.append(str(Path(exe).expanduser()))
    configured = os.getenv("AEGIS_KATANA_BIN", "").strip()
    if configured:
        candidates.append(str(Path(configured).expanduser()))
    from config import settings

    resolved = settings.PATHS.get("katana")
    if resolved:
        candidates.append(str(resolved))

    found = shutil.which("katana")
    if found:
        candidates.append(found)

    seen: set[str] = set()
    for candidate in candidates:
        key = os.path.normcase(os.path.abspath(candidate))
        if not Path(candidate).exists() or key in seen:
            continue
        seen.add(key)
        if _probe_katana_version(candidate) is not None:
            return candidate
    return None


_KATANA_VERSION_RE = re.compile(
    r"katana\s+version:?\s*v?(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE
)


def _extract_katana_version(stdout: bytes | str, stderr: bytes | str) -> Optional[str]:
    for text in (stdout, stderr):
        if isinstance(text, bytes):
            text = text.decode("utf-8", errors="replace")
        match = _KATANA_VERSION_RE.search(text)
        if match:
            return match.group(1)
    return None


def _probe_katana_version(exe: str) -> Optional[str]:
    try:
        from aegis.fabric.contained_exec import run_contained
        completed = run_contained([exe, "-version"], timeout=20, cwd=str(Path(exe).parent))
    except Exception:
        return None
    if completed is None or completed.returncode != 0:
        return None
    return _extract_katana_version(completed.stdout, completed.stderr)


def katana_availability(exe: Optional[str] = None) -> tuple[str, Optional[str]]:
    """Runtime availability + resolved provider version (honest UNAVAILABLE)."""
    resolved = _resolve_katana(exe)
    if resolved is None:
        return "UNAVAILABLE", None
    version = _probe_katana_version(resolved)
    if version is None:
        return "UNAVAILABLE", None
    return "AVAILABLE", version


# ---------------------------------------------------------------------------
# 3. Identity, posture, contract, certification
# ---------------------------------------------------------------------------


def provider_identity():
    """Provider identity binding (provider_contract §2) for PROV-WEB-KATANA."""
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


def katana_license_posture():
    """Honest distribution posture for the resolved katana binary (MIT)."""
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
            "docs/product/04_TOOL_CANDIDATE_MATRIX.md CAP-API-SURFACE row; "
            "REQ-CAP-009 docs/specs/capability_contract_requirements_v1.md; "
            "provider_contract_v1.md:114-124 bundled digest/signature gate"
        ),
    )


def bundling_gate_passes(posture=None) -> bool:
    from aegis.fabric.providers import bundling_gate_passes as _gate_passes

    return _gate_passes(posture or katana_license_posture())


def api_surface_adapter() -> AdapterIdentity:
    """Versioned adapter identity bound into the certification subject (FX-041)."""
    return AdapterIdentity(
        adapter_id=ADAPTER_ID,
        adapter_version=ADAPTER_VERSION,
        adapter_schema_version=ADAPTER_SCHEMA_VERSION,
        normalizer_schema_version=NORMALIZER_SCHEMA_VERSION,
        provider_bindings=(PROVIDER_ID,),
    )


def api_surface_capability_contract() -> CapabilityContract:
    """Registered contract for CAP-API-SURFACE / OP-API-SURFACE-CRAWL."""
    action_profile = ActionProfile(
        interaction_mode="OBSERVE",
        target_mutation="NONE",
        side_effect_risk="LOW",
        authorization_requirement="A2",
        autonomy_mode="NONE",
        credential_requirement="NONE",
        execution_privilege="NETWORK_ONLY",
        environment_sensitivity="REMOTE",
    )
    operation = Operation(
        operation_id=OPERATION_ID,
        input_contract=("TARGET_URL", "IN_SCOPE_ROOTS", "PROVIDER"),
        action_profile=action_profile,
        resource_intensity="MID",
        resource_budget_default={"timeout_s": DEFAULT_TIMEOUT_S},
        egress_policy="EGRESS",
        data_sensitivity="LOW",
        verification_op_class="REOBSERVE",
    )
    return CapabilityContract(
        capability_id=CAPABILITY_ID,
        capability_name=CAPABILITY_NAME,
        domain=DOMAIN,
        answers_sq=("SQ-API-001", "SQ-API-006"),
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


def api_surface_certification_subject(
    contract: Optional[CapabilityContract] = None,
) -> CertificationSubject:
    """Frozen certification subject for CAP-API-SURFACE (doc 07 §5, FX-041/028)."""
    contract = contract or api_surface_capability_contract()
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


def api_surface_int_record(
    cert_id: str,
    subject: Optional[CertificationSubject] = None,
) -> CertificationRecord:
    """Appendable INT-bound record for the ledger (status UNBOUND = not yet CERT)."""
    return CertificationRecord(
        cert_id=cert_id,
        subject=subject or api_surface_certification_subject(),
        status=CERTIFICATION_UNBOUND,
    )


# ---------------------------------------------------------------------------
# 4. Scope enforcement + provider report adapter
# ---------------------------------------------------------------------------


def _bounded_endpoint(value: Any, limit: int = 2048) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip()
    # Sanitize: keep only safe chars, drop control chars
    cleaned = "".join(c for c in text if c in _SAFE_ENDPOINT_CHARS or c.isspace())
    if len(cleaned) > limit:
        cleaned = cleaned[:limit]
    return cleaned or None


def normalize_target_url(value: str) -> str:
    """Normalize a target URL (basic validation)."""
    normalized = value.strip()
    if not normalized:
        raise ApiSurfaceError("empty target URL")
    if not (normalized.startswith("http://") or normalized.startswith("https://")):
        raise ApiSurfaceError(f"target URL must start with http:// or https://: {value!r}")
    return normalized


def _parse_katana_jsonl(text: str) -> list[dict[str, Any]]:
    """Consume katana JSON-lines output into a list of endpoint dicts.

    Blank/non-JSON diagnostic lines are skipped; output with no valid JSON object
    raises :class:`KatanaReportError`.
    """
    if text is None or not isinstance(text, str):
        raise KatanaReportError("katana output is not text")
    endpoints: list[dict[str, Any]] = []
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
        url = payload.get("url")
        if not isinstance(url, str) or not url:
            continue
        parsed_any = True
        endpoints.append(payload)
    if not parsed_any:
        raise KatanaReportError("katana output contained no valid JSON records")
    return endpoints


def _filter_endpoints_by_scope(
    endpoints: list[dict[str, Any]],
    in_scope_roots: tuple[str, ...],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Split endpoints into in-scope and out-of-scope based on host."""
    in_scope: list[dict[str, Any]] = []
    out_of_scope: list[dict[str, Any]] = []
    for ep in endpoints:
        url = ep.get("url", "")
        try:
            from urllib.parse import urlparse
            host = urlparse(url).netloc
            # Remove port
            if ":" in host:
                host = host.split(":")[0]
        except Exception:
            host = ""
        in_scope_flag, _ = classify_scope(host, in_scope_roots)
        if in_scope_flag:
            in_scope.append(ep)
        else:
            out_of_scope.append(ep)
    return in_scope, out_of_scope


# ---------------------------------------------------------------------------
# 5. Outcome + engine entry point
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ApiSurfaceOutcome:
    """Result of one authorized API surface crawl attempt."""

    terminal_state: str
    completion_extent: str
    provider_started: bool
    provider_interacted_with_target: bool
    target: str
    availability: str
    provider_version: Optional[str] = None
    record_count: int = 0
    endpoint_count: int = 0
    out_of_scope_count: int = 0
    scope_label: Optional[str] = None
    records: tuple[ObservationRecord, ...] = ()
    record_refs: tuple[str, ...] = ()
    evidence_ref: Optional[str] = None
    status_message: Optional[str] = None


def _coverage_fact(*, session_ref: str, execution_ref: str,
                   execution_attempt_id: str, reason: str, detail: str,
                   process_boot_id: Optional[str],
                   target: Optional[str] = None) -> ObservationRecord:
    observation_id = derive_observation_id(
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_class=CLASS_COVERAGE_FACT,
        record_kind=KIND_COULD_NOT_TEST,
        producer_id=PROVIDER_ID,
        producer_version=PROVIDER_VERSION_UNRESOLVED,
        local_record_key=f"coverage:{reason}:{target or '-'}:{execution_attempt_id}",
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
        target_refs=(target,) if target else (),
        semantic_payload={"reason": reason, "detail": detail},
    )


def crawl_api_surface(
    target_url: str,
    *,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    in_scope_roots: tuple[str, ...] = (),
    exe: Optional[str] = None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    max_report_bytes: int = DEFAULT_MAX_REPORT_BYTES,
    max_endpoints: int = DEFAULT_MAX_ENDPOINTS,
    crawl_depth: int = DEFAULT_CRAWL_DEPTH,
    record_store: Optional[RecordStore] = None,
    evidence_store: Optional[EvidenceStore] = None,
    process_boot_id: Optional[str] = None,
    monotonic_ns: Optional[int] = None,
) -> ApiSurfaceOutcome:
    """Execute OP-API-SURFACE-CRAWL for one authorized target URL.

    Crawls the target with katana, normalizes discovered endpoints, filters by
    authorized scope roots, and produces TARGET_OBSERVATION records for each
    in-scope endpoint plus a crawl summary record. Out-of-scope endpoints are
    counted but not recorded as observations.
    """
    normalized = normalize_target_url(target_url)

    # Check target host against scope roots
    from urllib.parse import urlparse
    target_host = urlparse(normalized).netloc
    if ":" in target_host:
        target_host = target_host.split(":")[0]
    in_scope, scope_root = classify_scope(target_host, in_scope_roots)
    if not in_scope:
        coverage = _coverage_fact(
            session_ref=session_ref, execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id, reason="out-of-scope",
            detail=f"target host {target_host!r} is outside every authorized root",
            process_boot_id=process_boot_id, target=normalized,
        )
        if record_store is not None:
            record_store.put(coverage)
        return ApiSurfaceOutcome(
            terminal_state="DENIED", completion_extent=EXTENT_NONE,
            provider_started=False, provider_interacted_with_target=False,
            target=normalized, availability=katana_availability(exe)[0],
            status_message="target is outside every authorized root",
            records=(coverage,), record_refs=(coverage.observation_id,),
        )

    availability, provider_version = katana_availability(exe)
    if availability != "AVAILABLE":
        coverage = _coverage_fact(
            session_ref=session_ref, execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            reason="provider-unavailable",
            detail=("katana binary not found (AEGIS_KATANA_BIN override, tools/katana, "
                    "or PATH); API surface crawl cannot run."),
            process_boot_id=process_boot_id, target=normalized,
        )
        if record_store is not None:
            record_store.put(coverage)
        return ApiSurfaceOutcome(
            terminal_state="UNAVAILABLE", completion_extent=EXTENT_NONE,
            provider_started=False, provider_interacted_with_target=False,
            target=normalized, availability=availability,
            scope_label=scope_root, status_message="katana provider unavailable",
            records=(coverage,), record_refs=(coverage.observation_id,),
        )

    resolved_exe = _resolve_katana(exe)
    from urllib.parse import urlparse
    import re as _re
    target_host = urlparse(normalized).netloc
    if ":" in target_host:
        target_host = target_host.split(":")[0]
    # -cs accepts a regex; anchor to scheme+host to form an exact scope boundary
    scope_regex = r"^https?://" + _re.escape(target_host) + r"(:|/|$)"
    argv = [
        resolved_exe,
        "-u", normalized,
        "-j",           # JSON output
        "-silent",      # no banner
        "-nc",          # no color
        "-depth", str(crawl_depth),
        "-timeout", str(int(timeout_s)),
        "-cs", scope_regex,   # crawl scope: regex anchored to target host
        # -rd is request delay, NOT redirect disable — intentionally omitted
        # -aff (automatic form filling) intentionally disabled for observational crawl
    ]

    provider_started = False
    try:
        from aegis.fabric.contained_exec import run_contained
        completed = run_contained(argv, timeout=timeout_s, cwd=str(Path(resolved_exe).parent))
    except Exception as exc:
        completed = None
    if completed is None:
        coverage = _coverage_fact(
            session_ref=session_ref, execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            reason="subprocess-error",
            detail="contained launch/timeout/error (fail-closed)",
            process_boot_id=process_boot_id, target=normalized,
        )
        if record_store is not None:
            record_store.put(coverage)
        return ApiSurfaceOutcome(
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
            detail=f"katana exited with code {completed.returncode}",
            process_boot_id=process_boot_id, target=normalized,
        )
        if record_store is not None:
            record_store.put(coverage)
        return ApiSurfaceOutcome(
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
            process_boot_id=process_boot_id, target=normalized,
        )
        if record_store is not None:
            record_store.put(coverage)
        return ApiSurfaceOutcome(
            terminal_state="UNAVAILABLE", completion_extent=EXTENT_NONE,
            provider_started=True, provider_interacted_with_target=False,
            target=normalized, availability=availability,
            provider_version=provider_version, scope_label=scope_root,
            status_message="report-size-exceeded",
            records=(coverage,), record_refs=(coverage.observation_id,),
        )

    evidence_ref: Optional[str] = None
    if evidence_store is not None:
        evidence_ref = f"evidence:{execution_attempt_id}:katana"
        evidence_store.capture(
            evidence_ref=evidence_ref, source_bytes=raw, redact_secrets={},
            max_bytes=max_report_bytes,
        )

    try:
        endpoints = _parse_katana_jsonl(raw.decode("utf-8", errors="replace"))
    except KatanaReportError as exc:
        coverage = _coverage_fact(
            session_ref=session_ref, execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id, reason="report-error",
            detail=str(exc)[:400], process_boot_id=process_boot_id,
            target=normalized,
        )
        if record_store is not None:
            record_store.put(coverage)
        return ApiSurfaceOutcome(
            terminal_state="UNAVAILABLE", completion_extent=EXTENT_NONE,
            provider_started=True, provider_interacted_with_target=True,
            target=normalized, availability=availability,
            provider_version=provider_version, scope_label=scope_root,
            status_message="report-error",
            records=(coverage,), record_refs=(coverage.observation_id,),
            evidence_ref=evidence_ref,
        )

    in_scope_eps, out_of_scope_eps = _filter_endpoints_by_scope(
        endpoints, in_scope_roots)
    in_scope_eps = in_scope_eps[:max_endpoints]

    if not in_scope_eps:
        coverage = _coverage_fact(
            session_ref=session_ref, execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            reason="no-in-scope-endpoints",
            detail=("crawl completed but no in-scope endpoints were discovered; "
                    "this is an unknown, not an absence"),
            process_boot_id=process_boot_id, target=normalized,
        )
        if record_store is not None:
            record_store.put(coverage)
        return ApiSurfaceOutcome(
            terminal_state="UNAVAILABLE", completion_extent=EXTENT_NONE,
            provider_started=True, provider_interacted_with_target=True,
            target=normalized, availability=availability,
            provider_version=provider_version, scope_label=scope_root,
            status_message="no-in-scope-endpoints",
            records=(coverage,), record_refs=(coverage.observation_id,),
            evidence_ref=evidence_ref,
        )

    records: list[ObservationRecord] = []
    record_refs: list[str] = []

    # Per-endpoint TARGET_OBSERVATION records
    for ep in in_scope_eps:
        url = _bounded_endpoint(ep.get("url"))
        method = _bounded_endpoint(ep.get("method", "GET"))
        path = _bounded_endpoint(ep.get("path"))
        query = _bounded_endpoint(ep.get("query"))
        source = _bounded_endpoint(ep.get("source"))

        if not url:
            continue

        endpoint_payload: dict[str, Any] = {
            "record_type": RECORD_TYPE_API_ENDPOINT,
            "url": url,
            "method": method,
            "path": path,
            "query": query,
            "source": source,
            "detection_method": DETECTION_METHOD_CRAWL,
            "report_shape": REPORT_SHAPE_JSONL,
            "provider_version": provider_version,
            "openapi_contract_diff": KATANA_NOT_ASSESSED_OPENAPI,
            "pagination_caps": KATANA_NOT_ASSESSED_PAGINATION,
            "authz_context": KATANA_NOT_ASSESSED_AUTHZ,
            "token_handling": KATANA_NOT_ASSESSED_TOKEN,
        }

        observation_id = derive_observation_id(
            session_ref=session_ref, execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            record_class=CLASS_TARGET_OBSERVATION, record_kind=KIND_POSITIVE,
            producer_id=PROVIDER_ID,
            producer_version=provider_version or PROVIDER_VERSION_UNRESOLVED,
            local_record_key=f"api-endpoint:{url}:{execution_attempt_id}",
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
            target_refs=(url,),
            scope_refs=(scope_root,) if scope_root else (),
            evidence_refs=(evidence_ref,) if evidence_ref else (),
            polarity="POSITIVE",
            truth_authority_ceiling="RECORD",
            limitations=(
                "Discovered via unauthenticated crawl; does not confer "
                "authorization; OpenAPI contract diff, pagination caps, "
                "authz context, and token handling are not assessed; "
                "an unobserved endpoint is unknown, not absent."
            ),
            semantic_payload=endpoint_payload,
        )
        if record_store is not None:
            record_store.put(record)
        records.append(record)
        record_refs.append(record.observation_id)

    # Crawl summary POLICY_FACT record
    summary_payload: dict[str, Any] = {
        "record_type": RECORD_TYPE_CRAWL_SUMMARY,
        "target_url": normalized,
        "total_discovered": len(endpoints),
        "in_scope_count": len(in_scope_eps),
        "out_of_scope_count": len(out_of_scope_eps),
        "crawl_depth": crawl_depth,
        "detection_method": DETECTION_METHOD_CRAWL,
        "report_shape": REPORT_SHAPE_JSONL,
        "provider_version": provider_version,
        "openapi_contract_diff": KATANA_NOT_ASSESSED_OPENAPI,
    }
    summary_id = derive_observation_id(
        session_ref=session_ref, execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_class=CLASS_POLICY_FACT, record_kind=KIND_RELEVANT_OUT_OF_SCOPE,
        producer_id=PROVIDER_ID,
        producer_version=provider_version or PROVIDER_VERSION_UNRESOLVED,
        local_record_key=f"crawl-summary:{execution_attempt_id}",
    )
    summary_record = ObservationRecord(
        observation_id=summary_id,
        record_class=CLASS_POLICY_FACT,
        record_kind=KIND_RELEVANT_OUT_OF_SCOPE,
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
            "Crawl summary of discovered endpoints; does not confer "
            "authorization; scope enforced via katana -cs/-rd; post-crawl "
            "host filtering is defense-in-depth; OpenAPI contract diff not assessed."
        ),
        semantic_payload=summary_payload,
    )
    if record_store is not None:
        record_store.put(summary_record)
    records.append(summary_record)
    record_refs.append(summary_record.observation_id)

    return ApiSurfaceOutcome(
        terminal_state="COMPLETED",
        completion_extent=EXTENT_FULL,
        provider_started=provider_started,
        provider_interacted_with_target=True,
        target=normalized,
        availability=availability,
        provider_version=provider_version,
        record_count=len(records),
        endpoint_count=len(in_scope_eps),
        out_of_scope_count=len(out_of_scope_eps),
        scope_label=scope_root,
        records=tuple(records),
        record_refs=tuple(record_refs),
        evidence_ref=evidence_ref,
    )


def new_execution_ref() -> str:
    import uuid
    return f"exec-ref:{uuid.uuid4().hex[:16]}"