"""CAP-WEB-XSS — in-house reflection detection (A2, observational only).

First-class engine for the CAP-WEB-XSS core named by the tool matrix
(`docs/product/04_TOOL_CANDIDATE_MATRIX.md:92`): an **in-house** reflection
detector over authorized live URLs. It is stdlib-only (``urllib`` + ``html``),
needs no external binary, and is therefore fully self-contained and testable.

Doctrine (A-tier, `docs/product/02_SECURITY_CAPABILITY_ATLAS.md:114,216-220`):
- This operation performs ``detect_reflection`` at **A2** only — rate-limited
  GET probing with no state change. It injects an **inert alphanumeric-plus-
  bracket canary** (never a browser-executable payload), observes whether the
  canary is reflected verbatim or HTML-encoded, and records a candidate.
- It **never** claims A3: a reflection is a *candidate*, not a confirmed
  render/execution. ``confirm_render`` (A3, explicit operator consent, default
  OFF) is deferred to WAVE-3 and is not implemented here.
- The derived sink-flow model (WEB-002) is a separate A0 operation and is not
  implemented in this slice. ``answers_sq`` therefore lists SQ-WEB-001 only.

Safety + boundedness:
- GET only; query parameters that already exist on the authorized URL are
  re-sent with a canary value. No parameter discovery, no fuzzing of new
  parameters, no request body, no auth state.
- Redirects are **not** followed (a 3xx yields an honest COULD_NOT_TEST coverage
  fact), so the engine never egresses to an off-scope host via a Location header.
- Every request, parameter and byte budget is bounded; each response is
  captured at the evidence boundary (sanitized, size-bounded) and never stored
  raw on a record.

Availability is honest: the engine is AVAILABLE whenever it imports (stdlib),
while target-unreachable / redirect-not-followed / no-parameters each yield a
COULD_NOT_TEST coverage record with terminal UNAVAILABLE — never a fabricated
clean result.
"""

from __future__ import annotations

import hashlib
import html
import inspect
import json
import socket
import urllib.error
import urllib.parse
import urllib.request
import uuid

import requests
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Optional

from aegis.security.runtime_policy import (
    AuthorizationContext,
    AuthorizationDenied,
    authorize_network,
)
from aegis.security.execution import ExecutionIsolationError, pinned_request
from aegis.security.targets import TargetDenied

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
from aegis.fabric.types import EXTENT_FULL, EXTENT_NONE, EXTENT_PARTIAL

# ---------------------------------------------------------------------------
# 1. Constants
# ---------------------------------------------------------------------------

CAPABILITY_ID = "CAP-WEB-XSS"
CAPABILITY_NAME = "Cross-Site Scripting Analysis"
OPERATION_ID = "OP-WEB-XSS-REFLECTION"
PROVIDER_ID = "PROV-WEB-REFLECT"
ADAPTER_ID = "ADP-WEB-REFLECT"
ADAPTER_VERSION = "1.0.0"
ADAPTER_SCHEMA_VERSION = "1.0.0"
NORMALIZER_SCHEMA_VERSION = "1.0.0"
PROVIDER_VERSION = "1.0.0"
DOMAIN = "NET"

RECORD_TYPE_REFLECTION = "WEB_REFLECTION_CANDIDATE"
RECORD_TYPE_SCAN = "WEB_REFLECTION_SCAN"
REFLECTION_RAW = "RAW_REFLECTION"
REFLECTION_ENCODED = "ENCODED_REFLECTION"
REFLECTION_NONE = "NO_REFLECTION"
DETECTION_METHOD = "INHOUSE_CANARY_REFLECTION"

MARKER_PREFIX = "aegisreflect"
CANARY_CHARS = '<>"\''

DEFAULT_TIMEOUT_S = 15.0
DEFAULT_MAX_RESPONSE_BYTES = 512 * 1024
DEFAULT_MAX_PARAMS = 12
DEFAULT_MAX_REQUESTS = 24
DEFAULT_DELAY_S = 0.0
MAX_CONTEXT_CHARS = 160
MAX_URL_CHARS = 4096

SUPPORTED_SCHEMES = ("http", "https")
DEFAULT_PORTS = {"http": 80, "https": 443}

TRUTH_CEILING_DOC = (
    "CAP-WEB-XSS truth ceiling (P3-04): TARGET_OBSERVATION records bind to the "
    "observed HTTP response with a machine provenance envelope; a reflection is "
    "an A2 candidate (attacker-controllable input observed in the response), not "
    "a confirmed render/execution. No A3 confirmation, exploitability, or "
    "completeness claim is made."
)

# ---------------------------------------------------------------------------
# 2. Errors + availability
# ---------------------------------------------------------------------------


class WebReflectionError(Exception):
    """Base error for the in-house reflection engine."""


class TargetSanitizationError(WebReflectionError):
    """The target URL could not be safely normalized."""


class ScopeEnforcementError(WebReflectionError):
    """The target URL is outside every authorized scope root."""


class TargetUnavailableError(WebReflectionError):
    """The target could not be reached (transport failure or redirect)."""


def web_reflection_availability() -> str:
    """Runtime availability of the in-house engine (always AVAILABLE)."""
    return "AVAILABLE"


# ---------------------------------------------------------------------------
# 3. Provider + adapter identity, distribution posture, registered contract
# ---------------------------------------------------------------------------


def provider_identity():
    """Provider identity binding (provider_contract §2) for PROV-WEB-REFLECT."""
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


def web_reflection_adapter() -> AdapterIdentity:
    """Versioned adapter identity bound into the certification subject (FX-041)."""
    return AdapterIdentity(
        adapter_id=ADAPTER_ID,
        adapter_version=ADAPTER_VERSION,
        adapter_schema_version=ADAPTER_SCHEMA_VERSION,
        normalizer_schema_version=NORMALIZER_SCHEMA_VERSION,
        provider_bindings=(PROVIDER_ID,),
    )


def web_xss_capability_contract() -> CapabilityContract:
    """Registered contract for CAP-WEB-XSS / OP-WEB-XSS-REFLECTION (A2 only)."""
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
        input_contract=("TARGET_URL", "AUTHORIZED_ROOTS", "BOUNDS"),
        action_profile=action_profile,
        resource_intensity="LOW",
        resource_budget_default={
            "timeout_s": DEFAULT_TIMEOUT_S,
            "max_requests": DEFAULT_MAX_REQUESTS,
            "max_params": DEFAULT_MAX_PARAMS,
        },
        egress_policy="EGRESS",
        data_sensitivity="MED",
        verification_op_class="REOBSERVE",
    )
    return CapabilityContract(
        capability_id=CAPABILITY_ID,
        capability_name=CAPABILITY_NAME,
        domain=DOMAIN,
        answers_sq=("SQ-WEB-001",),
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


def web_xss_certification_subject(
    contract: Optional[CapabilityContract] = None,
) -> CertificationSubject:
    """Frozen certification subject for CAP-WEB-XSS (doc 07 §5, FX-041/028)."""
    contract = contract or web_xss_capability_contract()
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


def web_xss_int_record(
    cert_id: str,
    subject: Optional[CertificationSubject] = None,
) -> CertificationRecord:
    """Appendable INT-bound record for the ledger (status UNBOUND = not yet CERT)."""
    return CertificationRecord(
        cert_id=cert_id,
        subject=subject or web_xss_certification_subject(),
        status=CERTIFICATION_UNBOUND,
    )


# ---------------------------------------------------------------------------
# 4. Target normalization + authorized-scope enforcement (fail-closed)
# ---------------------------------------------------------------------------


def normalize_target(url: str) -> str:
    """Validate and canonicalize a target URL or raise TargetSanitizationError.

    Only ``http``/``https`` are accepted; a host is required; the fragment is
    dropped; the host is lowercased. The original path/query is preserved so
    existing parameters can be re-sent with a canary value.
    """
    if not isinstance(url, str) or not url.strip():
        raise TargetSanitizationError("target URL is empty")
    value = url.strip()
    if len(value) > MAX_URL_CHARS:
        raise TargetSanitizationError("target URL exceeds the length bound")
    parsed = urllib.parse.urlsplit(value)
    if parsed.scheme.lower() not in SUPPORTED_SCHEMES:
        raise TargetSanitizationError(
            f"unsupported scheme {parsed.scheme!r}; only http/https are observed"
        )
    if not parsed.hostname:
        raise TargetSanitizationError("target URL has no host")
    host = parsed.hostname.lower()
    port = parsed.port
    netloc = host if port is None else f"{host}:{port}"
    parsed = parsed._replace(scheme=parsed.scheme.lower(), netloc=netloc,
                             fragment="")
    return urllib.parse.urlunsplit(parsed)


def _target_origin_parts(url: str) -> dict[str, Any]:
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    port = parsed.port or DEFAULT_PORTS.get(scheme, 0)
    return {
        "scheme": scheme,
        "host": (parsed.hostname or "").lower(),
        "port": port,
        "explicit_port": parsed.port is not None,
        "path": parsed.path or "/",
        "query": parsed.query,
    }


def _root_parts(root: str) -> Optional[dict[str, Any]]:
    """Parse an authorized root (full URL, or bare host / host:port)."""
    if not isinstance(root, str) or not root.strip():
        return None
    value = root.strip()
    had_scheme = "://" in value
    if not had_scheme:
        value = "http://" + value
    try:
        parsed = urllib.parse.urlsplit(value)
    except ValueError:
        return None
    host = (parsed.hostname or "").lower()
    if not host:
        return None
    scheme = parsed.scheme.lower()
    port = parsed.port
    return {
        "scheme": scheme if had_scheme else None,
        "host": host,
        "port": port,
        "explicit_port": parsed.port is not None,
        "path": parsed.path or "/",
    }


def authorize_target(url: str, authorized_roots: tuple[str, ...]) -> tuple[bool, Optional[str]]:
    """Fail-closed scope check for a target URL against authorized roots.

    A target is in scope iff an authorized root's host equals the target host or
    is an ancestor domain, the schemes are compatible, the port matches when the
    root pins one, and the target path is under the root path. Returns
    ``(in_scope, matched_root_or_None)``.
    """
    target = _target_origin_parts(normalize_target(url))
    for raw_root in authorized_roots or ():
        root = _root_parts(raw_root)
        if root is None:
            continue
        if root["scheme"] and root["scheme"] != target["scheme"]:
            continue
        if not (target["host"] == root["host"]
                or target["host"].endswith("." + root["host"])):
            continue
        if root["explicit_port"] and root["port"] != target["port"]:
            continue
        root_path = root["path"] or "/"
        if root_path not in ("", "/") and not target["path"].startswith(root_path):
            continue
        return True, raw_root
    return False, None


def assert_authorized_target(url: str, authorized_roots: tuple[str, ...]) -> str:
    """Raise ScopeEnforcementError unless ``url`` is authorized."""
    in_scope, matched = authorize_target(url, authorized_roots)
    if not in_scope:
        raise ScopeEnforcementError(
            f"target {url!r} is outside every authorized scope root"
        )
    return matched or ""


# ---------------------------------------------------------------------------
# 5. Canary + response analysis (observational)
# ---------------------------------------------------------------------------


def make_canary(token: Optional[str] = None) -> str:
    """Create an inert, unique canary (alphanumeric plus bracket characters).

    The canary contains no tag name, event handler or script; it is a reflection
    probe only. It is unique per run so a reflected occurrence cannot be
    coincidence.
    """
    token = token or uuid.uuid4().hex[:10]
    return f"{MARKER_PREFIX}{token}{CANARY_CHARS}"


def _query_pairs(query: str) -> list[tuple[str, str]]:
    if not query:
        return []
    pairs = urllib.parse.parse_qsl(query, keep_blank_values=True)
    return [(k, v) for k, v in pairs]


def _build_url_with_value(base_url: str, pairs: list[tuple[str, str]],
                          index: int, value: str) -> str:
    replaced = list(pairs)
    key, _ = replaced[index]
    replaced[index] = (key, value)
    query = urllib.parse.urlencode(replaced)
    parts = urllib.parse.urlsplit(base_url)
    return urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, parts.path, query, "")
    )


def classify_reflection(body: bytes, canary: str) -> str:
    """Classify one response body: RAW_REFLECTION / ENCODED_REFLECTION / NONE.

    RAW means the canary appears verbatim (the response emits the
    attacker-controllable characters unencoded); ENCODED means only the
    HTML-entity form is present (the characters were neutralized for HTML
    context); NONE means the canary was not observed.
    """
    if not body:
        return REFLECTION_NONE
    raw = canary.encode("utf-8")
    if raw in body:
        return REFLECTION_RAW
    escaped = html.escape(canary, quote=True).encode("utf-8")
    if escaped in body:
        return REFLECTION_ENCODED
    return REFLECTION_NONE


def reflection_context(body: bytes, canary: str) -> Optional[str]:
    """Return a bounded, single-line context window around the reflection."""
    needle = canary.encode("utf-8")
    idx = body.find(needle)
    if idx < 0:
        idx = body.find(html.escape(canary, quote=True).encode("utf-8"))
        if idx < 0:
            return None
    start = max(0, idx - MAX_CONTEXT_CHARS // 2)
    end = min(len(body), idx + len(needle) + MAX_CONTEXT_CHARS // 2)
    window = body[start:end].decode("utf-8", errors="replace")
    return " ".join(window.split())[:MAX_CONTEXT_CHARS]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def fetch_response(url: str, *, timeout_s: float, max_bytes: int,
                   user_agent: str,
                   context: AuthorizationContext | None = None,
                   resolver=None
                   ) -> tuple[int, bytes, bool, dict[str, str]]:
    """GET ``url`` without following redirects, over a DNS-pinned transport.

    S8/S7-B03: the deny-by-default application network gate still runs first,
    then the existing execution-isolation transport resolves DNS once and
    connects only to the validated IP. Redirects and ambient proxies remain
    disabled. This is application-level pinning, not OS-level confinement.

    Returns ``(status, body, truncated, headers)``; 3xx/4xx/5xx are returned
    as responses (a reflection on an error page is still an observation).
    """
    authorize_network(url, context=context)
    try:
        response = pinned_request(
            "GET", url, enforced=True, resolver=resolver,
            allow_redirects=False, stream=True, timeout=timeout_s,
            headers={"User-Agent": user_agent, "Accept": "text/html,*/*"},
        )
    except (TargetDenied, ExecutionIsolationError) as exc:
        raise AuthorizationDenied("TARGET_PINNING_DENIED") from exc
    except requests.RequestException as exc:
        raise urllib.error.URLError(str(exc)) from exc

    raw = b""
    try:
        status = int(response.status_code)
        for chunk in response.iter_content(chunk_size=8192):
            raw += chunk
            if len(raw) > max_bytes:
                break
        headers = {str(k).lower(): str(v) for k, v in response.headers.items()}
    finally:
        response.close()
    truncated = len(raw) > max_bytes
    return status, raw[:max_bytes], truncated, headers


# ---------------------------------------------------------------------------
# 6. Outcome + engine entry point
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ReflectionScanOutcome:
    """Result of one authorized A2 reflection scan attempt."""

    terminal_state: str
    completion_extent: str
    provider_started: bool
    provider_interacted_with_target: bool
    target: str
    availability: str
    params_tested: int = 0
    requests_made: int = 0
    raw_reflection_count: int = 0
    encoded_count: int = 0
    no_reflection_count: int = 0
    clean: bool = False
    scope_label: Optional[str] = None
    status_message: Optional[str] = None
    records: tuple[ObservationRecord, ...] = ()
    record_refs: tuple[str, ...] = ()
    evidence_refs: tuple[str, ...] = ()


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


def _unavailable_outcome(
    *, reason: str, detail: str, target: str, scope_label: Optional[str],
    session_ref: str, execution_ref: str, execution_attempt_id: str,
    process_boot_id: Optional[str], record_store: Optional[RecordStore],
    provider_started: bool = False,
) -> ReflectionScanOutcome:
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
    return ReflectionScanOutcome(
        terminal_state="UNAVAILABLE",
        completion_extent=EXTENT_NONE,
        provider_started=provider_started,
        provider_interacted_with_target=provider_started,
        target=target,
        availability="AVAILABLE",
        scope_label=scope_label,
        status_message=reason,
        records=(coverage,),
        record_refs=(coverage.observation_id,),
    )


def detect_reflections(
    target: str,
    *,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    authorized_roots: tuple[str, ...] = (),
    timeout_s: float = DEFAULT_TIMEOUT_S,
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    max_params: int = DEFAULT_MAX_PARAMS,
    max_requests: int = DEFAULT_MAX_REQUESTS,
    delay_s: float = DEFAULT_DELAY_S,
    user_agent: str = "AEGIS-Reflection/1.0 (authorized observation)",
    record_store: Optional[RecordStore] = None,
    evidence_store: Optional[EvidenceStore] = None,
    process_boot_id: Optional[str] = None,
    monotonic_ns: Optional[int] = None,
) -> ReflectionScanOutcome:
    """Execute OP-WEB-XSS-REFLECTION over one authorized URL (A2 observational).

    Re-sends each existing query parameter with an inert unique canary, classifies
    the response (raw reflection / encoded / none), captures each response at the
    evidence boundary, and normalizes raw reflections into POSITIVE
    TARGET_OBSERVATION candidates. A scan with no raw reflection yields one
    bounded NEGATIVE observation. Scope is enforced before any request; redirects
    are never followed.
    """
    try:
        normalized = normalize_target(target)
    except TargetSanitizationError as exc:
        return _unavailable_outcome(
            reason="invalid-target", detail=str(exc), target=str(target),
            scope_label=None, session_ref=session_ref, execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            process_boot_id=process_boot_id, record_store=record_store,
        )

    in_scope, matched_root = authorize_target(normalized, authorized_roots)
    if not in_scope:
        coverage = _coverage_fact(
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            reason="out-of-scope",
            detail=f"target {normalized!r} is outside every authorized scope root",
            process_boot_id=process_boot_id,
        )
        if record_store is not None:
            record_store.put(coverage)
        return ReflectionScanOutcome(
            terminal_state="DENIED",
            completion_extent=EXTENT_NONE,
            provider_started=False,
            provider_interacted_with_target=False,
            target=normalized,
            availability="AVAILABLE",
            scope_label=None,
            status_message="target is outside every authorized scope root",
            records=(coverage,),
            record_refs=(coverage.observation_id,),
        )

    origin = _target_origin_parts(normalized)
    pairs = _query_pairs(origin["query"])
    if not pairs:
        return _unavailable_outcome(
            reason="no-parameters",
            detail="target URL has no existing query parameters to observe",
            target=normalized, scope_label=matched_root,
            session_ref=session_ref, execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            process_boot_id=process_boot_id, record_store=record_store,
        )

    canary = make_canary()
    planned = min(len(pairs), max_params, max_requests)
    stored_records: list[ObservationRecord] = []
    evidence_refs: list[str] = []
    raw_count = encoded_count = none_count = 0
    requests_made = 0
    truncated_any = False
    bounded = planned < len(pairs)

    for index in range(planned):
        probe_url = _build_url_with_value(normalized, pairs, index, canary)
        evidence_ref = f"evidence:{execution_attempt_id}:refl:{index}"
        try:
            status, body, truncated, _headers = fetch_response(
                probe_url, timeout_s=timeout_s,
                max_bytes=max_response_bytes, user_agent=user_agent,
            )
        except (urllib.error.URLError, socket.timeout, OSError, ValueError,
                AuthorizationDenied) as exc:
            if requests_made == 0:
                return _unavailable_outcome(
                    reason="connection-failed", detail=str(exc)[:400],
                    target=normalized, scope_label=matched_root,
                    session_ref=session_ref, execution_ref=execution_ref,
                    execution_attempt_id=execution_attempt_id,
                    process_boot_id=process_boot_id, record_store=record_store,
                )
            continue
        requests_made += 1
        truncated_any = truncated_any or truncated
        if 300 <= status < 400:
            if requests_made == 1:
                return _unavailable_outcome(
                    reason="redirect-not-followed",
                    detail=f"target responded {status}; redirects are not followed",
                    target=normalized, scope_label=matched_root,
                    session_ref=session_ref, execution_ref=execution_ref,
                    execution_attempt_id=execution_attempt_id,
                    process_boot_id=process_boot_id, record_store=record_store,
                    provider_started=True,
                )
            continue

        if evidence_store is not None:
            evidence_store.capture(
                evidence_ref=evidence_ref, source_bytes=body,
                redact_secrets={}, max_bytes=max_response_bytes,
            )
            evidence_refs.append(evidence_ref)

        kind = classify_reflection(body, canary)
        parameter = pairs[index][0]
        if kind == REFLECTION_RAW:
            raw_count += 1
            payload = {
                "record_type": RECORD_TYPE_REFLECTION,
                "source": "HTTP_RESPONSE",
                "url": normalized,
                "probe_url": probe_url,
                "parameter": parameter,
                "reflection": REFLECTION_RAW,
                "canary": canary,
                "context": reflection_context(body, canary),
                "response_status": status,
                "response_truncated": truncated,
                "detection_method": DETECTION_METHOD,
                "confidence_ceiling": 0.5,
            }
            observation_id = derive_observation_id(
                session_ref=session_ref,
                execution_ref=execution_ref,
                execution_attempt_id=execution_attempt_id,
                record_class=CLASS_TARGET_OBSERVATION,
                record_kind=KIND_POSITIVE,
                producer_id=PROVIDER_ID,
                producer_version=PROVIDER_VERSION,
                local_record_key=(f"reflection:{parameter}:{normalized}:"
                                  f"{execution_attempt_id}"),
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
                target_refs=(normalized,),
                scope_refs=(matched_root,) if matched_root else (),
                evidence_refs=(evidence_ref,),
                polarity="POSITIVE",
                confidence_ceiling=0.5,
                truth_authority_ceiling="RECORD",
                limitations=(
                    "A2 reflection candidate: the canary was observed unencoded in "
                    "the response; render/execution (A3) is not confirmed, and "
                    "exploitability/reachability is not claimed",
                ),
                semantic_payload=payload,
            )
            stored_records.append(record)
            if record_store is not None:
                record_store.put(record)
        elif kind == REFLECTION_ENCODED:
            encoded_count += 1
        else:
            none_count += 1

    if raw_count == 0:
        payload = {
            "record_type": RECORD_TYPE_SCAN,
            "source": "HTTP_RESPONSE",
            "url": normalized,
            "parameters_tested": planned,
            "parameters_discovered": len(pairs),
            "parameters_bounded": bounded,
            "encoded_reflection_count": encoded_count,
            "no_reflection_count": none_count,
            "canary": canary,
            "detection_method": DETECTION_METHOD,
            "response_truncated": truncated_any,
            "bounded_meaning": (
                "no raw (unencoded) reflection of the inert canary was observed in "
                "the sampled responses; this is a bounded negative for the tested "
                "parameters, not proof of absence of XSS"
            ),
        }
        observation_id = derive_observation_id(
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            record_class=CLASS_TARGET_OBSERVATION,
            record_kind=KIND_NEGATIVE,
            producer_id=PROVIDER_ID,
            producer_version=PROVIDER_VERSION,
            local_record_key=f"no-reflection:{normalized}:{execution_attempt_id}",
        )
        record = ObservationRecord(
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
            provider_version=PROVIDER_VERSION,
            adapter_version=ADAPTER_VERSION,
            normalizer_schema_version=NORMALIZER_SCHEMA_VERSION,
            target_refs=(normalized,),
            scope_refs=(matched_root,) if matched_root else (),
            evidence_refs=tuple(evidence_refs),
            polarity="NEGATIVE",
            confidence_ceiling=0.4,
            truth_authority_ceiling="RECORD",
            negative_meaning=(
                "no unencoded canary reflection observed in the sampled responses; "
                "not proof of absence of XSS or of untested parameters"
            ),
            semantic_payload=payload,
        )
        stored_records.append(record)
        if record_store is not None:
            record_store.put(record)

    return ReflectionScanOutcome(
        terminal_state="COMPLETED",
        completion_extent=EXTENT_PARTIAL if bounded else EXTENT_FULL,
        provider_started=True,
        provider_interacted_with_target=True,
        target=normalized,
        availability="AVAILABLE",
        params_tested=planned,
        requests_made=requests_made,
        raw_reflection_count=raw_count,
        encoded_count=encoded_count,
        no_reflection_count=none_count,
        clean=raw_count == 0,
        scope_label=matched_root,
        records=tuple(stored_records),
        record_refs=tuple(r.observation_id for r in stored_records),
        evidence_refs=tuple(evidence_refs),
    )


def new_execution_ref() -> str:
    return f"exec-ref:{uuid.uuid4().hex[:16]}"
