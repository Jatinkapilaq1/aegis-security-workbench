"""CAP-EXV-VISUAL — Visual-evidence adjudication, fabric truth plane (Phase 08).

Phase 08 (canonical roadmap ``08 — VISUAL EVIDENCE SYSTEM``, frozen name) EVOLVES
the existing OR-2B2 visual evidence ledger (``aegis/intel/visual.py``) INTO the
capability fabric instead of building a competing engine. The intel layer stays
the CAPTURE authority: its record builder + deterministic image pipeline run only
at capture boundaries (hermetic fixture adapter ``aegis/intel/visual_examples.py``;
an AI-proposed visual is demoted to INTERNAL and a non-material capture is never
client-promotable) and its records stay the durable visual state. This engine adds
the FABRIC truth plane: read-time adjudication of the session's visual ledger
records (capture-truth, materiality, provenance closure, artifact integrity,
effective visibility, disclosure policy) and durable derived
EXV-VISUAL-EVIDENCE-1.0 decision records.

Canonical rules carried (visual_evidence_contract_v1 / brief §1-§32):
- Screenshots are EVIDENCE, not decoration (§9): capture-truth classification
  derives ONLY from the captured materiality warrant + operator override recorded
  by the intel capture gate. A SCREENSHOT_REQUEST / SCREENSHOT_PLACEHOLDER /
  REPORT_FIGURE_REFERENCE never carries bytes and is never client-promotable.
- Capture truth (§3/§5/§8): only ACTUAL_SCREENSHOT with real bytes supplied at
  capture time can ever close; the fabric plane classifies (never re-authors) and
  FAILS CLOSED for anything else.
- PROVENANCE CLOSURE (§6/§7/§17): a client-visible visual must resolve
  visual -> TestRecord -> ResultRecord -> evidence in the SAME session (or an
  honest tested_not_observed discharge, e.g. an after-fix shot), with materiality
  warranted AND the stored artifact present and intact. This engine reuses
  ``aegis.intel.visual``'s own grounding + visibility + disclosure rules — no
  separate graph, no borrowed records, no interior/global-search grounding.
- Redaction + visibility (§10/§18/§22): deterministic geometric regions only;
  ``effective_visibility`` / ``client_view`` / ``client_image_bytes`` decide the
  disclosure (CLIENT_SAFE -> the capture; CLIENT_REDACTED -> the redacted
  derivative only; raw bytes of a redacted capture are never reachable). The
  engine records the disclosure decision and persists NO image bytes.
- ``visual_does_not_imply_more_than_captured``: a visual is evidence of what the
  capture shows; it never by itself implies exploit success or a confirmed
  vulnerability (caption truth is also enforced at capture time).
- Sources immutable: only NEW derived EXV-VISUAL-EVIDENCE-1.0 decision records
  persist (idempotent replay, established TARGET_OBSERVATION + KIND_POSITIVE +
  ``derivation_rule_id`` representation, read-time distinguishable).
- This engine classifies and persists adjudication records only; it never
  launches a browser, never captures, never executes, and never makes a target
  request (``would_execute_here`` is always False).

Carried-forward (explicit, never re-enabled here):
- A real browser capture boundary stays PENDING_BROWSER_CAPTURE_BOUNDARY: the
  hermetic fixture adapter is the only producer today, so every adjudicatable
  record is a fixture-supplied capture. No browser runtime is added (OR-2B2 §0/§20).
- Certification stays the document-07 subject pipeline (subject only; this
  operation certifies nothing).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping, Optional

from aegis.fabric.records import (
    KIND_POSITIVE,
    MODE_AUTHORITATIVE_FABRIC,
    RECORD_COMMITMENT_DURABLE,
    VISUAL_ADJUDICATION_DERIVATION_RULE_ID,
    ObservationRecord,
    derive_observation_id,
)
from aegis.fabric.types import EXTENT_FULL, EXTENT_NONE
from aegis.intel import visual as _visual

# Capability/operation identity (conduit registration convention).
OPERATION_ID = "OP-EXV-VISUAL"
CAPABILITY_ID = "CAP-EXV-VISUAL"
PROVIDER_ID = "PROV-EXV-VISUAL"
PROVIDER_VERSION = "1.0.0"

# Adjudication payload marker.
ADJUDICATION_RECORD_TYPE = "VISUAL_EVIDENCE_ADJUDICATION"

# Provenance-projection classification labels.
CLOSURE_GROUNDED = "GROUNDED"              # visual -> test -> result -> evidence
CLOSURE_NEGATIVE_DISCHARGE = "NEGATIVE_DISCHARGE"  # tested_not_observed honest absence
CLOSURE_ARTIFACT_UNVERIFIED = "ARTIFACT_UNVERIFIED"  # stored bytes missing/tampered
CLOSURE_NOT_MATERIAL = "NOT_MATERIAL"      # capture not warranted (never promotable)
CLOSURE_NOT_APPLICABLE = "NOT_APPLICABLE"  # not an ACTUAL_SCREENSHOT capture
CLOSURE_UNGROUNDED = "UNGROUNDED"          # actual capture without resolving closure

# Disclosure-policy decision for the artifact bytes (§18/§22).
DISCLOSURE_NONE = "NONE"
DISCLOSURE_RAW = "CLIENT_SAFE"             # capture itself (nothing redacted)
DISCLOSURE_REDACTED = "CLIENT_REDACTED"    # redacted derivative only

# Carried-forward capture-boundary integration (see module docstring): never
# executed here — the fixture adapter is the only producer today.
CAPTURE_BOUNDARY_STATUS_PENDING = "PENDING_BROWSER_CAPTURE_BOUNDARY"


@dataclass(frozen=True)
class VisualEvidenceDecision:
    """Durable conclusion about ONE visual ledger record (never captures)."""

    subject_visual_id: str
    capture_state: str
    capture_reason: str
    materiality_warranted: bool
    provenance_closure: str
    artifact_intact: bool
    effective_visibility: str
    client_viewable: bool
    disclosure_artifact: str
    redacted: bool
    visual_does_not_imply_more_than_captured: bool  # always True
    would_execute_here: bool                        # always False
    note: str


@dataclass(frozen=True)
class VisualEngineOutcome:
    """App-path outcome for OP-EXV-VISUAL (conduit convention)."""

    terminal_state: str
    completion_extent: str
    provider_started: bool
    provider_interacted_with_target: bool
    record_count: int
    record_refs: tuple[str, ...]
    visual_records_in_ledger: int
    grounded_projection: int
    negative_discharge_projection: int
    ungrounded_projection: int
    not_material_projection: int
    artifact_unverified_projection: int
    non_actual_projection: int
    client_viewable_count: int
    disclosure_raw_count: int
    disclosure_redacted_count: int
    capture_would_happen_here: int                  # always 0
    carried_forward_capture_boundary: str
    clean: bool
    status_message: Optional[str] = None


def _closure_for(session, record: Mapping[str, Any]) -> tuple[str, bool]:
    """Provenance-projection classification for ONE visual record.

    Reuses the OR-2B2 intel rules (``visual_grounding_ok`` / ``_image_artifact_present`` /
    ``_result_discharges_negative``) bound to the originating session. A record can
    only ever close as CAPTURE truth (ACTUAL_SCREENSHOT with real bytes, materiality
    warranted, artifact present and hash-verified, and the exact
    visual -> test -> result -> evidence closure in-session — or the honest
    tested_not_observed discharge). Everything else FAILS CLOSED for the client.
    """
    capture_state = str(record.get("capture_state") or "ACTUAL_SCREENSHOT")
    if capture_state != "ACTUAL_SCREENSHOT":
        return CLOSURE_NOT_APPLICABLE, False
    if not (record.get("materiality") or {}).get("warranted"):
        return CLOSURE_NOT_MATERIAL, False
    intact = _visual._image_artifact_present(session, record)  # noqa: SLF001
    if not intact:
        return CLOSURE_ARTIFACT_UNVERIFIED, False
    if _visual.visual_grounding_ok(session, record):
        if _visual._result_discharges_negative(session, record):  # noqa: SLF001
            return CLOSURE_NEGATIVE_DISCHARGE, intact
        return CLOSURE_GROUNDED, intact
    return CLOSURE_UNGROUNDED, intact


def adjudicate_visual_record(
    session,
    record: Mapping[str, Any],
) -> VisualEvidenceDecision:
    """Classify ONE visual ledger record at the fabric truth plane.

    Reuses the intel visual ledger's OWN projection rules bound to the originating
    session: ``effective_visibility`` (authoritative disclosure policy), ``client_view``
    (CLIENT_SAFE/CLIENT_REDACTED with positive closure only) and ``client_image_bytes``
    (the exact bytes a client may receive). The session object passed here must be the
    originating session (same sid + its visuals/investigation/evidence data) so the
    resolution can never borrow records from elsewhere.
    """
    closure, intact = _closure_for(session, record)
    effective = _visual.effective_visibility(session, record)
    client_viewable = _visual.client_view(session, record) is not None
    if effective == "CLIENT_SAFE":
        disclosure = DISCLOSURE_RAW
    elif effective == "CLIENT_REDACTED":
        disclosure = DISCLOSURE_REDACTED
    else:
        disclosure = DISCLOSURE_NONE
    red = record.get("redaction_state") or {}

    if closure == CLOSURE_NOT_APPLICABLE:
        note = (
            f"{str(record.get('capture_state') or 'ACTUAL_SCREENSHOT')} is not an "
            "actual screenshot; never carries bytes and is never client-promotable"
        )
    elif closure == CLOSURE_NOT_MATERIAL:
        note = "capture not materially warranted (demoted); never client-promotable"
    elif closure == CLOSURE_ARTIFACT_UNVERIFIED:
        note = "stored artifact missing or hash mismatch; fails closed for the client"
    elif closure == CLOSURE_UNGROUNDED:
        note = "actual screenshot without resolving provenance closure; fails closed"
    elif closure == CLOSURE_NEGATIVE_DISCHARGE:
        note = (
            "visual honestly discharges via a tested_not_observed ResultRecord "
            "(e.g. an after-fix shot proving the problem is gone)"
        )
    else:
        note = "visual closed to test -> result -> evidence in-session, artifact hash-verified"

    return VisualEvidenceDecision(
        subject_visual_id=record.get("visual_id") or record.get("record_id") or "",
        capture_state=str(record.get("capture_state") or "ACTUAL_SCREENSHOT"),
        capture_reason=record.get("capture_reason") or "",
        materiality_warranted=bool((record.get("materiality") or {}).get("warranted")),
        provenance_closure=closure,
        artifact_intact=intact,
        effective_visibility=effective,
        client_viewable=client_viewable,
        disclosure_artifact=disclosure,
        redacted=bool((red or {}).get("redacted")),
        visual_does_not_imply_more_than_captured=True,
        would_execute_here=False,
        note=note,
    )


def build_visual_adjudication_record(
    *,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    provider_id: str,
    adapter_id: str,
    provider_version: str,
    adapter_version: str,
    normalizer_schema_version: str,
    subject: Mapping[str, Any],
    decision: VisualEvidenceDecision,
) -> ObservationRecord:
    """Build a durable EXV-VISUAL-EVIDENCE-1.0 adjudication record.

    Reuses the established derived-artifact representation: TARGET_OBSERVATION
    + KIND_POSITIVE + derivation_rule_id + input_refs (like EXV-PROOF-LEDGER-1.0
    / EXV-INVESTIGATION-DISCIPLINE-1.0). The subject visual record is never
    mutated; the decision names its rule, its input, and preserves the subject's
    evidence refs. Deterministic id makes replay a store no-op.
    """
    subject_id = decision.subject_visual_id
    observation_id = derive_observation_id(
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_class="TARGET_OBSERVATION",
        record_kind=KIND_POSITIVE,
        producer_id=provider_id,
        producer_version=provider_version,
        local_record_key=(
            f"visual-ledger:{subject_id}:{decision.provenance_closure}:"
            f"{decision.effective_visibility}"
        ),
    )
    evidence = tuple(subject.get("evidence_refs") or ())
    asset = subject.get("asset")
    payload: dict[str, Any] = {
        "record_type": ADJUDICATION_RECORD_TYPE,
        "subject_visual_id": subject_id,
        "capture_state": decision.capture_state,
        "capture_reason": decision.capture_reason,
        "materiality_warranted": decision.materiality_warranted,
        "provenance_closure": decision.provenance_closure,
        "artifact_intact": decision.artifact_intact,
        "effective_visibility": decision.effective_visibility,
        "client_viewable": decision.client_viewable,
        "disclosure_artifact": decision.disclosure_artifact,
        "redacted": decision.redacted,
        "visual_does_not_imply_more_than_captured": (
            decision.visual_does_not_imply_more_than_captured
        ),
        "would_execute_here": decision.would_execute_here,
        "note": decision.note,
    }
    return ObservationRecord(
        observation_id=observation_id,
        record_class="TARGET_OBSERVATION",
        record_kind=KIND_POSITIVE,
        observed_at_utc=datetime.now(timezone.utc),
        execution_mode=MODE_AUTHORITATIVE_FABRIC,
        capability_id=CAPABILITY_ID,
        operation_id=OPERATION_ID,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        session_ref=session_ref,
        commitment=RECORD_COMMITMENT_DURABLE,
        provider_id=provider_id,
        adapter_id=adapter_id,
        provider_version=provider_version,
        adapter_version=adapter_version,
        normalizer_schema_version=normalizer_schema_version,
        target_refs=(asset,) if asset else (),
        evidence_refs=evidence or (subject_id,),
        truth_authority_ceiling="derived",
        derivation_rule_id=VISUAL_ADJUDICATION_DERIVATION_RULE_ID,
        input_refs=(subject_id,),
        semantic_payload=payload,
    )


def run_visual_engine(
    session,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    record_store,
    *,
    provider_id: str = PROVIDER_ID,
    adapter_id: str = "ADP-EXV-VISUAL",
    provider_version: str = PROVIDER_VERSION,
    adapter_version: str = "1.0.0",
    normalizer_schema_version: str = "1.0.0",
) -> VisualEngineOutcome:
    """Adjudicate the session's OR-2B2 visual ledger and persist ONLY new derived
    EXV-VISUAL-EVIDENCE-1.0 decision records (idempotent replay). Never captures
    anything: no browser is launched, no target request is made.

    Adjudication derives from captured provenance closure + artifact integrity +
    the intel layer's visibility/disclosure controls ONLY — it never consults
    current authorization, and its persisted payload never carries an
    authorization/consent/policy verdict. A ``None`` session (no visual context)
    fails closed with an EMPTY ledger and no fabricated projections.
    """
    if session is None:
        return VisualEngineOutcome(
            terminal_state="COMPLETED",
            completion_extent=EXTENT_NONE,
            provider_started=False,
            provider_interacted_with_target=False,
            record_count=0,
            record_refs=(),
            visual_records_in_ledger=0,
            grounded_projection=0,
            negative_discharge_projection=0,
            ungrounded_projection=0,
            not_material_projection=0,
            artifact_unverified_projection=0,
            non_actual_projection=0,
            client_viewable_count=0,
            disclosure_raw_count=0,
            disclosure_redacted_count=0,
            capture_would_happen_here=0,
            carried_forward_capture_boundary=CAPTURE_BOUNDARY_STATUS_PENDING,
            clean=True,
            status_message=(
                "0 visual records (no session visual context; fails closed); "
                f"capture boundary {CAPTURE_BOUNDARY_STATUS_PENDING}"
            ),
        )
    visual_records = [
        r for r in _visual.list_by_session(session) if isinstance(r, dict)
    ]
    decisions: list[tuple[Mapping[str, Any], VisualEvidenceDecision]] = []
    counts = {
        CLOSURE_GROUNDED: 0,
        CLOSURE_NEGATIVE_DISCHARGE: 0,
        CLOSURE_UNGROUNDED: 0,
        CLOSURE_NOT_MATERIAL: 0,
        CLOSURE_ARTIFACT_UNVERIFIED: 0,
        CLOSURE_NOT_APPLICABLE: 0,
    }
    client_viewable = 0
    disclosure_raw = 0
    disclosure_redacted = 0

    for record in visual_records:
        decision = adjudicate_visual_record(session, record)
        decisions.append((record, decision))
        counts[decision.provenance_closure] = (
            counts.get(decision.provenance_closure, 0) + 1
        )
        if decision.client_viewable:
            client_viewable += 1
        if decision.disclosure_artifact == DISCLOSURE_RAW:
            disclosure_raw += 1
        elif decision.disclosure_artifact == DISCLOSURE_REDACTED:
            disclosure_redacted += 1

    record_refs: list[str] = []
    written = 0
    for record, decision in decisions:
        built = build_visual_adjudication_record(
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            provider_id=provider_id,
            adapter_id=adapter_id,
            provider_version=provider_version,
            adapter_version=adapter_version,
            normalizer_schema_version=normalizer_schema_version,
            subject=record,
            decision=decision,
        )
        status = record_store.put(built)
        record_refs.append(built.observation_id)
        if status == "WRITTEN":
            written += 1

    status_parts = [
        f"{len(visual_records)} visual records "
        f"({counts[CLOSURE_GROUNDED]} grounded, "
        f"{counts[CLOSURE_NEGATIVE_DISCHARGE]} negative-discharge, "
        f"{counts[CLOSURE_UNGROUNDED]} ungrounded, "
        f"{counts[CLOSURE_NOT_MATERIAL]} non-material, "
        f"{counts[CLOSURE_ARTIFACT_UNVERIFIED]} artifact-unverified, "
        f"{counts[CLOSURE_NOT_APPLICABLE]} non-actual projections)",
        f"{client_viewable} client-viewable; "
        f"{disclosure_raw} raw + {disclosure_redacted} redacted disclosures",
        f"{written} adjudication records written",
    ]
    return VisualEngineOutcome(
        terminal_state="COMPLETED",
        completion_extent=EXTENT_FULL if visual_records else EXTENT_NONE,
        provider_started=bool(visual_records),
        provider_interacted_with_target=False,
        record_count=written,
        record_refs=tuple(record_refs),
        visual_records_in_ledger=len(visual_records),
        grounded_projection=counts[CLOSURE_GROUNDED],
        negative_discharge_projection=counts[CLOSURE_NEGATIVE_DISCHARGE],
        ungrounded_projection=counts[CLOSURE_UNGROUNDED],
        not_material_projection=counts[CLOSURE_NOT_MATERIAL],
        artifact_unverified_projection=counts[CLOSURE_ARTIFACT_UNVERIFIED],
        non_actual_projection=counts[CLOSURE_NOT_APPLICABLE],
        client_viewable_count=client_viewable,
        disclosure_raw_count=disclosure_raw,
        disclosure_redacted_count=disclosure_redacted,
        capture_would_happen_here=0,
        carried_forward_capture_boundary=CAPTURE_BOUNDARY_STATUS_PENDING,
        clean=True,
        status_message=", ".join(status_parts),
    )


def visual_certification_subject() -> dict[str, Any]:
    """Certification subject for OP-EXV-VISUAL (doc 07 §5)."""
    return {
        "capability_id": CAPABILITY_ID,
        "provider_id": PROVIDER_ID,
        "adapter_id": "ADP-EXV-VISUAL",
        "provider_version": PROVIDER_VERSION,
        "adapter_version": "1.0.0",
        "normalizer_schema_version": "1.0.0",
        "operations": [OPERATION_ID],
        "authority_envelope": "captured-artifact",
        "conditions": [
            "A client-visible visual requires ACTUAL_SCREENSHOT capture truth + a warranted materiality reason + provenance closure (visual -> TestRecord -> ResultRecord -> evidence in the same session, or an honest tested_not_observed discharge) + an on-disk artifact present and hash-verified; a visual never borrows a test/result/evidence from elsewhere",
            "Deterministic geometric redaction only (fixed vocabulary); a derivative hash never equals the raw hash; the client can only ever receive CLIENT_SAFE (the capture) or CLIENT_REDACTED (the redacted derivative) bytes, hash-verified; raw bytes of a redacted capture and INTERNAL/SENSITIVE records are unreachable",
            "A visual is evidence of what the capture shows; it never by itself implies exploit success or a confirmed vulnerability (visual_does_not_imply_more_than_captured)",
            "Sources immutable; only new derived EXV-VISUAL-EVIDENCE-1.0 decision records persist (idempotent replay); never a security finding, never rankable source input, never re-correlatable",
            "Adjudication derives from captured provenance closure + artifact integrity + the intel layer's visibility/disclosure controls; it never consults current authorization and never persists an authorization/consent/policy verdict",
            "This engine classifies and persists adjudication records only; it never launches a browser, never captures, never executes, and never makes a target request (would_execute_here always False)",
        ],
        "exclusions": [
            "Never certifies individual visual records — only capability/operation + envelope",
            "Never captures, never runs a browser, never redacts on AI vision, never discloses image bytes through the fabric plane, never renders a security finding",
            "A real browser capture boundary stays PENDING_BROWSER_CAPTURE_BOUNDARY; the hermetic fixture adapter is the only producer today",
        ],
    }