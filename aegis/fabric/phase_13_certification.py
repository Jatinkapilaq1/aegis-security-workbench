"""P13-05 — certification of the Phase-13 SECURITY DIGITAL TWIN layer (WAVE-4 §7 "Certify").

doc 07 (``07_CAPABILITY_CERTIFICATION_MODEL.md``): a capability is NEVER certified by
assertion (P1-04). This module supplies the certification GATE that may promote the
CAP-EXV-TWIN / OP-EXV-TWIN security-digital-twin projection layer to a real CERT record.
It reuses the existing certification infrastructure built for the Phase-12 memory layer
(``certification.CertificationLedger`` + ``certification.revalidate`` + the same
append-only ledger under ``sessions/fabric/certifications.json``) and follows the same
VAL -> CERT promotion gate (doc 07 §4): an INDEPENDENT reviewer re-derives the class of
claims from artifacts alone, demonstrated conformance evidence is bound to the ACTUAL
implementation revision, an accountable OPERATOR signs off the residual risks, the
certification is SCOPED (operations + conditions + exclusions, §5), and the record lands
in the append-only certification ledger with the evidence-bundle fingerprint.

Two facts are deliberately kept SEPARATE (four independent facts, doc 07 §2):

- **Subject DECLARATION** — ``security_twin.twin_certification_subject()`` is a plain
  dict (conditions + exclusions + authority envelope). It declares the scope the twin
  layer would be certified under; it certifies NOTHING, binds no ledger record, and never
  claims CERT. Similarly ``twin_certification_int_record`` lands an UNBOUND INT-bound
  record, never a CERT.
- **Issued certification** — ONLY :func:`issue_phase_13_certification` may create a
  CERTIFIED :class:`certification.CertificationRecord` in an append-only
  :class:`certification.CertificationLedger`, and it RAISES (writes nothing) unless
  (1) canonical validation of the assessment against the P13-01..05 matrix passes,
  (2) an INDEPENDENT review — by someone other than the implementer — was approved after
  re-deriving the claims from artifacts, and (3) an operator signed off.

Every issued record is bound to the ACTUAL twin implementation content + the canonical
acceptance evidence (``security_twin.twin_certification_binding(assessment_digest)``):
a changed implementation SOURCE (``security_twin.py``) OR a changed evidence bundle
changes the binding digest, and ``certification.revalidate`` reports INVALIDATED
(FX-028) — the old claim can never silently outlive the evidence it was bound to, and a
documentation-only (tracker) commit changes neither input and never invalidates.

Revision vs binding semantics (two SEPARATE facts, doc 07 §2):

- :func:`current_revision` identifies the TESTED CODE — the last git commit that touched
  the phase-13 implementation + verified test files — so the tracker commit recording
  this certification does NOT move it (a documentation-only commit must never look like
  a change to the certified implementation).
- The BINDING (``twin_certification_binding``) is the invalidation authority: it digests
  ``sha256(module source + evidence-bundle digest)``. A genuine implementation edit —
  COMMITTED or uncommitted in the working tree — changes the source input and
  INVALIDATES; a documentation-only commit changes neither input and never invalidates.

Demonstration vs production status (also separate, never conflated): the reviewer and
operator identities are GOVERNANCE inputs the caller supplies; the gate can verify they
differ from the implementer but cannot authenticate them as a real independent reviewer
or accountable operator. Certifications issued with fixture identities (such as
``CERT-TWIN-DEMO-1`` in the demo) are DEMONSTRATION-ONLY and MUST be issued into a
TEMPORARY ledger — never the production pair. PRODUCTION certification of the twin layer
remains PENDING (no production CERT has been issued) until a genuinely independent review
+ accountable operator sign-off issue it through the production registry/ledger.

Canonical-checklist reconciliation: the certified matrix covers exactly the canonical
acceptance evidence that has been implemented AND verified — the DT-012 four-member query
surface (first-slice truth cells/coverage P13-01, estate-wide surface P13-02, admin
export P13-03) plus this gate itself (P13-05). The interim "P13-04 presentation surfaces"
framing is NOT a canonical requirement row — it was an off-canonical label with no
requirement text and no implemented/verified conformance evidence, so it is deliberately
NOT certified here (an assessment that cannot show a verified demonstration for a row
never validates, and a row with no canonical grounding must not be invented). The phase-13
checklist statuses are kept EXPLICIT and separated: the implementation of the canonical
phase-13 surface is COMPLETE once the gate is verified; PRODUCTION CERTIFICATION stays
PENDING independent review + operator sign-off.

Twin-closure obligations are validated here as well (the phase-13 analog of the P12-07
phase-closure rows):

- **Truth cells are never raw** (P0-07 / DT-011 derivation-only feed): twin records
  persist ONLY as materialized-DERIVED, source-referenced projections with
  ``source_ledger_digests``; ``verify_derivation_sources`` / ``verify_twin_sources``
  audit clean. The assessment must confirm this.
- **Read-time freshness is derivation-on-read** (DT-012): every twin status / coverage
  state is recomputed at the READ instant from the latest truth cells + freshest source
  ledger — expired source evidence renders stale never current, independent of any
  durable capture flags. The assessment must confirm this.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Mapping, Optional

from aegis.fabric import security_twin as _twin
from aegis.fabric.certification import (
    CERTIFICATION_CERTIFIED,
    CertificationLedger,
    CertificationRecord,
    revalidate,
)

PHASE_13_CERTIFICATION_SLICE = "P13-05"
CERTIFICATION_GATE_VERSION = "1.0.0"

VALIDATION_VALID = "VALID"
VALIDATION_INVALID = "INVALID"
REVIEW_APPROVED = "APPROVED"
REVIEW_REJECTED = "REJECTED"

# The demonstrated-green floors the gate expects for the twin layer at issuance (the
# P13-05 implementation is measured against them; a regression below gating is a
# validation failure, never a silent acceptance).
PHASE_13_TEST_FILES_MIN_PASSED = 62
FULL_SUITE_MIN_PASSED = 2997

_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent

# The phase-13 implementation + verified conformance test files whose last touching
# commit identifies the TESTED CODE revision for :func:`current_revision`. A tracker-only
# (documentation) commit does not touch any of these, so it must never move the revision a
# certification binds to (the tracker and the code are recorded separately). The twin
# binding is the invalidation authority (FX-028): it digests the module SOURCE + evidence
# digest, so a genuine twin implementation edit changes it regardless of commits.
_PHASE_13_REVISION_TRACKED_PATHS = (
    "aegis/fabric/security_twin.py",
    "aegis/fabric/phase_13_certification.py",
    "aegis/fabric/records.py",
    "aegis/fabric/capability_app.py",
    "tests/test_fabric_phase_13_security_digital_twin.py",
    "tests/test_fabric_phase_13_security_digital_twin_estate.py",
    "tests/test_fabric_phase_13_security_digital_twin_audit.py",
    "tests/test_fabric_phase_13_security_digital_twin_certification.py",
)

_CERTIFICATIONS_FILENAME = "phase_13_certifications.json"


class CertificationGateError(Exception):
    """The P13-05 certification gate refused to issue (doc 07 §4: no assertion)."""


@dataclass(frozen=True)
class P13CanonicalMatrixRow:
    """One canonical P13 checklist row the validated assessment must cover."""

    slice_id: str
    requirement: str
    evidence_key: str


PHASE_13_CANONICAL_MATRIX: tuple[P13CanonicalMatrixRow, ...] = (
    P13CanonicalMatrixRow(
        "P13-01",
        "Security digital twin FIRST SLICE (10 DT-005/006/009/012/013 + DT-008/010/011 "
        "carry-forward; 10 §1 TAX-A5; P0-07; RISK-014): per (canonical asset, question) "
        "TRUTH CELLS + COVERAGE derived ONLY from the WEAKEST source cell of the asset's "
        "LATEST change-ledger record — present/absent/unobserved honest about what was "
        "TESTED (TRUTH-7), authority envelope never above 'derived'/never 'observed', "
        "freshness from the SOURCE epoch (never the computation instant), newer rounds "
        "SUPERSEDE old cells (append-only, read-time invalidation), every record denies "
        "execution/fresh testing, provenance certificates + source_ledger_digests "
        "rebuildable + auditable, owner/tenant gates fail closed, client-safe allow-list",
        "truth_cells_freshness",
    ),
    P13CanonicalMatrixRow(
        "P13-02",
        "ESTATE-WIDE / CROSS-ASSET TWIN DERIVATION-ON-READ surface (10 DT-012 — whole-org "
        "client-safe estate view + per-asset dossier): twin_estate (per (asset, question) "
        "coverage buckets answered/current/stale/never + cell drift/supersession map + "
        "whole-estate aggregates + weakest durable authority, read-time recomputed from "
        "the durable TRUTH CELLS only — never a materialized roll-up, never a fresh write) "
        "and twin_estate_asset (per-asset dossier with live status + revision counts + "
        "uncovered accounting). Fail-closed zero on empty/unknown; internal keys/digests "
        "withheld (DT-009); None for non-owners (DT-008); never a promotion",
        "estate_wide_surface",
    ),
    P13CanonicalMatrixRow(
        "P13-03",
        "ADMIN EXPORT (AUDIT) — the fourth DT-012 query-surface member (10 DT-012): "
        "twin_audit_export — a deterministic, owner/tenant-gated export of EVERY durable "
        "twin projection (truth cells AND coverage), each row the client-safe public "
        "projection PLUS rebuild evidence (rule id/version, canonical asset name, "
        "question_id, observed_at_epoch, LIVE status/coverage at the READ instant, "
        "source_ledger_digests hash values) AND a whole-export verify_twin_sources "
        "verification (violations == () -> the export is rebuildable from the durable "
        "store alone, DT-011). Completeness + deterministic order; honest zero-row empty "
        "audit; None for non-owners; TAX-A5-denied; digests-withheld client surfaces "
        "untouched (DT-009)",
        "admin_export_audit",
    ),
    P13CanonicalMatrixRow(
        "P13-05",
        "Certification of the security-digital-twin layer (doc 07 §2/§4/§5, WAVE-4 §7 "
        "'Certify'): subject DECLARATION separate from issued certification; a CERT record "
        "exists ONLY after canonical validation of demonstrated conformance evidence bound "
        "to the ACTUAL twin implementation content + revision + approved INDEPENDENT "
        "review + operator sign-off; twin-closure obligations documented (truth cells "
        "never raw; read-time freshness is derivation-on-read)",
        "certification_gate",
    ),
)


def canonical_matrix() -> tuple[P13CanonicalMatrixRow, ...]:
    return PHASE_13_CANONICAL_MATRIX


@dataclass(frozen=True)
class P13DemonstratedEvidence:
    """One demonstrated conformance artifact for a canonical matrix row."""

    verified: bool
    artifact: str
    claim: str


@dataclass(frozen=True)
class P13Assessment:
    """The demonstrated-conformance ASSESSMENT bound to a real implementation revision.

    ``implementation_revision`` must be the actual git revision the evidence was produced
    at. ``implementer`` is the person/system that produced it. ``demonstrated`` maps each
    canonical matrix row's ``evidence_key`` to its :class:`P13DemonstratedEvidence`.
    ``twin_closure`` documents the phase-closure obligations (truth cells never raw +
    read-time derivation-on-read freshness) as verified evidence.
    """

    implementation_revision: str
    implementer: str
    phase13_passed: int
    phase13_skipped: int
    phase13_failed: int
    full_suite_passed: int
    full_suite_skipped: int
    full_suite_failed: int
    demo_exit: int
    demonstrated: Mapping[str, P13DemonstratedEvidence]
    twin_closure: Mapping[str, Any]


@dataclass(frozen=True)
class P13Validation:
    """Outcome of the canonical validation of an assessment."""

    valid: bool
    failures: tuple[str, ...] = ()
    covered_rows: tuple[str, ...] = ()

    @property
    def outcome(self) -> str:
        return VALIDATION_VALID if self.valid else VALIDATION_INVALID


@dataclass(frozen=True)
class P13IndependentReview:
    """The INDEPENDENT review required before ANY CERT (doc 07 §4 VAL->CERT gate).

    ``reviewer_id`` must differ from the assessment's ``implementer`` and
    ``derived_from_artifacts`` asserts the reviewer re-derived the claims from the
    evidence artifacts alone rather than from the implementer's words.
    """

    reviewer_id: str
    role: str
    verdict: str
    derived_from_artifacts: bool = True


@dataclass(frozen=True)
class Phase13CertificationDossierEntry:
    """The governance dossier that accompanies an ISSUED CERT record.

    Reviewer identity + role, operator sign-off, and the validation outcome live here
    (the append-only CERT record itself only binds the subject + status); the dossier is
    durable and restart-recoverable next to the certification ledger.
    """

    cert_id: str
    issued_at_epoch: int
    implementation_revision: str
    evidence_bundle_digest: str
    subject_digest: str
    validation_outcome: str
    reviewer_id: str
    reviewer_role: str
    verdict: str
    operator: str
    covered_rows: tuple[str, ...]
    scoped_operations: tuple[str, ...]

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Phase13CertificationRegistry:
    """Append-only durable dossier for issued phase-13 certifications.

    When ``_store_path`` is set the dossier is durable: it loads any existing dossier on
    construction (fresh-process recovery) and atomically persists after every ``add``
    (SR-4). A cert_id is never re-issued (no silent overwrite). A demonstration-only cert
    is issued into a TEMPORARY registry, so it can never collide with the production
    dossier.
    """

    _entries: dict[str, Phase13CertificationDossierEntry] = field(default_factory=dict)
    _store_path: Optional[Path] = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if self._store_path is not None:
            self._load_from_disk()

    def add(self, entry: Phase13CertificationDossierEntry) -> None:
        if entry.cert_id in self._entries:
            raise CertificationGateError(
                f"duplicate cert_id {entry.cert_id!r} (no silent re-issue)"
            )
        self._entries[entry.cert_id] = entry
        self._persist_to_disk()

    def get(self, cert_id: str) -> Phase13CertificationDossierEntry:
        if cert_id not in self._entries:
            raise CertificationGateError(f"no such phase-13 certification {cert_id!r}")
        return self._entries[cert_id]

    def contains(self, cert_id: str) -> bool:
        return cert_id in self._entries

    def entries(self) -> tuple[Phase13CertificationDossierEntry, ...]:
        return tuple(self._entries[cid] for cid in sorted(self._entries))

    def _load_from_disk(self) -> None:
        if self._store_path is None or not self._store_path.exists():
            return
        try:
            with open(self._store_path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (json.JSONDecodeError, OSError):
            return
        for cert_id, entry_data in data.get("entries", {}).items():
            self._entries[cert_id] = _deserialize_dossier(entry_data)

    def _persist_to_disk(self) -> None:
        if self._store_path is None:
            return
        payload = {
            "entries": {
                cert_id: entry.as_dict()
                for cert_id, entry in self._entries.items()
            },
        }
        _atomic_write_json(self._store_path, payload)


def phase_13_certifications_store_path(base_dir: Optional[Path] = None) -> Path:
    """Canonical durable phase-13 certification-dossier location (next to the ledger)."""
    if base_dir is None:  # pragma: no cover - exercised through concrete dirs
        from config import settings
        base_dir = settings.PATHS["sessions"]
    return Path(base_dir) / "fabric" / _CERTIFICATIONS_FILENAME


def production_registry(base_dir: Optional[Path] = None) -> Phase13CertificationRegistry:
    """The production phase-13 certification dossier: durable by construction."""
    return Phase13CertificationRegistry(
        _store_path=phase_13_certifications_store_path(base_dir)
    )


def current_revision() -> str:
    """The ACTUAL TESTED CODE revision, or ``""`` when git is unavailable.

    Returns the short sha of the last git commit that TOUCHED the phase-13
    implementation + verified test files (:data:`_PHASE_13_REVISION_TRACKED_PATHS`).
    This is deliberately NOT bare ``HEAD``:

    - with uncommitted implementation edits, bare HEAD is the PREVIOUS commit, so it
      misidentifies the code the evidence was produced from;
    - the tracker commit that records this certification advances HEAD WITHOUT touching
      implementation, so a bare-HEAD revision would make a documentation-only change
      look like a change to the certified implementation.

    The CERT BINDING is the invalidation authority (FX-028): it digests the twin module
    SOURCE + evidence bundle, so a genuine implementation edit (committed OR uncommitted)
    changes the binding while a documentation-only commit does not. ``current_revision()``
    is the identification of the code the evidence was produced at, recorded separately
    from the tracker revision.
    """
    try:
        from aegis.fabric.contained_exec import run_contained
        proc = run_contained(
            ["git", "log", "-1", "--format=%H", "--", *_PHASE_13_REVISION_TRACKED_PATHS],
            timeout=5, cwd=str(_PROJECT_ROOT),
        )
        if proc is not None and proc.returncode == 0:
            sha = (proc.stdout or b"")
            if isinstance(sha, bytes):
                sha = sha.decode("utf-8", errors="replace")
            sha = sha.strip()
            if re.fullmatch(r"[0-9a-f]{40}", sha):
                return sha[:12]
    except Exception:
        pass
    return ""


def assessment_digest(assessment: P13Assessment) -> str:
    """Canonical SHA-256 of the full assessment (the demonstrated-conformance evidence).

    The assessment is the evidence bundle: revision + implementer + suite counts + demo
    exit + every matrix-row demonstration + twin-closure documentation. Any change to the
    evidence changes the digest, which changes the CERT subject binding.
    """
    payload = json.dumps(
        {
            "assessment": {
                "implementation_revision": assessment.implementation_revision,
                "implementer": assessment.implementer,
                "phase13_passed": assessment.phase13_passed,
                "phase13_skipped": assessment.phase13_skipped,
                "phase13_failed": assessment.phase13_failed,
                "full_suite_passed": assessment.full_suite_passed,
                "full_suite_skipped": assessment.full_suite_skipped,
                "full_suite_failed": assessment.full_suite_failed,
                "demo_exit": assessment.demo_exit,
            },
            "demonstrated": {
                key: {
                    "verified": ev.verified,
                    "artifact": ev.artifact,
                    "claim": ev.claim,
                }
                for key, ev in sorted(assessment.demonstrated.items())
            },
            "twin_closure": assessment.twin_closure,
        },
        sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def validate_phase_13_assessment(
        assessment: P13Assessment,
        matrix: tuple[P13CanonicalMatrixRow, ...] = PHASE_13_CANONICAL_MATRIX,
        ) -> P13Validation:
    """CANONICAL validation of the assessment against the P13-01..05 matrix.

    Returns VALID only when (all must hold):
    - the assessment is bound to a real, non-empty implementation revision;
    - the demo exits 0 and neither the phase-13 files nor the full suite has failures
      (and the phase-13/full-suite counts clear the layer's demonstrated-green floors);
    - EVERY canonical matrix row (P13-01..03 + P13-05) is covered by verified conformance
      evidence — an off-canonical row like the interim "presentation surfaces" framing has
      no requirement text and is never certified here;
    - the twin-closure obligations are documented: truth cells are never raw
      (derivation-only feed), and read-time freshness is derivation-on-read from the
      source epoch.
    Any unmet obligation is reported as a failure; nothing is written on INVALID.
    """
    failures: list[str] = []
    if not assessment.implementation_revision:
        failures.append(
            "assessment is not bound to an implementation revision (empty revision)"
        )
    demo_exit = assessment.demo_exit if assessment.demo_exit is not None else -1
    phase13_failed = (
        assessment.phase13_failed if assessment.phase13_failed is not None else -1
    )
    full_failed = (
        assessment.full_suite_failed if assessment.full_suite_failed is not None else -1
    )
    phase13_passed = (
        assessment.phase13_passed if assessment.phase13_passed is not None else -1
    )
    full_passed = (
        assessment.full_suite_passed if assessment.full_suite_passed is not None else -1
    )
    if demo_exit != 0:
        failures.append(
            f"demo exit must be 0 for conformance evidence (got {assessment.demo_exit!r})"
        )
    if phase13_failed != 0:
        failures.append(f"phase-13 files report failures: {phase13_failed}")
    if full_failed != 0:
        failures.append(f"full suite reports failures: {full_failed}")
    if phase13_passed < PHASE_13_TEST_FILES_MIN_PASSED:
        failures.append(
            f"phase-13 green count {phase13_passed} below the "
            f"{PHASE_13_TEST_FILES_MIN_PASSED} layer floor"
        )
    if full_passed < FULL_SUITE_MIN_PASSED:
        failures.append(
            f"full-suite green count {full_passed} below the "
            f"{FULL_SUITE_MIN_PASSED} baseline"
        )

    covered: list[str] = []
    for row in matrix:
        evidence = assessment.demonstrated.get(row.evidence_key)
        if evidence is None or not evidence.verified:
            failures.append(
                f"row {row.slice_id} ({row.evidence_key}) not covered by verified "
                f"conformance evidence"
            )
        else:
            covered.append(row.slice_id)

    closure = assessment.twin_closure or {}
    if not closure.get("truth_cells_never_raw"):
        failures.append(
            "twin-closure documentation missing: truth cells must persist ONLY as "
            "derived, source-referenced projections (never raw observations)"
        )
    if not closure.get("read_time_freshness_derivation_on_read"):
        failures.append(
            "twin-closure documentation missing: read-time freshness must be "
            "derivation-on-read (source epoch vs READ instant, never stale capture flags)"
        )

    return P13Validation(
        valid=not failures,
        failures=tuple(failures),
        covered_rows=tuple(covered),
    )


def issue_phase_13_certification(
        registry: Phase13CertificationRegistry,
        ledger: CertificationLedger,
        *,
        cert_id: str,
        assessment: P13Assessment,
        review: P13IndependentReview,
        operator: str,
        reviewer_scope: str = "OP-EXV-TWIN",
        now_epoch: Optional[int] = None,
        ) -> CertificationRecord:
    """The ONLY path that issues a CERT for the phase-13 security-digital-twin layer.

    Fails closed (raises and writes NOTHING — no ledger record, no dossier entry) unless:
    1. canonical validation of the assessment passes (validated against P13-01..05);
    2. the independent review is APPROVED and re-derived the claims from artifacts;
    3. the reviewer is genuinely independent of the implementer (not the same identity);
    4. an accountable OPERATOR signs off; and
    5. the cert_id is not already issued (no silent re-issue, no silent overwrite).

    On success it (a) binds the CERT record to the twin implementation content + the
    evidence-bundle digest (``twin_certification_binding(assessment_digest)``) and
    appends the CERTIFIED record to the SHARED append-only certification ledger, and
    (b) records the governance dossier (reviewer + operator + revision + validation
    outcome) in the durable phase-13 registry. The binding is CONTENT-based (twin module
    source + evidence bundle): a changed twin implementation source or a changed evidence
    bundle changes it -> ``revalidate`` -> INVALIDATED (FX-028); a documentation-only
    change does not. The reviewer/operator are GOVERNANCE inputs supplied by the caller
    (the gate verifies reviewer != implementer and operator non-empty, but cannot
    authenticate their independence/authority) — certification using fixture identities
    is DEMONSTRATION-ONLY, must be issued into a TEMPORARY ledger, and must be labelled
    as such; production certification stays PENDING.
    """
    validation = validate_phase_13_assessment(assessment)
    if not validation.valid:
        raise CertificationGateError(
            "canonical validation failed: " + "; ".join(validation.failures)
        )
    if review.verdict != REVIEW_APPROVED:
        raise CertificationGateError(
            f"independent review not approved (verdict={review.verdict!r})"
        )
    if not review.derived_from_artifacts:
        raise CertificationGateError(
            "independent review must re-derive the claims from artifacts alone"
        )
    if not review.reviewer_id or (
        assessment.implementer
        and review.reviewer_id.strip().lower() == assessment.implementer.strip().lower()
    ):
        raise CertificationGateError(
            "reviewer must be independent of the implementer (same identity rejected)"
        )
    if not operator or not str(operator).strip():
        raise CertificationGateError("operator sign-off is required before CERT")

    digest = assessment_digest(assessment)
    binding = _twin.twin_certification_binding(digest)
    record = CertificationRecord(
        cert_id=cert_id,
        subject=binding,
        status=CERTIFICATION_CERTIFIED,
    )

    if registry.contains(cert_id):
        raise CertificationGateError(f"cert_id {cert_id!r} already issued")
    ledger.add(record)
    registry.add(Phase13CertificationDossierEntry(
        cert_id=cert_id,
        issued_at_epoch=int(now_epoch if now_epoch is not None else time.time()),
        implementation_revision=assessment.implementation_revision,
        evidence_bundle_digest=digest,
        subject_digest=binding.digest(),
        validation_outcome=validation.outcome,
        reviewer_id=review.reviewer_id,
        reviewer_role=review.role,
        verdict=review.verdict,
        operator=str(operator).strip(),
        covered_rows=validation.covered_rows,
        scoped_operations=(reviewer_scope,),
    ))
    return record


def revalidate_phase_13_certification(
        record: CertificationRecord,
        *,
        evidence_bundle_digest: Optional[str] = None,
        ) -> str:
    """Compare an issued CERT record against the CURRENT binding (FX-028).

    ``evidence_bundle_digest`` defaults to the evidence the record was issued with
    (still CERTIFIED); passing a CHANGED digest (another revision's evidence) — or any
    change to the twin implementation SOURCE the binding digests — returns INVALIDATED:
    the binding changed, so the old claim does not silently survive.
    """
    binding = _twin.twin_certification_binding(evidence_bundle_digest)
    return revalidate(record, binding)


def phase_13_certification_pair(
        base_dir: Optional[Path] = None,
        ) -> tuple[Phase13CertificationRegistry, CertificationLedger]:
    """Durable (registry, ledger) pair for the production data directory.

    The ledger is the SHARED append-only certification ledger (reused from the phase-12
    certification infrastructure) under ``sessions/fabric/certifications.json``; the
    phase-13 governance dossier is its own durable file next to it.
    """
    return (
        production_registry(base_dir),
        CertificationLedger(_store_path=_ledger_path(base_dir)),
    )


def _ledger_path(base_dir: Optional[Path]) -> Path:
    if base_dir is None:  # pragma: no cover
        from config import settings
        base_dir = settings.PATHS["sessions"]
    return Path(base_dir) / "fabric" / "certifications.json"


def _deserialize_dossier(data: dict[str, Any]) -> Phase13CertificationDossierEntry:
    return Phase13CertificationDossierEntry(
        cert_id=data["cert_id"],
        issued_at_epoch=int(data["issued_at_epoch"]),
        implementation_revision=data["implementation_revision"],
        evidence_bundle_digest=data["evidence_bundle_digest"],
        subject_digest=data["subject_digest"],
        validation_outcome=data["validation_outcome"],
        reviewer_id=data["reviewer_id"],
        reviewer_role=data["reviewer_role"],
        verdict=data["verdict"],
        operator=data["operator"],
        covered_rows=tuple(data.get("covered_rows") or ()),
        scoped_operations=tuple(data.get("scoped_operations") or ()),
    )


def _atomic_write_json(path: Path, payload: dict) -> None:
    """Atomically write JSON to `path` (SR-4: write-tmp + fsync + replace)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(payload, f, sort_keys=True, separators=(",", ":"),
                      default=str)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise