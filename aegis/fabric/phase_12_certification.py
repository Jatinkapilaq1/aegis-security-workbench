"""P12-07 — certification of the Phase-12 correlation + memory layer (WAVE-4 §7 "Certify").

doc 07 (``07_CAPABILITY_CERTIFICATION_MODEL.md``): a capability is NEVER certified by
assertion (P1-04). This module supplies the certification GATE that may promote the
OP-EXV-OSM organization-memory/correlation layer to a real CERT record. It follows the
VAL -> CERT promotion gate (doc 07 §4): an INDEPENDENT reviewer re-derives the class of
claims from artifacts alone, demonstrated conformance evidence is bound to the ACTUAL
implementation revision, an accountable OPERATOR signs off the residual risks, the
certification is SCOPED (operations + conditions + exclusions, §5), and the record lands
in an append-only certification ledger with the evidence-bundle fingerprint.

Two facts are deliberately kept SEPARATE (four independent facts, doc 07 §2):

- **Subject DECLARATION** — ``asset_memory.asset_memory_certification_subject()`` is a
  plain dict (conditions + exclusions + authority envelope). It declares the scope the
  layer would be certified under; it certifies NOTHING, binds no ledger record, and never
  claims CERT. Similarly ``asset_memory_certification_int_record`` lands an UNBOUND
  INT-bound record, never a CERT.
- **Issued certification** — ONLY :func:`issue_phase_12_certification` may create a
  CERTIFIED :class:`certification.CertificationRecord` in an append-only
  :class:`certification.CertificationLedger`, and it RAISES (writes nothing) unless
  (1) canonical validation of the assessment against the P12-01..07 matrix passes, (2) an
  INDEPENDENT review — by someone other than the implementer — was approved after
  re-deriving the claims from artifacts, and (3) an operator signed off.

Every issued record is bound to the demonstrated-conformance evidence digest + the actual
implementation revision (``asset_memory.asset_memory_certification_binding(assessment_
digest)``): a changed implementation source OR a changed evidence bundle changes the
binding digest, and ``certification.revalidate`` reports INVALIDATED (FX-028) — the old
claim can never silently outlive the evidence it was bound to.

Revision vs binding semantics (two SEPARATE facts, doc 07 §2):

- :func:`current_revision` identifies the TESTED CODE — the last git commit that touched
  the phase-12 implementation + verified test files — so the tracker commit recording
  this certification does NOT move it (a documentation-only commit must never look like
  a change to the certified implementation).
- The BINDING (``asset_memory_certification_binding``) is the invalidation authority: it
  digests ``sha256(module source + evidence-bundle digest)``. A genuine implementation
  edit — COMMITTED or uncommitted in the working tree — changes the source input and
  INVALIDATES; a documentation-only commit changes neither input and never invalidates.

Demonstration vs production status (also separate, never conflated): the reviewer and
operator identities are GOVERNANCE inputs the caller supplies; the gate can verify they
differ from the implementer but cannot authenticate them as a real independent reviewer
or accountable operator. Certifications issued with fixture identities (such as
``CERT-OSM-7FABRIC`` in the demo) are DEMONSTRATION-ONLY and must be labelled as such.
PRODUCTION certification of the layer remains PENDING (no production CERT has been
issued) until a genuinely independent review + accountable operator sign-off issue it
through the production registry/ledger. The implementation checklist may be complete
while production certification is pending — the tracker keeps both statuses explicit.

Phase-closure obligations are validated here as well (P12-07 row of the canonical matrix):

- **Retention can remove NEWER dependent records** (DT-010 evidence-eviction cascade): a
  later change-ledger / T2-join / finding-lineage record that chains an EXPIRED ledger is
  evicted WITH it (the citing closure), so a retained lineage can never expose removed
  source content. The assessment must document this.
- **Retained identity anchors contain NO content the retention policy requires deleting**
  (``asset_memory.identity_anchors_retention_clean``): anchors are never in the eviction
  closure, carry no ``observed_at_epoch`` time-expired evidence field, and reference no
  evicted ledger id. The assessment must confirm this.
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

from aegis.fabric import asset_memory as _asset_memory
from aegis.fabric.certification import (
    CERTIFICATION_CERTIFIED,
    CertificationLedger,
    CertificationRecord,
    revalidate,
)

PHASE_12_CERTIFICATION_SLICE = "P12-07"
CERTIFICATION_GATE_VERSION = "1.0.0"

VALIDATION_VALID = "VALID"
VALIDATION_INVALID = "INVALID"
REVIEW_APPROVED = "APPROVED"
REVIEW_REJECTED = "REJECTED"

# The demonstrated-green floors the gate expects for the OP-EXV-OSM layer at issuance
# (the P12-07 implementation is measured against them; a regression below gating is a
# validation failure, never a silent acceptance).
PHASE_12_TEST_FILE_MIN_PASSED = 57
FULL_SUITE_MIN_PASSED = 2904

_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent

# The phase-12 implementation + verified conformance test files whose last touching
# commit identifies the TESTED CODE revision for :func:`current_revision`. A tracker-only
# (documentation) commit does not touch any of these, so it must never move the revision a
# certification binds to (the tracker and the code are recorded separately).
_PHASE_12_REVISION_TRACKED_PATHS = (
    "aegis/fabric/asset_memory.py",
    "aegis/fabric/phase_12_certification.py",
    "aegis/fabric/records.py",
    "aegis/fabric/capability_app.py",
    "tests/test_fabric_phase_12_organization_security_memory.py",
)

_CERTIFICATIONS_FILENAME = "phase_12_certifications.json"


class CertificationGateError(Exception):
    """The P12-07 certification gate refused to issue (doc 07 §4: no assertion)."""


@dataclass(frozen=True)
class P12CanonicalMatrixRow:
    """One canonical P12-01..07 checklist row the validated assessment must cover."""

    slice_id: str
    requirement: str
    evidence_key: str


PHASE_12_CANONICAL_MATRIX: tuple[P12CanonicalMatrixRow, ...] = (
    P12CanonicalMatrixRow(
        "P12-01",
        "T2 cross-session correlation join projection (09 §2 T2 / P0-06 / DT-011): "
        "same canonical identity + same org boundary ONLY, BOTH-session lineage + epochs + "
        "how they were joined, freshness envelope stale-never-current, WEAKEST-source "
        "authority, COVERAGE_GAP never remediation",
        "t2_join_projection",
    ),
    P12CanonicalMatrixRow(
        "P12-02",
        "Minimum canonical asset identity + org/scope boundary (DT-001 / P0-06): canonical "
        "asset key = f(org boundary, type, canonical name); same-named assets in different "
        "orgs are DISTINCT identities, never joined",
        "canonical_identity",
    ),
    P12CanonicalMatrixRow(
        "P12-03",
        "Per-asset change/drift ledger over source lineage + EXPLICIT observed-at epochs, "
        "REMOVED ONLY on an explicit TESTED absence (DT-003 / DT-011 / TRUTH-7)",
        "change_drift_ledger",
    ),
    P12CanonicalMatrixRow(
        "P12-04",
        "Finding lineage across sessions (DT-004): states current/remediated/regressed/"
        "retested with PROVING session + observation refs + durable ledger ids, chained "
        "prior_lineage_id, WEAKEST authority accumulation (recurrence never inflates "
        "confidence), untested gaps emit nothing, freshness envelope frozen at derivation",
        "finding_lineage",
    ),
    P12CanonicalMatrixRow(
        "P12-05",
        "Derivation-only feed & persistence invariant (DT-011 / P0-07 / XDOM-014 / "
        "RISK-014): cells persist ONLY as source-referenced derived projections; "
        "source_ledger_digests + verify_derivation_sources; capture time FROZEN at first "
        "derivation; SAME-id changed semantics -> IntegrityConflictError (reserved); NEW "
        "earlier backfills SUPPORTED with established lineage preserved; remediation "
        "grounded strictly in ESTABLISHED findings",
        "derivation_only_feed",
    ),
    P12CanonicalMatrixRow(
        "P12-06",
        "Tenant/ownership scoping + redaction + retention (DT-008/009/010, RISK-014): "
        "owner/tenant gates on BOTH read and write (404-no-oracle / engine fail-closed), "
        "secrets deterministically redacted BEFORE derivation + client-safe projection, "
        "expired evidence evicted with its transitive citing closure (identity anchors "
        "never evicted, durable across restart)",
        "scoping_redaction_retention",
    ),
    P12CanonicalMatrixRow(
        "P12-07",
        "Certification of the correlation + memory layer (doc 07 §2/§4/§5, WAVE-4 §7 "
        "'Certify'): subject DECLARATION separate from issued certification; a CERT record "
        "exists ONLY after canonical validation of demonstrated conformance evidence bound "
        "to the actual implementation revision + approved INDEPENDENT review + operator "
        "sign-off; phase-closure obligations documented (retention may remove newer "
        "dependent records; retained identity anchors carry no content the retention "
        "policy requires deleting)",
        "certification_gate",
    ),
)


def canonical_matrix() -> tuple[P12CanonicalMatrixRow, ...]:
    return PHASE_12_CANONICAL_MATRIX


@dataclass(frozen=True)
class P12DemonstratedEvidence:
    """One demonstrated conformance artifact for a canonical matrix row."""

    verified: bool
    artifact: str
    claim: str


@dataclass(frozen=True)
class P12Assessment:
    """The demonstrated-conformance ASSESSMENT bound to a real implementation revision.

    ``implementation_revision`` must be the actual git revision the evidence was produced
    at. ``implementer`` is the person/system that produced it. ``demonstrated`` maps each
    canonical matrix row's ``evidence_key`` to its :class:`P12DemonstratedEvidence`.
    ``retention_closure`` documents the phase-closure obligations (newer-dependent removal
    + identity-anchor cleanliness) as verified evidence.
    """

    implementation_revision: str
    implementer: str
    phase12_passed: int
    phase12_skipped: int
    phase12_failed: int
    full_suite_passed: int
    full_suite_skipped: int
    full_suite_failed: int
    demo_exit: int
    demonstrated: Mapping[str, P12DemonstratedEvidence]
    retention_closure: Mapping[str, Any]


@dataclass(frozen=True)
class P12Validation:
    """Outcome of the canonical validation of an assessment."""

    valid: bool
    failures: tuple[str, ...] = ()
    covered_rows: tuple[str, ...] = ()

    @property
    def outcome(self) -> str:
        return VALIDATION_VALID if self.valid else VALIDATION_INVALID


@dataclass(frozen=True)
class P12IndependentReview:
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
class Phase12CertificationDossierEntry:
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
class Phase12CertificationRegistry:
    """Append-only durable dossier for issued phase-12 certifications.

    When ``_store_path`` is set the dossier is durable: it loads any existing dossier on
    construction (fresh-process recovery) and atomically persists after every ``add``
    (SR-4). A cert_id is never re-issued (no silent overwrite).
    """

    _entries: dict[str, Phase12CertificationDossierEntry] = field(default_factory=dict)
    _store_path: Optional[Path] = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if self._store_path is not None:
            self._load_from_disk()

    def add(self, entry: Phase12CertificationDossierEntry) -> None:
        if entry.cert_id in self._entries:
            raise CertificationGateError(
                f"duplicate cert_id {entry.cert_id!r} (no silent re-issue)"
            )
        self._entries[entry.cert_id] = entry
        self._persist_to_disk()

    def get(self, cert_id: str) -> Phase12CertificationDossierEntry:
        if cert_id not in self._entries:
            raise CertificationGateError(f"no such phase-12 certification {cert_id!r}")
        return self._entries[cert_id]

    def contains(self, cert_id: str) -> bool:
        return cert_id in self._entries

    def entries(self) -> tuple[Phase12CertificationDossierEntry, ...]:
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


def phase_12_certifications_store_path(base_dir: Optional[Path] = None) -> Path:
    """Canonical durable phase-12 certification-dossier location (next to the ledger)."""
    if base_dir is None:  # pragma: no cover - exercised through concrete dirs
        from config import settings
        base_dir = settings.PATHS["sessions"]
    return Path(base_dir) / "fabric" / _CERTIFICATIONS_FILENAME


def production_registry(base_dir: Optional[Path] = None) -> Phase12CertificationRegistry:
    """The production phase-12 certification dossier: durable by construction."""
    return Phase12CertificationRegistry(
        _store_path=phase_12_certifications_store_path(base_dir)
    )


def current_revision() -> str:
    """The ACTUAL TESTED CODE revision, or ``""`` when git is unavailable.

    Returns the short sha of the last git commit that TOUCHED the phase-12
    implementation + verified test files (:data:`_PHASE_12_REVISION_TRACKED_PATHS`).
    This is deliberately NOT bare ``HEAD``:

    - with uncommitted implementation edits, bare HEAD is the PREVIOUS commit, so it
      misidentifies the code the evidence was produced from;
    - the tracker commit that records this certification advances HEAD WITHOUT touching
      implementation, so a bare-HEAD revision would make a documentation-only change
      look like a change to the certified implementation.

    The CERT BINDING is the invalidation authority (FX-028): it digests the module SOURCE
    + evidence bundle, so a genuine implementation edit (committed OR uncommitted)
    changes the binding while a documentation-only commit does not. ``current_revision()``
    is the identification of the code the evidence was produced at, recorded separately
    from the tracker revision.
    """
    try:
        from aegis.fabric.contained_exec import run_contained
        proc = run_contained(
            ["git", "log", "-1", "--format=%H", "--", *_PHASE_12_REVISION_TRACKED_PATHS],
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


def assessment_digest(assessment: P12Assessment) -> str:
    """Canonical SHA-256 of the full assessment (the demonstrated-conformance evidence).

    The assessment is the evidence bundle: revision + implementer + suite counts + demo
    exit + every matrix-row demonstration + retention-closure documentation. Any change
    to the evidence changes the digest, which changes the CERT subject binding.
    """
    payload = json.dumps(
        {
            "assessment": {
                "implementation_revision": assessment.implementation_revision,
                "implementer": assessment.implementer,
                "phase12_passed": assessment.phase12_passed,
                "phase12_skipped": assessment.phase12_skipped,
                "phase12_failed": assessment.phase12_failed,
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
            "retention_closure": assessment.retention_closure,
        },
        sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def validate_phase_12_assessment(
        assessment: P12Assessment,
        matrix: tuple[P12CanonicalMatrixRow, ...] = PHASE_12_CANONICAL_MATRIX,
        ) -> P12Validation:
    """CANONICAL validation of the assessment against the full P12-01..07 matrix.

    Returns VALID only when (all must hold):
    - the assessment is bound to a real, non-empty implementation revision;
    - the demo exits 0 and neither the phase-12 file nor the full suite has failures
      (and the phase-12 full-suite counts clear the layer's demonstrated-green floors);
    - EVERY canonical matrix row (P12-01..07) is covered by verified conformance evidence;
    - the phase-closure obligations are documented: retention may remove newer dependent
      records, and retained identity anchors contain no content the retention policy
      requires deleting.
    Any unmet obligation is reported as a failure; nothing is written on INVALID.
    """
    failures: list[str] = []
    if not assessment.implementation_revision:
        failures.append(
            "assessment is not bound to an implementation revision (empty revision)"
        )
    demo_exit = assessment.demo_exit if assessment.demo_exit is not None else -1
    phase12_failed = (
        assessment.phase12_failed if assessment.phase12_failed is not None else -1
    )
    full_failed = (
        assessment.full_suite_failed if assessment.full_suite_failed is not None else -1
    )
    phase12_passed = (
        assessment.phase12_passed if assessment.phase12_passed is not None else -1
    )
    full_passed = (
        assessment.full_suite_passed if assessment.full_suite_passed is not None else -1
    )
    if demo_exit != 0:
        failures.append(
            f"demo exit must be 0 for conformance evidence (got {assessment.demo_exit!r})"
        )
    if phase12_failed != 0:
        failures.append(f"phase-12 file reports failures: {phase12_failed}")
    if full_failed != 0:
        failures.append(f"full suite reports failures: {full_failed}")
    if phase12_passed < PHASE_12_TEST_FILE_MIN_PASSED:
        failures.append(
            f"phase-12 green count {phase12_passed} below the "
            f"{PHASE_12_TEST_FILE_MIN_PASSED} layer floor"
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

    closure = assessment.retention_closure or {}
    if not closure.get("newer_dependent_records_removed"):
        failures.append(
            "phase-closure documentation missing: retention may remove NEWER dependent "
            "records (citing closure goes with the expired evidence)"
        )
    if not closure.get("identity_anchors_clean"):
        failures.append(
            "phase-closure documentation missing: retained identity anchors must contain "
            "no content the retention policy requires deleting"
        )

    return P12Validation(
        valid=not failures,
        failures=tuple(failures),
        covered_rows=tuple(covered),
    )


def issue_phase_12_certification(
        registry: Phase12CertificationRegistry,
        ledger: CertificationLedger,
        *,
        cert_id: str,
        assessment: P12Assessment,
        review: P12IndependentReview,
        operator: str,
        reviewer_scope: str = "OP-EXV-OSM",
        now_epoch: Optional[int] = None,
        ) -> CertificationRecord:
    """The ONLY path that issues a CERT for the phase-12 correlation + memory layer.

    Fails closed (raises and writes NOTHING — no ledger record, no dossier entry) unless:
    1. canonical validation of the assessment passes (validated against P12-01..07);
    2. the independent review is APPROVED and re-derived the claims from artifacts;
    3. the reviewer is genuinely independent of the implementer (not the same identity);
    4. an accountable OPERATOR signs off; and
    5. the cert_id is not already issued (no silent re-issue, no silent overwrite).

    On success it (a) binds the CERT record to the evidence-bundle digest
    (``asset_memory_certification_binding(assessment_digest)``) and appends the
    CERTIFIED record to the append-only certification ledger, and (b) records the
    governance dossier (reviewer + operator + revision + validation outcome) in the
    durable registry. The binding is CONTENT-based (module source + evidence bundle):
    a changed implementation source or a changed evidence bundle changes it ->
    ``revalidate`` -> INVALIDATED (FX-028); a documentation-only change does not.
    The reviewer/operator are GOVERNANCE inputs supplied by the caller (the gate
    verifies reviewer != implementer and operator non-empty, but cannot authenticate
    their independence/authority) — certification using fixture identities is
    demonstration-only and must be labelled as such.
    """
    validation = validate_phase_12_assessment(assessment)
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
    binding = _asset_memory.asset_memory_certification_binding(digest)
    record = CertificationRecord(
        cert_id=cert_id,
        subject=binding,
        status=CERTIFICATION_CERTIFIED,
    )

    if registry.contains(cert_id):
        raise CertificationGateError(f"cert_id {cert_id!r} already issued")
    ledger.add(record)
    registry.add(Phase12CertificationDossierEntry(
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


def revalidate_phase_12_certification(
        record: CertificationRecord,
        *,
        evidence_bundle_digest: Optional[str] = None,
        ) -> str:
    """Compare an issued CERT record against the CURRENT binding (FX-028).

    ``evidence_bundle_digest`` defaults to the evidence the record was issued with
    (still CERTIFIED); passing a CHANGED digest (another revision's evidence, or a
    changed implementation) returns INVALIDATED — the binding changed, so the old claim
    does not silently survive.
    """
    binding = _asset_memory.asset_memory_certification_binding(evidence_bundle_digest)
    return revalidate(record, binding)


def phase_12_certification_pair(
        base_dir: Optional[Path] = None,
        ) -> tuple[Phase12CertificationRegistry, CertificationLedger]:
    """Durable (registry, ledger) pair for the production data directory."""
    return (
        production_registry(base_dir),
        CertificationLedger(_store_path=_ledger_path(base_dir)),
    )


def _ledger_path(base_dir: Optional[Path]) -> Path:
    if base_dir is None:  # pragma: no cover
        from config import settings
        base_dir = settings.PATHS["sessions"]
    return Path(base_dir) / "fabric" / "certifications.json"


def _deserialize_dossier(data: dict[str, Any]) -> Phase12CertificationDossierEntry:
    return Phase12CertificationDossierEntry(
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