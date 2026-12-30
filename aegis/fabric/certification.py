"""Certification subject binding, invalidation, and revocation (slice 02I).

FX-028 (F-29): certification is INVALIDATED/REVOKED when any certification
subject binding field changes — the semantic-contract components (Action
Profile / truth-ceiling digests, capability contract schema version, adapter
implementation digest, normalizer schema version) even when identity versions
are unchanged, and provider/adapter version changes (re-binding).

FX-029 (F-30): an UNKNOWN_VERSION provider never inherits certification;
certification only binds to a known, verifiable version class.

Revocation is append-only (CERT-REVOKE); prior evidence stays readable
(doc 07 §5-6). Invalidation returns a NEW status — the original record is
frozen and never mutated.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from aegis.fabric.providers import (
    VERSION_INCOMPATIBLE,
    VERSION_SUPPORTED,
    VERSION_SUPPORTED_WITH_WARNINGS,
    VERSION_UNKNOWN,
)

CERTIFICATION_CERTIFIED = "CERTIFIED"
CERTIFICATION_INVALIDATED = "INVALIDATED"
CERTIFICATION_REVOKED = "REVOKED"
CERTIFICATION_UNBOUND = "UNBOUND"

CERTIFICATION_STATUSES = frozenset({
    CERTIFICATION_CERTIFIED,
    CERTIFICATION_INVALIDATED,
    CERTIFICATION_REVOKED,
    CERTIFICATION_UNBOUND,
})

# Binding fields that must never silently drift (FX-028). Identity versions
# are distinct from semantic-contract components on purpose: the contract
# digest fields invalidate even when provider/adapter versions are unchanged.
SEMANTIC_CONTRACT_FIELDS = (
    "operation_contract_digest",
    "action_profile_digest",
    "truth_ceiling_digest",
    "capability_contract_schema_version",
    "adapter_implementation_digest",
    "normalizer_schema_version",
)

IDENTITY_BINDING_FIELDS = (
    "capability_id",
    "provider_id",
    "provider_version",
    "adapter_id",
    "adapter_version",
)

ALL_BINDING_FIELDS = SEMANTIC_CONTRACT_FIELDS + IDENTITY_BINDING_FIELDS


class CertificationError(Exception):
    """Certification binding/ledger error (FX-028/029)."""


class UnknownVersionCannotInheritCert(CertificationError):
    """UNKNOWN_VERSION provider never inherits certification (FX-029)."""


@dataclass(frozen=True)
class CertificationSubject:
    """The frozen certification subject that a CERT record binds to (doc 07 §5).

    `operation_contract_digest` covers the Action Profile / truth-ceiling
    digest; semantic-contract fields are enumerated separately so a change is
    detectable WITHOUT an identity-version change (FX-028).
    """

    capability_id: str
    provider_id: str
    provider_version: str
    adapter_id: str
    adapter_version: str
    operation_contract_digest: str
    action_profile_digest: str = ""
    truth_ceiling_digest: str = ""
    capability_contract_schema_version: str = "1.0.0"
    adapter_implementation_digest: Optional[str] = None
    normalizer_schema_version: Optional[str] = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "capability_id": self.capability_id,
            "provider_id": self.provider_id,
            "provider_version": self.provider_version,
            "adapter_id": self.adapter_id,
            "adapter_version": self.adapter_version,
            "operation_contract_digest": self.operation_contract_digest,
            "action_profile_digest": self.action_profile_digest,
            "truth_ceiling_digest": self.truth_ceiling_digest,
            "capability_contract_schema_version":
                self.capability_contract_schema_version,
            "adapter_implementation_digest":
                self.adapter_implementation_digest,
            "normalizer_schema_version": self.normalizer_schema_version,
        }

    def digest(self) -> str:
        """Canonical SHA-256 over the full frozen subject (FX-028)."""
        payload = json.dumps(self.as_dict(), sort_keys=True,
                             separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    def binding_field(self, key: str) -> Any:
        if key == "operation_contract_digest":
            return self.operation_contract_digest
        return self.as_dict()[key]


@dataclass(frozen=True)
class CertificationRecord:
    """A frozen certification record bound to a subject (FX-028).

    The record itself is never mutated; a changed subject yields an
    INVALIDATED re-certification state, and revocation is append-only.
    """

    cert_id: str
    subject: CertificationSubject
    status: str = CERTIFICATION_CERTIFIED

    def __post_init__(self) -> None:
        if self.status not in CERTIFICATION_STATUSES:
            raise CertificationError(f"unknown status {self.status!r}")


@dataclass(frozen=True)
class RevocationEntry:
    """Append-only CERT-REVOKE entry (doc 07 §6, FX-028)."""

    revoke_id: str
    cert_id: str
    reason: str
    prior_subject_digest: str


@dataclass
class CertificationLedger:
    """Append-only certification ledger with immutable records.

    When ``_store_path`` is set the ledger is durable: it loads any existing
    ledger on construction (fresh-process recovery) and atomically persists
    after every ``add``/``revoke`` (SR-4). Revocation stays append-only; a
    prior CERT record and its subject digest are never mutated or removed.
    """

    _records: dict[str, CertificationRecord] = field(default_factory=dict)
    _revocations: list[RevocationEntry] = field(default_factory=list)
    _store_path: Optional[Path] = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if self._store_path is not None:
            self._load_from_disk()

    def add(self, record: CertificationRecord) -> None:
        if record.cert_id in self._records:
            raise CertificationError(
                f"duplicate cert_id {record.cert_id!r} (no silent overwrite)"
            )
        self._records[record.cert_id] = record
        self._persist_to_disk()

    def get(self, cert_id: str) -> CertificationRecord:
        if cert_id not in self._records:
            raise CertificationError(f"no such cert {cert_id!r}")
        return self._records[cert_id]

    def revoke(self, cert_id: str, revoke_id: str, reason: str) -> str:
        """Append a CERT-REVOKE; the prior record stays readable (FX-028)."""
        record = self.get(cert_id)
        if any(e.revoke_id == revoke_id for e in self._revocations):
            raise CertificationError(f"duplicate revoke_id {revoke_id!r}")
        self._revocations.append(RevocationEntry(
            revoke_id=revoke_id,
            cert_id=cert_id,
            reason=reason,
            prior_subject_digest=record.subject.digest(),
        ))
        self._persist_to_disk()
        return CERTIFICATION_REVOKED

    def revocations_for(self, cert_id: str) -> tuple[RevocationEntry, ...]:
        return tuple(e for e in self._revocations if e.cert_id == cert_id)

    def is_revoked(self, cert_id: str) -> bool:
        return any(e.cert_id == cert_id for e in self._revocations)

    def _load_from_disk(self) -> None:
        """Load records and revocations from disk (fresh-process recovery).

        A missing or corrupt file is treated as an empty ledger (start fresh).
        """
        if self._store_path is None or not self._store_path.exists():
            return
        try:
            with open(self._store_path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (json.JSONDecodeError, OSError):
            return
        for cert_id, rec_data in data.get("records", {}).items():
            self._records[cert_id] = _deserialize_cert_record(rec_data)
        for rev_data in data.get("revocations", ()):
            self._revocations.append(_deserialize_revocation(rev_data))

    def _persist_to_disk(self) -> None:
        """Atomically persist the full ledger state (SR-4)."""
        if self._store_path is None:
            return
        payload = {
            "records": {
                cert_id: _serialize_cert_record(rec)
                for cert_id, rec in self._records.items()
            },
            "revocations": [
                _serialize_revocation(rev) for rev in self._revocations
            ],
        }
        _atomic_write_json(self._store_path, payload)


def ledger_store_path(base_dir: Optional[Path] = None) -> Path:
    """Canonical durable certification-ledger location (SR-2 relocatable).

    The ledger lives in the same ``sessions/fabric`` data directory as the
    durable record store so an application restart reloads the same history.
    """
    if base_dir is None:  # pragma: no cover - exercised through concrete dirs
        from config import settings
        base_dir = settings.PATHS["sessions"]
    return Path(base_dir) / "fabric" / "certifications.json"


def production_ledger(base_dir: Optional[Path] = None) -> CertificationLedger:
    """The production certification ledger: durable by construction.

    Application writes through this seam (``add``/``revoke``) are persisted
    atomically and survive process restart. The persistent location is supplied
    deterministically here rather than left to each caller to remember, so an
    optional ``store_path`` in isolation is not the app's write path.
    """
    return CertificationLedger(_store_path=ledger_store_path(base_dir))


def revalidate(record: CertificationRecord,
               current_subject: CertificationSubject) -> str:
    """Compare a CERT record against the current subject binding (FX-028).

    Returns CERTIFIED when every binding field is identical; otherwise
    INVALIDATED — even when the change is only in a semantic-contract digest
    and identity versions are untouched. The record itself is never changed.
    """
    bound = record.subject
    changed = [
        field_name
        for field_name in ALL_BINDING_FIELDS
        if bound.binding_field(field_name) != current_subject.binding_field(field_name)
    ]
    if changed:
        return CERTIFICATION_INVALIDATED
    return CERTIFICATION_CERTIFIED


def cert_status_for_version_class(version_class: str, status: str) -> str:
    """UNKNOWN_VERSION never inherits certification (FX-029).

    A certified record protects the KNOWN version pin only. A resolution that
    lands on UNKNOWN_VERSION (or INCOMPATIBLE) cannot carry the cert with it.
    """
    if version_class == VERSION_UNKNOWN:
        raise UnknownVersionCannotInheritCert(
            "UNKNOWN_VERSION provider never inherits certification (FX-029)"
        )
    if version_class == VERSION_INCOMPATIBLE:
        raise CertificationError(
            "INCOMPATIBLE provider version cannot inherit certification"
        )
    return status


def certification_inherited(record: CertificationRecord,
                            version_class: str) -> bool:
    """Whether a resolution of `version_class` inherits this cert (FX-029)."""
    if version_class in frozenset({VERSION_SUPPORTED,
                                   VERSION_SUPPORTED_WITH_WARNINGS}):
        return record.status == CERTIFICATION_CERTIFIED
    return False


# ---------------------------------------------------------------------------
# Ledger serialization (SR-4 durable append-only)
# ---------------------------------------------------------------------------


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


def _serialize_cert_record(record: CertificationRecord) -> dict:
    """Serialize a frozen CertificationRecord to a JSON-compatible dict."""
    return {
        "cert_id": record.cert_id,
        "subject": record.subject.as_dict(),
        "status": record.status,
    }


def _deserialize_cert_record(data: dict) -> CertificationRecord:
    """Deserialize a dict back into a CertificationRecord."""
    subject_data = data["subject"]
    subject = CertificationSubject(
        capability_id=subject_data["capability_id"],
        provider_id=subject_data["provider_id"],
        provider_version=subject_data["provider_version"],
        adapter_id=subject_data["adapter_id"],
        adapter_version=subject_data["adapter_version"],
        operation_contract_digest=subject_data["operation_contract_digest"],
        action_profile_digest=subject_data.get("action_profile_digest", ""),
        truth_ceiling_digest=subject_data.get("truth_ceiling_digest", ""),
        capability_contract_schema_version=subject_data.get(
            "capability_contract_schema_version", "1.0.0"
        ),
        adapter_implementation_digest=subject_data.get(
            "adapter_implementation_digest"
        ),
        normalizer_schema_version=subject_data.get("normalizer_schema_version"),
    )
    return CertificationRecord(
        cert_id=data["cert_id"],
        subject=subject,
        status=data.get("status", CERTIFICATION_CERTIFIED),
    )


def _serialize_revocation(entry: RevocationEntry) -> dict:
    """Serialize a RevocationEntry to a JSON-compatible dict."""
    return {
        "revoke_id": entry.revoke_id,
        "cert_id": entry.cert_id,
        "reason": entry.reason,
        "prior_subject_digest": entry.prior_subject_digest,
    }


def _deserialize_revocation(data: dict) -> RevocationEntry:
    """Deserialize a dict back into a RevocationEntry."""
    return RevocationEntry(
        revoke_id=data["revoke_id"],
        cert_id=data["cert_id"],
        reason=data["reason"],
        prior_subject_digest=data["prior_subject_digest"],
    )