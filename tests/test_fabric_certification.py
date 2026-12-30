"""Tests for aegis.fabric.certification (02I slice).

FX-028: certification INVALIDATED/REVOKED when the semantic-contract subject
changes (digests, schema versions, implementation/normalizer digests) without
necessarily changing identity versions; provider/adapter version change also
re-binds; revocation is append-only.

FX-029: an UNKNOWN_VERSION provider never inherits certification.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from aegis.fabric.certification import (
    CERTIFICATION_CERTIFIED,
    CERTIFICATION_INVALIDATED,
    CERTIFICATION_REVOKED,
    CertificationError,
    CertificationLedger,
    CertificationRecord,
    CertificationSubject,
    UnknownVersionCannotInheritCert,
    cert_status_for_version_class,
    certification_inherited,
    ledger_store_path,
    production_ledger,
    revalidate,
)
from aegis.fabric.providers import (
    VERSION_INCOMPATIBLE,
    VERSION_SUPPORTED,
    VERSION_SUPPORTED_WITH_WARNINGS,
    VERSION_UNKNOWN,
)


def subject(**overrides) -> CertificationSubject:
    base = dict(
        capability_id="CAP-WEB-XSS",
        provider_id="PROV-WEB-ENGINE",
        provider_version="2.1.0",
        adapter_id="ADP-WEB-HTTPX",
        adapter_version="1.0.0",
        operation_contract_digest="op-digest-a",
        action_profile_digest="ap-digest-a",
        truth_ceiling_digest="tc-digest-a",
        capability_contract_schema_version="3.0.0",
        adapter_implementation_digest="impl-digest-a",
        normalizer_schema_version="1.0.0",
    )
    base.update(overrides)
    return CertificationSubject(**base)


def record() -> CertificationRecord:
    return CertificationRecord(cert_id="CERT-0001", subject=subject())


class TestFX028SemanticContractInvalidation:
    """Certification subject binding drift → INVALIDATED (F-29)."""

    def test_identical_subject_stays_certified(self) -> None:
        assert revalidate(record(), subject()) == CERTIFICATION_CERTIFIED

    def test_action_profile_digest_change_invalidates(self) -> None:
        changed = subject(action_profile_digest="ap-digest-b")
        assert revalidate(record(), changed) == CERTIFICATION_INVALIDATED

    def test_truth_ceiling_digest_change_invalidates(self) -> None:
        changed = subject(truth_ceiling_digest="tc-digest-b")
        assert revalidate(record(), changed) == CERTIFICATION_INVALIDATED

    def test_operation_contract_digest_change_invalidates(self) -> None:
        changed = subject(operation_contract_digest="op-digest-b")
        assert revalidate(record(), changed) == CERTIFICATION_INVALIDATED

    def test_capability_schema_version_change_invalidates(self) -> None:
        changed = subject(capability_contract_schema_version="3.1.0")
        assert revalidate(record(), changed) == CERTIFICATION_INVALIDATED

    def test_adapter_implementation_digest_change_invalidates(self) -> None:
        changed = subject(adapter_implementation_digest="impl-digest-b")
        assert revalidate(record(), changed) == CERTIFICATION_INVALIDATED

    def test_normalizer_schema_change_invalidates(self) -> None:
        changed = subject(normalizer_schema_version="1.1.0")
        assert revalidate(record(), changed) == CERTIFICATION_INVALIDATED

    def test_provider_version_change_rebinds(self) -> None:
        changed = subject(provider_version="2.2.0")
        assert revalidate(record(), changed) == CERTIFICATION_INVALIDATED

    def test_adapter_version_change_rebinds(self) -> None:
        changed = subject(adapter_version="1.1.0")
        assert revalidate(record(), changed) == CERTIFICATION_INVALIDATED

    def test_invalidated_record_never_mutated(self) -> None:
        original = record()
        assert original.status == CERTIFICATION_CERTIFIED
        changed = subject(normalizer_schema_version="9.0.0")
        assert revalidate(original, changed) == CERTIFICATION_INVALIDATED
        assert original.status == CERTIFICATION_CERTIFIED
        assert original.subject.digest() == subject().digest()


class TestFX028RevocationAppendOnly:
    """CERT-REVOKE is append-only; prior evidence stays readable."""

    def test_revoke_appends_and_keeps_record(self) -> None:
        ledger = CertificationLedger()
        ledger.add(record())
        ledger.revoke("CERT-0001", "REV-1", "material binding change")
        assert ledger.is_revoked("CERT-0001") is True
        assert ledger.get("CERT-0001").subject.digest() == subject().digest()

    def test_no_duplicate_revocations(self) -> None:
        ledger = CertificationLedger()
        ledger.add(record())
        ledger.revoke("CERT-0001", "REV-1", "reason-a")
        with pytest.raises(CertificationError):
            ledger.revoke("CERT-0001", "REV-1", "reason-b")

    def test_no_duplicate_revoke_ids_across_records(self) -> None:
        ledger = CertificationLedger()
        ledger.add(record())
        other = CertificationRecord(cert_id="CERT-0002",
                                    subject=subject(provider_version="2.2.0"))
        ledger.add(other)
        ledger.revoke("CERT-0001", "REV-1", "reason-a")
        with pytest.raises(CertificationError):
            ledger.revoke("CERT-0002", "REV-1", "reason-a")

    def test_revocations_audit_trail(self) -> None:
        ledger = CertificationLedger()
        ledger.add(record())
        ledger.revoke("CERT-0001", "REV-1", "formal revocation")
        entries = ledger.revocations_for("CERT-0001")
        assert len(entries) == 1
        assert entries[0].prior_subject_digest == subject().digest()

    def test_ledger_rejects_silent_overwrite(self) -> None:
        ledger = CertificationLedger()
        ledger.add(record())
        with pytest.raises(CertificationError):
            ledger.add(record())


class TestFX029UnknownVersionNeverInherits:
    """UNKNOWN_VERSION provider never inherits certification (F-30)."""

    def test_unknown_version_refused(self) -> None:
        with pytest.raises(UnknownVersionCannotInheritCert):
            cert_status_for_version_class(
                VERSION_UNKNOWN, CERTIFICATION_CERTIFIED,
            )

    def test_incompatible_version_refused(self) -> None:
        with pytest.raises(CertificationError):
            cert_status_for_version_class(
                VERSION_INCOMPATIBLE, CERTIFICATION_CERTIFIED,
            )

    def test_supported_version_inherits(self) -> None:
        status = cert_status_for_version_class(
            VERSION_SUPPORTED, CERTIFICATION_CERTIFIED,
        )
        assert status == CERTIFICATION_CERTIFIED

    def test_supported_with_warnings_inherits(self) -> None:
        status = cert_status_for_version_class(
            VERSION_SUPPORTED_WITH_WARNINGS, CERTIFICATION_CERTIFIED,
        )
        assert status == CERTIFICATION_CERTIFIED

    def test_unknown_version_never_inherited_bool(self) -> None:
        rec = record()
        assert certification_inherited(rec, VERSION_UNKNOWN) is False
        assert certification_inherited(rec, VERSION_SUPPORTED) is True

    def test_invalidated_cert_not_inherited(self) -> None:
        changed = subject(normalizer_schema_version="9.0.0")
        rec = CertificationRecord(
            cert_id="CERT-0001", subject=subject(),
            status=revalidate(record(), changed),
        )
        assert certification_inherited(rec, VERSION_SUPPORTED) is False


class TestSR4DurableLedger:
    """A ledger at a store_path survives process boundaries atomically."""

    def test_durable_round_trip_reload(self, tmp_path) -> None:
        path = tmp_path / "ledger.json"
        ledger = CertificationLedger(_store_path=path)
        ledger.add(record())
        ledger.revoke("CERT-0001", "REV-1", "material binding change")

        fresh = CertificationLedger(_store_path=path)
        assert fresh.get("CERT-0001").cert_id == "CERT-0001"
        assert fresh.get("CERT-0001").status == CERTIFICATION_CERTIFIED
        assert fresh.get("CERT-0001").subject.digest() == subject().digest()
        assert fresh.is_revoked("CERT-0001") is True
        entries = fresh.revocations_for("CERT-0001")
        assert len(entries) == 1
        assert entries[0].prior_subject_digest == subject().digest()

    def test_missing_file_starts_empty(self, tmp_path) -> None:
        path = tmp_path / "missing.json"
        ledger = CertificationLedger(_store_path=path)
        assert not ledger.is_revoked("CERT-0001")
        with pytest.raises(CertificationError):
            ledger.get("CERT-0001")

    def test_corrupt_file_starts_empty(self, tmp_path) -> None:
        path = tmp_path / "ledger.json"
        path.write_text("{oops", encoding="utf-8")
        ledger = CertificationLedger(_store_path=path)
        assert not ledger.is_revoked("CERT-0001")

    def test_default_ledger_remains_in_memory(self) -> None:
        ledger = CertificationLedger()
        ledger.add(record())
        assert ledger.get("CERT-0001").cert_id == "CERT-0001"


_LEDGER_FRESH_PROCESS_SCRIPT = r"""
import sys
from pathlib import Path

# The recovery reader imports ONLY certification; no engine/conduit modules.
from aegis.fabric.certification import (
    CERTIFICATION_REVOKED,
    CertificationError,
    CertificationRecord,
    CertificationSubject,
    ledger_store_path,
    production_ledger,
)

base = Path(sys.argv[1])
ledger = production_ledger(base)
# Prior history survived the restart: cert + append-only revocation intact.
rec = ledger.get("CERT-0001")
assert rec.status == "CERTIFIED", rec.status
assert rec.subject.digest() == sys.argv[2], "subject digest drifted"
assert ledger.is_revoked("CERT-0001") is True
entries = ledger.revocations_for("CERT-0001")
assert len(entries) == 1 and entries[0].prior_subject_digest == sys.argv[2]

# New app writes through the production seam persist too (no producer import).
subject = CertificationSubject(
    capability_id="CAP-RISK-RANK",
    provider_id="PROV-EXV-RISKRANK",
    provider_version="1.0.0",
    adapter_id="ADP-RISK-RANK",
    adapter_version="1.0.0",
    operation_contract_digest="op-digest-a",
    action_profile_digest="ap-digest-a",
    truth_ceiling_digest="tc-digest-a",
)
other = CertificationRecord(cert_id="CERT-CHILD-1", subject=subject)
ledger.add(other)
assert ledger.get(other.cert_id).status == "CERTIFIED"

# A second fresh load sees the appended record (replay preserves history).
again = production_ledger(base)
assert again.get("CERT-0001") is not None
assert again.get(other.cert_id) is not None
assert again.is_revoked("CERT-0001") is True
print("LEDGER-FRESH-PROCESS-OK")
"""


class TestSR4ProductionLedger:
    """The production certification lease is durable by construction.

    ``production_ledger`` supplies the persistent location deterministically;
    a fresh interpreter re-opens the same history without re-running the engine
    that produced the records.
    """

    def _run_fresh_ledger_process(
            self, base: Path, subject_digest: str
    ) -> subprocess.CompletedProcess:
        root = Path(__file__).resolve().parents[1]
        env = dict(os.environ)
        env["PYTHONPATH"] = os.pathsep.join(
            [str(root), env.get("PYTHONPATH", "")]
        )
        return subprocess.run(
            [sys.executable, "-c", _LEDGER_FRESH_PROCESS_SCRIPT,
             str(base), subject_digest],
            cwd=str(root),
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )

    def test_production_ledger_writes_survive_restart(self, tmp_path) -> None:
        base = tmp_path / "sessions"
        assert ledger_store_path(base) == base / "fabric" / "certifications.json"

        ledger = production_ledger(base)
        ledger.add(record())
        ledger.revoke("CERT-0001", "REV-P1", "material binding change")

        proc = self._run_fresh_ledger_process(base, subject().digest())
        assert proc.returncode == 0, (
            f"fresh ledger process failed\n"
            f"stdout={proc.stdout}\nstderr={proc.stderr}"
        )
        assert "LEDGER-FRESH-PROCESS-OK" in proc.stdout

        # The appended write from the child is visible on the parent's disk.
        reopened = production_ledger(base)
        assert reopened.get("CERT-0001").cert_id == "CERT-0001"
        assert reopened.is_revoked("CERT-0001") is True