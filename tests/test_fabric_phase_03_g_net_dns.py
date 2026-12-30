"""Tests for P3-06 CAP-NET-EXPOSE / OP-NET-DNS-RECORDS (dnsx DNS-posture read).

Covers the slice acceptance pattern: registered contract + certification subject,
provider version extraction + availability, JSONL report adapter, fail-closed
scope, SPF/DMARC posture assessment with DKIM explicitly unassessed, positive
record normalization, and honest COULD_NOT_TEST coverage on every failure path.
The provider is faked, so the suite has no external-binary dependency; a guarded
real-provider path is included for environments where dnsx is installed.
"""
from __future__ import annotations

import json
import types
from typing import Optional

import pytest

from aegis.fabric.records import (
    CLASS_COVERAGE_FACT,
    CLASS_TARGET_OBSERVATION,
    KIND_COULD_NOT_TEST,
    KIND_POSITIVE,
    EvidenceStore,
    RecordStore,
)
from aegis.fabric.registry import validate_capability
from aegis.fabric import net_dns
from config import settings

FAKE_EXE = "C:/fake/dnsx.exe"


def _fake_provider(monkeypatch, *, stdout: str = "", launched: Optional[list] = None):
    class _FakeSubprocess:
        @staticmethod
        def run(argv, **kwargs):
            if launched is not None:
                launched.append(list(argv))
            if launched is not None:
                launched.append(kwargs.get("input"))
            return types.SimpleNamespace(
                returncode=0, stdout=stdout.encode("utf-8"), stderr=b"")

    monkeypatch.setattr(net_dns, "subprocess", _FakeSubprocess)
    monkeypatch.setattr(net_dns, "resolve_dnsx", lambda exe=None: FAKE_EXE)
    monkeypatch.setattr(net_dns, "dnsx_availability",
                        lambda exe=None: ("AVAILABLE", "1.2.1"))


def _run(domain="example.com", store=None, evidence=None, *, roots=None, **kw):
    return net_dns.read_dns_records(
        domain,
        session_ref="session:p3-06",
        execution_ref="exec:p3-06",
        execution_attempt_id="at:p3-06",
        in_scope_roots=roots if roots is not None else (domain,),
        record_store=store,
        evidence_store=evidence,
        **kw,
    )


_APEX = {"host": "example.com", "a": ["93.184.216.34"],
         "ns": ["a.iana-servers.net", "b.iana-servers.net"],
         "mx": ["0 mail.example.com"],
         "txt": ["v=spf1 include:_spf.example.com -all", "google-site-verification=x"]}
_DMARC = {"host": "_dmarc.example.com",
          "txt": ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"]}


def _jsonl(*objects) -> str:
    return "\n".join(json.dumps(o) for o in objects) + "\n"


# ---------------------------------------------------------------------------
# 1. Identity, posture, contract, certification subject
# ---------------------------------------------------------------------------

class TestIdentityAndContract:
    def test_ids(self):
        assert net_dns.CAPABILITY_ID == "CAP-NET-EXPOSE"
        assert net_dns.OPERATION_ID == "OP-NET-DNS-RECORDS"
        assert net_dns.PROVIDER_ID == "PROV-AS-DNSX"
        assert net_dns.ADAPTER_ID == "ADP-NET-DNSX"
        assert net_dns.DOMAIN == "NET"

    def test_provider_identity(self):
        ident = net_dns.provider_identity()
        assert ident.provider_id == net_dns.PROVIDER_ID
        assert ident.supported_operations == frozenset({net_dns.OPERATION_ID})
        assert net_dns.CAPABILITY_ID in ident.capability_bindings
        assert ident.provider_type == "SUBPROCESS"

    def test_license_posture_honest(self):
        posture = net_dns.dnsx_license_posture()
        assert posture.distribution_mode == "USER_INSTALLED"
        assert posture.bundling_allowed is False
        assert posture.bundling_approval_state == "LEGAL_REVIEW_REQUIRED"
        assert posture.license_id == "MIT"
        assert net_dns.bundling_gate_passes() is True

    def test_contract_validates_and_answers(self):
        contract = net_dns.net_expose_capability_contract()
        assert validate_capability(contract) == []
        assert set(contract.answers_sq) == {"SQ-EHA-001", "SQ-NET-012"}
        assert "SQ-EHA-002" not in contract.answers_sq
        op = contract.operations[0]
        assert op.action_profile.authorization_requirement == "A1"
        assert op.action_profile.execution_privilege == "NETWORK_ONLY"
        assert op.egress_policy == "EGRESS"

    def test_subject_and_int_record_unbound(self):
        subject = net_dns.net_expose_certification_subject()
        assert subject.capability_id == net_dns.CAPABILITY_ID
        assert subject.provider_id == net_dns.PROVIDER_ID
        assert subject.provider_version == net_dns.PROVIDER_VERSION_UNRESOLVED
        assert subject.operation_contract_digest
        record = net_dns.net_expose_int_record("cert:p3-06")
        assert record.status == "UNBOUND"

    def test_settings_path_has_dnsx(self):
        assert "dnsx" in settings.PATHS


# ---------------------------------------------------------------------------
# 2. Version extraction + availability
# ---------------------------------------------------------------------------

class TestVersionAndAvailability:
    def test_extract_dnsx_version_variants(self):
        assert settings.extract_dnsx_version("dnsx version 1.2.1\n", "") == "1.2.1"
        assert settings.extract_dnsx_version(
            b"", b"\x1b[32mdnsx version: 1.1.0\x1b[0m") == "1.1.0"
        assert settings.extract_dnsx_version("no version", "") is None

    def test_availability_unavailable_when_absent(self, monkeypatch):
        monkeypatch.setattr(net_dns, "resolve_dnsx", lambda exe=None: None)
        assert net_dns.dnsx_availability() == ("UNAVAILABLE", None)


# ---------------------------------------------------------------------------
# 3. Adapter + scope
# ---------------------------------------------------------------------------

class TestAdapterAndScope:
    def test_parse_jsonl_merges_and_skips_junk(self):
        text = "[INF] warning\n" + _jsonl(_APEX, _DMARC)
        parsed = net_dns.parse_dnsx_jsonl(text)
        assert parsed["example.com"]["a"] == ["93.184.216.34"]
        assert "_dmarc.example.com" in parsed

    def test_parse_jsonl_empty_raises(self):
        with pytest.raises(net_dns.DnsxReportError):
            net_dns.parse_dnsx_jsonl("")
        with pytest.raises(net_dns.DnsxReportError):
            net_dns.parse_dnsx_jsonl("[INF] only diagnostics\n")

    def test_normalize_domain_rejects_wildcard(self):
        assert net_dns.normalize_domain("Example.COM.") == "example.com"
        with pytest.raises(net_dns.NetDnsError):
            net_dns.normalize_domain("*.example.com")

    def test_scope(self):
        assert net_dns.authorize_domain("a.example.com", ("example.com",)) == \
            (True, "example.com")
        assert net_dns.authorize_domain("evil.test", ("example.com",)) == \
            (False, None)


# ---------------------------------------------------------------------------
# 4. SPF/DMARC posture assessment (DKIM unassessed)
# ---------------------------------------------------------------------------

class TestMailPosture:
    def test_full_posture_present(self):
        posture = net_dns.assess_mail_posture("example.com", _APEX, _DMARC)
        assert posture["spf_present"] is True
        assert posture["spf_all_qualifier"] == "-all"
        assert posture["spf_weak"] is False
        assert posture["dmarc_present"] is True
        assert posture["dmarc_policy"] == "reject"
        assert posture["mail_posture_gaps"] == ()

    def test_missing_spf_and_dmarc_are_gaps_not_errors(self):
        posture = net_dns.assess_mail_posture("example.com", {}, {})
        assert posture["spf_present"] is False
        assert posture["dmarc_present"] is False
        assert set(posture["mail_posture_gaps"]) == {"SPF_MISSING", "DMARC_MISSING"}

    def test_permissive_spf_and_dmarc_none_flagged(self):
        apex = {"host": "example.com", "txt": ["v=spf1 +all"]}
        dmarc = {"host": "_dmarc.example.com", "txt": ["v=DMARC1; p=none"]}
        posture = net_dns.assess_mail_posture("example.com", apex, dmarc)
        assert posture["spf_weak"] is True
        assert posture["dmarc_weak"] is True
        assert set(posture["mail_posture_gaps"]) == {"SPF_PERMISSIVE",
                                                     "DMARC_POLICY_NONE"}

    def test_dkim_never_reported_missing(self):
        posture = net_dns.assess_mail_posture("example.com", {}, {})
        assert posture["dkim_assessment"] == net_dns.DKIM_NOT_ASSESSED
        assert posture["dkim_present"] is None


# ---------------------------------------------------------------------------
# 5. Engine: positive normalization + honest failure paths
# ---------------------------------------------------------------------------

class TestEngine:
    def test_positive_posture_record(self, monkeypatch):
        launched: list = []
        _fake_provider(monkeypatch, stdout=_jsonl(_APEX, _DMARC),
                       launched=launched)
        store = RecordStore(session_ref="session:p3-06",
                            process_boot_id="boot:p3-06")
        evidence = EvidenceStore()
        outcome = _run(store=store, evidence=evidence)

        assert outcome.terminal_state == "COMPLETED"
        assert outcome.completion_extent == "FULL"
        assert outcome.provider_interacted_with_target is True
        assert outcome.provider_version == "1.2.1"
        (record,) = outcome.records
        assert record.record_class == CLASS_TARGET_OBSERVATION
        assert record.record_kind == KIND_POSITIVE
        payload = record.semantic_payload
        assert payload["record_type"] == "NET_DNS_POSTURE"
        assert payload["spf_present"] is True
        assert payload["dmarc_policy"] == "reject"
        assert payload["dkim_assessment"] == net_dns.DKIM_NOT_ASSESSED
        assert payload["mx"] == ("0 mail.example.com",)
        assert "sq_eha_002_deferred" in payload
        assert store.get(record.observation_id) is not None
        assert outcome.evidence_ref and record.evidence_refs == (outcome.evidence_ref,)

        # Both the apex and the _dmarc host were queried through stdin.
        assert launched[1] and b"example.com" in launched[1]
        assert b"_dmarc.example.com" in launched[1]

    def test_out_of_scope_is_denied(self, monkeypatch):
        _fake_provider(monkeypatch, stdout=_jsonl(_APEX))
        outcome = _run(roots=("other.example",))
        assert outcome.terminal_state == "DENIED"
        assert outcome.completion_extent == "NONE"
        assert outcome.provider_started is False
        (record,) = outcome.records
        assert record.record_class == CLASS_COVERAGE_FACT
        assert record.semantic_payload["reason"] == "out-of-scope"

    def test_provider_unavailable(self, monkeypatch):
        monkeypatch.setattr(net_dns, "dnsx_availability",
                            lambda exe=None: ("UNAVAILABLE", None))
        outcome = _run()
        assert outcome.terminal_state == "UNAVAILABLE"
        assert outcome.provider_started is False
        assert outcome.records[0].semantic_payload["reason"] == \
            "provider-unavailable"

    def test_subprocess_error(self, monkeypatch):
        class _Boom:
            TimeoutExpired = net_dns.subprocess.TimeoutExpired

            @staticmethod
            def run(argv, **kwargs):
                raise OSError("cannot launch")

        monkeypatch.setattr(net_dns, "subprocess", _Boom)
        monkeypatch.setattr(net_dns, "resolve_dnsx", lambda exe=None: FAKE_EXE)
        monkeypatch.setattr(net_dns, "dnsx_availability",
                            lambda exe=None: ("AVAILABLE", "1.2.1"))
        outcome = _run()
        assert outcome.terminal_state == "UNAVAILABLE"
        assert outcome.records[0].semantic_payload["reason"] == "subprocess-error"

    def test_no_records_observed_is_unknown(self, monkeypatch):
        other = {"host": "unrelated.example", "a": ["1.2.3.4"]}
        _fake_provider(monkeypatch, stdout=_jsonl(other))
        outcome = _run()
        assert outcome.terminal_state == "UNAVAILABLE"
        assert outcome.records[0].semantic_payload["reason"] == \
            "no-records-observed"

    def test_malformed_report(self, monkeypatch):
        _fake_provider(monkeypatch, stdout="not json at all\n")
        outcome = _run()
        assert outcome.terminal_state == "UNAVAILABLE"
        assert outcome.records[0].semantic_payload["reason"] == "report-error"

    def test_txt_is_sanitized_and_bounded(self, monkeypatch):
        evil = {"host": "example.com",
                "txt": ["a\x00b\x07c", "v=spf1 " + "x" * 5000]}
        _fake_provider(monkeypatch, stdout=_jsonl(evil))
        outcome = _run()
        payload = outcome.records[0].semantic_payload
        assert "\x00" not in "".join(payload["txt"])
        assert all(len(t) <= net_dns.DEFAULT_MAX_TXT_CHARS for t in payload["txt"])

    def test_no_positive_claims(self, monkeypatch):
        _fake_provider(monkeypatch, stdout=_jsonl(_APEX, _DMARC))
        outcome = _run()
        blob = repr(outcome.records[0].semantic_payload).upper()
        assert "CONFIRMED" not in blob
        assert "EXPLOITABLE" not in blob
        assert outcome.records[0].truth_authority_ceiling == "RECORD"


# ---------------------------------------------------------------------------
# 6. Guarded real-provider acceptance (skips when dnsx is absent)
# ---------------------------------------------------------------------------

def test_real_dnsx_acceptance_when_available(monkeypatch):
    availability, version = net_dns.dnsx_availability()
    if availability != "AVAILABLE":
        pytest.skip("dnsx binary not available in this environment")
    outcome = _run("example.com", roots=("example.com",))
    assert outcome.terminal_state in ("COMPLETED", "UNAVAILABLE")
    if outcome.terminal_state == "COMPLETED":
        assert outcome.provider_version == version
        assert outcome.records[0].semantic_payload["record_type"] == \
            "NET_DNS_POSTURE"
