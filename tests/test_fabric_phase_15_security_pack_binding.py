"""Phase 15 P15-02 - binding pack outcomes to the trusted runtime path.

One test class per acceptance criterion recorded pre-implementation in
``docs/fabric_phase_15_multi_domain_security_packs_status.md`` §6.4.

The claim under test is narrow and deliberate: a member outcome may be treated as
application truth only when it resolves, through the session-scoped
``capability_runs`` bag and that session's ``RecordStore``, to the right session
and the right capability attempt. A structurally valid but unbacked caller-supplied
result earns zero credit.
"""

from __future__ import annotations

import ast
import inspect
import json
import pathlib
from datetime import datetime, timezone

import pytest

from aegis.fabric.gitleaks_scan import sca_secret_capability_contract
from aegis.fabric.net_dns import net_expose_capability_contract
from aegis.fabric.orchestration import fingerprint_capability_contract
from aegis.fabric.records import (
    CLASS_TARGET_OBSERVATION,
    KIND_POSITIVE,
    MODE_AUTHORITATIVE_FABRIC,
    RECORD_COMMITMENT_DURABLE,
    CrossSessionError,
    ObservationRecord,
    RecordStore,
    derive_observation_id,
)
from aegis.fabric.registry import CapabilityRegistry
from aegis.fabric.security_pack import (
    REASON_ATTEMPT_UNBOUND,
    REASON_CAPABILITY_MISMATCH,
    REASON_EXTENT_NOT_SERVER_FORCED,
    REASON_NO_RECORD_EVIDENCE,
    REASON_RECORD_ATTEMPT_MISMATCH,
    REASON_RECORD_UNRESOLVED,
    REASON_UNRESOLVED_EXECUTION_REF,
    REASON_UNVERIFIED,
    MemberOutcome,
    PackBindingError,
    PackSpec,
    assess_pack,
    outcomes_and_reasons,
    resolve_pack_outcomes,
    security_pack_int_record,
)
from aegis.fabric.types import (
    EXTENT_FULL,
    EXTENT_NONE,
    STATE_COMPLETED,
    STATE_UNAVAILABLE,
)


# ---------------------------------------------------------------------------
# Session fixtures: real RecordStore, real derive_observation_id, real bag shape
# ---------------------------------------------------------------------------

WLS = "CAP-WEB-FINGERPRINT"   # WLS
NET = "CAP-NET-EXPOSE"        # NET
GEN = "CAP-SCA-SECRET"        # GEN

SESSION = "session:s-a"
OTHER_SESSION = "session:s-b"

SPEC = PackSpec(
    pack_id="PACK-EXPOSURE-TRIAGE",
    pack_name="Cross-domain exposure triage",
    member_capability_ids=(WLS, NET),
)


@pytest.fixture()
def registry() -> CapabilityRegistry:
    reg = CapabilityRegistry()
    reg.register(fingerprint_capability_contract())
    reg.register(net_expose_capability_contract())
    reg.register(sca_secret_capability_contract())
    return reg


@pytest.fixture()
def store() -> RecordStore:
    return RecordStore(session_ref=SESSION, store_path=None)


def _seed_record(
    store: RecordStore,
    *,
    capability_id: str,
    execution_ref: str,
    attempt_id: str,
    session_ref: str = SESSION,
    local_key: str = "rec",
) -> str:
    """Write one durable record through the real store write path."""
    observation_id = derive_observation_id(
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=attempt_id,
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=KIND_POSITIVE,
        producer_id="PROV-TEST",
        producer_version="1.0.0",
        local_record_key=local_key,
    )
    record = ObservationRecord(
        observation_id=observation_id,
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=KIND_POSITIVE,
        observed_at_utc=datetime.now(timezone.utc),
        execution_mode=MODE_AUTHORITATIVE_FABRIC,
        capability_id=capability_id,
        operation_id="OP-TEST",
        execution_ref=execution_ref,
        execution_attempt_id=attempt_id,
        session_ref=session_ref,
        commitment=RECORD_COMMITMENT_DURABLE,
        process_boot_id="boot:test",
        provider_id="PROV-TEST",
        adapter_id="ADP-TEST",
        provider_version="1.0.0",
        adapter_version="1.0.0",
        normalizer_schema_version="1.0.0",
        target_refs=("example.com",),
        evidence_refs=("evidence:test",),
        truth_authority_ceiling="RECORD",
        semantic_payload={"record_type": "TEST", "k": "v"},
    )
    assert store.put(record) == "WRITTEN"
    return observation_id


def _bag_entry(
    *,
    capability_id: str,
    terminal_state: str = STATE_COMPLETED,
    completion_extent: str = EXTENT_FULL,
    record_refs: tuple[str, ...] = (),
    attempt_id: str = "at:1",
) -> dict:
    """A capability_runs entry in the exact shape capability_app emits.

    Mirrors ``CapabilityRunResult.session_data_entry()``, including the
    finished-event payload that carries the attempt id.
    """
    return {
        "mode": MODE_AUTHORITATIVE_FABRIC,
        "operation_id": "OP-TEST",
        "capability_id": capability_id,
        "provider_id": "PROV-TEST",
        "engine_key": "k",
        "terminal_state": terminal_state,
        "completion_extent": completion_extent,
        "provider_started": True,
        "provider_interacted_with_target": True,
        "record_count": len(record_refs),
        "record_refs": list(record_refs),
        "event_count": 1,
        "engine_status": "completed",
        "status_message": None,
        "finding_count": 0,
        "clean": False,
        "report_shape": None,
        "provider_version": "1.0.0",
        "finished_event_payload": {
            "execution_ref": "exec:1",
            "execution_attempt_id": attempt_id,
            "capability_id": capability_id,
            "terminal_state": terminal_state,
            "completion_extent": completion_extent,
        },
    }


def _verified_pair(store: RecordStore) -> tuple[dict, dict[str, str]]:
    """A genuinely resolved two-member pack: both COMPLETED + FULL."""
    wls_ref = _seed_record(
        store, capability_id=WLS, execution_ref="exec:wls",
        attempt_id="at:wls", local_key="wls")
    net_ref = _seed_record(
        store, capability_id=NET, execution_ref="exec:net",
        attempt_id="at:net", local_key="net")
    runs = {
        "exec:wls": _bag_entry(capability_id=WLS, record_refs=(wls_ref,),
                               attempt_id="at:wls"),
        "exec:net": _bag_entry(capability_id=NET, record_refs=(net_ref,),
                               attempt_id="at:net"),
    }
    refs = {WLS: "exec:wls", NET: "exec:net"}
    return runs, refs


def _resolve(spec, registry, store, runs, refs, session_ref=SESSION):
    resolution = resolve_pack_outcomes(
        spec,
        session_ref=session_ref,
        execution_refs=refs,
        capability_runs=runs,
        record_store=store,
    )
    return outcomes_and_reasons(resolution)


# ---------------------------------------------------------------------------
# The positive case must not be vacuous.
# ---------------------------------------------------------------------------

class TestVerifiedPositive:
    def test_genuinely_resolved_pack_reports_full(self, registry, store):
        runs, refs = _verified_pair(store)
        outcomes, reasons = _resolve(SPEC, registry, store, runs, refs)
        assert reasons == {}
        assessment = assess_pack(
            SPEC, outcomes.values(), registry=registry, require_verified=True)
        assert assessment.pack_extent == EXTENT_FULL
        assert assessment.covers_declared_members is True
        assert all(m.verified for m in assessment.members)

    def test_verified_member_carries_its_execution_and_attempt(self, registry, store):
        runs, refs = _verified_pair(store)
        outcomes, _ = _resolve(SPEC, registry, store, runs, refs)
        net = outcomes[NET]
        assert net.execution_ref == "exec:net"
        assert net.execution_attempt_id == "at:net"
        assert net.verified is True


# ---------------------------------------------------------------------------
# AC-20: outcomes are derived, never supplied
# ---------------------------------------------------------------------------

class TestAC20DerivedNeverSupplied:
    def test_resolver_exposes_no_terminal_state_or_extent_parameter(self):
        params = set(inspect.signature(resolve_pack_outcomes).parameters)
        assert "terminal_state" not in params
        assert "completion_extent" not in params
        assert "outcomes" not in params

    def test_terminal_state_comes_from_the_bag_not_the_caller(self, registry, store):
        runs, refs = _verified_pair(store)
        outcomes, _ = _resolve(SPEC, registry, store, runs, refs)
        assert outcomes[WLS].terminal_state == runs["exec:wls"]["terminal_state"]


# ---------------------------------------------------------------------------
# AC-21: execution binding
# ---------------------------------------------------------------------------

class TestAC21ExecutionBinding:
    def test_execution_ref_absent_from_session_bag_is_unresolved(self, registry, store):
        runs = {"exec:wls": _bag_entry(capability_id=WLS)}
        refs = {WLS: "exec:wls", NET: "exec:absent"}
        outcomes, reasons = _resolve(SPEC, registry, store, runs, refs)
        assert reasons[NET] == REASON_UNRESOLVED_EXECUTION_REF
        assert NET not in outcomes
        assessment = assess_pack(
            SPEC, outcomes.values(), registry=registry, require_verified=True)
        assert assessment.pack_extent == EXTENT_NONE


# ---------------------------------------------------------------------------
# AC-22: capability binding (anti-alias)
# ---------------------------------------------------------------------------

class TestAC22CapabilityBinding:
    def test_real_execution_credited_to_wrong_capability_is_refused(self, store):
        """exec:net really happened, but the bag says it was a WLS run."""
        net_ref = _seed_record(
            store, capability_id=NET, execution_ref="exec:x",
            attempt_id="at:1", local_key="x")
        runs = {"exec:x": _bag_entry(
            capability_id=WLS, record_refs=(net_ref,), attempt_id="at:1")}
        resolution = resolve_pack_outcomes(
            PackSpec("P", "P", (NET,)),
            session_ref=SESSION,
            execution_refs={NET: "exec:x"},
            capability_runs=runs,
            record_store=store,
        )
        _, reasons = outcomes_and_reasons(resolution)
        assert reasons[NET] == REASON_CAPABILITY_MISMATCH


# ---------------------------------------------------------------------------
# AC-23: attempt binding
# ---------------------------------------------------------------------------

class TestAC23AttemptBinding:
    def test_empty_attempt_id_is_unbound(self, registry, store):
        runs = {"exec:wls": _bag_entry(capability_id=WLS, attempt_id="")}
        outcomes, reasons = _resolve(
            SPEC, registry, store, runs, {WLS: "exec:wls"})
        assert reasons[WLS] == REASON_ATTEMPT_UNBOUND
        assert WLS not in outcomes

    def test_missing_finished_payload_is_unbound(self, registry, store):
        entry = _bag_entry(capability_id=WLS)
        entry.pop("finished_event_payload")
        outcomes, reasons = _resolve(
            SPEC, registry, store, {"exec:wls": entry}, {WLS: "exec:wls"})
        assert reasons[WLS] == REASON_ATTEMPT_UNBOUND


# ---------------------------------------------------------------------------
# AC-24: server-forced extent
# ---------------------------------------------------------------------------

class TestAC24ServerForcedExtent:
    def test_claimed_full_on_a_non_completed_terminal_is_refused(self, registry, store):
        runs = {"exec:wls": _bag_entry(
            capability_id=WLS, terminal_state=STATE_UNAVAILABLE,
            completion_extent=EXTENT_FULL)}
        outcomes, reasons = _resolve(
            SPEC, registry, store, runs, {WLS: "exec:wls"})
        assert reasons[WLS] == REASON_EXTENT_NOT_SERVER_FORCED
        assert WLS not in outcomes

    def test_server_forced_none_on_non_completed_is_accepted_as_unavailable(self,
                                                                           registry, store):
        runs = {"exec:wls": _bag_entry(
            capability_id=WLS, terminal_state=STATE_UNAVAILABLE,
            completion_extent=EXTENT_NONE)}
        outcomes, reasons = _resolve(
            SPEC, registry, store, runs, {WLS: "exec:wls"})
        # NET was never run at all, so only WLS has a resolution verdict.
        assert reasons == {NET: "MISSING_RESULT"}
        assert outcomes[WLS].verified is True
        # Verified, but honestly non-contributing: unavailable is not coverage.
        assessment = assess_pack(
            SPEC, outcomes.values(), registry=registry, require_verified=True)
        assert assessment.pack_extent == EXTENT_NONE


# ---------------------------------------------------------------------------
# AC-25: record resolution
# ---------------------------------------------------------------------------

class TestAC25RecordResolution:
    def test_unresolvable_record_ref_is_refused(self, registry, store):
        runs = {"exec:wls": _bag_entry(
            capability_id=WLS, record_refs=("fabric-observation-does-not-exist",))}
        outcomes, reasons = _resolve(
            SPEC, registry, store, runs, {WLS: "exec:wls"})
        assert reasons[WLS] == REASON_RECORD_UNRESOLVED
        assert WLS not in outcomes

    def test_completed_member_claiming_no_evidence_is_refused(self, registry, store):
        """A COMPLETED+FULL member with zero record refs has no evidence."""
        runs = {"exec:wls": _bag_entry(capability_id=WLS, record_refs=())}
        outcomes, reasons = _resolve(
            SPEC, registry, store, runs, {WLS: "exec:wls"})
        assert reasons[WLS] == REASON_NO_RECORD_EVIDENCE


# ---------------------------------------------------------------------------
# AC-26 / AC-30: session binding raises, never downgrades
# ---------------------------------------------------------------------------

class TestAC26SessionBindingRaises:
    def test_resolver_raises_when_a_foreign_record_is_offered(self, store):
        """The resolver must do its own session check, not trust the store.

        ``RecordStore.put`` already refuses a cross-session write, so a foreign
        record cannot legitimately sit in a conforming store. This exercises the
        defence-in-depth case: a store that does not enforce the rule must not be
        able to launder another session's work into pack coverage.
        """
        other = RecordStore(session_ref=OTHER_SESSION, store_path=None)
        ref = _seed_record(
            other, capability_id=WLS, execution_ref="exec:wls",
            attempt_id="at:1", session_ref=OTHER_SESSION, local_key="wls")
        foreign = other.get(ref)
        assert foreign is not None

        class _LeakyStore:
            """Reports the right session but yields a foreign record."""

            session_ref = SESSION

            def get(self, observation_id):
                return foreign

        runs = {"exec:wls": _bag_entry(
            capability_id=WLS, record_refs=(ref,), attempt_id="at:1")}
        with pytest.raises(CrossSessionError):
            resolve_pack_outcomes(
                PackSpec("P", "P", (WLS,)),
                session_ref=SESSION,
                execution_refs={WLS: "exec:wls"},
                capability_runs=runs,
                record_store=_LeakyStore(),
            )

    def test_store_put_itself_refuses_cross_session(self):
        """The resolver relies on an enforcement that already exists."""
        other = RecordStore(session_ref=OTHER_SESSION, store_path=None)
        record = ObservationRecord(
            observation_id="obs-1",
            record_class=CLASS_TARGET_OBSERVATION,
            record_kind=KIND_POSITIVE,
            observed_at_utc=datetime.now(timezone.utc),
            execution_mode=MODE_AUTHORITATIVE_FABRIC,
            capability_id=WLS,
            operation_id="OP-TEST",
            execution_ref="exec:1",
            execution_attempt_id="at:1",
            session_ref=SESSION,
            commitment=RECORD_COMMITMENT_DURABLE,
            process_boot_id="boot:t",
            provider_id="P",
            adapter_id="A",
            provider_version="1.0.0",
            adapter_version="1.0.0",
            normalizer_schema_version="1.0.0",
            target_refs=(),
            evidence_refs=(),
            truth_authority_ceiling="RECORD",
            semantic_payload={},
        )
        with pytest.raises(CrossSessionError):
            other.put(record)


# ---------------------------------------------------------------------------
# AC-27: attempt binding on records
# ---------------------------------------------------------------------------

class TestAC27RecordAttemptBinding:
    def test_record_from_a_different_attempt_is_refused(self, registry, store):
        ref = _seed_record(
            store, capability_id=WLS, execution_ref="exec:wls",
            attempt_id="at:OLD", local_key="wls")
        runs = {"exec:wls": _bag_entry(
            capability_id=WLS, record_refs=(ref,), attempt_id="at:NEW")}
        outcomes, reasons = _resolve(
            SPEC, registry, store, runs, {WLS: "exec:wls"})
        assert reasons[WLS] == REASON_RECORD_ATTEMPT_MISMATCH

    def test_record_from_a_different_execution_is_refused(self, registry, store):
        ref = _seed_record(
            store, capability_id=WLS, execution_ref="exec:OTHER",
            attempt_id="at:1", local_key="wls")
        runs = {"exec:wls": _bag_entry(
            capability_id=WLS, record_refs=(ref,), attempt_id="at:1")}
        outcomes, reasons = _resolve(
            SPEC, registry, store, runs, {WLS: "exec:wls"})
        assert reasons[WLS] == REASON_RECORD_ATTEMPT_MISMATCH


# ---------------------------------------------------------------------------
# AC-28: store ownership
# ---------------------------------------------------------------------------

class TestAC28StoreOwnership:
    def test_store_from_another_session_is_refused(self):
        other = RecordStore(session_ref=OTHER_SESSION, store_path=None)
        with pytest.raises(PackBindingError):
            resolve_pack_outcomes(
                SPEC,
                session_ref=SESSION,
                execution_refs={},
                capability_runs={},
                record_store=other,
            )


# ---------------------------------------------------------------------------
# AC-29 / AC-31: the credit gate and the direct falsification
# ---------------------------------------------------------------------------

class TestAC29CreditGate:
    def test_unverified_outcomes_earn_zero_credit(self, registry, store):
        supplied = [
            MemberOutcome(capability_id=WLS, terminal_state=STATE_COMPLETED,
                          completion_extent=EXTENT_FULL),
            MemberOutcome(capability_id=NET, terminal_state=STATE_COMPLETED,
                          completion_extent=EXTENT_FULL),
        ]
        assessment = assess_pack(
            SPEC, supplied, registry=registry, require_verified=True)
        assert assessment.pack_extent == EXTENT_NONE
        assert assessment.contributing_count == 0
        assert assessment.covers_declared_members is False

    def test_p15_01_default_behaviour_is_unchanged(self, registry, store):
        """require_verified defaults to False: P15-01 semantics preserved."""
        supplied = [
            MemberOutcome(capability_id=WLS, terminal_state=STATE_COMPLETED,
                          completion_extent=EXTENT_FULL),
            MemberOutcome(capability_id=NET, terminal_state=STATE_COMPLETED,
                          completion_extent=EXTENT_FULL),
        ]
        assessment = assess_pack(SPEC, supplied, registry=registry)
        assert assessment.pack_extent == EXTENT_FULL

    def test_unverified_member_reports_the_resolver_reason(self, registry, store):
        runs, refs = _verified_pair(store)
        runs["exec:net"] = _bag_entry(capability_id=GEN)
        outcomes, reasons = _resolve(SPEC, registry, store, runs, refs)
        assessment = assess_pack(
            SPEC, outcomes.values(), registry=registry, require_verified=True,
            resolution_reasons=reasons)
        assert (NET, REASON_CAPABILITY_MISMATCH) in assessment.non_contributing
        assert assessment.pack_extent == EXTENT_NONE


class TestAC31DirectFalsification:
    def test_structurally_valid_but_unbacked_result_earns_nothing(self, registry):
        """The headline claim of P15-02, stated as one falsifiable fact.

        This is exactly what P15-01 alone would have called completed work.
        """
        fabricated = [
            MemberOutcome(
                capability_id=WLS, terminal_state=STATE_COMPLETED,
                completion_extent=EXTENT_FULL, provider_started=True,
                provider_interacted_with_target=True, record_refs=("made-up",),
                finding_count=99, engine_status="completed"),
            MemberOutcome(
                capability_id=NET, terminal_state=STATE_COMPLETED,
                completion_extent=EXTENT_FULL, provider_started=True,
                provider_interacted_with_target=True, record_refs=("made-up-2",),
                finding_count=99, engine_status="completed"),
        ]
        assert all(o.verified is False for o in fabricated)

        # P15-01 alone would credit these.
        loose = assess_pack(SPEC, fabricated, registry=registry)
        assert loose.pack_extent == EXTENT_FULL

        # P15-02 does not.
        strict = assess_pack(
            SPEC, fabricated, registry=registry, require_verified=True)
        assert strict.pack_extent == EXTENT_NONE
        assert strict.contributing_count == 0
        assert {reason for _, reason in strict.non_contributing} == {REASON_UNVERIFIED}


# ---------------------------------------------------------------------------
# AC-32: no new power
# ---------------------------------------------------------------------------

FORBIDDEN = (
    "provider", "gate", "orchestration", "capability_app", "execution",
    "authorization", "authorize", "authz", "consent", "grant", "scope",
    "resolve.", "subprocess", "urllib", "http",
)


def _imports() -> str:
    src = pathlib.Path("aegis/fabric/security_pack.py").read_text(encoding="utf-8")
    names = []
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, ast.Import):
            names.extend(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            names.append(node.module or "")
    return " ".join(names)


class TestAC32NoNewPower:
    def test_no_execution_or_authorization_primitive_imported(self):
        joined = _imports()
        assert joined.split() == [
            "__future__", "dataclasses", "typing", "registry", "records", "types",
        ]
        for forbidden in FORBIDDEN:
            assert forbidden not in joined

    def test_records_is_used_read_only(self):
        src = pathlib.Path("aegis/fabric/security_pack.py").read_text(
            encoding="utf-8")
        assert "record_store.put" not in src
        assert ".put(" not in src

    def test_no_projection_key_implies_authorization(self, registry, store):
        runs, refs = _verified_pair(store)
        outcomes, _ = _resolve(SPEC, registry, store, runs, refs)
        record = json.dumps(security_pack_int_record(
            assess_pack(SPEC, outcomes.values(), registry=registry,
                        require_verified=True))).lower()
        for token in ("authoriz", "consent", "grant", "scope", "envelope"):
            assert token not in record


# ---------------------------------------------------------------------------
# AC-34: frozen surfaces
# ---------------------------------------------------------------------------

FROZEN_SURFACES = (
    "docs/specs/planning_contract_v1.md",
    "docs/product/14_CAPABILITY_FABRIC_ACCEPTANCE_MATRIX.md",
    "aegis/fabric/types.py",
    "aegis/fabric/registry.py",
    "aegis/fabric/records.py",
    "aegis/fabric/capability_app.py",
)


class TestAC34FrozenSurfacesUntouched:
    @pytest.mark.parametrize("path", FROZEN_SURFACES)
    def test_no_pack_dependency_leaked_into_frozen_surface(self, path):
        """AC-34, amended by P15-05 exception E9 (status doc §11.8).

        The guard forbids a frozen surface from **depending on** the pack layer -
        importing a ``security_pack`` module, or resolving pack outcomes - rather
        than the mere presence of the pack's derivation-rule-id string. That
        string is *data*: ``records.py`` is the shared read-time derived-artifact
        registry where every derived engine registers its ``EXV-...`` rule id
        (P3-09 .. P14), and a durable derived record cannot be excluded from
        findings/ranking/correlation without an entry there. E9 adds exactly one
        such entry plus its predicate; it adds no import, no call and no
        execution. Documentation surfaces still carry no pack reference at all.
        """
        source = pathlib.Path(path).read_text(encoding="utf-8")
        assert "resolve_pack_outcomes" not in source
        if not path.endswith(".py"):
            assert "security_pack" not in source.lower()
            return
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert "security_pack" not in alias.name, (
                        f"{path} imports pack module {alias.name!r}"
                    )
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                assert "security_pack" not in module, (
                    f"{path} imports from pack module {module!r}"
                )
                for alias in node.names:
                    assert "security_pack" not in alias.name, (
                        f"{path} imports pack symbol {alias.name!r}"
                    )
