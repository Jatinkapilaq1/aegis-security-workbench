"""Phase 15 P15-01 - multi-domain security packs (honest read-only composition).

One test class per acceptance criterion recorded pre-implementation in
``docs/fabric_phase_15_multi_domain_security_packs_status.md`` §3.
"""

import ast
import json
import pathlib

import pytest

from aegis.fabric.gitleaks_scan import sca_secret_capability_contract
from aegis.fabric.net_dns import net_expose_capability_contract
from aegis.fabric.orchestration import fingerprint_capability_contract
from aegis.fabric.registry import CapabilityRegistry
from aegis.fabric.security_pack import (
    KNOWN_EXTENTS,
    KNOWN_TERMINAL_STATES,
    NON_CONTRIBUTING_TERMINALS,
    PACK_COMPOSITION_VERSION,
    REASON_MISSING_RESULT,
    REASON_ZERO_EXTENT,
    MemberOutcome,
    PackSpec,
    PackValidationError,
    assess_pack,
    security_pack_int_record,
    validate_pack_spec,
)
from aegis.fabric.types import (
    EXTENT_FULL,
    EXTENT_NONE,
    EXTENT_PARTIAL,
    STATE_COMPLETED,
    STATE_DENIED,
    STATE_FAILED,
    STATE_RUNNING,
    STATE_UNAVAILABLE,
    STATE_UNSUPPORTED,
)


# ---------------------------------------------------------------------------
# Real, registered, genuinely multi-domain capability contracts
# ---------------------------------------------------------------------------

WLS = "CAP-WEB-FINGERPRINT"   # WLS
NET = "CAP-NET-EXPOSE"        # NET
GEN = "CAP-SCA-SECRET"        # GEN


@pytest.fixture()
def registry() -> CapabilityRegistry:
    reg = CapabilityRegistry()
    reg.register(fingerprint_capability_contract())
    reg.register(net_expose_capability_contract())
    reg.register(sca_secret_capability_contract())
    return reg


SPEC = PackSpec(
    pack_id="PACK-EXPOSURE-TRIAGE",
    pack_name="Cross-domain exposure triage",
    member_capability_ids=(WLS, NET, GEN),
)


def _outcome(capability_id, terminal_state, completion_extent, **kw):
    defaults = dict(
        provider_started=True,
        provider_interacted_with_target=True,
        record_refs=(),
        finding_count=0,
        engine_status="COMPLETED",
        engine_key=capability_id,
    )
    defaults.update(kw)
    return MemberOutcome(
        capability_id=capability_id,
        terminal_state=terminal_state,
        completion_extent=completion_extent,
        **defaults,
    )


def _all_good():
    return [
        _outcome(WLS, STATE_COMPLETED, EXTENT_FULL, record_refs=("r-wls",)),
        _outcome(NET, STATE_COMPLETED, EXTENT_FULL, record_refs=("r-net",)),
        _outcome(GEN, STATE_COMPLETED, EXTENT_FULL, record_refs=("r-gen",)),
    ]


def _assess(registry, outcomes, spec=SPEC):
    return assess_pack(spec, outcomes, registry=registry)


# ---------------------------------------------------------------------------
# AC-01: membership validated against the live registry
# ---------------------------------------------------------------------------

class TestAC01Membership:
    def test_unknown_capability_yields_sorted_reason_and_no_assessment(self, registry):
        spec = PackSpec("PACK-X", "X", (WLS, "CAP-DOES-NOT-EXIST"))
        reasons = validate_pack_spec(spec, registry=registry)
        assert reasons == ["unknown capability: CAP-DOES-NOT-EXIST"]
        assert reasons == sorted(reasons)
        with pytest.raises(PackValidationError) as exc:
            assess_pack(spec, _all_good(), registry=registry)
        assert exc.value.reasons == ("unknown capability: CAP-DOES-NOT-EXIST",)


# ---------------------------------------------------------------------------
# AC-02: multi-domain-ness derived from contracts, vocabulary never widened
# ---------------------------------------------------------------------------

class TestAC02Domains:
    def test_domains_derived_from_member_contracts(self, registry):
        assessment = _assess(registry, _all_good())
        assert assessment.domains == ("GEN", "NET", "WLS")

    def test_domain_outside_vocabulary_is_rejected(self, registry):
        class _Rogue:
            """A registry that does not validate - defence in depth."""

            def get(self, capability_id):
                if capability_id == WLS:
                    return fingerprint_capability_contract()
                return type("C", (), {"domain": "BOGUS"})()

        reasons = validate_pack_spec(SPEC, registry=_Rogue())
        assert reasons == [
            "domain invalid for CAP-NET-EXPOSE: 'BOGUS'",
            "domain invalid for CAP-SCA-SECRET: 'BOGUS'",
        ]

    def test_caller_cannot_assert_a_domain(self):
        assert not hasattr(MemberOutcome, "domain")
        assert "domain" not in MemberOutcome.__dataclass_fields__


# ---------------------------------------------------------------------------
# AC-03 / AC-04: duplicate members rejected; a pack is multi-capability
# ---------------------------------------------------------------------------

class TestAC03DuplicateMembers:
    def test_duplicate_member_rejected(self, registry):
        spec = PackSpec("PACK-X", "X", (WLS, WLS, NET))
        assert validate_pack_spec(spec, registry=registry) == [
            "duplicate member: CAP-WEB-FINGERPRINT"
        ]


class TestAC04MinMembers:
    @pytest.mark.parametrize("members", [(), (WLS,), ()])
    def test_single_member_pack_rejected(self, registry, members):
        reasons = validate_pack_spec(
            PackSpec("PACK-X", "X", members), registry=registry
        )
        assert any("must declare >=2" in r for r in reasons)

    def test_two_member_pack_accepted(self, registry):
        spec = PackSpec("PACK-X", "X", (WLS, NET))
        assert validate_pack_spec(spec, registry=registry) == []
        assessment = _assess(registry, [], spec=spec)
        assert assessment.member_count == 2


# ---------------------------------------------------------------------------
# AC-05 / AC-06: composition never authorizes and never executes
# ---------------------------------------------------------------------------

FORBIDDEN_IMPORTS = (
    "authorization", "authorize", "authz", "consent", "grant", "scope",
    "provider", "gate", "orchestration", "capability_app", "execution",
    "resolve", "certification", "subprocess", "socket", "http", "requests",
)


def _module_imports() -> set[str]:
    src = pathlib.Path("aegis/fabric/security_pack.py").read_text(encoding="utf-8")
    names: set[str] = set()
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, ast.Import):
            names.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            names.add(node.module or "")
    return names


class TestAC05NoAuthorization:
    def test_no_authorization_primitive_imported(self):
        imports = " ".join(_module_imports())
        for forbidden in FORBIDDEN_IMPORTS:
            assert forbidden not in imports, f"{forbidden!r} leaked into security_pack"

    def test_public_signatures_admit_no_grant_parameter(self):
        import inspect

        for fn in (assess_pack, validate_pack_spec, security_pack_int_record):
            params = set(inspect.signature(fn).parameters)
            assert not (params & {"authorization", "authz", "grant", "consent",
                                  "scope", "action_envelope"})

    def test_projection_carries_no_authorization_bearing_key(self, registry):
        record = security_pack_int_record(_assess(registry, _all_good()))
        blob = json.dumps(record).lower()
        for token in ("authoriz", "consent", "grant", "scope", "envelope", "allow"):
            assert token not in blob


class TestAC06NoExecution:
    def test_no_execution_entry_point_imported(self):
        imports = " ".join(_module_imports())
        assert "aegis.fabric.capability_app" not in imports
        assert "aegis.fabric.gate" not in imports
        assert "aegis.fabric.execution" not in imports

    def test_pre_provider_member_never_treated_as_target_contact(self, registry):
        outcome = _outcome(
            WLS, STATE_COMPLETED, EXTENT_FULL,
            provider_started=False, provider_interacted_with_target=False,
        )
        assessment = _assess(registry, [outcome])
        member = assessment.members[0]
        assert member.provider_started is False
        assert member.provider_interacted_with_target is False


# ---------------------------------------------------------------------------
# AC-07: weakest-ceiling extent
# ---------------------------------------------------------------------------

class TestAC07HonestCeiling:
    @pytest.mark.parametrize(
        "extent,expected",
        [
            (EXTENT_NONE, EXTENT_NONE),
            (EXTENT_PARTIAL, EXTENT_PARTIAL),
            (EXTENT_FULL, EXTENT_FULL),
        ],
    )
    def test_pack_extent_tracks_the_weakest_member(self, registry, extent, expected):
        """Two members FULL, one member at `extent` -> pack is the weakest."""
        outcomes = [
            _outcome(WLS, STATE_COMPLETED, EXTENT_FULL),
            _outcome(NET, STATE_COMPLETED, extent),
            _outcome(GEN, STATE_COMPLETED, EXTENT_FULL),
        ]
        assessment = _assess(registry, outcomes)
        assert assessment.pack_extent == expected
        assert assessment.covers_declared_members is (extent != EXTENT_NONE)

    def test_partial_member_yields_partial_when_all_contribute(self, registry):
        outcomes = [
            _outcome(WLS, STATE_COMPLETED, EXTENT_PARTIAL),
            _outcome(NET, STATE_COMPLETED, EXTENT_FULL),
            _outcome(GEN, STATE_COMPLETED, EXTENT_FULL),
        ]
        assessment = _assess(registry, outcomes)
        assert assessment.contributing_count == 3
        assert assessment.pack_extent == EXTENT_PARTIAL

    def test_full_requires_every_member_completed_full(self, registry):
        assessment = _assess(registry, _all_good())
        assert assessment.pack_extent == EXTENT_FULL
        assert assessment.covers_declared_members is True

    def test_failed_member_is_not_completed(self, registry):
        outcomes = [
            _outcome(WLS, STATE_COMPLETED, EXTENT_FULL),
            _outcome(NET, STATE_FAILED, EXTENT_NONE),
            _outcome(GEN, STATE_COMPLETED, EXTENT_FULL),
        ]
        assessment = _assess(registry, outcomes)
        assert assessment.pack_extent == EXTENT_NONE
        assert assessment.covers_declared_members is False


# ---------------------------------------------------------------------------
# AC-08 / AC-09: no false coverage
# ---------------------------------------------------------------------------

class TestAC08Vocabulary:
    def test_non_contributing_terminals_are_exactly_the_three_named_by_ac08(self):
        assert NON_CONTRIBUTING_TERMINALS == {
            STATE_DENIED, STATE_UNAVAILABLE, STATE_UNSUPPORTED,
        }

    def test_non_contributing_terminals_are_all_non_completed(self):
        """The honesty rule keys off `!= COMPLETED`; pin that this is safe."""
        assert not (NON_CONTRIBUTING_TERMINALS & {STATE_COMPLETED})

    def test_known_terminals_are_exactly_the_assessable_set(self):
        assert KNOWN_TERMINAL_STATES == {
            STATE_COMPLETED, STATE_FAILED, STATE_DENIED,
            STATE_UNAVAILABLE, STATE_UNSUPPORTED, "TIMED_OUT", "INTERRUPTED",
        }
        assert KNOWN_EXTENTS == {EXTENT_NONE, EXTENT_PARTIAL, EXTENT_FULL}


class TestAC08NoFalseCoverage:
    @pytest.mark.parametrize(
        "terminal,reason",
        [
            (STATE_UNAVAILABLE, "COVERAGE_FACT:PROVIDER_UNAVAILABLE"),
            (STATE_UNSUPPORTED, "COVERAGE_FACT:UNSUPPORTED"),
            (STATE_DENIED, "POLICY_FACT:DENIED"),
        ],
    )
    def test_forged_self_reported_full_is_refused(self, registry, terminal, reason):
        """The member claims FULL; the pack must still refuse to credit it."""
        outcomes = [
            _outcome(WLS, STATE_COMPLETED, EXTENT_FULL),
            _outcome(NET, terminal, EXTENT_FULL),
            _outcome(GEN, STATE_COMPLETED, EXTENT_FULL),
        ]
        assessment = _assess(registry, outcomes)
        assert assessment.pack_extent == EXTENT_NONE
        assert assessment.contributing_count == 2
        assert assessment.covers_declared_members is False
        assert (NET, reason) in assessment.non_contributing

    def test_non_contributing_member_still_reports_full_extent_honestly(self, registry):
        outcomes = [
            _outcome(WLS, STATE_COMPLETED, EXTENT_FULL),
            _outcome(NET, STATE_UNAVAILABLE, EXTENT_FULL),
        ]
        assessment = _assess(
            registry, outcomes,
            spec=PackSpec("PACK-X", "X", (WLS, NET)),
        )
        member = assessment.members[1]
        assert member.completion_extent == EXTENT_FULL
        assert member.contributes is False
        assert member.non_contributing_reason == "COVERAGE_FACT:PROVIDER_UNAVAILABLE"


class TestAC09MissingResult:
    def test_absent_member_forces_none_and_is_named(self, registry):
        outcomes = [_outcome(WLS, STATE_COMPLETED, EXTENT_FULL)]
        assessment = _assess(registry, outcomes)
        assert assessment.pack_extent == EXTENT_NONE
        assert assessment.contributing_count == 1
        assert (NET, REASON_MISSING_RESULT) in assessment.non_contributing
        assert (GEN, REASON_MISSING_RESULT) in assessment.non_contributing

    def test_zero_extent_member_is_named(self, registry):
        outcomes = [
            _outcome(WLS, STATE_COMPLETED, EXTENT_NONE),
            _outcome(NET, STATE_COMPLETED, EXTENT_FULL),
        ]
        assessment = _assess(
            registry, outcomes, spec=PackSpec("PACK-X", "X", (WLS, NET)),
        )
        assert (WLS, REASON_ZERO_EXTENT) in assessment.non_contributing
        assert assessment.pack_extent == EXTENT_NONE


# ---------------------------------------------------------------------------
# AC-10 / AC-11: per-capability evidence and outcomes stay distinguishable
# ---------------------------------------------------------------------------

class TestAC10Distinguishability:
    def test_identical_outcomes_at_different_capabilities_remain_distinct(self, registry):
        outcomes = [
            _outcome(WLS, STATE_COMPLETED, EXTENT_FULL),
            _outcome(NET, STATE_COMPLETED, EXTENT_FULL),
        ]
        assessment = _assess(
            registry, outcomes, spec=PackSpec("PACK-X", "X", (WLS, NET)),
        )
        first, second = assessment.members
        assert (first.capability_id, first.domain) == (WLS, "WLS")
        assert (second.capability_id, second.domain) == (NET, "NET")
        assert first.domain != second.domain

    def test_member_identity_survives_projection_round_trip(self, registry):
        record = security_pack_int_record(_assess(registry, _all_good()))
        restored = json.loads(json.dumps(record))
        assert [m["capability_id"] for m in restored["members"]] == [WLS, NET, GEN]
        assert [m["domain"] for m in restored["members"]] == ["WLS", "NET", "GEN"]
        assert [m["record_refs"] for m in restored["members"]] == [
            ["r-wls"], ["r-net"], ["r-gen"]
        ]

    def test_no_flattened_pack_level_finding_count(self, registry):
        outcomes = [_outcome(c, STATE_COMPLETED, EXTENT_FULL, finding_count=7)
                    for c in (WLS, NET, GEN)]
        record = security_pack_int_record(_assess(registry, outcomes))
        assert "finding_count" not in record
        assert all(m["finding_count"] == 7 for m in record["members"])


class TestAC11RecordRefsVerbatim:
    def test_shared_ref_is_not_reattributed_between_members(self, registry):
        outcomes = [
            _outcome(WLS, STATE_COMPLETED, EXTENT_FULL, record_refs=("shared",)),
            _outcome(NET, STATE_COMPLETED, EXTENT_FULL, record_refs=("shared", "n1")),
        ]
        assessment = _assess(
            registry, outcomes, spec=PackSpec("PACK-X", "X", (WLS, NET)),
        )
        assert assessment.members[0].record_refs == ("shared",)
        assert assessment.members[1].record_refs == ("shared", "n1")
        # Derived union is deduped but never replaces per-member attribution.
        assert assessment.record_ref_union == ("n1", "shared")


# ---------------------------------------------------------------------------
# AC-12: pure and replay-deterministic
# ---------------------------------------------------------------------------

class TestAC12Determinism:
    def test_input_order_does_not_change_output(self, registry):
        outcomes = _all_good()
        forward = json.dumps(security_pack_int_record(_assess(registry, outcomes)))
        backward = json.dumps(
            security_pack_int_record(_assess(registry, list(reversed(outcomes))))
        )
        assert forward == backward

    def test_repeated_assessment_is_byte_identical(self, registry):
        outcomes = _all_good()
        first = security_pack_int_record(_assess(registry, outcomes))
        second = security_pack_int_record(_assess(registry, outcomes))
        assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)


# ---------------------------------------------------------------------------
# AC-13: fail closed on values this slice cannot honestly interpret
# ---------------------------------------------------------------------------

class TestAC13FailClosed:
    def test_unknown_terminal_state_raises(self, registry):
        with pytest.raises(ValueError, match="terminal_state"):
            _assess(registry, [_outcome(WLS, "WAT", EXTENT_FULL)])

    def test_non_terminal_state_raises(self, registry):
        with pytest.raises(ValueError, match="only be assessed over terminal"):
            _assess(registry, [_outcome(WLS, STATE_RUNNING, EXTENT_NONE)])

    def test_unknown_extent_raises(self, registry):
        with pytest.raises(ValueError, match="completion_extent"):
            _assess(registry, [_outcome(WLS, STATE_COMPLETED, "MOSTLY")])

    def test_unknown_terminal_cannot_yield_full(self, registry):
        with pytest.raises(ValueError):
            _assess(registry, [
                _outcome(WLS, "MYSTERY", EXTENT_FULL),
                _outcome(NET, STATE_COMPLETED, EXTENT_FULL),
            ])


# ---------------------------------------------------------------------------
# AC-14 / AC-15: no side effects; plain-JSON projection
# ---------------------------------------------------------------------------

class TestAC14NoSideEffects:
    def test_assess_pack_needs_no_store_session_or_provider_handle(self):
        reg = CapabilityRegistry()
        reg.register(fingerprint_capability_contract())
        reg.register(net_expose_capability_contract())
        spec = PackSpec("PACK-X", "X", (WLS, NET))
        assessment = assess_pack(
            spec,
            [
                _outcome(WLS, STATE_COMPLETED, EXTENT_FULL),
                _outcome(NET, STATE_COMPLETED, EXTENT_FULL),
            ],
            registry=reg,
        )
        assert assessment.pack_extent == EXTENT_FULL

    def test_module_performs_no_io(self):
        src = pathlib.Path("aegis/fabric/security_pack.py").read_text(encoding="utf-8")
        assert "open(" not in src
        assert "subprocess" not in src
        assert "urllib" not in src


class TestAC15JsonSerializable:
    def test_projection_uses_plain_json_dumps(self, registry):
        outcomes = [
            _outcome(WLS, STATE_COMPLETED, EXTENT_FULL),
            _outcome(NET, STATE_UNAVAILABLE, EXTENT_FULL),
        ]
        record = security_pack_int_record(
            _assess(registry, outcomes, spec=PackSpec("PACK-X", "X", (WLS, NET)))
        )
        text = json.dumps(record)
        assert json.loads(text) == record

    def test_composition_version_is_read_time_distinguishable(self, registry):
        record = security_pack_int_record(_assess(registry, _all_good()))
        assert record["composition_version"] == PACK_COMPOSITION_VERSION


# ---------------------------------------------------------------------------
# AC-16: frozen surfaces are untouched by Phase 15
# ---------------------------------------------------------------------------

FROZEN_SURFACES = (
    "docs/specs/planning_contract_v1.md",
    "docs/product/14_CAPABILITY_FABRIC_ACCEPTANCE_MATRIX.md",
    "aegis/fabric/types.py",
    "aegis/fabric/registry.py",
)


class TestAC16FrozenSurfacesUntouched:
    @pytest.mark.parametrize("path", FROZEN_SURFACES)
    def test_no_pack_reference_leaked_into_frozen_surface(self, path):
        text = pathlib.Path(path).read_text(encoding="utf-8").lower()
        assert "security_pack" not in text
        assert "assess_pack" not in text


# ---------------------------------------------------------------------------
# AC-18 / AC-19: ambiguous or undeclared evidence fails closed
# ---------------------------------------------------------------------------

class TestAC18DuplicateOutcome:
    def test_two_results_for_one_capability_raise(self, registry):
        with pytest.raises(PackValidationError) as exc:
            _assess(registry, [
                _outcome(WLS, STATE_COMPLETED, EXTENT_FULL),
                _outcome(WLS, STATE_UNAVAILABLE, EXTENT_NONE),
                _outcome(NET, STATE_COMPLETED, EXTENT_FULL),
            ])
        assert exc.value.reasons == (
            "duplicate outcome for capability: CAP-WEB-FINGERPRINT",
        )


class TestAC19UndeclaredOutcome:
    def test_outcome_for_undeclared_capability_raises(self, registry):
        with pytest.raises(PackValidationError) as exc:
            _assess(
                registry,
                [
                    _outcome(WLS, STATE_COMPLETED, EXTENT_FULL),
                    _outcome(NET, STATE_COMPLETED, EXTENT_FULL),
                    _outcome(GEN, STATE_COMPLETED, EXTENT_FULL),
                ],
                spec=PackSpec("PACK-X", "X", (WLS, NET)),
            )
        assert exc.value.reasons == (
            "undeclared outcome for capability: CAP-SCA-SECRET",
        )


# ---------------------------------------------------------------------------
# Real application path: CapabilityRunResult shape
# ---------------------------------------------------------------------------

class TestRealApplicationPath:
    def test_assesses_a_real_capability_run_result(self, registry):
        from aegis.fabric.capability_app import CapabilityRunResult

        result = CapabilityRunResult(
            operation_id="OP-FINGERPRINT-HTTP-PROBE",
            capability_id=WLS,
            provider_id="PROVIDER-WEB",
            engine_key="web_fingerprint",
            execution_ref="exec-1",
            execution_attempt_id="attempt-1",
            mode="observe",
            terminal_state=STATE_COMPLETED,
            completion_extent=EXTENT_FULL,
            provider_started=True,
            provider_interacted_with_target=True,
            record_count=2,
            record_refs=("rec-a", "rec-b"),
            event_count=3,
            engine_status="COMPLETED",
            finding_count=1,
        )
        outcomes = [
            MemberOutcome.from_result(result),
            _outcome(NET, STATE_UNAVAILABLE, EXTENT_FULL),
        ]
        assessment = _assess(
            registry, outcomes, spec=PackSpec("PACK-X", "X", (WLS, NET)),
        )
        assert assessment.members[0].capability_id == WLS
        assert assessment.members[0].record_refs == ("rec-a", "rec-b")
        assert assessment.members[0].finding_count == 1
        # One member unavailable -> the pack claims nothing.
        assert assessment.pack_extent == EXTENT_NONE
        assert assessment.contributing_count == 1

    def test_round_trips_the_session_data_entry_shape(self, registry):
        from aegis.fabric.capability_app import CapabilityRunResult

        result = CapabilityRunResult(
            operation_id="OP-FINGERPRINT-HTTP-PROBE",
            capability_id=WLS,
            provider_id="PROVIDER-WEB",
            engine_key="web_fingerprint",
            execution_ref="exec-1",
            execution_attempt_id="attempt-1",
            mode="observe",
            terminal_state=STATE_COMPLETED,
            completion_extent=EXTENT_PARTIAL,
            provider_started=True,
            provider_interacted_with_target=True,
            record_count=1,
            record_refs=("rec-a",),
            event_count=3,
            engine_status="COMPLETED",
        )
        entry = result.session_data_entry()
        outcome = MemberOutcome.from_mapping(entry)
        assert outcome.capability_id == WLS
        assert outcome.completion_extent == EXTENT_PARTIAL
        assert outcome.record_refs == ("rec-a",)
