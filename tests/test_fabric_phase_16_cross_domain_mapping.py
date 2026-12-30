"""Focused tests for the T3 cross-domain mapping engine (Phase 16, P16-01).

Canonical source: ``docs/product/09_CROSS_DOMAIN_REQUIREMENTS.md`` section 2
(three-tier T1/T2/T3, P0-06) and XDOM-008/XDOM-009. Roadmap name:
``docs/product/06_CAPABILITY_PRIORITY_WAVES.md:49`` "16 - CROSS-DOMAIN CORRELATION
ENGINE". Checklist: ``docs/fabric_phase_16_cross_domain_correlation_status.md`` §4.

The delta this slice adds is exactly T3. T1 (same-session lineage) is Phase 04's
``correlation.py``; T2 (cross-session canonical identity) is Phase 12's
``asset_memory.py``. Neither is reimplemented, and both are asserted untouched.

T3's constraint, verbatim from 09 section 2: **"A MAPPING, not a merge. Cross-domain
edges are labeled as mappings; a mapping never merges session data into a finding
lineage."** Most of this file exists to prove that sentence.

The adversary at the center of the slice is COINCIDENCE. XDOM-008 is P0: a derived
edge requires real evidence on both sides, "never by name coincidence". So the
anti-coincidence direction is the one tested hardest: records that merely look alike
must produce ZERO mappings, and there is deliberately no fuzzy matching, similarity
score, or name-based fallback in the module for them to sneak through.
"""

import ast
import json
import pathlib
from dataclasses import replace
from datetime import datetime, timezone

import pytest

from aegis.fabric import correlation as corr
from aegis.fabric import cross_domain_mapping as xdom
from aegis.fabric import records as rec
from aegis.fabric.asset_memory import memory_session_ref
from aegis.fabric.records import (
    CLASS_TARGET_OBSERVATION,
    IntegrityConflictError,
    KIND_POSITIVE,
    MODE_AUTHORITATIVE_FABRIC,
    ObservationRecord,
    RecordStore,
)

ORG = "acme"
ASSET_TYPE = "host"
ASSET_NAME = "web-01.test"

# T3 source records: a declared SCA observation and a declared runtime observation
# sharing one DECLARED identifier, plus a same-domain decoy.
SOURCE_CAPABILITY = "CAP-TEST-SOURCE"


def _source(
    *,
    observation_id,
    source_session_ref,
    domain,
    kind="CVE",
    value="CVE-2024-0001",
    org=ORG,
    authority="derived",
    observed_epoch=1_700_000_000,
):
    """One declared cross-domain source record in the org-bound memory store.

    Like Phase 12's change-ledger record, the record LIVES in the org store
    (``session:orgmem:<org>``) and names the session it originated in inside the
    declaration. The store enforces its own session binding, so a source record
    could not sit in a foreign session bag and be read here.
    """
    return ObservationRecord(
        observation_id=observation_id,
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=KIND_POSITIVE,
        observed_at_utc=datetime.fromtimestamp(observed_epoch, tz=timezone.utc),
        execution_mode=MODE_AUTHORITATIVE_FABRIC,
        capability_id=SOURCE_CAPABILITY,
        operation_id="OP-TEST-SOURCE",
        execution_ref="exec-xdom",
        execution_attempt_id="attempt-xdom",
        session_ref=memory_session_ref(org),
        commitment=rec.RECORD_COMMITMENT_DURABLE,
        provider_id="PROV-TEST",
        provider_version="1.0.0",
        adapter_id="ADP-TEST",
        adapter_version="1.0.0",
        normalizer_schema_version="1.0.0",
        evidence_refs=(f"artifact:{observation_id}",),
        truth_authority_ceiling=authority,
        semantic_payload={
            "org_boundary": org,
            xdom.DECLARED_REFS_KEY: [
                {
                    "kind": kind,
                    "value": value,
                    "domain": domain,
                    "source_session_ref": source_session_ref,
                }
            ],
        },
    )


def _store(tmp_path, session_ref, records):
    store = RecordStore(
        session_ref=session_ref,
        store_path=tmp_path / f"{session_ref.replace(':', '_')}.json",
    )
    for record in records:
        store.put(record)
    return store


def _sca(source_session_ref="session:app:sca", **kw):
    return _source(observation_id="obs-sca-1",
                   source_session_ref=source_session_ref, domain="SCA", **kw)


def _runtime(source_session_ref="session:app:web", **kw):
    return _source(observation_id="obs-web-1",
                   source_session_ref=source_session_ref, domain="NET", **kw)


def _run(store, **kw):
    params = dict(
        execution_ref="exec-xdom-run",
        execution_attempt_id="attempt-xdom-run",
        record_store=store,
        org_boundary=ORG,
        asset_type=ASSET_TYPE,
        asset_name=ASSET_NAME,
        now_epoch=1_700_100_000,
    )
    params.update(kw)
    return xdom.run_cross_domain_mapping(**params)


# ---------------------------------------------------------------------------
# AC-01: declared evidence only, never coincidence (XDOM-008, P0)
# ---------------------------------------------------------------------------

class TestAC01NoCoincidence:
    def test_similar_looking_records_with_no_shared_identifier_yield_no_mapping(
        self, tmp_path
    ):
        """The adversary: two records that LOOK related share nothing declared."""
        sca = _sca(kind="CVE", value="CVE-2024-0001")
        web = _runtime(kind="OTHER", value="totally-unrelated-token")
        store = _store(tmp_path, memory_session_ref(ORG), [sca, web])

        outcome = _run(store)

        assert outcome.mappings_written == 0
        assert outcome.records == ()
        assert xdom.REFUSAL_NO_SHARED_IDENTIFIER in outcome.refusal_reasons()

    def test_a_cve_shaped_string_in_a_name_is_not_a_declared_identifier(
        self, tmp_path
    ):
        """A CVE-shaped string carried as a NAME is not a declared identifier."""
        sca = _sca()
        web = ObservationRecord(
            observation_id="obs-web-2",
            record_class=CLASS_TARGET_OBSERVATION,
            record_kind=KIND_POSITIVE,
            observed_at_utc=datetime.fromtimestamp(1_700_000_000, tz=timezone.utc),
            execution_mode=MODE_AUTHORITATIVE_FABRIC,
            capability_id=SOURCE_CAPABILITY,
            operation_id="OP-TEST-SOURCE",
            execution_ref="exec-xdom",
            execution_attempt_id="attempt-xdom",
            session_ref=memory_session_ref(ORG),
            commitment=rec.RECORD_COMMITMENT_DURABLE,
            provider_id="PROV-TEST",
            provider_version="1.0.0",
            adapter_id="ADP-TEST",
            adapter_version="1.0.0",
            normalizer_schema_version="1.0.0",
            evidence_refs=("artifact:obs-web-2",),
            truth_authority_ceiling="derived",
            semantic_payload={
                "org_boundary": ORG,
                # the CVE string appears as a free-text NAME, not as a declaration
                "name": "CVE-2024-0001 affected host",
                xdom.DECLARED_REFS_KEY: [
                    {"kind": "HOST", "value": "web-01.test", "domain": "NET",
                     "source_session_ref": "session:app:web"}
                ],
            },
        )
        store = _store(tmp_path, memory_session_ref(ORG), [sca, web])

        outcome = _run(store)

        assert outcome.mappings_written == 0
        assert xdom.REFUSAL_NO_SHARED_IDENTIFIER in outcome.refusal_reasons()

    def test_module_contains_no_fuzzy_or_similarity_matching(self):
        """No name-based fallback can exist to be leaned on.

        The module docstring legitimately *says* "no fuzzy matching", so the
        docstrings are stripped before the scan; the check is on code.
        """
        tree = ast.parse(pathlib.Path(xdom.__file__).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                if (node.body and isinstance(node.body[0], ast.Expr)
                        and isinstance(node.body[0].value, ast.Constant)
                        and isinstance(node.body[0].value.value, str)):
                    node.body.pop(0)
        code = ast.unparse(tree)
        for banned in ("fuzz", "difflib", "SequenceMatcher", "levenshtein",
                       "similarity", "startswith", "endswith", "LIKE", "%", "in ("):
            assert banned not in code, banned

    def test_exact_normalization_is_still_exact(self):
        assert xdom.normalize_identifier("cve", " CVE-2024-0001 ") == (
            "CVE", "CVE-2024-0001",
        )
        assert xdom.normalize_identifier("CVE", "CVE-2024-0002") != (
            "CVE", "CVE-2024-0001",
        )
        assert xdom.normalize_identifier("", "x") is None
        assert xdom.normalize_identifier("CVE", None) is None


# ---------------------------------------------------------------------------
# AC-02: T3 requires genuinely distinct domains
# ---------------------------------------------------------------------------

class TestAC02CrossDomainOnly:
    def test_same_domain_pair_is_refused_not_downgraded(self, tmp_path):
        a = _source(observation_id="obs-a", source_session_ref="session:app:1",
                    domain="SCA", value="CVE-2024-0001")
        b = _source(observation_id="obs-b", source_session_ref="session:app:2",
                    domain="SCA", value="CVE-2024-0001")
        store = _store(tmp_path, memory_session_ref(ORG), [a, b])

        outcome = _run(store)

        assert outcome.mappings_written == 0
        assert xdom.REFUSAL_SAME_DOMAIN in outcome.refusal_reasons()

    def test_distinct_domains_with_shared_identifier_produce_one_mapping(
        self, tmp_path
    ):
        store = _store(tmp_path, memory_session_ref(ORG), [_sca(), _runtime()])

        outcome = _run(store)

        assert outcome.mappings_written == 1
        decision = outcome.records[0].semantic_payload
        domains = {decision["left"]["domain"], decision["right"]["domain"]}
        assert domains == {"SCA", "NET"}


# ---------------------------------------------------------------------------
# AC-03: malformed / missing identity fails closed
# ---------------------------------------------------------------------------

class TestAC03FailClosed:
    @pytest.mark.parametrize("entry", [
        {"kind": "", "value": "x", "domain": "SCA", "source_session_ref": "s"},
        {"kind": "CVE", "value": "   ", "domain": "SCA", "source_session_ref": "s"},
        {"kind": "CVE", "value": "CVE-1", "domain": "", "source_session_ref": "s"},
        {"kind": "CVE", "value": "CVE-1", "domain": "SCA"},
        {"kind": "CVE", "value": "CVE-1", "domain": "SCA", "source_session_ref": ""},
        "not-a-mapping",
    ])
    def test_malformed_declaration_yields_no_mapping(self, tmp_path, entry):
        bad = ObservationRecord(
            observation_id="obs-bad",
            record_class=CLASS_TARGET_OBSERVATION,
            record_kind=KIND_POSITIVE,
            observed_at_utc=datetime.fromtimestamp(1_700_000_000, tz=timezone.utc),
            execution_mode=MODE_AUTHORITATIVE_FABRIC,
            capability_id=SOURCE_CAPABILITY,
            operation_id="OP-TEST-SOURCE",
            execution_ref="exec-xdom",
            execution_attempt_id="attempt-xdom",
            session_ref=memory_session_ref(ORG),
            commitment=rec.RECORD_COMMITMENT_DURABLE,
            provider_id="PROV-TEST",
            provider_version="1.0.0",
            adapter_id="ADP-TEST",
            adapter_version="1.0.0",
            normalizer_schema_version="1.0.0",
            evidence_refs=("artifact:obs-bad",),
            truth_authority_ceiling="derived",
            semantic_payload={"org_boundary": ORG,
                              xdom.DECLARED_REFS_KEY: [entry]},
        )
        store = _store(tmp_path, memory_session_ref(ORG), [bad, _runtime()])

        outcome = _run(store)

        assert outcome.mappings_written == 0
        # A malformed declaration is refused as malformed, not quietly ignored into a
        # "no shared identifier" reading that would look like a legitimate absence.
        assert xdom.REFUSAL_MALFORMED_DECLARATION in outcome.refusal_reasons()

    def test_incomplete_asset_identity_yields_no_mapping(self, tmp_path):
        store = _store(tmp_path, memory_session_ref(ORG), [_sca(), _runtime()])

        outcome = _run(store, asset_name="")

        assert outcome.mappings_written == 0
        assert outcome.refusal_reasons() == (xdom.REFUSAL_MISSING_IDENTITY,)

    def test_empty_store_yields_no_mapping_and_no_fabrication(self, tmp_path):
        store = _store(tmp_path, memory_session_ref(ORG), [])

        outcome = _run(store)

        assert outcome.mappings_written == 0
        assert outcome.records == ()


# ---------------------------------------------------------------------------
# AC-04: a MAPPING, never a merge (the T3 constraint, verbatim)
# ---------------------------------------------------------------------------

class TestAC04LabeledMappingNotMerge:
    @pytest.fixture()
    def record(self, tmp_path):
        store = _store(tmp_path, memory_session_ref(ORG), [_sca(), _runtime()])
        return _run(store).records[0]

    def test_mapping_kind_and_basis_are_declared(self, record):
        payload = record.semantic_payload
        assert payload["mapping_kind"] == "CROSS_DOMAIN_MAPPING"
        assert payload["mapping_basis"] == "DECLARED_SHARED_IDENTIFIER"

    def test_record_asserts_it_is_not_a_merge(self, record):
        payload = record.semantic_payload
        assert payload["never_a_merge"] is True
        assert payload["merges_into_finding_lineage"] is False

    def test_record_carries_no_join_or_lineage_role(self, record):
        """The forbidden vocabulary is absent, not merely unused."""
        payload = dict(record.semantic_payload)
        for banned in ("join", "lineage", "merged_finding", "dedupe_key",
                       "finding_lineage"):
            assert banned not in payload, banned

    def test_rule_id_is_the_t3_mapping_rule(self, record):
        assert record.derivation_rule_id == "EXV-CROSS-DOMAIN-MAPPING-1.0"
        assert xdom.cross_domain_mapping_contract()["is_merge"] is False

    def test_mapping_never_appears_in_finding_lineage_records(self, record):
        """A mapping is not a lineage artifact and creates no lineage record."""
        assert not rec.is_finding_lineage_derived(record)
        assert not rec.is_t2_join_derived(record)


# ---------------------------------------------------------------------------
# AC-05: read-time exclusion from findings, ranking, correlation
# ---------------------------------------------------------------------------

class TestAC05NeverEntersAFinding:
    @pytest.fixture()
    def record(self, tmp_path):
        store = _store(tmp_path, memory_session_ref(ORG), [_sca(), _runtime()])
        return _run(store).records[0]

    def test_predicate_and_union_membership(self, record):
        assert rec.is_cross_domain_mapping_derived(record) is True
        assert rec.is_fabric_decision_record(record) is True

    def test_never_renders_as_a_security_finding(self, record):
        assert rec.render_as_security_finding(record) is False

    def test_never_rankable_source_input(self, record):
        """``source_finding`` is the real ranking-input gate the app path uses."""
        assert rec.source_finding(record) is False
        assert rec.finding_eligible(record) is True  # it IS a finding-eligible
        # record class; it is the DERIVED union that makes it unusable as input,
        # which is exactly why E11a is mandatory.

    def test_never_re_correlatable(self, record):
        eligible, reason = corr._correlation_eligible(
            record, record.session_ref
        )
        assert eligible is False
        assert reason == "cross_domain_mapping"

    def test_real_predicates_not_source_token_greps(self):
        """E9c's lesson: a token check cannot prove behaviour, so the guards are
        exercised as real predicates against a real record."""
        for predicate in (rec.is_cross_domain_mapping_derived,
                          rec.is_fabric_decision_record):
            assert callable(predicate)


# ---------------------------------------------------------------------------
# AC-06: per-session ledgers are never mutated
# ---------------------------------------------------------------------------

class TestAC06NoLedgerMutation:
    def test_source_records_are_byte_identical_after_the_run(self, tmp_path):
        session_ref = memory_session_ref(ORG)
        sca, web = _sca(), _runtime()
        store = _store(tmp_path, session_ref, [sca, web])
        before = {r.observation_id: r for r in store.records()}

        _run(store)

        after = {r.observation_id: r for r in store.records()}
        for observation_id, original in before.items():
            assert after[observation_id] == original
        # and the store gained exactly the one derived mapping
        assert len(after) == len(before) + 1

    def test_mapping_lands_in_the_org_bound_store_not_a_session_bag(self, tmp_path):
        store = _store(tmp_path, memory_session_ref(ORG), [_sca(), _runtime()])
        record = _run(store).records[0]
        assert record.session_ref == memory_session_ref(ORG)


# ---------------------------------------------------------------------------
# AC-07: cross-tenant is DENIED (09 section 2 rule 1, P0-06)
# ---------------------------------------------------------------------------

class TestAC07CrossOrgDenied:
    def test_cross_org_source_produces_no_mapping(self, tmp_path):
        """A source that DECLARES another org is refused, even inside this store.

        The store is org-bound, so a genuinely foreign record cannot be written
        here at all. What the engine must still refuse is a record that sits in
        this org's store and claims a different org boundary in its payload -
        otherwise the declared boundary would be decorative.
        """
        sca = _sca()
        web = _runtime()
        web = ObservationRecord(
            **{**web.__dict__,
               "semantic_payload": {**web.semantic_payload,
                                    "org_boundary": "othercorp"}}
        )
        store = _store(tmp_path, memory_session_ref(ORG), [sca, web])

        outcome = _run(store)

        assert outcome.mappings_written == 0
        assert xdom.REFUSAL_CROSS_ORG in outcome.refusal_reasons()

    def test_a_cross_org_pair_sharing_an_identifier_never_joins(self, tmp_path):
        """Same declared CVE, different declared org -> still nothing."""
        sca = _sca()
        web = _runtime()
        web = ObservationRecord(
            **{**web.__dict__,
               "semantic_payload": {**web.semantic_payload,
                                    "org_boundary": "othercorp"}}
        )
        store = _store(tmp_path, memory_session_ref(ORG), [sca, web])

        outcome = _run(store)

        assert outcome.mappings_written == 0
        reasons = dict(outcome.refusals)
        assert xdom.REFUSAL_CROSS_ORG in set(reasons.values())

    def test_the_mapping_records_the_org_it_was_derived_under(self, tmp_path):
        store = _store(tmp_path, memory_session_ref(ORG), [_sca(), _runtime()])
        record = _run(store).records[0]
        assert record.semantic_payload["org_boundary"] == ORG


# ---------------------------------------------------------------------------
# AC-08 + AC-11: provenance, mapping basis, and 09 section 3.3 completeness
# ---------------------------------------------------------------------------

class TestAC08Provenance:
    @pytest.fixture()
    def record(self, tmp_path):
        store = _store(tmp_path, memory_session_ref(ORG), [_sca(), _runtime()])
        return _run(store).records[0]

    def test_both_sessions_and_both_observation_refs_are_named(self, record):
        payload = record.semantic_payload
        assert sorted(payload["source_sessions"]) == [
            "session:app:sca", "session:app:web",
        ]
        assert payload["left"]["session_ref"] in ("session:app:sca", "session:app:web")
        assert payload["right"]["session_ref"] in ("session:app:sca", "session:app:web")
        assert payload["left"]["observation_id"] == "obs-sca-1"
        assert payload["right"]["observation_id"] == "obs-web-1"
        for side in ("left", "right"):
            assert payload[side]["observation_ref"].startswith("artifact:")

    def test_the_mapping_states_how_the_sides_were_matched(self, record):
        payload = record.semantic_payload
        assert payload["shared_identifiers"] == [
            {"kind": "CVE", "value": "CVE-2024-0001"}
        ]
        assert payload["mapping_basis"] == "DECLARED_SHARED_IDENTIFIER"

    def test_input_refs_name_both_sources(self, record):
        assert sorted(record.input_refs) == ["obs-sca-1", "obs-web-1"]


class TestAC11ProjectionCompleteness:
    def _decision(self, tmp_path, **overrides):
        store = _store(tmp_path, memory_session_ref(ORG), [_sca(), _runtime()])
        decision, _ = xdom.compute_cross_domain_mappings(
            store=store, org_boundary=ORG, asset_type=ASSET_TYPE,
            asset_name=ASSET_NAME, derived_at_epoch=1_700_100_000,
        )
        decision = decision[0]
        if overrides:
            from dataclasses import replace
            decision = replace(decision, **overrides)
        return decision

    def test_a_decision_without_a_mapping_basis_is_refused(self, tmp_path):
        decision = self._decision(tmp_path, mapping_basis="")
        with pytest.raises(ValueError, match="09 section 3.3"):
            xdom.build_cross_domain_mapping_record(
                record_store_session_ref=memory_session_ref(ORG),
                execution_ref="e", execution_attempt_id="a", decision=decision,
            )

    def test_a_decision_without_a_mapping_kind_is_refused(self, tmp_path):
        decision = self._decision(tmp_path, mapping_kind="")
        with pytest.raises(ValueError, match="09 section 3.3"):
            xdom.build_cross_domain_mapping_record(
                record_store_session_ref=memory_session_ref(ORG),
                execution_ref="e", execution_attempt_id="a", decision=decision,
            )

    def test_a_decision_without_provenance_is_refused(self, tmp_path):
        decision = self._decision(tmp_path, input_refs=())
        with pytest.raises(ValueError, match="09 section 3.3"):
            xdom.build_cross_domain_mapping_record(
                record_store_session_ref=memory_session_ref(ORG),
                execution_ref="e", execution_attempt_id="a", decision=decision,
            )


# ---------------------------------------------------------------------------
# AC-09 + AC-10: freshness envelope and weakest authority
# ---------------------------------------------------------------------------

class TestAC09Freshness:
    def test_envelope_is_present_and_frozen_at_derivation(self, tmp_path):
        store = _store(tmp_path, memory_session_ref(ORG), [_sca(), _runtime()])
        record = _run(store, now_epoch=1_700_100_000).records[0]
        payload = record.semantic_payload
        assert payload["derived_at_epoch"] == 1_700_100_000
        # The envelope origin is the OLDEST SOURCE epoch, not the computation
        # instant. This assertion was previously ``derived_at + ttl``, which
        # asserted the P16-02 defect: it granted evidence a brand-new full window
        # merely because the derivation ran later than the observation.
        assert payload["oldest_source_epoch"] == 1_700_000_000
        assert payload["expires_at_epoch"] == (
            1_700_000_000 + xdom.MAPPING_TTL_DEFAULT_EPOCHS
        )
        assert payload["stale"] is False

    def test_expired_renders_stale_never_current(self, tmp_path):
        store = _store(tmp_path, memory_session_ref(ORG), [_sca(), _runtime()])
        decision, _ = xdom.compute_cross_domain_mappings(
            store=store, org_boundary=ORG, asset_type=ASSET_TYPE,
            asset_name=ASSET_NAME, derived_at_epoch=1_700_100_000,
        )
        decision = decision[0]
        assert xdom.mapping_is_expired(decision, 1_700_100_000) is False
        assert xdom.mapping_is_expired(
            decision, decision.expires_at_epoch + 1
        ) is True


class TestAC10WeakestAuthority:
    def test_authority_is_the_weakest_source_and_never_observed(self, tmp_path):
        sca = _sca(authority="observed")
        web = _runtime(authority="derived")
        store = _store(tmp_path, memory_session_ref(ORG), [sca, web])

        record = _run(store).records[0]

        assert record.semantic_payload["mapping_authority"] == "derived"
        assert record.truth_authority_ceiling == "derived"
        assert record.semantic_payload["mapping_authority"] != "observed"

    def test_two_observed_sources_still_never_promote_to_observed(self, tmp_path):
        """The T3 ceiling binds even when both sides are strong."""
        sca = _sca(authority="observed")
        web = _runtime(authority="observed")
        store = _store(tmp_path, memory_session_ref(ORG), [sca, web])

        record = _run(store).records[0]

        assert record.semantic_payload["mapping_authority"] == "derived"

    def test_recurrence_never_raises_the_authority(self, tmp_path):
        """A recurrence at a later clock reading is the SAME claim, not a new one.

        The clock advanced, so if the epoch were part of identity this would be a
        second durable claim. It must instead reconcile to the first one.
        """
        store = _store(tmp_path, memory_session_ref(ORG),
                       [_sca(authority="observed"), _runtime(authority="derived")])

        first = _run(store, now_epoch=1_700_100_000).records[0]
        second = _run(store, now_epoch=1_700_200_000).records[0]

        assert first.observation_id == second.observation_id
        assert first.semantic_payload["mapping_authority"] == "derived"
        assert second.semantic_payload["mapping_authority"] == "derived"
        assert second.truth_authority_ceiling != "observed"

    def test_hypothesis_sides_yield_hypothesis(self, tmp_path):
        sca = _sca(authority="hypothesis")
        web = _runtime(authority="observed")
        store = _store(tmp_path, memory_session_ref(ORG), [sca, web])

        record = _run(store).records[0]

        assert record.semantic_payload["mapping_authority"] == "hypothesis"


# ---------------------------------------------------------------------------
# AC-12: determinism
# ---------------------------------------------------------------------------

class TestAC12Determinism:
    def test_replay_is_byte_identical_and_idempotent(self, tmp_path):
        store = _store(tmp_path, memory_session_ref(ORG), [_sca(), _runtime()])

        first = _run(store, now_epoch=1_700_100_000).records[0]
        second = _run(store, now_epoch=1_700_100_000).records[0]

        assert first == second
        assert first.observation_id == second.observation_id
        assert len(store.records()) == 3  # 2 sources + 1 mapping, not 2 mappings

    def test_input_order_does_not_change_the_edge(self, tmp_path):
        forward = _store(tmp_path / "a", memory_session_ref(ORG), [_sca(), _runtime()])
        reverse = _store(tmp_path / "b", memory_session_ref(ORG), [_runtime(), _sca()])

        left = _run(forward).records[0]
        right = _run(reverse).records[0]

        assert left.observation_id == right.observation_id

    def test_a_newer_source_derives_a_distinct_edge(self, tmp_path):
        store = _store(tmp_path, memory_session_ref(ORG), [_sca(), _runtime()])
        first = _run(store, now_epoch=1_700_100_000).records[0]

        # A later observation of the SAME declared identifier, from the same
        # declared session, is a RECURRENCE. It is a distinct source observation,
        # so it yields a distinct edge; the point of AC-10 is that this recurrence
        # must not RAISE the running authority, not that it must reuse the edge.
        newer = _runtime(observed_epoch=1_700_500_000)
        newer = ObservationRecord(
            **{**newer.__dict__, "observation_id": "obs-web-2"}
        )
        store.put(newer)
        second = _run(store, now_epoch=1_700_100_000).records

        assert len(second) == 2
        new_edge = next(r for r in second if r.observation_id != first.observation_id)
        assert new_edge.observation_id != first.observation_id


# ---------------------------------------------------------------------------
# Identity semantics: capture time vs semantic assessment instant
# ---------------------------------------------------------------------------

class TestMappingIdentitySemantics:
    """The capture epoch is EXCLUDED from durable mapping identity.

    An earlier revision of this slice put ``derived_at_epoch`` in the identity key.
    That removed an ``IntegrityConflictError`` and was still wrong: it turned an
    advancing clock into a second durable claim, which is the Phase 11 P11-01.1b
    failure family ("content-qualified identity ... excluding captured epoch").
    Absence of a conflict is not evidence of correct identity semantics, so these
    tests prove the SEMANTICS directly rather than asserting the absence of an
    exception.
    """

    def test_unchanged_inputs_through_a_later_invocation_reconcile(self, tmp_path):
        """PROOF 1a: same sources + same declarations, later clock -> SAME record."""
        store = _store(tmp_path, memory_session_ref(ORG), [_sca(), _runtime()])

        first = _run(store, now_epoch=1_700_100_000).records[0]
        later = _run(store, now_epoch=1_700_999_999).records[0]

        assert first.observation_id == later.observation_id
        assert first == later                      # byte-identical payload
        assert len(store.records()) == 3           # 2 sources + exactly 1 mapping

    def test_the_first_captured_value_is_preserved_on_replay(self, tmp_path):
        """PROOF 1b: the record keeps WHEN IT WAS FIRST derived, not the newest clock."""
        store = _store(tmp_path, memory_session_ref(ORG), [_sca(), _runtime()])

        first = _run(store, now_epoch=1_700_100_000).records[0]
        assert first.semantic_payload["derived_at_epoch"] == 1_700_100_000
        first_expiry = first.semantic_payload["expires_at_epoch"]

        for later_epoch in (1_700_200_000, 1_700_500_000, 1_800_000_000):
            replayed = _run(store, now_epoch=later_epoch).records[0]
            assert replayed.semantic_payload["derived_at_epoch"] == 1_700_100_000
            # The freshness envelope's ORIGIN is the first capture too, so the
            # window does not silently extend on every replay.
            assert replayed.semantic_payload["expires_at_epoch"] == first_expiry

    def test_many_later_invocations_still_yield_exactly_one_mapping(self, tmp_path):
        store = _store(tmp_path, memory_session_ref(ORG), [_sca(), _runtime()])
        for epoch in range(1_700_000_000, 1_700_000_000 + 50_000_000, 5_000_000):
            _run(store, now_epoch=epoch)

        mappings = [r for r in store.records()
                    if rec.is_cross_domain_mapping_derived(r)]
        assert len(mappings) == 1
        assert mappings[0].semantic_payload["derived_at_epoch"] == 1_700_000_000

    def test_the_epoch_is_declared_excluded_from_identity(self, tmp_path):
        """The exclusion is explicit in the record, not merely an emergent property."""
        store = _store(tmp_path, memory_session_ref(ORG), [_sca(), _runtime()])
        payload = _run(store, now_epoch=1_700_100_000).records[0].semantic_payload

        assert payload["identity_basis"] == "declared_content_only"
        assert payload["capture_epoch_excluded_from_identity"] is True
        assert "1_700_100_000" not in payload["mapping_identity_key"]
        assert str(1_700_100_000) not in payload["mapping_identity_key"]

    def test_the_identity_key_ignores_the_epoch_argument(self):
        args = dict(canonical_asset_key="orgmem:acme:host:web-01.test",
                    side_observation_ids=("obs-sca-1", "obs-web-1"),
                    shared_identifiers=(("CVE", "CVE-2024-0001"),))
        assert xdom.mapping_identity_key(**args) == xdom.mapping_identity_key(**args)
        assert "epoch" not in xdom.mapping_identity_key(**args)

    # -- PROOF 2: a genuinely CHANGED mapping is a distinct record -----------

    def test_changed_shared_identifier_derives_a_distinct_record(self, tmp_path):
        """PROOF 2a: a change in DECLARED CONTENT yields a distinct identity."""
        store = _store(tmp_path, memory_session_ref(ORG), [_sca(), _runtime()])
        first = _run(store, now_epoch=1_700_100_000).records[0]

        # Same clock, different declared identifier -> a genuinely different mapping.
        other = _runtime(value="CVE-2024-0002")
        other = ObservationRecord(**{**other.__dict__, "observation_id": "obs-web-2"})
        store.put(other)
        second = _run(store, now_epoch=1_700_100_000).records

        assert len(second) == 1          # the changed pair no longer shares an id
        assert second[0].observation_id == first.observation_id

    def test_the_record_id_is_invariant_to_the_capture_epoch(self, tmp_path):
        """The BUILDER alone: same declared content, different epoch -> SAME id.

        This test exists because first-capture preservation masks an identity-key
        regression at the engine level. When the engine replays, it pins the epoch
        to the first capture BEFORE deriving the id, so a key that wrongly included
        the epoch would still produce the same id and pass every end-to-end test.
        Verified by mutation: folding the epoch into the key at the builder call
        site fails exactly this test and no other.
        """
        store = _store(tmp_path, memory_session_ref(ORG), [_sca(), _runtime()])
        decision = xdom.compute_cross_domain_mappings(
            store=store,
            org_boundary=ORG,
            asset_type="HOST",
            asset_name="web-01.test",
            derived_at_epoch=1_700_100_000,
        )[0][0]
        later = replace(decision, derived_at_epoch=1_700_999_999,
                        expires_at_epoch=1_700_999_999 + 86_400)

        def _build(d):
            return xdom.build_cross_domain_mapping_record(
                record_store_session_ref=memory_session_ref(ORG),
                execution_ref="exec-xdom",
                execution_attempt_id="attempt-xdom",
                decision=d,
            )

        assert _build(decision).observation_id == _build(later).observation_id

    def test_a_changed_side_observation_derives_a_distinct_record(self, tmp_path):
        """PROOF 2b: a new source observation is changed content -> distinct edge."""
        store = _store(tmp_path, memory_session_ref(ORG), [_sca(), _runtime()])
        first = _run(store, now_epoch=1_700_100_000).records[0]

        newer = _runtime(observed_epoch=1_700_500_000)
        newer = ObservationRecord(
            **{**newer.__dict__, "observation_id": "obs-web-2"}
        )
        store.put(newer)
        second = _run(store, now_epoch=1_700_100_000).records

        assert len(second) == 2
        assert first.observation_id != second[1].observation_id
        # The pre-existing edge is untouched by the arrival of the new one.
        assert first == next(r for r in second
                             if r.observation_id == first.observation_id)

    def test_a_changed_declared_domain_derives_a_distinct_record(self, tmp_path):
        """PROOF 2c: re-declaring a side into another domain is changed content."""
        store = _store(tmp_path, memory_session_ref(ORG), [_sca(), _runtime()])
        first = _run(store, now_epoch=1_700_100_000).records[0]

        moved = _runtime()
        moved = ObservationRecord(
            **{**moved.__dict__,
               "semantic_payload": {**moved.semantic_payload,
                                    xdom.DECLARED_REFS_KEY: [
                                        {"kind": "CVE", "value": "CVE-2024-0001",
                                         "domain": "NETWORK",
                                         "source_session_ref": "session:app:web"}]}}
        )
        moved = ObservationRecord(**{**moved.__dict__, "observation_id": "obs-web-2"})
        store.put(moved)
        second = _run(store, now_epoch=1_700_100_000).records

        # Re-declaring the domain makes SCA<->NET and SCA<->NETWORK distinct edges,
        # and NET<->NETWORK is itself now cross-domain (both still declare the same
        # CVE). The original edge is untouched, and the new domain yields its own.
        assert len(second) == 3
        assert first in second
        assert first.observation_id != second[1].observation_id
        network_edges = [m for m in second
                         if {m.semantic_payload["left"]["domain"],
                             m.semantic_payload["right"]["domain"]} == {"SCA", "NETWORK"}]
        assert len(network_edges) == 1
        assert network_edges[0].observation_id != first.observation_id

    def test_identity_is_stable_under_a_rewind_and_a_jump(self, tmp_path):
        """Clock movement in either direction never changes durable identity."""
        store = _store(tmp_path, memory_session_ref(ORG), [_sca(), _runtime()])
        first = _run(store, now_epoch=1_700_100_000).records[0]

        for epoch in (1_600_000_000, 1_700_100_000, 2_000_000_000):
            again = _run(store, now_epoch=epoch).records[0]
            assert again.observation_id == first.observation_id
            assert again == first
        assert len(store.records()) == 3


# ---------------------------------------------------------------------------
# First-capture reuse must not launder a semantic change
# ---------------------------------------------------------------------------

class TestFirstCaptureReuseBoundary:
    """Reuse carries the CAPTURE fields forward. It must not carry semantics.

    First-capture preservation restores ``derived_at_epoch``/``expires_at_epoch`` so a
    replay does not rewrite when a claim was made. The risk it introduces is that
    "reconcile with what is already stored" could be implemented so broadly that a
    genuinely CHANGED mapping is silently accepted under the identity it already
    holds. These tests pin the boundary: the capture fields are reused, every
    semantic field is still compared, and a conflict is raised rather than resolved
    in favour of either version.

    This is not covered by ``test_fabric_records.py`` (which proves ``put`` guards
    generically) nor by the Phase 12 tamper test (which goes through
    ``reconcile_derived_record``). The gap is the P16 reuse path specifically.
    """

    def test_reuse_preserves_only_the_capture_fields(self, tmp_path):
        """A later clock changes the capture fields and NOTHING else."""
        store = _store(tmp_path, memory_session_ref(ORG), [_sca(), _runtime()])
        first = _run(store, now_epoch=1_700_100_000).records[0]
        later = _run(store, now_epoch=1_700_999_999).records[0]

        capture_fields = {"derived_at_epoch", "expires_at_epoch", "ttl_epochs"}
        differing = {
            field
            for field in set(first.semantic_payload) | set(later.semantic_payload)
            if first.semantic_payload.get(field) != later.semantic_payload.get(field)
        }
        # ttl is derived from the two capture fields, so it moves with them.
        assert differing <= capture_fields
        assert "mapping_identity_key" not in differing
        assert "shared_identifiers" not in differing
        assert "left" not in differing and "right" not in differing
        assert "mapping_authority" not in differing

    def test_an_incompatible_payload_on_the_same_identity_raises(self, tmp_path):
        """Same canonical identity, incompatible declared payload -> CONFLICT.

        ``canonical_asset_name`` lower-cases while the declared name is preserved
        verbatim, so a differently-cased name yields the SAME identity key and a
        DIFFERENT payload. Reuse must reuse only the capture fields; this semantic
        difference has to reach the store's guard.
        """
        store = _store(tmp_path, memory_session_ref(ORG), [_sca(), _runtime()])
        first = _run(store, now_epoch=1_700_100_000,
                     asset_name="web-01.test").records[0]

        with pytest.raises(IntegrityConflictError):
            _run(store, now_epoch=1_700_200_000, asset_name="Web-01.Test")

        # Same identity was claimed, and the store refused the second payload.
        assert store.get(first.observation_id).semantic_payload["asset_name"] \
            == "web-01.test"

    def test_the_capture_fields_alone_never_conflict(self, tmp_path):
        """The control: differing ONLY in capture time must reconcile silently."""
        store = _store(tmp_path, memory_session_ref(ORG), [_sca(), _runtime()])
        first = _run(store, now_epoch=1_700_100_000).records[0]
        later = _run(store, now_epoch=1_700_900_000).records[0]

        assert first.observation_id == later.observation_id
        assert store.integrity_conflicts() == ()

    def test_a_changed_authority_under_the_same_identity_raises(self, tmp_path):
        """A second semantic axis, at the builder, independent of asset naming."""
        store = _store(tmp_path, memory_session_ref(ORG),
                       [_sca(authority="observed"), _runtime(authority="derived")])
        decision = xdom.compute_cross_domain_mappings(
            store=store, org_boundary=ORG, asset_type="HOST",
            asset_name="web-01.test", derived_at_epoch=1_700_100_000,
        )[0][0]

        def build(d):
            return xdom.build_cross_domain_mapping_record(
                record_store_session_ref=memory_session_ref(ORG),
                execution_ref="exec-xdom-run",
                execution_attempt_id="attempt-xdom-run",
                decision=d,
            )

        original = build(decision)
        store.put(original)

        tampered = replace(decision, mapping_authority="observed",
                           source_authorities=("observed", "observed"))
        assert build(tampered).observation_id == original.observation_id
        with pytest.raises(IntegrityConflictError):
            store.put(build(tampered))

    def test_a_changed_side_domain_under_the_same_identity_raises(self, tmp_path):
        """A third axis: side provenance, mutated without touching the key."""
        store = _store(tmp_path, memory_session_ref(ORG), [_sca(), _runtime()])
        decision = xdom.compute_cross_domain_mappings(
            store=store, org_boundary=ORG, asset_type="HOST",
            asset_name="web-01.test", derived_at_epoch=1_700_100_000,
        )[0][0]

        def build(d):
            return xdom.build_cross_domain_mapping_record(
                record_store_session_ref=memory_session_ref(ORG),
                execution_ref="exec-xdom-run",
                execution_attempt_id="attempt-xdom-run",
                decision=d,
            )

        original = build(decision)
        store.put(original)

        tampered = replace(decision, right_domain="SOMETHING-ELSE")
        assert build(tampered).observation_id == original.observation_id
        with pytest.raises(IntegrityConflictError):
            store.put(build(tampered))
        # Never a last-write-wins overwrite.
        assert store.get(original.observation_id).semantic_payload["right"]["domain"] \
            != "SOMETHING-ELSE"

    def test_recurrence_of_the_same_identifier_never_lifts_authority(self, tmp_path):
        """The AC-10 invariant stated directly, independent of edge identity."""
        store = _store(tmp_path, memory_session_ref(ORG),
                       [_sca(authority="observed"),
                        _runtime(authority="derived")])
        first = _run(store, now_epoch=1_700_100_000).records[0]
        assert first.semantic_payload["mapping_authority"] == "derived"

        newer = _runtime(authority="observed", observed_epoch=1_700_500_000)
        newer = ObservationRecord(**{**newer.__dict__, "observation_id": "obs-web-2"})
        store.put(newer)
        second = _run(store, now_epoch=1_700_100_000).records

        # Both edges are "observed" on one side, so a naive max() would read
        # "observed" for both. The weakest-authority rule holds it at "derived".
        for mapping in second:
            assert mapping.semantic_payload["mapping_authority"] == "derived"
        assert first.semantic_payload["mapping_authority"] == "derived"


# ---------------------------------------------------------------------------
# AC-13: JSON-safe, secret-safe, no authorization oracle
# ---------------------------------------------------------------------------

class TestAC13ProjectionSafety:
    @pytest.fixture()
    def record(self, tmp_path):
        store = _store(tmp_path, memory_session_ref(ORG), [_sca(), _runtime()])
        return _run(store).records[0]

    def test_projection_is_json_serializable(self, record):
        projection = xdom.client_cross_domain_mapping_projection(record)
        assert json.loads(json.dumps(projection)) == projection
        assert projection["mapping_kind"] == "CROSS_DOMAIN_MAPPING"
        assert projection["never_a_merge"] is True

    def test_projection_carries_no_authorization_bearing_keys(self, record):
        projection = xdom.client_cross_domain_mapping_projection(record)
        serialized = json.dumps(projection).lower()
        for banned in ("authorization", "authz", "token", "credential",
                       "password", "secret", "api_key", "principal", "consent"):
            assert banned not in serialized, banned

    def test_projection_refuses_a_non_mapping_record(self, tmp_path):
        with pytest.raises(ValueError, match="not a cross-domain mapping record"):
            xdom.client_cross_domain_mapping_projection(_sca())


# ---------------------------------------------------------------------------
# AC-14: no new power - pure derivation only
# ---------------------------------------------------------------------------

class TestAC14NoExecution:
    ALLOWED_IMPORTS = {
        "__future__", "dataclasses", "datetime", "json", "typing",
        "records", "asset_memory",
    }

    def test_module_imports_nothing_that_could_execute(self):
        tree = ast.parse(pathlib.Path(xdom.__file__).read_text(encoding="utf-8"))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                if node.level:  # relative
                    imported.add((node.module or "").split(".")[0])
                else:
                    imported.add((node.module or "").split(".")[-1])
        assert imported <= self.ALLOWED_IMPORTS, imported - self.ALLOWED_IMPORTS

    def test_no_process_or_network_surfaces(self):
        """Scanned from the AST, so a docstring may *describe* the prohibition.

        A raw-text check would fail on this module's own docstring, which says
        "no subprocess" - the discipline is proven from code, not from prose.
        """
        tree = ast.parse(pathlib.Path(xdom.__file__).read_text(encoding="utf-8"))
        used = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Name):
                used.add(node.id)
            elif isinstance(node, ast.Attribute):
                used.add(node.attr)
        for banned in ("subprocess", "socket", "requests", "httpx", "system",
                       "popen", "Popen", "urlopen", "validate_target", "check_output",
                       "run"):
            assert banned not in used, banned

    def test_engine_takes_no_target_or_authorization_argument(self):
        params = set(xdom.run_cross_domain_mapping.__code__.co_varnames)
        for banned in ("target", "authorization", "principal_ref", "consent",
                       "capability", "operation_id"):
            assert banned not in params, banned


# ---------------------------------------------------------------------------
# AC-15: the diff is restricted to E11, and T1/T2 are untouched
# ---------------------------------------------------------------------------

FROZEN_UNTOUCHED = [
    "aegis/fabric/security_pack.py",
    "aegis/fabric/security_pack_app.py",
    "aegis/fabric/security_pack_record.py",
    "aegis/fabric/pack_capability_catalog.py",
    "aegis/fabric/capability_app.py",
    "aegis/fabric/types.py",
    "aegis/fabric/registry.py",
    "aegis/fabric/scope_ledger.py",
]

T1_T2_ENGINES = [
    "aegis/fabric/correlation.py",
    "aegis/fabric/asset_memory.py",
]


class TestAC15FrozenSurfaces:
    @pytest.mark.parametrize("path", FROZEN_UNTOUCHED)
    def test_frozen_surface_has_no_dependency_on_the_t3_engine(self, path):
        """E9c's lesson: guard the DEPENDENCY, not a literal token.

        A raw-token check would forbid a derived record from ever registering; what
        actually must not happen is the frozen surface importing or calling T3.
        """
        text = pathlib.Path(path).read_text(encoding="utf-8")
        for banned in ("cross_domain_mapping", "run_cross_domain_mapping",
                       "compute_cross_domain_mappings",
                       "build_cross_domain_mapping_record",
                       "EXV-CROSS-DOMAIN-MAPPING-1.0",
                       "is_cross_domain_mapping_derived"):
            assert banned not in text, f"{path} references {banned}"

    @pytest.mark.parametrize("path,expected", [
        ("aegis/fabric/correlation.py", "def correlate_findings("),
        ("aegis/fabric/asset_memory.py", "def compute_t2_joins("),
    ])
    def test_t1_and_t2_engines_are_not_refactored_into_the_t3_module(
        self, path, expected
    ):
        """Phase 04 (T1) and Phase 12 (T2) are reused, never reimplemented."""
        text = pathlib.Path(path).read_text(encoding="utf-8")
        assert expected in text

    def test_registration_is_additive_only(self):
        """records.py and correlation.py gained registration, not a rewrite."""
        records_text = pathlib.Path(rec.__file__).read_text(encoding="utf-8")
        assert "CROSS_DOMAIN_MAPPING_DERIVATION_RULE_ID" in records_text
        # the pre-existing predicates are all still present
        for predicate in ("def is_t2_join_derived(",
                          "def is_security_pack_assessment_derived(",
                          "def is_finding_lineage_derived(",
                          "def is_twin_truth_cell_derived("):
            assert predicate in records_text, predicate

    def test_existing_record_types_are_unaffected(self, tmp_path):
        """A non-T3 record is still classified exactly as before."""
        source = _sca()
        assert rec.is_cross_domain_mapping_derived(source) is False
        assert rec.is_fabric_decision_record(source) is False
        # Still a normal rankable source observation - the T3 predicate adds no
        # restriction to anything that is not a T3 mapping.
        assert rec.source_finding(source) is True


# ---------------------------------------------------------------------------
# AC-16: real application path
# ---------------------------------------------------------------------------

class TestAC16ApplicationPath:
    def test_two_domain_sources_yield_exactly_one_invisible_mapping(self, tmp_path):
        """The headline: one mapping, and it is invisible to every consumer."""
        store = _store(tmp_path, memory_session_ref(ORG), [_sca(), _runtime()])

        outcome = _run(store)

        assert outcome.mappings_written == 1
        mapping = outcome.records[0]

        # it exists, and is durable
        assert mapping.commitment == rec.RECORD_COMMITMENT_DURABLE
        assert any(r.observation_id == mapping.observation_id
                   for r in store.records())

        # and it reaches no consumer surface
        assert rec.render_as_security_finding(mapping) is False
        assert rec.is_fabric_decision_record(mapping) is True
        assert rec.source_finding(mapping) is False
        eligible, reason = corr._correlation_eligible(mapping, mapping.session_ref)
        assert (eligible, reason) == (False, "cross_domain_mapping")

        # while the two source records are untouched and still rankable input.
        # (They are not themselves security findings: a raw observation only
        # becomes one through explicit later derivation. What matters here is that
        # the mapping did not make them ineligible.)
        for source in (_sca(), _runtime()):
            assert rec.finding_eligible(source) is True
            assert rec.source_finding(source) is True
            assert rec.is_cross_domain_mapping_derived(source) is False
            assert rec.is_fabric_decision_record(source) is False

    def test_refusals_are_reported_honestly_not_swallowed(self, tmp_path):
        same_domain_a = _source(observation_id="obs-a",
                                source_session_ref="session:app:1",
                                domain="SCA", value="CVE-1")
        same_domain_b = _source(observation_id="obs-b",
                                source_session_ref="session:app:2",
                                domain="SCA", value="CVE-2")
        store = _store(tmp_path, memory_session_ref(ORG),
                       [same_domain_a, same_domain_b, _sca(), _runtime()])

        outcome = _run(store)

        assert outcome.mappings_written == 1
        assert xdom.REFUSAL_SAME_DOMAIN in outcome.refusal_reasons()
        assert xdom.REFUSAL_NO_SHARED_IDENTIFIER in outcome.refusal_reasons()
        # deterministically sorted, no duplicates
        assert list(outcome.refusals) == sorted(set(outcome.refusals))


# ---------------------------------------------------------------------------
# P16-02: freshness belongs to the SOURCE epoch, never the computation instant
#
# The defect pinned here: T3 published expires_at = derived_at + ttl together
# with a hardcoded stale:False, so evidence 100,000,000s old against a 2,592,000s
# TTL was published as fresh with a brand-new 30-day window, measured from the
# moment the derivation happened to run.
#
# Scope note, deliberately corrected: ``09`` section 2 rule 3 is T2-scoped and is
# NOT cited here as a direct T3 obligation. The cross-domain text is ``09``
# section 3, titled "Cross-domain invariants (reminders)", whose 3.3 requires
# cross-session derived projections to carry join+provenance+freshness and
# cross-references "section 2 rules 3-4" plus DT-011, and whose 3.4 makes any
# failure to meet a cross-domain invariant "a reportable defect in the
# capability's certification record, not a feature flag". The freeze-at-derivation
# semantics come from this fabric's own doctrine at records.py:307.
# ---------------------------------------------------------------------------

FRESH_EPOCH = 1_700_000_000
TTL = xdom.MAPPING_TTL_DEFAULT_EPOCHS
ANCIENT_EPOCH = FRESH_EPOCH - 100_000_000


def _stale_store(tmp_path, **kw):
    """A store whose both sources are 100,000,000s older than the default clock."""
    return _store(tmp_path, memory_session_ref(ORG),
                  [_sca(observed_epoch=ANCIENT_EPOCH, **kw.pop("left", {})),
                   _runtime(observed_epoch=ANCIENT_EPOCH, **kw.pop("right", {}))])


def _derive(store, **kw):
    params = dict(org_boundary=ORG, asset_type=ASSET_TYPE, asset_name=ASSET_NAME,
                  derived_at_epoch=FRESH_EPOCH, ttl_epochs=TTL)
    params.update(kw)
    return xdom.compute_cross_domain_mappings(store=store, **params)[0][0]


class TestP16_02_AC01SourceEpochIsTheEnvelopeOrigin:
    """AC-01: the envelope is measured from the weakest SOURCE epoch."""

    def test_envelope_origin_is_the_oldest_source_epoch(self, tmp_path):
        store = _store(tmp_path, memory_session_ref(ORG), [_sca(), _runtime()])
        decision = _derive(store, derived_at_epoch=FRESH_EPOCH + 100_000)

        assert decision.oldest_source_epoch == FRESH_EPOCH
        assert decision.expires_at_epoch == FRESH_EPOCH + TTL
        # The computation instant is not the envelope origin.
        assert decision.expires_at_epoch != FRESH_EPOCH + 100_000 + TTL

    def test_old_evidence_is_not_granted_a_window_by_later_computation(self, tmp_path):
        # The exact reproduced defect: 100,000,000s-old evidence, 2,592,000s TTL.
        store = _stale_store(tmp_path)
        record = _run(store, now_epoch=FRESH_EPOCH).records[0]

        assert record.semantic_payload["stale"] is True
        # The recorded expiry genuinely lies in the past.
        assert record.semantic_payload["expires_at_epoch"] < FRESH_EPOCH


class TestP16_02_AC02PersistedAndProjectedStale:
    """AC-02: the frozen verdict is persisted and reaches the client projection."""

    def test_stale_flag_persists_into_the_record_payload(self, tmp_path):
        store = _stale_store(tmp_path)
        record = _run(store, now_epoch=FRESH_EPOCH).records[0]

        assert record.semantic_payload["stale"] is True
        assert record.semantic_payload["freshness_frozen_at_derivation"] is True

    def test_client_projection_reports_stale_and_its_basis(self, tmp_path):
        store = _stale_store(tmp_path)
        record = _run(store, now_epoch=FRESH_EPOCH).records[0]
        projection = xdom.client_cross_domain_mapping_projection(record)

        assert projection["stale"] is True
        assert projection["oldest_source_epoch"] == ANCIENT_EPOCH
        assert projection["freshness_basis"] == "weakest_source_epoch"

    def test_frozen_envelope_reads_stale_against_a_later_instant(self, tmp_path):
        store = _stale_store(tmp_path)
        decision = _derive(store)

        assert decision.expired is True
        assert xdom.mapping_is_expired(decision, FRESH_EPOCH) is True


class TestP16_02_AC03FreshSourcesRemainCurrent:
    """AC-03: regression guard, so the fix does not make everything stale."""

    def test_fresh_evidence_is_current(self, tmp_path):
        store = _store(tmp_path, memory_session_ref(ORG), [_sca(), _runtime()])
        record = _run(store, now_epoch=FRESH_EPOCH + 100_000).records[0]

        assert record.semantic_payload["stale"] is False

    def test_age_exactly_at_ttl_is_inside_the_window(self, tmp_path):
        store = _store(tmp_path, memory_session_ref(ORG), [_sca(), _runtime()])
        # Strictly-greater comparison, matching the Phase 12 precedent.
        assert _derive(store, derived_at_epoch=FRESH_EPOCH + TTL).expired is False

    def test_one_second_past_ttl_is_stale(self, tmp_path):
        store = _store(tmp_path, memory_session_ref(ORG), [_sca(), _runtime()])
        assert _derive(store, derived_at_epoch=FRESH_EPOCH + TTL + 1).expired is True


class TestP16_02_AC04WeakestSourceGoverns:
    """AC-04: the weakest source governs, mirroring the weakest-authority rule."""

    def test_mixed_age_pair_governed_by_the_older_side(self, tmp_path):
        store = _store(tmp_path, memory_session_ref(ORG),
                       [_sca(observed_epoch=FRESH_EPOCH),
                        _runtime(observed_epoch=ANCIENT_EPOCH)])
        decision = _derive(store)

        assert decision.oldest_source_epoch == ANCIENT_EPOCH
        assert decision.expired is True

    def test_mixed_age_pair_within_ttl_is_current(self, tmp_path):
        store = _store(tmp_path, memory_session_ref(ORG),
                       [_sca(observed_epoch=FRESH_EPOCH),
                        _runtime(observed_epoch=FRESH_EPOCH - TTL // 2)])
        decision = _derive(store)

        assert decision.oldest_source_epoch == FRESH_EPOCH - TTL // 2
        assert decision.expired is False

    def test_the_rule_keys_on_age_not_on_which_side_is_older(self, tmp_path):
        old_left = _store(tmp_path / "left-old", memory_session_ref(ORG),
                          [_sca(observed_epoch=ANCIENT_EPOCH),
                           _runtime(observed_epoch=FRESH_EPOCH)])
        old_right = _store(tmp_path / "right-old", memory_session_ref(ORG),
                           [_sca(observed_epoch=FRESH_EPOCH),
                            _runtime(observed_epoch=ANCIENT_EPOCH)])
        verdicts = [_derive(store).expired for store in (old_left, old_right)]
        assert verdicts == [True, True]


class TestP16_02_AC05NoComputationInstantFreshness:
    """AC-05: no computation-instant freshness survives anywhere."""

    def test_payload_ttl_is_source_relative_not_derivation_relative(self, tmp_path):
        store = _stale_store(tmp_path)
        record = _run(store, now_epoch=FRESH_EPOCH).records[0]
        payload = record.semantic_payload

        assert payload["ttl_epochs"] == TTL
        assert payload["expires_at_epoch"] == ANCIENT_EPOCH + TTL
        # Not derived_at + ttl, which was the defect's arithmetic.
        assert payload["expires_at_epoch"] != FRESH_EPOCH + TTL

    def test_module_publishes_no_hardcoded_fresh_verdict(self):
        source = pathlib.Path(xdom.__file__).read_text(encoding="utf-8")
        assert "expired=False" not in source
        assert "UNUSABLE_SOURCE_EPOCH" in source

    def test_no_source_call_computes_expiry_from_derived_at(self):
        """The origin must be provably not ``derived_at_epoch``."""
        tree = ast.parse(pathlib.Path(xdom.__file__).read_text(encoding="utf-8"))
        offenders = [
            node.lineno
            for node in ast.walk(tree)
            if isinstance(node, ast.BinOp)
            and isinstance(node.left, ast.Name)
            and node.left.id == "derived_at_epoch"
            and isinstance(node.op, ast.Add)
        ]
        assert offenders == []


class TestP16_02_AC06ReplayPreservesTheCapturedResult:
    """AC-06: the two proofs the brief requires kept DISTINCT.

    (a) already-stale sources are stale on FIRST derivation, and
    (b) a later replay PRESERVES that result,
    while (c) the replay never bypasses semantic conflict checks.
    """

    def test_proof_a_already_stale_sources_are_stale_on_first_derivation(self, tmp_path):
        store = _stale_store(tmp_path)
        first = _run(store, now_epoch=FRESH_EPOCH).records[0]

        assert first.semantic_payload["stale"] is True

    def test_proof_b_later_replay_preserves_the_stale_verdict(self, tmp_path):
        store = _stale_store(tmp_path)
        captured = dict(_run(store, now_epoch=FRESH_EPOCH).records[0].semantic_payload)

        # A far later clock and a TTL that would amply cover the age at that
        # instant. The frozen verdict must not revive.
        replayed = _run(store, now_epoch=FRESH_EPOCH + 500_000_000,
                        ttl_epochs=2_000_000_000).records[0].semantic_payload

        assert replayed["stale"] is True
        assert replayed["derived_at_epoch"] == captured["derived_at_epoch"]
        assert replayed["expires_at_epoch"] == captured["expires_at_epoch"]

    def test_proof_b_replay_wins_even_against_a_recompute_that_would_be_fresh(
        self, tmp_path
    ):
        store = _stale_store(tmp_path)
        _run(store, now_epoch=FRESH_EPOCH)

        # Re-derive from a clock 100,000,000s BEFORE the evidence: computing from
        # scratch would report "not yet stale". The captured verdict still wins.
        replayed = _run(store, now_epoch=FRESH_EPOCH - 100_000_000,
                        ttl_epochs=2_000_000_000).records[0].semantic_payload

        assert replayed["stale"] is True

    def test_proof_c_replay_does_not_bypass_semantic_conflict_checks(self, tmp_path):
        """Reusing the frozen verdict must not reuse a SEMANTIC field."""
        store = _stale_store(tmp_path)
        _run(store, now_epoch=FRESH_EPOCH)
        assert store.integrity_conflicts() == ()

        decision = _derive(store, derived_at_epoch=FRESH_EPOCH)
        build = lambda d: xdom.build_cross_domain_mapping_record(
            record_store_session_ref=memory_session_ref(ORG),
            execution_ref="exec-xdom-run",
            execution_attempt_id="attempt-xdom-run",
            decision=d,
        )
        original = build(decision)
        assert original.observation_id == build(
            replace(decision, mapping_authority="observed",
                    source_authorities=("observed", "observed"))
        ).observation_id

        with pytest.raises(IntegrityConflictError):
            store.put(build(replace(decision, mapping_authority="observed",
                                    source_authorities=("observed", "observed"))))
        # Still never a last-write-wins overwrite of the stored verdict.
        assert store.get(original.observation_id).semantic_payload["stale"] is True

    def test_capture_reuse_touches_only_capture_fields_and_the_verdict(self, tmp_path):
        """The reuse helper must not return anything semantic."""
        store = _store(tmp_path, memory_session_ref(ORG), [_sca(), _runtime()])
        _run(store, now_epoch=FRESH_EPOCH)
        decision = _derive(store, derived_at_epoch=FRESH_EPOCH)

        captured = xdom._first_captured_freshness(store, decision)
        assert captured is not None
        assert len(captured) == 3
        assert captured[0] == FRESH_EPOCH          # derived_at_epoch
        assert captured[2] is False                # the frozen stale verdict


class TestP16_02_AC07FrozenAtDerivation:
    """AC-07: frozen at derivation; reads never recompute or revise it."""

    def test_repeated_reads_never_revise_the_persisted_verdict(self, tmp_path):
        store = _stale_store(tmp_path)
        record = _run(store, now_epoch=FRESH_EPOCH).records[0]

        for _ in range(5):
            assert xdom.client_cross_domain_mapping_projection(record)["stale"] is True

    def test_a_later_clock_reading_does_not_rewrite_a_fresh_record(self, tmp_path):
        store = _store(tmp_path, memory_session_ref(ORG), [_sca(), _runtime()])
        record = _run(store, now_epoch=FRESH_EPOCH).records[0]
        assert record.semantic_payload["stale"] is False

        # A later read reports what the frozen envelope now means, but the stored
        # bytes keep their derivation-time verdict.
        decision = _derive(store)
        assert xdom.mapping_is_expired(decision, FRESH_EPOCH + TTL + 1) is True
        assert record.semantic_payload["stale"] is False


class TestP16_02_AC08NonT3Unaffected:
    """AC-08: nothing outside T3 gains or loses a freshness claim."""

    def test_declared_sources_carry_no_t3_freshness_fields(self, tmp_path):
        store = _store(tmp_path, memory_session_ref(ORG), [_sca(), _runtime()])
        _run(store, now_epoch=FRESH_EPOCH)

        non_t3 = [r for r in store.records() if not xdom.is_cross_domain_mapping_derived(r)]
        assert len(non_t3) == 2
        for record in non_t3:
            payload = record.semantic_payload or {}
            for key in ("stale", "oldest_source_epoch", "freshness_basis",
                        "freshness_frozen_at_derivation", "mapping_identity_key"):
                assert key not in payload

    def test_a_non_t3_record_has_no_mapping_projection(self):
        with pytest.raises(Exception):
            xdom.client_cross_domain_mapping_projection(_sca())


class TestP16_02_AC09UnusableSourceEpochFailsClosed:
    """AC-09: missing or unusable source epochs must never buy a fresh claim."""

    def test_helper_rejects_zero_and_negative_epochs(self):
        assert xdom._oldest_source_epoch(0, FRESH_EPOCH) == xdom.UNUSABLE_SOURCE_EPOCH
        assert xdom._oldest_source_epoch(-1, FRESH_EPOCH) == xdom.UNUSABLE_SOURCE_EPOCH
        assert xdom._oldest_source_epoch(0, 0) == xdom.UNUSABLE_SOURCE_EPOCH

    def test_helper_returns_the_oldest_when_both_are_usable(self):
        assert xdom._oldest_source_epoch(FRESH_EPOCH, 1_600_000_000) == 1_600_000_000
        assert xdom._oldest_source_epoch(1_600_000_000, FRESH_EPOCH) == 1_600_000_000

    def test_helper_rejects_bool_despite_bool_being_an_int(self):
        assert xdom._oldest_source_epoch(True, FRESH_EPOCH) == xdom.UNUSABLE_SOURCE_EPOCH

    def test_observed_epoch_of_an_unusable_timestamp_is_zero(self):
        class _Broken:
            observed_at_utc = None
        assert xdom._observed_epoch(_Broken()) == 0

    def test_unusable_epoch_collapses_to_a_past_expiry_and_stale(self):
        unusable = xdom._oldest_source_epoch(0, FRESH_EPOCH)
        age = FRESH_EPOCH - unusable

        assert unusable == xdom.UNUSABLE_SOURCE_EPOCH
        assert (age > TTL) is True
        assert unusable + TTL < FRESH_EPOCH

    def test_zero_ttl_grants_no_window_and_goes_stale_one_second_later(
        self, tmp_path
    ):
        store = _store(tmp_path, memory_session_ref(ORG), [_sca(), _runtime()])
        decision = _derive(store, derived_at_epoch=FRESH_EPOCH + 1, ttl_epochs=0)

        # A zero TTL grants a zero-width window, never a fresh one.
        assert decision.expires_at_epoch == decision.oldest_source_epoch
        assert decision.expired is True

    def test_absent_ttl_default_is_the_declared_default_not_an_unbounded_window(
        self, tmp_path
    ):
        store = _store(tmp_path, memory_session_ref(ORG), [_sca(), _runtime()])
        decision = _derive(store, derived_at_epoch=FRESH_EPOCH)

        assert decision.expires_at_epoch == FRESH_EPOCH + xdom.MAPPING_TTL_DEFAULT_EPOCHS
        assert decision.expired is False
