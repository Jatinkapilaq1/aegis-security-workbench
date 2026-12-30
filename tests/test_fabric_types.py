"""FX-025 / FX-039 / FX-049 / FX-050 / FX-054: core types and state machine legality (02B)."""

from datetime import datetime, timezone

from aegis.fabric.types import (
    # states
    STATE_QUEUED, STATE_POLICY_CHECKING, STATE_READY, STATE_STARTING,
    STATE_RUNNING, STATE_PAUSED, STATE_WAITING_FOR_OPERATOR,
    STATE_WAITING_FOR_CREDENTIAL, STATE_WAITING_FOR_HUMAN_REVIEW,
    STATE_RESUMED, STATE_COMPLETED, STATE_FAILED, STATE_TIMED_OUT,
    STATE_INTERRUPTED, STATE_DENIED, STATE_UNAVAILABLE, STATE_UNSUPPORTED,
    ALL_STATES, TERMINAL_STATES, NON_TERMINAL_STATES, SUSPENDED_STATES,
    is_terminal, is_suspended, is_active,
    # transitions
    LEGAL_TRANSITIONS, is_legal_transition,
    # extents
    EXTENT_FULL, EXTENT_PARTIAL, EXTENT_NONE, COMPLETION_EXTENTS,
    is_legal_terminal_extent,
    # record classes / kinds
    CLASS_TARGET_OBSERVATION, CLASS_COVERAGE_FACT, CLASS_POLICY_FACT,
    CLASS_REVIEW_FACT, RECORD_CLASSES, ALL_RECORD_KINDS,
    KIND_POSITIVE, KIND_CANCELLED, KIND_HUMAN_REVIEW_REQUIRED,
    KIND_HUMAN_REVIEW_ATTESTATION, KIND_DENIED, KIND_UNSUPPORTED,
    KIND_PROVIDER_UNAVAILABLE, KIND_COULD_NOT_TEST, KIND_PARTIAL_OBSERVATION,
    record_kind_class, terminal_commit_records,
    # execution modes
    EXECUTION_MODES, MODE_AUTHORITATIVE_FABRIC,
    # review vocab
    resolve_review_kind,
    # attempt identity
    new_attempt_id, AttemptResolutionSnapshot, validate_pre_provider_snapshot,
    # cancel
    pre_provider_cancel_outcome, starting_cancel_outcome,
    StartingCancelCase, CancelOutcome,
)


# ---------------------------------------------------------------------------
# FX-025: terminal + completion_extent legality AND transition-table legality
# ---------------------------------------------------------------------------

class TestFX025TransitionLegality:
    def test_listed_transitions_accepted(self):
        legal = [
            (STATE_QUEUED, STATE_POLICY_CHECKING),
            (STATE_POLICY_CHECKING, STATE_READY),
            (STATE_READY, STATE_STARTING),
            (STATE_STARTING, STATE_RUNNING),
            (STATE_RUNNING, STATE_COMPLETED),
            (STATE_RUNNING, STATE_FAILED),
            (STATE_RUNNING, STATE_TIMED_OUT),
            (STATE_RUNNING, STATE_INTERRUPTED),
            (STATE_RUNNING, STATE_PAUSED),
            (STATE_RUNNING, STATE_WAITING_FOR_OPERATOR),
            (STATE_RUNNING, STATE_WAITING_FOR_CREDENTIAL),
            (STATE_RUNNING, STATE_WAITING_FOR_HUMAN_REVIEW),
            (STATE_PAUSED, STATE_RESUMED),
            (STATE_PAUSED, STATE_INTERRUPTED),
            (STATE_PAUSED, STATE_DENIED),
            (STATE_RESUMED, STATE_RUNNING),
            (STATE_POLICY_CHECKING, STATE_INTERRUPTED),
            (STATE_POLICY_CHECKING, STATE_DENIED),
            (STATE_POLICY_CHECKING, STATE_UNSUPPORTED),
            (STATE_POLICY_CHECKING, STATE_UNAVAILABLE),
            (STATE_QUEUED, STATE_INTERRUPTED),
            (STATE_READY, STATE_INTERRUPTED),
            (STATE_READY, STATE_DENIED),
            (STATE_STARTING, STATE_FAILED),
            (STATE_STARTING, STATE_TIMED_OUT),
            (STATE_STARTING, STATE_INTERRUPTED),
            (STATE_WAITING_FOR_OPERATOR, STATE_RESUMED),
            (STATE_WAITING_FOR_OPERATOR, STATE_DENIED),
            (STATE_WAITING_FOR_CREDENTIAL, STATE_RESUMED),
            (STATE_WAITING_FOR_CREDENTIAL, STATE_DENIED),
            (STATE_WAITING_FOR_HUMAN_REVIEW, STATE_RESUMED),
            (STATE_WAITING_FOR_HUMAN_REVIEW, STATE_DENIED),
        ]
        for f, t in legal:
            assert is_legal_transition(f, t), f"expected legal: {f} → {t}"

    def test_illegal_transitions_rejected_fail_closed(self):
        illegal_pairs = [
            (STATE_QUEUED, STATE_RUNNING),
            (STATE_QUEUED, STATE_COMPLETED),
            (STATE_RUNNING, STATE_QUEUED),
            (STATE_RUNNING, STATE_POLICY_CHECKING),
            (STATE_PAUSED, STATE_RUNNING),
            (STATE_RESUMED, STATE_PAUSED),
            (STATE_RESUMED, STATE_COMPLETED),
            (STATE_COMPLETED, STATE_RUNNING),
            (STATE_COMPLETED, STATE_QUEUED),
            (STATE_WAITING_FOR_OPERATOR, STATE_STARTING),
            (STATE_WAITING_FOR_CREDENTIAL, STATE_RUNNING),
            (STATE_STARTING, STATE_QUEUED),
            (STATE_UNAVAILABLE, STATE_RUNNING),
            (STATE_DENIED, STATE_RUNNING),
        ]
        for f, t in illegal_pairs:
            assert not is_legal_transition(f, t), f"expected illegal: {f} → {t}"

    def test_unknown_state_fail_closed(self):
        assert not is_legal_transition("GHOST", STATE_RUNNING)
        assert not is_legal_transition(STATE_RUNNING, "GHOST")

    def test_terminal_extent_legal(self):
        assert is_legal_terminal_extent(STATE_COMPLETED, EXTENT_FULL)
        assert not is_legal_terminal_extent(STATE_COMPLETED, EXTENT_PARTIAL)
        assert not is_legal_terminal_extent(STATE_COMPLETED, EXTENT_NONE)
        assert is_legal_terminal_extent(STATE_TIMED_OUT, EXTENT_PARTIAL)
        assert is_legal_terminal_extent(STATE_FAILED, EXTENT_PARTIAL)
        assert is_legal_terminal_extent(STATE_INTERRUPTED, EXTENT_NONE)
        assert is_legal_terminal_extent(STATE_INTERRUPTED, EXTENT_PARTIAL)
        assert is_legal_terminal_extent(STATE_DENIED, EXTENT_NONE)
        assert is_legal_terminal_extent(STATE_DENIED, EXTENT_PARTIAL)
        assert is_legal_terminal_extent(STATE_UNAVAILABLE, EXTENT_NONE)
        assert is_legal_terminal_extent(STATE_UNSUPPORTED, EXTENT_NONE)

    def test_illegal_terminal_extent_pairs_fail_closed(self):
        assert not is_legal_terminal_extent(STATE_UNAVAILABLE, EXTENT_PARTIAL)
        assert not is_legal_terminal_extent(STATE_UNSUPPORTED, EXTENT_PARTIAL)
        assert not is_legal_terminal_extent("GHOST", EXTENT_NONE)
        assert not is_legal_terminal_extent(STATE_COMPLETED, "GHOST")

    def test_terminal_commit_records_P0_03(self):
        r = terminal_commit_records(STATE_DENIED, provider_started=False,
                                    provider_interacted_with_target=False)
        assert r == ((CLASS_POLICY_FACT, KIND_DENIED),)
        r = terminal_commit_records(STATE_UNSUPPORTED, provider_started=False,
                                    provider_interacted_with_target=False)
        assert r == ((CLASS_COVERAGE_FACT, KIND_UNSUPPORTED),)
        r = terminal_commit_records(STATE_UNAVAILABLE, provider_started=False,
                                    provider_interacted_with_target=False)
        assert r == ((CLASS_COVERAGE_FACT, KIND_PROVIDER_UNAVAILABLE),)
        r = terminal_commit_records(STATE_INTERRUPTED, provider_started=False,
                                    provider_interacted_with_target=False)
        assert r == ((CLASS_COVERAGE_FACT, KIND_CANCELLED),)
        r = terminal_commit_records(STATE_COMPLETED, provider_started=True,
                                    provider_interacted_with_target=True)
        assert (CLASS_TARGET_OBSERVATION, KIND_PARTIAL_OBSERVATION) in r

    def test_pre_provider_records_commit_on_NONE_extent(self):
        """P0-03: NONE extent does NOT mean zero records."""
        r = terminal_commit_records(STATE_INTERRUPTED, provider_started=False,
                                    provider_interacted_with_target=False)
        assert len(r) >= 1
        assert r[0][1] == KIND_CANCELLED


# ---------------------------------------------------------------------------
# FX-039: EXPERT_REVIEW_REQUIRED resolves to HUMAN_REVIEW_REQUIRED
# ---------------------------------------------------------------------------

class TestFX039ReviewVocab:
    def test_expert_maps_to_human_review_required(self):
        assert resolve_review_kind("EXPERT_REVIEW_REQUIRED") == "HUMAN_REVIEW_REQUIRED"

    def test_human_review_required_canonical(self):
        assert resolve_review_kind("HUMAN_REVIEW_REQUIRED") == "HUMAN_REVIEW_REQUIRED"

    def test_human_review_attestation_canonical(self):
        assert resolve_review_kind("HUMAN_REVIEW_ATTESTATION") == "HUMAN_REVIEW_ATTESTATION"

    def test_unknown_review_kind_raises(self):
        try:
            resolve_review_kind("GHOST_KIND")
            assert False, "should have raised"
        except ValueError as exc:
            assert "GHOST_KIND" in str(exc)


# ---------------------------------------------------------------------------
# FX-049: DENIED pre-provider attempt has valid id + null provider/adapter
# ---------------------------------------------------------------------------

class TestFX049AttemptIdentity:
    def test_new_attempt_id_is_opaque_hex(self):
        aid = new_attempt_id(
            execution_ref="exec-ref-001",
            attempt_ordinal=1,
            server_nonce="nonce-A",
            creator_identity="operator-x",
            created_at_utc=datetime(2026, 1, 1, tzinfo=timezone.utc),
        )
        assert aid.startswith("fabric-attempt:")
        assert len(aid.split(":")[1]) == 64

    def test_deterministic_given_same_basis(self):
        basis = dict(
            execution_ref="exec-1", attempt_ordinal=1,
            server_nonce="n", creator_identity="c",
            created_at_utc=datetime(2026, 1, 1, tzinfo=timezone.utc),
        )
        assert new_attempt_id(**basis) == new_attempt_id(**basis)

    def test_snapshot_pre_provider_null_rule(self):
        aid = new_attempt_id("exec-1", 1, "n", "c", datetime(2026, 1, 1, tzinfo=timezone.utc))
        snap = AttemptResolutionSnapshot(execution_attempt_id=aid)
        assert snap.is_pre_provider()
        assert snap.provider_id is None
        assert snap.adapter_id is None
        validate_pre_provider_snapshot(snap)

    def test_snapshot_non_pre_provider_detected(self):
        aid = new_attempt_id("exec-1", 1, "n", "c", datetime(2026, 1, 1, tzinfo=timezone.utc))
        snap = AttemptResolutionSnapshot(
            execution_attempt_id=aid,
            provider_id="PROV-1",
            adapter_id="ADPT-1",
        )
        assert not snap.is_pre_provider()
        try:
            validate_pre_provider_snapshot(snap)
            assert False, "should have raised for fabricated provider"
        except ValueError as exc:
            assert "fabricated provider" in str(exc)

    def test_snapshot_no_fabricated_identity(self):
        aid = new_attempt_id("exec-1", 1, "n", "c", datetime(2026, 1, 1, tzinfo=timezone.utc))
        snap = AttemptResolutionSnapshot(execution_attempt_id=aid)
        assert snap.provider_id is None
        assert snap.adapter_id is None
        assert snap.execution_attempt_id != ""


# ---------------------------------------------------------------------------
# FX-050: POLICY_CHECKING cancel → INTERRUPTED + CANCELLED (NOT DENIED)
# ---------------------------------------------------------------------------

class TestFX050PolicyCheckingCancel:
    def test_cancel_at_policy_checking(self):
        for state in (STATE_QUEUED, STATE_POLICY_CHECKING, STATE_READY):
            outcome = pre_provider_cancel_outcome(state)
            assert outcome.terminal_state == STATE_INTERRUPTED
            assert outcome.completion_extent == EXTENT_NONE
            assert outcome.provider_started is False
            assert outcome.provider_interacted_with_target is False
            assert (CLASS_COVERAGE_FACT, KIND_CANCELLED) in outcome.records
            assert (CLASS_POLICY_FACT, KIND_DENIED) not in outcome.records

    def test_policy_checking_cancel_not_denied(self):
        outcome = pre_provider_cancel_outcome(STATE_POLICY_CHECKING)
        record_classes = {rc for rc, _ in outcome.records}
        assert CLASS_POLICY_FACT not in record_classes
        assert CLASS_COVERAGE_FACT in record_classes

    def test_illegal_state_raises(self):
        try:
            pre_provider_cancel_outcome(STATE_RUNNING)
            assert False, "should have raised"
        except ValueError:
            pass


# ---------------------------------------------------------------------------
# FX-054: STARTING cancel preserves factual provider_started (CASE A/B/C)
# ---------------------------------------------------------------------------

class TestFX054StartingCancel:
    def test_case_A_nothing_started(self):
        outcome = starting_cancel_outcome(
            StartingCancelCase.A,
            provider_started=False,
            provider_interacted_with_target=False,
        )
        assert outcome.terminal_state == STATE_INTERRUPTED
        assert outcome.completion_extent == EXTENT_NONE
        assert outcome.provider_started is False
        assert outcome.provider_interacted_with_target is False
        assert outcome.cancel_case == StartingCancelCase.A
        assert (CLASS_COVERAGE_FACT, KIND_CANCELLED) in outcome.records

    def test_case_B_started_no_target_interaction(self):
        outcome = starting_cancel_outcome(
            StartingCancelCase.B,
            provider_started=True,
            provider_interacted_with_target=False,
        )
        assert outcome.terminal_state == STATE_INTERRUPTED
        assert outcome.provider_started is True
        assert outcome.provider_interacted_with_target is False
        assert outcome.cancel_case == StartingCancelCase.B

    def test_case_C_target_interaction_occurred(self):
        outcome = starting_cancel_outcome(
            StartingCancelCase.C,
            provider_started=True,
            provider_interacted_with_target=True,
            completion_extent=EXTENT_PARTIAL,
        )
        assert outcome.terminal_state == STATE_INTERRUPTED
        assert outcome.completion_extent == EXTENT_PARTIAL
        assert outcome.provider_started is True
        assert outcome.provider_interacted_with_target is True
        assert outcome.cancel_case == StartingCancelCase.C
        assert (CLASS_TARGET_OBSERVATION, KIND_PARTIAL_OBSERVATION) in outcome.records

    def test_case_classification(self):
        assert StartingCancelCase.classify(False, False) == StartingCancelCase.A
        assert StartingCancelCase.classify(True, False) == StartingCancelCase.B
        assert StartingCancelCase.classify(True, True) == StartingCancelCase.C

    def test_invalid_case_raises(self):
        try:
            starting_cancel_outcome(
                "CASE_Z",
                provider_started=False,
                provider_interacted_with_target=False,
            )
            assert False, "should have raised"
        except ValueError:
            pass
