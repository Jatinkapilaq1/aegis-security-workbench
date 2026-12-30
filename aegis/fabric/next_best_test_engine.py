"""CAP-EXV-NBT — Next-Best-Test recommendation adjudication, fabric truth plane (Phase 10).

Phase 10 (canonical roadmap ``10 — NEXT-BEST-TEST ENGINE``, frozen name; stable subsystem
name ADV-NBT per ``docs/proposals/PHASE_02_UNIVERSAL_CAPABILITY_FABRIC.md``) REUSES the CR3
deterministic attack graph (``aegis/reasoning/graph.py``, the sources-of-record authority
per ``docs/specs/investigation_contract_v1.md`` §4) for the session and deterministically
answers "what should I test next" — as a RECOMMENDATION plane, bounded by the two frozen
negative contracts:

- ``docs/specs/capability_contract_v1.md`` §5: "The Fabric is infrastructure determinism;
  it is NOT Next-Best-Test and does NOT pick 'the best of N operations' with different
  Action Profiles."
- ``docs/specs/capability_execution_model_v1.md`` §2: "Fabric may enumerate mappings.
  Fabric is NOT Next-Best-Test."

so a recommendation NEVER selects an operation / action profile / capability id, NEVER
escalates into provider resolution, and NEVER becomes an ExecutionRequest.

Positive semantics (investigation_contract_v1 §1/§2/§4): a check-in may explain,
contextualize, prioritize, and recommend — it can never upgrade a hypothesis into evidence.
The ONLY deterministic way a real finding attaches to a step is the evidence match (§4.4);
a step with ZERO matches renders as an isolated hypothesis node (§4.4.3) — that isolated
hypothesis-step gap IS the testable next best test. Chain edges ("attacker proceeds step N
-> N+1") are inherently unverifiable by derivation (§4), so chain/impact hypotheses are
never recommended as tests. Recognized such that "recommendation" means: hypothesis tier
only, never observed/derived, never upgrading, never executed, never a security finding.

Rules carried:
- Candidates = hypothesis ``step`` nodes with no incoming ``evidence`` edge (isolated
  hypothesis steps, §4.4). Each carries ``evidence_gap=True`` and
  ``possible_attack_path=True``.
- Deterministic priority: attack-path order — the earliest-unverified step is recommended
  next (lowest step index in the attack plan), then capped at ``max_recommendations``.
  Honest label; never an exploitation/severity score.
- Every recommendation is ``tier="hypothesis"``, ``never_upgrades_evidence=True``,
  ``execution_selection=False``, ``would_execute_here=False``.
- Chain/impact hypotheses are excluded (unverifiable by construction, §4).
- Durable, deterministic, replay-idempotent EXV-NEXT-BEST-TEST-1.0 derived decisions;
  never security findings, distinguishable at read time by ``derivation_rule_id``, excluded
  from correlation (``next_best_test``) and ranking.
- No provider launch, no probe, no scan, no target request, no execution. A ``None``
  session fails closed (``EXTENT_NONE``, zero recommendations, no fabricated decision).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping, Optional

from aegis.fabric.records import (
    KIND_POSITIVE,
    MODE_AUTHORITATIVE_FABRIC,
    NEXT_BEST_TEST_DERIVATION_RULE_ID,
    RECORD_COMMITMENT_DURABLE,
    ObservationRecord,
    derive_observation_id,
)
from aegis.fabric.types import EXTENT_FULL, EXTENT_NONE
from aegis.reasoning import graph as _graph
from aegis.reasoning import freshness

# Capability/operation identity (conduit registration convention).
OPERATION_ID = "OP-EXV-NBT"
CAPABILITY_ID = "CAP-EXV-NBT"
PROVIDER_ID = "PROV-EXV-NBT"
ADAPTER_ID = "ADP-EXV-NBT"
PROVIDER_VERSION = "1.0.0"
ADAPTER_VERSION = "1.0.0"

# Adjudication payload marker.
ADJUDICATION_RECORD_TYPE = "NEXT_BEST_TEST_ADJUDICATION"

# ---------------------------------------------------------------------------
# Recommendation vocabulary.
# ---------------------------------------------------------------------------
RECOMMENDATION_TIER = "hypothesis"      # a recommendation never upgrades evidence (§1)
GAP_KIND_NO_EVIDENCE_MATCH = "isolated_hypothesis_step_without_evidence_match"
DEFAULT_MAX_RECOMMENDATIONS = 5

PRIORITY_RULE = (
    "deterministic: earliest-unverified attack step next (attack-path order, "
    "step index ascending); not an exploitation or severity score"
)


@dataclass(frozen=True)
class NextBestTestDecision:
    """Durable conclusion about ONE next-best-test recommendation point.

    The subject is a CR3 attack-graph hypothesis ``step`` node with zero incoming
    ``evidence`` edges (isolated hypothesis step, §4.4.3/§4.4.4). The decision
    recommends verifying it with a real test — it never picks an operation, never
    escalates, and never upgrades the step past ``hypothesis``.
    """

    subject_element_id: str
    element_kind: str                 # "node"
    element_type: str                 # "step" (only steps are testable; §4)
    step_index: int                   # position in the attack plan (0-based)
    tier: str                         # always RECOMMENDATION_TIER (hypothesis)
    priority: int                     # 1-based deterministic rank (path order)
    evidence_gap: bool                # always True (isolated hypothesis step)
    gap_kind: str
    possible_attack_path: bool        # step hypothesis: always True
    matched_by_evidence: bool         # always False (that is why it is a candidate)
    never_upgrades_evidence: bool     # always True (recommendation != evidence)
    execution_selection: bool         # always False: NBT never selects an operation
    would_execute_here: bool          # always False
    input_refs: tuple[str, ...]       # the step element's own refs, preserved verbatim
    attack_version: int
    truncated: bool
    note: str


@dataclass(frozen=True)
class NextBestTestOutcome:
    """App-path outcome for OP-EXV-NBT (conduit convention)."""

    terminal_state: str
    completion_extent: str
    provider_started: bool
    provider_interacted_with_target: bool
    record_count: int
    record_refs: tuple[str, ...]
    graph_truncated: bool
    attack_version: int
    hypothesis_steps: int
    verified_steps: int                # hypothesis steps with a deterministic evidence match
    evidence_gap_steps: int            # isolated hypothesis steps (testable candidates)
    recommendation_count: int
    max_recommendations: int
    priority_rule: str
    would_execute_here: int            # always 0
    execution_selections_made: int     # always 0: NBT never picks an operation
    clean: bool
    status_message: Optional[str] = None


def _refs_of_element(element: Mapping[str, Any]) -> tuple[str, ...]:
    return tuple(
        sorted({str(r) for r in (element.get("refs") or [])
                if r and isinstance(r, str)})
    )


def _step_index_of(node_id: str) -> int:
    """Step node ids are ``node:<sid>:step:<j>`` (graph.py); ``j`` is the plan position."""
    parts = str(node_id or "").split(":")
    for p in reversed(parts):
        if p.isdigit():
            return int(p)
    return -1


def _candidate_steps(graph: Mapping[str, Any]) -> tuple[tuple[Mapping[str, Any], int], ...]:
    """Hypothesis ``step`` nodes that have NO incoming deterministic evidence edge.

    An ``evidence`` edge is the ONLY deterministic finding->step attachment (§4.4).
    A step with zero matches is an isolated hypothesis node (§4.4.3) — the testable
    next-best-test candidate. Chain/impact hypotheses are never candidates (§4:
    no derivation can prove attacker behavior). Returns ``(node, step_index)`` pairs
    ordered by step index ascending (attack-path order, earliest-unverified first).
    """
    steps = [n for n in (graph.get("nodes") or []) if str(n.get("kind") or "") == "step"]
    matched_targets = {
        str(e.get("target") or "")
        for e in (graph.get("edges") or [])
        if str(e.get("kind") or "") == "evidence"
    }
    indexed = [
        (n, _step_index_of(str(n.get("id") or "")))
        for n in steps
        if str(n.get("id") or "") not in matched_targets
    ]
    return tuple(sorted(indexed, key=lambda pair: (pair[1], str(pair[0].get("id")))))


def recommend_next_best_test(
    session,
    element: Mapping[str, Any],
    step_index: int,
    *,
    priority: int,
    attack_version: int,
    truncated: bool,
) -> NextBestTestDecision:
    """Adjudicate ONE next-best-test recommendation point (never re-derives the graph)."""
    refs = _refs_of_element(element)
    label = str(element.get("label") or "")
    return NextBestTestDecision(
        subject_element_id=str(element.get("id") or ""),
        element_kind="node",
        element_type="step",
        step_index=step_index,
        tier=RECOMMENDATION_TIER,
        priority=priority,
        evidence_gap=True,
        gap_kind=GAP_KIND_NO_EVIDENCE_MATCH,
        possible_attack_path=True,
        matched_by_evidence=False,
        never_upgrades_evidence=True,
        execution_selection=False,
        would_execute_here=False,
        input_refs=refs,
        attack_version=attack_version,
        truncated=bool(truncated),
        note=(
            f"isolated hypothesis step {label!r} at attack-path position "
            f"{step_index} has no deterministic evidence match (\"{GAP_KIND_NO_EVIDENCE_MATCH}\", "
            f"§4.4) -> recommend testing it next (priority {priority}); recommendation is "
            f"hypothesis-tier, never upgrades evidence, and never selects or executes "
            f"an operation"
        ),
    )


def build_next_best_test_record(
    *,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    provider_id: str,
    adapter_id: str,
    provider_version: str,
    adapter_version: str,
    normalizer_schema_version: str,
    decision: NextBestTestDecision,
) -> ObservationRecord:
    """Build a durable EXV-NEXT-BEST-TEST-1.0 recommendation record.

    Reuses the established derived-artifact representation: TARGET_OBSERVATION +
    KIND_POSITIVE + derivation_rule_id + input_refs. The recommendation names its
    rule, its subject step, its deterministic priority and the evidence gap; the
    step element's own refs are preserved verbatim (empty for an isolated step -> the
    subject element id keeps the envelope's evidence_refs valid). Deterministic id
    makes replay a store no-op.
    """
    observation_id = derive_observation_id(
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_class="TARGET_OBSERVATION",
        record_kind=KIND_POSITIVE,
        producer_id=provider_id,
        producer_version=provider_version,
        local_record_key=(
            f"next-best-test:{decision.subject_element_id}:{decision.priority}"
        ),
    )
    payload: dict[str, Any] = {
        "record_type": ADJUDICATION_RECORD_TYPE,
        "subject_element_id": decision.subject_element_id,
        "element_kind": decision.element_kind,
        "element_type": decision.element_type,
        "step_index": decision.step_index,
        "tier": decision.tier,
        "priority": decision.priority,
        "priority_rule": PRIORITY_RULE,
        "evidence_gap": decision.evidence_gap,
        "gap_kind": decision.gap_kind,
        "possible_attack_path": decision.possible_attack_path,
        "matched_by_evidence": decision.matched_by_evidence,
        "never_upgrades_evidence": decision.never_upgrades_evidence,
        "execution_selection": decision.execution_selection,
        "would_execute_here": decision.would_execute_here,
        "attack_version": decision.attack_version,
        "truncated": decision.truncated,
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
        target_refs=(),
        evidence_refs=decision.input_refs or (decision.subject_element_id,),
        truth_authority_ceiling="hypothesis",
        derivation_rule_id=NEXT_BEST_TEST_DERIVATION_RULE_ID,
        input_refs=decision.input_refs,
        semantic_payload=payload,
    )


def run_next_best_test_engine(
    session,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    record_store,
    *,
    entry: Optional[str] = None,
    max_recommendations: int = DEFAULT_MAX_RECOMMENDATIONS,
    provider_id: str = PROVIDER_ID,
    adapter_id: str = ADAPTER_ID,
    provider_version: str = PROVIDER_VERSION,
    adapter_version: str = ADAPTER_VERSION,
    normalizer_schema_version: str = "1.0.0",
) -> NextBestTestOutcome:
    """Reuse the deterministic attack graph for the session and recommend the next
    tests: each isolated hypothesis step (zero evidence match, §4.4) becomes a
    hypothesis-tier recommendation ranked by attack-path order, capped at
    ``max_recommendations``; ONLY new derived EXV-NEXT-BEST-TEST-1.0 records persist
    (idempotent replay). Never launches anything: no provider, no scan, no target
    request, no execution, and no operation/action-profile is ever selected
    (capability_contract §5 / execution_model §2: the Fabric is NOT Next-Best-Test).

    A ``None`` session (no next-best-test context) fails closed with an empty
    projection and no fabricated recommendation.
    """
    if session is None:
        return NextBestTestOutcome(
            terminal_state="COMPLETED",
            completion_extent=EXTENT_NONE,
            provider_started=False,
            provider_interacted_with_target=False,
            record_count=0,
            record_refs=(),
            graph_truncated=False,
            attack_version=0,
            hypothesis_steps=0,
            verified_steps=0,
            evidence_gap_steps=0,
            recommendation_count=0,
            max_recommendations=max_recommendations,
            priority_rule=PRIORITY_RULE,
            would_execute_here=0,
            execution_selections_made=0,
            clean=True,
            status_message=(
                "0 next-best-test candidates (no session attack-graph context; "
                "fails closed)"
            ),
        )

    findings = list(session.data.get("findings") or [])
    attack = dict(session.data.get("attack") or {})
    evidence_mat = session.data.get("evidence")
    evidence_list = (
        list(evidence_mat.get("evidence") or [])
        if isinstance(evidence_mat, dict)
        else []
    )
    attack_version = int(freshness.versions(session).get("attack", 0) or 0)

    graph = _graph.build_attack_graph(
        findings, attack, session.sid, evidence=evidence_list,
        entry=entry, attack_version=attack_version,
    )
    truncated = bool(graph.get("truncated"))

    steps = [n for n in (graph.get("nodes") or []) if str(n.get("kind") or "") == "step"]
    matched_targets = {
        str(e.get("target") or "")
        for e in (graph.get("edges") or [])
        if str(e.get("kind") or "") == "evidence"
    }
    verified_steps = sum(1 for n in steps if str(n.get("id") or "") in matched_targets)

    candidates = _candidate_steps(graph)
    capped = candidates[: max(max_recommendations, 0)]

    decisions: list[NextBestTestDecision] = []
    for pos, (element, step_index) in enumerate(capped, start=1):
        decisions.append(recommend_next_best_test(
            session, element, step_index,
            priority=pos,
            attack_version=attack_version,
            truncated=truncated,
        ))

    record_refs: list[str] = []
    written = 0
    for d in decisions:
        built = build_next_best_test_record(
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            provider_id=provider_id,
            adapter_id=adapter_id,
            provider_version=provider_version,
            adapter_version=adapter_version,
            normalizer_schema_version=normalizer_schema_version,
            decision=d,
        )
        status = record_store.put(built)
        record_refs.append(built.observation_id)
        if status == "WRITTEN":
            written += 1

    status_parts = [
        f"{len(steps)} hypothesis steps "
        f"({verified_steps} evidence-matched, {len(candidates)} isolated)",
        f"{written} next-best-test recommendation(s) written "
        f"(earliest-unverified attack step next, cap {max_recommendations})",
        "recommendations never select an operation/action-profile and never execute",
    ]
    if truncated:
        status_parts.append("graph truncated by deterministic bounds")
    return NextBestTestOutcome(
        terminal_state="COMPLETED",
        completion_extent=EXTENT_FULL if decisions else EXTENT_NONE,
        provider_started=bool(decisions),
        provider_interacted_with_target=False,
        record_count=written,
        record_refs=tuple(record_refs),
        graph_truncated=truncated,
        attack_version=attack_version,
        hypothesis_steps=len(steps),
        verified_steps=verified_steps,
        evidence_gap_steps=len(candidates),
        recommendation_count=written,
        max_recommendations=max_recommendations,
        priority_rule=PRIORITY_RULE,
        would_execute_here=0,
        execution_selections_made=0,
        clean=True,
        status_message=", ".join(status_parts),
    )


def next_best_test_certification_subject() -> dict[str, Any]:
    """Certification subject for OP-EXV-NBT (doc 07 §5)."""
    return {
        "capability_id": CAPABILITY_ID,
        "provider_id": PROVIDER_ID,
        "adapter_id": ADAPTER_ID,
        "provider_version": PROVIDER_VERSION,
        "adapter_version": ADAPTER_VERSION,
        "normalizer_schema_version": "1.0.0",
        "operations": [OPERATION_ID],
        "authority_envelope": "deterministic-next-best-test-recommendation",
        "conditions": [
            "The attack graph is the CR3 deterministic projection (aegis/reasoning/graph.py) rebuilt by this engine with the same inputs and same output; candidates are ONLY isolated hypothesis step nodes with zero incoming evidence edges (investigation_contract_v1 §4.4) and are never re-derived or AI-authored",
            "Every recommendation is hypothesis-tier and never upgrades evidence (investigation_contract_v1 §1: the check-in may recommend but never ups a hypothesis into evidence); no recommendation record can ever render as observed/derived or as a security finding",
            "Chain/impact hypotheses are inherently unverifiable by derivation (§4) and are never recommended as tests",
            "Deterministic priority is attack-path order (earliest-unverified step next, step index ascending), capped; it is never an exploitation or severity score",
            "A recommendation NEVER selects a capability/operation/action profile, NEVER escalates into provider resolution, and NEVER becomes an execution request (capability_contract_v1 §5 / capability_execution_model_v1 §2: the Fabric is NOT Next-Best-Test)",
            "This engine never launches a provider, never probes a target, never scans, never executes, and never makes a target request (would_execute_here always False)",
            "Durable EXV-NEXT-BEST-TEST-1.0 decisions are deterministic, replay-idempotent, distinguishable at read time by derivation_rule_id, excluded from correlation (next_best_test) and ranking",
        ],
        "exclusions": [
            "Never selects or executes an operation; never a resolution/execution record, never an authorization verdict",
            "Never certifies individual findings or attack artifacts — only capability/operation + envelope",
            "Never treats a possible attack path as proven exploitation and never recommends unverifiable chain/impact hypotheses",
        ],
    }