"""CAP-EXV-GRAPH — Epistemic attack-graph adjudication, fabric truth plane (Phase 09).

Phase 09 (canonical roadmap ``09 — EPISTEMIC ATTACK GRAPH``, frozen name) EXTENDS
the existing CR3 deterministic attack graph (``aegis/reasoning/graph.py``, the
sources-of-record authority per ``docs/specs/investigation_contract_v1.md`` §4)
INTO the capability fabric instead of building a competing engine. The
deterministic producer stays AUTHORITATIVE: graph shape, tier labeling and the
evidence match are exactly the intel projection's — this engine never re-derives
relationships, never invents nodes/edges, and never calls an LLM. It adds the
FABRIC truth plane: read-time adjudication of EVERY node and edge's epistemic
status (observed / derived / hypothesis provenance preserved end-to-end, §1.2)
plus a per-finding exploration claim that derives EXCLUSIVELY from the intel
casefile EXPLOITABILITY closure (``aegis/intel/casefile.py``) — and durable
derived EXV-EPISTEMIC-GRAPH-1.0 decision records.

Canonical rules carried (investigation_contract_v1 §2/§4,
security_question_records_v1 ``attack_graph_effect``):
- Tier rules are the deterministic graph's own: entry observed/derived, finding
  observed, step hypothesis ALWAYS, impact hypothesis, empty observed; chain
  edges hypothesis ALWAYS, evidence edges derived (only via the deterministic
  evidence match §4.4), entry edges derived. A possible attack path (a chain of
  hypothesis steps) is NEVER treated as proven exploitation: step/impact nodes
  and chain/impact edges are ``possible_attack_path`` and always carry
  ``EXPLOITATION_NOT_DEMONSTRATED``.
- An EXPLOITABLE claim can only attach to a FINDING node, and only when the intel
  casefile EXPLOITABILITY closure reaches ``EXPLOITABLE`` (≥1 confirming test +
  an executed proof closed through the exact TestRecord -> ResultRecord path +
  client-promotable + positively grounded) — never reached via hypothesis
  inheritance (a sandbox/chain run never promotes a node) and never via the
  AI-authored attack path.
- Observed relationships (a verified finding at an entry) are distinguished from
  hypotheses (an AI-authored step / a possible chain); an evidence edge is a
  DERIVED (observed) relationship — the only way a real finding attaches to a
  step — while a chain edge is a HYPOTHESIS.
- Honest-empty: no verified exploitable vulnerabilities is a real node
  (``empty`` observed), never a bare canvas.
- Provenance survives: each persisted adjudication name its element id, kind,
  tier, epistemic label, exploitation claim, attack version and the element's
  refs (finding refs + evidence refs preserved verbatim).
- Sources immutable: only NEW derived EXV-EPISTEMIC-GRAPH-1.0 decision records
  persist (idempotent replay, established TARGET_OBSERVATION + KIND_POSITIVE +
  ``derivation_rule_id`` representation, read-time distinguishable).
- This engine classifies and persists adjudication records only; it never
  launches a provider, never probes a target, never scans, never executes, and
  never makes a target request (``would_execute_here`` is always False).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping, Optional

from aegis.fabric.records import (
    EPISTEMIC_GRAPH_ADJUDICATION_DERIVATION_RULE_ID,
    KIND_POSITIVE,
    MODE_AUTHORITATIVE_FABRIC,
    RECORD_COMMITMENT_DURABLE,
    ObservationRecord,
    derive_observation_id,
)
from aegis.fabric.types import EXTENT_FULL, EXTENT_NONE
from aegis.intel import casefile
from aegis.reasoning import graph as _graph
from aegis.reasoning import freshness

# Capability/operation identity (conduit registration convention).
OPERATION_ID = "OP-EXV-GRAPH"
CAPABILITY_ID = "CAP-EXV-GRAPH"
PROVIDER_ID = "PROV-EXV-GRAPH"
ADAPTER_ID = "ADP-EXV-GRAPH"
PROVIDER_VERSION = "1.0.0"
ADAPTER_VERSION = "1.0.0"

# Adjudication payload marker.
ADJUDICATION_RECORD_TYPE = "EPISTEMIC_ATTACK_GRAPH_ADJUDICATION"

# ---------------------------------------------------------------------------
# Epistemic classification vocabulary.
# ---------------------------------------------------------------------------
# Node epistemic labels (provenance tier preserved verbatim from the graph).
NODE_ENTRY_OBSERVED = "entry observed (probe-backed target)"
NODE_ENTRY_DERIVED = "entry derived (scope containment)"
NODE_FINDING_OBSERVED = "finding observed (verified finding)"
NODE_STEP_HYPOTHESIS = "step hypothesis (AI-authored possible attack step)"
NODE_IMPACT_HYPOTHESIS = "impact hypothesis (possible impact narrative)"
NODE_EMPTY_OBSERVED = "empty observed (honest-empty: no verified exploitable vulnerabilities)"

# Edge epistemic labels (relationship epistemic status).
EDGE_ENTRY_DERIVED = "entry edge derived (finding under entry scope)"
EDGE_EVIDENCE_DERIVED = "evidence edge derived (deterministic finding->step match)"
EDGE_CHAIN_HYPOTHESIS = "chain edge hypothesis (possible attack path)"
EDGE_IMPACT_HYPOTHESIS = "impact edge hypothesis (possible impact relationship)"

# Exploitation claim vocabulary (canonical attack_graph_effect semantics).
CLAIM_CONFIRMED = "EXPLOITABLE_CONFIRMED"
CLAIM_NOT_DEMONSTRATED = "EXPLOITATION_NOT_DEMONSTRATED"


@dataclass(frozen=True)
class EpistemicElementDecision:
    """Durable conclusion about ONE graph element (never re-derives the graph)."""

    subject_element_id: str
    element_kind: str                 # "node" | "edge"
    element_type: str                 # entry/finding/step/impact/empty | entry/evidence/chain/impact
    tier: str                         # observed | derived | hypothesis (graph's own tier)
    epistemic_label: str
    exploitation_claim: str           # EXPLOITABLE_CONFIRMED | EXPLOITATION_NOT_DEMONSTRATED
    possible_attack_path: bool        # true only for hypothesis steps/chains/impacts
    finding_refs: tuple[str, ...]
    evidence_refs: tuple[str, ...]
    input_refs: tuple[str, ...]       # element refs (finding refs + evidence ids preserved)
    simplistic_path_not_exploitation: bool  # always True: a hypothesis path never proves exploitation
    attack_version: int
    truncated: bool
    would_execute_here: bool          # always False
    note: str


@dataclass(frozen=True)
class EpistemicGraphOutcome:
    """App-path outcome for OP-EXV-GRAPH (conduit convention)."""

    terminal_state: str
    completion_extent: str
    provider_started: bool
    provider_interacted_with_target: bool
    record_count: int
    record_refs: tuple[str, ...]
    graph_truncated: bool
    node_count: int
    edge_count: int
    node_observed_count: int
    node_derived_count: int
    node_hypothesis_count: int
    edge_derived_count: int
    edge_hypothesis_count: int
    evidence_derived_edges: int
    possible_attack_path_elements: int          # hypothesis steps/chains/impacts, never exploitation
    finding_nodes: int
    exploitable_confirmed_findings: int         # only via the intel casefile EXPLOITABILITY closure
    exploitation_not_demonstrated_elements: int
    attack_version: int
    selected_exploitability_unconfirmed: bool    # mirrors intel state across all finding refs
    would_execute_here: int                     # always 0
    clean: bool
    status_message: Optional[str] = None


def _evidence_id(ref: str) -> bool:
    """Evidence records in the CR3 evidence index use ``evid:{sid}:ev:{seq}`` ids."""
    return str(ref or "").startswith("evid:")


def _refs_of_element(element: Mapping[str, Any]) -> tuple[str, ...]:
    return tuple(
        sorted({str(r) for r in (element.get("refs") or [])
                if r and isinstance(r, str)})
    )


def _exploitation_for_finding(session, fref: str) -> tuple[str, tuple[str, ...]]:
    """The EXPLOITABLE claim for ONE finding ref, from the intel casefile closure ONLY.

    ``casefile.build_case`` is the authoritative EXPLOITABILITY_STATES derivation
    (OBSERVED/REPRODUCED/CONFIRMED/EXPLOITABLE/CHAINED/REMEDIATED/VERIFIED) plus its
    provenance-close basis. State ``EXPLOITABLE`` requires ≥1 confirming test AND an
    executed proof closed through the exact supporting TestRecord -> ResultRecord path
    (client-promotable, positively grounded). A hypothesis chain never promotes; a state
    of CONFIRMED/REPRODUCED/CHAINED/etc. therefore stays NOT_DEMONSTRATED here.
    """
    if not fref:
        return CLAIM_NOT_DEMONSTRATED, ()
    case = casefile.build_case(session, fref)
    if case is None:
        return CLAIM_NOT_DEMONSTRATED, ()
    expl = case.get("exploitability") or {}
    if expl.get("state") == "EXPLOITABLE":
        basis = tuple(sorted(str(r) for r in (expl.get("basis_refs") or [])))
        return CLAIM_CONFIRMED, basis
    return CLAIM_NOT_DEMONSTRATED, ()


def adjudicate_element(session, element: Mapping[str, Any], *,
                       element_kind: str, attack_version: int,
                       truncated: bool) -> EpistemicElementDecision:
    """Classify ONE attack-graph element at the fabric truth plane.

    The element comes from the deterministic ``aegis.reasoning.graph`` build and is
    never re-derived here. Node-tier rules: entry observed/derived, finding observed,
    step hypothesis ALWAYS, impact hypothesis, empty observed. Edge tiers: chain
    hypothesis ALWAYS, evidence derived (deterministic match), entry derived, impact
    hypothesis. The only element that can ever carry an EXPLOITABLE claim is a finding
    node, and only when the intel casefile closure confirms it.
    """
    element_type = str(element.get("kind") or "")
    tier = str(element.get("tier") or "")
    refs = _refs_of_element(element)
    finding_refs = tuple(sorted({str(r) for r in refs if str(r).startswith("finding:")}))
    evidence_refs = tuple(sorted({str(r) for r in refs if _evidence_id(r)}))

    if element_kind == "node":
        possible_path = element_type in ("step", "impact")
        if element_type == "entry":
            label = (NODE_ENTRY_OBSERVED if tier == "observed" else NODE_ENTRY_DERIVED)
            claim = CLAIM_NOT_DEMONSTRATED
            note = (
                "entry node: probe-backed observed target (observed) or "
                "scope-derived target identification (derived)"
            )
        elif element_type == "finding":
            fref = finding_refs[0] if finding_refs else None
            label = NODE_FINDING_OBSERVED
            claim, basis = _exploitation_for_finding(session, fref)
            evidence_refs = tuple(sorted({str(r) for r in element.get("refs") or []
                                          if _evidence_id(r)}))
            note = (
                "verified finding observation; EXPLOITABLE only when the intel "
                "casefile EXPLOITABILITY closure confirms it (confirming test + "
                "closed executed proof); never via a hypothesis attack path"
            )
            if claim == CLAIM_CONFIRMED:
                note += f" [basis: {', '.join(basis)}]"
        elif element_type == "step":
            label = NODE_STEP_HYPOTHESIS
            claim = CLAIM_NOT_DEMONSTRATED
            note = (
                "AI-authored possible attack step (hypothesis); a possible step "
                "is never proven exploitation"
            )
        elif element_type == "impact":
            label = NODE_IMPACT_HYPOTHESIS
            claim = CLAIM_NOT_DEMONSTRATED
            note = "possible impact narrative (hypothesis); never proven exploitation"
        elif element_type == "empty":
            label = NODE_EMPTY_OBSERVED
            claim = CLAIM_NOT_DEMONSTRATED
            possible_path = False
            note = "honest-empty: no verified exploitable vulnerabilities by the live engines"
        else:  # pragma: no cover - deterministic graph kinds are closed
            label = tier
            claim = CLAIM_NOT_DEMONSTRATED
            possible_path = False
            note = f"unexpected node kind {element_type!r}; classified by tier only"
    else:  # edge
        possible_path = element_type in ("chain", "impact")
        if element_type == "entry":
            label = EDGE_ENTRY_DERIVED
            claim = CLAIM_NOT_DEMONSTRATED
            note = "finding attached under the derived entry scope containment"
        elif element_type == "evidence":
            label = EDGE_EVIDENCE_DERIVED
            claim = CLAIM_NOT_DEMONSTRATED
            note = (
                "the ONLY deterministic finding->step attachment (evidence match §4.4): "
                "an observed/derived relationship, never a hypothesis"
            )
        elif element_type == "chain":
            label = EDGE_CHAIN_HYPOTHESIS
            claim = CLAIM_NOT_DEMONSTRATED
            note = "possible attack path (hypothesis); NEVER treated as proven exploitation"
        elif element_type == "impact":
            label = EDGE_IMPACT_HYPOTHESIS
            claim = CLAIM_NOT_DEMONSTRATED
            note = "possible impact relationship (hypothesis); never proven exploitation"
        else:  # pragma: no cover
            label = tier
            claim = CLAIM_NOT_DEMONSTRATED
            possible_path = False
            note = f"unexpected edge kind {element_type!r}; classified by tier only"

    return EpistemicElementDecision(
        subject_element_id=str(element.get("id") or ""),
        element_kind=element_kind,
        element_type=element_type,
        tier=tier,
        epistemic_label=label,
        exploitation_claim=claim,
        possible_attack_path=bool(possible_path),
        finding_refs=finding_refs,
        evidence_refs=evidence_refs,
        input_refs=refs,
        simplistic_path_not_exploitation=True,
        attack_version=attack_version,
        truncated=bool(truncated),
        would_execute_here=False,
        note=note,
    )


def build_epistemic_graph_record(
    *,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    provider_id: str,
    adapter_id: str,
    provider_version: str,
    adapter_version: str,
    normalizer_schema_version: str,
    decision: EpistemicElementDecision,
) -> ObservationRecord:
    """Build a durable EXV-EPISTEMIC-GRAPH-1.0 adjudication record.

    Reuses the established derived-artifact representation: TARGET_OBSERVATION +
    KIND_POSITIVE + derivation_rule_id + input_refs. The graph element is never
    mutated; the decision names its rule, its element, and preserves the element's
    provenance refs verbatim. Deterministic id makes replay a store no-op.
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
            f"epistemic-graph:{decision.subject_element_id}:"
            f"{decision.element_kind}:{decision.tier}"
        ),
    )
    payload: dict[str, Any] = {
        "record_type": ADJUDICATION_RECORD_TYPE,
        "subject_element_id": decision.subject_element_id,
        "element_kind": decision.element_kind,
        "element_type": decision.element_type,
        "tier": decision.tier,
        "epistemic_label": decision.epistemic_label,
        "exploitation_claim": decision.exploitation_claim,
        "possible_attack_path": decision.possible_attack_path,
        "hypothesis_path_not_exploitation": decision.simplistic_path_not_exploitation,
        "attack_version": decision.attack_version,
        "truncated": decision.truncated,
        "would_execute_here": decision.would_execute_here,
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
        target_refs=decision.finding_refs,
        evidence_refs=decision.evidence_refs or (decision.subject_element_id,),
        truth_authority_ceiling="derived",
        derivation_rule_id=EPISTEMIC_GRAPH_ADJUDICATION_DERIVATION_RULE_ID,
        input_refs=decision.input_refs,
        semantic_payload=payload,
    )


def run_epistemic_engine(
    session,
    session_ref: str,
    execution_ref: str,
    execution_attempt_id: str,
    record_store,
    *,
    entry: Optional[str] = None,
    provider_id: str = PROVIDER_ID,
    adapter_id: str = ADAPTER_ID,
    provider_version: str = PROVIDER_VERSION,
    adapter_version: str = ADAPTER_VERSION,
    normalizer_schema_version: str = "1.0.0",
) -> EpistemicGraphOutcome:
    """Reuse the deterministic attack graph for the session and adjudicate every
    element, persisting ONLY new derived EXV-EPISTEMIC-GRAPH-1.0 decision records
    (idempotent replay). Never launches anything: no provider, no scan, no target
    request, no execution.

    The graph is the intel projection's own ``aegis.reasoning.graph.build_attack_graph``
    (same inputs, same output): this engine EXTENDS that implementation and never
    re-derives relationships. A ``None`` session (no epistemic context) fails closed
    with an empty projection and no fabricated classification.
    """
    if session is None:
        return EpistemicGraphOutcome(
            terminal_state="COMPLETED",
            completion_extent=EXTENT_NONE,
            provider_started=False,
            provider_interacted_with_target=False,
            record_count=0,
            record_refs=(),
            graph_truncated=False,
            node_count=0,
            edge_count=0,
            node_observed_count=0,
            node_derived_count=0,
            node_hypothesis_count=0,
            edge_derived_count=0,
            edge_hypothesis_count=0,
            evidence_derived_edges=0,
            possible_attack_path_elements=0,
            finding_nodes=0,
            exploitable_confirmed_findings=0,
            exploitation_not_demonstrated_elements=0,
            attack_version=0,
            selected_exploitability_unconfirmed=True,
            would_execute_here=0,
            clean=True,
            status_message=(
                "0 attack-graph elements (no session epistemic context; fails closed)"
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

    decisions: list[tuple[Mapping[str, Any], str, EpistemicElementDecision]] = []
    nodes = list(graph.get("nodes") or [])
    edges = list(graph.get("edges") or [])
    truncated = bool(graph.get("truncated"))
    for n in nodes:
        decisions.append((n, "node", adjudicate_element(
            session, n, element_kind="node",
            attack_version=attack_version, truncated=truncated,
        )))
    for e in edges:
        decisions.append((e, "edge", adjudicate_element(
            session, e, element_kind="edge",
            attack_version=attack_version, truncated=truncated,
        )))

    node_counts = {"observed": 0, "derived": 0, "hypothesis": 0}
    edge_counts = {"observed": 0, "derived": 0, "hypothesis": 0}
    evidence_derived_edges = 0
    possible_paths = 0
    finding_nodes = 0
    exploitable_confirmed = 0
    not_demonstrated = 0
    for _element, kind, d in decisions:
        if kind == "node":
            node_counts[d.tier] = node_counts.get(d.tier, 0) + 1
            if d.element_type == "finding":
                finding_nodes += 1
        else:
            edge_counts[d.tier] = edge_counts.get(d.tier, 0) + 1
            if d.element_type == "evidence":
                evidence_derived_edges += 1
        if d.possible_attack_path:
            possible_paths += 1
        if d.exploitation_claim == CLAIM_CONFIRMED:
            exploitable_confirmed += 1
        else:
            not_demonstrated += 1

    record_refs: list[str] = []
    written = 0
    for _element, _kind, d in decisions:
        built = build_epistemic_graph_record(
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
        f"{len(nodes)} nodes ({node_counts['observed']} observed, "
        f"{node_counts['derived']} derived, {node_counts['hypothesis']} hypothesis), "
        f"{len(edges)} edges ({edge_counts['derived']} derived, "
        f"{edge_counts['hypothesis']} hypothesis)",
        f"{evidence_derived_edges} evidence-derived matches (observed relationships); "
        f"{possible_paths} hypothesis-path elements always NOT_DEMONSTRATED",
        f"{exploitable_confirmed}/{finding_nodes} finding nodes EXPLOITABLE-confirmed "
        f"(intel casefile closure only); {written} adjudication records written",
    ]
    if truncated:
        status_parts.append("graph truncated by deterministic bounds")
    return EpistemicGraphOutcome(
        terminal_state="COMPLETED",
        completion_extent=EXTENT_FULL if decisions else EXTENT_NONE,
        provider_started=bool(decisions),
        provider_interacted_with_target=False,
        record_count=written,
        record_refs=tuple(record_refs),
        graph_truncated=truncated,
        node_count=len(nodes),
        edge_count=len(edges),
        node_observed_count=node_counts["observed"],
        node_derived_count=node_counts["derived"],
        node_hypothesis_count=node_counts["hypothesis"],
        edge_derived_count=edge_counts["derived"],
        edge_hypothesis_count=edge_counts["hypothesis"],
        evidence_derived_edges=evidence_derived_edges,
        possible_attack_path_elements=possible_paths,
        finding_nodes=finding_nodes,
        exploitable_confirmed_findings=exploitable_confirmed,
        exploitation_not_demonstrated_elements=not_demonstrated,
        attack_version=attack_version,
        selected_exploitability_unconfirmed=(exploitable_confirmed == 0),
        would_execute_here=0,
        clean=True,
        status_message=", ".join(status_parts),
    )


def epistemic_certification_subject() -> dict[str, Any]:
    """Certification subject for OP-EXV-GRAPH (doc 07 §5)."""
    return {
        "capability_id": CAPABILITY_ID,
        "provider_id": PROVIDER_ID,
        "adapter_id": ADAPTER_ID,
        "provider_version": PROVIDER_VERSION,
        "adapter_version": ADAPTER_VERSION,
        "normalizer_schema_version": "1.0.0",
        "operations": [OPERATION_ID],
        "authority_envelope": "deterministic-attack-graph",
        "conditions": [
            "The attack graph is the CR3 deterministic projection (aegis/reasoning/graph.py) rebuilt by this engine with the same inputs and same output; node/edge shape and tier labels are never re-derived and never AI-authored",
            "Every node and edge is classified with its provenance tier (observed/derived/hypothesis) which survives end-to-end into the durable EXV-EPISTEMIC-GRAPH-1.0 records with the element's own finding/evidence refs preserved",
            "A possible attack path (hypothesis step/chain/impact) is NEVER treated as proven exploitation; hypothesis elements always carry EXPLOITATION_NOT_DEMONSTRATED and possible_attack_path=True",
            "An EXPLOITABLE claim attaches ONLY to a finding node and ONLY when the intel casefile EXPLOITABILITY closure reaches EXPLOITABLE (confirming test + executed proof closed through the exact TestRecord -> ResultRecord path, client-promotable, positively grounded); never via hypothesis or sandbox inheritance",
            "Observed relationships (probe-backed entry, verified finding, deterministic evidence match) are distinguished from hypotheses; the evidence match is a DERIVED relationship and the only finding->step attachment",
            "Honest-empty is a real node (no verified exploitable vulnerabilities), never a bare canvas",
            "Adjudication derives from graph provenance + the intel casefile closure; it never consults current authorization and never persists an authorization/consent/policy verdict",
            "This engine classifies and persists adjudication records only; it never launches a provider, never probes a target, never scans, never executes, and never makes a target request (would_execute_here always False)",
        ],
        "exclusions": [
            "Never re-derives the attack graph, never invents nodes/edges, and never calls an LLM; the deterministic producer stays the sources-of-record authority",
            "Never certifies individual findings or attack artifacts — only capability/operation + envelope",
            "Never renders a security finding, never rankable source input, never re-correlatable",
        ],
    }