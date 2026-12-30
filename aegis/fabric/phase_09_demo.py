"""Runnable Phase-09 EPISTEMIC ATTACK GRAPH adjudication demonstration.

``python -m aegis.fabric.phase_09_demo`` drives CAP-EXV-GRAPH (OP-EXV-GRAPH)
through the REAL conduit application path over throwaway record stores, then
prints a plain-text transcript. Local-only; no provider launch, no scan, no
network egress, no target request, no execution.

Tracks demonstrated:
- The attack graph is the CR3 deterministic projection (aegis/reasoning/graph.py)
  rebuilt with the same inputs and same output — never re-derived by this engine,
  never AI-authored; every node/edge keeps its provenance tier (observed /
  derived / hypothesis) which survives end-to-end into durable
  EXV-EPISTEMIC-GRAPH-1.0 decisions (provenance refs preserved verbatim).
- Observed relationships (probe-backed entry, verified finding, deterministic
  evidence match) are distinguished from hypotheses (AI-authored steps, possible
  chains, impacts): the evidence match is a DERIVED relationship and the only
  finding->step attachment.
- A possible attack path is NEVER treated as proven exploitation: every
  hypothesis element (step/chain/impact) carries possible_attack_path=True and
  EXPLOITATION_NOT_DEMONSTRATED.
- An EXPLOITABLE claim attaches ONLY to a finding node and ONLY when the intel
  casefile EXPLOITABILITY closure reaches EXPLOITABLE (confirming test + executed
  proof closed through the exact TestRecord -> ResultRecord path) — never via a
  hypothesis chain or sandbox inheritance (attack_graph_effect: hypothesis never
  EXPLOITABLE).
- Adjudications are replay-idempotent (derived records never duplicate) and are
  never security findings (distinguishable by derivation_rule_id, excluded from
  correlation).
"""

from __future__ import annotations

import json
import tempfile
import types
from pathlib import Path

from aegis.fabric import capability_app as app
from aegis.fabric import correlation
from aegis.fabric import epistemic_engine as ee
from aegis.fabric.records import (
    RecordStore,
    is_epistemic_graph_derived,
    is_fabric_decision_record,
    render_as_security_finding,
)
from aegis.intel import proof as pf
from aegis.intel import proof_examples as spine


def _finding(name, severity="high", matched_at="https://t.test/u",
             evidence_text=None, source="Nuclei"):
    return {"template_id": "x", "name": name, "severity": severity, "info": "desc",
            "matched_at": matched_at, "tags": [], "source": source,
            "exploited": False, "evidence": evidence_text}


def _step(title, **kw):
    return {"title": title, "action": kw.get("action", "attacker acts"),
            "tool": "t", "example": kw.get("example", "curl x"),
            "why": kw.get("why", "because"),
            "impact": kw.get("impact", "data gained"), "fix": "fix"}


def _evidence_records(sid, refs):
    return {"evidence": [{"id": f"evid:{sid}:ev:{i}", "finding_ref": r}
                         for i, r in enumerate(refs)], "capped": False}


def _attack(steps):
    return {"steps": steps, "narrative": "n", "summary": "s", "fix_order": []}


def _show(outcome: ee.EpistemicGraphOutcome, title: str) -> None:
    print(f"\n--- {title} ---")
    print(f"  terminal_state={outcome.terminal_state} "
          f"provider_started={outcome.provider_started} "
          f"provider_interacted_with_target={outcome.provider_interacted_with_target}")
    print(f"  graph: {outcome.node_count} nodes "
          f"({outcome.node_observed_count} observed, "
          f"{outcome.node_derived_count} derived, "
          f"{outcome.node_hypothesis_count} hypothesis) + {outcome.edge_count} edges "
          f"({outcome.edge_derived_count} derived, "
          f"{outcome.edge_hypothesis_count} hypothesis)")
    print(f"  evidence-derived matches: {outcome.evidence_derived_edges} "
          f"(observed relationships); hypothesis-path elements: "
          f"{outcome.possible_attack_path_elements} (never proven exploitation)")
    print(f"  finding nodes: {outcome.finding_nodes} -> EXPLOITABLE-confirmed: "
          f"{outcome.exploitable_confirmed_findings} "
          f"(intel casefile closure ONLY); not-demonstrated: "
          f"{outcome.exploitation_not_demonstrated_elements}")
    print(f"  would_execute_here={outcome.would_execute_here} (always 0)")


def main() -> int:
    print(__doc__)
    try:
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)

            def store_path(session_ref: str):
                return tmp / "fabric" / f"{session_ref.replace(':', '_')}.json"

            app._session_store_path = store_path                    # noqa: SLF001
            app._fabric_refs = lambda: (                             # noqa: SLF001
                "session:phase09:epistemic", "exec:phase09",
                "at:phase09",
            )

            # ---- Session 1: a real CR3 session with the AI attack artifact ----
            sess1 = types.SimpleNamespace(sid="phase09_eg1", data={
                "findings": [
                    _finding("SQL Injection", evidence_text="sqli payload injected"),
                    _finding("XSS", evidence_text="<script>alert(1)</script>"),
                ],
                "attack": _attack([_step("1 exploit SQL injection"),
                                   _step("2 escalate privileges")]),
                "evidence": _evidence_records("phase09_eg1", ["finding:phase09_eg1:0"]),
            })
            # ---- Session 2: an EXPLOITABLE-confirmed closure reached by the intel
            # casefile closure (confirming test + executed proof), WITH the hypothesis
            # chain coexisting so the distinction is visible. ----
            sess2, tid2, rid2, evid2 = spine.seed_investigation(
                "phase09_egx", outcome="positive",
            )
            sess2.data["findings"] = [_finding("SQL Injection",
                                               evidence_text="sqli payload")]
            sess2.data["evidence"] = _evidence_records("phase09_egx",
                                                       ["finding:phase09_egx:0"])
            sess2.data["attack"] = _attack([_step("1 exploit SQL injection")])
            rec2 = pf.http_exchange_record(
                "phase09_egx", 0, method="GET", url="http://127.0.0.1/",
                request_headers=[], status=200, response_headers=[],
                response_body=b"ok", response_content_type="text/plain",
                redirect_chain=[], executed=True, execution_class="executed",
                source="engine-derived", client_visibility="CLIENT_SAFE",
                test_ref=tid2, result_ref=rid2, evidence_refs=list(evid2),
            )
            pf.add(sess2, rec2)

            def view(s):
                return types.SimpleNamespace(sid=s.sid, data=s.data)

            app._load_session_epistemic_context = lambda sref: view(sess1)  # noqa: SLF001
            outcome, store, _ = app._run_epistemic_engine(           # noqa: SLF001
                target="https://t.test",
                session_ref="session:phase09_eg1",
                execution_ref="exec:phase09_eg1",
                execution_attempt_id="at:phase09_eg1",
            )
            _show(outcome, "OP-EXV-GRAPH (plain CR3 session, hypothesis chain)")
            for r in store.records():
                p = r.semantic_payload
                print(f"  [GRAPH] {p['element_kind']}:{p['element_type']} "
                      f"tier={p['tier']:9s} | {p['epistemic_label']} | "
                      f"claim={p['exploitation_claim']} "
                      f"path={p['possible_attack_path']}")
            assert outcome.provider_interacted_with_target is False
            assert outcome.exploitable_confirmed_findings == 0

            print("\n=== conduit surface ===")
            app._load_session_epistemic_context = lambda sref: view(sess1)  # noqa: SLF001
            conduit = app.run_capability(ee.OPERATION_ID, "https://t.test")
            print(f"  op={conduit.operation_id} engine_key={conduit.engine_key} "
                  f"capability={conduit.capability_id} provider={conduit.provider_id} "
                  f"record_count={conduit.record_count} interacted="
                  f"{conduit.provider_interacted_with_target}")

            print("\n--- P9: EXPLOITABLE only via the intel casefile closure ---")
            app._load_session_epistemic_context = lambda sref: view(sess2)  # noqa: SLF001
            outcome2, store2, _ = app._run_epistemic_engine(         # noqa: SLF001
                target="https://t.test",
                session_ref="session:phase09_egx",
                execution_ref="exec:phase09_egx",
                execution_attempt_id="at:phase09_egx",
            )
            _show(outcome2, "OP-EXV-GRAPH (finding confirmed EXPLOITABLE by closure)")
            for r in store2.records():
                p = r.semantic_payload
                print(f"  [GRAPH] {p['element_kind']}:{p['element_type']} "
                      f"tier={p['tier']:9s} | {p['epistemic_label']} | "
                      f"claim={p['exploitation_claim']} "
                      f"path={p['possible_attack_path']}")
                if p["element_type"] == "finding":
                    print(f"      note: {p['note']}")
            find = [r.semantic_payload for r in store2.records() if
                    r.semantic_payload["element_type"] == "finding"][0]
            step = [r.semantic_payload for r in store2.records() if
                    r.semantic_payload["element_type"] == "step"][0]
            assert find["exploitation_claim"] == ee.CLAIM_CONFIRMED
            assert step["exploitation_claim"] == ee.CLAIM_NOT_DEMONSTRATED
            assert step["possible_attack_path"] is True
            assert outcome2.exploitable_confirmed_findings == 1

            print("\n--- P9: replay idempotence ---")
            app._load_session_epistemic_context = lambda sref: view(sess1)  # noqa: SLF001
            again, store4, _ = app._run_epistemic_engine(            # noqa: SLF001
                target="https://t.test",
                session_ref="session:phase09_eg1",
                execution_ref="exec:phase09_eg1",
                execution_attempt_id="at:phase09_eg1",
            )
            print(f"  replay idempotence: first pass recorded "
                  f"{outcome.record_count} decisions; replay recorded "
                  f"{again.record_count} (0 means EXV-EPISTEMIC-GRAPH-1.0 records "
                  f"never duplicate)")

            print("\n--- downstream: epistemic decisions distinguishable, never findings ---")
            all_records = store.records() + store2.records()
            print(f"  records: {len(all_records)} "
                  f"epistemic_graph={sum(is_epistemic_graph_derived(r) for r in all_records)} "
                  f"fabric_decisions={sum(is_fabric_decision_record(r) for r in all_records)} "
                  f"security_findings={sum(render_as_security_finding(r) for r in all_records)}")
            if all_records:
                ok, reason = correlation._correlation_eligible(     # noqa: SLF001
                    all_records[0], session_ref="session:phase09_eg1",
                )
                print(f"  adjudication excluded from correlation: eligible={ok} "
                      f"reason='{reason}'")

            print("\n--- certification subject (doc07 §5): subject only, certifies nothing ---")
            subject = ee.epistemic_certification_subject()
            print(f"  {subject['capability_id']}/{subject['provider_id']} "
                  f"envelope={subject['authority_envelope']}")
            print(f"  conditions={len(subject['conditions'])} "
                  f"exclusions={len(subject['exclusions'])}")

            print("\nSynthetic phase-09 demonstration complete. The graph is the CR3 "
                  "deterministic projection rebuilt with the same inputs and output; "
                  "hypothesis attack paths are never treated as proven exploitation; "
                  "EXPLOITABLE claims come only from the intel casefile closure. No "
                  "provider launch, no scan, no network egress, no target request, no "
                  "execution.")
        return 0
    finally:
        pass


if __name__ == "__main__":
    raise SystemExit(main())