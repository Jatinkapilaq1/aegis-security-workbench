"""Runnable Phase-10 NEXT-BEST-TEST ENGINE demonstration.

``python -m aegis.fabric.phase_10_demo`` drives CAP-EXV-NBT (OP-EXV-NBT) through
the REAL conduit application path over throwaway record stores, then prints a
plain-text transcript. Local-only; no provider launch, no scan, no network
egress, no target request, no execution.

Tracks demonstrated:
- The candidates are the session's ISOLATED hypothesis steps: nodes of the CR3
  deterministic attack graph (aegis/reasoning/graph.py, investigation_contract_v1
  §4) with zero incoming evidence edges (§4.4.3/§4.4.4) — the testable evidence
  gap IS the next best test.
- Recommendations are ordered deterministically by attack-path (plan) position,
  1-based priorities, capped at DEFAULT_MAX_RECOMMENDATIONS — same inputs, same
  outputs, every time.
- Every recommendation is hypothesis-tier and NEVER upgrades a tier
  (TRUTH-11), never selects an operation/action-profile, never escalates into
  resolution or execution (capability_contract_v1 §5 / capability_execution_model_v1
  §2: "the Fabric is NOT Next-Best-Test"); chain/impact hypotheses are never
  recommended.
- A step with no evidence gap (every step evidence-matched) or an empty attack
  graph produces ZERO recommendations and an honest non-empty status — an
  engine that invents work would be a fabrication.
- Recommendations are replay-idempotent (derived records never duplicate) and
  are never security findings (distinguishable by derivation_rule_id
  EXV-NEXT-BEST-TEST-1.0, excluded from correlation).
"""

from __future__ import annotations

import tempfile
import types
from pathlib import Path

from aegis.fabric import capability_app as app
from aegis.fabric import correlation
from aegis.fabric import next_best_test_engine as nbt
from aegis.fabric.records import (
    RecordStore,
    is_fabric_decision_record,
    is_next_best_test_derived,
    render_as_security_finding,
)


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


def _session(sid: str, findings, steps) -> types.SimpleNamespace:
    return types.SimpleNamespace(sid=sid, data={
        "findings": findings,
        "attack": _attack(steps),
        "evidence": _evidence_records(
            sid, [f"finding:{sid}:{i}" for i in range(len(findings))]),
    })


def _show(outcome: nbt.NextBestTestOutcome, title: str) -> None:
    print(f"\n--- {title} ---")
    print(f"  terminal_state={outcome.terminal_state} "
          f"provider_started={outcome.provider_started} "
          f"provider_interacted_with_target={outcome.provider_interacted_with_target}")
    print(f"  attack graph: {outcome.hypothesis_steps} hypothesis steps "
          f"(evidence-verified={outcome.verified_steps}, "
          f"isolated evidence gap={outcome.evidence_gap_steps})")
    print(f"  next-best-test recommendations written: "
          f"{outcome.recommendation_count} "
          f"(cap {outcome.max_recommendations}); "
          f"execution_selections_made={outcome.execution_selections_made} "
          f"would_execute_here={outcome.would_execute_here}")
    print(f"  status: {outcome.status_message}")


def _print_recs(store: RecordStore) -> None:
    recs = [r for r in store.records() if is_next_best_test_derived(r)]
    for r in sorted(recs, key=lambda r: r.semantic_payload["priority"]):
        p = r.semantic_payload
        print(f"  [NBT] priority={p['priority']} step_index={p['step_index']} "
              f"tier={p['tier']} gap={p['gap_kind'][:34]}... "
              f"exec={p['would_execute_here']} sel={p['execution_selection']}")
        print(f"        note: {p['note']}")


def main() -> int:
    print(__doc__)
    try:
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)

            def store_path(session_ref: str):
                return tmp / "fabric" / f"{session_ref.replace(':', '_')}.json"

            app._session_store_path = store_path                    # noqa: SLF001
            app._fabric_refs = lambda: (                             # noqa: SLF001
                "session:phase10:nbt", "exec:phase10", "at:phase10",
            )

            # ---- Session 1: one evidence-matched step + two isolated steps ----
            sess1 = _session(
                "phase10_nbt1",
                findings=[_finding("SQL Injection", evidence_text="sqli payload")],
                steps=[_step("1 exploit SQL Injection"),
                       _step("2 escalate privileges"),
                       _step("3 pivot to internal host")],
            )
            # ---- Session 2: every step evidence-matched -> zero recommendations ----
            sess2 = _session(
                "phase10_nbt2",
                findings=[_finding("SQL Injection", evidence_text="sqli payload")],
                steps=[_step("1 exploit SQL Injection")],
            )

            def view(s):
                return types.SimpleNamespace(sid=s.sid, data=s.data)

            app._load_session_next_best_context = lambda sref: view(sess1)  # noqa: SLF001
            outcome, store, _ = app._run_next_best_test_engine(     # noqa: SLF001
                target="https://t.test",
                session_ref="session:phase10_nbt1",
                execution_ref="exec:phase10_nbt1",
                execution_attempt_id="at:phase10_nbt1",
            )
            _show(outcome, "OP-EXV-NBT (isolated hypothesis steps = evidence gaps)")
            _print_recs(store)
            assert outcome.hypothesis_steps == 3
            assert outcome.verified_steps == 1
            assert outcome.evidence_gap_steps == 2
            assert outcome.recommendation_count == 2
            assert outcome.execution_selections_made == 0
            assert outcome.would_execute_here == 0
            assert outcome.provider_interacted_with_target is False

            print("\n=== conduit surface ===")
            app._load_session_next_best_context = lambda sref: view(sess1)  # noqa: SLF001
            conduit = app.run_capability(nbt.OPERATION_ID, "https://t.test")
            print(f"  op={conduit.operation_id} engine_key={conduit.engine_key} "
                  f"capability={conduit.capability_id} provider={conduit.provider_id} "
                  f"record_count={conduit.record_count} finding_count="
                  f"{conduit.finding_count} interacted="
                  f"{conduit.provider_interacted_with_target}")

            print("\n--- P10: no evidence gap -> zero recommendations, honest status ---")
            app._load_session_next_best_context = lambda sref: view(sess2)  # noqa: SLF001
            outcome2, store2, _ = app._run_next_best_test_engine(   # noqa: SLF001
                target="https://t.test",
                session_ref="session:phase10_nbt2",
                execution_ref="exec:phase10_nbt2",
                execution_attempt_id="at:phase10_nbt2",
            )
            _show(outcome2, "OP-EXV-NBT (every step evidence-matched)")
            assert outcome2.evidence_gap_steps == 0
            assert outcome2.recommendation_count == 0

            print("\n--- P10: replay idempotence ---")
            app._load_session_next_best_context = lambda sref: view(sess1)  # noqa: SLF001
            again, store3, _ = app._run_next_best_test_engine(      # noqa: SLF001
                target="https://t.test",
                session_ref="session:phase10_nbt1",
                execution_ref="exec:phase10_nbt1",
                execution_attempt_id="at:phase10_nbt1",
            )
            print(f"  replay idempotence: first pass recorded "
                  f"{outcome.record_count} recommendations; replay recorded "
                  f"{again.record_count} (0 means EXV-NEXT-BEST-TEST-1.0 records "
                  f"never duplicate)")

            print("\n--- downstream: recommendations distinguishable, never findings ---")
            all_records = store.records() + store2.records()
            print(f"  records: {len(all_records)} "
                  f"next_best_test={sum(is_next_best_test_derived(r) for r in all_records)} "
                  f"fabric_decisions={sum(is_fabric_decision_record(r) for r in all_records)} "
                  f"security_findings={sum(render_as_security_finding(r) for r in all_records)}")
            if all_records:
                ok, reason = correlation._correlation_eligible(     # noqa: SLF001
                    all_records[0], session_ref="session:phase10_nbt1",
                )
                print(f"  recommendation excluded from correlation: eligible={ok} "
                      f"reason='{reason}'")

            print("\n--- certification subject (doc07 §5): subject only, certifies nothing ---")
            subject = nbt.next_best_test_certification_subject()
            print(f"  {subject['capability_id']}/{subject['provider_id']} "
                  f"envelope={subject['authority_envelope']}")
            print(f"  conditions={len(subject['conditions'])} "
                  f"exclusions={len(subject['exclusions'])}")

            print("\nSynthetic phase-10 demonstration complete. Isolated hypothesis "
                  "steps are the evidence gaps; every recommendation is hypothesis-tier, "
                  "deterministically ranked by attack-path order, and never selects or "
                  "executes an operation — the Fabric is NOT Next-Best-Test. No provider "
                  "launch, no scan, no network egress, no target request, no execution.")
        return 0
    finally:
        pass


if __name__ == "__main__":
    raise SystemExit(main())
