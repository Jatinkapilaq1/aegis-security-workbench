"""Runnable Phase-07 Execution-Proof Ledger adjudication demonstration.

``python -m aegis.fabric.phase_07_demo`` drives CAP-EXV-PROOF (OP-EXV-PROOF)
through the REAL conduit application path over throwaway record stores, then
prints a plain-text transcript. Local-only; no real network egress, no
execution, no live-proof enforcement (executor stays PENDING_WAVE3_EXECUTOR).

Tracks demonstrated:
- Executed truth comes ONLY from actually-executed intel captures
  (``executed=True`` + ``execution_class='executed'`` + deterministic/
  engine-derived source): a real loopback HTTP capture adjudicates as
  ``executed_truth``; a template/recommended/AI-proposed record can NEVER.
- A plan record or approved consent CANNOT become proof of execution:
  ``approved_plan_steps`` are counted as ``consent_approved_but_unexecuted``
  and ``plan_or_consent_cannot_become_proof`` — approved consent is one input,
  never execution. Consent alone writes NO proof records.
- Provenance closure + visibility are reused from the OR-2B1 intel ledger bound
  to the ORIGINATING session: executed proofs close to test -> result ->
  evidence (GROUNDED) or an honest tested_not_observed discharge
  (NEGATIVE_DISCHARGE); ungrounded proof is never client-viewable.
- A proof entry never implies exploit success or a confirmed vulnerability.
- Fabric projections preserve source evidence (evidence_refs) and are
  replay-idempotent (derived EXV-PROOF-LEDGER-1.0 records never duplicate).
"""

from __future__ import annotations

import tempfile
import types
from pathlib import Path

from aegis.fabric import capability_app as app
from aegis.fabric import correlation
from aegis.fabric import proof_engine
from aegis.fabric.records import (
    RecordStore,
    is_fabric_decision_record,
    is_proof_adjudication_derived,
    render_as_security_finding,
)
from aegis.intel import proof_examples as examples


def _show(outcome: proof_engine.ProofEngineOutcome, title: str) -> None:
    print(f"\n--- {title} ---")
    print(f"  terminal_state={outcome.terminal_state} "
          f"provider_started={outcome.provider_started} "
          f"provider_interacted_with_target={outcome.provider_interacted_with_target}")
    print(f"  proof records in ledger: {outcome.proof_records_in_ledger} "
          f"(executed-truth={outcome.executed_truth_records}, "
          f"non-executed={outcome.non_executed_records})")
    print(f"  provenance projection: grounded={outcome.grounded_projection} "
          f"negative_discharge={outcome.negative_discharge_projection} "
          f"ungrounded={outcome.ungrounded_projection}")
    print(f"  approved consent NEVER becomes proof: "
          f"{outcome.consent_approved_but_unexecuted} consented steps counted, "
          f"not executed (verified={outcome.plan_or_consent_cannot_become_proof})")
    print(f"  execution_would_happen_here={outcome.execution_would_happen_here} "
          f"(always 0) executor={outcome.carried_forward_executor}")


def main() -> int:
    print(__doc__)
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)

        def store_path(session_ref: str):
            return tmp / "fabric" / f"{session_ref.replace(':', '_')}.json"

        app._session_store_path = store_path                    # noqa: SLF001
        app._fabric_refs = lambda: (                             # noqa: SLF001
            "session:phase07:proof", "exec:phase07:proof", "at:phase07:proof",
        )

        # ---- Session 1: a REAL executed proof ledger (loopback capture) ----
        sess, pids, _captured = examples.golden_http_capture_example(
            "phase07:proof:executed",
        )
        view = types.SimpleNamespace(
            sid=sess.sid,
            data={
                "proof": sess.data["proof"],
                "investigations": sess.data["investigations"],
                "evidence": sess.data["evidence"],
            },
        )
        consent_steps = [
            {"step_id": "0:scan", "intent": "OP-WEB-XSS-REFLECTION",
             "target_changing": True, "state": "running",
             "consent": {"decision": "approved", "by": "user", "ts": 1.0}},
        ]
        app._load_session_proof_context = lambda sref: view     # noqa: SLF001
        app._consented_plan_steps = lambda sref: consent_steps  # noqa: SLF001

        print("\n=== Run 1: executed proof ledger + approved consent steps ===")
        outcome, store, _ = app._run_proof_engine(              # noqa: SLF001
            target="target-1", session_ref="session:phase07:proof",
            execution_ref="exec:phase07:proof",
            execution_attempt_id="at:phase07:proof",
        )
        _show(outcome, "OP-EXV-PROOF (executed ledger)")
        conduit = app.run_capability(proof_engine.OPERATION_ID, "target-1")
        print("  conduit surface: "
              f"op={conduit.operation_id} engine_key={conduit.engine_key} "
              f"capability={conduit.capability_id} provider={conduit.provider_id} "
              f"record_count={conduit.record_count} interacted="
              f"{conduit.provider_interacted_with_target}")
        for rec in store.records():
            p = rec.semantic_payload
            print(f"  [PROOF] subject={p['subject_proof_id']} "
                  f"executed_truth={p['executed_truth']} "
                  f"closure={p['provenance_closure']} "
                  f"client_viewable={p['client_viewable']} "
                  f"evidence_refs={len(rec.evidence_refs)} "
                  f"does_not_imply_exploit={p['proof_does_not_imply_exploit_success']}")

        print("=== Run 2: approved consent, NO proof ledger ===")
        view2 = types.SimpleNamespace(
            sid="phase07:consent-only",
            data={
                "proof": {"_seq": 0, "records": {}},
                "investigations": {"_seq": 0, "records": {}},
                "evidence": {"evidence": [], "capped": False},
            },
        )
        app._load_session_proof_context = lambda sref: view2    # noqa: SLF001
        app._consented_plan_steps = lambda sref: consent_steps  # noqa: SLF001
        outcome2, store2, _ = app._run_proof_engine(            # noqa: SLF001
            target="target-1", session_ref="session:phase07:consent-only",
            execution_ref="exec:phase07:consent",
            execution_attempt_id="at:phase07:consent",
        )
        _show(outcome2, "OP-EXV-PROOF (consent-only)")
        print(f"  adjudication records written: {outcome2.record_count} "
              f"(consent alone writes NO proof records)")

        # ---- The explicit distinction + idempotence ----
        print("\n--- P7: approved consent is NOT proof of execution ---")
        print("  Run 1: consent steps existing while executed proof is counted "
              "separately; consent alone (Run 2) adjudicates 0 executed-truth "
              "and writes 0 records.")
        # Re-run the REAL executed ledger against the SAME store to prove the
        # derived EXV-PROOF-LEDGER-1.0 records are replay-idempotent.
        app._load_session_proof_context = lambda sref: view     # noqa: SLF001
        app._consented_plan_steps = lambda sref: consent_steps  # noqa: SLF001
        again, store3, _ = app._run_proof_engine(               # noqa: SLF001
            target="target-1", session_ref="session:phase07:proof",
            execution_ref="exec:phase07:proof",
            execution_attempt_id="at:phase07:proof",
        )
        print(f"  replay idempotence over the executed ledger: "
              f"{outcome.record_count} written on the first pass, "
              f"{again.record_count} on replay (0 means "
              f"EXV-PROOF-LEDGER-1.0 records never duplicate)")

        # ---- Read-time distinguishability ----
        print("\n--- downstream: proof adjudications distinguishable, never findings ---")
        all_records = store.records()
        print(f"  records: {len(all_records)} "
              f"proof_adj={sum(is_proof_adjudication_derived(r) for r in all_records)} "
              f"fabric_decisions={sum(is_fabric_decision_record(r) for r in all_records)} "
              f"security_findings={sum(render_as_security_finding(r) for r in all_records)}")
        if all_records:
            ok, reason = correlation._correlation_eligible(     # noqa: SLF001
                all_records[0], session_ref="session:phase07:proof",
            )
            print(f"  adjudication excluded from correlation: eligible={ok} "
                  f"reason='{reason}'")

        print("\n--- certification subject (doc07 §5): subject only, certifies nothing ---")
        subject = proof_engine.proof_certification_subject()
        print(f"  {subject['capability_id']}/{subject['provider_id']} "
              f"envelope={subject['authority_envelope']}")
        print(f"  conditions={len(subject['conditions'])} "
              f"exclusions={len(subject['exclusions'])}")

        print("\nSynthetic phase-07 demonstration complete. Live-proof confirmation "
              "stays PENDING_WAVE3_EXECUTOR; katana/parameter-discovery and "
              "A3-confirm remain recon-observation boundaries (WAVE-3/WAVE-7); "
              "certification is subject-only. No real network egress, no execution.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())