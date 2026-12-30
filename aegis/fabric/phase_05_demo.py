"""Runnable Phase-05 Truth-State Engine 2.0 demonstration.

``python -m aegis.fabric.phase_05_demo`` drives CAP-TRUTH-STATE (OP-TRUTH-STATE)
and the truth-ledger slice (OP-TRUTH-LEDGER) through the REAL conduit
application path over a throwaway session store, then walks the Phase-05
checklist surface and prints a plain-text transcript.

Tracks demonstrated:
- P5-01 authority-envelope + producer-kind restrictions (REQ-CAP-004, TRUTH-4/
  8/11, REQ-CAP-041) — nothing renders above the declared envelope.
- P5-02 assured report flow (REQ-CAP-043/XDOM-018): coverage holes are explicit,
  un-grounded answers carry an explicit H- marker (TRUTH-10), CERTIFIED stays
  bound to a scoped cert envelope, the assurance tier never raises authority.
- P5-03 truth ledger: TRUTH-6 absence (tested_not_observed vs untested),
  bounded-negative decision persistence (REQ-CAP-044/§6), TRUTH-9 out-of-scope
  reach (observed, never grants execution), XDOM-011/TRUTH-3 relevance-hypothesis
  namespace (never auto-promoted), TRUTH-7 compliance-as-view, TRUTH-5/11
  confirm-evidence classification contract (live executor integration
  PENDING_WAVE3_EXECUTOR — this engine never executes a confirmation).

All input records are EXPLICITLY LABELED fixtures for the phase. Local-only; no
real network egress, no confirmation execution.
"""

from __future__ import annotations

import tempfile
from datetime import datetime, timezone
from pathlib import Path

from aegis.fabric import capability_app as app
from aegis.fabric import truth_ledger
from aegis.fabric import truth_state
from aegis.fabric.records import (
    KIND_NEGATIVE,
    KIND_POSITIVE,
    KIND_UNTESTED,
    MODE_AUTHORITATIVE_FABRIC,
    ObservationRecord,
    RecordStore,
    derive_observation_id,
    is_fabric_decision_record,
    is_negative_decision_derived,
    is_relevance_hypothesis,
    is_truth_claim_derived,
)
from aegis.fabric.types import record_kind_class

SESSION = "session:phase05:demo"
EXEC = "exec:phase05:demo"
AT = "at:phase05:demo"

PROV = "PROV-P5-DEMO"
ADP = "ADP-P5-DEMO"


def _record(
    *,
    kind: str,
    op: str,
    ceiling: str,
    key: str,
    payload: dict | None = None,
    negative_meaning: str | None = None,
) -> ObservationRecord:
    return ObservationRecord(
        observation_id=derive_observation_id(
            session_ref=SESSION, execution_ref=EXEC, execution_attempt_id=AT,
            record_class=record_kind_class(kind), record_kind=kind,
            producer_id=PROV, producer_version="1.0.0",
            local_record_key=f"demo:{op}:{key}",
        ),
        record_class=record_kind_class(kind),
        record_kind=kind,
        observed_at_utc=datetime.now(timezone.utc),
        execution_mode=MODE_AUTHORITATIVE_FABRIC,
        capability_id="CAP-WEB-XSS",
        operation_id=op,
        execution_ref=EXEC,
        execution_attempt_id=AT,
        session_ref=SESSION,
        provider_id=PROV,
        adapter_id=ADP,
        provider_version="1.0.0",
        adapter_version="1.0.0",
        normalizer_schema_version="1.0.0",
        target_refs=("target-1",),
        evidence_refs=("ev:demo:1",),
        truth_authority_ceiling=ceiling,
        negative_meaning=negative_meaning,
        semantic_payload={} if payload is None else payload,
    )


def _collector(tmp: Path):
    """Build a throwaway session store plus the fixture records (explicitly labeled)."""

    def store_path(session_ref: str):
        return tmp / "fabric" / f"{session_ref.replace(':', '_')}.json"

    app._session_store_path = store_path          # noqa: SLF001
    app._fabric_refs = lambda: (SESSION, EXEC, AT)  # noqa: SLF001

    store = RecordStore(session_ref=SESSION, store_path=store_path(SESSION))

    fixtures = {
        "observed-reflection-candidate": _record(
            kind=KIND_POSITIVE, op="OP-WEB-XSS-REFLECTION", ceiling="observed",
            key="refl", payload={"host": "target-1", "parameter": "q"},
        ),
        "riskrank-record(derived-envelope)": _record(
            kind=KIND_POSITIVE, op="OP-RISK-RANK", ceiling="observed",
            key="rank", payload={"host": "target-1", "parameter": "q"},
        ),
        "model-derived-hypothesis": _record(
            kind=KIND_POSITIVE, op="OP-TRUTH-STATE", ceiling="observed",
            key="model", payload={"hypothesis_namespace": "AI"},
        ),
        "bounded-negative": _record(
            kind=KIND_NEGATIVE, op="OP-WEB-XSS-REFLECTION", ceiling="observed",
            key="neg",
            negative_meaning="EXPLOITABILITY_NOT_DEMONSTRATED_UNDER_TESTED_CONDITIONS",
            payload={"negative_meaning": (
                "EXPLOITABILITY_NOT_DEMONSTRATED_UNDER_TESTED_CONDITIONS"
            )},
        ),
        "untested-coverage-fact": _record(
            kind=KIND_UNTESTED, op="OP-NET-DNS-RECORDS", ceiling="hypothesis",
            key="unt",
        ),
        "out-of-scope-reference": _record(
            kind=KIND_POSITIVE, op="OP-WEB-XSS-REFLECTION", ceiling="observed",
            key="oos", payload={"out_of_scope_reference": True},
        ),
        "confirm-result-fixture": _record(
            kind=KIND_POSITIVE, op="OP-WEB-CONFIRM-RENDER", ceiling="observed",
            key="conf", payload={"record_type": "CONFIRM_RESULT"},
        ),
    }

    for label, rec in fixtures.items():
        store.put(rec)
        print(f"[fixture] {label:<34} {rec.observation_id[:26]}")
    return store, fixtures


def main() -> int:
    print(__doc__)
    with tempfile.TemporaryDirectory() as tmp:
        store, fixtures = _collector(Path(tmp))

        print("\n--- P5-01 OP-TRUTH-STATE through the conduit (envelopes) ---")
        ts = app.run_capability(truth_state.OPERATION_ID, "target-1")
        print(f"  terminal_state={ts.terminal_state} record_count={ts.record_count}")

        ts_store = RecordStore(session_ref=SESSION, store_path=app._session_store_path(SESSION))
        claims = [r for r in ts_store.records() if is_truth_claim_derived(r)]
        print(f"  durable truth-claim decisions: {len(claims)}")
        for c in claims:
            print(f"    input_ref={c.input_refs[0][:26]} claim={c.semantic_payload['claim_authority']} "
                  f"basis={c.semantic_payload['restriction_basis']}")

        print("\n--- P5-03 OP-TRUTH-LEDGER through the conduit (absence/scope/hypothesis/confirm) ---")
        tl = app.run_capability(truth_ledger.OPERATION_ID, "target-1")
        print(f"  terminal_state={tl.terminal_state} persisted_decision_records={tl.record_count}")
        print(f"   {tl.status_message}")

        live = RecordStore(session_ref=SESSION, store_path=app._session_store_path(SESSION))
        neg = [r for r in live.records() if is_negative_decision_derived(r)]
        print(f"  bounded-negative decision: {len(neg)} -> input_ref={neg[0].input_refs[0][:26] if neg else '-'}")
        if neg:
            print(f"    tested_condition={neg[0].negative_meaning}")
            print(f"    limits={neg[0].semantic_payload['limits']} evidence_refs={neg[0].evidence_refs}")

        print("\n--- P5-03 TRUTH-6/9 + XDOM-011 classification over the fixture set ---")
        for label, rec in (
            ("bounded-negative", fixtures["bounded-negative"]),
            ("untested-coverage-fact", fixtures["untested-coverage-fact"]),
            ("out-of-scope-reference", fixtures["out-of-scope-reference"]),
            ("model-derived-hypothesis", fixtures["model-derived-hypothesis"]),
        ):
            absence = truth_ledger.classify_absence(rec)
            scope = truth_ledger.classify_scope_reach(rec, authorized_roots=("target-1",))
            hyp = truth_ledger.classify_relevance_hypothesis(rec)
            print(f"  {label:<24} absence={absence.state:<18} "
                  f"scope={scope.label:<26} execution_authorized={scope.execution_authorized}")
            print(f"  {'':<24} hypothesis_namespace={hyp.namespace if hyp else '-'} "
                  f"hypothesis_authority={hyp.authority if hyp else '-'}")

        print("\n--- P5-03 read-time classification (distinguishable downstream) ---")
        for r in live.records():
            classes = [
                name for name, fn in (
                    ("truth-claim", is_truth_claim_derived),
                    ("negative-decision", is_negative_decision_derived),
                    ("relevance-hypothesis", is_relevance_hypothesis),
                )
                if fn(r)
            ]
            print(f"  {r.observation_id[:26]} kind={r.record_kind:<10} "
                  f"class={'|'.join(classes) if classes else 'finding-source'}")

        print("\n--- TRUTH-7 compliance-as-view (never a manufactured finding) ---")
        surface = {}
        for r in store.records():
            ev = truth_state.evaluate_claim(
                record_id=r.observation_id,
                source_authority=str(r.truth_authority_ceiling or "hypothesis").lower(),
                declared_envelope=truth_state.DECLARED_AUTHORITY_ENVELOPES.get(
                    r.operation_id, "derived"
                ),
            )
            surface[r.observation_id] = ev.claim_authority
        view = truth_ledger.compliance_view(
            {
                "CC-INPUT-VALIDATION": [fixtures["observed-reflection-candidate"].observation_id],
                "CC-LOGGING-COVERAGE": [fixtures["untested-coverage-fact"].observation_id],
                "CC-RETEST-PENDING": [],
            },
            surface,
        )
        for row in view.rows:
            print(f"  {row.control_id:<26} status={row.status:<24} manufactured={row.manufactured}")

        print("\n--- P5-03 confirm evidence contract (executor is WAVE-3) ---")
        conf = truth_ledger.classify_confirm_evidence(
            fixtures["confirm-result-fixture"],
        )
        print(f"  authority={conf.classified_authority} gate={conf.gate} "
              f"executed_here={conf.executed_here} integration={conf.integration_status}")

        print("\n--- downstream correlation excludes decisions/hypotheses ---")
        from aegis.fabric.correlation import correlate_findings
        loader = app._load_session_source_records(SESSION)
        outcome = correlate_findings(
            findings=tuple(loader),
            session_ref=SESSION,
            execution_ref=EXEC,
            execution_attempt_id=AT,
            record_store=live,
        )
        print(f"  source findings fed: {len(loader)} excluded={outcome.excluded}")

        print("\nSynthetic phase-05 demonstration complete. Confirmation execution remains "
              "PENDING_WAVE3_EXECUTOR (later execution capability); no exploitation scope "
              "was pulled into this phase.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())