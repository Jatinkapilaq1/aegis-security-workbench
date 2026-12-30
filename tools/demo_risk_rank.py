#!/usr/bin/env python3
"""demo_risk_rank.py - runnable demonstration of CAP-RISK-RANK (P3-09).

Drives the evidence-linked risk-ranking engine (``aegis.fabric.risk_rank``)
with concrete input findings and prints the expected outputs: DERIVED
TARGET_OBSERVATION records (record_kind POSITIVE, ``derivation_rule_id`` +
``input_refs`` + source ``evidence_refs``), the AEGIS prioritization score and
factor breakdown, and the guard that no POLICY_FACT DENIED / RELEVANT_OUT_OF_SCOPE
/ EXPANDED_AUTHORIZATION_REQUIRED record is produced (ranking is a derived
artifact, not an authorization or scope decision).

Stdlib + the package. No network, no external binary.

Usage:
    python tools/demo_risk_rank.py

Expected output (stable on this tree, commit corpus of the P3-09 engine):
    terminal_state        COMPLETED
    ranked findings       2 (critical SQLi, medium stored XSS)
    factor records        2, all TARGET_OBSERVATION / POSITIVE
    summary record        1, TARGET_OBSERVATION / POSITIVE, derivation_rule_id
                          EXV-AEGIS-PRIORITIZATION-1.0
    input_refs            fabric-observation:sqli, fabric-observation:xss (summary)
    evidence_refs         evidence:sqli-1, evidence:xss-1 (carried through)
    POLICY_FACT records   0
    forbidden kinds       none of DENIED / RELEVANT_OUT_OF_SCOPE /
                          EXPANDED_AUTHORIZATION_REQUIRED
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis.fabric import risk_rank as rr
from aegis.fabric.records import EvidenceStore, RecordStore

FORBIDDEN_POLICY_KINDS = (
    "DENIED",
    "RELEVANT_OUT_OF_SCOPE",
    "EXPANDED_AUTHORIZATION_REQUIRED",
)

FINDINGS = (
    {
        "observation_id": "fabric-observation:sqli",
        "capability_id": "CAP-WEB-XSS",
        "operation_id": "OP-WEB-XSS-REFLECTION",
        "record_class": "TARGET_OBSERVATION",
        "record_kind": "POSITIVE",
        "truth_authority_ceiling": "RECORD",
        "name": "SQLi reflection candidate",
        "severity": "critical",
        "confidence": "high",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cvss_score": 9.8,
        "cwe": "CWE-89",
        "tags": ["attack.T1190"],
        "evidence_refs": ("evidence:sqli-1",),
    },
    {
        "observation_id": "fabric-observation:xss",
        "capability_id": "CAP-WEB-XSS",
        "operation_id": "OP-WEB-XSS-REFLECTION",
        "record_class": "TARGET_OBSERVATION",
        "record_kind": "POSITIVE",
        "truth_authority_ceiling": "RECORD",
        "name": "Stored XSS reflection candidate",
        "severity": "medium",
        "confidence": "medium",
        "cwe": "CWE-79",
        "tags": [],
        "evidence_refs": ("evidence:xss-1",),
    },
)

BUSINESS_CONTEXT = {
    "business_impact": 8.0,
    "exploitability": 7.0,
}


def main() -> int:
    print("CAP-RISK-RANK runnable demonstration (P3-09)")
    print("=" * 78)

    store = RecordStore(session_ref="session:demo")
    evidence = EvidenceStore()
    outcome = rr.rank_findings(
        findings=FINDINGS,
        business_context=BUSINESS_CONTEXT,
        session_ref="session:demo",
        execution_ref="exec:demo-risk-rank",
        execution_attempt_id="attempt:demo-risk-rank",
        record_store=store,
        evidence_store=evidence,
    )

    factor_records = [r for r in outcome.records
                      if r.semantic_payload.get("record_type") == "EXV_RISK_FACTOR"]
    summary_records = [r for r in outcome.records
                       if r.semantic_payload.get("record_type") == "EXV_RISK_RANKING"]
    policy_records = [r for r in outcome.records
                      if r.record_class == "POLICY_FACT"]
    forbidden = [r for r in outcome.records if r.record_kind in FORBIDDEN_POLICY_KINDS]

    print("\n1. Input findings (2)")
    for f in FINDINGS:
        print("   - %-12s %-8s %-8s cvss=%-5s cwe=%-6s tags=%s"
              % (f["observation_id"], f["severity"], f["confidence"],
                 f.get("cvss_score", "-"), f.get("cwe", "-"),
                 ",".join(f["tags"]) or "-"))
        print("     evidence_refs=%s" % ", ".join(f["evidence_refs"]))

    print("\n2. Outcome")
    print("   terminal_state   %s" % outcome.terminal_state)
    print("   completion_extent %s" % outcome.completion_extent)
    print("   ranked_count     %s" % outcome.ranked_count)
    print("   record_count     %s" % outcome.record_count)

    print("\n3. Factor records (%d) - DERIVED TARGET_OBSERVATION"
          % len(factor_records))
    for r in factor_records:
        p = r.semantic_payload
        print("   - %s" % p["source_observation_id"])
        print("     record_class  %s" % r.record_class)
        print("     record_kind   %s" % r.record_kind)
        print("     derivation_rule_id %s" % r.derivation_rule_id)
        print("     input_refs    %s" % ", ".join(r.input_refs))
        print("     evidence_refs %s" % ", ".join(r.evidence_refs))
        print("     truth_ceiling %s (preserved, not promoted)"
              % r.truth_authority_ceiling)
        print("     aegis_score   %d" % p["aegis_prioritization_score"])

    print("\n4. Summary record (%d) - DERIVED TARGET_OBSERVATION"
          % len(summary_records))
    for r in summary_records:
        p = r.semantic_payload
        print("   record_class  %s" % r.record_class)
        print("   record_kind   %s" % r.record_kind)
        print("   derivation_rule_id %s" % r.derivation_rule_id)
        print("   input_refs    %s" % ", ".join(r.input_refs))
        print("   evidence_refs %s" % ", ".join(r.evidence_refs))
        print("   ranked order (by score desc):")
        for item in p["ranked_findings"]:
            print("     - %-28s score=%d"
                  % (item["source_observation_id"], item["aegis_prioritization_score"]))

    print("\n5. Guards")
    print("   POLICY_FACT records        %d" % len(policy_records))
    print("   forbidden kinds present    %s"
          % (any(r.record_kind in FORBIDDEN_POLICY_KINDS for r in outcome.records)))
    for rec in outcome.records:
        assert rec.record_class != "POLICY_FACT", \
            "ranking produced a POLICY_FACT record (fabricated scope/authorization fact)"
        assert rec.record_kind not in FORBIDDEN_POLICY_KINDS, \
            "ranking produced a forbidden policy kind %r" % rec.record_kind
    assert len(factor_records) == len(FINDINGS)
    assert len(summary_records) == 1
    assert all(r.record_class == "TARGET_OBSERVATION" for r in factor_records + summary_records)
    assert all(r.record_kind == "POSITIVE" for r in factor_records + summary_records)
    assert all(r.evidence_refs for r in factor_records + summary_records)
    assert sorted(r.input_refs for r in factor_records) == \
        sorted((f["observation_id"],) for f in FINDINGS)
    assert forbidden == []

    print("\n6. Sample record payload (first factor, JSON)")
    print(json.dumps(factor_records[0].semantic_payload, indent=2, sort_keys=True))

    print("\nResult: PASS - ranking is a derived artifact; no authorization/scope"
          " facts fabricated.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())