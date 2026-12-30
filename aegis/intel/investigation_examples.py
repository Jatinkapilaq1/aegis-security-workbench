"""OR-2A hermetic examples (OR-2A §20-§23).

Each example is a **deterministic fixture** - it drives the investigative record layer
with in-memory fixture data and NEVER runs a test against an external system. They exist
so the OR-1 story (Observation -> Question -> Hypothesis -> Test -> Result -> Pivot ->
Surprise -> Relationship) is provable as data, not as an LLM-reconstructed narrative.

The example session stubs only need `sid` + `data`. They simulate a bound session sufficiently
for the grounding guard: evidence/finding refs referenced by a client-visible record resolve
against the stub's `data`, so CLIENT_SAFE is preserved where grounded (and demoted where a ref
is missing - the "no orphan intelligence" check).
"""
import types

from aegis.intel import investigation as inv


def _stub(sid, findings=None, evidence_records=None):
    data = {}
    if findings:
        data["findings"] = findings
    if evidence_records is not None:
        data["evidence"] = {"evidence": evidence_records, "capped": False}
    return types.SimpleNamespace(sid=sid, data=data)


# ---------------------------------------------------------------------------
# §20 GOLDEN EXAMPLE: SSL/TLS - HSTS absent, does HTTPS exist?
# ---------------------------------------------------------------------------
def golden_https_hsts_example(sid="example:https"):
    """Observation: Strict-Transport-Security absent.

    Question: Does HTTPS exist for this asset?
    Hypotheses: H1 HTTPS exists but HSTS is missing; H2 HTTPS does not exist.
    Test: HTTPS capability probe (deterministic fixture outcome = HTTPS present).
    Result: H2 disproved (HTTPS exists), H1 weakened->supported on the HSTS gap.
    Relationship: remediation_dependency noted for the HSTS header fix.
    """
    # Fixture substrate so evidence/finding refs resolve (hermetic).
    findings = [{"name": "Missing Strict-Transport-Security Header",
                 "matched_at": "https://target.example/", "source": "Nuclei",
                 "evidence": "Strict-Transport-Security absent on https://target.example",
                 "severity": "low"}]
    evidence_records = [{"id": "evid:example:https:ev:0",
                         "finding_ref": "finding:example:https:0",
                         "raw": "Strict-Transport-Security absent"}]
    sess = _stub(sid, findings, evidence_records)

    created = []

    q = inv.question_record(
        sid, 0, question="Does HTTPS exist for this asset?",
        security_value="high", trigger_refs=["evid:example:https:ev:0"],
        source="operator-supplied", client_visibility="CLIENT_SAFE",
        evidence_refs=["evid:example:https:ev:0"], status="open")
    qid = inv.add(sess, q)
    created.append(qid)

    h1 = inv.hypothesis_record(
        sid, 1, question_ref=qid, statement="HTTPS exists but HSTS is missing.",
        trigger_refs=[qid], source="ai-proposed", client_visibility="INTERNAL", status="open")
    h1id = inv.add(sess, h1)
    created.append(h1id)

    h2 = inv.hypothesis_record(
        sid, 2, question_ref=qid, statement="HTTPS does not exist for this asset.",
        trigger_refs=[qid], source="ai-proposed", client_visibility="INTERNAL", status="open")
    h2id = inv.add(sess, h2)
    created.append(h2id)

    t = inv.test_record(
        sid, 3, question_ref=qid, hypothesis_refs=[h1id, h2id],
        trigger_refs=[qid], asset="https://target.example/", operation="HTTPS capability probe",
        engine_or_tool="deterministic fixture", expected_signal="valid HTTPS response",
        source="deterministic", client_visibility="CLIENT_SAFE", status="planned",
        authorization_ref="auth:scan:target.example")
    tid = inv.add(sess, t)
    created.append(tid)

    # deterministic fixture outcome: HTTPS is present (H2 refuted)
    result = inv.result_record(
        sid, 4, test_ref=tid, outcome="positive",
        summary="HTTPS is present; response served over TLS",
        evidence_refs=["evid:example:https:ev:0"],
        supporting_refs=[h1id], contradicting_refs=[h2id],
        observed_signal="200 over TLS with server certificate",
        source="engine-derived", client_visibility="CLIENT_SAFE", negative_state=None)
    # test must actually reach an execution state (started) before it can be completed
    inv.transition(sess, tid, "started", reason="engine began the HTTPS capability probe",
                   by="engine-derived")
    inv.complete_test(sess, tid, result_record=result, by="engine-derived")
    created.append(result["result_id"])

    # H2 is disproved (HTTPS does not exist <- refuted); H1 is supported.
    inv.transition(sess, h2id, "disproved", reason="HTTPS capability probe succeeded",
                   by="engine-derived")
    inv.transition(sess, h1id, "supported",
                   reason="HTTPS exists; HSTS gap remains on the response headers",
                   by="engine-derived")

    # remediation dependency: fixing the HSTS header depends on HTTPS being enabled,
    # which is now confirmed - a genuine, evidence-backed remediation_dependency.
    rel = inv.relationship_record(
        sid, 5, type="remediation_dependency",
        source_refs=[tid, result["result_id"]],
        evidence_refs=["evid:example:https:ev:0"],
        endpoints=["https://target.example/"],
        tier="derived", confidence="confirmed", client_visibility="CLIENT_SAFE",
        source="deterministic")
    relid = inv.add(sess, rel)
    created.append(relid)

    return sess, created


# ---------------------------------------------------------------------------
# §21 NEGATIVE EXAMPLE: SQLi hypothesis, authorized probe, tested-not-observed
# ---------------------------------------------------------------------------
def negative_sqli_example(sid="example:sqli"):
    """Candidate SQL-injection hypothesis -> authorized sqlmap-like test fixture ->
    test completes -> no injection signal observed.

    Required: Test.status == completed, Result == TESTED_NOT_OBSERVED.
    It must NOT read as failed / not_tested / vulnerability=false.
    """
    findings = [{"name": "Parameter reflecting user input",
                 "matched_at": "https://target.example/app?q=1", "source": "AEGIS Passive",
                 "evidence": "application reflects query parameter", "severity": "info"}]
    evidence_records = [{"id": "evid:example:sqli:ev:0",
                         "finding_ref": "finding:example:sqli:0",
                         "raw": "application reflects query parameter in response"}]
    sess = _stub(sid, findings, evidence_records)
    created = []

    q = inv.question_record(
        sid, 0, question="Is the reflected parameter injectable via SQL?",
        security_value="medium", trigger_refs=["evid:example:sqli:ev:0"],
        source="operator-supplied", client_visibility="CLIENT_SAFE",
        evidence_refs=["evid:example:sqli:ev:0"])
    qid = inv.add(sess, q)
    created.append(qid)

    h = inv.hypothesis_record(
        sid, 1, question_ref=qid,
        statement="The reflected parameter is SQL injectable.",
        trigger_refs=[qid], source="ai-proposed", client_visibility="INTERNAL", status="open")
    hid = inv.add(sess, h)
    created.append(hid)

    t = inv.test_record(
        sid, 2, question_ref=qid, hypothesis_refs=[hid], trigger_refs=[qid],
        asset="https://target.example/app?q=1", operation="SQL injection probe",
        engine_or_tool="sqlmap-like fixture", expected_signal="DB error / injection marker",
        source="deterministic", client_visibility="CLIENT_SAFE", status="planned",
        authorization_ref="auth:scan:target.example")
    tid = inv.add(sess, t)
    created.append(tid)

    # The probe COMPLETED and observed NO injection signal (a positive negative).
    result = inv.result_record(
        sid, 3, test_ref=tid, outcome="tested_not_observed",
        summary="probe completed; no SQL-injection signal observed",
        observed_signal="200 normal responses, no DB error / no injection marker",
        negative_state="TESTED_NOT_OBSERVED",
        contradicting_refs=[hid], client_visibility="CLIENT_REDACTED",
        evidence_refs=["evid:example:sqli:ev:0"], source="engine-derived")
    # the probe must reach an execution state before it can be completed
    inv.transition(sess, tid, "started", reason="engine began the SQL injection probe",
                   by="engine-derived")
    completed, rid = inv.complete_test(sess, tid, result_record=result,
                                       by="engine-derived")
    created.append(rid)

    assert completed["status"] == "completed"
    rec = inv.read(sess, rid)
    assert rec["outcome"] == "tested_not_observed"
    assert rec["negative_state"] == "TESTED_NOT_OBSERVED"
    return sess, created


# ---------------------------------------------------------------------------
# §22 PIVOT EXAMPLE: Question A -> Hypothesis A -> Test A -> contradiction -> pivot -> B
# ---------------------------------------------------------------------------
def pivot_example(sid="example:pivot"):
    """Question A -> Hypothesis A -> Test A -> result contradicts A -> Pivot -> Question B.
    The PivotRecord MUST reference the exact Test/Result that caused the change."""
    findings = [{"name": "Server offloads requests to backend",
                 "matched_at": "https://target.example/", "source": "httpx", "severity": "info",
                 "evidence": "X-Via header indicates intermediate proxy"}]
    evidence_records = [{"id": "evid:example:pivot:ev:0",
                         "finding_ref": "finding:example:pivot:0",
                         "raw": "request routed through an intermediate proxy"}]
    sess = _stub(sid, findings, evidence_records)
    created = []

    qa = inv.question_record(
        sid, 0, question="Does the origin directly expose the admin path?",
        security_value="high", trigger_refs=["evid:example:pivot:ev:0"],
        source="operator-supplied", client_visibility="CLIENT_SAFE",
        evidence_refs=["evid:example:pivot:ev:0"])
    qaid = inv.add(sess, qa)
    created.append(qaid)

    ha = inv.hypothesis_record(
        sid, 1, question_ref=qaid, statement="The origin directly exposes /admin.",
        trigger_refs=[qaid], status="open", source="ai-proposed", client_visibility="INTERNAL")
    haid = inv.add(sess, ha)
    created.append(haid)

    ta = inv.test_record(
        sid, 2, question_ref=qaid, hypothesis_refs=[haid], trigger_refs=[qaid],
        asset="https://target.example/admin", operation="direct origin probe",
        engine_or_tool="fixture", expected_signal="admin panel served by origin",
        status="planned", source="deterministic", client_visibility="CLIENT_SAFE",
        authorization_ref="auth:scan:target.example")
    taid = inv.add(sess, ta)
    created.append(taid)

    # The result CONTRADICTS Hypothesis A: origin never sees /admin (proxy answers 404).
    result_a = inv.result_record(
        sid, 3, test_ref=taid, outcome="tested_not_observed",
        summary="origin does not serve /admin; proxy answers instead",
        observed_signal="404 from proxy; no admin panel",
        negative_state="TESTED_NOT_OBSERVED", contradicting_refs=[haid],
        client_visibility="CLIENT_SAFE", evidence_refs=["evid:example:pivot:ev:0"],
        source="engine-derived")
    inv.transition(sess, taid, "started", reason="engine began the /admin probe",
                   by="engine-derived")
    _, rid_a = inv.complete_test(sess, taid, result_record=result_a, by="engine-derived")
    created.append(rid_a)

    inv.transition(sess, haid, "disproved", reason="origin never served /admin",
                   by="engine-derived")

    # Pivot MUST reference the exact test/result that caused it.
    qb = inv.question_record(
        sid, 4, question="Is /admin exposed only through the proxy?",
        security_value="high", trigger_refs=[rid_a], source="operator-supplied",
        client_visibility="CLIENT_SAFE", evidence_refs=["evid:example:pivot:ev:0"])
    qbid = inv.add(sess, qb)
    created.append(qbid)

    pivot = inv.pivot_record(
        sid, 5, original_question_ref=qaid, original_hypothesis_refs=[haid],
        trigger_test_ref=taid, trigger_result_ref=rid_a,
        reason_for_pivot="origin does not expose /admin; the exposure must be proxy-served",
        new_question_ref=qbid, source="deterministic", client_visibility="CLIENT_SAFE",
        evidence_refs=[rid_a])
    pid = inv.add(sess, pivot)
    created.append(pid)

    assert pivot["trigger_test_ref"] == taid
    assert pivot["trigger_result_ref"] == rid_a
    return sess, created


# ---------------------------------------------------------------------------
# §23 SURPRISE EXAMPLE: expected same headers across routes, but one route differs
# ---------------------------------------------------------------------------
def surprise_example(sid="example:surprise"):
    """Expected model: the same security headers across all routes. Actual evidence: one
    route behaves differently. SurpriseRecord is created only because the difference is
    evidence-backed (expected_model + contradicting observation both present)."""
    findings = [{"name": "Inconsistent security headers across routes",
                 "matched_at": "https://target.example/", "source": "httpx", "severity": "info",
                 "evidence": "CSP differs on /api/* vs rest of the app"}]
    evidence_records = [{"id": "evid:example:surprise:ev:0",
                         "finding_ref": "finding:example:surprise:0",
                         "raw": "/api/health lacks CSP present on all other routes"}]
    sess = _stub(sid, findings, evidence_records)
    created = []

    surprise = inv.surprise_record(
        sid, 0, expected_model="all routes share the same security headers",
        observed_fact="the /api/health route omits the Content-Security-Policy header "
                      "present on every other route",
        evidence_refs=["evid:example:surprise:ev:0"],
        why_material="a header inconsistency isolates a route served by a different "
                     "code path / component boundary",
        follow_up_question_ref=None, priority_effect="raise", source="engine-derived",
        client_visibility="CLIENT_SAFE")
    sid_ = inv.add(sess, surprise)
    created.append(sid_)

    # A surprise without evidence_refs is rejected (must be evidence-backed, §10).
    try:
        inv.surprise_record(sid, 999, expected_model="x", observed_fact="y",
                            source="engine-derived", client_visibility="INTERNAL")
        raised = False
    except ValueError:
        raised = True
    assert raised, "surprise without evidence must be rejected"
    return sess, created
