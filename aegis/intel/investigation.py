"""OR-2A investigative record layer (additive, session-scoped persistence).

Lets AEGIS durably remember the STORY OF THE INVESTIGATION (OR-0): what question was
asked, why it was justified, what hypothesis was considered, what test was actually
performed, what result occurred, whether it was positive/negative/inconclusive, whether
it caused a pivot, whether a material surprise occurred, and what relationships were
established.

Design rules (docs/reporting/01-18; OR-2A brief):
- Additive only. Reuses the existing evidence ``evid:{sid}:ev:{seq}`` ID convention and
  the session's atomic JSON persistence. Never rewrites existing mechanisms.
- Every record carries the OR-1 common contract (record_id, session_id, timestamp,
  record_type, source, client_visibility, evidence_refs, finding_refs, parent_refs,
  created_by, schema_version).
- Lifecycle state changes are append-only transitions, never destructive mutation.
- Negative states are distinct enums; they never collapse to false/failed/none.
- The AI may propose/suggest/summarize but can never claim a test ran, create evidence,
  upgrade exploitability, or create a verified relationship without runtime/evidence refs.
- Records that cannot be grounded (unresolved evidence/finding refs) are demoted to
  internal visibility - never surfaced as client intelligence.
"""
import time

from config import settings

SCHEMA_VERSION = 1

# ---- client visibility (docs 12/15; OR-2A §15) ------------------------------
VISIBILITY = ("INTERNAL", "CLIENT_SAFE", "CLIENT_REDACTED", "SENSITIVE", "NEVER_REPORT")

# Explicit disclosure policy (hardening gate §4). Tuple ordering is NOT an ordinal
# privilege lattice - INTERNAL sits at index 0 but is the *most* restrictive disclosure
# target. Permissions are asserted by `effective_visibility`, never inferred from index.
DISCLOSURE_TO_CLIENT = {"CLIENT_SAFE", "CLIENT_REDACTED"}
# A record in any of these states may surface to the client only with positive grounding.
DISCLOSURE_RESTRICTED = {"CLIENT_SAFE", "CLIENT_REDACTED", "SENSITIVE"}

# ---- provenance source / created_by (OR-2A §16) -----------------------------
# deterministic | engine-derived | operator-supplied | ai-proposed
SOURCE = ("deterministic", "engine-derived", "operator-supplied", "ai-proposed")

# ---- record types (OR-2A §2) -----------------------------------------------
RECORD_TYPES = ("question", "hypothesis", "test", "result", "pivot", "surprise",
                "relationship")

# ---- question statuses (OR-2A §4) -------------------------------------------
QUESTION_STATUSES = ("open", "answered", "abandoned", "blocked")

# ---- hypothesis statuses (OR-2A §5) -----------------------------------------
HYPOTHESIS_STATUSES = ("open", "supported", "weakened", "disproved",
                       "confirmed_as_finding", "abandoned")

# ---- test statuses (OR-2A §6) -----------------------------------------------
TEST_STATUSES = ("planned", "authorized", "started", "completed", "failed",
                 "cancelled", "interrupted", "unavailable", "skipped", "out_of_scope")

# ---- result outcome classes (OR-2A §7) --------------------------------------
RESULT_OUTCOMES = ("positive", "tested_not_observed", "inconclusive", "could_not_test",
                   "out_of_scope")

# ---- negative states (OR-2A §8) ----
# Tested-not-observed is a *positive negative* (we looked, it was not reproduced). These
# five states MUST NOT collapse into false/failed/none/empty (docs 02/06; OR-2A §8).
NEGATIVE_STATES = ("TESTED_NOT_OBSERVED", "NOT_TESTED", "COULD_NOT_TEST", "OUT_OF_SCOPE",
                   "INCONCLUSIVE")

# ---- relationship types (OR-2A §11; brief set) -------------------------------
RELATIONSHIP_TYPES = ("same_asset", "same_root_cause", "same_control_family", "related",
                      "amplifies", "prerequisite_for", "enables", "remediation_dependency",
                      "recommended_before", "can_parallelize", "verified_chain_step")

# Only attack-path-authorized relationship types may contribute to a multi-step chain
# (OR-1 doc 07 §2; OR-2A §11). Everything else remains non-chain linkage.
ATTACK_PATH_RELATIONSHIPS = ("prerequisite_for", "enables", "verified_chain_step")

# ---- session index keys -----------------------------------------------------
INDEX_KEY = "investigations"


# =============================================================================
# Common record construction
# =============================================================================
def record_id(sid, rtype, seq):
    """Session-scoped stable ID, matching the existing `evid:{sid}:ev:{seq}` grammar."""
    return f"inv:{sid}:{rtype}:{seq}"


def _transition(to, ts=None, reason=None, by=None):
    """One append-only lifecycle transition (§14): state changes are never destructive."""
    return {
        "to": to,
        "ts": ts if ts is not None else time.time(),
        "reason": reason,
        "by": by,
    }


def _base(sid, rtype, seq, **kw):
    """Build the common contract fields shared by every record (§3)."""
    rec = {
        "record_id": record_id(sid, rtype, seq),
        "session_id": sid,
        "timestamp": kw.get("timestamp", time.time()),
        "record_type": rtype,
        "source": kw.get("source", "deterministic"),
        "client_visibility": kw.get("client_visibility", "INTERNAL"),
        "evidence_refs": list(kw.get("evidence_refs") or []),
        "finding_refs": list(kw.get("finding_refs") or []),
        "parent_refs": list(kw.get("parent_refs") or []),
        "created_by": kw.get("created_by", "aegis"),
        "schema_version": SCHEMA_VERSION,
        "created_at": kw.get("created_at", time.time()),
    }
    return rec


def _validate_source(source):
    if source not in SOURCE:
        raise ValueError(f"invalid source {source!r}; expected one of {SOURCE}")
    return source


def _validate_visibility(visibility):
    if visibility not in VISIBILITY:
        raise ValueError(f"invalid client_visibility {visibility!r}; "
                         f"expected one of {VISIBILITY}")
    return visibility


# =============================================================================
# Record factories (each returns a fresh, validated record dict)
# =============================================================================
def question_record(sid, seq, **kw):
    """QuestionRecord (§4). Question text must be client-safe factual language; never
    private model chain-of-thought. source `ai-proposed` is allowed to *propose*, but the
    stored text must still be factual and client-safe."""
    _validate_source(kw.get("source", "deterministic"))
    _validate_visibility(kw.get("client_visibility", "INTERNAL"))
    if not kw.get("question") or not str(kw["question"]).strip():
        raise ValueError("question text is required")
    status = kw.get("status", "open")
    if status not in QUESTION_STATUSES:
        raise ValueError(f"invalid question status {status!r}")
    rec = _base(sid, "question", seq, **kw)
    rec.update({
        "question_id": rec["record_id"],
        "question": str(kw["question"]).strip(),
        "security_value": kw.get("security_value", "none"),
        "status": status,
        "trigger_refs": list(kw.get("trigger_refs") or []),
        "selected_test_ref": kw.get("selected_test_ref"),
        "resolution": kw.get("resolution"),
        "transitions": [_transition(status, ts=rec["created_at"],
                                    reason="created", by=rec["created_by"])],
    })
    return rec


def hypothesis_record(sid, seq, **kw):
    """HypothesisRecord (§5). ``confirmed_as_finding`` does NOT mean exploitable; a
    hypothesis never silently enters the findings register."""
    _validate_source(kw.get("source", "deterministic"))
    _validate_visibility(kw.get("client_visibility", "INTERNAL"))
    if not kw.get("statement") or not str(kw["statement"]).strip():
        raise ValueError("hypothesis statement is required")
    status = kw.get("status", "open")
    if status not in HYPOTHESIS_STATUSES:
        raise ValueError(f"invalid hypothesis status {status!r}")
    rec = _base(sid, "hypothesis", seq, **kw)
    rec.update({
        "hypothesis_id": rec["record_id"],
        "question_ref": kw.get("question_ref"),
        "statement": str(kw["statement"]).strip(),
        "trigger_refs": list(kw.get("trigger_refs") or []),
        "supporting_refs": list(kw.get("supporting_refs") or []),
        "contradicting_refs": list(kw.get("contradicting_refs") or []),
        "status": status,
        "confidence": kw.get("confidence", "hypothesis"),
        "test_refs": list(kw.get("test_refs") or []),
        "resolution": kw.get("resolution"),
        "transitions": [_transition(status, ts=rec["created_at"],
                                    reason="created", by=rec["created_by"])],
    })
    return rec


def test_record(sid, seq, **kw):
    """TestRecord (§6) - an ACTUAL assessment action. Status must be one of the test
    lifecycle statuses; it may NEVER be authored directly as `completed` without a runtime
    transition (see complete_test)."""
    _validate_source(kw.get("source", "deterministic"))
    _validate_visibility(kw.get("client_visibility", "INTERNAL"))
    status = kw.get("status", "planned")
    if status not in TEST_STATUSES:
        raise ValueError(f"invalid test status {status!r}")
    if status == "completed":
        # Only the runtime transition (complete_test) writes `completed` - a created
        # test cannot claim completion (§25: "tests cannot appear completed without
        # runtime transition").
        raise ValueError("test cannot be created as 'completed'; use complete_test()")
    rec = _base(sid, "test", seq, **kw)
    rec.update({
        "test_id": rec["record_id"],
        "question_ref": kw.get("question_ref"),
        "hypothesis_refs": list(kw.get("hypothesis_refs") or []),
        "trigger_refs": list(kw.get("trigger_refs") or []),
        "authorization_ref": kw.get("authorization_ref"),
        "asset": kw.get("asset"),
        "operation": kw.get("operation"),
        "engine_or_tool": kw.get("engine_or_tool"),
        "parameters_safe": kw.get("parameters_safe", {}),
        "started_at": kw.get("started_at"),
        "completed_at": kw.get("completed_at"),
        "status": status,
        "expected_signal": kw.get("expected_signal"),
        "result_ref": kw.get("result_ref"),
        "stop_reason": kw.get("stop_reason"),
        "risk_class": kw.get("risk_class"),
        "transitions": [_transition(status, ts=rec["created_at"],
                                    reason="created", by=rec["created_by"])],
    })
    return rec


def result_record(sid, seq, **kw):
    """ResultRecord (§7). Encodes outcome semantics - a positive/mixed verdict, never a
    vague boolean. Negative states stay distinct (never false/failed/none)."""
    _validate_source(kw.get("source", "deterministic"))
    _validate_visibility(kw.get("client_visibility", "INTERNAL"))
    outcome = kw.get("outcome") or kw.get("status")
    if outcome not in RESULT_OUTCOMES:
        raise ValueError(f"invalid result outcome {outcome!r}; expected one of "
                         f"{RESULT_OUTCOMES}")
    if not kw.get("test_ref"):
        raise ValueError("result requires a test_ref")
    rec = _base(sid, "result", seq, **kw)
    rec["result_id"] = rec["record_id"]
    rec.update({
        "test_ref": kw["test_ref"],
        "outcome": outcome,
        "summary": kw.get("summary") or _outcome_summary(outcome),
        "supporting_refs": list(kw.get("supporting_refs") or []),
        "contradicting_refs": list(kw.get("contradicting_refs") or []),
        "observed_signal": kw.get("observed_signal"),
        "confidence": kw.get("confidence", "tentative"),
        "negative_state": kw.get("negative_state"),
    })
    return rec


def pivot_record(sid, seq, **kw):
    """PivotRecord (§9). A pivot MUST reference the evidence/result that caused it; a
    decorative/generated pivot with no causal ref is rejected."""
    _validate_source(kw.get("source", "deterministic"))
    _validate_visibility(kw.get("client_visibility", "INTERNAL"))
    if not kw.get("trigger_test_ref") and not kw.get("trigger_result_ref"):
        raise ValueError("pivot requires trigger_test_ref and/or trigger_result_ref "
                         "(causal evidence)")
    if not kw.get("new_question_ref"):
        raise ValueError("pivot requires new_question_ref")
    rec = _base(sid, "pivot", seq, **kw)
    rec.update({
        "pivot_id": rec["record_id"],
        "original_question_ref": kw.get("original_question_ref"),
        "original_hypothesis_refs": list(kw.get("original_hypothesis_refs") or []),
        "trigger_test_ref": kw.get("trigger_test_ref"),
        "trigger_result_ref": kw.get("trigger_result_ref"),
        "reason_for_pivot": kw.get("reason_for_pivot"),
        "new_question_ref": kw["new_question_ref"],
    })
    return rec


def surprise_record(sid, seq, **kw):
    """SurpriseRecord (§10). Requires an expected model + contradicting observation; it
    never means merely 'interesting finding'."""
    _validate_source(kw.get("source", "deterministic"))
    _validate_visibility(kw.get("client_visibility", "INTERNAL"))
    if not kw.get("expected_model"):
        raise ValueError("surprise requires expected_model")
    if not kw.get("observed_fact"):
        raise ValueError("surprise requires observed_fact")
    if not kw.get("evidence_refs"):
        raise ValueError("surprise requires evidence_refs (a contradicting observation)")
    rec = _base(sid, "surprise", seq, **kw)
    rec.update({
        "surprise_id": rec["record_id"],
        "expected_model": kw["expected_model"],
        "observed_fact": kw["observed_fact"],
        "why_material": kw.get("why_material"),
        "follow_up_question_ref": kw.get("follow_up_question_ref"),
        "priority_effect": kw.get("priority_effect"),
    })
    return rec


def relationship_record(sid, seq, **kw):
    """InvestigationRelationshipRecord (§11). Requires source refs + provenance + a
    confidence + client-safe state. Never auto-created from finding co-occurrence."""
    _validate_source(kw.get("source", "deterministic"))
    _validate_visibility(kw.get("client_visibility", "INTERNAL"))
    rtype = kw.get("type")
    if rtype not in RELATIONSHIP_TYPES:
        raise ValueError(f"invalid relationship type {rtype!r}; expected one of "
                         f"{RELATIONSHIP_TYPES}")
    if not kw.get("source_refs"):
        raise ValueError("relationship requires source_refs (derivation/provenance)")
    tier = kw.get("tier")
    if tier not in ("observed", "derived", "hypothesis"):
        raise ValueError("relationship tier must be observed/derived/hypothesis")
    rec = _base(sid, "relationship", seq, **kw)
    rec.update({
        "relationship_id": rec["record_id"],
        "type": rtype,
        "endpoints": list(kw.get("endpoints") or []),
        "source_refs": list(kw.get("source_refs") or []),
        "test_ref": kw.get("test_ref"),
        "result_ref": kw.get("result_ref"),
        "tier": tier,
        "confidence": kw.get("confidence", "tentative"),
        "chain_step": kw.get("chain_step", rtype in ATTACK_PATH_RELATIONSHIPS),
    })
    return rec


def _outcome_summary(outcome):
    return {
        "positive": "test reproduced the expected signal",
        "tested_not_observed": "test completed; the expected signal was not observed",
        "inconclusive": "test produced no clear confirmation or refutation",
        "could_not_test": "the test could not be performed",
        "out_of_scope": "the test was out of authorized scope",
    }.get(outcome, outcome)


# =============================================================================
# Session index (additive, session-scoped store)
# =============================================================================
def _store(session):
    """The session-scoped index dict. Legacy sessions without one get an empty store -
    no migration, no exception, no fabricated records (OR-2A §13)."""
    idx = getattr(session, "data", {}).get(INDEX_KEY)
    if not isinstance(idx, dict):
        return {"_seq": 0, "records": {}}
    if not isinstance(idx.get("records"), dict):
        return {"_seq": idx.get("_seq", 0), "records": {}}
    return idx


def _next_seq(store):
    seq = int(store.get("_seq") or 0)
    return seq


def add(session, record):
    """Append one record to the session's investigative index (additive, append-only).
    Session binding is authoritative: the persisted record is always re-keyed to
    `session.sid` and the session's high-water seq, so a record constructed against the
    wrong sid is still bound correctly. Returns the record_id. Uses the session's durable
    data so a later persist() atomically saves it (OR-2A §12)."""
    sid = session.sid
    store = session.data.setdefault(INDEX_KEY, {"_seq": 0, "records": {}})
    seq = _next_seq(store)
    rtype = record.get("record_type", "record")

    if rtype == "relationship":
        # Verified relationship / attack-chain gate (hardening §2). Runs BEFORE the
        # relationship is appended so an unverified chain claim is never durably recorded.
        record = _gate_relationship_chain(session, record)

    rec = dict(record)
    rec["record_id"] = record_id(sid, rtype, seq)
    rec[f"{rtype}_id"] = rec["record_id"]
    rec["session_id"] = sid
    store["_seq"] = seq + 1
    store["records"][rec["record_id"]] = rec
    return rec["record_id"]


def transition(session, rid, to, reason=None, by="aegis"):
    """Append a lifecycle transition to an existing record (OR-2A §14). Validates the
    transition against the record type's allowed statuses. Returns the updated record."""
    store = _store(session)
    rec = store["records"].get(rid)
    if rec is None:
        raise KeyError(f"no investigation record {rid}")
    rtype = rec["record_type"]
    allowed = {
        "question": QUESTION_STATUSES,
        "hypothesis": HYPOTHESIS_STATUSES,
        "test": TEST_STATUSES,
    }.get(rtype, None)
    if allowed is not None and to not in allowed:
        raise ValueError(f"invalid {rtype} status {to!r}; expected one of {allowed}")
    if rtype == "test" and to == "completed":
        # completed is reserved for the runtime execution transition (complete_test);
        # a bare status assignment can never claim a test ran (hardening §5).
        raise ValueError("test 'completed' requires the runtime complete_test() transition; "
                         "a status assignment cannot attest execution")
    rec["status"] = to
    rec.setdefault("transitions", []).append(_transition(to, reason=reason, by=by))
    return rec


def complete_test(session, rid, result_record=None, completed_at=None, by="engine-derived"):
    """The ONLY runtime path that moves a test to `completed` and attaches its result_ref
    (OR-2A §25: tests cannot appear completed without runtime transition). Creates the
    result record if provided (or a default could_not_test placeholder is NOT created -
    the caller must supply a real result)."""
    store = _store(session)
    rec = store["records"].get(rid)
    if rec is None:
        raise KeyError(f"no investigation record {rid}")
    if rec["record_type"] != "test":
        raise ValueError("complete_test requires a test record")
    if rec.get("status") not in ("started", "authorized"):
        # A test may only be completed from an actual runtime execution state. A planned
        # test has not begun; an already-completed/failed/cancelled test cannot be completed
        # again. The AI may propose (source=ai-proposed) but a status assignment cannot
        # by itself attest that a test ran (hardening §5).
        raise ValueError(
            f"complete_test requires the test to be 'started' or 'authorized' "
            f"(current status: {rec.get('status')!r}); a test cannot jump "
            f"planned->completed without runtime execution")
    if result_record is not None:
        if result_record["record_type"] != "result":
            raise ValueError("result_record must be a result record")
        if result_record["test_ref"] != rid:
            raise ValueError("result_record.test_ref must match the test id")
        result_id = add(session, result_record)
    else:
        result_id = None
    rec["status"] = "completed"
    rec["completed_at"] = completed_at if completed_at is not None else time.time()
    if result_id:
        rec["result_ref"] = result_id
    rec.setdefault("transitions", []).append(
        _transition("completed", ts=rec["completed_at"], reason="test completed",
                    by=by))
    return rec, result_id


# =============================================================================
# Resolution / read / list (OR-2A §19)
# =============================================================================
def read(session, rid):
    """Read one record by stable id; None if absent (legacy session => None, never a
    fabricated/placeholder record)."""
    return _store(session)["records"].get(rid)


def list_by_session(session, record_type=None):
    """List records for a session, optionally filtered by type, newest first by seq."""
    store = _store(session)
    recs = store["records"]
    if record_type is not None:
        recs = {k: v for k, v in recs.items() if v.get("record_type") == record_type}
    return sorted(recs.values(), key=lambda r: r.get("timestamp", 0), reverse=True)


def resolve(session, rid):
    """Resolve an investigative record id to its record, OR to any session id it refers to
    (finding/evidence/node) - thin resolution through session data. Returns None if the ref
    cannot be resolved (a ref that cannot resolve never fabricates)."""
    store = _store(session)
    if rid in store["records"]:
        return {"kind": "investigation", "record": store["records"][rid]}
    # finding refs (existing grammar)
    if rid.startswith(f"finding:{session.sid}:"):
        try:
            idx = int(rid.rsplit(":", 1)[1])
        except ValueError:
            return None
        findings = session.data.get("findings") or []
        if 0 <= idx < len(findings):
            return {"kind": "finding", "record": findings[idx]}
    # evidence refs
    for r in (((session.data.get("evidence") or {}) or {}).get("evidence") or []):
        if r.get("id") == rid:
            return {"kind": "evidence", "record": r}
    return None


# =============================================================================
# Grounding guard: positive grounding, no orphan client intelligence
# =============================================================================
def _feature_gate_on():
    """True when the investigative feature (evidence/provenance projection) is enabled for
    this deployment. Additive record storage works regardless; only projection/visibility
    is governed by the gate (OR-2A feature-gate rule)."""
    return bool(getattr(settings, "FEATURE_INVESTIGATE", False))


def _refs_resolved(session, refs):
    """Whether every ref resolves in the session's current data. Unresolvable refs are a
    grounding failure - the record cannot claim client-safe grounding."""
    for ref in refs or []:
        if resolve(session, ref) is None:
            return False
    return True


def _resolve_in_session(session, rid):
    """Investigation-store-local resolution (records added to this session)."""
    return _store(session)["records"].get(rid)


def _completed_positive_test(session, rid):
    """True when `rid` is a completed TestRecord whose ResultRecord is positive."""
    t = _store(session)["records"].get(rid)
    if not t or t.get("record_type") != "test" or t.get("status") != "completed":
        return False
    rref = t.get("result_ref")
    r = _store(session)["records"].get(rref) if rref else None
    return bool(r and r.get("outcome") == "positive")


_EXEC_DERIVED = ("engine-derived", "deterministic")
_EXEC_OUTCOMES = ("positive", "tested_not_observed")


def _per_type_grounding(session, record):
    """Positive-grounding policy by record type (hardening §1/§6). Returns True only when
    the requested client-visible disclosure is backed by a *real resolvable grounding path*
    - evidence, a finding, a supporting test/result/pivot, or resolved provenance - never
    by the mere absence of broken refs."""
    rtype = record.get("record_type")
    evidence_refs = list(record.get("evidence_refs") or [])
    finding_refs = list(record.get("finding_refs") or [])
    if any(evidence_refs) and not _refs_resolved(session, evidence_refs):
        return False
    if any(finding_refs) and not _refs_resolved(session, finding_refs):
        return False
    ext = bool(any(evidence_refs) or any(finding_refs))

    if rtype == "question":
        trigger = list(record.get("trigger_refs") or [])
        sel = record.get("selected_test_ref")
        return bool(ext or (any(trigger) and _refs_resolved(session, trigger)) or
                    (sel and _resolve_in_session(session, sel)))
    if rtype == "hypothesis":
        support = list(record.get("supporting_refs") or [])
        return bool(ext or (any(support) and _refs_resolved(session, support)))
    if rtype == "test":
        return bool(ext or (record.get("result_ref") and
                            _resolve_in_session(session, record["result_ref"])))
    if rtype == "result":
        # Result orphan rule (hardening §6): a result can only be grounded/client-visible
        # when its TestRecord exists in the same session with a valid test_ref; and
        # execution-derived positive/tested_not_observed outcomes require the test to have
        # actually completed. An unattached result can never surface as client-safe.
        #
        # OR-2C hardening §1 (no visibility laundering): a `positive` outcome demands a
        # completed positive test; a `tested_not_observed` outcome demands a *completed*
        # test only - never a positive one. TESTED_NOT_OBSERVED is execution completed AND
        # the candidate condition was not observed: requiring a positive test would
        # demote every properly grounded negative result to INTERNAL and force the
        # case-file layer to either bypass visibility or lose the negative conclusion.
        tid = record.get("test_ref")
        t = _resolve_in_session(session, tid) if tid else None
        if not (t and t.get("record_type") == "test"):
            return False
        # OR-2C §2: an honest negative (tested_not_observed) is only client-promotable when
        # an engine/provenance actually executed the probe - never ai-proposed/operator.
        if record.get("outcome") == "tested_not_observed" and \
                record.get("source") not in _EXEC_DERIVED:
            return False
        if record.get("source") in _EXEC_DERIVED and record.get("outcome") in (
                _EXEC_OUTCOMES):
            if record.get("outcome") == "positive":
                # positive execution result must close on a completed positive test
                if not _completed_positive_test(session, tid):
                    return False
            else:
                # tested_not_observed: the test must be completed AND closed on THIS
                # exact result - the negative conclusion belongs to its own provenance,
                # never to a positive test and never to a session-wide search.
                if t.get("status") != "completed":
                    return False
                if t.get("result_ref") != record.get("record_id"):
                    return False
                # bidirectional closure: the ResultRecord must resolve back to the SAME
                # completed TestRecord that owns it (OR-2C §2/§5).
                if record.get("test_ref") != t.get("record_id"):
                    return False
                # feature-gate state must not turn "no broken refs" into grounding: a
                # TESTED_NOT_OBSERVED negative is only client-promotable when it carries
                # non-empty, resolving evidence/provenance of the execution that observed
                # nothing (never from an empty record regardless of the #gate).
                grounded_evidence = (any(evidence_refs) and
                                     _refs_resolved(session, evidence_refs))
                grounded_provenance = (any(finding_refs) and
                                       _refs_resolved(session, finding_refs))
                if not (grounded_evidence or grounded_provenance):
                    return False
        return True
    if rtype == "pivot":
        tr = record.get("trigger_test_ref") or record.get("trigger_result_ref")
        return bool(tr and _resolve_in_session(session, tr))
    if rtype == "surprise":
        return bool(any(evidence_refs) and _refs_resolved(session, evidence_refs))
    if rtype == "relationship":
        src = list(record.get("source_refs") or []) + list(record.get("endpoints") or [])
        if any(src) and _refs_resolved(session, src):
            return True
        return bool(ext)
    return bool(ext)


def _grounding_ok(session, record):
    """Positive-grounding decision including the feature-gate rule. With the investigate
    gate OFF, client-visible disclosure requires real *resolvable evidence* substrate -
    records must not become client-safe from finding refs alone or vacuously from no refs
    (hardening §1). With the gate ON the full per-type policy applies."""
    if not _feature_gate_on():
        evidence = list(record.get("evidence_refs") or [])
        return bool(any(evidence) and _refs_resolved(session, evidence) and
                    _per_type_grounding(session, record))
    return _per_type_grounding(session, record)


def effective_visibility(session, record):
    """Authoritative disclosure policy for a record (hardening §4). CLIENT_SAFE /
    CLIENT_REDACTED / SENSITIVE records are surfaced only when positively grounded; any
    record that fails grounding is demoted to INTERNAL. INTERNAL and NEVER_REPORT are
    returned unchanged (they are the restricting states, not disclosure targets)."""
    desired = record.get("client_visibility", "INTERNAL")
    if desired not in DISCLOSURE_RESTRICTED:
        return desired
    if _grounding_ok(session, record):
        return desired
    return "INTERNAL"


def enforced_visibility(session, record):
    """Back-compat alias for `effective_visibility` (pre-hardening name)."""
    return effective_visibility(session, record)


# =============================================================================
# Verified relationship / attack-chain gate (hardening §2) + PROVENANCE CLOSURE
# =============================================================================
# PROVENANCE CLOSURE (provenance-closure patch §3): a verified material relationship is
# durable only when it has a closed provenance path:
#
#     RelationshipRecord -> explicitly referenced TestRecord
#                           -> explicitly referenced ResultRecord
#                           -> evidence_refs
#
# Every link must exist, belong to the same session, resolve, and satisfy its required
# lifecycle state. A ref merely existing somewhere in the session is insufficient; a
# relationship must never borrow an unrelated test, result, or evidence from the same
# assessment. The invariant is applied to `verified_chain_step` (and the chain-step
# flag on prerequisite_for/enables) only - it is not a generalized graph engine.
def _chain_requirements(session, record):
    """Hard requirements for an attack-path / verified chain claim. Returns
    (ok, reason). A verified chain step is only durable when its endpoints resolve, its
    provenance is non-hypothesis and non-AI, a supporting test actually completed with a
    positive result, and it carries NON-EMPTY evidence provenance that fully resolves
    (provenance-closure invariant)."""
    for ep in list(record.get("endpoints") or []):
        if ep and resolve(session, ep) is None:
            return False, f"endpoint {ep} does not resolve"
    if record.get("tier") == "hypothesis":
        return False, "tier is hypothesis (requires observed/derived provenance)"
    if record.get("source") == "ai-proposed":
        return False, "source is ai-proposed (AI cannot attest runtime execution)"
    if not _has_completed_positive_test(session, record):
        return False, "no completed supporting test with a positive result"
    ev = list(record.get("evidence_refs") or [])
    if not ev:
        # Frozen requirement: 'evidence provenance is absent' MUST reject a verified chain
        # claim. Empty evidence is not a passing state - a verified chain step is nothing
        # without the evidence that belongs to it (provenance-closure invariant).
        return False, "verified chain step requires evidence provenance"
    if not _refs_resolved(session, ev):
        return False, "evidence refs do not resolve"
    return True, None


def _has_completed_positive_test(session, record):
    """Locate the completed, positive TestRecord that EXPLICITLY backs this relationship -
    via relationship.test_ref and/or a relationship.source_ref containing the exact
    TestRecord id (provenance-closure invariant). There is NO global store scan and no
    nearest-test heuristic: a relationship never borrows an unrelated positive test from
    the same assessment. A ref merely existing somewhere in the session is insufficient."""
    store = _store(session)["records"]
    refs = list(record.get("source_refs") or [])
    if record.get("test_ref"):
        refs.append(record["test_ref"])
    for ref in refs:
        r = store.get(ref)
        if r and r.get("record_type") == "test" and _completed_positive_test(session, ref):
            return True
    return False


def _gate_relationship_chain(session, record):
    """Attack-path gate applied when a relationship is added (hardening §2). A
    `verified_chain_step` that does not meet the hard requirements is REJECTED - it is
    never silently preserved. `prerequisite_for`/`enables` relationship records with
    `chain_step=True` that fail the same requirements are DOWNGRADED to a non-verified
    linkage (chain_step=False) rather than rejected. Existing report attack-path gating is
    untouched. Enforces the provenance-closure invariant (see header above)."""
    rtype = record.get("type")
    if rtype != "verified_chain_step" and not (
            rtype in ("prerequisite_for", "enables") and record.get("chain_step")):
        return record
    ok, reason = _chain_requirements(session, record)
    if rtype == "verified_chain_step":
        if not ok:
            raise ValueError(f"cannot create verified_chain_step relationship: {reason}")
        return record
    if not ok:
        rec = dict(record)
        rec["chain_step"] = False
        rec["chain_step_downgraded"] = reason
        return rec
    return record


def sorted_record_ids(session):
    """All record ids for a session (used by assertions/debug)."""
    return sorted(_store(session)["records"].keys())


# =============================================================================
# Phase 06 adjudication (planning & classification, additive to the CR3 model)
# =============================================================================
# These are PURE read-time adjudications over the existing investigation records
# and the CR4 plan consent structure. They create no parallel investigation
# state and author nothing: a hypothesis stays HYPOTHESIS until the required
# evidence exists, and a planned test has execution authority ONLY from the
# validated step-scoped consent mechanism (planning_contract_v1 §2 / §2.3).
#
# - Hypothesis authority (investigation_contract_v1 §2 golden invariant,
#   TRUTH-3/4, XDOM-011): a claim is hypothesis until a completed test with a
#   positive result resolves it; statuses like ``supported`` are claims, not
#   evidence.
# - Test execution boundary (planning_contract_v1 §2, §2.3): execution authority
#   derives exclusively from the existing step-scoped consent structure the CR4
#   runner consumes (``consent.decision == approved`` recorded by the validated
#   step decision; autopilot covering only non-target-changing steps). A plan
#   record, plan-level notice, or caller-provided boolean NEVER establishes it.
# - ``would_execute_here`` is always False: this layer classifies, never runs.

HYPOTHESIS_AUTHORITY_HELD = "hypothesis"
HYPOTHESIS_AUTHORITY_DERIVED = "derived"
HYPOTHESIS_NEEDS_EVIDENCE_NOTE = (
    "an investigation hypothesis stays hypothesis until a completed positive "
    "test with resolving evidence supports it (CR3 §2 golden invariant, "
    "TRUTH-3/4, XDOM-011); never auto-promoted to a finding"
)
CONSENT_INVARIANT_NOTE = (
    "a planned test has execution authority ONLY from the validated step-scoped "
    "consent mechanism (planning_contract_v1 §2, §2.3); a plan record, "
    "plan-level notice, or caller boolean never establishes it"
)

# Test statuses that CLAIM execution started or was authorized. Only these can
# ever adjudicate as execution-authorized, and only when validated step consent
# backs them.
_EXECUTION_CLAIM_STATUSES = ("authorized", "started")


def _as_dict(records):
    """Records may be the session index dict values or a plain list of dicts."""
    return [
        r for r in (records or ()) if isinstance(r, dict)
    ]


def completed_positive_tests(records):
    """RUNTIME-GROUNDED set of completed test ids with a positive ResultRecord.

    Mirrors ``_completed_positive_test``: the test is ``completed`` and its
    ``result_ref`` resolves to a result whose outcome is ``positive``. Positive
    here means the test reproduced the expected signal (OR-2A §7); a
    ``tested_not_observed`` result is an honest absence and NEVER a promotion
    ground.
    """
    by_id = {r.get("record_id"): r for r in _as_dict(records)}
    out = set()
    for r in _as_dict(records):
        if r.get("record_type") != "test" or r.get("status") != "completed":
            continue
        result = by_id.get(r.get("result_ref"))
        if result and result.get("outcome") == "positive":
            out.add(r.get("record_id"))
    return frozenset(out)


# Hypothesis statuses that CLAIM a resolved position. They are claims, never
# evidence; the adjudication refuses promotion when grounding is absent.
_RESOLVED_HYPOTHESIS_STATUSES = ("supported", "disproved", "weakened",
                                 "confirmed_as_finding")


def hypothesis_authority(records, hypothesis):
    """Adjudicate one hypothesis: HYPOTHESIS until evidence grounds it.

    Returns a decision dict:
    - ``record_id``          the hypothesis record id
    - ``claimed_authority``  the hypothesis record's own claim (observed/derived)
    - ``classified_authority`` hypothesis | derived (never observed)
    - ``needs_evidence``     True until a completed positive test supports it
    - ``promotion_attempt``  True when the record claimed a resolved position
    - ``grounds``            resolved completed-positive test refs
    - ``refusal_reason``     set when a promotion claim is refused
    """
    hid = hypothesis.get("record_id") or hypothesis.get("hypothesis_id")
    status = hypothesis.get("status")
    claimed = (
        HYPOTHESIS_AUTHORITY_DERIVED
        if status in _RESOLVED_HYPOTHESIS_STATUSES
        else HYPOTHESIS_AUTHORITY_HELD
    )
    completed = completed_positive_tests(records)
    test_refs = sorted(set(completed) & set(hypothesis.get("test_refs") or ()))
    support = sorted(set(completed) & set(hypothesis.get("supporting_refs") or ()))
    grounds = test_refs or support
    grounded = bool(grounds)
    refusal_reason = None
    if claimed == HYPOTHESIS_AUTHORITY_DERIVED and not grounded:
        refusal_reason = (
            f"hypothesis {hid} claims {status!r} but no completed positive test "
            "with resolving evidence supports it; held at hypothesis"
        )
    return {
        "record_id": hid,
        "claimed_authority": claimed,
        "classified_authority": (
            HYPOTHESIS_AUTHORITY_DERIVED if grounded else HYPOTHESIS_AUTHORITY_HELD
        ),
        "needs_evidence": not grounded,
        "promotion_attempt": claimed == HYPOTHESIS_AUTHORITY_DERIVED,
        "grounds": tuple(grounds),
        "refusal_reason": refusal_reason,
    }


def _step_supports_test(step, test, matched_step_id=None):
    """Whether a CR4 plan step is the consent-bearing step for `test`."""
    if not isinstance(step, dict):
        return False
    if matched_step_id is not None:
        if step.get("step_id") == matched_step_id:
            return True
    if step.get("step_id") and step["step_id"] == test.get("record_id"):
        return True
    if step.get("intent") and test.get("operation") and \
            step["intent"] == test["operation"]:
        return True
    return False


def _step_consent_source(step):
    """The validated consent source for one plan step, or None.

    Mirrors the CR4 runner's ``_consent``: (a) an exact-index step decision
    recorded as ``consent.decision == approved`` by the user — the validated
    step-scoped mechanism (planning_contract_v1 §2.3); or (b) per-plan autopilot
    batch consent that covers ONLY non-target-changing steps (never
    target-changing, §2.2). No other signal — no plan record, no notice — grants
    execution authority.
    """
    consent = (step or {}).get("consent")
    if not isinstance(consent, dict):
        return None
    if consent.get("decision") == "approved":
        if consent.get("by") == "autopilot":
            if not step.get("target_changing") and step.get("state") == "running":
                return "autopilot_non_target_changing"
            return None
        return "explicit_step_consent"
    return None


def test_execution_boundary(test, *, records=None, plan_steps=None,
                            matched_step_id=None):
    """Adjudicate one TEST/plan step's execution authority (never executes).

    Execution authority derives ONLY from the validated step-scoped consent
    mechanism (explicit step approval or autopilot on non-target-changing
    steps). A test claiming ``authorized``/``started`` WITHOUT such consent is
    refused at the boundary — a planning record or caller boolean establishes
    nothing. ``would_execute_here`` is always False.
    """
    tid = test.get("record_id") or test.get("test_id")
    status = test.get("status")
    step = None
    for candidate in (plan_steps or ()):
        if _step_supports_test(candidate, test, matched_step_id=matched_step_id):
            step = candidate
            break
    consent_source = _step_consent_source(step) if step is not None else None
    claims_execution = status in _EXECUTION_CLAIM_STATUSES
    authorized = bool(consent_source) and claims_execution
    refused = claims_execution and consent_source is None
    refusal_reason = None
    if refused:
        refusal_reason = (
            f"test {tid} claims {status!r} without validated step-scoped "
            "consent; execution authority denied (planning_contract_v1 §2)"
        )
    return {
        "test_id": tid,
        "test_status": status,
        "execution_authorized": authorized,
        "consent_source": consent_source or "none",
        "requires_step_consent": True,
        "plan_notice_only": not claims_execution,
        "would_execute_here": False,
        "refusal": refused,
        "refusal_reason": refusal_reason,
    }
