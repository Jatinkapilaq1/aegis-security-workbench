"""Focused tests for the CAP-EXV-VISUAL visual-evidence adjudication engine (Phase 08).

Covers the Phase-08 slice checklist: capture-truth + materiality (visual_evidence_contract
§3/§5/§8-§10); a SCREENSHOT_REQUEST / PLACEHOLDER can never carry bytes and is never
client-promotable (``capture_truth_not_request``); provenance closure REUSED from the
OR-2B2 intel ledger bound to the ORIGINATING session (visual -> test -> result ->
evidence, honest ``tested_not_observed`` discharge, effective visibility / client view
kept, artifact presence + hashes); deterministic redaction + disclosure (CLIENT_REDACTED
serves ONLY the redacted derivative; a capture declared safe yet needing redaction
demotes to INTERNAL; raw bytes of a redacted capture are unreachable); immutable sources
with only durable derived EXV-VISUAL-EVIDENCE-1.0 records persisting (replay idempotent,
read-time distinguishable, never findings, excluded from correlation); the app path (no
provider launched, no target request, no capture — classification never executes); and
the authorization-independence regression (later authorization expiry never mutates
historical adjudication).
"""

from __future__ import annotations

import json
import tempfile
import types
from pathlib import Path

import pytest

from config import settings as _cfg

from aegis.fabric.records import (
    VISUAL_ADJUDICATION_DERIVATION_RULE_ID,
    RecordStore,
    is_fabric_decision_record,
    is_visual_adjudication_derived,
    render_as_security_finding,
    source_finding,
)
from aegis.fabric import correlation
from aegis.fabric import visual_engine
from aegis.intel import proof_examples as examples
from aegis.intel import visual as _vf
from aegis.intel import visual_examples as ex


# ---------------------------------------------------------------------------
# Fixtures: a REAL captured visual session built via the intel factories
# (hermetic — seed_investigation creates evidence -> question -> hypothesis ->
# completed test -> result; ACTUAL_SCREENSHOT visuals add fixture PNG bytes,
# which are also persisted to the artifact store).
# ---------------------------------------------------------------------------


def _wipe(sid: str) -> None:
    _vf.visual_store_wipe(sid)


def captured_session(
    *, sid: str = "vs1", outcome: str = "positive", redacted: bool = False,
    visibility: str = "CLIENT_SAFE", caption: str | None = None,
    capture_reason: str = "sensitive_data_exposure", evidence: bool = True,
) -> tuple[types.SimpleNamespace, str, str, str, bytes]:
    """Build the OR-2A spine + one ACTUAL_SCREENSHOT visual (fixture PNG bytes)."""
    _wipe(sid)
    sess, tid, rid, evid = examples.seed_investigation(sid, outcome=outcome)
    if redacted:
        raw, geometry = ex.redaction_demo_page()
        regions = [geometry["token_rect"]]
    else:
        raw, _g = ex.visual_demo_page()
        regions = []
    rec = _vf.screenshot_record(
        sid, 0, capture_state="ACTUAL_SCREENSHOT", visual_type="objective",
        asset="http://127.0.0.1/", capture_reason=capture_reason,
        caption=caption or ("AEGIS visual demo page: marker rendered, no claim verb"),
        test_ref=tid, result_ref=rid,
        evidence_refs=list(evid) if evidence else [],
        source="engine-derived", client_visibility=visibility,
        redaction_state={"regions": regions},
        context={"browser_url": "http://127.0.0.1/visual-demo",
                 "page_title": "AEGIS Visual Demo",
                 "viewport": {"width": ex.WIDTH, "height": ex.HEIGHT}},
    )
    vid = _vf.add(sess, rec, raw_bytes=raw)
    return sess, tid, rid, vid, raw


def placeholder_step(
    *, sid: str = "vsph", visibility: str = "CLIENT_SAFE",
) -> tuple[types.SimpleNamespace, str]:
    """A SCREENSHOT_REQUEST / PLACEHOLDER can never carry bytes (never promotable)."""
    _wipe(sid)
    sess, tid, rid, _evid = examples.seed_investigation(sid, outcome="positive")
    rec = _vf.screenshot_record(
        sid, 0, capture_state="SCREENSHOT_PLACEHOLDER", visual_type="objective",
        asset="http://127.0.0.1/", capture_reason="sensitive_data_exposure",
        caption="placeholder without bytes", source="operator-supplied",
        client_visibility=visibility,
    )
    vid = _vf.add(sess, rec)
    return sess, vid


def rstore(session_ref: str = "session:vs1") -> RecordStore:
    return RecordStore(
        session_ref=session_ref,
        store_path=Path(tempfile.mkdtemp()) / "store.json",
    )


def run_engine(
    session,
    *,
    session_ref: str = "session:vs1",
    store: RecordStore | None = None,
) -> tuple[visual_engine.VisualEngineOutcome, RecordStore]:
    store = store or rstore(session_ref)
    outcome = visual_engine.run_visual_engine(
        session=session,
        session_ref=session_ref,
        execution_ref="exec:visual",
        execution_attempt_id="at:visual",
        record_store=store,
    )
    return outcome, store


def clear(a):
    return [x for x in a if not is_visual_adjudication_derived(x)]


# ---------------------------------------------------------------------------
# A. Capture truth + materiality: ACTUAL_SCREENSHOT only, real bytes only
# ---------------------------------------------------------------------------


def test_capture_state_truth_only_from_actual_screenshot():
    sess, _tid, _rid, vid, _raw = captured_session()
    decision = visual_engine.adjudicate_visual_record(sess, _vf.resolve(sess, vid))
    assert decision.capture_state == "ACTUAL_SCREENSHOT"
    assert decision.provenance_closure == visual_engine.CLOSURE_GROUNDED
    assert decision.artifact_intact is True
    assert decision.client_viewable is True
    assert decision.disclosure_artifact == visual_engine.DISCLOSURE_RAW
    assert decision.visual_does_not_imply_more_than_captured is True
    assert decision.would_execute_here is False


def test_request_placeholder_is_never_capture_truth():
    sess, vid = placeholder_step()
    decision = visual_engine.adjudicate_visual_record(sess, _vf.resolve(sess, vid))
    assert decision.capture_state == "SCREENSHOT_PLACEHOLDER"
    assert decision.provenance_closure == visual_engine.CLOSURE_NOT_APPLICABLE
    assert decision.client_viewable is False
    assert decision.disclosure_artifact == visual_engine.DISCLOSURE_NONE
    assert decision.artifact_intact is False
    # the intel gate demoted the claimed CLIENT_SAFE placeholder to INTERNAL
    assert _vf.resolve(sess, vid)["client_visibility"] == "INTERNAL"
    # the engine never bumps it: it stays INTERNAL and unreachable
    assert _vf.effective_visibility(sess, _vf.resolve(sess, vid)) == "INTERNAL"


def test_uncaptured_request_record_is_never_client_promotable():
    sess = examples.stub("vs1")
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        rec = _vf.screenshot_record(
            "vs1", 0, capture_state="SCREENSHOT_REQUEST", visual_type="objective",
            asset="http://127.0.0.1/", capture_reason="sensitive_data_exposure",
            caption="request (no bytes)", source="operator-supplied",
            client_visibility="CLIENT_SAFE",
        )
        with pytest.raises(ValueError):
            _vf.add(sess, rec, raw_bytes=b"x")  # requests can never carry bytes


def test_non_material_capture_is_never_promotable():
    sess, _tid, _rid, vid, _raw = captured_session(
        sid="vsnm", capture_reason="http_500", visibility="CLIENT_SAFE",
    )
    decision = visual_engine.adjudicate_visual_record(sess, _vf.resolve(sess, vid))
    assert decision.materiality_warranted is False
    assert decision.provenance_closure == visual_engine.CLOSURE_NOT_MATERIAL
    assert decision.client_viewable is False
    assert decision.disclosure_artifact == visual_engine.DISCLOSURE_NONE
    # the intel gate demoted the unwarranted CLIENT_SAFE capture to INTERNAL
    assert _vf.resolve(sess, vid)["client_visibility"] == "INTERNAL"


def test_ai_proposed_visual_is_never_client_promotable():
    """Even a grounded, material ACTUAL_SCREENSHOT with source='ai-proposed' is
    demoted by the capture gate and can never surface to a client (contract §9)."""
    sess, tid, rid, evid = examples.seed_investigation("vsai", outcome="positive")
    raw, _g = ex.visual_demo_page()
    _wipe("vsai")
    rec = _vf.screenshot_record(
        "vsai", 0, capture_state="ACTUAL_SCREENSHOT", visual_type="objective",
        asset="http://127.0.0.1/", capture_reason="sensitive_data_exposure",
        caption="ai-proposed capture is never client-promotable",
        test_ref=tid, result_ref=rid, evidence_refs=list(evid),
        source="ai-proposed", client_visibility="CLIENT_SAFE",
    )
    vid = _vf.add(sess, rec, raw_bytes=raw)
    assert _vf.resolve(sess, vid)["client_visibility"] == "INTERNAL"
    decision = visual_engine.adjudicate_visual_record(sess, _vf.resolve(sess, vid))
    assert decision.provenance_closure == visual_engine.CLOSURE_GROUNDED
    assert decision.client_viewable is False       # never promotable
    assert decision.disclosure_artifact == visual_engine.DISCLOSURE_NONE


def test_capture_reason_set_is_superset_of_sanctioned():
    assert _vf.MATERIAL_CAPTURE_REASONS >= {
        "visible_exploit_effect", "privileged_ui_access",
        "sensitive_data_exposure", "authorization_state",
        "unexpected_application_state", "browser_security_behavior",
        "retest_comparison",
    }


# ---------------------------------------------------------------------------
# B. Provenance closure + artifact integrity, bound to the originating session
# ---------------------------------------------------------------------------


def test_closure_binds_test_result_evidence_same_session():
    sess, _tid, _rid, vid, _raw = captured_session()
    evid = (sess.data["evidence"] or {}).get("evidence") or []
    expected = {e["id"] for e in evid}
    decision = visual_engine.adjudicate_visual_record(sess, _vf.resolve(sess, vid))
    assert decision.provenance_closure == visual_engine.CLOSURE_GROUNDED
    assert decision.note.startswith("visual closed to test -> result -> evidence in-session")
    assert decision.client_viewable is True


def test_ungrounded_actual_capture_fails_closed():
    sess, tid, rid, vid, _raw = captured_session(sid="vsug", evidence=False)
    decision = visual_engine.adjudicate_visual_record(sess, _vf.resolve(sess, vid))
    assert decision.provenance_closure == visual_engine.CLOSURE_UNGROUNDED
    assert decision.client_viewable is False
    assert decision.disclosure_artifact == visual_engine.DISCLOSURE_NONE


def test_negative_discharge_closure():
    sess, tid, rid, vid, _raw = captured_session(
        sid="vsnd", outcome="tested_not_observed", evidence=False,
        caption="after-fix shot of the dialog, no claim verb",
        capture_reason="retest_comparison",
    )
    decision = visual_engine.adjudicate_visual_record(sess, _vf.resolve(sess, vid))
    assert decision.provenance_closure == visual_engine.CLOSURE_NEGATIVE_DISCHARGE
    assert decision.client_viewable is True            # honest tested_not_observed
    assert decision.disclosure_artifact == visual_engine.DISCLOSURE_RAW


def test_missing_artifact_fails_closed_and_never_fabricates():
    sess, _tid, _rid, vid, _raw = captured_session(sid="vsmis")
    _vf.visual_store_wipe("vsmis", vid)               # artifact gone at adjudication
    decision = visual_engine.adjudicate_visual_record(sess, _vf.resolve(sess, vid))
    assert decision.artifact_intact is False
    assert decision.provenance_closure == visual_engine.CLOSURE_ARTIFACT_UNVERIFIED
    assert decision.client_viewable is False
    assert decision.note.startswith("stored artifact missing")
    assert _vf.client_image_bytes(sess, _vf.resolve(sess, vid)) is None


def test_tampered_artifact_fails_closed():
    sess, _tid, _rid, vid, _raw = captured_session(sid="vstam")
    path = _vf.image_path("vstam", vid, "raw")
    path.write_bytes(b"tampered bytes")               # hash no longer matches
    decision = visual_engine.adjudicate_visual_record(sess, _vf.resolve(sess, vid))
    assert decision.provenance_closure == visual_engine.CLOSURE_ARTIFACT_UNVERIFIED
    assert decision.client_viewable is False
    assert _vf.client_image_bytes(sess, _vf.resolve(sess, vid)) is None


# ---------------------------------------------------------------------------
# C. Redaction + visibility + disclosure (deterministic regions only)
# ---------------------------------------------------------------------------


def test_safe_disclosure_serves_the_capture():
    sess, _tid, _rid, vid, raw = captured_session()
    bytez, mime = _vf.client_image_bytes(sess, _vf.resolve(sess, vid))
    assert bytez == raw
    assert mime == "image/png"
    decision = visual_engine.adjudicate_visual_record(sess, _vf.resolve(sess, vid))
    assert decision.disclosure_artifact == visual_engine.DISCLOSURE_RAW
    assert decision.redacted is False


def test_redacted_disclosure_serves_derivative_only():
    sess, _tid, _rid, vid, raw = captured_session(
        sid="vsred", redacted=True, visibility="CLIENT_REDACTED",
    )
    bytez, mime = _vf.client_image_bytes(sess, _vf.resolve(sess, vid))
    assert bytez != raw                              # the RAW bytes are unreachable
    assert mime == "image/png"
    deriv = (_vf.resolve(sess, vid)["image"]["derivatives"]["redacted"])
    assert _vf._sha256(bytez) == deriv["content_hash"]
    decision = visual_engine.adjudicate_visual_record(sess, _vf.resolve(sess, vid))
    assert decision.provenance_closure == visual_engine.CLOSURE_GROUNDED
    assert decision.redacted is True
    assert decision.disclosure_artifact == visual_engine.DISCLOSURE_REDACTED
    assert decision.client_viewable is True


def test_declared_safe_yet_redacted_demotes_internal():
    """A capture declared CLIENT_SAFE but needing redaction is an inconsistent claim
    (§22): the effective visibility demotes to INTERNAL and the client gets nothing."""
    sess, _tid, _rid, vid, raw = captured_session(
        sid="vssafe", redacted=True, visibility="CLIENT_SAFE",
        caption="this caption has no claim verb so add() accepts the geometry",
    )
    assert _vf.resolve(sess, vid)["redaction_state"]["redacted"] is True
    assert _vf.effective_visibility(sess, _vf.resolve(sess, vid)) == "INTERNAL"
    decision = visual_engine.adjudicate_visual_record(sess, _vf.resolve(sess, vid))
    assert decision.provenance_closure == visual_engine.CLOSURE_GROUNDED
    assert decision.redacted is True
    assert decision.client_viewable is False
    assert decision.disclosure_artifact == visual_engine.DISCLOSURE_NONE
    assert _vf.client_image_bytes(sess, _vf.resolve(sess, vid)) is None


def test_interior_never_report_never_disclosed():
    sess, _tid, _rid, vid, _raw = captured_session(
        sid="vsnr", visibility="NEVER_REPORT",
    )
    decision = visual_engine.adjudicate_visual_record(sess, _vf.resolve(sess, vid))
    assert decision.effective_visibility == "NEVER_REPORT"
    assert decision.client_viewable is False
    assert decision.disclosure_artifact == visual_engine.DISCLOSURE_NONE


def test_disclosure_never_persists_image_bytes():
    sess, _tid, _rid, vid, _raw = captured_session(sid="vsbytes")
    outcome, store = run_engine(sess)
    assert outcome.record_count == 1
    for rec in store.records():
        assert "image" not in rec.semantic_payload
        assert "bytes" not in rec.semantic_payload
        assert rec.semantic_payload["disclosure_artifact"] == visual_engine.DISCLOSURE_RAW


# ---------------------------------------------------------------------------
# D. Immutable sources + durable, distinguishable, replayable adjudications
# ---------------------------------------------------------------------------


def test_replay_is_idempotent_and_never_mutates_sources():
    sess, _tid, _rid, vid, _raw = captured_session()
    store = rstore()
    outcome1, _ = run_engine(sess, store=store)
    assert outcome1.record_count == 1
    snapshot = list(store.records())
    outcome2, _ = run_engine(sess, store=store)
    assert outcome2.record_count == 0               # replay is a store no-op
    assert list(store.records()) == snapshot
    assert clear(snapshot) == []                     # engine never authored a source
    # the visual ledger itself is untouched by the engine
    assert len(_vf.list_by_session(sess)) == 1
    assert _vf.resolve(sess, vid)["record_id"] == vid


def test_adjudications_distinguishable_and_excluded():
    sess, _tid, _rid, vid, _raw = captured_session()
    _wipe("vs1")  # ensure clean
    outcome, store = run_engine(sess)
    assert outcome.record_count == 1
    decisions = [r for r in store.records() if is_visual_adjudication_derived(r)]
    assert len(decisions) == 1
    assert all(is_fabric_decision_record(r) for r in decisions)
    assert all(not render_as_security_finding(r) for r in decisions)
    assert all(not source_finding(r) for r in decisions)
    assert all(r.derivation_rule_id == VISUAL_ADJUDICATION_DERIVATION_RULE_ID
               for r in decisions)
    assert all(r.input_refs for r in decisions)
    excluded = correlation._correlation_eligible(decisions[0], session_ref="session:vs1")
    assert excluded[0] is False
    assert excluded[1] == "visual_adjudication"


def test_evidence_refs_preserved_on_projection():
    sess, _tid, _rid, _vid, _raw = captured_session()
    evid = (sess.data["evidence"] or {}).get("evidence") or []
    expected = {e["id"] for e in evid}
    outcome, store = run_engine(sess)
    decision = [r for r in store.records() if is_visual_adjudication_derived(r)][0]
    assert set(decision.evidence_refs) >= expected
    assert decision.semantic_payload["subject_visual_id"]
    assert decision.semantic_payload["provenance_closure"] == visual_engine.CLOSURE_GROUNDED
    assert decision.semantic_payload["materiality_warranted"] is True


def test_empty_session_is_clean_none():
    sess = examples.stub("vse")
    _wipe("vse")
    outcome, store = run_engine(sess, session_ref="session:vse")
    assert outcome.terminal_state == "COMPLETED"
    assert outcome.completion_extent == "NONE"
    assert outcome.provider_started is False
    assert outcome.visual_records_in_ledger == 0
    assert outcome.record_count == 0
    assert store.record_count() == 0
    assert outcome.capture_would_happen_here == 0


def test_none_session_fails_closed():
    outcome, store = run_engine(None)
    assert outcome.terminal_state == "COMPLETED"
    assert outcome.completion_extent == "NONE"
    assert outcome.visual_records_in_ledger == 0
    assert outcome.record_count == 0
    assert store.record_count() == 0
    assert outcome.provider_started is False
    assert outcome.capture_would_happen_here == 0
    assert outcome.clean is True
    assert outcome.carried_forward_capture_boundary == (
        visual_engine.CAPTURE_BOUNDARY_STATUS_PENDING
    )


# ---------------------------------------------------------------------------
# E. App path (conduit) — no provider launched, no capture, no target request
# ---------------------------------------------------------------------------


def test_registration_present():
    import aegis.fabric.capability_app as app
    op = visual_engine.OPERATION_ID
    assert op in app.ENGINE_KEYS
    assert app.ENGINE_KEYS[op] == "visual_engine"
    assert op in app._CAPABILITY_BY_OP
    assert app._CAPABILITY_BY_OP[op] == "CAP-EXV-VISUAL"
    assert op in app._PROVIDER_BY_OP
    assert app._PROVIDER_BY_OP[op] == "PROV-EXV-VISUAL"


def test_run_capability_through_app_path(tmp_path, monkeypatch):
    import aegis.fabric.capability_app as app

    sess, _tid, _rid, _vid, _raw = captured_session(sid="vs1")
    _wipe("vsnm")  # scrub any prior fixture sharing this store

    def fake_store_path(session_ref: str):
        return tmp_path / "fabric" / f"{session_ref.replace(':', '_')}.json"

    monkeypatch.setattr(app, "_session_store_path", fake_store_path)
    monkeypatch.setattr(app, "_fabric_refs", lambda **_: (
        "session:vs1", "exec:visual", "at:visual", 1,))
    monkeypatch.setattr(app, "_load_session_visual_context", lambda sref: sess)

    result = app.run_capability(visual_engine.OPERATION_ID, "target-1")
    assert result.terminal_state == "COMPLETED"
    assert result.operation_id == "OP-EXV-VISUAL"
    assert result.capability_id == "CAP-EXV-VISUAL"
    assert result.provider_id == "PROV-EXV-VISUAL"
    assert result.engine_key == "visual_engine"
    assert result.provider_interacted_with_target is False
    assert result.provider_started is True
    assert result.record_count == 1
    assert result.finding_count == 0

    reloaded = RecordStore(session_ref="session:vs1",
                           store_path=app._session_store_path("session:vs1"))
    recs = reloaded.records()
    decisions = [r for r in recs if is_visual_adjudication_derived(r)]
    assert len(decisions) == 1
    assert all(d.operation_id == "OP-EXV-VISUAL" for d in decisions)
    assert all(d.capability_id == "CAP-EXV-VISUAL" for d in decisions)
    assert all(d.semantic_payload["would_execute_here"] is False for d in decisions)
    assert all(d.semantic_payload["visual_does_not_imply_more_than_captured"] is True
               for d in decisions)


def test_run_capability_no_visual_ledger_no_records(tmp_path, monkeypatch):
    import aegis.fabric.capability_app as app

    sess = examples.stub("vse")  # no visuals context

    def fake_store_path(session_ref: str):
        return tmp_path / "fabric2" / f"{session_ref.replace(':', '_')}.json"

    monkeypatch.setattr(app, "_session_store_path", fake_store_path)
    monkeypatch.setattr(app, "_fabric_refs", lambda **_: (
        "session:vse", "exec:visual2", "at:visual2", 1,))
    monkeypatch.setattr(app, "_load_session_visual_context", lambda sref: sess)

    result = app.run_capability(visual_engine.OPERATION_ID, "target-1")
    assert result.terminal_state == "COMPLETED"
    assert result.record_count == 0
    assert result.provider_interacted_with_target is False
    assert result.provider_started is False
    assert result.finding_count == 0


def test_app_path_visual_context_loader_fails_closed(monkeypatch):
    import aegis.fabric.capability_app as app

    # No session bag on disk -> loader returns None -> engine fails closed.
    monkeypatch.setattr(app, "_session_sid", lambda sref: None)
    assert app._load_session_visual_context("session:missing") is None


def test_certification_subject_supplies_conditions_only():
    subject = visual_engine.visual_certification_subject()
    assert subject["capability_id"] == "CAP-EXV-VISUAL"
    assert subject["provider_id"] == "PROV-EXV-VISUAL"
    assert subject["authority_envelope"] == "captured-artifact"
    assert len(subject["conditions"]) >= 6
    assert any("ACTUAL_SCREENSHOT" in c for c in subject["conditions"])
    assert any("never" in c.lower() for c in subject["exclusions"])


# ---------------------------------------------------------------------------
# F. Authorization-independence regression: later expiry/revocation does not
#    mutate historical visual adjudication and replay remains idempotent.
# ---------------------------------------------------------------------------


def test_authorization_expiry_does_not_mutate_historical_adjudication():
    """Visual adjudication derives from captured provenance closure + artifact
    integrity + the intel visibility/disclosure controls. It MUST NOT consult
    current authorization. Simulating authorization expiry/revocation in the
    session after capture must leave the adjudication payload unchanged and
    replay idempotent (no new records)."""
    sess, _tid, _rid, _vid, _raw = captured_session()

    store = rstore()
    outcome1, _ = run_engine(sess, store=store)
    assert outcome1.record_count == 1
    decisions1 = [r for r in store.records() if is_visual_adjudication_derived(r)]
    payloads1 = tuple(d.semantic_payload for d in decisions1)

    sess.data["authorization"] = {"revoked": True, "ts": 999999.0}

    outcome2, _ = run_engine(sess, store=store)
    assert outcome2.record_count == 0               # replay is a store no-op
    decisions2 = [r for r in store.records() if is_visual_adjudication_derived(r)]
    assert len(decisions2) == len(decisions1)
    payloads2 = tuple(d.semantic_payload for d in decisions2)
    assert payloads2 == payloads1                  # authorization never entered it

    for d in decisions1:
        p = d.semantic_payload
        assert "authorization" not in p
        assert "effective_authorization" not in p
        assert "consent" not in p


def test_adjudication_payload_excludes_authorization_verdict():
    """The EXV-VISUAL-EVIDENCE-1.0 semantic payload must not contain any field that
    would vary with current authorization state (replay determinism)."""
    sess, _tid, _rid, _vid, _raw = captured_session()
    outcome, store = run_engine(sess)
    assert outcome.record_count == 1
    decisions = [r for r in store.records() if is_visual_adjudication_derived(r)]
    for d in decisions:
        expected_keys = {
            "record_type",
            "subject_visual_id",
            "capture_state",
            "capture_reason",
            "materiality_warranted",
            "provenance_closure",
            "artifact_intact",
            "effective_visibility",
            "client_viewable",
            "disclosure_artifact",
            "redacted",
            "visual_does_not_imply_more_than_captured",
            "would_execute_here",
            "note",
        }
        assert set(d.semantic_payload.keys()) == expected_keys, (
            f"unexpected keys: {set(d.semantic_payload.keys()) - expected_keys}"
        )


# ---------------------------------------------------------------------------
# G. Application-path fresh-process recovery (real session-bag loader)
# ---------------------------------------------------------------------------


def _write_visual_session_bag(sid: str, sess) -> Path:
    """Serialize a session bag exactly as the web layer persists it ({sid}.json →
    data.visuals / data.investigations / data.evidence), so a fresh interpreter
    can reconstruct the view purely from the bag + on-disk artifacts."""
    bag = {
        "data": {
            "visuals": sess.data["visuals"],
            "investigations": sess.data["investigations"],
            "evidence": sess.data["evidence"],
        }
    }
    path = _cfg.PATHS["sessions"] / f"{sid}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(bag), encoding="utf-8")
    return path


def test_app_path_real_session_bag_loader_fresh_process_recovery(tmp_path, monkeypatch):
    """A view reconstructed purely from the session bag + artifacts on disk (no
    in-memory session object) must close provenance, verify bytes from disk, and
    adjudicate through the conduit — with replay idempotence across recovery."""
    import aegis.fabric.capability_app as app

    sid = "p82rec"
    _vf.visual_store_wipe(sid)
    sess, _tid, _rid, vid, raw = captured_session(sid=sid)
    bag_path = _write_visual_session_bag(sid, sess)
    try:
        view = app._load_session_visual_context(f"session:{sid}")
        assert view is not None
        rec = _vf.resolve(view, vid)
        assert rec is not None
        # fresh-process closure + disclosure reuse, hash-verified from disk
        assert _vf.visual_grounding_ok(view, rec) is True
        assert _vf.effective_visibility(view, rec) == "CLIENT_SAFE"
        bytez, _mime = _vf.client_image_bytes(view, rec)
        assert bytez == raw

        def fake_store_path(session_ref: str):
            return tmp_path / "fabric" / f"{session_ref.replace(':', '_')}.json"

        monkeypatch.setattr(app, "_session_store_path", fake_store_path)
        monkeypatch.setattr(app, "_fabric_refs", lambda **_: (
            f"session:{sid}", "exec:p82a", "at:p82a", 1,))

        result = app.run_capability(visual_engine.OPERATION_ID, "target-1")
        assert result.terminal_state == "COMPLETED"
        assert result.record_count == 1
        reloaded = RecordStore(
            session_ref=f"session:{sid}",
            store_path=fake_store_path(f"session:{sid}"))
        decisions = [r for r in reloaded.records()
                     if is_visual_adjudication_derived(r)]
        assert len(decisions) == 1
        assert decisions[0].semantic_payload["provenance_closure"] == (
            visual_engine.CLOSURE_GROUNDED)

        # second conduit pass (fresh loader read again) duplicates nothing:
        # the store still holds exactly ONE derived decision, unchanged
        _ = app.run_capability(visual_engine.OPERATION_ID, "target-1")
        still = RecordStore(
            session_ref=f"session:{sid}",
            store_path=fake_store_path(f"session:{sid}"))
        decisions2 = [r for r in still.records()
                      if is_visual_adjudication_derived(r)]
        assert len(decisions2) == 1
        assert decisions2[0].semantic_payload == decisions[0].semantic_payload
    finally:
        bag_path.unlink(missing_ok=True)
        _vf.visual_store_wipe(sid)


def test_app_path_redacted_bag_recovery_and_derivative_integrity(tmp_path, monkeypatch):
    """Recovering a CLIENT_REDACTED view from the bag serves ONLY the redacted
    derivative (hash-verified from disk); a post-bag tamper of that derivative
    fails closed at adjudication — provenance closure may still close on the raw
    artifact but disclosure to the client is refused."""
    import aegis.fabric.capability_app as app

    sid = "p82red"
    _vf.visual_store_wipe(sid)
    sess, _tid, _rid, vid, raw = captured_session(
        sid=sid, redacted=True, visibility="CLIENT_REDACTED")
    bag_path = _write_visual_session_bag(sid, sess)
    try:
        view = app._load_session_visual_context(f"session:{sid}")
        assert view is not None
        rec = _vf.resolve(view, vid)
        bytez, _mime = _vf.client_image_bytes(view, rec)
        assert bytez is not None
        assert bytez != raw                       # raw bytes stay unreachable
        assert bytez == _vf.visual_store_read(sid, vid, "redacted")

        # tamper the redacted derivative on disk AFTER the bag was written
        _vf.image_path(sid, vid, "redacted").write_bytes(b"tampered derivative")
        decision = visual_engine.adjudicate_visual_record(view, rec)
        assert decision.provenance_closure == visual_engine.CLOSURE_GROUNDED  # raw intact
        assert decision.redacted is True
        assert decision.client_viewable is False
        assert decision.disclosure_artifact == visual_engine.DISCLOSURE_NONE
        assert _vf.client_image_bytes(view, rec) is None
    finally:
        bag_path.unlink(missing_ok=True)
        _vf.visual_store_wipe(sid)


# ---------------------------------------------------------------------------
# H. Artifact integrity of the redacted derivative (fails closed for the client)
# ---------------------------------------------------------------------------


def test_redacted_derivative_missing_fails_closed_for_client():
    """A grounded CLIENT_REDACTED visual whose redacted derivative is missing:
    provenance closure may close (raw artifact intact) but disclosure fails closed —
    an internal record, no client bytes, never counted as a redacted disclosure."""
    sess, _tid, _rid, vid, _raw = captured_session(
        sid="vsredd", redacted=True, visibility="CLIENT_REDACTED")
    _vf.image_path("vsredd", vid, "redacted").unlink(missing_ok=True)
    decision = visual_engine.adjudicate_visual_record(sess, _vf.resolve(sess, vid))
    assert decision.provenance_closure == visual_engine.CLOSURE_GROUNDED
    assert decision.redacted is True
    assert decision.effective_visibility == "INTERNAL"
    assert decision.client_viewable is False
    assert decision.disclosure_artifact == visual_engine.DISCLOSURE_NONE
    assert _vf.client_image_bytes(sess, _vf.resolve(sess, vid)) is None
    outcome, store = run_engine(sess, session_ref="session:vsredd")
    assert outcome.disclosure_redacted_count == 0
    assert outcome.disclosure_raw_count == 0
    assert outcome.client_viewable_count == 0
    d = [r for r in store.records() if is_visual_adjudication_derived(r)][0]
    assert d.semantic_payload["disclosure_artifact"] == visual_engine.DISCLOSURE_NONE
    assert d.semantic_payload["effective_visibility"] == "INTERNAL"  # honest payload


def test_redacted_derivative_tampered_fails_closed_for_client():
    """A tampered redacted derivative (hash mismatch) fails closed exactly like a
    missing one — the client never receives bytes whose integrity is unverified."""
    sess, _tid, _rid, vid, _raw = captured_session(
        sid="vsredt", redacted=True, visibility="CLIENT_REDACTED")
    _vf.image_path("vsredt", vid, "redacted").write_bytes(b"tampered derivative")
    decision = visual_engine.adjudicate_visual_record(sess, _vf.resolve(sess, vid))
    assert decision.provenance_closure == visual_engine.CLOSURE_GROUNDED
    assert decision.redacted is True
    assert decision.client_viewable is False
    assert decision.disclosure_artifact == visual_engine.DISCLOSURE_NONE
    assert _vf.client_image_bytes(sess, _vf.resolve(sess, vid)) is None


# ---------------------------------------------------------------------------
# I. True cross-interpreter restart (contract §6 matrix analog, fabric plane)
# ---------------------------------------------------------------------------


def test_two_process_restart_fabric_adjudication_idempotent(tmp_path):
    """A separate interpreter (PROC_B) reloads the same session bag + artifact
    store + record store as PROC_A, re-runs CAP-EXV-VISUAL, and must duplicate
    NOTHING while the derived payloads stay byte-identical (contract §6 true
    two-process restart applied to the fabric adjudication plane)."""
    import os
    import subprocess
    import sys
    import textwrap

    sid = "p82proc"
    _vf.visual_store_wipe(sid)
    sess, _tid, _rid, _vid, _raw = captured_session(sid=sid)
    bag_path = _write_visual_session_bag(sid, sess)
    store_path = tmp_path / "fabric" / "restart.json"
    store = RecordStore(session_ref=f"session:{sid}", store_path=store_path)
    try:
        oa, _ = run_engine(sess, session_ref=f"session:{sid}", store=store)
        assert oa.record_count == 1
        payloads_a = tuple(
            d.semantic_payload
            for d in store.records() if is_visual_adjudication_derived(d)
        )
        assert len(payloads_a) == 1

        code = textwrap.dedent("""
            import json
            import types
            from pathlib import Path

            from config import settings as _cfg
            from aegis.fabric import visual_engine
            from aegis.fabric.records import RecordStore

            sid = "p82proc"
            store = RecordStore(session_ref="session:" + sid,
                                store_path=Path(r"%s"))
            bag = json.loads((_cfg.PATHS["sessions"] / (sid + ".json"))
                             .read_text(encoding="utf-8"))
            view = types.SimpleNamespace(sid=sid, data=bag["data"])
            out = visual_engine.run_visual_engine(
                session=view, session_ref="session:" + sid,
                execution_ref="exec:visual", execution_attempt_id="at:visual",
                record_store=store)
            print("PROC_B_RECORD_COUNT=" + str(out.record_count))
        """ % str(store_path))
        res = subprocess.run(
            [sys.executable, "-c", code],
            cwd=os.getcwd(), capture_output=True, text=True, timeout=120,
        )
        assert res.returncode == 0, res.stderr
        assert "PROC_B_RECORD_COUNT=0" in res.stdout, res.stdout + res.stderr

        payloads_b = tuple(
            d.semantic_payload
            for d in store.records() if is_visual_adjudication_derived(d)
        )
        assert payloads_b == payloads_a  # byte-identical across interpreters
    finally:
        bag_path.unlink(missing_ok=True)
        _vf.visual_store_wipe(sid)