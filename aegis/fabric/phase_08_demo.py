"""Runnable Phase-08 Visual Evidence adjudication demonstration.

``python -m aegis.fabric.phase_08_demo`` drives CAP-EXV-VISUAL (OP-EXV-VISUAL)
through the REAL conduit application path over throwaway record stores, then
prints a plain-text transcript. Local-only; no browser, no network egress, no
capture beyond the hermetic fixture adapter (capture boundary stays
PENDING_BROWSER_CAPTURE_BOUNDARY).

Tracks demonstrated:
- Capture truth comes ONLY from ACTUAL_SCREENSHOT captures with real bytes
  supplied at capture time: a hermetic fixture capture adjudicates as a
  GROUNDED, client-viewable visual; a SCREENSHOT_REQUEST / PLACEHOLDER can
  never carry bytes and is never client-promotable.
- Provenance closure + visibility + disclosure are reused from the OR-2B2 intel
  ledger bound to the ORIGINATING session: a visual closes to test -> result ->
  evidence (GROUNDED) or an honest tested_not_observed discharge
  (NEGATIVE_DISCHARGE); ungrounded visuals are never client-viewable.
- Redaction + disclosure policy decide the artifact bytes: CLIENT_SAFE gets the
  capture; CLIENT_REDACTED gets ONLY the redacted derivative; a visual declared
  safe yet needing redaction demotes to INTERNAL and is never disclosed.
- A visual never implies more than the capture supports
  (``visual_does_not_imply_more_than_captured``); adjudications are
  replay-idempotent (derived EXV-VISUAL-EVIDENCE-1.0 records never duplicate)
  and are never security findings.
"""

from __future__ import annotations

import tempfile
import types
from pathlib import Path

from aegis.fabric import capability_app as app
from aegis.fabric import correlation
from aegis.fabric import visual_engine
from aegis.fabric.records import (
    RecordStore,
    is_fabric_decision_record,
    is_visual_adjudication_derived,
    render_as_security_finding,
)
from aegis.intel import proof_examples as spine
from aegis.intel import visual as vf
from aegis.intel import visual_examples as ex


def _capture_session(sid: str, *, redacted: bool) -> "tuple[types.SimpleNamespace, str, str, str, str]":
    """Build an OR-2A spine + one ACTUAL_SCREENSHOT visual (fixture PNG bytes)."""
    sess, tid, rid, evid = spine.seed_investigation(sid, outcome="positive")
    if redacted:
        raw, geometry = ex.redaction_demo_page()
        visibility = "CLIENT_REDACTED"
        caption = "API token field visible on the redaction fixture page"
        regions = [geometry["token_rect"]]
    else:
        raw, _geometry = ex.visual_demo_page()
        visibility = "CLIENT_SAFE"
        caption = "AEGIS visual demo page: marker rendered"
        regions = []
    rec = vf.screenshot_record(
        sid, 0, capture_state="ACTUAL_SCREENSHOT", visual_type="objective",
        asset="http://127.0.0.1/", capture_reason="sensitive_data_exposure",
        caption=caption, test_ref=tid, result_ref=rid, evidence_refs=list(evid),
        source="engine-derived", client_visibility=visibility,
        redaction_state={"regions": regions},
        context={"browser_url": "http://127.0.0.1/visual-demo",
                 "page_title": "AEGIS Visual Demo",
                 "viewport": {"width": ex.WIDTH, "height": ex.HEIGHT}},
    )
    vid = vf.add(sess, rec, raw_bytes=raw)
    return sess, tid, rid, vid, raw


def _show(outcome: visual_engine.VisualEngineOutcome, title: str) -> None:
    print(f"\n--- {title} ---")
    print(f"  terminal_state={outcome.terminal_state} "
          f"provider_started={outcome.provider_started} "
          f"provider_interacted_with_target={outcome.provider_interacted_with_target}")
    print(f"  visual records in ledger: {outcome.visual_records_in_ledger}")
    print(f"  provenance projection: grounded={outcome.grounded_projection} "
          f"negative_discharge={outcome.negative_discharge_projection} "
          f"ungrounded={outcome.ungrounded_projection} "
          f"not_material={outcome.not_material_projection} "
          f"artifact_unverified={outcome.artifact_unverified_projection} "
          f"non_actual={outcome.non_actual_projection}")
    print(f"  client-viewable={outcome.client_viewable_count} "
          f"disclosures: raw={outcome.disclosure_raw_count} "
          f"redacted={outcome.disclosure_redacted_count}")
    print(f"  capture_would_happen_here={outcome.capture_would_happen_here} "
          f"(always 0) boundary={outcome.carried_forward_capture_boundary}")


def main() -> int:
    print(__doc__)
    vf.visual_store_wipe("phase08_visual_safe")
    vf.visual_store_wipe("phase08_visual_redacted")
    vf.visual_store_wipe("phase08_visual_placeholder")
    try:
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)

            def store_path(session_ref: str):
                return tmp / "fabric" / f"{session_ref.replace(':', '_')}.json"

            app._session_store_path = store_path                    # noqa: SLF001
            app._fabric_refs = lambda: (                             # noqa: SLF001
                "session:phase08:visual", "exec:phase08:visual",
                "at:phase08:visual",
            )

            # ---- Session 1: a REAL grounded visual ledger (fixture captures) ----
            sess, _tid, _rid, vid_safe, raw_safe = _capture_session(
                "phase08_visual_safe", redacted=False,
            )
            sess2, _tid2, _rid2, vid_red, raw_red = _capture_session(
                "phase08_visual_redacted", redacted=True,
            )
            view1 = types.SimpleNamespace(
                sid=sess.sid,
                data={
                    "visuals": sess.data["visuals"],
                    "investigations": sess.data["investigations"],
                    "evidence": sess.data["evidence"],
                },
            )
            view2 = types.SimpleNamespace(
                sid=sess2.sid,
                data={
                    "visuals": sess2.data["visuals"],
                    "investigations": sess2.data["investigations"],
                    "evidence": sess2.data["evidence"],
                },
            )

            # A placeholder-only ledger: capture truth NEVER becomes a visual.
            ph_sess = types.SimpleNamespace(
                sid="phase08_visual_placeholder",
                data={"visuals": {"_seq": 1, "records": {}}, "investigations": {"_seq": 0, "records": {}}},
            )
            for seq in (0,):
                rec = vf.screenshot_record(
                    ph_sess.sid, seq, capture_state="SCREENSHOT_PLACEHOLDER",
                    visual_type="objective", asset="http://127.0.0.1/",
                    capture_reason="sensitive_data_exposure",
                    caption="placeholder (no bytes)", source="operator-supplied",
                    client_visibility="CLIENT_SAFE",
                )
                vf.add(ph_sess, rec)
            ph_view = types.SimpleNamespace(
                sid=ph_sess.sid,
                data={
                    "visuals": ph_sess.data["visuals"],
                    "investigations": ph_sess.data["investigations"],
                    "evidence": {"evidence": [], "capped": False},
                },
            )

            app._load_session_visual_context = lambda sref: view1   # noqa: SLF001
            print("\n=== Run 1: adjudication of hermetic fixture captures "
                  "(safe + redacted) ===")
            outcome, store, _ = app._run_visual_engine(              # noqa: SLF001
                target="target-1", session_ref="session:phase08_visual_result",
                execution_ref="exec:phase08_visual_result",
                execution_attempt_id="at:phase08_visual_result",
            )
            _show(outcome, "OP-EXV-VISUAL (safe+redacted ledger)")
            app._load_session_visual_context = lambda sref: view1   # noqa: SLF001
            conduit = app.run_capability(visual_engine.OPERATION_ID, "target-1")
            # First conduit run may write for ONE sid only; demonstrate the engine
            # surface directly over the seeded ledger for both captures:
            app._load_session_visual_context = lambda sref: view2   # noqa: SLF001
            outcome2, store2, _ = app._run_visual_engine(           # noqa: SLF001
                target="target-1", session_ref="session:phase08_visual_red",
                execution_ref="exec:phase08_visual_red",
                execution_attempt_id="at:phase08_visual_red",
            )
            _show(outcome2, "OP-EXV-VISUAL (redacted capture)")
            print("  conduit surface: "
                  f"op={conduit.operation_id} engine_key={conduit.engine_key} "
                  f"capability={conduit.capability_id} provider={conduit.provider_id} "
                  f"record_count={conduit.record_count} interacted="
                  f"{conduit.provider_interacted_with_target}")
            for rec in list(store.records()) + list(store2.records()):
                p = rec.semantic_payload
                print(f"  [VISUAL] subject={p['subject_visual_id']} "
                      f"closure={p['provenance_closure']} "
                      f"client_viewable={p['client_viewable']} "
                      f"disclosure={p['disclosure_artifact']} "
                      f"redacted={p['redacted']} evid_refs={len(rec.evidence_refs)} "
                      f"no_more_than_captured="
                      f"{p['visual_does_not_imply_more_than_captured']}")
            assert vf.client_image_bytes(view1, vf.resolve(view1, vid_safe))[0] == raw_safe
            red_bytes = vf.client_image_bytes(view2, vf.resolve(view2, vid_red))[0]
            assert red_bytes != raw_red, "redacted disclosure must be the derivative"

            print("=== Run 2: adjudication of a placeholder-only ledger ===")
            app._load_session_visual_context = lambda sref: ph_view  # noqa: SLF001
            outcome3, store3, _ = app._run_visual_engine(            # noqa: SLF001
                target="target-1", session_ref="session:phase08_visual_ph",
                execution_ref="exec:phase08_visual_ph",
                execution_attempt_id="at:phase08_visual_ph",
            )
            _show(outcome3, "OP-EXV-VISUAL (placeholder-only)")
            print(f"  adjudication records written: {outcome3.record_count} "
                  f"(placeholders never client-viewable: "
                  f"{outcome3.client_viewable_count} client-viewable)")

            print("\n--- P8: capture truth + replay idempotence ---")
            app._load_session_visual_context = lambda sref: view1   # noqa: SLF001
            again, store4, _ = app._run_visual_engine(              # noqa: SLF001
                target="target-1", session_ref="session:phase08_visual_result",
                execution_ref="exec:phase08_visual_result",
                execution_attempt_id="at:phase08_visual_result",
            )
            print(f"  replay idempotence over the safe ledger: "
                  f"{outcome.record_count} written on the first pass, "
                  f"{again.record_count} on replay (0 means "
                  f"EXV-VISUAL-EVIDENCE-1.0 records never duplicate)")

            print("\n--- downstream: visual adjudications distinguishable, never findings ---")
            all_records = store.records() + store3.records()
            print(f"  records: {len(all_records)} "
                  f"visual_adj={sum(is_visual_adjudication_derived(r) for r in all_records)} "
                  f"fabric_decisions={sum(is_fabric_decision_record(r) for r in all_records)} "
                  f"security_findings={sum(render_as_security_finding(r) for r in all_records)}")
            if all_records:
                ok, reason = correlation._correlation_eligible(     # noqa: SLF001
                    all_records[0], session_ref="session:phase08_visual_result",
                )
                print(f"  adjudication excluded from correlation: eligible={ok} "
                      f"reason='{reason}'")

            print("\n--- certification subject (doc07 §5): subject only, certifies nothing ---")
            subject = visual_engine.visual_certification_subject()
            print(f"  {subject['capability_id']}/{subject['provider_id']} "
                  f"envelope={subject['authority_envelope']}")
            print(f"  conditions={len(subject['conditions'])} "
                  f"exclusions={len(subject['exclusions'])}")

            print("\nSynthetic phase-08 demonstration complete. A real browser capture "
                  "boundary stays PENDING_BROWSER_CAPTURE_BOUNDARY; certification is "
                  "subject-only. No browser, no network egress, no capture beyond the "
                  "hermetic fixture adapter.")
        return 0
    finally:
        vf.visual_store_wipe("phase08_visual_safe")
        vf.visual_store_wipe("phase08_visual_redacted")
        vf.visual_store_wipe("phase08_visual_placeholder")


if __name__ == "__main__":
    raise SystemExit(main())