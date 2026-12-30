"""Runnable Phase-11 CONTINUOUS SECURITY INTELLIGENCE demonstration.

``python -m aegis.fabric.phase_11_demo`` drives CAP-EXV-CTI (OP-EXV-CTI) through the
REAL conduit application path over throwaway record stores, then prints a plain-text
transcript. Local-only: the engine consumes a DECLARED feed document (mimic of the
cache-backed NVD/CISA-KEV context built by ``aegis.intel.feeds.feed_context``) — it
never fetches, never auto-fetches, and there is no network egress whatsoever.

Tracks demonstrated:
- External intelligence (NVD product bundles + the CISA-KEV catalog) associates with
  the session's fingerprinted local products and renders as durable CTI-namespace
  relevance hypotheses (EXV-CONTINUOUS-INTELLIGENCE-1.0) carrying provenance
  (source, fetched_at, product/version, published) + freshness (verdict + captured
  evaluation instant + ttl) + trust (NVD standard, CISA-KEV high).
- Intelligence NEVER auto-promotes into a locally confirmed finding (TRUTH-3,
  XDOM-011): every record is hypothesis-tier, auto_promoted=False,
  never_a_finding=True, render_as_security_finding=False, and correlation excludes it
  with an explicit 'continuous_intelligence' reason.
- TIME SEMANTICS (P11-01.1), through the SAME session and store on the conduit path:
  * replaying the same evaluation at the same evaluation instant reconciles — 0
    written, captured evaluation time + byte-identical payload preserved;
  * a LATER freshness evaluation whose verdict changed (fresh -> stale, the feed
    fell outside its TTL window) derives a DISTINCT observation id and durably
    persists the transition — never an IntegrityConflictError, never a clobber.
- Determinism: same inputs -> same (product, cve) ascending candidates, capped at
  DEFAULT_MAX_HYPOTHESES, replay idempotent.
- Fail-closed honesty: no feed document, no products, or a None session yields zero
  hypotheses and an explicit status — an engine that invented intelligence off a bare
  feed fetch would violate RISK-011 no-auto-fetch.
- The surface is gated by AEGIS_FEATURE_CTI (RISK-016, default off); the demo drives
  the engine explicitly with an injected evaluation instant.
- EVENT BUS (P11-02, 10 §6d-2): the canonical intel kinds (`intel.feed_observed` /
  `intel.feed_stale`) are declared in the event protocol spec + bus registry BEFORE
  emission and stream end-to-end producer -> bus -> transport -> client, carrying the
  feed-revision identity (a verdict/epoch-neutral digest of the DECLARED feed
  document) and the hypothesis-only meaning. A real web Session receives the events;
  the app-path conduit's non-writeable session view fails closed (nothing streams).
- FEED-TRUST REGISTRY (P11-03, PROV-CTI-FEEDREG): admission gates every intelligence
  source (NVD standard + CISA-KEV high admitted by default; unknown sources unrated
  and never admitted); trust ratings NEVER raise the authority ceiling.
- FEED CADENCE (P11-04): declared bundle freshness classified FRESH / DUE /
  DEFERRED / ABANDONED under a bounded re-fetch budget — a re-fetch is never
  auto-performed (RISK-011 operator opt-in).
- ATT&CK MAPPING (P11-05, CAP-CTI-MAPPING / PROV-CTI-ATTACKMAP): declared CVE->technique
  catalog renders ATTACK-namespace contextual hypotheses (EXV-ATTACK-MAPPING-1.0) —
  association only, never a finding.
"""

from __future__ import annotations

import json
import tempfile
import types
from pathlib import Path

from aegis.fabric import capability_app as app
from aegis.fabric import continuous_intelligence_engine as cti
from aegis.fabric import correlation
from aegis.fabric.records import (
    RecordStore,
    is_continuous_intelligence_derived,
    is_fabric_decision_record,
    is_relevance_hypothesis,
    render_as_security_finding,
)

M = 1735689600  # 2026-01-01T00:00:00 UTC


def _bundle(source, items, *, mtime=M, ttl=3600):
    return {
        "source": source,
        "fetched_at_utc": "2026-01-01T00:00:00+00:00",
        "fresh": True,
        "stale": False,
        "ttl_seconds": ttl,
        "cache_mtime_epoch": mtime,
        "items": items,
    }


def _feed_document():
    kev_items = [
        {"id": "CVE-2021-44228", "vendor": "apache", "product": "Log4j",
         "name": "Log4Shell", "date": "2021-12-10", "source": "CISA-KEV"},
    ]
    kev_bundle = dict(_bundle("CISA-KEV", kev_items))
    kev_bundle["products"] = ["Log4j"]
    return {
        "kev": kev_bundle,
        "kev_set": ["CVE-2021-44228"],
        "nvd": {"nvd_log4j_2.14.1": dict(_bundle("NVD", [
            {"id": "CVE-2021-44228", "published": "2021-12-10",
             "cvss_score": 10.0, "source": "NVD"},
            {"id": "CVE-2022-23305", "published": "2022-01-18",
             "cvss_score": 9.8, "source": "NVD"},
        ]))},
    }


def _store_records(store: RecordStore):
    return [r for r in store.records() if is_continuous_intelligence_derived(r)]


def _verdicts(store: RecordStore):
    recs = _store_records(store)
    return {
        "count": len(recs),
        "fresh": [r for r in recs if r.semantic_payload["feed_verdict"] == "fresh"],
        "stale": [r for r in recs if r.semantic_payload["feed_verdict"] == "stale"],
    }


def _print_record(prefix: str, r) -> None:
    p = r.semantic_payload
    print(f"  [{prefix}] {p['cve_id']} product={p['product']} v={p['product_version']} "
          f"source={p['feed_source']} trust={p['trust_rating']} "
          f"verdict={p['feed_verdict']} evaluated_at={p['feed_evaluated_at_epoch']} "
          f"in_kev={p['in_kev']} namespace={p['hypothesis_namespace']} "
          f"tier={p['tier']} auto_promoted={p['auto_promoted']} "
          f"never_finding={p['never_a_finding']}")
    print(f"        id={r.observation_id[:24]}... note: {p['note'][:80]}...")


def main() -> int:
    print(__doc__)
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)

        def store_path(session_ref: str):
            return tmp / "fabric" / f"{session_ref.replace(':', '_')}.json"

        app._session_store_path = store_path                    # noqa: SLF001
        app._fabric_refs = lambda: (                             # noqa: SLF001
            "session:phase11:cti", "exec:phase11:cti", "at:phase11:cti",
        )

        fd = _feed_document()

        def loader(sref):
            return types.SimpleNamespace(
                sid="phase11_cti",
                data={"products": [{"product": "log4j", "version": "2.14.1"}],
                      "feed_document": fd},
            )

        app._load_session_continuous_intelligence_context = loader  # noqa: SLF001

        # Injected, deterministic evaluation clock: E1 fresh (inside the TTL window),
        # E2 a "later freshness evaluation" past the feed TTL -> verdict flips stale.
        E1, E2 = M + 100, M + 7200

        def at(epoch):
            cti._now_epoch = lambda now=None: epoch               # noqa: SLF001

        # ---- Phase A: fresh evaluation at E1 through the SAME session conduit ----
        at(E1)
        a = app.run_capability(cti.OPERATION_ID, "https://t.test")
        sa = RecordStore(session_ref="session:phase11:cti",
                         store_path=store_path("session:phase11:cti"))
        print("\n--- OP-EXV-CTI @ E1 (fresh): external intel -> CTI relevance hypotheses ---")
        print(f"  terminal={a.terminal_state} written={a.record_count} "
              f"interacted={a.provider_interacted_with_target}")
        for r in _verdicts(sa)["fresh"]:
            _print_record("CTI", r)
        assert a.record_count == 2
        assert a.finding_count == 0

        # ---- Phase B: replay the SAME evaluation at E1 -> reconcile, 0 written ----
        print("\n--- replay @ E1 (same evaluation): captured time + payload preserved ---")
        at(E1)
        b = app.run_capability(cti.OPERATION_ID, "https://t.test")
        sb = RecordStore(session_ref="session:phase11:cti",
                         store_path=store_path("session:phase11:cti"))
        print(f"  written={b.record_count} (0 = reconciled; durable records untouched)")
        a_payloads = [json.dumps(r.semantic_payload, sort_keys=True)
                      for r in _store_records(sa)]
        b_payloads = [json.dumps(r.semantic_payload, sort_keys=True)
                      for r in _store_records(sb)]
        assert b.record_count == 0
        assert b_payloads == a_payloads
        print(f"  byte-identical payloads preserved: {len(b_payloads)} records")

        # ---- Phase C: LATER evaluation at E2 -> verdict flips fresh->stale ----
        print("\n--- later evaluation @ E2 (feed past its TTL): fresh -> stale transition ---")
        at(E2)
        c = app.run_capability(cti.OPERATION_ID, "https://t.test")
        sc = RecordStore(session_ref="session:phase11:cti",
                         store_path=store_path("session:phase11:cti"))
        print(f"  written={c.record_count} (distinct verdict-qualified identities)")
        verdicts = _verdicts(sc)
        print(f"  durable hypotheses now: {verdicts['count']} "
              f"(fresh={len(verdicts['fresh'])}, stale={len(verdicts['stale'])})")
        for r in verdicts["stale"]:
            _print_record("CTI", r)
        assert c.record_count == 2
        assert len(verdicts["fresh"]) == 2 and len(verdicts["stale"]) == 2
        fresh_ids = {r.observation_id for r in verdicts["fresh"]}
        stale_ids = {r.observation_id for r in verdicts["stale"]}
        assert fresh_ids.isdisjoint(stale_ids)                  # distinct identity
        assert all(r.semantic_payload["feed_evaluated_at_epoch"] == E2
                   for r in verdicts["stale"])
        assert all(r.semantic_payload["feed_evaluated_at_epoch"] == E1
                   for r in verdicts["fresh"])                   # captured time preserved

        # ---- Phase D: replay the stale evaluation at E2 -> reconcile ----
        print("\n--- replay @ E2 (same stale evaluation): reconcile, nothing new ---")
        at(E2)
        d = app.run_capability(cti.OPERATION_ID, "https://t.test")
        sd = RecordStore(session_ref="session:phase11:cti",
                         store_path=store_path("session:phase11:cti"))
        print(f"  written={d.record_count}; store conflicts="
              f"{len(sd.integrity_conflicts())} (IntegrityConflictError never raised)")
        assert d.record_count == 0
        assert len(_store_records(sd)) == 4
        assert sd.integrity_conflicts() == ()

        # ---- Phase E: the doctrine still holds downstream ----
        print("\n--- downstream: intelligence distinguishable, never findings ---")
        all_records = _store_records(sd)
        print(f"  records: {len(all_records)} "
              f"continuous_intelligence={sum(is_continuous_intelligence_derived(r) for r in all_records)} "
              f"relevance_hypotheses={sum(is_relevance_hypothesis(r) for r in all_records)} "
              f"fabric_decisions={sum(is_fabric_decision_record(r) for r in all_records)} "
              f"security_findings={sum(render_as_security_finding(r) for r in all_records)}")
        ok, reason = correlation._correlation_eligible(         # noqa: SLF001
            all_records[0], session_ref="session:phase11:cti",
        )
        print(f"  hypothesis excluded from correlation: eligible={ok} reason='{reason}'")

        # ---- Phase F: fail-closed honesty + surface gate default off ----
        print("\n--- fail-closed: no feed document, no fabricated intelligence ---")
        empty = cti.run_continuous_intelligence_engine(
            session=loader(None), session_ref="session:phase11:cti_nofeed",
            execution_ref="exec:phase11", execution_attempt_id="at:phase11",
            record_store=RecordStore(
                session_ref="session:phase11:cti_nofeed",
                store_path=store_path("session:phase11:cti_nofeed")),
            feed_document=None,
        )
        print(f"  record={empty.record_count} clean={empty.clean} "
              f"extent={empty.completion_extent}")
        print(f"  status: {empty.status_message}")

        print("\n--- certification subject (doc07 §5): subject only, certifies nothing ---")
        subject = cti.continuous_intelligence_certification_subject()
        print(f"  {subject['capability_id']}/{subject['provider_id']} "
              f"envelope={subject['authority_envelope']}")
        print(f"  conditions={len(subject['conditions'])} "
              f"exclusions={len(subject['exclusions'])}")

        # ---- Phase G: P11-02 canonical event-bus streaming (10 §6d-2) ----
        # Producer -> Bus -> Transport -> Client: a REAL web Session receives the
        # intel kinds appended by the evaluation (feed-revision identity + hypothesis-
        # only meaning); the bus projects them as aegis.events.v1 envelopes the SSE
        # transport streams and a client reconstructs (docs/specs/event_protocol_v1.md
        # §2/§6). The app-path conduit now routes the producer onto the live web Session
        # when one is attached (no SimpleNamespace fail-closed on the real path); a bare
        # session view still fails closed (no stream).
        print("\n--- event bus: intel kinds declared + streamed end-to-end (P11-02) ---")
        from aegis.web import bus
        from aegis.web.driver import Session as WebSession

        stream_sid = "phase11:stream"
        stream_ref = f"session:{stream_sid}"
        app._fabric_refs = lambda: (stream_ref, "exec:phase11:stream", "at:phase11:stream")  # noqa: SLF001
        ws = WebSession(stream_sid, "http://example.test")
        from aegis.web.driver import REGISTRY
        REGISTRY.sessions[stream_sid] = ws
        try:
            at(E2)                                   # stale evaluation -> both kinds
            outcome = app.run_capability(cti.OPERATION_ID, "https://t.test")
            assert outcome.record_count >= 1
            envs, _ = bus.next(ws, 0)
            intel_envs = [e for e in envs if e["type"].startswith("intel.")]
            print(f"  conduit run_capability emitted {len(intel_envs)} intel event(s); "
                  f"kind(s) in TYPE_BY_KIND={all(e['type'] in bus.TYPE_BY_KIND.values() for e in intel_envs)}")
            for e in intel_envs:
                p = e["payload"]
                print(f"  {e['type']}: kind={p['kind']} feed_revision={p['feed_revision']} "
                      f"verdict_counts=({p['feed_fresh_count']} fresh, "
                      f"{p['feed_stale_count']} stale) evaluated_at={p['feed_evaluated_at_epoch']} "
                      f"hypotheses={p['hypothesis_count']}")
                print(f"      hypothesis-only: namespace={p['hypothesis_namespace']} "
                      f"tier={p['tier']} auto_promoted={p['auto_promoted']} "
                      f"never_a_finding={p['never_a_finding']}")
            assert [e["type"] for e in intel_envs] == ["intel.feed_observed", "intel.feed_stale"]
            revision = cti.declared_feed_revision(fd)
            assert all(e["payload"]["feed_revision"] == revision for e in intel_envs)
            assert all(e["payload"]["auto_promoted"] is False and e["payload"]["never_a_finding"]
                       for e in intel_envs)
        finally:
            REGISTRY.sessions.pop(stream_sid, None)
            app._fabric_refs = lambda: (                             # noqa: SLF001
                "session:phase11:cti", "exec:phase11:cti", "at:phase11:cti",
            )

        # ---- Phase H: P11-03/04/05 — feed-trust admission + cadence + ATT&CK mapping ----
        from aegis.fabric import attack_mapping as am
        from aegis.fabric import feed_cadence as cad
        from aegis.fabric import feed_trust_registry as ftr
        from aegis.fabric.records import is_attack_mapping_derived

        print("\n--- feed-trust registry admission (P11-03): trust, never authority ---")
        report = ftr.feed_status_report()
        print(f"  admitted sources: {report['admitted_sources']}")
        print(f"  NVD trust={ftr.rate_feed_trust('NVD')!r} "
              f"CISA-KEV trust={ftr.rate_feed_trust('CISA-KEV')!r} "
              f"unknown source trust={ftr.rate_feed_trust('MADE-UP')!r} (unrated, not admitted)")
        assert report["admitted_sources"] == ["NVD", "CISA-KEV"]
        assert ftr.is_feed_admitted("NVD") and ftr.is_feed_admitted("CISA-KEV")
        assert not ftr.is_feed_admitted("MADE-UP")
        print(f"  engine TRUST_RATINGS derived from the registry: {cti.TRUST_RATINGS}")
        assert cti.TRUST_RATINGS == {
            src: ftr.rate_feed_trust(src) for src in report["admitted_sources"]
        }

        print("\n--- feed freshness cadence (P11-04): FRESH/DUE/DEFERRED/ABANDONED ---")
        now_in_ttl = cad.decide_feed_refresh(
            source="NVD", mtime_epoch=M, ttl_seconds=3600, now_epoch=M + 100)
        print(f"  NVD now={M + 100}: state={now_in_ttl.refresh_state} "
              f"next_refetch_at={now_in_ttl.next_refetch_at_epoch}")
        due = cad.decide_feed_refresh(
            source="NVD", mtime_epoch=M, ttl_seconds=3600, now_epoch=M + 7200)
        print(f"  NVD now={M + 7200}: state={due.refresh_state} — operator opt-in, "
              f"never auto-fetched (RISK-011)")
        deferred = cad.decide_feed_refresh(
            source="CISA-KEV", mtime_epoch=M, ttl_seconds=3600, now_epoch=M + 7200,
            last_refetch_attempt_epoch=M + 4000)
        print(f"  CISA-KEV now={M + 7200} (attempted {M + 4000}): "
              f"state={deferred.refresh_state}")
        abandoned = cad.decide_feed_refresh(
            source="NVD", mtime_epoch=M - 90000, ttl_seconds=3600,
            now_epoch=M + 7200, attempts_in_window=3)
        print(f"  NVD stale + budget exhausted: state={abandoned.refresh_state} "
              f"(bounded re-fetch, nothing fabricated fresh)")
        assert now_in_ttl.refresh_state == cad.FRESH
        assert due.refresh_state == cad.DUE
        assert deferred.refresh_state == cad.DEFERRED
        assert abandoned.refresh_state == cad.ABANDONED

        print("\n--- contextual ATT&CK mapping (P11-05): hypothesis-only mapping ---")
        am_store = RecordStore(session_ref="session:phase11:atk",
                               store_path=store_path("session:phase11:atk"))
        am_outcome = am.run_attack_mapping_engine(
            session=loader(None), session_ref="session:phase11:atk",
            execution_ref="exec:phase11:atk", execution_attempt_id="at:phase11:atk",
            record_store=am_store, feed_document=fd,
        )
        am_recs = [r for r in am_store.records() if is_attack_mapping_derived(r)]
        print(f"  mapping_candidates={am_outcome.mapping_candidates} "
              f"mapped={am_outcome.mapping_count} interacted="
              f"{am_outcome.provider_interacted_with_target}")
        for r in am_recs:
            p = r.semantic_payload
            print(f"  [MAPPING] {p['cve_id']} product={p['product']} "
                  f"techniques={sorted(p['attack_techniques'])} tier={p['tier']} "
                  f"auto_promoted={p['auto_promoted']} never_finding={p['never_a_finding']}")
        assert am_outcome.mapping_count >= 1
        assert am_recs
        assert all(r.truth_authority_ceiling == "hypothesis" for r in am_recs)
        assert all(sorted(r.semantic_payload["attack_techniques"])
                   == ["T1059", "T1190"] for r in am_recs if
                   r.semantic_payload["cve_id"] == "CVE-2021-44228")
        assert all(render_as_security_finding(r) is False for r in am_recs)

        print("\nSynthetic phase-11 demonstration complete. Every hypothesis is a "
              "freshness evaluation event carrying capture time + verdict with a "
              "verdict-qualified identity: the same evaluation replays byte-identical "
              "(0 written), and a later evaluation whose verdict flips fresh->stale "
              "persists as a distinct durable record. External intelligence always "
              "stays a derived CTI-namespace hypothesis with provenance + freshness + "
              "trust and never auto-promotes into a locally confirmed finding. The "
              "canonical intel kinds (`intel.feed_observed` / `intel.feed_stale`) are "
              "declared in the event protocol spec + bus registry BEFORE emission "
              "(10 §6d-2) and stream end-to-end through the NORMAL conduit "
              "(`run_capability` = producer) -> bus -> transport -> client carrying the "
              "feed-revision identity. Zero feed fetch, zero "
              "egress, no provider launch, no target request, no execution.")


if __name__ == "__main__":
    raise SystemExit(main())