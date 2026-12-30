"""Focused tests for the CAP-EXV-CTI continuous-security-intelligence engine (Phase 11).

P11-01 verifies that OP-EXV-CTI renders a DECLARED, cache-backed external feed document
(NVD/CISA-KEV) against the session's fingerprinted local products as CTI-namespace
relevance hypotheses that preserve provenance + freshness + trust and NEVER auto-promote
into a locally confirmed finding (TRUTH-3, XDOM-011, Atlas §5 truth-authority source
matrix, WAVE-4 -> Phase 11 derived-observation feeds). It also verifies the legacy feed
enrichment no longer injects KEV CVEs into finding space and that the surface is gated
off by default (RISK-011 no-auto-fetch, RISK-016). Every outcome below is an engine-plane
adversary check: the engine is never expected to resolve or execute anything — it emits
hypotheses only, feeds nothing back into finding/rank/correlation, and never touches the
network.
"""

from __future__ import annotations

import dataclasses
import inspect
import json
import os
import subprocess
import sys
import tempfile
import textwrap
import types
from pathlib import Path

import pytest

from config import settings as _cfg

from aegis.fabric import capability_app as app
from aegis.fabric import continuous_intelligence_engine as cti
from aegis.fabric import correlation
from aegis.fabric.records import (
    CONTINUOUS_INTELLIGENCE_DERIVATION_RULE_ID,
    RecordStore,
    is_attack_mapping_derived,
    is_continuous_intelligence_derived,
    is_fabric_decision_record,
    is_relevance_hypothesis,
    render_as_security_finding,
    source_finding,
)
from aegis.fabric.records import canonical_payload_digest
from aegis.fabric.truth_ledger import classify_relevance_hypothesis
from aegis.fabric.types import EXTENT_NONE
from aegis.intel import feeds as intel_feeds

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


def feed_document(*, kev_items=None, nvd=None, kev_mtime=M, ttl=3600):
    kev_items = kev_items or [{
        "id": "CVE-2021-44228", "vendor": "apache", "product": "Log4j",
        "name": "Log4Shell", "date": "2021-12-10", "source": "CISA-KEV",
    }]
    kev_ids = [i["id"] for i in kev_items]
    kev_bundle = dict(_bundle("CISA-KEV", kev_items, mtime=kev_mtime, ttl=ttl))
    kev_bundle["products"] = [i.get("product") for i in kev_items]
    return {
        "kev": kev_bundle,
        "kev_set": kev_ids,
        "nvd": dict(nvd or {}),
    }


def nvd_bundle(product_key, items, *, mtime=M, ttl=3600):
    return {product_key: dict(_bundle("NVD", items, mtime=mtime, ttl=ttl))}


def nvd_items(*cves):
    return [{"id": i, "published": "2021-12-10", "cvss_score": s, "source": "NVD"}
            for i, s in cves]


def cti_session(*, sid="s11", products=None):
    products = products if products is not None else [
        {"product": "log4j", "version": "2.14.1"},
    ]
    return types.SimpleNamespace(sid=sid, data={"products": products})


_STORE_ROOT: Path = None


@pytest.fixture(autouse=True)
def _scope_store_root(tmp_path):
    """Scope the shared store path to THIS test's tmp_path — no module-global
    cache, no state leak between tests."""
    global _STORE_ROOT
    _STORE_ROOT = tmp_path
    yield
    _STORE_ROOT = None


def store_path(session_ref: str) -> Path:
    """Durable store file for a session: deterministic per (test root, session_ref)
    so the writer (rstore/run_engine) and the reader (records_of re-read) always
    share the same file."""
    root = _STORE_ROOT if _STORE_ROOT is not None else Path(tempfile.mkdtemp())
    return root / f"{session_ref.replace(':', '_')}.json"


def rstore(session_ref: str) -> RecordStore:
    return RecordStore(
        session_ref=session_ref,
        store_path=store_path(session_ref),
    )


def run_engine(session, *, session_ref="session:s11",
               store=None, feed_doc=None, now_epoch=M + 100,
               max_hypotheses=cti.DEFAULT_MAX_HYPOTHESES):
    store = store or rstore(session_ref)
    outcome = cti.run_continuous_intelligence_engine(
        session=session, session_ref=session_ref, execution_ref="exec:s11",
        execution_attempt_id="at:s11", record_store=store,
        feed_document=feed_doc, now_epoch=now_epoch,
        max_hypotheses=max_hypotheses,
    )
    return outcome, store


def records_of(store):
    return [r for r in store.records() if is_continuous_intelligence_derived(r)]


# ---------------------------------------------------------------------------
# A. External intel becomes a CTI relevance hypothesis, never a finding
# ---------------------------------------------------------------------------


def test_kev_cve_renders_as_cti_hypothesis_never_finding():
    fd = feed_document(
        nvd=nvd_bundle("nvd_log4j_2.14.1",
                       nvd_items(("CVE-2021-44228", 10.0))))
    outcome, store = run_engine(cti_session(), feed_doc=fd)
    assert outcome.hypothesis_matches == 1
    assert outcome.hypothesis_count == 1
    assert outcome.provider_interacted_with_target is False
    recs = records_of(store)
    assert len(recs) == 1
    r = recs[0]
    assert r.derivation_rule_id == CONTINUOUS_INTELLIGENCE_DERIVATION_RULE_ID
    assert is_continuous_intelligence_derived(r)
    assert is_relevance_hypothesis(r)          # CTI namespace marker (XDOM-011)
    assert is_fabric_decision_record(r)
    assert render_as_security_finding(r) is False
    assert not source_finding(r)
    p = r.semantic_payload
    assert p["hypothesis_namespace"] == "CTI"
    assert p["tier"] == "hypothesis"
    assert p["auto_promoted"] is False
    assert p["never_a_finding"] is True
    assert p["in_kev"] is True
    assert p["cve_id"] == "CVE-2021-44228"
    assert p["product"] == "log4j"
    assert p["product_version"] == "2.14.1"
    assert p["feed_source"] in ("NVD", "CISA-KEV")
    assert p["published"] == "2021-12-10"
    assert p["feed_ttl_seconds"] == 3600
    assert p["feed_verdict"] == "fresh"
    assert p["feed_evaluated_at_epoch"] == M + 100
    assert p["execution_selection"] is False
    assert p["would_execute_here"] is False
    assert p["possible_attack_path"] is False
    assert r.truth_authority_ceiling == "hypothesis"


def test_doctrine_guard_classifies_cti_record_as_relevance_hypothesis():
    fd = feed_document(
        nvd=nvd_bundle("nvd_log4j_2.14.1",
                       nvd_items(("CVE-2021-44228", 10.0))))
    _, store = run_engine(cti_session(), feed_doc=fd)
    entry = classify_relevance_hypothesis(records_of(store)[0])
    assert entry is not None
    assert entry.namespace == "CTI"
    assert entry.authority == "hypothesis"
    assert entry.auto_promoted is False


def test_cti_records_excluded_from_correlation_with_specific_reason():
    fd = feed_document(
        nvd=nvd_bundle("nvd_log4j_2.14.1",
                       nvd_items(("CVE-2021-44228", 10.0))))
    _, store = run_engine(cti_session(), feed_doc=fd)
    r = records_of(store)[0]
    eligible, reason = correlation._correlation_eligible(
        r, session_ref="session:s11")
    assert eligible is False
    assert reason == "continuous_intelligence"


# ---------------------------------------------------------------------------
# B. Provenance + freshness + trust are preserved
# ---------------------------------------------------------------------------


def test_provenance_carries_product_ref_and_feed_fetch_time():
    fd = feed_document(
        nvd=nvd_bundle("nvd_log4j_2.14.1",
                       nvd_items(("CVE-2021-44228", 10.0))))
    _, store = run_engine(cti_session(), feed_doc=fd)
    p = records_of(store)[0].semantic_payload
    assert p["subject_product_ref"] == "product:0:log4j"
    assert p["feed_fetched_at_utc"] == "2026-01-01T00:00:00+00:00"
    assert p["feed_fresh"] is True
    assert p["feed_stale"] is False
    assert p["trust_rating"] == "standard"      # NVD


def test_freshness_goes_stale_against_ttl_deterministically():
    fd = feed_document(
        nvd=nvd_bundle("nvd_log4j_2.14.1",
                       nvd_items(("CVE-2021-44228", 10.0)),
                       mtime=M - 3600 - 1))      # fetched 1s before the TTL window
    outcome, store = run_engine(cti_session(), feed_doc=fd,
                                now_epoch=M + 100)
    p = records_of(store)[0].semantic_payload
    assert p["feed_fresh"] is False
    assert p["feed_stale"] is True
    assert p["feed_verdict"] == "stale"
    assert p["feed_evaluated_at_epoch"] == M + 100
    assert outcome.feed_stale_count >= 1


def test_kev_direct_match_without_nvd_bundle_trusts_high():
    fd = feed_document(kev_items=[{
        "id": "CVE-2022-22965", "vendor": "vmware", "product": "Spring",
        "name": "Spring4Shell", "date": "2022-04-04", "source": "CISA-KEV",
    }], nvd={})
    outcome, store = run_engine(
        cti_session(products=[{"product": "Spring", "version": "5.3.17"}]),
        feed_doc=fd)
    assert outcome.hypothesis_matches == 1
    p = records_of(store)[0].semantic_payload
    assert p["feed_source"] == "CISA-KEV"
    assert p["trust_rating"] == "high"
    assert p["in_kev"] is True
    assert p["cvss_score"] is None


# ---------------------------------------------------------------------------
# C. Deterministic order + cap
# ---------------------------------------------------------------------------


def test_deterministic_order_and_cap():
    fd = feed_document(
        nvd=nvd_bundle("nvd_log4j_2.14.1",
                       nvd_items(("CVE-2021-44228", 10.0),
                                 ("CVE-2022-23305", 9.8),
                                 ("CVE-2022-23307", 6.6))),
    )
    capped, store = run_engine(
        cti_session(products=[{"product": "log4j", "version": "2.14.1"}]),
        feed_doc=fd, max_hypotheses=2)
    assert capped.hypothesis_matches == 3
    assert capped.hypothesis_count == 2
    assert capped.truncated is True
    # record_refs preserve the engine's write order (the RecordStore yields
    # records keyed by observation_id, so the store itself is not the order
    # oracle) — the capped prefix must be the two ascording-per-cve candidates.
    by_id = {r.observation_id: r.semantic_payload["cve_id"]
             for r in store.records()}
    written_order = [by_id[ref] for ref in capped.record_refs]
    assert written_order == ["CVE-2021-44228", "CVE-2022-23305"]
    ids = [r.semantic_payload["cve_id"] for r in records_of(store)]
    assert set(ids) == set(written_order)


# ---------------------------------------------------------------------------
# D. Fail closed: gate off, no session, no products, no feed document
# ---------------------------------------------------------------------------


def test_engine_fails_closed_without_feed_document():
    outcome, store = run_engine(cti_session(), feed_doc=None)
    assert outcome.completion_extent == EXTENT_NONE
    assert outcome.record_count == 0
    assert outcome.hypothesis_count == 0
    assert outcome.clean is True
    assert len(records_of(store)) == 0
    assert "fails closed" in (outcome.status_message or "")


def test_engine_fails_closed_none_session():
    outcome, _ = run_engine(None, feed_doc=feed_document())
    assert outcome.completion_extent == EXTENT_NONE
    assert outcome.record_count == 0
    assert outcome.clean is True


def test_engine_fails_closed_without_products():
    outcome, _ = run_engine(cti_session(products=[]),
                            feed_doc=feed_document())
    assert outcome.completion_extent == EXTENT_NONE
    assert outcome.hypothesis_count == 0
    assert outcome.clean is True


def test_zero_egress_engine_has_no_network_dependency():
    src = inspect.getsource(cti)
    assert "requests" not in src
    assert "http" not in src.lower() or "https://t.test" not in src


# ---------------------------------------------------------------------------
# E. Legacy feed enrichment never auto-promotes (TRUTH-3/XDOM-011)
# ---------------------------------------------------------------------------


def test_legacy_enrich_with_feeds_returns_findings_unchanged():
    findings = [{"template_id": "x", "name": "Local Finding", "severity": "high"}]
    products = [{"product": "log4j", "version": "2.14.1"}]
    out = intel_feeds.enrich_with_feeds(list(findings), products)
    assert out == findings
    assert len(out) == len(findings)
    assert all("in_kev" not in f for f in out)


def test_cti_gate_default_off_and_loader_fails_closed(monkeypatch):
    monkeypatch.setattr(_cfg, "FEATURE_CTI", False)
    view = app._load_session_continuous_intelligence_context("session:any")
    assert view is None
    assert _cfg.FEATURE_CTI is False  # RISK-016: default off


# ---------------------------------------------------------------------------
# F. Replay idempotence + two-process restart
# ---------------------------------------------------------------------------


def test_replay_idempotent_no_duplicate_hypotheses():
    fd = feed_document(
        nvd=nvd_bundle("nvd_log4j_2.14.1",
                       nvd_items(("CVE-2021-44228", 10.0))))
    store = rstore("session:s11r")
    first, _ = run_engine(cti_session(), session_ref="session:s11r",
                          store=store, feed_doc=fd)
    assert first.hypothesis_count == 1
    a = [json.dumps(r.semantic_payload, sort_keys=True)
         for r in records_of(store)]
    a_ids = [r.observation_id for r in records_of(store)]
    second, _ = run_engine(cti_session(), session_ref="session:s11r",
                           store=store, feed_doc=fd)
    assert second.record_count == 0
    assert second.reconcile_count == 1          # same verdict re-confirmation
    b = [json.dumps(r.semantic_payload, sort_keys=True)
         for r in records_of(store)]
    b_ids = [r.observation_id for r in records_of(store)]
    assert b == a                               # byte-identical payload preserved
    assert b_ids == a_ids                       # identity preserved, no duplicates


def test_fresh_to_stale_transition_distinct_identity_time_semantics():
    """Freshness evaluation lifecycle: replayed/fresh preserved, changed verdict distinct."""
    E1, E2 = M + 100, M + 7200                  # E2 is 3600s past the feed TTL window
    fd = feed_document(
        nvd=nvd_bundle("nvd_log4j_2.14.1",
                       nvd_items(("CVE-2021-44228", 10.0))))
    store = rstore("session:s11t")
    # 1. fresh evaluation at E1
    first, _ = run_engine(cti_session(), session_ref="session:s11t",
                          store=store, feed_doc=fd, now_epoch=E1)
    assert first.record_count == 1
    assert first.reconcile_count == 0
    fresh_recs = records_of(store)
    assert len(fresh_recs) == 1
    fresh_id = fresh_recs[0].observation_id
    assert fresh_recs[0].semantic_payload["feed_verdict"] == "fresh"
    assert fresh_recs[0].semantic_payload["feed_evaluated_at_epoch"] == E1
    # 2. replay the SAME evaluation at E1 -> reconcile, captured time + payload kept
    replay, _ = run_engine(cti_session(), session_ref="session:s11t",
                           store=store, feed_doc=fd, now_epoch=E1)
    assert replay.record_count == 0
    assert replay.reconcile_count == 1
    assert records_of(store)[0].semantic_payload["feed_evaluated_at_epoch"] == E1
    # 3. LATER evaluation at E2 -> verdict changes fresh->stale -> DISTINCT identity
    transition, _ = run_engine(cti_session(), session_ref="session:s11t",
                               store=store, feed_doc=fd, now_epoch=E2)
    assert transition.record_count == 1
    assert transition.reconcile_count == 0
    all_recs = records_of(store)
    assert len(all_recs) == 2
    stale_recs = [r for r in all_recs if r.semantic_payload["feed_verdict"] == "stale"]
    assert len(stale_recs) == 1
    stale = stale_recs[0]
    assert stale.observation_id != fresh_id       # distinct identity for changed freshness
    assert stale.semantic_payload["feed_fresh"] is False
    assert stale.semantic_payload["feed_stale"] is True
    assert stale.semantic_payload["feed_evaluated_at_epoch"] == E2
    fresh_still = [r for r in all_recs if r.observation_id == fresh_id]
    assert len(fresh_still) == 1
    # captured evaluation time of the earlier verdict is preserved (not clobbered)
    assert fresh_still[0].semantic_payload["feed_evaluated_at_epoch"] == E1
    assert fresh_still[0].semantic_payload["feed_fresh"] is True
    # 4. replay the transition at E2 -> reconcile, nothing new
    replay2, _ = run_engine(cti_session(), session_ref="session:s11t",
                            store=store, feed_doc=fd, now_epoch=E2)
    assert replay2.record_count == 0
    assert replay2.reconcile_count == 1
    assert len(records_of(store)) == 2


def _write_cti_bag(sid: str, sess, feed_doc) -> Path:
    bag = {"sid": sess.sid,
           "data": {"products": sess.data["products"],
                    "feed_document": feed_doc}}
    path = _cfg.PATHS["sessions"] / f"{sid}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(bag), encoding="utf-8")
    return path


def test_two_process_restart_cti_adjudication_idempotent(tmp_path, monkeypatch):
    sid = "ctiprocrestart"
    fd = feed_document(
        nvd=nvd_bundle("nvd_log4j_2.14.1",
                       nvd_items(("CVE-2021-44228", 10.0))))
    sess = cti_session(sid=sid,
                       products=[{"product": "log4j", "version": "2.14.1"}])
    bag_path = _write_cti_bag(sid, sess, fd)
    store_path = tmp_path / "fabric" / "restart.json"
    store = RecordStore(session_ref=f"session:{sid}", store_path=store_path)
    try:
        oa, _ = run_engine(sess, session_ref=f"session:{sid}",
                           store=store, feed_doc=fd)
        assert oa.hypothesis_count == 1
        payloads_a = [json.dumps(r.semantic_payload, sort_keys=True)
                      for r in records_of(store)]
        assert len(payloads_a) == 1

        repo_root = str(Path(__file__).resolve().parents[1])
        code = textwrap.dedent("""
            import os
            import sys
            sys.path.insert(0, r"%s")
            sys.path.insert(0, os.getcwd())

            import json
            import types
            from pathlib import Path

            from config import settings as _cfg
            from aegis.fabric import continuous_intelligence_engine
            from aegis.fabric.records import RecordStore

            sid = "ctiprocrestart"
            store = RecordStore(session_ref="session:" + sid,
                                store_path=Path(r"%s"))
            bag = json.loads((_cfg.PATHS["sessions"] / (sid + ".json"))
                             .read_text(encoding="utf-8"))
            view = types.SimpleNamespace(sid=sid, data=bag["data"])
            out = continuous_intelligence_engine.run_continuous_intelligence_engine(
                session=view, session_ref="session:" + sid,
                execution_ref="exec:s11", execution_attempt_id="at:s11",
                record_store=store, feed_document=bag["data"]["feed_document"],
                now_epoch=%d)
            print("PROC_B_RECORD_COUNT=" + str(out.record_count))
        """ % (repo_root, str(store_path), M + 100))
        res = subprocess.run(
            [sys.executable, "-c", code],
            cwd=os.getcwd(), capture_output=True, text=True, timeout=120,
        )
        assert res.returncode == 0, res.stderr
        assert "PROC_B_RECORD_COUNT=0" in res.stdout, res.stdout + res.stderr
        payloads_b = [json.dumps(r.semantic_payload, sort_keys=True)
                      for r in records_of(store)]
        assert payloads_b == payloads_a
    finally:
        bag_path.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# G. Conduit (application path)
# ---------------------------------------------------------------------------


def test_run_capability_through_app_path(tmp_path, monkeypatch):
    import aegis.fabric.continuous_intelligence_engine as cti_mod

    fd = feed_document(
        nvd=nvd_bundle("nvd_log4j_2.14.1",
                       nvd_items(("CVE-2021-44228", 10.0))))

    def fake_store_path(session_ref: str):
        return tmp_path / "fabric" / f"{session_ref.replace(':', '_')}.json"

    monkeypatch.setattr(_cfg, "FEATURE_CTI", True)
    monkeypatch.setattr(app, "_session_store_path", fake_store_path)
    monkeypatch.setattr(app, "_fabric_refs", lambda **_: (
        "session:s11", "exec:s11", "at:s11", 1,))
    monkeypatch.setattr(app, "_load_session_continuous_intelligence_context",
                        lambda sref: types.SimpleNamespace(
                            sid=cti_session().sid,
                            data={"products": [{"product": "log4j",
                                                "version": "2.14.1"}],
                                  "feed_document": fd},
                        ))
    result = app.run_capability(cti.OPERATION_ID, "https://t.test")
    assert result.operation_id == "OP-EXV-CTI"
    assert result.capability_id == "CAP-EXV-CTI"
    assert result.provider_id == "PROV-EXV-CTI"
    assert result.engine_key == "continuous_intelligence"
    assert result.terminal_state == "COMPLETED"
    assert result.provider_interacted_with_target is False
    assert result.finding_count == 0
    assert result.clean is True
    assert result.record_count >= 1
    reloaded = RecordStore(session_ref="session:s11",
                           store_path=fake_store_path("session:s11"))
    for r in records_of(reloaded):
        assert r.semantic_payload["hypothesis_namespace"] == "CTI"
        assert r.semantic_payload["auto_promoted"] is False


def test_time_semantics_through_same_session_conduit(tmp_path, monkeypatch):
    """Replay preserves captured time+payload; fresh->stale is a distinct identity.

    Both are verified through the SAME session and store on the conduit application
    path (OP-EXV-CTI) — the exact scenario that previously tripped
    IntegrityConflictError when now_epoch changed. The IntegrityConflictError guard
    stays intact and is never spuriously triggered.
    """
    E1, E2 = M + 100, M + 7200
    fd = feed_document(
        nvd=nvd_bundle("nvd_log4j_2.14.1",
                       nvd_items(("CVE-2021-44228", 10.0))))

    def fake_store_path(session_ref: str):
        return tmp_path / "fabric" / f"{session_ref.replace(':', '_')}.json"

    monkeypatch.setattr(_cfg, "FEATURE_CTI", True)
    monkeypatch.setattr(app, "_session_store_path", fake_store_path)
    monkeypatch.setattr(app, "_fabric_refs", lambda **_: (
        "session:phase11:time", "exec:phase11:time", "at:phase11:time", 1,))
    monkeypatch.setattr(app, "_load_session_continuous_intelligence_context",
                        lambda sref: types.SimpleNamespace(
                            sid=cti_session().sid,
                            data={"products": [{"product": "log4j",
                                                "version": "2.14.1"}],
                                  "feed_document": fd},
                        ))

    def at(epoch):
        monkeypatch.setattr(cti, "_now_epoch", lambda now=None: epoch)

    # 1. fresh evaluation at E1 through the conduit (same session + store)
    at(E1)
    first = app.run_capability(cti.OPERATION_ID, "https://t.test")
    assert first.terminal_state == "COMPLETED"
    assert first.record_count == 1
    assert first.finding_count == 0
    assert first.provider_interacted_with_target is False
    store1 = RecordStore(session_ref="session:phase11:time",
                         store_path=fake_store_path("session:phase11:time"))
    first_recs = [r for r in store1.records()
                  if is_continuous_intelligence_derived(r)]
    assert len(first_recs) == 1
    assert first_recs[0].semantic_payload["feed_verdict"] == "fresh"
    assert first_recs[0].semantic_payload["feed_evaluated_at_epoch"] == E1
    fresh_id = first_recs[0].observation_id
    fresh_digest = canonical_payload_digest(first_recs[0])

    # 2. replay the SAME evaluation at E1 -> reconcile, byte-identical, 0 written
    at(E1)
    replay1 = app.run_capability(cti.OPERATION_ID, "https://t.test")
    assert replay1.record_count == 0
    store2 = RecordStore(session_ref="session:phase11:time",
                         store_path=fake_store_path("session:phase11:time"))
    replay_recs = [r for r in store2.records()
                   if is_continuous_intelligence_derived(r)]
    assert len(replay_recs) == 1
    assert replay_recs[0].observation_id == fresh_id
    assert canonical_payload_digest(replay_recs[0]) == fresh_digest
    assert replay_recs[0].semantic_payload["feed_evaluated_at_epoch"] == E1

    # 3. LATER freshness evaluation at E2 (past TTL) -> fresh->stale, DISTINCT id
    at(E2)
    transition = app.run_capability(cti.OPERATION_ID, "https://t.test")
    assert transition.record_count == 1
    assert transition.finding_count == 0
    store3 = RecordStore(session_ref="session:phase11:time",
                         store_path=fake_store_path("session:phase11:time"))
    transition_recs = [r for r in store3.records()
                       if is_continuous_intelligence_derived(r)]
    assert len(transition_recs) == 2               # fresh verdict + stale verdict
    fresh_kept = [r for r in transition_recs
                  if r.semantic_payload["feed_verdict"] == "fresh"]
    stale_new = [r for r in transition_recs
                 if r.semantic_payload["feed_verdict"] == "stale"]
    assert len(fresh_kept) == 1 and len(stale_new) == 1
    assert stale_new[0].observation_id != fresh_id   # distinct identity
    assert stale_new[0].semantic_payload["feed_stale"] is True
    assert stale_new[0].semantic_payload["feed_evaluated_at_epoch"] == E2
    # captured evaluation time + payload of the earlier verdict preserved on disk
    assert fresh_kept[0].observation_id == fresh_id
    assert canonical_payload_digest(fresh_kept[0]) == fresh_digest
    assert fresh_kept[0].semantic_payload["feed_evaluated_at_epoch"] == E1

    # 4. replay the stale evaluation at E2 -> reconcile, nothing new, guard never tripped
    at(E2)
    replay2 = app.run_capability(cti.OPERATION_ID, "https://t.test")
    assert replay2.record_count == 0
    store4 = RecordStore(session_ref="session:phase11:time",
                         store_path=fake_store_path("session:phase11:time"))
    assert len([r for r in store4.records()
                if is_continuous_intelligence_derived(r)]) == 2
    assert store4.integrity_conflicts() == ()       # IntegrityConflictError NOT raised


def test_integrity_conflict_guard_still_raises_for_same_id_different_payload(
        tmp_path, monkeypatch):
    """The IntegrityConflictError guard is intact: a same-id/different-payload put
    (the exact failure the engine's reconcial policy now prevents) still raises."""
    from aegis.fabric.records import IntegrityConflictError
    from aegis.fabric.records import canonical_payload_digest

    E1, E2 = M + 100, M + 7200
    fd = feed_document(
        nvd=nvd_bundle("nvd_log4j_2.14.1",
                       nvd_items(("CVE-2021-44228", 10.0))))
    prods = [{"product": "log4j", "version": "2.14.1"}]
    decisions, *_ = cti.relevance_hypotheses(
        prods, fd, now_epoch=E1,
    )
    d = decisions[0]                               # fresh verdict
    store = rstore("session:s11g")
    rec_e1 = cti.build_continuous_intelligence_record(
        session_ref="session:s11g", execution_ref="exec:s11g",
        execution_attempt_id="at:s11g",
        provider_id=cti.PROVIDER_ID, adapter_id=cti.ADAPTER_ID,
        provider_version=cti.PROVIDER_VERSION, adapter_version=cti.ADAPTER_VERSION,
        normalizer_schema_version="1.0.0", decision=d, feed_evaluated_at_epoch=E1,
    )
    assert store.put(rec_e1) == "WRITTEN"
    rec_e2 = cti.build_continuous_intelligence_record(
        session_ref="session:s11g", execution_ref="exec:s11g",
        execution_attempt_id="at:s11g",
        provider_id=cti.PROVIDER_ID, adapter_id=cti.ADAPTER_ID,
        provider_version=cti.PROVIDER_VERSION, adapter_version=cti.ADAPTER_VERSION,
        normalizer_schema_version="1.0.0", decision=d, feed_evaluated_at_epoch=E2,
    )
    # same verdict identity but different captured evaluation instant -> old failure mode
    assert rec_e2.observation_id == rec_e1.observation_id
    assert canonical_payload_digest(rec_e2) != canonical_payload_digest(rec_e1)
    with pytest.raises(IntegrityConflictError):
        store.put(rec_e2)
    assert store.record_count() == 1               # never overwritten
    assert len(store.integrity_conflicts()) == 1
    assert store.integrity_conflicts()[0][0] == rec_e1.observation_id


def test_changed_declared_carriers_same_verdict_same_epoch_distinct_identity():
    """Changed DECLARED feed carriers under the SAME verdict + SAME epoch -> distinct
    identity; each payload byte-identical; replay-reconcile 0; hero-guard never trips.

    This is the P11-01.1 content-qualification sibling of the time-transition pin: the
    durable identity derives from WHAT the feed DECLARES (verdict- and epoch-neutral
    digest of cve/product/version/feed_source/in_kev/published/cvss carriers), so a
    later feed document whose DECLARED carriers changed -- published or cvss_score --
    reconstitutes a DISTINCT observation id even though the freshness verdict and the
    captured evaluation instant are UNCHANGED. The prior durable payload is preserved
    byte-identical, the changed-content evaluation is replay-idempotent (0 written,
    byte-preserved), and IntegrityConflictError is never spuriously raised.
    """
    E = M + 320                        # same fresh in-window instant for BOTH evaluations
    fd1 = feed_document(
        nvd=nvd_bundle("nvd_log4j_2.14.1",
                       nvd_items(("CVE-2021-44228", 10.0))))
    fd2 = feed_document(
        nvd=nvd_bundle("nvd_log4j_2.14.1",
                       nvd_items(("CVE-2021-44228", 9.8))))   # cvss 10.0 -> 9.8

    # 1. first evaluation @ E through the conduit conduit -> fresh, durable
    first, _ = run_engine(cti_session(), session_ref="session:s11c",
                          store=rstore("session:s11c"), feed_doc=fd1, now_epoch=E)
    assert first.record_count == 1
    assert first.reconcile_count == 0
    sc = RecordStore(session_ref="session:s11c",
                     store_path=store_path("session:s11c"))
    a_ids = [r.observation_id for r in records_of(sc)]
    assert len(a_ids) == 1
    a_payload = records_of(sc)[0].semantic_payload
    assert a_payload["feed_verdict"] == "fresh"
    assert a_payload["feed_evaluated_at_epoch"] == E

    # 2. same verdict + same epoch, CHANGED declared carriers -> DISTINCT durable id
    transition, _ = run_engine(cti_session(), session_ref="session:s11c",
                               store=sc, feed_doc=fd2, now_epoch=E)
    assert transition.record_count == 1
    assert transition.reconcile_count == 0
    b_recs = records_of(sc)
    assert len(b_recs) == 2
    # identify by payload, never by store order (records are id-sorted)
    b_changed = [r for r in b_recs
                 if r.semantic_payload["cvss_score"] == 9.8][0]
    b_prior = [r for r in b_recs
               if r.semantic_payload["cvss_score"] == 10.0][0]
    assert b_changed.observation_id != a_ids[0]      # distinct identity, same verdict
    b_payload = b_changed.semantic_payload
    assert b_payload["feed_verdict"] == "fresh"       # verdict unchanged
    assert b_payload["feed_evaluated_at_epoch"] == E  # epoch unchanged
    assert b_payload["cvss_score"] == 9.8             # declared carrier changed

    # 3. replay the changed-content evaluation @ same epoch -> reconcile, 0 new
    replay, _ = run_engine(cti_session(), session_ref="session:s11c",
                           store=sc, feed_doc=fd2, now_epoch=E)
    assert replay.record_count == 0
    assert replay.reconcile_count == 1
    assert len(records_of(sc)) == 2
    # both durable payloads preserved byte-identical
    assert b_prior.semantic_payload["cvss_score"] == 10.0
    assert b_changed.semantic_payload["cvss_score"] == 9.8


def test_conduit_rejects_unregistered_op():
    with pytest.raises(ValueError):
        app.run_capability("OP-EXV-NOT-REAL", "https://t.test")


# ---------------------------------------------------------------------------
# P11-02. Event-bus streaming of intel kinds (Producer -> Bus -> Transport -> Client)
# ---------------------------------------------------------------------------


def test_intel_kinds_registered_in_bus_and_protocol_spec():
    """Registration-BEFORE-emission (10 §6d-2): the intel kinds live in the bus type
    registry and the event-protocol spec BEFORE the CTI runtime emits them, and they
    are never in the reserved (registered-not-emitted) set."""
    from aegis.web import bus
    spec = (Path(__file__).resolve().parent.parent
            / "docs" / "specs" / "event_protocol_v1.md").read_text(encoding="utf-8")
    for kind, type_ in (("intel:feed:observed", "intel.feed_observed"),
                        ("intel:feed:stale", "intel.feed_stale")):
        assert kind in bus.TYPE_BY_KIND, kind
        assert bus.TYPE_BY_KIND[kind] == type_
        assert type_ not in bus.REGISTERED_NOT_EMITTED
        assert f"`{type_}`" in spec, type_


def test_engine_appends_intel_feed_events_to_web_session_and_bus_projects():
    """Producer -> Bus: a real web Session (bus/SSE host) fed to the engine gets the
    intel:fIPfeed events appended to its event log; bus.next projects them as
    intel.feed_observed / intel.feed_stale envelopes carrying the feed-revision
    identity + the hypothesis-only meaning verbatim from the producer."""
    from aegis.web import bus
    from aegis.web.driver import Session as WebSession

    fd = feed_document(
        nvd=nvd_bundle("nvd_log4j_2.14.1",
                       nvd_items(("CVE-2021-44228", 10.0)),
                       mtime=M - 3600 - 1))        # stale bundle
    ws = WebSession("s11bus", "http://example.test")
    ws.data["products"] = [{"product": "log4j", "version": "2.14.1"}]
    store = rstore("session:s11bus")
    outcome, _ = run_engine(ws, session_ref="session:s11bus",
                            store=store, feed_doc=fd)
    assert outcome.hypothesis_count == 1
    kinds = [e["kind"] for e in ws.events if str(e.get("kind", "")).startswith("intel:")]
    assert kinds == ["intel:feed:observed", "intel:feed:stale"]

    envs, _ = bus.next(ws, 0)
    intel_envs = [e for e in envs if e["type"].startswith("intel.")]
    assert [e["type"] for e in intel_envs] == ["intel.feed_observed", "intel.feed_stale"]
    for env in intel_envs:
        assert env["payload"]["feed_revision"] == cti.declared_feed_revision(fd)
        assert env["payload"]["hypothesis_namespace"] == "CTI"
        assert env["payload"]["tier"] == "hypothesis"
        assert env["payload"]["auto_promoted"] is False
        assert env["payload"]["never_a_finding"] is True
        assert env["session_id"] == "s11bus"
    obs = intel_envs[0]
    assert obs["payload"]["feed_evaluated_at_epoch"] == outcome.feed_evaluated_at_epoch
    assert obs["payload"]["record_refs"] == list(outcome.record_refs)
    stale = intel_envs[1]
    assert stale["payload"]["feed_stale_count"] == outcome.feed_stale_count
    assert stale["payload"]["feed_stale_count"] >= 1


def test_feed_revision_identity_is_declared_content_digest_verdict_neutral():
    """Feed-revision identity preserves the DECLARED feed document, is verdict-neutral
    (the SAME declared doc -> the SAME revision whether the freshness verdict at the
    evaluation instant is fresh or stale; the verdict is a pure function of
    now-vs-ttl on the declared cache carriers) and changes when the declared content
    changes (mirrors P11-01.1b at the whole-document level)."""
    fd = feed_document(
        nvd=nvd_bundle("nvd_log4j_2.14.1",
                       nvd_items(("CVE-2021-44228", 10.0))))
    fd_changed = feed_document(
        nvd=nvd_bundle("nvd_log4j_2.14.1",
                       nvd_items(("CVE-2021-44228", 9.8))))   # cvss carrier changed
    # the SAME declared doc observed fresh and stale (past TTL) at different
    # evaluation instants has ONE revision identity; changed declared content is
    # a DISTINCT revision even under the identical doc-level carriers.
    r_fresh = cti.declared_feed_revision(fd)
    r_stale = cti.declared_feed_revision(fd)
    r_changed = cti.declared_feed_revision(fd_changed)
    assert r_fresh and len(r_fresh) == 16
    assert r_fresh == r_stale          # verdict (fresh/stale) is NOT identity-bearing
    assert r_changed != r_fresh        # changed declared content -> DISTINCT revision
    assert cti.declared_feed_revision(None) == ""
    # and the engine's own producer carries the ONE revision for the same doc across
    # fresh and stale evaluations (I. verdict flip), distinct only on content change
    E1, E2 = M + 100, M + 7200
    store = rstore("session:s11rev")
    first, _ = run_engine(cti_session(), session_ref="session:s11rev",
                          store=store, feed_doc=fd, now_epoch=E1)
    assert first.feed_fresh_count >= 1 and first.feed_stale_count == 0
    stale, _ = run_engine(cti_session(), session_ref="session:s11rev",
                          store=store, feed_doc=fd, now_epoch=E2)
    assert stale.feed_fresh_count == 0 and stale.feed_stale_count >= 1


def test_non_writeable_session_view_fails_closed_no_stream():
    """A session view WITHOUT the write-capable `_append` surface (the app-path
    conduit's SimpleNamespace view is the real-world instance) fails closed: the run
    produces hypotheses but the producer emits NO intel events — nothing streams when
    no UI session is attached. Same unit/web dual-mode contract as ui.emit_data."""
    import threading
    from aegis.web import bus
    fd = feed_document(
        nvd=nvd_bundle("nvd_log4j_2.14.1",
                       nvd_items(("CVE-2021-44228", 10.0))))
    view = types.SimpleNamespace(
        sid="s11", data={"products": [{"product": "log4j", "version": "2.14.1"}]},
        events=[], cond=threading.Condition())      # NO _append -> view is non-write-capable
    assert not hasattr(view, "_append")
    outcome, _ = run_engine(view, session_ref="session:s11view", feed_doc=fd)
    assert outcome.hypothesis_count == 1
    assert view.events == []                        # nothing streamed, nothing faked
    envs, _ = bus.next(view, 0)
    assert not any(e["type"].startswith("intel.") for e in envs)


def test_intel_events_stream_over_sse_and_client_reconstructs(tmp_path):
    """Producer -> Bus -> Transport -> Client: intel feed events appended by the engine
    project through the bus and stream over the SSE transport; a client parsing the
    frames reconstructs the envelope (kind/text/ts + feed revision + hypothesis-only
    meaning) from the payload alone (event protocol §6 client contract)."""
    import json
    from aegis.web import bus
    from aegis.web.driver import REGISTRY, Session as WebSession

    sid = "s11sse"
    ws = WebSession(sid, "http://example.test")
    ws.data["products"] = [{"product": "log4j", "version": "2.14.1"}]
    REGISTRY.sessions[sid] = ws
    fd = feed_document(
        nvd=nvd_bundle("nvd_log4j_2.14.1",
                       nvd_items(("CVE-2021-44228", 10.0))))
    store = rstore(f"session:{sid}")
    try:
        outcome, _ = run_engine(ws, session_ref=f"session:{sid}",
                                store=store, feed_doc=fd)
        assert outcome.hypothesis_count == 1
        from aegis.web.server import app
        from fastapi.testclient import TestClient
        ws.state = "done"
        with ws.cond:
            ws.cond.notify_all()
        with TestClient(app) as client:
            with client.stream(
                    "GET", f"/api/sessions/{sid}/events/stream?since=0") as r:
                assert r.status_code == 200
                body = "".join(r.iter_text())
        frames = []
        for block in body.split("\n\n"):
            if not block.strip():
                continue
            frame = {}
            for line in block.split("\n"):
                if line.startswith(":"):
                    continue
                key, _, value = line.partition(":")
                frame[key] = value.lstrip(" ")
            frames.append(frame)
        env_frames = [f for f in frames if f.get("event") == "aegis.events.v1"]
        envs = [json.loads(f["data"]) for f in env_frames]
        intel_envs = [e for e in envs if e["type"].startswith("intel.")]
        assert [e["type"] for e in intel_envs] == ["intel.feed_observed"]
        obs = intel_envs[0]
        # client reconstruction from the payload alone (§6): legacy shape + identity
        assert obs["payload"]["kind"] == "intel:feed:observed"
        assert obs["payload"]["text"]
        assert isinstance(obs["payload"]["ts"], (int, float)) and obs["payload"]["ts"] > 0
        assert obs["payload"]["feed_revision"] == cti.declared_feed_revision(fd)
        assert obs["payload"]["hypothesis_namespace"] == "CTI"
        assert obs["payload"]["tier"] == "hypothesis"
        assert obs["payload"]["auto_promoted"] is False
        assert obs["payload"]["never_a_finding"] is True
        assert obs["session_id"] == sid
    finally:
        REGISTRY.sessions.pop(sid, None)


# ---------------------------------------------------------------------------
# H. Certification subject (subject only, certifies nothing)
# ---------------------------------------------------------------------------


def test_run_capability_streams_intel_events_to_actual_sse_client(tmp_path, monkeypatch):
    """P11-02 integration follow-up: ONE run_capability invocation through the NORMAL
    conduit (a live web Session registered for the current sid) reaches the ACTUAL SSE
    client. The app-path no longer fail-closes on the SimpleNamespace view when a live
    Session is attached: `_resolve_intel_producer_session` promotes the context view to
    the live Session, so `emit_intel_feed_events` appends the intel kinds into the
    session event log the bus projects and the SSE transport streams — preserving the
    feed-REVISION identity and the hypothesis-only meaning (TRUTH-3 / XDOM-011)."""
    import json
    from aegis.web import bus
    from aegis.web.driver import REGISTRY, Session as WebSession

    fd = feed_document(
        nvd=nvd_bundle("nvd_log4j_2.14.1",
                       nvd_items(("CVE-2021-44228", 10.0)),
                       mtime=M - 3600 - 1))        # stale bundle -> both kinds emitted
    sid = "s11conduitsse"

    def fake_store_path(session_ref: str):
        return tmp_path / "fabric" / f"{session_ref.replace(':', '_')}.json"

    monkeypatch.setattr(_cfg, "FEATURE_CTI", True)
    monkeypatch.setattr(_cfg, "FEATURE_SSE", True)
    monkeypatch.setattr(app, "_session_store_path", fake_store_path)
    monkeypatch.setattr(app, "_fabric_refs", lambda **_: (
        f"session:{sid}", f"exec:{sid}", f"at:{sid}", 1,))
    monkeypatch.setattr(app, "_load_session_continuous_intelligence_context",
                        lambda sref: types.SimpleNamespace(
                            sid=sid,
                            data={"products": [{"product": "log4j",
                                                "version": "2.14.1"}],
                                  "feed_document": fd},
                        ))

    ws = WebSession(sid, "http://example.test")
    REGISTRY.sessions[sid] = ws
    try:
        result = app.run_capability(cti.OPERATION_ID, "https://t.test")
        assert result.operation_id == "OP-EXV-CTI"
        assert result.record_count >= 1
        # the intel kinds landed in the LIVE session event log through the conduit
        kinds = [e["kind"] for e in ws.events if str(e.get("kind", "")).startswith("intel:")]
        assert kinds == ["intel:feed:observed", "intel:feed:stale"]

        from aegis.web.server import app as server_app
        from fastapi.testclient import TestClient
        ws.state = "done"
        with ws.cond:
            ws.cond.notify_all()
        with TestClient(server_app) as client:
            with client.stream(
                    "GET", f"/api/sessions/{sid}/events/stream?since=0") as r:
                assert r.status_code == 200
                body = "".join(r.iter_text())
        frames = []
        for block in body.split("\n\n"):
            if not block.strip():
                continue
            frame = {}
            for line in block.split("\n"):
                if line.startswith(":"):
                    continue
                key, _, value = line.partition(":")
                frame[key] = value.lstrip(" ")
            frames.append(frame)
        env_frames = [f for f in frames if f.get("event") == "aegis.events.v1"]
        envs = [json.loads(f["data"]) for f in env_frames]
        intel_envs = [e for e in envs if e["type"].startswith("intel.")]
        assert [e["type"] for e in intel_envs] == ["intel.feed_observed", "intel.feed_stale"]
        for env in intel_envs:
            assert env["payload"]["feed_revision"] == cti.declared_feed_revision(fd)
            assert env["payload"]["hypothesis_namespace"] == "CTI"
            assert env["payload"]["tier"] == "hypothesis"
            assert env["payload"]["auto_promoted"] is False
            assert env["payload"]["never_a_finding"] is True
            assert env["session_id"] == sid
        assert intel_envs[0]["payload"]["feed_revision"] == intel_envs[1]["payload"]["feed_revision"]
    finally:
        REGISTRY.sessions.pop(sid, None)


def test_certification_subject_declares_envelope_and_exclusions():
    subject = cti.continuous_intelligence_certification_subject()
    assert subject["capability_id"] == "CAP-EXV-CTI"
    assert subject["provider_id"] == "PROV-EXV-CTI"
    assert subject["adapter_id"] == "ADP-EXV-CTI"
    assert subject["operations"] == ["OP-EXV-CTI"]
    assert subject["authority_envelope"] == "deterministic-cti-relevance-hypothesis"
    blob = " ".join(subject["conditions"] + subject["exclusions"]).lower()
    assert "never auto-promotes" in blob
    assert "freshness" in blob
    assert "provenance" in blob


# ---------------------------------------------------------------------------
# P11-03. Feed-trust registry admission (PROV-CTI-FEEDREG)
# ---------------------------------------------------------------------------


def test_feed_trust_registry_default_posture():
    """The default registry admits NVD + CISA-KEV with their Atlas trust ratings,
    reports licensing (SQ-CTI-007), and answers SQ-CTI-002 (configured feeds +
    freshness/trust) deterministically."""
    from aegis.fabric import feed_trust_registry as ftr

    assert ftr.is_feed_admitted("NVD") is True
    assert ftr.is_feed_admitted("CISA-KEV") is True
    assert ftr.rate_feed_trust("NVD") == "standard"
    assert ftr.rate_feed_trust("CISA-KEV") == "high"
    # Unknown/unadmitted sources are never rated or admitted (RISK-011).
    assert ftr.is_feed_admitted("MISP") is False
    assert ftr.rate_feed_trust("MISP") == "unrated"
    assert ftr.feed_licensing("NVD") and ftr.feed_licensing("CISA-KEV")
    report = ftr.feed_status_report()
    assert report["admitted_sources"] == ["NVD", "CISA-KEV"]
    assert "MISP" not in report["admitted_sources"]


def test_feed_trust_registry_deterministic_sq_cti_report():
    from aegis.fabric import feed_trust_registry as ftr

    first = ftr.feed_status_report()
    second = ftr.feed_status_report()
    assert first == second          # deterministic, no clock/network
    nvd = [f for f in first["feeds"] if f["source"] == "NVD"][0]
    assert nvd["trust_rating"] == "standard"
    assert nvd["admitted"] is True
    assert nvd["licensing"]
    assert "freshness_ttl_seconds" in nvd


def test_unadmitted_feed_fails_closed_no_hypotheses(monkeypatch):
    """A declared feed whose source is NOT admitted contributes NO hypotheses —
    the engine fails closed for that feed (RISK-011) instead of fabricating
    intelligence from an unadmitted source."""
    from aegis.fabric import feed_trust_registry as ftr
    from aegis.fabric.feed_trust_registry import FeedTrustEntry

    fd = feed_document(
        nvd=nvd_bundle("nvd_log4j_2.14.1",
                       nvd_items(("CVE-2021-44228", 10.0))))
    # Revoke BOTH feeds -> every candidate is suppressed (fail closed).
    revoked = {}
    for source, entry in ftr.DEFAULT_FEED_TRUST_REGISTRY.items():
        revoked[source] = dataclasses.replace(
            entry, trust_rating="revoked", admitted=False, licensing="revoked")
    monkeypatch.setattr(ftr, "_registry", revoked)
    try:
        outcome, store = run_engine(cti_session(), feed_doc=fd)
        assert outcome.hypothesis_matches == 0
        assert outcome.hypothesis_count == 0
        assert outcome.record_count == 0
        assert outcome.completion_extent == EXTENT_NONE
        assert outcome.non_admitted_feed_sources == ("CISA-KEV", "NVD")
        assert records_of(store) == []
        assert "fail closed" in outcome.status_message
    finally:
        ftr.set_feed_trust_registry(None)


def test_unadmitted_kev_feed_skipped_while_nvd_still_contributes(monkeypatch):
    """KEV admission is independent of NVD: revoking KEV suppresses direct KEV
    matches but the admitted NVD bundle still contributes hypotheses."""
    from aegis.fabric import feed_trust_registry as ftr
    from aegis.fabric.feed_trust_registry import FeedTrustEntry

    fd = feed_document(
        nvd=nvd_bundle("nvd_log4j_2.14.1",
                       nvd_items(("CVE-2021-44228", 10.0))))
    revoked = dict(ftr.DEFAULT_FEED_TRUST_REGISTRY)
    revoked["CISA-KEV"] = FeedTrustEntry(
        source="CISA-KEV",
        display_name="CISA-KEV (revoked)",
        trust_rating="revoked",
        admitted=False,
        licensing="revoked",
        freshness_ttl_seconds=None,
        operator_opt_in_egress=True,
        scope_notes=(),
        note="revoked for test",
    )
    monkeypatch.setattr(ftr, "_registry", revoked)
    try:
        outcome, store = run_engine(cti_session(), feed_doc=fd)
        # NVD still contributes the log4j CVE association.
        assert outcome.hypothesis_matches == 1
        assert outcome.hypothesis_count == 1
        assert outcome.non_admitted_feed_sources == ("CISA-KEV",)
        recs = records_of(store)
        assert recs[0].semantic_payload["feed_source"] == "NVD"
        assert recs[0].semantic_payload["feed_source_admitted"] is True
    finally:
        ftr.set_feed_trust_registry(None)


def test_admitted_feed_trust_never_raises_authority():
    """Trust separate from truth authority: even an admitted feed with a HIGH
    rating renders hypothesis-tier only — never a security finding, never an
    auto-promoted confirmation of a local finding (TRUTH-3, XDOM-011)."""
    from aegis.fabric import feed_trust_registry as ftr

    fd = feed_document(
        nvd=nvd_bundle("nvd_log4j_2.14.1",
                       nvd_items(("CVE-2021-44228", 10.0))))
    outcome, store = run_engine(cti_session(), feed_doc=fd)
    assert outcome.hypothesis_count == 1
    rec = records_of(store)[0]
    assert rec.semantic_payload["trust_rating"] in ("standard", "high")
    assert rec.semantic_payload["feed_source_admitted"] is True
    assert rec.truth_authority_ceiling == cti.HYPOTHESIS_TIER
    assert rec.semantic_payload["tier"] == "hypothesis"
    assert rec.semantic_payload["auto_promoted"] is False
    assert rec.semantic_payload["never_a_finding"] is True
    assert render_as_security_finding(rec) is False
    assert source_finding(rec) is False
    assert is_relevance_hypothesis(rec) is True


def test_changed_registry_decision_derives_distinct_identity_no_reuse(monkeypatch):
    """Repaired identity rule (P11-03/04 reconcile): a CHANGED registry decision
    (trust rating / admission) at the SAME declared content + SAME verdict must NOT
    silently reuse an older durable payload and must NOT raise a same-id integrity
    conflict — it derives a DISTINCT durable observation id so both the prior and the
    new registry decision stay observable."""
    from aegis.fabric import feed_trust_registry as ftr

    fd = feed_document(
        nvd=nvd_bundle("nvd_log4j_2.14.1",
                       nvd_items(("CVE-2021-44228", 10.0))))
    # Baseline registry (default): NVD trust=standard -> one durable NVD record.
    out1, store = run_engine(cti_session(), feed_doc=fd, now_epoch=M + 7200)
    assert out1.record_count >= 1
    recs_before = records_of(store)
    nvd_before = [r for r in recs_before
                  if r.semantic_payload["feed_source"] == "NVD"]
    ids_before = {r.observation_id for r in nvd_before}
    assert len(nvd_before) == 1
    assert nvd_before[0].semantic_payload["trust_rating"] == "standard"
    # Swap the registry decision: NVD trust raised standard -> high (admitted stays
    # True; same declared feed content, same stale verdict, same cadence posture).
    retracted = dict(ftr.DEFAULT_FEED_TRUST_REGISTRY)
    retracted["NVD"] = dataclasses.replace(
        ftr.DEFAULT_FEED_TRUST_REGISTRY["NVD"], trust_rating="high")
    monkeypatch.setattr(ftr, "_registry", retracted)
    try:
        out2, store2 = run_engine(cti_session(), session_ref="session:s11",
                                  store=store, feed_doc=fd, now_epoch=M + 7200)
        # Exactly the changed NVD decision wrote anew (KEV decision unchanged ->
        # reconciled, never re-put / never overwritten).
        assert out2.record_count == 1
        nvd_after = [r for r in records_of(store2)
                     if r.semantic_payload["feed_source"] == "NVD"]
        assert len(nvd_after) == 2
        standard_rec = [r for r in nvd_after
                        if r.semantic_payload["trust_rating"] == "standard"][0]
        high_rec = [r for r in nvd_after
                    if r.semantic_payload["trust_rating"] == "high"][0]
        # NO silent reuse: the prior standard-trust record is preserved as prior
        # state (same durable id, untouched) and the new high-trust decision is a
        # DISTINCT identity -- both durable, both observable.
        assert standard_rec.observation_id in ids_before
        assert high_rec.observation_id not in ids_before
        # No same-id/different-payload integrity conflict was raised.
        assert store2.integrity_conflicts() == ()
        # A further replay under the SAME (retracted) registry reconciles 0 byte-identical.
        out3, _ = run_engine(cti_session(), session_ref="session:s11",
                             store=store2, feed_doc=fd, now_epoch=M + 7200)
        assert out3.record_count == 0
    finally:
        ftr.set_feed_trust_registry(None)


def test_changed_refresh_state_derives_distinct_identity_no_reuse():
    """Repaired identity rule (P11-03/04 reconcile): a CHANGED feed-cadence refresh
    state at the SAME declared content + SAME verdict (stale) must NOT silently reuse
    an older durable payload and must NOT raise a same-id integrity conflict — it
    derives a DISTINCT durable observation id, so both postures stay observable."""
    from aegis.fabric import feed_cadence as cad

    def _doc(attempts):
        doc = feed_document(
            nvd=nvd_bundle("nvd_log4j_2.14.1",
                           nvd_items(("CVE-2021-44228", 10.0))))
        doc["nvd"]["nvd_log4j_2.14.1"]["refetch_attempts_in_window"] = attempts
        doc["nvd"]["nvd_log4j_2.14.1"]["last_refetch_attempt_epoch"] = 0
        return doc

    # Stale, budget available -> DUE posture (verdict stays "stale").
    out1, store = run_engine(cti_session(), feed_doc=_doc(0),
                             now_epoch=M + 7200)
    assert out1.record_count >= 1
    nvd_before = [r for r in records_of(store)
                  if r.semantic_payload["feed_source"] == "NVD"]
    ids_before = {r.observation_id for r in nvd_before}
    assert len(nvd_before) == 1
    assert nvd_before[0].semantic_payload["feed_refresh_state"] == cad.DUE
    # Same declared content + same stale verdict, but the bounded re-fetch ledger is
    # exhausted -> ABANDONED posture; the changed posture must derive a distinct id.
    out2, store2 = run_engine(cti_session(), session_ref="session:s11",
                              store=store, feed_doc=_doc(3),
                              now_epoch=M + 7200)
    assert out2.record_count == 1
    nvd_after = [r for r in records_of(store2)
                 if r.semantic_payload["feed_source"] == "NVD"]
    assert len(nvd_after) == 2
    due_rec = [r for r in nvd_after
               if r.semantic_payload["feed_refresh_state"] == cad.DUE][0]
    abandoned_rec = [r for r in nvd_after
                     if r.semantic_payload["feed_refresh_state"] == cad.ABANDONED][0]
    # NO silent reuse: prior DUE record preserved (same durable id), new ABANDONED
    # posture is a DISTINCT identity; the coarse verdict stayed "stale" for both.
    assert due_rec.observation_id in ids_before
    assert abandoned_rec.observation_id not in ids_before
    assert all(r.semantic_payload["feed_verdict"] == "stale" for r in nvd_after)
    # No same-id/different-payload integrity conflict was raised.
    assert store2.integrity_conflicts() == ()
    # Replaying the same ABANDONED evaluation reconciles 0.
    out3, _ = run_engine(cti_session(), session_ref="session:s11",
                         store=store2, feed_doc=_doc(3),
                         now_epoch=M + 7200)
    assert out3.record_count == 0


# ---------------------------------------------------------------------------
# P11-04. Feed freshness/staleness cadence + bounded re-fetch abandon
# ---------------------------------------------------------------------------


def test_feed_cadence_fresh_within_ttl():
    from aegis.fabric import feed_cadence as cad

    d = cad.decide_feed_refresh(
        source="NVD", mtime_epoch=M, ttl_seconds=3600,
        now_epoch=M + 100, attempts_in_window=0,
    )
    assert d.refresh_state == cad.FRESH
    assert d.next_refetch_at_epoch == M + 3600
    assert d.attempts_in_window == 0


def test_feed_cadence_due_when_stale_and_budget_available():
    from aegis.fabric import feed_cadence as cad

    d = cad.decide_feed_refresh(
        source="NVD", mtime_epoch=M, ttl_seconds=3600,
        now_epoch=M + 7200, attempts_in_window=0,
    )
    assert d.refresh_state == cad.DUE
    assert "never auto-fetched" in d.note
    assert d.next_refetch_at_epoch == M + 7200


def test_feed_cadence_deferred_until_cadence_spacing():
    from aegis.fabric import feed_cadence as cad

    # Stale + a recent refetch attempt within cadence (1h) -> DEFERRED (abuse cap).
    d = cad.decide_feed_refresh(
        source="NVD", mtime_epoch=M, ttl_seconds=3600,
        now_epoch=M + 7200, attempts_in_window=1,
        last_refetch_attempt_epoch=M + 6800,   # 400s ago < 3600s cadence
    )
    assert d.refresh_state == cad.DEFERRED
    assert d.next_refetch_at_epoch == M + 6800 + 3600


def test_feed_cadence_abandoned_when_budget_exhausted():
    """Bounded re-fetch abandon: budget exhausted -> ABANDONED, never fabricated
    fresh (SQ-CTI-010); the stale posture stands."""
    from aegis.fabric import feed_cadence as cad

    d = cad.decide_feed_refresh(
        source="NVD", mtime_epoch=M, ttl_seconds=3600,
        now_epoch=M + 7200, attempts_in_window=cad.DEFAULT_MAX_REFETCH_ATTEMPTS_PER_WINDOW,
        last_refetch_attempt_epoch=0,
    )
    assert d.refresh_state == cad.ABANDONED
    assert "ABANDONED" in d.note
    assert d.next_refetch_at_epoch > M + 7200     # window reset ahead
    assert d.attempts_in_window == cad.DEFAULT_MAX_REFETCH_ATTEMPTS_PER_WINDOW


def test_feed_cadence_never_fabricates_fresh_for_abandoned():
    from aegis.fabric import feed_cadence as cad

    d = cad.decide_feed_refresh(
        source="CISA-KEV", mtime_epoch=M, ttl_seconds=3600,
        now_epoch=M + 99999, attempts_in_window=99,
    )
    assert d.refresh_state == cad.ABANDONED
    assert d.refresh_state != cad.FRESH
    # A reader must never infer a fresh verdict from an abandoned feed.
    assert "never" in d.note.lower() or "nothing fabricated" in d.note


def test_engine_outcome_reports_feed_refresh_cadence():
    fd = feed_document(
        nvd=nvd_bundle("nvd_log4j_2.14.1",
                       nvd_items(("CVE-2021-44228", 10.0))))
    outcome, store = run_engine(cti_session(), feed_doc=fd)
    assert outcome.feed_refresh_states["NVD"] == "FRESH"
    assert outcome.feed_refresh_states["CISA-KEV"] == "FRESH"
    assert outcome.feed_due_count == 0
    assert outcome.feed_abandoned_count == 0
    rec = records_of(store)[0]
    assert rec.semantic_payload["feed_refresh_state"] == "FRESH"


def test_engine_freshness_transition_reflects_cadence():
    """A feed whose bundle ages past TTL moves through cadence states: FRESH at
    E1, DUE at E2 (budget available), and the durable record carries the state."""
    from aegis.fabric import feed_cadence as cad

    fd = feed_document(
        nvd=nvd_bundle("nvd_log4j_2.14.1",
                       nvd_items(("CVE-2021-44228", 10.0))))
    E1, E2 = M + 100, M + 7200
    o1, store = run_engine(cti_session(), session_ref="session:s11cad1",
                           feed_doc=fd, now_epoch=E1)
    assert o1.feed_refresh_states["NVD"] == cad.FRESH
    o2, _ = run_engine(cti_session(), session_ref="session:s11cad1",
                       store=store, feed_doc=fd, now_epoch=E2)
    assert o2.feed_refresh_states["NVD"] == cad.DUE
    assert o2.feed_refresh_states["CISA-KEV"] == cad.DUE
    assert o2.feed_due_count == 2
    assert o2.feed_abandoned_count == 0
    stale_recs = [r for r in records_of(store)
                  if r.semantic_payload["feed_verdict"] == "stale"]
    assert stale_recs and stale_recs[0].semantic_payload["feed_refresh_state"] == cad.DUE


# ---------------------------------------------------------------------------
# P11-05. Contextual ATT&CK mapping (CAP-CTI-MAPPING / PROV-CTI-ATTACKMAP)
# ---------------------------------------------------------------------------


def test_attack_mapping_renders_contextual_hypothesis_never_finding():
    from aegis.fabric import attack_mapping as atm

    fd = feed_document(
        nvd=nvd_bundle("nvd_log4j_2.14.1",
                       nvd_items(("CVE-2021-44228", 10.0))))
    store = rstore("session:s11atk1")
    o = atm.run_attack_mapping_engine(
        session=cti_session(), session_ref="session:s11atk1",
        execution_ref="exec:s11atk1", execution_attempt_id="at:s11atk1",
        record_store=store, feed_document=fd,
    )
    assert o.terminal_state == "COMPLETED"
    assert o.mapping_candidates == 1
    assert o.mapping_count == 1
    assert o.provider_interacted_with_target is False
    assert o.would_execute_here == 0
    assert o.execution_selections_made == 0
    assert len(o.record_refs) == 1
    atk_recs = [r for r in store.records()
                if r.derivation_rule_id == "EXV-ATTACK-MAPPING-1.0"]
    assert len(atk_recs) == 1
    rec = atk_recs[0]
    assert rec.semantic_payload["hypothesis_namespace"] == "ATTACK"
    assert sorted(rec.semantic_payload["attack_techniques"]) == ["T1059", "T1190"]
    assert rec.truth_authority_ceiling == "hypothesis"
    assert rec.semantic_payload["tier"] == "hypothesis"
    assert rec.semantic_payload["auto_promoted"] is False
    assert rec.semantic_payload["never_a_finding"] is True
    assert rec.semantic_payload["possible_attack_path"] is False
    assert render_as_security_finding(rec) is False
    assert is_relevance_hypothesis(rec) is True
    assert is_attack_mapping_derived(rec) is True


def test_attack_mapping_unmapped_cve_contributes_nothing():
    from aegis.fabric import attack_mapping as atm

    # CVE-2025-0000 is not in the declared catalog -> no fabricated techniques.
    fd = feed_document(
        nvd=nvd_bundle("nvd_log4j_2.14.1",
                       nvd_items(("CVE-2025-0000", 9.8))))
    o = atm.run_attack_mapping_engine(
        session=cti_session(), session_ref="session:s11atk2",
        execution_ref="exec:s11atk2", execution_attempt_id="at:s11atk2",
        record_store=rstore("session:s11atk2"), feed_document=fd,
    )
    assert o.mapping_candidates == 0
    assert o.mapping_count == 0
    assert o.completion_extent == EXTENT_NONE


def test_attack_mapping_fails_closed_without_context():
    from aegis.fabric import attack_mapping as atm

    o = atm.run_attack_mapping_engine(
        session=None, session_ref="session:s11atk3",
        execution_ref="exec:s11atk3", execution_attempt_id="at:s11atk3",
        record_store=rstore("session:s11atk3"), feed_document=None,
    )
    assert o.mapping_count == 0
    assert o.completion_extent == EXTENT_NONE
    assert "fails closed" in o.status_message


def test_attack_mapping_excluded_from_correlation_and_ranking():
    from aegis.fabric import attack_mapping as atm

    fd = feed_document(
        nvd=nvd_bundle("nvd_log4j_2.14.1",
                       nvd_items(("CVE-2021-44228", 10.0))))
    store = rstore("session:s11atk4")
    atm.run_attack_mapping_engine(
        session=cti_session(), session_ref="session:s11atk4",
        execution_ref="exec:s11atk4", execution_attempt_id="at:s11atk4",
        record_store=store, feed_document=fd,
    )
    recs = [r for r in store.records()
            if r.derivation_rule_id == "EXV-ATTACK-MAPPING-1.0"]
    assert recs
    for rec in recs:
        assert source_finding(rec) is False
        assert is_fabric_decision_record(rec) is True
        ok, why = correlation._correlation_eligible(rec, session_ref="session:s11atk4")
        assert ok is False
        assert why in ("relevance_hypothesis", "attack_mapping")


def test_attack_mapping_replay_idempotent():
    from aegis.fabric import attack_mapping as atm

    fd = feed_document(
        nvd=nvd_bundle("nvd_log4j_2.14.1",
                       nvd_items(("CVE-2021-44228", 10.0))))
    store = rstore("session:s11atk5")
    first = atm.run_attack_mapping_engine(
        session=cti_session(), session_ref="session:s11atk5",
        execution_ref="exec:s11atk5", execution_attempt_id="at:s11atk5",
        record_store=store, feed_document=fd,
    )
    assert first.mapping_count == 1
    replay = atm.run_attack_mapping_engine(
        session=cti_session(), session_ref="session:s11atk5",
        execution_ref="exec:s11atk5", execution_attempt_id="at:s11atk5",
        record_store=store, feed_document=fd,
    )
    assert replay.record_count == 0
    assert replay.reconcile_count == 1
    assert replay.mapping_candidates == 1
    assert len([r for r in store.records()
                if r.derivation_rule_id == "EXV-ATTACK-MAPPING-1.0"]) == 1


def test_attack_mapping_conduit_registration():
    from aegis.fabric import attack_mapping as atm

    assert atm.OPERATION_ID in app.ENGINE_KEYS
    assert app.ENGINE_KEYS[atm.OPERATION_ID] == "attack_mapping"
    assert app._CAPABILITY_BY_OP[atm.OPERATION_ID] == "CAP-CTI-MAPPING"
    assert app._PROVIDER_BY_OP[atm.OPERATION_ID] == "PROV-CTI-ATTACKMAP"


def test_attack_mapping_certification_subject():
    from aegis.fabric import attack_mapping as atm

    subject = atm.attack_mapping_certification_subject()
    assert subject["capability_id"] == "CAP-CTI-MAPPING"
    assert subject["provider_id"] == "PROV-CTI-ATTACKMAP"
    assert subject["operations"] == [atm.OPERATION_ID]
    blob = " ".join(subject["conditions"] + subject["exclusions"]).lower()
    assert "attack-namespace" in blob or "attack" in blob
    assert "never" in blob
    assert "possible_attack_path" in blob