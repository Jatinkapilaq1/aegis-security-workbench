"""Runnable Phase-13 SECURITY DIGITAL TWIN demonstration (P13-01).

``python -m aegis.fabric.phase_13_demo`` drives CAP-EXV-TWIN (OP-EXV-TWIN) over the
EXISTING organization-memory infrastructure (CAP-EXV-OSM) through the REAL
conduit application path on throwaway per-org record stores, plus pinned-time
engine passes for the semantic story, and prints a plain-text transcript.
Local-only: the twin reads ONLY the durable org-memory store -- it never
launches a provider, never probes, scans, executes, or touches the network.

Live security model / security digital twin (roadmap ``06`` line 46; WAVE-4 §7
lines 188-190) first slice over the memory that P12 built. Tracks demonstrated:

- TRUTH CELLS (DT-005): per (canonical asset, question) truth state + value,
  derived ONLY from the WEAKEST source cell of the asset's LATEST change-ledger
  record; ``present``/``absent``/``unobserved`` are honest about what was
  TESTED, never synthesized (TRUTH-7).
- AUTHORITY ENVELOPE (P0-07 / TRUTH-8): the projection inherits the weakest
  source authority and NEVER exceeds ``derived``, never ``observed``.
- COVERAGE MAP (DT-006): per (canonical asset, question) answered / current /
  stale / never, materialized durably AND recomputable on read
  (derivation-on-read, DT-012).
- FRESHNESS FROM THE SOURCE EPOCH, never the computation instant: a projection
  computed TODAY over a months-old observation FROZES stale even though it was
  freshly derived this second. A ``current`` cell is a statement about a PAST
  observation, not a license for a new one.
- NEVER IMPLIES FRESH TESTING OR EXECUTION AUTHORIZATION (10 §1 TAX-A5): every
  twin record carries ``execution_authorization="none"`` and ``fresh_testing=False``,
  never renders as a security finding, never ranks, never re-correlates.
- INVALIDATION / SUPERSESSION (DT-011): a NEWER source round supersedes the old
  truth cell -- the old durable cell stays (append-only) and renders
  SUPERSEDED on read; if new memory arrives BEFORE the next projection pass the
  previous cell renders STALE until re-anchored.
- PROVENANCE CERTIFICATES (DT-013) + REBUILDABLE SOURCES (DT-011): every
  projection embeds version/freshness/provenance facts and carries
  ``source_ledger_digests`` binding it to its durable change-ledger sources;
  ``verify_derivation_sources`` / ``verify_twin_sources`` audit clean.
- TENANT/OWNERSHIP SCOPING (DT-008, P12-06 carry-forward): the engine FAILS
  CLOSED on any store that is not the caller's owner-scoped one, and
  ``twin_snapshot`` returns exactly ``None`` for a non-owner (404-no-oracle; a
  shared asset NAME never grants cross-org access).
- CLIENT-SAFE READ SURFACE (DT-009): ``twin_snapshot``/``twin_coverage`` expose
  ONLY the per-rule allow-list; internal keys, durable ids and source digests
  never reach a client.
- REPLAY idempotence (P12-05 discipline preserved): the SAME execution identity
  over the SAME durable sources reconciles 0 written with byte-identical
  digests; a re-derivation of a same durable id with changed semantics raises
  IntegrityConflictError (never silent).
- FAIL-CLOSED HONESTY: absent memory / absent declared context projects
  NOTHING (``EXTENT_NONE``); the twin cannot fabricate from an empty store.
"""

from __future__ import annotations

import tempfile
import types
from pathlib import Path

from aegis.fabric import asset_memory as memory
from aegis.fabric import capability_app as app
from aegis.fabric import phase_13_certification as p13cert
from aegis.fabric import security_twin as twin
from aegis.fabric.certification import (
    CERTIFICATION_CERTIFIED,
    CERTIFICATION_INVALIDATED,
    CertificationLedger,
)
from aegis.fabric.records import (
    CHANGE_LEDGER_DERIVATION_RULE_ID,
    TWIN_COVERAGE_DERIVATION_RULE_ID,
    TWIN_TRUTH_CELL_DERIVATION_RULE_ID,
    RecordStore,
    canonical_payload_digest,
    render_as_security_finding,
    source_finding,
)
from aegis.fabric.types import EXTENT_NONE

M = 1735689600  # 2026-01-01T00:00:00 UTC

Q = {"SQ-CCD-001": ("tls.version", "tls.enabled"),
     "SQ-VER-001": ("tls.version",)}


def observation(epoch, *, org="acme", name="Web-01", asset_type="host",
                tested=True, tested_cells=("tls.version", "tls.enabled"),
                cells=None, source_ref=None, source_session=None,
                source_authority=None, note=None):
    cells = cells if cells is not None else {"tls.version": "1.2",
                                             "tls.enabled": True}
    obs = {
        "org_id": org,
        "asset": {"type": asset_type, "name": name},
        "observed_at_epoch": epoch,
        "tested": tested,
    }
    if tested_cells is not None:
        obs["tested_cells"] = list(tested_cells)
    obs["cells"] = dict(cells)
    if source_ref is not None:
        obs["source_observation_ref"] = source_ref
    if source_session is not None:
        obs["source_session_ref"] = source_session
    if source_authority is not None:
        obs["source_authority"] = source_authority
    if note is not None:
        obs["note"] = note
    return obs


def truth_cells(store):
    return sorted(
        (r for r in store.records()
         if r.derivation_rule_id == TWIN_TRUTH_CELL_DERIVATION_RULE_ID),
        key=lambda r: r.semantic_payload["observed_at_epoch"],
    )


def coverage_records(store):
    return sorted(
        (r for r in store.records()
         if r.derivation_rule_id == TWIN_COVERAGE_DERIVATION_RULE_ID),
        key=lambda r: (r.semantic_payload["canonical_asset_key"],
                       r.semantic_payload["question_id"]),
    )


def _print_cell(r, *, extra="") -> None:
    p = r.semantic_payload
    cert = p["provenance_certificate"]
    print(f"  [TRUTH-CELL] {p['question_id']} state={p['truth_state']} "
          f"value={p['value']} tested={p['tested']}")
    print(f"      observed_at={p['observed_at_epoch']} "
          f"envelope={p['authority_envelope']} "
          f"projection_authority={p['projection_authority']} "
          f"never_finding={p['never_a_finding']} {extra}")
    print(f"      cert v{cert['version']} rule={cert['rule_id']} "
          f"sources={cert['source_count']} "
          f"exec_authorization={cert['execution_authorization']} "
          f"fresh_testing={cert['fresh_testing']} "
          f"expired={cert['expired']} stale={cert['stale']}")


def _print_sources(r) -> None:
    p = r.semantic_payload
    for source_id, digest in sorted(p["source_ledger_digests"].items()):
        print(f"      source={source_id[:36]}... "
              f"digest={digest[:12]}...")


def approved_demo_review() -> p13cert.P13IndependentReview:
    return p13cert.P13IndependentReview(
        reviewer_id="reviewer:fabric-phase13-demo",
        role="independent-assurance",
        verdict=p13cert.REVIEW_APPROVED,
        derived_from_artifacts=True,
    )


def main() -> int:
    print(__doc__)
    from tempfile import TemporaryDirectory
    with TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        org = "acme"
        session_ref = "session:phase13:osm"
        execution_ref = "exec:phase13:osm"
        execution_attempt_id = "at:phase13:osm"

        def memory_path(boundary: str, owner_=None):
            return tmp / "fabric" / \
                f"{memory.memory_session_ref(boundary, owner_).replace(':', '_')}.json"

        loader_observations: list = []

        def loader(sref):
            return types.SimpleNamespace(
                sid=sref, data={"org_id": org,
                                "observations": list(loader_observations)},
            )

        app._memory_store_path = memory_path                          # noqa: SLF001
        app._fabric_refs = lambda: (session_ref, execution_ref, execution_attempt_id)  # noqa: SLF001
        app._load_session_asset_memory_context = loader               # noqa: SLF001

        org_sid = memory.memory_session_ref(org)

        def current_store() -> RecordStore:
            return RecordStore(session_ref=org_sid, store_path=memory_path(org))

        def conduit(observations):
            """The REAL application path (OP-EXV-OSM via run_capability)."""
            loader_observations[:] = list(observations)
            return app.run_capability(memory.OPERATION_ID, "https://t.test")

        def twin_conduit():
            """The REAL application path (OP-EXV-TWIN via run_capability)."""
            tw_loader = lambda sref: types.SimpleNamespace(  # noqa: E731
                sid=sref, data={"org_id": org, "questions": Q},
            )
            app._load_session_security_twin_context = tw_loader     # noqa: SLF001
            return app.run_capability(twin.OPERATION_ID, "https://t.test")

        def run_memory(observations, *, now_epoch=M + 500, store=None,
                       mem_sid="session:phase13:osm:eng",
                       exec_ref="exec:phase13:osm:eng",
                       exec_attempt="at:phase13:osm:eng",
                       boundary=org):
            store = store or current_store()
            return memory.run_asset_memory_engine(
                session=None, session_ref=mem_sid,
                execution_ref=exec_ref, execution_attempt_id=exec_attempt,
                record_store=store, org_boundary=boundary,
                observations=observations, now_epoch=now_epoch,
            )

        def run_security_twin(*, now_epoch=M + 500, store=None, owner=None,
                              exec_ref="exec:phase13:twin",
                              exec_attempt="at:phase13:twin",
                              questions=Q, boundary=org):
            store = store or current_store()
            return twin.run_twin_projection(
                session=None, session_ref="session:phase13:twin",
                execution_ref=exec_ref, execution_attempt_id=exec_attempt,
                record_store=store, org_boundary=boundary,
                questions=questions, now_epoch=now_epoch, owner=owner,
            )

        print("\n--- OP-EXV-OSM seeds the durable org-memory store (P12 layer) ---")
        r = conduit([observation(M + 10, source_ref="obs:1",
                                 source_session="session:alpha"),
                     observation(M + 60, cells={"tls.version": "1.3",
                                                "tls.enabled": True},
                                 source_ref="obs:2",
                                 source_session="session:beta")])
        print(f"  terminal={r.terminal_state} engine_key={r.engine_key} "
              f"written={r.record_count} finding_count={r.finding_count}")
        ledgers = [rec for rec in current_store().records()
                   if rec.derivation_rule_id == CHANGE_LEDGER_DERIVATION_RULE_ID]
        print(f"  change-ledger records: {len(ledgers)} "
              f"(session:phase13:osm store)")

        print("\n--- OP-EXV-TWIN conduit: derives the twin ONLY from memory ---")
        tr = twin_conduit()
        print(f"  operation={tr.operation_id} capability={tr.capability_id} "
              f"provider={tr.provider_id}")
        print(f"  terminal={tr.terminal_state} extent={tr.completion_extent} "
              f"engine_key={tr.engine_key} written={tr.record_count} "
              f"clean={tr.clean}")
        print(f"  provider_started={tr.provider_started} "
              f"provider_interacted_with_target={tr.provider_interacted_with_target} "
              f"finding_count={tr.finding_count}")
        cells = truth_cells(current_store())
        coverage = coverage_records(current_store())
        print(f"  durable twin projections: {len(cells)} truth cells + "
              f"{len(coverage)} coverage entries "
              f"({TWIN_TRUTH_CELL_DERIVATION_RULE_ID} / "
              f"{TWIN_COVERAGE_DERIVATION_RULE_ID})")
        assert tr.record_count == 4 and tr.finding_count == 0
        assert tr.provider_started is False
        assert tr.provider_interacted_with_target is False
        assert len(cells) == 2 and len(coverage) == 2
        first = cells[0]
        # THE HONESTY PROPERTY: the conduit runs against the wall clock, which
        # is months after the January observation -> the projection FROZES the
        # stale envelope even though it was freshly derived THIS second. A
        # current statement would be a lie; a projected model is a statement
        # about a PAST observation, never fresh testing.
        print("\n  (conduit run uses the wall clock: the January observation is "
              "long past its")
        print("   freshness envelope, so the freshly-computed projection FROZES "
              "stale --")
        print("   a projection computed this second of an old observation is "
              "stale, honestly)")
        _print_cell(first, extra="(freshly computed, old source -> stale)")
        assert first.semantic_payload["stale"] is True
        assert first.semantic_payload["fresh_testing"] is False

        print("\n--- conduit replay: same execution identity reconciles 0 ---")
        tr2 = twin_conduit()
        digests = {rec.observation_id: canonical_payload_digest(rec)
                   for rec in current_store().records()}
        print(f"  replay written={tr2.record_count} "
              f"extent={tr2.completion_extent}")
        assert tr2.record_count == 0
        for rec in current_store().records():
            assert canonical_payload_digest(rec) == digests[rec.observation_id]
        print(f"  replay preserves the FIRST-captured derivation byte-identical "
              f"({len(digests)} durable records; "
              f"integrity_conflicts={len(current_store().integrity_conflicts())})")
        assert twin.verify_twin_sources(current_store()) == ()

        # ------------------------------------------------------------------
        # Pinned-time semantic story on a SEPARATE throwaway store so the
        # wall-clock honesty demo and the pinned-time demo do not collide.
        # ------------------------------------------------------------------
        store = RecordStore(session_ref=memory.memory_session_ref("acme2"),
                            store_path=memory_path("acme2"))
        print("\n--- pinned-time pass: fresh cells over the newest memory round ---")
        run_memory([observation(M + 10, source_ref="obs:1", org="acme2"),
                    observation(M + 60, cells={"tls.version": "1.3",
                                               "tls.enabled": True},
                                source_ref="obs:2", org="acme2")],
                   now_epoch=M + 500, store=store, mem_sid="m2", boundary="acme2")
        out = run_security_twin(now_epoch=M + 500, store=store, boundary="acme2")
        print(f"  extent={out.completion_extent} cells_written="
              f"{out.truth_cells_written} coverage_written={out.coverage_written} "
              f"assets_projected={out.assets_projected}")
        assert out.completion_extent != EXTENT_NONE
        assert out.truth_cells_written == 2 and out.coverage_written == 2
        for rec in truth_cells(store):
            _print_cell(rec)
        ccd = [rec for rec in truth_cells(store)
               if rec.semantic_payload["question_id"] == "SQ-CCD-001"]
        newest = max(ccd, key=lambda r: r.semantic_payload["observed_at_epoch"])
        assert newest.semantic_payload["truth_state"] == "present"
        assert newest.semantic_payload["value"]["tls.version"] == "1.3"
        assert twin.twin_cell_status(store, newest, now_epoch=M + 500) == "current"
        print(f"  newest cell status: {twin.twin_cell_status(store, newest, now_epoch=M + 500)} "
              f"(reads the LATEST source round only)")

        # authority envelope: weakest source, never observed
        for rec in truth_cells(store):
            p = rec.semantic_payload
            assert p["authority_envelope"] != "observed"
            assert p["projection_authority"] != "observed"
        print("  authority envelope: weakest source, projection_authority "
              "never above 'derived' and never 'observed'")

        print("\n--- coverage map (DT-006): current over the pinned-time pass ---")
        entries = twin.twin_coverage(store, org_boundary="acme2", questions=Q,
                                     now_epoch=M + 500)
        for e in entries:
            print(f"  [COVERAGE] {e['question_id']} state={e['state']} "
                  f"answered={e['answered']} cells={e['truth_cell_count']} "
                  f"cell_status={e['cell_status']}")
        assert {e["state"] for e in entries} == {"current"}
        assert all(e["execution_authorization"] == "none"
                   and e["fresh_testing"] is False for e in entries)

        print("\n--- provenance (DT-013/DT-011): rebuildable from sources ---")
        for rec in truth_cells(store) + coverage_records(store):
            _print_sources(rec)
        assert twin.verify_twin_sources(store) == ()
        assert memory.verify_derivation_sources(store) == ()
        print(f"  verify_twin_sources={twin.verify_twin_sources(store)} "
              f"(clean)")

        print("\n--- newer source round SUPERSEDES the old cell (DT-011) ---")
        run_memory([observation(M + 120, cells={"tls.version": "1.4",
                                                "tls.enabled": True},
                                source_ref="obs:3", org="acme2")],
                   now_epoch=M + 500, store=store, mem_sid="m2", boundary="acme2")
        out2 = run_security_twin(now_epoch=M + 500, store=store, boundary="acme2",
                                 exec_ref="exec:phase13:twin2",
                                 exec_attempt="at:phase13:twin2")
        print(f"  superseded_cells={out2.superseded_cells} "
              f"cells_written={out2.truth_cells_written}")
        old = ccd[0]
        newest2 = max(
            [rec for rec in truth_cells(store)
             if rec.semantic_payload["question_id"] == "SQ-CCD-001"],
            key=lambda r: r.semantic_payload["observed_at_epoch"])
        status_old = twin.twin_cell_status(store, old, now_epoch=M + 500)
        status_new = twin.twin_cell_status(store, newest2, now_epoch=M + 500)
        print(f"  old cell (observed M+60): {status_old} (still durable, "
              "append-only)")
        print(f"  newest cell (observed M+120): {status_new} (value "
              f"{newest2.semantic_payload['value']['tls.version']})")
        assert status_old == "superseded" and status_new == "current"
        assert newest2.semantic_payload["value"]["tls.version"] == "1.4"

        print("\n--- fresh computation of a STALE source is stale ---")
        late = M + 40 * 86400
        out3 = run_security_twin(now_epoch=late, store=store, boundary="acme2",
                                 exec_ref="exec:phase13:twin3",
                                 exec_attempt="at:phase13:twin3")
        stale_cell = next(
            rec for rec in truth_cells(store)
            if rec.semantic_payload["question_id"] == "SQ-CCD-001"
            and rec.semantic_payload["stale"]
        )
        print(f"  computed now={late} over the M+120 source: "
              f"stale={stale_cell.semantic_payload['stale']} "
              f"expired={stale_cell.semantic_payload['expired']}")
        print(f"  coverage now: "
              f"{next(e['state'] for e in twin.twin_coverage(store, org_boundary='acme2', questions=Q, now_epoch=late) if e['question_id'] == 'SQ-CCD-001')}")
        assert stale_cell.semantic_payload["stale"] is True
        assert stale_cell.semantic_payload["fresh_testing"] is False
        assert out3.truth_cells_written >= 2

        print("\n--- every twin record denies execution/testing (10 ss1 TAX-A5) ---")
        for rec in truth_cells(store) + coverage_records(store):
            assert rec.authorization_refs == ()
            assert rec.semantic_payload["execution_authorization"] == "none"
            assert rec.semantic_payload["fresh_testing"] is False
            assert rec.semantic_payload["never_a_finding"] is True
            assert render_as_security_finding(rec) is False
            assert source_finding(rec) is False
        print("  all truth cells + coverage entries: execution_authorization="
              "'none', fresh_testing=False, never_a_finding=True, "
              "not a finding, not a source finding")

        print("\n--- client-safe surface (DT-009) + tenant gate (DT-008) ---")
        snap = twin.twin_snapshot(store, org_boundary="acme2")
        print(f"  twin_snapshot(acme2, owner): {len(snap)} client-safe "
              "projections")
        first_projection = snap[0]
        for secret in ("canonical_asset_key", "source_observation_id",
                       "source_ledger_digests", "memory_evaluated_at_epoch"):
            assert secret not in first_projection
        assert "provenance_certificate" in first_projection
        print(f"  projection keys: {sorted(first_projection)[:6]}... "
              "(internal ids + digests withheld)")
        assert twin.twin_snapshot(store, org_boundary="acme2",
                                  principal="bob") is None
        assert twin.twin_snapshot(store, org_boundary="othercorp") is None
        print("  twin_snapshot(acme2, principal='bob') -> None "
              "(404-no-oracle); twin_snapshot(othercorp) -> None")

        alice = RecordStore(
            session_ref=memory.memory_session_ref("acme2", "alice"),
            store_path=memory_path("acme2", "alice"))
        denied = run_security_twin(store=alice, owner=None, boundary="acme2")
        print(f"  anonymous pass against alice's store: "
              f"{denied.completion_extent}, written={denied.record_count}")
        print(f"  status: {denied.status_message}")
        assert denied.completion_extent == EXTENT_NONE
        assert "DENIES" in denied.status_message
        assert alice.records() == ()

        print("\n--- FAIL-CLOSED: a twin over EMPTY memory fabricates nothing ---")
        empty = RecordStore(session_ref=memory.memory_session_ref("acme3"),
                            store_path=memory_path("acme3"))
        out_empty = run_security_twin(store=empty, boundary="acme3")
        print(f"  extent={out_empty.completion_extent} "
              f"cells_written={out_empty.truth_cells_written} "
              f"status={out_empty.status_message}")
        assert out_empty.completion_extent == EXTENT_NONE
        assert out_empty.truth_cells_written == 0
        assert empty.records() == ()

        print("\n--- ESTATE-WIDE twin roll-up (P13-02, DT-012 derivation-on-read) ---")
        estate = twin.twin_estate(
            store, org_boundary="acme2", questions=Q, now_epoch=M + 500)
        print(f"  assets_projected={estate['assets_projected']} "
              f"assets_covered={estate['assets_covered']}")
        print(f"  coverage_buckets={estate['coverage_buckets']} "
              f"cell_status_buckets={estate['cell_status_buckets']}")
        print(f"  weakest_projection_authority="
              f"{estate['weakest_projection_authority']} "
              f"execution_authorization={estate['execution_authorization']}")
        assert estate["assets_projected"] >= 1
        assert estate["coverage_buckets"]["current"] >= 1
        assert estate["execution_authorization"] == "none"
        assert estate["fresh_testing"] is False
        assert estate["weakest_projection_authority"] != "observed"
        for secret in ("canonical_asset_key", "session_ref",
                       "source_observation_id", "source_ledger_digests"):
            assert secret not in estate
            for asset_row in estate["assets"]:
                assert secret not in asset_row
        print("  estate exposes NO internal keys/digests (client-safe, DT-009)")
        asset_row = next(
            a for a in estate["assets"]
            if a["canonical_asset_name"] == "web-01")
        print(f"  web-01: cells={asset_row['cells']} questions_projected="
              f"{asset_row['questions_projected']}")

        dossier = twin.twin_estate_asset(
            store, org_boundary="acme2", canonical_asset_name="web-01",
            questions=Q, now_epoch=M + 500)
        print(f"  dossier web-01: cells_total={dossier['cells_total']} "
              f"cells={dossier['cells']}")
        print(f"  dossier weakest_authority="
              f"{dossier['weakest_projection_authority']} "
              f"execution_authorization={dossier['execution_authorization']}")
        assert dossier["cells_total"] == len(truth_cells(store))
        assert dossier["cells"]["current"] >= 1
        assert dossier["execution_authorization"] == "none"
        assert all("canonical_asset_key" not in c
                   for c in dossier["twin_cells"])
        assert twin.twin_estate(
            store, org_boundary="acme2", principal="bob") is None
        assert twin.twin_estate_asset(
            store, org_boundary="acme2", canonical_asset_name="web-01",
            principal="bob") is None
        print("  twin_estate / twin_estate_asset -> None for a non-owner "
              "(DT-008 404-no-oracle)")

        print("\n--- estate RE-READS FRESHNESS at read time, writes nothing ---")
        durable_before = len(store.records())
        late2 = M + 120 * 86400
        estate_late = twin.twin_estate(
            store, org_boundary="acme2", questions=Q, now_epoch=late2)
        print(f"  now={late2}: coverage_buckets={estate_late['coverage_buckets']}"
              f" (stale from SOURCE epoch, not the M+500 capture)")
        print(f"  durable records unchanged: {durable_before} -> "
              f"{len(store.records())}")
        assert estate_late["coverage_buckets"]["stale"] >= 1
        assert len(store.records()) == durable_before
        assert store.integrity_conflicts() == ()
        print("  estate derivation-on-read: recomputed at the READ instant, "
              "zero durable growth, store intact")

        print("\n--- ADMIN EXPORT (audit) - the fourth DT-012 surface (P13-03) ---")
        out_audit = twin.twin_audit_export(
            store, org_boundary="acme2", questions=Q, now_epoch=M + 500)
        print(f"  rows_total={out_audit['rows_total']} "
              f"by_kind={out_audit['by_record_kind']}")
        print(f"  live_cell_status_buckets="
              f"{out_audit['live_cell_status_buckets']}")
        print(f"  verification: sources_clean="
              f"{out_audit['verification']['sources_clean']} "
              f"violations={out_audit['verification']['violations']}")
        assert out_audit["rows_total"] == 12
        assert out_audit["verification"]["sources_clean"] is True
        assert out_audit["verification"]["violations"] == ()
        assert out_audit["execution_authorization"] == "none"
        assert out_audit["fresh_testing"] is False
        truth_audit = [r for r in out_audit["rows"]
                       if r["record_kind"] == "truth_cell"]
        sample = truth_audit[0]
        print(f"  [audit row] {sample['record_rule_id']} v"
              f"{sample['rule_version']} {sample['canonical_asset_name']} "
              f"{sample['question_id']} observed={sample['observed_at_epoch']} "
              f"live={sample['live_cell_status']} "
              f"sources={sample['rebuild_evidence']['source_count']}")
        for secret in ("canonical_asset_key", "session_ref",
                       "source_observation_id", "observation_id"):
            assert secret not in sample
        assert len(sample["rebuild_evidence"]["source_ledger_digests"]) >= 1
        print("  audit rows: client-safe public projection + source DIGEST "
              "evidence only (no internal ids/refs)")
        assert twin.twin_audit_export(
            store, org_boundary="acme2", principal="bob") is None
        print("  twin_audit_export -> None for a non-owner (DT-008 "
              "404-no-oracle)")

        print("\n--- CERTIFICATION GATE (P13-05) - DEMONSTRATION-ONLY, temp ledger ---")
        demonstrated = {
            row.evidence_key: p13cert.P13DemonstratedEvidence(
                verified=True,
                artifact="tests/test_fabric_phase_13_security_digital_twin.py "
                        "+ estate + audit + certification",
                claim=f"{row.slice_id}: {row.requirement}")
            for row in p13cert.canonical_matrix()
        }
        assessment = p13cert.P13Assessment(
            implementation_revision=p13cert.current_revision() or "demo-revision",
            implementer="fabric-engine",
            phase13_passed=62,
            phase13_skipped=0,
            phase13_failed=0,
            full_suite_passed=3009,
            full_suite_skipped=18,
            full_suite_failed=0,
            demo_exit=0,
            demonstrated=demonstrated,
            twin_closure={
                "truth_cells_never_raw": True,
                "read_time_freshness_derivation_on_read": True,
            },
        )
        validation = p13cert.validate_phase_13_assessment(assessment)
        print(f"  canonical validation: outcome={validation.outcome} "
              f"covered={sorted(validation.covered_rows)}")
        assert validation.valid
        assert {r.slice_id for r in p13cert.canonical_matrix()} == {
            "P13-01", "P13-02", "P13-03", "P13-05"}
        demo_dir = Path(tempfile.mkdtemp(prefix="phase13-cert-demo-"))
        demo_registry = p13cert.Phase13CertificationRegistry(
            _store_path=demo_dir / "phase_13_certifications.json")
        demo_ledger = CertificationLedger(
            _store_path=demo_dir / "certifications.json")
        # MISSING review/sign-off blocks issuance: nothing is written.
        for name, check in (
            ("rejected review", lambda: p13cert.issue_phase_13_certification(
                demo_registry, demo_ledger, cert_id="CERT-TWIN-DEMO-1",
                assessment=assessment,
                review=p13cert.P13IndependentReview(
                    reviewer_id="reviewer:fabric-phase13-demo",
                    role="independent-assurance", verdict=p13cert.REVIEW_REJECTED,
                    derived_from_artifacts=True),
                operator="op:synthetic-phase13-demo")),
            ("blank operator", lambda: p13cert.issue_phase_13_certification(
                demo_registry, demo_ledger, cert_id="CERT-TWIN-DEMO-2",
                assessment=assessment, review=approved_demo_review(), operator="")),
        ):
            try:
                check()
            except p13cert.CertificationGateError:
                print(f"  missing {name}: gate FAILS CLOSED (nothing written)")
            else:
                raise AssertionError(f"missing {name} must block issuance")
        assert demo_registry.contains("CERT-TWIN-DEMO-1") is False
        assert demo_registry.contains("CERT-TWIN-DEMO-2") is False
        record = p13cert.issue_phase_13_certification(
            demo_registry, demo_ledger, cert_id="CERT-TWIN-DEMO-1",
            assessment=assessment, review=approved_demo_review(),
            operator="op:synthetic-phase13-demo", reviewer_scope="OP-EXV-TWIN")
        entry = demo_registry.get("CERT-TWIN-DEMO-1")
        assert record.status == CERTIFICATION_CERTIFIED
        print(f"  CERT-TWIN-DEMO-1 issued -- DEMONSTRATION-ONLY (fixture reviewer/"
              f"operator) into a TEMPORARY ledger")
        print(f"  revision={entry.implementation_revision} evidence="
              f"{entry.evidence_bundle_digest[:12]}... reviewer="
              f"{entry.reviewer_id} operator={entry.operator} "
              f"scope={entry.scoped_operations[0]}")
        print("  revalidating under the issued evidence bundle -> "
              f"{p13cert.revalidate_phase_13_certification(
                  record,
                  evidence_bundle_digest=entry.evidence_bundle_digest)} "
              "(same twin source + same evidence = still CERTIFIED)")
        print("  revalidating under a CHANGED evidence bundle -> "
              f"{p13cert.revalidate_phase_13_certification(
                  record, evidence_bundle_digest='changed-evidence')} "
              "(FX-028: changed evidence invalidates the binding)")
        # the demonstration cert never reaches a SEPARATE production-path pair: it stays
        # in the TEMPORARY ledger only; production twin certification remains PENDING.
        prod_registry, prod_ledger = p13cert.phase_13_certification_pair(
            base_dir=Path(tmp) / "prod")
        assert prod_registry.contains("CERT-TWIN-DEMO-1") is False
        try:
            prod_ledger.get("CERT-TWIN-DEMO-1")
        except Exception:
            pass  # absent from the production ledger, as required
        else:
            raise AssertionError("demo cert must not reach the production ledger")
        print("  PRODUCTION certification of the twin layer stays PENDING: "
              "no CERT issued; requires a genuinely INDEPENDENT review + an "
              "accountable OPERATOR sign-off, issued through the production "
              "registry/ledger.")

        print("\nSynthetic phase-13 demonstration complete. CAP-EXV-TWIN "
              "materializes the security")
        print("digital twin's first slice over the P12 organization-memory "
              "layer: per (canonical asset,")
        print("question) TRUTH CELLS + COVERAGE derived ONLY from the WEAKEST "
              "source cell of the asset's")
        print("LATEST change-ledger record (authority never above 'derived', "
              "never 'observed'), each carrying a")
        print("provenance certificate (DT-013) + source_ledger_digests "
              "binding it to its durable sources")
        print("(DT-011, rebuildable + auditable). Freshness is measured from "
              "the SOURCE epoch, never the")
        print("computation instant: a projection computed today of an old "
              "observation is honestly STALE.")
        print("A newer source round supersedes the old cell (append-only, "
              "read-time invalidation); a replay")
        print("reconciles byte-identical; tenant/ownership scoping fails "
              "closed and twin_snapshot returns")
        print("the void for non-owners; the client surface exposes only the "
              "public allow-list. Every twin")
        print("record denies execution authorization and fresh testing: a "
              "projected model NEVER implies a")
        print("fresh probe, a license, or a real change -- it is a statement "
              "about PAST observations only.")
        print("Zero provider launch, zero egress, zero execution.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())