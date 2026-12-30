"""Runnable Phase-12 ORGANIZATION SECURITY MEMORY demonstration.

``python -m aegis.fabric.phase_12_demo`` drives CAP-EXV-OSM (OP-EXV-OSM) through the
REAL conduit application path over throwaway per-org record stores, then prints a
plain-text transcript. Local-only: the engine consumes DECLARED memory
observations -- it never launches a provider, never probes, scans, executes, or
touches the network.

Tracks demonstrated:
- CANONICAL ASSET IDENTITY + ORGANIZATION/SCOPE BOUNDARY (P12-02, DT-001): one
  immutable identity anchor per asset, keyed by
  ``canonical_asset_key = f(org boundary, type, canonical name)``; a same-named
  asset under a different org is a DISTINCT identity that is never joined, and a
  cross-org declaration inside one run fails closed (skipped, P0-06).
- CHANGE/DRIFT LEDGER (P12-03, DT-003): per-cell UNCHANGED / MODIFIED /
  INTRODUCED / REMOVED / UNOBSERVED deltas over source lineage (the deriving
  session/observation refs + HOW they were joined -- T2 -- plus the durable prior
  memory record id) with EXPLICIT observed-at epochs on both sides; later rounds
  CHAIN from the prior record id, never clobber.
- ABSENCE DISCIPLINE (the adversary check at the center of the slice): REMOVED
  ONLY when the round is explicitly ``tested`` AND the cell is in ``tested_cells``
  AND the cell is absent from the observed cells. Missing or untested data --
  a gap round, a cell not re-tested -- is UNOBSERVED and NEVER becomes REMOVED /
  remediation evidence (no synthesis path, TRUTH-7).
- REPLAY idempotence under the SAME execution identity: 0 written, everything
  reconciled, byte-identical payloads. A LATER observation is a distinct durable
  record that chains from the prior -- never an IntegrityConflictError.
- DELAYED REPLAY discipline: an identical historical observation re-submitted
  AFTER newer state arrived recomputes against its TRUE historical epoch (the
  drift prior is epoch-bounded) and reconciles to the original durable record --
  no new change, no ledger growth, and NO ROLLBACK of the latest state (a
  replayed old round can never resurrect a cell the newer state removed).
- T2 CROSS-SESSION CORRELATION JOIN PROJECTION (P12-01, 09 ss2 T2, DT-011): a
  durable EXV-T2-JOIN-1.0 derived EDGE between two source sessions over the SAME
  canonical asset identity under the SAME org boundary, referencing BOTH session
  ids + observation refs + explicit observed-at epochs and stating HOW they were
  joined. The projection ships a freshness envelope (expired -> stale, never
  current), inherits the WEAKEST source authority, and NEVER turns collection
  COVERAGE_GAP into remediation: RETIRED requires an explicit TESTED absence on
  the LATER side; the join itself never claims remediation evidence.
- RESTART RECOVERY: a fresh process re-opening the SAME per-org durable store
  rebuilds prior state, and later observations chain off the reloaded prior.
- FINDING DISCIPLINE (P0-07, DT-011): every memory record is a materialized-DERIVED
  projection (authority never above ``derived``, never ``observed``, weakest source
  wins) that NEVER renders as a security finding, NEVER ranks, NEVER re-correlates
  (explicit ``organization_memory_identity`` / ``organization_memory_change_ledger``
  / ``organization_memory_t2_join`` / ``organization_memory_finding_lineage``
  exclusion reasons).
- FINDING LINEAGE ACROSS SESSIONS (P12-04, DT-004 / SQ-VER-001..010 / SQ-REM-012):
  one EXV-FINDING-LINEAGE-1.0 record per (canonical asset, condition) per TESTED
  round in that round's tested scope; a condition persists with states
  current -> retested -> remediated -> regressed, each referencing the PROVING
  session id + observation ref + durable ledger observation id, chaining through
  time (``prior_lineage_id``, accumulated ``lineage_sessions``) and carrying the
  running WEAKEST authority -- a recurrence NEVER inflates confidence (cap
  ``derived``, never ``observed``, never auto-promoted). An UNTESTED / coverage-gap
  round emits NO record and NEVER implies resolution (REMEDIATED ONLY from an
  explicit TESTED absence, TRUTH-7); the freshness envelope is FROZEN at derivation
  (expired -> stale, never current; a replay can never resurrect it).
- DERIVATION-ONLY FEED & PERSISTENCE INVARIANT (P12-05, DT-011 / P0-07 / XDOM-014 /
  RISK-014): every change-ledger / T2-join / finding-lineage record carries
  ``source_ledger_digests`` (durable ids + canonical digests of its SOURCE
  change-ledger entries), is rebuildable from those sources
  (``verify_derivation_sources`` clean) and never materializes a raw session copy
  (authority never above ``derived``, never ``observed``). A replay of the SAME
  durable sources preserves the FIRST-captured evaluation time (byte-identical
  payloads; a fresh rebuild is equivalence-equal under capture-time masking); a
  re-derivation of the SAME durable id with CHANGED semantic inputs raises
  IntegrityConflictError -- NEVER silently accepted. Out-of-order ingestion of a
  NEW EARLIER round (a backfill, e.g. the tested-absence echo at M+150) is
  SUPPORTED: it derives its OWN distinct revision while previously-established
  lineage records whose chain it re-baselines are PRESERVED (frozen at first
  derivation, never rewritten) -- no partial writes, ``integrity_conflicts()``
  empty, sources still verify clean. ``remediation_conditions``
  names exactly the conditions an explicit TESTED retest proved absent
  (``remediation_grounded``), always grounded in a PREVIOUSLY-ESTABLISHED finding;
  the bare absence of a generic unestablished cell is never remediation.
- FAIL-CLOSED HONESTY: an empty/absent memory context yields zero records + an
  explicit status (organization and scope must come from the trusted application
  context -- a shared store path alone does not authorize cross-session access).
- TENANT/OWNERSHIP SCOPING + REDACTION + RETENTION (P12-06, DT-008/009/010,
  RISK-014/XDOM-014): the org-memory store is OWNER-SCOPED at BOTH read and write --
  anonymous memory keeps the legacy ``session:orgmem:<org>`` ref; a keyed identity
  resolves to ``session:orgmem:<org>:<owner>``, the engine FAILS CLOSED unless handed
  that owner's store (never another owner's or the shared one), and
  ``owner_memory_snapshot`` returns exactly ``None`` for anyone who cannot address
  their own twin (404-no-oracle; a shared asset NAME never grants cross-org access).
  Every declared observation is deterministically REDACTED before derivation
  (secret-like cell keys/values + secret-shaped note text -> ``***``), so no raw
  credential ever enters a twin record or its projection; the client-safe read
  projection never exposes internal fabric fields. ``MemoryRetentionPolicy`` +
  ``evict_expired_memory`` evict expired change-ledger evidence together with its
  transitive citing closure (joins + lineage + later ledgers) so the twin holds no
  orphan data and retained lineage can never expose removed source content; identity
  anchors are NEVER evicted and the eviction survives fresh-process restart recovery.
- CERTIFICATION GATE (P12-07, doc 07 §2/§4/§5): the subject DECLARATION stays separate
  from issued certification; a CERT record exists ONLY after canonical validation of the
  demonstrated-conformance assessment (P12-01..07 matrix coverage bound to the ACTUAL
  TESTED CODE revision — last commit touching the phase-12 implementation/tests, not bare
  HEAD — + suite/demo results) + an APPROVED independent review (not
  the implementer, re-derived from artifacts) + operator sign-off. Every issued record
  is bound to the evidence bundle digest + the module source (CONTENT-based), so a
  changed implementation or changed evidence INVALIDATES it (FX-028) while a
  documentation-only tracker commit never does. The CERT issued here (CERT-OSM-7FABRIC)
  uses FIXTURE reviewer/sign-off artifacts; it is DEMONSTRATION-ONLY and PRODUCTION
  certification remains PENDING. Phase closure documents that retention MAY remove
  NEWER dependent records (the citing closure) while retained identity anchors carry no
  content the retention policy requires deleting (``identity_anchors_retention_clean``).
"""

from __future__ import annotations

import types
from dataclasses import replace
from pathlib import Path

from aegis.fabric import asset_memory as memory
from aegis.fabric import capability_app as app
from aegis.fabric import correlation
from aegis.fabric import phase_12_certification as p12cert
from aegis.fabric.certification import (
    CERTIFICATION_CERTIFIED,
    CERTIFICATION_INVALIDATED,
    CertificationLedger,
)
from aegis.fabric.records import (
    ASSET_IDENTITY_DERIVATION_RULE_ID,
    CHANGE_LEDGER_DERIVATION_RULE_ID,
    FINDING_LINEAGE_DERIVATION_RULE_ID,
    T2_JOIN_DERIVATION_RULE_ID,
    IntegrityConflictError,
    RecordStore,
    canonical_payload_digest,
    is_asset_identity_derived,
    is_change_ledger_derived,
    is_finding_lineage_derived,
    is_t2_join_derived,
    is_fabric_decision_record,
    persistence_equivalence_digest,
    reconcile_derived_record,
    render_as_security_finding,
    source_finding,
)

M = 1735689600  # 2026-01-01T00:00:00 UTC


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


def identity_records(store):
    return [r for r in store.records() if is_asset_identity_derived(r)]


def ledger_records(store):
    return sorted(
        (r for r in store.records() if is_change_ledger_derived(r)),
        key=lambda r: r.semantic_payload["observed_at_epoch"],
    )


def join_records(store):
    return sorted(
        (r for r in store.records() if is_t2_join_derived(r)),
        key=lambda r: r.semantic_payload["source_lineage"][
            "later_observed_at_epoch"],
    )


def lineage_records(store, *, canonical_asset_name=None):
    return sorted(
        (r for r in store.records()
         if is_finding_lineage_derived(r)
         and (canonical_asset_name is None
              or r.semantic_payload["canonical_asset_name"]
              == canonical_asset_name)),
        key=lambda r: (r.semantic_payload["observed_at_epoch"],
                       r.semantic_payload["condition"]),
    )


def _print_identity(r) -> None:
    p = r.semantic_payload
    print(f"  [IDENTITY] {p['asset_type']}/{p['canonical_asset_name']} "
          f"boundary={p['org_boundary']} key={p['canonical_asset_key']}")
    print(f"      first_observed={p['first_observed_in_memory_at_epoch']} "
          f"authority={p['projection_authority']} never_finding={p['never_a_finding']}")
    print(f"      id={r.observation_id[:24]}... rule={r.derivation_rule_id}")


def _print_ledger(r) -> None:
    p = r.semantic_payload
    kinds = ", ".join(sorted({d["kind"] for d in p["deltas"]}))
    print(f"  [LEDGER] observed_at={p['observed_at_epoch']} tested={p['tested']} "
          f"authority={p['projection_authority']} deltas=[{kinds}]")
    prior = p["source_lineage"]["prior_observation_id"]
    print(f"      prior={str(prior)[:36] if prior else None} "
          f"joined_by={p['source_lineage']['join_basis']} "
          f"src={p['source_lineage']['current_source_observation_ref']}")
    for d in p["deltas"]:
        detail = ""
        if d["kind"] == "MODIFIED":
            detail = f"{d['before']!r} -> {d['after']!r}"
        elif d["kind"] == "INTRODUCED":
            detail = repr(d["after"])
        elif d["kind"] == "REMOVED":
            detail = f"(was {d['before']!r})"
        print(f"      {d['kind']:<10} {d['cell']} {detail} observed={d['observed']}")
    print(f"      cells_state={p['cells_state']} "
          f"remediation_evidence={p['remediation_evidence']}")


def _print_join(r) -> None:
    p = r.semantic_payload
    lineage = p["source_lineage"]
    print(f"  [T2-JOIN] canonical_key={p['canonical_asset_key']}")
    print(f"      {lineage['earlier_source_session_ref']}@"
          f"{lineage['earlier_observed_at_epoch']} -> "
          f"{lineage['later_source_session_ref']}@"
          f"{lineage['later_observed_at_epoch']} "
          f"({lineage['temporal_reasoning']['ordering']}, "
          f"delta={lineage['temporal_reasoning']['observed_delta_epochs']}s)")
    print(f"      authority={p['projection_authority']} "
          f"expired={p['expired']} stale={p['stale']}")
    print(f"      id={r.observation_id[:24]}... rule={r.derivation_rule_id}")


def _print_lineage(r) -> None:
    p = r.semantic_payload
    print(f"  [LINEAGE] asset={p['canonical_asset_name']} "
          f"condition={p['condition']} state={p['state']} "
          f"recurring={p['recurring']}")
    print(f"      proving={p['proving_session_ref']}@"
          f"{p['proving_observation_ref']} (ledger_id="
          f"{str(p['proving_observation_id'])[:36]}...)")
    print(f"      prior={str(p['prior_lineage_id'])[:36] if p['prior_lineage_id'] else None} "
          f"prior_state={p['prior_state']} sessions={p['lineage_sessions']}")
    print(f"      authority={p['projection_authority']} sources={p['source_authorities']} "
          f"coverage=[{p['coverage_from_epoch']},{p['coverage_to_epoch']}]")
    print(f"      ttl={p['ttl_epochs']}s evaluated_at={p['memory_evaluated_at_epoch']} "
          f"expired={p['expired']} stale={p['stale']}")
    print(f"      id={r.observation_id[:24]}... rule={r.derivation_rule_id}")


def store_digests(store: RecordStore) -> dict:
    return {r.observation_id: canonical_payload_digest(r)
            for r in store.records()}


def main() -> int:
    print(__doc__)
    from tempfile import TemporaryDirectory
    with TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        org = "acme"
        session_ref = "session:phase12:osm"
        execution_ref = "exec:phase12:osm"
        execution_attempt_id = "at:phase12:osm"

        def memory_path(boundary: str, owner_=None):
            return tmp / "fabric" / \
                f"{memory.memory_session_ref(boundary, owner_).replace(':', '_')}.json"

        loader_observations: list = []

        def loader(sref):
            return types.SimpleNamespace(
                sid=sref,
                data={"org_id": org,
                      "observations": list(loader_observations)},
            )

        app._memory_store_path = memory_path                          # noqa: SLF001
        app._fabric_refs = lambda: (session_ref, execution_ref, execution_attempt_id)  # noqa: SLF001
        app._load_session_asset_memory_context = loader               # noqa: SLF001

        org_sid = memory.memory_session_ref(org)

        def current_store() -> RecordStore:
            # the conduit reopens the durable per-org store on every run
            return RecordStore(session_ref=org_sid, store_path=memory_path(org))

        def conduit(observations):
            """The REAL application path (OP-EXV-OSM via run_capability)."""
            loader_observations[:] = list(observations)
            return app.run_capability(memory.OPERATION_ID, "https://t.test")

        def engine(observations, *,
                   finding_lineage_ttl_epochs=memory.FINDING_LINEAGE_TTL_DEFAULT_EPOCHS):
            """Engine re-run under the SAME execution identity: reconciles at
            0 written and returns the engine-level outcome detail (identity/
            ledger wrote/reconcile, remediation_evidence, skipped rounds)."""
            loader_observations[:] = list(observations)
            return memory.run_asset_memory_engine(
                session=loader(None), session_ref=session_ref,
                execution_ref=execution_ref,
                execution_attempt_id=execution_attempt_id,
                record_store=current_store(), org_boundary=org,
                observations=list(observations), now_epoch=M + 500,
                finding_lineage_ttl_epochs=finding_lineage_ttl_epochs,
            )

        print("\n--- OP-EXV-OSM conduit: canonical identity anchored once (P12-02) ---")
        r = conduit([observation(M + 10, source_ref="obs:1",
                                 source_session="session:alpha")])
        print(f"  terminal={r.terminal_state} extent={r.completion_extent} "
              f"engine_key={r.engine_key} written={r.record_count} "
              f"finding_count={r.finding_count} clean={r.clean}")
        o = engine([observation(M + 10, source_ref="obs:1",
                                source_session="session:alpha")])
        ids = identity_records(current_store())
        print(f"  replay-reconciled written={o.record_count} "
              f"identity_reconciled={o.identity_reconciled} "
              f"ledger_reconciled={o.ledger_reconciled}")
        print(f"  durable identity anchors on disk: {len(ids)} "
              f"({ASSET_IDENTITY_DERIVATION_RULE_ID})")
        _print_identity(ids[0])
        assert len(ids) == 1 and o.record_count == 0
        assert r.record_count == 4 and r.finding_count == 0  # identity + ledger + 2 finding lineage

        print("\n--- first observation introduces cells with T2 lineage (P12-03) ---")
        led = ledger_records(current_store())
        print(f"  ledger records: {len(led)} ({CHANGE_LEDGER_DERIVATION_RULE_ID})")
        _print_ledger(led[0])
        assert len(led) == 1
        assert led[0].semantic_payload["source_lineage"]["join_basis"] == \
            memory.JOIN_BASIS_T2
        assert led[0].semantic_payload["source_lineage"]["prior_observation_id"] is None

        print("\n--- later test: MODIFIED chains from the prior durable record ---")
        r = conduit([observation(M + 60, cells={"tls.version": "1.3",
                                                "tls.enabled": True},
                                source_ref="obs:2", source_session="session:beta")])
        led = ledger_records(current_store())
        _print_ledger(led[1])
        assert r.record_count == 4 and len(led) == 2   # ledger + T2 join + 2 finding lineage
        print("  (this run also materialized the first T2 cross-session join "
              "edge over alpha/beta)")
        assert led[1].semantic_payload["source_lineage"]["prior_observation_id"] \
            == led[0].observation_id
        assert led[1].semantic_payload["source_lineage"]["prior_observed_at_epoch"] \
            == M + 10

        print("\n--- replay (same execution identity, same context): byte-identical ---")
        before = store_digests(current_store())
        o = engine([observation(M + 10, source_ref="obs:1",
                                source_session="session:alpha")]
                   + [observation(M + 60, cells={"tls.version": "1.3",
                                                 "tls.enabled": True},
                                  source_ref="obs:2",
                                  source_session="session:beta")])
        after = store_digests(current_store())
        print(f"  replay written={o.record_count} "
              f"identity_reconciled={o.identity_reconciled} "
              f"ledger_reconciled={o.ledger_reconciled}")
        assert o.record_count == 0 and after == before
        print(f"  byte-identical payloads preserved: {len(before)} records; "
              f"integrity_conflicts={len(current_store().integrity_conflicts())}")

        print("\n--- untested gap round: UNOBSERVED, never REMOVED, memory kept ---")
        o = engine([observation(M + 110, tested=False, tested_cells=(),
                                cells={}, source_ref="obs:gap")])
        led = ledger_records(current_store())
        _print_ledger(led[2])
        assert {d["kind"] for d in led[2].semantic_payload["deltas"]} == {"UNOBSERVED"}
        assert led[2].semantic_payload["cells_state"] == {"tls.version": "1.3",
                                                          "tls.enabled": True}
        assert led[2].semantic_payload["remediation_evidence"] is False
        assert o.remediation_evidence is False

        print("\n--- EXPLICIT TESTED absence: REMOVED + bounded remediation evidence ---")
        o = engine([observation(M + 130, tested_cells=("tls.version", "tls.enabled"),
                                cells={"tls.enabled": True}, source_ref="obs:gone")])
        led = ledger_records(current_store())
        _print_ledger(led[3])
        removed = [d for d in led[3].semantic_payload["deltas"]
                   if d["kind"] == "REMOVED"]
        assert len(removed) == 1 and removed[0]["cell"] == "tls.version"
        assert led[3].semantic_payload["remediation_evidence"] is True
        assert led[3].semantic_payload["no_remediation_inference_from_absence"] is True
        print(f"  remediation_evidence={o.remediation_evidence} "
              f"(bounded: tested absence only, no deletion implied)")

        print("\n--- DELAYED replay of the ORIGINAL obs:1 after REMOVED: not a new change ---")
        # obs:1 (M+10) is replayed only AFTER obs:gone (M+130) already removed
        # tls.version from the known state. It must reconcile to the ORIGINAL
        # durable record -- no new change merely because the current prior
        # advanced -- and it must NOT roll back the latest state.
        before = store_digests(current_store())
        latest_before = ledger_records(current_store())[-1]
        o = engine([observation(M + 10, source_ref="obs:1",
                                source_session="session:alpha")])
        after = store_digests(current_store())
        latest_after = ledger_records(current_store())[-1]
        print(f"  delayed replay written={o.record_count} "
              f"identity_reconciled={o.identity_reconciled} "
              f"ledger_reconciled={o.ledger_reconciled}")
        assert o.record_count == 0 and o.ledger_reconciled == 1
        assert after == before                          # NO ledger growth
        assert latest_after.observation_id == latest_before.observation_id
        print("  no growth: 0 written, reconciled to the original obs:1 record; "
              "store byte-identical")
        print("  latest state unchanged: cells_state="
              f"{latest_after.semantic_payload['cells_state']} "
              "(tls.version stays REMOVED -- the replayed old round cannot "
              "resurrect it)")

        print("\n--- cross-org declaration fails closed (never joined, P0-06) ---")
        o = engine([
            observation(M + 140, org=org, source_ref="obs:mine"),
            observation(M + 150, org="othercorp", source_ref="obs:foreign"),
        ])
        print(f"  skipped_observations={o.skipped_observations} written={o.record_count} "
              f"(foreign round dropped; othercorp identity stays distinct)")
        assert o.skipped_observations == 1 and o.record_count == 3  # mine ledger + 2 mine lineage
        assert all(p["org_boundary"] == org
                   for p in (r.semantic_payload for r in current_store().records()))

        print("\n--- restart recovery: fresh process re-opens the SAME org store ---")
        boot2 = RecordStore(session_ref=org_sid, store_path=memory_path(org))
        print(f"  boot2 loaded pre-existing durable records: {boot2.record_count()}")
        o_rt = memory.run_asset_memory_engine(
            session=None, session_ref=session_ref, execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id, record_store=boot2,
            org_boundary=org,
            observations=[
                observation(M + 170, cells={"tls.version": "1.4",
                                            "tls.enabled": True},
                            source_ref="obs:post_restart"),
            ], now_epoch=M + 500,
        )
        led = ledger_records(boot2)
        _print_ledger(led[-1])
        assert o_rt.record_count == 3 and len(led) == 6  # post_restart ledger + 2 lineage
        assert led[-1].semantic_payload["source_lineage"]["prior_observation_id"] \
            == led[-2].observation_id
        assert boot2.integrity_conflicts() == ()

        print("\n--- T2 cross-session correlation join projection (P12-01, 09 ss2) ---")
        # The alpha/beta sessions each hold a durable change-ledger edge over the
        # SAME canonical asset identity under the SAME org boundary: after the
        # ledger pass the engine materializes ONE derived EXV-T2-JOIN-1.0 record
        # per (asset, session pair) that references BOTH source sessions'
        # observation refs + explicit epochs and states how they were joined.
        joins = join_records(current_store())
        _print_join(joins[0])
        j = joins[0].semantic_payload
        lineage = j["source_lineage"]
        print(f"  earlier={lineage['earlier_source_session_ref']} "
              f"later={lineage['later_source_session_ref']} "
              f"join_basis=T2 (same canonical identity + same org boundary)")
        print(f"  join_cells={ {c['cell']: c['status'] for c in j['cells']} } "
              f"remediation_evidence={j['remediation_evidence']} "
              f"no_remediation_inference_from_absence="
              f"{j['no_remediation_inference_from_absence']}")
        print(f"  envelope coverage=[{j['coverage_from_epoch']},"
              f"{j['coverage_to_epoch']}] ttl={j['ttl_epochs']}s "
              f"memory_evaluated_at={j['memory_evaluated_at_epoch']} "
              f"expired={j['expired']} stale={j['stale']}")
        assert joins[0].derivation_rule_id == T2_JOIN_DERIVATION_RULE_ID
        assert lineage["earlier_source_session_ref"] == "session:alpha"
        assert lineage["later_source_session_ref"] == "session:beta"
        assert lineage["earlier_observed_at_epoch"] == M + 10
        assert lineage["later_observed_at_epoch"] == M + 60
        assert j["projection_authority"] != "observed"
        # this edge was derived by the LIVE conduit (wall-clock evaluation instant)
        # against a Jan-2026 coverage window: it is far outside the default 30-day
        # ttl -> EXPIRED -> STALE, and a stale projection is NEVER current (DT-011,
        # 09 ss2 rule 3). The envelope, not the raw record, decides currency.
        assert j["expired"] is True and j["stale"] is True
        print("  (coverage window is older than the 30-day ttl at the LIVE run -> "
              "expired -> stale -> never current)")
        # replay under the SAME execution identity re-derives the SAME edge over
        # the SAME ledger pair -> reconciles, and the stale flag stays frozen at
        # derivation (a replay can never resurrect the envelope)
        o = engine([
            observation(M + 10, source_ref="obs:1",
                        source_session="session:alpha"),
            observation(M + 60, cells={"tls.version": "1.3",
                                       "tls.enabled": True},
                        source_ref="obs:2", source_session="session:beta")])
        print(f"  join replay: written={o.record_count} "
              f"ledger_reconciled={o.ledger_reconciled} "
              f"t2_join_reconciled={o.t2_join_reconciled} "
              f"(stale envelope NOT resurrected by replay)")
        assert o.record_count == 0 and o.t2_join_reconciled == 1
        assert join_records(current_store())[0].semantic_payload["stale"] is True

        print("\n--- join absence discipline: COVERAGE_GAP vs RETIRED ---")
        # an UNTESTED session keeps the cell as COVERAGE_GAP -- the join NEVER
        # infers remediation from a missing/untested observation. These edges are
        # derived by engine() at the controlled evaluation instant (M+500), so
        # their envelopes are FRESH -- the counter-example to the stale edge above.
        o = engine([observation(M + 140, source_ref="obs:gamma", tested=False,
                                tested_cells=(), cells={},
                                source_session="session:gamma")])
        gap_join = [rr for rr in join_records(current_store())
                    if rr.semantic_payload["source_lineage"].get(
                        "later_source_session_ref") == "session:gamma"
                    and rr.semantic_payload["source_lineage"].get(
                        "earlier_source_session_ref") == "session:beta"][0]
        statuses = {c["cell"]: c["status"]
                    for c in gap_join.semantic_payload["cells"]}
        print(f"  untested gamma (written={o.record_count} "
              f"t2_join_written={o.t2_join_written}): "
              f"join cells={statuses} expired={gap_join.semantic_payload['expired']}")
        assert statuses.get("tls.version") == memory.JOIN_CELL_COVERAGE_GAP
        assert gap_join.semantic_payload["remediation_evidence"] is False
        assert gap_join.semantic_payload["expired"] is False
        # an EXPLICIT TESTED absence on the LATER side -> RETIRED (and even then
        # the join itself makes NO remediation claim -- that belongs only to the
        # change ledger). obs:echo at M+150 is a BACKFILLED EARLIER round: it is
        # ingested AFTER Web-02's state machine and Web-01's M+170 REGRESSED
        # lineage were already persisted. It derives its OWN distinct revision
        # (chain: alpha M+10/current -> beta M+60/retested -> obs:gone
        # M+130/remediated -> echo M+150/remediated -> post_restart
        # M+170/regressed), while the established M+170 records whose chain it
        # re-baselines are PRESERVED -- never rewritten, never silently replaced
        # (P12-05 backfill support).
        regression_digests_before = {
            r.observation_id: canonical_payload_digest(r)
            for r in lineage_records(current_store(),
                                     canonical_asset_name="web-01")
            if r.semantic_payload["state"] == memory.CONDITION_STATE_REGRESSED
        }
        assert regression_digests_before, \
            "the backfill must re-baseline an already-derived REGRESSED record"
        o = engine([observation(M + 150, source_ref="obs:echo",
                                tested_cells=("tls.version", "tls.enabled"),
                                cells={}, source_session="session:echo")])
        retired_join = [rr for rr in join_records(current_store())
                        if rr.semantic_payload["source_lineage"].get(
                            "later_source_session_ref") == "session:echo"
                        and rr.semantic_payload["source_lineage"].get(
                            "earlier_source_session_ref") == "session:beta"][0]
        statuses = {c["cell"]: c["status"]
                    for c in retired_join.semantic_payload["cells"]}
        print(f"  tested-absence echo BACKFILL (written={o.record_count} "
              f"t2_join_written={o.t2_join_written} "
              f"finding_lineage_written={o.finding_lineage_written}): "
              f"join cells={statuses} expired={retired_join.semantic_payload['expired']}")
        assert statuses == {"tls.version": memory.JOIN_CELL_RETIRED,
                            "tls.enabled": memory.JOIN_CELL_RETIRED}
        assert retired_join.semantic_payload["remediation_evidence"] is False
        assert retired_join.semantic_payload["expired"] is False
        # the backfill is SUPPORTED: no IntegrityConflictError, no partial
        # writes - the established REGRESSED records are byte-identical
        for rid, digest in regression_digests_before.items():
            record = current_store().get(rid)
            assert record is not None and canonical_payload_digest(
                record
            ) == digest, f"established lineage record {rid} was rewritten by a backfill"
        assert len(current_store().integrity_conflicts()) == 0
        assert list(memory.verify_derivation_sources(current_store())) == []
        echo_lineage = [
            r for r in lineage_records(current_store(),
                                       canonical_asset_name="web-01")
            if r.semantic_payload["proving_observation_ref"] == "obs:echo"
        ]
        assert len(echo_lineage) == 2 and all(
            r.semantic_payload["state"] == memory.CONDITION_STATE_REMEDIATED
            for r in echo_lineage
        )
        print(f"  backfill accepted: echo derived {len(echo_lineage)} NEW distinct "
              f"REMEDIATED lineage revisions; pre-existing REGRESSED records "
              f"byte-identical; integrity_conflicts()==0; sources verify clean")
        print(f"  durable T2 joins on disk: {len(join_records(current_store()))} "
              f"({T2_JOIN_DERIVATION_RULE_ID})")

        print("\n--- finding lineage across sessions (P12-04, DT-004): state machine ---")
        # Web-02: conditions patch.level + services persist ACROSS sessions with
        # states current -> retested -> (untested gap: NO record) -> remediated
        # (explicit TESTED absence) -> (untested gap: NO record) -> regressed;
        # every record cites its PROVING session + observation ref + the durable
        # ledger observation id it proved from, and chains through time.
        sessions = [
            observation(M + 210, name="Web-02",
                        cells={"patch.level": "1", "services": "web"},
                        tested_cells=("patch.level", "services"),
                        source_ref="obs:l1", source_session="session:se-l1"),
            observation(M + 260, name="Web-02",
                        cells={"patch.level": "1", "services": "web"},
                        tested_cells=("patch.level", "services"),
                        source_ref="obs:l2", source_session="session:se-l2"),
        ]
        o = engine(sessions[:1])
        print(f"  proving round (se-l1, written={o.record_count} "
              f"finding_lineage_written={o.finding_lineage_written}): "
              f"CURRENT for both conditions")
        o = engine(sessions[:2])
        print(f"  proving round (se-l2, written={o.record_count} "
              f"finding_lineage_written={o.finding_lineage_written}): "
              f"RETESTED for both conditions")
        o = engine([observation(M + 320, name="Web-02", tested=False,
                                tested_cells=(), cells={}, source_ref="obs:gap",
                                source_session="session:se-l3")])
        print(f"  UNTESTED gap round (se-l3): written={o.record_count} "
              f"finding_lineage_written={o.finding_lineage_written} "
              f"(emits NO lineage record -- coverage gap is never resolution)")
        o = engine([observation(M + 380, name="Web-02",
                                cells={"services": "web"},
                                tested_cells=("patch.level", "services"),
                                source_ref="obs:l4",
                                source_session="session:se-l4")])
        print(f"  EXPLICIT TESTED absence of patch.level (se-l4): "
              f"written={o.record_count} "
              f"finding_lineage_written={o.finding_lineage_written}: "
              f"patch.level REMEDIATED, services RETESTED")
        o = engine([observation(M + 440, name="Web-02", tested=False,
                                tested_cells=(), cells={}, source_ref="obs:gap2",
                                source_session="session:se-l5")])
        print(f"  UNTESTED after remediation (se-l5): written={o.record_count} "
              f"finding_lineage_written={o.finding_lineage_written} -- the "
              f"remediation STANDS, no record appended")
        o = engine([observation(M + 460, name="Web-02",
                                cells={"patch.level": "1", "services": "web"},
                                tested_cells=("patch.level", "services"),
                                source_ref="obs:l6",
                                source_session="session:se-l6")])
        print(f"  patch.level resurfaces (se-l6): written={o.record_count} "
              f"finding_lineage_written={o.finding_lineage_written}: "
              f"patch.level REGRESSED, services RETESTED")
        w02 = lineage_records(current_store(), canonical_asset_name="web-02")
        assert len(w02) == 8
        states: dict[str, list] = {}
        for r in w02:
            states.setdefault(r.semantic_payload["condition"], []).append(
                r.semantic_payload["state"])
        assert states["patch.level"] == [memory.CONDITION_STATE_CURRENT,
                                         memory.CONDITION_STATE_RETESTED,
                                         memory.CONDITION_STATE_REMEDIATED,
                                         memory.CONDITION_STATE_REGRESSED]
        assert states["services"] == [memory.CONDITION_STATE_CURRENT] + \
            [memory.CONDITION_STATE_RETESTED] * 3
        with_proving = [r for r in w02
                        if r.semantic_payload["condition"] == "patch.level"]
        assert [x["proving_session_ref"] for x in
                (r.semantic_payload for r in with_proving)] == \
            ["session:se-l1", "session:se-l2", "session:se-l4",
             "session:se-l6"]
        ledger_ids = {r.observation_id for r in ledger_records(current_store())}
        for r in w02:
            assert r.semantic_payload["proving_observation_id"] in ledger_ids
            assert r.semantic_payload["projection_authority"] != "observed"
            assert r.semantic_payload["never_a_finding"] is True
        chain = sorted(
            (r for r in with_proving),
            key=lambda r: r.semantic_payload["observed_at_epoch"],
        )
        for index, rec in enumerate(chain):
            assert rec.semantic_payload["prior_lineage_id"] == (
                chain[index - 1].observation_id if index else None)
        for r in with_proving:
            _print_lineage(r)
        print(f"  durable finding lineage on disk (Web-02): {len(w02)} "
              f"({FINDING_LINEAGE_DERIVATION_RULE_ID}); proving observation "
              f"ids reference the durable ledger, chains intact")

        print("\n--- lineage freshness envelope FROZEN at derivation ---")
        # Web-01's EARLIEST lineage records were derived by the LIVE conduit at
        # wall-clock against a Jan-2026 coverage window -> EXPIRED -> STALE at
        # FIRST derivation; an engine replay (same execution identity) reconciles
        # them and can NEVER resurrect the stale envelope.
        w01 = lineage_records(current_store(), canonical_asset_name="web-01")
        stale = w01[0]
        assert stale.semantic_payload["expired"] is True
        assert stale.semantic_payload["stale"] is True
        _print_lineage(stale)
        digests_before = {r.observation_id: canonical_payload_digest(r)
                          for r in current_store().records()}
        o = engine(sessions[:2])   # Web-02 replay (and Web-01 recompute) under
                                   # the SAME execution identity
        assert o.record_count == 0
        assert o.finding_lineage_reconciled == \
            len(lineage_records(current_store(),
                                canonical_asset_name="web-02"))
        # Web-02 rounds only recompute Web-02's lineage (the web-01 recompute
        # above covered the LIVE-derived stale envelope it owns)
        for rec in current_store().records():
            assert canonical_payload_digest(rec) == digests_before[rec.observation_id]
        after_replay = lineage_records(current_store(),
                                       canonical_asset_name="web-01")[0]
        assert after_replay.semantic_payload["stale"] is True
        assert after_replay.observation_id == stale.observation_id
        print(f"  replay written={o.record_count} "
              f"finding_lineage_reconciled={o.finding_lineage_reconciled}: the "
              f"stale envelope is byte-identical + NOT resurrected (stale is the "
              f"read-side maturity of a live-tenor envelope, not a bug to fix by "
              f"replay). The Web-02 record above is its fresh-envelope "
              f"counter-example (evaluated at the controlled M+500 instant).")
        print("  (an EXPIRED envelope renders the projection STALE -> never "
              "current, but a NEWER derivation gets its own FRESH envelope)")

        print("\n--- P12-05 derivation-only feed: sources audited end-to-end ---")
        # every change-ledger / T2-join / finding-lineage record references the
        # durable ids + canonical digests of the SOURCE change-ledger entries it
        # was derived from; the read-only whole-store audit is clean.
        for rec in current_store().records():
            refs = rec.semantic_payload.get("source_ledger_digests") or {}
            for src_id, digest in refs.items():
                src = current_store().get(src_id)
                assert src is not None
                assert digest == canonical_payload_digest(src)
        audit = memory.verify_derivation_sources(current_store())
        assert audit == ()
        print(f"  verify_derivation_sources: clean (violations={audit}); all "
              f"{sum(bool(r.semantic_payload.get('source_ledger_digests'))
                     for r in current_store().records())} derived records carry "
              f"source_ledger_digests matching their durable source ledgers")

        print("\n--- P12-05 captured evaluation time: FROZEN, never rewritten ---")
        # a replay reconciles byte-identical; a FRESH rebuild of the SAME durable
        # sources at a LATER instant is reconciliation-EQUIVALENT (capture-time
        # fields are masked into the equality) yet still carries the NEW instant.
        before = store_digests(current_store())
        o = engine(sessions[:2])
        assert o.record_count == 0
        assert store_digests(current_store()) == before
        rem = [r for r in lineage_records(current_store(),
                                          canonical_asset_name="web-02")
               if r.semantic_payload["condition"] == "patch.level"
               and r.semantic_payload["state"] == memory.CONDITION_STATE_REMEDIATED][0]
        print(f"  replay written=0: digests byte-identical; the REMEDIATED "
              f"patch.level record keeps memory_evaluated_at_epoch="
              f"{rem.semantic_payload['memory_evaluated_at_epoch']} (first "
              f"derivation, never rewritten)")
        rebuilt = memory.compute_finding_lineage(
            store=current_store(),
            canonical_key=memory.canonical_asset_key(org_boundary="acme",
                                                     asset_type="host",
                                                     asset_name="Web-02"),
            org_boundary="acme", asset_type="host", asset_name="Web-02",
            canonical_asset_name="web-02", evaluated_at_epoch=M + 999,
            ttl_epochs=memory.FINDING_LINEAGE_TTL_DEFAULT_EPOCHS,
        )
        decision = next(
            d for d in rebuilt
            if d.condition == "patch.level"
            and d.state == memory.CONDITION_STATE_REMEDIATED
        )
        fresh = memory.build_finding_lineage_record(
            decision=decision, record_store_session_ref=org_sid,
            execution_ref=execution_ref, execution_attempt_id=execution_attempt_id,
            provider_id=memory.PROVIDER_ID, adapter_id=memory.ADAPTER_ID,
            provider_version=memory.PROVIDER_VERSION,
            adapter_version=memory.ADAPTER_VERSION,
            normalizer_schema_version="1.0.0",
        )
        assert fresh.observation_id == rem.observation_id
        assert persistence_equivalence_digest(fresh) == \
            persistence_equivalence_digest(rem)
        assert canonical_payload_digest(fresh) != canonical_payload_digest(rem)
        assert fresh.semantic_payload["memory_evaluated_at_epoch"] == M + 999
        assert rem.semantic_payload["memory_evaluated_at_epoch"] == M + 500
        print("  FRESH rebuild @ M+999: same durable id, equivalence digest "
              "(masking capture time) MATCHES; raw canonical digest DIFFERS only "
              "in the new capture instant -- the durable record keeps the FIRST "
              "and the rebuild proves the semantic content never changed")

        print("\n--- P12-05 changed semantics under the SAME durable id: conflict ---")
        led = ledger_records(current_store())
        latest = led[-1]
        original_state = dict(latest.semantic_payload["cells_state"])
        forged = replace(
            latest,
            semantic_payload={**latest.semantic_payload,
                              "cells_state": {**original_state,
                                              "tls.version": "9.9"}},
        )
        try:
            reconcile_derived_record(current_store(), forged)
        except IntegrityConflictError:
            pass
        else:
            raise AssertionError("same-id semantic rewrite must conflict")
        assert current_store().get(
            latest.observation_id).semantic_payload["cells_state"] == original_state
        print(f"  a re-derivation of the SAME durable id with a tampered cell "
              f"raised IntegrityConflictError; the durable record is UNTOUCHED "
              f"(never a silent last-write-wins overwrite)")

        print("\n--- P12-05 remediation grounded in ESTABLISHED findings only ---")
        l4_led = [r for r in ledger_records(current_store())
                  if r.semantic_payload["source_lineage"][
                      "current_source_observation_ref"] == "obs:l4"][0]
        assert l4_led.semantic_payload["remediation_conditions"] == ["patch.level"]
        assert l4_led.semantic_payload["remediation_grounded"] is True
        print(f"  obs:l4 proved patch.level absent after obs:l1/l2 ESTABLISHED it "
              f"-> remediation_conditions={l4_led.semantic_payload['remediation_conditions']} "
              f"remediation_grounded={l4_led.semantic_payload['remediation_grounded']}")
        o = engine([observation(M + 500, name="Web-02",
                                cells={"services": "web"},
                                tested_cells=("kernel.version", "services"),
                                source_ref="obs:nv",
                                source_session="session:se-nv")])
        assert o.remediation_evidence is False
        tail = ledger_records(current_store())[-1]
        assert tail.semantic_payload["remediation_conditions"] == []
        assert tail.semantic_payload["remediation_grounded"] is False
        assert not [r for r in lineage_records(current_store(),
                                               canonical_asset_name="web-02")
                    if r.semantic_payload["condition"] == "kernel.version"]
        print("  obs:nv tests kernel.version ABSENT but it was NEVER established "
              "-> UNOBSERVED: no REMOVED, remediation_conditions=[], no lineage "
              "record (grounding, never mere absence)")
        audit = memory.verify_derivation_sources(current_store())
        assert audit == ()
        print(f"  final whole-store audit re-runs clean (violations={audit})")

        print("\n--- downstream: memory is a fabric decision but NEVER a finding ---")
        all_records = current_store().records()
        total = len(all_records)
        print(f"  records: {total} "
              f"identities={len(identity_records(current_store()))} "
              f"ledger={len(ledger_records(current_store()))} "
              f"joins={len(join_records(current_store()))} "
              f"finding_lineage={len(lineage_records(current_store()))} "
              f"fabric_decisions={sum(is_fabric_decision_record(r2) for r2 in all_records)} "
              f"security_findings={sum(render_as_security_finding(r2) for r2 in all_records)} "
              f"source_findings={sum(source_finding(r2) for r2 in all_records)}")
        ok, reason = correlation._correlation_eligible(                   # noqa: SLF001
            all_records[0], org_sid,
        )
        print(f"  memory excluded from correlation: eligible={ok} reason='{reason}'")
        assert all(render_as_security_finding(r2) is False for r2 in all_records)
        assert all(source_finding(r2) is False for r2 in all_records)

        print("\n--- fail-closed: no trusted memory context -> nothing invented ---")
        app._load_session_asset_memory_context = lambda sref: types.SimpleNamespace(  # noqa: SLF001
            sid=session_ref, data={},
        )
        r = app.run_capability(memory.OPERATION_ID, "https://t.test")
        print(f"  extent={r.completion_extent} written={r.record_count} "
              f"finding_count={r.finding_count} clean={r.clean}")
        print(f"  status: {r.status_message}")

        print("\n--- P12-06 owner scoping: distinct twins per keyed identity ---")
        owner_refs = {}
        owner_stores = {}
        for owner, tls, enabled in (("alice", "1.3", True), ("bob", "1.2", False)):
            oref = memory.memory_session_ref(org, owner)
            ostore = RecordStore(session_ref=oref, store_path=tmp / "fabric" /
                                 f"{oref.replace(':', '_')}.json")
            owner_refs[owner] = oref
            owner_stores[owner] = ostore
            out = memory.run_asset_memory_engine(
                session=loader(None), session_ref=session_ref,
                execution_ref=execution_ref, execution_attempt_id=execution_attempt_id,
                record_store=ostore, org_boundary=org,
                observations=[observation(M + 10, source_ref=f"obs:{owner}",
                                          cells={"tls.version": tls,
                                                 "tls.enabled": enabled})],
                now_epoch=M + 50, owner=owner,
            )
            assert out.owner_identity == owner and out.record_count >= 1
        alice_store, bob_store = owner_stores["alice"], owner_stores["bob"]
        assert owner_refs["alice"] != owner_refs["bob"]
        print(f"  both owners observed the SAME canonical asset (Web-01) but each "
              f"wrote their OWN store: {owner_refs['alice']} != {owner_refs['bob']}")
        assert memory.owner_memory_snapshot(
            alice_store, org_boundary=org, principal="alice") is not None
        for principal, store in (("bob", alice_store), ("alice", bob_store),
                                 ("alice", alice_store)):
            if principal == "alice" and store is alice_store:
                continue
            assert memory.owner_memory_snapshot(
                store, org_boundary=org, principal=principal) is None, \
                "a non-owner must see the VOID (no cross-owner oracle)"
        assert memory.owner_memory_snapshot(
            alice_store, org_boundary="bizcorp", principal="alice") is None
        print("  read gate is 404-no-oracle: bob sees None on alice's twin, "
              "alice sees None on bob's, and a different org sees None -- a "
              "shared asset name never grants access")
        denied = memory.run_asset_memory_engine(
            session=loader(None), session_ref=session_ref,
            execution_ref=execution_ref, execution_attempt_id=execution_attempt_id,
            record_store=alice_store, org_boundary=org,
            observations=[observation(M + 30)], now_epoch=M + 50, owner="bob",
        )
        assert denied.record_count == 0 and "DENIES" in denied.status_message
        print(f"  write gate fails closed: bob issuing into alice's store wrote 0 "
              f"({denied.status_message}) -- alice's record_count still "
              f"{alice_store.record_count()}")

        print("\n--- P12-06 redaction: the twin never stores a raw credential ---")
        secret_out = memory.run_asset_memory_engine(
            session=loader(None), session_ref=session_ref,
            execution_ref=execution_ref, execution_attempt_id=execution_attempt_id,
            record_store=alice_store, org_boundary=org,
            observations=[observation(M + 70, source_ref="obs:alice-secret",
                                      tested_cells=("tls.version", "api_key"),
                                      cells={"tls.version": "1.3",
                                             "api_key": "sk-corp-secret-abcdef0123456789"},
                                      note="token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0."
                                           "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c")],
            now_epoch=M + 100, owner="alice",
        )
        assert secret_out.ledger_written == 1
        secret_blob = "".join(str(r.semantic_payload)
                              for r in alice_store.records())
        assert "sk-corp-secret" not in secret_blob
        assert "eyJhbGciOiJIUzI1NiJ9" not in secret_blob
        ledger = [r for r in alice_store.records()
                  if r.semantic_payload.get("source_lineage", {}).get(
                      "current_source_observation_ref") == "obs:alice-secret"][0]
        assert ledger.semantic_payload["cells_state"]["api_key"] == \
            memory.MEMORY_REDACTION_MASK
        assert ledger.semantic_payload["note"] == memory.MEMORY_REDACTION_MASK
        projections = memory.owner_memory_snapshot(
            alice_store, org_boundary=org, principal="alice")
        assert memory.MEMORY_REDACTION_MASK in str(projections)
        print(f"  api_key + secret-shaped note masked to "
              f"{memory.MEMORY_REDACTION_MASK} in the durable ledger; the client "
              f"projection is client-safe (no session/execution/source refs, no "
              f"provider ids, no digests)")

        print("\n--- P12-06 retention: canonical policy cascade survives restart ---")
        holly_ref = memory.memory_session_ref(org, "holly")
        holly_store = RecordStore(session_ref=holly_ref, store_path=tmp / "fabric" /
                                  f"{holly_ref.replace(':', '_')}.json")
        old_round = M - 400 * 86400
        recent_round = M - 10 * 86400
        memory.run_asset_memory_engine(
            session=loader(None), session_ref=session_ref,
            execution_ref=execution_ref, execution_attempt_id=execution_attempt_id,
            record_store=holly_store, org_boundary=org,
            observations=[observation(old_round, source_ref="obs:holly-old")],
            now_epoch=M, owner="holly",
        )
        memory.run_asset_memory_engine(
            session=loader(None), session_ref=session_ref,
            execution_ref=execution_ref, execution_attempt_id=execution_attempt_id,
            record_store=holly_store, org_boundary=org,
            observations=[observation(
                recent_round, source_ref="obs:holly-new",
                tested_cells=("tls.version",),
                cells={"os": "linux"})],
            now_epoch=M, owner="holly",
        )
        holly_before = list(holly_store.records())
        old_ledger_id = next(
            r.observation_id for r in holly_before
            if r.semantic_payload.get("observed_at_epoch") == old_round)
        anchors_before = {r.observation_id for r in holly_before
                          if is_asset_identity_derived(r)}
        holly_report = memory.identity_anchors_retention_clean(
            holly_store, now_epoch=M, policy=memory.MemoryRetentionPolicy(),
        )
        assert holly_report["clean"]
        assert holly_report["newer_dependent_records_removed"], holly_report
        evicted = memory.evict_expired_memory(
            holly_store, now_epoch=M, policy=memory.MemoryRetentionPolicy(),
        )
        assert old_ledger_id in evicted
        assert anchors_before <= {r.observation_id for r in holly_store.records()}
        assert memory.verify_derivation_sources(holly_store) == ()
        restarted = RecordStore(session_ref=holly_ref, store_path=tmp / "fabric" /
                                f"{holly_ref.replace(':', '_')}.json")
        assert restarted.get(old_ledger_id) is None
        assert memory.verify_derivation_sources(restarted) == ()
        print(f"  canonical 365-day policy evicted {len(evicted)} expired "
              f"evidence record(s) (the 400-day-old ledger + its citing closure); "
              f"identity anchors kept ({len(anchors_before)}), sources verify "
              f"clean, and a fresh-process reopen confirms the eviction is durable")

        print("\n--- P12-07 certification gate: declaration separate from issuance ---")
        gate_rev = p12cert.current_revision()
        gate_assessment = p12cert.P12Assessment(
            implementation_revision=gate_rev,
            implementer="phase-12-fabric",
            phase12_passed=57, phase12_skipped=0, phase12_failed=0,
            full_suite_passed=2936, full_suite_skipped=18, full_suite_failed=0,
            demo_exit=0,
            demonstrated={
                row.evidence_key: p12cert.P12DemonstratedEvidence(
                    verified=True,
                    artifact="tests/test_fabric_phase_12_organization_security_memory.py",
                    claim=row.requirement)
                for row in p12cert.canonical_matrix()
            },
            retention_closure={
                "newer_dependent_records_removed": True,
                "identity_anchors_clean": True,
                "note": "retention evicts expired change-ledger evidence WITH its "
                        "transitive citing closure (a NEWER ledger chaining an expired "
                        "prior goes with it, so retained lineage never exposes removed "
                        "source content); identity anchors are NEVER evicted and carry "
                        "no observed_at_epoch / evicted-ledger references "
                        "(identity_anchors_retention_clean clean)",
            },
        )
        gate_validation = p12cert.validate_phase_12_assessment(gate_assessment)
        print(f"  assessment bound to implementation revision: "
              f"{gate_rev or '(none - uncommitted)'}")
        print("  (TESTED CODE revision = last commit touching the phase-12 "
              "implementation/tests, NOT bare HEAD: the tracker commit that records this "
              "certification does not move it, and uncommitted edits are identified by "
              "the content binding, not the revision label)")
        print(f"  canonical validation of the P12-01..07 matrix: "
              f"{gate_validation.outcome} rows={','.join(gate_validation.covered_rows)}")
        assert gate_validation.valid
        gate_review = p12cert.P12IndependentReview(
            reviewer_id="independent-assurance-reviewer",
            role="independent-reviewer (re-derives claims from artifacts)",
            verdict=p12cert.REVIEW_APPROVED, derived_from_artifacts=True)
        print("  independent review (reviewer != implementer, derived from artifacts): "
              f"{gate_review.verdict}")
        print("  retention-closure documentation: retention MAY remove NEWER "
              f"dependent records (seen here: "
              f"{', '.join(holly_report['newer_dependent_records_removed'][:2])}{'...' if len(holly_report['newer_dependent_records_removed'])>2 else ''}) and retained identity anchors carry NO content "
              f"the policy requires deleting (anchors={holly_report['anchors']} "
              f"clean={holly_report['clean']})")
        cert_ledger = CertificationLedger(
            _store_path=tmp / "fabric" / "certifications.json")
        cert_registry = p12cert.Phase12CertificationRegistry(
            _store_path=tmp / "fabric" / "phase_12_certifications.json")
        cert_record = p12cert.issue_phase_12_certification(
            cert_registry, cert_ledger,
            cert_id="CERT-OSM-7FABRIC",
            assessment=gate_assessment,
            review=gate_review,
            operator="phase-12-operator",
        )
        cert_dossier = cert_registry.get(cert_record.cert_id)
        print("  issued " + cert_record.cert_id + f" status={cert_record.status} "
              f"subject_digest={cert_record.subject.digest()[:12]} "
              f"evidence_bundle={cert_dossier.evidence_bundle_digest[:12]} "
              f"revision={cert_dossier.implementation_revision} "
              f"reviewer={cert_dossier.reviewer_id} operator={cert_dossier.operator}")
        binding_source_digest = memory._memory_implementation_source_digest() or ""
        print("  binding is CONTENT-based: "
              f"sha256({binding_source_digest[:12]}... + evidence-bundle digest) -- a "
              "documentation-only tracker commit never invalidates; an implementation "
              "edit (committed OR uncommitted) does")
        print("  STATUS: CERT-OSM-7FABRIC is DEMONSTRATION-ONLY (fixture reviewer "
              "'independent-assurance-reviewer' + sign-off 'phase-12-operator' in a "
              "TEMP ledger/registry). PRODUCTION certification of the layer stays "
              "PENDING: no production CERT is issued until a genuinely independent "
              "review + accountable operator sign-off append one through the production "
              "registry/ledger.")
        assert p12cert.revalidate_phase_12_certification(
            cert_record,
            evidence_bundle_digest=cert_dossier.evidence_bundle_digest) == \
            CERTIFICATION_CERTIFIED
        drifted = p12cert.revalidate_phase_12_certification(
            cert_record, evidence_bundle_digest="changed-evidence")
        print(f"  revalidation under the issuing evidence: {CERTIFICATION_CERTIFIED}; "
              f"under CHANGED evidence: {drifted} -- uncommitted implementation changes "
              f"or changed conformance evidence INVALIDATE the claim (FX-028); a "
              f"documentation-only change does not")
        assert drifted == CERTIFICATION_INVALIDATED

        print("\n--- certification subject (doc07 §5): subject only, certifies nothing ---")
        subject = memory.asset_memory_certification_subject()
        print(f"  {subject['capability_id']}/{subject['provider_id']} "
              f"envelope={subject['authority_envelope']}")
        print(f"  conditions={len(subject['conditions'])} "
              f"exclusions={len(subject['exclusions'])}")

        print("\nSynthetic phase-12 demonstration complete. OP-EXV-OSM keeps an "
              "authorized organization's canonical asset identities bound to the "
              "org/scope boundary, a per-asset change/drift ledger over source "
              "lineage (T2 join basis + durable prior record id) with explicit "
              "observed-at epochs, and durable EXV-T2-JOIN-1.0 cross-session "
              "correlation edges that reference BOTH source sessions, state how "
              "they were joined, ship a freshness envelope (expired -> stale, "
              "never current), and carry the WEAKEST source authority -- a later "
              "round chains from the prior, a replay reconciles byte-identical, a "
              "restart recovers from the durable per-org store. EXV-FINDING-LINEAGE-1.0 "
              "persists each (asset, condition) across sessions with states "
              "current/remediated/regressed/retested referencing the PROVING "
              "session + observation ref + durable ledger id, chaining through "
              "time under the running WEAKEST authority (recurrence never inflates "
              "confidence). A cell is REMOVED only on an explicit TESTED absence; "
              "an untested gap round emits NO lineage record and never implies "
              "resolution; a join only ever labels an untested gap COVERAGE_GAP "
              "and never infers remediation. P12-05 keeps the feed derivation-only "
              "and auditable: a replay preserves the FIRST-captured evaluation "
              "time byte-identical, a SAME-durable-id re-derivation with changed "
              "semantics is an IntegrityConflictError (never silent), a NEW "
              "earlier backfilled round derives its OWN distinct revision while "
              "established lineage stays byte-identical (preserved, never "
              "rewritten -- integrity_conflicts empty), every "
              "derived projection carries source_ledger_digests that "
              "verify_derivation_sources audits end-to-end, and remediation is "
              "grounded strictly in PREVIOUSLY-ESTABLISHED findings. P12-06 "
              "finalizes tenant/ownership isolation: memory is owner-scoped at "
              "BOTH read and write (keyed identities hold their own "
              "session:orgmem:<org>:<owner> store; the engine fails closed on "
              "any other store and owner_memory_snapshot returns the VOID for "
              "non-owners -- a shared asset name never grants cross-org "
              "access), declared secrets are redacted to *** BEFORE derivation "
              "so no derived record or projection ever holds a raw credential, "
              "and the canonical retention policy evicts expired evidence with "
              "its citing closure (no orphan data; retained lineage never "
              "exposes removed source content) durably across restarts. P12-07 "
              "certifies the correlation + memory layer through the doc-07 gate: "
              "the subject DECLARATION stays separate from issued certification, "
              "the demonstrated-conformance ASSESSMENT (P12-01..07 matrix coverage "
              "bound to the ACTUAL TESTED CODE revision + suite/demo results) "
              "is canonically validated, an INDEPENDENT review (not the "
              "implementer) approves after re-deriving the claims from artifacts, "
              "an operator signs off, and ONLY then does an append-only CERT "
              "record come into existence -- a changed implementation or changed "
              "evidence INVALIDATES it (FX-028) while a documentation-only "
              "change never does, so no claim outlives the revision it was bound "
              "to; this demo's CERT-OSM-7FABRIC uses FIXTURE reviewer/sign-off "
              "artifacts in a TEMP ledger and is DEMONSTRATION-ONLY -- "
              "PRODUCTION certification of the layer remains PENDING a genuinely "
              "independent review + accountable operator; phase closure documents "
              "that retention may remove NEWER dependent records while retained "
              "identity anchors carry no content the retention policy requires "
              "deleting. Every memory "
              "record is a derived projection that never renders as a security "
              "finding, never ranks, "
              "never re-correlates. Zero provider launch, zero egress, zero "
              "execution.")


if __name__ == "__main__":
    raise SystemExit(main())