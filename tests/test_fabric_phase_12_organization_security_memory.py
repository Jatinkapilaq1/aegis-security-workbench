"""Focused tests for the CAP-EXV-OSM organization security memory engine (Phase 12).

P12-02 + P12-03 (WAVE-4 §7 "organization security memory"; docs/product/10_
SECURITY_DIGITAL_TWIN_REQUIREMENTS.md DT-001/DT-003/DT-011; docs/product/09_
CROSS_DOMAIN_REQUIREMENTS.md §2 T1/T2, P0-06; docs/product/08_CAPABILITY_RISK_
REGISTER.md RISK-014) verify that OP-EXV-OSM persists:

- the minimum canonical asset identity + organization/scope boundary
  (``canonical_asset_key`` = f(org boundary, asset type, canonical asset name)) —
  every drift comparison REQUIRES the same canonical asset key / same org
  boundary, so a same-named asset under a different org boundary is a DISTINCT
  identity that is NEVER joined (cross-tenant DENY by default), and
- the per-asset change/drift ledger — UNCHANGED / MODIFIED / INTRODUCED /
  REMOVED / UNOBSERVED — over source lineage (the deriving source
  session/observation refs + HOW they were joined: T2, plus the durable prior
  memory record id) with EXPLICIT observed-at epochs for every round, and
- the T2 cross-session correlation join projection (P12-01, 09 §2 T2, DT-011) —
  a durable EXV-T2-JOIN-1.0 derived EDGE between two source sessions over the
  SAME canonical asset identity under the SAME org boundary that references BOTH
  session ids + observation refs + explicit epochs, states HOW they were joined,
  ships a freshness envelope (expired -> stale, never current), inherits the
  WEAKEST source authority (never observed), and never turns a collection
  COVERAGE_GAP into remediation.

Absence discipline is the adversary check at the center of the slice: a cell is
REMOVED ONLY when the current round is explicitly ``tested`` AND the cell is in
``tested_cells`` AND the cell is absent from the observed cells. Missing or
untested data — a round that did not test, a cell not in ``tested_cells`` — is
always UNOBSERVED and NEVER becomes REMOVED/remediation evidence (no synthesis
path, TRUTH-7). Every memory record is a materialized-DERIVED projection
(P0-07/DT-011: authority never above ``derived``, never ``observed``, weakest
source) and NEVER renders as a security finding, NEVER ranks, NEVER
re-correlates. Nothing here ever launches a provider, probes, scans, executes,
or touches the network.

P12-05 (DT-011 / P0-07 / XDOM-014 / RISK-014) adds the derivation-only feed and
persistence invariant: (1) replaying the exact same durable sources at a LATER
evaluation instant reconciles the FIRST-captured evaluation time — capture-time
fields are masked into the reconciliation equality so the durable record is
BYTE-identical and never rewritten — while an idempotent FRESH re-derivation
still carries the NEW capture instant and remains equivalence-closer-equal; (2)
reconciliation with CHANGED semantic inputs under the same durable id is an
IntegrityConflictError, never a silent last-write-wins overwrite (a semantically
new round always derives a DISTINCT durable id); (3) remediation is grounded in
previously established findings — a cell becomes REMOVED/remediated ONLY when
the round tested it absent AND it was previously established, never from the
absence of a generic unestablished cell; (4) every ledger/join/lineage carries
``source_ledger_digests`` provenance and ``verify_derivation_sources`` audits
the whole store (clean == () ), detecting any silent tamper; (5) out-of-order
ingestion of a NEW EARLIER round (a backfill) is SUPPORTED — it derives its own
DISTINCT revision (identity/ledger/lineage) while previously-established
lineage records whose chain it re-baselines are PRESERVED (frozen at their
FIRST derivation, byte-identical, never rewritten; no IntegrityConflictError,
no partial writes) and the conflict stays RESERVED for incompatible payloads
claiming the SAME existing durable identity; and (6) the only
materialized records are the four DERIVED projection classes — no RAW session
document is ever copied into memory.

P12-06 (10 DT-008/DT-009/DT-010/DT-011; 08 RISK-014; 09 XDOM-014) finalizes the
tenant/ownership boundary at BOTH read and write: (7) OWNER-SCOPED memory —
anonymous memory keeps the legacy ``session:orgmem:<org>`` ref; a keyed
identity resolves to ``session:orgmem:<org>:<owner>`` and the engine FAILS
CLOSED unless handed that owner's store, so a non-owner structurally cannot
address or observe another tenant's twin (404-no-oracle, identity-scoped
EXACTLY like session ownership) and a shared asset NAME never grants
cross-org access (canonical key is org-bound, DT-001); (8) REDACTION at write
AND read — secret-like cell keys/values and secret-shaped note text are
deterministically masked to ``***`` BEFORE derivation (no raw credential in
any derived record or projection; replays reconcile) and the client-safe read
surface never exposes internal fabric fields; (9) RETENTION —
``MemoryRetentionPolicy`` + ``evict_expired_memory`` evict expired
change-ledger evidence together with its transitive citing closure (T2 joins +
finding lineage + later ledgers) so the twin never holds orphan data and
retained lineage can never expose removed source content; identity anchors are
never evicted. The boundaries are verified through the application path and
fresh-process restart recovery under the canonical retention policy.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import types
from dataclasses import replace
from pathlib import Path

import pytest

from aegis.fabric import asset_memory as memory
from aegis.fabric import capability_app as app
from aegis.fabric import correlation
from aegis.fabric import phase_12_certification as p12cert
from aegis.fabric.certification import (
    CERTIFICATION_CERTIFIED,
    CERTIFICATION_INVALIDATED,
    CERTIFICATION_UNBOUND,
    CertificationLedger,
)
from aegis.fabric.records import (
    ASSET_IDENTITY_DERIVATION_RULE_ID,
    CHANGE_LEDGER_DERIVATION_RULE_ID,
    T2_JOIN_DERIVATION_RULE_ID,
    FINDING_LINEAGE_DERIVATION_RULE_ID,
    IntegrityConflictError,
    RecordStore,
    canonical_payload_digest,
    is_asset_identity_derived,
    is_change_ledger_derived,
    is_t2_join_derived,
    is_finding_lineage_derived,
    is_fabric_decision_record,
    persistence_equivalence_digest,
    reconcile_derived_record,
    render_as_security_finding,
    source_finding,
)
from aegis.fabric.types import EXTENT_FULL, EXTENT_NONE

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


def run_engine(*, session_ref="session:osm", org="acme", observations,
               execution_ref="exec:osm", execution_attempt_id="at:osm",
               now_epoch=M + 500, store=None, max_observations=None,
               t2_join_ttl_epochs=None, finding_lineage_ttl_epochs=None):
    store = store or org_store(org)
    kwargs = {
        "session": None,
        "session_ref": session_ref,
        "execution_ref": execution_ref,
        "execution_attempt_id": execution_attempt_id,
        "record_store": store,
        "org_boundary": org,
        "observations": observations,
        "now_epoch": now_epoch,
    }
    if max_observations is not None:
        kwargs["max_observations"] = max_observations
    if t2_join_ttl_epochs is not None:
        kwargs["t2_join_ttl_epochs"] = t2_join_ttl_epochs
    if finding_lineage_ttl_epochs is not None:
        kwargs["finding_lineage_ttl_epochs"] = finding_lineage_ttl_epochs
    outcome = memory.run_asset_memory_engine(**kwargs)
    return outcome, store


def identity_records(store):
    return [r for r in store.records() if is_asset_identity_derived(r)]


def ledger_records(store):
    return sorted(
        (r for r in store.records() if is_change_ledger_derived(r)),
        key=lambda r: r.semantic_payload["observed_at_epoch"],
    )


def store_path(session_ref: str) -> Path:
    root = _STORE_ROOT if _STORE_ROOT is not None else Path().cwd()
    return root / f"{session_ref.replace(':', '_')}.json"


_STORE_ROOT: Path = None


@pytest.fixture(autouse=True)
def _scope_store_root(tmp_path):
    global _STORE_ROOT
    _STORE_ROOT = tmp_path
    yield
    _STORE_ROOT = None


def rstore(session_ref: str) -> RecordStore:
    return RecordStore(session_ref=session_ref, store_path=store_path(session_ref))


def org_store(org: str) -> RecordStore:
    return rstore(memory.memory_session_ref(org))


# ---------------------------------------------------------------------------
# A. Canonical asset identity + organization/scope boundary (P12-02, DT-001)
# ---------------------------------------------------------------------------


def test_canonical_key_binds_org_type_and_name():
    """Different org/type/name -> DISTINCT canonical identities, same -> same."""
    a = memory.canonical_asset_key(org_boundary="acme", asset_type="host",
                                   asset_name="Web-01")
    b = memory.canonical_asset_key(org_boundary="acme", asset_type="host",
                                   asset_name="Web-01")
    assert a == b
    assert a != memory.canonical_asset_key(org_boundary="othercorp",
                                           asset_type="host",
                                           asset_name="Web-01")
    assert a != memory.canonical_asset_key(org_boundary="acme",
                                           asset_type="server",
                                           asset_name="Web-01")
    assert a != memory.canonical_asset_key(org_boundary="acme",
                                           asset_type="host",
                                           asset_name="Web-02")
    assert a.startswith("asset:")


def test_canonical_name_normalization_is_case_and_whitespace_insensitive():
    assert memory.canonical_asset_name("  Web-01  ") == "web-01"
    assert memory.canonical_asset_key(org_boundary="acme", asset_type="Host",
                                      asset_name=" Web-01 ") == \
        memory.canonical_asset_key(org_boundary="acme", asset_type="host",
                                   asset_name="Web-01")


def test_one_immutable_identity_anchor_per_asset():
    store = org_store("acme")
    outcome, store = run_engine(
        org="acme", store=store, observations=[
            observation(M + 10, source_ref="obs:1"),
            observation(M + 60, cells={"tls.version": "1.3",
                                       "tls.enabled": True},
                        source_ref="obs:2"),
        ],
    )
    assert outcome.identity_written == 1
    assert outcome.identity_reconciled == 1
    ids = identity_records(store)
    assert len(ids) == 1
    identity = ids[0]
    assert identity.derivation_rule_id == ASSET_IDENTITY_DERIVATION_RULE_ID
    payload = identity.semantic_payload
    assert payload["canonical_asset_name"] == "web-01"
    assert payload["first_observed_in_memory_at_epoch"] == M + 10
    assert payload["projection_authority"] == "derived"
    assert payload["never_a_finding"] is True
    assert payload["auto_promoted"] is False


def test_same_name_different_org_is_distinct_identity_never_joined():
    acme = org_store("acme")
    other = org_store("othercorp")
    outcome_acme, _ = run_engine(
        org="acme", store=acme, observations=[
            observation(M + 10, org="acme", source_ref="obs:acme"),
        ],
    )
    outcome_other, _ = run_engine(
        org="othercorp", store=other, observations=[
            observation(M + 10, org="othercorp", source_ref="obs:other"),
        ],
    )
    assert outcome_acme.record_count == 4   # identity + ledger + 2 finding lineage
    assert outcome_other.record_count == 4
    acme_ids = identity_records(acme)
    other_ids = identity_records(other)
    assert acme_ids[0].semantic_payload["canonical_asset_key"] != \
        other_ids[0].semantic_payload["canonical_asset_key"]
    # a same-named asset in another org NEVER shares a ledger: each store holds
    # exactly its own records, and neither outcome crossed the boundary
    assert len(ledger_records(acme)) == 1
    assert len(ledger_records(other)) == 1


def test_cross_org_declaration_fails_closed():
    store = org_store("acme")
    outcome, _ = run_engine(
        org="acme", store=store, observations=[
            observation(M + 10, org="acme", source_ref="obs:ok"),
            observation(M + 20, org="othercorp", source_ref="obs:foreign"),
        ],
    )
    assert outcome.skipped_observations == 1
    assert outcome.record_count == 4   # only the acme round persisted (identity + ledger + 2 lineage)
    assert len(ledger_records(store)) == 1


def test_identity_is_secret_safe_no_raw_identity_in_id():
    store = org_store("acme")
    run_engine(org="acme", store=store, observations=[
        observation(M + 10, source_ref="obs:1"),
    ])
    records = store.records()
    for rec in records:
        assert "web-01" not in rec.observation_id
        assert "acme" not in rec.observation_id


# ---------------------------------------------------------------------------
# B. Change/drift ledger (P12-03, DT-003) — lineage + explicit epochs
# ---------------------------------------------------------------------------


def test_first_observation_introduces_cells_with_t2_lineage():
    store = org_store("acme")
    outcome, _ = run_engine(org="acme", store=store, observations=[
        observation(M + 10, source_ref="obs:1",
                    source_session="session:alpha"),
    ])
    assert outcome.ledger_written == 1
    assert outcome.ledger_reconciled == 0
    recs = ledger_records(store)
    assert len(recs) == 1
    payload = recs[0].semantic_payload
    assert payload["record_type"] == memory.MEMORY_RECORD_TYPE_LEDGER
    assert payload["observed_at_epoch"] == M + 10
    assert payload["memory_evaluated_at_epoch"] == M + 500
    assert recs[0].derivation_rule_id == CHANGE_LEDGER_DERIVATION_RULE_ID
    kinds = {d["kind"] for d in payload["deltas"]}
    assert kinds == {"INTRODUCED"}
    lineage = payload["source_lineage"]
    assert lineage["join_basis"] == memory.JOIN_BASIS_T2
    assert lineage["prior_observation_id"] is None
    assert lineage["prior_observed_at_epoch"] is None
    assert lineage["current_source_session_ref"] == "session:alpha"
    assert lineage["current_source_observation_ref"] == "obs:1"


def test_modified_value_chains_from_prior_record_id():
    store = org_store("acme")
    run_engine(org="acme", store=store, observations=[
        observation(M + 10, source_ref="obs:1"),
    ])
    run_engine(org="acme", store=store, observations=[
        observation(M + 60, cells={"tls.version": "1.3", "tls.enabled": True},
                    source_ref="obs:2", source_session="session:beta"),
    ])
    recs = ledger_records(store)
    assert len(recs) == 2
    second = recs[1]
    payload = second.semantic_payload
    assert payload["observed_at_epoch"] == M + 60
    kinds = {d["kind"] for d in payload["deltas"]}
    assert "MODIFIED" in kinds
    modified = [d for d in payload["deltas"]
                if d["cell"] == "tls.version"][0]
    assert modified["before"] == "1.2"
    assert modified["after"] == "1.3"
    assert modified["observed"] is True
    lineage = payload["source_lineage"]
    assert lineage["prior_observation_id"] == recs[0].observation_id
    assert lineage["prior_observed_at_epoch"] == M + 10
    assert lineage["current_source_observation_ref"] == "obs:2"
    # the prior side source refs are chained through the durable prior record id


def test_untested_round_is_unobserved_never_removed():
    store = org_store("acme")
    run_engine(org="acme", store=store, observations=[
        observation(M + 10, source_ref="obs:1"),
    ])
    outcome, _ = run_engine(org="acme", store=store, observations=[
        observation(M + 110, tested=False, tested_cells=(),
                    cells={}, source_ref="obs:gap"),
    ])
    recs = ledger_records(store)
    assert len(recs) == 2
    gap = recs[1]
    payload = gap.semantic_payload
    kinds = {d["kind"] for d in payload["deltas"]}
    assert kinds == {"UNOBSERVED"}
    assert all(d["observed"] is False for d in payload["deltas"])
    assert "REMOVED" not in kinds
    assert payload["remediation_evidence"] is False
    # memory is never lost by not re-testing: prior known cells stay KNOWN
    assert payload["cells_state"] == {"tls.version": "1.2",
                                      "tls.enabled": True}
    assert outcome.delta_counts["UNOBSERVED"] == 2
    assert outcome.remediation_evidence is False


def test_cell_not_retested_is_unobserved_even_if_missing():
    store = org_store("acme")
    run_engine(org="acme", store=store, observations=[
        observation(M + 10, source_ref="obs:1"),
    ])
    run_engine(org="acme", store=store, observations=[
        # tls.version is missing from cells BUT not in tested_cells -> it was
        # never tested this round, so UNOBSERVED — absence is NOT remediation
        observation(M + 120, tested_cells=("tls.enabled",),
                    cells={"tls.enabled": True}, source_ref="obs:partial"),
    ])
    payload = ledger_records(store)[1].semantic_payload
    kinds = {d["kind"] for d in payload["deltas"]}
    assert kinds == {"UNOBSERVED", "UNCHANGED"}
    assert "REMOVED" not in kinds
    assert payload["remediation_evidence"] is False


def test_explicit_tested_absence_is_removed_and_remediation_evidence():
    store = org_store("acme")
    run_engine(org="acme", store=store, observations=[
        observation(M + 10, source_ref="obs:1"),
    ])
    outcome, _ = run_engine(org="acme", store=store, observations=[
        observation(M + 130, tested_cells=("tls.version", "tls.enabled"),
                    cells={"tls.enabled": True}, source_ref="obs:gone"),
    ])
    assert outcome.remediation_evidence is True
    payload = ledger_records(store)[1].semantic_payload
    removed = [d for d in payload["deltas"] if d["kind"] == "REMOVED"]
    assert len(removed) == 1
    assert removed[0]["cell"] == "tls.version"
    assert removed[0]["before"] == "1.2"
    assert removed[0]["observed"] is True
    assert payload["no_remediation_inference_from_absence"] is True
    # a TESTED-absent cell leaves the known state
    assert payload["cells_state"] == {"tls.enabled": True}


def test_missing_or_invalid_observed_at_epoch_fails_closed():
    store = org_store("acme")
    outcome, _ = run_engine(org="acme", store=store, observations=[
        observation(M + 10, source_ref="obs:1"),
        {**observation(M + 20, source_ref="obs:2"), "observed_at_epoch": 0},
        {**observation(M + 30, source_ref="obs:3"), "observed_at_epoch": -5},
    ])
    assert outcome.skipped_observations == 2
    assert len(ledger_records(store)) == 1


def test_empty_or_malformed_input_fails_closed_nothing_written():
    store = org_store("acme")
    outcome, _ = run_engine(org="acme", store=store, observations=[])
    assert outcome.terminal_state == "COMPLETED"
    assert outcome.completion_extent == EXTENT_NONE
    assert outcome.record_count == 0
    assert outcome.provider_interacted_with_target is False
    assert store.record_count() == 0


def test_replay_reconciles_zero_written_byte_identical():
    store = org_store("acme")
    obs = [
        observation(M + 10, source_ref="obs:1"),
        observation(M + 60, cells={"tls.version": "1.3", "tls.enabled": True},
                    source_ref="obs:2"),
    ]
    first, _ = run_engine(org="acme", store=store, observations=obs)
    assert first.record_count == 7   # 1 identity + 2 ledgers + 4 finding lineage
    digests = {r.observation_id: canonical_payload_digest(r)
               for r in store.records()}
    replay, _ = run_engine(org="acme", store=store, observations=obs)
    assert replay.record_count == 0
    assert replay.identity_reconciled == 2
    assert replay.ledger_reconciled == 2
    for rec in store.records():
        assert canonical_payload_digest(rec) == digests[rec.observation_id]


def test_changed_source_ref_derives_distinct_ledger_identity():
    store = org_store("acme")
    run_engine(org="acme", store=store, observations=[
        observation(M + 10, source_ref="obs:1"),
    ])
    run_engine(org="acme", store=store, observations=[
        # same epoch + same cells, but a DIFFERENT source observation -> a
        # distinct durable drift record, never a silent overwrite
        observation(M + 10, source_ref="obs:1b"),
    ])
    recs = ledger_records(store)
    assert len(recs) == 2
    assert recs[0].observation_id != recs[1].observation_id


def test_delayed_replay_recomputes_against_historical_epoch_not_latest():
    """A DELAYED replay must never become a new change merely because the
    current prior record advanced (delayed-replay discipline).

    Here the historical observation ``a`` is deliberately PARTIAL and a LATER
    round ``b`` reshaped the known state with MORE cells than ``a`` ever
    declared. Re-evaluating ``a`` against the current (latest) prior would
    recompute a different post-round cell state -> a NEW record id and ledger
    growth. The prior is epoch-bounded (strictly-earlier-than the observation's
    observed-at), so the replay recomputes against ``a``'s TRUE historical
    prior and reconciles to the original record instead (0 written, no
    mutation).
    """
    store = org_store("acme")
    obs_a = observation(
        M + 10, tested_cells=("tls.version",),
        cells={"tls.version": "1.2"}, source_ref="obs:1",
        source_session="session:alpha",
    )
    run_engine(org="acme", store=store, observations=[obs_a])
    # later round reshapes the known state: MORE cells + a newer value
    run_engine(org="acme", store=store, observations=[
        observation(M + 60, cells={"tls.version": "1.3", "tls.enabled": True},
                    source_ref="obs:2", source_session="session:beta"),
    ])
    assert len(ledger_records(store)) == 2
    original_a = ledger_records(store)[0]
    digests = {r.observation_id: canonical_payload_digest(r)
               for r in store.records()}

    # re-submit the IDENTICAL partial observation a (same execution identity)
    replay, _ = run_engine(org="acme", store=store, observations=[obs_a])
    assert replay.ledger_written == 0
    assert replay.ledger_reconciled == 1
    assert replay.identity_reconciled == 1
    assert replay.record_count == 0

    recs = ledger_records(store)
    assert len(recs) == 2                    # NO ledger growth
    assert recs[0].observation_id == original_a.observation_id
    # the historical record is byte-identical: partial post-state preserved,
    # the newer state's extra cell was NEVER folded into a's record
    assert recs[0].semantic_payload["cells_state"] == {"tls.version": "1.2"}
    for rec in store.records():
        assert canonical_payload_digest(rec) == digests[rec.observation_id]
    assert store.integrity_conflicts() == ()
    # and the LATEST record remains b's (no rollback of the known state)
    assert recs[1].semantic_payload["observed_at_epoch"] == M + 60
    assert recs[1].semantic_payload["cells_state"] == {
        "tls.version": "1.3", "tls.enabled": True}


def test_deterministic_cap_truncates_processing():
    store = org_store("acme")
    obs = [observation(M + 10 * n, source_ref=f"obs:{n}") for n in range(5)]
    outcome, _ = run_engine(org="acme", store=store, observations=obs,
                            max_observations=2)
    assert outcome.assets_evaluated == 2
    assert outcome.completion_extent == EXTENT_FULL
    assert len(ledger_records(store)) == 2


# ---------------------------------------------------------------------------
# C. Projection authority + finding discipline (P0-07, DT-011)
# ---------------------------------------------------------------------------


def test_projection_authority_is_weakest_source_never_observed():
    store = org_store("acme")
    run_engine(org="acme", store=store, observations=[
        observation(M + 10, source_authority="observed", source_ref="obs:1"),
    ])
    payload = ledger_records(store)[0].semantic_payload
    # a DECLARED observation never upgrades the memory above derived, and the
    # authority of a single source is that source's own ceiling down-watered to
    # the projection envelope
    assert payload["projection_authority"] == "derived"
    rec = ledger_records(store)[0]
    assert rec.truth_authority_ceiling == payload["projection_authority"]
    assert rec.truth_authority_ceiling != "observed"


def test_weakest_authority_wins_when_sources_disagree():
    store = org_store("acme")
    run_engine(org="acme", store=store, observations=[
        observation(M + 10, source_authority="hypothesis", source_ref="obs:1"),
    ])
    run_engine(org="acme", store=store, observations=[
        observation(M + 60, cells={"tls.version": "1.3", "tls.enabled": True},
                    source_authority="observed", source_ref="obs:2"),
    ])
    payload = ledger_records(store)[1].semantic_payload
    assert sorted(payload["source_authorities"]) == ["hypothesis", "observed"]
    assert payload["projection_authority"] == "hypothesis"


def test_memory_records_never_findings_never_rankable_never_recorrelatable():
    store = org_store("acme")
    run_engine(org="acme", store=store, observations=[
        observation(M + 10, source_ref="obs:1"),
    ])
    for rec in store.records():
        assert rec.derivation_rule_id in (
            ASSET_IDENTITY_DERIVATION_RULE_ID,
            CHANGE_LEDGER_DERIVATION_RULE_ID,
            FINDING_LINEAGE_DERIVATION_RULE_ID,
        )
        assert is_fabric_decision_record(rec) is True
        assert render_as_security_finding(rec) is False     # never a finding
        assert source_finding(rec) is False                 # never rank input
        ok, reason = correlation._correlation_eligible(     # noqa: SLF001
            rec, memory.memory_session_ref("acme"),
        )
        assert ok is False                                  # never re-correlatable
        assert reason in ("organization_memory_identity",
                          "organization_memory_change_ledger",
                          "organization_memory_finding_lineage")
    # lineage records carry the durable proving observation id + chain refs and
    # are excluded from correlation under their own reason
    lineage = [r for r in store.records() if is_finding_lineage_derived(r)]
    assert len(lineage) == 2
    for rec in lineage:
        eligible, reason = correlation._correlation_eligible(  # noqa: SLF001
            rec, rec.session_ref)
        assert eligible is False
        assert reason == "organization_memory_finding_lineage"
    # and the whole store is never a source-finding pool
    assert all(not source_finding(r) for r in store.records())


# ---------------------------------------------------------------------------
# D. Application path (conduit) + fresh-process restart recovery
# ---------------------------------------------------------------------------


def _monkey_app_context(monkeypatch, tmp_path, org, observations,
                        principal=None):
    monkeypatch.setattr(app, "_fabric_refs", lambda **_: (
        "session:phase12", "exec:phase12", "at:phase12", 1,))
    sid = memory.memory_session_ref(org, principal)

    def fake_memory_path(boundary, owner_=principal):
        return tmp_path / "fabric" / \
            f"{memory.memory_session_ref(boundary, owner_).replace(':', '_')}.json"

    monkeypatch.setattr(app, "_memory_store_path", fake_memory_path)
    monkeypatch.setattr(
        app, "_load_session_asset_memory_context",
        lambda sref: types.SimpleNamespace(
            sid=sid,
            data={"org_id": org, "observations": list(observations)},
        ),
    )
    return sid, fake_memory_path


def test_app_path_persists_identity_and_ledger(tmp_path, monkeypatch):
    org = "acme"
    observations = [
        observation(M + 10, source_ref="obs:1"),
        observation(M + 60, cells={"tls.version": "1.3", "tls.enabled": True},
                    source_ref="obs:2"),
    ]
    sid, fake_memory_path = _monkey_app_context(
        monkeypatch, tmp_path, org, observations,
    )
    result = app.run_capability(memory.OPERATION_ID, "https://t.test")
    assert result.operation_id == "OP-EXV-OSM"
    assert result.capability_id == "CAP-EXV-OSM"
    assert result.provider_id == "PROV-EXV-OSM"
    assert result.engine_key == "organization_memory"
    assert result.terminal_state == "COMPLETED"
    assert result.provider_interacted_with_target is False
    assert result.finding_count == 0
    assert result.clean is True
    assert result.record_count == 7   # 1 identity + 2 ledgers + 4 finding lineage

    reloaded = RecordStore(
        session_ref=sid, store_path=fake_memory_path(org),
    )
    assert len(identity_records(reloaded)) == 1
    ledgers = ledger_records(reloaded)
    assert len(ledgers) == 2
    # the app path wrote into the org memory store, not the session bag
    assert ledgers[1].semantic_payload["source_lineage"][
        "prior_observation_id"] == ledgers[0].observation_id


def _run_app_memory(monkeypatch, tmp_path, org, observations,
                    principal=None):
    """Run OP-EXV-OSM through the real capability conduit (bounded app path)."""
    sid, fake_memory_path = _monkey_app_context(
        monkeypatch, tmp_path, org, observations, principal=principal,
    )
    result = app.run_capability(memory.OPERATION_ID, "https://t.test",
                                principal=principal)
    assert result.terminal_state == "COMPLETED"
    assert result.engine_key == "organization_memory"
    return result, fake_memory_path, sid


def test_delayed_replay_after_newer_state_is_not_a_new_change(
        tmp_path, monkeypatch):
    """Bounded APPLICATION-PATH regression (delayed-replay discipline).

    An identical historical observation re-submitted AFTER newer state exists
    (a -> b -> replay a) must NOT become a new change merely because the current
    prior record changed: every run here goes through the real conduit
    (``app.run_capability`` -> engine -> org memory store) with the SAME fixed
    execution identity and a FRESH store object over the durable path. The
    replay reconciles to the ORIGINAL durable record -> no ledger growth and no
    rollback of the latest state. A genuinely new observation remains a distinct
    durable record that chains from the latest prior.
    """
    org = "acme"
    obs_a = observation(M + 10, source_ref="obs:1",
                        source_session="session:alpha")
    obs_b = observation(M + 60, cells={"tls.version": "1.3",
                                       "tls.enabled": True},
                        source_ref="obs:2", source_session="session:beta")

    r1, fake_memory_path, sid = _run_app_memory(
        monkeypatch, tmp_path, org, [obs_a, obs_b])
    assert r1.record_count == 8   # 1 identity + 2 ledgers + 1 T2 join (alpha/beta) + 4 lineage

    def reload_store():
        return RecordStore(session_ref=sid, store_path=fake_memory_path(org))

    before = ledger_records(reload_store())
    assert [p["observed_at_epoch"] for p in
            (r.semantic_payload for r in before)] == [M + 10, M + 60]
    latest_before = before[-1]
    assert latest_before.semantic_payload["cells_state"] == {
        "tls.version": "1.3", "tls.enabled": True}
    digests = {r.observation_id: canonical_payload_digest(r)
               for r in reload_store().records()}

    # replay the OLD observation a (complete original payload) AFTER b exists
    r2, _, _ = _run_app_memory(monkeypatch, tmp_path, org, [obs_a])
    assert r2.record_count == 0            # conduit: engine wrote nothing
    assert r2.finding_count == 0

    reloaded = reload_store()
    after = ledger_records(reloaded)
    assert len(after) == 2               # NO ledger growth
    assert after[0].observation_id == before[0].observation_id
    assert after[1].observation_id == latest_before.observation_id
    # NO rollback of the latest state: b is still newest + unchanged
    assert after[1].semantic_payload["observed_at_epoch"] == M + 60
    assert after[1].semantic_payload["cells_state"] == {
        "tls.version": "1.3", "tls.enabled": True}
    assert after[1].semantic_payload["source_lineage"][
        "prior_observation_id"] == before[0].observation_id
    for rec in reloaded.records():
        assert canonical_payload_digest(rec) == digests[rec.observation_id]
    assert reloaded.integrity_conflicts() == ()

    # a GENUINELY new observation stays distinct and chains from the latest
    r3, _, _ = _run_app_memory(monkeypatch, tmp_path, org, [
        observation(M + 120, cells={"tls.version": "1.4",
                                    "tls.enabled": True},
                    source_ref="obs:4", source_session="session:gamma")])
    assert r3.record_count == 5    # NEW ledger gamma + 2 NEW T2 joins + 2 NEW lineage
                                   # (gamma round, both cells); identity + alpha/beta
                                   # join + prior lineage reconciled
    newest = ledger_records(reload_store())
    assert len(newest) == 3
    assert newest[-1].semantic_payload["observed_at_epoch"] == M + 120
    assert newest[-1].observation_id not in (
        before[0].observation_id, latest_before.observation_id)
    assert newest[-1].semantic_payload["source_lineage"][
        "prior_observation_id"] == latest_before.observation_id


def test_restart_recovery_chains_through_durable_store(tmp_path):
    """A fresh process re-opening the SAME org store rebuilds prior state."""
    org = "acme"
    path = store_path(memory.memory_session_ref(org))
    first_obs = [observation(M + 10, source_ref="obs:1")]
    boot1 = RecordStore(session_ref=memory.memory_session_ref(org),
                        store_path=path)
    run_engine(org=org, store=boot1, observations=first_obs)
    assert boot1.record_count() == 4   # identity + ledger + 2 finding lineage

    # fresh boot: NO objects carried over, only the durable store path
    boot2 = RecordStore(session_ref=memory.memory_session_ref(org),
                        store_path=path)
    assert boot2.record_count() == 4
    run_engine(org=org, store=boot2, observations=first_obs)
    assert boot2.record_count() == 4

    # a LATER observation chains from the reloaded prior state
    run_engine(org=org, store=boot2, observations=[
        observation(M + 90, cells={"tls.version": "1.3", "tls.enabled": True},
                    source_ref="obs:restart"),
    ])
    ledgers = ledger_records(boot2)
    assert len(ledgers) == 2
    assert ledgers[1].semantic_payload["observed_at_epoch"] == M + 90
    assert ledgers[1].semantic_payload["source_lineage"][
        "prior_observation_id"] == ledgers[0].observation_id
    assert boot2.integrity_conflicts() == ()


def test_empty_app_context_fails_closed(tmp_path, monkeypatch):
    monkeypatch.setattr(app, "_fabric_refs", lambda **_: (
        "session:phase12", "exec:phase12", "at:phase12", 1,))
    monkeypatch.setattr(app, "_load_session_asset_memory_context",
                        lambda sref: types.SimpleNamespace(
                            sid="session:osm", data={},
                        ))
    result = app.run_capability(memory.OPERATION_ID, "https://t.test")
    assert result.terminal_state == "COMPLETED"
    assert result.completion_extent == EXTENT_NONE
    assert result.record_count == 0
    assert result.finding_count == 0


# ---------------------------------------------------------------------------
# E. Certification subject (doc 07 §5)
# ---------------------------------------------------------------------------


def test_certification_subject_declares_envelope_and_exclusions():
    subject = memory.asset_memory_certification_subject()
    assert subject["capability_id"] == "CAP-EXV-OSM"
    assert subject["provider_id"] == "PROV-EXV-OSM"
    assert subject["adapter_id"] == "ADP-EXV-OSM"
    assert subject["provider_version"] == "1.0.0"
    assert subject["operations"] == ["OP-EXV-OSM"]
    assert subject["authority_envelope"] == \
        "derived-organization-memory-projection"
    # subject-only: certifies neither the asset nor the finding, only the
    # capability/operation + envelope (matching the other derived-artifact engines)
    assert subject["conditions"] and subject["exclusions"]
    blob = " ".join(subject["conditions"] + subject["exclusions"]).lower()
    assert "canonical asset identity" in blob
    assert "tested absence" in blob
    assert "never" in blob
    assert "t2 cross-session join" in blob


# ---------------------------------------------------------------------------
# F. T2 cross-session correlation join projection (P12-01, 09 ss2 T2 / DT-011)
# ---------------------------------------------------------------------------


def join_records(store):
    return sorted(
        (r for r in store.records() if is_t2_join_derived(r)),
        key=lambda r: r.semantic_payload["source_lineage"][
            "later_observed_at_epoch"],
    )


def current_t2_join(store, *, session_a, session_b):
    """Read-side current edge for a session pair = max coverage_to epoch."""
    best = None
    for rec in join_records(store):
        lineage = rec.semantic_payload["source_lineage"]
        pair = {lineage["earlier_source_session_ref"],
                lineage["later_source_session_ref"]}
        if pair != {session_a, session_b}:
            continue
        if best is None or rec.semantic_payload["coverage_to_epoch"] > \
                best.semantic_payload["coverage_to_epoch"]:
            best = rec
    return best


def test_t2_join_preserves_both_sessions_lineage_and_epochs():
    store = org_store("acme")
    outcome, _ = run_engine(org="acme", store=store, observations=[
        observation(M + 10, source_ref="obs:alpha",
                    source_session="session:alpha"),
        observation(M + 60, cells={"tls.version": "1.3",
                                   "tls.enabled": True},
                    source_ref="obs:beta", source_session="session:beta"),
    ])
    assert outcome.ledger_written == 2
    assert outcome.t2_join_written == 1
    assert outcome.t2_join_reconciled == 0
    joins = join_records(store)
    assert len(joins) == 1
    join = joins[0]
    assert is_t2_join_derived(join)
    assert join.derivation_rule_id == T2_JOIN_DERIVATION_RULE_ID
    payload = join.semantic_payload
    assert payload["record_type"] == memory.MEMORY_RECORD_TYPE_T2_JOIN
    assert payload["canonical_asset_key"] == memory.canonical_asset_key(
        org_boundary="acme", asset_type="host", asset_name="Web-01")
    assert payload["org_boundary"] == "acme"
    # BOTH source session ids + BOTH observation refs + BOTH ids + BOTH epochs
    lineage = payload["source_lineage"]
    assert lineage["earlier_source_session_ref"] == "session:alpha"
    assert lineage["later_source_session_ref"] == "session:beta"
    assert lineage["earlier_source_observation_ref"] == "obs:alpha"
    assert lineage["later_source_observation_ref"] == "obs:beta"
    assert lineage["earlier_observed_at_epoch"] == M + 10
    assert lineage["later_observed_at_epoch"] == M + 60
    ledgers = ledger_records(store)
    assert lineage["earlier_observation_id"] == ledgers[0].observation_id
    assert lineage["later_observation_id"] == ledgers[1].observation_id
    # states HOW they were joined: the T2 join basis
    assert lineage["join_basis"] == memory.JOIN_BASIS_T2_CROSS_SESSION
    temporal = lineage["temporal_reasoning"]
    assert temporal["ordering"] == "before"
    assert temporal["earlier_observed_at"] == M + 10
    assert temporal["later_observed_at"] == M + 60
    assert temporal["observed_delta_epochs"] == 50
    # freshness envelope over the union coverage window (fresh by default)
    assert payload["coverage_from_epoch"] == M + 10
    assert payload["coverage_to_epoch"] == M + 60
    assert payload["ttl_epochs"] == memory.T2_JOIN_TTL_DEFAULT_EPOCHS
    assert payload["expired"] is False
    assert payload["stale"] is False
    assert join.observed_at_utc.timestamp() == M + 60


def test_t2_join_cells_stable_changed_introduced():
    store = org_store("acme")
    tested_all = ("tls.version", "tls.enabled", "tls.cipher", "tls.reneg")
    run_engine(org="acme", store=store, observations=[
        observation(M + 10, source_ref="obs:alpha",
                    source_session="session:alpha",
                    tested_cells=("tls.version", "tls.enabled", "tls.cipher"),
                    cells={"tls.version": "1.2", "tls.enabled": True,
                           "tls.cipher": "A128"}),
        observation(M + 60, source_ref="obs:beta",
                    source_session="session:beta",
                    tested_cells=tested_all,
                    cells={"tls.version": "1.3", "tls.enabled": True,
                           "tls.cipher": "A128", "tls.reneg": False}),
    ])
    payload = join_records(store)[0].semantic_payload
    cells = {c["cell"]: c["status"] for c in payload["cells"]}
    assert cells["tls.version"] == memory.JOIN_CELL_CHANGED
    assert cells["tls.enabled"] == memory.JOIN_CELL_STABLE
    assert cells["tls.cipher"] == memory.JOIN_CELL_STABLE
    assert cells["tls.reneg"] == memory.JOIN_CELL_INTRODUCED
    by_cell = {c["cell"]: c for c in payload["cells"]}
    assert by_cell["tls.version"]["earlier"] == "1.2"
    assert by_cell["tls.version"]["later"] == "1.3"
    assert by_cell["tls.reneg"]["earlier"] is None


def test_t2_join_never_crosses_org_boundary():
    acme = org_store("acme")
    outcome, _ = run_engine(org="acme", store=acme, observations=[
        observation(M + 10, org="acme", source_ref="obs:alpha",
                    source_session="session:alpha"),
        observation(M + 60, org="othercorp", name="Web-01",
                    source_ref="obs:foreign",
                    source_session="session:foreign"),
    ])
    # the foreign observation fails closed for THIS org (DENY by default 09 ss2
    # rule 1 / P0-06): it never reaches identity, ledger, or any T2 join here
    assert outcome.skipped_observations == 1
    assert len(ledger_records(acme)) == 1
    assert len(join_records(acme)) == 0
    for rec in acme.records():
        assert rec.semantic_payload.get("org_boundary") == "acme"
    # the SAME-named asset under OTHERcorp is a DISTINCT identity and joins only
    # within its OWN boundary
    other = org_store("othercorp")
    run_engine(org="othercorp", store=other, observations=[
        observation(M + 10, org="othercorp", name="Web-01", source_ref="obs:o1",
                    source_session="session:o1"),
        observation(M + 60, org="othercorp", name="Web-01", source_ref="obs:o2",
                    source_session="session:o2"),
    ])
    o_joins = join_records(other)
    assert len(o_joins) == 1
    assert o_joins[0].semantic_payload["org_boundary"] == "othercorp"
    other_key = o_joins[0].semantic_payload["canonical_asset_key"]
    acme_join = None  # acme has no joins; compare identity keys instead
    acme_identity = identity_records(acme)[0]
    assert other_key != acme_identity.semantic_payload["canonical_asset_key"]
    joins_sessions = [
        (j.semantic_payload["source_lineage"]["earlier_source_session_ref"],
         j.semantic_payload["source_lineage"]["later_source_session_ref"])
        for j in join_records(other)]
    assert joins_sessions == [("session:o1", "session:o2")]


def test_t2_join_requires_two_distinct_source_sessions():
    store = org_store("acme")
    run_engine(org="acme", store=store, observations=[
        observation(M + 10, source_ref="obs:1", source_session="session:alpha"),
        observation(M + 60, source_ref="obs:2", source_session="session:alpha"),
    ])
    assert len(ledger_records(store)) == 2
    assert len(join_records(store)) == 0        # a single session -> no edge
    # observations WITHOUT a source session can never form a join either
    run_engine(org="acme", store=store, observations=[
        observation(M + 90, source_ref="obs:3"),
    ])
    assert len(ledger_records(store)) == 3
    assert len(join_records(store)) == 0


def test_t2_join_never_raises_source_authority_or_becomes_observed():
    store = org_store("acme")
    run_engine(org="acme", store=store, observations=[
        observation(M + 10, source_ref="obs:alpha",
                    source_session="session:alpha",
                    source_authority="observed"),
        observation(M + 60, source_ref="obs:beta",
                    source_session="session:beta",
                    source_authority="observed"),
        observation(M + 120, source_ref="obs:gamma",
                    source_session="session:gamma",
                    source_authority="hypothesis"),
    ])
    joins = list(join_records(store))
    assert len(joins) == 3
    for join in joins:
        payload = join.semantic_payload
        # even when EVERY source is observed, the PROJECTION stays
        # materialized-derived and never becomes observed (TRUTH-8, 09 ss2 rule 4)
        assert payload["projection_authority"] != "observed"
        assert join.truth_authority_ceiling != "observed"
    authority_by_pair = {
        (p["source_lineage"]["earlier_source_session_ref"],
         p["source_lineage"]["later_source_session_ref"]): p
        for p in (j.semantic_payload for j in joins)}
    # observed + observed -> derived (capped); hypothesis drags it to hypothesis
    assert authority_by_pair[("session:alpha", "session:beta")][
        "projection_authority"] == "derived"
    assert authority_by_pair[("session:alpha", "session:gamma")][
        "projection_authority"] == "hypothesis"
    assert authority_by_pair[("session:beta", "session:gamma")][
        "projection_authority"] == "hypothesis"


def test_t2_join_absence_discipline_retired_requires_tested():
    store = org_store("acme")
    run_engine(org="acme", store=store, observations=[
        # alpha: both cells present + tested
        observation(M + 10, source_ref="obs:a", source_session="session:a",
                    cells={"tls.version": "1.2", "tls.enabled": True}),
        # beta: explicit TESTED absence of both -> REMOVED in the change ledger
        observation(M + 60, source_ref="obs:b", source_session="session:b",
                    tested=True, tested_cells=["tls.version", "tls.enabled"],
                    cells={}),
        # gamma: UNTESTED round -> cells are UNOBSERVED, never REMOVED
        observation(M + 120, source_ref="obs:g", source_session="session:g",
                    tested=False),
    ])
    joins = {frozenset((p["source_lineage"]["earlier_source_session_ref"],
                        p["source_lineage"]["later_source_session_ref"])): p
             for p in (j.semantic_payload for j in join_records(store))}
    assert len(joins) == 3
    pair_a_b = joins[frozenset(("session:a", "session:b"))]
    cells_a_b = {c["cell"]: c["status"] for c in pair_a_b["cells"]}
    assert cells_a_b == {"tls.version": memory.JOIN_CELL_RETIRED,
                         "tls.enabled": memory.JOIN_CELL_RETIRED}
    # the join projection NEVER infers remediation from absence
    assert pair_a_b["remediation_evidence"] is False
    assert pair_a_b["no_remediation_inference_from_absence"] is True
    # untested absence -> COVERAGE_GAP, NOT RETIRED, NOT remediation
    pair_a_g = joins[frozenset(("session:a", "session:g"))]
    cells_a_g = {c["cell"]: c["status"] for c in pair_a_g["cells"]}
    assert set(cells_a_g.values()) == {memory.JOIN_CELL_COVERAGE_GAP}
    assert pair_a_g["remediation_evidence"] is False
    assert pair_a_g["no_remediation_inference_from_absence"] is True


def test_t2_join_freshness_envelope_expired_is_stale_never_current():
    store = org_store("acme")

    def run(ttl, now):
        return run_engine(org="acme", store=store, now_epoch=now,
                          t2_join_ttl_epochs=ttl, observations=[
            observation(M + 10, source_ref="obs:a",
                        source_session="session:a"),
            observation(M + 60, source_ref="obs:b",
                        source_session="session:b"),
        ])[0]

    # coverage window [M+10, M+60]; eval at M+200 => 140 > ttl 100 -> EXPIRED,
    # and an expired envelope renders the projection STALE, never current
    out1 = run(ttl=100, now=M + 200)
    assert out1.t2_join_written == 1
    join = join_records(store)[0]
    payload = join.semantic_payload
    assert payload["coverage_to_epoch"] == M + 60
    assert payload["expired"] is True
    assert payload["stale"] is True
    assert payload["ttl_epochs"] == 100
    # frozen at derivation: replaying the same inputs re-derives the SAME join
    # (reconcile, 0 written) and the stale flag never flips back
    digests = {r.observation_id: canonical_payload_digest(r)
               for r in store.records()}
    out2 = run(ttl=100, now=M + 200)
    assert out2.t2_join_written == 0
    assert out2.t2_join_reconciled == 1
    assert len(join_records(store)) == 1
    for rec in store.records():
        assert canonical_payload_digest(rec) == digests[rec.observation_id]
    assert store.integrity_conflicts() == ()
    # a NEWER ledger for session:b extends the coverage window; the RENEWED edge
    # is current while the OLD expired projection stays durable-but-stale
    run_engine(org="acme", store=store, now_epoch=M + 200,
               t2_join_ttl_epochs=100, observations=[
        observation(M + 150, source_ref="obs:b2",
                    source_session="session:b",
                    cells={"tls.version": "1.4", "tls.enabled": True}),
    ])
    current = current_t2_join(store, session_a="session:a",
                              session_b="session:b")
    assert current.semantic_payload["coverage_to_epoch"] == M + 150
    assert current.semantic_payload["expired"] is False
    assert current.semantic_payload["stale"] is False
    assert current.semantic_payload["source_lineage"][
        "later_observed_at_epoch"] == M + 150
    stale = [j for j in join_records(store)
             if j.semantic_payload["coverage_to_epoch"] == M + 60][0]
    assert stale.observation_id != current.observation_id
    assert stale.semantic_payload["stale"] is True
    assert current_t2_join(store, session_a="session:a",
                           session_b="session:b") is current


def test_t2_join_replay_reconciles_with_zero_growth():
    store = org_store("acme")
    obs = [
        observation(M + 10, source_ref="obs:a", source_session="session:a"),
        observation(M + 60, source_ref="obs:b", source_session="session:b"),
    ]
    out1, _ = run_engine(org="acme", store=store, observations=obs)
    assert out1.t2_join_written == 1
    assert out1.t2_join_reconciled == 0
    digests = {r.observation_id: canonical_payload_digest(r)
               for r in store.records()}
    count_before = store.record_count()
    out2, _ = run_engine(org="acme", store=store, observations=obs)
    assert out2.t2_join_written == 0
    assert out2.t2_join_reconciled == 1
    assert store.record_count() == count_before
    assert len(join_records(store)) == 1
    for rec in store.records():
        assert canonical_payload_digest(rec) == digests[rec.observation_id]
    assert store.integrity_conflicts() == ()


def test_t2_join_never_finding_never_recorrelatable():
    store = org_store("acme")
    run_engine(org="acme", store=store, observations=[
        observation(M + 10, source_ref="obs:a", source_session="session:a"),
        observation(M + 60, source_ref="obs:b", source_session="session:b"),
    ])
    join = join_records(store)[0]
    assert is_fabric_decision_record(join)
    assert render_as_security_finding(join) is False
    assert not source_finding(join)
    # derived T2 joins are excluded from any later correlation pass
    eligible, reason = correlation._correlation_eligible(  # noqa: SLF001
        join, session_ref=join.session_ref)
    assert eligible is False
    assert reason == "organization_memory_t2_join"


def test_t2_join_app_path_durable_across_restart(tmp_path, monkeypatch):
    org = "acme"
    sid, fake_memory_path = _monkey_app_context(
        monkeypatch, tmp_path, org, [
            observation(M + 10, source_ref="obs:a",
                        source_session="session:alpha"),
            observation(M + 60, source_ref="obs:b",
                        source_session="session:beta"),
        ],
    )
    result = app.run_capability(memory.OPERATION_ID, "https://t.test")
    assert result.terminal_state == "COMPLETED"
    assert result.record_count == 8   # 1 identity + 2 ledgers + 1 T2 join + 4 finding lineage
    assert result.finding_count == 0
    store = RecordStore(session_ref=sid, store_path=fake_memory_path(org))
    assert len(join_records(store)) == 1

    # a FRESH process re-opening the same durable store still sees the join
    boot2 = RecordStore(session_ref=sid, store_path=fake_memory_path(org))
    assert len(join_records(boot2)) == 1
    assert boot2.integrity_conflicts() == ()

    # replaying the same app observations re-derives the SAME join (0 written)
    _monkey_app_context(monkeypatch, tmp_path, org, [
        observation(M + 10, source_ref="obs:a",
                    source_session="session:alpha"),
        observation(M + 60, source_ref="obs:b",
                    source_session="session:beta"),
    ])
    replay = app.run_capability(memory.OPERATION_ID, "https://t.test")
    assert replay.record_count == 0
    assert len(join_records(boot2)) == 1


# ---------------------------------------------------------------------------
# G. Finding lineage across sessions (P12-04, DT-004 / SQ-VER-001..010 /
#    SQ-REM-012)
# ---------------------------------------------------------------------------


def lineage_records(store):
    return sorted(
        (r for r in store.records() if is_finding_lineage_derived(r)),
        key=lambda r: (r.semantic_payload["observed_at_epoch"],
                       r.semantic_payload["condition"]),
    )


def current_lineage(store, *, condition):
    """Read-side current persistence claim = the LATEST record for a condition."""
    best = None
    for rec in lineage_records(store):
        if rec.semantic_payload["condition"] != condition:
            continue
        if best is None or rec.semantic_payload["observed_at_epoch"] > \
                best.semantic_payload["observed_at_epoch"]:
            best = rec
    return best


def test_lineage_state_machine_across_sessions_with_proving_refs():
    """A condition persists across sessions with PROVING session ids + refs +
    durable observation ids: current -> retested -> (untested gap: NO record) ->
    remediated (explicit TESTED absence) -> (untested gap: NO record) -> regressed."""
    store = org_store("acme")
    tc = ("patch.level", "services")

    r1, _ = run_engine(org="acme", store=store, observations=[
        observation(M + 200, cells={"patch.level": "1", "services": "web"},
                    tested_cells=tc, source_ref="obs:one",
                    source_session="session:se-one"),
    ])
    assert r1.finding_lineage_written == 2
    assert r1.finding_lineage_reconciled == 0

    r2, _ = run_engine(org="acme", store=store, observations=[
        observation(M + 260, cells={"patch.level": "1", "services": "web"},
                    tested_cells=tc, source_ref="obs:two",
                    source_session="session:se-two"),
    ])
    assert r2.finding_lineage_written == 2
    assert r2.finding_lineage_reconciled == 2

    # UNTESTED gap round: emits NO lineage record (coverage gap is never
    # resolution) and leaves the prior states standing.
    r3, _ = run_engine(org="acme", store=store, observations=[
        observation(M + 320, tested=False, tested_cells=(),
                    cells={}, source_ref="obs:gap",
                    source_session="session:se-three"),
    ])
    assert r3.finding_lineage_written == 0
    assert r3.finding_lineage_reconciled == 4
    assert len(lineage_records(store)) == 4

    # Explicit TESTED absence of patch.level -> REMEDIATED (proving se-four);
    # services stays present -> RETESTED.
    r4, _ = run_engine(org="acme", store=store, observations=[
        observation(M + 380, cells={"services": "web"}, tested_cells=tc,
                    source_ref="obs:four", source_session="session:se-four"),
    ])
    assert r4.finding_lineage_written == 2
    assert r4.finding_lineage_reconciled == 4

    # UNTESTED after remediation: STILL no record (stands), no resolution noise.
    r5, _ = run_engine(org="acme", store=store, observations=[
        observation(M + 440, tested=False, tested_cells=(),
                    cells={}, source_ref="obs:gap2",
                    source_session="session:se-five"),
    ])
    assert r5.finding_lineage_written == 0
    assert r5.finding_lineage_reconciled == 6

    # patch.level resurfaces -> REGRESSED (proving se-six).
    r6, _ = run_engine(org="acme", store=store, observations=[
        observation(M + 460, cells={"patch.level": "1", "services": "web"},
                    tested_cells=tc, source_ref="obs:six",
                    source_session="session:se-six"),
    ])
    assert r6.finding_lineage_written == 2
    assert r6.finding_lineage_reconciled == 6
    assert len(lineage_records(store)) == 8

    by_condition: dict[str, list] = {}
    for rec in lineage_records(store):
        by_condition.setdefault(rec.semantic_payload["condition"], []).append(
            rec.semantic_payload)
    states = {c: [p["state"] for p in ps]
              for c, ps in by_condition.items()}
    assert states["patch.level"] == [
        memory.CONDITION_STATE_CURRENT,
        memory.CONDITION_STATE_RETESTED,
        memory.CONDITION_STATE_REMEDIATED,
        memory.CONDITION_STATE_REGRESSED,
    ]
    assert states["services"] == [
        memory.CONDITION_STATE_CURRENT,
        memory.CONDITION_STATE_RETESTED,
        memory.CONDITION_STATE_RETESTED,
        memory.CONDITION_STATE_RETESTED,
    ]

    # patch.level PROVING sessions + refs point at the proving rounds in order
    p = by_condition["patch.level"]
    assert [x["proving_session_ref"] for x in p] == [
        "session:se-one", "session:se-two", "session:se-four", "session:se-six",
    ]
    assert [x["proving_observation_ref"] for x in p] == [
        "obs:one", "obs:two", "obs:four", "obs:six",
    ]
    ledger_ids = {r.observation_id for r in ledger_records(store)}
    for x in p + by_condition["services"]:
        # the proving observation id is the DURABLE change-ledger record of the
        # proving round (evidence preserved, not re-derived away)
        assert x["proving_observation_id"] in ledger_ids

    # chain through time: prior_lineage_id points at the prior lineage record
    # and prior_state mirrors the prior record's state
    chain = sorted(
        (r for r in lineage_records(store)
         if r.semantic_payload["condition"] == "patch.level"),
        key=lambda r: r.semantic_payload["observed_at_epoch"],
    )
    for index, rec in enumerate(chain):
        assert rec.semantic_payload["prior_lineage_id"] == (
            chain[index - 1].observation_id if index else None)
        assert rec.semantic_payload["prior_state"] == (
            chain[index - 1].semantic_payload["state"] if index else None)
    # accumulated lineage sessions walk through time (persisting every PROVING
    # session, deduplicated + sorted deterministically -- not assumed oldest-first)
    def lineage_sessions_of(condition):
        return sorted(set(by_condition[condition][0]["lineage_sessions"]) |
                      set(by_condition[condition][1]["lineage_sessions"]) |
                      set(by_condition[condition][2]["lineage_sessions"]) |
                      set(by_condition[condition][3]["lineage_sessions"]))

    assert by_condition["patch.level"][0]["lineage_sessions"] == \
        ["session:se-one"]
    assert by_condition["patch.level"][1]["lineage_sessions"] == \
        ["session:se-one", "session:se-two"]
    assert by_condition["patch.level"][2]["lineage_sessions"] == \
        sorted(["session:se-one", "session:se-two", "session:se-four"])
    assert set(by_condition["patch.level"][2]["lineage_sessions"]) == \
        {"session:se-one", "session:se-two", "session:se-four"}
    assert by_condition["patch.level"][3]["lineage_sessions"] == \
        sorted(["session:se-one", "session:se-two", "session:se-four",
                "session:se-six"])
    assert {s for s in lineage_sessions_of("patch.level")} == \
        {"session:se-one", "session:se-two", "session:se-four",
         "session:se-six"}
    # coverage_from stays FROZEN at the first-proven epoch across the chain
    assert all(x["coverage_from_epoch"] == M + 200 for x in
               by_condition["patch.level"] + by_condition["services"])
    # recurring flags: first proof not recurring; every later present proof --
    # and the regression -- is a recurrence (never lifts confidence)
    assert [x["recurring"] for x in by_condition["patch.level"]] == \
        [False, True, False, True]
    assert [x["recurring"] for x in by_condition["services"]] == \
        [False, True, True, True]


def test_lineage_untested_gap_and_reconfirmed_remediation_and_never_present():
    store = org_store("acme")

    def run(obs):
        return run_engine(org="acme", store=store, observations=obs)[0]

    run([observation(M + 10, cells={"patch.level": "1"}, tested_cells=("patch.level",),
                     source_ref="obs:1", source_session="session:s1")])
    # untested gap BETWEEN present rounds: no new record, prior state stands
    run([observation(M + 60, tested=False, tested_cells=(), cells={},
                     source_ref="obs:gap", source_session="session:s2")])
    assert len(lineage_records(store)) == 1
    # explicit TESTED absence -> REMEDIATED (new proving session s3)
    run([observation(M + 110, tested_cells=("patch.level",), cells={},
                     source_ref="obs:3", source_session="session:s3")])
    # untested gap AFTER remediation: no record, remediation stands
    run([observation(M + 160, tested=False, tested_cells=(), cells={},
                     source_ref="obs:gap2", source_session="session:s4")])
    # re-proving the SAME tested absence stays REMEDIATED with a NEW proving
    # session (the delta is UNCHANGED, not REMOVED -- the state machine reads
    # PRESENCE, not delta kind, so a re-confirmed absence never regresses)
    run([observation(M + 210, tested_cells=("patch.level",), cells={},
                     source_ref="obs:5", source_session="session:s5")])
    states = [p["state"] for p in
              [r.semantic_payload for r in lineage_records(store)]]
    assert states == [memory.CONDITION_STATE_CURRENT,
                      memory.CONDITION_STATE_REMEDIATED,
                      memory.CONDITION_STATE_REMEDIATED]
    proving_sessions = [p["proving_session_ref"] for p in
                        (r.semantic_payload for r in lineage_records(store))]
    assert proving_sessions == ["session:s1", "session:s3", "session:s5"]
    # the READ-side current claim is the LATEST persistence record (remediation
    # stands; the coverage gaps emitted nothing to displace it)
    assert current_lineage(store, condition="patch.level").semantic_payload[
        "proving_session_ref"] == "session:s5"
    assert current_lineage(store, condition="patch.level").semantic_payload[
        "state"] == memory.CONDITION_STATE_REMEDIATED

    # a NEVER-present condition that is TESTED absent invents no persistence
    # claim (no remediation of something that never was; no active CURRENT)
    before = len(lineage_records(store))
    run([observation(M + 260, tested_cells=("funding.deprecated",), cells={},
                     source_ref="obs:new", source_session="session:s6")])
    assert len(lineage_records(store)) == before     # no record for the never-present cell
    # the FIRST time the condition is actually PRESENT -> CURRENT (first proof)
    run([observation(M + 310, cells={"funding.deprecated": False},
                     tested_cells=("funding.deprecated",),
                     source_ref="obs:new2", source_session="session:s7")])
    current = current_lineage(store, condition="funding.deprecated")
    assert current.semantic_payload["state"] == memory.CONDITION_STATE_CURRENT
    assert current.semantic_payload["proving_session_ref"] == "session:s7"


def test_lineage_recurrence_never_inflates_confidence():
    store = org_store("acme")
    # many consecuitive present proofs all from a hypothesis-tier source: the
    # running WEAKEST authority never lifts and never becomes observed
    for n in range(1, 6):
        run_engine(org="acme", store=store, observations=[
            observation(M + 10 * n, cells={"cve.known": True},
                        tested_cells=("cve.known",), source_ref=f"obs:{n}",
                        source_session=f"session:s{n}",
                        source_authority="hypothesis"),
        ])
    records = lineage_records(store)
    assert len(records) == 5
    states = [p["state"] for p in (r.semantic_payload for r in records)]
    assert states == [memory.CONDITION_STATE_CURRENT] + \
        [memory.CONDITION_STATE_RETESTED] * 4
    assert all(r.semantic_payload["projection_authority"] == "hypothesis"
               for r in records)
    assert all(r.semantic_payload["recurring"] is True for r in records[1:])
    assert all(r.truth_authority_ceiling != "observed" for r in records)
    # even when a LATER source is observed, the running weakest stays hypothesis
    run_engine(org="acme", store=store, observations=[
        observation(M + 110, cells={"cve.known": True},
                    tested_cells=("cve.known",), source_ref="obs:obs",
                    source_session="session:s-observed",
                    source_authority="observed"),
    ])
    last = lineage_records(store)[-1]
    assert last.semantic_payload["projection_authority"] == "hypothesis"
    assert last.truth_authority_ceiling == "hypothesis"
    assert last.semantic_payload["proving_session_ref"] == "session:s-observed"


def test_lineage_preserves_evidence_and_replay_is_byte_identical():
    store = org_store("acme")
    obs_a = [observation(M + 10, cells={"patch.level": "1"},
                         tested_cells=("patch.level",), source_ref="obs:a",
                         source_session="session:a")]
    obs_b = [observation(M + 60, cells={"patch.level": "1"},
                         tested_cells=("patch.level",), source_ref="obs:b",
                         source_session="session:b")]
    first, _ = run_engine(org="acme", store=store, observations=obs_a + obs_b)
    assert first.finding_lineage_written == 2
    assert first.finding_lineage_reconciled == 0
    digests = {r.observation_id: canonical_payload_digest(r)
               for r in store.records()}
    replay, _ = run_engine(org="acme", store=store, observations=obs_a + obs_b)
    assert replay.finding_lineage_written == 0
    assert replay.finding_lineage_reconciled == 2
    assert store.record_count() == len(digests)
    for rec in store.records():
        assert canonical_payload_digest(rec) == digests[rec.observation_id]
    assert store.integrity_conflicts() == ()

    # a genuinely NEW proving round appends a DISTINCT durable record that
    # chains from the latest lineage record (never an IntegrityConflictError)
    third, _ = run_engine(org="acme", store=store, observations=[
        observation(M + 120, cells={"patch.level": "1"},
                    tested_cells=("patch.level",), source_ref="obs:c",
                    source_session="session:c"),
    ])
    assert third.finding_lineage_written == 1
    records = lineage_records(store)
    assert len(records) == 3
    assert records[1].semantic_payload["prior_lineage_id"] == \
        records[0].observation_id
    assert records[2].semantic_payload["prior_lineage_id"] == \
        records[1].observation_id
    assert records[2].semantic_payload["proving_session_ref"] == "session:c"
    assert records[2].semantic_payload["prior_state"] == memory.CONDITION_STATE_RETESTED


def test_lineage_freshness_envelope_frozen_at_derivation():
    store = org_store("acme")

    def run(obs, ttl=100, now=M + 200):
        return run_engine(org="acme", store=store, now_epoch=now,
                          finding_lineage_ttl_epochs=ttl,
                          observations=obs)[0]

    obs = [observation(M + 10, cells={"patch.level": "1"},
                       tested_cells=("patch.level",), source_ref="obs:1",
                       source_session="session:s1")]
    # first derivation with a small ttl against an OLD coverage window: EXPIRED
    # -> STALE -> never current
    out1 = run(obs)
    assert out1.finding_lineage_written == 1
    rec = lineage_records(store)[0]
    payload = rec.semantic_payload
    assert payload["coverage_to_epoch"] == M + 10
    assert payload["expired"] is True
    assert payload["stale"] is True
    assert payload["ttl_epochs"] == 100
    # FROZEN at derivation: replaying the same run reconciles (0 written) and
    # the stale flag never flips (a replay can never resurrect the envelope)
    digests = {r.observation_id: canonical_payload_digest(r)
               for r in store.records()}
    run(obs)
    assert len(lineage_records(store)) == 1
    assert lineage_records(store)[0].semantic_payload["stale"] is True
    for rec2 in store.records():
        assert canonical_payload_digest(rec2) == digests[rec2.observation_id]
    # a NEWER round derived at a FRESH envelope is current; the OLD stale record
    # stays durable-but-stale (both are read-time distinguishable)
    run([observation(M + 150, cells={"patch.level": "1"},
                     tested_cells=("patch.level",), source_ref="obs:2",
                     source_session="session:s2")])
    current = current_lineage(store, condition="patch.level")
    assert current.semantic_payload["observed_at_epoch"] == M + 150
    assert current.semantic_payload["expired"] is False
    assert current.semantic_payload["stale"] is False
    stale = [r for r in lineage_records(store)
             if r.semantic_payload["observed_at_epoch"] == M + 10][0]
    assert stale.semantic_payload["stale"] is True
    assert stale.observation_id != current.observation_id


def test_lineage_never_finding_never_recorrelatable():
    store = org_store("acme")
    run_engine(org="acme", store=store, observations=[
        observation(M + 10, cells={"patch.level": "1"},
                    tested_cells=("patch.level",), source_ref="obs:1",
                    source_session="session:s1"),
    ])
    rec = lineage_records(store)[0]
    assert is_fabric_decision_record(rec)
    assert render_as_security_finding(rec) is False
    assert not source_finding(rec)
    assert rec.derivation_rule_id == FINDING_LINEAGE_DERIVATION_RULE_ID
    assert rec.semantic_payload["record_type"] == \
        memory.MEMORY_RECORD_TYPE_FINDING_LINEAGE
    assert rec.semantic_payload["never_a_finding"] is True
    assert rec.semantic_payload["no_remediation_inference_from_absence"] is True
    eligible, reason = correlation._correlation_eligible(  # noqa: SLF001
        rec, session_ref=rec.session_ref)
    assert eligible is False
    assert reason == "organization_memory_finding_lineage"


def test_lineage_app_path_durable_across_restart(tmp_path, monkeypatch):
    """Lineage chains survive a FRESH process re-opening the same org store."""
    org = "acme"
    sid, fake_memory_path = _monkey_app_context(
        monkeypatch, tmp_path, org, [
            observation(M + 10, cells={"patch.level": "1"},
                        tested_cells=("patch.level",), source_ref="obs:a",
                        source_session="session:alpha"),
            observation(M + 60, cells={"patch.level": "1"},
                        tested_cells=("patch.level",), source_ref="obs:b",
                        source_session="session:beta"),
        ],
    )
    result = app.run_capability(memory.OPERATION_ID, "https://t.test")
    # 1 identity + 2 ledgers + 1 T2 join (alpha/beta) + 2 finding lineage
    assert result.record_count == 6
    assert result.finding_count == 0
    store = RecordStore(session_ref=sid, store_path=fake_memory_path(org))
    assert len(lineage_records(store)) == 2

    # a FRESH process re-opening the same durable store still sees the chain
    boot2 = RecordStore(session_ref=sid, store_path=fake_memory_path(org))
    assert len(lineage_records(boot2)) == 2
    assert boot2.integrity_conflicts() == ()

    # a NEWER round through the REAL conduit appends a lineage record that
    # CHAINS from the reloaded durable prior
    _monkey_app_context(
        monkeypatch, tmp_path, org, [
            observation(M + 120, cells={"patch.level": "1"},
                        tested_cells=("patch.level",), source_ref="obs:c",
                        source_session="session:gamma"),
        ],
    )
    later = app.run_capability(memory.OPERATION_ID, "https://t.test")
    # NEW ledger gamma + 2 NEW T2 joins + 1 NEW lineage
    assert later.record_count == 4
    # a FRESH store re-opened on the SAME durable path (a new boot) sees the
    # appended lineage chain from the reloaded durable prior
    after = RecordStore(session_ref=sid, store_path=fake_memory_path(org))
    records = lineage_records(after)
    assert len(records) == 3
    assert records[2].semantic_payload["prior_lineage_id"] == records[1].observation_id
    assert records[2].semantic_payload["state"] == memory.CONDITION_STATE_RETESTED
    assert records[2].semantic_payload["proving_session_ref"] == "session:gamma"

    # replaying the same round appends NOTHING (0 written; lineage reconciles)
    replay = app.run_capability(memory.OPERATION_ID, "https://t.test")
    assert replay.record_count == 0
    after_replay = RecordStore(session_ref=sid,
                               store_path=fake_memory_path(org))
    assert len(lineage_records(after_replay)) == 3


# ---------------------------------------------------------------------------
# H. Derivation-only feed & persistence invariant (P12-05, DT-011 / P0-07 /
#    XDOM-014 / RISK-014)
# ---------------------------------------------------------------------------


_DISPLAY = dict(
    execution_ref="exec:osm",
    execution_attempt_id="at:osm",
    provider_id=memory.PROVIDER_ID,
    adapter_id=memory.ADAPTER_ID,
    provider_version=memory.PROVIDER_VERSION,
    adapter_version=memory.ADAPTER_VERSION,
    normalizer_schema_version="1.0.0",
)


def test_p12_05_replay_preserves_captured_evaluation_time():
    store = org_store("acme")
    sessions = [
        observation(M + 10, source_ref="obs:1", source_session="session:alpha"),
        observation(M + 60, cells={"tls.version": "1.3", "tls.enabled": True},
                    source_ref="obs:2", source_session="session:beta"),
    ]
    first, _ = run_engine(org="acme", store=store, observations=sessions,
                          now_epoch=M + 500)
    assert first.record_count == 8   # identity + 2 ledgers + 1 T2 join + 4 lineage
    digests = {r.observation_id: canonical_payload_digest(r)
               for r in store.records()}
    joins = [r for r in store.records() if is_t2_join_derived(r)]
    lineage = lineage_records(store)
    assert len(joins) == 1 and len(lineage) == 4
    captured_epochs = {
        r.observation_id: (r.semantic_payload.get("memory_evaluated_at_epoch")
                           or r.semantic_payload.get("evaluated_at_epoch"))
        for r in store.records()
    }

    # replay at a LATER evaluation instant under the SAME execution identity
    replay, _ = run_engine(org="acme", store=store, observations=sessions,
                           now_epoch=M + 1000)
    assert replay.record_count == 0
    assert replay.ledger_reconciled == 2
    assert replay.t2_join_reconciled == 1
    assert replay.finding_lineage_reconciled == len(lineage)
    for rec in store.records():
        # byte-identical durable payloads: capture time is FROZEN at the FIRST
        # derivation and never rewritten by the replay (P12-05 check 2)
        assert canonical_payload_digest(rec) == digests[rec.observation_id]
        assert (rec.semantic_payload.get("memory_evaluated_at_epoch")
                or rec.semantic_payload.get("evaluated_at_epoch")) == \
            captured_epochs[rec.observation_id]
    assert store.integrity_conflicts() == ()

    # a FRESH re-derivation of the SAME durable sources at M+1000 is
    # reconciliation-EQUIVALENT (capture-time fields masked) yet carries a
    # DIFFERENT capture instant — the durable record keeps the FIRST, the fresh
    # one proves the semantic content itself never changed.
    display = {**_DISPLAY, "record_store_session_ref": store.session_ref}
    key = memory.canonical_asset_key(org_boundary="acme", asset_type="host",
                                     asset_name="Web-01")
    fresh_joins = memory.compute_t2_joins(
        store=store, canonical_key=key, org_boundary="acme",
        asset_type="host", asset_name="Web-01", canonical_asset_name="web-01",
        evaluated_at_epoch=M + 1000, ttl_epochs=memory.T2_JOIN_TTL_DEFAULT_EPOCHS,
    )
    for decision in fresh_joins:
        rec = memory.build_t2_join_record(decision=decision, **display)
        durable = store.get(rec.observation_id)
        assert durable is not None
        assert rec.semantic_payload["memory_evaluated_at_epoch"] == M + 1000
        assert durable.semantic_payload["memory_evaluated_at_epoch"] == M + 500
        assert persistence_equivalence_digest(rec) == \
            persistence_equivalence_digest(durable)
        assert canonical_payload_digest(rec) != canonical_payload_digest(durable)

    fresh_lineage = memory.compute_finding_lineage(
        store=store, canonical_key=key, org_boundary="acme",
        asset_type="host", asset_name="Web-01", canonical_asset_name="web-01",
        evaluated_at_epoch=M + 1000,
        ttl_epochs=memory.FINDING_LINEAGE_TTL_DEFAULT_EPOCHS,
    )
    for decision in fresh_lineage:
        rec = memory.build_finding_lineage_record(decision=decision, **display)
        durable = store.get(rec.observation_id)
        assert durable is not None
        assert rec.semantic_payload["memory_evaluated_at_epoch"] == M + 1000
        assert durable.semantic_payload["memory_evaluated_at_epoch"] == M + 500
        assert persistence_equivalence_digest(rec) == \
            persistence_equivalence_digest(durable)


def test_p12_05_reconcile_rejects_changed_semantics_never_silent():
    store = org_store("acme")
    run_engine(org="acme", store=store, observations=[
        observation(M + 10, source_ref="obs:1"),
    ])
    ledger = ledger_records(store)[0]
    original_state = dict(ledger.semantic_payload["cells_state"])

    # reconciliation-equivalent re-derivation: same durable id + semantics
    assert reconcile_derived_record(store, ledger) is False
    assert store.get(ledger.observation_id) is ledger
    assert store.integrity_conflicts() == ()

    # CHANGED semantic content under the SAME durable id -> the integrity
    # conflict (never a silent acceptance, never a last-write-wins overwrite)
    tampered = replace(
        ledger,
        semantic_payload={**ledger.semantic_payload,
                          "cells_state": {**original_state,
                                          "tls.version": "9.9"}},
    )
    assert tampered.observation_id == ledger.observation_id
    with pytest.raises(IntegrityConflictError):
        reconcile_derived_record(store, tampered)
    assert store.get(ledger.observation_id).semantic_payload["cells_state"] == \
        original_state


def test_p12_05_identity_anchor_never_rebases():
    store = org_store("acme")
    first, _ = run_engine(org="acme", store=store, observations=[
        observation(M + 10, source_ref="obs:1"),
    ])
    assert first.identity_written == 1
    later, _ = run_engine(org="acme", store=store, observations=[
        observation(M + 90, cells={"tls.version": "1.3", "tls.enabled": True},
                    source_ref="obs:2"),
    ])
    assert later.identity_reconciled == 1 and later.identity_written == 0
    ids = identity_records(store)
    assert len(ids) == 1
    assert ids[0].semantic_payload["first_observed_in_memory_at_epoch"] == M + 10
    assert store.integrity_conflicts() == ()


def test_p12_05_backfilled_earlier_round_is_supported_and_preserves_history():
    """Out-of-order ingestion of a NEW EARLIER round (a backfill) is legitimate
    and SUPPORTED (P12-05): the backfilled round gets its own DISTINCT identity,
    its own change-ledger edge, and its own finding-lineage revision -- while
    the established lineage records whose chain it re-baselines are PRESERVED
    (frozen at their FIRST derivation, byte-identical, never rewritten). An
    IntegrityConflictError is NEVER raised for a backfill, integrity_conflicts()
    stays empty, and verify_derivation_sources stays clean. The conflict is
    reserved for incompatible payloads claiming the SAME existing identity.
    """
    store = org_store("acme")
    run_engine(org="acme", store=store, observations=[
        observation(M + 100, source_ref="obs:head"),
    ])
    lineages_before = lineage_records(store)
    assert {p["observed_at_epoch"] for p in
            (r.semantic_payload for r in lineages_before)} >= {M + 100}
    head_records = {r.observation_id for r in store.records()}
    head_digests = {r.observation_id: canonical_payload_digest(r)
                    for r in store.records()}
    # the backfill derives its OWN distinct revision; NO conflict, no rewrite
    run_engine(org="acme", store=store, observations=[
        observation(M + 40, source_ref="obs:backfill"),
    ])
    assert store.integrity_conflicts() == ()
    led = ledger_records(store)
    assert len(led) == 2
    assert {p["observed_at_epoch"] for p in (r.semantic_payload for r in led)} \
        == {M + 40, M + 100}
    # the backfilled round proved the SAME condition -> its own CURRENT revision
    # the default observation carries two tested cells (tls.version +
    # tls.enabled), so each tested round proves TWO conditions.
    backfill_lineage = [r for r in lineage_records(store)
                        if r.semantic_payload["proving_observation_ref"]
                        == "obs:backfill"]
    assert len(backfill_lineage) == 2
    assert backfill_lineage[0].semantic_payload["state"] \
        == memory.CONDITION_STATE_CURRENT
    assert backfill_lineage[0].semantic_payload["prior_state"] is None
    # OLD records are untouched: every durable record still exists byte-identical
    assert {r.observation_id for r in store.records()} >= head_records
    for rid in head_records:
        assert canonical_payload_digest(store.get(rid)) == head_digests[rid]
    # the head lineage record (re-baselined current -> retested) is PRESERVED
    head_lineage_digests = {
        r.observation_id: canonical_payload_digest(r)
        for r in lineages_before
    }
    for rid, digest in head_lineage_digests.items():
        assert canonical_payload_digest(store.get(rid)) == digest
    assert list(memory.verify_derivation_sources(store)) == []


def test_p12_05_backfill_app_path_supported_without_partial_writes(
        tmp_path, monkeypatch):
    """Bounded APPLICATION-PATH regression (out-of-order backfill, P12-05).

    A NEW earlier round submitted through the REAL conduit
    (``app.run_capability`` -> engine -> durable org store) AFTER later state was
    already persisted is legitimate out-of-order ingestion: it derives its OWN
    distinct revision and the previously-established lineage records whose chain
    it re-baselines stay BYTE-identical -- no IntegrityConflictError, no partial
    writes or state changes to existing records, integrity_conflicts() empty, and
    verify_derivation_sources stays clean.
    """
    org = "acme"
    obs_head = observation(M + 100, source_ref="obs:head")
    r1, fake_memory_path, sid = _run_app_memory(
        monkeypatch, tmp_path, org, [obs_head],
    )
    assert r1.record_count == 4   # 1 identity + 1 ledger + 2 finding lineage

    def reload_store():
        return RecordStore(session_ref=sid, store_path=fake_memory_path(org))

    head_records = {r.observation_id: r for r in reload_store().records()}
    head_digests = {rid: canonical_payload_digest(r)
                    for rid, r in head_records.items()}

    # submit a NEW EARLIER round through the same conduit (out-of-order backfill)
    r2, _, _ = _run_app_memory(
        monkeypatch, tmp_path, org,
        [observation(M + 40, source_ref="obs:backfill")],
    )
    assert r2.record_count == 3   # 1 backfilled ledger + 2 backfill lineage
    store = reload_store()
    assert store.integrity_conflicts() == ()
    assert list(memory.verify_derivation_sources(store)) == []
    # the backfill derived its OWN distinct ledger + lineage revision
    assert {p["observed_at_epoch"] for p in
            (r.semantic_payload for r in ledger_records(store))} \
        == {M + 40, M + 100}
    backfill_lineage = [
        r for r in lineage_records(store)
        if r.semantic_payload["proving_observation_ref"] == "obs:backfill"
    ]
    assert len(backfill_lineage) == 2
    assert all(r.semantic_payload["state"] == memory.CONDITION_STATE_CURRENT
               and r.semantic_payload["prior_state"] is None
               for r in backfill_lineage)
    # NO partial writes / state changes: every pre-existing durable record is
    # still present and byte-identical (the re-baselined head lineage is
    # PRESERVED, never rewritten -- current -> retested is not applied to it)
    assert {r.observation_id for r in store.records()} >= set(head_records)
    for rid, rid_rec in head_records.items():
        assert canonical_payload_digest(rid_rec) == head_digests[rid]
    head_lineage = [r for r in store.records()
                    if is_finding_lineage_derived(r)]
    assert all(p["state"] == memory.CONDITION_STATE_CURRENT
               for p in (r.semantic_payload for r in head_lineage))


def test_p12_05_source_ledger_digests_provenance_and_verification():
    store = org_store("acme")
    observations = [
        observation(M + 10, source_ref="obs:1", source_session="session:alpha"),
        observation(M + 60, cells={"tls.version": "1.3", "tls.enabled": True},
                    source_ref="obs:2", source_session="session:gamma"),
        observation(M + 120, cells={"tls.version": "1.4", "tls.enabled": True},
                    source_ref="obs:3", source_session="session:gamma"),
    ]
    run_engine(org="acme", store=store, observations=observations)
    ledgers = ledger_records(store)
    joins = [r for r in store.records() if is_t2_join_derived(r)]
    lineage = lineage_records(store)
    assert len(joins) == 1 and len(lineage) == 6   # 3 rounds x 2 conditions
    ledger_by_id = {r.observation_id: r for r in ledgers}

    # every change-ledger record (except the head) references its source entry
    for rec in ledgers[1:]:
        refs = dict(rec.semantic_payload["source_ledger_digests"])
        assert len(refs) == 1
        (src_id, digest), = refs.items()
        src = ledger_by_id[src_id]
        assert src.semantic_payload["observed_at_epoch"] < \
            rec.semantic_payload["observed_at_epoch"]
        assert digest == canonical_payload_digest(src)

    # every join references BOTH source change-ledger entries with matching
    # digests (derivable, rebuildable, and tamper-detected)
    for join in joins:
        refs = dict(join.semantic_payload["source_ledger_digests"])
        lp = join.semantic_payload["source_lineage"]
        assert set(refs) == {lp["earlier_observation_id"],
                             lp["later_observation_id"]}
        for src_id, digest in refs.items():
            assert ledger_by_id[src_id].derivation_rule_id == \
                CHANGE_LEDGER_DERIVATION_RULE_ID
            assert digest == canonical_payload_digest(ledger_by_id[src_id])

    # every lineage record references its PROVING change-ledger entry
    for rec in lineage:
        refs = dict(rec.semantic_payload["source_ledger_digests"])
        proving = rec.semantic_payload["proving_observation_id"]
        assert set(refs) == {proving}
        assert refs[proving] == canonical_payload_digest(ledger_by_id[proving])

    # derived from the same durable sources -> the audit is clean, and
    # REBUILDING from those sources reproduces the stored projections
    assert memory.verify_derivation_sources(store) == ()
    key = memory.canonical_asset_key(org_boundary="acme", asset_type="host",
                                     asset_name="Web-01")
    rebuilt = memory.compute_finding_lineage(
        store=store, canonical_key=key, org_boundary="acme",
        asset_type="host", asset_name="Web-01", canonical_asset_name="web-01",
        evaluated_at_epoch=M + 999, ttl_epochs=memory.FINDING_LINEAGE_TTL_DEFAULT_EPOCHS,
    )
    durable_lines = {r.semantic_payload["proving_observation_id"]: r
                     for r in lineage}
    for decision in rebuilt:
        durable = durable_lines[decision.proving_observation_id]
        assert decision.source_ledger_digests == tuple(
            durable.semantic_payload["source_ledger_digests"].items())

    # TAMPER simulation: silently editing a source ledger cell UNSEATS the
    # audit — every projection that referenced it is reported
    ledgers[0].semantic_payload["cells_state"]["tls.version"] = "9.9"
    violations = memory.verify_derivation_sources(store)
    assert violations
    assert any(ledgers[0].observation_id in v for v in violations)


def test_p12_05_no_materialized_raw_session_copies():
    store = org_store("acme")
    declared = [
        observation(M + 10, source_ref="obs:1", source_session="session:alpha"),
        observation(M + 60, cells={"tls.version": "1.3", "tls.enabled": True},
                    source_ref="obs:2", source_session="session:beta"),
    ]
    run_engine(org="acme", store=store, observations=declared)
    allowed = {ASSET_IDENTITY_DERIVATION_RULE_ID,
               CHANGE_LEDGER_DERIVATION_RULE_ID,
               T2_JOIN_DERIVATION_RULE_ID,
               FINDING_LINEAGE_DERIVATION_RULE_ID}
    assert {r.derivation_rule_id for r in store.records()} == allowed
    for rec in store.records():
        # P0-07/DT-011: materialized-DERIVED projection, WEAKEST source authority
        # (a declared hypothesis source -> never ABOVE 'derived', never 'observed')
        assert rec.semantic_payload["projection_authority"] != "observed"
        assert rec.semantic_payload["projection_authority"] in ("hypothesis",
                                                                "derived")
        assert rec.semantic_payload["never_a_finding"] is True
        assert rec.semantic_payload["auto_promoted"] is False

    def _embeds_raw(doc: dict, docs: list) -> bool:
        # True when `doc` equals any declared observation document in whole or
        # embeds one as any (nested) dict value — i.e. a RAW session copy.
        if any(doc is d or doc == d for d in docs):
            return True
        for value in doc.values():
            if isinstance(value, dict) and _embeds_raw(value, docs):
                return True
        return False

    for rec in store.records():
        assert not _embeds_raw(rec.semantic_payload, declared)


def test_p12_05_remediation_grounded_in_establishment_not_absence():
    store = org_store("acme")
    r1, _ = run_engine(org="acme", store=store, observations=[
        observation(M + 10, tested_cells=("patch.level", "os.family"),
                    cells={"patch.level": "p1", "os.family": "linux"},
                    source_ref="obs:c1"),
    ])
    r2, _ = run_engine(org="acme", store=store, observations=[
        observation(M + 30, tested_cells=("patch.level", "os.family"),
                    cells={"patch.level": "p2"}, source_ref="obs:c2"),
    ])
    led = ledger_records(store)
    assert r1.remediation_evidence is False
    assert led[0].semantic_payload["remediation_conditions"] == []
    assert led[0].semantic_payload["remediation_grounded"] is False
    assert r2.remediation_evidence is True
    assert led[1].semantic_payload["remediation_conditions"] == ["os.family"]
    assert led[1].semantic_payload["remediation_grounded"] is True

    # the remediation is GROUNDED in the previously-established finding: the
    # os.family REMEDIATED lineage record CHAINS from its prior CURRENT record
    os_lines = [r for r in lineage_records(store)
                if r.semantic_payload["condition"] == "os.family"]
    assert [r.semantic_payload["state"] for r in os_lines] == \
        [memory.CONDITION_STATE_CURRENT, memory.CONDITION_STATE_REMEDIATED]
    assert os_lines[1].semantic_payload["prior_lineage_id"] == \
        os_lines[0].observation_id

    # boundary A: the ABSENCE of a generic UNESTABLISHED cell never remediates
    r3, _ = run_engine(org="acme", store=store, observations=[
        observation(M + 50, tested_cells=("kernel.version",), cells={},
                    source_ref="obs:gap2"),
    ])
    led = ledger_records(store)
    assert r3.remediation_evidence is False
    assert led[2].semantic_payload["remediation_conditions"] == []
    assert led[2].semantic_payload["remediation_grounded"] is False
    assert not [r for r in lineage_records(store)
                if r.semantic_payload["condition"] == "kernel.version"]

    # boundary B: a cell absent WITHOUT being in the tested scope cannot
    # remediate; a later round CANNOT re-trigger remediation for the mere
    # continued absence of an already-removed / unestablished cell
    r4, _ = run_engine(org="acme", store=store, observations=[
        observation(M + 70, tested_cells=("patch.level", "os.family"),
                    cells={"patch.level": "p2"}, source_ref="obs:c3"),
    ])
    led = ledger_records(store)
    assert r4.remediation_evidence is False
    assert led[3].semantic_payload["remediation_conditions"] == []
    assert led[3].semantic_payload["remediation_grounded"] is False

    # a FRESH asset whose ONLY observation ever tests a never-present cell
    # absent produces NO remediation evidence ANYWHERE
    fresh = org_store("acme2")
    out, _ = run_engine(org="acme2", store=fresh, observations=[
        observation(M + 10, org="acme2", tested_cells=("kernel.version",),
                    cells={}, source_ref="obs:never"),
    ])
    assert out.remediation_evidence is False
    fresh_led = ledger_records(fresh)
    assert len(fresh_led) == 1
    assert fresh_led[0].semantic_payload["remediation_conditions"] == []
    assert fresh_led[0].semantic_payload["remediation_grounded"] is False
    assert lineage_records(fresh) == []
    assert memory.verify_derivation_sources(fresh) == ()


# ---------------------------------------------------------------------------
# E. P12-06 — tenant/ownership scoping, redaction, retention (DT-008/009/010)
# ---------------------------------------------------------------------------

_INTERNAL_READ_TOKENS = (
    "session_ref", "execution_ref", "execution_attempt_id", "provider_id",
    "adapter_id", "provider_version", "adapter_version",
    "normalizer_schema_version", "observation_id", "canonical_asset_key",
    "source_observation_ref", "source_session_ref", "proving_session_ref",
    "proving_observation_ref", "proving_observation_id", "prior_lineage_id",
    "earlier_observation_id", "later_observation_id", "prior_observation_id",
    "source_ledger_digests", "memory_evaluated_at_epoch", "ttl_epochs",
    "evidence_refs", "input_refs", "process_boot_id", "execution_selection",
)


def _assert_client_safe(projections):
    assert projections, "expected at least one projected record"
    for proj in projections:
        for key in proj:
            assert not any(token in key for token in _INTERNAL_READ_TOKENS), \
                f"internal field leaked into the client surface: {key!r}"


def test_p12_06_owner_scoped_refs_never_cross_owner_or_org():
    """A shared asset name never grants access across owners OR organizations."""
    assert memory.memory_session_ref("acme") == "session:orgmem:acme"
    assert memory.memory_session_ref("acme") == \
        memory.memory_session_ref("acme", None)
    assert memory.memory_session_ref("acme", "alice") == \
        "session:orgmem:acme:alice"
    assert memory.memory_session_ref("acme", "alice") != \
        memory.memory_session_ref("acme", "bob")
    assert memory.memory_session_ref("othercorp", "alice") != \
        memory.memory_session_ref("acme", "alice")
    assert memory.memory_owner_identity(None) == "anonymous"
    assert memory.memory_owner_identity("  ") == "anonymous"
    key_acme = memory.canonical_asset_key(org_boundary="acme",
                                          asset_type="host",
                                          asset_name="Web-01")
    key_biz = memory.canonical_asset_key(org_boundary="bizcorp",
                                         asset_type="host",
                                         asset_name="Web-01")
    assert key_acme != key_biz


def test_p12_06_engine_owner_gate_fails_closed_on_read_and_write():
    """A keyed identity CANNOT write another owner's store (fail closed)."""
    shared = org_store("acme")                      # legacy anonymous store
    outcome = memory.run_asset_memory_engine(
        session=None, session_ref="session:osm",
        execution_ref="exec:osm", execution_attempt_id="at:osm",
        record_store=shared, org_boundary="acme",
        observations=[observation(M + 10)],
        owner="alice",
    )
    assert outcome.terminal_state == "COMPLETED"
    assert outcome.completion_extent == EXTENT_NONE
    assert outcome.record_count == 0
    assert outcome.owner_identity == "alice"
    assert "DENIES" in outcome.status_message
    assert shared.record_count() == 0               # nothing leaked into shared

    alice = rstore(memory.memory_session_ref("acme", "alice"))
    out = memory.run_asset_memory_engine(
        session=None, session_ref="session:osm",
        execution_ref="exec:osm", execution_attempt_id="at:osm",
        record_store=alice, org_boundary="acme",
        observations=[observation(M + 10), observation(M + 60)],
        owner="alice",
    )
    assert out.owner_identity == "alice"
    assert out.completion_extent == EXTENT_FULL
    assert out.record_count >= 1
    assert alice.record_count() >= 1

    # bob cannot write (or even address) alice's store either
    denied = memory.run_asset_memory_engine(
        session=None, session_ref="session:osm",
        execution_ref="exec:osm", execution_attempt_id="at:osm",
        record_store=alice, org_boundary="acme",
        observations=[observation(M + 90)],
        owner="bob",
    )
    assert denied.record_count == 0
    assert "DENIES" in denied.status_message
    assert alice.record_count() >= 1                # alice's data untouched


def test_p12_06_read_gate_is_404_no_oracle_across_owner_and_org():
    store = org_store("acme")
    run_engine(org="acme", store=store, observations=[
        observation(M + 10), observation(M + 60),
    ])
    own = memory.owner_memory_snapshot(
        store, org_boundary="acme", principal=None,
    )
    assert own is not None
    _assert_client_safe(own)
    assert memory.owner_memory_snapshot(
        store, org_boundary="acme", principal="bob") is None   # other owner
    assert memory.owner_memory_snapshot(
        store, org_boundary="bizcorp", principal=None) is None  # other org


def test_p12_06_write_redaction_is_deterministic_and_replay_stable():
    secret_obs = observation(
        M + 10,
        tested_cells=("tls.version", "tls.enabled", "api_key", "password"),
        cells={"tls.version": "sk-abcdef0123456789", "tls.enabled": True,
               "api_key": "sk-corp-secret", "password": "hunter2"},
        note="creds token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0."
             "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
    )
    store = org_store("acme")
    out1, _ = run_engine(org="acme", store=store, observations=[secret_obs])
    assert out1.ledger_written == 1

    blob = ""
    for rec in store.records():
        blob += json.dumps(rec.semantic_payload)

    assert "sk-abcdef0123456789" not in blob
    assert "sk-corp-secret" not in blob
    assert "hunter2" not in blob
    assert "eyJhbGciOiJIUzI1NiJ9" not in blob
    assert memory.MEMORY_REDACTION_MASK in blob

    ledger = ledger_records(store)[0]
    cells = ledger.semantic_payload["cells_state"]
    assert cells["tls.version"] == memory.MEMORY_REDACTION_MASK
    assert cells["api_key"] == memory.MEMORY_REDACTION_MASK
    assert cells["password"] == memory.MEMORY_REDACTION_MASK
    assert ledger.semantic_payload["note"] == memory.MEMORY_REDACTION_MASK

    # deterministic mask -> an exact replay reconciles (0 new writes)
    out2, _ = run_engine(org="acme", store=store, observations=[secret_obs])
    assert out2.ledger_written == 0
    assert out2.ledger_reconciled == 1

    projections = memory.owner_memory_snapshot(
        store, org_boundary="acme", principal=None,
    )
    _assert_client_safe(projections)
    assert memory.MEMORY_REDACTION_MASK in json.dumps(projections)


def test_p12_06_redaction_and_owner_scoping_through_app_path_with_restart(
        tmp_path, monkeypatch):
    secret_obs = observation(
        M + 10,
        cells={"tls.version": "ghp_abcdef0123456789abcdef0123456789",
               "api_key": "sk-corp-secret", "tls.enabled": True},
        source_ref="obs:secret",
    )
    result, fake_memory_path, sid = _run_app_memory(
        monkeypatch, tmp_path, "acme", [secret_obs], principal="alice",
    )
    assert result.record_count >= 1

    # fresh-process restart recovery: reopen the OWNER-SCOPED durable store
    reloaded = RecordStore(
        session_ref=memory.memory_session_ref("acme", "alice"),
        store_path=fake_memory_path("acme", "alice"),
    )
    assert reloaded.session_ref == memory.memory_session_ref("acme", "alice")
    assert reloaded.record_count() >= 1
    blob = ""
    for rec in reloaded.records():
        blob += json.dumps(rec.semantic_payload)
    assert "ghp_" not in blob
    assert "sk-corp-secret" not in blob

    # read-side ownership: only alice sees her OWN twin; bob sees the void
    assert memory.owner_memory_snapshot(
        reloaded, org_boundary="acme", principal="alice") is not None
    assert memory.owner_memory_snapshot(
        reloaded, org_boundary="acme", principal="bob") is None
    assert memory.owner_memory_snapshot(
        reloaded, org_boundary="bizcorp", principal="alice") is None


def test_p12_06_retention_cascade_removes_orphan_citing_closure():
    store = org_store("acme")
    old = M - 10 * 86400          # 10 days old -> EXPIRED under the 2-day TTL
    recent = M - 1000
    run_engine(org="acme", store=store, observations=[
        observation(old, name="web-01", tested_cells=("tls.version",),
                    cells={"tls.version": "1.2"}, source_ref="obs:w-old"),
    ])
    run_engine(org="acme", store=store, observations=[
        observation(recent, name="web-01", tested_cells=("tls.version",),
                    cells={"os": "linux"}, source_ref="obs:w-new"),
    ])
    run_engine(org="acme", store=store, observations=[
        observation(recent, name="db-01", tested_cells=("tls.enabled",),
                    cells={"tls.enabled": True}, source_ref="obs:d1"),
    ])
    before = store.records()

    web0 = [r for r in before if is_change_ledger_derived(r)
            and r.semantic_payload["canonical_asset_name"] == "web-01"
            and r.semantic_payload["observed_at_epoch"] == old]
    assert len(web0) == 1
    web0_id = web0[0].observation_id
    db_ids = [r.observation_id for r in before if is_change_ledger_derived(r)
              and r.semantic_payload["canonical_asset_name"] == "db-01"]
    assert len(db_ids) == 1
    anchors = [r for r in before if is_asset_identity_derived(r)]
    assert len(anchors) == 2

    evicted = memory.evict_expired_memory(
        store, now_epoch=M,
        policy=memory.MemoryRetentionPolicy(ledger_ttl_epochs=2 * 86400),
    )
    assert web0_id in evicted
    anchor_ids = {r.observation_id for r in anchors}
    assert not (anchor_ids & set(evicted))          # identity anchors NEVER evicted
    retained = store.records()
    assert all(r.observation_id not in set(evicted)
               for r in retained)
    # every retained derived projection still resolves to retained sources
    assert memory.verify_derivation_sources(store) == ()
    # the fresh db-01 evidence survived
    assert any(r.observation_id == db_ids[0] for r in store.records())

    # a fresh run for the surviving asset reconciles; the expired web-01
    # lineage is NOT resurrected
    out, _ = run_engine(org="acme", store=store, observations=[
        observation(recent, name="db-01", tested_cells=("tls.enabled",),
                    cells={"tls.enabled": True}, source_ref="obs:d1"),
    ])
    assert out.record_count == 0
    assert not any(r.semantic_payload.get("canonical_asset_name") == "web-01"
                   and is_finding_lineage_derived(r) for r in store.records())


def test_p12_06_canonical_retention_policy_through_app_path_and_restart(
        tmp_path, monkeypatch):
    """Canonical MemoryRetentionPolicy() eviction survives restart, app path."""
    old = M - 400 * 86400          # 400 days old -> beyond the canonical 365d
    recent = M - 10 * 86400        # 10 days old -> retained
    web = [
        observation(old, source_ref="obs:web-old"),
        observation(recent, cells={"tls.version": "1.3", "tls.enabled": True},
                    source_ref="obs:web-new"),
        observation(recent, name="db-01", tested_cells=("tls.enabled",),
                    cells={"tls.enabled": True}, source_ref="obs:db"),
    ]
    result, fake_memory_path, sid = _run_app_memory(
        monkeypatch, tmp_path, "acme", web, principal="alice",
    )
    assert result.clean is True and result.record_count >= 1

    owner_ref = memory.memory_session_ref("acme", "alice")
    store = RecordStore(session_ref=owner_ref,
                        store_path=fake_memory_path("acme", "alice"))
    old_ledgers = [r for r in store.records() if is_change_ledger_derived(r)
                   and r.semantic_payload["canonical_asset_name"] == "web-01"
                   and r.semantic_payload["observed_at_epoch"] == old]
    assert len(old_ledgers) == 1
    db_ledgers = [r for r in store.records() if is_change_ledger_derived(r)
                  and r.semantic_payload["canonical_asset_name"] == "db-01"]
    assert len(db_ledgers) == 1
    anchors_before = {r.observation_id for r in store.records()
                      if is_asset_identity_derived(r)}
    web_derived_before = {r.observation_id for r in store.records()
                          if not is_asset_identity_derived(r)
                          and r.semantic_payload.get("canonical_asset_name")
                          == "web-01"}
    assert web_derived_before, "expected web-01 derived records to exist"

    evicted = memory.evict_expired_memory(
        store, now_epoch=M, policy=memory.MemoryRetentionPolicy(),
    )
    # the 400-day-old web-01 evidence (and its citing web-01 closure) is gone;
    # the recent db-01 evidence and the identity anchors survive
    assert old_ledgers[0].observation_id in evicted
    assert web_derived_before <= set(evicted)
    assert db_ledgers[0].observation_id not in evicted
    assert anchors_before <= {r.observation_id for r in store.records()}
    assert memory.verify_derivation_sources(store) == ()

    # restart recovery: the eviction is durable on disk
    restarted = RecordStore(session_ref=owner_ref,
                            store_path=fake_memory_path("acme", "alice"))
    assert restarted.get(old_ledgers[0].observation_id) is None
    assert restarted.get(db_ledgers[0].observation_id) is not None
    assert memory.verify_derivation_sources(restarted) == ()

    # ownership read gate still holds after restart
    assert memory.owner_memory_snapshot(
        restarted, org_boundary="acme", principal="alice") is not None
    assert memory.owner_memory_snapshot(
        restarted, org_boundary="acme", principal="bob") is None


# ---------------------------------------------------------------------------
# G. Certification of the correlation + memory layer (P12-07, doc 07 §2/§4/§5)
# ---------------------------------------------------------------------------


def certification_evidence(claim, *, verified=True):
    return p12cert.P12DemonstratedEvidence(
        verified=verified,
        artifact="tests/test_fabric_phase_12_organization_security_memory.py",
        claim=claim,
    )


def valid_assessment(**overrides):
    demonstrated = {
        row.evidence_key: certification_evidence(f"{row.slice_id}: {row.requirement}")
        for row in p12cert.canonical_matrix()
    }
    base = dict(
        implementation_revision="c0ffee42",
        implementer="fabric-engine",
        phase12_passed=57,
        phase12_skipped=0,
        phase12_failed=0,
        full_suite_passed=2936,
        full_suite_skipped=18,
        full_suite_failed=0,
        demo_exit=0,
        demonstrated=demonstrated,
        retention_closure={
            "newer_dependent_records_removed": True,
            "identity_anchors_clean": True,
        },
    )
    base.update(overrides)
    return p12cert.P12Assessment(**base)


def fresh_gate(tmp_path):
    ledger = CertificationLedger(
        _store_path=tmp_path / "certifications.json")
    registry = p12cert.Phase12CertificationRegistry(
        _store_path=tmp_path / "phase_12_certifications.json")
    return registry, ledger


def approved_review(reviewer_id="independent-reviewer"):
    return p12cert.P12IndependentReview(
        reviewer_id=reviewer_id,
        role="independent-assurance-revator",
        verdict=p12cert.REVIEW_APPROVED,
        derived_from_artifacts=True,
    )


def test_certification_declaration_is_separate_from_issued_cert(tmp_path):
    # The dict declaration certifies NOTHING: no status, no cert_id, no ledger record.
    decl = memory.asset_memory_certification_subject()
    assert isinstance(decl, dict)
    assert "conditions" in decl and "exclusions" in decl
    assert "status" not in decl and "cert_id" not in decl
    # The INT-bound record is UNBOUND, never CERT, and -- critically -- the ledger stays
    # EMPTY until the certification gate actually issues.
    int_record = memory.asset_memory_certification_int_record("CERT-OSM-1000")
    assert int_record.status == CERTIFICATION_UNBOUND
    registry, ledger = fresh_gate(tmp_path)
    assert registry.contains("CERT-OSM-1000") is False
    with pytest.raises(Exception):
        ledger.get("CERT-OSM-1000")


def test_certification_binding_binds_evidence_digest(tmp_path):
    plain = memory.asset_memory_certification_binding()
    bound_a = memory.asset_memory_certification_binding("evidence-digest-a")
    bound_b = memory.asset_memory_certification_binding("evidence-digest-b")
    assert plain.digest() != bound_a.digest()
    assert bound_a.digest() != bound_b.digest()
    subject = bound_a.as_dict()
    assert subject["capability_id"] == "CAP-EXV-OSM"
    assert subject["provider_id"] == "PROV-EXV-OSM"
    assert subject["adapter_id"] == "ADP-EXV-OSM"
    assert subject["capability_contract_schema_version"] == "1.0.0"
    assert subject["normalizer_schema_version"] == "1.0.0"


def test_canonical_validation_covers_every_matrix_row():
    ok = p12cert.validate_phase_12_assessment(valid_assessment())
    assert ok.valid
    assert ok.covered_rows == tuple(
        row.slice_id for row in p12cert.canonical_matrix())


def test_canonical_validation_fails_closed_on_each_obligation():
    missing = valid_assessment(
        demonstrated=dict(valid_assessment().demonstrated))
    del missing.demonstrated["derivation_only_feed"]
    bad = p12cert.validate_phase_12_assessment(missing)
    assert not bad.valid
    assert any("P12-05" in f and "derivation_only_feed" in f for f in bad.failures)

    for kwargs, fragment in (
        ({"implementation_revision": ""}, "implementation revision"),
        ({"demo_exit": 1}, "demo exit"),
        ({"phase12_failed": 1}, "phase-12 file reports failures"),
        ({"full_suite_failed": 2}, "full suite reports failures"),
        ({"phase12_passed": 3}, "layer floor"),
        ({"full_suite_passed": 1}, "baseline"),
        ({"retention_closure": {
            "newer_dependent_records_removed": False,
            "identity_anchors_clean": True}}, "NEWER dependent"),
        ({"retention_closure": {
            "newer_dependent_records_removed": True,
            "identity_anchors_clean": False}}, "identity anchors"),
    ):
        result = p12cert.validate_phase_12_assessment(valid_assessment(**kwargs))
        assert not result.valid, fragment
        assert any(fragment in f for f in result.failures), fragment


def test_assessment_digest_is_deterministic_and_evidence_sensitive():
    base = valid_assessment()
    assert p12cert.assessment_digest(base) == \
        p12cert.assessment_digest(valid_assessment())
    assert p12cert.assessment_digest(base) != p12cert.assessment_digest(
        valid_assessment(implementer="someone-else"))
    assert p12cert.assessment_digest(base) != p12cert.assessment_digest(
        valid_assessment(implementation_revision="deadbeef99"))


def test_issue_requires_canonical_validation_and_review_and_operator(tmp_path):
    registry, ledger = fresh_gate(tmp_path)
    review = approved_review()
    with pytest.raises(p12cert.CertificationGateError) as exc:
        p12cert.issue_phase_12_certification(
            registry, ledger, cert_id="CERT-OSM-2000",
            assessment=valid_assessment(implementation_revision=""),
            review=review, operator="op-1")
    assert "canonical validation failed" in str(exc.value)
    assert registry.contains("CERT-OSM-2000") is False
    with pytest.raises(Exception):
        ledger.get("CERT-OSM-2000")

    rejected = p12cert.P12IndependentReview(
        reviewer_id="independent-reviewer", role="assurance",
        verdict=p12cert.REVIEW_REJECTED, derived_from_artifacts=True)
    with pytest.raises(p12cert.CertificationGateError) as exc:
        p12cert.issue_phase_12_certification(
            registry, ledger, cert_id="CERT-OSM-2000",
            assessment=valid_assessment(), review=rejected, operator="op-1")
    assert "not approved" in str(exc.value)

    not_from_artifacts = p12cert.P12IndependentReview(
        reviewer_id="independent-reviewer", role="assurance",
        verdict=p12cert.REVIEW_APPROVED, derived_from_artifacts=False)
    with pytest.raises(p12cert.CertificationGateError) as exc:
        p12cert.issue_phase_12_certification(
            registry, ledger, cert_id="CERT-OSM-2000",
            assessment=valid_assessment(), review=not_from_artifacts, operator="op-1")
    assert "artifacts alone" in str(exc.value)

    with pytest.raises(p12cert.CertificationGateError) as exc:
        p12cert.issue_phase_12_certification(
            registry, ledger, cert_id="CERT-OSM-2000",
            assessment=valid_assessment(), review=review, operator="   ")
    assert "operator" in str(exc.value)


def test_issue_requires_reviewer_independent_of_implementer(tmp_path):
    registry, ledger = fresh_gate(tmp_path)
    same_person = p12cert.P12IndependentReview(
        reviewer_id="fabric-engine", role="independent-assurance",
        verdict=p12cert.REVIEW_APPROVED, derived_from_artifacts=True)
    with pytest.raises(p12cert.CertificationGateError) as exc:
        p12cert.issue_phase_12_certification(
            registry, ledger, cert_id="CERT-OSM-3000",
            assessment=valid_assessment(), review=same_person, operator="op-1")
    assert "independent of the implementer" in str(exc.value)
    assert registry.contains("CERT-OSM-3000") is False


def test_issue_binds_revision_and_evidence_and_survives_restart(tmp_path):
    registry, ledger = fresh_gate(tmp_path)
    assessment = valid_assessment(
        implementation_revision="c0ffee42", implementer="fabric-engine")
    record = p12cert.issue_phase_12_certification(
        registry, ledger, cert_id="CERT-OSM-4000",
        assessment=assessment, review=approved_review(), operator="operator-1")
    assert record.status == CERTIFICATION_CERTIFIED
    # the appends survived the add: a FRESH process reopening the same paths recovers.
    restarted_ledger = CertificationLedger(
        _store_path=tmp_path / "certifications.json")
    restarted_registry = p12cert.Phase12CertificationRegistry(
        _store_path=tmp_path / "phase_12_certifications.json")
    recovered = restarted_ledger.get("CERT-OSM-4000")
    assert recovered.status == CERTIFICATION_CERTIFIED
    entry = restarted_registry.get("CERT-OSM-4000")
    assert entry.implementation_revision == "c0ffee42"
    assert entry.reviewer_id == "independent-reviewer"
    assert entry.operator == "operator-1"
    assert entry.scoped_operations == ("OP-EXV-OSM",)
    # same evidence digest -> still CERTIFIED; changed evidence/implementation binds ->
    # INVALIDATED (FX-028), the historical record stays readable.
    assert p12cert.revalidate_phase_12_certification(
        recovered, evidence_bundle_digest=entry.evidence_bundle_digest) == \
        CERTIFICATION_CERTIFIED
    assert p12cert.revalidate_phase_12_certification(
        recovered, evidence_bundle_digest="changed-evidence") == \
        CERTIFICATION_INVALIDATED
    with pytest.raises(p12cert.CertificationGateError) as exc:
        p12cert.issue_phase_12_certification(
            restarted_registry, restarted_ledger, cert_id="CERT-OSM-4000",
            assessment=assessment, review=approved_review(), operator="operator-1")
    assert "already issued" in str(exc.value)


def test_retention_closure_documentation_removes_newer_dependents(tmp_path):
    # Build the same evidence pattern as the retention cascade: an OLD ledger, a NEWER
    # ledger chaining it, plus derived joins/lineage — then document the closure.
    org = "acme"
    owner_ref = memory.memory_session_ref(org, "holly")
    store = RecordStore(session_ref=owner_ref,
                        store_path=tmp_path / "holly.json")
    old_round = M - 400 * 86400
    recent_round = M - 10 * 86400
    memory.run_asset_memory_engine(
        session=None,
        session_ref="session:alpha",
        execution_ref="exec:alpha",
        execution_attempt_id="attempt-1",
        record_store=store,
        org_boundary=org,
        observations=[observation(old_round, source_ref="obs:holly-old")],
        now_epoch=M, owner="holly",
    )
    memory.run_asset_memory_engine(
        session=None,
        session_ref="session:beta",
        execution_ref="exec:beta",
        execution_attempt_id="attempt-2",
        record_store=store,
        org_boundary=org,
        observations=[observation(recent_round, source_ref="obs:holly-new",
                                  source_session="session:beta",
                                  tested_cells=("tls.version",),
                                  cells={"os": "linux"})],
        now_epoch=M, owner="holly",
    )
    report = memory.identity_anchors_retention_clean(
        store, now_epoch=M, policy=memory.MemoryRetentionPolicy())
    assert report["clean"]
    assert report["anchors"] >= 1
    # the NEWER (recent) ledger chains the expired OLD ledger, so retention REMOVES a
    # newer dependent record as part of the evidence closure (DT-010).
    assert report["newer_dependent_records_removed"], report
    assert report["anchors_in_eviction_closure"] == ()
    assert report["anchors_with_retention_expired_content"] == ()
    assert report["anchors_referencing_evicted_ids"] == ()
    # the documented closure equals exactly what eviction actually removes — including
    # the newer dependent(s) — and identity anchors survive untouched.
    evicted = set(memory.evict_expired_memory(
        store, now_epoch=M, policy=memory.MemoryRetentionPolicy()))
    assert set(report["evicted"]) == evicted
    for dependent in report["newer_dependent_records_removed"]:
        assert dependent in evicted
    assert {r.observation_id for r in
            store.records() if is_asset_identity_derived(r)} & evicted == set()
    assert memory.verify_derivation_sources(store) == ()
    # confirmation is still clean after the real eviction + a fresh-process reopen.
    restarted = RecordStore(session_ref=owner_ref, store_path=tmp_path / "holly.json")
    assert memory.identity_anchors_retention_clean(
        restarted, now_epoch=M, policy=memory.MemoryRetentionPolicy())["clean"]


def test_current_revision_reads_the_actual_implementation_revision():
    rev = p12cert.current_revision()
    if rev == "":
        # non-git environment: the gate refuses to issue an unrevisioned CERT.
        return
    assert len(rev) == 12 and all(c in "0123456789abcdef" for c in rev)
    # The revision identifies the TESTED CODE, not the bare HEAD: it must equal the last
    # git commit that TOUCHED a phase-12 implementation/test file. A tracker-only
    # (documentation) commit must never move it, so a docs-only HEAD stepping forward
    # cannot make current_revision() misidentify the code the evidence was produced at.
    # The checked set is the SAME canonical tuple the certification binds to
    # (phase_12_certification._PHASE_12_REVISION_TRACKED_PATHS) — a narrowed mirror
    # here would silently diverge from the production definition it verifies.
    root = Path(__file__).resolve().parents[1]
    proc = subprocess.run(
        ["git", "log", "-1", "--format=%H", "--",
         *p12cert._PHASE_12_REVISION_TRACKED_PATHS],
        cwd=str(root), capture_output=True, text=True, timeout=5)
    if proc.returncode == 0:
        sha = proc.stdout.strip()
        if len(sha) == 40 and all(c in "0123456789abcdef" for c in sha):
            assert rev == sha[:12]


def test_certification_binding_ignores_documentation_only_head(tmp_path):
    # The CERT binding is CONTENT-based: adapter_implementation_digest =
    # sha256(module source digest + "/" + evidence-bundle digest). A documentation-only
    # commit (the tracker) is not an input at all, so it can never invalidate a claim;
    # a changed implementation source or a changed evidence bundle does (FX-028).
    evidence = "evidence-bundle-01"
    source_digest = memory._memory_implementation_source_digest() or ""
    bound = memory.asset_memory_certification_binding(evidence)
    combined = hashlib.sha256(
        source_digest.encode("utf-8") + b"/" + evidence.encode("utf-8")
    ).hexdigest()
    assert bound.adapter_implementation_digest == combined
    # Recomputing with the SAME source + evidence reproduces the SAME binding (an
    # intervening documentation-only tracker change alters neither input).
    again = memory.asset_memory_certification_binding(evidence)
    assert again.digest() == bound.digest()
    # The issued record stays CERTIFIED under its original evidence bundle even after a
    # documentation-only head advance, and only a real content change invalidates it.
    registry, ledger = fresh_gate(tmp_path)
    record = p12cert.issue_phase_12_certification(
        registry, ledger, cert_id="CERT-OSM-DOCS",
        assessment=valid_assessment(implementation_revision="c0ffee42"),
        review=approved_review(), operator="operator-1")
    entry = registry.get("CERT-OSM-DOCS")
    assert p12cert.revalidate_phase_12_certification(
        record, evidence_bundle_digest=entry.evidence_bundle_digest) == \
        CERTIFICATION_CERTIFIED
    assert p12cert.revalidate_phase_12_certification(
        record, evidence_bundle_digest="different-evidence") == \
        CERTIFICATION_INVALIDATED