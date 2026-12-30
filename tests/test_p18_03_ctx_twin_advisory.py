"""P18-03: the OBS-005 out-of-scope dependency advisory and the CAP-CTX-TWIN identity.

Proves the bounded slice recorded in
``docs/fabric_phase_18_out_of_scope_dependency_status.md`` §9:

- ``CAP-CTX-TWIN`` validates, registers and round-trips, bound ONLY to ``SQ-OBS-005``;
- the advisory (:func:`security_twin.out_of_scope_dependency_advisories`) consumes
  only the client-safe, tenant-gated twin roll-up and is hypothesis-tier: every
  advisory denies execution + fresh testing, grants no permission, expands no scope,
  and is never a finding;
- a non-owner store yields exactly ``None`` (DT-008 404-no-oracle);
- an out-of-scope dependency that coincides with a covered asset is STILL
  out-of-scope and STILL not tested here;
- ``OP-CTX-TWIN-ADVISORY`` runs through the real conduit, attributed ``CAP-CTX-TWIN``
  on the existing ``security_twin`` engine key, writing zero records.

The ``RISK-014`` mitigations (DT-008/DT-009/DT-011) are exercised here only through
the reused twin roll-up; the already-proven gate/redaction tests remain their evidence
(``tests/test_fabric_phase_13_security_digital_twin.py:659,674,711``). The risk stays
open; this slice does not close it.
"""

from __future__ import annotations

import types

from aegis.fabric import asset_memory as memory
from aegis.fabric import capability_app as app
from aegis.fabric import pack_capability_catalog as catalog_mod
from aegis.fabric import security_twin as twin
from aegis.fabric.records import RecordStore
from aegis.fabric.registry import validate_capability
from aegis.fabric.types import EXTENT_FULL, EXTENT_NONE

M = 1735689600  # 2026-01-01T00:00:00 UTC
Q = {"SQ-CCD-001": ("tls.version", "tls.enabled"),
     "SQ-VER-001": ("tls.version",)}
OBS_005 = ("SQ-OBS-005",)


def _observation(epoch, *, org="acme", name="Web-01", asset_type="host",
                 cells=None, source_ref="obs:1"):
    return {
        "org_id": org,
        "asset": {"type": asset_type, "name": name},
        "observed_at_epoch": epoch,
        "tested": True,
        "cells": dict(cells if cells is not None else
                      {"tls.version": "1.2", "tls.enabled": True}),
        "source_observation_ref": source_ref,
    }


def _store(tmp_path, org="acme", principal=None):
    ref = memory.memory_session_ref(org, principal)
    return RecordStore(
        session_ref=ref,
        store_path=tmp_path / f"{ref.replace(':', '_')}.json",
    )


def _covered_store(tmp_path, org="acme"):
    """An owner-scoped org-memory store with one projected twin asset (Web-01)."""
    store = _store(tmp_path, org)
    memory.run_asset_memory_engine(
        session=None, session_ref="ses:1", execution_ref="exec:1",
        execution_attempt_id="at:1", record_store=store, org_boundary=org,
        observations=[_observation(M)], now_epoch=M + 500,
    )
    twin.run_twin_projection(
        session=None, session_ref="ses:1", execution_ref="exec:2",
        execution_attempt_id="at:2", record_store=store, org_boundary=org,
        questions=Q, now_epoch=M + 500,
    )
    return store


# ---------------------------------------------------------------------------
# Registration: CAP-CTX-TWIN bound only to OBS-005
# ---------------------------------------------------------------------------


def test_cap_ctx_twin_registers_bound_only_to_obs_005():
    contract = twin.ctx_twin_capability_contract()
    assert validate_capability(contract) == []
    assert contract.capability_id == "CAP-CTX-TWIN"
    assert contract.answers_sq == OBS_005
    assert [op.operation_id for op in contract.operations] == [
        twin.CTX_TWIN_OPERATION_ID]

    registry = catalog_mod.build_pack_capability_registry()
    assert registry.get("CAP-CTX-TWIN") == contract
    assert registry.validate_all() == []
    assert len(registry.all_ids()) == 15

    round_tripped = type(contract).from_dict(contract.to_dict())
    assert round_tripped == contract


def test_obs_006_and_007_stay_uncredited():
    registry = catalog_mod.build_pack_capability_registry()
    credited = set()
    for capability_id in registry.all_ids():
        credited |= set(registry.get(capability_id).answers_sq)
    assert "SQ-OBS-005" in credited
    assert "SQ-OBS-006" not in credited
    assert "SQ-OBS-007" not in credited


def test_op_ctx_twin_advisory_is_routed_to_the_twin_engine():
    assert app.ENGINE_KEYS[twin.CTX_TWIN_OPERATION_ID] == "security_twin"
    assert app._CAPABILITY_BY_OP[twin.CTX_TWIN_OPERATION_ID] == "CAP-CTX-TWIN"
    assert app._PROVIDER_BY_OP[twin.CTX_TWIN_OPERATION_ID] == twin.PROVIDER_ID
    # the estate-projection identity is untouched
    assert app.ENGINE_KEYS[twin.OPERATION_ID] == "security_twin"
    assert app._CAPABILITY_BY_OP[twin.OPERATION_ID] == "CAP-EXV-TWIN"


# ---------------------------------------------------------------------------
# The advisory read: hypothesis-tier, grants nothing
# ---------------------------------------------------------------------------


def test_advisory_is_hypothesis_tier_and_grants_nothing(tmp_path):
    store = _covered_store(tmp_path)
    result = twin.out_of_scope_dependency_advisories(
        store, org_boundary="acme",
        out_of_scope_dependencies=[{"name": "partner.example", "reason": "third party"}],
    )
    assert result is not None
    assert result["out_of_scope"] is True
    assert result["authority"] == "hypothesis"
    assert result["grants_permission"] is False
    assert result["execution_authorization"] == "none"
    assert result["fresh_testing"] is False
    assert result["advisory_count"] == 1

    advisory = result["advisories"][0]
    assert advisory["dependency_name"] == "partner.example"
    assert advisory["reason"] == "third party"
    assert advisory["authority"] == "hypothesis"
    assert advisory["advisory_only"] is True
    assert advisory["out_of_scope"] is True
    assert advisory["grants_permission"] is False
    assert advisory["expands_scope"] is False
    assert advisory["execution_authorization"] == "none"
    assert advisory["fresh_testing"] is False
    assert advisory["never_a_finding"] is True
    assert advisory["possible_attack_path"] is False
    assert advisory["would_execute_here"] is False


def test_advisory_reuses_the_tenant_gate(tmp_path):
    store = _store(tmp_path, "acme", "alice")
    # a non-owner sees exactly None (DT-008 404-no-oracle)
    assert twin.out_of_scope_dependency_advisories(
        store, org_boundary="acme", out_of_scope_dependencies=["x"],
        principal="bob") is None
    assert twin.out_of_scope_dependency_advisories(
        store, org_boundary="acme", out_of_scope_dependencies=["x"]) is None
    # the owner is served
    assert twin.out_of_scope_dependency_advisories(
        store, org_boundary="acme", out_of_scope_dependencies=["x"],
        principal="alice") is not None


def test_advisory_leaks_no_internal_identifiers(tmp_path):
    store = _covered_store(tmp_path)
    result = twin.out_of_scope_dependency_advisories(
        store, org_boundary="acme",
        out_of_scope_dependencies=[{"name": "Web-01"}],
    )
    blob = repr(result)
    for secret in ("canonical_asset_key", "source_observation_id",
                   "source_ledger_digests", "derivation_rule_id",
                   "session_ref", "asset:"):
        assert secret not in blob


def test_out_of_scope_dependency_is_distinct_from_tested_assets(tmp_path):
    store = _covered_store(tmp_path)
    result = twin.out_of_scope_dependency_advisories(
        store, org_boundary="acme",
        out_of_scope_dependencies=[{"name": "Web-01", "reason": "covered name"}],
    )
    advisory = result["advisories"][0]
    assert advisory["known_in_twin"] is True   # the twin covers a Web-01 ...
    assert advisory["out_of_scope"] is True    # ... but the dependency is OOS ...
    assert advisory["tested_here"] is False    # ... and is not tested here
    assert sum(advisory["twin_coverage"].values()) >= 1


def test_unknown_dependency_reports_never_coverage(tmp_path):
    store = _covered_store(tmp_path)
    result = twin.out_of_scope_dependency_advisories(
        store, org_boundary="acme", out_of_scope_dependencies=["ghost.example"],
    )
    advisory = result["advisories"][0]
    assert advisory["known_in_twin"] is False
    assert advisory["twin_coverage"] == {
        "answered": 0, "current": 0, "stale": 0, "never": 0}


def test_no_dependencies_returns_an_honest_empty_rollup(tmp_path):
    store = _covered_store(tmp_path)
    result = twin.out_of_scope_dependency_advisories(
        store, org_boundary="acme", out_of_scope_dependencies=[],
    )
    assert result["advisory_count"] == 0
    assert result["advisories"] == ()


# ---------------------------------------------------------------------------
# Application path: OP-CTX-TWIN-ADVISORY through the real conduit
# ---------------------------------------------------------------------------


def _monkey(monkeypatch, tmp_path, org, *, observations=None, questions=None,
            deps=None, advisory_ctx=True):
    monkeypatch.setattr(app, "_fabric_refs", lambda **_: (
        "session:phase18", "exec:phase18", "at:phase18", 1,))

    def fake_memory_path(boundary, owner_=None):
        return tmp_path / "fabric" / (
            memory.memory_session_ref(boundary, owner_).replace(":", "_") + ".json")

    monkeypatch.setattr(app, "_memory_store_path", fake_memory_path)
    sid = memory.memory_session_ref(org)
    monkeypatch.setattr(
        app, "_load_session_asset_memory_context",
        lambda sref: types.SimpleNamespace(
            sid=sid, data={"org_id": org,
                           "observations": list(observations or [])}))
    monkeypatch.setattr(
        app, "_load_session_security_twin_context",
        lambda sref: types.SimpleNamespace(
            sid=sid, data={"org_id": org, "questions": questions}))
    monkeypatch.setattr(
        app, "_load_session_twin_advisory_context",
        (lambda sref: types.SimpleNamespace(
            sid=sid, data={"org_id": org,
                           "out_of_scope_dependencies": list(deps or [])}))
        if advisory_ctx else (lambda sref: None))


def test_ctx_twin_advisory_runs_through_the_conduit(tmp_path, monkeypatch):
    org = "acme"
    _monkey(monkeypatch, tmp_path, org,
            observations=[_observation(M + 10)],
            questions=Q,
            deps=[{"name": "partner.example", "reason": "third party"},
                  {"name": "Web-01", "reason": "covered but OOS"}])

    memory_result = app.run_capability(memory.OPERATION_ID, "https://t.test")
    assert memory_result.terminal_state == "COMPLETED"
    twin_result = app.run_capability(twin.OPERATION_ID, "https://t.test")
    assert twin_result.record_count == 4  # 2 truth cells + 2 coverage entries

    result = app.run_capability(twin.CTX_TWIN_OPERATION_ID, "https://t.test")
    assert result.operation_id == twin.CTX_TWIN_OPERATION_ID
    assert result.capability_id == "CAP-CTX-TWIN"
    assert result.provider_id == twin.PROVIDER_ID
    assert result.engine_key == "security_twin"
    assert result.terminal_state == "COMPLETED"
    assert result.completion_extent == EXTENT_FULL
    assert result.record_count == 0             # a read: nothing written
    assert result.record_refs == ()
    assert result.provider_started is False
    assert result.provider_interacted_with_target is False
    assert result.finding_count == 0
    assert result.clean is True
    assert "advisory" in result.status_message


def test_ctx_twin_advisory_without_context_serves_nothing(tmp_path, monkeypatch):
    org = "acme"
    _monkey(monkeypatch, tmp_path, org, observations=[_observation(M + 10)],
            questions=Q, deps=None, advisory_ctx=False)
    app.run_capability(memory.OPERATION_ID, "https://t.test")
    app.run_capability(twin.OPERATION_ID, "https://t.test")
    result = app.run_capability(twin.CTX_TWIN_OPERATION_ID, "https://t.test")
    assert result.terminal_state == "COMPLETED"
    assert result.completion_extent == EXTENT_NONE
    assert result.record_count == 0
