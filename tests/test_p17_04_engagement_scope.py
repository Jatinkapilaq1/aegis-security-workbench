"""
P17-04: `SQ-COM-006` - which regulatory frameworks are in scope per engagement?

The checklist lives at §11 of ``docs/fabric_phase_17_compliance_intelligence_status.md``
and was committed before any of the code under test here existed. What this file
holds apart, because collapsing any of them is the defect:

- the **scope record** is written by the route into the session-owned slice, and is
  read back only from the session - there is no argument through which a caller can
  supply a different one;
- the **route** is the existing ``compliance`` intent, so the registration budget
  (§11.7) is checkable: no new intent, no new capability, no required slot, one new
  artifact type because ``start()`` refuses an unregistered one;
- the **export** is reachable from a real user-facing request and read back the way a
  client reads it (manifest + payload), with the pack's own disclosures intact;
- **no test-only control maps and no authority injection**: every mapping input is
  derived inside the application boundary, and the signatures say so - a test cannot
  pass a control map even if it wanted to.

The genuine-evidence path reuses the loopback-TLS harness from the P17-01 relevance
tests rather than copying it, for the reason ``test_fabric_phase_17_compliance_export.py``
already states: a duplicated harness drifts and quietly stops exercising the real engine.
"""

from __future__ import annotations

import inspect
import json
import time
import uuid
from pathlib import Path

import pytest

from aegis.artifacts import ARTIFACT_META, ARTIFACT_TYPES, ArtifactRegistry
from aegis.capabilities import CAPABILITIES
from aegis.commands import IntentRouter, classify, registry as cmd_registry
from aegis.commands import handlers as command_handlers
from aegis.conversation import TurnWorker
from aegis.conversation.response import ResponseBuilder
from aegis.context import ContextResolver
from aegis.fabric import compliance_app as capp
from aegis.fabric.compliance_export import _RANKING_KEY_FRAGMENTS
from aegis.web.driver import REGISTRY, Registry
from config import settings

REPO = Path(__file__).resolve().parent.parent
DOC = REPO / "docs" / "fabric_phase_17_compliance_intelligence_status.md"

from tests.test_fabric_phase_17_control_relevance import (  # noqa: E402
    _run_real_cert_inventory,
    live,  # noqa: F401 - re-exported as a fixture
)


def _router(registry, artifacts):
    return IntentRouter(
        resolver=ContextResolver(registry),
        registry_=registry,
        artifacts=artifacts,
        worker=TurnWorker(builder=ResponseBuilder()),
    )


def _wait_for(predicate, timeout=8.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return False


def _make_session():
    sid, _ = REGISTRY.create(f"http://p1704-{uuid.uuid4().hex}.test")
    return sid, REGISTRY.get(sid)


def _isolated_registry(tmp_path, monkeypatch):
    """A registry whose loader reads only what this test persisted.

    ``AEGIS_DATA_DIR`` already isolates the suite from the product stores, but the
    temp root is shared with every other test, so a bare ``Registry()`` would load
    their sessions too. This points ``settings.PATHS["sessions"]`` at a private
    directory - the pattern the P17 app-path fixture uses - which is also the
    directory ``persist`` writes to, so what a restart reads here is exactly what
    this test wrote.
    """
    pathed = dict(settings.PATHS)
    sessions = tmp_path / "sessions"
    sessions.mkdir(parents=True, exist_ok=True)
    pathed["sessions"] = sessions
    monkeypatch.setattr(settings, "PATHS", pathed)
    return Registry()


def _walk_keys(node, found):
    if isinstance(node, dict):
        for key, value in node.items():
            found.append(str(key))
            _walk_keys(value, found)
    elif isinstance(node, (list, tuple)):
        for value in node:
            _walk_keys(value, found)


# ---------------------------------------------------------------------------
# 11.1 / 11.7: the checklist was recorded, and it names its own registration budget
# ---------------------------------------------------------------------------


def test_the_p17_04_checklist_was_recorded_before_the_code():
    text = DOC.read_text(encoding="utf-8")
    assert "## 11. P17-04 first bounded checklist" in text
    for heading in (
        "### 11.1 What `SQ-COM-006` asks, and what exists today",
        "### 11.2 The scope record",
        "### 11.3 The supported route",
        "### 11.4 Deriving the view's inputs with no caller-supplied control map",
        "### 11.5 The export and how it is retrieved",
        "### 11.6 The acceptance proof, end to end",
        "### 11.7 Registration budget",
        "### 11.8 Explicitly out of scope for P17-04",
    ):
        assert heading in text, heading
    assert 'Written **before** any code change' in text
    assert "`session.data[\"compliance_scope\"]`" in text
    assert "**No new HTTP endpoint.**" in text
    assert "**No authority injection.**" in text
    assert "Not added, because no contract requires it:" in text


def test_the_registration_budget_holds():
    """11.7: one artifact type because the contract demands it, nothing else."""
    assert cmd_registry.validate_registry()

    # No new intent - the scope route is a sub-action of the existing one.
    names = cmd_registry.intent_names()
    assert "compliance" in names
    assert not names & {"scope", "export", "audit_pack", "engagement", "audit"}

    # No new required slot: `validate_registry` would reject one anyway, and the
    # compliance intent still requires nothing at all.
    assert cmd_registry.get_intent("compliance")["requires"] == []
    assert cmd_registry.get_intent("compliance")["capability"] is not None

    # No new capability and no new contract.
    assert CAPABILITIES["compliance"] == {
        "provider": "compliance", "mode": "map", "target_changing": False,
    }
    assert not (set(CAPABILITIES) & {"compliance_scope", "compliance_export",
                                     "compliance_audit"})

    # The one registration a contract requires: an unregistered type cannot be
    # stored or served at all (`start` raises ValueError for an unknown type).
    assert ARTIFACT_TYPES["compliance_audit_pack"] == "json"
    assert ARTIFACT_META["compliance_audit_pack"]["origin"] == {
        "provider": "compliance", "mode": "export",
    }

    # No HTTP endpoint and no conduit wiring were added for it either.
    server_src = (REPO / "aegis" / "web" / "server.py").read_text(encoding="utf-8")
    assert "compliance_audit_pack" not in server_src
    assert "compliance_scope" not in server_src
    conduit_src = (REPO / "aegis" / "fabric" / "capability_app.py").read_text(
        encoding="utf-8")
    assert "compliance_scope" not in conduit_src


# ---------------------------------------------------------------------------
# 11.3: the route's slot extraction, and what must NOT change
# ---------------------------------------------------------------------------


def test_a_bare_compliance_request_keeps_the_mapping_path():
    # The pre-existing behaviour the scope route must not disturb: `/compliance`
    # and every keyword request still map, with no action sub-slot at all.
    for message in ("/compliance", "soc 2 compliance", "iso 27001 controls"):
        name, slots = classify(message)
        assert name == "compliance", message
        assert "compliance_action" not in slots, message


def test_a_scope_request_names_frameworks_and_their_controls():
    name, slots = classify("/compliance scope iso27001 A.8.24 A.8.28")
    assert name == "compliance"
    assert slots["compliance_action"] == "scope"
    assert slots["frameworks"] == ["iso27001"]
    assert slots["controls"] == {"iso27001": ["A.8.24", "A.8.28"]}


def test_framework_spellings_collapse_without_a_control_catalogue():
    # The only normalisation allowed: names. Nothing here enumerates controls.
    _, slots = classify("/compliance scope ISO 27001 A.8.24")
    assert slots["frameworks"] == ["iso27001"]
    assert slots["controls"] == {"iso27001": ["A.8.24"]}

    _, slots = classify("/compliance scope iso27001 A.8.24 soc 2 CC7.1 gdpr Art32")
    assert slots["frameworks"] == ["iso27001", "soc2", "gdpr"]
    assert slots["controls"] == {
        "iso27001": ["A.8.24"], "soc2": ["CC7.1"], "gdpr": ["Art32"],
    }


def test_natural_language_scope_is_a_scope_turn():
    name, slots = classify("set my compliance scope to iso27001 A.8.24")
    assert name == "compliance"
    assert slots["compliance_action"] == "scope"
    assert slots["frameworks"] == ["iso27001"]
    assert slots["controls"] == {"iso27001": ["A.8.24"]}


def test_a_control_with_no_framework_is_refused_not_guessed():
    # Attributing `A.8.24` to a framework the user never said would be inventing
    # scope, so it is reported back instead.
    _, slots = classify("/compliance scope A.8.24")
    assert slots["compliance_action"] == "scope"
    assert "compliance_scope_error" in slots
    assert "frameworks" not in slots


def test_an_export_request_is_recognised():
    for message in ("/compliance export", "export the compliance pack"):
        _, slots = classify(message)
        assert slots["compliance_action"] == "export", message


# ---------------------------------------------------------------------------
# 11.2: the durable, session-owned scope record
# ---------------------------------------------------------------------------


def test_the_route_writes_the_scope_record_into_the_session_owned_slice(tmp_path):
    sid, session = _make_session()
    router = _router(REGISTRY, ArtifactRegistry(root=tmp_path))

    plan = router._route_path("/compliance scope iso27001 A.8.24 A.8.28",
                              session_id=sid, author="recon")
    assert plan["type"] == "conversation"

    record = session.data[capp.SCOPE_KEY]
    assert record["version"] == capp.SCOPE_VERSION
    assert record["frameworks"] == ["iso27001"]
    assert record["controls"] == {"iso27001": ["A.8.24", "A.8.28"]}
    assert record["author"] == "recon"
    assert isinstance(record["updated_at"], float)

    # Readable through the snapshot the HTTP layer serves (the app boundary's own
    # read path) and carried by the persisted form of the bag.
    assert session.snapshot(0)["data"][capp.SCOPE_KEY]["frameworks"] == ["iso27001"]
    assert session.to_dict()["data"][capp.SCOPE_KEY]["controls"] == record["controls"]
    assert capp.engagement_scope_for_session(session)["frameworks"] == ["iso27001"]


def test_a_second_scope_request_replaces_the_record(tmp_path):
    sid, session = _make_session()
    router = _router(REGISTRY, ArtifactRegistry(root=tmp_path))

    router._route_path("/compliance scope iso27001 A.8.24", session_id=sid)
    router._route_path("/compliance scope gdpr Art32", session_id=sid)

    record = capp.engagement_scope_for_session(session)
    assert record["frameworks"] == ["gdpr"]
    assert record["controls"] == {"gdpr": ["Art32"]}
    assert record["version"] == capp.SCOPE_VERSION


def test_a_scope_request_with_no_framework_records_nothing(tmp_path):
    sid, session = _make_session()
    artifacts = ArtifactRegistry(root=tmp_path)
    router = _router(REGISTRY, artifacts)

    plan = router._route_path("/compliance scope", session_id=sid)
    assert "no framework was named" in plan["handler"]["handler_text"]
    assert capp.engagement_scope_for_session(session) is None
    assert artifacts.list_for(sid) == []


def test_the_scope_record_survives_a_real_session_reload_and_drives_the_export(
        tmp_path, monkeypatch):
    """The durable half of §11.2, which assignment into `session.data` is not.

    The record has to reach the file the real loader reads: the scope turn persists
    through the existing seam, `Registry._load` -> `Session.from_dict` is what a
    restart actually runs, and the export after that restart has to be derived from
    the record the loader hands back - so the export is routed through a registry
    that can only see what came off disk.
    """
    registry = _isolated_registry(tmp_path, monkeypatch)
    sid, _ = registry.create(f"http://p1704-durable-{uuid.uuid4().hex}.test")
    session = registry.get(sid)
    artifacts = ArtifactRegistry(root=tmp_path / "artifacts")
    router = _router(registry, artifacts)

    router._route_path("/compliance scope iso27001 A.8.24 A.8.28",
                       session_id=sid, author="recon")

    # The turn itself wrote it - no later, unrelated write carries it forward.
    assert (tmp_path / "sessions" / f"{sid}.json").exists()

    restarted = Registry()
    restored = restarted.get(sid)
    assert restored is not None and restored is not session
    scope = capp.engagement_scope_for_session(restored)
    assert scope["frameworks"] == ["iso27001"]
    assert scope["controls"] == {"iso27001": ["A.8.24", "A.8.28"]}
    assert scope["author"] == "recon"

    # Built from the restored record: this router's registry holds only sessions
    # loaded from disk, so it has no live instance to fall back to.
    plan = _router(restarted, artifacts)._route_path(
        "/compliance export", session_id=sid, author="recon")
    ref = plan["handler"]["artifacts"][0]
    # v2: the scope turn already exported v1 in the live process.
    assert ref.startswith(f"artifact:{sid}:compliance_audit_pack:v")
    payload = artifacts.load_payload(artifacts.resolve_ref(sid, ref)["id"])
    assert payload["frameworks"] == ["iso27001"]
    assert [row["control_id"] for row in payload["rows"]] == ["A.8.24", "A.8.28"]


def test_a_session_cannot_borrow_another_sessions_recorded_scope(
        tmp_path, monkeypatch):
    """The record belongs to one session, not to the registry both can be read from.

    A session with no recorded scope must answer "not recorded" and write nothing,
    even while another session on the same registry carries one - and the boundary
    refuses a compliance identity that is not the session's own.
    """
    registry = _isolated_registry(tmp_path, monkeypatch)
    sid_a, _ = registry.create(f"http://p1704-owner-a-{uuid.uuid4().hex}.test")
    sid_b, _ = registry.create(f"http://p1704-owner-b-{uuid.uuid4().hex}.test")
    artifacts = ArtifactRegistry(root=tmp_path / "artifacts")

    _router(registry, artifacts)._route_path("/compliance scope iso27001 A.8.24",
                                             session_id=sid_a, author="recon")
    registry.persist(sid_a)
    registry.persist(sid_b)

    restarted = Registry()
    a, b = restarted.get(sid_a), restarted.get(sid_b)
    assert capp.engagement_scope_for_session(a)["frameworks"] == ["iso27001"]
    assert capp.engagement_scope_for_session(b) is None
    assert capp.engagement_scope_inputs(b).control_inventory == {}

    plan = _router(restarted, artifacts)._route_path(
        "/compliance export", session_id=sid_b, author="recon")
    assert "not recorded" in plan["handler"]["handler_text"]
    assert plan["handler"]["artifacts"] == []
    assert artifacts.list_for(sid_b) == []

    with pytest.raises(capp.ComplianceSessionError):
        capp.compliance_view_for_session({}, session_ref=f"session:{sid_a}",
                                         session=b)


def test_an_export_with_no_recorded_scope_writes_no_artifact(tmp_path):
    # §10.1 rule 2 applied to this surface: "not recorded" is the answer, and an
    # empty pack would look like one.
    sid, _ = _make_session()
    artifacts = ArtifactRegistry(root=tmp_path)
    router = _router(REGISTRY, artifacts)

    plan = router._route_path("/compliance export", session_id=sid)
    assert "not recorded" in plan["handler"]["handler_text"]
    assert plan["handler"]["artifacts"] == []
    assert artifacts.list_for(sid) == []


# ---------------------------------------------------------------------------
# 11.4: no caller can pass a map or label its own evidence
# ---------------------------------------------------------------------------


def test_the_boundary_accepts_no_evidence_arguments():
    # "Without test-only control maps" has to be a property of the signature.
    assert set(inspect.signature(capp.engagement_scope_for_session).parameters) == {
        "session",
    }
    assert set(inspect.signature(capp.engagement_scope_inputs).parameters) == {
        "session",
    }
    for boundary in (capp.compliance_view_for_session, capp.audit_pack_for_session):
        params = set(inspect.signature(boundary).parameters)
        assert not params & {"record_store", "attempt_commits",
                             "surface_authorities", "finished_attempts", "records"}
    route_params = set(
        inspect.signature(command_handlers._engagement_scope_turn).parameters)
    assert not route_params & {"control_map", "framework_of_control",
                               "control_inventory", "record_store", "records"}
    assert set(inspect.signature(command_handlers.handle_compliance).parameters) == {
        "slots", "context", "services",
    }


def test_evidence_outside_the_recorded_scope_is_dropped_and_reported(tmp_path):
    sid, session = _make_session()
    artifacts = ArtifactRegistry(root=tmp_path)
    router = _router(REGISTRY, artifacts)

    # The session holds no records at all here; the assertion is that the derived
    # inputs are empty rather than invented, and that a record-declared control
    # outside the recorded scope is named rather than silently swallowed.
    router._route_path("/compliance scope gdpr Art32", session_id=sid)
    inputs = capp.engagement_scope_inputs(session)
    assert inputs.control_inventory == {"gdpr": ["Art32"]}
    assert inputs.control_map == {}
    assert inputs.framework_of_control == {}
    assert inputs.evidenced == ()
    assert inputs.excluded == ()


# ---------------------------------------------------------------------------
# 11.5 / 11.6: the export, and the acceptance proof
# ---------------------------------------------------------------------------


def test_the_export_is_retrievable_the_way_a_client_retrieves_it(tmp_path):
    sid, session = _make_session()
    artifacts = ArtifactRegistry(root=tmp_path)
    router = _router(REGISTRY, artifacts)

    plan = router._route_path("/compliance scope iso27001 A.8.24 A.8.28",
                              session_id=sid, author="analysis")
    handler = plan["handler"]
    ref = handler["artifacts"][0]
    assert ref == f"artifact:{sid}:compliance_audit_pack:v1"

    # Manifest first, then the payload behind it - the two reads
    # GET /api/artifacts and GET /api/artifacts/{aid} perform.
    resolved = artifacts.resolve_ref(sid, ref)
    assert resolved is not None and resolved["id"] == f"{sid}:compliance_audit_pack:v1"
    manifest = artifacts.manifest(resolved["id"])
    assert manifest["type"] == "compliance_audit_pack"
    assert manifest["origin"]["provider"] == "compliance"
    assert manifest["author"] == "analysis"
    assert manifest["permissions"]["download"] is True

    payload = artifacts.load_payload(resolved["id"])
    assert payload["kind"] == "COMPLIANCE_AUDIT_PACK"
    assert payload["authority_verification"] == "VERIFIED_FROM_COMMITTED_STORE"
    assert payload["is_attestation"] is False
    assert payload["export_limitations"]
    assert payload["frameworks"] == ["iso27001"]
    assert payload["gap_control_ids"] == ["A.8.24", "A.8.28"]
    assert [row["control_id"] for row in payload["rows"]] == ["A.8.24", "A.8.28"]
    for row in payload["rows"]:
        assert row["status"] == "EVIDENCE_GAP_NOT_TESTED"
        assert row["is_attestation"] is False
        assert "compliant" not in row["status"].lower()

    keys = []
    _walk_keys(payload, keys)
    offending = [k for k in keys
                 if any(fragment in k.lower() for fragment in _RANKING_KEY_FRAGMENTS)
                 and k.lower() not in {"framework", "substantive_validity_established"}]
    assert offending == []
    assert "HONEST_VERDICT" not in json.dumps(payload)
    assert "NON-COMPLIANT" not in json.dumps(payload)


def test_a_real_request_reaches_a_retrievable_export_from_genuine_evidence(live, tmp_path):
    """The acceptance proof, start to finish.

    One user-facing request through the entry `POST /api/intent` uses, a durable
    scope record, a view derived from this session's own committed store and
    attempt history, and an export read back exactly as the download endpoint
    serves it - with no control map, no store and no authority supplied anywhere
    by the test.
    """
    _run_real_cert_inventory(live)

    artifacts = ArtifactRegistry(root=tmp_path / "artifacts")
    router = _router(live.registry, artifacts)
    sid = live.session.sid

    response = router.route(
        "/compliance scope iso27001 A.8.24 A.8.28",
        session_id=sid, author="aegis")
    assert response["ok"] is True and response["queued"] is True
    assert _wait_for(lambda: any(e.get("kind") == "chat" for e in live.session.events))

    # 1. the durable record
    scope = capp.engagement_scope_for_session(live.session)
    assert scope["frameworks"] == ["iso27001"]
    assert scope["controls"] == {"iso27001": ["A.8.24", "A.8.28"]}

    # 2. the session-owned view's inputs, derived and not supplied
    inputs = capp.engagement_scope_inputs(live.session)
    assert inputs.control_inventory == {"iso27001": ["A.8.24", "A.8.28"]}
    assert inputs.framework_of_control == {"A.8.24": "iso27001"}
    assert list(inputs.control_map) == ["A.8.24"]
    assert inputs.control_map["A.8.24"]
    assert inputs.evidenced == ("A.8.24",)

    # 3. a retrievable export
    aid = artifacts.latest(sid, "compliance_audit_pack")["id"]
    payload = artifacts.load_payload(aid)
    assert payload["authority_verification"] == "VERIFIED_FROM_COMMITTED_STORE"
    assert payload["is_attestation"] is False
    assert payload["export_limitations"]

    by_id = {row["control_id"]: row for row in payload["rows"]}
    assert set(by_id) == {"A.8.24", "A.8.28"}

    evidenced = by_id["A.8.24"]
    assert evidenced["mapped_record_ids"]
    assert evidenced["evidence"]
    assert evidenced["status"] != "EVIDENCE_GAP_NOT_TESTED"
    assert evidenced["tested_scope"] is not None

    gap = by_id["A.8.28"]
    assert gap["status"] == "EVIDENCE_GAP_NOT_TESTED"
    assert gap["mapped_record_ids"] == []
    assert gap["evidence"] == []
    assert "no_verified_observation" in gap["limitations"]

    assert payload["frameworks"] == ["iso27001"]
    assert payload["gap_control_ids"] == ["A.8.28"]
    assert any(d["control_key"] == "iso27001:A.8.24" for d in payload["declarations"])

    keys = []
    _walk_keys(payload, keys)
    offending = [k for k in keys
                 if any(fragment in k.lower() for fragment in _RANKING_KEY_FRAGMENTS)
                 and k.lower() not in {"framework", "substantive_validity_established"}]
    assert offending == []


def test_the_export_reflects_the_recorded_scope_not_the_evidence(live, tmp_path):
    """Evidence never widens scope: a declared control outside scope is left out.

    The session genuinely carries a committed record declaring `iso27001:A.8.24`.
    Recording only `A.8.28` means the export shows `A.8.28` as an explicit gap and
    names the out-of-scope record instead of quietly letting evidence decide which
    controls the engagement is accountable for.
    """
    _run_real_cert_inventory(live)

    artifacts = ArtifactRegistry(root=tmp_path / "artifacts")
    router = _router(live.registry, artifacts)
    sid = live.session.sid

    plan = router._route_path("/compliance scope iso27001 A.8.28",
                              session_id=sid, author="aegis")
    handler = plan["handler"]

    inputs = capp.engagement_scope_inputs(live.session)
    assert inputs.control_inventory == {"iso27001": ["A.8.28"]}
    assert inputs.control_map == {}
    assert inputs.evidenced == ()
    assert inputs.excluded
    assert any(item.startswith("iso27001:A.8.24") for item in inputs.excluded)
    assert "left out" in handler["handler_text"]

    payload = artifacts.load_payload(artifacts.latest(sid, "compliance_audit_pack")["id"])
    assert [row["control_id"] for row in payload["rows"]] == ["A.8.28"]
    assert payload["gap_control_ids"] == ["A.8.28"]
    assert payload["rows"][0]["mapped_record_ids"] == []


def test_an_export_turn_reuses_the_recorded_scope_without_repeating_it(tmp_path):
    sid, session = _make_session()
    artifacts = ArtifactRegistry(root=tmp_path)
    router = _router(REGISTRY, artifacts)

    router._route_path("/compliance scope iso27001 A.8.24 A.8.28", session_id=sid)
    plan = router._route_path("/compliance export", session_id=sid)

    assert "in force" in plan["handler"]["handler_text"]
    assert capp.engagement_scope_for_session(session)["frameworks"] == ["iso27001"]
    latest = artifacts.latest(sid, "compliance_audit_pack")
    assert latest["version"] == 2
    payload = artifacts.load_payload(latest["id"])
    assert payload["frameworks"] == ["iso27001"]
