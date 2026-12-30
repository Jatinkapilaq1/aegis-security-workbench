"""One thin handler per intent (proposal §5.6, parity table §11).

Every handler calls the SAME functions/routes the old button called: session creation,
report generation, compliance mapping, fix generation, verification, persona summaries.
No new engines, no new generation logic. Handlers return either an "action" result or
"conversation" grounding/recommendations/artifacts that the turn worker streams into the
thread as an ai.response.
"""
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from config import settings
from aegis.compliance import (
    MAPPING_LIMITATION,
    MAPPING_STATUS,
    map_findings,
    summary_counts,
)
from aegis.fixes import FIX_KB, certificate, generate_fix, verification_after_label, verify_fixes
from aegis.intel import refs as refs_mod
from aegis.intel import evidence as evidence_mod
from aegis.observability import audit as audit_mod
from aegis.observability import get_logger
from aegis.reporting import personas as personas_mod, report as report_mod
from aegis.reporting import eligibility as report_eligibility
from aegis.reporting import session_state as report_state
from aegis.reasoning.risk import assess as risk_assess
from aegis.security import targets as target_auth
from aegis.web.auth import effective_owner

VALID_URL = re.compile(r"^https?://[^\s]+$")

_log = get_logger(__name__)


@dataclass
class Services:
    registry: object = None
    resolver: object = None
    artifacts: object = None
    worker: object = None


def _no_session():
    return {"type": "conversation", "grounding": [], "recommendations": [],
            "artifacts": [], "handler_text": None,
            "error": "No session is open. Start with /scan <url> or open a past session "
                     "from the sidebar first."}


def _action(result):
    return {"type": "action", "result": result}


def _conversation(**kwargs):
    return {"type": "conversation", "grounding": kwargs.get("grounding", []),
            "recommendations": kwargs.get("recommendations", []),
            "artifacts": kwargs.get("artifacts", []),
            "handler_text": kwargs.get("handler_text"),
            "force_hypothesis": kwargs.get("force_hypothesis", False),
            "error": kwargs.get("error")}


# ---- actions ----
def handle_scan(slots, context, services):
    target = (slots.get("target") or context.asset or "").strip()
    if not target.startswith(("http://", "https://")):
        target = "http://" + target
    if not VALID_URL.match(target):
        return _action({"ok": False, "error": "Not a valid link. Use a full URL like "
                                              "http://127.0.0.1:8080"})
    # PR-SEC-01 (target authorization contract v1): same choke point as POST /api/sessions.
    decision = target_auth.validate_target(target)
    if decision["enforced"] and not decision["allowed"]:
        _log.info("target.authorization", "target refused",
                  {"host": decision["host_normalized"], "port": decision["port"],
                   "verdict": decision["verdict"], "enforced": decision["enforced"],
                   "reason": decision["reason"]})
        return _action({"ok": False, "error": f"Target refused: {decision['reason']}"})
    # P0-C: handler-created sessions inherit the same server-resolved org boundary as
    # the routing context. A context with no org under enforcement cannot create a
    # session that later appears owned by a tenant.
    # A bound web request has already acquired the scan slot and checked scan
    # rate/target authorization in `_authorize_conversational_action`. Reusing it
    # here gives the conversational path the same lifecycle semantics as
    # `POST /api/sessions`: the slot spans execution and is released on reuse,
    # failure, or completion.
    slot = getattr(context, "_s6_scan_slot", None)
    try:
        sid, reused = services.registry.create(
            target,
            owner=getattr(context, "owner", "anonymous"),
            org_id=getattr(context, "org_id", None),
        )
    except Exception:
        if slot is not None:
            slot.release()
        raise
    session = services.registry.get(sid)
    if session is not None and hasattr(session, "data"):
        session.data["target_decision"] = decision
    _log.info("target.authorization", "target accepted",
              {"sid": sid, "host": decision["host_normalized"],
               "port": decision["port"], "verdict": decision["verdict"],
               "enforced": decision["enforced"]})
    if slot is not None:
        audit_mod.append(
            "session.created",
            actor=getattr(context, "_s6_identity", getattr(context, "owner", "anonymous")),
            org_id=getattr(context, "_s6_scan_org_id", getattr(context, "org_id", None)),
            subject=sid, outcome="allowed",
            fields={"target": target, "reused": bool(reused),
                    "source": "conversational"},
        )
    if not reused:
        try:
            if slot is not None:
                session.start(on_finish=slot.release)
            else:
                session.start()
        except TypeError:
            if slot is not None:
                slot.release()
            session.start()
        except Exception:
            if slot is not None:
                slot.release()
            raise
    elif slot is not None:
        slot.release()
    return _action({"sid": sid, "target": target, "reused": reused})


def handle_open(slots, context, services):
    session = context.session
    if not session:
        return _action({"ok": False, "error": "No session to open."})
    findings = session.data.get("findings") or []
    return _action({"sid": session.sid, "target": session.target,
                    "state": session.state, "findings": len(findings)})


def handle_report(slots, context, services):
    session = context.session
    eligible, reason = report_eligibility.can_generate_report(session)
    if not eligible:
        return _action({"ok": False, "error": reason})
    fmt = (slots.get("format") or context.defaults.get("format") or "pdf").strip().lower()
    if fmt not in ("pdf", "docx", "excel"):
        return _action({"ok": False, "error": "format must be pdf, docx or excel"})
    data = session.data
    raw_findings = data.get("findings", []) or []
    # S6 finding F-003: the conversational path must apply the same report trust
    # boundary as POST /api/sessions/{sid}/report. Unverified findings or findings
    # without intact session-bound evidence are not promoted into a report.
    findings = evidence_mod.trusted_findings(
        raw_findings, session.sid, data.get("evidence") or {},
        certificate=data.get("certificate"),
        latest_observation_at=data.get("_evidence_observation_at"))
    trusted_refs = {ref for f in findings for ref in (f.get("evidence_refs") or [])}
    attack = data.get("attack", {}) or {}
    risk = data.get("risk") or risk_assess(findings)
    narrative = data.get("narrative")
    narrative = narrative.get("narrative") if isinstance(narrative, dict) else (narrative or "")
    compliance = map_findings(findings)
    fixes = []
    for f in findings:
        fx = generate_fix(f)
        fixes.append({"finding": f, "category": fx["category"],
                      "summary": fx["summary"], "steps": fx["steps"],
                      "commands": fx["commands"], "verify": fx["verify"]})
    state = report_state.report_inputs(session)
    fingerprint = state["fingerprint"]
    provenance = {key: value for key, value in state.items() if key != "fingerprint"}
    path = report_mod.build(session.target, fingerprint, findings, attack, risk,
                            narrative, fmt, compliance=compliance, fixes=fixes,
                            **provenance)
    # Traceability: only evidence that passed the same trust boundary is linked.
    evidence_index = (data.get("evidence") or {}).get("evidence") or []
    evidence_refs = [r["id"] for r in evidence_index
                     if r.get("id") and r["id"] in trusted_refs]
    case_refs = [f"case:{session.sid}:finding:{i}" for i in range(len(findings))]
    proof_index = (data.get("proof") or {}).get("records") or {}
    proof_refs = []
    if isinstance(proof_index, dict):
        proof_refs = [rec["proof_id"] for rec in proof_index.values()
                      if isinstance(rec, dict) and rec.get("proof_id")]
    references = ([f"evidence:{ref}" for ref in evidence_refs] + case_refs
                  + [f"proof:{ref}" for ref in proof_refs])
    artifact = None
    if services.artifacts:
        try:
            artifact = services.artifacts.create(
                session.sid, "report", reference=str(path),
                text=f"Audit report ({fmt}) ready for {session.target}.",
                references=references,
                author=getattr(context, "_s6_identity", None) or context.author)
        except Exception as exc:
            _log.warning("report.artifact_failed", "report artifact not indexed",
                         {"sid": session.sid, "error": type(exc).__name__})
    previous_report = session.report
    no_report_data = object()
    previous_report_data = session.data.get("report", no_report_data)
    report_sha256 = None
    try:
        report_sha256 = report_mod.file_sha256(path)
    except OSError:
        report_sha256 = None
    session.report = str(path)
    session.data["report"] = {
        "path": str(path), "fmt": fmt, "sha256": report_sha256,
        "artifact": artifact["id"] if artifact else None,
        "artifact_ref": f"artifact:{artifact['id']}" if artifact else None,
        "evidence_refs": evidence_refs, "case_refs": case_refs,
        "proof_refs": proof_refs, "references": references,
        "source": "conversational",
        "actor": getattr(context, "_s6_identity", None) or context.author,
        "org_id": getattr(context, "_s6_org_id", None),
    }
    persist = getattr(services.registry, "persist", None) if services.registry else None
    if callable(persist):
        persistence_error = None
        try:
            durable = persist(session.sid)
        except Exception as exc:
            durable = False
            persistence_error = f"{type(exc).__name__}: {exc}"
        if durable is False:
            session.report = previous_report
            if previous_report_data is no_report_data:
                session.data.pop("report", None)
            else:
                session.data["report"] = previous_report_data
            quarantined = report_mod.quarantine_unregistered(path)
            if artifact and hasattr(services.artifacts, "fail"):
                services.artifacts.fail(artifact["id"],
                                        "report ownership persistence failed")
            _log.warning("report.registration_failed",
                         "published report is unregistered after persistence failure",
                         {"sid": session.sid, "path": str(path),
                          "quarantine_path": quarantined,
                          "persistence_error": persistence_error})
            return _action({
                "ok": False,
                "error": "Report was generated but its ownership could not be saved. "
                         "It is not registered for authorized retrieval; retry or "
                         "contact an administrator to reconcile the saved file.",
            })
    return _action({"path": path, "name": Path(path).name, "fmt": fmt,
                    "sid": session.sid, "artifact": artifact})


def handle_stop(slots, context, services):
    session = context.session
    if not session:
        return _action({"ok": False, "error": "No running session to stop."})
    session.execution.cancel(reason="stop requested by the user")
    return _action({"ok": True, "sid": session.sid,
                    "message": "Stop requested - the assessment will halt at its next "
                               "checkpoint and preserve partial results."})


def handle_prefs(slots, context, services):
    if services.resolver:
        updates = {}
        if slots.get("format"):
            updates["format"] = slots["format"]
        if slots.get("autopilot") is not None:
            updates["autopilot"] = slots["autopilot"]
        # Conversational prefs are always self-only. Organization defaults require the
        # explicit admin route, never a natural-language instruction.
        enforce = bool(settings.AUTH_ENFORCEMENT)
        effective = services.resolver.set_preferences(
            updates,
            owner=getattr(context, "owner", None),
            org_id=getattr(context, "org_id", None),
            scope="user",
            enforce_org=enforce,
        )
        return _action({"ok": True, "defaults": effective,
                        "message": "Preferences updated."})
    return _action({"ok": True, "defaults": context.defaults,
                    "message": "Preferences updated."})


def handle_close(slots, context, services):
    session = context.session
    if not session:
        return _action({"ok": False, "error": "No session to close."})
    session.data["closed"] = True
    session._append({"kind": "closed", "text": "Conversation thread closed.",
                     "ts": _now()})
    return _action({"ok": True, "sid": session.sid,
                    "message": "Thread closed. Start /scan for a new assessment."})


# ---- conversational ----
def _finding_refs(session, findings, limit=5):
    refs = []
    for idx, f in enumerate(findings[:limit]):
        refs.append({"ref": f"finding:{session.sid}:{idx}",
                     "text": f"[{f.get('severity')}] {f.get('name')} at "
                             f"{f.get('matched_at', '')}: {(f.get('info') or '')[:200]}"})
    return refs


def handle_explain(slots, context, services):
    session = context.session
    if not session:
        return _no_session()
    findings = session.data.get("findings") or []
    if not findings:
        return _conversation(handler_text="This session has no findings to explain yet.")
    idx = slots.get("finding_index")
    if idx is None:
        idx = context.finding_index
    if idx is None:
        idx = _top_finding_index(findings)
    if idx is None or idx >= len(findings):
        return _conversation(handler_text="I couldn't find that finding index.")
    f = findings[idx]
    # Evidence-only mode (CI-1.5 P13): deterministic evidence display from
    # stored records, no LLM evidence generation.
    if slots.get("evidence_only"):
        fref = f"finding:{session.sid}:{idx}"
        ev_refs = refs_mod.refs_for_finding(session, idx)
        evid_refs = [r for r in ev_refs if r.startswith("evid:")]
        evidence_index = (session.data.get("evidence") or {}) or {}
        all_records = evidence_index.get("evidence") or []
        evid_records = [r for r in all_records if r.get("finding_ref") == fref]
        grounding = [{"ref": fref,
                      "text": f"[{f.get('severity')}] {f.get('name')} at "
                              f"{f.get('matched_at', '')}: "
                              f"{(f.get('info') or '')[:300]}"}]
        if not evid_records:
            text = (f"Finding: {f.get('name')} [{f.get('severity')}] at "
                    f"{f.get('matched_at', '')}.\n\n"
                    "This finding is present in the assessment, but no "
                    "machine-evidence record was captured for it.")
        else:
            lines = [f"Evidence for {f.get('name')}:",
                     f"Severity: {f.get('severity')}",
                     ""]
            for rec in evid_records:
                src = rec.get("source") or rec.get("engine") or "unknown"
                lines.append(f"- {src} at {rec.get('matched_at', '')}:")
                raw = rec.get("raw", "")
                if raw:
                    excerpt = raw[:400]
                    if len(raw) > 400:
                        excerpt += "..."
                    lines.append(f"  {excerpt}")
                grounding.append({"ref": rec["id"],
                                  "text": f"Evidence record: {rec.get('raw', '')[:200]}"})
            lines.append("")
            lines.append(f"I have {len(evid_records)} machine-evidence "
                         f"record{'s' if len(evid_records) != 1 else ''} "
                         f"linked to this finding.")
            text = "\n".join(lines)
        # Include node refs too
        for link in ev_refs:
            if link.startswith("node:"):
                grounding.append({"ref": link,
                                  "text": "Investigation graph node for this finding."})
        return _conversation(handler_text=text, grounding=grounding,
                             artifacts=[])
    # Default explain path (unchanged): LLM-enriched finding explanation
    cat = _category(f)
    grounding = [{"ref": f"finding:{session.sid}:{idx}",
                  "text": f"[{f.get('severity')}] {f.get('name')} at "
                          f"{f.get('matched_at', '')}: {(f.get('info') or '')[:300]}"}]
    # CR3 §6 explain extension: surface the finding's evidence records and graph node as
    # deterministic deep-link refs. Missing projections yield nothing (never fabricated).
    for link in refs_mod.refs_for_finding(session, idx):
        kind = "node" if link.startswith("node:") else "evidence record"
        grounding.append({"ref": link,
                          "text": f"Investigation deep link to this finding's {kind}."})
    recommendations = [{"ref": f"finding:{session.sid}:{idx}",
                        "text": FIX_KB.get(cat, FIX_KB["generic"])["summary"]}]
    return _conversation(grounding=grounding, recommendations=recommendations,
                         artifacts=[])


def handle_status(slots, context, services):
    session = context.session
    if not session:
        sessions = services.registry.list() if services.registry else []
        owner = getattr(context, "owner", None)
        # The context resolver intentionally disables implicit latest-session
        # binding for pre-session turns. Keep this display-only fallback within
        # the same identity boundary before selecting the newest entry.
        if owner not in (None, "anonymous") and services.registry:
            sessions = [entry for entry in sessions
                        if (candidate := services.registry.get(entry["sid"])) is not None
                        and effective_owner(candidate) == owner]
        elif settings.AUTH_ENFORCEMENT:
            # An authenticated deployment must never turn a missing identity into
            # the anonymous/global registry view.
            sessions = []
        if not sessions:
            return _conversation(handler_text="No assessments yet. Start with /scan "
                                              "<url> to assess a target you own.",
                                 force_hypothesis=True)
        latest = sessions[0]
        return _conversation(handler_text=_posture_text(latest),
                             grounding=[{"ref": f"session:{latest['sid']}",
                                         "text": f"Most recent assessment: "
                                                 f"{latest['target']} - {latest['state']}"}])
    findings = session.data.get("findings") or []
    risk = session.data.get("risk") or {}
    text = _posture_text({"target": session.target, "state": session.state,
                          "findings": len(findings), "severity": _sev_counts(findings)})
    if risk.get("score") is not None:
        text += f" Risk score: {risk['score']}/100."
    return _conversation(handler_text=text,
                         grounding=_finding_refs(session, findings, limit=3))


def handle_help(slots, context, services):
    text = ("I can assess an authorized target, investigate findings, explain why they "
            "matter, trace attack paths, build remediation plans, verify fixes and generate "
            "technical or executive reports.\n\n"
            "You can talk to me normally. If you want to start, give me a target you own "
            "or are authorized to test.")
    return _conversation(handler_text=text, force_hypothesis=True)


def handle_attack_path(slots, context, services):
    session = context.session
    if not session:
        return _no_session()
    attack = session.data.get("attack") or {}
    if not attack:
        return _conversation(handler_text="No attack path was computed for this session.")
    artifact = services.artifacts.create(session.sid, "attack_path", attack,
                                         author=context.author) \
        if services.artifacts else None
    steps = len(attack.get("steps") or [])
    handler = (attack.get("narrative") or attack.get("summary")
               or f"Attack path computed - {steps} chained steps.")
    return _conversation(
        handler_text=handler,
        grounding=[{"ref": f"artifact:{session.sid}:attack_path:v1",
                    "text": f"{steps} chained steps from entry point to impact."}],
        artifacts=[f"artifact:{session.sid}:attack_path:v1"])


def handle_compliance(slots, context, services):
    session = context.session
    if not session:
        return _no_session()
    if slots.get("compliance_action") in ("scope", "export"):
        return _engagement_scope_turn(slots, context, services)
    findings = session.data.get("findings") or []
    if not findings:
        return _conversation(handler_text="No findings to map to compliance controls.")
    mappings = map_findings(findings)
    artifact = services.artifacts.create(session.sid, "compliance_matrix", mappings,
                                         author=context.author) \
        if services.artifacts else None
    counts = summary_counts(mappings)
    text = (f"Candidate control mapping ready - no control was assessed, so every "
            f"status is {MAPPING_STATUS}. Controls mapped - ISO 27001: "
            f"{counts['iso27001']}, SOC 2: {counts['soc2']}, GDPR: "
            f"{counts['gdpr']}. {MAPPING_LIMITATION} Control-by-control detail is "
            "in the compliance matrix artifact and the audit report.")
    return _conversation(handler_text=text,
                         grounding=[{"ref": f"artifact:{session.sid}:compliance_matrix:v1",
                                     "text": text}],
                         artifacts=[f"artifact:{session.sid}:compliance_matrix:v1"])


def _engagement_scope_turn(slots, context, services):
    """P17-04: record the engagement's framework scope, then export it (SQ-COM-006).

    One turn does both, because the question is durable and the export is what
    makes it auditable: `/compliance scope ...` records the scope into the
    session-owned slice and immediately derives the view and the audit pack from
    it, while `/compliance export` re-exports from whatever is already recorded.

    Nothing about the evidence is a parameter. The scope record comes from
    `session.data`, and every mapping input - `control_map`,
    `framework_of_control`, `control_inventory` - is derived inside
    `aegis.fabric.compliance_app` from that record and from this session's own
    committed store and attempt history. There is no control-map argument here or
    at the boundary, so no caller (test or otherwise) can offer one.

    An export with no recorded scope produces no artifact: saying "not recorded"
    is the honest answer, and writing an empty pack would look like one.
    """
    import time

    from aegis.fabric.compliance_app import (
        SCOPE_KEY,
        SCOPE_VERSION,
        audit_pack_for_session,
        engagement_scope_for_session,
        engagement_scope_inputs,
    )

    session = context.session
    author = getattr(context, "author", "aegis")

    if slots.get("compliance_scope_error"):
        return _conversation(
            handler_text=f"{slots['compliance_scope_error']} For example "
                         "`/compliance scope iso27001 A.8.24 A.8.28`.")

    if slots.get("compliance_action") == "scope":
        frameworks = list(slots.get("frameworks") or [])
        if not frameworks:
            return _conversation(
                handler_text="Engagement scope was not recorded - no framework was "
                             "named. Name one, then its controls, for example "
                             "`/compliance scope iso27001 A.8.24 A.8.28`.")
        declared = {
            framework: list(control_ids)
            for framework, control_ids in (slots.get("controls") or {}).items()
            if framework in frameworks
        }
        for framework in frameworks:
            declared.setdefault(framework, [])
        session.data[SCOPE_KEY] = {
            "version": SCOPE_VERSION,
            "frameworks": frameworks,
            "controls": declared,
            "updated_at": time.time(),
            "author": author,
        }
        # Durable from the turn it is recorded, not from the next unrelated write:
        # an engagement scope answered here has to still be the scope after a restart.
        _persist_session_record(session, services)
        recorded = True
    else:
        scope = engagement_scope_for_session(session)
        if not scope or not scope.get("frameworks"):
            return _conversation(
                handler_text="Engagement framework scope is not recorded, so there "
                             "is nothing to export. Record it first with "
                             "`/compliance scope <framework> <controls>`, for "
                             "example `/compliance scope iso27001 A.8.24 A.8.28`.")
        recorded = False

    inputs = engagement_scope_inputs(session)
    pack = audit_pack_for_session(
        inputs.control_map,
        session_ref=f"session:{session.sid}",
        session=session,
        framework_of_control=inputs.framework_of_control,
        control_inventory=inputs.control_inventory,
    )

    scope = engagement_scope_for_session(session) or {}
    counts = scope.get("controls") or {}
    breakdown = ", ".join(
        f"{framework}: {len(counts.get(framework) or [])} control"
        f"{'' if len(counts.get(framework) or []) == 1 else 's'}"
        for framework in (scope.get("frameworks") or [])
    ) or "no frameworks"
    if recorded:
        text = (f"Engagement scope recorded - {breakdown}. "
                "No control was assessed by this command and no framework "
                "catalogue is invented here: the export carries only the controls "
                "this engagement declared and only the records this session "
                "committed.")
    else:
        text = f"Engagement scope in force - {breakdown}."
    if inputs.excluded:
        text += (f" {len(inputs.excluded)} committed record-declared control was "
                 "left out because it sits outside the recorded scope or cannot be "
                 "attributed to one framework: "
                 + ", ".join(inputs.excluded[:3])
                 + ("..." if len(inputs.excluded) > 3 else "."))
    text += (f" Audit pack ready - authority {pack.authority_verification}, not an "
             f"attestation, {len(pack.rows)} row(s) with "
             f"{len(pack.gap_control_ids)} evidence gap(s); "
             f"{len(inputs.evidenced)} in-scope control(s) carry committed "
             "evidence. Control-by-control detail and the pack's own limitations "
             "travel in the compliance audit pack artifact.")

    if not services.artifacts:
        return _conversation(handler_text=text + " No artifact store is available, "
                                                "so the pack was not written.")

    record = services.artifacts.create(session.sid, "compliance_audit_pack",
                                       pack.to_json(), author=author)
    ref = f"artifact:{session.sid}:compliance_audit_pack:v{record['version']}"
    return _conversation(handler_text=text,
                         grounding=[{"ref": ref, "text": text}],
                         artifacts=[ref])


def handle_fix(slots, context, services):
    session = context.session
    if not session:
        return _no_session()
    findings = session.data.get("findings") or []
    if not findings:
        return _conversation(handler_text="This session has no findings to fix yet.")
    playbook = [generate_fix(f) for f in findings[:5]]
    artifact = services.artifacts.create(session.sid, "fix_plan", playbook,
                                         author=context.author) \
        if services.artifacts else None
    grounding = []
    for i, (f, fx) in enumerate(zip(findings[:5], playbook)):
        grounding.append({"ref": f"finding:{session.sid}:{i}",
                          "text": f"{f.get('name')}: {fx['summary']}"})
    text = (f"Fix plan ready for {len(playbook)} findings - ordered steps and commands "
            "are in the fix plan artifact. Apply them, then /verify to re-scan.")
    artifacts = [f"artifact:{session.sid}:fix_plan:v1"]
    if settings.FEATURE_REMEDIATE:
        # CR4-C (remediation contract §2/§4, D1/D2): the /fix turn IS the user-action
        # acknowledgment for work-items (open -> in_progress -> fixed) and refreshes the
        # exact-match fix plan. Suggestions never mutate the target (fix is
        # target_changing False, no gate). Board artifact rides alongside (D7).
        _track_fix_turn(session, findings, context, services, artifact)
        board = _board_artifact(session, services, context.author)
        if board:
            artifacts.append(f"artifact:{session.sid}:remediation_board:v{board['version']}")
    return _conversation(handler_text=text, grounding=grounding,
                         recommendations=[{"ref": f"artifact:{session.sid}:fix_plan:v1",
                                           "text": "Follow the ordered fix steps, then "
                                                   "re-verify."}],
                         artifacts=artifacts)


def handle_verify(slots, context, services):
    session = context.session
    if not session:
        return _no_session()
    findings = session.data.get("findings") or []
    if not findings:
        return _conversation(handler_text="Nothing to verify - no findings recorded.")
    before_ids = [f.get("template_id") for f in findings if f.get("template_id")]
    if not before_ids:
        return _conversation(handler_text="The recorded findings carry no template ids, "
                                          "so a re-scan cannot attribute them.")
    if settings.FEATURE_REMEDIATE:
        return _verify_remediated(session, findings, context, services)
    # Flag-off keeps the legacy Nuclei path when no server-owned profile exists, so the
    # pre-CR4 certificate shape stays byte-identical. The capability-driven UI writes a
    # trusted profile here; it is never read from a browser request.
    profile = session.data.get("verification_profile") or {}
    verify_kwargs = {}
    engine_name = profile.get("engine")
    scope_ids = list(dict.fromkeys(
        str(t) for t in (profile.get("template_ids") or []) if t))
    if engine_name:
        verify_kwargs["engine"] = engine_name
    if scope_ids:
        verify_kwargs["verification_scope"] = scope_ids
    # A server-owned profile is the capability-driven UI path. Include a derived
    # per-finding diff so the UI can report exactly what the engine resolved; the
    # legacy no-profile path keeps its original certificate byte-for-byte.
    if profile:
        verify_kwargs["items"] = [
            {"template_id": f.get("template_id"), "name": f.get("name")}
            for f in findings
            if f.get("template_id") and (not scope_ids or f.get("template_id") in scope_ids)
        ]
    result = verify_fixes(session.target, before_ids, **verify_kwargs)
    cert = certificate(result, session.target)
    verification_id = session.data.get("verification_execution_id")
    if verification_id:
        cert["execution_id"] = verification_id
    session.data["certificate"] = cert
    execution_record = session.data.get("verification_execution")
    if isinstance(execution_record, dict) and execution_record.get("execution_id") == verification_id:
        execution_record["state"] = "completed" if result.get("engine") == "completed" else "failed"
        execution_record["engine_state"] = result.get("engine")
    from aegis import artifacts as artifacts_mod
    artifact = services.artifacts.create(
        session.sid, "verification_certificate", cert,
        author=context.author,
        content_hash=artifacts_mod.content_hash(cert),
    ) if services.artifacts else None
    text = (f"Verification: {cert['status']}. Before {cert['before']} findings, after "
            f"{verification_after_label(cert)}.")
    if cert.get("engine") and cert.get("engine") != "completed":
        text += f" Checked {cert['timestamp']}; re-scan did not run."
    else:
        text += f" Verified {cert['timestamp']}."
    if cert.get("remaining"):
        text += " Still open: " + ", ".join(cert["remaining"][:5])
    return _conversation(handler_text=text,
                         grounding=[{"ref": f"artifact:{session.sid}:verification_certificate:v1",
                                     "text": cert["status"]}],
                         artifacts=[f"artifact:{session.sid}:verification_certificate:v1"])


def handle_ceo(slots, context, services):
    session = context.session
    if not session:
        return _no_session()
    findings = session.data.get("findings") or []
    if not findings:
        return _conversation(handler_text="No findings yet - nothing to summarize for "
                                          "executives.")
    attack = session.data.get("attack") or {}
    risk = session.data.get("risk") or risk_assess(findings)
    persona = slots.get("audience") or "CEO / Executive"
    text = personas_mod.generate(persona, findings, attack, risk)
    return _conversation(handler_text=text, grounding=_finding_refs(session, findings, limit=3))


def handle_monitor(slots, context, services):
    return _conversation(
        handler_text="Continuous monitoring is a Phase 7 capability and isn't wired yet. "
                     "For now I can show risk evolution from past sessions with /status, "
                     "or run a fresh /scan.",
        force_hypothesis=True)


def handle_plan(slots, context, services):
    """CR4: compose a plan proposal over the bound session's stored data.

    The plan itself performs no target activity (contract §2.2/§3): it orchestrates
    derive-only steps. The approval gate and step executor live in
    aegis.conversation.plan; this handler only composes and surfaces the proposal."""
    if not settings.FEATURE_PLAN:
        return _conversation(
            handler_text="AI planning isn't enabled (AEGIS_FEATURE_PLAN=off). I can "
                         "still run each step on demand.",
            force_hypothesis=True)
    session = context.session
    if not session:
        return _no_session()
    from aegis.conversation import plan as plan_mod
    goal = slots.get("goal") or session.target
    plan = plan_mod.compose_plan(session, goal, services)
    if plan is None:
        return _conversation(
            handler_text="This session has no findings yet - a plan needs assessed "
                         "data. Run /scan <url> first, then plan the follow-up steps.",
            force_hypothesis=True)
    return _conversation(
        handler_text=f"I drafted a {len(plan['steps'])}-step plan for "
                     f"{session.target}. Review it in the plan panel.",
        force_hypothesis=True)


def handle_delegate(slots, context, services):
    """CR4-B D3 user-direct: /delegate <agent> <goal> routes a goal turn to a
    registered participant with author=<agent> (participant contract §5).

    The capability record is the authorization boundary: the goal must deterministically
    classify to a capability the participant actually lists, and the denial happens
    before any delegated handler runs (P-A5, default-deny). On success the goal turn is a
    normal worker.submit(..., author=<agent>) — same queue, same R3/R6 checks, same
    llm.error failure path (P-A8). This handler is the delegate intent's own shim; it
    never executes the delegated capability itself."""
    if not settings.FEATURE_AGENTS:
        return _conversation(
            handler_text="Delegation isn't enabled (AEGIS_FEATURE_AGENTS=off). I can "
                         "handle that directly.",
            force_hypothesis=True)
    session = context.session
    if not session:
        return _no_session()
    from aegis.commands import classify, _is_discussion, resolve_explicit_bound_action
    from aegis.commands.registry import get_intent
    from aegis.capabilities import capability_of, get_capability
    from aegis.participants import get_participant

    agent = (slots.get("agent") or "").strip()
    goal = (slots.get("goal") or "").strip()
    if not agent or not goal:
        return _conversation(
            handler_text="To delegate, tell me who and what: /delegate <agent> <goal>, "
                         "e.g. /delegate recon status.",
            force_hypothesis=True)
    rec = get_participant(agent)
    if rec is None or rec["role"] == "user":
        return _conversation(
            handler_text=f"{agent} isn't a registered participant I can delegate to.",
            force_hypothesis=True)
    # DISCUSS != ACT: a delegated goal may only dispatch an operational
    # capability via the same deterministic ACT evidence as every other path
    # (resolve_explicit_bound_action).  Advisory/advice/question goals never
    # reach worker.submit — they are answered conversationally, exactly like
    # /turn and /api/intent.  Keyword presence ("verify", "scan", "report",
    # "fix") can NEVER authorize execution by itself.
    act = resolve_explicit_bound_action(goal)
    if act is not None:
        intent, gslots = act[0], dict(act[1])
    elif _is_discussion(goal):
        return _conversation(
            handler_text=f"That reads as advice or a question, not a single "
                         f"action — {rec['label']} executes actions only. "
                         f"Rephrase as one action, e.g. /delegate {agent} "
                         f"verify it now.",
            force_hypothesis=True)
    else:
        intent, gslots = classify(goal)
        if intent is None:
            return _conversation(
                handler_text=f"I couldn't turn that goal into a capability for "
                             f"{rec['label']}. Rephrase it as a single action.",
                force_hypothesis=True)
    cap = capability_of(intent)
    if cap is None or get_capability(cap) is None or cap not in rec["capabilities"]:
        return _conversation(
            handler_text=f"{rec['label']} can't run that ({intent}) - it's outside its "
                         f"authorized capabilities.",
            force_hypothesis=True)
    # empty-target block: target-changing work still needs an explicit, sanctioned
    # target (P-A7) - the delegated handler must not run without one.
    meta = get_intent(intent)
    if intent == "scan" and not gslots.get("target") and context.asset:
        gslots["target"] = context.asset
    missing = [s for s in (meta["requires"] if meta else []) if not gslots.get(s)]
    if missing:
        return _conversation(
            handler_text=f"{rec['label']} needs a {missing[0]} before acting. Give me "
                         f"one value, e.g. /delegate {agent} scan http://127.0.0.1:8080.",
            force_hypothesis=True)
    services.worker.submit(session, message=goal, intent=intent, slots=gslots,
                           author=agent)
    return _conversation(
        handler_text=f"Delegated to {rec['label']}: {goal}",
        force_hypothesis=True)


HANDLERS = {
    "scan": handle_scan, "open": handle_open, "explain": handle_explain,
    "report": handle_report, "ceo": handle_ceo, "attack_path": handle_attack_path,
    "compliance": handle_compliance, "fix": handle_fix, "verify": handle_verify,
    "status": handle_status, "stop": handle_stop, "prefs": handle_prefs,
    "monitor": handle_monitor, "plan": handle_plan, "delegate": handle_delegate,
    "close": handle_close,
    "help": handle_help,
}


# ---- helpers ----
def _now():
    import time
    return time.time()


def _category(f):
    from aegis.compliance import classify
    return classify(f)


# ---- CR4-C remediation workflow (docs/specs/remediation_contract_v1.md) ----
def _track_fix_turn(session, findings, context, services, plan_artifact):
    """CR4-C: work-item tracking on the /fix acknowledgment turn (contract §2, D1/D2).

    One item per finding (new items start `open`); every non-verified item advances one
    permitted user-action step (`open -> in_progress -> fixed`); plan_ref/author/updated
    refresh in place. Purely a state-machine + provenance write - no target activity
    (fix stays target_changing False). The slice rides data/sessions/{sid}.json (§12)."""
    from aegis.fixes import advance_work_status, ensure_work_items, REMEDIATION_VERSION
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    slice_ = session.data.setdefault(
        "remediation", {"version": REMEDIATION_VERSION, "items": []})
    items = slice_.setdefault("items", [])
    by_ref = {it["finding_ref"]: it for it in items}
    for candidate in ensure_work_items(findings, session.sid,
                                       author=context.author, now=now):
        ref = candidate["finding_ref"]
        it = by_ref.get(ref)
        if it is None:
            it = dict(candidate)
            items.append(it)
            by_ref[ref] = it
        it["status"] = advance_work_status(it["status"])
        if plan_artifact:
            it["plan_ref"] = plan_artifact["id"]
        it["template_id"] = candidate["template_id"]
        it["name"] = candidate["name"]
        it["severity"] = candidate["severity"]
        it["category"] = candidate["category"]
        it["author"] = context.author
        it["updated"] = now
    _persist_remediation(session, services)
    return slice_


def _verify_remediated(session, findings, context, services):
    """CR4-C: proof-only `verified` (contract §3/§4, amendment 4) on the /verify turn.

    Runs the SAME whole-session `verify_fixes` re-scan as today, diffed per work-item;
    only a per-item `resolved: true` result from a real completed scan may move a `fixed`
    item to `verified`. An unavailable/failed engine changes no work-item (honest).
    `verify` remains the only target-changing capability and keeps its R3 gate (§7)."""
    from aegis.fixes import (apply_verification, certificate, ensure_work_items,
                             REMEDIATION_VERSION, verify_fixes)
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    slice_ = session.data.setdefault(
        "remediation", {"version": REMEDIATION_VERSION, "items": []})
    items = slice_.setdefault("items", [])
    by_ref = {it["finding_ref"]: it for it in items}
    for candidate in ensure_work_items(findings, session.sid,
                                       author=context.author, now=now):
        ref = candidate["finding_ref"]
        if ref not in by_ref:
            it = dict(candidate)
            items.append(it)
            by_ref[ref] = it
    profile = session.data.get("verification_profile") or {}
    engine_name = profile.get("engine")
    scope_ids = list(dict.fromkeys(
        str(t) for t in (profile.get("template_ids") or []) if t))
    if scope_ids and not engine_name:
        # A scoped verification must name the engine that can reproduce those ids.
        engine_name = "AEGIS Passive"
    all_before_ids = [f.get("template_id") for f in findings if f.get("template_id")]
    before_ids = [tid for tid in all_before_ids if not scope_ids or tid in scope_ids]
    verify_kwargs = {}
    if engine_name is not None:
        verify_kwargs["engine"] = engine_name
    if scope_ids:
        verify_kwargs["verification_scope"] = scope_ids
    result = verify_fixes(session.target, before_ids, items=items, **verify_kwargs)
    cert = certificate(result, session.target)
    verification_id = session.data.get("verification_execution_id")
    if verification_id:
        cert["execution_id"] = verification_id
    session.data["certificate"] = cert
    execution_record = session.data.get("verification_execution")
    if isinstance(execution_record, dict) and execution_record.get("execution_id") == verification_id:
        execution_record["state"] = "completed" if result.get("engine") == "completed" else "failed"
        execution_record["engine_state"] = result.get("engine")
    from aegis import artifacts as artifacts_mod
    artifact = services.artifacts.create(
        session.sid, "verification_certificate", cert,
        author=context.author,
        content_hash=artifacts_mod.content_hash(cert),
    ) if services.artifacts else None
    verified = []
    if result.get("engine") == "completed":
        verified = apply_verification(items, result.get("results"),
                                      artifact["id"] if artifact else None,
                                      certificate=cert,
                                      author=context.author, now=now)
    # Evidence & Policy Core: a real verification run is the only thing that may move an
    # evidence record's verification_state. Unavailable/busy engines mark records
    # unavailable and never claim success; completed runs mark resolved items verified and
    # remaining items failed. The update is chained into each record's custody ledger.
    from aegis.intel import evidence as evidence_mod
    from aegis.reasoning import freshness
    engine = result.get("engine")
    if engine in ("completed", "unavailable", "busy", "failed"):
        index = session.data.get("evidence") or {}
        records = index.get("evidence") or []
        if records:
            verified_refs = {it.get("finding_ref") for it in verified}
            scoped_ids = set(result.get("verification_scope") or before_ids or [])
            in_scope_refs = {it.get("finding_ref") for it in items
                             if it.get("template_id") in scoped_ids}
            cert_ref = f"artifact:{artifact['id']}" if artifact else None
            engine_label = cert.get("verification_engine") or engine
            for item in items:
                ref = item.get("finding_ref")
                if not ref:
                    continue
                if engine == "completed":
                    if ref in verified_refs:
                        state = "verified"
                    elif ref in in_scope_refs:
                        state = "failed"
                    else:
                        # Out-of-scope work was not retested; it is not a failure.
                        state = "unverified"
                else:
                    state = "unavailable"
                records, _ = evidence_mod.mark_verification(
                    records, ref, state, actor=context.author,
                    certificate_ref=cert_ref, certificate=cert, sid=session.sid,
                    detail=f"verification engine={engine_label}")
            index = {**index, "evidence": records}
            freshness.attach(session, index, "evidence", freshness.EVIDENCE_INPUTS)
            session.emit_data("evidence", index)
    board = _board_artifact(session, services, context.author)
    _persist_remediation(session, services)
    text = (f"Verification: {cert['status']}. Before {cert['before']} findings, after "
            f"{verification_after_label(cert)}.")
    if cert.get("engine") and cert.get("engine") != "completed":
        text += f" Checked {cert['timestamp']}; re-scan did not run."
    else:
        text += f" Verified {cert['timestamp']}."
    if cert.get("remaining"):
        text += " Still open: " + ", ".join(cert["remaining"][:5])
    if cert.get("verification_engine"):
        text += f" Engine: {cert['verification_engine']}."
    if result.get("engine") == "unavailable":
        text += " Re-scan could not run (engine unavailable) - no work-item status changed."
    elif verified:
        text += f" {len(verified)} work-item(s) proven verified by this certificate."
    artifacts = [f"artifact:{session.sid}:verification_certificate:v1"]
    if board:
        artifacts.append(f"artifact:{session.sid}:remediation_board:v{board['version']}")
    return _conversation(handler_text=text,
                         grounding=[{"ref": f"artifact:{session.sid}:verification_certificate:v1",
                                     "text": cert["status"]}],
                         artifacts=artifacts)


def _board_artifact(session, services, author="aegis"):
    """Render-only remediation_board artifact (D7): the audit/replay projection of the
    work-item slice. Derived, never authoritative - the slice + certificates are."""
    from aegis.fixes import board_payload
    slice_ = session.data.get("remediation")
    if not slice_ or not services.artifacts:
        return None
    payload = board_payload(session, slice_.get("items", []))
    try:
        return services.artifacts.create(session.sid, "remediation_board", payload=payload,
                                         author=author)
    except Exception:
        return None


def _persist_session_record(session, services):
    """Durably write a session-owned record via the existing persistence seam (§12).

    Writing into ``session.data`` is memory until this runs: ``Registry.get`` only
    reads memory, and the only thing a restart reads is the file ``persist`` writes
    (``Registry._load`` -> ``Session.from_dict``). A registry without a ``persist``
    hook (test doubles) is skipped gracefully rather than failing the turn.
    """
    reg = services.registry if services else None
    if reg is not None and hasattr(reg, "persist"):
        try:
            reg.persist(session.sid)
        except Exception:
            pass


def _persist_remediation(session, services):
    """Durably write the slice via the existing session-persistence seam (§12). A
    registry without a persist() hook (test doubles) is skipped gracefully."""
    _persist_session_record(session, services)


def _top_finding_index(findings):
    rank = settings.SEVERITY_RANK
    best, best_i = -1, None
    for i, f in enumerate(findings):
        r = rank.get(f.get("severity", "info"), 0)
        if r > best:
            best, best_i = r, i
    return best_i


def _sev_counts(findings):
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        sev = f.get("severity", "info")
        counts[sev] = counts.get(sev, 0) + 1
    return counts


def _posture_text(s):
    sev = s.get("severity") or {}
    parts = [f"{k}: {v}" for k, v in sev.items() if v]
    return (f"Target {s.get('target')} is {s.get('state')} with {s.get('findings', 0)} "
            f"findings" + (" (" + ", ".join(parts) + ")" if parts else "") + ".")
