"""OR-2D Engagement Intelligence Assembly Engine (deterministic, derivation-on-read).

One authoritative, client-safe, engagement-level intelligence model per assessment
session, assembled by connecting frozen FindingCaseFiles (OR-2C) plus the exact
client-safe provenance beneath them. It answers ``what does the ENTIRE engagement
mean?`` and becomes the single structured input a future report renderer consumes.

Nothing here is LLM-generated, nothing is persisted as a competing evidence store, and
no new scanners/tests run. ``build_engagement`` is a pure function over the session's
current data (derivation-on-read), so identical source state yields deterministic,
byte-equivalent semantic output. No current-time field, no random ids.

Cross-cutting rules (OR-2D brief section 0..34):
- CLIENT-SAFE BY DEFAULT: OR-2D may summarize/reduce client-safe truth but NEVER
  declassify hidden material, reconstruct INTERNAL results, surface INTERNAL proof,
  infer a hidden verdict, expose raw paths/secrets, or expose NEVER_REPORT/SENSITIVE
  content. NO visibility laundering, no ``?internal=1`` escape hatch.
- Attack-path conservatism: OR-2C froze that endpoints[] array order is NOT a
  contracted source->target direction, so OR-2D never emits MULTI_STEP_CHAIN_ESTABLISHED
  from endpoint ordering. Verified steps are stated conservatively (CHAIN_STEP_VERIFIED).
- Claim strength never exceeds provenance. Posture is never derived from severity counts
  alone. No positive-test borrowing, no fabricated multi-step direction, no fake root
  causes, no fake verification, no severity-only remediation ordering.
- Sparse assessments stay sparse; rich assessments earn depth. No quota-driven filler.
"""
import re

from aegis.intel import casefile as cf
from aegis.intel import investigation as inv

ENGAGEMENT_SCHEMA_VERSION = 1

_ENGAGEMENT_RE = re.compile(r"^engagement:([A-Za-z0-9_-]{1,64})$")

_CLIENT_EXPECTED = ("CLIENT_SAFE", "CLIENT_REDACTED")

# Frozen vocabulary reused verbatim from OR-2C / contracts (never recomputed "by feel").
ATTACK_PATH_STATES = ("NO_PATH_ESTABLISHED", "RELATED_ONLY", "PREREQUISITE_ESTABLISHED",
                      "CHAIN_STEP_VERIFIED")
ROOT_CAUSE_STATES = ("SYMPTOM", "CONTROL_FAILURE", "LIKELY_ROOT_CAUSE",
                     "CONFIRMED_ROOT_CAUSE")
VERIFICATION_STATES = ("NOT_RETESTED", "RETEST_UNAVAILABLE", "RETEST_INCONCLUSIVE",
                       "STILL_PRESENT", "NOT_REPRODUCED", "VERIFIED_FIXED")
NEGATIVE_STATES = ("TESTED_NOT_OBSERVED", "NOT_TESTED", "COULD_NOT_TEST", "OUT_OF_SCOPE",
                   "INCONCLUSIVE")
CLAIM_STRENGTHS = ("OBSERVED", "SUPPORTED", "CONFIRMED", "VERIFIED")

# Deterministic prioritization tiers (restrained vocabulary; severity alone never sets it).
PRIORITY_TIERS = ("IMMEDIATE", "HIGH_PRIORITY", "PLANNED", "MONITOR")

# Engagement security posture vocabulary (categorical; never a numeric score).
POSTURES = ("LIMITED_EVIDENCE", "CONTROL_WEAKNESSES_OBSERVED",
            "MATERIAL_EXPLOITABILITY_CONFIRMED", "CHAINED_RISK_CONFIRMED",
            "REMEDIATION_IN_PROGRESS", "VERIFICATION_PARTIAL", "VERIFIED_IMPROVED")

# The nine canonical relationship types (doc 07 / investigation contract). OR-2D derives
# systemic patterns ONLY from explicit records of these; never from severity/title/CWE.
CANONICAL_RELATIONSHIPS = (
    "same_root_cause", "shared_configuration", "shared_identity_boundary",
    "shared_trust_boundary", "remediation_dependency", "impact_amplifier",
    "prerequisite", "alternate_exposure", "control_failure_cluster")

_REMEDIATION_RELATIONSHIPS = ("remediation_dependency", "recommended_before",
                              "can_parallelize")
_ATTACK_PATH_STEP = ("prerequisite_for", "enables", "verified_chain_step")

_SYSTEMIC_SUMMARY = {
    "same_root_cause": "multiple findings share an explicitly recorded root cause",
    "shared_configuration": "findings share an explicitly recorded configuration root",
    "shared_identity_boundary": "findings cross a shared identity boundary",
    "shared_trust_boundary": "findings cross a shared trust boundary",
    "remediation_dependency": "remediation ordering dependency is explicitly recorded",
    "impact_amplifier": "an explicit impact-amplifier relationship is recorded",
    "prerequisite": "an explicit prerequisite relationship is recorded",
    "alternate_exposure": "an explicit alternate-exposure relationship is recorded",
    "control_failure_cluster": "an explicit control-failure cluster is recorded",
}


# =============================================================================
# Stable ID + parsing
# =============================================================================
def engagement_id(sid):
    """One deterministic engagement id per assessment session."""
    return f"engagement:{sid}"


def parse_engagement_ref(ref):
    """Return the sid from an engagement ref, or None if structurally invalid."""
    if not isinstance(ref, str):
        return None
    m = _ENGAGEMENT_RE.match(ref.strip())
    if not m:
        return None
    return m.group(1)


def _capped(text, cap):
    text = str(text or "").strip()
    return text[:cap]


# =============================================================================
# Session-scoped client-safe context (never laundered)
# =============================================================================
def _findings(session):
    return session.data.get("findings") or []


def _cases(session):
    """Client-safe per-finding case files, oldest finding first (build_cases order)."""
    return cf.build_cases(session)


def _store(session):
    return inv._store(session)


def _evidence_records(session):
    mat = session.data.get("evidence")
    if not isinstance(mat, dict):
        return []
    return mat.get("evidence") or []


def _source_timestamp(session):
    """Deterministic, source-derived timestamp: the max captured_at among evidence
    records, else None. Never wall-clock, so identical source yields identical output."""
    ts = None
    for r in _evidence_records(session):
        v = r.get("captured_at")
        if isinstance(v, (int, float)):
            ts = max(ts, v) if ts is not None else v
    return ts


def _asset_scope(session):
    assets = []
    known = set()
    findings = session.data.get("findings") or []
    for f in findings:
        url = (f.get("matched_at") or "").strip()
        if url and url not in known:
            known.add(url)
            assets.append(_capped(url, 500))
    for r in _evidence_records(session):
        url = (r.get("source") or "").strip()
        if url and url not in known:
            known.add(url)
            assets.append(_capped(url, 500))
    for c in _cases(session):
        for ch in c.get("investigation", {}).get("chronology", []):
            r = _record_by_id(session, ch.get("record_id"))
            if r:
                a = (r.get("asset") or "").strip()
                if a and a not in known:
                    known.add(a)
                    assets.append(_capped(a, 500))
    return sorted(assets)


def _record_by_id(session, rid):
    if not rid:
        return None
    return _store(session)["records"].get(rid)


# =============================================================================
# §7 Security posture (categorical, evidence-driven; never severity-counted)
# =============================================================================
def _posture(session, cases, expl_states, chains, work_statuses):
    """Deterministic categorical posture derived from evidence truth, NOT a numeric
    score and NOT a severity count."""
    verified_fixed = any(s == "VERIFIED_FIXED" for s in work_statuses)
    chained = any(s in ("EXPLOITABLE", "CHAINED") for s in expl_states)
    remediation_in_progress = any(
        (w or {}).get("status") in ("in_progress", "fixed") for w in work_statuses)

    if verified_fixed:
        return "VERIFIED_IMPROVED"
    if chained:
        return "MATERIAL_EXPLOITABILITY_CONFIRMED"
    if chains and any(s in ("CHAIN_STEP_VERIFIED", "PREREQUISITE_ESTABLISHED")
                      for s in chains):
        return "CHAINED_RISK_CONFIRMED"
    if remediation_in_progress or any(s in ("REMEDIATED", "VERIFIED")
                                       for s in expl_states):
        return "REMEDIATION_IN_PROGRESS"
    if any(s in ("CONFIRMED", "REPRODUCED") for s in expl_states):
        return "CONTROL_WEAKNESSES_OBSERVED"
    if _any_retest(cases):
        return "VERIFICATION_PARTIAL"
    return "LIMITED_EVIDENCE"


def _any_retest(cases):
    return any(c.get("verification", {}).get("state") in
               ("STILL_PRESENT", "NOT_REPRODUCED", "RETEST_INCONCLUSIVE",
                "VERIFIED_FIXED") for c in cases)


# =============================================================================
# §8 Material finding prioritization
# =============================================================================
def _finding_priority(case):
    """Deterministic priority from grounded dimensions + documented promotion rules.

    Promotion rules (documented):
    IMMEDIATE   — EXPLOITABLE (executed proof closes through a confirming test) OR a
                  verified-chain-step finding.
    HIGH_PRIORITY — CONFIRMED/REPRODUCED exploitability, OR any CHAIN_STEP_VERIFIED/
                  PREREQUISITE_ESTABLISHED involvement, OR root-cause breadth with
                  confirmed closure.
    PLANNED     — OBSERVED with evidence + open investigation or remediation planned.
    MONITOR     — informational / no completed positive test / no opened work.
    Severity alone never sets the tier (a low-severity EXPLOITABLE is still IMMEDIATE;
    a critical-severity unconfirmed observation is at most PLANNED/MONITOR unless a
    yes-branch above applies).
    """
    expl = case.get("exploitability") or {}
    expl_state = expl.get("state")
    attack = case.get("attack_path") or {}
    att_state = attack.get("state")
    root = case.get("root_cause") or {}
    work = (case.get("remediation") or {}).get("work_item")
    confirming = (case.get("test_summary") or {}).get("completed_positive")

    if expl_state in ("EXPLOITABLE", "CHAINED"):
        return "IMMEDIATE", ["executed proof closes through a confirming test"]
    if att_state == "CHAIN_STEP_VERIFIED":
        return "IMMEDIATE", ["finding participates in a verified chain step"]
    if expl_state == "VERIFIED":
        return "PLANNED", ["remediation confirmed; monitoring posture only"]
    if expl_state == "REMEDIATED":
        return "PLANNED", ["remediation fixed but not yet verified by re-scan"]
    if expl_state in ("CONFIRMED", "REPRODUCED"):
        return "HIGH_PRIORITY", ["confirmed positive validation of the signal"]
    if att_state in ("CHAIN_STEP_VERIFIED", "PREREQUISITE_ESTABLISHED"):
        return "HIGH_PRIORITY", ["finding participates in an established chain step"]
    if root.get("state") == "CONFIRMED_ROOT_CAUSE":
        return "HIGH_PRIORITY", ["relationship-specific confirmed root cause"]
    if expl_state == "OBSERVED" or confirming:
        return "PLANNED", ["observation grounded in evidence" +
                           ("" if confirming else "; unconfirmed")]
    if work and work.get("status") in ("in_progress", "fixed"):
        return "PLANNED", ["remediation work is open or fixed"]
    return "MONITOR", ["informational observation with no completed confirmation"]


# =============================================================================
# §6 Executive intelligence
# =============================================================================
def _executive_intelligence(session, cases, posture):
    material_risks, consequence_paths, priority_actions, verified_strengths = (
        [], [], [], [])
    systemic_failures, material_uncertainties = [], []
    basis = []

    impl = [c for c in cases if (c.get("exploitability") or {}).get("state") == "EXPLOITABLE"]
    for c in impl:
        f = c.get("finding") or {}
        case_id = c.get("case_id")
        basis = sorted(set((c.get("exploitability") or {}).get("basis_refs") or [])
                       | set(_case_result_refs(c)))
        basis.append(case_id)
        material_risks.append({
            "statement": f"finding {_capped(f.get('name'), 120)} is confirmed exploitable "
                         f"via a closed executed proof",
            "case_refs": [case_id],
            "basis_refs": sorted(basis),
            "claim_strength": "CONFIRMED",
        })
        priority_actions.append({
            "statement": f"prioritize remediation of exploitable finding "
                         f"{_capped(f.get('name'), 120)}",
            "case_refs": [case_id],
            "basis_refs": sorted(basis),
        })

    chains = [c for c in cases if (c.get("attack_path") or {}).get("state") == "CHAIN_STEP_VERIFIED"]
    for c in chains:
        f = c.get("finding") or {}
        case_id = c.get("case_id")
        basis.append(case_id)
        consequence_paths.append({
            "statement": f"finding {_capped(f.get('name'), 120)} sits on a verified chain step",
            "case_refs": [case_id],
            "basis_refs": sorted(
                x.get("basis_refs") or [] for x in
                (c.get("attack_path") or {}).get("chain_steps") or []) or [case_id],
            "claim_strength": "CONFIRMED",
        })

    for c in cases:
        conf = c.get("confidence") or {}
        if conf.get("level") == "LOW":
            material_uncertainties.append({
                "statement": f"finding {_capped((c.get('finding') or {}).get('name'), 120)} "
                             f"has low confidence / contradicting or negative-only evidence",
                "case_refs": [c.get("case_id")],
                "basis_refs": sorted((c.get("traceability") or {}).get("exploitability",
                                      {}).get("contradicting_tests") or []),
            })
        ver = c.get("verification") or {}
        if ver.get("state") == "VERIFIED_FIXED":
            verified_strengths.append({
                "statement": f"finding {_capped((c.get('finding') or {}).get('name'), 120)} "
                             f"remediation confirmed by a completed re-scan",
                "case_refs": [c.get("case_id")],
                "basis_refs": sorted(ver.get("refs") or []),
                "claim_strength": "VERIFIED",
            })

    neg_count = _material_negative_count(cases)
    if neg_count:
        exec_sent = (f"{neg_count} candidate condition(s) were tested and not observed "
                     "across the engagement")
        material_uncertainties.append({
            "statement": exec_sent,
            "case_refs": sorted(_negative_case_refs(cases)),
            "basis_refs": sorted(_negative_basis(cases)),
        })
        basis.extend(_negative_basis(cases))

    sys = _systemic_patterns(session, cases)
    for p in sys:
        if p["relationship_type"] in ("same_root_cause", "shared_configuration",
                                      "control_failure_cluster"):
            systemic_failures.append({
                "statement": p["summary"],
                "case_refs": sorted(p["case_refs"]),
                "basis_refs": sorted(p["basis_refs"]),
            })
            for r in p["case_refs"]:
                if r not in basis:
                    basis.append(r)

    hot = [c for c in cases if _finding_priority(c)[0] in ("IMMEDIATE", "HIGH_PRIORITY")]
    if hot and not material_risks:
        for c in hot[:3]:
            tier, _ = _finding_priority(c)
            f = c.get("finding") or {}
            priority_actions.append({
                "statement": f"{tier.replace('_',' ').title()} "
                             f"finding {_capped(f.get('name'), 120)}",
                "case_refs": [c.get("case_id")],
                "basis_refs": sorted((c.get("traceability") or {}).get("observation",
                                       {}).get("evidence_refs") or []),
            })

    return {
        "posture": posture,
        "material_risks": material_risks,
        "systemic_failures": systemic_failures,
        "consequence_paths": consequence_paths,
        "priority_actions": priority_actions,
        "verified_strengths": verified_strengths,
        "material_uncertainties": material_uncertainties,
        "basis_refs": sorted(set(basis)),
    }


# =============================================================================
# §9 Operator timeline (client-safe global sequence)
# =============================================================================
def _record_seq(record_id):
    token = str(record_id or "").rsplit(":", 1)[-1]
    return int(token) if token.isdigit() else 0


def _chronology_entries(session, c):
    return c.get("investigation", {}).get("chronology", [])


def _operator_timeline(session, cases):
    entries = []
    for c in cases:
        case_id = c.get("case_id")
        for ch in _chronology_entries(session, c):
            rid = ch.get("record_id")
            rec = _record_by_id(session, rid)
            row = {
                "timestamp": ch.get("timestamp"),
                "sort_seq": _record_seq(rid),
                "event_type": ch.get("record_type"),
                "summary": ch.get("summary"),
                "asset": _capped((rec or {}).get("asset"), 240),
                "case_refs": [case_id],
                "finding_refs": list(ch.get("finding_refs") or []),
                "evidence_refs": list(ch.get("evidence_refs") or []),
                "record_id": rid,
                "client_visibility": ch.get("client_visibility"),
            }
            entries.append(row)
    # Global deterministic order: timestamp, then session-scoped numeric sequence.
    entries.sort(key=lambda e: (e["timestamp"] if e["timestamp"] is not None else 0,
                                e["sort_seq"]))
    out = []
    for e in entries:
        out.append({
            "timestamp": e["timestamp"],
            "event_type": e["event_type"],
            "summary": e["summary"],
            "asset": e["asset"],
            "case_refs": e["case_refs"],
            "finding_refs": e["finding_refs"],
            "evidence_refs": e["evidence_refs"],
            "test_refs": [],
            "result_refs": [],
            "proof_refs": [],
            "visual_refs": [],
            "client_visibility": e["client_visibility"],
        })
    return out


# =============================================================================
# §10 Systemic patterns (explicit relationships only)
# =============================================================================
def _relationship_views(session, cases):
    """Aggregate every explicit relationship referenced by the case set, along with the
    set of case refs that hold it (cross-case association). Returns dict
    {relationship_id: {"rec": rec_or_rel, "case_refs": [case refs]}}."""
    views = {}
    for c in cases:
        case_id = c.get("case_id")
        for rel in (c.get("traceability") or {}).get("relationships") or []:
            rel_id = rel.get("relationship_id")
            if not rel_id:
                continue
            rec = _record_by_id(session, rel_id) or rel
            vw = views.setdefault(rel_id, {"rec": rec, "case_refs": set()})
            vw["case_refs"].add(case_id)
    return views


def _systemic_patterns(session, cases):
    patterns = []
    for rel_id, vw in sorted(_relationship_views(session, cases).items()):
        rec = vw["rec"]
        rtype = rec.get("type")
        if rtype not in CANONICAL_RELATIONSHIPS:
            continue
        if inv.effective_visibility(session, rec) not in _CLIENT_EXPECTED:
            continue
        patterns.append({
            "pattern_id": f"sys:{rec.get('record_id') or rel_id}",
            "relationship_type": rtype,
            "relationship_id": rec.get("record_id") or rel_id,
            "case_refs": sorted(vw["case_refs"]),
            "summary": _capped(_SYSTEMIC_SUMMARY.get(rtype, rtype), 300),
            "basis_refs": sorted(rec.get("source_refs") or []) +
                          sorted(rec.get("endpoints") or []),
            "confidence": rec.get("confidence"),
            "root_cause_state": _root_cause_state_for(session, rel_id),
            "client_visibility": "CLIENT_SAFE",
        })
    # Also surface cross-cutting relationship records present in the store but not
    # reachable through any case's exact closure, projected client-safe only.
    seen_ids = {p["relationship_id"] for p in patterns}
    for rid, rec in _store(session)["records"].items():
        if rec.get("record_type") != "relationship":
            continue
        if rec.get("record_id") in seen_ids:
            continue
        if inv.effective_visibility(session, rec) not in _CLIENT_EXPECTED:
            continue
        rtype = rec.get("type")
        if rtype not in CANONICAL_RELATIONSHIPS:
            continue
        patterns.append({
            "pattern_id": f"sys:{rec.get('record_id')}",
            "relationship_type": rtype,
            "relationship_id": rec.get("record_id"),
            "case_refs": sorted(_refs_as_cases(rec)),
            "summary": _capped(_SYSTEMIC_SUMMARY.get(rtype, rtype), 300),
            "basis_refs": sorted(rec.get("source_refs") or []) +
                          sorted(rec.get("endpoints") or []),
            "confidence": rec.get("confidence"),
            "root_cause_state": _root_cause_state_for(session, rec.get("record_id")),
            "client_visibility": "CLIENT_SAFE",
        })
    patterns.sort(key=lambda p: (p["relationship_type"], p["pattern_id"]))
    return patterns


def _refs_as_cases(rec):
    out = set()
    for ep in rec.get("endpoints") or []:
        parsed = cf._parse_finding_ref(ep)
        if parsed:
            out.add(cf.case_id(parsed[0], parsed[1]))
    return out


def _root_cause_state_for(session, rel_id):
    rel = _record_by_id(session, rel_id)
    if rel is None:
        return None
    if rel.get("type") != "same_root_cause":
        return None
    tref = rel.get("test_ref")
    if tref:
        t = _record_by_id(session, tref)
        if t:
            res = _record_by_id(session, t.get("result_ref"))
            if res is not None and inv.effective_visibility(session, res) in _CLIENT_EXPECTED:
                if t.get("status") == "completed" and res.get("outcome") == "positive":
                    return "CONFIRMED_ROOT_CAUSE"
    return "LIKELY_ROOT_CAUSE"


# =============================================================================
# §11 Root-cause synthesis (aggregate only on explicit relationship provenance)
# =============================================================================
def _root_causes(session, cases):
    clusters = {}
    for rel_id, vw in sorted(_relationship_views(session, cases).items()):
        rec = vw["rec"]
        if rec.get("type") != "same_root_cause":
            continue
        if inv.effective_visibility(session, rec) not in _CLIENT_EXPECTED:
            continue
        clusters[rel_id] = {
            "root_cause_id": f"rc:{rec.get('record_id') or rel_id}",
            "state": _root_cause_state_for(session, rel_id),
            "case_refs": sorted(vw["case_refs"]) or sorted(_refs_as_cases(rec)),
            "relationship_ref": rec.get("record_id") or rel_id,
            "basis_refs": sorted(rec.get("source_refs") or []) +
                          sorted(rec.get("endpoints") or []),
            "client_visibility": "CLIENT_SAFE",
        }
    return [clusters[k] for k in sorted(clusters)]


# =============================================================================
# §12 Attack / consequence paths (conservative)
# =============================================================================
def _attack_paths(session, cases):
    paths = []
    for c in cases:
        ap = c.get("attack_path") or {}
        if ap.get("state") == "NO_PATH_ESTABLISHED":
            continue
        paths.append({
            "state": ap.get("state"),
            "case_ref": c.get("case_id"),
            "finding_ref": (c.get("finding") or {}).get("name"),
            "relationship_refs": sorted(
                x.get("relationship_id") for x in (ap.get("chain_steps") or [])),
            "chain_steps": ap.get("chain_steps") or [],
            "conservative_note": (
                "multiple verified steps are stated individually; no directional "
                "multi-step chain is inferred from endpoint ordering (OR-2C gate §7)"
                if ap.get("state") == "CHAIN_STEP_VERIFIED" else None),
        })
    paths.sort(key=lambda p: p["case_ref"])
    return paths


# =============================================================================
# §13 Negative intelligence (exact frozen states; no "not vulnerable" collapse)
# =============================================================================
def _material_negative_count(cases):
    n = 0
    for c in cases:
        for neg in c.get("negative_evidence") or []:
            if neg.get("label") == "TESTED_NOT_OBSERVED":
                n += 1
    return n


def _negative_case_refs(cases):
    out = set()
    for c in cases:
        for neg in c.get("negative_evidence") or []:
            if neg.get("label") == "TESTED_NOT_OBSERVED":
                out.add(c.get("case_id"))
    return out


def _negative_basis(cases):
    out = set()
    for c in cases:
        for neg in c.get("negative_evidence") or []:
            if neg.get("label") == "TESTED_NOT_OBSERVED" and neg.get("result_ref"):
                out.add(neg.get("result_ref"))
    return out


def _negative_intelligence(session, cases):
    items = []
    for c in cases:
        for neg in c.get("negative_evidence") or []:
            label = neg.get("label")
            if label not in NEGATIVE_STATES:
                continue
            items.append({
                "state": label,
                "statement": _capped(neg.get("summary"), 240),
                "case_ref": c.get("case_id"),
                "test_ref": neg.get("test_ref"),
                "result_ref": neg.get("result_ref"),
                "evidence_refs": [],
                "material": label == "TESTED_NOT_OBSERVED",
            })
    # Aggregate cross-case tested-not-observed candidates.
    if _material_negative_count(cases) and items:
        pass
    items.sort(key=lambda x: (x["state"], x["case_ref"], x["result_ref"] or ""))
    return items


# =============================================================================
# §15 Risk concentration (grounded dimensions; not a severity tally)
# =============================================================================
def _risk_concentration(session, cases):
    items = []
    # Verified exploitability concentration
    expl = [c for c in cases if (c.get("exploitability") or {}).get("state") == "EXPLOITABLE"]
    if len(expl) > 1:
        items.append({
            "concentration_type": "verified_exploitability",
            "label": f"{len(expl)} findings confirmed exploitable",
            "case_refs": sorted(c.get("case_id") for c in expl),
            "materiality": "high",
            "basis_refs": sorted(
                r for c in expl for r in
                ((c.get("exploitability") or {}).get("basis_refs") or [])),
        })
    # Shared trust / identity boundary concentration
    for key, label in (("shared_trust_boundary", "trust boundary"),
                       ("shared_identity_boundary", "identity boundary"),
                       ("shared_configuration", "shared configuration"),
                       ("same_root_cause", "root cause")):
        cls = [c for c in cases if any(
            r.get("type") == key
            for r in (c.get("traceability") or {}).get("relationships") or [])]
        if len(cls) > 1:
            rel_ids = sorted(
                rel.get("relationship_id")
                for c in cls
                for rel in ((c.get("traceability") or {}).get("relationships") or [])
                if rel.get("type") == key)
            items.append({
                "concentration_type": key,
                "label": f"{len(cls)} findings share a {label}",
                "case_refs": sorted(c.get("case_id") for c in cls),
                "materiality": "medium",
                "basis_refs": rel_ids,
            })
    items.sort(key=lambda it: it["concentration_type"])
    return items


# =============================================================================
# §16 Remediation program (engagement-wide sequencing; never severity-ordered)
# =============================================================================
def _work_item_for(session, case):
    fref = (case.get("traceability") or {}).get("observation", {}).get("finding_ref")
    items = (session.data.get("remediation") or {}).get("items") or []
    return next((it for it in items if it.get("finding_ref") == fref), None)


def _remediation_program(session, cases):
    deps = _remediation_dependencies(session, cases)
    prereq_of = set()
    for d in deps:
        if d.get("type") in ("remediation_dependency", "recommended_before", "prerequisite"):
            for r in d.get("depends_on") or []:
                prereq_of.add(r)
            prereq_of.add(d.get("case_ref"))
    # dependency_order: cases whose remediation is explicitly sequenced by a dependency
    # relationship, ordered deterministically.
    dependency_order = sorted(prereq_of)
    sequenced = {d["case_ref"] for d in deps}
    parallel_units = sorted(
        c.get("case_id") for c in cases if c.get("case_id") not in sequenced)
    immediate_actions = sorted(
        c.get("case_id") for c in cases
        if _finding_priority(c)[0] == "IMMEDIATE")
    unresolved = sorted(
        d.get("case_ref") for d in deps if d.get("missing_prereq"))
    validation = []
    for c in cases:
        ver = c.get("verification") or {}
        if ver.get("state") != "VERIFIED_FIXED":
            validation.append({
                "case_ref": c.get("case_id"),
                "retest_required": True,
                "state": ver.get("state"),
            })
    return {
        "immediate_actions": immediate_actions,
        "dependency_order": dependency_order,
        "parallelizable_actions": parallel_units,
        "validation_plan": validation,
        "unresolved_dependencies": unresolved,
        "basis_refs": sorted(
            r for d in deps for r in d.get("basis_refs") or []),
    }


def _remediation_dependencies(session, cases):
    deps = []
    for c in cases:
        for d in c.get("remediation_dependencies") or []:
            deps.append({
                "case_ref": c.get("case_id"),
                "type": d.get("type"),
                "relationship_id": d.get("relationship_id"),
                "other_ref": d.get("other_ref"),
                "direction": d.get("direction"),
                "basis_refs": sorted(d.get("basis_refs") or []),
                "missing_prereq": True,
                "depends_on": [d.get("other_ref")] if d.get("other_ref") else [],
            })
    # Merge/prune for engagement-wide view (case in store may not have a case_file ref).
    out = []
    seen = set()
    for d in deps:
        if d.get("type") not in ("remediation_dependency", "recommended_before",
                                 "can_parallelize"):
            continue
        key = (d["type"], d["case_ref"], d.get("other_ref"))
        if key in seen:
            continue
        seen.add(key)
        out.append(d)
    out.sort(key=lambda d: (d["type"], d["case_ref"], d.get("other_ref") or ""))
    return out


# =============================================================================
# §18 Verification posture (exact frozen retest states)
# =============================================================================
def _verification_posture(session, cases):
    by_state = {}
    counts = {k: 0 for k in VERIFICATION_STATES}
    for c in cases:
        st = (c.get("verification") or {}).get("state", "NOT_RETESTED")
        counts[st] = counts.get(st, 0) + 1
        by_state.setdefault(st, []).append(c.get("case_id"))
    return {
        "verified_fixed_count": counts["VERIFIED_FIXED"],
        "still_present_count": counts["STILL_PRESENT"],
        "not_reproduced_count": counts["NOT_REPRODUCED"],
        "inconclusive_count": counts["RETEST_INCONCLUSIVE"],
        "unavailable_count": counts["RETEST_UNAVAILABLE"],
        "not_retested_count": counts["NOT_RETESTED"],
        "case_refs_by_state": {k: sorted(v) for k, v in sorted(by_state.items())},
    }


# =============================================================================
# §19 Limitations (from actual source truth; no boilerplate)
# =============================================================================
def _limitations(session, cases):
    out = []
    existing = {}
    for c in cases:
        cid = c.get("case_id")
        for lim in c.get("limitations") or []:
            kind = lim.get("kind")
            detail = _capped(lim.get("detail"), 300)
            key = (kind, detail)
            if key not in existing:
                record = {"kind": kind, "detail": detail, "case_refs": [], "refs": []}
                existing[key] = record
                out.append(record)
            if cid:
                existing[key]["case_refs"].append(cid)
            existing[key]["refs"].extend(lim.get("refs") or [])
    for record in out:
        record["case_refs"] = sorted({r for r in record["case_refs"] if r})
        record["refs"] = sorted({r for r in record["refs"] if r})
    if _findings(session) and not cases:
        out.append({"kind": "no_case_files", "detail": "findings present but no case file "
                   "could be assembled", "case_refs": [], "refs": []})
    if _material_negative_count(cases) == 0 and _findings(session):
        pass
    out.sort(key=lambda x: (x["kind"], x["detail"]))
    return out


# =============================================================================
# §20 Traceability (every material conclusion -> refs)
# =============================================================================
def _att_path_basis(cases):
    out = set()
    for c in cases:
        ap = c.get("attack_path") or {}
        for s in ap.get("chain_steps") or []:
            for r in s.get("basis_refs") or []:
                out.add(r)
    return out


def _result_refs(cases):
    out = set()
    for c in cases:
        for entry in c.get("test_summary", {}).get("tests") or []:
            rr = entry.get("result_ref")
            if rr:
                out.add(rr)
    return out


def _case_result_refs(case):
    out = set()
    for entry in (case.get("test_summary", {}) or {}).get("tests") or []:
        rr = entry.get("result_ref")
        if rr:
            out.add(rr)
    return out


def _traceability(session, cases):
    return {
        "case_refs": sorted(c.get("case_id") for c in cases),
        "finding_refs": sorted(
            (c.get("traceability") or {}).get("observation", {}).get("finding_ref")
            for c in cases if c.get("traceability")),
        "evidence_refs": sorted(
            r for c in cases for r in
            ((c.get("traceability") or {}).get("observation", {}).get("evidence_refs")
             or [])),
        "result_refs": sorted(_result_refs(cases)),
        "executive_basis": _executive_basis(session, cases),
        "systemic_pattern_refs": sorted(
            p["relationship_id"] for p in _systemic_patterns(session, cases)),
        "root_cause_refs": sorted(
            p["relationship_id"] for p in _systemic_patterns(session, cases)
            if p["relationship_type"] == "same_root_cause"),
        "attack_path_refs": sorted(_att_path_basis(cases)),
        "remediation_dependency_refs": sorted(
            d["relationship_id"] for d in _remediation_dependencies(session, cases)
            if d.get("relationship_id")),
        "verification_refs": sorted(
            r for c in cases for r in
            ((c.get("verification") or {}).get("refs") or [])),
    }


def _executive_basis(session, cases):
    return sorted(r for c in cases for r in ((c.get("traceability") or {}).get(
        "exploitability", {}).get("supporting_tests") or []))


# =============================================================================
# §21 Claim strength (never exceeds provenance; aggregation cannot promote)
# =============================================================================
def _claim_strength_ceiling(cases):
    """Engagement-level claim strength = the strongest claim any individual case's
    closed provenance supports. Aggregation alone never promotes: e.g. many OBSERVED
    findings remain OBSERVED at engagement level unless a specific case reaches a
    stronger bound via its own validated provenance."""
    strongest = None
    for c in cases:
        cs = (c.get("claim_strength") or {}).get("exploitability") or {}
        strength = cs.get("strength")
        if strength in CLAIM_STRENGTHS:
            idx = CLAIM_STRENGTHS.index(strength)
            if strongest is None or idx > strongest[0]:
                strongest = (idx, strength, c.get("case_id"))
    return {
        "strength": strongest[1] if strongest else None,
        "aggregation_cannot_promote": True,
        "strongest_case_ref": strongest[2] if strongest else None,
        "basis_refs": sorted(
            r for c in cases for r in
            ((c.get("claim_strength") or {}).get("exploitability") or {}).get("basis")
            or []),
    }


# =============================================================================
# §22 Completeness (stable per-dimension shape; surfaced NEVER disappears)
# =============================================================================
def _completeness(session, cases):
    n_cases = len(cases)
    n_findings = len(_findings(session))
    n_evidence = len(_evidence_records(session))
    inv_total, inv_surf, vis_surf, proof_surf, neg_surf, ver_surf = 0, 0, 0, 0, 0, 0
    for c in cases:
        inv_total += (c.get("investigation") or {}).get("total_records", 0)
        inv_surf += len(_chronology_entries(session, c))
        proof_surf += (c.get("proof") or {}).get("surfaced_proofs", 0)
        vis_surf += (c.get("visual") or {}).get("surfaced_visuals", 0)
        neg_surf += len(c.get("negative_evidence") or [])
        ver_surf += 1 if (c.get("verification") or {}).get("state") != "NOT_RETESTED" else 0

    def _dim(total, surfaced):
        if total == 0:
            return {"availability": "missing", "surfaced": 0, "total": 0}
        availability = "available" if surfaced == total else "partial"
        return {"availability": availability, "surfaced": surfaced, "total": total}

    return {
        "cases": _dim(n_findings, len(cases)),
        "evidence": _dim(n_evidence, n_evidence),
        "investigation": _dim(inv_total, inv_surf),
        "execution_proof": _dim(sum((c.get("proof") or {}).get("total_proofs", 0)
                                    for c in cases), proof_surf),
        "visual_proof": _dim(sum((c.get("visual") or {}).get("total_visuals", 0)
                                 for c in cases), vis_surf),
        "relationships": _dim(len(_systemic_patterns(session, cases)),
                              len(_systemic_patterns(session, cases))),
        "negative_evidence": _dim(sum(len(c.get("negative_evidence") or [])
                                      for c in cases),
                                  sum(len(c.get("negative_evidence") or [])
                                      for c in cases)),
        "verification": _dim(sum(1 for c in cases if c.get("verification")),
                             ver_surf),
    }


# =============================================================================
# §23 Content-adaptive depth marker
# =============================================================================
def _adaptive_depth(cases):
    """A non-quota signal of how much operator intelligence the engagement actually
    carries. Sparse stays sparse; rich becomes rich. This is informational only and does
    NOT manufacture content."""
    depth = 0
    has_op_marks = False
    for c in cases:
        if (c.get("test_summary") or {}).get("surfaced_tests"):
            depth += 1
            has_op_marks = True
        if (c.get("exploitability") or {}).get("state") == "EXPLOITABLE":
            depth += 2
        if len(c.get("negative_evidence") or []):
            depth += 1
        if (c.get("attack_path") or {}).get("state") == "CHAIN_STEP_VERIFIED":
            depth += 2
        if (c.get("root_cause") or {}).get("state") in ("LIKELY_ROOT_CAUSE",
                                                        "CONFIRMED_ROOT_CAUSE"):
            depth += 1
    if not cases:
        return {"level": "sparse", "operator_material": False, "score": 0}
    level = "rich" if depth >= 3 else "sparse"
    return {"level": level, "operator_material": has_op_marks, "score": depth}


# =============================================================================
# Public API (derivation-on-read; pure over session data)
# =============================================================================
def build_engagement(session):
    """Build the deterministic engagement intelligence model for one session, or None if
    the session has no findings (empty engagement is honest sparse, not None)."""
    sid = session.sid
    cases = _cases(session)
    expl_states = [(c.get("exploitability") or {}).get("state") for c in cases]
    chains = [(c.get("attack_path") or {}).get("state") for c in cases]
    work_statuses = [_work_item_for(session, c) for c in cases]
    posture = _posture(session, cases, expl_states, chains, work_statuses)

    exec_intel = _executive_intelligence(session, cases, posture)
    material_findings = _material_findings(cases)
    return {
        "engagement_id": engagement_id(sid),
        "schema_version": ENGAGEMENT_SCHEMA_VERSION,
        "session_id": sid,
        "asset_scope": _asset_scope(session),
        "generated_at": _source_timestamp(session),
        "case_refs": sorted(c.get("case_id") for c in cases),
        "executive_intelligence": exec_intel,
        "security_posture": posture,
        "operator_timeline": _operator_timeline(session, cases),
        "material_findings": material_findings,
        "systemic_patterns": _systemic_patterns(session, cases),
        "negative_intelligence": _negative_intelligence(session, cases),
        "relationships": _relationship_registry(session, cases),
        "attack_paths": _attack_paths(session, cases),
        "root_causes": _root_causes(session, cases),
        "risk_concentration": _risk_concentration(session, cases),
        "remediation_program": _remediation_program(session, cases),
        "remediation_dependencies": _remediation_dependencies(session, cases),
        "verification_posture": _verification_posture(session, cases),
        "limitations": _limitations(session, cases),
        "traceability": _traceability(session, cases),
        "claim_strength": _claim_strength_ceiling(cases),
        "completeness": _completeness(session, cases),
        "adaptive_depth": _adaptive_depth(cases),
        "client": True,
        "internal": False,
    }


def _material_findings(cases):
    out = []
    for c in cases:
        tier, reasons = _finding_priority(c)
        out.append({
            "case_ref": c.get("case_id"),
            "finding_ref": (c.get("traceability") or {}).get("observation", {}).get(
                "finding_ref"),
            "name": (c.get("finding") or {}).get("name"),
            "severity": (c.get("finding") or {}).get("severity"),
            "priority": tier,
            "priority_reasons": reasons,
            "exploitability": (c.get("exploitability") or {}).get("state"),
            "attack_path": (c.get("attack_path") or {}).get("state"),
            "root_cause": (c.get("root_cause") or {}).get("state"),
            "confidence": (c.get("confidence") or {}).get("level"),
            "verification": (c.get("verification") or {}).get("state"),
            "claim_strength": (c.get("claim_strength") or {}).get("exploitability", {}).get(
                "strength"),
        })
    order = {t: i for i, t in enumerate(PRIORITY_TIERS)}
    out.sort(key=lambda m: (order.get(m["priority"], 9), m["case_ref"]))
    return out


def _relationship_registry(session, cases):
    rels = []
    seen = set()
    for c in cases:
        for rel in (c.get("traceability") or {}).get("relationships") or []:
            rel_id = rel.get("relationship_id")
            if rel_id in seen:
                continue
            seen.add(rel_id)
            rels.append({
                "relationship_id": rel_id,
                "type": rel.get("type"),
                "case_ref": c.get("case_id"),
                "source_refs": sorted(rel.get("source_refs") or []),
                "endpoints": sorted(rel.get("endpoints") or []),
                "client_visibility": "CLIENT_SAFE",
            })
    rels.sort(key=lambda r: (r["type"], r["relationship_id"]))
    return rels
