"""OR-2E REPORT COMPOSITION LAYER (schema v1).

A deterministic, renderer-neutral report composition model assembled over the frozen
engagment intelligence object (OR-2D ``build_engagement``) plus the sealed per-finding
case files it is built from (OR-2C ``build_cases``).

GOLDEN PRINCIPLE
----------------
The report renderer must NOT decide security meaning. OR-2D owns the meaning; this layer
decides only section inclusion/ordering/depth/evidence selection/client-safe captions and
traceability. A future renderer (PDF/DOCX/HTML) does ONLY layout/typography/visual
hierarchy — never security judgment.

This is a pure composition/direction layer:
  - "PROVE, DON'T DESCRIBE": every material block carries ``basis_refs`` that close to
    exact client-safe provenance (case refs, result refs, evidence refs, relationship
    ids). No fabricated reasoning layers.
  - NOT a document formatter: no PDF/DOCX/HTML/CSS/typography/page breaks/charts/screenshots
    and no branding. Renderer-neutral document model only.
  - NOT an LLM prose engine: captions are derived deterministically from engagement truth,
    never free-written filler. Sparse stays sparse; there are no quotas.
  - Never increases provenance strength: composition orders and selects content it never
    upgrades a claim. It copies the frozen vocabulary verbatim (never recomputed).
"""
import re

from aegis.intel import engagement as egmod
from aegis.intel import casefile as cf

REPORT_COMPOSITION_SCHEMA_VERSION = 1
_COMPOSITION_RE = re.compile(r"^reportcomp:([A-Za-z0-9_-]{1,64})$")

# Frozen vocabulary reused verbatim from OR-2D (never rephrased "by feel").
ATTACK_PATH_STATES = egmod.ATTACK_PATH_STATES
ROOT_CAUSE_STATES = egmod.ROOT_CAUSE_STATES
VERIFICATION_STATES = egmod.VERIFICATION_STATES
NEGATIVE_STATES = egmod.NEGATIVE_STATES
CLAIM_STRENGTHS = egmod.CLAIM_STRENGTHS
POSTURES = egmod.POSTURES
PRIORITY_TIERS = egmod.PRIORITY_TIERS

# Canonical section types (OR-2E brief §5 — content-adaptive canonical ordering).
SECTION_COVER = "cover_identity"
SECTION_EXECUTIVE = "executive_intelligence"
SECTION_SCOPE = "scope_assessment_basis"
SECTION_POSTURE = "security_posture"
SECTION_RISK_SUMMARY = "material_risk_summary"
SECTION_NARRATIVE = "investigation_narrative"
SECTION_CASE_FILES = "material_finding_case_files"
SECTION_SYSTEMIC = "systemic_patterns_root_causes"
SECTION_ATTACK = "attack_consequence_relationships"
SECTION_NEGATIVE = "negative_intelligence"
SECTION_REMEDIATION = "remediation_program"
SECTION_VERIFICATION = "verification_retest_posture"
SECTION_LIMITATIONS = "limitations_uncertainty"
SECTION_TRACEABILITY = "traceability_technical_appendix"

# Canonical order (OR-2E brief §5, exactly as specified).
_SECTION_ORDER = (
    SECTION_COVER,
    SECTION_EXECUTIVE,
    SECTION_SCOPE,
    SECTION_POSTURE,
    SECTION_RISK_SUMMARY,
    SECTION_NARRATIVE,
    SECTION_CASE_FILES,
    SECTION_SYSTEMIC,
    SECTION_ATTACK,
    SECTION_NEGATIVE,
    SECTION_REMEDIATION,
    SECTION_VERIFICATION,
    SECTION_LIMITATIONS,
    SECTION_TRACEABILITY,
)

# Typed content blocks (renderer-neutral document primitives). Each block carries a
# ``type`` + ``content`` + ``basis_refs`` (traceability is mandatory on material blocks).
BLOCK_COVER_IDENTITY = "cover_identity"
BLOCK_EXECUTIVE_STATEMENT = "executive_statement"
BLOCK_KEY_RISK = "key_risk"
BLOCK_GOOD_NEWS = "good_news"
BLOCK_SCOPE_ITEM = "scope_item"
BLOCK_POSTURE_STATEMENT = "posture_statement"
BLOCK_POSTURE_EVIDENCE = "posture_evidence"
BLOCK_FINDING_SUMMARY = "finding_summary"
BLOCK_EVIDENCE_CAPSULE = "evidence_capsule"
BLOCK_TIMELINE_EVENT = "timeline_event"
BLOCK_NEGATIVE_RESULT = "negative_result"
BLOCK_SYSTEMIC_PATTERN = "systemic_pattern"
BLOCK_ROOT_CAUSE = "root_cause"
BLOCK_ATTACK_STEP = "attack_step"
BLOCK_CONSEQUENCE = "consequence"
BLOCK_REMEDIATION_ACTION = "remediation_action"
BLOCK_VERIFICATION_RESULT = "verification_result"
BLOCK_LIMITATION = "limitation"
BLOCK_COMMAND = "command"
BLOCK_TABLE_MODEL = "table_model"
BLOCK_TRACEABILITY_ROW = "traceability_row"


def composition_ref(sid):
    """Stable, derived composition id (never a new random/wall-clock identifier)."""
    return f"reportcomp:{sid}"


def parse_composition_ref(ref):
    """Parse ``reportcomp:{sid}``; None for anything else."""
    if not ref:
        return None
    m = _COMPOSITION_RE.match(ref)
    return m.group(1) if m else None


def _flat_refs(value):
    """Flatten a basis_refs value into a deterministic list of scalar reference strings.

    Frozen OR-2D (engagement._executive_intelligence) emits ``consequence_paths[].basis_refs``
    as a nested list-of-lists (one inner list per chain step). OR-2E is a strict consumer and
    never rewrites frozen semantics, but its traceability contract (§25) requires a flat,
    sortable ``basis_refs`` list. This normalizes nested refs into scalars only.
    """
    out = []
    for item in value or []:
        if isinstance(item, (list, tuple, set)):
            out.extend(_flat_refs(list(item)))
        else:
            out.append(item)
    return out


def _present(seq):
    """Whether a sequence carries real content (list/dict/tuple)."""
    return bool(seq)


def _sections(body, engagement):
    """Dispatch each canonical section from the frozen engagement object. Returns a dict
    {section_type: [typed blocks]}; sections with no content are omitted (adaptive)."""
    return {
        SECTION_COVER: _cover(body, engagement),
        SECTION_EXECUTIVE: _executive(body, engagement),
        SECTION_SCOPE: _scope(body, engagement),
        SECTION_POSTURE: _posture(body, engagement),
        SECTION_RISK_SUMMARY: _risk_summary(body, engagement),
        SECTION_NARRATIVE: _narrative(body, engagement),
        SECTION_CASE_FILES: _case_files(body, engagement),
        SECTION_SYSTEMIC: _systemic(body, engagement),
        SECTION_ATTACK: _attack(body, engagement),
        SECTION_NEGATIVE: _negative(body, engagement),
        SECTION_REMEDIATION: _remediation(body, engagement),
        SECTION_VERIFICATION: _verification(body, engagement),
        SECTION_LIMITATIONS: _limitations(body, engagement),
        SECTION_TRACEABILITY: _traceability(body, engagement),
    }


def build_report_composition(session):
    """Build the deterministic report composition for one session. Composes the frozen
    engagement object verbatim; never manufactures security meaning. Empty sessions produce
    an honest sparse composition (never None — frozen OR-2D build_engagement is always
    non-None). (OR-2E-CONTRACT-DEFECT-001: corrected from prior 'or None' wording.)"""
    engagement = egmod.build_engagement(session)
    if engagement is None:
        return None
    cases = cf.build_cases(session)
    body = _compose_material(engagement, cases)
    blocks = _sections(body, engagement)
    seen = {SECTION_COVER}  # cover always present
    sections = []
    for sec in _SECTION_ORDER:
        sec_blocks = blocks.get(sec) or []
        if not sec_blocks:
            continue  # content-adaptive: unsupported sections omitted
        sections.append({
            "type": sec,
            "blocks": sec_blocks,
            "basis_refs": sorted(set(_flat_refs(
                [r for b in sec_blocks for r in b.get("basis_refs") or []]))),
        })
        seen.add(sec)
    return {
        "report_composition_id": composition_ref(session.sid),
        "schema_version": REPORT_COMPOSITION_SCHEMA_VERSION,
        "session_id": session.sid,
        "engagement_id": engagement.get("engagement_id"),
        "generated_at": engagement.get("generated_at"),
        "asset_scope": engagement.get("asset_scope"),
        "sections": sections,
        "completeness": _section_completeness(engagement),
        "traceability": engagement.get("traceability"),
        "command_typing": _command_typing(sections),
        "security_posture": engagement.get("security_posture"),
        "client": True,
        "internal": False,
    }


def _compose_material(engagement, cases):
    """Render the typed composition payload. Only client-safe, engagement-already-sanitized
    content is used; the composition layer never invites raw/internal material."""
    return {
        "engagement": engagement,
        "cases": cases,
    }


# ---------------------------------------------------------------------------
# Section 1 — Cover / Identity
# ---------------------------------------------------------------------------
def _cover(body, engagement):
    return [{
        "type": BLOCK_COVER_IDENTITY,
        "content": {
            "title": "Report Composition",
            "session_id": engagement.get("session_id"),
            "engagement_id": engagement.get("engagement_id"),
            "report_composition_id": composition_ref(engagement.get("session_id")),
            "schema_version": REPORT_COMPOSITION_SCHEMA_VERSION,
            "generated_at": engagement.get("generated_at"),
        },
        "basis_refs": [],
    }]


# ---------------------------------------------------------------------------
# Section 2 — Executive Intelligence
# ---------------------------------------------------------------------------
def _executive(body, engagement):
    exec_intel = engagement.get("executive_intelligence") or {}
    blocks = []
    posture = exec_intel.get("posture")
    if posture:
        blocks.append({
            "type": BLOCK_EXECUTIVE_STATEMENT,
            "content": {
                "posture": posture,
                "statement": _executive_statement(posture),
            },
            "basis_refs": sorted(set(exec_intel.get("basis_refs") or [])),
        })
    for risk in exec_intel.get("material_risks") or []:
        blocks.append({
            "type": BLOCK_KEY_RISK,
            "content": {
                "statement": risk.get("statement"),
                "claim_strength": risk.get("claim_strength"),
                "case_refs": sorted(risk.get("case_refs") or []),
            },
            "basis_refs": sorted(risk.get("basis_refs") or []),
        })
    for strength in exec_intel.get("verified_strengths") or []:
        blocks.append({
            "type": BLOCK_GOOD_NEWS,
            "content": {
                "statement": strength.get("statement"),
                "claim_strength": strength.get("claim_strength"),
                "case_refs": sorted(strength.get("case_refs") or []),
            },
            "basis_refs": sorted(strength.get("basis_refs") or []),
        })
    return blocks


def _executive_statement(posture):
    return {
        "LIMITED_EVIDENCE": "The engagement carries limited evidence: no material "
                            "exploitability was confirmed and remediation is not verified.",
        "CONTROL_WEAKNESSES_OBSERVED": "The engagement observed concrete control "
                                       "weaknesses but no material exploitability was "
                                       "confirmed.",
        "MATERIAL_EXPLOITABILITY_CONFIRMED": "At least one finding is confirmed "
                                             "exploitable via a closed executed proof.",
        "CHAINED_RISK_CONFIRMED": "The engagement confirms chained risk across related "
                                  "findings.",
        "REMEDIATION_IN_PROGRESS": "Remediation is in progress; fixes are applied but not "
                                   "fully verified by re-scan.",
        "VERIFICATION_PARTIAL": "A partial retest has occurred; verification is "
                                "incomplete.",
        "VERIFIED_IMPROVED": "Remediation has been confirmed by a completed re-scan.",
    }.get(posture, "Security posture established by the engagement intelligence.")


# ---------------------------------------------------------------------------
# Section 3 — Scope & Assessment Basis
# ---------------------------------------------------------------------------
def _scope(body, engagement):
    scope = engagement.get("asset_scope")
    if not scope:
        return []
    return [{
        "type": BLOCK_SCOPE_ITEM,
        "content": _scope_content(scope),
        "basis_refs": sorted((engagement.get("traceability") or {}).get("case_refs") or []),
    }]


def _scope_content(scope):
    if isinstance(scope, dict):
        return dict(scope)
    return {"description": scope}


# ---------------------------------------------------------------------------
# Section 4 — Security Posture
# ---------------------------------------------------------------------------
def _posture(body, engagement):
    posture = engagement.get("security_posture")
    if not posture:
        return []
    blocks = [{
        "type": BLOCK_POSTURE_STATEMENT,
        "content": {
            "posture": posture,
            "basis_refs": sorted((engagement.get("traceability") or {}).get("case_refs") or []),
        },
        "basis_refs": sorted((engagement.get("traceability") or {}).get("case_refs") or []),
    }]
    for comp in (engagement.get("completeness") or {}).values():
        pass
    # posture-adjacent evidence: individual case exploitability states, surfaced only.
    for case in body["cases"]:
        expl = (case.get("exploitability") or {}).get("state")
        if expl:
            blocks.append({
                "type": BLOCK_POSTURE_EVIDENCE,
                "content": {"case_ref": case.get("case_id"), "exploitability": expl},
                "basis_refs": sorted((case.get("exploitability") or {}).get("basis_refs") or []),
            })
    return blocks


# ---------------------------------------------------------------------------
# Section 5 — Material Risk Summary
# ---------------------------------------------------------------------------
def _risk_summary(body, engagement):
    exec_intel = engagement.get("executive_intelligence") or {}
    blocks = []
    for item in exec_intel.get("material_risks") or []:
        blocks.append({
            "type": BLOCK_KEY_RISK,
            "content": {
                "statement": item.get("statement"),
                "claim_strength": item.get("claim_strength"),
                "case_refs": sorted(item.get("case_refs") or []),
            },
            "basis_refs": sorted(item.get("basis_refs") or []),
        })
    for item in exec_intel.get("consequence_paths") or []:
        blocks.append({
            "type": BLOCK_CONSEQUENCE,
            "content": {
                "statement": item.get("statement"),
                "claim_strength": item.get("claim_strength"),
                "case_refs": sorted(item.get("case_refs") or []),
            },
            "basis_refs": sorted(item.get("basis_refs") or []),
        })
    # systemic failures are intentionally NOT duplicated here: they have their own
    # dedicated section 8 (Systemic Patterns & Root Causes).
    return blocks


# ---------------------------------------------------------------------------
# Section 6 — Investigation Narrative / Operator Timeline
# ---------------------------------------------------------------------------
def _narrative(body, engagement):
    timeline = engagement.get("operator_timeline") or []
    blocks = []
    for e in timeline:
        blocks.append({
            "type": BLOCK_TIMELINE_EVENT,
            "content": {
                "timestamp": e.get("timestamp"),
                "event_type": e.get("event_type"),
                "summary": e.get("summary"),
                "asset": e.get("asset"),
                "case_refs": sorted(e.get("case_refs") or []),
                "finding_refs": sorted(e.get("finding_refs") or []),
                "evidence_refs": sorted(e.get("evidence_refs") or []),
            },
            "basis_refs": sorted(
                set((e.get("evidence_refs") or []) + (e.get("case_refs") or []))),
        })
    return blocks


# ---------------------------------------------------------------------------
# Section 7 — Material Finding Case Files
# ---------------------------------------------------------------------------
def _case_files(body, engagement):
    cases = body["cases"]
    blocks = []
    for c in sorted(cases, key=lambda x: x.get("case_id") or ""):
        f = c.get("finding") or {}
        provenance = (c.get("traceability") or {}).get("observation") or {}
        blocks.append({
            "type": BLOCK_FINDING_SUMMARY,
            "content": {
                "case_ref": c.get("case_id"),
                "finding_ref": provenance.get("finding_ref"),
                "name": f.get("name"),
                "severity": f.get("severity"),
                "matched_at": f.get("matched_at"),
                "exploitability": (c.get("exploitability") or {}).get("state"),
                "attack_path": (c.get("attack_path") or {}).get("state"),
                "root_cause": (c.get("root_cause") or {}).get("state"),
                "verification": (c.get("verification") or {}).get("state"),
                "claim_strength": (c.get("claim_strength") or {}).get(
                    "exploitability", {}).get("strength"),
            },
            "basis_refs": sorted(
                set((provenance.get("evidence_refs") or []) + [c.get("case_id")])),
        })
    return blocks


# ---------------------------------------------------------------------------
# Section 8 — Systemic Patterns & Root Causes
# ---------------------------------------------------------------------------
def _systemic(body, engagement):
    blocks = []
    for p in engagement.get("systemic_patterns") or []:
        blocks.append({
            "type": BLOCK_SYSTEMIC_PATTERN,
            "content": {
                "pattern_id": p.get("pattern_id"),
                "relationship_type": p.get("relationship_type"),
                "relationship_id": p.get("relationship_id"),
                "root_cause_state": p.get("root_cause_state"),
                "summary": p.get("summary"),
                "case_refs": sorted(p.get("case_refs") or []),
            },
            "basis_refs": sorted(p.get("basis_refs") or []),
        })
    for rc in engagement.get("root_causes") or []:
        blocks.append({
            "type": BLOCK_ROOT_CAUSE,
            "content": {
                "state": rc.get("state"),
                "case_refs": sorted(rc.get("case_refs") or []),
                "detail": rc.get("detail"),
            },
            "basis_refs": sorted(rc.get("basis_refs") or []),
        })
    return blocks


# ---------------------------------------------------------------------------
# Section 9 — Attack / Consequence Relationships
# ---------------------------------------------------------------------------
def _attack(body, engagement):
    blocks = []
    for ap in engagement.get("attack_paths") or []:
        for step in ap.get("chain_steps") or []:
            blocks.append({
                "type": BLOCK_ATTACK_STEP,
                "content": {
                    "state": ap.get("state"),
                    "case_ref": ap.get("case_ref"),
                    "finding": ap.get("finding_ref"),
                    "step": step,
                    "conservative_note": ap.get("conservative_note"),
                },
                "basis_refs": sorted(step.get("basis_refs") or [])
                              + ([ap.get("case_ref")] if ap.get("case_ref") else []),
            })
    # Consequence relationships (chained risks) — surfaced from engagement consequence_paths.
    exec_intel = engagement.get("executive_intelligence") or {}
    for item in exec_intel.get("consequence_paths") or []:
        blocks.append({
            "type": BLOCK_CONSEQUENCE,
            "content": {
                "statement": item.get("statement"),
                "claim_strength": item.get("claim_strength"),
                "case_refs": sorted(item.get("case_refs") or []),
            },
            "basis_refs": sorted(set(_flat_refs(item.get("basis_refs") or []))),
        })
    return blocks


# ---------------------------------------------------------------------------
# Section 10 — Negative Intelligence
# ---------------------------------------------------------------------------
def _negative(body, engagement):
    blocks = []
    for n in engagement.get("negative_intelligence") or []:
        blocks.append({
            "type": BLOCK_NEGATIVE_RESULT,
            "content": {
                "state": n.get("state"),
                "statement": n.get("statement"),
                "case_ref": n.get("case_ref"),
                "material": n.get("material"),
            },
            "basis_refs": sorted(
                set((n.get("result_ref") and [n.get("result_ref")] or [])
                    + ([n.get("case_ref")] if n.get("case_ref") else []))),
        })
    return blocks


# ---------------------------------------------------------------------------
# Section 11 — Remediation Program
# ---------------------------------------------------------------------------
def _remediation(body, engagement):
    prog = engagement.get("remediation_program") or {}
    prog_basis = sorted(prog.get("basis_refs") or [])
    blocks = []
    for action in prog.get("immediate_actions") or []:
        blocks.append({
            "type": BLOCK_REMEDIATION_ACTION,
            "content": {"case_ref": action, "tier": "IMMEDIATE"},
            "basis_refs": sorted(set(prog_basis + [action])),
        })
    for dep in prog.get("dependency_order") or []:
        blocks.append({
            "type": BLOCK_REMEDIATION_ACTION,
            "content": {"case_ref": dep, "tier": "DEPENDENCY_ORDERED"},
            "basis_refs": sorted(set(prog_basis + [dep])),
        })
    for item in prog.get("validation_plan") or []:
        case_ref = item.get("case_ref")
        blocks.append({
            "type": BLOCK_VERIFICATION_RESULT,
            "content": {
                "case_ref": case_ref,
                "retest_required": item.get("retest_required"),
                "state": item.get("state"),
            },
            "basis_refs": sorted(set(prog_basis + ([case_ref] if case_ref else []))),
        })
    return blocks


# ---------------------------------------------------------------------------
# Section 12 — Verification / Retest Posture
# ---------------------------------------------------------------------------
def _verification(body, engagement):
    ver = engagement.get("verification_posture") or {}
    case_refs = sorted((engagement.get("traceability") or {}).get("case_refs") or [])
    ver_refs = sorted((engagement.get("traceability") or {}).get("verification_refs") or [])
    basis = ver_refs or case_refs
    blocks = []
    blocks.append({
        "type": BLOCK_POSTURE_STATEMENT,
        "content": {
            "verified_fixed_count": ver.get("verified_fixed_count", 0),
            "still_present_count": ver.get("still_present_count", 0),
            "not_reproduced_count": ver.get("not_reproduced_count", 0),
            "inconclusive_count": ver.get("inconclusive_count", 0),
            "unavailable_count": ver.get("unavailable_count", 0),
            "not_retested_count": ver.get("not_retested_count", 0),
        },
        "basis_refs": basis,
    })
    for state, state_case_refs in sorted((ver.get("case_refs_by_state") or {}).items()):
        blocks.append({
            "type": BLOCK_VERIFICATION_RESULT,
            "content": {"state": state, "case_refs": sorted(state_case_refs)},
            "basis_refs": basis,
        })
    return blocks


# ---------------------------------------------------------------------------
# Section 13 — Limitations & Uncertainty
# ---------------------------------------------------------------------------
def _limitations(body, engagement):
    blocks = []
    for lim in engagement.get("limitations") or []:
        case_refs = sorted(lim.get("case_refs") or [])
        refs = sorted(lim.get("refs") or [])
        blocks.append({
            "type": BLOCK_LIMITATION,
            "content": {"kind": lim.get("kind"), "detail": lim.get("detail"),
                        "case_refs": case_refs},
            "basis_refs": refs or case_refs,
        })
    return blocks


# ---------------------------------------------------------------------------
# Section 14 — Traceability / Technical Appendix
# ---------------------------------------------------------------------------
def _traceability(body, engagement):
    tr = engagement.get("traceability") or {}
    # Stateless command rows: commands are derived from the case files' proof excerpts
    # client-safe projection only (never fabricated/executed labels).
    command_rows = _stateless_commands(body["cases"])
    blocks = []
    for cmd in command_rows:
        blocks.append({
            "type": BLOCK_COMMAND,
            "content": {
                "command": cmd.get("command"),
                "command_kind": cmd.get("command_kind"),
                "case_ref": cmd.get("case_ref"),
                "result_ref": cmd.get("result_ref"),
            },
            "basis_refs": sorted(cmd.get("basis_refs") or []),
        })
    for key in ("case_refs", "finding_refs", "evidence_refs", "result_refs"):
        for ref in tr.get(key) or []:
            blocks.append({
                "type": BLOCK_TRACEABILITY_ROW,
                "content": {"kind": key, "ref": ref},
                "basis_refs": [],
            })
    if not blocks:
        # A traceability section that carries nothing is omitted entirely (adaptive).
        return []
    return blocks


# ---------------------------------------------------------------------------
# Command typing — strict separation of EXECUTED / TEMPLATE / RECOMMENDED
# ---------------------------------------------------------------------------
def _stateless_commands(cases):
    rows = []
    for c in sorted(cases, key=lambda x: x.get("case_id") or ""):
        case_id = c.get("case_id")
        proof = c.get("proof") or {}
        for rec in proof.get("records") or []:
            if not rec.get("executed"):
                # only closed, executed proofs surface as EXECUTED commands; a non-executed
                # or template/recommended record never gains an EXECUTED label.
                continue
            rows.append({
                "command": _command_text(rec.get("excerpt") or {}, rec),
                "command_kind": "EXECUTED",
                "case_ref": case_id,
                "result_ref": rec.get("result_ref"),
                "basis_refs": sorted(set([case_id] + (rec.get("evidence_refs") or []))),
            })
    # TEMPLATE / RECOMMENDED derive only from explicitly recorded provenance; never invented.
    for c in sorted(cases, key=lambda x: x.get("case_id") or ""):
        case_id = c.get("case_id")
        # Only commands that are explicitly marked as template-provided in case-file
        # provenance are labeled TEMPLATE; nothing is ever labeled RECOMMENDED unless a
        # dedicated recommendation record exists (none does), so RECOMMENDED stays 0.
        for tst in (c.get("test_summary") or {}).get("tests") or []:
            if tst.get("command_kind") == "TEMPLATE":
                rows.append({
                    "command": tst.get("command"),
                    "command_kind": "TEMPLATE",
                    "case_ref": case_id,
                    "result_ref": tst.get("result_ref"),
                    "basis_refs": [case_id],
                })
    # de-duplicate
    seen = set()
    out = []
    for r in rows:
        key = (r["command_kind"], r.get("case_ref"), r.get("result_ref"), r.get("command"))
        if key in seen:
            continue
        seen.add(key)
        out.append(r)
    out.sort(key=lambda r: (r["command_kind"], r.get("case_ref") or "", r.get("result_ref") or ""))
    return out


def _command_text(excerpt, rec):
    """A renderer-neutral command string for a proof excerpt (client-safe only)."""
    method = excerpt.get("method")
    url = excerpt.get("url")
    if method or url:
        return f"{method or 'GET'} {url}".strip()
    executable = excerpt.get("executable")
    argv = excerpt.get("argv")
    if executable:
        parts = [executable] + (argv or [])
        return " ".join(str(p) for p in parts[:16])
    return "executed_probe"


def _command_typing(sections):
    """Expose the strict command-kind separation achieved by the composition."""
    counts = {k: 0 for k in ("EXECUTED", "TEMPLATE", "RECOMMENDED")}
    for s in sections:
        if s.get("type") != SECTION_TRACEABILITY:
            continue
        for b in s.get("blocks") or []:
            if b.get("type") == BLOCK_COMMAND:
                kind = (b.get("content") or {}).get("command_kind")
                if kind in counts:
                    counts[kind] += 1
    return {"separate": True, "counts": counts}


def _section_completeness(engagement):
    """Per-dimension completeness shapes mandated by OR-2E §35. Missing dimensions use the
    exact ``{availability: 'missing', surfaced: 0, total: 0}`` shape."""
    out = {}
    comp = engagement.get("completeness") or {}
    for dim in ("cases", "evidence", "investigation", "execution_proof", "visual_proof",
                "relationships", "negative_evidence", "verification"):
        d = comp.get(dim)
        if not d:
            out[dim] = {"availability": "missing", "surfaced": 0, "total": 0}
        else:
            out[dim] = {
                "availability": d.get("availability"),
                "surfaced": d.get("surfaced", 0),
                "total": d.get("total", 0),
            }
    return out
