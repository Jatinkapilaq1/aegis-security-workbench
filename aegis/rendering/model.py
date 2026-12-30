"""OR-2F RenderDocument model + PresentationMapper (visual hardening round).

The renderer pipeline is::

    ReportComposition -> PresentationMapper -> RenderDocument -> LayoutEngine
                       -> PDFBackend -> PDF bytes

RenderDocument is a presentation-only, renderer-neutral intermediate typed document model.
The PresentationMapper translates the frozen OR-2E composition blocks into presentation
components. It makes presentation decisions ONLY: how a block is displayed, what header/run/
format it gets, how it groups, emphasis, mono vs sans, tables vs prose. It never decides
severity/priority/posture/exploitability/root cause/attack path/verification/negative
intelligence/remediation order/claim strength; every such fact is copied verbatim from the
composition content dict. Internal references are never deleted: every reference keeps its
full string in the traceability index while client-facing blocks display short deterministic
aliases (see *AliasIndex*).

Render identity: ``renderdoc:{sid}``. Repeated mapping of an unchanged composition yields an
equal RenderDocument (deterministic — no random/wall-clock identifiers).
"""
import datetime

from dataclasses import dataclass, field

from aegis.reporting import composition as rc

RENDER_SCHEMA_VERSION = 1

# Human titles for canonical sections (presentation captions only - never semantic labels).
_SECTION_TITLES = {
    rc.SECTION_COVER: "Cover & Identity",
    rc.SECTION_EXECUTIVE: "Executive Intelligence",
    rc.SECTION_SCOPE: "Scope & Assessment Basis",
    rc.SECTION_POSTURE: "Security Posture",
    rc.SECTION_RISK_SUMMARY: "Material Risk Summary",
    rc.SECTION_NARRATIVE: "Investigation Narrative",
    rc.SECTION_CASE_FILES: "Material Finding Case Files",
    rc.SECTION_SYSTEMIC: "Systemic Patterns & Root Causes",
    rc.SECTION_ATTACK: "Attack & Consequence Relationships",
    rc.SECTION_NEGATIVE: "Negative Intelligence",
    rc.SECTION_REMEDIATION: "Remediation Program",
    rc.SECTION_VERIFICATION: "Verification & Retest Posture",
    rc.SECTION_LIMITATIONS: "Limitations & Uncertainty",
    rc.SECTION_TRACEABILITY: "Traceability & Technical Appendix",
}

# Presentation-only humanization of frozen machine labels. Never a semantic decision.
_HUMAN = {
    "material_exploitability_confirmed": "Material exploitability confirmed",
    "limited_evidence": "Limited evidence",
    "control_weaknesses_observed": "Control weaknesses observed",
    "chained_risk_confirmed": "Chained risk confirmed",
    "remediation_in_progress": "Remediation in progress",
    "verification_partial": "Verification partial",
    "verified_improved": "Verified improved",
    "exploitable": "Exploitable",
    "not_exploitable": "Not exploitable",
    "observed": "Observed",
    "confirmed": "Confirmed",
    "confirmed_root_cause": "Confirmed root cause",
    "likely_root_cause": "Likely root cause",
    "reproduced": "Reproduced",
    "tested_not_observed": "Tested, not observed",
    "inconclusive": "Inconclusive",
    "could_not_test": "Could not test",
    "out_of_scope": "Out of scope",
    "not_retested": "Not retested",
    "still_present": "Still present",
    "verified_fixed": "Verified fixed",
    "not_reproduced": "Not reproduced",
    "unavailable": "Unavailable",
    "immediate": "Immediate",
    "dependency_ordered": "Dependency ordered",
    "executed": "Executed",
    "template": "Template",
    "recommended": "Recommended",
    "positive": "Positive",
    "strong": "Strong",
    "moderate": "Moderate",
    "weak": "Weak",
    "low": "Low",
    "medium": "Medium",
    "high": "High",
    "open": "Open",
    "completed": "Completed",
    "pending": "Pending",
    "same_root_cause": "Same root cause",
    "causal": "Causal",
    "critical": "Critical",
}


def human_label(value):
    """Humanize a frozen machine label for presentation (raw token preserved elsewhere)."""
    if value is None:
        return ""
    key = str(value).strip().lower()
    return _HUMAN.get(key, str(value).replace("_", " ").title())


def human_bool(value):
    """Booleans never render as Python literals."""
    if value is None:
        return "—"
    return "Yes" if bool(value) else "No"


def format_ts(value):
    """Deterministic human timestamp. Epoch numbers become ``05 Sep 2026 · 09:12:27 UTC``."""
    if value is None or value == "":
        return ""
    if isinstance(value, (int, float)):
        try:
            return (datetime.datetime.fromtimestamp(float(value), tz=datetime.timezone.utc)
                    .strftime("%d %b %Y · %H:%M:%S UTC"))
        except (OverflowError, OSError, ValueError):
            return ""
    s = str(value)
    if "UTC" in s:
        return s
    return s


# ---------------------------------------------------------------------------
# Alias system (deterministic traceability aliases)
# ---------------------------------------------------------------------------
_ALIAS_RULE = (
    ("case:", "CASE"),
    ("finding:", "F"),
    ("evid:", "E"),
    ("proof:", "P"),
    ("capsule:", "CAP"),
    ("visual:", "V"),
    ("src:", "SRC"),
    ("node:", "NODE"),
    ("reportcomp:", "COMP"),
    ("session:", "SID"),
)

_INV_ALIAS = {
    "question": "Q",
    "hypothesis": "H",
    "test": "T",
    "result": "R",
    "relationship": "REL",
    "transition": "TR",
    "pivot": "PV",
}

_TYPE_RANK = {
    "CASE": 0, "F": 1, "E": 2, "T": 3, "R": 4, "Q": 5, "H": 6, "P": 7,
    "SRC": 8, "NODE": 9, "CAP": 10, "V": 11, "REL": 12, "I": 13, "TR": 14,
    "PV": 15, "COMP": 16, "SID": 17, "REF": 90,
}

_TYPE_LABELS = {
    "CASE": "Case", "F": "Finding", "E": "Evidence", "T": "Test", "R": "Result",
    "Q": "Question", "H": "Hypothesis", "P": "Proof", "SRC": "Source",
    "NODE": "Node", "CAP": "Capsule", "V": "Visual", "REL": "Relationship",
    "I": "Investigation record", "TR": "Transition", "PV": "Pivot",
    "COMP": "Composition", "SID": "Session", "REF": "Reference",
}


def _classify_ref(ref):
    s = str(ref)
    for prefix, token in _ALIAS_RULE:
        if s.startswith(prefix):
            return token
    if s.startswith("inv:"):
        parts = s.split(":")
        return _INV_ALIAS.get(parts[2], "I") if len(parts) >= 3 else "I"
    return "REF"


class AliasIndex:
    """Deterministic alias assignment based on canonical encounter order (never random).

    Alias examples: ``case:{sid}:finding:0`` -> CASE-01; ``evid:{sid}:ev:0`` -> E-01;
    ``inv:{sid}:test:2`` -> T-01; ``inv:{sid}:result:3`` -> R-01;
    ``inv:{sid}:relationship:0`` -> REL-01; ``proof:{sid}:...`` -> P-01;
    ``finding:{sid}:0`` -> F-01."""

    def __init__(self):
        self._counters = {}
        self._by_ref = {}
        self._order = []

    def register(self, ref):
        if ref is None:
            return
        s = str(ref)
        if not s or s in self._by_ref:
            return
        token = _classify_ref(s)
        n = self._counters.get(token, 0) + 1
        self._counters[token] = n
        alias = f"{token}-{n:02d}"
        self._by_ref[s] = alias
        self._order.append((alias, s, token))

    def display(self, ref) -> str:
        """Presentation alias for a reference; unknown strings pass through untouched."""
        s = str(ref)
        return self._by_ref.get(s, s)  # full internal ref is never lost

    def rows(self):
        """Stable (type, alias) sorted rows for the traceability index: [alias, type, ref]."""
        def key(item):
            alias, full, token = item
            num = 0
            parts = alias.rsplit("-", 1)
            if len(parts) == 2 and parts[1].isdigit():
                num = int(parts[1])
            return (_TYPE_RANK.get(token, 90), num)
        ordered = sorted(self._order, key=key)
        return [[alias, _TYPE_LABELS.get(token, token), full]
                for alias, full, token in ordered]


# ---------------------------------------------------------------------------
# Component kinds (presentation vocabulary)
# ---------------------------------------------------------------------------
K_COVER = "cover_banner"
K_POSTURE_CHIP = "posture_chip"
K_POSTURE_EDITORIAL = "posture_editorial"
K_POSTURE = "posture_compact"
K_HEADING = "heading"
K_BLOCK_TITLE = "block_title"
K_BODY = "body"
K_RUN = "run"
K_KEY_VALUE = "key_value"
K_SEV_TAG = "severity_tag"
K_TABLE = "table"
K_MONO = "code_block"
K_TIMELINE = "timeline_event"
K_REF_LIST = "ref_list"
K_TOC = "toc"
K_TRACE_ROW = "traceability_row"
K_GAP = "spacer"
K_EXECUTION_RECORD = "execution_record"
K_FINDING = "finding"
K_NEGATIVE = "negative"
K_SYSTEMIC = "systemic"
K_ROOT_CAUSE = "root_cause"
K_ATTACK_STEP = "attack_step"
K_CONSEQUENCE = "consequence"
K_GOOD_NEWS = "good_news"
K_EXEC_RISK = "exec_risk"
K_RISK_TABLE = "risk_table"
K_VERIFICATION_SUMMARY = "verification_summary"
K_VERIFICATION_ROW = "verification_row"
K_CASE_STATE = "case_state"
K_SCOPE = "scope"
K_LIMITATION = "limitation"
K_DOC_IDENTITY = "doc_identity"
K_ALIAS_INDEX = "alias_index_table"
K_REMEDIATION = "remediation_group"


@dataclass
class RenderComponent:
    """One presentation component. ``data`` is a deterministic dict with presentation-only
    keys consumed by the layout engine / PDF backend. ``basis_refs`` mirrors the composition
    block's exact provenance (never invented, never amplified)."""
    kind: str
    data: dict = field(default_factory=dict)
    basis_refs: tuple = ()


@dataclass
class RenderSection:
    """One canonical report section in canonical order with its presentation components."""
    section_type: str
    title: str
    number: str = ""
    subtitle: str = ""
    components: list = field(default_factory=list)
    basis_refs: tuple = ()


@dataclass
class RenderDocument:
    """Presentation-typed projection of a ReportComposition. Deterministic projection: the
    same composition always maps to an equal RenderDocument."""
    render_id: str
    composition_id: str
    session_id: str
    schema_version: int
    security_posture: str
    engagement_id: str
    generated_at: str
    sections: list = field(default_factory=list)
    command_typing: dict = field(default_factory=dict)
    completeness: dict = field(default_factory=dict)
    report_id: str = ""                       # short deterministic id (sid[:8].upper())
    asset_scope: dict = field(default_factory=dict)
    alias_rows: list = field(default_factory=list)


def render_ref(sid):
    """Stable derived render identity (never random/wall-clock)."""
    return f"renderdoc:{sid}"


def parse_render_ref(ref):
    prefix = "renderdoc:"
    if not ref or not ref.startswith(prefix):
        return None
    return ref[len(prefix):] or None


def _tuple(value):
    return tuple(sorted(value or []))


def _friendly(sec_type):
    return sec_type.replace("_", " ").title()


def _ctx(block):
    return (block or {}).get("content") or {}


def _as_list(value):
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def _split_members(value):
    """Flatten a value into individual scalar members. A comma-joined collection string
    (e.g. a canonical summary that joined ``node:cfg, node:cfg2``) is split into its members
    so no collection is ever aliased as one node; plain scalars pass through unchanged."""
    out = []
    for v in _as_list(value):
        if isinstance(v, str) and "," in v:
            parts = [p.strip() for p in v.split(",") if p.strip()]
            out.extend(parts or [v])
        else:
            out.append(v)
    return out


# ---------------------------------------------------------------------------
# Reference collection (drives the deterministic alias index)
# ---------------------------------------------------------------------------
def _block_content_refs(block):
    """References embedded in block content that client-facing rows must display as aliases."""
    btype = block.get("type")
    content = _ctx(block)
    refs = []
    if btype in (rc.BLOCK_EXECUTIVE_STATEMENT, rc.BLOCK_FINDING_SUMMARY,
                 rc.BLOCK_ROOT_CAUSE, rc.BLOCK_SYSTEMIC_PATTERN,
                 rc.BLOCK_LIMITATION, rc.BLOCK_KEY_RISK, rc.BLOCK_GOOD_NEWS,
                 rc.BLOCK_CONSEQUENCE, rc.BLOCK_ATTACK_STEP, rc.BLOCK_SCOPE_ITEM):
        refs.extend(sc for sc in _as_list(content.get("case_refs")) if isinstance(sc, str))
        refs.extend(sc for sc in _as_list(content.get("basis_refs")) if isinstance(sc, str))
    if btype == rc.BLOCK_SYSTEMIC_PATTERN:
        # the recording relationship's own canonical ref types deterministically
        rid = content.get("relationship_id")
        if isinstance(rid, str):
            refs.append(rid)
    if btype == rc.BLOCK_TIMELINE_EVENT:
        for key in ("case_refs", "finding_refs", "evidence_refs"):
            refs.extend(r for r in _as_list(content.get(key)) if isinstance(r, str))
        summary = content.get("summary")
        if isinstance(summary, dict):
            for v in summary.values():
                for x in _split_members(v):
                    if isinstance(x, str) and _ref_like(x):
                        refs.append(x)
    if btype in (rc.BLOCK_POSTURE_EVIDENCE, rc.BLOCK_NEGATIVE_RESULT,
                 rc.BLOCK_REMEDIATION_ACTION, rc.BLOCK_VERIFICATION_RESULT):
        for key in ("case_ref", "case_refs"):
            refs.extend(r for r in _as_list(content.get(key)) if isinstance(r, str))
    if btype in (rc.BLOCK_FINDING_SUMMARY,):
        for key in ("finding_ref", "case_ref"):
            refs.extend(r for r in _as_list(content.get(key)) if isinstance(r, str))
    if btype == rc.BLOCK_COMMAND:
        for key in ("case_ref", "result_ref"):
            refs.extend(r for r in _as_list(content.get(key)) if isinstance(r, str))
    if btype == rc.BLOCK_TRACEABILITY_ROW:
        ref = content.get("ref")
        if isinstance(ref, str):
            refs.append(ref)
    return refs


_REF_PREFIXES = ("case:", "finding:", "evid:", "proof:", "inv:", "visual:", "src:",
                 "node:", "capsule:", "reportcomp:", "session:")


def _ref_like(value):
    if not isinstance(value, str):
        return False
    return value.startswith(_REF_PREFIXES)


def _build_alias_index(composition):
    idx = AliasIndex()
    for sec in composition.get("sections") or []:
        for block in sec.get("blocks") or []:
            for r in _block_content_refs(block):
                idx.register(r)
            for r in block.get("basis_refs") or []:
                idx.register(r)
    return idx


def _finding_by_case(composition):
    """case_ref -> finding summary block content (used only to enrich presentation rows)."""
    out = {}
    for sec in composition.get("sections") or []:
        if sec.get("type") != rc.SECTION_CASE_FILES:
            continue
        for block in sec.get("blocks") or []:
            if block.get("type") != rc.BLOCK_FINDING_SUMMARY:
                continue
            content = _ctx(block)
            cr = content.get("case_ref")
            if isinstance(cr, str):
                out[cr] = content
    return out


# ---------------------------------------------------------------------------
# Composition -> RenderDocument
# ---------------------------------------------------------------------------
def render_document(composition):
    """Map a frozen ReportComposition to a deterministic RenderDocument.

    Presentation-only: copies every semantic fact verbatim from the composition; never edits,
    reorders semantically, or infers. Sections appear in canonical order; a section that the
    composition omitted stays omitted (content-adaptive preserved). Display numbering (1..N)
    is assigned over the rendered non-cover sections only; section_type and bookmarks retain
    their semantic identity."""
    sid = composition.get("session_id") or ""
    idx = _build_alias_index(composition)
    findings = _finding_by_case(composition)
    scope_raw = composition.get("asset_scope")
    if isinstance(scope_raw, dict):
        asset_scope = dict(scope_raw)
    elif isinstance(scope_raw, (list, tuple)):
        asset_scope = {"assets": list(scope_raw)}
    else:
        asset_scope = {}
    doc = RenderDocument(
        render_id=render_ref(sid),
        composition_id=composition.get("report_composition_id"),
        session_id=sid,
        schema_version=composition.get("schema_version"),
        security_posture=composition.get("security_posture"),
        engagement_id=composition.get("engagement_id"),
        generated_at=format_ts(composition.get("generated_at")),
        command_typing=composition.get("command_typing") or {},
        completeness=composition.get("completeness") or {},
        report_id=sid[:8].upper() if sid else "",
        asset_scope=asset_scope,
        alias_rows=idx.rows(),
    )
    for sec in composition.get("sections") or []:
        sec_type = sec.get("type")
        title = _SECTION_TITLES.get(sec_type, _friendly(sec_type))
        section = RenderSection(
            section_type=sec_type,
            title=title,
            basis_refs=_tuple(sec.get("basis_refs")),
        )
        if sec_type == rc.SECTION_RISK_SUMMARY:
            section.components = _map_risk_section(sec, idx, findings)
        elif sec_type == rc.SECTION_REMEDIATION:
            section.components = _map_remediation_section(sec, idx)
        elif sec_type == rc.SECTION_TRACEABILITY:
            section.components = _map_traceability_section(sec, idx, doc)
        else:
            for block in sec.get("blocks") or []:
                section.components.extend(_map_block(block, idx, doc))
        if not section.components:
            continue
        doc.sections.append(section)
    display = 1
    for section in doc.sections:
        if section.section_type == rc.SECTION_COVER:
            section.number = ""
            continue
        section.number = str(display)
        display += 1
    return doc


# ---------------------------------------------------------------------------
# Block mappers
# ---------------------------------------------------------------------------
def _map_block(block, idx, doc=None):
    btype = block.get("type")
    content = _ctx(block)
    refs = _tuple(block.get("basis_refs"))
    if btype == rc.BLOCK_COVER_IDENTITY:
        return [RenderComponent(K_COVER, {
            "posture": (doc.security_posture if doc else None),
            "report_id": (doc.report_id if doc else ""),
            "asset_scope": (doc.asset_scope if doc else {}),
            "generated_at": format_ts(content.get("generated_at")),
        }, refs)]
    if btype == rc.BLOCK_EXECUTIVE_STATEMENT:
        return [RenderComponent(K_POSTURE_EDITORIAL, {
            "posture": content.get("posture"),
            "machine": content.get("posture"),
            "statement": content.get("statement"),
            "basis": _aliases(idx, _as_list(content.get("basis_refs"))
                              + _as_list(block.get("basis_refs"))),
        }, refs)]
    if btype == rc.BLOCK_KEY_RISK:
        return [RenderComponent(K_EXEC_RISK, _risk_row_data(idx, content), refs)]
    if btype == rc.BLOCK_GOOD_NEWS:
        return [RenderComponent(K_GOOD_NEWS, {
            "statement": content.get("statement"),
            "claim_strength": content.get("claim_strength"),
            "case_aliases": [_idx(idx, r) for r in _as_list(content.get("case_refs"))],
        }, refs)]
    if btype == rc.BLOCK_SCOPE_ITEM:
        surfaces = _surface_rows(content)
        if not surfaces:
            return []
        return [RenderComponent(K_SCOPE, {"surfaces": surfaces}, refs)]
    if btype == rc.BLOCK_POSTURE_STATEMENT:
        counts = _ver_counts(content)
        if counts:
            return [RenderComponent(K_VERIFICATION_SUMMARY, {"counts": counts}, refs)]
        return [RenderComponent(K_POSTURE, {
            "machine": content.get("posture"),
            "basis": _aliases(idx, block.get("basis_refs")),
        }, refs)]
    if btype == rc.BLOCK_POSTURE_EVIDENCE:
        return [RenderComponent(K_CASE_STATE, {
            "case_alias": _idx(idx, content.get("case_ref")),
            "exploitability": content.get("exploitability"),
        }, refs)]
    if btype == rc.BLOCK_FINDING_SUMMARY:
        data = {k: v for k, v in content.items()}
        data["case_alias"] = _idx(idx, content.get("case_ref"))
        data["finding_alias"] = _idx(idx, content.get("finding_ref"))
        return [RenderComponent(K_FINDING, data, refs)]
    if btype == rc.BLOCK_TIMELINE_EVENT:
        return [RenderComponent(K_TIMELINE, _timeline_data(idx, content), refs)]
    if btype == rc.BLOCK_NEGATIVE_RESULT:
        return [RenderComponent(K_NEGATIVE, {
            "state": content.get("state"),
            "claim_strength": content.get("claim_strength"),
            "statement": content.get("statement"),
            "material": human_bool(content.get("material")),
            "case_alias": _idx(idx, content.get("case_ref")),
            "case_aliases": [_idx(idx, r) for r in _as_list(content.get("case_refs"))],
        }, refs)]
    if btype == rc.BLOCK_SYSTEMIC_PATTERN:
        return [RenderComponent(K_SYSTEMIC, {
            "relationship_type": content.get("relationship_type"),
            "root_cause_state": content.get("root_cause_state"),
            "summary": content.get("summary"),
            "case_aliases": [_idx(idx, r) for r in _as_list(content.get("case_refs"))],
            "basis": _aliases(idx, refs),
        }, refs)]
    if btype == rc.BLOCK_ROOT_CAUSE:
        return [RenderComponent(K_ROOT_CAUSE, {
            "state": content.get("state"),
            "case_aliases": [_idx(idx, r) for r in _as_list(content.get("case_refs"))],
            "detail": content.get("detail"),
            "basis": _aliases(idx, refs),
        }, refs)]
    if btype == rc.BLOCK_ATTACK_STEP:
        return [RenderComponent(K_ATTACK_STEP, dict(content), refs)]
    if btype == rc.BLOCK_CONSEQUENCE:
        return [RenderComponent(K_CONSEQUENCE, {
            "statement": content.get("statement"),
            "case_aliases": [_idx(idx, r) for r in _as_list(content.get("case_refs"))],
        }, refs)]
    if btype == rc.BLOCK_REMEDIATION_ACTION:
        return [RenderComponent(K_REMEDIATION, {
            "items": [{
                "case_alias": _idx(idx, content.get("case_ref")),
                "tiers": [content.get("tier")],
                "retest_required": None,
                "state": None,
            }],
        }, refs)]
    if btype == rc.BLOCK_VERIFICATION_RESULT:
        return [RenderComponent(K_VERIFICATION_ROW, {
            "state": content.get("state"),
            "case_aliases": [_idx(idx, r) for r in
                             (content.get("case_refs") or [content.get("case_ref")])],
        }, refs)]
    if btype == rc.BLOCK_LIMITATION:
        return [RenderComponent(K_LIMITATION, {
            "kind": content.get("kind"),
            "detail": content.get("detail"),
            "case_aliases": [_idx(idx, r) for r in _as_list(content.get("case_refs"))],
        }, refs)]
    if btype == rc.BLOCK_COMMAND:
        return [RenderComponent(K_EXECUTION_RECORD, {
            "command": content.get("command"),
            "command_kind": content.get("command_kind"),
            "basis": _aliases(idx, refs),
        }, refs)]
    if btype == rc.BLOCK_TRACEABILITY_ROW:
        return []  # refs already in the alias index rendered by the appendix table
    return []


def _idx(idx, ref):
    return idx.display(ref) if ref is not None else "—"


def _aliases(idx, refs):
    return [_idx(idx, r) for r in refs if r]


def _risk_row_data(idx, content):
    return {
        "statement": content.get("statement"),
        "claim_strength": content.get("claim_strength"),
        "case_aliases": [_idx(idx, r) for r in _as_list(content.get("case_refs"))],
    }


def _surface_rows(content):
    """Client-safe surface rows from a scope block: each present (key, value) pair becomes a
    (label, value) row. Never invents categories; an empty/absent scope omits the section."""
    rows = []
    for key, value in content.items():
        for member in _split_members(value):
            member = str(member).strip() if member is not None else ""
            if member:
                rows.append((key.replace("_", " ").title(), member))
    return rows


def _map_risk_section(sec, idx, findings):
    """Material Risk Summary -> one compact comparison table (composition order) plus any
    consequence blocks as supporting editorial prose."""
    rows, extras = [], []
    for block in sec.get("blocks") or []:
        content = _ctx(block)
        btype = block.get("type")
        if btype == rc.BLOCK_KEY_RISK:
            case_refs = [r for r in _as_list(content.get("case_refs")) if isinstance(r, str)]
            primary = case_refs[0] if case_refs else None
            f = findings.get(primary) or {}
            case_alias = _idx(idx, primary) if primary else "—"
            rows.append({
                "case_alias": case_alias,
                "finding": (f.get("name") or content.get("statement") or "—"),
                "surface": f.get("matched_at") or "—",
                "exploitability": f.get("exploitability") or "—",
                "claim": content.get("claim_strength") or "—",
                "verification": f.get("verification") or "—",
                "statement": content.get("statement"),
            })
        elif btype == rc.BLOCK_CONSEQUENCE:
            extras.append(RenderComponent(K_CONSEQUENCE, {
                "statement": content.get("statement"),
                "case_aliases": [_idx(idx, r) for r in _as_list(content.get("case_refs"))],
            }, _tuple(block.get("basis_refs"))))
        elif btype == rc.BLOCK_GOOD_NEWS:
            extras.append(RenderComponent(K_GOOD_NEWS, {
                "statement": content.get("statement"),
                "claim_strength": content.get("claim_strength"),
                "case_aliases": [_idx(idx, r) for r in _as_list(content.get("case_refs"))],
            }, _tuple(block.get("basis_refs"))))
    comps = [RenderComponent(K_RISK_TABLE, {"rows": rows},
                             _tuple(sec.get("basis_refs")))] if rows else []
    return comps + extras


def _map_remediation_section(sec, idx):
    """Remediation Program: group remediation actions with their validation result by case
    ref so each client row is a structured remediation item (state/retest/tier)."""
    items = {}
    for block in sec.get("blocks") or []:
        content = _ctx(block)
        btype = block.get("type")
        if btype not in (rc.BLOCK_REMEDIATION_ACTION, rc.BLOCK_VERIFICATION_RESULT):
            continue
        cr = content.get("case_ref")
        if cr is None:
            continue
        entry = items.setdefault(cr, {
            "case_alias": _idx(idx, cr),
            "tiers": [], "retest_required": None, "state": None,
        })
        if btype == rc.BLOCK_REMEDIATION_ACTION:
            if content.get("tier") not in entry["tiers"]:
                entry["tiers"].append(content.get("tier"))
        else:
            if entry["state"] is None:
                entry["state"] = content.get("state")
            if entry["retest_required"] is None:
                entry["retest_required"] = content.get("retest_required")
    ordered = []
    for block in sec.get("blocks") or []:
        content = _ctx(block)
        cr = content.get("case_ref")
        if cr in items and items[cr] not in ordered:
            ordered.append(items[cr])
    return [RenderComponent(K_REMEDIATION, {"items": ordered},
                            _tuple(sec.get("basis_refs")))] if ordered else []


def _map_traceability_section(sec, idx, doc):
    """Traceability & Technical Appendix: document identity + execution records + the full
    alias index (every internal reference preserved verbatim in mono)."""
    comps = [RenderComponent(K_DOC_IDENTITY, {
        "composition_id": doc.composition_id,
        "session_id": doc.session_id,
        "engagement_id": doc.engagement_id,
        "schema_version": doc.schema_version,
        "generated_at": doc.generated_at,
    })]
    for block in sec.get("blocks") or []:
        content = _ctx(block)
        if block.get("type") == rc.BLOCK_COMMAND:
            comps.append(RenderComponent(K_EXECUTION_RECORD, {
                "command": content.get("command"),
                "command_kind": content.get("command_kind"),
                "basis": _aliases(idx, block.get("basis_refs")),
            }, _tuple(block.get("basis_refs"))))
    comps.append(RenderComponent(K_ALIAS_INDEX, {"rows": doc.alias_rows}))
    return comps


_TIMELINE_META = {
    "question": ("QUESTION", lambda s: (s.get("question"), [("Status", human_label(s.get("status")))])),
    "hypothesis": ("HYPOTHESIS", lambda s: (s.get("statement"),
                  [("Status", human_label(s.get("status"))),
                   ("Confidence", human_label(s.get("confidence")))])),
    "test": ("TEST", lambda s: (s.get("operation"),
             [("Target", s.get("asset")), ("Status", human_label(s.get("status"))),
              ("Result", s.get("result_ref"))])),
    "result": ("RESULT", lambda s: (s.get("summary") or human_label(s.get("outcome")),
               [("Outcome", human_label(s.get("outcome"))),
                ("Negative state", human_label(s.get("negative_state")))])),
    "pivot": ("PIVOT", lambda s: (s.get("reason_for_pivot"),
              [("New question", s.get("new_question_ref")),
               ("Trigger test", s.get("trigger_test_ref")),
               ("Trigger result", s.get("trigger_result_ref"))])),
    "surprise": ("SURPRISE", lambda s: (s.get("observed_fact"),
                 [("Expected", s.get("expected_model")),
                  ("Why material", human_label(s.get("why_material")))])),
    "relationship": ("RELATIONSHIP", lambda s: (human_label(s.get("type") or "Relationship"),
                     [("Endpoints", _split_members(s.get("endpoints"))),
                      ("Tier", human_label(s.get("tier"))),
                      ("Confidence", human_label(s.get("confidence")))])),
    "transition": ("STATUS", lambda s: (s.get("from") or s.get("to"),
                   [("To", s.get("to"))])),
}


def _timeline_data(idx, content):
    raw_summary = content.get("summary")
    summary = raw_summary if isinstance(raw_summary, dict) else {}
    etype = content.get("event_type") or ""
    label, primary_fn = _TIMELINE_META.get(
        etype, (human_label(etype).upper(), lambda s: (None, [])))
    primary, meta = primary_fn(summary)
    # String summaries (system/operator notes) render verbatim as the primary line.
    if primary is None and isinstance(raw_summary, str) and raw_summary.strip():
        primary = raw_summary
    negative = etype == "result" and (
        str(summary.get("outcome") or "").lower() == "tested_not_observed"
        or summary.get("negative_state") is not None)
    if negative:
        label = "NEGATIVE RESULT"
    meta_rows = []
    for k, v in meta:
        if v is None or v == "":
            continue
        if isinstance(v, (list, tuple)):
            shown = " · ".join(_idx(idx, e) for e in v if isinstance(e, str))
            if not shown:
                continue
        else:
            shown = _idx(idx, v) if isinstance(v, str) else str(v)
        meta_rows.append([k, shown])
    return {
        "timestamp": format_ts(content.get("timestamp")),
        "event_type": etype,
        "label": label,
        "primary": primary,
        "meta": meta_rows,
        "asset": content.get("asset"),
        "marker": "negative" if negative else "standard",
        "aliases": _aliases(idx,
                            [r for r in (_as_list(content.get("case_refs"))
                                         + _as_list(content.get("finding_refs"))
                                         + _as_list(content.get("evidence_refs")))
                             if isinstance(r, str)]),
    }


def _ver_counts(content):
    keys = ("verified_fixed_count", "still_present_count", "not_reproduced_count",
            "inconclusive_count", "unavailable_count", "not_retested_count")
    if not any(k in content for k in keys):
        return {}
    counts = {k: content.get(k, 0) for k in keys}
    return counts if any(v > 0 for v in counts.values()) else {}