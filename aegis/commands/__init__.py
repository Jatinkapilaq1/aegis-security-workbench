"""Intent router (proposal §5.6/§5.7, conversation contract §8, docs/product/15 §3).

Every turn - natural language, /slash commands, the command palette - converges on the
router. Classification order (contract §8): slash exact -> keyword rules -> LLM fallback
constrained to the registry; unknowns degrade to `explain`. Authorization is the legal gate
plus the empty-target block: nothing is scanned without an explicit, sanctioned target.
One clarification max for missing slots; handlers call the SAME functions/routes the classic
buttons call (parity, proposal §11).
"""
import re
import threading
import time
from uuid import uuid4

from config import settings
from aegis.commands import registry
from aegis.commands.handlers import HANDLERS, Services
from aegis.context import Context
from aegis.conversation.response import ResponseBuilder
from aegis.conversation.thread import ConversationThread
from aegis.reasoning.llm import LLM
from aegis.web.action_context import WebActionDenied, authorize_web_action

LLM_CLASSIFY_SYSTEM = (
    "You are an intent classifier for a security assessment agent. Reply with exactly one "
    "intent name chosen from this list: {names}. Reply with the intent name only, nothing "
    "else."
)


_EVIDENCE_PATTERNS = [
    re.compile(r"^show\s+(me\s+)?(the\s+)?evidence\b", re.I),
    re.compile(r"^what\s+evidence\b", re.I),
    re.compile(r"^what\s+evidence\s+do\s+you\s+have\b", re.I),
    re.compile(r"^how\s+do\s+you\s+know\b", re.I),
]


def resolve_bound_evidence_request(message):
    """Detect explicit evidence-display questions in a bound session.

    Returns (intent_name, slots) when matched, or None for generic chat.
    This is a narrow, evidence-specific recognizer — NOT a general intent
    classifier.  Ordinary questions remain conversational chat.
    """
    m = (message or "").strip()
    if not m or m.startswith("/"):
        return None
    # Strip trailing punctuation for matching
    clean = m.rstrip("?.!")
    for pat in _EVIDENCE_PATTERNS:
        if pat.search(clean):
            return "explain", {"evidence_only": True}
    return None

_ACTIONS = ("scan", "open", "report", "stop", "prefs", "close")

# FAIL-CLOSED LLM-guess gate.  An _llm_classify result may NEVER authorize execution:
# deterministic code may say "this is an action", the LLM may never.  So instead of
# blacklisting operational actions (a list that could forget a future executable intent),
# we ALLOW the LLM to select ONLY intents that are purely informational/conversational
# and can never execute, mutate a target, create artifacts, or start work.  Anything else
# - scan, verify, fix, report, stop, open, close, plan, delegate, and any unknown or
# future operational intent - is dropped and degrades to normal conversation/explanation.
_LLM_ALLOWED_INFORMATIONAL = frozenset({"explain", "status", "help"})

# Polite imperative prefixes: "Please verify it now.", "Can you verify it now?",
# "Could you please stop the scan?" are still ACTs — the prefix is stripped and
# the imperative patterns decide.  Bare "would you" is deliberately NOT included:
# "Would you verify it?" is advice/request-ambiguous and stays discussion.
_POLITE_PREFIX = re.compile(
    r"^\s*(?:(?:please)\s+(?:can|could)\s+(?:you)"
    r"|(?:can|could)\s+(?:you)\s+(?:please)"
    r"|would\s+(?:you)\s+(?:please)"
    r"|(?:can|could)\s+(?:you)"
    r"|please)\s*,?\s*",
    re.IGNORECASE,
)

# Imperative action patterns: clear execution requests that should route to
# handlers even when sent as natural language to a bound session.  These are
# short, unambiguous imperative constructions — NOT questions or advice requests.
_IMPERATIVE_PATTERNS = [
    # verify
    (re.compile(r"^verify\s+(it|this|the\s+fix|the\s+finding|that)\b", re.I),
     "verify", {}),
    (re.compile(r"^(go\s+ahead\s+and\s+)?verify\s+now\b", re.I),
     "verify", {}),
    (re.compile(r"^(re-?verify|re-?scan|certificate)\s+(it|this|the|that)\b", re.I),
     "verify", {}),
    # fix
    (re.compile(r"^(fix|remediate|patch)\s+(it|this|the|that|them)\b", re.I),
     "fix", {}),
    (re.compile(r"^(fix|remediate)\s+now\b", re.I),
     "fix", {}),
    # Explicit per-finding fix imperatives: "Fix finding #2.", "Remediate the finding."
    (re.compile(r"^(fix|remediate|patch)\s+(the|this|that)\s+finding\b", re.I),
     "fix", {}),
    (re.compile(r"^(fix|remediate|patch)\s+finding\s*#?\s*\d+\b", re.I),
     "fix", {}),
    # Explicit fix-artifact creation: "Generate the fix for finding #2.",
    # "Create the remediation artifact."
    (re.compile(r"^(generate|create|build|make)\s+(the|a|an)\s+(fix|remediation"
                r"|fix plan|remediation plan|remediation artifact)\b", re.I),
     "fix", {}),
    # stop
    (re.compile(r"^(stop|cancel|halt|abort)\s+(the\s+)?(scan|assessment|assessment)\b", re.I),
     "stop", {}),
    (re.compile(r"^(stop|cancel|halt|abort)\s+(it|this|that)\b", re.I),
     "stop", {}),
    (re.compile(r"^(go\s+ahead\s+and\s+)?(stop|cancel|halt|abort)\s*$", re.I),
     "stop", {}),
    # report
    (re.compile(r"^(generate|create|build|make|export|write)\s+(a\s+)?(the\s+)?report\b", re.I),
     "report", {}),
    (re.compile(r"^(generate|create|build|make|export)\s+(a\s+)?(the\s+)?(pdf|docx|excel)\s+report\b", re.I),
     "report", {"format": None}),  # format extracted below
    (re.compile(r"^(generate|create|build|make|export)\s+(a\s+)?(pdf|docx|excel)\b", re.I),
     "report", {"format": None}),
    # Scan with an explicit URL target is a clear action and MUST be intercepted
    # ("Scan http://127.0.0.1:8000", "Please scan http://x", "Can you scan
    # http://x?") so /turn and /api/intent agree.  Host-only forms without a
    # scheme and abstract "scan it" stay classification territory.
    (re.compile(r"^(scan|audit|assess)\s+(https?://\S+)", re.I),
     "scan", None),
]


def resolve_explicit_bound_action(message):
    """Detect clear imperative action requests in bound-session natural language.

    Returns (intent_name, slots) when the message is an unambiguous execution
    request, or None when it should be treated as generic conversation.

    ACT evidence is a short, direct imperative OR a polite imperative
    ("Please verify it now.", "Can you verify it now?", "Could you verify it?",
    "Can you scan http://x?").  Advice requests are NEVER actions: "Should I
    verify it now?", "How do I verify that?", "Would verifying it help?" all
    return None.  The "can you"/"could you" prefix only counts as ACT evidence
    when the rest of the message is an actual imperative (decided below by the
    patterns), so "Can you explain HSTS?" is still discussion.
    """
    m = (message or "").strip()
    if not m or m.startswith("/"):
        return None
    # Polite imperatives are still ACTs: strip one leading polite prefix and any
    # trailing punctuation, then the imperative patterns decide.  Advice
    # questions ("Should I...", "How do I...", "Would ... help?") carry no
    # imperative and fall through to the question gates at the end.
    norm = _POLITE_PREFIX.sub("", m, count=1).strip().rstrip("?.!;:, ")

    lower = norm.lower()
    for pattern, intent, slots in _IMPERATIVE_PATTERNS:
        match = pattern.search(norm)
        if match:
            # For report: extract format if present
            if intent == "report":
                fmt = re.search(r"\b(pdf|docx|excel)\b", lower)
                slots = {"format": fmt.group(1)} if fmt else {}
            # For scan: extract the explicit URL target
            if intent == "scan":
                target = (match.group(2).rstrip("?.!;:, ")
                          if match.lastindex and match.lastindex >= 2 else None)
                slots = {"target": target} if target else {}
            return intent, slots
    # Questions and advice requests are never actions.
    if m.endswith("?") or _QUESTION_PREFIXES.search(m):
        return None
    return None

# Pre-session conversational greetings / general questions that must never be routed
# to intent classification (where the LLM may return "scan" for short inputs like "hi").
_GREETING_PATTERNS = re.compile(
    r"^\s*(hi+|hello|hey|howdy|yo+|greetings|sup|what'?s up|thanks|thank you|thank"
    r"|who are you|what can you (do|help)|how (does|do) (aegis|this work|you work)"
    r"|can you help|what do you (do|think|mean)|tell me about yourself"
    r"|what is aegis|how does aegis work"
    r"|how are you|what are you|what'?s your name"
    r"|tell me about (vulnerability|security|penetration|owasp|sast|dast|ssrf|sqli|xss)"
    r"|explain (vulnerability|security|sql injection|ssrf|xss|csrf|authentication)"
    r"|what is (a |an )?(vulnerability|scan|scanner|pentest|assessment|finding)"
    r"|which (ai agent|scanner|tool) is better"
    r"|difference between (sast|dast|iast|scanning)"
    r"|what should (a |an )?(good )?(pentest|security test|scan) include"
    r")\??\s*$",
    re.IGNORECASE,
)

# Discussion heuristic: messages that ask questions or discuss concepts rather than
# request execution. When no session is bound and the message looks like discussion,
# skip keyword classification and route to general conversation instead.
_QUESTION_PREFIXES = re.compile(
    r"^\s*(what|how|which|why|when|where|who|can you|could you|would you|should i"
    r"|is it|is there|are there|do you|does|explain|tell me|describe|compare"
    r"|what'?s|how do|how does|how would|how can|what goes into|what happens"
    r"|which is|what is|what are|who is|who are"
    r")\b",
    re.IGNORECASE,
)


def _is_discussion(message):
    """Return True if the message is a discussion/question rather than an action request.

    A message is discussion if it:
    - ends with '?'
    - starts with a question prefix (what/how/which/why/can you/explain/...)
    - contains discussion phrases about security concepts

    It is NOT discussion if:
    - it contains a URL (explicit target)
    - it is a slash command
    - it uses imperative verbs with a clear target (scan example.com)
    """
    m = (message or "").strip()
    if not m:
        return False
    if m.startswith("/"):
        return False
    if re.search(r"https?://\S+", m):
        return False
    if m.endswith("?"):
        return True
    if _QUESTION_PREFIXES.search(m):
        return True
    return False


# ---- natural-conversation/greeting detector (routing-level only) ----
# These are deterministic ROUTING detectors: they choose the conversational brain,
# they never generate a reply.  Their job is to keep natural greetings / casual
# openers out of keyword classification / LLM classification, which could otherwise
# promote them into a stored-reply capability handler or a bogus action.
_CONVERSATION_OPENERS = re.compile(
    r"^\s*(?:hi|hiya|hello|hey|howdy|greetings|yo+|sup|good (?:morning|afternoon|evening)"
    r"|okay|ok|okie|alright|alrighty|aight|listen|bro|dude|man|guys)\b",
    re.IGNORECASE,
)
_CONVERSATION_PHRASES = re.compile(
    r"(you know what|that'?s weird|what are you doing|what are you up to|hear me out"
    r"|no way|for real|tell me more|got it|i see|make sense|sounds good|what now)",
    re.IGNORECASE,
)
# Action verbs that, combined with a host-like target, make a message an explicit
# (if informal) action request that must win over conversational routing.
_ACTION_VERBS = re.compile(r"\b(scan|audit|assess|check|test|run|verify|fix|stop|report)\b",
                           re.IGNORECASE)
_HOSTLIKE = re.compile(r"(https?://[^\s]+|[\w.-]+\.[a-z]{2,}(?::\d+)?)", re.IGNORECASE)


def _is_natural_conversation(message):
    """Return True when a no-session message is casual conversation / an opener that
    must NOT be run through keyword or LLM classification (which could turn a greeting
    into a canned capability reply or a bogus action).

    It yields to explicit action language: slash commands, URLs, and action verbs with
    a host-like target all make this return False so those route to the real handlers.
    """
    m = (message or "").strip()
    if not m or m.startswith("/"):
        return False
    if re.search(r"https?://\S+", m):
        return False
    if _ACTION_VERBS.search(m) and _HOSTLIKE.search(m):
        return False
    return bool(_CONVERSATION_OPENERS.search(m) or _CONVERSATION_PHRASES.search(m))

# Pre-compiled keyword patterns: single words use \b word-boundary matching to avoid
# false positives (e.g. "assess" inside "assessment"), multi-word phrases use substring
# matching (specific enough to not need boundaries).
_KW_PATTERNS = []
for _rule_name, _keywords in registry.KEYWORD_RULES:
    _pats = []
    for _kw in _keywords:
        if " " not in _kw:
            _pats.append(re.compile(r"\b" + re.escape(_kw) + r"\b"))
        else:
            _pats.append(_kw)
    _KW_PATTERNS.append((_rule_name, _pats))


def _plan_enabled():
    return settings.FEATURE_PLAN


def _agents_enabled():
    return settings.FEATURE_AGENTS


def classify(message):
    """Deterministic, offline classification. Returns (intent_name|None, slots)."""
    m = (message or "").strip()
    name = None
    if m.startswith("/"):
        token = m[1:].split()[0].lower().strip(",.;: ")
        name = registry.by_alias(token)
        if name == "plan" and not _plan_enabled():
            name = None
        if name == "delegate" and not _agents_enabled():
            name = None
        if name:
            return name, _slots(m, name)
    # Discussion gate: when the message looks like a question or conceptual inquiry,
    # suppress action-only keyword rules (scan, stop) but still allow conversational
    # intents (explain, status, report, etc.) to match via their keywords.
    is_disc = _is_discussion(m)
    lower = m.lower()
    for rule_name, pats in _KW_PATTERNS:
        if rule_name == "plan" and not _plan_enabled():
            continue
        if rule_name == "delegate" and not _agents_enabled():
            continue
        # Suppress action intents (scan, stop, fix) for discussion messages.
        # These intents require explicit imperative action, not mere keyword presence:
        # "Which issue should I fix first?" / "How should I fix finding #2?" are advice
        # requests — DISCUSS, never authorization to run a fix/remediation playbook.
        # Advisory "fix" questions fall through to the LLM-classify gate (which may only
        # select explain/status/help) and otherwise degrade to grounded conversation.
        if is_disc and rule_name in ("scan", "stop", "fix"):
            continue
        for pat in pats:
            if isinstance(pat, re.Pattern):
                if pat.search(lower):
                    return rule_name, _slots(m, rule_name)
            elif pat in lower:
                return rule_name, _slots(m, rule_name)
    return None, {}


# ---------------------------------------------------------------------------
# P17-04 (SQ-COM-006): the engagement's framework scope rides the EXISTING
# `compliance` intent as a sub-action. Only framework NAME normalisation lives
# here - never a control catalogue (AC-09): the scope is the engagement's own
# statement, and nothing in this module is entitled to enumerate controls for it.
# ---------------------------------------------------------------------------

#: The three framework names aegis.compliance already maps. A token the
#: engagement names that is not in this table is still recorded as given, because
#: scope is what the user says it is; this table only collapses the spellings.
_SCOPE_FRAMEWORK_ALIASES = {
    "iso": "iso27001", "iso27001": "iso27001",
    "soc": "soc2", "soc2": "soc2",
    "gdpr": "gdpr",
}

#: Words carrying no scope information once the action word is removed, so a
#: natural-language request does not get its own filler mistaken for a framework.
_SCOPE_FILLER = {
    "compliance", "control", "controls", "framework", "frameworks", "engagement",
    "scope", "export", "pack", "audit", "set", "record", "recorded", "my", "our",
    "the", "a", "an", "to", "in", "of", "for", "with", "and", "is", "are", "this",
    "please", "now",
}


def _scope_framework_name(token):
    return re.sub(r"[\s_\-./]+", "", token.lower())


def _compliance_scope_slots(message, slots):
    """Extract an engagement scope statement (action + frameworks + controls).

    The action is explicit: a compliance message only becomes a `scope` or an
    `export` turn when it says `scope` or `export`/`pack`. Every other compliance
    message leaves the action absent, which keeps `/compliance` and every existing
    keyword request on the mapping path exactly as they were before.

    Attribution is positional, because that is how a scope statement reads: a
    framework token starts a run and the tokens after it are that framework's
    control ids until the next framework token. A control id before any framework
    cannot be attributed, so it is reported back rather than guessed onto one.
    """
    body = re.sub(r"^/\w+\s*", "", message or "").strip()
    lower = body.lower()
    if re.search(r"\bexport\b|\baudit\s+pack\b|\bpack\b", lower):
        slots["compliance_action"] = "export"
    elif re.search(r"\bscope\b", lower):
        slots["compliance_action"] = "scope"
    else:
        return
    body = re.sub(r"\bexport\b|\baudit\s+pack\b|\bscope\b|\bpack\b", " ", body,
                  flags=re.IGNORECASE)
    # `iso 27001` and `soc 2` are two tokens naming one framework; merged before
    # tokenising so the number is not mistaken for a control id.
    body = re.sub(r"\biso[\s_\-]*27(?:001|k1)\b", "iso27001", body, flags=re.IGNORECASE)
    body = re.sub(r"\bsoc[\s_\-]*2\b", "soc2", body, flags=re.IGNORECASE)
    frameworks = []
    controls = {}
    current = None
    for token in body.split():
        raw = token.strip(",.;:()[]{}<>\"'")
        if not raw or raw.lower() in _SCOPE_FILLER:
            continue
        canonical = _SCOPE_FRAMEWORK_ALIASES.get(_scope_framework_name(raw))
        if canonical is not None:
            current = canonical
            controls.setdefault(canonical, [])
            if canonical not in frameworks:
                frameworks.append(canonical)
            continue
        if current is None:
            if any(ch in raw for ch in ".:/"):
                slots["compliance_scope_error"] = (
                    "Name the framework first, then its controls."
                )
                return
            current = _scope_framework_name(raw)
            frameworks.append(current)
            controls.setdefault(current, [])
            continue
        controls[current].append(raw)
    slots["frameworks"] = frameworks
    slots["controls"] = controls


def _slots(message, name):
    m = (message or "").strip()
    slots = {}
    if name == "scan":
        url = re.search(r"https?://[^\s]+", m)
        if url:
            slots["target"] = url.group(0)
        elif m.startswith("/"):
            rest = re.sub(r"^/scan\s*", "", m, flags=re.IGNORECASE)
            toks = rest.split()
            if toks:
                slots["target"] = toks[0].strip(",.;")
        else:
            toks = m.split()
            stop = {"scan", "audit", "assess", "site", "target", "me", "it", "this",
                    "that", "now", "please", "the", "a", "an", "my", "our", "run",
                    "check", "start", "injection", "finding", "app"}
            cand = toks[-1].strip(",.;") if toks else ""
            looks_host = "://" in cand or "." in cand or ":" in cand
            if cand and looks_host and cand.lower() not in stop:
                slots["target"] = cand
    elif name == "report":
        fmt = re.search(r"\b(pdf|docx|excel)\b", m.lower())
        if fmt:
            slots["format"] = fmt.group(1)
    elif name == "prefs":
        fmt = re.search(r"\b(pdf|docx|excel)\b", m.lower())
        if fmt:
            slots["format"] = fmt.group(1)
        if re.search(r"\bautopilot\b", m.lower()):
            slots["autopilot"] = True
    elif name == "ceo":
        aud = re.search(r"\b(board|executive|technical|developer|engineering)\b", m.lower())
        if aud:
            slots["audience"] = aud.group(1)
    elif name == "compliance":
        _compliance_scope_slots(m, slots)
    elif name == "explain":
        idx = re.search(r"finding\s*#?\s*(\d{1,2})", m.lower())
        if not idx:
            idx = re.search(r"#\s*(\d{1,2})", m)
        if not idx and re.match(r"^/\w+\s+\d{1,2}$", m.lower()):
            idx = re.search(r"(\d{1,2})$", m)
        if idx:
            slots["finding_index"] = int(idx.group(1))
    elif name == "plan":
        g = re.sub(r"^(/plan\s*|plan(?: to| for| my| it)?\s*|make a plan|create a plan|"
                   r"propose a plan|step by step)\s*", "", m, flags=re.IGNORECASE)
        g = g.strip(" .?!,;:")
        if g:
            slots["goal"] = g[:200]
    elif name == "delegate":
        # CR4-B (D3 user-direct): /delegate <agent> <goal> — first token is the
        # registered participant id, the rest is the goal to classify and dispatch.
        prefixes = ("/delegate", "delegate this to", "delegate to", "hand off to",
                    "hand this to", "assign to")
        g = re.sub(r"^(?:" + "|".join(prefixes) + r")\s*", "", m, flags=re.IGNORECASE)
        g = g.strip(" ,.;:")
        toks = g.split()
        if toks:
            slots["agent"] = toks[0].strip(",;")
            rest = " ".join(toks[1:]).strip()
            if rest:
                slots["goal"] = rest
    return slots


class IntentRouter:
    """Wires classification, authorization, clarification, and handler execution."""

    def __init__(self, resolver=None, registry_=None, artifacts=None, worker=None,
                 builder=None, llm=None):
        self.resolver = resolver
        self.registry = registry_
        self.artifacts = artifacts
        self.worker = worker
        self._llm = llm if llm is not None else LLM()
        # The conversational brain (ResponseBuilder) shares the router's LLM so the
        # pre-session thread answers with the real model and exposes consistent
        # turn-source observability. An explicitly provided builder is honored as-is.
        self.builder = builder or ResponseBuilder(llm=self._llm)
        self.services = Services(registry=registry_, resolver=resolver,
                                 artifacts=artifacts, worker=worker)
        self._pending = {}  # key=(sid|"none", intent) -> missing slot, for the 1-question cap
        # Pre-session conversation threads (conversational brain), keyed by a
        # client-provided conversation_id.  Lightweight identity only - no scan
        # session, no findings/risk/evidence state.  Bounded to keep memory small.
        self._threads = {}
        self._threads_lock = threading.Lock()
        self._MAX_THREADS = 64

    @staticmethod
    def _scope_key(owner=None, org_id=None, enforce_org=False):
        """Process-global state is keyed by tenant identity only under enforcement.

        Anonymous mode returns an empty prefix so existing in-process keys remain
        byte-identical to the pre-P0-D contract.
        """
        if not enforce_org:
            return ()
        return (org_id or "", owner or "")

    @classmethod
    def _thread_key(cls, conversation_id, scope_key=()):
        return (scope_key, conversation_id) if scope_key else conversation_id

    @classmethod
    def _pending_key(cls, sid, intent, scope_key=()):
        raw = f"{sid}:{intent}"
        return (scope_key, raw) if scope_key else raw

    def _get_thread(self, conversation_id, owner=None, org_id=None, enforce_org=False):
        """Return (creating if needed) the pre-session conversation thread for an id.

        A missing/blank id gets a fresh EPHEMERAL thread that is NOT stored in the
        shared store, so unrelated anonymous callers never share conversational
        history with each other (nor with any persistent thread).
        """
        cid = (conversation_id or "").strip()
        if not cid:
            return ConversationThread(f"ephemeral-{uuid4().hex}")
        key = self._thread_key(
            cid, self._scope_key(owner, org_id, enforce_org))
        with self._threads_lock:
            thread = self._threads.get(key)
            if thread is None:
                thread = ConversationThread(cid)
                self._threads[key] = thread
                if len(self._threads) > self._MAX_THREADS:
                    oldest = min(self._threads.values(), key=lambda t: t.created_at)
                    self._threads.pop(
                        self._thread_key(oldest.cid, self._scope_key(
                            owner, org_id, enforce_org)), None)
            return thread


    # ---- classification ----
    def _llm_classify(self, message):
        if not self._llm.enabled:
            return None
        # Flag-off: the plan intent is invisible to classification exactly as before CR4,
        # so a /plan request degrades to the pre-CR4 path instead of reaching plan code.
        names = " ".join(sorted(n for n in registry.intent_names()
                                if (n != "plan" or settings.FEATURE_PLAN)
                                and (n != "delegate" or settings.FEATURE_AGENTS)))
        try:
            reply = self._llm.chat(LLM_CLASSIFY_SYSTEM.format(names=names),
                                   message or "", max_tokens=20).strip().lower()
            if reply in registry.intent_names() and (reply != "plan" or settings.FEATURE_PLAN) \
                    and (reply != "delegate" or settings.FEATURE_AGENTS):
                return reply
        except Exception:
            pass
        return None

    # ---- authorization / clarification ----
    def _missing(self, intent, slots, ctx):
        """Fill target from resolved context, then return still-missing required slots."""
        if intent["name"] == "scan" and not slots.get("target") and ctx and ctx.asset:
            slots["target"] = ctx.asset
        return [s for s in intent["requires"] if not slots.get(s)]

    def _route_path(self, message, session_id=None, author="aegis", owner=None,
                    conversation_id=None, org_id=None, enforce_org=False):
        """Classify + authorize + execute. Returns a plan dict for the server.

        CR4-B: `author` is the producing participant for this turn; it is threaded onto
        the routing context (so artifact-producing handlers stamp manifests from it,
        participant contract §7) and into every worker.submit call the plan dispatches.
        PR-SEC-02: `owner` is the authenticated identity; it is threaded onto the
        routing context so handler-created sessions (e.g. /scan) are owned by the
        requester, and it scopes default-session resolution. Never client-supplied.
        `conversation_id` is a client-provided pre-session conversation identity (only
        consulted when no scan session is bound); it is not a scan session and carries
        no findings/risk/evidence state. P0-C: `org_id`/`enforce_org` scope every
        candidate session to the server-resolved organization, including handler-created
        sessions."""
        ctx = None
        if self.resolver:
            try:
                ctx = self.resolver.resolve(session_id=session_id, registry=self.registry,
                                            owner=owner, org_id=org_id,
                                            enforce_org=enforce_org,
                                            allow_latest=bool(session_id))
            except Exception:
                ctx = Context()
        if ctx is None:
            ctx = Context()
        ctx.author = author or "aegis"
        ctx.owner = owner or "anonymous"
        ctx.org_id = getattr(ctx, "org_id", None) or org_id
        session = ctx.session if ctx else None
        scope_key = self._scope_key(owner, org_id, enforce_org)

        def _converse(message_):
            """Route one pre-session conversational turn through the conversational
            brain (real LLM + thread history).  Never a scan session.  History is keyed
            by the client conversation_id, defaulting to a shared in-process thread so
            pre-session follow-ups still have context."""
            thread = self._get_thread(conversation_id, owner=owner, org_id=org_id,
                                      enforce_org=enforce_org)
            response = self.builder.greeting(message_, thread=thread)
            return {"type": "transient", "intent": "greeting", "slots": {},
                    "session": None, "response": response}

        # Pre-session greeting intercept: when no session is bound and the message is a
        # conversational greeting / general question, return a transient assistant response
        # instead of routing through intent classification (where short inputs like "hi"
        # can be misclassified as "scan" and turned into bogus targets like http://HI).
        if not session and _GREETING_PATTERNS.search(message or ""):
            return _converse(message)

        # Pre-session discussion intercept: when no session is bound and the message
        # is a natural-language question/discussion (not a slash command, not containing
        # a URL), route to general security conversation regardless of keyword
        # classification.  This prevents "Explain SQL injection" from hitting the
        # explain handler (which requires a session) and "What is vulnerability
        # scanning?" from triggering scan intent.
        if not session and not (message or "").startswith("/") \
                and _is_discussion(message or ""):
            return _converse(message)

        # Pre-session natural-conversation intercept: casual openers such as "hello
        # there", "hey man", "okay listen" must NOT be pushed through keyword or LLM
        # classification (which could turn them into a stored capability reply or a
        # bogus action).  This detector chooses the conversational brain; explicit
        # action language (URL / slash / verb+target) already made it return False.
        if not session and _is_natural_conversation(message or ""):
            return _converse(message)

        # ---- DISCUSS != ACT (global invariant, no keyword blacklist) ----
        # For BOUND natural language, operational execution requires DETERMINISTIC
        # ACT evidence.  The ONLY bridge from natural language to an operational
        # handler is resolve_explicit_bound_action() — it returns an intent ONLY for
        # short unambiguous imperatives, and None for questions/advice.  Advisory
        # language (detected by the SAME _is_discussion used everywhere above) is
        # grounded conversation over the bound assessment and never reaches keyword
        # or LLM classification, so an action keyword ("verify", "scan", "stop",
        # "report", "fix") can NEVER authorize execution by its mere presence.
        # /api/intent (this path) and /turn (which already decides via
        # resolve_explicit_bound_action) therefore agree on the same action rule.
        if not (message or "").startswith("/"):
            if session is not None:
                act = resolve_explicit_bound_action(message)
                if act is not None and registry.get_intent(act[0]) is not None:
                    intent_name, act_slots = act
                    intent = registry.get_intent(intent_name)
                    missing = self._missing(intent, act_slots, ctx)
                    if missing:
                        key = self._pending_key(session.sid, intent_name, scope_key)
                        pending = self._pending.get(key)
                        if pending and pending == missing[0]:
                            self._pending.pop(key, None)
                            msg = (f"I still need a {missing[0]} to {intent_name}. "
                                   f"Give me one value, for example "
                                   f"{_example(intent_name, missing[0])}.")
                            return {"type": "refuse", "intent": intent_name,
                                    "slots": act_slots, "session": session,
                                    "message": msg}
                        self._pending[key] = missing[0]
                        msg = (f"To {intent_name} I need a {missing[0]}. "
                               f"For example: {_example(intent_name, missing[0])}.")
                        return {"type": "clarify", "intent": intent_name,
                                "slots": act_slots, "session": session,
                                "message": msg}
                    result = self._dispatch(intent_name, act_slots, ctx)
                    self._pending.pop(
                        self._pending_key(session.sid, intent_name, scope_key), None)
                    self._pending.pop(self._pending_key("none", intent_name, scope_key), None)
                    if result["type"] == "action":
                        return {"type": "action", "intent": intent_name,
                                "slots": act_slots, "session": session,
                                "result": result["result"]}
                    if result.get("error"):
                        result["handler_text"] = result["error"]
                        result["force_hypothesis"] = True
                    return {"type": "conversation", "intent": intent_name,
                            "slots": act_slots, "session": session,
                            "handler": result}
            if _is_discussion(message or ""):
                # Advisory language is never operational.  Pre-session it is a
                # conversation thread (the intercepts above already returned for it,
                # so this branch is bound); bound it is a grounded conversation with
                # the current assessment as grounding.  Determining the answer is
                # explain's job; classification is intentionally skipped entirely.
                if session is None:
                    return _converse(message)
                result = self._dispatch("explain", {}, ctx)
                self._pending.pop(
                    self._pending_key(session.sid, "explain", scope_key), None)
                self._pending.pop(self._pending_key("none", "explain", scope_key), None)
                return {"type": "conversation", "intent": "explain", "slots": {},
                        "session": session, "handler": result}

        name, slots = classify(message)
        if name is None:
            # When no session and the message is a discussion/question, skip LLM
            # classification too — it may return "scan" or "explain" from keyword
            # presence rather than user intent.  Route to general conversation.
            if not session and _is_discussion(message or ""):
                return _converse(message)
            if not session:
                # No session + no deterministic intent: ALWAYS conversation.  The LLM is
                # never consulted here because it could promote ambiguous text into an
                # action, and there is no bound security surface to talk about.
                return _converse(message)
            # A session is bound.  The LLM may interpret natural language ONLY for purely
            # informational intents (explain/status/help).  It may NEVER elevate arbitrary
            # language into an executable action: the allow-list above is the only bridge,
            # and every other guess - including any unknown/future operational intent -
            # is dropped so the turn degrades to bound-session conversation/explanation.
            guess = self._llm_classify(message)
            if guess in _LLM_ALLOWED_INFORMATIONAL:
                name, slots = guess, _slots(message, guess)
        if name is None:
            # No usable intent was recognized and a session is bound: fall back to
            # reviewing the bound assessment (explain) - never scan/stop/verify/report/
            # fix/capabilities from a guess.
            if _GREETING_PATTERNS.search(message or ""):
                return _converse(message)
            name = "explain"
        intent = registry.get_intent(name)

        missing = self._missing(intent, slots, ctx)
        if missing:
            key = self._pending_key(session.sid if session else "none", name, scope_key)
            pending = self._pending.get(key)
            if pending and pending == missing[0]:
                # one clarification max: the user sent the same intent again without the slot
                self._pending.pop(key, None)
                msg = (f"I still need a {missing[0]} to {name}. "
                       f"Give me one value, for example {_example(name, missing[0])}.")
                return {"type": "refuse", "intent": name, "slots": slots,
                        "session": session, "message": msg}
            self._pending[key] = missing[0]
            msg = (f"To {name} I need a {missing[0]}. "
                   f"For example: {_example(name, missing[0])}.")
            return {"type": "clarify", "intent": name, "slots": slots,
                    "session": session, "message": msg}
        if session is not None:
            self._pending.pop(self._pending_key(session.sid, name, scope_key), None)
            self._pending.pop(self._pending_key("none", name, scope_key), None)

        result = self._dispatch(name, slots, ctx)
        if result["type"] == "action":
            return {"type": "action", "intent": name, "slots": slots,
                    "session": session, "result": result["result"]}
        if session is None:
            handler_text = result.get("handler_text") or result.get("error")
            response = self.builder.build(
                context=ctx, session=None, message=message, intent=name, slots=slots,
                handler_text=handler_text, force_hypothesis=True)
            return {"type": "transient", "intent": name, "slots": slots,
                    "session": None, "response": response}
        if result.get("error"):
            result["handler_text"] = result["error"]
            result["force_hypothesis"] = True
        return {"type": "conversation", "intent": name, "slots": slots,
                "session": session, "handler": result}

    def _dispatch(self, name, slots, ctx):
        """Single handler dispatch point with the web action boundary applied.

        Direct API routes perform their own RBAC/rate checks before calling the
        router. Conversational routes must not be able to skip those checks for
        guarded actions, so the bound request is re-validated here.
        """
        try:
            authorize_web_action(name, slots, ctx)
        except WebActionDenied as exc:
            return {"type": "action", "result": {"ok": False, "error": str(exc)}}
        return HANDLERS[name](slots, ctx, self.services)

    # ---- public entry ----
    def route(self, message, session_id=None, author="aegis", owner=None,
              conversation_id=None, org_id=None, enforce_org=False):
        plan = self._route_path(message, session_id=session_id, author=author, owner=owner,
                                conversation_id=conversation_id, org_id=org_id,
                                enforce_org=enforce_org)
        # FRONTEND-BINDING CONTRACT (release block #1): every /api/intent response
        # carries the session the intent produced, created or bound (null when the
        # turn stayed pre-session, e.g. transient conversation). This is the only way
        # the frontend can bind EXPLICITLY — a newly created /scan session, or a
        # clarified turn on an existing one — instead of falling back to the
        # resolver's implicit "latest". Additive: the response shape is otherwise
        # unchanged; no session material is ever fabricated.

        if plan["type"] in ("clarify", "refuse"):
            if plan["session"] is not None:
                self.worker.submit(plan["session"], message=message, intent=plan["intent"],
                                   slots=plan["slots"], handler_text=plan["message"],
                                   force_hypothesis=True, author=author)
                return {"ok": True, "queued": True, "clarify": True,
                        "session_id": plan["session"].sid}
            return {"ok": True, "queued": False, "reply": self._transient_plan(plan),
                    "session_id": None}

        if plan["type"] == "transient":
            return {"ok": True, "queued": False, "reply": plan["response"],
                    "session_id": plan["session"].sid if plan["session"] is not None else None}

        if plan["type"] == "action":
            session = plan["session"]
            if session is None and plan["result"].get("sid"):
                session = self.registry.get(plan["result"]["sid"]) if self.registry else None
            if session is None:
                return {"ok": False, "reply": self.builder.build(
                    context=Context(), session=None, intent=plan["intent"],
                    slots=plan["slots"], handler_text="No session could be created for this "
                    "intent.", force_hypothesis=True),
                    "session_id": None}
            confirm = _confirm(plan["intent"], plan["result"])
            self.worker.submit(session, message=message, intent=plan["intent"],
                               slots=plan["slots"], handler_text=confirm,
                               finding_index=plan["slots"].get("finding_index"),
                               author=author)
            return {"ok": True, "queued": True, "session_id": session.sid}

        handler = plan["handler"]
        self.worker.submit(plan["session"], message=message, intent=plan["intent"],
                           slots=plan["slots"], grounding=handler.get("grounding", []),
                           recommendations=handler.get("recommendations", []),
                           artifacts=handler.get("artifacts", []),
                           handler_text=handler.get("handler_text"),
                           finding_index=plan["slots"].get("finding_index"),
                           force_hypothesis=handler.get("force_hypothesis", False),
                           author=author)
        return {"ok": True, "queued": True,
                "session_id": plan["session"].sid if plan["session"] is not None else None}

    def _transient_plan(self, plan):
        return self.builder.build(
            context=Context(), session=None, intent=plan["intent"], slots=plan["slots"],
            handler_text=plan["message"], force_hypothesis=True)

    # ---- resolved intent entry point (CI-1.2 bound-action routing) ----
    def route_resolved(self, intent_name, slots, message, session_id=None,
                       author="aegis", owner=None, org_id=None, enforce_org=False):
        """Execute a pre-resolved intent through the handler pipeline WITHOUT
        re-classifying the message.  Used by the /turn endpoint when
        resolve_explicit_bound_action() has already determined the intent.

        Skips: classification, greeting intercepts, discussion detection.
        Keeps: context resolution, intent validation, slot checks,
               handler invocation, worker submission."""
        ctx = None
        if self.resolver:
            try:
                ctx = self.resolver.resolve(session_id=session_id,
                                            registry=self.registry, owner=owner,
                                            org_id=org_id, enforce_org=enforce_org,
                                            allow_latest=bool(session_id))
            except Exception:
                ctx = Context()
        if ctx is None:
            ctx = Context()
        ctx.author = author or "aegis"
        ctx.owner = owner or "anonymous"
        ctx.org_id = getattr(ctx, "org_id", None) or org_id
        session = ctx.session if ctx else None
        scope_key = self._scope_key(owner, org_id, enforce_org)

        intent = registry.get_intent(intent_name)
        if intent is None:
            return {"ok": False, "reply": self.builder.build(
                context=Context(), session=None, intent=intent_name,
                slots=slots, handler_text=f"Unknown intent: {intent_name}",
                force_hypothesis=True)}

        missing = self._missing(intent, slots, ctx)
        if missing:
            if session is not None:
                msg = (f"To {intent_name} I need a {missing[0]}. "
                       f"For example: {_example(intent_name, missing[0])}.")
                self.worker.submit(session, message=message, intent=intent_name,
                                   slots=slots, handler_text=msg,
                                   force_hypothesis=True, author=author)
                return {"ok": True, "queued": True, "clarify": True}
            return {"ok": False, "reply": self.builder.build(
                context=Context(), session=None, intent=intent_name,
                slots=slots, handler_text=f"Need {missing[0]} to {intent_name}.",
                force_hypothesis=True)}

        if session is not None:
            self._pending.pop(
                self._pending_key(session.sid, intent_name, scope_key), None)
            self._pending.pop(
                self._pending_key("none", intent_name, scope_key), None)

        result = self._dispatch(intent_name, slots, ctx)

        if result["type"] == "action":
            action_result = result.get("result") or {}
            if session is None and action_result.get("sid"):
                session = self.registry.get(action_result["sid"]) if self.registry else None
            if session is None:
                return {"ok": False, "reply": self.builder.build(
                    context=Context(), session=None, intent=intent_name,
                    slots=slots, handler_text="No session for this action.",
                    force_hypothesis=True)}
            confirm = _confirm(intent_name, action_result)
            self.worker.submit(session, message=message, intent=intent_name,
                               slots=slots, handler_text=confirm,
                               finding_index=slots.get("finding_index"),
                               author=author)
            return {"ok": True, "queued": True}

        if session is None:
            handler_text = result.get("handler_text") or result.get("error")
            response = self.builder.build(
                context=ctx, session=None, message=message, intent=intent_name,
                slots=slots, handler_text=handler_text, force_hypothesis=True)
            return {"ok": True, "queued": False, "reply": response}

        if result.get("error"):
            result["handler_text"] = result["error"]
            result["force_hypothesis"] = True

        self.worker.submit(session, message=message, intent=intent_name,
                           slots=slots, grounding=result.get("grounding", []),
                           recommendations=result.get("recommendations", []),
                           artifacts=result.get("artifacts", []),
                           handler_text=result.get("handler_text"),
                           finding_index=slots.get("finding_index"),
                           force_hypothesis=result.get("force_hypothesis", False),
                           author=author)
        return {"ok": True, "queued": True}


def _example(name, slot):
    return {
        ("scan", "target"): "/scan http://127.0.0.1:8080",
    }.get((name, slot), "give me the value")


def _confirm(intent, result):
    if result.get("error"):
        return result["error"]
    if intent == "scan":
        if result.get("reused"):
            return (f"An assessment for {result['target']} is already running - "
                    f"continuing that session ({result['sid']}).")
        return f"Assessment started for {result['target']} ({result['sid']})."
    if intent == "report":
        return f"Report generated: {result.get('name')} (session {result.get('sid')})."
    if intent == "open":
        return (f"Session {result.get('sid')} for {result.get('target')}: "
                f"{result.get('state')}, {result.get('findings', 0)} findings.")
    if intent == "stop":
        return result.get("message", "Stop requested.")
    if intent == "prefs":
        return result.get("message", "Preferences updated.")
    if intent == "close":
        return result.get("message", "Thread closed.")
    return "Done."
