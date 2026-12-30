"""AI Response Contract builder (proposal §5.9, conversation contract §4).

Every ai.response conforms to the five-layer shape (observation -> evidence -> reasoning ->
conclusion -> recommendation) with real `refs`. Claims that cannot reference a real
finding/engine/artifact are labeled `hypothesis: true`. When the LLM is unreachable the
answer is deterministic, grounded in the same data, and marked `offline`. The builder never
emits a finding (golden rule) — it explains, reports, and recommends.
"""
import time
from collections import Counter

from config import settings
from aegis.reasoning.llm import LLM, FALLBACK_NOTICE
from aegis.conversation import memory
from aegis.observability import get_logger

_log = get_logger(__name__)

LAYER_LEVELS = ("observation", "evidence", "reasoning", "conclusion", "recommendation")

DOCTOR_SYSTEM = (
    "You are AEGIS, an AI security engineer who explains findings like a doctor: plain "
    "English first, then the technical detail, then the concrete next step. Answer only "
    "from the assessment evidence provided. NEVER invent findings, severities, or "
    "recommendations that are not in the provided context. If the provided context does "
    "not answer the question, say so plainly and, only if asked, give general guidance "
    "explicitly labeled as not from this scan."
)

GENERAL_SYSTEM = (
    "You are AEGIS, an AI security analyst. When no assessment is bound:\n"
    "- Answer security questions naturally and directly\n"
    "- Distinguish discussion from requests to execute tools\n"
    "- Never claim a target was scanned unless it actually was\n"
    "- Never invent findings or evidence\n"
    "- Explain concepts, compare approaches, and provide defensive guidance\n"
    "- Be concise: answer first, detail when useful\n"
    "- If the user explicitly asks AEGIS to assess a target, route that through the "
    "assessment workflow instead of pretending the scan occurred\n"
    "- If asked about your capabilities, explain what you can do conversationally; "
    "only show slash commands when explicitly requested"
)

# Interactive assistant reply budget: the SAME configured deployment value
# (settings.LLM_INTERACTIVE_MAX_TOKENS, default 256) caps BOTH interactive paths -
# pre-session/general conversation (_llm_answer_conversational) and bound-assessment
# grounded Q&A (_llm_answer). Long-form generation (reports, personas, compliance,
# attack paths, risk/remediation artifacts) keeps its own separate budgets and is
# NOT limited by this value.


class ResponseBuilder:
    def __init__(self, llm=None):
        self._llm = llm if llm is not None else LLM()

    # ---- public API ----
    def build(self, *, context, session=None, message="", intent=None, slots=None,
              grounding=None, recommendations=None, artifacts=None, handler_text=None,
              force_hypothesis=False):
        """Build an ai.response payload for one turn. `grounding` and `recommendations`
        are lists of {ref, text}; they come from real handler/engine data only."""
        grounding = grounding or []
        recommendations = recommendations or []
        artifacts = artifacts or []
        digest = memory.build_digest(session) if session else []

        grounded = (not force_hypothesis) and bool(session) and bool(digest or grounding or handler_text)
        offline = False

        if handler_text:
            text = handler_text
        else:
            assembled = memory.build_prompt_context(
                session, context, message=message or _intent_prompt(intent, slots))
            prompt = memory._render_prompt(assembled,
                                           message=message or _intent_prompt(intent, slots))
            text, offline = self._llm_answer(intent or "chat", context, prompt, session)

        layers = self._layers(context=context, session=session, digest=digest,
                              grounding=grounding, recommendations=recommendations,
                              artifacts=artifacts, offline=offline)
        if not grounded:
            layers = self._hypothesis_layers(context, layers, offline)

        return {
            "kind": "chat",
            "text": text,
            "ts": time.time(),
            "layers": layers,
            "artifacts": artifacts,
            "hypothesis": not grounded,
            "intent": intent or "chat",
            "offline": offline,
        }

    def greeting(self, message, thread=None):
        """Pre-session conversational Q&A.  Transient; never persisted to a scan session
        and never creates findings/risk/evidence state.  When `thread` (a lightweight
        pre-session conversation thread) is provided, the reply is grounded in the
        thread's rolling history via the shared memory machinery.  The real LLM answers
        naturally; on provider failure an honest notice is returned."""
        if thread is not None:
            prior = memory.last_raw_turns(thread)
        else:
            prior = []
        if thread is not None:
            thread._append({"kind": "user", "text": message or "", "ts": time.time()})
        summary = memory.rolling_summary(thread) if thread is not None else None
        prompt = memory._render_prompt({"stack": {}, "digest": [], "summary": summary,
                                        "turns": prior}, message=message)
        text, offline, meta = self._llm_answer_conversational(prompt, prior)
        if thread is not None:
            thread._append({"kind": "chat", "text": text, "ts": time.time()})
            memory.compact(thread)
        self._emit_turn_log("greeting", thread, text, offline, meta, len(prior))
        return {
            "kind": "chat",
            "text": text,
            "ts": time.time(),
            "layers": [{
                "level": "observation",
                "text": "No scan is bound to this conversation yet.",
                "refs": [],
            }],
            "artifacts": [],
            "hypothesis": True,
            "intent": "greeting",
            "offline": offline,
        }

    def _emit_turn_log(self, route, thread, text, offline, meta, history_turns):
        """Structured, safe turn-source observability for the conversational brain.
        Never logs keys, auth headers, full prompts, or secrets."""
        _log.info(
            "conversation.turn.completed",
            "pre-session conversational turn completed",
            {
                "route": route,
                "intent": "greeting",
                "conversation_id": getattr(thread, "sid", None) if thread is not None else None,
                "session_id": None,
                "model_called": meta.get("model_called"),
                "provider": settings.LLM_PROVIDER,
                "model": settings.LLM_MODEL,
                "response_source": meta.get("source"),
                "fallback_used": meta.get("fallback_used"),
                "history_turns": history_turns,
                "latency_ms": meta.get("latency_ms"),
                "provider_status": meta.get("provider_status"),
            },
        )

    # ---- internals ----
    def _llm_answer_conversational(self, prompt, history):
        """LLM call with GENERAL_SYSTEM for pre-session conversation.  Returns
        (text, offline, meta) where meta carries turn-source observability fields."""
        self._llm.last_response_source = "disabled"
        self._llm.last_provider_status = None
        if not self._llm.enabled:
            return (FALLBACK_NOTICE, True, {
                "source": "fallback", "model_called": False, "fallback_used": True,
                "provider_status": None, "latency_ms": None})
        started = time.time()
        try:
            reply = self._llm.chat(GENERAL_SYSTEM, prompt,
                                   max_tokens=settings.LLM_INTERACTIVE_MAX_TOKENS)
            latency_ms = int((time.time() - started) * 1000)
            ok = self._llm.last_response_source == "ok"
            if ok:
                return reply, False, {
                    "source": "llm", "model_called": True, "fallback_used": False,
                    "provider_status": self._llm.last_provider_status, "latency_ms": latency_ms}
            return FALLBACK_NOTICE, True, {
                "source": "fallback", "model_called": True, "fallback_used": True,
                "provider_status": self._llm.last_provider_status, "latency_ms": latency_ms}
        except Exception:
            latency_ms = int((time.time() - started) * 1000)
            return FALLBACK_NOTICE, True, {
                "source": "fallback", "model_called": True, "fallback_used": True,
                "provider_status": self._llm.last_provider_status, "latency_ms": latency_ms}

    def _llm_answer_general(self, prompt):
        """LLM call with GENERAL_SYSTEM (no history). Returns (text, offline)."""
        text, offline, _meta = self._llm_answer_conversational(prompt, [])
        return text, offline

    def _llm_answer(self, intent, context, prompt, session=None):
        system = DOCTOR_SYSTEM
        if context is not None and context.session_id:
            system += (f"\nCurrently discussing session {context.session_id}"
                       f" for {context.asset or 'this target'}.")
        if intent in ("report", "ceo", "compliance", "fix", "verify", "attack_path"):
            system += "\nThis answer describes work AEGIS just produced for the user."
        if not self._llm.enabled:
            return self._degraded_answer(intent, session), True
        try:
            reply = self._llm.chat(system, prompt, max_tokens=settings.LLM_INTERACTIVE_MAX_TOKENS)
            if self._llm.last_response_source == "ok":
                return reply, False
        except Exception:
            pass
        return self._degraded_answer(intent, session), True

    def _degraded_answer(self, intent, session):
        """Deterministic, state-aware degraded answer for a bound assessment when the
        interactive LLM is unreachable (contract §4: the AI never leaves the user bare).

        Reached only after an LLM failure. Grounds every claim in the session's real
        state (findings, remediation work-items, risk, target) and always leads with an
        honest offline marker. No phrase-to-reply banks, no fabricated findings/remediation
        state: an absent surface is reported as absent, and a state-changing action
        charade is never offered. Pre-session (session None) keeps the single honest
        FALLBACK_NOTICE so an unbound conversation never invents a scan."""
        marker = "(AI offline - deterministic fallback)"
        if session is None:
            return FALLBACK_NOTICE
        data = getattr(session, "data", None) or {}
        findings = data.get("findings") or []
        sev = Counter(f.get("severity", "info") for f in findings)
        posture = (", ".join(f"{v} {k}" for k, v in
                             sorted(sev.items(), key=lambda kv: kv[0])[::-1])
                   or "no findings recorded")
        target = getattr(session, "target", None) or "this assessment"
        sid = getattr(session, "sid", "") or ""
        remediation = data.get("remediation") or {}
        items = remediation.get("items") or []
        counts = Counter(it.get("status", "?") for it in items)

        out = (marker + f" Assessment {sid} on {target}: {len(findings)} finding(s) "
               f"({posture}).")
        names = ", ".join(f.get("name") for f in findings[:6] if f.get("name"))
        if names:
            out += " Findings: " + names + "."

        if intent in ("fix", "verify"):
            if items:
                statuses = [f"{counts[s]} {s}" for s in
                            ("open", "in_progress", "fixed", "verified")
                            if counts.get(s)]
                out += (f" Remediation board: {len(items)} work-item(s)"
                        + (f" ({', '.join(statuses)})." if statuses else " no status changes yet."))
                if intent == "verify":
                    verified = counts.get("verified", 0)
                    out += f" Verified {verified}/{len(items)} by a real re-scan."
                    if verified < len(items):
                        out += " The rest have not been re-scan-verified."
                else:
                    pending = counts.get("open", 0) + counts.get("in_progress", 0)
                    out += f" {pending} work-item(s) not yet fixed."
            else:
                out += (f" No remediation board exists yet - this assessment has produced "
                        f"no {'fix' if intent == 'fix' else 'verification'} state.")
        elif intent == "attack_path":
            out += " A deterministic attack map is available in the Investigation view."
        else:
            risk = data.get("risk")
            if isinstance(risk, (int, float)) and risk > 0:
                out += f" Aggregate risk {risk}."
        return out

    def _layers(self, *, context, session, digest, grounding, recommendations, artifacts, offline):
        sid = session.sid if session else None
        sev = Counter(f.get("severity", "info") for f in
                      (session.data.get("findings") or []) if session) if session else Counter()
        posture = ", ".join(f"{v} {k}" for k, v in sorted(sev.items(), key=lambda kv: kv[0])[::-1]) or "no findings"

        obs_refs = []
        if sid:
            obs_refs.append(f"session:{sid}")
        if context and context.asset:
            obs_refs.append(f"asset:{context.asset}")

        evidence_refs = [g["ref"] for g in grounding]
        if evidence_refs:
            all_refs = evidence_refs
        elif obs_refs:
            all_refs = obs_refs
        else:
            all_refs = [f"session:{sid}"] if sid else []

        observation = {
            "level": "observation",
            "text": (f"Discussing {getattr(context, 'asset', None) or 'this target'}"
                     + (f" (session {sid})" if sid else "") + "."),
            "refs": obs_refs,
        }
        evidence = {
            "level": "evidence",
            "text": "\n".join(g["text"] for g in grounding) if grounding
                    else ("Assessment evidence attached: " + "; ".join(digest[:3]) if digest
                          else "No engine evidence is attached to this turn."),
            "refs": evidence_refs,
        }
        reasoning = {
            "level": "reasoning",
            "text": ("Reasoning is confined to the assessment evidence referenced here; "
                     "it does not invent findings."),
            "refs": all_refs,
        }
        conclusion = {
            "level": "conclusion",
            "text": f"The current posture for this target: {posture}.",
            "refs": [f"session:{sid}"] if sid else [],
        }
        recommendation = {
            "level": "recommendation",
            "text": "\n".join(r["text"] for r in recommendations) if recommendations
                    else ("The report and fix playbook in this session give the ordered "
                          "next steps."),
            "refs": [r["ref"] for r in recommendations] or ([f"session:{sid}"] if sid else []),
        }
        return [observation, evidence, reasoning, conclusion, recommendation]

    def _hypothesis_layers(self, context, layers, offline):
        """Relabel when the answer cannot be grounded: hypothesis is surfaced honestly."""
        return [
            {
                "level": "observation",
                "text": (layers[0]["text"] if layers else "No scan is bound.") +
                        " This answer is hypothesis - general guidance, not from your scan.",
                "refs": [],
            },
            {
                "level": "evidence",
                "text": "No engine evidence backs this answer.",
                "refs": [],
            },
            {
                "level": "reasoning",
                "text": "General knowledge only; no session evidence was available.",
                "refs": [],
            },
            {
                "level": "conclusion",
                "text": "Treat this as educational, not as an assessment result.",
                "refs": [],
            },
            {
                "level": "recommendation",
                "text": "Run or resume a scan to get answers grounded in your actual target.",
                "refs": [],
            },
        ]


def _intent_prompt(intent, slots):
    slots = slots or {}
    if intent:
        extras = ", ".join(f"{k}={v}" for k, v in slots.items())
        return f"(recognized intent: {intent}" + (f"; {extras}" if extras else "") + ")"
    return ""
