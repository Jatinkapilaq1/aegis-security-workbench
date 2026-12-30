import threading

import requests

from config import settings
from aegis import ui
from aegis import secrets as secrets_store
from aegis.observability import get_logger
from aegis.observability.trace import get_session_id
from aegis.security.runtime_policy import AuthorizationDenied, authorize_network, redact_text

_log = get_logger(__name__)

_fallback_notified_sessions = set()
_fallback_notice_lock = threading.Lock()
_NON_SESSION_KEY = "__unbound__"

# Honest emergency fallback answered when the AI provider is unreachable or returns
# nothing usable.  This is the ONLY deterministic conversational text the offline
# engine produces - a single concise notice, never a canned reply bank.  It never
# fabricates findings, remediation, or assessment results.
FALLBACK_NOTICE = (
    "AI reasoning is temporarily unavailable. I can still run deterministic security "
    "operations, but conversational reasoning is limited right now."
)


def _scrub_outbound(text):
    """Pre-egress secret scrubbing (S7-E07 / F-C5-04): strip credential patterns and
    any active registered secret values before an outbound LLM request."""
    scrubbed = redact_text(str(text or ""))
    candidates = []
    try:
        k = secrets_store.llm_key()
        if k:
            candidates.append(k)
    except Exception:
        pass
    try:
        candidates.extend(secrets_store.api_keys() or ())
    except Exception:
        pass
    for secret_val in candidates:
        if secret_val and len(secret_val) >= 6 and secret_val in scrubbed:
            scrubbed = scrubbed.replace(secret_val, "[REDACTED_SECRET]")
    return scrubbed


def _should_emit_fallback_notice():
    """Return True (and mark) exactly once per session so the user-visible fallback
    notice appears at most once per session, while never suppressing it across
    distinct sessions (including concurrent ones).  Uses the existing observability
    ContextVar for session identity; no new context system."""
    sid = get_session_id()
    key = sid or _NON_SESSION_KEY
    with _fallback_notice_lock:
        if key in _fallback_notified_sessions:
            return False
        _fallback_notified_sessions.add(key)
        return True


def _extract_content(data):
    """Safely extract assistant text from an OpenAI-compatible chat completion.

    Raises KeyError/IndexError/TypeError/ValueError on any malformed payload so
    the caller can fall back to MockReasoner.  Never logs API keys.
    """
    choices = data["choices"]
    message = choices[0]["message"]
    content = message["content"]
    if not isinstance(content, str) or not content.strip():
        raise ValueError("empty or non-string content")
    return content.strip()


class LLM:
    def __init__(self):
        self.enabled = self._probe()
        # Per-call outcome for observability (safe, non-secret): which response path
        # was taken and the provider HTTP status when one was observed.
        self.last_response_source = "ok"      # "ok" | "error" | "malformed" | "disabled"
        self.last_provider_status = None      # int | None
        if not self.enabled:
            _log.info("llm.offline",
                      f"No reachable LLM ({settings.LLM_PROVIDER} @ {settings.LLM_BASE_URL})"
                      " - running in OFFLINE MOCK MODE.")

    def _probe(self):
        if settings.LLM_PROVIDER == "ollama":
            return _server_reachable(settings.LLM_BASE_URL, settings.LLM_MODEL)
        return bool(secrets_store.llm_key())

    def chat(self, system, user, max_tokens=1200):
        if not self.enabled:
            self.last_response_source = "disabled"
            self.last_provider_status = None
            return MockReasoner().respond(system, user)
        url = f"{settings.LLM_BASE_URL}/chat/completions"
        try:
            authorize_network(url)
        except AuthorizationDenied as exc:
            self.last_response_source = "blocked"
            self.last_provider_status = None
            _log.warning("llm.egress_denied", "llm egress denied by policy",
                         {"provider": settings.LLM_PROVIDER, "model": settings.LLM_MODEL,
                          "reason": str(exc)})
            if _should_emit_fallback_notice():
                ui.warn("AI reasoning is unavailable under current network policy - using deterministic fallback.")
            return MockReasoner().respond(system, user)
        headers = {}
        key = secrets_store.llm_key()
        if key:
            headers["Authorization"] = f"Bearer {key}"
        session = requests.Session()
        session.trust_env = False
        safe_system = _scrub_outbound(system)
        safe_user = _scrub_outbound(user)
        try:
            resp = session.post(
                url,
                headers=headers,
                json={
                    "model": settings.LLM_MODEL,
                    "temperature": settings.LLM_TEMPERATURE,
                    "max_tokens": max_tokens,
                    "messages": [
                        {"role": "system", "content": safe_system},
                        {"role": "user", "content": safe_user},
                    ],
                },
                timeout=120,
            )
            resp.raise_for_status()
            self.last_response_source = "ok"
            self.last_provider_status = resp.status_code
            return _extract_content(resp.json())
        except requests.RequestException as exc:
            self.last_response_source = "error"
            self.last_provider_status = getattr(
                getattr(exc, 'response', None), 'status_code', None)
            if _should_emit_fallback_notice():
                ui.warn("AI reasoning is temporarily unavailable - using deterministic "
                        "fallback.")
            _log.warning("llm.failed", "llm failed",
                         {"provider": settings.LLM_PROVIDER, "model": settings.LLM_MODEL,
                          "error_class": type(exc).__name__,
                          "status": self.last_provider_status})
            return MockReasoner().respond(system, user)
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            self.last_response_source = "malformed"
            self.last_provider_status = None
            if _should_emit_fallback_notice():
                ui.warn("AI reasoning is temporarily unavailable - using deterministic "
                        "fallback.")
            _log.warning("llm.malformed", "llm returned malformed payload",
                         {"provider": settings.LLM_PROVIDER, "model": settings.LLM_MODEL})
            return MockReasoner().respond(system, user)
        finally:
            session.close()


def _server_reachable(base_url, model):
    """S8/S7-B02: probe the configured provider only after application authorization.

    This is an application-level guard, not OS-level confinement. Denied probes are
    logged and return False without performing any network I/O. Ambient proxy
    environment variables are ignored by the probe session.
    """
    url = f"{base_url}/models"
    try:
        authorize_network(url)
    except AuthorizationDenied as exc:
        _log.warning("llm.probe_denied", "llm probe denied by policy",
                     {"reason": str(exc)})
        return False
    session = requests.Session()
    session.trust_env = False
    try:
        resp = session.get(url, timeout=8)
        if resp.status_code != 200:
            return False
        names = [m.get("id", "") for m in resp.json().get("data", [])]
        if not names:
            return False
        if model not in names and not any(model.split(":")[0] in n for n in names):
            ui.warn(f"Model '{model}' not found in Ollama - available: {', '.join(names[:5])}")
        return True
    except (requests.RequestException, ValueError, AttributeError, TypeError):
        return False
    finally:
        session.close()


class MockReasoner:
    """Deterministic emergency fallback for LLM.chat() when the provider is unreachable.

    The conversational brain is the real LLM; this exists ONLY as a last-resort when
    no provider responds.  It returns a single honest, provider-unavailable notice and
    never fabricates findings, remediation, evidence, or assessment results - for both
    bound and unbound turns.  Bound-session grounded fallback text (built from real
    digest data) lives in ResponseBuilder._degraded_answer, not here.
    """

    def respond(self, system, user):
        return FALLBACK_NOTICE
