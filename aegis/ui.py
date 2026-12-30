import sys
import time

from aegis.observability.trace import get_session_id

GREEN = "\033[92m"
CYAN = "\033[96m"
YELLOW = "\033[93m"
RED = "\033[91m"
MAGENTA = "\033[95m"
BOLD = "\033[1m"
DIM = "\033[2m"
RESET = "\033[0m"

USE_COLOR = sys.stdout.isatty()

KIND_MAP = {"info": "info", "header": "header", "ok": "ok", "warn": "warn",
            "fail": "fail", "promo": "promo", "spin": "info"}

# Session-scoped web driver hooks keyed by sid.
# Each session gets its own {emit, ask, data} triple so concurrent sessions
# never send findings/prompts/data into each other. Resolution always uses
# get_session_id() — no fallback to another session's hooks.
_hooks: dict[str, dict] = {}


def attach(sid, emit, ask, data=None, read=None):
    """Register web driver hooks for a specific session."""
    _hooks[sid] = {"emit": emit, "ask": ask, "data": data, "read": read}


def detach(sid):
    """Remove web driver hooks for a specific session.

    One session finishing must not detach another — only the exact sid is removed.
    """
    _hooks.pop(sid, None)


def _resolve():
    """Resolve hooks for the current session via get_session_id().

    Returns the hooks dict for the current session, or None if no session is
    attached. Never falls back to another session's hooks.
    """
    sid = get_session_id()
    if sid:
        return _hooks.get(sid)
    return None


def is_web_attached():
    """True when the current session's web driver has hooked the UI layer."""
    return _resolve() is not None


def _emit(kind, text):
    hooks = _resolve()
    if hooks and hooks.get("emit"):
        try:
            hooks["emit"](kind, text)
        except Exception:
            hooks["emit"] = None


def emit_data(kind, payload):
    hooks = _resolve()
    if hooks and hooks.get("data"):
        try:
            hooks["data"](kind, payload)
        except Exception:
            hooks["data"] = None


def session_data(kind):
    """Read back one of the current session's data bags, or ``{}``.

    The reader counterpart to :func:`emit_data`. A producer that has to reason
    about what a session already holds - rather than only append to it - must not
    reach past this layer into the session registry, so it reads through the same
    per-session hook its writes go through and the two cannot diverge.

    Returns ``{}`` when no UI session is attached, when the session predates this
    reader, or when the bag holds no mapping for ``kind``. A reader failure is
    never raised into the producer: an unreadable bag must look empty rather than
    abort a capability run.
    """
    hooks = _resolve()
    if not (hooks and hooks.get("read")):
        return {}
    try:
        value = hooks["read"](kind)
    except Exception:
        return {}
    return value if isinstance(value, dict) else {}


def c(text, color, bold=False):
    if not USE_COLOR:
        return text
    prefix = BOLD if bold else ""
    return f"{prefix}{color}{text}{RESET}"


def banner():
    text = r"""
   _____ _____ _____ _____ _____
  /  ___| ____/  ___|_   _|_   _|
  | |   |  _| \ `--.  | |   | |
  | |___| |___ `--. \ | |   | |
  \____|_____|\____/  |_|   |_|
  An AI Security Agent that explains like a doctor
    """
    print(c(text, CYAN, bold=True))
    # Web UI: the ASCII banner is CLI-only. The workspace frontend has its own
    # branded welcome screen (dashboard.js). Emitting the ASCII art into the
    # event stream caused it to render as a raw notice in the conversation.
    hooks = _resolve()
    if not hooks or not hooks.get("emit"):
        _emit("banner", text.strip())


def header(text):
    print()
    print(c(f"=== {text} ===", CYAN, bold=True))
    _emit("header", text)


def info(text):
    print(c(f"[i] {text}", DIM))
    _emit("info", text)


def ok(text):
    print(c(f"[+] {text}", GREEN))
    _emit("ok", text)


def warn(text):
    print(c(f"[!] {text}", YELLOW))
    _emit("warn", text)


def fail(text):
    print(c(f"[x] {text}", RED))
    _emit("fail", text)


def promo(text):
    print(c(f"[PROMO] {text}", MAGENTA))
    _emit("promo", text)


def ask(prompt, default=None, prompt_type=None):
    hooks = _resolve()
    if hooks and hooks.get("ask"):
        return hooks["ask"](prompt, default, prompt_type)
    suffix = f" [{default}]" if default else ""
    answer = input(c(f"\n{prompt}{suffix} > ", YELLOW)).strip()
    if not answer and default:
        return default
    return answer


def confirm(prompt, default=True):
    hooks = _resolve()
    if hooks and hooks.get("ask"):
        answer = hooks["ask"](prompt, "y" if default else "n")
        return answer.strip().lower() in ("y", "yes", "true", "1")
    hint = "Y/n" if default else "y/N"
    answer = input(c(f"\n{prompt} ({hint}) > ", YELLOW)).strip().lower()
    if not answer:
        return default
    return answer.startswith("y")


def pause():
    hooks = _resolve()
    if hooks and hooks.get("ask"):
        hooks["ask"]("Press Enter to continue", "")
        return
    input(c("\nPress Enter to continue...", DIM))


def spin(text):
    print(c(f"[~] {text}", CYAN))
    _emit("info", text)
