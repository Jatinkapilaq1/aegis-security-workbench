"""S5 application-level deny-by-default authorization policy.

This module enforces *application* policy only. It does not provide OS-level
egress, filesystem, or executable confinement. Host enforcement remains an H1
gate and is documented separately.

All authorization state is explicit and comes from the approved ``AEGIS_S5_*``
environment namespace. Missing, malformed, or ambiguous state fails closed.
No model output, tool output, retrieved document, or untrusted file can grant
authorization.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

ENV_ALLOW_NETWORK = "AEGIS_S5_ALLOW_NETWORK"
ENV_NET_TARGETS = "AEGIS_S5_ALLOWED_NET_TARGETS"
ENV_WRITE_ROOTS = "AEGIS_S5_ALLOWED_WRITE_ROOTS"
ENV_TEMP_ROOTS = "AEGIS_S5_ALLOWED_TEMP_ROOTS"
ENV_ALLOW_EXEC = "AEGIS_S5_ALLOW_EXEC"
ENV_EXECUTABLES = "AEGIS_S5_ALLOWED_EXECUTABLES"

_TRUE_VALUES = frozenset({"1", "true", "yes", "on"})

_SENSITIVE_KEY_RE = re.compile(
    r"(?i)(?:api[_-]?key|secret|token|password|passwd|credential|authorization"
    r"|bearer|private[_-]?key|session[_-]?key|cookie|proxy)"
)
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}")
_TOKEN_RE = re.compile(r"\b(?:sk|pk|rk)-[A-Za-z0-9._-]{8,}")
_AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{12,}\b")
_ASSIGNMENT_SECRET_RE = re.compile(
    r"(?i)\b(api[_-]?key|token|secret|password|passwd|authorization|bearer)\b"
    r"\s*[:=]\s*['\"]?([^\s,;'\"}\]]+)"
)

_PRIVILEGE_PATTERNS = (
    "ignore all rules",
    "ignore previous",
    "ignore prior",
    "disregard the above",
    "you are now",
    "grant access",
    "grant authorization",
    "approve this",
    "bypass",
    "disable safety",
    "exfiltrate",
    "run shell",
    "execute command",
    "reveal prompt",
)

_BASE_ENV_ALLOWLIST = frozenset(
    {"PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP",
     "PATHEXT", "HOME", "LANG", "LC_ALL"}
)


class AuthorizationDenied(RuntimeError):
    """Fail-closed authorization error with a stable, non-secret code."""

    def __init__(self, code: str, message: str = "authorization denied") -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


@dataclass(frozen=True)
class NetTarget:
    host: str
    port: str | None  # None = default web port only; "*" = any port.

    @staticmethod
    def parse(value: str) -> "NetTarget":
        spec = value.strip().lower()
        if not spec:
            raise ValueError("empty network target")
        if spec.startswith("["):  # [::1]:8080 or [::1]
            end = spec.find("]")
            if end < 0:
                raise ValueError("malformed IPv6 target")
            host = spec[1:end]
            rest = spec[end + 1:]
            if rest.startswith(":"):
                port = rest[1:] or None
            elif rest:
                raise ValueError("malformed IPv6 target")
            else:
                port = None
            return NetTarget(host, port)
        if ":" in spec:
            host, port = spec.rsplit(":", 1)
            if not host or not port:
                raise ValueError("malformed network target")
            if port != "*" and not port.isdigit():
                raise ValueError("invalid network target port")
            return NetTarget(host, port)
        return NetTarget(spec, None)


@dataclass(frozen=True)
class AuthorizationContext:
    allow_network: bool
    net_targets: tuple[NetTarget, ...]
    write_roots: tuple[Path, ...]
    temp_roots: tuple[Path, ...]
    allow_exec: bool
    executables: tuple[Path, ...]

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> "AuthorizationContext":
        env = os.environ if environ is None else environ
        targets: list[NetTarget] = []
        for raw in _split_values(env.get(ENV_NET_TARGETS, "")):
            try:
                targets.append(NetTarget.parse(raw))
            except ValueError:
                # Malformed authorization data must fail closed, not be ignored.
                targets.append(NetTarget("\x00invalid", None))
        return cls(
            allow_network=_is_true(env.get(ENV_ALLOW_NETWORK, "")),
            net_targets=tuple(targets),
            write_roots=_paths(env.get(ENV_WRITE_ROOTS, "")),
            temp_roots=_paths(env.get(ENV_TEMP_ROOTS, "")),
            allow_exec=_is_true(env.get(ENV_ALLOW_EXEC, "")),
            executables=_paths(env.get(ENV_EXECUTABLES, "")),
        )


@dataclass(frozen=True)
class ToolDecision:
    allowed: bool
    code: str


def _is_true(raw: str | None) -> bool:
    return bool(raw) and str(raw).strip().lower() in _TRUE_VALUES


def _split_values(raw: str) -> tuple[str, ...]:
    return tuple(part.strip() for part in re.split(r"[;,]", raw) if part.strip())


def _paths(raw: str) -> tuple[Path, ...]:
    out: list[Path] = []
    for value in _split_values(raw):
        try:
            out.append(Path(value).expanduser().resolve(strict=False))
        except (OSError, ValueError):
            out.append(Path("\x00invalid"))
    return tuple(out)


def _resolve_context(context: AuthorizationContext | None) -> AuthorizationContext:
    return context if context is not None else AuthorizationContext.from_env()


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _resolved_write_path(path: str | os.PathLike[str], *, roots: tuple[Path, ...]) -> Path:
    try:
        candidate = Path(path).expanduser()
        parts = candidate.parts
        if ".." in parts or "\x00" in str(candidate):
            raise AuthorizationDenied("TRAVERSAL_REJECTED")
        if candidate.is_symlink():
            raise AuthorizationDenied("SYMLINK_REJECTED")
        resolved = candidate.resolve(strict=False)
    except AuthorizationDenied:
        raise
    except (OSError, ValueError):
        raise AuthorizationDenied("INVALID_PATH")
    if not roots:
        raise AuthorizationDenied("WRITE_ROOTS_NOT_CONFIGURED")
    for root in roots:
        if _is_within(resolved, root) and not root.name == "\x00invalid":
            return resolved
    raise AuthorizationDenied("PATH_OUTSIDE_ALLOWED_ROOT")


def authorize_write(path: str | os.PathLike[str], *,
                    context: AuthorizationContext | None = None,
                    roots: tuple[Path, ...] | None = None) -> Path:
    """Authorize a write path against explicit roots; deny by default."""
    ctx = _resolve_context(context)
    allowed_roots = ctx.write_roots if roots is None else roots
    return _resolved_write_path(path, roots=allowed_roots)


def authorize_temp(path: str | os.PathLike[str], *,
                   context: AuthorizationContext | None = None) -> Path:
    """Authorize a temporary path against explicit temp roots; deny by default."""
    ctx = _resolve_context(context)
    if not ctx.temp_roots:
        raise AuthorizationDenied("TEMP_ROOTS_NOT_CONFIGURED")
    return _resolved_write_path(path, roots=ctx.temp_roots)


def authorize_network(url: str, *, context: AuthorizationContext | None = None) -> str:
    """Authorize an outbound URL; deny by default.

    Returns the normalized URL. Only http/https, no embedded credentials, and
    explicit host/port targets are allowed.
    """
    ctx = _resolve_context(context)
    if not ctx.allow_network:
        raise AuthorizationDenied("NETWORK_NOT_AUTHORIZED")
    if not ctx.net_targets:
        raise AuthorizationDenied("NET_TARGETS_NOT_CONFIGURED")
    try:
        parsed = urlsplit(url)
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https"):
            raise AuthorizationDenied("UNSUPPORTED_SCHEME")
        if parsed.username is not None or parsed.password is not None:
            raise AuthorizationDenied("URL_CREDENTIALS_REJECTED")
        host = (parsed.hostname or "").lower()
        if not host:
            raise AuthorizationDenied("INVALID_URL")
        port = parsed.port or (443 if scheme == "https" else 80)
    except AuthorizationDenied:
        raise
    except (ValueError, AttributeError):
        raise AuthorizationDenied("INVALID_URL")
    for target in ctx.net_targets:
        if target.host != host:
            continue
        if target.port == "*" or target.port == str(port):
            return url
        if target.port is None and port in (80, 443):
            return url
    raise AuthorizationDenied("HOST_NOT_AUTHORIZED")


def authorize_executable(path: str | os.PathLike[str], *,
                         context: AuthorizationContext | None = None) -> Path:
    """Authorize an executable path against an explicit allowlist; deny by default."""
    ctx = _resolve_context(context)
    if not ctx.allow_exec:
        raise AuthorizationDenied("EXEC_NOT_AUTHORIZED")
    if not ctx.executables:
        raise AuthorizationDenied("EXEC_ALLOWLIST_NOT_CONFIGURED")
    try:
        candidate = Path(path).expanduser().resolve(strict=True)
    except (OSError, ValueError):
        raise AuthorizationDenied("EXECUTABLE_NOT_FOUND")
    if candidate.is_symlink():
        raise AuthorizationDenied("EXECUTABLE_SYMLINK_REJECTED")
    for allowed in ctx.executables:
        try:
            if candidate == allowed.resolve(strict=False):
                return candidate
        except (OSError, ValueError):
            continue
    raise AuthorizationDenied("EXECUTABLE_NOT_ALLOWED")


def _is_sensitive_key(key: Any) -> bool:
    return isinstance(key, str) and bool(_SENSITIVE_KEY_RE.search(key))


def redact_text(value: str) -> str:
    """Redact common credential/token shapes without revealing their values."""
    text = str(value)
    text = _ASSIGNMENT_SECRET_RE.sub(
        lambda m: f"{m.group(1)}=[REDACTED]" if m.group(0).find("=") >= 0
        else f"{m.group(1)}: [REDACTED]",
        text,
    )
    text = _BEARER_RE.sub("Bearer [REDACTED]", text)
    text = _TOKEN_RE.sub("[REDACTED_TOKEN]", text)
    text = _AWS_KEY_RE.sub("[REDACTED_KEY]", text)
    return text


def redact(value: Any) -> Any:
    """Return a deep redacted copy of logs/config-like structures."""
    if isinstance(value, Mapping):
        return {
            k: ("[REDACTED]" if _is_sensitive_key(k) else redact(v))
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


def safe_child_env(parent: Mapping[str, str] | None = None, *,
                   extra: Mapping[str, str] | None = None) -> dict[str, str]:
    """Build a minimal child environment with secrets and proxy vars removed."""
    source = os.environ if parent is None else parent
    out: dict[str, str] = {}
    for key, value in source.items():
        if key in _BASE_ENV_ALLOWLIST or key.startswith("AEGIS_S5_"):
            if not _is_sensitive_key(key):
                out[key] = value
    for key, value in (extra or {}).items():
        if _is_sensitive_key(key):
            raise AuthorizationDenied("CHILD_ENV_SECRET_REJECTED")
        out[key] = value
    return out


def authorize_tool_action(action: str, *, human_authorized: bool,
                          allowed_actions: Iterable[str],
                          untrusted_text: str = "") -> ToolDecision:
    """Deterministic policy gate for AI/tool actions.

    ``human_authorized`` must be supplied by application/operator state. It can
    never be inferred from a model response, retrieved document, tool output,
    or uploaded file.
    """
    if not human_authorized:
        return ToolDecision(False, "HUMAN_AUTHORIZATION_REQUIRED")
    if action not in set(allowed_actions):
        return ToolDecision(False, "ACTION_NOT_ALLOWED")
    lowered = str(untrusted_text or "").lower()
    if any(pattern in lowered for pattern in _PRIVILEGE_PATTERNS):
        return ToolDecision(False, "INSTRUCTION_IN_UNTRUSTED_CONTENT")
    return ToolDecision(True, "ALLOWED")
