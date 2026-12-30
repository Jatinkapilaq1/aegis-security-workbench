"""Explicit child-process environment construction (Phase 2E W1 / finding F1).

Why this module exists
----------------------
Phase 2B observed ``"llm":"openai"`` in a run that had no scratch ``.env``. The
server had inherited the operator's shell environment, so an ambient
``AEGIS_LLM_PROVIDER`` / provider key / proxy variable reached the child. The
corrected authorization requires a *constructed* environment: the child is
started with an explicitly cleared and populated environment block, never with
the caller's ambient block.

Mechanism
---------
On Windows the equivalent of ``ProcessStartInfo.Environment.Clear()`` plus an
explicit allowlist is ``subprocess`` launched with ``env=<full mapping>`` and
``shell=False``: CPython serialises exactly that mapping into the child's
environment block and does not merge ``os.environ``. :func:`popen_kwargs`
returns that contract, and :func:`build_server_env` / :func:`build_engine_env`
build the mappings. The caller must never pass ``env=None`` for an AEGIS child.

Rules enforced here
-------------------
* Only named OS variables are inherited (``PATH``, ``SystemRoot``, temp dirs,
  locale/timezone, COMSPEC).
* Only named ``AEGIS_*`` variables may be supplied as overrides, and only for
  the server env builder.
* Engine child envs are constructed from the OS allowlist plus explicitly
  supplied safe extras/proxy vars; they never carry AEGIS_* or provider vars.
* Proxy variables, provider variables, credential-looking names, and
  ``PYTHONPATH``/``PYTHONHOME`` are refused everywhere, including extras.
* Every ``AEGIS_*`` key in a server env must be in
  :data:`SERVER_ENV_ALLOWLIST`.

This module performs no I/O except reading ``os.environ`` when no parent
mapping is supplied. It never launches a process.
"""
from __future__ import annotations

import os
from collections.abc import Mapping

__all__ = [
    "LaunchEnvError",
    "OS_ENV_ALLOWLIST",
    "ENGINE_OS_ENV_ALLOWLIST",
    "SERVER_ENV_ALLOWLIST",
    "ENGINE_EXTRA_ALLOWLIST",
    "PROXY_ENV_KEYS",
    "build_server_env",
    "build_engine_env",
    "validate_child_env",
    "validate_engine_env",
    "assert_no_ambient_leak",
    "redact_env",
    "popen_kwargs",
]


class LaunchEnvError(RuntimeError):
    """Raised when a child environment cannot be constructed safely."""


OS_ENV_ALLOWLIST = (
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "TEMP",
    "TMP",
    "HOME",
    "USERPROFILE",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
    "OS",
    "LANG",
    "LC_ALL",
    "TZ",
)

# Engine children never receive HOME or USERPROFILE. They are retained in the
# server-only OS set above for the explicitly documented server launch contract;
# no production engine code reads either variable (see the compatibility check
# evidence). This is the allowlist used by build_engine_env/validate_engine_env.
ENGINE_OS_ENV_ALLOWLIST = tuple(
    key for key in OS_ENV_ALLOWLIST if key not in ("HOME", "USERPROFILE"))

SERVER_ENV_ALLOWLIST = frozenset({
    "AEGIS_DATA_DIR",
    "AEGIS_LLM_PROVIDER",
    "AEGIS_LLM_BASE_URL",
    "AEGIS_LLM_MODEL",
})

# Safe engine-specific extras that existing engine launches pass explicitly.
ENGINE_EXTRA_ALLOWLIST = frozenset({
    "NUCLEI_CONFIG_DIR",
    "NUCLEI_CACHE_DIR",
    "NUCLEI_TEMPLATES",
})

# Proxy vars may be set only by an explicit AEGIS TargetProxyGuard, never from
# the ambient parent environment.
PROXY_ENV_KEYS = frozenset({
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
    "http_proxy", "https_proxy", "all_proxy", "no_proxy",
})

FORBIDDEN_EXACT = frozenset({
    "PYTHONPATH", "PYTHONHOME",
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
    "http_proxy", "https_proxy", "all_proxy", "no_proxy",
})

PROVIDER_PREFIXES = (
    "OPENAI_",
    "ANTHROPIC_",
    "AZURE_OPENAI_",
)

SECRET_MARKERS = (
    "API_KEY", "APIKEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD",
    "CREDENTIAL", "PRIVATE_KEY", "ACCESS_KEY",
)


def _is_secret_name(name: str) -> bool:
    upper = name.upper()
    return any(marker in upper for marker in SECRET_MARKERS)


def _check_key(name: str) -> None:
    """Reject a key that must never reach a child, regardless of allowlists."""
    if not name:
        raise LaunchEnvError("empty environment variable name")
    upper = name.upper()
    if name in FORBIDDEN_EXACT or upper in FORBIDDEN_EXACT:
        raise LaunchEnvError(f"environment variable {name!r} is refused by launch policy")
    for prefix in PROVIDER_PREFIXES:
        if upper.startswith(prefix):
            raise LaunchEnvError(
                f"environment variable {name!r} matches provider prefix {prefix!r}; "
                "provider configuration belongs to the AEGIS allowlist")
    if _is_secret_name(name):
        raise LaunchEnvError(
            f"environment variable {name!r} looks like credential material and is refused")


def build_server_env(*, parent: Mapping[str, str] | None = None,
                     overrides: Mapping[str, str] | None = None) -> dict[str, str]:
    """Construct the environment block for an AEGIS server child.

    ``parent`` defaults to a snapshot of ``os.environ`` and is used only as the
    source of the named OS variables. No other parent variable is inherited.
    ``overrides`` may set only names in :data:`SERVER_ENV_ALLOWLIST`.
    """
    if parent is None:
        parent = dict(os.environ)
    env: dict[str, str] = {}
    for key in OS_ENV_ALLOWLIST:
        value = parent.get(key)
        if value is not None:
            env[key] = str(value)

    for key, value in (overrides or {}).items():
        if key not in SERVER_ENV_ALLOWLIST:
            raise LaunchEnvError(
                f"{key!r} is not in the AEGIS server environment allowlist; "
                f"allowed: {sorted(SERVER_ENV_ALLOWLIST)}")
        _check_key(key)
        env[key] = str(value)

    validate_child_env(env)
    return env


def build_engine_env(*, parent: Mapping[str, str] | None = None,
                     extra: Mapping[str, str] | None = None,
                     proxy: Mapping[str, str] | None = None) -> dict[str, str]:
    """Construct the environment block for an AEGIS engine child.

    This is the single construction mechanism for engine subprocess environments.
    It starts from an empty mapping, copies only the engine OS allowlist from
    ``parent`` (default: ``os.environ``), then applies explicit safe extras and
    explicit proxy vars supplied by AEGIS's TargetProxyGuard. HOME and
    USERPROFILE are deliberately excluded.

    No ambient provider key, proxy, PYTHONPATH/PYTHONHOME, AEGIS_* variable, or
    home-directory variable is inherited. ``env=None`` at the spawn boundary is
    never acceptable; callers must pass the result of this builder.
    """
    if parent is None:
        parent = dict(os.environ)
    env: dict[str, str] = {}
    for key in ENGINE_OS_ENV_ALLOWLIST:
        value = parent.get(key)
        if value is not None:
            env[key] = str(value)

    for key, value in (extra or {}).items():
        key = str(key)
        upper = key.upper()
        if key in PROXY_ENV_KEYS or upper in PROXY_ENV_KEYS:
            raise LaunchEnvError(
                f"proxy variable {key!r} may only be supplied via the explicit proxy parameter")
        if upper == "PYTHONPATH" or upper == "PYTHONHOME":
            raise LaunchEnvError(f"environment variable {key!r} is refused by launch policy")
        for prefix in PROVIDER_PREFIXES:
            if upper.startswith(prefix):
                raise LaunchEnvError(
                    f"environment variable {key!r} matches provider prefix {prefix!r}")
        if _is_secret_name(key):
            raise LaunchEnvError(
                f"environment variable {key!r} looks like credential material and is refused")
        if upper.startswith("AEGIS_"):
            raise LaunchEnvError(
                f"AEGIS_* variable {key!r} is not permitted in an engine child environment")
        if key not in ENGINE_EXTRA_ALLOWLIST:
            raise LaunchEnvError(
                f"{key!r} is not in the engine environment extra allowlist; "
                f"allowed: {sorted(ENGINE_EXTRA_ALLOWLIST)}")
        env[key] = str(value)

    for key, value in (proxy or {}).items():
        key = str(key)
        if key not in PROXY_ENV_KEYS:
            raise LaunchEnvError(
                f"proxy parameter may only contain proxy variables, got {key!r}")
        env[key] = str(value)

    validate_engine_env(env)
    return env


def validate_child_env(env: Mapping[str, str]) -> None:
    """Fail closed if a constructed server environment contains a forbidden key."""
    if env is None:
        raise LaunchEnvError("server child environment is missing (env=None would inherit the parent)")
    for name, value in env.items():
        _check_key(name)
        if not isinstance(value, str):
            raise LaunchEnvError(f"environment value for {name!r} is not a string")
        if name.startswith("AEGIS_") and name not in SERVER_ENV_ALLOWLIST:
            raise LaunchEnvError(
                f"{name!r} is not in the AEGIS server environment allowlist")
        if name not in OS_ENV_ALLOWLIST and name not in SERVER_ENV_ALLOWLIST:
            raise LaunchEnvError(
                f"{name!r} is neither an allowed OS variable nor an allowed AEGIS variable")


def validate_engine_env(env: Mapping[str, str]) -> None:
    """Fail closed if an engine child environment is missing or unsafe."""
    if env is None:
        raise LaunchEnvError("engine child environment is missing (env=None would inherit the parent)")
    if not isinstance(env, Mapping):
        raise LaunchEnvError(f"engine child environment must be a mapping, got {type(env).__name__}")
    for name, value in env.items():
        if not isinstance(name, str) or not isinstance(value, str):
            raise LaunchEnvError("engine child environment keys and values must be strings")
        upper = name.upper()
        if upper.startswith("AEGIS_"):
            raise LaunchEnvError(f"AEGIS_* variable {name!r} is not permitted in an engine child environment")
        for prefix in PROVIDER_PREFIXES:
            if upper.startswith(prefix):
                raise LaunchEnvError(f"provider variable leaked into engine child env: {name}")
        if upper in ("PYTHONPATH", "PYTHONHOME"):
            raise LaunchEnvError(f"environment variable {name!r} is refused by launch policy")
        if upper in ("HOME", "USERPROFILE"):
            raise LaunchEnvError(
                f"{name!r} is excluded from engine child environments by W1 policy")
        if _is_secret_name(name):
            raise LaunchEnvError(f"environment variable {name!r} looks like credential material and is refused")
        if name in PROXY_ENV_KEYS:
            continue  # explicit proxy only; builder controls source
        if name in ENGINE_OS_ENV_ALLOWLIST or name in ENGINE_EXTRA_ALLOWLIST:
            continue
        raise LaunchEnvError(
            f"{name!r} is not allowed in an engine child environment")


def assert_no_ambient_leak(env: Mapping[str, str]) -> None:
    """Assert the acceptance conditions for F1 against an effective environment."""
    for name in env:
        upper = name.upper()
        if upper.startswith(("OPENAI_", "ANTHROPIC_", "AZURE_OPENAI_")):
            raise LaunchEnvError(f"provider variable leaked into child: {name}")
        if name in FORBIDDEN_EXACT or upper in FORBIDDEN_EXACT:
            raise LaunchEnvError(f"proxy/python variable leaked into child: {name}")
        if name.upper().startswith("AEGIS_") and name not in SERVER_ENV_ALLOWLIST:
            raise LaunchEnvError(f"unexpected AEGIS variable in child: {name}")
        _check_key(name)


def redact_env(env: Mapping[str, str]) -> dict[str, str]:
    """Return a copy safe to persist as evidence (secret-looking values masked)."""
    redacted: dict[str, str] = {}
    for name, value in env.items():
        redacted[name] = "***REDACTED***" if _is_secret_name(name) else value
    return redacted


def popen_kwargs(env: Mapping[str, str]) -> dict[str, object]:
    """The launch contract: full explicit env, no shell, no executable override."""
    validate_child_env(env)
    return {"env": dict(env), "shell": False}
