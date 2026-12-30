"""AEGIS server entry point.

PR-SEC-08 (D-01/D-02): host, port and worker count are env-driven via
config.settings. Production refuses to boot with WORKERS > 1 (D-01).

LAUNCH-08: `python web.py --check` runs a diagnostic without starting the server.
`python web.py --check-tenancy` runs the read-only tenancy preflight and exits
non-zero on any problem; production startup enforces the same preflight.
Mission 6: `python web.py --check-security` prints key-protection, audit-anchor,
backup-format and retention posture without exposing key material.
"""
import sys
import os
import inspect
import threading
import typing
import urllib.request
import urllib.error

# Compatibility guard for early Python 3.14 alpha builds whose stdlib lacks
# final 3.14 kwargs expected by Pydantic / AnyIO; no-op on other interpreters.
_orig_eval_type = getattr(typing, "_eval_type", None)
if _orig_eval_type is not None and "prefer_fwd_module" not in inspect.signature(_orig_eval_type).parameters:
    def _compat_eval_type(*args, **kwargs):
        kwargs.pop("prefer_fwd_module", None)
        return _orig_eval_type(*args, **kwargs)
    typing._eval_type = _compat_eval_type

_orig_thread_init = threading.Thread.__init__
if "context" not in inspect.signature(_orig_thread_init).parameters:
    def _compat_thread_init(self, *args, **kwargs):
        kwargs.pop("context", None)
        return _orig_thread_init(self, *args, **kwargs)
    threading.Thread.__init__ = _compat_thread_init

import uvicorn

from config import settings
from aegis import secrets as secrets_store
from aegis.security.deployment import validate_deployment
from aegis.security import crypto
from aegis.observability import audit as audit_mod
from aegis.storage.backup import retention_policy, BACKUP_FORMAT_VERSION
from aegis.tenancy import preflight as tenancy_preflight


def _check_env():
    """Validate the Python environment and required packages."""
    issues = []
    required = [
        ("fastapi", "fastapi"),
        ("uvicorn", "uvicorn"),
        ("pydantic", "pydantic"),
        ("starlette", "starlette"),
        ("httpx", "httpx"),
        ("requests", "requests"),
        ("yaml", "PyYAML"),
        ("dotenv", "python-dotenv"),
    ]
    for module, package in required:
        try:
            __import__(module)
        except ImportError:
            issues.append(f"missing package: {package} (pip install {package})")
    return issues


def _check_llm():
    """Check LLM reachability and report clear instructions."""
    provider = settings.LLM_PROVIDER
    base_url = settings.LLM_BASE_URL
    model = settings.LLM_MODEL

    if provider == "ollama":
        try:
            req = urllib.request.Request(f"{base_url}/models")
            resp = urllib.request.urlopen(req, timeout=5)
            data = resp.read().decode()
            if resp.status == 200 and '"data"' in data:
                import json
                models = json.loads(data).get("data", [])
                names = [m.get("id", "") for m in models]
                if model in names or any(model.split(":")[0] in n for n in names):
                    return True, f"Ollama reachable, model '{model}' found"
                else:
                    avail = ", ".join(names[:5]) if names else "(none)"
                    return False, (
                        f"Ollama reachable but model '{model}' not found. "
                        f"Available: {avail}\n"
                        f"  Fix: ollama pull {model}"
                    )
            return False, f"Ollama responded but status was {resp.status}"
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            return False, (
                f"Ollama not reachable at {base_url}\n"
                f"  Fix: Start Ollama with 'ollama serve' or install from https://ollama.com\n"
                f"  Then: ollama pull {model}\n"
                f"  Error: {exc}"
            )
    else:
        from aegis.secrets import llm_key
        key = llm_key()
        if not key:
            return False, (
                f"Provider '{provider}' requires an API key but none is configured\n"
                f"  Fix: Set AEGIS_LLM_API_KEY in .env or environment\n"
                f"  Get a key from your provider's dashboard"
            )
        return True, f"Provider '{provider}' configured with API key"


def _check_storage():
    """Check that the data directory is writable."""
    try:
        test_file = settings.DATA_DIR / ".write_test"
        test_file.write_text("ok", encoding="utf-8")
        test_file.unlink()
        return True, f"Storage writable at {settings.DATA_DIR}"
    except Exception as exc:
        return False, f"Storage not writable at {settings.DATA_DIR}: {exc}"


def _check_deployment():
    """Check deployment configuration warnings (non-fatal)."""
    warnings = []
    if settings.AEGIS_ENV == "production":
        if settings.AUTH_ENFORCEMENT and not tuple(secrets_store.api_keys() or ()):
            warnings.append("auth is enforced but no API keys configured (all requests will 401)")
        if not settings.RATE_LIMIT_ENFORCEMENT:
            warnings.append("rate limiting is off in production (set AEGIS_RATE_LIMIT=on)")
    if settings.BIND_HOST not in ("127.0.0.1", "localhost"):
        warnings.append(f"binding to {settings.BIND_HOST} (not 127.0.0.1 — ensure firewall is configured)")
    if settings.WORKERS > 1 and settings.AEGIS_ENV == "production":
        warnings.append(f"AEGIS_WORKERS={settings.WORKERS} in production (must be 1)")
    return warnings


def _check_tenancy():
    """Read-only tenancy posture for diagnostics. Startup enforces in production."""
    # Standalone diagnostics do not run the lifespan's startup_validate(), so load
    # the configured secrets file (or hot-reload it) before comparing role maps.
    secrets_store.maybe_reload()
    return tenancy_preflight.validate_tenancy()


def tenancy_check():
    """Blocking tenancy preflight command (`python web.py --check-tenancy`)."""
    try:
        # No lifespan runs in diagnostic mode, so establish the same secrets
        # snapshot the server would use before comparing role maps.
        secrets_store.startup_validate()
    except secrets_store.SecretsStartupError as exc:
        print("[FAIL] Tenancy preflight: secrets startup validation refused")
        print(f"  - {exc}")
        return 1
    problems = _check_tenancy()
    if problems:
        print("[FAIL] Tenancy preflight:")
        for rule, msg in problems:
            print(f"  - {rule}: {msg}")
        return 1
    print("[OK]   Tenancy preflight: database, bootstrap and roles are consistent")
    return 0


def security_check():
    """Mission 6 operator diagnostics. Keys are described, never printed."""
    anchor = audit_mod.verify_ledger()
    crypto_status = crypto.crypto_status()
    keystore_status = crypto.Keystore().status()
    anchor_status = audit_mod.anchor_authenticity_status()
    print("AEGIS Mission 6 Security Diagnostics")
    print(f"  Key protection backend : {crypto_status['backend']} "
          f"(protected={crypto_status['protected']}, "
          f"hardware_backed={crypto_status['hardware_backed']}, "
          f"kms_hsm={crypto_status['kms_hsm']})")
    print(f"  Encryption primitive    : {crypto_status['algorithm']}")
    print(f"  Keystore                : {keystore_status['path']} "
          f"(keys={len(keystore_status['keys'])})")
    print(f"  Audit anchor            : trust={anchor['anchor_trust']} "
          f"reason={anchor['reason']} key_version={anchor.get('anchor_key_version')}")
    print(f"  Anchor history          : ok={anchor_status['history_ok']} "
          f"entries={anchor_status['history_entries']} "
          f"reason={anchor_status['history_reason']}")
    print(f"  Authenticity required   : {anchor_status['authenticity_required']}")
    print(f"  Backup format           : {getattr(settings, 'BACKUP_FORMAT', 'legacy')} "
          f"(format_version={BACKUP_FORMAT_VERSION})")
    print(f"  Retention owner         : {retention_policy()['owner'] or '(unset)'}")
    print(f"  Retention cleanup       : {retention_policy()['cleanup_enabled']} "
          f"(user_data_deletion=False)")
    required = anchor_status["authenticity_required"]
    return 0 if (not required or anchor["ok"]) else 1


def check():
    """Run diagnostics and report results without starting the server."""
    print("AEGIS Configuration Check")
    print("=" * 40)
    all_ok = True

    # Environment
    issues = _check_env()
    if issues:
        print("\n[FAIL] Environment:")
        for i in issues:
            print(f"  - {i}")
        all_ok = False
    else:
        print("[OK]   Environment: all required packages present")

    # Storage
    ok, msg = _check_storage()
    print(f"[{'OK' if ok else 'FAIL'}]   Storage: {msg}")
    if not ok:
        all_ok = False

    # LLM
    ok, msg = _check_llm()
    print(f"[{'OK' if ok else 'WARN'}]   LLM: {msg}")
    if not ok:
        all_ok = False

    # Engines: show real executable identity and a non-mutating version check when the
    # installed binary supplies one. A present-but-unverifiable binary is labeled as
    # such instead of being silently treated as fully validated.
    from aegis.intel import engines as engine_mod
    engines_ok = True
    engine_states = engine_mod.engine_status(include_path=True)
    for name, env_var in [
        ("nuclei", "AEGIS_NUCLEI_BIN"),
        ("httpx", "AEGIS_HTTPX_BIN"),
        ("ffuf", "AEGIS_FFUF_BIN"),
        ("sqlmap", "AEGIS_SQLMAP_BIN"),
    ]:
        state = engine_states.get(name, {})
        if state.get("available"):
            suffix = (f" (version {state['version']})" if state.get("version")
                      else " (version unverified)")
            print(f"[OK]   Engine {name}: {state.get('path')}{suffix}")
        else:
            print(f"[WARN] Engine {name}: not found")
            print(f"         Install {name} or set {env_var}=/path/to/{name}")
            engines_ok = False

    # Deployment warnings
    warnings = _check_deployment()
    if warnings:
        print("\n[WARN] Deployment:")
        for w in warnings:
            print(f"  - {w}")

    # WP-01: posture is part of the diagnostic result, not only a warning. An unsafe
    # production profile makes --check exit non-zero even before the server boots.
    posture = validate_deployment()
    if posture:
        print("\n[FAIL] Deployment posture (production refusing rules):")
        for rule, msg in posture:
            print(f"  - {rule}: {msg}")
        all_ok = False
    else:
        mode = "production" if settings.AEGIS_ENV == "production" else "development"
        print(f"[OK]   Deployment posture: no blocking rules ({mode})")

    # Tenancy is reported here for operator visibility and enforced at startup in
    # production. `--check-tenancy` is the blocking standalone preflight command.
    tenancy_problems = _check_tenancy()
    if tenancy_problems:
        label = "FAIL" if settings.AEGIS_ENV == "production" else "WARN"
        print(f"\n[{label}] Tenancy preflight (startup-enforced in production):")
        for rule, msg in tenancy_problems:
            print(f"  - {rule}: {msg}")
    else:
        print("[OK]   Tenancy preflight: database, bootstrap and roles are consistent")

    # Summary
    print()
    if all_ok and engines_ok:
        print("All checks passed. Run 'python web.py' to start AEGIS.")
    elif all_ok:
        print("Core checks passed. Some engines are missing — scans will skip those phases.")
        print("Run 'python web.py' to start AEGIS (assessments will still work).")
    else:
        print("Some checks failed. Fix the issues above, then re-run 'python web.py --check'.")

    return 0 if all_ok else 1


def main():
    # LAUNCH-08: --check diagnostic mode
    if "--check" in sys.argv:
        sys.exit(check())

    # Blocking read-only tenancy preflight, independent of environment mode.
    if "--check-tenancy" in sys.argv:
        sys.exit(tenancy_check())

    if "--check-security" in sys.argv:
        sys.exit(security_check())

    # D-01: single-worker enforcement — refuse to start with multiple workers
    if settings.AEGIS_ENV == "production" and settings.WORKERS > 1:
        raise SystemExit(
            f"AEGIS_WORKERS={settings.WORKERS} but production requires single-worker. "
            f"Set AEGIS_WORKERS=1 or omit the variable."
        )

    workers = max(1, settings.WORKERS)
    log_level = "debug" if settings.AEGIS_ENV == "development" else "warning"

    uvicorn.run(
        "aegis.web.server:app",
        host=settings.BIND_HOST,
        port=settings.BIND_PORT,
        workers=workers,
        log_level=log_level,
    )


if __name__ == "__main__":
    main()
