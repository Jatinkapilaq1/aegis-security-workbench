"""PR-SEC-08 deployment hardening (docs/specs/deployment_hardening_contract_v1.md).

Production startup validation (D-03): fail-closed checks that refuse to boot when
mandatory security controls are disabled. All checks are no-ops in development mode
(Apple Rule).

This module is imported by the lifespan (_lifespan) after logging is wired, so
refusals are audited. It raises DeploymentStartupError (process refuses to bind)
when the configuration is unsafe.
"""
import os

from config import settings
from aegis import secrets as secrets_store
from aegis.observability import get_logger

_log = get_logger(__name__)


class DeploymentStartupError(Exception):
    """Production startup guard refusal (D-03). Message names rules, never values."""


def _is_production():
    return getattr(settings, "AEGIS_ENV", "development") == "production"


def _loopback_bind() -> bool:
    """Loopback binds are the local-development/operator-tunnel posture."""
    host = str(getattr(settings, "BIND_HOST", "") or "").strip().lower().strip("[]")
    return host in ("127.0.0.1", "localhost", "::1", "ip6-localhost")


def _development_posture():
    """S8/S7-O05: make a non-production posture explicit and non-silent.

    This warning does NOT close the opt-in enforcement finding: development
    defaults remain compatible with the documented local posture. It only
    removes the silence so an operator cannot mistake dev defaults for a
    hardened deployment.
    """
    disabled = []
    for name, value in (
        ("auth", settings.AUTH_ENFORCEMENT),
        ("rbac", settings.RBAC_ENFORCEMENT),
        ("rate_limit", settings.RATE_LIMIT_ENFORCEMENT),
        ("target_authorization", settings.TARGET_ENFORCEMENT),
        ("execution_isolation", getattr(settings, "EXECUTION_ISOLATION_ENFORCEMENT", False)),
        ("s5_network_policy", os.getenv("AEGIS_S5_ALLOW_NETWORK", "").strip().lower()
         in ("1", "true", "yes", "on")),
    ):
        if not bool(value):
            disabled.append(name)
    _log.warning(
        "deployment.development_posture",
        "NON-PRODUCTION POSTURE: security controls are not all enforced",
        {"disabled_controls": disabled, "env": getattr(settings, "AEGIS_ENV", "development")},
    )


def validate_deployment():
    """Validate all deployment-critical settings for production mode.

    Returns a list of (rule, message) problems. In production, any refuse-level
    problem means the server must not start. In development, this is a no-op
    (returns empty list) but S8 emits a visible posture warning first.

    Fail-closed (D-03): authentication, RBAC, rate limiting, and target
    authorization MUST all be enabled in production. No warning-only fallback.
    """
    if not _is_production():
        _development_posture()
        return []

    problems = []

    # D-01: Single-worker enforcement
    if settings.WORKERS > 1:
        problems.append((
            "multi_worker",
            f"AEGIS_WORKERS={settings.WORKERS} but production requires single-worker "
            f"(set AEGIS_WORKERS=1 or omit). Multi-worker horizontal scaling is a "
            f"future architectural decision."
        ))

    # D-03: Mandatory security controls
    if not settings.AUTH_ENFORCEMENT:
        problems.append((
            "auth_off",
            "authentication is disabled in production (set AEGIS_AUTH=on or "
            "AEGIS_ENV=production with AEGIS_API_KEYS configured)"
        ))

    # Enforcement with no credentials is not authentication: every request would be
    # denied, and the banner would misleadingly report "enforced (0 keys)".
    if not tuple(secrets_store.api_keys() or ()):
        problems.append((
            "auth_no_keys",
            "authentication is enforced in production but no API keys are configured "
            "(set AEGIS_API_KEYS or a configured secrets file)"
        ))

    if not settings.RBAC_ENFORCEMENT:
        problems.append((
            "rbac_off",
            "RBAC is disabled in production (set AEGIS_RBAC=on). "
            "Role-based access control is mandatory in production."
        ))

    if not settings.RATE_LIMIT_ENFORCEMENT:
        problems.append((
            "rate_limit_off",
            "rate limiting is disabled in production (set AEGIS_RATE_LIMIT=on). "
            "Abuse protection is mandatory in production."
        ))

    if not settings.TARGET_ENFORCEMENT:
        problems.append((
            "target_enforcement_off",
            "target authorization enforcement is disabled in production "
            "(set AEGIS_ALLOW_AUTHORIZED_TARGETS_ONLY=on). "
            "Target authorization is mandatory in production."
        ))

    # F1-06 (WP-01): explicit execution-isolation startup assertion. The banner alone
    # is not enforcement; production must refuse when the enforcement flag is off.
    if not getattr(settings, "EXECUTION_ISOLATION_ENFORCEMENT", False):
        problems.append((
            "execution_isolation_off",
            "execution isolation enforcement is disabled in production "
            "(set AEGIS_EXECUTION_ISOLATION=on). Native direct-connect pinning and "
            "validation are mandatory in production."
        ))

    # F1-02 (WP-01): a non-loopback bind exposes the service beyond the host, so it is
    # allowed only with the complete mandatory control profile. Direct-connect (no
    # proxy) remains a supported deployment; absence of a proxy is not a failure.
    required = {
        "auth": getattr(settings, "AUTH_ENFORCEMENT", False),
        "rbac": getattr(settings, "RBAC_ENFORCEMENT", False),
        "rate_limit": getattr(settings, "RATE_LIMIT_ENFORCEMENT", False),
        "target_authorization": getattr(settings, "TARGET_ENFORCEMENT", False),
        "execution_isolation": getattr(settings, "EXECUTION_ISOLATION_ENFORCEMENT", False),
    }
    if not _loopback_bind() and not all(required.values()):
        missing = [name for name, ok in required.items() if not ok]
        problems.append((
            "non_loopback_bind_incomplete_profile",
            "a non-loopback bind in production requires the full mandatory control "
            "profile; missing: " + ", ".join(missing)
        ))

    # WP-02 / F1-01 (BASE-012): the E2E control channel must never be enabled in
    # production, regardless of bind address or the other control flags.
    if getattr(settings, "E2E_CONTROL", False):
        problems.append((
            "e2e_control_on",
            "the E2E control channel is enabled in production (unset AEGIS_E2E_CONTROL). "
            "It is a development-only test channel and is refused at startup."
        ))

    # D-06: CORS validation — production refuses wildcard
    cors_raw = getattr(settings, "CORS_ORIGINS", "")
    if isinstance(cors_raw, str):
        cors_values = [o.strip() for o in cors_raw.split(",") if o.strip()]
    else:
        cors_values = [str(o).strip() for o in (cors_raw or ()) if str(o).strip()]
    if any(o == "*" for o in cors_values):
        problems.append((
            "cors_wildcard",
            "CORS origins set to wildcard (*) in production. "
            "This allows any website to make cross-origin requests. "
            "Set AEGIS_CORS_ORIGINS to specific origins or unset it."
        ))

    # DVWA default credentials warning (not refuse-level, but logged)
    if (settings.DVWA_USER, settings.DVWA_PASS) == ("admin", "password"):
        _log.warning("deployment.dvwa_defaults",
                     "DVWA credentials are the known defaults",
                     {"rule": "dvwa_default_creds"})

    return problems


def validate_and_enforce():
    """Validate deployment settings and raise on any refuse-level problem.

    Called from the lifespan after logging is wired. In production, raises
    DeploymentStartupError with all rule names so the refusal is audited.
    In development, this is a no-op (Apple Rule).
    """
    problems = validate_deployment()
    if problems:
        rules = [rule for rule, _ in problems]
        messages = [msg for _, msg in problems]
        _log.error("deployment.startup.refused",
                   "deployment startup validation refused",
                   {"rules": rules, "mode": "production"})
        raise DeploymentStartupError(
            f"production startup refused ({len(problems)} rules): "
            + "; ".join(messages)
        )


def deployment_banner():
    """Return a structured banner dict showing the deployment mode and security posture.

    Logged at startup (D-11) for operator visibility. The banner is identical in
    development and production except for the mode flag and enforcement indicators.
    """
    production = _is_production()
    auth_keys = len(tuple(secrets_store.api_keys() or ()))
    mode = "PRODUCTION" if production else "DEVELOPMENT"

    cors = getattr(settings, "CORS_ORIGINS", "")
    if not cors:
        cors_desc = "not configured"
    elif cors == "*":
        cors_desc = "wildcard (DEVELOPMENT ONLY)"
    else:
        cors_desc = cors

    tls_configured = bool(getattr(settings, "AEGIS_TLS_CERT", ""))

    return {
        "mode": mode,
        "bind": f"{settings.BIND_HOST}:{settings.BIND_PORT}",
        "workers": settings.WORKERS,
        "auth": f"{'enforced' if settings.AUTH_ENFORCEMENT else 'off'} ({auth_keys} keys)",
        "rbac": f"{'enforced' if settings.RBAC_ENFORCEMENT else 'off'}",
        "rate_limit": f"{'enforced' if settings.RATE_LIMIT_ENFORCEMENT else 'off'}",
        "target_enforcement": f"{'enforced' if settings.TARGET_ENFORCEMENT else 'off'}",
        "execution_isolation": f"{'enforced' if settings.EXECUTION_ISOLATION_ENFORCEMENT else 'off'}",
        "cors": cors_desc,
        "tls": "configured" if tls_configured else "not configured (use reverse proxy)",
        "trust_proxy": settings.TRUST_PROXY_HEADERS,
        "trust_proxy_count": settings.TRUST_PROXY_COUNT if settings.TRUST_PROXY_HEADERS else 0,
        "e2e_control": "on" if getattr(settings, "E2E_CONTROL", False) else "off",
    }


def log_startup_banner():
    """Log the deployment-mode banner (D-11) as a structured record."""
    banner = deployment_banner()
    _log.info("deployment.banner", "deployment startup banner", banner)
