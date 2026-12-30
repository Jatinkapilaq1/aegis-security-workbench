"""WP-01 production posture fail-closed profile tests (BASE-011, F1-02, F1-06).

Development remains a no-op (Apple Rule); production refuses to boot when any
mandatory control is off, when a non-loopback bind lacks the full profile, or when the
development-only E2E channel is enabled. Direct-connect (no proxy) is supported.
No server is started and no product data is touched.
"""
import pytest

from config import settings
from aegis import secrets as secrets_store
from aegis.security import deployment


@pytest.fixture
def full_prod(monkeypatch):
    monkeypatch.setattr(settings, "AEGIS_ENV", "production")
    monkeypatch.setattr(settings, "WORKERS", 1)
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "RBAC_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "RATE_LIMIT_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "TARGET_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "EXECUTION_ISOLATION_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "CORS_ORIGINS", "")
    monkeypatch.setattr(settings, "BIND_HOST", "127.0.0.1")
    monkeypatch.setattr(settings, "E2E_CONTROL", False)
    monkeypatch.setattr(settings, "API_KEYS", ["deployment-valid-key"])
    monkeypatch.setattr(secrets_store, "_current", None)
    monkeypatch.setattr(secrets_store, "_configured", False)
    return settings


def _rules():
    return [rule for rule, _ in deployment.validate_deployment()]


# ---- Apple Rule: development is byte-identical ----
def test_dev_noop_even_with_everything_off(monkeypatch):
    monkeypatch.setattr(settings, "AEGIS_ENV", "development")
    monkeypatch.setattr(settings, "WORKERS", 4)
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", False)
    monkeypatch.setattr(settings, "RBAC_ENFORCEMENT", False)
    monkeypatch.setattr(settings, "RATE_LIMIT_ENFORCEMENT", False)
    monkeypatch.setattr(settings, "TARGET_ENFORCEMENT", False)
    monkeypatch.setattr(settings, "EXECUTION_ISOLATION_ENFORCEMENT", False)
    monkeypatch.setattr(settings, "CORS_ORIGINS", "*")
    monkeypatch.setattr(settings, "BIND_HOST", "0.0.0.0")
    monkeypatch.setattr(settings, "E2E_CONTROL", True)
    assert deployment.validate_deployment() == []
    deployment.validate_and_enforce()  # must not raise


# ---- full production profile ----
def test_full_production_profile_accepted(full_prod):
    assert deployment.validate_deployment() == []
    deployment.validate_and_enforce()


def test_direct_connect_without_proxy_is_valid(full_prod):
    """No proxy setting is required; absence remains a valid deployment."""
    assert "proxy" not in " ".join(_rules()).lower()
    assert deployment.validate_deployment() == []


# ---- F1-06 execution-isolation assertion ----
def test_prod_refuses_execution_isolation_off(full_prod, monkeypatch):
    monkeypatch.setattr(settings, "EXECUTION_ISOLATION_ENFORCEMENT", False)
    assert "execution_isolation_off" in _rules()
    with pytest.raises(deployment.DeploymentStartupError):
        deployment.validate_and_enforce()


# ---- F1-02 non-loopback bind ----
def test_prod_refuses_non_loopback_bind_with_incomplete_profile(full_prod, monkeypatch):
    monkeypatch.setattr(settings, "BIND_HOST", "0.0.0.0")
    monkeypatch.setattr(settings, "RBAC_ENFORCEMENT", False)
    rules = _rules()
    assert "non_loopback_bind_incomplete_profile" in rules
    assert "rbac_off" in rules


def test_prod_accepts_non_loopback_bind_with_full_profile(full_prod, monkeypatch):
    monkeypatch.setattr(settings, "BIND_HOST", "0.0.0.0")
    assert deployment.validate_deployment() == []


def test_loopback_bind_needs_no_extra_exposure_rule(full_prod, monkeypatch):
    monkeypatch.setattr(settings, "BIND_HOST", "::1")
    monkeypatch.setattr(settings, "RBAC_ENFORCEMENT", False)
    assert "non_loopback_bind_incomplete_profile" not in _rules()


# ---- WP-02 / F1-01 E2E channel ----
def test_prod_refuses_e2e_control_on(full_prod, monkeypatch):
    monkeypatch.setattr(settings, "E2E_CONTROL", True)
    assert "e2e_control_on" in _rules()
    with pytest.raises(deployment.DeploymentStartupError):
        deployment.validate_and_enforce()


def test_banner_reports_e2e_control(full_prod, monkeypatch):
    assert deployment.deployment_banner()["e2e_control"] == "off"
    monkeypatch.setattr(settings, "E2E_CONTROL", True)
    assert deployment.deployment_banner()["e2e_control"] == "on"


# ---- --check exit codes ----
def _patch_checks(monkeypatch):
    import web
    monkeypatch.setattr(web, "_check_env", lambda: [])
    monkeypatch.setattr(web, "_check_storage", lambda: (True, "ok"))
    monkeypatch.setattr(web, "_check_llm", lambda: (True, "ok"))
    return web


def test_check_exit_zero_on_valid_production_profile(full_prod, monkeypatch, capsys):
    web = _patch_checks(monkeypatch)
    capsys.readouterr()
    assert web.check() == 0
    assert "no blocking rules" in capsys.readouterr().out


def test_check_exit_one_on_insecure_production_profile(full_prod, monkeypatch, capsys):
    web = _patch_checks(monkeypatch)
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", False)
    capsys.readouterr()
    assert web.check() == 1
    assert "auth_off" in capsys.readouterr().out


def test_check_exit_zero_in_development_with_controls_off(monkeypatch, capsys):
    monkeypatch.setattr(settings, "AEGIS_ENV", "development")
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", False)
    monkeypatch.setattr(settings, "RBAC_ENFORCEMENT", False)
    web = _patch_checks(monkeypatch)
    capsys.readouterr()
    assert web.check() == 0
