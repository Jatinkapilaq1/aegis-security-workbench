"""Tests for P3-10 GAP-I-001 deployment posture (OR-2 intelligence feature flags).

Covers the feature flag meta-toggle that flips the validated OR-2 intelligence
layer from DEFAULT-OFF to ON for production deployments.
"""
from __future__ import annotations

import os
import pytest

from config import settings


def _set_env(var: str, value: str):
    os.environ[var] = value


def _unset_env(var: str):
    os.environ.pop(var, None)


@pytest.fixture(autouse=True)
def isolate_env(monkeypatch):
    """Isolate environment variables for each test."""
    for var in [
        "AEGIS_DEPLOYMENT_POSTURE",
        "AEGIS_FEATURE_INVESTIGATE",
        "AEGIS_FEATURE_PROOF",
        "AEGIS_FEATURE_VISUAL",
        "AEGIS_FEATURE_CASES",
        "AEGIS_FEATURE_ENGAGEMENT",
        "AEGIS_FEATURE_REPORT_COMPOSITION",
        "AEGIS_FEATURE_REPORT_RENDERER",
        "AEGIS_FEATURE_INVESTIGATE",
        "AEGIS_FEATURE_PROOF",
        "AEGIS_FEATURE_VISUAL",
    ]:
        monkeypatch.delenv(var, raising=False)
    yield
    for var in [
        "AEGIS_DEPLOYMENT_POSTURE",
        "AEGIS_FEATURE_INVESTIGATE",
        "AEGIS_FEATURE_PROOF",
        "AEGIS_FEATURE_VISUAL",
        "AEGIS_FEATURE_CASES",
        "AEGIS_FEATURE_ENGAGEMENT",
        "AEGIS_FEATURE_REPORT_COMPOSITION",
        "AEGIS_FEATURE_REPORT_RENDERER",
        "AEGIS_FEATURE_INVESTIGATE",
        "AEGIS_FEATURE_PROOF",
        "AEGIS_FEATURE_VISUAL",
    ]:
        monkeypatch.delenv(var, raising=False)
    # Reload the settings module with the (now cleaned) environment so feature
    # flags enabled during a test are not left set in the shared module object
    # for later tests. Without this restore, a posture-enabled reload leaks
    # FEATURE_INVESTIGATE (and friends) into unrelated test modules that import
    # the same `config.settings` module.
    import importlib
    import config.settings as settings_mod
    importlib.reload(settings_mod)


class TestDeploymentPosture:
    """Tests for FEATURE_DEPLOYMENT_POSTURE meta-flag."""

    def test_deployment_posture_default_off(self):
        """Deployment posture defaults to OFF."""
        # Force reload of settings module to pick up clean env
        import importlib
        import config.settings as settings_mod
        importlib.reload(settings_mod)
        assert settings_mod.FEATURE_DEPLOYMENT_POSTURE is False

    def test_deployment_posture_env_true(self):
        """Deployment posture can be enabled via env var."""
        os.environ["AEGIS_DEPLOYMENT_POSTURE"] = "true"
        import importlib
        import config.settings as settings_mod
        importlib.reload(settings_mod)
        assert settings_mod.FEATURE_DEPLOYMENT_POSTURE is True

    def test_deployment_posture_env_false(self):
        """Deployment posture respects explicit false."""
        os.environ["AEGIS_DEPLOYMENT_POSTURE"] = "false"
        import importlib
        import config.settings as settings_mod
        importlib.reload(settings_mod)
        assert settings_mod.FEATURE_DEPLOYMENT_POSTURE is False


class TestOR2FeaturesEnabledByDeploymentPosture:
    """Tests that OR-2 features are enabled when deployment posture is ON."""

    def test_investigate_enabled_by_posture(self):
        os.environ["AEGIS_DEPLOYMENT_POSTURE"] = "true"
        import importlib
        import config.settings as settings_mod
        importlib.reload(settings_mod)
        assert settings_mod.FEATURE_INVESTIGATE is True

    def test_proof_enabled_by_posture(self):
        os.environ["AEGIS_DEPLOYMENT_POSTURE"] = "true"
        import importlib
        import config.settings as settings_mod
        importlib.reload(settings_mod)
        assert settings_mod.FEATURE_PROOF is True

    def test_visual_enabled_by_posture(self):
        os.environ["AEGIS_DEPLOYMENT_POSTURE"] = "true"
        import importlib
        import config.settings as settings_mod
        importlib.reload(settings_mod)
        assert settings_mod.FEATURE_VISUAL is True

    def test_cases_enabled_by_posture(self):
        os.environ["AEGIS_DEPLOYMENT_POSTURE"] = "true"
        import importlib
        import config.settings as settings_mod
        importlib.reload(settings_mod)
        assert settings_mod.FEATURE_CASES is True

    def test_engagement_enabled_by_posture(self):
        os.environ["AEGIS_DEPLOYMENT_POSTURE"] = "true"
        import importlib
        import config.settings as settings_mod
        importlib.reload(settings_mod)
        assert settings_mod.FEATURE_ENGAGEMENT is True

    def test_report_composition_enabled_by_posture(self):
        os.environ["AEGIS_DEPLOYMENT_POSTURE"] = "true"
        import importlib
        import config.settings as settings_mod
        importlib.reload(settings_mod)
        assert settings_mod.FEATURE_REPORT_COMPOSITION is True

    def test_report_renderer_enabled_by_posture(self):
        os.environ["AEGIS_DEPLOYMENT_POSTURE"] = "true"
        import importlib
        import config.settings as settings_mod
        importlib.reload(settings_mod)
        assert settings_mod.FEATURE_REPORT_RENDERER is True


class TestOR2FeaturesRespectExplicitEnvOverPosture:
    """Explicit per-feature env vars should still work when posture is ON."""

    def test_explicit_false_overrides_posture_true(self):
        """Explicit AEGIS_FEATURE_PROOF=false should override posture=true."""
        os.environ["AEGIS_DEPLOYMENT_POSTURE"] = "true"
        os.environ["AEGIS_FEATURE_PROOF"] = "false"
        import importlib
        import config.settings as settings_mod
        importlib.reload(settings_mod)
        # Explicit false should win over posture
        assert settings_mod.FEATURE_PROOF is False

    def test_explicit_true_overrides_posture_false(self):
        """Explicit AEGIS_FEATURE_PROOF=true should work when posture is false."""
        os.environ["AEGIS_DEPLOYMENT_POSTURE"] = "false"
        os.environ["AEGIS_FEATURE_PROOF"] = "true"
        import importlib
        import config.settings as settings_mod
        importlib.reload(settings_mod)
        assert settings_mod.FEATURE_PROOF is True


class TestOR2FeaturesDefaultOffWithoutPosture:
    """Tests that OR-2 features default to OFF when posture is OFF."""

    def test_investigate_default_off(self):
        import importlib
        import config.settings as settings_mod
        importlib.reload(settings_mod)
        assert settings_mod.FEATURE_INVESTIGATE is False

    def test_proof_default_off(self):
        import importlib
        import config.settings as settings_mod
        importlib.reload(settings_mod)
        assert settings_mod.FEATURE_PROOF is False

    def test_visual_default_off(self):
        import importlib
        import config.settings as settings_mod
        importlib.reload(settings_mod)
        assert settings_mod.FEATURE_VISUAL is False

    def test_cases_default_off(self):
        import importlib
        import config.settings as settings_mod
        importlib.reload(settings_mod)
        assert settings_mod.FEATURE_CASES is False

    def test_engagement_default_off(self):
        import importlib
        import config.settings as settings_mod
        importlib.reload(settings_mod)
        assert settings_mod.FEATURE_ENGAGEMENT is False

    def test_report_composition_default_off(self):
        import importlib
        import config.settings as settings_mod
        importlib.reload(settings_mod)
        assert settings_mod.FEATURE_REPORT_COMPOSITION is False

    def test_report_renderer_default_off(self):
        import importlib
        import config.settings as settings_mod
        importlib.reload(settings_mod)
        assert settings_mod.FEATURE_REPORT_RENDERER is False


class TestNonOR2FeaturesUnaffected:
    """Tests that non-OR-2 features are not affected by deployment posture."""

    def test_investigate_is_or2a(self):
        """FEATURE_INVESTIGATE is OR-2A and should be affected by posture."""
        os.environ["AEGIS_DEPLOYMENT_POSTURE"] = "true"
        import importlib
        import config.settings as settings_mod
        importlib.reload(settings_mod)
        assert settings_mod.FEATURE_INVESTIGATE is True

    def test_workspace_unaffected(self):
        """FEATURE_WORKSPACE is not OR-2 and should be unaffected."""
        os.environ["AEGIS_DEPLOYMENT_POSTURE"] = "true"
        import importlib
        import config.settings as settings_mod
        importlib.reload(settings_mod)
        # WORKSPACE defaults to true, should remain true
        assert settings_mod.FEATURE_WORKSPACE is True

    def test_sse_unaffected(self):
        """FEATURE_SSE is not OR-2 and should be unaffected."""
        os.environ["AEGIS_DEPLOYMENT_POSTURE"] = "true"
        import importlib
        import config.settings as settings_mod
        importlib.reload(settings_mod)
        assert settings_mod.FEATURE_SSE is True


class TestDeploymentPostureTruthiness:
    """Tests for truthy value handling."""

    def test_posture_yes(self):
        os.environ["AEGIS_DEPLOYMENT_POSTURE"] = "yes"
        import importlib
        import config.settings as settings_mod
        importlib.reload(settings_mod)
        assert settings_mod.FEATURE_DEPLOYMENT_POSTURE is True

    def test_posture_on(self):
        os.environ["AEGIS_DEPLOYMENT_POSTURE"] = "on"
        import importlib
        import config.settings as settings_mod
        importlib.reload(settings_mod)
        assert settings_mod.FEATURE_DEPLOYMENT_POSTURE is True

    def test_posture_1(self):
        os.environ["AEGIS_DEPLOYMENT_POSTURE"] = "1"
        import importlib
        import config.settings as settings_mod
        importlib.reload(settings_mod)
        assert settings_mod.FEATURE_DEPLOYMENT_POSTURE is True