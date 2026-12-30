"""WP-03 bounded, local mocked verification for execution isolation hardening.

No external target is contacted: resolvers, requests adapters and subprocess launches
are replaced with in-process fakes. Tests assert concrete control points, not intent.
"""
import warnings
from pathlib import Path
from types import SimpleNamespace

import pytest
import requests

from config import settings
from aegis.intel import engines, scanner
from aegis.intel import deepscan
from aegis.security import execution as ec
from aegis.security.targets import TargetDenied

PUBLIC_IP = "93.184.216.34"
BLOCKED_IP = "169.254.169.254"


class FakeResolver:
    def __init__(self, ips):
        self.ips = list(ips)

    def __call__(self, host):
        return list(self.ips)


class FakeResponse:
    def __init__(self, status=200, location=None, url=None):
        self.status_code = status
        self.headers = {"Location": location} if location else {}
        self.url = url or "https://93.184.216.34/"
        self.request = SimpleNamespace(method="GET")


class FakeSession:
    def __init__(self, response=None):
        self.response = response or FakeResponse()
        self.calls = []

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        return self.response


def _pinned(url="https://example.com", ip=PUBLIC_IP):
    return ec.resolve_and_pin(url, enforced=True, resolver=FakeResolver([ip]))


def _safe_settings(monkeypatch):
    monkeypatch.setattr(settings, "TARGET_PROXY", None)
    monkeypatch.setattr(settings, "TARGET_TLS_INSECURE_EXPLICIT", False)
    monkeypatch.setattr(settings, "TARGET_CA_BUNDLE", None)
    monkeypatch.setattr(settings, "DEEPSCAN_UNPINNED_FALLBACK_CONFIGURED", False)
    monkeypatch.setattr(settings, "DEEPSCAN_UNPINNED_DEV_FALLBACK", False)
    monkeypatch.setattr(settings, "EXECUTION_ISOLATION_ENFORCEMENT", False)
    monkeypatch.setattr(settings, "AEGIS_ENV", "development")
    monkeypatch.setattr(ec, "_warned_insecure_tls", False)


# ---------------------------------------------------------------------------
# TLS verification and configuration fail-closed
# ---------------------------------------------------------------------------

class TestTLSVerification:
    def test_verification_defaults_on_and_proxy_env_disabled(self, monkeypatch):
        _safe_settings(monkeypatch)
        session = ec.pinned_session(
            "https://example.com", enforced=True,
            resolver=FakeResolver([PUBLIC_IP]))
        assert session.verify is True
        assert session.trust_env is False
        assert session.proxies == {}
        assert session.headers.get("Host") == "example.com"

    def test_adapter_pins_pool_to_ip_and_uses_original_tls_identity(self, monkeypatch):
        _safe_settings(monkeypatch)
        adapter = ec._PinnedAdapter(PUBLIC_IP, "example.com")
        request = requests.Request("GET", f"https://{PUBLIC_IP}/").prepare()
        host_params, pool_kwargs = adapter.build_connection_pool_key_attributes(
            request, True, None)
        assert host_params["host"] == PUBLIC_IP
        assert pool_kwargs["server_hostname"] == "example.com"
        assert pool_kwargs["assert_hostname"] == "example.com"
        assert pool_kwargs["cert_reqs"] == "CERT_REQUIRED"

    def test_adapter_rejects_proxy_routing(self):
        adapter = ec._PinnedAdapter(PUBLIC_IP, "example.com")
        with pytest.raises(ec.ExecutionIsolationError):
            adapter.proxy_manager_for("http://proxy.invalid:8080")

    def test_production_rejects_explicit_tls_opt_out(self, monkeypatch):
        _safe_settings(monkeypatch)
        monkeypatch.setattr(settings, "AEGIS_ENV", "production")
        monkeypatch.setattr(settings, "EXECUTION_ISOLATION_ENFORCEMENT", True)
        monkeypatch.setattr(settings, "TARGET_TLS_INSECURE_EXPLICIT", True)
        with pytest.raises(ec.ExecutionIsolationError):
            ec.pinned_session("https://example.com", resolver=FakeResolver([PUBLIC_IP]))

    def test_enforced_profile_rejects_explicit_tls_opt_out(self, monkeypatch):
        _safe_settings(monkeypatch)
        monkeypatch.setattr(settings, "EXECUTION_ISOLATION_ENFORCEMENT", True)
        monkeypatch.setattr(settings, "TARGET_TLS_INSECURE_EXPLICIT", True)
        with pytest.raises(ec.ExecutionIsolationError):
            ec.validate_execution_config()

    def test_dev_explicit_opt_out_is_warned_and_observable(self, monkeypatch):
        _safe_settings(monkeypatch)
        monkeypatch.setattr(settings, "TARGET_TLS_INSECURE_EXPLICIT", True)
        with pytest.warns(RuntimeWarning):
            verify = ec.validate_execution_config()
        assert verify is False

    def test_custom_ca_bundle_keeps_verification_enabled(self, monkeypatch, tmp_path):
        _safe_settings(monkeypatch)
        bundle = tmp_path / "lab-ca.pem"
        bundle.write_text("not-a-real-cert", encoding="utf-8")
        monkeypatch.setattr(settings, "TARGET_CA_BUNDLE", str(bundle))
        verify = ec.validate_execution_config()
        assert verify == str(bundle)
        adapter = ec._PinnedAdapter(PUBLIC_IP, "example.com")
        request = requests.Request("GET", f"https://{PUBLIC_IP}/").prepare()
        _, pool_kwargs = adapter.build_connection_pool_key_attributes(
            request, verify, None)
        assert pool_kwargs["ca_certs"] == str(bundle)
        assert pool_kwargs["assert_hostname"] == "example.com"

    def test_missing_ca_bundle_fails_closed(self, monkeypatch, tmp_path):
        _safe_settings(monkeypatch)
        monkeypatch.setattr(settings, "TARGET_CA_BUNDLE", str(tmp_path / "missing.pem"))
        with pytest.raises(ec.ExecutionIsolationError):
            ec.validate_execution_config()


# ---------------------------------------------------------------------------
# Proxy posture
# ---------------------------------------------------------------------------

class TestProxyPosture:
    def test_proxy_absent_is_valid_direct_connect(self, monkeypatch):
        _safe_settings(monkeypatch)
        assert ec.validate_execution_config() is True

    def test_configured_proxy_is_rejected_on_pinned_session(self, monkeypatch):
        _safe_settings(monkeypatch)
        monkeypatch.setattr(settings, "TARGET_PROXY", "http://proxy.invalid:8080")
        with pytest.raises(ec.ExecutionIsolationError):
            ec.pinned_session("https://example.com", resolver=FakeResolver([PUBLIC_IP]))

    def test_configured_proxy_is_rejected_on_engine_target_check(self, monkeypatch):
        _safe_settings(monkeypatch)
        monkeypatch.setattr(settings, "TARGET_PROXY", "http://proxy.invalid:8080")
        with pytest.raises(ec.ExecutionIsolationError):
            ec.authorize_engine_targets(["https://example.com"])

    def test_explicit_request_proxies_are_rejected(self, monkeypatch):
        _safe_settings(monkeypatch)
        with pytest.raises(ec.ExecutionIsolationError):
            ec.pinned_request("GET", "https://example.com",
                              proxies={"https": "http://proxy.invalid:8080"},
                              resolver=FakeResolver([PUBLIC_IP]))


# ---------------------------------------------------------------------------
# Redirect reauthorization (mocked, no network)
# ---------------------------------------------------------------------------

class TestRedirectReauthorization:
    def test_relative_redirect_uses_original_hostname(self, monkeypatch):
        _safe_settings(monkeypatch)
        seen = []
        real = ec.resolve_and_pin

        def capture(url, **kwargs):
            seen.append(url)
            return real(url, **kwargs)

        monkeypatch.setattr(ec, "resolve_and_pin", capture)
        monkeypatch.setattr(ec, "_make_pinned_session", lambda pinned, verify=None: FakeSession())
        response = FakeResponse(302, "/next", "https://93.184.216.34/start")
        result = ec._follow_redirects(
            FakeSession(), response, enforced=True,
            resolver=lambda _host: ["93.184.216.34"],
            max_redirects=3, original_url="https://example.com/start", verify=True)
        assert seen == ["https://example.com/next"]
        assert result.status_code == 200

    def test_denied_redirect_raises_under_enforcement(self, monkeypatch):
        _safe_settings(monkeypatch)

        def deny(url, **kwargs):
            raise TargetDenied("blocked redirect target")

        monkeypatch.setattr(ec, "resolve_and_pin", deny)
        session = FakeSession()
        monkeypatch.setattr(ec, "_make_pinned_session", lambda pinned, verify=None: session)
        response = FakeResponse(302, "http://169.254.169.254/latest/meta-data/")
        with pytest.raises(TargetDenied):
            ec._follow_redirects(
                session, response, enforced=True, resolver=None,
                max_redirects=3, original_url="https://example.com/", verify=True)
        assert getattr(response, "_redirect_blocked", False) is True
        assert session.calls == []

    def test_redirect_limit_fails_closed(self, monkeypatch):
        _safe_settings(monkeypatch)
        real = ec.resolve_and_pin
        monkeypatch.setattr(ec, "resolve_and_pin",
                            lambda url, **kwargs: real(url, **kwargs))
        monkeypatch.setattr(
            ec, "_make_pinned_session",
            lambda pinned, verify=None: FakeSession(FakeResponse(302, "/loop")))
        with pytest.raises(TargetDenied):
            ec._follow_redirects(
                FakeSession(), FakeResponse(302, "/loop"), enforced=True,
                resolver=FakeResolver([PUBLIC_IP]), max_redirects=2,
                original_url="https://example.com/", verify=True)

    def test_implicit_requests_redirect_rejected_when_enforced(self, monkeypatch):
        _safe_settings(monkeypatch)
        monkeypatch.setattr(settings, "EXECUTION_ISOLATION_ENFORCEMENT", True)
        with pytest.raises(ec.ExecutionIsolationError):
            ec.pinned_request("GET", "https://example.com", allow_redirects=True,
                              resolver=FakeResolver([PUBLIC_IP]))


# ---------------------------------------------------------------------------
# DeepScanner fallback behavior
# ---------------------------------------------------------------------------

class TestDeepScannerFallback:
    def test_pinning_failure_raises_in_production(self, monkeypatch):
        _safe_settings(monkeypatch)
        monkeypatch.setattr(settings, "AEGIS_ENV", "production")
        monkeypatch.setattr(settings, "EXECUTION_ISOLATION_ENFORCEMENT", True)
        monkeypatch.setattr(deepscan, "resolve_and_pin",
                            lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
        with pytest.raises(ec.ExecutionIsolationError):
            deepscan.DeepScanner("https://example.com")

    def test_dev_fallback_requires_explicit_opt_in(self, monkeypatch):
        _safe_settings(monkeypatch)
        monkeypatch.setattr(deepscan, "resolve_and_pin",
                            lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
        with pytest.raises(ec.ExecutionIsolationError):
            deepscan.DeepScanner("https://example.com")

        monkeypatch.setattr(settings, "DEEPSCAN_UNPINNED_FALLBACK_CONFIGURED", True)
        monkeypatch.setattr(settings, "DEEPSCAN_UNPINNED_DEV_FALLBACK", True)
        with pytest.warns(RuntimeWarning):
            scanner_obj = deepscan.DeepScanner("https://example.com")
        assert scanner_obj.unpinned_fallback is True
        assert scanner_obj.session.verify is True
        assert scanner_obj.session.trust_env is False

    def test_no_silent_verify_false_in_deepscan_source(self):
        source = Path(deepscan.__file__).read_text(encoding="utf-8")
        assert "verify = False" not in source
        assert "DEEPSCAN_UNPINNED_DEV_FALLBACK" in source

    def test_pinned_deepscan_base_uses_validated_ip(self, monkeypatch):
        _safe_settings(monkeypatch)
        pinned = _pinned()
        monkeypatch.setattr(deepscan, "resolve_and_pin", lambda *a, **k: pinned)
        monkeypatch.setattr(deepscan, "pinned_session",
                            lambda *a, **k: ec._make_pinned_session(pinned))
        scanner_obj = deepscan.DeepScanner("https://example.com")
        assert scanner_obj.base.startswith(f"https://{PUBLIC_IP}")
        assert scanner_obj.unpinned_fallback is False


# ---------------------------------------------------------------------------
# Engine process hardening (mocked launches)
# ---------------------------------------------------------------------------

class TestEngineProcessHardening:
    def _install_fake_engine(self, monkeypatch, tmp_path, name):
        exe = tmp_path / f"{name}.exe"
        exe.touch()
        monkeypatch.setattr(engines, "_tool", lambda key: exe)
        monkeypatch.setattr(settings, "SCAN_WORKDIR", tmp_path)
        return exe

    def test_httpx_targets_authorized_and_redirect_following_absent(self, monkeypatch, tmp_path):
        _safe_settings(monkeypatch)
        self._install_fake_engine(monkeypatch, tmp_path, "httpx")
        seen = []
        real = ec.resolve_and_pin

        def capture(url, **kwargs):
            seen.append(url)
            return real(url, **kwargs)

        monkeypatch.setattr(ec, "resolve_and_pin", capture)
        captured = {}

        def fake_run(cmd, timeout, env=None, cwd=None):
            captured.update(cmd=cmd, timeout=timeout, env=env, cwd=cwd)
            return SimpleNamespace(stdout="", stderr="", returncode=0)

        monkeypatch.setattr(engines, "_run", fake_run)
        result = engines.probe_urls(["https://example.com/"], sid="wp03-httpx")
        assert result == []
        assert seen == ["https://example.com/"]
        assert "-location" not in captured["cmd"]
        assert "-fr" not in captured["cmd"]
        assert "-fhr" not in captured["cmd"]
        assert captured["env"]["HTTP_PROXY"].startswith("http://127.0.0.1:")
        assert captured["env"]["HTTPS_PROXY"] == captured["env"]["HTTP_PROXY"]
        assert captured["env"]["NO_PROXY"] == ""
        assert Path(captured["cwd"]).is_relative_to(tmp_path.resolve())

    def test_nuclei_redirect_and_network_restrictions_present(self, monkeypatch, tmp_path):
        _safe_settings(monkeypatch)
        self._install_fake_engine(monkeypatch, tmp_path, "nuclei")
        monkeypatch.setitem(settings.PATHS, "templates", tmp_path / "templates")
        monkeypatch.setitem(settings.PATHS, "nuclei_cache", tmp_path / "cache")
        captured = {}

        def fake_run(cmd, timeout, env=None, cwd=None):
            captured.update(cmd=cmd, env=env, cwd=cwd)
            return SimpleNamespace(stdout="", stderr="", returncode=0)

        monkeypatch.setattr(engines, "_run", fake_run)
        engines.run_nuclei_multi(["https://example.com/"], sid="wp03-nuclei")
        for flag in ("-dr", "-lna", "-ni", "-auth=false", "-duc"):
            assert flag in captured["cmd"]
        assert captured["env"]["HTTP_PROXY"].startswith("http://127.0.0.1:")
        assert captured["env"]["HTTPS_PROXY"] == captured["env"]["HTTP_PROXY"]

    def test_scanner_nuclei_uses_safe_env_cwd_and_flags(self, monkeypatch, tmp_path):
        _safe_settings(monkeypatch)
        exe = tmp_path / "nuclei.exe"
        exe.touch()
        monkeypatch.setitem(settings.PATHS, "nuclei", str(exe))
        monkeypatch.setitem(settings.PATHS, "templates", str(tmp_path / "templates"))
        monkeypatch.setitem(settings.PATHS, "nuclei_cache", str(tmp_path / "cache"))
        monkeypatch.setattr(settings, "SCAN_WORKDIR", tmp_path)
        captured = {}

        def fake_run(cmd, **kwargs):
            captured.update(cmd=cmd, kwargs=kwargs)
            return SimpleNamespace(stdout="", stderr="", returncode=0)

        # The verification re-scan now uses the SAME contained launcher as the
        # primary engines; patch that seam, not a nonexistent direct run().
        monkeypatch.setattr(engines, "_run", fake_run)
        scanner.run_nuclei(f"https://{PUBLIC_IP}/")
        for flag in ("-dr", "-lna", "-ni", "-auth=false"):
            assert flag in captured["cmd"]
        assert captured["kwargs"]["env"]["HTTP_PROXY"].startswith("http://127.0.0.1:")
        assert captured["kwargs"]["env"]["HTTPS_PROXY"] == captured["kwargs"]["env"]["HTTP_PROXY"]
        assert Path(captured["kwargs"]["cwd"]).is_relative_to(tmp_path.resolve())
        assert "HOME" not in captured["kwargs"]["env"]
        assert "USERPROFILE" not in captured["kwargs"]["env"]
        assert captured["kwargs"]["timeout"] == 300

    def test_configured_proxy_prevents_engine_launch(self, monkeypatch, tmp_path):
        _safe_settings(monkeypatch)
        self._install_fake_engine(monkeypatch, tmp_path, "httpx")
        monkeypatch.setattr(settings, "TARGET_PROXY", "http://proxy.invalid:8080")
        launched = []

        def fake_run(*args, **kwargs):
            launched.append(True)

        monkeypatch.setattr(engines, "_run", fake_run)
        with pytest.raises(ec.ExecutionIsolationError):
            engines.probe_urls(["https://example.com/"], sid="wp03-proxy")
        assert launched == []

    def test_denied_engine_target_prevents_launch_under_enforcement(self, monkeypatch, tmp_path):
        _safe_settings(monkeypatch)
        self._install_fake_engine(monkeypatch, tmp_path, "httpx")
        monkeypatch.setattr(settings, "EXECUTION_ISOLATION_ENFORCEMENT", True)

        def deny(url, **kwargs):
            raise TargetDenied("blocked target")

        monkeypatch.setattr(ec, "resolve_and_pin", deny)
        launched = []
        monkeypatch.setattr(engines, "_run", lambda *a, **k: launched.append(True))
        with pytest.raises(TargetDenied):
            engines.probe_urls([f"http://{BLOCKED_IP}/"], sid="wp03-deny")
        assert launched == []

    def test_engine_argv_must_be_absolute_list_with_expected_name(self, monkeypatch, tmp_path):
        _safe_settings(monkeypatch)
        exe = tmp_path / "httpx.exe"
        assert ec.validate_engine_argv([str(exe), "-u", "x"], "httpx") == [str(exe), "-u", "x"]
        with pytest.raises(ec.ExecutionIsolationError):
            ec.validate_engine_argv("httpx -u x", "httpx")
        with pytest.raises(ec.ExecutionIsolationError):
            ec.validate_engine_argv([str(tmp_path / "other.exe")], "httpx")
        with pytest.raises(ec.ExecutionIsolationError):
            ec.validate_engine_argv(["httpx"], "httpx")

    def test_engine_argv_must_match_configured_path_when_supplied(self, tmp_path):
        configured = tmp_path / "httpx_stub.bat"
        configured.touch()
        assert ec.validate_engine_argv([str(configured)], "httpx", configured) == [str(configured)]
        other = tmp_path / "httpx_other.bat"
        other.touch()
        with pytest.raises(ec.ExecutionIsolationError):
            ec.validate_engine_argv([str(other)], "httpx", configured)

    def test_safe_env_refuses_proxy_and_secret_like_extras(self):
        """W1 integration: unsafe extras fail closed instead of being stripped."""
        with pytest.raises(ec.ExecutionIsolationError):
            ec.safe_subprocess_env({
                "HTTP_PROXY": "http://proxy.invalid:8080",
                "ALL_PROXY": "http://proxy.invalid:8080",
                "API_KEY": "do-not-pass",
                "NUCLEI_TEMPLATES": "templates",
            })
        with pytest.raises(ec.ExecutionIsolationError):
            ec.safe_subprocess_env({"API_KEY": "do-not-pass"})

        env = ec.safe_subprocess_env({"NUCLEI_TEMPLATES": "templates"})
        assert "HTTP_PROXY" not in env
        assert "API_KEY" not in env
        assert env["NUCLEI_TEMPLATES"] == "templates"

    def test_cwd_confined_to_scan_workdir(self, monkeypatch, tmp_path):
        _safe_settings(monkeypatch)
        monkeypatch.setattr(settings, "SCAN_WORKDIR", tmp_path)
        assert ec.safe_subprocess_cwd(tmp_path / "scan") == str((tmp_path / "scan").resolve())
        with pytest.raises(ec.ExecutionIsolationError):
            ec.safe_subprocess_cwd(tmp_path.parent / "outside")

    def test_make_scan_workdir_rejects_traversal(self, monkeypatch, tmp_path):
        _safe_settings(monkeypatch)
        monkeypatch.setattr(settings, "SCAN_WORKDIR", tmp_path)
        with pytest.raises(ec.ExecutionIsolationError):
            engines.make_scan_workdir("../outside")

    def test_process_launch_sources_have_no_shell_true(self):
        for module in (engines, scanner):
            source = Path(module.__file__).read_text(encoding="utf-8")
            assert "shell=True" not in source
