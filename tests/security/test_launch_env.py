"""W1 / F1: the AEGIS child environment is constructed, not inherited.

The acceptance condition is behavioural: a probe child started through the
launch contract reports an environment that contains only the named OS
variables and the named ``AEGIS_*`` variables, with no ambient provider keys,
proxy variables, or ``PYTHONPATH``/``PYTHONHOME``.

These tests launch a local Python probe child only. No AEGIS server, engine, or
target is started.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from aegis.security import launch_env as le

HERE = Path(__file__).resolve().parent
PROBE = HERE / "env_probe_child.py"


def _poisoned_parent():
    return {
        "PATH": os.environ.get("PATH", ""),
        "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
        "WINDIR": os.environ.get("WINDIR", ""),
        "COMSPEC": os.environ.get("COMSPEC", ""),
        "TEMP": os.environ.get("TEMP", ""),
        "TMP": os.environ.get("TMP", ""),
        "OPENAI_API_KEY": "sk-openai-poison",
        "ANTHROPIC_API_KEY": "sk-ant-poison",
        "AZURE_OPENAI_API_KEY": "sk-azure-poison",
        "HTTP_PROXY": "http://10.0.0.1:3128",
        "HTTPS_PROXY": "http://10.0.0.1:3128",
        "ALL_PROXY": "socks5://10.0.0.1:1080",
        "PYTHONPATH": r"C:\poison\pylib",
        "PYTHONHOME": r"C:\poison\python",
        "AEGIS_LLM_PROVIDER": "openai",
        "AEGIS_EVIL_FLAG": "1",
        "AEGIS_LLM_API_KEY": "sk-aegis-poison",
    }


def test_builder_drops_ambient_provider_proxy_and_python_vars():
    env = le.build_server_env(
        parent=_poisoned_parent(),
        overrides={"AEGIS_LLM_PROVIDER": "ollama",
                   "AEGIS_LLM_BASE_URL": "http://127.0.0.1:11434",
                   "AEGIS_LLM_MODEL": "qwen2.5:7b"},
    )
    assert env["AEGIS_LLM_PROVIDER"] == "ollama"
    for leaked in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "AZURE_OPENAI_API_KEY",
                   "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "PYTHONPATH",
                   "PYTHONHOME", "AEGIS_EVIL_FLAG", "AEGIS_LLM_API_KEY"):
        assert leaked not in env, f"{leaked} leaked into the constructed env"
    assert le.assert_no_ambient_leak(env) is None


def test_builder_rejects_unknown_aegis_key():
    with pytest.raises(le.LaunchEnvError, match="allowlist"):
        le.build_server_env(parent={"PATH": "x"}, overrides={"AEGIS_EVIL_FLAG": "1"})


def test_builder_rejects_aegis_api_key_even_if_allowlisted():
    # Not in the allowlist: rejected by name first.
    with pytest.raises(le.LaunchEnvError):
        le.build_server_env(parent={}, overrides={"AEGIS_LLM_API_KEY": "sk-x"})


def test_validate_rejects_proxy_variable():
    with pytest.raises(le.LaunchEnvError, match="refused by launch policy"):
        le.validate_child_env({"PATH": "x", "HTTP_PROXY": "http://evil"})


def test_validate_rejects_pythonpath_and_provider_key():
    with pytest.raises(le.LaunchEnvError):
        le.validate_child_env({"PYTHONPATH": r"C:\evil"})
    with pytest.raises(le.LaunchEnvError):
        le.validate_child_env({"OPENAI_API_KEY": "sk-evil"})
    with pytest.raises(le.LaunchEnvError):
        le.validate_child_env({"AEGIS_UNDECLARED": "1"})


def test_popen_kwargs_forces_full_env_and_no_shell():
    env = le.build_server_env(parent={"PATH": "x"},
                              overrides={"AEGIS_LLM_PROVIDER": "ollama"})
    kwargs = le.popen_kwargs(env)
    assert kwargs["shell"] is False
    assert kwargs["env"] == env

    with pytest.raises(le.LaunchEnvError):
        le.popen_kwargs({"PATH": "x", "HTTPS_PROXY": "http://evil"})


def test_probe_child_receives_only_the_constructed_environment(tmp_path):
    out = tmp_path / "child_env.json"
    env = le.build_server_env(
        parent=_poisoned_parent(),
        overrides={"AEGIS_LLM_PROVIDER": "ollama",
                   "AEGIS_LLM_BASE_URL": "http://127.0.0.1:11434",
                   "AEGIS_LLM_MODEL": "qwen2.5:7b",
                   "AEGIS_DATA_DIR": str(tmp_path / "data")},
    )
    completed = subprocess.run(
        [sys.executable, str(PROBE), str(out)],
        **le.popen_kwargs(env), cwd=str(tmp_path), timeout=60,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    assert completed.returncode == 0, completed.stderr.decode("utf-8", "replace")

    payload = json.loads(out.read_text(encoding="utf-8"))
    child = payload["env"]

    assert child["AEGIS_LLM_PROVIDER"] == "ollama"
    assert child["AEGIS_LLM_BASE_URL"] == "http://127.0.0.1:11434"
    for name in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "AZURE_OPENAI_API_KEY",
                 "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "PYTHONPATH",
                 "PYTHONHOME", "AEGIS_EVIL_FLAG", "AEGIS_LLM_API_KEY"):
        assert name not in child
    assert le.assert_no_ambient_leak(child) is None

    allowed = set(le.OS_ENV_ALLOWLIST) | set(le.SERVER_ENV_ALLOWLIST)
    assert set(child) <= allowed
    assert {k for k in child if k.startswith("AEGIS_")} <= set(le.SERVER_ENV_ALLOWLIST)


def test_redaction_masks_credential_shaped_values_only():
    redacted = le.redact_env({"PATH": "x", "SOME_API_KEY": "value", "AEGIS_LLM_PROVIDER": "ollama"})
    assert redacted["PATH"] == "x"
    assert redacted["AEGIS_LLM_PROVIDER"] == "ollama"
    assert redacted["SOME_API_KEY"] == "***REDACTED***"


def test_engine_env_excludes_home_and_userprofile():
    """Engine children must not receive HOME/USERPROFILE from the parent."""
    parent = dict(_poisoned_parent())
    parent["HOME"] = "C:\\Users\\operator"
    parent["USERPROFILE"] = "C:\\Users\\operator"
    parent["NUMBER_OF_PROCESSORS"] = "8"

    env = le.build_engine_env(parent=parent)

    assert "HOME" not in env
    assert "USERPROFILE" not in env
    assert env["NUMBER_OF_PROCESSORS"] == "8"
    assert le.validate_engine_env(env) is None


def test_engine_validator_rejects_home_and_userprofile():
    for name in ("HOME", "USERPROFILE"):
        with pytest.raises(le.LaunchEnvError, match="excluded from engine child"):
            le.validate_engine_env({"PATH": "x", name: "C:\\Users\\operator"})
