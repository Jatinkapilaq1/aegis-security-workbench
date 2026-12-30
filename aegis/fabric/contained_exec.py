from __future__ import annotations
import os, subprocess
from pathlib import Path
from typing import Any

from aegis.fabric import process_tree as pt
from aegis.security.launch_env import build_engine_env, validate_engine_env


class ContainedExecError(RuntimeError):
    pass


def _default_cwd(cmd: list[str]) -> str | None:
    if not cmd:
        return None
    try:
        p = Path(cmd[0])
        if p.exists():
            return str(p.parent)
    except Exception:
        pass
    return None


def run_contained(cmd: list[str], *, timeout: float = 20, cwd: str | None = None,
                  env_extra: dict | None = None, stdin_bytes: bytes | None = None,
                  capture_output: bool = True) -> subprocess.CompletedProcess | None:
    """Run a command through the contained launcher. Fail-closed: returns None on
    containment/env/launch/timeout failure. Never falls back to uncontained execution."""
    if not cmd:
        return None
    try:
        env = build_engine_env(parent=os.environ, extra=env_extra, proxy=None)
        validate_engine_env(env)
    except Exception:
        return None
    resolved_cwd = cwd if cwd is not None else _default_cwd(cmd)
    stdout = subprocess.PIPE if capture_output else subprocess.DEVNULL
    stderr = subprocess.PIPE if capture_output else subprocess.DEVNULL
    stdin = subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL
    try:
        contained = pt.create_contained_process(
            cmd, stdout=stdout, stderr=stderr,
            env=env, cwd=resolved_cwd,
            popen_factory=lambda argv, **kw: subprocess.Popen(argv, stdin=stdin, **kw),
        )
    except Exception:
        return None
    proc = contained.proc
    guard = contained.guard
    try:
        out, err = proc.communicate(input=stdin_bytes, timeout=timeout)
        return subprocess.CompletedProcess(cmd, proc.returncode, out, err)
    except subprocess.TimeoutExpired:
        try:
            guard.terminate_all()
        except Exception:
            pass
        try:
            proc.kill()
        except Exception:
            pass
        try:
            proc.communicate(timeout=5)
        except Exception:
            pass
        return None
    except Exception:
        try:
            guard.terminate_all()
        except Exception:
            pass
        return None
    finally:
        try:
            guard.close()
        except Exception:
            pass
