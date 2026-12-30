"""Helpers for the Phase 2E W4 process-tree teardown proof.

Everything here is read-only observation of *local* Python processes created by
the test itself. No engine, target, or network resource is touched.

Why creation-time-aware liveness matters
---------------------------------------
A PID alone is not a process identity: Windows reuses PIDs. A naive
``pid alive`` check can therefore report a survivor that is actually a
different process which inherited the recycled PID. Every identity captured
here is ``(pid, creation_time)`` where ``creation_time`` is the Win32 process
creation FILETIME; :func:`process_alive` treats a creation-time mismatch as
"the original process is gone".
"""
from __future__ import annotations

import ctypes
import json
import sys
import time
from ctypes import wintypes
from pathlib import Path

IS_WINDOWS = sys.platform == "win32"
STILL_ACTIVE = 259
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

if IS_WINDOWS:
    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _k32.OpenProcess.restype = wintypes.HANDLE
    _k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    _k32.GetProcessTimes.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(wintypes.FILETIME),
        ctypes.POINTER(wintypes.FILETIME),
        ctypes.POINTER(wintypes.FILETIME),
        ctypes.POINTER(wintypes.FILETIME),
    ]
    _k32.CloseHandle.argtypes = [wintypes.HANDLE]
else:  # pragma: no cover - the suite is skipped on non-Windows
    _k32 = None


def _filetime_to_int(ft: "wintypes.FILETIME") -> int:
    return (int(ft.dwHighDateTime) << 32) | int(ft.dwLowDateTime)


def process_creation_time(pid: int) -> int | None:
    """Return the Win32 creation FILETIME for ``pid``, or ``None`` if unreadable."""
    if not IS_WINDOWS:
        return None
    handle = _k32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not handle:
        return None
    try:
        creation = wintypes.FILETIME()
        zero = wintypes.FILETIME()
        ok = _k32.GetProcessTimes(
            handle, ctypes.byref(creation), ctypes.byref(zero),
            ctypes.byref(zero), ctypes.byref(zero))
        if not ok:
            return None
        return _filetime_to_int(creation)
    finally:
        _k32.CloseHandle(handle)


def process_alive(pid: int, creation_time: int | None = None) -> bool:
    """True only when the SAME process (matching creation time) is still running."""
    if not IS_WINDOWS:
        return False
    handle = _k32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not handle:
        return False
    try:
        code = wintypes.DWORD()
        if not _k32.GetExitCodeProcess(handle, ctypes.byref(code)):
            return False
        if code.value != STILL_ACTIVE:
            return False
        if creation_time is not None:
            creation = wintypes.FILETIME()
            zero = wintypes.FILETIME()
            ok = _k32.GetProcessTimes(
                handle, ctypes.byref(creation), ctypes.byref(zero),
                ctypes.byref(zero), ctypes.byref(zero))
            if not ok:
                return False
            if _filetime_to_int(creation) != int(creation_time):
                return False  # PID was recycled by a different process
        return True
    finally:
        _k32.CloseHandle(handle)


def assert_dead(pid: int, creation_time: int | None = None, timeout: float = 8.0) -> None:
    """Fail unless the identified process is gone within ``timeout`` seconds."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if not process_alive(pid, creation_time):
            return
        time.sleep(0.05)
    raise AssertionError(
        f"process survived teardown: pid={pid} creation_time={creation_time}")


# A three-level tree. Each level records its own (pid, creation_time) as its
# FIRST action, so the existence of any segment file proves that level executed.
# Level 0 runs only after the root is resumed; a suspended root cannot spawn.
TREE_SCRIPT = r'''
import ctypes, json, os, pathlib, subprocess, sys, time
from ctypes import wintypes
k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.OpenProcess.restype = wintypes.HANDLE
k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
k32.GetProcessTimes.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.FILETIME),
                                ctypes.POINTER(wintypes.FILETIME),
                                ctypes.POINTER(wintypes.FILETIME),
                                ctypes.POINTER(wintypes.FILETIME)]
k32.CloseHandle.argtypes = [wintypes.HANDLE]

def ctime(pid):
    h = k32.OpenProcess(0x1000, False, pid)
    if not h:
        return None
    try:
        c = wintypes.FILETIME(); z = wintypes.FILETIME()
        if not k32.GetProcessTimes(h, ctypes.byref(c), ctypes.byref(z),
                                   ctypes.byref(z), ctypes.byref(z)):
            return None
        return (c.dwHighDateTime << 32) | c.dwLowDateTime
    finally:
        k32.CloseHandle(h)

out = pathlib.Path(sys.argv[1]); level = int(sys.argv[2])
(out / ("tree.%d.json" % level)).write_text(
    json.dumps({"pid": os.getpid(), "ctime": ctime(os.getpid()), "level": level}),
    encoding="utf-8")
if level < 2:
    p = subprocess.Popen([sys.executable, __file__, str(out), str(level + 1)])
    (out / ("child.%d.json" % level)).write_text(str(p.pid), encoding="utf-8")
time.sleep(60)
'''


def write_tree_script(tmp_path: Path) -> Path:
    path = Path(tmp_path) / "tree_provider.py"
    path.write_text(TREE_SCRIPT, encoding="utf-8")
    return path


def tree_segments(out_dir: Path) -> dict[int, dict]:
    """Return the level segments that currently exist (0..2)."""
    found: dict[int, dict] = {}
    for level in (0, 1, 2):
        path = Path(out_dir) / f"tree.{level}.json"
        if not path.exists():
            continue
        try:
            found[level] = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
    return found


def any_tree_member_started(out_dir: Path) -> bool:
    return bool(tree_segments(out_dir))


def wait_for_tree(out_dir: Path, timeout: float = 25.0) -> dict[int, dict]:
    deadline = time.time() + timeout
    while time.time() < deadline:
        segments = tree_segments(out_dir)
        if len(segments) == 3:
            return segments
        time.sleep(0.05)
    raise AssertionError(f"containment tree did not materialize under {out_dir}")


def identities(out_dir: Path) -> dict[int, tuple[int, int | None]]:
    return {
        level: (int(seg["pid"]), seg.get("ctime"))
        for level, seg in wait_for_tree(out_dir).items()
    }
