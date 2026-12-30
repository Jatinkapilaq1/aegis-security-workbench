"""WP-12 (F1-15): bounded process-tree supervision and orphan cleanup.

Provider executables are launched by the Capability Fabric adapter. Terminating only the
root PID leaves grandchildren running (orphans). This module supplies a real process-tree
terminator plus an optional Windows Job Object guard:

* Windows: processes are assigned to a Job Object with ``KILL_ON_JOB_CLOSE`` so any
  descendant is reaped even if it reparents; ``TerminateJobObject`` kills the whole job.
  A ``taskkill /T /F`` fallback covers platforms where the Job Object assignment fails.
* POSIX: the whole process group is signalled (``killpg``), then the root PID directly.

WP-12 remediation (suspended-launch containment)
------------------------------------------------
The original adapter launched the provider with a plain ``Popen`` and only afterwards
attempted a best-effort Job Object assignment. That order allowed a provider to execute
before containment existed, and a failed assignment was silently ignored (fail-open).

``create_contained_process`` is the Windows launch path. It:

1. Creates a fail-closed Job Object with KILL_ON_JOB_CLOSE and NO breakaway limits.
2. Creates the provider with ``CREATE_SUSPENDED``: no provider instruction has run.
3. Verifies breakaway limits, assigns the suspended process, re-verifies.
4. Resumes the main thread ONLY after successful assignment.
5. On ANY failure terminates the suspended process, closes all handles, records a
   redaction-free diagnostic, and raises :class:`ContainmentFailure`.

If the platform cannot establish the guarantee (non-Windows, pre-Windows-8 nested-job
limitations, missing APIs), the caller fails closed. The non-Windows fallback keeps its
original plain-Popen behaviour and explicitly makes no Job Object claim.

No shell is used; only explicit argv lists are passed to ``subprocess``. No external
target is contacted — these helpers only manage locally spawned provider processes.
"""
from __future__ import annotations

import ctypes
import os
import signal
import subprocess
import sys
import time
from ctypes import wintypes
from dataclasses import dataclass
from typing import Any, Iterable, Optional

IS_WINDOWS = sys.platform == "win32"

# Windows Job Object constants (winnt.h).
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
JOB_OBJECT_LIMIT_BREAKAWAY_OK = 0x00000800
JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK = 0x00001000
JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
PROCESS_SET_QUOTA = 0x0100
PROCESS_TERMINATE = 0x0001
THREAD_SUSPEND_RESUME = 0x0002
TH32CS_SNAPTHREAD = 0x00000004
TH32CS_SNAPPROCESS = 0x00000002
CREATE_SUSPENDED = 0x00000004
CREATE_BREAKAWAY_FROM_JOB = 0x01000000
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
# Nested Job Objects were introduced in Windows 8 / Server 2012 (build 9200). Before that
# a process already belonging to a job cannot be assigned to a second job; we fail closed.
NESTED_JOBS_MIN_BUILD = 9200


class ContainmentFailure(RuntimeError):
    """A provider could not be contained before execution.

    ``stage`` is a fixed vocabulary token and ``detail`` is a fixed, non-sensitive string.
    Neither ever includes argv, environment, or credential material, so the diagnostic is
    safe to retain and display.
    """

    def __init__(self, stage: str, detail: str = "") -> None:
        self.stage = stage
        self.detail = detail
        super().__init__(f"provider containment failed at {stage}")


@dataclass(frozen=True)
class ContainedProcess:
    """A suspended-then-assigned provider and the job that owns its whole tree."""

    proc: Any
    guard: "JobObjectGuard"
    pid: int
    mode: str
    resume_previous_count: int


# Sanitized in-process diagnostic evidence: (stage, epoch_seconds). No secrets, no argv.
_CONTAINMENT_FAILURES: list[tuple[str, float]] = []


def containment_failure_log() -> tuple[tuple[str, float], ...]:
    """Return a copy of the redaction-free containment failure diagnostics."""
    return tuple(_CONTAINMENT_FAILURES)


def _record_failure(stage: str) -> None:
    _CONTAINMENT_FAILURES.append((stage, time.time()))


class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_ulonglong),
        ("WriteOperationCount", ctypes.c_ulonglong),
        ("OtherOperationCount", ctypes.c_ulonglong),
        ("ReadTransferCount", ctypes.c_ulonglong),
        ("WriteTransferCount", ctypes.c_ulonglong),
        ("OtherTransferCount", ctypes.c_ulonglong),
    ]


class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_longlong),
        ("PerJobUserTimeLimit", ctypes.c_longlong),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", _IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class _THREADENTRY32(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ThreadID", wintypes.DWORD),
        ("th32OwnerProcessID", wintypes.DWORD),
        ("tpBasePrio", wintypes.LONG),
        ("tpDeltaPrio", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
    ]


class _PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", ctypes.c_wchar * 260),
    ]


class JobObjectGuard:
    """Windows Job Object that reaps an entire provider process tree on close.

    Construction and every Win32 call are best-effort at the OS layer, but the caller
    (:func:`create_contained_process`) treats unavailability as a fail-closed condition.
    ``available`` reports OS API reachability; ``containment_supported`` also requires a
    Windows build with nested-job support.

    Breakaway is explicitly locked OFF: the job is created with KILL_ON_JOB_CLOSE only,
    never with BREAKAWAY_OK or SILENT_BREAKAWAY_OK, and the effective flags are queried
    back from Windows before any provider is resumed.
    """

    def __init__(self) -> None:
        self._kernel32 = None
        self._handle = None
        self._assigned: set[int] = set()
        self.available = False
        self.containment_supported = False
        self.limitation_reason = ""
        self.limit_flags = 0
        if not IS_WINDOWS:
            self.limitation_reason = "non-windows platform has no Job Object guarantee"
            return
        # Nested-job capability gate (documented platform limitation).
        try:
            build = int(sys.getwindowsversion().build)
        except (AttributeError, ValueError, OSError):
            build = 0
        if build < NESTED_JOBS_MIN_BUILD:
            self.limitation_reason = (
                f"Windows build {build} predates nested Job Objects ({NESTED_JOBS_MIN_BUILD})"
            )
            return
        try:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.CreateJobObjectW.restype = wintypes.HANDLE
            k32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
            handle = k32.CreateJobObjectW(None, None)
            if not handle or handle == INVALID_HANDLE_VALUE:
                self.limitation_reason = "CreateJobObjectW failed"
                return
            info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
            # Explicitly KILL_ON_JOB_CLOSE only: breakaway limits stay unset (locked off).
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            k32.SetInformationJobObject.argtypes = [
                wintypes.HANDLE, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD]
            if not k32.SetInformationJobObject(
                    handle, JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                    ctypes.byref(info), ctypes.sizeof(info)):
                k32.CloseHandle(handle)
                self.limitation_reason = "SetInformationJobObject failed"
                return
            self._kernel32, self._handle = k32, handle
            self.available = True
            self.containment_supported = True
            self.limit_flags = int(info.BasicLimitInformation.LimitFlags)
        except (AttributeError, OSError, ValueError) as exc:
            # Unsupported environment: the argv-based tree terminator remains authoritative.
            if self._handle:
                try:
                    ctypes.windll.kernel32.CloseHandle(self._handle)
                except Exception:
                    pass
            self._handle = None
            self.available = False
            self.limitation_reason = f"Job Object API unavailable: {type(exc).__name__}"

    @property
    def breakaway_locked(self) -> bool:
        """True when neither silent nor explicit breakaway is permitted by the job."""
        return not bool(self.limit_flags & (
            JOB_OBJECT_LIMIT_BREAKAWAY_OK | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK))

    def verify_breakaway_locked(self) -> bool:
        """Query Windows for the effective limit flags and confirm breakaway is locked off."""
        if not self.available or not self._handle or not self._kernel32:
            return False
        try:
            info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
            needed = wintypes.DWORD()
            self._kernel32.QueryInformationJobObject.argtypes = [
                wintypes.HANDLE, wintypes.DWORD, wintypes.LPVOID,
                wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
            ok = bool(self._kernel32.QueryInformationJobObject(
                self._handle, JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                ctypes.byref(info), ctypes.sizeof(info), ctypes.byref(needed)))
            if not ok:
                return False
            self.limit_flags = int(info.BasicLimitInformation.LimitFlags)
            return bool(self.limit_flags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) and self.breakaway_locked
        except (OSError, ValueError, AttributeError):
            return False

    def assign(self, pid: int) -> bool:
        """Assign a process (and its future descendants) to this job."""
        if not self.available or pid in self._assigned:
            return False
        try:
            k32 = self._kernel32
            k32.OpenProcess.restype = wintypes.HANDLE
            k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            proc = k32.OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, False, int(pid))
            if not proc:
                return False
            try:
                k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
                ok = bool(k32.AssignProcessToJobObject(self._handle, proc))
            finally:
                k32.CloseHandle(proc)
            if ok:
                self._assigned.add(int(pid))
            return ok
        except (OSError, ValueError, AttributeError):
            return False

    def assigned_pids(self) -> tuple[int, ...]:
        return tuple(sorted(self._assigned))

    def contains(self, pid: int) -> bool:
        """Win32 IsProcessInJob check: is ``pid`` actually inside THIS job right now?"""
        if not self.available or not self._handle or not self._kernel32:
            return False
        try:
            k32 = self._kernel32
            k32.OpenProcess.restype = wintypes.HANDLE
            k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            proc = k32.OpenProcess(0x1000, False, int(pid))  # QUERY_LIMITED_INFORMATION
            if not proc:
                return False
            try:
                k32.IsProcessInJob.argtypes = [wintypes.HANDLE, wintypes.HANDLE,
                                               ctypes.POINTER(wintypes.BOOL)]
                result = wintypes.BOOL()
                ok = bool(k32.IsProcessInJob(proc, self._handle, ctypes.byref(result)))
                return ok and bool(result.value)
            finally:
                k32.CloseHandle(proc)
        except (OSError, ValueError, AttributeError):
            return False

    def terminate_all(self) -> int:
        """Kill every process in the job; returns the number of assigned roots."""
        if not self.available or not self._assigned:
            return 0
        count = len(self._assigned)
        try:
            self._kernel32.TerminateJobObject(self._handle, 1)
        except (OSError, ValueError, AttributeError):
            pass
        self._assigned.clear()
        return count

    def close_handle_only(self) -> None:
        """Close ONLY the job handle, proving KILL_ON_JOB_CLOSE reaps descendants.

        Internal/evidence use: normal callers use ``close()``, which terminates first.
        """
        if self._handle and self._kernel32:
            try:
                self._kernel32.CloseHandle(self._handle)
            except (OSError, ValueError, AttributeError):
                pass
            self._handle = None
        self.available = False
        self.containment_supported = False
        self._assigned.clear()

    def close(self) -> None:
        """Close the job handle; KILL_ON_JOB_CLOSE reaps any remaining descendants."""
        self.terminate_all()
        if self._handle and self._kernel32:
            try:
                self._kernel32.CloseHandle(self._handle)
            except (OSError, ValueError, AttributeError):
                pass
            self._handle = None
        self.available = False
        self.containment_supported = False

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()


def _new_job_guard() -> JobObjectGuard:
    """Seam for deterministic job-creation-failure tests."""
    return JobObjectGuard()


def _main_thread_handle(k32: Any, pid: int) -> Optional[int]:
    """Find the main thread of a freshly created suspended process.

    CPython closes the thread handle returned by CreateProcess, so we reopen the only
    thread that exists at creation time via the documented Toolhelp snapshot API.
    """
    k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    snapshot = k32.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
    if not snapshot or snapshot == INVALID_HANDLE_VALUE:
        return None
    try:
        entry = _THREADENTRY32()
        entry.dwSize = ctypes.sizeof(_THREADENTRY32)
        k32.Thread32First.argtypes = [wintypes.HANDLE, ctypes.POINTER(_THREADENTRY32)]
        k32.Thread32Next.argtypes = [wintypes.HANDLE, ctypes.POINTER(_THREADENTRY32)]
        if not k32.Thread32First(snapshot, ctypes.byref(entry)):
            return None
        while True:
            if int(entry.th32OwnerProcessID) == int(pid):
                k32.OpenThread.restype = wintypes.HANDLE
                k32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
                handle = k32.OpenThread(THREAD_SUSPEND_RESUME, False, entry.th32ThreadID)
                return handle or None
            if not k32.Thread32Next(snapshot, ctypes.byref(entry)):
                return None
    finally:
        k32.CloseHandle(snapshot)


def _resume_main_thread(pid: int) -> Optional[int]:
    """Resume the suspended main thread. Returns its previous suspend count, or None."""
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = _main_thread_handle(k32, pid)
        if not handle:
            return None
        try:
            k32.ResumeThread.restype = wintypes.DWORD
            k32.ResumeThread.argtypes = [wintypes.HANDLE]
            previous = k32.ResumeThread(handle)
            if previous == ctypes.c_ulong(-1).value:
                return None
            return int(previous)
        finally:
            k32.CloseHandle(handle)
    except (OSError, ValueError, AttributeError):
        return None


def _abort_suspended_process(proc: Any, guard: Any) -> None:
    """Terminate a never-resumed provider and close every handle. Idempotent-safe."""
    if proc is not None:
        try:
            terminate_process_tree(int(proc.pid))
        except Exception:
            pass
        try:
            kill = getattr(proc, "kill", None)
            if kill is not None:
                kill()
        except Exception:
            pass
        try:
            proc.wait(timeout=5)
        except Exception:
            pass
    if guard is not None:
        for name in ("terminate_all", "close"):
            method = getattr(guard, name, None)
            if method is None:
                continue
            try:
                method()
            except Exception:
                pass


def create_contained_process(
    argv: Iterable[str],
    *,
    stdout: Any = subprocess.PIPE,
    stderr: Any = subprocess.DEVNULL,
    extra_creationflags: int = 0,
    popen_factory: Any = None,
    env: Any = None,
    cwd: Any = None,
) -> ContainedProcess:
    """Create a Windows provider under Job Object containment BEFORE any code executes.

    Returns :class:`ContainedProcess` only after the suspended process has been assigned
    to a verified, breakaway-locked job and successfully resumed. Every other outcome
    terminates the process, closes handles, records a sanitized diagnostic, and raises
    :class:`ContainmentFailure`. This function NEVER returns an uncontained process.
    """
    if not IS_WINDOWS:
        _record_failure("platform")
        raise ContainmentFailure("platform", "no Windows Job Object guarantee on this platform")
    if int(extra_creationflags) & CREATE_BREAKAWAY_FROM_JOB:
        _record_failure("breakaway_request")
        raise ContainmentFailure("breakaway_request", "CREATE_BREAKAWAY_FROM_JOB is not permitted")

    guard: Any = None
    proc: Any = None
    previous: Optional[int] = None
    try:
        guard = _new_job_guard()
        if guard is None or not getattr(guard, "available", False):
            raise ContainmentFailure("job_create", "Job Object creation failed")
        if not getattr(guard, "containment_supported", False):
            raise ContainmentFailure(
                "platform_limitation", getattr(guard, "limitation_reason", "unsupported platform"))
        if not guard.verify_breakaway_locked():
            raise ContainmentFailure("breakaway_flags", "breakaway limits are not locked")

        popen = popen_factory or subprocess.Popen
        popen_kwargs = dict(stdout=stdout, stderr=stderr,
                            creationflags=CREATE_SUSPENDED | int(extra_creationflags))
        if env is not None:
            popen_kwargs["env"] = env
        if cwd is not None:
            popen_kwargs["cwd"] = cwd
        proc = popen(list(argv), **popen_kwargs)

        # The provider is still suspended here: not a single instruction has executed.
        if not guard.assign(proc.pid):
            raise ContainmentFailure("assign", "AssignProcessToJobObject failed")
        if not guard.verify_breakaway_locked():
            raise ContainmentFailure("breakaway_verify", "breakaway limits changed before resume")
        previous = _resume_main_thread(proc.pid)
        if previous is None:
            raise ContainmentFailure("resume", "ResumeThread failed")
    except ContainmentFailure as exc:
        _record_failure(exc.stage)
        _abort_suspended_process(proc, guard)
        raise
    except Exception:
        _record_failure("create")
        _abort_suspended_process(proc, guard)
        # Deliberately do not echo the exception text: it may contain argv/credentials.
        raise ContainmentFailure("create", "process creation failed") from None

    return ContainedProcess(
        proc=proc, guard=guard, pid=int(proc.pid),
        mode="windows-job-suspended", resume_previous_count=previous,
    )


def _pid_alive(pid: int) -> bool:
    """Best-effort liveness check without signalling the process.

    On Windows an OpenProcess handle can still be obtained for a terminated process that
    has not been reaped yet, so the exit code is checked explicitly (259 = STILL_ACTIVE).
    """
    try:
        if IS_WINDOWS:
            k32 = ctypes.windll.kernel32
            k32.OpenProcess.restype = wintypes.HANDLE
            k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            handle = k32.OpenProcess(0x1000, False, int(pid))  # PROCESS_QUERY_LIMITED_INFORMATION
            if not handle:
                return False
            try:
                code = wintypes.DWORD()
                k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
                k32.GetExitCodeProcess(handle, ctypes.byref(code))
                return code.value == 259  # STILL_ACTIVE
            finally:
                k32.CloseHandle(handle)
        os.kill(int(pid), 0)
        return True
    except (OSError, ValueError, AttributeError):
        return False


def _windows_process_parents() -> dict[int, int]:
    """One Toolhelp process snapshot as a {pid: parent_pid} map. Best-effort, never raises."""
    parents: dict[int, int] = {}
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        snapshot = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        if not snapshot or snapshot == INVALID_HANDLE_VALUE:
            return parents
        try:
            entry = _PROCESSENTRY32W()
            entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
            k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
            k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
            if not k32.Process32FirstW(snapshot, ctypes.byref(entry)):
                return parents
            while True:
                parents[int(entry.th32ProcessID)] = int(entry.th32ParentProcessID)
                if not k32.Process32NextW(snapshot, ctypes.byref(entry)):
                    break
        finally:
            k32.CloseHandle(snapshot)
    except (OSError, ValueError, AttributeError):
        pass
    return parents


def _descendant_pids(pid: int, limit: int = 512) -> list[int]:
    """Descendants of ``pid`` in BFS order, from OS parent-PID linkage.

    Needed when the root already exited: ``taskkill /T`` cannot anchor a tree walk on a
    dead PID, but a process snapshot still records every live process's parent, so a
    grandchild that outlived the root (e.g. holding inherited output pipes) is reachable.
    Bounded by ``limit``; a reused parent PID can at worst match unrelated processes —
    the same trust model ``taskkill /T`` itself uses. Never raises."""
    pid = int(pid)
    try:
        if IS_WINDOWS:
            parents = _windows_process_parents()
        else:
            parents = {}
            for entry in os.listdir("/proc"):
                if not entry.isdigit():
                    continue
                try:
                    with open(f"/proc/{entry}/stat", "r", encoding="utf-8",
                              errors="replace") as handle:
                        stat = handle.read()
                    # comm (field 2) may contain spaces/parens: parse after the last ')'.
                    ppid = int(stat.rsplit(")", 1)[1].split()[1])
                    parents[int(entry)] = ppid
                except (OSError, ValueError, IndexError):
                    continue
    except Exception:
        return []
    children: dict[int, list[int]] = {}
    for child, parent in parents.items():
        children.setdefault(parent, []).append(child)
    out: list[int] = []
    queue = [pid]
    seen = {pid}
    while queue and len(out) < limit:
        current = queue.pop(0)
        for child in children.get(current, ()):
            if child in seen:
                continue
            seen.add(child)
            out.append(child)
            queue.append(child)
    return out


def terminate_process_tree(pid: int, root_already_dead: bool = False) -> bool:
    """Terminate ``pid`` and all of its descendants. Returns True when no live root remains.

    ``taskkill /T /F`` (Windows) and ``killpg`` (POSIX) terminate the tree; a direct root
    signal is always attempted as the final step so a missing group still reaps the root.
    When the root has already exited, descendants are enumerated from parent-PID linkage
    and each subtree terminated, so a grandchild outliving the root is still reaped.
    """
    pid = int(pid)
    if IS_WINDOWS:
        try:
            subprocess.run(
                ["taskkill", "/T", "/F", "/PID", str(pid)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=10, check=False,
            )
        except (OSError, subprocess.SubprocessError):
            pass  # fall through to the direct root termination below
        try:
            k32 = ctypes.windll.kernel32
            k32.OpenProcess.restype = wintypes.HANDLE
            k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            handle = k32.OpenProcess(0x0001, False, pid)  # PROCESS_TERMINATE
            if handle:
                k32.TerminateProcess(handle, 1)
                k32.CloseHandle(handle)
        except (OSError, ValueError, AttributeError):
            pass
        if root_already_dead or not _pid_alive(pid):
            # Dead roots cannot anchor taskkill /T: reap each recorded descendant
            # subtree (parents first; /T on an already-dead child is a harmless no-op).
            for child in _descendant_pids(pid):
                try:
                    subprocess.run(
                        ["taskkill", "/T", "/F", "/PID", str(child)],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                        timeout=10, check=False,
                    )
                except (OSError, subprocess.SubprocessError):
                    pass
    else:
        try:
            os.killpg(os.getpgid(pid), signal.SIGKILL)
        except (OSError, ValueError):
            pass
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
        if root_already_dead or not _pid_alive(pid):
            for child in _descendant_pids(pid):
                try:
                    os.kill(child, signal.SIGKILL)
                except OSError:
                    pass
    # A root that had already exited before termination is not an orphan leak.
    if root_already_dead:
        return True
    # taskkill/killpg are asynchronous: allow a short bounded settle before declaring
    # failure. This never blocks indefinitely (1 s ceiling).
    for _ in range(20):
        if not _pid_alive(pid):
            return True
        time.sleep(0.05)
    return False


def terminate_many(pids: Iterable[int]) -> dict[int, bool]:
    """Terminate several trees; returns a per-root success map."""
    return {int(pid): terminate_process_tree(pid) for pid in pids}
