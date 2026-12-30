"""Read-only Windows DACL inspection for the Phase 2E W6 dummy-file test.

This module reads a file or directory DACL and returns the SIDs it contains.
It never writes an ACL itself; the test applies the documented procedure with
``icacls`` to a **dummy path under pytest's tmp_path only** and then reads the
result back with this module.

Nothing here opens, reads or writes a real secrets file, and nothing here
touches ``J:\\AEGIS`` or any host path outside the caller-supplied dummy path.
"""
from __future__ import annotations

import ctypes
import sys
from ctypes import wintypes

IS_WINDOWS = sys.platform == "win32"

SE_FILE_OBJECT = 1
DACL_SECURITY_INFORMATION = 0x00000004
TOKEN_QUERY = 0x0008
TOKEN_USER_INFORMATION_CLASS = 1

ACCESS_ALLOWED_ACE_TYPE = 0
ACCESS_DENIED_ACE_TYPE = 1
INHERITED_ACE = 0x10

#: Broad principals a secrets path must not grant access to.
BROAD_SIDS = frozenset({
    "S-1-1-0",        # Everyone
    "S-1-5-32-545",   # BUILTIN\Users
    "S-1-5-11",       # Authenticated Users
    "S-1-5-4",        # INTERACTIVE
    "S-1-2-0",        # LOCAL
})

if IS_WINDOWS:
    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
else:  # pragma: no cover - the suite is skipped on non-Windows
    _advapi32 = None
    _kernel32 = None


class _ACL(ctypes.Structure):
    _fields_ = [
        ("AclRevision", ctypes.c_ubyte),
        ("Sbz1", ctypes.c_ubyte),
        ("AclSize", ctypes.c_ushort),
        ("AceCount", ctypes.c_ushort),
        ("Sbz2", ctypes.c_ushort),
    ]


class _ACE_HEADER(ctypes.Structure):
    _fields_ = [
        ("AceType", ctypes.c_ubyte),
        ("AceFlags", ctypes.c_ubyte),
        ("AceSize", ctypes.c_ushort),
    ]


def _install_signatures():
    if not IS_WINDOWS:
        return
    _advapi32.GetNamedSecurityInfoW.argtypes = [
        wintypes.LPWSTR, ctypes.c_int, wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    _advapi32.GetNamedSecurityInfoW.restype = wintypes.DWORD
    _advapi32.GetAce.argtypes = [
        ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p),
    ]
    _advapi32.GetAce.restype = wintypes.BOOL
    _advapi32.ConvertSidToStringSidW.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR),
    ]
    _advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    _advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    _advapi32.GetTokenInformation.restype = wintypes.BOOL
    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.LocalFree.restype = ctypes.c_void_p
    _kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    _kernel32.OpenProcessToken.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE),
    ]
    _kernel32.OpenProcessToken.restype = wintypes.BOOL
    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL


_install_signatures()


def sid_to_string(sid: ctypes.c_void_p) -> str:
    out = wintypes.LPWSTR()
    if not _advapi32.ConvertSidToStringSidW(sid, ctypes.byref(out)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return out.value
    finally:
        _kernel32.LocalFree(out)


def dacl_aces(path) -> list[tuple[str, bool, int]]:
    """Return ``[(sid, inherited, ace_type)]`` for every ACE in the DACL."""
    if not IS_WINDOWS:
        raise RuntimeError("DACL inspection requires Windows")
    security_descriptor = ctypes.c_void_p()
    dacl = ctypes.c_void_p()
    owner = ctypes.c_void_p()
    group = ctypes.c_void_p()
    sacl = ctypes.c_void_p()
    rc = _advapi32.GetNamedSecurityInfoW(
        str(path), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
        ctypes.byref(owner), ctypes.byref(group), ctypes.byref(dacl),
        ctypes.byref(sacl), ctypes.byref(security_descriptor))
    if rc != 0:
        raise ctypes.WinError(rc)
    try:
        if not dacl:
            return []
        acl = ctypes.cast(dacl, ctypes.POINTER(_ACL)).contents
        aces: list[tuple[str, bool, int]] = []
        for index in range(acl.AceCount):
            ace = ctypes.c_void_p()
            if not _advapi32.GetAce(dacl, index, ctypes.byref(ace)):
                break
            header = ctypes.cast(ace, ctypes.POINTER(_ACE_HEADER)).contents
            if header.AceType not in (ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE):
                continue
            # ACE_HEADER (4 bytes) + ACCESS_MASK (4 bytes), then the SID.
            sid = ctypes.c_void_p(ace.value + 8)
            aces.append((sid_to_string(sid),
                         bool(header.AceFlags & INHERITED_ACE),
                         header.AceType))
        return aces
    finally:
        if security_descriptor.value:
            _kernel32.LocalFree(security_descriptor)


def allowed_sids(path) -> set[str]:
    return {sid for sid, _inherited, ace_type in dacl_aces(path)
            if ace_type == ACCESS_ALLOWED_ACE_TYPE}


def over_permissive_sids(path) -> set[str]:
    """Allow ACEs that grant a broad principal — the finding W6 must prevent."""
    return allowed_sids(path) & BROAD_SIDS


def current_user_sid() -> str:
    if not IS_WINDOWS:
        raise RuntimeError("token inspection requires Windows")
    token = wintypes.HANDLE()
    if not _kernel32.OpenProcessToken(
            _kernel32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(token)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        size = wintypes.DWORD(0)
        _advapi32.GetTokenInformation(
            token, TOKEN_USER_INFORMATION_CLASS, None, 0, ctypes.byref(size))
        if not size.value:
            raise ctypes.WinError(ctypes.get_last_error())
        buffer = ctypes.create_string_buffer(size.value)
        if not _advapi32.GetTokenInformation(
                token, TOKEN_USER_INFORMATION_CLASS, buffer, size,
                ctypes.byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
        # TOKEN_USER begins with SID_AND_ATTRIBUTES { PSID Sid; DWORD Attributes; }.
        sid = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_void_p))[0]
        return sid_to_string(ctypes.c_void_p(sid))
    finally:
        _kernel32.CloseHandle(token)
