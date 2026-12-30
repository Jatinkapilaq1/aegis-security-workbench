"""At-rest protection for Local Agent enrollment secrets (P5-01).

The agent registry must be able to verify an HMAC credential after a restart, so the
secret cannot be stored as a one-way hash.  This module therefore wraps the secret with
an operating-system key store before it is written to SQLite:

* ``dpapi-user`` (default on Windows) - ``CryptProtectData`` with the per-user DPAPI
  master key and an AEGIS-specific entropy value.  Ciphertext is bound to the Windows
  account that enrolled the agent.  This is real OS-backed protection, but it is *not*
  hardware-backed: an attacker who already controls the user's logon session can call
  ``CryptUnprotectData`` exactly as AEGIS does.  The honest status string says so.
* ``plaintext`` - explicit development fallback when DPAPI is unavailable (non-Windows
  or a disabled backend).  The status reports ``protected: false``; nothing pretends
  this is equivalent to OS or hardware protection.  WP-07 refuses this backend in
  production, whether requested explicitly or reached as a fallback, and emits a
  visible warning whenever the development fallback is used.

Stored values are self-describing: ``enc:v1:dpapi:<base64>``.  Rows written by older
builds contain the bare secret and are re-wrapped lazily, in place, the first time the
agent authenticates successfully.  That is a non-destructive update of the same row
(the credential value is unchanged), not a bulk migration.
"""
from __future__ import annotations

import base64
import ctypes
import os
import warnings
from typing import Any, Dict, Optional

from config import settings

WRAP_PREFIX = "enc:v1:"
DPAPI_MARKER = WRAP_PREFIX + "dpapi:"
_ENTROPY = b"aegis.local_agent.v1"
_CRYPTPROTECT_UI_FORBIDDEN = 0x1
_CRYPTPROTECT_LOCAL_MACHINE = 0x4


class SecretProtectionError(RuntimeError):
    """The wrapped secret could not be protected or recovered."""


class SecretProtector:
    """Base protector: identity transform, explicitly reported as unprotected."""

    backend = "plaintext"
    protected = False
    scope = "none"

    def wrap(self, secret: str) -> str:
        return str(secret)

    def unwrap(self, stored: str) -> str:
        return str(stored)

    def is_wrapped(self, stored: str) -> bool:
        return False

    def status(self) -> Dict[str, Any]:
        return {
            "backend": self.backend,
            "protected": self.protected,
            "scope": self.scope,
            "detail": "Enrollment secrets are stored unprotected; use only for "
                      "development. Production deployments require an OS-backed backend.",
        }


class _DataBlob(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_uint32),
                ("pbData", ctypes.POINTER(ctypes.c_char))]


def _blob(data: bytes) -> _DataBlob:
    buffer = ctypes.create_string_buffer(data, len(data))
    return _DataBlob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char)))


def _blob_bytes(blob: _DataBlob) -> bytes:
    if not blob.pbData or not blob.cbData:
        return b""
    return ctypes.string_at(blob.pbData, blob.cbData)


class DpapiProtector(SecretProtector):
    """Windows DPAPI protector (per-user by default, per-machine when configured)."""

    backend = "dpapi"

    def __init__(self, scope: str = "user"):
        if os.name != "nt":
            raise SecretProtectionError("DPAPI is only available on Windows")
        self.scope = "machine" if str(scope).lower() == "machine" else "user"
        self.protected = True
        self._crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
        self._kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._crypt32.CryptProtectData.restype = ctypes.c_int
        self._crypt32.CryptUnprotectData.restype = ctypes.c_int
        self._kernel32.LocalFree.restype = ctypes.c_void_p

    @property
    def backend_name(self) -> str:
        return f"dpapi-{self.scope}"

    def _flags(self) -> int:
        flags = _CRYPTPROTECT_UI_FORBIDDEN
        if self.scope == "machine":
            flags |= _CRYPTPROTECT_LOCAL_MACHINE
        return flags

    def wrap(self, secret: str) -> str:
        if not secret:
            raise SecretProtectionError("cannot protect an empty secret")
        data_in = _blob(str(secret).encode("utf-8"))
        entropy = _blob(_ENTROPY)
        data_out = _DataBlob()
        ok = self._crypt32.CryptProtectData(
            ctypes.byref(data_in), None, ctypes.byref(entropy), None, None,
            self._flags(), ctypes.byref(data_out))
        if not ok:
            raise SecretProtectionError(
                f"CryptProtectData failed (error {ctypes.get_last_error()})")
        try:
            wrapped = _blob_bytes(data_out)
        finally:
            if data_out.pbData:
                self._kernel32.LocalFree(data_out.pbData)
        if not wrapped:
            raise SecretProtectionError("CryptProtectData returned an empty blob")
        return DPAPI_MARKER + base64.urlsafe_b64encode(wrapped).decode("ascii")

    def unwrap(self, stored: str) -> str:
        text = str(stored or "")
        if not text.startswith(DPAPI_MARKER):
            # Legacy plaintext row: readable, and reported as such by is_wrapped().
            return text
        try:
            raw = base64.urlsafe_b64decode(text[len(DPAPI_MARKER):].encode("ascii"))
        except (ValueError, TypeError) as exc:
            raise SecretProtectionError("wrapped secret is not valid base64") from exc
        data_in = _blob(raw)
        entropy = _blob(_ENTROPY)
        data_out = _DataBlob()
        ok = self._crypt32.CryptUnprotectData(
            ctypes.byref(data_in), None, ctypes.byref(entropy), None, None,
            self._flags(), ctypes.byref(data_out))
        if not ok:
            raise SecretProtectionError(
                f"CryptUnprotectData failed (error {ctypes.get_last_error()})")
        try:
            plain = _blob_bytes(data_out)
        finally:
            if data_out.pbData:
                self._kernel32.LocalFree(data_out.pbData)
        try:
            return plain.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise SecretProtectionError("unwrapped secret is not UTF-8") from exc

    def is_wrapped(self, stored: str) -> bool:
        return str(stored or "").startswith(DPAPI_MARKER)

    def status(self) -> Dict[str, Any]:
        return {
            "backend": self.backend_name,
            "protected": True,
            "scope": self.scope,
            "detail": (
                "Enrollment secrets are encrypted at rest with Windows DPAPI bound to "
                f"the {self.scope} account. This is OS-backed protection, not "
                "hardware-backed key storage; any process running as that account can "
                "request decryption through the same API."),
        }


_DEFAULT: Optional[SecretProtector] = None


def resolve_protector(backend: Optional[str] = None,
                      scope: Optional[str] = None) -> SecretProtector:
    """Build the configured protector, refusing plaintext in production.

    ``AEGIS_AGENT_SECRET_BACKEND=dpapi|plaintext`` selects the backend;
    ``AEGIS_AGENT_SECRET_SCOPE=user|machine`` selects the DPAPI scope.  Production
    (``AEGIS_ENV=production``) refuses the plaintext backend whether it was requested
    explicitly or reached as an unavailable-DPAPI fallback, so a plaintext store can
    never be mistaken for a protected production deployment.  Development/non-Windows
    keeps the fallback but emits a visible warning and reports ``protected: false``
    through the status surface.  No KMS/HSM interface exists in this release.
    """
    backend = (backend if backend is not None
               else getattr(settings, "AGENT_SECRET_BACKEND", "dpapi")).strip().lower()
    scope = (scope if scope is not None
             else getattr(settings, "AGENT_SECRET_SCOPE", "user")).strip().lower()
    production = getattr(settings, "AEGIS_ENV", "") == "production"
    if backend in ("plaintext", "none", "off"):
        if production:
            raise SecretProtectionError(
                "plaintext agent-secret backend is refused in production; "
                "configure an OS-backed backend (dpapi)")
        warnings.warn(
            "AEGIS agent secrets are stored in plaintext (development fallback); "
            "never use this backend in production.",
            RuntimeWarning, stacklevel=2)
        return SecretProtector()
    try:
        return DpapiProtector(scope=scope)
    except (SecretProtectionError, OSError, AttributeError) as exc:
        if production:
            raise SecretProtectionError(
                "no OS-backed agent-secret backend is available; production refuses "
                "the plaintext fallback") from exc
        warnings.warn(
            "DPAPI is unavailable; AEGIS agent secrets fall back to plaintext "
            "(development only; status reports protected=false).",
            RuntimeWarning, stacklevel=2)
        return SecretProtector()


def default_protector() -> SecretProtector:
    global _DEFAULT
    if _DEFAULT is None:
        _DEFAULT = resolve_protector()
    return _DEFAULT


def reset_for_tests() -> None:
    global _DEFAULT
    _DEFAULT = None
