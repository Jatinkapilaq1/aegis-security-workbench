"""Mission 6.1 cryptographic core: protected keys and vetted AEAD encryption.

What is real here
-----------------
* Key protection uses Windows DPAPI (``CryptProtectData`` / ``CryptUnprotectData``)
  through ``ctypes`` when running on Windows.  That is genuine OS-backed protection
  bound to the current user (or machine) account.  It is NOT hardware-backed, NOT a
  KMS and NOT an HSM: any process running as that account can call the same API.
  The status surface says exactly that.
* Production backup encryption uses AES-256-GCM from the maintained ``cryptography``
  package.  Keys are 256-bit values from the protected keystore, nonces are unique
  96-bit CSPRNG values from ``secrets.token_bytes``, and backup metadata is supplied
  as AEAD associated data.  No custom cipher, KDF, MAC or nonce scheme is used.
* The earlier ABE1 HMAC composition remains only as an explicitly restricted legacy
  compatibility primitive.  It is not selected by the production backup path and is
  not represented as AES-GCM.
* Every key has an id and a version.  The raw 32-byte key is generated with
  ``secrets.token_bytes`` and is ONLY ever persisted wrapped by the selected
  provider.  The keystore file contains wrapped material and metadata; it never
  contains a raw key, and diagnostics never print one.

Fail-closed policy
------------------
* Production (``AEGIS_ENV=production``) refuses the plaintext development
  provider whether requested explicitly or reached as an unavailable-DPAPI
  fallback.  There is no silent plaintext storage of keys.
* A missing, corrupt, wrong-purpose or otherwise unreadable wrapped key is an
  explicit error; callers must fail closed rather than fall back to an
  unprotected path.
* Non-Windows hosts may use the development provider outside production, but
  its status reports ``protected: false`` and all consumers must surface that
  honestly.  No claim of OS/hardware protection is made for it.
"""
from __future__ import annotations

import base64
import ctypes
import hashlib
import hmac
import json
import os
import secrets
import tempfile
import threading
import time
import warnings
from pathlib import Path
from typing import Any, Dict, Optional

from config import settings

try:  # Mission 6.1: approved, pinned dependency; never bundled or reimplemented.
    import cryptography
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    CRYPTOGRAPHY_VERSION = getattr(cryptography, "__version__", "unknown")
    _AESGCM_IMPORT_ERROR: Optional[str] = None
except Exception as _exc:  # pragma: no cover - exercised only if dependency is absent
    AESGCM = None  # type: ignore[assignment]
    CRYPTOGRAPHY_VERSION = "unavailable"
    _AESGCM_IMPORT_ERROR = f"{type(_exc).__name__}: {_exc}"

RAW_KEY_BYTES = 32
KEY_FORMAT = "aegis-keystore-v1"
SEAL_MAGIC = b"ABE1"
NONCE_BYTES = 16
TAG_BYTES = 32
# AES-256-GCM envelope: magic | format_version | 96-bit nonce | ciphertext||tag.
AESGCM_MAGIC = b"AGM1"
AESGCM_FORMAT_VERSION = 1
AESGCM_NONCE_BYTES = 12
AESGCM_TAG_BYTES = 16
_AESGCM_ALGORITHM = f"aes-256-gcm (cryptography {CRYPTOGRAPHY_VERSION})"
_WRAPPED_PREFIX = "enc:v1:"
_DEV_WRAPPED_MARKER = _WRAPPED_PREFIX + "dev:"
_DPAPI_WRAPPED_MARKER = _WRAPPED_PREFIX + "dpapi:"
_CTR_DOMAIN = b"aegis.m6.ctr\x00"
_TAG_DOMAIN = b"aegis.m6.tag\x00"
_ENTROPY_ROOT = b"aegis.mission6.v1"


class CryptoProtectionError(RuntimeError):
    """Key protection is unavailable or refused by policy."""


class KeyUnavailableError(CryptoProtectionError):
    """A referenced key id is missing, corrupt, or cannot be unwrapped."""


class SealIntegrityError(CryptoProtectionError):
    """Sealed bytes failed format/authentication checks (wrong key or corruption)."""


# ---------------------------------------------------------------------------
# Provider abstraction: key wrapping only.  Providers never see plaintext
# payloads and never expose raw keys through status().
# ---------------------------------------------------------------------------

class KeyProtectionProvider:
    """Base provider: identity wrap, explicitly reported as unprotected."""

    backend = "plaintext"
    protected = False

    def wrap(self, raw: bytes, purpose: str) -> str:
        if not isinstance(raw, (bytes, bytearray)) or not raw:
            raise CryptoProtectionError("cannot wrap empty key material")
        return _DEV_WRAPPED_MARKER + base64.urlsafe_b64encode(bytes(raw)).decode("ascii")

    def unwrap(self, stored: str, purpose: str) -> bytes:
        text = str(stored or "")
        if not text.startswith(_DEV_WRAPPED_MARKER):
            raise KeyUnavailableError("wrapped key is not from the development provider")
        try:
            raw = base64.urlsafe_b64decode(text[len(_DEV_WRAPPED_MARKER):].encode("ascii"))
        except (ValueError, TypeError) as exc:
            raise KeyUnavailableError("wrapped key is not valid base64") from exc
        if not raw:
            raise KeyUnavailableError("wrapped key decoded to empty material")
        return raw

    def status(self) -> Dict[str, Any]:
        return {
            "backend": self.backend,
            "protected": self.protected,
            "detail": (
                "Keys are wrapped with a development-only identity transform. "
                "This is NOT OS-backed or hardware-backed protection and is "
                "refused in production."
            ),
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


class DpapiKeyProvider(KeyProtectionProvider):
    """Windows DPAPI key protector with purpose-specific entropy.

    The entropy value is derived from the key purpose, so a wrapped audit key
    cannot be substituted for a wrapped backup key: unwrap fails with a
    different-purpose entropy even within the same Windows account.
    """

    backend = "dpapi"

    def __init__(self, scope: str = "user"):
        if os.name != "nt":
            raise CryptoProtectionError("DPAPI is only available on Windows")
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
        flags = 0x1  # CRYPTPROTECT_UI_FORBIDDEN
        if self.scope == "machine":
            flags |= 0x4  # CRYPTPROTECT_LOCAL_MACHINE
        return flags

    def _entropy(self, purpose: str) -> bytes:
        return hashlib.sha256(
            _ENTROPY_ROOT + b"." + str(purpose).encode("utf-8")).digest()

    def wrap(self, raw: bytes, purpose: str) -> str:
        if not isinstance(raw, (bytes, bytearray)) or not raw:
            raise CryptoProtectionError("cannot wrap empty key material")
        data_in = _blob(bytes(raw))
        entropy = _blob(self._entropy(purpose))
        data_out = _DataBlob()
        ok = self._crypt32.CryptProtectData(
            ctypes.byref(data_in), None, ctypes.byref(entropy), None, None,
            self._flags(), ctypes.byref(data_out))
        if not ok:
            raise CryptoProtectionError(
                f"CryptProtectData failed (error {ctypes.get_last_error()})")
        try:
            wrapped = _blob_bytes(data_out)
        finally:
            if data_out.pbData:
                self._kernel32.LocalFree(data_out.pbData)
        if not wrapped:
            raise CryptoProtectionError("CryptProtectData returned an empty blob")
        return _DPAPI_WRAPPED_MARKER + base64.urlsafe_b64encode(wrapped).decode("ascii")

    def unwrap(self, stored: str, purpose: str) -> bytes:
        text = str(stored or "")
        if not text.startswith(_DPAPI_WRAPPED_MARKER):
            raise KeyUnavailableError("wrapped key is not from the DPAPI provider")
        try:
            raw_blob = base64.urlsafe_b64decode(text[len(_DPAPI_WRAPPED_MARKER):].encode("ascii"))
        except (ValueError, TypeError) as exc:
            raise KeyUnavailableError("wrapped key is not valid base64") from exc
        data_in = _blob(raw_blob)
        entropy = _blob(self._entropy(purpose))
        data_out = _DataBlob()
        ok = self._crypt32.CryptUnprotectData(
            ctypes.byref(data_in), None, ctypes.byref(entropy), None, None,
            self._flags(), ctypes.byref(data_out))
        if not ok:
            raise KeyUnavailableError(
                f"CryptUnprotectData failed (error {ctypes.get_last_error()})")
        try:
            raw = _blob_bytes(data_out)
        finally:
            if data_out.pbData:
                self._kernel32.LocalFree(data_out.pbData)
        # Length is enforced by Keystore.get_raw for actual key material; the
        # provider itself is a generic byte wrapper and must round-trip any blob.
        return raw

    def status(self) -> Dict[str, Any]:
        return {
            "backend": self.backend_name,
            "protected": True,
            "detail": (
                "Keys are encrypted at rest with Windows DPAPI bound to the "
                f"{self.scope} account, with purpose-specific entropy. This is "
                "OS-backed protection, NOT hardware-backed, KMS or HSM storage; "
                "any process running as that account can call the same API."
            ),
        }


_PROVIDER: Optional[KeyProtectionProvider] = None
_PROVIDER_LOCK = threading.Lock()
# One re-entrant lock per resolved keystore path. Separate Keystore instances in the
# same process (e.g. concurrent backup workers) must not race on the wrapped-key
# file: on Windows, concurrent atomic replaces of the same destination can fail with
# WinError 5 and, worse, a stale in-memory copy could drop a newly generated key.
_KEYSTORE_PATH_LOCKS: Dict[str, threading.RLock] = {}
_KEYSTORE_PATH_LOCKS_GUARD = threading.Lock()


def _keystore_path_lock(path: Path) -> threading.RLock:
    key = str(Path(path).resolve())
    with _KEYSTORE_PATH_LOCKS_GUARD:
        lock = _KEYSTORE_PATH_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _KEYSTORE_PATH_LOCKS[key] = lock
        return lock


def resolve_provider(backend: Optional[str] = None) -> KeyProtectionProvider:
    """Resolve the key-protection provider, refusing plaintext in production."""
    backend = (backend if backend is not None
               else getattr(settings, "KEY_PROTECTION_BACKEND", "dpapi")).strip().lower()
    scope = str(getattr(settings, "KEY_PROTECTION_SCOPE", "user") or "user").strip().lower()
    production = getattr(settings, "AEGIS_ENV", "") == "production"
    if backend in ("plaintext", "none", "off", "dev"):
        if production:
            raise CryptoProtectionError(
                "plaintext key protection is refused in production; configure dpapi")
        warnings.warn(
            "Mission 6 keys use the development plaintext provider; "
            "status reports protected=false. Never use this in production.",
            RuntimeWarning, stacklevel=2)
        return KeyProtectionProvider()
    try:
        return DpapiKeyProvider(scope=scope)
    except (CryptoProtectionError, OSError, AttributeError) as exc:
        if production:
            raise CryptoProtectionError(
                "no OS-backed key protection is available; production refuses "
                "the plaintext fallback") from exc
        warnings.warn(
            "DPAPI is unavailable; Mission 6 keys fall back to the development "
            "plaintext provider (protected=false).",
            RuntimeWarning, stacklevel=2)
        return KeyProtectionProvider()


def default_provider() -> KeyProtectionProvider:
    global _PROVIDER
    with _PROVIDER_LOCK:
        if _PROVIDER is None:
            _PROVIDER = resolve_provider()
        return _PROVIDER


def reset_for_tests() -> None:
    global _PROVIDER
    with _PROVIDER_LOCK:
        _PROVIDER = None


# ---------------------------------------------------------------------------
# Authenticated encryption primitives (HMAC-SHA256 CTR + encrypt-then-MAC).
# ---------------------------------------------------------------------------

def derive_subkey(raw: bytes, label: str) -> bytes:
    if len(raw) != RAW_KEY_BYTES:
        raise CryptoProtectionError("raw key has unexpected length")
    return hmac.new(raw, b"aegis.m6.subkey\x00" + str(label).encode("utf-8"),
                    hashlib.sha256).digest()


def encrypt(raw: bytes, plaintext: bytes, *, nonce: Optional[bytes] = None) -> bytes:
    """Legacy ABE1 compatibility seal. NOT used by the production backup path."""
    if not isinstance(plaintext, (bytes, bytearray)):
        raise CryptoProtectionError("plaintext must be bytes")
    nonce = bytes(nonce) if nonce is not None else secrets.token_bytes(NONCE_BYTES)
    if len(nonce) != NONCE_BYTES:
        raise CryptoProtectionError("nonce has unexpected length")
    enc_key = derive_subkey(raw, "enc/v1")
    mac_key = derive_subkey(raw, "mac/v1")
    data = bytes(plaintext)
    keystream = bytearray()
    counter = 0
    while len(keystream) < len(data):
        keystream.extend(hmac.new(
            enc_key, _CTR_DOMAIN + nonce + counter.to_bytes(8, "big"),
            hashlib.sha256).digest())
        counter += 1
    ciphertext = bytes(b ^ k for b, k in zip(data, keystream))
    tag = hmac.new(mac_key, _TAG_DOMAIN + nonce + ciphertext, hashlib.sha256).digest()
    return SEAL_MAGIC + nonce + tag + ciphertext


def decrypt(raw: bytes, blob: bytes) -> bytes:
    """Verify and decrypt sealed bytes. Wrong key or corruption raises explicitly."""
    blob = bytes(blob or b"")
    header = len(SEAL_MAGIC) + NONCE_BYTES + TAG_BYTES
    if len(blob) < header or blob[:len(SEAL_MAGIC)] != SEAL_MAGIC:
        raise SealIntegrityError("sealed payload has an invalid format")
    nonce = blob[len(SEAL_MAGIC):len(SEAL_MAGIC) + NONCE_BYTES]
    tag = blob[len(SEAL_MAGIC) + NONCE_BYTES:header]
    ciphertext = blob[header:]
    mac_key = derive_subkey(raw, "mac/v1")
    expected = hmac.new(mac_key, _TAG_DOMAIN + nonce + ciphertext,
                        hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise SealIntegrityError("sealed payload failed authentication (wrong key or corruption)")
    enc_key = derive_subkey(raw, "enc/v1")
    keystream = bytearray()
    counter = 0
    while len(keystream) < len(ciphertext):
        keystream.extend(hmac.new(
            enc_key, _CTR_DOMAIN + nonce + counter.to_bytes(8, "big"),
            hashlib.sha256).digest())
        counter += 1
    return bytes(c ^ k for c, k in zip(ciphertext, keystream))


# ---------------------------------------------------------------------------
# Mission 6.1: vetted AES-256-GCM AEAD (cryptography package).  This is the only
# encryption primitive used by the production backup path.
# ---------------------------------------------------------------------------

def aesgcm_available() -> bool:
    return AESGCM is not None


def require_aesgcm() -> None:
    """Fail closed when the approved AEAD implementation is unavailable."""
    if AESGCM is None:
        raise CryptoProtectionError(
            "AES-256-GCM is unavailable; refusing to encrypt or decrypt backups "
            f"({_AESGCM_IMPORT_ERROR}). Install the pinned cryptography package.")


def encrypt_aesgcm(raw: bytes, plaintext: bytes, *, aad: bytes = b"",
                   nonce: Optional[bytes] = None) -> bytes:
    """Seal bytes with AES-256-GCM. Format: AGM1|version|nonce|ciphertext||tag."""
    require_aesgcm()
    if not isinstance(raw, (bytes, bytearray)) or len(raw) != RAW_KEY_BYTES:
        raise CryptoProtectionError("AES-256-GCM requires a 32-byte raw key")
    if not isinstance(plaintext, (bytes, bytearray)):
        raise CryptoProtectionError("plaintext must be bytes")
    nonce_bytes = bytes(nonce) if nonce is not None else secrets.token_bytes(
        AESGCM_NONCE_BYTES)
    if len(nonce_bytes) != AESGCM_NONCE_BYTES:
        raise CryptoProtectionError("AES-GCM nonce must be exactly 96 bits")
    aad_bytes = b"" if aad is None else bytes(aad)
    sealed = AESGCM(bytes(raw)).encrypt(nonce_bytes, bytes(plaintext), aad_bytes)
    return (AESGCM_MAGIC + bytes([AESGCM_FORMAT_VERSION]) + nonce_bytes + sealed)


def decrypt_aesgcm(raw: bytes, blob: bytes, *, aad: bytes = b"") -> bytes:
    """Verify and decrypt an AES-256-GCM envelope. Wrong key/corruption fails closed."""
    require_aesgcm()
    if not isinstance(raw, (bytes, bytearray)) or len(raw) != RAW_KEY_BYTES:
        raise CryptoProtectionError("AES-256-GCM requires a 32-byte raw key")
    data = bytes(blob or b"")
    header = len(AESGCM_MAGIC) + 1 + AESGCM_NONCE_BYTES + AESGCM_TAG_BYTES
    if len(data) < header or data[:len(AESGCM_MAGIC)] != AESGCM_MAGIC:
        raise SealIntegrityError("AES-GCM payload has an invalid envelope format")
    version = data[len(AESGCM_MAGIC)]
    if version != AESGCM_FORMAT_VERSION:
        raise SealIntegrityError("AES-GCM payload uses an unsupported format version")
    nonce = data[len(AESGCM_MAGIC) + 1:len(AESGCM_MAGIC) + 1 + AESGCM_NONCE_BYTES]
    ciphertext = data[len(AESGCM_MAGIC) + 1 + AESGCM_NONCE_BYTES:]
    aad_bytes = b"" if aad is None else bytes(aad)
    try:
        return AESGCM(bytes(raw)).decrypt(nonce, ciphertext, aad_bytes)
    except Exception as exc:
        raise SealIntegrityError(
            "AES-GCM authentication failed (wrong key, altered metadata or corruption)") from exc


def crypto_status() -> Dict[str, Any]:
    """Operator-safe description of the active primitives (no key material)."""
    provider = default_provider()
    status = provider.status()
    status["algorithm"] = _AESGCM_ALGORITHM if aesgcm_available() else "aes-256-gcm UNAVAILABLE"
    status["aead_backend"] = f"cryptography/{CRYPTOGRAPHY_VERSION}"
    status["aead_available"] = aesgcm_available()
    status["key_bytes"] = RAW_KEY_BYTES
    status["hardware_backed"] = False
    status["kms_hsm"] = False
    status["legacy_abe1"] = "restricted compatibility primitive; not used by backup v2"
    return status


# ---------------------------------------------------------------------------
# Keystore: wrapped keys only, with ids, versions, purposes and rotation.
# ---------------------------------------------------------------------------

def keystore_path(data_root=None) -> Path:
    """Keystore lives OUTSIDE the active data root, like the audit anchor."""
    configured = str(getattr(settings, "KEYSTORE_PATH", "") or "").strip()
    if configured:
        return Path(configured)
    root = Path(data_root) if data_root is not None else Path(settings.DATA_DIR)
    root = root.resolve()
    return root.parent / (root.name + "_keystore.json")


def _validate_location(path: Path) -> None:
    resolved = Path(path).resolve()
    root = Path(settings.DATA_DIR).resolve()
    try:
        resolved.relative_to(root)
    except ValueError:
        return
    raise ValueError("keystore path must be outside DATA_DIR")


class Keystore:
    """Versioned, purpose-separated keyring persisted with wrapped keys only."""

    def __init__(self, path: Optional[Path] = None, provider: Optional[KeyProtectionProvider] = None):
        self.path = Path(path) if path is not None else keystore_path()
        _validate_location(self.path)
        self.provider = provider if provider is not None else default_provider()
        self._lock = _keystore_path_lock(self.path)
        with self._lock:
            self._doc = self._read()

    def _read(self) -> Dict[str, Any]:
        if not self.path.exists():
            return {"format": KEY_FORMAT, "version": 1, "keys": []}
        try:
            doc = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, ValueError):
            raise CryptoProtectionError("keystore is unreadable or corrupt")
        if not isinstance(doc, dict) or doc.get("format") != KEY_FORMAT:
            raise CryptoProtectionError("keystore format is unsupported")
        if not isinstance(doc.get("keys"), list):
            raise CryptoProtectionError("keystore keys section is invalid")
        return doc

    def _refresh(self) -> None:
        """Reload durable state so this instance cannot mask another writer's keys."""
        self._doc = self._read()

    def _write(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=self.path.name + ".", suffix=".tmp",
                                        dir=str(self.path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(json.dumps(self._doc, sort_keys=True,
                                        separators=(",", ":")))
            os.replace(tmp_name, self.path)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    def _records(self, purpose: Optional[str] = None):
        return [r for r in self._doc["keys"]
                if purpose is None or r.get("purpose") == purpose]

    def generate_key(self, purpose: str, *, version: Optional[int] = None,
                     activate: bool = True) -> str:
        """Generate a new raw key, wrap it immediately, and persist only the wrap."""
        with self._lock:
            # Re-read under the path lock: another Keystore instance may have
            # generated/rotated a key since this object was constructed.
            self._refresh()
            existing = self._records(purpose)
            next_version = max((int(r.get("version", 0)) for r in existing), default=0) + 1
            version = int(version) if version is not None else next_version
            raw = secrets.token_bytes(RAW_KEY_BYTES)
            try:
                wrapped = self.provider.wrap(raw, purpose)
            finally:
                raw = b"\x00" * RAW_KEY_BYTES
            key_id = secrets.token_hex(16)
            record = {
                "key_id": key_id,
                "version": version,
                "purpose": str(purpose),
                "backend": self.provider.status().get("backend", "unknown"),
                "protected": bool(self.provider.status().get("protected", False)),
                "wrapped": wrapped,
                "created_at": time.time(),
                "status": "active" if activate else "retired",
            }
            if activate:
                for prior in existing:
                    if prior.get("status") == "active":
                        prior["status"] = "retired"
            self._doc["keys"].append(record)
            self._write()
            return key_id

    def rotate(self, purpose: str) -> str:
        """Create and activate a new key version; prior versions stay verifiable."""
        return self.generate_key(purpose)

    def active_key_id(self, purpose: str) -> Optional[str]:
        with self._lock:
            self._refresh()
            active = [r for r in self._records(purpose) if r.get("status") == "active"]
            if not active:
                return None
            return str(sorted(active, key=lambda r: int(r.get("version", 0)))[-1]["key_id"])

    def get_raw(self, key_id: str, purpose: str) -> bytes:
        """Unwrap a raw key for in-process crypto use. Never returned to callers as text."""
        with self._lock:
            self._refresh()
            return self._get_raw_locked(key_id, purpose)

    def _get_raw_locked(self, key_id: str, purpose: str) -> bytes:
        for record in self._records(purpose):
            if record.get("key_id") == key_id:
                try:
                    raw = self.provider.unwrap(record.get("wrapped", ""), purpose)
                except CryptoProtectionError:
                    raise
                except Exception as exc:  # pragma: no cover - defensive boundary
                    raise KeyUnavailableError("key unwrap failed unexpectedly") from exc
                if len(raw) != RAW_KEY_BYTES:
                    raise KeyUnavailableError("unwrapped key has unexpected length")
                return raw
        raise KeyUnavailableError(f"key id {key_id} is not present for purpose {purpose}")

    def key_info(self, key_id: str, purpose: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            self._refresh()
            for record in self._records(purpose):
                if record.get("key_id") == key_id:
                    return {k: v for k, v in record.items() if k != "wrapped"}
            return None

    def status(self) -> Dict[str, Any]:
        """Operator-safe summary: ids, versions and protection status only."""
        with self._lock:
            self._refresh()
            return self._status_locked()

    def _status_locked(self) -> Dict[str, Any]:
        keys = []
        for record in self._doc["keys"]:
            keys.append({
                "key_id": record.get("key_id"),
                "purpose": record.get("purpose"),
                "version": record.get("version"),
                "status": record.get("status"),
                "backend": record.get("backend"),
                "protected": bool(record.get("protected", False)),
            })
        provider_status = self.provider.status()
        return {
            "path": str(self.path),
            "format": self._doc.get("format"),
            "provider_backend": provider_status.get("backend"),
            "provider_protected": bool(provider_status.get("protected", False)),
            "hardware_backed": False,
            "keys": keys,
        }
