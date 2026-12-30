"""P3-01 browser authentication for the AEGIS workspace.

The backend authorization model is unchanged: every API request is still authorized by
a server-resolved identity and the existing ownership/RBAC/tenancy checks. This module
only adds a secure way for the browser to *present* that identity without putting a
long-lived API key in local storage:

1. The operator submits an API key once to ``POST /api/auth/session``.
2. The server verifies it against the configured key set (constant-time), then issues a
   short-lived, signed, HttpOnly, SameSite=Lax cookie plus a CSRF token.
3. ``AuthMiddleware`` accepts the cookie as a credential for subsequent requests and
   requires the CSRF token on unsafe methods (cookie-authenticated only).
4. The API key is never returned to or stored by the browser.

The cookie is a signed, stateless token.  It carries a rotation fingerprint of the
active API-key set that is re-checked on every verification, so rotating a key
invalidates outstanding browser sessions **even when a fixed
``AEGIS_BROWSER_SESSION_SECRET`` is configured** (WP-06 / F1-07).  Logout revokes the
token id in-process; the supported revocation boundary is single-worker (multi-worker
production is refused at launch), so no cross-host revocation claim is made.
"""
import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Any, Dict, Optional
from urllib.parse import unquote

from config import settings
from aegis import secrets as secrets_store

TOKEN_VERSION = "v1"
CSRF_HEADER = "x-aegis-csrf"
_UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

# In-process revocation set for logout. Production refuses WORKERS>1 at launch
# (web.py D-01), so this process-local set is the documented revocation boundary;
# there is no cross-host revocation claim.
_REVOKED: Dict[str, float] = {}


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64d(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def _now() -> int:
    """Current epoch seconds (indirection so expiry is testable)."""
    return int(time.time())


def _signing_secret() -> Optional[bytes]:
    override = (getattr(settings, "BROWSER_SESSION_SECRET", "") or "").strip()
    if override:
        return override.encode("utf-8")
    keys = sorted(secrets_store.api_keys())
    if not keys:
        return None
    material = "aegis-browser-session-v1\0" + "\0".join(keys)
    return hashlib.sha256(material.encode("utf-8")).digest()


def _sign(message: str) -> str:
    secret = _signing_secret()
    if secret is None:
        return ""
    return _b64e(hmac.new(secret, message.encode("utf-8"), hashlib.sha256).digest())


def _rotation_version() -> str:
    """Fingerprint of the active API-key set; changes whenever keys are rotated.

    This is deliberately independent of the signing secret. When
    ``AEGIS_BROWSER_SESSION_SECRET`` is configured the signature stays stable across
    key changes, so without this check rotating keys would not invalidate cookies
    (F1-07).  The fingerprint is embedded in each token and rechecked on verify.
    """
    keys = sorted(secrets_store.api_keys())
    material = "aegis-browser-rotation-v1\0" + "\0".join(keys)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]


def _match_key(api_key: str) -> Optional[str]:
    presented = (api_key or "").strip()
    if not presented:
        return None
    for key in secrets_store.api_keys():
        if secrets.compare_digest(presented.encode("utf-8"), key.encode("utf-8")):
            return key
    return None


def issue(api_key: str) -> Optional[Dict[str, Any]]:
    """Verify an API key and issue a browser session, or None when not permitted."""
    if _signing_secret() is None:
        return None
    matched = _match_key(api_key)
    if matched is None:
        return None
    from aegis.web.auth import fingerprint
    now = _now()
    ttl = max(60, int(getattr(settings, "BROWSER_SESSION_TTL_S", 28800)))
    payload = {
        "v": 1,
        "sub": fingerprint(matched),
        "iat": now,
        "exp": now + ttl,
        "jti": secrets.token_hex(16),
        "rot": _rotation_version(),
    }
    encoded = _b64e(json.dumps(payload, sort_keys=True, separators=(",", ":"))
                    .encode("utf-8"))
    unsigned = f"{TOKEN_VERSION}.{encoded}"
    token = f"{unsigned}.{_sign(unsigned)}"
    return {
        "token": token,
        "csrf": csrf_for(token),
        "identity": payload["sub"],
        "issued_at": now,
        "expires_at": payload["exp"],
        "ttl_seconds": ttl,
    }


def verify(token: str) -> Optional[Dict[str, Any]]:
    """Return the verified payload, or None for malformed/expired/revoked tokens."""
    if not token or _signing_secret() is None:
        return None
    parts = str(token).split(".")
    if len(parts) != 3 or parts[0] != TOKEN_VERSION:
        return None
    unsigned = f"{parts[0]}.{parts[1]}"
    expected = _sign(unsigned)
    if not expected or not secrets.compare_digest(parts[2], expected):
        return None
    try:
        payload = json.loads(_b64d(parts[1]).decode("utf-8"))
    except (ValueError, json.JSONDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    # A signed payload can still be internally malformed (legacy/corrupt issuer).
    # Never let a bad scalar turn credential verification into a 500.
    try:
        expires_at = int(payload.get("exp", 0))
    except (TypeError, ValueError):
        return None
    if expires_at <= _now():
        return None
    if payload.get("v") != 1 or not payload.get("sub") or not payload.get("jti"):
        return None
    # F1-07: a session issued before a key rotation is rejected even when the signing
    # secret is a fixed explicit override, because the key-set fingerprint changed.
    if not payload.get("rot") or not secrets.compare_digest(
            str(payload["rot"]), _rotation_version()):
        return None
    if payload["jti"] in _REVOKED:
        return None
    return payload


def csrf_for(token: str) -> str:
    secret = _signing_secret()
    if secret is None or not token:
        return ""
    return _b64e(hmac.new(secret, b"csrf\0" + token.encode("utf-8"),
                          hashlib.sha256).digest())


def csrf_valid(token: str, presented: str) -> bool:
    expected = csrf_for(token)
    if not expected or not presented:
        return False
    return secrets.compare_digest(str(presented), expected)


def revoke(token: str) -> bool:
    payload = verify(token)
    if payload is None:
        return False
    _REVOKED[payload["jti"]] = float(payload["exp"])
    _prune_revoked()
    return True


def _prune_revoked():
    now = float(_now())
    for jti, exp in list(_REVOKED.items()):
        if exp <= now:
            _REVOKED.pop(jti, None)


def unsafe_method(method: str) -> bool:
    return str(method or "").upper() in _UNSAFE_METHODS


def cookie_name() -> str:
    return getattr(settings, "BROWSER_SESSION_COOKIE", "aegis_session") or "aegis_session"


def cookie_header(token: str) -> str:
    ttl = max(60, int(getattr(settings, "BROWSER_SESSION_TTL_S", 28800)))
    parts = [f"{cookie_name()}={token}", "Path=/", "HttpOnly", "SameSite=Lax",
             f"Max-Age={ttl}"]
    if getattr(settings, "AEGIS_ENV", "") == "production":
        parts.append("Secure")
    return "; ".join(parts)


def clear_cookie_header() -> str:
    parts = [f"{cookie_name()}=", "Path=/", "HttpOnly", "SameSite=Lax", "Max-Age=0"]
    if getattr(settings, "AEGIS_ENV", "") == "production":
        parts.append("Secure")
    return "; ".join(parts)


def token_from_cookie_header(cookie_header_value: str) -> str:
    """Extract the browser session token from a Cookie request header."""
    if not cookie_header_value:
        return ""
    for part in str(cookie_header_value).split(";"):
        name, _, value = part.strip().partition("=")
        if name == cookie_name():
            return unquote(value.strip())
    return ""
