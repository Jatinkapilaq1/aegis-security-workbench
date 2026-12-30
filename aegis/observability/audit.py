"""Durable, append-only, hash-chained audit ledger (Evidence & Policy Core).

The runtime logger (``aegis.observability.log``) is a diagnostic stream. This ledger is
the product audit record: access decisions, report generation/downloads, agent result
acceptance and migration events are persisted with actor/organization/subject/outcome
attribution and an integrity chain that can be re-verified later.

Design constraints:
- Append-only JSONL; one canonical record per line.
- Every record carries ``prev_hash`` and ``hash`` (sha256 over the canonical record), so
  editing or reordering is detectable with ``verify_chain``. Tail truncation is detectable
  only against an externally retained last-hash anchor (WP-09), provided by ``anchor_path``,
  ``write_anchor``, ``read_anchor`` and ``verify_against_anchor``. The anchor is kept
  OUTSIDE DATA_DIR so removing the ledger cannot also erase the proof of its last state.
- No credentials or raw evidence payloads are written here; callers pass identifiers and
  classification-safe fields only.
- The anchor's self-integrity hash is UNKEYED by default: local corruption/tamper
  evidence only, NOT independently protected anchoring and NOT tamper-proof storage.
  When AEGIS_AUDIT_ANCHOR_WITNESS_KEY is configured, an additional HMAC-SHA256 witness
  is written and verified over the canonical anchor body. This prevents an actor who
  controls the data root and anchor file but not the operator-held key from forging a
  consistent anchor. It is still not third-party notarization; independent protection of
  the anchor remains an unverified acceptance item.
- The path is resolved from ``settings.DATA_DIR`` per call, so pytest's isolated data
  root and subprocesses never share a ledger with the real product store.
"""
import hashlib
import hmac
import json
import os
import re
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from config import settings
from aegis.observability.redact import redactor
from aegis.security import crypto

GENESIS = "0" * 64
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")

_LOCK = threading.Lock()
_LAST_HASH: Dict[str, str] = {}
_SEQ: Dict[str, int] = {}

ANCHOR_VERSION = 1
# Mission 6: authenticated anchors carry a key id/version and an HMAC signature over
# the canonical body, made with a protected purpose-specific signing key. Version 2 is
# a distinct format; version 1 anchors remain readable for isolated legacy tests.
AUTHENTICATED_ANCHOR_VERSION = 2
_AUTH_ANCHOR_KIND = "authenticated-hmac"
_AUTH_ANCHOR_ALGORITHM = "hmac-sha256"
_AUTH_ANCHOR_SIGN_LABEL = "audit-anchor-signature"
_AUTH_ANCHOR_EXCLUDED = frozenset({
    "signature", "anchor_hash", "witness", "witness_algorithm"})
# Reasons reported by verify_against_anchor. ``no_anchor`` and ``anchor_behind`` are
# tolerated during append (fresh ledger / crash window); the rest are integrity failures.
_ANCHOR_OK_REASONS = frozenset({"no_anchor", "anchor_behind"})
_ANCHOR_EXCLUDED = frozenset({"anchor_hash", "witness", "witness_algorithm"})
_WITNESS_ALGORITHM = "hmac-sha256"

_KEYSTORE_CACHE: Dict[str, crypto.Keystore] = {}


def audit_path() -> Path:
    """The current audit ledger path (under the active DATA_DIR)."""
    return Path(settings.DATA_DIR) / "audit" / "audit.jsonl"


def anchor_path_for(data_root) -> Path:
    """The anchor belonging to an explicit data root (outside that root)."""
    configured = str(getattr(settings, "AUDIT_ANCHOR_PATH", "") or "").strip()
    if configured:
        return Path(configured)
    return Path(str(data_root) + "_audit_anchor.json")


def anchor_path() -> Path:
    """Externally retained anchor path, always OUTSIDE the active DATA_DIR.

    Uses the explicit ``settings.AUDIT_ANCHOR_PATH`` when configured; otherwise derives
    a sibling of the active DATA_DIR at call time (dynamic so pytest's isolated data
    roots keep their own anchor and never touch a shared/real anchor).
    """
    return anchor_path_for(settings.DATA_DIR)


def _validate_anchor_location(path: Path) -> None:
    """Refuse an anchor located under DATA_DIR (it would be erased with the ledger)."""
    resolved = Path(path).resolve()
    data_root = Path(settings.DATA_DIR).resolve()
    try:
        resolved.relative_to(data_root)
    except ValueError:
        return
    raise ValueError("audit anchor path must be outside DATA_DIR")


def _anchor_body(last_hash: str, seq: int, ledger: Path) -> Dict[str, Any]:
    return {
        "version": ANCHOR_VERSION,
        "ledger": str(Path(ledger).resolve()),
        "last_hash": str(last_hash),
        "seq": int(seq),
    }


def _authenticated_mode() -> bool:
    return bool(getattr(settings, "AUDIT_ANCHOR_AUTHENTICATED", False))


def _require_authenticity() -> bool:
    return (getattr(settings, "AEGIS_ENV", "") == "production"
            or bool(getattr(settings, "AUDIT_ANCHOR_REQUIRE_AUTHENTICITY", False)))


def _anchor_purpose() -> str:
    return str(getattr(settings, "AUDIT_ANCHOR_KEY_PURPOSE", "audit-anchor"))


def _keystore_for(data_root=None) -> crypto.Keystore:
    """One Keystore per resolved path so repeated calls see the same wrapped keys."""
    path = str(crypto.keystore_path(data_root))
    store = _KEYSTORE_CACHE.get(path)
    if store is None:
        store = crypto.Keystore(path)
        _KEYSTORE_CACHE[path] = store
    return store


def _atomic_write_json(target: Path, doc: Dict[str, Any]) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    # Atomic replace with an exclusive, unpredictable temp name so a crash cannot
    # leave a half-written anchor and a pre-planted .tmp cannot redirect the write.
    fd, tmp_name = tempfile.mkstemp(prefix=target.name + ".", suffix=".tmp",
                                    dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(_canonical(doc) + "\n")
        os.replace(tmp_name, target)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _is_authenticated_doc(doc: Dict[str, Any]) -> bool:
    """Version 2 alone is not enough: a legacy doc with a bumped version is invalid.

    The explicit kind marker prevents a version-only edit from being mistaken for
    an authenticated anchor (and preserves legacy version-mismatch detection).
    """
    return (doc.get("version") == AUTHENTICATED_ANCHOR_VERSION
            and doc.get("kind") == _AUTH_ANCHOR_KIND)


def _auth_body_of(doc: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in doc.items() if k not in _AUTH_ANCHOR_EXCLUDED}


def _anchor_signature(raw: bytes, body: Dict[str, Any]) -> str:
    key = crypto.derive_subkey(raw, _AUTH_ANCHOR_SIGN_LABEL)
    return hmac.new(key, _canonical(body).encode("utf-8"), hashlib.sha256).hexdigest()


def anchor_history_path(anchor: Optional[Path] = None) -> Path:
    """Append-only history for authenticated anchors, also outside DATA_DIR."""
    target = Path(anchor) if anchor is not None else anchor_path()
    return Path(str(target) + ".history.jsonl")


def _append_anchor_history(target: Path, doc: Dict[str, Any]) -> None:
    history = anchor_history_path(target)
    history.parent.mkdir(parents=True, exist_ok=True)
    with history.open("a", encoding="utf-8") as handle:
        handle.write(_canonical(doc) + "\n")
        handle.flush()


def _read_anchor_raw(target: Path) -> Optional[Dict[str, Any]]:
    """Raw document without any authenticity check (used to distinguish tamper/absence)."""
    if not target.exists():
        return None
    try:
        doc = json.loads(target.read_text(encoding="utf-8").strip())
    except (json.JSONDecodeError, OSError, ValueError):
        return None
    return doc if isinstance(doc, dict) else None


def _write_authenticated_anchor(last_hash: str, seq: int, ledger_path: Path,
                                target: Path) -> Dict[str, Any]:
    """Write a version-2 anchor signed with a protected, versioned signing key."""
    store = _keystore_for()
    purpose = _anchor_purpose()
    key_id = store.active_key_id(purpose)
    if key_id is None:
        # A previously anchored ledger must never silently acquire a brand-new
        # signing identity: that would erase evidence of a missing key. Bootstrap
        # a key only when no anchor exists yet.
        if target.exists() and _require_authenticity():
            raise ValueError("audit signing key is missing; refusing to re-anchor")
        key_id = store.generate_key(purpose)
    info = store.key_info(key_id, purpose)
    if info is None:
        raise ValueError("audit signing key metadata is missing; refusing to re-anchor")
    try:
        raw = store.get_raw(key_id, purpose)
    except crypto.KeyUnavailableError as exc:
        raise ValueError("audit signing key is unavailable or corrupt") from exc

    previous = anchor_history_path(target)
    last_signature = ""
    if previous.exists():
        last_line = None
        try:
            for line in previous.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    last_line = line
        except OSError:
            last_line = None
        if last_line:
            try:
                prior_doc = json.loads(last_line)
                if isinstance(prior_doc, dict):
                    last_signature = str(prior_doc.get("signature") or "")
            except (json.JSONDecodeError, ValueError):
                last_signature = ""

    body = {
        "version": AUTHENTICATED_ANCHOR_VERSION,
        "kind": _AUTH_ANCHOR_KIND,
        "ledger": str(ledger_path.resolve()),
        "last_hash": str(last_hash),
        "seq": int(seq),
        "key_id": key_id,
        "key_version": int(info.get("version", 0)),
        "algorithm": _AUTH_ANCHOR_ALGORITHM,
        "created_at": time.time(),
        "previous_signature": last_signature,
    }
    doc = dict(body)
    doc["signature"] = _anchor_signature(raw, body)
    raw = b"\x00" * len(raw)
    _atomic_write_json(target, doc)
    _append_anchor_history(target, doc)
    return doc


def write_anchor(last_hash: str, seq: int, *, ledger: Optional[Path] = None,
                 path: Optional[Path] = None) -> Dict[str, Any]:
    """Atomically persist the ledger's last hash/seq to the external anchor.

    In authenticated mode the anchor is an HMAC-signed, key-versioned version-2
    document with an append-only history.  The legacy self-hash/witness format is
    retained only for isolated compatibility tests and is refused by production
    verification. Refuses to write inside DATA_DIR.
    """
    target = Path(path) if path is not None else anchor_path()
    _validate_anchor_location(target)
    ledger_path = Path(ledger) if ledger is not None else audit_path()
    if _authenticated_mode():
        return _write_authenticated_anchor(last_hash, seq, ledger_path, target)
    body = _anchor_body(last_hash, seq, ledger_path)
    doc = dict(body)
    doc["anchor_hash"] = _hash(body)
    if _witness_key():
        doc["witness_algorithm"] = _WITNESS_ALGORITHM
        doc["witness"] = _anchor_witness(body)
    _atomic_write_json(target, doc)
    return doc


def _read_authenticated_anchor(doc: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Verify a version-2 anchor signature with its referenced (historical) key."""
    if not _is_authenticated_doc(doc):
        return None
    if doc.get("algorithm") != _AUTH_ANCHOR_ALGORITHM:
        return None
    signature = doc.get("signature")
    if not isinstance(signature, str) or not _is_hash(signature):
        return None
    key_id = doc.get("key_id")
    if not isinstance(key_id, str) or not key_id:
        return None
    purpose = _anchor_purpose()
    try:
        raw = _keystore_for().get_raw(key_id, purpose)
    except (crypto.CryptoProtectionError, ValueError):
        return None
    expected = _anchor_signature(raw, _auth_body_of(doc))
    raw = b"\x00" * len(raw)
    if not hmac.compare_digest(signature, expected):
        return None
    return doc


def read_anchor(path: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    """Read and verify the external anchor. ``None`` when absent, corrupt or unauthentic."""
    target = Path(path) if path is not None else anchor_path()
    _validate_anchor_location(target)
    doc = _read_anchor_raw(target)
    if doc is None:
        return None
    if _is_authenticated_doc(doc):
        return _read_authenticated_anchor(doc)
    body = _anchor_body_of(doc)
    if doc.get("anchor_hash") != _hash(body):
        return None
    if _witness_key():
        if doc.get("witness_algorithm") != _WITNESS_ALGORITHM:
            return None
        witness = doc.get("witness")
        if not isinstance(witness, str) or not hmac.compare_digest(
                witness, _anchor_witness(body)):
            return None
    return doc


def _is_hash(value: Any) -> bool:
    return isinstance(value, str) and bool(_HASH_RE.match(value))


def _anchor_scope_valid(doc: Dict[str, Any], target: Path) -> bool:
    """An anchor only proves continuity for the exact ledger it was written for."""
    if _is_authenticated_doc(doc):
        pass  # version 2 is valid only with the authenticated marker
    elif doc.get("version") != ANCHOR_VERSION:
        return False
    ledger = doc.get("ledger")
    if not isinstance(ledger, str) or not ledger:
        return False
    try:
        return Path(ledger).resolve() == Path(target).resolve()
    except (OSError, RuntimeError):
        return False


def _record_at(path: Path, seq: int):
    """Return the record at an exact sequence, or None when absent/renumbered."""
    records, _ = _read_records(path)
    if seq < 0 or seq >= len(records):
        return None
    record = records[seq]
    return record if record.get("seq") == seq else None


def verify_against_anchor(path: Optional[Path] = None,
                          anchor: Optional[Path] = None) -> Dict[str, Any]:
    """Verify the ledger against its external anchor (WP-09 / F1-23).

    The hash chain is verified first (edits/reorder are caught there). The ledger tail is
    then compared with the anchor: a SHORTER ledger (``tail_truncated``) or a same-length
    ledger with a different tail hash (``divergence``) indicates tail truncation/replacement
    that ``verify_chain`` alone cannot detect. Extra records beyond the anchor are tolerated
    only when the anchored record still exists unchanged (``anchor_behind``); a ledger that
    was truncated below the anchor and regrown is reported as ``anchor_regrowth`` so append
    cannot silently re-anchor it. An anchor tied to another ledger or version is invalid.
    """
    target = Path(path) if path is not None else audit_path()
    doc = read_anchor(anchor)
    result: Dict[str, Any] = {
        "ok": False, "reason": "no_anchor", "ledger": str(target),
        "ledger_seq": None, "ledger_last_hash": None,
        "anchor_seq": None, "anchor_last_hash": None,
        "anchor_ledger": None, "anchor_record_present": False,
        "anchor_trust": "none", "anchor_key_id": None,
        "anchor_key_version": None,
    }
    try:
        ledger_hash, ledger_seq = _tail(target)
    except (ValueError, TypeError):
        result["reason"] = "chain_invalid"
        return result
    result["ledger_seq"] = ledger_seq
    result["ledger_last_hash"] = ledger_hash
    _, corrupt_lines = _read_records(target)
    result["corrupt_lines"] = corrupt_lines
    if corrupt_lines:
        result["reason"] = "chain_invalid"
        return result
    if doc is None:
        if _require_authenticity():
            # A present-but-unreadable anchor (forged signature, missing/corrupt
            # signing key, malformed JSON) must never look like a fresh ledger.
            anchor_target = Path(anchor) if anchor is not None else anchor_path()
            if anchor_target.exists():
                result["reason"] = "anchor_unauthenticated"
        return result

    result["anchor_ledger"] = doc.get("ledger")
    if _is_authenticated_doc(doc):
        result["anchor_trust"] = "authenticated_hmac"
        result["anchor_key_id"] = doc.get("key_id")
        result["anchor_key_version"] = doc.get("key_version")
        if _require_authenticity():
            history = verify_anchor_history(anchor)
            if not history["ok"]:
                result["reason"] = "anchor_history_invalid"
                return result
    else:
        result["anchor_trust"] = ("keyed_hmac" if doc.get("witness")
                                  else "unkeyed_self_hash")
        if _require_authenticity():
            # Production never accepts a legacy self-hash/raw-witness anchor as
            # an authenticated continuity proof.
            result["reason"] = "anchor_unauthenticated"
            return result
    try:
        a_seq = int(doc.get("seq"))
    except (TypeError, ValueError):
        result["reason"] = "anchor_invalid"
        return result
    a_hash = doc.get("last_hash")
    result["anchor_seq"] = a_seq
    result["anchor_last_hash"] = a_hash if isinstance(a_hash, str) else None
    if not _anchor_scope_valid(doc, target) or not _is_hash(a_hash):
        result["reason"] = "anchor_invalid"
        return result
    if not verify_chain(target):
        result["reason"] = "chain_invalid"
        return result

    if ledger_seq < a_seq:
        result["reason"] = "tail_truncated"
        return result
    if ledger_seq > a_seq:
        # A crash can leave valid records beyond the last anchor. That is tolerable only
        # if the exact anchored still exists; otherwise the ledger was rolled back and
        # rewritten, which must never be re-anchored by a later append.
        if a_seq == -1:
            if a_hash != GENESIS:
                result["reason"] = "anchor_regrowth"
                return result
            result["reason"] = "anchor_behind"
            result["anchor_record_present"] = True
            return result
        anchored = _record_at(target, a_seq)
        if anchored is None or anchored.get("hash") != a_hash:
            result["reason"] = "anchor_regrowth"
            return result
        result["reason"] = "anchor_behind"
        result["anchor_record_present"] = True
        return result
    if ledger_hash != a_hash:
        result["reason"] = "divergence"
        return result
    result["reason"] = "ok"
    result["ok"] = True
    result["anchor_record_present"] = True
    return result


def verify_ledger(path: Optional[Path] = None,
                  anchor: Optional[Path] = None) -> Dict[str, Any]:
    """Product verification procedure: chain validity plus external-anchor agreement."""
    return verify_against_anchor(path=path, anchor=anchor)


def verify_anchor_history(anchor: Optional[Path] = None) -> Dict[str, Any]:
    """Verify every historical signed anchor and its append-only signature chain.

    Historical entries are verified with the key id recorded in that entry, so keys
    can be rotated without losing the ability to authenticate older anchors. Old keys
    are retained by the keystore; a missing/corrupt key makes verification fail closed.
    """
    target = anchor if anchor is not None else anchor_path()
    history = anchor_history_path(target)
    result: Dict[str, Any] = {
        "ok": False, "reason": "no_history", "entries": 0,
        "key_ids": [], "key_versions": [],
    }
    if not history.exists():
        return result
    try:
        lines = [line for line in history.read_text(encoding="utf-8").splitlines()
                 if line.strip()]
    except OSError:
        result["reason"] = "unreadable"
        return result
    result["entries"] = len(lines)
    if not lines:
        result["reason"] = "empty_history"
        return result
    previous_signature = ""
    previous_seq = -1
    for index, line in enumerate(lines, 1):
        try:
            doc = json.loads(line)
        except (json.JSONDecodeError, ValueError):
            result["reason"] = f"corrupt_entry_{index}"
            return result
        if not isinstance(doc, dict):
            result["reason"] = f"invalid_entry_{index}"
            return result
        if not _is_authenticated_doc(doc):
            result["reason"] = f"unsupported_version_{index}"
            return result
        if _read_authenticated_anchor(doc) is None:
            result["reason"] = f"invalid_signature_{index}"
            return result
        if doc.get("previous_signature") != previous_signature:
            result["reason"] = f"broken_chain_{index}"
            return result
        try:
            seq = int(doc.get("seq"))
        except (TypeError, ValueError):
            result["reason"] = f"invalid_seq_{index}"
            return result
        if seq < previous_seq:
            result["reason"] = f"seq_regression_{index}"
            return result
        result["key_ids"].append(doc.get("key_id"))
        result["key_versions"].append(doc.get("key_version"))
        previous_signature = str(doc.get("signature"))
        previous_seq = seq
    result["ok"] = True
    result["reason"] = "ok"
    return result


def rotate_anchor_key() -> Dict[str, Any]:
    """Rotate the active audit signing key. Returns metadata only, never raw material."""
    key_id = _keystore_for().rotate(_anchor_purpose())
    info = _keystore_for().key_info(key_id, _anchor_purpose()) or {}
    return {"key_id": key_id, "version": info.get("version"), "purpose": _anchor_purpose()}


def anchor_authenticity_status(anchor: Optional[Path] = None) -> Dict[str, Any]:
    """Operator diagnostics: protection/rotation status with no key material or secrets."""
    store = _keystore_for()
    store_status = store.status()
    current = read_anchor(anchor)
    history = verify_anchor_history(anchor)
    return {
        "authenticated_mode": _authenticated_mode(),
        "authenticity_required": _require_authenticity(),
        "provider_backend": store_status.get("provider_backend"),
        "provider_protected": store_status.get("provider_protected"),
        "hardware_backed": False,
        "key_count": len([k for k in store_status["keys"]
                          if k.get("purpose") == _anchor_purpose()]),
        "current_key_id": current.get("key_id") if current else None,
        "current_key_version": current.get("key_version") if current else None,
        "history_ok": bool(history["ok"]),
        "history_entries": history["entries"],
        "history_reason": history["reason"],
    }


def _canonical(record: Dict[str, Any]) -> str:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _hash(record: Dict[str, Any]) -> str:
    return hashlib.sha256(_canonical(record).encode("utf-8")).hexdigest()


def _witness_key() -> bytes:
    """Operator-held anchor key, never stored in DATA_DIR or written to the ledger."""
    return str(getattr(settings, "AUDIT_ANCHOR_WITNESS_KEY", "") or "").encode("utf-8")


def _anchor_witness(body: Dict[str, Any]) -> str:
    return hmac.new(_witness_key(), _canonical(body).encode("utf-8"),
                    hashlib.sha256).hexdigest()


def _anchor_body_of(doc: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in doc.items() if k not in _ANCHOR_EXCLUDED}


def _read_records(path: Path):
    """Return ``(records, corrupt_lines)``; corrupt lines never raise out of verification.

    Corrupt line numbers are returned, not hidden, so callers can surface an explicit
    integrity failure instead of presenting a silently shortened ledger.
    """
    records: List[Dict[str, Any]] = []
    corrupt_lines: List[int] = []
    if not path.exists():
        return records, corrupt_lines
    with path.open("r", encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, 1):
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except (json.JSONDecodeError, TypeError, ValueError):
                corrupt_lines.append(line_no)
                continue
            records.append(record if isinstance(record, dict) else {})
            if not isinstance(record, dict):
                corrupt_lines.append(line_no)
    return records, corrupt_lines


def _tail(path: Path):
    """Return ``(last_hash, last_seq)`` from an existing ledger, or genesis."""
    if not path.exists() or path.stat().st_size == 0:
        return GENESIS, -1
    last = None
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                last = line
    if not last:
        return GENESIS, -1
    try:
        rec = json.loads(last)
    except json.JSONDecodeError:
        # A corrupt tail is preserved; the next append starts a new verifiable segment
        # only after the caller explicitly verifies. Refuse to silently overwrite it.
        raise ValueError("audit ledger tail is not valid JSON")
    if not isinstance(rec, dict):
        raise ValueError("audit ledger tail is not a record")
    try:
        seq = int(rec.get("seq"))
    except (TypeError, ValueError):
        raise ValueError("audit ledger tail has an invalid sequence")
    tail_hash = rec.get("hash")
    if seq < 0 or not _is_hash(tail_hash):
        raise ValueError("audit ledger tail has an invalid sequence or hash")
    return tail_hash, seq


def append(event: str, *, actor: Optional[str] = None, org_id: Optional[str] = None,
           subject: Optional[str] = None, outcome: Optional[str] = None,
           fields: Optional[Dict[str, Any]] = None, at: Optional[float] = None,
           path: Optional[Path] = None) -> Dict[str, Any]:
    """Append one audit record and return it. Thread-safe across this process.

    For the product ledger (no explicit ``path``) the external anchor is refreshed after
    each append. Before appending, a truncated/divergent ledger is refused so a compromised
    ledger can never silently re-anchor itself and erase the evidence of truncation.
    """
    target = Path(path) if path is not None else audit_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    key = str(target.resolve())
    with _LOCK:
        if path is None:
            status = verify_against_anchor(target)
            if not status["ok"] and status["reason"] not in _ANCHOR_OK_REASONS:
                raise ValueError("audit ledger failed anchor verification: "
                                 + status["reason"])
            if _require_authenticity() and status["reason"] in _ANCHOR_OK_REASONS:
                if (status["reason"] != "no_anchor"
                        and status["anchor_trust"] != "authenticated_hmac"):
                    raise ValueError(
                        "audit ledger anchor is not authenticated; refusing append")
                if status["reason"] == "no_anchor" and anchor_history_path().exists():
                    raise ValueError(
                        "audit anchor is missing but its history exists; refusing "
                        "to silently re-anchor")
        if key not in _LAST_HASH:
            _LAST_HASH[key], _SEQ[key] = _tail(target)
        seq = _SEQ[key] + 1
        record = {
            "seq": seq,
            "at": float(time.time() if at is None else at),
            "event": str(event),
            "actor": actor,
            "org_id": org_id,
            "subject": subject,
            "outcome": outcome,
            # The ledger is a durable product record: apply the same boundary
            # redaction as the diagnostic log so a caller cannot persist a credential
            # in an audit field by mistake.
            "fields": redactor.redact(fields or {}),
            "prev_hash": _LAST_HASH[key],
        }
        record["hash"] = _hash(record)
        with target.open("a", encoding="utf-8") as handle:
            handle.write(_canonical(record) + "\n")
            handle.flush()
        _LAST_HASH[key] = record["hash"]
        _SEQ[key] = seq
        if path is None:
            write_anchor(record["hash"], seq, ledger=target)
        return record


def entries(path: Optional[Path] = None, *, strict: bool = False) -> List[Dict[str, Any]]:
    """Readable records.

    By default corrupt lines are skipped for legacy readers, but ``verify_chain``
    and ``verify_against_anchor`` report them. Trust consumers pass ``strict=True``
    to fail closed instead of seeing a silently shortened ledger.
    """
    target = Path(path) if path is not None else audit_path()
    records, corrupt_lines = _read_records(target)
    if strict and corrupt_lines:
        raise ValueError(f"audit ledger has corrupt lines: {corrupt_lines}")
    return records


def corrupt_lines(path: Optional[Path] = None) -> List[int]:
    """Line numbers of unreadable/non-object records (1-based, never hidden)."""
    target = Path(path) if path is not None else audit_path()
    return _read_records(target)[1]


def verify_chain(path: Optional[Path] = None) -> bool:
    """Recompute the full chain. False on any gap, reorder, edit or corrupt line.

    Tail truncation is NOT detectable here (the remaining prefix is still a valid chain);
    use ``verify_against_anchor`` for that (F1-23).
    """
    target = Path(path) if path is not None else audit_path()
    records, corrupt = _read_records(target)
    if corrupt:
        return False
    previous = GENESIS
    expected_seq = 0
    for record in records:
        if record.get("seq") != expected_seq or record.get("prev_hash") != previous:
            return False
        body = {k: v for k, v in record.items() if k != "hash"}
        if record.get("hash") != _hash(body):
            return False
        previous = record["hash"]
        expected_seq += 1
    return True


def reset_cache() -> None:
    """Test helper: forget cached tail state (does not modify the ledger)."""
    with _LOCK:
        _LAST_HASH.clear()
        _SEQ.clear()
        _KEYSTORE_CACHE.clear()
